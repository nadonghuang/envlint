'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ─── ANSI 颜色工具 ──────────────────────────────────────────
const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  bgRed: '\x1b[41m',
  bgGreen: '\x1b[42m',
  bgYellow: '\x1b[43m',
};

// 支持 NO_COLOR 环境变量
const noColor = process.env.NO_COLOR || process.env.TERM === 'dumb';
function colorize(text, ...codes) {
  if (noColor) return text;
  return codes.join('') + text + C.reset;
}

// ─── 敏感模式库 ─────────────────────────────────────────────
const SECRET_PATTERNS = [
  { pattern: /(?:password|passwd|pwd)\s*=\s*\S+/i, name: '密码明文', severity: 'error' },
  { pattern: /(?:secret|token|api_key|apikey)\s*=\s*['"]?[a-zA-Z0-9]{16,}/i, name: '可能暴露的密钥/Token', severity: 'warning' },
  { pattern: /(?:private_key|privatekey)\s*=\s*['"]?-----BEGIN/i, name: '可能暴露的私钥', severity: 'error' },
  { pattern: /sk-[a-zA-Z0-9]{32,}/i, name: 'OpenAI API 密钥模式', severity: 'error' },
  { pattern: /AKIA[0-9A-Z]{16}/, name: 'AWS Access Key 模式', severity: 'error' },
  { pattern: /ghp_[a-zA-Z0-9]{36}/, name: 'GitHub Token 模式', severity: 'error' },
  { pattern: /gho_[a-zA-Z0-9]{36}/, name: 'GitHub OAuth Token 模式', severity: 'error' },
  { pattern: /xox[bpors]-[a-zA-Z0-9-]+/, name: 'Slack Token 模式', severity: 'error' },
  { pattern: /eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/, name: 'JWT Token 模式', severity: 'warning' },
  { pattern: /mongodb(?:\+srv)?:\/\/[^\s'"]+/, name: 'MongoDB 连接字符串（含凭据）', severity: 'error' },
  { pattern: /postgres(?:ql)?:\/\/[^\s'"]+@/, name: 'PostgreSQL 连接字符串（含凭据）', severity: 'error' },
  { pattern: /mysql:\/\/[^\s'"]+@/, name: 'MySQL 连接字符串（含凭据）', severity: 'error' },
  { pattern: /redis:\/\/:[^\s'"]+@/, name: 'Redis 连接字符串（含凭据）', severity: 'warning' },
];

// ─── 格式验证规则 ────────────────────────────────────────────
const FORMAT_RULES = [
  { keyPattern: /(?:url|endpoint|origin|server)\b/i, validator: isValidUrl, name: 'URL格式' },
  { keyPattern: /(?:email|mail)\b/i, validator: isValidEmail, name: '邮箱格式' },
  { keyPattern: /(?:port)\b/i, validator: isValidPort, name: '端口号' },
  { keyPattern: /(?:timeout|interval|delay|duration)\b/i, validator: isValidNumber, name: '数值' },
  { keyPattern: /(?:debug|enabled|verbose|ssl|tls|secure)\b/i, validator: isValidBoolean, name: '布尔值' },
];

// ─── 验证函数 ────────────────────────────────────────────────
function isValidUrl(val) {
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/.+/i.test(val) || /^localhost(:\d+)?/.test(val) || /^[\d.]+(:\d+)?/.test(val);
}

function isValidEmail(val) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val);
}

function isValidPort(val) {
  const n = parseInt(val, 10);
  return !isNaN(n) && n >= 1 && n <= 65535;
}

function isValidNumber(val) {
  return /^\d+$/.test(val);
}

function isValidBoolean(val) {
  return /^(true|false|0|1|yes|no)$/i.test(val);
}

// ─── 核心解析器 ─────────────────────────────────────────────
function parseEnvContent(content) {
  const lines = content.split('\n');
  const entries = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // 空行
    if (trimmed === '') {
      entries.push({ type: 'blank', line: i + 1, raw: line });
      continue;
    }

    // 注释行
    if (trimmed.startsWith('#')) {
      entries.push({ type: 'comment', line: i + 1, raw: line, value: trimmed });
      continue;
    }

    // 键值对：支持 KEY=VALUE, KEY = VALUE, KEY: VALUE
    const match = trimmed.match(/^([a-zA-Z_][a-zA-Z0-9_]*)\s*[=:]\s*(.*)$/);
    if (match) {
      let value = match[2];
      // 处理引号包裹的值
      let quoted = false;
      let quoteChar = null;
      if ((value.startsWith('"') && value.endsWith('"')) ||
          (value.startsWith("'") && value.endsWith("'"))) {
        quoted = true;
        quoteChar = value[0];
        value = value.slice(1, -1);
      }
      // 行尾注释
      if (!quoted) {
        const commentIdx = value.indexOf(' #');
        if (commentIdx > 0) {
          value = value.slice(0, commentIdx);
        }
      }

      entries.push({
        type: 'pair',
        line: i + 1,
        raw: line,
        key: match[1],
        value: value,
        quoted,
        quoteChar,
        separator: line.includes('=') ? '=' : ':',
      });
    } else {
      // 无法解析的行
      entries.push({ type: 'invalid', line: i + 1, raw: line });
    }
  }

  return entries;
}

// ─── 核心检查逻辑 ───────────────────────────────────────────
function lint(options) {
  const report = {
    file: options.file,
    errors: [],
    warnings: [],
    info: [],
    stats: { total: 0, keys: 0, comments: 0, blankLines: 0 },
    entries: [],
  };

  // 读取文件
  let content;
  try {
    content = fs.readFileSync(options.file, 'utf-8');
  } catch (err) {
    report.errors.push({
      line: 0,
      code: 'EFILE',
      message: `无法读取文件: ${options.file} — ${err.message}`,
    });
    return report;
  }

  const entries = parseEnvContent(content);
  report.entries = entries;

  // 统计
  report.stats.total = entries.length;
  report.stats.keys = entries.filter(e => e.type === 'pair').length;
  report.stats.comments = entries.filter(e => e.type === 'comment').length;
  report.stats.blankLines = entries.filter(e => e.type === 'blank').length;

  // ─── 检查1: 无法解析的行 ─────────────────────────────
  entries.filter(e => e.type === 'invalid').forEach(e => {
    report.errors.push({
      line: e.line,
      code: 'EPARSE',
      message: `无法解析的行: "${e.raw.trim()}"`,
      fix: `确保格式为 KEY=VALUE`,
    });
  });

  // ─── 检查2: 重复键 ────────────────────────────────────
  const pairs = entries.filter(e => e.type === 'pair');
  const keyMap = new Map();
  pairs.forEach(e => {
    const key = e.key;
    if (keyMap.has(key)) {
      const first = keyMap.get(key);
      report.errors.push({
        line: e.line,
        code: 'EDUP',
        message: `重复的键 "${key}"（首次出现在第 ${first.line} 行）`,
        fix: `删除第 ${e.line} 行或合并值`,
      });
    } else {
      keyMap.set(key, e);
    }
  });

  // ─── 检查3: 空值 ─────────────────────────────────────
  pairs.filter(e => e.value === '').forEach(e => {
    report.warnings.push({
      line: e.line,
      code: 'WEMPTY',
      message: `"${e.key}" 的值为空`,
      fix: `设置一个值，或注释掉该行`,
    });
  });

  // ─── 检查4: 敏感信息检测 ──────────────────────────────
  pairs.forEach(e => {
    SECRET_PATTERNS.forEach(sp => {
      if (sp.pattern.test(e.raw)) {
        const issue = {
          line: e.line,
          code: sp.severity === 'error' ? 'ESECRET' : 'WSECRET',
          message: sp.name,
          fix: `使用密钥管理服务或加密存储`,
        };
        if (sp.severity === 'error') {
          report.errors.push(issue);
        } else {
          report.warnings.push(issue);
        }
      }
    });
  });

  // ─── 检查5: 格式验证 ──────────────────────────────────
  pairs.forEach(e => {
    if (e.value === '') return; // 空值已在上面检查
    FORMAT_RULES.forEach(rule => {
      if (rule.keyPattern.test(e.key) && !rule.validator(e.value)) {
        report.warnings.push({
          line: e.line,
          code: 'WFMT',
          message: `"${e.key}" 可能不是有效的${rule.name}: "${e.value}"`,
          fix: `检查值是否符合${rule.name}要求`,
        });
      }
    });
  });

  // ─── 检查6: 引号使用建议 ──────────────────────────────
  pairs.forEach(e => {
    // 包含空格但没有用引号
    if (!e.quoted && e.value.includes(' ')) {
      report.warnings.push({
        line: e.line,
        code: 'WQUOTE',
        message: `"${e.key}" 的值包含空格但未使用引号`,
        fix: `用引号包裹: ${e.key}="${e.value}"`,
      });
    }
    // 包含特殊字符但没有用引号
    if (!e.quoted && /[#$\\]/.test(e.value)) {
      report.warnings.push({
        line: e.line,
        code: 'WQUOTE',
        message: `"${e.key}" 的值包含特殊字符但未使用引号`,
        fix: `用引号包裹: ${e.key}="${e.value}"`,
      });
    }
  });

  // ─── 检查7: 键命名规范 ────────────────────────────────
  pairs.forEach(e => {
    // 建议使用大写
    if (e.key !== e.key.toUpperCase() && e.key === e.key.toLowerCase()) {
      report.info.push({
        line: e.line,
        code: 'INAME',
        message: `"${e.key}" 建议使用大写命名: "${e.key.toUpperCase()}"`,
      });
    }
    // 检查驼峰命名
    if (/[a-z][A-Z]/.test(e.key)) {
      report.info.push({
        line: e.line,
        code: 'INAME',
        message: `"${e.key}" 使用了驼峰命名，建议改为蛇形: "${camelToSnake(e.key)}"`,
      });
    }
  });

  // ─── 检查8: .gitignore 保护 ──────────────────────────
  const envFileName = path.basename(options.file);
  const dir = path.dirname(path.resolve(options.file));
  const gitignorePath = path.join(dir, '.gitignore');
  try {
    const gitignore = fs.readFileSync(gitignorePath, 'utf-8');
    const patterns = gitignore.split('\n').map(p => p.trim()).filter(Boolean);
    const isIgnored = patterns.some(p => {
      if (p === envFileName) return true;
      if (p === '.env' && envFileName.startsWith('.env')) return true;
      if (p === '*.env') return true;
      return false;
    });
    if (!isIgnored) {
      report.errors.push({
        line: 0,
        code: 'EGITIGNORE',
        message: `"${envFileName}" 未在 .gitignore 中排除，可能泄露到版本控制`,
        fix: `将 "${envFileName}" 添加到 .gitignore`,
      });
    }
  } catch {
    report.warnings.push({
      line: 0,
      code: 'WNOGITIGNORE',
      message: `未找到 .gitignore 文件，建议添加并排除 "${envFileName}"`,
    });
  }

  // ─── 检查9: 对比 .env.example ─────────────────────────
  if (options.compare) {
    let exampleContent;
    try {
      exampleContent = fs.readFileSync(options.compare, 'utf-8');
    } catch {
      report.warnings.push({
        line: 0,
        code: 'WNOEXAMPLE',
        message: `无法读取示例文件: ${options.compare}`,
      });
    }

    if (exampleContent) {
      const exampleEntries = parseEnvContent(exampleContent);
      const exampleKeys = new Set(
        exampleEntries.filter(e => e.type === 'pair').map(e => e.key)
      );
      const currentKeys = new Set(pairs.map(e => e.key));

      // 当前文件缺失的键
      exampleKeys.forEach(key => {
        if (!currentKeys.has(key)) {
          report.errors.push({
            line: 0,
            code: 'EMISSING',
            message: `缺少必要变量: "${key}"（在 ${path.basename(options.compare)} 中定义）`,
            fix: `在 ${envFileName} 中添加 ${key}=...`,
          });
        }
      });

      // 当前文件多出的键
      currentKeys.forEach(key => {
        if (!exampleKeys.has(key)) {
          report.info.push({
            line: 0,
            code: 'IEXTRA',
            message: `额外变量: "${key}"（不在 ${path.basename(options.compare)} 中）`,
          });
        }
      });
    }
  }

  // ─── 检查10: 行尾空白 ────────────────────────────────
  entries.forEach(e => {
    if (e.raw !== e.raw.trimEnd() && e.type !== 'blank') {
      report.warnings.push({
        line: e.line,
        code: 'WTRAIL',
        message: `第 ${e.line} 行有尾部空白`,
        fix: '删除行尾空格',
      });
    }
  });

  return report;
}

// ─── 格式化报告 ─────────────────────────────────────────────
function formatReport(report, options) {
  const lines = [];
  const quiet = options && options.quiet;

  // 头部
  lines.push('');
  lines.push(colorize('  🔍 envlint — .env 文件检查报告', C.bold, C.cyan));
  lines.push(colorize(`  ${'─'.repeat(42)}`, C.dim));
  lines.push(colorize(`  📄 文件: ${report.file}`, C.dim));
  lines.push(colorize(`  📊 统计: ${report.stats.keys} 个变量 · ${report.stats.comments} 条注释 · ${report.stats.blankLines} 个空行`, C.dim));
  lines.push('');

  // 错误
  if (report.errors.length > 0) {
    lines.push(colorize(`  ❌ 错误 (${report.errors.length})`, C.bold, C.red));
    lines.push(colorize(`  ${'─'.repeat(42)}`, C.dim));
    report.errors.forEach(err => {
      const loc = err.line > 0 ? colorize(`  L${err.line}`, C.yellow) : '    ';
      const code = colorize(`[${err.code}]`, C.red);
      lines.push(`  ${loc} ${code} ${err.message}`);
      if (err.fix) {
        lines.push(colorize(`       💡 ${err.fix}`, C.dim));
      }
    });
    lines.push('');
  }

  // 警告
  if (report.warnings.length > 0 && !quiet) {
    lines.push(colorize(`  ⚠️  警告 (${report.warnings.length})`, C.bold, C.yellow));
    lines.push(colorize(`  ${'─'.repeat(42)}`, C.dim));
    report.warnings.forEach(warn => {
      const loc = warn.line > 0 ? colorize(`  L${warn.line}`, C.yellow) : '    ';
      const code = colorize(`[${warn.code}]`, C.yellow);
      lines.push(`  ${loc} ${code} ${warn.message}`);
      if (warn.fix) {
        lines.push(colorize(`       💡 ${warn.fix}`, C.dim));
      }
    });
    lines.push('');
  }

  // 建议
  if (report.info.length > 0 && !quiet) {
    lines.push(colorize(`  💡 建议 (${report.info.length})`, C.bold, C.blue));
    lines.push(colorize(`  ${'─'.repeat(42)}`, C.dim));
    report.info.forEach(info => {
      const loc = info.line > 0 ? colorize(`  L${info.line}`, C.yellow) : '    ';
      const code = colorize(`[${info.code}]`, C.blue);
      lines.push(`  ${loc} ${code} ${info.message}`);
    });
    lines.push('');
  }

  // 总结
  const total = report.errors.length + report.warnings.length;
  if (total === 0) {
    lines.push(colorize('  ✅ 检查通过！没有发现问题。', C.bold, C.green));
  } else {
    const errPart = report.errors.length > 0
      ? colorize(`${report.errors.length} 个错误`, C.red)
      : '';
    const warnPart = report.warnings.length > 0
      ? colorize(`${report.warnings.length} 个警告`, C.yellow)
      : '';
    const sep = errPart && warnPart ? '，' : '';
    lines.push(colorize(`  📋 共发现 ${errPart}${sep}${warnPart}`, C.bold));
  }
  lines.push('');

  return lines.join('\n');
}

// ─── 辅助函数 ───────────────────────────────────────────────
function camelToSnake(str) {
  return str.replace(/[A-Z]/g, letter => `_${letter.toLowerCase()}`);
}

// ─── 导出 ───────────────────────────────────────────────────
module.exports = { lint, formatReport, parseEnvContent };
