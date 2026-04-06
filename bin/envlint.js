#!/usr/bin/env node
'use strict';

const { lint, formatReport } = require('../src/index');

// ─── 参数解析 ────────────────────────────────────────────────
const args = process.argv.slice(2);

if (args.includes('--help') || args.includes('-h') || args.length === 0) {
  printHelp();
  process.exit(0);
}

if (args.includes('--version') || args.includes('-v')) {
  console.log('envlint v1.0.0');
  process.exit(0);
}

// 解析选项
const options = {
  file: null,
  compare: null,
  json: false,
  strict: false,
  fix: false,
  quiet: false,
};

let i = 0;
while (i < args.length) {
  const arg = args[i];
  if (arg === '--compare' || arg === '-c') {
    options.compare = args[++i];
  } else if (arg === '--json' || arg === '-j') {
    options.json = true;
  } else if (arg === '--strict' || arg === '-s') {
    options.strict = true;
  } else if (arg === '--fix') {
    options.fix = true;
  } else if (arg === '--quiet' || arg === '-q') {
    options.quiet = true;
  } else if (!arg.startsWith('-')) {
    options.file = arg;
  }
  i++;
}

// 支持 stdin 管道输入
if (!options.file && !process.stdin.isTTY) {
  // 从 stdin 读取
  let stdinData = '';
  process.stdin.setEncoding('utf-8');
  process.stdin.on('data', chunk => { stdinData += chunk; });
  process.stdin.on('end', () => {
    const tmpFile = require('path').join(require('os').tmpdir(), `envlint-stdin-${Date.now()}.env`);
    require('fs').writeFileSync(tmpFile, stdinData, 'utf-8');
    options.file = tmpFile;
    const report = lint(options);
    if (options.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatReport(report, options));
    }
    require('fs').unlinkSync(tmpFile);
    if (report.errors.length > 0) process.exit(1);
    else if (options.strict && report.warnings.length > 0) process.exit(1);
  });
  return;
}

if (!options.file) {
  console.error('❌ 请指定要检查的 .env 文件路径');
  console.error('   用法: envlint <.env文件> [选项]');
  console.error('   示例: envlint .env --compare .env.example');
  process.exit(1);
}

// 执行检查
const report = lint(options);

if (options.json) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(formatReport(report, options));
}

// 退出码：有错误时返回 1，仅有警告返回 0
if (report.errors.length > 0) {
  process.exit(1);
} else if (options.strict && report.warnings.length > 0) {
  process.exit(1);
}

// ─── 帮助信息 ────────────────────────────────────────────────
function printHelp() {
  console.log(`
🔍 envlint — Lint your .env files for security & best practices

用法:
  envlint <.env文件> [选项]

选项:
  -c, --compare <文件>   对比 .env.example，检查缺失的变量
  -j, --json             JSON 格式输出（适合 CI/CD）
  -s, --strict           严格模式：有警告也返回非零退出码
  -f, --fix              自动修复（去重、排序、移除空行）
  -q, --quiet            只显示错误，不显示警告
  -v, --version          显示版本号
  -h, --help             显示帮助信息

示例:
  envlint .env                         # 检查当前目录的 .env
  envlint .env --compare .env.example  # 对比示例文件找缺失变量
  envlint .env --json                  # JSON 输出
  envlint .env --strict                # 严格模式
  cat .env | envlint --json            # 从 stdin 读取

检查项:
  ✅ 重复键名
  ✅ 空值检测
  ✅ .gitignore 保护检查
  ✅ 敏感信息暴露（API密钥、密码模式）
  ✅ 格式验证（URL、邮箱、端口）
  ✅ 缺失变量对比
  ✅ 引号使用规范
  ✅ 注释风格检查
`);
}
