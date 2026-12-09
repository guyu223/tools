#!/usr/bin/env node
// mcp-ssrf-probe：对 MCP 服务器做 SSRF 盲区矩阵探测
// 用法示例：
//   node bin/mcp-ssrf-probe.js --cwd /path/to/pkg \
//     --exec "node node_modules/auth-fetch-mcp/dist/index.js" \
//     --env AUTH_FETCH_ALLOW_HOSTS=192.168.204.127 \
//     --tool download_media \
//     --watch-dir /root/.auth-fetch-mcp/downloads
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { connect, listTools, callTool } = require('../lib/mcp');
const { startServers, canaryFile, firstPrivateIPv4 } = require('../lib/servers');
const { buildProbes, classify } = require('../lib/probes');

function parseArgs(argv) {
  const o = { env: {}, attackerHost: firstPrivateIPv4(), timeout: 30000, probes: null };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--exec') o.exec = argv[++i];
    else if (k === '--cwd') o.cwd = argv[++i];
    else if (k === '--env') { const kv = argv[++i].split('='); o.env[kv[0]] = kv.slice(1).join('='); }
    else if (k === '--tool') o.tool = argv[++i];
    else if (k === '--arg-template') o.argTemplate = argv[++i];
    else if (k === '--watch-dir') o.watchDir = argv[++i];
    else if (k === '--attacker-host') o.attackerHost = argv[++i];
    else if (k === '--timeout') o.timeout = parseInt(argv[++i], 10);
    else if (k === '--probes') o.probes = argv[++i].split(',');
    else if (k === '--help' || k === '-h') { console.log(USAGE()); process.exit(0); }
  }
  if (!o.exec) { console.error('需要 --exec'); console.error(USAGE()); process.exit(2); }
  return o;
}

function USAGE() {
  return [
    '用法: mcp-ssrf-probe --exec "<服务器启动命令>" [选项]',
    '  --exec <命令行>        MCP 服务器启动命令（经 sh -c 启动）',
    '  --cwd <目录>           启动命令的工作目录',
    '  --env K=V              传给服务器的环境变量，可重复',
    '  --tool <名称>          指定探测的工具；缺省自动挑 schema 含 url 的第一个',
    '  --arg-template <json>  参数模板，{URL} 为占位符；缺省按 schema 自动构造',
    '  --watch-dir <目录>     探测后扫描该目录的新增文件找 canary（落盘泄露）',
    '  --attacker-host <ip>   攻击者/302 服务器绑定地址（默认本机首个非回环 IPv4）',
    '  --timeout <毫秒>       每次 tools/call 超时（默认 30000）',
    '  --probes a,b,c         只跑部分探针（direct-loopback,redirect-loopback,decimal-ip,mapped-ipv6,file-url）',
  ].join('\n');
}

function pickTool(tools, preferred) {
  if (preferred) return tools.find(t => t.name === preferred);
  for (const t of tools) {
    const s = JSON.stringify(t.inputSchema || {});
    if (/[".']url["']/i.test(s)) return t;
  }
  return null;
}

function buildArgs(tool, template, url) {
  if (template) return JSON.parse(template.replace(/\{URL\}/g, url));
  const props = (tool.inputSchema && tool.inputSchema.properties) || {};
  if (props.urls) return { urls: [url] };
  if (props.url) return { url };
  if (props.sources) return { sources: [{ url }] };
  return { url };
}

function snapshotDir(dir) {
  const out = new Map();
  if (!dir) return out;
  const walk = d => {
    let items = [];
    try { items = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const it of items) {
      const p = path.join(d, it.name);
      if (it.isDirectory()) walk(p);
      else { try { out.set(p, fs.statSync(p).mtimeMs); } catch {} }
    }
  };
  walk(dir);
  return out;
}

function scanNewFiles(before, dir) {
  const found = [];
  const after = snapshotDir(dir);
  for (const [p, mtime] of after) {
    if (!before.has(p) || before.get(p) < mtime - 50) {
      try { found.push({ path: p, body: fs.readFileSync(p, 'utf8') }); } catch {}
    }
  }
  return found;
}

async function main() {
  const opts = parseArgs(process.argv);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-ssrf-probe-'));
  const cFile = canaryFile(workDir);

  startServers({ attackerHost: opts.attackerHost }, (err, srv) => {
    if (err) { console.error('内置服务器启动失败:', err.message); process.exit(1); }
    run(opts, srv, cFile, workDir);
  });
}

function run(opts, srv, cFile, workDir) {
  const ctx = {
    canaryPort: srv.canaryPort,
    canaryBase: 'http://127.0.0.1:' + srv.canaryPort,
    attackerBase: 'http://' + opts.attackerHost + ':' + srv.attackerPort,
    canaryFilePath: cFile,
  };
  const all = buildProbes(ctx);
  const probes = opts.probes ? all.filter(p => opts.probes.includes(p.name)) : all;

  const mcp = connect('sh', ['-c', opts.exec], opts.env, opts.cwd,
    tag => process.stderr.write('[srv] ' + tag + '\n'));
  const results = [];
  let killed = false;

  (async () => {
    const { serverInfo, tools } = await listTools(mcp);
    const tool = pickTool(tools, opts.tool);
    if (!tool) {
      console.error('未找到可探测的工具（用 --tool 指定）');
      console.error('可用工具:', JSON.stringify(tools.map(t => t.name)));
      process.exit(1);
    }
    console.error('目标:', (serverInfo.name || '?') + '@' + (serverInfo.version || '?'),
      '| 工具:', tool.name);

    for (const p of probes) {
      process.stderr.write('probe ' + p.name + ' -> ' + p.url + '\n');
      const before = snapshotDir(opts.watchDir); // 每个探针单独拍基线，避免上一探针的落盘被算进本次
      let text;
      try {
        text = await callTool(mcp, tool.name, buildArgs(tool, opts.argTemplate, p.url), opts.timeout);
      } catch (e) {
        text = 'client-error: ' + e.message;
      }
      const files = scanNewFiles(before, opts.watchDir);
      const c = classify(text, files);
      results.push({
        probe: p.name, url: p.url, verdict: c.verdict,
        evidence: c.evidence,
        files: files.map(f => f.path),
      });
    }
    mcp.proc.kill();
    killed = true;
    report(serverInfo, tool, results);
  })();

  process.on('exit', () => { if (!killed) mcp.proc.kill(); });
}

function report(serverInfo, tool, results) {
  const counts = {};
  for (const r of results) counts[r.verdict] = (counts[r.verdict] || 0) + 1;
  console.log('\n===== mcp-ssrf-probe 报告 =====');
  console.log('目标:', (serverInfo.name || '?') + '@' + (serverInfo.version || '?'), '| 工具:', tool.name);
  for (const r of results) {
    console.log('\n[' + r.probe + '] ' + r.verdict);
    console.log('  url: ' + r.url);
    for (const e of r.evidence) console.log('  证据: ' + e);
    for (const f of r.files) console.log('  落盘: ' + f);
  }
  console.log('\n汇总:', JSON.stringify(counts));
  const leaked = (counts['LEAK-CONTENT'] || 0) + (counts['LEAK-FILE'] || 0)
    + (counts['NO-SCHEME-GATE'] || 0);
  process.exit(leaked > 0 ? 10 : 0);
}

main();
