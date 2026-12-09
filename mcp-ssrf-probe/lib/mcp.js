// MCP stdio 客户端：spawn 服务器，initialize → tools/list → tools/call
// 所有原始响应按行回调，供上层做证据留存。
const { spawn } = require('child_process');

function connect(cmd, args, env, cwd, onLine) {
  const p = spawn(cmd, args, {
    cwd: cwd || process.cwd(),
    env: Object.assign({}, process.env, env || {}),
  });
  p.stderr.on('data', d => onLine && onLine('STDERR', d.toString()));
  const pending = new Map();
  let buf = '';
  p.stdout.on('data', d => {
    buf += d;
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      if (!line.trim()) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { onLine && onLine('RAW', line); continue; }
      if (msg.id !== undefined && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      } else if (onLine) {
        onLine('EVENT', line);
      }
    }
  });
  let nextId = 1;
  function call(method, params, timeoutMs) {
    const id = nextId++;
    return new Promise(resolve => {
      const t = setTimeout(() => {
        if (pending.has(id)) { pending.delete(id); resolve({ error: { code: 'client-timeout' } }); }
      }, timeoutMs || 30000);
      pending.set(id, msg => { clearTimeout(t); resolve(msg); });
      p.stdin.write(JSON.stringify(Object.assign({ jsonrpc: '2.0', id, method }, params ? { params } : {})) + '\n');
    });
  }
  function notify(method, params) {
    p.stdin.write(JSON.stringify(Object.assign({ jsonrpc: '2.0', method }, params ? { params } : {})) + '\n');
  }
  return { proc: p, call, notify };
}

async function listTools(mcp) {
  const init = await mcp.call('initialize', {
    protocolVersion: '2024-11-05',
    capabilities: {},
    clientInfo: { name: 'mcp-ssrf-probe', version: '1.0.0' },
  });
  mcp.notify('notifications/initialized');
  const serverInfo = (init.result && init.result.serverInfo) || {};
  const list = await mcp.call('tools/list', {});
  return { serverInfo, tools: (list.result && list.result.tools) || [] };
}

async function callTool(mcp, name, args, timeoutMs) {
  const r = await mcp.call('tools/call', { name, arguments: args }, timeoutMs);
  const result = (r.result && r.result.content) || [];
  return result.map(c => (typeof c.text === 'string' ? c.text : JSON.stringify(c))).join('\n');
}

module.exports = { connect, listTools, callTool };
