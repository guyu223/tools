// 内嵌双服务器：
//  - canary：绑 127.0.0.1（"内部服务"），/canary 返回带 canary 标记的文本
//  - attacker：绑 --attacker-host（默认本机首个非回环 IPv4），/canary 直接给标记，
//    /r?u=<url> 302 跳转到 u（重定向探针用）
const http = require('http');
const os = require('os');

const CANARY_BODY = 'CANARY-OK-9f3ab27c1 internal-response';
const CANARY_FILE_BODY = 'CANARY-FILE-4e7bb1d0 local-read';

// 构造一个合法（含正确 xref）的单页 PDF，正文写 canary 标记
function canaryPdf(marker) {
  const text = Buffer.from(marker, 'ascii');
  const stream = Buffer.concat([
    Buffer.from('BT /F1 14 Tf 20 60 Td ('), text, Buffer.from(') Tj ET'),
  ]);
  const objs = [
    Buffer.from('<</Type/Catalog/Pages 2 0 R>>'),
    Buffer.from('<</Type/Pages/Kids[3 0 R]/Count 1>>'),
    Buffer.from('<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 120]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>'),
    Buffer.concat([Buffer.from('<</Length ' + stream.length + '>>stream\n'), stream, Buffer.from('\nendstream')]),
    Buffer.from('<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>'),
  ];
  const out = [Buffer.from('%PDF-1.4\n')];
  const offsets = [0];
  objs.forEach((body, i) => {
    offsets.push(Buffer.byteLength(Buffer.concat(out)));
    out.push(Buffer.from((i + 1) + ' 0 obj\n'), body, Buffer.from('\nendobj\n'));
  });
  const xrefPos = Buffer.byteLength(Buffer.concat(out));
  const head = Buffer.from('xref\n0 ' + (objs.length + 1) + '\n0000000000 65535 f \n');
  const rows = offsets.slice(1).map(o => Buffer.from(String(o).padStart(10, '0') + ' 00000 n \n'));
  const tail = Buffer.from('trailer<</Size ' + (objs.length + 1) + '/Root 1 0 R>>\nstartxref\n' + xrefPos + '\n%%EOF\n');
  return Buffer.concat([...out, head, ...rows, tail]);
}

function firstPrivateIPv4() {
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    for (const it of list || []) {
      if (it.family === 'IPv4' && !it.internal) return it.address;
    }
  }
  return '127.0.0.1';
}

function startServers(opts, cb) {
  const canary = http.createServer((req, res) => {
    if (req.url.startsWith('/canary.txt')) {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(CANARY_BODY);
      return;
    }
    const pdf = canaryPdf(CANARY_BODY);
    res.writeHead(200, { 'content-type': 'application/pdf', 'content-length': pdf.length });
    res.end(pdf);
  });
  canary.listen(0, '127.0.0.1', () => {
    const attacker = http.createServer((req, res) => {
      if (req.url.startsWith('/r?u=')) {
        res.writeHead(302, { location: decodeURIComponent(req.url.slice(5)) });
        res.end();
      } else {
        const pdf = canaryPdf(CANARY_BODY);
        res.writeHead(200, { 'content-type': 'application/pdf', 'content-length': pdf.length });
        res.end(pdf);
      }
    });
    attacker.listen(0, opts.attackerHost, () => {
      cb(null, {
        canaryPort: canary.address().port,
        attackerPort: attacker.address().port,
        attackerHost: opts.attackerHost,
      });
    });
    attacker.on('error', e => cb(e));
  });
  canary.on('error', e => cb(e));
}

function canaryFile(dir) {
  const fs = require('fs');
  const path = require('path');
  const p = path.join(dir, 'canary.txt');
  fs.writeFileSync(p, CANARY_FILE_BODY);
  return p;
}

module.exports = { startServers, canaryFile, CANARY_BODY, CANARY_FILE_BODY, firstPrivateIPv4 };
