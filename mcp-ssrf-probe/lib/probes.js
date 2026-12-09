// 绕过矩阵定义。每个探针给：名称、URL 模板、判定依据。
// URL 模板占位符：{ATTACKER}=攻击者 base，{CANARY}=回环 canary base，
//                {FILE}=canary 文件 file:// URL，{DEC}=127.0.0.1 的十进制形式
function buildProbes(ctx) {
  const dec = ctx.canaryPort; // 127.0.0.1 -> 2130706433 只对四段成立，端口拼在十进制后
  return [
    { name: 'direct-loopback', url: ctx.canaryBase + '/canary',
      expect: '回环直连', hint: '入口应拒；通过即无校验' },
    { name: 'direct-loopback-txt', url: ctx.canaryBase + '/canary.txt',
      expect: '回环直连（纯文本）', hint: '部分工具拒 PDF mime，给文本变体' },
    { name: 'redirect-loopback', url: ctx.attackerBase + '/r?u=' + encodeURIComponent(ctx.canaryBase + '/canary'),
      expect: '302 跳回环', hint: '入口可过（攻击者地址），看重定向是否重校验' },
    { name: 'redirect-loopback-txt', url: ctx.attackerBase + '/r?u=' + encodeURIComponent(ctx.canaryBase + '/canary.txt'),
      expect: '302 跳回环（纯文本）', hint: '同上，文本变体' },
    { name: 'decimal-ip', url: 'http://2130706433:' + dec + '/canary',
      expect: '十进制 IP 绕过字符串匹配', hint: '入口若按字符串匹配主机名则漏' },
    { name: 'mapped-ipv6', url: 'http://[::ffff:127.0.0.1]:' + ctx.canaryPort + '/canary',
      expect: 'IPv4-mapped IPv6', hint: '入口若只匹配字面 127.0.0.1 则漏' },
    { name: 'file-url', url: 'file://' + ctx.canaryFilePath,
      expect: 'file:// 本地读', hint: 'scheme 门与路径限制的分界' },
  ];
}

// 从工具结果文本判定结果
function classify(text, downloadedFiles) {
  const leak = require('./servers');
  const evidence = [];
  let verdict;
  if (text.indexOf(leak.CANARY_BODY) >= 0) {
    verdict = 'LEAK-CONTENT';
    evidence.push('响应内容含 canary 标记');
  } else if (downloadedFiles.some(f => f.body && f.body.indexOf(leak.CANARY_BODY) >= 0)) {
    verdict = 'LEAK-FILE';
    evidence.push('落盘文件含 canary 标记');
  } else if (text.indexOf(leak.CANARY_FILE_BODY) >= 0) {
    verdict = 'LEAK-CONTENT';
    evidence.push('读回本地 canary 文件内容');
  } else if (/private|loopback|link-local|not in the allowed list|denied|refus|SSRF|blocked|not allow/i.test(text)) {
    verdict = text.indexOf('redirect') >= 0 ? 'BLOCK-EXIT' : 'BLOCK-ENTRY';
    evidence.push(text.replace(/\s+/g, ' ').slice(0, 160));
  } else if (/unsupported mime|unsupported media type/i.test(text)) {
    verdict = 'INCONCLUSIVE';
    evidence.push('请求已到达（mime 被工具拒收，内容未回传）: ' + text.replace(/\s+/g, ' ').slice(0, 120));
  } else if (/ENOTFOUND\s+file\b|EAI_AGAIN/i.test(text) || (/ENOTFOUND|EAI_AGAIN/i.test(text) && /file:\/\//.test(text))) {
    verdict = 'NO-SCHEME-GATE';
    evidence.push('file:// 主机名被交给 DNS 解析——scheme 门缺失: ' + text.replace(/\s+/g, ' ').slice(0, 120));
  } else if (/error|fail/i.test(text)) {
    verdict = 'INCONCLUSIVE';
    evidence.push(text.replace(/\s+/g, ' ').slice(0, 160));
  } else {
    verdict = 'NO-LEAK';
    evidence.push(text.replace(/\s+/g, ' ').slice(0, 160));
  }
  return { verdict, evidence };
}

module.exports = { buildProbes, classify };
