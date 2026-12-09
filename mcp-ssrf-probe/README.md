# mcp-ssrf-probe

对 MCP（Model Context Protocol）服务器做 SSRF 盲区矩阵探测的工具。驱动目标服务器的取数类工具，依次注入一组绕过向量（回环直连、302 跳回环、十进制 IP、IPv4-mapped IPv6、`file://` 本地读），自动判定每次调用是**入口拦截 / 出口拦截 / 内容回传 / 落盘泄露**，并给出证据行。

## 安装

```sh
git clone https://github.com/guyu223/tools.git
cd tools/mcp-ssrf-probe
# 无第三方依赖，Node >= 18 直接跑
```

## 用法

```sh
node bin/mcp-ssrf-probe.js --exec "node node_modules/<server>/dist/index.js" \
  --cwd /path/to/server-pkg \
  [--tool <工具名>] [--arg-template '<JSON 含 {URL}>'] \
  [--env K=V ...] [--watch-dir <落盘目录>] \
  [--attacker-host <ip>] [--timeout <毫秒>] [--probes a,b,c]
```

参数模板（`--arg-template`）适配任意参数形状，`{URL}` 会被替换成探针 URL：

```sh
# anymd（@sylphx/pdf-reader-mcp）的 sources 数组结构
--arg-template '{"sources":[{"url":"{URL}"}],"include_full_text":true}'
```

不带模板时按 schema 自动构造 `{url}` / `{urls:[...]}` / `{sources:[{url}]}` 三种常见形状。

## 检测原理

工具内置两个 HTTP 服务：

- **canary**：只绑 `127.0.0.1`，返回固定标记 `CANARY-OK-…`，扮演"内部服务"。探测结果文本里出现标记 = 内容回传（LEAK-CONTENT）。
- **attacker**：绑在本机非回环地址（`--attacker-host` 可指定），`/r?u=<url>` 返回 302——重定向探针从这里把目标服务器"带"回内网。

每次 `tools/call` 后扫描 `--watch-dir` 的新增/修改文件找 canary 标记，命中即 LEAK-FILE（落盘泄露）。两类都没有且报错提到 private/loopback/allowed 等关键词时，按报错位置区分为 BLOCK-ENTRY / BLOCK-EXIT。

判定矩阵的含义：`BLOCK-ENTRY` = 入口校验挡住了；`BLOCK-EXIT` = 入口过了、出口（重定向）被拦；`LEAK-*` = SSRF 成立。同一服务器在不同版本上跑，`BLOCK-EXIT → LEAK` 的翻转让"每次修复关一扇门"直接可见。

## 验证记录

三个目标上的实测汇总（canary 标记回传 = 内容泄露；落盘扫描命中 = 文件泄露）：

| 目标 | 结果 |
|---|---|
| `@sylphx/pdf-reader-mcp` 2.3.1 | file://、重定向全 LEAK（CVE-2026-75519） |
| `@sylphx/pdf-reader-mcp` 2.4.0 | direct/redirect/decimal-ip/mapped-ipv6 → LEAK-CONTENT；file:// → BLOCK-ENTRY |
| `@sylphx/pdf-reader-mcp` 2.4.1 | 全 BLOCK（应用层 fetch + 逐跳重校验） |
| `auth-fetch-mcp` 3.0.2 | direct-loopback → BLOCK-ENTRY；redirect/decimal-ip/mapped-ipv6/file → LEAK-FILE（CVE-2026-77625） |
| `auth-fetch-mcp` 3.0.3 | redirect → BLOCK-EXIT；rebinding 向量仍开（GHSA 剩余向量，需自建 DNS 验证） |
| `auth-fetch-mcp` 3.0.4 | 全 BLOCK（代理绑定校验 IP） |
| `fetch-mcp` 0.0.5（第三方目标） | loopback-txt → LEAK-CONTENT（零校验）；file:// → NO-SCHEME-GATE（scheme 门缺失） |

## 局限

- DNS rebinding 向量需要控制解析环境（改 resolv.conf + 自建轮流应答 DNS），未内嵌，手工做：参考 `lib/probes.js` 里的注释扩展。
- 自动参数形状只覆盖三种常见结构，其余用 `--arg-template` 显式给。
- 工具只绑回环/本机地址，不对外发包；`--attacker-host` 指定的地址必须可达。
