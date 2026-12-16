# tools

安全研究配套工具集合。每个子目录是一个独立工具，包含源码、README 和 LICENSE。

只在你拥有或已获得书面授权的系统上使用。

## 工具

- [obot-sentinel-probe](obot-sentinel-probe/) — Obot ≤ 0.28.1 把可变用户名 `anonymous` 当成未认证哨兵，导致普通用户的 API key 跳过 MCP server 的 ownership、vMCP profile 和 API key scope 检查。检测脚本。
- [sso-identity-lint](sso-identity-lint/) — 静态扫描 PHP SSO 登录插件里“外部认证成功 → 按用户名选站内账号 → `login(true)` 跳过站内密码”的三段式；AVideo 29.8.0 命中，29.9.0 不命中。
- [mcp-ssrf-probe](mcp-ssrf-probe/) — 驱动 MCP 服务器的取数类工具过一遍 SSRF 绕过矩阵（回环直连、302 跳回环、十进制 IP、IPv4-mapped IPv6、file://），自动判定 入口拦截/出口拦截/内容回传/落盘泄露；anyMd 2.4.0 与 auth-fetch-mcp 3.0.2 命中，2.4.1/3.0.4 不命中。
- [js-eval-sandbox-probe](js-eval-sandbox-probe/) — 对 JS 表达式/JSONPath 求值器跑沙箱逃逸语料（嵌套 filter 快路径、构造器/属性描述符链、@@match 触发、eval:false 缓解），输出 ESCAPE/ESCAPE-NOISY/BLOCKED/NO-ESCAPE 矩阵；jsonpath-plus 11.0.0 与 10.4.0 命中，11.0.1 全阻断，expr-eval 2.0.2 验证离线判定。

## 实验室

- [labs/avideo-wp-sso](labs/avideo-wp-sso/) — CVE-2026-145051 一键复现环境：AVideo 29.8.0/29.9.0 + WordPress + MariaDB。
