# tools

安全研究配套工具集合。每个子目录是一个独立工具，包含源码、README 和 LICENSE。

只在你拥有或已获得书面授权的系统上使用。

## 工具

- [obot-sentinel-probe](obot-sentinel-probe/) — Obot ≤ 0.28.1 把可变用户名 `anonymous` 当成未认证哨兵，导致普通用户的 API key 跳过 MCP server 的 ownership、vMCP profile 和 API key scope 检查。检测脚本。
- [sso-identity-lint](sso-identity-lint/) — 静态扫描 PHP SSO 登录插件里“外部认证成功 → 按用户名选站内账号 → `login(true)` 跳过站内密码”的三段式；AVideo 29.8.0 命中，29.9.0 不命中。

## 实验室

- [labs/avideo-wp-sso](labs/avideo-wp-sso/) — CVE-2026-145051 一键复现环境：AVideo 29.8.0/29.9.0 + WordPress + MariaDB。
