# tools

安全研究配套工具集合。每个子目录是一个独立工具，包含源码、README 和 LICENSE。

只在你拥有或已获得书面授权的系统上使用。

## 工具

- [obot-sentinel-probe](obot-sentinel-probe/) — Obot ≤ 0.28.1 把可变用户名 `anonymous` 当成未认证哨兵，导致普通用户的 API key 跳过 MCP server 的 ownership、vMCP profile 和 API key scope 检查。检测脚本。
- [tlschain-forge](tlschain-forge/) — Mongoose 7.17–7.23 内置 TLS 把 issuer 公钥解析失败的 `-1` 当成验签通过（CVE-2026-141471）。构造伪造链，探测 TLS 客户端的证书链校验。

各子目录的 LICENSE 为准。
