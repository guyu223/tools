# tools

安全研究配套工具集合。每个子目录是一个独立工具，包含源码、README 和 LICENSE。

只在你拥有或已获得书面授权的系统上使用。

## 工具

- [obot-sentinel-probe](obot-sentinel-probe/) — Obot ≤ 0.28.1 把可变用户名 `anonymous` 当成未认证哨兵，导致普通用户的 API key 跳过 MCP server 的 ownership、vMCP profile 和 API key scope 检查。检测脚本。

各子目录的 LICENSE 为准。
- [gvs-manifest-audit](gvs-manifest-audit/) — pnpm 12.0.0–12.9.1 全局虚拟存储把依赖 manifest 的 version 原样拼进槽位路径；扫描 tarball、目录和锁文件，模拟 `..` 与 Windows 盘符逃逸。检测脚本。
