# obot-sentinel-probe

检测 Obot（≤ 0.28.1）是否把可变的用户名 `anonymous` 当成未认证哨兵，导致普通用户的 API key 跳过 MCP server 的 ownership、vMCP profile 和 API key scope 检查。

只用于你拥有或已获得书面授权的 Obot 部署。不要对第三方系统运行。

## 背景

Obot 的 `checkMCPID` 在 0.28.1 及更早版本里用：

```go
user.GetName() == "anonymous" && strings.HasPrefix(req.URL.Path, "/mcp-connect")
```

判断“未认证放行”。用户名可以经 `PATCH /api/me` 自助修改，而 API key 认证器每次请求都从 `users.username` 取主体名。于是：

1. 普通用户把自己的用户名改成 `anonymous`；
2. 同一把 API key 的下一次请求就带着 `Name=anonymous`；
3. `checkMCPID` 早退，跳过 `checkMCPIDAccess`。

0.28.2 把判断改成 `slices.Contains(user.GetGroups(), UnauthenticatedGroup)`，并删除了 `UpdateUser` 里写用户名的代码。

## 安装

只需要 Python 3.10+ 标准库：

```bash
git clone https://github.com/guyu223/tools.git
cd tools/obot-sentinel-probe
python3 --version
```

## 用法

准备一个低权限 Obot 账号、一个属于该账号的 API key，以及一个该 key **没有** scope 的目标 MCP ID（vMCP、vMCP instance 或 server ID）。

Local auth：

```bash
python3 obot_sentinel_probe.py \
  --base http://127.0.0.1:8080 \
  --email user@example.com \
  --password '...' \
  --api-key ok1-... \
  --target <mcp-id-the-key-cannot-access>
```

OIDC / 外部 IdP：

```bash
python3 obot_sentinel_probe.py \
  --base https://obot.example.com \
  --cookie '<obot_access_token>' \
  --api-key ok1-... \
  --target <mcp-id-the-key-cannot-access>
```

输出：

```text
user: 2 user@example.com
before rename: HTTP 403 forbidden
rename -> anonymous HTTP 200
after rename:  HTTP 200 {"jsonrpc":"2.0","id":1,"result":{...}}
restore 'user@example.com' HTTP 200
VERDICT: BYPASS
```

退出码：`0` 命中，`2` 未命中，`3` 环境/登录失败。

## 检测原理

1. `PATCH /api/me {"username":"anonymous"}` 是 Obot 的自助改名接口。
2. API key 认证器在每次请求里从 `users.username` 取主体名；改名后不需要重新签发 key。
3. `checkMCPID` 在 `Name == "anonymous"` 且路径以 `/mcp-connect` 开头时直接 allow。
4. 脚本先用同一个 key 访问目标（应为 401/403），改名后再访问一次；从 403 变 200 即为命中。

## 边界

- 目标必须是 key 无权访问的 MCP ID；如果 key 本来就有权访问，前后都是 200，不算命中。
- 用户名 `anonymous` 必须未被占用，且大小写/空格必须精确匹配。
- 会话 cookie 路径会在下一次请求把用户名回写成认证提供方给的 `preferred_username`；工具用 API key 探测，避开这个回写。
- 修复版（0.28.2+）按 `UnauthenticatedGroup` 判断，API key 属于已认证组，前后都应是 403。
- 工具只验证 Obot 的这条 sentinel-name 路径，不是通用 MCP 扫描器。

## 验证

在实验环境里验证过：

- Obot 0.28.1：`VERDICT: BYPASS`，退出码 0。
- Obot 0.28.2：`VERDICT: not observed`，退出码 2。
- 另一套 0.28.1 部署（不同 SQLite、用户和 key）：`VERDICT: BYPASS`，退出码 0。

## License

MIT，见 `LICENSE`。
