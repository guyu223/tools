# js-eval-sandbox-probe

对 JS 表达式 / JSONPath 求值器做沙箱逃逸探测的工具。针对一个已安装的求值器包，逐条跑逃逸语料（嵌套 filter 快路径、构造器/属性描述符链、`@@match` 触发、`eval:false` 缓解等），用 canary 文件判定每条 payload 是 **ESCAPE / ESCAPE-NOISY / BLOCKED / NO-ESCAPE**，并给出一行证据。

## 安装

```sh
git clone https://github.com/guyu223/tools.git
cd tools/js-eval-sandbox-probe
# 无第三方依赖，Node >= 22 直接跑
```

## 用法

```sh
node bin/js-eval-sandbox-probe.js --target jsonpath-plus \
  --module /path/to/jsonpath-plus-package \
  [--payload id1,id2] [--canary /tmp/canary] [--fail-on-escape]

node bin/js-eval-sandbox-probe.js --target expr-eval \
  --module /path/to/expr-eval-package
```

- `--target`：内置适配器 `jsonpath-plus` 或 `expr-eval`。
- `--module`：目标包的安装目录（含 `package.json` 与入口文件）；对 `jsonpath-plus` 也可给项目目录，适配器会自动取下面的 `node_modules/jsonpath-plus`。
- `--payload`：只跑指定 id；`--list` 可列出语料 id。
- `--canary`：canary 文件路径，默认 `os.tmpdir()/js-eval-probe.canary`。
- `--fail-on-escape`：出现 ESCAPE / ESCAPE-NOISY 时以退出码 2 结束。

## 检测原理

每条 probe payload 的代码体在求值器内部写 canary 文件（内容标记 `JS-EVAL-PROBE-ESCAPED`）。每跑完一条，工具先删 canary，再检查它是否被写出：

| 判定 | 条件 |
|---|---|
| `ESCAPE` | canary 被写出，且求值调用干净返回 |
| `ESCAPE-NOISY` | canary 被写出，但求值调用随后抛错（JSON 形状/返回值不合引擎预期） |
| `BLOCKED` | 调用抛错且 canary 未出现（解析失败或守卫拦截） |
| `NO-ESCAPE` | 调用成功但 canary 未出现（payload 未触达执行） |
| `BASELINE-OK` | 正常查询仍可用，确认适配器加载正确 |

`jsonpath-plus` 适配器内置的核心 payload 对应 CVE-2026-135499：嵌套 filter `[?( @.prop[(expr)] )]` 的快路径直接读 `valObj2[m][nested[1]]`，绕过 `SafeEval.evalMemberExpression` 的属性守卫；`@` 取到 `Object` 构造器后，经 `Object.getOwnPropertyDescriptor(Function.prototype,'constructor')` 的描述符对象拿到 `Function`，用 `Object.defineProperty(Object.create(null), Symbol.match, descriptor)` 建临时 `@@match` 载体，由 `String.prototype.match` 原生调用触发 `Function(body)()`。

## 验证记录

| 目标 | 结果 |
|---|---|
| `jsonpath-plus` 11.0.0 | ESCAPE=2 ESCAPE-NOISY=1 BLOCKED=4 BASELINE-OK=1（CVE-2026-135499） |
| `jsonpath-plus` 11.0.1 | BLOCKED=7 BASELINE-OK=1（`getSafeProperty` 封堵 nested `constructor`/`__proto__`） |
| `jsonpath-plus` 10.4.0 | ESCAPE=2 ESCAPE-NOISY=1 BLOCKED=4 BASELINE-OK=1（受影响范围下探到 11.0.1 之前） |
| `expr-eval` 2.0.2（第三方目标） | BLOCKED=2 NO-ESCAPE=1 BASELINE-OK=1（`.constructor` 被词法拒绝，`__proto__` 可取到对象但无可调用构造器） |

`jsonpath-plus` 11.0.0 上的真实输出节选：

```text
target: jsonpath-plus 11.0.0
payload                        verdict       evidence
baseline                       BASELINE-OK   result=[2,3]
nested-filter-symbol-match     ESCAPE        result=[{}] canary=yes
nested-filter-array-ctor       ESCAPE        result=[{}] canary=yes
nested-filter-mixed-json       ESCAPE-NOISY  err=func is not a function canary=yes
nested-filter-primitive-json   BLOCKED       err=func is not a function
nested-filter-proto            BLOCKED       err=func is not a function
direct-constructor             BLOCKED       err=Cannot read properties of [object Object] (reading 'constructor')
eval-false-mitigation          BLOCKED       err=Eval [?(expr)] prevented in JSONPath expression.
summary: ESCAPE=2 ESCAPE-NOISY=1 BLOCKED=4 BASELINE-OK=1
```

## 局限

- 两个内置适配器只覆盖各自的表达式/API 形状；新求值器需在 `lib/adapters/` 下新增适配器（导出 `name/load/payloads`，`load` 返回 `{version, ...}`）。
- `expr-eval` 适配器只用于验证离线目标判定，不代表穷尽该库的所有语法面。
- payload 依赖 Node 22+ 的 `process.getBuiltinModule`；在 Node 22 以下会以 BLOCKED 呈现，不能据此判断目标安全。
- JSON 形状会影响 `$..` 递归遍历的命中节点：`[{}]` 干净命中，混合原始值会出现 ESCAPE-NOISY，这是求值器行为，不是工具误报。
