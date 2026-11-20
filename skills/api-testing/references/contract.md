# 自动探测与最小取证调用契约

**快捷路径（先走这条，不要因为契约文档就改去手搓脚本）：**
- `GET`/`HEAD`/`OPTIONS`：不必填 `execution`，直接调用 `httpRaw`/`fuzzApiEndpoints`/`idorProbe`/`authMatrixTest`/`probeEndpoints`。
- 已捕获的只读查询：优先复用 capx 原请求，变异单字段。
- `sqliAutoProbe`/`sqliProvePoc` 以及任何可能创建订单、发消息、改状态的非 GET 请求，仍须按下面声明 `execution`。

`sqliAutoProbe` 和 `sqliProvePoc` 的 SQL 探针不写数据库，但原 HTTP 请求可能新建订单、发送消息或改变状态。路径名称、HTTP 方法、只读 SQL 都不能独立证明没有业务副作用。`allowDestructive` 是保留兼容的旧参数，不能绕过下列声明。

在 `sqliAutoProbe.requests[]` 或 `sqliProvePoc.request` 中逐条填写 `execution`：

```json
{"effect":"query","basis":"正常界面调用此 POST 搜索接口；源码/受控观察表明重复请求只读取测试列表。"}
```

```json
{"effect":"controlled-write","basis":"隔离测试身份可重复创建可恢复的测试对象。","testObject":"自己创建的测试账号与测试对象集合","recovery":"保留创建 ID，按预算逐个清理，并重新查询确认恢复原状态。","maxRequests":8}
```

`effect=unknown` 对任何 HTTP 方法都暂缓。未声明的非 GET/HEAD/OPTIONS 请求默认暂缓；查询型 POST 提供具体 `basis` 后仍可执行。未声明的常规查询方法只为兼容已有调用，表示按 HTTP 方法选择的查询候选，实际业务效果仍需核实；路径出现状态改变线索时暂缓。受控写必须具备依据、受控对象、恢复计划和正整数预算，调用方执行恢复与终态核验，工具不代执行回滚。

预算包括基线、校准/探针、延时确认和取证。两个入口均不自动跟随重定向，307/308 保留原响应，不会在预算外重发业务写请求。取证入口总预算取 `requestBudget` 与 `execution.maxRequests` 的较小值。预算不足、基线被拒绝、位置处理失败、传输错误或截断会保留已发证据，并标明未完成。

工具提供观测，不代替漏洞判定：

| 入口 | 返回语义 |
|---|---|
| `sqliAutoProbe` | `CANDIDATE` 为配对差分/复现延时候选，`SIGNAL` 为错误或其他线索；两者均未确认 SQL 执行或漏洞。`NO_SIGNAL` 不证明无漏洞；`UNTESTED` 表示未完成。 |
| `sqliAutoProbe.summary` | `requestAttempts` 为 HTTP 尝试数；`positionsAttempted` 为已发基线位置；`positionsWithUsableBaseline` 为传输成功且未见明确拒绝/错误/截断的位置；`positionsTested` 只计完整探针序列。均不等于有效身份或完成业务验证。 |
| `sqliAutoProbe.positionResults` | 保存基线与变体请求、返回响应、阶段与路径段。`findings[].evidencePositionIndex` 引用对应记录。Cookie 基线保留原值；JSON 路径段保留原始点号、括号与数组索引。 |
| `authMatrixTest` | `identitiesWithTransport2xx` 只统计传输状态；业务拒绝与访问未知分别列出。相同响应哈希、公开/共享响应不能证明越权。 |
| `idorProbe` | `transport2xxValues`、`distinctTransport2xxBodyCount` 只统计响应；`businessDeniedValues` 是明确拒绝信号，`accessUnknownValues` 仍需核实对象归属与实际业务结果。没有自动可访问或越权结论。 |
| `sqliProvePoc` | `comparisonChannel` 为校准出的比较渠道，仍需独立核对 SQL 语义、身份与业务结果。`requestEvidence` 保存已发证据；样本读取启用时省略响应正文，避免绕过样本打码。样本硬顶 1 行 × 4 列。 |

旧输出 `injectable`/`suspect`/`INJECTABLE`/`SUSPECT` 改为 `candidate`/`signal`/`CANDIDATE`/`SIGNAL`；`identitiesWith2xx` 改为 `identitiesWithTransport2xx`；`accessible2xx`/`distinctBodyCount` 改为传输统计字段；`injectionConfirmedBy` 改为 `comparisonChannel`。依赖这些字段的调用应同步更新。

本机验证：`node selftest-sqli-business.mjs`、`node selftest-regressions.mjs`。新夹具仅访问 127.0.0.1、自有内存对象和合成响应，不验证真实目标或真实数据库漏洞。
