---
name: business-logic-testing
description: 授权业务逻辑专项：建立多步状态机，系统验证跳步、逆序、重放、金额数量边界和审批绕过；使用离线模型与持久化状态对照，不把 2xx 当成功。
mcps: [apitest]
---

# 业务逻辑与多步状态机

仅测试当前任务明确授权的业务、身份和可恢复测试对象。读接口也可能触发写；支付、退款、发货、外发通知、真实权益变动默认不执行，用沙箱或一次性对象。未知影响先暂缓。

## 建图 → 假设 → 实证

1. 正常走通一次：记录实际请求、对象归属、subject/role、前置条件和每步服务端持久状态。金额用最小货币单位整数，区分客户端显示、服务端账本、异步任务和最终权益。
2. `businessStateModel` 输入 `states`、`initialState`、`transitions:[{from,to,action,roles,repeatable?}]` 和可选 `boundaries:[{field,min,max}]`。返回有向图、最短正常路径、不可达状态和有上限的用例；这是离线计划，不是已测覆盖。
3. **跳步**：在缺少前置状态的独立对象上调用真实后续操作。**逆序**：核对真实撤销/返回入口，不能把正向请求改个名字。**重放**：重复同一幂等键/请求和换键分别验证，检查账本、库存、权益次数；状态仍为 paid 不证明没有重复扣款。
4. **边界**：一次只变一个字段，测试 min−1/min/min+1/max−1/max/max+1/0/−1；小数精度、折扣叠加、币种和总价由业务规则另建对照。不自动扩大数量或并发。**审批**：用已验证低权限身份测试同对象的自批、改审批人、缺审批直接终结，与独立审批身份对照。
5. 请求走 `auth_request`/`httpRaw` 的实际 schema；受控写须 `effect=controlled-write`、具体 basis、testObject、recovery、总 maxRequests，基线与每次读回也计预算。禁自动重试、跟跳或跨对象批量枚举。并发仅在另有授权和小预算时使用现有 `sendConcurrentRequests`。
6. 用独立只读请求读取变体前后状态，并在另一可比测试对象上走合法控制流。`validateBusinessTransition` 传 model/from/to/action/role/controlRole、before/after/controlBefore/controlAfter（state/objectRef/identityRef/evidenceRef/complete）、attemptRef/controlAttemptRef。六个证据引用必须不同；对象和身份引用不得放令牌。仅输出 supplied-evidence 候选，不能鉴真调用方证据或证明重放/金额漏洞。
7. 边界与重放需额外账本/数量/幂等语义证据；不能硬套状态迁移验证器。读回未完成、队列未知、观察截断、身份过期时标 UNTESTED，不作无漏洞结论。
8. 执行恢复并读回确认；记录恢复失败/未知。用 `record_fact`/`research_save_case` 保存脱敏原始请求、状态图、前后读回、正常对照和清理结果。`report_finding` 只登记候选，宿主独立复核后再确认。

## 离线回归

`node --test apitest/sources/selftest-business-state.mjs`，仅合成自有对象，无网络、无业务写。
