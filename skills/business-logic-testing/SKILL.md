---
name: business-logic-testing
description: 自有应用业务规则回归：审查多步状态机、审批和幂等性，比较脱敏夹具的持久状态和账本边界。
mcps: [apitest]
---

# 业务规则、不变量与状态机测试

适用两类授权场景：① 自有源码/开发者回归夹具的业务规则回归（不发目标请求，副作用用内存账本或替身）；② 授权测试环境下的业务不变量核验（先建业务模型与价值分诊，严格不改他人生产数据、不批量下单、不破坏业务）。

## 一、业务价值分诊（先判值不值得深挖）

1. **Tier 0（优先深挖，允许按旁路四象限切换验证）**：
   - 资金与账本：金额/单价/数量/折扣/税费/运费/汇率计算、退款与部分退款、提现与余额扣减；
   - 不可逆状态机与审批：草稿→待审→已审→已支付→已履约/已完成的状态跳步、逆序回退、多级审批绕过；
   - 租户与对象归属：跨租户/跨组织读写、水平越权（IDOR/BOLA）、功能级垂直越权（BFLA）；
   - 身份与凭证生命周期：密码重置、手机/邮箱换绑、OAuth/SSO 回调绑定、MFA 校验、会话并发与注销失效；
   - 一次性配额与并发：优惠券/兑换码核销、积分/签到/邀请奖励、库存锁扣。
2. **Tier 1（存在可观察差分信号时推进）**：个人资料修改、业务列表与导出、站内消息、常规配置项。
3. **Tier 2（一触即止，禁止消耗步数）**：公开只读接口、纯前端表单校验文案、无持久化副作用的 200 OK 空操作、常规限流提示。

## 二、主路被拦时的旁路四象限

针对 Tier 0 不变量，若主链路接口已做严密校验，禁止在同一参数上原地打转，按以下四维择优切换验证方向：
- **入口旁路**：同对象的批量接口、导出/下载/打印预览、导入覆盖、异步回调/Webhook、旧版本路径（`/v1` vs `/v2`）、移动端/管理端共享接口；
- **状态机旁路**：跳步直达终态、已完成回退草稿再修改关键字段、取消/退款与履约并发、已消费一次性凭证重放；
- **数据契约旁路**：Mass Assignment（补传响应里出现过的 `role/status/tenant_id/is_admin/discount/owner_id`）、数值边界（`0`、负数、大整数溢出、小数精度截断）、类型混淆（标量/数组/对象）、跨对象外键混绑；
- **身份与上下文旁路**：匿名空凭据对照、同级/低权多身份对照（优先用 `auth_diff_readonly` 自动化筛查只读 GET 与只读查询 POST JSON）、Header/Body 租户标识与令牌主体不一致。

## 三、独立读回证据门槛与硬止损

1. **写后独立读回**：任何宣称篡改金额、状态跳步、越权修改、审批绕过或并发重复扣减成立的结论，绝不能只凭写接口返回 HTTP 200 或 `{"code":0}` 判定；必须排除 200 软报错（`code!=0`、`success=false`、业务拒绝文案），并通过独立只读查询核对对象终态/账本余额/角色权限已真实发生越界持久化变化。
2. **单不变量 3 步止损**：同一业务不变量连续尝试 3 种正交机理均无持久化状态变化或新结构差异，立即用 `record_reflection(category="dead_end")` 记录 `failed_action`、`root_cause` 与 `next_strategy` 并转向下一未测高价值不变量；所有高价值不变量证伪后直接收尾，不硬凑低价值发现。

## 四、状态机模型与回归断言（APITest 工具）

1. 从应用状态机和业务规则记录允许的状态、前置条件、操作及角色。用 `businessStateModel` 输入 `states`、`initialState`、`transitions:[{from,to,action,roles,repeatable?}]` 和可选 `boundaries:[{field,min,max}]`。结果含最短正常路径、不可达状态、正向对照与整数范围断言；金额用最小货币单位，范围断言不代表业务覆盖。
2. 在开发者回归中断言状态机拒绝缺少前置条件或未声明的迁移，审批规则由服务端强制执行，非重复操作最多产生一次账本或库存效果，非法金额或数量不产生持久化影响。状态未变化不等于账本未变化；用独立记录核对副作用。
3. 用 `validateBusinessTransition` 复核已有夹具证据：提供 model/from/to/action/role/controlRole、before/after/controlBefore/controlAfter（state/objectRef/identityRef/evidenceRef/complete）、attemptRef/controlAttemptRef。六个证据引用必须不同；对照使用独立的可比对象。单独观察同一状态的幂等性及账本变化，不由这个迁移验证器代判。
4. 证据缺失、不完整或对照失败标 UNTESTED；只保存脱敏证据引用，不传凭证。CANDIDATE 仅表示证据与声明规则不一致，不能确认漏洞。

## 显式启用与回归

`mcps: [apitest]` 不授予权限。默认安装仅在管理员向指定角色启用技能，并显式允许 `mcp__apitest__businessStateModel` 和 `mcp__apitest__validateBusinessTransition` 后方可调用；如已有额外 APITest 允许名单，同步限于所需工具。

`node --test apitest/sources/selftest-business-state.mjs` 只使用合成数据。`selftest-catalog-parity.mjs` 验证 MCP 目录和显式允许/拒绝，不代替宿主角色绑定测试。
