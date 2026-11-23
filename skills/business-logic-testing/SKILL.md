---
name: business-logic-testing
description: 自有应用业务规则回归：审查多步状态机、审批和幂等性，比较脱敏夹具的持久状态和账本边界。
mcps: [apitest]
---

# 业务规则与状态机回归

只审查自有源码、开发者回归夹具或已采集且脱敏的证据。工具不生成或执行目标请求；支付、退款、发货等副作用在回归测试中用内存账本或替身处理。

## 模型与断言

1. 从应用状态机和业务规则记录允许的状态、前置条件、操作及角色。用 `businessStateModel` 输入 `states`、`initialState`、`transitions:[{from,to,action,roles,repeatable?}]` 和可选 `boundaries:[{field,min,max}]`。结果含最短正常路径、不可达状态、正向对照与整数范围断言；金额用最小货币单位，范围断言不代表业务覆盖。
2. 在开发者回归中断言状态机拒绝缺少前置条件或未声明的迁移，审批规则由服务端强制执行，非重复操作最多产生一次账本或库存效果，非法金额或数量不产生持久化影响。状态未变化不等于账本未变化；用独立记录核对副作用。
3. 用 `validateBusinessTransition` 复核已有夹具证据：提供 model/from/to/action/role/controlRole、before/after/controlBefore/controlAfter（state/objectRef/identityRef/evidenceRef/complete）、attemptRef/controlAttemptRef。六个证据引用必须不同；对照使用独立的可比对象。单独观察同一状态的幂等性及账本变化，不由这个迁移验证器代判。
4. 证据缺失、不完整或对照失败标 UNTESTED；只保存脱敏证据引用，不传凭证。CANDIDATE 仅表示证据与声明规则不一致，不能确认漏洞。

## 显式启用与回归

`mcps: [apitest]` 不授予权限。默认安装仅在管理员向指定角色启用技能，并显式允许 `mcp__apitest__businessStateModel` 和 `mcp__apitest__validateBusinessTransition` 后方可调用；如已有额外 APITest 允许名单，同步限于所需工具。

`node --test apitest/sources/selftest-business-state.mjs` 只使用合成数据。`selftest-catalog-parity.mjs` 验证 MCP 目录和显式允许/拒绝，不代替宿主角色绑定测试。
