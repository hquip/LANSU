---
name: sql-injection
reference_aliases:
  library: ../research-workflow/references/library
description: 分析当前授权任务中的 SQL 消费语义，设计正常对照、核对可重复业务差异，排除缓存、网络及普通报错，不以关键词或工具标签确认。
---

# sql-injection

先取得当前任务已有的实际请求/源码上下文和正常结果，改变一个输入位，保留身份、对象和业务约束；测试是否执行由当前范围与操作副作用决定。对照必须到达同一消费者，网络失败、参数拒绝、回显、长度和单次数据库报错只作线索。详见 library/skills/sql-injection/SKILL.md。旧 apitest/sqliAutoProbe 并未因资料导入自动可用，按实际启用的 HTTP/Capx/终端工具调用，不虚构探测。研究结果写 research_save_case、record_fact，确认走 report_finding 和 submit_finding_validation；不执行破坏性数据库写入，不用批量枚举代替语义验证。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀（读取用 `Skill(name=research-workflow, reference=references/library/rules/four-part-principle-template.md)`）：

1. **前置指纹 / 触发特征**：参数进入哪种 SQL 消费语义（WHERE/ORDER BY/LIMIT/IN/LIKE、ORM 拼接、原生 query）、数据库类型线索、是否可控且到达同一消费者。
2. **底层机理 / 缺陷根因**：输入在哪一跳脱离参数化进入 SQL 文本——字符串闭合、数值上下文、排序/列名白名单缺失、二阶写入后回读。
3. **基础验证构造与对照**：改一个输入位做布尔/错误/时间归因，正常/变体/恢复三份独立证据；用已知完整值自检取数器，排除缓存与单次报错，写后独立读回。
4. **常见拦截点与等价变形**：WAF/关键字过滤、参数类型校验；等价变形（大小写、注释、编码、等价函数、同义入口）只为穿过噪声做**语义验证**，不做批量拖库或破坏性写入。
