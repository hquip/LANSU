---
name: sql-injection
reference_aliases:
  library: ../research-workflow/references/library
description: 分析当前授权任务中的 SQL 消费语义，设计正常对照、核对可重复业务差异，排除缓存、网络及普通报错，不以关键词或工具标签确认。
---

# sql-injection

先取得当前任务已有的实际请求/源码上下文和正常结果，改变一个输入位，保留身份、对象和业务约束；测试是否执行由当前范围与操作副作用决定。对照必须到达同一消费者，网络失败、参数拒绝、回显、长度和单次数据库报错只作线索。详见 library/skills/sql-injection/SKILL.md。旧 apitest/sqliAutoProbe 并未因资料导入自动可用，按实际启用的 HTTP/Capx/终端工具调用，不虚构探测。研究结果写 research_save_case、record_fact，确认走 report_finding 和 submit_finding_validation；不执行破坏性数据库写入，不用批量枚举代替语义验证。
