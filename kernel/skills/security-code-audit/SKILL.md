---
name: 安全代码审计数据流
description: 以入口点、信任边界和 source-to-sink 数据流执行白盒漏洞审计
version: "1"
tags: [code-audit, source, sink, taint, cwe]
---

# 安全代码审计数据流

## 审计流程

1. 识别入口：路由、RPC/GraphQL resolver、消息消费者、任务、CLI、文件/模板/反序列化入口和配置加载。
2. 标记 source：path/query/header/cookie/body、上传内容、数据库不可信字段、第三方响应、环境和消息数据。
3. 追踪 transform：类型转换、拼接、规范化、解码、模板渲染、对象映射、缓存和跨函数传递。
4. 验证 sanitizer：是否适用于目标上下文，调用顺序是否正确，是否存在二次解码、不同 parser 或旁路分支。
5. 定位 sink：SQL/ORM raw query、命令执行、路径/文件、模板/HTML、URL fetch、反序列化、动态加载、鉴权决策、密钥/日志。
6. 检查信任边界：身份、角色、租户、对象所有权、状态机、后台任务和服务间调用。
7. 为每条 finding 保存文件行号、source、完整 trace、sink、前置条件、影响、反证、修复与针对性回归。

## 证据等级

- `confirmed`：完整 source-to-sink 路径，危险条件成立，净化无效或缺失，并有测试/代码证据。
- `suspected`：存在危险 sink 或不完整数据流，需要补调用方、配置或运行时证据。
- `manual_review`：只有模式命中、依赖推断或证据截断。
- `false_positive`：已证明不可控、正确净化、不可达或权限边界有效。

不要把代码风格、缺少注释或泛化最佳实践包装成漏洞。
