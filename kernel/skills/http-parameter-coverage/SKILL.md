---
name: HTTP 全报文参数覆盖
description: 对 HTTP 请求的所有可控面做结构化拆解和覆盖跟踪
version: "1"
tags: [pentest, http, parameters, coverage]
---

# HTTP 全报文参数覆盖

## 必须拆解的位置

- Path：每个路径段、扩展名、矩阵参数、编码和规范化差异。
- Query：重复键、空值、无等号参数、数组写法、嵌套对象、参数名本身、顺序和版本参数。
- Headers：Host、Authorization、自定义身份/租户/路由头、Content-Type、Origin、Referer、转发头和条件请求头。
- Cookies：每个 Cookie 独立建模，关注会话、CSRF、角色、租户和功能开关。
- Body：JSON、form、multipart、XML/GraphQL/文本；递归记录对象路径、数组索引、null/类型和重复字段。
- Multipart：普通字段、文件字段名、文件名、Content-Type、空文件、多文件和同名 part。
- 响应驱动字段：响应中的 ID、cursor、token、upload key、版本、状态值和下一步 URL，应回流到后续请求覆盖表。

## 测试矩阵

对每个参数记录：位置、类型、正常值、边界值、是否认证/敏感、数据来源、目标 sink/业务动作、已测 payload family、结果和证据 ID。

优先做单变量差分，不用一条大 payload 同时改变多个字段。重复键、数组和嵌套对象必须按服务端实际解析语义验证，不能只看客户端 JSON。

## 结论约束

参数名只能生成假设，不能证明漏洞。确认必须依赖响应差异、可控回显、服务端行为、受控 OOB/canary 或白盒 source-to-sink 路径。
