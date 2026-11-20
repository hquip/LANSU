> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 开源框架 / 开源系统 nday 测试手册（识别 → 拉源码定位 → 已知面无害验证）

组件研究统一接 [component-vulnerability-analysis](../../component-vulnerability-analysis/SKILL.md)：上游源码/tag仅提供候选，部署二开、回补、配置与调用可达性分别核；也分析无CVE的包装器、插件和业务集成缺陷，本篇作为开源框架的具体资料入口。

开源框架和商业中间件是**两套打法**：中间件靠「指纹→CVE 编号」黑盒比对（那套在 `component-nday-test.md`）；开源框架**源码全在 GitHub**，能直接 `git checkout` 到目标版本做白盒定位——固定路由、固定 mapper SQL、固定鉴权配置一览无余，比黑盒强得多。遇到二开若依/JeecgBoot等时，先用源码缩小候选并比对部署身份；logo、指纹和上游tag不证明目标保留历史缺陷。

**指纹是适用性调查的起点。** 按版本、二开部署、配置、实际消费者与完整校验链提出具体假设，再选择能改变判断的观察；源码中的固定路径不是必须执行的清单，缺条件保留 `pending/blocked`，不要求整条链拆完。

## 0. 红线（先看，翻车率最高）

- 只证**存在**，不落地破坏。定时任务 RCE / 反序列化 / SSTI 只发**探测型** payload（DNSlog 带外 / `${233*233}` 回显 / 读 `/etc/passwd`），**禁发直接 spawn 进程的 gadget**——若依定时任务、jimureport SSTI 一发 exec 就起进程甚至打挂 JVM。
- 网上若依/Jeecg 的 POC 大多是 **getshell / 加管理员 / 落 webshell 版**——**必须改成无害探针再发**：定时任务填 DNSlog 类而非 `calc`/`bash`；jimureport 用 `${233*233}` 回显而非 `Runtime.exec`；未授权注册接口只验证「可达 + 回 200」，**不真建管理员**。
- 禁 webshell 落地、禁 `drop`/`truncate`/`delete`、禁改/删他人数据、内网横移即停、禁 DoS。
- **默认口令/弱口令不是默认步骤。** 按 `rules/src-value-hunting.md` §1.0，线上猜测仅在当前项目授权及 SRC 规则明确允许该方式，并具备受控测试账号、频率与总量预算、停止条件时安排；规则禁止则不做，已有明确许可可复用。遇限流/锁定或达到预算即停，不换 IP/账号规避。401→200 或截图不证明认证成功/接管；结合可核受控身份、受保护能力与正常/拒绝对照判断。缺条件保留具体 `pending/blocked`，继续独立分支。
- 后台的定时任务、生成器等按实际副作用区分读写；“无害探针”不代表只读或已获授权。写前核受控对象、原状态与恢复条件，核终态并恢复；正常管理员功能不写成越权，受控证据足够即停。
- 与 `rules` 冲突以 rules 为准；报告版式认 `vuln-report-format.md`，本篇不定级。

## 1. 开源框架的独特打法（vs 商业组件）

| 维度 | 商业中间件（component-nday） | 开源框架（本篇） |
|---|---|---|
| 源码 | 闭源，靠指纹猜版本 | **GitHub 全公开**，可 clone→checkout tag 精确白盒 |
| 攻击面来源 | 已披露 CVE 编号 | 源码里的**固定路由 + 默认配置 + mapper SQL**，编号常没有也能挖 |
| 默认配置 | 各家不同 | **写死在 application.yml / *Config.java**，直接查默认 key/口令/开关 |
| 二开影响 | 少见二开 | 二开需核路由、中间件/方法级校验、依赖、构建与配置；diff定位候选，不直接证明线上影响 |

**核心动作**：指纹及版本线索 → 定位官方仓对应 revision → 调查 ①鉴权白名单（Shiro `anon` / Security `permitAll`）②默认密钥/口令配置 ③mapper 里 `${}` 拼接 SQL ④生成器/定时任务/上传/下载消费者 → 核当前部署等价性与完整校验 → 按具体假设、授权和受控条件选择观察。源码中有路径、默认值或历史缺陷不自动触发线上尝试。

## 2. 拿指纹（认出是哪个框架）

- **若依 RuoYi**：登录页/版权含 `RuoYi`/`若依`；`/druid/`（默认集成 Druid）；`/prod-api/`、`/dev-api/`（Vue 前后分离代理前缀）；`/captchaImage`、`/getInfo`、`/getRouters`；固定路由前缀 `/system/`、`/monitor/`、`/tool/`；favicon/EHole 指纹「若依」；Cookie `JSESSIONID`+`rememberMe`（单体 Shiro）或 `Authorization: Bearer`（Vue）。
- **JeecgBoot**：`/jeecg-boot/` 前缀；登录页 `JeecgBoot`；`/jmreport/`（积木报表 jimureport）；`/sys/common/`。
- **xxl-job**：`/xxl-job-admin`、`/xxl-job-admin/toLogin`；登录页 `XXL-JOB`；执行器端口 `:9999`。
- **通用**：`/swagger-ui.html`、`/v2/api-docs`、`/doc.html`（knife4j）暴露即接口全枚举；`git clone` 后 `favicon.ico` hash 比对官方。

## 3. 若依 RuoYi 全系（按部署与消费者选择候选）

### 3.1 四种形态先认清

| 形态 | 特征 | 鉴权栈 |
|---|---|---|
| RuoYi 单体 | Thymeleaf 模板，`ruoyi-admin` | **Shiro**（`rememberMe`） |
| RuoYi-Vue | `/prod-api` 前缀，前后分离 | Spring Security + **JWT** |
| RuoYi-Cloud | 微服务，`/actuator`、Nacos、Gateway | Gateway 鉴权 + JWT |
| RuoYi-Vue-Plus | 多租户，Sa-Token | Sa-Token + Redis |

### 3.2 攻击面清单（Vue 版接口都带 `/prod-api` 前缀）

1. **默认配置线索**：上游示例 `admin/admin123`、`ry/admin123` 不证明目标采纳；线上猜测先满足 §0 门槛。判断认证结果须有可核身份、受保护能力与正常/拒绝对照，HTTP 状态变化不足以确认。
2. **Druid 未授权监控** `/druid/index.html`（或 `/druid/login.html`，上游默认值 `ruoyi/123456` 的线上猜测同样受 §0 约束）：
   - SQL 监控 → 看执行过的 SQL（含参数，常带手机/身份证）；
   - **Session 监控** → 拿到别人 `JSESSIONID`/用户名 → 越权登录（**只读证明存在，不真劫持他人会话**）；
   - URI 监控 → 为已有请求提供路由线索；200 监控页只说明可达，核实际非公开数据、应有权限和正常/拒绝对照才判断未授权，不据此批量枚举接口。
3. **代码生成器 `/tool/gen`（源码 + 库结构泄露）**：
   - `/tool/gen/list`、`/tool/gen/db/list` → 列**全部数据库表**；
   - `/tool/gen/preview/{tableId}`、`/tool/gen/genCode/{tableName}` → 预览/下载生成的 CRUD **源码**（含表结构、字段、mapper SQL）。
   - 若 Shiro/Security 错配放行 → **未授权**读库结构+源码。报告一「genCode 源码泄露证明 pwd 无加密」即此。
4. **Shiro `anon` 放行未授权接口**：`ShiroConfig` 的 `filterChainDefinitionMap` 里配 `anon` 的路径未授权。二开常把业务接口错放进 anon（如 `/business/**`）→ `/business/xxx/list` 不登录列数据。**报告一 949 明文口令即此**：`/system/user/list` 一类被放行 → 未授权列全部账户，且回包 `password` 字段明文/弱哈希。
5. **定时任务 `/monitor/job`（sys_job.invokeTarget）**：`invokeTarget` 可涉及 Bean 方法/类名反射调用；历史版本的黑名单、依赖与调用路径作为源码研究线索，须核当前部署和预期执行权限。已有合法后台身份或明确的权限边界线索时，再按受控写操作条件选择对应观察（参考 `jndi-injection-test.md` / `deserialization-test.md`）。DNS 解析只证明对应外联行为，正常授权任务不自动等于 RCE；缺后台身份或恢复条件只阻断依赖分支，不用默认口令猜测解除阻塞。
6. **任意文件下载/穿越** `/common/download/resource?resource=`：`resource=/profile/../../../../etc/passwd`（或 `%2e%2e%2f`）→ 读任意文件。无害只读 `passwd`/`application.yml`（捞 DB 账密/JWT secret/Druid 口令）。
7. **SQL 注入**（若依招牌两处）：
   - **数据权限注入** `params[dataScope]`：`@DataScope` 注解把该参拼进 `WHERE`。`/system/role/list`、`/system/user/list`、`/system/dept/list` 等 POST 带 `params[dataScope]=xxx` → 布尔/延时注入。
   - **排序注入** `orderByColumn` + `isAsc`：`ORDER BY` 后拼列名，`orderByColumn=(updatexml(...))`/延时。
   - 无害用布尔差分 + `sleep` 延时判定，不 dump 全库、不 OUTFILE 写马。
8. **`/common/upload` 上传**：头像/富文本上传口，测后缀绕过/`../` 穿越/内容类型 → `file-upload-test.md`。
9. **swagger/knife4j** `/swagger-ui.html`、`/v2/api-docs`、`/doc.html` 未授权 → 全接口 + 参数枚举，再对着枚举出的接口打越权/注入。
10. **注册接口** `/register`（`registerUser` 开关开启）→ 自注册账号，配合越权升管理。**只验证能注册，不批量注册**。
11. **Thymeleaf SSTI**（单体模板版历史面）：模板参数 `${}` 注入 → `injection-test.md` §SSTI。
12. **RuoYi-Cloud（微服务版）额外面**：`/nacos`（默认配置线索 `nacos/nacos` 不等于未授权；线上猜测受 §0 门槛约束，配置可见性另核权限）；Gateway `/actuator/gateway/routes` 路由注入 SpEL（CVE-2022-22947）；`/actuator/*` 暴露（heapdump 捞明文口令）→ 见 `component-nday-test.md` §2.2/§2.3。

### 3.3 按证据选择研究分支

先记录框架/版本来源、部署等价性与实际消费者，再从 §3.2 选择有依据且能改变判断的权限、数据流或状态约束假设。默认口令不作为起手步骤，也不要求先取得后台身份才能做其它研究。已有正常/拒绝证据可复用，受控证据支持结论即停止相应证明分支。

记录适用依据、已证事实和限制；缺身份、部署证据、受控对象或恢复条件时保留具体 `pending/blocked` 与恢复条件，不强制每项发请求，不把未测写成已排除，也不为填表扩大请求量。

## 4. JeecgBoot（jimureport 是重灾区）

- **积木报表 jimureport 未授权 + SSTI/SQL RCE**（打点第一优先）：
  - `/jmreport/queryFieldBySql`（POST `{"sql":"..."}`）→ **Freemarker SSTI RCE**（CVE-2023-4450 类）+ 任意 SQL；
  - `/jmreport/loadTableData`、`/jmreport/show` 等大量 `/jmreport/*` 未授权。
  - **无害**：SSTI 用 `<#assign>` 回显 `${233*233}` 类**只算术**探针 / SQL 用延时，收到即停，**不 exec、不写文件**。
- **`/sys/common/upload` 未授权上传** → getshell 版满天飞，只验证「未授权可传 + 回路径」，不传脚本。
- **SQL 注入**：`queryFieldBySql`、`/sys/dict/*`、在线报表条件拼接。
- **`/sys/common/download`、`/sys/common/view` 穿越** 读任意文件。
- **默认配置线索** `jeecg/123456`、`admin/123456`，线上猜测先满足 §0 门槛，不以状态码确认登录；**Druid** 同若依。

## 5. xxl-job（分布式任务调度）

- **默认配置线索** `admin/123456`（`/xxl-job-admin`），线上猜测先满足 §0 门槛，并核受控身份、受保护能力及正常/拒绝对照。
- **执行器未授权 RCE**（执行器端口 `:9999`，`/run`）：**Hessian 反序列化**（未配 accessToken 时 `/run` 未授权 → 反序列化 RCE）；**GLUE(Groovy) 模式**任务 = 在线写 Groovy 直接 RCE。无害：只验证 `/run` 可达 / accessToken 为空（发探测型而非落地链）→ `deserialization-test.md`。
- **accessToken 默认/为空**：`default_token` 或未配置只作配置候选；须核当前部署、其它校验和应有权限，不能直接判定可未授权调度。默认凭据的线上尝试受 §0 门槛约束，触发任务另按受控写操作条件处理。

## 6. 其余开源系统（通用法：指纹 → GitHub 搜 → 拉源码定位 → 改无害）

`eladmin`（上游默认配置线索 `admin/123456`，线上猜测受 §0 约束；另有 SQL/权限候选）、`Pig/pig4cloud`（Nacos+网关，同 RuoYi-Cloud）、`Snowy`、`Guns`、`mall`/`mall4j` 商城脚手架、`Cool-admin`、`novel`、各类 `ruoyi-plus` 变种……

按官方公告、源码与修复材料定位候选根因，再核目标 revision、二开、配置、消费者与权限约束；只有具体假设和受控条件支持时才选择验证。“改无害”不能代替授权或适用前提，缺条件保留具体未知。禁原样跑 getshell / 加管理员版 EXP。

## 7. 白盒加成（源码可得是本类最大优势）

```bash
git clone <官方仓>  &&  cd 仓  &&  git checkout <目标版本tag或commit>
```
然后定位四类固定攻击面：
- **鉴权白名单**：Shiro → `ShiroConfig.java` 的 `filterChainDefinitionMap` / `anon` 列表；Spring Security → `SecurityConfig` 的 `permitAll()` / `antMatchers(...).permitAll`；Sa-Token → 拦截器排除路径。**白名单只说明该层未要求认证；继续追方法注解、其它中间件、业务权限与对象校验，线上部署等价性单列**。
- **默认密钥/口令**：搜 `rememberMe`/`setCipherKey`（Shiro key）、`jwt.secret`/`token.secret`、`application.yml` 里的 `druid` 账密与 `enable` 开关、`xxl.job.accessToken`。默认值存在只证明该源码/配置事实；另核实际部署、启用状态、用途与完整校验。离线授权样本分析与线上凭据尝试分别判断，后者须满足 §0 门槛，不从默认值直接推导可登录或可执行。
- **注入点**：mapper XML 搜 `${` 定位字符串替换；继续追是否由不可信输入可控、是否经过枚举/规范化、服务端构造以及最终 SQL 消费，不以关键词确认注入；`queryFieldBySql` 一类「前端传 SQL」接口。
- **危险功能可达性**：生成器/定时任务/上传/下载/在线报表在源码里的 `@RequestMapping` 路径 + 该路径是否在鉴权白名单内。

**二开识别**：目标疑似二开 → 与官方对应版本 diff（路由前缀改没改、鉴权配置动没动、mapper 改没改）。**路由/mapper/config 相似只缩小候选；固定 revision、依赖、实际构建、配置与完整校验链，比对根因可达性后再判断哪些历史缺陷适用**。

## 8. 无害验证方法学（同 component-nday，本类专属补充）

1. **源码比对法（首选）**：checkout 目标版本读源码，源码可证明具体可控 source、完整校验和 sink 的根因；路径白名单或 `${` 本身不够。记录目标版本/构建/配置等价依据，只有上游仓时记该版本静态发现，不能直接写成线上目标已复现。
2. **未授权访问法**：固定路径只做定位；验证当前身份不应拥有的非公开数据/动作，排除业务拒绝、公开/共享和仅回显。HTTP 200 不等于未授权。
3. **算术回显法**：SSTI/EL/SpEL 发 `233*233` 看回显 `54289`，不 `exec`。
4. **带外回显法**：定时任务/反序列化/JNDI 发只触发 DNS 解析的探针，收到即停。带外域**优先用该企业 SRC 公告/规则里指定的官方 dnslog/oast 验证地址**（证据落官方后台可核实、最硬；同 `ssrf-test.md` 验证顺序），公告没给才用自己的 DNSLog 兜底。
5. **无害读法**：`common/download` 穿越只读 `/etc/passwd`、`application.yml`；heapdump 离线捞。读即证，绝不写。
6. **延时/布尔法**：SQL 注入用 `sleep`/布尔差分判定，不 dump 全库、不 OUTFILE。

**禁**：webshell 落地、加管理员账号、`drop`/`delete`、内网横移、直接 spawn 进程的反序列化 EXP、原样跑网上 getshell POC。

## 9. 落地引哪篇（本篇只到「证明存在」）

| 洞类型 | 落地专篇 |
|---|---|
| Shiro rememberMe / xxl-job Hessian 反序列化 | `deserialization-test.md` |
| 定时任务 JNDI / JdbcRowSetImpl / Log4Shell | `jndi-injection-test.md` |
| SpEL / OGNL / Gateway 路由 SpEL | `el-injection-test.md` |
| Thymeleaf / Freemarker(jimureport) SSTI | `injection-test.md` §SSTI |
| dataScope / orderByColumn / queryFieldBySql SQLi | [sql-injection](../../sql-injection/SKILL.md) 先证 SQL 语义；数据库外部执行按 [执行边界](injection-test.md) 独立核前提，不默认写 shell |
| common/upload getshell | `file-upload-test.md` + `剧本/上传口` |
| common/download 穿越 | `path-traversal-lfi-test.md` |
| Druid/actuator/Nacos 泄露密钥 → 换票横跳 | `info-leak-test.md`（含 §批量凭证验证链） |
| Nacos/Gateway/Cloud 内网投递 | `ssrf-test.md` §内网服务投递 + `component-nday-test.md` §2.2 |
| list 类未授权捞出一批明文口令 | `info-leak-test.md` §批量凭证验证链（采样登录→跨应用横跳） |

## 10. 领这篇的口

`剧本/组件暴露口`（与 component-nday 共用：制品库/中间件/监控面板/框架指纹）；已有合法后台身份时参考 `剧本/后台管理口`；定时任务/生成器等按实际写操作与恢复条件处理。指纹触发适用性调查，按 §3.3 选择有部署与消费者依据的分支；固定路由不要求整链执行，缺前提可保留 `pending/blocked`。

规范依据：[Spring 方法鉴权](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html)、[MyBatis 字符串替换](https://mybatis.org/mybatis-3/sqlmap-xml.html#String_Substitution)。
