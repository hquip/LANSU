> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 内核、构建与隔离证据

查证日期：2026-10-17。下面的官方资料解释机制，不证明任何特定部署存在漏洞；实际适用性仍需目标版本、构建与运行证据。

## 确认谁在运行哪个浏览器

先关联现有渲染任务、产物和服务日志，确认消费发生在目标服务器。调用方浏览器的UA、研究者自己的工具版本、普通网页响应头都不能单独识别后台浏览器。

按可得材料保留：自动化库及锁文件版本、实际选择的browser type/channel/executablePath、浏览器版本/revision、二进制或镜像摘要、操作系统/架构、启动参数和运行用户。来源可能是用户提供的部署清单、SBOM、镜像构建记录或已有运行日志；缺项写未知，不为凑指纹盲探接口。

Playwright每版对应特定浏览器二进制，但可选择不同channel或可执行文件；其Docker镜像中的浏览器与应用另装的Playwright包也需核匹配。锁文件说明预期依赖，实际进程信息说明运行选择，两者不一致时先查差异。`browser.version()`是运行版本线索，不能替代发行商回补和构建来源。[Browsers](https://playwright.dev/docs/browsers)、[BrowserType](https://playwright.dev/docs/api/class-browsertype)、[Docker](https://playwright.dev/docs/docker)

## 不混用引擎与安全边界

| 名称 | 实际含义 | 必须另证的下一层 |
|---|---|---|
| Chromium与V8 | Chromium使用V8运行网页JavaScript，宿主仍有其它进程及OS隔离 | JavaScript正常执行不能证明原生内存破坏或进程权限突破 |
| WebKit与JavaScriptCore | WebKit的JS引擎是JavaScriptCore；Playwright使用带补丁的WebKit构建，不直接等于Safari发行版 | Safari版本或V8公告不能直接证明该WebKit构建受影响 |
| V8 Sandbox | 限制V8堆内存破坏扩散到同进程其它内存的边界 | 不等于Chromium的OS进程沙箱，更不等于容器或宿主隔离 |
| 浏览器OS进程沙箱 | 借操作系统机制限制渲染进程能力；机制因平台和部署而不同 | 引擎层问题不自动说明高权限浏览器进程、文件或系统调用可达 |
| 容器隔离 | 用户/能力、命名空间、seccomp、挂载等共同影响边界 | 容器内权限不自动变成宿主权限；云角色是另一类授权边界 |

依据：[JavaScriptCore](https://docs.webkit.org/Deep%20Dive/JSC/JavaScriptCore.html)、[Playwright WebKit](https://playwright.dev/docs/browsers#webkit)、[V8 Sandbox](https://v8.dev/blog/sandbox)、[Chromium Sandbox](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/design/sandbox.md)、[WebKit多进程架构](https://docs.webkit.org/Deep%20Dive/Architecture/WebKit2.html)。

`page.evaluate()`在页面环境执行JS，控制程序与页面是不同环境。正常DOM变化、脚本运算或图片加载不证明服务器原生代码执行；只有确实存在额外宿主桥时，才沿那个桥独立核输入、授权和受保护效果。[Playwright执行环境](https://playwright.dev/docs/evaluating)

## 配置线索怎样转成可检验问题

- 渲染服务接收不可信页面：先核业务是否允许及哪些输入能触达实际解析器，不能把“访问外部URL”直接认定为缺陷。
- 配置包含`--no-sandbox`：核参数是否用于这一个实际进程及构建。它是Chromium隔离风险线索，不代表关闭V8编译期Sandbox，也不独立证明RCE。
- 镜像以root启动：核实际worker与browser的用户，不能由Dockerfile一行替代运行状态。Playwright官方Docker文档区分可信测试与不可信网页场景，建议后者采用独立用户和适当seccomp；不能为复现方便把增加权限/关闭隔离的调试配置当成目标原配置。[Docker部署说明](https://playwright.dev/docs/docker)
- 出现崩溃或版本公告：先核可重现范围、正常对照、平台和补丁条件。崩溃只证明相应失败，不能直接写任意执行；安全公告匹配只形成适用性候选。源码与组件转[原生审计](native-engine-review.md)，运行材料转[原生验证](native-validation.md)。
- 存在远程调试/浏览器控制服务：转[浏览器池、任务与控制服务边界](worker-control-boundaries.md)，核它是否本来仅供受信控制程序使用、调用者怎样获得连接权限及对象归属；自建调试连接不算外部攻击者可达。

不必等首次异常才分析以上假设。已有材料可支持新的具体反例；重复同一拒绝或崩溃而没有改变前提和观测方式，不算补齐证据。

## 版本与修复匹配

每项候选记录“公告/修复来源→受影响机制与平台→目标实际构建→启用特性与输入可达性→已修或仍未知”。按[补丁适用性离线关联](patch-applicability.md)跟进官方公告、上游修复及供应商回补，而不是仅比较包版本数字。已修构建上的阴性只覆盖相应假设；没有部署证据也不能用公开PoC成功视频代替。

隔离副本可保留正常配置与已知修复配置的对照，核镜像、输入、日志和结果的同一性。研究者手工注入、额外启调试或改变权限所得结果明确标成local_harness，不冒充线上复现。现场规则不允许特定验证时，转源码/配置证据并写明限制。

## 接到云身份分析

一旦已有部署材料显示worker绑定云角色、挂载敏感配置或拥有管理代理，接[云身份与权限](cloud-identity-boundaries.md)审其预期用途及有效权限。这里是审计分支，不要求先触发浏览器漏洞、取回临时密钥或执行管理命令才能判断风险。
