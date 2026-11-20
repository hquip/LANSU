> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 原生验证、崩溃归因与修复回归

查证日期：2026-10-17。这里提供本地验证工作流及显式 manifest 驱动的受控重放工具，不随技能安装浏览器源码、编译器、符号、fuzzer、语料或 GPU 驱动。先盘点已有工具和产物，只有实际成功运行过的步骤才记“已验证”。不把本地日志整理或正常退出等同于已完成符号化、fuzz 或漏洞复现。

已有本地二进制和样本时看[受控重放工具](#受控重放工具)；缺构建时看[官方入口](#复用官方构建和测试入口)；已有失败日志时看[归因流程](#从原始日志到可归因结果)。

## 选择最小可用验证层

| 现有材料/设施 | 现在可做 | 受阻分支与恢复条件 |
|---|---|---|
| 只有源码与修复 | 审调用链、不变量、构建条件与回归测试 | 动态验证受阻；需要对应工具链和可运行构建 |
| 有同构建二进制、输入与日志 | 核哈希/配置，分类失败并复跑已有受控样本 | 栈不可归因时需匹配符号；不以重跑次数替代根因 |
| 有匹配符号/模块映射 | 按工具链符号化并定位源码，复核原始日志 | 错版本符号或缺模块基址时保留未知地址 |
| 有已有单元测试或 harness | 先运行正常基线和选定回归样本，再加对应安全断言 | harness 入口与发行入口不同，部署可达性另证 |
| 有受支持的 fuzz target 与小语料 | 在隔离环境按明确运行/时间/内存预算验证候选 | 没有可控入口或诊断 oracle 时先完善 harness，不能盲跑充覆盖 |
| 只有生产浏览器或研究者登录环境 | 继续已有材料审查 | 不把未知样本交给带真实凭据的进程；需独立、可恢复环境 |

源码与构建可以先于复现；缺动态设施不阻断已经能开展的静态分析。当前设备有 Node、Playwright 或 HTTP fuzz 工具，不能视为原生引擎验证设施齐备。

## 固定实验身份与环境

为一次可复核运行保留：源码及依赖 revision、应用补丁、构建类型/编译参数、OS/架构、编译器与 sanitizer 版本、二进制和输入哈希、实际命令、工作目录、退出状态、日志路径。按需要追加 GPU/驱动、进程角色、功能开关及资源限额，不推测未知值。

使用独立任务目录和无真实凭据的隔离环境；输入、语料、日志、符号与最小化结果分别保留来源。先确认 CPU/内存/磁盘预算、单次超时、总运行上限及子进程收尾。构建失败、启动失败和超时均记录原始结果，不自动无限重试。

保留正常配置与诊断配置的差异；不能为让样本成功而关闭沙箱、提高权限或启用测试能力，再把结果当成原部署。诊断构建通常用于根因归因，发行等价性需要独立证据。

## 受控重放工具

[`scripts/replay-native.mjs`](../../../../native-tools.md) 对 manifest 明确指定的本地二进制、已有 harness 和样本执行重放。`plan` 只校验并计算哈希，不启动进程、不建输出目录；`run` 才执行所列二进制。它没有默认浏览器、目标地址或自动下载行为。只运行已知行为的本地测试程序；未知样本仍需上一节的独立、无真实凭据环境。

从技能目录运行；先将示例路径和构建声明改为实际已有文件。以下示例不附带、下载或启动 `d8`：

```json
{
  "schema_version": 1,
  "id": "controlled-v8-replay",
  "executable": "C:/lab/build/d8.exe",
  "args": ["{input}"],
  "build": {
    "engine": "V8",
    "build_id": "local-debug-A",
    "configuration_ref": "EV-build-config-A"
  },
  "inputs": [
    { "id": "baseline", "path": "samples/normal.js", "purpose": "baseline" },
    { "id": "case01", "path": "samples/case01.js", "purpose": "candidate" }
  ],
  "execution": {
    "repeat": 2,
    "timeout_ms": 5000,
    "total_timeout_ms": 30000,
    "max_log_bytes": 1048576,
    "max_recorder_bytes": 67108864,
    "continue_on_nonzero": false,
    "environment": {}
  }
}
```

```text
node scripts/replay-native.mjs plan --manifest C:/lab/replay.json
node scripts/replay-native.mjs run --manifest C:/lab/replay.json --output-dir C:/lab/evidence/run-001
node scripts/selftest-replay-native.mjs
```

`--output-dir` 的父目录须存在，末级目录必须不存在；已有目录、文件或链接均拒绝覆盖。manifest、二进制、输入、artifact 和输出父目录的传入路径与 `realpath`/canonical 结果都会检查；拒绝 URL、UNC/网络路径和 Windows ADS，因而本地链接或 reparse point 若解析到 UNC 也会在建输出目录或执行前失败。这个检查不能识别映射盘、网络挂载或被操作系统呈现为本地路径的远端文件系统，`realpath` 本身也可能跨越挂载/重解析边界；需要严格禁止网络时仍应在无网络、无远端挂载的隔离环境运行。每次运行使用新目录，记录器不清理用户证据。自测只在独立临时目录运行合成 Node 程序，包括模拟失败、超时父子进程、大日志、聚合磁盘预算和可构造的路径拒绝；不启动真实浏览器、不执行内存破坏样本，合成夹具不主动联网。当前实际测试环境是 Windows / Node.js 25.8.0；POSIX 进程组收尾代码需要在目标 OS 再测。

| manifest 字段 | 含义及约束 |
|---|---|
| `executable` / `executable_sha256` | 显式绝对本地二进制路径；可选期望 SHA-256，不匹配则不执行。传入路径和 canonical 路径均拒绝 URL、UNC/网络路径与 Windows ADS；拒绝直接 `.cmd/.bat/.ps1/.sh` 文件，不从 PATH 查找启动目标。二进制上限 2 GiB |
| `args` | 最多 128 项独立参数，须含 `{input}`；替换为本次复制后的样本绝对路径。可用 `{workdir}`；受支持占位符合计最多 256 个，替换后整个 argv 的紧凑 JSON UTF-8 表示最多 1 MiB。不做 shell 展开、glob 或管道 |
| `artifacts` | 可选最多 16 个 `{id,path,sha256?}` 文件；`{artifact:ID}` 替换为本次副本路径。适合自包含脚本 harness、固定配置或数据；例如 Node 二进制配 `args: ["{artifact:harness}", "{input}"]`。不自动打包相对 import、动态库、设备驱动或符号依赖 |
| `inputs` | 1–16 个 `{id,path,purpose,sha256?}`；purpose 为 `baseline`、`candidate` 或 `regression`。样本与 artifact 相对路径以 manifest 目录为基准；每文件上限 64 MiB |
| `build` | 可选 `browser, engine, version, revision, build_id, configuration_ref, symbols_ref`；均为调用者提供的声明，不因二进制哈希成功而成为已验证 provenance。未知字段留空不填猜测值 |
| `execution.repeat` | 每输入 1–10 次，按输入列表顺序执行；总尝试数最多 50。每次新建工作目录，不能沿用上次状态 |
| `timeout_ms` / `total_timeout_ms` | 单次 100–300000 ms；运行阶段总预算 100–1800000 ms。余量缩短当前超时；耗尽后不再启动下一次。预检查哈希、最终复核哈希和收尾开销不受此预算强制约束 |
| `max_log_bytes` | 每次每个 stdout/stderr 最多保留 1–16777216 字节；超过即终止并标记截断。只能称保存了日志前缀，不能称完整原始日志 |
| `max_recorder_bytes` | 可选的本次记录器总写盘预算，1–536870912 字节；省略时使用 512 MiB 硬上限。只能设置得更小，超过硬上限按 schema 拒绝，不能放宽硬上限 |
| `continue_on_nonzero` | 必填布尔值；默认示例为 false。true 只允许正常收到非零退出/信号后继续；超时、输出超限、启动失败、收尾未知、文件变动或总预算耗尽均停止 |
| `environment` | 可选最多 32 个显式变量，不合并父环境中的凭据和配置；记录器只补每次目录的 `TMP/TEMP/TMPDIR`，Windows 再补 `SystemRoot/WINDIR`。所需 sanitizer、symbolizer 或 PATH 配置需显式给出；manifest 与证据会保留这些值，不放真实密钥 |

manifest 上限 1 MiB；未支持的字段、重复 ID、无时间预算配置直接报错。记录器预算的逻辑文件字节公式为：`Σ(input.size × repeat) + Σ(artifact.size × 尝试数) + 尝试数 × 2 × max_log_bytes + manifest 原始字节 + 8 MiB 全局元数据余量 + Σ尝试元数据`。每项“尝试元数据”含完整序列化 identity 的两份预算（分别覆盖 `started.json` 与 `result.json` 中重复的 argv、cwd 和 environment），再加 64 KiB 的结果字段余量；8 MiB 全局余量覆盖 `plan.json`、`summary.json` 等非逐尝试记录。`plan` 在未知输出路径时按最长受支持路径保守估算；`run` 先解析实际 output parent/target，展开每次 argv 并重新计算，预算通过后才创建目录和启动进程。

结果不得超过 `max_recorder_bytes` 的有效值，也始终不得超过 512 MiB 硬上限。所有记录器写入另有实际累计字节检查，不能靠序列化差异越过有效上限；`plan.json`、`summary.json` 和 plan-only 输出记录分项、占位符数、展开 argv 上限与有效预算。预算覆盖记录器创建的 manifest/JSON、样本与 artifact 副本及日志的文件内容；文件系统块和目录元数据可能另占空间。harness 在 `work/` 自己写出的文件、core/minidump，以及系统或 sanitizer 在别处写出的产物不受记录器限额约束，仍须由外部作业、卷或容器设置磁盘配额，CPU 与内存也需外部限制。

实际启动使用 `spawn`、参数数组、`shell: false` 和隐藏 Windows 窗口，stdin 关闭。不能把新 cwd/TMP 或不继承环境变量视为权限隔离：被执行程序仍能调用 OS API 读取用户文件、打开网络及派生进程；manifest 与二进制必须来自本次授权实验。[Node 子进程选项](https://nodejs.org/api/child_process.html#child_processspawncommand-args-options)

超时、输出超限或可处理的中断在 Windows 调用系统 `taskkill.exe /PID <本次PID> /T /F`；POSIX 向本次进程组发 SIGKILL，收尾最多等 5 秒。结果保存命令成功/失败及主进程 `close` 是否观察到；失败后停止后续尝试。`taskkill` 的 `/T` 包含子进程，但命令成功不证明所有后代已收容；父进程提前退出、主动脱离的后代、记录器被强制终止等情况可能残留进程。需要严格收容时使用外部 Windows Job Object、容器或 VM。工具未实现这些设施，不能仅凭 `child.kill()` 或 `close` 宣称进程树已清空。[Microsoft taskkill](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/taskkill)、[Node kill 的语义与限制](https://nodejs.org/api/child_process.html#subprocesskillsignal)

输出含 `manifest.json`、`plan.json`、`summary.json`，每次尝试含 `started.json`、`result.json`、两个日志、样本/artifact 副本及独立 `work/`。启动记录先落盘；强制终止或写盘失败可能只有不完整目录，不能把缺 `result.json` 解释为成功。记录含实际 argv/cwd/环境、输入和构建哈希、退出码/信号、超时、截断、收尾状态与未运行数量；不解析 sanitizer 栈，不生成漏洞结论。manifest 原件和日志可能含实验数据，分享前按实际敏感内容脱敏。

原始样本不传给 harness；副本在每次运行后重新核哈希，变动时停下并保留证据。二进制在运行前计算哈希、每次启动前检查元数据、结束后重新核哈希；这不是文件锁或构建来源认证，无法排除恶意并发替换。动态库、隐式资源、设备状态和部署等价性仍需单独固定。

CLI 返回码：0 为计划成功或计划内尝试全部结束，1 为 manifest/文件操作错误，2 为提前停止；若允许 `continue_on_nonzero: true`，返回 0 的汇总中也可能有非零样本。`exited_zero` 只表示退出码 0；`completed` 只表示计划执行完毕。所有机器结果保留 `security_conclusion: not_evaluated`。将具体 `result.json`、日志及输入哈希交给下文归因流程；人工核过模块/符号及错误类别后，再向[离线证据工具](offline-evidence-tools.md)提交对应证据 ID，不把退出码或日志哈希当作根因签名。

## 复用官方构建和测试入口

| 组件 | 入口选择 | 必须分开的结论 |
|---|---|---|
| V8 | 按该 revision 的 GN / `tools/dev/gm.py` 构建说明，优先现有测试及 shell | `d8`/引擎测试成功不证明 Chromium 集成、网络入口或进程沙箱效果 |
| JavaScriptCore | 按所用 WebKit port 的构建选项，复用 `Tools/Scripts/run-javascriptcore-tests`；涉及 DOM/多进程时再选集成测试 | JSC shell、WebKit 测试与具体 Safari/Playwright 发行构建分别记 |
| SpiderMonkey | 使用对应源码的 `mach` 和独立构建目录；先选现有 `jit-test`/`jstests` | debug 与 optimized 构建分开；专用 shell API 的前置能力单列 |
| Chromium 原生组件 | 先查现有 unit/FuzzTest/fuzzer target，核目标是否实际编译与覆盖待审代码 | 单个库函数测试不能证明 renderer/broker 真实调用者可达 |
| GPU / PDF / 媒体 | 选择真正的 frontend、解析器或后端测试；仅在依赖时要求对应设备/codec | 软件回退不代表硬件路径，PDF 生成测试不代表 PDF 解析测试 |

官方入口：[V8 构建](https://v8.dev/docs/build)、[WebKit 构建](https://docs.webkit.org/Build%20%26%20Debug/BuildOptions.html)、[WebKit 测试](https://docs.webkit.org/Build%20%26%20Debug/Tests.html)、[SpiderMonkey 构建和测试](https://firefox-source-docs.mozilla.org/js/build.html)。这些是外部依赖及操作文档；技能本身没有执行它们。

Chromium 当前文档优先推荐新 target 使用 FuzzTest，libFuzzer 用于维护已有 target；已有字节流 harness 可沿对应入口复用。先核当前分支支持情况，不把任一工具当作所有组件的通用执行器。[Chromium fuzz 入口](https://chromium.googlesource.com/chromium/src/+/HEAD/testing/libfuzzer/README.md)

## 选择能验证假设的诊断

| 问题 | 优先证据 | 误判防线 |
|---|---|---|
| 非法内存访问/生命周期 | 受支持构建的 ASan 报告及分配、释放、使用栈 | ASan 无报告不是安全证明；核插桩范围、输入到达与自定义分配器影响 |
| 未定义行为 | 与假设相关的 UBSan 检查和源码类型传播 | 某条 UB 诊断不自动构成攻击者可达安全影响 |
| 跨线程不变量 | 适配平台的 TSan 或已有线程诊断，加访问时间线 | 并非所有竞态都是数据竞争；未被观测的线程路径不计完成 |
| 优化语义或状态差分 | 同输入、同配置的基线与变化组，附执行层/状态证据 | 先排除规范允许差异、未初始化测试状态、资源与时序变化 |

按工程支持的构建配置选择诊断，不把所有 sanitizer 开关塞进同一个二进制；ASan 与 TSan 通常需要不同构建。LLVM 用法见[ASan](https://clang.llvm.org/docs/AddressSanitizer.html)、[UBSan](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html)、[TSan](https://clang.llvm.org/docs/ThreadSanitizer.html)。

## 从原始日志到可归因结果

1. **先分类**：区分 parser 拒绝、JS 异常、Wasm trap、断言、OS 信号、sanitizer 报告、OOM 与超时。保存 stdout/stderr 和退出状态；失败结果本身不是安全发现。
2. **核来源**：关联输入哈希、二进制/构建、命令与实际进程；多进程场景明确哪个进程失败。保留原日志，不用整理后的短摘要代替原件。
3. **符号化**：用匹配模块/符号及工具链解码栈；ASan 可使用 `llvm-symbolizer` 或官方离线流程。保留未解码日志和符号来源；工具无法解码时报告缺口，不编造函数名。[ASan 符号化](https://clang.llvm.org/docs/AddressSanitizer.html#symbolizing-the-reports)
4. **定位首个有意义错误**：关注与待审组件有关的调用链、分配/释放关系及输入传播；信号处理器或通用崩溃框架顶部相同不代表根因相同。
5. **区分正常解释**：用合法输入、预期拒绝、相同资源限额和已知运行条件作对照。若修复只消除断言，但错误路径仍被跳过，不能写安全效果已修复。

## 有界最小化、去重与复跑

最小化之前定义保留条件：仍到达同一入口，并保持同类安全诊断/源码根因。每次缩减保留输入哈希与结果；原始样本保留。缩成语法错误或另一崩溃的样本不算成功，非确定性问题需记录重复次数与命中率。

对于已存在的 libFuzzer harness，传入具体样本文件可重放；`-minimize_crash=1` 是该工具的崩溃缩减能力，并须配运行次数或总时间上限。`-merge=1` 是语料覆盖合并，不是根因去重或单个崩溃最小化。先核目标二进制实际支持的参数，再在隔离环境使用。[libFuzzer 用法](https://llvm.org/docs/LibFuzzer.html)

去重先按“构建/平台 + 组件/入口 + 错误类别 + 有意义符号栈/根因”形成候选组，保留各输入和原日志。原始地址受地址随机化影响；只有退出码、顶层帧或日志文本相同都不足以确认重复。不同源码 revision 的相似栈标记相关，根因确认前不覆盖旧 case。

有新栈、新前提、新最小输入或修复差异时才继续同分支；重复相同失败没有增加信息时，转源码或补符号。运行预算耗尽保留当前覆盖和缺口，不能自动标成 `not_reproduced` 或“无漏洞”。

## 修复前后与部署等价性

| 对照 | 可回答的问题 | 不能替代什么 |
|---|---|---|
| 正常输入与候选输入，同一构建 | 环境是否能正常处理该类功能，候选是否到达预期路径 | 根因、安全影响和外部调用者能力 |
| 同一输入，修复前后尽量相同构建配置 | 修复是否改变该根因的具体结果 | 不同硬件/特性/依赖造成的差异需另排除 |
| 正常回归输入，修复后构建 | 是否保留相关正常行为 | 全功能兼容性与全组件安全性 |
| 本地构建与部署清单/已有日志 | revision、平台、开关、入口、进程边界是否对应 | 目标运行复现；缺项保留为部署未知 |

结果使用主技能现有状态。明确非法内存访问等安全效果且运行证据充分时，可记录 `local_harness` / `reproduced`；只有失败、无符号崩溃或测试统计时保留观察或 `candidate`。`source-confirmed` 的静态发现不因动态条件缺失消失，生产分支也不继承本地验证状态。

交接只写实际完成的能力：哪些构建/输入已跑、哪些原始日志已归因、哪些样本缩减保持了同一根因、哪些对照支持修复，以及仍缺的符号/硬件/目标条件。离线整理工具通过不证明漏洞存在，fuzz 运行通过不证明该组件安全。
