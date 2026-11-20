> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 离线构建核对与崩溃分组

当已有部署资料、公告摘录、隔离实验记录或已符号化崩溃需要对账时，使用本技能的 `scripts/browser-evidence.mjs`。需要 Node.js 20 或更高版本，无第三方依赖。

它处理研究者整理的显式 JSON 清单，不采集浏览器、不解析原始 dump、不符号化、不执行样本。CLI 自身不发起网络请求，并拒绝显式路径或 `realpath` 结果中的双斜杠 UNC、NT/MUP 与设备式前缀；Windows 还拒绝盘符冒号以外的冒号，避免读取或写入备用数据流。证据引用只是任务内证据索引的 ID，不会被当作文件、URL 或命令打开。原始日志、符号文件、样本和凭据继续保留在原任务证据位置。

## 命令与输出

从技能目录运行，输入路径指向已有任务材料：

```powershell
node scripts/browser-evidence.mjs build-check --input 'E:\existing-task\build-manifest.json'
node scripts/browser-evidence.mjs crash-group --input 'E:\existing-task\crash-manifest.json'
```

默认只向 stdout 输出 JSON。如需要保存这次诊断，显式追加 `--output 'E:\existing-task\new-check.json'`；父目录须已存在，工具拒绝覆盖输入、任何已有输出以及 Windows 设备/备用数据流路径。最终缩进 JSON 的 UTF-8 总量不得超过 2 MiB；stdout 与 `--output` 使用同一份序列化结果和同一硬限制。验证或大小检查失败时 stdout 为空，也不会创建或覆盖指定输出。不会自动创建任务目录或报告，不改写原始证据。这里的 JSON 是核对结果，不是漏洞报告或原始证据的脱敏副本。

成功退出码为 `0`；输入、schema 或输出错误为 `1`，stderr 输出 `error.code` 与简短原因，不回显输入内容。`--help` 显示命令说明。

## 通用输入约定

- UTF-8 JSON，顶层 `schema_version: 1`，单文件上限 2 MiB。只读取 `--input` 指定的一份文件，不默认遍历目录。
- `--input`、`--output` 的显式值以及解析符号链接/重解析点后的规范路径使用同一检查：任何以两个斜杠/反斜杠开头的 UNC、扩展或设备形式，以及 `\\??\\`、`\\Device\\`、`\\Mup\\`、`\\GLOBALROOT\\`、`\\DosDevices\\` 等 NT 形式都保守拒绝，不要求路径已包含完整的 host/share。Windows 路径还拒绝盘符位置以外的冒号，因此输入和输出都不能使用备用数据流。普通本地绝对、相对及解析后仍在本地的符号链接路径可用。这个检查不能可靠识别映射盘、网络挂载或被操作系统呈现为普通本地路径的远端文件系统；`realpath` 本身也由操作系统执行，可能跨越挂载或重解析边界。因此“CLI 不发网络请求”不是进程级无网络或文件系统隔离保证，敏感任务仍须在禁止网络和远端挂载的运行环境中执行。
- `id` 必填、同次命令内唯一。`evidence_refs`、`patch_refs`、`fix_refs` 等为最多 100 个短 ID；ID 长度最多 128，只含字母、数字、点、下划线、冒号、连字符，首字符为字母或数字。例：`EV-runtime-1`。在现有任务证据索引中保存这些 ID 与真实来源的映射。
- 不把 URL、文件路径、Cookie、token、请求正文或自由文本放进 ID。工具原样保留 ID，以便人工回查；它不能识别所有误放入 ID 的秘密。
- 普通字段为最多 512 字符的非空单行字符串；未知字段拒绝处理，避免把原始大段材料误当结构化输入。未知信息省略对应字段，不编造值。
- 每条记录保留来源，缺项输出具体字段名。缺项是材料提示，不是漏洞，也不是必须补齐所有字段才能继续其它分析的门槛。工具不认证引用真实性；引用相同也不证明材料相同。
- 结果不输出原始环境字段、符号栈或输入正文，保留记录 ID、必要证据引用、差异状态与分组指纹。任何 `equal`、`listed` 或分组成功均不等于安全结论。

## build-check：部署、公告与隔离构建核对

顶层字段：`target` 为一个构建对象；可选 `advisories`、`experiments` 分别最多 100 项。除 `id` 外，缺少材料的字段可省略并进入 `missing_fields`。

除各数组自己的上限外，`build-check` 在生成结果前应用两个全局展开预算：关联记录总数不得超过 4,096，重复关联部分的紧凑 UTF-8 JSON 总量不得超过 1 MiB。关联记录数按以下公式计算：每个公告的 `required_build_flags + affected_conditions + required_paths + fix_ids` 数量之和，再加 `experiments` 数量乘以 `target.build_flags + fixes` 数量。第二个预算按这些关联记录实际会复制的 ID、证据引用和状态序列化计数，用于阻止少量关系携带大量引用后被跨实验重复放大。任一预算超限都以 `schema_budget` 拒绝，不开始构造最终结果，也不创建 `--output` 文件；之后仍执行统一的 2 MiB 最终输出硬检查。

| 对象 | 字段与含义 |
|---|---|
| `target` | `id`；`browser`、`engine`；实际 `version`、`revision`、`build_id`、64 位十六进制 `binary_sha256`；`platform`、`architecture`；`build_config_ref`、`patch_refs`、`evidence_refs`、`runtime_evidence_refs` |
| `advisories[]` | `id`、`browser`、`engine`；字符串数组 `platforms`、`architectures`、`fixed_versions`；来源 ID 数组 `fix_refs`、`prerequisite_refs`、`evidence_refs` |
| `experiments[]` | 与 `target` 同类字段，另有 `target_id`、`purpose`、`input_ref`、`result_ref`；purpose 取 `baseline/before_fix/after_fix/other`，表示人工指定的实验用途，不表示效果已成立 |

`build_id` 应指向确定构建产物，不能仅填 Playwright 包版本、镜像浮动标签或“最新版”。`runtime_evidence_refs` 应支持实际部署选择；锁文件及源码版本与运行版本分别保留。`patch_refs`、`fix_refs` 对应补丁/修复资料，`prerequisite_refs` 对应公告所需平台、开关、可达入口等前提的原文资料。

下面是合成数据，版本与证据 ID 均不指向真实漏洞：

```json
{
  "schema_version": 1,
  "target": {
    "id": "worker-a",
    "browser": "Chromium",
    "engine": "V8",
    "version": "0.0.synthetic",
    "revision": "synthetic-revision-a",
    "build_id": "synthetic-build-a",
    "binary_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "platform": "linux",
    "architecture": "x64",
    "build_config_ref": "EV-config-a",
    "patch_refs": ["EV-patch-a"],
    "evidence_refs": ["EV-build-a"],
    "runtime_evidence_refs": ["EV-runtime-a"]
  },
  "advisories": [{
    "id": "ADV-synthetic",
    "browser": "Chromium",
    "engine": "V8",
    "platforms": ["linux"],
    "architectures": ["x64"],
    "fixed_versions": ["0.1.synthetic"],
    "fix_refs": ["EV-upstream-fix"],
    "prerequisite_refs": ["EV-advisory-conditions"],
    "evidence_refs": ["EV-advisory"]
  }],
  "experiments": [{
    "id": "lab-a",
    "target_id": "worker-a",
    "purpose": "after_fix",
    "browser": "Chromium",
    "engine": "V8",
    "version": "0.1.synthetic",
    "build_id": "synthetic-build-b",
    "platform": "linux",
    "architecture": "x64",
    "input_ref": "EV-lab-input",
    "result_ref": "EV-lab-result",
    "evidence_refs": ["EV-lab-build"]
  }]
}
```

此例输出目标与公告的平台等字面关联、实验构建的字段差异及缺少 revision/hash/config 等资料。`target_version_in_declared_fixed_versions: not_listed` 只说明版本字符串未出现在给定列表中；不能推出“受影响”。`listed` 也不能推出“已修复”。工具不比较版本大小，不下载安全公告，不解析补丁内容，不把实验命名为 after_fix 当作修复验证。

构建字段按精确字符串比较，结果为 `equal/different/missing`；公告列表关联为 `listed/not_listed/missing`。别名、供应商回补、发行渠道与平台集合含义需人工核对，工具不会把 `all`、产品家族名或版本范围自动解释为适用。实验构建差异可能是负例设计所必需，也可能破坏目标等价性，应围绕当前假设解释差异。

人工继续核实际补丁、编译/运行开关、输入可达性和实验结果范围。两份清单字段一致不证明二进制相同或实验等价；完整度通过不赋予 `source-confirmed/reproduced/tested`。输出始终保留 `applicability: not_evaluated` 和 `security_conclusion: not_evaluated`。

## crash-group：已有符号栈的谨慎归组

顶层 `crashes` 为最多 1,000 条记录。每条字段：

| 字段 | 用法 |
|---|---|
| `id`、`evidence_refs`、可选 `input_ref` | 唯一记录 ID、原始崩溃/采集来源 ID、关联样本 ID；样本不会被打开 |
| `engine`、`build_id`、`platform`、`architecture`、`error_class` | 分组所需身份。采用清单内一致命名；不同身份不合并 |
| 可选 `browser`、`revision`、`binary_sha256`、`build_config_ref` | 补强构建身份；存在时也参与精确匹配，一条有值而另一条缺失同样不合并 |
| `symbols_verified`、`stack_complete` | 布尔值；由整理者核符号是否属于该构建、当前故障栈是否完整。两者均为 true 才允许归组 |
| `frames` | 最多 128 个有序结构化栈帧，每帧为 `module`、`symbol`，可选 `offset` 与 `address` |

`module`、`symbol` 应来自已符号化的栈，不填整行原始日志。`address` 为 `0x` 开头十六进制绝对地址，仅此字段从分组比较中忽略。`offset` 是函数内偏移，以十进制字符串或 `0x` 十六进制字符串提供；规范化数值后参与比较，`"16"` 与 `"0x10"` 等价。没有偏移与明确偏移不能当作一致。不要把 ASLR 地址拼在符号字段里，工具不会猜测并删除其中的文本。

```json
{
  "schema_version": 1,
  "crashes": [
    {
      "id": "crash-a",
      "engine": "V8",
      "build_id": "synthetic-build-a",
      "platform": "linux",
      "architecture": "x64",
      "error_class": "synthetic-diagnostic",
      "symbols_verified": true,
      "stack_complete": true,
      "frames": [{"module": "chrome", "symbol": "SyntheticFunction", "offset": "0x10", "address": "0x1234"}],
      "evidence_refs": ["EV-crash-a"]
    },
    {
      "id": "crash-b",
      "engine": "V8",
      "build_id": "synthetic-build-a",
      "platform": "linux",
      "architecture": "x64",
      "error_class": "synthetic-diagnostic",
      "symbols_verified": true,
      "stack_complete": true,
      "frames": [{"module": "chrome", "symbol": "SyntheticFunction", "offset": "16", "address": "0xffff"}],
      "evidence_refs": ["EV-crash-b"]
    }
  ]
}
```

该例因只有绝对地址和偏移的书写方式不同而进入同一候选组；每条来源仍在 `records` 中保留。把第二条 `build_id` 改成另一构建会分开；相同引擎版本不能替代相同构建。缺构建身份、来源、完整栈或已核符号时，每条单独列组并输出 `gaps`，不把所有缺栈崩溃并成一个“问题”。额外的 revision/hash/config 缺口在 `identity_corroboration_gaps` 中保留。

分组使用所有给定栈帧的顺序、模块、符号和函数内偏移，不仅取顶层函数或异常关键词。同组仅表示适合人工并排复核，不证明同根因；同根因也可能产生不同栈而分开。工具不判可利用性、越界能力或沙箱逃逸，不给记录自动赋发现/覆盖状态。

## 自测与局限

```powershell
node scripts/selftest-browser-evidence.mjs
```

自测在独立临时目录使用合成清单，实际调用 CLI，检查地址归一、跨构建隔离、缺证据不合并、来源保留、无原始值回显、无版本大小推断、stdout 模式无文件变化、输出不覆盖、输入/输出硬限制、两类 build 展开预算，以及完整/不完整 UNC、扩展、NT/MUP、设备前缀与 Windows 输入/输出备用数据流拒绝。它也尝试验证普通本地符号链接和解析后落到 UNC 的 Windows 重解析路径；平台或权限不支持构造时明确标记 `SKIP`。自测会启动本机 Node 子进程以运行 CLI，完成后清理其专用临时夹具；正式 CLI 本身不启动进程。

这两个命令补齐材料核对和候选归组，不等于已经接入浏览器编译、符号化、fuzzing、样本最小化或修复前后运行回归。已有明确本地二进制、harness 和样本需要受控复跑时，转[原生验证与重放](native-validation.md#受控重放工具)；重放器也不完成符号化、根因或漏洞判断。后续研究依当前任务的实际工具、隔离环境和证据继续，不能把此处合成测试通过计为目标漏洞发现率。
