> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 补丁适用性离线关联

用于把目标服务端浏览器的真实构建、厂商公告、上游修复/供应商回补和已有隔离实验整理成可复核关系。使用 `scripts/browser-evidence.mjs build-check`；通用输入、输出、UNC/NT/设备前缀与 Windows 备用数据流边界、4,096 条/1 MiB 展开预算和 2 MiB 最终输出限制见[离线证据工具](offline-evidence-tools.md)。CLI 自身不发起网络请求，不打开证据引用，不读取二进制，不执行 Git、浏览器或样本，也不判断漏洞存在、可利用性或沙箱逃逸；映射盘、网络挂载和操作系统路径解析不在“自身不发请求”的保证内。

## 先固定证据对象

不要从 Playwright/Puppeteer 包号、UA、镜像浮动标签或“版本看起来较新”开始排序。先在任务证据索引中保存材料，再把短证据 ID 写入 manifest。

| 对象 | 应有的第一方或目标材料 | 该材料单独不能证明什么 |
|---|---|---|
| 目标实际构建 | 运行快照选择的可执行文件、文件哈希、产品/厂商、版本、revision/build ID、平台/架构、镜像摘要、构建配置及来源时间 | 锁文件、包版本或同镜像中的另一个二进制不能替代实际运行对象 |
| 公告范围 | 厂商公告中的产品/channel、平台/架构、受影响与修复版本、功能/配置/输入前提和发布日期 | “fixed in N”不能证明所有下游 N 以下构建受影响，也不能识别供应商回补 |
| 修复内容 | 官方源码仓库的 fix commit、稳定算法生成的 patch-id、改动路径、依赖/后续修订及来源 | 相同 commit 只说明同一对象；相同 patch-id 是强关联线索，仍须核上下文、遗漏 hunks 和后续修订 |
| 供应商回补 | 供应商公告、源码包/补丁清单、可复核 diff 或 SBOM 与实际二进制的关联 | 发行包版本字符串不证明补丁进入目标二进制；不同 commit hash 不等于未回补 |
| 可达性 | 目标构建开关、组件是否编入、入口到受影响代码的源码/配置路径及已有运行观察 | 文件存在、符号存在或功能名相同不能单独证明外部输入可达 |
| 实验构建 | 独立构建身份、配置、补丁观察、输入 ID、结果 ID和实验用途 | `before_fix`/`after_fix` 是整理者标签；崩溃消失或测试通过不能单独证明目标已修复 |

公告与版本信息优先取各厂商官方来源，例如 [Chrome Releases](https://chromereleases.googleblog.com/)、[Mozilla Security Advisories](https://www.mozilla.org/en-US/security/advisories/)、[Apple security releases](https://support.apple.com/en-us/100100) 和 [Microsoft Edge release notes](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-stable-channel)。源码 revision、分支和补丁取对应官方仓库。Chromium 的 target OS/CPU 与构建参数来自具体构建目录及 GN 配置，不能用开发机默认值代替；参考 [Chromium GN build configuration](https://chromium.googlesource.com/website/+/HEAD/site/developers/gn-build-configuration/index.md)。

`patch-id` 必须注明生成算法/模式并在上游和回补侧保持一致。Git 将 patch-id 定义为对文件 diff 的稳定摘要，适合找可能等价的提交，但它不是厂商背书或完整语义证明；不同算法模式的结果不可直接比较。[git patch-id](https://git-scm.com/docs/git-patch-id)

## build-check 扩展 schema

仍使用 `schema_version: 1`。旧字段继续可用；以下字段为补丁适用性关联所需的扩展。所有 `evidence_refs` 都是已有任务证据 ID，不能放 URL、路径、原始日志或凭据。

### 目标与实验构建

`target` 和 `experiments[]` 共用构建字段：

- `browser`、`engine`、`vendor`、`version`、`revision`、`build_id`、`binary_sha256`、`platform`、`architecture`、`build_config_ref`。实际部署还用 `runtime_evidence_refs` 证明该二进制被 worker 选择。
- `build_flags[]`：`id`、`name`、规范化后的 `value`、`evidence_refs`。只登记与当前公告前提有关的编译/链接功能；同一构建内 `name` 唯一。
- `patch_observations[]`：`id`、`fix_id`、`kind`（`upstream/vendor_backport/unknown`）、`status`（`present/absent/unknown`），可选 `commit`、`patch_id`、`changed_paths` 及 `evidence_refs`。`status` 是材料整理者的有来源判断，工具不会认证它。
- `condition_observations[]`：`id`、`condition_id`、`status`（`met/not_met/unknown`）、`evidence_refs`。用于公告中无法安全机器解释的版本范围、channel、运行功能、输入形态或其它受影响前提。
- `path_observations[]`：`id`、`path_id`、`status`（`reachable/unreachable/unknown`）、`evidence_refs`。`path_id` 表示公告定义的具体代码/功能路径，不是任意文件路径；不可达判断须覆盖目标配置和当前入口。

`experiments[]` 另保留 `target_id`、`purpose`（`baseline/before_fix/after_fix/other`）、`input_ref` 和 `result_ref`。实验也要单独填写真实构建字段；不要复制 target 字段来掩盖实际差异。

### 公告与修复

`advisories[]` 可增加：

- `vendors`、`platforms`、`architectures`：公告明确覆盖的字面值数组。
- `affected_versions`、`fixed_versions`：仅放公告明确列出的精确版本字面值。范围表达式、ESR/channel 规则和发行版 epoch 不由工具解析，放入 `affected_conditions` 并人工求值。
- `required_build_flags[]`：与目标 `build_flags` 同结构，表达公告要求的构建值。
- `affected_conditions[]`：每项为 `id`、`evidence_refs`；原始条件留在证据中，由目标 `condition_observations` 引用。
- `required_paths[]`：每项为 `id`、`evidence_refs`；由目标 `path_observations` 引用。
- `fix_ids`：引用顶层 `fixes[]`；保留旧的 `fix_refs` 和 `prerequisite_refs` 作为公告原文索引。

顶层 `fixes[]` 每项包含 `id`，可选 `commit`、`patch_id`、`changed_paths` 和 `evidence_refs`。`changed_paths` 只支持精确集合对照；路径集合相同不证明 diff 或生成二进制相同，路径集合不同也可能是合法回补重排。

下面数据全部为合成值：

```json
{
  "schema_version": 1,
  "target": {
    "id": "worker-a",
    "browser": "Chromium",
    "engine": "V8",
    "vendor": "SyntheticVendor",
    "version": "0.0.synthetic",
    "revision": "revision-a",
    "build_id": "build-a",
    "binary_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "platform": "linux",
    "architecture": "x64",
    "build_config_ref": "EV-config-a",
    "evidence_refs": ["EV-binary-a"],
    "runtime_evidence_refs": ["EV-runtime-a"],
    "build_flags": [{"id":"flag-a","name":"synthetic_feature","value":"enabled","evidence_refs":["EV-flag-a"]}],
    "patch_observations": [{"id":"backport-a","fix_id":"FIX-a","kind":"vendor_backport","status":"present","commit":"vendor-commit-a","patch_id":"patch-content-a","changed_paths":["engine/synthetic.cc"],"evidence_refs":["EV-backport-a"]}],
    "condition_observations": [{"id":"condition-a","condition_id":"COND-a","status":"met","evidence_refs":["EV-condition-a"]}],
    "path_observations": [{"id":"path-a","path_id":"PATH-a","status":"reachable","evidence_refs":["EV-path-a"]}]
  },
  "fixes": [{"id":"FIX-a","commit":"upstream-commit-a","patch_id":"patch-content-a","changed_paths":["engine/synthetic.cc"],"evidence_refs":["EV-upstream-fix-a"]}],
  "advisories": [{
    "id": "ADV-synthetic",
    "browser": "Chromium",
    "engine": "V8",
    "vendors": ["SyntheticVendor"],
    "platforms": ["linux"],
    "architectures": ["x64"],
    "affected_versions": ["0.0.synthetic"],
    "fixed_versions": ["0.1.synthetic"],
    "required_build_flags": [{"id":"required-flag-a","name":"synthetic_feature","value":"enabled","evidence_refs":["EV-advisory-flag-a"]}],
    "affected_conditions": [{"id":"COND-a","evidence_refs":["EV-advisory-condition-a"]}],
    "required_paths": [{"id":"PATH-a","evidence_refs":["EV-advisory-path-a"]}],
    "fix_ids": ["FIX-a"],
    "evidence_refs": ["EV-advisory-a"]
  }]
}
```

## 解释关联结果

每个维度只有三种结果：

| 状态 | 含义 | 不能写成 |
|---|---|---|
| `match` | 两侧都有证据引用，且精确字段相同、声明前提已满足、路径可达或修复被有来源材料标为存在 | “目标必受影响”“补丁语义完全相同”“漏洞可利用” |
| `conflict` | 两侧证据在该维度明确不同，或前提未满足、路径不可达、修复被标为不存在 | “目标安全”；其它入口、构建或公告条件仍可能不同 |
| `unknown` | 任一侧缺值/来源，声明为 unknown，或没有足够关系可比较 | 隐式 match、隐式 deny 或完整覆盖 |

`scope.status` 组合 browser、engine、vendor、platform、architecture：任一明确冲突则为 `conflict`，全部有来源且匹配才为 `match`，其余为 `unknown`。版本另以 `affected_version_literal` 和 `fixed_version_literal` 输出，只表示精确字符串是否位于给定数组；工具不做大小、range、epoch、channel 或 ESR 解释。

修复关联分别输出：有来源的 `presence` 声明、commit/patch-id/changed-paths 精确比较及 `identity_alignment`。供应商回补的 commit 不同而 patch-id 相同可形成强关联线索；仍须人工核补丁上下文、依赖提交、供应商附加修改、编译包含关系和最终二进制来源。changed paths 相等不能替代 patch 内容，可达路径也不能替代补丁存在性。

实验输出比较 target association、完整构建身份、build flags 和各 fix 观察。只要版本、revision、哈希、平台、架构或配置有差异，就解释该差异是否会改变当前假设。`result_ref` 只关联已有结果；CLI 不读取或解释它，不因实验标签、崩溃/不崩溃自动赋 finding/coverage 状态。

顶层始终输出 `applicability: not_evaluated` 和 `security_conclusion: not_evaluated`。`match/conflict/unknown` 是对账结果，最终人工结论仍须写成“公告条件如何适用于这一真实构建、修复如何进入该二进制、入口是否可达、实验覆盖到哪一层”。未得到这四部分的一致证据时保留具体缺口，不给自动漏洞判定。

## 离线执行与复核顺序

1. 先锁定运行二进制哈希及 runtime evidence，再录版本/revision；找不到实际二进制时不要用依赖包代填。
2. 从官方公告提取原始适用条件；精确字面值与需人工求值的条件分开记录。
3. 从官方源码和供应商材料建立 fix 与 backport 关系；patch-id 的生成模式必须一致，依赖/后续提交另列人工项。
4. 用 build flags、组件编入证据和输入到代码的路径材料填写 observations；阴性观察只覆盖对应配置和入口。
5. 运行 `build-check` 后逐项处理 `manual_review` 与 `missing_fields`。只有新证据改变字段、条件或路径时才重跑；不要靠重复同一 manifest 增加置信度。

