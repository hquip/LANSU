# ascgo

Android APK / DEX 的按需反编译与交叉引用检索工具。原生 Go 实现，**零外部依赖**。

这是 [MG1937/ASC](https://github.com/MG1937/ASC) 的重写。原版的核心洞见很好：编译产物本身已经是高度结构化的数据库，
没必要为了「以后查得快」先花几十分钟建一遍全局索引。ascgo 保留了这个思路，
但把整条链路——ZIP 解析、DEX 解析、反编译器——全部重写为原生 Go。

## 与原版的关系

原版 ASC 做的是「快速定位 + 在内存里拼出一个最小自洽的 DEX」，
真正把字节码变成 Java 的那一步交给了 **androguard 的 DAD 反编译器**
（`src/asc_core/utils/decompiler.py`，还打了几处 monkey patch 来绕开它的性能瓶颈）。

这个项目里的反编译器是从零写的：CFG 构造、支配树与后支配树、SSA 构造与 phi 剪枝、
类型推导、表达式内联、控制流结构化、泛型签名与注解恢复、Java 输出。

原版另外两块也重新实现了：**AXML 解析器**（`internal/axml`，
原版用 androguard 读 `AndroidManifest.xml`）和**图形界面**（`internal/web`，
原版是 3263 行 tkinter）。

前端使用 HTML/CSS/JS，无框架无构建步骤。`go.mod` 里没有一条 `require`。

一个直接后果是：原版为了喂给 androguard 而存在的「重建最小 DEX」那一整套
（`dex_builder` / `dex_constructor` / `dex_remapper`，1196 行）在这里**不需要**。
那是为了绕开 Python 的慢——只把用得上的部分抠出来重新拼一个 DEX，好让下游少解析一点。
Go 直接按需反编译单个类就够快，重建 DEX 只是白白多一层可能出错的转换。

## 安装与使用

需要 Go 1.27.2 或更新版本；启用默认的 `GOTOOLCHAIN=auto` 时，Go 会自动下载所需工具链。

```bash
go build -o bin/ascgo ./cmd/ascgo
```

Windows 下也可以构建到项目根目录：`go build -o ascgo.exe ./cmd/ascgo`。

```
ascgo getclass  <apk|dex> <类名> [选项]
ascgo findrefs  <apk|dex> string <子串> [选项]
ascgo findrefs  <apk|dex> type   <子串> [选项]
ascgo findrefs  <apk|dex> method [方法名] [--class C] [--fuzzy-class] [选项]
ascgo findrefs  <apk|dex> field  [字段名] [--class C] [--fuzzy-class] [选项]
ascgo list      <apk|dex> [子串] [选项]
ascgo dump      <apk|dex> -o <目录|xx.zip|xx.tar.gz> [-f 子串] [-x 子串] [选项]
ascgo gui       <apk|dex> [--port N] [--no-open]

通用选项:
  -o, --output   结果同时写入文件（dump 时是目录或压缩包）
      --threads  并发数，默认取 CPU 核数
      --debug    打印各阶段耗时

dump 专有:
  -f, --filter   只反编译类名含该子串的类（不分大小写）
  -x, --exclude  排除类名含该子串的类，可与 -f 叠加
  -a, --all      连第三方库一起反编译（默认只出应用自己的包）
```

**`dump` 默认只输出应用自己的代码**，包名取自 `AndroidManifest.xml`。
一个 APK 里的类绝大多数不是它自己写的——a2dp.Vol 的 1353 个类里 1235 个是
android support，抖音的 581842 个里只有 99582 个在 `com.ss.android.ugc.aweme` 下。
反编译 kotlin 运行时和 okhttp 没有意义，而它们占掉九成的体积。

类名三种写法都认：`Lcom/poc/Main;`、`com.poc.Main`、`com/poc/Main`。

```bash
ascgo getclass app.apk com.poc.Main -o Main.java
ascgo getclass app.apk Main --fuzzy              # 子串匹配，命中多个就全出
ascgo findrefs app.apk string token
ascgo findrefs app.apk method onCreate --class android.app.Activity
ascgo findrefs app.apk field mContext --class support --fuzzy-class
ascgo list app.apk okhttp
ascgo dump app.apk -o out/                       # 只出应用自己的代码
ascgo dump app.apk -o src.tar.gz                 # 同上，压缩包小 7.7 倍且更快
ascgo dump app.apk -o all.tar.gz --all           # 连第三方库一起
ascgo dump app.apk -o aw.tar.gz -f com.ss.aweme  # 自己指定要哪个包
ascgo dump app.apk -o src.tar.gz -x "LX/"        # 别要 X 包下的混淆类
ascgo gui  app.apk
```

`dump` 的 `-o` 按后缀决定形态：`.zip` / `.tar.gz` / `.tgz` 写压缩包，其余当目录。
大样本上这不是「省点空间」的问题，见下面「输出体积」。

`-f` / `-x` 都能写多个模式，逗号分隔，命中任一个即可：
`-f "aweme/im,aweme/feed"`、`-x "LX/,Lkotlin/"`。

匹配对象是**完整描述符**（`Lcom/foo/Bar;`）。以大写 `L` 开头的按前缀匹配，
其余按子串——`-x "LX/"` 精确排掉顶层包 `X`，`-f aweme` 则是子串。
`.` 一律当 `/` 处理，所以 `com.foo` 和 `com/foo` 等价。

`findrefs` 的 `--class` 过滤的是**被引用者**所属的类，不是调用方。
`findrefs method onCreate --class android.app.Activity` 找的是「谁调用了 Activity.onCreate」。

输出格式：`<dex 名> | <所在方法> | matched=(<命中的目标>)`。

`getclass`、`list`、`findrefs`、`dump` 遇到 DEX 解析、输出写入或收尾错误时返回非零退出码，并报告具体错误。
结果输出会比较实际文件身份，拒绝覆盖输入 APK/DEX；相对路径、硬链接和符号链接别名也受保护。
工作区会把解析 goroutine 内的输入解析异常转换成错误，避免整个进程崩溃。

引用检索支持直接引用，以及方法句柄和 `invoke-custom` 调用点中的间接成员引用。
DEX 字符串按 MUTF-8 处理，补充平面 Unicode 类型名也可精确定位。

## 图形界面

```bash
ascgo gui app.apk
```

起一个只监听回环地址的 HTTP 服务并打开浏览器。类树（按包分层、单传的包链压成一行）、
标签页、Java / XML 语法高亮、点标识符高亮同名出现、`Ctrl+F` 文件内查找、
五种搜索（类名 / 字符串 / 类型 / 方法 / 字段）、结果面板二次过滤、`AndroidManifest.xml`
查看、亮暗主题切换。

GUI 支持 `F2` 重命名和行注释，编辑按 APK/DEX 的内容指纹与类名隔离。
编辑、主题和布局保存在本机用户配置目录下的 `ascgo/gui`，Windows 为 `%APPDATA%\ascgo\gui`。
重启程序、改变端口或更换浏览器后可恢复；不同内容的同名文件、同一应用的不同版本分别保存编辑。
当前浏览器中带内容指纹的旧编辑可迁移到本机存储；更早按文件名保存的记录仍保留在浏览器中，
不会自动套到另一个文件。

多个窗口编辑同一类时，保存使用版本校验；旧版本的修改会提示冲突，保留草稿，
不会静默覆盖另一个窗口已保存的编辑。可查看已保存版本或恢复自己的草稿，再明确选择如何处理。

**为什么是浏览器而不是原生窗口。** Go 没有标准库 GUI，`fyne` / `wails` 之类都得往
`go.mod` 里加 `require`，而「零外部依赖」是这个项目最硬的一条性质，不值得为一个界面破掉。
`net/http` + `embed` 全在标准库内，前端手写无框架、无构建步骤，产物仍是单个自包含二进制。

**本机服务不等于安全**，所以有三道：

- 只 `Listen` 在 `127.0.0.1`，外网连不上；
- 校验 `Host` 头。这一条挡的是 DNS rebinding —— 浏览器的同源策略拦不住「域名解析到
  127.0.0.1」，恶意页面可以让 `evil.com` 指向本机再用 JS 读走响应，但它发出的请求里
  `Host` 是 `evil.com`，只认本机名就能挡掉（`TestHostOK`）；
- 每次会话一个随机令牌，挡同一台机器上的其他程序。令牌只在首次打开的 URL 里出现，
  之后转存进 `HttpOnly` + `SameSite=Strict` 的 cookie，并把地址栏重定向到干净 URL——
  留在地址栏里的令牌迟早会被连着链接一起复制出去。

默认端口由系统分配（`--port 0`）。固定端口会在同时开两个 APK 时撞车，
而被别的程序占用时报出来的错误对用户毫无意义。

## 相比原版的改进

### 1. findrefs 在 Python 3.10 上根本跑不起来

原版 `insn_locator.py:57` 用了原子组 `(?>...)`，这是 Python **3.11** 才加进 `re` 的语法。
在 3.10 上四个 findrefs 子命令全部崩在 worker 进程里，抛一个和真实原因毫无关系的
`re.error: unknown extension ?>`，而 README 里没有任何版本声明。

### 2. 输出是合法的 Java

原版对同一个类的输出：

```java
public static final boolean DEBUG = False;   // Python 字面量，Java 编译不过
public BuildConfig()
{
    return;                                   // 构造器里的裸 return，且没有 super()
}
```

ascgo：

```java
public static final boolean DEBUG = false;
public BuildConfig() {
    super();
}
```

### 3. 输出顺序是确定的

原版用 `ProcessPoolExecutor`，按**完成顺序**回收结果，所以多 DEX 的 APK 每跑一次
findrefs 行序都不一样，没法 diff、没法进快照测试。
ascgo 用 goroutine 并行、按**输入顺序**发射结果（`internal/scan/workspace.go`），
并发数从 1 调到 64 输出逐字节相同——这条性质有测试盯着（`TestForEachOrdered`）。

### 4. 找不到类时给候选

原版直接抛 `ValueError: Class Lx/y/Z; not found in APK.`，用户只能自己去列类名。
而实际用起来最常见的失败不是类真的不在，是包名记错了、或者类名多打少打了一个字母：

```console
$ ascgo getclass app.apk com.foo.EditDevice
错误: Lcom/foo/EditDevice; 不在 app.apk 里（共 1353 个类）

是不是想找:
  La2dp/Vol/EditDevice;
  La2dp/Vol/EditDevice$1;
  ...

加 --fuzzy 可以直接按子串匹配。
```

候选匹配落在**末段类名**上，因为记错的几乎总是包名——类名反倒是唯一记得准的那段。
包名记错、末段多打或少打一截、字母拼错或调序（`EditDevcie`）都能命中，
真不存在的类则安静地什么都不提示。

### 5. 多出来的子命令

`list`（列类名，支持子串过滤）和 `dump`（整包反编译到源码树）原版没有。
`dump` 会先算一遍互不冲突的落地路径，不然大小写不同的类名在 Windows 上会互相覆盖，
见下面「写成功了，文件却没了」。
`gui` 原版有（tkinter），这里重写成本机 HTTP 服务 + 浏览器，见上面「图形界面」一节。

### 6. 输入格式

除了 APK，裸 `.dex` 文件也能直接作为输入。

## 性能

样本 `a2dp.Vol_137.apk`（807 KB，1 个 DEX，1353 个类）。每项预热 3 次后取 25 次最小值，
独立跑两轮再取小。「内部」是两边 `--debug` 各自报的耗时，不含进程启动。
「提速」是**内部耗时**之比（和 `cmd/bench` 的口径一致，跑一遍就能对上）。

| 任务 | ascgo 墙钟/内部 | ASC(py) 墙钟/内部 | 提速 |
| --- | --- | --- | --- |
| getclass 小类 BuildConfig | 29ms / 12ms | 362ms / 183ms | ~16x |
| getclass 大类 EditDevice | 33ms / 17ms | 451ms / 266ms | ~16x |
| findrefs string token | 35ms / 16ms | 跑不起来（见上） | — |
| findrefs type a2dp/Vol | 34ms / 17ms | 跑不起来 | — |
| findrefs method onCreate | 36ms / 18ms | 跑不起来 | — |
| findrefs field mContext | 36ms / 18ms | 跑不起来 | — |
| list 全部类名 | 28ms / 12ms | 无此功能 | — |
| dump 整包（1353 个源文件） | 1025ms / 1002ms | 无此功能 | — |

空跑地板（只启动进程、什么都不干）：ascgo 18ms，python 147ms。
墙钟里有这一份固定开销，任务越小它占比越大——上面六个小任务的墙钟全落在 28~36ms，
彼此之间的差异已经小于噪声，不要拿它们互相比较。

**这张表能读几位有效数字。** 同参数跑两遍，30ms 上下的行之间相差最多 20%
（`list` 那一行一轮 28ms、一轮 45ms，工具自己就报了它离散度 21%）。
所以小任务只写到整毫秒、提速只给一位数量级。

**墙钟不能跨版本比。** 这一轮的空跑地板是 18ms，上一版 README 记的是 15ms——
空跑地板只是启动进程、什么都不干，和反编译代码毫无关系，两轮独立测量都落在 18.4~18.5ms，
所以那是机器基线整体慢了约 20%，不是代码回归。要判断改动有没有拖慢代码，
只能在同一时段前后各测一次；跨版本对比这张表的绝对值没有意义。

`dump` 从上一版的 822ms（内部）涨到 1002ms，两个原因叠在一起：上面那 20% 的基线漂移，
外加结构化改跑两趟带来的真实开销 +7%（同时段前后测得 822ms → 896ms）。
换到的是 4096 处悬空 `goto` 归零，详见下面「值得记下来的几个坑」。

复现：`go run ./cmd/bench -n 25 -warmup 3`。这个对拍工具自己会编译 ascgo、预热、取最小值，
跑完还会报出**采样离散度**（中位数比最小值高多少）——这个数一大，表里的墙钟就不该细读。

它还有两条不肯让步的地方：

- **非零退出一律算失败**，哪怕已经吐了几百行输出。原版 findrefs 崩溃前照样打一堆
  traceback，按「有输出就算跑通」来判的话，量到的是它崩溃的速度。
- **预热不止一次**。Windows Defender 会在可执行文件第一次运行时扫描它，而这个工具
  每次都现场编译 ascgo。只预热一次的那个版本，空跑地板在两次运行间从 12.5ms 跳到
  20.9ms，小类那一行的墙钟一度比大类还慢——而两者的内部耗时明明只差 2ms。

> 为什么不用 shell 脚本计时：`date +%s%N` 每取一次时间戳就 fork 一个进程，
> 在 Windows 上这一下就是 100~300ms，比被测任务本身还大。最早的 bash 版本给每个 Go 任务
> 都报了个「~90ms」，全是这个噪声。

### 真实规模：抖音

上面那张表的样本只有 1353 个类。拿一个真实的商业 APK 压一遍（327.7 MB，
**58 个 DEX、解压后 469 MB、581842 个类**，混淆过）：

| 操作 | 耗时 |
| --- | --- |
| `list` 列出全部 581842 个类名 | 2.0 s |
| `getclass` 单个类（含在 58 个 DEX 里定位） | 1.0～1.8 s |
| `findrefs string` / `type` / `field` | 1.6～1.8 s |
| `findrefs method onCreate`（8419 条命中） | 2.2 s |
| GUI `/api/classes`（19.9 MB JSON） | 0.24 s |
| GUI `/api/manifest`（611 KB 的 AndroidManifest） | 0.05 s |
| GUI `/api/source` 单个类 | 5 ms（缓存命中） |
| `dump` 默认（应用自己的 99486 个类 / 63.58 MB） | 1 min 8 s |
| `dump -f aweme/im`（12253 个类 / 约 8 MB） | 约 20 s |
| `dump --all` 到目录（581842 个源文件 / 1.92 GB） | 6 min 26 s |
| `dump --all` 到 `.tar.gz`（同上 / 260.63 MB） | 5 min 26 s |

`MainActivity` 反编译出来 2365 行、157 个方法，0 处反汇编兜底、0 个空方法体，
37 处未结构化的 goto（1.6%）。字段、静态初始化块、try/catch、if/else 都正常闭合。

**按需反编译在这个规模上才真正显出意义**：`--all` 摊到磁盘上是 1.9 GB、六分半钟，
默认只出应用自己的代码是 63.58 MB、一分钟，再按模块切是几兆、几十秒，
而定位单个类只要 1 秒多——绝大部分还花在「在 58 个 DEX 里找它」上。

两个值得记的观察：

- **混淆器会生成 Java 里非法的类名。** 抖音的 `LX/00kn;` 反编译出来是 `class 00kn`——
  数字开头，`javac` 不接受，但 Dalvik 校验器接受。ascgo 照原样输出，不改名：
  改了就对不上 `findrefs` 的结果，而这份输出的用途是读和 grep，不是重新编译。
- **60% 的类挤在一个包里。** `LX/` 下有 347772 个类且没有子包，这直接压垮了
  类树的渲染，见下面「扁平的大包」。
- **`dump` 曾经静默丢掉 45% 的类。** 581842 个类只落地 318072 个文件，
  而计数器报「失败 0」。见下面「写成功了，文件却没了」。

## 输出体积

和原版逐类对拍（`a2dp.Vol_137.apk` 里均匀抽 60 个类，两边各自 `getclass -o`）：

| | 原版 | ascgo | |
| --- | --- | --- | --- |
| 60 个类合计 | 151141 字节 | 141785 字节 | **−6.2%** |
| | 4616 行 | 4181 行 | **−9.4%** |
| 逐个比 | — | 更小 32 个 / 更大 28 个 | |

三个有代表性的类：

| 类 | 原版 | ascgo |
| --- | --- | --- |
| `BuildConfig`（最小的） | 419 B / 14 行 | 417 B / 14 行 |
| `main` | 41733 B / 979 行 | 40817 B / 955 行（−2.2%） |
| `EditDevice` | 28839 B / 769 行 | 24606 B / 655 行（**−14.7%**） |

行数降幅（−9.4%）比字节降幅（−6.2%）大，省的是**行**不是字符——大类上主要来自
表达式内联消掉的中间变量声明。

### 砍掉的是零信息量的行，不是信息

一个 702 行的类里量出 46 行（4.7% 字节 / 6.6% 行）纯废行：

| | 行数 | 说明 |
| --- | --- | --- |
| 自引用内部类的 import | 13 | `import a2dp.Vol.EditDevice.1;` —— **语法上就不成立** |
| 简名没在正文出现的 import | 9 | 收集阶段登记了，正文里一个字都没写 |
| 独占一行的 `/* synthetic */` | 23 | 挪到声明同一行，信息不丢 |
| `/* 源文件: EditDevice.java */` | 1 | 和类名一致时纯重复 |

前两条的成因见下面「一个永远为假的条件」。

**import 不是往下压的杠杆。** 字节构成（两边都是全量统计，不是抽样）：

| | a2dp.Vol（1353 个类） | 抖音（36686 个类 / 179 MB） |
| --- | --- | --- |
| 代码 | 86.2% | 88.0% |
| import | 6.2% | **10.4%** |
| package | 0.8% | 1.4% |
| 空行 | 0.2% | 0.2% |

混淆样本上 import 翻了一倍——`X/` 包下的类互相引用得厉害，一个类动辄
几十行 `import X.01CJ;`。但即便如此，全删也只省 10%，换来的是没法看出
`List` 是哪个 `List`、这个类到底依赖了谁。

其中 0.8% 的 import **简名本身就不是合法 Java 标识符**（`import X.00eb;`，
数字开头）。这一条和上面删掉的 `import ...EditDevice.1;` 看着像，性质完全不同：
内部类在外部类里天然可见，那行 import 零信息；而 `X.00eb` 是跨包依赖，
名字不合法是**混淆器**干的，信息是真的，删了就看不出依赖。所以留着。

### 最大的那个杠杆是「不反编译不该反编译的东西」

一个 APK 里的类绝大多数不是它自己写的。`dump` 默认只输出
`AndroidManifest.xml` 里那个包底下的类：

| 样本 | 默认 | `--all` | 差 |
| --- | --- | --- | --- |
| a2dp.Vol_137.apk | 118 个类 / **52.6 KB** / 0.13 s | 1353 个类 / 483.7 KB / 0.9 s | 9.2x |
| 抖音 | 99486 个类 / **63.58 MB** / 1 min 8 s | 581842 个类 / 260.63 MB / 5 min 26 s | 4.1x |

跳掉的是 android support、kotlin 运行时、okhttp、bouncycastle、各家 SDK——
网上就有源码的东西。反编译它们不产生任何信息，只是让 `grep` 变慢、
让「这个类到底是不是应用自己的」变难判断。

命令行会把这个决定说出来，不静默：

```console
$ ascgo dump douyin.apk -o src.tar.gz
写出 99486 个源文件到 src.tar.gz（失败 0，63.58 MB）
只反编译了应用自己的包 com.ss.android.ugc.aweme，跳过 482356 个第三方库/框架的类（要全部加 --all）
```

裸 DEX（没有 manifest）、manifest 里读不出 package、以及用户自己给了 `-f` 时，
都退回全量——那几种情况下我们并不比用户更清楚他要什么。

### 再往下就是压缩

抖音 `--all`（327 MB APK / 58 个 DEX / 581842 个类），全部实测：

| 形态 | 大小 | 每类 | 压缩比 | 耗时 |
| --- | --- | --- | --- | --- |
| 目录树（磁盘占用） | 2.95 GB | — | — | 6 min 26 s |
| 目录树（真实内容） | 1.92 GB | 3457 B | 1x | 同上 |
| `.zip` | 527.52 MB | 951 B | 3.81x | 5 min 15 s |
| `.tar.gz` | **260.63 MB** | **470 B** | **7.72x** | 5 min 26 s |

**写压缩包比写目录树快一分钟。** 直觉上压缩是额外开销，实际反过来：deflate 一个
5 KB 的类是几十微秒，而 `MkdirAll` + `WriteFile` 一个小文件在 NTFS 上是几百微秒。
58 万次系统调用比 58 万次 deflate 贵，所以压缩包既小得多又快 16%。

**单流压缩比 zip 好整整一倍**（7.72x vs 3.81x，2.02 倍）。反编译出来的文件彼此
高度相似（满是重复的 `this.` / import / 修饰符），单流能跨文件共享字典，
而 zip 规范要求每个条目独立解压，享受不到。提高 zip 的 deflate 级别几乎没用
（3.25x → 3.27x），换 bzip2 反而更差（3.04x，小文件上块头开销压过收益）。

**规模越大单流越占优**：1353 个类的样本上 tar.gz 是 6.34x，58 万个类上是 7.72x；
zip 则是 3.25x → 3.81x，涨幅小得多——它本来就不跨文件共享字典。
我先按小样本的比例投影出「zip 约 590 MB / tar.gz 约 300 MB」，实测是
527.52 MB / 260.63 MB，两个都偏保守 13%。

顺带一个副作用：把条目顺序定死（按 DEX 序）之后，tar.gz 还小了 5.6%——
同一个 DEX 的类聚在一起，相邻文件更像，gzip 字典命中更好。

### 还想更小：按模块切

默认输出已经只剩应用自己的代码了，再往下就得挑模块。抖音实测配方
（`-o xx.tar.gz`，都真跑过）：

| 想要的东西 | 参数 | 类数 | 大小 | 耗时 |
| --- | --- | --- | --- | --- |
| 连第三方库 | `--all` | 581842 | 260.63 MB | 5 min 26 s |
| 去掉混淆包 | `--all -x "LX/"` | 234070 | 161.92 MB | 2 min 34 s |
| 全部 `com.ss.android` | `-f com.ss.android` | 107236 | 69.12 MB | 1 min 24 s |
| **默认** | — | 99486 | **63.58 MB** | 1 min 8 s |
| **八个核心功能模块** | `-f "aweme/im,aweme/feed,aweme/search,aweme/profile,aweme/shortvideo,aweme/commerce,aweme/discover,aweme/homepage"` | 36686 | **24.98 MB** | 37 s |
| 只看私信 | `-f aweme/im` | 12253 | 约 8 MB | 约 20 s |

最后那两行才是逆向分析真实的样子：要看私信就看私信，
八个模块 24.98 MB 已经覆盖「私信 + 信息流 + 搜索 + 个人页 + 拍摄 + 电商 +
发现 + 首页」的完整实现。

换算率（tar.gz 后），用来估自己的样本：

| 类的成分 | 每类 |
| --- | --- |
| 普通应用（a2dp.Vol） | 366 B |
| 混淆小类为主（抖音 `--all`） | 470 B |
| 业务代码为主（抖音默认） | 670 B |

**过滤掉混淆包反而拉高了每类均值**（470 → 670 B/类）：`LX/0ZZZ;` 那些类又小又碎，
留下的业务类才是大头。所以「砍掉 60% 的类」不等于「砍掉 60% 的体积」。

**「更小」和「更全」在 `--all` 口径上是直接冲突的。** 修掉路径撞车之后总量从
1.38 GB 涨到 1.92 GB——旧的数字小，恰恰因为它丢了 45.3% 的类。
能同时成立的只有逐类口径，而那也是唯一和原版同口径的比较（原版没有整包 dump）。

## 反编译质量

以下是原有版本对 testdata 下全部样本的测量（8 个 DEX + 2 个 APK，2982 个类 / 22690 个方法 / 20531 个有代码）。
反编译逻辑更新后，输出行数等数值可能变化；当前结果以测试日志为准：

| 指标 | 数值 |
| --- | --- |
| 退化为反汇编兜底 | **0** |
| 结构化时丢失基本块 | **0** |
| 类型不自洽（19870 个方法体） | **0** |
| catch 形参有问题（1160 个 catch 子句） | **0** |
| 悬空标签（19870 个方法体） | **0** |
| 未能完全结构化 | 88（占有代码方法的 0.43%，降级为带标签的 goto，代码不丢） |
| 输出 | 250675 行 |

这几个 0 不是靠眼看出来的，是几条可判定的不变式，各有测试守着：

- **`TestNoBlockLost`** — 每个方法的每个可达基本块都必须被输出阶段标记为已输出。
  「悄悄丢代码」是简易反编译器和能用的反编译器之间的分水岭，所以单独精确验证。
- **`TestTypeCoherence`** — Java 里基本类型和引用类型永远不能互相赋值、比较、参与算术。
  这条性质不需要类作用域信息就能判定，误报率为零，因此可以对整个语料跑。
  它一口气抓出了两个所有既有测试都没发现的 bug（见下）。
- **`TestCatchVarSanity`** — catch 形参的类型必须和子句捕获的类型一致；
  catch 体里不能重复声明形参（那会遮蔽掉它）；不能残留没有右值的赋值。
  同样零误报，同样对整个语料跑。
- **`TestLabelCoherence`** — `goto` / `break label` / `continue label` 引用的标签，
  必须真的在同一个方法体里定义过。纯粹是方法体内部的名字解析，不需要任何类型信息，
  所以判定是精确的。它当初报出 4096 处悬空 `goto`（分布在 1664 个方法里），
  比「未能结构化」那一档严重一个数量级——而在它存在之前，没有任何测试看得见这件事。
- **`TestDecompileAllSamples`** — 非 void 方法必须有方法体，否则生成的 Java 编译不过。

这几条不是摆设，每条都验证过**非空**——把对应的修复关掉，它们立刻报错：
`TestCatchVarSanity` 报 822 处，`TestLabelCoherence` 报 3517 处。
`TestPhiPruneEffect` 则直接对比开/关剪枝两种模式的 phi 数（35 对 7），
剪枝一旦失效两边就相等，立刻报错——它当初正是这么把「参数收下了却没用」揪出来的。

验证命令：`go test ./...`；支持 race 检测的环境可运行 `go test -race ./...`。

除语料上的结构与编译检查外，回归测试也覆盖可能抛异常的未使用运算、浮点 NaN 与正负零，
以及 `invoke-polymorphic` 的调用点参数和返回类型。这些行为不能仅凭 Java 编译通过来验证。

## 架构

```
cmd/ascgo        CLI（getclass / findrefs / list / dump / gui）
cmd/bench        与原版 Python 的对拍基准
cmd/disasm       规范化反汇编，用于和 androguard 交叉验证解码器

internal/apk     ZIP 解析 + mmap。STORED 条目零拷贝直接切片
internal/dex     DEX 容器解析、指令解码（表由 AOSP 的 dex_instruction_list.h 生成）
internal/axml    Android 二进制 XML（AXML）解析 -> 文本 XML
internal/scan    多 DEX 工作区：goroutine 并行 + 按输入顺序发射
internal/findrefs  string / type / method / field 交叉引用检索
internal/decompile 反编译器
internal/web     图形界面：本机 HTTP 服务 + embed 进二进制的前端
embedded         供桌面宿主调用的公开 API（inspect / list / class / refs / dump）
```

反编译流水线（`internal/decompile/pipeline.go`，阶段表是唯一真源）：

```
BuildCFG          切基本块，连正常边与异常边
ComputeDom        支配树 —— SSA 重命名要用
Lift              字节码 -> IR，同时插 phi（按活跃性剪枝）
markEscapes       标出跨块使用的值   ─┐ 内联的前提
countUses         统计使用次数       ─┘
propagateConsts   字面量无视使用次数地铺开，为数组字面量还原让路
inline            块内单次使用的临时值内联
dropFoldedCtors   清掉已折进 new 表达式的构造器调用
deadCodeElim      删无人使用、无副作用且不会抛异常的定义
destructPhis      phi web 并查集合并（不插 move，避免凭空多出几十行 a = b;）
canonicalize      把所有 Var 引用换成并查集代表
threadEmptyBlocks 摘掉 d8 留下的空转发块（必须在 phi 消解之后）
ComputePostDom    后支配树（含异常边），一般判断用
ComputeNormalPostDom  只走正常边的后支配树，专供 if/else 求汇合点（理由见下）
FindLoops         循环识别
------------------ 以上由 Analyze() 完成 ------------------
Structure         区域式结构化 -> if / while / for / switch / try
Cleanup           数组字面量、三元、复合赋值、for 还原、表达式窥孔
PropagateTypes    自顶向下类型传播
```

阶段表写成数据而不是一串语句，是因为调试工具要给每一步单独套超时
（`TestPinpoint`）。让它自己再抄一遍顺序的话，抄的那份迟早和生产路径对不上，
到时候它会信誓旦旦地报「卡在 X 阶段」，而真正卡住的是它根本不知道的那一步。

## 值得记下来的几个坑

**phi 剪枝的参数被静默忽略了。** `placePhis(defsites, live)` 收下了 `live` 却从头到尾没用过。
Go 允许未使用的**参数**（只禁未使用的局部变量），所以编译干干净净，
整个剪枝功能是死的，而所有测试照样全绿。加上活跃性判断后，
样例方法的 phi 从 35 个降到 7 个，一整片类型混乱跟着消失。
——「输出没变化」时，先去读那个函数体，别急着怀疑算法。

**`invoke` 和它的 `move-result` 必须在同一个基本块里。** 结果值只存在于这两条指令之间的缝隙里。
d8 生成的 try 区间经常正好卡在这条缝上，切开之后 `move-result` 就找不到来源，
只能填一个假的 null，再顺着 phi web 把错误类型传染出去。
修法是把 try 的起止地址往后推过所有 `move-result`——`move-result` 不抛异常，
所以推移是保语义的，而且能保证端点落在块边界上。
（反过来「只是不把它标成 leader」不行：起点标不上的话 `ByAddr[StartAddr]` 查不到，
整个 try 区间会被放弃，catch 块凭空消失。）

**Dalvik 的 `const/4 v0, 0` 同时是整数 0 和 null。** 指令里没有任何区别。
所以一条值链上同时出现 int 和引用类型时，来源必然是那个兼作 null 的 0——
真正的 int 和对象在同一个寄存器里汇合是过不了校验器的。
`MergeType` 因此对「int 家族 撞上 引用类型」一律取引用类型（long/float/double 不适用，那是真的坏了）。

**`move-exception` 的占位赋值。** 提升阶段要给它留一个定义点，
好让内联、死代码消除、phi 消解看得见这个值；但异常对象的「来源」写不出表达式。
这条占位赋值如果没在输出前删掉，打出来就是 `Throwable throwable = ;`，
还会在 catch 体里声明一个同名变量把形参遮蔽掉。语料里有 404 处。

更隐蔽的是并查集那一层：几个 handler 复用同一个 Dalvik 寄存器时，
它们的异常变量会被并进一个 phi web，`IsCatch` 标记打在原始 Var 上而代表是另一个对象，
标记就丢了——剩下的 17 处是这么来的。同一个原因还带来第二个症状：
所有 catch 子句共享一个变量，名字只能有一个，于是出现
`catch (ClassNotFoundException noSuchMethodException)`。
Java 里每个 catch 子句自成作用域，所以可以给每个子句拆一份自己的变量——
前提是先确认这个变量确实只在各 catch 体内部出现，否则拆完引用就断了。

**异常边会毒化后支配关系。** try 区里**每个**块都有一条通向 handler 的边，
于是「从这个 if 出发，所有路径都必然到达」的那个点，被推到 handler 与正常流重新汇合之处——
对 try 里的 if 来说通常压根不存在，`IPDom` 直接是 -1。

后果不是「少优化一点」。汇合点求不出来时，结构化器会把汇合块直接摊进先访问到的那条分支，
另一条分支只剩一句指向它的 `goto`，而那个块是正常输出的、身上没有标签——
`// goto L009f` 而全文没有 `L009f:`。语料里 4096 处，分布在 1664 个方法里。
修法是额外建一棵**只走正常边**的后支配树专供 if/else 求汇合点；
忽略异常边是安全的，因为 `try { }` 的边界由 `emitTry` 的 bodyStop 独立把守。
汇合点求得出来之后 if/else 能正常闭合，未能结构化的方法也跟着从 153 降到 88
（153 这个数的来历见下面那条 d8 拆 try）。

**标签必须在块被摊进语句树的那一刻就挂上。** 之后再没有任何记录能指出某个块从哪一句开始，
所以「先结构化、回头补标签」做不到；而「哪些块会被 goto 引用」偏偏要等结构化跑完才知道。
于是结构化跑**两趟**：第一趟只用来收集 goto 的目标集合，第二趟照着它精确加标签。
代价是 `dump` 慢 7%，换掉 4096 处骗人的跳转。

（顺带一个反直觉的地方：goto 的目标块一定有 ≥2 个前驱，因为只有已经输出过的块才会被 goto
引用——唯独**空块**例外，它在 `blockStmts` 里走的是提前返回那条路。漏掉这一支时，
两趟结构化只把悬空标签从 626 降到 617，看起来像是整个思路错了。）

**d8 会把一个源码级的 try 拆成好几个 `try_item`。** 它把 if 的某条分支整段搬到方法末尾，
被搬走的那段原本在 try 里，于是同一个 try 变成两三个区间共享一份 handler 列表。
`emitTry` 只展开了其中一个，其余区间里的块无人认领。合并它们是保语义的，但有两个前提：
handler 列表必须**逐项同序**相同（Dalvik 是首次匹配优先，换序就换语义），
且中间不能横着第三个 try 区间（否则外层 try 的保护范围会被悄悄放大）。
合上之后未结构化方法从 168 降到 153，还顺带消掉 96 个重复打印的 catch 子句。

**AXML 的 chunk 大小必须自己验一遍。** 「读 chunk 头 → 跳过 `size` 字节 → 读下一个」
这个循环里，`size == 0` 会让偏移原地不动，即死循环；`headerSize > size` 同样能把偏移
推回去。畸形的 `AndroidManifest.xml` 是很便宜的反分析手段，所以 `readChunkHeader`
显式要求 `8 ≤ headerSize ≤ size` 且整块落在文件内，越界就整个放弃解析。
两个 fuzz 测试（每个 7 字节前缀的截断、前 4KB 里每隔 3 字节的位翻转）保证任何输入都不 panic。

**属性名被抹掉时不要猜。** 混淆器会把字符串池里的属性名清空，只留 resource ID。
照着记忆里的 `android.R.attr` 表反查是很诱人的——但猜错的名字看上去和真的一模一样，
比留一个 `attr_0x01010003` 有害得多。同理，没有 `resources.arsc` 就还原不出
`@string/app_name`，那就只输出到 `@0x7f0a0001` 这一层为止。

**浏览器不让网页拦 `Ctrl+W` 和 `Ctrl+Tab`。** 原版 tkinter 里这两个键位是自由的，
搬到浏览器就抢不过「关闭标签页」「切换标签页」——`preventDefault` 对它们无效。
所以 GUI 里改成 `Alt+W` 关闭、`Alt+1..9` 跳转（`Ctrl+K` / `Ctrl+F` / `F3` 是可以拦的）。

**类描述符以 `;` 结尾，而 Go 1.17 起 `URL.Query()` 会丢掉含裸分号的查询串。**
`?class=Lcom/foo/Bar;` 里的 `class` 会**整个消失**，报出来的是「缺少 class 参数」，
和真正的原因（没做 URL 编码）差得很远。前端走 `URLSearchParams` 自然编码，
`TestAPISourceSemicolon` 把编码和未编码两种都钉住，免得哪天有人手写 URL 拼接。

**写成功了，文件却没了。** `dump` 抖音，计数器报「写出 581842 个源文件（失败 0）」，
磁盘上只有 318072 个——**静默丢掉 45.3%**，而每一次 `os.WriteFile` 都确实返回了 nil，
它只是覆盖掉了上一个类而已。撞车有三个来源，性质各不相同：

- **`$` 展开成目录后撞上真实存在的包。** `SourcePath` 把 `Lcom/a$b;` 变成
  `com/a/b.java`，而 `Lcom/a/b;` 也是这个路径。这一种和文件系统无关，Linux 上照样丢。
- **Windows 和 macOS 的文件系统不区分大小写。** 而混淆器是**冲着这个来的**：
  `LX/0ZZZ; LX/0ZZz; LX/0ZzZ; …` 八个类共用一个文件名。这是主要来源。
- **包名本身只有大小写不同。**

修法是给撞车的加 `~N` 后缀（`~` 不在 DEX 规范的 SimpleName 字符集里）。有三个要点：
组间按小写路径排序、组内按描述符排序，好让并行的 `dump` 结果可复现；每组字典序最小的
保留原名，免得换个版本再 dump 一次 diff 里全是重命名；分配时查一遍 `used` 而不是
只判「是不是组内第一个」——后者漏掉「上一组分出去的 `stem~1` 正好是这一组第一个成员的
原名」，`LX/a; LX/A; LX/a~1; LX/A~1;` 就能构造出来，而这条正是被
`TestUniqueSourcePathsTilde` 抓住的。修完 581842 全部落地，263770 个带了后缀，
318072 + 263770 恰好闭合。

真正的教训不在路径消解上，而在**成功计数器上**：`written++` 数的是「调用返回了 nil」，
不是「磁盘上多了一个文件」。这两者在有覆盖的情况下根本不是一回事。
`dump` 现在单独报出改名数和「不在索引里」的数，后者「不该发生」——
而上一版丢掉 45% 的那个 bug，形状恰恰就是「不该发生」。

**一个永远为假的条件，和它上面那句自信的注释。** `ImportSet.Resolve` 里写着

```go
// java.lang 与同包类型不需要 import；内部类（含 $）也不单独 import
if pkg == "java.lang" || pkg == is.pkg || pkg == "" || strings.Contains(short, "$") {
```

而 `short` 来自 `DescToJava`，那个函数第 99 行就把 `$` 换成了 `.`。所以最后那个条件
**永远为假**，注释说的事情从来没发生过：每个匿名内部类都老实生成一行
`import a2dp.Vol.EditDevice.1;`——语法上就不成立的一行。一个类里 13 条。

判断只能在 `Add` 里、拿到 `fq` **之前**做，因为 `$` 一没，`Lcom/A$B;` 和 `Lcom/A/B;`
就再也分不开了——这和上面路径撞车是同一个根源的两个症状。
顺带发现 `Name()` 里那句 `strings.ReplaceAll(base, "$", ".")` 同理是死代码。

**同一个类反编译两次，输出可以不一样。** 这条是在追查「压缩包为什么两次字节不同」
时撞出来的，比压缩包本身严重得多。`PlaceDeclarations` 直接 `range` 了一个
`map[*Var][][]declStep`，而 Go 的 map 遍历顺序是随机的——同一个位置要插入多个变量
声明时，谁先谁后就跟着随机：

```
-        String locTime2;
-        String str4;
+        String str4;
+        String locTime6;
```

全部样本里 74 / 2982 个类（2.5%）会漂。**症状不在单个类上**：绝大多数类照样稳定，
随手跑一次 `getclass` 什么都看不出来。坏掉的是产物的可比对性——两次 dump 出来的
源码树没法 diff，而拿它对比两个版本的 APK 时依赖的就是这个。修法是记一份变量首次
出现的顺序，按它遍历；这同时也让声明顺序跟着首次使用顺序，语义上更顺。
`TestEmitDeterministic` 把每个类反编译三遍比对（三遍而不是两遍：两个变量抢一个位置时，
两次正好撞对的概率是 1/2）。

**`find | head -5000` 不是随机采样。** 估算抖音 dump 的总体积时我拿前 5000 个文件算
平均值，得到 5408 B/类、外推 2.93 GB。实测是 **1.92 GB**、3457 B/类——差了 56%。
原因很蠢：遍历序前 5000 个恰好是 `android/`、`androidx/` 这些真实库代码，而占 60% 的
`LX/` 下混淆类小得多。**按目录序取前 N 个，取到的是排序靠前的那类东西，不是平均的那类。**

同一次测量里还有另一个错：`du -sh` 报 2.95 GB，我当成了内容大小。加上
`--apparent-size` 才是 1.92 GB——**1 GB 是 58 万个小文件的簇对齐浪费**，
和反编译出多少字节无关。

**扁平的大包会把「按包分层」这个前提整个抽掉。** 类树的隐含假设是包结构能把类分散开，
所以展开一个包渲染出来的东西是有限的。混淆器不认这个假设：抖音把 347772 个类
（占全部 58 万个的 60%）直接摊在 `LX/` 下面，一个子包都没有。展开它就是
34.8 万个 DOM 节点、45 MB HTML，浏览器当场卡死。
修法是单个包最多渲染 500 个类，剩下的留一行「…还有 N 个」——34.8 万个节点降到 788 个，
渲染从 338 ms 降到 6 ms。肉眼滚三十万行类名本来也不是找类的方式。

同一个假设在过滤那边也塌了一次，但症状不同：叶子有上限挡着，可命中散在几千个包里时，
**包本身**就能撑出 24.9 万个节点（在 58 万个类里过滤 `a`）。所以命中超过 5000 时干脆不展开——
一个字符的查询本来也不是在找什么具体的东西。

顺带挖出个更钝的问题：过滤是每敲一个键跑一次的，而
`ALL.filter(d => pretty(d).toLowerCase().includes(q))` 每次都要把 58 万个描述符
重新转一遍，约 450 ms。这份成本和命中多少无关——输到 `MainActivity` 只剩 155 个结果时
照付不误。改成载入时预计算一份小写数组之后，同样这一步是 26 ms。
**打字卡顿最容易被归给「结果太多」，但真凶往往是那个与结果数无关的固定成本。**

**别用被测常量决定测试数据的规模。** 上面那个 500 的截断，测试里写的是
`MAX_LEAVES + 250` 个类——看着挺合理，直到反向验证时把常量改成 999999，
测试跟着去构造一百万个类。`MAX_AUTO_OPEN` 那条更狠，改大之后测试要造一亿个类，
node 的 4 GB 堆直接爆掉，报出来的是 `heap out of memory`，
和真正要验的那件事（截断没生效）毫无关系。加了个 `guardConst` 把可测范围框住，
超了就明说「常量太大，测试得跟着改」。
反向验证本身也会踩坑，这就是为什么它值得真的跑一遍而不是想一遍。

**前端逻辑也得有测试，但不能把 node 变成构建依赖。** `internal/web/testdata/frontend_test.js`
把 `app.js` 整份读进来、剥掉末尾的 `init()`、在一个带最小 DOM 桩的函数作用域里求值，
再从同一个作用域里取出词法器和建树函数来测——测的是真正跑在浏览器里的那份代码，
而不是一份为了可测而抄出来的副本（副本迟早和本体不一致）。Go 侧用
`exec.LookPath("node")` 探测，没装就 `t.Skip`，产物本身仍然零依赖。

其中最容易写错的是词法器：注释和字符串必须在**同一趟**正则的同一个 alternation 里。
分两趟的话，先扫注释就会把 `"a // b"` 里的 `//` 当成注释开头，先扫字符串就会把
`// "not a string"` 里的引号当成字符串开头——两个方向各错一半，而单趟里
「同一起始位置谁先匹配谁赢」正好就是词法的正确语义。这两个用例互为对照地钉在测试里。

## 已知限制

- 88 个方法（0.43%）未能完全结构化，降级输出为带标签的 goto。代码不丢，但可读性差。
- 反编译目标是给人读和 grep：内部类各写各的文件，混淆产生的非法 Java 名称仍保留原名。
  已支持通过 DEX 注解恢复类、方法和字段的泛型签名；缺少签名元数据时仍使用擦除后的类型。
- 目标类声明不在当前 DEX、缺少可用的重载和泛型元数据时，部分引用参数的 Java 重载与泛型推断存在歧义。
  这类调用保留 `DEX proto` 注释，方便按原始参数描述符判断目标；输出不保证能直接重新编译。
- `internal/apk/mmap_windows.go` 里有一处 `uintptr` -> `unsafe.Pointer`，`go vet` 会报
  "possible misuse of unsafe.Pointer"。这是误报：那块地址来自 `MapViewOfFile`，
  根本不在 Go 堆里，GC 既不会移动也不会回收。Windows 的 `syscall` 包没有 `Mmap`
  （那在 `x/sys/windows`，会引入外部依赖），vet 也没有单行豁免语法。
  用 `go vet -unsafeptr=false ./...`；`go test` 默认的 vet 子集不含这一项，不受影响。
- AXML 只解析结构，不查 `resources.arsc`。所以资源引用停在 `@0x7f0a0001` 这一层，
  换不成 `@string/app_name`；属性名被混淆器抹掉时输出 `attr_0x01010003`。
- GUI 一次把整个类的源码渲染成 DOM，没做虚拟滚动。反编译产物的行数分布很偏：
  全部 testdata 的 2982 个类里，中位数 29 行、p90 189 行、p99 985 行，最大 3897 行，
  超过 2000 行的只有 8 个。这个量级下虚拟滚动的复杂度（查找跳转、`Ctrl+F` 计数都要
  兼顾「那一行还没渲染」）换不来什么；真碰上几万行的类会有明显的首次渲染延迟。
- 类树对超大包做的是**截断**而不是虚拟滚动：单个包一次最多渲染 500 个类，
  过滤命中超过 5000 时不自动展开。所以「肉眼滚完一个包的全部类」在大包上做不到，
  得靠过滤框或搜索面板。理由见下面「扁平的大包」那条。
- 类列表是一次性全量拉到前端的。58 万个类是 19.9 MB JSON，`/api/classes` 本身
  0.24 秒，但前端载入（含小写索引预计算）要 0.5 秒、首次建树 1.2 秒。
  再大一个数量级就该改成分页或服务端过滤了。
- `dump` 默认只出 `AndroidManifest.xml` 里那个包底下的类。代码放在兄弟包里的
  应用（manifest 写 `com.foo.app`，实现在 `com.foo.core`）会漏，用 `-f com.foo`
  放宽或 `--all` 全要。命令行每次都会报出跳过了多少个，数目不对一眼能看见。
- `dump` 出来的文件名不总等于类名：撞车的会带 `~N` 后缀。`--all` 下抖音有 45%
  的类撞车，而默认只出应用自己的代码时是 **0 个**——撞车基本都发生在
  「不同来源的代码凑到一起」的时候（大小写差异、内部类的 `$` 撞上真实包名）。
  想按类名精确定位，用 `getclass` 或 `list`，别对目录树做路径推算。
- `dump` 到压缩包时，一个 DEX 的源码要在内存里等前面的 DEX 写完（压缩包里的条目
  顺序必须确定，否则产物不可复现）。峰值约 `并发数 × 单个 DEX 的源码量`，抖音 8 核
  上是几百 MB。目录模式是并行流式写的，没有这份开销。
- `--filter` 是在算落地路径**之前**过滤的，所以同一个类在全量和过滤两种 dump 里
  可能落在不同路径。换来的是过滤后的产物自洽：`~N` 从 1 开始连续，不会出现
  「这个类叫 ~3，可 ~1 ~2 哪去了」。

## 调试

```bash
# 打印单个类的反编译结果
DUMP_FILE=a2dp.Vol_137.apk/classes.dex DUMP_CLASS='La2dp/Vol/BuildConfig;' \
  go test ./internal/decompile -run TestDumpSample -v

# 逐方法套超时，找出死循环的方法
go test ./internal/decompile -run TestWatchdog -v

# 再对单个方法逐阶段套超时，定位卡在哪一步
PINPOINT_FILE=Annotation_classes.dex \
PINPOINT_CLASS='Landroid/arch/lifecycle/ClassesInfoCache;' \
PINPOINT_METHOD=getDeclaredMethods \
  go test ./internal/decompile -run TestPinpoint -v
```
