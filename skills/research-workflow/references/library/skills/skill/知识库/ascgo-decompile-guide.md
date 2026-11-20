> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# ascgo 反编译速查（APK/DEX → Java 源，命令行）

> **定位**：`ascgo` = ASC 的原生 Go 实现，命令行把 `.apk` / `.dex` 反编译成 **Java 源码**（不是 smali）。App 逆向时**首选它抽料**（比 jadx-gui 快、产物小而全、能被 agent 直接调拿文本）；要图形浏览 / 看 smali+Manifest 再补 `jadx-gui` / `apktool`。本篇讲怎么用；**测什么**在 `mobile-app-test.md`。
>
> 二进制在框架内 `bin/ascgo.exe`（单文件零依赖，随 `bin/` 分发开箱即用）。也可走 **`ascgo` MCP**（`ascgo_list/findrefs/getclass/dump`，见文末「走 MCP」）。类名三种写法都认：`La2dp/Vol/main;` · `a2dp.Vol.main` · `a2dp/Vol/main`。

## 为什么逆 App 先用它

- **快**：单类 ~0.1s，全量 1353 类 → zip ~1s（实测 826KB 的 a2dp.apk）。jadx-gui 是交互式 GUI，全量导出通常数秒起。
- **干净**：直接出 Java 源，变量名走 `debug_info` 真名；**默认只出 App 自己的包**（`dump` 不带 `--all` 时自动滤掉 support/okhttp/gson 等第三方噪声，直接看目标代码）。
- **可编程**：四个子命令输出都是规整文本，agent 直接串（`list` → `findrefs` → `getclass`），不用点 GUI。
- **吃脱壳产物**：frida-dexdump 脱出的真实 `.dex` 直接喂它，不用先 dex2jar。

## 子命令

| 命令 | 干什么 | 安全用途 |
|---|---|---|
| `list <apk> [子串]` | 列类名（可按子串过滤） | 摸类结构、定位目标类 |
| `findrefs <apk> string <子串>` | 全 dex 找**字符串常量**，定位到 `类;->方法` | **抽硬编码密钥 / URL / 接口 path**（第一出货） |
| `findrefs <apk> method [名] [--class C]` | 找**方法**调用/定义点 | 定位签名 / 加密 / 鉴权入口 |
| `findrefs <apk> field [名] [--class C]` | 找**字段**引用 | 定位密钥常量 / 配置字段 |
| `getclass <apk> <类>` | 反编译**单个类**出 Java 源 | 读某个类的完整逻辑 |
| `dump <apk> -o <目录\|.zip>` | **全量**反编译落盘 | 需要 rg 全量搜时 |

通用选项：`-o` 结果写文件（dump 是目录，或 `.zip`/`.tar.gz` 压缩包）；`--threads N` 并发；`--debug` 打印各阶段耗时。

**两个 fuzzy 别写混**：
- `getclass ... --fuzzy` —— 模糊匹配**类名**，命中多个全出（不知道全名时用）。
- `findrefs method/field ... --fuzzy-class` —— 放宽 `--class` 的类过滤（默认精确匹配）。

## 典型工作流（安全向，串起来打）

```bash
B=bin/ascgo.exe; A=base.apk            # B 在框架根跑；加进 PATH 后可直接用 ascgo。A 或脱壳后的 classes.dex

# 1) 摸结构：目标自己的包一般是 list 顶部那几行（非 android/support）
"$B" list "$A" | head -40
"$B" list "$A" Activity              # 按子串收窄，找 exported 组件对应的类

# 2) 抽料（第一出货）：硬编码密钥 / URL / 接口，直接从 dex 字符串池找
"$B" findrefs "$A" string LTAI       # 阿里云 AK；AKID=腾讯、AKIA=AWS
"$B" findrefs "$A" string http       # 硬编码域名 / 内网 / 测试环境
"$B" findrefs "$A" string /api/      # 接口 path
"$B" findrefs "$A" string secret     # apikey / token / sign_key / salt 同理

# 3) 定位关键逻辑入口
"$B" findrefs "$A" method sign        # 签名 / 加密 / 鉴权方法
"$B" findrefs "$A" method encrypt

# 4) 读那个类的完整实现（解 Web 端参数加密就靠这步）
"$B" getclass "$A" com.target.util.SignUtil -o SignUtil.java

# 5) 需要全量再 rg 时（默认只出 App 自己的包，已滤掉第三方噪声）
"$B" dump "$A" -o out/                # -f 只要含某子串的类，-x 排除，--all 连第三方库
"$B" dump "$A" -f com.target -o out/  # 进一步收窄到目标包
```

**`findrefs string` 天然避开「解包目录裸搜」的坑**（见 `mobile-app-test.md` §1 那条 21 分钟教训）：它查的是 dex 里结构化的字符串常量池，**不碰**原始 `.apk`/`.so` 二进制，秒级出、还直接告诉你字符串落在哪个 `类;->方法`——比 `grep -r out/` 又快又准。

## 抽料对照（找什么 → 用哪条）

| 找 | 命令 |
|---|---|
| 云 AK/SK（阿里 LTAI / 腾讯 AKID / AWS AKIA） | `findrefs string LTAI` / `AKID` / `AKIA` |
| apikey / token / secret / sign_key / salt | `findrefs string <关键词>` |
| 后端 host / 内网 / 测试环境 | `findrefs string http` |
| 接口 path | `findrefs string /api/`（或 dump 后 rg） |
| 签名 / 加密 / 鉴权实现 | `findrefs method sign\|encrypt\|token` → `getclass` 读 |
| exported 组件逻辑 | `list Activity\|Service` → `getclass` 读 onCreate/onStartCommand |
| WebView JS 桥 | `findrefs method addJavascriptInterface` → `getclass` 读被注入的类 |

逆出的密钥 / token 写报告**打码**、不明文外发、不入 git（`mobile-app-test.md` §0）。

## 加固包

jadx / ascgo 打开只见 `StubApp`/`SecShell`、方法体空 = 加固。先脱壳（`frida-dexdump -U -f com.target.app`），**脱出的真实 `.dex` 直接喂 ascgo**（`ascgo getclass dumped.dex ...`），跳过 dex2jar。混淆包里 `debug_info` 可能是假名，想只看推导名加 `getclass --no-debug-info`。

## 落地 / 部署

- 反编译产物（`out/`、`*.java`、dump zip）落**任务夹**，不落框架源码根（`desktop-task-folder`）。
- 二进制框架内 `bin/ascgo.exe`：单文件零依赖，随 `bin/` 分发，各人机器直接用（兼容旧 `bin/ascgo.exe`）。

## 走 MCP（等价能力，让 agent 直调 / 自动落盘）

已封 `ascgo` MCP（`.mcp.json` 注册，跑 `python -u mcp-servers/ascgo_MCP/ascgo_mcp.py`），Python 标准库直接驱动原有 `bin/ascgo.exe`，4 个工具对应 4 个子命令：

| MCP 工具 | = CLI | 关键参数 |
|---|---|---|
| `ascgo_list` | `list` | `file`、`filter?`、`output_file?` |
| `ascgo_findrefs` | `findrefs` | `file`、`kind`(string/type/method/field)、`needle?`、`class?`、`fuzzy_class?`、`output_file?` |
| `ascgo_getclass` | `getclass` | `file`、`class`、`fuzzy?`、`no_debug_info?`、`output_file?` |
| `ascgo_dump` | `dump` | `file`、`output`(目录/.zip)、`filter?`、`exclude?`、`all?` |

- `list/findrefs/getclass` 传 `output_file` 就把结果落盘（建议任务夹）并只回摘要+预览，避免大源码撑爆上下文；不传直接返回文本（超 `ASCGO_MAX_INLINE`≈200KB 截断）。`dump` 用 `output` 落目录/压缩包。
- 二进制定位：`$ASCGO` > 框架内 `bin/ascgo.exe` > `bin` > PATH。
- 要接管道 / `rg` 二次搜 → 用 CLI；要 agent 直调 / 大产物自动落盘 → 用 MCP。

## 真实输出样例

```
$ ascgo findrefs base.apk string http
classes.dex | La2dp/Vol/ProviderList;-><clinit>          | matched=(http://listen.googlelabs.com/listen?id=@@)
classes.dex | La2dp/Vol/StoreLoc;->grabGPS               | matched=(http://maps.google.com/maps?q=)
classes.dex | La2dp/Vol/main;->onOptionsItemSelected     | matched=(https://github.com/jroal/a2dpvolume/wiki)

$ ascgo getclass base.apk a2dp.Vol.ProviderList
package a2dp.Vol;
import android.app.ListActivity;
...
public class ProviderList extends ListActivity {
    public static String EXTRA_PACKAGE_NAME = null;
    ...
```
