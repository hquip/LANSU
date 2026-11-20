> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# Frida / objection 动态 Hook 方法论（App 动态分析总纲）

> **定位**：这是 App 动态分析的**通用手法骨架**——环境、附加、hook Java/native、改返回值、主动调用、脱壳、反检测对抗。**具体场景各有主篇，本篇只给套路 + 交叉引**，不重复：
> - 抓包 / SSL pinning 绕过 / 请求体二次加密 → `capx-capture-guide.md`
> - native `.so` 里 sign / 加密 / 密钥定位（nm/readelf/Ghidra）→ `mobile-app-test.md` §3.2
> - 绕 root / 越狱 / 模拟器 / Frida 检测的**定性**（本身不算洞，意义在服务端不复核）→ `mobile-app-test.md` §3.5
> - 静态反编译出 Java 源 → `ascgo-decompile-guide.md`
>
> **无害红线**：hook / 改包只在**自己设备 + 自己账号**上做，拿到明文 / 算法 / 证明即停，不重放攻击他人流量、不针对真实用户（对齐 `mobile-app-test.md` §0）。

## §1 什么时候才上动态 Hook

静态（ascgo/jadx）读不动、或要运行时真值时才下沉，别一上来就 hook：

1. 逻辑沉在 native `.so`，Java 层只见 `native` 声明（§3.2）
2. 请求体 / sign 运行时才拼（多段拼接 / 时间戳 / 随机盐）
3. 要拿**运行时明文**：TLS 加密前的、请求体二次加密前的
4. 绕客户端检测（root / 越狱 / Frida / 模拟器 / pinning）继续动态测
5. 加固需内存脱壳
6. 想**主动调用** App 内部函数当签名机（RPC 出 sign，喂参拿结果）

## §2 环境与附加

```bash
# PC 装 frida-tools；手机端跑 frida-server（架构对齐，arm64 优先）
frida-ps -U                        # 列进程确认连通（-U = USB）
frida -U -f com.t.app -l h.js      # spawn 冷启动 + 注入（抓早期初始化 / 反调试前）
frida -U -n com.t.app -l h.js      # attach 到已运行进程
objection -g com.t.app explore     # objection 交互式（封装常用 hook，不想写脚本时）
```

**反 Frida 检测对抗**（App 扫端口 27042 / 线程名 `gum-js-loop` / 内存里 `frida` 串）：`frida-server -l 0.0.0.0:8888` 换非默认端口、给 `frida-server` 改名、用 `frida-gadget` 注入 / 重打包内嵌、magisk 模块（hluda = 改名版 frida）。

### §2.1 动态分支预检（不阻断离线审计）

仅检查本分支需要的工具；Android 设备、Frida 附加、capx 抓包分别记录状态。Hook 不要求先有 HTTP 流量，离线源码/组件/Native 分析也不要求 Hook 已通。避免把“抓不到包”误判成“App 没请求”，或把“Hook 失败”误判成“没有漏洞”：

```text
adb devices -l                         # 设备在线
adb shell pm path <包名>                # 包确实在目标设备
frida-ps -U                            # 能列进程，PC/设备主版本与架构匹配
GET /health + GET /api/proxy/status    # 仅本次需要 capx 抓包时检查（capx 走 skill，见 capx-capture-guide.md）
```

预检要求：

1. PC 端 `frida`、设备端 `frida-server` **主版本一致**，设备架构匹配；`connection closed` 先查版本、权限、SELinux 和残留旧进程。
2. 记录选中的设备与目标包/进程；运行中目标尝试 attach，未运行目标按需 spawn。列进程只是连接诊断，实际附加与命中日志才证明 Hook 工作；ADB 在线不代表 Hook 链可用。
3. capx 抓 App 时确认设备到代理的连接，关联一次自有功能动作与时间窗口。TLS 握手失败可用连接/代理错误定位 pinning，不以“先抓到 HTTP 明文”为排查前提；body 密文再定位 App 层加密。
4. `bin/app/app-preflight.mjs --branch static|traffic|hook|all` 按本分支依赖报告 READY/BLOCKED；多设备明确 `--serial`，ADB/Frida identifier 精确匹配且PID关联同设备，不默认猜测。预检结果写入 `runtime/preflight.md`；缺条件记录相关分支 `coverage_status=blocked` 和原因，不是漏洞 N/A。继续其它有条件的分支，不把诊断工具权限当作漏洞调用者权限。

### 预检失败分流

| 现象 | 先查 | 正确结论 |
|---|---|---|
| ADB 有设备、`frida-ps` 空/断 | server 未运行、版本/架构不配、权限/SELinux | 动态链未通，不判 App 无洞 |
| capx 无流量、App 页面正常 | 设备代理、HTTP/3、应用自建 Socket/QUIC | 先确认流量路径，再决定是否 Hook |
| 有请求但 body 是密文 | App 层二次加密 | Hook 加密前的自有请求，不把密文当参数不可测 |
| 只有系统/浏览器流量 | App 没走当前代理或还未操作目标功能 | 回到“一功能一流量”，不要拿别的会话充证据 |

## §3 Hook Java 层

```js
Java.perform(function () {
  const C = Java.use("com.t.security.Sign");

  // 1. 改返回值绕检测（root / vip / pinning 判断直接翻转）
  C.isRooted.implementation = function () { return false; };

  // 2. 看入参 + 原返回（拿 sign 明文 / 密钥，不改逻辑）
  C.sign.implementation = function (data) {
    const r = this.sign(data);
    console.log("[sign] in =", data, " out =", r);
    return r;
  };

  // 3. 重载方法要指定签名
  C.check.overload('java.lang.String').implementation = function (s) { return true; };

  // 4. 主动调用：枚举堆上已存在实例，自己喂参当签名机
  Java.choose("com.t.security.Sign", {
    onMatch: function (inst) { console.log("active sign =", inst.sign("test")); },
    onComplete: function () {}
  });
});
```

常用 hook 目标：`onAuthenticationSucceeded`（生物解锁）、`RootBeer.isRooted` / `Debug.isDebuggerConnected`（检测）、`X509TrustManager` / `SSLContext`（pinning，细节走 `capx-capture-guide.md`）、`Cipher` / `Mac` / `MessageDigest`（拿 key / 明文 / 盐）。

## §4 Hook Native 层（Frida 17+ 与 JNI 类型）

固定 PC/server 版本、架构和选定设备；用 `-D <Frida device id>` 与 `adb -s <serial>` 指向同一台设备（先核两端标识对应关系），不能多设备下混用默认 `-U`。Frida 17 的编译 agent 需显式导入 Java bridge；CLI/REPL 的注入环境按实际工具验证，不把 `Java` 自动存在当所有 agent 的保证。

```js
// Frida 17+；先确认库已加载、导出名与 Java native ABI。
const module = Process.getModuleByName('libxxx.so');
const symbol = module.getExportByName('Java_com_t_Native_sign');
const listeners = [];
listeners.push(Interceptor.attach(symbol, {
  onEnter(args) { this.env = args[0]; }, // JNI env/jobject 后才是声明中的业务参
  onLeave(ret) {
    // 仅当已确认该函数返回 JNI jstring，且本线程已附加到 VM：
    if (ret.isNull()) return;
    const env = Java.vm.getEnv();
    const chars = env.getStringUtfChars(ret, ptr(0));
    try {
      console.log('own-test jstring =', chars.readUtf8String());
    } finally {
      env.releaseStringUtfChars(ret, chars);
    }
  }
}));

// 非导出函数：偏移必须来自本次模块版本/架构，确认指令边界后使用。
// listeners.push(Interceptor.attach(module.base.add(observedOffset), {...}));
// 结束时逐个 listener.detach()，不批量删除别人的 hook。
```

JNI 字符串指针是 Modified UTF-8；上述文本诊断只适于已知无嵌入 NUL/非 BMP 的 canary，完整字符串应通过 Java 字符串转换或 JNI UTF-16 的长度 API处理。`jstring`/数组引用不是 C 字符串，`jint/jlong/float/double/struct` 也不能通用 `ret.readCString()`。先核 Java 声明、`RegisterNatives`、调用约定和返回类型；C `char*` 则按实际长度、空值和生命周期读。hook 尚未命中、bridge/线程不可用或库未加载分别记工具状态，不算漏洞拒绝。

适用依据：[Frida 17 迁移](https://frida.re/news/2025/05/17/frida-17-0-0-released/)、[JNI 字符串 API](https://docs.oracle.com/en/java/javase/25/docs/specs/jni/functions.html)。配 `mobile-app-test.md` §3.2 静态定位；只处理自有 canary，不输出真实 secret。

## §5 objection 快捷（不想写脚本时）

```
android hooking list classes                       # 列类
android hooking search classes <kw>                # 搜类
android hooking watch class com.t.X                # 监视类所有方法（入参 / 返回 / 栈）
android hooking set return_value com.t.X.isVip false   # 直接改返回值
android root disable                               # 一键绕 root 检测
android sslpinning disable                         # 一键绕 pinning（抓包仍归 capx）
android keystore list                              # 列 keystore
memory dump all <out.bin>                          # dump 进程内存搜密钥
```

iOS 版换 `ios ...`（`ios jailbreak disable` / `ios sslpinning disable` / `ios keychain dump`），见 `mobile-app-test.md` §5。

## §6 脱壳

加固（jadx 只见 `StubApp`/`SecShell`、方法体空）→ 内存 dump 真实 dex：

```bash
frida-dexdump -U -f com.t.app     # 最通用；脱出真实 dex 直接喂 ascgo（跳过 dex2jar）
```

native 壳 / 抽取式加固 → frida 内存搜 + dump `.so`。详见 `ascgo-decompile-guide.md` / `mobile-app-test.md` §1。

## §7 产出落地

- 拿到 **sign 算法 / 盐 / 密钥** → 回 Web 端伪造签名，打被「参数加密 / 验签」挡住的接口（`mobile-app-test.md` 主线 A / §3.2）。
- hook 拿到的 **token / 接口** → 并进本站清单按越权 / 未授权打（`idor-test.md` / `injection-test.md`）。
- 绕过检测（root / 越狱 / pinning）只是**前置手段**，本身不是洞（`mobile-app-test.md` §3.5）；真正的洞在绕过后**服务端信不信**。
