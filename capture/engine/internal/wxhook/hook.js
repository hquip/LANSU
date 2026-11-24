const VERBOSE = false;
const PLATFORM = Process.platform;  // 'darwin' | 'windows'
const ARCH = Process.arch;          // 'arm64' | 'x64' | 'x86_64' | ...

// ── Module Resolution ──

const getMainModule = (version) => {
    if (PLATFORM === "darwin") {
        return Process.findModuleByName("WeChatAppEx Framework");
    }
    // Windows: flue.dll for newer versions
    if (version >= 13331) {
        return Process.findModuleByName("flue.dll");
    }
    return Process.findModuleByName("WeChatAppEx.exe");
};

// ── Scene Values ──

const SCENE_WHITELIST = [
    0, 1000, 1001, 1005, 1007, 1008, 1012, 1027, 1035, 1053, 1074,
    1145, 1168, 1178, 1256, 1260, 1302, 1308,
];

// ── CDP Filter Patch (shared logic, platform-specific pointer access) ──

const patchCDPFilter = (base, offset) => {
    // xref: SendToClientFilter / devtools_message_filter_applet_webview.cc
    Interceptor.attach(base.add(offset), {
        onEnter(args) {
            if (PLATFORM === "windows") {
                this.inputValue = args[0];
            }
        },
        onLeave(retval) {
            let target;
            if (PLATFORM === "darwin") {
                // macOS: retval points directly to the struct
                if (!retval || retval.isNull()) return;
                target = retval.add(8);
            } else {
                // Windows: dereference args[0] to get the struct pointer
                const ptr = this.inputValue.readPointer();
                if (ptr.isNull() || ptr.add(8).isNull()) return;
                target = ptr.add(8);
            }
            VERBOSE && console.log(`[patch] CDP filter v8[2]: ${target.readU32()}`);
            if (target.readU32() === 6) {
                target.writeU32(0x0);
            }
        },
    });
};

// ── Resource Cache Policy Patch (darwin only) ──

const patchResourceCachePolicy = (base, offset) => {
    // xref: WAPCAdapterAppIndex.js
    Interceptor.attach(base.add(offset), {
        onLeave(retval) {
            VERBOSE && console.log(`[patch] cache policy retval: ${retval.toInt32()} -> 0`);
            retval.replace(0x0);
        },
    });
};

// ── OnLoadStart: Darwin ──

const darwinPatchLoadStart = (base, offset) => {
    // xref: AppletIndexContainer::OnLoadStart (first match)
    // Force debug mode by setting second param to true
    Interceptor.attach(base.add(offset), {
        onEnter() {
            console.log("[hook] AppletIndexContainer::OnLoadStart onEnter");
            if (ARCH === "arm64") {
                this.context.x1 = (this.context.x1 & ~0xff) | 0x1;
            } else {
                // x64 / x86_64: System V ABI, second param = RSI
                this.context.rsi = (this.context.rsi & ~0xff) | 0x1;
            }
        },
        onLeave() {},
    });
};

const darwinPatchLoadStart2 = (base, offset, structOffset) => {
    // xref: AppletIndexContainer::OnLoadStart (last function)
    // Hijack scene value via struct pointer chain
    Interceptor.attach(base.add(offset), {
        onEnter(args) {
            try {
                const v4 = args[0].add(8).readPointer();
                if (!v4 || v4.isNull()) return;
                const q1 = v4.add(structOffset).readPointer();
                if (!q1 || q1.isNull()) return;
                const q2 = q1.add(16).readPointer();
                if (!q2 || q2.isNull()) return;
                const scenePtr = q2.add(488);
                const scene = scenePtr.readInt();
                console.log(`[hook] scene: ${scene}`);
                if (SCENE_WHITELIST.includes(scene)) {
                    console.log("[hook] hook scene -> 1101");
                    scenePtr.writeInt(1101);
                }
            } catch (e) {
                console.error(`[hook] onLoadStart2 error: ${e}`);
            }
        },
        onLeave() {},
    });
};

// ── OnLoadStart: Windows ──

const readSSOString = (ptrAddr) => {
    try {
        const tag = ptrAddr.add(23).readS8();
        if (tag < 0) {
            const len = ptrAddr.add(8).readU64().toNumber();
            if (len < 0 || len > 512) return "";
            const buf = ptrAddr.readPointer();
            return buf.isNull() ? "" : buf.readUtf8String(len);
        }
        if (tag === 0 || tag > 22) return "";
        return ptrAddr.readUtf8String(tag);
    } catch (_) {
        return "";
    }
};

const writeSSOShortString = (ptrAddr, text) => {
    // Only write when current SSO string is empty (tag === 0) so we never leak a heap buffer.
    if (text.length === 0 || text.length > 22) return false;
    const tag = ptrAddr.add(23).readS8();
    if (tag !== 0) return false;
    for (let i = 0; i < 23; i++) {
        ptrAddr.add(i).writeU8(i < text.length ? text.charCodeAt(i) : 0);
    }
    ptrAddr.add(23).writeU8(text.length);
    return true;
};

const winPatchLoadStart = (base, config) => {
    const containersByRuntime = new Map();
    const startedRuntimes = new Set();

    const prepareRuntimeDebug = (runtimePtr, cfgPtr, scenePtr) => {
        if (scenePtr) {
            const scene = scenePtr.readInt();
            if (SCENE_WHITELIST.includes(scene) || (config.RuntimeDebugURLOffset && scene !== 1101)) {
                send(`[hook] hook scene ${scene} -> 1101`);
                scenePtr.writeInt(1101);
            }
        }
        if (cfgPtr && config.DebugTypeOffset) {
            if (cfgPtr.add(config.DebugTypeOffset).readInt() !== 1) {
                cfgPtr.add(config.DebugTypeOffset).writeInt(1);
            }
        }
        if (cfgPtr && config.DebugRoomOffset) {
            writeSSOShortString(cfgPtr.add(config.DebugRoomOffset), "ws://127.0.0.1:9421");
        }
        if (runtimePtr && config.RuntimeDebugURLOffset) {
            writeSSOShortString(runtimePtr.add(config.RuntimeDebugURLOffset), "ws://127.0.0.1:9421");
        }
    };

    const findContainerForRuntime = (runtimePtr) => {
        const key = runtimePtr.toString();
        if (containersByRuntime.has(key)) {
            return containersByRuntime.get(key);
        }
        // Scan runtime pointer slots for a container whose [container + 0x40] == runtimePtr.
        const containerRuntimeOff = config.SceneOffsets[0] || 64;
        for (let off = 0x500; off <= 0x760; off += 8) {
            try {
                const cand = runtimePtr.add(off).readPointer();
                if (cand.isNull() || cand.compare(ptr("0x10000")) < 0) continue;
                const back = cand.add(containerRuntimeOff).readPointer();
                if (back.equals(runtimePtr)) {
                    return cand;
                }
            } catch (_) {}
        }
        return null;
    };

    // xref: AppletIndexContainer::OnLoadStart
    // Windows combines debug flag + scene hijack in one hook
    Interceptor.attach(base.add(config.LoadStartHookOffset), {
        onEnter() {
            // Microsoft x64 ABI: second param = RDX, force debug mode
            if (this.context.rdx.and(0xff).toInt32() !== 1) {
                this.context.rdx = this.context.rdx.and(ptr("0xffffffffffffff00")).or(1);
            }
            // Scene hijack via SceneOffsets pointer chain
            try {
                const offsets = config.SceneOffsets;
                let runtimePtr = null;
                let cfgPtr = null;
                let scenePtr;
                if (offsets.length >= 4) {
                    // 完整指针链格式(25510 6 步、25819 4 步): rcx +o[0] -> * +o[1] -> ... -> +o[last]
                    let cur = this.context.rcx;
                    for (let i = 0; i < offsets.length - 1; i++) {
                        cur = cur.add(offsets[i]).readPointer();
                        if (i === 0) runtimePtr = cur;
                        if (i === offsets.length - 2) cfgPtr = cur;
                    }
                    scenePtr = cur.add(offsets[offsets.length - 1]);
                } else {
                    // 旧版 2/3 元素格式: 硬编码中间步 +56/+8/+16/+488
                    const ptr1 = this.context.rcx.add(56).readPointer().add(offsets[0]).readPointer();
                    scenePtr = ptr1.add(8).readPointer().add(offsets[1]).readPointer().add(16).readPointer().add(488);
                }
                if (runtimePtr && !runtimePtr.isNull()) {
                    containersByRuntime.set(runtimePtr.toString(), this.context.rcx);
                }
                const appID = (runtimePtr && config.RuntimeAppIDOffset)
                    ? readSSOString(runtimePtr.add(config.RuntimeAppIDOffset))
                    : "";
                send(`[hook] OnLoadStart app=${appID || "?"}`);
                if (appID && appID.startsWith("preload-")) {
                    return;
                }
                prepareRuntimeDebug(runtimePtr, cfgPtr, scenePtr);
                if (runtimePtr && config.RuntimeDebugURLOffset) {
                    startedRuntimes.add(runtimePtr.toString());
                }
            } catch (e) {
                send(`[hook] scene hook error: ${e}`);
            }
        },
        onLeave() {},
    });

    // When a real mini-program reuses a preloaded runtime, OnLoadStart does not
    // fire again. Trigger DevToolsWebSocketServer::Start on AdapterAppReady.
    if (config.AppReadyHookOffset && config.DevToolsStartOffset && config.RuntimeServerOffset) {
        const startDevTools = new NativeFunction(base.add(config.DevToolsStartOffset), "void", ["pointer", "pointer"]);
        Interceptor.attach(base.add(config.AppReadyHookOffset), {
            onEnter(args) {
                try {
                    const adapter = args[0];
                    if (adapter.isNull()) return;
                    const runtimePtr = adapter.readPointer();
                    if (runtimePtr.isNull()) return;
                    const key = runtimePtr.toString();
                    if (startedRuntimes.has(key)) return;
                    const appID = config.RuntimeAppIDOffset
                        ? readSSOString(runtimePtr.add(config.RuntimeAppIDOffset))
                        : "";
                    if (!appID || appID.startsWith("preload-")) return;
                    const offsets = config.SceneOffsets;
                    let cfgPtr = runtimePtr;
                    for (let i = 1; i < offsets.length - 1; i++) {
                        cfgPtr = cfgPtr.add(offsets[i]).readPointer();
                    }
                    const scenePtr = cfgPtr.add(offsets[offsets.length - 1]);
                    const container = findContainerForRuntime(runtimePtr);
                    if (!container || container.isNull()) {
                        send(`[hook] AppReady app=${appID}: container not found`);
                        return;
                    }
                    const tab = container.add(config.ContainerTabOffset || 72).readPointer();
                    if (tab.isNull()) {
                        send(`[hook] AppReady app=${appID}: tab is null`);
                        return;
                    }
                    const webContents = tab.add(config.TabWebContentsOffset || 56).readPointer();
                    const server = runtimePtr.add(config.RuntimeServerOffset).readPointer();
                    if (webContents.isNull() || server.isNull() || !server.add(8).readPointer().equals(runtimePtr)) {
                        send(`[hook] AppReady app=${appID}: server/contents invalid`);
                        return;
                    }
                    prepareRuntimeDebug(runtimePtr, cfgPtr, scenePtr);
                    startedRuntimes.add(key);
                    send(`[hook] AppReady app=${appID}: starting DevToolsWebSocketServer -> ws://127.0.0.1:9421`);
                    startDevTools(server, webContents);
                } catch (e) {
                    send(`[hook] AppReady devtools error: ${e}`);
                }
            },
        });
    }
};

// ── Config Parsing ──

const parseConfig = () => {
    const rawConfig = `@@CONFIG@@`;
    if (rawConfig.includes("@@")) {
        // Fallback test config
        if (PLATFORM === "darwin") {
            return {
                Version: 17078,
                Arch: {
                    arm64: {
                        LoadStartHookOffset: "0x4F0620C",
                        LoadStartHookOffset2: "0x81CEC08",
                        CDPFilterHookOffset: "0x81BFC04",
                        ResourceCachePolicyHookOffset: "0x4F699E8",
                        StructOffset: 1376,
                    },
                },
            };
        }
        return {
            Version: 18955,
            LoadStartHookOffset: "0x25B52C0",
            CDPFilterHookOffset: "0x30248B0",
            SceneOffsets: [1408, 1344, 488],
        };
    }
    return JSON.parse(rawConfig);
};

const resolveArchConfig = (config) => {
    // Windows configs have offsets at top level — return directly
    if (config && config.LoadStartHookOffset) {
        return config;
    }
    // Mac configs nest under Arch.{arm64|x64}
    const table = config?.Arch || config?.arch;
    if (!table) return null;

    const candidates = [ARCH];
    if (ARCH === "x86_64") candidates.push("x64");
    if (ARCH === "amd64") candidates.push("x64");

    for (const key of candidates) {
        const picked = table[key];
        if (picked && picked.LoadStartHookOffset) {
            return { ...picked, Version: config.Version, __arch: key };
        }
    }
    return null;
};

// ── Main ──

const main = () => {
    const rawConfig = parseConfig();
    const config = resolveArchConfig(rawConfig);

    if (!config) {
        console.error(`[frida] no config for platform=${PLATFORM} arch=${ARCH}`);
        return;
    }

    const mainModule = getMainModule(config.Version);
    if (!mainModule) {
        const expected = PLATFORM === "darwin" ? "WeChatAppEx Framework" : "flue.dll / WeChatAppEx.exe";
        console.error(`[frida] module not found: ${expected}`);
        return;
    }

    console.log(`[frida] version=${config.Version} platform=${PLATFORM} arch=${config.__arch || ARCH}`);
    console.log(`[frida] module base: ${mainModule.base}`);

    const base = mainModule.base;

    // CDP filter patch — build 25819+ returns "{}" when JSON parser tag is zeroed,
    // so bypass SendToClientFilter directly by copying the original string_view to out.
    if (PLATFORM === "windows" && config.SendToClientFilterOffset && config.StringCopyFromViewOffset) {
        const copyFromView = new NativeFunction(
            base.add(config.StringCopyFromViewOffset),
            "pointer",
            ["pointer", "pointer"]
        );
        Interceptor.replace(
            base.add(config.SendToClientFilterOffset),
            new NativeCallback(function (_self, outStr, msgView) {
                copyFromView(outStr, msgView);
                return outStr;
            }, "pointer", ["pointer", "pointer", "pointer"])
        );
    } else {
        patchCDPFilter(base, config.CDPFilterHookOffset);
    }

    if (PLATFORM === "darwin") {
        darwinPatchLoadStart(base, config.LoadStartHookOffset);
        darwinPatchLoadStart2(base, config.LoadStartHookOffset2, config.StructOffset);
        if (config.ResourceCachePolicyHookOffset) {
            patchResourceCachePolicy(base, config.ResourceCachePolicyHookOffset);
        }
    } else {
        winPatchLoadStart(base, config);
    }
};

main();
