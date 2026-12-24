// wmpf-linux-host — Standalone Linux WMPF Mini Program Host CLI
//
// Loads official Linux WeChat's RadiumWMPF/host/libwmpf_host_export.so directly
// without installing or running the WeChat desktop client.
//
// Integration flow:
//   dlopen(libwmpf_host_export.so)
//   -> GetBrowsingService()
//   -> InitilizeBrowsingCore(cfg_json, runtime_dir, nullptr)
//   -> QueryInterface(IAppletManagerV3, IILinkAuthManager, IWePlayableApi)
//   -> GetUserInfo -> AutoLogin / ThirdAppLogin(login_buffer)
//   -> LaunchApplet(appid, launch_cfg_protobuf)
//
// Build:
//   g++ -O2 -rdynamic hostcpp/wmpf_linux_host.cpp -ldl -o hostcpp/wmpf-linux-host

#include <dlfcn.h>
#include <dirent.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static int g_cdpPort = 9421;
static std::string g_cdpAllowOrigin;
static std::string g_proxyServer;
static bool g_ignoreCertErrors = false;
static bool g_jsonMode = false;
static std::atomic<bool> g_stop{false};
static std::atomic<bool> g_launchRejected{false};

static void OnSignal(int) {
    g_stop.store(true);
}

// Intercept execvp so WeChatAppEx receives --remote-debugging-port and
// background keep-alive flags.
typedef int (*execvp_t)(const char*, char* const[]);
extern "C" int execvp(const char* file, char* const argv[]) {
    static execvp_t real_execvp = (execvp_t)dlsym(RTLD_NEXT, "execvp");
    if (file && strstr(file, "WeChatAppEx")) {
        std::vector<std::string> args;
        bool hasRemoteDebug = false;
        bool hasNoSandbox = false;
        bool hasProxyServer = false;
        bool hasIgnoreCertErrors = false;
        for (int i = 0; argv && argv[i]; ++i) {
            std::string a(argv[i]);
            if (a.rfind("--remote-debugging-port=", 0) == 0) hasRemoteDebug = true;
            if (a == "--no-sandbox") hasNoSandbox = true;
            if (a.rfind("--proxy-server=", 0) == 0) hasProxyServer = true;
            if (a == "--ignore-certificate-errors") hasIgnoreCertErrors = true;
            args.push_back(a);
        }
        if (geteuid() == 0 && !hasNoSandbox) {
            args.push_back("--no-sandbox");
        }
        if (!g_proxyServer.empty() && !hasProxyServer) {
            args.push_back("--proxy-server=" + g_proxyServer);
            args.push_back("--proxy-bypass-list=127.0.0.1;localhost");
        }
        if ((g_ignoreCertErrors || !g_proxyServer.empty()) && !hasIgnoreCertErrors) {
            args.push_back("--ignore-certificate-errors");
        }
        if (g_cdpPort > 0 && !hasRemoteDebug) {
            args.push_back("--remote-debugging-port=" + std::to_string(g_cdpPort));
            args.push_back("--remote-debugging-address=127.0.0.1");
            if (!g_cdpAllowOrigin.empty()) {
                args.push_back("--remote-allow-origins=" + g_cdpAllowOrigin);
            }
        }
        args.push_back("--disable-backgrounding-occluded-windows");
        args.push_back("--disable-renderer-backgrounding");
        args.push_back("--disable-background-timer-throttling");
        std::vector<char*> new_argv;
        new_argv.reserve(args.size() + 1);
        for (auto& s : args) new_argv.push_back(const_cast<char*>(s.c_str()));
        new_argv.push_back(nullptr);
        return real_execvp(file, new_argv.data());
    }
    return real_execvp(file, argv);
}

// WMPF host C ABI types (x86_64 SysV ABI)
typedef void* (*GetBrowsingService_t)();
typedef uint64_t (*QueryInterface_t)(void*, const char*, void**);
typedef uint64_t (*InitBrowsingCore_t)(void*, const char*, const char*, void*);
typedef uint64_t (*Fn2_t)(void*, void*);
typedef uint64_t (*Fn3_t)(void*, void*, void*);
typedef uint64_t (*Fn4_t)(void*, void*, void*, void*);
typedef uint64_t (*Fn5_t)(void*, void*, void*, void*, void*);

struct AuthState {
    std::atomic<int> gotUserInfo{0};
    std::atomic<int32_t> status{-1};
    std::atomic<uint32_t> type{0};
    std::atomic<uint64_t> uin{0};
    std::atomic<int32_t> scene{0};
    std::atomic<int> gotLogin{0};
    std::atomic<int32_t> loginError{-1};
    std::atomic<int32_t> loginType{0};
};

static AuthState g_auth;

static std::string EscapeJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back((char)c);
                }
        }
    }
    return out;
}

static void OnGetUserInfo(int32_t status, uint32_t type, uint64_t uin, int32_t scene, void* ctx) {
    auto* st = static_cast<AuthState*>(ctx);
    if (st) {
        st->status.store(status);
        st->type.store(type);
        st->uin.store(uin);
        st->scene.store(scene);
        st->gotUserInfo.store(1);
    }
    if (g_jsonMode) {
        printf("{\"event\":\"user_info\",\"status\":%d,\"type\":%u,\"uin\":%lu,\"scene\":%d}\n",
               status, type, (unsigned long)uin, scene);
    } else {
        printf("[login] GetUserInfo cb: status=%d type=%u uin=%lu scene=%d\n",
               status, type, (unsigned long)uin, scene);
    }
    fflush(stdout);
}

static void OnLoginResult(int32_t type, int32_t result, const char* msg, uint32_t len, void* ctx) {
    (void)ctx;
    g_auth.loginError.store(result);
    g_auth.loginType.store(type);
    g_auth.gotLogin.store(1);
    std::string detail = (msg && len > 0 && len < 256) ? std::string(msg, len) : "";
    if (g_jsonMode) {
        printf("{\"event\":\"login_result\",\"error\":%d,\"type\":%d,\"len\":%u}\n",
               result, type, len);
    } else {
        printf("[login] LoginResult cb: error=%d type=%d len=%u\n",
               result, type, len);
    }
    fflush(stdout);
}

static void OnLaunchResult(const char* appid, int32_t result, const char* message) {
    if (result != 0) g_launchRejected.store(true);
    std::string aid = appid ? appid : "";
    std::string msg = message ? message : "";
    if (g_jsonMode) {
        printf("{\"event\":\"launch_result\",\"appid\":\"%s\",\"result\":%d,\"detail\":\"%s\"}\n",
               EscapeJson(aid).c_str(), result, EscapeJson(msg).c_str());
    } else {
        printf("[launch] LaunchApplet cb: appid=%s result=%d detail=%s\n",
               aid.empty() ? "(null)" : aid.c_str(), result, msg.c_str());
    }
    fflush(stdout);
}

static int64_t OnAppletEvent(const char* appid, int32_t event_type, const char* data, size_t len, void* ctx) {
    std::string aid = appid ? appid : "";
    std::string payload = (data && len > 0 && len < 512) ? std::string(data, len) : "";
    if (g_jsonMode) {
        printf("{\"event\":\"applet\",\"appid\":\"%s\",\"event_type\":%d,\"len\":%zu,\"data\":\"%s\"}\n",
               EscapeJson(aid).c_str(), event_type, len, EscapeJson(payload).c_str());
    } else {
        printf("[applet] event appid=%s type=%d len=%zu ctx=%p\n",
               aid.empty() ? "(null)" : aid.c_str(), event_type, len, ctx);
        if (!payload.empty()) {
            printf("[applet] data=%s\n", payload.c_str());
        }
    }
    fflush(stdout);
    return 0;
}

static std::string SafeCStr(const void* p, size_t maxLen = 256) {
    if (!p) return "";
    const unsigned char* s = (const unsigned char*)p;
    std::string out;
    for (size_t i = 0; i < maxLen && s[i] != 0; ++i) {
        if (s[i] >= 0x20 && s[i] <= 0x7e) out.push_back((char)s[i]);
        else if (s[i] >= 0x80) out.push_back((char)s[i]);
        else break;
    }
    return out;
}

static int64_t OnJsApiEvent(void* a1, void* a2, void* a3, void* a4) {
    (void)a3;
    size_t len = (size_t)(uintptr_t)a4;
    if (g_jsonMode) {
        printf("{\"event\":\"jsapi\",\"appid\":\"%s\",\"method\":\"%s\",\"len\":%zu}\n",
               EscapeJson(SafeCStr(a1)).c_str(), EscapeJson(SafeCStr(a2)).c_str(), len);
    } else {
        printf("[jsapi] appid=%s method=%s len=%zu\n",
               SafeCStr(a1).c_str(), SafeCStr(a2).c_str(), len);
    }
    fflush(stdout);
    return 0;
}

static std::atomic<bool> g_clientReady{false};
static int ClientSlot0(void*) { return -1; }
static void* ClientSlot1(void*) { return nullptr; }
static void* ClientSlot2(void*) { return nullptr; }
static void ClientReady(void*) {
    g_clientReady.store(true);
    if (g_jsonMode) {
        printf("{\"event\":\"client_ready\"}\n");
    } else {
        printf("[client] ready\n");
    }
    fflush(stdout);
}
static void ClientDisconnected(void*) {
    if (g_jsonMode) {
        printf("{\"event\":\"client_disconnected\"}\n");
    } else {
        printf("[client] disconnected\n");
    }
    fflush(stdout);
}
static bool ClientEvent(void*, const char* name, int32_t id, const char*, uint32_t len) {
    if (g_jsonMode) {
        printf("{\"event\":\"client_event\",\"name\":\"%s\",\"id\":%d,\"len\":%u}\n",
               name ? EscapeJson(name).c_str() : "", id, len);
    } else {
        printf("[client] event name=%s id=%d len=%u\n", name ? name : "", id, len);
    }
    fflush(stdout);
    return id == -1;
}
struct HostClient {
    const void* const* vtable;
};

static std::string ReadFileBytes(const std::string& path) {
    if (path.empty()) return "";
    if (path == "-") {
        std::ostringstream ss;
        ss << std::cin.rdbuf();
        return ss.str();
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) return "";
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

static std::string Trim(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t'))
        s.pop_back();
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
    return s.substr(i);
}

static std::string Base64Decode(const std::string& in) {
    static const int8_t kDec[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    std::string out;
    out.reserve((in.size() * 3) / 4);
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        int8_t d = kDec[c];
        if (d == -1) continue;
        if (d == -2) break;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(char((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

static bool FileExists(const std::string& p) {
    struct stat st;
    return stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

static void MkdirP(const std::string& dir) {
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        if (dir[i] == '/' && cur.size() > 1) {
            mkdir(cur.c_str(), 0755);
        }
    }
    if (!cur.empty()) mkdir(cur.c_str(), 0755);
}

static int CountRenderers() {
    DIR* d = opendir("/proc");
    if (!d) return 0;
    int count = 0;
    struct dirent* ent;
    while ((ent = readdir(d)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        std::string cmdPath = std::string("/proc/") + ent->d_name + "/cmdline";
        std::string cmd = ReadFileBytes(cmdPath);
        if (cmd.find("WeChatAppEx") != std::string::npos &&
            cmd.find("--type=renderer") != std::string::npos) {
            ++count;
        }
    }
    closedir(d);
    return count;
}

static std::string GetEnvStr(const char* name, const std::string& def = "") {
    const char* v = getenv(name);
    return (v && *v) ? std::string(v) : def;
}

static std::string DetectExeDir() {
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return "";
    buf[n] = '\0';
    std::string p(buf);
    size_t slash = p.rfind('/');
    return (slash != std::string::npos) ? p.substr(0, slash) : "";
}

static std::string DetectRuntimeDir() {
    std::string envDir = GetEnvStr("WMPF_RUNTIME_DIR", "");
    if (!envDir.empty()) return envDir;
    std::vector<std::string> candidates;
    std::string exeDir = DetectExeDir();
    if (!exeDir.empty()) {
        candidates.push_back(exeDir + "/RadiumWMPF");
        candidates.push_back(exeDir + "/runtime/RadiumWMPF");
    }
    candidates.push_back("./RadiumWMPF");
    candidates.push_back("/opt/wechat/RadiumWMPF");
    for (const auto& c : candidates) {
        if (FileExists(c + "/host/libwmpf_host_export.so")) {
            return c;
        }
    }
    return "/opt/wechat/RadiumWMPF";
}

static void PrintUsage(const char* prog) {
    fprintf(stderr,
        "wmpf-linux-host — Standalone Linux WMPF Mini Program Host CLI\n"
        "\n"
        "Usage:\n"
        "  %s --probe [--runtime <dir>] [--json]\n"
        "  %s --appid <wx...> --launch-cfg <launch.bin> [--login-buf <login.txt>] [options]\n"
        "\n"
        "Options:\n"
        "  --runtime <dir>        Path to extracted RadiumWMPF directory (env: WMPF_RUNTIME_DIR)\n"
        "  --root <dir>           Profile/cache directory for AutoLogin (env: WMPF_ROOT)\n"
        "  --appid <wx...>        Mini program AppID to launch (env: WMPF_APPID)\n"
        "  --login-buf <path|->   File containing base64 login_buffer from QR login ('-' = stdin)\n"
        "  --login-buf-raw <b64>  Base64 login_buffer passed directly on CLI\n"
        "  --launch-cfg <path>    Encrypted f27 protobuf launch config binary file (env: WMPF_LAUNCH_CFG)\n"
        "  --launch-cfg-b64 <b64> Base64-encoded launch config protobuf passed directly on CLI\n"
        "  --cdp <port>           Chrome DevTools Protocol port (default: 9421, 0 = disable)\n"
        "  --cdp-allow-origin <s> Optional --remote-allow-origins value (env: WMPF_CDP_ALLOW_ORIGIN)\n"
        "  --gpu / --no-gpu       Enable or disable GPU acceleration (default: --no-gpu)\n"
        "  --force-login          Always call ThirdAppLogin even if AutoLogin is cached\n"
        "  --close-file <path>    Watch file; when it contains <appid>, call CloseApplet\n"
        "  --timeout <sec>        Auto-exit after N seconds (default: 0 = run until SIGINT/SIGTERM)\n"
        "  --probe                Verify runtime/interfaces/GetUserInfo and exit\n"
        "  --json                 Emit structured JSON lines on stdout\n"
        "  -h, --help             Show this help message\n"
        "\n"
        "Exit codes:\n"
        "  0  Success\n"
        "  1  Invalid arguments\n"
        "  2  Runtime / dlopen / symbol error\n"
        "  3  InitilizeBrowsingCore or QueryInterface failed\n"
        "  4  Login required or ThirdAppLogin failed\n"
        "  5  Missing launch config or LaunchApplet failed\n",
        prog, prog);
}

int main(int argc, char** argv) {
    signal(SIGINT, OnSignal);
    signal(SIGTERM, OnSignal);

    std::string home = GetEnvStr("HOME", "/tmp");
    std::string runtimeDir = DetectRuntimeDir();
    std::string rootDir = GetEnvStr("WMPF_ROOT", home + "/.wmpf-linux-profile");
    std::string appId = GetEnvStr("WMPF_APPID", "");
    std::string loginBufPath = GetEnvStr("WMPF_LOGIN_BUF", "");
    std::string loginBufRaw = "";
    std::string launchCfgPath = GetEnvStr("WMPF_LAUNCH_CFG", "");
    std::string launchCfgB64 = "";
    std::string closeFile = GetEnvStr("WMPF_CLOSE_APPID_FILE", "");
    std::string cdpStr = GetEnvStr("WMPF_CDP", "9421");
    g_cdpAllowOrigin = GetEnvStr("WMPF_CDP_ALLOW_ORIGIN", "");
    g_proxyServer = GetEnvStr("WMPF_PROXY_SERVER", "");
    g_ignoreCertErrors = GetEnvStr("WMPF_IGNORE_CERT_ERRORS", "0") == "1";
    int obsSec = atoi(GetEnvStr("WMPF_OBS", "0").c_str());
    bool disableGpu = GetEnvStr("WMPF_DISABLE_GPU", "1") != "0";
    bool forceLogin = GetEnvStr("WMPF_FORCE_LOGIN", "0") == "1";
    bool probeOnly = false;

    for (int i = 1; i < argc; ++i) {
        std::string a(argv[i]);
        if (a == "-h" || a == "--help") {
            PrintUsage(argv[0]);
            return 0;
        } else if (a == "--probe") {
            probeOnly = true;
        } else if (a == "--json") {
            g_jsonMode = true;
        } else if (a == "--gpu") {
            disableGpu = false;
        } else if (a == "--no-gpu") {
            disableGpu = true;
        } else if (a == "--force-login") {
            forceLogin = true;
        } else if (a == "--runtime" && i + 1 < argc) {
            runtimeDir = argv[++i];
        } else if (a == "--root" && i + 1 < argc) {
            rootDir = argv[++i];
        } else if (a == "--appid" && i + 1 < argc) {
            appId = argv[++i];
        } else if (a == "--login-buf" && i + 1 < argc) {
            loginBufPath = argv[++i];
        } else if (a == "--login-buf-raw" && i + 1 < argc) {
            loginBufRaw = argv[++i];
        } else if (a == "--launch-cfg" && i + 1 < argc) {
            launchCfgPath = argv[++i];
        } else if (a == "--launch-cfg-b64" && i + 1 < argc) {
            launchCfgB64 = argv[++i];
        } else if (a == "--close-file" && i + 1 < argc) {
            closeFile = argv[++i];
        } else if (a == "--cdp" && i + 1 < argc) {
            cdpStr = argv[++i];
        } else if (a == "--cdp-allow-origin" && i + 1 < argc) {
            g_cdpAllowOrigin = argv[++i];
        } else if (a == "--proxy-server" && i + 1 < argc) {
            g_proxyServer = argv[++i];
        } else if (a == "--ignore-cert-errors") {
            g_ignoreCertErrors = true;
        } else if (a == "--timeout" && i + 1 < argc) {
            obsSec = atoi(argv[++i]);
        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", a.c_str());
            PrintUsage(argv[0]);
            return 1;
        }
    }

    if (!probeOnly && appId.empty()) {
        fprintf(stderr, "Error: --appid is required (or pass --probe)\n");
        PrintUsage(argv[0]);
        return 1;
    }

    g_cdpPort = atoi(cdpStr.c_str());
    MkdirP(rootDir);

    std::string soPath = runtimeDir + "/host/libwmpf_host_export.so";
    if (g_jsonMode) {
        printf("{\"event\":\"init\",\"runtime\":\"%s\",\"root\":\"%s\",\"cdp\":%d,\"gpu\":%s}\n",
               EscapeJson(runtimeDir).c_str(), EscapeJson(rootDir).c_str(), g_cdpPort,
               disableGpu ? "false" : "true");
    } else {
        printf("[init] runtime=%s root=%s cdp=%d gpu=%s\n",
               runtimeDir.c_str(), rootDir.c_str(), g_cdpPort, disableGpu ? "off" : "on");
    }
    fflush(stdout);

    if (!FileExists(soPath)) {
        fprintf(stderr, "[err] libwmpf_host_export.so not found at %s\n", soPath.c_str());
        return 2;
    }

    void* h = dlopen(soPath.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        fprintf(stderr, "[err] dlopen(%s) failed: %s\n", soPath.c_str(), dlerror());
        return 2;
    }

    auto get_bs = (GetBrowsingService_t)dlsym(h, "GetBrowsingService");
    if (!get_bs) {
        fprintf(stderr, "[err] dlsym(GetBrowsingService) failed\n");
        return 2;
    }
    void* svc = get_bs();
    if (!svc) {
        fprintf(stderr, "[err] GetBrowsingService returned null\n");
        return 3;
    }
    void** vt = *(void***)svc;

    std::string filesDir = rootDir + "/files";
    mkdir(filesDir.c_str(), 0700);
    // Default to WeChat 4.x client_version (0xF264010C); older 3.x values trigger
    // kForbiddenWithOpenUrl (301 / scene=36) on LaunchApplet.
    std::string clientVer = GetEnvStr("WMPF_CLIENT_VERSION", "4066648332");
    bool validVer = !clientVer.empty();
    for (char c : clientVer) {
        if (c < '0' || c > '9') {
            validVer = false;
            break;
        }
    }
    if (!validVer) clientVer = "4066648332";
    std::string cfg = std::string("{\"enable-applet-v3\":true,\"no-preload\":false,\"enable-wsc\":true,\"lang\":\"zh_CN\",\"uin\":\"0\",\"instance-index\":0,\"device-id\":\"bG1pbnV4d21wZmhvc3QwMDE=\",\"log-level\":2,\"product-id\":3000,") +
                      "\"enable-chrome-inspector\":true,\"enable-ui-devtools\":true," +
                      "\"auto-launch-devtools\":false,\"xweb-enable-inspect\":true," +
                      (disableGpu ? "\"disable-gpu\":true," : "") +
                      "\"client_version\":" + clientVer + "," +
                      "\"wechat-files-path\":\"" + EscapeJson(filesDir) + "\"," +
                      "\"wmpf_extra_config\":{\"enable-chrome-inspector\":true,\"enable-ui-devtools\":true,\"xweb-enable-inspect\":true}," +
                      "\"wmpf_root_dir\":\"" + EscapeJson(rootDir) + "\"}";

    static const void* clientVtable[] = {
        (void*)&ClientSlot0, (void*)&ClientSlot1, (void*)&ClientSlot2,
        (void*)&ClientReady, (void*)&ClientDisconnected, (void*)&ClientEvent,
    };
    static HostClient hostClient{clientVtable};

    uint64_t r = ((InitBrowsingCore_t)vt[5])(svc, cfg.c_str(), runtimeDir.c_str(), &hostClient);
    if (!g_jsonMode) {
        printf("[ibc] ret=%lu\n", (unsigned long)r);
        fflush(stdout);
    }

    // Wait for internal Chromium task runner & Mojo broker
    auto qi = (QueryInterface_t)vt[0];
    void* mgr = nullptr;
    void* auth = nullptr;
    void* play = nullptr;
    for (int i = 0; i < 30; ++i) {
        usleep(200000);
        if (!mgr) qi(svc, "IAppletManagerV3", &mgr);
        if (!auth) qi(svc, "IILinkAuthManager", &auth);
        if (!play) qi(svc, "IWePlayableApi", &play);
        if (mgr && auth &&
            *(void**)((uint8_t*)mgr + 0x10) != nullptr &&
            *(void**)((uint8_t*)auth + 0x10) != nullptr) {
            break;
        }
    }
    if (!mgr || !auth) {
        fprintf(stderr, "[err] failed to acquire IAppletManagerV3 / IILinkAuthManager\n");
        return 3;
    }
    if (!g_jsonMode) {
        printf("[qi] mgr=%p auth=%p play=%p\n", mgr, auth, play);
        fflush(stdout);
    }

    void** mvt = *(void***)mgr;
    void** avt = *(void***)auth;

    // Register applet event & JSAPI handlers
    ((Fn2_t)mvt[6])(mgr, (void*)&OnAppletEvent);
    ((Fn2_t)mvt[5])(mgr, (void*)&OnJsApiEvent);

    // Step 1: Check GetUserInfo (cold-starting WeChatAppEx on a headless host
    // can take 5-10s before Mojo IPC is ready; wait up to 15s and retry once
    // if ClientReady arrives while the first call is still pending).
    g_auth.gotUserInfo.store(0);
    bool readyAtCall = g_clientReady.load();
    ((Fn3_t)avt[3])(auth, (void*)&OnGetUserInfo, (void*)&g_auth);
    for (int i = 0; i < 150 && !g_auth.gotUserInfo.load(); ++i) {
        usleep(100000);
        if (!readyAtCall && g_clientReady.load() && !g_auth.gotUserInfo.load()) {
            readyAtCall = true;
            ((Fn3_t)avt[3])(auth, (void*)&OnGetUserInfo, (void*)&g_auth);
        }
    }

    if (probeOnly) {
        if (!g_auth.gotUserInfo.load()) {
            if (g_jsonMode) {
                printf("{\"event\":\"probe\",\"ready\":false,\"error\":\"GetUserInfo timed out\",\"status\":%d,\"uin\":%lu,\"cdp\":%d}\n",
                       g_auth.status.load(), (unsigned long)g_auth.uin.load(), g_cdpPort);
            } else {
                fprintf(stderr, "[probe] ready=0 error=GetUserInfo timed out status=%d uin=%lu cdp=%d\n",
                        g_auth.status.load(), (unsigned long)g_auth.uin.load(), g_cdpPort);
            }
            fflush(stdout);
            return 3;
        }
        if (g_jsonMode) {
            printf("{\"event\":\"probe\",\"ready\":true,\"status\":%d,\"uin\":%lu,\"cdp\":%d}\n",
                   g_auth.status.load(), (unsigned long)g_auth.uin.load(), g_cdpPort);
        } else {
            printf("[probe] ready=1 status=%d uin=%lu cdp=%d\n",
                   g_auth.status.load(), (unsigned long)g_auth.uin.load(), g_cdpPort);
        }
        fflush(stdout);
        return 0;
    }

    // Step 2: Authenticate via AutoLogin or ThirdAppLogin(login_buffer)
    bool loggedIn = (!forceLogin && g_auth.status.load() == 0);
    if (!loggedIn && !forceLogin && g_auth.status.load() == 2) {
        if (!g_jsonMode) {
            printf("[login] trying AutoLogin...\n");
            fflush(stdout);
        }
        g_auth.gotLogin.store(0);
        ((Fn4_t)avt[5])(auth, (void*)"", (void*)&OnLoginResult, (void*)&g_auth);
        for (int i = 0; i < 50 && !g_auth.gotLogin.load(); ++i) usleep(100000);
        if (g_auth.gotLogin.load() && g_auth.loginError.load() == 0) {
            g_auth.gotUserInfo.store(0);
            ((Fn3_t)avt[3])(auth, (void*)&OnGetUserInfo, (void*)&g_auth);
            for (int i = 0; i < 30 && !g_auth.gotUserInfo.load(); ++i) usleep(100000);
            loggedIn = (g_auth.status.load() == 0);
        }
    }

    if (!loggedIn) {
        std::string loginBuf = !loginBufRaw.empty() ? Trim(loginBufRaw) : Trim(ReadFileBytes(loginBufPath));
        if (loginBuf.empty()) {
            fprintf(stderr, "[err] login required (GetUserInfo status=%d) — provide --login-buf <file|-> or --login-buf-raw <b64>\n",
                    g_auth.status.load());
            return 4;
        }
        if (!g_jsonMode) {
            printf("[login] calling ThirdAppLogin (buf=%zu bytes)...\n", loginBuf.size());
            fflush(stdout);
        }
        g_auth.gotLogin.store(0);
        ((Fn4_t)avt[4])(auth, (void*)loginBuf.c_str(), (void*)&OnLoginResult, (void*)&g_auth);
        for (int i = 0; i < 150 && !g_auth.gotLogin.load(); ++i) usleep(100000);
        if (!g_auth.gotLogin.load() || g_auth.loginError.load() != 0) {
            fprintf(stderr, "[err] ThirdAppLogin failed: got=%d error=%d type=%d\n",
                    g_auth.gotLogin.load(), g_auth.loginError.load(), g_auth.loginType.load());
            return 4;
        }
        g_auth.gotUserInfo.store(0);
        ((Fn3_t)avt[3])(auth, (void*)&OnGetUserInfo, (void*)&g_auth);
        for (int i = 0; i < 30 && !g_auth.gotUserInfo.load(); ++i) usleep(100000);
    }

    // Step 3: LaunchApplet
    std::string launchCfg = !launchCfgB64.empty() ? Base64Decode(Trim(launchCfgB64)) : ReadFileBytes(launchCfgPath);
    if (launchCfg.empty()) {
        fprintf(stderr, "[err] launch config is empty — provide --launch-cfg <launch.bin> or --launch-cfg-b64 <b64>\n");
        return 5;
    }
    if (g_jsonMode) {
        printf("{\"event\":\"launch\",\"appid\":\"%s\",\"cfg_len\":%zu}\n",
               EscapeJson(appId).c_str(), launchCfg.size());
    } else {
        printf("[launch] LaunchApplet appid=%s cfg_len=%zu\n", appId.c_str(), launchCfg.size());
    }
    fflush(stdout);

    uint64_t lr = ((Fn5_t)mvt[3])(mgr, (void*)appId.c_str(),
                                  (void*)launchCfg.data(), (void*)launchCfg.size(),
                                  (void*)&OnLaunchResult);
    if (g_jsonMode) {
        printf("{\"event\":\"launch_ret\",\"ret\":%lu}\n", (unsigned long)lr);
    } else {
        printf("[launch] ret=%lu\n", (unsigned long)lr);
    }
    fflush(stdout);

    // Step 4: Observe loop
    int elapsed = 0;
    int maxRenderers = 0;
    bool closed = false;
    while (!g_stop.load() && !g_launchRejected.load()) {
        usleep(500000);
        elapsed += 500;
        if (!closed && !closeFile.empty()) {
            std::string req = Trim(ReadFileBytes(closeFile));
            if (!req.empty() && req == appId) {
                uint64_t cr = ((Fn2_t)mvt[4])(mgr, (void*)appId.c_str());
                if (g_jsonMode) {
                    printf("{\"event\":\"close\",\"appid\":\"%s\",\"ret\":%lu}\n",
                           EscapeJson(appId).c_str(), (unsigned long)cr);
                } else {
                    printf("[close] CloseApplet appid=%s ret=%lu\n", appId.c_str(), (unsigned long)cr);
                }
                fflush(stdout);
                closed = true;
            }
        }
        int n = CountRenderers();
        if (n > maxRenderers) maxRenderers = n;
        if (elapsed % 2000 == 0) {
            if (g_jsonMode) {
                printf("{\"event\":\"obs\",\"elapsed_ms\":%d,\"renderers\":%d,\"max_renderers\":%d}\n",
                       elapsed, n, maxRenderers);
            } else {
                printf("[obs] t=%dms renderers=%d max=%d\n", elapsed, n, maxRenderers);
            }
            fflush(stdout);
        }
        if (obsSec > 0 && elapsed >= obsSec * 1000) break;
    }

    if (g_jsonMode) {
        printf("{\"event\":\"done\",\"max_renderers\":%d}\n", maxRenderers);
    } else {
        printf("[done] max_renderers=%d\n", maxRenderers);
    }
    fflush(stdout);
    return g_launchRejected.load() ? 5 : 0;
}
