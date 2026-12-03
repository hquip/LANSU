//go:build darwin && arm64 && cgo

#include <dlfcn.h>
#include <stddef.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <unistd.h>

extern "C" void *capx_request_applet_config(size_t *);

typedef void (*mm_init_fn)(int, const char *const *);
typedef uintptr_t (*slot_fn)(void *, uintptr_t, uintptr_t, uintptr_t);
typedef void *(*get_service_fn)(void);

typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t reserved;
    slot_fn slots[3];
} wcdy_api;

typedef struct {
    const void *const *vtable;
} wcdy_wrapper;

static std::atomic<bool> client_ready_seen{false};
static constexpr int64_t auth_pending = INT64_MAX;
static std::atomic<int64_t> auth_result{auth_pending};
static std::atomic<int64_t> launch_result{auth_pending};

static_assert(sizeof(wcdy_api) == 40, "WCDY API record size");

[[noreturn]] static void fail_slot(const char *table, unsigned slot) {
    fprintf(stderr, "host: FAIL-FAST %s[%u]\n", table, slot);
    fflush(stderr);
    abort();
}

static uintptr_t api_fail_0(void *a, uintptr_t b, uintptr_t c, uintptr_t d) {
    (void)a; (void)b; (void)c; (void)d; fail_slot("api", 2); return 0;
}
static uintptr_t api_fail_1(void *a, uintptr_t b, uintptr_t c, uintptr_t d) {
    (void)a; (void)b; (void)c; (void)d; fail_slot("api", 3); return 0;
}
static uintptr_t api_fail_2(void *a, uintptr_t b, uintptr_t c, uintptr_t d) {
    (void)a; (void)b; (void)c; (void)d; fail_slot("api", 4); return 0;
}

static uintptr_t wrapper_0(void *self, uintptr_t a, uintptr_t b, uintptr_t c) {
    fprintf(stderr, "host: wrapper[0] self=%p x1=%#" PRIxPTR " x2=%#" PRIxPTR " x3=%#" PRIxPTR "\n", self, a, b, c);
    return 0;
}
static uintptr_t wrapper_1(void *self, uintptr_t a, uintptr_t b, uintptr_t c) {
    fprintf(stderr, "host: wrapper[1] self=%p x1=%#" PRIxPTR " x2=%#" PRIxPTR " x3=%#" PRIxPTR "\n", self, a, b, c);
    return reinterpret_cast<uintptr_t>(self);
}
static uintptr_t wrapper_2(void *self, uintptr_t a, uintptr_t b, uintptr_t c) {
    fprintf(stderr, "host: wrapper[2] readiness self=%p x1=%#" PRIxPTR " x2=%#" PRIxPTR " x3=%#" PRIxPTR "\n", self, a, b, c);
    return 0;
}
static uintptr_t wrapper_fail_3(void *a, uintptr_t b, uintptr_t c, uintptr_t d) {
    (void)a; (void)b; (void)c; (void)d; fail_slot("wrapper", 3); return 0;
}
struct wrapper_result {
    std::string fields[3];
    uint32_t status;
    uint8_t flag;
};
static_assert(offsetof(wrapper_result, status) == 0x48, "wrapper result status offset");
static_assert(offsetof(wrapper_result, flag) == 0x4c, "wrapper result flag offset");

static wrapper_result wrapper_4(void *self, uintptr_t a, uintptr_t b, uintptr_t c) {
    fprintf(stderr, "host: wrapper[4] self=%p x1=%#" PRIxPTR " x2=%#" PRIxPTR " x3=%#" PRIxPTR "\n", self, a, b, c);
    return {{}, 0, 1};
}
static uintptr_t wrapper_5(void *self, uintptr_t a, uintptr_t b, uintptr_t c) {
    fprintf(stderr, "host: wrapper[5] self=%p x1=%#" PRIxPTR " x2=%#" PRIxPTR " x3=%#" PRIxPTR "\n", self, a, b, c);
    return UINT64_C(0x100);
}
static uintptr_t wrapper_fail_6(void *a, uintptr_t b, uintptr_t c, uintptr_t d) {
    (void)a; (void)b; (void)c; (void)d; fail_slot("wrapper", 6); return 0;
}
static uintptr_t wrapper_fail_7(void *a, uintptr_t b, uintptr_t c, uintptr_t d) {
    (void)a; (void)b; (void)c; (void)d; fail_slot("wrapper", 7); return 0;
}
static uintptr_t wrapper_8(void *self, uintptr_t a, uintptr_t b, uintptr_t c) {
    (void)self; (void)a; (void)b; (void)c;
    fprintf(stderr, "host: wrapper[8] no-op\n");
    return 0;
}
static uintptr_t wrapper_9(void *self, uintptr_t a, uintptr_t b, uintptr_t c) {
    (void)a; (void)b; (void)c;
    fprintf(stderr, "host: wrapper[9] delete self=%p\n", self);
    delete static_cast<wcdy_wrapper *>(self);
    return 0;
}

static void *service_target(void *service, unsigned slot, void *framework_base, uintptr_t offset) {
    void *target = (*static_cast<void ***>(service))[slot];
    Dl_info info;
    if (!dladdr(target, &info) || info.dli_fbase != framework_base ||
        reinterpret_cast<uintptr_t>(target) - reinterpret_cast<uintptr_t>(framework_base) != offset) {
        fail_slot("unknown service target", slot);
    }
    fprintf(stderr, "host: service[%u] framework+%#" PRIxPTR "\n", slot, offset);
    return target;
}

static bool initialize_app_shim(void *manager, void *framework_base) {
    if (!manager) return false;
    auto initialize = (*static_cast<void ***>(manager))[3];
    Dl_info info;
    if (!dladdr(initialize, &info) || info.dli_fbase != framework_base ||
        reinterpret_cast<uintptr_t>(initialize) - reinterpret_cast<uintptr_t>(framework_base) != 0x63ff7d8) {
        fprintf(stderr, "host: unknown IAppShimManager slot 3 target\n");
        return false;
    }
    fprintf(stderr, "host: calling IAppShimManager slot 3\n");
    reinterpret_cast<void (*)(void *)>(initialize)(manager);
    fprintf(stderr, "host: IAppShimManager slot 3 returned\n");
    return true;
}

static int client_slot_0(void *) {
    fprintf(stderr, "host: service client[0] -> -1\n");
    return -1;
}

static void *client_slot_1(void *) {
    fprintf(stderr, "host: service client[1] -> null\n");
    return nullptr;
}

static void *client_slot_2(void *) {
    fprintf(stderr, "host: service client[2] -> null\n");
    return nullptr;
}

static void client_ready(void *self) {
    fprintf(stderr, "host: service client[3] self=%p\n", self);
    client_ready_seen.store(true, std::memory_order_release);
}

static void client_disconnected(void *) {
    fprintf(stderr, "host: service client[4] OnServiceDisconnected\n");
}

static bool client_event(void *, const char *name, int32_t id, const char *, uint32_t length) {
    fprintf(stderr, "host: service client[5] event=%.128s id=%" PRId32 " length=%" PRIu32 "\n",
            name ? name : "", id, length);
    return id == -1;
}

using service_query_fn = int (*)(void *, const char *, void **);
using launch_result_fn = void (*)(const char *, int32_t, const char *);
using launch_applet_fn = void (*)(void *, const char *, const void *, size_t, launch_result_fn);
using auth_callback_fn = void (*)(int32_t, int32_t, const char *, uint32_t, void *);
using third_app_login_fn = void (*)(void *, const char *, auth_callback_fn, void *);
static void auth_callback(int32_t, int32_t result, const char *, uint32_t, void *) {
    fprintf(stderr, "host: ThirdAppLogin completion result=%" PRId32 "\n", result);
    int64_t pending = auth_pending;
    auth_result.compare_exchange_strong(pending, result, std::memory_order_release,
                                        std::memory_order_relaxed);
}

template <typename Predicate>
static bool wait_for(std::chrono::seconds timeout, Predicate ready) {
    const auto limit = std::chrono::steady_clock::now() + timeout;
    while (!ready() && std::chrono::steady_clock::now() < limit) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return ready();
}

static void applet_result(const char *, int32_t result, const char *message) {
    static const char *const allowed_details[] = {
        "",
        "task_runner not init",
        "parse LaunchConfig failed",
        "appid in LaunchConfig / by params does not match.",
        "force encrypt enabled, rejecting non encrypted LaunchApplet.",
        "missing launch_config_base64",
        "launch_config_base64 decode failed",
        "Decrypt failed.",
        "no login status, dropped.",
        "LaunchApplet: no login status, dropped.",
        "decrypt error",
    };
    const char *detail = message ? "<omitted>" : "<none>";
    if (message) {
        for (const char *literal : allowed_details) {
            if (strcmp(message, literal) == 0) {
                detail = *literal ? literal : "<empty>";
                break;
            }
        }
    }
    fprintf(stderr, "host: LaunchApplet callback result=%" PRId32 " detail=%s\n", result, detail);
    int64_t pending = auth_pending;
    launch_result.compare_exchange_strong(pending, result, std::memory_order_release,
                                          std::memory_order_relaxed);
}

using applet_config_ptr = std::unique_ptr<void, decltype(&free)>;
static bool launch_applet(void *service, service_query_fn query, void *framework_base,
                          const char *app_id, applet_config_ptr &config) {
    void *manager = nullptr;
    const int result = query(service, "IAppletManagerV3", &manager);
    fprintf(stderr, "host: IAppletManagerV3 query returned %d manager=%p\n", result, manager);
    if (result != 0 || !manager) return false;
    auto target = (*static_cast<void ***>(manager))[3];
    Dl_info info;
    if (!dladdr(target, &info) || info.dli_fbase != framework_base ||
        reinterpret_cast<uintptr_t>(target) - reinterpret_cast<uintptr_t>(framework_base) != 0x973773c) {
        fprintf(stderr, "host: unknown IAppletManagerV3 slot 3 target\n");
        return false;
    }
    const auto base = reinterpret_cast<uintptr_t>(framework_base);
    // LaunchApplet can hex-dump its input when the framework log threshold is 1 or lower.
    if (*reinterpret_cast<const uint32_t *>(base + 0x973788c) != 0xd0011137 ||
        *reinterpret_cast<const uint32_t *>(base + 0x973791c) != 0xb945aee8 ||
        *reinterpret_cast<const uint32_t *>(base + 0x9737920) != 0x7100051f ||
        *reinterpret_cast<const uint32_t *>(base + 0x9737924) != 0x5400060c ||
        *reinterpret_cast<const volatile int32_t *>(base + 0xb95d5ac) <= 1) {
        fprintf(stderr, "host: LaunchApplet skipped: unable to verify config logging is disabled\n");
        return false;
    }
    size_t length = 0;
    config.reset(capx_request_applet_config(&length));
    if (!config) return false;
    fprintf(stderr, "host: LaunchApplet appid=%.18s bytes=%zu\n", app_id, length);
    reinterpret_cast<launch_applet_fn>(target)(manager, app_id, config.get(), length, applet_result);
    fprintf(stderr, "host: LaunchApplet returned (void)\n");
    return true;
}

static bool login_to_runtime(void *service, service_query_fn query, const void *framework_base,
                             const char *login_buffer) {
    void *auth = nullptr;
    int result = query(service, "IILinkAuthManager", &auth);
    fprintf(stderr, "host: IILinkAuthManager query returned %d manager=%p\n", result, auth);
    if (result != 0 || !auth) return false;
    auto target = (*static_cast<void ***>(auth))[4];
    Dl_info target_info;
    if (!dladdr(target, &target_info) || target_info.dli_fbase != framework_base ||
        reinterpret_cast<uintptr_t>(target) - reinterpret_cast<uintptr_t>(framework_base) != 0x973a0cc) {
        fprintf(stderr, "host: unknown IILinkAuthManager slot 4 target\n");
        return false;
    }
    fprintf(stderr, "host: calling ThirdAppLogin slot 4\n");
    reinterpret_cast<third_app_login_fn>(target)(auth, login_buffer, auth_callback, service);
    return true;
}

extern "C" int capx_wcdy_host_run(const char *framework_path, const char *mojo_path, const char *exe,
                                 const char *launch_config, const char *runtime_dir,
                                 const char *app_id, const char *login_buffer,
                                 unsigned seconds, unsigned keep_open, int result_fd) {
    void *framework = dlopen(framework_path, RTLD_NOW | RTLD_LOCAL);
    if (!framework) {
        fprintf(stderr, "host: framework dlopen failed: %s\n", dlerror());
        return 1;
    }
    void *mojo = dlopen(mojo_path, RTLD_NOW | RTLD_LOCAL);
    if (!mojo) {
        fprintf(stderr, "host: libmmmojo dlopen failed: %s\n", dlerror());
        return 1;
    }
    mm_init_fn initialize = (mm_init_fn)dlsym(mojo, "InitializeMMMojo");
    get_service_fn get_service = (get_service_fn)dlsym(framework, "GetBrowsingService");
    if (!initialize || !get_service) {
        fprintf(stderr, "host: missing InitializeMMMojo or GetBrowsingService\n");
        return 1;
    }
    Dl_info info;
    if (!dladdr((void *)get_service, &info)) return 1;
    fprintf(stderr, "host: framework base=%p\n", info.dli_fbase);

    static wcdy_api api{sizeof(wcdy_api), 1, 0, {api_fail_0, api_fail_1, api_fail_2}};
    static const void *wrapper_vtable[] = {
        (void *)wrapper_0, (void *)wrapper_1, (void *)wrapper_2, (void *)wrapper_fail_3,
        (void *)wrapper_4, (void *)wrapper_5, (void *)wrapper_fail_6, (void *)wrapper_fail_7,
        (void *)wrapper_8, (void *)wrapper_9,
    };
    auto *wrapper = new wcdy_wrapper{wrapper_vtable};

    static char api_arg[96], wrapper_arg[96];
    snprintf(api_arg, sizeof(api_arg), "--wcdy-api-address=%" PRIxPTR, (uintptr_t)&api);
    snprintf(wrapper_arg, sizeof(wrapper_arg), "--wcdy-wrapper-client-address=%" PRIxPTR, (uintptr_t)wrapper);
    const char *argv[] = { exe, api_arg, wrapper_arg, NULL };
    fprintf(stderr, "host: InitializeMMMojo argv[0]=%s argv[1]=%s argv[2]=%s\n", argv[0], argv[1], argv[2]);
    initialize(3, argv);
    fprintf(stderr, "host: InitializeMMMojo returned\n");

    fprintf(stderr, "host: calling GetBrowsingService\n");
    void *service = get_service();
    fprintf(stderr, "host: GetBrowsingService returned %p\n", service);
    if (!service) return 1;
    using load_config_fn = int (*)(void *, const char *, int, const char *, unsigned);
    auto load_config = (load_config_fn)service_target(service, 9, info.dli_fbase, 0x97437ac);
    fprintf(stderr, "host: service[9] returned %d\n",
            load_config(service, "bservice_load_config", -1, launch_config, (unsigned)strlen(launch_config)));
    auto query = (service_query_fn)service_target(service, 0, info.dli_fbase, 0x974b1d0);
    void *manager = nullptr;
    const int query_result = query(service, "IAppShimManager", &manager);
    fprintf(stderr, "host: service[0] returned %d manager=%p\n", query_result, manager);
    if (query_result != 0 || !initialize_app_shim(manager, info.dli_fbase)) return 1;
    using service5_fn = int (*)(void *, const char *, const char *, void *);
    auto service5 = (service5_fn)service_target(service, 5, info.dli_fbase, 0x974bcd8);
    struct host_client {
        const void *const *vtable;
    };
    static const void *client_vtable[] = {
        (void *)client_slot_0, (void *)client_slot_1, (void *)client_slot_2,
        (void *)client_ready, (void *)client_disconnected, (void *)client_event,
    };
    static host_client client{client_vtable};
    fprintf(stderr, "host: calling service[5] launch_config_bytes=%zu runtime=%s client=%p\n",
            strlen(launch_config), runtime_dir, static_cast<void *>(&client));
    client_ready_seen.store(false, std::memory_order_release);
    auth_result.store(auth_pending, std::memory_order_release);
    launch_result.store(auth_pending, std::memory_order_release);
    fprintf(stderr, "host: service[5] returned %d\n",
            service5(service, launch_config, runtime_dir, &client));
    fprintf(stderr, "host: observing for %u seconds\n", seconds);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    if (app_id) {
        applet_config_ptr config(nullptr, free);
        if (!login_buffer) {
            fprintf(stderr, "host: LaunchApplet skipped: no login buffer\n");
        } else if (!wait_for(std::chrono::seconds(5), [] {
            return client_ready_seen.load(std::memory_order_acquire);
        })) {
            fprintf(stderr, "host: LaunchApplet skipped: browser ready callback timed out\n");
        } else if (!login_to_runtime(service, query, info.dli_fbase, login_buffer)) {
            fprintf(stderr, "host: LaunchApplet skipped: login dispatch failed\n");
        } else if (!wait_for(std::chrono::seconds(15), [] {
            return auth_result.load(std::memory_order_acquire) != auth_pending;
        })) {
            fprintf(stderr, "host: LaunchApplet skipped: login completion timed out\n");
        } else if (auth_result.load(std::memory_order_acquire) != 0) {
            fprintf(stderr, "host: LaunchApplet skipped: login rejected\n");
        } else if (launch_applet(service, query, info.dli_fbase, app_id, config)) {
            if (result_fd >= 0) {
                if (!wait_for(std::chrono::seconds(15), [] {
                    return launch_result.load(std::memory_order_acquire) != auth_pending;
                }) || launch_result.load(std::memory_order_acquire) != 0) {
                    return 1;
                }
                const unsigned char accepted = 1;
                if (write(result_fd, &accepted, 1) != 1) return 1;
                close(result_fd);
            }
            while (keep_open) {
                std::this_thread::sleep_for(std::chrono::hours(1));
            }
            std::this_thread::sleep_until(deadline);
        }
        return 1;
    }
    std::this_thread::sleep_until(deadline);
    return 1;
}
