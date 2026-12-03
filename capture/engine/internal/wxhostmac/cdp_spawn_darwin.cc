//go:build darwin && arm64 && cgo

#include <atomic>
#include <cerrno>
#include <cstring>
#include <dlfcn.h>
#include <spawn.h>
#include <string>
#include <vector>

static std::atomic<unsigned> cdp_port{0};

extern "C" void capx_wcdy_cdp(unsigned port) {
    cdp_port.store(port);
}

using spawn_fn = decltype(&posix_spawn);

static int spawn_wechat_with_cdp(spawn_fn spawn, pid_t *pid, const char *path,
        const posix_spawn_file_actions_t *actions, const posix_spawnattr_t *attributes,
        char *const argv[], char *const envp[]) {
    if (!spawn) return ENOSYS;
    const unsigned port = cdp_port.load();
    const char *name = path ? strrchr(path, '/') : nullptr;
    name = name ? name + 1 : path;
    if (!port || !name || strcmp(name, "WeChatAppEx") != 0 || !argv || !argv[0]) {
        return spawn(pid, path, actions, attributes, argv, envp);
    }
    std::string port_arg = "--remote-debugging-port=" + std::to_string(port);
    std::string bind_arg = "--remote-debugging-address=127.0.0.1";
    std::string origin_arg = "--remote-allow-origins=http://127.0.0.1:" + std::to_string(port);
    std::string background_arg = "--disable-backgrounding-occluded-windows";
    std::vector<char *> args;
    for (size_t i = 0; argv[i]; ++i) {
        std::string arg(argv[i]);
        if (arg.find("--remote-debugging-port") == 0 ||
            arg.find("--remote-debugging-address") == 0 ||
            arg.find("--remote-allow-origins") == 0) {
            continue;
        }
        args.push_back(argv[i]);
    }
    for (std::string *arg : {&port_arg, &bind_arg, &origin_arg, &background_arg}) {
        args.push_back(&(*arg)[0]);
    }
    args.push_back(nullptr);
    return spawn(pid, path, actions, attributes, args.data(), envp);
}

static int capx_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
        const posix_spawnattr_t *attributes, char *const argv[], char *const envp[]) {
    static auto spawn = reinterpret_cast<spawn_fn>(dlsym(RTLD_NEXT, "posix_spawn"));
    return spawn_wechat_with_cdp(spawn, pid, path, actions, attributes, argv, envp);
}

static int capx_spawnp(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
        const posix_spawnattr_t *attributes, char *const argv[], char *const envp[]) {
    static auto spawn = reinterpret_cast<spawn_fn>(dlsym(RTLD_NEXT, "posix_spawnp"));
    return spawn_wechat_with_cdp(spawn, pid, path, actions, attributes, argv, envp);
}

__attribute__((used, section("__DATA,__interpose")))
static const struct { const void *replacement; const void *original; } spawn_hooks[] = {
    {(const void *)capx_spawn, (const void *)posix_spawn},
    {(const void *)capx_spawnp, (const void *)posix_spawnp},
};
