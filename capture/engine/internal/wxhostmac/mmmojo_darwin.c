//go:build darwin && cgo

#include "mmmojo_darwin.h"
#include "_cgo_export.h"
#include <dlfcn.h>

// ABI and slot values from swigger/wechat-ocr's mmmojo_funcs.h and mmmojo.h.
#define MMOJO_API(X) \
    X(InitializeMMMojo, void, (int, const char *const *)) \
    X(CreateMMMojoEnvironment, void *, (void)) \
    X(RemoveMMMojoEnvironment, void, (void *)) \
    X(SetMMMojoEnvironmentCallbacks, void, (void *, int, ...)) \
    X(SetMMMojoEnvironmentInitParams, void, (void *, int, ...)) \
    X(AppendMMSubProcessSwitchNative, void, (void *, const char *, const char *)) \
    X(StartMMMojoEnvironment, void, (void *)) \
    X(StopMMMojoEnvironment, void, (void *)) \
    X(CreateMMMojoWriteInfo, void *, (int, bool, uint32_t)) \
    X(GetMMMojoWriteInfoRequest, void *, (void *, size_t)) \
    X(SendMMMojoWriteInfo, bool, (void *, void *)) \
    X(GetMMMojoReadInfoRequest, const void *, (const void *, uint32_t *)) \
    X(GetMMMojoReadInfoMethod, int, (const void *)) \
    X(RemoveMMMojoReadInfo, void, (const void *))

#define DECLARE(name, ret, args) typedef ret (*name##_fn) args; static name##_fn name;
MMOJO_API(DECLARE)
#undef DECLARE

enum {
    kUserData,
    kReadPush,
    kReadPull,
    kReadShared,
    kConnect,
    kDisconnect,
    kLaunched,
    kLaunchFailed,
    kRemoteError,
};

enum {
    kHostProcess = 0,
    kExePath = 2,
};

const char *capx_mmmojo_open(const char *path) {
    void *lib = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_FIRST);
    if (!lib) return dlerror();
#define BIND(name, ret, args) \
    name = (name##_fn)dlsym(lib, #name); \
    if (!name) { dlclose(lib); return "missing mmmojo export: " #name; }
    MMOJO_API(BIND)
#undef BIND
    return NULL;
}

static void on_read(int kind, uint32_t id, const void *info, void *user) {
    uint32_t size = 0;
    const void *data = info ? GetMMMojoReadInfoRequest(info, &size) : NULL;
    int method = info ? GetMMMojoReadInfoMethod(info) : 0;
    capxMMMojoEvent((uintptr_t)user, kind, id, method, (void *)data, size);
    if (info) RemoveMMMojoReadInfo(info);
}

static void on_push(uint32_t id, const void *info, void *user) {
    on_read(kReadPush, id, info, user);
}
static void on_pull(uint32_t id, const void *info, void *user) {
    on_read(kReadPull, id, info, user);
}
static void on_shared(uint32_t id, const void *info, void *user) {
    on_read(kReadShared, id, info, user);
}
static void on_connect(bool connected, void *user) {
    capxMMMojoEvent((uintptr_t)user, kConnect, 0, connected, NULL, 0);
}
static void on_disconnect(void *user) {
    capxMMMojoEvent((uintptr_t)user, kDisconnect, 0, 0, NULL, 0);
}
static void on_launched(void *user) {
    capxMMMojoEvent((uintptr_t)user, kLaunched, 0, 0, NULL, 0);
}
static void on_launch_failed(int code, void *user) {
    capxMMMojoEvent((uintptr_t)user, kLaunchFailed, 0, code, NULL, 0);
}
static void on_error(const void *data, int size, void *user) {
    capxMMMojoEvent((uintptr_t)user, kRemoteError, 0, 0, (void *)data, size > 0 ? (uint32_t)size : 0);
}

void *capx_mmmojo_create(uintptr_t observer, const char *module) {
    InitializeMMMojo(0, NULL);
    void *env = CreateMMMojoEnvironment();
    if (!env) return NULL;
    SetMMMojoEnvironmentCallbacks(env, kUserData, (void *)observer);
    SetMMMojoEnvironmentCallbacks(env, kReadPush, on_push);
    SetMMMojoEnvironmentCallbacks(env, kReadPull, on_pull);
    SetMMMojoEnvironmentCallbacks(env, kReadShared, on_shared);
    SetMMMojoEnvironmentCallbacks(env, kConnect, on_connect);
    SetMMMojoEnvironmentCallbacks(env, kDisconnect, on_disconnect);
    SetMMMojoEnvironmentCallbacks(env, kLaunched, on_launched);
    SetMMMojoEnvironmentCallbacks(env, kLaunchFailed, on_launch_failed);
    SetMMMojoEnvironmentCallbacks(env, kRemoteError, on_error);
    SetMMMojoEnvironmentInitParams(env, kHostProcess, 1);
    SetMMMojoEnvironmentInitParams(env, kExePath, module);
    return env;
}

void capx_mmmojo_append_switch(void *env, const char *name, const char *value) {
    AppendMMSubProcessSwitchNative(env, name, value);
}

void capx_mmmojo_start(void *env) {
    StartMMMojoEnvironment(env);
}

void capx_mmmojo_stop(void *env) {
    StopMMMojoEnvironment(env);
    RemoveMMMojoEnvironment(env);
}
