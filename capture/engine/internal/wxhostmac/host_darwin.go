//go:build darwin && arm64 && cgo

package wxhostmac

/*
#cgo CXXFLAGS: -std=c++17
#include <stdlib.h>
int capx_wcdy_host_run(const char *, const char *, const char *, const char *, const char *,
                      const char *, const char *, unsigned, unsigned, int);
void capx_wcdy_cdp(unsigned);
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

// runWCDYHost runs the deliberately disposable full-framework probe. Native
// failures are expected to terminate this worker; callers must isolate it.
func runWCDYHost(rt Runtime, exe, launchConfig, appID string, loginBuffer []byte) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	framework := C.CString(rt.FrameworkPath)
	defer C.free(unsafe.Pointer(framework))
	mojo := C.CString(rt.Libmmmojo)
	defer C.free(unsafe.Pointer(mojo))
	argv0 := C.CString(exe)
	launch, runtimeDir := C.CString(launchConfig), C.CString(filepath.Dir(rt.AppExPath))
	defer C.free(unsafe.Pointer(argv0))
	defer C.free(unsafe.Pointer(launch))
	defer C.free(unsafe.Pointer(runtimeDir))
	var appletID *C.char
	if appID != "" {
		appletID = C.CString(appID)
		defer C.free(unsafe.Pointer(appletID))
	}
	var loginString *C.char
	if len(loginBuffer) != 0 {
		loginString = C.CString(string(loginBuffer))
		defer C.free(unsafe.Pointer(loginString))
	}
	var keepOpen C.uint
	if keepHostOpen() {
		keepOpen = 1
	}
	port, _ := strconv.ParseUint(os.Getenv("CAPX_WMPF_MAC_CDP_PORT"), 10, 16)
	C.capx_wcdy_cdp(C.uint(port))
	resultFD := C.int(-1)
	if os.Getenv("CAPX_WMPF_MAC_REPORT_LAUNCH") == "1" {
		syscall.CloseOnExec(6)
		resultFD = 6
	}
	if C.capx_wcdy_host_run(framework, mojo, argv0, launch, runtimeDir, appletID,
		loginString, 60, keepOpen, resultFD) != 0 {
		return errors.New("WCDY host probe did not complete")
	}
	return nil
}

//export capx_request_applet_config
func capx_request_applet_config(length *C.size_t) unsafe.Pointer {
	config, err := requestAppletConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "host:", err)
		return nil
	}
	*length = C.size_t(len(config))
	return C.CBytes(config)
}
