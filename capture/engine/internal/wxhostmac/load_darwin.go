//go:build darwin && cgo

package wxhostmac

/*
#include <dlfcn.h>
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

// LoadFramework dlopens the framework and resolves GetBrowsingService. It does
// not call the function: a cold call requires AppExtMain and a mojo channel.
func LoadFramework(path string) LoadResult {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	name := C.CString(path)
	defer C.free(unsafe.Pointer(name))
	handle := C.dlopen(name, C.RTLD_NOW|C.RTLD_LOCAL)
	if handle == nil {
		return LoadResult{Error: C.GoString(C.dlerror())}
	}
	result := LoadResult{Loaded: true, Handle: fmt.Sprintf("%p", handle)}
	symbol := C.CString("GetBrowsingService")
	defer C.free(unsafe.Pointer(symbol))
	result.GetBrowsingService = C.dlsym(handle, symbol) != nil
	if !result.GetBrowsingService {
		result.Error = C.GoString(C.dlerror())
	}
	return result
}
