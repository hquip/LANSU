//go:build darwin && arm64 && cgo

package wxapp

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework AppKit
#import <AppKit/AppKit.h>

static int setWxAppHidden(int pid, int hide) {
	@autoreleasepool {
		NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
		if (!app || app.terminated) return 0;
		if (app.hidden != !!hide) {
			if (hide) [app hide];
			else [app unhide];
		}
		return app.hidden == !!hide;
	}
}
*/
import "C"

const nativeWindowsAvailable = true

func setHidden(pid int, hidden bool) bool {
	flag := C.int(0)
	if hidden {
		flag = 1
	}
	return C.setWxAppHidden(C.int(pid), flag) != 0
}
