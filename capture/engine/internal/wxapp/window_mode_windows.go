//go:build windows

package wxapp

import (
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	gwOwner = 4

	swShowNoActivate = 4
	swShow           = 5
	swRestore        = 9

	swpNoSize       = 0x0001
	swpNoZOrder     = 0x0004
	swpNoActivate   = 0x0010
	swpFrameChanged = 0x0020
	swpShowWindow   = 0x0040

	wsExToolWindow = 0x00000080
	wsExAppWindow  = 0x00040000
	wsExNoActivate = 0x08000000

	spiGetWorkArea = 0x0030

	offscreenX = -24000
	offscreenY = -24000
)

var (
	user32DLL                    = windows.NewLazySystemDLL("user32.dll")
	procEnumWindows              = user32DLL.NewProc("EnumWindows")
	procGetWindowThreadProcessID = user32DLL.NewProc("GetWindowThreadProcessId")
	procIsWindow                 = user32DLL.NewProc("IsWindow")
	procIsWindowVisible          = user32DLL.NewProc("IsWindowVisible")
	procIsIconic                 = user32DLL.NewProc("IsIconic")
	procGetWindow                = user32DLL.NewProc("GetWindow")
	procGetWindowRect            = user32DLL.NewProc("GetWindowRect")
	procGetClassNameW            = user32DLL.NewProc("GetClassNameW")
	procGetWindowLongPtrW        = user32DLL.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtrW        = user32DLL.NewProc("SetWindowLongPtrW")
	procGetWindowLongW           = user32DLL.NewProc("GetWindowLongW")
	procSetWindowLongW           = user32DLL.NewProc("SetWindowLongW")
	procSetWindowPos             = user32DLL.NewProc("SetWindowPos")
	procShowWindow               = user32DLL.NewProc("ShowWindow")
	procAllowSetForegroundWindow = user32DLL.NewProc("AllowSetForegroundWindow")
	procBringWindowToTop         = user32DLL.NewProc("BringWindowToTop")
	procSetForegroundWindow      = user32DLL.NewProc("SetForegroundWindow")
	procGetForegroundWindow      = user32DLL.NewProc("GetForegroundWindow")
	procSystemParametersInfoW    = user32DLL.NewProc("SystemParametersInfoW")
)

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

func (r winRect) width() int32  { return r.Right - r.Left }
func (r winRect) height() int32 { return r.Bottom - r.Top }

func (r winRect) isOnScreen() bool {
	return r.Left > -16000 && r.Top > -16000 && r.width() >= 120 && r.height() >= 120
}

type savedNativeWindow struct {
	Rect    winRect
	ExStyle uintptr
	Docked  bool
}

// windowController manages the OS desktop window(s) owned by a WMPF host
// instance so capx can switch between embedded-in-Capx and external-window modes.
type windowController interface {
	ApplyMode(rootPIDs []uint32, mode string) int
	Focus(rootPIDs []uint32) int
	Count(rootPIDs []uint32) int
	Prune()
}

type win32WindowController struct {
	mu    sync.Mutex
	saved map[uintptr]*savedNativeWindow
}

func newWin32WindowController() *win32WindowController {
	return &win32WindowController{
		saved: map[uintptr]*savedNativeWindow{},
	}
}

func (c *win32WindowController) Prune() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for hwnd := range c.saved {
		if !isWindowValid(hwnd) {
			delete(c.saved, hwnd)
		}
	}
}

func (c *win32WindowController) Count(rootPIDs []uint32) int {
	pids := collectDescendantPIDs(rootPIDs)
	if len(pids) == 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(findTargetWindows(pids, c.saved))
}

func (c *win32WindowController) ApplyMode(rootPIDs []uint32, mode string) int {
	pids := collectDescendantPIDs(rootPIDs)
	if len(pids) == 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	hwnds := findTargetWindows(pids, c.saved)
	for _, hwnd := range hwnds {
		if mode == DisplayExternal {
			c.restoreExternalLocked(hwnd, false)
		} else {
			c.dockEmbeddedLocked(hwnd)
		}
	}
	return len(hwnds)
}

func (c *win32WindowController) Focus(rootPIDs []uint32) int {
	pids := collectDescendantPIDs(rootPIDs)
	if len(pids) == 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	hwnds := findTargetWindows(pids, c.saved)
	for _, hwnd := range hwnds {
		c.restoreExternalLocked(hwnd, true)
	}
	fg, _, _ := procGetForegroundWindow.Call()
	for _, hwnd := range hwnds {
		if hwnd == fg {
			return 1
		}
	}
	return 0
}

// dockEmbeddedLocked moves the WeChatAppEx top-level window off-screen and
// removes it from the taskbar while keeping WS_VISIBLE true and non-minimized
// so Chromium's Aura/Viz compositor keeps serving Page.captureScreenshot.
func (c *win32WindowController) dockEmbeddedLocked(hwnd uintptr) {
	rec, ok := c.saved[hwnd]
	if !ok {
		rec = &savedNativeWindow{}
		c.saved[hwnd] = rec
	}
	if !rec.Docked {
		rec.ExStyle = getWindowExStyle(hwnd)
		var r winRect
		if getWindowRect(hwnd, &r) && r.isOnScreen() {
			rec.Rect = r
		}
	}
	if isWindowIconic(hwnd) {
		procShowWindow.Call(hwnd, swShowNoActivate)
	}
	newEx := (rec.ExStyle | wsExToolWindow | wsExNoActivate) &^ wsExAppWindow
	setWindowExStyle(hwnd, newEx)
	ox, oy := int(offscreenX), int(offscreenY)
	procSetWindowPos.Call(
		hwnd,
		0,
		uintptr(ox),
		uintptr(oy),
		0,
		0,
		swpNoSize|swpNoZOrder|swpNoActivate|swpFrameChanged,
	)
	rec.Docked = true
}

// restoreExternalLocked restores a previously docked (or newly spawned)
// WeChatAppEx window onto the primary work area and optionally raises it.
func (c *win32WindowController) restoreExternalLocked(hwnd uintptr, foreground bool) {
	rec := c.saved[hwnd]
	wasDocked := rec != nil && rec.Docked
	var cur winRect
	curOK := getWindowRect(hwnd, &cur)
	if !wasDocked && curOK && cur.isOnScreen() && !isWindowIconic(hwnd) && isWindowVisible(hwnd) {
		if foreground {
			procAllowSetForegroundWindow.Call(^uintptr(0))
			procBringWindowToTop.Call(hwnd)
			procSetForegroundWindow.Call(hwnd)
		}
		return
	}
	var restoreEx uintptr
	var hasSavedRect bool
	var targetRect winRect
	if rec != nil {
		restoreEx = rec.ExStyle
		if rec.Rect.isOnScreen() {
			targetRect = rec.Rect
			hasSavedRect = true
		}
		rec.Docked = false
	} else {
		restoreEx = getWindowExStyle(hwnd)
	}
	restoreEx = (restoreEx &^ (wsExToolWindow | wsExNoActivate)) | wsExAppWindow
	setWindowExStyle(hwnd, restoreEx)

	if isWindowIconic(hwnd) || !isWindowVisible(hwnd) {
		procShowWindow.Call(hwnd, swRestore)
	} else {
		procShowWindow.Call(hwnd, swShow)
	}

	raise := foreground || wasDocked
	x, y := resolveRestorePosition(cur, curOK, targetRect, hasSavedRect, primaryWorkArea())
	flags := uintptr(swpNoSize | swpShowWindow | swpFrameChanged)
	if !raise {
		flags |= swpNoZOrder | swpNoActivate
	}
	procSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), 0, 0, flags)
	if raise {
		procAllowSetForegroundWindow.Call(^uintptr(0))
		procBringWindowToTop.Call(hwnd)
		procSetForegroundWindow.Call(hwnd)
	}
}

func resolveRestorePosition(cur winRect, curOK bool, saved winRect, hasSaved bool, work winRect) (int32, int32) {
	if hasSaved && saved.isOnScreen() {
		return clampToWorkArea(saved.Left, saved.Top, saved.width(), saved.height(), work)
	}
	if curOK && cur.isOnScreen() {
		return clampToWorkArea(cur.Left, cur.Top, cur.width(), cur.height(), work)
	}
	w := int32(430)
	h := int32(780)
	if curOK && cur.width() >= 120 && cur.height() >= 120 {
		w, h = cur.width(), cur.height()
	}
	x := work.Left + (work.width()-w)/2
	y := work.Top + (work.height()-h)/2
	return clampToWorkArea(x, y, w, h, work)
}

func clampToWorkArea(x, y, w, h int32, work winRect) (int32, int32) {
	if work.width() <= 0 || work.height() <= 0 {
		if x < 0 {
			x = 80
		}
		if y < 0 {
			y = 60
		}
		return x, y
	}
	if x < work.Left {
		x = work.Left + 40
	}
	if y < work.Top {
		y = work.Top + 40
	}
	if w > 0 && x+w > work.Right {
		if work.Right-w >= work.Left {
			x = work.Right - w
		} else {
			x = work.Left
		}
	}
	if h > 0 && y+h > work.Bottom {
		if work.Bottom-h >= work.Top {
			y = work.Bottom - h
		} else {
			y = work.Top
		}
	}
	return x, y
}

func primaryWorkArea() winRect {
	var r winRect
	ret, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&r)), 0)
	if ret == 0 || r.width() <= 0 || r.height() <= 0 {
		return winRect{Left: 0, Top: 0, Right: 1280, Bottom: 800}
	}
	return r
}

func collectDescendantPIDs(rootPIDs []uint32) map[uint32]bool {
	roots := map[uint32]bool{}
	for _, pid := range rootPIDs {
		if pid != 0 {
			roots[pid] = true
		}
	}
	if len(roots) == 0 {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return roots
	}
	defer windows.CloseHandle(snap)
	children := map[uint32][]uint32{}
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err == nil {
		for {
			children[entry.ParentProcessID] = append(children[entry.ParentProcessID], entry.ProcessID)
			if err := windows.Process32Next(snap, &entry); err != nil {
				break
			}
		}
	}
	out := map[uint32]bool{}
	queue := make([]uint32, 0, len(roots))
	for pid := range roots {
		out[pid] = true
		queue = append(queue, pid)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range children[cur] {
			if !out[child] {
				out[child] = true
				queue = append(queue, child)
			}
		}
	}
	return out
}

var (
	enumWindowsMu      sync.Mutex
	enumWindowsPIDs    map[uint32]bool
	enumWindowsManaged map[uintptr]*savedNativeWindow
	enumWindowsFound   []uintptr
	enumWindowsCBOnce  sync.Once
	enumWindowsCB      uintptr
)

func getEnumWindowsCallback() uintptr {
	enumWindowsCBOnce.Do(func() {
		enumWindowsCB = syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
			var pid uint32
			procGetWindowThreadProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if !enumWindowsPIDs[pid] {
				return 1
			}
			_, isManaged := enumWindowsManaged[hwnd]
			if !isManaged {
				if !isWindowVisible(hwnd) {
					return 1
				}
				owner, _, _ := procGetWindow.Call(hwnd, gwOwner)
				if owner != 0 {
					return 1
				}
				cls := getWindowClass(hwnd)
				if isIgnoredHelperClass(cls) {
					return 1
				}
				var r winRect
				if !isWindowIconic(hwnd) && (!getWindowRect(hwnd, &r) || r.width() < 120 || r.height() < 120) {
					return 1
				}
			}
			enumWindowsFound = append(enumWindowsFound, hwnd)
			return 1
		})
	})
	return enumWindowsCB
}

func findTargetWindows(pids map[uint32]bool, managed map[uintptr]*savedNativeWindow) []uintptr {
	enumWindowsMu.Lock()
	defer enumWindowsMu.Unlock()
	enumWindowsPIDs = pids
	enumWindowsManaged = managed
	enumWindowsFound = nil
	procEnumWindows.Call(getEnumWindowsCallback(), 0)
	out := make([]uintptr, len(enumWindowsFound))
	copy(out, enumWindowsFound)
	enumWindowsPIDs = nil
	enumWindowsManaged = nil
	enumWindowsFound = nil
	return out
}

func isIgnoredHelperClass(cls string) bool {
	switch strings.ToLower(strings.TrimSpace(cls)) {
	case "", "ime", "msctfime ui", "chrome_systemmessagewindow",
		"gdi+ hook window class", "tooltips_class32", "edgeuiinputtopwndclass",
		"cicmarshalwndclass", "workerw", "progman":
		return true
	default:
		return false
	}
}

func isWindowValid(hwnd uintptr) bool {
	ret, _, _ := procIsWindow.Call(hwnd)
	return ret != 0
}

func isWindowVisible(hwnd uintptr) bool {
	ret, _, _ := procIsWindowVisible.Call(hwnd)
	return ret != 0
}

func isWindowIconic(hwnd uintptr) bool {
	ret, _, _ := procIsIconic.Call(hwnd)
	return ret != 0
}

func getWindowRect(hwnd uintptr, r *winRect) bool {
	ret, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(r)))
	return ret != 0
}

func getWindowClass(hwnd uintptr) string {
	var buf [128]uint16
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func getWindowExStyle(hwnd uintptr) uintptr {
	idx := -20
	if procGetWindowLongPtrW.Find() == nil {
		v, _, _ := procGetWindowLongPtrW.Call(hwnd, uintptr(idx))
		return v
	}
	v, _, _ := procGetWindowLongW.Call(hwnd, uintptr(idx))
	return v
}

func setWindowExStyle(hwnd, style uintptr) {
	idx := -20
	if procSetWindowLongPtrW.Find() == nil {
		procSetWindowLongPtrW.Call(hwnd, uintptr(idx), style)
		return
	}
	procSetWindowLongW.Call(hwnd, uintptr(idx), style)
}
