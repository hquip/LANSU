// Package wxapp drives the self-hosted WMPF runtime instead of a sandboxed
// official WeChat desktop client. It replaces the retired wxdesk package: the
// same view/control surface (environment, windows, screenshot, tap, input, key,
// scroll) is served from a WMPF host that capx launches itself plus the CDP
// bridge that talks to the mini-program renderer inside it.
//
// Nothing here starts Weixin.exe, spawns Windows Sandbox, or touches the host
// account: the only process tree involved is the one wxhost creates.
//
// This file holds the platform-neutral contract so the API, UI and MCP layers
// keep one shape everywhere; the manager itself is implemented per platform.
package wxapp

import (
	"errors"
	"sort"
	"strings"
)

// ErrUnsupported reports the platforms without a WMPF host launcher.
var ErrUnsupported = errors.New("自研小程序宿主仅支持 Windows")

// Mode names the runtime backend that serves this surface.
const Mode = "self-hosted-wmpf"

// Display modes control whether a running mini-program is operated embedded
// inside the Capx console or popped out as an external native desktop window.
const (
	DisplayEmbedded = "embedded"
	DisplayExternal = "external"
)

// NormalizeDisplayMode validates and canonicalises a requested display mode.
// Empty input defaults to DisplayEmbedded.
func NormalizeDisplayMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", DisplayEmbedded, "inline", "builtin", "inside":
		return DisplayEmbedded, nil
	case DisplayExternal, "window", "standalone", "outside":
		return DisplayExternal, nil
	default:
		return "", errors.New("display_mode 仅支持 embedded（内置页面内）或 external（外部独立窗口）")
	}
}

// Window is one controllable target: a WMPF host instance, optionally with a
// mini-program renderer connected over CDP. It keeps the field names the old
// desktop surface exposed so existing clients keep parsing it.
type Window struct {
	ID           string `json:"id"`
	PID          uint32 `json:"pid"`
	Title        string `json:"title"`
	Class        string `json:"class"`
	Process      string `json:"process"`
	Kind         string `json:"kind"`
	Width        int    `json:"width"`
	Height       int    `json:"height"`
	Minimized    bool   `json:"minimized"`
	Foreground   bool   `json:"foreground"`
	Running      bool   `json:"running"`
	Connected    bool   `json:"connected"`
	DisplayMode  string `json:"display_mode,omitempty"`
	NativeWindow bool   `json:"native_window,omitempty"`
	Verdict      string `json:"verdict,omitempty"`
	// Listeners are the TCP ports this host's own process tree holds open.
	// --enable-ui-devtools makes the runtime bind 127.0.0.1:9223, so this is how a
	// caller learns the runtime's own port without scanning the machine.
	Listeners []Port `json:"listeners,omitempty"`
}

// Port is one listening socket owned by a host instance.
type Port struct {
	Address string `json:"address"`
	Port    uint16 `json:"port"`
	PID     uint32 `json:"pid"`
}

// Environment describes the runtime backing this surface.
type Environment struct {
	Mode          string `json:"mode"`
	DisplayMode   string `json:"display_mode,omitempty"`
	PreviewOnly   bool   `json:"preview_only,omitempty"`
	Available     bool   `json:"available"`
	Root          string `json:"root,omitempty"`
	DataRoot      string `json:"data_root,omitempty"`
	Note          string `json:"note"`
	RuntimeDir    string `json:"runtime_dir,omitempty"`
	Product       string `json:"product,omitempty"`
	Instances     int    `json:"instances"`
	BrokerCount   int    `json:"broker_count,omitempty"`
	CDPReady      bool   `json:"cdp_ready"`
	AppletReady   bool   `json:"applet_ready"`
	DevToolsReady bool   `json:"devtools_ready,omitempty"`
	LoggedIn      bool   `json:"logged_in,omitempty"`
	LoginUser     string `json:"login_user,omitempty"`
}

// OpenOptions configures opening a mini-program on the self-hosted broker.
type OpenOptions struct {
	WindowID    string `json:"window_id,omitempty"`
	AppID       string `json:"app_id"`
	EntryPath   string `json:"entry_path,omitempty"`
	RootDir     string `json:"root_dir,omitempty"`
	ProductID   int    `json:"product_id,omitempty"`
	UseEnvelope bool   `json:"use_envelope,omitempty"`
	DisplayMode string `json:"display_mode,omitempty"`
}

type keySpec struct {
	Key       string
	Code      string
	VK        int
	Modifiers int
}

var keys = map[string]keySpec{
	"ESC":       {Key: "Escape", Code: "Escape", VK: 27},
	"ENTER":     {Key: "Enter", Code: "Enter", VK: 13},
	"TAB":       {Key: "Tab", Code: "Tab", VK: 9},
	"BACKSPACE": {Key: "Backspace", Code: "Backspace", VK: 8},
	"F12":       {Key: "F12", Code: "F12", VK: 123},
	"UP":        {Key: "ArrowUp", Code: "ArrowUp", VK: 38},
	"DOWN":      {Key: "ArrowDown", Code: "ArrowDown", VK: 40},
	"LEFT":      {Key: "ArrowLeft", Code: "ArrowLeft", VK: 37},
	"RIGHT":     {Key: "ArrowRight", Code: "ArrowRight", VK: 39},
	"CTRL_A":    {Key: "a", Code: "KeyA", VK: 65, Modifiers: 2},
	"CTRL_F":    {Key: "f", Code: "KeyF", VK: 70, Modifiers: 2},
}

// Keys lists the supported key names.
func Keys() []string {
	out := make([]string, 0, len(keys))
	for name := range keys {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// lookupKey resolves a caller-supplied key name.
func lookupKey(key string) (keySpec, bool) {
	spec, ok := keys[strings.ToUpper(strings.TrimSpace(key))]
	return spec, ok

}
