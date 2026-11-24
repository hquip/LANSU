package wxshim

// AppletInterfaceNote records which functions in the shipped host shim bind each
// applet.mojom interface, measured by scanning the `.rdata` lea references to the
// interface-name strings rather than by guessing from the browser side.
//
// Why it matters: after the gate patch the browser builds, dispatches and answers a
// launch request, and then writes its applet frames back to the parent. Everything the
// parent is expected to do arrives over interfaces whose names the shim already
// carries as strings, so the code that lea-loads a name is the code that binds that
// interface. Those binding sites are the list of what the replaced embedder has to
// implement; anything not in this table is not part of the protocol.
//
// A raw absolute-RVA search finds nothing here, and that is not a measurement error:
// the names are only ever reached through `lea reg,[rip+disp32]`, so the dword form
// simply does not exist in the image. The first scan looked for the dword and reported
// zero references for all twelve names, which reads exactly like "the shim does not
// know these interfaces" while actually meaning "the search could not express the
// reference form".
const AppletInterfaceNote = "applet interface binding sites in wmpf_host_export_x64.dll, " +
	"measured from .rdata lea references because the dword form simply does not exist in the image: " +
	"a search for the raw RVA reported zero references for all twelve names, which reads exactly " +
	"like the shim not knowing these interfaces while actually meaning the search could not express " +
	"the reference form. Sites: applet.mojom.HostInterface (0x4E8FE7) at 0x100630, " +
	"0x100B50, 0x101180 and 0x21F7E7 inside the mint sequence; JSApiInterface (0x4E9160) at " +
	"0x1018F0, 0x102290, 0x2219C0 and 0x35DD40; AppletEventInterface (0x4E9210) at 0x103830, " +
	"0x1039F0, 0x35D540 and 0x35EA50; PlayableBrowserInterface (0x4E9330) at 0x104560, " +
	"0x2496B0 and 0x24BEF0; PlayableHostInterface (0x4E93D8) at 0x104850 and 0x24C0C0; " +
	"WebviewManagerInterface (0x4E9418) at 0x368560 and 0x36A1F0; OSRInputInterface (0x4E943D) " +
	"at 0x368560 and 0x36A4D0; WebviewEventObserver (0x4E945C) at 0x108BD0, 0x1093B0, 0x10A1F0, " +
	"0x2219C0 and 0x234140; OSRPaintObserver (0x4E96D8) at 0x10A830, 0x10AA40, 0x10AE40, " +
	"0x2219C0 and 0x234580; WeChatBrowser (0x4E9778) at 0x35F0E0 and 0x360280; " +
	"WeChatBrowserHost (0x4E9793) at 0x10B730, 0x10B8C0, 0x10BCC0, 0x2219C0 and 0x360730; " +
	"flue.mojom.Report (0x4EF89B) at 0x1B6ED0, 0x1B8370 and 0x1BBC30."

// AppletInterfaceBinding is one measured binding site: the .rdata string, the function
// that loads it, and the site of the load for the cases where it matters.
type AppletInterfaceBinding struct {
	Interface string `json:"interface"`
	NameRVA   uint32 `json:"name_rva"`
	Owner     uint32 `json:"owner"`
	Site      uint32 `json:"site"`
}

// AppletInterfaceBindings is the measured table. The one entry that is not a class at
// all is flue.mojom.Report: its owner 0x1B8370 is the browsing-service task body that
// hands the browser its report channel, which is why reading that channel is the only
// way the parent can learn what the applet session is doing.
var AppletInterfaceBindings = []AppletInterfaceBinding{
	{"applet.mojom.HostInterface", 0x4E8FE7, 0x100630, 0x1009FB},
	{"applet.mojom.HostInterface", 0x4E8FE7, 0x100B50, 0x1010D0},
	{"applet.mojom.HostInterface", 0x4E8FE7, 0x101180, 0x1011AB},
	{"applet.mojom.HostInterface", 0x4E8FE7, 0x21F5A0, 0x21F7E7},
	{"applet.mojom.JSApiInterface", 0x4E9160, 0x1018F0, 0x101C6F},
	{"applet.mojom.JSApiInterface", 0x4E9160, 0x102290, 0x1022BB},
	{"applet.mojom.JSApiInterface", 0x4E9160, 0x2219C0, 0x221D2B},
	{"applet.mojom.JSApiInterface", 0x4E9160, 0x35DD40, 0x35DE08},
	{"applet.mojom.AppletEventInterface", 0x4E9210, 0x103830, 0x103976},
	{"applet.mojom.AppletEventInterface", 0x4E9210, 0x1039F0, 0x103A1B},
	{"applet.mojom.AppletEventInterface", 0x4E9210, 0x35D540, 0x35D690},
	{"applet.mojom.AppletEventInterface", 0x4E9210, 0x35EA50, 0x35EAA5},
	{"applet.mojom.PlayableBrowserInterface", 0x4E9330, 0x104560, 0x10458B},
	{"applet.mojom.PlayableBrowserInterface", 0x4E9330, 0x2496B0, 0x2497E4},
	{"applet.mojom.PlayableBrowserInterface", 0x4E9330, 0x24BEF0, 0x24BF45},
	{"applet.mojom.PlayableHostInterface", 0x4E93D8, 0x104850, 0x10487B},
	{"applet.mojom.PlayableHostInterface", 0x4E93D8, 0x24C0C0, 0x24C167},
	{"applet.mojom.PlayableHostInterface", 0x4E93D8, 0x24C0C0, 0x24C1CA},
	{"applet.mojom.WebviewManagerInterface", 0x4E9418, 0x368560, 0x36884D},
	{"applet.mojom.WebviewManagerInterface", 0x4E9418, 0x36A1F0, 0x36A246},
	{"applet.mojom.OSRInputInterface", 0x4E943D, 0x368560, 0x36872C},
	{"applet.mojom.OSRInputInterface", 0x4E943D, 0x36A4D0, 0x36A526},
	{"applet.mojom.WebviewEventObserver", 0x4E945C, 0x108BD0, 0x1092F8},
	{"applet.mojom.WebviewEventObserver", 0x4E945C, 0x1093B0, 0x109601},
	{"applet.mojom.WebviewEventObserver", 0x4E945C, 0x10A1F0, 0x10A21B},
	{"applet.mojom.WebviewEventObserver", 0x4E945C, 0x2219C0, 0x221A93},
	{"applet.mojom.WebviewEventObserver", 0x4E945C, 0x234140, 0x2341F4},
	{"applet.mojom.OSRPaintObserver", 0x4E96D8, 0x10A830, 0x10A8E3},
	{"applet.mojom.OSRPaintObserver", 0x4E96D8, 0x10AA40, 0x10AD59},
	{"applet.mojom.OSRPaintObserver", 0x4E96D8, 0x10AE40, 0x10AE6B},
	{"applet.mojom.OSRPaintObserver", 0x4E96D8, 0x2219C0, 0x221EE5},
	{"applet.mojom.OSRPaintObserver", 0x4E96D8, 0x234580, 0x234627},
	{"applet.mojom.WeChatBrowser", 0x4E9778, 0x35F0E0, 0x35F230},
	{"applet.mojom.WeChatBrowser", 0x4E9778, 0x360280, 0x3602D6},
	{"applet.mojom.WeChatBrowserHost", 0x4E9793, 0x10B730, 0x10B839},
	{"applet.mojom.WeChatBrowserHost", 0x4E9793, 0x10B8C0, 0x10BC1A},
	{"applet.mojom.WeChatBrowserHost", 0x4E9793, 0x10BCC0, 0x10BCEB},
	{"applet.mojom.WeChatBrowserHost", 0x4E9793, 0x2219C0, 0x221F79},
	{"applet.mojom.WeChatBrowserHost", 0x4E9793, 0x360730, 0x3607D7},
	{"flue.mojom.Report", 0x4EF89B, 0x1B6ED0, 0x1B7136},
	{"flue.mojom.Report", 0x4EF89B, 0x1B8370, 0x1B867F},
	{"flue.mojom.Report", 0x4EF89B, 0x1BBC30, 0x1BBC86},
}

// AppletInterfaces returns the distinct interface names in table order.
func AppletInterfaces() []string {
	out := make([]string, 0, len(AppletInterfaceBindings))
	seen := make(map[string]bool, len(AppletInterfaceBindings))
	for _, b := range AppletInterfaceBindings {
		if seen[b.Interface] {
			continue
		}
		seen[b.Interface] = true
		out = append(out, b.Interface)
	}
	return out
}

// BindingsFor returns the measured binding sites of one interface.
func BindingsFor(name string) []AppletInterfaceBinding {
	out := make([]AppletInterfaceBinding, 0, 4)
	for _, b := range AppletInterfaceBindings {
		if b.Interface == name {
			out = append(out, b)
		}
	}
	return out
}
