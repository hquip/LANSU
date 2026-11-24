package wxhost

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// The self-hosted browser process cannot launch an applet by itself: the normal
// path needs a parent that creates the browser and hands it a mojo channel. The
// module that does that is not the browser (flue.dll) but the host shim that
// ships next to it, wmpf_host_export_x64.dll. It owns the applet manager and the
// process-launch helpers, so a caller that wants an applet without a mojo parent
// has to drive *this* library.
//
// HostShim reports what that library exposes so the gap is measurable instead of
// anecdotal: which applet entry points exist, where they are, and where the
// browsing-service vtable lives.

// HostShimName is the file the WMPF plugin ships beside the runtime. It is the
// module that owns applet launch, so it is also the file a caller has to look
// for when it wants to start an applet itself.
const HostShimName = "wmpf_host_export_x64.dll"

// ShimSymbol is one interesting symbol found in the host shim.
type ShimSymbol struct {
	Name      string `json:"name"`
	RVA       string `json:"rva"`
	Offset    string `json:"file_offset"`
	Section   string `json:"section"`
	Function  string `json:"function,omitempty"`
	FuncStart string `json:"function_start,omitempty"`
	FuncEnd   string `json:"function_end,omitempty"`
	FuncSize  string `json:"function_size,omitempty"`
	Proven    bool   `json:"has_function"`
}

// HostShim is the static picture of the host shim.
type HostShim struct {
	Path          string       `json:"path"`
	Found         bool         `json:"found"`
	ImageBase     string       `json:"image_base"`
	Size          int64        `json:"size"`
	Version       string       `json:"version,omitempty"`
	BuildTime     string       `json:"build_time,omitempty"`
	Symbols       []ShimSymbol `json:"symbols"`
	Missing       []string     `json:"missing"`
	Functions     int          `json:"pdata_functions"`
	CanLaunch     bool         `json:"can_launch_browser"`
	Note          string       `json:"note"`
	AppletManager string       `json:"applet_manager,omitempty"`
	LaunchGate    LaunchGate   `json:"launch_gate"`
}

// LaunchGate describes what LaunchAppletStandalone checks before it will build a
// browser process. Reading it out of the disassembly turns "it fails" into "it
// fails because these two fields must be non-null and the fourth argument must be
// a movable remote", which is the difference between a guess and a boundary.
type LaunchGate struct {
	Function      string   `json:"function,omitempty"`
	RemoteOffsets []string `json:"remote_offsets"`
	DerefsArg     bool     `json:"dereferences_fourth_arg"`
	Verdict       string   `json:"verdict"`
	Note          string   `json:"note"`
}

// Launch-gate verdicts. The gate is checked statically, so these describe the
// code path a caller would take, not a runtime result.
const (
	GateNeedsRemote = "needs-live-mojo-remote"
	GateUnknown     = "gate-not-located"
)

// launchGateMessage is the literal the launcher logs when its remote check fails.
// The leading space is part of the literal and matters: the log is built as
// prefix + message, so the referenced .rdata run starts at the space, and a
// search for the bare sentence lands one byte past the byte code points at.
const launchGateMessage = " fail. remote is invalid."

// shimNeedles are the strings that prove the shim owns the launch path. Each is
// looked up as a NUL-terminated literal, then traced to the function that
// references it, which is what a caller would have to invoke.
var shimNeedles = []string{
	"LaunchProcessAndApplet",
	"LaunchAppletInternal",
	"LaunchAppletStandalone",
	"AfterProcessLaunched",
	"IAppletManagerV3",
	"InitilizeAppletCore",
	"InitilizeBrowsingCore",
	"applet host not initialized",
}

// FindHostShim returns the host shim that belongs to a runtime directory. The
// plugin layout keeps it in a sibling "host" directory, one level above the
// runtime, but a portable copy may place it directly in the runtime dir.
func FindHostShim(runtimeDir string) string {
	if runtimeDir == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(runtimeDir, HostShimName),
		filepath.Join(filepath.Dir(runtimeDir), "host", HostShimName),
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// InspectHostShim maps the applet launch surface of one host shim.
func InspectHostShim(path string) (HostShim, error) {
	report := HostShim{Path: path}
	info, err := os.Stat(path)
	if err != nil {
		return report, err
	}
	report.Found = true
	report.Size = info.Size()
	data, err := os.ReadFile(path)
	if err != nil {
		return report, err
	}
	image, err := MapImage(path)
	if err != nil {
		return report, err
	}
	report.ImageBase = formatRVA64(image.ImageBase)

	funcs := pdataFunctions(data, image)
	report.Functions = len(funcs)

	// A literal in .rdata only counts as a symbol when real code references it.
	// The reference is a RIP-relative lea, so collect those once and look the
	// string's RVA up in that map instead of guessing from the string's own
	// address, which never lives inside a function.
	//
	// One literal can be referenced from several places (the same log line is
	// emitted by a launcher and by its retry path), so keep the lowest reference
	// address. Map iteration order is random, and keeping whichever came first
	// made the reported function change from run to run.
	referenced := make(map[uint32]uint32)
	for insnRVA, targetRVA := range ripRelativeRefs(data, image) {
		if seen, ok := referenced[targetRVA]; !ok || insnRVA < seen {
			referenced[targetRVA] = insnRVA
		}
	}

	report.BuildTime = literalAfter(data, "[BUILD_TIME]: ", 34)
	report.Version = literalAfter(data, " WMPF_VERSION = ", 24)

	for _, needle := range shimNeedles {
		offset := indexBytes(data, []byte(needle))
		if offset < 0 {
			report.Missing = append(report.Missing, needle)
			continue
		}
		sym := ShimSymbol{Name: needle, Offset: fmt.Sprintf("0x%x", offset)}
		rva, ok := image.OffsetToRVA(uint32(offset))
		if !ok {
			report.Symbols = append(report.Symbols, sym)
			continue
		}
		sym.RVA = hexRVA(rva)
		if section, ok := image.Section(rva); ok {
			sym.Section = section.Name
		}
		if insn, ok := referenced[rva]; ok {
			if f, ok := pdataOwning(funcs, insn); ok {
				start, end := f[0], f[1]
				sym.Function = hexRVA(insn)
				sym.FuncStart = hexRVA(start)
				sym.FuncEnd = hexRVA(end)
				sym.FuncSize = fmt.Sprintf("0x%x", end-start)
				sym.Proven = true
			}
		}
		if needle == "IAppletManagerV3" {
			report.AppletManager = sym.RVA
		}
		report.Symbols = append(report.Symbols, sym)
	}

	report.LaunchGate = scanLaunchGate(data, image, funcs, referenced)

	// The shim can create a browser only when the process-launch helpers and the
	// applet manager are both present; a missing helper is the observed reason a
	// bare runtime cannot produce a renderer.
	launch := hasSymbol(report.Symbols, "LaunchProcessAndApplet")
	manager := hasSymbol(report.Symbols, "IAppletManagerV3")
	report.CanLaunch = launch && manager
	switch {
	case !launch && !manager:
		report.Note = "宿主 shim 里既没有 applet 管理器也没有进程拉起逻辑，无法自建 browser。"
	case !launch:
		report.Note = "宿主 shim 有 applet 管理器但缺少 LaunchProcessAndApplet，不能自建 browser 进程。"
	case !manager:
		report.Note = "宿主 shim 有进程拉起逻辑但缺少 IAppletManagerV3，不能接管 applet。"
	default:
		report.Note = "宿主 shim 同时具备 applet 管理器与进程拉起逻辑：它是自建 browser 并注入 mojo 通道的入口。"
	}
	if report.LaunchGate.Verdict == GateNeedsRemote {
		report.Note += " 但 LaunchAppletStandalone 的前置校验要求 remote 非空，自建进程拿不到这个 remote。"
	}
	return report, nil
}

// scanLaunchGate reads LaunchAppletStandalone's precondition out of the code.
//
// The function accepts an applet host in this and only proceeds when either
// [this+0x28] or [this+0x30] is non-null; both null takes the branch that logs
// "fail. remote is invalid." It also moves the fourth argument out through a
// pointer (mov rax,[rsi] / mov [rsi],0), so that argument has to be a live
// movable remote, not a plain value. Neither is expressible through a header, so
// the boundary is recovered from the bytes.
func scanLaunchGate(data []byte, image ImageMap, funcs [][2]uint32, referenced map[uint32]uint32) LaunchGate {
	gate := LaunchGate{Verdict: GateUnknown, RemoteOffsets: []string{}}
	offset := indexBytes(data, []byte(launchGateMessage))
	if offset < 0 {
		gate.Note = "宿主 shim 里找不到 \"fail. remote is invalid.\" 这条日志，无法定位 launch 前置校验。"
		return gate
	}
	rva, ok := image.OffsetToRVA(uint32(offset))
	if !ok {
		gate.Note = "日志字面量不在任何节区内，无法换算 RVA。"
		return gate
	}
	insn, ok := referenced[rva]
	if !ok {
		gate.Note = "没有任何代码引用这条日志，说明该分支已被裁剪。"
		return gate
	}
	owner, ok := pdataOwning(funcs, insn)
	if !ok {
		gate.Note = "日志引用点不在任何已知函数内。"
		return gate
	}
	gate.Function = fmt.Sprintf("%s..%s", hexRVA(owner[0]), hexRVA(owner[1]))

	start, ok := image.RVAToOffset(owner[0])
	if !ok {
		gate.Note = "函数头没有文件字节，无法读校验指令。"
		return gate
	}
	end := start + (owner[1] - owner[0])
	if int(end) > len(data) {
		end = uint32(len(data))
	}
	body := data[start:end]

	// cmp qword ptr [rcx+disp8],0 / cmp qword ptr [rbx+disp8],0 — the two fields
	// the launcher requires to be non-null.
	for i := 0; i+5 <= len(body); i++ {
		if body[i] != 0x48 || body[i+1] != 0x83 {
			continue
		}
		if body[i+2] != 0x79 && body[i+2] != 0x7b {
			continue
		}
		if body[i+4] != 0x00 {
			continue
		}
		gate.RemoteOffsets = append(gate.RemoteOffsets, fmt.Sprintf("0x%x", body[i+3]))
	}
	// mov qword ptr [rsi],0 proves the fourth argument is consumed as a
	// pointer-to-pointer (a unique_ptr style move-out).
	gate.DerefsArg = indexBytes(body, []byte{0x48, 0xc7, 0x06, 0x00, 0x00, 0x00, 0x00}) >= 0
	if len(gate.RemoteOffsets) > 0 {
		gate.Verdict = GateNeedsRemote
		gate.Note = "LaunchAppletStandalone 只在这些字段非空时才继续；两个都为空就走 \"remote is invalid\" 分支。这些字段不可能由命令行或配置填上，必须由真正的 mojo 父端在创建 browser 时注入，所以自建进程无法凭自身满足该前置条件。"
		return gate
	}
	gate.Note = "找到了日志但没解出前置字段偏移，构建可能已改写校验形状。"
	return gate
}

// ripRelativeRefs maps the RVA of every RIP-relative lea's instruction to the
// RVA it addresses. It is the most common way MSVC loads a string literal, so it
// is enough to prove that a .rdata literal is used by code.
func ripRelativeRefs(data []byte, image ImageMap) map[uint32]uint32 {
	text, ok := sectionNamed(image, ".text")
	if !ok || text.RawSize == 0 {
		return nil
	}
	start := int(text.RawOffset)
	end := start + int(text.RawSize)
	if end > len(data) {
		end = len(data)
	}
	out := make(map[uint32]uint32)
	for pos := start; pos+7 <= end; pos++ {
		// REX.W or REX.W|REX.R prefix, then 8D, then a mod=00 rm=101 ModRM.
		if data[pos]&0xFC != 0x48 || data[pos+1] != 0x8D || data[pos+2]&0xC7 != 0x05 {
			continue
		}
		disp := int32(uint32(data[pos+3]) | uint32(data[pos+4])<<8 |
			uint32(data[pos+5])<<16 | uint32(data[pos+6])<<24)
		insnRVA := text.RVA + uint32(pos-start)
		target := insnRVA + 7 + uint32(disp)
		if _, seen := out[insnRVA]; !seen {
			out[insnRVA] = target
		}
	}
	return out
}

func sectionNamed(image ImageMap, name string) (Section, bool) {
	for _, section := range image.Sections {
		if section.Name == name {
			return section, true
		}
	}
	return Section{}, false
}

func hasSymbol(symbols []ShimSymbol, name string) bool {
	for _, sym := range symbols {
		if sym.Name == name && sym.Proven {
			return true
		}
	}
	return false
}

// pdataFunctions returns the sorted function table from the exception directory.
// Every real function has a RUNTIME_FUNCTION entry, which is the cheapest way to
// recover function boundaries without a disassembler.
func pdataFunctions(data []byte, image ImageMap) [][2]uint32 {
	pe := int(binary.LittleEndian.Uint32(data[0x3c:]))
	opt := pe + 24
	optSize := int(binary.LittleEndian.Uint16(data[pe+20:]))
	magic := binary.LittleEndian.Uint16(data[opt:])
	dirBase := opt + 112
	if magic == 0x10b {
		dirBase = opt + 96
	}
	if dirBase+4*8 > opt+optSize || dirBase+4*8 > len(data) {
		return nil
	}
	rva := binary.LittleEndian.Uint32(data[dirBase+3*8:])
	size := binary.LittleEndian.Uint32(data[dirBase+3*8+4:])
	off, ok := image.RVAToOffset(rva)
	if !ok || size == 0 {
		return nil
	}
	out := make([][2]uint32, 0, size/12)
	for i := uint32(0); i+12 <= size; i += 12 {
		pos := int(off + i)
		if pos+12 > len(data) {
			break
		}
		begin := binary.LittleEndian.Uint32(data[pos:])
		end := binary.LittleEndian.Uint32(data[pos+4:])
		if begin != 0 && end > begin {
			out = append(out, [2]uint32{begin, end})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// pdataOwning finds the function whose span contains rva.
func pdataOwning(funcs [][2]uint32, rva uint32) ([2]uint32, bool) {
	index := sort.Search(len(funcs), func(i int) bool { return funcs[i][0] > rva })
	if index == 0 {
		return [2]uint32{}, false
	}
	candidate := funcs[index-1]
	if rva >= candidate[0] && rva < candidate[1] {
		return candidate, true
	}
	return [2]uint32{}, false
}

func indexBytes(haystack, needle []byte) int {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return -1
	}
	limit := len(haystack) - len(needle)
	for i := 0; i <= limit; i++ {
		matched := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

// literalAfter reads a printable run that follows a marker, which is how the
// shim embeds its own version and build timestamp.
func literalAfter(data []byte, marker string, maxLen int) string {
	offset := indexBytes(data, []byte(marker))
	if offset < 0 {
		return ""
	}
	start := offset + len(marker)
	end := start
	for end < len(data) && end-start < maxLen {
		c := data[end]
		if c < 0x20 || c >= 0x7f {
			break
		}
		end++
	}
	return string(data[start:end])
}

func formatRVA64(v uint64) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf("0x%x", v)
}

// hexRVA keeps this file free of the platform-split formatRVA helper so the
// inspector also compiles where the runtime itself cannot run.
func hexRVA(v uint32) string {
	return fmt.Sprintf("0x%x", v)
}
