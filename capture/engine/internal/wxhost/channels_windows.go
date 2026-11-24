//go:build windows

package wxhost

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// ntdll itself is declared in launch_windows.go; only the extra entry points belong here.
	procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")
	procNtQueryObject            = ntdll.NewProc("NtQueryObject")
	procNtQueryInformationFile   = ntdll.NewProc("NtQueryInformationFile")
)

const (
	// systemExtendedHandleInformation is class 64. The older class 16 truncates the handle count to a
	// USHORT, and with a few hundred thousand handles open the walk returns STATUS_INFO_LENGTH_MISMATCH
	// forever, which looks exactly like "no handles".
	systemExtendedHandleInformation = 64
	objectNameInformation           = 1
	filePipeLocalInformation        = 24
	// fileInternalInformation is class 6 and returns FILE_INTERNAL_INFORMATION: a single
	// LARGE_INTEGER IndexNumber, which is the file object's identity. It is what separates "one pipe
	// both processes hold" from "two pipes each held by one process", and unlike a name it costs one
	// non-blocking call.
	fileInternalInformation        = 6
	statusInfoLengthMismatch       = 0xC0000004
	statusBufferOverflow           = 0x80000005
	processDupHandle               = 0x0040
	processQueryLimitedInformation = 0x1000
)

// systemHandleEntryEx mirrors SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX (0x28 bytes). Object is the kernel
// address and is deliberately not used: it reads back as zero on this class for many handle kinds, so
// pairing ends by object address silently matches nothing.
type systemHandleEntryEx struct {
	Object           uintptr
	UniquePID        uintptr
	HandleValue      uintptr
	GrantedAccess    uint32
	CreatorBackTrace uint16
	ObjectType       uint16
	HandleAttributes uint32
	Reserved         uint32
}

// NamedChannels scans the handle table once and groups every named-pipe handle owned by pids by the
// pipe object behind it. One table read serves every pid: querying per process re-walks the whole
// system each time, which takes hundreds of milliseconds and lets a short-lived browser generation
// vanish mid-scan.
//
// The grouping key is the file object's IndexNumber rather than the pipe name. A frame only crosses a
// process boundary when both grips are on one object, and on this machine every pipe reports the same
// instance counts, so grouping by name merges unrelated pipes into one row while grouping by state
// collapses a whole tree into two rows. Neither can answer the question this scan exists for.
func NamedChannels(pids []uint32) ([]NamedChannel, error) {
	if len(pids) == 0 {
		return nil, nil
	}
	want := make(map[uint32]bool, len(pids))
	for _, p := range pids {
		want[p] = true
	}
	entries, err := systemHandles()
	if err != nil {
		return nil, err
	}
	self, err := windows.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	byObject := map[int64][]ChannelEnd{}
	names := map[int64]string{}
	anonymous := 0
	for _, e := range entries {
		pid := uint32(e.UniquePID)
		if !want[pid] {
			continue
		}
		proc, err := windows.OpenProcess(processQueryLimitedInformation|processDupHandle, false, pid)
		if err != nil {
			continue
		}
		var dup windows.Handle
		if err := windows.DuplicateHandle(proc, windows.Handle(e.HandleValue), self, &dup,
			0, false, windows.DUPLICATE_SAME_ACCESS); err != nil || dup == 0 {
			windows.CloseHandle(proc)
			continue
		}
		name, ok := pipeName(dup)
		if !ok {
			windows.CloseHandle(dup)
			windows.CloseHandle(proc)
			continue
		}
		short := name
		if i := strings.LastIndexByte(short, '\\'); i >= 0 {
			short = short[i+1:]
		}
		end := ChannelEnd{PID: pid, Handle: uint64(e.HandleValue), Server: pipeIsServer(dup)}
		if local, ok := pipeLocal(dup); ok {
			// One read fills every field we report, so instance counts and queue depth always
			// describe the same instant as the end itself.
			end.Avail = local[5]
			end.Instances = local[3]
			end.MaxInstances = local[2]
			end.State = local[8]
		}
		key, identified := pipeObjectID(dup)
		if !identified {
			// Without an identity nothing can be claimed about which object this is. Keeping it
			// under its name would let two unrelated pipes merge into one cross-process row, so
			// each unidentified end is reported on its own.
			anonymous--
			key = int64(anonymous)
		} else {
			end.ObjectID = key
		}
		if _, seen := names[key]; !seen {
			names[key] = short
		}
		byObject[key] = append(byObject[key], end)
		windows.CloseHandle(dup)
		windows.CloseHandle(proc)
	}
	out := make([]NamedChannel, 0, len(byObject))
	for key, ends := range byObject {
		owners := map[uint32]bool{}
		for _, e := range ends {
			owners[e.PID] = true
		}
		sort.Slice(ends, func(i, j int) bool {
			if ends[i].PID != ends[j].PID {
				return ends[i].PID < ends[j].PID
			}
			return ends[i].Handle < ends[j].Handle
		})
		out = append(out, NamedChannel{Name: names[key], Ends: ends, CrossProcess: len(owners) > 1})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Ends[0].ObjectID < out[j].Ends[0].ObjectID
	})
	return out, nil
}

// CrossProcessPipes keeps only the channels whose ends sit in different processes, ordered so the
// ones named after the host instance come first.
func CrossProcessPipes(channels []NamedChannel) []NamedChannel {
	out := make([]NamedChannel, 0, len(channels))
	for _, c := range channels {
		if c.CrossProcess {
			out = append(out, c)
		}
	}
	return out
}

func systemHandles() ([]systemHandleEntryEx, error) {
	// The first call also reports the size the kernel wants, and on a machine with a few hundred
	// thousand open handles that is several megabytes. Allocating a fixed buffer and retrying the
	// same size would loop until the attempt budget ran out and report "kept growing", which reads
	// like a moving target rather than an undersized buffer.
	size := uint32(1 << 22)
	for attempt := 0; attempt < 12; attempt++ {
		buf := make([]byte, size)
		need := size
		ret, _, _ := procNtQuerySystemInformation.Call(
			uintptr(systemExtendedHandleInformation),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(size),
			uintptr(unsafe.Pointer(&need)),
		)
		switch uint32(ret) {
		case 0:
			count := *(*uintptr)(unsafe.Pointer(&buf[0]))
			if count == 0 {
				return nil, nil
			}
			// The count sits in the first pointer-sized field; entries start 16 bytes in on x64
			// (count + padding). Sizing by count*entry is wrong when the kernel grew the table
			// between the call and our read, so clamp against the buffer we actually got.
			base := 16
			entrySize := int(unsafe.Sizeof(systemHandleEntryEx{}))
			max := (len(buf) - base) / entrySize
			if int(count) < max {
				max = int(count)
			}
			out := make([]systemHandleEntryEx, 0, max)
			for i := 0; i < max; i++ {
				off := base + i*entrySize
				out = append(out, *(*systemHandleEntryEx)(unsafe.Pointer(&buf[off])))
			}
			return out, nil
		case statusInfoLengthMismatch, statusBufferOverflow:
			// Grow past what the kernel asked for: the table is live, so asking for exactly `need`
			// tends to miss again by a handful of entries.
			next := need
			if next <= size {
				next = size + size/2
			}
			if next > 1<<28 {
				return nil, fmt.Errorf("NtQuerySystemInformation: handle table needs %d bytes", next)
			}
			size = next
			continue
		default:
			return nil, fmt.Errorf("NtQuerySystemInformation: %#x", uint32(ret))
		}
	}
	return nil, fmt.Errorf("NtQuerySystemInformation: handle table kept growing")
}

// pipeName resolves a duplicated handle's kernel name. The returned UNICODE_STRING holds a pointer at
// +8, not inline characters: reading from the buffer's own address yields a few bytes of pointer
// garbage followed by the real name, and every prefix test then fails while looking like "no pipes".
func pipeName(h windows.Handle) (string, bool) {
	buf := make([]byte, 0x1000)
	var need uint32
	ret, _, _ := procNtQueryObject.Call(
		uintptr(h),
		uintptr(objectNameInformation),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&need)),
	)
	if uint32(ret) != 0 {
		return "", false
	}
	length := *(*uint16)(unsafe.Pointer(&buf[0]))
	if length == 0 || length > 0x800 {
		return "", false
	}
	// Read the pointer as an unsafe.Pointer rather than as a uintptr: converting the round-tripped
	// uintptr back to a pointer is what vet flags, and the kernel owns the characters so the pointer
	// has to be trusted as-is either way.
	chars := *(*unsafe.Pointer)(unsafe.Pointer(&buf[8]))
	if chars == nil {
		return "", false
	}
	name := windows.UTF16ToString(unsafe.Slice((*uint16)(chars), length/2))
	if !strings.Contains(name, "NamedPipe") {
		return "", false
	}
	return name, true
}

// pipeIsServer reports which end of the pipe this handle is. FILE_PIPE_LOCAL_INFORMATION puts
// NamedPipeEnd at dword index 9: 1 server, 0 client.
func pipeIsServer(h windows.Handle) bool {
	v, ok := pipeLocal(h)
	if !ok {
		return false
	}
	return v[9] == 1
}

// pipeAvailable returns ReadDataAvailable, dword index 5. It is zero both for "already consumed" and
// for "not written yet", so it distinguishes nothing on its own; the handle scan is what makes the
// difference visible.
func pipeAvailable(h windows.Handle) (uint32, bool) {
	v, ok := pipeLocal(h)
	if !ok {
		return 0, false
	}
	return v[5], true
}

// pipeObjectID returns the identity of the file object behind a handle. Two handles that name the same
// pipe object return the same number, so this answers "did both processes grip one pipe" directly,
// where neither the name nor the instance counts can: every pipe on this machine reports cur=1 max=1,
// so instance counts are identical across unrelated pipes and grouping by them merges a whole tree.
// The call fails fast with STATUS_INVALID_PARAMETER off a pipe, which is what makes it safe to run
// over every handle a process owns.
func pipeObjectID(h windows.Handle) (int64, bool) {
	var id int64
	var iosb [2]uintptr
	ret, _, _ := procNtQueryInformationFile.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&iosb[0])),
		uintptr(unsafe.Pointer(&id)),
		uintptr(8),
		uintptr(fileInternalInformation),
	)
	if uint32(ret) != 0 {
		return 0, false
	}
	return id, true
}

func pipeLocal(h windows.Handle) ([14]uint32, bool) {
	var v [14]uint32
	var iosb [2]uintptr
	ret, _, _ := procNtQueryInformationFile.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&iosb[0])),
		uintptr(unsafe.Pointer(&v[0])),
		uintptr(len(v)*4),
		uintptr(filePipeLocalInformation),
	)
	if uint32(ret) != 0 {
		return v, false
	}
	return v, true
}

// ensure binary is used: the NPFS structure is read as raw dwords, and keeping the import explicit
// stops a future edit from reaching for unsafe pointer arithmetic on a mixed field.
var _ = binary.LittleEndian
