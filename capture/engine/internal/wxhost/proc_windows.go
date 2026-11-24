//go:build windows

package wxhost

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// processesNamed counts live processes with the given image name.
func processesNamed(name string) (int, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return 0, err
	}
	n := 0
	for {
		if equalFold(windows.UTF16ToString(entry.ExeFile[:]), name) {
			n++
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return n, nil
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
