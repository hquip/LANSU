//go:build windows

package filesystem

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Canonical uses the final path of a Windows handle when the Go resolver cannot
// traverse an otherwise accessible reparse point. No file content is read.
func Canonical(path string) (string, error) {
	canonical, originalErr := filepath.EvalSymlinks(path)
	if originalErr == nil {
		return canonical, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	name, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return "", err
	}
	handle, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", fmt.Errorf("resolve canonical path: %w (resolver: %v)", err, originalErr)
	}
	defer windows.CloseHandle(handle)
	buffer := make([]uint16, 512)
	for {
		length, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), 0)
		if err != nil {
			return "", err
		}
		if length >= uint32(len(buffer)) {
			if length > 32768 {
				return "", fmt.Errorf("canonical path exceeds Windows path limit")
			}
			buffer = make([]uint16, length+1)
			continue
		}
		resolved := windows.UTF16ToString(buffer[:length])
		if strings.HasPrefix(resolved, `\\?\UNC\`) {
			resolved = `\\` + strings.TrimPrefix(resolved, `\\?\UNC\`)
		} else {
			resolved = strings.TrimPrefix(resolved, `\\?\`)
		}
		return filepath.Clean(resolved), nil
	}
}
