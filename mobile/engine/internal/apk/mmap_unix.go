//go:build !windows

package apk

import (
	"fmt"
	"os"
	"syscall"
)

// MappedFile 是只读内存映射文件。
type MappedFile struct {
	Data []byte
	file *os.File
}

// OpenMapped 以只读方式映射整个文件。
func OpenMapped(path string) (*MappedFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	size := fi.Size()
	if size == 0 {
		f.Close()
		return nil, fmt.Errorf("apk: 空文件 %s", path)
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size),
		syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("apk: mmap: %w", err)
	}
	return &MappedFile{Data: data, file: f}, nil
}

// Close 解除映射并关闭文件。
func (m *MappedFile) Close() error {
	if m.Data != nil {
		syscall.Munmap(m.Data)
		m.Data = nil
	}
	if m.file != nil {
		err := m.file.Close()
		m.file = nil
		return err
	}
	return nil
}
