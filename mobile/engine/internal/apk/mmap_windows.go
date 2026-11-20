//go:build windows

package apk

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// MappedFile 是只读内存映射文件。
// 零外部依赖：直接走 syscall，不引入 x/exp/mmap。
type MappedFile struct {
	Data   []byte
	file   *os.File
	handle syscall.Handle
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
	if size > 1<<40 {
		f.Close()
		return nil, fmt.Errorf("apk: 文件过大 %d", size)
	}

	h, err := syscall.CreateFileMapping(syscall.Handle(f.Fd()), nil,
		syscall.PAGE_READONLY, uint32(size>>32), uint32(size), nil)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("apk: CreateFileMapping: %w", err)
	}
	addr, err := syscall.MapViewOfFile(h, syscall.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil {
		syscall.CloseHandle(h)
		f.Close()
		return nil, fmt.Errorf("apk: MapViewOfFile: %w", err)
	}
	// go vet 会在这一行报 "possible misuse of unsafe.Pointer"，这是误报，
	// 但值得说清楚为什么：vet 的规则是「uintptr 不保活、GC 可能挪走对象」，
	// 而这块地址根本不在 Go 堆里 —— 它是 MapViewOfFile 从内核拿到的映射区，
	// GC 既不会移动它也不会回收它，生命周期完全由下面的 UnmapViewOfFile 决定。
	//
	// 绕不开：Windows 的 syscall 包没有 Mmap（那在 x/sys/windows 里），
	// 而这个项目要保持零外部依赖。vet 也没有单行豁免语法，
	// 所以 CI 上跑的是 `go vet -unsafeptr=false ./...`。
	// （`go test` 默认的 vet 子集不含 unsafeptr，不受影响。）
	data := unsafe.Slice((*byte)(unsafe.Pointer(addr)), size)
	return &MappedFile{Data: data, file: f, handle: h}, nil
}

// Close 解除映射并关闭文件。
func (m *MappedFile) Close() error {
	if m.Data != nil {
		addr := uintptr(unsafe.Pointer(&m.Data[0]))
		syscall.UnmapViewOfFile(addr)
		m.Data = nil
	}
	if m.handle != 0 {
		syscall.CloseHandle(m.handle)
		m.handle = 0
	}
	if m.file != nil {
		err := m.file.Close()
		m.file = nil
		return err
	}
	return nil
}
