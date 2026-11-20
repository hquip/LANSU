package apk

import (
	"fmt"
	"strconv"

	"lansu/mobileengine/internal/dex"
)

// DEX 041 容器可以包含多个逻辑 DEX。所有偏移都相对完整物理容器，
// 逻辑文件还可以引用后面的共享数据，因此只能移动 header，不能切短数据。

var dex041Magic = []byte("dex\n041\x00")

// IsContainer 判断是否为 dex041 容器格式。
func IsContainer(data []byte) bool {
	return len(data) >= 8 && string(data[:8]) == string(dex041Magic)
}

// LogicalDex 是容器里的一个逻辑 DEX。
type LogicalDex struct {
	Name string
	Data []byte // 完整物理容器的零拷贝视图
	Off  uint32 // 逻辑 header 在物理容器中的偏移
	Err  error  // 旧 SplitContainer 接口保留格式错误，避免静默丢失尾部
}

// Parse uses the logical header while preserving physical offsets.
func (ld LogicalDex) Parse() (*dex.File, error) {
	if ld.Err != nil {
		return nil, ld.Err
	}
	return dex.ParseAt(ld.Data, ld.Name, ld.Off)
}

// SplitContainer 把一个物理 DEX 缓冲切成若干逻辑 DEX。
// 非容器格式直接返回单个元素。
func SplitContainer(name string, data []byte) []LogicalDex {
	units, err := SplitContainerChecked(name, data)
	if err != nil {
		return []LogicalDex{{Name: name, Err: err}}
	}
	return units
}

// SplitContainerChecked validates every logical header, including trailing data.
func SplitContainerChecked(name string, data []byte) ([]LogicalDex, error) {
	if !IsContainer(data) {
		return []LogicalDex{{Name: name, Data: data}}, nil
	}
	var out []LogicalDex
	off := uint64(0)
	n := uint64(len(data))
	if n > uint64(^uint32(0)) {
		return nil, fmt.Errorf("dex %s: container exceeds 32-bit offset range", name)
	}
	idx := 0
	for off < n {
		lname := name
		if idx > 0 {
			lname = name + "!" + strconv.Itoa(idx)
		}
		if n-off < dex.ContainerHeaderSize || string(data[off:off+8]) != string(dex041Magic) {
			return nil, fmt.Errorf("dex %s: invalid or truncated container header at offset %#x", lname, off)
		}
		f, err := dex.ParseAt(data, lname, uint32(off))
		if err != nil {
			return nil, err
		}
		out = append(out, LogicalDex{Name: lname, Data: data, Off: uint32(off)})
		off += uint64(f.H.FileSize)
		idx++
	}
	return out, nil
}
