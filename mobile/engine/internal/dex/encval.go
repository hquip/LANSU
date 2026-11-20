package dex

import "math"

// encoded_value / encoded_array / encoded_annotation 解析。
//
// 静态字段的初值（`static final int X = 5;`）存在 class_def.static_values_off
// 指向的 encoded_array 里，注解的参数存在 encoded_annotation 里。
// 原版 ASC 完全没解析这块，所以它没法还原常量表；这里补上。
//
// 格式要点：首字节是 (value_arg << 5) | value_type，value_arg 通常是「字节数 - 1」。
// 整型按小端存储并按类型决定符号扩展；FLOAT / DOUBLE 反过来，是**向右零扩展**
// ——存的是高位字节，低位补 0，这一点很容易写错。

// encoded_value 类型标签
const (
	ValByte         = 0x00
	ValShort        = 0x02
	ValChar         = 0x03
	ValInt          = 0x04
	ValLong         = 0x06
	ValFloat        = 0x10
	ValDouble       = 0x11
	ValMethodType   = 0x15
	ValMethodHandle = 0x16
	ValString       = 0x17
	ValType         = 0x18
	ValField        = 0x19
	ValMethod       = 0x1a
	ValEnum         = 0x1b
	ValArray        = 0x1c
	ValAnnotation   = 0x1d
	ValNull         = 0x1e
	ValBoolean      = 0x1f
)

// EncodedValue 是一个 encoded_value。
type EncodedValue struct {
	Type byte
	// I 保存整型值，或字符串/类型/字段/方法/原型的索引
	I int64
	// F 保存浮点值
	F float64
	// B 保存布尔值
	B   bool
	Arr []EncodedValue
	Ann *EncodedAnnotation
}

// EncodedAnnotation 是一个 encoded_annotation。
type EncodedAnnotation struct {
	TypeIdx uint32
	Names   []uint32 // string idx
	Values  []EncodedValue
}

// readEncodedValue 从 p 处读一个 encoded_value，返回值与新位置。
func (f *File) readEncodedValue(p int) (EncodedValue, int) {
	return f.readEncodedValueDepth(p, 0)
}

func (f *File) readEncodedValueDepth(p, depth int) (EncodedValue, int) {
	buf := f.Buf
	if p < 0 || p >= len(buf) {
		panic(malformed(p, "truncated encoded_value"))
	}
	if depth > 64 {
		panic(malformed(p, "encoded_value nesting exceeds limit"))
	}
	hdr := buf[p]
	p++
	vt := hdr & 0x1f
	arg := int(hdr >> 5)
	v := EncodedValue{Type: vt}
	maxArg := 7
	switch vt {
	case ValByte, ValArray, ValAnnotation, ValNull:
		maxArg = 0
	case ValShort, ValChar, ValBoolean:
		maxArg = 1
	case ValInt, ValFloat, ValMethodType, ValMethodHandle, ValString, ValType, ValField, ValMethod, ValEnum:
		maxArg = 3
	case ValLong, ValDouble:
	default:
		panic(malformed(p-1, "invalid encoded_value type"))
	}
	if arg > maxArg {
		panic(malformed(p-1, "invalid encoded_value width"))
	}

	// readInt 读 n 字节小端，signed 为真时做符号扩展
	readInt := func(n int, signed bool) int64 {
		if p+n > len(buf) {
			panic(malformed(p, "truncated encoded_value data"))
		}
		var u uint64
		for i := 0; i < n; i++ {
			u |= uint64(buf[p+i]) << (8 * uint(i))
		}
		p += n
		if signed && n > 0 && n < 8 {
			shift := uint(64 - 8*n)
			return int64(u<<shift) >> shift
		}
		return int64(u)
	}
	// readRight 读 n 字节并向右零扩展到 total 字节（浮点专用）
	readRight := func(n, total int) uint64 {
		if n > total || p+n > len(buf) {
			panic(malformed(p, "invalid or truncated floating encoded_value"))
		}
		var u uint64
		for i := 0; i < n; i++ {
			u |= uint64(buf[p+i]) << (8 * uint(i))
		}
		p += n
		return u << (8 * uint(total-n))
	}

	switch vt {
	case ValByte:
		v.I = readInt(1, true)
	case ValShort, ValInt, ValLong:
		v.I = readInt(arg+1, true)
	case ValChar:
		v.I = readInt(arg+1, false)
	case ValFloat:
		bits := uint32(readRight(arg+1, 4))
		v.I = int64(bits)
		v.F = float64(math.Float32frombits(bits))
	case ValDouble:
		bits := readRight(arg+1, 8)
		v.I = int64(bits)
		v.F = math.Float64frombits(bits)
	case ValMethodType, ValMethodHandle, ValString, ValType, ValField, ValMethod, ValEnum:
		v.I = readInt(arg+1, false)
	case ValArray:
		v.Arr, p = f.readEncodedArrayDepth(p, depth+1)
	case ValAnnotation:
		v.Ann, p = f.readEncodedAnnotationDepth(p, depth+1)
	case ValNull:
		// 无字节
	case ValBoolean:
		v.B = arg != 0
		v.I = int64(arg)
	default:
		// 未知类型：按 value_arg 跳过，保证不越界解析
		p += arg + 1
	}
	if p > len(buf) {
		p = len(buf)
	}
	return v, p
}

func (f *File) readEncodedArrayAt(p int) ([]EncodedValue, int) {
	return f.readEncodedArrayDepth(p, 0)
}

func (f *File) readEncodedArrayDepth(p, depth int) ([]EncodedValue, int) {
	size, n := ReadULEB128(f.Buf, p)
	p += n
	if uint64(size) > uint64(len(f.Buf)-p) {
		panic(malformed(p, "encoded_array count exceeds remaining data"))
	}
	cap := int(size)
	if cap > 4096 {
		cap = 4096
	}
	out := make([]EncodedValue, 0, cap)
	for i := uint32(0); i < size; i++ {
		var v EncodedValue
		v, p = f.readEncodedValueDepth(p, depth)
		out = append(out, v)
	}
	return out, p
}

func (f *File) readEncodedAnnotation(p int) (*EncodedAnnotation, int) {
	return f.readEncodedAnnotationDepth(p, 0)
}

func (f *File) readEncodedAnnotationDepth(p, depth int) (*EncodedAnnotation, int) {
	ti, n := ReadULEB128(f.Buf, p)
	p += n
	size, n := ReadULEB128(f.Buf, p)
	p += n
	if uint64(size)*2 > uint64(len(f.Buf)-p) {
		panic(malformed(p, "encoded_annotation count exceeds remaining data"))
	}
	a := &EncodedAnnotation{TypeIdx: ti}
	for i := uint32(0); i < size; i++ {
		ni, n := ReadULEB128(f.Buf, p)
		p += n
		var v EncodedValue
		v, p = f.readEncodedValueDepth(p, depth)
		a.Names = append(a.Names, ni)
		a.Values = append(a.Values, v)
	}
	return a, p
}

// StaticValues 解析 class_def.static_values_off 指向的 encoded_array。
// 返回值按静态字段的声明顺序与 ClassData.StaticFields 一一对应（可能更短）。
func (f *File) StaticValues(off uint32) []EncodedValue {
	if off == 0 || int(off) >= len(f.Buf) {
		return nil
	}
	vs, _ := f.readEncodedArrayAt(int(off))
	return vs
}
