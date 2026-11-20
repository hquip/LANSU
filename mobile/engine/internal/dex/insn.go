package dex

import "fmt"

// Insn 是一条解码后的 Dalvik 指令。
//
// 字段命名沿用 AOSP 的 A/B/C 约定：不同格式下这些槽位含义不同，
// 由 Format 决定如何解释。Args 只在 35c/3rc/45cc/4rcc 下有效。
type Insn struct {
	Addr   uint32 // 以 code unit 计的地址（不是字节）
	Op     byte
	Fmt    Format
	A      int32
	B      int32
	C      int32
	H      int32    // 45cc/4rcc 的 proto idx
	Wide   int64    // 51l 的 64 位立即数
	Args   []uint16 // 寄存器列表（3rc/4rcc 的寄存器号可超过 255，必须 16 位）
	ArgCnt uint8
	Size   uint8 // code unit 数
	// Payload 指令（fill-array-data / packed-switch / sparse-switch）的目标地址
	PayloadAddr uint32
}

// Info 返回该指令的静态属性。
func (i *Insn) Info() OpInfo { return OpTable[i.Op] }

// Name 返回助记符。
func (i *Insn) Name() string { return OpTable[i.Op].Name }

// RefIdx 返回指令引用的常量池索引（string/type/field/method）。
func (i *Insn) RefIdx() (uint32, IndexType) {
	info := OpTable[i.Op]
	switch info.Index {
	case IndexNone, IndexUnknown:
		return 0, info.Index
	}
	// 各格式下引用索引所在的槽位
	switch info.Format {
	case Fmt21c, Fmt31c, Fmt35c, Fmt3rc, Fmt45cc, Fmt4rcc:
		return uint32(i.B), info.Index
	case Fmt22c:
		return uint32(i.C), info.Index
	}
	return uint32(i.B), info.Index
}

// BranchTarget 返回分支目标地址（code unit）。第二个返回值表示该指令是否为分支。
func (i *Insn) BranchTarget() (uint32, bool) {
	info := OpTable[i.Op]
	if info.Flags&FlagBranch == 0 {
		return 0, false
	}
	switch info.Format {
	case Fmt10t, Fmt20t, Fmt30t:
		return uint32(int32(i.Addr) + i.A), true
	case Fmt21t:
		return uint32(int32(i.Addr) + i.B), true
	case Fmt22t:
		return uint32(int32(i.Addr) + i.C), true
	}
	return 0, false
}

// DecodeInsn 从 insns 字节流的 addr（code unit）处解码一条指令。
// buf 必须是 code_item 的 insns 切片。
func DecodeInsn(buf []byte, addr uint32) (Insn, bool) {
	off := int(addr) * 2
	if off+2 > len(buf) {
		return Insn{}, false
	}
	op := buf[off]
	info := OpTable[op]
	size := int(info.Size)
	if op == 0x00 && off+2 <= len(buf) {
		// nop 家族：0x0100/0x0200/0x0300 是伪指令（payload），长度需特殊计算
		hi := buf[off+1]
		if hi != 0 {
			return decodePayloadHeader(buf, addr, hi)
		}
	}
	if off+size*2 > len(buf) {
		return Insn{}, false
	}

	in := Insn{Addr: addr, Op: op, Fmt: info.Format, Size: info.Size}
	b := buf[off:]

	switch info.Format {
	case Fmt10x: // op 00
		// 无操作数
	case Fmt12x: // op B|A
		in.A = int32(b[1] & 0xF)
		in.B = int32(b[1] >> 4)
	case Fmt11n: // op B|A，B 为有符号 4 位
		in.A = int32(b[1] & 0xF)
		in.B = int32(int8(b[1]) >> 4)
	case Fmt11x: // op AA
		in.A = int32(b[1])
	case Fmt10t: // op AA（有符号分支偏移）
		in.A = int32(int8(b[1]))
	case Fmt20t: // op 00 AAAA
		in.A = int32(int16(le.Uint16(b[2:])))
	case Fmt22x: // op AA BBBB
		in.A = int32(b[1])
		in.B = int32(le.Uint16(b[2:]))
	case Fmt21t: // op AA BBBB（有符号分支偏移）
		in.A = int32(b[1])
		in.B = int32(int16(le.Uint16(b[2:])))
	case Fmt21s: // op AA BBBB（有符号立即数）
		in.A = int32(b[1])
		in.B = int32(int16(le.Uint16(b[2:])))
	case Fmt21h: // op AA BBBB（高位立即数）
		in.A = int32(b[1])
		in.B = int32(int16(le.Uint16(b[2:])))
	case Fmt21c: // op AA BBBB（常量池索引）
		in.A = int32(b[1])
		in.B = int32(le.Uint16(b[2:]))
	case Fmt23x: // op AA BB CC
		in.A = int32(b[1])
		in.B = int32(b[2])
		in.C = int32(b[3])
	case Fmt22b: // op AA BB CC（CC 有符号）
		in.A = int32(b[1])
		in.B = int32(b[2])
		in.C = int32(int8(b[3]))
	case Fmt22t: // op B|A CCCC（有符号分支偏移）
		in.A = int32(b[1] & 0xF)
		in.B = int32(b[1] >> 4)
		in.C = int32(int16(le.Uint16(b[2:])))
	case Fmt22s: // op B|A CCCC（有符号立即数）
		in.A = int32(b[1] & 0xF)
		in.B = int32(b[1] >> 4)
		in.C = int32(int16(le.Uint16(b[2:])))
	case Fmt22c: // op B|A CCCC（常量池索引）
		in.A = int32(b[1] & 0xF)
		in.B = int32(b[1] >> 4)
		in.C = int32(le.Uint16(b[2:]))
	case Fmt32x: // op 00 AAAA BBBB
		in.A = int32(le.Uint16(b[2:]))
		in.B = int32(le.Uint16(b[4:]))
	case Fmt30t: // op 00 AAAAAAAA
		in.A = int32(le.Uint32(b[2:]))
	case Fmt31t: // op AA BBBBBBBB（payload 偏移）
		in.A = int32(b[1])
		in.B = int32(le.Uint32(b[2:]))
		in.PayloadAddr = uint32(int32(addr) + in.B)
	case Fmt31i: // op AA BBBBBBBB
		in.A = int32(b[1])
		in.B = int32(le.Uint32(b[2:]))
	case Fmt31c: // op AA BBBBBBBB（string idx）
		in.A = int32(b[1])
		in.B = int32(le.Uint32(b[2:]))
	case Fmt35c: // op A|G BBBB F|E D|C
		a := b[1] >> 4
		g := b[1] & 0xF
		in.B = int32(le.Uint16(b[2:]))
		regs := le.Uint16(b[4:])
		in.ArgCnt = a
		args := make([]uint16, 0, 5)
		for i := uint8(0); i < a && i < 4; i++ {
			args = append(args, uint16((regs>>(4*i))&0xF))
		}
		if a == 5 {
			args = append(args, uint16(g))
		}
		in.Args = args
		in.A = int32(a)
	case Fmt3rc: // op AA BBBB CCCC
		a := b[1]
		in.B = int32(le.Uint16(b[2:]))
		in.C = int32(le.Uint16(b[4:]))
		in.ArgCnt = a
		in.A = int32(a)
		args := make([]uint16, 0, a)
		for i := 0; i < int(a); i++ {
			args = append(args, uint16(int(in.C)+i))
		}
		in.Args = args
	case Fmt45cc: // op A|G BBBB F|E D|C HHHH
		a := b[1] >> 4
		g := b[1] & 0xF
		in.B = int32(le.Uint16(b[2:]))
		regs := le.Uint16(b[4:])
		in.H = int32(le.Uint16(b[6:]))
		in.ArgCnt = a
		in.A = int32(a)
		args := make([]uint16, 0, 5)
		for i := uint8(0); i < a && i < 4; i++ {
			args = append(args, uint16((regs>>(4*i))&0xF))
		}
		if a == 5 {
			args = append(args, uint16(g))
		}
		in.Args = args
	case Fmt4rcc: // op AA BBBB CCCC HHHH
		a := b[1]
		in.B = int32(le.Uint16(b[2:]))
		in.C = int32(le.Uint16(b[4:]))
		in.H = int32(le.Uint16(b[6:]))
		in.ArgCnt = a
		in.A = int32(a)
		args := make([]uint16, 0, a)
		for i := 0; i < int(a); i++ {
			args = append(args, uint16(int(in.C)+i))
		}
		in.Args = args
	case Fmt51l: // op AA BBBBBBBBBBBBBBBB
		in.A = int32(b[1])
		in.Wide = int64(le.Uint64(b[2:]))
	default:
		return Insn{}, false
	}
	return in, true
}

// decodePayloadHeader 处理 packed-switch/sparse-switch/fill-array-data 的 payload 伪指令。
// 这些不是真正的可执行指令，长度由内容决定。
func decodePayloadHeader(buf []byte, addr uint32, kind byte) (Insn, bool) {
	off := int(addr) * 2
	in := Insn{Addr: addr, Op: 0x00, Fmt: Fmt10x}
	switch kind {
	case 0x01: // packed-switch-payload: ident size first_key targets[size]
		if off+8 > len(buf) {
			return in, false
		}
		size := le.Uint16(buf[off+2:])
		in.Size = uint8(0) // 单独记录，实际长度另算
		in.A = int32(size)
		total := 4 + int(size)*2 // code units
		in.PayloadAddr = uint32(total)
	case 0x02: // sparse-switch-payload: ident size keys[size] targets[size]
		if off+4 > len(buf) {
			return in, false
		}
		size := le.Uint16(buf[off+2:])
		in.A = int32(size)
		total := 2 + int(size)*4
		in.PayloadAddr = uint32(total)
	case 0x03: // fill-array-data-payload: ident element_width size data[]
		if off+8 > len(buf) {
			return in, false
		}
		width := le.Uint16(buf[off+2:])
		size := le.Uint32(buf[off+4:])
		in.A = int32(size)
		in.B = int32(width)
		total := 4 + (int(size)*int(width)+1)/2
		in.PayloadAddr = uint32(total)
	default:
		in.Size = 1
		return in, true
	}
	return in, true
}

// PayloadSize 返回 payload 伪指令占用的 code unit 数。
// addr 必须指向一个 0x0100/0x0200/0x0300 伪指令。
func PayloadSize(buf []byte, addr uint32) int {
	off := int(addr) * 2
	if off+4 > len(buf) || buf[off] != 0 {
		return 1
	}
	switch buf[off+1] {
	case 0x01:
		size := int(le.Uint16(buf[off+2:]))
		return 4 + size*2
	case 0x02:
		size := int(le.Uint16(buf[off+2:]))
		return 2 + size*4
	case 0x03:
		if off+8 > len(buf) {
			return 1
		}
		width := int(le.Uint16(buf[off+2:]))
		size := int(le.Uint32(buf[off+4:]))
		return 4 + (size*width+1)/2
	}
	return 1
}

// PackedSwitch 是 packed-switch-payload 的内容。
type PackedSwitch struct {
	FirstKey int32
	Targets  []int32 // 相对 switch 指令地址的偏移
}

// SparseSwitch 是 sparse-switch-payload 的内容。
type SparseSwitch struct {
	Keys    []int32
	Targets []int32
}

// ParsePackedSwitch 解析 packed-switch payload。
func ParsePackedSwitch(buf []byte, addr uint32) (*PackedSwitch, bool) {
	off := int(addr) * 2
	if off+8 > len(buf) || buf[off] != 0 || buf[off+1] != 0x01 {
		return nil, false
	}
	size := int(le.Uint16(buf[off+2:]))
	if off+8+size*4 > len(buf) {
		return nil, false
	}
	ps := &PackedSwitch{FirstKey: int32(le.Uint32(buf[off+4:]))}
	ps.Targets = make([]int32, size)
	for i := 0; i < size; i++ {
		ps.Targets[i] = int32(le.Uint32(buf[off+8+i*4:]))
	}
	return ps, true
}

// ParseSparseSwitch 解析 sparse-switch payload。
func ParseSparseSwitch(buf []byte, addr uint32) (*SparseSwitch, bool) {
	off := int(addr) * 2
	if off+4 > len(buf) || buf[off] != 0 || buf[off+1] != 0x02 {
		return nil, false
	}
	size := int(le.Uint16(buf[off+2:]))
	if off+4+size*8 > len(buf) {
		return nil, false
	}
	ss := &SparseSwitch{Keys: make([]int32, size), Targets: make([]int32, size)}
	for i := 0; i < size; i++ {
		ss.Keys[i] = int32(le.Uint32(buf[off+4+i*4:]))
		ss.Targets[i] = int32(le.Uint32(buf[off+4+size*4+i*4:]))
	}
	return ss, true
}

// FillArrayData 是 fill-array-data-payload 的内容。
type FillArrayData struct {
	ElementWidth int
	Size         int
	Data         []byte
}

// ParseFillArrayData 解析 fill-array-data payload。
func ParseFillArrayData(buf []byte, addr uint32) (*FillArrayData, bool) {
	off := int(addr) * 2
	if off+8 > len(buf) || buf[off] != 0 || buf[off+1] != 0x03 {
		return nil, false
	}
	width := int(le.Uint16(buf[off+2:]))
	size := int(le.Uint32(buf[off+4:]))
	n := size * width
	if off+8+n > len(buf) {
		return nil, false
	}
	return &FillArrayData{ElementWidth: width, Size: size, Data: buf[off+8 : off+8+n]}, true
}

// IsPayloadAt 判断给定地址是否为 payload 伪指令。
func IsPayloadAt(buf []byte, addr uint32) bool {
	off := int(addr) * 2
	if off+2 > len(buf) {
		return false
	}
	return buf[off] == 0 && buf[off+1] >= 0x01 && buf[off+1] <= 0x03
}

// InsnSizeAt 返回给定地址处指令占用的 code unit 数，自动处理 payload。
// 这是指令流线性遍历的唯一正确步长来源。
func InsnSizeAt(buf []byte, addr uint32) int {
	off := int(addr) * 2
	if off+2 > len(buf) {
		return 0
	}
	op := buf[off]
	if op == 0 && buf[off+1] != 0 {
		return PayloadSize(buf, addr)
	}
	return int(OpSize[op])
}

// WalkInsns 线性遍历指令流，对每条指令调用 fn。返回 false 可提前终止。
// payload 区域会被跳过而不解码。
func WalkInsns(buf []byte, fn func(in Insn) bool) {
	total := uint32(len(buf) / 2)
	for addr := uint32(0); addr < total; {
		step := InsnSizeAt(buf, addr)
		if step <= 0 {
			return
		}
		off := int(addr) * 2
		if !(buf[off] == 0 && buf[off+1] != 0) {
			if in, ok := DecodeInsn(buf, addr); ok {
				if !fn(in) {
					return
				}
			}
		}
		addr += uint32(step)
	}
}

func (i Insn) String() string {
	return fmt.Sprintf("%04x: %s A=%d B=%d C=%d", i.Addr, i.Name(), i.A, i.B, i.C)
}
