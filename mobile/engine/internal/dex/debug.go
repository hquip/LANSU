package dex

// debug_info_item 解析。
//
// 原版 ASC 完全没碰这块（androguard DAD 也只用了行号），但 debug_info 里
// 存着编译期的**真实局部变量名和参数名**。只要 APK 没被 R8 剥掉调试信息，
// 用它命名比任何启发式都准，输出直接从 `int i2` 变成 `int retryCount`。

// 调试字节码操作码
const (
	DbgEndSequence        = 0x00
	DbgAdvancePC          = 0x01
	DbgAdvanceLine        = 0x02
	DbgStartLocal         = 0x03
	DbgStartLocalExtended = 0x04
	DbgEndLocal           = 0x05
	DbgRestartLocal       = 0x06
	DbgSetPrologueEnd     = 0x07
	DbgSetEpilogueBegin   = 0x08
	DbgSetFile            = 0x09
	DbgFirstSpecial       = 0x0a
	DbgLineBase           = -4
	DbgLineRange          = 15
)

// LocalVar 是一个局部变量的活跃区间。
type LocalVar struct {
	Reg       uint32
	Name      string
	Type      string // 描述符
	Signature string // 泛型签名，可能为空
	Start     uint32 // 起始指令地址（code unit）
	End       uint32 // 结束地址，含义为 [Start, End)
}

// DebugInfo 是解析后的调试信息。
type DebugInfo struct {
	LineStart  uint32
	ParamNames []string // 与方法形参一一对应，缺失为空串
	Locals     []LocalVar
	// PosLine 把指令地址映射到源码行号
	PosLine    map[uint32]uint32
	SourceFile string
}

// DebugInfoAt 解析给定偏移的 debug_info_item。
// codeSize 用于给未显式结束的局部变量收尾。
func (f *File) DebugInfoAt(off uint32, codeSize uint32) *DebugInfo {
	if off == 0 || int(off) >= len(f.Buf) {
		return nil
	}
	buf := f.Buf
	p := int(off)
	lineStart, n := ReadULEB128(buf, p)
	p += n
	paramSize, n := ReadULEB128(buf, p)
	p += n

	di := &DebugInfo{LineStart: lineStart, PosLine: map[uint32]uint32{}}
	for i := uint32(0); i < paramSize; i++ {
		if p >= len(buf) {
			return di
		}
		idx, n := ReadULEB128P1(buf, p)
		p += n
		if idx >= 0 {
			di.ParamNames = append(di.ParamNames, f.String(uint32(idx)))
		} else {
			di.ParamNames = append(di.ParamNames, "")
		}
	}

	// 状态机
	addr := uint32(0)
	line := int32(lineStart)
	// 每个寄存器当前活跃的变量
	active := map[uint32]*LocalVar{}
	// RESTART_LOCAL 需要记住上一次的名字/类型
	last := map[uint32]LocalVar{}

	closeLocal := func(reg, at uint32) {
		if lv, ok := active[reg]; ok {
			lv.End = at
			di.Locals = append(di.Locals, *lv)
			last[reg] = *lv
			delete(active, reg)
		}
	}

	for p < len(buf) {
		op := buf[p]
		p++
		switch {
		case op == DbgEndSequence:
			for reg := range active {
				closeLocal(reg, codeSize)
			}
			return di

		case op == DbgAdvancePC:
			d, n := ReadULEB128(buf, p)
			p += n
			addr += d

		case op == DbgAdvanceLine:
			d, n := ReadSLEB128(buf, p)
			p += n
			line += d

		case op == DbgStartLocal || op == DbgStartLocalExtended:
			reg, n := ReadULEB128(buf, p)
			p += n
			nameIdx, n := ReadULEB128P1(buf, p)
			p += n
			typeIdx, n := ReadULEB128P1(buf, p)
			p += n
			sig := ""
			if op == DbgStartLocalExtended {
				sigIdx, n := ReadULEB128P1(buf, p)
				p += n
				if sigIdx >= 0 {
					sig = f.String(uint32(sigIdx))
				}
			}
			closeLocal(reg, addr)
			lv := &LocalVar{Reg: reg, Start: addr, Signature: sig}
			if nameIdx >= 0 {
				lv.Name = f.String(uint32(nameIdx))
			}
			if typeIdx >= 0 {
				lv.Type = f.TypeName(uint32(typeIdx))
			}
			active[reg] = lv

		case op == DbgEndLocal:
			reg, n := ReadULEB128(buf, p)
			p += n
			closeLocal(reg, addr)

		case op == DbgRestartLocal:
			reg, n := ReadULEB128(buf, p)
			p += n
			if prev, ok := last[reg]; ok {
				active[reg] = &LocalVar{
					Reg: reg, Name: prev.Name, Type: prev.Type,
					Signature: prev.Signature, Start: addr,
				}
			}

		case op == DbgSetPrologueEnd || op == DbgSetEpilogueBegin:
			// 无副作用

		case op == DbgSetFile:
			idx, n := ReadULEB128P1(buf, p)
			p += n
			if idx >= 0 {
				di.SourceFile = f.String(uint32(idx))
			}

		default: // 特殊操作码
			adj := int32(op) - DbgFirstSpecial
			line += DbgLineBase + (adj % DbgLineRange)
			addr += uint32(adj / DbgLineRange)
			if line > 0 {
				di.PosLine[addr] = uint32(line)
			}
		}
		if addr > codeSize && codeSize > 0 {
			break
		}
	}
	for reg := range active {
		closeLocal(reg, codeSize)
	}
	return di
}

// LocalAt 返回在给定地址上寄存器 reg 活跃的变量名。
func (d *DebugInfo) LocalAt(reg, addr uint32) (LocalVar, bool) {
	best := LocalVar{}
	found := false
	for _, lv := range d.Locals {
		if lv.Reg != reg || lv.Name == "" {
			continue
		}
		if addr >= lv.Start && addr < lv.End {
			// 区间更窄的更精确
			if !found || (lv.End-lv.Start) < (best.End-best.Start) {
				best, found = lv, true
			}
		}
	}
	return best, found
}

// LineAt 返回最接近且不超过 addr 的行号。
func (d *DebugInfo) LineAt(addr uint32) (uint32, bool) {
	bestAddr, bestLine := uint32(0), uint32(0)
	found := false
	for a, ln := range d.PosLine {
		if a <= addr && (!found || a > bestAddr) {
			bestAddr, bestLine, found = a, ln, true
		}
	}
	return bestLine, found
}
