package dex

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// smali 风格的反汇编输出。
//
// 反编译器在遇到畸形或超大方法时会退化到这里：宁可给出一段可读的反汇编，
// 也不要输出一个悄悄少了几行的方法体。同时它本身也是排查解码问题的工具。
//
// 寄存器槽位与常量池槽位的区分完全依赖 opcode_table.go 里从 AOSP 的
// verifier_flags 生成的 OpAIsReg / OpBIsReg / OpCIsReg / OpVarArg 表，不手抄。
//
// payload 伪指令（packed-switch / sparse-switch / fill-array-data）不会走到
// 这里 —— WalkInsns 靠 IsPayloadAt 把它们整段跳过，只在引用它们的指令后面
// 用注释标出目标地址。

// Disasm 把一条指令渲染成文本。f 可为 nil，此时常量池引用只打索引。
func (i Insn) Disasm(f *File) string {
	var b strings.Builder
	b.WriteString(i.Name())

	var ops []string
	info := OpTable[i.Op]

	if OpVarArg[i.Op] {
		regs := make([]string, 0, len(i.Args))
		for _, r := range i.Args {
			regs = append(regs, "v"+strconv.Itoa(int(r)))
		}
		ops = append(ops, "{"+strings.Join(regs, ", ")+"}")
	} else {
		if OpAIsReg[i.Op] {
			ops = append(ops, regName(int(i.A), OpAWide[i.Op]))
		}
		if OpBIsReg[i.Op] {
			ops = append(ops, regName(int(i.B), OpBWide[i.Op]))
		}
		if OpCIsReg[i.Op] {
			ops = append(ops, regName(int(i.C), OpCWide[i.Op]))
		}
	}

	// 常量池引用
	if idx, it := i.RefIdx(); it != IndexNone && it != IndexUnknown {
		ops = append(ops, refText(f, idx, it))
		// 45cc/4rcc（invoke-polymorphic）多带一个 proto idx
		if i.Fmt == Fmt45cc || i.Fmt == Fmt4rcc {
			ops = append(ops, protoText(f, uint32(i.H)))
		}
	} else if t, ok := i.BranchTarget(); ok {
		ops = append(ops, fmt.Sprintf("%+d // %04x", branchOff(i), t))
	} else if s, ok := immText(i); ok {
		ops = append(ops, s)
	}

	// switch / fill-array-data 指向一段 payload，标出它在哪
	if info.IsSwitch() || i.Op == 0x26 {
		ops = append(ops, fmt.Sprintf("payload@%04x", i.PayloadAddr))
	}

	if len(ops) > 0 {
		b.WriteString(" ")
		b.WriteString(strings.Join(ops, ", "))
	}
	return b.String()
}

// regName 对宽寄存器打成 vN:vN+1，避免把 64 位值误读成单寄存器。
func regName(r int, wide bool) string {
	if wide {
		return fmt.Sprintf("v%d:v%d", r, r+1)
	}
	return "v" + strconv.Itoa(r)
}

func branchOff(i Insn) int32 {
	switch i.Fmt {
	case Fmt10t, Fmt20t, Fmt30t:
		return i.A
	case Fmt21t:
		return i.B
	case Fmt22t:
		return i.C
	}
	return 0
}

// immText 给出立即数槽位的文本；没有立即数时返回 false。
func immText(i Insn) (string, bool) {
	switch i.Fmt {
	case Fmt11n, Fmt21s, Fmt31i:
		return strconv.FormatInt(int64(i.B), 10), true
	case Fmt22b, Fmt22s:
		return strconv.FormatInt(int64(i.C), 10), true
	case Fmt21h:
		// const/high16 与 const-wide/high16：解码时已经左移过，直接打十六进制
		if i.Op == 0x15 {
			return fmt.Sprintf("0x%08x", uint32(i.B)), true
		}
		return fmt.Sprintf("0x%016x", uint64(i.Wide)), true
	case Fmt51l:
		return fmt.Sprintf("0x%016x // %g", uint64(i.Wide), math.Float64frombits(uint64(i.Wide))), true
	}
	return "", false
}

func refText(f *File, idx uint32, it IndexType) string {
	if f == nil {
		return fmt.Sprintf("@%d", idx)
	}
	switch it {
	case IndexStringRef:
		return quoteRaw(f.String(idx))
	case IndexTypeRef:
		return f.TypeName(idx)
	case IndexFieldRef:
		fid := f.FieldID(idx)
		return fmt.Sprintf("%s->%s:%s",
			f.TypeName(uint32(fid.ClassIdx)), f.String(fid.NameIdx), f.TypeName(uint32(fid.TypeIdx)))
	case IndexMethodRef, IndexMethodAndProtoRef:
		mid := f.MethodID(idx)
		return f.TypeName(uint32(mid.ClassIdx)) + "->" + f.MethodSignature(idx)
	case IndexProtoRef:
		return protoText(f, idx)
	case IndexCallSiteRef:
		return fmt.Sprintf("call_site@%d", idx)
	case IndexMethodHandleRef:
		return fmt.Sprintf("method_handle@%d", idx)
	}
	return fmt.Sprintf("@%d", idx)
}

// protoText 拼出 "(II)V" 形式的方法原型。
func protoText(f *File, idx uint32) string {
	if f == nil || idx >= f.NumProtos() {
		return fmt.Sprintf("proto@%d", idx)
	}
	var b strings.Builder
	b.WriteByte('(')
	for _, t := range f.ProtoParams(idx) {
		b.WriteString(f.TypeName(t))
	}
	b.WriteByte(')')
	b.WriteString(f.TypeName(f.ProtoID(idx).ReturnTypeIdx))
	return b.String()
}

// quoteRaw 保留可打印字符（含中日韩），只转义控制字符和引号。
// 混淆过的 APK 里中文字符串很常见，全转成 \uXXXX 会让输出彻底不可读。
func quoteRaw(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\t':
			b.WriteString("\\t")
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
