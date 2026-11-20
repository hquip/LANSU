//go:build ignore

// 从 AOSP 的 dex_instruction_list.h 生成 Go opcode 表。
// 用法: go run gen/main.go > ../opcode_table.go
package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var lineRe = regexp.MustCompile(
	`V\((0x[0-9A-Fa-f]+),\s*(\w+),\s*"([^"]*)",\s*(k\w+),\s*(kIndex\w+),\s*([^,]+),\s*([^,]+),\s*(.+)\)\s*\\?$`)

// 指令长度（code unit 数）由格式名第一位数字给出
func fmtSize(f string) int {
	n, err := strconv.Atoi(f[1:2])
	if err != nil {
		panic("bad format " + f)
	}
	return n
}

func flagExpr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "0" {
		return "0"
	}
	parts := strings.Split(raw, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		out = append(out, "Flag"+strings.TrimPrefix(p, "k"))
	}
	return strings.Join(out, "|")
}

func main() {
	data, err := os.ReadFile("dex_instruction_list.h")
	if err != nil {
		panic(err)
	}
	type row struct {
		op        int
		constName string
		name      string
		format    string
		index     string
		flags     string
		verify    string
		size      int
	}
	rows := make([]row, 256)
	seen := make([]bool, 256)

	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "V(0x") {
			continue
		}
		m := lineRe.FindStringSubmatch(ln)
		if m == nil {
			fmt.Fprintln(os.Stderr, "SKIP: "+ln)
			continue
		}
		op64, _ := strconv.ParseUint(strings.TrimPrefix(m[1], "0x"), 16, 16)
		op := int(op64)
		rows[op] = row{
			op:        op,
			constName: m[2],
			name:      m[3],
			format:    m[4],
			index:     "Index" + strings.TrimPrefix(m[5], "kIndex"),
			flags:     flagExpr(m[6]),
			verify:    m[8],
			size:      fmtSize(m[4]),
		}
		seen[op] = true
	}

	var b strings.Builder
	b.WriteString("// Code generated from AOSP dex_instruction_list.h. DO NOT EDIT.\n\npackage dex\n\n")

	// 格式常量
	formats := map[string]bool{}
	for i := 0; i < 256; i++ {
		if seen[i] {
			formats[rows[i].format] = true
		}
	}
	fmtOrder := []string{"k10x", "k12x", "k11n", "k11x", "k10t", "k20t", "k22x", "k21t", "k21s",
		"k21h", "k21c", "k23x", "k22b", "k22t", "k22s", "k22c", "k32x", "k30t", "k31t", "k31i",
		"k31c", "k35c", "k3rc", "k45cc", "k4rcc", "k51l"}
	b.WriteString("// 指令格式\ntype Format uint8\n\nconst (\n")
	for i, f := range fmtOrder {
		if i == 0 {
			b.WriteString(fmt.Sprintf("\tFmt%s Format = iota\n", strings.TrimPrefix(f, "k")))
		} else {
			b.WriteString(fmt.Sprintf("\tFmt%s\n", strings.TrimPrefix(f, "k")))
		}
	}
	b.WriteString(")\n\nvar formatNames = [...]string{")
	for _, f := range fmtOrder {
		b.WriteString(strconv.Quote(f) + ", ")
	}
	b.WriteString("}\n\nfunc (f Format) String() string { return formatNames[f] }\n\n")

	// opcode 常量
	b.WriteString("// opcode 常量\nconst (\n")
	for i := 0; i < 256; i++ {
		if seen[i] && !strings.HasPrefix(rows[i].constName, "UNUSED_") {
			b.WriteString(fmt.Sprintf("\tOp%s = 0x%02X\n", rows[i].constName, i))
		}
	}
	b.WriteString(")\n\n")

	// 主表
	b.WriteString("// OpInfo 描述单条指令的静态属性。\ntype OpInfo struct {\n" +
		"\tName   string\n\tFormat Format\n\tSize   uint8 // code unit 数\n" +
		"\tIndex  IndexType\n\tFlags  OpFlags\n}\n\n")
	b.WriteString("var OpTable = [256]OpInfo{\n")
	for i := 0; i < 256; i++ {
		r := rows[i]
		if !seen[i] {
			b.WriteString(fmt.Sprintf("\t0x%02X: {Name: \"unused-%02x\", Format: FmtInvalid, Size: 1, Index: IndexUnknown, Flags: 0},\n", i, i))
			continue
		}
		b.WriteString(fmt.Sprintf("\t0x%02X: {Name: %q, Format: Fmt%s, Size: %d, Index: %s, Flags: %s},\n",
			i, r.name, strings.TrimPrefix(r.format, "k"), r.size, r.index, r.flags))
	}
	b.WriteString("}\n\n")

	// 派生查找表：给字节扫描用
	b.WriteString("// 派生查找表：指令长度（code unit），未使用 opcode 记 1。\nvar OpSize = [256]uint8{\n")
	for i := 0; i < 256; i++ {
		sz := 1
		if seen[i] {
			sz = rows[i].size
		}
		b.WriteString(fmt.Sprintf("\t0x%02X: %d,\n", i, sz))
	}
	b.WriteString("}\n\n")

	b.WriteString("// IsValidOp 标记 opcode 是否为已定义指令（非 unused）。\nvar IsValidOp = [256]bool{\n")
	for i := 0; i < 256; i++ {
		v := seen[i] && !strings.HasPrefix(rows[i].constName, "UNUSED_")
		b.WriteString(fmt.Sprintf("\t0x%02X: %v,\n", i, v))
	}
	b.WriteString("}\n\n")

	// 从 verifier_flags 派生寄存器槽位信息。反编译器靠这些判断
	// 某个槽位到底是寄存器还是常量池索引、以及是不是 wide（占两个寄存器）。
	// 这些事实来自 AOSP 本身，不手抄。
	hasFlag := func(v, name string) bool {
		for _, p := range strings.Split(v, "|") {
			if strings.TrimSpace(p) == name {
				return true
			}
		}
		return false
	}
	emitBool := func(varName, doc string, pred func(r row) bool) {
		b.WriteString("// " + doc + "\nvar " + varName + " = [256]bool{\n")
		for i := 0; i < 256; i++ {
			v := false
			if seen[i] {
				v = pred(rows[i])
			}
			b.WriteString(fmt.Sprintf("\t0x%02X: %v,\n", i, v))
		}
		b.WriteString("}\n\n")
	}
	emitBool("OpAIsReg", "OpAIsReg 表示槽位 A 是寄存器。",
		func(r row) bool { return hasFlag(r.verify, "kVerifyRegA") || hasFlag(r.verify, "kVerifyRegAWide") })
	emitBool("OpAWide", "OpAWide 表示槽位 A 是 wide 寄存器对。",
		func(r row) bool { return hasFlag(r.verify, "kVerifyRegAWide") })
	emitBool("OpBIsReg", "OpBIsReg 表示槽位 B 是寄存器（而非常量池索引）。",
		func(r row) bool { return hasFlag(r.verify, "kVerifyRegB") || hasFlag(r.verify, "kVerifyRegBWide") })
	emitBool("OpBWide", "OpBWide 表示槽位 B 是 wide 寄存器对。",
		func(r row) bool { return hasFlag(r.verify, "kVerifyRegBWide") })
	emitBool("OpCIsReg", "OpCIsReg 表示槽位 C 是寄存器（而非常量池索引）。",
		func(r row) bool { return hasFlag(r.verify, "kVerifyRegC") || hasFlag(r.verify, "kVerifyRegCWide") })
	emitBool("OpCWide", "OpCWide 表示槽位 C 是 wide 寄存器对。",
		func(r row) bool { return hasFlag(r.verify, "kVerifyRegCWide") })
	emitBool("OpVarArg", "OpVarArg 表示指令带寄存器列表（35c/3rc/45cc/4rcc）。", func(r row) bool {
		return hasFlag(r.verify, "kVerifyVarArg") || hasFlag(r.verify, "kVerifyVarArgNonZero") ||
			hasFlag(r.verify, "kVerifyVarArgRange") || hasFlag(r.verify, "kVerifyVarArgRangeNonZero")
	})

	os.Stdout.WriteString(b.String())
}
