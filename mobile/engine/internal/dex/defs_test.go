package dex

import "testing"

// OpDefsA 是全项目里唯一手写的 opcode 属性表，这里用 AOSP 生成的
// OpAIsReg 做完整性交叉校验，防止漏项或错项。
func TestDefsConsistentWithAOSP(t *testing.T) {
	for op := 0; op < 256; op++ {
		if !IsValidOp[op] {
			if OpDefsA[op] || OpReadsAOnly[op] {
				t.Errorf("%#02x (%s) 是未定义指令，不该出现在 defs 表里", op, OpTable[op].Name)
			}
			continue
		}
		name := OpTable[op].Name
		if OpDefsA[op] && OpReadsAOnly[op] {
			t.Errorf("%#02x %s 同时被标为 def 与 read-only", op, name)
		}
		if OpDefsA[op] && !OpAIsReg[op] {
			t.Errorf("%#02x %s 标为写 A，但 AOSP 说 A 不是寄存器", op, name)
		}
		if OpReadsAOnly[op] && !OpAIsReg[op] {
			t.Errorf("%#02x %s 标为读 A，但 AOSP 说 A 不是寄存器", op, name)
		}
		// 完整性：每条「A 是寄存器」的指令都必须被归类
		if OpAIsReg[op] && !OpDefsA[op] && !OpReadsAOnly[op] {
			t.Errorf("%#02x %s 的 A 是寄存器却未归类（既非 def 也非 read）", op, name)
		}
	}
}

// 抽查若干关键指令的 wide 判定，这些直接决定 SSA 里寄存器对的处理。
func TestWideSlots(t *testing.T) {
	cases := []struct {
		op                 int
		aw, bw, cw, br, cr bool
	}{
		{0x04, true, true, false, true, false},   // move-wide vA, vB
		{0x0B, true, false, false, false, false}, // move-result-wide vAA
		{0x18, true, false, false, false, false}, // const-wide vAA, #+B
		{0x45, true, false, false, true, true},   // aget-wide vAA, vBB, vCC
		{0x53, true, false, false, true, false},  // iget-wide vA, vB, field@CCCC
		{0x61, true, false, false, false, false}, // sget-wide vAA, field@BBBB
		{0x9B, true, true, true, true, true},     // add-long vAA, vBB, vCC
		{0x90, false, false, false, true, true},  // add-int vAA, vBB, vCC
		{0x31, false, true, true, true, true},    // cmp-long vAA, vBB, vCC -> A 是 int
		{0x84, false, true, false, true, false},  // long-to-int vA, vB
		{0x81, true, false, false, true, false},  // int-to-long vA, vB
	}
	for _, c := range cases {
		name := OpTable[c.op].Name
		if OpAWide[c.op] != c.aw {
			t.Errorf("%s: OpAWide=%v want %v", name, OpAWide[c.op], c.aw)
		}
		if OpBWide[c.op] != c.bw {
			t.Errorf("%s: OpBWide=%v want %v", name, OpBWide[c.op], c.bw)
		}
		if OpCWide[c.op] != c.cw {
			t.Errorf("%s: OpCWide=%v want %v", name, OpCWide[c.op], c.cw)
		}
		if OpBIsReg[c.op] != c.br {
			t.Errorf("%s: OpBIsReg=%v want %v", name, OpBIsReg[c.op], c.br)
		}
		if OpCIsReg[c.op] != c.cr {
			t.Errorf("%s: OpCIsReg=%v want %v", name, OpCIsReg[c.op], c.cr)
		}
	}
}

func TestVarArgFlags(t *testing.T) {
	varargs := []int{0x24, 0x25, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78,
		0xFA, 0xFB, 0xFC, 0xFD}
	for _, op := range varargs {
		if !OpVarArg[op] {
			t.Errorf("%#02x %s 应该带寄存器列表", op, OpTable[op].Name)
		}
	}
	for _, op := range []int{0x01, 0x12, 0x52, 0x90, 0x1A} {
		if OpVarArg[op] {
			t.Errorf("%#02x %s 不该带寄存器列表", op, OpTable[op].Name)
		}
	}
}
