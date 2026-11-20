package dex

import (
	"os"
	"path/filepath"
	"testing"
)

func testdataDir() string {
	return filepath.Join("..", "..", "testdata")
}

func loadDex(t *testing.T, name string) *File {
	t.Helper()
	buf, err := os.ReadFile(filepath.Join(testdataDir(), name))
	if err != nil {
		t.Skipf("样本缺失: %v", err)
	}
	f, err := Parse(buf, name)
	if err != nil {
		t.Fatalf("Parse(%s): %v", name, err)
	}
	return f
}

func TestParseRealDex(t *testing.T) {
	names := []string{"AnalysisTest.dex", "ExceptionHandling.dex", "FillArrays.dex",
		"StringTests.dex", "InterfaceCls.dex", "FieldsTest.dex", "Test.dex"}
	for _, n := range names {
		f := loadDex(t, n)
		if f.NumClassDefs() == 0 {
			t.Errorf("%s: 没有 class_def", n)
		}
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cd := f.ClassDef(i)
			desc := f.TypeName(cd.ClassIdx)
			if len(desc) < 3 || desc[0] != 'L' {
				t.Errorf("%s: class %d 描述符异常 %q", n, i, desc)
			}
			if got, ok := f.FindClassDef(desc); !ok || got.ClassIdx != cd.ClassIdx {
				t.Errorf("%s: FindClassDef(%s) 未命中", n, desc)
			}
			if !f.DefinesClass(desc) {
				t.Errorf("%s: DefinesClass(%s) 应为 true", n, desc)
			}
			cdata := f.ClassData(cd.ClassDataOff)
			for _, m := range cdata.AllMethods() {
				if m.MethodIdx >= f.NumMethods() {
					t.Fatalf("%s: method idx 越界 %d", n, m.MethodIdx)
				}
				_ = f.MethodSignature(m.MethodIdx)
				if m.CodeOff != 0 {
					ci := f.CodeItem(m.CodeOff)
					if ci == nil {
						t.Errorf("%s: code_item 解析失败 off=%d", n, m.CodeOff)
						continue
					}
					if len(ci.Insns) != int(ci.InsnsSize)*2 {
						t.Errorf("%s: insns 长度不符", n)
					}
				}
			}
			for _, fl := range cdata.AllFields() {
				if fl.FieldIdx >= f.NumFields() {
					t.Fatalf("%s: field idx 越界", n)
				}
				_ = f.FieldFullName(fl.FieldIdx)
			}
		}
		t.Logf("%-24s classes=%d strings=%d types=%d methods=%d fields=%d",
			n, f.NumClassDefs(), f.NumStrings(), f.NumTypes(), f.NumMethods(), f.NumFields())
	}
}

func TestFindTypeIdxBinarySearch(t *testing.T) {
	f := loadDex(t, "AnalysisTest.dex")
	for i := uint32(0); i < f.NumTypes(); i++ {
		name := f.TypeName(i)
		got := f.FindTypeIdx(name)
		if got != int32(i) {
			t.Errorf("FindTypeIdx(%q) = %d, 期望 %d", name, got, i)
		}
	}
	if f.FindTypeIdx("Lnot/exist/Nope;") != -1 {
		t.Error("不存在的类型应返回 -1")
	}
}

// 注：ExceptionHandling.dex 这个样本经 androguard 交叉验证确实 tries=0
// （方法只有 throws 声明，没有实际 try 块），所以这里不断言数量，
// 只要求凡是解析出的 try 都能找到对应 handler。真正带 try 的样本在
// apk 层的集成测试里用 a2dp.Vol_137.apk 覆盖。
func TestTryHandlerConsistency(t *testing.T) {
	names := []string{"ExceptionHandling.dex", "AnalysisTest.dex", "FillArrays.dex"}
	total := 0
	for _, n := range names {
		f := loadDex(t, n)
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cd := f.ClassData(f.ClassDef(i).ClassDataOff)
			for _, m := range cd.AllMethods() {
				if m.CodeOff == 0 {
					continue
				}
				ci := f.CodeItem(m.CodeOff)
				if ci == nil {
					continue
				}
				total += len(ci.Tries)
				for _, tr := range ci.Tries {
					if ci.HandlerAt(tr.HandlerOff) == nil {
						t.Errorf("%s: try 的 handler_off=%d 找不到对应 handler", n, tr.HandlerOff)
					}
					if uint64(tr.StartAddr)+uint64(tr.InsnCount) > uint64(ci.InsnsSize) {
						t.Errorf("%s: try 范围越出指令流", n)
					}
				}
			}
		}
	}
	t.Logf("共校验 %d 个 try 块", total)
}

func TestMUTF8Roundtrip(t *testing.T) {
	cases := []string{
		"",
		"hello",
		"中文测试",
		"a\x00b",           // MUTF-8 把 U+0000 编成 0xC0 0x80
		"emoji:\U0001F600", // 补充平面 -> CESU-8 代理对
		"߿ࠀ￿",
	}
	for _, s := range cases {
		enc := EncodeMUTF8(s)
		if got := DecodeMUTF8(enc); got != s {
			t.Errorf("往返失败 %q -> %q", s, got)
		}
		if MUTF8Size(s) != len(enc) {
			t.Errorf("MUTF8Size(%q)=%d, 实际 %d", s, MUTF8Size(s), len(enc))
		}
	}
	// U+0000 必须编成 0xC0 0x80，不能出现裸 NUL
	enc := EncodeMUTF8("a\x00b")
	for _, b := range enc {
		if b == 0 {
			t.Fatal("MUTF-8 编码里不应出现裸 NUL 字节")
		}
	}
}

func TestLEB128Roundtrip(t *testing.T) {
	vals := []uint32{0, 1, 0x7f, 0x80, 0x3fff, 0x4000, 0x1fffff, 0x200000, 0xfffffff, 0x10000000, 0xffffffff}
	for _, v := range vals {
		b := AppendULEB128(nil, v)
		b = append(b, 0, 0, 0, 0, 0)
		got, n := ReadULEB128(b, 0)
		if got != v {
			t.Errorf("uleb128 %d -> %d", v, got)
		}
		if n != ULEB128Size(v) {
			t.Errorf("uleb128 %d 长度 %d != %d", v, n, ULEB128Size(v))
		}
	}
	svals := []int32{0, 1, -1, 63, -64, 64, -65, 0x3fff, -0x4000, 0x7fffffff, -0x80000000}
	for _, v := range svals {
		b := AppendSLEB128(nil, v)
		b = append(b, 0, 0, 0, 0, 0)
		got, _ := ReadSLEB128(b, 0)
		if got != v {
			t.Errorf("sleb128 %d -> %d", v, got)
		}
	}
}

func TestOpcodeTableSanity(t *testing.T) {
	checks := []struct {
		op    byte
		name  string
		size  uint8
		flags OpFlags
	}{
		{0x00, "nop", 1, FlagContinue},
		{0x0E, "return-void", 1, FlagReturn},
		{0x1A, "const-string", 2, FlagContinue | FlagThrow},
		{0x1B, "const-string/jumbo", 3, FlagContinue | FlagThrow},
		{0x28, "goto", 1, FlagBranch | FlagUnconditional},
		{0x32, "if-eq", 2, FlagContinue | FlagBranch},
		{0x6E, "invoke-virtual", 3, FlagContinue | FlagThrow | FlagInvoke},
		{0x18, "const-wide", 5, FlagContinue},
	}
	for _, c := range checks {
		info := OpTable[c.op]
		if info.Name != c.name || info.Size != c.size || info.Flags != c.flags {
			t.Errorf("op %#x: got %+v, 期望 name=%s size=%d flags=%b",
				c.op, info, c.name, c.size, c.flags)
		}
	}
	if !OpRefsMethod[0x6E] || !OpRefsString[0x1A] || !OpRefsType[0x22] || !OpRefsField[0x52] {
		t.Error("引用分类表有误")
	}
	if OpRefWidth[0x1B] != 4 || OpRefWidth[0x1A] != 2 {
		t.Error("引用宽度表有误")
	}
	if OpRefsField[0x6E] || OpRefsMethod[0x52] {
		t.Error("引用分类表交叉污染")
	}
}
