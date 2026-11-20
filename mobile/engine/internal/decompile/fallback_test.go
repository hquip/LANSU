package decompile

import (
	"encoding/binary"
	"sort"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// 兜底路径的测试。
//
// 兜底是这个反编译器唯一的「失败姿势」：方法过大、code_item 读不出来、
// 流水线中途报错或 panic，统统退化成「保留反汇编」。它平时一次都不走，
// 却是畸形 DEX（反分析手段里最便宜的一种）下唯一还在跑的代码，
// 所以它的正确性只能靠主动构造来验证。
//
// 两条硬要求：
//   - 不丢信息：原始指令一条不少地留在输出里
//   - 不丢语法：兜底段整体仍是一个能通过 javac 的方法体

// u16le 把一串 code unit 拼成小端字节流，用来手写字节码。
func u16le(us ...uint16) []byte {
	b := make([]byte, len(us)*2)
	for i, u := range us {
		binary.LittleEndian.PutUint16(b[i*2:], u)
	}
	return b
}

// anyDex 随便取一个样本 DEX，只用它的常量池（合成的 code_item 里
// 不引用任何索引，取哪个都一样）。
func anyDex(t *testing.T) *dex.File {
	t.Helper()
	fs := loadDexFiles(t)
	names := make([]string, 0, len(fs))
	for n := range fs {
		names = append(names, n)
	}
	sort.Strings(names) // 取哪个都行，但每次得取同一个
	return fs[names[0]]
}

// synthCtx 用手写字节码拼一个能直接进流水线的方法。
func synthCtx(f *dex.File, ci *dex.CodeItem, ret Type) *MethodCtx {
	return &MethodCtx{
		F: f, Owner: Type{"Lp/C;"}, Name: "m",
		Sig: Proto{Ret: ret}, AccessFlags: dex.AccStatic, Code: ci,
	}
}

// methodSrc 把手写的 code_item 跑完整条流水线，返回渲染好的类源码。
func methodSrc(t *testing.T, ci *dex.CodeItem, ret Type) string {
	t.Helper()
	f := anyDex(t)
	dc := New(f, DefaultOptions())
	ctx := synthCtx(f, ci, ret)
	body, _, _, _, err := dc.run(ctx)
	if err != nil {
		t.Fatalf("流水线失败：%v", err)
	}
	return EmitClass(&ClassSrc{
		Type: Type{"Lp/C;"}, Super: TObject,
		Local:   func(string) bool { return true },
		Methods: []MethodSrc{{Name: "m", Sig: ctx.Sig, Access: dex.AccStatic, Body: body}},
	})
}

// TestDisasmFallbackShape 把整个语料强行压进兜底路径，检查产物的形状。
//
// MaxInsnUnits=1 是个开关：除了只有一条指令的方法，所有方法体都走 disasm。
// 这样一趟就能把兜底跑遍所有真实方法，而不用去找「哪个方法恰好大到会触发」。
func TestDisasmFallbackShape(t *testing.T) {
	fs := loadDexFiles(t)
	dc := map[string]*Decompiler{}
	for n, f := range fs {
		dc[n] = New(f, Options{MaxInsnUnits: 1})
	}

	var methods, fallbacks, tryLines int
	for name, d := range dc {
		for _, desc := range d.ClassNames() {
			cd, ok := d.F.FindClassDef(desc)
			if !ok {
				continue
			}
			cs := d.ClassSrc(cd)
			for i := range cs.Methods {
				m := &cs.Methods[i]
				if m.InsnUnits <= 1 {
					continue // 一条指令的方法没超限，走的是正常路径
				}
				methods++
				if len(m.Fallback) == 0 {
					t.Fatalf("%s %s.%s：%d code unit 超了限却没有兜底输出",
						name, desc, m.Name, m.InsnUnits)
				}
				if m.Body != nil {
					t.Fatalf("%s %s.%s：既有兜底又有方法体", name, desc, m.Name)
				}
				fallbacks++

				head := m.Fallback[0]
				if !strings.HasPrefix(head, ".registers ") {
					t.Fatalf("%s %s.%s：兜底首行是 %q，应为 .registers",
						name, desc, m.Name, head)
				}
				for _, l := range m.Fallback[1:] {
					if strings.HasPrefix(l, ".try ") {
						tryLines++
						continue
					}
					// 指令行必须是 "地址: 助记符"，地址四位十六进制
					if len(l) < 6 || l[4] != ':' {
						t.Fatalf("%s %s.%s：兜底行 %q 不是 `%%04x: ` 格式",
							name, desc, m.Name, l)
					}
				}
				// 换行会把 "// " 注释打断，后半截变成代码。字符串常量是唯一
				// 可能带换行的来源，dex.quoteRaw 负责转义 —— 这里盯住它。
				for _, l := range m.Fallback {
					if strings.ContainsAny(l, "\n\r") {
						t.Fatalf("%s %s.%s：兜底行里有换行 %q", name, desc, m.Name, l)
					}
				}
			}
		}
	}

	if fallbacks == 0 {
		t.Fatal("整个语料一个兜底都没触发，这个测试什么也没验证")
	}
	if tryLines == 0 {
		t.Error("没有一个方法产出 .try 行，try/catch 那段分支没被覆盖")
	}
	t.Logf("%d 个方法走兜底，其中 %d 条 .try 行", fallbacks, tryLines)
}

// TestDisasmFallbackSyntax 盯住兜底段仍是合法 Java。
//
// 反汇编全部进 // 注释，方法体只剩一条 throw —— 对任何返回类型（包括 void
// 和构造器）都成立。少了这条 throw，非 void 方法就是 missing return statement。
func TestDisasmFallbackSyntax(t *testing.T) {
	f := anyDex(t)
	dc := New(f, Options{MaxInsnUnits: 1})

	var checked int
	for _, desc := range dc.ClassNames() {
		src, err := dc.DecompileClassDesc(desc)
		if err != nil {
			t.Fatalf("%s: %v", desc, err)
		}
		if !strings.Contains(src, ".registers ") {
			continue
		}
		checked++
		for i, l := range strings.Split(src, "\n") {
			s := strings.TrimSpace(l)
			if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*") {
				continue
			}
			// 注释之外出现反汇编的痕迹，就是有一行漏了 "// " 前缀
			if strings.Contains(s, ".registers ") || strings.Contains(s, ": invoke-") {
				t.Fatalf("%s 第 %d 行是裸反汇编，没有注释掉：%q", desc, i+1, l)
			}
		}
		if !strings.Contains(src, "throw new UnsupportedOperationException(") {
			t.Fatalf("%s 有兜底段却没有收尾的 throw：\n%s", desc, src)
		}
	}
	if checked == 0 {
		t.Skip("这个样本里没有超过 1 code unit 的方法")
	}
}

// TestDisasmTrySection 单独盯 disasm 里 try 那一段。
//
// 手写 code_item 是为了拿到真实样本里很难凑齐的两种输入：一个既有类型化
// catch 又有 catch-all 的 handler，和一个 handler_off 指向不存在条目的 try
// —— 后者在畸形 DEX 里是免费的，disasm 必须跳过它而不是解引用空指针。
func TestDisasmTrySection(t *testing.T) {
	f := anyDex(t)
	insns := u16le(0x000E, 0x000E, 0x000E) // 三条 return-void，只是占地方

	t.Run("正常 handler", func(t *testing.T) {
		ci := &dex.CodeItem{
			RegistersSize: 1, Insns: insns, InsnsSize: 3,
			Tries: []dex.TryItem{{StartAddr: 0, InsnCount: 2, HandlerOff: 8}},
			Handlers: []dex.CatchHandler{{
				Off:         8,
				Pairs:       []dex.CatchPair{{TypeIdx: 0, Addr: 2}},
				HasCatchAll: true, CatchAllPC: 2,
			}},
		}
		got := strings.Join(disasm(f, ci), "\n")
		want := []string{".registers 1  .ins 0  .outs 0", "0000: return-void", ".try 0000..0002 ->", "all@0002"}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("输出里没有 %q\n---\n%s", w, got)
			}
		}
	})

	t.Run("handler_off 指向不存在的条目", func(t *testing.T) {
		ci := &dex.CodeItem{
			RegistersSize: 1, Insns: insns, InsnsSize: 3,
			Tries: []dex.TryItem{{StartAddr: 0, InsnCount: 2, HandlerOff: 99}},
		}
		got := disasm(f, ci)
		for _, l := range got {
			if strings.HasPrefix(l, ".try ") {
				t.Errorf("handler 不存在，不该产出 .try 行：%q", l)
			}
		}
		// 指令仍然要全部保留 —— 坏的是 try 表，不是指令流
		if len(got) != 4 {
			t.Errorf("应为 1 行头 + 3 条指令，实际 %d 行：%q", len(got), got)
		}
	})

	t.Run("空 code_item", func(t *testing.T) {
		got := disasm(f, &dex.CodeItem{RegistersSize: 0})
		if len(got) != 1 || !strings.HasPrefix(got[0], ".registers 0") {
			t.Errorf("空指令流应只剩一行头，实际 %q", got)
		}
	})
}

// TestPipelineFailureFallback 盯住第二条兜底入口：流水线自己报错。
//
// 和「方法过大」那条不同 —— 那条是主动放弃，这条是出了意外。两者都必须
// 落到同一个结果：Warnings 里留下原因，Fallback 里留下反汇编，输出不缺方法。
func TestPipelineFailureFallback(t *testing.T) {
	f := anyDex(t)
	dc := New(f, DefaultOptions())

	cases := map[string]*dex.CodeItem{
		// InsnsSize 说有一条指令，Insns 里一个字节都没有
		"空指令流": {RegistersSize: 1, InsnsSize: 1},
		// 半条指令：DEX 的 code unit 是 2 字节，落单的那个解不出来
		"指令流截断": {RegistersSize: 2, Insns: []byte{0x12}, InsnsSize: 1},
	}

	for name, ci := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, _, _, err := dc.run(synthCtx(f, ci, Type{"V"}))
			if err == nil {
				t.Fatalf("畸形输入没有报错，兜底路径进不去")
			}
			// 报错之后 disasm 必须还能跑（它拿的是同一个坏 code_item）
			lines := disasm(f, ci)
			if len(lines) == 0 || !strings.HasPrefix(lines[0], ".registers ") {
				t.Fatalf("兜底反汇编没产出头行：%q", lines)
			}
		})
	}
}

// TestMalformedCodeNoCrash 是鲁棒性哨兵：畸形 code_item 不许 panic。
//
// 这里的每一种都是畸形 DEX 里现成的手段（字段之间互相矛盾、跳转出界、
// 寄存器号超范围）。流水线要么正常吐出 IR，要么返回 error 让调用方兜底 ——
// 唯独不能崩。run 里有 recover，所以真崩了也会变成 error，
// 这条测试同时也在验证那层 recover 确实盖住了整条流水线。
func TestMalformedCodeNoCrash(t *testing.T) {
	f := anyDex(t)
	dc := New(f, DefaultOptions())

	cases := map[string]*dex.CodeItem{
		"形参比寄存器还多":     {RegistersSize: 1, InsSize: 5, Insns: u16le(0x000E), InsnsSize: 1},
		"零寄存器却读 v0":    {RegistersSize: 0, Insns: u16le(0x0011), InsnsSize: 1},
		"InsnsSize 撒谎": {RegistersSize: 1, Insns: u16le(0x000E), InsnsSize: 9999},
		"goto 跳出界":     {RegistersSize: 1, Insns: u16le(0x7F28), InsnsSize: 1},
		"goto 自环":      {RegistersSize: 1, Insns: u16le(0x0028), InsnsSize: 1},
		"全零指令流":        {RegistersSize: 1, Insns: make([]byte, 64), InsnsSize: 32},
		"try 指向不存在的 handler": {
			RegistersSize: 1, Insns: u16le(0x000E), InsnsSize: 1, TriesSize: 1,
			Tries: []dex.TryItem{{StartAddr: 0, InsnCount: 1, HandlerOff: 99}},
		},
	}

	for name, ci := range cases {
		t.Run(name, func(t *testing.T) {
			ret := Type{"V"}
			if name == "零寄存器却读 v0" {
				ret = Type{"Ljava/lang/Object;"}
			}
			// 崩了的话 run 里的 recover 会转成 error，这里只要不炸出测试进程就行
			_, _, _, _, err := dc.run(synthCtx(f, ci, ret))
			_ = err
			// disasm 拿同一个坏 code_item 也不能崩
			_ = disasm(f, ci)
		})
	}
}

// TestInvokeCustom 盯住 invoke-custom 的还原。
//
// call_site_id 要顺着 bootstrap method 的参数一路解到 lambda 的实现方法，
// 那是另一套结构，这里不解 —— 但指令不能悄悄消失。输出写成
// `/* invoke-custom */ invokeCustom$N(args)`：括号里的实参是真的，
// 前面的注释告诉读代码的人这个调用目标还没还原。
//
// 语料里一条 invoke-custom 都没有（d8 默认把 lambda desugar 成匿名类，
// 只有 --min-api 26 以上才保留），所以只能手写字节码。
func TestInvokeCustom(t *testing.T) {
	f := anyDex(t)
	dc := New(f, DefaultOptions())

	cases := []struct {
		name  string
		ci    *dex.CodeItem
		want  string
		notIn string
	}{
		{
			name: "invoke-custom（35c）",
			// const/4 v0, #0 / invoke-custom {v0}, call_site@0 /
			// move-result-object v0 / return-object v0
			ci: &dex.CodeItem{RegistersSize: 1, InsnsSize: 6,
				Insns: u16le(0x0012, 0x10FC, 0x0000, 0x0000, 0x000C, 0x0011)},
			want: "/* invoke-custom */ invokeCustom$0(0)",
		},
		{
			name: "invoke-custom/range（3rc）",
			// const/4 v0, #0 / const/4 v1, #1 /
			// invoke-custom/range {v0..v1}, call_site@7 /
			// move-result-object v0 / return-object v0
			ci: &dex.CodeItem{RegistersSize: 2, InsnsSize: 7,
				Insns: u16le(0x0012, 0x1112, 0x02FD, 0x0007, 0x0000, 0x000C, 0x0011)},
			want: "invokeCustom$7(0, 1)",
		},
		{
			name: "结果没人接（没有 move-result）",
			// invoke-custom {}, call_site@3 / return-void
			ci: &dex.CodeItem{RegistersSize: 1, InsnsSize: 4,
				Insns: u16le(0x00FC, 0x0003, 0x0000, 0x000E)},
			want:  "invokeCustom$3()",
			notIn: "return",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ret := Type{"Ljava/lang/Object;"}
			if c.notIn == "return" {
				ret = Type{"V"}
			}
			ctx := synthCtx(f, c.ci, ret)
			body, _, _, _, err := dc.run(ctx)
			if err != nil {
				t.Fatalf("反编译失败: %v", err)
			}
			src := EmitClass(&ClassSrc{
				Type: Type{"Lp/C;"}, Super: Type{"Ljava/lang/Object;"},
				Local:   func(string) bool { return true },
				Methods: []MethodSrc{{Name: "m", Sig: ctx.Sig, Access: dex.AccStatic, Body: body}},
			})
			if !strings.Contains(src, c.want) {
				t.Errorf("产物里没有 %q\n---\n%s", c.want, src)
			}
			// 指令不能被丢掉：无论结果有没有人接，调用本身都要出现在输出里
			if strings.Count(src, "invokeCustom$") != 1 {
				t.Errorf("invoke-custom 出现 %d 次，应为 1 次\n---\n%s",
					strings.Count(src, "invokeCustom$"), src)
			}
		})
	}
}

// TestNoCodeItemFallback 盯住第三条兜底入口：连 code_item 都没读出来。
//
// 这条和前两条不一样 —— 一条指令都拿不到，没有反汇编可留。但输出仍然要是
// 合法 Java：只写个分号就是 abstract 方法的语法，放进非 abstract 的类里
// javac 报 missing method body, or declare abstract，一个方法读不出来会
// 连累整个类。
func TestNoCodeItemFallback(t *testing.T) {
	// 前提：坏掉的 code_off 确实会让 CodeItem 返回 nil，methodSrc 才会走到
	// 那条 warning 分支。
	f := anyDex(t)
	for _, off := range []uint32{0xFFFFFFF0, 0xFFFFFF0, 3, 1} {
		if ci := f.CodeItem(off); ci != nil {
			t.Fatalf("code_off=%#x 是坏偏移，CodeItem 却返回了 %+v", off, ci)
		}
	}

	mk := func(m MethodSrc) string {
		return EmitClass(&ClassSrc{
			Type: Type{"Lp/C;"}, Super: Type{"Ljava/lang/Object;"},
			Local: func(string) bool { return true }, Methods: []MethodSrc{m},
		})
	}
	warn := []string{"code_item 解析失败"}

	cases := []struct {
		name string
		m    MethodSrc
		want string
		bad  string
	}{
		{
			name: "普通方法补空壳",
			m:    MethodSrc{Name: "f", Sig: Proto{Ret: Type{"V"}}, Access: dex.AccPublic, Warnings: warn},
			want: "public void f() {",
			bad:  "public void f();",
		},
		{
			name: "有返回值的也要补，否则 missing return statement",
			m:    MethodSrc{Name: "g", Sig: Proto{Ret: Type{"I"}}, Access: dex.AccPublic, Warnings: warn},
			want: "throw new UnsupportedOperationException(",
			bad:  "public int g();",
		},
		{
			name: "构造器同理",
			m:    MethodSrc{Name: "<init>", Sig: Proto{Ret: Type{"V"}}, Access: dex.AccPublic | dex.AccConstructor, Warnings: warn},
			want: "public C() {",
			bad:  "public C();",
		},
		{
			// abstract 本来就该是分号，补方法体反而成了 abstract methods cannot have a body
			name: "abstract 保持分号",
			m:    MethodSrc{Name: "h", Sig: Proto{Ret: Type{"V"}}, Access: dex.AccPublic | dex.AccAbstract},
			want: "public abstract void h();",
			bad:  "UnsupportedOperationException",
		},
		{
			name: "native 保持分号",
			m:    MethodSrc{Name: "n", Sig: Proto{Ret: Type{"V"}}, Access: dex.AccPublic | dex.AccNative},
			want: "public native void n();",
			bad:  "UnsupportedOperationException",
		},
		{
			// 注解元素是 abstract 的，default 值那条路不能被空壳抢走
			name: "注解元素的 default 不受影响",
			m: MethodSrc{
				Name: "value", Sig: Proto{Ret: Type{"I"}},
				Access:  dex.AccPublic | dex.AccAbstract,
				Default: &IntLit{Val: 7, T: TInt},
			},
			want: "default 7;",
			bad:  "UnsupportedOperationException",
		},
		{
			// <clinit> 早就单独处理了，别被新分支改掉
			name: "static 初始化块保持原样",
			m:    MethodSrc{Name: "<clinit>", Sig: Proto{Ret: Type{"V"}}, Access: dex.AccStatic, Warnings: warn},
			want: "static { /* 无方法体 */ }",
			bad:  "UnsupportedOperationException",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := mk(c.m)
			if !strings.Contains(src, c.want) {
				t.Errorf("产物里没有 %q\n---\n%s", c.want, src)
			}
			if c.bad != "" && strings.Contains(src, c.bad) {
				t.Errorf("产物里不该有 %q\n---\n%s", c.bad, src)
			}
		})
	}
}
