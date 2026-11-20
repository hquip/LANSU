package decompile

import (
	"regexp"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// 循环形态还原的测试。
//
// 结构化阶段先把每个循环都造成 for(;;)，再由 normalizeLoop 按形状收敛成
// while / do-while，recoverFor 进一步收成 for。这一层只影响可读性，不影响
// 语义，所以出了错不会有任何东西报警 —— 曾经整个语料 502 个循环全打成
// `while (true) { if (c) {...; continue;} break; }`，测试一个没红。
//
// 根因是规则匹配的是「条件成立就跳出循环」那种形状，而编译器产出的是反过来的
// 「条件成立就跳回循环头」：前者要在循环体后面多补一条 goto 才回得到循环头，
// d8 不会这么编。两种形状现在都认，下面的用例把两边都钉住。

// TestLoopCodegen 从字节码一路跑到源码，检查三种循环的最终形态。
//
// 字节码是照着 d8 的产物手写的：循环末尾一条条件跳转跳回循环头，
// 这是真实 APK 里唯一见得到的循环形状。
func TestLoopCodegen(t *testing.T) {
	cases := []struct {
		name string
		ci   *dex.CodeItem
		want []string
		bad  []string
	}{
		{
			// int i = 0; do { i++; } while (i < 3);
			//   0000 const/4 v0,#0     0001 const/4 v1,#3
			//   0002 add-int/lit8 v0,v0,#1
			//   0004 if-lt v0,v1,-2 -> 0002
			//   0006 return-void
			name: "do-while",
			ci: &dex.CodeItem{RegistersSize: 2, InsnsSize: 7,
				Insns: u16le(0x0012, 0x3112, 0x00D8, 0x0100, 0x1034, 0xFFFE, 0x000E)},
			want: []string{"do {", "} while (", "< 3)"},
			// 收敛不掉时的原形，一个都不该剩下
			bad: []string{"while (true)", "continue;"},
		},
		{
			// int i = 0; while (i < 3) { i++; }  —— 进一步收成 for
			//   0000 const/4 v0,#0     0001 const/4 v1,#3
			//   0002 if-ge v0,v1,+5 -> 0007
			//   0004 add-int/lit8 v0,v0,#1
			//   0006 goto -4 -> 0002
			//   0007 return-void
			name: "while-to-for",
			ci: &dex.CodeItem{RegistersSize: 2, InsnsSize: 8,
				Insns: u16le(0x0012, 0x3112, 0x1035, 0x0005, 0x00D8, 0x0100, 0xFC28, 0x000E)},
			// 声明并进 for 头部，步进收成 ++
			want: []string{"for (int ", " = 0; ", " < 3; ", "++) {"},
			bad:  []string{"while (true)", "continue;", "break;"},
		},
		{
			// for (int i = 3; i > 0; i--) {}  —— 负步进
			//   0000 const/4 v0,#3     0001 const/4 v1,#0
			//   0002 if-le v0,v1,+5 -> 0007
			//   0004 add-int/lit8 v0,v0,#-1
			//   0006 goto -4 -> 0002
			//   0007 return-void
			name: "for-countdown",
			ci: &dex.CodeItem{RegistersSize: 2, InsnsSize: 8,
				Insns: u16le(0x3012, 0x0112, 0x1037, 0x0005, 0x00D8, 0xFF00, 0xFC28, 0x000E)},
			want: []string{"for (int ", "--) {"},
			// 负步进不还原的话这里会打成 `i += -1`
			bad: []string{"+= -1", "while (true)"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := methodSrc(t, c.ci, TVoid)
			for _, w := range c.want {
				if !strings.Contains(src, w) {
					t.Errorf("产物里没有 %q：\n%s", w, src)
				}
			}
			for _, b := range c.bad {
				if strings.Contains(src, b) {
					t.Errorf("产物里不该出现 %q：\n%s", b, src)
				}
			}
		})
	}
}

// TestNormalizeLoop 直接在 IR 上验证每条收敛规则和它的保护条件。
//
// 走字节码只能碰到编译器实际产出的形状，规则的边界（体内还有别的
// break/continue、then 分支不止一条语句）得在这一层构造。
func TestNormalizeLoop(t *testing.T) {
	v := func() *Var { return &Var{Reg: -1, T: TInt} }
	cond := func() Expr { return &BinExpr{Op: "<", X: v(), Y: &IntLit{Val: 3}, T: TBool} }
	stmt := func() Stmt { return &ExprStmt{X: &RawExpr{Text: "f()"}} }

	cases := []struct {
		name string
		body Block
		kind LoopKind
		// wantNeg 为真时期望条件被取反（规则里带 notExpr 的那两条）
		wantNeg bool
	}{
		{
			name: "while：条件成立落进循环体",
			body: Block{
				&IfStmt{Cond: cond(), Then: Block{stmt(), &ContinueStmt{}}},
				&BreakStmt{},
			},
			kind: LoopWhile,
		},
		{
			name: "while：条件成立跳出（手写字节码才有的反向形状）",
			body: Block{
				&IfStmt{Cond: cond(), Then: Block{&BreakStmt{}}},
				stmt(),
			},
			kind:    LoopWhile,
			wantNeg: true,
		},
		{
			name: "do-while：条件成立跳回循环头",
			body: Block{
				stmt(),
				&IfStmt{Cond: cond(), Then: Block{&ContinueStmt{}}},
				&BreakStmt{},
			},
			kind: LoopDoWhile,
		},
		{
			name: "do-while：条件成立跳出（反向形状）",
			body: Block{
				stmt(),
				&IfStmt{Cond: cond(), Then: Block{&BreakStmt{}}},
			},
			kind:    LoopDoWhile,
			wantNeg: true,
		},
		{
			// continue 在 do-while 里跳到条件而不是体的开头，提上来语义就变了
			name: "do-while：体内另有 continue，不收敛",
			body: Block{
				&IfStmt{Cond: cond(), Then: Block{&ContinueStmt{}}},
				stmt(),
				&IfStmt{Cond: cond(), Then: Block{&ContinueStmt{}}},
				&BreakStmt{},
			},
			kind: LoopForever,
		},
		{
			// then 里还有别的语句，那些语句只在条件成立时执行，不能并进循环体
			name: "while：then 不以 continue 收尾，不收敛",
			body: Block{
				&IfStmt{Cond: cond(), Then: Block{stmt()}},
				&BreakStmt{},
			},
			kind: LoopForever,
		},
		{
			// 带标签的 break 跳的是外层，不是这个循环
			name: "while：尾部 break 带标签，不收敛",
			body: Block{
				&IfStmt{Cond: cond(), Then: Block{stmt(), &ContinueStmt{}}},
				&BreakStmt{Label: "label1"},
			},
			kind: LoopForever,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ls := &LoopStmt{Kind: LoopForever, Body: c.body}
			normalizeLoop(ls)
			if ls.Kind != c.kind {
				t.Fatalf("收敛成 %v，期望 %v", ls.Kind, c.kind)
			}
			if c.kind == LoopForever {
				if ls.Cond != nil {
					t.Errorf("没收敛的循环不该带条件：%s", ExprString(ls.Cond))
				}
				return
			}
			if ls.Cond == nil {
				t.Fatal("收敛后没有条件")
			}
			// 取反的形状渲染成 !(...) 或翻转过的比较，总之不再是原样的 "< 3"
			neg := !strings.Contains(ExprString(ls.Cond), "< 3")
			if neg != c.wantNeg {
				t.Errorf("条件取反 = %v，期望 %v：%s", neg, c.wantNeg, ExprString(ls.Cond))
			}
			// 收敛掉的分支和跳转不该留在体内
			for _, st := range ls.Body {
				switch st.(type) {
				case *BreakStmt, *ContinueStmt:
					t.Errorf("循环体里还剩 %T", st)
				}
			}
		})
	}
}

// rawVarName 匹配没被命名的变量回退写法（见 emitter.rawExpr）。
var rawVarName = regexp.MustCompile(`\bv\d+_\d+\b`)

// TestNoUnnamedVarInOutput 扫全语料，确认产物里没有未命名变量。
//
// 这条是 for 头部那个坑的哨兵。Init / Post 曾经是 LoopStmt 上的裸 Stmt 字段，
// 不在 childBlocks 里 —— 命名、声明定位、内联、死代码消除全都遍历不到它们。
// 结果是提进 for 头部的语句在后续 pass 眼里等于不存在：它引用的变量被当成
// 没人用而删掉定义，输出里就冒出一个没声明过的 v15_4，javac 报
// cannot find symbol。
//
// 回退名是这类遍历盲区最直接的信号，而且不需要 JDK 就能查（javac 闸要）。
func TestNoUnnamedVarInOutput(t *testing.T) {
	for name, f := range loadDexFiles(t) {
		d := New(f, DefaultOptions())
		for _, desc := range d.ClassNames() {
			cd, ok := d.F.FindClassDef(desc)
			if !ok {
				continue
			}
			src := EmitClass(d.ClassSrc(cd))
			for i, line := range strings.Split(src, "\n") {
				s := strings.TrimSpace(line)
				// 兜底段原样保留反汇编，里面的 vN 是寄存器名，不是变量
				if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*") {
					continue
				}
				if m := rawVarName.FindString(line); m != "" {
					t.Fatalf("%s %s 第 %d 行有未命名变量 %s：%s",
						name, desc, i+1, m, s)
				}
			}
		}
	}
}
