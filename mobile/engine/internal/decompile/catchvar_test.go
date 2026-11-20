package decompile

import (
	"fmt"
	"sort"
	"testing"
)

// catch 形参的三条硬不变量，跑遍整个语料。
//
// 起因是两个只在输出里看得见、所有既有测试都放过了的缺陷：
//
//  1. move-exception 的占位赋值没被删掉，打出来是 `Throwable throwable = ;`，
//     还会在 catch 体里声明一个同名变量把形参遮蔽掉。语料里 404 处。
//  2. 几个 handler 复用同一个 Dalvik 寄存器时，异常变量被 phi web 并成一个，
//     于是 `catch (ClassNotFoundException noSuchMethodException)` —— 语法合法，
//     但名字在说谎。语料里 13 处。
//
// 这三条都不需要类层次信息就能判定，误报为零，所以适合对整个语料跑。

type catchIssue struct {
	kind string
	text string
}

// checkCatchVars 检查一个方法体里所有 catch 子句。
func checkCatchVars(body Block) []catchIssue {
	var out []catchIssue
	var walk func(b Block)
	walk = func(b Block) {
		for _, st := range b {
			if ts, ok := st.(*TryStmt); ok {
				for _, c := range ts.Catches {
					out = append(out, checkOneCatch(c)...)
				}
			}
			for _, cb := range childBlocks(st) {
				walk(*cb)
			}
		}
	}
	walk(body)
	return out
}

func checkOneCatch(c Catch) []catchIssue {
	var out []catchIssue
	if c.V == nil {
		return append(out, catchIssue{"catch 没有形参", fmt.Sprintf("types=%v", c.Types)})
	}

	// 1. 形参类型必须和子句捕获的类型一致。multi-catch / catch-all 用 Throwable。
	want := catchVarType(c)
	if c.V.T.Desc != want.Desc {
		out = append(out, catchIssue{
			"形参类型与捕获类型不符",
			fmt.Sprintf("catch (%s %s) 但形参类型是 %s", want.Java(), c.V.Name, c.V.T.Java()),
		})
	}

	// 2. catch 体里不能再声明形参 —— 那会遮蔽掉它。
	// 3. 不能残留 move-exception 的占位赋值（空 RawExpr）。
	var walk func(b Block)
	walk = func(b Block) {
		for _, st := range b {
			switch n := st.(type) {
			case *DeclStmt:
				if n.V == c.V {
					out = append(out, catchIssue{
						"catch 体里重复声明形参",
						fmt.Sprintf("%s %s", c.V.T.Java(), c.V.Name),
					})
				}
			case *AssignStmt:
				if r, ok := n.RHS.(*RawExpr); ok && r.Text == "" {
					lhs := "?"
					if v, ok := n.LHS.(*Var); ok {
						lhs = v.Name
					}
					out = append(out, catchIssue{
						"残留空右值赋值",
						fmt.Sprintf("%s = ;", lhs),
					})
				}
			}
			for _, cb := range childBlocks(st) {
				// 嵌套的 try 由外层遍历单独处理，这里只看语句
				walk(*cb)
			}
		}
	}
	walk(c.Body)
	return out
}

func TestCatchVarSanity(t *testing.T) {
	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	byKind := map[string]int{}
	total, catches, shown := 0, 0, 0
	for _, name := range names {
		f := files[name]
		dc := New(f, DefaultOptions())
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cs := dc.ClassSrc(f.ClassDef(i))
			for _, m := range cs.Methods {
				if len(m.Body) == 0 {
					continue
				}
				catches += countCatches(m.Body)
				for _, b := range checkCatchVars(m.Body) {
					byKind[b.kind]++
					total++
					if shown < 15 {
						shown++
						t.Errorf("%s %s->%s: %s: %s",
							name, cs.Type.Java(), m.Name, b.kind, b.text)
					}
				}
			}
		}
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		t.Logf("  %-30s %d", k, byKind[k])
	}
	t.Logf("检查 %d 个 catch 子句，有问题 %d 处", catches, total)
}

func countCatches(body Block) int {
	n := 0
	var walk func(b Block)
	walk = func(b Block) {
		for _, st := range b {
			if ts, ok := st.(*TryStmt); ok {
				n += len(ts.Catches)
			}
			for _, cb := range childBlocks(st) {
				walk(*cb)
			}
		}
	}
	walk(body)
	return n
}
