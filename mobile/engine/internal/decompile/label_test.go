package decompile

import (
	"fmt"
	"sort"
	"testing"
)

// 标签自洽检查：又一条覆盖全语料、零误报的硬不变量。
//
// 输出里有三种跳转会引用标签：结构化失败时降级的 `// goto Lxxxx`、
// 带标签的 `break label1` 和 `continue label1`。它们引用的标签必须真的
// 在同一个方法体里定义过 —— 否则读者顺着 `goto L009f` 去找 `L009f:`，
// 找不到，而输出里那句注释还写着「目标块在下方标签段」，是在骗人。
//
// 这条性质不需要类型信息、不需要类层次，纯粹是方法体内部的名字解析，
// 所以判定是精确的：找不到就是找不到。
//
// 它抓出来的东西是真实存在的：if 的两条分支汇合时，结构化器会把汇合块
// 直接摊进先访问到的那条分支，另一条分支就只剩一句 goto —— 而汇合块
// 是正常输出的，没人给它加标签。

// labelRefs 收集一个方法体里所有「引用」与「定义」的标签。
func labelRefs(body Block) (defs, refs map[string][]string) {
	defs, refs = map[string][]string{}, map[string][]string{}
	var walk func(b Block)
	walk = func(b Block) {
		for _, st := range b {
			switch n := st.(type) {
			case *LabeledStmt:
				if n.Label != "" {
					defs[n.Label] = append(defs[n.Label], "LabeledStmt")
				}
			case *LoopStmt:
				if n.Label != "" {
					defs[n.Label] = append(defs[n.Label], "LoopStmt")
				}
			case *SwitchStmt:
				if n.Label != "" {
					defs[n.Label] = append(defs[n.Label], "SwitchStmt")
				}
			case *GotoStmt:
				refs[blockLabel(n.Target)] = append(refs[blockLabel(n.Target)], "goto")
			case *BreakStmt:
				if n.Label != "" {
					refs[n.Label] = append(refs[n.Label], "break")
				}
			case *ContinueStmt:
				if n.Label != "" {
					refs[n.Label] = append(refs[n.Label], "continue")
				}
			}
			for _, cb := range childBlocks(st) {
				walk(*cb)
			}
		}
	}
	walk(body)
	return defs, refs
}

// danglingLabels 返回被引用却没定义的标签，以及引用它的语句种类。
func danglingLabels(body Block) []string {
	defs, refs := labelRefs(body)
	var out []string
	for name, kinds := range refs {
		if len(defs[name]) > 0 {
			continue
		}
		for _, k := range kinds {
			out = append(out, fmt.Sprintf("%s -> %s", k, name))
		}
	}
	sort.Strings(out)
	return out
}

func TestLabelCoherence(t *testing.T) {
	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	byKind := map[string]int{}
	methods, bad, badMethods, shown := 0, 0, 0, 0
	for _, name := range names {
		f := files[name]
		dc := New(f, DefaultOptions())
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cs := dc.ClassSrc(f.ClassDef(i))
			for _, m := range cs.Methods {
				if len(m.Body) == 0 {
					continue
				}
				methods++
				d := danglingLabels(m.Body)
				if len(d) == 0 {
					continue
				}
				badMethods++
				bad += len(d)
				for _, s := range d {
					kind, _, _ := cut(s, " -> ")
					byKind[kind]++
				}
				if shown < 10 {
					shown++
					t.Errorf("%s %s->%s: 悬空标签 %v",
						name, cs.Type.Java(), m.Name, d)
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
		t.Logf("  %-12s %d", k, byKind[k])
	}
	t.Logf("检查 %d 个方法体，悬空标签 %d 处（分布在 %d 个方法里）", methods, bad, badMethods)
}

func cut(s, sep string) (before, after string, found bool) {
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}
	return s, "", false
}
