package decompile

import (
	"fmt"
	"sort"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// 类型自洽检查：一条覆盖全语料的硬不变量。
//
// 起因是一个很难靠肉眼发现的缺陷：SSA 没做活跃性剪枝时，死寄存器上也会插 phi，
// phi web 消解会把复用同一个 Dalvik 寄存器的两条无关值链并成一个变量，输出成
// `Class c = i2;`、`boolean z = params.length;`、`if (z <= false)` 这种东西。
// 语义上「没丢代码」，测试全绿，但产物根本不是 Java。
//
// 光看某个类的输出不足以守住这条线 —— 22690 个方法里混进十几处没人会注意。
// 所以把它变成可判定的性质：**基本类型和引用类型之间不存在隐式赋值/比较**。
// 这在 Java 里永远不成立，不需要类层次结构就能判定，误报为零。
//
// 与之相对，子类型关系（`Object o = str`）需要完整的类层次才能判，这里不查；
// 数值加宽（`long x = i`、`float f = i`）是合法的，也不查。

// typeClass 把类型归成三档：基本类型 / 引用类型 / 未知。
// 未知一律放行 —— 反编译器在信息不足时保留 TUnknown 是正常且诚实的。
type typeClass int

const (
	tcUnknown typeClass = iota
	tcPrim
	tcRef
)

func classify(t Type) typeClass {
	switch {
	case t.IsUnknown() || t.IsVoid():
		return tcUnknown
	case t.IsRef():
		return tcRef
	default:
		return tcPrim
	}
}

// incoherence 描述一处类型不自洽。
type incoherence struct {
	kind string
	text string
}

// checkCoherence 扫描一个方法体，返回全部不自洽之处。
func checkCoherence(body Block) []incoherence {
	var out []incoherence
	var walkBlock func(b Block)

	checkExpr := func(e Expr) {
		walkExpr(e, func(x Expr) bool {
			b, ok := x.(*BinExpr)
			if !ok {
				return true
			}
			cx, cy := classify(b.X.Type()), classify(b.Y.Type())
			switch b.Op {
			case "<", "<=", ">", ">=":
				// 关系运算的两边必须都是数值。引用类型不用说，
				// boolean 也不行 —— `z <= false` 是典型的 phi 误合并残留。
				for _, s := range []struct {
					c typeClass
					t Type
				}{{cx, b.X.Type()}, {cy, b.Y.Type()}} {
					if s.c == tcRef || s.t.Desc == "Z" {
						out = append(out, incoherence{
							kind: "关系运算的操作数不是数值",
							text: fmt.Sprintf("%s %s %s（%s %s %s）",
								ExprString(b.X), b.Op, ExprString(b.Y),
								b.X.Type().Java(), b.Op, b.Y.Type().Java()),
						})
						break
					}
				}
			case "==", "!=":
				// 相等比较可以是引用比引用、数值比数值，但不能混
				if cx != tcUnknown && cy != tcUnknown && cx != cy {
					out = append(out, incoherence{
						kind: "相等比较跨越基本类型与引用类型",
						text: fmt.Sprintf("%s %s %s（%s %s %s）",
							ExprString(b.X), b.Op, ExprString(b.Y),
							b.X.Type().Java(), b.Op, b.Y.Type().Java()),
					})
				}
			case "&", "|", "^", "<<", ">>", ">>>", "+", "-", "*", "/", "%":
				if cx == tcRef && b.Op != "+" || cy == tcRef && b.Op != "+" {
					// 字符串拼接是 `+` 的合法用法，其余算术/位运算不接受引用
					out = append(out, incoherence{
						kind: "算术运算的操作数是引用类型",
						text: fmt.Sprintf("%s %s %s（%s %s %s）",
							ExprString(b.X), b.Op, ExprString(b.Y),
							b.X.Type().Java(), b.Op, b.Y.Type().Java()),
					})
				}
			}
			return true
		})
	}

	checkAssign := func(lhs Type, rhs Expr, what string) {
		cl, cr := classify(lhs), classify(rhs.Type())
		if cl == tcUnknown || cr == tcUnknown || cl == cr {
			return
		}
		out = append(out, incoherence{
			kind: what,
			text: fmt.Sprintf("%s <- %s（%s）", lhs.Java(), rhs.Type().Java(), ExprString(rhs)),
		})
	}

	walkBlock = func(b Block) {
		for _, st := range b {
			switch n := st.(type) {
			case *AssignStmt:
				if v, ok := n.LHS.(*Var); ok && n.Op == "" {
					checkAssign(v.T, n.RHS, "赋值跨越基本类型与引用类型")
				}
			case *DeclStmt:
				if n.Init != nil {
					checkAssign(n.V.T, n.Init, "声明初始化跨越基本类型与引用类型")
				}
			}
			for _, slot := range allExprSlots(st) {
				if *slot != nil {
					checkExpr(*slot)
				}
			}
			for _, cb := range childBlocks(st) {
				walkBlock(*cb)
			}
		}
	}
	walkBlock(body)
	return out
}

func TestTypeCoherence(t *testing.T) {
	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	byKind := map[string]int{}
	total, methods := 0, 0
	shown := 0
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
				bad := checkCoherence(m.Body)
				for _, b := range bad {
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
		t.Logf("  %-40s %d", k, byKind[k])
	}
	t.Logf("检查 %d 个方法体，类型不自洽 %d 处", methods, total)
}

// TestPhiPruneEffect 守住剪枝本身：placePhis 曾经收下 live 参数却没使用，
// 编译不报错（Go 允许未使用的参数），测试全绿，只有输出里能看出问题。
// 这里直接比对两种模式下的 phi 数量，让「剪枝失效」立刻暴露。
func TestPhiPruneEffect(t *testing.T) {
	files := loadDexFiles(t)
	f := files["Annotation_classes.dex"]
	if f == nil {
		t.Skip("缺少样本")
	}
	cd, ok := f.FindClassDef("Landroid/arch/lifecycle/ClassesInfoCache;")
	if !ok {
		t.Skip("缺少目标类")
	}
	cdata := f.ClassData(cd.ClassDataOff)
	all := append(append([]dex.EncodedMethod{}, cdata.DirectMethods...), cdata.VirtualMethods...)
	for _, em := range all {
		if f.String(f.MethodID(em.MethodIdx).NameIdx) != "createInfo" {
			continue
		}
		ci := f.CodeItem(em.CodeOff)
		count := func(prune bool) int {
			g := BuildCFG(f, ci)
			d := ComputeDom(g)
			nregs := int(ci.RegistersSize)
			s := newSSA(g, d, nregs)
			var live *liveInfo
			if prune {
				live = computeLiveness(g, nregs)
			}
			s.placePhis(collectDefSites(g, nregs), live)
			n := 0
			for _, b := range g.Blocks {
				n += len(b.Phis)
			}
			return n
		}
		raw, pruned := count(false), count(true)
		t.Logf("createInfo: 未剪枝 %d 个 phi，剪枝后 %d 个", raw, pruned)
		if pruned >= raw {
			t.Errorf("剪枝没有生效：%d -> %d", raw, pruned)
		}
	}
}
