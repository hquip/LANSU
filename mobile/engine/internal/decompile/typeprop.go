package decompile

// 类型传播。
//
// Dalvik 的 const 指令不带类型：`const v0, 0` 可能是 int 0、float 0.0f、
// char '\0'、boolean false 或 null，字节码里完全一样。要打印成源码就必须
// 从上下文倒推。这里做一轮很轻的传播：使用点给出期望类型，沿表达式树往下压，
// 定义点（Var）在还没定型时接受它。
//
// 只往下压不往上推，是刻意的：向上推断会在混淆代码里产生连锁误判，
// 而向下压最坏情况只是某个字面量仍按 int 打印，不会把类型弄错。

type typeProp struct {
	ret Type
}

// PropagateTypes 在结构化后的语句树上做一轮类型传播。
func PropagateTypes(body *Block, ret Type) {
	reconcileVarTypes(body)
	tp := &typeProp{ret: ret}
	tp.block(*body)
}

// reconcileVarTypes 修正「被 const 0 定成 int、其实存的是引用」的变量。
//
// MergeType 在 phi web 合并时已经处理了一部分（见 types.go 里那条 int 撞引用
// 的规则），但两个 Var 不一定经过 phi 相连：`move-object v5, v10` 把一个引用写进
// 此前只被 const 0 写过的寄存器，中间没有任何 phi，v5 就一路挂着 int，
// 输出成 `int i = someWidget;`。
//
// 判据和 MergeType 那条一样：int 家族和引用出现在同一条值链上，只可能是那个
// 兼作 null 的 0。所以在正式传播之前先扫一遍赋值，把左值提成引用类型。
//
// 必须迭代到不动点 —— 修好一个变量会让下一条赋值的右值跟着变成引用。
// 放在传播之前而不是之中，是因为传播只走一趟：类型晚一步定下来，
// 前面那些已经按 int 打印的字面量就改不回 null 了。
func reconcileVarTypes(body *Block) {
	for round := 0; round < 8; round++ {
		changed := false
		eachBlockPost(body, func(b *Block) {
			for _, st := range *b {
				var lhs *Var
				var rhs Expr
				switch n := st.(type) {
				case *AssignStmt:
					if v, ok := n.LHS.(*Var); ok && n.Op == "" {
						lhs, rhs = v, n.RHS
					}
				case *DeclStmt:
					lhs, rhs = n.V, n.Init
				}
				if lhs == nil || rhs == nil {
					continue
				}
				if lhs.T.IsIntLike() && exprType(rhs).IsRef() {
					lhs.T = exprType(rhs)
					changed = true
				}
			}
		})
		if !changed {
			return
		}
	}
}

func (tp *typeProp) block(b Block) {
	for _, st := range b {
		tp.stmt(st)
		for _, cb := range childBlocks(st) {
			tp.block(*cb)
		}
	}
}

func (tp *typeProp) stmt(st Stmt) {
	switch n := st.(type) {
	case *AssignStmt:
		lt := exprType(n.LHS)
		tp.expr(n.RHS, lt)
		// 反向补一次：左值还没定型而右值定了型时，用右值的类型
		if v, ok := n.LHS.(*Var); ok && v.T.IsUnknown() {
			v.T = exprType(n.RHS)
		}
		tp.expr(n.LHS, TUnknown)

	case *DeclStmt:
		if n.Init != nil {
			tp.expr(n.Init, n.V.T)
		}

	case *ExprStmt:
		tp.expr(n.X, TUnknown)

	case *ReturnStmt:
		if n.X != nil {
			tp.expr(n.X, tp.ret)
		}

	case *ThrowStmt:
		tp.expr(n.X, TThrow)

	case *IfStmt:
		tp.expr(n.Cond, TBool)

	case *LoopStmt:
		if n.Cond != nil {
			tp.expr(n.Cond, TBool)
		}
		// Init / Post 不在这里下降：它们是 childBlocks 的一部分，
		// tp.block 已经会走到（见 ir.go 里 LoopStmt 的字段注释）。

	case *SwitchStmt:
		tp.expr(n.X, TInt)

	case *SyncStmt:
		tp.expr(n.X, TObject)

	case *monitorStmt:
		tp.expr(n.X, TObject)
	}
}

// expect 把期望类型施加到表达式上。
func (tp *typeProp) expr(x Expr, want Type) {
	switch n := x.(type) {
	case nil:
		return

	case *IntLit:
		if !want.IsUnknown() && (n.T.IsUnknown() || n.T.Desc == "I" || n.Wide && n.T.Desc == "J") {
			// const / const-wide 的默认 int / long 都只是原始位模式。
			// 宽度必须匹配：32 位常量不能突然变成 double。
			if n.Wide == want.IsWide() {
				n.T = want
			}
		}

	case *NullLit:
		if n.T.IsUnknown() && want.IsRef() {
			n.T = want
		}

	case *Var:
		if n.T.IsUnknown() && !want.IsUnknown() {
			n.T = want
		}

	case *BinExpr:
		switch n.Op {
		case "==", "!=", "<", "<=", ">", ">=":
			// 比较两侧互相约束：一边定型就压给另一边
			a, b := exprType(n.X), exprType(n.Y)
			t := MergeType(a, b)
			tp.expr(n.X, t)
			tp.expr(n.Y, t)
		case "&&", "||":
			tp.expr(n.X, TBool)
			tp.expr(n.Y, TBool)
		case "<<", ">>", ">>>":
			// 移位的右操作数恒为 int
			tp.expr(n.X, n.T)
			tp.expr(n.Y, TInt)
		case "+":
			if n.T.Desc == TString.Desc {
				// 字符串拼接：各项保持自己的类型
				tp.expr(n.X, TUnknown)
				tp.expr(n.Y, TUnknown)
				return
			}
			fallthrough
		default:
			t := n.T
			if t.IsUnknown() {
				t = want
			}
			tp.expr(n.X, t)
			tp.expr(n.Y, t)
		}

	case *UnExpr:
		t := n.T
		if t.IsUnknown() {
			t = want
		}
		tp.expr(n.X, t)

	case *CastExpr:
		tp.expr(n.X, n.From)

	case *InstanceOfExpr:
		tp.expr(n.X, TObject)

	case *CmpExpr:
		t := n.OperandT
		if t.IsUnknown() {
			t = MergeType(exprType(n.X), exprType(n.Y))
		}
		tp.expr(n.X, t)
		tp.expr(n.Y, t)

	case *FieldExpr:
		if n.Obj != nil {
			tp.expr(n.Obj, n.Owner)
		}

	case *ArrayExpr:
		tp.expr(n.Arr, TUnknown)
		tp.expr(n.Idx, TInt)
		// 数组类型已知时可以定下元素类型
		at := exprType(n.Arr)
		if len(at.Desc) > 1 && at.Desc[0] == '[' && n.ET.IsUnknown() {
			n.ET = Type{at.Desc[1:]}
		}

	case *ArrayLenExpr:
		tp.expr(n.Arr, TUnknown)

	case *NewArrayExpr:
		tp.expr(n.Size, TInt)

	case *NewMultiArrayExpr:
		for _, s := range n.Sizes {
			tp.expr(s, TInt)
		}

	case *ArrayInitExpr:
		et := TUnknown
		if len(n.AT.Desc) > 1 && n.AT.Desc[0] == '[' {
			et = Type{n.AT.Desc[1:]}
		}
		for _, el := range n.Elems {
			tp.expr(el, et)
		}

	case *NewObjExpr:
		tp.applyParams(n.Args, n.Sig.Params)

	case *InvokeExpr:
		if n.Recv != nil {
			tp.expr(n.Recv, n.Owner)
		}
		tp.applyParams(n.Args, n.Sig.Params)

	case *TernaryExpr:
		tp.expr(n.C, TBool)
		// 两个分支都是 const 0 时，三元式自己会被定成 int，可它真正的类型
		// 得看使用点：`Animation a = cond ? 0 : 0;` 里那两个 0 都是 null。
		// 交给 MergeType 裁决 —— int 撞引用取引用，正是这里要的。
		t := MergeType(n.T, want)
		tp.expr(n.A, t)
		tp.expr(n.B, t)
		if n.T.IsUnknown() {
			t = MergeType(exprType(n.A), exprType(n.B))
		}
		n.T = t
	}
}

func (tp *typeProp) applyParams(args []Expr, params []Type) {
	for i, a := range args {
		if i < len(params) {
			tp.expr(a, params[i])
		} else {
			tp.expr(a, TUnknown)
		}
	}
}
