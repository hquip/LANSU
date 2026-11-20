package decompile

// 表达式内联：把「只用一次」的 SSA 定义搬回使用点。
//
// Dalvik 一条指令只做一件事，所以 `sb.append("x")` 在字节码里是
//   const-string v1, "x"
//   invoke-virtual {v0, v1}, StringBuilder->append(...)
// 内联后才会还原成一行 Java。这一步做得好不好，直接决定输出像不像人写的。
//
// 安全边界（比 androguard DAD 严格，因为它的 propagation 会把带副作用的
// 表达式跨语句搬运，偶尔改变求值顺序）：
//   1. 只在同一个基本块内搬；
//   2. 定义与使用之间的语句必须是纯的，或者两者相邻；
//   3. 使用点之前求值的子表达式不能有副作用或抛异常；
//   4. 有副作用的 RHS 不能搬进短路操作数或三元分支。

// countUses 统计每个 Var 的使用次数（含 phi 参数与分支条件）。
func countUses(g *CFG) {
	for _, b := range g.Blocks {
		for _, st := range b.Stmts {
			forEachUse(st, func(v *Var) { v.Uses++ })
		}
		if b.Cond != nil {
			walkVars(b.Cond, func(v *Var) { v.Uses++ })
		}
		if b.SwSel != nil {
			walkVars(b.SwSel, func(v *Var) { v.Uses++ })
		}
		for _, p := range b.Phis {
			for _, a := range p.Args {
				if a != nil {
					a.Uses++
				}
			}
		}
	}
}

func walkVars(e Expr, fn func(*Var)) {
	walkExpr(e, func(x Expr) bool {
		if v, ok := x.(*Var); ok {
			fn(v)
		}
		return true
	})
}

// forEachUse 遍历语句里所有「读」到的变量（赋值左侧的目标变量不算读）。
func forEachUse(st Stmt, fn func(*Var)) {
	switch n := st.(type) {
	case *AssignStmt:
		if _, isVar := n.LHS.(*Var); !isVar {
			walkVars(n.LHS, fn)
		}
		walkVars(n.RHS, fn)
	case *ExprStmt:
		walkVars(n.X, fn)
	case *ReturnStmt:
		if n.X != nil {
			walkVars(n.X, fn)
		}
	case *ThrowStmt:
		walkVars(n.X, fn)
	case *monitorStmt:
		walkVars(n.X, fn)
	case *SyncStmt:
		walkVars(n.X, fn)
	case *SwitchStmt:
		walkVars(n.X, fn)
	}
}

// stmtExprs 返回语句里可被替换的表达式槽位。
func stmtExprs(st Stmt) []*Expr {
	switch n := st.(type) {
	case *AssignStmt:
		if _, isVar := n.LHS.(*Var); isVar {
			return []*Expr{&n.RHS}
		}
		return []*Expr{&n.LHS, &n.RHS}
	case *ExprStmt:
		return []*Expr{&n.X}
	case *ReturnStmt:
		if n.X != nil {
			return []*Expr{&n.X}
		}
	case *ThrowStmt:
		return []*Expr{&n.X}
	case *monitorStmt:
		return []*Expr{&n.X}
	}
	return nil
}

// stmtHasSideEffect 判断语句是否有副作用（写内存 / 调用 / 抛异常）。
func stmtHasSideEffect(st Stmt) bool {
	switch n := st.(type) {
	case *AssignStmt:
		if _, isVar := n.LHS.(*Var); !isVar {
			return true // 写字段或数组元素
		}
		return hasSideEffect(n.RHS) || mayThrow(n.RHS)
	case *ExprStmt, *ThrowStmt, *monitorStmt, *SyncStmt:
		return true
	case *ReturnStmt:
		return true
	}
	return false
}

// inlineBlock 在单个块内做内联。
func inlineBlock(b *BasicBlock) {
	stmts := b.Stmts
	// defIdx: Var -> 它在本块内的定义语句下标
	defIdx := make(map[*Var]int, len(stmts))
	for i, st := range stmts {
		if as, ok := st.(*AssignStmt); ok {
			if v, ok := as.LHS.(*Var); ok {
				defIdx[v] = i
			}
		}
	}
	dead := make([]bool, len(stmts))

	// 从后往前扫，让链式内联一次成型：
	// t1 = a + b; t2 = t1 * c; return t2  ->  return (a + b) * c
	for i := len(stmts) - 1; i >= 0; i-- {
		if dead[i] {
			continue
		}
		st := stmts[i]
		// 逐个可替换位置尝试
		for _, slot := range stmtExprs(st) {
			inlineWithin(b, stmts, dead, defIdx, slot, i)
		}
	}

	// 条件与 switch 选择子挂在块尾，视作最后一条语句
	if b.Cond != nil {
		inlineWithin(b, stmts, dead, defIdx, &b.Cond, len(stmts))
	}
	if b.SwSel != nil {
		inlineWithin(b, stmts, dead, defIdx, &b.SwSel, len(stmts))
	}

	out := stmts[:0]
	for i, st := range stmts {
		if dead[i] {
			continue
		}
		out = append(out, st)
	}
	b.Stmts = out
}

// inlineWithin 递归地在表达式 *slot 里寻找可内联的变量。
func inlineWithin(b *BasicBlock, stmts Block, dead []bool, defIdx map[*Var]int, slot *Expr, useIdx int) {
	if *slot == nil {
		return
	}
	if v, ok := (*slot).(*Var); ok {
		if rep, ok := inlineCandidate(b, stmts, dead, defIdx, v, useIdx); ok {
			*slot = rep
			// 新搬进来的表达式内部还可能有可内联的变量
			inlineChildren(b, stmts, dead, defIdx, *slot, useIdx)
		}
		return
	}
	inlineChildren(b, stmts, dead, defIdx, *slot, useIdx)
}

func inlineChildren(b *BasicBlock, stmts Block, dead []bool, defIdx map[*Var]int, e Expr, useIdx int) {
	if c, ok := e.(*CmpExpr); ok && c.Float {
		// 未能折叠成直接比较的浮点 cmp 会展开为两个比较。保留操作数的
		// 寄存器定义，避免把调用、字段读取等搬进去后求值两次；常量传播
		// 仍可复制字面量。Cleanup 展开后会按真实使用次数再做一次内联。
		return
	}
	for _, slot := range childSlots(e) {
		inlineWithin(b, stmts, dead, defIdx, slot, useIdx)
	}
}

// childSlots 返回表达式的可写子节点槽位。
func childSlots(e Expr) []*Expr {
	switch n := e.(type) {
	case *BinExpr:
		return []*Expr{&n.X, &n.Y}
	case *UnExpr:
		return []*Expr{&n.X}
	case *CastExpr:
		return []*Expr{&n.X}
	case *InstanceOfExpr:
		return []*Expr{&n.X}
	case *CmpExpr:
		return []*Expr{&n.X, &n.Y}
	case *FieldExpr:
		if n.Obj != nil {
			return []*Expr{&n.Obj}
		}
	case *ArrayExpr:
		return []*Expr{&n.Arr, &n.Idx}
	case *ArrayLenExpr:
		return []*Expr{&n.Arr}
	case *NewArrayExpr:
		return []*Expr{&n.Size}
	case *NewMultiArrayExpr:
		out := make([]*Expr, len(n.Sizes))
		for i := range n.Sizes {
			out[i] = &n.Sizes[i]
		}
		return out
	case *ArrayInitExpr:
		out := make([]*Expr, len(n.Elems))
		for i := range n.Elems {
			out[i] = &n.Elems[i]
		}
		return out
	case *NewObjExpr:
		out := make([]*Expr, len(n.Args))
		for i := range n.Args {
			out[i] = &n.Args[i]
		}
		return out
	case *InvokeExpr:
		out := make([]*Expr, 0, len(n.Args)+1)
		if n.Recv != nil {
			out = append(out, &n.Recv)
		}
		for i := range n.Args {
			out = append(out, &n.Args[i])
		}
		return out
	case *TernaryExpr:
		return []*Expr{&n.C, &n.A, &n.B}
	}
	return nil
}

// inlineCandidate 判断 v 能否被它的定义式替换。
func inlineCandidate(b *BasicBlock, stmts Block, dead []bool, defIdx map[*Var]int, v *Var, useIdx int) (Expr, bool) {
	if v == nil || v.IsParam || v.IsThis || v.Inlined {
		return nil, false
	}
	if v.Uses != 1 || v.Escapes {
		return nil, false
	}
	di, ok := defIdx[v]
	if !ok || di >= useIdx || dead[di] {
		return nil, false
	}
	as, ok := stmts[di].(*AssignStmt)
	if !ok {
		return nil, false
	}
	rhs := as.RHS
	if rhs == nil {
		return nil, false
	}
	if _, isRaw := rhs.(*RawExpr); isRaw {
		// 兜底表达式不内联，保持可见
		return nil, false
	}
	impure := hasSideEffect(rhs) || mayThrow(rhs)
	// 定义与使用之间不能横着别的副作用语句
	for k := di + 1; k < useIdx && k < len(stmts); k++ {
		if dead[k] {
			continue
		}
		if stmtHasSideEffect(stmts[k]) {
			return nil, false
		}
	}
	if impure {
		// 有副作用的表达式只允许往后挪过纯语句（上面已保证），
		// 但绝不允许跨越块边界或被复制。
		if useIdx > len(stmts) {
			return nil, false
		}
		var slots []*Expr
		if useIdx < len(stmts) {
			slots = allExprSlots(stmts[useIdx])
		} else {
			slots = []*Expr{&b.Cond, &b.SwSel}
		}
		// 已内联的定义不再出现在语句序列里，仍可能在本语句的前一个
		// 操作数里执行。检查当前表达式树才能保住调用和异常的先后顺序。
		if !inlinePreservesEvaluation(slots, v) {
			return nil, false
		}
	}
	dead[di] = true
	v.Inlined = true
	return rhs, true
}

// dropFoldedCtors 删除已经被折叠进 new Foo(...) 的裸 new-instance 赋值。
func dropFoldedCtors(g *CFG) {
	for _, b := range g.Blocks {
		out := b.Stmts[:0]
		for _, st := range b.Stmts {
			if as, ok := st.(*AssignStmt); ok {
				if v, ok := as.LHS.(*Var); ok && v.CtorFolded {
					if _, isNew := as.RHS.(*NewExpr); isNew {
						continue
					}
				}
			}
			out = append(out, st)
		}
		b.Stmts = out
	}
}

// deadCodeElim 删除结果没人用、没有副作用且不会抛异常的赋值。
// 调用和对象构造可以降级成 ExprStmt；除法、数组读取、强转等必须保留
// 赋值，因为它们会抛异常，而且不是合法的 Java 独立表达式语句。
func deadCodeElim(g *CFG) {
	changed := true
	for round := 0; changed && round < 4; round++ {
		changed = false
		for _, b := range g.Blocks {
			out := b.Stmts[:0]
			for _, st := range b.Stmts {
				as, ok := st.(*AssignStmt)
				if !ok {
					out = append(out, st)
					continue
				}
				v, ok := as.LHS.(*Var)
				// IsCatch 和形参 / this 一样，是不能改写的定义点。
				// move-exception 的占位赋值右值是个不透明的 RawExpr，
				// hasSideEffect 会保守地判它有副作用，于是空 catch 体
				// （异常变量一次都没读）会被下面改写成 ExprStmt ——
				// 而 dropCatchPlaceholders 只认 AssignStmt，认不出来了，
				// 最后在 catch 体里打出一句裸 `;`。语料里 184 处。
				if !ok || v.Uses > 0 || v.IsParam || v.IsThis || v.IsCatch {
					out = append(out, st)
					continue
				}
				if hasSideEffect(as.RHS) || mayThrow(as.RHS) {
					if inv, ok := as.RHS.(*InvokeExpr); ok && inv.Kind == InvokePolymorphic && !inv.Sig.Ret.IsVoid() {
						// invokeExact 的返回描述符由 Java 的强转决定，必须保留
						// 接收赋值；独立调用会变成 void，裸强转不是合法语句。
						out = append(out, st)
						continue
					}
					switch as.RHS.(type) {
					case *InvokeExpr, *NewObjExpr, *NewExpr:
						out = append(out, &ExprStmt{X: as.RHS, Addr: as.Addr})
						changed = true
					default:
						out = append(out, st)
					}
					continue
				}
				// 真死代码：删掉，并把它引用的变量使用计数减回去
				walkVars(as.RHS, func(u *Var) {
					if u.Uses > 0 {
						u.Uses--
					}
				})
				changed = true
			}
			b.Stmts = out
		}
	}
}

// markEscapes 标记跨块使用的变量（不能内联）。
func markEscapes(g *CFG) {
	for _, b := range g.Blocks {
		use := func(v *Var) {
			if v.Def != nil && v.DefBlk != b.ID {
				v.Escapes = true
			}
			if v.Def == nil && !v.IsParam && !v.IsThis {
				v.Escapes = true
			}
		}
		for _, st := range b.Stmts {
			forEachUse(st, use)
		}
		if b.Cond != nil {
			walkVars(b.Cond, use)
		}
		if b.SwSel != nil {
			walkVars(b.SwSel, use)
		}
		for _, p := range b.Phis {
			for _, a := range p.Args {
				if a != nil {
					a.Escapes = true
				}
			}
			if p.Dst != nil {
				p.Dst.Escapes = true
			}
		}
	}
}

// ---------- 常量传播 ----------

// propagateConsts 把「只有一处定义、且定义式是字面量」的变量替换成字面量本身。
//
// 单次使用内联覆盖不到这种情况：`const v0, 4` 经常被多处复用（数组长度、循环上界、
// 位掩码），Uses > 1 就不内联，输出里于是到处是 `new byte[i]` 这种没有信息量的
// 中间变量，连带把数组字面量还原也挡住了。
//
// 字面量不依赖任何程序状态，复制到任意位置都不改变语义，所以可以无视使用次数和
// 跨块逃逸。每处使用都克隆一份 —— 类型传播会就地改写字面量的类型
// （同一个 0 在这里是 int、在那里是 null），共享同一个节点会互相串味。
func propagateConsts(g *CFG) {
	for round := 0; round < 8; round++ {
		if !propagateConstsOnce(g) {
			return
		}
	}
}

func propagateConstsOnce(g *CFG) bool {
	defCount := map[*Var]int{}
	defRHS := map[*Var]Expr{}
	for _, b := range g.Blocks {
		for _, st := range b.Stmts {
			as, ok := st.(*AssignStmt)
			if !ok {
				continue
			}
			if v, ok := as.LHS.(*Var); ok {
				defCount[v]++
				defRHS[v] = as.RHS
			}
		}
	}
	konst := map[*Var]Expr{}
	for v, n := range defCount {
		if n == 1 && !v.IsParam && !v.IsThis && isLiteral(defRHS[v]) {
			konst[v] = defRHS[v]
		}
	}
	if len(konst) == 0 {
		return false
	}

	changed := false
	var walk func(slot *Expr)
	walk = func(slot *Expr) {
		if *slot == nil {
			return
		}
		for _, c := range childSlots(*slot) {
			walk(c)
		}
		v, ok := (*slot).(*Var)
		if !ok {
			return
		}
		lit, ok := konst[v]
		if !ok {
			return
		}
		*slot = cloneLit(lit)
		if v.Uses > 0 {
			v.Uses--
		}
		changed = true
	}
	for _, b := range g.Blocks {
		for _, st := range b.Stmts {
			// allExprSlots 对 `v = ...` 只给出 RHS，定义点的 LHS 不会被改掉
			for _, slot := range allExprSlots(st) {
				walk(slot)
			}
		}
		if b.Cond != nil {
			walk(&b.Cond)
		}
		if b.SwSel != nil {
			walk(&b.SwSel)
		}
	}
	return changed
}

// isLiteral 判断表达式是不是可以自由复制的字面量。
func isLiteral(e Expr) bool {
	switch e.(type) {
	case *IntLit, *StrLit, *NullLit, *ClassLit:
		return true
	}
	return false
}

// cloneLit 复制一份字面量节点。
func cloneLit(e Expr) Expr {
	switch n := e.(type) {
	case *IntLit:
		c := *n
		return &c
	case *StrLit:
		c := *n
		return &c
	case *NullLit:
		c := *n
		return &c
	case *ClassLit:
		c := *n
		return &c
	}
	return e
}
