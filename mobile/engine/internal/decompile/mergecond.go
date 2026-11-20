package decompile

// 短路条件合并（short-circuit recovery）。
//
// 源码里的 `if (a == null || b < 0)` 在 Dalvik 里是两个独立的条件块：
//
//	A: if-eqz p2 -> R      # a == null，成立就直接去 R
//	B: if-ltz p3 -> R      # 否则再看 b < 0
//	C: return foo(p2, p3)
//	R: return 0
//
// A 和 B 都指向 R。结构化器一次只看一个条件块，走到 A 时把 R 摊进 then 分支，
// 轮到 B 时 R 已经输出过了，只能退化成一句 `// goto L000b（无法结构化的跳转）`
// —— 那条分支于是既不返回值也不做事，输出的代码不可编译，语义也丢了：
//
//	if (obj == null) {
//	    L000b: { return 0; }
//	} else if (i < 0) {
//	    // goto L000b  （无法结构化的跳转，目标是同方法内的标签 L000b）
//	} else {
//	    return ((BDMediaDataReader) obj).close(i);
//	}
//
// 在结构化之前把这种形状合回一个复合条件，上面那段就变回源码本来的样子。
// 这不是「让输出好看一点」的美化：a2dp.Vol 的 1353 个类里有 180 个（13.3%）
// 命中这个模式，共 1191 处，每一处都是一段错的代码。
//
// 变换本身是保语义的，理由正是 && 和 || 的短路求值：Java 里 c1 为假就不会
// 计算 c2，和原控制流「A 不成立才走到 B」完全一致。所以即使 c2 里内联了
// 带副作用的调用，合并后的求值次数和顺序也不变。

// mergeConditions 反复合并短路条件对，返回是否改动过图。
//
// 改了图就要重算支配树 —— 调用方负责（见 pipeline.go）。
func mergeConditions(g *CFG) bool {
	if len(g.Blocks) == 0 {
		return false
	}
	changed := false
	// 链式条件（a || b || c）要合并多次，每轮至少消掉一个块，按块数封顶
	for round := 0; round < len(g.Blocks)+1; round++ {
		// 前驱表和定义位置都必须每轮重算：合并 a||b 之后，第三个条件块的
		// 唯一前驱从 b 变成了 a，拿着上一轮的 Preds 判断会一直判它「还有
		// 别的前驱」，于是 a||b||c 永远只合得动前两个。
		rebuildPreds(g)
		defs := defBlocks(g)
		did := false
		for _, a := range g.Blocks {
			if mergeOnce(g, a, defs) {
				did, changed = true, true
			}
		}
		if !did {
			break
		}
	}
	if changed {
		rebuildPreds(g)
	}
	return changed
}

// defBlocks 记录每个变量被赋值的块集合。
//
// 合并只移动语句、不新增赋值，所以整轮下来算一次就够。
func defBlocks(g *CFG) map[*Var][]int {
	defs := map[*Var][]int{}
	for _, b := range g.Blocks {
		for _, st := range b.Stmts {
			as, ok := st.(*AssignStmt)
			if !ok {
				continue
			}
			if v, ok := as.LHS.(*Var); ok {
				defs[v] = appendUnique(defs[v], b.ID)
			}
		}
	}
	return defs
}

// mergeOnce 尝试把 a 和它的一个后继合并成一个复合条件块。
func mergeOnce(g *CFG, a *BasicBlock, defs map[*Var][]int) bool {
	if a.Kind != BlkIf || a.Cond == nil {
		return false
	}
	if a.TrueS < 0 || a.FalseS < 0 || a.TrueS == a.FalseS {
		return false
	}
	// b 在 true 侧还是 false 侧，决定合出来的是 && 还是 ||
	for _, onTrue := range []bool{true, false} {
		bid, oid := a.FalseS, a.TrueS
		if onTrue {
			bid, oid = a.TrueS, a.FalseS
		}
		b := g.Blocks[bid]
		if !mergeable(g, a, b, defs) {
			continue
		}
		// a 和 b 必须共享一个后继，才谈得上是同一个复合条件的两半
		var z int
		switch {
		case b.TrueS == oid:
			z = b.FalseS
		case b.FalseS == oid:
			z = b.TrueS
		default:
			continue
		}
		if z < 0 || z == bid {
			// z == bid 是 b 的自环：b 只有 a 一个前驱却又跳回自己，
			// 合并会把这条回边指向 a，凭空造出一个不存在的循环
			continue
		}

		// b 的语句跟着条件一起挪进 a。放在 a 原有语句之后：它们本来就在
		// a 之后执行，相对顺序不能变。
		a.Stmts = append(a.Stmts, b.Stmts...)
		b.Stmts = nil

		if onTrue {
			// 只有「a 成立 且 b 走向 z」才到得了 z，其余路径全去 o
			a.Cond = andExpr(a.Cond, condTo(b, z))
			a.TrueS, a.FalseS = z, oid
		} else {
			// 「a 成立」或「a 不成立但 b 走向 o」都去 o
			a.Cond = orExpr(a.Cond, condTo(b, oid))
			a.TrueS, a.FalseS = oid, z
		}
		a.Succs = a.Succs[:0]
		a.Succs = appendUnique(a.Succs, a.TrueS)
		a.Succs = appendUnique(a.Succs, a.FalseS)
		// b 不删除，只是变成不可达 —— 删块要重排块号，而支配树、循环、
		// 后支配树全按块号索引（同 threadEmptyBlocks 的处理）
		b.Succs = nil
		b.TrueS, b.FalseS = -1, -1
		b.Cond = nil
		b.Kind = BlkNoFlow
		return true
	}
	return false
}

// mergeable 判断 b 能不能被折进它唯一的前驱 a。
func mergeable(g *CFG, a, b *BasicBlock, defs map[*Var][]int) bool {
	if b.ID == a.ID || b.ID == g.Entry || b.IsHandler {
		return false
	}
	if b.Kind != BlkIf || b.Cond == nil {
		return false
	}
	if b.TrueS < 0 || b.FalseS < 0 || b.TrueS == b.FalseS {
		return false
	}
	// a 之外还有人进 b 的话，b 删不得
	if len(b.Preds) != 1 || b.Preds[0] != a.ID {
		return false
	}
	// b 的条件求值会挪进 a 块。两块受不同的 try 保护时，条件里抛出的异常
	// 会被另一个 handler 接住 —— 那是真的改语义。
	if !sameTry(g, a.ID, b.ID) {
		return false
	}
	return hoistable(a, b, defs)
}

// hoistable 判断 b 的语句能不能提到 a 的条件求值之前。
//
// 合并把 b 的条件并进了 a 的条件，b 里剩下的语句也得跟着挪。它们原本只在
// 「a 的条件不成立」时执行，且排在 a 的条件求值**之后**；挪进 a 之后变成
// 无条件执行，还跑到了 a 的条件前面。两个改动都得站得住脚才行。
//
// 实际拦下来的几乎全是 phi 消解留下的别名赋值 —— `byte[] bArr2 = bArr;`
// 这种。判据卡在这个形状上：
//
//   - 右边只许出现变量和字面量。不是怕抛异常，是怕 a 的条件带副作用：
//     a 的条件推后到赋值之后求值，如果它改掉了右边读的东西（静态字段最典型），
//     赋值拿到的就是另一个值了。只读局部变量就没有这个缝。
//   - 左边的变量不能出现在 a 的条件里，否则 a 的条件会读到被覆盖的新值。
//   - 左边的变量只能在 b 里被赋值过。别处也赋值的话，说明它在 b 之外活着，
//     而「跳过 b 直接去 o」那条路径上现在多了一次覆盖。
func hoistable(a, b *BasicBlock, defs map[*Var][]int) bool {
	if len(b.Stmts) == 0 {
		return true
	}
	inCond := map[*Var]bool{}
	walkVars(a.Cond, func(v *Var) { inCond[v] = true })

	for _, st := range b.Stmts {
		as, ok := st.(*AssignStmt)
		if !ok || as.Op != "" {
			return false
		}
		v, ok := as.LHS.(*Var)
		if !ok || v.IsParam || v.IsThis || v.IsCatch {
			return false
		}
		if inCond[v] {
			return false
		}
		d := defs[v]
		if len(d) != 1 || d[0] != b.ID {
			return false
		}
		if !varsAndConstsOnly(as.RHS) {
			return false
		}
	}
	return true
}

// varsAndConstsOnly 判断表达式是否只由局部变量和字面量组成。
func varsAndConstsOnly(e Expr) bool {
	if e == nil {
		return false
	}
	ok := true
	walkExpr(e, func(x Expr) bool {
		switch x.(type) {
		case *Var, *IntLit, *StrLit, *ClassLit, *NullLit:
		default:
			ok = false
			return false
		}
		return true
	})
	return ok
}

// sameTry 判断两个块是否处在完全相同的 try 区间集合里。
func sameTry(g *CFG, x, y int) bool {
	tx, ty := g.InTry[x], g.InTry[y]
	if len(tx) != len(ty) {
		return false
	}
	// InTry 由 BuildCFG 按 try 下标顺序追加，同一组区间的顺序一致
	for i := range tx {
		if tx[i] != ty[i] {
			return false
		}
	}
	return true
}

// condTo 返回「b 走向 target」所需的条件。target 必须是 b 的某个分支。
func condTo(b *BasicBlock, target int) Expr {
	if b.TrueS == target {
		return b.Cond
	}
	return notExpr(b.Cond)
}

func andExpr(x, y Expr) Expr { return &BinExpr{Op: "&&", X: x, Y: y, T: TBool} }
func orExpr(x, y Expr) Expr  { return &BinExpr{Op: "||", X: x, Y: y, T: TBool} }
