package decompile

// 跳转穿透（jump threading）。
//
// 提升和内联之后会剩下一批**空的转发块**：块里一条语句都没有，只有一个无条件
// 后继。它们的来源是编译器而不是源码 —— d8 为了让 try 区间、switch 分支表、
// 循环出口对齐，会插入纯 goto 的中转块；`return-void` 被去掉后也会留下空壳。
//
// 这些块在结构化阶段是纯粹的噪声：它们给控制流图添了额外的汇合点，让原本
// 规整的 if/else 变成「多入口区域」，于是被判成不可归约，输出里冒出
// `L0030: { // goto L0025 }` 这种谁也看不懂的标签段。把边直接接到目标上，
// 图的形状就回到源码本来的样子了。
//
// 时机必须在 phi 消解之后：phi 的参数与 Preds 一一对应，改前驱表就得同步改
// phi 参数。消解之后没有 phi 了，只需要重接边。
//
// 空块不做删除，只是变成不可达 —— 删除要重排所有块号，而支配树、循环、
// 后支配树全都按块号索引。留在原地让 Reachable 把它滤掉，代价只是一点内存。

// threadEmptyBlocks 反复把「空的单出口块」从控制流里摘掉，返回是否改动过图。
//
// 摘除条件（缺一不可）：
//   - 块内没有任何语句，也没有分支条件 —— 有语句就不能跳过；
//   - 恰好一个正常后继，且不是自环；
//   - 不是入口块，也不是 handler 入口 —— handler 入口是异常边的落点，
//     摘掉它异常就没地方去了；
//   - 摘除后不会让某个条件分支的两个后继变成同一个块。
//
// 最后一条是为了不碰「条件本身」。`if (foo() != 0)` 里的条件表达式可能内联进了
// 带副作用的调用，两个分支合一之后这条件就没地方放了，只能丢掉——那是真丢代码。
// 与其在这里做判断，不如放过这种块，交给结构化阶段照常处理。
func threadEmptyBlocks(g *CFG) bool {
	if len(g.Blocks) == 0 {
		return false
	}
	changed := false
	// 链式转发（空块指向空块）需要多轮；轮数按块数封顶，防止环形转发死循环
	for round := 0; round < len(g.Blocks)+1; round++ {
		did := false
		for _, b := range g.Blocks {
			t, ok := forwardTarget(g, b)
			if !ok {
				continue
			}
			if !redirectPreds(g, b.ID, t) {
				continue
			}
			did, changed = true, true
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

// forwardTarget 判断 b 是不是纯转发块，是则返回它的唯一后继。
func forwardTarget(g *CFG, b *BasicBlock) (int, bool) {
	if b.ID == g.Entry || b.IsHandler {
		return 0, false
	}
	if len(b.Stmts) != 0 || b.Cond != nil || b.SwSel != nil {
		return 0, false
	}
	if len(b.Succs) != 1 {
		return 0, false
	}
	t := b.Succs[0]
	if t < 0 || t >= len(g.Blocks) || t == b.ID {
		return 0, false
	}
	return t, true
}

// redirectPreds 把所有指向 from 的正常边改指向 to，返回是否真的改了。
//
// 只要有一个前驱因为「会让两个分支重合」而拒绝改接，其余前驱照样改 ——
// 部分穿透同样是合法的图变换，剩下那条边下一轮还有机会。
func redirectPreds(g *CFG, from, to int) bool {
	changed := false
	for _, p := range g.Blocks {
		if p.ID == from {
			continue
		}
		switch p.Kind {
		case BlkIf:
			if p.TrueS == from && p.FalseS != to {
				p.TrueS = to
				changed = true
			}
			if p.FalseS == from && p.TrueS != to {
				p.FalseS = to
				changed = true
			}
		case BlkSwitch:
			// switch 的多个分支落到同一个块是合法的（case 穿透），
			// 不需要 BlkIf 那条限制
			for i, s := range p.SwitchTargets {
				if s == from {
					p.SwitchTargets[i] = to
					changed = true
				}
			}
			if p.SwitchDefault == from {
				p.SwitchDefault = to
				changed = true
			}
		}
		// 同步 Succs：条件分支要以 TrueS/FalseS 为准重建，
		// 其余情况直接替换
		if p.Kind == BlkIf {
			ns := p.Succs[:0]
			if p.TrueS >= 0 {
				ns = appendUnique(ns, p.TrueS)
			}
			if p.FalseS >= 0 {
				ns = appendUnique(ns, p.FalseS)
			}
			p.Succs = ns
			continue
		}
		for i, s := range p.Succs {
			if s == from {
				p.Succs[i] = to
				changed = true
			}
		}
		p.Succs = dedupInts(p.Succs)
	}
	return changed
}

func dedupInts(s []int) []int {
	if len(s) < 2 {
		return s
	}
	out := s[:0]
	for _, v := range s {
		out = appendUnique(out, v)
	}
	return out
}

// rebuildPreds 按当前的后继表重算前驱表（含异常边的目标）。
func rebuildPreds(g *CFG) {
	for _, b := range g.Blocks {
		b.Preds = nil
	}
	for _, b := range g.Blocks {
		for _, s := range b.Succs {
			if s >= 0 && s < len(g.Blocks) {
				g.Blocks[s].Preds = appendUnique(g.Blocks[s].Preds, b.ID)
			}
		}
	}
}
