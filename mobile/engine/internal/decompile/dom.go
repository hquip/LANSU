package decompile

// 支配树与循环识别。
//
// 用 Cooper-Harvey-Kennedy 的迭代算法算支配点：实现只有几十行，
// 在 RPO 序上收敛通常 2-3 轮，实测比 Lengauer-Tarjan 更快（块数 < 10 万时）。

// DomInfo 保存支配关系。
type DomInfo struct {
	IDom     []int   // 直接支配者，entry 为自身
	RPO      []int   // 逆后序
	RPONum   []int   // 块号 -> RPO 序号，-1 表示不可达
	Children [][]int // 支配树孩子
	Frontier [][]int // 支配边界
}

// ComputeDom 计算支配树。
func ComputeDom(g *CFG) *DomInfo {
	n := len(g.Blocks)
	d := &DomInfo{
		IDom:     make([]int, n),
		RPONum:   make([]int, n),
		Children: make([][]int, n),
		Frontier: make([][]int, n),
	}
	for i := range d.IDom {
		d.IDom[i] = -1
		d.RPONum[i] = -1
	}
	if n == 0 {
		return d
	}
	d.RPO = g.RPO()
	for i, b := range d.RPO {
		d.RPONum[b] = i
	}
	d.IDom[g.Entry] = g.Entry

	intersect := func(a, b int) int {
		for a != b {
			for d.RPONum[a] > d.RPONum[b] {
				a = d.IDom[a]
				if a < 0 {
					return b
				}
			}
			for d.RPONum[b] > d.RPONum[a] {
				b = d.IDom[b]
				if b < 0 {
					return a
				}
			}
		}
		return a
	}

	for changed := true; changed; {
		changed = false
		for _, v := range d.RPO {
			if v == g.Entry {
				continue
			}
			newIdom := -1
			for _, p := range g.predsWithExc(v) {
				if d.RPONum[p] < 0 || d.IDom[p] < 0 {
					continue
				}
				if newIdom < 0 {
					newIdom = p
				} else {
					newIdom = intersect(p, newIdom)
				}
			}
			if newIdom >= 0 && d.IDom[v] != newIdom {
				d.IDom[v] = newIdom
				changed = true
			}
		}
	}

	for _, v := range d.RPO {
		if v != g.Entry && d.IDom[v] >= 0 {
			d.Children[d.IDom[v]] = append(d.Children[d.IDom[v]], v)
		}
	}

	// 支配边界（Cytron 算法）
	for _, v := range d.RPO {
		preds := g.predsWithExc(v)
		if len(preds) < 2 {
			continue
		}
		for _, p := range preds {
			if d.RPONum[p] < 0 {
				continue
			}
			r := p
			for r != d.IDom[v] && r >= 0 {
				d.Frontier[r] = appendUnique(d.Frontier[r], v)
				if r == d.IDom[r] {
					break
				}
				r = d.IDom[r]
			}
		}
	}
	return d
}

// predsWithExc 返回包含异常边在内的前驱。
// CFG.Preds 只记了正常边，异常边这里现算（handler 块的前驱是整个 try 区间）。
func (g *CFG) predsWithExc(v int) []int {
	b := g.Blocks[v]
	if !b.IsHandler {
		return b.Preds
	}
	out := append([]int{}, b.Preds...)
	for _, o := range g.Blocks {
		for _, e := range o.ExcSuccs {
			if e == v {
				out = appendUnique(out, o.ID)
			}
		}
	}
	return out
}

// Dominates 判断 a 是否支配 b。
func (d *DomInfo) Dominates(a, b int) bool {
	if a == b {
		return true
	}
	for x := b; x >= 0; {
		p := d.IDom[x]
		if p == x {
			return false
		}
		if p == a {
			return true
		}
		x = p
	}
	return false
}

// ---------- 循环 ----------

// Loop 是一个自然循环。
type Loop struct {
	Header  int
	Latches []int        // 回边源
	Body    map[int]bool // 循环体（含 header）
	Exits   []int        // 从循环体跳出去的目标块
	Parent  *Loop
	Depth   int
	Label   string
}

// LoopInfo 保存全部循环。
type LoopInfo struct {
	Loops    []*Loop
	ByHeader map[int]*Loop
	Of       []*Loop // 块 -> 最内层循环
}

// FindLoops 识别自然循环。回边定义：v -> h 且 h 支配 v。
func FindLoops(g *CFG, d *DomInfo) *LoopInfo {
	li := &LoopInfo{ByHeader: map[int]*Loop{}, Of: make([]*Loop, len(g.Blocks))}
	for _, b := range g.Blocks {
		if d.RPONum[b.ID] < 0 {
			continue
		}
		for _, s := range b.AllSuccs() {
			if s < 0 || d.RPONum[s] < 0 {
				continue
			}
			if d.Dominates(s, b.ID) {
				lp := li.ByHeader[s]
				if lp == nil {
					lp = &Loop{Header: s, Body: map[int]bool{s: true}}
					li.ByHeader[s] = lp
					li.Loops = append(li.Loops, lp)
				}
				lp.Latches = append(lp.Latches, b.ID)
				collectLoopBody(g, lp, b.ID)
			}
		}
	}
	// 嵌套关系：体积小的在内层
	for _, lp := range li.Loops {
		for b := range lp.Body {
			cur := li.Of[b]
			if cur == nil || len(lp.Body) < len(cur.Body) {
				li.Of[b] = lp
			}
		}
	}
	for _, lp := range li.Loops {
		for _, other := range li.Loops {
			if other == lp || !other.Body[lp.Header] || len(other.Body) <= len(lp.Body) {
				continue
			}
			if lp.Parent == nil || len(other.Body) < len(lp.Parent.Body) {
				lp.Parent = other
			}
		}
	}
	for _, lp := range li.Loops {
		for p := lp.Parent; p != nil; p = p.Parent {
			lp.Depth++
		}
		// 出口：循环体内块指向体外的边
		for b := range lp.Body {
			for _, s := range g.Blocks[b].Succs {
				if s >= 0 && !lp.Body[s] {
					lp.Exits = appendUnique(lp.Exits, s)
				}
			}
		}
	}
	return li
}

func collectLoopBody(g *CFG, lp *Loop, latch int) {
	if lp.Body[latch] {
		return
	}
	stack := []int{latch}
	lp.Body[latch] = true
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, p := range g.predsWithExc(v) {
			if !lp.Body[p] {
				lp.Body[p] = true
				stack = append(stack, p)
			}
		}
	}
}

// PostDom 计算后支配（用于找 if 的汇合点）。
// 出口可能有多个（多个 return / throw），这里用虚拟出口 n。
type PostDomInfo struct {
	IPDom []int // 后支配树父节点，-1 表示无（不可达或就是出口）
	order []int
	num   []int
}

// ComputePostDom 计算后支配树（正常边 + 异常边）。
func ComputePostDom(g *CFG) *PostDomInfo {
	return computePostDom(g, func(b *BasicBlock) []int { return b.AllSuccs() })
}

// ComputeNormalPostDom 只走正常边，忽略异常边。
//
// 求 if 的汇合点必须用这一棵。try 区里每个块都有一条通向 handler 的异常边，
// 于是「从这里出发所有路径都会到达」的那个点被推到 handler 与正常流重新汇合
// 之处 —— 对 try 里的 if 来说通常压根不存在，IPDom 直接是 -1。
//
// 汇合点求不出来的后果不是「少优化一点」：结构化器会把汇合块直接摊进先访问到
// 的那条分支，另一条分支只剩一句指向它的 goto，而那个块是正常输出的、身上没有
// 标签。语料里 1664 个方法、4096 处悬空 goto（`// goto L009f` 而全文没有
// `L009f:`）就是这么来的，比「未能结构化」那 153 个方法严重一个数量级。
//
// 忽略异常边是安全的：Java 的 `try { }` 边界由 emitTry 的 bodyStop 独立把守，
// 汇合点若落在受保护区间之外，那里本来就是停止点，region 走不过去。
func ComputeNormalPostDom(g *CFG) *PostDomInfo {
	return computePostDom(g, func(b *BasicBlock) []int { return b.Succs })
}

func computePostDom(g *CFG, succOf func(*BasicBlock) []int) *PostDomInfo {
	n := len(g.Blocks)
	pd := &PostDomInfo{IPDom: make([]int, n), num: make([]int, n)}
	for i := range pd.IPDom {
		pd.IPDom[i] = -1
		pd.num[i] = -1
	}
	if n == 0 {
		return pd
	}

	// 正向后继（含异常边），外加一个编号为 n 的**虚拟出口**，所有出口块都连到它。
	//
	// 虚拟出口不是可有可无的工程细节。没有它，多出口方法（一个 return 一个 throw
	// 是最常见的形态）会得到多棵互不相连的后支配树，每棵树的根自环；Cooper 的
	// intersect 在分属两棵树的节点之间往上爬时永远碰不到公共祖先，
	// `a = IPDom[a]` 在根上原地打转 —— 直接死循环。加了虚拟出口就只有一个根，
	// 任意两点的 IPDom 链必然交汇，intersect 保证终止。
	succ := make([][]int, n+1)
	for i, b := range g.Blocks {
		succ[i] = append([]int(nil), succOf(b)...)
	}
	for _, e := range pickExits(g, succ) {
		succ[e] = append(succ[e], n)
	}

	// 反向图的后继表：rs[v] 是正向图里 v 的全部前驱
	rs := make([][]int, n+1)
	for u := 0; u <= n; u++ {
		for _, v := range succ[u] {
			if v >= 0 && v <= n {
				rs[v] = append(rs[v], u)
			}
		}
	}

	// 从虚拟出口出发做反向 DFS 后序，再逆序得到 RPO。
	// 迭代实现：混淆后的方法可以有几万个块，递归容易吃掉大量栈。
	seen := make([]bool, n+1)
	idx := make([]int, n+1)
	order := make([]int, 0, n+1)
	stack := []int{n}
	seen[n] = true
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		adv := false
		for idx[v] < len(rs[v]) {
			p := rs[v][idx[v]]
			idx[v]++
			if !seen[p] {
				seen[p] = true
				stack = append(stack, p)
				adv = true
				break
			}
		}
		if adv {
			continue
		}
		stack = stack[:len(stack)-1]
		order = append(order, v)
	}
	for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
		order[i], order[j] = order[j], order[i]
	}

	num := make([]int, n+1)
	for i := range num {
		num[i] = -1
	}
	for i, b := range order {
		num[b] = i
	}

	ipdom := make([]int, n+1)
	for i := range ipdom {
		ipdom[i] = -1
	}
	ipdom[n] = n // 虚拟出口是唯一的根

	// intersect 沿 IPDom 链上爬到公共祖先。单根保证链必然收敛到 n。
	intersect := func(a, b int) int {
		for a != b {
			for num[a] > num[b] {
				a = ipdom[a]
				if a < 0 {
					return b
				}
			}
			for num[b] > num[a] {
				b = ipdom[b]
				if b < 0 {
					return a
				}
			}
		}
		return a
	}

	for changed := true; changed; {
		changed = false
		for _, v := range order {
			if v == n {
				continue
			}
			newIpd := -1
			// 反向图里 v 的前驱 = 正向图里 v 的后继
			for _, s := range succ[v] {
				if s < 0 || s > n || num[s] < 0 || ipdom[s] < 0 {
					continue
				}
				if newIpd < 0 {
					newIpd = s
				} else {
					newIpd = intersect(s, newIpd)
				}
			}
			if newIpd >= 0 && ipdom[v] != newIpd {
				ipdom[v] = newIpd
				changed = true
			}
		}
	}

	// 映射回真实块：后支配者是虚拟出口时说明「没有真实汇合点」，记为 -1。
	pd.order = make([]int, 0, n)
	for _, v := range order {
		if v < n {
			pd.order = append(pd.order, v)
			pd.num[v] = num[v]
		}
	}
	for v := 0; v < n; v++ {
		if p := ipdom[v]; p >= 0 && p < n && p != v {
			pd.IPDom[v] = p
		}
	}
	return pd
}

// pickExits 选出反向遍历的起点。
//
// 先取真正的出口块（没有任何后继，含异常后继）；再为「前向可达但走不到任何出口」
// 的区域各补一个伪出口 —— 那是没有正常出路的无限循环，不补的话这些块进不了
// 后支配树，结构化阶段就拿不到汇合点。伪出口按正向 RPO 从后往前挑，优先落在
// 回边源而不是循环头上，得到的树形更贴近源码结构。
func pickExits(g *CFG, succ [][]int) []int {
	n := len(g.Blocks)
	var exits []int
	for i := 0; i < n; i++ {
		if len(succ[i]) == 0 {
			exits = append(exits, i)
		}
	}

	canReach := make([]bool, n)
	mark := func(seeds []int) {
		var stack []int
		for _, s := range seeds {
			if s >= 0 && s < n && !canReach[s] {
				canReach[s] = true
				stack = append(stack, s)
			}
		}
		for len(stack) > 0 {
			v := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, p := range g.predsWithExc(v) {
				if p >= 0 && p < n && !canReach[p] {
					canReach[p] = true
					stack = append(stack, p)
				}
			}
		}
	}
	mark(exits)

	fwd := g.Reachable()
	rpo := g.RPO()
	for {
		pick := -1
		for i := len(rpo) - 1; i >= 0; i-- {
			if b := rpo[i]; b >= 0 && b < n && fwd[b] && !canReach[b] {
				pick = b
				break
			}
		}
		if pick < 0 {
			break
		}
		exits = append(exits, pick)
		mark([]int{pick})
	}

	if len(exits) == 0 {
		exits = []int{n - 1}
	}
	return exits
}

// PostDominates 判断 a 是否后支配 b。
func (pd *PostDomInfo) PostDominates(a, b int) bool {
	if a == b {
		return true
	}
	for x := b; x >= 0; {
		p := pd.IPDom[x]
		if p == x || p < 0 {
			return false
		}
		if p == a {
			return true
		}
		x = p
	}
	return false
}
