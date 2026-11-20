package decompile

import (
	"lansu/mobileengine/internal/dex"
)

// SSA 构造：Cytron 的迭代支配边界算法插 phi，再沿支配树重命名。
//
// 与 androguard DAD 的差别：DAD 在重命名前先把指令翻译成 IR，再做一遍
// "register propagation"；这里把翻译和重命名合成一趟——读寄存器时直接
// 拿栈顶的 *Var，写寄存器时压新版本。少一遍全图遍历，也不用维护
// "寄存器号 -> 当前 IR 节点" 的旁路表。
//
// 异常边的处理：handler 块的前驱取整个 try 区间内的所有块（见
// CFG.predsWithExc），phi 的入边值取「块内第一个可能抛异常的指令之前」的
// 寄存器快照 —— 抛出时块内后面的赋值还没生效，用块出口状态会读到未来的值。
// 另外还要在 handler 入口给 try 体里被写过的寄存器额外建一个版本，
// 支配边界算法自己发现不了这个汇合点，理由见 addHandlerPhis。
//
// 块里有多个抛出点时这仍是近似：精确做法要在每个抛出点切块，try 体会碎成
// 一条条指令。取第一个抛出点，最常见的单抛出点 try 体是精确的。

type ssaBuilder struct {
	g     *CFG
	d     *DomInfo
	nregs int

	stack   [][]*Var
	counter []int

	// 每个块的 SSA 前驱（含异常边），顺序固定，phi 参数按此对齐
	preds [][]int
	// preds 里某个前驱的下标
	predIdx []map[int]int
}

func newSSA(g *CFG, d *DomInfo, nregs int) *ssaBuilder {
	s := &ssaBuilder{
		g: g, d: d, nregs: nregs,
		stack:   make([][]*Var, nregs+2),
		counter: make([]int, nregs+2),
		preds:   make([][]int, len(g.Blocks)),
		predIdx: make([]map[int]int, len(g.Blocks)),
	}
	for i := range g.Blocks {
		s.preds[i] = g.predsWithExc(i)
		m := make(map[int]int, len(s.preds[i]))
		for k, p := range s.preds[i] {
			m[p] = k
		}
		s.predIdx[i] = m
	}
	return s
}

// placePhis 在迭代支配边界上插入 phi。
//
// 用的是 pruned SSA：只有当寄存器在汇合点确实活跃时才插 phi。
// 不剪枝的话，死寄存器上的 phi 会把复用同一个 Dalvik 寄存器的两条无关值链
// 焊进同一个 phi web，消解后变成一个变量 —— 详见 liveness.go 的说明。
func (s *ssaBuilder) placePhis(defsites [][]int, live *liveInfo) {
	s.addHandlerPhis(defsites, live)
	for reg := 0; reg < s.nregs; reg++ {
		sites := defsites[reg]
		if len(sites) < 2 {
			continue
		}
		hasPhi := make(map[int]bool)
		inWork := make(map[int]bool)
		work := append([]int{}, sites...)
		for _, b := range sites {
			inWork[b] = true
		}
		for len(work) > 0 {
			b := work[len(work)-1]
			work = work[:len(work)-1]
			for _, y := range s.d.Frontier[b] {
				// 无论插不插 phi 都要继续往外扩，算出 defsites 的完整
				// 迭代支配边界 DF+；不然被剪掉的汇合点会把它后面的
				// 汇合点一起挡住。
				if !inWork[y] {
					inWork[y] = true
					work = append(work, y)
				}
				if hasPhi[y] {
					continue
				}
				if live != nil && !live.in[y].has(reg) {
					// 寄存器在这里已经死了：插 phi 只会把复用同一个
					// Dalvik 寄存器的两条无关值链焊进同一个 web
					continue
				}
				hasPhi[y] = true
				blk := s.g.Blocks[y]
				// handler 入口的这个 phi 可能已经建过了（见 addHandlerPhis）
				if hasPhiFor(blk, reg) {
					continue
				}
				blk.Phis = append(blk.Phis, &PhiNode{
					Reg:  reg,
					Args: make([]*Var, len(s.preds[y])),
				})
			}
		}
	}
}

// addHandlerPhis 在 catch handler 入口给「try 体里被写过的寄存器」建版本。
//
// 支配边界算不出这些汇合点。try 体只有一个块时，那个块既支配 handler 也支配
// try 之后的汇合点，DF 是空的，一个 phi 都不会插 —— 可那个汇合点上寄存器
// 明明有两个值：正常走完 try 得到的新值，和抛出时还没被覆盖的旧值。
//
//	int res = 15 + a;
//	try { res = res / a; } catch (Exception e) { ... }
//	return res;
//
// 少了 phi，res 的新旧两个版本进不了同一个 phi web，消解时并不到一起，
// 输出成 res 和 res2 两个变量：catch 路径上 res2 从没赋过值，
// `return res2` 既读错了值，javac 也会报 might not have been initialized。
//
// 根子在于支配边界假设「一个块只有一个出口状态」，而带异常边的块有两个：
// 正常走完的，和中途抛出的。要让算法自己发现这一点，得把每个抛出点都切成
// 独立的块并让异常边从「指令之前」发出，try 体会被切得很碎。
//
// 在 handler 入口显式建一个版本便宜得多：handler 就此成了这个寄存器的定义点，
// 后面的汇合点自然落进 DF(handler)，phi 照常插，参数也照常填 ——
// 异常边那一侧取的正是抛出点之前的快照（见 lifter.rename）。
//
// 只给在 handler 入口活跃的寄存器建。死寄存器上建版本和插 phi 一样有害：
// 会把复用同一个 Dalvik 寄存器的两条无关值链焊进一个 web。
func (s *ssaBuilder) addHandlerPhis(defsites [][]int, live *liveInfo) {
	if len(s.g.Tries) == 0 {
		return
	}
	// try 体里被写过的寄存器，按 try 分组。一趟扫完 —— 逐个 try 去遍历全图是
	// O(tries × blocks)，混淆过的方法里 try 能有几百个。
	// 外层走 Blocks 而不是 InTry，是因为后者是 map，遍历顺序随机会让
	// phi 的插入顺序跟着变，同一个类反编译两次输出就不一样了。
	regs := make([][]int, len(s.g.Tries))
	for _, b := range s.g.Blocks {
		tis := s.g.InTry[b.ID]
		if len(tis) == 0 {
			continue
		}
		for _, in := range b.Insns {
			for _, r := range dex.DefRegs(in) {
				if r < 0 || r >= s.nregs {
					continue
				}
				for _, ti := range tis {
					regs[ti] = appendUnique(regs[ti], r)
				}
			}
		}
	}
	for ti := range s.g.Tries {
		for _, h := range s.g.Tries[ti].Handlers {
			if h.Block < 0 {
				continue
			}
			hb := s.g.Blocks[h.Block]
			for _, r := range regs[ti] {
				if live != nil && !live.in[h.Block].has(r) {
					continue
				}
				if hasPhiFor(hb, r) {
					continue
				}
				hb.Phis = append(hb.Phis, &PhiNode{
					Reg:  r,
					Args: make([]*Var, len(s.preds[h.Block])),
				})
				defsites[r] = appendUnique(defsites[r], h.Block)
			}
		}
	}
}

func hasPhiFor(b *BasicBlock, reg int) bool {
	for _, p := range b.Phis {
		if p.Reg == reg {
			return true
		}
	}
	return false
}

func (s *ssaBuilder) push(reg int, v *Var) {
	if reg < 0 || reg >= len(s.stack) {
		return
	}
	s.stack[reg] = append(s.stack[reg], v)
}

func (s *ssaBuilder) top(reg int) *Var {
	if reg < 0 || reg >= len(s.stack) || len(s.stack[reg]) == 0 {
		return nil
	}
	return s.stack[reg][len(s.stack[reg])-1]
}

// snapshot 复制当前所有寄存器的栈顶版本。
//
// 异常边用它，而不是块出口状态：见 lifter.rename 里填 phi 参数的地方。
func (s *ssaBuilder) snapshot() []*Var {
	out := make([]*Var, len(s.stack))
	for r := range s.stack {
		if n := len(s.stack[r]); n > 0 {
			out[r] = s.stack[r][n-1]
		}
	}
	return out
}

func (s *ssaBuilder) fresh(reg int, t Type) *Var {
	if reg < 0 || reg >= len(s.counter) {
		reg = 0
	}
	s.counter[reg]++
	return &Var{Reg: reg, Ver: s.counter[reg], T: t}
}

// ---------- phi 消解 ----------
//
// 把 phi web（通过 phi 相连的所有 Var）并查集合并成一个具名局部变量。
// 合并后 phi 直接删除：所有成员共享同一个名字，赋值天然汇合。
// 这比在前驱块尾部插 move 好得多——插 move 会凭空多出几十行 `a = b;`。

type unionFind struct {
	parent map[*Var]*Var
}

func newUF() *unionFind { return &unionFind{parent: map[*Var]*Var{}} }

func (u *unionFind) find(v *Var) *Var {
	p, ok := u.parent[v]
	if !ok {
		u.parent[v] = v
		return v
	}
	if p == v {
		return v
	}
	r := u.find(p)
	u.parent[v] = r
	return r
}

func (u *unionFind) union(a, b *Var) {
	ra, rb := u.find(a), u.find(b)
	if ra == rb {
		return
	}
	// 参数 / this 优先当代表，保住它们的名字
	if rb.IsParam || rb.IsThis {
		ra, rb = rb, ra
	}
	u.parent[rb] = ra
	ra.T, ra.TWeak = mergeVarType(ra.T, ra.TWeak, rb.T, rb.TWeak)
	ra.IsParam = ra.IsParam || rb.IsParam
	ra.IsThis = ra.IsThis || rb.IsThis
}

// mergeVarType 合并 web 里两个版本的类型，并算出结果是不是仍然只有上界。
//
// 上界（TWeak）是 lifter.rdT 从使用点推的。对孤立的版本那是最好的猜测，可一旦
// 和定义点来的真类型并进同一个 web，两者就会撞：MergeType 见引用类型不一致
// 只能退到 Object，String 撞 CharSequence 退成 Object，本来推得出来的类型
// 全丢了，`Uri.parse(obj)` 连编译都过不去。这时定义点更可信，直接取它。
//
//	String s = null;                       // v2 先只被当 CharSequence 用
//	try { s = x.replaceAll(...); } catch   // 这里才定义出真类型 String
//	Toast.makeText(ctx, s, 1);             // <- 上界 CharSequence 从这来
//	Uri.parse(s);
//
// 只对引用类型这么办。int 家族反过来：定义点是 `const/4 v,0` 这种压根不带类型
// 的 0，使用点才知道它是 false 还是 0，让定义点赢会把 boolean 打成 int，
// `return z` 变 `return i`，boolean 方法直接编译不过。那边交给 MergeType
// 按 Z<B<C<S<I 取窄的，本来就是对的。
func mergeVarType(at Type, aw bool, bt Type, bw bool) (Type, bool) {
	switch {
	case at.IsUnknown():
		return bt, bw
	case bt.IsUnknown():
		return at, aw
	case at.IsRef() && bt.IsRef() && aw != bw:
		if aw {
			return bt, false
		}
		return at, false
	}
	return MergeType(at, bt), aw && bw
}

// destructPhis 合并 phi web 并清空 Phis 列表。
func destructPhis(g *CFG) *unionFind {
	uf := newUF()
	for _, b := range g.Blocks {
		for _, p := range b.Phis {
			if p.Dst == nil {
				continue
			}
			uf.find(p.Dst)
			for _, a := range p.Args {
				if a != nil {
					uf.union(p.Dst, a)
				}
			}
		}
	}
	for _, b := range g.Blocks {
		b.Phis = nil
	}
	return uf
}

// canonicalize 把语句里所有 Var 引用替换成并查集代表。
func canonicalize(g *CFG, uf *unionFind) {
	fix := func(e Expr) Expr {
		if v, ok := e.(*Var); ok {
			return uf.find(v)
		}
		return e
	}
	var fixStmt func(st Stmt)
	fixExprIn := func(e Expr) {
		walkExpr(e, func(x Expr) bool {
			switch n := x.(type) {
			case *BinExpr:
				n.X, n.Y = fix(n.X), fix(n.Y)
			case *UnExpr:
				n.X = fix(n.X)
			case *CastExpr:
				n.X = fix(n.X)
			case *InstanceOfExpr:
				n.X = fix(n.X)
			case *CmpExpr:
				n.X, n.Y = fix(n.X), fix(n.Y)
			case *FieldExpr:
				if n.Obj != nil {
					n.Obj = fix(n.Obj)
				}
			case *ArrayExpr:
				n.Arr, n.Idx = fix(n.Arr), fix(n.Idx)
			case *ArrayLenExpr:
				n.Arr = fix(n.Arr)
			case *NewArrayExpr:
				n.Size = fix(n.Size)
			case *NewMultiArrayExpr:
				for i := range n.Sizes {
					n.Sizes[i] = fix(n.Sizes[i])
				}
			case *ArrayInitExpr:
				for i := range n.Elems {
					n.Elems[i] = fix(n.Elems[i])
				}
			case *NewObjExpr:
				for i := range n.Args {
					n.Args[i] = fix(n.Args[i])
				}
			case *InvokeExpr:
				if n.Recv != nil {
					n.Recv = fix(n.Recv)
				}
				for i := range n.Args {
					n.Args[i] = fix(n.Args[i])
				}
			case *TernaryExpr:
				n.C, n.A, n.B = fix(n.C), fix(n.A), fix(n.B)
			}
			return true
		})
	}
	fixStmt = func(st Stmt) {
		switch n := st.(type) {
		case *AssignStmt:
			n.LHS = fix(n.LHS)
			n.RHS = fix(n.RHS)
			fixExprIn(n.LHS)
			fixExprIn(n.RHS)
		case *ExprStmt:
			n.X = fix(n.X)
			fixExprIn(n.X)
		case *ReturnStmt:
			if n.X != nil {
				n.X = fix(n.X)
				fixExprIn(n.X)
			}
		case *ThrowStmt:
			n.X = fix(n.X)
			fixExprIn(n.X)
		case *SyncStmt:
			n.X = fix(n.X)
			fixExprIn(n.X)
		case *SwitchStmt:
			n.X = fix(n.X)
			fixExprIn(n.X)
		case *monitorStmt:
			n.X = fix(n.X)
			fixExprIn(n.X)
		}
	}
	for _, b := range g.Blocks {
		for _, st := range b.Stmts {
			fixStmt(st)
		}
		// 分支条件与 switch 选择子挂在块上，同样要替换
		if b.Cond != nil {
			b.Cond = fix(b.Cond)
			fixExprIn(b.Cond)
		}
		if b.SwSel != nil {
			b.SwSel = fix(b.SwSel)
			fixExprIn(b.SwSel)
		}
		if b.excVar != nil {
			b.excVar = uf.find(b.excVar)
			// IsCatch 是提升阶段打在原始 Var 上的，并查集代表未必是同一个
			// 对象 —— 几个 handler 复用同一个 Dalvik 寄存器时，它们的异常变量
			// 会被并进一个 web，代表只能有一个。标记跟着代表走，
			// 否则声明放置阶段认不出它是 catch 形参，会在方法开头
			// 多声明一个同名变量，catch 体里再补一句没有右值的赋值。
			b.excVar.IsCatch = true
		}
	}
}

// collectDefSites 扫一遍指令，记录每个寄存器在哪些块里被写。
func collectDefSites(g *CFG, nregs int) [][]int {
	sites := make([][]int, nregs+2)
	for _, b := range g.Blocks {
		for _, in := range b.Insns {
			for _, r := range dex.DefRegs(in) {
				if r >= 0 && r < nregs {
					sites[r] = appendUnique(sites[r], b.ID)
				}
			}
		}
	}
	return sites
}
