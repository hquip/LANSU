package decompile

import (
	"sort"

	"lansu/mobileengine/internal/dex"
)

// BlockKind 描述基本块的终结方式。
type BlockKind uint8

const (
	BlkFall   BlockKind = iota // 顺序落入下一块
	BlkGoto                    // 无条件跳转
	BlkIf                      // 条件分支
	BlkSwitch                  // switch
	BlkReturn                  // return
	BlkThrow                   // throw
	BlkNoFlow                  // 不可达尾块
)

// BasicBlock 是一个基本块。
type BasicBlock struct {
	ID         int
	Start, End uint32 // code unit 地址区间 [Start, End)
	Insns      []dex.Insn

	Kind BlockKind
	// 后继：Succs 保存全部正常后继；条件分支时 TrueS/FalseS 明确区分
	Succs  []int
	Preds  []int
	TrueS  int // BlkIf 专用，-1 无效
	FalseS int

	// switch 分支：key -> 目标块
	SwitchKeys    []int32
	SwitchTargets []int
	SwitchDefault int

	// 异常后继（进入 catch handler 的块）
	ExcSuccs []int
	// 该块是不是某个 handler 的入口
	IsHandler bool
	// handler 捕获的类型（IsHandler 时有效）
	CatchTypes []Type
	CatchAll   bool

	// 结构化过程中的标记
	Visited bool
	Emitted bool

	// 语句列表（lift 后填充）
	Stmts Block
	// Cond 是 BlkIf 的分支条件（true 分支走 TrueS）
	Cond Expr
	// SwSel 是 BlkSwitch 的选择子表达式
	SwSel Expr
	// SSA phi（destruct 前）
	Phis []*PhiNode
	// move-exception 定义的异常变量（IsHandler 时有效）
	excVar *Var
}

// PhiNode 是块入口处的 phi 函数。
type PhiNode struct {
	Reg  int
	Dst  *Var
	Args []*Var // 与 Preds 一一对应
}

// TryRange 是一段受保护区间（以块号表示）。
type TryRange struct {
	StartAddr uint32
	EndAddr   uint32
	Handlers  []HandlerInfo
}

// HandlerInfo 是一个 catch 分支。
type HandlerInfo struct {
	T     Type
	Addr  uint32
	Block int
	All   bool
}

// CFG 是一个方法的控制流图。
type CFG struct {
	Blocks []*BasicBlock
	Entry  int
	ByAddr map[uint32]int
	Code   *dex.CodeItem
	Tries  []TryRange

	// 每个块所属的 try 区间（可嵌套，外层在前）
	InTry map[int][]int
}

// BuildCFG 从 code_item 构造控制流图。
func BuildCFG(f *dex.File, ci *dex.CodeItem) *CFG {
	insns := ci.Insns
	total := ci.InsnsSize

	// 1. 收集所有指令地址与 leader
	addrs := make([]uint32, 0, total/2)
	isInsn := make(map[uint32]bool, total/2)
	for a := uint32(0); a < total; {
		step := dex.InsnSizeAt(insns, a)
		if step <= 0 {
			break
		}
		if !dex.IsPayloadAt(insns, a) {
			addrs = append(addrs, a)
			isInsn[a] = true
		}
		a += uint32(step)
	}
	if len(addrs) == 0 {
		return &CFG{Code: ci, ByAddr: map[uint32]int{}, InTry: map[int][]int{}}
	}

	leaders := map[uint32]bool{addrs[0]: true}
	next := func(a uint32) (uint32, bool) {
		s := dex.InsnSizeAt(insns, a)
		if s <= 0 {
			return 0, false
		}
		n := a + uint32(s)
		// 跳过后面紧跟的 payload
		for n < total && dex.IsPayloadAt(insns, n) {
			ps := dex.InsnSizeAt(insns, n)
			if ps <= 0 {
				break
			}
			n += uint32(ps)
		}
		if n >= total {
			return 0, false
		}
		return n, true
	}

	type edge struct {
		from   uint32
		target uint32
	}
	var edges []edge
	mark := func(a uint32) {
		if isInsn[a] {
			leaders[a] = true
		}
	}

	for _, a := range addrs {
		in, ok := dex.DecodeInsn(insns, a)
		if !ok {
			continue
		}
		info := in.Info()
		if t, isBr := in.BranchTarget(); isBr {
			mark(t)
			edges = append(edges, edge{a, t})
			if n, ok := next(a); ok {
				mark(n)
			}
		}
		if info.IsSwitch() {
			pa := uint32(int32(a) + in.B)
			if ps, ok := dex.ParsePackedSwitch(insns, pa); ok {
				for _, off := range ps.Targets {
					mark(uint32(int32(a) + off))
				}
			} else if ss, ok := dex.ParseSparseSwitch(insns, pa); ok {
				for _, off := range ss.Targets {
					mark(uint32(int32(a) + off))
				}
			}
			if n, ok := next(a); ok {
				mark(n)
			}
		}
		if info.IsReturn() || in.Op == 0x27 /* throw */ {
			if n, ok := next(a); ok {
				mark(n)
			}
		}
	}

	// pastMoveResult 把地址往后推到第一条不是 move-result 的指令。
	//
	// 用来规范化 try 区间的端点。invoke 和它的 move-result 必须待在同一个基本块里
	// —— 结果值只存在于两条指令之间的那个瞬间，拆开之后提升阶段就找不到来源，
	// 只能输出 `x = /* move-result 无来源 */ null`，而这个凭空冒出来的 null
	// 还会顺着 phi 把变量类型一路带偏（`int i = someIntent`）。
	//
	// 偏偏 d8 生成的 try 区间经常正好卡在这个缝上：move-result 自己不会抛异常，
	// 于是被排除在覆盖范围之外，try 的结束地址就落在了 move-result 上。
	// `try { x = foo(); } catch ...` 是最常见的写法之一，影响面不小。
	//
	// 端点前移一步是无损的，正因为 move-result 不抛异常：
	//   - 起点落在它上面 -> 推到它后面，等于把这条不会抛的指令排除在外；
	//   - 终点落在它上面 -> 推到它后面，等于把这条不会抛的指令纳入进来。
	// 两种改法都不改变任何一条指令的实际捕获情况，却让端点必定落在块边界上。
	//
	// 也不能反过来「只是不标 leader」：起点不标的话 ByAddr[StartAddr] 查不到，
	// emitTry 会整个放弃这个区间，catch 块就凭空消失了。
	pastMoveResult := func(a uint32) uint32 {
		for a < total {
			in, ok := dex.DecodeInsn(insns, a)
			if !ok || dex.MoveResultKind(in.Op) == dex.ResultNone {
				break
			}
			s := dex.InsnSizeAt(insns, a)
			if s <= 0 {
				break
			}
			a += uint32(s)
		}
		return a
	}

	// try 边界与 handler 入口都必须是 leader
	var tries []TryRange
	for _, tr := range ci.Tries {
		h := ci.HandlerAt(tr.HandlerOff)
		if h == nil {
			continue
		}
		rng := TryRange{
			StartAddr: pastMoveResult(tr.StartAddr),
			EndAddr:   pastMoveResult(tr.StartAddr + uint32(tr.InsnCount)),
		}
		if rng.StartAddr >= rng.EndAddr {
			// 规范化之后区间空了：里面只有 move-result，不会抛异常，
			// 这个 try 本来就没有意义
			continue
		}
		mark(rng.StartAddr)
		mark(rng.EndAddr)
		for _, p := range h.Pairs {
			mark(p.Addr)
			rng.Handlers = append(rng.Handlers, HandlerInfo{
				T:    Type{f.TypeName(p.TypeIdx)},
				Addr: p.Addr,
			})
		}
		if h.HasCatchAll {
			mark(h.CatchAllPC)
			rng.Handlers = append(rng.Handlers, HandlerInfo{
				T: TThrow, Addr: h.CatchAllPC, All: true,
			})
		}
		tries = append(tries, rng)
	}

	// 2. 切块
	ls := make([]uint32, 0, len(leaders))
	for a := range leaders {
		ls = append(ls, a)
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i] < ls[j] })

	g := &CFG{Code: ci, ByAddr: make(map[uint32]int, len(ls)), Tries: tries, InTry: map[int][]int{}}
	for i, st := range ls {
		end := total
		if i+1 < len(ls) {
			end = ls[i+1]
		}
		b := &BasicBlock{ID: i, Start: st, End: end, TrueS: -1, FalseS: -1, SwitchDefault: -1}
		for a := st; a < end; {
			step := dex.InsnSizeAt(insns, a)
			if step <= 0 {
				break
			}
			if !dex.IsPayloadAt(insns, a) {
				if in, ok := dex.DecodeInsn(insns, a); ok {
					b.Insns = append(b.Insns, in)
				}
			}
			a += uint32(step)
		}
		g.Blocks = append(g.Blocks, b)
		g.ByAddr[st] = i
	}
	g.Entry = 0

	// 3. 连边
	blockOf := func(a uint32) int {
		if id, ok := g.ByAddr[a]; ok {
			return id
		}
		// 落在块中间：找包含它的块
		i := sort.Search(len(g.Blocks), func(k int) bool { return g.Blocks[k].Start > a })
		if i == 0 {
			return -1
		}
		return i - 1
	}

	for _, b := range g.Blocks {
		if len(b.Insns) == 0 {
			b.Kind = BlkFall
			if b.ID+1 < len(g.Blocks) {
				b.Succs = []int{b.ID + 1}
			}
			continue
		}
		last := b.Insns[len(b.Insns)-1]
		info := last.Info()
		fall := -1
		if b.End < total {
			fall = blockOf(b.End)
		}
		switch {
		case info.IsReturn():
			b.Kind = BlkReturn
		case last.Op == 0x27: // throw
			b.Kind = BlkThrow
		case info.IsSwitch():
			b.Kind = BlkSwitch
			pa := uint32(int32(last.Addr) + last.B)
			if ps, ok := dex.ParsePackedSwitch(insns, pa); ok {
				for i, off := range ps.Targets {
					b.SwitchKeys = append(b.SwitchKeys, ps.FirstKey+int32(i))
					b.SwitchTargets = append(b.SwitchTargets, blockOf(uint32(int32(last.Addr)+off)))
				}
			} else if ss, ok := dex.ParseSparseSwitch(insns, pa); ok {
				for i, off := range ss.Targets {
					b.SwitchKeys = append(b.SwitchKeys, ss.Keys[i])
					b.SwitchTargets = append(b.SwitchTargets, blockOf(uint32(int32(last.Addr)+off)))
				}
			}
			b.SwitchDefault = fall
			seen := map[int]bool{}
			for _, t := range b.SwitchTargets {
				if t >= 0 && !seen[t] {
					seen[t] = true
					b.Succs = append(b.Succs, t)
				}
			}
			if fall >= 0 && !seen[fall] {
				b.Succs = append(b.Succs, fall)
			}
		case info.IsBranch() && info.IsUnconditional(): // goto
			t, _ := last.BranchTarget()
			b.Kind = BlkGoto
			if id := blockOf(t); id >= 0 {
				b.Succs = []int{id}
			}
		case info.IsBranch(): // 条件分支
			t, _ := last.BranchTarget()
			b.Kind = BlkIf
			b.TrueS = blockOf(t)
			b.FalseS = fall
			if b.TrueS >= 0 {
				b.Succs = append(b.Succs, b.TrueS)
			}
			if b.FalseS >= 0 && b.FalseS != b.TrueS {
				b.Succs = append(b.Succs, b.FalseS)
			}
		default:
			b.Kind = BlkFall
			if fall >= 0 {
				b.Succs = []int{fall}
			} else {
				b.Kind = BlkNoFlow
			}
		}
	}

	// 4. 异常边
	for ti := range g.Tries {
		tr := &g.Tries[ti]
		for hi := range tr.Handlers {
			tr.Handlers[hi].Block = blockOf(tr.Handlers[hi].Addr)
		}
		for _, b := range g.Blocks {
			if b.Start >= tr.StartAddr && b.Start < tr.EndAddr {
				g.InTry[b.ID] = append(g.InTry[b.ID], ti)
				for _, h := range tr.Handlers {
					if h.Block >= 0 {
						b.ExcSuccs = appendUnique(b.ExcSuccs, h.Block)
					}
				}
			}
		}
		for _, h := range tr.Handlers {
			if h.Block >= 0 {
				hb := g.Blocks[h.Block]
				hb.IsHandler = true
				if h.All {
					hb.CatchAll = true
				} else {
					hb.CatchTypes = appendUniqueType(hb.CatchTypes, h.T)
				}
			}
		}
	}

	// 5. 前驱
	for _, b := range g.Blocks {
		for _, s := range b.Succs {
			if s >= 0 {
				g.Blocks[s].Preds = appendUnique(g.Blocks[s].Preds, b.ID)
			}
		}
	}
	return g
}

func appendUnique(s []int, v int) []int {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func containsInt(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func appendUniqueType(s []Type, v Type) []Type {
	for _, x := range s {
		if x.Desc == v.Desc {
			return s
		}
	}
	return append(s, v)
}

// Reachable 返回从 entry 出发（含异常边）可达的块集合。
func (g *CFG) Reachable() []bool {
	vis := make([]bool, len(g.Blocks))
	if len(g.Blocks) == 0 {
		return vis
	}
	stack := []int{g.Entry}
	vis[g.Entry] = true
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		b := g.Blocks[n]
		for _, s := range append(append([]int{}, b.Succs...), b.ExcSuccs...) {
			if s >= 0 && !vis[s] {
				vis[s] = true
				stack = append(stack, s)
			}
		}
	}
	return vis
}

// AllSuccs 返回正常 + 异常后继。
func (b *BasicBlock) AllSuccs() []int {
	if len(b.ExcSuccs) == 0 {
		return b.Succs
	}
	out := make([]int, 0, len(b.Succs)+len(b.ExcSuccs))
	out = append(out, b.Succs...)
	for _, e := range b.ExcSuccs {
		out = appendUnique(out, e)
	}
	return out
}

// RPO 返回逆后序遍历序列（走正常 + 异常边）。
// 迭代实现：混淆后的方法可以有几万个块，递归容易吃掉大量栈。
func (g *CFG) RPO() []int {
	n := len(g.Blocks)
	if n == 0 {
		return nil
	}
	seen := make([]bool, n)
	idx := make([]int, n) // 每个块已处理到第几个后继
	order := make([]int, 0, n)
	stack := []int{g.Entry}
	seen[g.Entry] = true
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		succs := g.Blocks[v].AllSuccs()
		advanced := false
		for idx[v] < len(succs) {
			s := succs[idx[v]]
			idx[v]++
			if s >= 0 && !seen[s] {
				seen[s] = true
				stack = append(stack, s)
				advanced = true
				break
			}
		}
		if advanced {
			continue
		}
		stack = stack[:len(stack)-1]
		order = append(order, v)
	}
	for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
		order[i], order[j] = order[j], order[i]
	}
	return order
}
