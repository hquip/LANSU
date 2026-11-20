package decompile

import (
	"fmt"
	"sort"
)

// 控制流结构化：把基本块图还原成 if/else、循环、switch、try-catch。
//
// 有一条硬约束贯穿整个文件：**绝不静默丢代码**。区域遍历的每条路径要么以
// 语句序列自然结束，要么留下一个显式出口标记（break / continue / goto 注释）；
// 结束后再统一检查有没有可达块没被输出，有的话收到末尾的标签段里。
// 很多简易反编译器碰到不可归约控制流会直接吞掉一部分基本块，输出看着干净其实是错的。
//
// 循环一律先按 for(;;) + break/continue 展开，再用 peephole 收敛成 while / do-while。
// 这样循环识别只依赖「自然循环 + 回边」一个前提，不用为每种循环形态写模式匹配，
// 混淆代码下鲁棒得多。

type loopCtx struct {
	lp        *Loop
	follow    int
	label     string
	usedLabel bool
	isSwitch  bool // switch 也能接 break，但接不了 continue
}

type structurer struct {
	g  *CFG
	d  *DomInfo
	pd *PostDomInfo
	// pdn 是只走正常边的后支配树，专供 mergeOf 求 if 的汇合点用。
	// 为什么不能用 pd，见 ComputeNormalPostDom 的说明。
	pdn *PostDomInfo
	li  *LoopInfo
	m   *MethodCtx

	emitted   []bool
	loopStack []*loopCtx
	tryDone   []bool
	labelSeq  int
	// labelWanted 是第一趟摸出来的 goto 目标标签集合，见 Structure 的说明。
	// 第一趟为 nil。
	labelWanted map[string]bool

	warnings []string
}

func newStructurer(m *MethodCtx, g *CFG, d *DomInfo, pd, pdn *PostDomInfo, li *LoopInfo) *structurer {
	return &structurer{
		g: g, d: d, pd: pd, pdn: pdn, li: li, m: m,
		emitted: make([]bool, len(g.Blocks)),
		tryDone: make([]bool, len(g.Tries)),
	}
}

// stopSet 是「走到这里就交回给外层结构」的块集合。
type stopSet map[int]bool

func stops(ids ...int) stopSet {
	s := make(stopSet, len(ids))
	for _, id := range ids {
		if id >= 0 {
			s[id] = true
		}
	}
	return s
}

func (s stopSet) with(ids ...int) stopSet {
	out := make(stopSet, len(s)+len(ids))
	for k := range s {
		out[k] = true
	}
	for _, id := range ids {
		if id >= 0 {
			out[id] = true
		}
	}
	return out
}

func (s stopSet) without(id int) stopSet {
	out := make(stopSet, len(s))
	for k := range s {
		if k != id {
			out[k] = true
		}
	}
	return out
}

// Structure 产出方法体。
//
// 跑两趟。标签必须在块被摊进语句树的那一刻就包上 —— 之后再没有任何记录能指出
// 某个块从哪一句开始，所以「先结构化、回头补标签」是做不到的。而「哪些块会被
// goto 引用」偏偏要等结构化跑完才知道。于是第一趟只用来收集 goto 的目标集合，
// 第二趟照着它精确加标签。
//
// 两趟之间 reset 掉全部可变状态；loopCtx 每次调用现建，不跨趟残留。
// 第二趟的 goto 集合理论上可能与第一趟略有出入（多包一层会影响 normalizeLoop
// 的形状匹配），所以加标签的条件取两者的并集，最后再 pruneLabels 摘掉多余的。
func (s *structurer) Structure() Block {
	if len(s.g.Blocks) == 0 {
		return nil
	}
	first := s.structureOnce()
	s.reset()
	s.labelWanted = gotoTargets(first)
	body := s.structureOnce()
	pruneLabels(&body)
	return body
}

// reset 把结构化器恢复到未跑过的状态，供第二趟复用。
func (s *structurer) reset() {
	for i := range s.emitted {
		s.emitted[i] = false
	}
	for i := range s.tryDone {
		s.tryDone[i] = false
	}
	s.loopStack = nil
	s.labelSeq = 0
	s.warnings = nil
}

// gotoTargets 收集一棵语句树里所有 goto 引用到的块标签。
func gotoTargets(body Block) map[string]bool {
	out := map[string]bool{}
	var walk func(b Block)
	walk = func(b Block) {
		for _, st := range b {
			if g, ok := st.(*GotoStmt); ok {
				out[blockLabel(g.Target)] = true
			}
			for _, cb := range childBlocks(st) {
				walk(*cb)
			}
		}
	}
	walk(body)
	return out
}

func (s *structurer) structureOnce() Block {
	body, stopped := s.region(s.g.Entry, stopSet{})
	if stopped >= 0 {
		body = append(body, s.exitMarker(stopped))
	}

	// 收尾：把可达但没被结构化输出的块补上，保证信息不丢失。
	reach := s.g.Reachable()
	var leftover []int
	for i := range s.g.Blocks {
		if reach[i] && !s.emitted[i] {
			leftover = append(leftover, i)
		}
	}
	if len(leftover) > 0 {
		body = append(body, &CommentStmt{
			Text: fmt.Sprintf("以下 %d 个基本块无法结构化（不可归约控制流），按地址顺序原样列出", len(leftover)),
		})
		for _, id := range leftover {
			b := s.g.Blocks[id]
			s.emitted[id] = true
			lb := &LabeledStmt{Label: blockLabel(b.Start)}
			lb.Body = append(lb.Body, b.Stmts...)
			lb.Body = append(lb.Body, s.tailOf(b)...)
			body = append(body, lb)
		}
		s.warnings = append(s.warnings,
			fmt.Sprintf("%d 个基本块未能结构化", len(leftover)))
	}
	return body
}

func blockLabel(addr uint32) string { return fmt.Sprintf("L%04x", addr) }

// tailOf 给非结构化输出的块补上跳转说明。
func (s *structurer) tailOf(b *BasicBlock) Block {
	switch b.Kind {
	case BlkIf:
		return Block{&IfStmt{
			Cond: b.Cond,
			Then: Block{&GotoStmt{Target: s.startAddr(b.TrueS)}},
			Else: Block{&GotoStmt{Target: s.startAddr(b.FalseS)}},
		}}
	case BlkGoto, BlkFall:
		if len(b.Succs) > 0 {
			return Block{&GotoStmt{Target: s.startAddr(b.Succs[0])}}
		}
	case BlkSwitch:
		var out Block
		for i, t := range b.SwitchTargets {
			out = append(out, &CommentStmt{
				Text: fmt.Sprintf("case %d -> %s", b.SwitchKeys[i], blockLabel(s.startAddr(t))),
			})
		}
		if b.SwitchDefault >= 0 {
			out = append(out, &GotoStmt{Target: s.startAddr(b.SwitchDefault)})
		}
		return out
	}
	return nil
}

func (s *structurer) startAddr(id int) uint32 {
	if id < 0 || id >= len(s.g.Blocks) {
		return 0xFFFFFFFF
	}
	return s.g.Blocks[id].Start
}

// region 从 start 出发生成语句，直到碰到 stop 集合里的块或走到尽头。
// 返回停下来的块号（-1 表示这条路径已终结）。调用方拿到 >= 0 的返回值时，
// 要么把它当作后续代码的起点，要么用 exitMarker 补一个显式跳转。
func (s *structurer) region(start int, stop stopSet) (Block, int) {
	var out Block
	cur := start
	for cur >= 0 {
		if stop[cur] {
			return out, cur
		}
		// 已经输出过的块只能以跳转形式引用
		if s.emitted[cur] {
			out = append(out, s.exitMarker(cur))
			return out, -1
		}
		// 落在当前循环之外：这是循环出口
		if j := s.loopExitJump(cur); j != nil {
			out = append(out, j)
			return out, -1
		}
		// 循环头
		if lp := s.li.ByHeader[cur]; lp != nil && !s.inLoopStack(lp) {
			st, follow := s.emitLoop(lp, stop)
			out = append(out, st)
			cur = follow
			continue
		}
		// try 区起点
		if ti, ok := s.tryStartingAt(cur); ok {
			if st, follow, ok2 := s.emitTry(ti, stop); ok2 {
				out = append(out, st)
				cur = follow
				continue
			}
		}

		b := s.g.Blocks[cur]
		s.emitted[cur] = true
		out = append(out, s.blockStmts(b)...)

		switch b.Kind {
		case BlkReturn, BlkThrow, BlkNoFlow:
			return out, -1

		case BlkGoto, BlkFall:
			if len(b.Succs) == 0 {
				return out, -1
			}
			cur = b.Succs[0]

		case BlkIf:
			merge := s.mergeOf(b, stop)
			sub := stop.with(merge)
			thenB, ts := s.region(b.TrueS, sub)
			if ts >= 0 && ts != merge {
				thenB = append(thenB, s.exitMarker(ts))
			}
			elseB, es := s.region(b.FalseS, sub)
			if es >= 0 && es != merge {
				elseB = append(elseB, s.exitMarker(es))
			}
			cond := b.Cond
			if cond == nil {
				cond = &RawExpr{Text: "true /* 条件缺失 */", T: TBool}
			}
			if len(thenB) == 0 && len(elseB) > 0 {
				cond = notExpr(cond)
				thenB, elseB = elseB, nil
			}
			out = append(out, &IfStmt{Cond: cond, Then: thenB, Else: elseB})
			cur = merge

		case BlkSwitch:
			st, follow := s.emitSwitch(b, stop)
			out = append(out, st)
			cur = follow

		default:
			return out, -1
		}
	}
	return out, -1
}

// blockStmts 取出一个块的语句，必要时先给它包一层标签。
//
// 两个条件满足其一就包：第一趟摸出来的 goto 目标集合（labelWanted，第一趟为
// nil），以及「前驱不止一个」—— goto 只会指向已经输出过的块（见 region 里的
// emitted 分支），而一个块要被引用两次，前驱必然不止一个。后者让第一趟也能解决
// 大部分情形，两趟的结果因此接近，取并集就更稳。
//
// 空块只在第一趟确实证明有 goto 指向它时才包 —— 包了它就不再是空的，
// if 的「一条分支为空则反转条件」那步会失效，所以不能按前驱数量顺手包上。
// 空的汇合块在语料里并不罕见：纯分支块，或者语句被死代码消除清空的块。
// 剩下那六百多处悬空 goto 全是它们，因为 len(b.Stmts) == 0 时这里直接返回了。
func (s *structurer) blockStmts(b *BasicBlock) Block {
	label := blockLabel(b.Start)
	if len(b.Stmts) == 0 {
		if !s.labelWanted[label] {
			return b.Stmts
		}
		return Block{&LabeledStmt{Label: label}}
	}
	if !s.labelWanted[label] && len(s.g.predsWithExc(b.ID)) < 2 {
		return b.Stmts
	}
	return Block{&LabeledStmt{Label: label, Body: b.Stmts}}
}

// pruneLabels 摘掉没人引用的标签，把它的语句摊回父块。
//
// 必须在 Cleanup 之前跑：多包一层 LabeledStmt 会挡住 Cleanup 的窥孔优化
// （for 还原、复合赋值那些都要看相邻语句），而绝大多数标签是用不到的。
func pruneLabels(body *Block) {
	used := map[string]bool{}
	var scan func(b Block)
	scan = func(b Block) {
		for _, st := range b {
			switch n := st.(type) {
			case *GotoStmt:
				used[blockLabel(n.Target)] = true
			case *BreakStmt:
				used[n.Label] = true
			case *ContinueStmt:
				used[n.Label] = true
			}
			for _, cb := range childBlocks(st) {
				scan(*cb)
			}
		}
	}
	scan(*body)

	eachBlockPost(body, func(b *Block) {
		out := make(Block, 0, len(*b))
		for _, st := range *b {
			if lb, ok := st.(*LabeledStmt); ok && lb.Label != "" && !used[lb.Label] {
				out = append(out, lb.Body...)
				continue
			}
			out = append(out, st)
		}
		*b = out
	})
}

// exitMarker 为一条离开当前区域的路径生成显式跳转语句。
func (s *structurer) exitMarker(target int) Stmt {
	if j := s.jumpFor(target); j != nil {
		return j
	}
	return &GotoStmt{Target: s.startAddr(target)}
}

// mergeOf 求条件分支的汇合点。
//
// 先问只走正常边的那棵后支配树 —— if/else 的汇合点是正常控制流的性质，
// 与「中途抛异常会去哪」无关。带异常边的那棵作为退路：正常边算不出来时
// （比如两条分支各自 return），它偶尔还能给出一个可用的汇合点。
func (s *structurer) mergeOf(b *BasicBlock, stop stopSet) int {
	ip := -1
	for _, pd := range []*PostDomInfo{s.pdn, s.pd} {
		if pd == nil || b.ID >= len(pd.IPDom) {
			continue
		}
		if c := pd.IPDom[b.ID]; c >= 0 && c != b.ID {
			ip = c
			break
		}
	}
	if ip < 0 {
		return -1
	}
	if stop[ip] {
		return ip
	}
	// 汇合点必须被当前块支配，否则它属于外层结构，不能在这里消化
	if !s.d.Dominates(b.ID, ip) {
		return -1
	}
	if s.emitted[ip] {
		return -1
	}
	return ip
}

// ---------- 循环 ----------

func (s *structurer) inLoopStack(lp *Loop) bool {
	for _, c := range s.loopStack {
		if c.lp == lp {
			return true
		}
	}
	return false
}

// innermostLoopIdx 返回最内层「真循环」（跳过 switch）在栈上的下标。
func (s *structurer) innermostLoopIdx() int {
	for i := len(s.loopStack) - 1; i >= 0; i-- {
		if !s.loopStack[i].isSwitch {
			return i
		}
	}
	return -1
}

func (s *structurer) curLoop() *loopCtx {
	if i := s.innermostLoopIdx(); i >= 0 {
		return s.loopStack[i]
	}
	return nil
}

// loopFollow 选定循环出口。多出口时取后支配循环头的那个，否则取地址最小的。
func (s *structurer) loopFollow(lp *Loop) int {
	best := -1
	for _, e := range lp.Exits {
		if e < 0 {
			continue
		}
		if s.pd.PostDominates(e, lp.Header) {
			if best < 0 || s.g.Blocks[e].Start < s.g.Blocks[best].Start {
				best = e
			}
		}
	}
	if best >= 0 {
		return best
	}
	for _, e := range lp.Exits {
		if e < 0 {
			continue
		}
		if best < 0 || s.g.Blocks[e].Start < s.g.Blocks[best].Start {
			best = e
		}
	}
	return best
}

func (s *structurer) emitLoop(lp *Loop, outerStop stopSet) (Stmt, int) {
	follow := s.loopFollow(lp)
	ls := &LoopStmt{Kind: LoopForever}
	ctx := &loopCtx{lp: lp, follow: follow}
	s.loopStack = append(s.loopStack, ctx)

	body, stopped := s.region(lp.Header, outerStop.with(follow))
	if stopped >= 0 {
		// 这条路径离开了循环；stopped == follow 时 exitMarker 给出 break，
		// 否则给出 goto 注释（多出口且无法归约，由收尾阶段补齐那个块）。
		body = append(body, s.exitMarker(stopped))
	}
	ls.Body = body

	s.loopStack = s.loopStack[:len(s.loopStack)-1]

	if ctx.usedLabel {
		ls.Label = ctx.label
	}
	normalizeLoop(ls)
	return ls, follow
}

// loopExitJump 处理「目标块落在当前循环之外」。
func (s *structurer) loopExitJump(target int) Stmt {
	for i := len(s.loopStack) - 1; i >= 0; i-- {
		if target == s.loopStack[i].follow {
			return s.breakTo(i)
		}
	}
	// 不是任何登记过的出口。只有当这个块只能从循环内到达时，
	// 把它嵌在循环体里才是安全的；否则留一条 goto，交给收尾阶段单独输出。
	if lc := s.curLoop(); lc != nil && !lc.lp.Body[target] &&
		!s.d.Dominates(lc.lp.Header, target) {
		return &GotoStmt{Target: s.startAddr(target)}
	}
	return nil
}

// jumpFor 把跳转目标翻译成 break / continue。
func (s *structurer) jumpFor(target int) Stmt {
	for i := len(s.loopStack) - 1; i >= 0; i-- {
		c := s.loopStack[i]
		if !c.isSwitch && target == c.lp.Header {
			return s.continueTo(i)
		}
		if target == c.follow {
			return s.breakTo(i)
		}
	}
	return nil
}

// breakTo 生成跳出第 i 层结构的 break。break 作用于最内层可 break 的结构，
// 所以只有当目标不是栈顶时才需要标签。
func (s *structurer) breakTo(i int) Stmt {
	if i == len(s.loopStack)-1 {
		return &BreakStmt{}
	}
	return &BreakStmt{Label: s.labelFor(s.loopStack[i])}
}

// continueTo 生成 continue。continue 只作用于循环，switch 不参与计数。
func (s *structurer) continueTo(i int) Stmt {
	if i == s.innermostLoopIdx() {
		return &ContinueStmt{}
	}
	return &ContinueStmt{Label: s.labelFor(s.loopStack[i])}
}

func (s *structurer) labelFor(c *loopCtx) string {
	if c.label == "" {
		s.labelSeq++
		c.label = fmt.Sprintf("label%d", s.labelSeq)
	}
	c.usedLabel = true
	return c.label
}

// normalizeLoop 把 for(;;) 收敛成 while / do-while。
func normalizeLoop(ls *LoopStmt) {
	trimTrailingContinue(ls)
	if len(ls.Body) == 0 {
		return
	}
	// for(;;) { if (!c) break; ... }  ->  while (c) { ... }
	if ifst, ok := ls.Body[0].(*IfStmt); ok && len(ifst.Else) == 0 && isBareBreak(ifst.Then) {
		ls.Kind = LoopWhile
		ls.Cond = notExpr(ifst.Cond)
		ls.Body = ls.Body[1:]
		trimTrailingContinue(ls)
		return
	}
	// for(;;) { if (c) { ...; continue; } break; }  ->  while (c) { ... }
	//
	// 这才是编译器产出的形状：循环头一条条件跳转，条件成立落进循环体
	// （体末尾再 goto 回头，也就是 continue），不成立跳到循环后面（break）。
	// 上面那条规则要的是反过来的「条件成立就跳出」，那得在循环体后面多补
	// 一条 goto 才回得到循环头，d8 不会这么编。
	//
	// 体内原有的 break/continue 不用管：规约前后是同一个循环，continue 一样
	// 回到条件测试点，break 一样跳出去，语义不变。这点和下面的 do-while 不同
	// —— 那里 continue 的落点会从「体的开头」挪到「条件」。
	if len(ls.Body) == 2 {
		br, isBreak := ls.Body[1].(*BreakStmt)
		ifst, isIf := ls.Body[0].(*IfStmt)
		if isBreak && br.Label == "" && isIf && len(ifst.Else) == 0 &&
			endsWithBareContinue(ifst.Then) {
			ls.Kind = LoopWhile
			ls.Cond = ifst.Cond
			ls.Body = ifst.Then[:len(ifst.Then)-1]
			trimTrailingContinue(ls)
			return
		}
	}
	// for(;;) { ...; if (c) break; }  ->  do { ... } while (!c);
	// 体内不能再有别的 break/continue，否则语义会变。
	last := len(ls.Body) - 1
	if ifst, ok := ls.Body[last].(*IfStmt); ok && len(ifst.Else) == 0 && isBareBreak(ifst.Then) {
		if !containsJump(ls.Body[:last]) {
			ls.Kind = LoopDoWhile
			ls.Cond = notExpr(ifst.Cond)
			ls.Body = ls.Body[:last]
		}
		return
	}
	// for(;;) { ...; if (c) continue; break; }  ->  do { ... } while (c);
	//
	// 这才是编译器实际产出的形状：循环末尾一条条件跳转，成立就跳回循环头
	// （continue），不成立就落到循环后面（break）。上面那条规则要的
	// 「条件成立跳出」得多一条 goto 才能回到循环头，d8 不会这么编 ——
	// 手写或混淆过的字节码里才见得到，所以两条都留着。
	//
	// 少了这条规则，所有 do-while 都退化成
	//   while (true) { ...; if (c) { continue; } break; }
	// 语义没错，但把一个两行的循环写成了嵌套分支。
	if last >= 1 {
		br, isBreak := ls.Body[last].(*BreakStmt)
		ifst, isIf := ls.Body[last-1].(*IfStmt)
		if isBreak && br.Label == "" && isIf && len(ifst.Else) == 0 &&
			isBareContinue(ifst.Then) && !containsJump(ls.Body[:last-1]) {
			ls.Kind = LoopDoWhile
			ls.Cond = ifst.Cond
			ls.Body = ls.Body[:last-1]
		}
	}
}

func trimTrailingContinue(ls *LoopStmt) {
	for len(ls.Body) > 0 {
		if c, ok := ls.Body[len(ls.Body)-1].(*ContinueStmt); ok && c.Label == "" {
			ls.Body = ls.Body[:len(ls.Body)-1]
			continue
		}
		break
	}
}

func isBareBreak(b Block) bool {
	if len(b) != 1 {
		return false
	}
	br, ok := b[0].(*BreakStmt)
	return ok && br.Label == ""
}

func isBareContinue(b Block) bool {
	if len(b) != 1 {
		return false
	}
	c, ok := b[0].(*ContinueStmt)
	return ok && c.Label == ""
}

// endsWithBareContinue 判断语句序列最后一条是不是无标签 continue
// —— 也就是「走到这里就回到循环头」的标志。
func endsWithBareContinue(b Block) bool {
	if len(b) == 0 {
		return false
	}
	c, ok := b[len(b)-1].(*ContinueStmt)
	return ok && c.Label == ""
}

// containsJump 判断语句序列里有没有属于本层循环的 break/continue。
func containsJump(b Block) bool {
	found := false
	var walk func(Block)
	walk = func(bl Block) {
		for _, st := range bl {
			if found {
				return
			}
			switch n := st.(type) {
			case *BreakStmt, *ContinueStmt:
				found = true
			case *IfStmt:
				walk(n.Then)
				walk(n.Else)
			case *TryStmt:
				walk(n.Body)
				for _, c := range n.Catches {
					walk(c.Body)
				}
			case *SyncStmt:
				walk(n.Body)
			case *LabeledStmt:
				walk(n.Body)
			case *SwitchStmt:
				// switch 里的无标签 break 属于 switch 自己
				if n.Label != "" {
					found = true
				}
			case *LoopStmt:
				// 内层循环的无标签 break/continue 属于内层
				if n.Label != "" {
					found = true
				}
			}
		}
	}
	walk(b)
	return found
}

// ---------- switch ----------

func (s *structurer) emitSwitch(b *BasicBlock, stop stopSet) (Stmt, int) {
	merge := s.mergeOf(b, stop)
	sel := b.SwSel
	if sel == nil {
		sel = &RawExpr{Text: "0 /* switch 选择子缺失 */", T: TInt}
	}
	sw := &SwitchStmt{X: sel}

	// 目标去重并按地址排序，保证 case 的相对顺序与源码一致；
	// 顺序对了才能利用 Java 的 fallthrough，少生成一堆重复代码。
	byBlk := map[int][]int32{}
	var order []int
	for i, t := range b.SwitchTargets {
		if t < 0 {
			continue
		}
		if _, ok := byBlk[t]; !ok {
			order = append(order, t)
		}
		byBlk[t] = append(byBlk[t], b.SwitchKeys[i])
	}
	sort.Slice(order, func(i, j int) bool {
		return s.g.Blocks[order[i]].Start < s.g.Blocks[order[j]].Start
	})

	def := b.SwitchDefault
	// default 与汇合点相同意味着「没有 default，直接跳出 switch」
	hasDef := def >= 0 && def != merge
	_, defIsCase := byBlk[def]

	// 每个 case 的停止集合：其它 case 的入口 + default + merge + 外层 stop
	allTargets := stops(order...)
	if hasDef {
		allTargets[def] = true
	}
	if merge >= 0 {
		allTargets[merge] = true
	}
	for k := range stop {
		allTargets[k] = true
	}

	// switch 内部的无标签 break 指向 merge
	swCtx := &loopCtx{lp: &Loop{Header: -1, Body: map[int]bool{}}, follow: merge, isSwitch: true}
	s.loopStack = append(s.loopStack, swCtx)

	for i, t := range order {
		if s.emitted[t] {
			// 目标已被别处输出（例如同时是外层结构的一部分）：留一条跳转
			sw.Cases = append(sw.Cases, SwitchCase{
				Keys:    byBlk[t],
				Body:    Block{s.exitMarker(t)},
				Default: hasDef && defIsCase && t == def,
			})
			continue
		}
		body, stopped := s.region(t, allTargets.without(t))
		fall := false
		switch {
		case i+1 < len(order) && stopped == order[i+1]:
			fall = true
		case i+1 == len(order) && hasDef && stopped == def:
			fall = true
		case stopped >= 0 && stopped != merge:
			body = append(body, s.exitMarker(stopped))
		}
		if !fall && !endsWithTerminator(body) {
			body = append(body, &BreakStmt{})
		}
		sw.Cases = append(sw.Cases, SwitchCase{
			Keys:        byBlk[t],
			Body:        body,
			FallThrough: fall,
			Default:     hasDef && defIsCase && t == def,
		})
	}
	switch {
	case hasDef && defIsCase:
		// default 与某个 case 共用目标块，已在上面标记
		sw.HasDef = true
	case hasDef && s.emitted[def]:
		sw.Default = Block{s.exitMarker(def)}
		sw.HasDef = true
	case hasDef:
		body, stopped := s.region(def, allTargets.without(def))
		if stopped >= 0 && stopped != merge {
			body = append(body, s.exitMarker(stopped))
		}
		if !endsWithTerminator(body) {
			body = append(body, &BreakStmt{})
		}
		sw.Default = body
		sw.HasDef = true
	}

	s.loopStack = s.loopStack[:len(s.loopStack)-1]
	if swCtx.usedLabel {
		sw.Label = swCtx.label
	}
	return sw, merge
}

func endsWithTerminator(b Block) bool {
	if len(b) == 0 {
		return false
	}
	switch b[len(b)-1].(type) {
	case *ReturnStmt, *ThrowStmt, *BreakStmt, *ContinueStmt, *GotoStmt:
		return true
	}
	return false
}

// ---------- try / catch ----------

// tryStartingAt 找出以 bid 为起点、还没展开的 try 区间；同一起点有多个时先展开最外层。
func (s *structurer) tryStartingAt(bid int) (int, bool) {
	b := s.g.Blocks[bid]
	best, bestLen := -1, uint32(0)
	for i := range s.g.Tries {
		if s.tryDone[i] {
			continue
		}
		tr := &s.g.Tries[i]
		if tr.StartAddr != b.Start || len(tr.Handlers) == 0 {
			continue
		}
		ln := tr.EndAddr - tr.StartAddr
		if best < 0 || ln > bestLen {
			best, bestLen = i, ln
		}
	}
	return best, best >= 0
}

// tryGroup 返回应当和 ti 合成同一个 try 语句的所有区间下标（含 ti 自己）。
//
// 判定条件有两条，都必须成立：
//
//  1. handler 列表逐项相同（类型、目标地址、是否 catch-all，且顺序一致）。
//     Dalvik 是首个匹配者生效，所以顺序是语义的一部分。
//     两段区间挂着同一批 handler 时，把它们并进一个 `try { A; B }` 与原来
//     逐段各自保护是等价的 —— 受保护的指令集合与生效的 handler 都没变。
//
//  2. 没有第三个 try 区间把它们分开。若存在 X 只包住 A 不包住 B，那 A 是
//     嵌在 X 里的，A 的 try 语句会写在 X 的体内；把 B 并进去等于让 X 也保护
//     B 的代码，凭空扩大了捕获范围。这一条把那种情形挡掉。
func (s *structurer) tryGroup(ti int) []int {
	base := &s.g.Tries[ti]
	group := []int{ti}
	if len(base.Handlers) == 0 {
		return group
	}
	for i := range s.g.Tries {
		if i == ti || s.tryDone[i] {
			continue
		}
		cand := &s.g.Tries[i]
		if !sameHandlerList(base, cand) || !sameEnclosure(s.g.Tries, base, cand) {
			continue
		}
		group = append(group, i)
	}
	return group
}

// sameHandlerList 判断两段区间的 handler 是否逐项一致。
func sameHandlerList(a, b *TryRange) bool {
	if len(a.Handlers) != len(b.Handlers) || len(a.Handlers) == 0 {
		return false
	}
	for i := range a.Handlers {
		x, y := a.Handlers[i], b.Handlers[i]
		if x.Addr != y.Addr || x.All != y.All || x.T.Desc != y.T.Desc {
			return false
		}
	}
	return true
}

// sameEnclosure 判断没有第三段区间把 a 和 b 分到不同的嵌套层级上。
func sameEnclosure(all []TryRange, a, b *TryRange) bool {
	for i := range all {
		x := &all[i]
		if x == a || x == b || sameHandlerList(x, a) {
			continue
		}
		if encloses(x, a) != encloses(x, b) {
			return false
		}
	}
	return true
}

func encloses(outer, inner *TryRange) bool {
	return outer.StartAddr <= inner.StartAddr && inner.EndAddr <= outer.EndAddr
}

func (s *structurer) emitTry(ti int, stop stopSet) (Stmt, int, bool) {
	tr := &s.g.Tries[ti]
	entry, ok := s.g.ByAddr[tr.StartAddr]
	if !ok {
		s.tryDone[ti] = true
		return nil, -1, false
	}

	// 受保护区间不一定连续：d8 常把 if 的一条分支挪到方法末尾，于是同一个
	// 源码级 try 在 DEX 里被切成好几个 try_item，各自挂着同一批 handler。
	// 只认起点那一个区间的话，被挪走的块永远落在区间外，会被下面的 bodyStop
	// 拦成停止点，最后掉进「无法结构化」的兜底段。
	group := s.tryGroup(ti)
	inBody := make(map[int]bool)
	for _, gi := range group {
		g := &s.g.Tries[gi]
		s.tryDone[gi] = true
		for _, b := range s.g.Blocks {
			if b.Start >= g.StartAddr && b.Start < g.EndAddr {
				inBody[b.ID] = true
			}
		}
	}
	if !inBody[entry] {
		return nil, -1, false
	}
	handlers := make(map[int]bool)
	for _, h := range tr.Handlers {
		if h.Block >= 0 {
			handlers[h.Block] = true
		}
	}

	// try 体只能停在「既不在体内、也不是 handler」的块上。
	// 这一条保证 catch 覆盖范围与字节码里的 try 区间完全一致，
	// 不会把区间外的语句挪进 try（那会凭空扩大异常捕获范围）。
	bodyStop := make(stopSet)
	for i := range s.g.Blocks {
		if !inBody[i] && !handlers[i] {
			bodyStop[i] = true
		}
	}
	for k := range stop {
		bodyStop[k] = true
	}
	body, follow := s.region(entry, bodyStop)

	ts := &TryStmt{Body: body}

	// handler 按地址排序，保证 catch 顺序稳定可复现
	hs := append([]HandlerInfo{}, tr.Handlers...)
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].Addr < hs[j].Addr })

	catchStop := make(stopSet)
	for k := range stop {
		catchStop[k] = true
	}
	if follow >= 0 {
		catchStop[follow] = true
	}
	for _, h := range hs {
		if h.Block >= 0 {
			catchStop[h.Block] = true
		}
	}

	seenBlk := map[int]int{} // handler 块 -> Catches 下标，用于合并 multi-catch
	for _, h := range hs {
		if h.Block < 0 {
			continue
		}
		if idx, ok := seenBlk[h.Block]; ok {
			// 同一个 handler 块捕获多个类型 —— 正是 Java 的 multi-catch
			ts.Catches[idx].Types = appendUniqueType(ts.Catches[idx].Types, h.T)
			ts.Catches[idx].All = ts.Catches[idx].All || h.All
			continue
		}
		hb := s.g.Blocks[h.Block]
		var cb Block
		if s.emitted[h.Block] {
			cb = Block{s.exitMarker(h.Block)}
		} else {
			var hfollow int
			cb, hfollow = s.region(h.Block, catchStop.without(h.Block))
			if hfollow >= 0 {
				if follow < 0 {
					follow = hfollow
				} else if hfollow != follow {
					cb = append(cb, s.exitMarker(hfollow))
				}
			}
		}
		ts.Catches = append(ts.Catches, Catch{
			Types: []Type{h.T},
			V:     hb.excVar,
			Body:  cb,
			All:   h.All,
		})
		seenBlk[h.Block] = len(ts.Catches) - 1
	}
	if len(ts.Catches) == 0 {
		// handler 都被别处输出了：退化成普通语句块，代码仍然完整
		return &LabeledStmt{Body: body}, follow, true
	}
	return ts, follow, true
}

// ---------- 表达式取反 ----------

// notExpr 对条件取反。优先改写比较运算符而不是套一层 !，
// 因为 `if (a >= b)` 比 `if (!(a < b))` 更像人写的代码。
func notExpr(e Expr) Expr {
	switch n := e.(type) {
	case *BinExpr:
		if inv, ok := invCmp[n.Op]; ok {
			return &BinExpr{Op: inv, X: n.X, Y: n.Y, T: TBool}
		}
		switch n.Op {
		case "&&":
			return &BinExpr{Op: "||", X: notExpr(n.X), Y: notExpr(n.Y), T: TBool}
		case "||":
			return &BinExpr{Op: "&&", X: notExpr(n.X), Y: notExpr(n.Y), T: TBool}
		}
	case *UnExpr:
		if n.Op == "!" {
			return n.X
		}
	}
	return &UnExpr{Op: "!", X: e, T: TBool}
}

var invCmp = map[string]string{
	"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">",
}
