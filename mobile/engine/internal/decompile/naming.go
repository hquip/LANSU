package decompile

import (
	"fmt"
	"strings"
	"unicode"

	"lansu/mobileengine/internal/dex"
)

// 变量命名与声明位置。
//
// 命名优先级：
//  1. debug_info_item 里的真实局部变量名 —— 这是编译期写进 DEX 的原始标识符，
//     只要没被 R8 剥掉就比任何启发式都准。原版 ASC 和 androguard DAD 都没用这块。
//  2. 按类型推断：ArrayList -> arrayList，String -> str，int -> i。
//  3. 兜底 v<寄存器号>。
//
// 声明位置用「所有出现点在结构化语句树上的最近公共祖先」来定，
// 保证变量声明一定支配它的全部使用，不会生成 Java 编译不过的代码。

// Namer 负责给一个方法里的变量取名。
type Namer struct {
	used map[string]bool
	dbg  *dex.DebugInfo
	m    *MethodCtx
	// 每个变量的全部赋值地址，查 debug_info 用（见 assignAddrs）
	defAddrs map[*Var][]uint32
}

func NewNamer(m *MethodCtx, dbg *dex.DebugInfo) *Namer {
	return &Namer{used: map[string]bool{}, dbg: dbg, m: m}
}

// NameAll 给语句树里出现的每个变量赋名。
func (n *Namer) NameAll(body *Block) {
	vars := collectVars(body)
	n.defAddrs = assignAddrs(body)
	// 先处理参数：它们的名字最可能来自 debug_info，且不应被局部变量抢占
	for _, v := range vars {
		if v.IsThis {
			v.Name = "this"
			n.used["this"] = true
		}
	}
	for _, v := range vars {
		if v.IsParam && !v.IsThis {
			v.Name = n.pick(n.paramHint(v), v)
		}
	}
	for _, v := range vars {
		if v.IsParam || v.IsThis {
			continue
		}
		v.Name = n.pick(n.localHint(v), v)
	}
}

// paramHint 给形参取名。
func (n *Namer) paramHint(v *Var) string {
	if n.dbg != nil {
		// debug_info 的 ParamNames 与形参一一对应；用寄存器号反推序号
		if idx := n.paramIndex(v); idx >= 0 && idx < len(n.dbg.ParamNames) {
			if s := n.dbg.ParamNames[idx]; validIdent(s) {
				return s
			}
		}
		// 参数也可能以局部变量形式记录在 locals 里（起始地址 0）
		if lv, ok := n.dbg.LocalAt(uint32(v.Reg), 0); ok && validIdent(lv.Name) {
			return lv.Name
		}
	}
	return typeHint(v.T)
}

// paramIndex 把寄存器号换算成形参序号（考虑 this 与 wide 占两个寄存器）。
func (n *Namer) paramIndex(v *Var) int {
	nregs := int(n.m.Code.RegistersSize)
	base := nregs - int(n.m.Code.InsSize)
	if base < 0 {
		base = 0
	}
	r := base
	if !n.m.IsStatic() {
		if v.Reg == r {
			return -1 // this
		}
		r++
	}
	for i, pt := range n.m.Sig.Params {
		if r == v.Reg {
			return i
		}
		r++
		if pt.IsWide() {
			r++
		}
	}
	return -1
}

// localHint 给局部变量取名。
func (n *Namer) localHint(v *Var) string {
	if n.dbg != nil && v.Reg >= 0 {
		if s := n.dbgLocalName(v); s != "" {
			return s
		}
	}
	return typeHint(v.T)
}

// dbgLocalName 从 debug_info 里挑这个变量的源码名。
func (n *Namer) dbgLocalName(v *Var) string {
	// Def 是 SSA 意义上的唯一定义点，最贴切，先认它。
	//
	// 别拿它跟其它赋值点一起投票：debug_info 的作用域记得并不严实，隔壁那个
	// 复用同一寄存器的变量常常把区间铺得更宽，票反倒更多 —— 三处都赋 Intent
	// 的变量会被叫成 i。
	if v.Def != nil {
		if s := n.nameAt(v, v.Def.Addr); s != "" {
			return s
		}
	}
	// Def 那里查不到：合并后代表的 Def 常落在 try 外的 null 初始化上，
	// debug_info 的作用域够不着。这时拿其余赋值点投票，取覆盖最多的那个。
	votes := map[string]int{}
	var order []string // 票数相同时按首次出现定序，保证输出可复现
	for _, a := range n.defAddrs[v] {
		s := n.nameAt(v, a)
		if s == "" {
			continue
		}
		if votes[s] == 0 {
			order = append(order, s)
		}
		votes[s]++
	}
	best, bestN := "", 0
	for _, s := range order {
		if votes[s] > bestN {
			best, bestN = s, votes[s]
		}
	}
	return best
}

// nameAt 查某个地址上这个寄存器叫什么，查不到返回空串。
func (n *Namer) nameAt(v *Var, addr uint32) string {
	// 定义点之后的第一条指令才算这个变量活跃，两个地址都试
	for _, a := range [2]uint32{addr, addr + 1} {
		if lv, ok := n.dbg.LocalAt(uint32(v.Reg), a); ok && validIdent(lv.Name) {
			return lv.Name
		}
	}
	return ""
}

// assignAddrs 收集每个变量的全部赋值地址。
//
// phi 消解把整个 web 并成一个 Var，代表的 Def 只能指向其中一条赋值，
// 而 debug_info 的局部变量表是按作用域记的，名字往往只覆盖其中一段。
// try 里赋值、try 外还有个 null 初始化时，代表的 Def 常常落在 try 外那条上，
// 按它的地址查什么都查不到，源码里本来有的名字就丢了 —— cursor 打成 c 的反面。
func assignAddrs(body *Block) map[*Var][]uint32 {
	out := map[*Var][]uint32{}
	eachBlockPost(body, func(b *Block) {
		for _, st := range *b {
			as, ok := st.(*AssignStmt)
			if !ok {
				continue
			}
			if v, ok := as.LHS.(*Var); ok {
				out[v] = append(out[v], as.Addr)
			}
		}
	})
	return out
}

// pick 在候选名基础上消重。
func (n *Namer) pick(hint string, v *Var) string {
	if hint == "" {
		hint = "v"
	}
	if javaKeywords[hint] {
		hint += "_"
	}
	if !n.used[hint] {
		n.used[hint] = true
		return hint
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s%d", hint, i)
		if !n.used[cand] {
			n.used[cand] = true
			return cand
		}
	}
}

// typeHint 由类型推一个名字。
func typeHint(t Type) string {
	d := t.Desc
	if d == "" {
		return "v"
	}
	if strings.HasPrefix(d, "[") {
		el := typeHint(Type{strings.TrimLeft(d, "[")})
		return el + "Arr"
	}
	switch d {
	case "Z":
		return "z"
	case "B":
		return "b"
	case "S":
		return "s"
	case "C":
		return "c"
	case "I":
		return "i"
	case "J":
		return "j"
	case "F":
		return "f"
	case "D":
		return "d"
	case "V":
		return "v"
	case "Ljava/lang/String;":
		return "str"
	case "Ljava/lang/Object;":
		return "obj"
	}
	short := ShortName(t.Java())
	// 内部类 Foo$Bar 取 Bar
	if i := strings.LastIndexByte(short, '$'); i >= 0 && i+1 < len(short) {
		short = short[i+1:]
	}
	short = strings.TrimSuffix(short, "[]")
	if short == "" {
		return "obj"
	}
	// 全大写的短名（常见于混淆后的 A、BC）直接小写，否则首字母小写
	r := []rune(short)
	if !unicode.IsLetter(r[0]) {
		return "obj"
	}
	allUpper := true
	for _, c := range r {
		if unicode.IsLower(c) {
			allUpper = false
			break
		}
	}
	if allUpper {
		return strings.ToLower(short)
	}
	r[0] = unicode.ToLower(r[0])
	out := string(r)
	if out == short {
		out = "a" + short
	}
	return out
}

func validIdent(s string) bool {
	if s == "" || javaKeywords[s] {
		return false
	}
	for i, c := range s {
		if i == 0 && !(unicode.IsLetter(c) || c == '_' || c == '$') {
			return false
		}
		if i > 0 && !(unicode.IsLetter(c) || unicode.IsDigit(c) || c == '_' || c == '$') {
			return false
		}
	}
	return true
}

var javaKeywords = map[string]bool{
	"abstract": true, "assert": true, "boolean": true, "break": true, "byte": true,
	"case": true, "catch": true, "char": true, "class": true, "const": true,
	"continue": true, "default": true, "do": true, "double": true, "else": true,
	"enum": true, "extends": true, "final": true, "finally": true, "float": true,
	"for": true, "goto": true, "if": true, "implements": true, "import": true,
	"instanceof": true, "int": true, "interface": true, "long": true, "native": true,
	"new": true, "package": true, "private": true, "protected": true, "public": true,
	"return": true, "short": true, "static": true, "strictfp": true, "super": true,
	"switch": true, "synchronized": true, "this": true, "throw": true, "throws": true,
	"transient": true, "try": true, "void": true, "volatile": true, "while": true,
	"true": true, "false": true, "null": true, "var": true, "record": true,
}

// ---------- 变量收集 ----------

// collectVars 按首次出现顺序收集语句树里的全部变量（顺序稳定，输出可复现）。
func collectVars(body *Block) []*Var {
	seen := map[*Var]bool{}
	var out []*Var
	add := func(v *Var) {
		if v != nil && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	var walkB func(Block)
	walkB = func(b Block) {
		for _, st := range b {
			for _, slot := range allExprSlots(st) {
				walkVars(*slot, add)
			}
			switch n := st.(type) {
			case *AssignStmt:
				if v, ok := n.LHS.(*Var); ok {
					add(v)
				}
			case *DeclStmt:
				add(n.V)
			case *TryStmt:
				for _, c := range n.Catches {
					add(c.V)
				}
			}
			for _, cb := range childBlocks(st) {
				walkB(*cb)
			}
		}
	}
	walkB(*body)
	return out
}

// ---------- catch 形参拆分 ----------

// SplitSharedCatchVars 把被多个 catch 子句共用的异常变量拆成各自独立的一份。
//
// 几个 handler 复用同一个 Dalvik 寄存器时，它们的异常变量会被 phi web 并成一个，
// 于是所有 catch 子句共享同一个 Var —— 名字只能有一个，类型也退化成几种异常的
// 公共父类。打出来就是：
//
//	catch (InstantiationException obj)                   { ... }
//	catch (IllegalAccessException obj)                   { ... }
//	catch (ClassNotFoundException noSuchMethodException) { ... }
//
// 语法上合法（每个 catch 子句自成作用域），但名字在说谎：读的人会以为最后那个
// 抓的是 NoSuchMethodException。逆向场景下认错异常类型是要付代价的。
//
// 拆开是安全的 —— 前提是这个变量确实只在各个 catch 体内部出现。只要有一处漏在
// 外面（嵌套 try 共用同一个变量，或者 web 里混进了非异常的定义），拆完引用就断了，
// 那时宁可保留难看的名字。
func SplitSharedCatchVars(body *Block) {
	type site struct {
		c    *Catch
		body *Block
	}
	sites := map[*Var][]site{}
	eachBlockPost(body, func(b *Block) {
		for _, st := range *b {
			ts, ok := st.(*TryStmt)
			if !ok {
				continue
			}
			for i := range ts.Catches {
				c := &ts.Catches[i]
				if c.V != nil {
					sites[c.V] = append(sites[c.V], site{c, &c.Body})
				}
			}
		}
	})

	for v, ss := range sites {
		// 单个 catch 而且类型已经对得上，没必要动
		if len(ss) == 1 && catchVarType(*ss[0].c).Desc == v.T.Desc {
			continue
		}
		// 出现点必须全在这些 catch 体里。各 catch 体互不重叠，分别计数求和就是
		// 「落在 catch 体内的出现次数」；嵌套共用会让某处被数两遍，和总数对不上，
		// 正好被这条判断挡掉。
		total := countVarIn(*body, v)
		inside := 0
		for _, s := range ss {
			inside += countVarIn(*s.body, v)
		}
		if total != inside {
			continue
		}
		for _, s := range ss {
			nv := &Var{Reg: v.Reg, Ver: v.Ver, T: catchVarType(*s.c), IsCatch: true, Decl: true}
			substVarIn(s.body, v, nv)
			s.c.V = nv
		}
	}
}

// catchVarType 返回一个 catch 子句该用的形参类型。
// multi-catch 要取各类型的公共父类，这里没有类层次可查，退回 Throwable —— 和 javac 一致。
func catchVarType(c Catch) Type {
	if len(c.Types) == 1 && !c.All {
		return c.Types[0]
	}
	return TThrow
}

// countVarIn 数一个变量在语句树里出现了多少次。
// 只数表达式位置和赋值左侧，不数 Catch.V —— 那是声明，不是使用。
func countVarIn(b Block, v *Var) int {
	n := 0
	var walk func(b Block)
	walk = func(b Block) {
		for _, st := range b {
			for _, slot := range allExprSlots(st) {
				walkVars(*slot, func(x *Var) {
					if x == v {
						n++
					}
				})
			}
			switch s := st.(type) {
			case *AssignStmt:
				if x, ok := s.LHS.(*Var); ok && x == v {
					n++
				}
			case *DeclStmt:
				if s.V == v {
					n++
				}
			}
			for _, cb := range childBlocks(st) {
				walk(*cb)
			}
		}
	}
	walk(b)
	return n
}

// substVarIn 把语句树里对 from 的引用全部换成 to。
func substVarIn(b *Block, from, to *Var) {
	rewriteExprsIn(b, func(e Expr) Expr {
		if x, ok := e.(*Var); ok && x == from {
			return to
		}
		return e
	})
	// allExprSlots 对 `v = ...` 只给出 RHS 槽位（免得重写动到赋值左侧），
	// 所以左侧和声明得单独再走一趟。
	var walk func(b *Block)
	walk = func(b *Block) {
		for _, st := range *b {
			switch s := st.(type) {
			case *AssignStmt:
				if x, ok := s.LHS.(*Var); ok && x == from {
					s.LHS = to
				}
			case *DeclStmt:
				if s.V == from {
					s.V = to
				}
			}
			for _, cb := range childBlocks(st) {
				walk(cb)
			}
		}
	}
	walk(b)
}

// ---------- 声明位置 ----------

type declStep struct {
	blk *Block
	idx int
}

// PlaceDeclarations 给每个局部变量决定声明位置。
//
// 算法：记录变量在语句树上的全部出现点路径，取最近公共祖先块；
// 在该块中最早的相关语句处声明。这样声明一定支配所有使用，
// 生成的 Java 不会出现 "variable might not have been initialized" 之外的作用域错误。
func PlaceDeclarations(body *Block) {
	occ := map[*Var][][]declStep{}
	// order 是变量首次出现的顺序。occ 只能按它遍历，不能直接 range ——
	// Go 的 map 遍历顺序是随机的，而同一个位置要插入多个声明时，谁先谁后
	// 完全由这个顺序决定。少了它，同一个类反编译两次会得到不同的输出
	// （a2dp 样本 1353 个类里有 17 个会漂），dump 出来的两棵树没法 diff。
	var order []*Var
	var path []declStep

	record := func(v *Var) {
		// catch 形参和方法形参一样，声明由子句自己给出，这里不能再声明一次，
		// 否则 catch 体里会冒出一个同名变量把形参遮蔽掉。
		if v == nil || v.IsParam || v.IsThis || v.IsCatch {
			return
		}
		if _, seen := occ[v]; !seen {
			order = append(order, v)
		}
		cp := make([]declStep, len(path))
		copy(cp, path)
		occ[v] = append(occ[v], cp)
	}

	var walkB func(b *Block)
	walkB = func(b *Block) {
		for i := range *b {
			st := (*b)[i]
			path = append(path, declStep{b, i})
			for _, slot := range allExprSlots(st) {
				walkVars(*slot, record)
			}
			switch n := st.(type) {
			case *AssignStmt:
				if v, ok := n.LHS.(*Var); ok {
					record(v)
				}
			case *DeclStmt:
				record(n.V)
			case *TryStmt:
				// catch 形参由 catch 子句自己声明，不参与
			}
			for _, cb := range childBlocks(st) {
				walkB(cb)
			}
			path = path[:len(path)-1]
		}
	}
	walkB(body)

	// 待插入的声明
	var pending []declIns

	for _, v := range order {
		paths := occ[v]
		if len(paths) == 0 {
			continue
		}
		// 最长公共前缀
		k := len(paths[0])
		for _, p := range paths[1:] {
			if len(p) < k {
				k = len(p)
			}
		}
		depth := 0
		for depth < k {
			same := true
			for _, p := range paths[1:] {
				if p[depth].blk != paths[0][depth].blk {
					same = false
					break
				}
			}
			if !same {
				break
			}
			depth++
		}
		if depth == 0 {
			// 理论上不会发生（根块总是共同祖先），保险起见退化到根
			depth = 1
		}
		lvl := depth - 1
		blk := paths[0][lvl].blk
		minIdx := paths[0][lvl].idx
		for _, p := range paths[1:] {
			if p[lvl].idx < minIdx {
				minIdx = p[lvl].idx
			}
		}
		// 最早出现点是一条 for，而它的初始化正好在给 v 赋值：声明并进 for 头部，
		// 也就是源码里的 for (int i = 0; ...)。
		//
		// 前提是 v 的每一处出现都落在这条 for 上 —— 循环跑完还有人读 i 的话，
		// 声明缩进 for 头部就够不着了。
		if ls, ok := (*blk)[minIdx].(*LoopStmt); ok && ls.Kind == LoopFor && len(ls.Init) == 1 {
			if as, ok := ls.Init[0].(*AssignStmt); ok && as.Op == "" {
				if lhs, ok := as.LHS.(*Var); ok && lhs == v && allAtIdx(paths, lvl, minIdx) {
					as.Decl = true
					v.Decl = true
					continue
				}
			}
		}
		// 最早出现点如果正好是对它本身的普通赋值，就地声明即可
		if as, ok := (*blk)[minIdx].(*AssignStmt); ok && as.Op == "" {
			if lhs, ok := as.LHS.(*Var); ok && lhs == v {
				as.Decl = true
				v.Decl = true
				continue
			}
		}
		pending = append(pending, declIns{blk, minIdx, v})
		v.Decl = true
	}

	// 按块聚合后从后往前插入，避免下标错位
	byBlk := map[*Block][]declIns{}
	for _, p := range pending {
		byBlk[p.blk] = append(byBlk[p.blk], p)
	}
	for blk, list := range byBlk {
		// 同一位置可能要插多个变量；按下标降序插入
		sortInsDesc(list)
		for _, p := range list {
			decl := &DeclStmt{V: p.v}
			nb := make(Block, 0, len(*blk)+1)
			nb = append(nb, (*blk)[:p.idx]...)
			nb = append(nb, decl)
			nb = append(nb, (*blk)[p.idx:]...)
			*blk = nb
		}
	}
}

// allAtIdx 判断所有出现点在 lvl 这一层是不是都落在同一条语句上。
func allAtIdx(paths [][]declStep, lvl, idx int) bool {
	for _, p := range paths {
		if p[lvl].idx != idx {
			return false
		}
	}
	return true
}

// declIns 是一次待插入的变量声明。
type declIns struct {
	blk *Block
	idx int
	v   *Var
}

// sortInsDesc 按下标降序排列（插入排序，同一块里的声明数量很小）。
func sortInsDesc(list []declIns) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].idx > list[j-1].idx; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}
