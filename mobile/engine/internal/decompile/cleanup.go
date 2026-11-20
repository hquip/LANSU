package decompile

import "math"

// 结构化之后的模式还原。
//
// 到这一步语义已经正确了，这个文件负责把「编译器展开过的形态」收回源码形态。
// 每一条改写都必须是等价变换，注释里写清楚为什么等价。
//
// 这些还原是输出可读性的分水岭。androguard DAD 基本不做这一层，所以它的输出
// 里满屏都是 StringBuilder 链和 `if (x != 0)`；jadx 做得比较全，这里对齐了它的
// 主要项目，并额外补了 cmp 折叠和三元还原。

// Cleanup 在结构化后的语句树上跑全部 peephole。
func Cleanup(body *Block) {
	// 先把 move-exception 的占位赋值摘掉，免得后面的模式匹配把它当成真语句
	eachBlockPost(body, dropCatchPlaceholders)
	// 自底向上：先收内层，外层匹配时看到的就是已收敛的形态
	eachBlockPost(body, func(b *Block) {
		foldArrayInit(b)
		foldSync(b)
		foldTernary(b)
		compoundAssign(b)
		recoverFor(b)
		dropEmpty(b)
		spliceAnonLabels(b)
	})
	// 表达式级改写与语句结构无关，单独扫一遍
	rewriteExprsIn(body, peepholeExpr)
	// 先尝试 cmp 与零比较的折叠，再展开剩余浮点 cmp。展开后的两次
	// 操作数读取会阻止下方单次使用内联重复执行其定义式。
	rewriteExprsIn(body, func(e Expr) Expr {
		if c, ok := e.(*CmpExpr); ok && c.Float {
			return floatCmpExpr(c)
		}
		return e
	})
	// 上面几轮改写会释放出新的一次性临时变量，最后统一收一次
	inlineSingleUse(body)
	eachBlockPost(body, dropEmpty)
}

// dropCatchPlaceholders 删掉 move-exception 留下的空赋值。
//
// 提升阶段给 move-exception 造了一条 `v = <空>` 的赋值，让内联、死代码消除、
// phi 消解能看到这个定义点（见 lift.go）。到了输出阶段它就得消失：异常对象
// 是 `catch (E v)` 这个形参绑定的，块内再写一遍既没有右值可填 —— 打出来是
// `Throwable throwable = ;` —— 又会声明一个同名变量把形参遮蔽掉。
//
// 按 IsCatch 匹配而不是「catch 体的第一条语句」：handler 块偶尔会被结构化
// 阶段安排到别处输出，那时这条赋值就不在 catch 体里了，按位置找会漏掉。
func dropCatchPlaceholders(b *Block) {
	out := (*b)[:0]
	for _, st := range *b {
		if as, ok := st.(*AssignStmt); ok && as.Op == "" {
			if v, ok := as.LHS.(*Var); ok && v.IsCatch {
				if r, ok := as.RHS.(*RawExpr); ok && r.Text == "" {
					continue
				}
			}
		}
		out = append(out, st)
	}
	*b = out
}

// ---------- 遍历基础设施 ----------

// childBlocks 返回语句里嵌套的语句块槽位。
func childBlocks(st Stmt) []*Block {
	switch n := st.(type) {
	case *IfStmt:
		return []*Block{&n.Then, &n.Else}
	case *LoopStmt:
		// Init 和 Post 也算子块，顺序按执行顺序排 —— 声明定位取的是最早
		// 出现点，for (int i = 0; ...) 里的 i 必须算在初始化那一条上。
		return []*Block{&n.Init, &n.Body, &n.Post}
	case *SwitchStmt:
		out := make([]*Block, 0, len(n.Cases)+1)
		for i := range n.Cases {
			out = append(out, &n.Cases[i].Body)
		}
		if n.HasDef {
			out = append(out, &n.Default)
		}
		return out
	case *TryStmt:
		out := make([]*Block, 0, len(n.Catches)+1)
		out = append(out, &n.Body)
		for i := range n.Catches {
			out = append(out, &n.Catches[i].Body)
		}
		return out
	case *SyncStmt:
		return []*Block{&n.Body}
	case *LabeledStmt:
		return []*Block{&n.Body}
	}
	return nil
}

// eachBlockPost 后序遍历所有语句块。
func eachBlockPost(b *Block, fn func(*Block)) {
	for _, st := range *b {
		for _, cb := range childBlocks(st) {
			eachBlockPost(cb, fn)
		}
	}
	fn(b)
}

// rewriteExprsIn 对块内所有表达式槽位应用 fn（自底向上）。
func rewriteExprsIn(b *Block, fn func(Expr) Expr) {
	for _, st := range *b {
		for _, cb := range childBlocks(st) {
			rewriteExprsIn(cb, fn)
		}
		for _, slot := range allExprSlots(st) {
			rewriteSlot(slot, fn)
		}
	}
}

func rewriteSlot(slot *Expr, fn func(Expr) Expr) {
	if *slot == nil {
		return
	}
	for _, c := range childSlots(*slot) {
		rewriteSlot(c, fn)
	}
	*slot = fn(*slot)
}

// allExprSlots 返回语句上所有表达式槽位（含 stmtExprs 不覆盖的条件、选择子等）。
func allExprSlots(st Stmt) []*Expr {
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
	case *IfStmt:
		return []*Expr{&n.Cond}
	case *LoopStmt:
		if n.Cond != nil {
			return []*Expr{&n.Cond}
		}
	case *SwitchStmt:
		return []*Expr{&n.X}
	case *SyncStmt:
		return []*Expr{&n.X}
	case *monitorStmt:
		return []*Expr{&n.X}
	case *DeclStmt:
		if n.Init != nil {
			return []*Expr{&n.Init}
		}
	}
	return nil
}

// ---------- 表达式 peephole ----------

func peepholeExpr(e Expr) Expr {
	switch n := e.(type) {
	case *BinExpr:
		if r := foldCmp(n); r != nil {
			return r
		}
		if r := foldBoolCompare(n); r != nil {
			return r
		}
		if r := foldNegLit(n); r != nil {
			return r
		}
	case *InvokeExpr:
		if r := foldStringBuilder(n); r != nil {
			return r
		}
		if r := foldBoxing(n); r != nil {
			return r
		}
	case *UnExpr:
		// !!x -> x
		if n.Op == "!" {
			if inner, ok := n.X.(*UnExpr); ok && inner.Op == "!" {
				return inner.X
			}
		}
	}
	return e
}

// foldCmp 把 cmp-long / cmpl-float 与随后的零比较合成一次直接比较。
//
//	cmp-long v0, v2, v4 ; if-gtz v0   =>   if (v2 > v4)
//
// cmp-long 的结果只有 -1/0/1，`cmp(a,b) op 0` 等价于 `a op b`。
// 浮点比较还须检查 NaN bias，只在 NaN 分支与直接比较一致时折叠。
func foldCmp(n *BinExpr) Expr {
	if _, ok := invCmp[n.Op]; !ok {
		return nil
	}
	c, ok := n.X.(*CmpExpr)
	if !ok {
		return nil
	}
	lit, ok := n.Y.(*IntLit)
	if !ok || lit.Val != 0 {
		return nil
	}
	if c.Float {
		// NaN 参与时 cmpl 返回 -1、cmpg 返回 +1。
		// `!=` / `==` 折叠后语义一致（NaN 与任何数都不相等，
		// cmp 结果非 0 也确实表示不相等）；
		// 直接大小比较遇到 NaN 恒为 false，只有原 bias 也让条件为 false
		// 时才能折叠：小于用 cmpg，大于用 cmpl。
		switch n.Op {
		case "==", "!=":
			// 安全
		case "<", "<=":
			if c.Bias < 0 {
				return nil
			}
		case ">", ">=":
			if c.Bias > 0 {
				return nil
			}
		}
	}
	x, y := cmpOperands(c)
	return &BinExpr{Op: n.Op, X: x, Y: y, T: TBool}
}

// cmpOperands 按指令类型解释 const 的位模式，不把浮点常量当作整数比较。
func cmpOperands(c *CmpExpr) (Expr, Expr) {
	t := c.OperandT
	if t.IsUnknown() {
		t = MergeType(exprType(c.X), exprType(c.Y))
	}
	typed := func(e Expr) Expr {
		if l, ok := e.(*IntLit); ok && l.Wide == t.IsWide() && !t.IsUnknown() {
			copy := *l
			copy.T = t
			return &copy
		}
		return e
	}
	return typed(c.X), typed(c.Y)
}

// floatCmpExpr 用 IEEE 大小/相等比较保留 cmpl/cmpg 的 NaN bias，且让
// +0.0 和 -0.0 比较为 0。Float.compare/Double.compare 的全序不具备这些语义。
// 操作数的求值由浮点 cmp 内联保护留在独立定义中，这里只重复读取其值。
func floatCmpExpr(c *CmpExpr) Expr {
	x, y := cmpOperands(c)
	cmp := func(op string) Expr { return &BinExpr{Op: op, X: x, Y: y, T: TBool} }
	lit := func(v int64) Expr { return &IntLit{Val: v, T: TInt} }
	op, first, bias := ">", int64(1), int64(-1)
	if c.Bias > 0 {
		op, first, bias = "<", -1, 1
	}
	return &TernaryExpr{
		C: cmp(op), A: lit(first), T: TInt,
		B: &TernaryExpr{C: cmp("=="), A: lit(0), B: lit(bias), T: TInt},
	}
}

// foldBoolCompare 把布尔值与 0 的比较还原成布尔表达式。
//
//	if-nez v0  =>  if (v0)       （v0 是 boolean）
//	if-eqz v0  =>  if (!v0)
//
// 只在操作数确实是 boolean 时改写；int 的 `x != 0` 保持原样。
func foldBoolCompare(n *BinExpr) Expr {
	if n.Op != "==" && n.Op != "!=" {
		return nil
	}
	lit, ok := n.Y.(*IntLit)
	if !ok || lit.Val != 0 {
		return nil
	}
	if exprType(n.X).Desc != "Z" {
		return nil
	}
	if n.Op == "!=" {
		return n.X
	}
	return notExpr(n.X)
}

// foldNegLit 把加减一个负字面量翻成相反的运算符。
//
//	a + -1  =>  a - 1
//
// 字节码里减常量就是 add-int/lit8 v, v, #-1，不翻过来输出里满眼都是 `+ -1`。
// 二进制补码下 a + (-c) 和 a - c 连溢出行为都一样，是等价改写。
//
// 两个前提：结果得是整数类型（"a" + -1 是字符串拼接，翻成减法直接语法错），
// 字面量取负不能溢出（MinInt64 没有对应的正值）。
func foldNegLit(n *BinExpr) Expr {
	if n.Op != "+" && n.Op != "-" {
		return nil
	}
	if !n.T.IsIntLike() && n.T.Desc != "J" {
		return nil
	}
	lit, ok := n.Y.(*IntLit)
	if !ok || lit.Val >= 0 || lit.Val == math.MinInt64 || lit.Hex {
		return nil
	}
	op := "-"
	if n.Op == "-" {
		op = "+"
	}
	neg := *lit
	neg.Val = -lit.Val
	return &BinExpr{Op: op, X: n.X, Y: &neg, T: n.T}
}

const sbDesc = "Ljava/lang/StringBuilder;"
const sbufDesc = "Ljava/lang/StringBuffer;"

// foldStringBuilder 把 StringBuilder 链还原成 + 拼接。
//
//	new StringBuilder().append("a").append(x).toString()  =>  "a" + x
//
// javac / R8 会把所有字符串拼接展开成这种链，不还原的话输出几乎无法阅读。
func foldStringBuilder(n *InvokeExpr) Expr {
	if n.Name != "toString" || n.Recv == nil || len(n.Args) != 0 {
		return nil
	}
	if n.Owner.Desc != sbDesc && n.Owner.Desc != sbufDesc {
		return nil
	}
	var parts []Expr
	cur := n.Recv
	for {
		switch x := cur.(type) {
		case *InvokeExpr:
			if x.Name != "append" || len(x.Args) != 1 || x.Recv == nil {
				return nil
			}
			if x.Owner.Desc != sbDesc && x.Owner.Desc != sbufDesc {
				return nil
			}
			parts = append(parts, x.Args[0])
			cur = x.Recv
		case *NewObjExpr:
			if x.Of.Desc != sbDesc && x.Of.Desc != sbufDesc {
				return nil
			}
			switch len(x.Args) {
			case 0:
			case 1:
				// new StringBuilder(s) 的初值也是一个拼接项，
				// 但 new StringBuilder(int) 是容量参数，不能当字符串。
				if len(x.Sig.Params) == 1 && x.Sig.Params[0].Desc == "I" {
					break
				}
				parts = append(parts, x.Args[0])
			default:
				return nil
			}
			cur = nil
		default:
			// 链的源头不是 new（比如来自字段或参数），保持原样更安全
			return nil
		}
		if cur == nil {
			break
		}
	}
	if len(parts) == 0 {
		return &StrLit{Val: ""}
	}
	// parts 是从外往内收集的，反转成求值顺序
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	if len(parts) == 1 {
		// 单项：必须保证结果仍是 String
		if exprType(parts[0]).Desc == "Ljava/lang/String;" {
			return parts[0]
		}
		return &BinExpr{Op: "+", X: &StrLit{Val: ""}, Y: parts[0], T: TString}
	}
	// 前两项都不是 String 时 `a + b` 会变成算术加法，需要引一个空串
	if exprType(parts[0]).Desc != "Ljava/lang/String;" &&
		exprType(parts[1]).Desc != "Ljava/lang/String;" {
		parts = append([]Expr{&StrLit{Val: ""}}, parts...)
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out = &BinExpr{Op: "+", X: out, Y: p, T: TString}
	}
	return out
}

// 装箱/拆箱调用与源码里的隐式转换一一对应，去掉它们更接近原始写法。
var unboxCalls = map[string]string{
	"Ljava/lang/Integer;.intValue":     "I",
	"Ljava/lang/Long;.longValue":       "J",
	"Ljava/lang/Short;.shortValue":     "S",
	"Ljava/lang/Byte;.byteValue":       "B",
	"Ljava/lang/Character;.charValue":  "C",
	"Ljava/lang/Boolean;.booleanValue": "Z",
	"Ljava/lang/Float;.floatValue":     "F",
	"Ljava/lang/Double;.doubleValue":   "D",
}

// foldBoxing 去掉自动拆箱调用。
//
//	((Integer) x).intValue()  =>  (int) x
//
// 装箱方向（Integer.valueOf(x)）不还原：那个调用在源码里也可能是显式写的，
// 而且去掉之后类型会从 Integer 变成 int，可能改变重载决议。
func foldBoxing(n *InvokeExpr) Expr {
	if n.Recv == nil || len(n.Args) != 0 {
		return nil
	}
	d, ok := unboxCalls[n.Owner.Desc+"."+n.Name]
	if !ok {
		return nil
	}
	return &CastExpr{To: Type{d}, X: n.Recv}
}

// ---------- 语句 peephole ----------

// foldSync 把 monitor-enter/exit 对合成 synchronized 块。
//
// R8 生成的形态是 monitor-enter ... monitor-exit，并额外用一个 catch-all
// 保证异常路径上也执行 monitor-exit。这里只处理同一语句序列里配对的情形，
// 配不上的保持 monitorStmt 原样输出（带注释），不猜。
func foldSync(b *Block) {
	src := *b
	var out Block
	for i := 0; i < len(src); i++ {
		m, ok := src[i].(*monitorStmt)
		if !ok || !m.Enter {
			out = append(out, src[i])
			continue
		}
		depth := 0
		end := -1
		for j := i + 1; j < len(src); j++ {
			m2, ok := src[j].(*monitorStmt)
			if !ok {
				continue
			}
			if m2.Enter {
				depth++
				continue
			}
			if depth > 0 {
				depth--
				continue
			}
			if sameLValue(m2.X, m.X) {
				end = j
			}
			break
		}
		if end < 0 {
			out = append(out, src[i])
			continue
		}
		inner := append(Block{}, src[i+1:end]...)
		foldSync(&inner)
		out = append(out, &SyncStmt{X: m.X, Body: inner})
		i = end
	}
	*b = out
}

// foldTernary 把「两条分支只各赋一次同一个变量」还原成三元表达式。
//
//	if (c) { v = a; } else { v = b; }   =>   v = c ? a : b;
//	if (c) { return a; } else { return b; }  =>  return c ? a : b;
//
// 等价性：三元表达式只求值被选中的那一支，与 if 完全一致，
// 所以即使 a / b 带副作用也安全。
func foldTernary(b *Block) {
	src := *b
	for i, st := range src {
		ifst, ok := st.(*IfStmt)
		if !ok || len(ifst.Then) != 1 || len(ifst.Else) != 1 {
			continue
		}
		// 赋值形态
		ta, aok := ifst.Then[0].(*AssignStmt)
		ea, bok := ifst.Else[0].(*AssignStmt)
		if aok && bok && ta.Op == "" && ea.Op == "" && sameLValue(ta.LHS, ea.LHS) {
			if isRaw(ta.RHS) || isRaw(ea.RHS) {
				continue
			}
			t := MergeType(exprType(ta.RHS), exprType(ea.RHS))
			src[i] = &AssignStmt{
				LHS:  ta.LHS,
				RHS:  &TernaryExpr{C: ifst.Cond, A: ta.RHS, B: ea.RHS, T: t},
				Decl: ta.Decl || ea.Decl,
				Addr: ta.Addr,
			}
			continue
		}
		// return 形态
		tr, aok := ifst.Then[0].(*ReturnStmt)
		er, bok := ifst.Else[0].(*ReturnStmt)
		if aok && bok && tr.X != nil && er.X != nil {
			if isRaw(tr.X) || isRaw(er.X) {
				continue
			}
			t := MergeType(exprType(tr.X), exprType(er.X))
			src[i] = &ReturnStmt{X: &TernaryExpr{C: ifst.Cond, A: tr.X, B: er.X, T: t}}
		}
	}
}

func isRaw(e Expr) bool {
	_, ok := e.(*RawExpr)
	return ok
}

// compoundAssign 把 v = v op y 收成 v op= y。
func compoundAssign(b *Block) {
	for _, st := range *b {
		as, ok := st.(*AssignStmt)
		if !ok || as.Op != "" {
			continue
		}
		bin, ok := as.RHS.(*BinExpr)
		if !ok {
			continue
		}
		switch bin.Op {
		case "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", ">>>":
		default:
			continue
		}
		if !sameLValue(bin.X, as.LHS) {
			continue
		}
		// 左值本身带副作用（例如数组下标是调用）时不能折叠，
		// 因为复合赋值只求值左值一次，而原式求值了两次。
		if !pureLValue(as.LHS) {
			continue
		}
		as.Op = bin.Op
		as.RHS = bin.Y
	}
}

// sameLValue 判断两个表达式是否指向同一个存储位置。
func sameLValue(a, b Expr) bool {
	switch x := a.(type) {
	case *Var:
		y, ok := b.(*Var)
		return ok && x == y
	case *FieldExpr:
		y, ok := b.(*FieldExpr)
		if !ok || x.Name != y.Name || x.Owner.Desc != y.Owner.Desc {
			return false
		}
		if x.Obj == nil || y.Obj == nil {
			return x.Obj == nil && y.Obj == nil
		}
		return sameLValue(x.Obj, y.Obj)
	case *ArrayExpr:
		y, ok := b.(*ArrayExpr)
		if !ok {
			return false
		}
		return sameLValue(x.Arr, y.Arr) && sameOperand(x.Idx, y.Idx)
	}
	return false
}

// sameOperand 用于下标这类不写内存的位置比较。
func sameOperand(a, b Expr) bool {
	if sameLValue(a, b) {
		return true
	}
	la, ok1 := a.(*IntLit)
	lb, ok2 := b.(*IntLit)
	return ok1 && ok2 && la.Val == lb.Val
}

// pureLValue 判断左值求值本身没有副作用。
func pureLValue(e Expr) bool {
	switch x := e.(type) {
	case *Var:
		return true
	case *FieldExpr:
		return x.Obj == nil || pureLValue(x.Obj)
	case *ArrayExpr:
		if !pureLValue(x.Arr) {
			return false
		}
		switch x.Idx.(type) {
		case *Var, *IntLit:
			return true
		}
		return false
	}
	return false
}

// recoverFor 把 while + 尾部步进还原成 for。
//
//	i = 0; while (i < n) { body; i++; }   =>   for (int i = 0; i < n; i++) { body }
//
// 前提：循环体里不能有无标签 continue —— while 形态下 continue 会跳过步进语句，
// for 形态下 continue 反而会执行步进，两者不等价。
func recoverFor(b *Block) {
	src := *b
	changed := false
	for i := 0; i < len(src); i++ {
		ls, ok := src[i].(*LoopStmt)
		if !ok || ls.Kind != LoopWhile || len(ls.Body) == 0 || ls.Cond == nil {
			continue
		}
		post, ok := ls.Body[len(ls.Body)-1].(*AssignStmt)
		if !ok {
			continue
		}
		v, ok := post.LHS.(*Var)
		if !ok {
			continue
		}
		if !condUsesVar(ls.Cond, v) {
			continue
		}
		if hasBareContinue(ls.Body[:len(ls.Body)-1]) {
			continue
		}
		ls.Kind = LoopFor
		ls.Post = Block{post}
		ls.Body = ls.Body[:len(ls.Body)-1]
		// 初始化：循环前紧邻的一条对同一变量的普通赋值
		if i > 0 {
			if init, ok := src[i-1].(*AssignStmt); ok && init.Op == "" {
				if iv, ok := init.LHS.(*Var); ok && iv == v {
					ls.Init = Block{init}
					src = append(src[:i-1], src[i:]...)
					i--
					changed = true
				}
			}
		}
	}
	if changed {
		*b = src
	}
}

func condUsesVar(e Expr, v *Var) bool {
	found := false
	walkExpr(e, func(x Expr) bool {
		if x == Expr(v) {
			found = true
			return false
		}
		return true
	})
	return found
}

// hasBareContinue 检查是否存在作用于当前循环的无标签 continue。
func hasBareContinue(b Block) bool {
	found := false
	var walk func(Block)
	walk = func(bl Block) {
		for _, st := range bl {
			if found {
				return
			}
			switch n := st.(type) {
			case *ContinueStmt:
				if n.Label == "" {
					found = true
				}
			case *LoopStmt:
				// 内层循环自己消化无标签 continue
			case *IfStmt:
				walk(n.Then)
				walk(n.Else)
			case *SwitchStmt:
				for _, c := range n.Cases {
					walk(c.Body)
				}
				walk(n.Default)
			case *TryStmt:
				walk(n.Body)
				for _, c := range n.Catches {
					walk(c.Body)
				}
			case *SyncStmt:
				walk(n.Body)
			case *LabeledStmt:
				walk(n.Body)
			}
		}
	}
	walk(b)
	return found
}

// dropEmpty 删掉空的 if 分支与空 if。
func dropEmpty(b *Block) {
	src := *b
	out := src[:0]
	for _, st := range src {
		if ifst, ok := st.(*IfStmt); ok {
			if len(ifst.Then) == 0 && len(ifst.Else) == 0 {
				// 条件本身可能有副作用（比如内联进来的调用），那就保留求值
				if hasSideEffect(ifst.Cond) {
					out = append(out, &ExprStmt{X: ifst.Cond})
				}
				continue
			}
			if len(ifst.Then) == 0 {
				ifst.Cond = notExpr(ifst.Cond)
				ifst.Then, ifst.Else = ifst.Else, nil
			}
		}
		out = append(out, st)
	}
	*b = out
}

// spliceAnonLabels 把无标签的 LabeledStmt 展开回上层语句序列。
func spliceAnonLabels(b *Block) {
	need := false
	for _, st := range *b {
		if lb, ok := st.(*LabeledStmt); ok && lb.Label == "" {
			need = true
			break
		}
	}
	if !need {
		return
	}
	out := make(Block, 0, len(*b))
	for _, st := range *b {
		if lb, ok := st.(*LabeledStmt); ok && lb.Label == "" {
			out = append(out, lb.Body...)
			continue
		}
		out = append(out, st)
	}
	*b = out
}

// DropTrailingVoidReturn 删掉 void 方法末尾多余的 return;。
func DropTrailingVoidReturn(b *Block) {
	if len(*b) == 0 {
		return
	}
	if r, ok := (*b)[len(*b)-1].(*ReturnStmt); ok && r.X == nil {
		*b = (*b)[:len(*b)-1]
	}
}

// foldArrayInit 把「new-array + 逐元素赋值」收回数组字面量：
//
//	int[] a = new int[3];  a[0]=1; a[1]=2; a[2]=3;   ->   int[] a = new int[]{1, 2, 3};
//
// fill-array-data 在提升阶段就展开成了逐元素赋值（那是唯一不破坏 SSA 的表示），
// 这里统一收回去；顺带把 aput 序列（String[] 这类没有 payload 的数组）也一起还原。
//
// 三个前提缺一不可，否则宁可不折叠：
//   - 长度是常量，且下标恰好覆盖 0..n-1，顺序递增 —— 部分初始化的数组不能折；
//   - 赋值语句紧邻，中间没有其它语句 —— 中间隔着的语句可能观察到半初始化状态；
//   - 元素表达式里不出现数组自身 —— `a[1] = a[0]` 折成字面量就读到未初始化值了。
func foldArrayInit(b *Block) {
	src := *b
	out := src[:0]
	for i := 0; i < len(src); i++ {
		n := tryFoldArrayAt(src, i)
		out = append(out, src[i])
		i += n
	}
	*b = out
}

// tryFoldArrayAt 尝试在下标 i 处折叠，返回被吸收掉的后续语句条数。
func tryFoldArrayAt(src []Stmt, i int) int {
	arr, na, ok := newArrayTarget(src[i])
	if !ok {
		return 0
	}
	size, konst := constIntOf(na.Size)
	// 需要 src[i+1 .. i+size] 这 size 条赋值都在
	if !konst || size <= 0 || size > 1<<16 || i+int(size) >= len(src) {
		return 0
	}

	elems := make([]Expr, 0, size)
	for k := int64(0); k < size; k++ {
		as, ok := src[i+1+int(k)].(*AssignStmt)
		if !ok {
			return 0
		}
		ae, ok := as.LHS.(*ArrayExpr)
		if !ok || ae.Arr != Expr(arr) {
			return 0
		}
		idx, ok := constIntOf(ae.Idx)
		if !ok || idx != k {
			return 0
		}
		if exprMentions(as.RHS, arr) {
			return 0
		}
		elems = append(elems, as.RHS)
	}

	lit := &ArrayInitExpr{AT: na.AT, Elems: elems}
	if def, ok := src[i].(*AssignStmt); ok {
		def.RHS = lit
	} else {
		src[i].(*DeclStmt).Init = lit
	}
	// 数组变量在这些赋值里被读了 size 次，折叠后这些读消失了
	arr.Uses -= int(size)
	if arr.Uses < 0 {
		arr.Uses = 0
	}
	return int(size)
}

// newArrayTarget 识别「某变量 = new T[n]」，兼容赋值与带初值的声明两种形态。
func newArrayTarget(st Stmt) (*Var, *NewArrayExpr, bool) {
	switch n := st.(type) {
	case *AssignStmt:
		v, ok := n.LHS.(*Var)
		if !ok {
			return nil, nil, false
		}
		na, ok := n.RHS.(*NewArrayExpr)
		if !ok {
			return nil, nil, false
		}
		return v, na, true
	case *DeclStmt:
		if n.V == nil || n.Init == nil {
			return nil, nil, false
		}
		na, ok := n.Init.(*NewArrayExpr)
		if !ok {
			return nil, nil, false
		}
		return n.V, na, true
	}
	return nil, nil, false
}

// exprMentions 判断表达式里是否出现某个变量。
func exprMentions(e Expr, v *Var) bool {
	found := false
	walkExpr(e, func(x Expr) bool {
		if x == Expr(v) {
			found = true
			return false
		}
		return true
	})
	return found
}

// constIntOf 取出整型常量值。
func constIntOf(e Expr) (int64, bool) {
	if n, ok := e.(*IntLit); ok {
		return n.Val, true
	}
	return 0, false
}

// ---------- 一次性临时变量消除 ----------

// inlineSingleUse 把「定义之后紧接着只用一次」的临时变量消掉：
//
//	SomeException e = new SomeException("x");  throw e;
//	  ->  throw new SomeException("x");
//
// 寄存器分配天然会产生大量这种一次性中间变量，不消掉输出会比源码肿一倍。
// 块内内联在结构化之前就跑过一轮，但很多机会是在数组折叠、StringBuilder 还原
// 之后才出现的，所以这里再收一次。
//
// 唯一的安全前提是**不改变求值顺序**：把定义式挪到使用点，如果使用点前面还有
// 别的带副作用的子表达式，两者顺序就颠倒了。定义式本身是纯的时候顺序无所谓，
// 否则要求它的使用位置在该语句的求值序列里排在所有不纯节点之前。
func inlineSingleUse(body *Block) {
	for round := 0; round < 4; round++ {
		if !inlineSingleUsePass(body, countVarUsesIn(body)) {
			return
		}
	}
}

func inlineSingleUsePass(body *Block, uses map[*Var]int) bool {
	changed := false
	eachBlockPost(body, func(b *Block) {
		src := *b
		out := make(Block, 0, len(src))
		for i := 0; i < len(src); i++ {
			if i+1 < len(src) && tryInlineInto(src[i], src[i+1], uses) {
				changed = true
				continue // 定义语句被使用点吸收
			}
			out = append(out, src[i])
		}
		*b = out
	})
	return changed
}

// tryInlineInto 尝试把 def 的右值搬进紧随其后的 use 语句。
func tryInlineInto(def, use Stmt, uses map[*Var]int) bool {
	v, e, ok := singleDefOf(def)
	if !ok || v.IsParam || v.IsThis || uses[v] != 1 {
		return false
	}
	if _, isRaw := e.(*RawExpr); isRaw {
		return false // 兜底表达式保持独立可见
	}
	// 循环条件每轮都要重新求值，把定义搬进去等于改变执行次数
	if _, isLoop := use.(*LoopStmt); isLoop {
		return false
	}
	slots := evalOrderSlots(use)
	pos := -1
	n := 0
	for i, s := range slots {
		if *s == Expr(v) {
			n++
			if pos < 0 {
				pos = i
			}
		}
	}
	if n != 1 {
		return false
	}
	// 纯表达式挪到哪都一样；不纯的必须排在使用点前面所有节点之前
	if hasSideEffect(e) || mayThrow(e) {
		if !inlinePreservesEvaluation(allExprSlots(use), v) {
			return false
		}
	}
	*slots[pos] = e
	return true
}

// singleDefOf 取出「变量 = 表达式」形态的定义。
func singleDefOf(st Stmt) (*Var, Expr, bool) {
	switch n := st.(type) {
	case *AssignStmt:
		if v, ok := n.LHS.(*Var); ok && n.RHS != nil {
			return v, n.RHS, true
		}
	case *DeclStmt:
		if n.V != nil && n.Init != nil {
			return n.V, n.Init, true
		}
	}
	return nil, nil, false
}

// evalOrderSlots 按 Java 求值顺序列出语句里的表达式槽位（子节点先于父节点）。
// 只走本语句自己的槽位，不进嵌套语句块 —— 往条件分支或循环体里搬定义
// 会改变它是否执行、执行几次。
func evalOrderSlots(st Stmt) []*Expr {
	var out []*Expr
	var rec func(s *Expr)
	rec = func(s *Expr) {
		if *s == nil {
			return
		}
		for _, c := range childSlots(*s) {
			rec(c)
		}
		out = append(out, s)
	}
	for _, s := range allExprSlots(st) {
		rec(s)
	}
	return out
}

// inlinePreservesEvaluation 检查不纯定义是否仍在同一次、同一求值位置执行。
// 子表达式按 Java 的先后顺序扫描；父节点的调用/异常发生在子节点之后。
// 短路右侧和三元分支可能不执行，不能吸收原本无条件执行的定义。
func inlinePreservesEvaluation(slots []*Expr, v *Var) bool {
	priorImpure, found, safe := false, false, false
	var scan func(Expr, bool)
	scan = func(e Expr, conditional bool) {
		if e == nil || found {
			return
		}
		if e == Expr(v) {
			found, safe = true, !priorImpure && !conditional
			return
		}
		switch n := e.(type) {
		case *TernaryExpr:
			scan(n.C, conditional)
			scan(n.A, true)
			scan(n.B, true)
		case *BinExpr:
			scan(n.X, conditional)
			scan(n.Y, conditional || n.Op == "&&" || n.Op == "||")
		default:
			for _, child := range childSlots(e) {
				scan(*child, conditional)
			}
		}
		if !found && nodeImpure(e) {
			priorImpure = true
		}
	}
	for _, slot := range slots {
		scan(*slot, false)
	}
	return safe
}

// nodeImpure 判断单个节点自身求值是否有副作用或可能抛异常（不看子节点）。
func nodeImpure(x Expr) bool {
	switch n := x.(type) {
	case *InvokeExpr, *NewObjExpr, *NewExpr, *RawExpr,
		*ArrayExpr, *ArrayLenExpr, *NewArrayExpr, *NewMultiArrayExpr:
		return true
	case *CastExpr:
		return castMayThrow(n)
	case *FieldExpr:
		// 实例字段可能 NPE，静态字段读可能触发 <clinit>
		return true
	case *BinExpr:
		return n.Op == "/" || n.Op == "%"
	}
	return false
}

// countVarUsesIn 统计整棵语句树里每个变量出现了几次（赋值目标不算）。
func countVarUsesIn(body *Block) map[*Var]int {
	uses := map[*Var]int{}
	eachBlockPost(body, func(b *Block) {
		for _, st := range *b {
			for _, slot := range allExprSlots(st) {
				if *slot == nil {
					continue
				}
				walkExpr(*slot, func(x Expr) bool {
					if v, ok := x.(*Var); ok {
						uses[v]++
					}
					return true
				})
			}
		}
	})
	return uses
}
