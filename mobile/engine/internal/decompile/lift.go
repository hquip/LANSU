package decompile

import (
	"fmt"

	"lansu/mobileengine/internal/dex"
)

// MethodCtx 是待反编译方法的上下文。
type MethodCtx struct {
	F           *dex.File
	MethodIdx   uint32
	Owner       Type
	Name        string
	Sig         Proto
	AccessFlags uint32
	Code        *dex.CodeItem
	callInfo    func(uint32) *callTypeInfo
}

func (m *MethodCtx) IsStatic() bool { return m.AccessFlags&dex.AccStatic != 0 }

type lifter struct {
	m   *MethodCtx
	f   *dex.File
	ci  *dex.CodeItem
	g   *CFG
	d   *DomInfo
	s   *ssaBuilder
	cur *BasicBlock

	nregs int

	// 上一条 invoke / filled-new-array 的结果，等待 move-result 领走
	pending         Expr
	pendingT        Type
	pendingStmtAddr uint32

	// 参数寄存器 -> Var
	params []*Var
	this   *Var

	// 未定义寄存器读取（不可达代码 / 异常路径），统一分配一次
	undef map[int]*Var

	warnings []string
}

// Lift 把方法体翻译成带 SSA 变量的 IR，并填充每个基本块的语句列表。
func Lift(m *MethodCtx, g *CFG, d *DomInfo) *lifter {
	l := &lifter{
		m: m, f: m.F, ci: m.Code, g: g, d: d,
		nregs: int(m.Code.RegistersSize),
		undef: map[int]*Var{},
	}
	l.s = newSSA(g, d, l.nregs)

	sites := collectDefSites(g, l.nregs)
	// 参数在入口块被定义
	l.s.placePhis(sites, computeLiveness(g, l.nregs))

	l.initParams()
	l.rename(g.Entry)
	return l
}

// initParams 建立参数寄存器的初始版本。
// Dalvik 约定：参数占用最后 ins_size 个寄存器，非静态方法第一个是 this。
func (l *lifter) initParams() {
	insSize := int(l.ci.InsSize)
	base := l.nregs - insSize
	if base < 0 {
		base = 0
	}
	r := base
	if !l.m.IsStatic() {
		v := &Var{Reg: r, Ver: 0, T: l.m.Owner, IsThis: true, IsParam: true, Name: "this"}
		l.this = v
		l.s.push(r, v)
		r++
	}
	for i, pt := range l.m.Sig.Params {
		if r >= l.nregs {
			break
		}
		v := &Var{Reg: r, Ver: 0, T: pt, IsParam: true, Name: fmt.Sprintf("p%d", i)}
		l.params = append(l.params, v)
		l.s.push(r, v)
		r++
		if pt.IsWide() {
			// 高半寄存器：占位，避免被误读成独立值
			hv := &Var{Reg: r, Ver: 0, T: TUnknown, IsParam: true, Name: v.Name + "$hi"}
			l.s.push(r, hv)
			r++
		}
	}
}

// rename 沿支配树递归重命名并翻译指令。
func (l *lifter) rename(bid int) {
	b := l.g.Blocks[bid]
	pushed := map[int]int{}

	// 1. 块入口的 phi 定义
	for _, p := range b.Phis {
		v := l.s.fresh(p.Reg, TUnknown)
		p.Dst = v
		l.s.push(p.Reg, v)
		pushed[p.Reg]++
	}

	// 2. 翻译指令
	l.cur = b
	l.pending, l.pendingT = nil, TUnknown
	// excSnap 是「第一个可能抛异常的指令之前」的寄存器状态，异常边用它填
	// phi 参数（见第 3 步）。没有异常后继的块不用记。
	var excSnap []*Var
	wantSnap := len(b.ExcSuccs) > 0
	for i := range b.Insns {
		if wantSnap && b.Insns[i].Info().CanThrow() {
			excSnap = l.s.snapshot()
			wantSnap = false
		}
		// 上一条 invoke 有返回值却没被 move-result 领走 —— 结果被丢弃，
		// 但调用本身必须保留，否则副作用就消失了。
		if l.pending != nil && dex.MoveResultKind(b.Insns[i].Op) == dex.ResultNone {
			l.emitPending(b)
		}
		l.liftInsn(b, b.Insns[i], pushed)
	}
	if l.pending != nil {
		l.emitPending(b)
	}

	// 3. 填充后继块的 phi 参数
	//
	// 正常边用块出口状态；异常边用第 2 步存下的快照。
	//
	// 出口状态对异常边是错的，而且错得不显眼：它等于假设异常在块的最后一条
	// 指令之后才抛出，也就是块内所有赋值都已生效。实际恰恰相反 ——
	// `div-int/2addr v3, v8`（源码里的 res = res / a）抛异常时 v3 压根没被写，
	// catch 看到的是除法之前的值。
	//
	// 后果不是少一次赋值那么简单。两边都填出口版本，汇合点的 phi 就成了
	// φ(v, v)，退化掉，v 的新旧两个版本不再进同一个 phi web —— 而 phi 消解
	// 靠的正是把一个 web 并成一个具名变量（见 ssa.go）。于是源码里本是同一个
	// 变量的 res 被拆成 res 和 res2 两个：catch 路径上 res2 从没赋过值，
	// `return res2` 既读错了值，javac 也会报 might not have been initialized。
	//
	// 快照取「第一个可能抛异常的指令之前」而不是块入口：块里 `x = 1;`
	// 这种不会抛的赋值在任何抛出点之前都已生效，按入口状态算会把 x 的前一个
	// 版本也拖进 web，把两条无关的值链焊成一个变量。
	//
	// 块内有多个抛出点时这仍是近似 —— 精确做法要在每个抛出点切块，那会把
	// try 体切得很碎。取第一个抛出点，最常见的单抛出点 try 体是精确的。
	for _, s := range b.AllSuccs() {
		if s < 0 {
			continue
		}
		idx, ok := l.s.predIdx[s][bid]
		if !ok {
			continue
		}
		snap := excSnap
		// 既是正常后继又是异常后继时按正常边算：一条边只有一个 phi 槽位，
		// 正常边是那条一定会走的。
		if snap != nil && containsInt(b.Succs, s) {
			snap = nil
		}
		for _, p := range l.g.Blocks[s].Phis {
			if idx >= len(p.Args) {
				continue
			}
			if snap != nil && p.Reg >= 0 && p.Reg < len(snap) {
				p.Args[idx] = snap[p.Reg]
			} else {
				p.Args[idx] = l.s.top(p.Reg)
			}
		}
	}

	// 4. 递归支配孩子
	for _, c := range l.d.Children[bid] {
		l.rename(c)
	}

	// 5. 弹栈
	for reg, n := range pushed {
		st := l.s.stack[reg]
		if len(st) >= n {
			l.s.stack[reg] = st[:len(st)-n]
		} else {
			l.s.stack[reg] = nil
		}
	}
}

// ---------- 读写寄存器 ----------

func (l *lifter) rd(reg int) Expr {
	if v := l.s.top(reg); v != nil {
		return v
	}
	if v, ok := l.undef[reg]; ok {
		return v
	}
	v := &Var{Reg: reg, Ver: 0, T: TUnknown, Name: fmt.Sprintf("r%d", reg), Decl: true}
	l.undef[reg] = v
	return v
}

// rdT 读寄存器并给出期望类型，用于类型细化。
func (l *lifter) rdT(reg int, t Type) Expr {
	e := l.rd(reg)
	if v, ok := e.(*Var); ok && v.T.IsUnknown() {
		v.T, v.TWeak = t, true
	}
	return e
}

func (l *lifter) def(reg int, t Type, pushed map[int]int) *Var {
	v := l.s.fresh(reg, t)
	l.s.push(reg, v)
	pushed[reg]++
	return v
}

// wr 生成一条赋值语句并定义新版本。
func (l *lifter) wr(b *BasicBlock, in dex.Insn, reg int, t Type, rhs Expr, pushed map[int]int) {
	v := l.def(reg, t, pushed)
	st := &AssignStmt{LHS: v, RHS: rhs, Addr: in.Addr}
	v.Def, v.DefBlk = st, b.ID
	b.Stmts = append(b.Stmts, st)
	if dex.OpAWide[in.Op] && reg+1 < l.nregs {
		// wide 值的高半寄存器不承载独立的值，占位即可
		hv := l.def(reg+1, TUnknown, pushed)
		hv.Inlined = true
	}
}

func (l *lifter) emit(b *BasicBlock, st Stmt) { b.Stmts = append(b.Stmts, st) }

// emitPending 保留被丢弃的调用结果。签名多态调用仍需要有类型的接收点，
// 否则 Java 会把调用点返回类型改成 void，invokeExact 将抛 WrongMethodTypeException。
func (l *lifter) emitPending(b *BasicBlock) {
	if inv, ok := l.pending.(*InvokeExpr); ok && inv.Kind == InvokePolymorphic && !inv.Sig.Ret.IsVoid() {
		v := &Var{Reg: -1, T: inv.Sig.Ret}
		st := &AssignStmt{LHS: v, RHS: inv, Addr: l.pendingStmtAddr}
		v.Def, v.DefBlk = st, b.ID
		l.emit(b, st)
	} else {
		l.emit(b, &ExprStmt{X: l.pending, Addr: l.pendingStmtAddr})
	}
	l.pending, l.pendingT = nil, TUnknown
}

func (l *lifter) warn(format string, args ...any) {
	l.warnings = append(l.warnings, fmt.Sprintf(format, args...))
}

// ---------- 单条指令翻译 ----------

func (l *lifter) liftInsn(b *BasicBlock, in dex.Insn, pushed map[int]int) {
	op := in.Op
	f := l.f

	// 通用分派：先处理有规律的大类，再处理特例。
	if bi := binOps[op]; bi != nil {
		l.liftBin(b, in, bi, pushed)
		return
	}
	if ui := unOps[op]; ui != nil {
		l.liftUn(b, in, ui, pushed)
		return
	}
	if k := fieldOp[op]; k != fieldNone {
		l.liftField(b, in, k, pushed)
		return
	}
	if dex.OpTable[op].IsInvoke() && op != 0xFC && op != 0xFD {
		l.liftInvoke(b, in, invokeOp[op], pushed)
		return
	}
	if c := condOp[op]; c != "" {
		x := l.rd(int(in.A))
		var y Expr
		if condZero[op] {
			// 与 0 比较：引用类型要打印成 null，boolean 打印成 true/false
			if exprType(x).IsRef() {
				y = &NullLit{}
			} else {
				y = &IntLit{Val: 0, T: zeroLitType(x, c)}
			}
		} else {
			y = l.rd(int(in.B))
			if exprType(x).IsUnknown() && exprType(y).IsRef() {
				// 反过来也一样：一边是引用就按引用比较
				if v, ok := x.(*Var); ok {
					v.T, v.TWeak = exprType(y), true
				}
			}
		}
		b.Cond = &BinExpr{Op: c, X: x, Y: y, T: TBool}
		return
	}

	switch {
	case op == 0x00: // nop
		return

	case op >= 0x01 && op <= 0x09: // move / move-wide / move-object
		src := l.rd(int(in.B))
		l.wr(b, in, int(in.A), exprType(src), src, pushed)

	case op >= 0x0A && op <= 0x0C: // move-result*
		rhs := l.pending
		t := l.pendingT
		if rhs == nil {
			rhs = &RawExpr{Text: "/* move-result 无来源 */ null", T: TObject}
			l.warn("addr %04x: move-result 前没有 invoke", in.Addr)
		}
		l.pending, l.pendingT = nil, TUnknown
		l.wr(b, in, int(in.A), t, rhs, pushed)

	case op == 0x0D: // move-exception
		t := TThrow
		if len(b.CatchTypes) == 1 && !b.CatchAll {
			t = b.CatchTypes[0]
		}
		v := l.def(int(in.A), t, pushed)
		v.Decl = true
		v.IsCatch = true
		// 占位赋值：move-exception 的「来源」是 JVM 抛出的异常对象，
		// 写不出对应的表达式。留一条空 RHS 的赋值是为了让后面的内联、
		// 死代码消除、phi 消解都能看到这是一个定义点 —— 少了定义点，
		// 那些分析会把它当成凭空出现的值。
		// 这条语句在 dropCatchPlaceholders 里删掉，不会进入最终输出。
		l.emit(b, &AssignStmt{LHS: v, RHS: &RawExpr{Text: "", T: t}, Addr: in.Addr})
		// 标记：catch 形参由结构化阶段接管
		b.excVar = v

	case op == 0x0E: // return-void
		l.emit(b, &ReturnStmt{})

	case op >= 0x0F && op <= 0x11: // return / return-wide / return-object
		l.emit(b, &ReturnStmt{X: l.rdT(int(in.A), l.m.Sig.Ret)})

	case op >= 0x12 && op <= 0x19: // const 家族
		l.liftConst(b, in, pushed)

	case op == 0x1A || op == 0x1B: // const-string
		l.wr(b, in, int(in.A), TString, &StrLit{Val: f.String(uint32(in.B))}, pushed)

	case op == 0x1C: // const-class
		l.wr(b, in, int(in.A), TClass, &ClassLit{Of: Type{f.TypeName(uint32(in.B))}}, pushed)

	case op == 0x1D: // monitor-enter
		l.emit(b, &monitorStmt{Enter: true, X: l.rd(int(in.A)), Addr: in.Addr})

	case op == 0x1E: // monitor-exit
		l.emit(b, &monitorStmt{Enter: false, X: l.rd(int(in.A)), Addr: in.Addr})

	case op == 0x1F: // check-cast
		t := Type{f.TypeName(uint32(in.B))}
		l.wr(b, in, int(in.A), t, &CastExpr{To: t, X: l.rd(int(in.A))}, pushed)

	case op == 0x20: // instance-of
		t := Type{f.TypeName(uint32(in.C))}
		l.wr(b, in, int(in.A), TBool, &InstanceOfExpr{X: l.rd(int(in.B)), Of: t}, pushed)

	case op == 0x21: // array-length
		l.wr(b, in, int(in.A), TInt, &ArrayLenExpr{Arr: l.rd(int(in.B))}, pushed)

	case op == 0x22: // new-instance
		t := Type{f.TypeName(uint32(in.B))}
		l.wr(b, in, int(in.A), t, &NewExpr{Of: t}, pushed)

	case op == 0x23: // new-array
		at := Type{f.TypeName(uint32(in.C))}
		l.wr(b, in, int(in.A), at, &NewArrayExpr{AT: at, Size: l.rdT(int(in.B), TInt)}, pushed)

	case op == 0x24 || op == 0x25: // filled-new-array
		at := Type{f.TypeName(uint32(in.B))}
		elems := make([]Expr, 0, len(in.Args))
		for _, r := range in.Args {
			elems = append(elems, l.rd(int(r)))
		}
		l.pending = &ArrayInitExpr{AT: at, Elems: elems}
		l.pendingT = at

	case op == 0x26: // fill-array-data
		l.fillArray(b, in)

	case op == 0x27: // throw
		l.emit(b, &ThrowStmt{X: l.rdT(int(in.A), TThrow)})

	case op >= 0x28 && op <= 0x2A: // goto
		return

	case op == 0x2B || op == 0x2C: // packed/sparse-switch
		b.SwSel = l.rdT(int(in.A), TInt)

	case op >= 0x2D && op <= 0x31: // cmp 家族
		bias, isFloat := cmpBias(dex.OpTable[op].Name)
		operandT := TLong
		if op == 0x2D || op == 0x2E {
			operandT = TFloat
		} else if op == 0x2F || op == 0x30 {
			operandT = TDouble
		}
		l.wr(b, in, int(in.A), TInt, &CmpExpr{
			X: l.rdT(int(in.B), operandT), Y: l.rdT(int(in.C), operandT),
			Bias: bias, Float: isFloat, OperandT: operandT,
		}, pushed)

	case op >= 0x44 && op <= 0x4A: // aget 家族
		et := arrayElemT[op]
		l.wr(b, in, int(in.A), et, &ArrayExpr{
			Arr: l.rdT(int(in.B), ArrayOf(et)), Idx: l.rdT(int(in.C), TInt), ET: et,
		}, pushed)

	case op >= 0x4B && op <= 0x51: // aput 家族
		et := arrayElemT[op]
		lhs := &ArrayExpr{Arr: l.rdT(int(in.B), ArrayOf(et)), Idx: l.rdT(int(in.C), TInt), ET: et}
		l.emit(b, &AssignStmt{LHS: lhs, RHS: l.rdT(int(in.A), et), Addr: in.Addr})

	case op == 0xFA || op == 0xFB: // invoke-polymorphic
		l.liftInvoke(b, in, InvokePolymorphic, pushed)

	case op == 0xFC || op == 0xFD: // invoke-custom
		l.liftInvokeCustom(b, in)

	case op == 0xFE: // const-method-handle
		l.wr(b, in, int(in.A), Type{"Ljava/lang/invoke/MethodHandle;"},
			&MethodHandleLit{Text: fmt.Sprintf("methodHandle@%d", in.B)}, pushed)

	case op == 0xFF: // const-method-type
		l.wr(b, in, int(in.A), Type{"Ljava/lang/invoke/MethodType;"},
			&MethodTypeLit{Text: protoString(f, uint32(in.B))}, pushed)

	default:
		l.warn("addr %04x: 未处理的指令 %s (%#02x)", in.Addr, dex.OpTable[op].Name, op)
		if r := dex.DefReg(in); r >= 0 {
			l.wr(b, in, r, TUnknown, &RawExpr{
				Text: fmt.Sprintf("/* %s */ 0", dex.OpTable[op].Name), T: TUnknown,
			}, pushed)
		} else {
			l.emit(b, &CommentStmt{Text: "未支持指令: " + dex.OpTable[op].Name})
		}
	}
}

// monitorStmt 是 monitor-enter/exit 的中间形态，结构化阶段会合成 SyncStmt。
type monitorStmt struct {
	stmtBase
	Enter bool
	X     Expr
	Addr  uint32
}

func zeroLitType(x Expr, op string) Type {
	t := exprType(x)
	if t.Desc == "Z" && (op == "==" || op == "!=") {
		return TBool
	}
	return TInt
}

func exprType(e Expr) Type {
	if e == nil {
		return TUnknown
	}
	return e.Type()
}

func cmpBias(name string) (int, bool) {
	switch name {
	case "cmpl-float":
		return -1, true
	case "cmpg-float":
		return 1, true
	case "cmpl-double":
		return -1, true
	case "cmpg-double":
		return 1, true
	}
	return 0, false // cmp-long
}

func protoString(f *dex.File, idx uint32) string {
	p := f.ProtoID(idx)
	s := "("
	for _, t := range f.ProtoParams(idx) {
		s += f.TypeName(t)
	}
	return s + ")" + f.TypeName(p.ReturnTypeIdx)
}

// ---------- 各类指令 ----------

func (l *lifter) liftConst(b *BasicBlock, in dex.Insn, pushed map[int]int) {
	var val int64
	wide := dex.OpAWide[in.Op]
	switch in.Op {
	case 0x12, 0x13, 0x14: // const/4, const/16, const
		val = int64(in.B)
	case 0x15: // const/high16
		val = int64(int32(in.B) << 16)
	case 0x16, 0x17: // const-wide/16, const-wide/32
		val = int64(in.B)
	case 0x18: // const-wide
		val = in.Wide
	case 0x19: // const-wide/high16
		val = int64(in.B) << 48
	}
	t := TInt
	if wide {
		t = TLong
	}
	// 类型未定：0 既可能是 int 0，也可能是 null 或 0.0f。
	// 先记成 int，类型传播阶段再按使用点回填。
	l.wr(b, in, int(in.A), t, &IntLit{Val: val, T: t, Wide: wide}, pushed)
}

func (l *lifter) liftBin(b *BasicBlock, in dex.Insn, bi *binInfo, pushed map[int]int) {
	var x, y Expr
	rt := bi.T
	opT := bi.T
	// 移位的右操作数在 Java 里是 int
	yT := opT
	if st, ok := shiftOperandType(bi.Op); ok {
		yT = st
	}
	switch {
	case bi.TwoAddr:
		x = l.rdT(int(in.A), opT)
		y = l.rdT(int(in.B), yT)
	case bi.Lit:
		x = l.rdT(int(in.B), opT)
		y = &IntLit{Val: int64(in.C), T: TInt}
	default:
		x = l.rdT(int(in.B), opT)
		y = l.rdT(int(in.C), yT)
	}
	if bi.Reversed {
		x, y = y, x
	}
	l.wr(b, in, int(in.A), rt, &BinExpr{Op: bi.Op, X: x, Y: y, T: rt}, pushed)
}

func (l *lifter) liftUn(b *BasicBlock, in dex.Insn, ui *unInfo, pushed map[int]int) {
	src := l.rdT(int(in.B), ui.From)
	var e Expr
	if ui.Cast {
		e = &CastExpr{To: ui.T, From: ui.From, X: src}
	} else {
		e = &UnExpr{Op: ui.Op, X: src, T: ui.T}
	}
	l.wr(b, in, int(in.A), ui.T, e, pushed)
}

func (l *lifter) liftField(b *BasicBlock, in dex.Insn, k fieldKind, pushed map[int]int) {
	f := l.f
	// 字段索引位置：iget/iput 是 22c 的 C，sget/sput 是 21c 的 B
	var fidx uint32
	if k == fieldInstGet || k == fieldInstPut {
		fidx = uint32(in.C)
	} else {
		fidx = uint32(in.B)
	}
	fl := f.FieldID(fidx)
	owner := Type{f.TypeName(uint32(fl.ClassIdx))}
	ft := Type{f.TypeName(uint32(fl.TypeIdx))}
	name := f.String(fl.NameIdx)

	var obj Expr
	if k == fieldInstGet || k == fieldInstPut {
		obj = l.rdT(int(in.B), owner)
	}
	fe := &FieldExpr{Obj: obj, Owner: owner, Name: name, FT: ft}

	switch k {
	case fieldInstGet, fieldStaticGet:
		l.wr(b, in, int(in.A), ft, fe, pushed)
	case fieldInstPut, fieldStaticPut:
		l.emit(b, &AssignStmt{LHS: fe, RHS: l.rdT(int(in.A), ft), Addr: in.Addr})
	}
}

func (l *lifter) liftInvoke(b *BasicBlock, in dex.Insn, kind InvokeKind, pushed map[int]int) {
	f := l.f
	midx := uint32(in.B)
	m := f.MethodID(midx)
	owner := Type{f.TypeName(uint32(m.ClassIdx))}
	name := f.String(m.NameIdx)
	sig := ParseProto(protoString(f, uint32(m.ProtoIdx)))
	var callInfo *callTypeInfo
	if kind != InvokePolymorphic && l.m.callInfo != nil {
		for _, pt := range sig.Params {
			if pt.IsRef() {
				callInfo = l.m.callInfo(midx)
				break
			}
		}
	}
	if kind == InvokePolymorphic {
		// method_id 只是 MethodHandle.invoke[Exact] 的擦除声明。
		// 45cc/4rcc 的 H 才描述本次调用的参数、wide 槽位和返回类型。
		sig = ParseProto(protoString(f, uint32(in.H)))
	}

	// 把寄存器列表按签名切成实参（wide 参数占两个寄存器）
	regs := in.Args
	pos := 0
	var recv Expr
	if kind != InvokeStatic {
		if pos < len(regs) {
			recv = l.rdT(int(regs[pos]), owner)
			pos++
		}
	}
	args := make([]Expr, 0, len(sig.Params))
	for _, pt := range sig.Params {
		if pos >= len(regs) {
			args = append(args, &RawExpr{Text: "/* 缺少实参 */ null", T: pt})
			continue
		}
		args = append(args, l.rdT(int(regs[pos]), pt))
		pos++
		if pt.IsWide() {
			pos++
		}
	}

	// new-instance + invoke-direct <init> 折叠成 new Foo(...)
	if kind == InvokeDirect && name == "<init>" {
		if v, ok := recv.(*Var); ok {
			if ne, ok2 := newExprOf(v); ok2 {
				no := &NewObjExpr{Of: ne.Of, Args: args, Sig: sig, callInfo: callInfo}
				// 把构造结果重新绑定到接收者变量的新版本
				nv := l.def(v.Reg, ne.Of, pushed)
				l.emit(b, &AssignStmt{LHS: nv, RHS: no, Addr: in.Addr})
				v.CtorFolded = true
				return
			}
		}
		if l.this != nil && recv == Expr(l.this) {
			// this(...) 或 super(...)
			callName := "this"
			if owner.Desc != l.m.Owner.Desc {
				callName = "super"
			}
			l.emit(b, &ExprStmt{X: &InvokeExpr{
				Kind: InvokeDirect, Owner: owner, Name: callName, Sig: sig, Args: args, callInfo: callInfo,
			}, Addr: in.Addr})
			return
		}
	}

	ie := &InvokeExpr{Kind: kind, Owner: owner, Name: name, Sig: sig, Recv: recv, Args: args, callInfo: callInfo}
	if sig.Ret.IsVoid() {
		l.emit(b, &ExprStmt{X: ie, Addr: in.Addr})
		l.pending, l.pendingT = nil, TUnknown
	} else {
		l.pending, l.pendingT = ie, sig.Ret
		// 若后面没有 move-result，emitPending 保留调用及其返回描述符。
		l.pendingStmtAddr = in.Addr
	}
}

func (l *lifter) liftInvokeCustom(b *BasicBlock, in dex.Insn) {
	// invoke-custom 需要解析 call_site_id，超出常规 DEX 结构解析范围，
	// 这里保留原始形式而不是丢弃，保证输出不失真。
	args := make([]Expr, 0, len(in.Args))
	for _, r := range in.Args {
		args = append(args, l.rd(int(r)))
	}
	e := &InvokeExpr{
		Kind: InvokeCustom, Owner: TObject,
		Name: fmt.Sprintf("invokeCustom$%d", in.B),
		Sig:  Proto{Ret: TObject}, Args: args,
	}
	l.pending, l.pendingT = e, TObject
	l.pendingStmtAddr = in.Addr
}

// fillArray 处理 fill-array-data。
//
// new-array + fill-array-data 是一对，javac/d8 用它编译 `new T[]{...}`。
// 天真的做法是直接生成 `arr = new T[]{...}`，但那等于给同一个寄存器造了
// 第二个定义 —— SSA 被破坏，前面那条 new-array 变成谁也删不掉的孤儿，
// 输出里就会出现两次分配。
//
// 正确做法：能确认目标就是紧邻的 new-array 结果（中间没人碰过它、长度也对得上）
// 时，把字面量直接塞进那条 new-array，保持「一个 Var 一个定义」；
// 否则退回逐元素赋值 —— 数组可能已经被别人持有，凭空换一个新对象会改变语义。
func (l *lifter) fillArray(b *BasicBlock, in dex.Insn) {
	arr := l.rd(int(in.A))
	lit := l.fillArrayLit(in, exprType(arr))
	if lit == nil {
		l.emit(b, &CommentStmt{Text: "fill-array-data 解析失败"})
		return
	}
	et := lit.AT.Elem()
	for i, e := range lit.Elems {
		l.emit(b, &AssignStmt{
			LHS:  &ArrayExpr{Arr: arr, Idx: &IntLit{Val: int64(i), T: TInt}, ET: et},
			RHS:  e,
			Addr: in.Addr,
		})
	}
}

// fillArrayLit 从 payload 读出数组初始化数据。解析失败返回 nil。
func (l *lifter) fillArrayLit(in dex.Insn, arrT Type) *ArrayInitExpr {
	fad, ok := dex.ParseFillArrayData(l.ci.Insns, in.PayloadAddr)
	if !ok {
		l.warn("fill-array-data @%04x 的 payload 解析失败", in.Addr)
		return nil
	}
	et := arrT.Elem()
	if et.IsUnknown() {
		et = widthToType(fad.ElementWidth)
	}
	elems := make([]Expr, 0, fad.Size)
	for i := 0; i < fad.Size; i++ {
		off := i * fad.ElementWidth
		if off+fad.ElementWidth > len(fad.Data) {
			break
		}
		elems = append(elems, &IntLit{Val: readLE(fad.Data[off:], fad.ElementWidth), T: et})
	}
	return &ArrayInitExpr{AT: ArrayOf(et), Elems: elems, Raw: true}
}

func widthToType(w int) Type {
	switch w {
	case 1:
		return TByte
	case 2:
		return TShort
	case 4:
		return TInt
	case 8:
		return TLong
	}
	return TInt
}

func readLE(b []byte, w int) int64 {
	var v uint64
	for i := 0; i < w && i < len(b); i++ {
		v |= uint64(b[i]) << (8 * i)
	}
	switch w {
	case 1:
		return int64(int8(v))
	case 2:
		return int64(int16(v))
	case 4:
		return int64(int32(v))
	}
	return int64(v)
}

// newExprOf 判断变量的定义是不是裸 new-instance。
func newExprOf(v *Var) (*NewExpr, bool) {
	if v.Def == nil {
		return nil, false
	}
	ne, ok := v.Def.RHS.(*NewExpr)
	return ne, ok
}
