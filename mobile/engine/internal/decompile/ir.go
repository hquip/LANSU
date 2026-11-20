package decompile

// 反编译中间表示。
//
// 分两层：Expr 是表达式树，Stmt 是语句。Dalvik 是寄存器机，每条指令都写一个
// 寄存器；把「只被用一次的定义」内联回使用点，寄存器机就还原成了表达式树。
// 这一步是产出可读 Java 的关键，见 inline.go。

// ---------- 表达式 ----------

// Java 运算符优先级，数字越大结合越紧。
const (
	precAssign  = 1
	precTernary = 2
	precOr      = 3
	precAnd     = 4
	precBitOr   = 5
	precBitXor  = 6
	precBitAnd  = 7
	precEq      = 8
	precRel     = 9
	precShift   = 10
	precAdd     = 11
	precMul     = 12
	precCast    = 13
	precUnary   = 14
	precPrimary = 15
)

// Expr 是表达式节点。
type Expr interface {
	Type() Type
	Prec() int
	exprNode()
}

type exprBase struct{}

func (exprBase) exprNode() {}

// Var 是一个 SSA 值 / 局部变量。
type Var struct {
	exprBase
	Reg int // 原始 Dalvik 寄存器号，-1 表示编译器生成
	Ver int // SSA 版本
	T   Type
	// TWeak 表示 T 只是从使用点推出来的上界，不是定义点给的真类型
	// —— 传给 makeText(CharSequence) 就先按 CharSequence 记着。
	// phi 消解合并类型时得让着定义点来的那个，见 mergeVarType。
	TWeak   bool
	Name    string // 命名阶段填充
	IsParam bool
	IsThis  bool
	// IsCatch 表示这个变量由 move-exception 定义，最终会成为 catch 形参。
	// 形参本身就是声明，所以声明放置阶段必须跳过它，否则会在 catch 体里
	// 再声明一个同名变量，把形参遮蔽掉。
	IsCatch bool

	// 内联分析用
	Def     *AssignStmt // 唯一定义点（SSA 保证）
	DefBlk  int         // 定义所在块
	Uses    int         // 使用次数
	Inlined bool        // 已被内联到使用点，定义语句应删除
	Escapes bool        // 跨基本块被使用，不可内联
	Decl    bool        // 是否需要声明
	// CtorFolded 表示这个 new-instance 已被折叠进 new Foo(...)，原赋值应删除
	CtorFolded bool
}

func (v *Var) Type() Type { return v.T }
func (v *Var) Prec() int  { return precPrimary }

// IntLit 是整数/字符/布尔/浮点字面量。Val 存原始位模式，
// 打印时按 T 决定解释方式（Dalvik 的 const 不带类型信息）。
type IntLit struct {
	exprBase
	Val  int64
	T    Type
	Hex  bool // 提示按十六进制打印
	Wide bool // 来自 const-wide
}

func (l *IntLit) Type() Type { return l.T }
func (l *IntLit) Prec() int {
	if l.Val < 0 {
		return precUnary
	}
	return precPrimary
}

// StrLit 是字符串字面量。
type StrLit struct {
	exprBase
	Val string
}

func (l *StrLit) Type() Type { return TString }
func (l *StrLit) Prec() int  { return precPrimary }

// ClassLit 是 Foo.class。
type ClassLit struct {
	exprBase
	Of Type
}

func (l *ClassLit) Type() Type { return TClass }
func (l *ClassLit) Prec() int  { return precPrimary }

// NullLit 是 null。
type NullLit struct {
	exprBase
	T Type
}

func (l *NullLit) Type() Type {
	if l.T.IsUnknown() {
		return TObject
	}
	return l.T
}
func (l *NullLit) Prec() int { return precPrimary }

// BinExpr 是二元运算。
type BinExpr struct {
	exprBase
	Op   string
	X, Y Expr
	T    Type
}

func (e *BinExpr) Type() Type { return e.T }
func (e *BinExpr) Prec() int  { return binPrec(e.Op) }

func binPrec(op string) int {
	switch op {
	case "*", "/", "%":
		return precMul
	case "+", "-":
		return precAdd
	case "<<", ">>", ">>>":
		return precShift
	case "<", ">", "<=", ">=", "instanceof":
		return precRel
	case "==", "!=":
		return precEq
	case "&":
		return precBitAnd
	case "^":
		return precBitXor
	case "|":
		return precBitOr
	case "&&":
		return precAnd
	case "||":
		return precOr
	}
	return precPrimary
}

// UnExpr 是一元运算：- ~ !
type UnExpr struct {
	exprBase
	Op string
	X  Expr
	T  Type
}

func (e *UnExpr) Type() Type { return e.T }
func (e *UnExpr) Prec() int  { return precUnary }

// CastExpr 是类型转换。
type CastExpr struct {
	exprBase
	To   Type
	From Type // 数值转换指令的来源类型；const 内联后仍须按此解释原始位模式。
	X    Expr
}

func (e *CastExpr) Type() Type { return e.To }
func (e *CastExpr) Prec() int  { return precCast }

// InstanceOfExpr 是 x instanceof T。
type InstanceOfExpr struct {
	exprBase
	X  Expr
	Of Type
}

func (e *InstanceOfExpr) Type() Type { return TBool }
func (e *InstanceOfExpr) Prec() int  { return precRel }

// CmpExpr 对应 cmp-long / cmpl-float / cmpg-double，结果是 int（-1/0/1）。
// 后续若与 if-eqz 之类配对，会被折叠成普通比较。
type CmpExpr struct {
	exprBase
	X, Y     Expr
	Bias     int // -1 = cmpl（NaN 判小），+1 = cmpg，0 = cmp-long
	Float    bool
	OperandT Type // 指令指定的操作数类型；const 的位模式不能据其默认 int 类型解释
}

func (e *CmpExpr) Type() Type { return TInt }
func (e *CmpExpr) Prec() int {
	if e.Float {
		return precTernary
	}
	return precPrimary
}

// FieldExpr 是字段访问。Obj 为 nil 表示静态字段。
type FieldExpr struct {
	exprBase
	Obj   Expr
	Owner Type
	Name  string
	FT    Type
}

func (e *FieldExpr) Type() Type { return e.FT }
func (e *FieldExpr) Prec() int  { return precPrimary }

// ArrayExpr 是数组下标访问。
type ArrayExpr struct {
	exprBase
	Arr, Idx Expr
	ET       Type
}

func (e *ArrayExpr) Type() Type { return e.ET }
func (e *ArrayExpr) Prec() int  { return precPrimary }

// ArrayLenExpr 是 arr.length。
type ArrayLenExpr struct {
	exprBase
	Arr Expr
}

func (e *ArrayLenExpr) Type() Type { return TInt }
func (e *ArrayLenExpr) Prec() int  { return precPrimary }

// NewArrayExpr 是 new T[n]。
type NewArrayExpr struct {
	exprBase
	AT   Type // 数组类型本身
	Size Expr
}

func (e *NewArrayExpr) Type() Type { return e.AT }
func (e *NewArrayExpr) Prec() int  { return precCast }

// NewMultiArrayExpr 是 new T[a][b]。
type NewMultiArrayExpr struct {
	exprBase
	AT    Type
	Sizes []Expr
}

func (e *NewMultiArrayExpr) Type() Type { return e.AT }
func (e *NewMultiArrayExpr) Prec() int  { return precCast }

// ArrayInitExpr 是 new T[]{a, b, c}。
type ArrayInitExpr struct {
	exprBase
	AT    Type
	Elems []Expr
	// Raw 表示元素来自 fill-array-data，值是原始位模式
	Raw bool
}

func (e *ArrayInitExpr) Type() Type { return e.AT }
func (e *ArrayInitExpr) Prec() int  { return precPrimary }

// NewExpr 是尚未与构造器配对的 new-instance。
// 正常情况下会在 inline 阶段被折叠成 NewObjExpr。
type NewExpr struct {
	exprBase
	Of Type
}

func (e *NewExpr) Type() Type { return e.Of }
func (e *NewExpr) Prec() int  { return precCast }

// NewObjExpr 是 new Foo(args)。
type NewObjExpr struct {
	exprBase
	Of       Type
	Args     []Expr
	Sig      Proto
	callInfo *callTypeInfo
}

func (e *NewObjExpr) Type() Type { return e.Of }
func (e *NewObjExpr) Prec() int  { return precCast }

// InvokeKind 区分调用形式。
type InvokeKind uint8

const (
	InvokeVirtual InvokeKind = iota
	InvokeSuper
	InvokeDirect
	InvokeStatic
	InvokeInterface
	InvokePolymorphic
	InvokeCustom
)

// InvokeExpr 是方法调用。
type InvokeExpr struct {
	exprBase
	Kind     InvokeKind
	Owner    Type
	Name     string
	Sig      Proto
	Recv     Expr // static 为 nil
	Args     []Expr
	callInfo *callTypeInfo
}

func (e *InvokeExpr) Type() Type { return e.Sig.Ret }
func (e *InvokeExpr) Prec() int {
	if e.Kind == InvokePolymorphic && !e.Sig.Ret.IsVoid() {
		return precCast
	}
	return precPrimary
}

// TernaryExpr 是 c ? a : b。
type TernaryExpr struct {
	exprBase
	C, A, B Expr
	T       Type
}

func (e *TernaryExpr) Type() Type { return e.T }
func (e *TernaryExpr) Prec() int  { return precTernary }

// PhiExpr 只存在于 SSA 阶段，destruct 后消失。
type PhiExpr struct {
	exprBase
	Args  []*Var
	Preds []int // 与 Args 一一对应的前驱块号
	T     Type
}

func (e *PhiExpr) Type() Type { return e.T }
func (e *PhiExpr) Prec() int  { return precPrimary }

// MethodHandleLit / MethodTypeLit 对应 const-method-handle / const-method-type。
type MethodHandleLit struct {
	exprBase
	Text string
}

func (e *MethodHandleLit) Type() Type { return Type{"Ljava/lang/invoke/MethodHandle;"} }
func (e *MethodHandleLit) Prec() int  { return precPrimary }

type MethodTypeLit struct {
	exprBase
	Text string
}

func (e *MethodTypeLit) Type() Type { return Type{"Ljava/lang/invoke/MethodType;"} }
func (e *MethodTypeLit) Prec() int  { return precPrimary }

// AnnExpr 是嵌套在别的注解里、或者当默认值用的注解，比如
// `@RequiresPermission.Read(@RequiresPermission("x"))` 里的内层那个。
//
// 它只在注解上下文里出现，不会从字节码里 lift 出来 —— encoded_value 的
// ValAnnotation 是唯一的来源。放在 Expr 体系里是为了让注解值只有一套渲染路径。
type AnnExpr struct {
	exprBase
	Ann AnnotationSrc
}

func (e *AnnExpr) Type() Type { return e.Ann.T }
func (e *AnnExpr) Prec() int  { return precPrimary }

// RawExpr 是兜底：无法建模的指令原样保留，保证输出不丢信息。
type RawExpr struct {
	exprBase
	Text string
	T    Type
}

func (e *RawExpr) Type() Type { return e.T }
func (e *RawExpr) Prec() int  { return precPrimary }

// ---------- 语句 ----------

// Stmt 是语句节点。
type Stmt interface{ stmtNode() }

type stmtBase struct{}

func (stmtBase) stmtNode() {}

// Block 是语句序列。
type Block []Stmt

// AssignStmt 是赋值。LHS 只能是 Var / FieldExpr / ArrayExpr。
type AssignStmt struct {
	stmtBase
	LHS  Expr
	RHS  Expr
	Decl bool   // 是否在此处声明变量
	Op   string // 复合赋值，如 "+" 表示 x += y；空表示普通赋值
	Addr uint32 // 源指令地址，便于调试
}

// ExprStmt 是求值丢弃（主要是 void 调用）。
type ExprStmt struct {
	stmtBase
	X    Expr
	Addr uint32
}

// ReturnStmt X 为 nil 表示 return;。
type ReturnStmt struct {
	stmtBase
	X Expr
}

// ThrowStmt 是 throw。
type ThrowStmt struct {
	stmtBase
	X Expr
}

// IfStmt 是条件分支。
type IfStmt struct {
	stmtBase
	Cond Expr
	Then Block
	Else Block
}

// LoopKind 区分循环形态。
type LoopKind uint8

const (
	LoopWhile LoopKind = iota
	LoopDoWhile
	LoopFor
	LoopForever
)

// LoopStmt 是循环。
type LoopStmt struct {
	stmtBase
	Kind LoopKind
	Cond Expr
	// Init / Post 是 for 头部的初始化与步进，各最多一条语句。
	//
	// 用 Block 而不是 Stmt，是为了让它们出现在 childBlocks 里 —— 命名、声明定位、
	// 内联、死代码消除全都靠那个函数遍历语句树。当初写成 Stmt，这两处就成了遍历
	// 的盲区：提进 for 头部的语句在后续 pass 眼里等于不存在，它引用的变量被当成
	// 没人用而删掉定义（输出里冒出没声明过的 v15_4），声明位置也只按循环体里的
	// 使用点算，于是 `for (i = 0; i < n; i = j)` 里的 j 声明在了循环体内 ——
	// 作用域够不着，javac 直接 cannot find symbol。
	Init  Block
	Post  Block
	Body  Block
	Label string
}

// SwitchCase 是一个 case 分支。
type SwitchCase struct {
	Keys []int32 // 多个 key 共用一个 body 时长度 > 1
	Body Block
	// FallThrough 为 true 时不生成 break
	FallThrough bool
	// Default 表示这个分支同时充当 default（default 目标与某个 case 目标同块）
	Default bool
}

// SwitchStmt 是 switch。
type SwitchStmt struct {
	stmtBase
	X       Expr
	Cases   []SwitchCase
	Default Block
	HasDef  bool
	Label   string
}

// BreakStmt / ContinueStmt 支持带标签。
type BreakStmt struct {
	stmtBase
	Label string
}

type ContinueStmt struct {
	stmtBase
	Label string
}

// Catch 是一个 catch 子句。
type Catch struct {
	Types []Type // 多个类型合并成 multi-catch
	V     *Var
	Body  Block
	All   bool // catch (Throwable)
}

// TryStmt 是 try/catch。
type TryStmt struct {
	stmtBase
	Body    Block
	Catches []Catch
}

// SyncStmt 是 synchronized 块。
type SyncStmt struct {
	stmtBase
	X    Expr
	Body Block
}

// LabeledStmt 给一段代码加标签，配合 break label 处理非结构化跳转。
type LabeledStmt struct {
	stmtBase
	Label string
	Body  Block
}

// GotoStmt 只在无法结构化时出现，会以注释形式输出。
type GotoStmt struct {
	stmtBase
	Target uint32
}

// DeclStmt 是纯声明。
type DeclStmt struct {
	stmtBase
	V    *Var
	Init Expr
}

// CommentStmt 输出一行注释。
type CommentStmt struct {
	stmtBase
	Text string
}

// ---------- 遍历辅助 ----------

// walkExpr 深度优先遍历表达式，fn 返回 false 时停止下探。
func walkExpr(e Expr, fn func(Expr) bool) {
	if e == nil || !fn(e) {
		return
	}
	switch x := e.(type) {
	case *BinExpr:
		walkExpr(x.X, fn)
		walkExpr(x.Y, fn)
	case *UnExpr:
		walkExpr(x.X, fn)
	case *CastExpr:
		walkExpr(x.X, fn)
	case *InstanceOfExpr:
		walkExpr(x.X, fn)
	case *CmpExpr:
		walkExpr(x.X, fn)
		walkExpr(x.Y, fn)
	case *FieldExpr:
		walkExpr(x.Obj, fn)
	case *ArrayExpr:
		walkExpr(x.Arr, fn)
		walkExpr(x.Idx, fn)
	case *ArrayLenExpr:
		walkExpr(x.Arr, fn)
	case *NewArrayExpr:
		walkExpr(x.Size, fn)
	case *NewMultiArrayExpr:
		for _, s := range x.Sizes {
			walkExpr(s, fn)
		}
	case *ArrayInitExpr:
		for _, s := range x.Elems {
			walkExpr(s, fn)
		}
	case *NewObjExpr:
		for _, a := range x.Args {
			walkExpr(a, fn)
		}
	case *InvokeExpr:
		walkExpr(x.Recv, fn)
		for _, a := range x.Args {
			walkExpr(a, fn)
		}
	case *TernaryExpr:
		walkExpr(x.C, fn)
		walkExpr(x.A, fn)
		walkExpr(x.B, fn)
	case *PhiExpr:
		for _, a := range x.Args {
			walkExpr(a, fn)
		}
	case *AnnExpr:
		for _, el := range x.Ann.Elems {
			walkExpr(el.Val, fn)
		}
	}
}

// replaceExpr 在 e 的子节点里把 old 替换成 nw，返回是否替换成功。
func replaceExpr(e Expr, old, nw Expr) bool {
	swap := func(p *Expr) bool {
		if *p == old {
			*p = nw
			return true
		}
		return replaceExpr(*p, old, nw)
	}
	switch x := e.(type) {
	case *BinExpr:
		return swap(&x.X) || swap(&x.Y)
	case *UnExpr:
		return swap(&x.X)
	case *CastExpr:
		return swap(&x.X)
	case *InstanceOfExpr:
		return swap(&x.X)
	case *CmpExpr:
		return swap(&x.X) || swap(&x.Y)
	case *FieldExpr:
		if x.Obj == nil {
			return false
		}
		return swap(&x.Obj)
	case *ArrayExpr:
		return swap(&x.Arr) || swap(&x.Idx)
	case *ArrayLenExpr:
		return swap(&x.Arr)
	case *NewArrayExpr:
		return swap(&x.Size)
	case *NewMultiArrayExpr:
		for i := range x.Sizes {
			if swap(&x.Sizes[i]) {
				return true
			}
		}
	case *ArrayInitExpr:
		for i := range x.Elems {
			if swap(&x.Elems[i]) {
				return true
			}
		}
	case *NewObjExpr:
		for i := range x.Args {
			if swap(&x.Args[i]) {
				return true
			}
		}
	case *InvokeExpr:
		if x.Recv != nil && swap(&x.Recv) {
			return true
		}
		for i := range x.Args {
			if swap(&x.Args[i]) {
				return true
			}
		}
	case *TernaryExpr:
		return swap(&x.C) || swap(&x.A) || swap(&x.B)
	}
	return false
}

// hasSideEffect 判断表达式是否有副作用（决定能否安全内联/删除）。
func hasSideEffect(e Expr) bool {
	found := false
	walkExpr(e, func(x Expr) bool {
		switch x.(type) {
		case *InvokeExpr, *NewObjExpr, *NewExpr, *RawExpr:
			found = true
			return false
		}
		return true
	})
	return found
}

// mayThrow 判断表达式求值是否可能抛异常（影响跨 try 边界的内联）。
func mayThrow(e Expr) bool {
	found := false
	walkExpr(e, func(x Expr) bool {
		switch v := x.(type) {
		case *InvokeExpr, *NewObjExpr, *NewExpr, *ArrayExpr, *ArrayLenExpr,
			*NewArrayExpr, *NewMultiArrayExpr, *RawExpr:
			found = true
			return false
		case *CastExpr:
			if castMayThrow(v) {
				found = true
				return false
			}
		case *FieldExpr:
			// 实例字段读取可抛 NPE；静态字段读取可能触发类初始化异常。
			found = true
			return false
		case *BinExpr:
			if v.Op == "/" || v.Op == "%" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func castMayThrow(c *CastExpr) bool {
	if !c.To.IsRef() && !c.From.IsUnknown() && !c.From.IsRef() {
		return false // Dalvik 数值转换不抛异常；仍需检查操作数的求值。
	}
	src := exprType(c.X)
	return c.To.IsRef() || src.IsRef() || src.IsUnknown()
}
