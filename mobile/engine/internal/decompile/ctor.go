package decompile

// 构造器专属的语义修正。

// HoistCtorCall 把构造器里的 super(...) / this(...) 挪到方法体第一句。
//
// DEX 里它本来就不在第一句 —— javac 给内部类生成的构造器长这样：
//
//	this.this$0 = outer;   // 先捕获外部实例
//	super();               // 再调父构造器
//
// 顺序是故意的：父构造器里如果有被子类重写的虚调用，那个调用得能看到 this$0。
// JVM 接受这种字节码，Java 语言不接受 —— JLS 8.8.7 要求 super()/this() 必须是
// 构造器的第一条语句。原样输出的产物 javac 一行就顶回来：
//
//	error: call to super must be first statement in constructor
//
// 而且是连坐的：构造器编译不过，整个类就没了。两个真实样本各有约 19% 的类
// （a2dp 249/1353、Annotation_classes 250/1280）栽在这一条上。
//
// 挪动本身是一次真实的语义调整：被跨过的赋值从父构造器之前挪到了之后。但原顺序
// 在 Java 源码里根本写不出来，只能二选一，JADX / CFR / Procyon 也都是挪。实测
// 两个样本里被跨过的语句 98.6% 是 this$0 / val$xxx 这类编译器合成的捕获字段，
// 父构造器读不到它们，挪了不改变任何可观察行为。
//
// 剩下那 1.4% 是 super 实参的临时变量（int i = action.icon; super(i)），挪过去
// i 就未定义了。这种一律不动 —— 那个类照旧编译不过，但至少没悄悄改语义。
func HoistCtorCall(body *Block) {
	b := *body
	i := ctorCallIdx(b)
	if i <= 0 {
		return // 没有，或者本来就在第一句
	}

	// super/this 实参里用到的局部变量
	used := map[*Var]bool{}
	walkExpr(b[i].(*ExprStmt).X, func(e Expr) bool {
		if v, ok := e.(*Var); ok {
			used[v] = true
		}
		return true
	})

	for _, st := range b[:i] {
		// 只跨赋值和声明。真实样本里被跨过的就这两类，遇到别的（带副作用的
		// 调用、控制流）说明这段字节码不是编译器生成的那个固定形状，不动。
		switch s := st.(type) {
		case *AssignStmt:
			if v, ok := s.LHS.(*Var); ok && used[v] {
				return
			}
		case *DeclStmt:
			if used[s.V] {
				return
			}
		default:
			return
		}
	}

	call := b[i]
	copy(b[1:i+1], b[:i])
	b[0] = call
}

// ctorCallIdx 返回顶层语句里 super(...) / this(...) 的下标，没有则返回 -1。
//
// 只扫顶层：这个调用是无条件执行的第一个动作，结构化之后不会跑到分支里去。
func ctorCallIdx(b Block) int {
	for i, st := range b {
		if es, ok := st.(*ExprStmt); ok && isCtorDelegate(es.X) {
			return i
		}
	}
	return -1
}

// isCtorDelegate 判断一个表达式会不会被渲染成 super(...) / this(...)。
//
// 判定条件必须和 java.go 里 InvokeExpr 的渲染分支对齐 —— 漏一种形态，那批构造器
// 就静默地不做提前，而 javac 报的错跟别的问题长得一模一样，查起来全无线索。
//
// 已经漏过一次：lift 判断「这是委托构造调用」用的是 recv == l.this 的指针比较，
// 比得上才折成 Name:"this"，比不上就落到通用分支 —— Name 还是 "<init>"，Recv 是
// this 的另一个 SSA 版本。两种形态输出的文本完全一样，IR 里却是两个样子，
// 只认第一种的话 this(...) 委托构造器一个都挪不到。
func isCtorDelegate(e Expr) bool {
	ie, ok := e.(*InvokeExpr)
	if !ok {
		return false
	}
	switch {
	case ie.Kind == InvokeSuper:
		return ie.Name == "<init>"
	case ie.Recv == nil:
		return ie.Name == "super" || ie.Name == "this"
	case ie.Name == "<init>":
		v, ok := ie.Recv.(*Var)
		return ok && v.IsThis
	}
	return false
}
