package decompile

import (
	"sort"
	"testing"
)

// TestHoistCtorCall 直接构造 IR，把 HoistCtorCall 的判断条件逐条钉住。
//
// 这个 pass 的危险不在「没挪」，而在「挪错了」：跨过一条定义了 super 实参的
// 语句，产物会变成引用未定义变量，而且 javac 报的是 cannot find symbol，
// 跟真正的缺依赖混在一起，非常难查。所以不安全的那几条比安全的更需要测试。
func TestHoistCtorCall(t *testing.T) {
	// 造一个 super(args...) 语句
	sup := func(name string, args ...Expr) Stmt {
		return &ExprStmt{X: &InvokeExpr{
			Kind: InvokeDirect, Owner: Type{"Ljava/lang/Object;"},
			Name: name, Sig: Proto{Ret: TVoid}, Args: args,
		}}
	}
	// this.f = v
	setField := func(v Expr) Stmt {
		return &AssignStmt{
			LHS: &FieldExpr{Owner: Type{"LFoo;"}, Name: "this$0", FT: TObject},
			RHS: v,
		}
	}

	t.Run("合成字段赋值可以跨过", func(t *testing.T) {
		outer := &Var{Reg: 1, T: TObject, Name: "outer", IsParam: true}
		b := Block{setField(outer), sup("super")}
		HoistCtorCall(&b)
		if ctorCallIdx(b) != 0 {
			t.Fatalf("super 应挪到第 0 句，实际在第 %d 句", ctorCallIdx(b))
		}
		if _, ok := b[1].(*AssignStmt); !ok {
			t.Errorf("被跨过的赋值应原样排在后面，实际是 %T", b[1])
		}
	})

	t.Run("this(...) 同样要挪", func(t *testing.T) {
		b := Block{setField(&Var{Reg: 1, T: TObject}), sup("this")}
		HoistCtorCall(&b)
		if ctorCallIdx(b) != 0 {
			t.Errorf("this(...) 应挪到第 0 句，实际在第 %d 句", ctorCallIdx(b))
		}
	})

	t.Run("已经在第一句就不动", func(t *testing.T) {
		f := setField(&Var{Reg: 1, T: TObject})
		b := Block{sup("super"), f}
		HoistCtorCall(&b)
		if b[1] != f {
			t.Error("本来就在第一句，后面的语句不该被重排")
		}
	})

	t.Run("实参依赖前面的声明就不动", func(t *testing.T) {
		// int i = 3; super(i);  —— 挪过去 i 就未定义了
		v := &Var{Reg: 2, T: TInt, Name: "i"}
		b := Block{&DeclStmt{V: v, Init: &IntLit{Val: 3, T: TInt}}, sup("super", v)}
		HoistCtorCall(&b)
		if ctorCallIdx(b) != 1 {
			t.Errorf("实参依赖前面的声明，不该挪，实际挪到了第 %d 句", ctorCallIdx(b))
		}
	})

	t.Run("实参依赖前面的赋值就不动", func(t *testing.T) {
		v := &Var{Reg: 2, T: TInt, Name: "i"}
		b := Block{&AssignStmt{LHS: v, RHS: &IntLit{Val: 3, T: TInt}, Decl: true}, sup("super", v)}
		HoistCtorCall(&b)
		if ctorCallIdx(b) != 1 {
			t.Errorf("实参依赖前面的赋值，不该挪，实际挪到了第 %d 句", ctorCallIdx(b))
		}
	})

	t.Run("跨过带副作用的调用就不动", func(t *testing.T) {
		// 真实样本里没见过，但字节码构造得出来。不认识的形状一律不动。
		call := &ExprStmt{X: &InvokeExpr{
			Kind: InvokeStatic, Owner: Type{"LFoo;"}, Name: "sideEffect",
			Sig: Proto{Ret: TVoid},
		}}
		b := Block{call, sup("super")}
		HoistCtorCall(&b)
		if ctorCallIdx(b) != 1 {
			t.Errorf("跨过的是带副作用的调用，不该挪，实际挪到了第 %d 句", ctorCallIdx(b))
		}
	})

	// lift 会按 recv 的指针比对结果产出两种等价形态，输出的文本一样，IR 不一样。
	// 只认其中一种的话，另一种静默失效 —— 这正好是漏过一次的地方。
	t.Run("Name 是 <init>、Recv 是 this 的形态也要认", func(t *testing.T) {
		this := &Var{Reg: 0, T: Type{"LFoo;"}, IsThis: true}
		call := &ExprStmt{X: &InvokeExpr{
			Kind: InvokeDirect, Owner: Type{"LFoo;"}, Name: "<init>",
			Sig: Proto{Ret: TVoid}, Recv: this,
		}}
		b := Block{setField(&Var{Reg: 1, T: TObject}), call}
		HoistCtorCall(&b)
		if ctorCallIdx(b) != 0 {
			t.Errorf("this(...) 的 <init> 形态应挪到第 0 句，实际在第 %d 句", ctorCallIdx(b))
		}
	})

	t.Run("InvokeSuper 的 <init> 形态也要认", func(t *testing.T) {
		call := &ExprStmt{X: &InvokeExpr{
			Kind: InvokeSuper, Owner: Type{"Ljava/lang/Object;"}, Name: "<init>",
			Sig: Proto{Ret: TVoid}, Recv: &Var{Reg: 0, T: Type{"LFoo;"}, IsThis: true},
		}}
		b := Block{setField(&Var{Reg: 1, T: TObject}), call}
		HoistCtorCall(&b)
		if ctorCallIdx(b) != 0 {
			t.Errorf("InvokeSuper 的 <init> 应挪到第 0 句，实际在第 %d 句", ctorCallIdx(b))
		}
	})

	t.Run("普通实例方法调用不能误判成委托构造", func(t *testing.T) {
		this := &Var{Reg: 0, T: Type{"LFoo;"}, IsThis: true}
		call := &ExprStmt{X: &InvokeExpr{
			Kind: InvokeVirtual, Owner: Type{"LFoo;"}, Name: "init",
			Sig: Proto{Ret: TVoid}, Recv: this,
		}}
		if isCtorDelegate(call.X) {
			t.Error("this.init() 被当成了 this(...)")
		}
	})

	t.Run("没有 super 调用不炸", func(t *testing.T) {
		b := Block{setField(&Var{Reg: 1, T: TObject})}
		HoistCtorCall(&b)
		if len(b) != 1 {
			t.Errorf("不该改动，实际长度 %d", len(b))
		}
		empty := Block{}
		HoistCtorCall(&empty)
	})

	t.Run("挪过多条语句时相对顺序不变", func(t *testing.T) {
		a := setField(&Var{Reg: 1, T: TObject, Name: "a"})
		c := setField(&Var{Reg: 2, T: TObject, Name: "c"})
		b := Block{a, c, sup("super")}
		HoistCtorCall(&b)
		if b[1] != a || b[2] != c {
			t.Error("被跨过的语句之间的相对顺序必须保持")
		}
	})
}

// TestCtorCallIsFirst 是语料级不变式：构造器里的 super()/this() 要么在第一句，
// 要么前面那几句里确实定义了它的实参 —— 后者是 Java 写不出来的形状，只能放过。
//
// 这一条守的是 19% 的类。javac 对它零容忍（call to super must be first
// statement in constructor），而构造器编译不过，整个类就没了。
func TestCtorCallIsFirst(t *testing.T) {
	files := loadDexFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	ctors, hoisted, excused, shown := 0, 0, 0, 0
	for _, name := range names {
		f := files[name]
		dc := New(f, DefaultOptions())
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cs := dc.ClassSrc(f.ClassDef(i))
			for _, m := range cs.Methods {
				if m.Name != "<init>" || len(m.Body) == 0 {
					continue
				}
				idx := ctorCallIdx(m.Body)
				if idx < 0 {
					continue
				}
				ctors++
				if idx == 0 {
					hoisted++
					continue
				}
				if ctorArgsDependOnPrefix(m.Body, idx) {
					excused++
					continue
				}
				if shown < 10 {
					shown++
					t.Errorf("%s %s.<init>：super/this 在第 %d 句，且实参不依赖前面的语句",
						name, cs.Type.Java(), idx)
				}
			}
		}
	}
	t.Logf("构造器 %d 个：%d 个 super/this 在第一句，%d 个因实参依赖前缀而放过",
		ctors, hoisted, excused)
	if excused*20 > ctors {
		t.Errorf("放过了 %d/%d 个，超过 5%% —— 这条豁免应该是极少数", excused, ctors)
	}
}

// ctorArgsDependOnPrefix 判断 super/this 的实参是否用到了它前面那些语句定义的变量。
func ctorArgsDependOnPrefix(b Block, idx int) bool {
	used := map[*Var]bool{}
	walkExpr(b[idx].(*ExprStmt).X, func(e Expr) bool {
		if v, ok := e.(*Var); ok {
			used[v] = true
		}
		return true
	})
	for _, st := range b[:idx] {
		switch s := st.(type) {
		case *AssignStmt:
			if v, ok := s.LHS.(*Var); ok && used[v] {
				return true
			}
		case *DeclStmt:
			if used[s.V] {
				return true
			}
		default:
			// 不是赋值/声明，HoistCtorCall 一律不动，这里也算豁免
			return true
		}
	}
	return false
}
