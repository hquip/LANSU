package decompile

import (
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

func TestStaticFieldShadowing(t *testing.T) {
	owner := Type{"LSemanticCases;"}
	field := &FieldExpr{Owner: owner, Name: "context", FT: TInt}
	param := &Var{Name: "context", T: TInt, IsParam: true}
	local := &Var{Name: "context", T: TInt}
	cs := &ClassSrc{
		Type: owner, Super: TObject, Access: dex.AccPublic,
		Fields: []FieldSrc{{Name: "context", T: TInt, Access: dex.AccStatic}},
		Methods: []MethodSrc{
			{Name: "<init>", Access: dex.AccPublic, Sig: Proto{Params: []Type{TInt}, Ret: TVoid}, ParamVars: []*Var{param},
				Body: Block{&AssignStmt{LHS: field, RHS: param}}},
			{Name: "read", Access: dex.AccPublic | dex.AccStatic, Sig: Proto{Ret: TInt},
				Body: Block{&DeclStmt{V: local, Init: &IntLit{Val: 99, T: TInt}}, &ReturnStmt{X: field}}},
			{Name: "unshadowed", Access: dex.AccPublic | dex.AccStatic, Sig: Proto{Ret: TInt},
				Body: Block{&ReturnStmt{X: field}}},
		},
	}
	source := EmitClass(cs)
	for _, want := range []string{"SemanticCases.context = context;", "return SemanticCases.context;", "return context;"} {
		if !strings.Contains(source, want) {
			t.Fatalf("missing %q:\n%s", want, source)
		}
	}
	runSemanticJava(t, source, "class SemanticRuntime {}", `
    new SemanticCases(42);
    equal(42, SemanticCases.context);
    equal(42, SemanticCases.read());
    equal(42, SemanticCases.unshadowed());
    new SemanticCases(0);
    equal(0, SemanticCases.context);
`, nil)
}

func TestDeviceDBConstructorStaticField(t *testing.T) {
	f := loadDexFiles(t)["a2dp.Vol_137.apk/classes.dex"]
	if f == nil {
		t.Fatal("missing a2dp APK fixture")
	}
	source, err := New(f, DefaultOptions()).DecompileClassDesc("La2dp/Vol/DeviceDB;")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(source, "DeviceDB.context = context;") {
		t.Fatalf("constructor must assign the static field:\n%s", source)
	}
}

func TestForHeaderStaticFieldShadowing(t *testing.T) {
	for _, parameter := range []bool{true, false} {
		name := "local"
		if parameter {
			name = "parameter"
		}
		t.Run(name, func(t *testing.T) {
			owner := Type{"LSemanticCases;"}
			field := &FieldExpr{Owner: owner, Name: "counter", FT: TInt}
			shadow := &Var{Name: "counter", T: TInt, IsParam: parameter}
			loop := &LoopStmt{Kind: LoopFor,
				Init: Block{&AssignStmt{LHS: field, RHS: &IntLit{Val: 0, T: TInt}}},
				Cond: &BinExpr{Op: "<", X: field, Y: &IntLit{Val: 3, T: TInt}, T: TBool},
				Post: Block{&AssignStmt{LHS: field, Op: "+", RHS: &IntLit{Val: 1, T: TInt}}},
			}
			method := MethodSrc{Name: "loop", Access: dex.AccPublic | dex.AccStatic, Sig: Proto{Ret: TInt}}
			call := "SemanticCases.loop()"
			if parameter {
				method.Sig.Params = []Type{TInt}
				method.ParamVars = []*Var{shadow}
				call = "SemanticCases.loop(99)"
			} else {
				method.Body = Block{&DeclStmt{V: shadow, Init: &IntLit{Val: 99, T: TInt}}}
			}
			method.Body = append(method.Body, loop, &ReturnStmt{X: &BinExpr{Op: "+", X: shadow, Y: field, T: TInt}})
			source := EmitClass(&ClassSrc{Type: owner, Super: TObject, Access: dex.AccPublic,
				Fields: []FieldSrc{{Name: "counter", T: TInt, Access: dex.AccStatic}}, Methods: []MethodSrc{method}})
			want := "for (SemanticCases.counter = 0; SemanticCases.counter < 3; SemanticCases.counter++)"
			if !strings.Contains(source, want) {
				t.Fatalf("missing %q:\n%s", want, source)
			}
			runSemanticJava(t, source, "class SemanticRuntime {}", "equal(102, "+call+");", nil)
		})
	}
}

func TestRecoveredForHeaderStaticFieldShadowing(t *testing.T) {
	owner := Type{"LSemanticCases;"}
	field := &FieldExpr{Owner: owner, Name: "counter", FT: TInt}
	param := &Var{Name: "counter", T: TInt, IsParam: true}
	index := &Var{Name: "index", T: TInt}
	init := &AssignStmt{LHS: index, RHS: field}
	post := &AssignStmt{LHS: index, RHS: field}
	loop := &LoopStmt{Kind: LoopWhile,
		Cond: &BinExpr{Op: "&&", T: TBool,
			X: &BinExpr{Op: "<", X: index, Y: &IntLit{Val: 3, T: TInt}, T: TBool},
			Y: &BinExpr{Op: "<", X: field, Y: &IntLit{Val: 3, T: TInt}, T: TBool}},
		Body: Block{&AssignStmt{LHS: field, Op: "+", RHS: &IntLit{Val: 1, T: TInt}}, post},
	}
	body := Block{&AssignStmt{LHS: field, RHS: &IntLit{Val: 0, T: TInt}}, &DeclStmt{V: index}, init, loop}
	recoverFor(&body)
	if loop.Kind != LoopFor || len(loop.Init) != 1 || loop.Init[0] != init || len(loop.Post) != 1 || loop.Post[0] != post {
		t.Fatal("counter initialization and update were not hoisted")
	}
	body = append(body, &ReturnStmt{X: &BinExpr{Op: "+", X: param, Y: field, T: TInt}})
	source := EmitClass(&ClassSrc{Type: owner, Super: TObject, Access: dex.AccPublic,
		Fields: []FieldSrc{{Name: "counter", T: TInt, Access: dex.AccStatic}},
		Methods: []MethodSrc{{Name: "loop", Access: dex.AccPublic | dex.AccStatic,
			Sig: Proto{Params: []Type{TInt}, Ret: TInt}, ParamVars: []*Var{param}, Body: body}},
	})
	want := "for (index = SemanticCases.counter; index < 3 && SemanticCases.counter < 3; index = SemanticCases.counter)"
	if !strings.Contains(source, want) {
		t.Fatalf("missing %q:\n%s", want, source)
	}
	runSemanticJava(t, source, "class SemanticRuntime {}", "equal(102, SemanticCases.loop(99));", nil)
}

func TestForHeaderLocalCounter(t *testing.T) {
	for _, recovered := range []bool{false, true} {
		name := "direct"
		if recovered {
			name = "recovered"
		}
		t.Run(name, func(t *testing.T) {
			counter := &Var{Name: "counter", T: TInt}
			init := &AssignStmt{LHS: counter, RHS: &IntLit{Val: 0, T: TInt}}
			post := &AssignStmt{LHS: counter, Op: "+", RHS: &IntLit{Val: 1, T: TInt}}
			loop := &LoopStmt{Kind: LoopFor, Init: Block{init}, Post: Block{post},
				Cond: &BinExpr{Op: "<", X: counter, Y: &IntLit{Val: 3, T: TInt}, T: TBool}}
			body := Block{&DeclStmt{V: counter}, loop}
			if recovered {
				loop.Kind, loop.Init, loop.Post, loop.Body = LoopWhile, nil, nil, Block{post}
				body = Block{&DeclStmt{V: counter}, init, loop}
				recoverFor(&body)
			}
			body = append(body, &ReturnStmt{X: counter})
			source := EmitClass(&ClassSrc{Type: Type{"LSemanticCases;"}, Super: TObject, Access: dex.AccPublic,
				Fields:  []FieldSrc{{Name: "counter", T: TInt, Access: dex.AccStatic}},
				Methods: []MethodSrc{{Name: "loop", Access: dex.AccPublic | dex.AccStatic, Sig: Proto{Ret: TInt}, Body: body}}})
			want := "for (counter = 0; counter < 3; counter++)"
			if !strings.Contains(source, want) || strings.Contains(source, "SemanticCases.counter") {
				t.Fatalf("local counter output changed:\n%s", source)
			}
			runSemanticJava(t, source, "class SemanticRuntime {}", "equal(3, SemanticCases.loop());", nil)
		})
	}
}
