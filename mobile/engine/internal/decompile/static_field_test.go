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
