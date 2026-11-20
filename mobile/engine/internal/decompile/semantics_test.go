package decompile

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// Synthetic instructions go through the production pipeline, then javac and java
// check their behavior. No Android SDK or external DEX corpus is required.
func TestBytecodeSemantics(t *testing.T) {
	protos := []string{"()F", "()D", "([Ljava/lang/Object;)Ljava/lang/Object;", "(JD)J", "(JDI)J", "(Ljava/lang/Object;)Ljava/lang/Object;", "(C)I", "(I)V", "()Ljava/lang/String;"}
	methods := []semanticMethodRef{
		{"LSemanticRuntime;", "leftFloat", 0}, {"LSemanticRuntime;", "rightFloat", 0},
		{"LSemanticRuntime;", "leftDouble", 1}, {"LSemanticRuntime;", "rightDouble", 1},
		{"Ljava/lang/invoke/MethodHandle;", "invokeExact", 2},
	}
	f := semanticPool(protos, methods)
	cs := &ClassSrc{Type: Type{"LSemanticCases;"}, Super: TObject}
	add := func(name string, params []Type, ret Type, regs, ins uint16, units ...uint16) {
		t.Helper()
		ci := &dex.CodeItem{RegistersSize: regs, InsSize: ins, InsnsSize: uint32(len(units)), Insns: u16le(units...)}
		ctx := synthCtx(f, ci, ret)
		ctx.Owner, ctx.Name, ctx.Sig.Params = cs.Type, name, params
		body, pv, _, warns, err := New(f, DefaultOptions()).run(ctx)
		if err != nil || len(warns) != 0 {
			t.Fatalf("%s: err=%v warnings=%v", name, err, warns)
		}
		cs.Methods = append(cs.Methods, MethodSrc{Name: name, Sig: ctx.Sig, Access: dex.AccPublic | dex.AccStatic, Body: body, ParamVars: pv, Throws: []Type{{"Ljava/lang/Throwable;"}}})
	}
	add("unusedDiv", nil, TVoid, 2, 0, 0x1012, 0x0112, 0x0093, 0x0100, 0x000e)
	add("unusedRem", nil, TVoid, 2, 0, 0x1012, 0x0112, 0x0094, 0x0100, 0x000e)
	add("unusedArrayRead", []Type{{"[I"}}, TVoid, 3, 1, 0x0112, 0x0044, 0x0102, 0x000e)
	add("unusedArrayLength", []Type{{"[I"}}, TVoid, 2, 1, 0x1021, 0x000e)

	var check strings.Builder
	check.WriteString(`
    expect(ArithmeticException.class, () -> SemanticCases.unusedDiv());
    expect(ArithmeticException.class, () -> SemanticCases.unusedRem());
    expect(NullPointerException.class, () -> SemanticCases.unusedArrayRead(null));
    expect(ArrayIndexOutOfBoundsException.class, () -> SemanticCases.unusedArrayRead(new int[0]));
    expect(NullPointerException.class, () -> SemanticCases.unusedArrayLength(null));
`)
	for _, kind := range []struct {
		name string
		typ  Type
		op   uint16
		regs uint16
		ins  uint16
		xy   uint16
	}{{"Float", TFloat, 0x2d, 3, 2, 0x0201}, {"Double", TDouble, 0x2f, 5, 4, 0x0301}} {
		for bias := 0; bias < 2; bias++ {
			name := fmt.Sprintf("cmp%s%d", kind.name, bias)
			add(name, []Type{kind.typ, kind.typ}, TInt, kind.regs, kind.ins, kind.op+uint16(bias), kind.xy, 0x000f)
			fmt.Fprintf(&check, "    for (%s a : %sValues) for (%s b : %sValues) equal(cmp(a, b, %d), SemanticCases.%s(a, b));\n", kind.typ.Java(), strings.ToLower(kind.name), kind.typ.Java(), strings.ToLower(kind.name), bias*2-1, name)
			for _, cond := range []struct {
				name, op string
				opcode   uint16
			}{
				{"Eq", "==", 0x38}, {"Ne", "!=", 0x39}, {"Lt", "<", 0x3a},
				{"Ge", ">=", 0x3b}, {"Gt", ">", 0x3c}, {"Le", "<=", 0x3d},
			} {
				branchName := name + cond.name
				add(branchName, []Type{kind.typ, kind.typ}, TInt, kind.regs, kind.ins, kind.op+uint16(bias), kind.xy, cond.opcode, 4, 0x0012, 0x000f, 0x1012, 0x000f)
				fmt.Fprintf(&check, "    for (%s a : %sValues) for (%s b : %sValues) equal(cmp(a, b, %d) %s 0 ? 1 : 0, SemanticCases.%s(a, b));\n", kind.typ.Java(), strings.ToLower(kind.name), kind.typ.Java(), strings.ToLower(kind.name), bias*2-1, cond.op, branchName)
			}
		}
	}
	// Const operands carry raw IEEE bits, not their initial integer literal types.
	add("cmpFloatConstants", nil, TInt, 2, 0, 0x0014, 0, 0x3f80, 0x0114, 0, 0x8000, 0x002d, 0x0100, 0x000f)
	add("cmpDoubleConstants", nil, TInt, 4, 0, 0x0018, 0, 0, 0, 0x3ff0, 0x0218, 0, 0, 0, 0x8000, 0x002f, 0x0200, 0x000f)
	check.WriteString("    equal(1, SemanticCases.cmpFloatConstants()); equal(1, SemanticCases.cmpDoubleConstants());\n")
	for bias := 0; bias < 2; bias++ {
		floatName := fmt.Sprintf("evalFloat%d", bias)
		doubleName := fmt.Sprintf("evalDouble%d", bias)
		add(floatName, nil, TInt, 3, 0, 0x0071, 0, 0, 0x010a, 0x0071, 1, 0, 0x020a, 0x002d+uint16(bias), 0x0201, 0x000f)
		add(doubleName, nil, TInt, 5, 0, 0x0071, 2, 0, 0x010b, 0x0071, 3, 0, 0x030b, 0x002f+uint16(bias), 0x0301, 0x000f)
		fmt.Fprintf(&check, "    SemanticRuntime.reset(); equal(%d, SemanticCases.%s()); SemanticRuntime.once();\n", bias*2-1, floatName)
		fmt.Fprintf(&check, "    SemanticRuntime.reset(); equal(%d, SemanticCases.%s()); SemanticRuntime.once();\n", bias*2-1, doubleName)
	}

	mh := Type{"Ljava/lang/invoke/MethodHandle;"}
	wideParams := []Type{mh, TLong, TDouble}
	add("polyWide", wideParams, TLong, 7, 5, 0x56fa, 4, 0x5432, 3, 0x000b, 0x0010)
	add("polyRange", []Type{mh, TLong, TDouble, TInt}, TLong, 8, 6, 0x06fb, 4, 2, 4, 0x000b, 0x0010)
	add("polyDiscard", wideParams, TVoid, 7, 5, 0x56fa, 4, 0x5432, 3, 0x000e)
	add("polyUnusedMove", wideParams, TVoid, 7, 5, 0x56fa, 4, 0x5432, 3, 0x000b, 0x000e)
	add("polyObject", []Type{mh, {"Ljava/lang/String;"}}, TObject, 2, 2, 0x20fa, 4, 0x0010, 5, 0x000c, 0x0011)
	add("polyNull", []Type{mh}, TObject, 2, 1, 0x0012, 0x20fa, 4, 0x0001, 5, 0x000c, 0x0011)
	add("polyChar", []Type{mh, TInt}, TInt, 2, 2, 0x20fa, 4, 0x0010, 6, 0x000a, 0x000f)
	add("polyVoid", []Type{mh, TInt}, TVoid, 2, 2, 0x20fa, 4, 0x0010, 7, 0x000e)
	add("polyDouble", []Type{mh}, TDouble, 3, 1, 0x10fa, 4, 2, 1, 0x000b, 0x0010)
	add("polyString", []Type{mh}, Type{"Ljava/lang/String;"}, 2, 1, 0x10fa, 4, 1, 8, 0x000c, 0x0011)
	add("polyDiscardObject", []Type{mh, {"Ljava/lang/String;"}}, TVoid, 2, 2, 0x20fa, 4, 0x0010, 5, 0x000e)
	check.WriteString(`
    MethodHandles.Lookup lookup = MethodHandles.lookup();
    MethodHandle wide = lookup.findStatic(SemanticRuntime.class, "wide", MethodType.methodType(long.class, long.class, double.class));
    MethodHandle range = lookup.findStatic(SemanticRuntime.class, "range", MethodType.methodType(long.class, long.class, double.class, int.class));
    equal(9, SemanticCases.polyWide(wide, 7L, 2.0));
    equal(12, SemanticCases.polyRange(range, 7L, 2.0, 3));
    SemanticRuntime.polyCalls = 0;
    SemanticCases.polyDiscard(wide, 7L, 2.0);
    SemanticCases.polyUnusedMove(wide, 7L, 2.0);
    equal(2, SemanticRuntime.polyCalls);
    MethodHandle identity = lookup.findStatic(SemanticRuntime.class, "identity", MethodType.methodType(Object.class, Object.class));
    if (!"ok".equals(SemanticCases.polyObject(identity, "ok"))) throw new AssertionError("Object argument descriptor");
    if (SemanticCases.polyNull(identity) != null) throw new AssertionError("null argument descriptor");
    SemanticCases.polyDiscardObject(identity, "ok");
    MethodHandle character = lookup.findStatic(SemanticRuntime.class, "character", MethodType.methodType(int.class, char.class));
    equal(65, SemanticCases.polyChar(character, 65));
    MethodHandle nothing = lookup.findStatic(SemanticRuntime.class, "nothing", MethodType.methodType(void.class, int.class));
    SemanticCases.polyVoid(nothing, 4);
    equal(4, SemanticRuntime.lastValue);
    MethodHandle doubleValue = lookup.findStatic(SemanticRuntime.class, "doubleValue", MethodType.methodType(double.class));
    if (SemanticCases.polyDouble(doubleValue) != 1.5) throw new AssertionError("double return descriptor");
    MethodHandle stringValue = lookup.findStatic(SemanticRuntime.class, "stringValue", MethodType.methodType(String.class));
    if (!"string".equals(SemanticCases.polyString(stringValue))) throw new AssertionError("reference return descriptor");
`)
	src := EmitClass(cs)
	if !strings.Contains(src, " / ") || !strings.Contains(src, " % ") {
		t.Fatalf("unused exception-producing arithmetic disappeared:\n%s", src)
	}
	if strings.Contains(src, "Float.compare(") || strings.Contains(src, "Double.compare(") {
		t.Fatalf("floating compare emitted with different NaN/signed-zero semantics:\n%s", src)
	}
	runSemanticJava(t, src, semanticRuntime, check.String(), nil)
}

func runSemanticJava(t *testing.T, src, runtime, checks string, extra map[string]string) {
	t.Helper()
	javac, err := exec.LookPath("javac")
	if err != nil {
		t.Skip("javac unavailable; bytecode-to-source assertions passed")
	}
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java unavailable; bytecode-to-source assertions passed")
	}
	dir := t.TempDir()
	sources := map[string]string{"SemanticCases.java": src, "SemanticRuntime.java": runtime, "SemanticMain.java": semanticMainPrefix + checks + "\n  }\n}\n"}
	for name, contents := range extra {
		sources[name] = contents
	}
	for name, contents := range sources {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(javac, "-encoding", "UTF-8", "SemanticMain.java")
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s\nGenerated Java:\n%s", err, output, src)
	}
	cmd = exec.Command(java, "-cp", dir, "SemanticMain")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("java semantic regression: %v\n%s\nGenerated Java:\n%s", err, output, src)
	}
}

func TestLiteralAndInvokeSemantics(t *testing.T) {
	protos := []string{"(B)I", "(S)I", "(I)I", "(Ljava/lang/Object;)I", "(Ljava/lang/String;)I", "(Ljava/lang/Object;)Ljava/util/List;", "()I", "(B)V", "(I)V", "(D)J", "(D)V", "(Ljava/lang/Object;)V", "(Ljava/lang/String;)V", "(Ljava/lang/Object;I)Ljava/util/List;"}
	f := semanticPool(protos, []semanticMethodRef{
		{"LSemanticRuntime;", "byteOverload", 0}, {"LSemanticRuntime;", "byteOverload", 2},
		{"LSemanticRuntime;", "shortOverload", 1}, {"LSemanticRuntime;", "shortOverload", 2},
		{"LSemanticOverloads;", "objectOverload", 3}, {"LSemanticOverloads;", "objectOverload", 4},
		{"Ljava/util/Collections;", "singletonList", 5}, {"LSemanticRuntime;", "localGeneric", 5},
		{"LSemanticBox;", "<init>", 7}, {"LSemanticBox;", "<init>", 8}, {"LSemanticBox;", "value", 6},
		{"LSemanticRuntime;", "rawDouble", 9}, {"LSemanticRuntime;", "expectDouble", 10},
		{"LSemanticExternal;", "choose", 3},
		{"LSemanticRuntime;", "intOverload", 2}, {"LSemanticRuntime;", "intOverload", 0},
		{"LSemanticRuntime;", "genericOverload", 3}, {"LSemanticRuntime;", "genericOverload", 4},
		{"LSemanticBox;", "<init>", 11}, {"LSemanticBox;", "<init>", 12},
		{"LSemanticBox;", "argumentOverload", 0}, {"LSemanticBox;", "argumentOverload", 2},
		{"LSemanticRuntime;", "localGeneric", 13},
	}, map[int]string{7: "<T:Ljava/lang/Object;>(TT;)Ljava/util/List<TT;>;", 16: "<T:Ljava/lang/Object;>(TT;)I", 22: "<T:Ljava/lang/Object;>(TT;I)Ljava/util/List<TT;>;"})
	dc := New(f, DefaultOptions())
	cs := &ClassSrc{Type: Type{"LSemanticCases;"}, Super: TObject}
	add := func(name string, params []Type, ret Type, regs, ins uint16, units ...uint16) *MethodSrc {
		t.Helper()
		ci := &dex.CodeItem{RegistersSize: regs, InsSize: ins, InsnsSize: uint32(len(units)), Insns: u16le(units...)}
		ctx := synthCtx(f, ci, ret)
		ctx.Owner, ctx.Name, ctx.Sig.Params = cs.Type, name, params
		body, pv, _, warns, err := dc.run(ctx)
		if err != nil || len(warns) != 0 {
			t.Fatalf("%s: err=%v warnings=%v", name, err, warns)
		}
		cs.Methods = append(cs.Methods, MethodSrc{Name: name, Sig: ctx.Sig, Access: dex.AccPublic | dex.AccStatic, Body: body, ParamVars: pv})
		return &cs.Methods[len(cs.Methods)-1]
	}
	var check strings.Builder
	for i, bits := range []uint64{math.Float64bits(1.5), 0, 0x8000000000000000, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000001, 0xfff80000abcdef01} {
		name := fmt.Sprintf("doubleConstant%d", i)
		add(name, nil, TDouble, 2, 0, 0x0018, uint16(bits), uint16(bits>>16), uint16(bits>>32), uint16(bits>>48), 0x0010)
		fmt.Fprintf(&check, "    equal(0x%xL, Double.doubleToRawLongBits(SemanticCases.%s()));\n", bits, name)
	}
	for i, bits := range []uint32{math.Float32bits(1.5), 0, 0x80000000, 0x7f800000, 0xff800000, 0x7fc00001, 0xffc01234} {
		name := fmt.Sprintf("floatConstant%d", i)
		add(name, nil, TFloat, 1, 0, 0x0014, uint16(bits), uint16(bits>>16), 0x000f)
		fmt.Fprintf(&check, "    equal(0x%x, Float.floatToRawIntBits(SemanticCases.%s()));\n", bits, name)
	}
	add("doubleHigh", nil, TDouble, 2, 0, 0x0019, 0x3ff8, 0x0010)
	add("doubleConst16", nil, TDouble, 2, 0, 0x0016, 0xffff, 0x0010)
	add("doubleConst32", nil, TDouble, 2, 0, 0x0017, 0xffff, 0xffff, 0x0010)
	add("doubleReused", nil, TDouble, 2, 0, 0x0019, 0x3ff8, 0x2071, 12, 0x0010, 0x2071, 12, 0x0010, 0x0010)
	add("doubleAndLong", nil, TLong, 4, 0, 0x0019, 0x3ff8, 0x2071, 11, 0x0010, 0x020b, 0x009b, 0x0200, 0x0010)
	check.WriteString(`
    equal(Double.doubleToRawLongBits(1.5), Double.doubleToRawLongBits(SemanticCases.doubleHigh()));
    equal(-1L, Double.doubleToRawLongBits(SemanticCases.doubleConst16()));
    equal(-1L, Double.doubleToRawLongBits(SemanticCases.doubleConst32()));
    equal(Double.doubleToRawLongBits(1.5), Double.doubleToRawLongBits(SemanticCases.doubleReused()));
    equal(0x7ff0000000000000L, SemanticCases.doubleAndLong());
`)
	add("byteLiteral", nil, TInt, 1, 0, 0x1012, 0x1071, 0, 0, 0x000a, 0x000f)
	add("byteParam", []Type{TInt}, TInt, 1, 1, 0x1071, 0, 0, 0x000a, 0x000f)
	add("shortLiteral", nil, TInt, 1, 0, 0x1012, 0x1071, 2, 0, 0x000a, 0x000f)
	add("intFromByte", []Type{TByte}, TInt, 1, 1, 0x1071, 14, 0, 0x000a, 0x000f)
	add("objectNull", nil, TInt, 1, 0, 0x0012, 0x1071, 4, 0, 0x000a, 0x000f)
	add("objectString", []Type{TString}, TInt, 1, 1, 0x1071, 4, 0, 0x000a, 0x000f)
	add("stringOverload", []Type{TString}, TInt, 1, 1, 0x1071, 5, 0, 0x000a, 0x000f)
	add("genericOverload", []Type{TString}, TInt, 1, 1, 0x1071, 16, 0, 0x000a, 0x000f)
	box := uint16(0)
	for i := uint32(0); i < f.H.TypeIDsSize; i++ {
		if f.TypeName(i) == "LSemanticBox;" {
			box = uint16(i)
		}
	}
	add("byteConstructor", nil, TInt, 2, 0, 0x0022, box, 0x1112, 0x2070, 8, 0x0010, 0x106e, 10, 0, 0x000a, 0x000f)
	add("objectConstructor", []Type{TString}, TInt, 2, 1, 0x0022, box, 0x2070, 18, 0x0010, 0x106e, 10, 0, 0x000a, 0x000f)
	add("virtualByte", []Type{Type{"LSemanticBox;"}, TInt}, TInt, 2, 2, 0x206e, 20, 0x0010, 0x000a, 0x000f)
	for i, midx := range []uint16{6, 7} {
		name := fmt.Sprintf("genericList%d", i)
		m := add(name, []Type{TString}, Type{"Ljava/util/List;"}, 1, 1, 0x1071, midx, 0, 0x000c, 0x0011)
		m.Generic, _ = ParseMethodSignature("(Ljava/lang/String;)Ljava/util/List<Ljava/lang/String;>;")
		fmt.Fprintf(&check, "    if (!\"ok\".equals(SemanticCases.%s(\"ok\").get(0))) throw new AssertionError(\"generic inference\");\n", name)
	}
	m := add("genericDifferentArity", []Type{TString}, Type{"Ljava/util/List;"}, 2, 1, 0x0012, 0x2071, 22, 0x0001, 0x000c, 0x0011)
	m.Generic, _ = ParseMethodSignature("(Ljava/lang/String;)Ljava/util/List<Ljava/lang/String;>;")
	m = add("genericLocalNull", nil, Type{"Ljava/util/List;"}, 1, 0, 0x0012, 0x1071, 7, 0, 0x000c, 0x0011)
	m.Generic, _ = ParseMethodSignature("()Ljava/util/List<Ljava/lang/String;>;")
	add("externalUnknown", []Type{TString}, TInt, 1, 1, 0x1071, 13, 0, 0x000a, 0x000f)
	cs.Fields = append(cs.Fields, FieldSrc{Name: "SURROGATES", T: TString, Access: dex.AccPublic | dex.AccStatic | dex.AccFinal,
		Init: &StrLit{Val: dex.DecodeMUTF8([]byte{0xed, 0xa0, 0x80, 'a', 0xed, 0xb0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80})}})
	check.WriteString(`
    equal(1, SemanticCases.byteLiteral()); equal(1, SemanticCases.byteParam(65));
    equal(1, SemanticCases.shortLiteral()); equal(2, SemanticCases.intFromByte((byte)1));
    equal(1, SemanticCases.objectNull()); equal(1, SemanticCases.objectString("ok"));
    equal(2, SemanticCases.stringOverload("ok")); equal(1, SemanticCases.byteConstructor());
    equal(1, SemanticCases.genericOverload("ok")); equal(3, SemanticCases.objectConstructor("ok"));
    equal(1, SemanticCases.virtualByte(new SemanticBox(1), 65));
    equal(1, SemanticCases.externalUnknown("ok"));
    if (!"ok".equals(SemanticCases.genericDifferentArity("ok").get(0))) throw new AssertionError("generic overload arity");
    if (SemanticCases.genericLocalNull().get(0) != null) throw new AssertionError("generic null argument");
    equal(5, SemanticCases.SURROGATES.length());
    equal(0xd800, SemanticCases.SURROGATES.charAt(0)); equal(0xdc00, SemanticCases.SURROGATES.charAt(2));
    equal(0x1f600, SemanticCases.SURROGATES.codePointAt(3));
`)
	src := EmitClass(cs)
	if !strings.Contains(src, "SemanticExternal.choose(/* DEX proto: (Ljava/lang/Object;)I */") {
		t.Fatalf("unknown external reference overload must expose its DEX descriptor:\n%s", src)
	}
	if strings.Contains(src, "localGeneric((Object)") {
		t.Fatalf("casting generic parameters to erasure breaks type inference:\n%s", src)
	}
	runtime := `public class SemanticRuntime {
  public static int byteOverload(byte x) { return 1; }
  public static int byteOverload(int x) { return 2; }
  public static int shortOverload(short x) { return 1; }
  public static int shortOverload(int x) { return 2; }
  public static int intOverload(byte x) { return 1; }
  public static int intOverload(int x) { return 2; }
  public static <T> int genericOverload(T x) { return 1; }
  public static int genericOverload(String x) { return 2; }
  public static <T> java.util.List<T> localGeneric(T value) { return java.util.Collections.singletonList(value); }
  public static <T> java.util.List<T> localGeneric(T value, int unused) { return java.util.Collections.singletonList(value); }
  public static long rawDouble(double value) { return Double.doubleToRawLongBits(value); }
  public static void expectDouble(double value) { if (value != 1.5) throw new AssertionError("double argument bits"); }
}`
	runSemanticJava(t, src, runtime, check.String(), map[string]string{
		"SemanticOverloads.java": `public class SemanticOverloads {
  public static int objectOverload(Object x) { return 1; }
  public static int objectOverload(String x) { return 2; }
}`,
		"SemanticBox.java": `public class SemanticBox {
  private final int value;
  public SemanticBox(byte x) { value = 1; }
  public SemanticBox(int x) { value = 2; }
  public SemanticBox(Object x) { value = 3; }
  public SemanticBox(String x) { value = 4; }
  public int value() { return value; }
  public int argumentOverload(byte x) { return 1; }
  public int argumentOverload(int x) { return 2; }
}`,
		"SemanticExternal.java": `public class SemanticExternal { public static int choose(Object x) { return 1; } }`,
	})
}

func TestDeadCodePreservesThrowingReads(t *testing.T) {
	for _, rhs := range []Expr{
		&FieldExpr{Owner: Type{"LThrowingInitializer;"}, Name: "value", FT: TInt},
		&FieldExpr{Obj: &NullLit{}, Owner: TObject, Name: "value", FT: TInt},
		&CastExpr{To: Type{"Ljava/lang/String;"}, X: &Var{T: TObject}},
	} {
		v := &Var{T: exprType(rhs)}
		st := &AssignStmt{LHS: v, RHS: rhs}
		g := &CFG{Blocks: []*BasicBlock{{Stmts: Block{st}}}}
		deadCodeElim(g)
		if len(g.Blocks[0].Stmts) != 1 || g.Blocks[0].Stmts[0] != st {
			t.Errorf("removed unused potentially throwing %T", rhs)
		}
	}
}

type semanticMethodRef struct {
	owner, name string
	proto       int
}

// semanticPool supplies only the constant-pool tables needed by the instructions.
func semanticPool(protoDescs []string, methods []semanticMethodRef, signatures ...map[int]string) *dex.File {
	var strs, types []string
	stringIDs, typeIDs := map[string]uint32{}, map[string]uint16{}
	strID := func(s string) uint32 {
		if id, ok := stringIDs[s]; ok {
			return id
		}
		id := uint32(len(strs))
		strs = append(strs, s)
		stringIDs[s] = id
		return id
	}
	typeID := func(s string) uint16 {
		if id, ok := typeIDs[s]; ok {
			return id
		}
		id := uint16(len(types))
		types = append(types, s)
		typeIDs[s] = id
		strID(s)
		return id
	}
	protos := make([]Proto, len(protoDescs))
	for i, desc := range protoDescs {
		protos[i] = ParseProto(desc)
		typeID(protos[i].Ret.Desc)
		for _, pt := range protos[i].Params {
			typeID(pt.Desc)
		}
	}
	for _, m := range methods {
		typeID(m.owner)
		strID(m.name)
	}
	var signatureMap map[int]string
	if len(signatures) != 0 {
		signatureMap = signatures[0]
		typeID(dex.AnnSignature)
		strID("value")
		for _, signature := range signatureMap {
			strID(signature)
		}
	}
	h := dex.Header{StringIDsOff: 16, StringIDsSize: uint32(len(strs)), TypeIDsSize: uint32(len(types)), ProtoIDsSize: uint32(len(protos)), MethodIDsSize: uint32(len(methods))}
	h.TypeIDsOff = h.StringIDsOff + h.StringIDsSize*4
	h.ProtoIDsOff = h.TypeIDsOff + h.TypeIDsSize*4
	h.MethodIDsOff = h.ProtoIDsOff + h.ProtoIDsSize*12
	b := make([]byte, h.MethodIDsOff+h.MethodIDsSize*8)
	le := binary.LittleEndian
	for i, s := range strs {
		le.PutUint32(b[int(h.StringIDsOff)+i*4:], uint32(len(b)))
		b = append(b, byte(len(s)))
		b = append(b, s...)
		b = append(b, 0)
	}
	for i, s := range types {
		le.PutUint32(b[int(h.TypeIDsOff)+i*4:], stringIDs[s])
	}
	for i, p := range protos {
		off := int(h.ProtoIDsOff) + i*12
		le.PutUint32(b[off+4:], uint32(typeIDs[p.Ret.Desc]))
		if len(p.Params) > 0 {
			le.PutUint32(b[off+8:], uint32(len(b)))
			list := make([]byte, 4+len(p.Params)*2)
			le.PutUint32(list, uint32(len(p.Params)))
			for j, pt := range p.Params {
				le.PutUint16(list[4+j*2:], typeIDs[pt.Desc])
			}
			b = append(b, list...)
		}
	}
	for i, m := range methods {
		off := int(h.MethodIDsOff) + i*8
		le.PutUint16(b[off:], typeIDs[m.owner])
		le.PutUint16(b[off+2:], uint16(m.proto))
		le.PutUint32(b[off+4:], stringIDs[m.name])
	}
	// Only classes with method Signature annotations need local definitions.
	var owners []string
	for i, method := range methods {
		if _, ok := signatureMap[i]; !ok {
			continue
		}
		seen := false
		for _, owner := range owners {
			seen = seen || owner == method.owner
		}
		if !seen {
			owners = append(owners, method.owner)
		}
	}
	if len(owners) > 0 {
		h.ClassDefsOff, h.ClassDefsSize = uint32(len(b)), uint32(len(owners))
		b = append(b, make([]byte, len(owners)*dex.ClassDefSize)...)
	}
	for ci, owner := range owners {
		var mids []int
		for i, method := range methods {
			if _, ok := signatureMap[i]; ok && method.owner == owner {
				mids = append(mids, i)
			}
		}
		classOff := int(h.ClassDefsOff) + ci*dex.ClassDefSize
		le.PutUint32(b[classOff:], uint32(typeIDs[owner]))
		le.PutUint32(b[classOff+20:], uint32(len(b)))
		dirOff := len(b)
		b = append(b, make([]byte, 16+len(mids)*8)...)
		le.PutUint32(b[dirOff+8:], uint32(len(mids)))
		for i, mid := range mids {
			entryOff := dirOff + 16 + i*8
			le.PutUint32(b[entryOff:], uint32(mid))
			le.PutUint32(b[entryOff+4:], uint32(len(b)))
			setOff := len(b)
			b = append(b, make([]byte, 8)...)
			le.PutUint32(b[setOff:], 1)
			le.PutUint32(b[setOff+4:], uint32(len(b)))
			b = append(b, dex.VisibilitySystem)
			b = dex.AppendULEB128(b, uint32(typeIDs[dex.AnnSignature]))
			b = dex.AppendULEB128(b, 1)
			b = dex.AppendULEB128(b, stringIDs["value"])
			b = append(b, dex.ValArray, 1, dex.ValString|0x60)
			strOff := len(b)
			b = append(b, make([]byte, 4)...)
			le.PutUint32(b[strOff:], stringIDs[signatureMap[mid]])
		}
	}
	return &dex.File{Buf: b, H: h}
}

const semanticRuntime = `public class SemanticRuntime {
  static int leftCalls, rightCalls, polyCalls, lastValue;
  static void reset() { leftCalls = 0; rightCalls = 0; }
  static void once() { if (leftCalls != 1 || rightCalls != 1) throw new AssertionError("cmp operand evaluation count"); }
  public static float leftFloat() { leftCalls++; return Float.NaN; }
  public static float rightFloat() { rightCalls++; return 0.0f; }
  public static double leftDouble() { leftCalls++; return Double.NaN; }
  public static double rightDouble() { rightCalls++; return 0.0; }
  public static long wide(long a, double b) { polyCalls++; return a + (long)b; }
  public static long range(long a, double b, int c) { return a + (long)b + c; }
  public static Object identity(Object value) { return value; }
  public static int character(char value) { return value; }
  public static void nothing(int value) { lastValue = value; }
  public static double doubleValue() { return 1.5; }
  public static String stringValue() { return "string"; }
}
`

const semanticMainPrefix = `import java.lang.invoke.*;
public class SemanticMain {
  interface Action { void run() throws Throwable; }
  static void expect(Class<? extends Throwable> type, Action action) throws Throwable {
    try { action.run(); } catch (Throwable t) { if (type.isInstance(t)) return; throw t; }
    throw new AssertionError("missing " + type.getName());
  }
  static void equal(long expected, long actual) {
    if (expected != actual) throw new AssertionError("expected " + expected + ", got " + actual);
  }
  static int cmp(double a, double b, int bias) {
    if (Double.isNaN(a) || Double.isNaN(b)) return bias;
    return a > b ? 1 : a == b ? 0 : -1;
  }
  public static void main(String[] args) throws Throwable {
    float[] floatValues = { Float.NaN, Float.NEGATIVE_INFINITY, -1.0f, -0.0f, 0.0f, 1.0f, Float.POSITIVE_INFINITY };
    double[] doubleValues = { Double.NaN, Double.NEGATIVE_INFINITY, -1.0, -0.0, 0.0, 1.0, Double.POSITIVE_INFINITY };
`
