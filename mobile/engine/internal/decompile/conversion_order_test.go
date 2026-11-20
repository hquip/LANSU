package decompile

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// Exercise conversion opcodes through all production passes and Java execution.
// The expected Java casts distinguish numeric conversion from bit reinterpretation,
// including when the source const initially carries an int/long type.
func TestNumericConversionSemantics(t *testing.T) {
	f := semanticPool(nil, nil)
	dc := New(f, DefaultOptions())
	cs := &ClassSrc{Type: Type{"LSemanticCases;"}, Super: TObject}
	var check strings.Builder
	values := map[string][]uint64{
		"I": {0, 1, 0xffffffff, 0x7fffffff, 0x80000000, 0x3fc00000, 0x12345678},
		"J": {0, 1, 0xffffffffffffffff, 0x7fffffffffffffff, 0x8000000000000000, 0x3ff8000000000000},
		"F": {uint64(math.Float32bits(1.5)), uint64(math.Float32bits(-1.5)), 0, 0x80000000, 1, 0x7f800000, 0xff800000, 0x7fc00001, 0x4f000000, 0x5f000000},
		"D": {math.Float64bits(1.5), math.Float64bits(-1.5), 0, 0x8000000000000000, 1, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000001, math.Float64bits(2147483648), math.Float64bits(1e30)},
	}
	for _, conv := range []struct {
		from, to Type
		op       uint16
	}{
		{TInt, TLong, 0x81}, {TInt, TFloat, 0x82}, {TInt, TDouble, 0x83},
		{TLong, TInt, 0x84}, {TLong, TFloat, 0x85}, {TLong, TDouble, 0x86},
		{TFloat, TInt, 0x87}, {TFloat, TLong, 0x88}, {TFloat, TDouble, 0x89},
		{TDouble, TInt, 0x8a}, {TDouble, TLong, 0x8b}, {TDouble, TFloat, 0x8c},
		{TInt, TByte, 0x8d}, {TInt, TChar, 0x8e}, {TInt, TShort, 0x8f},
	} {
		for i, bits := range values[conv.from.Desc] {
			name := fmt.Sprintf("convert%s%s%d", conv.from.Desc, conv.to.Desc, i)
			units := []uint16{0x0014, uint16(bits), uint16(bits >> 16)}
			var value string
			switch conv.from.Desc {
			case "I":
				value = fmt.Sprintf("0x%x", uint32(bits))
			case "F":
				value = fmt.Sprintf("Float.intBitsToFloat(0x%x)", uint32(bits))
			case "J":
				value = fmt.Sprintf("0x%xL", bits)
			case "D":
				value = fmt.Sprintf("Double.longBitsToDouble(0x%xL)", bits)
			}
			if conv.from.IsWide() {
				units = []uint16{0x0018, uint16(bits), uint16(bits >> 16), uint16(bits >> 32), uint16(bits >> 48)}
			}
			retOp := uint16(0x000f)
			if conv.to.IsWide() {
				retOp = 0x0010
			}
			units = append(units, conv.op, retOp)
			addSemanticMethod(t, dc, cs, name, nil, conv.to, 2, 0, units...)
			expected, actual := "("+conv.to.Java()+") ("+value+")", "SemanticCases."+name+"()"
			switch conv.to.Desc {
			case "F":
				expected, actual = "Float.floatToIntBits("+expected+")", "Float.floatToIntBits("+actual+")"
			case "D":
				expected, actual = "Double.doubleToLongBits("+expected+")", "Double.doubleToLongBits("+actual+")"
			}
			fmt.Fprintf(&check, "    equal(%s, %s);\n", expected, actual)
		}
		// Known parameter types must undergo numeric casts, too.
		retOp := uint16(0x000f)
		if conv.to.IsWide() {
			retOp = 0x0010
		}
		ins, op := uint16(1), conv.op|0x1000 // source parameter in v1
		if conv.from.IsWide() {
			ins, op = 2, conv.op|0x0000 // source parameter in v0/v1
		}
		name := "parameter" + conv.from.Desc + conv.to.Desc
		addSemanticMethod(t, dc, cs, name, []Type{conv.from}, conv.to, 2, ins, op, retOp)
		value := "1"
		switch conv.from.Desc {
		case "J":
			value = "0x123456789abcdefL"
		case "F":
			value = "-1.5f"
		case "D":
			value = "-1.5"
		}
		expected, actual := "("+conv.to.Java()+") ("+value+")", "SemanticCases."+name+"("+value+")"
		if conv.to.Desc == "F" {
			expected, actual = "Float.floatToIntBits("+expected+")", "Float.floatToIntBits("+actual+")"
		} else if conv.to.Desc == "D" {
			expected, actual = "Double.doubleToLongBits("+expected+")", "Double.doubleToLongBits("+actual+")"
		}
		fmt.Fprintf(&check, "    equal(%s, %s);\n", expected, actual)
	}
	// A shared raw constant is interpreted independently at each numeric use.
	addSemanticMethod(t, dc, cs, "floatAndInt", nil, TLong, 4, 0,
		0x0014, 0, 0x3fc0, 0x0187, 0x0290, 0x0100, 0x2081, 0x0010)
	// float -> int -> long: 1 + its original integer bits, without reinterpretation.
	check.WriteString("    equal(1069547521L, SemanticCases.floatAndInt());\n")
	runSemanticJava(t, EmitClass(cs), "public class SemanticRuntime {}", check.String(), nil)
}

func TestInlineEvaluationOrderSemantics(t *testing.T) {
	f := semanticPool([]string{"()I", "(III)I", "()LSemanticRuntime;", "(I)I"}, []semanticMethodRef{
		{"LSemanticRuntime;", "left", 0}, {"LSemanticRuntime;", "right", 0},
		{"LSemanticRuntime;", "third", 0}, {"LSemanticRuntime;", "combine", 1},
		{"LSemanticRuntime;", "receiver", 2}, {"LSemanticRuntime;", "accept", 3},
	})
	dc := New(f, DefaultOptions())
	cs := &ClassSrc{Type: Type{"LSemanticCases;"}, Super: TObject}
	leftRight := []uint16{0x0071, 0, 0, 0x000a, 0x0071, 1, 0, 0x010a}
	for _, tc := range []struct {
		name string
		xy   uint16
	}{{"forward", 0x0100}, {"reverse", 0x0001}} {
		units := append(append([]uint16{}, leftRight...), 0x0291, tc.xy, 0x020f)
		addSemanticMethod(t, dc, cs, tc.name, nil, TInt, 3, 0, units...)
	}
	units := append(append([]uint16{}, leftRight...), 0x0071, 2, 0, 0x020a, 0x3071, 3, 0x0012, 0x000a, 0x000f)
	addSemanticMethod(t, dc, cs, "reverseArguments", nil, TInt, 3, 0, units...)
	units = append(append([]uint16{}, leftRight...), 0x004b, 0x0102, 0x000e)
	addSemanticMethod(t, dc, cs, "arrayStore", []Type{{"[I"}}, TVoid, 3, 1, units...)
	// An exception-producing operand is evaluated before the later method call.
	addSemanticMethod(t, dc, cs, "arrayBeforeCall", []Type{{"[I"}}, TInt, 4, 1,
		0x0112, 0x0044, 0x0103, 0x0071, 1, 0, 0x010a, 0x0291, 0x0001, 0x020f)
	addSemanticMethod(t, dc, cs, "argumentBeforeReceiver", nil, TInt, 2, 0,
		0x0071, 1, 0, 0x000a, 0x0071, 4, 0, 0x010c, 0x206e, 5, 0x0001, 0x000a, 0x000f)
	// Cleanup may form a ternary, but left() must still execute on both paths.
	addSemanticMethod(t, dc, cs, "unconditionalBeforeBranch", []Type{TInt}, TInt, 2, 1,
		0x0071, 0, 0, 0x000a, 0x0138, 3, 0x000f, 0x0012, 0x000f)
	addSemanticMethod(t, dc, cs, "pureConversionBeforeCall", []Type{TFloat}, TInt, 4, 1,
		0x3087, 0x0071, 1, 0, 0x010a, 0x0291, 0x0001, 0x020f)
	src := EmitClass(cs)
	if !strings.Contains(src, "return SemanticRuntime.left() - SemanticRuntime.right();") {
		t.Fatalf("safe ordered calls should still inline:\n%s", src)
	}
	if !strings.Contains(src, "return SemanticRuntime.right() - (int)") {
		t.Fatalf("pure numeric conversion should still inline after a call:\n%s", src)
	}
	runtime := `public class SemanticRuntime {
  static String trace = "";
  static int mode;
  public static int left() { trace += "L"; if (mode == 1) throw new IllegalStateException(); return 10; }
  public static int right() { trace += "R"; if (mode == 2) throw new IllegalArgumentException(); return 20; }
  public static int third() { trace += "T"; return 30; }
  public static int combine(int a, int b, int c) { trace += "C"; return a * 10000 + b * 100 + c; }
  public static SemanticRuntime receiver() { trace += "O"; return new SemanticRuntime(); }
  public int accept(int x) { trace += "C"; return x; }
  static void reset(int m) { trace = ""; mode = m; }
  static void trace(String expected) { if (!expected.equals(trace)) throw new AssertionError("expected " + expected + ", got " + trace); }
}`
	check := `
    SemanticRuntime.reset(0); equal(-10, SemanticCases.forward()); SemanticRuntime.trace("LR");
    SemanticRuntime.reset(0); equal(10, SemanticCases.reverse()); SemanticRuntime.trace("LR");
    SemanticRuntime.reset(0); equal(302010, SemanticCases.reverseArguments()); SemanticRuntime.trace("LRTC");
    SemanticRuntime.reset(0); equal(20, SemanticCases.argumentBeforeReceiver()); SemanticRuntime.trace("ROC");
    SemanticRuntime.reset(0); equal(19, SemanticCases.pureConversionBeforeCall(1.5f)); SemanticRuntime.trace("R");
    SemanticRuntime.reset(0); equal(0, SemanticCases.unconditionalBeforeBranch(0)); SemanticRuntime.trace("L");
    SemanticRuntime.reset(0); equal(10, SemanticCases.unconditionalBeforeBranch(1)); SemanticRuntime.trace("L");
    SemanticRuntime.reset(1); expect(IllegalStateException.class, () -> SemanticCases.unconditionalBeforeBranch(0)); SemanticRuntime.trace("L");
    int[] arr = new int[21];
    SemanticRuntime.reset(0); SemanticCases.arrayStore(arr); equal(10, arr[20]); SemanticRuntime.trace("LR");
    SemanticRuntime.reset(0); expect(NullPointerException.class, () -> SemanticCases.arrayBeforeCall(null)); SemanticRuntime.trace("");
    SemanticRuntime.reset(0); expect(ArrayIndexOutOfBoundsException.class, () -> SemanticCases.arrayBeforeCall(new int[0])); SemanticRuntime.trace("");
    for (int mode = 1; mode <= 2; mode++) {
      final Class<? extends Throwable> ex = mode == 1 ? IllegalStateException.class : IllegalArgumentException.class;
      String trace = mode == 1 ? "L" : "LR";
      SemanticRuntime.reset(mode); expect(ex, () -> SemanticCases.forward()); SemanticRuntime.trace(trace);
      SemanticRuntime.reset(mode); expect(ex, () -> SemanticCases.reverse()); SemanticRuntime.trace(trace);
      SemanticRuntime.reset(mode); expect(ex, () -> SemanticCases.reverseArguments()); SemanticRuntime.trace(trace);
      SemanticRuntime.reset(mode); expect(ex, () -> SemanticCases.arrayStore(arr)); SemanticRuntime.trace(trace);
    }
`
	runSemanticJava(t, src, runtime, check, nil)
}

func addSemanticMethod(t *testing.T, dc *Decompiler, cs *ClassSrc, name string, params []Type, ret Type, regs, ins uint16, units ...uint16) {
	t.Helper()
	ci := &dex.CodeItem{RegistersSize: regs, InsSize: ins, InsnsSize: uint32(len(units)), Insns: u16le(units...)}
	ctx := synthCtx(dc.F, ci, ret)
	ctx.Owner, ctx.Name, ctx.Sig.Params = cs.Type, name, params
	body, pv, _, warns, err := dc.run(ctx)
	if err != nil || len(warns) != 0 {
		t.Fatalf("%s: err=%v warnings=%v", name, err, warns)
	}
	cs.Methods = append(cs.Methods, MethodSrc{Name: name, Sig: ctx.Sig, Access: dex.AccPublic | dex.AccStatic, Body: body, ParamVars: pv})
}
