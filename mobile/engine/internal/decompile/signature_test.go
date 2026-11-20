package decompile

import (
	"sort"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

// dump 把解析结果写成紧凑文本，方便在测试里一眼对照。
// 类名用描述符原样，不走 import —— 这里验的是解析，不是渲染。
func dump(g GenType) string {
	switch g.Kind {
	case GenPrim:
		return g.Desc
	case GenVar:
		return "T:" + g.Name
	case GenArray:
		return dump(*g.Elem) + "[]"
	case GenWild:
		if g.Op == "" {
			return "?"
		}
		return "? " + g.Op + " " + dump(*g.Elem)
	case GenClass:
		s := g.Desc
		if len(g.Args) > 0 {
			parts := make([]string, len(g.Args))
			for i, a := range g.Args {
				parts[i] = dump(a)
			}
			s += "<" + strings.Join(parts, ",") + ">"
		}
		return s
	}
	return "?!"
}

func TestParseTypeSignature(t *testing.T) {
	ok := []struct{ in, want string }{
		{"I", "I"},
		{"Ljava/lang/String;", "Ljava/lang/String;"},
		{"TT;", "T:T"},
		{"[Ljava/lang/String;", "Ljava/lang/String;[]"},
		{"[[I", "I[][]"},
		{"[TT;", "T:T[]"},
		{"Ljava/util/List<Ljava/lang/String;>;", "Ljava/util/List;<Ljava/lang/String;>"},
		{"Ljava/util/List<TT;>;", "Ljava/util/List;<T:T>"},
		{"Ljava/util/Map<TK;TV;>;", "Ljava/util/Map;<T:K,T:V>"},
		{"Ljava/util/List<*>;", "Ljava/util/List;<?>"},
		{"Ljava/util/List<+Ljava/lang/Number;>;", "Ljava/util/List;<? extends Ljava/lang/Number;>"},
		{"Ljava/util/List<-TT;>;", "Ljava/util/List;<? super T:T>"},
		// 嵌套实参
		{"Ljava/util/Map<Ljava/lang/String;Ljava/util/List<TT;>;>;",
			"Ljava/util/Map;<Ljava/lang/String;,Ljava/util/List;<T:T>>"},
		// 嵌套类后缀：外层没有实参时拼成 Outer$Inner，和 SourcePath 给的类名一致
		{"Ljava/util/Map.Entry<TK;TV;>;", "Ljava/util/Map$Entry;<T:K,T:V>"},
		{"La/B.C.D;", "La/B$C$D;"},
		// 数组套泛型
		{"[Ljava/util/List<TT;>;", "Ljava/util/List;<T:T>[]"},
	}
	for _, c := range ok {
		t.Run(c.in, func(t *testing.T) {
			g, good := ParseTypeSignature(c.in)
			if !good {
				t.Fatalf("解析失败")
			}
			if got := dump(*g); got != c.want {
				t.Errorf("得到 %s，想要 %s", got, c.want)
			}
		})
	}

	bad := []string{
		"",
		"Q",                   // 没这个基本类型
		"Ljava/lang/String",   // 少分号
		"Ljava/util/List<;",   // 实参没闭合
		"Ljava/util/List<>;",  // 空实参列表
		"TT",                  // 类型变量少分号
		"T;",                  // 空变量名
		"[",                   // 数组没有元素类型
		"Ljava/lang/String;X", // 有多余尾巴
		"+",                   // 通配没有界
		// 外层带实参的嵌套类：Java 里是 Outer<T>.Inner，而 ascgo 把内部类当顶层
		// 类输出，这个写法引用不到，只能整条作废
		"Ljava/util/Map<TK;TV;>.Entry;",
	}
	for _, c := range bad {
		t.Run("bad:"+c, func(t *testing.T) {
			if g, good := ParseTypeSignature(c); good {
				t.Errorf("畸形签名却解析成功: %s", dump(*g))
			}
		})
	}
}

func TestParseClassSignature(t *testing.T) {
	cs, ok := ParseClassSignature(
		"<T:Ljava/lang/Object;>Ljava/lang/Object;Ljava/util/List<TT;>;Ljava/io/Serializable;")
	if !ok {
		t.Fatal("解析失败")
	}
	if len(cs.Params) != 1 || cs.Params[0].Name != "T" {
		t.Fatalf("类型形参: %+v", cs.Params)
	}
	if got := dump(cs.Params[0].Bounds[0]); got != "Ljava/lang/Object;" {
		t.Errorf("上界 %s", got)
	}
	if got := dump(cs.Super); got != "Ljava/lang/Object;" {
		t.Errorf("父类 %s", got)
	}
	if len(cs.Ifaces) != 2 {
		t.Fatalf("接口数 %d", len(cs.Ifaces))
	}
	if got := dump(cs.Ifaces[0]); got != "Ljava/util/List;<T:T>" {
		t.Errorf("接口 0: %s", got)
	}

	// ClassBound 缺省（只有接口上界）
	cs2, ok := ParseClassSignature("<T::Ljava/lang/Comparable<TT;>;>Ljava/lang/Object;")
	if !ok {
		t.Fatal("空 ClassBound 解析失败")
	}
	if n := len(cs2.Params[0].Bounds); n != 1 {
		t.Fatalf("上界数 %d，空的 ClassBound 不该占位", n)
	}
	if got := dump(cs2.Params[0].Bounds[0]); got != "Ljava/lang/Comparable;<T:T>" {
		t.Errorf("上界 %s", got)
	}

	// 上界全缺省。文法上 ClassBound 可空、InterfaceBound 可以零个，
	// 所以 `<T:>` 合法 —— javac 不会这么写，别的 DEX 生成器可能会。
	cs4, ok := ParseClassSignature("<T:>Ljava/lang/Object;")
	if !ok {
		t.Fatal("空上界解析失败")
	}
	if len(cs4.Params) != 1 || cs4.Params[0].Name != "T" || len(cs4.Params[0].Bounds) != 0 {
		t.Errorf("空上界形参: %+v", cs4.Params)
	}

	// 多形参 + 多上界
	cs3, ok := ParseClassSignature(
		"<K:Ljava/lang/Object;V::Ljava/io/Serializable;:Ljava/lang/Cloneable;>Ljava/lang/Object;")
	if !ok {
		t.Fatal("多形参解析失败")
	}
	if len(cs3.Params) != 2 {
		t.Fatalf("形参数 %d", len(cs3.Params))
	}
	if n := len(cs3.Params[1].Bounds); n != 2 {
		t.Fatalf("V 的上界数 %d，想要 2", n)
	}

	for _, s := range []string{"", "<>Ljava/lang/Object;", "<T:Ljava/lang/Object;Ljava/lang/Object;", "Ljava/lang/Object;X"} {
		if _, ok := ParseClassSignature(s); ok {
			t.Errorf("畸形类签名却解析成功: %q", s)
		}
	}
}

func TestParseMethodSignature(t *testing.T) {
	ms, ok := ParseMethodSignature(
		"<T:Ljava/lang/Object;>(Ljava/util/List<TT;>;I)TT;^Ljava/io/IOException;^TE;")
	if !ok {
		t.Fatal("解析失败")
	}
	if len(ms.Params) != 1 || ms.Params[0].Name != "T" {
		t.Fatalf("类型形参 %+v", ms.Params)
	}
	if len(ms.Args) != 2 {
		t.Fatalf("参数数 %d", len(ms.Args))
	}
	if got := dump(ms.Args[0]); got != "Ljava/util/List;<T:T>" {
		t.Errorf("参数 0: %s", got)
	}
	if got := dump(ms.Args[1]); got != "I" {
		t.Errorf("参数 1: %s", got)
	}
	if got := dump(ms.Ret); got != "T:T" {
		t.Errorf("返回 %s", got)
	}
	if len(ms.Throws) != 2 {
		t.Fatalf("throws 数 %d", len(ms.Throws))
	}
	if got := dump(ms.Throws[1]); got != "T:E" {
		t.Errorf("throws 1: %s", got)
	}

	// void 返回、无参
	ms2, ok := ParseMethodSignature("()V")
	if !ok || dump(ms2.Ret) != "V" || len(ms2.Args) != 0 {
		t.Errorf("()V 解析异常: ok=%v %+v", ok, ms2)
	}

	for _, s := range []string{"", "()", "(I)", "(I", "I)V", "()VX", "()V^"} {
		if _, ok := ParseMethodSignature(s); ok {
			t.Errorf("畸形方法签名却解析成功: %q", s)
		}
	}
}

func TestGenTypeVars(t *testing.T) {
	g, ok := ParseTypeSignature("Ljava/util/Map<TK;Ljava/util/List<+TV;>;>;")
	if !ok {
		t.Fatal("解析失败")
	}
	got := map[string]bool{}
	g.TypeVars(got)
	names := make([]string, 0, len(got))
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "K,V" {
		t.Errorf("类型变量 %v，想要 [K V]", names)
	}

	// 数组和无界通配都不该漏
	g2, _ := ParseTypeSignature("[Ljava/util/List<*>;")
	got2 := map[string]bool{}
	g2.TypeVars(got2)
	if len(got2) != 0 {
		t.Errorf("无界通配不含类型变量，却收到 %v", got2)
	}
}

// TestGenericOutput 验泛型签名落到源码上的样子，以及那几处主动放弃的地方。
func TestGenericOutput(t *testing.T) {
	f := loadDexFiles(t)["Annotation_classes.dex"]
	if f == nil {
		t.Skip("样本缺失: Annotation_classes.dex")
	}
	dc := New(f, DefaultOptions())

	cases := []struct {
		desc string
		want []string
		bad  []string
	}{
		{
			desc: "Landroid/support/v4/util/ArrayMap;",
			want: []string{
				// 类型形参 + 带实参的父类和接口
				"public class ArrayMap<K, V> extends SimpleArrayMap<K, V> implements Map<K, V> {",
				"MapCollections<K, V> mCollections;",                   // 字段
				"public Set<Entry<K, V>> entrySet()",                   // 返回类型
				"import java.util.Map.Entry;",                          // 外部嵌套类
				"public boolean containsAll(Collection<?> collection)", // 通配参数
			},
			// <K extends Object> 里的 Object 是隐含上界，写出来是噪声。
			// Map$Entry 是 JVM 二进制名，源码里 javac 只认 Map.Entry。
			bad: []string{"extends Object", "Map$Entry"},
		},
		{
			// 顶层是类型变量的字段和返回值要退回擦除类型：方法体是擦除视角的，
			// 里面是 new Object[8] 和 return this.mElements[i]
			desc: "Landroid/support/v4/util/CircularArray;",
			want: []string{
				"public final class CircularArray<E> {",
				"private Object[] mElements;",
			},
			bad: []string{"E[] mElements"},
		},
		{
			// 桥接方法整条注释掉，否则和真方法擦除冲突，javac 报 name clash
			desc: "Landroid/support/v4/view/ViewPager$1;",
			want: []string{
				"implements Comparator<ViewPager$ItemInfo>",
				"public int compare(ViewPager$ItemInfo lhs, ViewPager$ItemInfo rhs)",
				"//     return compare((ViewPager$ItemInfo) obj, (ViewPager$ItemInfo) obj2);",
			},
		},
	}

	for _, c := range cases {
		t.Run(DescToJava(c.desc), func(t *testing.T) {
			src, err := dc.DecompileClassDesc(c.desc)
			if err != nil {
				t.Fatalf("反编译失败: %v", err)
			}
			for _, w := range c.want {
				if !strings.Contains(src, w) {
					t.Errorf("产物里没有 %q\n---\n%s", w, src)
				}
			}
			for _, b := range c.bad {
				if strings.Contains(src, b) {
					t.Errorf("产物里不该有 %q\n---\n%s", b, src)
				}
			}
		})
	}
}

// TestOrphanTypeVarRejected 盯住类型变量的作用域。
//
// 三种「签名里有 T 但作用域里没有 T」的来法，写出去都是 cannot find symbol：
// 类签名丢了而成员签名还在（DEX 里两者是彼此独立的注解，少一条很常见）、
// static 成员引用类的类型形参（JLS 8.3.1 / 8.4.4 不允许）。
// 全都必须退回擦除类型。
func TestOrphanTypeVarRejected(t *testing.T) {
	tvar := &GenType{Kind: GenVar, Name: "T"}
	listOfT := &GenType{
		Kind: GenClass, Desc: "Ljava/util/List;",
		Args: []GenType{*tvar},
	}
	listT := Type{"Ljava/util/List;"}
	objT := Type{"Ljava/lang/Object;"}

	classSig := &ClassSig{
		Params: []TypeParam{{Name: "T"}},
		Super:  GenType{Kind: GenClass, Desc: "Ljava/lang/Object;"},
	}

	cases := []struct {
		name string
		cs   ClassSrc
		want string // 必须出现
		bad  string // 不能出现
	}{
		{
			name: "类签名丢了，字段签名还在",
			cs: ClassSrc{
				Type:   Type{"Lp/C;"},
				Super:  objT,
				Fields: []FieldSrc{{Name: "xs", T: listT, Generic: listOfT}},
			},
			want: "List xs;",
			bad:  "List<T>",
		},
		{
			name: "类签名在，实例字段可以用 T",
			cs: ClassSrc{
				Type: Type{"Lp/C;"}, Super: objT, Generic: classSig,
				Fields: []FieldSrc{{Name: "xs", T: listT, Generic: listOfT}},
			},
			want: "List<T> xs;",
		},
		{
			name: "static 字段用不了类的 T",
			cs: ClassSrc{
				Type: Type{"Lp/C;"}, Super: objT, Generic: classSig,
				Fields: []FieldSrc{{
					Name: "xs", T: listT, Generic: listOfT,
					Access: dex.AccStatic,
				}},
			},
			want: "static List xs;",
			bad:  "List<T>",
		},
		{
			name: "static 方法用不了类的 T",
			cs: ClassSrc{
				Type: Type{"Lp/C;"}, Super: objT, Generic: classSig,
				Methods: []MethodSrc{{
					Name:   "f",
					Sig:    Proto{Ret: listT, Params: []Type{listT}},
					Access: dex.AccStatic,
					Generic: &MethodSig{
						Ret:  *listOfT,
						Args: []GenType{*listOfT},
					},
				}},
			},
			want: "static List f(List p0)",
			bad:  "List<T>",
		},
		{
			name: "static 方法可以有自己的 T",
			cs: ClassSrc{
				Type: Type{"Lp/C;"}, Super: objT,
				Methods: []MethodSrc{{
					Name:   "f",
					Sig:    Proto{Ret: listT, Params: []Type{listT}},
					Access: dex.AccStatic,
					Generic: &MethodSig{
						Params: []TypeParam{{Name: "T"}},
						Ret:    *listOfT,
						Args:   []GenType{*listOfT},
					},
				}},
			},
			want: "static <T> List<T> f(List<T> p0)",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := EmitClass(&c.cs)
			if !strings.Contains(src, c.want) {
				t.Errorf("产物里没有 %q\n---\n%s", c.want, src)
			}
			if c.bad != "" && strings.Contains(src, c.bad) {
				t.Errorf("产物里不该有 %q\n---\n%s", c.bad, src)
			}
		})
	}
}

// TestGenericSignatureMismatch 验签名和字节码对不上时以字节码为准。
//
// 签名只是一条注解，谁都能改。对不上的时候硬按签名输出，等于在产物里编造类型。
func TestGenericSignatureMismatch(t *testing.T) {
	cs := ClassSrc{
		Type: Type{"Lp/C;"}, Super: Type{"Ljava/lang/Object;"},
		Fields: []FieldSrc{{
			Name: "xs",
			T:    Type{"Ljava/util/List;"},
			// 签名说是 Set，字节码说是 List
			Generic: &GenType{Kind: GenClass, Desc: "Ljava/util/Set;"},
		}},
	}
	src := EmitClass(&cs)
	if !strings.Contains(src, "List xs;") {
		t.Errorf("签名和字节码冲突时应以字节码为准\n---\n%s", src)
	}
	if strings.Contains(src, "Set") {
		t.Errorf("不该采信对不上的签名\n---\n%s", src)
	}
}

// TestSignatureParseCorpus 拿真实语料压一遍：解析器不能 panic，
// 而且绝大多数签名要能解析出来 —— 解析不了的只能是嵌套泛型外部类那一类。
func TestSignatureParseCorpus(t *testing.T) {
	files := loadDexFiles(t)
	var total, failed int
	var samples []string
	for _, f := range files {
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			dir := f.ReadAnnotationsDir(f.ClassDef(i).AnnotationsOff)
			if dir == nil {
				continue
			}
			sigs := []string{f.SignatureOf(dir.Class)}
			for _, a := range dir.Fields {
				sigs = append(sigs, f.SignatureOf(a))
			}
			for _, a := range dir.Methods {
				sigs = append(sigs, f.SignatureOf(a))
			}
			for _, s := range sigs {
				if s == "" {
					continue
				}
				total++
				if !sigParses(s) {
					failed++
					if len(samples) < 8 {
						samples = append(samples, s)
					}
				}
			}
		}
	}
	if total == 0 {
		t.Skip("语料里没有泛型签名")
	}
	t.Logf("泛型签名 %d 条，解析不了 %d 条", total, failed)
	for _, s := range samples {
		t.Logf("  解析不了: %s", s)
	}
	// 阈值不是精度指标，是回归闸：解析器改坏了会一口气崩掉一大片。
	if failed*20 > total {
		t.Errorf("解析失败率 %d/%d 超过 5%%", failed, total)
	}
}

// sigParses 按签名的形状挑解析入口。
func sigParses(s string) bool {
	switch {
	case strings.HasPrefix(s, "("), strings.Contains(s, ">("):
		_, ok := ParseMethodSignature(s)
		return ok
	case strings.HasPrefix(s, "<"):
		// 类签名和方法签名都可能以 < 开头，上面那条先挑走了方法
		_, ok := ParseClassSignature(s)
		return ok
	default:
		if g, ok := ParseTypeSignature(s); ok {
			_ = g
			return true
		}
		// 不带类型形参的类签名：超类后面还跟着接口，单类型解析会剩尾巴
		_, ok := ParseClassSignature(s)
		return ok
	}
}
