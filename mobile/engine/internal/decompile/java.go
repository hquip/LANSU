package decompile

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"lansu/mobileengine/internal/dex"
)

// Java 源码输出。
//
// 括号只在必要时打：每个表达式节点报告自己的优先级，父节点按
// 「子优先级低于自己」或「同优先级且位于左结合运算符的右侧」决定加括号。
// 这比无脑全加括号可读得多，也不会像某些反编译器那样把 a+b+c 打成 ((a+b)+c)。

// AnnotationSrc 是一条要写进源码的注解。
//
// 只装真注解。DEX 把 throws 列表、泛型签名、内部类关系也编码成注解塞在同一张表
// 里（dalvik.annotation.*），那些是元数据不是源码，各有各的还原去处，不走这里。
type AnnotationSrc struct {
	T     Type
	Elems []AnnotationElem
}

// AnnotationElem 是注解的一个键值对。
type AnnotationElem struct {
	Name string
	Val  Expr
}

// FieldSrc 是一个字段。
type FieldSrc struct {
	Name        string
	T           Type
	Access      uint32
	Init        Expr // 静态字段初值，可为 nil
	Annotations []AnnotationSrc
	// Generic 是泛型签名还原出的类型，nil 表示没有或不可用，此时用 T。
	Generic *GenType
}

// MethodSrc 是一个方法。
type MethodSrc struct {
	Name        string
	Sig         Proto
	Access      uint32
	ParamVars   []*Var // 形参变量（不含 this），与 Sig.Params 一一对应
	ThisVar     *Var
	Body        Block // nil 表示 abstract / native
	Throws      []Type
	Annotations []AnnotationSrc
	// Default 是注解元素的默认值（`String value() default "x";` 的 "x"），
	// 只有注解类型里的方法会有。DEX 把它存在类级的 AnnotationDefault 里。
	Default Expr
	// Generic 是泛型签名还原出的签名，nil 表示没有或不可用，此时用 Sig。
	Generic  *MethodSig
	Warnings []string
	// Fallback 在反编译失败时保存反汇编文本，保证信息不丢
	Fallback []string
	// Regs / Insns 用于在注释里标注方法规模
	Regs      uint16
	InsnUnits uint32
}

// ClassSrc 是一个类。
type ClassSrc struct {
	Type        Type
	Super       Type
	Interfaces  []Type
	Access      uint32
	SourceFile  string
	Annotations []AnnotationSrc
	Fields      []FieldSrc
	Methods     []MethodSrc
	// Generic 是泛型签名还原出的类签名，nil 表示没有或不可用，
	// 此时用 Super / Interfaces。
	Generic *ClassSig
	// Local 判断一个类描述符是不是本 DEX 里定义的，nil 表示不知道。
	// 用来区分「自己写出来的内部类」和「外部库的嵌套类」，见 ImportSet.fq。
	Local func(desc string) bool
	// Warnings 汇总类级别的问题
	Warnings []string
}

// ---------- 导入管理 ----------

// ImportSet 决定哪些类型可以用简名书写。
type ImportSet struct {
	pkg string
	// local 判断一个描述符是不是本 DEX 里定义的类，nil 表示不知道。
	// 见 fq —— 它决定 '$' 是留着还是还原成 '.'。
	local  func(desc string) bool
	counts map[string]map[string]bool // 简名 -> 全限定名集合
	chosen map[string]string          // 全限定名 -> 输出用名字
	used   map[string]bool            // 真的被写进输出的全限定名
	// fqCache 缓存描述符到全限定名的换算。同一个类型在一个类里会被问到
	// 几十次（登记一次、每处引用各一次），而换算要分配字符串。
	fqCache map[string]string
	imports []string
}

func NewImportSet(pkg string) *ImportSet {
	return &ImportSet{
		pkg:     pkg,
		counts:  map[string]map[string]bool{},
		chosen:  map[string]string{},
		used:    map[string]bool{},
		fqCache: map[string]string{},
	}
}

// fq 把类描述符转成源码里该写的全限定名。
//
// 分水岭是这个类在不在本 DEX 里：
//   - 在，那它的源码就是 ascgo 自己写出来的那个文件。内部类被当顶层类各写一个
//     （见 SourcePath），文件名和类名都叫 Foo$1，'$' 必须原样留着。
//   - 不在，那它来自 JDK、android.jar 或别的库，源码不归我们写。Map$Entry 只是
//     JVM 层的二进制名，javac 认的是 Map.Entry。
//
// local 为 nil（手工构造的 ClassSrc）时一律保守按本地处理：不还原顶多是引用不到
// 外部嵌套类，还原错了能把整个文件的语法废掉。
func (is *ImportSet) fq(d string) string {
	if s, ok := is.fqCache[d]; ok {
		return s
	}
	j := DescToJava(d)
	// local 为 nil 时不知道，按本地处理（保持 '$'）；明确说不是本地的才还原。
	if is.local != nil && !is.local(d) {
		if s, ok := NestedToDots(j); ok {
			j = s
		}
	}
	is.fqCache[d] = j
	return j
}

// Add 登记一个类型（数组会自动剥壳）。
func (is *ImportSet) Add(t Type) {
	d := strings.TrimLeft(t.Desc, "[")
	if len(d) == 0 || d[0] != 'L' {
		return
	}
	fq := is.fq(d)
	short := ShortName(fq)
	if short == "" {
		return
	}
	if is.counts[short] == nil {
		is.counts[short] = map[string]bool{}
	}
	is.counts[short][fq] = true
}

// Resolve 在全部类型登记完后决定简名与 import 列表。
func (is *ImportSet) Resolve() {
	for short, set := range is.counts {
		if len(set) != 1 {
			// 简名冲突：全部用全限定名，避免歧义
			continue
		}
		var fq string
		for k := range set {
			fq = k
		}
		is.chosen[fq] = short
		if is.skipImport(fq) {
			continue
		}
		is.imports = append(is.imports, fq)
	}
	sort.Strings(is.imports)
}

// skipImport 判断一个类型不需要出现在 import 列表里。
//
// 这里曾经有一大段给内部类打的补丁：判断是不是内部类、简名是不是纯数字、是不是
// 自己的嵌套类。那些补丁存在，是因为 DescToJava 会把 '$' 换成 '.'，于是每个匿名
// 内部类都生成一行 import a2dp.Vol.EditDevice.1; ——语法上就不成立的一行，一个
// 702 行的类里有 13 条。'$' 保留之后这些情况自己就没了：内部类和它的外部类必然
// 同包，第一条规则就挡掉了。
func (is *ImportSet) skipImport(fq string) bool {
	pkg := packageOfJava(fq)
	return pkg == "" || pkg == "java.lang" || pkg == is.pkg
}

// Name 返回类型在源码里的写法，并记下这个类型确实被写出去了。
func (is *ImportSet) Name(t Type) string {
	dims := 0
	d := t.Desc
	for strings.HasPrefix(d, "[") {
		dims++
		d = d[1:]
	}
	// 类走 fq（带缓存，顺带处理外部嵌套类的 '$'），基本类型直接换算。
	var base string
	if len(d) > 0 && d[0] == 'L' {
		base = is.fq(d)
		if s, ok := is.chosen[base]; ok {
			is.used[base] = true
			base = s
		}
	} else {
		base = DescToJava(d)
	}
	if dims == 0 {
		return base
	}
	return base + strings.Repeat("[]", dims)
}

// Lines 返回 import 列表，只含正文里真的用到简名的那些。
//
// 收集阶段登记的是签名和字段类型里出现的全部类型，其中一部分最终一个字都没写进
// 输出——表达式内联掉了中间变量，它的类型就再也不出现。这些 import 指向的东西在
// 文件里搜不到，纯属噪声，同一个类里量到 9 条。
//
// 必须在类体渲染完之后再调用。
func (is *ImportSet) Lines() []string {
	out := make([]string, 0, len(is.imports))
	for _, fq := range is.imports {
		if is.used[fq] {
			out = append(out, fq)
		}
	}
	return out
}

func packageOfJava(fq string) string {
	i := strings.LastIndex(fq, ".")
	if i < 0 {
		return ""
	}
	return fq[:i]
}

// ---------- 输出器 ----------

type emitter struct {
	sb     strings.Builder
	ind    int
	imp    *ImportSet
	self   Type   // 当前类，用于省略 this. 与识别构造器
	shortN string // 当前类简名
	// tvars 是当前作用域里已声明的类型变量。写出一个没声明的 T 就是
	// cannot find symbol，所以每条泛型签名用之前都要拿它过一遍。
	tvars map[string]bool
	// classTVars 是类声明上的类型形参，每个成员的作用域从它派生。
	classTVars map[string]bool
	localNames map[string]bool
}

// scopeFor 给一个成员开作用域：static 成员看不见类的类型形参
// （JLS 8.3.1、8.4.4 —— 写出来是 non-static type variable T cannot be
// referenced from a static context），实例成员全盘继承。
func (e *emitter) scopeFor(access uint32) {
	e.tvars = map[string]bool{}
	if access&dex.AccStatic != 0 {
		return
	}
	for k := range e.classTVars {
		e.tvars[k] = true
	}
}

func (e *emitter) w(s string)                { e.sb.WriteString(s) }
func (e *emitter) wf(f string, a ...any)     { fmt.Fprintf(&e.sb, f, a...) }
func (e *emitter) nl()                       { e.sb.WriteByte('\n') }
func (e *emitter) pad()                      { e.sb.WriteString(strings.Repeat("    ", e.ind)) }
func (e *emitter) line(s string)             { e.pad(); e.w(s); e.nl() }
func (e *emitter) linef(f string, a ...any)  { e.pad(); e.wf(f, a...); e.nl() }
func (e *emitter) tname(t Type) string       { return e.imp.Name(t) }
func (e *emitter) open(s string)             { e.line(s); e.ind++ }
func (e *emitter) close(s string)            { e.ind--; e.line(s) }
func (e *emitter) openf(f string, a ...any)  { e.linef(f, a...); e.ind++ }
func (e *emitter) closef(f string, a ...any) { e.ind--; e.linef(f, a...) }

// EmitClass 渲染一个类。
//
// 分两趟：先渲染类体，再拼文件头。import 列表得等正文写完才知道哪些类型真的
// 被写出去了，见 ImportSet.Lines。
func EmitClass(cs *ClassSrc) string {
	pkg := PackageOf(cs.Type.Desc)
	imp := NewImportSet(pkg)
	imp.local = cs.Local
	collectTypes(cs, imp.Add)
	imp.Resolve()

	// shortN 是类名和构造器名，对内部类是带 '$' 的整段：Lcom/A$B; -> A$B。
	// 这里不能只取 '$' 之后的 B —— 那样类声明写成 class B，文件却叫 A$B.java，
	// 而且构造器名对不上类名，javac 直接判「invalid method declaration」。
	e := &emitter{
		imp: imp, self: cs.Type, shortN: ShortName(cs.Type.Java()),
		tvars: map[string]bool{},
	}

	e.emitAnnotations(cs.Annotations)
	e.pad()
	// classHeader 会把类的类型形参登记进 e.tvars，成员的作用域从这里派生
	e.w(classHeader(e, cs))
	e.classTVars = e.tvars
	e.w(" {")
	e.nl()
	e.ind++

	for i := range cs.Fields {
		e.emitField(&cs.Fields[i])
	}
	if len(cs.Fields) > 0 && len(cs.Methods) > 0 {
		e.nl()
	}
	for i := range cs.Methods {
		if i > 0 {
			e.nl()
		}
		e.emitMethod(cs, &cs.Methods[i])
	}

	e.ind--
	e.line("}")

	var h strings.Builder
	if pkg != "" {
		fmt.Fprintf(&h, "package %s;\n\n", pkg)
	}
	if lines := imp.Lines(); len(lines) > 0 {
		for _, l := range lines {
			fmt.Fprintf(&h, "import %s;\n", l)
		}
		h.WriteByte('\n')
	}
	// 源文件名和外部类名一致是常态，写出来纯属重复。混淆过的样本里两者经常
	// 对不上（SourceFile 被改成 "a" 之类），那时候这一行才有信息。
	if cs.SourceFile != "" && cs.SourceFile != outerSimpleName(cs.Type.Desc)+".java" {
		fmt.Fprintf(&h, "/* 源文件: %s */\n", cs.SourceFile)
	}
	for _, w := range cs.Warnings {
		fmt.Fprintf(&h, "/* 警告: %s */\n", w)
	}
	return h.String() + e.sb.String()
}

// outerSimpleName 取最外层类的简名：La2dp/Vol/EditDevice$1; -> EditDevice。
//
// SourceFile 记的是最外层类所在的文件，内部类跟着外部类走，所以比对时要剥掉
// '$' 之后的部分。
func outerSimpleName(desc string) string {
	s := strings.TrimSuffix(strings.TrimPrefix(desc, "L"), ";")
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, '$'); i >= 0 {
		s = s[:i]
	}
	return s
}

// ---------- 泛型签名渲染 ----------

// gtype 把一个泛型类型写成 Java 源码。类名走 ImportSet，和别处一致。
func (e *emitter) gtype(g GenType) string {
	switch g.Kind {
	case GenPrim:
		return e.tname(Type{g.Desc})
	case GenVar:
		return g.Name
	case GenArray:
		return e.gtype(*g.Elem) + "[]"
	case GenWild:
		if g.Op == "" {
			return "?"
		}
		return "? " + g.Op + " " + e.gtype(*g.Elem)
	case GenClass:
		s := e.tname(Type{g.Desc})
		if len(g.Args) == 0 {
			return s
		}
		parts := make([]string, len(g.Args))
		for i, a := range g.Args {
			parts[i] = e.gtype(a)
		}
		return s + "<" + strings.Join(parts, ", ") + ">"
	}
	return "Object"
}

// gparams 写类型形参列表 `<T, K extends Comparable<K>>`，并把形参名登记进作用域。
//
// 登记是副作用，但顺序上非这样不可：形参的上界里就能引用别的形参
// （`<T extends Comparable<T>>`），而形参对整个声明都可见。
func (e *emitter) gparams(ps []TypeParam) string {
	if len(ps) == 0 {
		return ""
	}
	for _, p := range ps {
		e.tvars[p.Name] = true
	}
	parts := make([]string, len(ps))
	for i, p := range ps {
		s := p.Name
		bs := p.Bounds
		// 唯一上界是 Object 时不写：那是隐含的，签名里必须写全，源码里写出来
		// 只是噪声。多上界里的 Object 不能丢 —— `T extends Object & Serializable`
		// 擦除成 Object，去掉就擦成 Serializable，语义变了。
		if len(bs) == 1 && bs[0].Kind == GenClass &&
			bs[0].Desc == "Ljava/lang/Object;" && len(bs[0].Args) == 0 {
			bs = nil
		}
		for j, b := range bs {
			if j == 0 {
				s += " extends "
			} else {
				s += " & "
			}
			s += e.gtype(b)
		}
		parts[i] = s
	}
	return "<" + strings.Join(parts, ", ") + ">"
}

// gok 判断一条泛型类型能不能用在**声明位置**（字段类型、返回类型、父类、接口）。
//
// 三道关：
//   - 类型变量没声明就是 cannot find symbol。DEX 里类签名和成员签名是彼此独立的
//     注解，少一条、或者被人手工删掉一条，都会剩下孤儿 T。
//   - 擦除后必须还原成字节码里那个类型。签名是可以随便写的元数据，对不上的时候
//     字节码才是事实，硬按签名输出就是在产物里编造类型。
//   - 擦除结果必须算得出来，也就是顶层不能是类型变量。`E[] mElements` 和
//     `E get(int)` 读着好看，可方法体是擦除视角的 —— 里面是 new Object[8] 和
//     return this.mElements[i]，javac 立刻报 Object cannot be converted to E。
//     方法体要跟着泛型走得先有泛型感知的类型传播，那是另一件事；在那之前，
//     声明位置退回擦除类型才自洽。
func (e *emitter) gok(g GenType, want Type) bool {
	return e.gokParam(g, want) && eraseGen(g) != ""
}

// gokParam 是用在**形参和 throws** 上的宽松版：顶层类型变量也放行。
//
// 形参不同于字段和返回值：方法体只会把 T 当 Object 用（那是它的擦除上界），
// 传给别人、存进数组、强转成具体类型全都合法。写成 T 不会让方法体编译不过，
// 却能把「这个参数和返回值是同一个类型」这条信息带回来。
func (e *emitter) gokParam(g GenType, want Type) bool {
	used := map[string]bool{}
	g.TypeVars(used)
	for n := range used {
		if !e.tvars[n] {
			return false
		}
	}
	er := eraseGen(g)
	return er == "" || er == want.Desc
}

// eraseGen 把泛型类型擦回描述符，用来和字节码里的类型对账。
// 擦不出确定结果时返回空串，调用方据此跳过对账。
func eraseGen(g GenType) string {
	switch g.Kind {
	case GenPrim, GenClass:
		// 类的擦除就是它自己，实参一律丢掉
		return g.Desc
	case GenArray:
		el := eraseGen(*g.Elem)
		if el == "" {
			return ""
		}
		return "[" + el
	}
	// 类型变量擦成它的第一个上界，而上界在声明那边，这里拿不到。
	// 通配符不会出现在顶层。两者都放弃对账。
	return ""
}

func classHeader(e *emitter, cs *ClassSrc) string {
	var b strings.Builder
	b.WriteString(modifiers(cs.Access, modClass))
	switch {
	case cs.Access&dex.AccAnnotation != 0:
		b.WriteString("@interface ")
	case cs.Access&dex.AccInterface != 0:
		b.WriteString("interface ")
	case cs.Access&dex.AccEnum != 0:
		b.WriteString("enum ")
	default:
		b.WriteString("class ")
	}
	b.WriteString(e.shortN)

	// 注解类型到此为止，不写继承子句。ACC_ANNOTATION 的类在 DEX 里必然带着
	// interfaces = [Ljava/lang/annotation/Annotation;]，那是 JVM 层的隐式实现，
	// 源码里写不出来 —— JLS 9.6 的 AnnotationTypeDeclaration 压根没有 extends
	// 这一节，javac 见到就报 "'{' expected"，整个类作废。
	if cs.Access&dex.AccAnnotation != 0 {
		return b.String()
	}

	// 类型形参得先写、先登记，下面 super 和接口里的 T 才在作用域内。
	// 枚举没有类型形参，签名里也不会有。
	gen := cs.Generic
	if gen != nil && cs.Access&dex.AccEnum == 0 {
		b.WriteString(e.gparams(gen.Params))
	}

	if cs.Super.Desc != "" && cs.Super.Desc != "Ljava/lang/Object;" &&
		cs.Access&dex.AccInterface == 0 && cs.Access&dex.AccEnum == 0 {
		sup := e.tname(cs.Super)
		if gen != nil && e.gok(gen.Super, cs.Super) {
			sup = e.gtype(gen.Super)
		}
		b.WriteString(" extends " + sup)
	}
	if len(cs.Interfaces) > 0 {
		kw := " implements "
		if cs.Access&dex.AccInterface != 0 {
			kw = " extends "
		}
		b.WriteString(kw)
		for i, t := range cs.Interfaces {
			if i > 0 {
				b.WriteString(", ")
			}
			// 签名里的接口和 class_def 里的按位置对应；对不上就按位置退回擦除类型，
			// 不整条作废 —— 一个接口没对上不影响别的。
			if gen != nil && i < len(gen.Ifaces) && e.gok(gen.Ifaces[i], t) {
				b.WriteString(e.gtype(gen.Ifaces[i]))
			} else {
				b.WriteString(e.tname(t))
			}
		}
	}
	return b.String()
}

type modKind int

const (
	modClass modKind = iota
	modField
	modMethod
)

func modifiers(a uint32, k modKind) string {
	var out []string
	switch {
	case a&dex.AccPublic != 0:
		out = append(out, "public")
	case a&dex.AccPrivate != 0:
		out = append(out, "private")
	case a&dex.AccProtected != 0:
		out = append(out, "protected")
	}
	if a&dex.AccStatic != 0 {
		out = append(out, "static")
	}
	if a&dex.AccFinal != 0 {
		out = append(out, "final")
	}
	if k == modMethod {
		if a&dex.AccSynchronized != 0 {
			out = append(out, "synchronized")
		}
		if a&dex.AccNative != 0 {
			out = append(out, "native")
		}
		if a&dex.AccStrict != 0 {
			out = append(out, "strictfp")
		}
	}
	if k == modField {
		if a&dex.AccVolatile != 0 {
			out = append(out, "volatile")
		}
		if a&dex.AccTransient != 0 {
			out = append(out, "transient")
		}
	}
	if a&dex.AccAbstract != 0 && k != modField {
		out = append(out, "abstract")
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, " ") + " "
}

// emitAnnotations 每行写一条注解。
//
// 注解一律单独占行，不跟声明挤在一起 —— @RestrictTo 这种带参数的能有半行长，
// 挤上去比声明本身还显眼。synthetic 那类标记才是跟着声明走的，它们不是注解。
func (e *emitter) emitAnnotations(anns []AnnotationSrc) {
	for _, a := range anns {
		e.line(e.annText(a))
	}
}

func (e *emitter) annText(a AnnotationSrc) string {
	s := "@" + e.tname(a.T)
	switch {
	case len(a.Elems) == 0:
		return s
	case len(a.Elems) == 1 && a.Elems[0].Name == "value":
		// @Foo(x) —— 单个名为 value 的元素在 Java 里可以省掉键名，
		// 这也是源码里本来的写法。
		return s + "(" + e.annValue(a.Elems[0].Val) + ")"
	}
	parts := make([]string, 0, len(a.Elems))
	for _, el := range a.Elems {
		parts = append(parts, el.Name+" = "+e.annValue(el.Val))
	}
	return s + "(" + strings.Join(parts, ", ") + ")"
}

// annValue 渲染一个注解元素的值。
//
// 与普通表达式只差数组一处：注解里的数组值写成 {a, b}，没有 new T[] 前缀
// （JLS 9.7.1 ElementValueArrayInitializer）。而且这里也根本拿不到元素类型
// —— 它在注解**定义**那个类里，不在 encoded_annotation 里 —— 通用渲染只能
// 打成 new Object[]{...}，既不是源码原貌，语法上也不成立。
func (e *emitter) annValue(v Expr) string {
	ai, ok := v.(*ArrayInitExpr)
	if !ok {
		return e.expr(v, precAssign, false)
	}
	parts := make([]string, 0, len(ai.Elems))
	for _, el := range ai.Elems {
		parts = append(parts, e.annValue(el))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func (e *emitter) emitField(f *FieldSrc) {
	e.emitAnnotations(f.Annotations)
	e.pad()
	// synthetic 是有信息的（这东西是编译器生成的，不在原始源码里），
	// 但不值得为它单独占一行——一个类里 23 个 access$NNN 就是 23 行。
	if f.Access&dex.AccSynthetic != 0 {
		e.w("/* synthetic */ ")
	}
	e.w(modifiers(f.Access, modField))
	e.scopeFor(f.Access)
	if f.Generic != nil && e.gok(*f.Generic, f.T) {
		e.w(e.gtype(*f.Generic))
	} else {
		e.w(e.tname(f.T))
	}
	e.w(" ")
	e.w(f.Name)
	if f.Init != nil {
		e.w(" = ")
		e.w(e.expr(f.Init, precAssign, false))
	}
	e.w(";")
	e.nl()
}

// emitMethod 写一个方法。桥接方法整个转成注释，其余照常。
func (e *emitter) emitMethod(cs *ClassSrc, m *MethodSrc) {
	// 桥接方法是编译器为泛型协变生成的转发桩，源码里没有这个方法。它和被它
	// 转发的那个真方法擦除相同 —— 只要类实现的接口带上了类型实参，javac 就报
	//   name clash: compare(Object,Object) 和 compare(T,T) 擦除相同，谁也没覆盖谁
	// 把整个类顶回来（JLS 8.4.2 禁止源码里出现这种重载）。类按 raw 写时它侥幸
	// 合法，那只是因为泛型信息还没还原出来。
	//
	// 注释掉而不是删掉：桥接方法体是「这个方法覆盖了父类/接口的哪个方法」的
	// 直接证据，读代码时有用。语法上它不存在，信息上一条不少。
	if m.Access&dex.AccBridge != 0 && m.Access&dex.AccSynthetic != 0 {
		sub := &emitter{
			imp: e.imp, self: e.self, shortN: e.shortN,
			tvars: e.tvars, classTVars: e.classTVars,
		}
		sub.emitMethodDecl(cs, m)
		for _, l := range strings.Split(strings.TrimRight(sub.sb.String(), "\n"), "\n") {
			e.line(strings.TrimRight("// "+l, " "))
		}
		return
	}
	e.emitMethodDecl(cs, m)
}

func (e *emitter) emitMethodDecl(cs *ClassSrc, m *MethodSrc) {
	previousNames := e.localNames
	e.localNames = map[string]bool{}
	defer func() { e.localNames = previousNames }()
	for i := range m.Sig.Params {
		e.localNames[e.paramName(m, i)] = true
	}
	for _, v := range collectVars(&m.Body) {
		e.localNames[e.rawExpr(v)] = true
	}
	for _, w := range m.Warnings {
		e.linef("/* %s */", w)
	}
	e.emitAnnotations(m.Annotations)
	// 和字段同理：这两个标记跟声明放同一行，不单独占行。
	var tag string
	if m.Access&dex.AccSynthetic != 0 {
		tag += "/* synthetic */ "
	}
	if m.Access&dex.AccBridge != 0 && m.Access&dex.AccVolatile == 0 {
		tag += "/* bridge */ "
	}

	// static {} 与构造器有特殊写法
	if m.Name == "<clinit>" {
		if m.Body == nil {
			e.line(tag + "static { /* 无方法体 */ }")
			return
		}
		e.open(tag + "static {")
		e.stmts(m.Body)
		e.close("}")
		return
	}

	e.pad()
	e.w(tag)
	e.w(modifiers(m.Access&^dex.AccConstructor, modMethod))

	e.scopeFor(m.Access)
	gen := m.Generic
	// 参数个数对不上就整条签名不用。DEX 里的形参表可能比源码多出几个：内部类
	// 构造器的 this$0、枚举构造器的 name/ordinal 都是编译器塞进去的，泛型签名
	// 只描述源码里写出来的那几个。按位置硬套会把类型安到错的参数头上。
	if gen != nil && len(gen.Args) != len(m.Sig.Params) {
		gen = nil
	}
	var gp string
	if gen != nil {
		// 先登记方法自己的类型形参，下面的返回类型、参数、throws 才认得它们
		gp = e.gparams(gen.Params)
		if gp != "" {
			gp += " "
		}
	}

	if m.Name == "<init>" {
		e.w(gp)
		e.w(e.shortN)
	} else {
		e.w(gp)
		if gen != nil && e.gok(gen.Ret, m.Sig.Ret) {
			e.w(e.gtype(gen.Ret))
		} else {
			e.w(e.tname(m.Sig.Ret))
		}
		e.w(" ")
		e.w(m.Name)
	}
	e.w("(")
	for i, pt := range m.Sig.Params {
		if i > 0 {
			e.w(", ")
		}
		tn := e.tname(pt)
		if gen != nil && e.gokParam(gen.Args[i], pt) {
			tn = e.gtype(gen.Args[i])
		}
		// 最后一个参数是数组且方法带 varargs 标志时写成 ...
		if i == len(m.Sig.Params)-1 && m.Access&dex.AccVarargs != 0 && strings.HasSuffix(tn, "[]") {
			tn = strings.TrimSuffix(tn, "[]") + "..."
		}
		e.w(tn)
		e.w(" ")
		e.w(e.paramName(m, i))
	}
	e.w(")")
	if len(m.Throws) > 0 {
		e.w(" throws ")
		for i, t := range m.Throws {
			if i > 0 {
				e.w(", ")
			}
			// throws 列表和签名里的按位置对应，对不上就这一个退回擦除类型
			if gen != nil && i < len(gen.Throws) && e.gokParam(gen.Throws[i], t) {
				e.w(e.gtype(gen.Throws[i]))
			} else {
				e.w(e.tname(t))
			}
		}
	}
	if m.Body == nil {
		if len(m.Fallback) > 0 {
			e.w(" {")
			e.nl()
			e.ind++
			for _, l := range m.Fallback {
				e.linef("// %s", l)
			}
			e.line("throw new UnsupportedOperationException(\"反编译失败，见上方反汇编\");")
			e.ind--
			e.line("}")
			return
		}
		if m.Default != nil {
			// 默认值走注解那套渲染：它的语法和注解元素值是同一套，数组同样写
			// 成 {a, b}。
			e.w(" default " + e.annValue(m.Default))
			e.w(";")
			e.nl()
			return
		}
		// 第三条兜底入口：方法该有方法体，却连 code_item 都没读出来，
		// 于是连一条可反汇编的指令都拿不到（畸形 DEX 里 code_off 指向文件外
		// 是最便宜的一招）。
		//
		// 此时只写个分号就是 abstract 方法的语法 —— 放进一个非 abstract 的类里
		// javac 报 missing method body, or declare abstract，一个读不出来的方法
		// 连累整个类编译不过。原因已经由上面的 Warnings 注释说明，这里补一个
		// 合法的空壳把语法圆上。
		if m.Access&(dex.AccAbstract|dex.AccNative) == 0 {
			e.w(" {")
			e.nl()
			e.ind++
			e.line("throw new UnsupportedOperationException(\"方法体读取失败，见上方说明\");")
			e.ind--
			e.line("}")
			return
		}
		e.w(";")
		e.nl()
		return
	}
	e.w(" {")
	e.nl()
	e.ind++
	e.stmts(m.Body)
	e.ind--
	e.line("}")
}

func (e *emitter) paramName(m *MethodSrc, i int) string {
	if i < len(m.ParamVars) && m.ParamVars[i] != nil && m.ParamVars[i].Name != "" {
		return m.ParamVars[i].Name
	}
	return fmt.Sprintf("p%d", i)
}

// ---------- 语句 ----------

func (e *emitter) stmts(b Block) {
	for _, st := range b {
		e.stmt(st)
	}
}

func (e *emitter) stmt(st Stmt) {
	switch n := st.(type) {
	case *AssignStmt:
		e.pad()
		if n.Decl {
			if v, ok := n.LHS.(*Var); ok {
				e.w(e.tname(v.T))
				e.w(" ")
			}
		}
		e.w(e.expr(n.LHS, precAssign, false))
		if n.Op != "" {
			if lit, ok := n.RHS.(*IntLit); ok && (lit.Val == 1 || lit.Val == -1) &&
				(n.Op == "+" || n.Op == "-") && exprType(n.LHS).IsIntLike() {
				// i = i + 1 -> i++，i = i + -1 -> i--
				//
				// 步长写成 -1 是编译器的常态：倒着数的循环在字节码里是
				// add-int/lit8 v, v, #-1，收不掉就会打出 `i += -1`。
				op := n.Op
				if lit.Val == -1 {
					// 负步长把方向翻过来：+(-1) 是减，-(-1) 是加。
					if op == "+" {
						op = "-"
					} else {
						op = "+"
					}
				}
				e.w(op + op + ";")
				e.nl()
				return
			}
			e.w(" " + n.Op + "= ")
		} else {
			e.w(" = ")
		}
		e.w(e.expr(n.RHS, precAssign, false))
		e.w(";")
		e.nl()

	case *DeclStmt:
		e.pad()
		e.w(e.tname(n.V.T))
		e.w(" ")
		e.w(n.V.Name)
		if n.Init != nil {
			e.w(" = " + e.expr(n.Init, precAssign, false))
		}
		e.w(";")
		e.nl()

	case *ExprStmt:
		e.linef("%s;", e.expr(n.X, precAssign, false))

	case *ReturnStmt:
		if n.X == nil {
			e.line("return;")
		} else {
			e.linef("return %s;", e.expr(n.X, precAssign, false))
		}

	case *ThrowStmt:
		e.linef("throw %s;", e.expr(n.X, precAssign, false))

	case *IfStmt:
		e.openf("if (%s) {", e.expr(n.Cond, precAssign, false))
		e.stmts(n.Then)
		if len(n.Else) > 0 {
			// else if 链不额外缩进
			if len(n.Else) == 1 {
				if inner, ok := n.Else[0].(*IfStmt); ok {
					e.ind--
					e.pad()
					e.wf("} else if (%s) {", e.expr(inner.Cond, precAssign, false))
					e.nl()
					e.ind++
					e.stmts(inner.Then)
					if len(inner.Else) > 0 {
						e.close("} else {")
						e.ind++
						e.stmts(inner.Else)
					}
					e.close("}")
					return
				}
			}
			e.close("} else {")
			e.ind++
			e.stmts(n.Else)
		}
		e.close("}")

	case *LoopStmt:
		label := ""
		if n.Label != "" {
			label = n.Label + ": "
		}
		switch n.Kind {
		case LoopWhile:
			e.openf("%swhile (%s) {", label, e.expr(n.Cond, precAssign, false))
			e.stmts(n.Body)
			e.close("}")
		case LoopDoWhile:
			e.openf("%sdo {", label)
			e.stmts(n.Body)
			e.closef("} while (%s);", e.expr(n.Cond, precAssign, false))
		case LoopFor:
			init := e.forClause(n.Init)
			post := e.forClause(n.Post)
			cond := ""
			if n.Cond != nil {
				cond = e.expr(n.Cond, precAssign, false)
			}
			e.openf("%sfor (%s; %s; %s) {", label, init, cond, post)
			e.stmts(n.Body)
			e.close("}")
		default:
			e.openf("%swhile (true) {", label)
			e.stmts(n.Body)
			e.close("}")
		}

	case *SwitchStmt:
		label := ""
		if n.Label != "" {
			label = n.Label + ": "
		}
		e.openf("%sswitch (%s) {", label, e.expr(n.X, precAssign, false))
		for _, c := range n.Cases {
			for _, k := range c.Keys {
				e.linef("case %d:", k)
			}
			if c.Default {
				e.line("default:")
			}
			e.ind++
			e.stmts(c.Body)
			if c.FallThrough {
				e.line("// fall through")
			}
			e.ind--
		}
		if n.HasDef && len(n.Default) > 0 {
			e.line("default:")
			e.ind++
			e.stmts(n.Default)
			e.ind--
		}
		e.close("}")

	case *BreakStmt:
		if n.Label != "" {
			e.linef("break %s;", n.Label)
		} else {
			e.line("break;")
		}

	case *ContinueStmt:
		if n.Label != "" {
			e.linef("continue %s;", n.Label)
		} else {
			e.line("continue;")
		}

	case *TryStmt:
		e.open("try {")
		e.stmts(n.Body)
		for _, c := range n.Catches {
			e.ind--
			e.pad()
			e.w("} catch (")
			e.w(e.catchTypes(c))
			e.w(" ")
			e.w(e.catchVarName(c))
			e.w(") {")
			e.nl()
			e.ind++
			e.stmts(c.Body)
		}
		e.close("}")

	case *SyncStmt:
		e.openf("synchronized (%s) {", e.expr(n.X, precAssign, false))
		e.stmts(n.Body)
		e.close("}")

	case *LabeledStmt:
		if n.Label == "" {
			e.stmts(n.Body)
			return
		}
		if len(n.Body) == 0 {
			// 空的落脚点：只是给上面某句 goto 一个能对上的标签。
			// 写成 `L: {}` 要占两行还带一对空大括号，带标签的空语句更干净。
			e.linef("%s: ;", n.Label)
			return
		}
		e.openf("%s: {", n.Label)
		e.stmts(n.Body)
		e.close("}")

	case *CommentStmt:
		e.linef("// %s", n.Text)

	case *GotoStmt:
		// 不说「目标在下方」：跳转可以往回跳，目标也不一定在兜底段里。
		// 同名标签一定存在于本方法内某处，这条由 TestLabelCoherence 守着。
		e.linef("// goto %s  （无法结构化的跳转，目标是同方法内的标签 %s）",
			blockLabel(n.Target), blockLabel(n.Target))

	case *monitorStmt:
		if n.Enter {
			e.linef("// monitor-enter %s  （未能配对成 synchronized）", e.expr(n.X, precPrimary, false))
		} else {
			e.linef("// monitor-exit %s", e.expr(n.X, precPrimary, false))
		}

	default:
		e.linef("// 未知语句 %T", st)
	}
}

func (e *emitter) catchTypes(c Catch) string {
	if c.All && len(c.Types) == 1 {
		return e.tname(TThrow)
	}
	var parts []string
	for _, t := range c.Types {
		parts = append(parts, e.tname(t))
	}
	if len(parts) == 0 {
		return e.tname(TThrow)
	}
	return strings.Join(parts, " | ")
}

func (e *emitter) catchVarName(c Catch) string {
	if c.V != nil && c.V.Name != "" {
		return c.V.Name
	}
	return "e"
}

// inlineStmt 把一条简单语句渲染成单行（供 for 的 init / post 使用）。
func (e *emitter) inlineStmt(st Stmt) string {
	sub := &emitter{imp: e.imp, self: e.self, shortN: e.shortN, localNames: e.localNames}
	sub.stmt(st)
	return strings.TrimSpace(sub.sb.String())
}

// forClause 渲染 for 头部的 init 或 post 子句。
//
// 正常只有一条语句。多条时用逗号连起来 —— Java 的 for 头部本来就收逗号列表，
// 而这两个块会跟着语句树一起过 cleanup（见 childBlocks），没理由假定
// 改写之后还是恰好一条。
func (e *emitter) forClause(b Block) string {
	parts := make([]string, 0, len(b))
	for _, st := range b {
		s := strings.TrimSuffix(strings.TrimSpace(e.inlineStmt(st)), ";")
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

// ---------- 表达式 ----------

// ExprString 把单个表达式渲染成 Java 源码片段，脱离所在类的上下文。
//
// 正式输出走的是带 ImportSet 的 emitter，这里给的是不依赖上下文的独立渲染：
// 类型一律用全限定名，也不会往 import 表里登记。诊断信息、测试失败消息、
// 报错里需要引用某个表达式时用它，比自己拼字符串准确。
func ExprString(x Expr) string {
	e := &emitter{imp: NewImportSet("")}
	return e.expr(x, 0, false)
}

// expr 渲染表达式。parentPrec 是父节点优先级，rightSide 表示位于左结合运算符右侧。
func (e *emitter) expr(x Expr, parentPrec int, rightSide bool) string {
	if x == nil {
		return "/* nil */null"
	}
	s := e.rawExpr(x)
	p := x.Prec()
	if p < parentPrec || (p == parentPrec && rightSide) {
		return "(" + s + ")"
	}
	return s
}

func (e *emitter) rawExpr(x Expr) string {
	switch n := x.(type) {
	case *Var:
		if n.Name != "" {
			return n.Name
		}
		if n.Reg >= 0 {
			return fmt.Sprintf("v%d_%d", n.Reg, n.Ver)
		}
		return fmt.Sprintf("t%d", n.Ver)

	case *IntLit:
		return e.intLit(n)

	case *StrLit:
		return quoteJavaString(n.Val)

	case *ClassLit:
		return e.tname(n.Of) + ".class"

	case *NullLit:
		return "null"

	case *BinExpr:
		p := n.Prec()
		return e.expr(n.X, p, false) + " " + n.Op + " " + e.expr(n.Y, p, true)

	case *UnExpr:
		inner := e.expr(n.X, precUnary, false)
		// - -1 / --x 会被解析成别的东西，遇到就加括号
		if n.Op == "-" && (strings.HasPrefix(inner, "-") || strings.HasPrefix(inner, "(-")) {
			inner = "(" + inner + ")"
		}
		return n.Op + inner

	case *CastExpr:
		return "(" + e.tname(n.To) + ") " + e.expr(n.X, precCast, false)

	case *InstanceOfExpr:
		return e.expr(n.X, precRel, false) + " instanceof " + e.tname(n.Of)

	case *CmpExpr:
		if n.Float {
			return e.rawExpr(floatCmpExpr(n))
		}
		return fmt.Sprintf("Long.compare(%s, %s)",
			e.expr(n.X, precAssign, false), e.expr(n.Y, precAssign, false))

	case *FieldExpr:
		if n.Obj == nil {
			if n.Owner.Desc == e.self.Desc && !e.localNames[n.Name] {
				return n.Name
			}
			return e.tname(n.Owner) + "." + n.Name
		}
		if v, ok := n.Obj.(*Var); ok && v.IsThis {
			return "this." + n.Name
		}
		return e.expr(n.Obj, precPrimary, false) + "." + n.Name

	case *ArrayExpr:
		return e.expr(n.Arr, precPrimary, false) + "[" + e.expr(n.Idx, precAssign, false) + "]"

	case *ArrayLenExpr:
		return e.expr(n.Arr, precPrimary, false) + ".length"

	case *NewArrayExpr:
		el, dims := peelArray(n.AT)
		s := "new " + e.tname(el) + "[" + e.expr(n.Size, precAssign, false) + "]"
		return s + strings.Repeat("[]", dims-1)

	case *NewMultiArrayExpr:
		el, dims := peelArray(n.AT)
		var b strings.Builder
		b.WriteString("new " + e.tname(el))
		for _, s := range n.Sizes {
			b.WriteString("[" + e.expr(s, precAssign, false) + "]")
		}
		for i := len(n.Sizes); i < dims; i++ {
			b.WriteString("[]")
		}
		return b.String()

	case *ArrayInitExpr:
		el, dims := peelArray(n.AT)
		var parts []string
		for _, v := range n.Elems {
			parts = append(parts, e.expr(v, precAssign, false))
		}
		return "new " + e.tname(el) + strings.Repeat("[]", dims) +
			"{" + strings.Join(parts, ", ") + "}"

	case *AnnExpr:
		return e.annText(n.Ann)

	case *NewExpr:
		// 没能与构造器配对（通常是异常路径把它们拆开了），标注出来
		return "new " + e.tname(n.Of) + "() /* 构造器调用未配对 */"

	case *NewObjExpr:
		return "new " + e.tname(n.Of) + "(" + e.callArgs(n.Args, n.Sig, n.callInfo) + ")"

	case *InvokeExpr:
		return e.invoke(n)

	case *TernaryExpr:
		return e.expr(n.C, precTernary+1, false) + " ? " +
			e.expr(n.A, precTernary, false) + " : " + e.expr(n.B, precTernary, false)

	case *PhiExpr:
		var parts []string
		for _, a := range n.Args {
			if a == nil {
				parts = append(parts, "?")
				continue
			}
			parts = append(parts, a.Name)
		}
		return "/* phi(" + strings.Join(parts, ", ") + ") */"

	case *MethodHandleLit:
		return n.Text

	case *MethodTypeLit:
		return n.Text

	case *RawExpr:
		return n.Text
	}
	return fmt.Sprintf("/* 未知表达式 %T */null", x)
}

func (e *emitter) args(xs []Expr) string {
	parts := make([]string, len(xs))
	for i, a := range xs {
		parts[i] = e.expr(a, precAssign, false)
	}
	return strings.Join(parts, ", ")
}

func (e *emitter) invoke(n *InvokeExpr) string {
	if n.Kind == InvokePolymorphic {
		// Java 用实参表达式的静态类型构造调用点描述符；null、窄整数和
		// 引用子类型都需要显式强转，才能与 DEX proto 保持一致。
		call := *n
		call.Kind = InvokeVirtual
		call.Args = append([]Expr(nil), n.Args...)
		for i, pt := range n.Sig.Params {
			if i < len(call.Args) {
				call.Args[i] = &CastExpr{To: pt, X: call.Args[i]}
			}
		}
		text := e.invoke(&call)
		if !n.Sig.Ret.IsVoid() {
			// 显式返回强转决定 invoke[Exact] 的调用点返回描述符。
			return "(" + e.tname(n.Sig.Ret) + ") " + text
		}
		return text
	}
	args := e.callArgs(n.Args, n.Sig, n.callInfo)
	switch n.Kind {
	case InvokeStatic:
		owner := e.tname(n.Owner)
		if n.Owner.Desc == e.self.Desc {
			return n.Name + "(" + args + ")"
		}
		return owner + "." + n.Name + "(" + args + ")"
	case InvokeSuper:
		if n.Name == "<init>" {
			return "super(" + args + ")"
		}
		return "super." + n.Name + "(" + args + ")"
	case InvokeCustom:
		return fmt.Sprintf("/* invoke-custom */ %s(%s)", n.Name, e.args(n.Args))
	}
	if n.Recv == nil {
		return n.Name + "(" + args + ")"
	}
	if n.Name == "<init>" {
		// direct 调用构造器且没被折叠成 new：多半是 this(...) 或 super(...)
		if v, ok := n.Recv.(*Var); ok && v.IsThis {
			if n.Owner.Desc == e.self.Desc {
				return "this(" + args + ")"
			}
			return "super(" + args + ")"
		}
		return e.expr(n.Recv, precPrimary, false) + ".<init>(" + args + ")"
	}
	recv := e.expr(n.Recv, precPrimary, false)
	if v, ok := n.Recv.(*Var); ok && v.IsThis {
		return n.Name + "(" + args + ")"
	}
	return recv + "." + n.Name + "(" + args + ")"
}

func peelArray(t Type) (Type, int) {
	d := t.Desc
	dims := 0
	for strings.HasPrefix(d, "[") {
		dims++
		d = d[1:]
	}
	if dims == 0 {
		return t, 1
	}
	return Type{d}, dims
}

// ---------- 字面量 ----------

func (e *emitter) intLit(l *IntLit) string {
	switch l.T.Desc {
	case "Z":
		if l.Val != 0 {
			return "true"
		}
		return "false"
	case "C":
		return quoteJavaChar(rune(uint16(l.Val)))
	case "B":
		return strconv.FormatInt(int64(int8(l.Val)), 10)
	case "S":
		return strconv.FormatInt(int64(int16(l.Val)), 10)
	case "J":
		if l.Hex {
			return hexLit(uint64(l.Val), 16) + "L"
		}
		return strconv.FormatInt(l.Val, 10) + "L"
	case "F":
		bits := uint32(l.Val)
		if bits&0x7f800000 == 0x7f800000 && bits&0x007fffff != 0 && bits != 0x7fc00000 {
			return "Float.intBitsToFloat(" + hexLit(uint64(bits), 8) + ")"
		}
		return floatLit(float64(math.Float32frombits(uint32(l.Val))), true)
	case "D":
		bits := uint64(l.Val)
		if bits&0x7ff0000000000000 == 0x7ff0000000000000 && bits&0x000fffffffffffff != 0 && bits != 0x7ff8000000000000 {
			return "Double.longBitsToDouble(" + hexLit(bits, 16) + "L)"
		}
		return floatLit(math.Float64frombits(uint64(l.Val)), false)
	}
	if l.T.IsRef() {
		if l.Val == 0 {
			return "null"
		}
	}
	if l.Wide {
		if l.Hex {
			return hexLit(uint64(l.Val), 16) + "L"
		}
		return strconv.FormatInt(l.Val, 10) + "L"
	}
	if l.Hex {
		return hexLit(uint64(uint32(l.Val)), 8)
	}
	return strconv.FormatInt(int64(int32(l.Val)), 10)
}

func hexLit(v uint64, width int) string {
	s := strconv.FormatUint(v, 16)
	if len(s) < width {
		// 不补零，保持简洁；宽度参数只用于区分 int/long
		_ = width
	}
	return "0x" + s
}

func floatLit(v float64, isF bool) string {
	suffix := ""
	prefix := "Double"
	bits := 64
	if isF {
		suffix = "f"
		prefix = "Float"
		bits = 32
	}
	switch {
	case math.IsNaN(v):
		return prefix + ".NaN"
	case math.IsInf(v, 1):
		return prefix + ".POSITIVE_INFINITY"
	case math.IsInf(v, -1):
		return prefix + ".NEGATIVE_INFINITY"
	}
	s := strconv.FormatFloat(v, 'g', -1, bits)
	// Java 里 1 不是浮点字面量，必须写成 1.0
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	// Go 用 e+07，Java 接受 E7 也接受 e+07，保持原样即可
	return s + suffix
}

// quoteJavaString 按 Java 字符串字面量规则转义。
func quoteJavaString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for len(s) > 0 {
		r, n := dex.DecodeStringRune(s)
		s = s[n:]
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\t':
			b.WriteString("\\t")
		case '\b':
			b.WriteString("\\b")
		case '\f':
			b.WriteString("\\f")
		default:
			b.WriteString(escapeRune(r))
		}
	}
	b.WriteByte('"')
	return b.String()
}

func quoteJavaChar(r rune) string {
	switch r {
	case '\'':
		return "'\\''"
	case '\\':
		return "'\\\\'"
	case '\n':
		return "'\\n'"
	case '\r':
		return "'\\r'"
	case '\t':
		return "'\\t'"
	case '\b':
		return "'\\b'"
	case '\f':
		return "'\\f'"
	}
	return "'" + escapeRune(r) + "'"
}

// escapeRune 保留可打印字符（含中日韩），只转义控制字符与非法码点。
// 混淆过的 APK 里中文字符串很常见，全转成 \uXXXX 会让输出彻底不可读。
func escapeRune(r rune) string {
	if r < 0x20 || r == 0x7f {
		return fmt.Sprintf("\\u%04x", r)
	}
	if r < 0x80 {
		return string(r)
	}
	if unicode.IsPrint(r) {
		return string(r)
	}
	if r > 0xFFFF {
		// Java 源码里补充平面字符要写成代理对
		r -= 0x10000
		return fmt.Sprintf("\\u%04x\\u%04x", 0xD800+(r>>10), 0xDC00+(r&0x3FF))
	}
	return fmt.Sprintf("\\u%04x", r)
}

// ---------- 类型收集 ----------

func collectTypes(cs *ClassSrc, add func(Type)) {
	add(cs.Type)
	add(cs.Super)
	for _, t := range cs.Interfaces {
		add(t)
	}
	collectAnnTypes(cs.Annotations, add)
	if g := cs.Generic; g != nil {
		collectTypeParams(g.Params, add)
		collectGenType(g.Super, add)
		for _, t := range g.Ifaces {
			collectGenType(t, add)
		}
	}
	for _, f := range cs.Fields {
		add(f.T)
		collectAnnTypes(f.Annotations, add)
		if f.Generic != nil {
			collectGenType(*f.Generic, add)
		}
		if f.Init != nil {
			collectExprTypes(f.Init, add)
		}
	}
	for i := range cs.Methods {
		m := &cs.Methods[i]
		add(m.Sig.Ret)
		for _, p := range m.Sig.Params {
			add(p)
		}
		for _, t := range m.Throws {
			add(t)
		}
		collectAnnTypes(m.Annotations, add)
		if g := m.Generic; g != nil {
			collectTypeParams(g.Params, add)
			collectGenType(g.Ret, add)
			for _, a := range g.Args {
				collectGenType(a, add)
			}
			for _, tt := range g.Throws {
				collectGenType(tt, add)
			}
		}
		if m.Default != nil {
			collectExprTypes(m.Default, add)
		}
		collectBlockTypes(m.Body, add)
	}
}

// collectGenType 把泛型签名里出现的类都登记进 import。
//
// 登记的是「可能用到」而不是「一定会用到」—— gok 到渲染时才判断每条签名能不能用，
// 而 ImportSet 只把真写进输出的类列进 import，多收无害。
func collectGenType(g GenType, add func(Type)) {
	switch g.Kind {
	case GenPrim, GenClass:
		add(Type{g.Desc})
		for _, a := range g.Args {
			collectGenType(a, add)
		}
	case GenArray, GenWild:
		if g.Elem != nil {
			collectGenType(*g.Elem, add)
		}
	}
}

func collectTypeParams(ps []TypeParam, add func(Type)) {
	for _, p := range ps {
		for _, b := range p.Bounds {
			collectGenType(b, add)
		}
	}
}

func collectAnnTypes(anns []AnnotationSrc, add func(Type)) {
	for _, a := range anns {
		add(a.T)
		for _, el := range a.Elems {
			collectExprTypes(el.Val, add)
		}
	}
}

func collectBlockTypes(b Block, add func(Type)) {
	for _, st := range b {
		for _, slot := range allExprSlots(st) {
			collectExprTypes(*slot, add)
		}
		switch n := st.(type) {
		case *AssignStmt:
			if v, ok := n.LHS.(*Var); ok {
				add(v.T)
			}
		case *DeclStmt:
			add(n.V.T)
		case *TryStmt:
			for _, c := range n.Catches {
				for _, t := range c.Types {
					add(t)
				}
				if c.V != nil {
					add(c.V.T)
				}
			}
		}
		for _, cb := range childBlocks(st) {
			collectBlockTypes(*cb, add)
		}
	}
}

func collectExprTypes(x Expr, add func(Type)) {
	walkExpr(x, func(n Expr) bool {
		switch v := n.(type) {
		case *Var:
			add(v.T)
		case *CastExpr:
			add(v.To)
		case *InstanceOfExpr:
			add(v.Of)
		case *ClassLit:
			add(v.Of)
		case *FieldExpr:
			add(v.Owner)
			add(v.FT)
		case *NewExpr:
			add(v.Of)
		case *NewObjExpr:
			add(v.Of)
			for _, pt := range v.Sig.Params {
				add(pt)
			}
		case *NewArrayExpr:
			add(v.AT)
		case *NewMultiArrayExpr:
			add(v.AT)
		case *ArrayInitExpr:
			add(v.AT)
		case *InvokeExpr:
			add(v.Owner)
			add(v.Sig.Ret)
			for _, pt := range v.Sig.Params {
				add(pt)
			}
		case *AnnExpr:
			// 元素值由 walkExpr 自己下降进去，这里只补注解类型本身
			add(v.Ann.T)
		}
		return true
	})
}
