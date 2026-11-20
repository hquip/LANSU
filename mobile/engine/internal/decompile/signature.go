package decompile

import "strings"

// 泛型签名解析（JVMS 4.7.9.1）。
//
// 类型擦除之后字节码里只剩 List、Map、Object，泛型实参全在 dalvik.annotation.Signature
// 这个字符串里。不解析它，产物就是满屏的 Map 和 (String) 强转，读的人得自己猜每个
// 容器里装的是什么 —— 而这恰恰是读反编译结果时最想知道的一件事。
//
// 文法（原文照抄，保留 JVMS 的术语）：
//
//	ClassSignature:     [TypeParameters] SuperclassSignature {SuperinterfaceSignature}
//	MethodSignature:    [TypeParameters] ( {JavaTypeSignature} ) Result {ThrowsSignature}
//	TypeParameters:     < TypeParameter {TypeParameter} >
//	TypeParameter:      Identifier ClassBound {InterfaceBound}
//	ClassBound:         : [ReferenceTypeSignature]
//	InterfaceBound:     : ReferenceTypeSignature
//	Result:             JavaTypeSignature | V
//	ThrowsSignature:    ^ (ClassTypeSignature | TypeVariableSignature)
//	JavaTypeSignature:  ReferenceTypeSignature | BaseType
//	ClassTypeSignature: L [PackageSpecifier] SimpleClassTypeSignature {. SimpleClassTypeSignature} ;
//	SimpleClassTypeSig: Identifier [TypeArguments]
//	TypeArguments:      < TypeArgument {TypeArgument} >
//	TypeArgument:       [+ | -] ReferenceTypeSignature | *
//	TypeVariableSig:    T Identifier ;
//	ArrayTypeSignature: [ JavaTypeSignature
//
// 解析失败一律返回 ok=false 而不是尽力而为的半成品：签名是锦上添花，
// 调用方退回擦除类型仍然是能编译的代码，而猜错的泛型不是。

// GenKind 区分泛型签名里的节点类型。
type GenKind int

const (
	GenPrim  GenKind = iota // 基本类型，Desc 是 "I" / "V" 之类
	GenClass                // 类，Desc 是描述符，Args 是类型实参
	GenVar                  // 类型变量，Name 是 "T"
	GenArray                // 数组，Elem 是元素类型
	GenWild                 // 通配符，Op 为空表示 ?，否则 Elem 是界
)

// GenType 是泛型签名里的一个类型。
type GenType struct {
	Kind GenKind
	Desc string    // GenPrim / GenClass：类型描述符
	Name string    // GenVar：类型变量名
	Args []GenType // GenClass：类型实参
	Elem *GenType  // GenArray：元素类型；GenWild：界
	Op   string    // GenWild："extends" / "super"，空表示无界
}

// TypeParam 是一个类型形参声明，如 `T extends Comparable<T>`。
type TypeParam struct {
	Name string
	// Bounds 是上界。ClassBound 为空时（`T::Ljava/lang/Comparable;`）不占位，
	// java.lang.Object 这个隐含上界也不收 —— 写出来是噪声。
	Bounds []GenType
}

// ClassSig 是类签名。
type ClassSig struct {
	Params []TypeParam
	Super  GenType
	Ifaces []GenType
}

// MethodSig 是方法签名。
type MethodSig struct {
	Params []TypeParam
	Args   []GenType
	Ret    GenType
	Throws []GenType
}

// ParseClassSignature 解析类签名。
func ParseClassSignature(s string) (*ClassSig, bool) {
	p := &sigParser{s: s}
	out := &ClassSig{Params: p.typeParams()}
	out.Super = p.typ()
	for !p.bad && p.p < len(p.s) {
		out.Ifaces = append(out.Ifaces, p.typ())
	}
	if p.bad || p.p != len(p.s) {
		return nil, false
	}
	return out, true
}

// ParseMethodSignature 解析方法签名。
func ParseMethodSignature(s string) (*MethodSig, bool) {
	p := &sigParser{s: s}
	out := &MethodSig{Params: p.typeParams()}
	if !p.eat('(') {
		return nil, false
	}
	for !p.bad && p.peek() != ')' {
		out.Args = append(out.Args, p.typ())
	}
	if !p.eat(')') {
		return nil, false
	}
	out.Ret = p.typ()
	for !p.bad && p.peek() == '^' {
		p.p++
		out.Throws = append(out.Throws, p.typ())
	}
	if p.bad || p.p != len(p.s) {
		return nil, false
	}
	return out, true
}

// ParseTypeSignature 解析单个类型签名，字段用。
func ParseTypeSignature(s string) (*GenType, bool) {
	p := &sigParser{s: s}
	g := p.typ()
	if p.bad || p.p != len(p.s) {
		return nil, false
	}
	return &g, true
}

// TypeVars 把 g 里用到的类型变量名收进 out。
//
// 调用方靠它判断一个签名在当前作用域里能不能写出来：DEX 里类签名和字段签名是
// 各自独立的两条注解，dx 少写一条并不罕见，而 `List<T>` 在没声明 <T> 的类里
// 就是 cannot find symbol。
func (g GenType) TypeVars(out map[string]bool) {
	switch g.Kind {
	case GenVar:
		out[g.Name] = true
	case GenClass:
		for _, a := range g.Args {
			a.TypeVars(out)
		}
	case GenArray, GenWild:
		if g.Elem != nil {
			g.Elem.TypeVars(out)
		}
	}
}

// ---------- 递归下降 ----------

type sigParser struct {
	s   string
	p   int
	bad bool
}

func (p *sigParser) peek() byte {
	if p.p >= len(p.s) {
		return 0
	}
	return p.s[p.p]
}

func (p *sigParser) eat(c byte) bool {
	if p.peek() != c {
		p.bad = true
		return false
	}
	p.p++
	return true
}

// ident 读到分隔符为止。标识符里不会出现这些字符，Java 也不允许。
func (p *sigParser) ident() string {
	i := p.p
	for p.p < len(p.s) && strings.IndexByte(";.<>:/", p.s[p.p]) < 0 {
		p.p++
	}
	if p.p == i {
		p.bad = true
	}
	return p.s[i:p.p]
}

func (p *sigParser) typeParams() []TypeParam {
	if p.peek() != '<' {
		return nil
	}
	p.p++
	var out []TypeParam
	for !p.bad && p.peek() != '>' {
		if p.p >= len(p.s) {
			p.bad = true
			return nil
		}
		tp := TypeParam{Name: p.ident()}
		if !p.eat(':') {
			return nil
		}
		// ClassBound 可以是空的（类型变量只被接口约束时），此时紧跟着的就是
		// 下一个 ':' 或者下一个形参。
		if c := p.peek(); c != ':' && c != '>' {
			tp.Bounds = append(tp.Bounds, p.typ())
		}
		for !p.bad && p.peek() == ':' {
			p.p++
			tp.Bounds = append(tp.Bounds, p.typ())
		}
		out = append(out, tp)
	}
	if !p.eat('>') {
		return nil
	}
	// TypeParameters 至少要有一个形参，空的 <> 是畸形输入
	if len(out) == 0 {
		p.bad = true
	}
	return out
}

func (p *sigParser) typ() GenType {
	if p.bad || p.p >= len(p.s) {
		p.bad = true
		return GenType{}
	}
	switch c := p.s[p.p]; c {
	case 'B', 'C', 'D', 'F', 'I', 'J', 'S', 'Z', 'V':
		p.p++
		return GenType{Kind: GenPrim, Desc: string(c)}

	case '[':
		p.p++
		el := p.typ()
		return GenType{Kind: GenArray, Elem: &el}

	case 'T':
		p.p++
		n := p.ident()
		p.eat(';')
		return GenType{Kind: GenVar, Name: n}

	case '*':
		p.p++
		return GenType{Kind: GenWild}

	case '+', '-':
		p.p++
		b := p.typ()
		op := "extends"
		if c == '-' {
			op = "super"
		}
		return GenType{Kind: GenWild, Op: op, Elem: &b}

	case 'L':
		return p.classTyp()
	}
	p.bad = true
	return GenType{}
}

func (p *sigParser) classTyp() GenType {
	p.p++ // 'L'
	var name strings.Builder
	for {
		name.WriteString(p.ident())
		if p.peek() != '/' {
			break
		}
		p.p++
		name.WriteByte('/')
	}
	g := GenType{Kind: GenClass, Args: p.typeArgs()}

	// 嵌套类后缀：Lcom/Outer<TT;>.Inner<TU;>; 在 Java 里写作 Outer<T>.Inner<U>，
	// 两层各带各的实参。ascgo 把内部类当顶层类输出（类名就叫 Outer$Inner，见
	// SourcePath），这个写法根本对不上 —— 只要外层带了实参就整条签名作废，
	// 让调用方退回擦除类型。外层没实参时拼成 Outer$Inner 是准确的。
	for p.peek() == '.' {
		if len(g.Args) > 0 {
			p.bad = true
			return GenType{}
		}
		p.p++
		name.WriteByte('$')
		name.WriteString(p.ident())
		g.Args = p.typeArgs()
	}
	p.eat(';')
	g.Desc = "L" + name.String() + ";"
	return g
}

func (p *sigParser) typeArgs() []GenType {
	if p.peek() != '<' {
		return nil
	}
	p.p++
	var out []GenType
	for !p.bad && p.peek() != '>' {
		if p.p >= len(p.s) {
			p.bad = true
			return nil
		}
		out = append(out, p.typ())
	}
	if !p.eat('>') {
		return nil
	}
	// <> 里必须至少有一个实参，空的是畸形输入
	if len(out) == 0 {
		p.bad = true
	}
	return out
}
