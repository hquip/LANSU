package decompile

import (
	"strings"
)

// Type 是反编译器内部的类型表示。用 DEX 描述符原文承载，
// 需要输出时再转成 Java 语法，避免来回解析。
type Type struct {
	Desc string // DEX 描述符，如 "I" / "Ljava/lang/String;" / "[[I"
}

var (
	TVoid    = Type{"V"}
	TBool    = Type{"Z"}
	TByte    = Type{"B"}
	TShort   = Type{"S"}
	TChar    = Type{"C"}
	TInt     = Type{"I"}
	TLong    = Type{"J"}
	TFloat   = Type{"F"}
	TDouble  = Type{"D"}
	TObject  = Type{"Ljava/lang/Object;"}
	TString  = Type{"Ljava/lang/String;"}
	TClass   = Type{"Ljava/lang/Class;"}
	TThrow   = Type{"Ljava/lang/Throwable;"}
	TUnknown = Type{""}
)

func (t Type) IsVoid() bool    { return t.Desc == "V" }
func (t Type) IsUnknown() bool { return t.Desc == "" }
func (t Type) IsArray() bool   { return strings.HasPrefix(t.Desc, "[") }
func (t Type) IsRef() bool {
	return len(t.Desc) > 0 && (t.Desc[0] == 'L' || t.Desc[0] == '[')
}

// IsWide 判断是否占两个寄存器。
func (t Type) IsWide() bool { return t.Desc == "J" || t.Desc == "D" }

// IsIntLike 判断是否属于 int 家族（Dalvik 里共用同一组指令）。
func (t Type) IsIntLike() bool {
	switch t.Desc {
	case "Z", "B", "S", "C", "I":
		return true
	}
	return false
}

// Elem 返回数组元素类型。
func (t Type) Elem() Type {
	if strings.HasPrefix(t.Desc, "[") {
		return Type{t.Desc[1:]}
	}
	return TUnknown
}

// ArrayOf 返回该类型的数组类型。
func ArrayOf(t Type) Type { return Type{"[" + t.Desc} }

// Java 返回 Java 源码里的类型写法（全限定名）。
func (t Type) Java() string { return DescToJava(t.Desc) }

// Short 返回简写形式（去包名），用于配合 import。
func (t Type) Short() string { return ShortName(t.Java()) }

// DescToJava 把 DEX 描述符转成 Java 类型名。
func DescToJava(d string) string {
	if d == "" {
		return "Object"
	}
	dims := 0
	for dims < len(d) && d[dims] == '[' {
		dims++
	}
	base := d[dims:]
	var name string
	switch base {
	case "V":
		name = "void"
	case "Z":
		name = "boolean"
	case "B":
		name = "byte"
	case "S":
		name = "short"
	case "C":
		name = "char"
	case "I":
		name = "int"
	case "J":
		name = "long"
	case "F":
		name = "float"
	case "D":
		name = "double"
	default:
		if len(base) > 2 && base[0] == 'L' && base[len(base)-1] == ';' {
			// 只把 '/' 换成 '.'，'$' 原样留着。
			//
			// 以前这里顺手把 '$' 也换成了 '.'，看着更像源码，实际上是把类名
			// 改错了：Lcom/A$1; 变成 com.A.1，简名成了 "1"（不是合法标识符），
			// 包名成了 com.A（和外部类 com.A 同名）。javac 两头都报：
			//   package com.A clashes with class of same name
			//   class A clashes with package of same name
			// 内部类和外部类一起挂。样本里 62% 的类因此编译不过。
			//
			// 'A$B' 本身就是合法的 Java 标识符，javac 认它；只是不能再当成
			// 「包 A 里的类 B」来用。
			name = strings.ReplaceAll(base[1:len(base)-1], "/", ".")
		} else {
			name = base
		}
	}
	if dims > 0 {
		name += strings.Repeat("[]", dims)
	}
	return name
}

// ShortName 去掉包名，只留最后一段（数组后缀保留）。
func ShortName(java string) string {
	i := strings.LastIndex(java, ".")
	if i < 0 {
		return java
	}
	return java[i+1:]
}

// JavaToDesc 把 com.foo.Bar 转成 Lcom/foo/Bar;。
func JavaToDesc(name string) string {
	switch name {
	case "void":
		return "V"
	case "boolean":
		return "Z"
	case "byte":
		return "B"
	case "short":
		return "S"
	case "char":
		return "C"
	case "int":
		return "I"
	case "long":
		return "J"
	case "float":
		return "F"
	case "double":
		return "D"
	}
	dims := 0
	for strings.HasSuffix(name, "[]") {
		name = name[:len(name)-2]
		dims++
	}
	d := "L" + strings.ReplaceAll(name, ".", "/") + ";"
	return strings.Repeat("[", dims) + d
}

// ---------- proto ----------

// Proto 是方法签名。
type Proto struct {
	Params []Type
	Ret    Type
}

// ParseProto 解析 "(IILjava/lang/String;)V" 形式的签名。
func ParseProto(sig string) Proto {
	var p Proto
	// 容忍前面带方法名的 "name(...)ret" 形式：描述符里不可能出现 '('，
	// 所以定位第一个 '(' 是无歧义的。
	lp := strings.IndexByte(sig, '(')
	if lp < 0 {
		p.Ret = TUnknown
		return p
	}
	sig = sig[lp:]
	i := 1
	for i < len(sig) && sig[i] != ')' {
		t, n := parseOneDesc(sig, i)
		if n == 0 {
			break
		}
		p.Params = append(p.Params, t)
		i += n
	}
	if i < len(sig) && sig[i] == ')' {
		i++
		if t, n := parseOneDesc(sig, i); n > 0 {
			p.Ret = t
		} else {
			p.Ret = TVoid
		}
	} else {
		p.Ret = TVoid
	}
	return p
}

func parseOneDesc(s string, i int) (Type, int) {
	start := i
	for i < len(s) && s[i] == '[' {
		i++
	}
	if i >= len(s) {
		return TUnknown, 0
	}
	switch s[i] {
	case 'V', 'Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D':
		return Type{s[start : i+1]}, i + 1 - start
	case 'L':
		j := strings.IndexByte(s[i:], ';')
		if j < 0 {
			return TUnknown, 0
		}
		return Type{s[start : i+j+1]}, i + j + 1 - start
	}
	return TUnknown, 0
}

// String 输出 Java 风格的形参列表，用于打印方法头。
func (p Proto) String() string {
	var b strings.Builder
	b.WriteByte('(')
	for i, t := range p.Params {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(t.Java())
	}
	b.WriteByte(')')
	return b.String()
}

// RegCount 返回参数占用的寄存器数（wide 类型占 2 个）。
func (p Proto) RegCount() int {
	n := 0
	for _, t := range p.Params {
		n++
		if t.IsWide() {
			n++
		}
	}
	return n
}

// ---------- 类型合并 ----------
//
// Dalvik 的 const 指令不区分 int/float/null，同一条 `const v0, 0` 可能是
// 整数 0、浮点 0.0f 或 null。这里在 SSA 上做一轮很轻的类型传播：
// 定义点给出候选类型，使用点给出期望类型，合并后决定字面量的打印形式。

// MergeType 合并两个类型，取信息量更大的那个。
func MergeType(a, b Type) Type {
	if a.IsUnknown() {
		return b
	}
	if b.IsUnknown() {
		return a
	}
	if a.Desc == b.Desc {
		return a
	}
	// int 家族内部按「更窄者优先」，因为窄类型携带的信息更具体
	ra, oka := intRank[a.Desc]
	rb, okb := intRank[b.Desc]
	if oka && okb {
		if ra < rb {
			return a
		}
		return b
	}
	// 引用类型冲突时退到 Object
	if a.IsRef() && b.IsRef() {
		if a.Desc == TObject.Desc {
			return b
		}
		if b.Desc == TObject.Desc {
			return a
		}
		return TObject
	}
	// int 家族撞上引用类型时取引用类型。
	//
	// 这不是「二选一挑一个」，而是 Dalvik 字节码本身决定的：`const/4 v0, 0`
	// 既是整数 0 也是 null，指令里没有任何区别，只能靠后续用法区分。所以一条
	// 值链上同时出现 int 和引用，来源必然是那个兼作 null 的 0 ——
	// 真正的 int 和对象在同一个寄存器里汇合是过不了校验器的。
	// 定成引用类型后，字面量 0 会被类型传播改写，最终打印成 null。
	//
	// 只对 int 家族生效。long / float / double 撞上引用没有这层歧义，
	// 那是真的坏了，保持原样让类型自洽检查把它报出来。
	if oka && b.IsRef() {
		return b
	}
	if okb && a.IsRef() {
		return a
	}
	return a
}

var intRank = map[string]int{"Z": 0, "B": 1, "C": 2, "S": 3, "I": 4}

// IsPrimitiveName 判断 Java 类型名是否为基本类型。
func IsPrimitiveName(n string) bool {
	switch n {
	case "void", "boolean", "byte", "short", "char", "int", "long", "float", "double":
		return true
	}
	return false
}

// NestedToDots 把二进制名里的 '$' 嵌套分隔符还原成源码里的 '.'，
// 无法安全还原时返回 ok=false。
//
// java.util.Map$Entry 是 JVM 层的二进制名，源码里这个类叫 java.util.Map.Entry
// —— 写成 '$' 形式 javac 报 cannot find symbol，一条 Set<Map$Entry<K, V>> 就能
// 把整个文件废掉。
//
// 只有每一段都是合法 Java 标识符时才还原。Foo$1 这种匿名类还原出来是 Foo.1，
// "1" 不是标识符，语法当场就错；$Proxy0 的首段是空的，同样不行。至于 a$b
// 这种混淆产物，从名字上区分不出是嵌套类还是本来就带 '$' 的顶层类，这里一律
// 按嵌套类还原 —— 调用方只在「不是本 DEX 定义的类」上用它，那种类无论写成
// a$b 还是 a.b，javac 都找不到符号，还原错了不会让能编译的变成不能编译。
func NestedToDots(fq string) (string, bool) {
	if strings.IndexByte(fq, '$') < 0 {
		return fq, false
	}
	// 扫一遍就地判合法性，不切片：这个函数在每个类型名上都要跑一次，
	// strings.Split 的两层分配在全量 dump 上是量得出来的开销。
	// '.' 和 '$' 都算分隔符 —— java.util.Map$Entry 的首段里还带着包名。
	for start, i := 0, 0; i <= len(fq); i++ {
		if i < len(fq) && fq[i] != '.' && fq[i] != '$' {
			continue
		}
		if i == start || (fq[start] >= '0' && fq[start] <= '9') {
			return fq, false
		}
		start = i + 1
	}
	return strings.ReplaceAll(fq, "$", "."), true
}

// PackageOf 返回描述符对应的包名。
func PackageOf(desc string) string {
	j := DescToJava(desc)
	i := strings.LastIndex(j, ".")
	if i < 0 {
		return ""
	}
	return j[:i]
}
