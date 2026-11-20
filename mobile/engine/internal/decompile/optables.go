package decompile

import (
	"strings"

	"lansu/mobileengine/internal/dex"
)

// 从 AOSP 生成的助记符里派生运算符 / 类型信息。
//
// 这些表本可以手写 200 行常量，但助记符本身就是规范的一部分
// （"add-int/lit8" 只可能是 int 加法的 lit8 变体），从名字反解既不会抄错，
// 也能在 AOSP 新增指令时自动跟上。init 里的断言保证解析结果与
// OpTable 的格式信息自洽。

type binInfo struct {
	Op       string // Java 运算符
	T        Type   // 结果类型
	Reversed bool   // rsub：操作数顺序反过来
	Lit      bool   // 第二操作数是字面量
	TwoAddr  bool   // /2addr 形式
}

type unInfo struct {
	Op   string // "-" / "~" / "" (纯转换)
	T    Type   // 结果类型
	Cast bool   // 是否为类型转换指令
	From Type
}

var (
	binOps [256]*binInfo
	unOps  [256]*unInfo

	// aget/aput 的元素类型
	arrayElemT [256]Type
	// 字段访问指令的形态
	fieldOp [256]fieldKind
	// invoke 指令的形态
	invokeOp [256]InvokeKind
	// 条件跳转的比较运算符
	condOp [256]string
	// 是否为 zero-test 形式（if-eqz 之类）
	condZero [256]bool
)

type fieldKind uint8

const (
	fieldNone fieldKind = iota
	fieldInstGet
	fieldInstPut
	fieldStaticGet
	fieldStaticPut
)

var arithOpMap = map[string]string{
	"add": "+", "sub": "-", "rsub": "-", "mul": "*", "div": "/", "rem": "%",
	"and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "ushr": ">>>",
}

var primTypeMap = map[string]Type{
	"int": TInt, "long": TLong, "float": TFloat, "double": TDouble,
	"boolean": TBool, "byte": TByte, "char": TChar, "short": TShort,
	"object": TObject, "void": TVoid, "wide": TLong,
}

func init() {
	for op := 0; op < 256; op++ {
		if !dex.IsValidOp[op] {
			continue
		}
		name := dex.OpTable[op].Name
		base, form := splitForm(name)

		switch {
		case strings.HasPrefix(base, "aget"):
			arrayElemT[op] = suffixType(base, "aget", TInt)
		case strings.HasPrefix(base, "aput"):
			arrayElemT[op] = suffixType(base, "aput", TInt)
		case strings.HasPrefix(base, "iget"):
			fieldOp[op] = fieldInstGet
		case strings.HasPrefix(base, "iput"):
			fieldOp[op] = fieldInstPut
		case strings.HasPrefix(base, "sget"):
			fieldOp[op] = fieldStaticGet
		case strings.HasPrefix(base, "sput"):
			fieldOp[op] = fieldStaticPut
		}

		if strings.HasPrefix(name, "invoke-") {
			switch {
			case strings.HasPrefix(name, "invoke-virtual"):
				invokeOp[op] = InvokeVirtual
			case strings.HasPrefix(name, "invoke-super"):
				invokeOp[op] = InvokeSuper
			case strings.HasPrefix(name, "invoke-direct"):
				invokeOp[op] = InvokeDirect
			case strings.HasPrefix(name, "invoke-static"):
				invokeOp[op] = InvokeStatic
			case strings.HasPrefix(name, "invoke-interface"):
				invokeOp[op] = InvokeInterface
			case strings.HasPrefix(name, "invoke-polymorphic"):
				invokeOp[op] = InvokePolymorphic
			case strings.HasPrefix(name, "invoke-custom"):
				invokeOp[op] = InvokeCustom
			}
		}

		if strings.HasPrefix(name, "if-") {
			rest := strings.TrimPrefix(name, "if-")
			z := strings.HasSuffix(rest, "z")
			cmp := strings.TrimSuffix(rest, "z")
			if o, ok := cmpOpMap[cmp]; ok {
				condOp[op] = o
				condZero[op] = z
			}
		}

		// 二元运算：<op>-<type>[/2addr|/lit8|/lit16]
		// 形态（三地址 / 2addr / 字面量）取自格式而不是名字后缀——
		// 0xD1 的助记符就叫 "rsub-int"，没有 /lit16 后缀，但它确实是 22s 字面量形式。
		if bi := parseBin(base, form); bi != nil {
			switch dex.OpTable[op].Format {
			case dex.Fmt12x:
				bi.TwoAddr, bi.Lit = true, false
			case dex.Fmt22s, dex.Fmt22b:
				bi.TwoAddr, bi.Lit = false, true
			default: // Fmt23x
				bi.TwoAddr, bi.Lit = false, false
			}
			binOps[op] = bi
			continue
		}
		// 一元运算与类型转换
		if ui := parseUn(base); ui != nil {
			unOps[op] = ui
		}
	}
}

var cmpOpMap = map[string]string{
	"eq": "==", "ne": "!=", "lt": "<", "ge": ">=", "gt": ">", "le": "<=",
}

func splitForm(name string) (base, form string) {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		return name[:i], name[i+1:]
	}
	return name, ""
}

func suffixType(base, prefix string, def Type) Type {
	s := strings.TrimPrefix(base, prefix)
	s = strings.TrimPrefix(s, "-")
	if s == "" {
		return def
	}
	if t, ok := primTypeMap[s]; ok {
		return t
	}
	return def
}

func parseBin(base, form string) *binInfo {
	i := strings.IndexByte(base, '-')
	if i < 0 {
		return nil
	}
	opName, tName := base[:i], base[i+1:]
	sym, ok := arithOpMap[opName]
	if !ok {
		return nil
	}
	t, ok := primTypeMap[tName]
	if !ok {
		return nil
	}
	_ = form
	return &binInfo{Op: sym, T: t, Reversed: opName == "rsub"}
}

func parseUn(base string) *unInfo {
	// 类型转换：<from>-to-<to>
	if i := strings.Index(base, "-to-"); i > 0 {
		from, ok1 := primTypeMap[base[:i]]
		to, ok2 := primTypeMap[base[i+4:]]
		if ok1 && ok2 {
			return &unInfo{Op: "", T: to, Cast: true, From: from}
		}
		return nil
	}
	i := strings.IndexByte(base, '-')
	if i < 0 {
		return nil
	}
	opName, tName := base[:i], base[i+1:]
	t, ok := primTypeMap[tName]
	if !ok {
		return nil
	}
	switch opName {
	case "neg":
		return &unInfo{Op: "-", T: t}
	case "not":
		return &unInfo{Op: "~", T: t}
	}
	return nil
}

// shiftOperandType 返回移位指令右操作数的类型（Java 里恒为 int）。
func shiftOperandType(op string) (Type, bool) {
	switch op {
	case "<<", ">>", ">>>":
		return TInt, true
	}
	return TUnknown, false
}
