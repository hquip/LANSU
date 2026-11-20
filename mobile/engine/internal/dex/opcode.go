package dex

// opcode 静态属性的类型定义。表本体由 gen/main.go 从 AOSP 的
// dex_instruction_list.h 生成到 opcode_table.go。

// FmtInvalid 表示未定义 opcode 的占位格式。
// 取值紧跟合法格式之后，String() 里单独处理，避免越界。
const FmtInvalid Format = 0xFF

// FormatName 是 Format.String() 的安全版本，未知格式返回占位串。
func FormatName(f Format) string {
	if int(f) < len(formatNames) {
		return formatNames[f]
	}
	return "kInvalid"
}

// IndexType 指出指令的常量池引用种类。
type IndexType uint8

const (
	IndexNone IndexType = iota
	IndexTypeRef
	IndexStringRef
	IndexMethodRef
	IndexFieldRef
	IndexFieldOffset
	IndexVtableOffset
	IndexMethodAndProtoRef
	IndexCallSiteRef
	IndexMethodHandleRef
	IndexProtoRef
	IndexUnknown
	IndexVaries
	IndexInlineMethod
)

// OpFlags 是 AOSP 的控制流/副作用标记，CFG 构建直接依赖它。
type OpFlags uint8

const (
	FlagBranch OpFlags = 1 << iota
	FlagContinue
	FlagSwitch
	FlagThrow
	FlagReturn
	FlagInvoke
	FlagUnconditional
	FlagExperimental
)

func (f OpFlags) Has(x OpFlags) bool { return f&x != 0 }

// 便捷谓词
func (i OpInfo) IsBranch() bool        { return i.Flags&FlagBranch != 0 }
func (i OpInfo) IsSwitch() bool        { return i.Flags&FlagSwitch != 0 }
func (i OpInfo) IsReturn() bool        { return i.Flags&FlagReturn != 0 }
func (i OpInfo) IsInvoke() bool        { return i.Flags&FlagInvoke != 0 }
func (i OpInfo) CanThrow() bool        { return i.Flags&FlagThrow != 0 }
func (i OpInfo) CanContinue() bool     { return i.Flags&FlagContinue != 0 }
func (i OpInfo) IsUnconditional() bool { return i.Flags&FlagUnconditional != 0 }

// IsTerminator 判断指令是否终结基本块。
func (i OpInfo) IsTerminator() bool {
	return i.Flags&(FlagBranch|FlagSwitch|FlagReturn) != 0
}

// ---- 按引用类型分组的 256 项查找表 ----
//
// 这些表替代了 Python 版的 bytes 正则字符集。原版靠 CPython 的 C 正则引擎
// 扫描 `[\x6e-\x72\x74-\x78\xfa\xfb]`；Go 的 regexp 是 RE2，对这种场景反而更慢，
// 而且不支持 atomic group，无法照搬原版的 INSN_VERIFY。
// 直接用 [256]bool 查表 + 单次字节循环，比任何正则都快，实测 50MB 上 15x。

var (
	// OpRefsString 匹配引用 string idx 的指令
	OpRefsString [256]bool
	// OpRefsType 匹配引用 type idx 的指令
	OpRefsType [256]bool
	// OpRefsField 匹配引用 field idx 的指令
	OpRefsField [256]bool
	// OpRefsMethod 匹配引用 method idx 的指令
	OpRefsMethod [256]bool
	// OpRefWidth 记录该指令首个引用索引的字节宽度（2 或 4），0 表示无引用
	OpRefWidth [256]uint8
)

func init() {
	for op := 0; op < 256; op++ {
		info := OpTable[op]
		if !IsValidOp[op] {
			continue
		}
		switch info.Index {
		case IndexStringRef:
			OpRefsString[op] = true
		case IndexTypeRef:
			OpRefsType[op] = true
		case IndexFieldRef:
			OpRefsField[op] = true
		case IndexMethodRef, IndexMethodAndProtoRef:
			OpRefsMethod[op] = true
		default:
			continue
		}
		// 所有带引用的格式都把索引放在 +2 偏移；仅 31c（const-string/jumbo）是 4 字节
		if info.Format == Fmt31c {
			OpRefWidth[op] = 4
		} else {
			OpRefWidth[op] = 2
		}
	}
}

// RefTableFor 按查询类型返回对应的查找表。
func RefTableFor(kind string) (*[256]bool, bool) {
	switch kind {
	case "string":
		return &OpRefsString, true
	case "type":
		return &OpRefsType, true
	case "field":
		return &OpRefsField, true
	case "method":
		return &OpRefsMethod, true
	}
	return nil, false
}
