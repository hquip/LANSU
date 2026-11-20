package dex

import "encoding/binary"

// DEX 文件格式常量与头部布局。
// 参考 https://source.android.com/docs/core/runtime/dex-format

const (
	HeaderSize          = 0x70
	ContainerHeaderSize = 0x78
	EndianConst         = 0x12345678
	NoIndex             = 0xFFFFFFFF
	ClassDefSize        = 0x20 // class_def_item 固定 32 字节
	FieldIDSize         = 8
	MethodIDSize        = 8
	ProtoIDSize         = 12
	StringIDSize        = 4
	TypeIDSize          = 4
	TryItemSize         = 8
	MapItemSize         = 12
	CodeItemHdr         = 16 // code_item 头部固定 16 字节，O(1) 定位原语的基石
)

// map_list 中的 type code
const (
	TypeHeaderItem               = 0x0000
	TypeStringIDItem             = 0x0001
	TypeTypeIDItem               = 0x0002
	TypeProtoIDItem              = 0x0003
	TypeFieldIDItem              = 0x0004
	TypeMethodIDItem             = 0x0005
	TypeClassDefItem             = 0x0006
	TypeCallSiteIDItem           = 0x0007
	TypeMethodHandleItem         = 0x0008
	TypeMapList                  = 0x1000
	TypeTypeList                 = 0x1001
	TypeAnnotationSetRefList     = 0x1002
	TypeAnnotationSetItem        = 0x1003
	TypeClassDataItem            = 0x2000
	TypeCodeItem                 = 0x2001
	TypeStringDataItem           = 0x2002
	TypeDebugInfoItem            = 0x2003
	TypeAnnotationItem           = 0x2004
	TypeEncodedArrayItem         = 0x2005
	TypeAnnotationsDirectoryItem = 0x2006
	TypeHiddenapiClassData       = 0xF000
)

// 访问标志
const (
	AccPublic       = 0x1
	AccPrivate      = 0x2
	AccProtected    = 0x4
	AccStatic       = 0x8
	AccFinal        = 0x10
	AccSynchronized = 0x20
	AccVolatile     = 0x40
	AccBridge       = 0x40
	AccTransient    = 0x80
	AccVarargs      = 0x80
	AccNative       = 0x100
	AccInterface    = 0x200
	AccAbstract     = 0x400
	AccStrict       = 0x800
	AccSynthetic    = 0x1000
	AccAnnotation   = 0x2000
	AccEnum         = 0x4000
	AccConstructor  = 0x10000
	AccDeclaredSync = 0x20000
)

// Header 是 DEX 头部的解析结果。所有 off/size 成对保存。
type Header struct {
	Magic         [8]byte
	Checksum      uint32
	FileSize      uint32
	HeaderSize    uint32
	EndianTag     uint32
	LinkSize      uint32
	LinkOff       uint32
	MapOff        uint32
	StringIDsSize uint32
	StringIDsOff  uint32
	TypeIDsSize   uint32
	TypeIDsOff    uint32
	ProtoIDsSize  uint32
	ProtoIDsOff   uint32
	FieldIDsSize  uint32
	FieldIDsOff   uint32
	MethodIDsSize uint32
	MethodIDsOff  uint32
	ClassDefsSize uint32
	ClassDefsOff  uint32
	DataSize      uint32
	DataOff       uint32
	ContainerSize uint32 // DEX 041 only: size of the complete physical buffer
	HeaderOffset  uint32 // DEX 041 only: absolute offset of this header
}

// ParseHeader 零拷贝解析头部。
func ParseHeader(buf []byte) (Header, bool) {
	var h Header
	if len(buf) < HeaderSize {
		return h, false
	}
	copy(h.Magic[:], buf[:8])
	if string(h.Magic[:4]) != "dex\n" || h.Magic[7] != 0 {
		return h, false
	}
	switch h.Version() {
	case "035", "037", "038", "039", "040", "041":
	default:
		return h, false
	}
	le := binary.LittleEndian
	h.Checksum = le.Uint32(buf[0x08:])
	// 0x0C..0x1F 是 signature
	h.FileSize = le.Uint32(buf[0x20:])
	h.HeaderSize = le.Uint32(buf[0x24:])
	h.EndianTag = le.Uint32(buf[0x28:])
	h.LinkSize = le.Uint32(buf[0x2C:])
	h.LinkOff = le.Uint32(buf[0x30:])
	h.MapOff = le.Uint32(buf[0x34:])
	h.StringIDsSize = le.Uint32(buf[0x38:])
	h.StringIDsOff = le.Uint32(buf[0x3C:])
	h.TypeIDsSize = le.Uint32(buf[0x40:])
	h.TypeIDsOff = le.Uint32(buf[0x44:])
	h.ProtoIDsSize = le.Uint32(buf[0x48:])
	h.ProtoIDsOff = le.Uint32(buf[0x4C:])
	h.FieldIDsSize = le.Uint32(buf[0x50:])
	h.FieldIDsOff = le.Uint32(buf[0x54:])
	h.MethodIDsSize = le.Uint32(buf[0x58:])
	h.MethodIDsOff = le.Uint32(buf[0x5C:])
	h.ClassDefsSize = le.Uint32(buf[0x60:])
	h.ClassDefsOff = le.Uint32(buf[0x64:])
	h.DataSize = le.Uint32(buf[0x68:])
	h.DataOff = le.Uint32(buf[0x6C:])
	if h.Version() == "041" {
		if len(buf) < ContainerHeaderSize {
			return h, false
		}
		h.ContainerSize = le.Uint32(buf[0x70:])
		h.HeaderOffset = le.Uint32(buf[0x74:])
	}
	return h, true
}

// Version 返回 DEX 版本号，如 "035"、"041"。
func (h Header) Version() string {
	return string(h.Magic[4:7])
}

// AccessFlagsString 把访问标志转成 Java 修饰符序列（顺序遵循 JLS 惯例）。
func AccessFlagsString(flags uint32, kind int) []string {
	var out []string
	add := func(f uint32, s string) {
		if flags&f != 0 {
			out = append(out, s)
		}
	}
	add(AccPublic, "public")
	add(AccPrivate, "private")
	add(AccProtected, "protected")
	add(AccStatic, "static")
	add(AccFinal, "final")
	if kind == KindMethod {
		add(AccSynchronized, "synchronized")
	}
	if kind == KindField {
		add(AccVolatile, "volatile")
		add(AccTransient, "transient")
	}
	if kind == KindMethod {
		add(AccNative, "native")
		add(AccStrict, "strictfp")
	}
	add(AccAbstract, "abstract")
	return out
}

// AccessFlagsString 的 kind 取值
const (
	KindClass = iota
	KindMethod
	KindField
)
