package dex

import (
	"encoding/binary"
	"fmt"
	"sort"
	"sync"
)

var le = binary.LittleEndian

// File 是一个已解析的 DEX。所有访问都直接落在底层 []byte 上，无中间对象。
//
// 与 Python 版 tinydex 的差别：那边每个 string/type/method 都要实例化 Python 对象，
// 这里 ids 表访问是纯算术，只有真正需要文本时才解码字符串并缓存。
type File struct {
	Name string
	Buf  []byte
	H    Header

	// 字符串缓存：延迟填充，避免解析 30 万条字符串却只用到几十条
	strCacheOnce sync.Once
	strCache     []string
	strCached    []bool
	strMu        sync.RWMutex

	typeCacheMu sync.RWMutex
	typeCache   []string
}

// Parse 校验并解析 DEX 头部。不做任何 eager 解析。
func Parse(buf []byte, name string) (*File, error) {
	return ParseAt(buf, name, 0)
}

// ParseAt parses a logical DEX header in its complete physical container.
// All DEX 041 offsets remain absolute, including references to shared data.
func ParseAt(buf []byte, name string, headerOff uint32) (*File, error) {
	if uint64(headerOff)+HeaderSize > uint64(len(buf)) {
		return nil, fmt.Errorf("dex %s: truncated header at offset %#x", name, headerOff)
	}
	h, ok := ParseHeader(buf[headerOff:])
	if !ok {
		return nil, fmt.Errorf("dex %s: bad magic or truncated header at offset %#x", name, headerOff)
	}
	if h.EndianTag != EndianConst {
		return nil, fmt.Errorf("dex %s at offset %#x: unsupported endian tag %#x", name, headerOff, h.EndianTag)
	}
	headerSize := uint32(HeaderSize)
	if h.Version() == "041" {
		headerSize = ContainerHeaderSize
		if h.ContainerSize != uint32(len(buf)) || uint64(len(buf)) > uint64(^uint32(0)) || h.HeaderOffset != headerOff {
			return nil, fmt.Errorf("dex %s: invalid container bounds at offset %#x", name, headerOff)
		}
	} else if headerOff != 0 || uint64(h.FileSize) != uint64(len(buf)) {
		return nil, fmt.Errorf("dex %s: file size or header offset mismatch at offset %#x", name, headerOff)
	}
	end := uint64(headerOff) + uint64(h.FileSize)
	if h.HeaderSize != headerSize || h.FileSize < headerSize || end > uint64(len(buf)) || headerOff%4 != 0 || (end < uint64(len(buf)) && end%4 != 0) {
		return nil, fmt.Errorf("dex %s: invalid header/file size at offset %#x", name, headerOff)
	}
	// 边界校验：ids 表必须落在 buf 内
	n := uint64(len(buf))
	check := func(off, size, elem uint32, what string) error {
		if size == 0 {
			return nil
		}
		if uint64(off) < uint64(headerOff)+uint64(headerSize) || off%4 != 0 || uint64(off)+uint64(size)*uint64(elem) > n {
			return fmt.Errorf("dex %s: %s table out of range or misaligned at offset %#x", name, what, off)
		}
		return nil
	}
	if err := check(h.StringIDsOff, h.StringIDsSize, StringIDSize, "string_ids"); err != nil {
		return nil, err
	}
	if err := check(h.TypeIDsOff, h.TypeIDsSize, TypeIDSize, "type_ids"); err != nil {
		return nil, err
	}
	if err := check(h.ProtoIDsOff, h.ProtoIDsSize, ProtoIDSize, "proto_ids"); err != nil {
		return nil, err
	}
	if err := check(h.FieldIDsOff, h.FieldIDsSize, FieldIDSize, "field_ids"); err != nil {
		return nil, err
	}
	if err := check(h.MethodIDsOff, h.MethodIDsSize, MethodIDSize, "method_ids"); err != nil {
		return nil, err
	}
	if err := check(h.ClassDefsOff, h.ClassDefsSize, ClassDefSize, "class_defs"); err != nil {
		return nil, err
	}
	f := &File{Name: name, Buf: buf, H: h}
	return f, nil
}

// ---------- 字符串 ----------

func (f *File) initStrCache() {
	f.strCacheOnce.Do(func() {
		f.strCache = make([]string, f.H.StringIDsSize)
		f.strCached = make([]bool, f.H.StringIDsSize)
	})
}

// StringDataOff 返回 string_data_item 的文件偏移。
func (f *File) StringDataOff(idx uint32) uint32 {
	if idx >= f.H.StringIDsSize {
		return 0
	}
	return le.Uint32(f.Buf[f.H.StringIDsOff+idx*4:])
}

// RawString 返回未解码的 MUTF-8 字节（不含长度前缀与结尾 NUL）。零拷贝。
func (f *File) RawString(idx uint32) []byte {
	if idx >= f.H.StringIDsSize {
		panic(malformed(int(f.H.StringIDsOff), fmt.Sprintf("string index %d out of range", idx)))
	}
	off := f.StringDataOff(idx)
	if off == 0 || int(off) >= len(f.Buf) {
		panic(malformed(int(off), "string_data offset out of range"))
	}
	p := int(off) + ULEB128Len(f.Buf, int(off)) // 跳过 utf16_size
	end := p
	for end < len(f.Buf) && f.Buf[end] != 0 {
		end++
	}
	if end == len(f.Buf) {
		panic(malformed(int(off), "unterminated string_data"))
	}
	return f.Buf[p:end]
}

// String 返回解码后的字符串，带缓存。
func (f *File) String(idx uint32) string {
	if idx >= f.H.StringIDsSize {
		panic(malformed(int(f.H.StringIDsOff), fmt.Sprintf("string index %d out of range", idx)))
	}
	f.initStrCache()
	f.strMu.RLock()
	if f.strCached[idx] {
		s := f.strCache[idx]
		f.strMu.RUnlock()
		return s
	}
	f.strMu.RUnlock()

	s := DecodeMUTF8(f.RawString(idx))
	f.strMu.Lock()
	f.strCache[idx] = s
	f.strCached[idx] = true
	f.strMu.Unlock()
	return s
}

// NumStrings 返回字符串总数。
func (f *File) NumStrings() uint32 { return f.H.StringIDsSize }

// ---------- 类型 ----------

// TypeDescriptorIdx 返回 type_id 指向的 string idx。
func (f *File) TypeDescriptorIdx(idx uint32) uint32 {
	if idx >= f.H.TypeIDsSize {
		return NoIndex
	}
	return le.Uint32(f.Buf[f.H.TypeIDsOff+idx*4:])
}

// TypeName 返回类型描述符，如 "Lcom/foo/Bar;"、"[I"。
func (f *File) TypeName(idx uint32) string {
	if idx >= f.H.TypeIDsSize {
		return "?"
	}
	f.typeCacheMu.RLock()
	if f.typeCache != nil && f.typeCache[idx] != "" {
		s := f.typeCache[idx]
		f.typeCacheMu.RUnlock()
		return s
	}
	f.typeCacheMu.RUnlock()

	s := f.String(f.TypeDescriptorIdx(idx))
	f.typeCacheMu.Lock()
	if f.typeCache == nil {
		f.typeCache = make([]string, f.H.TypeIDsSize)
	}
	f.typeCache[idx] = s
	f.typeCacheMu.Unlock()
	return s
}

// NumTypes 返回类型总数。
func (f *File) NumTypes() uint32 { return f.H.TypeIDsSize }

// FindTypeIdx 在有序的 type_ids 上二分查找描述符。返回 -1 表示不存在。
//
// type_ids 按描述符的 UTF-16 代码单元序排列。MUTF-8 保持该顺序，
// 因而查询也必须先编码为 MUTF-8，不能直接比较标准 UTF-8 字节。
func (f *File) FindTypeIdx(descriptor string) int32 {
	target := EncodeMUTF8(descriptor)
	lo, hi := int32(0), int32(f.H.TypeIDsSize)-1
	for lo <= hi {
		mid := (lo + hi) >> 1
		cur := f.RawString(f.TypeDescriptorIdx(uint32(mid)))
		switch cmpBytes(cur, target) {
		case 0:
			return mid
		case -1:
			lo = mid + 1
		default:
			hi = mid - 1
		}
	}
	return -1
}

func cmpBytes(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// ---------- proto / field / method ----------

// ProtoID 是方法签名。
type ProtoID struct {
	ShortyIdx     uint32
	ReturnTypeIdx uint32
	ParametersOff uint32
}

func (f *File) ProtoID(idx uint32) ProtoID {
	if idx >= f.H.ProtoIDsSize {
		return ProtoID{}
	}
	p := f.H.ProtoIDsOff + idx*ProtoIDSize
	return ProtoID{
		ShortyIdx:     le.Uint32(f.Buf[p:]),
		ReturnTypeIdx: le.Uint32(f.Buf[p+4:]),
		ParametersOff: le.Uint32(f.Buf[p+8:]),
	}
}

// ProtoParams 返回参数类型 idx 列表。
func (f *File) ProtoParams(idx uint32) []uint32 {
	p := f.ProtoID(idx)
	return f.TypeList(p.ParametersOff)
}

// TypeList 解析 type_list 结构。
func (f *File) TypeList(off uint32) []uint32 {
	if off == 0 || int(off)+4 > len(f.Buf) {
		return nil
	}
	n := le.Uint32(f.Buf[off:])
	if int(off)+4+int(n)*2 > len(f.Buf) {
		return nil
	}
	out := make([]uint32, n)
	for i := uint32(0); i < n; i++ {
		out[i] = uint32(le.Uint16(f.Buf[off+4+i*2:]))
	}
	return out
}

// FieldID 是字段引用。
type FieldID struct {
	ClassIdx uint16
	TypeIdx  uint16
	NameIdx  uint32
}

func (f *File) FieldID(idx uint32) FieldID {
	if idx >= f.H.FieldIDsSize {
		return FieldID{}
	}
	p := f.H.FieldIDsOff + idx*FieldIDSize
	return FieldID{
		ClassIdx: le.Uint16(f.Buf[p:]),
		TypeIdx:  le.Uint16(f.Buf[p+2:]),
		NameIdx:  le.Uint32(f.Buf[p+4:]),
	}
}

// MethodID 是方法引用。
type MethodID struct {
	ClassIdx uint16
	ProtoIdx uint16
	NameIdx  uint32
}

func (f *File) MethodID(idx uint32) MethodID {
	if idx >= f.H.MethodIDsSize {
		return MethodID{}
	}
	p := f.H.MethodIDsOff + idx*MethodIDSize
	return MethodID{
		ClassIdx: le.Uint16(f.Buf[p:]),
		ProtoIdx: le.Uint16(f.Buf[p+2:]),
		NameIdx:  le.Uint32(f.Buf[p+4:]),
	}
}

// MethodName / FieldName 便捷访问
func (f *File) MethodName(idx uint32) string { return f.String(f.MethodID(idx).NameIdx) }
func (f *File) FieldName(idx uint32) string  { return f.String(f.FieldID(idx).NameIdx) }

// MethodFullName 返回 "Lcom/foo/Bar;->baz" 形式。
func (f *File) MethodFullName(idx uint32) string {
	m := f.MethodID(idx)
	return f.TypeName(uint32(m.ClassIdx)) + "->" + f.String(m.NameIdx)
}

// FieldFullName 返回 "Lcom/foo/Bar;->baz" 形式。
func (f *File) FieldFullName(idx uint32) string {
	m := f.FieldID(idx)
	return f.TypeName(uint32(m.ClassIdx)) + "->" + f.String(m.NameIdx)
}

// MethodSignature 返回 "name(Lp1;Lp2;)Lret;"。
func (f *File) MethodSignature(idx uint32) string {
	return f.String(f.MethodID(idx).NameIdx) + f.MethodProto(idx)
}

// MethodProto 返回不含方法名的原型描述符 "(Lp1;Lp2;)Lret;"。
// 需要按描述符解析参数表时用这个，别拿 MethodSignature 去解析 —— 前面多一个
// 方法名，标准的描述符解析器会在第一个字符就失败。
func (f *File) MethodProto(idx uint32) string {
	m := f.MethodID(idx)
	p := f.ProtoID(uint32(m.ProtoIdx))
	sig := "("
	for _, t := range f.ProtoParams(uint32(m.ProtoIdx)) {
		sig += f.TypeName(t)
	}
	return sig + ")" + f.TypeName(p.ReturnTypeIdx)
}

func (f *File) NumMethods() uint32 { return f.H.MethodIDsSize }
func (f *File) NumFields() uint32  { return f.H.FieldIDsSize }
func (f *File) NumProtos() uint32  { return f.H.ProtoIDsSize }

// ---------- class_def ----------

// ClassDef 是 class_def_item 的解析结果（固定 32 字节）。
type ClassDef struct {
	Idx             uint32 // 在 class_defs 中的序号
	ClassIdx        uint32
	AccessFlags     uint32
	SuperclassIdx   uint32
	InterfacesOff   uint32
	SourceFileIdx   uint32
	AnnotationsOff  uint32
	ClassDataOff    uint32
	StaticValuesOff uint32
}

// ClassDef 按序号取类定义。
func (f *File) ClassDef(i uint32) ClassDef {
	p := f.H.ClassDefsOff + i*ClassDefSize
	return ClassDef{
		Idx:             i,
		ClassIdx:        le.Uint32(f.Buf[p:]),
		AccessFlags:     le.Uint32(f.Buf[p+4:]),
		SuperclassIdx:   le.Uint32(f.Buf[p+8:]),
		InterfacesOff:   le.Uint32(f.Buf[p+12:]),
		SourceFileIdx:   le.Uint32(f.Buf[p+16:]),
		AnnotationsOff:  le.Uint32(f.Buf[p+20:]),
		ClassDataOff:    le.Uint32(f.Buf[p+24:]),
		StaticValuesOff: le.Uint32(f.Buf[p+28:]),
	}
}

func (f *File) NumClassDefs() uint32 { return f.H.ClassDefsSize }

// FindClassDef 按描述符查找类定义。先二分 type_ids，再线性扫 class_defs。
func (f *File) FindClassDef(descriptor string) (ClassDef, bool) {
	tidx := f.FindTypeIdx(descriptor)
	if tidx < 0 {
		return ClassDef{}, false
	}
	want := uint32(tidx)
	for i := uint32(0); i < f.H.ClassDefsSize; i++ {
		if le.Uint32(f.Buf[f.H.ClassDefsOff+i*ClassDefSize:]) == want {
			return f.ClassDef(i), true
		}
	}
	return ClassDef{}, false
}

// DefinesClass 快速判断本 DEX 是否定义了该类（getclass 的命中判定）。
// 只比较 class_defs 里的 type idx，不构造任何对象。
func (f *File) DefinesClass(descriptor string) bool {
	tidx := f.FindTypeIdx(descriptor)
	if tidx < 0 {
		return false
	}
	want := uint32(tidx)
	base := f.H.ClassDefsOff
	for i := uint32(0); i < f.H.ClassDefsSize; i++ {
		if le.Uint32(f.Buf[base+i*ClassDefSize:]) == want {
			return true
		}
	}
	return false
}

// ---------- class_data ----------

// EncodedField 是 class_data 中的字段项。
type EncodedField struct {
	FieldIdx    uint32
	AccessFlags uint32
}

// EncodedMethod 是 class_data 中的方法项。
type EncodedMethod struct {
	MethodIdx   uint32
	AccessFlags uint32
	CodeOff     uint32
}

// ClassData 是 class_data_item 的解析结果。
type ClassData struct {
	StaticFields   []EncodedField
	InstanceFields []EncodedField
	DirectMethods  []EncodedMethod
	VirtualMethods []EncodedMethod
}

// ClassData 解析给定偏移的 class_data_item。
func (f *File) ClassData(off uint32) *ClassData {
	cd, _ := f.ClassDataAt(off)
	return cd
}

// ClassDataAt 解析 class_data_item，并返回下一条数据的偏移。
// 与 ClassData 共用计数及边界检查，供 map_list 的顺序遍历使用。
func (f *File) ClassDataAt(off uint32) (*ClassData, uint32) {
	if off == 0 {
		return &ClassData{}, 0
	}
	if uint64(off) >= uint64(len(f.Buf)) {
		panic(malformed(int(off), "class_data offset out of range"))
	}
	buf := f.Buf
	p := int(off)
	sfSize, n := ReadULEB128(buf, p)
	p += n
	ifSize, n := ReadULEB128(buf, p)
	p += n
	dmSize, n := ReadULEB128(buf, p)
	p += n
	vmSize, n := ReadULEB128(buf, p)
	p += n
	if uint64(sfSize)*2+uint64(ifSize)*2+uint64(dmSize)*3+uint64(vmSize)*3 > uint64(len(buf)-p) {
		panic(malformed(int(off), "class_data counts exceed remaining data"))
	}

	cd := &ClassData{}
	readFields := func(count uint32) []EncodedField {
		if count == 0 {
			return nil
		}
		out := make([]EncodedField, count)
		var idx uint32
		for i := uint32(0); i < count; i++ {
			d, n := ReadULEB128(buf, p)
			p += n
			idx += d
			af, n := ReadULEB128(buf, p)
			p += n
			out[i] = EncodedField{FieldIdx: idx, AccessFlags: af}
		}
		return out
	}
	readMethods := func(count uint32) []EncodedMethod {
		if count == 0 {
			return nil
		}
		out := make([]EncodedMethod, count)
		var idx uint32
		for i := uint32(0); i < count; i++ {
			d, n := ReadULEB128(buf, p)
			p += n
			idx += d
			af, n := ReadULEB128(buf, p)
			p += n
			co, n := ReadULEB128(buf, p)
			p += n
			out[i] = EncodedMethod{MethodIdx: idx, AccessFlags: af, CodeOff: co}
		}
		return out
	}
	cd.StaticFields = readFields(sfSize)
	cd.InstanceFields = readFields(ifSize)
	cd.DirectMethods = readMethods(dmSize)
	cd.VirtualMethods = readMethods(vmSize)
	return cd, uint32(p)
}

// AllMethods 返回 direct + virtual 的合并视图。
func (cd *ClassData) AllMethods() []EncodedMethod {
	out := make([]EncodedMethod, 0, len(cd.DirectMethods)+len(cd.VirtualMethods))
	out = append(out, cd.DirectMethods...)
	out = append(out, cd.VirtualMethods...)
	return out
}

// AllFields 返回 static + instance 的合并视图。
func (cd *ClassData) AllFields() []EncodedField {
	out := make([]EncodedField, 0, len(cd.StaticFields)+len(cd.InstanceFields))
	out = append(out, cd.StaticFields...)
	out = append(out, cd.InstanceFields...)
	return out
}

// ---------- code_item ----------

// TryItem 描述一段受保护的指令范围。
type TryItem struct {
	StartAddr  uint32
	InsnCount  uint16
	HandlerOff uint16
}

// CatchHandler 是一组 catch 分支。
type CatchHandler struct {
	Off         uint32 // 相对 encoded_catch_handler_list 起点
	Pairs       []CatchPair
	CatchAllPC  uint32
	HasCatchAll bool
}

// CatchPair 是一个 (异常类型, 处理地址) 对。
type CatchPair struct {
	TypeIdx uint32
	Addr    uint32
}

// CodeItem 是方法体。
type CodeItem struct {
	Off           uint32
	RegistersSize uint16
	InsSize       uint16
	OutsSize      uint16
	TriesSize     uint16
	DebugInfoOff  uint32
	InsnsSize     uint32
	InsnsOff      uint32 // 指令流在文件中的绝对偏移 = Off + 16
	Insns         []byte // 零拷贝切片
	Tries         []TryItem
	Handlers      []CatchHandler
}

// CodeItem 解析 code_item。off 为 0 表示无方法体。
func (f *File) CodeItem(off uint32) *CodeItem {
	if off == 0 || int(off)+CodeItemHdr > len(f.Buf) {
		return nil
	}
	buf := f.Buf
	ci := &CodeItem{
		Off:           off,
		RegistersSize: le.Uint16(buf[off:]),
		InsSize:       le.Uint16(buf[off+2:]),
		OutsSize:      le.Uint16(buf[off+4:]),
		TriesSize:     le.Uint16(buf[off+6:]),
		DebugInfoOff:  le.Uint32(buf[off+8:]),
		InsnsSize:     le.Uint32(buf[off+12:]),
	}
	ci.InsnsOff = off + CodeItemHdr
	end := uint64(ci.InsnsOff) + uint64(ci.InsnsSize)*2
	if end > uint64(len(buf)) {
		return nil
	}
	ci.Insns = buf[ci.InsnsOff:end]

	if ci.TriesSize > 0 {
		p := uint32(end)
		if ci.InsnsSize&1 != 0 {
			p += 2 // padding 对齐到 4 字节
		}
		if int(p)+int(ci.TriesSize)*TryItemSize > len(buf) {
			return ci
		}
		ci.Tries = make([]TryItem, ci.TriesSize)
		for i := 0; i < int(ci.TriesSize); i++ {
			q := p + uint32(i)*TryItemSize
			ci.Tries[i] = TryItem{
				StartAddr:  le.Uint32(buf[q:]),
				InsnCount:  le.Uint16(buf[q+4:]),
				HandlerOff: le.Uint16(buf[q+6:]),
			}
		}
		hlBase := p + uint32(ci.TriesSize)*TryItemSize
		ci.Handlers = f.parseCatchHandlers(hlBase)
	}
	return ci
}

func (f *File) parseCatchHandlers(base uint32) []CatchHandler {
	buf := f.Buf
	if int(base) >= len(buf) {
		return nil
	}
	p := int(base)
	size, n := ReadULEB128(buf, p)
	p += n
	if uint64(size) > uint64(len(buf)-p) {
		panic(malformed(int(base), "catch handler count exceeds remaining data"))
	}
	out := make([]CatchHandler, 0, size)
	for i := uint32(0); i < size; i++ {
		h := CatchHandler{Off: uint32(p) - base}
		cnt, n := ReadSLEB128(buf, p)
		p += n
		abs := cnt
		if abs < 0 {
			if abs == -1<<31 {
				panic(malformed(p-n, "invalid catch handler size"))
			}
			abs = -abs
		}
		if uint64(abs)*2 > uint64(len(buf)-p) {
			panic(malformed(p-n, "catch handler pairs exceed remaining data"))
		}
		for j := int32(0); j < abs; j++ {
			ti, n := ReadULEB128(buf, p)
			p += n
			ad, n := ReadULEB128(buf, p)
			p += n
			h.Pairs = append(h.Pairs, CatchPair{TypeIdx: ti, Addr: ad})
		}
		if cnt <= 0 {
			ca, n := ReadULEB128(buf, p)
			p += n
			h.CatchAllPC = ca
			h.HasCatchAll = true
		}
		out = append(out, h)
	}
	return out
}

// HandlerAt 按 try_item.handler_off 找到对应的 handler。
func (ci *CodeItem) HandlerAt(off uint16) *CatchHandler {
	for i := range ci.Handlers {
		if ci.Handlers[i].Off == uint32(off) {
			return &ci.Handlers[i]
		}
	}
	return nil
}

// ---------- map_list ----------

// MapItem 是 map_list 条目。
type MapItem struct {
	Type   uint16
	Size   uint32
	Offset uint32
}

// MapList 解析 map_list。
func (f *File) MapList() []MapItem {
	off := f.H.MapOff
	if off == 0 || int(off)+4 > len(f.Buf) {
		return nil
	}
	n := le.Uint32(f.Buf[off:])
	if int(off)+4+int(n)*MapItemSize > len(f.Buf) {
		return nil
	}
	out := make([]MapItem, n)
	for i := uint32(0); i < n; i++ {
		p := off + 4 + i*MapItemSize
		out[i] = MapItem{
			Type:   le.Uint16(f.Buf[p:]),
			Size:   le.Uint32(f.Buf[p+4:]),
			Offset: le.Uint32(f.Buf[p+8:]),
		}
	}
	return out
}

// MapItemOf 查找指定类型的 map 条目。
func (f *File) MapItemOf(typ uint16) (MapItem, bool) {
	for _, m := range f.MapList() {
		if m.Type == typ {
			return m, true
		}
	}
	return MapItem{}, false
}

// ---------- 排序辅助 ----------

// SortedClassDescriptors 返回本 DEX 定义的所有类描述符（已排序）。
func (f *File) SortedClassDescriptors() []string {
	out := make([]string, 0, f.H.ClassDefsSize)
	for i := uint32(0); i < f.H.ClassDefsSize; i++ {
		out = append(out, f.TypeName(f.ClassDef(i).ClassIdx))
	}
	sort.Strings(out)
	return out
}
