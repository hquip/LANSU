package findrefs

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strings"

	"lansu/mobileengine/internal/dex"
)

var le = binary.LittleEndian

// Kind 是查询类型。
type Kind string

const (
	KindString Kind = "string"
	KindType   Kind = "type"
	KindMethod Kind = "method"
	KindField  Kind = "field"
)

// Query 描述一次引用查询。
type Query struct {
	Kind Kind
	// string/type: 模糊子串
	Value string
	// method/field: 类名与成员名，任一可空
	Class      string
	ClassFuzzy bool
	Name       string
}

// Hit 是一条命中记录。
type Hit struct {
	DexName    string
	MethodIdx  uint32
	MethodDesc string
	Matched    []string // 命中的具体目标（字符串内容/类型名/方法名…）
}

// Searcher 在单个 DEX 上执行查询。
type Searcher struct {
	f  *dex.File
	im *InsnMap
}

// New 创建搜索器。InsnMap 惰性构建。
func New(f *dex.File) *Searcher { return &Searcher{f: f} }

func (s *Searcher) insnMap() *InsnMap {
	if s.im == nil {
		s.im = BuildInsnMap(s.f)
	}
	return s.im
}

// Search 执行查询并返回按方法聚合的命中列表。
func (s *Searcher) Search(q Query) []Hit {
	idxs := s.locate(q)
	if len(idxs) == 0 {
		return nil
	}
	return s.scanAndResolve(q.Kind, idxs)
}

// ---------- 阶段一：把查询解析成常量池索引集合 ----------

func (s *Searcher) locate(q Query) map[uint32]bool {
	switch q.Kind {
	case KindString:
		return s.locateStrings(q.Value)
	case KindType:
		return s.locateTypes(q.Value)
	case KindMethod:
		return s.locateMethods(q)
	case KindField:
		return s.locateFields(q)
	}
	return nil
}

// locateStrings 在 string data 区做一次子串扫描，再精确反查 idx。
//
// Python 版靠「下一个字符串的 idx 减 1」反推，依赖 string data 的物理顺序
// 与 idx 顺序严格一致（作者自己注释了 might buggy）。这里改成对
// (data_off -> idx) 建有序索引后二分，不依赖该假设，加固样本上也正确。
func (s *Searcher) locateStrings(pattern string) map[uint32]bool {
	f := s.f
	n := f.NumStrings()
	if n == 0 || pattern == "" {
		return nil
	}
	type ent struct {
		off uint32
		idx uint32
	}
	ents := make([]ent, n)
	minOff, maxOff := ^uint32(0), uint32(0)
	for i := uint32(0); i < n; i++ {
		o := f.StringDataOff(i)
		ents[i] = ent{off: o, idx: i}
		if o < minOff {
			minOff = o
		}
		if o > maxOff {
			maxOff = o
		}
	}
	sort.Slice(ents, func(a, b int) bool { return ents[a].off < ents[b].off })

	// 扫描范围：整个 string data 区
	end := maxOff
	// 末条字符串的长度未知，向后放宽到缓冲末尾（受 buf 长度约束）
	if int(end) < len(f.Buf) {
		end = uint32(len(f.Buf))
	}
	if minOff >= end {
		return nil
	}
	region := f.Buf[minOff:end]
	// 关键：DEX 里存的是 MUTF-8，不是 UTF-8。NUL 编码成 0xC0 0x80，
	// 增补平面字符编码成 CESU-8 代理对。直接拿 []byte(pattern) 去搜
	// 会在含这些字符的字符串上漏命中，所以查询串也要先转成 MUTF-8。
	needle := dex.EncodeMUTF8(pattern)

	out := make(map[uint32]bool)
	pos := 0
	for {
		rel := bytes.Index(region[pos:], needle)
		if rel < 0 {
			break
		}
		abs := minOff + uint32(pos+rel)
		pos += rel + 1
		// 二分找到包含该偏移的字符串条目
		k := sort.Search(len(ents), func(i int) bool { return ents[i].off > abs })
		if k == 0 {
			continue
		}
		e := ents[k-1]
		// 校验命中确实落在该字符串的内容范围内
		raw := f.RawString(e.idx)
		if len(raw) == 0 {
			continue
		}
		dataStart := e.off + uint32(dex.ULEB128Len(f.Buf, int(e.off)))
		if abs < dataStart || abs+uint32(len(needle)) > dataStart+uint32(len(raw)) {
			continue
		}
		out[e.idx] = true
	}
	return out
}

func (s *Searcher) locateTypes(pattern string) map[uint32]bool {
	f := s.f
	norm := normalizeTypeQuery(pattern)
	out := make(map[uint32]bool)
	for i := uint32(0); i < f.NumTypes(); i++ {
		if strings.Contains(f.TypeName(i), norm) {
			out[i] = true
		}
	}
	return out
}

func (s *Searcher) locateMethods(q Query) map[uint32]bool {
	f := s.f
	out := make(map[uint32]bool)
	clsWant, clsExact := prepClass(q.Class, q.ClassFuzzy)
	for i := uint32(0); i < f.NumMethods(); i++ {
		m := f.MethodID(i)
		if q.Name != "" && !strings.Contains(f.String(m.NameIdx), q.Name) {
			continue
		}
		if clsWant != "" && !matchClass(f.TypeName(uint32(m.ClassIdx)), clsWant, clsExact) {
			continue
		}
		out[i] = true
	}
	return out
}

func (s *Searcher) locateFields(q Query) map[uint32]bool {
	f := s.f
	out := make(map[uint32]bool)
	clsWant, clsExact := prepClass(q.Class, q.ClassFuzzy)
	for i := uint32(0); i < f.NumFields(); i++ {
		fl := f.FieldID(i)
		if q.Name != "" && !strings.Contains(f.String(fl.NameIdx), q.Name) {
			continue
		}
		if clsWant != "" && !matchClass(f.TypeName(uint32(fl.ClassIdx)), clsWant, clsExact) {
			continue
		}
		out[i] = true
	}
	return out
}

func prepClass(cls string, fuzzy bool) (string, bool) {
	if cls == "" {
		return "", false
	}
	if fuzzy {
		return strings.ReplaceAll(cls, ".", "/"), false
	}
	return FormatClassName(cls), true
}

func matchClass(actual, want string, exact bool) bool {
	if exact {
		return actual == want
	}
	return strings.Contains(actual, want)
}

func normalizeTypeQuery(p string) string {
	if strings.HasPrefix(p, "L") && strings.HasSuffix(p, ";") {
		return p
	}
	return strings.ReplaceAll(p, ".", "/")
}

// FormatClassName 把 com.foo.Bar 规范化成 Lcom/foo/Bar;。
func FormatClassName(name string) string {
	if name == "" {
		return ""
	}
	if strings.HasPrefix(name, "L") && strings.HasSuffix(name, ";") && strings.Contains(name, "/") {
		return name
	}
	n := strings.ReplaceAll(name, ".", "/")
	if !strings.HasPrefix(n, "L") {
		n = "L" + n
	}
	if !strings.HasSuffix(n, ";") {
		n += ";"
	}
	return n
}

// ---------- 阶段二：字节扫描 + O(1) 归属 + 边界验证 ----------

type rawHit struct {
	byteOff uint32
	refIdx  uint32
}

// scanGrouped 扫描 code_item 区找出引用给定索引的指令，按方法聚合。
func (s *Searcher) scanGrouped(kind Kind, idxs map[uint32]bool) map[uint32]map[uint32]bool {
	im := s.insnMap()
	if im.buckets == nil {
		return nil
	}
	table, ok := dex.RefTableFor(string(kind))
	if !ok {
		return nil
	}
	handleRefs, siteRefs := s.indirectRefs(kind, idxs)

	buf := s.f.Buf
	start, end := im.CodeStart, im.CodeEnd
	if end > uint32(len(buf)) {
		end = uint32(len(buf))
	}
	region := buf[start:end]

	// 单次线性扫描 + 256 项查找表。
	// 这里刻意不用 regexp：Go 的 RE2 在这种字符集场景比查表慢，
	// 且不支持原版用来做边界验证的 atomic group。
	hits := make([]rawHit, 0, 256)
	n := len(region)
	for i := 0; i < n; i++ {
		op := region[i]
		var indirect map[uint32][]uint32
		switch op {
		case 0xfe: // const-method-handle
			indirect = handleRefs
		case 0xfc, 0xfd: // invoke-custom[/range]
			indirect = siteRefs
		}
		if !table[op] && len(indirect) == 0 {
			continue
		}
		w := dex.OpRefWidth[op]
		if indirect != nil {
			w = 2
		}
		if w == 0 {
			continue
		}
		if i+2+int(w) > n {
			break
		}
		var ref uint32
		if w == 2 {
			ref = uint32(le.Uint16(region[i+2:]))
		} else {
			ref = le.Uint32(region[i+2:])
		}
		if indirect != nil {
			for _, target := range indirect[ref] {
				hits = append(hits, rawHit{byteOff: start + uint32(i), refIdx: target})
			}
		} else if idxs[ref] {
			hits = append(hits, rawHit{byteOff: start + uint32(i), refIdx: ref})
		}
	}
	if len(hits) == 0 {
		return nil
	}

	// 归属 + 验证。hits 已按偏移递增，验证游标可摊销。
	im.ResetCursors()
	grouped := make(map[uint32]map[uint32]bool)
	for _, h := range hits {
		for _, midx := range im.Lookup(h.byteOff) {
			if !im.VerifyBoundary(midx, h.byteOff) {
				continue
			}
			g := grouped[midx]
			if g == nil {
				g = make(map[uint32]bool)
				grouped[midx] = g
			}
			g[h.refIdx] = true
		}
	}
	if len(grouped) == 0 {
		return nil
	}
	return grouped
}

// scanAndResolve 在 scanGrouped 之上做名字解析与排序输出。
func (s *Searcher) scanAndResolve(kind Kind, idxs map[uint32]bool) []Hit {
	grouped := s.scanGrouped(kind, idxs)
	if len(grouped) == 0 {
		return nil
	}

	mids := make([]uint32, 0, len(grouped))
	for m := range grouped {
		mids = append(mids, m)
	}
	sort.Slice(mids, func(a, b int) bool { return mids[a] < mids[b] })

	out := make([]Hit, 0, len(mids))
	for _, m := range mids {
		refs := grouped[m]
		names := make([]string, 0, len(refs))
		ids := make([]uint32, 0, len(refs))
		for r := range refs {
			ids = append(ids, r)
		}
		sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
		for _, r := range ids {
			names = append(names, s.describeRef(kind, r))
		}
		out = append(out, Hit{
			DexName:    s.f.Name,
			MethodIdx:  m,
			MethodDesc: s.f.MethodFullName(m),
			Matched:    names,
		})
	}
	return out
}

func (s *Searcher) describeRef(kind Kind, idx uint32) string {
	switch kind {
	case KindString:
		return s.f.String(idx)
	case KindType:
		return s.f.TypeName(idx)
	case KindMethod:
		return s.f.MethodFullName(idx)
	case KindField:
		return s.f.FieldFullName(idx)
	}
	return ""
}

// Format 把命中格式化成一行（与原版 CLI 输出保持同构）。
func (h Hit) Format() string {
	return h.DexName + " | " + h.MethodDesc + " | matched=(" + strings.Join(h.Matched, "; ") + ")"
}
