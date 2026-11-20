package axml

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Attr 是一个还原出来的属性。
type Attr struct {
	NS    string // 命名空间 URI，空表示无命名空间
	Name  string
	Value string
	ResID uint32 // 属性自身的资源 ID；0 表示 resource map 里没有
}

// Element 是一个还原出来的 XML 元素。
type Element struct {
	Name       string
	NS         string
	Attrs      []Attr
	Children   []*Element
	Text       string     // CDATA / 文本内容
	Line       uint32     // 源文件行号，AXML 里保留了
	namespaces *namespace // START_ELEMENT 处仍生效的 namespace chunks
}

type namespace struct {
	prefix string
	uri    string
	parent *namespace
}

// Doc 是一份解析完的二进制 XML。
type Doc struct {
	Root *Element
	// NSPrefix 是 uri -> 前缀 的便捷索引。解析出的逐元素作用域另行保存；
	// 手工构造 Doc 时，这个映射提供根元素的命名空间声明。
	NSPrefix         map[string]string
	scopedNamespaces bool
	// Truncated 表示解析中途遇到了坏数据，Root 下面是不完整的。
	// 不当成 error 返回：残缺的 manifest 也比一句「解析失败」有用得多。
	Truncated bool
}

// maxDepth 限制元素嵌套深度。
//
// 合法的 manifest 撑死七八层，而畸形样本可以用几万个未闭合的 START_ELEMENT
// 把栈撑爆。解析本身是迭代的不会栈溢出，但序列化是递归的 —— 上限卡在这里，
// 两边都省事。
const maxDepth = 256

// IsBinaryXML 判断一段数据是不是 AXML。
//
// 只认头两个字节的 chunk 类型，不看扩展名：APK 里的 res/*.xml 是二进制，
// 而有些工具打包时会塞进明文 XML，两者要能区分开。
func IsBinaryXML(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	return uint16(data[0])|uint16(data[1])<<8 == chunkXML
}

// Parse 解析二进制 XML。
func Parse(data []byte) (*Doc, error) {
	if len(data) < 8 {
		return nil, errors.New("数据太短，不是二进制 XML")
	}
	r := newReader(data)
	h, ok := readChunkHeader(r)
	if !ok || h.typ != chunkXML {
		return nil, fmt.Errorf("不是二进制 XML（chunk 类型 0x%04x）", h.typ)
	}

	doc := &Doc{NSPrefix: map[string]string{}, scopedNamespaces: true}
	var namespaces *namespace
	var pool *strPool
	var resMap []uint32

	// 元素栈。根用一个哨兵节点兜着：畸形文件里可以出现多个顶层元素，
	// 没有哨兵的话第二个就无处安放，只能丢掉。
	sentinel := &Element{}
	stack := []*Element{sentinel}

	off := h.start + int(h.headerSize)
	for off < h.end() {
		r.seek(off)
		if r.bad {
			doc.Truncated = true
			break
		}
		ch, ok := readChunkHeader(r)
		if !ok {
			doc.Truncated = true
			break
		}
		switch ch.typ {
		case chunkStringPool:
			pool = parseStringPool(r, ch)
		case chunkXMLResMap:
			resMap = parseResMap(r, ch)
		case chunkXMLStartNS:
			prefix, uri := parseNamespace(r, ch, pool)
			namespaces = &namespace{prefix: prefix, uri: uri, parent: namespaces}
			if uri != "" {
				doc.NSPrefix[uri] = prefix
			}
		case chunkXMLEndNS:
			prefix, uri := parseNamespace(r, ch, pool)
			// 同一前缀可在子树里重绑定。移走最近的一次声明后，
			// 外层声明重新生效；不同前缀也可以指向同一 URI。
			namespaces = endNamespace(namespaces, prefix, uri)
		case chunkXMLStartTag:
			el := parseStartTag(r, ch, pool, resMap)
			if el == nil {
				doc.Truncated = true
				break
			}
			el.namespaces = namespaces
			parent := stack[len(stack)-1]
			parent.Children = append(parent.Children, el)
			if len(stack) < maxDepth {
				stack = append(stack, el)
			} else {
				// 深度超限：不再入栈，后续子元素会挂到当前层。
				// 标记为截断，让调用方知道这份输出不完整。
				doc.Truncated = true
			}
		case chunkXMLEndTag:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case chunkXMLCData:
			if txt := parseCData(r, ch, pool); txt != "" {
				cur := stack[len(stack)-1]
				cur.Text += txt
			}
		}
		off = ch.end()
	}

	if len(sentinel.Children) == 0 {
		return nil, errors.New("二进制 XML 里没有元素")
	}
	doc.Root = sentinel.Children[0]
	if len(sentinel.Children) > 1 {
		// 多个顶层元素不是合法 XML。保留第一个，但要说出来。
		doc.Truncated = true
	}
	return doc, nil
}

// parseResMap 读 resource map：下标是字符串池的序号，值是该属性的资源 ID。
func parseResMap(r *reader, h chunkHeader) []uint32 {
	r.seek(h.start + int(h.headerSize))
	n := (int(h.size) - int(h.headerSize)) / 4
	if n < 0 {
		return nil
	}
	out := make([]uint32, 0, n)
	for i := 0; i < n; i++ {
		v := r.u32()
		if r.bad {
			break
		}
		out = append(out, v)
	}
	return out
}

func parseNamespace(r *reader, h chunkHeader, p *strPool) (prefix, uri string) {
	r.seek(h.start + int(h.headerSize))
	pi := r.u32()
	ui := r.u32()
	if r.bad {
		return "", ""
	}
	return p.strRef(pi), p.strRef(ui)
}

func endNamespace(scope *namespace, prefix, uri string) *namespace {
	// 持久链表让每个元素用 O(1) 空间保存作用域快照；END_NS 不会修改
	// 已解析元素的快照。通常声明按后进先出关闭，不需要重建任何节点。
	var inner []namespace
	for n := scope; n != nil; n = n.parent {
		if n.prefix == prefix && n.uri == uri {
			scope = n.parent
			for i := len(inner) - 1; i >= 0; i-- {
				scope = &namespace{prefix: inner[i].prefix, uri: inner[i].uri, parent: scope}
			}
			return scope
		}
		inner = append(inner, *n)
	}
	return scope
}

func parseStartTag(r *reader, h chunkHeader, p *strPool, resMap []uint32) *Element {
	r.seek(h.start + 8)
	line := r.u32()
	_ = r.u32() // comment
	nsIdx := r.u32()
	nameIdx := r.u32()
	attrStart := r.u16()
	attrSize := r.u16()
	attrCount := r.u16()
	if r.bad {
		return nil
	}

	el := &Element{
		NS:   p.strRef(nsIdx),
		Name: p.strRef(nameIdx),
		Line: line,
	}
	if el.Name == "" {
		el.Name = "unknown"
	}

	// attrStart 是相对于 attrExt 起点（即 node 头之后）的偏移。
	// attrSize 理论上恒为 20，但畸形文件会改它 —— 照着它走而不是写死 20，
	// 同时卡一个下限，否则 0 会让循环原地打转。
	if attrSize < 20 {
		return el
	}
	base := h.start + 16 + int(attrStart)
	for i := 0; i < int(attrCount); i++ {
		at := base + i*int(attrSize)
		if at+20 > h.end() {
			break
		}
		r.seek(at)
		aNS := r.u32()
		aName := r.u32()
		aRaw := r.u32()
		v := readResValue(r)
		if r.bad {
			break
		}
		a := Attr{
			NS:    p.strRef(aNS),
			Name:  p.strRef(aName),
			Value: v.format(p, aRaw),
		}
		if int(aName) < len(resMap) {
			a.ResID = resMap[aName]
		}
		if a.Name == "" {
			// 名字被抹掉了（混淆器的常见手法）。这时只有资源 ID 可用。
			// 不去猜属性名 —— 猜错了输出看着像真的，比留个占位符有害得多。
			if a.ResID != 0 {
				a.Name = fmt.Sprintf("attr_0x%08x", a.ResID)
			} else {
				a.Name = fmt.Sprintf("attr_%d", i)
			}
		}
		el.Attrs = append(el.Attrs, a)
	}
	return el
}

func parseCData(r *reader, h chunkHeader, p *strPool) string {
	r.seek(h.start + int(h.headerSize))
	idx := r.u32()
	if r.bad {
		return ""
	}
	return p.strRef(idx)
}

// ---------- 序列化 ----------

// XML 把文档还原成带缩进的文本 XML。
func (d *Doc) XML() string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	if d.Truncated {
		b.WriteString("<!-- 注意：源数据有损坏，以下内容不完整 -->\n")
	}
	if d.Root != nil {
		d.writeElem(&b, d.Root, 0, true, nil)
	}
	return b.String()
}

const xmlNamespace = "http://www.w3.org/XML/1998/namespace"

func (d *Doc) writeElem(b *strings.Builder, e *Element, depth int, root bool, parentNS map[string]string) {
	if depth > maxDepth {
		return
	}
	ind := strings.Repeat("    ", depth)
	ns := map[string]string{"xml": xmlNamespace}
	if d.scopedNamespaces {
		for decl := e.namespaces; decl != nil; decl = decl.parent {
			if _, bound := ns[decl.prefix]; !bound && decl.prefix != "xmlns" {
				ns[decl.prefix] = decl.uri
			}
		}
	} else if root {
		for _, decl := range nsPairs(d.NSPrefix) {
			if decl[1] != "xmlns" && decl[1] != "xml" {
				ns[decl[1]] = decl[0]
			}
		}
	} else {
		for prefix, uri := range parentNS {
			ns[prefix] = uri
		}
	}
	// 缺少默认声明时清除继承的默认命名空间；它只影响元素，不影响属性。
	if _, ok := ns[""]; !ok && parentNS[""] != "" {
		ns[""] = ""
	}
	name := qualifiedName(ns, e.NS, e.Name, false)
	attrs := make([]string, len(e.Attrs))
	for i, a := range e.Attrs {
		attrs[i] = qualifiedName(ns, a.NS, a.Name, true) + "=\"" + escapeAttr(a.Value) + "\""
	}
	b.WriteString(ind + "<" + name)

	// 声明写在所属元素上，子元素只写变化。属性 QName 的解析可能补出前缀，
	// 因此必须先确定所有 QName，再输出声明。
	prefixes := make([]string, 0, len(ns))
	for prefix := range ns {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	for _, prefix := range prefixes {
		uri := ns[prefix]
		if prefix == "xml" || parentNS[prefix] == uri {
			continue
		}
		decl := "xmlns"
		if prefix != "" {
			decl += ":" + prefix
		}
		b.WriteString("\n" + ind + "    " + decl + "=\"" + escapeAttr(uri) + "\"")
	}

	multi := len(e.Attrs) > 2
	for _, s := range attrs {
		if multi || root {
			b.WriteString("\n" + ind + "    " + s)
		} else {
			b.WriteString(" " + s)
		}
	}

	text := e.Text
	if len(e.Children) == 0 && text == "" {
		b.WriteString(" />\n")
		return
	}
	b.WriteString(">")
	if text != "" && len(e.Children) == 0 {
		b.WriteString(escapeText(text) + "</" + name + ">\n")
		return
	}
	b.WriteString("\n")
	if text != "" {
		b.WriteString(ind + "    " + escapeText(text) + "\n")
	}
	for _, c := range e.Children {
		d.writeElem(b, c, depth+1, false, ns)
	}
	b.WriteString(ind + "</" + name + ">\n")
}

// qualifiedName 默认命名空间只用于元素。只有默认声明的 URI 若用于属性，
// 需补出非空前缀，否则属性会悄悄丢失命名空间。
func qualifiedName(scope map[string]string, uri, name string, attr bool) string {
	if uri == "" {
		if !attr && scope[""] != "" {
			scope[""] = ""
		}
		return name
	}
	if !attr && scope[""] == uri {
		return name
	}
	var prefixes []string
	for prefix, ns := range scope {
		if prefix != "" && ns == uri {
			prefixes = append(prefixes, prefix)
		}
	}
	if len(prefixes) != 0 {
		sort.Strings(prefixes)
		return prefixes[0] + ":" + name
	}
	for i := 1; ; i++ {
		prefix := fmt.Sprintf("ns%d", i)
		if _, exists := scope[prefix]; !exists {
			scope[prefix] = uri
			return prefix + ":" + name
		}
	}
}

// nsPairs 返回 [uri, prefix] 列表，按前缀排序，让输出稳定。
// map 遍历顺序随机，不排的话同一个文件每次打出来的 xmlns 行序都不一样。
func nsPairs(m map[string]string) [][2]string {
	out := make([][2]string, 0, len(m))
	for uri, prefix := range m {
		out = append(out, [2]string{uri, prefix})
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (out[j][1] < out[j-1][1] || out[j][1] == out[j-1][1] && out[j][0] < out[j-1][0]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func escapeText(s string) string {
	if !strings.ContainsAny(s, "&<>\r") {
		return s
	}
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#13;")
	return r.Replace(s)
}

func escapeAttr(s string) string {
	if !strings.ContainsAny(s, "&<>\"\n\t\r") {
		return s
	}
	// XML 1.0 会把属性里的字面换行、制表符和回车归一化成空格。
	// 数字字符引用在归一化之后解码，才能保留 AXML 中的原始值。
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "\n", "&#10;", "\t", "&#9;", "\r", "&#13;")
	return r.Replace(s)
}

// ---------- 便捷查询 ----------

// Attr 取元素上某个属性的值，名字不带命名空间前缀。
func (e *Element) Attr(name string) string {
	for _, a := range e.Attrs {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}

// Find 深度优先找第一个同名子元素。
func (e *Element) Find(name string) *Element {
	for _, c := range e.Children {
		if c.Name == name {
			return c
		}
		if got := c.Find(name); got != nil {
			return got
		}
	}
	return nil
}

// FindAll 找出所有同名后代元素。
func (e *Element) FindAll(name string) []*Element {
	var out []*Element
	var walk func(*Element, int)
	walk = func(n *Element, depth int) {
		if depth > maxDepth {
			return
		}
		for _, c := range n.Children {
			if c.Name == name {
				out = append(out, c)
			}
			walk(c, depth+1)
		}
	}
	walk(e, 0)
	return out
}
