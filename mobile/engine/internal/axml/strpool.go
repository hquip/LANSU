package axml

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// strPool 是 AXML / ARSC 共用的字符串池。
//
// 池里的字符串有两种编码，由 flags 里的一位决定；两种的长度前缀规则还不一样
// （UTF-16 用 u16 且高位表示「再读一个 u16」，UTF-8 用 u8 且高位表示「再读一个 u8」）。
// 这里按需解码并缓存：加固样本里见过声明几十万条字符串的池，一上来全解会白白吃掉内存，
// 而实际用到的通常只有几百条。
type strPool struct {
	raw   []byte   // 整个 chunk 的字节
	offs  []uint32 // 每条字符串相对 start 的偏移
	start int      // 字符串数据区在 chunk 内的偏移
	utf8  bool

	cache []string
	done  []bool
}

const flagUTF8 = 1 << 8

// parseStringPool 解析一个字符串池 chunk。
//
// 失败时返回一个空池而不是 error：字符串池坏掉不该让整份 XML 解析失败，
// 后续所有 str() 调用会统一退化成 "" 或占位符，输出仍然有结构可读。
func parseStringPool(r *reader, h chunkHeader) *strPool {
	p := &strPool{}
	r.seek(h.start + 8)
	count := r.u32()
	_ = r.u32() // styleCount：样式只影响富文本渲染，还原纯 XML 用不上
	flags := r.u32()
	stringsStart := r.u32()
	_ = r.u32() // stylesStart
	if r.bad {
		return p
	}

	// 逐条偏移都要用来索引 raw，条数先卡一道：每条偏移占 4 字节，
	// 声明的条数如果连偏移数组都放不下，这个池就是伪造的。
	if uint64(count)*4 > uint64(h.size) {
		return p
	}
	// 偏移数组紧跟在头后面。headerSize 而不是固定的 28 —— 后续版本加过字段。
	r.seek(h.start + int(h.headerSize))
	offs := make([]uint32, 0, count)
	for i := uint32(0); i < count; i++ {
		offs = append(offs, r.u32())
	}
	if r.bad {
		return p
	}

	start := h.start + int(stringsStart)
	if start < h.start || start > h.end() {
		return p
	}
	p.raw = r.b[:h.end()] // 上界收到本 chunk 结束，越界读取一律失败
	p.offs = offs
	p.start = start
	p.utf8 = flags&flagUTF8 != 0
	p.cache = make([]string, len(offs))
	p.done = make([]bool, len(offs))
	return p
}

// str 取第 i 条字符串。越界或解码失败返回 ""。
func (p *strPool) str(i uint32) string {
	if p == nil || i >= uint32(len(p.offs)) {
		return ""
	}
	if p.done[i] {
		return p.cache[i]
	}
	s := p.decode(int(p.start) + int(p.offs[i]))
	p.cache[i] = s
	p.done[i] = true
	return s
}

// strRef 取一个字符串引用；0xFFFFFFFF 表示「无」，这在 AXML 里是常态
// （没有命名空间的属性、没有注释的节点都用它），不是错误。
func (p *strPool) strRef(i uint32) string {
	if i == 0xFFFFFFFF {
		return ""
	}
	return p.str(i)
}

func (p *strPool) decode(at int) string {
	if at < 0 || at >= len(p.raw) {
		return ""
	}
	r := &reader{b: p.raw, off: at}
	if p.utf8 {
		return p.decodeUTF8(r)
	}
	return p.decodeUTF16(r)
}

// decodeUTF8 读 UTF-8 编码的条目。
//
// 前面有两个长度：先是 UTF-16 下的字符数，再是 UTF-8 下的字节数。
// 真正该用的是后者 —— 用前者去切字节会把多字节字符拦腰截断。
func (p *strPool) decodeUTF8(r *reader) string {
	skipLen8(r) // utf16 长度，解码用不上
	n := int(readLen8(r))
	if r.bad {
		return ""
	}
	b := r.slice(r.off, n)
	if b == nil {
		return ""
	}
	// 池里的 UTF-8 未必合法：混淆器会塞入孤立代理项编码出来的字节序列。
	// 直接转 string 会让这些字节原样漏进 XML 文本，最终污染整份输出，
	// 所以这里统一换成 U+FFFD。
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "�")
}

// decodeUTF16 读 UTF-16LE 编码的条目。
func (p *strPool) decodeUTF16(r *reader) string {
	n := int(readLen16(r))
	if r.bad {
		return ""
	}
	b := r.slice(r.off, n*2)
	if b == nil {
		return ""
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(b[i*2]) | uint16(b[i*2+1])<<8
	}
	// utf16.Decode 会把落单的代理项换成 U+FFFD，正是想要的行为。
	return string(utf16.Decode(u))
}

// readLen8 读 UTF-8 条目的长度前缀：高位置 1 表示这是两字节的长度。
func readLen8(r *reader) uint32 {
	v := uint32(r.u8())
	if v&0x80 != 0 {
		v = (v&0x7F)<<8 | uint32(r.u8())
	}
	return v
}

func skipLen8(r *reader) { readLen8(r) }

// readLen16 读 UTF-16 条目的长度前缀：高位置 1 表示这是两个 u16 的长度。
func readLen16(r *reader) uint32 {
	v := uint32(r.u16())
	if v&0x8000 != 0 {
		v = (v&0x7FFF)<<16 | uint32(r.u16())
	}
	return v
}
