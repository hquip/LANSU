// Package axml 解析 Android 的二进制 XML（AXML），把 AndroidManifest.xml
// 之类的编译产物还原成可读的文本 XML。
//
// 原版 ASC 这一步调的是 androguard 的 AXMLPrinter。Go 生态里没有等价物，
// 所以照着 AOSP 的 ResourceTypes.h 从零实现。
//
// 输入是**完全不可信**的：加固壳会故意构造畸形 AXML 来让解析器崩溃或死循环
// （超长字符串、自指的 chunk size、越界的 string ref 都是常见手法）。
// 所以这里的原则是：任何一处读越界都不 panic，而是记下 bad 标记继续走，
// 由调用方在边界上统一判断。宁可输出一份不完整的 XML，也不能让整个进程倒下。
package axml

import "encoding/binary"

// reader 是带边界检查的小端读取器。
//
// 越界不 panic 也不返回 error，而是返回零值并置 bad —— AXML 的解析路径上
// 有几十处连续读取，每一处都写 `if err != nil` 会把真正的结构逻辑淹掉。
// 置位法让调用方在 chunk 边界上检查一次就够。
type reader struct {
	b   []byte
	off int
	bad bool
}

func newReader(b []byte) *reader { return &reader{b: b} }

// has 判断从当前位置起还有没有 n 个字节可读。
func (r *reader) has(n int) bool {
	return !r.bad && n >= 0 && r.off+n <= len(r.b)
}

func (r *reader) u8() uint8 {
	if !r.has(1) {
		r.bad = true
		return 0
	}
	v := r.b[r.off]
	r.off++
	return v
}

func (r *reader) u16() uint16 {
	if !r.has(2) {
		r.bad = true
		return 0
	}
	v := binary.LittleEndian.Uint16(r.b[r.off:])
	r.off += 2
	return v
}

func (r *reader) u32() uint32 {
	if !r.has(4) {
		r.bad = true
		return 0
	}
	v := binary.LittleEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

// seek 跳到绝对偏移。越界时置 bad 而不是把 off 停在半路 ——
// 停在半路的话后续读取会读到错位的字段，产出看似合理实则全错的 XML。
func (r *reader) seek(off int) {
	if off < 0 || off > len(r.b) {
		r.bad = true
		return
	}
	r.off = off
}

// slice 取 [off, off+n) 的子切片，越界返回 nil。
func (r *reader) slice(off, n int) []byte {
	if off < 0 || n < 0 || off+n > len(r.b) {
		return nil
	}
	return r.b[off : off+n]
}

// ---------- chunk 头 ----------

// 各类 chunk 的类型码，取自 AOSP ResourceTypes.h。
const (
	chunkStringPool  = 0x0001
	chunkXML         = 0x0003
	chunkXMLStartNS  = 0x0100
	chunkXMLEndNS    = 0x0101
	chunkXMLStartTag = 0x0102
	chunkXMLEndTag   = 0x0103
	chunkXMLCData    = 0x0104
	chunkXMLResMap   = 0x0180
)

// chunkHeader 是所有 chunk 共有的 8 字节头。
type chunkHeader struct {
	typ        uint16
	headerSize uint16
	size       uint32
	start      int // 本 chunk 在缓冲区里的起始偏移
}

// readChunkHeader 读一个 chunk 头并做自洽性检查。
//
// size 必须至少覆盖头本身，否则「跳到下一个 chunk」会原地不动 —— 那是死循环，
// 而畸形样本里 size=0 是最常见的一种构造。headerSize 同理。
func readChunkHeader(r *reader) (chunkHeader, bool) {
	h := chunkHeader{start: r.off}
	h.typ = r.u16()
	h.headerSize = r.u16()
	h.size = r.u32()
	if r.bad {
		return h, false
	}
	if int(h.headerSize) < 8 || uint32(h.headerSize) > h.size {
		return h, false
	}
	if h.size < 8 || h.start+int(h.size) > len(r.b) {
		return h, false
	}
	return h, true
}

// end 返回本 chunk 的结束偏移。
func (h chunkHeader) end() int { return h.start + int(h.size) }
