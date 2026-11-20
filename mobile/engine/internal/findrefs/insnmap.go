package findrefs

import (
	"lansu/mobileengine/internal/dex"
)

// InsnMap 把指令字节偏移 O(1) 映射回方法索引。
//
// 原理（沿用 ASC 的核心洞察）：code_item 头部固定 16 字节，且每个方法至少
// 有 1 条 2 字节指令，所以以 insn_off>>4 为桶键时不同方法天然不冲突；
// 跨桶的长方法把起止之间的桶全部填上，查表即 O(1)。
//
// 相对 Python 版的改进：
//  1. 用稠密 []int32 代替 dict{int: int|list}。Python 每个 key/value 都是
//     28 字节堆对象，实测 327 万桶要 334MB；这里 4 字节/桶，12.5MB。
//  2. 共享同一指令体的方法（R8 去重）走独立的 overflow 表，主表保持标量，
//     避免 Python 版 `int | list` 联合类型带来的 isinstance 分支。
//  3. 边界验证用线性推进而不是回溯正则，见 VerifyBoundary。
type InsnMap struct {
	f *dex.File

	base    uint32  // 桶 0 对应的字节偏移
	buckets []int32 // 桶 -> 方法索引；-1 空，-2 表示落在 overflow

	// overflow: 桶 -> 共享该指令体的方法列表
	overflow map[uint32][]uint32

	// 每个方法的指令流起点（字节偏移）与长度（字节）
	methodStart map[uint32]uint32
	methodEnd   map[uint32]uint32

	// 扫描游标：验证时单调前移，把总代价摊销成 O(n)
	cursor map[uint32]uint32

	CodeStart uint32
	CodeEnd   uint32
	NumMethod int
}

// BuildInsnMap 遍历所有 class_data，建立指令偏移到方法的映射。
func BuildInsnMap(f *dex.File) *InsnMap {
	im := &InsnMap{
		f:           f,
		overflow:    make(map[uint32][]uint32),
		methodStart: make(map[uint32]uint32, f.NumClassDefs()*8),
		methodEnd:   make(map[uint32]uint32, f.NumClassDefs()*8),
		cursor:      make(map[uint32]uint32),
	}

	type span struct {
		start, end uint32 // 字节偏移
		midx       uint32
	}
	spans := make([]span, 0, f.NumClassDefs()*8)
	minOff, maxOff := ^uint32(0), uint32(0)

	visit := func(m dex.EncodedMethod) {
		if m.CodeOff == 0 {
			return
		}
		ci := f.CodeItem(m.CodeOff)
		if ci == nil || ci.InsnsSize == 0 {
			return
		}
		start := ci.InsnsOff
		end := start + ci.InsnsSize*2
		spans = append(spans, span{start: start, end: end, midx: m.MethodIdx})
		if start < minOff {
			minOff = start
		}
		if end > maxOff {
			maxOff = end
		}
	}

	// 优先走 map_list 的 class_data 段，一次性顺序解析；缺失时回退按 class_def 遍历。
	// （Python 版这里的回退分支引用了未定义的 buf，必然 NameError；Go 里这条路径实测可用。）
	if mi, ok := f.MapItemOf(dex.TypeClassDataItem); ok && mi.Size > 0 {
		if mi.Offset == 0 || uint64(mi.Offset)+uint64(mi.Size)*4 > uint64(len(f.Buf)) {
			panic(&dex.ParseError{Offset: int(mi.Offset), Detail: "class_data map count exceeds remaining data"})
		}
		off := mi.Offset
		for i := uint32(0); i < mi.Size; i++ {
			cd, next := f.ClassDataAt(off)
			for _, m := range cd.DirectMethods {
				visit(m)
			}
			for _, m := range cd.VirtualMethods {
				visit(m)
			}
			off = next
		}
	} else {
		for i := uint32(0); i < f.NumClassDefs(); i++ {
			cd := f.ClassData(f.ClassDef(i).ClassDataOff)
			for _, m := range cd.DirectMethods {
				visit(m)
			}
			for _, m := range cd.VirtualMethods {
				visit(m)
			}
		}
	}

	if len(spans) == 0 {
		im.buckets = nil
		return im
	}

	im.base = minOff &^ 0xF
	im.CodeStart = minOff
	im.CodeEnd = maxOff
	nb := int((maxOff-im.base)>>4) + 1
	im.buckets = make([]int32, nb)
	for i := range im.buckets {
		im.buckets[i] = -1
	}

	for _, s := range spans {
		im.methodStart[s.midx] = s.start
		im.methodEnd[s.midx] = s.end
		b0 := (s.start - im.base) >> 4
		b1 := (s.end - 1 - im.base) >> 4
		for b := b0; b <= b1 && int(b) < nb; b++ {
			switch cur := im.buckets[b]; {
			case cur == -1:
				im.buckets[b] = int32(s.midx)
			case cur == -2:
				im.overflow[b] = append(im.overflow[b], s.midx)
			default:
				// R8 会让多个方法共用同一段指令体，此时桶冲突是合法的
				im.overflow[b] = []uint32{uint32(cur), s.midx}
				im.buckets[b] = -2
			}
		}
	}
	im.NumMethod = len(spans)
	return im
}

// Lookup 返回落在给定字节偏移上的方法索引（可能多个，R8 指令体去重所致）。
func (im *InsnMap) Lookup(byteOff uint32) []uint32 {
	if im.buckets == nil || byteOff < im.base || byteOff >= im.CodeEnd {
		return nil
	}
	b := (byteOff - im.base) >> 4
	if int(b) >= len(im.buckets) {
		return nil
	}
	switch v := im.buckets[b]; {
	case v == -1:
		return nil
	case v == -2:
		return im.overflow[b]
	default:
		return []uint32{uint32(v)}
	}
}

// VerifyBoundary 判断 byteOff 是否落在 midx 方法的真实指令边界上。
//
// 字节级扫描必然产生误匹配（操作数里恰好出现 opcode 值），必须验证。
// Python 版用 atomic group 正则 `(?>(?:...)*)` 从方法起点 fullmatch；
// Go 的 RE2 不支持 atomic group，这里直接按指令长度表线性推进——
// 无回溯、天然处理 payload 伪指令，而且更快。
//
// 调用方按偏移递增顺序调用时，游标会单调前移，总代价摊销为 O(方法字节数)。
func (im *InsnMap) VerifyBoundary(midx, byteOff uint32) bool {
	start, ok := im.methodStart[midx]
	if !ok || byteOff < start {
		return false
	}
	end := im.methodEnd[midx]
	if byteOff >= end {
		return false
	}
	insns := im.f.Buf[start:end]

	// 从游标继续推进；游标不可用时回到方法起点
	cur := im.cursor[midx]
	if cur > byteOff-start {
		cur = 0
	}
	pc := cur
	limit := byteOff - start
	for pc < limit {
		step := dex.InsnSizeAt(insns, pc/2)
		if step <= 0 {
			return false
		}
		pc += uint32(step) * 2
	}
	if pc != limit {
		// 落在指令中间（操作数）——误匹配
		return false
	}
	im.cursor[midx] = pc
	// 还要排除 payload 区域：payload 里的字节不是指令
	if dex.IsPayloadAt(insns, pc/2) {
		return false
	}
	return true
}

// ResetCursors 清空验证游标（换一批查询时调用）。
func (im *InsnMap) ResetCursors() {
	if len(im.cursor) > 0 {
		im.cursor = make(map[uint32]uint32, len(im.cursor))
	}
}

// MemBytes 返回主表占用的字节数，用于对比 Python 版的内存开销。
func (im *InsnMap) MemBytes() int { return len(im.buckets) * 4 }
