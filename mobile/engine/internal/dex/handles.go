package dex

// MethodHandle is a DEX method_handle_item. Types 0..3 are field accessors;
// types 4..8 are method invokers.
type MethodHandle struct {
	Type      uint16
	MemberIdx uint16
}

func (h MethodHandle) RefIdx() (uint32, IndexType) {
	if h.Type <= 3 {
		return uint32(h.MemberIdx), IndexFieldRef
	}
	return uint32(h.MemberIdx), IndexMethodRef
}

// mappedTable validates optional tables whose locations exist only in map_list.
func (f *File) mappedTable(typ uint16, itemSize uint32) (MapItem, bool) {
	m, ok := f.MapItemOf(typ)
	if !ok || m.Size == 0 {
		return m, false
	}
	if m.Offset == 0 || m.Offset%4 != 0 || uint64(m.Offset)+uint64(m.Size)*uint64(itemSize) > uint64(len(f.Buf)) {
		panic(malformed(int(m.Offset), "mapped table count exceeds remaining data or is misaligned"))
	}
	return m, true
}

// MethodHandles reads the optional method_handles table with bounds checks.
func (f *File) MethodHandles() []MethodHandle {
	m, ok := f.mappedTable(TypeMethodHandleItem, 8)
	if !ok {
		return nil
	}
	out := make([]MethodHandle, m.Size)
	for i := range out {
		p := int(m.Offset) + i*8
		h := MethodHandle{Type: le.Uint16(f.Buf[p:]), MemberIdx: le.Uint16(f.Buf[p+4:])}
		idx, kind := h.RefIdx()
		if h.Type > 8 || (kind == IndexFieldRef && idx >= f.NumFields()) || (kind == IndexMethodRef && idx >= f.NumMethods()) {
			panic(malformed(p, "invalid method handle type or member index"))
		}
		out[i] = h
	}
	return out
}

// CallSites reads the constant arguments attached to each invoke-custom site.
func (f *File) CallSites() [][]EncodedValue {
	m, ok := f.mappedTable(TypeCallSiteIDItem, 4)
	if !ok {
		return nil
	}
	out := make([][]EncodedValue, m.Size)
	for i := range out {
		p := int(m.Offset) + i*4
		off := le.Uint32(f.Buf[p:])
		if off == 0 || uint64(off) >= uint64(len(f.Buf)) {
			panic(malformed(p, "call site offset out of range"))
		}
		out[i], _ = f.readEncodedArrayAt(int(off))
	}
	return out
}
