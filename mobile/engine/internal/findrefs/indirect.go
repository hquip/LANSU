package findrefs

import "lansu/mobileengine/internal/dex"

// indirectRefs translates handle/call-site indices to the member or constant
// indices requested by the query. The code scan still validates instruction
// boundaries before accepting these references.
func (s *Searcher) indirectRefs(kind Kind, idxs map[uint32]bool) (map[uint32][]uint32, map[uint32][]uint32) {
	f := s.f
	handles := f.MethodHandles()
	handleRefs := make(map[uint32][]uint32)
	for i, h := range handles {
		idx, refKind := h.RefIdx()
		if idxs[idx] && ((kind == KindMethod && refKind == dex.IndexMethodRef) || (kind == KindField && refKind == dex.IndexFieldRef)) {
			handleRefs[uint32(i)] = []uint32{idx}
		}
	}

	siteRefs := make(map[uint32][]uint32)
	for i, values := range f.CallSites() {
		refs := make(map[uint32]bool)
		var visit func(dex.EncodedValue)
		visit = func(v dex.EncodedValue) {
			idx := uint32(v.I)
			switch v.Type {
			case dex.ValMethodHandle:
				if v.I < 0 || uint64(v.I) >= uint64(len(handles)) {
					panic(&dex.ParseError{Detail: "call site method handle index out of range"})
				}
				for _, target := range handleRefs[idx] {
					refs[target] = true
				}
			case dex.ValMethod:
				if kind == KindMethod && idxs[idx] {
					refs[idx] = true
				}
			case dex.ValField, dex.ValEnum:
				if kind == KindField && idxs[idx] {
					refs[idx] = true
				}
			case dex.ValType:
				if kind == KindType && idxs[idx] {
					refs[idx] = true
				}
			case dex.ValString:
				if kind == KindString && idxs[idx] {
					refs[idx] = true
				}
			case dex.ValArray:
				for _, element := range v.Arr {
					visit(element)
				}
			case dex.ValAnnotation:
				if v.Ann != nil {
					for _, value := range v.Ann.Values {
						visit(value)
					}
				}
			}
		}
		for _, v := range values {
			visit(v)
		}
		for idx := range refs {
			siteRefs[uint32(i)] = append(siteRefs[uint32(i)], idx)
		}
	}
	return handleRefs, siteRefs
}
