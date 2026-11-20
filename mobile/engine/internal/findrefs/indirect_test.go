package findrefs

import (
	"errors"
	"testing"

	"lansu/mobileengine/internal/dex"
)

func indirectFixture(t *testing.T, insns []byte) *dex.File {
	t.Helper()
	const (
		stringIDs = dex.HeaderSize
		typeIDs   = stringIDs + 7*4
		fieldIDs  = typeIDs + 2*4
		methodIDs = fieldIDs + 8
		classDefs = methodIDs + 3*8
		handles   = classDefs + 32
		callIDs   = handles + 3*8
		code      = callIDs + 4
	)
	buf := make([]byte, code+dex.CodeItemHdr+len(insns))
	le.PutUint16(buf[code:], 1)
	le.PutUint32(buf[code+12:], uint32(len(insns)/2))
	copy(buf[code+dex.CodeItemHdr:], insns)
	classData := uint32(len(buf))
	buf = append(buf, 0, 0, 1, 0, 1, dex.AccPublic|dex.AccStatic)
	buf = dex.AppendULEB128(buf, code)
	le.PutUint32(buf[classDefs+24:], classData)
	for i, nameIdx := range []uint32{2, 3, 6} {
		le.PutUint32(buf[methodIDs+i*8+4:], nameIdx)
	}
	le.PutUint32(buf[fieldIDs+4:], 5)
	le.PutUint32(buf[typeIDs+4:], 1)
	for i, h := range []dex.MethodHandle{{Type: 4, MemberIdx: 0}, {Type: 4, MemberIdx: 2}, {Type: 1, MemberIdx: 0}} {
		le.PutUint16(buf[handles+i*8:], h.Type)
		le.PutUint16(buf[handles+i*8+4:], h.MemberIdx)
	}
	le.PutUint32(buf[callIDs:], uint32(len(buf)))
	buf = append(buf, 9,
		dex.ValMethodHandle, 0, dex.ValString, 4, dex.ValMethodType, 0,
		dex.ValMethodHandle, 1, dex.ValMethodHandle, 2,
		dex.ValMethod, 2, dex.ValField, 0, dex.ValString, 6, dex.ValType, 0)
	for i, name := range []string{"LHandles;", "V", "bootstrap", "caller", "dyn", "field", "target"} {
		le.PutUint32(buf[stringIDs+i*4:], uint32(len(buf)))
		buf = dex.AppendULEB128(buf, uint32(dex.MUTF8RuneCount(name)))
		buf = append(buf, dex.EncodeMUTF8(name)...)
		buf = append(buf, 0)
	}
	for len(buf)%4 != 0 {
		buf = append(buf, 0)
	}
	mapOff := uint32(len(buf))
	buf = append(buf, make([]byte, 4+3*dex.MapItemSize)...)
	le.PutUint32(buf[mapOff:], 3)
	for i, m := range []dex.MapItem{
		{Type: dex.TypeMethodHandleItem, Size: 3, Offset: handles},
		{Type: dex.TypeCallSiteIDItem, Size: 1, Offset: callIDs},
		{Type: dex.TypeClassDataItem, Size: 1, Offset: classData},
	} {
		p := int(mapOff) + 4 + i*dex.MapItemSize
		le.PutUint16(buf[p:], m.Type)
		le.PutUint32(buf[p+4:], m.Size)
		le.PutUint32(buf[p+8:], m.Offset)
	}
	copy(buf, "dex\n039\x00")
	le.PutUint32(buf[0x20:], uint32(len(buf)))
	le.PutUint32(buf[0x24:], dex.HeaderSize)
	le.PutUint32(buf[0x28:], dex.EndianConst)
	le.PutUint32(buf[0x34:], mapOff)
	for _, table := range []struct{ hdr, count, off uint32 }{
		{0x38, 7, stringIDs}, {0x40, 2, typeIDs}, {0x50, 1, fieldIDs}, {0x58, 3, methodIDs}, {0x60, 1, classDefs},
	} {
		le.PutUint32(buf[table.hdr:], table.count)
		le.PutUint32(buf[table.hdr+4:], table.off)
	}
	f, err := dex.Parse(buf, "handles.dex")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestIndirectMemberReferences(t *testing.T) {
	for _, tc := range []struct {
		name  string
		insns []byte
		q     Query
		want  string
	}{
		{"method-handle", []byte{0xfe, 0, 1, 0, 0x0e, 0}, Query{Kind: KindMethod, Name: "target"}, "LHandles;->target"},
		{"field-handle", []byte{0xfe, 0, 2, 0, 0x0e, 0}, Query{Kind: KindField, Name: "field"}, "LHandles;->field"},
		{"call-site-bootstrap", []byte{0xfc, 0, 0, 0, 0, 0, 0x0e, 0}, Query{Kind: KindMethod, Name: "bootstrap"}, "LHandles;->bootstrap"},
		{"call-site-method", []byte{0xfc, 0, 0, 0, 0, 0, 0x0e, 0}, Query{Kind: KindMethod, Name: "target"}, "LHandles;->target"},
		{"call-site-field-range", []byte{0xfd, 0, 0, 0, 0, 0, 0x0e, 0}, Query{Kind: KindField, Name: "field"}, "LHandles;->field"},
		{"call-site-string", []byte{0xfc, 0, 0, 0, 0, 0, 0x0e, 0}, Query{Kind: KindString, Value: "dyn"}, "dyn"},
		{"call-site-type", []byte{0xfc, 0, 0, 0, 0, 0, 0x0e, 0}, Query{Kind: KindType, Value: "Handles"}, "LHandles;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := New(indirectFixture(t, tc.insns)).Search(tc.q)
			if len(hits) != 1 || hits[0].MethodDesc != "LHandles;->caller" || len(hits[0].Matched) != 1 || hits[0].Matched[0] != tc.want {
				t.Fatalf("Search(%+v) = %+v", tc.q, hits)
			}
		})
	}
}

func TestIndirectReferencesRequireRealInstruction(t *testing.T) {
	for _, insns := range [][]byte{
		{0x0e, 0},                         // Unused handles and call sites do not count.
		{0x14, 0, 0xfe, 0, 1, 0, 0x0e, 0}, // const payload resembles a handle instruction.
		{0x14, 0, 0xfc, 0, 0, 0, 0x0e, 0}, // const payload resembles invoke-custom.
	} {
		hits := New(indirectFixture(t, insns)).Search(Query{Kind: KindMethod, Name: "target"})
		if len(hits) != 0 {
			t.Fatalf("operand bytes matched as instructions: %x -> %+v", insns, hits)
		}
	}
}

func TestStringSearchPreservesUnicodeCodeUnits(t *testing.T) {
	for _, tc := range []struct{ pattern, text string }{
		{"😀", "😀"},
		{"\xed\xa0\x80", "A\xed\xa0\x80B"},
		{"\xed\xbf\xbf", "A\xed\xbf\xbfB"},
		{"\x00", "A\x00B"},
	} {
		f := indirectFixture(t, []byte{0x1a, 0, 6, 0, 0x0e, 0})
		raw := dex.AppendULEB128(nil, uint32(dex.MUTF8RuneCount(tc.text)))
		raw = append(raw, dex.EncodeMUTF8(tc.text)...)
		raw = append(raw, 0)
		copy(f.Buf[f.StringDataOff(6):], raw)
		hits := New(f).Search(Query{Kind: KindString, Value: tc.pattern})
		if len(hits) != 1 || len(hits[0].Matched) != 1 || hits[0].Matched[0] != tc.text {
			t.Fatalf("Search(%x) = %+v, want preserved string %x", tc.pattern, hits, tc.text)
		}
	}
}

func TestInsnMapRejectsUntrustedClassDataCounts(t *testing.T) {
	for _, mapCount := range []bool{false, true} {
		t.Run(map[bool]string{false: "member-count", true: "map-count"}[mapCount], func(t *testing.T) {
			f := indirectFixture(t, []byte{0x0e, 0})
			m, _ := f.MapItemOf(dex.TypeClassDataItem)
			if mapCount {
				p := int(f.H.MapOff) + 4 + 2*dex.MapItemSize
				le.PutUint32(f.Buf[p+4:], 0xffffffff)
			} else {
				copy(f.Buf[m.Offset:], []byte{0xff, 0xff, 0xff, 0xff, 0x0f, 0, 0, 0})
			}
			defer func() {
				err, ok := recover().(error)
				var parseErr *dex.ParseError
				if !ok || !errors.As(err, &parseErr) || parseErr.Offset != int(m.Offset) {
					t.Fatalf("panic = %v, want ParseError at %#x", err, m.Offset)
				}
			}()
			BuildInsnMap(f)
		})
	}
}
