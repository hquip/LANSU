package dex

import (
	"errors"
	"testing"
)

func mappedFixture(typ uint16, size uint32, data []byte) *File {
	buf := make([]byte, 20+len(data))
	le.PutUint32(buf[4:], 1)
	le.PutUint16(buf[8:], typ)
	le.PutUint32(buf[12:], size)
	le.PutUint32(buf[16:], 20)
	copy(buf[20:], data)
	return &File{Buf: buf, H: Header{MapOff: 4, MethodIDsSize: 1, FieldIDsSize: 1}}
}

func TestMappedReferencesRejectMalformedData(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    *File
		read func(*File)
	}{
		{"handle-count", mappedFixture(TypeMethodHandleItem, 0xffffffff, nil), func(f *File) { f.MethodHandles() }},
		{"call-site-count", mappedFixture(TypeCallSiteIDItem, 0xffffffff, nil), func(f *File) { f.CallSites() }},
		{"handle-type", mappedFixture(TypeMethodHandleItem, 1, []byte{9, 0, 0, 0, 0, 0, 0, 0}), func(f *File) { f.MethodHandles() }},
		{"handle-member", mappedFixture(TypeMethodHandleItem, 1, []byte{4, 0, 0, 0, 1, 0, 0, 0}), func(f *File) { f.MethodHandles() }},
		{"call-site-offset", mappedFixture(TypeCallSiteIDItem, 1, []byte{0xff, 0xff, 0xff, 0xff}), func(f *File) { f.CallSites() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				err, ok := recover().(error)
				var pe *ParseError
				if !ok || !errors.As(err, &pe) {
					t.Fatalf("panic = %v, want ParseError", err)
				}
			}()
			tc.read(tc.f)
		})
	}
}

func TestMethodHandleKinds(t *testing.T) {
	for typ := uint16(0); typ <= 8; typ++ {
		f := mappedFixture(TypeMethodHandleItem, 1, []byte{byte(typ), 0, 0, 0, 0, 0, 0, 0})
		idx, kind := f.MethodHandles()[0].RefIdx()
		want := IndexMethodRef
		if typ <= 3 {
			want = IndexFieldRef
		}
		if idx != 0 || kind != want {
			t.Fatalf("type %d = (%d, %v), want (0, %v)", typ, idx, kind, want)
		}
	}
}

func TestEncodedValuesRejectMalformedData(t *testing.T) {
	nested := make([]byte, 0, 200)
	for i := 0; i < 70; i++ {
		nested = append(nested, 1, ValArray)
	}
	nested = append(nested, 0)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"count", []byte{0xff, 0xff, 0xff, 0xff, 0x0f}},
		{"truncated-value", []byte{1, ValInt}},
		{"truncated-last-value", []byte{2, ValNull, ValInt}},
		{"invalid-index-width", []byte{1, 7<<5 | ValMethod, 0, 0, 0, 0, 1, 0, 0, 0}},
		{"nested", nested},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				err, ok := recover().(error)
				var pe *ParseError
				if !ok || !errors.As(err, &pe) {
					t.Fatalf("panic = %v, want ParseError", err)
				}
			}()
			f := &File{Buf: tc.data}
			f.readEncodedArrayAt(0)
		})
	}
}
