package dex

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestCheckedLEB128WithoutPadding(t *testing.T) {
	for _, want := range []uint32{0, 127, 128, 0xfffffff, 0xffffffff} {
		data := AppendULEB128([]byte{0xff}, want)
		got, n, err := ReadULEB128Checked(data, 1)
		if err != nil || got != want || n != len(data)-1 {
			t.Fatalf("ULEB128(%d) = (%d, %d, %v)", want, got, n, err)
		}
	}
	for _, want := range []int32{0, 63, 64, -1, -64, -65, 1<<31 - 1, -1 << 31} {
		data := AppendSLEB128([]byte{0xff}, want)
		got, n, err := ReadSLEB128Checked(data, 1)
		if err != nil || got != want || n != len(data)-1 {
			t.Fatalf("SLEB128(%d) = (%d, %d, %v)", want, got, n, err)
		}
	}
}

func TestCheckedLEB128RejectsMalformedInput(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		pos  int
	}{
		{"empty", nil, 0},
		{"negative-offset", []byte{0}, -1},
		{"past-end", []byte{0}, 1},
		{"truncated", []byte{0, 0x80}, 1},
		{"unterminated", []byte{0x80, 0x80, 0x80, 0x80, 0x80, 0}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, read := range []func([]byte, int) error{
				func(b []byte, p int) error { _, _, err := ReadULEB128Checked(b, p); return err },
				func(b []byte, p int) error { _, _, err := ReadSLEB128Checked(b, p); return err },
			} {
				err := read(tc.data, tc.pos)
				var pe *ParseError
				if !errors.As(err, &pe) || pe.Offset != tc.pos {
					t.Fatalf("error = %v, want ParseError at %d", err, tc.pos)
				}
			}
		})
	}
	for _, tc := range []struct {
		name string
		last byte
	}{
		{"positive-overflow", 0x08},
		{"negative-overflow", 0x77},
	} {
		t.Run("signed-"+tc.name, func(t *testing.T) {
			if _, _, err := ReadSLEB128Checked([]byte{0x80, 0x80, 0x80, 0x80, tc.last}, 0); err == nil {
				t.Fatal("out-of-range signed value accepted")
			}
		})
	}
	if _, _, err := ReadULEB128Checked([]byte{0x80, 0x80, 0x80, 0x80, 0x10}, 0); err == nil {
		t.Fatal("out-of-range unsigned value accepted")
	}
}

func requireParsePanic(t *testing.T, offset int, fn func()) {
	t.Helper()
	defer func() {
		p := recover()
		err, ok := p.(error)
		var pe *ParseError
		if !ok || !errors.As(err, &pe) || pe.Offset != offset {
			t.Fatalf("panic = %v, want ParseError at %d", p, offset)
		}
	}()
	fn()
}

func safetyHeader(size int) []byte {
	buf := make([]byte, size)
	copy(buf, "dex\n035\x00")
	binary.LittleEndian.PutUint32(buf[0x20:], uint32(size))
	binary.LittleEndian.PutUint32(buf[0x24:], HeaderSize)
	binary.LittleEndian.PutUint32(buf[0x28:], EndianConst)
	return buf
}

func TestLazyAccessorsReportMalformedData(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"length-prefix", []byte{0x80}},
		{"missing-terminator", []byte{1, 'a'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := safetyHeader(HeaderSize + 4 + len(tc.data))
			binary.LittleEndian.PutUint32(buf[0x38:], 1)
			binary.LittleEndian.PutUint32(buf[0x3c:], HeaderSize)
			binary.LittleEndian.PutUint32(buf[HeaderSize:], HeaderSize+4)
			copy(buf[HeaderSize+4:], tc.data)
			f, err := Parse(buf, "lazy.dex")
			if err != nil {
				t.Fatal(err)
			}
			requireParsePanic(t, HeaderSize+4, func() { f.String(0) })
		})
	}
	t.Run("class-data-count", func(t *testing.T) {
		buf := safetyHeader(HeaderSize + 8)
		copy(buf[HeaderSize:], []byte{0xff, 0xff, 0xff, 0xff, 0x0f, 0, 0, 0})
		f, err := Parse(buf, "count.dex")
		if err != nil {
			t.Fatal(err)
		}
		requireParsePanic(t, HeaderSize, func() { f.ClassData(HeaderSize) })
	})
	t.Run("legacy-leb-interface", func(t *testing.T) {
		requireParsePanic(t, 0, func() { ULEB128Len([]byte{0x80}, 0) })
		requireParsePanic(t, 0, func() { ReadSLEB128([]byte{0x80}, 0) })
	})
}

func TestParseRejectsInvalidTableBounds(t *testing.T) {
	for _, tc := range []struct {
		name string
		off  uint32
		size uint32
	}{
		{"header-overlap", 4, 1},
		{"unaligned", HeaderSize + 1, 1},
		{"past-end", HeaderSize + 4, 1},
		{"count-overflow", HeaderSize, 0xffffffff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := safetyHeader(HeaderSize + 4)
			binary.LittleEndian.PutUint32(buf[0x38:], tc.size)
			binary.LittleEndian.PutUint32(buf[0x3c:], tc.off)
			if _, err := Parse(buf, "bad-table.dex"); err == nil {
				t.Fatal("invalid table accepted")
			}
		})
	}
}
