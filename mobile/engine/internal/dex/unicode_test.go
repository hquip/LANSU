package dex

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func unicodeTypes(t *testing.T, names []string) *File {
	t.Helper()
	buf := make([]byte, HeaderSize+len(names)*8)
	stringOff, typeOff := uint32(HeaderSize), uint32(HeaderSize+len(names)*4)
	for i, name := range names {
		binary.LittleEndian.PutUint32(buf[int(stringOff)+i*4:], uint32(len(buf)))
		binary.LittleEndian.PutUint32(buf[int(typeOff)+i*4:], uint32(i))
		buf = AppendULEB128(buf, uint32(MUTF8RuneCount(name)))
		buf = append(buf, EncodeMUTF8(name)...)
		buf = append(buf, 0)
	}
	copy(buf, safetyHeader(len(buf))[:HeaderSize])
	le.PutUint32(buf[0x38:], uint32(len(names)))
	le.PutUint32(buf[0x3c:], stringOff)
	le.PutUint32(buf[0x40:], uint32(len(names)))
	le.PutUint32(buf[0x44:], typeOff)
	f, err := Parse(buf, "unicode.dex")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFindTypeIdxSupplementaryAndSurrogate(t *testing.T) {
	// DEX orders UTF-16 code units: a surrogate pair comes before U+E000.
	names := []string{"La;", "L中文;", "L\xed\xa0\x80;", "L😀;", "L\ue000;"}
	f := unicodeTypes(t, names)
	for i, name := range names {
		if got := f.FindTypeIdx(name); got != int32(i) {
			t.Fatalf("FindTypeIdx(%q) = %d, want %d", name, got, i)
		}
		if got := f.TypeName(uint32(i)); got != name {
			t.Fatalf("TypeName(%d) = %q, want %q", i, got, name)
		}
	}
	if got := f.FindTypeIdx("L😃;"); got != -1 {
		t.Fatalf("missing type = %d", got)
	}
}

func TestMUTF8PreservesIsolatedSurrogates(t *testing.T) {
	for _, raw := range [][]byte{
		{0xed, 0xa0, 0x80}, // U+D800
		{0xed, 0xbf, 0xbf}, // U+DFFF
		{'a', 0xed, 0xa0, 0x80, 'b', 0xed, 0xbf, 0xbf},
		{0xed, 0xa0, 0x80, 0xed, 0xa0, 0x81},
	} {
		s := DecodeMUTF8(raw)
		if got := EncodeMUTF8(s); !bytes.Equal(got, raw) {
			t.Fatalf("MUTF8 round trip: %x -> %x -> %x", raw, []byte(s), got)
		}
		if MUTF8Size(s) != len(raw) {
			t.Fatalf("MUTF8Size(%x) = %d, want %d", raw, MUTF8Size(s), len(raw))
		}
		var count int
		for rest := s; len(rest) > 0; count++ {
			_, n := DecodeStringRune(rest)
			rest = rest[n:]
		}
		if MUTF8RuneCount(s) != count {
			t.Fatalf("UTF16 length = %d, want %d", MUTF8RuneCount(s), count)
		}
	}
	r, n := DecodeStringRune("\xed\xa0\x80")
	if r != 0xd800 || n != 3 {
		t.Fatalf("isolated surrogate = (%x, %d)", r, n)
	}
}
