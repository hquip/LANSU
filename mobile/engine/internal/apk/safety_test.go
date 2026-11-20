package apk

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"math"
	"reflect"
	"testing"

	"lansu/mobileengine/internal/dex"
)

func sharedDexContainer() []byte {
	// Both logical files reference the same string after the second header.
	buf := make([]byte, 256)
	for _, part := range []struct{ off, size uint32 }{{0, 124}, {124, 132}} {
		b := buf[part.off:]
		copy(b, "dex\n041\x00")
		binary.LittleEndian.PutUint32(b[0x20:], part.size)
		binary.LittleEndian.PutUint32(b[0x24:], dex.ContainerHeaderSize)
		binary.LittleEndian.PutUint32(b[0x28:], dex.EndianConst)
		binary.LittleEndian.PutUint32(b[0x38:], 1)
		binary.LittleEndian.PutUint32(b[0x3c:], part.off+dex.ContainerHeaderSize)
		binary.LittleEndian.PutUint32(b[0x70:], uint32(len(buf)))
		binary.LittleEndian.PutUint32(b[0x74:], part.off)
		binary.LittleEndian.PutUint32(b[dex.ContainerHeaderSize:], 248)
	}
	buf[248] = 6
	copy(buf[249:], "shared")
	return buf
}

func TestContainerPreservesSharedOffsets(t *testing.T) {
	buf := sharedDexContainer()
	units, err := SplitContainerChecked("classes.dex", buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != 2 {
		t.Fatalf("units = %d, want 2", len(units))
	}
	for i, u := range units {
		wantName := "classes.dex"
		wantOffset := uint32(0)
		if i == 1 {
			wantName, wantOffset = "classes.dex!1", 124
		}
		if u.Name != wantName || u.Off != wantOffset || len(u.Data) != len(buf) || &u.Data[0] != &buf[0] {
			t.Fatalf("logical file %d does not retain its complete physical buffer: %+v", i, u)
		}
		f, err := u.Parse()
		if err != nil {
			t.Fatal(err)
		}
		if got := f.String(0); got != "shared" {
			t.Fatalf("logical file %d string = %q", i, got)
		}
	}
}

func TestContainerRejectsMalformedTail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"bad-tail-magic", func(b []byte) { b[124] = 0 }},
		{"wrong-container-size", func(b []byte) { le.PutUint32(b[124+0x70:], 255) }},
		{"wrong-header-offset", func(b []byte) { le.PutUint32(b[124+0x74:], 0) }},
		{"empty-logical-file", func(b []byte) { le.PutUint32(b[124+0x20:], 0) }},
		{"truncated-next-header", func(b []byte) { le.PutUint32(b[124+0x20:], 124) }},
		{"oversized-logical-file", func(b []byte) { le.PutUint32(b[124+0x20:], math.MaxUint32) }},
		{"misaligned-next-header", func(b []byte) { le.PutUint32(b[0x20:], 123) }},
		{"table-before-own-header", func(b []byte) { le.PutUint32(b[124+0x3c:], 120) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := sharedDexContainer()
			tc.mutate(buf)
			if _, err := SplitContainerChecked("broken.dex", buf); err == nil {
				t.Fatal("malformed container tail accepted")
			}
			units := SplitContainer("broken.dex", buf)
			if len(units) != 1 {
				t.Fatalf("compatibility API silently returned %d partial units", len(units))
			}
			if _, err := units[0].Parse(); err == nil {
				t.Fatal("compatibility API discarded the format error")
			}
		})
	}
}

func zipFixture(t *testing.T, names []string, method uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("payload")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func archiveView(buf []byte) *Archive { return &Archive{m: &MappedFile{Data: buf}} }

func TestDexEntriesIncludesMixedTopLevelNames(t *testing.T) {
	ar := archiveView(zipFixture(t, []string{"classes.dex", "dump.dex", "nested/hidden.dex", "classes2.dex", "classes.dex", "asset.txt"}, zip.Store))
	entries, err := ar.DexEntries()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name)
		if data, err := ar.Read(e); err != nil || string(data) != "payload" {
			t.Fatalf("Read(%s) = %q, %v", e.Name, data, err)
		}
	}
	if want := []string{"classes.dex", "dump.dex", "classes2.dex"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("DEX entries = %v, want %v", got, want)
	}
}

func TestZipRejectsCentralDirectoryBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte, int, int)
	}{
		{"offset-past-end", func(b []byte, e, _ int) { le.PutUint32(b[e+16:], math.MaxUint32-1) }},
		{"size-overflow", func(b []byte, e, _ int) { le.PutUint32(b[e+12:], math.MaxUint32-1) }},
		{"zip64-without-locator", func(b []byte, e, _ int) { le.PutUint32(b[e+16:], math.MaxUint32) }},
		{"too-many-records", func(b []byte, e, _ int) { le.PutUint16(b[e+10:], 2) }},
		{"too-few-records", func(b []byte, e, _ int) { le.PutUint16(b[e+10:], 0) }},
		{"bad-record-signature", func(b []byte, _, c int) { b[c] = 0 }},
		{"name-outside-directory", func(b []byte, _, c int) { le.PutUint16(b[c+28:], math.MaxUint16) }},
		{"extra-outside-directory", func(b []byte, _, c int) { le.PutUint16(b[c+30:], math.MaxUint16) }},
		{"comment-outside-directory", func(b []byte, _, c int) { le.PutUint16(b[c+32:], math.MaxUint16) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := zipFixture(t, []string{"classes.dex"}, zip.Store)
			eocd := findEOCD(buf)
			cd := int(le.Uint32(buf[eocd+16:]))
			tc.mutate(buf, eocd, cd)
			if _, err := archiveView(buf).AllEntries(); err == nil {
				t.Fatal("invalid central directory accepted")
			}
		})
	}
}

func zip64Fixture(t *testing.T) []byte {
	t.Helper()
	buf := zipFixture(t, []string{"classes.dex"}, zip.Store)
	eocd := findEOCD(buf)
	eocdData := append([]byte(nil), buf[eocd:]...)
	cdSize := uint64(le.Uint32(eocdData[12:]))
	cdOff := uint64(le.Uint32(eocdData[16:]))
	le.PutUint16(eocdData[8:], math.MaxUint16)
	le.PutUint16(eocdData[10:], math.MaxUint16)
	le.PutUint32(eocdData[12:], math.MaxUint32)
	le.PutUint32(eocdData[16:], math.MaxUint32)
	z64 := make([]byte, 56)
	copy(z64, sigEOCD64)
	le.PutUint64(z64[4:], 44)
	le.PutUint16(z64[12:], 45)
	le.PutUint16(z64[14:], 45)
	le.PutUint64(z64[24:], 1)
	le.PutUint64(z64[32:], 1)
	le.PutUint64(z64[40:], cdSize)
	le.PutUint64(z64[48:], cdOff)
	loc := make([]byte, 20)
	copy(loc, sigEOCD64Loc)
	le.PutUint64(loc[8:], uint64(eocd))
	le.PutUint32(loc[16:], 1)
	buf = append(buf[:eocd], z64...)
	buf = append(buf, loc...)
	return append(buf, eocdData...)
}

func TestZip64RecordBounds(t *testing.T) {
	buf := zip64Fixture(t)
	if entries, err := archiveView(buf).AllEntries(); err != nil || len(entries) != 1 {
		t.Fatalf("valid ZIP64 archive: entries=%d, error=%v", len(entries), err)
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte, int, int)
	}{
		{"wrapped-record-offset", func(b []byte, loc, _ int) { le.PutUint64(b[loc+8:], math.MaxUint64) }},
		{"wrapped-record-size", func(b []byte, _, z64 int) { le.PutUint64(b[z64+4:], math.MaxUint64) }},
		{"truncated-record", func(b []byte, _, z64 int) { le.PutUint64(b[z64+4:], 43) }},
		{"wrapped-directory-offset", func(b []byte, _, z64 int) { le.PutUint64(b[z64+48:], math.MaxUint64) }},
		{"wrapped-directory-size", func(b []byte, _, z64 int) { le.PutUint64(b[z64+40:], math.MaxUint64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := zip64Fixture(t)
			loc := findEOCD(buf) - 20
			z64 := int(le.Uint64(buf[loc+8:]))
			tc.mutate(buf, loc, z64)
			if _, err := archiveView(buf).AllEntries(); err == nil {
				t.Fatal("out-of-range ZIP64 record accepted")
			}
		})
	}
}

func TestZipCentralDirectoryDigitalSignature(t *testing.T) {
	buf := zipFixture(t, []string{"classes.dex"}, zip.Store)
	eocd := findEOCD(buf)
	eocdData := append([]byte(nil), buf[eocd:]...)
	le.PutUint32(eocdData[12:], le.Uint32(eocdData[12:])+9)
	digitalSignature := []byte{0x50, 0x4b, 0x05, 0x05, 3, 0, 's', 'i', 'g'}
	buf = append(buf[:eocd], digitalSignature...)
	buf = append(buf, eocdData...)
	if entries, err := archiveView(buf).AllEntries(); err != nil || len(entries) != 1 {
		t.Fatalf("valid optional directory signature: entries=%d, error=%v", len(entries), err)
	}
	buf[eocd+4] = 4
	if _, err := archiveView(buf).AllEntries(); err == nil {
		t.Fatal("invalid optional directory signature length accepted")
	}
}

func TestZipEOCDSignatureInsideComment(t *testing.T) {
	buf := zipFixture(t, []string{"classes.dex"}, zip.Store)
	eocd := findEOCD(buf)
	// A later fake signature with an impossible comment length must not hide
	// the real EOCD. A 22-byte suffix is enough to resemble a complete record.
	comment := make([]byte, 26)
	copy(comment, sigEOCD)
	le.PutUint16(comment[20:], 100)
	le.PutUint16(buf[eocd+20:], uint16(len(comment)))
	buf = append(buf, comment...)
	if entries, err := archiveView(buf).AllEntries(); err != nil || len(entries) != 1 {
		t.Fatalf("comment signature hid valid directory: entries=%d, err=%v", len(entries), err)
	}
	buf = buf[:len(buf)-1]
	if _, err := archiveView(buf).AllEntries(); err == nil {
		t.Fatal("truncated EOCD comment accepted")
	}
}

func TestZipReadRejectsBoundsAndSizeMismatch(t *testing.T) {
	buf := zipFixture(t, []string{"classes.dex"}, zip.Store)
	ar := archiveView(buf)
	entries, err := ar.AllEntries()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Entry)
	}{
		{"local-offset-overflow", func(e *Entry) { e.LocalHeaderOff = math.MaxUint64 }},
		{"compressed-size-overflow", func(e *Entry) { e.CompressedSize = math.MaxUint64 }},
		{"stored-size-mismatch", func(e *Entry) { e.UncompSize++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := entries[0]
			tc.mutate(&e)
			if _, err := ar.Read(e); err == nil {
				t.Fatal("invalid entry accepted")
			}
		})
	}
	badLocal := append([]byte(nil), buf...)
	le.PutUint16(badLocal[26:], math.MaxUint16)
	if _, err := archiveView(badLocal).Read(entries[0]); err == nil {
		t.Fatal("out-of-range local filename accepted")
	}
}

func TestInflateChecksDeclaredLength(t *testing.T) {
	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := inflateRaw(compressed.Bytes(), 7); err != nil || string(data) != "payload" {
		t.Fatalf("valid stream = %q, %v", data, err)
	}
	for _, size := range []uint64{0, 6, 8, 1 << 32, math.MaxUint64} {
		if _, err := inflateRaw(compressed.Bytes(), size); err == nil {
			t.Fatalf("false uncompressed length %d accepted", size)
		}
	}
}
