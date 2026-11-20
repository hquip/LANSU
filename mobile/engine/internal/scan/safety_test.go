package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"lansu/mobileengine/internal/dex"
)

func classDEX(desc string, padding int) []byte {
	const stringOff = dex.HeaderSize + 4 + 4 + dex.ClassDefSize
	data := make([]byte, stringOff)
	data = dex.AppendULEB128(data, uint32(len(desc)))
	data = append(data, desc...)
	data = append(data, 0)
	data = append(data, make([]byte, padding)...)
	copy(data, "dex\n035\x00")
	le := binary.LittleEndian
	le.PutUint32(data[0x20:], uint32(len(data)))
	le.PutUint32(data[0x24:], dex.HeaderSize)
	le.PutUint32(data[0x28:], dex.EndianConst)
	le.PutUint32(data[0x38:], 1)
	le.PutUint32(data[0x3c:], dex.HeaderSize)
	le.PutUint32(data[0x40:], 1)
	le.PutUint32(data[0x44:], dex.HeaderSize+4)
	le.PutUint32(data[0x60:], 1)
	le.PutUint32(data[0x64:], dex.HeaderSize+8)
	le.PutUint32(data[dex.HeaderSize:], stringOff)
	le.PutUint32(data[dex.HeaderSize+8+8:], dex.NoIndex)
	le.PutUint32(data[dex.HeaderSize+8+16:], dex.NoIndex)
	return data
}

func truncatedClassDEX() []byte {
	data := classDEX("Lsample/Bad;", 0)
	data = data[:dex.HeaderSize+4+4+dex.ClassDefSize+1]
	data[len(data)-1] = 0x80 // unterminated string length, lazy until class lookup
	binary.LittleEndian.PutUint32(data[0x20:], uint32(len(data)))
	return data
}

type dexArchivePart struct {
	name   string
	data   []byte
	method uint16
}

func dexArchive(t *testing.T, parts ...dexArchivePart) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: p.name, Method: p.method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(p.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "synthetic.apk")
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestForEachTurnsLazyParsePanicIntoError(t *testing.T) {
	w := open(t, dexArchive(t,
		dexArchivePart{"classes.dex", classDEX("Lsample/Good;", 0), zip.Store},
		dexArchivePart{"dump.dex", truncatedClassDEX(), zip.Deflate},
		dexArchivePart{"classes2.dex", classDEX("Lsample/Later;", 0), zip.Store},
	))
	var results []Result
	err := w.ForEach(context.Background(), 3, func(u Unit) ([]string, error) {
		return u.File.SortedClassDescriptors(), nil
	}, func(r Result) bool {
		results = append(results, r)
		return true
	})
	var pe *dex.ParseError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "dump.dex") {
		t.Fatalf("error = %v, want named lazy ParseError", err)
	}
	if len(results) != 3 || results[0].Err != nil || results[1].Err == nil || results[2].Err != nil {
		t.Fatalf("worker did not retain ordered independent results: %+v", results)
	}
	if results[1].Lines != nil {
		t.Fatalf("malformed unit returned partial lines: %v", results[1].Lines)
	}
	if got := results[2].Lines; !reflect.DeepEqual(got, []string{"Lsample/Later;"}) {
		t.Fatalf("remaining unit lines = %v", got)
	}
	if names, err := w.AllClassNamesChecked(context.Background(), 3); !errors.As(err, &pe) || names != nil {
		t.Fatalf("AllClassNamesChecked = %v, %v", names, err)
	}
	if _, _, err := w.FindClass(context.Background(), "Lsample/Later;", 3); !errors.As(err, &pe) {
		t.Fatalf("FindClass skipped earlier corrupt data: %v", err)
	}
}

func TestFindClassUsesFirstDuplicateDefinition(t *testing.T) {
	const desc = "Lsample/Duplicate;"
	w := open(t, dexArchive(t,
		// The first entry takes longer to inflate, so a later stored hit can
		// finish first. Selection must still follow archive order.
		dexArchivePart{"classes.dex", classDEX(desc, 2<<20), zip.Deflate},
		dexArchivePart{"dump.dex", classDEX(desc, 0), zip.Store},
	))
	for i := 0; i < 10; i++ {
		f, name, err := w.FindClass(context.Background(), desc, 2)
		if err != nil || name != "classes.dex" || f == nil || f.Name != name {
			t.Fatalf("attempt %d: FindClass = %s, %v", i, name, err)
		}
	}
}

func TestCheckedWorkspaceOperationsReturnCancellation(t *testing.T) {
	w := open(t, dexArchive(t, dexArchivePart{"classes.dex", classDEX("Lsample/Good;", 0), zip.Store}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := w.ForEach(ctx, 2, func(Unit) ([]string, error) {
		t.Error("callback ran after prior cancellation")
		return nil, nil
	}, func(Result) bool {
		t.Error("result emitted after prior cancellation")
		return true
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ForEach error = %v", err)
	}
	if names, err := w.AllClassNamesChecked(ctx, 2); names != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("AllClassNamesChecked = %v, %v", names, err)
	}
	if _, _, err := w.FindClass(ctx, "Lsample/Good;", 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("FindClass error = %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	err := w.ForEach(ctx, 1, func(Unit) ([]string, error) {
		cancel()
		return nil, nil
	}, func(Result) bool { return true })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("in-flight cancellation error = %v", err)
	}
}

func TestForEachRetainsLaterLogicalUnitAfterPanic(t *testing.T) {
	buf := make([]byte, 2*dex.ContainerHeaderSize)
	for _, off := range []uint32{0, dex.ContainerHeaderSize} {
		b := buf[off:]
		copy(b, "dex\n041\x00")
		le := binary.LittleEndian
		le.PutUint32(b[0x20:], dex.ContainerHeaderSize)
		le.PutUint32(b[0x24:], dex.ContainerHeaderSize)
		le.PutUint32(b[0x28:], dex.EndianConst)
		le.PutUint32(b[0x70:], uint32(len(buf)))
		le.PutUint32(b[0x74:], off)
	}
	w := open(t, dexArchive(t, dexArchivePart{"classes.dex", buf, zip.Store}))
	var results []Result
	err := w.ForEach(context.Background(), 1, func(u Unit) ([]string, error) {
		if u.Name == "classes.dex" {
			panic("bad operation")
		}
		return []string{u.Name}, nil
	}, func(r Result) bool { results = append(results, r); return true })
	if err == nil || len(results) != 2 || results[0].Err == nil || results[1].Err != nil || results[1].Name != "classes.dex!1" {
		t.Fatalf("per-unit recovery: results=%+v, error=%v", results, err)
	}
}
