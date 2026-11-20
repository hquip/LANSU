package embedded

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMalformedDEXReturnsErrorToHost(t *testing.T) {
	// The fixed tables fit, but the class name's length prefix is truncated.
	// It is decoded in a workspace worker rather than Execute's goroutine.
	data := make([]byte, 157)
	copy(data, "dex\n035\x00")
	for offset, value := range map[int]uint32{
		0x20: uint32(len(data)), 0x24: 0x70, 0x28: 0x12345678,
		0x38: 1, 0x3c: 112, 0x40: 1, 0x44: 116,
		0x60: 1, 0x64: 120, 0x68: 5, 0x6c: 152,
		112: 156, 128: 0xffffffff, 136: 0xffffffff,
	} {
		binary.LittleEndian.PutUint32(data[offset:], value)
	}
	data[156] = 0x80
	file := filepath.Join(t.TempDir(), "truncated.dex")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"inspect", "list", "class", "refs", "dump"} {
		t.Run(action, func(t *testing.T) {
			_, err := Execute(context.Background(), Request{
				Action: action, Path: file, Class: "bad", Query: "bad", Kind: "type",
				All: true, Output: filepath.Join(t.TempDir(), "sources.zip"),
			}, nil)
			if err == nil {
				t.Fatal("malformed DEX must return an error without crashing the host")
			}
		})
	}
}

func TestCanceledDumpRemovesIncompleteArchive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := filepath.Join(t.TempDir(), "sources.zip")
	_, err := Execute(ctx, Request{
		Action: "dump", Path: filepath.Join("..", "testdata", "a2dp.Vol_137.apk"),
		Query: "a2dp.Vol", Output: out,
	}, func(Progress) { cancel() })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("incomplete archive remains after cancellation: %v", err)
	}
}
