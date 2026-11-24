package wxhost

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The browser launched here has no applet and therefore nothing that keeps it
// alive, so BrowserProcessImpl::Unpin runs its quit closure roughly eleven
// seconds in and the process exits cleanly with status 0. That clean exit is
// what every start attempt used to hit before any applet could be launched.
//
// Unpin guards the whole shutdown on the quit closure being present:
//
//	+0x00  48 83 7e 68 00        cmp qword ptr [rsi+0x68], 0
//	+0x05  0f 84 7c 01 00 00     je  <epilogue>
//	...
//	epilogue: add rsp,0x150 ; pop rbx ; pop rdi ; pop rsi ; ret
//
// Rewriting the conditional jump as an unconditional one turns Unpin into a
// no-op for every caller, which keeps the process up indefinitely. Measured on
// the shipped 2.5.7 runtime: 11.1 s becomes >30 s with no runtime injection.
//
// The pattern below is unique in flue.dll: the bare cmp+je sequence occurs once
// per call site (thirteen times), and only the Unpin one is followed by the
// prologue tail that stores the shutdown flag.
var unpinGuard = []byte{
	0x48, 0x83, 0x7e, 0x68, 0x00, // cmp qword ptr [rsi+0x68], 0
	0x0f, 0x84, // je rel32
}

var unpinNeighbour = []byte{
	0xb3, 0x01, // mov bl, 1
	0x88, 0x5e, 0x08, // mov byte ptr [rsi+8], bl
}

// UnpinPatch describes where the browser's self-shutdown guard lives and what
// rewriting it looks like.
type UnpinPatch struct {
	Flue     string `json:"flue"`
	Offset   uint32 `json:"offset"`
	RVA      uint32 `json:"rva"`
	Original string `json:"original"`
	Patched  string `json:"patched"`
	Target   string `json:"target"`
	Note     string `json:"note,omitempty"`
}

// ScanUnpin locates the guard in flue.dll and reports the rewrite that disables
// it. It never writes anything.
func ScanUnpin(path string) (*UnpinPatch, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m, err := MapImage(path)
	if err != nil {
		return nil, err
	}
	at := -1
	for start := 0; ; {
		i := bytes.Index(data[start:], unpinGuard)
		if i < 0 {
			break
		}
		pos := start + i
		// The guard we want is immediately followed by the flag store, which
		// distinguishes it from the other twelve cmp/je pairs in the image. The
		// four bytes between them are the je displacement.
		next := pos + len(unpinGuard) + 4
		if next+len(unpinNeighbour) <= len(data) &&
			bytes.Equal(data[next:next+len(unpinNeighbour)], unpinNeighbour) {
			at = pos
			break
		}
		start = pos + 1
	}
	if at < 0 {
		return nil, fmt.Errorf("%s: browser shutdown guard not found", path)
	}
	// je rel32 is five bytes ending at +7+4; the jump is relative to that end.
	rel := int32(binary.LittleEndian.Uint32(data[at+7:]))
	end := at + 11
	target := end + int(rel)

	original := append([]byte(nil), data[at:at+6+5]...)
	// Same shape as the original but unconditional: jmp rel32 + four nops, so
	// no trailing byte boundary moves.
	patched := []byte{0xe9, 0, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90}
	jmpRel := int32(target - (at + 5))
	binary.LittleEndian.PutUint32(patched[1:], uint32(jmpRel))

	rva, ok := m.OffsetToRVA(uint32(at))
	if !ok {
		return nil, fmt.Errorf("%s: guard offset 0x%x is outside every section", path, at)
	}
	// Report the jump target as a virtual address, matching RVA, so it can be
	// compared directly against a disassembly.
	targetRVA, ok := m.OffsetToRVA(uint32(target))
	if !ok {
		return nil, fmt.Errorf("%s: guard target 0x%x is outside every section", path, target)
	}
	return &UnpinPatch{
		Flue:     path,
		Offset:   uint32(at),
		RVA:      rva,
		Original: hexBytes(original),
		Patched:  hexBytes(patched),
		Target:   fmt.Sprintf("0x%x", targetRVA),
	}, nil
}

// ApplyUnpin rewrites the guard in place. Callers work on a staged copy, never
// on a runtime another instance is using.
func ApplyUnpin(path string, p *UnpinPatch) error {
	orig, err := fromHex(p.Original)
	if err != nil {
		return fmt.Errorf("original: %w", err)
	}
	want, err := fromHex(p.Patched)
	if err != nil {
		return fmt.Errorf("patched: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	cur := make([]byte, len(orig))
	if _, err := f.ReadAt(cur, int64(p.Offset)); err != nil {
		return err
	}
	if !bytes.Equal(cur, orig) {
		return fmt.Errorf("%s: bytes at 0x%x changed since the scan", path, p.Offset)
	}
	_, err = f.WriteAt(want, int64(p.Offset))
	return err
}

func fromHex(s string) ([]byte, error) {
	fields := strings.Fields(s)
	out := make([]byte, len(fields))
	for i, field := range fields {
		var v byte
		if _, err := fmt.Sscanf(field, "%02x", &v); err != nil {
			return nil, fmt.Errorf("bad byte %q: %w", field, err)
		}
		out[i] = v
	}
	return out, nil
}

// StageRuntime copies a runtime tree next to the given destination and disables
// the browser's self-shutdown in the copy.
//
// flue.dll is duplicated because it has to change; every other file is hard
// linked, so the copy costs one 226 MB file rather than another full tree.
func StageRuntime(srcDir, dstDir string) (*UnpinPatch, error) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		src := filepath.Join(srcDir, e.Name())
		dst := filepath.Join(dstDir, e.Name())
		if _, err := os.Stat(dst); err == nil {
			if err := os.Remove(dst); err != nil {
				return nil, err
			}
		}
		if strings.EqualFold(e.Name(), "flue.dll") {
			if err := copyFile(src, dst); err != nil {
				return nil, err
			}
			continue
		}
		if err := os.Link(src, dst); err != nil {
			if err := copyFile(src, dst); err != nil {
				return nil, err
			}
		}
	}
	flue := filepath.Join(dstDir, "flue.dll")
	p, err := ScanUnpin(flue)
	if err != nil {
		return nil, err
	}
	if err := ApplyUnpin(flue, p); err != nil {
		return nil, err
	}
	return p, nil
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}

func hexBytes(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		fmt.Fprintf(&sb, "%02X ", c)
	}
	return strings.TrimSpace(sb.String())
}
