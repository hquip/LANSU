package wxhost

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
)

// encryptAgentJS is the Frida agent that patches the gate at runtime. It is
// scanned in instead of offset-indexed, because the branch bytes are stable
// while the absolute offsets change with every runtime build.
//
//go:embed encrypt.js
var encryptAgentJS string

// EncryptAgent returns the embedded Frida agent source. The agent is generic:
// it locates flue.dll, scans for the gate, verifies the branch target, and
// exposes apply/revert through rpc.exports.
func EncryptAgent() string { return encryptAgentJS }

// gateCmp is the byte prefix of the encrypt gate:
//
//	80 7? 37 00        cmp byte ptr [reg+0x37], 0
//	0F 84 rel32        je <encrypt-check-block>
//
// The MSVC generator emits `cmp byte ptr [rdi+0x37],0` for this branch, but the
// register byte is matched loosely so a different register allocation in a
// future build still matches.
var gateCmpPrefix = []byte{0x80}

// GateReport describes what the encrypt-gate scanner found inside a runtime
// binary. The gate rejects a mini-program whose package is not encrypted:
//
//	: force encrypt enabled, rejecting non encrypted LaunchApplet.
type GateReport struct {
	Binary      string `json:"binary"`
	Product     string `json:"product,omitempty"`
	MessageRVA  string `json:"message_rva,omitempty"`
	Found       bool   `json:"found"`
	PatchRVA    string `json:"patch_rva,omitempty"`
	PatchOffset uint32 `json:"patch_offset,omitempty"`
	AcceptRVA   string `json:"accept_rva,omitempty"`
	ShortJumpOK bool   `json:"short_jump_ok"`
	Candidates  int    `json:"candidates"`
	Note        string `json:"note,omitempty"`
}

const gateMessage = ": force encrypt enabled, rejecting non encrypted LaunchApplet."

// ScanEncryptGate locates the force-encrypt gate in the given runtime binary.
// It reports the file offset and virtual address of the four-byte `cmp`/`je`
// pair that guards the accept path, so a Frida agent can patch exactly that
// branch instead of relying on a versioned absolute offset.
func ScanEncryptGate(path string) (GateReport, error) {
	rep := GateReport{Binary: path}
	data, err := os.ReadFile(path)
	if err != nil {
		return rep, err
	}
	img, err := MapImage(path)
	if err != nil {
		return rep, err
	}
	if off := bytes.Index(data, []byte(gateMessage)); off >= 0 {
		if rva, ok := img.OffsetToRVA(uint32(off)); ok {
			rep.MessageRVA = formatRVA(rva)
		}
		if p := productFromBinary(path); p != "" {
			rep.Product = p
		}
	}

	text, ok := sectionByName(img, ".text")
	if !ok {
		rep.Note = "no .text section"
		return rep, nil
	}
	start := text.RawOffset
	end := text.RawOffset + text.RawSize
	if int(end) > len(data) {
		end = uint32(len(data))
	}
	body := data[start:end]

	for i := 0; i+10 <= len(body); i++ {
		if body[i] != gateCmpPrefix[0] {
			continue
		}
		// cmp byte ptr [reg+disp8], imm8  -> 80 /7 ib
		modrm := body[i+1]
		if modrm&0xC0 != 0x40 || (modrm>>3)&0x7 != 0x7 {
			continue
		}
		if body[i+2] != 0x37 || body[i+3] != 0x00 {
			continue
		}
		if body[i+4] != 0x0F || body[i+5] != 0x84 {
			continue
		}
		rep.Candidates++
		cmpRVA := text.RVA + uint32(i)
		disp := int32(uint32(body[i+6]) | uint32(body[i+7])<<8 | uint32(body[i+8])<<16 | uint32(body[i+9])<<24)
		// je rel32 is measured from the end of the six-byte branch.
		targetRVA := int64(cmpRVA) + 10 + int64(disp)
		if targetRVA < 0 || targetRVA > int64(^uint32(0)) {
			continue
		}
		targetOff, ok := img.RVAToOffset(uint32(targetRVA))
		if !ok {
			continue
		}
		// Verify the branch target really is the encrypt-check block:
		//   F6 47 ?? 04   test byte ptr [rdi+??],4
		//   je ...        (0F 84 / 74)
		if int(targetOff)+4 > len(data) {
			continue
		}
		blk := data[targetOff : targetOff+4]
		if blk[0] != 0xF6 || (blk[1]&0xC0) != 0x40 || (blk[1]>>3)&0x7 != 0x0 || blk[3] != 0x04 {
			continue
		}
		// The accept path is the fallthrough: after the six-byte je.
		acceptRVA := cmpRVA + 10
		rel := int(acceptRVA) - int(cmpRVA+2)
		rep.Found = true
		rep.PatchRVA = formatRVA(cmpRVA)
		rep.PatchOffset = start + uint32(i)
		rep.AcceptRVA = formatRVA(acceptRVA)
		rep.ShortJumpOK = rel > 0 && rel <= 0x7f
		if !rep.ShortJumpOK {
			rep.Note = fmt.Sprintf("accept path is %d bytes away; a short jump cannot reach it", rel)
		}
		return rep, nil
	}
	rep.Note = "encrypt gate pattern not found"
	return rep, nil
}

func sectionByName(img ImageMap, name string) (Section, bool) {
	for _, s := range img.Sections {
		if s.Name == name {
			return s, true
		}
	}
	return Section{}, false
}
