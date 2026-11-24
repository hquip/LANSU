package wxhost

// Minimal PE reader: enough to enumerate import descriptors and the export
// name table. The WMPF runtime is shipped as unsigned-relative PE32+ images
// whose only contract with the host is a handful of named exports, so import
// and export inspection is how we prove self-containment without loading
// anything into our own process.

import (
	"encoding/binary"
	"fmt"
	"os"
)

type peSection struct {
	virtualAddr uint32
	virtualSize uint32
	rawOff      uint32
	rawSize     uint32
}

type peImage struct {
	data     []byte
	sections []peSection
	imageBase uint64
}

func openPE(path string) (*peImage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("%s: not a PE image", path)
	}
	e := int(binary.LittleEndian.Uint32(data[0x3c:]))
	if e+24 > len(data) || string(data[e:e+4]) != "PE\x00\x00" {
		return nil, fmt.Errorf("%s: bad PE signature", path)
	}
	coff := e + 4
	nsec := int(binary.LittleEndian.Uint16(data[coff+2:]))
	optSize := int(binary.LittleEndian.Uint16(data[coff+16:]))
	opt := coff + 20
	if opt+optSize > len(data) {
		return nil, fmt.Errorf("%s: truncated optional header", path)
	}
	magic := binary.LittleEndian.Uint16(data[opt:])
	var imageBase uint64
	switch magic {
	case 0x20b:
		imageBase = binary.LittleEndian.Uint64(data[opt+24:])
	case 0x10b:
		imageBase = uint64(binary.LittleEndian.Uint32(data[opt+28:]))
	default:
		return nil, fmt.Errorf("%s: unknown optional header magic 0x%x", path, magic)
	}
	img := &peImage{data: data, imageBase: imageBase}
	secOff := opt + optSize
	for i := 0; i < nsec; i++ {
		b := secOff + i*40
		if b+40 > len(data) {
			return nil, fmt.Errorf("%s: truncated section table", path)
		}
		img.sections = append(img.sections, peSection{
			virtualSize: binary.LittleEndian.Uint32(data[b+8:]),
			virtualAddr: binary.LittleEndian.Uint32(data[b+12:]),
			rawSize:     binary.LittleEndian.Uint32(data[b+16:]),
			rawOff:      binary.LittleEndian.Uint32(data[b+20:]),
		})
	}
	return img, nil
}

func (p *peImage) rvaToOff(rva uint32) (uint32, bool) {
	for _, s := range p.sections {
		size := s.virtualSize
		if s.rawSize > size {
			size = s.rawSize
		}
		if rva >= s.virtualAddr && rva < s.virtualAddr+size {
			delta := rva - s.virtualAddr
			if delta >= s.rawSize {
				return 0, false // lives in uninitialised data, no file bytes
			}
			return s.rawOff + delta, true
		}
	}
	return 0, false
}

func (p *peImage) cString(off uint32) string {
	if int(off) >= len(p.data) {
		return ""
	}
	end := int(off)
	for end < len(p.data) && p.data[end] != 0 {
		end++
	}
	return string(p.data[off:end])
}

// dataDir returns the (rva, size) pair for one optional-header data directory.
func (p *peImage) dataDir(index int) (uint32, uint32) {
	e := int(binary.LittleEndian.Uint32(p.data[0x3c:]))
	coff := e + 4
	opt := coff + 20
	magic := binary.LittleEndian.Uint16(p.data[opt:])
	base := opt + 96
	if magic == 0x20b {
		base = opt + 112
	}
	at := base + index*8
	if at+8 > len(p.data) {
		return 0, 0
	}
	return binary.LittleEndian.Uint32(p.data[at:]), binary.LittleEndian.Uint32(p.data[at+4:])
}

// ImportedDLLs lists every DLL named by an import descriptor.
func ImportedDLLs(path string) ([]string, error) {
	img, err := openPE(path)
	if err != nil {
		return nil, err
	}
	rva, _ := img.dataDir(1)
	if rva == 0 {
		return nil, nil
	}
	off, ok := img.rvaToOff(rva)
	if !ok {
		return nil, fmt.Errorf("%s: import directory outside file", path)
	}
	var out []string
	for i := 0; i < 4096; i++ {
		at := int(off) + i*20
		if at+20 > len(img.data) {
			break
		}
		nameRVA := binary.LittleEndian.Uint32(img.data[at+12:])
		if nameRVA == 0 {
			break
		}
		nameOff, ok := img.rvaToOff(nameRVA)
		if !ok {
			break
		}
		out = append(out, img.cString(nameOff))
	}
	return out, nil
}

// ImportTable returns DLL -> imported symbol names (ordinals rendered as #N).
func ImportTable(path string) (map[string][]string, error) {
	img, err := openPE(path)
	if err != nil {
		return nil, err
	}
	rva, _ := img.dataDir(1)
	out := map[string][]string{}
	if rva == 0 {
		return out, nil
	}
	off, ok := img.rvaToOff(rva)
	if !ok {
		return nil, fmt.Errorf("%s: import directory outside file", path)
	}
	for i := 0; i < 4096; i++ {
		at := int(off) + i*20
		if at+20 > len(img.data) {
			break
		}
		ilt := binary.LittleEndian.Uint32(img.data[at:])
		nameRVA := binary.LittleEndian.Uint32(img.data[at+12:])
		iat := binary.LittleEndian.Uint32(img.data[at+16:])
		if nameRVA == 0 {
			break
		}
		nameOff, ok := img.rvaToOff(nameRVA)
		if !ok {
			break
		}
		dll := img.cString(nameOff)
		thunk := ilt
		if thunk == 0 {
			thunk = iat
		}
		var syms []string
		if toff, ok := img.rvaToOff(thunk); ok {
			width := 4
			if img.imageBase > 0xffffffff {
				width = 8
			}
			for j := 0; j < 4096; j++ {
				pos := int(toff) + j*width
				if pos+width > len(img.data) {
					break
				}
				var v uint64
				if width == 8 {
					v = binary.LittleEndian.Uint64(img.data[pos:])
					if v == 0 {
						break
					}
					if v&(1<<63) != 0 {
						syms = append(syms, fmt.Sprintf("#%d", v&0xffff))
						continue
					}
					nameOff, ok := img.rvaToOff(uint32(v & 0x7fffffff) + 2)
					if !ok {
						break
					}
					syms = append(syms, img.cString(nameOff))
					continue
				}
				u := binary.LittleEndian.Uint32(img.data[pos:])
				if u == 0 {
					break
				}
				if u&(1<<31) != 0 {
					syms = append(syms, fmt.Sprintf("#%d", u&0xffff))
					continue
				}
				nameOff, ok := img.rvaToOff((u & 0x7fffffff) + 2)
				if !ok {
					break
				}
				syms = append(syms, img.cString(nameOff))
			}
		}
		out[dll] = syms
	}
	return out, nil
}

// ExportNames returns the named export table. Forwarded exports keep their
// bare name; ordinals without a name are not reported.
func ExportNames(path string) ([]string, error) {
	img, err := openPE(path)
	if err != nil {
		return nil, err
	}
	rva, _ := img.dataDir(0)
	if rva == 0 {
		return nil, nil
	}
	off, ok := img.rvaToOff(rva)
	if !ok {
		return nil, fmt.Errorf("%s: export directory outside file", path)
	}
	if int(off)+40 > len(img.data) {
		return nil, fmt.Errorf("%s: truncated export directory", path)
	}
	numNames := binary.LittleEndian.Uint32(img.data[off+24:])
	nameTableRVA := binary.LittleEndian.Uint32(img.data[off+32:])
	if numNames == 0 || nameTableRVA == 0 {
		return nil, nil
	}
	tOff, ok := img.rvaToOff(nameTableRVA)
	if !ok {
		return nil, fmt.Errorf("%s: export name table outside file", path)
	}
	out := make([]string, 0, numNames)
	for i := uint32(0); i < numNames && i < 65536; i++ {
		pos := int(tOff) + int(i)*4
		if pos+4 > len(img.data) {
			break
		}
		nrva := binary.LittleEndian.Uint32(img.data[pos:])
		nOff, ok := img.rvaToOff(nrva)
		if !ok {
			continue
		}
		out = append(out, img.cString(nOff))
	}
	return out, nil
}

// ExportRVA resolves one named export to its image RVA.
func ExportRVA(path, name string) (uint32, error) {
	img, err := openPE(path)
	if err != nil {
		return 0, err
	}
	rva, _ := img.dataDir(0)
	if rva == 0 {
		return 0, fmt.Errorf("%s: no export directory", path)
	}
	off, ok := img.rvaToOff(rva)
	if !ok {
		return 0, fmt.Errorf("%s: export directory outside file", path)
	}
	numNames := binary.LittleEndian.Uint32(img.data[off+24:])
	funcTableRVA := binary.LittleEndian.Uint32(img.data[off+28:])
	nameTableRVA := binary.LittleEndian.Uint32(img.data[off+32:])
	ordTableRVA := binary.LittleEndian.Uint32(img.data[off+36:])
	tOff, ok := img.rvaToOff(nameTableRVA)
	if !ok || numNames == 0 {
		return 0, fmt.Errorf("%s: export %q not found", path, name)
	}
	fOff, okf := img.rvaToOff(funcTableRVA)
	oOff, oko := img.rvaToOff(ordTableRVA)
	if !okf || !oko {
		return 0, fmt.Errorf("%s: export tables outside file", path)
	}
	for i := uint32(0); i < numNames; i++ {
		npos := int(tOff) + int(i)*4
		opos := int(oOff) + int(i)*2
		if npos+4 > len(img.data) || opos+2 > len(img.data) {
			break
		}
		nrva := binary.LittleEndian.Uint32(img.data[npos:])
		nOff, ok := img.rvaToOff(nrva)
		if !ok {
			continue
		}
		if img.cString(nOff) != name {
			continue
		}
		ord := binary.LittleEndian.Uint16(img.data[opos:])
		fpos := int(fOff) + int(ord)*4
		if fpos+4 > len(img.data) {
			break
		}
		return binary.LittleEndian.Uint32(img.data[fpos:]), nil
	}
	return 0, fmt.Errorf("%s: export %q not found", path, name)
}
