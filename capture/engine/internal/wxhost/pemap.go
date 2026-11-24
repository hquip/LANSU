package wxhost

import (
	"encoding/binary"
	"fmt"
	"os"
)

// Section is one PE section with both the in-memory RVA and the on-disk raw
// range, so a caller can translate a byte-pattern hit found in the file into
// the virtual address the loader will map it to.
type Section struct {
	Name        string `json:"name"`
	RVA         uint32 `json:"rva"`
	VirtualSize uint32 `json:"virtual_size"`
	RawOffset   uint32 `json:"raw_offset"`
	RawSize     uint32 `json:"raw_size"`
}

// ImageMap is the section table of a PE image plus its preferred base address.
type ImageMap struct {
	Path      string    `json:"path"`
	ImageBase uint64    `json:"image_base"`
	Sections  []Section `json:"sections"`
}

// MapImage parses only the section table of a PE file. It is cheap (no import
// or export walk) and is what a byte-pattern scanner needs to report a virtual
// address for a hit.
func MapImage(path string) (ImageMap, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ImageMap{}, err
	}
	m := ImageMap{Path: path}
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return m, fmt.Errorf("%s: not a PE file", path)
	}
	pe := int(binary.LittleEndian.Uint32(data[0x3c:]))
	if pe+24 > len(data) || data[pe] != 'P' || data[pe+1] != 'E' {
		return m, fmt.Errorf("%s: missing PE signature", path)
	}
	nsec := int(binary.LittleEndian.Uint16(data[pe+6:]))
	optSize := int(binary.LittleEndian.Uint16(data[pe+20:]))
	opt := pe + 24
	if opt+2 > len(data) {
		return m, fmt.Errorf("%s: truncated optional header", path)
	}
	magic := binary.LittleEndian.Uint16(data[opt:])
	switch magic {
	case 0x20b:
		if opt+32 > len(data) {
			return m, fmt.Errorf("%s: truncated PE32+ header", path)
		}
		m.ImageBase = binary.LittleEndian.Uint64(data[opt+24:])
	case 0x10b:
		if opt+32 > len(data) {
			return m, fmt.Errorf("%s: truncated PE32 header", path)
		}
		m.ImageBase = uint64(binary.LittleEndian.Uint32(data[opt+28:]))
	default:
		return m, fmt.Errorf("%s: unknown optional header magic 0x%x", path, magic)
	}
	base := opt + optSize
	m.Sections = make([]Section, 0, nsec)
	for i := 0; i < nsec; i++ {
		off := base + i*40
		if off+40 > len(data) {
			return m, fmt.Errorf("%s: truncated section table", path)
		}
		name := string(trimNul(data[off : off+8]))
		s := Section{
			Name:        name,
			VirtualSize: binary.LittleEndian.Uint32(data[off+8:]),
			RVA:         binary.LittleEndian.Uint32(data[off+12:]),
			RawSize:     binary.LittleEndian.Uint32(data[off+16:]),
			RawOffset:   binary.LittleEndian.Uint32(data[off+20:]),
		}
		m.Sections = append(m.Sections, s)
	}
	return m, nil
}

// OffsetToRVA maps a file offset to a virtual address, reporting false when the
// offset is not covered by any section's raw data.
func (m ImageMap) OffsetToRVA(off uint32) (uint32, bool) {
	for _, s := range m.Sections {
		if s.RawSize == 0 {
			continue
		}
		if off >= s.RawOffset && off < s.RawOffset+s.RawSize {
			return s.RVA + (off - s.RawOffset), true
		}
	}
	return 0, false
}

// RVAToOffset maps a virtual address to a file offset, reporting false when the
// address falls in a section's uninitialised tail (no file bytes).
func (m ImageMap) RVAToOffset(rva uint32) (uint32, bool) {
	for _, s := range m.Sections {
		span := s.VirtualSize
		if s.RawSize > span {
			span = s.RawSize
		}
		if rva < s.RVA || rva >= s.RVA+span {
			continue
		}
		delta := rva - s.RVA
		if delta >= s.RawSize {
			return 0, false
		}
		return s.RawOffset + delta, true
	}
	return 0, false
}

// Section returns the section whose virtual range contains rva.
func (m ImageMap) Section(rva uint32) (Section, bool) {
	for _, s := range m.Sections {
		span := s.VirtualSize
		if s.RawSize > span {
			span = s.RawSize
		}
		if rva >= s.RVA && rva < s.RVA+span {
			return s, true
		}
	}
	return Section{}, false
}

func trimNul(b []byte) []byte {
	for i, c := range b {
		if c == 0 {
			return b[:i]
		}
	}
	return b
}
