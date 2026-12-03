package server

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	"lansu/captureengine/wxapkg"
)

const (
	wxPackageLimit = 16 << 20
	wxOutputLimit  = 32 << 20
	wxMemberLimit  = 2048
)

var wxAppID = regexp.MustCompile(`^wx[0-9a-fA-F]{16}$`)

// RunWXPackageWorker unpacks stdin into a ZIP on stdout. The subprocess has
// no workspace paths and does not load or execute any bundle code.
func RunWXPackageWorker(appID string, reconstruct bool, input io.Reader, output io.Writer) error {
	if appID != "" && !wxAppID.MatchString(appID) {
		return errors.New("invalid mini-program AppID")
	}
	data, err := io.ReadAll(io.LimitReader(input, wxPackageLimit+1))
	if err != nil || len(data) > wxPackageLimit {
		return errors.New("wxapkg exceeds input limit")
	}
	data, err = wxapkg.Decrypt(appID, data)
	if err != nil {
		return err
	}
	if err := validateWXPackageIndex(data); err != nil {
		return err
	}
	files, err := wxapkg.Unpack(data)
	if err != nil {
		return err
	}
	archive := zip.NewWriter(output)
	seen := map[string]bool{}
	total := 0
	add := func(dir string, members []wxapkg.File) error {
		if len(seen)+len(members) > wxMemberLimit {
			return errors.New("too many unpacked or reconstructed files")
		}
		for _, f := range members {
			path, err := wxMemberPath(f.Name)
			if err != nil {
				return err
			}
			dst := dir + "/" + path
			key := strings.ToLower(dst)
			total += len(f.Data)
			if seen[key] || total > wxOutputLimit {
				return errors.New("duplicate member or output limit exceeded")
			}
			seen[key] = true
			w, err := archive.Create(dst)
			if err != nil {
				return err
			}
			if _, err := w.Write(f.Data); err != nil {
				return err
			}
		}
		return nil
	}
	if err := add("unpacked", files); err != nil {
		return err
	}
	if reconstruct {
		for _, f := range files {
			if f.Name == "app-config.json" || f.Name == "/app-config.json" {
				if len(f.Data) > 256<<10 || !boundedWXConfig(f.Data) {
					return errors.New("app-config.json exceeds reconstruction limits")
				}
			}
		}
		extra, notes := wxapkg.Reconstruct(files)
		if err := add("restored", extra); err != nil {
			return err
		}
		note, err := archive.Create("restoration.txt")
		if err != nil {
			return err
		}
		if _, err := io.WriteString(note, strings.Join(notes, "\n")); err != nil {
			return err
		}
	}
	return archive.Close()
}

func wxMemberPath(name string) (string, error) {
	// One leading slash is the wxapkg format's virtual root marker.
	name = strings.TrimPrefix(name, "/")
	if len(name) > 240 || name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "\\:<>\"|?*") {
		return "", errors.New("invalid wxapkg member path")
	}
	for _, part := range strings.Split(name, "/") {
		stem := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || !filepath.IsLocal(part) ||
			strings.Contains("|CON|PRN|AUX|NUL|CONIN$|CONOUT$|COM1|COM2|COM3|COM4|COM5|COM6|COM7|COM8|COM9|LPT1|LPT2|LPT3|LPT4|LPT5|LPT6|LPT7|LPT8|LPT9|", "|"+stem+"|") ||
			strings.ContainsFunc(part, func(r rune) bool { return r < 32 || r == 127 }) {
			return "", errors.New("non-portable wxapkg member path")
		}
	}
	return name, nil
}

func validateWXPackageIndex(data []byte) error {
	if len(data) < 18 || data[0] != 0xbe || data[13] != 0xed {
		return errors.New("invalid wxapkg header")
	}
	count := binary.BigEndian.Uint32(data[14:18])
	if count == 0 || count > wxMemberLimit {
		return errors.New("invalid wxapkg member count")
	}
	pos, total := 18, uint64(0)
	firstOffset := uint64(len(data))
	for i := uint32(0); i < count; i++ {
		if len(data)-pos < 4 {
			return errors.New("invalid wxapkg index")
		}
		n := int(binary.BigEndian.Uint32(data[pos:]))
		pos += 4
		if n < 1 || n > 241 || len(data)-pos < n+8 {
			return errors.New("invalid wxapkg index entry")
		}
		if _, err := wxMemberPath(string(data[pos : pos+n])); err != nil {
			return err
		}
		pos += n
		off, size := uint64(binary.BigEndian.Uint32(data[pos:])), uint64(binary.BigEndian.Uint32(data[pos+4:]))
		pos += 8
		total += size
		firstOffset = min(firstOffset, off)
		if off+size > uint64(len(data)) || total > wxPackageLimit {
			return errors.New("wxapkg member data exceeds limits")
		}
	}
	if firstOffset < uint64(pos) {
		return fmt.Errorf("wxapkg member overlaps the index")
	}
	return nil
}

func boundedWXConfig(data []byte) bool {
	depth, objects := 0, 0
	quoted, escaped := false, false
	for _, b := range data {
		if quoted {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			objects++
			if depth > 32 || objects > wxMemberLimit {
				return false
			}
		case '}', ']':
			depth--
		}
	}
	return true
}
