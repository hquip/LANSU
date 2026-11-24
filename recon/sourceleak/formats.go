package sourceleak

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path"
	"strings"
)

func mapAudit(r *Report, data []byte) error {
	var m struct {
		Version        int
		SourceRoot     string
		Sources        []string
		SourcesContent []*string
	}
	if json.Unmarshal(data, &m) != nil || m.Version != 3 || m.Sources == nil {
		return errors.New("expected a v3 source map with a sources array")
	}
	if len(m.Sources) > maxFileCount || len(m.SourcesContent) > len(m.Sources) {
		return errors.New("invalid or oversized source list")
	}
	budget := maxAuditBytes
	var root string
	var unsafeRoot bool
	switch {
	case len(m.SourceRoot) > maxSourcePath:
		unsafeRoot = true
	case m.SourceRoot != "":
		root, unsafeRoot, _ = normalizeSourcePath(m.SourceRoot)
		if root == "_unnamed_" && unsafeRoot {
			root = ""
		}
	}
	for i, name := range m.Sources {
		name, unsafe, rooted := normalizeSourcePath(name)
		if !rooted {
			if root != "" {
				name = root + "/" + name
			}
			unsafe = unsafe || unsafeRoot || len(name) > maxSourcePath
		}
		f := sourceFile(name, unsafe)
		if i < len(m.SourcesContent) && m.SourcesContent[i] != nil {
			auditFile(&f, []byte(*m.SourcesContent[i]), &budget, true)
		} else {
			f.Note = "sourcesContent missing"
		}
		r.Files = append(r.Files, f)
	}
	return nil
}

func wxAudit(r *Report, data []byte) error {
	if bytes.HasPrefix(data, []byte("V1MMWX")) {
		r.Encrypted = true
		r.Note = "encrypted; use the existing wxapkg decrypt flow"
		return nil
	}
	if len(data) < 18 || data[0] != 0xbe || data[13] != 0xed {
		return errors.New("invalid unencrypted wxapkg header")
	}
	count := uint64(binary.BigEndian.Uint32(data[14:18]))
	if count > maxFileCount {
		return errors.New("too many wxapkg entries")
	}
	type entry struct {
		name       string
		start, end uint64
	}
	entries := make([]entry, 0, count)
	off := 18
	for range count {
		if len(data)-off < 4 {
			return errors.New("truncated wxapkg index")
		}
		n := int64(binary.BigEndian.Uint32(data[off : off+4]))
		off += 4
		if n == 0 || n > 1024 || n+8 > int64(len(data)-off) {
			return errors.New("invalid wxapkg filename length")
		}
		name := string(data[off : off+int(n)])
		off += int(n)
		start := uint64(binary.BigEndian.Uint32(data[off : off+4]))
		end := start + uint64(binary.BigEndian.Uint32(data[off+4:off+8]))
		off += 8
		entries = append(entries, entry{name, start, end})
	}
	budget := maxAuditBytes
	var hashed uint64
	for _, e := range entries {
		if e.start < uint64(off) || e.end > uint64(len(data)) {
			return errors.New("wxapkg file lies outside its data section")
		}
		f := fileEntry(strings.TrimPrefix(e.name, "/"))
		hashed += e.end - e.start
		if hashed > maxAuditBytes {
			return errors.New("wxapkg files exceed the audit budget")
		}
		name := strings.ToLower(path.Base(f.Path))
		auditFile(&f, data[e.start:e.end], &budget, f.Sensitive || name == "app-config.json" || strings.HasSuffix(name, ".js"))
		r.Files = append(r.Files, f)
	}
	return nil
}
