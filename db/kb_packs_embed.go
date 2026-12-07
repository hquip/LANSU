package db

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

//go:embed all:kbpacks
var embeddedKBPacksFS embed.FS

// LoadEmbeddedKBPacks parses all built-in knowledge packs embedded into the binary.
func LoadEmbeddedKBPacks() ([]*KBPack, []error) {
	entries, err := fs.ReadDir(embeddedKBPacksFS, "kbpacks")
	if err != nil {
		return nil, []error{err}
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	var packs []*KBPack
	var errs []error
	for _, name := range dirs {
		p, err := loadKBPackFS(embeddedKBPacksFS, path.Join("kbpacks", name))
		if err != nil {
			errs = append(errs, fmt.Errorf("embedded:%s: %w", name, err))
			continue
		}
		packs = append(packs, p)
	}
	return packs, errs
}

func loadKBPackFS(fsys fs.FS, dir string) (*KBPack, error) {
	raw, err := fs.ReadFile(fsys, path.Join(dir, kbPackManifestFile))
	if err != nil {
		return nil, fmt.Errorf("读取 manifest: %w", err)
	}
	var m KBPackManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("解析 manifest: %w", err)
	}
	if m.Schema != 1 && m.Schema != 2 {
		return nil, fmt.Errorf("不支持的包 schema=%d（只支持 1/2）", m.Schema)
	}
	if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.Version) == "" {
		return nil, fmt.Errorf("manifest 缺少 id/version")
	}
	switch m.ReviewStatus {
	case "", "draft", "approved":
	default:
		return nil, fmt.Errorf("review_status=%q 只能是 draft/approved", m.ReviewStatus)
	}

	jsonl := true
	data, err := fs.ReadFile(fsys, path.Join(dir, "entries.jsonl"))
	if err != nil {
		jsonl = false
		data, err = fs.ReadFile(fsys, path.Join(dir, "entries.json"))
		if err != nil {
			return nil, fmt.Errorf("读取 entries.jsonl/entries.json: %w", err)
		}
	}
	if m.SHA256 != "" {
		hashData := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		sum := sha256.Sum256(hashData)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, strings.TrimSpace(m.SHA256)) {
			return nil, fmt.Errorf("entries 校验失败：manifest=%s 实际=%s", m.SHA256, got)
		}
	}

	items, err := decodeKBPackEntries(data, jsonl)
	if err != nil {
		return nil, err
	}
	status := KBStatusDraft
	if m.ReviewStatus == "approved" {
		status = KBStatusApproved
	}
	for i := range items {
		items[i].Status = status
		if items[i].Source == "" && len(m.Sources) == 1 {
			items[i].Source = strings.TrimSpace(m.Sources[0])
		}
	}
	if m.EntryCount > 0 && len(items) != m.EntryCount {
		return nil, fmt.Errorf("entry_count=%d，实际解析 %d 条", m.EntryCount, len(items))
	}
	return &KBPack{Dir: dir, Manifest: m, Entries: items}, nil
}

// SeedEmbeddedKBPacks idempotently seeds all built-in knowledge packs on startup.
func (d *DB) SeedEmbeddedKBPacks() (seeded, skipped int, errs []error) {
	packs, loadErrs := LoadEmbeddedKBPacks()
	errs = append(errs, loadErrs...)
	for _, p := range packs {
		flag := kbPackFlag(p.Manifest.ID, p.Manifest.Version)
		if v, _, _ := d.GetSetting(flag); v == "done" {
			skipped++
			continue
		}
		if err := d.SeedKBPack(p); err != nil {
			errs = append(errs, fmt.Errorf("%s@%s: %w", p.Manifest.ID, p.Manifest.Version, err))
			continue
		}
		seeded++
	}
	return seeded, skipped, errs
}
