package mobile

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
)

func History(workspace string) ([]Report, error) {
	result := []Report{}
	root, err := os.OpenRoot(workspace)
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := root.Open("analysis/android")
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		a, _ := entries[i].Info()
		b, _ := entries[j].Info()
		if a == nil || b == nil {
			return entries[i].Name() < entries[j].Name()
		}
		return a.ModTime().After(b.ModTime())
	})
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		file, e := root.Open(filepath.Join("analysis/android", entry.Name(), "report.json"))
		if e != nil {
			continue
		}
		var report Report
		e = json.NewDecoder(io.LimitReader(file, 32<<20)).Decode(&report)
		file.Close()
		if e != nil {
			continue
		}
		report.Result.Source = ""
		report.Result.Manifest = ""
		report.Result.Classes = nil
		report.Result.References = nil
		result = append(result, report)
		if len(result) >= 50 {
			break
		}
	}
	return result, nil
}
