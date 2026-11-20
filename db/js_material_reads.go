package db

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
)

type JSMaterialRead struct {
	SourceID   string   `json:"source_id"`
	SHA256     string   `json:"sha256"`
	Total      int      `json:"total_bytes"`
	Ranges     [][2]int `json:"ranges"`
	ReadBytes  int      `json:"read_bytes"`
	NextOffset int      `json:"next_offset"`
	Complete   bool     `json:"complete"`
}

func (d *DB) JSMaterialReads(ctx context.Context, jobID int64) (map[string]JSMaterialRead, error) {
	rows, e := d.QueryContext(ctx, `SELECT source_id,sha256,total_bytes,ranges FROM agent_js_material_reads WHERE delegation_id=$1`, jobID)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	result := map[string]JSMaterialRead{}
	for rows.Next() {
		var v JSMaterialRead
		var raw []byte
		if e = rows.Scan(&v.SourceID, &v.SHA256, &v.Total, &raw); e != nil {
			return nil, e
		}
		if e = json.Unmarshal(raw, &v.Ranges); e != nil {
			return nil, e
		}
		v.summarize()
		result[v.SourceID] = v
	}
	return result, rows.Err()
}
func (v *JSMaterialRead) summarize() {
	v.ReadBytes = 0
	v.NextOffset = 0
	for _, r := range v.Ranges {
		v.ReadBytes += r[1] - r[0]
	}
	if len(v.Ranges) > 0 && v.Ranges[0][0] == 0 {
		v.NextOffset = v.Ranges[0][1]
	}
	v.Complete = v.NextOffset == v.Total
}
func (d *DB) RecordJSMaterialRead(ctx context.Context, jobID int64, sourceID, sha string, start, end, total int) (JSMaterialRead, error) {
	v := JSMaterialRead{SourceID: sourceID, SHA256: sha, Total: total, Ranges: [][2]int{}}
	if jobID <= 0 || sourceID == "" || len(sourceID) > 200 || len(sha) != 64 || total < 0 || total > 16<<20 || start < 0 || end < start || end > total {
		return v, errors.New("invalid JS read range")
	}
	tx, e := d.BeginTx(ctx, nil)
	if e != nil {
		return v, e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `INSERT INTO agent_js_material_reads(delegation_id,source_id,sha256,total_bytes) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, jobID, sourceID, sha, total); e != nil {
		return v, e
	}
	var raw []byte
	var storedSHA string
	var storedTotal int
	if e = tx.QueryRowContext(ctx, `SELECT sha256,total_bytes,ranges FROM agent_js_material_reads WHERE delegation_id=$1 AND source_id=$2 FOR UPDATE`, jobID, sourceID).Scan(&storedSHA, &storedTotal, &raw); e != nil {
		return v, e
	}
	if storedSHA != sha || storedTotal != total {
		return v, errors.New("JS material snapshot changed")
	}
	if e = json.Unmarshal(raw, &v.Ranges); e != nil {
		return v, e
	}
	if end > start {
		v.Ranges = append(v.Ranges, [2]int{start, end})
	}
	sort.Slice(v.Ranges, func(i, j int) bool { return v.Ranges[i][0] < v.Ranges[j][0] })
	merged := [][2]int{}
	for _, r := range v.Ranges {
		if len(merged) == 0 || r[0] > merged[len(merged)-1][1] {
			merged = append(merged, r)
		} else if r[1] > merged[len(merged)-1][1] {
			merged[len(merged)-1][1] = r[1]
		}
	}
	if len(merged) > 4096 {
		return v, errors.New("continue JS reads from next_offset")
	}
	v.Ranges = merged
	v.summarize()
	raw, _ = json.Marshal(merged)
	if _, e = tx.ExecContext(ctx, `UPDATE agent_js_material_reads SET ranges=$3 WHERE delegation_id=$1 AND source_id=$2`, jobID, sourceID, string(raw)); e != nil {
		return v, e
	}
	return v, tx.Commit()
}
