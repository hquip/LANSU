package db

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
)

func (d *DB) MarkValidationEvidenceRead(ctx context.Context, id, version, conversationID int64, index, start, end, total int) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw, indicesRaw []byte
	if err = tx.QueryRowContext(ctx, "SELECT read_ranges,read_indices FROM finding_review_queue WHERE finding_id=$1 AND version=$2 AND conversation_id=$3 AND state='running' FOR UPDATE", id, version, conversationID).Scan(&raw, &indicesRaw); err != nil {
		return err
	}
	ranges := map[string][][2]int{}
	if err = json.Unmarshal(raw, &ranges); err != nil {
		return err
	}
	key := strconv.Itoa(index)
	rows := append(ranges[key], [2]int{start, end})
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	merged := [][2]int{}
	for _, item := range rows {
		if len(merged) == 0 || item[0] > merged[len(merged)-1][1] {
			merged = append(merged, item)
		} else if item[1] > merged[len(merged)-1][1] {
			merged[len(merged)-1][1] = item[1]
		}
	}
	ranges[key] = merged
	var read []int
	if err = json.Unmarshal(indicesRaw, &read); err != nil {
		return err
	}
	if len(merged) == 1 && merged[0][0] == 0 && merged[0][1] >= total {
		seen := false
		for _, i := range read {
			if i == index {
				seen = true
			}
		}
		if !seen {
			read = append(read, index)
		}
	}
	raw, _ = json.Marshal(ranges)
	indicesRaw, _ = json.Marshal(read)
	if _, err = tx.ExecContext(ctx, "UPDATE finding_review_queue SET read_ranges=$4,read_indices=$5 WHERE finding_id=$1 AND version=$2 AND conversation_id=$3", id, version, conversationID, string(raw), string(indicesRaw)); err != nil {
		return err
	}
	return tx.Commit()
}
