package evidence

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"lansu/db"
	"strconv"
	"time"
	"unicode/utf8"
)

func (s *Store) ValidationTraffic(ctx context.Context, findingID int64, refs []db.ValidationRef) ([]db.ValidationSnapshot, error) {
	out := []db.ValidationSnapshot{}
	for _, ref := range refs {
		if ref.Kind != "traffic" {
			continue
		}
		id, err := strconv.ParseInt(ref.ID, 10, 64)
		if err != nil {
			return nil, err
		}
		binding, err := s.Binding(ctx, findingID, id)
		if err != nil {
			return nil, err
		}
		value := map[string]any{"url": binding.Snapshot.URL, "method": binding.Snapshot.Method, "status": binding.Snapshot.Status, "request_headers": binding.Snapshot.ReqHead, "response_headers": binding.Snapshot.RespHead, "request_sha256": binding.Snapshot.ReqHash, "response_sha256": binding.Snapshot.RespHash}
		for _, side := range []string{"request", "response"} {
			file, size, err := s.OpenBody(binding.Snapshot, side)
			if err != nil {
				return nil, err
			}
			if size > 128<<10 {
				file.Close()
				return nil, errors.New("验证流量正文超过 128 KiB，请选择聚焦的实际请求/响应")
			}
			body, err := io.ReadAll(io.LimitReader(file, (128<<10)+1))
			file.Close()
			if err != nil {
				return nil, err
			}
			if utf8.Valid(body) && bytes.IndexByte(body, 0) < 0 {
				value[side+"_body"] = string(body)
			} else {
				value[side+"_body_base64"] = base64.StdEncoding.EncodeToString(body)
			}
		}
		content, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		ts := binding.Snapshot.CapturedAt
		observed := time.UnixMilli(ts)
		if ts < 100000000000 {
			observed = time.Unix(ts, 0)
		}
		out = append(out, db.ValidationSnapshot{Ref: ref, Tool: "captured_http", Content: string(content), ObservedAt: observed})
	}
	return out, nil
}
