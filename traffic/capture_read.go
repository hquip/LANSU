package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"unicode/utf8"
)

// ReadCaptureExchange exposes bounded previews only after checking the channel.
// Evidence snapshots continue to hash and preserve the full original bodies.
func (t *Traffic) ReadCaptureExchange(ctx context.Context, binding, id string, offset, limit int) (map[string]any, error) {
	if offset < 0 || offset > 1<<30 {
		return nil, errors.New("invalid body offset")
	}
	if limit <= 0 || limit > 65536 {
		limit = 8192
	}
	var owner string
	if err := t.db.QueryRow("SELECT binding_id FROM capture_lineage WHERE traffic_id=?", id).Scan(&owner); err != nil {
		return nil, err
	}
	if owner != binding || binding == "" {
		return nil, errors.New("HTTP record is outside this capture binding")
	}
	var result map[string]any
	preview := func(reader io.Reader, total int64) (map[string]any, error) {
		skip := min(int64(offset), total)
		if seeker, ok := reader.(io.Seeker); ok {
			if _, err := seeker.Seek(skip, io.SeekCurrent); err != nil {
				return nil, err
			}
		} else {
			if _, err := io.CopyN(io.Discard, reader, skip); err != nil {
				return nil, err
			}
		}
		data, err := io.ReadAll(io.LimitReader(reader, int64(limit)))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) < min(int64(limit), total-skip) {
			return nil, io.ErrUnexpectedEOF
		}
		hash := sha256.Sum256(data)
		value := map[string]any{"content": data, "encoding": "base64", "offset": skip, "next_offset": skip + int64(len(data)), "total": total, "preview_truncated": skip+int64(len(data)) < total, "sha256_preview": hex.EncodeToString(hash[:])}
		if utf8.Valid(data) {
			value["text"] = string(data)
		}
		return value, nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := t.readExchange(id, true, func(e EvidenceExchange) error {
		request, err := preview(e.Request, e.ReqLen)
		if err != nil {
			return err
		}
		response, err := preview(e.Response, e.RespLen)
		if err != nil {
			return err
		}
		result = map[string]any{"body_truncated": e.BodyTruncated, "traffic_id": id, "url": e.URL, "method": e.Method, "status": e.Status, "request_head": e.ReqHead, "response_head": e.RespHead, "request": request, "response": response, "source": e.Provenance}
		return nil
	})
	return result, err
}
