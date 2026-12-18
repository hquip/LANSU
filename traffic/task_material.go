package traffic

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// TaskMaterialRef is an index entry, never a response body or credential header.
// The resource omits query parameters, URL user info, and fragments.
type TaskMaterialRef struct {
	TrafficID          string `json:"traffic_id"`
	Resource           string `json:"resource"`
	Method             string `json:"method"`
	Status             int    `json:"status"`
	ContentType        string `json:"content_type"`
	Bytes              int64  `json:"bytes"`
	CaptureTruncated   bool   `json:"capture_truncated"`
	Kind               string `json:"kind"`
	HandoffEligible    bool   `json:"handoff_eligible"`
	JSAnalysisEligible bool   `json:"js_analysis_eligible"`
}

// TaskResponseMaterials pages only the given task's saved response index. The
// rowid cursor remains stable when new captures arrive between page requests.
// Ownership must additionally be checked by the controller before calling this.
func (t *Traffic) TaskResponseMaterials(ctx context.Context, taskID, before int64, limit int, kinds ...string) ([]TaskMaterialRef, int64, error) {
	kind := ""
	if len(kinds) > 0 {
		kind = kinds[0]
	}
	if taskID <= 0 || before < 0 || limit < 1 || limit > 20 || len(kinds) > 1 || kind != "" && kind != "javascript" {
		return nil, 0, errors.New("invalid task material page")
	}
	rows, err := t.db.QueryContext(ctx, `SELECT e.rowid,e.id,e.url,e.method,e.status,COALESCE(e.content_type,''),COALESCE(e.resp_len,0),e.body_truncated
FROM exchanges e JOIN capture_lineage l ON l.traffic_id=e.id
WHERE l.task_id=? AND (?=0 OR e.rowid<?)
AND (EXISTS(SELECT 1 FROM exchange_bodies b WHERE b.id=e.id) OR COALESCE(e.path,'')<>'')
AND (?='' OR lower(e.content_type) LIKE '%javascript%' OR lower(e.content_type) LIKE '%ecmascript%'
OR lower(substr(e.url,1,instr(e.url||'?','?')-1)) GLOB '*.js'
OR lower(substr(e.url,1,instr(e.url||'?','?')-1)) GLOB '*.mjs'
OR lower(substr(e.url,1,instr(e.url||'?','?')-1)) GLOB '*.cjs'
OR lower(substr(e.url,1,instr(e.url||'?','?')-1)) GLOB '*.js.map')
ORDER BY e.rowid DESC LIMIT ?`, taskID, before, before, kind, limit+1)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []TaskMaterialRef{}
	var last, next int64
	for rows.Next() {
		var item TaskMaterialRef
		var cursor int64
		var rawURL string
		if err = rows.Scan(&cursor, &item.TrafficID, &rawURL, &item.Method, &item.Status, &item.ContentType, &item.Bytes, &item.CaptureTruncated); err != nil {
			return nil, 0, err
		}
		if len(items) == limit {
			next = last
			break
		}
		if parsed, parseErr := url.Parse(rawURL); parseErr == nil {
			item.Resource = parsed.EscapedPath()
		}
		if item.Resource == "" {
			item.Resource = "/"
		}
		item.ContentType = strings.ToLower(strings.TrimSpace(strings.SplitN(item.ContentType, ";", 2)[0]))
		path := strings.ToLower(item.Resource)
		switch {
		case strings.Contains(item.ContentType, "javascript"), strings.Contains(item.ContentType, "ecmascript"), strings.HasSuffix(path, ".js"), strings.HasSuffix(path, ".mjs"), strings.HasSuffix(path, ".cjs"), strings.HasSuffix(path, ".js.map"):
			item.Kind = "javascript"
		case strings.Contains(item.ContentType, "html"):
			item.Kind = "page"
		case strings.Contains(item.ContentType, "json"), strings.Contains(item.ContentType, "xml"):
			item.Kind = "structured_response"
		case strings.HasPrefix(item.ContentType, "text/"):
			item.Kind = "text"
		default:
			item.Kind = "other"
		}
		item.HandoffEligible = item.Kind != "other" && item.Bytes > 0 && item.Bytes <= 4<<20
		item.JSAnalysisEligible = item.Kind == "javascript" && item.Bytes > 0 && item.Bytes <= 16<<20
		items = append(items, item)
		last = cursor
	}
	return items, next, rows.Err()
}

// TaskResponseMaterial reads saved bytes only. It never requests the origin.
func (t *Traffic) TaskResponseMaterial(ctx context.Context, taskID int64, id string) ([]byte, map[string]any, error) {
	return t.TaskResponseMaterialBounded(ctx, taskID, id, 4<<20)
}

// TaskResponseMaterialBounded is for server-owned, bounded offline preprocessing.
// The model cannot supply an arbitrary read limit or a filesystem path.
func (t *Traffic) TaskResponseMaterialBounded(ctx context.Context, taskID int64, id string, limit int64) ([]byte, map[string]any, error) {
	if limit <= 0 || limit > 16<<20 {
		return nil, nil, errors.New("invalid saved material limit")
	}
	var owned bool
	if err := t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM capture_lineage WHERE traffic_id=? AND task_id=?)`, id, taskID).Scan(&owned); err != nil || !owned {
		return nil, nil, errors.New("record is not captured for this task")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var body []byte
	var metadata map[string]any
	err := t.readExchange(id, true, func(e EvidenceExchange) error {
		if e.RespLen > limit {
			return fmt.Errorf("saved response exceeds %d bytes; choose focused material", limit)
		}
		var err error
		body, err = io.ReadAll(io.LimitReader(e.Response, limit+1))
		if err != nil {
			return err
		}
		if int64(len(body)) > limit {
			return errors.New("saved response exceeds material limit")
		}
		decompressedFrom := ""
		if decoded, enc, ok := decompressHTTPBody(e.RespHead, body, limit); ok {
			body = decoded
			decompressedFrom = enc
		}
		metadata = map[string]any{"traffic_id": id, "method": e.Method, "url": e.URL, "status": e.Status, "capture_truncated": e.BodyTruncated, "bytes": len(body), "sha256": fmt.Sprintf("%x", sha256.Sum256(body))}
		if decompressedFrom != "" {
			metadata["decompressed_from"] = decompressedFrom
		}
		return nil
	})
	return body, metadata, err
}
