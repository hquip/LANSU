package evidence

import (
	"bytes"
	"context"
	"database/sql"

	"lansu/db"
)

// SyntheticExchange is an HTTP(ish) request/response pair that was NOT captured
// by the traffic proxy — it is synthesized from an inbound OOB/OAST callback so
// a blind-vuln finding can bind the callback as retained traffic evidence.
type SyntheticExchange struct {
	SourceID    string // stable id, e.g. "oast:<token>:<interaction id>"
	URL         string
	Method      string
	Status      int
	ContentType string
	ReqHead     string
	ReqBody     []byte
	RespHead    string
	RespBody    []byte
	CapturedAt  int64 // unix seconds (matches real captures and the frontend)
}

// AddSyntheticToFinding binds a synthetic exchange to an EXISTING finding, so a
// second callback for the same token (e.g. DNS first, then HTTP) adds its own
// head/body as another proof instead of being dropped by writeback idempotency.
func (s *Store) AddSyntheticToFinding(ctx context.Context, taskID, findingID int64, ex SyntheticExchange, role, note string) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockTaskEvidenceTx(tx, taskID); err != nil {
			return err
		}
		rh, err := s.writeBody(bytes.NewReader(ex.ReqBody), int64(len(ex.ReqBody)), "")
		if err != nil {
			return err
		}
		ph, err := s.writeBody(bytes.NewReader(ex.RespBody), int64(len(ex.RespBody)), "")
		if err != nil {
			return err
		}
		v := db.TrafficEvidenceSnapshot{
			SourceTrafficID: ex.SourceID, CapturedAt: ex.CapturedAt, URL: ex.URL, Method: ex.Method,
			Status: ex.Status, ContentType: ex.ContentType, ReqHead: ex.ReqHead, RespHead: ex.RespHead,
			ReqHash: rh, RespHash: ph, ReqLen: int64(len(ex.ReqBody)), RespLen: int64(len(ex.RespBody)),
		}
		v = v.Normalize()
		v.ID = db.TrafficSnapshotID(v)
		prepared := []db.PreparedTrafficEvidence{{Ref: db.TrafficRef{TrafficID: ex.SourceID, Role: role, Note: note}, Snapshot: v}}
		return db.AddFindingTrafficTx(tx, findingID, prepared)
	})
}

// RecordSynthetic records a finding whose evidence is a synthetic exchange. It
// mirrors Record but builds the snapshot from caller-supplied bytes instead of
// reading the traffic store, so the native OAST receiver can bind a callback it
// just received. Body bytes are content-addressed into the evidence store the
// same way captured bodies are.
func (s *Store) RecordSynthetic(ctx context.Context, in db.RecordFindingInput, ex SyntheticExchange, role, note string) (out *db.RecordedFinding, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		rh, err := s.writeBody(bytes.NewReader(ex.ReqBody), int64(len(ex.ReqBody)), "")
		if err != nil {
			return err
		}
		ph, err := s.writeBody(bytes.NewReader(ex.RespBody), int64(len(ex.RespBody)), "")
		if err != nil {
			return err
		}
		v := db.TrafficEvidenceSnapshot{
			SourceTrafficID: ex.SourceID, CapturedAt: ex.CapturedAt, URL: ex.URL, Method: ex.Method,
			Status: ex.Status, ContentType: ex.ContentType, ReqHead: ex.ReqHead, RespHead: ex.RespHead,
			ReqHash: rh, RespHash: ph, ReqLen: int64(len(ex.ReqBody)), RespLen: int64(len(ex.RespBody)),
		}
		v = v.Normalize()
		v.ID = db.TrafficSnapshotID(v)
		prepared := []db.PreparedTrafficEvidence{{Ref: db.TrafficRef{TrafficID: ex.SourceID, Role: role, Note: note}, Snapshot: v}}
		out, err = db.RecordFindingTx(ctx, tx, in, prepared)
		return err
	})
	return
}
