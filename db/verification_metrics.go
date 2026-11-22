package db

import (
	"context"
	"database/sql"
	"encoding/json"
)

type VerificationMetrics struct {
	AutoReview         bool           `json:"auto_review"`
	Confirmed          int            `json:"confirmed"`
	Candidate          int            `json:"candidate"`
	EvidenceReady      int            `json:"evidence_ready"`
	Inconclusive       int            `json:"inconclusive"`
	FalsePositive      int            `json:"false_positive"`
	Suppressed         int            `json:"suppressed"`
	Legacy             int            `json:"legacy"`
	HumanConfirmed     int            `json:"human_confirmed"`
	HumanFalsePositive int            `json:"human_false_positive"`
	HumanPrecision     *float64       `json:"human_precision"`
	Severity           map[string]int `json:"severity"`
}

type verificationQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func verificationMetricsFrom(ctx context.Context, q verificationQuerier, taskID int64) (VerificationMetrics, error) {
	v := VerificationMetrics{Severity: map[string]int{}}
	rows, err := q.QueryContext(ctx, "SELECT verification_state,count(*) FROM findings WHERE ($1::bigint=0 OR task_id=$1) GROUP BY verification_state", taskID)
	if err != nil {
		return v, err
	}
	for rows.Next() {
		var state string
		var count int
		if err = rows.Scan(&state, &count); err != nil {
			rows.Close()
			return v, err
		}
		switch state {
		case "confirmed":
			v.Confirmed = count
		case "candidate":
			v.Candidate = count
		case "evidence_ready":
			v.EvidenceReady = count
		case "inconclusive":
			v.Inconclusive = count
		case "false_positive":
			v.FalsePositive = count
		case "suppressed":
			v.Suppressed = count
		case "legacy":
			v.Legacy = count
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return v, err
	}
	rows, err = q.QueryContext(ctx, "SELECT severity,count(*) FROM findings WHERE verification_state='confirmed' AND status<>'false_positive' AND ($1::bigint=0 OR task_id=$1) GROUP BY severity", taskID)
	if err != nil {
		return v, err
	}
	for rows.Next() {
		var key string
		var count int
		if err = rows.Scan(&key, &count); err != nil {
			rows.Close()
			return v, err
		}
		v.Severity[key] = count
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return v, err
	}
	err = q.QueryRowContext(ctx, "WITH latest AS(SELECT DISTINCT ON(r.finding_id) r.verdict FROM finding_verification_reviews r JOIN findings f ON f.id=r.finding_id WHERE r.actor='human' AND ($1::bigint=0 OR f.task_id=$1) ORDER BY r.finding_id,r.id DESC) SELECT count(*) FILTER(WHERE verdict='confirmed'),count(*) FILTER(WHERE verdict='false_positive') FROM latest", taskID).Scan(&v.HumanConfirmed, &v.HumanFalsePositive)
	if sum := v.HumanConfirmed + v.HumanFalsePositive; sum > 0 {
		n := float64(v.HumanConfirmed) / float64(sum)
		v.HumanPrecision = &n
	}
	return v, err
}
func (d *DB) VerificationJSON(ctx context.Context) json.RawMessage {
	v, err := d.VerificationMetrics(ctx)
	if err != nil {
		return nil
	}
	raw, _ := json.Marshal(v)
	return raw
}

func (d *DB) filteredVerificationJSON(ctx context.Context, where string, args []any) json.RawMessage {
	v := VerificationMetrics{Severity: map[string]int{}, AutoReview: d.GetBool("finding_auto_verification", true)}
	from := " FROM findings f LEFT JOIN tasks t ON t.id=f.task_id" + where
	rows, err := d.QueryContext(ctx, "SELECT f.verification_state,count(*)"+from+" GROUP BY f.verification_state", args...)
	if err != nil {
		return nil
	}
	for rows.Next() {
		var state string
		var count int
		if err = rows.Scan(&state, &count); err != nil {
			rows.Close()
			return nil
		}
		switch state {
		case "confirmed":
			v.Confirmed = count
		case "candidate":
			v.Candidate = count
		case "evidence_ready":
			v.EvidenceReady = count
		case "inconclusive":
			v.Inconclusive = count
		case "false_positive":
			v.FalsePositive = count
		case "suppressed":
			v.Suppressed = count
		case "legacy":
			v.Legacy = count
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil
	}
	rows.Close()
	sevWhere := " WHERE f.verification_state='confirmed' AND f.status<>'false_positive'"
	if where != "" {
		sevWhere = where + " AND f.verification_state='confirmed' AND f.status<>'false_positive'"
	}
	rows, err = d.QueryContext(ctx, "SELECT f.severity,count(*) FROM findings f LEFT JOIN tasks t ON t.id=f.task_id"+sevWhere+" GROUP BY f.severity", args...)
	if err != nil {
		return nil
	}
	for rows.Next() {
		var key string
		var count int
		if err = rows.Scan(&key, &count); err != nil {
			rows.Close()
			return nil
		}
		v.Severity[key] = count
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil
	}
	rows.Close()
	revWhere := " WHERE r.actor='human'"
	if where != "" {
		revWhere = where + " AND r.actor='human'"
	}
	if err = d.QueryRowContext(ctx, "WITH latest AS(SELECT DISTINCT ON(r.finding_id) r.verdict FROM finding_verification_reviews r JOIN findings f ON f.id=r.finding_id LEFT JOIN tasks t ON t.id=f.task_id"+revWhere+" ORDER BY r.finding_id,r.id DESC) SELECT count(*) FILTER(WHERE verdict='confirmed'),count(*) FILTER(WHERE verdict='false_positive') FROM latest", args...).Scan(&v.HumanConfirmed, &v.HumanFalsePositive); err == nil {
		if sum := v.HumanConfirmed + v.HumanFalsePositive; sum > 0 {
			n := float64(v.HumanConfirmed) / float64(sum)
			v.HumanPrecision = &n
		}
	}
	raw, _ := json.Marshal(v)
	return raw
}

func (d *DB) VerificationMetrics(ctx context.Context) (VerificationMetrics, error) {
	v, err := verificationMetricsFrom(ctx, d, 0)
	if err != nil {
		return v, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return v, err
	}
	for _, item := range archived {
		var c VerificationMetrics
		if len(item.FindingStats.Verification) == 0 {
			v.Legacy += item.FindingStats.Total
			continue
		}
		if err = json.Unmarshal(item.FindingStats.Verification, &c); err != nil {
			return v, err
		}
		v.Confirmed += c.Confirmed
		v.Candidate += c.Candidate
		v.EvidenceReady += c.EvidenceReady
		v.Inconclusive += c.Inconclusive
		v.FalsePositive += c.FalsePositive
		v.Suppressed += c.Suppressed
		v.Legacy += c.Legacy
		v.HumanConfirmed += c.HumanConfirmed
		v.HumanFalsePositive += c.HumanFalsePositive
		for key, n := range c.Severity {
			v.Severity[key] += n
		}
	}
	v.AutoReview = d.GetBool("finding_auto_verification", true)
	if count := v.HumanConfirmed + v.HumanFalsePositive; count > 0 {
		p := float64(v.HumanConfirmed) / float64(count)
		v.HumanPrecision = &p
	} else {
		v.HumanPrecision = nil
	}
	return v, nil
}
