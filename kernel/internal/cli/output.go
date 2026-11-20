package cliapp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	xbai "xbai/agentcore"
	pentestplan "xbai/plan"
	"xbai/review"
)

func (a *App) writeJSONOrText(asJSON bool, value any, text func()) error {
	if asJSON {
		return a.encodeJSON(value)
	}
	text()
	return nil
}

func (a *App) encodeJSON(value any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetEscapeHTML(false)
	return enc.Encode(value)
}

func readDebug(root, id string) *xbai.DebugContext {
	debug, err := xbai.NewDebugStore(root).Read(id)
	if err != nil {
		return nil
	}
	return debug
}

func isReviewSession(id string) bool {
	id = strings.TrimSpace(id)
	idx := strings.Index(id, "-review-")
	if idx < 1 || idx+len("-review-") >= len(id) {
		return false
	}
	rest := id[idx+len("-review-"):]
	parts := strings.Split(rest, "-")
	if len(parts) == 0 {
		return false
	}
	// Current IDs carry a per-run nonce and a numeric iteration; accept the
	// legacy `<parent>-review-1` shape as well.
	iteration := parts[len(parts)-1]
	if iteration == "" {
		return false
	}
	for _, r := range iteration {
		if r < '0' || r > '9' {
			return false
		}
	}
	if len(parts) > 1 && strings.TrimSpace(strings.Join(parts[:len(parts)-1], "-")) == "" {
		return false
	}
	return true
}

func readReviews(root, id string) []review.Report {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(root, "reviews"))
	if err != nil {
		return nil
	}
	var reports []review.Report
	prefix := id + "-"
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(root, "reviews", entry.Name()))
		if err != nil {
			continue
		}
		var report review.Report
		if json.Unmarshal(body, &report) == nil {
			reports = append(reports, report)
		}
	}
	sort.SliceStable(reports, func(i, j int) bool {
		if reports[i].CreatedAt.Equal(reports[j].CreatedAt) {
			return reports[i].Iteration < reports[j].Iteration
		}
		return reports[i].CreatedAt.Before(reports[j].CreatedAt)
	})
	return reports
}

func readPentestState(root, id string) (*pentestplan.Plan, *pentestplan.GateResult) {
	plan, err := pentestplan.NewStore(filepath.Join(root, "pentest_plans")).Load(strings.TrimSpace(id))
	if err != nil || plan == nil {
		return nil, nil
	}
	gate, err := pentestplan.Gate(plan)
	if err != nil {
		return plan, nil
	}
	gate = validatePentestEvidenceReferences(root, strings.TrimSpace(id), plan, gate)
	return plan, &gate
}

func listSecurityReports(root, sessionID string) []string {
	dir := filepath.Join(root, "security", "reports")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{}
	}
	sessionID = strings.TrimSpace(sessionID)
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".json") || !strings.Contains(entry.Name(), sessionID) {
			continue
		}
		paths = append(paths, filepath.ToSlash(filepath.Join(dir, entry.Name())))
	}
	sort.Strings(paths)
	return paths
}

func sessionExists(st *state, id string) bool {
	if st == nil || strings.TrimSpace(id) == "" {
		return false
	}
	if _, err := xbai.NewThreadStore(st.dataDir).ReadThread(id); err == nil {
		return true
	}
	if _, err := xbai.LoadSession(st.sessionDir, id); err == nil {
		return true
	}
	return false
}

func compact(text string, max int) string {
	text = strings.Join(strings.Fields(text), " ")
	if max > 0 && len(text) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		return text[:cut] + "..."
	}
	return text
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func newID(prefix string) string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return prefix + "-" + hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}
