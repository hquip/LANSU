package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"xbai/internal/filesystem"
)

type artifactLocation struct {
	URI    string `json:"uri,omitempty"`
	Index  *int   `json:"index,omitempty"`
	BaseID string `json:"uriBaseId,omitempty"`
}
type sarifLocation struct {
	Physical struct {
		Artifact artifactLocation `json:"artifactLocation"`
		Region   struct {
			Line int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
}
type sarifRun struct {
	Results   []json.RawMessage `json:"results"`
	Artifacts []struct {
		Location artifactLocation `json:"location"`
	} `json:"artifacts"`
	Bases           map[string]artifactLocation `json:"originalUriBaseIds"`
	ThreadLocations []struct {
		Location sarifLocation `json:"location"`
	} `json:"threadFlowLocations"`
}

func ExportSARIF(report Report) ([]byte, error) {
	var results []any
	rules := map[string]bool{}
	var descriptors []any
	for _, f := range report.Findings {
		if len(f.Flow) == 0 {
			continue
		}
		if !rules[f.RuleID] {
			rules[f.RuleID] = true
			descriptors = append(descriptors, map[string]any{"id": f.RuleID, "shortDescription": map[string]string{"text": f.RuleID}, "properties": map[string]any{"tags": []string{"security", f.CWE}}})
		}
		var flow []any
		for _, step := range f.Flow {
			location, e := exportLocation(step)
			if e != nil {
				return nil, e
			}
			flow = append(flow, map[string]any{"location": location})
		}
		last, e := exportLocation(f.Flow[len(f.Flow)-1])
		if e != nil {
			return nil, e
		}
		properties := map[string]any{"status": "suspected", "precision": "heuristic", "cwe": f.CWE, "language": f.Language}
		if len(f.OriginalSARIF) > 0 {
			properties["original_result"] = f.OriginalSARIF
		}
		level := f.Severity
		if level != "error" && level != "warning" && level != "note" && level != "none" {
			level = "warning"
		}
		results = append(results, map[string]any{"ruleId": f.RuleID, "level": level, "message": map[string]string{"text": f.Message}, "locations": []any{last}, "partialFingerprints": map[string]string{"xbai/v1": f.ID}, "properties": properties, "codeFlows": []any{map[string]any{"threadFlows": []any{map[string]any{"locations": flow}}}}})
	}
	if results == nil {
		results = []any{}
	}
	if descriptors == nil {
		descriptors = []any{}
	}
	return json.MarshalIndent(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": report.Engine, "rules": descriptors}}, "results": results}}}, "", "  ")
}
func exportLocation(loc Location) (map[string]any, error) {
	path := strings.ReplaceAll(loc.Path, "\\", "/")
	if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, ":") || loc.Line < 1 || strings.Contains(path, "../") {
		return nil, fmt.Errorf("invalid SARIF location")
	}
	u := url.URL{Path: path}
	return map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": u.String()}, "region": map[string]int{"startLine": loc.Line}}, "message": map[string]string{"text": loc.Message}}, nil
}

// ImportSARIF accepts inline SARIF 2.1.0 results, resolves artifact indexes and
// URI bases locally, and never fetches URIs or external properties. The first
// thread is normalized into Flow; the full original result remains attached.
func ImportSARIF(root string, b []byte) (Report, error) {
	r := Report{Engine: "xbai-sarif-import", Findings: []Finding{}, Limitations: []string{"Imported static results require manual review; status is never promoted to confirmed.", "Flow displays the first thread; the complete original SARIF result is retained."}}
	if len(b) > 8<<20 {
		return r, fmt.Errorf("SARIF exceeds 8 MiB")
	}
	root, e := filesystem.Canonical(root)
	if e != nil {
		return r, e
	}
	var document struct {
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	if e = json.Unmarshal(b, &document); e != nil {
		return r, e
	}
	if document.Version != "2.1.0" || len(document.Runs) > 100 {
		return r, fmt.Errorf("unsupported SARIF version or run limit")
	}
	for _, run := range document.Runs {
		if len(run.Results) > 500 {
			return r, fmt.Errorf("SARIF result limit exceeded")
		}
		for _, raw := range run.Results {
			var result struct {
				Rule    string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text     string `json:"text"`
					Markdown string `json:"markdown"`
				} `json:"message"`
				Locations []sarifLocation `json:"locations"`
				Related   []sarifLocation `json:"relatedLocations"`
				CodeFlows []struct {
					Threads []struct {
						Locations []struct {
							Location *sarifLocation `json:"location"`
							Index    *int           `json:"index"`
						} `json:"locations"`
					} `json:"threadFlows"`
				} `json:"codeFlows"`
				Properties struct {
					CWE      string `json:"cwe"`
					Language string `json:"language"`
				} `json:"properties"`
			}
			if e = json.Unmarshal(raw, &result); e != nil {
				return r, e
			}
			if result.Rule == "" || len(result.Locations) == 0 {
				return r, fmt.Errorf("SARIF result requires ruleId and physical location")
			}
			convert := func(s sarifLocation) (Location, error) {
				path, err := resolveArtifact(root, s.Physical.Artifact, run, 0)
				if err != nil {
					return Location{}, err
				}
				line := s.Physical.Region.Line
				if line < 1 {
					line = 1
				}
				return Location{Path: path, Line: line, Message: s.Message.Text}, nil
			}
			var primary []Location
			for _, s := range result.Locations {
				v, err := convert(s)
				if err != nil {
					return r, err
				}
				primary = append(primary, v)
			}
			for _, s := range result.Related {
				if _, err := convert(s); err != nil {
					return r, err
				}
			}
			flow := primary
			first := true
			total := 0
			for _, cf := range result.CodeFlows {
				for _, thread := range cf.Threads {
					var converted []Location
					for _, s := range thread.Locations {
						total++
						if total > 2048 {
							return r, fmt.Errorf("SARIF flow limit exceeded")
						}
						var location sarifLocation
						if s.Location != nil {
							location = *s.Location
						} else if s.Index != nil && *s.Index >= 0 && *s.Index < len(run.ThreadLocations) {
							location = run.ThreadLocations[*s.Index].Location
						} else {
							return r, fmt.Errorf("unresolved SARIF thread location")
						}
						v, err := convert(location)
						if err != nil {
							return r, err
						}
						converted = append(converted, v)
					}
					if first && len(converted) > 0 {
						flow = converted
						first = false
					}
				}
			}
			msg := result.Message.Text
			if msg == "" {
				msg = result.Message.Markdown
			}
			h := sha256.Sum256(append([]byte(result.Rule), raw...))
			r.Findings = append(r.Findings, Finding{ID: hex.EncodeToString(h[:16]), RuleID: result.Rule, CWE: result.Properties.CWE, Language: result.Properties.Language, Message: msg, Status: "suspected", Severity: result.Level, Flow: flow, OriginalSARIF: append(json.RawMessage(nil), raw...)})
			if len(r.Findings) > 500 {
				return r, fmt.Errorf("SARIF total result limit exceeded")
			}
		}
	}
	return r, nil
}
func resolveArtifact(root string, a artifactLocation, run sarifRun, depth int) (string, error) {
	if depth > 8 {
		return "", fmt.Errorf("SARIF URI reference cycle")
	}
	if a.URI == "" && a.Index != nil {
		if *a.Index < 0 || *a.Index >= len(run.Artifacts) {
			return "", fmt.Errorf("invalid SARIF artifact index")
		}
		return resolveArtifact(root, run.Artifacts[*a.Index].Location, run, depth+1)
	}
	if a.URI == "" {
		return "", fmt.Errorf("missing SARIF artifact URI")
	}
	u, e := url.Parse(a.URI)
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host != "" && u.Host != "localhost" {
		return "", fmt.Errorf("invalid SARIF local URI")
	}
	if u.Scheme != "" && u.Scheme != "file" {
		return "", fmt.Errorf("SARIF remote artifact URIs are not fetched")
	}
	path := filepath.FromSlash(u.Path)
	if strings.ContainsRune(path, 0) {
		return "", fmt.Errorf("invalid SARIF path")
	}
	if runtime.GOOS == "windows" && u.Scheme == "file" && len(path) > 2 && (path[0] == '\\' || path[0] == '/') && path[2] == ':' {
		path = path[1:]
	}
	if !filepath.IsAbs(path) && (u.Scheme == "file" || strings.HasPrefix(path, "/") || strings.HasPrefix(path, "\\") || strings.Contains(path, ":")) {
		return "", fmt.Errorf("invalid absolute SARIF path")
	}
	base := root
	if a.BaseID != "" {
		ref, ok := run.Bases[a.BaseID]
		if !ok {
			return "", fmt.Errorf("unresolved SARIF URI base")
		}
		resolved, err := resolveArtifact(root, ref, run, depth+1)
		if err != nil {
			return "", err
		}
		base = filepath.Join(root, filepath.FromSlash(resolved))
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	clean, e := filepath.Abs(path)
	if e != nil || !within(root, clean) {
		return "", fmt.Errorf("SARIF artifact is outside workspace")
	}
	if canonical, err := filesystem.Canonical(clean); err == nil {
		if !within(root, canonical) {
			return "", fmt.Errorf("SARIF artifact redirects outside workspace")
		}
	} else { // Missing source is allowed, but existing ancestors must stay inside.
		for p := filepath.Dir(clean); within(root, p); p = filepath.Dir(p) {
			if canonical, err := filesystem.Canonical(p); err == nil {
				if !within(root, canonical) {
					return "", fmt.Errorf("SARIF parent redirects outside workspace")
				}
				break
			}
			if p == root {
				break
			}
		}
	}
	rel, _ := filepath.Rel(root, clean)
	return filepath.ToSlash(rel), nil
}
