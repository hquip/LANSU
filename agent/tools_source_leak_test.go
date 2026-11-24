package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"lansu/db"
	actool "xbai/tool"
)

func TestSourceLeakPathConfinement(t *testing.T) {
	root := t.TempDir()
	task := filepath.Join(root, "tasks", "42")
	dir, uploads := filepath.Join(task, "i7"), filepath.Join(task, "uploads")
	for _, p := range []string{dir, uploads} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(uploads, "fixture.map")
	outside := filepath.Join(root, "outside")
	for _, p := range []string{file, outside} {
		if err := os.WriteFile(p, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(42)
	ts.ownerNode = 7
	for _, p := range []string{file, "uploads/fixture.map"} {
		if body, label, err := ts.sourceArtifact(dir, p); err != nil || string(body) != "fixture" || label != "uploads/fixture.map" {
			t.Fatalf("task upload not recognized: %v", err)
		}
	}
	for _, bad := range []string{outside, "../uploads/fixture.map", "uploads/..\\outside", "."} {
		if _, _, err := ts.sourceArtifact(dir, bad); err == nil {
			t.Fatalf("eligible path escaped confinement: %q", bad)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err == nil {
		if _, _, err := ts.sourceArtifact(dir, "escape"); err == nil {
			t.Fatal("followed symlink outside task directory")
		}
	}
}

func TestAuditSourceLeakRecordsRedactedEvidence(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("Source leak audit", "Offline fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "auth_logic_tester")
	ts.SetTaskID(task.ID)
	for i, exposed := range []bool{false, true} {
		raw, _ := json.Marshal(map[string]any{
			"kind": "sourcemap", "content": `{"version":3,"sources":[".env"],"sourcesContent":["password=fixture12345"]}`,
			"exposure_confirmed": exposed,
		})
		result, err := actool.CallResult(t.Context(), ts.auditSourceLeak(), raw, nil)
		if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"finding_recorded":`+strconv.FormatBool(exposed)) {
			t.Fatalf("unexpected audit state: %v, %s", err, result.Flatten())
		}
		facts, err := store.ListByKind(db.KindFact, 10)
		if err != nil || len(facts) < i+1 || !strings.Contains(string(facts[0].Payload), "sha256") ||
			strings.Contains(string(facts[0].Payload), "fixture12345") {
			t.Fatalf("missing redacted observation with provenance: %v", err)
		}
		findings, err := store.ListByKind(db.KindFinding, 10)
		if err != nil || len(findings) != i {
			t.Fatalf("unexpected finding count: %d, %v", len(findings), err)
		}
		var got struct {
			FindingID *int64 `json:"finding_id,string"`
		}
		if err := json.Unmarshal([]byte(result.Flatten()), &got); err != nil {
			t.Fatal(err)
		}
		if !exposed {
			if got.FindingID != nil {
				t.Fatal("observation without a finding returned a finding ID")
			}
			continue
		}
		if got.FindingID == nil || *got.FindingID <= 0 {
			t.Fatal("confirmed exposure did not return a finding ID")
		}
		finding, err := d.GetFinding(*got.FindingID)
		if err != nil || finding == nil || !strings.Contains(finding.Evidence, "****2345") {
			t.Fatalf("returned finding ID did not resolve to the redacted evidence: %v", err)
		}
	}
}

func TestConfirmedSourceCredentialFindings(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	for _, tc := range []struct {
		name, file, content string
		wantFinding         bool
	}{
		{"runtime reference", "main.js", `return { token: sessionToken, password: cfg.password, api_key: getKey() };`, false},
		{"bare configuration literal", "service.properties", "password=fixtureValue12345", true},
		{"quoted punctuation", "options.json", `{"password":"synthetic${fixture}**1234!"}`, true},
		{"quoted placeholders", "options.json", `{"password":"${CONFIG_PASSWORD}","token":"********"}`, false},
		{"bare placeholder", "service.properties", "password=${CONFIG_PASSWORD}", false},
		{"configuration beyond display cap", strings.Repeat("subdir/", 60) + "service.properties", "password=fixtureValue12345", true},
		{"YAML alias", "service.yaml", "value: &shared_password ${PASSWORD}\npassword: *shared_password", false},
		{"quoted YAML asterisk", "service.yaml", `password: "*fixtureValue12345"`, true},
		{"static JavaScript template", "main.js", "const settings = { password: `fixtureValue12345` };", true},
		{"dynamic JavaScript template", "main.js", "const settings = { password: `prefix-${process.env.PASSWORD}` };", false},
		{"concatenated JavaScript template", "main.js", "const settings = { password: `prefix-`\n + process.env.PASSWORD };", false},
		{"JavaScript template without explicit semicolon", "main.js", "const password = `fixtureValue12345`\nexport { password }", true},
		{"JavaScript template followed by comment", "main.js", "const password = `fixtureValue12345` /* fixture */;", true},
		{"template-like text inside string", "main.js", "const help = \"password: `fixtureValue12345` // example only\";", false},
		{"template-like text inside comment", "main.js", "/* password: `fixtureValue12345` ; */", false},
		{"static template under quoted TypeScript property", "main.ts", "const settings: Options = { \"password\": `fixtureValue12345` };", true},
		{"template after slash-containing regex", "main.js", "const re = /https?:\\/\\//; const password = `fixtureValue12345`;", true},
		{"template-like text inside regex", "main.js", "const re = /password: `fixtureValue12345`;/;", false},
		{"template nested within interpolation", "main.ts", "const label = `loading ${setup({ password: `fixtureValue12345` })}`;", true},
		{"JavaScript template continued past comment", "main.js", "const password = `fixturePrefix-` // fixture\n + process.env.PASSWORD;", false},
		{"literal shell assignment", "start.sh", "export PASSWORD=fixtureValue12345", true},
		{"variable shell assignment", "start.sh", "export PASSWORD=${CONFIG_PASSWORD}", false},
		{"command shell assignment", "start.sh", "export PASSWORD=$(get_password)", false},
		{"interpolated shell assignment", "start.sh", `export PASSWORD="prefix-$CONFIG_PASSWORD"`, false},
		{"literal shell dollar", "start.sh", `export PASSWORD="fixtureValue12345$"`, true},
		{"shell arithmetic expansion", "start.sh", `export PASSWORD="fixture-$[1+2]"`, false},
		{"property containing backtick", "service.properties", "password=ab`fixtureValue12345", true},
		{"literal hash in shell assignment", "start.sh", "export PASSWORD=ab#fixtureValue12345", true},
		{"shell comment outside value", "start.sh", "export PASSWORD=abc # fixtureValue12345", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTask("Source credential audit", "Offline fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			store := d.Exploration(task.ExplorationID)
			ts := NewToolSet(store, "auth_logic_tester")
			ts.SetTaskID(task.ID)
			content, _ := json.Marshal(map[string]any{"version": 3, "sources": []string{tc.file}, "sourcesContent": []string{tc.content}})
			raw, _ := json.Marshal(map[string]any{"kind": "sourcemap", "content": string(content), "exposure_confirmed": true})
			result, err := actool.CallResult(t.Context(), ts.auditSourceLeak(), raw, nil)
			if err != nil || result.IsError || !strings.Contains(result.Flatten(), `"finding_recorded":`+strconv.FormatBool(tc.wantFinding)) {
				t.Fatalf("unexpected audit result: %v, %s", err, result.Flatten())
			}
			findings, err := store.ListByKind(db.KindFinding, 10)
			if err != nil || (len(findings) != 0) != tc.wantFinding {
				t.Fatalf("unexpected persisted finding count: %d, %v", len(findings), err)
			}
		})
	}
}
