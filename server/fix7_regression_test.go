package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/agent"
	"lansu/llmpool"
	"xbai/hook"
	"xbai/llm"
	"xbai/memory"
	"xbai/scope"
	session "xbai/session"
	"xbai/transcript"
)

func TestUpstreamLLMInfraClassificationAndWAFHintIsolation(t *testing.T) {
	cases := []struct {
		name   string
		reason session.TerminalReason
		err    error
		want   bool
	}{
		{"model_http_404", "", &llm.HTTPFailure{Status: 404, Detail: `Model "MiniMax-M4" is not supported`}, true},
		{"model_http_503_str", "", errors.New("model HTTP 503: service temporarily unavailable"), true},
		{"stream_eof", "", llm.ErrIncompleteModelOutput, true},
		{"pool_exhausted", "", llmpool.ErrExhausted, true},
		{"reason_model_error", session.ReasonModelError, nil, true},
		{"target_tool_error", session.ReasonCompleted, errors.New("target returned 403 forbidden"), false},
	}
	for _, tc := range cases {
		if got := isUpstreamLLMInfraError(tc.reason, tc.err); got != tc.want {
			t.Fatalf("%s: isUpstreamLLMInfraError=%v want %v", tc.name, got, tc.want)
		}
	}
	if isRetryableStreamError(&llm.HTTPFailure{Status: 404, Detail: "model_not_found"}) {
		t.Fatal("model HTTP 404 must not be retried on same provider")
	}
	if isRetryableStreamError(errors.New(`model HTTP 404: {"error":{"message":"Model \"MiniMax-M4\" is not supported"}}`)) {
		t.Fatal("model HTTP 404 string must not be retried on same provider")
	}
	if !isRetryableStreamError(errors.New("model HTTP 503: upstream overloaded")) {
		t.Fatal("model HTTP 503 should remain retryable")
	}

	// Summary mentioning Cloudflare/WAF must NOT classify an empty-detail stall as waf_blocked.
	if reWAFBlockHint.MatchString("") {
		t.Fatal("empty detail should not match WAF hint")
	}
}

func TestJSDeliveryNormalizationAndDescriptiveDecodeError(t *testing.T) {
	srcHash := jsHash([]byte("console.log('ok');\n"))
	m := &jsAnalysisManifest{
		Contract: jsAnalysisContract,
		Sources: []jsMaterialSource{
			{ID: "traffic:1", Name: "app.js", Lines: 10, Bytes: 20, SHA256: srcHash, Parsed: true, IndexComplete: true},
		},
	}
	// Mimic DeepSeek tool-call serialization quirk: stringified integers and "" for empty arrays.
	quirky := `{
		"schema_version": "1",
		"status": "analyzed",
		"summary": "静态分析完成，发现一处 GET 接口。",
		"sources": [{"source_id": "traffic:1", "sha256": "` + srcHash + `", "limitations": ""}],
		"endpoints": [{"source_id": "traffic:1", "line": "1", "path": "/api/v1/health", "method": "GET", "confidence": "observed", "basis": "fetch('/api/v1/health')"}],
		"data_flows": "",
		"validation_tasks": "",
		"material_requests": "",
		"limitations": ""
	}`
	delivery, err := validateJSDelivery([]byte(quirky), m)
	if err != nil {
		t.Fatalf("expected quirky scalar/empty-array JS delivery to normalize cleanly, got: %v", err)
	}
	if delivery.Version != 1 || len(delivery.Endpoints) != 1 || delivery.Endpoints[0].Line != 1 {
		t.Fatalf("unexpected normalized delivery: %+v", delivery)
	}

	// Unknown field (e.g. forged computed_coverage) MUST still fail AND include concrete field detail.
	forged := `{
		"schema_version": 1,
		"status": "analyzed",
		"summary": "forged",
		"computed_coverage": [],
		"sources": [], "endpoints": [], "data_flows": [], "validation_tasks": [], "material_requests": [], "limitations": []
	}`
	_, err = validateJSDelivery([]byte(forged), m)
	if err == nil {
		t.Fatal("forged computed_coverage must still be rejected")
	}
	if !strings.Contains(err.Error(), "computed_coverage") {
		t.Fatalf("decode error must identify the offending field, got: %v", err)
	}
}

func TestExtractStructuredArtifactsFromFact(t *testing.T) {
	sinks, leads := agent.ExtractStructuredArtifactsFromFact(
		42,
		"发现 devportal.example.com 的 Next.js /_next/image?url= 与未鉴权 /api/v1/orgs/members 接口",
		"GET https://devportal.example.com/_next/image?url=https://cdn.example.com/a.png 返回 200；POST /api/v1/orgs/members 携带 organizationId 参数且未鉴权返回租户列表。",
		"HTTP/1.1 200 OK from /_next/image?url=...",
		"observed",
		[]int64{7},
	)
	if len(sinks) < 2 {
		t.Fatalf("expected >=2 derived sinks (ssrf + idor), got %d: %+v", len(sinks), sinks)
	}
	if len(leads) != 1 || leads[0].Kind != "lead" {
		t.Fatalf("expected 1 structured observed lead, got %+v", leads)
	}

	// Negative / refuted facts must NOT emit noisy sinks or leads.
	negSinks, negLeads := agent.ExtractStructuredArtifactsFromFact(
		43,
		"已排除 /_next/image SSRF 漏洞（均返回 403）",
		"所有外部 url 参数均被白名单拦截。",
		"HTTP 403",
		"observed",
		nil,
	)
	if len(negSinks) != 0 || len(negLeads) != 0 {
		t.Fatalf("refuted fact must not derive artifacts, got sinks=%d leads=%d", len(negSinks), len(negLeads))
	}
}

func TestSanitizePortableLessonAndMemoryProposeSanitizer(t *testing.T) {
	raw := "在 intent 535（意图 #535，记录 363）测试 https://dev.epicgames.com/api/v1 时发现 10.0.0.5 限流"
	cleaned := sanitizePortableLesson(raw)
	for _, forbidden := range []string{"535", "363", "dev.epicgames.com", "10.0.0.5"} {
		if strings.Contains(cleaned, forbidden) {
			t.Fatalf("sanitizePortableLesson leaked %q in %q", forbidden, cleaned)
		}
	}

	dir := t.TempDir()
	store := memory.New(dir)
	tools := memory.NativeTools(store, memory.NativeToolOptions{
		Project:            evolutionMemoryProject,
		CoerceBoundProject: true,
		AllowPropose:       true,
		DefaultSource:      "pentest:task-1",
		SanitizeEntry: func(e *memory.Entry) error {
			if bad, reason := containsShortcutContamination(e.Title + "\n" + e.Content); bad {
				return errors.New(reason)
			}
			e.Title = sanitizePortableLesson(e.Title)
			e.Content = sanitizePortableLesson(e.Content)
			if strings.ContainsAny(e.Source, " \t") {
				e.Source = "pentest:task-1"
			}
			return nil
		},
	})
	var proposeTool interface {
		Call(context.Context, string, scope.Scope) (string, error)
	}
	for _, tl := range tools {
		if tl.Spec().Name == "propose_memory" {
			proposeTool = tl
		}
	}
	if proposeTool == nil {
		t.Fatal("propose_memory tool missing")
	}
	args, _ := json.Marshal(map[string]any{
		"title":    "intent 535 测试 dev.epicgames.com 经验",
		"content":  "记录 363 表明对 https://dev.epicgames.com/api 应先做基准对照并隔离单变量参数。",
		"category": "methodology",
		"source":   "intent 535 free text source",
		"trust":    0.85,
	})
	out, err := proposeTool.Call(context.Background(), string(args), scope.Scope{})
	if err != nil {
		t.Fatalf("propose_memory failed: %v", err)
	}
	if !strings.Contains(out, `"saved":true`) {
		t.Fatalf("unexpected propose_memory output: %s", out)
	}
	rows, err := store.QueryWithError(memory.QueryOptions{
		Project:       evolutionMemoryProject,
		Statuses:      []string{memory.StatusDraft},
		StrictProject: true,
	})
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 sanitized draft, got %d err=%v", len(rows), err)
	}
	if rows[0].Source != "pentest:task-1" || strings.Contains(rows[0].Content, "dev.epicgames.com") {
		t.Fatalf("entry was not properly sanitized: %+v", rows[0])
	}
}

func TestSkillPatchAutoSynthesisAndHarness2RealtimeTelemetry(t *testing.T) {
	dataDir := t.TempDir()
	skillDir := t.TempDir()
	// Seed a real skill directory with SKILL.md
	jsSkill := filepath.Join(skillDir, "js-analysis")
	if err := os.MkdirAll(jsSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsSkill, "SKILL.md"), []byte("---\nname: js-analysis\ndescription: JS static analysis\n---\n# JS Analysis\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{
		dataDir:  dataDir,
		skillDir: skillDir,
		m:        &Manager{dir: dataDir},
	}
	store := s.evolutionStore()
	if err := store.Append(memory.Entry{
		Project:  evolutionMemoryProject,
		Category: "methodology",
		Status:   memory.StatusActive,
		Title:    "Next.js Webpack Chunk 与 SourceMap 分段排查范式",
		Content:  "遇到大体积 Webpack/Next.js 前端包时，先检查构建清单与 chunk 依赖关系，定位鉴权路由和 API 消费者后再定向抓取缺失分段，避免盲目拉全量静态资源。",
		Tags:     []string{"nextjs", "webpack"},
		Source:   "pentest:task-1",
		Trust:    0.85,
		Success:  2,
	}); err != nil {
		t.Fatal(err)
	}

	created := s.synthesizeSkillPatchDraftsFromMemory()
	if created != 1 {
		t.Fatalf("expected 1 synthesized skill patch draft, got %d", created)
	}
	// Running again must deduplicate and create 0 duplicates.
	if again := s.synthesizeSkillPatchDraftsFromMemory(); again != 0 {
		t.Fatalf("expected 0 duplicate skill patches on second run, got %d", again)
	}

	// Verify Harness2 real-time trigger persistence even WITHOUT Stop/SessionEnd!
	h, _ := s.buildHarness2Middleware("injection_tester", "nextjs app")
	if h == nil || h.BeforeToolCall == nil {
		t.Fatal("expected compiled Harness2 hooks for injection_tester")
	}
	blocked, _ := h.BeforeToolCall(context.Background(), llm.ToolCall{
		Name:      "ExecuteExtraTool",
		Arguments: `{"tool_name":"get_node"}`,
	})
	if !blocked {
		t.Fatal("expected builtin hallucinated-tool-redirect to block get_node")
	}
	// Wait briefly for async real-time telemetry write (no Stop/SessionEnd called!).
	deadline := time.Now().Add(2 * time.Second)
	var triggers int64
	for time.Now().Before(deadline) {
		plugins, _ := s.listHarness2Plugins("", "injection_tester")
		for _, p := range plugins {
			if p.ID == "h2-inv-hallucinated-tool-redirect" {
				triggers = p.TriggerCount
			}
		}
		if triggers > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if triggers < 1 {
		t.Fatalf("expected real-time trigger_count >= 1 without Stop/SessionEnd, got %d", triggers)
	}
}

func TestArchivedTranscriptCompressionTransparentLoad(t *testing.T) {
	dir := t.TempDir()
	store := transcript.NewConversationStore(dir)
	w := store.Writer("exp9-planner", "", "planner")
	if err := w.Append("start", ""); err != nil {
		t.Fatal(err)
	}
	if err := w.Append("end", ""); err != nil {
		t.Fatal(err)
	}
	// Create an old rotated segment > 1 KiB and compress it with small threshold.
	partPath := filepath.Join(dir, "session-exp9-planner.part-000001.jsonl")
	recLine, _ := json.Marshal(transcript.Record{
		Kind:      "event",
		SessionID: "exp9-planner",
		Text:      strings.Repeat("A", 2048),
		Time:      time.Now().UTC(),
	})
	if err := os.WriteFile(partPath, append(recLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-5 * time.Hour)
	_ = os.Chtimes(partPath, old, old)

	count, saved := compressArchivedTranscripts(dir, 512, time.Hour)
	if count != 1 || saved <= 0 {
		t.Fatalf("expected 1 compressed rotated segment with saved>0, got count=%d saved=%d", count, saved)
	}
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatalf("original uncompressed segment should have been removed: %v", err)
	}
	if _, err := os.Stat(partPath + ".gz"); err != nil {
		t.Fatalf("expected .gz file to exist: %v", err)
	}
	// Verify transcript.Store.Load transparently reads the compressed rotated segment!
	recs, err := store.Load("exp9-planner", "")
	if err != nil {
		t.Fatalf("transparent Load of compressed rotated segment failed: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 records across compressed part + active file, got %d", len(recs))
	}
	// Silence unused hook import check if any
	_ = hook.StopRequest{}
}
