package cliapp

import (
	"strings"
	"testing"
	"time"

	"xbai/review"
)

func TestParseLoopOptionsAcceptsFlagsThenPrompt(t *testing.T) {
	opts, err := parseLoopOptions(`--max 3 --verify "go test ./..." --every 30s 修复 internal/foo 的失败测试`, 5)
	if err != nil {
		t.Fatal(err)
	}
	if opts.MaxIterations != 3 || opts.Verify != "go test ./..." || opts.Every != 30*time.Second || opts.Prompt != "修复 internal/foo 的失败测试" {
		t.Fatalf("unexpected options: %+v", opts)
	}

	opts, err = parseLoopOptions("--max=2 -- --literal prompt text", 5)
	if err != nil {
		t.Fatal(err)
	}
	if opts.MaxIterations != 2 || opts.Prompt != "--literal prompt text" {
		t.Fatalf("-- must end option parsing: %+v", opts)
	}

	opts, err = parseLoopOptions("just do it", 0)
	if err != nil {
		t.Fatal(err)
	}
	if opts.MaxIterations != loopDefaultMaxIterations || opts.Verify != "" || opts.Every != 0 || opts.Prompt != "just do it" {
		t.Fatalf("defaults not applied: %+v", opts)
	}

	opts, err = parseLoopOptions(`--verify='go vet ./...' 让 vet 通过`, 8)
	if err != nil {
		t.Fatal(err)
	}
	if opts.MaxIterations != 8 || opts.Verify != "go vet ./..." || opts.Prompt != "让 vet 通过" {
		t.Fatalf("single quotes / --flag=value form not honoured: %+v", opts)
	}
}

func TestParseLoopOptionsRejectsBadInput(t *testing.T) {
	for _, input := range []string{"", "   ", "--max 3", "--max 0 x", "--max 101 x", "--max abc x", "--bogus 1 x", "--every 2d x", "--every -5s x", "--verify", `--verify "" x`} {
		if _, err := parseLoopOptions(input, 5); err == nil {
			t.Errorf("parseLoopOptions(%q) accepted invalid input", input)
		}
	}
}

func TestBuildLoopPromptCarriesLedgerAndEvidence(t *testing.T) {
	opts := loopOptions{MaxIterations: 4, Verify: "go test ./...", Prompt: "让测试通过"}
	ledger := &loopLedger{Iterations: []loopIteration{{
		Iteration: 1, Outcome: loopOutcomeContinue, Final: "改了 a.go",
		Verify: &review.Check{Command: "go test ./...", Status: "fail", ExitCode: 1, Output: "--- FAIL: TestX (0.00s)\nexpected 2 got 3"},
	}}}
	prompt := buildLoopPrompt(opts, ledger, 2)
	for _, want := range []string{"第 2/4 轮", "让测试通过", "go test ./...", "第 1 轮", "验证失败 exit=1", "改了 a.go", "expected 2 got 3", "不要重做已完成的工作"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt lacks %q:\n%s", want, prompt)
		}
	}
	if strings.Contains(prompt, loopDoneMarker) {
		t.Fatalf("verify-driven loops must not ask for the done marker:\n%s", prompt)
	}

	markerPrompt := buildLoopPrompt(loopOptions{MaxIterations: 1, Prompt: "x"}, &loopLedger{}, 1)
	if !strings.Contains(markerPrompt, loopDoneMarker) || strings.Contains(markerPrompt, "进度账本") {
		t.Fatalf("marker-driven first round prompt is wrong:\n%s", markerPrompt)
	}
}

func TestLoopStalledDetectsRepeatedVerification(t *testing.T) {
	check := func(output string) *review.Check {
		return &review.Check{Status: "fail", ExitCode: 1, Output: output}
	}
	its := []loopIteration{{Verify: check("--- FAIL: TestX (0.01s)")}, {Verify: check("--- FAIL: TestX (0.02s)")}}
	if loopStalled(its) {
		t.Fatal("two rounds are never a stall")
	}
	its = append(its, loopIteration{Verify: check("--- FAIL: TestX (0.03s)")})
	if !loopStalled(its) {
		t.Fatal("three identical failures (ignoring timings) must stall")
	}
	its[2].Verify = check("--- FAIL: TestY (0.03s)")
	if loopStalled(its) {
		t.Fatal("a different failure is progress, not a stall")
	}
	if !loopStalled([]loopIteration{{Final: "same answer"}, {Final: "same answer"}, {Final: "same answer"}}) {
		t.Fatal("identical answers without verification must stall")
	}
	if loopStalled([]loopIteration{{}, {}, {}}) {
		t.Fatal("empty rounds carry no signal and must not stall")
	}
}

func TestTailTextKeepsEnd(t *testing.T) {
	if got := tailText("abcdef", 3); got != "…def" {
		t.Fatalf("tailText = %q", got)
	}
	if got := tailText("短文本", 100); got != "短文本" {
		t.Fatalf("short text must be untouched: %q", got)
	}
	if got := tailText("中文字符串", 4); !strings.HasSuffix(got, "串") || !strings.HasPrefix(got, "…") {
		t.Fatalf("rune boundary not respected: %q", got)
	}
}
