package cliapp

import (
	"bytes"
	"testing"
	"time"

	agentloop "xbai/harness"
)

// A streamed answer is marked once at its start so it reads apart from the
// dimmed process lines; later deltas in the same turn just append.
func TestStepEmitterMarksStreamedAnswerOnce(t *testing.T) {
	var out, errBuf bytes.Buffer
	app := &App{Out: &out, Err: &errBuf}
	emit := app.stepEmitter(&flags{})
	emit(agentloop.Step{Kind: agentloop.StepDelta, Text: "你好"})
	emit(agentloop.Step{Kind: agentloop.StepDelta, Text: "，世界"})
	if got := out.String(); got != "\n● 你好，世界" {
		t.Fatalf("streamed answer marker wrong: %q", got)
	}
}

func TestFormatRunDuration(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{-5 * time.Second, "0ms"},
		{0, "0ms"},
		{250 * time.Millisecond, "250ms"},
		{999 * time.Millisecond, "999ms"},
		{time.Second, "1s"},
		{1500 * time.Millisecond, "2s"},
		{10 * time.Second, "10s"},
		{65 * time.Second, "1m5s"},
	}
	for _, tc := range cases {
		if got := formatRunDuration(tc.d); got != tc.want {
			t.Fatalf("formatRunDuration(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}
