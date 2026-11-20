package cliapp

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"
	"xbai/tool"
)

func TestTerminalQuestionsReuseInputAndDoNotBlockJSONTasks(t *testing.T) {
	var out bytes.Buffer
	a := &App{approvalIn: bufio.NewReader(strings.NewReader("2\nfree reply\n")), Err: &out}
	ask := a.questionHandler(&flags{})
	if ask == nil {
		t.Fatal("interactive question handler missing")
	}
	answer, err := ask(context.Background(), tool.Question{Text: "Choose", Options: []tool.QuestionOption{{Label: "A"}, {Label: "B"}}})
	if err != nil || len(answer.Selected) != 1 || answer.Selected[0] != "B" {
		t.Fatalf("selection %+v %v", answer, err)
	}
	answer, err = ask(context.Background(), tool.Question{Text: "Details"})
	if err != nil || answer.Text != "free reply" {
		t.Fatalf("buffered follow-up %+v %v", answer, err)
	}
	if a.questionHandler(&flags{json: true}) != nil {
		t.Fatal("JSON task waits on terminal input")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ask(ctx, tool.Question{Text: "cancelled"}); err == nil {
		t.Fatal("cancelled question presented")
	}
}
