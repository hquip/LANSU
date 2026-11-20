package tool

import (
	"context"
	"errors"
	"testing"
	"xbai/llm"
	"xbai/scope"
)

type checkedTool struct {
	calls           int
	deny, panicCall bool
}

func (t *checkedTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "checked", Parameters: map[string]any{"type": "object", "required": []string{"path"}, "properties": map[string]any{"path": map[string]any{"type": "string"}}}}
}
func (t *checkedTool) Active() bool { return false }
func (t *checkedTool) Check(context.Context, string, scope.Scope) error {
	if t.deny {
		return errors.New("hard restriction")
	}
	return nil
}
func (t *checkedTool) Call(context.Context, string, scope.Scope) (string, error) {
	t.calls++
	if t.panicCall {
		panic("fixture")
	}
	return "ok", nil
}
func TestNativeInvocationValidationAndHardRestriction(t *testing.T) {
	v := &checkedTool{}
	if _, e := Invoke(context.Background(), v, `{}`, scope.Scope{}); e == nil || v.calls != 0 {
		t.Fatal("invalid input executed")
	}
	v.deny = true
	if _, e := Invoke(context.Background(), v, `{"path":"a"}`, scope.Scope{}); e == nil || v.calls != 0 {
		t.Fatal("hard check bypassed")
	}
	v.deny = false
	v.panicCall = true
	if _, e := Invoke(context.Background(), v, `{"path":"a"}`, scope.Scope{}); e == nil {
		t.Fatal("panic not isolated")
	}
}
