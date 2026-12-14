package tool

import (
	"context"
	"encoding/json"
	"testing"
)

type plainDecorator struct{ Tool }

func (d plainDecorator) Unwrap() Tool { return d.Tool }

type optOutDecorator struct{ Tool }

func (d optOutDecorator) Unwrap() Tool          { return d.Tool }
func (d optOutDecorator) AcceptsRawInput() bool { return false }

func TestAcceptsRawInputFollowsDecoratorChain(t *testing.T) {
	raw := Define(Definition{Name: "repair", RawInput: true, Execute: func(context.Context, json.RawMessage, *ExecutionContext) (Result, error) {
		return Text("ok"), nil
	}})
	strict := Define(Definition{Name: "strict", Execute: func(context.Context, json.RawMessage, *ExecutionContext) (Result, error) {
		return Text("ok"), nil
	}})
	if !AcceptsRawInput(plainDecorator{plainDecorator{raw}}) {
		t.Fatal("raw-input contract lost behind a decorator that does not declare it")
	}
	if AcceptsRawInput(plainDecorator{strict}) {
		t.Fatal("strict tool became raw-input through a decorator")
	}
	if AcceptsRawInput(optOutDecorator{raw}) {
		t.Fatal("explicit decorator opt-out ignored")
	}
}
