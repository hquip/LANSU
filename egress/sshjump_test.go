package egress

import (
	"context"
	"testing"
)

func TestManagerStartValidationAndStop(t *testing.T) {
	m := NewManager()
	if _, err := m.Start(context.Background(), Provider{}, Auth{}); err == nil {
		t.Fatal("expected error for empty provider")
	}
	if _, err := m.Start(context.Background(), Provider{ID: 1, Host: "127.0.0.1", Port: 22, User: "root"}, Auth{}); err == nil {
		t.Fatal("expected error for missing auth")
	}
	if _, _, ok := m.Status(99); ok {
		t.Fatal("expected status=false for unknown id")
	}
	if m.Stop(99) {
		t.Fatal("expected stop=false for unknown id")
	}
}
