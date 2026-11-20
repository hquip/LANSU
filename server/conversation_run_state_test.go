package server

import "testing"

func TestConversationRunStateDistinguishesQueueFromExecution(t *testing.T) {
	s := &Server{chatBusy: map[string]bool{}, chatQueued: map[string]bool{}}
	key := s.convBusyKey(7)
	if got := s.conversationRunStateLocked(key); got != "idle" {
		t.Fatalf("inactive state = %q", got)
	}
	s.chatBusy[key], s.chatQueued[key] = true, true
	if got := s.conversationRunStateLocked(key); got != "queued" || !s.chatBusy[key] {
		t.Fatalf("queued conversation must remain busy and cancellable: %q", got)
	}
	delete(s.chatQueued, key)
	if got := s.conversationRunStateLocked(key); got != "running" {
		t.Fatalf("admitted state = %q", got)
	}
	delete(s.chatBusy, key)
	s.chatQueued[key] = true
	if got := s.conversationRunStateLocked(key); got != "idle" {
		t.Fatalf("stale queue marker must not revive an idle conversation: %q", got)
	}
}
