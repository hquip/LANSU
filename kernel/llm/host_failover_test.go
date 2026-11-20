package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"xbai/config"
)

func TestHostFailureClassificationUsesTypedStatusAndCancellation(t *testing.T) {
	for _, status := range []int{401, 429, 500, 599} {
		if !FailoverableFailure(&HTTPFailure{Status: status, Detail: "untrusted body"}) {
			t.Fatal("transient HTTP failure denied", status)
		}
	}
	for _, failure := range []error{context.Canceled, &HTTPFailure{Status: 400}, &HTTPFailure{Status: 403}, errors.New("untrusted error says http 503")} {
		if FailoverableFailure(failure) {
			t.Fatal("untyped or nonretryable failure admitted", failure)
		}
	}
	if !IsFinalModelFailure(fmt.Errorf("wrapped: %w", FinalModelFailure(errors.New("stop")))) {
		t.Fatal("final failure lost through wrap")
	}
}

func TestHostResponseObservationSuppressesTransportRetries(t *testing.T) {
	var calls atomic.Int32
	started := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"inspect\",\"arguments\":\"{\"}}]}}]}\n\ndata: invalid\n\n")
	}))
	defer server.Close()
	provider := NewOpenAICompatibleProvider(config.LLMConfig{Provider: "openai", Model: "fixture", BaseURL: server.URL, Stream: true})
	_, err := provider.CompleteStream(WithResponseObservation(context.Background(), func() { started = true }), []ChatMessage{{Role: "user", Content: "local snapshot"}}, nil, nil)
	if err == nil || !started || calls.Load() != 1 {
		t.Fatal("hidden tool fragment was not observed", err, started, calls.Load())
	}
}
