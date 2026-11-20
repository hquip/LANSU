package agentcore

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestParseArgsRedactsSecretsRecursively(t *testing.T) {
	args := parseArgs(`{"path":"a.go","token":"secret","nested":{"password":"pw"},"items":[{"cookie":"sid"}]}`)
	if args["token"] != "[REDACTED]" {
		t.Fatalf("token = %#v", args["token"])
	}
	nested, _ := args["nested"].(map[string]any)
	if nested["password"] != "[REDACTED]" {
		t.Fatalf("nested password = %#v", nested["password"])
	}
	items, _ := args["items"].([]any)
	item, _ := items[0].(map[string]any)
	if item["cookie"] != "[REDACTED]" {
		t.Fatalf("cookie = %#v", item["cookie"])
	}
	if args["path"] != "a.go" {
		t.Fatalf("non-sensitive value changed: %#v", args["path"])
	}
}

func TestPentestTrafficIsRedactedBeforePersistence(t *testing.T) {
	raw := "POST /login HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer top-secret\r\nCookie: sid=session-secret\r\nContent-Length: 0\r\n\r\n"
	args := parseToolArgs("http_analyze", `{"raw_request":`+strconv.Quote(raw)+`}`)
	stored := fmt.Sprint(args["raw_request"])
	if strings.Contains(stored, "top-secret") || strings.Contains(stored, "session-secret") || !strings.Contains(stored, "sha256=") {
		t.Fatalf("raw request was not replaced by a safe digest: %q", stored)
	}
	text := redactRecordedText("Authorization: Bearer top-secret\nSet-Cookie: sid=session-secret; HttpOnly\npassword=plain")
	if strings.Contains(text, "top-secret") || strings.Contains(text, "session-secret") || strings.Contains(text, "plain") {
		t.Fatalf("recorded traffic leaked secrets: %q", text)
	}
}

func TestCommandArgumentsAndStdinAreRedactedBeforePersistence(t *testing.T) {
	args := parseToolArgs("workspace_run_command", `{"argv":["scanner","--token","argv-secret","--api-key=inline-secret","target"],"stdin":"stdin-secret"}`)
	body, _ := json.Marshal(args)
	stored := string(body)
	for _, secret := range []string{"argv-secret", "inline-secret", "stdin-secret"} {
		if strings.Contains(stored, secret) {
			t.Fatalf("persisted command args contain %q: %s", secret, stored)
		}
	}
	if !strings.Contains(stored, "target") {
		t.Fatalf("non-sensitive argv was lost: %s", stored)
	}
}

func TestRecordedJSONOutputIsRecursivelyRedacted(t *testing.T) {
	text := redactRecordedText(`{"jwt":"jwt-secret","nested":{"client_secret":"client-secret","session_id":"session-secret","csrf":"csrf-secret"},"safe":"kept"}`)
	for _, secret := range []string{"jwt-secret", "client-secret", "session-secret", "csrf-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("recorded JSON leaked %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, `"safe":"kept"`) {
		t.Fatalf("non-sensitive JSON data was lost: %s", text)
	}
}
