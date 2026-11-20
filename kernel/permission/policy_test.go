package permission

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestEffectsNormalizeAndRisk(t *testing.T) {
	effects := Effects{EffectWrite, EffectRead, EffectWrite}.Normalize()
	if got := effects.String(); got != "read,write" {
		t.Fatalf("normalized effects = %q", got)
	}
	if got := AssessRisk(effects); got != RiskMedium {
		t.Fatalf("risk = %q", got)
	}
	if got := AssessRisk(nil); got != RiskUnknown {
		t.Fatalf("empty effects risk = %q, want unknown", got)
	}
}

func TestParseModeRejectsUnknown(t *testing.T) {
	if _, err := ParseMode("unrestricted"); err == nil {
		t.Fatal("expected invalid mode error")
	}
	if got, err := ParseMode(" READONLY "); err != nil || got != ModeReadonly {
		t.Fatalf("ParseMode = %q, %v", got, err)
	}
}

func TestReadonlyApproverIsFailClosed(t *testing.T) {
	a := NewTerminalApprover(ModeReadonly, nil, nil)
	for _, tc := range []struct {
		name    string
		effects Effects
		allowed bool
	}{
		{"read", Effects{EffectRead}, true},
		{"network read", Effects{EffectRead, EffectNetwork}, true},
		{"write", Effects{EffectWrite}, false},
		{"unknown", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := a.Approve(context.Background(), ApprovalRequest{Tool: "x", Effects: tc.effects})
			if err != nil {
				t.Fatal(err)
			}
			if decision.Allowed != tc.allowed {
				t.Fatalf("allowed = %v, reason=%q", decision.Allowed, decision.Reason)
			}
		})
	}
}

func TestAutoApproverRejectsUnknown(t *testing.T) {
	a := NewTerminalApprover(ModeAuto, nil, nil)
	known, _ := a.Approve(context.Background(), ApprovalRequest{Tool: "exec", Effects: Effects{EffectExec}})
	if !known.Allowed {
		t.Fatalf("known effect denied: %s", known.Reason)
	}
	unknown, _ := a.Approve(context.Background(), ApprovalRequest{Tool: "plugin", Effects: nil})
	if unknown.Allowed {
		t.Fatal("unknown effect must fail closed in auto mode")
	}
}

func TestAskApproverPromptsAndRecordsDecision(t *testing.T) {
	var out bytes.Buffer
	a := NewTerminalApprover(ModeAsk, strings.NewReader("yes\n"), &out)
	decision, err := a.Approve(context.Background(), ApprovalRequest{
		Tool: "workspace_write_file", Args: `{"path":"a.txt"}`, Effects: Effects{EffectWrite},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed {
		t.Fatalf("decision = %#v", decision)
	}
	if !strings.Contains(out.String(), "workspace_write_file") || !strings.Contains(out.String(), "effects=write") {
		t.Fatalf("prompt missing audit context: %q", out.String())
	}
}

func TestAskApproverRedactsSensitiveArguments(t *testing.T) {
	var out bytes.Buffer
	a := NewTerminalApprover(ModeAsk, strings.NewReader("no\n"), &out)
	_, err := a.Approve(context.Background(), ApprovalRequest{
		Tool: "request", Args: `{"token":"super-secret","nested":{"password":"pw"},"path":"a.txt"}`,
		Effects: Effects{EffectWrite},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Contains(text, "super-secret") || strings.Contains(text, "pw") || !strings.Contains(text, "REDACTED") {
		t.Fatalf("approval prompt leaked secret: %q", text)
	}
}

func TestRedactArgsRemovesRawRequestAndSecretsInsideBody(t *testing.T) {
	raw := `{"raw_request":"Authorization: Bearer raw-secret","body":"password=body-secret&name=test","stdin":"stdin-secret","argv":["scanner","--token","argv-secret","--api-key=inline-secret","target"]}`
	redacted := RedactArgs(raw)
	for _, secret := range []string{"raw-secret", "body-secret", "stdin-secret", "argv-secret", "inline-secret"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("unsafe redaction output contains %q: %s", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "[REDACTED]") || !strings.Contains(redacted, "target") {
		t.Fatalf("unsafe redaction output: %s", redacted)
	}
}

func TestRedactTextRemovesCredentialHeaders(t *testing.T) {
	redacted := RedactText("Authorization: Bearer secret-value\nSet-Cookie: sid=cookie-value; HttpOnly\nstatus: 200")
	if strings.Contains(redacted, "secret-value") || strings.Contains(redacted, "cookie-value") || !strings.Contains(redacted, "status: 200") {
		t.Fatalf("unsafe text redaction: %q", redacted)
	}
}

func TestRedactTextRemovesStandaloneCredentialFormats(t *testing.T) {
	input := "openai sk-proj-abcdefghijk123 github ghp_abcdefghijk12345 aws AKIA1234567890ABCDEF google AIza1234567890123456789012345 jwt eyJabcdefghij.eyJklmnopqrst.abcdefghijklmno"
	redacted := RedactText(input)
	for _, secret := range []string{"sk-proj-abcdefghijk123", "ghp_abcdefghijk12345", "AKIA1234567890ABCDEF", "AIza1234567890123456789012345", "eyJabcdefghij.eyJklmnopqrst.abcdefghijklmno"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("standalone credential %q leaked: %s", secret, redacted)
		}
	}
}

func TestRedactTextRemovesSensitiveCommandFlags(t *testing.T) {
	redacted := RedactText(`scanner --token command-secret --authorization "Bearer auth-secret" /private-key key-secret --safe value`)
	for _, secret := range []string{"command-secret", "auth-secret", "key-secret"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("sensitive command flag leaked %q: %s", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "--safe value") {
		t.Fatalf("safe command argument was removed: %s", redacted)
	}
}
