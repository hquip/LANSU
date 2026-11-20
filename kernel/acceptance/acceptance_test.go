package acceptance

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestArtifactEvidenceOverridesAssistantCompletionClaim(t *testing.T) {
	root := t.TempDir()
	spec := Spec{Files: []Artifact{{Path: "result.json", JSONEquals: json.RawMessage(`{"ok":true}`)}}}
	if _, e := Check(context.Background(), root, "done", spec, nil); !errors.Is(e, ErrFailed) {
		t.Fatal("completion claim accepted without artifact")
	}
	os.WriteFile(filepath.Join(root, "result.json"), []byte(`{"ok":false}`), 0600)
	if _, e := Check(context.Background(), root, "done", spec, nil); !errors.Is(e, ErrFailed) {
		t.Fatal("wrong structured result accepted")
	}
	os.WriteFile(filepath.Join(root, "result.json"), []byte(`{ "ok":true }`), 0600)
	r, e := Check(context.Background(), root, "done", spec, nil)
	if e != nil || !r.Passed || !r.Declared {
		t.Fatal(e)
	}
	if (Spec{Files: []Artifact{{Path: "../outside"}}}).Validate() == nil {
		t.Fatal("outside artifact accepted")
	}
	r, e = Check(context.Background(), root, "done", Spec{}, nil)
	if e != nil || r.Passed || r.Declared {
		t.Fatal("undeclared acceptance presented as verified")
	}
}
