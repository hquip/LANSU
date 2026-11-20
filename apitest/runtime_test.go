package apitest

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestEmbeddedAPITestExtractionIsIndependentAndConcurrent(t *testing.T) {
	root := t.TempDir()
	var group sync.WaitGroup
	failure := make(chan error, 6)
	for i := 0; i < 6; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := Extract(root)
			if err != nil {
				failure <- err
			}
		}()
	}
	group.Wait()
	close(failure)
	for err := range failure {
		t.Fatal(err)
	}
	code, err := Extract(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.js", "workflow_engine.py", "session_manager.py", "service-change-tools.mjs", "package-lock.json"} {
		body, err := os.ReadFile(filepath.Join(code, name))
		if err != nil || len(body) == 0 {
			t.Fatal(name, err)
		}
	}
	body, _ := os.ReadFile(filepath.Join(code, "service-change-tools.mjs"))
	if strings.Contains(string(body), "../../bin/research/") {
		t.Fatal("external legacy ledger dependency remains")
	}
	if _, err = os.Stat(filepath.Join(code, ".env")); !os.IsNotExist(err) {
		t.Fatal("credentials embedded")
	}
}
