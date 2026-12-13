package sandbox

import (
	"slices"
	"strings"
	"testing"
	"xbai/config"
)

func TestPersistentContainerArgsAndExecContract(t *testing.T) {
	r := &Runner{
		cfg: config.SandboxConfig{
			Backend:  "wsl-docker",
			Image:    "lansu-bench:latest",
			Network:  "bridge",
			MemoryMB: 1024,
		},
		executable:       "wsl.exe",
		mountedWorkspace: "/mnt/f/work",
		mountedWorker:    "/mnt/f/dist/xbai-worker-linux",
	}
	if !r.usesPersistentContainer() {
		t.Fatal("expected wsl-docker to enable persistent container reuse")
	}
	startArgs := r.persistentStartArgs("xbai-test123")
	for _, want := range []string{
		"--exec", "/usr/bin/docker", "run", "-d", "--rm", "--pull=never",
		"--name", "xbai-test123",
		"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--user=65534:65534", "-e", "HOME=/tmp",
		"--entrypoint=/xbai-worker", "--memory=1024m", "lansu-bench:latest", "--keepalive",
	} {
		if !slices.Contains(startArgs, want) {
			t.Fatalf("persistentStartArgs missing %q: %v", want, startArgs)
		}
	}
	if slices.Contains(startArgs, "-i") {
		t.Fatalf("detached persistentStartArgs must not pass -i: %v", startArgs)
	}

	execArgs := r.execArgs("xbai-test123")
	joined := strings.Join(execArgs, " ")
	for _, want := range []string{
		"--exec /usr/bin/docker exec -i",
		"--workdir /workspace",
		"--user 65534:65534",
		"-e HOME=/tmp",
		"xbai-test123 /xbai-worker",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("execArgs missing %q: %q", want, joined)
		}
	}

	// Close on a runner that never started a container must be a safe no-op.
	r.Close()
	r.Close()
}

func TestIsDeadContainerErrorDetectsStoppedOrMissingContainer(t *testing.T) {
	for _, msg := range []string{
		"Error response from daemon: Container xbai-abc is not running",
		"Error response from daemon: No such container: xbai-abc",
		"cannot exec in a stopped state: unknown",
	} {
		if !isDeadContainerError(msg) {
			t.Fatalf("expected dead container detection for %q", msg)
		}
	}
	if isDeadContainerError("exit status 1: grep found no matches") {
		t.Fatal("normal command failure must not be treated as dead container")
	}
}
