//go:build v05

// CLI integration tests for v0.5.0 behavior. Gated by the v05 build tag
// because they exercise behavior that does not yet exist on main.

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func tmpSocket(t *testing.T, label string) string {
	t.Helper()
	p := fmt.Sprintf("/tmp/shush-cli-%s-%d.sock", label, time.Now().UnixNano())
	t.Cleanup(func() { _ = os.Remove(p) })
	return p
}

// runShush invokes the CLI via `go run .` from the cmd/shush directory.
// It pipes stdin and captures stdout/stderr separately.
func runShush(t *testing.T, stdin string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()

	full := append([]string{"run", "."}, args...)
	cmd := exec.Command("go", full...)
	cmd.Dir = "."
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("go run failed: %v\nstderr=%s", err, errBuf.String())
		}
	}
	return outBuf.String(), errBuf.String(), exitCode
}

// startServeAgent boots `shush serve` against a fresh socket and tears it down.
func startServeAgent(t *testing.T, socket string) {
	t.Helper()

	cmd := exec.Command("go", "run", ".", "serve", "--socket", socket)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start serve: %v", err)
	}
	t.Cleanup(func() {
		_, _, _ = runShush(t, "", "stop", "--socket", socket)
		_ = cmd.Wait()
	})

	// Poll until the agent is reachable.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		_, _, code := runShush(t, "", "status", "--socket", socket)
		if code == 0 {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("agent did not become ready at %s", socket)
}

func TestSetSecretFlagPrintsWarning(t *testing.T) {
	socket := tmpSocket(t, "secretflag")
	startServeAgent(t, socket)

	_, stderr, code := runShush(t, "", "set", "k", "--secret", "v", "--socket", socket)
	if code != 0 {
		t.Fatalf("shush set failed: code=%d stderr=%s", code, stderr)
	}
	low := strings.ToLower(stderr)
	if !strings.Contains(low, "warning") && !strings.Contains(low, "deprecat") {
		t.Fatalf("expected stderr to contain 'warning' or 'deprecated', got %q", stderr)
	}
}

func TestSetStdinDoesNotWarn(t *testing.T) {
	socket := tmpSocket(t, "stdin")
	startServeAgent(t, socket)

	_, stderr, code := runShush(t, "secret-from-stdin", "set", "k", "--socket", socket)
	if code != 0 {
		t.Fatalf("shush set failed: code=%d stderr=%s", code, stderr)
	}
	low := strings.ToLower(stderr)
	if strings.Contains(low, "warning") || strings.Contains(low, "deprecat") {
		t.Fatalf("expected no warning on stdin path, got %q", stderr)
	}
}
