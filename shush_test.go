package shush

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func startTestAgent(t *testing.T) string {
	t.Helper()

	socketPath := fmt.Sprintf("/tmp/shush-test-%d.sock", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = os.Remove(socketPath)
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- Serve(socketPath, io.Discard)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		select {
		case err := <-errCh:
			if err == nil {
				t.Fatalf("agent server exited unexpectedly")
			}
			t.Fatalf("agent server failed to start: %v", err)
		default:
		}

		if err := Ping(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent did not start in time at %s", socketPath)
		}
		time.Sleep(25 * time.Millisecond)
	}

	t.Cleanup(func() {
		_ = Stop(socketPath)
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("agent server exited with error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("agent server did not exit")
		}
	})
	return socketPath
}

func TestSetGetClear(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := NewClient(socketPath, "/tmp/config-a.enc", time.Minute)

	if err := client.Set([]byte("secret-pass")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	got, ok, err := client.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !ok {
		t.Fatalf("expected cached value")
	}
	if string(got) != "secret-pass" {
		t.Fatalf("unexpected cached value: %s", string(got))
	}
	Wipe(got)

	if err := client.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	got, ok, err = client.Get()
	if err != nil {
		t.Fatalf("Get after clear: %v", err)
	}
	if ok || len(got) != 0 {
		t.Fatalf("expected empty cache after clear")
	}
}

func TestKeyIsolation(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	clientA := NewClient(socketPath, "/tmp/config-a.enc", time.Minute)
	clientB := NewClient(socketPath, "/tmp/config-b.enc", time.Minute)

	if err := clientA.Set([]byte("secret-pass")); err != nil {
		t.Fatalf("clientA.Set: %v", err)
	}
	got, ok, err := clientB.Get()
	if err != nil {
		t.Fatalf("clientB.Get: %v", err)
	}
	if ok || len(got) != 0 {
		t.Fatalf("expected empty cache for different key")
	}
}

func TestExpiration(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := NewClient(socketPath, "/tmp/config-a.enc", time.Second)

	if err := client.Set([]byte("secret-pass")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	time.Sleep(2100 * time.Millisecond)

	got, ok, err := client.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if ok || len(got) != 0 {
		t.Fatalf("expected cache to expire")
	}
}

func TestTokenLifecycle(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterToken(socketPath, "ssh-secret", 2*time.Second, 2)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}
	defer cleanup()

	first, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken first: %v", err)
	}
	if first != "ssh-secret" {
		t.Fatalf("unexpected first secret: %q", first)
	}

	second, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken second: %v", err)
	}
	if second != "ssh-secret" {
		t.Fatalf("unexpected second secret: %q", second)
	}

	_, err = ResolveToken(socketPath, token)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected token exhaustion error, got %v", err)
	}
}
