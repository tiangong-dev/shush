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
	for time.Now().Before(deadline) {
		if err := Ping(socketPath); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := Ping(socketPath); err != nil {
		t.Fatalf("agent did not start in time: %v", err)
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
	client := NewClient(socketPath, "key", time.Minute)

	if err := client.Set([]byte("secret-pass")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	got, ok, err := client.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !ok || string(got) != "secret-pass" {
		t.Fatalf("unexpected value: ok=%v got=%q", ok, string(got))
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

func TestClearPrefixAndPattern(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	a := NewClient(socketPath, "ns:a", time.Minute)
	b := NewClient(socketPath, "ns:b", time.Minute)
	c := NewClient(socketPath, "other:c", time.Minute)

	_ = a.Set([]byte("A"))
	_ = b.Set([]byte("B"))
	_ = c.Set([]byte("C"))

	if err := ClearPrefix(socketPath, "ns:"); err != nil {
		t.Fatalf("ClearPrefix: %v", err)
	}
	if _, ok, _ := a.Get(); ok {
		t.Fatalf("expected ns:a cleared")
	}
	if _, ok, _ := b.Get(); ok {
		t.Fatalf("expected ns:b cleared")
	}
	if got, ok, _ := c.Get(); !ok || string(got) != "C" {
		t.Fatalf("expected other:c kept")
	}

	_ = a.Set([]byte("A2"))
	_ = b.Set([]byte("B2"))
	if err := ClearByKeyPattern(socketPath, "ns:*"); err != nil {
		t.Fatalf("ClearByKeyPattern: %v", err)
	}
	if _, ok, _ := a.Get(); ok {
		t.Fatalf("expected ns:a cleared by pattern")
	}
	if _, ok, _ := b.Get(); ok {
		t.Fatalf("expected ns:b cleared by pattern")
	}
}

func TestExpiration(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := NewClient(socketPath, "expire-key", time.Second)
	if err := client.Set([]byte("soon-gone")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	time.Sleep(2 * time.Second)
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
	token, cleanup, err := RegisterToken(socketPath, "token-secret", time.Minute, 2)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}
	defer cleanup()

	first, err := ResolveToken(socketPath, token)
	if err != nil || first != "token-secret" {
		t.Fatalf("first resolve failed: secret=%q err=%v", first, err)
	}
	second, err := ResolveToken(socketPath, token)
	if err != nil || second != "token-secret" {
		t.Fatalf("second resolve failed: secret=%q err=%v", second, err)
	}
	_, err = ResolveToken(socketPath, token)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected exhausted token error, got %v", err)
	}
}

func TestTokenExpiration(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterToken(socketPath, "expiring", 1*time.Second, 5)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}
	defer cleanup()

	time.Sleep(1500 * time.Millisecond)
	_, err = ResolveToken(socketPath, token)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected token expiry error, got %v", err)
	}
}

func TestClearAll(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	a := NewClient(socketPath, "a", time.Minute)
	b := NewClient(socketPath, "b", time.Minute)
	_ = a.Set([]byte("A"))
	_ = b.Set([]byte("B"))

	token, _, err := RegisterToken(socketPath, "token", time.Minute, 1)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}

	if err := ClearAll(socketPath); err != nil {
		t.Fatalf("ClearAll: %v", err)
	}
	if _, ok, _ := a.Get(); ok {
		t.Fatalf("expected key a cleared")
	}
	if _, ok, _ := b.Get(); ok {
		t.Fatalf("expected key b cleared")
	}
	if _, err := ResolveToken(socketPath, token); err == nil {
		t.Fatalf("expected token cleared")
	}
}

func TestResolveSocketPath(t *testing.T) {
	t.Setenv("SHUSH_SOCKET", "/tmp/from-env.sock")
	if got := ResolveSocketPath([]string{"status", "--socket", "/tmp/from-flag.sock"}); got != "/tmp/from-flag.sock" {
		t.Fatalf("expected flag socket, got %q", got)
	}
	if got := ResolveSocketPath([]string{"status"}); got != "/tmp/from-env.sock" {
		t.Fatalf("expected env socket, got %q", got)
	}
	t.Setenv("SHUSH_SOCKET", "")
	if got := ResolveSocketPath(nil); got != DefaultSocketPath() {
		t.Fatalf("expected default socket, got %q", got)
	}
}

func TestClientDisabled(t *testing.T) {
	t.Parallel()

	client := NewClient("", "key", time.Minute)
	if client.IsEnabled() {
		t.Fatalf("expected disabled client")
	}
	if got, ok, err := client.Get(); err != nil || ok || got != nil {
		t.Fatalf("expected disabled Get no-op")
	}
	if err := client.Set([]byte("secret")); err != nil {
		t.Fatalf("expected disabled Set no-op: %v", err)
	}
	if err := client.Clear(); err != nil {
		t.Fatalf("expected disabled Clear no-op: %v", err)
	}
}

func TestServeEmptyPath(t *testing.T) {
	t.Parallel()

	err := Serve("", nil)
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty path error, got %v", err)
	}
}

func TestWipe(t *testing.T) {
	t.Parallel()

	data := []byte("sensitive-data")
	Wipe(data)
	for i, b := range data {
		if b != 0 {
			t.Fatalf("byte %d not wiped", i)
		}
	}
}
