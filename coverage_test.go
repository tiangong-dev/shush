package shush

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestHelperServeProcess is invoked as a subprocess by StartProcess tests.
func TestHelperServeProcess(t *testing.T) {
	if os.Getenv("SHUSH_TEST_HELPER_SERVE") != "1" {
		return
	}
	// Find socket path after "--"
	var sock string
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			sock = os.Args[i+1]
			break
		}
	}
	if sock == "" {
		os.Exit(2)
	}
	if err := Serve(sock, io.Discard); err != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

func startCovAgent(t *testing.T, capability string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "agent.sock")
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeWithCapability(sock, io.Discard, capability)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := PingWithCapability(sock, capability); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := PingWithCapability(sock, capability); err != nil {
		t.Fatalf("test agent failed to start: %v", err)
	}
	t.Cleanup(func() {
		_ = StopWithCapability(sock, capability)
		select {
		case <-errCh:
		case <-time.After(2 * time.Second):
		}
	})
	return sock
}

func TestStaleSocketAndLiveSocketDetection(t *testing.T) {
	t.Parallel()

	t.Run("non-socket file rejected", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "not-a-socket")
		if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := removeStaleSocketIfDead(p, "")
		if err == nil || !strings.Contains(err.Error(), "not a socket") {
			t.Fatalf("expected not-a-socket error, got %v", err)
		}
	})

	t.Run("dead stale socket removed", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "stale.sock")
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		// Close listener without removing socket file? net.UnixListener.Close removes
		// the socket by default unless SetUnlinkOnClose(false) is called.
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = ln.Close()

		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected stale socket file to exist: %v", err)
		}
		if err := removeStaleSocketIfDead(p, ""); err != nil {
			t.Fatalf("expected stale socket removal to succeed, got %v", err)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected stale socket to be removed, stat err=%v", err)
		}
	})

	t.Run("live agent with same capability rejected", func(t *testing.T) {
		t.Parallel()
		sock := startCovAgent(t, "cap-a")
		err := removeStaleSocketIfDead(sock, "cap-a")
		if err == nil || !strings.Contains(err.Error(), "already running") {
			t.Fatalf("expected already-running error, got %v", err)
		}
	})

	t.Run("live agent with wrong capability rejected with mismatch", func(t *testing.T) {
		t.Parallel()
		sock := startCovAgent(t, "cap-a")
		err := removeStaleSocketIfDead(sock, "cap-b")
		if err == nil || !strings.Contains(err.Error(), "capability mismatch") {
			t.Fatalf("expected capability mismatch error, got %v", err)
		}
		errEmpty := removeStaleSocketIfDead(sock, "")
		if errEmpty == nil || !strings.Contains(errEmpty.Error(), "capability mismatch") {
			t.Fatalf("expected capability mismatch error for empty cap, got %v", errEmpty)
		}
	})
}

func TestHandleConnInvalidJSONAndPeerUIDError(t *testing.T) {
	t.Parallel()

	t.Run("invalid json returns error response", func(t *testing.T) {
		t.Parallel()
		sock := startCovAgent(t, "")
		conn, err := net.DialTimeout("unix", sock, DefaultDialTimeout)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("{not-json\n")); err != nil {
			t.Fatal(err)
		}
		respBytes, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(respBytes), "invalid request") {
			t.Fatalf("expected invalid request error, got %q", string(respBytes))
		}
	})

	t.Run("non-syscall conn rejected by ensureSameUID", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		if _, err := socketPeerUID(c1); err == nil {
			t.Fatalf("expected socketPeerUID to fail on net.Pipe")
		}
		if err := ensureSameUID(c1); err == nil || !strings.Contains(err.Error(), "cannot verify peer uid") {
			t.Fatalf("expected peer uid verification error, got %v", err)
		}
	})
}

func TestServerValidationEdgeCases(t *testing.T) {
	t.Parallel()
	s := newTestAgentState("")
	future := time.Now().Add(5 * time.Minute).Unix()
	validB64 := base64.StdEncoding.EncodeToString([]byte("secret-1"))

	if resp := s.apply(request{Action: actionGet, Key: "   "}); resp.OK {
		t.Fatalf("expected get with blank key to fail")
	}
	if resp := s.apply(request{Action: actionSet, Key: "   ", SecretB64: validB64, ExpiresAt: future}); resp.OK {
		t.Fatalf("expected set with blank key to fail")
	}
	if resp := s.apply(request{Action: actionSet, Key: "k", SecretB64: validB64, ExpiresAt: time.Now().Unix() - 1}); resp.OK {
		t.Fatalf("expected set with past expiry to fail")
	}
	if resp := s.apply(request{Action: actionSet, Key: "k", SecretB64: "!!!", ExpiresAt: future}); resp.OK {
		t.Fatalf("expected set with bad base64 to fail")
	}
	if resp := s.apply(request{Action: actionSetToken, Token: " ", SecretB64: validB64, ExpiresAt: future, MaxUses: 1}); resp.OK {
		t.Fatalf("expected set_token with blank token to fail")
	}
	if resp := s.apply(request{Action: actionSetToken, Token: "t", SecretB64: validB64, ExpiresAt: time.Now().Unix() - 1, MaxUses: 1}); resp.OK {
		t.Fatalf("expected set_token with past expiry to fail")
	}
	if resp := s.apply(request{Action: actionSetToken, Token: "t", SecretB64: validB64, ExpiresAt: future, MaxUses: 0}); resp.OK {
		t.Fatalf("expected set_token with max_uses=0 to fail")
	}
	if resp := s.apply(request{Action: actionSetToken, Token: "t", SecretB64: "!!!", ExpiresAt: future, MaxUses: 1}); resp.OK {
		t.Fatalf("expected set_token with invalid base64 to fail")
	}
	if resp := s.apply(request{Action: actionGetToken, Token: "  "}); resp.OK {
		t.Fatalf("expected get_token with blank token to fail")
	}
	if resp := s.apply(request{Action: "bogus"}); resp.OK {
		t.Fatalf("expected unsupported action to fail")
	}
}

func TestClientEdgeCasesAndHelpers(t *testing.T) {
	t.Parallel()

	// NewClient with ttl <= 0 uses DefaultTTL
	c := NewClient("/tmp/x.sock", "k", 0)
	if c.TTL != DefaultTTL {
		t.Fatalf("expected DefaultTTL %v, got %v", DefaultTTL, c.TTL)
	}

	// Empty prefix/pattern are no-ops
	if err := c.ClearPrefix("   "); err != nil {
		t.Fatalf("expected nil on blank prefix, got %v", err)
	}
	if err := c.ClearByKeyPattern("   "); err != nil {
		t.Fatalf("expected nil on blank pattern, got %v", err)
	}

	// Set with empty secret is a no-op
	if err := c.Set(nil); err != nil {
		t.Fatalf("expected nil on empty secret Set, got %v", err)
	}

	// Get on unreachable socket returns (nil, false, nil)
	unreachable := NewClient(filepath.Join(t.TempDir(), "missing.sock"), "k", time.Minute)
	if sec, found, err := unreachable.Get(); sec != nil || found || err != nil {
		t.Fatalf("expected (nil, false, nil) on unreachable socket, got (%v, %v, %v)", sec, found, err)
	}

	// isDialError branches
	if isDialError(nil) {
		t.Fatalf("isDialError(nil) should be false")
	}
	if !isDialError(syscall.ECONNREFUSED) {
		t.Fatalf("expected ECONNREFUSED to be dial error")
	}
	if !isDialError(syscall.ENOENT) {
		t.Fatalf("expected ENOENT to be dial error")
	}
	if !isDialError(os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist to be dial error")
	}
	if !isDialError(&net.OpError{Op: "dial", Err: errors.New("boom")}) {
		t.Fatalf("expected net.OpError dial to be dial error")
	}
	if isDialError(ErrCapabilityInvalid) {
		t.Fatalf("ErrCapabilityInvalid must not be dial error")
	}

	// decodeRemoteError branches
	if err := decodeRemoteError("   "); err == nil || err.Error() != "agent request failed" {
		t.Fatalf("unexpected blank decodeRemoteError: %v", err)
	}
	if err := decodeRemoteError(ErrCapabilityRequired.Error()); !errors.Is(err, ErrCapabilityRequired) {
		t.Fatalf("expected ErrCapabilityRequired, got %v", err)
	}
	if err := decodeRemoteError(ErrCapabilityInvalid.Error()); !errors.Is(err, ErrCapabilityInvalid) {
		t.Fatalf("expected ErrCapabilityInvalid, got %v", err)
	}
	if err := decodeRemoteError("custom err"); err == nil || err.Error() != "custom err" {
		t.Fatalf("expected custom err, got %v", err)
	}

	// ClearAllWithCapability auth failure
	sock := startCovAgent(t, "cap-1")
	if err := ClearAllWithCapability(sock, "wrong"); !errors.Is(err, ErrCapabilityInvalid) {
		t.Fatalf("expected ErrCapabilityInvalid from ClearAllWithCapability, got %v", err)
	}
}

func TestStartProcessAndAutoStart(t *testing.T) {
	t.Setenv("SHUSH_TEST_HELPER_SERVE", "1")
	serveArgs := []string{os.Args[0], "-test.run=^TestHelperServeProcess$", "--"}

	// StartProcessWithCapability spawns helper process and waits until ready
	sock := filepath.Join(t.TempDir(), "spawned.sock")
	if err := StartProcessWithCapability(sock, serveArgs, "spawn-cap"); err != nil {
		t.Fatalf("StartProcessWithCapability failed: %v", err)
	}
	t.Cleanup(func() {
		_ = StopWithCapability(sock, "spawn-cap")
	})

	if err := PingWithCapability(sock, "spawn-cap"); err != nil {
		t.Fatalf("expected spawned agent to respond to ping: %v", err)
	}

	// Calling StartProcessWithCapability again when already running returns nil immediately
	if err := StartProcessWithCapability(sock, serveArgs, "spawn-cap"); err != nil {
		t.Fatalf("expected idempotent StartProcessWithCapability, got %v", err)
	}

	// Calling StartProcessWithCapability with wrong capability returns auth error without spawning
	if err := StartProcessWithCapability(sock, serveArgs, "wrong-cap"); !errors.Is(err, ErrCapabilityInvalid) {
		t.Fatalf("expected ErrCapabilityInvalid, got %v", err)
	}

	// StartProcess (without explicit capability)
	t.Setenv(EnvCapability, "")
	sock2 := filepath.Join(t.TempDir(), "spawned2.sock")
	if err := StartProcess(sock2, serveArgs); err != nil {
		t.Fatalf("StartProcess failed: %v", err)
	}
	t.Cleanup(func() {
		_ = Stop(sock2)
	})

	// Client.Set auto-starts agent when socket is absent
	sock3 := filepath.Join(t.TempDir(), "autostart.sock")
	client := NewClient(sock3, "auto-key", time.Minute)
	client.ServeArgs = serveArgs
	if err := client.Set([]byte("auto-secret")); err != nil {
		t.Fatalf("Client.Set auto-start failed: %v", err)
	}
	t.Cleanup(func() {
		_ = Stop(sock3)
	})
	got, found, err := client.Get()
	if err != nil || !found || !bytes.Equal(got, []byte("auto-secret")) {
		t.Fatalf("unexpected Get after auto-start: got=%q found=%v err=%v", got, found, err)
	}
}

func TestTokenClientValidation(t *testing.T) {
	t.Parallel()
	sock := startCovAgent(t, "tok-cap")

	// Empty secret rejected
	if _, _, err := RegisterTokenWithCapability(sock, "tok-cap", "   ", time.Minute, 2); err == nil {
		t.Fatalf("expected error on empty secret")
	}

	// Default ttl & maxUses when <= 0
	tok, cleanup, err := RegisterTokenWithCapability(sock, "tok-cap", "my-tok-secret", 0, 0)
	if err != nil {
		t.Fatalf("RegisterTokenWithCapability with defaults failed: %v", err)
	}
	defer cleanup()

	got, err := ResolveTokenBytesWithCapability(sock, "tok-cap", tok)
	if err != nil || !bytes.Equal(got, []byte("my-tok-secret")) {
		t.Fatalf("unexpected ResolveTokenBytesWithCapability: got=%q err=%v", got, err)
	}
	Wipe(got)

	// Non-existent token returns error
	if _, err := ResolveTokenBytesWithCapability(sock, "tok-cap", "no-such-token"); err == nil {
		t.Fatalf("expected error for missing token")
	}
}

func TestDefaultSocketPathFallbacks(t *testing.T) {
	// With XDG_CONFIG_HOME unset and HOME unset, falls back to os.TempDir()/shush/agent.sock
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	p := DefaultSocketPath()
	wantSuffix := filepath.Join("shush", "agent.sock")
	if !strings.HasSuffix(p, wantSuffix) {
		t.Fatalf("expected DefaultSocketPath to end with %q, got %q", wantSuffix, p)
	}
}
