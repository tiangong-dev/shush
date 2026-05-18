//go:build v05

// Tests for v0.5.0 behavior. Gated by the v05 build tag because they
// reference symbols and behaviors that do not yet exist on main, so the
// baseline `go test ./...` invocation must remain green.

package shush

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Group 1: Client.Clear() must surface real errors instead of swallowing them.

func TestClearReturnsErrorOnFailure(t *testing.T) {
	t.Parallel()

	bogusSocket := fmt.Sprintf("/tmp/shush-no-such-agent-%d.sock", time.Now().UnixNano())
	t.Cleanup(func() { _ = os.Remove(bogusSocket) })

	client := NewClient(bogusSocket, "key", time.Minute)
	if err := client.Clear(); err == nil {
		t.Fatalf("expected Clear to return an error when the agent is unreachable, got nil")
	}
}

// Group 2: Sentinel errors replace string matching for capability auth.

func TestCapabilityRequiredErrorIsSentinel(t *testing.T) {
	t.Parallel()

	const capability = "v05-cap-required-sentinel"
	socketPath := startTestAgentWithCapability(t, capability)

	err := PingWithCapability(socketPath, "")
	if err == nil {
		t.Fatalf("expected capability-required error, got nil")
	}
	if !errors.Is(err, ErrCapabilityRequired) {
		t.Fatalf("expected errors.Is(err, ErrCapabilityRequired)==true, got err=%v", err)
	}
}

func TestCapabilityInvalidErrorIsSentinel(t *testing.T) {
	t.Parallel()

	const capability = "v05-cap-invalid-sentinel"
	socketPath := startTestAgentWithCapability(t, capability)

	err := PingWithCapability(socketPath, "wrong-capability")
	if err == nil {
		t.Fatalf("expected invalid-capability error, got nil")
	}
	if !errors.Is(err, ErrCapabilityInvalid) {
		t.Fatalf("expected errors.Is(err, ErrCapabilityInvalid)==true, got err=%v", err)
	}
}

// Group 3: Client.Set() only restarts on dial errors, not auth/protocol failures.

func TestSetDoesNotRestartAgentOnAuthError(t *testing.T) {
	t.Parallel()

	const capability = "v05-correct-cap"
	socketPath := startTestAgentWithCapability(t, capability)

	client := NewClient(socketPath, "auth:key", time.Minute)
	client.Capability = "wrong-cap"
	// If Set falls back to startProcess, it will invoke this bogus binary
	// and surface a "start agent process" error. With the v0.5.0 contract
	// Set must short-circuit on the capability error before that branch.
	client.ServeArgs = []string{"/nonexistent/shush-binary-for-test", "serve", "--socket"}

	err := client.Set([]byte("secret"))
	if err == nil {
		t.Fatalf("expected Set with wrong capability to fail")
	}
	if !errors.Is(err, ErrCapabilityInvalid) {
		t.Fatalf("expected ErrCapabilityInvalid (no agent restart), got %v", err)
	}
	if strings.Contains(err.Error(), "start agent process") ||
		strings.Contains(err.Error(), "wait for agent startup") {
		t.Fatalf("expected Set to skip startProcess on auth error, got %v", err)
	}
}

// Group 5: New byte-returning token resolution APIs.

func TestResolveTokenBytesReturnsBytes(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterToken(socketPath, "byte-secret", time.Minute, 2)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}
	t.Cleanup(cleanup)

	got, err := ResolveTokenBytes(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveTokenBytes: %v", err)
	}
	if !bytes.Equal(got, []byte("byte-secret")) {
		t.Fatalf("unexpected secret bytes: got=%q", string(got))
	}
	Wipe(got)
}

func TestResolveTokenBytesWithCapability(t *testing.T) {
	t.Parallel()

	const capability = "v05-resolve-token-bytes-cap"
	socketPath := startTestAgentWithCapability(t, capability)

	token, cleanup, err := RegisterTokenWithCapability(socketPath, capability, "byte-secret-cap", time.Minute, 2)
	if err != nil {
		t.Fatalf("RegisterTokenWithCapability: %v", err)
	}
	t.Cleanup(cleanup)

	got, err := ResolveTokenBytesWithCapability(socketPath, capability, token)
	if err != nil {
		t.Fatalf("ResolveTokenBytesWithCapability: %v", err)
	}
	if !bytes.Equal(got, []byte("byte-secret-cap")) {
		t.Fatalf("unexpected secret bytes: got=%q", string(got))
	}
	Wipe(got)
}

// Group 6: Clear* variants that accept an explicit capability argument.

func TestClearAllWithCapability(t *testing.T) {
	t.Parallel()

	const capability = "v05-clear-all-cap"
	socketPath := startTestAgentWithCapability(t, capability)

	a := NewClient(socketPath, "ca:a", time.Minute)
	a.Capability = capability
	b := NewClient(socketPath, "ca:b", time.Minute)
	b.Capability = capability
	if err := a.Set([]byte("A")); err != nil {
		t.Fatalf("Set a: %v", err)
	}
	if err := b.Set([]byte("B")); err != nil {
		t.Fatalf("Set b: %v", err)
	}

	if err := ClearAllWithCapability(socketPath, capability); err != nil {
		t.Fatalf("ClearAllWithCapability: %v", err)
	}

	if _, ok, _ := a.Get(); ok {
		t.Fatalf("expected ca:a cleared")
	}
	if _, ok, _ := b.Get(); ok {
		t.Fatalf("expected ca:b cleared")
	}
}

func TestClearPrefixWithCapability(t *testing.T) {
	t.Parallel()

	const capability = "v05-clear-prefix-cap"
	socketPath := startTestAgentWithCapability(t, capability)

	a := NewClient(socketPath, "cp:a", time.Minute)
	a.Capability = capability
	b := NewClient(socketPath, "cp:b", time.Minute)
	b.Capability = capability
	c := NewClient(socketPath, "other:c", time.Minute)
	c.Capability = capability

	if err := a.Set([]byte("A")); err != nil {
		t.Fatalf("Set a: %v", err)
	}
	if err := b.Set([]byte("B")); err != nil {
		t.Fatalf("Set b: %v", err)
	}
	if err := c.Set([]byte("C")); err != nil {
		t.Fatalf("Set c: %v", err)
	}

	if err := ClearPrefixWithCapability(socketPath, "cp:", capability); err != nil {
		t.Fatalf("ClearPrefixWithCapability: %v", err)
	}
	if _, ok, _ := a.Get(); ok {
		t.Fatalf("expected cp:a cleared")
	}
	if _, ok, _ := b.Get(); ok {
		t.Fatalf("expected cp:b cleared")
	}
	if got, ok, _ := c.Get(); !ok || string(got) != "C" {
		t.Fatalf("expected other:c kept, ok=%v got=%q", ok, string(got))
	}
}

func TestClearByKeyPatternWithCapability(t *testing.T) {
	t.Parallel()

	const capability = "v05-clear-pattern-cap"
	socketPath := startTestAgentWithCapability(t, capability)

	a := NewClient(socketPath, "pat:a", time.Minute)
	a.Capability = capability
	b := NewClient(socketPath, "pat:b", time.Minute)
	b.Capability = capability
	c := NewClient(socketPath, "keep:c", time.Minute)
	c.Capability = capability

	if err := a.Set([]byte("A")); err != nil {
		t.Fatalf("Set a: %v", err)
	}
	if err := b.Set([]byte("B")); err != nil {
		t.Fatalf("Set b: %v", err)
	}
	if err := c.Set([]byte("C")); err != nil {
		t.Fatalf("Set c: %v", err)
	}

	if err := ClearByKeyPatternWithCapability(socketPath, "pat:*", capability); err != nil {
		t.Fatalf("ClearByKeyPatternWithCapability: %v", err)
	}
	if _, ok, _ := a.Get(); ok {
		t.Fatalf("expected pat:a cleared")
	}
	if _, ok, _ := b.Get(); ok {
		t.Fatalf("expected pat:b cleared")
	}
	if got, ok, _ := c.Get(); !ok || string(got) != "C" {
		t.Fatalf("expected keep:c kept, ok=%v got=%q", ok, string(got))
	}
}
