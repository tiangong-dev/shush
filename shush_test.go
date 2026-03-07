package shush

import (
	"fmt"
	"io"
	"net"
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

func TestClearPrefix(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	nsA := NewClient(socketPath, "ns:alpha", time.Minute)
	nsB := NewClient(socketPath, "ns:beta", time.Minute)
	other := NewClient(socketPath, "other:key", time.Minute)

	if err := nsA.Set([]byte("secret-a")); err != nil {
		t.Fatalf("nsA.Set: %v", err)
	}
	if err := nsB.Set([]byte("secret-b")); err != nil {
		t.Fatalf("nsB.Set: %v", err)
	}
	if err := other.Set([]byte("secret-other")); err != nil {
		t.Fatalf("other.Set: %v", err)
	}

	if err := ClearPrefix(socketPath, "ns:"); err != nil {
		t.Fatalf("ClearPrefix: %v", err)
	}

	gotA, okA, err := nsA.Get()
	if err != nil {
		t.Fatalf("nsA.Get: %v", err)
	}
	if okA || len(gotA) != 0 {
		t.Fatalf("expected ns:alpha to be cleared")
	}

	gotB, okB, err := nsB.Get()
	if err != nil {
		t.Fatalf("nsB.Get: %v", err)
	}
	if okB || len(gotB) != 0 {
		t.Fatalf("expected ns:beta to be cleared")
	}

	gotOther, okOther, err := other.Get()
	if err != nil {
		t.Fatalf("other.Get: %v", err)
	}
	if !okOther || string(gotOther) != "secret-other" {
		t.Fatalf("expected other key to remain")
	}
}

func TestClearByKeyPattern(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	deployA := NewClient(socketPath, "repo:1:deploy", time.Minute)
	deployB := NewClient(socketPath, "repo:2:deploy", time.Minute)
	token := NewClient(socketPath, "repo:1:token", time.Minute)

	if err := deployA.Set([]byte("a")); err != nil {
		t.Fatalf("deployA.Set: %v", err)
	}
	if err := deployB.Set([]byte("b")); err != nil {
		t.Fatalf("deployB.Set: %v", err)
	}
	if err := token.Set([]byte("token")); err != nil {
		t.Fatalf("token.Set: %v", err)
	}

	if err := ClearByKeyPattern(socketPath, "repo:*:deploy"); err != nil {
		t.Fatalf("ClearByKeyPattern: %v", err)
	}

	gotA, okA, _ := deployA.Get()
	if okA || len(gotA) != 0 {
		t.Fatalf("expected repo:1:deploy to be cleared")
	}
	gotB, okB, _ := deployB.Get()
	if okB || len(gotB) != 0 {
		t.Fatalf("expected repo:2:deploy to be cleared")
	}
	gotToken, okToken, err := token.Get()
	if err != nil {
		t.Fatalf("token.Get: %v", err)
	}
	if !okToken || string(gotToken) != "token" {
		t.Fatalf("expected non-matching key to remain")
	}
}

func TestClearByKeyPatternInvalid(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	if err := ClearByKeyPattern(socketPath, "[invalid"); err == nil {
		t.Fatalf("expected invalid pattern error")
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

func TestTokenLifecycleWithPIDBinding(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterTokenWithOptions(socketPath, "pid-secret", TokenOptions{
		TTL:     2 * time.Second,
		MaxUses: 2,
		BindPID: os.Getpid(),
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions: %v", err)
	}
	defer cleanup()

	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if secret != "pid-secret" {
		t.Fatalf("unexpected secret: %q", secret)
	}

	token2, cleanup2, err := RegisterTokenWithOptions(socketPath, "pid-secret-2", TokenOptions{
		TTL:     2 * time.Second,
		MaxUses: 1,
		BindPID: os.Getpid() + 1000000,
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions (mismatch): %v", err)
	}
	defer cleanup2()

	_, err = ResolveToken(socketPath, token2)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected pid-bound token mismatch error, got %v", err)
	}
}

func TestTokenLifecycleWithPIDAndStartTimeBinding(t *testing.T) {
	t.Parallel()

	currentStartTime, err := ProcessStartTime(os.Getpid())
	if err != nil {
		t.Skipf("ProcessStartTime unavailable: %v", err)
	}

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterTokenWithOptions(socketPath, "bound-secret", TokenOptions{
		TTL:                  2 * time.Second,
		MaxUses:              2,
		BindPID:              os.Getpid(),
		BindProcessStartTime: currentStartTime,
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions: %v", err)
	}
	defer cleanup()

	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if secret != "bound-secret" {
		t.Fatalf("unexpected secret: %q", secret)
	}

	badToken, badCleanup, err := RegisterTokenWithOptions(socketPath, "bad-bound", TokenOptions{
		TTL:                  2 * time.Second,
		MaxUses:              1,
		BindPID:              os.Getpid(),
		BindProcessStartTime: currentStartTime + 1,
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions (bad start time): %v", err)
	}
	defer badCleanup()

	_, err = ResolveToken(socketPath, badToken)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected start-time-bound token mismatch error, got %v", err)
	}
}

func TestTokenLifecycleWithParentPIDBinding(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterTokenWithOptions(socketPath, "parent-secret", TokenOptions{
		TTL:           2 * time.Second,
		MaxUses:       2,
		BindParentPID: os.Getppid(),
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions: %v", err)
	}
	defer cleanup()

	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if secret != "parent-secret" {
		t.Fatalf("unexpected secret: %q", secret)
	}

	badToken, badCleanup, err := RegisterTokenWithOptions(socketPath, "bad-parent-secret", TokenOptions{
		TTL:           2 * time.Second,
		MaxUses:       1,
		BindParentPID: os.Getpid(),
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions (bad parent): %v", err)
	}
	defer badCleanup()

	_, err = ResolveToken(socketPath, badToken)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected parent-bound token mismatch error, got %v", err)
	}
}

func TestTokenLifecycleWithAncestorPIDBinding(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterTokenWithOptions(socketPath, "ancestor-secret", TokenOptions{
		TTL:             2 * time.Second,
		MaxUses:         2,
		BindAncestorPID: os.Getppid(),
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions: %v", err)
	}
	defer cleanup()

	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if secret != "ancestor-secret" {
		t.Fatalf("unexpected secret: %q", secret)
	}

	badToken, badCleanup, err := RegisterTokenWithOptions(socketPath, "bad-ancestor-secret", TokenOptions{
		TTL:             2 * time.Second,
		MaxUses:         1,
		BindAncestorPID: os.Getpid() + 1000000,
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions (bad ancestor): %v", err)
	}
	defer badCleanup()

	_, err = ResolveToken(socketPath, badToken)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected ancestor-bound token mismatch error, got %v", err)
	}
}

func TestTokenLifecycleWithExecutableBinding(t *testing.T) {
	t.Parallel()

	executablePath, err := ProcessExecutable(os.Getpid())
	if err != nil {
		t.Skipf("ProcessExecutable unavailable: %v", err)
	}

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterTokenWithOptions(socketPath, "exe-secret", TokenOptions{
		TTL:            2 * time.Second,
		MaxUses:        2,
		BindExecutable: executablePath,
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions: %v", err)
	}
	defer cleanup()

	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if secret != "exe-secret" {
		t.Fatalf("unexpected secret: %q", secret)
	}

	badToken, badCleanup, err := RegisterTokenWithOptions(socketPath, "bad-exe-secret", TokenOptions{
		TTL:            2 * time.Second,
		MaxUses:        1,
		BindExecutable: "nonexistent-helper-binary",
	})
	if err != nil {
		t.Fatalf("RegisterTokenWithOptions (bad executable): %v", err)
	}
	defer badCleanup()

	_, err = ResolveToken(socketPath, badToken)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected executable-bound token mismatch error, got %v", err)
	}
}

func TestProcessInfoCurrentPID(t *testing.T) {
	t.Parallel()

	parentPID, err := ProcessParentPID(os.Getpid())
	if err != nil {
		t.Skipf("ProcessParentPID unavailable: %v", err)
	}
	if parentPID != os.Getppid() {
		t.Fatalf("expected parent pid %d, got %d", os.Getppid(), parentPID)
	}

	hasAncestor, err := ProcessHasAncestor(os.Getpid(), os.Getppid())
	if err != nil {
		t.Skipf("ProcessHasAncestor unavailable: %v", err)
	}
	if !hasAncestor {
		t.Fatalf("expected current process to have parent as ancestor")
	}
}

func TestRegisterTokenWithOptionsValidation(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)

	_, _, err := RegisterTokenWithOptions(socketPath, "secret", TokenOptions{
		BindProcessStartTime: 123,
	})
	if err == nil || !strings.Contains(err.Error(), "bind_pid is required") {
		t.Fatalf("expected bind_pid validation error, got %v", err)
	}

	_, _, err = RegisterTokenWithOptions(socketPath, "secret", TokenOptions{
		BindParentPID:   10,
		BindAncestorPID: 11,
	})
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected bind parent/ancestor conflict error, got %v", err)
	}
}

func TestNewPIDBoundTokenOptions(t *testing.T) {
	t.Parallel()

	opts, err := NewPIDBoundTokenOptions(os.Getpid(), 5*time.Second, 3)
	if err != nil {
		t.Fatalf("NewPIDBoundTokenOptions: %v", err)
	}
	if opts.BindPID != os.Getpid() {
		t.Fatalf("expected BindPID %d, got %d", os.Getpid(), opts.BindPID)
	}
	if opts.BindProcessStartTime <= 0 {
		t.Fatalf("expected positive BindProcessStartTime, got %d", opts.BindProcessStartTime)
	}
}

func TestNewShortLivedSingleUseTokenOptions(t *testing.T) {
	t.Parallel()

	opts := NewShortLivedSingleUseTokenOptions()
	if opts.MaxUses != 1 {
		t.Fatalf("expected MaxUses 1, got %d", opts.MaxUses)
	}
	if opts.TTL <= 0 {
		t.Fatalf("expected positive TTL, got %v", opts.TTL)
	}
}

func TestNewParentPIDBoundTokenOptions(t *testing.T) {
	t.Parallel()

	opts := NewParentPIDBoundTokenOptions(1234, 30*time.Second, 2)
	if opts.BindParentPID != 1234 {
		t.Fatalf("expected BindParentPID 1234, got %d", opts.BindParentPID)
	}
	if opts.MaxUses != 2 {
		t.Fatalf("expected MaxUses 2, got %d", opts.MaxUses)
	}
}

func TestNewAncestorPIDBoundTokenOptions(t *testing.T) {
	t.Parallel()

	opts := NewAncestorPIDBoundTokenOptions(5678, 30*time.Second, 2)
	if opts.BindAncestorPID != 5678 {
		t.Fatalf("expected BindAncestorPID 5678, got %d", opts.BindAncestorPID)
	}
	if opts.MaxUses != 2 {
		t.Fatalf("expected MaxUses 2, got %d", opts.MaxUses)
	}
}

func TestNewExecutableBoundTokenOptions(t *testing.T) {
	t.Parallel()

	opts := NewExecutableBoundTokenOptions("askpass-helper", 20*time.Second, 1)
	if opts.BindExecutable != "askpass-helper" {
		t.Fatalf("expected BindExecutable askpass-helper, got %q", opts.BindExecutable)
	}
	if opts.MaxUses != 1 {
		t.Fatalf("expected MaxUses 1, got %d", opts.MaxUses)
	}
}

func TestTokenExpiration(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterToken(socketPath, "temp-secret", 1*time.Second, 10)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}
	defer cleanup()

	// verify it works before expiry
	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken before expiry: %v", err)
	}
	if secret != "temp-secret" {
		t.Fatalf("unexpected secret: %q", secret)
	}

	time.Sleep(1500 * time.Millisecond)

	_, err = ResolveToken(socketPath, token)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected token expiry error, got %v", err)
	}
}

func TestTokenClearup(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	token, cleanup, err := RegisterToken(socketPath, "my-pass", 10*time.Second, 5)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}

	// explicit cleanup should invalidate the token
	cleanup()

	_, err = ResolveToken(socketPath, token)
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected token cleared error, got %v", err)
	}
}

func TestPingNotRunning(t *testing.T) {
	t.Parallel()

	err := Ping("/tmp/shush-nonexistent-" + fmt.Sprintf("%d", time.Now().UnixNano()) + ".sock")
	if err == nil {
		t.Fatalf("expected ping to fail on non-existent socket")
	}
}

func TestStopNotRunning(t *testing.T) {
	t.Parallel()

	err := Stop("/tmp/shush-nonexistent-" + fmt.Sprintf("%d", time.Now().UnixNano()) + ".sock")
	if err == nil {
		t.Fatalf("expected stop to fail on non-existent socket")
	}
}

func TestClientDisabled(t *testing.T) {
	t.Parallel()

	client := NewClient("", "key", time.Minute)

	if client.IsEnabled() {
		t.Fatalf("expected client to be disabled")
	}

	got, ok, err := client.Get()
	if err != nil || ok || got != nil {
		t.Fatalf("expected no-op Get on disabled client")
	}

	if err := client.Set([]byte("secret")); err != nil {
		t.Fatalf("expected no-op Set on disabled client: %v", err)
	}

	if err := client.Clear(); err != nil {
		t.Fatalf("expected no-op Clear on disabled client: %v", err)
	}
}

func TestClientSetEmptySecret(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := NewClient(socketPath, "key", time.Minute)

	if err := client.Set([]byte{}); err != nil {
		t.Fatalf("expected no-op Set with empty secret: %v", err)
	}
	if err := client.Set(nil); err != nil {
		t.Fatalf("expected no-op Set with nil secret: %v", err)
	}
}

func TestClientDefaultTTL(t *testing.T) {
	t.Parallel()

	client := NewClient("/tmp/test.sock", "key", 0)
	if client.TTL != DefaultTTL {
		t.Fatalf("expected default TTL %v, got %v", DefaultTTL, client.TTL)
	}

	client2 := NewClient("/tmp/test.sock", "key", -5*time.Second)
	if client2.TTL != DefaultTTL {
		t.Fatalf("expected default TTL for negative value, got %v", client2.TTL)
	}
}

func TestClientResolvedOptionsDefaults(t *testing.T) {
	t.Parallel()

	client := &Client{}
	opts := client.resolvedOptions()
	if opts.DialTimeout != DefaultDialTimeout {
		t.Fatalf("expected default dial timeout %v, got %v", DefaultDialTimeout, opts.DialTimeout)
	}
	if opts.RequestTimeout != DefaultReqTimeout {
		t.Fatalf("expected default request timeout %v, got %v", DefaultReqTimeout, opts.RequestTimeout)
	}
	if opts.StartupTimeout != DefaultStartupTimeout {
		t.Fatalf("expected default startup timeout %v, got %v", DefaultStartupTimeout, opts.StartupTimeout)
	}
	if opts.StartupProbeInterval != DefaultStartupProbeInterval {
		t.Fatalf("expected default startup probe interval %v, got %v", DefaultStartupProbeInterval, opts.StartupProbeInterval)
	}
}

func TestClientResolvedOptionsCustom(t *testing.T) {
	t.Parallel()

	client := &Client{
		Options: ClientOptions{
			DialTimeout:          600 * time.Millisecond,
			RequestTimeout:       4 * time.Second,
			StartupTimeout:       3 * time.Second,
			StartupProbeInterval: 40 * time.Millisecond,
		},
	}
	opts := client.resolvedOptions()
	if opts.DialTimeout != 600*time.Millisecond {
		t.Fatalf("unexpected dial timeout: %v", opts.DialTimeout)
	}
	if opts.RequestTimeout != 4*time.Second {
		t.Fatalf("unexpected request timeout: %v", opts.RequestTimeout)
	}
	if opts.StartupTimeout != 3*time.Second {
		t.Fatalf("unexpected startup timeout: %v", opts.StartupTimeout)
	}
	if opts.StartupProbeInterval != 40*time.Millisecond {
		t.Fatalf("unexpected startup probe interval: %v", opts.StartupProbeInterval)
	}
}

func TestNewClientWithOptions(t *testing.T) {
	t.Parallel()

	options := ClientOptions{
		DialTimeout:          500 * time.Millisecond,
		RequestTimeout:       5 * time.Second,
		StartupTimeout:       2 * time.Second,
		StartupProbeInterval: 30 * time.Millisecond,
	}
	client := NewClientWithOptions("/tmp/test.sock", "key", time.Minute, options)
	if client.Options.DialTimeout != options.DialTimeout {
		t.Fatalf("expected dial timeout %v, got %v", options.DialTimeout, client.Options.DialTimeout)
	}
	if client.Options.RequestTimeout != options.RequestTimeout {
		t.Fatalf("expected request timeout %v, got %v", options.RequestTimeout, client.Options.RequestTimeout)
	}
}

func TestStartProcessWithOptionsStartupTimeout(t *testing.T) {
	t.Parallel()

	socketPath := fmt.Sprintf("/tmp/shush-timeout-%d.sock", time.Now().UnixNano())
	t.Cleanup(func() { _ = os.Remove(socketPath) })

	start := time.Now()
	err := StartProcessWithOptions(socketPath, []string{"sh", "-c", "exit 0"}, ClientOptions{
		DialTimeout:          10 * time.Millisecond,
		RequestTimeout:       20 * time.Millisecond,
		StartupTimeout:       120 * time.Millisecond,
		StartupProbeInterval: 20 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("expected startup timeout error")
	}
	elapsed := time.Since(start)
	if elapsed > 900*time.Millisecond {
		t.Fatalf("expected custom startup timeout to fail quickly, elapsed=%v", elapsed)
	}
}

func TestResolveSocketPathPrefersFlag(t *testing.T) {
	t.Setenv("SHUSH_SOCKET", "/tmp/from-env.sock")
	got := ResolveSocketPath([]string{"status", "--socket", "/tmp/from-flag.sock"})
	if got != "/tmp/from-flag.sock" {
		t.Fatalf("expected socket from flag, got %q", got)
	}
}

func TestResolveSocketPathFlagEqualsForm(t *testing.T) {
	t.Setenv("SHUSH_SOCKET", "/tmp/from-env.sock")
	got := ResolveSocketPath([]string{"status", "--socket=/tmp/from-flag-eq.sock"})
	if got != "/tmp/from-flag-eq.sock" {
		t.Fatalf("expected socket from --socket=, got %q", got)
	}
}

func TestResolveSocketPathUsesEnv(t *testing.T) {
	t.Setenv("SHUSH_SOCKET", "/tmp/from-env.sock")
	got := ResolveSocketPath([]string{"status"})
	if got != "/tmp/from-env.sock" {
		t.Fatalf("expected socket from env, got %q", got)
	}
}

func TestResolveSocketPathUsesDefault(t *testing.T) {
	t.Setenv("SHUSH_SOCKET", "")
	got := ResolveSocketPath(nil)
	if got != DefaultSocketPath() {
		t.Fatalf("expected default socket path %q, got %q", DefaultSocketPath(), got)
	}
}

func TestResolveSocketPathWithOptionsPrefersFlag(t *testing.T) {
	t.Setenv("ONESSH_SOCKET", "/tmp/from-onessh-env.sock")
	got := ResolveSocketPathWithOptions([]string{"status", "--socket", "/tmp/from-flag.sock"}, SocketPathResolveOptions{
		EnvKeys:     []string{"ONESSH_SOCKET", "SHUSH_SOCKET"},
		DefaultPath: "/tmp/custom-default.sock",
	})
	if got != "/tmp/from-flag.sock" {
		t.Fatalf("expected socket from flag, got %q", got)
	}
}

func TestResolveSocketPathWithOptionsUsesCustomEnvPriority(t *testing.T) {
	t.Setenv("ONESSH_SOCKET", "/tmp/from-onessh-env.sock")
	t.Setenv("SHUSH_SOCKET", "/tmp/from-shush-env.sock")
	got := ResolveSocketPathWithOptions(nil, SocketPathResolveOptions{
		EnvKeys: []string{"ONESSH_SOCKET", "SHUSH_SOCKET"},
	})
	if got != "/tmp/from-onessh-env.sock" {
		t.Fatalf("expected socket from first configured env key, got %q", got)
	}
}

func TestResolveSocketPathWithOptionsUsesCustomDefaultPath(t *testing.T) {
	t.Setenv("ONESSH_SOCKET", "")
	t.Setenv("SHUSH_SOCKET", "")
	got := ResolveSocketPathWithOptions(nil, SocketPathResolveOptions{
		EnvKeys:     []string{"ONESSH_SOCKET", "SHUSH_SOCKET"},
		DefaultPath: "/tmp/custom-default.sock",
	})
	if got != "/tmp/custom-default.sock" {
		t.Fatalf("expected custom default socket path, got %q", got)
	}
}

func TestGetOnDeadSocket(t *testing.T) {
	t.Parallel()

	client := NewClient("/tmp/shush-dead-"+fmt.Sprintf("%d", time.Now().UnixNano())+".sock", "key", time.Minute)
	got, ok, err := client.Get()
	if err != nil || ok || got != nil {
		t.Fatalf("expected silent failure on dead socket, got err=%v ok=%v", err, ok)
	}
}

func TestClearOnDeadSocket(t *testing.T) {
	t.Parallel()

	client := NewClient("/tmp/shush-dead-"+fmt.Sprintf("%d", time.Now().UnixNano())+".sock", "key", time.Minute)
	if err := client.Clear(); err != nil {
		t.Fatalf("expected silent failure on dead socket: %v", err)
	}
}

func TestServeEmptyPath(t *testing.T) {
	t.Parallel()

	err := Serve("", nil)
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty path error, got %v", err)
	}
}

func TestServeAlreadyRunning(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)

	err := Serve(socketPath, nil)
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("expected already running error, got %v", err)
	}
}

func TestServeStaleSocketCleanup(t *testing.T) {
	t.Parallel()

	socketPath := fmt.Sprintf("/tmp/shush-stale-%d.sock", time.Now().UnixNano())
	t.Cleanup(func() { os.Remove(socketPath) })

	// Start an agent, stop it, but leave the socket file behind
	errCh1 := make(chan error, 1)
	go func() {
		errCh1 <- Serve(socketPath, io.Discard)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := Ping(socketPath); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = Stop(socketPath)
	<-errCh1

	// The socket file may or may not exist depending on OS cleanup.
	// Re-create a stale socket file if needed.
	if _, err := os.Stat(socketPath); os.IsNotExist(err) {
		// create a stale socket file manually using syscall
		ln, listenErr := net.Listen("unix", socketPath)
		if listenErr != nil {
			t.Fatalf("create stale socket: %v", listenErr)
		}
		// close listener but keep the file (don't remove)
		ln.Close()
	}

	// Now Serve should detect the stale socket and replace it
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- Serve(socketPath, io.Discard)
	}()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := Ping(socketPath); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := Ping(socketPath); err != nil {
		t.Fatalf("agent should be running after stale socket cleanup: %v", err)
	}

	_ = Stop(socketPath)
	<-errCh2
}

func TestClearAllEntries(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	clientA := NewClient(socketPath, "key-a", time.Minute)
	clientB := NewClient(socketPath, "key-b", time.Minute)

	if err := clientA.Set([]byte("secret-a")); err != nil {
		t.Fatalf("clientA.Set: %v", err)
	}
	if err := clientB.Set([]byte("secret-b")); err != nil {
		t.Fatalf("clientB.Set: %v", err)
	}

	// clear with empty key should clear all
	clearAll := &Client{SocketPath: socketPath}
	_, err := clearAll.do(request{Action: actionClear})
	if err != nil {
		t.Fatalf("clear all: %v", err)
	}

	got, ok, _ := clientA.Get()
	if ok || len(got) != 0 {
		t.Fatalf("expected key-a to be cleared")
	}
	got, ok, _ = clientB.Get()
	if ok || len(got) != 0 {
		t.Fatalf("expected key-b to be cleared")
	}
}

func TestClearAllTokens(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)

	token1, _, err := RegisterToken(socketPath, "sec1", 10*time.Second, 5)
	if err != nil {
		t.Fatalf("RegisterToken 1: %v", err)
	}
	token2, _, err := RegisterToken(socketPath, "sec2", 10*time.Second, 5)
	if err != nil {
		t.Fatalf("RegisterToken 2: %v", err)
	}

	// clear all tokens
	client := &Client{SocketPath: socketPath}
	_, err = client.do(request{Action: actionClearToken})
	if err != nil {
		t.Fatalf("clear all tokens: %v", err)
	}

	_, err = ResolveToken(socketPath, token1)
	if err == nil {
		t.Fatalf("expected token1 to be cleared")
	}
	_, err = ResolveToken(socketPath, token2)
	if err == nil {
		t.Fatalf("expected token2 to be cleared")
	}
}

func TestUnsupportedAction(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := &Client{SocketPath: socketPath}
	_, err := client.do(request{Action: "bogus"})
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected unsupported action error, got %v", err)
	}
}

func TestRegisterTokenEmptySecret(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	_, _, err := RegisterToken(socketPath, "", 10*time.Second, 2)
	if err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("expected empty secret error, got %v", err)
	}
}

func TestResolveTokenNotFound(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	_, err := ResolveToken(socketPath, "nonexistent-token")
	if err == nil || !strings.Contains(err.Error(), "not found or expired") {
		t.Fatalf("expected not found error, got %v", err)
	}
}

func TestWipe(t *testing.T) {
	t.Parallel()

	data := []byte("sensitive-data")
	Wipe(data)
	for i, b := range data {
		if b != 0 {
			t.Fatalf("byte %d not wiped: %d", i, b)
		}
	}

	// wipe nil/empty should not panic
	Wipe(nil)
	Wipe([]byte{})
}

func TestSetValidation(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := &Client{SocketPath: socketPath}

	// set with empty key
	_, err := client.do(request{
		Action:    actionSet,
		Key:       "",
		SecretB64: "dGVzdA==",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
	})
	if err == nil || !strings.Contains(err.Error(), "key is required") {
		t.Fatalf("expected key required error, got %v", err)
	}

	// set with expired time
	_, err = client.do(request{
		Action:    actionSet,
		Key:       "test",
		SecretB64: "dGVzdA==",
		ExpiresAt: time.Now().Add(-time.Minute).Unix(),
	})
	if err == nil || !strings.Contains(err.Error(), "expires_at") {
		t.Fatalf("expected expires_at error, got %v", err)
	}

	// set with invalid base64
	_, err = client.do(request{
		Action:    actionSet,
		Key:       "test",
		SecretB64: "!!!invalid!!!",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
	})
	if err == nil || !strings.Contains(err.Error(), "invalid secret_b64") {
		t.Fatalf("expected invalid secret error, got %v", err)
	}
}

func TestSetTokenValidation(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := &Client{SocketPath: socketPath}

	// empty token
	_, err := client.do(request{
		Action:    actionSetToken,
		Token:     "",
		SecretB64: "dGVzdA==",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
		MaxUses:   1,
	})
	if err == nil || !strings.Contains(err.Error(), "token is required") {
		t.Fatalf("expected token required error, got %v", err)
	}

	// expired
	_, err = client.do(request{
		Action:    actionSetToken,
		Token:     "tok",
		SecretB64: "dGVzdA==",
		ExpiresAt: time.Now().Add(-time.Minute).Unix(),
		MaxUses:   1,
	})
	if err == nil || !strings.Contains(err.Error(), "expires_at") {
		t.Fatalf("expected expires_at error, got %v", err)
	}

	// zero max uses
	_, err = client.do(request{
		Action:    actionSetToken,
		Token:     "tok",
		SecretB64: "dGVzdA==",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
		MaxUses:   0,
	})
	if err == nil || !strings.Contains(err.Error(), "max_uses") {
		t.Fatalf("expected max_uses error, got %v", err)
	}

	// invalid base64
	_, err = client.do(request{
		Action:    actionSetToken,
		Token:     "tok",
		SecretB64: "!!!",
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
		MaxUses:   1,
	})
	if err == nil || !strings.Contains(err.Error(), "invalid secret_b64") {
		t.Fatalf("expected invalid secret error, got %v", err)
	}

	// conflicting parent/ancestor
	_, err = client.do(request{
		Action:          actionSetToken,
		Token:           "tok",
		SecretB64:       "dGVzdA==",
		ExpiresAt:       time.Now().Add(time.Minute).Unix(),
		MaxUses:         1,
		BindParentPID:   1,
		BindAncestorPID: 2,
	})
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected parent/ancestor conflict error, got %v", err)
	}
}

func TestGetTokenEmptyToken(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := &Client{SocketPath: socketPath}
	_, err := client.do(request{Action: actionGetToken, Token: ""})
	if err == nil || !strings.Contains(err.Error(), "token is required") {
		t.Fatalf("expected token required error, got %v", err)
	}
}

func TestGetEmptyKey(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := &Client{SocketPath: socketPath}
	_, err := client.do(request{Action: actionGet, Key: ""})
	if err == nil || !strings.Contains(err.Error(), "key is required") {
		t.Fatalf("expected key required error, got %v", err)
	}
}

func TestOverwriteExistingEntry(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := NewClient(socketPath, "overwrite-key", time.Minute)

	if err := client.Set([]byte("first")); err != nil {
		t.Fatalf("Set first: %v", err)
	}
	if err := client.Set([]byte("second")); err != nil {
		t.Fatalf("Set second: %v", err)
	}

	got, ok, err := client.Get()
	if err != nil || !ok {
		t.Fatalf("Get: err=%v ok=%v", err, ok)
	}
	if string(got) != "second" {
		t.Fatalf("expected 'second', got %q", string(got))
	}
}

func TestOverwriteExistingToken(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)
	client := &Client{SocketPath: socketPath}

	token := "fixed-token"
	_, err := client.do(request{
		Action:    actionSetToken,
		Token:     token,
		SecretB64: "Zmlyc3Q=", // "first"
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
		MaxUses:   5,
	})
	if err != nil {
		t.Fatalf("set token first: %v", err)
	}

	_, err = client.do(request{
		Action:    actionSetToken,
		Token:     token,
		SecretB64: "c2Vjb25k", // "second"
		ExpiresAt: time.Now().Add(time.Minute).Unix(),
		MaxUses:   5,
	})
	if err != nil {
		t.Fatalf("set token second: %v", err)
	}

	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if secret != "second" {
		t.Fatalf("expected 'second', got %q", secret)
	}
}

func TestServeNonSocketFileExists(t *testing.T) {
	t.Parallel()

	tmpFile := fmt.Sprintf("/tmp/shush-notsock-%d", time.Now().UnixNano())
	if err := os.WriteFile(tmpFile, []byte("not a socket"), 0o600); err != nil {
		t.Fatalf("create file: %v", err)
	}
	t.Cleanup(func() { os.Remove(tmpFile) })

	err := Serve(tmpFile, nil)
	if err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("expected not-a-socket error, got %v", err)
	}
}

func TestStopClearsAllState(t *testing.T) {
	t.Parallel()

	socketPath := fmt.Sprintf("/tmp/shush-stop-%d.sock", time.Now().UnixNano())
	t.Cleanup(func() { os.Remove(socketPath) })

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

	client := NewClient(socketPath, "stop-key", time.Minute)
	if err := client.Set([]byte("will-be-gone")); err != nil {
		t.Fatalf("Set: %v", err)
	}

	if err := Stop(socketPath); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("agent exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("agent did not exit after stop")
	}

	if err := Ping(socketPath); err == nil {
		t.Fatalf("expected ping to fail after stop")
	}
}

func TestRegisterTokenDefaultTTLAndMaxUses(t *testing.T) {
	t.Parallel()

	socketPath := startTestAgent(t)

	// ttl <= 0 and maxUses <= 0 should use defaults
	token, cleanup, err := RegisterToken(socketPath, "default-params", 0, 0)
	if err != nil {
		t.Fatalf("RegisterToken: %v", err)
	}
	defer cleanup()

	secret, err := ResolveToken(socketPath, token)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if secret != "default-params" {
		t.Fatalf("unexpected secret: %q", secret)
	}
}
