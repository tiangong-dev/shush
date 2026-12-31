package main

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tiangong-dev/shush"
)

func captureOutput(t *testing.T, stdinData string, fn func()) (string, string) {
	t.Helper()

	origStdin := os.Stdin
	origStdout := os.Stdout
	origStderr := os.Stderr

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := io.WriteString(inW, stdinData); err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()

	os.Stdin = inR
	os.Stdout = outW
	os.Stderr = errW

	var outBuf, errBuf bytes.Buffer
	outDone := make(chan struct{})
	errDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&outBuf, outR)
		close(outDone)
	}()
	go func() {
		_, _ = io.Copy(&errBuf, errR)
		close(errDone)
	}()

	defer func() {
		os.Stdin = origStdin
		os.Stdout = origStdout
		os.Stderr = origStderr
		_ = inR.Close()
	}()

	fn()

	_ = outW.Close()
	_ = errW.Close()
	<-outDone
	<-errDone
	_ = outR.Close()
	_ = errR.Close()

	return outBuf.String(), errBuf.String()
}

func startInProcessAgent(t *testing.T, capability string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "cli.sock")
	errCh := make(chan error, 1)
	go func() {
		errCh <- shush.ServeWithCapability(sock, io.Discard, capability)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := shush.PingWithCapability(sock, capability); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := shush.PingWithCapability(sock, capability); err != nil {
		t.Fatalf("in-process agent did not start: %v", err)
	}
	t.Cleanup(func() {
		_ = shush.StopWithCapability(sock, capability)
		select {
		case <-errCh:
		case <-time.After(2 * time.Second):
		}
	})
	return sock
}

func TestStripGlobalFlags(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{
			in:   []string{"--socket", "/tmp/a.sock", "mykey", "--ttl", "1m"},
			want: []string{"mykey", "--ttl", "1m"},
		},
		{
			in:   []string{"--socket=/tmp/a.sock", "--cap", "c1", "--capability=c2", "--cap=c3", "--capability", "c4", "k"},
			want: []string{"k"},
		},
		{
			in:   []string{"k", "--secret", "v"},
			want: []string{"k", "--secret", "v"},
		},
	}
	for _, tc := range cases {
		got := stripGlobalFlags(tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("stripGlobalFlags(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestLiftFirstPositional(t *testing.T) {
	key, rest := liftFirstPositional([]string{"mykey", "--ttl", "5m", "--secret", "val"})
	if key != "mykey" || !reflect.DeepEqual(rest, []string{"--ttl", "5m", "--secret", "val"}) {
		t.Fatalf("unexpected liftFirstPositional: key=%q rest=%v", key, rest)
	}

	keyEq, restEq := liftFirstPositional([]string{"--ttl=5m", "mykey", "--secret=val"})
	if keyEq != "mykey" || !reflect.DeepEqual(restEq, []string{"--ttl=5m", "--secret=val"}) {
		t.Fatalf("unexpected liftFirstPositional(=): key=%q rest=%v", keyEq, restEq)
	}

	key2, rest2 := liftFirstPositional([]string{"--ttl=5m", "--secret=val"})
	if key2 != "" || !reflect.DeepEqual(rest2, []string{"--ttl=5m", "--secret=val"}) {
		t.Fatalf("unexpected no-positional result: key=%q rest=%v", key2, rest2)
	}
}

func TestSetupKeyedClient(t *testing.T) {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	ttl := fs.Duration("ttl", time.Minute, "")
	client, key := setupKeyedClient("set", []string{"k1", "--socket", "/tmp/s.sock", "--cap", "c1", "--ttl", "2m"}, fs, 0)
	if key != "k1" || client.SocketPath != "/tmp/s.sock" || client.Capability != "c1" || *ttl != 2*time.Minute {
		t.Fatalf("unexpected client=%+v key=%q ttl=%v", client, key, *ttl)
	}
}

func TestCLIInProcessLifecycle(t *testing.T) {
	sock := startInProcessAgent(t, "cli-cap")

	// version & help via main()
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })

	out, _ := captureOutput(t, "", func() {
		os.Args = []string{"shush", "version"}
		main()
	})
	if strings.TrimSpace(out) != version {
		t.Fatalf("expected version %q, got %q", version, out)
	}

	out, _ = captureOutput(t, "", func() {
		os.Args = []string{"shush", "--help"}
		main()
	})
	if !strings.Contains(out, "Usage:") {
		t.Fatalf("expected usage text, got %q", out)
	}

	// start (idempotent when agent already running)
	_, startErr := captureOutput(t, "", func() {
		os.Args = []string{"shush", "start", "--socket", sock, "--cap", "cli-cap"}
		main()
	})
	if !strings.Contains(startErr, "started") {
		t.Fatalf("expected started message on stderr, got %q", startErr)
	}

	// status / ping
	out, _ = captureOutput(t, "", func() {
		os.Args = []string{"shush", "status", "--socket", sock, "--cap", "cli-cap"}
		main()
	})
	if !strings.Contains(out, "running") {
		t.Fatalf("expected running status, got %q", out)
	}

	// set via stdin
	_, stderr := captureOutput(t, "stdin-secret", func() {
		os.Args = []string{"shush", "set", "k-stdin", "--socket", sock, "--cap", "cli-cap", "--ttl", "1m"}
		main()
	})
	if stderr != "" {
		t.Fatalf("unexpected stderr on stdin set: %q", stderr)
	}

	// get
	out, _ = captureOutput(t, "", func() {
		os.Args = []string{"shush", "get", "k-stdin", "--socket", sock, "--cap", "cli-cap"}
		main()
	})
	if out != "stdin-secret" {
		t.Fatalf("expected stdin-secret, got %q", out)
	}

	// set via --secret prints warning
	_, stderr = captureOutput(t, "", func() {
		os.Args = []string{"shush", "set", "k-flag", "--secret", "flag-secret", "--socket", sock, "--cap", "cli-cap"}
		main()
	})
	if !strings.Contains(strings.ToLower(stderr), "warning") {
		t.Fatalf("expected warning on --secret, got %q", stderr)
	}

	// clear
	_, _ = captureOutput(t, "", func() {
		os.Args = []string{"shush", "clear", "k-flag", "--socket", sock, "--cap", "cli-cap"}
		main()
	})

	// token create + token resolve
	tokOut, _ := captureOutput(t, "tok-payload\n", func() {
		os.Args = []string{"shush", "token", "create", "--socket", sock, "--cap", "cli-cap", "--ttl", "1m", "--max-uses", "2"}
		main()
	})
	tok := strings.TrimSpace(tokOut)
	if tok == "" {
		t.Fatalf("expected non-empty token")
	}

	resolved, _ := captureOutput(t, "", func() {
		os.Args = []string{"shush", "token", "resolve", tok, "--socket", sock, "--cap", "cli-cap"}
		main()
	})
	if resolved != "tok-payload" {
		t.Fatalf("expected tok-payload, got %q", resolved)
	}

	// runServe + runStop in-process
	sock2 := filepath.Join(t.TempDir(), "serve2.sock")
	done := make(chan struct{})
	go func() {
		runServe([]string{"--socket", sock2, "--cap", "s2"})
		close(done)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := shush.PingWithCapability(sock2, "s2"); err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	os.Args = []string{"shush", "stop", "--socket", sock2, "--cap", "s2"}
	main()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("runServe did not exit after stop")
	}
}
