package shush

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type leanOracle struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Scanner
}

func startLeanOracle(t *testing.T) *leanOracle {
	t.Helper()
	bin := strings.TrimSpace(os.Getenv("SHUSH_LEAN_ORACLE"))
	if bin == "" {
		bin = filepath.Join("formal", "lean", ".lake", "build", "bin", "shush-oracle")
	}
	if _, err := os.Stat(bin); err != nil {
		if os.Getenv("SHUSH_STRICT_CONFORMANCE") == "1" {
			t.Fatalf("SHUSH_STRICT_CONFORMANCE=1 but Lean oracle binary not found at %s: %v", bin, err)
		}
		t.Skipf("Lean oracle binary not built at %s (run 'cd formal/lean && lake build' to enable conformance tests)", bin)
	}

	cmd := exec.Command(bin)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("oracle stdin pipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("oracle stdout pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start Lean oracle %s: %v", bin, err)
	}

	scanner := bufio.NewScanner(stdoutPipe)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	o := &leanOracle{cmd: cmd, stdin: stdin, stdout: scanner}
	t.Cleanup(func() {
		_, _ = io.WriteString(o.stdin, "QUIT\n")
		_ = o.stdin.Close()
		_ = o.cmd.Wait()
	})
	return o
}

func (o *leanOracle) call(t *testing.T, fields ...string) []string {
	t.Helper()
	line := strings.Join(fields, "\t") + "\n"
	if _, err := io.WriteString(o.stdin, line); err != nil {
		t.Fatalf("write to Lean oracle: %v", err)
	}
	if !o.stdout.Scan() {
		t.Fatalf("Lean oracle closed stdout unexpectedly (err=%v)", o.stdout.Err())
	}
	parts := strings.Split(o.stdout.Text(), "\t")
	if len(parts) == 0 || parts[0] != "OK" {
		t.Fatalf("Lean oracle error for %q: %q", strings.Join(fields, "\t"), o.stdout.Text())
	}
	return parts[1:]
}

func TestFormalConformanceWipe(t *testing.T) {
	oracle := startLeanOracle(t)
	rng := rand.New(rand.NewSource(42))

	lengths := []int{0, 1, 2, 7, 16, 32, 64, 128, 256}
	for _, n := range lengths {
		buf := make([]byte, n)
		rng.Read(buf)
		hexIn := hex.EncodeToString(buf)

		Wipe(buf)
		resp := oracle.call(t, "WIPE", hexIn)
		if len(resp) != 1 {
			t.Fatalf("unexpected WIPE response: %v", resp)
		}
		leanOut, err := hex.DecodeString(resp[0])
		if err != nil {
			t.Fatalf("decode Lean wipe hex: %v", err)
		}
		if !bytes.Equal(buf, leanOut) {
			t.Fatalf("Wipe drift for len=%d: Go=%x Lean=%x", n, buf, leanOut)
		}
	}
}

func TestFormalConformanceAuth(t *testing.T) {
	oracle := startLeanOracle(t)

	serverCaps := []string{"", "secret-cap", "  spaced-cap  "}
	reqCaps := []string{"", "   ", "secret-cap", "spaced-cap", "  secret-cap  ", "wrong-cap"}

	for _, sc := range serverCaps {
		state := newTestAgentState(sc)
		trimmedServerCap := strings.TrimSpace(sc)
		reqFlag := "0"
		if trimmedServerCap != "" {
			reqFlag = "1"
		}
		for _, rc := range reqCaps {
			goErr := state.authorizeCapability(rc)
			goClass := "ok"
			if errors.Is(goErr, ErrCapabilityRequired) {
				goClass = "capability_required"
			} else if errors.Is(goErr, ErrCapabilityInvalid) {
				goClass = "capability_invalid"
			} else if goErr != nil {
				t.Fatalf("unexpected Go auth error: %v", goErr)
			}

			resp := oracle.call(t, "AUTH", "1000", reqFlag, trimmedServerCap, "1000", strings.TrimSpace(rc))
			if len(resp) != 1 || resp[0] != goClass {
				t.Fatalf("Auth drift for serverCap=%q reqCap=%q: Go=%q Lean=%v", sc, rc, goClass, resp)
			}
		}
	}
}

func TestFormalConformanceConfig(t *testing.T) {
	oracle := startLeanOracle(t)

	capCases := [][2]string{
		{"", ""},
		{"", "env-cap"},
		{"flag-cap", ""},
		{"flag-cap", "env-cap"},
	}
	for _, tc := range capCases {
		flagCap, envCap := tc[0], tc[1]
		t.Setenv(EnvCapability, envCap)
		var args []string
		if flagCap != "" {
			args = []string{"--cap", flagCap}
		}
		goVal := ResolveCapability(args)
		resp := oracle.call(t, "RESOLVE_CAP", flagCap, envCap)
		if len(resp) != 1 || resp[0] != goVal {
			t.Fatalf("ResolveCapability drift for flag=%q env=%q: Go=%q Lean=%v", flagCap, envCap, goVal, resp)
		}
	}

	envCases := [][]string{
		{},
		{"PATH=/usr/bin", "HOME=/home/u"},
		{EnvCapability + "=old1", "PATH=/usr/bin", EnvCapability + "=old2"},
		{"A=1", EnvCapability + "=x", "B=2", EnvCapability + "=y", EnvCapability + "=z"},
	}
	for _, env := range envCases {
		goOut := withCapabilityEnv(env, "new-cap")
		resp := oracle.call(t, "WITH_CAP_ENV", "new-cap", strings.Join(env, ";"))
		if len(resp) != 1 || resp[0] != strings.Join(goOut, ";") {
			t.Fatalf("withCapabilityEnv drift for env=%v: Go=%q Lean=%v", env, strings.Join(goOut, ";"), resp)
		}
	}
}

func TestFormalConformanceCacheDifferential(t *testing.T) {
	oracle := startLeanOracle(t)
	oracle.call(t, "RESET")

	state := newTestAgentState("")
	rng := rand.New(rand.NewSource(20261231))
	keys := []string{"", "a/1", "a/2", "b/1", "c"}
	prefixes := []string{"a/", "b/", "z/"}

	const steps = 300
	for step := 0; step < steps; step++ {
		now := time.Now().Unix()
		op := rng.Intn(5)
		k := keys[rng.Intn(len(keys))]

		switch op {
		case 0: // set
			var sec []byte
			if rng.Intn(8) != 0 {
				sec = make([]byte, 1+rng.Intn(16))
				rng.Read(sec)
			}
			var exp int64
			switch rng.Intn(4) {
			case 0:
				exp = now - 5
			case 1:
				exp = now
			default:
				exp = now + 600
			}

			goResp := state.apply(request{
				Action:    actionSet,
				Key:       k,
				SecretB64: base64.StdEncoding.EncodeToString(sec),
				ExpiresAt: exp,
			})
			leanResp := oracle.call(t, "CACHE_SET", k, hex.EncodeToString(sec), strconv.FormatInt(exp, 10), strconv.FormatInt(now, 10))
			leanOK := leanResp[0] == "1"
			if goResp.OK != leanOK {
				t.Fatalf("step %d CACHE_SET drift (k=%q len=%d exp=%d now=%d): Go.OK=%v Lean.OK=%v",
					step, k, len(sec), exp, now, goResp.OK, leanOK)
			}

		case 1: // get
			if k == "" {
				k = "a/1"
			}
			goResp := state.apply(request{Action: actionGet, Key: k})
			leanResp := oracle.call(t, "CACHE_GET", k, strconv.FormatInt(now, 10))
			leanFound := leanResp[0] == "1"
			if !goResp.OK || goResp.Found != leanFound {
				t.Fatalf("step %d CACHE_GET drift (k=%q): Go=(ok=%v found=%v) Lean=(found=%v)",
					step, k, goResp.OK, goResp.Found, leanFound)
			}
			if goResp.Found {
				goBytes, err := base64.StdEncoding.DecodeString(goResp.SecretB64)
				if err != nil {
					t.Fatalf("decode Go secret: %v", err)
				}
				leanBytes, err := hex.DecodeString(leanResp[1])
				if err != nil {
					t.Fatalf("decode Lean secret: %v", err)
				}
				if !bytes.Equal(goBytes, leanBytes) {
					t.Fatalf("step %d CACHE_GET payload drift (k=%q): Go=%x Lean=%x", step, k, goBytes, leanBytes)
				}
			}

		case 2: // clear key
			if k == "" {
				k = "a/1"
			}
			goResp := state.apply(request{Action: actionClear, Key: k})
			oracle.call(t, "CACHE_CLEAR_KEY", k)
			if !goResp.OK {
				t.Fatalf("step %d CACHE_CLEAR_KEY failed in Go: %+v", step, goResp)
			}

		case 3: // clear prefix
			p := prefixes[rng.Intn(len(prefixes))]
			goResp := state.apply(request{Action: actionClear, KeyPrefix: p})
			oracle.call(t, "CACHE_CLEAR_PREFIX", p)
			if !goResp.OK {
				t.Fatalf("step %d CACHE_CLEAR_PREFIX failed in Go: %+v", step, goResp)
			}

		case 4: // clear all
			goResp := state.apply(request{Action: actionClear})
			oracle.call(t, "CACHE_CLEAR_ALL")
			if !goResp.OK {
				t.Fatalf("step %d CACHE_CLEAR_ALL failed in Go: %+v", step, goResp)
			}
		}
	}

	// Real wall-clock TTL lazy expiration parity check (1s TTL)
	now := time.Now().Unix()
	exp := now + 1
	sec := []byte("short-lived")
	goSet := state.apply(request{
		Action:    actionSet,
		Key:       "ttl/key",
		SecretB64: base64.StdEncoding.EncodeToString(sec),
		ExpiresAt: exp,
	})
	leanSet := oracle.call(t, "CACHE_SET", "ttl/key", hex.EncodeToString(sec), strconv.FormatInt(exp, 10), strconv.FormatInt(now, 10))
	if !goSet.OK || leanSet[0] != "1" {
		t.Fatalf("TTL seed failed: Go=%+v Lean=%v", goSet, leanSet)
	}
	time.Sleep(1150 * time.Millisecond)
	later := time.Now().Unix()
	goGet := state.apply(request{Action: actionGet, Key: "ttl/key"})
	leanGet := oracle.call(t, "CACHE_GET", "ttl/key", strconv.FormatInt(later, 10))
	if goGet.Found || leanGet[0] != "0" {
		t.Fatalf("TTL expiration drift: Go.Found=%v Lean=%v", goGet.Found, leanGet)
	}
}

func TestFormalConformanceTokenDifferential(t *testing.T) {
	oracle := startLeanOracle(t)
	oracle.call(t, "RESET")

	state := newTestAgentState("")
	rng := rand.New(rand.NewSource(9999))
	toks := []string{"", "t1", "t2", "t3"}

	const steps = 300
	for step := 0; step < steps; step++ {
		now := time.Now().Unix()
		op := rng.Intn(4)
		tok := toks[rng.Intn(len(toks))]

		switch op {
		case 0: // set_token
			var sec []byte
			if rng.Intn(8) != 0 {
				sec = make([]byte, 1+rng.Intn(16))
				rng.Read(sec)
			}
			var exp int64
			switch rng.Intn(4) {
			case 0:
				exp = now - 3
			case 1:
				exp = now
			default:
				exp = now + 600
			}
			maxUses := []int{0, 1, 2, 3, 5}[rng.Intn(5)]

			goResp := state.apply(request{
				Action:    actionSetToken,
				Token:     tok,
				SecretB64: base64.StdEncoding.EncodeToString(sec),
				ExpiresAt: exp,
				MaxUses:   maxUses,
			})
			leanResp := oracle.call(t, "TOKEN_SET", tok, hex.EncodeToString(sec), strconv.FormatInt(exp, 10), strconv.Itoa(maxUses), strconv.FormatInt(now, 10))
			leanOK := leanResp[0] == "1"
			if goResp.OK != leanOK {
				t.Fatalf("step %d TOKEN_SET drift (tok=%q len=%d exp=%d now=%d maxUses=%d): Go.OK=%v Lean.OK=%v",
					step, tok, len(sec), exp, now, maxUses, goResp.OK, leanOK)
			}

		case 1, 2: // get_token
			if tok == "" {
				tok = "t1"
			}
			goResp := state.apply(request{Action: actionGetToken, Token: tok})
			leanResp := oracle.call(t, "TOKEN_GET", tok, strconv.FormatInt(now, 10))
			leanFound := leanResp[0] == "1"
			if !goResp.OK || goResp.Found != leanFound {
				t.Fatalf("step %d TOKEN_GET drift (tok=%q): Go=(ok=%v found=%v) Lean=(found=%v)",
					step, tok, goResp.OK, goResp.Found, leanFound)
			}
			if goResp.Found {
				goBytes, err := base64.StdEncoding.DecodeString(goResp.SecretB64)
				if err != nil {
					t.Fatalf("decode Go token secret: %v", err)
				}
				leanBytes, err := hex.DecodeString(leanResp[1])
				if err != nil {
					t.Fatalf("decode Lean token secret: %v", err)
				}
				if !bytes.Equal(goBytes, leanBytes) {
					t.Fatalf("step %d TOKEN_GET payload drift (tok=%q): Go=%x Lean=%x", step, tok, goBytes, leanBytes)
				}
			}

		case 3: // clear_token
			goResp := state.apply(request{Action: actionClearToken, Token: tok})
			oracle.call(t, "TOKEN_CLEAR", tok)
			if !goResp.OK {
				t.Fatalf("step %d TOKEN_CLEAR failed in Go: %+v", step, goResp)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Go-to-TLA+ Trace Validation Exporter
// ---------------------------------------------------------------------------

type tlaTraceSnapshot struct {
	running         bool
	now             int
	entries         map[string]tlaEntry
	tokens          map[string]tlaToken
	tokenReads      map[string]int
	tokenMaxBudget  map[string]int
	lastAuthOK      bool
	lastAction      string
	lastRespFound   bool
	lastRespExpired bool
}

type tlaEntry struct {
	secret    string
	expiresAt int
}

type tlaToken struct {
	secret    string
	expiresAt int
	remaining int
	maxUses   int
}

func formatTLAEntries(m map[string]tlaEntry) string {
	if len(m) == 0 {
		return "[k \\in {} |-> [secret |-> \"\", expiresAt |-> 0]]"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("(")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(" @@ ")
		}
		e := m[k]
		fmt.Fprintf(&b, "%q :> [secret |-> %q, expiresAt |-> %d]", k, e.secret, e.expiresAt)
	}
	b.WriteString(")")
	return b.String()
}

func formatTLATokens(m map[string]tlaToken) string {
	if len(m) == 0 {
		return "[t \\in {} |-> [secret |-> \"\", expiresAt |-> 0, remaining |-> 0, maxUses |-> 0]]"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("(")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(" @@ ")
		}
		e := m[k]
		fmt.Fprintf(&b, "%q :> [secret |-> %q, expiresAt |-> %d, remaining |-> %d, maxUses |-> %d]",
			k, e.secret, e.expiresAt, e.remaining, e.maxUses)
	}
	b.WriteString(")")
	return b.String()
}

func formatTLAIntMap(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("(")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(" @@ ")
		}
		fmt.Fprintf(&b, "%q :> %d", k, m[k])
	}
	b.WriteString(")")
	return b.String()
}

func tlaBool(v bool) string {
	if v {
		return "TRUE"
	}
	return "FALSE"
}

func snapshotAgentState(
	s *agentState,
	running bool,
	logicalNow int,
	baseUnix int64,
	tokenMax map[string]int,
	tokenReads map[string]int,
	lastAuthOK bool,
	lastAction string,
	lastRespFound bool,
) tlaTraceSnapshot {
	entries := map[string]tlaEntry{}
	for k, e := range s.entries {
		relExp := int(e.expiresAt - baseUnix)
		entries[k] = tlaEntry{secret: string(e.secret), expiresAt: relExp}
	}
	tokens := map[string]tlaToken{}
	for k, te := range s.tokenEntries {
		relExp := int(te.expiresAt - baseUnix)
		tokens[k] = tlaToken{
			secret:    string(te.secret),
			expiresAt: relExp,
			remaining: te.remaining,
			maxUses:   tokenMax[k],
		}
	}
	readsCopy := map[string]int{"t1": tokenReads["t1"]}
	maxCopy := map[string]int{"t1": tokenMax["t1"]}
	return tlaTraceSnapshot{
		running:         running,
		now:             logicalNow,
		entries:         entries,
		tokens:          tokens,
		tokenReads:      readsCopy,
		tokenMaxBudget:  maxCopy,
		lastAuthOK:      lastAuthOK,
		lastAction:      lastAction,
		lastRespFound:   lastRespFound,
		lastRespExpired: false,
	}
}

func renderTLATraceModule(snaps []tlaTraceSnapshot) string {
	var b strings.Builder
	b.WriteString("------------------------ MODULE ShushAgentTraceData ------------------------\n")
	b.WriteString("EXTENDS Naturals, Sequences, TLC\n\n")
	b.WriteString("Trace == <<\n")
	for i, st := range snaps {
		if i > 0 {
			b.WriteString(",\n")
		}
		fmt.Fprintf(&b, "    [\n")
		fmt.Fprintf(&b, "        running         |-> %s,\n", tlaBool(st.running))
		fmt.Fprintf(&b, "        now             |-> %d,\n", st.now)
		fmt.Fprintf(&b, "        entries         |-> %s,\n", formatTLAEntries(st.entries))
		fmt.Fprintf(&b, "        tokens          |-> %s,\n", formatTLATokens(st.tokens))
		fmt.Fprintf(&b, "        tokenReads      |-> %s,\n", formatTLAIntMap(st.tokenReads))
		fmt.Fprintf(&b, "        tokenMaxBudget  |-> %s,\n", formatTLAIntMap(st.tokenMaxBudget))
		fmt.Fprintf(&b, "        lastAuthOK      |-> %s,\n", tlaBool(st.lastAuthOK))
		fmt.Fprintf(&b, "        lastAction      |-> %q,\n", st.lastAction)
		fmt.Fprintf(&b, "        lastRespFound   |-> %s,\n", tlaBool(st.lastRespFound))
		fmt.Fprintf(&b, "        lastRespExpired |-> %s\n", tlaBool(st.lastRespExpired))
		fmt.Fprintf(&b, "    ]")
	}
	b.WriteString("\n>>\n")
	b.WriteString("=============================================================================\n")
	return b.String()
}

func TestExportTLAExecutionTrace(t *testing.T) {
	const validCap = "cap_ok"
	state := newTestAgentState(validCap)
	baseUnix := time.Now().Unix()

	tokenMax := map[string]int{"t1": 0}
	tokenReads := map[string]int{"t1": 0}
	logicalNow := 0
	running := true

	var snaps []tlaTraceSnapshot
	record := func(authOK bool, action string, found bool) {
		snaps = append(snaps, snapshotAgentState(
			state, running, logicalNow, baseUnix, tokenMax, tokenReads, authOK, action, found,
		))
	}

	// Step 1: Init
	record(true, "init", false)

	// Step 2: Reject unauthorized (bad capability)
	if err := state.authorizeCapability("cap_bad"); !errors.Is(err, ErrCapabilityInvalid) {
		t.Fatalf("expected ErrCapabilityInvalid, got %v", err)
	}
	record(false, "reject_unauth", false)

	// Step 3: Reject unauthorized (empty capability)
	if err := state.authorizeCapability(""); !errors.Is(err, ErrCapabilityRequired) {
		t.Fatalf("expected ErrCapabilityRequired, got %v", err)
	}
	record(false, "reject_unauth", false)

	doAuth := func(req request) response {
		req.Capability = validCap
		if err := state.authorizeCapability(req.Capability); err != nil {
			t.Fatalf("valid capability rejected: %v", err)
		}
		return state.apply(req)
	}

	s1B64 := base64.StdEncoding.EncodeToString([]byte("s1"))

	// Step 4: Set a_1 (expires at baseUnix + 2)
	if resp := doAuth(request{Action: actionSet, Key: "a_1", SecretB64: s1B64, ExpiresAt: baseUnix + 2}); !resp.OK {
		t.Fatalf("set a_1 failed: %+v", resp)
	}
	record(true, "set", false)

	// Step 5: Set b_1 (expires at baseUnix + 1, will expire on tick 1)
	if resp := doAuth(request{Action: actionSet, Key: "b_1", SecretB64: s1B64, ExpiresAt: baseUnix + 1}); !resp.OK {
		t.Fatalf("set b_1 failed: %+v", resp)
	}
	record(true, "set", false)

	// Step 6: Set with non-future expiry rejected
	if resp := doAuth(request{Action: actionSet, Key: "a_1", SecretB64: s1B64, ExpiresAt: baseUnix}); resp.OK {
		t.Fatalf("expected expired set to fail")
	}
	record(true, "set_reject_exp", false)

	// Step 7: Get a_1 -> found
	if resp := doAuth(request{Action: actionGet, Key: "a_1"}); !resp.OK || !resp.Found {
		t.Fatalf("get a_1 failed: %+v", resp)
	}
	record(true, "get", true)

	// Step 8: SetToken t1 (maxUses=2, expires at baseUnix + 3)
	if resp := doAuth(request{Action: actionSetToken, Token: "t1", SecretB64: s1B64, ExpiresAt: baseUnix + 3, MaxUses: 2}); !resp.OK {
		t.Fatalf("set_token t1 failed: %+v", resp)
	}
	tokenMax["t1"] = 2
	tokenReads["t1"] = 0
	record(true, "set_token", false)

	// Step 9: GetToken t1 (use 1 of 2 -> found, remaining 1)
	if resp := doAuth(request{Action: actionGetToken, Token: "t1"}); !resp.OK || !resp.Found {
		t.Fatalf("get_token #1 failed: %+v", resp)
	}
	tokenReads["t1"]++
	record(true, "get_token", true)

	// Step 10: GetToken t1 (use 2 of 2 -> found, exhausted & deleted)
	if resp := doAuth(request{Action: actionGetToken, Token: "t1"}); !resp.OK || !resp.Found {
		t.Fatalf("get_token #2 failed: %+v", resp)
	}
	tokenReads["t1"]++
	record(true, "get_token", true)

	// Step 11: GetToken t1 (use 3 -> not found)
	if resp := doAuth(request{Action: actionGetToken, Token: "t1"}); !resp.OK || resp.Found {
		t.Fatalf("get_token #3 should be not found: %+v", resp)
	}
	record(true, "get_token", false)

	// Step 12: Clear prefix "a_" (removes a_1, keeps b_1)
	if resp := doAuth(request{Action: actionClear, KeyPrefix: "a_"}); !resp.OK {
		t.Fatalf("clear prefix failed: %+v", resp)
	}
	record(true, "clear_prefix", false)

	// Step 13: Real wall-clock advances by 1 second (tick 0 -> 1)
	for time.Now().Unix() < baseUnix+1 {
		time.Sleep(25 * time.Millisecond)
	}
	logicalNow = 1
	record(true, "tick", false)

	// Step 14: Get b_1 after expiry -> lazy delete, not found
	if resp := doAuth(request{Action: actionGet, Key: "b_1"}); !resp.OK || resp.Found {
		t.Fatalf("expected b_1 to lazily expire: %+v", resp)
	}
	record(true, "get", false)

	// Step 15: SetToken t1 again, then clear_token
	if resp := doAuth(request{Action: actionSetToken, Token: "t1", SecretB64: s1B64, ExpiresAt: baseUnix + 3, MaxUses: 1}); !resp.OK {
		t.Fatalf("set_token #2 failed: %+v", resp)
	}
	tokenMax["t1"] = 1
	tokenReads["t1"] = 0
	record(true, "set_token", false)

	// Step 16: ClearToken t1
	if resp := doAuth(request{Action: actionClearToken, Token: "t1"}); !resp.OK {
		t.Fatalf("clear_token failed: %+v", resp)
	}
	record(true, "clear_token", false)

	// Step 17: Stop
	if resp := doAuth(request{Action: actionStop}); !resp.OK {
		t.Fatalf("stop failed: %+v", resp)
	}
	running = false
	record(true, "stop", false)

	tlaText := renderTLATraceModule(snaps)
	if outPath := strings.TrimSpace(os.Getenv("SHUSH_TLA_TRACE_OUT")); outPath != "" {
		if err := os.WriteFile(outPath, []byte(tlaText), 0o644); err != nil {
			t.Fatalf("write TLA trace to %s: %v", outPath, err)
		}
		t.Logf("Wrote %d-step Go execution trace to %s", len(snaps), outPath)
	}
}
