package shush

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path"
	"strings"
	"testing"
	"time"
)

func newTestAgentState(capability string) *agentState {
	capTrim := strings.TrimSpace(capability)
	s := &agentState{
		entries:           map[string]entry{},
		tokenEntries:      map[string]tokenEntry{},
		requireCapability: capTrim != "",
	}
	if s.requireCapability {
		s.capabilityHash = sha256.Sum256([]byte(capTrim))
	}
	return s
}

func assertAllZero(t *testing.T, buf []byte) {
	t.Helper()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("expected wiped slice to be all zeros, byte %d was 0x%02x", i, b)
		}
	}
}

// FuzzAgentStateApply fuzzes raw JSON protocol requests and capability auth
// against agentState.apply, checking authorization, validation, and stop invariants.
func FuzzAgentStateApply(f *testing.F) {
	future := time.Now().Add(10 * time.Minute).Unix()
	validB64 := base64.StdEncoding.EncodeToString([]byte("secret-value"))

	seeds := []struct {
		raw        string
		serverCap  string
		requestCap string
	}{
		{`{"action":"ping"}`, "", ""},
		{`{"action":"set","key":"k1","secret_b64":"` + validB64 + `","expires_at":` + jsonInt(future) + `}`, "cap-secret", "cap-secret"},
		{`{"action":"set","key":"k1","secret_b64":"` + validB64 + `","expires_at":1}`, "cap-secret", "cap-secret"},
		{`{"action":"set","key":"k1","secret_b64":"not-base64!!!","expires_at":` + jsonInt(future) + `}`, "", ""},
		{`{"action":"get","key":"k1"}`, "cap-secret", "wrong-cap"},
		{`{"action":"clear","key":"a","key_prefix":"b"}`, "", ""},
		{`{"action":"clear","key_prefix":"a","key_pattern":"*"}`, "", ""},
		{`{"action":"clear","key_pattern":"[invalid"}`, "", ""},
		{`{"action":"set_token","token":"t1","secret_b64":"` + validB64 + `","expires_at":` + jsonInt(future) + `,"max_uses":2}`, "", ""},
		{`{"action":"set_token","token":"t1","secret_b64":"` + validB64 + `","expires_at":` + jsonInt(future) + `,"max_uses":0}`, "", ""},
		{`{"action":"get_token","token":"t1"}`, "", ""},
		{`{"action":"clear_token","token":""}`, "", ""},
		{`{"action":"stop"}`, "", ""},
		{`{"action":"unknown_action"}`, "", ""},
		{`{invalid json`, "", ""},
	}
	for _, s := range seeds {
		f.Add([]byte(s.raw), s.serverCap, s.requestCap)
	}

	f.Fuzz(func(t *testing.T, raw []byte, serverCap, requestCap string) {
		state := newTestAgentState(serverCap)

		var req request
		if err := json.Unmarshal(raw, &req); err != nil {
			return
		}
		if requestCap != "" {
			req.Capability = requestCap
		}

		// Check capability authorization invariant
		authErr := state.authorizeCapability(req.Capability)
		trimmedServerCap := strings.TrimSpace(serverCap)
		trimmedReqCap := strings.TrimSpace(req.Capability)
		if trimmedServerCap == "" {
			if authErr != nil {
				t.Fatalf("unexpected auth error when capability not required: %v", authErr)
			}
		} else if trimmedReqCap == "" {
			if !errors.Is(authErr, ErrCapabilityRequired) {
				t.Fatalf("expected ErrCapabilityRequired, got %v", authErr)
			}
			return
		} else if trimmedReqCap != trimmedServerCap {
			if !errors.Is(authErr, ErrCapabilityInvalid) {
				t.Fatalf("expected ErrCapabilityInvalid, got %v", authErr)
			}
			return
		} else if authErr != nil {
			t.Fatalf("valid capability rejected: %v", authErr)
		}

		resp := state.apply(req)

		// Post-condition checks
		switch req.Action {
		case actionPing:
			if !resp.OK {
				t.Fatalf("ping must succeed, got %+v", resp)
			}
		case actionStop:
			if !resp.OK {
				t.Fatalf("stop must succeed, got %+v", resp)
			}
			if len(state.entries) != 0 || len(state.tokenEntries) != 0 {
				t.Fatalf("stop left %d entries and %d tokens", len(state.entries), len(state.tokenEntries))
			}
		case actionSet:
			if resp.OK {
				k := strings.TrimSpace(req.Key)
				if k == "" {
					t.Fatalf("set succeeded with empty key")
				}
				e, exists := state.entries[k]
				if !exists || len(e.secret) == 0 {
					t.Fatalf("set succeeded but entry missing or empty for key %q", k)
				}
			}
		case actionSetToken:
			if resp.OK {
				tok := strings.TrimSpace(req.Token)
				if tok == "" || req.MaxUses <= 0 {
					t.Fatalf("set_token succeeded with invalid token=%q max_uses=%d", tok, req.MaxUses)
				}
				te, exists := state.tokenEntries[tok]
				if !exists || te.remaining != req.MaxUses || len(te.secret) == 0 {
					t.Fatalf("set_token postcondition failed: exists=%v te=%+v", exists, te)
				}
			}
		case actionClear:
			k := strings.TrimSpace(req.Key)
			kp := strings.TrimSpace(req.KeyPrefix)
			kpat := strings.TrimSpace(req.KeyPattern)
			if (k != "" && (kp != "" || kpat != "")) || (kp != "" && kpat != "") {
				if resp.OK {
					t.Fatalf("clear accepted mutually exclusive selectors: key=%q prefix=%q pattern=%q", k, kp, kpat)
				}
			}
		}
	})
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// FuzzTokenLifecycle performs stateful differential fuzzing of token registration,
// bounded-use consumption, overwriting, and clearing, verifying strict use bounds and wiping.
func FuzzTokenLifecycle(f *testing.F) {
	f.Add([]byte{0, 1, 1, 1, 2, 0, 3}, "tokA", []byte("s1"), 2)
	f.Add([]byte{0, 0, 1, 1, 1, 1}, "tokB", []byte("s2"), 1)
	f.Add([]byte{0, 2, 1, 3, 1}, "tokC", []byte("secret-bytes"), 5)

	f.Fuzz(func(t *testing.T, ops []byte, tokName string, secret []byte, rawMaxUses int) {
		tok := strings.TrimSpace(tokName)
		if tok == "" {
			tok = "default-token"
		}
		if len(secret) == 0 {
			secret = []byte{0x42}
		}
		maxUses := rawMaxUses % 8
		if maxUses < 0 {
			maxUses = -maxUses
		}
		if maxUses == 0 {
			maxUses = 1
		}

		state := newTestAgentState("")
		future := time.Now().Add(10 * time.Minute).Unix()
		secretB64 := base64.StdEncoding.EncodeToString(secret)

		expectedRemaining := 0
		var expectedSecret []byte
		var liveBuf []byte

		for _, op := range ops {
			switch op % 4 {
			case 0: // set_token
				prevBuf := liveBuf
				resp := state.apply(request{
					Action:    actionSetToken,
					Token:     tok,
					SecretB64: secretB64,
					ExpiresAt: future,
					MaxUses:   maxUses,
				})
				if !resp.OK {
					t.Fatalf("set_token failed: %+v", resp)
				}
				if prevBuf != nil {
					assertAllZero(t, prevBuf)
				}
				liveBuf = state.tokenEntries[tok].secret
				expectedRemaining = maxUses
				expectedSecret = append([]byte(nil), secret...)

			case 1: // get_token
				prevBuf := liveBuf
				resp := state.apply(request{
					Action: actionGetToken,
					Token:  tok,
				})
				if !resp.OK {
					t.Fatalf("get_token failed: %+v", resp)
				}
				if expectedRemaining > 0 {
					if !resp.Found {
						t.Fatalf("expected token to be found with remaining=%d", expectedRemaining)
					}
					got, err := base64.StdEncoding.DecodeString(resp.SecretB64)
					if err != nil || !bytes.Equal(got, expectedSecret) {
						t.Fatalf("token secret mismatch: err=%v got=%x want=%x", err, got, expectedSecret)
					}
					expectedRemaining--
					if expectedRemaining == 0 {
						if _, ok := state.tokenEntries[tok]; ok {
							t.Fatalf("exhausted token still present in tokenEntries")
						}
						if prevBuf != nil {
							assertAllZero(t, prevBuf)
						}
						liveBuf = nil
					} else {
						te, ok := state.tokenEntries[tok]
						if !ok || te.remaining != expectedRemaining {
							t.Fatalf("remaining mismatch: ok=%v got=%d want=%d", ok, te.remaining, expectedRemaining)
						}
					}
				} else {
					if resp.Found {
						t.Fatalf("token use bound violated: returned secret when expectedRemaining=0")
					}
				}

			case 2: // clear_token (specific)
				prevBuf := liveBuf
				resp := state.apply(request{
					Action: actionClearToken,
					Token:  tok,
				})
				if !resp.OK {
					t.Fatalf("clear_token failed: %+v", resp)
				}
				if prevBuf != nil {
					assertAllZero(t, prevBuf)
				}
				liveBuf = nil
				expectedRemaining = 0

			case 3: // clear_token (all)
				prevBuf := liveBuf
				resp := state.apply(request{
					Action: actionClearToken,
				})
				if !resp.OK {
					t.Fatalf("clear_all_tokens failed: %+v", resp)
				}
				if prevBuf != nil {
					assertAllZero(t, prevBuf)
				}
				liveBuf = nil
				expectedRemaining = 0
			}

			// Invariant: every live token in map has remaining >= 1
			for k, te := range state.tokenEntries {
				if te.remaining <= 0 {
					t.Fatalf("live token %q has non-positive remaining=%d", k, te.remaining)
				}
			}
		}
	})
}

// FuzzSecretCacheStateMachine performs stateful differential fuzzing of secret
// set/get/clear-key/clear-prefix/clear-all/stop against a reference map,
// verifying exact read/write semantics and memory wiping of removed/overwritten secrets.
func FuzzSecretCacheStateMachine(f *testing.F) {
	f.Add([]byte{0, 1, 2, 0, 3, 1, 4, 5}, []byte("payload-1"))
	f.Add([]byte{0, 0, 1, 3, 1, 5}, []byte("payload-2"))

	keys := []string{"app/db", "app/api", "sys/key", "other"}
	prefixes := []string{"app/", "sys/", "none/"}

	f.Fuzz(func(t *testing.T, ops []byte, payload []byte) {
		if len(payload) == 0 {
			payload = []byte{0x01}
		}
		state := newTestAgentState("")
		model := map[string][]byte{}
		liveBufs := map[string][]byte{}
		future := time.Now().Add(10 * time.Minute).Unix()

		for i, op := range ops {
			k := keys[int(op>>3)%len(keys)]
			switch op % 6 {
			case 0: // set
				sec := append([]byte(nil), payload...)
				sec[0] ^= byte(i)
				oldBuf := liveBufs[k]
				resp := state.apply(request{
					Action:    actionSet,
					Key:       k,
					SecretB64: base64.StdEncoding.EncodeToString(sec),
					ExpiresAt: future,
				})
				if !resp.OK {
					t.Fatalf("set failed: %+v", resp)
				}
				if oldBuf != nil {
					assertAllZero(t, oldBuf)
				}
				model[k] = sec
				liveBufs[k] = state.entries[k].secret

			case 1: // get
				resp := state.apply(request{Action: actionGet, Key: k})
				if !resp.OK {
					t.Fatalf("get failed: %+v", resp)
				}
				want, ok := model[k]
				if resp.Found != ok {
					t.Fatalf("get(%q) found=%v, model=%v", k, resp.Found, ok)
				}
				if ok {
					got, err := base64.StdEncoding.DecodeString(resp.SecretB64)
					if err != nil || !bytes.Equal(got, want) {
						t.Fatalf("get(%q) secret mismatch", k)
					}
				}

			case 2: // clear key
				oldBuf := liveBufs[k]
				resp := state.apply(request{Action: actionClear, Key: k})
				if !resp.OK {
					t.Fatalf("clear key failed: %+v", resp)
				}
				if oldBuf != nil {
					assertAllZero(t, oldBuf)
				}
				delete(model, k)
				delete(liveBufs, k)

			case 3: // clear prefix
				p := prefixes[int(op>>3)%len(prefixes)]
				resp := state.apply(request{Action: actionClear, KeyPrefix: p})
				if !resp.OK {
					t.Fatalf("clear prefix failed: %+v", resp)
				}
				for mk := range model {
					if strings.HasPrefix(mk, p) {
						if b := liveBufs[mk]; b != nil {
							assertAllZero(t, b)
						}
						delete(model, mk)
						delete(liveBufs, mk)
					}
				}

			case 4: // clear all
				resp := state.apply(request{Action: actionClear})
				if !resp.OK {
					t.Fatalf("clear all failed: %+v", resp)
				}
				for mk, b := range liveBufs {
					assertAllZero(t, b)
					delete(liveBufs, mk)
				}
				clear(model)

			case 5: // stop (clears all entries & tokens)
				resp := state.apply(request{Action: actionStop})
				if !resp.OK {
					t.Fatalf("stop failed: %+v", resp)
				}
				for mk, b := range liveBufs {
					assertAllZero(t, b)
					delete(liveBufs, mk)
				}
				clear(model)
			}

			if len(state.entries) != len(model) {
				t.Fatalf("entry count mismatch: state=%d model=%d", len(state.entries), len(model))
			}
		}
	})
}

// FuzzClearByKeyPattern fuzzes glob pattern validation and selective wiping in handleClear.
func FuzzClearByKeyPattern(f *testing.F) {
	f.Add("app/*")
	f.Add("*")
	f.Add("[a-z]*")
	f.Add("[unclosed")
	f.Add("\\")
	f.Add("   ")

	sampleKeys := []string{"app/db", "app/api", "sys/token", "plain"}

	f.Fuzz(func(t *testing.T, pattern string) {
		state := newTestAgentState("")
		future := time.Now().Add(10 * time.Minute).Unix()
		bufs := map[string][]byte{}
		for _, k := range sampleKeys {
			sec := []byte("secret-" + k)
			resp := state.apply(request{
				Action:    actionSet,
				Key:       k,
				SecretB64: base64.StdEncoding.EncodeToString(sec),
				ExpiresAt: future,
			})
			if !resp.OK {
				t.Fatalf("seed set failed: %+v", resp)
			}
			bufs[k] = state.entries[k].secret
		}

		trimmed := strings.TrimSpace(pattern)
		resp := state.apply(request{
			Action:     actionClear,
			KeyPattern: pattern,
		})

		if trimmed == "" {
			if !resp.OK || len(state.entries) != 0 {
				t.Fatalf("empty pattern should clear all, got resp=%+v len=%d", resp, len(state.entries))
			}
			for _, b := range bufs {
				assertAllZero(t, b)
			}
			return
		}

		_, syntaxErr := path.Match(trimmed, "sample")
		if syntaxErr != nil {
			if resp.OK {
				t.Fatalf("invalid pattern %q unexpectedly succeeded", trimmed)
			}
			if len(state.entries) != len(sampleKeys) {
				t.Fatalf("invalid pattern mutated entries: len=%d", len(state.entries))
			}
			return
		}

		if !resp.OK {
			t.Fatalf("valid pattern %q failed: %+v", trimmed, resp)
		}
		for _, k := range sampleKeys {
			matched, _ := path.Match(trimmed, k)
			_, exists := state.entries[k]
			if matched {
				if exists {
					t.Fatalf("key %q matched %q but was not cleared", k, trimmed)
				}
				assertAllZero(t, bufs[k])
			} else if !exists {
				t.Fatalf("key %q did not match %q but was cleared", k, trimmed)
			}
		}
	})
}

// FuzzResolveArgsAndEnv fuzzes CLI flag parsing, environment deduplication,
// remote error sentinel rebinding, and Wipe.
func FuzzResolveArgsAndEnv(f *testing.F) {
	f.Add("--cap", "my-cap", "--socket", "/tmp/a.sock", "forbidden: capability required", []byte("topsecret"))
	f.Add("--capability=abc", "", "--socket=/tmp/b.sock", "", "forbidden: invalid capability", []byte{})
	f.Add("--cap=", "x", "--socket", "", "some other error", []byte{0xff, 0x00, 0xaa})

	f.Fuzz(func(t *testing.T, a1, a2, a3, a4, errMsg string, wipeInput []byte) {
		args := []string{a1, a2, a3, a4}

		capVal := capabilityFromArgs(args)
		if capVal != strings.TrimSpace(capVal) {
			t.Fatalf("capabilityFromArgs returned untrimmed %q", capVal)
		}
		sockVal := socketPathFromArgs(args)
		if sockVal != strings.TrimSpace(sockVal) {
			t.Fatalf("socketPathFromArgs returned untrimmed %q", sockVal)
		}

		baseEnv := []string{
			"PATH=/usr/bin",
			EnvCapability + "=old1",
			"HOME=/tmp",
			EnvCapability + "=old2",
		}
		outEnv := withCapabilityEnv(baseEnv, a2)
		capCount := 0
		for _, kv := range outEnv {
			if strings.HasPrefix(kv, EnvCapability+"=") {
				capCount++
				if kv != EnvCapability+"="+a2 {
					t.Fatalf("unexpected capability env entry %q", kv)
				}
			}
		}
		if capCount != 1 {
			t.Fatalf("expected exactly 1 %s entry, got %d", EnvCapability, capCount)
		}

		decoded := decodeRemoteError(errMsg)
		if decoded == nil {
			t.Fatalf("decodeRemoteError returned nil for %q", errMsg)
		}
		trimmedErr := strings.TrimSpace(errMsg)
		if trimmedErr == ErrCapabilityRequired.Error() && !errors.Is(decoded, ErrCapabilityRequired) {
			t.Fatalf("lost ErrCapabilityRequired sentinel")
		}
		if trimmedErr == ErrCapabilityInvalid.Error() && !errors.Is(decoded, ErrCapabilityInvalid) {
			t.Fatalf("lost ErrCapabilityInvalid sentinel")
		}

		buf := append([]byte(nil), wipeInput...)
		Wipe(buf)
		assertAllZero(t, buf)
	})
}
