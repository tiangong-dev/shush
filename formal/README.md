# Formal Verification & Fuzzing for shush

This directory contains three complementary verification layers for `shush`:

1. **TLA+ Specifications & TLC Model Checking** (`formal/tla/`) — Exhaustive finite-state model checking of the agent state machine, authorization gate, TTL expiration, bounded-use tokens, memory wiping, and socket startup/recovery protocol.
2. **Go Native Fuzzing** (`fuzz_test.go` at the repository root) — Coverage-guided and stateful differential fuzzing of the real Go implementation.
3. **Lean 4 Machine-Checked Proofs** (`formal/lean/`) — Constructive formal proofs over unbounded domains (arbitrary slice lengths, arbitrary token use budgets, arbitrary request counts, arbitrary environment lists) with zero `sorry`s and no custom axioms.

---

## 1. TLA+ Specifications (`formal/tla/`)

| Spec / Config | Source Mapping | Verified Invariants |
| --- | --- | --- |
| `ShushAgent.tla` / `ShushAgent.cfg` | `server.go`, `protocol.go`, `wipe.go` | `TypeOK`, `NoUnauthorizedAccess`, `NoExpiredSecretReturned`, `TokenUseBound`, `StoppedStateClean`, `WipeCompleteness` |
| `ShushStartup.tla` / `ShushStartup.cfg` | `client_core.go`, `client_agent.go`, `server.go` (`removeStaleSocketIfDead`) | `TypeOK`, `SocketServerConsistency`, `AuthErrorNeverRestartsAgent`, `LiveSocketNeverRemoved` |

### Reproduce TLC Model Checking

Requires Java 17+ and `tla2tools.jar` (e.g. from the [tlaplus/tlaplus releases](https://github.com/tlaplus/tlaplus/releases)):

```bash
cd formal/tla
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC -workers auto -cleanup -config ShushAgent.cfg ShushAgent.tla
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC -workers auto -cleanup -config ShushStartup.cfg ShushStartup.tla
```

---

## 2. Go Native Fuzzing (`fuzz_test.go`)

| Fuzz Target | Source Mapping | Properties Checked |
| --- | --- | --- |
| `FuzzAgentStateApply` | `server.go` (`authorizeCapability`, `apply`), `protocol.go` | Arbitrary JSON requests never panic; capability auth enforces `ErrCapabilityRequired` / `ErrCapabilityInvalid`; mutually exclusive `clear` selectors rejected; `stop` empties all maps. |
| `FuzzTokenLifecycle` | `server.go` (`handleSetToken`, `handleGetToken`, `handleClearToken`), `wipe.go` | Stateful differential test: token reads never exceed `max_uses`, exhausted/cleared/overwritten token secrets are zeroed in memory, every live token has `remaining >= 1`. |
| `FuzzSecretCacheStateMachine` | `server.go` (`handleSet`, `handleGet`, `handleClear`, `clearAll`), `wipe.go` | Stateful differential test against reference map: exact read/write/prefix-clear/stop semantics and memory wiping of every overwritten or removed secret slice. |
| `FuzzClearByKeyPattern` | `server.go` (`handleClear`, `clearByPatternLocked`) | Invalid `path.Match` globs fail without mutating state; valid globs remove and wipe all matching keys while preserving non-matching keys. |
| `FuzzResolveArgsAndEnv` | `capability.go`, `socket_path.go`, `client_agent.go`, `client_core.go`, `wipe.go` | CLI flag parsing never panics and returns trimmed values; `withCapabilityEnv` leaves exactly one `SHUSH_CAPABILITY=` entry; `decodeRemoteError` preserves sentinel errors; `Wipe` zeroes all bytes. |

### Reproduce Fuzzing

```bash
# Run existing unit tests + fuzz seed corpora with race detector
go test -race ./...

# Run each fuzz target for 10 seconds (increase -fuzztime as desired)
for target in FuzzAgentStateApply FuzzTokenLifecycle FuzzSecretCacheStateMachine FuzzClearByKeyPattern FuzzResolveArgsAndEnv; do
  go test -run=^$ -fuzz="^$target$" -fuzztime=10s .
done
```

---

## 3. Lean 4 Formal Proofs (`formal/lean/`)

Self-contained Lean 4 project (`leanprover/lean4:v4.14.0`, zero external dependencies).

| Module | Source Mapping | Key Theorems Proved |
| --- | --- | --- |
| `ShushFormal/Wipe.lean` | `wipe.go` | `wipe_nil`, `wipe_length`, `wipe_all_zero`, `wipe_getElem`, `wipe_idempotent` |
| `ShushFormal/Auth.lean` | `server.go` (`ensureSameUID`, `authorizeCapability`) | `auth_rejects_foreign_uid`, `auth_allows_any_cap_when_not_required`, `auth_rejects_empty_cap_when_required`, `auth_rejects_invalid_cap`, `auth_ok_iff` |
| `ShushFormal/Token.lean` | `server.go` (`handleSetToken`, `handleGetToken`) | `setToken_rejects_nonpositive_uses`, `setToken_rejects_expired`, `setToken_well_formed`, `getToken_never_returns_expired`, `getToken_deletes_on_last_use`, `getToken_decrements_remaining`, `getToken_preserves_positive_remaining`, `consumeCount_le_budget`, `consumeCount_expired_zero` |
| `ShushFormal/Cache.lean` | `server.go` (`handleSet`, `handleGet`, `handleClear`, `clearAll`) | `cacheSet_rejects_expired`, `cacheGet_never_returns_expired`, `cacheSet_then_get_unexpired`, `cacheClearKey_removes_target`, `cacheClearKey_preserves_other`, `cacheClearPrefix_removes_matching`, `cacheClearPrefix_preserves_nonmatching`, `cacheClearAll_empty` |
| `ShushFormal/Config.lean` | `capability.go`, `client_agent.go` (`withCapabilityEnv`) | `withCapabilityEnv_count_one`, `withCapabilityEnv_preserves_other`, `resolveCapability_flag_precedence`, `resolveCapability_env_fallback` |

### Reproduce Lean 4 Build & Axiom Check

```bash
cd formal/lean
lake build
```
