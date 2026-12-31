# Formal Verification & Anti-Drift Pipeline for shush

This directory contains three complementary verification layers for `shush`, bound directly to the Go implementation by an automated **anti-drift pipeline** (`formal/verify.sh` and `.github/workflows/formal-verification.yml`):

1. **TLA+ Specifications & TLC Model Checking** (`formal/tla/`) — Exhaustive finite-state model checking of the agent state machine, authorization gate, TTL expiration, bounded-use tokens, memory wiping, and socket startup/recovery protocol.
2. **Go Native Fuzzing** (`fuzz_test.go`) — Coverage-guided and stateful differential fuzzing of the real Go implementation.
3. **Lean 4 Machine-Checked Proofs & Executable Oracle** (`formal/lean/`) — Constructive formal proofs over unbounded domains with zero `sorry`s and no custom axioms, compiled into a native reference oracle (`shush-oracle`) tested step-by-step against Go.

---

## Anti-Drift Architecture (How Go and Formal Models Stay Synchronized)

Formal models written in separate files can drift from production code unless the build mechanically checks correspondence on every change. `shush` prevents drift with three automated gates:

1. **Lean 4 Verified Reference Oracle + Differential Conformance (`formal/lean/Main.lean` + `formal_conformance_test.go`)**:
   - `shush-oracle` directly executes the **exact functions proved in `ShushFormal/{Wipe,Auth,Token,Cache,Config}.lean`** (no duplicated logic).
   - `TestFormalConformance*` drives randomized and boundary operation sequences (600+ cache/token steps, real wall-clock TTL expiration, auth matrix, CLI/env resolution, and byte wiping) against **both** the real Go code and `shush-oracle`, failing immediately on any behavioral divergence.
   - In CI (`SHUSH_STRICT_CONFORMANCE=1`), a missing oracle binary is a hard failure.
2. **Go-to-TLA+ Trace Validation (`TestExportTLAExecutionTrace` + `formal/tla/ShushAgentTrace.tla`)**:
   - A real Go `agentState` execution (unauthorized rejections, secret `set`/`get`/expiry/`clear_prefix`, bounded-use token exhaustion, `clear_token`, and `stop`) exports a concrete 17-step trace module (`ShushAgentTraceData.tla`).
   - TLC validates that `Trace[1]` satisfies `ShushAgent!Init` (non-vacuously via `InitValid`), every consecutive step satisfies `ShushAgent!Next`, and every state preserves all safety invariants. Any divergent Go transition causes TLC to fail with a non-zero exit code.
3. **Single-Command CI Gate (`formal/verify.sh` + `.github/workflows/formal-verification.yml`)**:
   - Runs all 6 gates on every PR and push to `main`: Go `-race` tests, Lean 4 `lake build` + axiom check, Go-vs-Lean differential conformance, TLC model checking, Go-to-TLA+ trace validation, and bounded Go fuzzing.

### Run the Full Anti-Drift Pipeline Locally

```bash
./formal/verify.sh
# Optional overrides:
# TLA2TOOLS_JAR=/path/to/tla2tools.jar FUZZ_TIME=10s ./formal/verify.sh
```

---

## 1. TLA+ Specifications (`formal/tla/`)

| Spec / Config | Source Mapping | Verified Invariants |
| --- | --- | --- |
| `ShushAgent.tla` / `ShushAgent.cfg` | `server.go`, `protocol.go`, `wipe.go` | `TypeOK`, `NoUnauthorizedAccess`, `NoExpiredSecretReturned`, `TokenUseBound`, `StoppedStateClean`, `WipeCompleteness` |
| `ShushStartup.tla` / `ShushStartup.cfg` | `client_core.go`, `client_agent.go`, `server.go` (`removeStaleSocketIfDead`) | `TypeOK`, `SocketServerConsistency`, `AuthErrorNeverRestartsAgent`, `LiveSocketNeverRemoved` |
| `ShushAgentTrace.tla` / `ShushAgentTrace.cfg` | Real Go execution trace (`TestExportTLAExecutionTrace`) | `InitValid` + step-by-step `ShushAgent!Next` conformance + all `ShushAgent` invariants |

---

## 2. Go Native Fuzzing (`fuzz_test.go`)

| Fuzz Target | Source Mapping | Properties Checked |
| --- | --- | --- |
| `FuzzAgentStateApply` | `server.go` (`authorizeCapability`, `apply`), `protocol.go` | Arbitrary JSON requests never panic; capability auth enforces `ErrCapabilityRequired` / `ErrCapabilityInvalid`; mutually exclusive `clear` selectors rejected; `stop` empties all maps. |
| `FuzzTokenLifecycle` | `server.go` (`handleSetToken`, `handleGetToken`, `handleClearToken`), `wipe.go` | Stateful differential test: token reads never exceed `max_uses`, exhausted/cleared/overwritten token secrets are zeroed in memory, every live token has `remaining >= 1`. |
| `FuzzSecretCacheStateMachine` | `server.go` (`handleSet`, `handleGet`, `handleClear`, `clearAll`), `wipe.go` | Stateful differential test against reference map: exact read/write/prefix-clear/stop semantics and memory wiping of every overwritten or removed secret slice. |
| `FuzzClearByKeyPattern` | `server.go` (`handleClear`, `clearByPatternLocked`) | Invalid `path.Match` globs fail without mutating state; valid globs remove and wipe all matching keys while preserving non-matching keys. |
| `FuzzResolveArgsAndEnv` | `capability.go`, `socket_path.go`, `client_agent.go`, `client_core.go`, `wipe.go` | CLI flag parsing never panics and returns trimmed values; `withCapabilityEnv` leaves exactly one `SHUSH_CAPABILITY=` entry; `decodeRemoteError` preserves sentinel errors; `Wipe` zeroes all bytes. |

---

## 3. Lean 4 Formal Proofs & Oracle (`formal/lean/`)

Self-contained Lean 4 project (`leanprover/lean4:v4.14.0`, zero external dependencies).

| Module | Source Mapping | Key Theorems / Exports |
| --- | --- | --- |
| `ShushFormal/Wipe.lean` | `wipe.go` | `wipe_nil`, `wipe_length`, `wipe_all_zero`, `wipe_getElem`, `wipe_idempotent` |
| `ShushFormal/Auth.lean` | `server.go` (`ensureSameUID`, `authorizeCapability`) | `auth_rejects_foreign_uid`, `auth_allows_any_cap_when_not_required`, `auth_rejects_empty_cap_when_required`, `auth_rejects_invalid_cap`, `auth_ok_iff` |
| `ShushFormal/Token.lean` | `server.go` (`handleSetToken`, `handleGetToken`) | `setToken_rejects_nonpositive_uses`, `setToken_rejects_expired`, `setToken_well_formed`, `getToken_never_returns_expired`, `getToken_deletes_on_last_use`, `getToken_decrements_remaining`, `getToken_preserves_positive_remaining`, `consumeCount_le_budget`, `consumeCount_expired_zero` |
| `ShushFormal/Cache.lean` | `server.go` (`handleSet`, `handleGet`, `handleClear`, `clearAll`) | `cacheSet_rejects_expired`, `cacheGet_never_returns_expired`, `cacheSet_then_get_unexpired`, `cacheClearKey_removes_target`, `cacheClearKey_preserves_other`, `cacheClearPrefix_removes_matching`, `cacheClearPrefix_preserves_nonmatching`, `cacheClearAll_empty` |
| `ShushFormal/Config.lean` | `capability.go`, `client_agent.go` (`withCapabilityEnv`) | `withCapabilityEnv_count_one`, `withCapabilityEnv_preserves_other`, `resolveCapability_flag_precedence`, `resolveCapability_env_fallback` |
| `Main.lean` (`shush-oracle`) | Direct executable wrapper over `ShushFormal` | Native stdin/stdout oracle invoked by `formal_conformance_test.go` |

---

## 4. Quality Ratchet (`pawl`)

`pawl.yaml` and `pawl.snapshot.json` at the repository root enforce a non-regression quality ratchet across both Go code quality and formal verification coverage using [`tiangong-dev/pawl`](https://github.com/tiangong-dev/pawl):

| Dimension | Direction | Baseline | What It Locks |
| --- | --- | --- | --- |
| `file-length` | `lower-is-better` | `0` | Non-test Go files over 500 lines |
| `go-vet` | `lower-is-better` | `0` | `go vet ./...` diagnostics |
| `go-coverage` | `higher-is-better` | `86.8%` | Go statement test coverage |
| `passing-tests` | `higher-is-better` | `76` | Passing Go unit tests |
| `lean-sorry-axiom` | `lower-is-better` | `0` | `sorry` / `axiom` / `admit` occurrences in Lean 4 proofs |
| `lean-theorems` | `higher-is-better` | `32` | Proved Lean 4 theorems in `formal/lean/ShushFormal/` |
| `tla-invariants` | `higher-is-better` | `17` | TLA+ invariants checked across `formal/tla/*.cfg` |
| `fuzz-targets` | `higher-is-better` | `5` | Go native fuzz targets (`func Fuzz...`) |

### Common `pawl` Commands

```bash
# Check current metrics against pawl.snapshot.json (fails on any regression)
pawl check

# Measure all dimensions without judging or modifying the snapshot
pawl measure

# Record an improved baseline snapshot after adding tests, coverage, or proofs
pawl record
```
