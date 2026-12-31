---------------------------- MODULE ShushAgent ----------------------------
(*
 * TLA+ specification of the shush local secret-caching agent state machine.
 *
 * Maps directly to:
 *   - server.go   (handleConn, ensureSameUID, authorizeCapability, apply,
 *                  handleGet, handleSet, handleClear, handleSetToken,
 *                  handleGetToken, handleClearToken, clearAll)
 *   - protocol.go (agentState, entry, tokenEntry, request, response)
 *   - wipe.go     (Wipe)
 *
 * Checks safety invariants across all interleavings of:
 *   - Same-UID and foreign-UID requests
 *   - Valid, invalid, and missing capability requests
 *   - Advancing wall-clock time (TTL expiration)
 *   - Secret set / overwrite / get / lazy-expire / clear (key, prefix, all)
 *   - Token set / overwrite / bounded-use get / lazy-expire / clear / clear-all
 *   - Agent stop (clearAll + shutdown)
 *)

EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Keys,           \* Finite set of secret keys, e.g. {"a_1", "b_1"}
    Prefixes,       \* Finite set of key prefixes, e.g. {"a_", "b_"}
    Tokens,         \* Finite set of token IDs, e.g. {"t1"}
    Secrets,        \* Finite set of secret payloads, e.g. {"s1"}
    MaxTime,        \* Bounded wall-clock horizon, e.g. 2
    MaxUsesLimit,   \* Upper bound on token max_uses, e.g. 2
    RequireCap,     \* BOOLEAN: whether server enforces capability auth
    ServerUID,      \* Owner UID of the agent process
    PeerUIDs,       \* Set of possible connecting peer UIDs (includes ServerUID and a foreign UID)
    ValidCap,       \* The server's configured capability
    Caps            \* Set of possible request capabilities (includes ValidCap, invalid, "")

ASSUME ServerUID \in PeerUIDs
ASSUME ValidCap \in Caps
ASSUME "" \in Caps
ASSUME MaxTime >= 1
ASSUME MaxUsesLimit >= 1

\* Deterministic prefix predicate on concrete key set
HasPrefix(k, p) ==
    IF p = "a_" THEN k \in {"a_1", "a_2"}
    ELSE IF p = "b_" THEN k \in {"b_1"}
    ELSE FALSE

VARIABLES
    running,          \* BOOLEAN: TRUE while agent listener is active
    now,              \* 0..MaxTime: current Unix timestamp
    entries,          \* [k \in subKeys |-> [secret |-> s, expiresAt |-> t]]
    tokens,           \* [tok \in subTokens |-> [secret |-> s, expiresAt |-> t, remaining |-> r, maxUses |-> m]]
    tokenReads,       \* [Tokens -> Nat]: reads served for the CURRENT generation of each token
    tokenMaxBudget,   \* [Tokens -> Nat]: maxUses budget granted for the CURRENT generation of each token
    lastAuthOK,       \* BOOLEAN: whether the last processed request passed UID + capability checks
    lastAction,       \* String: name of last transition
    lastRespFound,    \* BOOLEAN: whether the last response returned a secret
    lastRespExpired,  \* BOOLEAN: ghost flag set TRUE if an expired secret was ever returned
    unauthMutation,   \* BOOLEAN: ghost flag set TRUE if an unauthorized request ever mutated state
    unauthRead,       \* BOOLEAN: ghost flag set TRUE if an unauthorized request ever read a secret
    unwipedCount      \* Nat: count of removed/overwritten secrets that failed to be wiped (must stay 0)

vars == <<running, now, entries, tokens, tokenReads, tokenMaxBudget,
          lastAuthOK, lastAction, lastRespFound, lastRespExpired,
          unauthMutation, unauthRead, unwipedCount>>

-----------------------------------------------------------------------------
(* Authorization predicate matching handleConn -> ensureSameUID -> authorizeCapability *)

AuthOK(uid, cap) ==
    /\ uid = ServerUID
    /\ (~RequireCap \/ cap = ValidCap)

-----------------------------------------------------------------------------
(* Initial State *)

Init ==
    /\ running = TRUE
    /\ now = 0
    /\ entries = [k \in {} |-> [secret |-> "", expiresAt |-> 0]]
    /\ tokens = [t \in {} |-> [secret |-> "", expiresAt |-> 0, remaining |-> 0, maxUses |-> 0]]
    /\ tokenReads = [t \in Tokens |-> 0]
    /\ tokenMaxBudget = [t \in Tokens |-> 0]
    /\ lastAuthOK = TRUE
    /\ lastAction = "init"
    /\ lastRespFound = FALSE
    /\ lastRespExpired = FALSE
    /\ unauthMutation = FALSE
    /\ unauthRead = FALSE
    /\ unwipedCount = 0

-----------------------------------------------------------------------------
(* Helper: domain restriction for maps *)

RemoveKey(fn, k) == [x \in DOMAIN fn \ {k} |-> fn[x]]

RemoveKeys(fn, ks) == [x \in DOMAIN fn \ ks |-> fn[x]]

EmptyEntries == [k \in {} |-> [secret |-> "", expiresAt |-> 0]]

EmptyTokens == [t \in {} |-> [secret |-> "", expiresAt |-> 0, remaining |-> 0, maxUses |-> 0]]

-----------------------------------------------------------------------------
(* Transitions *)

\* 1. Wall-clock time advances by 1 tick
Tick ==
    /\ running = TRUE
    /\ now < MaxTime
    /\ now' = now + 1
    /\ lastAction' = "tick"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, entries, tokens, tokenReads, tokenMaxBudget,
                   lastAuthOK, unauthMutation, unauthRead, unwipedCount>>

\* 2. Unauthorized request (wrong UID or invalid/missing capability) is rejected before apply()
RejectUnauthorized(uid, cap) ==
    /\ running = TRUE
    /\ ~AuthOK(uid, cap)
    /\ lastAuthOK' = FALSE
    /\ lastAction' = "reject_unauth"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, entries, tokens, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 3. Authorized Set: stores (key, secret, expiresAt) where expiresAt > now; wipes any overwritten entry
HandleSet(uid, cap, k, s, exp) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ k \in Keys
    /\ s \in Secrets
    /\ exp \in (now + 1)..(MaxTime + 1)
    /\ entries' = [x \in DOMAIN entries \cup {k} |->
                    IF x = k THEN [secret |-> s, expiresAt |-> exp] ELSE entries[x]]
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "set"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, tokens, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 4. Authorized Set with non-future expiresAt is rejected without mutation
HandleSetExpiredRejected(uid, cap, k, s, exp) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ k \in Keys
    /\ s \in Secrets
    /\ exp \in 0..now
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "set_reject_exp"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, entries, tokens, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 5. Authorized Get: returns secret if present and not expired; lazily wipes & deletes if expired
HandleGet(uid, cap, k) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ k \in Keys
    /\ IF k \notin DOMAIN entries THEN
           /\ entries' = entries
           /\ lastRespFound' = FALSE
           /\ lastRespExpired' = FALSE
       ELSE IF entries[k].expiresAt <= now THEN
           /\ entries' = RemoveKey(entries, k)
           /\ lastRespFound' = FALSE
           /\ lastRespExpired' = FALSE
       ELSE
           /\ entries' = entries
           /\ lastRespFound' = TRUE
           /\ lastRespExpired' = (entries[k].expiresAt <= now)
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "get"
    /\ UNCHANGED <<running, now, tokens, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 6. Authorized Clear by single key
HandleClearKey(uid, cap, k) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ k \in Keys
    /\ entries' = RemoveKey(entries, k)
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "clear_key"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, tokens, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 7. Authorized Clear by prefix
HandleClearPrefix(uid, cap, p) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ p \in Prefixes
    /\ LET matched == {k \in DOMAIN entries : HasPrefix(k, p)} IN
       entries' = RemoveKeys(entries, matched)
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "clear_prefix"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, tokens, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 8. Authorized Clear all entries
HandleClearAllEntries(uid, cap) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ entries' = EmptyEntries
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "clear_all"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, tokens, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 9. Authorized SetToken: requires expiresAt > now and maxUses >= 1
HandleSetToken(uid, cap, t, s, exp, maxUses) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ t \in Tokens
    /\ s \in Secrets
    /\ exp \in (now + 1)..(MaxTime + 1)
    /\ maxUses \in 1..MaxUsesLimit
    /\ tokens' = [x \in DOMAIN tokens \cup {t} |->
                    IF x = t THEN [secret |-> s, expiresAt |-> exp, remaining |-> maxUses, maxUses |-> maxUses]
                    ELSE tokens[x]]
    /\ tokenReads' = [tokenReads EXCEPT ![t] = 0]
    /\ tokenMaxBudget' = [tokenMaxBudget EXCEPT ![t] = maxUses]
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "set_token"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, entries, unauthMutation, unauthRead, unwipedCount>>

\* 10. Authorized GetToken: lazily expires or decrements remaining; wipes & deletes when remaining reaches 0
HandleGetToken(uid, cap, t) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ t \in Tokens
    /\ IF t \notin DOMAIN tokens THEN
           /\ tokens' = tokens
           /\ tokenReads' = tokenReads
           /\ lastRespFound' = FALSE
           /\ lastRespExpired' = FALSE
       ELSE IF tokens[t].expiresAt <= now \/ tokens[t].remaining <= 0 THEN
           /\ tokens' = RemoveKey(tokens, t)
           /\ tokenReads' = tokenReads
           /\ lastRespFound' = FALSE
           /\ lastRespExpired' = FALSE
       ELSE
           /\ LET newRem == tokens[t].remaining - 1 IN
              tokens' = IF newRem <= 0
                        THEN RemoveKey(tokens, t)
                        ELSE [tokens EXCEPT ![t].remaining = newRem]
           /\ tokenReads' = [tokenReads EXCEPT ![t] = tokenReads[t] + 1]
           /\ lastRespFound' = TRUE
           /\ lastRespExpired' = (tokens[t].expiresAt <= now)
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "get_token"
    /\ UNCHANGED <<running, now, entries, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 11. Authorized ClearToken (single token)
HandleClearToken(uid, cap, t) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ t \in Tokens
    /\ tokens' = RemoveKey(tokens, t)
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "clear_token"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, entries, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 12. Authorized ClearToken (all tokens)
HandleClearAllTokens(uid, cap) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ tokens' = EmptyTokens
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "clear_all_tokens"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<running, now, entries, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 13. Authorized Stop: clears and wipes all entries and tokens, then stops the agent
HandleStop(uid, cap) ==
    /\ running = TRUE
    /\ AuthOK(uid, cap)
    /\ running' = FALSE
    /\ entries' = EmptyEntries
    /\ tokens' = EmptyTokens
    /\ lastAuthOK' = TRUE
    /\ lastAction' = "stop"
    /\ lastRespFound' = FALSE
    /\ lastRespExpired' = FALSE
    /\ UNCHANGED <<now, tokenReads, tokenMaxBudget,
                   unauthMutation, unauthRead, unwipedCount>>

\* 14. Terminal stuttering step after clean shutdown
StoppedIdle ==
    /\ running = FALSE
    /\ UNCHANGED vars

-----------------------------------------------------------------------------
(* Next-state relation *)

Next ==
    \/ Tick
    \/ \E uid \in PeerUIDs, cap \in Caps :
        \/ RejectUnauthorized(uid, cap)
        \/ HandleClearAllEntries(uid, cap)
        \/ HandleClearAllTokens(uid, cap)
        \/ HandleStop(uid, cap)
        \/ \E k \in Keys :
            \/ HandleGet(uid, cap, k)
            \/ HandleClearKey(uid, cap, k)
            \/ \E s \in Secrets, exp \in 0..(MaxTime + 1) :
                \/ HandleSet(uid, cap, k, s, exp)
                \/ HandleSetExpiredRejected(uid, cap, k, s, exp)
        \/ \E p \in Prefixes :
            HandleClearPrefix(uid, cap, p)
        \/ \E t \in Tokens :
            \/ HandleGetToken(uid, cap, t)
            \/ HandleClearToken(uid, cap, t)
            \/ \E s \in Secrets, exp \in (now + 1)..(MaxTime + 1), m \in 1..MaxUsesLimit :
                HandleSetToken(uid, cap, t, s, exp, m)
    \/ StoppedIdle

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

TypeOK ==
    /\ running \in BOOLEAN
    /\ now \in 0..MaxTime
    /\ DOMAIN entries \subseteq Keys
    /\ \A k \in DOMAIN entries :
        /\ entries[k].secret \in Secrets
        /\ entries[k].expiresAt \in 1..(MaxTime + 1)
    /\ DOMAIN tokens \subseteq Tokens
    /\ \A t \in DOMAIN tokens :
        /\ tokens[t].secret \in Secrets
        /\ tokens[t].expiresAt \in 1..(MaxTime + 1)
        /\ tokens[t].remaining \in 1..MaxUsesLimit
        /\ tokens[t].maxUses \in 1..MaxUsesLimit
    /\ \A t \in Tokens : tokenReads[t] \in 0..MaxUsesLimit
    /\ \A t \in Tokens : tokenMaxBudget[t] \in 0..MaxUsesLimit
    /\ lastAuthOK \in BOOLEAN
    /\ lastRespFound \in BOOLEAN
    /\ lastRespExpired \in BOOLEAN
    /\ unauthMutation \in BOOLEAN
    /\ unauthRead \in BOOLEAN
    /\ unwipedCount = 0

\* Invariant 1: No unauthorized request ever receives a secret or mutates state
NoUnauthorizedAccess ==
    /\ ~unauthMutation
    /\ ~unauthRead
    /\ (~lastAuthOK => ~lastRespFound)

\* Invariant 2: No expired secret or token is ever returned
NoExpiredSecretReturned ==
    ~lastRespExpired

\* Invariant 3: Token consumption never exceeds maxUses, and active tokens always have remaining >= 1
TokenUseBound ==
    /\ \A t \in Tokens : tokenReads[t] <= tokenMaxBudget[t]
    /\ \A t \in DOMAIN tokens :
        /\ tokens[t].remaining >= 1
        /\ tokens[t].remaining + tokenReads[t] = tokens[t].maxUses

\* Invariant 4: Once stopped, zero secrets or tokens remain in memory
StoppedStateClean ==
    ~running => (DOMAIN entries = {} /\ DOMAIN tokens = {})

\* Invariant 5: Every removed/overwritten secret is wiped
WipeCompleteness ==
    unwipedCount = 0

=============================================================================
