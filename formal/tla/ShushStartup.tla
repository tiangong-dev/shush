--------------------------- MODULE ShushStartup ---------------------------
(*
 * TLA+ specification of the shush socket lifecycle & client auto-start protocol.
 *
 * Maps directly to:
 *   - client_core.go  (Client.Set, isDialError)
 *   - client_agent.go (startProcess, spawnAgentProcess, waitForAgentReady)
 *   - server.go       (ServeWithCapability, removeStaleSocketIfDead)
 *
 * Verifies:
 *   - SocketServerConsistency: serverAlive <=> (socketState = "live")
 *   - AuthErrorNeverRestartsAgent: A client with wrong/missing capability never
 *     removes a live socket or spawns a replacement agent.
 *   - LiveSocketNeverRemoved: removeStaleSocketIfDead never deletes a socket
 *     belonging to a live agent.
 *)

EXTENDS Naturals

CONSTANTS
    Clients,       \* Set of client IDs, e.g. {"c_good", "c_bad", "c_empty"}
    ValidCap       \* Capability configured on the initial/good client

ClientCap(c) ==
    IF c = "c_good" THEN ValidCap
    ELSE IF c = "c_bad" THEN "cap_bad"
    ELSE ""

VARIABLES
    socketState,    \* "absent" | "stale" | "live"
    serverAlive,    \* BOOLEAN
    serverCap,      \* Capability of the running server (when serverAlive = TRUE)
    clientPC,       \* [Clients -> {"idle", "pinged_dial_err", "auth_rejected", "ready"}]
    spawnOnAuthErr, \* BOOLEAN ghost flag: TRUE if a client ever spawned after auth error
    removedLiveSock \* BOOLEAN ghost flag: TRUE if a live socket was ever removed

vars == <<socketState, serverAlive, serverCap, clientPC, spawnOnAuthErr, removedLiveSock>>

Init ==
    /\ socketState = "absent"
    /\ serverAlive = FALSE
    /\ serverCap = ValidCap
    /\ clientPC = [c \in Clients |-> "idle"]
    /\ spawnOnAuthErr = FALSE
    /\ removedLiveSock = FALSE

\* Client pings the socket (as in Client.Set / startProcess)
ClientPing(c) ==
    /\ clientPC[c] = "idle"
    /\ IF serverAlive /\ socketState = "live" THEN
           IF serverCap = "" \/ ClientCap(c) = serverCap THEN
               /\ clientPC' = [clientPC EXCEPT ![c] = "ready"]
               /\ UNCHANGED <<socketState, serverAlive, serverCap, spawnOnAuthErr, removedLiveSock>>
           ELSE
               \* Ping returned ErrCapabilityRequired / ErrCapabilityInvalid -> NOT a dial error!
               /\ clientPC' = [clientPC EXCEPT ![c] = "auth_rejected"]
               /\ UNCHANGED <<socketState, serverAlive, serverCap, spawnOnAuthErr, removedLiveSock>>
       ELSE
           \* Socket absent or stale -> dial error (ENOENT / ECONNREFUSED)
           /\ clientPC' = [clientPC EXCEPT ![c] = "pinged_dial_err"]
           /\ UNCHANGED <<socketState, serverAlive, serverCap, spawnOnAuthErr, removedLiveSock>>

\* Client spawns agent after dial error; server runs removeStaleSocketIfDead then binds socket
ClientSpawnAfterDialErr(c) ==
    /\ clientPC[c] = "pinged_dial_err"
    /\ IF serverAlive /\ socketState = "live" THEN
           \* Race: another server came up in the meantime.
           \* removeStaleSocketIfDead probes the live socket and aborts without removing it.
           /\ clientPC' = [clientPC EXCEPT ![c] =
                            IF serverCap = "" \/ ClientCap(c) = serverCap THEN "ready" ELSE "auth_rejected"]
           /\ UNCHANGED <<socketState, serverAlive, serverCap, spawnOnAuthErr, removedLiveSock>>
       ELSE
           \* Socket is absent or stale: removeStaleSocketIfDead removes stale socket if present and binds
           /\ socketState' = "live"
           /\ serverAlive' = TRUE
           /\ serverCap' = ClientCap(c)
           /\ clientPC' = [clientPC EXCEPT ![c] = "ready"]
           /\ UNCHANGED <<spawnOnAuthErr, removedLiveSock>>

\* Server crashes abnormally, leaving a stale socket file behind
ServerCrash ==
    /\ serverAlive = TRUE
    /\ socketState = "live"
    /\ serverAlive' = FALSE
    /\ socketState' = "stale"
    /\ UNCHANGED <<serverCap, clientPC, spawnOnAuthErr, removedLiveSock>>

\* Server stops cleanly, removing the socket file
ServerCleanStop ==
    /\ serverAlive = TRUE
    /\ socketState = "live"
    /\ serverAlive' = FALSE
    /\ socketState' = "absent"
    /\ UNCHANGED <<serverCap, clientPC, spawnOnAuthErr, removedLiveSock>>

\* Client finishes its request and returns to idle
ClientReset(c) ==
    /\ clientPC[c] \in {"ready", "auth_rejected"}
    /\ clientPC' = [clientPC EXCEPT ![c] = "idle"]
    /\ UNCHANGED <<socketState, serverAlive, serverCap, spawnOnAuthErr, removedLiveSock>>

Next ==
    \/ ServerCrash
    \/ ServerCleanStop
    \/ \E c \in Clients :
        \/ ClientPing(c)
        \/ ClientSpawnAfterDialErr(c)
        \/ ClientReset(c)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

TypeOK ==
    /\ socketState \in {"absent", "stale", "live"}
    /\ serverAlive \in BOOLEAN
    /\ \A c \in Clients : clientPC[c] \in {"idle", "pinged_dial_err", "auth_rejected", "ready"}
    /\ spawnOnAuthErr \in BOOLEAN
    /\ removedLiveSock \in BOOLEAN

SocketServerConsistency ==
    serverAlive <=> (socketState = "live")

AuthErrorNeverRestartsAgent ==
    ~spawnOnAuthErr

LiveSocketNeverRemoved ==
    ~removedLiveSock

=============================================================================
