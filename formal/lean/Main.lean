/-
  Main.lean
  Executable reference oracle ("shush-oracle") that directly invokes the
  machine-checked functions in ShushFormal.{Wipe,Auth,Token,Cache,Config}.

  Used by Go differential conformance tests (formal_conformance_test.go) to
  mechanically verify that the Go implementation does not drift from the
  Lean 4 formal specification.
-/

import ShushFormal

open ShushFormal

private def hexDigit (n : UInt8) : Char :=
  let v := n.toNat
  if v < 10 then Char.ofNat ('0'.toNat + v)
  else Char.ofNat ('a'.toNat + (v - 10))

private def bytesToHex (bs : List UInt8) : String :=
  String.mk (bs.foldr (fun b acc => hexDigit (b / 16) :: hexDigit (b % 16) :: acc) [])

private def parseHexNibble (c : Char) : Option UInt8 :=
  if '0' ≤ c ∧ c ≤ '9' then some (UInt8.ofNat (c.toNat - '0'.toNat))
  else if 'a' ≤ c ∧ c ≤ 'f' then some (UInt8.ofNat (c.toNat - 'a'.toNat + 10))
  else if 'A' ≤ c ∧ c ≤ 'F' then some (UInt8.ofNat (c.toNat - 'A'.toNat + 10))
  else none

private def hexCharsToBytes : List Char → Option (List UInt8)
  | [] => some []
  | c1 :: c2 :: rest =>
    match parseHexNibble c1, parseHexNibble c2, hexCharsToBytes rest with
    | some h, some l, some tail => some ((h * 16 + l) :: tail)
    | _, _, _ => none
  | _ => none

private def hexToBytes (s : String) : Option (List UInt8) :=
  hexCharsToBytes s.toList

private def authResultToString : AuthResult → String
  | .ok => "ok"
  | .forbiddenUID => "forbidden_uid"
  | .capabilityRequired => "capability_required"
  | .capabilityInvalid => "capability_invalid"

private def parseEnvList (s : String) : List (String × String) :=
  if s.isEmpty then []
  else
    (s.splitOn ";").filterMap fun item =>
      match item.splitOn "=" with
      | [] => none
      | k :: rest => some (k, String.intercalate "=" rest)

private def formatEnvList (env : List (String × String)) : String :=
  String.intercalate ";" (env.map fun (k, v) => k ++ "=" ++ v)

structure OracleState where
  cache  : CacheMap
  tokens : String → Option TokenEntry

private def initOracleState : OracleState :=
  { cache := emptyCache, tokens := fun _ => none }

private def handleCommand (st : OracleState) (line : String) : OracleState × String × Bool :=
  let parts := line.splitOn "	"
  match parts with
  | ["QUIT"] =>
    (st, "OK", true)
  | ["RESET"] =>
    (initOracleState, "OK", false)
  | ["WIPE", hex] =>
    match hexToBytes hex with
    | some bs => (st, "OK	" ++ bytesToHex (wipe bs), false)
    | none => (st, "ERR	invalid_hex", false)
  | ["AUTH", serverUIDStr, reqCapStr, validCap, peerUIDStr, reqCap] =>
    match serverUIDStr.toNat?, peerUIDStr.toNat? with
    | some serverUID, some peerUID =>
      let cfg : AuthConfig := {
        serverUID := serverUID,
        requireCap := reqCapStr == "1",
        validCap := validCap
      }
      let req : AuthRequest := {
        peerUID := peerUID,
        cap := reqCap
      }
      (st, "OK	" ++ authResultToString (authorizeRequest cfg req), false)
    | _, _ => (st, "ERR	invalid_uid", false)
  | ["CACHE_SET", key, hex, expStr, nowStr] =>
    match hexToBytes hex, expStr.toNat?, nowStr.toNat? with
    | some bs, some exp, some now =>
      let (ok, nextCache) := cacheSet st.cache key bs exp now
      ({ st with cache := nextCache }, "OK	" ++ (if ok then "1" else "0"), false)
    | _, _, _ => (st, "ERR	invalid_args", false)
  | ["CACHE_GET", key, nowStr] =>
    match nowStr.toNat? with
    | some now =>
      let (res, nextCache) := cacheGet st.cache key now
      let out := match res with
        | some bs => "OK	1	" ++ bytesToHex bs
        | none => "OK	0	"
      ({ st with cache := nextCache }, out, false)
    | none => (st, "ERR	invalid_now", false)
  | ["CACHE_CLEAR_KEY", key] =>
    ({ st with cache := cacheClearKey st.cache key }, "OK", false)
  | ["CACHE_CLEAR_PREFIX", pref] =>
    ({ st with cache := cacheClearPrefix st.cache pref }, "OK", false)
  | ["CACHE_CLEAR_ALL"] =>
    ({ st with cache := cacheClearAll st.cache }, "OK", false)
  | ["TOKEN_SET", tok, hex, expStr, maxUsesStr, nowStr] =>
    match hexToBytes hex, expStr.toNat?, maxUsesStr.toNat?, nowStr.toNat? with
    | some bs, some exp, some maxUses, some now =>
      if tok.isEmpty then
        (st, "OK	0", false)
      else
        match setToken bs exp maxUses now with
        | some te =>
          let nextTokens := fun t' => if t' = tok then some te else st.tokens t'
          ({ st with tokens := nextTokens }, "OK	1", false)
        | none =>
          (st, "OK	0", false)
    | _, _, _, _ => (st, "ERR	invalid_args", false)
  | ["TOKEN_GET", tok, nowStr] =>
    match nowStr.toNat? with
    | some now =>
      if tok.isEmpty then
        (st, "OK	0	", false)
      else
        let (res, nextSlot) := getToken (st.tokens tok) now
        let nextTokens := fun t' => if t' = tok then nextSlot else st.tokens t'
        let out := match res with
          | some bs => "OK	1	" ++ bytesToHex bs
          | none => "OK	0	"
        ({ st with tokens := nextTokens }, out, false)
    | none => (st, "ERR	invalid_now", false)
  | ["TOKEN_CLEAR", tok] =>
    let nextTokens :=
      if tok.isEmpty then fun _ => none
      else fun t' => if t' = tok then none else st.tokens t'
    ({ st with tokens := nextTokens }, "OK", false)
  | ["RESOLVE_CAP", flagCap, envCap] =>
    (st, "OK	" ++ resolveCapability flagCap envCap, false)
  | ["WITH_CAP_ENV", cap, envStr] =>
    let env := parseEnvList envStr
    let out := withCapabilityEnv env cap
    (st, "OK	" ++ formatEnvList out, false)
  | _ =>
    (st, "ERR	unknown_command", false)

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) (st : OracleState) : IO Unit := do
  let raw ← stdin.getLine
  if raw.isEmpty then
    return
  let line := raw.dropRightWhile (fun c => c == '
' || c == '')
  if line.isEmpty then
    loop stdin stdout st
  else
    let (nextSt, resp, quit) := handleCommand st line
    stdout.putStrLn resp
    stdout.flush
    if !quit then
      loop stdin stdout nextSt

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  loop stdin stdout initOracleState
