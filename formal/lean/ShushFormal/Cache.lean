/-
  ShushFormal/Cache.lean
  Formal specification and proofs for the shush secret cache & stop lifecycle
  (server.go: handleSet, handleGet, handleClear, clearAll).
-/

namespace ShushFormal

structure CacheEntry where
  secret    : List UInt8
  expiresAt : Nat
  deriving DecidableEq, Repr

abbrev CacheMap := String → Option CacheEntry

def emptyCache : CacheMap := fun _ => none

def cacheSet (m : CacheMap) (k : String) (secret : List UInt8) (expiresAt now : Nat) :
    Bool × CacheMap :=
  if k = "" || secret.isEmpty || expiresAt ≤ now then
    (false, m)
  else
    (true, fun k' => if k' = k then some { secret := secret, expiresAt := expiresAt } else m k')

def cacheGet (m : CacheMap) (k : String) (now : Nat) : Option (List UInt8) × CacheMap :=
  match m k with
  | none => (none, m)
  | some e =>
    if e.expiresAt ≤ now then
      (none, fun k' => if k' = k then none else m k')
    else
      (some e.secret, m)

def cacheClearKey (m : CacheMap) (k : String) : CacheMap :=
  fun k' => if k' = k then none else m k'

def cacheClearPrefix (m : CacheMap) (p : String) : CacheMap :=
  fun k' => if k'.startsWith p then none else m k'

def cacheClearAll (_ : CacheMap) : CacheMap :=
  emptyCache

theorem cacheSet_rejects_expired (m : CacheMap) (k : String) (s : List UInt8) (exp now : Nat)
    (h : exp ≤ now) :
    cacheSet m k s exp now = (false, m) := by
  simp [cacheSet, h]

theorem cacheGet_never_returns_expired (m : CacheMap) (k : String) (e : CacheEntry) (now : Nat)
    (hfind : m k = some e) (hexp : e.expiresAt ≤ now) :
    (cacheGet m k now).1 = none ∧ (cacheGet m k now).2 k = none := by
  simp [cacheGet, hfind, hexp]

theorem cacheSet_then_get_unexpired (m : CacheMap) (k : String) (s : List UInt8) (exp now : Nat)
    (hk : k ≠ "") (hs : s.isEmpty = false) (hexp : ¬ exp ≤ now) :
    (cacheGet (cacheSet m k s exp now).2 k now).1 = some s := by
  simp [cacheSet, cacheGet, hk, hs, hexp]

theorem cacheClearKey_removes_target (m : CacheMap) (k : String) :
    cacheClearKey m k k = none := by
  simp [cacheClearKey]

theorem cacheClearKey_preserves_other (m : CacheMap) (k k' : String) (hne : k' ≠ k) :
    cacheClearKey m k k' = m k' := by
  simp [cacheClearKey, hne]

theorem cacheClearPrefix_removes_matching (m : CacheMap) (p k : String)
    (h : k.startsWith p = true) :
    cacheClearPrefix m p k = none := by
  simp [cacheClearPrefix, h]

theorem cacheClearPrefix_preserves_nonmatching (m : CacheMap) (p k : String)
    (h : k.startsWith p = false) :
    cacheClearPrefix m p k = m k := by
  simp [cacheClearPrefix, h]

theorem cacheClearAll_empty (m : CacheMap) (k : String) :
    cacheClearAll m k = none := rfl

end ShushFormal
