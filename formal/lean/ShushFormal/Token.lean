/-
  ShushFormal/Token.lean
  Formal specification and proofs for bounded-use one-time tokens
  (server.go: handleSetToken, handleGetToken, handleClearToken).
-/

namespace ShushFormal

structure TokenEntry where
  secret    : List UInt8
  expiresAt : Nat
  remaining : Nat
  deriving DecidableEq, Repr

/-- Models handleSetToken validation and state creation for a single token slot. -/
def setToken (secret : List UInt8) (expiresAt maxUses now : Nat) : Option TokenEntry :=
  if secret.isEmpty || expiresAt ≤ now || maxUses = 0 then
    none
  else
    some { secret := secret, expiresAt := expiresAt, remaining := maxUses }

/-- Models handleGetToken for a single token slot:
    returns (returnedSecret, nextSlotState). -/
def getToken (slot : Option TokenEntry) (now : Nat) : Option (List UInt8) × Option TokenEntry :=
  match slot with
  | none => (none, none)
  | some te =>
    if te.expiresAt ≤ now || te.remaining = 0 then
      (none, none)
    else
      let nextRem := te.remaining - 1
      if nextRem = 0 then
        (some te.secret, none)
      else
        (some te.secret, some { te with remaining := nextRem })

/-- Remaining budget of an optional token slot. -/
def tokenBudget : Option TokenEntry → Nat
  | none => 0
  | some te => te.remaining

/-- Counts how many successful secret reads occur across n calls to getToken at time now. -/
def consumeCount : Nat → Option TokenEntry → Nat → Nat
  | 0, _, _ => 0
  | n + 1, slot, now =>
    let (res, nextSlot) := getToken slot now
    (if res.isSome then 1 else 0) + consumeCount n nextSlot now

theorem setToken_rejects_nonpositive_uses (s : List UInt8) (exp now : Nat) :
    setToken s exp 0 now = none := by
  simp [setToken]

theorem setToken_rejects_expired (s : List UInt8) (exp maxUses now : Nat) (h : exp ≤ now) :
    setToken s exp maxUses now = none := by
  simp [setToken, h]

theorem setToken_well_formed (s : List UInt8) (exp maxUses now : Nat) (te : TokenEntry)
    (h : setToken s exp maxUses now = some te) :
    te.remaining ≥ 1 ∧ te.expiresAt > now ∧ te.secret ≠ [] := by
  unfold setToken at h
  split at h
  · contradiction
  · rename_i hcond
    injection h with hte
    subst hte
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hcond
    have ⟨⟨hnonemp, hexp⟩, huses⟩ := hcond
    dsimp only
    refine ⟨?_, ?_, ?_⟩
    · omega
    · omega
    · intro hnil
      subst hnil
      simp at hnonemp

theorem getToken_never_returns_expired (te : TokenEntry) (now : Nat) (h : te.expiresAt ≤ now) :
    getToken (some te) now = (none, none) := by
  simp [getToken, h]

theorem getToken_deletes_on_last_use (te : TokenEntry) (now : Nat)
    (hnotexp : ¬ te.expiresAt ≤ now) (hrem : te.remaining = 1) :
    getToken (some te) now = (some te.secret, none) := by
  simp [getToken, hnotexp, hrem]

theorem getToken_decrements_remaining (te : TokenEntry) (now : Nat)
    (hnotexp : ¬ te.expiresAt ≤ now) (hrem : te.remaining > 1) :
    getToken (some te) now = (some te.secret, some { te with remaining := te.remaining - 1 }) := by
  have hne0 : te.remaining ≠ 0 := by omega
  have hsubne0 : te.remaining - 1 ≠ 0 := by omega
  simp [getToken, hnotexp, hne0, hsubne0]

theorem getToken_preserves_positive_remaining (slot : Option TokenEntry) (now : Nat) (te' : TokenEntry)
    (h : (getToken slot now).2 = some te') :
    te'.remaining ≥ 1 := by
  cases slot with
  | none => simp [getToken] at h
  | some te =>
    unfold getToken at h
    dsimp only at h
    by_cases hbad : (decide (te.expiresAt ≤ now) || decide (te.remaining = 0)) = true
    · simp [hbad] at h
    · simp only [hbad, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hlast : te.remaining - 1 = 0
      · simp [hlast] at h
      · simp only [hlast, ↓reduceIte] at h
        injection h with hte'
        subst hte'
        dsimp only
        omega

/-- Key security theorem: across any number n of getToken requests,
    a token can NEVER be read more times than its remaining budget. -/
theorem consumeCount_le_budget (n : Nat) (slot : Option TokenEntry) (now : Nat) :
    consumeCount n slot now ≤ tokenBudget slot := by
  induction n generalizing slot with
  | zero =>
    simp [consumeCount]
  | succ k ih =>
    cases slot with
    | none =>
      have hzero := ih none
      simp [consumeCount, getToken, tokenBudget] at hzero ⊢
      omega
    | some te =>
      unfold consumeCount
      unfold getToken
      by_cases hbad : te.expiresAt ≤ now ∨ te.remaining = 0
      · have hcond : (decide (te.expiresAt ≤ now) || decide (te.remaining = 0)) = true := by
          cases hbad with
          | inl h1 => simp [h1]
          | inr h2 => simp [h2]
        simp only [hcond, ↓reduceIte, Option.isSome_none, Bool.false_eq_true, Nat.zero_add]
        have hzero := ih none
        simp [tokenBudget] at hzero
        omega
      · have hnotexp : ¬ te.expiresAt ≤ now := fun h => hbad (Or.inl h)
        have hne0 : te.remaining ≠ 0 := fun h => hbad (Or.inr h)
        have hcond : (decide (te.expiresAt ≤ now) || decide (te.remaining = 0)) = false := by
          simp [hnotexp, hne0]
        simp only [hcond, Bool.false_eq_true, ↓reduceIte]
        by_cases hlast : te.remaining - 1 = 0
        · simp only [hlast, ↓reduceIte, Option.isSome_some, tokenBudget]
          have hzero := ih none
          simp [tokenBudget] at hzero
          omega
        · simp only [hlast, ↓reduceIte, Option.isSome_some, tokenBudget]
          have hnext := ih (some { te with remaining := te.remaining - 1 })
          simp [tokenBudget] at hnext
          omega

/-- Corollary: an expired token yields 0 successful reads across any number of attempts. -/
theorem consumeCount_expired_zero (n : Nat) (te : TokenEntry) (now : Nat) (h : te.expiresAt ≤ now) :
    consumeCount n (some te) now = 0 := by
  cases n with
  | zero => rfl
  | succ k =>
    simp [consumeCount, getToken, h]
    have hle := consumeCount_le_budget k none now
    simp [tokenBudget] at hle
    omega

end ShushFormal
