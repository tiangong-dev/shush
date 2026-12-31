/-
  ShushFormal/Config.lean
  Formal specification and proofs for capability precedence & environment
  deduplication (capability.go: ResolveCapability,
  client_agent.go: withCapabilityEnv).
-/

namespace ShushFormal

def envCapKey : String := "SHUSH_CAPABILITY"

/-- Predicate matching an environment entry for SHUSH_CAPABILITY. -/
def isCapEnvEntry (kv : String × String) : Bool :=
  kv.1 == envCapKey

/-- Models withCapabilityEnv in client_agent.go: strips any existing
    SHUSH_CAPABILITY entries and appends exactly one (SHUSH_CAPABILITY, cap). -/
def withCapabilityEnv (env : List (String × String)) (cap : String) : List (String × String) :=
  env.filter (fun kv => !isCapEnvEntry kv) ++ [(envCapKey, cap)]

/-- Models ResolveCapability precedence: flag > env > empty. -/
def resolveCapability (flagCap envCap : String) : String :=
  if flagCap ≠ "" then flagCap else envCap

private theorem countP_filter_neg {α : Type} (p : α → Bool) (xs : List α) :
    (xs.filter (fun x => !p x)).countP p = 0 := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : p x
    · simp [List.filter, List.countP_cons, h, ih]
    · simp [List.filter, h, ih]

/-- withCapabilityEnv always produces a child environment containing
    EXACTLY ONE SHUSH_CAPABILITY entry, regardless of input duplicates. -/
theorem withCapabilityEnv_count_one (env : List (String × String)) (cap : String) :
    (withCapabilityEnv env cap).countP isCapEnvEntry = 1 := by
  unfold withCapabilityEnv
  rw [List.countP_append, countP_filter_neg]
  simp [List.countP_cons, List.countP_nil, isCapEnvEntry]

/-- Every non-capability environment variable is preserved by withCapabilityEnv. -/
theorem withCapabilityEnv_preserves_other (env : List (String × String)) (cap : String)
    (kv : String × String) (hmem : kv ∈ env) (hne : isCapEnvEntry kv = false) :
    kv ∈ withCapabilityEnv env cap := by
  unfold withCapabilityEnv
  simp [List.mem_append, List.mem_filter, hmem, hne]

theorem resolveCapability_flag_precedence (flagCap envCap : String) (h : flagCap ≠ "") :
    resolveCapability flagCap envCap = flagCap := by
  simp [resolveCapability, h]

theorem resolveCapability_env_fallback (envCap : String) :
    resolveCapability "" envCap = envCap := by
  simp [resolveCapability]

end ShushFormal
