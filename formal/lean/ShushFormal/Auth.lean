/-
  ShushFormal/Auth.lean
  Formal specification and proofs for peer-UID and capability authorization
  (server.go: handleConn, ensureSameUID, authorizeCapability).
-/

namespace ShushFormal

structure AuthConfig where
  serverUID  : Nat
  requireCap : Bool
  validCap   : String
  deriving DecidableEq, Repr

structure AuthRequest where
  peerUID : Nat
  cap     : String
  deriving DecidableEq, Repr

inductive AuthResult where
  | ok
  | forbiddenUID
  | capabilityRequired
  | capabilityInvalid
  deriving DecidableEq, Repr

/-- Models ensureSameUID followed by authorizeCapability in server.go. -/
def authorizeRequest (cfg : AuthConfig) (req : AuthRequest) : AuthResult :=
  if req.peerUID ≠ cfg.serverUID then
    .forbiddenUID
  else if !cfg.requireCap then
    .ok
  else if req.cap = "" then
    .capabilityRequired
  else if req.cap = cfg.validCap then
    .ok
  else
    .capabilityInvalid

theorem auth_rejects_foreign_uid (cfg : AuthConfig) (req : AuthRequest)
    (h : req.peerUID ≠ cfg.serverUID) :
    authorizeRequest cfg req = .forbiddenUID := by
  simp [authorizeRequest, h]

theorem auth_allows_any_cap_when_not_required (cfg : AuthConfig) (req : AuthRequest)
    (huid : req.peerUID = cfg.serverUID) (hreq : cfg.requireCap = false) :
    authorizeRequest cfg req = .ok := by
  simp [authorizeRequest, huid, hreq]

theorem auth_rejects_empty_cap_when_required (cfg : AuthConfig) (req : AuthRequest)
    (huid : req.peerUID = cfg.serverUID) (hreq : cfg.requireCap = true) (hcap : req.cap = "") :
    authorizeRequest cfg req = .capabilityRequired := by
  simp [authorizeRequest, huid, hreq, hcap]

theorem auth_rejects_invalid_cap (cfg : AuthConfig) (req : AuthRequest)
    (huid : req.peerUID = cfg.serverUID) (hreq : cfg.requireCap = true)
    (hne : req.cap ≠ "") (hbad : req.cap ≠ cfg.validCap) :
    authorizeRequest cfg req = .capabilityInvalid := by
  simp [authorizeRequest, huid, hreq, hne, hbad]

theorem auth_ok_iff (cfg : AuthConfig) (req : AuthRequest) :
    authorizeRequest cfg req = .ok ↔
      req.peerUID = cfg.serverUID ∧
      (cfg.requireCap = false ∨ (req.cap ≠ "" ∧ req.cap = cfg.validCap)) := by
  unfold authorizeRequest
  by_cases huid : req.peerUID = cfg.serverUID
  · simp only [huid, ne_eq, not_true_eq_false, ↓reduceIte, true_and]
    cases hreq : cfg.requireCap
    · simp
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bool.true_eq_false, false_or]
      by_cases hemp : req.cap = ""
      · simp [hemp]
      · simp only [hemp, ↓reduceIte, ne_eq, not_false_eq_true, true_and]
        by_cases hval : req.cap = cfg.validCap
        · simp [hval]
        · simp [hval]
  · simp [huid]

end ShushFormal
