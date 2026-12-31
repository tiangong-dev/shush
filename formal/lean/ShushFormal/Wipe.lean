/-
  ShushFormal/Wipe.lean
  Formal specification and proofs for memory wiping (wipe.go: Wipe).
-/

namespace ShushFormal

/-- Pure functional model of shush.Wipe: overwrites every byte with 0. -/
def wipe (data : List UInt8) : List UInt8 :=
  data.map (fun _ => (0 : UInt8))

theorem wipe_nil : wipe [] = [] := rfl

theorem wipe_length (data : List UInt8) : (wipe data).length = data.length := by
  simp [wipe]

theorem wipe_all_zero (data : List UInt8) : ∀ b ∈ wipe data, b = (0 : UInt8) := by
  intro b hb
  simp [wipe] at hb
  exact hb.2.symm

theorem wipe_getElem (data : List UInt8) (i : Nat) (h : i < (wipe data).length) :
    (wipe data)[i] = (0 : UInt8) := by
  simp [wipe]

theorem wipe_idempotent (data : List UInt8) : wipe (wipe data) = wipe data := by
  induction data with
  | nil => rfl
  | cons x xs ih =>
    simp [wipe] at ih ⊢

end ShushFormal
