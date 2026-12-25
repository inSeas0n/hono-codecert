/-
  BugInjection H7 NonVacuity — Separates clean H7 `HEAD`/`OPTIONS` system from reverted H7.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.HttpSemanticsCrypto
import HonoCodeCert.BugInjection.Historical.H7.Witness

namespace HonoCodeCert.BugInjection.Historical.H7

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P4
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open HonoCodeCert.Proofs.P4

theorem clean_allows_post_override_and_cancels_head :
    (hcEvalH7Clean .post true true).methodOverridden = true ∧
    (hcEvalH7Clean .head true true).bodyCanceled = true ∧
    (hcEvalH7Clean .head true true).methodOverridden = false ∧
    (hcEvalH7Clean .options false true).methodOverridden = false := ⟨rfl, rfl, rfl, rfl⟩

theorem clean_and_buggy_separate_h7 :
    (∀ os, Reachable (hcH7SysClean .head true true) os → noViolation os) ∧
    ¬ (∀ os, Reachable (hcH7SysBuggy .head true true) os → noViolation os) :=
  ⟨h7_clean_obs_safe .head true true,
   obsSys_buggy_refutes_safe_of_reach buggy_reaches_head_leak rfl ReachableFrom.refl⟩

end HonoCodeCert.BugInjection.Historical.H7
