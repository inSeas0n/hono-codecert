/-
  BugInjection M2 NonVacuity — Separates clean `bodyLimit()` from overflow-accepting mutant M2.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.ValidatorBodyBounds
import HonoCodeCert.BugInjection.Mutants.M2.Witness

namespace HonoCodeCert.BugInjection.Mutants.M2

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open HonoCodeCert.Proofs.P3

theorem clean_rejects_chunked_overflow :
    (hcRunBodyLimitClean 1024 [2048]).accepted = false := rfl

theorem clean_and_mutant_separate_m2 :
    (∀ os, Reachable (hcBodyLimitSysClean limitM2W) os → noViolation os) ∧
    ¬ (∀ os, Reachable (hcBodyLimitSysBuggyM2 limitM2W) os → noViolation os) :=
  ⟨h6_clean_obs_safe limitM2W,
   obsSys_buggy_refutes_safe_of_reach mutant_reaches_overflow_accept rfl ReachableFrom.refl⟩

end HonoCodeCert.BugInjection.Mutants.M2
