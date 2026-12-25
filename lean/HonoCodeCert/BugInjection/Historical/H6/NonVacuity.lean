/-
  BugInjection H6 NonVacuity — Separates clean `bodyLimit()` observed transition system
  from reverted chunk-retaining H6 via `ConstellationCore.BugCert.obsSys_clean_and_buggy_separate`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.ValidatorBodyBounds
import HonoCodeCert.BugInjection.Historical.H6.Witness

namespace HonoCodeCert.BugInjection.Historical.H6

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open HonoCodeCert.Proofs.P3

theorem clean_coalesces_tiny_chunks :
    (hcRunBodyLimitClean 1024 [1, 1, 1, 1]).retainedBufCount = 1 ∧
    (hcRunBodyLimitClean 1024 [1, 1, 1, 1]).totalReceived = 4 ∧
    (hcRunBodyLimitClean 1024 [1, 1, 1, 1]).accepted = true := ⟨rfl, rfl, rfl⟩

theorem clean_and_buggy_separate_h6 :
    (∀ os, Reachable (hcBodyLimitSysClean limitW) os → noViolation os) ∧
    ¬ (∀ os, Reachable (hcBodyLimitSysBuggyH6 limitW) os → noViolation os) :=
  ⟨h6_clean_obs_safe limitW,
   obsSys_buggy_refutes_safe_of_reach buggy_reaches_multi_chunk_retention rfl ReachableFrom.refl⟩

end HonoCodeCert.BugInjection.Historical.H6
