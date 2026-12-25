/-
  BugInjection M2 Disproof — Mutant `bodyLimit()` accepts chunked bodies exceeding `maxLimit`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.ValidatorBodyBounds
import HonoCodeCert.BugInjection.Mutants.M2.Witness

namespace HonoCodeCert.BugInjection.Mutants.M2

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (∀ os, Reachable (hcBodyLimitSysBuggyM2 limitM2W) os → noViolation os) :=
  obsSys_buggy_refutes_safe_of_reach mutant_reaches_overflow_accept rfl ReachableFrom.refl

theorem mutant_violates_tier1_limit :
    ¬ H6BodyLimitRamSpec overflowM2CoreW.maxLimit overflowM2CoreW.retainedBufCount
        overflowM2CoreW.peakRetainedBytes overflowM2CoreW.totalReceived overflowM2CoreW.accepted := by
  intro h
  have hRej : overflowM2CoreW.accepted = false := h.2.2 (by decide)
  cases hRej

end HonoCodeCert.BugInjection.Mutants.M2
