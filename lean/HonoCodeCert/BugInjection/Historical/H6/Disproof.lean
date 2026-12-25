/-
  BugInjection H6 Disproof — Operational reachability refutation of reverted `bodyLimit()`
  (`GHSA-39q9-qp46-w8xg`) using `ConstellationCore.BugCert.obsSys_buggy_refutes_safe_of_reach`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.ValidatorBodyBounds
import HonoCodeCert.BugInjection.Historical.H6.Witness

namespace HonoCodeCert.BugInjection.Historical.H6

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (∀ os, Reachable (hcBodyLimitSysBuggyH6 limitW) os → noViolation os) :=
  obsSys_buggy_refutes_safe_of_reach buggy_reaches_multi_chunk_retention rfl ReachableFrom.refl

theorem buggy_violates_tier1_buf_bound :
    ¬ H6BodyLimitRamSpec after2BuggyCoreW.maxLimit after2BuggyCoreW.retainedBufCount
        after2BuggyCoreW.peakRetainedBytes after2BuggyCoreW.totalReceived after2BuggyCoreW.accepted := by
  intro h
  have hBuf : (2 : Nat) ≤ 1 := h.1
  cases hBuf with
  | step h1 => cases h1

end HonoCodeCert.BugInjection.Historical.H6
