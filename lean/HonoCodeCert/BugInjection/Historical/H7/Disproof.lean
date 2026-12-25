/-
  BugInjection H7 Disproof — Operational reachability refutation of reverted `HEAD` leak
  (`GHSA-mw99-gmf7-9h45`) and `OPTIONS` override (`7b23ea055eae`).
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.HttpSemanticsCrypto
import HonoCodeCert.BugInjection.Historical.H7.Witness

namespace HonoCodeCert.BugInjection.Historical.H7

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P4
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (∀ os, Reachable (hcH7SysBuggy .head true true) os → noViolation os) :=
  obsSys_buggy_refutes_safe_of_reach buggy_reaches_head_leak rfl ReachableFrom.refl

theorem buggy_options_not_safe :
    ¬ (∀ os, Reachable (hcH7SysBuggy .options false true) os → noViolation os) :=
  obsSys_buggy_refutes_safe_of_reach buggy_reaches_options_override rfl ReachableFrom.refl

end HonoCodeCert.BugInjection.Historical.H7
