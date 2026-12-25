/-
  BugInjection H7 Witness (`GHSA-mw99-gmf7-9h45`, `7b23ea055eae`):
  `HEAD` leaves response body stream uncancelled AND `methodOverride` overrides `HEAD`/`OPTIONS`.
-/
import HonoCodeCert.Spec.HttpSemanticsCrypto

namespace HonoCodeCert.BugInjection.Historical.H7

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P4
open ConstellationCore.Protocol
open ConstellationCore.BugCert

def initHeadCoreW : HeadOverrideState :=
  { method := .head, hasBodyStream := true, overrideRequested := true,
    dispatched := false, bodyCanceled := false, methodOverridden := false }

def afterHeadBuggyCoreW : HeadOverrideState :=
  { method := .head, hasBodyStream := true, overrideRequested := true,
    dispatched := true, bodyCanceled := false, methodOverridden := true }

def initOptionsCoreW : HeadOverrideState :=
  { method := .options, hasBodyStream := false, overrideRequested := true,
    dispatched := false, bodyCanceled := false, methodOverridden := false }

def afterOptionsBuggyCoreW : HeadOverrideState :=
  { method := .options, hasBodyStream := false, overrideRequested := true,
    dispatched := true, bodyCanceled := false, methodOverridden := true }

theorem buggy_reaches_head_leak :
    Reachable (hcH7SysBuggy .head true true) ⟨afterHeadBuggyCoreW, true⟩ := by
  have h0 : Reachable (hcH7SysBuggy .head true true) ⟨initHeadCoreW, false⟩ :=
    Reachable.init ⟨rfl, rfl⟩
  exact Reachable.step h0 ⟨H7StepBuggy.dispatchBuggy initHeadCoreW rfl, rfl⟩

theorem buggy_reaches_options_override :
    Reachable (hcH7SysBuggy .options false true) ⟨afterOptionsBuggyCoreW, true⟩ := by
  have h0 : Reachable (hcH7SysBuggy .options false true) ⟨initOptionsCoreW, false⟩ :=
    Reachable.init ⟨rfl, rfl⟩
  exact Reachable.step h0 ⟨H7StepBuggy.dispatchBuggy initOptionsCoreW rfl, rfl⟩

end HonoCodeCert.BugInjection.Historical.H7
