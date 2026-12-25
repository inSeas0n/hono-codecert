/-
  BugInjection M2 Witness (Structural Mutant):
  `bodyLimit()` omits `if (size > maxSize) return onError(c)` in the lengthless chunk loop.
-/
import HonoCodeCert.Spec.ValidatorBodyBounds

namespace HonoCodeCert.BugInjection.Mutants.M2

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert

def limitM2W : Nat := 1024

def initM2CoreW : BodyLimitState :=
  { maxLimit := limitM2W, totalReceived := 0, retainedBufCount := 0, peakRetainedBytes := 0, accepted := true }

def overflowM2CoreW : BodyLimitState :=
  { maxLimit := limitM2W, totalReceived := 2048, retainedBufCount := 1, peakRetainedBytes := 2048, accepted := true }

theorem mutant_reaches_overflow_accept :
    Reachable (hcBodyLimitSysBuggyM2 limitM2W) ⟨overflowM2CoreW, true⟩ := by
  have h0 : Reachable (hcBodyLimitSysBuggyM2 limitM2W) ⟨initM2CoreW, false⟩ :=
    Reachable.init ⟨rfl, rfl⟩
  exact Reachable.step h0 ⟨BodyLimitStepBuggyM2.acceptUnchecked initM2CoreW 2048 rfl, rfl⟩

end HonoCodeCert.BugInjection.Mutants.M2
