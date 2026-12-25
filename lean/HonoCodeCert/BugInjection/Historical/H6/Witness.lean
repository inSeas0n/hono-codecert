/-
  BugInjection H6 Witness (`GHSA-39q9-qp46-w8xg`):
  Reverted `bodyLimit()` pushes every tiny chunk into `chunks[]`, reaching `retainedBufCount = 2 > 1`.
-/
import HonoCodeCert.Spec.ValidatorBodyBounds

namespace HonoCodeCert.BugInjection.Historical.H6

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert

def limitW : Nat := 1024

def initCoreW : BodyLimitState :=
  { maxLimit := limitW, totalReceived := 0, retainedBufCount := 0, peakRetainedBytes := 0, accepted := true }

def after1CoreW : BodyLimitState :=
  { maxLimit := limitW, totalReceived := 1, retainedBufCount := 1, peakRetainedBytes := 1, accepted := true }

def after2BuggyCoreW : BodyLimitState :=
  { maxLimit := limitW, totalReceived := 2, retainedBufCount := 2, peakRetainedBytes := 2, accepted := true }

theorem buggy_reaches_multi_chunk_retention :
    Reachable (hcBodyLimitSysBuggyH6 limitW) ⟨after2BuggyCoreW, true⟩ := by
  have h0 : Reachable (hcBodyLimitSysBuggyH6 limitW) ⟨initCoreW, false⟩ :=
    Reachable.init ⟨rfl, rfl⟩
  have h1 : Reachable (hcBodyLimitSysBuggyH6 limitW) ⟨after1CoreW, false⟩ :=
    Reachable.step h0 ⟨BodyLimitStepBuggyH6.pushChunk initCoreW 1 rfl (by decide), rfl⟩
  exact Reachable.step h1 ⟨BodyLimitStepBuggyH6.pushChunk after1CoreW 1 rfl (by decide), rfl⟩

end HonoCodeCert.BugInjection.Historical.H6
