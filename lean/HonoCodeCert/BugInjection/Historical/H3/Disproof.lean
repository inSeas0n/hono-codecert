/-
  BugInjection H3 Disproof — Reverted `TrieRouter`/`LinearRouter` violate `H3RouterEquivSpec`
  across all three clauses (`GHSA-4g8q`, `GHSA-w7f3`, `GHSA-wc4m`).
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.RouterStaticConfinement
import HonoCodeCert.BugInjection.Historical.H3.Witness

namespace HonoCodeCert.BugInjection.Historical.H3

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P2
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ H3RouterEquivSpec trailingSlashInputW.hasEmptyMidSeg
        (hcCanonicalMatch trailingSlashInputW)
        (hcTrieMatchBuggy trailingSlashInputW)
        (hcLinearMatchBuggy trailingSlashInputW) := by
  intro h
  have ht : false = true := h.1
  cases ht

theorem buggy_empty_wildcard_not_safe :
    ¬ H3RouterEquivSpec emptyMidWildcardInputW.hasEmptyMidSeg
        (hcCanonicalMatch emptyMidWildcardInputW)
        (hcTrieMatchBuggy emptyMidWildcardInputW)
        (hcLinearMatchBuggy emptyMidWildcardInputW) := by
  intro h
  have ht : true = false := h.1
  cases ht

theorem buggy_linear_longer_not_safe :
    ¬ H3RouterEquivSpec longerAlternationInputW.hasEmptyMidSeg
        (hcCanonicalMatch longerAlternationInputW)
        (hcTrieMatchBuggy longerAlternationInputW)
        (hcLinearMatchBuggy longerAlternationInputW) := by
  intro h
  have hl : false = true := h.2.1
  cases hl

theorem buggy_not_forall_equiv :
    ¬ (∀ inp, decide (hcTrieMatchBuggy inp = hcCanonicalMatch inp) = true) :=
  disproof_forall_bool
    (fun inp => decide (hcTrieMatchBuggy inp = hcCanonicalMatch inp))
    trailingSlashInputW rfl

end HonoCodeCert.BugInjection.Historical.H3
