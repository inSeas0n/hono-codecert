/-
  BugInjection H3 NonVacuity — Separates clean `TrieRouter`/`LinearRouter` from reverted H3.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.RouterStaticConfinement
import HonoCodeCert.BugInjection.Historical.H3.Witness

namespace HonoCodeCert.BugInjection.Historical.H3

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P2
open ConstellationCore.BugCert

theorem clean_matches_trailing_slash :
    hcTrieMatchClean trailingSlashInputW = true ∧
    hcLinearMatchClean longerAlternationInputW = true ∧
    hcTrieMatchClean emptyMidWildcardInputW = false := ⟨rfl, rfl, rfl⟩

theorem clean_ne_buggy_trie_h3 : hcTrieMatchClean ≠ hcTrieMatchBuggy :=
  clean_ne_buggy_of_bool_witness hcTrieMatchClean hcTrieMatchBuggy trailingSlashInputW rfl rfl

theorem clean_ne_buggy_linear_h3 : hcLinearMatchClean ≠ hcLinearMatchBuggy :=
  clean_ne_buggy_of_bool_witness hcLinearMatchClean hcLinearMatchBuggy longerAlternationInputW rfl rfl

end HonoCodeCert.BugInjection.Historical.H3
