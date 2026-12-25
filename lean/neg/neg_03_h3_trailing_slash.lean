/-
  Negative Control `neg_03_h3_trailing_slash.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H3.Witness

open HonoCodeCert.Spec.P2 HonoCodeCert.BugInjection.Historical.H3

theorem neg_03_must_fail : hcTrieMatchBuggy trailingSlashInputW = hcCanonicalMatch trailingSlashInputW := by decide
