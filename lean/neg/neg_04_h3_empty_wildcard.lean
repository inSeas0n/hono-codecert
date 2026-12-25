/-
  Negative Control `neg_04_h3_empty_wildcard.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H3.Witness

open HonoCodeCert.Spec.P2 HonoCodeCert.BugInjection.Historical.H3

theorem neg_04_must_fail : hcTrieMatchBuggy emptyMidWildcardInputW = false := by decide
