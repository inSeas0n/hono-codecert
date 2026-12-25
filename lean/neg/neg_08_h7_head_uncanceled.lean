/-
  Negative Control `neg_08_h7_head_uncanceled.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H7.Witness

open HonoCodeCert.Spec.P4 HonoCodeCert.BugInjection.Historical.H7

theorem neg_08_must_fail : hcH7Violation afterHeadBuggyCoreW = false := by decide
