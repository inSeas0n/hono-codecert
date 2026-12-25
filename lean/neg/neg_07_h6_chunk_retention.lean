/-
  Negative Control `neg_07_h6_chunk_retention.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H6.Witness

open HonoCodeCert.Spec.P3 HonoCodeCert.BugInjection.Historical.H6

theorem neg_07_must_fail : hcBodyLimitViolation after2BuggyCoreW = false := by decide
