/-
  Negative Control `neg_06_h5_quadratic_quotes.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H5.Witness

open HonoCodeCert.Spec.P3 HonoCodeCert.BugInjection.Historical.H5

theorem neg_06_must_fail : (hcEvalH5Buggy multiQuoteMediaInputW).steps ≤ 2 * (hcEvalH5Buggy multiQuoteMediaInputW).nQuotes + 16 := by decide
