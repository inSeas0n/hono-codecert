# BugInjection Slot `M2` (MUTANT-M2-BODYLIMIT-CHUNKED-OVERFLOW)

- **Category:** `mutant`
- **Target Upstream Files:** `src/middleware/body-limit/index.ts`
- **Reverse Patch:** `patches/M2_revert.diff` (`SHA-256: 53f933e3243d71c178427a9759b439fc2c3a5edf94810aeaddaa0d574ae18a11`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Mutants.M2.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_M2_BODYLIMIT_CHUNKED_OVERFLOW_MUTANT`
- **Summary:** Structural mutant omitting streaming chunk size > maxSize guard when Content-Length is absent.
