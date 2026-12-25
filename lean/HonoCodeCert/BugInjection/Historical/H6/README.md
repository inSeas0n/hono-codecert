# BugInjection Slot `H6` (GHSA-39q9-qp46-w8xg)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/middleware/body-limit/index.ts`
- **Reverse Patch:** `patches/H6_revert.diff` (`SHA-256: aa00bef512a5d38392c61d7724e366319e19782899287091898ceb647dc821e2`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H6.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H6_BODYLIMIT_CHUNK_ARRAY_RETENTION`
- **Summary:** bodyLimit() retaining every transfer chunk array in memory on tiny chunk streams.
