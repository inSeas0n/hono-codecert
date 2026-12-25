# BugInjection Slot `H7` (GHSA-mw99-gmf7-9h45)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/hono-base.ts`, `src/middleware/method-override/index.ts`
- **Reverse Patch:** `patches/H7_revert.diff` (`SHA-256: acda9415b79a495f887779e977f94dbdccc5c6960bec10bc9021ea1e479cc7b5`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H7.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H7_HEAD_BODY_LEAK_AND_METHOD_OVERRIDE`
- **Summary:** Hono leaking uncancelled GET response stream on HEAD and methodOverride overriding HEAD/OPTIONS.
