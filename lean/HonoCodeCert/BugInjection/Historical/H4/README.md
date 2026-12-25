# BugInjection Slot `H4` (GHSA-74fm-fwc7-3fwp)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/middleware/serve-static/index.ts`
- **Reverse Patch:** `patches/H4_revert.diff` (`SHA-256: 1c890a230d9b9fbd132ed3d4afed112887da5364514fde3e04a39ec15e32b02e`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H4.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H4_SERVESTATIC_DOUBLE_DECODE_TRAVERSAL`
- **Summary:** serveStatic double-decoding under allowPercentInPath and unchecked rewriteRequestPath traversal.
