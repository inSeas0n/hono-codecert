# BugInjection Slot `H8` (commit:990fd654bdb0+aeb5e626edf4)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/utils/cookie.ts`, `src/jsx/streaming.ts`
- **Reverse Patch:** `patches/H8_revert.diff` (`SHA-256: f6e287d6c665b3c0b27e64f3cdf98520cfbced840b3f7ee8c07150ce463c97e7`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H8.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H8_COOKIE_B64_MALLEABILITY_AND_NONCE_XSS`
- **Summary:** Signed cookie non-canonical Base64 signature malleability and unescaped JSX scriptNonce injection.
