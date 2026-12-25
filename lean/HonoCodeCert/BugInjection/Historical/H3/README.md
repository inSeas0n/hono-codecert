# BugInjection Slot `H3` (GHSA-4g8q-x826-x59j)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/utils/url.ts`, `src/router/trie-router/node.ts`, `src/router/linear-router/router.ts`
- **Reverse Patch:** `patches/H3_revert.diff` (`SHA-256: 93c65cac4473797130a93fa54afe73bd577bcdc40be0264cdcc7bcb60912dfb7`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H3.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H3_ROUTER_MATCH_MISMATCH_BYPASS`
- **Summary:** TrieRouter constrained-param trailing-slash miss, empty middle-wildcard match, and LinearRouter shorter match.
