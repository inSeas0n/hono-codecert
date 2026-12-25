# BugInjection Slot `H1` (GHSA-656w-x92q-369m)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/router/trie-router/node.ts`, `src/router/trie-router/router.ts`, `src/router/pattern-router/router.ts`
- **Reverse Patch:** `patches/H1_revert.diff` (`SHA-256: 2031e34d6191cbbbbf10055a30624c96e7e0d931e562b35bdd872444b6affe22`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H1.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H1_PROTO_METHOD_AND_PARAM_POLLUTION`
- **Summary:** TrieRouter __proto__ HTTP method Object.prototype pollution, :__proto__ param, and regex backreferences.
