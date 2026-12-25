# BugInjection Slot `M1` (MUTANT-M1-LINEAR-PROTO-PARAM)

- **Category:** `mutant`
- **Target Upstream Files:** `src/router/linear-router/router.ts`
- **Reverse Patch:** `patches/M1_revert.diff` (`SHA-256: fa0f451420292edc0caffafa6829af7ae1891da71529d106dec821010e464c9d`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Mutants.M1.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_M1_LINEAR_ROUTER_PROTO_PARAM_MUTANT`
- **Summary:** Structural mutant removing hasProtoParam guard in LinearRouter.add().
