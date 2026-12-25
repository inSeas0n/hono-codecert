# BugInjection Slot `H5` (GHSA-fp85-3h2p-83r3)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/validator/validator.ts`
- **Reverse Patch:** `patches/H5_revert.diff` (`SHA-256: 662ce52e9a34566c3d1169217fc10e4e4e15b68a81a5d464758954ede8289485`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H5.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H5_VALIDATOR_MULTI_MEDIA_BYPASS`
- **Summary:** validator() pre-v5.0.5 (v5.0.3) full-header quoted-comma regex backtracking & parameter comma misparse (GHSA-fp85-3h2p-83r3; Lean also proves GHSA-j3r2 multi-media-type rejection).
