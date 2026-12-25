# BugInjection Slot `H2` (GHSA-35wx-x9pq-979x)

- **Category:** `historical_cve`
- **Target Upstream Files:** `src/utils/url.ts`, `src/middleware/mount/index.ts`, `src/utils/mount.ts`
- **Reverse Patch:** `patches/H2_revert.diff` (`SHA-256: f0d609e0307264df2ce120f0655e8b2d0ada44d84bb652fde16ad5be0660742b`)
- **Lean Disproof Theorem:** `HonoCodeCert.BugInjection.Historical.H2.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H2_MOUNT_AND_GETPATH_PREFIX_BYPASS`
- **Summary:** mount() trailing /* prefix escape and getPath() dropping first segment on scheme-less URLs.
