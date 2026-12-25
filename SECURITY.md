# Security Policy

## Scope

`HonoCodeCert` (`hono-codecert`) is a defensive formal verification and
bug-reintroduction benchmark suite targeting already-patched 2026 security
advisories and hardening fixes in `honojs/hono` pinned read-only at release tag
`v5.0.5` (tag object `7069a8a5248f9f3e259c52bf71acead0a9a63a4a`, commit
`10314ab3bf8d90105a520dda1090aebeafc322e8`, `MIT`).

All eight historical cases (`H1`–`H8`), two structural mutants (`M1`–`M2`), and
four disjoint Harbor `1.3` seeds (`R1`–`R4`) correspond exclusively to publicly
disclosed, upstream-remediated `hono` vulnerabilities and defense-in-depth
hardening surfaces. This repository contains zero exploit payloads targeting
unpatched code, zero remote scanners, and zero zero-day disclosures
(`status: "CLEAR_PUBLIC_PATCHED_UPSTREAM"`, `auto_embargo_latched: false`,
`zero_day_embargo_triggered: false`).

## Reporting Upstream `honojs/hono` Vulnerabilities

If you discover a new or unpatched security vulnerability in `honojs/hono`,
please report it privately to the upstream Hono maintainers using the official
private vulnerability reporting channels specified by upstream:

- **Upstream Private Vulnerability Reporting (GitHub):** https://github.com/honojs/hono/security/advisories/new
- **Upstream Security Policy & Advisories:** https://github.com/honojs/hono/security
- **Upstream Repository:** https://github.com/honojs/hono

Do **not** open a public GitHub issue or public pull request for an unpatched
upstream `honojs/hono` vulnerability.

## Reporting Issues in This Verification Suite

For bugs in the Lean 4 specifications, proofs, TypeScript parity harness, or
audit scripts in this repository, please contact Jordan D. Endres via
https://jordanendres.com or open an issue on this repository once published.
