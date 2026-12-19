# Security Policy

SecureGaurd is a **demo / staging-grade** repository security scanner.
It is **not a production launch**: the Day 7 security gate did not pass
(29 PASS / 12 PARTIAL / 2 FAIL / 3 N/A) and the release recommendation
is **NO-GO** until the two owner-gated FAILs below are closed. Do not
rely on it as your only security control.

## Reporting a vulnerability

Please report security issues **privately**, not in a public issue:

- Preferred: GitHub private vulnerability reporting on this repository
  (Security tab → "Report a vulnerability"), if enabled.
- Or email the maintainer: rishabhsharma14426@gmail.com with subject
  `SecureGaurd security report`.

Include what you found, where (file/endpoint), and how to reproduce it.
Please do not test against other people's data or tenants; use your
own account/workspace. There is no bug-bounty program and no payout —
reports are handled on a best-effort basis by a solo maintainer.

## Scope — what SecureGaurd scans

- Static analysis (SAST) of repository source code with built-in rules
  (e.g. SQL injection, XSS, hardcoded secrets patterns) and per-workspace
  custom YAML rules.
- Dependency / SBOM views and compliance reporting over scan findings.
- An ML false-positive classifier and severity ranker that annotate
  findings; custom-rule findings are never suppressed by the ML layer.
- AI-generated fix suggestions (Gemini) for findings.

## Limitations — what it does not do

- It is not a runtime/WAF product: it does not block attacks in
  production traffic.
- Static rules have false positives and false negatives; a clean scan
  is not proof that code is secure.
- The ML classifier was evaluated on a small held-out split (see the
  README's verified-numbers table); treat its scores as advisory.
- Billing runs in Razorpay **test mode only**; no live payments.

## Known release blockers (stated honestly)

- **SEC-03 — secrets in git history.** Historical commits contain
  secrets that still need a history purge and credential rotation
  (owner decision pending). Assume anything ever committed here is
  compromised; do not reuse those credentials anywhere.
- **SEC-31 — tenant RLS enforcement.** Row-level-security enforcement
  for multi-tenant isolation is not fully closed (owner decisions
  pending). Do not store sensitive multi-tenant data in a deployment
  of this code until this is resolved.

Full detail: `docs/FINAL_AUDIT_REPORT.md`,
`docs/RELEASE_CHECKLIST.md`, and the README's
"Current status & known limits" section.
