# Changelog

All notable changes to SecureGaurd. Dates are IST. The 20-day transformation program ran 14 Nov – 3 Dec 2026; its per-day audit docs live under `docs/`.

## [Unreleased — 20-day program end, 3 Dec 2026]

### Fixed

- Classifier test stale import: `test_shap.py` imported `feature_cols` from `predict`, which no longer exports it — now imports `FEATURE_COLS` from `feature_schema` (the single source of truth `predict.py` itself uses). Test-only change; CI `python-tests` job is the verification.

### Added

- `docs/FINAL_AUDIT_REPORT.md` — final audit: gate NOT PASSED (29/12/2/0/3), release recommendation NO-GO, CI verdicts, acceptance-criteria scorecard.
- `docs/RELEASE_CHECKLIST.md` — release blockers with owners and exact next steps.
- `docs/PRODUCTION_READINESS_REPORT.md` — readiness by pillar, RTO 4 h / RPO 24 h targets, backup cadence.
- `docs/FINAL_PROJECT_REPORT.md` — competitor comparison, architecture before/after, completed vs blocked features, test results, ML evaluation, deployment status.
- `CHANGELOG.md` (this file).

### Changed

- `README.md` — "Current status & known limits" rewritten for the program end: gate verdict, CI status, what is done and what is not; stale "no backup has been taken" line corrected (first backup + trial restore done 24 Nov).

## [2026-12-02] — Day 19: production hardening

### Added

- `.github/workflows/test.yml` — CI test workflow: backend-unit (10-file offline batch), python-tests (classifier + ranker unittest), frontend-build (build + lint). First run 1 Dec: backend-unit SUCCESS; frontend-build FAILED (12 ESLint errors); python-tests FAILED (1 error, stale import — fixed 3 Dec).
- Keepalive: classifier health ping + failure step opening a deduplicated GitHub issue on backend health-check failure; explicit workflow permissions.

### Changed

- `docs/PRODUCTION_HARDENING.md` (new), `docs/SECURITY_GATE_REPORT.md` (Day 19 addendum), `README.md` (status line).

### Known issues (new)

- Keepalive fires ~2–4×/day against a 10-minute schedule; 13.5 h gap spanned the 30 Nov outage. UptimeRobot is the durable fix (owner step).
- Backend outage 30 Nov (Render `no-server` 404) resolved with no known owner action; cause undetermined.

## [2026-12-01] — Day 18: full testing

### Added

- `docs/TESTING_AUDIT.md` — test inventory (21 node:test files, 28 ad-hoc scripts, 6 Python tests, 0 frontend tests, 0 E2E framework), Phase 6 E2E map (0/20 steps), findings T1–T10.

### Known issues (new)

- Backend down (L1, CRITICAL, live): Render `no-server` 404 on all paths. Resolved 2 Dec (see Day 19).

## [2026-11-30] — Day 17: SEO / AEO / GEO and performance

### Added

- `docs/SEO_AEO_GEO_PERFORMANCE.md` — screenshot-02 audit (7/20 items present), Lighthouse mobile 92/81/96/100, findings S1–S10.

### Known issues (new)

- S1 (HIGH): hero stats "10M+ vulnerabilities / 50K+ repos / 99.9% uptime SLA / <50ms scan" are fabricated — no data source.

## [2026-11-29] — Day 16: website completion

### Added

- `docs/WEBSITE_COMPLETION_AUDIT.md` — screenshots 01+05 audit (20/31 present), findings W1–W8.

### Fixed

- Invite-inspect 500 on an invalid token now returns 404 (Day 15 finding F1, fixed live).

## [2026-11-28] — Day 15: enterprise completion

### Added

- `docs/ENTERPRISE_AUDIT.md` — RBAC/SSO/billing/invitations/audit-logs/compliance/notifications verified.

### Fixed

- ARTEX F01 (ReDoS), F02 (SSRF), F03 (webhook signature) fixed and pushed; invitation 404 and webhook 401 paths live-verified.

## [2026-11-27] — Day 14: dashboard and UX

### Added

- `docs/DASHBOARD_UX_AUDIT.md` — screenshot-04 audit (9/20 patterns present, 9 missing).

## [2026-11-26] — Day 13: background architecture

### Added

- `docs/BACKGROUND_ARCHITECTURE_AUDIT.md` — queue/worker architecture verified real; 7 gaps G1–G7, all open.

## [2026-11-25] — Day 12: repository integrations

### Added

- `docs/REPOSITORY_INTEGRATIONS_AUDIT.md` — GitHub OAuth live; GitLab code-only; webhooks code-verified, zero tests; private cloning does NOT exist.
- SEC-31 Step E dry-run passed on scratch data (17 policies / 14 tables).

### Changed

- Gate recount settled: 29 PASS / 12 PARTIAL / 2 FAIL / 0 BLOCKED / 3 N/A.

## [2026-11-24] — Day 11: authentication and authorization (gate support)

### Fixed

- Strict id params: `parseIdParam` wired at 25 sites across 10 files (SEC-18/SEC-22 → PASS).
- Turnstile script URL corrected; CAPTCHA live (SEC-34 → PASS).
- First database backup taken + trial restore passed (SEC-32 → PASS).

## [2026-11-23] — Day 10: ML and AI intelligence (gate support)

### Fixed

- 3 OSV findings via npm `overrides` (minimatch, glob, effect) — OSV re-scan 589 packages, 0 vulnerable (SEC-13 → PASS on OSV).
- Auth audit logging (`logAuthEvent`) added; shared validation wired into 13 route files.

### Added

- Load tests to 500 concurrent (scan submit p95 3,652 ms, 501/501 completed).

## [2026-11-22] — Day 9: dependency and supply-chain security (gate support)

### Added

- SEC-31 role-switch pack (`docs/SEC31_ROLE_SWITCH.md`, not applied — needs owner present).

## [2026-11-21] — Day 8: scanning engine (gate support)

### Added

- SEC-31 live-state verification (Supabase SQL Editor): `secureguard_app` exists, 20 permissive policies, 0 tenant-scoped.

## [2026-11-20] — Day 7: database security and security gate

### Added

- `docs/DATABASE_SECURITY.md`, `docs/SECURITY_GATE_REPORT.md` — **gate: NOT PASSED** (29/12/2/0/3 at the Day 12 recount; 24/15/4/3 on the day).

### Changed

- Phase 4 features frozen until the gate passes (rule held for the rest of the program).

## [2026-11-19] — Day 6: backend security

### Added

- Scan queue + cache (BullMQ/Redis with in-process fallback), worker thread pool, org-scoped cache; Gemini fix generation verified working; Razorpay test-mode verified; real repo scans proven (Repo 25).

## [2026-11-18] — Day 5: authentication and authorization

### Added

- `docs/AUTH_AND_AUTHORIZATION.md`; OAuth Google + GitHub verified live.

## [2026-11-17] — Day 4: secrets and infrastructure security

### Added

- `docs/SECRETS_AND_INFRASTRUCTURE.md`, `docs/DEPENDENCY_VULNERABILITIES.md`; Gitleaks full-history scan; JWT rotation confirmed (128 vs 38 chars).

## [2026-11-16] — Day 3: threat modeling

### Added

- `docs/THREAT_MODEL.md`, `docs/SECURITY_HARDENING_CHECKLIST.md` (46 items, verified with evidence — never a reel checkmark copied as PASS).

## [2026-11-15] — Day 2: competitor research

### Added

- `docs/COMPETITOR_RESEARCH.md` (8 competitors, capability matrix), `docs/PRODUCT_DIFFERENTIATION.md`.

## [2026-11-14] — Day 1: repository intelligence

### Added

- `docs/MASTER_PROJECT_AUDIT.md` — complete repository mapping, architecture audit, technical debt inventory, actual feature verification.

## Prior work (before the program)

- Phase 2+3 program (24 Oct – 2 Nov 2026) complete: see `README.md` "What shipped".
- Security audit 8 Nov 2026: 25 fixes done and pushed.
