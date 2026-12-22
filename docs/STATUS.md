# SecureGuard — Current Status

**Last updated: 2026-12-20.** This page is the single current-status source.
Dated reports elsewhere in `docs/` are historical records; where they
conflict with this page, this page wins.

## Verdict

**Demo / staging-grade. Not a production launch. Release: NO-GO.**

Security gate: **31 PASS / 12 PARTIAL / 0 FAIL / 3 N/A**
([gate report](SECURITY_GATE_REPORT.md)). **SEC-03 closed
2026-12-20**: the credentials committed to git history in April 2026
(`backend/.env`, commit `e1e3dc9`) are both dead — the JWT secret was
rotated 2026-11-08, and the legacy MongoDB user `glanexus_admin` was
deleted in Atlas on 2026-12-20 along with its paused `gla-nexus`
cluster (the app runs on Supabase PostgreSQL; MongoDB was never used
by SecureGuard). Residual, stated plainly: the dead values remain
visible in git history; the owner declined a history rewrite, so the
values are inert but not erased. No FAIL remains; the 12 PARTIALs and
staging-grade hosting are why this is still not a production launch.

SEC-31 (tenant isolation) closed 2026-12-20: two-organization
integration suite (7/7) runs in CI against real PostgreSQL with the
actual RLS policies, the migration is applied in production
(17 tenant policies, 0 permissive, 14 tables RLS+FORCE), and a live
smoke test passed. Residuals, stated plainly: a live two-account
matrix on production has not been run (evidence is CI two-org on the
identical migration + production policy counts + smoke), the
export-feedback operator path returns 503 under RLS pending a design
decision, and the `User` table has no RLS by design (login lookup).
Supabase advisor criticals `rls_disabled_in_public` +
`sensitive_columns_exposed` (alert 2026-12-22) traced to the 6 non-RLS
tables still carrying Supabase default `anon`/`authenticated` PostgREST
grants — the app never uses the Data API. Fix is two-layer: revoke those
grants AND enable RLS on the 6 tables with an `app_full_access` policy
scoped to `secureguard_app` only (role-matched, so pre-auth login is
unaffected; grant revocation alone would not clear the RLS lint).
Migration
`20261223_revoke_anon_postgrest` applied in the Supabase SQL Editor on
2026-12-23: verify query returned 0 anon/authenticated grants,
Advisors → Security shows 0 errors (both criticals cleared; 31 unrelated
warnings remain), and a live login test passed with the dashboard
loading real data.

## Live deployment

| Piece | URL | Notes |
|---|---|---|
| Frontend | https://secureguard-main.vercel.app | Vercel |
| Backend | https://securegaurd.onrender.com | Render free tier; cold start after idle (~44s); `GET /health` |
| FP classifier | https://secureguard-classifier.onrender.com | Render free tier; cold start ~60s |
| Database | Supabase PostgreSQL 17 | RLS enforced (see above) |

## Tests (2026-12-20)

- Backend offline suite: **107/107** (`npm test`, incl. 10 Next.js specialist rule tests added 2026-12-22).
- Tenant isolation: **7/7** in CI on real PostgreSQL (two orgs, SQL +
  API layers: repos, scans, findings, reports, SBOMs, API keys).
- Classifier unit tests **37/37**, severity ranker **12/12**.
- Auth integration suite (register/verify/login/refresh/logout, RBAC,
  API-key scopes) **6/6 green in CI** against disposable PostgreSQL
  (20 Dec 2026).
- Browser core journey (Playwright: sign in -> scan -> resolve ->
  rescan, seeded repo row; connect step substituted, see
  backend/tests/journeySeed.js) **green in CI 20 Dec 2026** (Tests
  #32, all 5 jobs success).
- Frontend unit tests: still none; lint + build green in CI.
- The API-level scan E2E test uses an in-memory Prisma stand-in; the
  tenant suite above is the real-database coverage.

## Classifier truth (traced to artifacts)

Source of truth:
`SecureGuard-main/backend/services/fp-classifier/model_metadata.json` and
`datasets/day8/evaluation_report_v3.json`.

- Current model: **`v3_real`**, trained 2026-10-23, binaries committed
  (`958dac3`). Thresholds are still the v2 calibration (default 0.70);
  conformal recalibration for v3 has not been done.
- Dataset: **222 expert-labeled real findings (38 REAL / 184 FP)** from
  14 public Node.js repos. No synthetic rows in v3 training; the
  earlier v1 model was trained on 8,000 synthetic rows and scored
  0.5333 accuracy on the same real test split.
- Split: stratified random 60/20/20 (train 133 / dev 44 / test 45,
  test has only **8 REAL**). It is **not** split by repository, so
  similar code can appear in train and test.
- Scores on that 45-finding test split: first pass accuracy **0.9556**
  (precision/recall 0.875, 1 missed REAL); second pass **1.0** after
  retraining with dev-error feedback — the same test split was reused,
  so 1.0 is **not** a clean held-out result.
- **Neither number is proof of production accuracy.** The dataset is
  small, single-labeler, and random-split.
- **Suggestion-only since 2026-12-20:** verdicts attach as
  `ml_prediction` hints; findings always stay open until a human
  triages. Leave-one-repo-out evaluation
  ([`docs/CLASSIFIER_EVALUATION.md`](CLASSIFIER_EVALUATION.md)): recall
  0.632 [0.473, 0.766], precision 0.727 [0.558, 0.849], **14 of 38 REAL
  findings missed** on unseen repos — auto-hide would bury real issues.

The older `v2_real` (65-finding dataset) numbers in
`SecureGuard-main/docs/fp-classifier.md` are historical; that file now
points here for current state.

## Billing and compliance

- Billing is **Razorpay test mode only** (PRO ₹4,000/mo, ENTERPRISE
  ₹25,000/mo). No live payments; live billing waits on owner KYC.
- Compliance reports (SOC 2 / HIPAA / PCI-DSS / GDPR mappings) are
  **reports, not certification**. Nothing here certifies compliance.

## Positioning (2026-12-22)

Node/Next.js specialist, not a generalist scanner: 6 Next.js rules
(NEXT-001..006, `backend/utils/nextjsScanner.js`) on top of the generic
SAST/IaC/API packs. Honest limits: auth detection is name-based,
middleware matcher analysis is not implemented, and no pilot user has
validated the pack yet.

## Known residuals

- SEC-03 dead values remain in git history (above); purge declined by owner.
- No frontend unit tests; auth (6/6) + browser journey suites green in CI.
- Classifier is suggestion-only (above); auto-hide returns only after
  independently labeled, repo-split evaluation earns it.
- Export-feedback 503 under RLS; `User` table without RLS by design.
- Free-tier cold starts; keepalive unreliable; no uptime monitor.
- Jira/CI integrations exist in code but are paused and not
  live-verified end to end; landing copy does not claim them.
