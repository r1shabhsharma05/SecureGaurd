# SecureGaurd — Current Status

**Last updated: 2026-12-20.** This page is the single current-status source.
Dated reports elsewhere in `docs/` are historical records; where they
conflict with this page, this page wins.

## Verdict

**Demo / staging-grade. Not a production launch. Release: NO-GO.**

Security gate: **30 PASS / 12 PARTIAL / 1 FAIL / 3 N/A**
([gate report](SECURITY_GATE_REPORT.md)). The one remaining FAIL is
**SEC-03** — credentials committed to git history in April 2026
(`backend/.env`, commit `e1e3dc9`). The JWT secret was rotated
2026-11-08 and is dead; a legacy MongoDB user (`glanexus_admin`) still
has to be deleted in Atlas by the owner, after which history will be
purged in a coordinated rewrite. Until then the gate does not pass.

SEC-31 (tenant isolation) closed 2026-12-20: two-organization
integration suite (7/7) runs in CI against real PostgreSQL with the
actual RLS policies, the migration is applied in production
(17 tenant policies, 0 permissive, 14 tables RLS+FORCE), and a live
smoke test passed. Residuals, stated plainly: a live two-account
matrix on production has not been run (evidence is CI two-org on the
identical migration + production policy counts + smoke), the
export-feedback operator path returns 503 under RLS pending a design
decision, and the `User` table has no RLS by design (login lookup).

## Live deployment

| Piece | URL | Notes |
|---|---|---|
| Frontend | https://secureguard-main.vercel.app | Vercel |
| Backend | https://securegaurd.onrender.com | Render free tier; cold start after idle (~44s); `GET /health` |
| FP classifier | https://secureguard-classifier.onrender.com | Render free tier; cold start ~60s |
| Database | Supabase PostgreSQL 17 | RLS enforced (see above) |

## Tests (2026-12-20)

- Backend offline suite: **97/97** (`npm test`).
- Tenant isolation: **7/7** in CI on real PostgreSQL (two orgs, SQL +
  API layers: repos, scans, findings, reports, SBOMs, API keys).
- Classifier unit tests **37/37**, severity ranker **12/12**.
- Auth integration suite (register/verify/login/refresh/logout, RBAC,
  API-key scopes) runs in CI against disposable PostgreSQL; first CI
  run pending at time of writing — not yet evidence.
- Browser core journey (Playwright: sign in -> scan -> resolve ->
  rescan, seeded repo row; connect step substituted, see
  backend/tests/journeySeed.js) runs in CI; first CI run pending.
- Frontend unit tests: still none; lint + build green in CI.
- The API-level scan E2E test uses an in-memory Prisma stand-in; the
  tenant suite above is the real-database coverage.

## Classifier truth (traced to artifacts)

Source of truth:
`SecureGaurd-main/backend/services/fp-classifier/model_metadata.json` and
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
`SecureGaurd-main/docs/fp-classifier.md` are historical; that file now
points here for current state.

## Billing and compliance

- Billing is **Razorpay test mode only** (PRO ₹4,000/mo, ENTERPRISE
  ₹25,000/mo). No live payments; live billing waits on owner KYC.
- Compliance reports (SOC 2 / HIPAA / PCI-DSS / GDPR mappings) are
  **reports, not certification**. Nothing here certifies compliance.

## Known residuals

- SEC-03 open (above) — the gate blocker.
- No frontend unit tests; auth + browser journey suites await first CI run.
- Classifier is suggestion-only (above); auto-hide returns only after
  independently labeled, repo-split evaluation earns it.
- Export-feedback 503 under RLS; `User` table without RLS by design.
- Free-tier cold starts; keepalive unreliable; no uptime monitor.
- Jira/CI integrations exist in code but are paused and not
  live-verified end to end; landing copy does not claim them.
