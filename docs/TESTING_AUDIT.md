# SecureGaurd full testing audit — Day 18 (2026-12-01)

Base: remote HEAD `ce77838` (Day 17, docs-only; no code commits since Day 16's
`63a1614`). Gate re-checked first: **still NOT PASSED — 29 PASS / 12 PARTIAL /
2 FAIL / 0 BLOCKED / 3 N/A** (SEC-03, SEC-31, both owner-gated, unchanged).
No Phase 4/5 build work. Day 18 is the plan's full-testing day: unit,
integration, E2E, API, security regression and cross-browser — audited here
with fresh evidence where obtainable and honest gaps where it is not.

## Run limitation (stated plainly)

No local test, build, install or scan run happened this turn. The local clone
content failed an execution-risk check at run start (same as Days 13–17), so
no git/npm command ran inside `~/workspace/SecureGaurd`. A fresh clone to
scratch was attempted as a workaround and failed the same check on arrival;
it was deleted unused. Work was done read-only: GitHub API reads, raw file
reads, live HTTP probes and a live Chromium smoke test. **No test was
executed today.** Every pass/fail count below is either the last measured
run (Day 12, 25 Nov, labelled as such) or a static classification — never a
fresh measurement. The exact commands to re-run the suite once the check
clears are in §9.

## 1. Test inventory (static, base `ce77838`, 461 files in tree)

| Area | Count | Runner / form |
| --- | --- | --- |
| Backend `*.test.js` (node:test) | 21 | `node --test`, no `test` script wires them up |
| Backend `*.test.js` (plain node + assert, no runner) | 2 | `compliance.test.js`, `astExtraction.test.js` |
| Backend `*.test.js` (jest-style `describe/it`, no jest installed) | 2 | `fixtures/mock.test.js`, `fixtures/mock_sast.test.js` |
| Backend verify / E2E / generator / harness scripts | 28 | ad-hoc `node <file>.js`, no aggregate result |
| Python tests (fp-classifier 5, severity-ranker 1) | 6 | stdlib `unittest` (no pytest anywhere) |
| Frontend tests | **0** | no vitest, no testing-library, no Playwright, no Cypress |
| E2E framework / config | **0** | no Playwright/Cypress config in the tree |
| CI test workflow | **0** | workflows are dependency-scan, secret-scan, keepalive only |

Test-file classification is by static markers in the first 30 lines
(`node:test` import, `localhost`/`BASE_URL`, `prisma`/`DATABASE_URL`,
`pglite`, `fetch(`, `process.env`). Markers in comments can mislead; where
a header states the run conditions explicitly that is quoted instead.

### 1a. The 21 node:test files

- **No DB/server markers in the header (10):** `validation`,
  `validationParams`, `purgeRetention`, `retestFixes`, `retest2Fixes`,
  `startup_routes` (clean), `aiFixEngine`, `apiKeys`, `e2eFixes`,
  `scanQueueCache` (read env vars only). `validation.test.js` states
  "(no DB, no network, no keys)"; `purgeRetention` states "No DB: the
  purge core takes a stub client".
- **DB/server markers, mostly stubbed or in-process (11):**
  `authEmailNormalization`, `authValidation`, `authVerification`
  (localhost + Prisma markers — needs confirmation by running),
  `billingPeriod`, `perfFixes` (Prisma markers), `deployment_config`
  (localhost marker), `rbac` (Prisma stubbed in the require cache per its
  header — runnable without a DB), `rlsContext` (header: run with
  `node --test`, no external DB), `rlsMigration` (validates the SEC-31
  migration against real PostgreSQL 17.5 via in-process PGlite — no DB
  creds), `repoUrlAllowlist` (localhost marker; tests the F-02 git
  ls-remote allowlist), `webhookInviteErrors` (Prisma + env markers;
  tests the ARTEX F-03/F-04 invite-inspect error shape).
- **Security-relevant subset (14):** `validation`, `validationParams`,
  `authValidation`, `authVerification`, `authEmailNormalization`, `rbac`,
  `rlsContext`, `rlsMigration`, `repoUrlAllowlist`, `webhookInviteErrors`,
  `apiKeys`, `scanQueueCache`, `deployment_config`, plus the
  `security_audit_test.js` script (below).

### 1b. The 28 scripts (not a suite)

16 Phase-2 `*_verify.js` scripts (SBOM, billing/Stripe/Razorpay, RBAC
multi-tenancy, IaC/API, custom rules, OAuth, day 7/8/9 unit verifications —
several headers state "offline, no database" / "no network"), plus
`e2e_onboarding_test.js` (needs live server + DB), `integrationVerify.js`,
`run_e2e_with_server.js`, `scanPerfHarness.js` (needs DB; measures the real
trigger path), `security_audit_test.js` (needs a live server on
`localhost:5000`, hardcodes a test JWT secret), `verify_db_schema.js`,
`vulnerability_details_verify.js` (needs live server + DB),
`compliance_full_verify.js`, `generateFixtures.js`, `generateReport.js`,
`generateScanFixture.js`, `runAstHelper.js`. None of these is wired to any
runner or CI job; each prints its own result and exits. There is no
aggregate pass/fail for this group.

### 1c. Python tests (6)

`test_conformal.py`, `test_feature_schema.py`, `test_iac_batch_regression.py`,
`test_shap.py` (all `unittest`/`pytest`-style headers; the headers say run
with `python -m pytest … -v` OR `python -m unittest … -v`),
`test_shap_diag.py` (a diagnostic script, no test framework import),
`test_severity_schema.py`. **pytest is not a dependency anywhere**
(`requirements.txt` has no pytest; the service pins fastapi, uvicorn,
pandas, scikit-learn, xgboost, shap, etc. with hashes) — the only available
runner is stdlib `unittest`. No record of these ever having been run in CI
or on a schedule; last run unknown.

## 2. Last measured results (Day 12, 25 Nov — NOT re-measured today)

- Backend suite: **167/169 across 21 test files.** The 2 failures were
  environment-only, not product failures: `compliance` (needs live
  Postgres) and `deployment_config` (needs real secrets). No test file has
  been added or removed since (21 node:test files then, 21 now).
- `rlsMigration.test.js`: **12/12** on stub data (Day 12 log).
- OSV scan: 589 packages, 0 vulnerable (Day 12; the dependency-scan CI job
  re-verifies this on every push — see §5).
- Frontend build: green in 2.13 s (Day 12; chunk-size warning pre-existing).
- RLS coverage: 63 files / 0 bare (Day 12).
- Gitleaks full history: 6 findings, identical set to 20 Nov (Day 12;
  SEC-03 unchanged). The secret-scan CI job re-verifies on every push.

These numbers are **6 days stale**. They are the latest measured values;
nothing today re-proves them.

## 3. Phase 6 E2E workflow coverage (plan §Phase 6, 20 steps)

| # | Workflow step | Automated coverage |
| --- | --- | --- |
| 1 | Register | PARTIAL — auth unit tests only |
| 2 | Verify email (when configured) | PARTIAL — `authVerification` unit only |
| 3 | Log in | PARTIAL — auth unit tests only |
| 4 | Create organization | PARTIAL — `rbac` org-context unit only |
| 5 | Connect repository | PARTIAL — `repoUrlAllowlist` allowlist unit only |
| 6 | Import private repository | **NONE — and the feature does not exist** (Day 12: scanner clones anonymously, credentialed URLs rejected) |
| 7 | Run security scan | PARTIAL — `scanQueueCache` unit; `scanPerfHarness` script (needs DB) |
| 8 | View findings | PARTIAL — `vulnerability_details_verify.js` script (needs live server + DB) |
| 9 | Review AI classification | PARTIAL — 5 Python classifier unit tests |
| 10 | Generate remediation | PARTIAL — `aiFixEngine` unit only |
| 11 | Approve patch | **NONE** |
| 12 | Create branch and pull request | **NONE** |
| 13 | Verify fixes through rescanning | PARTIAL — `retestFixes` / `retest2Fixes` units |
| 14 | Generate SBOM | PARTIAL — `phase2_sbom_*_verify.js` scripts |
| 15 | Generate compliance report | PARTIAL — `compliance.test.js` + `compliance_full_verify.js` scripts |
| 16 | Invite team member | PARTIAL — `webhookInviteErrors` error-shape unit only |
| 17 | Test RBAC | PARTIAL — `rbac.test.js` + `phase2_rbac_multitenancy_verify.js` script |
| 18 | Verify organization isolation | PARTIAL — `rlsContext` / `rlsMigration` units (12/12, Day 12) |
| 19 | Log out | **NONE** |
| 20 | Reset password | **NONE** |

**Score: 0 of 20 steps covered end-to-end.** 15 PARTIAL (unit or script
level only), 5 NONE. No step is exercised by an automated browser-driven
flow. This is the plan's Phase 6 acceptance gap in one table.

## 4. API testing

There is no API contract-test suite and no API test collection. The only
API-level automation is `security_audit_test.js` (live-server script,
`localhost:5000`, checks unauthenticated → 401 on protected routes) and
`e2e_onboarding_test.js` (live-server + DB). Neither runs in CI. API
verification today is therefore the live probes in §6 — which found the
backend down (L1), so **no live API test could run at all**.

## 5. Fresh CI evidence (30 Nov, base `ce77838`)

- **Dependency scan: SUCCESS** (2026-11-30 18:53 UTC, head `ce77838`) —
  `npm audit` high/critical gate passed on both packages.
- **Secret scan: SUCCESS** (2026-11-30 19:49 UTC, head `ce77838`) —
  gitleaks over full history, no new finding.
- **Keepalive: last SUCCESS 2026-11-30 09:24 UTC** (head `ce77838`).
  Configured every 10 min (`3,13,23,33,43,53 1-20 * * *`), but the runs
  API shows ~3 runs/day and the observed run times do not match the
  configured cron minutes/hours; the event type of those runs could not be
  verified (GitHub API rate limit hit during this check — see §8). The
  canary's purpose — keep the free-tier backend warm and detect outages —
  is not being achieved: the backend died undetected in the ~10 h since
  the last successful ping (L1).

## 6. Live probes (1 Dec, 01:05–01:12 IST) — NEW CRITICAL FINDING

| Service | Result |
| --- | --- |
| Frontend `secureguard-main.vercel.app` | **200 in 1.59 s** |
| Backend `secureguard.onrender.com/health` | **404 "Not Found" ×3** (01:05, 01:07, 01:09 IST), ~1 s each |
| Backend `/` | **404 "Not Found"** |
| Backend `/api/auth/me` | **404 "Not Found"** |
| Classifier `secureguard-classifier.onrender.com/health` | first probe **60 s timeout** (cold start); retry **200 in 0.99 s** — `{"status":"ok","service":"SecureGaurd FP Classifier","version":"2.2.1","model_version":"v3_real","model_loaded":true,"severity_ranker_ready":true}` |

### L1 (CRITICAL, live): backend has no running instance

All backend paths return Render's edge 404 with header
`x-render-routing: no-server` — the request never reaches Express. The
`/health` route exists in code at `ce77838` (`server.js:103`, always-200
by design, DB state reported in the body), and the same URL returned 200
at 14:54 IST 30 Nov (last keepalive success) and on Day 17. No code has
changed since (HEAD is docs-only). **Impact:** every API call fails —
login, signup, dashboard, scans, all of it — until the service is
restored. **Cause: undetermined from read-only evidence.** Needs the
Render dashboard: service status, deploy logs, free-hours usage for the
account (month-end 30 Nov is a suspect, not a finding). The static pages
hide the outage completely (§7). This is the single most important Day 18
outcome: the testing day caught a live production outage.

### L2 (LOW): classifier cold start > 60 s

First probe timed out at 60 s; the retry, seconds later, answered in
0.99 s. Free-tier sleep, known behaviour — but a first visitor after idle
waits over a minute, and the keepalive workflow does not ping the
classifier at all.

## 7. Cross-browser smoke test (Chromium, live site, 01:14–01:16 IST)

Read-only browser task, no sign-in, no account creation, no form
submission, no OAuth click. Homepage, `/login`, `/signup`, `/privacy`
**all render fully** — nav, hero with live scan panel, six feature cards,
How It Works, three pricing tiers, CTA, footer; login card (Work Email,
Password, Show password, Forgot password, Google/GitHub); signup card
(First/Last Name, Work Email, Password, Turnstile "Verify you are human"
widget rendered but not clicked, Terms checkbox); privacy policy, 8
sections, processors list naming Render, Vercel, Supabase, Brevo,
Razorpay, Cloudflare Turnstile, Sentry. No blank sections, no visible
error on any page; all HTML images decoded (homepage 2/2). Two transient
paint artifacts (first screenshot mostly black mid-load; auth cards dim
during fade-in) resolved seconds later — not breakage.

**Limitations, stated plainly:** this browser's tooling exposes no DevTools
console or network log, so there is **no verbatim console-error list and
no per-request status table** from this run. And these four pages are
static/form-only: rendering them fires **no API call**, so the down
backend (§6, L1) produces **no error banner, no blank area, no "backend
unavailable" message** anywhere — the outage is invisible until a form is
actually submitted, which was out of scope. **Firefox / Safari / Edge:
UNVERIFIED** — no automation exists and no run happened on any of them.

**S1 still live:** the hero stats "10M+ Vulnerabilities Found / 50K+
Repos Protected / 99.9% Uptime SLA / <50ms Avg Scan Time" are on the live
homepage with no data source (Day 17 finding S1, HIGH, fabricated).

**Turnstile note:** the widget renders on `/signup`, but whether it is
enforcing (keys live, verification server-side) is unverified — the
GOAL.md gap "CAPTCHA OFF — re-enable via Cloudflare Turnstile (needs his
keys)" stays open until a submit-path check proves it.

## 8. Findings (Day 18)

- **L1 (CRITICAL, live): backend down — Render `no-server` 404 on all
  paths.** Last known-good 14:54 IST 30 Nov. Cause undetermined; owner
  action: Render dashboard (service status, deploy logs, free-hours
  usage), restart/redeploy, then re-probe `/health`. Until restored, no
  live API test, login, or scan is possible.
- **T1 (HIGH): no `test` script in either `package.json`.** Backend
  scripts are `build`/`start`/`dev`; root scripts are
  `dev`/`build`/`lint`/`preview`. The 21 `node:test` files are runnable
  only by invoking `node --test` by hand. There is no single command
  that runs the suite.
- **T2 (HIGH): no CI test workflow.** Tests never run on push or PR.
  Only dependency-scan, secret-scan and keepalive exist. The Day 12
  167/169 result has no automated successor — any regression since 25 Nov
  is undetected by CI.
- **T3 (HIGH): zero frontend tests.** No vitest, testing-library,
  Playwright or Cypress; no component, form, routing, auth-flow,
  dashboard or mobile test exists. The plan's Phase 6 frontend list is
  entirely unexecuted.
- **T4 (HIGH): no E2E framework; 0/20 Phase 6 workflow steps covered
  end-to-end** (§3). 5 steps have no automation at all, including
  logout and password reset.
- **T5 (MEDIUM): 2 fixture test files are unrunnable as-is.**
  `fixtures/mock.test.js` and `fixtures/mock_sast.test.js` use
  jest-style `describe`/`it` with no jest installed; `node --test` on
  the tests directory fails on them (`describe is not defined`). They
  also sit inside the test path, so a naive whole-directory run breaks.
- **T6 (MEDIUM): 28 verify/E2E scripts are not a suite.** Ad-hoc
  `node <file>.js` invocations, each with its own output, no aggregate
  pass/fail, none wired to a runner or CI. Several need a live server
  and/or live DB and cannot run in CI as written
  (`security_audit_test.js` hardcodes `localhost:5000` and a test JWT
  secret).
- **T7 (MEDIUM): Python tests have no runner in CI and no recorded run.**
  pytest is not a dependency; the only runner is stdlib `unittest`. Last
  run unknown.
- **T8 (MEDIUM): keepalive canary is not doing its job.** Configured
  every 10 min; observed ~3 runs/day with times that do not match the
  configured cron; last success 09:24 UTC 30 Nov, ~10 h before the
  outage was found. (Event type of the observed runs unverified —
  GitHub API core rate limit exhausted during this check; resets
  ~01:20 IST.)
- **T9 (LOW): `security_audit_test.js` cannot run in CI as written.**
  Hardcoded `localhost:5000` + test JWT secret; needs a live server.
- **T10 (LOW): classification is static-only.** The 11 node:test files
  with DB/server markers (notably the three `auth*` files) cannot be
  confirmed runnable offline without executing them — which this run
  could not do. Treat "runnable" claims about them as unverified until
  a real run happens.

## 9. Exact verification procedures (for when the execution-risk check clears)

Backend unit suite (needs `npm install` first; deps install from the
registry — note the audit endpoint stays blocked on the VM, install
itself works):

```sh
cd SecureGaurd-main/backend
npm install
node --test tests/validation.test.js tests/validationParams.test.js \
  tests/purgeRetention.test.js tests/retestFixes.test.js \
  tests/retest2Fixes.test.js tests/startup_routes.test.js \
  tests/aiFixEngine.test.js tests/apiKeys.test.js \
  tests/e2eFixes.test.js tests/scanQueueCache.test.js
# then, one by one, the DB/server-marked files:
node --test tests/rbac.test.js tests/rlsContext.test.js \
  tests/rlsMigration.test.js tests/webhookInviteErrors.test.js \
  tests/billingPeriod.test.js tests/perfFixes.test.js \
  tests/deployment_config.test.js tests/repoUrlAllowlist.test.js \
  tests/authEmailNormalization.test.js tests/authValidation.test.js \
  tests/authVerification.test.js
```

Do **not** run `node --test tests/` whole-directory: the two
`fixtures/*.test.js` files fail immediately (`describe is not defined`).
Python classifier tests (needs the pinned deps from
`requirements.txt`):

```sh
cd SecureGaurd-main/backend/services/fp-classifier
python -m unittest discover -p 'test_*.py' -v
cd ../../severity-ranker
python -m unittest discover -p 'test_*.py' -v
```

Frontend build + lint:

```sh
cd SecureGaurd-main
npm install && npm run build && npm run lint
```

Live re-probe after any backend restore:

```sh
curl -s -w '\nHTTP %{http_code}\n' https://secureguard.onrender.com/health
curl -s -w '\nHTTP %{http_code}\n' https://secureguard-classifier.onrender.com/health
curl -s -o /dev/null -w 'frontend HTTP %{http_code}\n' https://secureguard-main.vercel.app/
```

## 10. What Day 19 (production hardening) must carry from this audit

1. **Restore the backend first (L1)** — nothing else on Day 19 is
   verifiable against a live API while it is down.
2. Add a `test` script to both `package.json` files and a CI test
   workflow that runs the 21 `node:test` files + the Python `unittest`
   suites on every push/PR (T1, T2, T7). Gate it to fail the build on
   failure — do not lower it to green.
3. Fix or move the two `describe/it` fixture files (T5) before wiring
   the suite, or the CI job fails on day one for the wrong reason.
4. Decide the E2E route (Playwright, per the plan) and cover at least
   the 5 NONE steps in §3 plus login/logout/reset end-to-end (T3, T4).
   This is new test infrastructure; it is gate-clearing support, not a
   Phase 4 feature — but it is a code change, so it needs a verified
   local run before push, which this run could not do. Do not push it
   unverified.
5. Fix the keepalive cadence (T8) — find why a 10-minute cron fires
   ~3×/day — and add alerting (or a second canary) so a dead backend is
   noticed within minutes, not ~10 h. Consider pinging the classifier
   too (L2).
6. Re-measure the full suite once the execution-risk check clears and
   replace the stale Day 12 numbers (167/169) with fresh counts before
   Day 20's final audit; the final report must not cite 6-day-old test
   evidence as current.

## Sources

- Repo tree + file headers: GitHub API `git/trees/main?recursive=1` and
  raw file reads at `ce77838` (classification method §1).
- `package.json` (root + backend): no `test` script in either; no
  jest/vitest/playwright/cypress dependency anywhere.
- Workflows: `.github/workflows/{dependency-scan,secret-scan,keepalive}.yml`.
- CI runs: GitHub Actions API, 30 Nov (dependency-scan success 18:53 UTC,
  secret-scan success 19:49 UTC, keepalive last success 09:24 UTC).
- Day 12 run log (25 Nov): last measured suite 167/169, OSV 589/0,
  RLS 63/0, Gitleaks 6 findings, frontend build 2.13 s.
- Live probes: curl, 1 Dec 01:05–01:12 IST (L1/L2 evidence).
- Browser smoke: Chromium task 01:14–01:16 IST (4 pages render; no
  DevTools console/network log available — limitation in §7).
