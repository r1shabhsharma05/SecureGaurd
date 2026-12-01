# SecureGaurd — Production Hardening (Day 19)

**Date:** 2026-12-02 (Day 19 of the 20-day program; Day 1 = 14 Nov, Day 20 = 3 Dec)
**Remote HEAD at run start:** `19cc2c7` (Day 18) — no commits and no owner
decisions since Day 18.
**Security gate:** STILL NOT PASSED — 29 PASS / 12 PARTIAL / 2 FAIL /
0 BLOCKED / 3 N/A (unchanged). The 2 FAILs (SEC-03 git-history purge,
SEC-31 RLS migration) are owner-gated. Phase 4 product features have
not started; this day is hardening + CI/CD only, which is gate-clearing
support, not a Phase 4 feature.
**Run limitation (stated plainly):** no local test, build, install or
scan run happened this turn. The clone content failed an execution-risk
check (same as Days 13–18, now confirmed by the platform: the content
must not be run, installed, built or tested on this VM), so nothing was
executed locally. All evidence below is from GitHub API reads, raw file
reads at `19cc2c7`, and live HTTP probes. The new CI test workflow is
verified by its own first run on GitHub Actions after push — that run
is the verification, and its verdict is recorded in §9; a red first run
is real signal, not a workflow bug to paper over.

## 1. Deployment verification (fresh live evidence, 2 Dec ~01:00 IST)

| Service | Probe | Result |
|---|---|---|
| Frontend (Vercel) | `GET https://secureguard-main.vercel.app/` | **200 in 3.0 s**; `strict-transport-security: max-age=63072000; includeSubDomains; preload`, CSP + `X-Frame-Options: DENY` present |
| Backend (Render) | `GET https://securegaurd.onrender.com/health` | **200 `{"status":"ok","db":"up"}`** — first hit 31.5 s (cold start), warm hits ~1 s; `strict-transport-security: max-age=31536000; includeSubDomains`, CSP `default-src 'none'`, `X-Frame-Options: SAMEORIGIN` present |
| Classifier (Render) | `GET https://secureguard-classifier.onrender.com/health` | **200** `{"status":"ok","service":"SecureGuard FP Classifier","version":"2.2.1","model_version":"v3_real","model_loaded":true,"severity_ranker_ready":true}` — first hit 69.4 s (cold start) |

**L1 RESOLVED — backend back up.** Day 18 (1 Dec) found Render
`x-render-routing: no-server` 404 on every path, last known-good
14:54 IST 30 Nov. Recovery timeline from the Actions API: keepalive run
32 succeeded 09:24 UTC 30 Nov (last known-good), Day 18 probes failed
19:35–19:55 UTC 30 Nov, keepalive run 33 **succeeded 22:49 UTC 30 Nov**
— so the backend was already answering again by 04:19 IST 1 Dec, and
is confirmed up by direct probe today with `db: up`. No owner action is
known to have restored it (no dashboard step was reported); the cause
of the outage is undetermined. If it recurs, the Render dashboard check
(service status, deploy logs, free-hours usage) is still the step.
L1 does not change the gate counts (no checklist item maps to a live
backend outage).

## 2. CI/CD

Workflows at `19cc2c7` (all under `.github/workflows/`):

| Workflow | Trigger | Last runs (Actions API) |
|---|---|---|
| `dependency-scan.yml` | push to main, weekly Mon 06:00 UTC, dispatch | SUCCESS 30 Nov 19:53 UTC (push), 18:53 UTC (schedule) |
| `secret-scan.yml` | push + PR | SUCCESS 30 Nov 19:53 UTC (push) |
| `keepalive.yml` | schedule every 10 min 01:00–20:50 UTC, dispatch | see §4 — cadence broken |
| `test.yml` | **NEW today** — push to main, PR, dispatch | first run is the verification (§9) |

Deploy paths (unchanged, verified from config, not re-probed end to
end): frontend auto-deploys from main on Vercel (`SecureGaurd-main/`
project root, `vercel.json` rewrites `/api/*` to Render); backend
deploys from `render.yaml` (`rootDir: SecureGaurd-main/backend`,
`preDeployCommand: npx prisma migrate deploy`, `healthCheckPath:
 /health`); classifier is a separate Render service. No post-deploy
smoke-test job exists in CI (finding H9).

### What changed today (closes T1, T2, T7 from Day 18)

- **`.github/workflows/test.yml` (new):** three jobs, all failing the
  build on failure.
  - `backend-unit`: Node 22, `npm ci`, `npm run build` (Prisma
    generate), `npm test` — the 10 offline unit files (see below).
    Dummy env only (`JWT_SECRET`, `JWT_REFRESH_SECRET`, a 64-hex
    `ENCRYPTION_KEY`, dummy `DATABASE_URL`) so `config/env.js`
    `validateEnv()` passes at require time. These tests must not touch
    a real database or real secrets.
  - `python-tests`: Python 3.12, `pip install --require-hashes -r
    backend/services/fp-classifier/requirements.txt`, then `python -m
    unittest discover` in `fp-classifier` and in `severity-ranker`.
  - `frontend-build`: Node 22, `npm ci`, `npm run build`, `npm run
    lint`.
- **`SecureGaurd-main/backend/package.json`:** added `"test"` running
  `node --test` on the explicit 10-file allowlist:
  `validation`, `validationParams`, `purgeRetention`, `retestFixes`,
  `retest2Fixes`, `startup_routes`, `aiFixEngine`, `apiKeys`,
  `e2eFixes`, `scanQueueCache` (Day 12's offline batch, per the Day 18
  audit §9).
- **`SecureGaurd-main/package.json`:** added `"test": "npm run build
  && npm run lint"` — interim only. There is no frontend test
  framework (Day 18 T3 stays open); this gates the frontend on build +
  lint until real tests exist. It is labelled as such here so nobody
  mistakes it for a test suite.

### Scope limits — read before trusting the green badge

1. The 11 DB/server-marked backend files (`rbac`, `rlsContext`,
   `rlsMigration`, `webhookInviteErrors`, `billingPeriod`, `perfFixes`,
   `deployment_config`, `repoUrlAllowlist`, `authEmailNormalization`,
   `authValidation`, `authVerification`) are NOT in this CI job: they
   need a live Postgres and/or real secrets. Wiring them needs a
   Postgres service + seeded test DB first (Day 20 follow-up).
2. `compliance.test.js` and `astExtraction.test.js` are in neither
   list. Day 12 reported 167/169 across 21 files with the 2 failures
   in `compliance` (needs live Postgres) and `deployment_config`
   (needs real secrets) — but the Day 18 audit's §9 file list (21
   files) contains `deployment_config` and not `compliance`, so the
   "21 files" cannot be reconciled from outside. The Day 12 numbers
   are stale (25 Nov) and stay labelled as such until a fresh full
   run happens.
3. The two `backend/tests/fixtures/*.test.js` files were NOT renamed
   or moved. They are scanner INPUTS — deliberately vulnerable
   snippets generated by `tests/generateFixtures.js` (line 189 writes
   `mock_sast.test.js`) — and renaming them would break the generator
   and any scanner test that reads them. T5 is closed by the explicit
   allowlist instead: `node --test tests/` whole-directory is never
   run, so the jest-style `describe/it` files cannot break the job.
4. This workflow was written without a local run (see the limitation
   at the top). Its first Actions run is the verification.

## 3. Docker

Present and structurally sound, **never runtime-verified**:

- `SecureGaurd-main/Dockerfile` — frontend: Node 22-alpine build,
  nginx:alpine serve, `/api/*` proxied to backend, `EXPOSE 80`.
- `SecureGaurd-main/backend/Dockerfile` — Node 22-alpine, `npm ci`
  (dev included, Prisma is a devDependency), Prisma generate at build,
  migrations at container start (never at image build).
- `SecureGaurd-main/backend/services/fp-classifier/Dockerfile` —
  classifier image.
- `SecureGaurd-main/docker-compose.yml` — Postgres 16-alpine (+
  healthcheck), Redis 8-alpine, classifier, backend (waits for healthy
  DB, runs `prisma migrate deploy` before serving), frontend (waits
  for healthy backend). The file itself states it was statically
  verified only (YAML parse + path checks) — no Docker on this VM.
- **No CI job builds or scans any image.** No image is published.
  The on-prem package (`docs/ON_PREM.md`) is therefore installable in
  theory and unproven in practice (finding H3).

## 4. Monitoring & alerting

### Keepalive — the cadence is broken (H1, HIGH)

Configured: every 10 min, 01:00–20:50 UTC (`3,13,23,33,43,53 1-20
* * *`). Observed (Actions API, 30 most recent runs, 20 Nov – 1 Dec):
**~2–4 runs/day with irregular gaps**, all `success` when they run:

| Gap | Evidence |
|---|---|
| 13.5 h, 09:24 → 22:49 UTC 30 Nov | zero runs during the backend outage; the outage was found by the Day 18 run, ~10 h after last known-good |
| 18.1 h, 22:49 UTC 30 Nov → 16:58 UTC 1 Dec | next run after the outage |
| Typical | 5–9 h between runs (e.g. 02:46 → 10:55 → 18:39 → 23:59 UTC 28 Nov) |

The 31.5 s cold start on today's first backend probe corroborates
that the service is not being kept warm. Cause undetermined from
outside the platform — GitHub schedules high-frequency crons with
best effort, but 13-hour gaps are not explained by ordinary delay, and
editing the cron expression blind would be cargo-cult. Do not claim
the keepalive "keeps the backend warm" until runs are observed at the
configured cadence.

### What changed today

- `keepalive.yml`: added a **classifier ping** step (120 s timeout)
  and a **failure step** (`if: failure()`) that opens a GitHub issue
  titled "Backend health check failing (keepalive)", deduplicated by
  open-issue title so an outage opens one issue, not one per run.
  Permissions made explicit (`contents: read`, `issues: write`).
- The header comment now records the observed cadence so the next run
  does not re-trust the schedule.

### Still missing

- **No external uptime monitor.** UptimeRobot (free tier, 5-min
  checks, email alerting) is the durable fix — an owner step: create
  monitors for the frontend, backend `/health` and classifier
  `/health`. Until then, the keepalive issue-alert is the only
  notification path, and it only fires when a scheduled run actually
  executes.
- No alerting on CI failures (dependency/secret/test scans) beyond
  GitHub's own notifications.

## 5. Backups & disaster recovery

- **SEC-32 stays PASS** (closed 24 Nov): first backup taken
  (`backend/backups/secureguard-20261124-134015.dump.gz`, 1.6 MB,
  20 public tables) + trial restore into local Postgres 17 passed
  (row counts matched). Script `backend/scripts/backup-db.sh` is
  sound: `--schema=public --inserts` (RLS-safe), gzip + manifest
  verification, owner-only perms, optional AES-256-CBC encryption,
  30-day retention.
- **But the last backup is 8 days old (24 Nov) and backups are
  manual-only.** No schedule, no automation, no reminder. A backup
  taken once is not a backup strategy (finding H5).
- **Supabase automated backups / PITR remain UNVERIFIED** (free plan
  has no PITR per the gate report; the Management API returned 403
  for this project on 16 Nov — dashboard check is still the only way
  to confirm, owner step).
- **No disaster-recovery runbook exists** (finding H6): no DR doc in
  the repo, no defined RTO/RPO, no restore rehearsal schedule.
  `docs/BACKUP_AND_RESTORE.md` covers the backup/restore procedure
  only. The Day 20 final report should set RTO/RPO targets; the
  restore procedure itself is documented and was demonstrated once.

## 6. Error tracking

- Sentry code is present and correctly env-gated on both sides:
  backend `utils/sentry.js` (`initSentry`, `captureError`,
  `sentryErrorHandler` — generic 500s, no stack-trace leak,
  `sendDefaultPii: false`, `tracesSampleRate: 0`) and frontend
  `src/main.tsx` (`Sentry.init` only when `VITE_SENTRY_DSN` is set).
  The forced test error is behind `SENTRY_TEST_ROUTE=enabled`.
- **But error tracking is inert in production: no DSN is set** — or
  at least, that is the code's default and no DSN can be verified from
  outside (Render/Vercel env is not visible). Creating the free-tier
  Sentry project and setting `SENTRY_DSN` (Render) +
  `VITE_SENTRY_DSN` (Vercel) is still an owner step (finding H4).
  The frontend CSP already allows `connect-src https://*.sentry.io`,
  so the frontend is ready the moment the DSN lands. Until then,
  production errors exist only in Render logs.
- No log aggregation beyond Render's own logs; no alerting on error
  rate.

## 7. Availability & cold starts

- Free-tier sleep is the dominant availability factor: backend
  ~31 s first hit, classifier ~69 s first hit after idle. Warm hits
  are ~1 s. The keepalive window (01:00–20:50 UTC) leaves an
  overnight gap, and the broken cadence (§4) means even the covered
  window is not reliably warm.
- No retry/backoff guidance is surfaced to users on a cold start;
  the frontend's static pages render without calling the API, so an
  outage is invisible until a form is submitted (Day 18 Chromium
  smoke test).

## 8. Findings (Day 19)

| ID | Sev | Finding | Status |
|---|---|---|---|
| H1 | HIGH | Keepalive fires ~2–4×/day, not every 10 min; 13.5 h gap spanned the 30 Nov outage; no alerting until today | Alerting + classifier ping added today; cadence cause undetermined; UptimeRobot = owner step |
| H2 | HIGH | No CI test workflow, no `test` scripts, no Python CI runner (Day 18 T1/T2/T7) | Fixed today (test.yml + scripts); first-run verdict in §9 |
| H3 | MEDIUM | Docker images/compose never built or smoke-tested anywhere; no CI Docker job | Open — needs a Docker host (his laptop) or a CI build job |
| H4 | MEDIUM | Sentry inert in production (DSN unset, unverifiable from outside) | Open — owner step (create Sentry project, set both DSNs, hit the test route) |
| H5 | MEDIUM | Backups manual-only; last backup 24 Nov, 8 days old; PITR unverified | Open — schedule a recurring backup + record PITR from the dashboard |
| H6 | MEDIUM | No DR runbook; RTO/RPO undefined; no restore rehearsal schedule | Open — Day 20 final report to set targets |
| H7 | MEDIUM | No uptime monitoring/alerting beyond keepalive (which had no alerting) | Partial — keepalive issue-alert added; UptimeRobot = owner step |
| H8 | LOW | Cold starts 31 s (backend) / 69 s (classifier) on free tier | Accepted cost of free tier; keepalive window has an overnight gap |
| H9 | LOW | No post-deploy smoke-test job in CI | Open — Day 20 follow-up |
| H10 | INFO | Headers verified live: frontend HSTS 63072000 preload, backend HSTS + default-deny CSP | Pass — evidence in §1 |
| L1 | CRITICAL (Day 18) | Backend down 30 Nov (Render no-server 404) | **RESOLVED** — up since 22:49 UTC 30 Nov by keepalive evidence, confirmed by direct probe today; cause undetermined |

## 9. Changes pushed today & verification

Commit 1 — `day 19 production hardening: ci test workflow, keepalive alerting`:
`.github/workflows/test.yml` (new), `.github/workflows/keepalive.yml`
(classifier ping + failure issue-alert), `SecureGaurd-main/backend/package.json`
(`test` script), `SecureGaurd-main/package.json` (`test` script).
Commit 2 — `day 19 production hardening audit`:
`docs/PRODUCTION_HARDENING.md` (this file),
`docs/SECURITY_GATE_REPORT.md` (Day 19 addendum),
`README.md` (status line).

Verification: YAML parses (`yaml.safe_load`, 2 files); both
`package.json` files parse as JSON. No local test/build run was
possible (execution-risk check — see top). **First Actions run of
`test.yml` on main is the verification for H2 — verdict:**
PENDING AT PUSH TIME — the run link and result will be recorded here
and in the Day 19 run log once observed. If any job is red, the
failure is real signal: fix the code or the job scope on Day 20, do
not weaken the gate.
Post-push live probes: frontend 200, backend `/health` 200
(`db: up`), classifier `/health` 200 (docs-only behaviour change is
none — app code untouched; the only runtime behaviour change is the
keepalive workflow, which runs on schedule).

## 10. Owner steps carried forward (unchanged + Day 19 additions)

1. Atlas MFA code + history-rewrite word (SEC-03).
2. SEC-31 Step E decisions (backup-first, extra tables,
   export-feedback 503 design).
3. Classifier-copy deletion approval (SEC-06); 2 mailboxes for the
   live matrix.
4. Real numbers for hero stats (S1, Day 17); business contact
   details for NAP/schema.
5. **NEW:** Sentry project + both DSNs + test-route verification (H4).
6. **NEW:** UptimeRobot monitors for frontend + backend + classifier
   (H1/H7).
7. **NEW:** recurring backup schedule + PITR confirmation from the
   Supabase dashboard (H5).
8. **NEW:** Docker smoke test on a Docker host, or a CI Docker build
   job (H3).
9. Render dashboard check if the backend goes down again (L1 cause
   still undetermined).

## 11. Day 20 handover (3 Dec — final audit & release)

- Record the `test.yml` first-run verdict (pass/fail per job) — do not
  cite the Day 12 167/169 numbers as current.
- Re-measure the full backend suite fresh (the 11 DB/server-marked
  files need a live Postgres + secrets; the execution-risk check must
  clear or the run stays labelled stale).
- Decide the E2E route (Playwright per the plan) and the 5 NONE steps
  from Day 18 §3 — or record them as open, honestly.
- Set RTO/RPO targets (H6) and a backup cadence (H5).
- Final deliverables: `FINAL_AUDIT_REPORT.md`,
  `RELEASE_CHECKLIST.md`, `PRODUCTION_READINESS_REPORT.md`, updated
  `README.md`, `CHANGELOG.md` — then disable this cron.
