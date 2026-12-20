# SecureGuard — Production Readiness Report (Day 20)

> **Dated record (2026-12-03).** Numbers below are as of program end.
> Current status (gate 31/12/0/3, SEC-31 and SEC-03 closed 2026-12-20, still NO-GO for production):
> [`docs/STATUS.md`](STATUS.md).

**Date:** 2026-12-03 (Day 20, program end)
**Base:** remote HEAD `2ac2a4a` (1 Dec 2026)
**Overall readiness: NOT READY for a production launch.** The platform is running and substantially audited, but the security gate never passed, CI is red, E2E coverage is zero, and operations (monitoring, backups, error tracking) are incomplete. Detail: `docs/FINAL_AUDIT_REPORT.md`. Checklist: `docs/RELEASE_CHECKLIST.md`.

## 1. Readiness by pillar

| Pillar | Rating | Why |
|---|---|---|
| Security | 🔴 NOT READY | Gate 29/12/2/0/3 — SEC-03 (leaked secrets in history) + SEC-31 (no RLS) FAIL; dependency scan red (1 critical); 12 lint errors; live tenant-isolation matrix never run |
| Reliability | 🟡 AT RISK | All three services up (probed 3 Dec), but backend died once (30 Nov, cause undetermined), keepalive fires ~2–4×/day vs a 10-min config, cold starts 31–69 s, no uptime monitor, no post-deploy smoke test |
| Testing | 🔴 NOT READY | CI backend-unit green (first automated green run); frontend lint red; python 36/37; full suite stale since 25 Nov (167/169); 0 frontend tests; 0/20 E2E steps |
| Performance | 🟡 PARTIAL | Lighthouse Perf 92 / SEO 100 met; Accessibility 81 and LCP 3.3 s miss targets; load measured to 500 concurrent (submit p95 3,652 ms, 501/501 completed) |
| Operations | 🔴 NOT READY | Sentry inert (no DSN); backups manual-only, last 24 Nov (9 days old); no DR runbook; Docker never built; no log aggregation beyond Render logs |
| Data | 🟡 PARTIAL | Backup + trial restore demonstrated once (24 Nov); RLS not enforced live; retention undecided; probe accounts still in prod |
| Website / SEO | 🟡 PARTIAL | Legal pages real, sitemap/robots live, SEO 100; hero stats fabricated (S1); no refund policy; no FAQ/service content; sitemap `lastmod` stale |
| Compliance | 🟡 PARTIAL | SOC2/HIPAA/PCI-DSS/GDPR reports generated from real findings; scores are self-assessed, not certifications; no standalone cookie-policy page |

## 2. Deployment status

- **Frontend:** Vercel auto-deploys from `main` (`secureguard-main.vercel.app`). 200, HSTS `max-age=63072000; includeSubDomains; preload` (Vercel platform default — not declared in `vercel.json`), CSP + `X-Frame-Options: DENY` present.
- **Backend:** Render (`securegaurd.onrender.com`), deploys from `render.yaml` (`preDeployCommand: npx prisma migrate deploy`, `healthCheckPath: /health`). `/health` 200 `{"status":"ok","db":"up"}`. Free tier sleeps — first hit after idle ~31 s.
- **Classifier:** separate Render service (`secureguard-classifier.onrender.com`), FastAPI + XGBoost, v2.2.1 / `v3_real`, `model_loaded: true`. First hit after idle ~69 s.
- **Database:** Supabase Postgres (`wkvvxqlflhjiqkhwxrsl`, ap-southeast-1). App role `secureguard_app` (NOBYPASSRLS) with 20 permissive policies; tenant policies not applied.
- **Deploy verification:** there is no post-deploy smoke job. A push is not a deploy — every day's push was followed by manual live probes in this program; that manual step must be automated (H9) before release.

## 3. Availability & incidents

- **30 Nov outage (L1, CRITICAL, resolved):** backend returned Render `no-server` 404 on every path from ~15:00 IST 30 Nov; recovered by 22:49 UTC 30 Nov with no known owner action. Cause undetermined. Found by the Day 18 run ~10 h after last known-good because keepalive had not run. Lesson recorded: the keepalive is not a monitor (see §5).
- **Cold starts:** backend ~31 s, classifier ~69 s on first hit after idle (free tier). Warm hits ~1 s. Users on a cold backend see a ~30 s wait on their first API call; no retry/backoff guidance is surfaced in the UI.
- **Uptime (measured):** no uptime percentage can be stated — there is no monitor and no uptime record. Do not quote "99.9% uptime" anywhere (see S1 — the hero already does, and it is fabricated).

## 4. Monitoring & alerting

- **Keepalive (GitHub Actions, every 10 min configured 01:00–20:50 UTC):** observed ~2–4 runs/day with irregular gaps (13.5 h gap spanning the 30 Nov outage; 18.1 h gap after it). Latest run 2 Dec 14:18 UTC: SUCCESS. Day 19 added a classifier ping + a failure step that opens a deduplicated GitHub issue. The schedule's cause is undetermined from outside the platform; do not edit the cron blind.
- **Uptime monitoring:** none. UptimeRobot (free tier, 5-min checks) is the durable fix — owner step (H1/H7).
- **Error tracking:** Sentry code present and env-gated on both sides, but no DSN is set — inert in production (H4). Production errors exist only in Render logs. Owner step: create the Sentry project, set both DSNs, hit the test route.
- **CI failure alerting:** none beyond GitHub's own notifications. The 1 Dec red runs (test.yml, dependency-scan) produced no alert to anyone.

## 5. Backups & disaster recovery

- **Last backup:** 24 Nov 2026 (`secureguard-20261124-134015.dump.gz`, 1.6 MB, 20 tables, UNENCRYPTED — no passphrase set). Trial restore into local Postgres 17 passed (20/20 tables, 20/20 policies, row counts matched).
- **Current gap:** 9 days since the last backup, manual-only, no schedule, no reminder. A backup taken once is not a backup strategy (H5).
- **PITR:** unverified. Free plan has no PITR per the gate report; dashboard confirmation is still owed (owner step).
- **Restore procedure:** documented in `docs/BACKUP_AND_RESTORE.md` (or `SecureGuard-main/docs/BACKUP_AND_RESTORE.md`) and demonstrated once. Script `backend/scripts/backup-db.sh` is sound (`--schema=public --inserts`, gzip + manifest, owner-only perms, optional AES-256-CBC, 30-day retention).

## 6. RTO / RPO targets (set Day 20)

These are targets for the release runbook, not current posture — current posture does not meet the RPO target (last backup 9 days old).

| Target | Value | Notes |
|---|---|---|
| **RTO (recovery time objective)** | **4 hours** | Time to restore service from a backup + redeploy, once the failure is detected. Detection today depends on a human noticing (no monitor) — the RTO clock effectively starts late until UptimeRobot exists. |
| **RPO (recovery point objective)** | **24 hours** | Maximum acceptable data loss. Requires at least a daily backup. Today: manual-only backups mean the real RPO is "since 24 Nov". |
| Backup cadence (to meet RPO) | **Daily `pg_dump`, retained 30 days** | Automate via a scheduled job (or Supabase Pro + PITR, which would supersede the dump cadence — owner decision). |
| Restore rehearsal | **Monthly trial restore** | Into a scratch database; verify row counts per the 24 Nov procedure. Record each rehearsal with date + result. |
| DR runbook | **To be written** | No DR doc exists today (H6). It must cover: backend down (Render dashboard check → redeploy/restart → probe), database loss (restore from latest dump → verify → repoint), classifier down, and the "who decides" + rollback steps. |

## 7. Security posture (summary — detail in the gate report)

- Gate NOT PASSED (29/12/2/0/3). The two FAILs are owner-gated (history purge, RLS apply).
- Auth: real registration/login/logout, password hashing, refresh-token rotation, session invalidation, secure cookies, brute-force protection (rate limiting proven mounted in-process; live 429 proof inconclusive), Turnstile on register/forgot-password/contact. MFA absent. OAuth Google + GitHub live; GitLab 501.
- Tenant isolation: enforced in application code (63 files, 0 bare accesses) but NOT by the database — the 20 permissive RLS policies allow the app role full access to every tenant row. A single application bug can cross tenants. This is the single largest production risk.
- Secrets: no secrets in current code (secret-scan green); one historical leak in git history (SEC-03) with the secret rotated but the history unpurged.
- Dependencies: 1 critical advisory open at program end (cross-spawn, F-CI-03); OSV 0 findings on 25 Nov — the two scanners disagree and SEC-13 needs re-verification.
- Headers: HSTS + CSP + nosniff + COOP verified live on the frontend; backend HSTS + default-deny CSP verified live.

## 8. Known risks (top 5)

1. **Tenant isolation is application-only (SEC-31).** No database enforcement. One bug in one route = cross-tenant data exposure. Highest-severity open risk.
2. **Leaked credentials in git history (SEC-03).** The JWT secret was rotated, but the old secret + a dev MongoDB credential remain in history forever until purged. Anyone with the history has them.
3. **No detection when things break.** No uptime monitor, no Sentry, keepalive unreliable, no CI failure alerts. The 30 Nov outage was found ~10 h late by a human run.
4. **Fabricated marketing numbers live on the landing page (S1).** "10M+ vulnerabilities / 50K+ repos / 99.9% uptime" are false claims about the product, visible to every visitor and citable by AI engines.
5. **Private-repo scanning does not exist.** The plan's acceptance criterion #3 is unmet and the marketing ("connect a GitHub or GitLab repository") overstates what the scanner can do with private repos.

## 9. What "ready" requires (minimum, in order)

1. SEC-31 applied + live cross-tenant matrix green → SEC-03 purged → gate re-check reads PASS on every applicable item.
2. CI all green: F-CI-01 (12 lint) + F-CI-03 (cross-spawn) fixed, F-CI-02 verified green post-push, OSV re-run.
3. UptimeRobot + Sentry DSNs live and proven (test alert + test error received).
4. Daily backups scheduled + a second trial restore recorded; RTO/RPO runbook written.
5. S1 fixed (hero stats honest or removed) + W1–W8 closed.
6. Playwright E2E for the 20 Phase 6 steps green against staging; fresh full backend suite green.
7. Post-deploy smoke job in CI; Docker image built + smoke-tested once.
