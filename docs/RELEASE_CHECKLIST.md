# SecureGaurd — Release Checklist (Day 20)

**Date:** 2026-12-03 (Day 20, program end)
**Base:** remote HEAD `2ac2a4a` (1 Dec 2026)
**Overall verdict: NO-GO** — see "Release blockers" below. Detail and evidence: `docs/FINAL_AUDIT_REPORT.md`.

How to read this: `[x]` = verified done. `[ ]` = open, with the owner or the exact next step named. Nothing here is marked done without evidence. Blockers are grouped so the owner can clear them in order.

## Release blockers (all must clear before a production release)

### Security gate (owner-gated)

- [ ] **SEC-03 — purge leaked secrets from git history.** Commit `e1e3dc9` still holds a real (rotated) `JWT_SECRET` + dev MongoDB credential. Needs: owner deletes Atlas user `glanexus_admin` (Authenticator App MFA code — his step) + word for the `git filter-repo` history rewrite + force-push. Procedure: `docs/SECRETS_AND_INFRASTRUCTURE.md` §2. Evidence required: post-rewrite Gitleaks + confirmation the old secret no longer appears in any ref.
- [ ] **SEC-31 — apply the tenant RLS migration.** 17 policies / 14 tables written + dry-run-passed on scratch data; NOT applied live. Needs owner Step E decisions: backup-first or not, extra tables, export-feedback 503 design. Then: create/verify `secureguard_app` (already NOBYPASSRLS), apply via Supabase SQL Editor, run the step-4d smoke check, push the migration folder, run the live cross-tenant matrix. Procedure: `docs/DATABASE_SECURITY.md` §6.1, `docs/SEC31_ROLE_SWITCH.md`, `docs/SEC31_STEP_E_APPLY.sql`.

### CI red at program end (code fixes)

- [ ] **F-CI-01 — frontend lint: 12 errors, `react-hooks/set-state-in-effect`.** Sites listed in `docs/FINAL_AUDIT_REPORT.md` §3.2 (8 files: AlertsSettings, AuthPage, ComplianceReports ×2, Dashboard ×4, OrganizationSettingsModal, SbomPage, VulnerabilityDetailsPage, OrganizationContext). Fix per site (render-phase adjustment for the 3 prop-sync sites; restructure the fetch effects so no setState runs synchronously in the effect body). Verify: `test.yml` frontend-build job green + manual dashboard/auth click-through. Do NOT drop lint from the job.
- [ ] **F-CI-03 — dependency scan: 1 CRITICAL (cross-spawn 7.0.0–7.0.6, GHSA-ghv9-86vm-4v8m).** Run `npm audit fix` (or add an `overrides` entry ≥ 7.0.7 + regenerate lockfiles), then re-run the dependency-scan workflow to green. Also re-run OSV — SEC-13's PASS (0 findings, 25 Nov) is contradicted by this npm audit result and must be re-verified before it is cited again.
- [ ] **F-CI-02 — python test stale import.** Fixed in the Day 20 push (`test_shap.py:44` → `FEATURE_COLS` from `feature_schema`). Verify: post-push `test.yml` python-tests job 37/37 (verdict in the Day 20 run log).

### Verification that never ran (needs owner input or a test environment)

- [ ] **Live cross-tenant matrix (SEC-15/16).** Needs 2 mailboxes (or his word to use throwaway Gmails he controls). Attempt cross-tenant reads/writes as a second org's user; expect 403/404 everywhere.
- [ ] **Fresh full backend suite.** Last measured 167/169 on 25 Nov (stale). Re-run once the execution environment is available — including the 11 DB/server-marked files (needs live Postgres + secrets) and the 2 plain-node files (`compliance`, `astExtraction`).
- [ ] **Playwright E2E for the 20 Phase 6 steps.** Currently 0/20. No framework exists; steps 6 (private repo import), 11 (approve patch), 12 (branch + PR), 19 (logout), 20 (reset password) have no automation at all.
- [ ] **Frontend tests.** Currently 0. No vitest/testing-library; add component, form, routing, auth-flow and dashboard tests before release.

### Operations (owner steps)

- [ ] **Sentry DSNs.** Create the free-tier Sentry project; set `SENTRY_DSN` (Render) + `VITE_SENTRY_DSN` (Vercel); hit the test route and confirm an event arrives. (H4)
- [ ] **UptimeRobot monitors** for frontend, backend `/health`, classifier `/health` (5-min checks, email alerting). Keepalive fires ~2–4×/day against a 10-minute config and missed a 13.5 h outage window. (H1/H7)
- [ ] **Recurring backup schedule + PITR confirmation.** Last backup 24 Nov (9 days old), manual-only. Set a weekly `pg_dump` schedule (or Supabase Pro + PITR) and confirm PITR from the dashboard; run a restore rehearsal on a schedule. (H5/H6)
- [ ] **Docker smoke test.** Dockerfiles + compose exist but were never built or run anywhere; no CI Docker job. Build + smoke-test on a Docker host (his laptop) or add a CI Docker build job. (H3)
- [ ] **Post-deploy smoke job in CI.** No job probes production after a push. (H9)

### Honesty / website (code fixes, gate-blocked until now)

- [ ] **S1 — hero stats are fabricated.** "10M+ vulnerabilities / 50K+ repos / 99.9% uptime SLA / <50ms scan" have no data source. Replace with real measured numbers or remove the stats bar; label the scan-terminal visual as a demo or drop the "LIVE" badge. Needs real numbers from the owner if replacements are used.
- [ ] **W1–W8 (Day 16).** 404 self-hosting (remove the 1.37 MB Dribbble hotlink; `/404.gif` does not exist), branded 404 + typo fixes, refund policy page, standalone cookie-policy page, Google Fonts named in Privacy, skip-link/keyboard nav, declare HSTS in `vercel.json` (live HSTS currently comes from the Vercel default), regenerate sitemap `lastmod` at deploy time.
- [ ] **S2/S3/S5/S6/S9/S4/S10 (Day 17).** Schema `offers` currency INR → real USD plans; standalone Organization schema (needs a real contact email — owner step); robots.txt `Disallow` for `/verify-email`, `/oauth/callback`, `/vulnerabilities/`, `/scans/`; `llms.txt`; server-side breadcrumbs or accept Google-only; silence the logged-out `/api/auth/me` 401 console error; ship source maps or accept the note.
- [ ] **S7 — Accessibility 81 → 95+.** 5 named failures: unnamed `button.indicator-dot` ×4, prohibited ARIA on `div.toast-stack`, contrast on `p.visual-detail` + `body`, heading order (`h4.footer-col-title`).
- [ ] **S8 — LCP 3.3 s → ≤ 2.5 s.** Self-host/subset Google Fonts (or drop Arvo), code-split the 768 KB bundle, inline critical CSS / defer the rest.
- [ ] **Business contact details for NAP/schema** (owner step — Day 17 leftover) and **real numbers for hero stats** if S1 is fixed with numbers rather than removal.

### Enterprise gaps (post-gate, not release-blocking alone but required for "market-ready")

- [ ] MFA (SEC-07 PARTIAL) + per-account lockout design.
- [ ] SAML SSO (currently honest 501) or document as unavailable; SCIM not implemented.
- [ ] Stripe decision: implement or remove the schema-only columns (org delete currently fails closed on a live Stripe sub).
- [ ] Retention job + AuditLog 365-day conflict decision (SEC-33).
- [ ] In-app notification centre (Slack/email exist; no in-app centre).
- [ ] Classifier-copy deletion approval (SEC-06): delete stale `classifier model/files/` copy — owner approval needed (model-files rule).

## Verified done (evidence on file)

- [x] Security gate re-checked every day, Days 7–20; counts 29/12/2/0/3, never disguised.
- [x] Turnstile CAPTCHA live (SEC-34 PASS, 24 Nov) — widget renders, backend 400s without a token.
- [x] Strict id params (SEC-18/SEC-22 PASS, Day 11) — 25 sites, `validationParams.test.js` 4/4.
- [x] Dependency overrides fixed 3 OSV findings (SEC-13 PASS on OSV, Day 10) — see F-CI-03 caveat above; OSV 0 findings 25 Nov.
- [x] First backup + trial restore passed, 24 Nov (SEC-32 PASS) — archive + manifest verified; restore row counts matched.
- [x] ARTEX F01/F02/F03 fixed + pushed (`18d1d4f`); invite-inspect F1 fixed live (404).
- [x] CI test workflow added Day 19 (backend-unit green on first run); secret-scan green; keepalive alerting (classifier ping + deduplicated failure issue) added.
- [x] Real repo scans proven (Repo 25, S-0017/S-0021, 72 findings); queue + cache live; load measured to 500 concurrent.
- [x] OAuth Google + GitHub live; Razorpay test-mode verified; Gemini fix generation proven.
- [x] Lighthouse measured (92/81/96/100); headers verified live (HSTS, CSP, X-Frame-Options).
- [x] All 20 days delivered an audit doc under `docs/`; final docs pushed Day 20.

## Pre-release runbook (when the blockers above clear)

1. Re-run: full backend suite, `test.yml` (all 3 jobs), dependency-scan, secret-scan, OSV — all green.
2. Apply SEC-31 Step E, run the live cross-tenant matrix, re-check the gate — must read PASS on every applicable item.
3. Run the Playwright E2E for the 20 Phase 6 steps against staging.
4. Take a fresh backup + trial restore; confirm the recurring schedule is live.
5. Post-deploy smoke job probes production after the release push; verify frontend/backend/classifier 200s + HSTS/CSP headers.
6. Update this checklist: move every cleared blocker to "Verified done" with its evidence (commit/run links). Only then change the verdict to GO.
