# SecureGuard

**Application security for code repositories: scan, triage, and fix vulnerabilities with measured, auditable results.**

![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Vite 8](https://img.shields.io/badge/Vite-8-646CFF?logo=vite&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![Tailwind CSS 4](https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?logo=tailwindcss&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-339933?logo=node.js&logoColor=white)
![Express 5](https://img.shields.io/badge/Express-5-000000?logo=express&logoColor=white)
![Prisma 7](https://img.shields.io/badge/Prisma-7-2D3748?logo=prisma&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)
![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![XGBoost](https://img.shields.io/badge/XGBoost-EB5A24)

> **Status: demo / staging-grade, not a production launch.** The security gate now has **no FAIL** — **31 PASS / 12 PARTIAL / 0 FAIL / 3 N/A** (SEC-31 tenant RLS and SEC-03 leaked-credential closure both 2026-12-20) — still **NO-GO** as a production launch: 12 PARTIALs and free-tier staging hosting remain. Billing is **Razorpay test mode only**; the subscription lifecycle is not live. Current status, one page: [`docs/STATUS.md`](docs/STATUS.md). Full detail: [Current status & known limits](#current-status--known-limits).

## Try it

🌐 **Live app: https://secureguard-main.vercel.app** — open it, create an account or sign in, connect a GitHub or GitLab repository, and run a scan to see ranked findings in the dashboard. The backend/classifier run on free-tier hosting, so a first request after idle can be slow.

## What works now

- **Repository scanning** — AST-based SAST, hardcoded-secret detection, IaC (Terraform, Kubernetes, Docker, CloudFormation), API-spec scanning, and SBOM generation (CycloneDX + SPDX) with NVD enrichment.
- **Node/Next.js specialist pack** — 6 file-level rules generic scanners miss: `NEXT_PUBLIC_` secret exposure, unauthenticated Server Actions, mutating API route handlers without an auth check, `next/image` remotePatterns wildcard host, `eval`/`new Function` in server code, and non-literal `dangerouslySetInnerHTML`. Each rule ships with positive + negative tests; auth detection is name-based (common session helpers), so custom-named guards can be missed — precision over recall, stated plainly.
- **Custom YAML rules** — per-workspace rules that fire as `CUSTOM-*` findings no ML model can suppress, with test-scan before enabling.
- **Measured ML triage** — XGBoost false-positive classifier plus a severity-priority ranker ordering the fix queue; secret findings skip ML and are always kept (fail-safe).
- **Workspaces, RBAC and SSO/OIDC** — multi-tenant organizations, roles, invitations, and Google/GitHub/GitLab login with PKCE (fail-closed when not configured).
- **AI remediation + reports** — Gemini-suggested fixes applied only on analyst confirmation, PDF compliance reports, and an analyst feedback loop feeding retraining.

## What Rishabh built

Built by [Rishabh Sharma](https://github.com/r1shabhsharma05) end to end: the React 19 + TypeScript frontend, the Express 5 / Prisma 7 / PostgreSQL API and scanning engine, the Python FastAPI + XGBoost classifier and ranker services, the Vercel + Render deployment, and the 20-day audit/hardening program whose gate result is quoted above — including publishing the NO-GO verdict instead of hiding it.

## Evidence for the claims above

Every number here is traceable to an artifact in this repo — see [Verified numbers](#verified-numbers) for sources.

| Claim | Evidence |
|---|---|
| Classifier trained/evaluated on real findings | 222 findings (38 real / 184 FP); `v3_real` first-pass accuracy 0.9556 on a 45-finding random-split test (8 real; not repo-split, not production proof — see [`docs/STATUS.md`](docs/STATUS.md)) — `SecureGuard-main/backend/services/fp-classifier/datasets/day8/evaluation_report_v3.json` |
| Ranker quality measured, not asserted | Spearman ρ 0.9446 held-out (labels are heuristic `v0`, disclosed below) — `SecureGuard-main/backend/services/severity-ranker/severity_metadata.json` |
| Custom rules fire on a real repo | 4 CUSTOM findings on a live NodeGoat scan (108 files); 13/13 unit + 29/29 live verification suites |
| Gate: zero FAIL, still NO-GO for production | 31 PASS / 12 PARTIAL / 0 FAIL / 3 N/A (SEC-31 and SEC-03 both closed 2026-12-20; 12 PARTIALs + staging hosting remain) — [`docs/STATUS.md`](docs/STATUS.md), [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) |
| Deployment is up | Frontend, backend and classifier probed 200 on 3 Dec 2026; live app linked above |

![SecureGuard scan flow — connect a repo, scan it, apply custom rules, triage with ML, fix ranked findings](docs/scan-flow-animated.svg)

## About

SecureGuard is an application-security platform built by [Rishabh Sharma](https://github.com/r1shabhsharma05). Connect a GitHub or GitLab repository, run a scan, and get a ranked list of real vulnerabilities — SAST, hardcoded secrets, IaC, API-spec and SBOM — triaged by measured ML models so teams fix what matters first, not noise.

🌐 **Live app:** https://secureguard-main.vercel.app

## Overview

SecureGuard is a multi-tenant application-security platform for software teams. Connect a GitHub or GitLab repository, run a scan, and get a ranked list of real vulnerabilities — not noise.

Most scanners drown teams in findings. SecureGuard attacks that problem from three sides:

1. **Deep scanning** — AST-based SAST, hardcoded-secret detection, IaC scanning (Terraform, Kubernetes, Docker, CloudFormation), API-spec scanning, and SBOM generation (CycloneDX + SPDX) with NVD enrichment.
2. **Your own rules** — write custom YAML rules for your codebase; they fire as `CUSTOM-*` findings that no ML model can suppress.
3. **Measured ML triage** — an XGBoost false-positive classifier and a severity-priority ranker, both trained and evaluated on a real-findings dataset, so the queue is ordered by what to fix first.

**Who it's for:** engineering teams that want security scanning inside their workflow, security engineers who need auditable results, and solo developers who want a real scanner without enterprise bloat.

## How a scan works

1. **Connect a repository** — GitHub or GitLab, via webhooks or a manual scan trigger. Multi-tenant workspaces keep organizations, repos, and findings isolated.
2. **Scan** — the engine extracts AST features (Babel), runs SAST, secret, IaC, and API-spec rules, and generates an SBOM.
3. **Custom rules fire** — your validated YAML rules run against the same tree. Matches become `CUSTOM-*` findings. A rule that fails to compile is skipped with a log line — one bad rule never fails a scan.
4. **ML triage** — findings with ML features are sent to the Python classifier service (`/classify/batch`): the verdict is attached as a **suggestion only** — every finding stays open and visible until a human triages it (classifier has not earned auto-hide trust; see `docs/CLASSIFIER_EVALUATION.md`). Secrets (`SEC-*`) skip ML entirely.
5. **Rank** — the severity ranker blends CWE tier, exposure context, and P(REAL) into a 0–100 priority score (`0.6 × severity + 0.4 × P(REAL) × 100`).
6. **Review in the dashboard** — findings in severity or AI-Priority order, with rule, file, line, ML features, and analyst labels. Confirm, ignore, or apply the Gemini-powered AI fix.
7. **Close the loop** — every Confirm/Ignore/Apply Fix writes a label back to the database, feeding the next retraining round.

## Architecture

```mermaid
flowchart LR
    Dev[Developer browser] -->|HTTPS| SPA[React SPA<br/>Vercel]
    SPA -->|REST /api| API[Express API<br/>Render]
    API -->|Prisma| DB[(PostgreSQL)]
    API -->|scan webhooks| GH[GitHub / GitLab]
    API -->|scanners| SC[SAST / AST<br/>Secrets / IaC<br/>API-spec / SBOM]
    SC -->|custom YAML| CR[Custom rules<br/>CUSTOM-* findings]
    SC -->|mlFeatures| ML[Python ML service<br/>FastAPI :8001]
    ML -->|REAL / FALSE_POSITIVE| FP[XGBoost FP classifier<br/>v3_real]
    ML -->|0-100 priority| SR[XGBoost severity ranker<br/>v0_heuristic]
    ML -->|store| DB
    API -->|remediation| GEM[Gemini API]
    API -->|auth| SSO[SSO / OIDC<br/>Google · GitHub · GitLab]
    API -->|billing| BL[Stripe / Razorpay]
    DB -->|dashboard| SPA
```

Scan data flow (detail): trigger → AST feature extraction → enrichment (dismiss history, git churn, rule map) → classifier batch (`/classify/batch`, chunks of 50) → store findings + `mlFeatures` JSON → dashboard → optional AI-Priority re-sort (`/api/v2/ml/rank` → `/v2/rank/batch`).

## What shipped — Phase 2+3 program (24 Oct – 2 Nov 2026)

A 10-day build program delivered the platform end to end:

| Area | What landed |
|---|---|
| Scanning | AST/SAST, secrets, IaC (Terraform / K8s / Docker / CloudFormation), API-spec scanner, SBOM (CycloneDX + SPDX), NVD enrichment |
| Custom rules | Validated YAML rules engine, per-workspace rules, test-scan against the live repo tree, dashboard Rules page |
| ML triage | FP classifier retrained on 222 real findings (`v3_real`, deployed); severity-priority ranker with AI-Priority dashboard toggle |
| Auth & tenancy | SSO/OIDC (Google, GitHub, GitLab) with PKCE, env-gated and fail-closed; organizations, RBAC, invitations, account deletion |
| Platform | On-prem Docker Compose package, Render + Vercel deploy configs, rate limiting, Turnstile + Sentry wiring, backup/restore docs |
| Workflow | GitHub/GitLab scan webhooks, compliance reports (PDF), AI remediation via Gemini, analyst feedback loop for retraining |

## Verified numbers

Every number below is traceable to an artifact in this repo or a recorded live verification — no marketing figures.

| Number | What it is | Source |
|---|---|---|
| **222** | Real findings in the classifier training/eval dataset (38 real / 184 FP) | `backend/services/fp-classifier/datasets/day8/evaluation_report_v3.json` |
| **0.9556** | `v3_real` first-pass accuracy on the 45-finding random-split test (8 REAL; second pass 1.0 reused the same split after feedback retraining — not clean held-out, not production proof) | Same evaluation report |
| **0.9446** | Severity ranker Spearman ρ (held-out); MAE 0.482, R² 0.9898 | `backend/services/severity-ranker/severity_metadata.json` |
| **4 CUSTOM** | Custom-rule findings fired by a live NodeGoat scan (108 files): 3× CUSTOM-001, 1× CUSTOM-002 | Day-10 live verification, 29/29 suite |
| **13/13 · 29/29** | Custom-rules unit suite / live verification suite | `backend/tests/phase2_day10_custom_rules_verify.js` |
| **365** | Tracked files in the repo at `main` | Git tree at HEAD |
| **41** | Files in `backend/tests/` (unit, integration, verification) | Git tree at HEAD |
| **58 / 17** | Frontend components / backend API route modules | Git tree at HEAD |

> Note: `docs/severity-ranker.md` quotes an older ranker evaluation (Spearman 0.9976). The numbers above come from `severity_metadata.json`, the artifact written by the training run itself, and are the authoritative ones.

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | React 19, Vite 8, TypeScript, Tailwind CSS 4, React Router 7, Framer Motion, GSAP, Lucide, Radix UI |
| Backend | Node.js 20+, Express 5, Prisma 7, PostgreSQL (`pg`), Babel parser/traverse (AST), `js-yaml` (custom rules) |
| ML services | Python 3.11+, FastAPI, XGBoost (`XGBClassifier` + `XGBRegressor`), joblib |
| Auth | JWT + refresh tokens, bcryptjs, SSO/OIDC (Google / GitHub / GitLab, PKCE) |
| Platform | Vercel (frontend SPA), Render (Express API), Docker Compose (on-prem), `express-rate-limit`, Helmet |
| Integrations | GitHub/GitLab webhooks, Google Gemini (AI remediation), Stripe + Razorpay (billing), Nodemailer, Cloudflare Turnstile, Sentry |
| Data | PostgreSQL via Prisma; `mlFeatures` JSON stored per finding; analyst labels feed retraining |

## Features

- **Repository scanning** — SAST with AST feature extraction, secrets, IaC, API-spec, SBOM.
- **Node/Next.js specialist pack** — 6 file-level rules generic scanners miss: `NEXT_PUBLIC_` secret exposure, unauthenticated Server Actions, mutating API route handlers without an auth check, `next/image` remotePatterns wildcard host, `eval`/`new Function` in server code, and non-literal `dangerouslySetInnerHTML`. Each rule ships with positive + negative tests; auth detection is name-based (common session helpers), so custom-named guards can be missed — precision over recall, stated plainly.
- **Custom YAML rules** — team-specific detections that ML can never suppress; test-scan before enabling.
- **False-positive classifier** — XGBoost, trained on real labeled findings, with a feedback loop.
- **Severity ranker** — 0–100 priority blending severity, exploitability context, and P(REAL).
- **Workspaces & RBAC** — organizations, roles, invitations, per-workspace rules and findings.
- **SSO/OIDC** — Google, GitHub, GitLab login with PKCE; fail-closed when not configured.
- **Compliance reports** — PDF reports, CycloneDX/SPDX SBOMs, NVD-enriched findings.
- **AI remediation** — Gemini-suggested fixes, applied only on analyst confirmation.
- **On-prem** — Docker Compose package (`SecureGuard-main/docker-compose.yml`) for self-hosting.

## Project structure

```text
SecureGuard/
├── README.md                        # this file
├── docs/
│   └── scan-flow-animated.svg       # animated scan-flow diagram (SMIL)
└── SecureGuard-main/                # canonical application root
    ├── src/                         # React 19 + Vite frontend (58 components)
    │   ├── components/              # Dashboard, CustomRulesPage, ComplianceReports, …
    │   ├── context/  services/  config/
    ├── backend/                     # Express 5 API + Prisma 7
    │   ├── routes/                  # 17 route modules (scans, repos, ml, billing, …)
    │   ├── utils/                   # securityScanner, astExtractor, customRules, sbom, …
    │   ├── services/
    │   │   ├── fp-classifier/       # FastAPI + XGBoost FP classifier
    │   │   └── severity-ranker/     # FastAPI + XGBoost priority ranker
    │   ├── prisma/                  # schema + migrations
    │   └── tests/                   # 41 files: unit, integration, verification
    ├── docs/                        # readiness, OAuth/SSO, on-prem, backup, ranker docs
    ├── docker-compose.yml           # on-prem package
    ├── render.yaml  vercel.json     # deploy configs
    └── README.md                    # deep technical docs (setup, deploy, verification)
```

## Quickstart

Prerequisites: Node.js 20+, PostgreSQL, Python 3.11+ (only for the classifier service).

```bash
cd SecureGuard-main
npm install
npm install --prefix backend
cp backend/.env.example backend/.env   # fill with local values; never commit .env
npx prisma generate --schema backend/prisma/schema.prisma
```

Frontend env: copy `.env.example` to `.env.local` and set `VITE_API_URL` to the backend origin. Start in separate terminals:

```bash
npm run dev                  # Vite frontend → http://localhost:5173
npm run dev --prefix backend # Express API → http://localhost:5000
```

`GET http://localhost:5000/health` returns a readiness response. Verify with `npm run lint`, `npm run build`, and `npm test --prefix backend` (unit suite plus one API-level end-to-end scan test).

**Deploy:** frontend on Vercel with `SecureGuard-main/` as project root (`VITE_API_URL` → backend URL); backend on Render from `render.yaml` (set `DATABASE_URL`, `JWT_SECRET`, `JWT_REFRESH_SECRET`, `ENCRYPTION_KEY`, `WEBHOOK_SECRET`, `FRONTEND_URL` in the dashboard). Full deployment steps: [`SecureGuard-main/README.md`](SecureGuard-main/README.md).

## Current status & known limits

Phase 2+3 is complete (Day 10, 2 Nov 2026). The 20-day transformation program (14 Nov – 3 Dec 2026) is **complete**: its Day 7 security gate **did not pass** (29 PASS / 12 PARTIAL / 2 FAIL / 3 N/A — the 2 FAILs are owner-gated: git-history purge (SEC-03), tenant RLS policies (SEC-31)), so Phase 4 product features never started and the release recommendation is **NO-GO** — see [`docs/FINAL_AUDIT_REPORT.md`](docs/FINAL_AUDIT_REPORT.md), [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) and [`docs/PRODUCTION_READINESS_REPORT.md`](docs/PRODUCTION_READINESS_REPORT.md). What the program delivered: 20 audit docs, Turnstile live, strict id params, first backup + trial restore (24 Nov), CI test workflow (backend-unit green on its first run), keepalive alerting, ARTEX fixes live, and a precise unblock list for a real release. At program end CI was 1/3 jobs green, the dependency scan was failing, E2E coverage was zero, and the landing hero carried fabricated stats with no data source. A trust fix on 20 Dec 2026 removed those stats, labelled the product a demo/work in progress on the landing page and here, fixed the 12 frontend ESLint errors at the root cause (no rule disabled), patched the dependency advisories (cross-spawn, semver, minimatch, vite; OSV scan reported 0 findings after the fix), and added one API-level end-to-end scan test to the backend suite (real auth, RBAC, queue, scanner, and persisted finding against an in-memory Prisma stand-in). Browser E2E and frontend unit tests are still zero, and none of this changes the NO-GO above. The deployment is up (frontend/backend/classifier all 200, probed 3 Dec) and usable as a demo/staging-grade deployment, not a production launch. The following are **not done** — listed here so nobody mistakes the roadmap for reality:

- **Billing (Razorpay) lifecycle is incomplete** — `planPrices` returns null and create-subscription returns 502 on fresh organizations. Test-mode plans exist; the lifecycle is not live.
- **Mobile layout (~390px) is not verified.**
- **On-prem package is statically verified only** — never smoke-tested (no Docker in the build environment).
- **SAML is not built.** SSO is OIDC only.
- **Sentry is inert without keys** — wired in code, no DSN set, not active in production. (Turnstile is live since 24 Nov: widget renders on `/signup`, backend 400s without a token.)
- **Backups are manual-only** — first backup taken 24 Nov 2026 + trial restore passed (row counts matched), but there is no recurring schedule, the last backup is 9 days old, and PITR is unverified.
- **Rate limiting is per-instance in-memory** — a shared-store decision is still open, so the effective limit scales with instance count.
- **Ranker labels are heuristic, not analyst-labeled** (`label_source: heuristic_v0`) — the serving contract is fixed so analyst-labeled weights can drop in later.
- **No frontend unit tests.** A Playwright core-journey test and a real-Postgres auth suite were added 20 Dec 2026 and green in CI since 20 Dec 2026 (Tests #32, all 5 jobs); the frontend gate is build + lint.

Update (20 Dec 2026): [`SECURITY.md`](SECURITY.md) now documents private vulnerability reporting, scan scope/limitations, and the SEC-03/SEC-31 blockers. One end-to-end scan test (`backend/tests/e2eScan.test.js` — real scanner over a throwaway vulnerable + safe project, asserting the SQLi finding and a clean safe file) runs in the CI backend suite; broader E2E coverage is still open. SEC-31 tenant isolation: the RLS migration is now self-contained (drops permissive policies, 17 tenant policies on 14 tables) with a two-organization real-Postgres integration suite in CI (`tenant-isolation` job); production enforcement applied 2026-12-20 (17 tenant policies, 0 permissive, live smoke passed) — SEC-31 PASS. SEC-03 closed 2026-12-20: leaked JWT rotated 2026-11-08, legacy MongoDB user glanexus_admin deleted in Atlas with its paused gla-nexus cluster; dead values remain in git history, history rewrite declined by owner. Gate 31 PASS / 12 PARTIAL / 0 FAIL / 3 N/A; production launch still NO-GO on PARTIALs + staging hosting. A live two-org prod matrix with a second account was not run; evidence is the CI two-org suite on the identical migration plus prod policy counts. Update (23 Dec 2026): Supabase advisor criticals (`rls_disabled_in_public`, `sensitive_columns_exposed`) traced to default `anon`/`authenticated` grants on the 6 non-tenant tables; migration `20261223_revoke_anon_postgrest` revokes those grants and enables RLS on those tables with a `secureguard_app`-only policy — applied in the Supabase SQL Editor on 23 Dec 2026 — Advisors → Security now shows 0 errors (both criticals cleared, 31 unrelated warnings remain) and a live login test passed with the dashboard loading real data.

## Docs

- [SecureGuard-main/README.md](SecureGuard-main/README.md) — full technical docs: setup, deployment, verification, security checklist.
- [SecureGuard-main/docs/production-readiness-report.md](SecureGuard-main/docs/production-readiness-report.md) — readiness review.
- [SecureGuard-main/docs/OAUTH_SSO.md](SecureGuard-main/docs/OAUTH_SSO.md) — SSO/OIDC setup.
- [SecureGuard-main/docs/CI_INTEGRATION.md](SecureGuard-main/docs/CI_INTEGRATION.md) — CI pipeline integration (Jenkins/CircleCI/GitHub Actions via API key, not native plugins).
- [SecureGuard-main/docs/JIRA_INTEGRATION.md](SecureGuard-main/docs/JIRA_INTEGRATION.md) — Jira issue creation on scan completion (implemented + unit-tested; live verification pending owner Jira credentials).
- [SecureGuard-main/docs/ON_PREM.md](SecureGuard-main/docs/ON_PREM.md) — self-hosting.
- [SecureGuard-main/docs/BACKUP_AND_RESTORE.md](SecureGuard-main/docs/BACKUP_AND_RESTORE.md) — backup procedure.
- [SecureGuard-main/docs/severity-ranker.md](SecureGuard-main/docs/severity-ranker.md) — ranker design and upgrade path.
- [SecureGuard-main/LIMITATIONS.md](SecureGuard-main/LIMITATIONS.md) — known ML/AST limitations and mitigations.
- [SecureGuard-main/project_status.md](SecureGuard-main/project_status.md) — true final state of the Phase 2+3 program.

## License

No `LICENSE` file is present in this repository yet.
