# Day 17 — SEO / AEO / GEO and performance audit (screenshot 02)

**Date:** 2026-11-30 (Day 17 of the 20-day program)
**Remote HEAD audited:** `63a1614` ("day 16 website completion audit, gate re-check",
29 Nov 2026) — unchanged since Day 16, no owner decisions since Day 15.
**Gate re-check first:** **STILL NOT PASSED — 29 PASS / 12 PARTIAL / 2 FAIL /
0 BLOCKED / 3 N/A** (unchanged). The 2 FAILs are owner-gated (SEC-03 git-history
purge, SEC-31 tenant RLS Step E). Phase 4/5 build work stays blocked — this is
a read-only audit, no features built.

## Method and limits (read plainly)

- Read-only inspection of the SEO surface at `63a1614`: `index.html` head,
  `PageMeta.tsx`, `App.tsx` routes, `public/sitemap.xml`, `public/robots.txt`,
  `vercel.json`, `Hero.tsx`, `Pricing.tsx`, `Footer.tsx`, `public/` assets.
  Remote HEAD verified via the GitHub API (not the local clone).
- Live probes this run (curl): frontend 200; `robots.txt`, `sitemap.xml`,
  `og-image.png`, `favicon.svg`, `site.webmanifest` all 200; homepage HTML
  4,169 B; main JS bundle 768,282 B; main CSS 120,408 B; brotli on.
  Backend `/health` 200 and classifier `/health` 200 on retry (first attempt
  returned empty — Render cold start, same transient as Day 16).
- Live JS bundle (`index-mwjsu-Z1.js`, fetched and grepped this run) used to
  verify absence claims: `FAQ` 0 hits, `testimonial` 0, `case stud` 0,
  `sameAs` 0, `llms` 0, `skip-link` 0, `WebSite`/`FAQPage` 0. Hero-stat labels
  (`Vulnerabilities Found`, `Repos Protected`, `Uptime SLA`, `Avg Scan Time`)
  ARE present in the live bundle — finding S1 below.
- Real Lighthouse run via PageSpeed Insights web UI (mobile, Moto G Power,
  Slow 4G, Lighthouse 13.6.0, 01:09 IST): Performance 92, Accessibility 81,
  Best Practices 96, SEO 100. Full numbers in §Performance. The PSI API
  returned 429 (anonymous daily quota exhausted), so the web UI was used
  instead — same engine, no key. Desktop was not run.
- No local tests, build, OSV or Gitleaks ran this turn (clone failed the
  execution-risk check, same as Days 13–16). Test counts cited are Day 12's
  fresh evidence (25 Nov) and the existing load-test doc — labelled as such,
  not re-measured today. No sign-in, no form submit, no authenticated flows.
- Scope note (seo-geo-aeo skill): the skill asks Quick vs Full first. This is
  a detached 1 AM cron run with no user present; the plan's Day 17 scope
  (metadata, sitemap, robots, structured data, documentation, image
  optimisation, Core Web Vitals) is the user's standing choice, so this is a
  **Full** audit of that scope. No .docx/.pdf companion: the program's
  deliverable convention is a repo markdown doc.

## Scores (skill rubric 1–10)

| Dimension | Score | Status | Key takeaway |
|---|---|---|---|
| SEO | 7/10 | On Track | Technical foundation is solid (Lighthouse SEO 100); content depth is the gap — one marketing page, no service/FAQ/research pages |
| GEO | 5/10 | Needs Work | AI crawlers allowed and basic schema present, but no entity info, no citable content, JS-only breadcrumb schema |
| AEO | 3/10 | Needs Work | No FAQ content, no FAQPage/HowTo/Speakable schema, no question-phrased headings or direct-answer paragraphs |
| **Combined** | **15/30** | | |

## Screenshot 02 — "20 Claude Tasks To Boost SEO, AEO & GEO"

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Allow AI Crawlers | PRESENT | `robots.txt`: `User-agent: * / Allow: /` — no AI-crawler block (GPTBot, ClaudeBot, PerplexityBot all allowed). No `llms.txt` yet (finding S9) |
| 2 | Fix Your robots.txt | PRESENT | Valid, sitemap pointer correct, `/dashboard`, `/onboarding`, `/accept-invite`, `/reset-password` disallowed. Gaps: `/verify-email`, `/oauth/callback`, `/vulnerabilities/`, `/scans/` not disallowed (finding S5) |
| 3 | Create An XML Sitemap | PARTIAL | Valid, 6 URLs, covers every public route (`/`, `/login`, `/signup`, `/contact`, `/privacy`, `/terms`). `lastmod` 2026-10-31 / 2026-11-01 — **30 / 29 days stale** (finding S6; W8 remainder) |
| 4 | Add Schema Markup | PRESENT | `SoftwareApplication` JSON-LD in `index.html` (static, crawler-visible) + `BreadcrumbList` JSON-LD injected by `PageMeta.tsx`. Gaps: offers block wrong (S2), no Organization/WebSite/FAQPage (S3), breadcrumbs JS-only (S4) |
| 5 | Add Business Schema | PARTIAL | `publisher` Organization embedded inside the SoftwareApplication block only. No standalone Organization schema, no `sameAs`, no `contactPoint`, no address |
| 6 | Optimize Homepage | PRESENT | Title 47 chars ("SecureGaurd — AI-Powered Code Security Platform"), meta description 140 chars, single H1 ("Secure Your Code Before You Ship"), canonical self-referencing, OG + Twitter `summary_large_image`. Minor: title/description sit just under the 50–60 / 150–160 optimal bands; H1 carries no target keyword (SAST, vulnerability scanner). Hero stats are fabricated — finding S1, not counted here |
| 7 | Create Service Pages | MISSING | No `/features`, `/sast`, `/scanning` or similar routes (`App.tsx`); Features is a homepage section only. Nothing to rank for service keywords |
| 8 | Add Website FAQs | MISSING | No FAQ content anywhere — 0 hits for `FAQ`/`Frequently` in the live bundle, no FAQ page/section, no FAQPage schema |
| 9 | Publish Research | MISSING | No blog, research or docs section on the public site. `docs/` in the repo is internal program documentation, not public web content |
| 10 | Compare Competitors | MISSING | As a public page. `docs/COMPETITOR_RESEARCH.md` exists (Day 2) but is repo-internal, not published |
| 11 | Collect Reviews | MISSING | No testimonials, reviews, star ratings or customer quotes anywhere — 0 hits in the live bundle. Correctly absent (none fabricated); collection is an owner/marketing action, not a code fix |
| 12 | Build Directory Listings | UNVERIFIED | Off-site activity (Product Hunt, directories). No evidence in the repo either way; cannot be verified from code. Owner action |
| 13 | Fix Business Info | MISSING | No NAP published: no business address, phone or email anywhere on the site. Only a GitHub link and the contact form. Footer has no contact email (Day 16 discarded the browser's invented `privacy@`/`support@` addresses — they are not in the product) |
| 14 | Add Author Credentials | MISSING | No authors, bylines or credentials anywhere. Becomes relevant when research/blog content ships (item 9); nothing to attach credentials to today |
| 15 | Publish Case Studies | MISSING | None — 0 hits for `case stud` in the live bundle |
| 16 | Update Your Pricing | PRESENT | Real prices in `Pricing.tsx`: Starter `$0` forever free, Pro `$29` per seat/month, Enterprise Custom; "14-day free trial, no credit card required". Caveat (not re-litigated here): the billing lifecycle is incomplete per README/Day 15 (Razorpay test-mode only, create-subscription 502 on fresh orgs) — the page is accurate as a price list, but trial/billing fulfilment is not live |
| 17 | Add Internal Links | PRESENT | Footer, Navbar, breadcrumbs (`Breadcrumbs.tsx` + JSON-LD), contact page links to `/signup` and `/#features`. All real destinations (Day 8 fix, no `#` links). Limited by the absence of service pages (item 7) — there is little to link to |
| 18 | Improve Page Speed | MEASURED | See §Performance. Mobile Performance 92 (target 90+ MET), LCP 3.3 s (above the 2.5 s "good" threshold), FCP 1.5 s, TBT 50 ms, CLS 0. Render-blocking requests cost 860 ms; 144 KiB unused JS. No CrUX real-user data |
| 19 | Optimize For Mobile | PRESENT | `viewport` meta; mobile layouts code-verified Day 14; the PSI mobile run completed with no mobile-specific failure except the touch-target item (same 4 unnamed buttons as the a11y failure, finding S7). Not re-probed live on a small viewport this run |
| 20 | Test ChatGPT Recommendations | UNVERIFIED | Manual owner step — no tool in this run queries ChatGPT Search/Perplexity. Procedure: ask "what is SecureGaurd AI code security" and "best AI vulnerability scanner for GitHub" in ChatGPT Search and Perplexity; record whether secureguard-main.vercel.app is cited, and what it is cited for. Do not treat a single query as a ranking verdict |

Screenshot 02: **7 PRESENT / 2 PARTIAL / 8 MISSING / 1 MEASURED / 2 UNVERIFIED
(20 items).** No item was built this run — gate-blocked.

## Performance — measured, not estimated

**PageSpeed Insights, mobile (Moto G Power, Slow 4G, Lighthouse 13.6.0,
01:09 IST 30 Nov; report:
`pagespeed.web.dev/analysis/https-secureguard-main-vercel-app/05tbz2uecvzagkxosp3qbq?form_factor=mobile`).
Plan targets: Performance 90+, Accessibility 95+, Best Practices 95+,
SEO 95+. Actual: Performance 92 ✓, Accessibility 81 ✗, Best Practices 96 ✓,
SEO 100 ✓.**

| Metric | Value | Target / note |
|---|---|---|
| Performance | 92 | target 90+ — MET |
| Accessibility | 81 | target 95+ — MISSED (finding S7) |
| Best Practices | 96 | target 95+ — MET |
| SEO | 100 | target 95+ — MET, 10/10 audits passed, structured data valid |
| FCP | 1.5 s | |
| LCP | 3.3 s | "good" ≤ 2.5 s — MISSED; LCP element is `p.hero-sub`; element render delay 2,020 ms |
| TBT | 50 ms | good |
| CLS | 0 | good |
| Speed Index | 2.2 s | |
| TTI | — | not shown as a separate metric in Lighthouse 13.6.0; not invented |
| CrUX real-user data | No Data | too little traffic to report — expected for this site |

**Opportunities / diagnostics (top 5):**
1. Render-blocking requests — est. saving 860 ms. Blockers: `index-ByRVAafX.css`
   (870 ms), `Skeleton-Bx4lIErs.css` (180 ms), Google Fonts css2
   (Inter/Outfit/Plus Jakarta Sans, 1,500 ms) and Arvo (750 ms). Fonts are
   the single biggest render-blocker.
2. Reduce unused JavaScript — est. saving 144 KiB (143.8 KiB from
   `index-mwjsu-Z1.js`, 236.7 KiB transfer). One 768 KB bundle, no code
   splitting on the public shell.
3. Reduce unused CSS — est. saving 20 KiB (from `index-ByRVAafX.css`,
   24.6 KiB transfer).
4. Avoid long main-thread tasks — 2 tasks in `index-mwjsu-Z1.js` (95 ms @
   3,239 ms; 57 ms @ 3,168 ms).
5. Avoid non-composited animations — `span.live-dot` (animates `box-shadow`)
   and `div.scan-beam` (animates `top`); use `transform`/`opacity` only.

**Supporting measurements (curl, this run):** homepage HTML 4,169 B, TTFB
0.77–1.26 s (Vercel cache HIT, `Age: 61282`); main JS 768,282 B; main CSS
120,408 B; Skeleton chunk 10,120 B; brotli `Content-Encoding: br` on;
immutable caching on `/assets/*`; `logo.webp` 7,736 B (PNG fallback 65,202 B);
`og-image.png` 43,388 B; no image-size opportunity listed by Lighthouse.
DOM 454 elements, depth 11. Critical path 797 ms ending in `/api/auth/me`.
Google Fonts 51 KiB transfer. **Best-practices failures:** console error —
`/api/auth/me` 401 for logged-out visitors; missing source maps for the large
first-party JS; CSP effectiveness notes (host allowlists, no Trusted Types
directive). Agentic Browsing (new Lighthouse category): 1/4.

**W7 (Day 16) — RESOLVED as measured.** Load speed and contrast are no
longer UNVERIFIED: speed is measured above; contrast is a **measured FAIL**
— Lighthouse flags `p.visual-detail` ("Set thresholds by severity…") and
`body` for insufficient contrast ratio (finding S7).

**W8 (Day 16) — CORRECTED in part.** Day 16 recorded "no HSTS header" from
`vercel.json`, which does not declare one. The **live response does carry
`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`**
— a Vercel platform default on `*.vercel.app`. HSTS is therefore PRESENT
live; relying on the platform default rather than declaring it in
`vercel.json` is the remaining hygiene note. The other half of W8 stands:
sitemap `lastmod` is 30 / 29 days stale (finding S6).

## New findings (post-gate build order)

- **S1 — HIGH — Hero stats are fabricated.** `Hero.tsx` STATS renders
  "10M+ Vulnerabilities Found", "50K+ Repos Protected", "99.9% Uptime SLA",
  "<50ms Avg Scan Time" as fact. There is no data source for any of them:
  the product has no 50K repos, no measured uptime SLA, and no production
  scan-time average. The labels are present in the **live bundle**. This
  directly contradicts the README's own "Verified numbers" section ("no
  marketing figures") and violates the plan's non-negotiable "no fabricated
  analytics" rule. It is also a GEO liability: AI engines that cite these
  numbers propagate false claims about the product. Fix: replace with real
  measured numbers (classifier eval metrics, real scan counts) or remove
  the stats bar. The scan-terminal visual is a staged demo — acceptable as
  illustration — but the "LIVE" badge plus "Analyzing 1,247 files…" reads as
  a real scan; label it as a demo or drop the LIVE badge.
- **S7 — MEDIUM — Accessibility 81, below the 95 target (measured).**
  5 failed audits, 19 passed: (a) 4 `button.indicator-dot` buttons in
  `div.how-visual` have no accessible name — also the touch-target failure;
  (b) `div.toast-stack` uses prohibited ARIA (`aria-live="polite"` +
  `aria-label`); (c) contrast failures on `p.visual-detail` and `body`;
  (d) heading order — `h4.footer-col-title` skips levels. All five are
  small, named fixes. This closes Day 16 item 01-13 (contrast) as a real
  FAIL, not an unknown.
- **S8 — MEDIUM — LCP 3.3 s; render-blocking fonts + un-split bundle.**
  Biggest wins in order: self-host/subset the Google Fonts (or drop Arvo to
  the 404 only), code-split the 768 KB bundle so the public shell does not
  ship the dashboard code, inline critical CSS / defer the rest. No image
  work needed — Lighthouse lists no image opportunity.
- **S2 — MEDIUM — Schema `offers` block is wrong.** `index.html` JSON-LD
  says price `"0"`, currency `INR`. Real pricing is USD: Starter $0, Pro
  $29/seat/mo, Enterprise custom. Fix the block to USD + the real plans, or
  drop `offers` until billing is live.
- **S3 — MEDIUM — No standalone Organization schema.** Add `Organization`
  with `name`, `logo`, `url`, `sameAs` (GitHub repo URL) and `contactPoint`
  once a real contact email exists (item 13). This is the entity signal GEO
  needs; without it, AI engines have no brand entity to cite.
- **S6 — LOW — Sitemap `lastmod` stale (30 / 29 days).** Regenerate
  `lastmod` at deploy time (or drop `lastmod` rather than ship a stale one).
- **S5 — LOW — `robots.txt` gaps.** Add `Disallow: /verify-email`,
  `/oauth/callback`, `/vulnerabilities/`, `/scans/` — all private, all
  currently relying on client-side `noindex` that non-JS crawlers never see.
- **S9 — LOW — No `llms.txt`.** Add a short `llms.txt` at the site root
  (product summary + links to the public pages) for AI crawlers; keep it
  honest — link only pages that exist.
- **S4 — LOW — Breadcrumb JSON-LD is client-side only.** `PageMeta.tsx`
  injects it after JS runs; non-JS crawlers (most AI crawlers) never see it.
  Options: prerender the public pages, or accept Google-only breadcrumbs.
- **S10 — LOW — Best-practices notes.** Silence the logged-out
  `/api/auth/me` 401 console error (expected probe, should not log as an
  error); ship source maps for the large bundle or accept the Lighthouse
  note; consider a Trusted Types directive when the CSP is next touched.

**Post-gate build order (smallest first, after W1–W8):** S1 → S7 → S8 →
S2 → S3 → S6 → S5 → S9 → S4 → S10 → content pages (FAQ, service pages,
research, case studies, reviews, business info). Content pages are the
largest work and depend on the owner for reviews/business info; they are
not code-only fixes.

## Gate re-check detail (Day 17)

- Counts stand at **29 / 12 / 2 / 0 / 3** (Day 12 recount settled). Nothing
  since Day 16 changes them: the only state is remote HEAD `63a1614`
  (Day 16's own commits); no code commits and no owner decisions since
  Day 16. SEC-03 (history purge — needs the owner's word + Atlas MFA) and
  SEC-31 (Step E decisions — backup-first, extra tables, export-feedback
  503 design) both still FAIL, both owner-gated.
- **W7 is now measured** (PSI mobile 92/81/96/100 above) — it was the last
  Day 16 item marked UNVERIFIED for speed/contrast. **W8 is half-corrected**
  (HSTS present live via Vercel default; `lastmod` still stale). Neither
  changes the gate counts: W-items are website findings, not checklist
  items, and the two FAILs are untouched.
- Live probes: frontend 200, backend `/health` 200, classifier `/health`
  200 (first attempt empty — cold start — retry 200 in 1.05 s / 0.79 s);
  `sitemap.xml`, `robots.txt`, `og-image.png`, `favicon.svg`,
  `site.webmanifest`, `logo.webp` all 200.

## Still blocked on the owner (unchanged)

History-rewrite word + Atlas MFA code (SEC-03), SEC-31 Step E decisions,
classifier-copy deletion approval (SEC-06), 2 mailboxes for the live
cross-tenant matrix. Plus, from this audit: real numbers to replace the
hero stats (S1 — owner must say which real figures may be published),
business contact details for NAP/schema (items 13, S3), and the
ChatGPT-recommendation check (item 20).

## Next (Day 18, 1 Dec)

Full testing (plan Day 18: unit, integration, E2E, API, security regression,
cross-browser). Gate re-check first; if still failing, Day 18 stays a
read-only test audit — no Phase 4/5 build. The Day 17 PSI numbers are the
performance baseline Day 18/19 measure against: Performance 92, Accessibility
81, Best Practices 96, SEO 100 (mobile, Lighthouse 13.6.0).
