# Day 16 — Website completion audit (screenshots 01 + 05)

**Date:** 2026-11-29 (Day 16 of the 20-day program)
**Remote HEAD audited:** `18d1d4f` ("fix artex findings: redos guard, repo allowlist,
invitation resolvers", 28 Nov 2026) — parent `5518b41` (Day 15)
**Gate re-check first:** **STILL NOT PASSED — 29 PASS / 12 PARTIAL / 2 FAIL /
0 BLOCKED / 3 N/A** (unchanged). The 2 FAILs are owner-gated (SEC-03 git-history
purge, SEC-31 tenant RLS Step E); no owner decisions since Day 15. Phase 4/5
build work stays blocked — this is a read-only audit, no features built.

## Method and limits (read plainly)

- Read-only inspection of the website surface at `18d1d4f`: routes, legal pages,
  cookie consent, contact form, 404, `index.html` head, `vercel.json`,
  `public/` assets. Four key files verified byte-identical between remote
  `18d1d4f` and the local clone (GitHub API): `SecureGaurd-main/src/components/
  LegalPages.tsx`, `src/App.tsx`, `index.html`, `public/sitemap.xml`.
- Live probes this run (curl): frontend 200; backend `/health` 200 `{"status":
  "ok","db":"up"}`; classifier `/health` 200 `model_loaded: true` v2.2.1 /
  `v3_real` (first probe hit a transient cold-start 000, retry 200 in 0.77 s);
  invite-inspect with a bogus token → **404 "Invalid or non-existent
  invitation"** (Day 15 defect F1 is FIXED live); billing webhook without
  signature → 400; `sitemap.xml`, `robots.txt`, `og-image.png`, `favicon.svg`,
  `favicon.ico`, `site.webmanifest`, `logo.webp` all 200.
- Live browser check of the public site ran 01:03–01:04 IST (public pages only,
  no sign-in, no form submit). **Reliability note:** that report's
  privacy/terms section titles, contact emails (`privacy@secureguard.dev`,
  `legal@secureguard.dev`, `support@secureguard.dev`), phone number
  (+1 (555) 123-4567), "San Francisco, CA" and "Get in touch" heading are
  **not in the product**: none of those strings occur in the local source or
  in the live JS bundle (`index-mwjsu-Z1.js`, fetched and grepped this run),
  which instead contains the real copy ("Data we collect", "Contact us"). Those
  details are discarded. What the browser report corroborates and is used here:
  pages render without browser errors; hero CTAs "Start Free Trial" /
  "Watch Demo" (confirmed in `Hero.tsx`); footer Privacy/Terms/Cookie Settings
  links (confirmed in `Footer.tsx`); the 404 renders with the typos quoted
  below (confirmed in `NotFound.tsx`); sitemap/robots contents (match the
  local files exactly); og-image 1200×630 and favicon render.
- The browser also reported **no cookie-consent banner on first load**. Not
  taken as evidence of absence: the shared browser profile may already hold a
  stored consent choice in localStorage, and the banner only shows while the
  choice is undecided. The banner code is present in the **live bundle**
  (`cookie-banner`, `Accept all` strings found in `index-mwjsu-Z1.js`), so the
  banner shipped; a true first-visit render is UNVERIFIED this run.
- No local tests, build, OSV or Gitleaks ran this turn (clone failed the
  execution-risk check, same as Days 13–15). No Lighthouse/axe run: page-load
  speed and colour contrast are UNVERIFIED this run, stated as such below.
  Authenticated flows were not probed (no credentials).

## Screenshot 01 — "20 things before launching your website"

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 1 | Privacy-policy page | PRESENT | `SecureGaurd-main/src/components/LegalPages.tsx` (Day 9, real content, 8 sections, no certifications claimed); route `/privacy` in `App.tsx`; footer-linked; renders live |
| 2 | Terms and conditions page | PRESENT | Same file, `TermsOfService` (8 sections); route `/terms`; footer-linked; renders live |
| 3 | Secrets off the front end | PRESENT | Gate-verified Days 3–4; only public config in the bundle (Turnstile site key is public by design) |
| 4 | Force HTTPS | PRESENT | Vercel auto-HTTPS; CSP `upgrade-insecure-requests` in `vercel.json`. Minor: no `Strict-Transport-Security` header set (finding W8) |
| 5 | Cookie consent banner | PRESENT | `CookieConsent.tsx` + `utils/analytics.ts`: banner while undecided, Accept/Reject/Customize, choice in localStorage, footer "Cookie Settings" re-opens preferences; banner strings present in the live bundle. First-visit render UNVERIFIED (shared-profile caveat above) |
| 6 | Meta titles and descriptions | PRESENT | `index.html` head + `PageMeta.tsx` per-page title/description/OG/canonical, private pages `noindex` |
| 7 | Social preview image | PRESENT | `public/og-image.png` 1200×630, loads live; OG + Twitter `summary_large_image` tags in `index.html` |
| 8 | Favicon | PRESENT | SVG + 16/32 PNG + ICO + Apple touch icon + `site.webmanifest`; all 200 live |
| 9 | Sitemap and robots.txt | PRESENT | `public/sitemap.xml` (6 public URLs) + `public/robots.txt` (auth pages disallowed, sitemap pointer); both 200 live. `lastmod` 31 Oct / 1 Nov — slightly stale (W8; Day 17 depth) |
| 10 | Alt text on images | PRESENT | Both `<img>` in `src/` carry `alt` (footer logo has alt + width/height + lazy loading); no `<img>` without `alt` |
| 11 | Compress images | PARTIAL | `logo.webp` (7.7 KB) served first via `<picture>` with PNG fallback; `og-image.png` 43 KB is reasonable. No responsive `srcset`, no AVIF, no build-time image optimisation; the 404 background is a 1.37 MB hotlinked GIF (finding W1) |
| 12 | Page load speed | UNVERIFIED | No Lighthouse run this turn. Present: font preconnect + `display=swap`, immutable caching on `/assets/*`, frontend 200 in ~0.93 s via curl. Needs a measured Lighthouse pass (Day 17) |
| 13 | Colour contrast | UNVERIFIED | No axe/Lighthouse run this turn; no contrast failure known or flagged by the Day 14 UX audit. Needs a measured pass |
| 14 | Mobile friendly | PRESENT | `viewport` meta; Day 14 found mobile layouts present (code-verified); responsive CSS. Not re-probed live on a small viewport this run |
| 15 | Custom 404 page | PARTIAL | Real catch-all route, renders live with "Go to Home". But unbranded (no Navbar/Footer — `NotFound` is a standalone route in `App.tsx`) and copy has typos ("Look like you're lost", "the page you are looking for not available!") kept from the CodePen original; background GIF is hotlinked (W1) |
| 16 | Broken links | PRESENT | Footer links are all real destinations (no `#` links; Day 8 fix); GitHub link is the real repo; sitemap URLs are all valid routes. No automated link crawl ran this turn |
| 17 | Form validation | PRESENT | Contact form: name 2–100, email regex, subject ≤140, message 10–2000, inline errors, `role="alert"`; auth forms have smart validation (Day 14) |
| 18 | Spam/bot protection | PRESENT | Turnstile widget wired (`TurnstileWidget.tsx`, `challenges.cloudflare.com` in live bundle), honeypot `company` field, backend rate limiting; SEC-34 PASS Day 11 ("Turnstile live end to end", commit `1a11ff9`). Caveat: the live browser view showed the `aria-label="Security check"` container in the DOM but no visible challenge widget in that view — live key state rests on the Day 11 verification, not re-probed today |
| 19 | Analytics | PRESENT | First-party only, consent-gated (`POST /api/analytics/events` only when analytics consent granted), no third-party tracker; disclosed in Privacy §1/§4 |
| 20 | One clear call to action | PRESENT | Hero primary "Start Free Trial" + secondary "Watch Demo" (`Hero.tsx`); same CTA in Navbar and Pricing |

Screenshot 01: **16 PRESENT / 2 PARTIAL / 0 MISSING / 2 UNVERIFIED.**

## Screenshot 05 — "11 things to check in your vibe-coded website"

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 1 | Privacy Policy | PRESENT | See 01-1 |
| 2 | Terms & conditions | PRESENT | See 01-2 |
| 3 | Cookie policy | PARTIAL | No standalone cookie-policy page/route. Cookies are covered in Privacy §4 (session cookie, consent-gated analytics, change choice via footer "Cookie Settings") and the consent dialog explains both categories. A dedicated page is still missing |
| 4 | Refund Policy | MISSING | No `/refund` page and no refund terms anywhere. Terms §4 covers cancellation at end of billing period only. Mitigating fact: billing is Razorpay test-mode only and live billing is blocked on owner KYC, so no paid charges exist to refund yet — but the page must exist before launch |
| 5 | Cookie + form consent | PRESENT | Cookie consent banner + preferences (01-5). Contact form: no marketing-consent checkbox is needed — there is no newsletter/marketing list; form-data use is disclosed in Privacy §1 ("Contact messages … kept so we can reply") |
| 6 | What user data you collect | PRESENT | Privacy §1 lists 6 categories: account, repository/scan findings, access tokens, analytics (consent-gated), contact messages, security/audit data |
| 7 | Third-party embeds | PARTIAL | Privacy §3 names the real processors (Render, Vercel, Supabase, Brevo, Razorpay, Turnstile, Sentry). NOT named: Google Fonts (`fonts.googleapis.com` / `gstatic`, loaded on every page) and the hotlinked Dribbble GIF on the 404 (W1) |
| 8 | Alt text + colour contrast | PARTIAL | Alt text PRESENT (01-10); contrast UNVERIFIED this run (01-13) |
| 9 | Keyboard navigation / clear buttons | PARTIAL | `:focus-visible` styles on interactive controls; route changes scroll to top instantly (noted as better for keyboard/screen-reader users in `PageMeta.tsx`); buttons have clear labels. Missing: no skip-link, no keyboard shortcuts (Day 14 already flagged shortcuts missing) |
| 10 | Fake review claims + legal | N/A | No testimonials, reviews, star ratings or customer claims anywhere in the product — nothing to fake, no review claims made |
| 11 | Copyrighted images + local laws | PARTIAL | Own assets only otherwise (logo, og-image); footer "© 2026 SecureGuard. All rights reserved." BUT the 404 background is a third-party Dribbble GIF, hotlinked (W1 — someone else's artwork, 1.37 MB, no licence), and the Terms name no governing-law jurisdiction ("to the extent permitted by law" only) |

Screenshot 05: **4 PRESENT / 5 PARTIAL / 1 MISSING / 1 N/A.**

**Combined Day 16: 20 PRESENT / 7 PARTIAL / 1 MISSING / 1 N/A / 2 UNVERIFIED
(31 items). No item was built this run — gate-blocked.**

## Phase 5 extras checked (plan §Phase 5)

- Loading / empty / error states + toast notifications: PRESENT (Day 14 audit:
  skeleton loaders, loading/empty states, in-app toasts; `ToastProvider`
  wraps the app in `App.tsx`).
- Reduced motion: PRESENT — global `@media (prefers-reduced-motion: reduce)`
  in `index.css`, plus `MotionConfig reducedMotion="user"`, GSAP/Hero/Navbar
  checks.
- Copyright: PRESENT — footer "© 2026 SecureGuard. All rights reserved."
- Contact form: PRESENT, real endpoint `POST /api/contact` (Brevo email),
  success only on 200/201, honest server errors shown.
- Security headers: PRESENT — CSP (incl. `upgrade-insecure-requests`),
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`,
  `Permissions-Policy`, COOP in `vercel.json` (SEC-19 PASS).

## New findings (post-gate build order, smallest first)

- **W1 — 404 page hotlinks a third-party GIF; self-hosted copy does not exist.**
  `NotFound.css:29` loads `https://cdn.dribbble.com/users/285475/screenshots/
  2083086/dribbble_1.gif` (200, 1.37 MB) as the 404 background, while
  `NotFound.tsx` claims it is "self-hosted at /404.gif so the page never
  depends on a hotlinked CDN". No `404.gif` exists in `public/` or `dist/`,
  and live `/404.gif` returns `text/html` (the SPA fallback), not a GIF.
  Fix: download the GIF only if its licence allows (it is Dribbble artwork —
  check first; otherwise replace with an owned asset), self-host it, fix the
  CSS comment.
- **W2 — 404 is unbranded and has typos.** No Navbar/Footer on the route
  (`App.tsx` catch-all renders bare `NotFound`); copy reads "Look like you're
  lost" / "the page you are looking for not available!" (typos in the source,
  kept from the CodePen original). Fix: wrap in the site chrome, fix copy.
- **W3 — No refund policy** (05-4 above). Add before any live billing.
- **W4 — No standalone cookie-policy page** (05-3 above). Add a `/cookies`
  route or fold a full cookie section into the footer links.
- **W5 — Google Fonts not disclosed** (05-7 above). Name it in Privacy §3.
- **W6 — No skip-link; no keyboard shortcuts** (05-9 above). Add a skip-link
  at minimum.
- **W7 — Load speed + contrast unmeasured** (01-12/13). Run Lighthouse + axe
  (Day 17 scope).
- **W8 — Small hygiene:** no `Strict-Transport-Security` header in
  `vercel.json`; sitemap `lastmod` 31 Oct / 1 Nov is stale. Day 17 scope.

## Gate re-check detail (Day 16)

- Counts stand at **29 / 12 / 2 / 0 / 3** (Day 12 recount settled). Nothing
  since Day 15 changes them: the only commit since Day 15 is `18d1d4f`
  (ARTEX fixes), which does not touch SEC-03 (history purge — needs the
  owner's word) or SEC-31 (Step E decisions — backup-first, extra tables,
  export-feedback 503 design — still pending on the owner).
- Within-item progress since Day 15: Day 15 defect **F1 is FIXED live** —
  invite-inspect with a bogus token now returns 404 "Invalid or non-existent
  invitation" (probed this run; was 500). Webhook without signature returns
  400. F1 never mapped to a checklist item, so counts are unchanged.
- The 20261116 migration shipped in `18d1d4f` creates the invitation resolver
  functions (the ARTEX F-04 fix). It is not the SEC-31 Step E tenant-policy
  migration, and RLS enforcement is still unverified live (cross-tenant
  matrix needs the 2 mailboxes). SEC-31 stays FAIL.
- Still blocked on the owner (unchanged): history-rewrite word + Atlas MFA
  code (SEC-03), SEC-31 Step E decisions, classifier-copy deletion approval
  (SEC-06), 2 mailboxes for the live matrix.

## Next (Day 17, 30 Nov)

Gate re-check first. If it still fails, Day 17 (SEO/AEO/GEO + performance)
stays a read-only audit (screenshot 02 + W7/W8 + sitemap/robots/schema
depth) — no Phase 4/5 build. Post-gate build order from this audit, once
the gate passes: W1 → W2 → W3 → W4 → W5 → W6 → W7 → W8.
