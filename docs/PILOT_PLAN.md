# Pilot plan — first real users, measured honestly

Status: plan ready 2026-12-20. No outreach sent yet; every invite needs
the owner's explicit approval first. SecureGaurd is demo/staging-grade
(gate NO-GO, see STATUS.md) — pilot users must hear that up front.

## Why a pilot

Every number so far is self-measured: our repos, our labels, our
fixtures. The classifier's repo-split recall is 0.632 (14/38 real
findings missed on unseen repos) — only outside users on their own
code can tell us the real actionable rate. A pilot answers one
question: **when a stranger connects their repo, do they find a real
issue, understand why it matters, and verify a fix — without us in
the room?**

## Who (target: 5 teams, 2 weeks)

- Solo devs / small teams (2–10) with a public or private GitHub repo
  in Node/TypeScript (scanner's strongest coverage).
- OSS maintainers of small repos — findings double as contribution
  material, and they triage honestly.
- NOT: anyone needing compliance certification, SLA, or live billing —
  none of that exists yet.

## What we ask of them (30 minutes total)

1. Create account, connect one repo, run one scan. (We watch where
   they get stuck; no hand-holding unless blocked >5 min.)
2. Triage the top 10 findings: mark each real / false positive /
   won't fix, in the UI. Time it.
3. Fix or dismiss at least one finding, rescan, confirm it cleared.
4. 10-minute call or written answers: what was confusing, what was
   wrong, would you run this weekly?

## What we track (per pilot user)

| Metric | How | Target / honest read |
|---|---|---|
| Time to first scan | signup → scan completed | < 10 min |
| Actionable findings | marked real ÷ top-10 triaged | report raw, no target spin |
| Confirmed false positives | marked FP ÷ triaged | compare vs classifier suggestion |
| Missed findings | user reports a vuln we didn't flag | every one logged as a rule gap |
| Triage time | minutes for top 10 | < 15 min |
| Fix verified | rescan clears the finding | yes/no per user |
| Would reuse | weekly / monthly / never | verbatim quote |

Tracking sheet: one row per user, columns = metrics above + repo type
+ date + verbatim quotes. No aggregate claim until n ≥ 5; report
medians with the raw rows visible.

## Honest caveats to state in every invite

- Demo/staging-grade, free-tier hosting (first request can be slow).
- Billing is test-mode only; pilot is free, nothing to pay.
- ML false-positive flags are suggestions; nothing is auto-hidden.
- Compliance reports map findings to controls; not certification.
- Their code is scanned, not stored beyond findings/metadata; they
  can delete the workspace anytime. (Verify current retention wording
  in the privacy page before sending — do not improvise this line.)

## Invite draft (owner approves each send)

> Hi <name> — I'm Rishabh, building SecureGaurd, a repo security
> scanner (SAST + secrets + SBOM, ML-ranked findings). It's
> staging-grade and I'm looking for 5 small teams to try one scan on
> their own repo and tell me what's wrong with it. 30 minutes total,
> free, no sales call. You keep any real findings we surface.
> Interested? <link>

Channels, in order: people Rishabh already knows (college/dev
circles), OSS maintainers he has contributed to, then public posts
(dev.to / Indie Hackers) — each post approved before publishing.

## Exit criteria

- 5 completed pilots or 3 weeks, whichever first.
- Publish the raw table (anonymized) in docs/ + STATUS.md update:
  actionable rate, FP rate, missed findings, triage time.
- Every missed finding becomes a tracked rule gap; every confirmed
  FP with a classifier "REAL" suggestion goes into the labeled set
  for the next evaluation round.
