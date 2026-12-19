const express = require('express');
const router = express.Router();
const { validateBody, integrationTokensSchema, prBotSchema } = require('../utils/validation');
const prisma = require('../prismaClient');
const authMiddleware = require('../middleware/auth');
const { requireOrgContext, requireOrgRole, createAuditLog } = require('../middleware/rbac');
const { runSecurityScan } = require('../utils/securityScanner');
const { mapRuleId } = require('../utils/ruleMap');
const { resolveScanTarget } = require('../utils/repoScanSource');
const { partitionFindings, normalizePath } = require('../utils/findingDedup');
const crypto = require('crypto');
const { encrypt, decrypt } = require('../utils/cryptoUtils');
const { checkCanTriggerScan } = require('../services/billingService');
const rateLimit = require('express-rate-limit');
// SEC-31: Repository/Scan/Vulnerability are RLS tables. The webhook has
// no authenticated user — the tenant comes from the (fullName, platform)
// lookup key via the SECURITY DEFINER resolvers, then each DB segment
// runs in its own short withOrgContext (the handler interleaves minutes
// of scanning + classifier HTTP calls, so one long transaction is wrong).
// User-only endpoints below need no change (User has no RLS).
const { withRequestOrgContext, withOrgContext, resolveOrgIdForRepository, resolveUserIdForRepository } = require('../utils/rlsContext');

const webhookLimiter = rateLimit({
  windowMs: 5 * 60 * 1000, // 5 minutes
  max: 30,
  message: { message: 'Too many webhook requests' },
});

// Helper: Verify GitHub/GitLab Webhook Signatures.
// Fails CLOSED: without a configured secret nothing is trusted, and GitHub's
// HMAC is computed over the exact raw request bytes (captured by the
// express.json verify hook in server.js) — never over re-serialized JSON,
// whose key order/whitespace need not match what GitHub signed.
function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// Per-repository webhook secret, generated at repo creation in
// routes/repos.js (see generateWebhookSecret below — that file is the one
// place that mints it). 64 hex chars = 256 bits of entropy.
function generateWebhookSecret() {
  return crypto.randomBytes(32).toString('hex');
}

function verifyWithSecret(platform, req, secret) {
  if (platform === 'github') {
    const signature = req.headers['x-hub-signature-256'];
    if (!signature || !Buffer.isBuffer(req.rawBody)) return false;
    const digest = 'sha256=' + crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex');
    return safeEqual(signature, digest);
  } else if (platform === 'gitlab') {
    const token = req.headers['x-gitlab-token'];
    if (!token) return false;
    return safeEqual(token, secret);
  }
  return false;
}

// Verify a webhook signature against the repo-specific secret FIRST,
// falling back to the shared WEBHOOK_SECRET during transition (repos
// created before per-repo secrets exist have webhookSecret NULL). The
// shared secret should be rotated once every repo has its own secret.
// Fails CLOSED: with neither secret configured nothing is trusted.
function verifyWebhookSignature(platform, req, repo) {
  if (repo && repo.webhookSecret && verifyWithSecret(platform, req, repo.webhookSecret)) return true;
  const sharedSecret = process.env.WEBHOOK_SECRET;
  if (sharedSecret) return verifyWithSecret(platform, req, sharedSecret);
  return false;
}

// Webhook endpoint does NOT require auth header since it's called by Github/Gitlab
router.post('/webhook/:platform', webhookLimiter, async (req, res) => {
  const { platform } = req.params;
  const payload = req.body;

  let scanTarget = null;
  try {
    let repoFullName = '';
    let commitSha = '';
    let branch = 'main';

    if (platform === 'github') {
      repoFullName = payload.repository?.full_name || '';
      commitSha = payload.head_commit?.id || payload.after || '';
      branch = payload.ref ? payload.ref.replace('refs/heads/', '') : 'main';
    } else if (platform === 'gitlab') {
      repoFullName = payload.project?.path_with_namespace || '';
      commitSha = payload.checkout_sha || '';
      branch = payload.ref ? payload.ref.replace('refs/heads/', '') : 'main';
    }

    if (!repoFullName) {
      return res.status(400).json({ message: 'Could not extract repository full name from payload' });
    }

    // F-03: verify the SHARED secret FIRST, before any database call.
    // The old order resolved the repo first so the per-repo secret could
    // be tried first — but the resolvers threw (the §5 SQL functions are
    // missing in prod) and every unauthenticated delivery 500'd before
    // verification ran. A valid shared signature is sufficient proof of
    // authenticity, so it short-circuits the lookup; a bad one still falls
    // through to the per-repo secret below, and still returns 401 whether
    // or not the repo exists, so this reveals nothing about registration.
    const sharedSecret = process.env.WEBHOOK_SECRET;
    const sharedVerified = sharedSecret
      ? verifyWithSecret(platform, req, sharedSecret)
      : false;

    // SEC-31: no org context exists yet — the (fullName, platform) pair
    // is the key, so the SECURITY DEFINER resolvers map it to the org +
    // owning user (ids only) and the row is then read under that context.
    // An unregistered repo resolves to nulls (the resolvers fail closed
    // to null instead of throwing — see utils/rlsContext.js).
    const { organizationId: webhookOrgId, userId: webhookUserId } = await prisma.$transaction(async (tx) => ({
      organizationId: await resolveOrgIdForRepository(tx, repoFullName, platform),
      userId: await resolveUserIdForRepository(tx, repoFullName, platform),
    }));
    const repo = (webhookOrgId && webhookUserId)
      ? await withOrgContext(webhookOrgId, webhookUserId, (tx) => tx.repository.findFirst({
          where: { fullName: repoFullName, platform },
        }))
      : null;

    // Per-repo secret (the shared secret is re-tried inside
    // verifyWebhookSignature for callers without a raw body).
    // Shared-verified deliveries skip this check.
    if (!sharedVerified && !verifyWebhookSignature(platform, req, repo)) {
      return res.status(401).json({ message: 'Invalid webhook signature or secret token' });
    }

    if (!repo) {
      return res.status(404).json({ message: `Repository ${repoFullName} is not registered in SecureGuard` });
    }

    console.log(`[Webhook Received] Platform: ${platform}`);

    // Quota: webhook-triggered scans count against the org's monthly
    // scan limit exactly like manual scans — checked BEFORE any scan
    // work and BEFORE the delivery is recorded, so a quota-rejected
    // delivery is not marked processed and a later retry still scans.
    if (repo.organizationId) {
      const limitCheck = await withOrgContext(repo.organizationId, repo.userId, (tx) => checkCanTriggerScan(repo.organizationId, tx));
      if (!limitCheck.allowed) {
        await createAuditLog(
          repo.organizationId,
          repo.userId,
          'USAGE_LIMIT_REACHED',
          'ORGANIZATION',
          String(repo.organizationId),
          { resource: 'SCAN', limit: limitCheck.usage?.limit }
        );
        return res.status(403).json({
          error: limitCheck.reason,
          message: limitCheck.message,
          usage: limitCheck.usage
        });
      }
    }

    // Idempotency: record this delivery ATOMICALLY before scanning.
    // GitHub sends X-GitHub-Delivery; GitLab sends no delivery id, so
    // platforms without one fall back to (repositoryId, commitSha) —
    // a re-push of the same commit is the same scan. The unique
    // constraint makes the check-then-insert atomic: a redelivery hits
    // P2002 and returns 200 with no scan, no Scan row and no alerts.
    // (Moving the scan to an async queue is a larger follow-up; this
    // dedupe is the bounded fix for redelivery.)
    const deliveryId = req.headers['x-github-delivery']
      || `fallback:${platform}:${repo.id}:${commitSha || 'push-event'}`;
    try {
      await prisma.webhookDelivery.create({
        data: { deliveryId, platform, repositoryId: repo.id, commitSha: commitSha || null },
      });
    } catch (dedupeErr) {
      if (dedupeErr.code === 'P2002') {
        return res.status(200).json({ message: 'Webhook already processed', duplicate: true });
      }
      throw dedupeErr;
    }

    // Scan the pushed repository's own tree (clone of the registered repo),
    // never SecureGaurd's own checkout. No reachable source → honest failure.
    try {
      scanTarget = resolveScanTarget(repo, { branch });
    } catch (resolveErr) {
      await withOrgContext(repo.organizationId, repo.userId, (tx) => tx.scan.create({
        data: {
          userId: repo.userId,
          organizationId: repo.organizationId,
          repositoryId: repo.id,
          status: 'failed',
          branch,
          commitSha: commitSha || 'push-event',
          completedAt: new Date(),
        },
      }));
      return res.status(502).json({ message: `Scan failed: ${resolveErr.message}` });
    }
    const scanResult = runSecurityScan(scanTarget.scanPath);

    // Append ML Features
    for (let finding of scanResult.findings) {
      if (finding.mlFeatures) {
        const seenCount = await withOrgContext(repo.organizationId, repo.userId, (tx) => tx.vulnerability.count({
          where: {
            ruleId: finding.ruleId,
            filePath: finding.filePath,
            scan: { repositoryId: repo.id }
          }
        }));
        finding.mlFeatures.same_finding_seen_before_count = seenCount;

        const dismissedCount = await withOrgContext(repo.organizationId, repo.userId, (tx) => tx.vulnerability.count({
          where: {
            ruleId: finding.ruleId,
            status: 'ignored',
            scan: { repositoryId: repo.id }
          }
        }));
        // Classifier schema field is 0/1 — boolean, not the raw count.
        finding.mlFeatures.developer_dismissed_similar_before = dismissedCount > 0 ? 1 : 0;
        finding.mlFeatures.file_change_frequency = 0;

        finding.mlFeatures.rule_id = mapRuleId(finding.ruleId);
        finding.mlFeatures.cwe_id = finding.cweId;
      }
    }

    let finalFindings = scanResult.findings;
    const sastFindings = scanResult.findings.filter(f => f.mlFeatures);
    
    if (sastFindings.length > 0) {
      try {
        const payload = { findings: sastFindings.map(f => f.mlFeatures) };
        const CLASSIFIER_URL = process.env.FP_CLASSIFIER_URL || "http://localhost:8001";
        // T11: the manual scan path (routes/scans.js) sends
        // X-SecureGuard-Key; this webhook path did not, so the classifier
        // rejected the call and the ML suggestion silently never ran on
        // webhook-triggered scans. Same header, same fail-closed rule:
        // without the key the classifier refuses and findings stay REAL.
        // The key itself is never logged.
        const headers = { 'Content-Type': 'application/json' };
        if (process.env.CLASSIFIER_API_KEY) {
          headers['X-SecureGuard-Key'] = process.env.CLASSIFIER_API_KEY;
        }

        const response = await fetch(`${CLASSIFIER_URL}/classify/batch`, {
          method: 'POST',
          headers,
          body: JSON.stringify(payload)
        });

        if (response.ok) {
          const { results } = await response.json();
          // Suggestion-only (2026-12-20): never drop a finding on the
          // classifier's word. Attach the verdict as a hint; status stays
          // open until a human triages. IaC/API findings get no verdict
          // (SAST-trained model has no signal for them).
          const annotated = sastFindings.map((f, idx) => {
            const isNonSast = !!(f.mlFeatures.isIaC || f.mlFeatures.isApi);
            const pred = isNonSast ? 'REAL' : (results[idx]?.prediction || 'REAL');
            return { ...f, mlFeatures: { ...f.mlFeatures, ml_prediction: pred,
              ml_confidence: results[idx]?.confidence ?? 1.0,
              ml_explanation: results[idx]?.explanations || [] } };
          });
          finalFindings = [
            ...scanResult.findings.filter(f => !f.mlFeatures),
            ...annotated
          ];
        }
      } catch (err) {
        console.warn(`[ML Service Error] Error: ${err.message}`);
      }
    }

    const critCount = finalFindings.filter(f => f.severity === 'critical').length;
    const highCount = finalFindings.filter(f => f.severity === 'high').length;
    const medCount  = finalFindings.filter(f => f.severity === 'medium').length;
    const lowCount  = finalFindings.filter(f => f.severity === 'low').length;
    const secrets   = finalFindings.filter(f => f.type === 'secret').length;

    // Create scan with repository's organizationId
    const scan = await withOrgContext(repo.organizationId, repo.userId, (tx) => tx.scan.create({
      data: {
        userId: repo.userId,
        organizationId: repo.organizationId,
        repositoryId: repo.id,
        status: 'completed',
        branch,
        commitSha: commitSha || 'push-event',
        totalFiles: scanResult.totalFiles,
        totalLines: scanResult.totalLines,
        criticalCount: critCount,
        highCount: highCount,
        mediumCount: medCount,
        lowCount: lowCount,
        secretsFound: secrets,
        durationMs: scanResult.durationMs,
        completedAt: new Date(),
      },
    }));

    if (finalFindings.length > 0) {
      // Same dedup as scanRunner: a push re-scan must not insert a second
      // copy of a finding already open for this repo (rule + file + line).
      // Paths are compared/stored normalised, and re-detections are
      // recorded in detectedInScanIds so the scan-detail page can list
      // what this scan found even when it inserted nothing.
      const stripPrefixes = [repo.name, `${repo.name}-main`, `${repo.name}-master`];
      const alreadyOpen = await withOrgContext(repo.organizationId, repo.userId, (tx) => tx.vulnerability.findMany({
        where: { status: 'open', scan: { repositoryId: repo.id, organizationId: repo.organizationId } },
        select: { id: true, ruleId: true, filePath: true, lineStart: true },
      }));
      const { fresh: freshFindings, matched } = partitionFindings(finalFindings, alreadyOpen, { stripPrefixes });
      const dbFindings = freshFindings
        .map(f => ({
        scanId: scan.id,
        ruleId: f.ruleId,
        cweId: f.cweId,
        type: f.type,
        severity: f.severity,
        title: f.title,
        filePath: normalizePath(f.filePath, stripPrefixes),
        lineStart: f.lineStart,
        lineEnd: f.lineEnd,
        codeSnippet: f.codeSnippet,
        status: 'open',
        mlFeatures: f.mlFeatures ? f.mlFeatures : null,
        // The prod column is NOT NULL with no DB default, and createMany
        // omits unlisted fields — send it explicitly or every insert fails.
        detectedInScanIds: [scan.id]
      }));
      if (dbFindings.length > 0) await withOrgContext(repo.organizationId, repo.userId, (tx) => tx.vulnerability.createMany({ data: dbFindings }));
      const matchedIds = [...new Set(matched.map((m) => m.existingId).filter(Boolean))];
      if (matchedIds.length > 0) {
        await withOrgContext(repo.organizationId, repo.userId, async (tx) => {
          for (const vid of matchedIds) {
            await tx.vulnerability.update({
              where: { id: vid },
              data: { detectedInScanIds: { push: scan.id } },
            });
          }
        });
      }
    }

    const riskLevel = critCount > 0 ? 'critical' : highCount > 2 ? 'high' : medCount > 3 ? 'medium' : 'low';
    await withOrgContext(repo.organizationId, repo.userId, (tx) => tx.repository.update({
      where: { id: repo.id },
      data: { riskLevel, updatedAt: new Date() },
    }));

    if (repo.organizationId) {
      await createAuditLog(
        repo.organizationId,
        repo.userId,
        'WEBHOOK_SCAN_COMPLETED',
        'SCAN',
        String(scan.id),
        { repoName: repo.fullName, platform, commitSha }
      );
      // Day 7 — same opt-in alerts as the manual scan path (best-effort).
      try {
        const { dispatchScanAlerts } = require('../utils/scanAlerts');
        await withOrgContext(repo.organizationId, repo.userId, (tx) => dispatchScanAlerts({ organizationId: repo.organizationId, scan, repository: repo, tx }));
      } catch (alertErr) {
        console.error('Webhook scan alert dispatch failed (scan itself succeeded):', alertErr.message);
      }
    }

    if (scanTarget) scanTarget.cleanup();
    return res.status(200).json({
      message: 'Webhook processed, scan successfully completed',
      scanId: scan.id,
      issuesFound: scanResult.findings.length
    });
  } catch (err) {
    if (scanTarget) scanTarget.cleanup();
    console.error('[Webhook Error]', err);
    return res.status(500).json({ message: 'Internal Server Error' });
  }
});

// Protect all authenticated integration endpoints below
router.use(authMiddleware);

// GET /api/integration/tokens
router.get('/tokens', async (req, res) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.userId },
      select: { githubToken: true, gitlabToken: true }
    });
    if (!user) return res.status(404).json({ message: 'User not found' });
    res.json({
      hasGithub: !!user.githubToken,
      hasGitlab: !!user.gitlabToken
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// POST /api/integration/tokens
router.post('/tokens', validateBody(integrationTokensSchema), async (req, res) => {
  const { githubToken, gitlabToken } = req.body;
  try {
    const tokenUpdates = {};
    if (githubToken !== undefined) tokenUpdates.githubToken = encrypt(githubToken);
    if (gitlabToken !== undefined) tokenUpdates.gitlabToken = encrypt(gitlabToken);

    await prisma.user.update({
      where: { id: req.userId },
      data: tokenUpdates
    });
    res.json({ message: 'Integration tokens successfully updated' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// GET /api/integration/repos
router.get('/repos', async (req, res) => {
  const { platform } = req.query;
  if (!platform || (platform !== 'github' && platform !== 'gitlab')) {
    return res.status(400).json({ message: 'Platform must be github or gitlab' });
  }

  try {
    const user = await prisma.user.findUnique({
      where: { id: req.userId },
      select: { githubToken: true, gitlabToken: true }
    });

    if (!user) return res.status(404).json({ message: 'User not found' });

    const rawToken = platform === 'github' ? user.githubToken : user.gitlabToken;
    const token = decrypt(rawToken);
    if (!token) {
      return res.status(200).json([]);
    }

    if (platform === 'github') {
      const response = await fetch('https://api.github.com/user/repos?per_page=50&sort=updated', {
        headers: {
          'Authorization': `Bearer ${token}`,
          'Accept': 'application/vnd.github.v3+json',
          'User-Agent': 'SecureGuard-App'
        }
      });
      if (!response.ok) {
        return res.status(response.status).json({ message: 'Failed fetching repositories from GitHub API' });
      }
      const githubRepos = await response.json();
      const repos = githubRepos.map(r => ({
        name: r.name,
        fullName: r.full_name,
        url: r.html_url,
        platform: 'github',
        language: r.language || 'JavaScript'
      }));
      return res.json(repos);
    } else {
      const response = await fetch('https://gitlab.com/api/v4/projects?owned=true&per_page=50', {
        headers: {
          'PRIVATE-TOKEN': token
        }
      });
      if (!response.ok) {
        return res.status(response.status).json({ message: 'Failed fetching repositories from GitLab API' });
      }
      const gitlabRepos = await response.json();
      const repos = gitlabRepos.map(r => ({
        name: r.name,
        fullName: r.path_with_namespace,
        url: r.web_url,
        platform: 'gitlab',
        language: 'JavaScript'
      }));
      return res.json(repos);
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// POST /api/integration/pr-bot: REAL PR bot (Day 7 — replaces the old
// simulation, which returned prNumber || 42 and a localhost report URL).
// With the user's connected GitHub PAT (stored encrypted, same helper as
// the repo-import tokens), this posts a real check run on the commit AND
// a real summary comment on the PR via the GitHub REST API, and returns
// only the ids/URLs GitHub itself returns. No PAT => honest 400. GitHub
// rejecting the call => its status surfaced, never a fabricated success.
// A repo with no scan yet posts a check noting that honestly instead of
// claiming a clean bill of health.
// Write operation: OWNER/ADMIN/DEVELOPER only (Auditor is read-only).
router.post('/pr-bot', requireOrgContext, requireOrgRole(['OWNER', 'ADMIN', 'DEVELOPER']), validateBody(prBotSchema), async (req, res) => {
  const { repositoryId, commitSha, prNumber } = req.body;
  if (!repositoryId || !commitSha || prNumber === undefined || prNumber === null || prNumber === '') {
    return res.status(400).json({ message: 'repositoryId, commitSha and prNumber are required' });
  }
  // The check run attests to ONE commit: a malformed SHA must never be
  // bound to a scan verdict, and prNumber must be a real PR number.
  if (typeof commitSha !== 'string' || !/^[0-9a-f]{40}$/i.test(commitSha)) {
    return res.status(400).json({ message: 'commitSha must be a 40-character hex SHA' });
  }
  const prNum = Number(prNumber);
  if (!Number.isInteger(prNum) || prNum <= 0) {
    return res.status(400).json({ message: 'prNumber must be a positive integer' });
  }

  try {
    const { parseRepoFullName, githubRepoPath, buildCheckRunPayload, buildPrCommentBody } = require('../utils/prBot');
    const repo = await withRequestOrgContext(req, (tx) => tx.repository.findFirst({
      where: { id: parseInt(repositoryId), organizationId: req.organizationId },
    }));
    if (!repo) return res.status(404).json({ message: 'Repository not found in active organization' });
    if (repo.platform !== 'github') {
      return res.status(400).json({ message: 'PR bot currently supports GitHub repositories only' });
    }
    const parsed = parseRepoFullName(repo.fullName);
    if (!parsed) return res.status(400).json({ message: 'Repository fullName is not in owner/repo form' });

    const user = await prisma.user.findUnique({ where: { id: req.userId }, select: { githubToken: true } });
    const pat = decrypt(user ? user.githubToken : null);
    if (!pat) {
      return res.status(400).json({ message: 'No GitHub token connected — connect a PAT in onboarding or settings first' });
    }

    // The verdict must come from a scan of THIS commit only. A request
    // for a commit with no scan falls through to the existing neutral
    // no-scan branch below — never to an unrelated latest scan's verdict.
    const scan = await withRequestOrgContext(req, (tx) => tx.scan.findFirst({
      where: { repositoryId: repo.id, organizationId: req.organizationId, commitSha },
      orderBy: { createdAt: 'desc' },
    }));
    const criticalCount = scan ? scan.criticalCount : 0;
    const highCount = scan ? scan.highCount : 0;
    const mediumCount = scan ? scan.mediumCount : 0;
    const lowCount = scan ? scan.lowCount : 0;
    const isClean = Boolean(scan) && (criticalCount + highCount === 0);
    const reportUrl = `${process.env.FRONTEND_URL || ''}/dashboard`.replace(/\/$/, '') || null;

    const ghHeaders = {
      'Authorization': `Bearer ${pat}`,
      'Accept': 'application/vnd.github+json',
      'User-Agent': 'SecureGuard-App',
      'Content-Type': 'application/json',
    };
    const checkPayload = buildCheckRunPayload({ commitSha, isClean, criticalCount, highCount, reportUrl });
    if (!scan) {
      checkPayload.output.title = 'SecureGuard: no scan yet for this repository';
      checkPayload.output.summary = 'No SecureGuard scan exists for this repository yet — run a scan first for a real verdict.';
      checkPayload.conclusion = 'neutral';
    }
    const checkRes = await fetch(`https://api.github.com${githubRepoPath(parsed.owner, parsed.repo)}/check-runs`, {
      method: 'POST', headers: ghHeaders, body: JSON.stringify(checkPayload),
    });
    if (!checkRes.ok) {
      const body = (await checkRes.text()).slice(0, 300);
      return res.status(502).json({ message: `GitHub rejected the check run (${checkRes.status})`, githubError: body });
    }
    const checkRun = await checkRes.json();

    const commentBody = buildPrCommentBody({
      repoFullName: repo.fullName, commitSha, isClean,
      criticalCount, highCount, mediumCount, lowCount, reportUrl,
    });
    const commentRes = await fetch(`https://api.github.com${githubRepoPath(parsed.owner, parsed.repo)}/issues/${prNum}/comments`, {
      method: 'POST', headers: ghHeaders, body: JSON.stringify({ body: scan ? commentBody : `${commentBody}\n\n_Note: no SecureGuard scan exists for this repository yet — run a scan first for a real verdict._` }),
    });
    if (!commentRes.ok) {
      const body = (await commentRes.text()).slice(0, 300);
      // The check run is real and already posted; report the partial
      // outcome honestly instead of claiming full success or hiding it.
      return res.status(502).json({
        message: `Check run posted, but GitHub rejected the PR comment (${commentRes.status})`,
        githubError: body,
        checkRun: { id: checkRun.id, html_url: checkRun.html_url, conclusion: checkRun.conclusion },
      });
    }
    const comment = await commentRes.json();

    await createAuditLog(
      req.organizationId, req.userId, 'PR_BOT_POSTED', 'REPOSITORY', String(repo.id),
      { prNumber: prNum, commitSha, checkRunId: checkRun.id, commentId: comment.id, conclusion: checkRun.conclusion }
    );

    res.json({
      message: 'PR Bot check posted to GitHub',
      botReport: {
        repository: repo.fullName,
        commit: commitSha,
        prNumber: prNum,
        scanId: scan ? scan.id : null,
        checkRun: { id: checkRun.id, html_url: checkRun.html_url, conclusion: checkRun.conclusion },
        comment: { id: comment.id, html_url: comment.html_url },
      },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

module.exports = router;
module.exports.generateWebhookSecret = generateWebhookSecret;
