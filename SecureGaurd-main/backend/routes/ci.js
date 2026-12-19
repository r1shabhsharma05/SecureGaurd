'use strict';

// CI integration API for Jenkins, CircleCI, GitHub Actions, or any
// pipeline that can run curl. This is an API-key integration, NOT a
// native plugin/orb: the pipeline triggers a scan, polls the verdict,
// and exits non-zero when the verdict is "fail".
//
// Auth: X-Api-Key with the 'scan:trigger' scope (the same key can poll
// the verdict; 'read' also works for polling). The key pins the
// organization — a client-supplied org header is ignored for key auth
// (requireOrgContext). JWT callers work too, with the usual org header.
const express = require('express');
const rateLimit = require('express-rate-limit');
const router = express.Router();
const { authenticateRequest } = require('../middleware/apiKeyAuth');
const { requireOrgContext, requireOrgRole } = require('../middleware/rbac');
const { validateBody, validateQuery, ciScanSchema, ciVerdictQuerySchema, parseIdParam } = require('../utils/validation');
const { queueScan } = require('../services/scanTrigger');
const { withRequestOrgContext } = require('../utils/rlsContext');

router.use(authenticateRequest({
  allowTrigger: true,
  triggerPaths: ['/scans'],
  readScopes: ['read', 'scan:trigger'],
}));
router.use(requireOrgContext);

const ciTriggerLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 10,
  message: { message: 'Too many scan requests triggered. Please wait before triggering another scan.' },
});

const SEVERITY_ORDER = ['low', 'medium', 'high', 'critical'];

// verdict: 'pending' while queued/running, 'error' when the scan
// failed, else 'fail' when any count at or above failOn is non-zero.
function verdictFor(scan, failOn) {
  if (scan.status === 'queued' || scan.status === 'running') return 'pending';
  if (scan.status !== 'completed') return 'error';
  const counts = {
    critical: scan.criticalCount || 0,
    high: scan.highCount || 0,
    medium: scan.mediumCount || 0,
    low: scan.lowCount || 0,
  };
  const threshold = SEVERITY_ORDER.indexOf(failOn);
  const failing = SEVERITY_ORDER.slice(threshold).reduce((sum, sev) => sum + counts[sev], 0);
  return failing > 0 ? 'fail' : 'pass';
}

// POST /api/ci/scans { repositoryId, failOn? } -> 202 { scanId, status, statusUrl }
router.post('/scans', ciTriggerLimiter, requireOrgRole(['OWNER', 'ADMIN', 'DEVELOPER']), validateBody(ciScanSchema), async (req, res) => {
  try {
    const result = await queueScan({ req, repositoryId: req.body.repositoryId });
    if (result.status !== 202) return res.status(result.status).json(result.body);
    const failOn = req.body.failOn;
    return res.status(202).json({
      scanId: result.scan.id,
      status: result.scan.status,
      failOn,
      statusUrl: `/api/ci/scans/${result.scan.id}?failOn=${failOn}`,
      message: 'Scan queued. Poll statusUrl until verdict is pass, fail, or error.',
    });
  } catch (err) {
    console.error('Error queueing CI scan:', err);
    return res.status(500).json({ message: 'Server error' });
  }
});

// GET /api/ci/scans/:id?failOn=high -> { scanId, status, verdict, failOn, counts }
router.get('/scans/:id', validateQuery(ciVerdictQuerySchema), async (req, res) => {
  const scanId = parseIdParam(req.params.id);
  if (scanId === null) return res.status(400).json({ message: 'Invalid scan id' });
  try {
    const scan = await withRequestOrgContext(req, (tx) => tx.scan.findFirst({
      where: { id: scanId, organizationId: req.organizationId },
    }));
    if (!scan) return res.status(404).json({ message: 'Scan not found in active organization' });
    const failOn = req.query.failOn;
    return res.json({
      scanId: scan.id,
      repositoryId: scan.repositoryId,
      status: scan.status,
      verdict: verdictFor(scan, failOn),
      failOn,
      counts: {
        critical: scan.criticalCount || 0,
        high: scan.highCount || 0,
        medium: scan.mediumCount || 0,
        low: scan.lowCount || 0,
      },
      completedAt: scan.completedAt,
      errorMessage: scan.status === 'failed' ? scan.errorMessage : null,
    });
  } catch (err) {
    console.error('Error fetching CI scan verdict:', err);
    return res.status(500).json({ message: 'Server error' });
  }
});

module.exports = router;
module.exports.verdictFor = verdictFor;
