'use strict';

// Shared scan-trigger path for the dashboard (POST /api/scans/trigger)
// and CI pipelines (POST /api/ci/scans): entitlement check, repo
// ownership check, queued scan row, audit log, enqueue. Returns
// { status, body } instead of writing the response so each router
// shapes its own payload. Behaviour is the trigger handler's, verbatim.
const { checkCanTriggerScan } = require('./billingService');
const { createAuditLog } = require('../middleware/rbac');
const { enqueueScan } = require('../queues/scanQueue');
const { withRequestOrgContext } = require('../utils/rlsContext');

async function queueScan({ req, repositoryId }) {
  const limitCheck = await withRequestOrgContext(req, (tx) => checkCanTriggerScan(req.organizationId, tx));
  if (!limitCheck.allowed) {
    await createAuditLog(
      req.organizationId,
      req.userId,
      'USAGE_LIMIT_REACHED',
      'ORGANIZATION',
      String(req.organizationId),
      { resource: 'SCAN', limit: limitCheck.usage?.limit }
    );
    return {
      status: 403,
      body: { error: limitCheck.reason, message: limitCheck.message, usage: limitCheck.usage },
    };
  }

  const repo = await withRequestOrgContext(req, (tx) => tx.repository.findFirst({
    where: { id: repositoryId, organizationId: req.organizationId },
  }));
  if (!repo) return { status: 404, body: { message: 'Repository not found in active organization' } };

  const scan = await withRequestOrgContext(req, (tx) => tx.scan.create({
    data: {
      userId: req.userId,
      organizationId: req.organizationId,
      repositoryId: repo.id,
      status: 'queued',
      branch: 'main',
    },
  }));
  await createAuditLog(
    req.organizationId,
    req.userId,
    'SCAN_QUEUED',
    'SCAN',
    String(scan.id),
    { repoName: repo.name }
  );

  try {
    await enqueueScan({ scanId: scan.id, organizationId: req.organizationId, userId: req.userId, repositoryId: repo.id });
  } catch (queueErr) {
    console.error('Error queueing scan:', queueErr);
    await withRequestOrgContext(req, (tx) => tx.scan.update({
      where: { id: scan.id },
      data: { status: 'failed', completedAt: new Date(), errorMessage: 'Scan could not be queued. Please try again.' },
    }));
    return { status: 503, body: { message: 'Scan could not be queued. Please try again.', scanId: scan.id }, scan };
  }

  return { status: 202, scan, repo };
}

module.exports = { queueScan };
