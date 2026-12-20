'use strict';

// End-to-end scan test (API level). One real flow, no shortcuts inside
// the product code: JWT auth -> org RBAC -> billing entitlement -> scan
// trigger (202) -> inline queue -> executeScan -> real scanner over a
// fixture repo -> findings persisted -> GET /api/scans/:id returns the
// completed scan with its vulnerability.
//
// The only stub is the database boundary: CI provisions no Postgres for
// this job, so an in-memory Prisma stand-in (same require.cache pattern
// as apiKeys.test.js) records the rows the real code writes. The
// classifier stub returns FALSE_POSITIVE with high confidence: the
// suggestion-only rule must still keep the finding open and visible,
// with the verdict attached as ml_prediction. Only a human triages.
//
// Run: node --test backend/tests/e2eScan.test.js (from SecureGuard-main)
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

delete process.env.REDIS_URL;
delete process.env.RAZORPAY_PLAN_PRO;
delete process.env.RAZORPAY_PLAN_ENTERPRISE;
process.env.JWT_SECRET = ['e2e', 'scan', 'test', 'secret'].join('-');
process.env.FP_CLASSIFIER_URL = 'http://127.0.0.1:9';
process.env.ENCRYPTION_KEY = 'a'.repeat(64);

// Fixture repository: one deterministic SAST-001 (SQL string concat).
const fixtureBase = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-e2e-'));
const fixtureRepo = path.join(fixtureBase, 'fixture-repo');
fs.mkdirSync(fixtureRepo);
fs.writeFileSync(
  path.join(fixtureRepo, 'app.js'),
  "const query = 'SELECT * FROM users WHERE id = ' + req.query.id;\nmodule.exports = query;\n",
);
fs.writeFileSync(
  path.join(fixtureRepo, 'package.json'),
  JSON.stringify({ name: 'fixture-repo', version: '1.0.0', dependencies: {} }),
);
process.env.SCAN_LOCAL_BASE = fixtureBase;

// ── In-memory Prisma stand-in ─────────────────────────────────────────────
const ORG = { id: 1, name: 'E2E Org' };
const rows = {
  memberships: [{ id: 1, userId: 7, organizationId: 1, role: 'OWNER', createdAt: new Date() }],
  subscriptions: [],
  repositories: [{
    id: 10, organizationId: 1, name: 'fixture-repo', fullName: 'fixture/fixture-repo',
    platform: 'local', url: fixtureRepo, riskLevel: 'low', updatedAt: new Date(),
  }],
  scans: [],
  vulnerabilities: [],
  sboms: [],
  auditLogs: [],
};
let nextScanId = 1;
let nextVulnId = 1;

const scanOrgId = (scanId) => rows.scans.find((s) => s.id === scanId)?.organizationId;
const scanRepoId = (scanId) => rows.scans.find((s) => s.id === scanId)?.repositoryId;

const tx = {
  $executeRaw: async () => 1,
  organizationMembership: {
    findUnique: async ({ where }) => {
      const { userId, organizationId } = where.userId_organizationId;
      const m = rows.memberships.find((r) => r.userId === userId && r.organizationId === organizationId);
      return m ? { ...m, organization: ORG } : null;
    },
    findFirst: async ({ where }) => {
      const m = rows.memberships.find((r) => r.userId === where.userId);
      return m ? { ...m, organization: ORG } : null;
    },
    count: async ({ where }) => rows.memberships.filter((r) => r.organizationId === where.organizationId).length,
  },
  subscription: {
    findUnique: async ({ where }) => rows.subscriptions.find((r) => r.organizationId === where.organizationId) || null,
    create: async ({ data }) => {
      const row = { id: rows.subscriptions.length + 1, ...data };
      rows.subscriptions.push(row);
      return row;
    },
  },
  repository: {
    findFirst: async ({ where }) =>
      rows.repositories.find((r) => r.id === where.id && r.organizationId === where.organizationId) || null,
    count: async ({ where }) => rows.repositories.filter((r) => r.organizationId === where.organizationId).length,
    update: async ({ where, data }) => {
      const row = rows.repositories.find((r) => r.id === where.id);
      Object.assign(row, data);
      return row;
    },
  },
  scan: {
    create: async ({ data }) => {
      const row = {
        id: nextScanId++, totalFiles: 0, totalLines: 0, criticalCount: 0, highCount: 0,
        mediumCount: 0, lowCount: 0, secretsFound: 0, durationMs: 0, completedAt: null,
        errorMessage: null, createdAt: new Date(), ...data,
      };
      rows.scans.push(row);
      return { ...row };
    },
    update: async ({ where, data }) => {
      const row = rows.scans.find((r) => r.id === where.id);
      Object.assign(row, data);
      return { ...row };
    },
    findFirst: async ({ where }) => {
      const row = rows.scans.find((r) => r.id === where.id && r.organizationId === where.organizationId);
      if (!row) return null;
      return { ...row, repository: rows.repositories.find((r) => r.id === row.repositoryId) };
    },
    count: async ({ where }) => rows.scans.filter((r) =>
      r.organizationId === where.organizationId && r.createdAt >= where.createdAt.gte).length,
  },
  vulnerability: {
    count: async ({ where }) => rows.vulnerabilities.filter((r) =>
      r.ruleId === where.ruleId
      && (where.filePath === undefined || r.filePath === where.filePath)
      && (where.status === undefined || r.status === where.status)
      && scanRepoId(r.scanId) === where.scan.repositoryId).length,
    findMany: async ({ where, select }) => {
      let found;
      if (where.OR) {
        found = rows.vulnerabilities.filter((r) =>
          scanOrgId(r.scanId) === where.scan.organizationId
          && where.OR.some((cond) =>
            (cond.scanId !== undefined && r.scanId === cond.scanId)
            || (cond.detectedInScanIds && r.detectedInScanIds.includes(cond.detectedInScanIds.has))));
      } else {
        found = rows.vulnerabilities.filter((r) =>
          r.status === where.status
          && scanRepoId(r.scanId) === where.scan.repositoryId
          && scanOrgId(r.scanId) === where.scan.organizationId);
      }
      if (!select) return found.map((r) => ({ ...r }));
      return found.map((r) => Object.fromEntries(Object.keys(select).map((k) => [k, r[k]])));
    },
    createMany: async ({ data }) => {
      for (const item of data) rows.vulnerabilities.push({ id: nextVulnId++, createdAt: new Date(), ...item });
      return { count: data.length };
    },
    update: async ({ where, data }) => {
      const row = rows.vulnerabilities.find((r) => r.id === where.id);
      if (data.detectedInScanIds?.push !== undefined) row.detectedInScanIds.push(data.detectedInScanIds.push);
      return row;
    },
  },
  customRule: { findMany: async () => [] },
  sbom: {
    create: async ({ data }) => {
      const row = { id: rows.sboms.length + 1, ...data };
      rows.sboms.push(row);
      return row;
    },
  },
  auditLog: {
    create: async ({ data }) => {
      const row = { id: rows.auditLogs.length + 1, ...data };
      rows.auditLogs.push(row);
      return row;
    },
  },
  alertSetting: { findUnique: async () => null },
  apiKey: { findUnique: async () => null, update: async () => ({}) },
};
const prismaStub = {
  ...tx,
  $transaction: async (fn) => fn(tx),
  $connect: async () => {},
  $disconnect: async () => {},
};

// The stub must land before any module under test is required.
const prismaPath = require.resolve('../prismaClient');
require.cache[prismaPath] = { id: prismaPath, filename: prismaPath, loaded: true, exports: prismaStub };

const express = require('express');
const jwt = require('jsonwebtoken');
const scansRouter = require('../routes/scans');
const { closeQueue } = require('../queues/scanQueue');
const { closePool } = require('../workers/scanThreadPool');

test('classifier FALSE_POSITIVE verdict is suggestion-only: finding stays open', async () => {
  const http = require('node:http');
  const classifier = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const n = JSON.parse(body).findings.length;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ results: Array.from({ length: n }, () => ({
        prediction: 'FALSE_POSITIVE', confidence: 0.99, explanations: ['stub'],
      })) }));
    });
  });
  await new Promise((r) => classifier.listen(0, '127.0.0.1', r));
  process.env.FP_CLASSIFIER_URL = `http://127.0.0.1:${classifier.address().port}`;
  const app = express();
  app.use(express.json());
  app.use('/api/scans', scansRouter);
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const token = jwt.sign({ id: 7 }, process.env.JWT_SECRET, { algorithm: 'HS256' });
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${token}`,
    'x-organization-id': '1',
  };

  try {
    // No token: auth rejects before anything is queued.
    const unauthenticated = await fetch(`${base}/api/scans/trigger`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repositoryId: 10 }),
    });
    assert.equal(unauthenticated.status, 401);

    // Token for a user who is not a member of the requested org: RBAC 403.
    const wrongOrg = await fetch(`${base}/api/scans/trigger`, {
      method: 'POST',
      headers: { ...headers, 'x-organization-id': '999' },
      body: JSON.stringify({ repositoryId: 10 }),
    });
    assert.equal(wrongOrg.status, 403);

    const triggered = await fetch(`${base}/api/scans/trigger`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ repositoryId: 10 }),
    });
    assert.equal(triggered.status, 202);
    const { scan } = await triggered.json();
    assert.equal(scan.status, 'queued');
    assert.equal(scan.repositoryId, 10);

    let detail = null;
    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
      const res = await fetch(`${base}/api/scans/${scan.id}`, { headers });
      assert.equal(res.status, 200);
      detail = await res.json();
      if (detail.status === 'completed' || detail.status === 'failed') break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }

    assert.equal(detail.status, 'completed', `scan failed: ${detail.errorMessage || 'unknown'}`);
    assert.ok(detail.totalFiles >= 1, 'scanner must report scanned files');
    assert.ok(detail.criticalCount >= 1, 'SQL injection fixture is critical');

    const finding = detail.vulnerabilities.find((v) => v.ruleId === 'SAST-001');
    assert.ok(finding, `expected a SAST-001 finding, got ${JSON.stringify(detail.vulnerabilities.map((v) => v.ruleId))}`);
    assert.equal(finding.status, 'open', 'ML FP verdict must not auto-ignore');
    assert.equal(finding.mlFeatures.ml_prediction, 'FALSE_POSITIVE');
    assert.ok(detail.criticalCount >= 1, 'counts include ML-suggested FPs');
    assert.match(finding.filePath, /app\.js$/);
    assert.ok(finding.detectedInScanIds.includes(scan.id));

    // The row the API returned is the row the worker persisted.
    assert.equal(rows.vulnerabilities.length, detail.vulnerabilities.length);
    assert.ok(rows.auditLogs.some((log) => log.action === 'SCAN_QUEUED'));
    assert.ok(rows.auditLogs.some((log) => log.action === 'SCAN_COMPLETED'));
  } finally {
    classifier.close();
    server.close();
    await closeQueue();
    await closePool();
    fs.rmSync(fixtureBase, { recursive: true, force: true });
  }
});
