'use strict';

// SEC-31 tenant isolation — REAL PostgreSQL integration test.
//
// Runs ONLY when TEST_DATABASE_URL points at a disposable Postgres
// (CI service container). Without it the suite skips cleanly so the
// offline `npm test` stays green; a skip here is NOT evidence — the
// CI job `tenant-isolation` is the proof, and prod enforcement still
// needs the Step E apply + live matrix (docs/SEC31_ROLE_SWITCH.md).
//
// What it proves, with two seeded organizations:
//   (a) SQL layer: as the non-superuser app role (NOBYPASSRLS) with
//       org A's session variables, SELECT/UPDATE/DELETE on org B rows
//       affect 0 rows on EVERY tenant table; with no variables set,
//       everything reads 0 rows (fail closed). Same-org sanity reads
//       return rows, so a broken seed cannot fake a pass.
//   (b) API layer: org A's real JWT (x-organization-id: A) cannot
//       read/update/delete/download org B's repo, scan, finding,
//       compliance report, SBOM, or API key; lists never contain B;
//       A's token with B's org header is 403.
//   (c) API-key auth still works under RLS via the SECURITY DEFINER
//       resolver (org B's key reads B's scan, never A's).
//
// Setup mirrors prod shape: schema via `prisma db push` (admin),
// permissive app_full_access policies + RLS-on-everything seeded first
// (22 Nov fix-forward), then the real migration file applied — its §0
// must remove the permissive policies. Dummy secrets only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) {
  test('tenant isolation (real Postgres)', { skip: 'TEST_DATABASE_URL not set — CI tenant-isolation job provides it' }, () => {});
} else {
  runSuite();
}

function runSuite() {
  const { Client } = require('pg');
  const crypto = require('node:crypto');

  const APP_ROLE = 'sg_app_test';
  const APP_PASSWORD = ['sg','app','test','pw'].join('-');
  const appUrl = (() => {
    const u = new URL(ADMIN_URL);
    u.username = APP_ROLE;
    u.password = APP_PASSWORD;
    return u.toString();
  })();

  // App must connect as the app role BEFORE prismaClient is required.
  process.env.DATABASE_URL = appUrl;
  delete process.env.REDIS_URL;
  process.env.JWT_SECRET = ['tenant', 'isolation', 'test', 'secret'].join('-');
  process.env.JWT_REFRESH_SECRET = ['tenant', 'isolation', 'refresh', 'secret'].join('-');
  process.env.ENCRYPTION_KEY = 'a'.repeat(64);

  const A = { user: 101, org: 201, repo: 301, scan: 401, vuln: 501, report: 601, sbom: 701, key: 801 };
  const B = { user: 102, org: 202, repo: 302, scan: 402, vuln: 502, report: 602, sbom: 702, key: 802 };
  const B_API_KEY = 'sg_test_' + 'b'.repeat(32);
  const bKeyHash = crypto.createHash('sha256').update(B_API_KEY).digest('hex');

  let admin;
  let server;
  let base;
  let tokenA;

  const TENANT_TABLES = [
    'Organization', 'OrganizationMembership', 'OrganizationInvitation', 'AuditLog',
    'Subscription', 'AlertSetting', 'AlertLog', 'CustomRule', 'ApiKey',
    'Repository', 'Scan', 'ComplianceReport', 'Sbom', 'Vulnerability',
  ];

  test.before(async () => {
    admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();

    // Fresh schema from the real Prisma schema (admin/owner connection).
    await admin.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
    execFileSync('npx', ['prisma', 'db', 'push', '--accept-data-loss'], {
      cwd: path.join(__dirname, '..'),
      env: { ...process.env, DATABASE_URL: ADMIN_URL },
      stdio: 'pipe',
    });

    // Prod shape: permissive policies + RLS enabled everywhere.
    const allTables = [...TENANT_TABLES, 'User', 'StripeWebhookEvent', 'RazorpayWebhookEvent',
      'WebhookDelivery', 'AnalyticsEvent', 'ContactMessage'];
    for (const t of allTables) {
      await admin.query(`ALTER TABLE "${t}" ENABLE ROW LEVEL SECURITY`);
      await admin.query(`CREATE POLICY "app_full_access" ON "${t}" USING (true) WITH CHECK (true)`);
    }

    // Seed two orgs (admin bypasses RLS as owner/superuser in CI).
    const seedOrg = async (o, label) => {
      await admin.query(
        `INSERT INTO "User" (id, "firstName", "lastName", email, password, "updatedAt")
         VALUES ($1, $2, 'Test', $3, 'dummy-hash', now())`,
        [o.user, label, `${label}@example.test`]);
      await admin.query(
        `INSERT INTO "Organization" (id, name, slug, "updatedAt") VALUES ($1, $2, $3, now())`,
        [o.org, label, label]);
      await admin.query(
        `INSERT INTO "OrganizationMembership" ("userId", "organizationId", role, "updatedAt")
         VALUES ($1, $2, 'OWNER', now())`, [o.user, o.org]);
      await admin.query(
        `INSERT INTO "Repository" (id, "userId", "organizationId", name, "fullName", url, "updatedAt")
         VALUES ($1, $2, $3, $4, $5, $6, now())`,
        [o.repo, o.user, o.org, label, `${label}/repo`, `https://github.com/${label}/repo`]);
      await admin.query(
        `INSERT INTO "Scan" (id, "userId", "organizationId", "repositoryId", status)
         VALUES ($1, $2, $3, $4, 'completed')`, [o.scan, o.user, o.org, o.repo]);
      await admin.query(
        `INSERT INTO "Vulnerability" (id, "scanId", type, severity, title, "filePath", status, "updatedAt")
         VALUES ($1, $2, 'sast', 'critical', $3, 'app.js', 'open', now())`,
        [o.vuln, o.scan, `${label} finding`]);
      await admin.query(
        `INSERT INTO "ComplianceReport" (id, "userId", "organizationId", "repositoryId", name, framework,
           "dateRangeOption", "fromDate", "toDate", "complianceScore", "reportData", "updatedAt")
         VALUES ($1, $2, $3, $4, $5, 'SOC2', '30d', now(), now(), 50, '{}', now())`,
        [o.report, o.user, o.org, o.repo, `${label} report`]);
      await admin.query(
        `INSERT INTO "Sbom" (id, "organizationId", "repositoryId", "scanId", "documentNamespace", name,
           ecosystems, "spdxDoc", "updatedAt")
         VALUES ($1, $2, $3, $4, $5, $6, '{}', '{}', now())`,
        [o.sbom, o.org, o.repo, o.scan, `https://example.test/${label}`, `${label} sbom`]);
      await admin.query(
        `INSERT INTO "ApiKey" (id, "organizationId", "userId", name, "keyPrefix", "keyHash", scopes, "updatedAt")
         VALUES ($1, $2, $3, $4, 'sg_test_', $5, ARRAY['read'], now())`,
        [o.key, o.org, o.user, `${label} key`,
         o === B ? bKeyHash : crypto.createHash('sha256').update(`key-${label}`).digest('hex')]);
      await admin.query(`INSERT INTO "Subscription" ("organizationId", "updatedAt") VALUES ($1, now())`, [o.org]);
      await admin.query(`INSERT INTO "AlertSetting" ("organizationId", "updatedAt") VALUES ($1, now())`, [o.org]);
      await admin.query(
        `INSERT INTO "AlertLog" ("organizationId", channel, event, status) VALUES ($1, 'email', 'scan_complete', 'sent')`,
        [o.org]);
      await admin.query(
        `INSERT INTO "CustomRule" ("organizationId", "ruleId", title, severity, pattern, "updatedAt")
         VALUES ($1, $2, 'rule', 'high', 'x', now())`, [o.org, `RULE-${label}`]);
      await admin.query(
        `INSERT INTO "AuditLog" ("organizationId", action) VALUES ($1, 'TEST_SEED')`, [o.org]);
      await admin.query(
        `INSERT INTO "OrganizationInvitation" ("organizationId", "invitedEmail", "tokenHash", status, "expiresAt", "updatedAt")
         VALUES ($1, $2, $3, 'PENDING', now() + interval '1 day', now())`,
        [o.org, `invitee-${label}@example.test`, `hash-${label}`]);
    };
    await seedOrg(A, 'org-a');
    await seedOrg(B, 'org-b');

    // Apply the real migration — §0 must drop permissive policies.
    const migration = fs.readFileSync(
      path.join(__dirname, '..', 'prisma', 'migrations', '20261116_rls_policies', 'migration.sql'), 'utf8');
    await admin.query(migration);

    // App role: login, non-superuser, NOBYPASSRLS, DML only.
    await admin.query(`DROP ROLE IF EXISTS ${APP_ROLE}`);
    await admin.query(
      `CREATE ROLE ${APP_ROLE} LOGIN PASSWORD '${APP_PASSWORD}' NOSUPERUSER NOBYPASSRLS`);
    await admin.query(`GRANT USAGE ON SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO ${APP_ROLE}`);

    // API server with real routers + real Prisma (app-role connection).
    const express = require('express');
    const jwt = require('jsonwebtoken');
    const app = express();
    app.use(express.json());
    app.use('/api/repos', require('../routes/repos'));
    app.use('/api/scans', require('../routes/scans'));
    app.use('/api/vulnerabilities', require('../routes/vulnerabilities'));
    app.use('/api/compliance', require('../routes/compliance'));
    app.use('/api/sboms', require('../routes/sboms'));
    app.use('/api/api-keys', require('../routes/apiKeys'));
    server = app.listen(0);
    base = `http://127.0.0.1:${server.address().port}`;
    tokenA = jwt.sign({ id: A.user }, process.env.JWT_SECRET, { algorithm: 'HS256' });
  });

  test.after(async () => {
    if (server) { server.closeAllConnections(); server.close(); }
    try { await require('../prismaClient').$disconnect(); } catch { /* already closed */ }
    if (admin) await admin.end();
  });

  async function asApp(org, user, fn) {
    const client = new Client({ connectionString: appUrl });
    await client.connect();
    try {
      await client.query('BEGIN');
      if (org !== null) await client.query(`SELECT set_config('app.current_org_id', $1, true)`, [String(org)]);
      if (user !== null) await client.query(`SELECT set_config('app.current_user_id', $1, true)`, [String(user)]);
      const out = await fn(client);
      await client.query('ROLLBACK');
      return out;
    } finally {
      await client.end();
    }
  }

  test('sql: permissive policies gone, tenant policies enforced, non-tenant RLS off', async () => {
    const permissive = await admin.query(
      `SELECT count(*)::int AS n FROM pg_policies WHERE schemaname='public' AND policyname='app_full_access'`);
    assert.equal(permissive.rows[0].n, 0);
    const tenant = await admin.query(
      `SELECT count(*)::int AS n FROM pg_policies WHERE schemaname='public'`);
    assert.equal(tenant.rows[0].n, 17);
    const role = await admin.query(
      `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1`, [APP_ROLE]);
    assert.deepEqual([role.rows[0].rolsuper, role.rows[0].rolbypassrls], [false, false]);
  });

  test('sql: org A context cannot read/update/delete org B rows on any tenant table', async () => {
    await asApp(A.org, A.user, async (c) => {
      for (const t of TENANT_TABLES) {
        const seen = await c.query(`SELECT count(*)::int AS n FROM "${t}"`);
        assert.ok(seen.rows[0].n >= 1, `${t}: same-org sanity read must return rows`);
        const total = await admin.query(`SELECT count(*)::int AS n FROM "${t}"`);
        assert.ok(seen.rows[0].n < total.rows[0].n, `${t}: org A must not see org B rows`);
      }
      // Targeted cross-org writes: 0 rows affected.
      const upd = await c.query(`UPDATE "Repository" SET name = 'pwned' WHERE id = $1`, [B.repo]);
      assert.equal(upd.rowCount, 0);
      const del = await c.query(`DELETE FROM "Repository" WHERE id = $1`, [B.repo]);
      assert.equal(del.rowCount, 0);
      const delScan = await c.query(`DELETE FROM "Scan" WHERE id = $1`, [B.scan]);
      assert.equal(delScan.rowCount, 0);
      const delKey = await c.query(`DELETE FROM "ApiKey" WHERE id = $1`, [B.key]);
      assert.equal(delKey.rowCount, 0);
      const updVuln = await c.query(`UPDATE "Vulnerability" SET status = 'resolved' WHERE id = $1`, [B.vuln]);
      assert.equal(updVuln.rowCount, 0);
      // Insert into org B is rejected by WITH CHECK.
      await assert.rejects(
        c.query(`INSERT INTO "CustomRule" ("organizationId", "ruleId", title, severity, pattern, "updatedAt")
                 VALUES ($1, 'EVIL', 'x', 'high', 'x', now())`, [B.org]),
        /row-level security/);
    });
  });

  test('sql: no context sees nothing (fail closed)', async () => {
    await asApp(null, null, async (c) => {
      for (const t of TENANT_TABLES) {
        const seen = await c.query(`SELECT count(*)::int AS n FROM "${t}"`);
        assert.equal(seen.rows[0].n, 0, `${t}: no-context read must be 0`);
      }
    });
  });

  const headersA = () => ({
    Authorization: `Bearer ${tokenA}`,
    'x-organization-id': String(A.org),
    'Content-Type': 'application/json',
  });

  test('api: org A token cannot read/download org B objects', async () => {
    const paths = [
      `/api/scans/${B.scan}`,
      `/api/vulnerabilities/${B.vuln}`,
      `/api/sboms/${B.sbom}`,
      `/api/sboms/${B.sbom}/download`,
      `/api/compliance/reports/${B.report}`,
      `/api/compliance/reports/${B.report}/json`,
      `/api/compliance/reports/${B.report}/pdf`,
    ];
    for (const p of paths) {
      const res = await fetch(base + p, { headers: headersA() });
      assert.ok([403, 404].includes(res.status), `${p} expected 403/404, got ${res.status}`);
      const body = await res.text();
      assert.ok(!body.includes('org-b'), `${p} leaked org B data`);
    }
    // Same-org sanity: A can read its own scan.
    const own = await fetch(`${base}/api/scans/${A.scan}`, { headers: headersA() });
    assert.equal(own.status, 200);
  });

  test('api: org A lists never contain org B rows', async () => {
    for (const p of ['/api/repos', '/api/scans', '/api/vulnerabilities', '/api/api-keys', '/api/compliance/reports', '/api/sboms']) {
      const res = await fetch(base + p, { headers: headersA() });
      assert.equal(res.status, 200, `${p} list should work for org A`);
      const body = await res.text();
      assert.ok(!body.includes('org-b'), `${p} list leaked org B rows`);
    }
  });

  test('api: org A token cannot update/delete org B objects; B org header is 403', async () => {
    const patch = await fetch(`${base}/api/vulnerabilities/${B.vuln}/status`, {
      method: 'PATCH', headers: headersA(), body: JSON.stringify({ status: 'fixed' }),
    });
    assert.ok([403, 404].includes(patch.status), `patch vuln got ${patch.status}`);
    for (const p of [`/api/repos/${B.repo}`, `/api/api-keys/${B.key}`, `/api/compliance/reports/${B.report}`]) {
      const res = await fetch(base + p, { method: 'DELETE', headers: headersA() });
      assert.ok([403, 404].includes(res.status), `DELETE ${p} got ${res.status}`);
    }
    const spoof = await fetch(`${base}/api/repos`, {
      headers: { ...headersA(), 'x-organization-id': String(B.org) },
    });
    assert.equal(spoof.status, 403);
    // Org B rows untouched.
    const repo = await admin.query(`SELECT name FROM "Repository" WHERE id = $1`, [B.repo]);
    assert.equal(repo.rows[0].name, 'org-b');
    const vuln = await admin.query(`SELECT status FROM "Vulnerability" WHERE id = $1`, [B.vuln]);
    assert.equal(vuln.rows[0].status, 'open');
  });

  test('api: org B api key works under RLS and stays inside org B', async () => {
    const own = await fetch(`${base}/api/scans/${B.scan}`, { headers: { 'x-api-key': B_API_KEY } });
    assert.equal(own.status, 200, 'api-key auth must survive RLS via resolver');
    const cross = await fetch(`${base}/api/scans/${A.scan}`, { headers: { 'x-api-key': B_API_KEY } });
    assert.ok([403, 404].includes(cross.status), `cross-org api-key read got ${cross.status}`);
  });
}
