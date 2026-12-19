'use strict';

// Auth integration — REAL PostgreSQL (disposable CI service container).
// Skips cleanly without TEST_DATABASE_URL; a skip is NOT evidence.
// Covers register (real SMTP sink captures the verification mail) ->
// verify -> login, wrong password, refresh rotation, logout, expired /
// tampered JWT, RBAC role denial, and API-key scope enforcement — all
// against the real schema + RLS migration as the non-superuser app
// role. Dummy secrets only; nothing here touches production.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ADMIN_URL = process.env.TEST_DATABASE_URL;
if (!ADMIN_URL) {
  test('auth integration (real Postgres)', { skip: 'TEST_DATABASE_URL not set — CI provides it' }, () => {});
} else {
  runSuite();
}

// Minimal SMTP sink: enough of RFC 5321 for nodemailer to deliver one
// message; captures DATA so the test can extract the verify token the
// same way a user clicking the email link would.
function startSmtpSink() {
  const messages = [];
  const server = net.createServer((socket) => {
    let buffer = '';
    let inData = false;
    socket.write('220 sink ESMTP\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      for (;;) {
        const idx = buffer.indexOf('\r\n');
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        if (inData) {
          if (line === '.') {
            inData = false;
            socket.write('250 OK queued\r\n');
          } else {
            messages.push(line);
          }
          continue;
        }
        const cmd = line.slice(0, 4).toUpperCase();
        if (cmd === 'EHLO' || cmd === 'HELO') socket.write('250-sink\r\n250 OK\r\n');
        else if (cmd === 'DATA') { inData = true; socket.write('354 End with . on its own line\r\n'); }
        else if (cmd === 'QUIT') { socket.write('221 Bye\r\n'); socket.end(); }
        else socket.write('250 OK\r\n');
      }
    });
    socket.on('error', () => {});
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, messages, port: server.address().port }));
  });
}

function runSuite() {
  const { Client } = require('pg');
  const crypto = require('node:crypto');
  const bcrypt = require('bcryptjs');
  const jwt = require('jsonwebtoken');

  const APP_ROLE = 'sg_app_test';
  const APP_PASSWORD = ['sg', 'app', 'test', 'pw'].join('-');
  const appUrl = (() => {
    const u = new URL(ADMIN_URL);
    u.username = APP_ROLE;
    u.password = APP_PASSWORD;
    return u.toString();
  })();

  process.env.DATABASE_URL = appUrl;
  delete process.env.REDIS_URL;
  delete process.env.BREVO_API_KEY;
  delete process.env.TURNSTILE_SECRET_KEY;
  process.env.JWT_SECRET = process.env.JWT_SECRET || 'ci-test-jwt-secret';
  process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'ci-test-jwt-refresh-secret';
  process.env.ENCRYPTION_KEY = 'a'.repeat(64);
  process.env.FP_CLASSIFIER_URL = 'http://127.0.0.1:9';

  const ORG = 201;
  const OWNER = 101;
  const VIEWER = 103;
  const OWNER_PW = ['Owner', 'pass', '123'].join('-');
  const READ_KEY = ['sg', 'read', 'only', 'key'].join('_');
  const hash = (s) => crypto.createHash('sha256').update(s).digest('hex');

  let admin;
  let server;
  let smtp;
  let base;
  let ownerToken;

  const call = async (method, p, { body, token, cookie, apiKey, org } = {}) => {
    const headers = { 'content-type': 'application/json' };
    if (token) headers.authorization = `Bearer ${token}`;
    if (cookie) headers.cookie = cookie;
    if (apiKey) headers['x-api-key'] = apiKey;
    if (org) headers['x-organization-id'] = String(org);
    const res = await fetch(base + p, {
      method, headers, body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON */ }
    return { status: res.status, json, setCookie: res.headers.get('set-cookie') || '' };
  };
  const refreshCookie = (setCookie) => {
    const m = setCookie.match(/sg_refresh=[^;]+/);
    return m ? m[0] : '';
  };

  test.before(async () => {
    smtp = await startSmtpSink();
    process.env.SMTP_HOST = '127.0.0.1';
    process.env.SMTP_PORT = String(smtp.port);
    process.env.EMAIL_FROM = 'no-reply@example.test';

    admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
    execFileSync('npx', ['prisma', 'db', 'push', '--accept-data-loss'], {
      cwd: path.join(__dirname, '..'),
      env: { ...process.env, DATABASE_URL: ADMIN_URL },
      stdio: 'pipe',
    });

    // Prod shape first, then the real RLS migration (same as tenant suite).
    const tables = (await admin.query(
      `SELECT tablename FROM pg_tables WHERE schemaname='public'`)).rows.map((r) => r.tablename);
    for (const t of tables) {
      await admin.query(`ALTER TABLE "${t}" ENABLE ROW LEVEL SECURITY`);
      await admin.query(`CREATE POLICY "app_full_access" ON "${t}" USING (true) WITH CHECK (true)`);
    }

    const ownerHash = await bcrypt.hash(OWNER_PW, 12);
    await admin.query(
      `INSERT INTO "User" (id, "firstName", "lastName", email, password, "isEmailVerified", "onboardingCompleted", "updatedAt")
       VALUES ($1,'Owner','Test','owner@example.test',$2,true,true,now()),
              ($3,'Viewer','Test','viewer@example.test',$2,true,true,now())`,
      [OWNER, ownerHash, VIEWER]);
    await admin.query(
      `INSERT INTO "Organization" (id, name, slug, "updatedAt") VALUES ($1,'auth-org','auth-org',now())`, [ORG]);
    await admin.query(
      `INSERT INTO "OrganizationMembership" ("userId","organizationId",role,"updatedAt")
       VALUES ($1,$3,'OWNER',now()),($2,$3,'VIEWER',now())`, [OWNER, VIEWER, ORG]);
    await admin.query(`INSERT INTO "Subscription" ("organizationId","updatedAt") VALUES ($1,now())`, [ORG]);
    await admin.query(
      `INSERT INTO "Repository" (id,"userId","organizationId",name,"fullName",url,"updatedAt")
       VALUES (301,$1,$2,'auth-repo','auth/repo','https://github.com/auth/repo',now())`, [OWNER, ORG]);
    await admin.query(
      `INSERT INTO "Scan" (id,"userId","organizationId","repositoryId",status)
       VALUES (401,$1,$2,301,'completed')`, [OWNER, ORG]);
    await admin.query(
      `INSERT INTO "ApiKey" (id,"organizationId","userId",name,"keyPrefix","keyHash",scopes,"updatedAt")
       VALUES (801,$1,$2,'read key','sg_read_',$3,ARRAY['read'],now())`, [ORG, OWNER, hash(READ_KEY)]);

    const migration = fs.readFileSync(
      path.join(__dirname, '..', 'prisma', 'migrations', '20261116_rls_policies', 'migration.sql'), 'utf8');
    await admin.query(migration);

    await admin.query(`DROP ROLE IF EXISTS ${APP_ROLE}`);
    await admin.query(
      `CREATE ROLE ${APP_ROLE} LOGIN PASSWORD '${APP_PASSWORD}' NOSUPERUSER NOBYPASSRLS`);
    await admin.query(`GRANT USAGE ON SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO ${APP_ROLE}`);

    const express = require('express');
    const cookieParser = require('cookie-parser');
    const app = express();
    app.use(express.json());
    app.use(cookieParser());
    app.use('/api/auth', require('../routes/auth'));
    app.use('/api/api-keys', require('../routes/apiKeys'));
    app.use('/api/scans', require('../routes/scans'));
    server = app.listen(0);
    base = `http://127.0.0.1:${server.address().port}`;
  });

  test.after(async () => {
    if (server) { server.closeAllConnections(); server.close(); }
    if (smtp) smtp.server.close();
    try { await require('../prismaClient').$disconnect(); } catch { /* closed */ }
    if (admin) await admin.end();
  });

  test('register -> verify via emailed token -> login', async () => {
    const pw = ['New', 'user', 'pass', '123'].join('-');
    const reg = await call('POST', '/api/auth/register', {
      body: { firstName: 'New', lastName: 'User', email: 'new@example.test', password: pw },
    });
    assert.equal(reg.status, 201, JSON.stringify(reg.json));

    // Unverified: no session yet.
    const early = await call('POST', '/api/auth/login', {
      body: { email: 'new@example.test', password: pw },
    });
    assert.ok([400, 401, 403].includes(early.status), `unverified login got ${early.status}`);

    // nodemailer sends quoted-printable: undo soft line breaks and =XX.
    const mail = smtp.messages.join('\n')
      .replace(/=\r?\n/g, '')
      .replace(/=([0-9A-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    const tokenMatch = mail.match(/verify-email\?token=([a-f0-9]+)/);
    assert.ok(tokenMatch, 'verification token present in captured email');
    const verify = await call('POST', '/api/auth/verify-email', { body: { token: tokenMatch[1] } });
    assert.equal(verify.status, 200, JSON.stringify(verify.json));

    const login = await call('POST', '/api/auth/login', {
      body: { email: 'new@example.test', password: pw },
    });
    assert.equal(login.status, 200, JSON.stringify(login.json));
    assert.ok(login.json.accessToken);
    assert.ok(refreshCookie(login.setCookie), 'refresh cookie set');

    // Duplicate register rejected.
    const dup = await call('POST', '/api/auth/register', {
      body: { firstName: 'New', lastName: 'User', email: 'new@example.test', password: pw },
    });
    assert.equal(dup.status, 400);
  });

  test('wrong password and unknown user rejected', async () => {
    const wrong = await call('POST', '/api/auth/login', {
      body: { email: 'owner@example.test', password: ['not','the','password','1'].join('-') },
    });
    assert.equal(wrong.status, 400);
    const unknown = await call('POST', '/api/auth/login', {
      body: { email: 'ghost@example.test', password: ['whatever','pass','1'].join('-') },
    });
    assert.equal(unknown.status, 400);
  });

  test('login -> refresh rotates -> logout kills session', async () => {
    const login = await call('POST', '/api/auth/login', {
      body: { email: 'owner@example.test', password: OWNER_PW },
    });
    assert.equal(login.status, 200);
    ownerToken = login.json.accessToken;
    const cookie1 = refreshCookie(login.setCookie);
    assert.ok(cookie1);

    const refreshed = await call('POST', '/api/auth/refresh', { cookie: cookie1 });
    assert.equal(refreshed.status, 200, JSON.stringify(refreshed.json));
    assert.ok(refreshed.json.accessToken);
    const cookie2 = refreshCookie(refreshed.setCookie);
    assert.ok(cookie2 && cookie2 !== cookie1, 'refresh token rotated');

    const me = await call('GET', '/api/auth/me', { cookie: cookie2 });
    assert.equal(me.status, 200);
    assert.equal(me.json.user.email, 'owner@example.test');

    const out = await call('POST', '/api/auth/logout', { cookie: cookie2 });
    assert.equal(out.status, 200);
    const afterOut = await call('POST', '/api/auth/refresh', { cookie: cookie2 });
    assert.equal(afterOut.status, 401, 'refresh after logout must fail');
  });

  test('expired and tampered JWT rejected', async () => {
    const expired = jwt.sign({ id: OWNER }, process.env.JWT_SECRET, { expiresIn: '-10s' });
    const r1 = await call('GET', '/api/api-keys', { token: expired, org: ORG });
    assert.equal(r1.status, 401, `expired token got ${r1.status}`);

    const valid = jwt.sign({ id: OWNER }, process.env.JWT_SECRET, { expiresIn: '5m' });
    const tampered = `${valid.slice(0, -2)}xx`;
    const r2 = await call('GET', '/api/api-keys', { token: tampered, org: ORG });
    assert.equal(r2.status, 401, `tampered token got ${r2.status}`);

    const wrongSecret = jwt.sign({ id: OWNER }, 'attacker-secret', { expiresIn: '5m' });
    const r3 = await call('GET', '/api/api-keys', { token: wrongSecret, org: ORG });
    assert.equal(r3.status, 401);
  });

  test('RBAC: VIEWER cannot manage API keys, OWNER can', async () => {
    const viewerToken = jwt.sign({ id: VIEWER }, process.env.JWT_SECRET, { expiresIn: '5m' });
    const denied = await call('POST', '/api/api-keys', {
      token: viewerToken, org: ORG, body: { name: 'viewer key', scopes: ['read'] },
    });
    assert.equal(denied.status, 403, `viewer create key got ${denied.status}`);
    const deniedList = await call('GET', '/api/api-keys', { token: viewerToken, org: ORG });
    assert.equal(deniedList.status, 403);

    const ownerTok = jwt.sign({ id: OWNER }, process.env.JWT_SECRET, { expiresIn: '5m' });
    const created = await call('POST', '/api/api-keys', {
      token: ownerTok, org: ORG, body: { name: 'owner key', scopes: ['read'] },
    });
    assert.ok([200, 201].includes(created.status), `owner create key got ${created.status}`);
  });

  test('API-key scopes: read key reads, cannot trigger or write', async () => {
    const read = await call('GET', '/api/scans/401', { apiKey: READ_KEY });
    assert.equal(read.status, 200, `read key scan got ${read.status}`);

    const trigger = await call('POST', '/api/scans/trigger', {
      apiKey: READ_KEY, body: { repositoryId: 301 },
    });
    assert.equal(trigger.status, 403, `read key trigger got ${trigger.status}`);

    const bogus = await call('GET', '/api/scans/401', { apiKey: ['sg','bogus','key','value'].join('_') });
    assert.equal(bogus.status, 401);
  });
}
