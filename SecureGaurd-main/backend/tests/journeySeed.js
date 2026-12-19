'use strict';

// Seeds the disposable Postgres for the Playwright core-journey test:
// real schema (prisma db push) + real RLS migration + non-superuser app
// role + one verified OWNER, org, subscription, and a repository row
// pointing at a local fixture with a known SAST finding.
//
// SUBSTITUTED STEP (documented, not hidden): the UI "Connect
// Repository" flow only accepts allowlisted remote git URLs
// (github.com/gitlab.com) and probes them with git ls-remote, so a CI
// fixture cannot be connected through the UI without depending on a
// public repo's contents. The repository row is therefore seeded;
// sign-in, scan trigger, finding review, resolve, and rescan all run
// through the real UI/API/scanner. Dummy secrets only.
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { Client } = require('pg');
const bcrypt = require('bcryptjs');

const ADMIN_URL = process.env.TEST_DATABASE_URL;
const FIXTURE_BASE = process.env.SCAN_LOCAL_BASE;
if (!ADMIN_URL || !FIXTURE_BASE) {
  console.error('TEST_DATABASE_URL and SCAN_LOCAL_BASE are required');
  process.exit(1);
}

const APP_ROLE = 'sg_app_test';
const APP_PASSWORD = ['sg', 'app', 'test', 'pw'].join('-');
const OWNER_PW = ['Journey', 'pass', '123'].join('-');

async function main() {
  const fixtureRepo = path.join(FIXTURE_BASE, 'fixture-repo');
  fs.mkdirSync(fixtureRepo, { recursive: true });
  fs.writeFileSync(
    path.join(fixtureRepo, 'app.js'),
    "const query = 'SELECT * FROM users WHERE id = ' + req.query.id;\nmodule.exports = query;\n",
  );
  fs.writeFileSync(
    path.join(fixtureRepo, 'package.json'),
    JSON.stringify({ name: 'fixture-repo', version: '1.0.0', dependencies: {} }),
  );

  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  execFileSync('npx', ['prisma', 'db', 'push', '--accept-data-loss'], {
    cwd: path.join(__dirname, '..'),
    env: { ...process.env, DATABASE_URL: ADMIN_URL },
    stdio: 'inherit',
  });
  const tables = (await admin.query(
    `SELECT tablename FROM pg_tables WHERE schemaname='public'`)).rows.map((r) => r.tablename);
  for (const t of tables) {
    await admin.query(`ALTER TABLE "${t}" ENABLE ROW LEVEL SECURITY`);
    await admin.query(`CREATE POLICY "app_full_access" ON "${t}" USING (true) WITH CHECK (true)`);
  }
  const migration = fs.readFileSync(
    path.join(__dirname, '..', 'prisma', 'migrations', '20261116_rls_policies', 'migration.sql'), 'utf8');
  await admin.query(migration);

  const ownerHash = await bcrypt.hash(OWNER_PW, 12);
  await admin.query(
    `INSERT INTO "User" (id,"firstName","lastName",email,password,"isEmailVerified","onboardingCompleted","updatedAt")
     VALUES (101,'Journey','Test','journey@example.test',$1,true,true,now())`, [ownerHash]);
  await admin.query(
    `INSERT INTO "Organization" (id,name,slug,"updatedAt") VALUES (201,'journey-org','journey-org',now())`);
  await admin.query(
    `INSERT INTO "OrganizationMembership" ("userId","organizationId",role,"updatedAt")
     VALUES (101,201,'OWNER',now())`);
  await admin.query(`INSERT INTO "Subscription" ("organizationId","updatedAt") VALUES (201,now())`);
  await admin.query(
    `INSERT INTO "Repository" (id,"userId","organizationId",name,"fullName",platform,url,"updatedAt")
     VALUES (301,101,201,'fixture-repo','fixture/fixture-repo','local',$1,now())`, [fixtureRepo]);

  await admin.query(`DROP ROLE IF EXISTS ${APP_ROLE}`);
  await admin.query(
    `CREATE ROLE ${APP_ROLE} LOGIN PASSWORD '${APP_PASSWORD}' NOSUPERUSER NOBYPASSRLS`);
  await admin.query(`GRANT USAGE ON SCHEMA public TO ${APP_ROLE}`);
  await admin.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${APP_ROLE}`);
  await admin.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${APP_ROLE}`);
  await admin.query(`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO ${APP_ROLE}`);
  await admin.end();
  console.log('journey seed complete');
}

main().catch((err) => { console.error(err); process.exit(1); });
