-- ============================================================================
-- SecureGuard RLS migration — 20261116_rls_policies
-- SEC-31 (FAIL, Medium): Row Level Security. SEC-33: AuditLog append-only.
--
-- WHAT THIS DOES
--   Enables Row Level Security on every tenant table and adds one policy
--   per table that only lets a session see rows of its own organization.
--   Tenant isolation stops being app-code-only (a single missed
--   `where: { organizationId }` was a cross-tenant leak); the database
--   becomes the second layer behind SEC-15.
--
-- DESIGN (single DATABASE_URL credential — no per-user DB roles exist)
--   The app connects with ONE credential, so Postgres cannot tell users
--   apart by role. Instead the app sets two per-transaction session
--   variables and the policies read them:
--     app.current_org_id   — the active organization id (integer)
--     app.current_user_id  — the authenticated user id (integer)
--   They are set with set_config(..., true) == SET LOCAL, i.e. scoped to
--   ONE transaction, inside backend/utils/rlsContext.js `withOrgContext`.
--   Every org-scoped query must run inside that wrapper (see
--   docs/BACKUP_AND_RESTORE.md / DATA_RETENTION.md rollout notes and the
--   header of rlsContext.js). A plain `prisma.*` call outside a wrapped
--   transaction sees NO variables and gets ZERO rows — fail closed.
--
--   Policies compare against app_current_org_id(), which returns NULL
--   when the variable is unset, empty, or not a plain integer, so every
--   comparison is NULL (false) and the row is denied. There is no
--   permissive fallback anywhere in this file.
--
--   FORCE ROW LEVEL SECURITY is set on every table so the policies also
--   apply to the table-owner connection (plain ENABLE RLS is bypassed by
--   the owner). CAVEAT — READ THIS: a true SUPERUSER still bypasses RLS,
--   FORCE or not. Supabase's `postgres` role is a superuser. If the
--   Render DATABASE_URL logs in as `postgres`, THESE POLICIES DO NOT
--   ENFORCE ANYTHING and the app must switch to a dedicated
--   least-privilege role first (owner step in the rollout section below).
--   Verify with: SELECT usesuper FROM pg_user WHERE usename = current_user;
--   (run in the SQL Editor as the app credential — must return false).
--
-- TABLES WITH RLS (14): Organization, OrganizationMembership,
--   OrganizationInvitation, AuditLog, Subscription, AlertSetting,
--   AlertLog, CustomRule, ApiKey, Repository, Scan, ComplianceReport,
--   Sbom, Vulnerability.
-- TABLES WITHOUT RLS (deliberate, documented):
--   User — the login/register lookup runs BEFORE any org/user context
--     exists (findUnique by email). RLS here would break auth. Residual:
--     the app credential can read User rows; the control stays app-code
--     (unique-email lookup, no user-listing endpoint). Revisit if a
--     per-user DB role ever exists.
--   StripeWebhookEvent / RazorpayWebhookEvent / WebhookDelivery —
--     provider-idempotency rows, no tenant column, written by unauthenticated
--     webhook paths; keyed by provider event ids, not by org.
--   AnalyticsEvent / ContactMessage — no tenant data (analytics stores no
--     IP and no user identity; contact rows exist only after Brevo accepts).
--
-- SPECIAL CASES (each commented at the policy)
--   * OrganizationMembership / Organization: besides the org match, a
--     second disjunct lets a session with ONLY a user id (no org yet) see
--     its OWN memberships / the orgs it belongs to. requireOrgContext
--     MUST do that discovery lookup before it knows the org id; without
--     the disjunct every request would look membership-less and trigger
--     the auto-migration on every call. A user can only ever see their
--     own memberships this way — never another user's.
--   * Organization INSERT bootstrap: creating an org happens before any
--     org context exists, so INSERT is allowed only when the org variable
--     is UNSET and a user variable IS set. The app must then set the org
--     variable to the new org id (returned by the insert) inside the SAME
--     transaction before inserting the OWNER membership / audit row.
--     See rlsContext.js `withUserContext` + the org-create sequence.
--   * Repository / Scan / ComplianceReport have NULLABLE organizationId
--     (pre-org legacy rows). A NULL-org row is visible only to its owning
--     user (userId = current user). orgMigration.js already backfills
--     NULL-org rows into the user's default org at login; the backfill in
--     §2 below covers what SQL alone can derive (Scan/ComplianceReport
--     from Repository, Sbom from Scan). Any Repository row still NULL
--     after that stays user-visible only — never cross-tenant.
--   * Vulnerability has no org column: scoped through its Scan.
--   * Invitation accept/inspect, the Razorpay/Stripe webhooks and the
--     GitHub/GitLab push webhook all look rows up WITHOUT an org context
--     (token hash / provider subscription id / repo fullName are the keys).
--     The SECURITY DEFINER resolver functions in §5 return the org id for
--     a presented secret key so the handler can set context and proceed.
--     Each input IS the secret (invite token hash, provider subscription
--     id, repo fullName+platform is public-ish but the webhook signature
--     is still verified afterwards; the resolver reveals only an org id,
--     never row contents).
--   * AuditLog is append-only (§6): a trigger raises on UPDATE and on
--     DELETE, except the DELETE that Postgres itself performs when the
--     parent Organization row is deleted (ON DELETE CASCADE cleanup —
--     account/org deletion in SEC-12 must keep working). The trigger
--     tells the two apart by whether the parent org row still exists.
--
-- ROLLOUT ORDER — DO NOT APPLY THIS MIGRATION FIRST
--   1. Deploy backend/utils/rlsContext.js AND convert the call sites
--      (org routes, invitation accept, billing webhook, push webhook,
--      requireOrgContext discovery, org creation, createAuditLog) to run
--      inside withOrgContext / withUserContext. Until then the app does
--      plain prisma.* calls with no variables set.
--   2. If DATABASE_URL is the `postgres` superuser, create a dedicated
--      least-privilege app role, grant it CONNECT + SELECT/INSERT/UPDATE/
--      DELETE on the app tables, and repoint Render DATABASE_URL at it.
--      (Owner step; SQL in the rollout doc. Without this, RLS is a
--      no-op — see the FORCE caveat above.)
--   3. Backfill check: run the §2 counts. Any Repository row still
--      NULL-org after login-time migration needs a manual org assignment.
--   4. ONLY NOW apply this file — via the Supabase dashboard SQL Editor
--      (the Management API cannot run SQL) OR `npx prisma migrate deploy`
--      from a machine with DATABASE_URL. Never both without checking
--      _prisma_migrations first: this file is written to be safely
--      re-runnable (DROP POLICY IF EXISTS, CREATE OR REPLACE FUNCTION,
--      idempotent backfill), but applying it twice via different paths
--      still deserves a pg_policies count check afterwards.
--   5. Verify with the live cross-tenant matrix (procedure in
--      docs/BACKUP_AND_RESTORE.md §5 / DATA_RETENTION.md is retention-only;
--      the matrix lives in the RLS rollout doc section of
--      docs/BACKUP_AND_RESTORE.md — see "RLS apply + verification").
--      Two test orgs, cross-org reads expect 0 rows / 404. Until the
--      matrix passes, SEC-31 stays FAIL.
--   Applying this file BEFORE step 1 makes the app return zero rows on
--   every org-scoped query (login still works — User has no RLS — but
--   every dashboard list comes back empty). That is the fail-closed
--   behaviour working as designed, and the reason the order matters.
--
-- §0 (added 2026-12-20, SEC-31 close-out): this file is now
-- self-contained. It drops the 20 permissive `app_full_access`
-- policies (22 Nov fix-forward) and disables RLS on the 6 non-tenant
-- tables BEFORE creating tenant policies, so applying this one file
-- to prod or a fresh database ends in the enforced state — the old
-- docs/SEC31_STEP_E_APPLY.sql pre-steps are no longer a separate
-- manual step. Both operations are idempotent (IF EXISTS / DISABLE
-- is a no-op when already disabled).
--
-- VALIDATION DONE OFFLINE (2026-11-16, this VM — no psql, no DB creds):
--   Real PostgreSQL 17.5 via @electric-sql/pglite (already in
--   backend/node_modules): stub tables built from schema.prisma, this
--   file executed, then SET ROLE to a non-superuser role and verified:
--   cross-org read 0 rows, unset-variable read 0 rows, same-org read
--   returns rows, AuditLog UPDATE/DELETE raise, org-cascade delete of
--   AuditLog still works. See the run evidence in the Unit G report.
--   RE-VALIDATED 2026-11-18 after adding app_org_id_for_invitation_any
--   (§5): the same checks now live as a permanent test,
--   backend/tests/rlsMigration.test.js (PGlite, in-process, no DB creds),
--   which executes this file against stub tables and asserts the policy
--   behaviour. Run it after ANY edit to this file.
--   NOT validated offline: applying against the real Supabase project
--   (needs the SQL Editor), the superuser-vs-app-role check, and the
--   live cross-tenant matrix.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- §0. Remove permissive policies + non-tenant RLS (see header note).
-- A permissive USING(true) policy ORs with the tenant policy and
-- silently defeats isolation, so these must go first. The 6
-- non-tenant tables get RLS disabled explicitly: prod had RLS enabled
-- on all 20 tables, and enabled-with-zero-policies would break login
-- lookups and webhook inserts (the 22 Nov outage).
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS "app_full_access" ON "Organization";
DROP POLICY IF EXISTS "app_full_access" ON "OrganizationMembership";
DROP POLICY IF EXISTS "app_full_access" ON "OrganizationInvitation";
DROP POLICY IF EXISTS "app_full_access" ON "AuditLog";
DROP POLICY IF EXISTS "app_full_access" ON "Subscription";
DROP POLICY IF EXISTS "app_full_access" ON "AlertSetting";
DROP POLICY IF EXISTS "app_full_access" ON "AlertLog";
DROP POLICY IF EXISTS "app_full_access" ON "CustomRule";
DROP POLICY IF EXISTS "app_full_access" ON "ApiKey";
DROP POLICY IF EXISTS "app_full_access" ON "Repository";
DROP POLICY IF EXISTS "app_full_access" ON "Scan";
DROP POLICY IF EXISTS "app_full_access" ON "ComplianceReport";
DROP POLICY IF EXISTS "app_full_access" ON "Sbom";
DROP POLICY IF EXISTS "app_full_access" ON "Vulnerability";
DROP POLICY IF EXISTS "app_full_access" ON "User";
DROP POLICY IF EXISTS "app_full_access" ON "StripeWebhookEvent";
DROP POLICY IF EXISTS "app_full_access" ON "RazorpayWebhookEvent";
DROP POLICY IF EXISTS "app_full_access" ON "WebhookDelivery";
DROP POLICY IF EXISTS "app_full_access" ON "AnalyticsEvent";
DROP POLICY IF EXISTS "app_full_access" ON "ContactMessage";

ALTER TABLE "User" DISABLE ROW LEVEL SECURITY;
ALTER TABLE "StripeWebhookEvent" DISABLE ROW LEVEL SECURITY;
ALTER TABLE "RazorpayWebhookEvent" DISABLE ROW LEVEL SECURITY;
ALTER TABLE "WebhookDelivery" DISABLE ROW LEVEL SECURITY;
ALTER TABLE "AnalyticsEvent" DISABLE ROW LEVEL SECURITY;
ALTER TABLE "ContactMessage" DISABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- §1. Session-variable helpers. STABLE, invoker-rights. Return NULL unless
-- the variable holds a plain non-negative integer — garbage can never
-- satisfy a policy, it can only deny.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app_current_org_id() RETURNS integer
LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN current_setting('app.current_org_id', true) ~ '^[0-9]+$'
    THEN current_setting('app.current_org_id', true)::integer
    ELSE NULL
  END;
$$;

CREATE OR REPLACE FUNCTION app_current_user_id() RETURNS integer
LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN current_setting('app.current_user_id', true) ~ '^[0-9]+$'
    THEN current_setting('app.current_user_id', true)::integer
    ELSE NULL
  END;
$$;

-- SECURITY DEFINER helper for the memberless-org carve-out in the
-- Organization SELECT policy (§4). Answers only "does this org have any
-- memberships?" — a boolean, never row contents. It MUST bypass RLS: the
-- same check written as a plain subquery inside the policy would itself
-- be RLS-filtered to the caller's own memberships, so every org would
-- look memberless to a non-member and all org names/slugs would leak to
-- any user with user-only context. Owned by the migration applier
-- (the `postgres` superuser when applied via the SQL Editor), the inner
-- query sees the true membership table.
CREATE OR REPLACE FUNCTION app_org_has_members(p_org_id integer)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT EXISTS (SELECT 1 FROM "OrganizationMembership" WHERE "organizationId" = p_org_id);
$$;

-- ---------------------------------------------------------------------------
-- §2. Backfill — MUST run BEFORE RLS is enabled below (an UPDATE issued
-- after ENABLE RLS with no variables set would touch zero rows).
-- Derivable in SQL alone: Scan / ComplianceReport inherit their
-- Repository's org; Sbom inherits its Scan's org. Repository NULL-org
-- rows have no deterministic org (a user may own several orgs) — those
-- are backfilled per-user by orgMigration.js at login and stay
-- user-visible-only under the policy below until then.
-- Idempotent: only NULL-org rows are touched, so re-running is a no-op.
-- ---------------------------------------------------------------------------
UPDATE "Scan" s
SET "organizationId" = r."organizationId"
FROM "Repository" r
WHERE s."organizationId" IS NULL
  AND s."repositoryId" = r.id
  AND r."organizationId" IS NOT NULL;

UPDATE "ComplianceReport" c
SET "organizationId" = r."organizationId"
FROM "Repository" r
WHERE c."organizationId" IS NULL
  AND c."repositoryId" = r.id
  AND r."organizationId" IS NOT NULL;

UPDATE "Sbom" b
SET "organizationId" = s."organizationId"
FROM "Scan" s
WHERE b."organizationId" IS NULL
  AND b."scanId" = s.id
  AND s."organizationId" IS NOT NULL;

-- Report what is left. These are NOTICE lines in the SQL Editor output —
-- they do not fail the migration. Any remaining NULL-org Repository row
-- needs the login-time migration (orgMigration.js) or a manual assignment.
DO $$
DECLARE
  v_repos integer;
  v_scans integer;
  v_reports integer;
  v_sboms integer;
BEGIN
  SELECT count(*) INTO v_repos FROM "Repository" WHERE "organizationId" IS NULL;
  SELECT count(*) INTO v_scans FROM "Scan" WHERE "organizationId" IS NULL;
  SELECT count(*) INTO v_reports FROM "ComplianceReport" WHERE "organizationId" IS NULL;
  SELECT count(*) INTO v_sboms FROM "Sbom" WHERE "organizationId" IS NULL;
  RAISE NOTICE 'RLS backfill remainder — NULL-org rows: Repository=%, Scan=%, ComplianceReport=%, Sbom=%', v_repos, v_scans, v_reports, v_sboms;
END $$;

-- ---------------------------------------------------------------------------
-- §3. Direct-tenant tables: one policy each, org match on every operation.
-- "organizationId" = NULL never satisfies the comparison, so unset
-- variables and NULL-org rows are both denied (fail closed).
-- ---------------------------------------------------------------------------

-- OrganizationMembership
ALTER TABLE "OrganizationMembership" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "OrganizationMembership" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "OrganizationMembership_tenant_isolation" ON "OrganizationMembership";
CREATE POLICY "OrganizationMembership_tenant_isolation" ON "OrganizationMembership"
  USING (
    "organizationId" = app_current_org_id()
    -- Org discovery: with no org context yet, a user may see ONLY their
    -- own memberships (requireOrgContext's findFirst-by-userId). The
    -- moment an org context is set, only that org's rows are visible.
    OR ("userId" = app_current_user_id() AND app_current_org_id() IS NULL)
  )
  WITH CHECK (
    "organizationId" = app_current_org_id()
    OR ("userId" = app_current_user_id() AND app_current_org_id() IS NULL)
  );

-- OrganizationInvitation
ALTER TABLE "OrganizationInvitation" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "OrganizationInvitation" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "OrganizationInvitation_tenant_isolation" ON "OrganizationInvitation";
CREATE POLICY "OrganizationInvitation_tenant_isolation" ON "OrganizationInvitation"
  USING ("organizationId" = app_current_org_id())
  WITH CHECK ("organizationId" = app_current_org_id());

-- AuditLog (append-only enforcement is the trigger in §6; the policy is
-- the tenant scoping — inserts/reads only within the current org)
ALTER TABLE "AuditLog" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AuditLog" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "AuditLog_tenant_isolation" ON "AuditLog";
CREATE POLICY "AuditLog_tenant_isolation" ON "AuditLog"
  USING ("organizationId" = app_current_org_id())
  WITH CHECK ("organizationId" = app_current_org_id());

-- Subscription
ALTER TABLE "Subscription" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Subscription" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Subscription_tenant_isolation" ON "Subscription";
CREATE POLICY "Subscription_tenant_isolation" ON "Subscription"
  USING ("organizationId" = app_current_org_id())
  WITH CHECK ("organizationId" = app_current_org_id());

-- AlertSetting
ALTER TABLE "AlertSetting" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AlertSetting" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "AlertSetting_tenant_isolation" ON "AlertSetting";
CREATE POLICY "AlertSetting_tenant_isolation" ON "AlertSetting"
  USING ("organizationId" = app_current_org_id())
  WITH CHECK ("organizationId" = app_current_org_id());

-- AlertLog
ALTER TABLE "AlertLog" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AlertLog" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "AlertLog_tenant_isolation" ON "AlertLog";
CREATE POLICY "AlertLog_tenant_isolation" ON "AlertLog"
  USING ("organizationId" = app_current_org_id())
  WITH CHECK ("organizationId" = app_current_org_id());

-- CustomRule
ALTER TABLE "CustomRule" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "CustomRule" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "CustomRule_tenant_isolation" ON "CustomRule";
CREATE POLICY "CustomRule_tenant_isolation" ON "CustomRule"
  USING ("organizationId" = app_current_org_id())
  WITH CHECK ("organizationId" = app_current_org_id());

-- ApiKey (table added 19 Nov, after this migration was first written)
ALTER TABLE "ApiKey" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ApiKey" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "ApiKey_tenant_isolation" ON "ApiKey";
CREATE POLICY "ApiKey_tenant_isolation" ON "ApiKey"
  USING ("organizationId" = app_current_org_id())
  WITH CHECK ("organizationId" = app_current_org_id());

-- ---------------------------------------------------------------------------
-- §4. Nullable-org tables + the anchor table + the indirect table.
-- ---------------------------------------------------------------------------

-- Organization (anchor). SELECT: own org, or — with user context only —
-- orgs the user belongs to (same discovery need as Membership).
-- INSERT: bootstrap only (see header). UPDATE/DELETE: own org only.
-- NOTE: one policy PER command. Postgres ANDs the WITH CHECK of every
-- policy that applies to a command, so a single all-command policy plus
-- a bootstrap INSERT policy would deny every insert (the isolation
-- WITH CHECK `id = current_org` is false when no org context exists
-- yet). Splitting by command keeps bootstrap inserts possible.
ALTER TABLE "Organization" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Organization" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Organization_tenant_isolation" ON "Organization";
CREATE POLICY "Organization_tenant_isolation" ON "Organization"
  FOR SELECT
  USING (
    id = app_current_org_id()
    OR (app_current_org_id() IS NULL AND EXISTS (
      SELECT 1 FROM "OrganizationMembership" m
      WHERE m."organizationId" = "Organization".id
        AND m."userId" = app_current_user_id()
    ))
    -- Memberless-org carve-out (deliberate, narrow): Prisma's create()
    -- returns the new row with RETURNING, and RETURNING is governed by
    -- the SELECT policy — so without this, the bootstrap INSERT in the
    -- policy below would fail: the new org has no membership yet inside
    -- the creating transaction. The test uses app_org_has_members()
    -- (§1): a plain NOT EXISTS subquery here would be RLS-filtered to
    -- the caller's own memberships and would expose every org's
    -- name/slug to any user with user-only context. A memberless org
    -- exposes only its own name/slug (never tenant data), and the app
    -- never leaves one committed — org creation always inserts the OWNER
    -- membership in the same transaction (organizations.js,
    -- orgMigration.js), so a committed memberless org can only come from
    -- manual SQL or a future code path that creates orgs without
    -- memberships. If that ever happens, this disjunct is the first thing
    -- to revisit; the stricter alternative is a SECURITY DEFINER
    -- create-organization function that inserts org + membership
    -- atomically.
    OR (app_current_org_id() IS NULL AND NOT app_org_has_members("Organization".id))
  );
DROP POLICY IF EXISTS "Organization_tenant_update" ON "Organization";
CREATE POLICY "Organization_tenant_update" ON "Organization"
  FOR UPDATE
  USING (id = app_current_org_id())
  WITH CHECK (id = app_current_org_id());
DROP POLICY IF EXISTS "Organization_tenant_delete" ON "Organization";
CREATE POLICY "Organization_tenant_delete" ON "Organization"
  FOR DELETE
  USING (id = app_current_org_id());
DROP POLICY IF EXISTS "Organization_create_bootstrap" ON "Organization";
CREATE POLICY "Organization_create_bootstrap" ON "Organization"
  FOR INSERT
  WITH CHECK (
    app_current_org_id() IS NULL
    AND app_current_user_id() IS NOT NULL
  );

-- Repository — NULL-org legacy rows are visible only to their owning user.
ALTER TABLE "Repository" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Repository" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Repository_tenant_isolation" ON "Repository";
CREATE POLICY "Repository_tenant_isolation" ON "Repository"
  USING (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND "userId" = app_current_user_id())
  )
  WITH CHECK (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND "userId" = app_current_user_id())
  );

-- Scan — same shape as Repository.
ALTER TABLE "Scan" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Scan" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Scan_tenant_isolation" ON "Scan";
CREATE POLICY "Scan_tenant_isolation" ON "Scan"
  USING (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND "userId" = app_current_user_id())
  )
  WITH CHECK (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND "userId" = app_current_user_id())
  );

-- ComplianceReport — same shape as Repository.
ALTER TABLE "ComplianceReport" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ComplianceReport" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "ComplianceReport_tenant_isolation" ON "ComplianceReport";
CREATE POLICY "ComplianceReport_tenant_isolation" ON "ComplianceReport"
  USING (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND "userId" = app_current_user_id())
  )
  WITH CHECK (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND "userId" = app_current_user_id())
  );

-- Sbom — no userId column: NULL-org rows are visible only when their
-- Scan belongs to the current user. (The subquery on "Scan" is itself
-- RLS-filtered, consistently with the same variables.)
ALTER TABLE "Sbom" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Sbom" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Sbom_tenant_isolation" ON "Sbom";
CREATE POLICY "Sbom_tenant_isolation" ON "Sbom"
  USING (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND EXISTS (
      SELECT 1 FROM "Scan" s
      WHERE s.id = "Sbom"."scanId"
        AND s."userId" = app_current_user_id()
    ))
  )
  WITH CHECK (
    "organizationId" = app_current_org_id()
    OR ("organizationId" IS NULL AND EXISTS (
      SELECT 1 FROM "Scan" s
      WHERE s.id = "Sbom"."scanId"
        AND s."userId" = app_current_user_id()
    ))
  );

-- Vulnerability — no org column: scoped through its Scan (same rule as
-- the Scan policy, evaluated against the parent row).
ALTER TABLE "Vulnerability" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "Vulnerability" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Vulnerability_tenant_isolation" ON "Vulnerability";
CREATE POLICY "Vulnerability_tenant_isolation" ON "Vulnerability"
  USING (EXISTS (
    SELECT 1 FROM "Scan" s
    WHERE s.id = "Vulnerability"."scanId"
      AND (
        s."organizationId" = app_current_org_id()
        OR (s."organizationId" IS NULL AND s."userId" = app_current_user_id())
      )
  ))
  WITH CHECK (EXISTS (
    SELECT 1 FROM "Scan" s
    WHERE s.id = "Vulnerability"."scanId"
      AND (
        s."organizationId" = app_current_org_id()
        OR (s."organizationId" IS NULL AND s."userId" = app_current_user_id())
      )
  ));

-- ---------------------------------------------------------------------------
-- §5. SECURITY DEFINER resolvers for flows that look a row up WITHOUT an
-- org context. Each takes a secret key and returns at most one org/user
-- id — never row contents. They bypass RLS by design (that is their job:
-- the caller presents the secret, the function resolves the tenant, the
-- caller then sets the session variables and proceeds under RLS).
-- The invite resolver only resolves PENDING, unexpired invitations.
-- The _any variant below resolves an invitation in ANY status: the
-- inspect/accept handlers must tell PENDING apart from ACCEPTED/EXPIRED
-- (different responses, and the EXPIRED marker update), and the
-- PENDING-only resolver collapses those to "not found". Same secret key,
-- same return shape (org id only, never row contents).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app_org_id_for_invitation(p_token_hash text)
RETURNS integer LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT "organizationId" FROM "OrganizationInvitation"
  WHERE "tokenHash" = p_token_hash
    AND status = 'PENDING'
    AND "expiresAt" > now();
$$;

CREATE OR REPLACE FUNCTION app_org_id_for_invitation_any(p_token_hash text)
RETURNS integer LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT "organizationId" FROM "OrganizationInvitation"
  WHERE "tokenHash" = p_token_hash;
$$;

CREATE OR REPLACE FUNCTION app_org_id_for_razorpay_subscription(p_subscription_id text)
RETURNS integer LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT "organizationId" FROM "Subscription"
  WHERE "razorpaySubscriptionId" = p_subscription_id;
$$;

CREATE OR REPLACE FUNCTION app_org_id_for_stripe_subscription(p_subscription_id text)
RETURNS integer LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT "organizationId" FROM "Subscription"
  WHERE "stripeSubscriptionId" = p_subscription_id;
$$;

-- Push-webhook lookup key is (fullName, platform) — see
-- routes/integration.js: the repo is found BEFORE signature verification.
CREATE OR REPLACE FUNCTION app_org_id_for_repository(p_full_name text, p_platform text)
RETURNS integer LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT "organizationId" FROM "Repository"
  WHERE "fullName" = p_full_name AND platform = p_platform;
$$;

CREATE OR REPLACE FUNCTION app_user_id_for_repository(p_full_name text, p_platform text)
RETURNS integer LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT "userId" FROM "Repository"
  WHERE "fullName" = p_full_name AND platform = p_platform;
$$;

-- API-key auth lookup (middleware/apiKeyAuth.js): the presented key's
-- sha256 hash IS the secret; without this resolver the findUnique by
-- keyHash runs with no org context and RLS returns zero rows, which
-- would break every API-key request the moment policies enforce.
-- Returns only what auth needs (ids, scopes, revocation/expiry) —
-- never the hash or prefix. NULL on miss (20261128 convention).
CREATE OR REPLACE FUNCTION app_api_key_by_hash(p_key_hash text)
RETURNS TABLE (id integer, "userId" integer, "organizationId" integer,
               scopes text[], "revokedAt" timestamptz, "expiresAt" timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER AS $$
  SELECT id, "userId", "organizationId", scopes, "revokedAt", "expiresAt"
  FROM "ApiKey" WHERE "keyHash" = p_key_hash;
$$;

-- ---------------------------------------------------------------------------
-- §6. AuditLog append-only (SEC-33). UPDATE always raises. DELETE raises
-- unless the parent Organization row is already gone — i.e. the delete is
-- Postgres's own ON DELETE CASCADE cleanup when an org is deleted
-- (account/org deletion, SEC-12), not a direct DELETE of log rows.
-- The RLS policy in §3 is the first gate: a DELETE with no org context
-- never reaches this trigger (zero rows). This trigger is the second gate
-- for deletes that pass RLS (org context set, org row visible).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'AuditLog is append-only: UPDATE is forbidden (SEC-33)';
  ELSIF TG_OP = 'DELETE' THEN
    IF EXISTS (SELECT 1 FROM "Organization" WHERE id = OLD."organizationId") THEN
      RAISE EXCEPTION 'AuditLog is append-only: DELETE is forbidden (SEC-33)';
    END IF;
    -- Parent org already deleted: this is the ON DELETE CASCADE cleanup.
    RETURN OLD;
  END IF;
  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS audit_log_append_only ON "AuditLog";
CREATE TRIGGER audit_log_append_only
  BEFORE UPDATE OR DELETE ON "AuditLog"
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

-- ---------------------------------------------------------------------------
-- §7. Self-check: fail the migration (and the apply) if any policy is
-- missing. Expected: 17 policies across the 14 tables (Organization has
-- four: select + update + delete + create bootstrap).
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  v_count integer;
BEGIN
  SELECT count(*) INTO v_count FROM pg_policies
  WHERE schemaname = 'public'
    AND tablename IN (
      'Organization', 'OrganizationMembership', 'OrganizationInvitation',
      'AuditLog', 'Subscription', 'AlertSetting', 'AlertLog', 'CustomRule',
      'ApiKey', 'Repository', 'Scan', 'ComplianceReport', 'Sbom', 'Vulnerability'
    );
  IF v_count <> 17 THEN
    RAISE EXCEPTION 'RLS migration self-check failed: expected 17 policies, found %', v_count;
  END IF;
  RAISE NOTICE 'RLS migration self-check passed: 17 policies on 14 tables';
END $$;
