-- 20261223: close Supabase advisor criticals rls_disabled_in_public +
-- sensitive_columns_exposed (alert mail 2026-12-22, advisor state 2026-12-20).
--
-- ROOT CAUSE: 14 tenant tables have RLS+FORCE (SEC-31, closed 2026-12-20),
-- but 6 tables deliberately have no RLS (User — pre-auth login lookup;
-- StripeWebhookEvent / RazorpayWebhookEvent / WebhookDelivery — webhook
-- idempotency; AnalyticsEvent / ContactMessage — no tenant data; see
-- 20261116_rls_policies header). That design is safe for the app credential
-- (secureguard_app via Prisma), but nobody revoked the Supabase default
-- privileges that grant the PostgREST roles `anon` / `authenticated`
-- access to public-schema tables. With RLS off, those grants make the
-- tables reachable through the Data API with the anon key — including
-- "User".password / "passwordResetToken". That is what the advisor flags.
--
-- FIX (two layers, both needed):
-- 1. The app never uses PostgREST or the anon key (no Supabase JS client
--    in frontend or backend; all DB access is Prisma as secureguard_app).
--    Revoke every anon/authenticated grant on public tables + sequences,
--    and stop future tables inheriting them.
-- 2. Grant revocation alone does not clear rls_disabled_in_public — that
--    lint keys on RLS being off. So also ENABLE RLS on the 6 non-tenant
--    tables, with one permissive policy scoped TO secureguard_app only
--    (the exact app_full_access shape prod ran on all 20 tables before
--    2026-12-20). Pre-auth login keeps working because the policy matches
--    by ROLE, not by user/org session context; anon/authenticated match
--    no policy and are default-denied even if a grant ever reappears.
--    NOT FORCE: the table owner (postgres, migrations/backups) bypasses,
--    secureguard_app (NOBYPASSRLS, non-owner) is policy-bound.
-- secureguard_app grants and service_role are untouched.
--
-- Idempotent: REVOKE of a grant that does not exist is a no-op in Postgres.
-- Apply in Supabase SQL Editor (project wkvvxqlflhjiqkhwxrsl) as postgres,
-- then re-check Advisors -> Security: both criticals should clear.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon, authenticated;

-- Future tables/sequences created by postgres (Prisma migrations) must not
-- re-inherit anon/authenticated access.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM anon, authenticated;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM anon, authenticated;

-- Layer 2: RLS on the 6 non-tenant tables + app-role-only policy.
-- Guarded on the role existing so a fresh database (CI/local, where
-- secureguard_app is never created and the app connects as owner)
-- applies cleanly; prod has the role (verified 2026-11-23).
ALTER TABLE "User" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "StripeWebhookEvent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "RazorpayWebhookEvent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "WebhookDelivery" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "AnalyticsEvent" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ContactMessage" ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE
  t text;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'secureguard_app') THEN
    FOREACH t IN ARRAY ARRAY['User','StripeWebhookEvent','RazorpayWebhookEvent',
                             'WebhookDelivery','AnalyticsEvent','ContactMessage']
    LOOP
      EXECUTE format('DROP POLICY IF EXISTS "app_full_access" ON %I', t);
      EXECUTE format(
        'CREATE POLICY "app_full_access" ON %I FOR ALL TO secureguard_app '
        'USING (true) WITH CHECK (true)', t);
    END LOOP;
  END IF;
END $$;

-- Verify (expect 0 rows):
-- SELECT grantee, table_name, privilege_type
-- FROM information_schema.role_table_grants
-- WHERE table_schema = 'public' AND grantee IN ('anon', 'authenticated');
