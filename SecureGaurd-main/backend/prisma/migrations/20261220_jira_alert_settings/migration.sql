-- 20261220: Jira integration settings on AlertSetting.
-- Idempotent (IF NOT EXISTS): safe on prod, which has no migration
-- history and was schema-synced. jiraApiToken stores ciphertext only
-- (utils/cryptoUtils encrypt), never plaintext.
ALTER TABLE "AlertSetting" ADD COLUMN IF NOT EXISTS "jiraSiteUrl" TEXT;
ALTER TABLE "AlertSetting" ADD COLUMN IF NOT EXISTS "jiraEmail" TEXT;
ALTER TABLE "AlertSetting" ADD COLUMN IF NOT EXISTS "jiraApiToken" TEXT;
ALTER TABLE "AlertSetting" ADD COLUMN IF NOT EXISTS "jiraProjectKey" TEXT;
ALTER TABLE "AlertSetting" ADD COLUMN IF NOT EXISTS "jiraEnabled" BOOLEAN NOT NULL DEFAULT false;
