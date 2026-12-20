# Jira integration

On scan completion, open **critical/high** findings become Jira Cloud
issues (REST API v3). Implemented and unit-tested; **live verification
against a real Jira site is pending the site owner's credentials** —
see "Live check" below. Do not treat this as live-proven until that
script prints a real issue key.

## How it works

- Settings live on the org's alert setting (`PUT /api/alerts/settings`,
  OWNER/ADMIN): `jiraSiteUrl`, `jiraEmail`, `jiraApiToken`,
  `jiraProjectKey`, `jiraEnabled`.
- Site URL is allowlisted to `https://<site>.atlassian.net` (SSRF
  guard). The API token is encrypted at rest and never returned by
  the API (`hasJiraApiToken` only) or written to logs.
- Each issue is labelled `secureguard` + `secureguard-vuln-<id>`.
  Before creating, SecureGuard searches Jira for that label, so
  re-scans do not duplicate issues. At most 20 issues per scan.
- Jira failures never fail the scan; every attempt is recorded in
  AlertLog (channel `jira`) with the issue key on success.

## Setup

1. Create a Jira Cloud API token (Atlassian account → Security →
   API tokens) for the account that should own the issues.
2. `PUT /api/alerts/settings` with the site URL, that account's
   email, the token, the project key (e.g. `SEC`), and
   `jiraEnabled: true`. Enabling without all four fields is a 400.
3. Run a scan with a critical/high finding; check the project.

## Live check (real Jira, one step)

```bash
JIRA_SITE_URL=https://<site>.atlassian.net \
JIRA_EMAIL=<account email> \
JIRA_API_TOKEN=<atlassian api token> \
JIRA_PROJECT_KEY=<KEY> \
node backend/scripts/jira-live-check.js
```

Exit 0 with a printed issue key is the live proof. The script uses
the same `createIssue`/`issueExists` code as scan completion.

## Database note

Jira settings add five columns to `AlertSetting`
(`prisma/migrations/20261220_jira_alert_settings`, idempotent
`ADD COLUMN IF NOT EXISTS`). Production has no migration history, so
applying this migration to prod is an explicit owner step before the
settings endpoints can store Jira config there.
