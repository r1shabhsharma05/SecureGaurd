'use strict';

// LIVE Jira verification — real network, real Jira Cloud site.
// Creates one real issue in the given project using the exact code
// path scan completion uses (utils/jira createIssue). Run only with
// the site owner's own credentials; the token is read from env and
// never printed.
//
// Usage:
//   JIRA_SITE_URL=https://<site>.atlassian.net \
//   JIRA_EMAIL=<account email> \
//   JIRA_API_TOKEN=<atlassian api token> \
//   JIRA_PROJECT_KEY=<KEY> \
//   node backend/scripts/jira-live-check.js
//
// Exit 0 + printed issue key = live verified. Anything else = not.
const { isValidJiraSiteUrl, normalizeJiraSiteUrl, createIssue, issueExists } = require('../utils/jira');

async function main() {
  const { JIRA_SITE_URL, JIRA_EMAIL, JIRA_API_TOKEN, JIRA_PROJECT_KEY } = process.env;
  if (!JIRA_SITE_URL || !JIRA_EMAIL || !JIRA_API_TOKEN || !JIRA_PROJECT_KEY) {
    console.error('Missing JIRA_SITE_URL / JIRA_EMAIL / JIRA_API_TOKEN / JIRA_PROJECT_KEY env vars.');
    process.exit(2);
  }
  if (!isValidJiraSiteUrl(JIRA_SITE_URL)) {
    console.error('JIRA_SITE_URL must be https://<site>.atlassian.net');
    process.exit(2);
  }
  const siteUrl = normalizeJiraSiteUrl(JIRA_SITE_URL);
  const finding = {
    id: 0,
    severity: 'high',
    title: 'SecureGuard live integration check',
    description: 'Created by jira-live-check.js to verify the SecureGuard Jira integration end to end. Safe to close.',
    filePath: 'live-check',
    lineStart: 0,
    ruleId: 'LIVE-CHECK',
    cweId: null,
  };
  const exists = await issueExists({
    siteUrl, email: JIRA_EMAIL, token: JIRA_API_TOKEN,
    projectKey: JIRA_PROJECT_KEY, vulnerabilityId: 0, fetchFn: fetch,
  });
  if (exists) {
    console.log('Live check issue already exists (label secureguard-vuln-0); search path verified.');
    return;
  }
  const key = await createIssue({
    siteUrl, email: JIRA_EMAIL, token: JIRA_API_TOKEN,
    projectKey: JIRA_PROJECT_KEY, finding, repository: { name: 'live-check' }, fetchFn: fetch,
  });
  console.log(`Live verified: created ${key} at ${siteUrl}/browse/${key}`);
}

main().catch((err) => {
  console.error('Live check FAILED:', err.message);
  process.exit(1);
});
