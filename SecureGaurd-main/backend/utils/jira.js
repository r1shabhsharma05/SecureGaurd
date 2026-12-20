'use strict';

// Jira Cloud integration: on scan completion, open critical/high
// findings become Jira issues via REST API v3 (basic auth email:token).
// Dedupe without a mapping table: every issue carries the label
// `secureguard-vuln-<id>` (vulnerability rows are stable across
// re-scans), and creation is skipped when a search finds that label.
// Fail-safe like Slack/email alerts: never throws into the scan path,
// token never logged or returned.
const { decrypt } = require('./cryptoUtils');

const MAX_ISSUES_PER_SCAN = 20;

// SSRF guard: only Atlassian Cloud sites, https, no credentials/port/path.
function isValidJiraSiteUrl(value) {
  if (typeof value !== 'string') return false;
  try {
    const url = new URL(value.trim());
    return url.protocol === 'https:'
      && /^[a-z0-9][a-z0-9-]*\.atlassian\.net$/i.test(url.hostname)
      && !url.username && !url.password && !url.port
      && (url.pathname === '/' || url.pathname === '');
  } catch {
    return false;
  }
}

function normalizeJiraSiteUrl(value) {
  return value.trim().replace(/\/+$/, '');
}

function jiraLabel(vulnerabilityId) {
  return `secureguard-vuln-${vulnerabilityId}`;
}

function authHeader(email, token) {
  return `Basic ${Buffer.from(`${email}:${token}`).toString('base64')}`;
}

async function jiraFetch(fetchFn, url, options) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    return await fetchFn(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timeout);
  }
}

// Returns true when an issue with the finding's label already exists.
async function issueExists({ siteUrl, email, token, projectKey, vulnerabilityId, fetchFn }) {
  const jql = `project = "${projectKey}" AND labels = "${jiraLabel(vulnerabilityId)}"`;
  const url = `${siteUrl}/rest/api/3/search/jql?jql=${encodeURIComponent(jql)}&maxResults=1&fields=key`;
  const res = await jiraFetch(fetchFn, url, {
    headers: { Authorization: authHeader(email, token), Accept: 'application/json' },
  });
  if (!res.ok) throw new Error(`Jira search responded ${res.status}`);
  const body = await res.json();
  const issues = body.issues || body.values || [];
  return issues.length > 0;
}

function issuePayload({ projectKey, finding, repository }) {
  const repoName = repository ? (repository.fullName || repository.name) : 'repository';
  const lines = [
    `SecureGuard found a ${finding.severity} severity issue in ${repoName}.`,
    '',
    `File: ${finding.filePath}:${finding.lineStart || 0}`,
    finding.ruleId ? `Rule: ${finding.ruleId}` : null,
    finding.cweId ? `CWE: ${finding.cweId}` : null,
    '',
    finding.description || finding.title,
  ].filter((line) => line !== null);
  return {
    fields: {
      project: { key: projectKey },
      issuetype: { name: 'Bug' },
      summary: `[SecureGuard][${finding.severity}] ${finding.title} — ${finding.filePath}`,
      labels: ['secureguard', jiraLabel(finding.id)],
      description: {
        type: 'doc',
        version: 1,
        content: lines.map((line) => ({
          type: 'paragraph',
          content: line ? [{ type: 'text', text: line }] : [],
        })),
      },
    },
  };
}

async function createIssue({ siteUrl, email, token, projectKey, finding, repository, fetchFn }) {
  const res = await jiraFetch(fetchFn, `${siteUrl}/rest/api/3/issue`, {
    method: 'POST',
    headers: {
      Authorization: authHeader(email, token),
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(issuePayload({ projectKey, finding, repository })),
  });
  if (!res.ok) throw new Error(`Jira create responded ${res.status}`);
  const body = await res.json();
  return body.key || null;
}

// Called from dispatchScanAlerts with the org's alert setting row.
// Returns per-finding outcomes; logs through the caller's AlertLog
// writer so delivery stays provable. Never throws.
async function dispatchJiraIssues({ organizationId, scan, repository, setting, db, logAttempt, fetchFn = fetch }) {
  const results = [];
  if (!setting.jiraEnabled || !setting.jiraSiteUrl || !setting.jiraEmail || !setting.jiraApiToken || !setting.jiraProjectKey) {
    return results;
  }
  const siteUrl = normalizeJiraSiteUrl(setting.jiraSiteUrl);
  let token;
  try {
    token = decrypt(setting.jiraApiToken);
  } catch {
    console.error('[jira] stored token could not be decrypted');
    return results;
  }

  let findings;
  try {
    findings = await db.vulnerability.findMany({
      where: {
        status: 'open',
        severity: { in: ['critical', 'high'] },
        OR: [{ scanId: scan.id }, { detectedInScanIds: { has: scan.id } }],
      },
      orderBy: { id: 'asc' },
      take: MAX_ISSUES_PER_SCAN,
    });
  } catch (err) {
    console.error('[jira] findings lookup failed:', err.message);
    return results;
  }

  for (const finding of findings) {
    try {
      const exists = await issueExists({
        siteUrl, email: setting.jiraEmail, token,
        projectKey: setting.jiraProjectKey, vulnerabilityId: finding.id, fetchFn,
      });
      if (exists) {
        results.push({ channel: 'jira', ok: true, skipped: true, vulnerabilityId: finding.id });
        continue;
      }
      const key = await createIssue({
        siteUrl, email: setting.jiraEmail, token,
        projectKey: setting.jiraProjectKey, finding, repository, fetchFn,
      });
      await logAttempt({
        db, organizationId, channel: 'jira', event: 'scan_completed',
        targetMasked: `${siteUrl}/${setting.jiraProjectKey}`,
        status: 'delivered', providerId: key, error: null,
      });
      results.push({ channel: 'jira', ok: true, key, vulnerabilityId: finding.id });
    } catch (err) {
      await logAttempt({
        db, organizationId, channel: 'jira', event: 'scan_completed',
        targetMasked: `${siteUrl}/${setting.jiraProjectKey}`,
        status: 'failed', error: err.message,
      });
      results.push({ channel: 'jira', ok: false, vulnerabilityId: finding.id });
    }
  }
  return results;
}

module.exports = {
  isValidJiraSiteUrl,
  normalizeJiraSiteUrl,
  jiraLabel,
  issuePayload,
  issueExists,
  createIssue,
  dispatchJiraIssues,
  MAX_ISSUES_PER_SCAN,
};
