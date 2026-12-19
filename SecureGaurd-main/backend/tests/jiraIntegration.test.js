'use strict';

// Jira integration unit tests. Network is stubbed here ONLY so the CI
// suite stays offline; the code under test speaks real Jira Cloud REST
// API v3. Live verification against a real Jira site is a separate,
// manual step (backend/scripts/jira-live-check.js) — these tests do
// not prove a live Jira accepted anything.
const test = require('node:test');
const assert = require('node:assert/strict');

process.env.ENCRYPTION_KEY = 'a'.repeat(64);
const { encrypt } = require('../utils/cryptoUtils');
const {
  isValidJiraSiteUrl,
  issuePayload,
  dispatchJiraIssues,
} = require('../utils/jira');

const TOKEN = ['jira', 'test', 'token', 'value'].join('-');
const setting = {
  jiraEnabled: true,
  jiraSiteUrl: 'https://example.atlassian.net',
  jiraEmail: 'owner@example.com',
  jiraApiToken: encrypt(TOKEN),
  jiraProjectKey: 'SEC',
};
const finding = {
  id: 5, severity: 'critical', title: 'Potential SQL Injection',
  description: 'Use parametrized queries.', filePath: 'app.js',
  lineStart: 3, ruleId: 'SAST-001', cweId: 'CWE-89', status: 'open',
};

function fakeDb(findings) {
  return {
    vulnerability: { findMany: async () => findings },
    alertLog: { create: async () => ({}) },
  };
}

test('jira site url allowlist rejects non-atlassian and credential urls', () => {
  assert.equal(isValidJiraSiteUrl('https://example.atlassian.net'), true);
  assert.equal(isValidJiraSiteUrl('https://example.atlassian.net/'), true);
  assert.equal(isValidJiraSiteUrl('http://example.atlassian.net'), false);
  assert.equal(isValidJiraSiteUrl('https://evil.example.com'), false);
  assert.equal(isValidJiraSiteUrl('https://example.atlassian.net.evil.com'), false);
  assert.equal(isValidJiraSiteUrl('https://user:pass@example.atlassian.net'), false);
  assert.equal(isValidJiraSiteUrl('https://example.atlassian.net:8443'), false);
  assert.equal(isValidJiraSiteUrl('not a url'), false);
});

test('jira issue payload carries label, project, no token', () => {
  const payload = issuePayload({ projectKey: 'SEC', finding, repository: { name: 'repo' } });
  assert.equal(payload.fields.project.key, 'SEC');
  assert.deepEqual(payload.fields.labels, ['secureguard', 'secureguard-vuln-5']);
  assert.match(payload.fields.summary, /critical/);
  assert.equal(JSON.stringify(payload).includes(TOKEN), false);
});

test('jira dispatch creates issue, dedupe skips existing, token never logged', async () => {
  const calls = [];
  const logs = [];
  const originalError = console.error;
  console.error = (...args) => logs.push(args.join(' '));
  try {
    // First scan: search finds nothing, issue created.
    let fetchFn = async (url, options) => {
      calls.push({ url, options });
      if (url.includes('/search/')) return { ok: true, status: 200, json: async () => ({ issues: [] }) };
      return { ok: true, status: 201, json: async () => ({ key: 'SEC-1' }) };
    };
    let results = await dispatchJiraIssues({
      organizationId: 1, scan: { id: 9 }, repository: { name: 'repo' },
      setting, db: fakeDb([finding]),
      logAttempt: async (entry) => logs.push(JSON.stringify(entry)),
      fetchFn,
    });
    assert.deepEqual(results, [{ channel: 'jira', ok: true, key: 'SEC-1', vulnerabilityId: 5 }]);
    const create = calls.find((c) => c.url.endsWith('/rest/api/3/issue'));
    assert.ok(create, 'issue create called');
    assert.equal(create.options.method, 'POST');
    assert.match(create.options.headers.Authorization, /^Basic /);
    assert.equal(create.options.body.includes(TOKEN), false);

    // Re-scan: search finds the label, no second issue.
    calls.length = 0;
    fetchFn = async (url, options) => {
      calls.push({ url, options });
      return { ok: true, status: 200, json: async () => ({ issues: [{ key: 'SEC-1' }] }) };
    };
    results = await dispatchJiraIssues({
      organizationId: 1, scan: { id: 10 }, repository: { name: 'repo' },
      setting, db: fakeDb([finding]),
      logAttempt: async (entry) => logs.push(JSON.stringify(entry)),
      fetchFn,
    });
    assert.deepEqual(results, [{ channel: 'jira', ok: true, skipped: true, vulnerabilityId: 5 }]);
    assert.equal(calls.some((c) => c.url.endsWith('/rest/api/3/issue')), false);

    // Jira down: failure recorded, never thrown.
    fetchFn = async () => ({ ok: false, status: 503, json: async () => ({}) });
    results = await dispatchJiraIssues({
      organizationId: 1, scan: { id: 11 }, repository: { name: 'repo' },
      setting, db: fakeDb([finding]),
      logAttempt: async (entry) => logs.push(JSON.stringify(entry)),
      fetchFn,
    });
    assert.deepEqual(results, [{ channel: 'jira', ok: false, vulnerabilityId: 5 }]);
  } finally {
    console.error = originalError;
  }
  assert.equal(logs.join('\n').includes(TOKEN), false, 'token must not appear in logs');
});

test('jira dispatch is a no-op when disabled or incomplete', async () => {
  const fetchFn = async () => { throw new Error('must not be called'); };
  for (const s of [
    { ...setting, jiraEnabled: false },
    { ...setting, jiraApiToken: null },
    { ...setting, jiraProjectKey: null },
  ]) {
    const results = await dispatchJiraIssues({
      organizationId: 1, scan: { id: 9 }, repository: null,
      setting: s, db: fakeDb([finding]), logAttempt: async () => {}, fetchFn,
    });
    assert.deepEqual(results, []);
  }
});
