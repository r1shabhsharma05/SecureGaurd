'use strict';

// End-to-end scan test: builds a throwaway project on disk (one
// vulnerable file, one safe file), runs the real scanner over it the
// same way scanRunner does, and checks the findings that come back.
// Offline: no DB, no Redis, no network.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { runSecurityScan } = require('../utils/securityScanner');

test('e2e scan: flags SQL injection in vulnerable file, safe file stays clean', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securegaurd-e2e-'));
  try {
    fs.writeFileSync(
      path.join(dir, 'app.js'),
      [
        "const db = require('./db');",
        "app.get('/user', (req, res) => {",
        '  db.query("SELECT * FROM users WHERE id = \'" + req.query.id + "\'");',
        '});',
        '',
      ].join('\n'),
    );
    fs.writeFileSync(
      path.join(dir, 'safe.js'),
      [
        "const db = require('./db');",
        "app.get('/user', (req, res) => {",
        '  db.query("SELECT * FROM users WHERE id = ?", [req.query.id]);',
        '});',
        '',
      ].join('\n'),
    );

    const result = runSecurityScan(dir);
    const findings = result.findings || result;
    assert.ok(Array.isArray(findings), 'scan returns a findings array');

    const sqli = findings.filter((f) => f.cweId === 'CWE-89');
    assert.ok(sqli.length >= 1, 'at least one SQL injection finding');
    assert.ok(
      sqli.every((f) => f.filePath.endsWith('app.js')),
      'SQLi findings point at the vulnerable file, not the parameterized one',
    );
    assert.equal(sqli[0].severity, 'critical');
    assert.equal(sqli[0].status, 'open');
    assert.ok(sqli[0].lineStart >= 1, 'finding carries a line number');

    const safeFindings = findings.filter((f) => f.filePath.endsWith('safe.js'));
    assert.equal(safeFindings.length, 0, 'parameterized query produces no findings');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
