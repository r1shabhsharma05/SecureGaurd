'use strict';

// JWT-or-API-key auth for the read surface (vulns, scans, SBOMs).
// A request carrying X-Api-Key never falls through to JWT: the key is
// looked up by sha256 hash, and the scopes decide what it may do — GETs
// need 'read', POST /api/scans/trigger needs 'scan:trigger' (scans router
// only, via allowTrigger). Every other method/path with a key is a 403,
// so keys can never write findings, change settings, or manage orgs.
// req.userId is the key creator's id, so requireOrgContext still verifies
// a live membership and req.apiKeyOrgId pins the key's org (never the
// creator's default org).
const prisma = require('../prismaClient');
const authMiddleware = require('./auth');
const { hashApiKey } = require('../utils/apiKeys');
const { withOrgContext } = require('../utils/rlsContext');

// SEC-31: under enforced RLS the ApiKey table is tenant-scoped, so a
// plain findUnique by keyHash (no org context yet — that is what we are
// trying to discover) returns zero rows. The SECURITY DEFINER resolver
// app_api_key_by_hash (20261116_rls_policies §5) takes the hash — the
// secret itself — and returns only auth fields. Pre-migration databases
// lack the function; fall back to the direct lookup there (permissive
// policies still in place, behaviour unchanged).
async function lookupApiKey(keyHash) {
  try {
    const rows = await prisma.$queryRaw`SELECT * FROM app_api_key_by_hash(${keyHash})`;
    return rows[0] || null;
  } catch (err) {
    if (!/app_api_key_by_hash|\$queryRaw|does not exist/.test(String(err && err.message))) throw err;
    return prisma.apiKey.findUnique({ where: { keyHash } });
  }
}

function authenticateRequest({ allowTrigger = false, triggerPaths = ['/trigger'], readScopes = ['read'] } = {}) {
  return async (req, res, next) => {
    const presented = req.headers['x-api-key'];
    if (!presented || typeof presented !== 'string') return authMiddleware(req, res, next);
    try {
      const record = await lookupApiKey(hashApiKey(presented));
      if (!record || record.revokedAt || (record.expiresAt && record.expiresAt <= new Date())) {
        return res.status(401).json({ message: 'Invalid or expired API key' });
      }
      const isTrigger = allowTrigger && req.method === 'POST' && triggerPaths.includes(req.path);
      const needed = isTrigger ? ['scan:trigger'] : req.method === 'GET' ? readScopes : null;
      if (!needed || !needed.some((scope) => record.scopes.includes(scope))) {
        return res.status(403).json({ message: 'API key lacks the required scope' });
      }
      req.userId = record.userId;
      req.apiKeyOrgId = record.organizationId;
      req.apiKey = { id: record.id, scopes: record.scopes };
      // Last-used touch must never fail the request it measures. Runs
      // inside the key's org context so RLS permits the update.
      withOrgContext(record.organizationId, record.userId, (tx) =>
        tx.apiKey.update({ where: { id: record.id }, data: { lastUsedAt: new Date() } }),
      ).catch(() => {});
      return next();
    } catch {
      return res.status(401).json({ message: 'Invalid API key' });
    }
  };
}

module.exports = { authenticateRequest };
