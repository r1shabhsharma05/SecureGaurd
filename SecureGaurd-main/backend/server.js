const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const dotenv = require('dotenv');
const cookieParser = require('cookie-parser');

dotenv.config();

const { validateEnv } = require('./config/env');

// Fail fast on missing secrets/config — never run half-configured.
// NOTE: this MUST run before the route requires below. routes/integration.js
// -> utils/cryptoUtils.js reads process.env.JWT_SECRET at require time, so a
// missing JWT_SECRET would otherwise crash with a cryptic TypeError before
// this clear error ever fires.
validateEnv();

// Day 9 — Sentry error tracking (env-gated, inert without SENTRY_DSN).
const { initSentry, sentryErrorHandler } = require('./utils/sentry');
initSentry();

const authRoutes = require('./routes/auth');
const repoRoutes = require('./routes/repos');
const scanRoutes = require('./routes/scans');
const vulnRoutes = require('./routes/vulnerabilities');
const integrationRoutes = require('./routes/integration');
const aiRoutes = require('./routes/ai');
const classifierRoutes = require('./routes/classifier');
const mlRoutes = require('./routes/ml');
const complianceRoutes = require('./routes/compliance');
const orgRoutes = require('./routes/organizations');
const invitationRoutes = require('./routes/invitations');
const billingWebhookRoutes = require('./routes/billingWebhook');
const billingRoutes = require('./routes/billing');
const sbomRoutes = require('./routes/sboms');
const apiKeyRoutes = require('./routes/apiKeys');
const alertRoutes = require('./routes/alerts');
const ciRoutes = require('./routes/ci');
const customRulesRoutes = require('./routes/customRules');
const publicRoutes = require('./routes/public');
const prisma = require('./prismaClient');
const { isAllowedOrigin } = require('./config/cors');

const app = express();
// Trust-proxy hop count is env-configurable: the hosted Vercel -> Render
// path appends X-Forwarded-For twice, so it needs TRUST_PROXY_HOPS=2;
// the on-prem nginx path is a single hop (default 1). Undercounting
// collapses req.ip to a shared edge IP and every per-IP rate limiter
// shares one bucket.
const trustProxyHops = Number.parseInt(process.env.TRUST_PROXY_HOPS || '1', 10);
app.set('trust proxy', Number.isNaN(trustProxyHops) ? 1 : trustProxyHops);
// Security headers (F12). Helmet defaults are safe alongside CORS for a
// JSON API; crossOriginResourcePolicy is relaxed to "cross-origin" so the
// separately-hosted frontend can consume API responses (incl. generated
// reports) without CORP blocking — CORS above remains the access gate.
// CSP (SEC-19, Day 6): this API serves no HTML at all, so the policy is
// default-deny — nothing may load, frame, or base itself on an API
// response. The SPA's own (different, wider) CSP lives in vercel.json,
// which is what browsers actually enforce on the frontend origin.
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  contentSecurityPolicy: {
    // useDefaults: false — helmet otherwise merges its defaults in
    // (script-src 'self', style-src 'unsafe-inline', …); this API serves
    // no HTML, so the policy is exactly these three directives.
    useDefaults: false,
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'none'"],
    },
  },
}));
app.use(cors({
  origin: (origin, callback) => {
    if (isAllowedOrigin(origin)) {
      callback(null, true);
    } else {
      // Deny WITHOUT an error: throwing here (the old code called
      // callback(new Error('Blocked by CORS policy...'))) turned every
      // disallowed-origin request into a 500 "Server error" — which is
      // what every Preview deployment saw before the Preview pattern in
      // config/cors.js existed. The browser still blocks the response
      // without CORS headers, so the denial stands; it just no longer
      // masquerades as a server crash.
      callback(null, false);
    }
  },
  credentials: true
}));

// Mount Webhook route BEFORE express.json parser so raw signature verification works
app.use('/api/billing/webhook', billingWebhookRoutes);

app.use(express.json({
  limit: '1mb',
  // Keep the exact request bytes so webhook handlers can verify HMAC
  // signatures over the raw body (re-serialized JSON does not match).
  verify: (req, res, buf) => { req.rawBody = buf; },
}));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(cookieParser());

app.get('/health', async (req, res) => {
  // The keepalive workflow pings this every 10 min. Exercising the pool
  // here keeps a DB connection warm, so the first real page load after
  // idle doesn't pay a cross-region TLS+auth handshake (the DB is a
  // region away from this server). Always 200: a DB blip must not fail
  // Render's health check and restart the service — the db field
  // reports the state instead.
  let db = 'down';
  try {
    await prisma.$queryRaw`SELECT 1`;
    db = 'up';
  } catch { /* reported in the body, never fatal */ }
  res.json({ status: 'ok', db });
});

// Day 9 — forced Sentry test error. Exists ONLY when SENTRY_TEST_ROUTE is
// explicitly 'enabled' (never by default in production): hit it once after
// setting SENTRY_DSN, confirm the error in the Sentry dashboard, then
// remove the env var. The global error handler below captures it.
if (process.env.SENTRY_TEST_ROUTE === 'enabled') {
  app.get('/api/_test-error', (req, res, next) => {
    next(new Error('SecureGuard Sentry test error — ignore'));
  });
}

// Routes
app.use('/api/auth', authRoutes);
app.use('/api/repos', repoRoutes);
app.use('/api/scans', scanRoutes);
app.use('/api/vulnerabilities', vulnRoutes);
app.use('/api/integration', integrationRoutes);
app.use('/api/ai', aiRoutes);
app.use('/api/classifier', classifierRoutes);
app.use('/api/v2/ml', mlRoutes);
app.use('/api/compliance', complianceRoutes);
app.use('/api/organizations', orgRoutes);
app.use('/api/invitations', invitationRoutes);
app.use('/api/billing', billingRoutes);
app.use('/api/sboms', sbomRoutes);
app.use('/api/api-keys', apiKeyRoutes);
app.use('/api/alerts', alertRoutes);
app.use('/api/ci', ciRoutes);
app.use('/api/custom-rules', customRulesRoutes);
app.use('/api', publicRoutes);

// Day 9 — global error handler (last): captures to Sentry when configured
// and answers with a generic 500. Stack traces never reach clients.
app.use(sentryErrorHandler);

// Test PostgreSQL connection
prisma.$connect()
  .then(() => console.log('PostgreSQL database successfully connected via Prisma'))
  .catch((err) => console.error('Database connection error:', err));

const PORT = process.env.PORT || 5000;

if (require.main === module) {
  const server = app.listen(PORT, '0.0.0.0', () => console.log(`Server running on port ${PORT}`));
  // Scan worker runs in-process (single Render service): BullMQ when
  // REDIS_URL is set, in-process FIFO otherwise. Never blocks boot — a
  // worker failure is logged, the API still serves.
  const { startWorker, closeQueue } = require('./queues/scanQueue');
  const { closeRedis } = require('./utils/redis');
  const { closePool } = require('./workers/scanThreadPool');
  startWorker()
    .then(({ mode }) => console.log(`Scan worker started (mode: ${mode})`))
    .catch((err) => console.error('Scan worker failed to start (scans will fail to queue):', err.message));
  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log('Shutting down: draining scan worker…');
    try { await closeQueue(); } catch { /* already closed */ }
    try { await closePool(); } catch { /* already closed */ }
    try { await closeRedis(); } catch { /* already closed */ }
    try { await prisma.$disconnect(); } catch { /* already closed */ }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = app;
