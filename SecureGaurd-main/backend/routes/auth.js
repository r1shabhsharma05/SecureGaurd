const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const prisma = require('../prismaClient');
const authMiddleware = require('../middleware/auth');
const { sendMail, isMailConfigured } = require('../utils/mailer');
const { requireTurnstile } = require('../utils/turnstile');
const { z, zPassword, validateBody, registerSchema, loginSchema, emailOnlySchema, resetPasswordSchema, deleteAccountSchema, patchMeSchema } = require('../utils/validation');
const { planAccountDeletion } = require('../utils/accountDeletion');
const { cancelOrgProviderSubscription } = require('./organizations');
// SEC-31: the account-deletion path touches RLS tables only (memberships,
// subscriptions, org assets, audit rows). The pre-transaction lookups run
// under withUserContext (own memberships) / withOrgContext per org
// (Subscription); inside the $transaction, setOrgContext is re-set per
// org-section before that org's statements (SET LOCAL can be re-set
// mid-transaction). All other handlers in this file touch User only
// (no RLS) and are untouched.
const { withUserContext, withOrgContext, setOrgContext } = require('../utils/rlsContext');
const { logAuthEvent } = require('../middleware/rbac');
const {
  providerConfig,
  isProviderConfigured,
  configuredProviders,
  callbackUrl,
  buildAuthorizeUrl,
  pkcePair,
  signState,
  verifyState,
  exchangeCode,
  fetchProfile,
  normalizeProfile,
} = require('../utils/oauth');

const rateLimit = require('express-rate-limit');

const ACCESS_EXPIRY  = '15m';   // short-lived access token
const REFRESH_EXPIRY = '7d';    // long-lived refresh token

// Rate Limiters
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  message: { message: 'Too many authentication attempts, please try again after 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const resetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 5,
  message: { message: 'Too many password reset attempts, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Day 9 — account deletion is destructive and session-bound: 3 attempts/hour
// is plenty for a real user and stops session-replay deletion probing.
const accountDeleteLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 3,
  message: { message: 'Too many account deletion attempts, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// SEC-17 — session endpoints had no limiter. /refresh and /me are called
// far more often than login (every tab restore, every 401 retry), so the
// caps are generous: they stop hammering, not normal use.
const refreshLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: { message: 'Too many session refresh attempts, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const meLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  message: { message: 'Too many session checks, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// SEC-09 — resending a verification email is a token-minting endpoint:
// 5/hour, same budget as password reset.
const verifyLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  message: { message: 'Too many verification email requests, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// SEC-09 — grandfathering rule (no migration, no lockout): an account is
// "verification pending" only when it has an outstanding verification
// token. Accounts created before this gate shipped have
// emailVerifyToken = NULL (register only sets it at creation; verifying
// nulls it), so they pass the gate untouched. Accounts created after the
// gate get a token at register and are gated until they verify. A legacy
// account that asks for a resend gets a token and is gated from then on —
// it opted into verification.
function isVerificationPending(user) {
  return !user.isEmailVerified && user.emailVerifyToken != null;
}

function verificationError() {
  return { status: 403, code: 'email_not_verified', message: 'Please verify your email address before signing in. Check your inbox for the verification link, or request a new one.' };
}

// ── Helpers ──────────────────────────────────────────────────────────────────
function generateAccessToken(userId) {
  return jwt.sign({ id: userId }, process.env.JWT_SECRET, { expiresIn: ACCESS_EXPIRY });
}

function generateRefreshToken(userId) {
  return jwt.sign({ id: userId, jti: crypto.randomUUID() }, process.env.JWT_REFRESH_SECRET, { expiresIn: REFRESH_EXPIRY });
}

// One-way hash for bearer tokens stored at rest (password-reset and
// email-verification tokens). The raw token is emailed to the user; only
// its SHA-256 hash is stored, and lookups hash the presented token.
function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// Day 5 — email addresses are case-insensitive in practice and users
// paste them with stray spaces, but Postgres `=` on text is exact, so
// `Rishabh@Example.com` at register and `rishabh@example.com` at login
// were two different accounts (or a failed login). Storage and lookups
// use the trimmed lowercase form. The fallback is a case-insensitive
// match, so accounts created before this change (stored mixed-case) keep
// working whatever case the user types now.
function normalizeEmail(email) {
  return typeof email === 'string' ? email.trim().toLowerCase() : email;
}

async function findUserByEmail(email) {
  const normalized = normalizeEmail(email);
  return (await prisma.user.findUnique({ where: { email: normalized } }))
      || (await prisma.user.findFirst({ where: { email: { equals: normalized, mode: 'insensitive' } } }));
}

function setRefreshCookie(res, token) {
  res.cookie('sg_refresh', token, {
    httpOnly: true,
    // Cross-origin: frontend (Vercel) and backend (Render) are different sites,
    // so the cookie must be SameSite=None (Lax is never sent on cross-site fetch).
    // SameSite=None requires Secure; localhost counts as a secure context.
    secure: true,
    sameSite: 'none',
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days in ms
    path: '/api/auth',
  });
}

function frontendBaseUrl() {
  return (process.env.FRONTEND_URL || 'http://localhost:5173').replace(/\/$/, '');
}

function clearRefreshCookie(res) {
  // Attributes must match the cookie being cleared, otherwise the browser keeps it.
  res.clearCookie('sg_refresh', { path: '/api/auth', sameSite: 'none', secure: true });
}

// ── POST /api/auth/register ───────────────────────────────────────────────────
// Day 9: Turnstile captcha guard (env-gated — see utils/turnstile.js).
// Day 6: validateBody(registerSchema) enforces the shape at the trust
// boundary (all fields present, valid email, password 8–128) — the inline
// presence/length guards it replaces are removed, not duplicated.
router.post('/register', authLimiter, requireTurnstile(), validateBody(registerSchema), async (req, res) => {
  const { firstName, lastName, email, password } = req.body;

  // Day 5 — store the canonical address; see normalizeEmail above.
  const cleanEmail = normalizeEmail(email);

  try {
    const existing = await findUserByEmail(email);
    if (existing) return res.status(400).json({ message: 'User already exists' });

    // SEC-09 — verification is a real gate now, so registration without a
    // working mailer would mint an account nobody can ever verify (a
    // lockout, not a signup). Fail honestly BEFORE creating the account,
    // the same precedent as forgot-password's 503. Deploy precondition:
    // BREVO_API_KEY (or SMTP_HOST) must be set on the backend host.
    if (!isMailConfigured()) {
      return res.status(503).json({ message: 'Email verification is not configured on the server, so a new account cannot be verified. Please contact support.' });
    }

    const hashedPassword = await bcrypt.hash(password, 12);
    const emailVerifyToken = crypto.randomBytes(32).toString('hex');
    // Store only the SHA-256 hash of the verification token (a DB read
    // must not yield a usable token) with a 24 h expiry. Requires the
    // User.emailVerifyTokenExpiresAt column (schema worker owns it).
    const emailVerifyExpiry = new Date(Date.now() + 24 * 60 * 60 * 1000);

    const newUser = await prisma.user.create({
      data: { firstName, lastName, email: cleanEmail, password: hashedPassword, emailVerifyToken: hashToken(emailVerifyToken), emailVerifyTokenExpiresAt: emailVerifyExpiry },
    });

    // SEC-09 — no session until the email is verified. The verification
    // link lands on the frontend page, which POSTs the token back.
    const verifyUrl = `${frontendBaseUrl()}/verify-email?token=${emailVerifyToken}`;
    try {
      await sendMail({
        to: cleanEmail,
        subject: 'Verify your SecureGuard email',
        text: `Welcome to SecureGuard. Verify your email address: ${verifyUrl}`,
        html: `<p>Welcome to SecureGuard.</p><p><a href="${verifyUrl}">Verify your email address</a></p>`,
      });
    } catch (mailErr) {
      console.error('Failed to send verification email:', mailErr);
      // No orphaned unverifiable account: the signup did not complete.
      try { await prisma.user.delete({ where: { id: newUser.id } }); } catch { /* already gone */ }
      return res.status(503).json({ message: 'Verification email could not be delivered. Please try again later.' });
    }

    res.status(201).json({
      message: 'Account created. Please verify your email address before signing in.',
      email: newUser.email,
      requiresVerification: true,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ── GET|POST /api/auth/verify-email ───────────────────────────────────────────
// Consumes the token generated at register. Only the SHA-256 hash of the
// token is stored (User.emailVerifyToken), with a 24 h expiry
// (User.emailVerifyTokenExpiresAt — schema worker owns the column); the
// presented token is hashed before lookup and the token is single-use.
async function verifyEmailHandler(req, res) {
  const token = req.query?.token || req.body?.token;
  if (!token) return res.status(400).json({ message: 'Verification token is required' });

  try {
    const user = await prisma.user.findFirst({
      where: {
        emailVerifyToken: hashToken(token),
        emailVerifyTokenExpiresAt: { gt: new Date() },
      },
    });
    if (!user) return res.status(400).json({ message: 'Invalid or expired verification token' });

    await prisma.user.update({
      where: { id: user.id },
      data: { isEmailVerified: true, emailVerifyToken: null, emailVerifyTokenExpiresAt: null },
    });

    res.json({ message: 'Email verified successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
}
router.get('/verify-email', verifyEmailHandler);
router.post('/verify-email', verifyEmailHandler);

// ── POST /api/auth/resend-verification ───────────────────────────────────────
// Rotates the verification token (24 h expiry) and re-sends the email.
// Anti-enumeration: unknown emails and already-verified accounts get the
// same generic 200 as a real resend. Mail-unconfigured is an honest 503,
// same precedent as forgot-password.
// Day 6: validateBody(emailOnlySchema) replaces the inline presence
// check; the anti-enumeration 200 below is unchanged.
router.post('/resend-verification', verifyLimiter, validateBody(emailOnlySchema), async (req, res) => {
  const { email } = req.body || {};

  try {
    const user = await findUserByEmail(email);
    if (user && !user.isEmailVerified) {
      if (!isMailConfigured()) {
        return res.status(503).json({ message: 'Verification email is not configured on the server, so a verification link cannot be sent. Please contact support.' });
      }
      const emailVerifyToken = crypto.randomBytes(32).toString('hex');
      await prisma.user.update({
        where: { id: user.id },
        data: { emailVerifyToken: hashToken(emailVerifyToken), emailVerifyTokenExpiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000) },
      });
      const verifyUrl = `${frontendBaseUrl()}/verify-email?token=${emailVerifyToken}`;
      try {
        await sendMail({
          to: user.email,
          subject: 'Verify your SecureGuard email',
          text: `Verify your SecureGuard email address: ${verifyUrl}`,
          html: `<p><a href="${verifyUrl}">Verify your email address</a></p>`,
        });
      } catch (mailErr) {
        console.error('Failed to send verification email:', mailErr);
        return res.status(503).json({ message: 'Verification email could not be delivered. Please try again later.' });
      }
    }
    res.json({ message: 'If that email belongs to an unverified account, a verification link has been sent.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ── POST /api/auth/login ──────────────────────────────────────────────────────
// Day 6: validateBody(loginSchema) replaces the inline presence check.
// The password is a non-empty string here, not zPassword — a short
// password must still answer "Invalid credentials", not a length error.
router.post('/login', authLimiter, validateBody(loginSchema), async (req, res) => {
  const { email, password } = req.body;

  try {
    const user = await findUserByEmail(email);
    if (!user) return res.status(400).json({ message: 'Invalid credentials' });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      await logAuthEvent(user.id, 'USER_LOGIN_FAILED', { method: 'password' });
      return res.status(400).json({ message: 'Invalid credentials' });
    }

    // SEC-09 — unverified accounts (created after the gate shipped) get
    // no session. Legacy accounts without a pending token are grandfathered
    // — see isVerificationPending. The `code` lets the frontend offer a
    // resend instead of a dead end.
    if (isVerificationPending(user)) {
      const err = verificationError();
      return res.status(err.status).json({ code: err.code, message: err.message, email: user.email });
    }

    const accessToken  = generateAccessToken(user.id);
    const refreshToken = generateRefreshToken(user.id);

    // Rotate: store new hashed refresh token
    const hashedRefresh = await bcrypt.hash(refreshToken, 10);
    await prisma.user.update({ where: { id: user.id }, data: { refreshToken: hashedRefresh } });

    setRefreshCookie(res, refreshToken);
    await logAuthEvent(user.id, 'USER_LOGIN', { method: 'password' });

    res.json({
      accessToken,
      user: { id: user.id, firstName: user.firstName, lastName: user.lastName, email: user.email, isEmailVerified: user.isEmailVerified, onboardingCompleted: !!user.onboardingCompleted },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ── POST /api/auth/refresh ────────────────────────────────────────────────────
// Rotating refresh with a 60 s grace window for the superseded token.
// Race safety: the rotation is an atomic compare-and-swap on the verified
// hash — a concurrent request that loses the race re-reads the row and is
// honored via the grace window instead of being logged out. A token presented
// outside its grace window (unknown or replayed) invalidates the session:
// that is token-reuse detection, and the session is killed.
const REFRESH_GRACE_MS = 60 * 1000;

function publicUser(user) {
  return {
    id: user.id,
    firstName: user.firstName,
    lastName: user.lastName,
    email: user.email,
    isEmailVerified: user.isEmailVerified,
    onboardingCompleted: !!user.onboardingCompleted,
  };
}

// Atomically rotate the refresh token: succeeds only if the stored current
// hash still equals the one we verified. Returns the new access token, or
// null when another request rotated first (caller re-reads and retries).
async function rotateRefreshToken(userId, verifiedCurrentHash, res) {
  const newRefreshToken = generateRefreshToken(userId);
  const hashedRefresh = await bcrypt.hash(newRefreshToken, 10);
  const result = await prisma.user.updateMany({
    where: { id: userId, refreshToken: verifiedCurrentHash },
    data: {
      previousRefreshToken: verifiedCurrentHash,
      refreshGraceExpiresAt: new Date(Date.now() + REFRESH_GRACE_MS),
      refreshToken: hashedRefresh,
    },
  });
  if (result.count === 0) return null;
  setRefreshCookie(res, newRefreshToken);
  return generateAccessToken(userId);
}

router.post('/refresh', refreshLimiter, async (req, res) => {
  const token = req.cookies?.sg_refresh;
  if (!token) return res.status(401).json({ message: 'No refresh token' });

  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_REFRESH_SECRET);
  } catch {
    clearRefreshCookie(res);
    return res.status(401).json({ message: 'Session expired, please login again' });
  }

  for (let attempt = 0; attempt < 2; attempt++) {
    const user = await prisma.user.findUnique({ where: { id: decoded.id } });

    if (!user || !user.refreshToken) {
      clearRefreshCookie(res);
      return res.status(401).json({ message: 'Session expired, please login again' });
    }

    // SEC-09 — a pending-verification account must not keep a session
    // alive through refresh (no tokens are issued to it anymore, but a
    // pre-gate session must not survive the gate either).
    if (isVerificationPending(user)) {
      clearRefreshCookie(res);
      return res.status(401).json({ code: 'email_not_verified', message: 'Please verify your email address before signing in.' });
    }

    // Path 1: token matches the current hash → rotate.
    if (await bcrypt.compare(token, user.refreshToken)) {
      const accessToken = await rotateRefreshToken(user.id, user.refreshToken, res);
      if (accessToken) {
        return res.json({ accessToken, user: publicUser(user) });
      }
      continue; // lost the atomic race — re-read; the grace path below catches it
    }

    // Path 2: superseded token presented inside its grace window → honor once, rotate again.
    if (
      user.previousRefreshToken &&
      user.refreshGraceExpiresAt &&
      user.refreshGraceExpiresAt > new Date() &&
      (await bcrypt.compare(token, user.previousRefreshToken))
    ) {
      const accessToken = await rotateRefreshToken(user.id, user.refreshToken, res);
      if (accessToken) {
        return res.json({ accessToken, user: publicUser(user) });
      }
      continue;
    }

    break;
  }

  // Reuse outside the grace window (or a token that was never issued):
  // possible theft — kill the session server-side and drop the cookie.
  try {
    await prisma.user.update({
      where: { id: decoded.id },
      data: { refreshToken: null, previousRefreshToken: null, refreshGraceExpiresAt: null },
    });
  } catch { /* user row may already be gone */ }
  clearRefreshCookie(res);
  return res.status(401).json({ message: 'Session expired, please login again' });
});

// ── POST /api/auth/logout ─────────────────────────────────────────────────────
router.post('/logout', async (req, res) => {
  const token = req.cookies?.sg_refresh;
  if (token) {
    try {
      const decoded = jwt.verify(token, process.env.JWT_REFRESH_SECRET);
      // Invalidate stored refresh token and any in-grace superseded token
      await prisma.user.update({ where: { id: decoded.id }, data: { refreshToken: null, previousRefreshToken: null, refreshGraceExpiresAt: null } });
      await logAuthEvent(decoded.id, 'USER_LOGOUT', {});
    } catch { /* already expired */ }
  }
  clearRefreshCookie(res);
  res.json({ message: 'Logged out successfully' });
});

// ── POST /api/auth/forgot-password ───────────────────────────────────────────
// Day 9: Turnstile captcha guard (env-gated — see utils/turnstile.js).
// Day 6: validateBody(emailOnlySchema) replaces the inline presence check.
router.post('/forgot-password', resetLimiter, requireTurnstile(), validateBody(emailOnlySchema), async (req, res) => {
  const { email } = req.body;

  try {
    const user = await findUserByEmail(email);

    if (user) {
      const resetToken  = crypto.randomBytes(32).toString('hex');
      const resetExpiry = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

      // Store only the SHA-256 hash of the reset token; the raw token is
      // emailed to the user and is single-use with a 1-hour expiry.
      await prisma.user.update({
        where: { id: user.id },
        data: { passwordResetToken: hashToken(resetToken), passwordResetExpiry: resetExpiry },
      });

      // Honest failure instead of a false "link sent" claim: mail delivery
      // being unconfigured is a server-config fact, not user data.
      if (!isMailConfigured()) {
        return res.status(503).json({ message: 'Password reset email is not configured on the server, so a reset link cannot be sent. Please contact support.' });
      }

      const resetUrl = `${frontendBaseUrl()}/reset-password?token=${resetToken}`;
      try {
        await sendMail({
          to: user.email,
          subject: 'Reset your SecureGuard password',
          text: `Reset your SecureGuard password (link expires in 1 hour): ${resetUrl}\nOr enter this token in the app: ${resetToken}`,
          html: `<p>Reset your SecureGuard password (link expires in 1 hour):</p><p><a href="${resetUrl}">Reset password</a></p>`,
        });
      } catch (mailErr) {
        console.error('Failed to send password reset email:', mailErr);
        return res.status(503).json({ message: 'Password reset email could not be delivered. Please try again later.' });
      }
    } else if (!isMailConfigured()) {
      // Same honest config response for unknown emails (no enumeration gain).
      return res.status(503).json({ message: 'Password reset email is not configured on the server, so a reset link cannot be sent. Please contact support.' });
    }

    // Always return 200 to prevent email enumeration (mail-configured path)
    res.json({
      message: 'If that email exists, a password reset link has been sent to your email.'
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ── POST /api/auth/reset-password ────────────────────────────────────────────
// Day 9: rate-limited like forgot-password — the token endpoint had no
// limiter, so a stolen token could be brute-forced without friction.
// Day 6: validateBody(resetPasswordSchema) replaces the inline
// presence/length checks (token required, new password 8–128).
router.post('/reset-password', resetLimiter, validateBody(resetPasswordSchema), async (req, res) => {
  const { token, newPassword } = req.body;

  try {
    const user = await prisma.user.findFirst({
      where: {
        passwordResetToken: hashToken(token),
        passwordResetExpiry: { gt: new Date() }, // not expired
      },
    });

    if (!user) return res.status(400).json({ message: 'Invalid or expired reset token' });

    const hashedPassword = await bcrypt.hash(newPassword, 12);

    await prisma.user.update({
      where: { id: user.id },
      data: {
        password: hashedPassword,
        passwordResetToken: null,
        passwordResetExpiry: null,
        refreshToken: null, // invalidate all existing sessions
        previousRefreshToken: null,
        refreshGraceExpiresAt: null,
      },
    });

    await logAuthEvent(user.id, 'PASSWORD_RESET', {});
    clearRefreshCookie(res);
    res.json({ message: 'Password reset successfully. Please login with your new password.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ── POST /api/auth/change-password ──────────────────────────────────────────
// Signed-in password change (SEC-38: Dashboard Settings promised it in
// copy but no endpoint or UI existed). Requires the current password — a
// stolen session token alone must not change it — and clears all sessions
// afterwards, same as reset-password. Validated with Unit C's shared lib;
// currentPassword is a plain non-empty string (not zPassword: legacy
// passwords were created without a length cap, and a cap here would lock
// out a user whose existing password exceeds it).
const changePasswordSchema = z.object({
  currentPassword: z.string().min(1, 'Current password is required.'),
  newPassword: zPassword,
});
router.post('/change-password', authLimiter, authMiddleware, validateBody(changePasswordSchema), async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (newPassword === currentPassword) return res.status(400).json({ message: 'New password must be different from the current password' });

  try {
    const user = await prisma.user.findUnique({ where: { id: req.userId } });
    if (!user) return res.status(404).json({ message: 'Account not found' });
    if (!(await bcrypt.compare(currentPassword, user.password))) {
      return res.status(401).json({ message: 'Current password is incorrect' });
    }
    await prisma.user.update({
      where: { id: user.id },
      data: {
        password: await bcrypt.hash(newPassword, 12),
        refreshToken: null,
        previousRefreshToken: null,
        refreshGraceExpiresAt: null,
      },
    });
    await logAuthEvent(user.id, 'PASSWORD_CHANGED', {});
    clearRefreshCookie(res);
    res.json({ message: 'Password changed successfully. Please sign in again with your new password.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ── GET /api/auth/me ──────────────────────────────────────────────────────────
// Used by frontend to restore session from refresh cookie on page load
router.get('/me', meLimiter, async (req, res) => {
  const token = req.cookies?.sg_refresh;
  if (!token) return res.status(401).json({ message: 'Not authenticated' });

  try {
    const decoded = jwt.verify(token, process.env.JWT_REFRESH_SECRET);
    const user = await prisma.user.findUnique({ where: { id: decoded.id } });
    if (!user || !user.refreshToken) return res.status(401).json({ message: 'Session expired' });

    // SEC-09 — same gate as /refresh: no session restore for a
    // pending-verification account.
    if (isVerificationPending(user)) return res.status(401).json({ code: 'email_not_verified', message: 'Please verify your email address before signing in.' });

    // Accept the current token, or a superseded token inside its rotation
    // grace window (a concurrent /refresh may have just rotated it).
    const currentValid = await bcrypt.compare(token, user.refreshToken);
    const graceValid =
      !currentValid &&
      !!user.previousRefreshToken &&
      !!user.refreshGraceExpiresAt &&
      user.refreshGraceExpiresAt > new Date() &&
      (await bcrypt.compare(token, user.previousRefreshToken));
    if (!currentValid && !graceValid) return res.status(401).json({ message: 'Invalid session' });

    // Read-only session restore: do NOT rotate the refresh token here.
    // Rotating on every /me call made concurrent restores (multiple tabs /
    // in-flight requests) invalidate each other and caused spurious
    // logouts. Rotation stays exclusive to POST /refresh.
    const newAccessToken = generateAccessToken(user.id);

    res.json({
      accessToken: newAccessToken,
      user: { id: user.id, firstName: user.firstName, lastName: user.lastName, email: user.email, isEmailVerified: user.isEmailVerified, onboardingCompleted: !!user.onboardingCompleted },
    });
  } catch {
    clearRefreshCookie(res);
    return res.status(401).json({ message: 'Session expired' });
  }
});

// ── PATCH /api/auth/me ───────────────────────────────────────────────────────
// Self-service profile-name correction (there was no way to fix a name
// typed wrong at signup short of a DB edit). Own account only; the email
// itself is never changed here. OAuth logins must not overwrite the
// corrected name — the callback only fills a name when the row has none.
router.patch('/me', authMiddleware, validateBody(patchMeSchema), async (req, res) => {
  const { firstName, lastName } = req.body || {};
  const clean = (v) => (typeof v === 'string' ? v.trim() : '');
  const first = clean(firstName);
  const last = clean(lastName);
  const NAME_RE = /^[A-Za-z][A-Za-z'’\- ]{0,49}$/;
  if ((firstName !== undefined && !NAME_RE.test(first)) || (lastName !== undefined && !NAME_RE.test(last))) {
    return res.status(400).json({ message: 'firstName and lastName must be 1-50 letters, spaces, hyphens or apostrophes' });
  }
  if (firstName === undefined && lastName === undefined) {
    return res.status(400).json({ message: 'nothing to update' });
  }
  try {
    const user = await prisma.user.update({
      where: { id: req.userId },
      data: { ...(firstName !== undefined ? { firstName: first } : {}), ...(lastName !== undefined ? { lastName: last } : {}) },
      select: { id: true, firstName: true, lastName: true, email: true, isEmailVerified: true, onboardingCompleted: true },
    });
    res.json({ user: { ...user, onboardingCompleted: !!user.onboardingCompleted } });
  } catch {
    res.status(500).json({ message: 'Server error' });
  }
});

// ── SSO / OIDC (Day 10) ───────────────────────────────────────────────────────
// "Continue with Google / GitHub / GitLab": real authorization-code + PKCE
// flows (utils/oauth.js). A provider works only when its client id + secret
// are set; otherwise /providers omits it (no button) and /:provider answers
// 501 (never a dead redirect). Account linking: a verified provider email
// matching an existing account links that account; a new email creates an
// account with an unusable random password hash (password login can never
// guess it; forgot-password still works). SAML is NOT implemented: see
// docs/OAUTH_SSO.md — the config surface deliberately 501s rather than
// pretending a SAML login exists.
const oauthCallbackLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 30,
  message: { message: 'Too many sign-in attempts, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

function oauthStateCookieOptions() {
  return { httpOnly: true, secure: true, sameSite: 'none', maxAge: 10 * 60 * 1000, path: '/api/auth' };
}
function clearOauthCookies(res) {
  res.clearCookie('sg_oauth_state', { path: '/api/auth', sameSite: 'none', secure: true });
  res.clearCookie('sg_oauth_pkce', { path: '/api/auth', sameSite: 'none', secure: true });
}

// GET /api/auth/oauth/providers — public list of configured providers.
router.get('/oauth/providers', async (req, res) => {
  res.json({ providers: configuredProviders() });
});

// GET /api/auth/oauth/:provider — start the provider flow (302 redirect).
router.get('/oauth/:provider', async (req, res) => {
  const cfg = providerConfig(req.params.provider);
  if (!cfg) return res.status(404).json({ message: 'Unknown sign-in provider' });
  if (!isProviderConfigured(req.params.provider)) {
    return res.status(501).json({
      message: `${cfg.label} sign-in is not configured on the server.`,
      provider: req.params.provider,
      configured: false,
    });
  }
  const state = signState(crypto.randomBytes(16).toString('hex'), process.env.JWT_SECRET);
  const { verifier, challenge } = pkcePair();
  res.cookie('sg_oauth_state', state, oauthStateCookieOptions());
  res.cookie('sg_oauth_pkce', verifier, oauthStateCookieOptions());
  const redirectUri = callbackUrl(req, req.params.provider);
  res.redirect(buildAuthorizeUrl(req.params.provider, {
    clientId: process.env[cfg.envId],
    redirectUri,
    state,
    codeChallenge: challenge,
  }));
});

// GET /api/auth/oauth/:provider/callback — provider redirects here with a
// code. On success the refresh cookie is set and the browser lands on the
// frontend /oauth/callback page, which restores the session via /refresh.
// On any failure the browser lands on /login with ?oauth_error=<code>;
// provider error details are logged, never shown (no account enumeration).
router.get('/oauth/:provider/callback', oauthCallbackLimiter, async (req, res) => {
  const provider = req.params.provider;
  const cfg = providerConfig(provider);
  const fail = (code) => {
    clearOauthCookies(res);
    return res.redirect(`${frontendBaseUrl()}/login?oauth_error=${code}`);
  };
  if (!cfg || !isProviderConfigured(provider)) return fail('provider_not_configured');
  if (req.query.error) {
    console.error(`OAuth ${provider} returned error: ${req.query.error}`);
    return fail('provider_error');
  }
  const { code, state } = req.query;
  const stateCookie = req.cookies?.sg_oauth_state;
  if (!code || !state || !stateCookie || state !== stateCookie || !verifyState(state, process.env.JWT_SECRET)) {
    return fail('invalid_state');
  }
  try {
    const redirectUri = callbackUrl(req, provider);
    const accessToken = await exchangeCode(provider, {
      clientId: process.env[cfg.envId],
      clientSecret: process.env[cfg.envSecret],
      redirectUri,
      code,
      codeVerifier: req.cookies?.sg_oauth_pkce,
    });
    const { profile, emails } = await fetchProfile(provider, accessToken);
    const normalized = normalizeProfile(provider, profile, emails);
    if (!normalized.email || !normalized.emailVerified) return fail('email_not_verified');

    const idField = cfg.idField;
    let user = await prisma.user.findFirst({ where: { [idField]: normalized.providerId } });
    if (!user) {
      // Day 5 — provider emails go through the same canonical form as
      // password accounts, so an OAuth login never strands or duplicates
      // a mixed-case address.
      const oauthEmail = normalizeEmail(normalized.email);
      const byEmail = await prisma.user.findUnique({ where: { email: oauthEmail } });
      if (byEmail && byEmail[idField] && byEmail[idField] !== normalized.providerId) {
        return fail('account_link_conflict');
      }
      if (byEmail) {
        user = await prisma.user.update({
          where: { id: byEmail.id },
          data: { [idField]: normalized.providerId, isEmailVerified: true },
        });
      } else {
        // Unusable password: a random secret only the server ever hashed.
        const unusable = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 12);
        user = await prisma.user.create({
          data: {
            firstName: normalized.firstName,
            lastName: normalized.lastName,
            email: oauthEmail,
            password: unusable,
            isEmailVerified: true,
            onboardingCompleted: false,
            [idField]: normalized.providerId,
          },
        });
      }
    }

    const refreshToken = generateRefreshToken(user.id);
    const hashedRefresh = await bcrypt.hash(refreshToken, 10);
    await prisma.user.update({ where: { id: user.id }, data: { refreshToken: hashedRefresh } });
    setRefreshCookie(res, refreshToken);
    await logAuthEvent(user.id, 'USER_LOGIN', { method: `oauth:${provider}` });
    clearOauthCookies(res);
    return res.redirect(`${frontendBaseUrl()}/oauth/callback`);
  } catch (err) {
    console.error(`OAuth ${provider} callback failed:`, err.message);
    return fail('failed');
  }
});

// ── POST /api/auth/complete-onboarding ────────────────────────────────────────
router.post('/complete-onboarding', authMiddleware, async (req, res) => {
  try {
    const user = await prisma.user.update({
      where: { id: req.userId },
      data: { onboardingCompleted: true }
    });
    res.json({
      message: 'Onboarding completed successfully',
      user: {
        id: user.id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        isEmailVerified: user.isEmailVerified,
        onboardingCompleted: true
      }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error completing onboarding' });
  }
});

// ── DELETE /api/auth/account — Delete my account (Day 9) ─────────────────────
// Real deletion, not deactivation. Requires the current password (a stolen
// session token alone must not delete an account) plus the typed
// confirmation "DELETE". Organization handoff follows the planner in
// utils/accountDeletion.js: sole-owner orgs with other members transfer
// to the oldest Admin/member (and the departing user's org-owned repos,
// scans and reports are reassigned to the successor so the transfer does
// not gut the org); sole-member orgs are deleted with the account;
// every other membership is removed only after the departing user's
// org assets are reassigned to a remaining OWNER/ADMIN (the same handoff
// as transfers), so leaving never destroys a surviving org's assets.
// Personal data cascades via
// Prisma (repos, scans, compliance reports, memberships); invitations
// the user sent keep their rows with a null inviter; audit rows keep
// theirs with a null actor.
router.delete('/account', accountDeleteLimiter, authMiddleware, validateBody(deleteAccountSchema), async (req, res) => {
  // Day 6: validateBody(deleteAccountSchema) already proved the password
  // is present and confirmation is the literal 'DELETE'.
  const { password } = req.body || {};

  try {
    // User row itself has no RLS, but the included memberships do: run
    // under user-only context so the caller's OWN memberships are visible.
    const user = await withUserContext(req.userId, (tx) => tx.user.findUnique({
      where: { id: req.userId },
      include: {
        memberships: { include: { organization: { include: { memberships: true } } } },
      },
    }));
    if (!user) return res.status(404).json({ message: 'Account not found' });
    if (!(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ message: 'Password is incorrect' });
    }
    const memberships = user.memberships.map((m) => ({
      organizationId: m.organizationId,
      role: m.role,
      members: m.organization.memberships.map((x) => ({ userId: x.userId, role: x.role, createdAt: x.createdAt })),
    }));
    const plan = planAccountDeletion(req.userId, memberships);
    // Org-scoped assets reassigned on account deletion, per organization,
    // disclosed in the response (finding 1). CustomRule.createdById is a
    // plain nullable Int (no User relation), so it is reassigned the same
    // way instead of dangling at the deleted user id.
    const reassignedAssets = { repositories: 0, scans: 0, complianceReports: 0, customRules: 0 };
    const reassignedAssetsByOrganization = {};
    async function reassignOrgAssets(tx, organizationId, successorId) {
      const counts = {
        repositories: (await tx.repository.updateMany({ where: { organizationId, userId: req.userId }, data: { userId: successorId } })).count,
        scans: (await tx.scan.updateMany({ where: { organizationId, userId: req.userId }, data: { userId: successorId } })).count,
        complianceReports: (await tx.complianceReport.updateMany({ where: { organizationId, userId: req.userId }, data: { userId: successorId } })).count,
        customRules: (await tx.customRule.updateMany({ where: { organizationId, createdById: req.userId }, data: { createdById: successorId } })).count,
      };
      for (const [key, value] of Object.entries(counts)) reassignedAssets[key] += value;
      reassignedAssetsByOrganization[organizationId] = counts;
      return counts;
    }
    // Cancel-then-delete for sole-owned orgs slated for deletion: their
    // Subscription rows cascade-delete with the org, destroying the only
    // provider ids needed to cancel. Fail closed (502) so a live paid
    // subscription is never orphaned by account deletion.
    for (const orgId of plan.deletions) {
      // Subscription is an RLS table: a context-free read would return
      // null and silently skip the billing block. Per-org context.
      const sub = await withOrgContext(orgId, req.userId, (tx) => tx.subscription.findUnique({ where: { organizationId: orgId } }));
      const billingBlock = await cancelOrgProviderSubscription(sub);
      if (billingBlock) {
        return res.status(billingBlock.status).json({ message: billingBlock.message });
      }
    }
    await prisma.$transaction(async (tx) => {
      for (const t of plan.transfers) {
        // Context is per-org: re-set before each org's statements.
        await setOrgContext(tx, t.organizationId, req.userId);
        await tx.organizationMembership.update({
          where: { userId_organizationId: { userId: t.newOwnerId, organizationId: t.organizationId } },
          data: { role: 'OWNER' },
        });
        await reassignOrgAssets(tx, t.organizationId, t.newOwnerId);
      }
      for (const orgId of plan.leaves) {
        await setOrgContext(tx, orgId, req.userId);
        // Leaves used to only delete the membership, so the later
        // tx.user.delete cascade-destroyed every repository, scan and
        // compliance report the departing user created in a surviving
        // org. Reassign them first, exactly as on transfers, to a
        // remaining OWNER, else the oldest ADMIN, else the oldest
        // remaining member (a leave always has other members by
        // construction, so a successor exists).
        const remaining = await tx.organizationMembership.findMany({
          where: { organizationId: orgId, userId: { not: req.userId } },
          orderBy: [{ createdAt: 'asc' }, { userId: 'asc' }],
        });
        const successor = remaining.find((m) => m.role === 'OWNER')
          || remaining.find((m) => m.role === 'ADMIN')
          || remaining[0];
        if (successor) await reassignOrgAssets(tx, orgId, successor.userId);
        await tx.organizationMembership.delete({
          where: { userId_organizationId: { userId: req.userId, organizationId: orgId } },
        });
      }
      for (const orgId of plan.deletions) {
        await setOrgContext(tx, orgId, req.userId);
        await tx.organization.delete({ where: { id: orgId } });
      }
      // Audit INSIDE the transaction, before the user row is deleted:
      // createAuditLog uses the global prisma client and cannot run in
      // this transaction, so the rows are written via tx.auditLog.create
      // directly while actorId still references a live user. After the
      // delete commits, the SetNull relation nulls actorId and the rows
      // survive. (Writing them after the transaction, as before, meant
      // the insert referenced a deleted user and was silently swallowed.)
      for (const t of plan.transfers) {
        await setOrgContext(tx, t.organizationId, req.userId);
        await tx.auditLog.create({
          data: { organizationId: t.organizationId, actorId: req.userId, action: 'OWNERSHIP_TRANSFERRED', targetType: 'ORGANIZATION', targetId: String(t.organizationId), details: { reason: 'account_deletion', newOwnerId: t.newOwnerId } },
        });
      }
      for (const orgId of plan.leaves) {
        await setOrgContext(tx, orgId, req.userId);
        await tx.auditLog.create({
          data: { organizationId: orgId, actorId: req.userId, action: 'MEMBER_REMOVED', targetType: 'USER', targetId: String(req.userId), details: { reason: 'account_deletion' } },
        });
      }
      await tx.user.delete({ where: { id: req.userId } });
    });
    clearRefreshCookie(res);
    res.json({
      message: 'Account deleted.',
      transferredOrganizations: plan.transfers.map((t) => t.organizationId),
      deletedOrganizations: plan.deletions,
      leftOrganizations: plan.leaves,
      reassignedAssets,
      reassignedAssetsByOrganization,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

module.exports = router;



