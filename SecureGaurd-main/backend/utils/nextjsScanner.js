// Next.js / Node specialist rule pack (2026-12-22 owner decision:
// specialist positioning over generalist scanner). File-level rules —
// each needs whole-file context (auth presence, route shape) that the
// line-oriented RULES in securityScanner.js cannot see.
//
// Precision contract: every rule fires only on a provable pattern and
// has positive + negative tests (backend/tests/nextjsRules.test.js).
// Auth detection is name-based: a file that calls any common session /
// auth helper counts as guarded. That trades recall (custom-named
// guards are missed) for precision (guarded files never fire).

const AUTH_PATTERN = /\b(auth|getServerSession|getSession|requireAuth|requireUser|verifySession|verifyToken|currentUser|clerkClient|supabase\.auth|getUser|headers\(\)\.get\(['"]authorization|cookies\(\)\.get\(['"](?:session|token|auth))/i;

const MUTATION_PATTERN = /\b(prisma|db|supabase|mongoose|knex)\b[^;]*\.(create|update|delete|upsert|insert|remove|save)\b|\.(create|update|delete|upsert)\s*\(/;

function finding(rule, filePath, lineStart, codeSnippet) {
  return {
    ruleId: rule.id,
    cweId: rule.cweId,
    type: 'sast',
    severity: rule.severity,
    title: rule.title,
    description: rule.description,
    filePath,
    lineStart,
    lineEnd: lineStart,
    codeSnippet: codeSnippet.trim().slice(0, 300),
    status: 'open',
    // isNext: classifier was not trained on these; suggestion-only
    // handling in scanRunner must not let it judge them.
    mlFeatures: { framework: 'Next.js', isNext: true, ruleId: rule.id, cweId: rule.cweId },
  };
}

const NEXT_RULES = [
  {
    id: 'NEXT-001', cweId: 'CWE-798', severity: 'critical',
    title: 'Secret exposed via NEXT_PUBLIC_ env var',
    description: 'NEXT_PUBLIC_ variables are inlined into the browser bundle. A secret-named variable with this prefix ships its value to every visitor. Rename it without the prefix and read it only on the server.',
  },
  {
    id: 'NEXT-002', cweId: 'CWE-862', severity: 'high',
    title: 'Server Action without auth check',
    description: "This 'use server' file exports actions but never checks the caller's session. Server Actions are public POST endpoints; anyone can invoke them. Verify the session inside each action.",
  },
  {
    id: 'NEXT-003', cweId: 'CWE-862', severity: 'high',
    title: 'Mutating API route handler without auth check',
    description: 'This route handler accepts a mutating method and writes data, but never checks the caller session. Add an auth check before the mutation, or document why the endpoint is intentionally public.',
  },
  {
    id: 'NEXT-004', cweId: 'CWE-918', severity: 'medium',
    title: 'next/image remotePatterns allows any host',
    description: "remotePatterns hostname '**' lets anyone use your Next.js image optimizer as an open proxy for arbitrary hosts. List the exact hostnames you serve images from.",
  },
  {
    id: 'NEXT-005', cweId: 'CWE-95', severity: 'high',
    title: 'eval / new Function in server code',
    description: 'Dynamic code execution in server code turns any input reaching it into remote code execution. Replace eval/new Function with a parser or a lookup table.',
  },
  {
    id: 'NEXT-006', cweId: 'CWE-79', severity: 'high',
    title: 'dangerouslySetInnerHTML with non-literal value',
    description: 'dangerouslySetInnerHTML renders raw HTML. A non-literal value can carry user input straight into the DOM (XSS). Sanitize with a vetted sanitizer or render text instead.',
  },
];

const RULE_BY_ID = Object.fromEntries(NEXT_RULES.map((r) => [r.id, r]));

function lineOf(content, index) {
  return content.slice(0, index).split('\n').length;
}

function scanNextjsFile(content, relPath) {
  const findings = [];
  const normalized = relPath.replace(/\\/g, '/');
  const base = normalized.split('/').pop();
  const lines = content.split('\n');
  const hasAuth = AUTH_PATTERN.test(content);

  // NEXT-001: NEXT_PUBLIC_ + secret-like name. Publishable/anon keys are
  // designed to be public — excluded by name.
  lines.forEach((line, i) => {
    const m = line.match(/NEXT_PUBLIC_[A-Z0-9_]*(SECRET|PASSWORD|PRIVATE|TOKEN|API_KEY|ACCESS_KEY)[A-Z0-9_]*/);
    if (m && !/PUBLISHABLE|ANON/.test(m[0])) {
      findings.push(finding(RULE_BY_ID['NEXT-001'], relPath, i + 1, line.replace(/=.*/, '=****')));
    }
  });

  const isServerActionFile = /^\s*['"]use server['"]/m.test(content.slice(0, 500));
  const isRouteHandler = /(^|\/)app\/(.+\/)?route\.(ts|tsx|js|jsx)$/.test(normalized);
  const isPagesApi = /(^|\/)pages\/api\//.test(normalized);
  const isMiddleware = /^middleware\.(ts|js)$/.test(base);
  const isServerFile = isServerActionFile || isRouteHandler || isPagesApi || isMiddleware;

  // NEXT-002: server actions, exported async fn, no auth anywhere in file.
  if (isServerActionFile && !hasAuth && /export\s+(async\s+function|const\s+\w+\s*=\s*async)/.test(content)) {
    const idx = content.search(/export\s+(async\s+function|const\s+\w+\s*=\s*async)/);
    findings.push(finding(RULE_BY_ID['NEXT-002'], relPath, lineOf(content, idx), lines[lineOf(content, idx) - 1]));
  }

  // NEXT-003: mutating route handler / pages-api with a data write, no auth.
  if ((isRouteHandler || isPagesApi) && !hasAuth && MUTATION_PATTERN.test(content)) {
    const mutatingExport = content.search(/export\s+(async\s+function|const)\s+(POST|PUT|PATCH|DELETE)\b/);
    const pagesMutating = isPagesApi && /req\.method\s*(===|!==|==)\s*['"](POST|PUT|PATCH|DELETE)['"]/.test(content);
    if (mutatingExport >= 0 || pagesMutating) {
      const idx = mutatingExport >= 0 ? mutatingExport : content.search(/req\.method/);
      findings.push(finding(RULE_BY_ID['NEXT-003'], relPath, lineOf(content, idx), lines[lineOf(content, idx) - 1]));
    }
  }

  // NEXT-004: remotePatterns wildcard host in next.config.*
  if (/^next\.config\.(js|ts|mjs|cjs)$/.test(base) && /remotePatterns/.test(content)) {
    lines.forEach((line, i) => {
      if (/hostname\s*:\s*['"]\*\*['"]/.test(line)) {
        findings.push(finding(RULE_BY_ID['NEXT-004'], relPath, i + 1, line));
      }
    });
  }

  // NEXT-005: eval / new Function in server files only (client eval is
  // SAST territory; server eval is RCE).
  if (isServerFile) {
    lines.forEach((line, i) => {
      if (/\beval\s*\(|new\s+Function\s*\(/.test(line) && !line.trim().startsWith('//')) {
        findings.push(finding(RULE_BY_ID['NEXT-005'], relPath, i + 1, line));
      }
    });
  }

  // NEXT-006: dangerouslySetInnerHTML with non-literal __html.
  lines.forEach((line, i) => {
    const m = line.match(/dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}/);
    if (m && !/^\s*['"`]/.test(m[1]) && !/DOMPurify|sanitize/i.test(m[1])) {
      findings.push(finding(RULE_BY_ID['NEXT-006'], relPath, i + 1, line));
    }
  });

  return findings;
}

module.exports = { scanNextjsFile, NEXT_RULES };
