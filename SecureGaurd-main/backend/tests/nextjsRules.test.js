const { test } = require('node:test');
const assert = require('node:assert');
const { scanNextjsFile } = require('../utils/nextjsScanner');

const ids = (content, path) => scanNextjsFile(content, path).map((f) => f.ruleId);

test('NEXT-001 fires on NEXT_PUBLIC_ secret names, value redacted', () => {
  const out = scanNextjsFile('NEXT_PUBLIC_STRIPE_SECRET_KEY=fake-value-123\n', '.env.local');
  assert.deepStrictEqual(out.map((f) => f.ruleId), ['NEXT-001']);
  assert.ok(!out[0].codeSnippet.includes('fake-value-123'));
});

test('NEXT-001 clean on publishable/anon and server-only vars', () => {
  assert.deepStrictEqual(ids('NEXT_PUBLIC_SUPABASE_ANON_KEY=abc\nSTRIPE_SECRET_KEY=sk\nNEXT_PUBLIC_APP_URL=https://x\n', '.env'), []);
});

test('NEXT-002 fires on unauthenticated server action', () => {
  const code = `'use server';\nimport { prisma } from '@/lib/db';\nexport async function deletePost(id) { await prisma.post.delete({ where: { id } }); }\n`;
  assert.ok(ids(code, 'app/actions.ts').includes('NEXT-002'));
});

test('NEXT-002 clean when action checks session', () => {
  const code = `'use server';\nimport { auth } from '@/auth';\nexport async function deletePost(id) { const s = await auth(); if (!s) throw new Error('no'); }\n`;
  assert.deepStrictEqual(ids(code, 'app/actions.ts'), []);
});

test('NEXT-003 fires on mutating route handler without auth', () => {
  const code = `import { prisma } from '@/lib/db';\nexport async function POST(req) { const b = await req.json(); await prisma.user.create({ data: b }); }\n`;
  assert.ok(ids(code, 'app/api/users/route.ts').includes('NEXT-003'));
});

test('NEXT-003 clean on GET-only, authed, and non-mutating handlers', () => {
  assert.deepStrictEqual(ids(`export async function GET() { return Response.json([]); }\n`, 'app/api/users/route.ts'), []);
  const authed = `import { getServerSession } from 'next-auth';\nimport { prisma } from '@/lib/db';\nexport async function POST(req) { const s = await getServerSession(); await prisma.user.create({ data: {} }); }\n`;
  assert.deepStrictEqual(ids(authed, 'app/api/users/route.ts'), []);
  const noWrite = `export async function POST(req) { return Response.json({ ok: true }); }\n`;
  assert.deepStrictEqual(ids(noWrite, 'app/api/ping/route.ts'), []);
});

test('NEXT-003 fires on pages/api mutating handler without auth', () => {
  const code = `import { prisma } from '@/lib/db';\nexport default async function handler(req, res) { if (req.method === 'POST') { await prisma.post.create({ data: req.body }); } }\n`;
  assert.ok(ids(code, 'pages/api/posts.ts').includes('NEXT-003'));
});

test('NEXT-004 fires on remotePatterns wildcard, clean on exact host', () => {
  const bad = `module.exports = { images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] } };\n`;
  assert.ok(ids(bad, 'next.config.js').includes('NEXT-004'));
  const good = `module.exports = { images: { remotePatterns: [{ protocol: 'https', hostname: 'cdn.example.com' }] } };\n`;
  assert.deepStrictEqual(ids(good, 'next.config.js'), []);
});

test('NEXT-005 fires on eval in server file, clean in client component', () => {
  const code = `export async function POST(req) { const b = await req.json(); return Response.json(eval(b.expr)); }\n`;
  assert.ok(ids(code, 'app/api/calc/route.ts').includes('NEXT-005'));
  assert.deepStrictEqual(ids(`export const f = (s) => eval(s);\n`, 'components/Calc.tsx'), []);
});

test('NEXT-006 fires on non-literal innerHTML, clean on literal/sanitized', () => {
  assert.ok(ids(`export const C = ({ html }) => <div dangerouslySetInnerHTML={{ __html: html }} />;\n`, 'components/C.tsx').includes('NEXT-006'));
  assert.deepStrictEqual(ids(`export const C = () => <div dangerouslySetInnerHTML={{ __html: '<b>hi</b>' }} />;\n`, 'components/C.tsx'), []);
  assert.deepStrictEqual(ids(`export const C = ({ html }) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n`, 'components/C.tsx'), []);
});
