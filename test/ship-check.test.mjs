import test from 'node:test';
import assert from 'node:assert/strict';
import { checkSite, scanText } from '../src/check.mjs';
import { gradeHeaders } from '../src/headers.mjs';
import { isPublicAddress, normalizeHost, CheckError } from '../src/net.mjs';
import { run, FOOTER } from '../src/cli.mjs';

const PUBLIC = async () => [{ address: '93.184.216.34', family: 4 }];
const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
const jwt = (role) => `eyJ${b64({ alg: 'HS256', typ: 'JWT' }).slice(3)}.${b64({ iss: 'supabase', ref: 'abcdefghijklmnop', role })}.${'s'.repeat(43)}`;
const STRIPE = `sk_live_${'A1b2C3d4E5'.repeat(3)}`;
const OPENAI = `sk-proj-${'Zy9Xw8Vu7T'.repeat(5)}`;

const ALL_HEADERS = {
  'strict-transport-security': 'max-age=1',
  'content-security-policy': "default-src 'self'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=()',
  'cross-origin-opener-policy': 'same-origin',
};

/** Fake site: map of path -> { status, headers, body }. */
function fakeSite(files, calls = []) {
  return async ({ host, path, address }) => {
    calls.push({ host, path, address });
    return files[path.split('?')[0]] ?? { status: 404, headers: {}, body: '' };
  };
}

function capture() {
  const out = [];
  const err = [];
  return { out, err, io: { out: (s) => out.push(s), err: (s) => err.push(s) } };
}

test('header scoring: none, all, and frame-ancestors counts as frame protection', () => {
  const none = gradeHeaders({});
  assert.equal(none.score, 0);
  assert.equal(none.missing.length, 7);
  assert.ok(none.missing.every((m) => m.fix.length > 10));
  assert.equal(gradeHeaders(ALL_HEADERS).score, 7);
  const csp = gradeHeaders({ 'content-security-policy': "frame-ancestors 'none'" });
  assert.equal(csp.score, 2);
  assert.ok(!csp.missing.some((m) => m.name === 'Frame protection'));
});

test('percentile uses the inline benchmark', () => {
  assert.equal(gradeHeaders({}).percentile, 0);
  assert.equal(gradeHeaders(ALL_HEADERS).percentile, 96);
  assert.equal(gradeHeaders({}).average, 2.78);
});

test('detectors: Stripe, OpenAI, Supabase service_role vs anon, Google key', () => {
  const found = scanText(`a="${STRIPE}";b="${OPENAI}";c="${jwt('service_role')}";d="${jwt('anon')}";e="AIza${'a'.repeat(35)}"`);
  const ids = [...found.values()].map((f) => f.id).sort();
  assert.deepEqual(ids, ['google_api_key', 'openai', 'stripe_secret', 'supabase_anon', 'supabase_service_role']);
  assert.equal(scanText('const x = "pk_live_abcdefghijklmnopqrstuvwx"').size, 0);
});

test('checkSite finds keys in a script and a chunk, counts source maps, pins the vetted address', async () => {
  const calls = [];
  const files = {
    '/': { status: 200, headers: ALL_HEADERS, body: '<html><script src="/assets/app.js"></script></html>' },
    '/assets/app.js': { status: 200, headers: {}, body: `import("./chunk.js");const k="${STRIPE}";\n//# sourceMappingURL=app.js.map` },
    '/assets/chunk.js': { status: 200, headers: {}, body: `const s="${jwt('service_role')}";` },
  };
  const result = await checkSite('https://myapp.dev/some/path', { resolve: PUBLIC, fetchText: fakeSite(files, calls) });
  assert.equal(result.filesScanned, 3);
  assert.equal(result.critical, 2);
  assert.equal(result.sourceMaps, 1);
  assert.ok(calls.every((c) => c.address === '93.184.216.34'));
  assert.equal(calls[0].path, '/');
});

test('output never contains a secret value, only a 4-char prefix at most', async () => {
  const secrets = [STRIPE, OPENAI, jwt('service_role'), jwt('anon')];
  const files = {
    '/': { status: 200, headers: {}, body: `<script src="/a.js"></script><p>${STRIPE}</p>` },
    '/a.js': { status: 200, headers: {}, body: `x="${OPENAI}";y="${jwt('service_role')}";z="${jwt('anon')}"` },
  };
  const check = (url) => checkSite(url, { resolve: PUBLIC, fetchText: fakeSite(files) });
  for (const json of [false, true]) {
    const { out, io } = capture();
    await run(['myapp.dev', ...(json ? ['--json'] : [])], { check, ...io });
    const text = out.join('\n');
    for (const secret of secrets) {
      assert.ok(!text.includes(secret));
      assert.ok(!text.includes(secret.slice(0, 12)), 'no long prefix');
    }
    assert.ok(text.includes('Stripe secret key'));
    assert.ok(text.includes('sk_l…'));
  }
});

test('report lists missing headers, notes and the footer', async () => {
  const files = { '/': { status: 200, headers: { 'x-content-type-options': 'nosniff' }, body: `<script src="/a.js"></script>` }, '/a.js': { status: 200, headers: {}, body: `k="${jwt('anon')}"` } };
  const { out, io } = capture();
  const code = await run(['myapp.dev'], { check: (u) => checkSite(u, { resolve: PUBLIC, fetchText: fakeSite(files) }), ...io });
  const text = out.join('\n');
  assert.equal(code, 0);
  assert.match(text, /Security headers: 1\/7/);
  assert.match(text, /missing Content-Security-Policy/);
  assert.match(text, /Supabase anon/);
  assert.match(text, /Row Level Security/);
  assert.ok(text.trimEnd().endsWith(FOOTER));
});

test('exit codes by --fail-on', async () => {
  const leaky = { '/': { status: 200, headers: ALL_HEADERS, body: `<script src="/a.js"></script>` }, '/a.js': { status: 200, headers: {}, body: `k="${STRIPE}"` } };
  const noHeaders = { '/': { status: 200, headers: {}, body: '<html></html>' } };
  const clean = { '/': { status: 200, headers: ALL_HEADERS, body: '<html></html>' } };
  const exec = (files, args) => run(['myapp.dev', ...args], { check: (u) => checkSite(u, { resolve: PUBLIC, fetchText: fakeSite(files) }), ...capture().io });
  assert.equal(await exec(leaky, []), 1);
  assert.equal(await exec(leaky, ['--fail-on', 'critical']), 1);
  assert.equal(await exec(leaky, ['--fail-on=none']), 0);
  assert.equal(await exec(noHeaders, []), 0);
  assert.equal(await exec(noHeaders, ['--fail-on', 'any']), 1);
  assert.equal(await exec(clean, ['--fail-on', 'any']), 0);
  assert.equal(await exec(clean, ['--fail-on', 'bogus']), 2);
  assert.equal(await run([], capture().io), 2);
});

test('SSRF: private, loopback, metadata and mixed-only-private answers are refused before any fetch', async () => {
  for (const address of ['10.0.0.5', '127.0.0.1', '169.254.169.254', '192.168.1.1', '172.16.0.1', '100.64.0.1', '::1', 'fd00::1']) {
    let fetched = false;
    await assert.rejects(
      checkSite('myapp.dev', { resolve: async () => [{ address, family: address.includes(':') ? 6 : 4 }], fetchText: async () => { fetched = true; return { status: 200, headers: {}, body: '' }; } }),
      (error) => error instanceof CheckError && error.code === 'not_public',
    );
    assert.equal(fetched, false, address);
  }
  const { err, io } = capture();
  assert.equal(await run(['myapp.dev'], { check: (u) => checkSite(u, { resolve: async () => [{ address: '10.0.0.5', family: 4 }], fetchText: async () => { throw new Error('no'); } }), ...io }), 2);
  assert.match(err.join('\n'), /public website/);
});

test('SSRF: redirect to a private host is refused, and IP or localhost input is rejected', async () => {
  const resolve = async (host) => (host === 'internal.myapp.dev' ? [{ address: '10.1.1.1', family: 4 }] : PUBLIC());
  const fetchText = async ({ host }) => (host === 'myapp.dev' ? { status: 302, headers: { location: 'https://internal.myapp.dev/' }, body: '' } : { status: 200, headers: {}, body: 'ok' });
  await assert.rejects(checkSite('myapp.dev', { resolve, fetchText }), { code: 'not_public' });
  for (const bad of ['http://127.0.0.1', 'localhost', '10.0.0.1', 'http://myapp.dev:8080', 'user@myapp.dev', 'foo.internal', '']) {
    assert.equal(normalizeHost(bad), null, bad);
  }
  assert.equal(normalizeHost('https://WWW.MyApp.dev/x?y=1'), 'www.myapp.dev');
  assert.equal(isPublicAddress('93.184.216.34'), true);
  assert.equal(isPublicAddress('::ffff:10.0.0.1'), false);
});

test('only same-site scripts are fetched', async () => {
  const calls = [];
  const files = { '/': { status: 200, headers: {}, body: '<script src="https://cdn.other.com/x.js"></script><script src="/own.js"></script>' }, '/own.js': { status: 200, headers: {}, body: '1' } };
  await checkSite('myapp.dev', { resolve: PUBLIC, fetchText: fakeSite(files, calls) });
  assert.deepEqual(calls.map((c) => c.host + c.path), ['myapp.dev/', 'myapp.dev/own.js']);
});
