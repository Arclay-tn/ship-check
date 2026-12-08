// One homepage visit: fetches "/" plus the same-site <script>/modulepreload files it references, and one level
// of same-site chunks those files import; scans them for exposed API keys and returns the homepage headers.
//
// Limits: hostname only (never a guessed path such as /.env); every hop re-validated (public addresses only,
// connection pinned to the vetted address); at most 20 files, 2 MB each, 12 MB in total, 20 s.
// Key values are never returned: a finding holds the key type, what to look for, advice and a 4-char prefix.
import { lookup as dnsLookup } from 'node:dns/promises';
import { createHash } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';
import { CheckError, isPublicAddress, normalizeHost } from './net.mjs';

const USER_AGENT = 'Mozilla/5.0 (compatible; ship-check/0.1; +https://github.com/Arclay-tn/ship-check)';
const MAX_FILES = 20;
const MAX_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES = 12 * 1024 * 1024;
const JWT = /eyJ[A-Za-z0-9_-]{10,200}\.eyJ[A-Za-z0-9_-]{20,1000}\.[A-Za-z0-9_-]{20,200}/g;

function decodeJwtPayload(token) {
  try {
    const part = token.split('.')[1];
    const json = Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    const payload = JSON.parse(json);
    return payload && typeof payload === 'object' ? payload : null;
  } catch {
    return null;
  }
}

/**
 * Detectors. `severity`: critical = anyone can use it to read or change your data or spend your money;
 * high = likely secret; info = public by design, but worth a safeguard.
 */
export const DETECTORS = [
  {
    id: 'supabase_service_role',
    label: 'Supabase service_role key',
    severity: 'critical',
    marker: '.eyJ',
    pattern: JWT,
    accept: (value) => decodeJwtPayload(value)?.role === 'service_role',
    find: 'a long string starting with "eyJ" whose middle part decodes to "role":"service_role"; in your code, look for SUPABASE_SERVICE_ROLE_KEY used in client components',
    advice: 'This key bypasses Row Level Security: anyone can read, change or delete every table. Rotate the JWT secret / service_role key in Supabase now and keep it only on the server (Edge Functions, API routes).',
  },
  {
    id: 'supabase_anon',
    label: 'Supabase anon (public) key',
    severity: 'info',
    marker: '.eyJ',
    pattern: JWT,
    accept: (value) => decodeJwtPayload(value)?.role === 'anon',
    find: 'the key passed to createClient() next to your supabase.co URL',
    advice: 'The anon key is meant to be public, so only Row Level Security protects your data. Check that RLS is enabled with policies on every table, including ones added later.',
  },
  { id: 'openai', label: 'OpenAI API key', severity: 'critical', marker: 'sk-', find: 'a string starting with "sk-"', pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,80}T3BlbkFJ[A-Za-z0-9_-]{20,80}\b|\bsk-proj-[A-Za-z0-9_-]{40,200}\b/g, advice: 'Anyone can run requests on your OpenAI bill. Revoke it in the OpenAI dashboard and call OpenAI from a server route instead.' },
  { id: 'anthropic', label: 'Anthropic API key', severity: 'critical', marker: 'sk-ant-', find: 'a string starting with "sk-ant-"', pattern: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,200}\b/g, advice: 'Anyone can run requests on your Anthropic bill. Revoke it in the Anthropic Console and call the API from a server route.' },
  { id: 'stripe_secret', label: 'Stripe secret key', severity: 'critical', marker: '_live_', find: 'a string starting with "sk_live_" or "rk_live_"', pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,200}\b/g, advice: 'A live Stripe secret or restricted key can issue refunds, read customers and create charges. Roll it in the Stripe dashboard now; only publishable keys (pk_live_) belong in the browser.' },
  { id: 'github_token', label: 'GitHub token', severity: 'critical', marker: /gh[pousr]_|github_pat_/, find: 'a string starting with "ghp_", "gho_" or "github_pat_"', pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,80}|github_pat_[A-Za-z0-9_]{60,120})\b/g, advice: 'Revoke this token in GitHub settings: it grants access to repositories or the account it belongs to.' },
  { id: 'aws_access_key', label: 'AWS access key ID', severity: 'high', marker: /AKIA|ASIA/, find: 'a 20-character string starting with "AKIA" or "ASIA"', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, advice: 'An AWS key ID in client code usually ships with its secret. Deactivate the key in IAM and use short-lived credentials from a server.' },
  { id: 'sendgrid', label: 'SendGrid API key', severity: 'critical', marker: 'SG.', find: 'a string starting with "SG."', pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, advice: 'Anyone can send email as you. Delete the key in SendGrid and send mail from a server.' },
  { id: 'resend', label: 'Resend API key', severity: 'critical', marker: 're_', find: 'a string starting with "re_"', pattern: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24,80}\b/g, advice: 'Anyone can send email from your domain. Revoke the key in Resend and send mail from a server route.' },
  { id: 'slack_token', label: 'Slack token', severity: 'high', marker: 'xox', find: 'a string starting with "xoxb-" or "xoxp-"', pattern: /\bxox[abprs]-[A-Za-z0-9-]{20,200}\b/g, advice: 'Revoke this token in your Slack app settings.' },
  { id: 'google_api_key', label: 'Google API key', severity: 'info', marker: 'AIza', find: 'a string starting with "AIza"', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g, advice: 'Firebase and Maps keys are public by design. Restrict this key to your domains and to the APIs it needs in Google Cloud Console, so nobody else can bill usage to it.' },
];

const SEVERITY_ORDER = { critical: 0, high: 1, info: 2 };

/** At most 4 leading characters. JWT-style keys all start "eyJ", so they show nothing. */
function prefixOf(value) {
  return value.startsWith('eyJ') ? '' : `${value.slice(0, 4)}…`;
}

/** Scans one text; returns findings keyed by a hash of the value so repeats across files collapse. */
export function scanText(text, into = new Map()) {
  for (const detector of DETECTORS) {
    // Literal prefilter: most bundles contain none of the markers, so the regexes rarely run. Every
    // quantifier is bounded, so no match attempt backtracks across a whole minified file.
    if (typeof detector.marker === 'string' ? !text.includes(detector.marker) : !detector.marker.test(text)) continue;
    detector.pattern.lastIndex = 0;
    for (const match of text.matchAll(detector.pattern)) {
      const value = match[0];
      if (detector.accept && !detector.accept(value)) continue;
      const key = createHash('sha256').update(value).digest('hex');
      if (into.has(key)) continue;
      into.set(key, { id: detector.id, label: detector.label, severity: detector.severity, find: detector.find, advice: detector.advice, prefix: prefixOf(value) });
    }
  }
  return into;
}

/** Same-site script URLs referenced by an HTML page: <script src> and <link rel=modulepreload|preload as=script>. */
export function scriptUrls(html, pageUrl) {
  const urls = [];
  for (const match of html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi)) urls.push(match[1]);
  for (const match of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    if (!/\brel\s*=\s*["']?(?:modulepreload|preload)\b/i.test(tag)) continue;
    if (/\brel\s*=\s*["']?preload\b/i.test(tag) && !/\bas\s*=\s*["']?script\b/i.test(tag)) continue;
    const href = tag.match(/\bhref\s*=\s*["']([^"']+)["']/i);
    if (href) urls.push(href[1]);
  }
  return resolveAll(urls, pageUrl);
}

/** Same-site chunk files a bundle imports by relative or root path (Vite, Next.js, webpack output). */
export function chunkUrls(js, fileUrl) {
  const urls = [];
  for (const match of js.matchAll(/["'`]((?:\.{1,2}\/|\/)[A-Za-z0-9_./@-]{1,200}\.m?js)["'`]/g)) urls.push(match[1]);
  return resolveAll(urls, fileUrl);
}

function resolveAll(list, base) {
  const out = [];
  for (const raw of list) {
    try {
      const url = new URL(raw, base);
      if (['http:', 'https:'].includes(url.protocol)) out.push(url);
    } catch { /* ignore malformed */ }
  }
  return out;
}

function sameSite(url, finalHost) {
  const root = finalHost.replace(/^www\./, '');
  const host = url.hostname.toLowerCase();
  return host === finalHost || host === root || host.endsWith(`.${root}`);
}

function defaultFetchText({ protocol, host, path, address, family, timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    const request = (protocol === 'https:' ? httpsRequest : httpRequest)({
      host,
      servername: host,
      path,
      method: 'GET',
      // Connect to the vetted address only; the Host header and TLS SNI stay the real hostname.
      lookup: (_name, options, callback) => (options && options.all ? callback(null, [{ address, family }]) : callback(null, address, family)),
      headers: { 'user-agent': USER_AGENT, accept: '*/*', 'accept-encoding': 'identity' },
      timeout: timeoutMs,
    }, (response) => {
      const status = response.statusCode ?? 0;
      const headers = response.headers;
      if (status >= 300 && status < 400) { response.destroy(); resolve({ status, headers, body: '' }); return; }
      const chunks = [];
      let size = 0;
      let truncated = false;
      let done = false;
      const finish = () => { if (done) return; done = true; resolve({ status, headers, body: Buffer.concat(chunks).toString('utf8'), truncated }); };
      response.on('data', (chunk) => {
        if (truncated) return;
        size += chunk.length;
        if (size > maxBytes) { truncated = true; chunks.push(chunk.subarray(0, chunk.length - (size - maxBytes))); response.destroy(); finish(); return; }
        chunks.push(chunk);
      });
      response.on('end', finish);
      response.on('close', finish);
      response.on('error', finish);
    });
    const deadline = setTimeout(() => request.destroy(new CheckError('timeout', 'The site did not answer in time.')), timeoutMs);
    request.on('close', () => clearTimeout(deadline));
    request.on('timeout', () => request.destroy(new CheckError('timeout', 'The site did not answer in time.')));
    request.on('error', (error) => reject(error instanceof CheckError ? error : new CheckError('unreachable', 'The site could not be reached.')));
    request.end();
  });
}

/**
 * Checks one hostname. `resolve` and `fetchText` are injectable for tests.
 * Returns { host, finalHost, https, status, headers, filesScanned, findings, critical, sourceMaps, truncated }.
 */
export async function checkSite(input, { resolve = (host) => dnsLookup(host, { all: true, verbatim: true }), fetchText = defaultFetchText, timeoutMs = 20_000, maxFiles = MAX_FILES, maxBytes = MAX_BYTES } = {}) {
  const host = normalizeHost(input);
  if (!host) throw new CheckError('invalid_host', 'Enter a public website address, like myapp.vercel.app.');
  const deadline = Date.now() + timeoutMs;
  const remaining = () => {
    const left = deadline - Date.now();
    if (left <= 0) throw new CheckError('timeout', 'The site did not answer in time.');
    return left;
  };

  async function pinned(hostname) {
    let addresses;
    let timer;
    try {
      addresses = await Promise.race([
        resolve(hostname),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new CheckError('timeout', 'The site did not answer in time.')), remaining()); }),
      ]);
    } catch (error) {
      throw error instanceof CheckError ? error : new CheckError('dns', 'That domain does not resolve.');
    } finally { clearTimeout(timer); }
    // Connect only to a public address; pinning means a private entry in the answer can never be reached.
    const usable = (addresses ?? []).filter((entry) => isPublicAddress(entry.address)).sort((a, b) => a.family - b.family);
    if (!usable.length) throw new CheckError('not_public', 'That address does not point to a public website.');
    return usable[0];
  }

  // Homepage, following up to 3 redirects to the homepage of a public hostname.
  let current = { protocol: 'https:', host };
  let page = null;
  for (let hop = 0; hop <= 3; hop++) {
    const { address, family } = await pinned(current.host);
    const response = await fetchText({ ...current, path: '/', address, family, timeoutMs: remaining(), maxBytes });
    const location = typeof response.headers.location === 'string' ? response.headers.location : null;
    if (response.status >= 300 && response.status < 400 && location && hop < 3) {
      let next;
      try { next = new URL(location, `${current.protocol}//${current.host}/`); } catch { break; }
      const nextHost = normalizeHost(`https://${next.hostname}`);
      if (!nextHost || !['https:', 'http:'].includes(next.protocol)) break;
      current = { protocol: next.protocol, host: nextHost };
      continue;
    }
    page = response;
    break;
  }
  if (!page) throw new CheckError('redirects', 'The site redirects too many times.');
  if (page.status >= 400) throw new CheckError('http_error', `The homepage answered HTTP ${page.status}.`);

  const finalHost = current.host;
  const pageUrl = `${current.protocol}//${finalHost}/`;
  const findings = new Map();
  scanText(page.body, findings);
  let totalBytes = page.body.length;

  const queue = scriptUrls(page.body, pageUrl).filter((url) => sameSite(url, finalHost));
  const seen = new Set();
  let filesScanned = 1;
  let sourceMaps = 0;
  let truncated = Boolean(page.truncated);
  let skipped = 0;
  const pinnedByHost = new Map();
  while (queue.length) {
    const url = queue.shift();
    const id = `${url.hostname}${url.pathname}`;
    if (seen.has(id)) continue;
    seen.add(id);
    if (filesScanned >= maxFiles + 1) { skipped += 1; continue; }
    if (deadline - Date.now() < 500 || totalBytes >= MAX_TOTAL_BYTES) { truncated = true; break; }
    const fileHost = normalizeHost(`https://${url.hostname}`);
    if (!fileHost) continue;
    let target = pinnedByHost.get(fileHost);
    try {
      if (!target) { target = await pinned(fileHost); pinnedByHost.set(fileHost, target); }
      const response = await fetchText({ protocol: url.protocol, host: fileHost, path: `${url.pathname}${url.search}`, address: target.address, family: target.family, timeoutMs: remaining(), maxBytes });
      if (response.status !== 200 || !response.body) continue;
      filesScanned += 1;
      totalBytes += response.body.length;
      if (response.truncated) truncated = true;
      scanText(response.body, findings);
      if (/\/[/*][#@]\s*sourceMappingURL=(?!data:)/.test(response.body)) sourceMaps += 1;
      // One level of chunks: only from files referenced directly by the homepage.
      if (!url.searchParams.has('__chunk')) {
        for (const chunk of chunkUrls(response.body, url.href)) {
          if (!sameSite(chunk, finalHost)) continue;
          chunk.searchParams.set('__chunk', '1');
          queue.push(chunk);
        }
      }
    } catch (error) {
      if (error instanceof CheckError && error.code === 'timeout') { truncated = true; break; }
      // One unreachable file does not fail the whole check.
    }
  }

  const list = [...findings.values()].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  return {
    host,
    finalHost,
    https: current.protocol === 'https:',
    status: page.status,
    headers: page.headers,
    filesScanned,
    findings: list,
    critical: list.filter((item) => item.severity === 'critical').length,
    sourceMaps,
    truncated: truncated || skipped > 0,
  };
}
