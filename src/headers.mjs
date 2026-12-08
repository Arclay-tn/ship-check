// Seven security headers, graded from the homepage response headers.

/** Score distribution (0..7 headers sent) across 4,326 top-100 homepages in 50 countries, 2026-11-25. */
export const BENCHMARK = Object.freeze({
  sites: 4326,
  distribution: Object.freeze([1005, 569, 546, 475, 593, 428, 525, 185]),
  average: 2.78,
});

/** Share of benchmark sites that send fewer of the seven headers than this score (0..100, whole number). */
export function percentileFor(score) {
  const below = BENCHMARK.distribution.slice(0, Math.max(0, Math.min(7, score))).reduce((sum, n) => sum + n, 0);
  return Math.round((below / BENCHMARK.sites) * 100);
}

const FIXES = {
  'Strict-Transport-Security': 'Send "Strict-Transport-Security: max-age=31536000; includeSubDomains" so browsers always use HTTPS.',
  'Content-Security-Policy': 'Send a Content-Security-Policy that lists where scripts may load from; start with "default-src \'self\'" and widen as needed.',
  'X-Content-Type-Options': 'Send "X-Content-Type-Options: nosniff".',
  'Frame protection': 'Send "X-Frame-Options: DENY" or a CSP "frame-ancestors" rule so other sites cannot embed yours.',
  'Referrer-Policy': 'Send "Referrer-Policy: strict-origin-when-cross-origin".',
  'Permissions-Policy': 'Send "Permissions-Policy: camera=(), microphone=(), geolocation=()" for features you do not use.',
  'Cross-Origin-Opener-Policy': 'Send "Cross-Origin-Opener-Policy: same-origin".',
};

/** Grades a lowercase-keyed headers object. Returns { score, total, present, missing: [{ name, fix }], percentile, average }. */
export function gradeHeaders(headers) {
  const get = (name) => {
    const value = headers?.[name];
    return Array.isArray(value) ? value.join(', ') : String(value ?? '');
  };
  const csp = get('content-security-policy');
  const checks = [
    ['Strict-Transport-Security', Boolean(get('strict-transport-security'))],
    ['Content-Security-Policy', Boolean(csp)],
    ['X-Content-Type-Options', Boolean(get('x-content-type-options'))],
    ['Frame protection', Boolean(get('x-frame-options')) || /frame-ancestors/i.test(csp)],
    ['Referrer-Policy', Boolean(get('referrer-policy'))],
    ['Permissions-Policy', Boolean(get('permissions-policy'))],
    ['Cross-Origin-Opener-Policy', Boolean(get('cross-origin-opener-policy'))],
  ];
  const score = checks.filter(([, ok]) => ok).length;
  return {
    score,
    total: checks.length,
    present: checks.filter(([, ok]) => ok).map(([name]) => name),
    missing: checks.filter(([, ok]) => !ok).map(([name]) => ({ name, fix: FIXES[name] })),
    percentile: percentileFor(score),
    average: BENCHMARK.average,
    benchmarkSites: BENCHMARK.sites,
  };
}
