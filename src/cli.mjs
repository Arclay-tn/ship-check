// CLI core. `run` is injectable (check, out, err) so tests need no network.
import { checkSite } from './check.mjs';
import { gradeHeaders } from './headers.mjs';
import { CheckError } from './net.mjs';

export const FOOTER = 'Check every page after each release: https://automatic-qa.arclay.tn/for-ai-coders?utm_source=github&utm_medium=readme&utm_campaign=ship-check';
const USAGE = 'Usage: ship-check <url> [--json] [--fail-on critical|any|none]';
const FAIL_ON = ['critical', 'any', 'none'];

export function parseArgs(argv) {
  const opts = { url: null, json: false, failOn: 'critical', help: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') opts.json = true;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--fail-on') opts.failOn = argv[++i];
    else if (arg.startsWith('--fail-on=')) opts.failOn = arg.slice('--fail-on='.length);
    else if (arg.startsWith('-')) throw new Error(`Unknown option ${arg}`);
    else if (opts.url === null) opts.url = arg;
    else throw new Error('Only one URL is accepted.');
  }
  if (!FAIL_ON.includes(opts.failOn)) throw new Error('--fail-on must be critical, any or none.');
  return opts;
}

/**
 * Threshold: critical = a critical secret was found; any = any secret (critical or high) or any missing header;
 * none = never fail on results. Public-by-design keys are notes and never fail the run.
 */
export function shouldFail(failOn, result, headers) {
  if (failOn === 'none') return false;
  const secrets = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  if (failOn === 'critical') return secrets.some((f) => f.severity === 'critical');
  return secrets.length > 0 || headers.missing.length > 0;
}

function toJson(result, headers, failed) {
  return {
    host: result.finalHost,
    headers: { score: headers.score, total: headers.total, missing: headers.missing.map(({ name }) => name) },
    secrets: result.findings.filter((f) => f.severity !== 'info').map(({ id, label, severity, find, advice, prefix }) => ({ id, label, severity, find, advice, prefix })),
    notes: result.findings.filter((f) => f.severity === 'info').map(({ id, label, find, advice }) => ({ id, label, find, advice })),
    sourceMaps: result.sourceMaps,
    filesScanned: result.filesScanned,
    truncated: result.truncated,
    failed,
  };
}

export function formatReport(result, headers) {
  const lines = [];
  lines.push(`ship-check: ${result.finalHost} (homepage and ${result.filesScanned - 1} script file${result.filesScanned === 2 ? '' : 's'})`);
  if (!result.https) lines.push('  WARNING: the site answered over plain HTTP, not HTTPS.');
  lines.push('');
  lines.push(`Security headers: ${headers.score}/${headers.total} (average of ${headers.benchmarkSites.toLocaleString('en-US')} top sites: ${headers.average}/7)`);
  for (const { name, fix } of headers.missing) lines.push(`  missing ${name}: ${fix}`);
  if (!headers.missing.length) lines.push('  all seven present');
  lines.push('');
  const secrets = result.findings.filter((f) => f.severity !== 'info');
  const notes = result.findings.filter((f) => f.severity === 'info');
  lines.push(secrets.length ? `Exposed secret keys: ${secrets.length}` : 'Exposed secret keys: none found');
  for (const f of secrets) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.label}${f.prefix ? ` (starts ${f.prefix})` : ''}`);
    lines.push(`    look for: ${f.find}`);
    lines.push(`    fix: ${f.advice}`);
  }
  if (notes.length) {
    lines.push('');
    lines.push('Public by design, check the safeguard:');
    for (const f of notes) {
      lines.push(`  note: ${f.label}`);
      lines.push(`    look for: ${f.find}`);
      lines.push(`    checklist: ${f.advice}`);
    }
  }
  lines.push('');
  lines.push(`Script files that point to a source map: ${result.sourceMaps}${result.sourceMaps ? ' (if the .map files are public, your source code is readable; turn them off in production builds)' : ''}`);
  if (result.truncated) lines.push('Note: file or size limits were reached, so some scripts were not scanned.');
  lines.push('');
  lines.push(FOOTER);
  return lines.join('\n');
}

export async function run(argv, { check = checkSite, out = (s) => process.stdout.write(`${s}\n`), err = (s) => process.stderr.write(`${s}\n`) } = {}) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { err(`${error.message}\n${USAGE}`); return 2; }
  if (opts.help || !opts.url) { (opts.help ? out : err)(USAGE); return opts.help ? 0 : 2; }
  let result;
  try { result = await check(opts.url); } catch (error) {
    err(`ship-check: ${error instanceof CheckError ? error.message : 'The check failed.'}`);
    return 2;
  }
  const headers = gradeHeaders(result.headers);
  const failed = shouldFail(opts.failOn, result, headers);
  out(opts.json ? JSON.stringify(toJson(result, headers, failed), null, 2) : formatReport(result, headers));
  return failed ? 1 : 0;
}
