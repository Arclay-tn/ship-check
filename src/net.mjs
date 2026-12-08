// Host validation and SSRF guard: only public hostnames, only globally routable addresses.
import { isIP } from 'node:net';

export class CheckError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

const HOST = /^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** Accepts "example.com", "https://example.com/anything" or "www.example.com"; returns a bare lowercase hostname or null. */
export function normalizeHost(input) {
  if (typeof input !== 'string') return null;
  let value = input.trim().toLowerCase();
  if (!value || value.length > 300) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(value)) value = `https://${value}`;
  let url;
  try { url = new URL(value); } catch { return null; }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.port) return null;
  const host = url.hostname.replace(/\.$/, '');
  if (isIP(host) || !HOST.test(host)) return null;
  if (/(^|\.)(localhost|local|internal|intranet|lan|home|corp|arpa|test|invalid|example)$/.test(host)) return null;
  return host;
}

/** True only for globally routable unicast addresses. */
export function isPublicAddress(address) {
  const family = isIP(address);
  if (family === 4) {
    const [a, b, c] = address.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 169 && b === 254) return false; // link-local and cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }
  if (family === 6) {
    const v = address.toLowerCase();
    if (v === '::' || v === '::1') return false;
    if (v.startsWith('::ffff:')) return isPublicAddress(v.slice(7));
    if (/^(fc|fd|fe8|fe9|fea|feb|ff)/.test(v)) return false;
    if (v.startsWith('64:ff9b:') || v.startsWith('2001:db8') || v.startsWith('2001:0db8')) return false;
    return /^[23]/.test(v);
  }
  return false;
}
