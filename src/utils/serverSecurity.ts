import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls, { type PeerCertificate } from 'node:tls';

export const ALLOWLISTED_IR_DNS_IPS = new Set([
  '10.202.10.202',
  '10.202.10.102',
  '10.202.10.10',
  '10.202.10.11',
]);

export interface DnsRecord {
  address: string;
  family: number;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsRecord[]>;

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const results = await dns.lookup(hostname, { all: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

function expandIpv6ToWords(ip: string): number[] | null {
  let clean = ip.toLowerCase().trim();
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx >= 0) clean = clean.slice(0, zoneIdx);

  // Handle embedded IPv4 suffix (e.g. ::ffff:127.0.0.1)
  const lastColon = clean.lastIndexOf(':');
  if (lastColon >= 0 && clean.slice(lastColon + 1).includes('.')) {
    const v4Part = clean.slice(lastColon + 1);
    if (!net.isIPv4(v4Part)) return null;
    const octets = v4Part.split('.').map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    clean = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblIdx = clean.indexOf('::');
  if (dblIdx !== clean.lastIndexOf('::')) return null;

  let left: string[] = [];
  let right: string[] = [];
  if (dblIdx >= 0) {
    const l = clean.slice(0, dblIdx);
    const r = clean.slice(dblIdx + 2);
    left = l ? l.split(':') : [];
    right = r ? r.split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    const expanded = [...left, ...Array<string>(missing).fill('0'), ...right];
    return parseWords(expanded);
  }
  const parts = clean.split(':');
  if (parts.length !== 8) return null;
  return parseWords(parts);
}

function parseWords(parts: string[]): number[] | null {
  if (parts.length !== 8) return null;
  const words: number[] = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/i.test(p)) return null;
    words.push(parseInt(p, 16));
  }
  return words;
}

export function isDisallowedIpAddress(ip: string, allowIrPublicDns = false): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!clean) return true;
  if (allowIrPublicDns && ALLOWLISTED_IR_DNS_IPS.has(clean)) {
    return false;
  }
  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b, c] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT + Alibaba metadata 100.100.100.200
    if (a === 169 && b === 254) return true; // Link-local + AWS/GCP/Azure/ECS metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && c === 0) return true;
    if (a === 192 && b === 0 && c === 2) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true; // Multicast + reserved 240/4
    return false;
  }
  if (net.isIPv6(clean)) {
    const words = expandIpv6ToWords(clean);
    if (!words) return true;
    // :: and ::1
    const firstSevenZero = words.slice(0, 7).every((w) => w === 0);
    if (firstSevenZero && (words[7] === 0 || words[7] === 1)) return true;
    // ::ffff:0:0/96 IPv4-mapped IPv6 -> check underlying IPv4
    if (words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff) {
      const a = (words[6] >> 8) & 0xff;
      const b = words[6] & 0xff;
      const c = (words[7] >> 8) & 0xff;
      const d = words[7] & 0xff;
      return isDisallowedIpAddress(`${a}.${b}.${c}.${d}`, allowIrPublicDns);
    }
    // 64:ff9b::/96 (NAT64) & 64:ff9b:1::/48
    if (words[0] === 0x0064 && words[1] === 0xff9b) return true;
    // 100::/64 (discard prefix)
    if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) return true;
    // 2001::/32 (Teredo) & 2001:db8::/32 (Documentation)
    if (words[0] === 0x2001 && (words[1] === 0x0000 || words[1] === 0x0db8)) return true;
    // fc00::/7 (Unique Local Addresses)
    if ((words[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (Link-local) & fec0::/10 (Deprecated site-local)
    if ((words[0] & 0xffc0) === 0xfe80 || (words[0] & 0xffc0) === 0xfec0) return true;
    // ff00::/8 (Multicast)
    if ((words[0] & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
]);

export function isDisallowedHostname(rawHost: string): boolean {
  const host = rawHost.trim().replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!host) return true;
  if (BLOCKED_HOSTNAMES.has(host)) return true;
  if (
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    return true;
  }
  return false;
}

export interface ValidatedHttpTarget {
  url: URL;
  hostname: string;
  pinnedAddresses: DnsRecord[];
}

export async function validateAndResolvePublicHttpUrl(
  rawUrl: string,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<ValidatedHttpTarget> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('فرمت آدرس لینک معتبر نیست.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('لینک باید با http:// یا https:// شروع شود.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('استفاده از نام کاربری یا رمز عبور در آدرس مجاز نیست.');
  }
  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535 || (portNum < 1024 && portNum !== 80 && portNum !== 443)) {
      throw new Error('پورت مقصد در آدرس مجاز نیست.');
    }
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isDisallowedHostname(host)) {
    throw new Error('آدرس‌های داخلی یا لوکال مجاز نیستند.');
  }
  if (net.isIP(host)) {
    if (isDisallowedIpAddress(host, false)) {
      throw new Error('آی‌پی خصوصی، لوکال یا متادیتا مجاز نیست.');
    }
    return {
      url: parsed,
      hostname: host,
      pinnedAddresses: [{ address: host, family: net.isIPv6(host) ? 6 : 4 }],
    };
  }
  const resolved = await lookupFn(host);
  if (!resolved || resolved.length === 0) {
    throw new Error('دامنه قابل شناسایی نیست.');
  }
  for (const rec of resolved) {
    if (isDisallowedIpAddress(rec.address, false)) {
      throw new Error('دامنه به آی‌پی داخلی یا غیرمجاز اشاره دارد.');
    }
  }
  return {
    url: parsed,
    hostname: host,
    pinnedAddresses: resolved,
  };
}

export async function validatePublicHttpUrl(
  rawUrl: string,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<URL> {
  const res = await validateAndResolvePublicHttpUrl(rawUrl, lookupFn);
  return res.url;
}

export interface PinnedFetchOptions {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: Uint8Array | Buffer;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  requireHttps?: boolean;
  lookupFn?: DnsLookupFn;
}

export interface PinnedFetchResult {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

function makePinnedLookup(pinnedAddresses: DnsRecord[]) {
  return (
    _hostname: string,
    options: { all?: boolean } | ((err: NodeJS.ErrnoException | null, address?: unknown, family?: number) => void),
    cb?: (err: NodeJS.ErrnoException | null, address?: unknown, family?: number) => void
  ) => {
    const callback = typeof options === 'function' ? options : cb!;
    const wantAll = typeof options === 'object' && Boolean(options?.all);
    const first = pinnedAddresses[0];
    if (!first) {
      callback(new Error('No pinned IP available'));
      return;
    }
    if (wantAll) {
      callback(null, pinnedAddresses.map((p) => ({ address: p.address, family: p.family })));
    } else {
      callback(null, first.address, first.family);
    }
  };
}

export async function fetchWithPinnedDns(
  initialUrl: string,
  opts: PinnedFetchOptions = {}
): Promise<PinnedFetchResult> {
  const maxRedirects = opts.maxRedirects ?? 3;
  const maxBytes = opts.maxBytes ?? 12 * 1024 * 1024;
  const timeoutMs = opts.timeoutMs ?? 16000;
  const method = opts.method ?? 'GET';
  const lookupFn = opts.lookupFn ?? defaultDnsLookup;

  let currentUrlStr = initialUrl;
  const deadlineMs = Date.now() + timeoutMs;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await validateAndResolvePublicHttpUrl(currentUrlStr, lookupFn);
    if (opts.requireHttps && validated.url.protocol !== 'https:') {
      throw new Error('پروتکل امن https:// الزامی است.');
    }

    const remainingMs = Math.max(250, deadlineMs - Date.now());
    const singleHopRes = await new Promise<
      { redirectTo: string } | { status: number; headers: Record<string, string>; body: Buffer }
    >((resolve, reject) => {
      const isHttps = validated.url.protocol === 'https:';
      const reqHeaders: Record<string, string> = { ...(opts.headers || {}) };
      if (hop > 0) {
        delete reqHeaders.authorization;
        delete reqHeaders.Authorization;
        delete reqHeaders.cookie;
        delete reqHeaders.Cookie;
      }
      if (opts.body && method === 'POST') {
        reqHeaders['Content-Length'] = String(opts.body.byteLength);
      }

      const commonOptions: https.RequestOptions = {
        method,
        hostname: validated.hostname,
        port: validated.url.port ? Number(validated.url.port) : isHttps ? 443 : 80,
        path: `${validated.url.pathname}${validated.url.search}`,
        headers: reqHeaders,
        timeout: remainingMs,
        lookup: makePinnedLookup(validated.pinnedAddresses) as never,
        ...(isHttps
          ? {
              rejectUnauthorized: true,
              servername: net.isIP(validated.hostname) ? undefined : validated.hostname,
            }
          : {}),
      };

      const client = isHttps ? https : http;
      const req = client.request(commonOptions, (res) => {
        const status = res.statusCode ?? 0;
        const normHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          normHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
        }

        if (status >= 300 && status < 400 && normHeaders.location) {
          res.resume();
          try {
            const nextUrl = new URL(normHeaders.location, validated.url).toString();
            resolve({ redirectTo: nextUrl });
          } catch {
            reject(new Error('آدرس ریدایرکت نامعتبر است.'));
          }
          return;
        }

        const declaredLen = Number(normHeaders['content-length'] || '0');
        if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
          res.destroy();
          reject(new Error('حجم پاسخ لینک بیش از حد مجاز (۱۲ مگابایت) است.'));
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let overflowed = false;
        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
            overflowed = true;
            res.destroy();
            reject(new Error('حجم پاسخ لینک بیش از حد مجاز است.'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (overflowed) return;
          resolve({ status, headers: normHeaders, body: Buffer.concat(chunks) });
        });
        res.on('error', (err) => reject(err));
      });

      req.on('timeout', () => {
        req.destroy(new Error('زمان درخواست به پایان رسید.'));
      });
      req.on('error', (err) => reject(err));

      if (opts.body && method === 'POST') {
        req.write(opts.body);
      }
      req.end();
    });

    if ('redirectTo' in singleHopRes) {
      if (hop >= maxRedirects) {
        throw new Error('تعداد ریدایرکت‌ها بیش از حد مجاز است.');
      }
      currentUrlStr = singleHopRes.redirectTo;
      continue;
    }

    return singleHopRes;
  }

  throw new Error('درخواست با ریدایرکت ناموفق پایان یافت.');
}

export function checkTlsIpOrHostnameIdentity(expectedHost: string, cert: PeerCertificate): Error | undefined {
  return tls.checkServerIdentity(expectedHost, cert);
}

export class SlidingWindowLimiter {
  private readonly hits = new Map<string, number[]>();

  constructor(
    private readonly windowMs: number,
    private readonly maxRequests: number
  ) {}

  consume(key: string, nowMs = Date.now()): { allowed: boolean; retryAfterSec: number; remaining: number } {
    const cutoff = nowMs - this.windowMs;
    const prev = this.hits.get(key) || [];
    const active = prev.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      this.hits.set(key, active);
      const oldest = active[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      return { allowed: false, retryAfterSec, remaining: 0 };
    }

    active.push(nowMs);
    this.hits.set(key, active);

    if (this.hits.size > 2000) {
      for (const [k, list] of this.hits.entries()) {
        if (list.length === 0 || list[list.length - 1] <= cutoff) {
          this.hits.delete(k);
        }
      }
    }

    return {
      allowed: true,
      retryAfterSec: 0,
      remaining: Math.max(0, this.maxRequests - active.length),
    };
  }
}

export class ConcurrencyGuard {
  private active = 0;

  constructor(private readonly maxConcurrent: number) {}

  acquire(): boolean {
    if (this.active >= this.maxConcurrent) return false;
    this.active++;
    return true;
  }

  release(): void {
    if (this.active > 0) this.active--;
  }
}

export function mintSessionToken(secret: Buffer, nowMs = Date.now(), ttlMs = 15 * 60 * 1000): string {
  const payloadObj = {
    iat: nowMs,
    exp: nowMs + ttlMs,
    n: crypto.randomBytes(12).toString('hex'),
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url');
  return `${payloadB64}.${sig}`;
}

export function verifySessionToken(secret: Buffer, token: string, nowMs = Date.now()): boolean {
  if (!token || typeof token !== 'string') return false;
  const dot = token.indexOf('.');
  if (dot <= 0 || dot >= token.length - 1) return false;
  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);
  const expectedSig = crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url');
  const a = Buffer.from(sigB64, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      iat?: number;
      exp?: number;
    };
    if (typeof parsed.exp !== 'number' || typeof parsed.iat !== 'number') return false;
    if (nowMs > parsed.exp || nowMs < parsed.iat - 5000) return false;
    return true;
  } catch {
    return false;
  }
}

export function safeCompareBearer(authHeader: string | undefined, expectedKey: string): boolean {
  if (!authHeader || !expectedKey) return false;
  const m = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!m) return false;
  const provided = m[1].trim();
  const hProvided = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const hExpected = crypto.createHash('sha256').update(expectedKey, 'utf8').digest();
  return crypto.timingSafeEqual(hProvided, hExpected);
}

export function isCrossSiteRequest(headers: {
  secFetchSite?: string;
  origin?: string;
  host?: string;
}): boolean {
  const sfs = (headers.secFetchSite || '').trim().toLowerCase();
  if (sfs === 'cross-site') return true;
  if (headers.origin && headers.host) {
    try {
      const originHost = new URL(headers.origin).host.toLowerCase();
      if (originHost && originHost !== headers.host.toLowerCase()) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}
