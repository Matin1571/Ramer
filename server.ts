import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import express, { type NextFunction, type Request, type Response } from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import type {
  GithubActionsStatus,
  GithubBuildConfig,
  WarpAccountCredentials,
} from './src/types/ramer';
import { generateGithubRepoFiles } from './src/utils/githubTemplates';
import { parseV2raySubscriptionPayload } from './src/utils/protocolEngine';
import {
  ConcurrencyGuard,
  SlidingWindowLimiter,
  checkTlsIpOrHostnameIdentity,
  fetchWithPinnedDns,
  isCrossSiteRequest,
  isDisallowedHostname,
  isDisallowedIpAddress,
  mintSessionToken,
  safeCompareBearer,
  verifySessionToken,
} from './src/utils/serverSecurity';
import { buildZipArchive } from './src/utils/zipBuilder';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLOUDFLARE_WARP_PEER_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const GITHUB_SLUG_RE = /^[a-zA-Z0-9._-]{1,100}$/;
const DNS_DOMAIN_RE = /^[a-zA-Z0-9._-]{1,253}$/;
const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32);

const sessionLimiter = new SlidingWindowLimiter(60_000, 40);
const warpLimiter = new SlidingWindowLimiter(60_000, 6);
const subLimiter = new SlidingWindowLimiter(60_000, 12);
const tcpingLimiter = new SlidingWindowLimiter(60_000, 45);
const dnsPingLimiter = new SlidingWindowLimiter(60_000, 60);
const githubLimiter = new SlidingWindowLimiter(60_000, 20);
const exportLimiter = new SlidingWindowLimiter(60_000, 8);

const subConcurrency = new ConcurrencyGuard(4);
const tcpingConcurrency = new ConcurrencyGuard(8);
const dnsPingConcurrency = new ConcurrencyGuard(10);

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function createRateLimitMiddleware(limiter: SlidingWindowLimiter) {
  return (req: Request, res: Response, next: NextFunction) => {
    const verdict = limiter.consume(`${req.path}:${getClientIp(req)}`);
    if (!verdict.allowed) {
      res.setHeader('Retry-After', String(verdict.retryAfterSec));
      res.status(429).json({
        error: 'تعداد درخواست‌ها بیش از حد مجاز است؛ لطفاً چند ثانیه صبر کنید.',
      });
      return;
    }
    next();
  };
}

function requireApiAuth(req: Request, res: Response, next: NextFunction) {
  if (
    isCrossSiteRequest({
      secFetchSite: req.get('sec-fetch-site'),
      origin: req.get('origin'),
      host: req.get('host'),
    })
  ) {
    res.status(403).json({ error: 'درخواست بین‌دامنه‌ای غیرمجاز مسدود شد.' });
    return;
  }

  const configuredApiKey = (process.env.RAMER_API_KEY || '').trim();
  const requireKeyOnly = (process.env.RAMER_REQUIRE_API_KEY || '').trim().toLowerCase() === 'true';
  const authHeader = req.get('authorization');

  if (configuredApiKey && safeCompareBearer(authHeader, configuredApiKey)) {
    next();
    return;
  }

  if (requireKeyOnly) {
    res.status(401).json({ error: 'احراز هویت Bearer API Key الزامی است.' });
    return;
  }

  const sessionToken = (req.get('x-ramer-token') || '').trim();
  if (verifySessionToken(EPHEMERAL_SESSION_SECRET, sessionToken)) {
    next();
    return;
  }

  res.status(401).json({ error: 'نشست معتبر نیست؛ لطفاً صفحه را تازه‌سازی کنید.' });
}

function generateX25519Keypair(): { privateKey: string; publicKey: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const pubDer = publicKey.export({ format: 'der', type: 'spki' });
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  const rawPub = pubDer.subarray(pubDer.length - 32);
  const rawPriv = privDer.subarray(privDer.length - 32);
  return {
    publicKey: rawPub.toString('base64'),
    privateKey: rawPriv.toString('base64'),
  };
}

async function registerWarpAccount(): Promise<WarpAccountCredentials> {
  const { privateKey, publicKey } = generateX25519Keypair();
  const installId = crypto.randomBytes(11).toString('hex');
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4500);

  try {
    const response = await fetch('https://api.cloudflareclient.com/v0a2158/reg', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json; charset=UTF-8',
        'User-Agent': 'okhttp/3.12.1',
        'CF-Client-Version': 'a-6.10-2158',
      },
      body: JSON.stringify({
        key: publicKey,
        install_id: installId,
        fcm_token: `${installId}:APA91b_ramer_placeholder`,
        tos: new Date().toISOString(),
        model: 'Ramer-Android',
        serial_number: installId,
        locale: 'en_US',
      }),
    });

    if (response.ok) {
      const payload = (await response.json()) as {
        id?: string;
        config?: {
          interface?: { addresses?: { v4?: string; v6?: string } };
          peers?: Array<{ public_key?: string }>;
        };
      };
      const v4 = payload.config?.interface?.addresses?.v4;
      const v6 = payload.config?.interface?.addresses?.v6;
      const peerPub = payload.config?.peers?.[0]?.public_key || CLOUDFLARE_WARP_PEER_PUB;
      if (v4 && v6) {
        return {
          deviceId: payload.id || installId,
          privateKey,
          publicKey,
          ipv4: `${v4}/32`,
          ipv6: `${v6}/128`,
          peerPublicKey: peerPub,
          registrationMode: 'cloudflare-live',
          statusNote: 'ثبت‌نام زنده با API کلودفلر با موفقیت انجام شد.',
        };
      }
    }
  } catch {
    // Transparent local fallback
  } finally {
    clearTimeout(timeout);
  }

  return {
    deviceId: `local-${installId}`,
    privateKey,
    publicKey,
    ipv4: '172.16.0.2/32',
    ipv6: '2606:4700:110::2/128',
    peerPublicKey: CLOUDFLARE_WARP_PEER_PUB,
    registrationMode: 'local-x25519',
    statusNote:
      'جفت‌کلید واقعی X25519 به صورت محلی ساخته شد (در صورت عدم دسترسی مستقیم به API کلودفلر، هنگام اتصال قابل ثبت است).',
  };
}

async function fetchGithubActionsStatus(owner: string, repo: string): Promise<GithubActionsStatus> {
  const repoFullName = `${owner}/${repo}`;
  const actionsUrl = `https://github.com/${repoFullName}/actions`;
  const releasesUrl = `https://github.com/${repoFullName}/releases`;
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'Ramer-Workbench',
  };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);

  try {
    const [runsRes, relRes] = await Promise.all([
      fetch(`https://api.github.com/repos/${repoFullName}/actions/runs?per_page=5`, {
        headers,
        signal: controller.signal,
      }),
      fetch(`https://api.github.com/repos/${repoFullName}/releases/latest`, {
        headers,
        signal: controller.signal,
      }),
    ]);

    if (runsRes.status === 404) {
      return {
        repoFullName,
        actionsUrl,
        releasesUrl,
        runs: [],
        latestRelease: null,
        note: `مخزن ${repoFullName} هنوز در گیت‌هاب ساخته نشده یا خصوصی (Private) است. پس از Push کدها، بیلدها اینجا نمایش داده می‌شوند.`,
      };
    }

    const runsJson = runsRes.ok
      ? ((await runsRes.json()) as {
          workflow_runs?: Array<{
            id: number;
            name?: string;
            status?: string;
            conclusion?: string | null;
            html_url?: string;
            head_branch?: string;
            head_sha?: string;
            created_at?: string;
          }>;
        })
      : { workflow_runs: [] };

    const runs = (runsJson.workflow_runs || []).map((r) => ({
      id: r.id,
      name: r.name || 'Workflow',
      status: r.status || 'unknown',
      conclusion: r.conclusion ?? null,
      htmlUrl: r.html_url || actionsUrl,
      branch: r.head_branch || 'main',
      shortSha: (r.head_sha || '').slice(0, 7),
      createdAt: r.created_at || '',
    }));

    let latestRelease: GithubActionsStatus['latestRelease'] = null;
    if (relRes.ok) {
      const relJson = (await relRes.json()) as {
        tag_name?: string;
        name?: string;
        html_url?: string;
        assets?: Array<{
          name?: string;
          size?: number;
          browser_download_url?: string;
        }>;
      };
      latestRelease = {
        tagName: relJson.tag_name || '',
        name: relJson.name || relJson.tag_name || 'Release',
        htmlUrl: relJson.html_url || releasesUrl,
        assets: (relJson.assets || []).map((a) => ({
          name: a.name || 'artifact',
          sizeBytes: a.size || 0,
          downloadUrl: a.browser_download_url || releasesUrl,
        })),
      };
    }

    return {
      repoFullName,
      actionsUrl,
      releasesUrl,
      runs,
      latestRelease,
      note:
        runs.length > 0
          ? 'وضعیت زنده بیلدهای GitHub Actions دریافت شد. برای دانلود فایل‌های خروجی روی لینک بیلد کلیک کنید.'
          : 'مخزن پیدا شد ولی هنوز هیچ بیلد Actions در آن اجرا نشده است.',
    };
  } catch {
    return {
      repoFullName,
      actionsUrl,
      releasesUrl,
      runs: [],
      latestRelease: null,
      note: 'ارتباط با API عمومی گیت‌هاب برقرار نشد؛ می‌توانید مستقیماً صفحه Actions مخزن را در گیت‌هاب باز کنید.',
    };
  } finally {
    clearTimeout(timeout);
  }
}

const DNS_QTYPE_MAP: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  NULL: 10,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  CAA: 257,
};

function buildDnsWireQuery(domain: string, recordType: string): { id: number; packet: Buffer } {
  const id = crypto.randomInt(1, 65535);
  const cleanDomain =
    (domain || 'example.com')
      .trim()
      .replace(/^\.+|\.+$/g, '')
      .toLowerCase() || 'example.com';
  const labels = cleanDomain.split('.').filter(Boolean);
  const qnameParts: Buffer[] = [];
  for (const label of labels) {
    const buf = Buffer.from(label.slice(0, 63), 'ascii');
    qnameParts.push(Buffer.from([buf.length]), buf);
  }
  qnameParts.push(Buffer.from([0]));
  const qname = Buffer.concat(qnameParts);

  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // Standard query, Recursion Desired
  header.writeUInt16BE(1, 4); // QDCOUNT = 1

  const qtype = DNS_QTYPE_MAP[(recordType || 'TXT').toUpperCase()] || 16;
  const questionTail = Buffer.alloc(4);
  questionTail.writeUInt16BE(qtype, 0);
  questionTail.writeUInt16BE(1, 2); // IN class

  return { id, packet: Buffer.concat([header, qname, questionTail]) };
}

function parseResolverHostPort(rawResolver: string, defaultPort: number): { host: string; port: number } | null {
  const clean = rawResolver.trim().replace(/\/.*$/, '');
  if (!clean || clean.length > 255) return null;
  if (clean.startsWith('[')) {
    const m = clean.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
    if (!m) return null;
    const port = m[2] ? Number(m[2]) : defaultPort;
    return port >= 1 && port <= 65535 ? { host: m[1], port } : null;
  }
  const colonIdx = clean.lastIndexOf(':');
  if (colonIdx > 0 && clean.indexOf(':') === colonIdx) {
    const host = clean.slice(0, colonIdx).trim();
    const port = Number(clean.slice(colonIdx + 1).trim());
    return host && port >= 1 && port <= 65535 ? { host, port } : null;
  }
  return { host: clean, port: defaultPort };
}

async function fetchSafeSubscriptionUrl(initialUrl: string, customTitle?: string) {
  const result = await fetchWithPinnedDns(initialUrl, {
    method: 'GET',
    headers: {
      'User-Agent': 'v2rayNG/1.9.16',
      Accept: 'text/plain, */*',
    },
    timeoutMs: 16000,
    maxBytes: 12 * 1024 * 1024,
    maxRedirects: 3,
  });

  if (result.status < 200 || result.status >= 300) {
    throw new Error(`سرور اشتراک خطای HTTP ${result.status || 'نامشخص'} برگرداند.`);
  }

  const text = result.body.toString('utf8');
  const parsed = parseV2raySubscriptionPayload({
    url: initialUrl,
    body: text,
    customTitle,
    userinfoHeader: result.headers['subscription-userinfo'] ?? null,
    profileTitleHeader: result.headers['profile-title'] ?? null,
    updateIntervalHeader: result.headers['profile-update-interval'] ?? null,
    contentDispositionHeader: result.headers['content-disposition'] ?? null,
  });
  if (!parsed.ok) {
    throw new Error(parsed.error);
  }
  return {
    ok: true,
    skippedCount: parsed.skippedCount,
    subscription: parsed.subscription,
  };
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 'loopback');
  app.use(express.json({ limit: '32kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'ramer-workbench' });
  });

  app.get('/api/session', createRateLimitMiddleware(sessionLimiter), (req, res) => {
    if (
      isCrossSiteRequest({
        secFetchSite: req.get('sec-fetch-site'),
        origin: req.get('origin'),
        host: req.get('host'),
      })
    ) {
      res.status(403).json({ error: 'درخواست بین‌دامنه‌ای مجاز نیست.' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      token: mintSessionToken(EPHEMERAL_SESSION_SECRET),
    });
  });

  app.post('/api/warp/register', requireApiAuth, createRateLimitMiddleware(warpLimiter), async (_req, res) => {
    try {
      const creds = await registerWarpAccount();
      res.json(creds);
    } catch {
      res.status(500).json({
        error: 'خطا در ساخت کلید Aether',
      });
    }
  });

  app.get('/api/github/actions', requireApiAuth, createRateLimitMiddleware(githubLimiter), async (req, res) => {
    const owner = String(req.query.owner || '').trim();
    const repo = String(req.query.repo || '').trim();
    if (!GITHUB_SLUG_RE.test(owner) || !GITHUB_SLUG_RE.test(repo)) {
      res.status(400).json({
        error: 'نام کاربری (Owner) یا نام مخزن (Repo) گیت‌هاب معتبر نیست.',
      });
      return;
    }
    const status = await fetchGithubActionsStatus(owner, repo);
    res.json(status);
  });

  app.post('/api/subscription/fetch', requireApiAuth, createRateLimitMiddleware(subLimiter), async (req, res) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    const customTitle =
      typeof req.body?.customTitle === 'string' ? req.body.customTitle.trim().slice(0, 80) : '';
    if (!rawUrl || rawUrl.length > 2048) {
      res.status(400).json({ error: 'لینک اشتراک (Subscription URL) معتبر نیست.' });
      return;
    }
    if (!subConcurrency.acquire()) {
      res.status(429).json({ error: 'درخواست‌های دریافت اشتراک در صف هستند؛ کمی بعد تلاش کنید.' });
      return;
    }
    try {
      const payload = await fetchSafeSubscriptionUrl(rawUrl, customTitle || undefined);
      res.json(payload);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'خطا در دریافت لینک اشتراک';
      res.status(400).json({ error: msg });
    } finally {
      subConcurrency.release();
    }
  });

  app.post('/api/proxy/tcping', requireApiAuth, createRateLimitMiddleware(tcpingLimiter), async (req, res) => {
    const rawHost = typeof req.body?.host === 'string' ? req.body.host.trim() : '';
    const host = rawHost.replace(/^\[|\]$/g, '');
    const port = Math.trunc(Number(req.body?.port || 0));
    if (!host || host.length > 253 || !Number.isInteger(port) || port < 1 || port > 65535) {
      res.status(400).json({ ok: false, delayMs: -1, error: 'آدرس نامعتبر' });
      return;
    }
    if (isDisallowedHostname(host)) {
      res.status(400).json({ ok: false, delayMs: -1, error: 'آدرس داخلی' });
      return;
    }
    if (!tcpingConcurrency.acquire()) {
      res.status(429).json({ ok: false, delayMs: -1, error: 'محدودیت همزمانی تست پینگ' });
      return;
    }
    try {
      let connectIp = host;
      if (net.isIP(host)) {
        if (isDisallowedIpAddress(host)) {
          res.status(400).json({ ok: false, delayMs: -1, error: 'آی‌پی خصوصی' });
          return;
        }
      } else {
        try {
          const resolved = await dns.lookup(host, { all: true });
          const allowed = resolved.find((r) => !isDisallowedIpAddress(r.address));
          if (!allowed) {
            res.status(400).json({ ok: false, delayMs: -1, error: 'مسدود' });
            return;
          }
          connectIp = allowed.address;
        } catch {
          res.json({ ok: false, delayMs: -1, error: 'خطای DNS' });
          return;
        }
      }

      await new Promise<void>((resolve) => {
        const startedAt = Date.now();
        const socket = net.createConnection({ host: connectIp, port });
        let finished = false;
        const done = (ok: boolean, error?: string) => {
          if (finished) return;
          finished = true;
          socket.destroy();
          res.json({ ok, delayMs: ok ? Math.max(1, Date.now() - startedAt) : -1, error });
          resolve();
        };
        socket.setTimeout(3200);
        socket.once('connect', () => done(true));
        socket.once('timeout', () => done(false, 'تایم‌اوت'));
        socket.once('error', () => done(false, 'خطا'));
      });
    } finally {
      tcpingConcurrency.release();
    }
  });

  app.post('/api/dns/ping', requireApiAuth, createRateLimitMiddleware(dnsPingLimiter), async (req, res) => {
    const rawResolver = typeof req.body?.resolver === 'string' ? req.body.resolver.trim() : '';
    const domainRaw =
      typeof req.body?.domain === 'string' && req.body.domain.trim()
        ? req.body.domain.trim()
        : 'google.com';
    if (!DNS_DOMAIN_RE.test(domainRaw)) {
      res.status(400).json({ ok: false, delayMs: -1, error: 'نام دامنه تست نامعتبر است.' });
      return;
    }
    const recordType =
      typeof req.body?.recordType === 'string' && req.body.recordType.trim()
        ? req.body.recordType.trim().toUpperCase()
        : 'TXT';
    if (!Object.prototype.hasOwnProperty.call(DNS_QTYPE_MAP, recordType)) {
      res.status(400).json({ ok: false, delayMs: -1, error: 'نوع رکورد DNS مجاز نیست.' });
      return;
    }
    const transportRaw =
      typeof req.body?.transport === 'string' ? req.body.transport.trim().toLowerCase() : 'udp';
    const transport = transportRaw === 'doh' || transportRaw === 'dot' || transportRaw === 'tcp' ? transportRaw : 'udp';
    const dohUrl = typeof req.body?.dohUrl === 'string' ? req.body.dohUrl.trim() : '';
    if (dohUrl.length > 1024) {
      res.status(400).json({ ok: false, delayMs: -1, transport: 'doh', error: 'آدرس DoH طولانی است.' });
      return;
    }

    if (!dnsPingConcurrency.acquire()) {
      res.status(429).json({ ok: false, delayMs: -1, transport, error: 'محدودیت همزمانی تست DNS' });
      return;
    }

    try {
      const probeLabel = `p${crypto.randomInt(1000, 9999)}.${domainRaw.replace(/^\.+|\.+$/g, '')}`;
      const { id, packet } = buildDnsWireQuery(probeLabel, recordType);

      if (transport === 'doh') {
        const targetUrl = dohUrl || 'https://1.1.1.1/dns-query';
        const startedAt = Date.now();
        try {
          const dohRes = await fetchWithPinnedDns(targetUrl, {
            method: 'POST',
            requireHttps: true,
            timeoutMs: 3500,
            maxBytes: 64 * 1024,
            maxRedirects: 0,
            headers: {
              'Content-Type': 'application/dns-message',
              Accept: 'application/dns-message',
            },
            body: packet,
          });
          if (dohRes.status < 200 || dohRes.status >= 300) {
            res.json({ ok: false, delayMs: -1, transport: 'doh', error: `HTTP ${dohRes.status}` });
            return;
          }
          if (dohRes.body.length < 12) {
            res.json({ ok: false, delayMs: -1, transport: 'doh', error: 'پاسخ ناقص' });
            return;
          }
          const rcode = dohRes.body.readUInt16BE(2) & 0x0f;
          res.json({ ok: true, delayMs: Math.max(1, Date.now() - startedAt), transport: 'doh', rcode });
        } catch (err) {
          res.json({
            ok: false,
            delayMs: -1,
            transport: 'doh',
            error: err instanceof Error ? err.message : 'تایم‌اوت DoH',
          });
        }
        return;
      }

      const defaultPort = transport === 'dot' ? 853 : 53;
      const target = parseResolverHostPort(rawResolver || '1.1.1.1', defaultPort);
      if (!target) {
        res.status(400).json({ ok: false, delayMs: -1, transport, error: 'آدرس ریزالور نامعتبر' });
        return;
      }
      if (isDisallowedHostname(target.host)) {
        res.status(400).json({ ok: false, delayMs: -1, transport, error: 'آدرس داخلی' });
        return;
      }
      let resolverIp = target.host;
      if (net.isIP(resolverIp)) {
        if (isDisallowedIpAddress(resolverIp, true)) {
          res.status(400).json({ ok: false, delayMs: -1, transport, error: 'آی‌پی خصوصی' });
          return;
        }
      } else {
        try {
          const resolved = await dns.lookup(resolverIp, { all: true });
          const allowed = resolved.find((r) => !isDisallowedIpAddress(r.address, true));
          if (!allowed) {
            res.status(400).json({ ok: false, delayMs: -1, transport, error: 'مسدود' });
            return;
          }
          resolverIp = allowed.address;
        } catch {
          res.json({ ok: false, delayMs: -1, transport, error: 'خطای DNS' });
          return;
        }
      }

      if (transport === 'dot' || transport === 'tcp') {
        await new Promise<void>((resolve) => {
          const startedAt = Date.now();
          const framed = Buffer.alloc(2 + packet.length);
          framed.writeUInt16BE(packet.length, 0);
          packet.copy(framed, 2);
          const sock =
            transport === 'dot'
              ? tls.connect({
                  host: resolverIp,
                  port: target.port,
                  servername: net.isIP(target.host) ? undefined : target.host,
                  rejectUnauthorized: true,
                  checkServerIdentity: (_host, cert) => checkTlsIpOrHostnameIdentity(target.host, cert),
                })
              : net.createConnection({ host: resolverIp, port: target.port });
          let finished = false;
          const chunks: Buffer[] = [];
          const finish = (ok: boolean, rcode = -1, error?: string) => {
            if (finished) return;
            finished = true;
            sock.destroy();
            res.json({ ok, delayMs: ok ? Math.max(1, Date.now() - startedAt) : -1, transport, rcode, error });
            resolve();
          };
          sock.setTimeout(3200);
          sock.once(transport === 'dot' ? 'secureConnect' : 'connect', () => {
            sock.write(framed);
          });
          sock.on('data', (chunk) => {
            chunks.push(chunk);
            const merged = Buffer.concat(chunks);
            if (merged.length >= 14) {
              const respId = merged.readUInt16BE(2);
              const rcode = merged.readUInt16BE(4) & 0x0f;
              if (respId === id || merged.length >= 14) {
                finish(true, rcode);
              }
            }
          });
          sock.once('timeout', () => finish(false, -1, 'تایم‌اوت'));
          sock.once('error', () => finish(false, -1, 'خطای اتصال'));
        });
        return;
      }

      await new Promise<void>((resolve) => {
        const sock = dgram.createSocket(net.isIPv6(resolverIp) ? 'udp6' : 'udp4');
        let finished = false;
        const startedAt = Date.now();
        const finish = (ok: boolean, rcode = -1, error?: string) => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          try {
            sock.close();
          } catch {
            // ignore
          }
          res.json({ ok, delayMs: ok ? Math.max(1, Date.now() - startedAt) : -1, transport: 'udp', rcode, error });
          resolve();
        };
        const timer = setTimeout(() => finish(false, -1, 'تایم‌اوت'), 3000);
        sock.once('error', () => finish(false, -1, 'خطای UDP'));
        sock.on('message', (msg) => {
          if (msg.length >= 12 && msg.readUInt16BE(0) === id) {
            const rcode = msg.readUInt16BE(2) & 0x0f;
            finish(true, rcode);
          }
        });
        sock.send(packet, target.port, resolverIp, (err) => {
          if (err) finish(false, -1, 'خطای ارسال');
        });
      });
    } finally {
      dnsPingConcurrency.release();
    }
  });

  app.post('/api/export-repo', requireApiAuth, createRateLimitMiddleware(exportLimiter), (req, res) => {
    const body = (req.body || {}) as Partial<GithubBuildConfig>;
    const config: GithubBuildConfig = {
      githubOwner:
        typeof body.githubOwner === 'string' && body.githubOwner.trim()
          ? body.githubOwner.trim().slice(0, 100)
          : 'your-username',
      githubRepo:
        typeof body.githubRepo === 'string' && body.githubRepo.trim()
          ? body.githubRepo.trim().slice(0, 100)
          : 'ramer',
      appName: typeof body.appName === 'string' && body.appName.trim() ? body.appName.trim().slice(0, 64) : 'Ramer',
      packageId:
        typeof body.packageId === 'string' && body.packageId.trim()
          ? body.packageId.trim().slice(0, 128)
          : 'org.ramer.client',
      version: typeof body.version === 'string' && body.version.trim() ? body.version.trim().slice(0, 32) : '1.0.0',
      includeAndroidApk: body.includeAndroidApk !== false,
      defaultRegime:
        body.defaultRegime === 'masque' ||
        body.defaultRegime === 'auto' ||
        body.defaultRegime === 'mci' ||
        body.defaultRegime === 'extreme' ||
        body.defaultRegime === 'standard' ||
        body.defaultRegime === 'normal' ||
        body.defaultRegime === 'severe' ||
        body.defaultRegime === 'blackout'
          ? body.defaultRegime
          : 'masque',
    };

    const files = generateGithubRepoFiles(config);
    const zipBytes = buildZipArchive(
      files.map((f) => ({ path: f.path, content: f.content, isBase64: f.isBase64 }))
    );
    const filename = `${config.appName.toLowerCase().replace(/[^a-z0-9-_]+/g, '-')}-source-template.zip`;

    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(Buffer.from(zipBytes));
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`Ramer server listening on http://localhost:${port}`);
  });
}

startServer();
