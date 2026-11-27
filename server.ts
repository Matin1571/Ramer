import crypto from 'node:crypto';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import type {
  GithubActionsStatus,
  GithubBuildConfig,
  WarpAccountCredentials,
} from './src/types/ramer';
import { generateGithubRepoFiles } from './src/utils/githubTemplates';
import { buildZipArchive } from './src/utils/zipBuilder';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLOUDFLARE_WARP_PEER_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const GITHUB_SLUG_RE = /^[a-zA-Z0-9._-]{1,100}$/;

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

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'ramer-workbench' });
  });

  app.post('/api/warp/register', async (_req, res) => {
    try {
      const creds = await registerWarpAccount();
      res.json(creds);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'خطا در ساخت کلید Aether',
      });
    }
  });

  app.get('/api/github/actions', async (req, res) => {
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

  app.post('/api/export-repo', (req, res) => {
    const body = (req.body || {}) as Partial<GithubBuildConfig>;
    const config: GithubBuildConfig = {
      githubOwner:
        typeof body.githubOwner === 'string' && body.githubOwner.trim()
          ? body.githubOwner.trim()
          : 'your-username',
      githubRepo:
        typeof body.githubRepo === 'string' && body.githubRepo.trim()
          ? body.githubRepo.trim()
          : 'ramer',
      appName: typeof body.appName === 'string' && body.appName.trim() ? body.appName.trim() : 'Ramer',
      packageId:
        typeof body.packageId === 'string' && body.packageId.trim()
          ? body.packageId.trim()
          : 'org.ramer.client',
      version: typeof body.version === 'string' && body.version.trim() ? body.version.trim() : '1.0.0',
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
