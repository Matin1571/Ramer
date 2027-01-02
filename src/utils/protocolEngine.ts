import type {
  BlackoutDnsConfig,
  DnsEngineType,
  DnsTunnelProfile,
  FreeV2rayRepo,
  HardenerOptions,
  LegacyServerInput,
  ParsedProxyUri,
  ProxyModeSettings,
  PsiphonConfig,
  SafetyAuditResult,
  SafetyGuardrails,
  SavedDnsTunnelProfile,
  SubscriptionStatus,
  ThreatRegime,
  V2raySubscriptionItem,
  V2raySubscriptionMetrics,
  V2raySubscriptionUserInfo,
  WarpAccountCredentials,
  WarpProfileRequest,
} from '../types/ramer';

export const TELEGRAM_CHANNEL_URL = 'https://t.me/RamAINews';
export const X_CHANNEL_URL = 'https://x.com/Ram_Newss';
export const TRON_DONATE_ADDRESS = 'TTZUsqLA9kb9iYNhSGEVnFdGYTvw6E9pSz';
export const DEFAULT_QPS_PER_RESOLVER = 4;
export const MAX_QPS_PER_RESOLVER = 10;

export const DEFAULT_PROXY_SETTINGS: ProxyModeSettings = {
  connectionMode: 'vpn',
  listenIp: '127.0.0.1',
  socksPort: 10808,
  httpPort: 10809,
  authUser: '',
  authPass: '',
};

export const IRAN_CUSTOM_FLAG_SVG_URL =
  'https://flagofiran.com/files/flag-of-iran-emoji-toss-face.svg';

export const FREE_V2RAY_REPOS: FreeV2rayRepo[] = [
  {
    id: 'homayoun',
    title: 'Homayoun (همایون · پیشنهادی)',
    subtitle: 'مخزن پیشنهادی · تا ۲۵ سرور سالم و پایدار گیت‌هاب از HomayounConfigs',
    url: 'https://raw.githubusercontent.com/HnCgs/HomayounConfigs/main/configs.txt',
  },
  {
    id: 'anonymous',
    title: 'انونیموس (Anonymous · پیشنهادی)',
    subtitle: 'مخزن پیشنهادی · تجمیع چندمنبعی پرسرعت تا ۲۵ سرور پایدار (4n0nymou3)',
    url: 'https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt',
  },
  {
    id: 'ebrasha-public',
    title: 'EbraSha (لیست عمومی اصلی)',
    subtitle: 'مجموعه جامع کانفیگ‌های رایگان تا ۲۵ سرور پایدار (All_Configs_Sub)',
    url: 'https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt',
  },
  {
    id: 'mahsanet',
    title: 'مهسانت (MahsaFreeConfig)',
    subtitle: 'اشتراک بهینه‌شده ویژه اپراتورهای ایران تا ۲۵ سرور پایدار',
    url: 'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_1.txt',
  },
  {
    id: 'ircf',
    title: 'Ircf',
    subtitle: 'مجموعه کامل کانفیگ‌های رایگان تا ۲۵ سرور پایدار (SoliSpirit / all_configs)',
    url: 'https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/refs/heads/main/all_configs.txt',
  },
  {
    id: '0xradikal-top100',
    title: '0xRadikal (۱۰۰ کانفیگ برتر)',
    subtitle: 'تا ۲۵ سرور برگزیده و پایدار از ۱۰۰ کانفیگ برتر 0xRadikal / Free-v2ray-Configs',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt',
  },
  {
    id: '0xradikal-all',
    title: '0xRadikal (کل کانفیگ‌ها / Base64)',
    subtitle: 'کشف و ذخیره تا ۲۵ سرور پایدار از مخزن کامل Base64 / Free-v2ray-Configs',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs_base64.txt',
  },
  {
    id: 'barry-far',
    title: 'باری‌فار (Barry-Far)',
    subtitle: 'کانفیگ‌های پرسرعت و متنوع تا ۲۵ سرور پایدار گیت‌هاب (Sub1)',
    url: 'https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt',
  },
];

export const RECOMMENDED_FREE_REPO_IDS = new Set(['homayoun', 'anonymous']);

export function isRecommendedFreeRepoId(repoId: string): boolean {
  return RECOMMENDED_FREE_REPO_IDS.has(repoId);
}

export function getFreeRepoTargetPoolSize(_repoId: string): number {
  return 25;
}

export function parsePingDelayMs(label?: string): number | null {
  if (!label) return null;
  const trimmed = label.trim();
  if (!trimmed || trimmed === '...') return null;
  const m = trimmed.match(/(\d{1,6})\s*ms/i);
  if (!m) return null;
  const val = Number(m[1]);
  return Number.isFinite(val) && val > 0 ? val : null;
}

export function isFailedPingLabel(label?: string): boolean {
  if (!label) return false;
  const trimmed = label.trim();
  if (!trimmed || trimmed === '...') return false;
  if (parsePingDelayMs(trimmed) !== null) return false;
  return /خطا|تایم|نامعتبر|بسته|ناقص|error|fail|timeout|invalid/i.test(trimmed);
}

export function sortItemsByPing<T>(
  items: readonly T[],
  getLabel: (item: T) => string | undefined
): T[] {
  return items
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => {
      const la = getLabel(a.item);
      const lb = getLabel(b.item);
      const da = parsePingDelayMs(la);
      const db = parsePingDelayMs(lb);
      if (da !== null && db !== null) return da !== db ? da - db : a.idx - b.idx;
      if (da !== null) return -1;
      if (db !== null) return 1;
      const fa = isFailedPingLabel(la);
      const fb = isFailedPingLabel(lb);
      if (fa !== fb) return fa ? 1 : -1;
      return a.idx - b.idx;
    })
    .map((entry) => entry.item);
}

export function removeFailedItems<T>(
  items: readonly T[],
  getLabel: (item: T) => string | undefined
): T[] {
  return items.filter((item) => !isFailedPingLabel(getLabel(item)));
}

export function dedupeByKey<T>(
  items: readonly T[],
  getKey: (item: T) => string
): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  for (const item of items) {
    const key = getKey(item);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(item);
    }
  }
  return out;
}

export function customizeDnsSearchResults(
  results: readonly import('../types/ramer').DnsResolverSearchResult[],
  action: 'sort-rtt' | 'sort-verified-rtt' | 'remove-slow' | 'remove-fast250' | 'remove-unverified' | 'dedupe'
): import('../types/ramer').DnsResolverSearchResult[] {
  const deduped = dedupeByKey(results, (r) => r.addr.trim().split(':')[0].toLowerCase());
  switch (action) {
    case 'dedupe':
      return deduped;
    case 'sort-rtt':
      return [...deduped].sort((a, b) => (a.rttMs || 99999) - (b.rttMs || 99999));
    case 'sort-verified-rtt':
      return [...deduped].sort((a, b) => {
        if (a.verified !== b.verified) return a.verified ? -1 : 1;
        return (a.rttMs || 99999) - (b.rttMs || 99999);
      });
    case 'remove-fast250':
      return deduped.filter((r) => r.responding !== false && r.rttMs > 0 && r.rttMs <= 250);
    case 'remove-slow':
      return deduped.filter((r) => r.responding !== false && r.rttMs > 0 && r.rttMs <= 500);
    case 'remove-unverified':
      return deduped.filter((r) => r.verified);
    default:
      return deduped;
  }
}

export function removeSearchResolverByAddr(
  results: readonly import('../types/ramer').DnsResolverSearchResult[],
  addrToRemove: string
): import('../types/ramer').DnsResolverSearchResult[] {
  const target = addrToRemove.trim().split(':')[0].toLowerCase();
  return results.filter((r) => r.addr.trim().split(':')[0].toLowerCase() !== target);
}

export function updateSearchResolverProbeResult(
  results: readonly import('../types/ramer').DnsResolverSearchResult[],
  addr: string,
  probe: { ok: boolean; rttMs?: number; verified?: boolean }
): import('../types/ramer').DnsResolverSearchResult[] {
  const target = addr.trim().split(':')[0].toLowerCase();
  return results.map((r) => {
    if (r.addr.trim().split(':')[0].toLowerCase() !== target) return r;
    if (probe.ok) {
      return {
        ...r,
        rttMs: probe.rttMs && probe.rttMs > 0 ? probe.rttMs : r.rttMs,
        verified: probe.verified ?? true,
        responding: true,
      };
    }
    return {
      ...r,
      verified: false,
      responding: false,
    };
  });
}

export const CLEAN_WARP_ENDPOINTS = [
  { ip: '162.159.199.186', port: 443, family: 'IPv4', label: 'Cloudflare Clean MASQUE 199.186' },
  { ip: '162.159.198.183', port: 443, family: 'IPv4', label: 'Cloudflare Clean MASQUE 198.183' },
  { ip: '162.159.198.206', port: 443, family: 'IPv4', label: 'Cloudflare Clean MASQUE 198.206' },
  { ip: '162.159.198.2', port: 443, family: 'IPv4', label: 'Cloudflare MASQUE Seed 198.2' },
  { ip: '162.159.199.2', port: 443, family: 'IPv4', label: 'Cloudflare MASQUE Seed 199.2' },
  { ip: '162.159.198.111', port: 443, family: 'IPv4', label: 'Cloudflare Clean MASQUE 198.111' },
  { ip: '162.159.199.161', port: 443, family: 'IPv4', label: 'Cloudflare Clean MASQUE 199.161' },
  { ip: '188.114.97.3', port: 443, family: 'IPv4', label: 'Cloudflare Anycast EU-Central' },
  { ip: '162.159.192.1', port: 443, family: 'IPv4', label: 'Cloudflare Clean Engage 192.1' },
  { ip: '104.28.214.161', port: 443, family: 'IPv4', label: 'Cloudflare Clean MASQUE 443' },
  { ip: '162.159.198.198', port: 854, family: 'IPv4', label: 'Clean Edge 198.198:854' },
  { ip: '162.159.199.13', port: 500, family: 'IPv4', label: 'Clean Edge 199.13:500' },
  { ip: '162.159.198.193', port: 500, family: 'IPv4', label: 'Clean Edge 198.193:500' },
  { ip: '162.159.199.161', port: 894, family: 'IPv4', label: 'Clean Edge 199.161:894' },
  { ip: '162.159.199.192', port: 880, family: 'IPv4', label: 'Clean Edge 199.192:880' },
  { ip: '188.114.96.12', port: 443, family: 'IPv4', label: 'Cloudflare Anycast Clean Pool' },
  { ip: '[2606:4700:d0::a29f:c6b7]', port: 443, family: 'IPv6', label: 'IPv6 MASQUE Anycast c6b7' },
  { ip: '[2606:4700:d0::a29f:c001]', port: 443, family: 'IPv6', label: 'IPv6 MASQUE Anycast c001' },
  { ip: '[2606:4700:d1::a29f:c001]', port: 443, family: 'IPv6', label: 'IPv6 MASQUE Anycast d1' },
  { ip: '2606:4700:103::1', port: 443, family: 'IPv6', label: 'Cloudflare MASQUE IPv6 Edge' },
] as const;

export const DEFAULT_DOMESTIC_RESOLVERS = [
  '178.22.122.100',
  '185.51.200.2',
  '10.202.10.202',
  '1.1.1.1',
  '8.8.8.8',
  '9.9.9.9',
];

export const FREE_V2RAY_WARNING_TEXT =
  '🚨 هشدار: کانفیگ‌های این مخزن های رایگان و موارد مشابه، از منابع آنلاین عمومی دستچین شده، بدون مالک/مدیر مشخص بوده، و همچنین شرایط حریم خصوصی مشخصی ندارند.\nبرخی کانفیگ‌ها حتی رمزنگاری هم ندارند.\nهنگام استفاده از سایت‌های حساس، از جمله صرافی، به این موارد توجه کنید و سازنده این اپلیکیشن هیچ مسئولیتی در قبال این مخزن ها ندارد.';

export const MASQUE_WHITELIST_SNIS = [
  'chatgpt.com', 'speedtest.net', 'npmjs.com', 'researchgate.net', 'hcaptcha.com', 'github.com',
  'chess.com', 'cloudflareinsights.com', 'grok.com', 'elsevier.com', 'qaraati.ir', 'iranva.ir',
  'app.hubspot.com', 'masterwow.ir', 'ilovepdf.com', 'tgju.org', 'sciencedirect.com', 'hyundai.com',
  'verizon.com', 'scopus.com', 'tandfonline.com', 'yahoo.com', 'samsung.com', 'speed.cloudflare.com',
  'one.one.one.one', 'cloudflare-ipfs.com', 'workers.dev', 'pages.dev', 'r2.dev', 'trycloudflare.com',
  'challenges.cloudflare.com', 'cdnjs.cloudflare.com', 'radar.cloudflare.com', 'developers.cloudflare.com', 'blog.cloudflare.com', 'dash.cloudflare.com',
  'pages.cloudflare.com', 'cloudflarestatus.com', 'imagedelivery.net', 'cf-ipfs.com', 'cloudflare.net', 'jsdelivr.net',
  'cdn.jsdelivr.net', 'unpkg.com', 'cdnjs.com', 'esm.sh', 'skypack.dev', 'fastly.net',
  'akamai.com', 'akamaized.net', 'edgekey.net', 'edgesuite.net', 'gcore.com', 'bunny.net',
  'bunnycdn.com', 'keycdn.com', 'stackpath.com', 'fast.com', 'nperf.com', 'ookla.com',
  'speedsmart.net', 'testmy.net', 'openspeedtest.com', 'librespeed.org', 'measurementlab.net', 'turnstile.com',
  'arkoselabs.com', 'geetest.com', 'friendlycaptcha.com', 'mcaptcha.org', 'datadome.co', 'perimeterx.com',
  'imperva.com', 'incapsula.com', 'sucuri.net', 'quad9.net', 'nextdns.io', 'controld.com',
  'adguard-dns.io', 'cleanbrowsing.org', 'openai.com', 'platform.openai.com', 'cdn.openai.com', 'claude.ai',
  'anthropic.com', 'perplexity.ai', 'poe.com', 'you.com', 'huggingface.co', 'replicate.com',
  'groq.com', 'together.ai', 'mistral.ai', 'cohere.com', 'stability.ai', 'runwayml.com',
  'elevenlabs.io', 'deepseek.com', 'qwen.ai', 'x.ai', 'cursor.com', 'replit.com',
  'vercel.com', 'netlify.com', 'render.com', 'fly.io', 'railway.app', 'supabase.com',
  'appwrite.io', 'neon.tech', 'planetscale.com', 'turso.tech', 'upstash.com', 'convex.dev',
  'deno.land', 'deno.com', 'jsr.io', 'bun.sh', 'val.town', 'glitch.com',
  'codepen.io', 'jsfiddle.net', 'codesandbox.io', 'stackblitz.com', 'observablehq.com', 'kaggle.com',
  'colab.research.google.com', 'hubspot.com', 'hsforms.com', 'intercom.com', 'zendesk.com', 'freshdesk.com',
  'crisp.chat', 'tawk.to', 'drift.com', 'smallpdf.com', 'pdf24.org', 'sejda.com',
  'pdfcandy.com', 'docupub.com', 'sodapdf.com', 'foxit.com', 'nitro.com', 'pdfgear.com',
  'tinypng.com', 'squoosh.app', 'remove.bg', 'photopea.com', 'canva.com', 'figma.com',
  'miro.com', 'notion.so', 'notion.site', 'airtable.com', 'coda.io', 'clickup.com',
  'trello.com', 'asana.com', 'monday.com', 'linear.app', 'atlassian.com', 'bitbucket.org',
  'gitlab.com', 'gitea.com', 'codeberg.org', 'sourceforge.net', 'launchpad.net', 'savannah.gnu.org',
  'sr.ht', 'fossies.org', 'git-scm.com', 'github.io', 'pages.github.com', 'raw.githubusercontent.com',
  'api.github.com', 'gist.github.com', 'githubstatus.com', 'statuspage.io', 'uptime.com', 'uptimerobot.com',
  'betterstack.com', 'sentry.io', 'datadoghq.com', 'newrelic.com', 'dynatrace.com', 'splunk.com',
  'elastic.co', 'grafana.com', 'prometheus.io', 'postman.com', 'insomnia.rest', 'swagger.io',
  'openapi.org', 'graphql.org', 'apollographql.com', 'prisma.io', 'drizzle.team', 'typeorm.io',
  'sequelize.org', 'sqlalchemy.org', 'hibernate.org', 'djangoproject.com', 'palletsprojects.com', 'fastapi.tiangolo.com',
  'flask.palletsprojects.com', 'rubyonrails.org', 'laravel.com', 'symfony.com', 'spring.io', 'quarkus.io',
  'micronaut.io', 'vertx.io', 'ktor.io', 'phoenixframework.org', 'elixir-lang.org', 'erlang.org',
  'nestjs.com', 'expressjs.com', 'fastify.dev', 'hono.dev', 'trpc.io', 'zod.dev',
  'tanstack.com', 'redux.js.org', 'zustand-demo.pmnd.rs', 'mobx.js.org', 'pinia.vuejs.org', 'pypi.org',
  'files.pythonhosted.org', 'crates.io', 'static.crates.io', 'rubygems.org', 'packagist.org', 'nuget.org',
  'pkg.go.dev', 'proxy.golang.org', 'sum.golang.org', 'nodejs.org', 'python.org', 'rust-lang.org',
  'golang.org', 'go.dev', 'typescriptlang.org', 'kotlinlang.org', 'swift.org', 'dart.dev',
  'flutter.dev', 'react.dev', 'vuejs.org', 'angular.dev', 'svelte.dev', 'nextjs.org',
  'nuxt.com', 'astro.build', 'vitejs.dev', 'webpack.js.org', 'rollupjs.org', 'esbuild.github.io',
  'parceljs.org', 'turborepo.com', 'nx.dev', 'pnpm.io', 'yarnpkg.com', 'npmjs.org',
  'bower.io', 'gradle.org', 'maven.apache.org', 'mvnrepository.com', 'jitpack.io', 'clojars.org',
  'hex.pm', 'hackage.haskell.org', 'haskell.org', 'scala-lang.org', 'ocaml.org', 'opam.ocaml.org',
  'cpan.org', 'metacpan.org', 'ctan.org', 'lua.org', 'luarocks.org', 'ziglang.org',
  'nim-lang.org', 'crystal-lang.org', 'dlang.org', 'fortran-lang.org', 'julialang.org', 'r-project.org',
  'posit.co', 'anaconda.com', 'conda.io', 'conda-forge.org', 'jupyter.org', 'tensorflow.org',
  'pytorch.org', 'scikit-learn.org', 'keras.io', 'numpy.org', 'pandas.pydata.org', 'scipy.org',
  'matplotlib.org', 'plotly.com', 'bokeh.org', 'streamlit.io', 'gradio.app', 'langchain.com',
  'llamaindex.ai', 'pinecone.io', 'weaviate.io', 'qdrant.tech', 'milvus.io', 'trychroma.com',
  'tailwindcss.com', 'getbootstrap.com', 'jquery.com', 'fontawesome.com', 'lucide.dev', 'iconify.design',
  'heroicons.com', 'radix-ui.com', 'ui.shadcn.com', 'mui.com', 'ant.design', 'chakra-ui.com',
  'mantine.dev', 'daisyui.com', 'headlessui.com', 'docker.com', 'hub.docker.com', 'ghcr.io',
  'quay.io', 'kubernetes.io', 'helm.sh', 'terraform.io', 'opentofu.org', 'ansible.com',
  'vagrantup.com', 'packer.io', 'consul.io', 'vaultproject.io', 'nomadproject.io', 'hashicorp.com',
  'pulumi.com', 'crossplane.io', 'argo-cd.readthedocs.io', 'fluxcd.io', 'istio.io', 'linkerd.io',
  'cilium.io', 'calicoproject.org', 'rancher.com', 'portainer.io', 'openshift.com', 'nixos.org',
  'nixos.wiki', 'guix.gnu.org', 'brew.sh', 'chocolatey.org', 'scoop.sh', 'snapcraft.io',
  'flathub.org', 'appimage.org', 'ubuntu.com', 'debian.org', 'fedoraproject.org', 'archlinux.org',
  'opensuse.org', 'alpinelinux.org', 'gentoo.org', 'manjaro.org', 'rockylinux.org', 'almalinux.org',
  'kernel.org', 'gnu.org', 'fsf.org', 'apache.org', 'nginx.org', 'haproxy.org',
  'caddyserver.com', 'traefik.io', 'envoyproxy.io', 'openssl.org', 'letsencrypt.org', 'certbot.eff.org',
  'icann.org', 'iana.org', 'ietf.org', 'w3.org', 'unicode.org', 'iso.org',
  'ieee.org', 'acm.org', 'stackoverflow.com', 'stackexchange.com', 'superuser.com', 'serverfault.com',
  'askubuntu.com', 'mathoverflow.net', 'developer.mozilla.org', 'developer.apple.com', 'developer.android.com', 'learn.microsoft.com',
  'dotnet.microsoft.com', 'code.visualstudio.com', 'jetbrains.com', 'sublimetext.com', 'neovim.io', 'vim.org',
  'emacs.org', 'eclipse.org', 'redis.io', 'valkey.io', 'memcached.org', 'mongodb.com',
  'postgresql.org', 'mysql.com', 'mariadb.org', 'sqlite.org', 'cockroachlabs.com', 'yugabyte.com',
  'pingcap.com', 'clickhouse.com', 'duckdb.org', 'scylladb.com', 'neo4j.com', 'influxdata.com',
  'timescale.com', 'questdb.io', 'victoriametrics.com', 'minio.io', 'ceph.io', 'longhorn.io',
  'sonarqube.org', 'sonarsource.com', 'snyk.io', 'codecov.io', 'coveralls.io', 'codacy.com',
  'codeclimate.com', 'circleci.com', 'buildkite.com', 'cypress.io', 'playwright.dev', 'selenium.dev',
  'puppeteer.dev', 'k6.io', 'locust.io', 'jmeter.apache.org', 'gatling.io', 'web.dev',
  'caniuse.com', 'css-tricks.com', 'smashingmagazine.com', 'alistapart.com', 'refactoring.guru', 'martinfowler.com',
  'leetcode.com', 'hackerrank.com', 'codeforces.com', 'atcoder.jp', 'exercism.org', 'freecodecamp.org',
  'w3schools.com', 'geeksforgeeks.org', 'tutorialspoint.com', 'javatpoint.com', 'baeldung.com', 'realpython.com',
  'digitalocean.com', 'linode.com', 'vultr.com', 'hetzner.com', 'ovhcloud.com', 'scaleway.com',
  'upcloud.com', 'ionos.com', 'contabo.com', 'namecheap.com', 'porkbun.com', 'godaddy.com',
  'gandi.net', 'hover.com', 'dynadot.com', 'whois.com', 'dnschecker.org', 'whatsmydns.net',
  'mxtoolbox.com', 'ssllabs.com', 'crt.sh', 'bgp.he.net', 'shodan.io', 'censys.io',
  'ipinfo.io', 'ipapi.co', 'ipify.org', 'ifconfig.me', 'icanhazip.com', 'browserleaks.com',
  'ipleak.net', 'dnsleaktest.com', 'springer.com', 'link.springer.com', 'nature.com', 'science.org',
  'sciencemag.org', 'pnas.org', 'cell.com', 'thelancet.com', 'nejm.org', 'jamanetwork.com',
  'bmj.com', 'wiley.com', 'onlinelibrary.wiley.com', 'sagepub.com', 'journals.sagepub.com', 'oup.com',
  'academic.oup.com', 'cambridge.org', 'mitpress.mit.edu', 'jstor.org', 'proquest.com', 'ebsco.com',
  'gale.com', 'mdpi.com', 'frontiersin.org', 'plos.org', 'journals.plos.org', 'biomedcentral.com',
  'degruyter.com', 'brill.com', 'worldscientific.com', 'iopscience.iop.org', 'iop.org', 'aps.org',
  'aip.org', 'acs.org', 'pubs.acs.org', 'rsc.org', 'pubs.rsc.org', 'asme.org',
  'asce.org', 'siam.org', 'ams.org', 'aaas.org', 'royalsocietypublishing.org', 'royalsociety.org',
  'arxiv.org', 'biorxiv.org', 'medrxiv.org', 'ssrn.com', 'zenodo.org', 'figshare.com',
  'osf.io', 'orcid.org', 'crossref.org', 'doi.org', 'pubmed.ncbi.nlm.nih.gov', 'ncbi.nlm.nih.gov',
  'nih.gov', 'cdc.gov', 'who.int', 'unesco.org', 'semanticscholar.org', 'connectedpapers.com',
  'scholar.google.com', 'webofscience.com', 'clarivate.com', 'openreview.net', 'neurips.cc', 'icml.cc',
  'iclr.cc', 'cvpr.thecvf.com', 'aclanthology.org', 'dblp.org', 'citeseerx.ist.psu.edu', 'core.ac.uk',
  'doaj.org', 'base-search.net', 'scielo.org', 'harvard.edu', 'stanford.edu', 'mit.edu',
  'berkeley.edu', 'caltech.edu', 'princeton.edu', 'yale.edu', 'columbia.edu', 'cornell.edu',
  'upenn.edu', 'uchicago.edu', 'nyu.edu', 'ucla.edu', 'umich.edu', 'utexas.edu',
  'washington.edu', 'wisc.edu', 'illinois.edu', 'gatech.edu', 'cmu.edu', 'purdue.edu',
  'osu.edu', 'psu.edu', 'umd.edu', 'unc.edu', 'duke.edu', 'jhu.edu',
  'northwestern.edu', 'brown.edu', 'dartmouth.edu', 'rice.edu', 'vanderbilt.edu', 'emory.edu',
  'usc.edu', 'ucsd.edu', 'ucdavis.edu', 'ucsb.edu', 'uci.edu', 'ucsc.edu',
  'umn.edu', 'ufl.edu', 'bu.edu', 'tufts.edu', 'northeastern.edu', 'nyit.edu',
  'rit.edu', 'rpi.edu', 'wpi.edu', 'vt.edu', 'ncsu.edu', 'tamu.edu',
  'ox.ac.uk', 'cam.ac.uk', 'imperial.ac.uk', 'ucl.ac.uk', 'ed.ac.uk', 'kcl.ac.uk',
  'manchester.ac.uk', 'lse.ac.uk', 'warwick.ac.uk', 'bristol.ac.uk', 'glasgow.ac.uk', 'birmingham.ac.uk',
  'leeds.ac.uk', 'sheffield.ac.uk', 'nottingham.ac.uk', 'southampton.ac.uk', 'ethz.ch', 'epfl.ch',
  'unizh.ch', 'unige.ch', 'unibas.ch', 'tum.de', 'lmu.de', 'rwth-aachen.de',
  'kit.edu', 'uni-heidelberg.de', 'hu-berlin.de', 'fu-berlin.de', 'tu-berlin.de', 'tu-dresden.de',
  'uni-bonn.de', 'uni-freiburg.de', 'mpg.de', 'cern.ch', 'desy.de', 'sorbonne-universite.fr',
  'polytechnique.fr', 'ens.psl.eu', 'universite-paris-saclay.fr', 'cnrs.fr', 'inria.fr', 'kuleuven.be',
  'ugent.be', 'tudelft.nl', 'uva.nl', 'uu.nl', 'leidenuniv.nl', 'tue.nl',
  'wur.nl', 'rug.nl', 'ku.dk', 'dtu.dk', 'kth.se', 'chalmers.se',
  'lu.se', 'uu.se', 'uio.no', 'ntnu.no', 'aalto.fi', 'helsinki.fi',
  'polimi.it', 'unibo.it', 'uniroma1.it', 'upm.es', 'upc.edu', 'ub.edu',
  'tecnico.ulisboa.pt', 'tcd.ie', 'ucd.ie', 'u-tokyo.ac.jp', 'kyoto-u.ac.jp', 'titech.ac.jp',
  'osaka-u.ac.jp', 'tohoku.ac.jp', 'nagoya-u.ac.jp', 'kyushu-u.ac.jp', 'keio.ac.jp', 'waseda.jp',
  'snu.ac.kr', 'kaist.ac.kr', 'postech.ac.kr', 'yonsei.ac.kr', 'korea.ac.kr', 'nus.edu.sg',
  'ntu.edu.sg', 'smu.edu.sg', 'hku.hk', 'ust.hk', 'cuhk.edu.hk', 'tsinghua.edu.cn',
  'pku.edu.cn', 'fudan.edu.cn', 'sjtu.edu.cn', 'zju.edu.cn', 'ustc.edu.cn', 'nju.edu.cn',
  'utoronto.ca', 'ubc.ca', 'mcgill.ca', 'uwaterloo.ca', 'ualberta.ca', 'umontreal.ca',
  'mcmaster.ca', 'queensu.ca', 'unimelb.edu.au', 'sydney.edu.au', 'anu.edu.au', 'unsw.edu.au',
  'uq.edu.au', 'monash.edu', 'uwa.edu.au', 'adelaide.edu.au', 'auckland.ac.nz', 'otago.ac.nz',
  'metu.edu.tr', 'itu.edu.tr', 'boun.edu.tr', 'bilkent.edu.tr', 'kfupm.edu.sa', 'kaust.edu.sa',
  'ku.ac.ae', 'nyuad.nyu.edu', 'technion.ac.il', 'weizmann.ac.il', 'iitb.ac.in', 'iitd.ac.in',
  'iisc.ac.in', 'usp.br', 'unicamp.br', 'unam.mx', 'tec.mx', 'uct.ac.za',
  'wits.ac.za', 'aparat.com', 'digikala.com', 'divar.ir', 'sheypoor.com', 'snapp.ir',
  'snappfood.ir', 'tapsi.ir', 'torob.com', 'emalls.ir', 'basalam.com', 'fidibo.com',
  'taaghche.com', 'cafebazaar.ir', 'myket.ir', 'sibapp.ir', 'sibche.com', 'anardoni.com',
  'filimo.com', 'namava.ir', 'telewebion.com', 'lenz.ir', 'rubika.ir', 'eitaa.com',
  'bale.ai', 'soroushplus.ir', 'gap.im', 'igap.net', 'virgool.io', 'jobinja.ir',
  'jobvision.ir', 'karboom.io', 'ponisha.ir', 'karlancer.com', 'shaparak.ir', 'bmi.ir',
  'bankmellat.ir', 'tejaratbank.ir', 'bsi.ir', 'banksepah.ir', 'bki.ir', 'bank-maskan.ir',
  'sb24.ir', 'parsian-bank.ir', 'bpi.ir', 'bankpasargad.com', 'enbank.ir', 'sinabank.ir',
  'postbank.ir', 'tourismbank.ir', 'izbank.ir', 'rb24.ir', 'day24.ir', 'karafarinbank.ir',
  'hibank24.ir', 'blubank.com', 'wepod.ir', 'blu.bank', 'zarinpal.com', 'idpay.ir',
  'zibal.ir', 'payping.ir', 'nextpay.org', 'vandar.io', 'jibit.ir', 'sizpay.ir',
  'nobitex.ir', 'wallex.ir', 'ramzinex.com', 'bitpin.ir', 'abantether.com', 'tetherland.com',
  'ompfinex.com', 'faradars.org', 'maktabkhooneh.org', 'quera.org', 'daneshjooyar.com', 'roocket.ir',
  'sabzlearn.ir', 'toplearn.com', '7learn.com', 'ut.ac.ir', 'sharif.edu', 'sharif.ir',
  'aut.ac.ir', 'iust.ac.ir', 'sbu.ac.ir', 'atu.ac.ir', 'kntu.ac.ir', 'modares.ac.ir',
  'tums.ac.ir', 'sbmu.ac.ir', 'iums.ac.ir', 'um.ac.ir', 'ui.ac.ir', 'iut.ac.ir',
  'shirazu.ac.ir', 'tabrizu.ac.ir', 'iau.ac.ir', 'pnu.ac.ir', 'tvu.ac.ir', 'uok.ac.ir',
  'guilan.ac.ir', 'umz.ac.ir', 'scu.ac.ir', 'uk.ac.ir', 'semnan.ac.ir', 'qut.ac.ir',
  'yazd.ac.ir', 'razi.ac.ir', 'basu.ac.ir', 'birjand.ac.ir', 'du.ac.ir', 'nit.ac.ir',
  'sut.ac.ir', 'shahroodut.ac.ir', 'znu.ac.ir', 'kashanu.ac.ir', 'buqa.ac.ir', 'hsu.ac.ir',
  'usb.ac.ir', 'irna.ir', 'isna.ir', 'tasnimnews.com', 'farsnews.ir', 'mehrnews.com',
  'yjc.ir', 'khabaronline.ir', 'tabnak.ir', 'asriran.com', 'entekhab.ir', 'fararu.com',
  'varzesh3.com', 'zoomit.ir', 'digiato.com', 'sakhtafzarmag.com', 'gadgetnews.net', 'soft98.ir',
  'yasdl.com', 'downloadha.com', 'p30download.ir', 'sarzamindownload.com', 'patoghu.com', 'blogfa.com',
  'persianblog.ir', 'ninisite.com', 'beytoote.com', 'namnak.com', 'setare.com', 'kojaro.com',
  'alibaba.ir', 'flightio.com', 'snapptrip.com', 'jabama.com', 'jajiga.com', 'otaghak.com',
  'mrbilit.com', 'safarmarket.com', 'raja.ir', 'iranair.com', 'mahan.aero', 'kishair.aero',
  'mci.ir', 'irancell.ir', 'rightel.ir', 'shatel.ir', 'asiatech.ir', 'parsonline.com',
  'hiweb.ir', 'mokhaberat.ir', 'zi-tel.com', 'mbn.ir', 'pishgaman.net', 'afranet.ir',
  'arvancloud.ir', 'arvancloud.com', 'parspack.com', 'hostiran.net', 'iranhost.com', 'bertina.ir',
  'limoo.host', 'mizbanfa.net', 'time.ir', 'bahesab.ir', 'kitset.ir', 'sid.ir',
  'magiran.com', 'noormags.ir', 'ensani.ir', 'civilica.com', 'elmnet.ir', 'irandoc.ac.ir',
  'sanad.iau.ir', 'sanjesh.org', 'azmoon.org', 'medu.ir', 'shad.ir', 'my.gov.ir',
  'adliran.ir', 'tax.gov.ir', 'epolice.ir', 'ssaa.ir', 'tamin.ir', 'tsetmc.com',
  'codal.ir', 'fipiran.com', 'seo.ir', 'cbi.ir', 'sci.org.ir', 'esam.ir',
  'technolife.ir', 'kalatik.com', 'meghdadit.com', 'lioncomputer.com', 'fafait.net', 'banimode.com',
  'khanoumi.com', 'modiseh.com', 'okala.com', 'digikala.ir', 'snapp.market', 'pinwork.ir',
  'achareh.co', 'ostadkar.ir', 'kilid.com', 'shabesh.com', 'bama.ir', 'hamrah-mechanic.com',
  'khodro45.com', 'ikco.ir', 'saipacorp.com', 'irankhodro.ir', 'snappdoctor.ir', 'doctoreto.com',
  'paziresh24.com', 'nobat.ir', 'darmankade.com', 'tebna.ir', 'irannovin.ir', 'shecan.ir',
  '403.online', 'radar.game', 'begzar.ir', 'electro.ir', '403.ir', 'dns.ir',
  'nic.ir', 'irnic.ir', 'ito.gov.ir', 'apple.com', 'icloud.com', 'microsoft.com',
  'office.com', 'live.com', 'outlook.com', 'bing.com', 'xbox.com', 'google.com',
  'gstatic.com', 'googleapis.com', 'android.com', 'chromebook.com', 'withgoogle.com', 'lg.com',
  'sony.com', 'panasonic.com', 'toshiba.com', 'sharp.jp', 'hitachi.com', 'fujitsu.com',
  'nec.com', 'asus.com', 'acer.com', 'lenovo.com', 'dell.com', 'hp.com',
  'hpe.com', 'msi.com', 'gigabyte.com', 'asrock.com', 'razer.com', 'corsair.com',
  'logitech.com', 'steelseries.com', 'hyperx.com', 'kingston.com', 'crucial.com', 'sandisk.com',
  'westerndigital.com', 'seagate.com', 'micron.com', 'skhynix.com', 'intel.com', 'amd.com',
  'nvidia.com', 'qualcomm.com', 'mediatek.com', 'arm.com', 'broadcom.com', 'marvell.com',
  'ti.com', 'nxp.com', 'st.com', 'infineon.com', 'analog.com', 'microchip.com',
  'renesas.com', 'onsemi.com', 'nordicsemi.com', 'espressif.com', 'arduino.cc', 'raspberrypi.com',
  'xiaomi.com', 'mi.com', 'oppo.com', 'vivo.com', 'oneplus.com', 'realme.com',
  'huawei.com', 'honor.com', 'motorola.com', 'nokia.com', 'nothing.tech', 'fairphone.com',
  'garmin.com', 'fitbit.com', 'canon.com', 'nikon.com', 'fujifilm.com', 'olympus-global.com',
  'leica-camera.com', 'gopro.com', 'dji.com', 'insta360.com', 'bose.com', 'sennheiser.com',
  'jbl.com', 'harman.com', 'sonos.com', 'bang-olufsen.com', 'audio-technica.com', 'shure.com',
  'cisco.com', 'juniper.net', 'arista.com', 'fortinet.com', 'paloaltonetworks.com', 'checkpoint.com',
  'ubiquiti.com', 'ui.com', 'mikrotik.com', 'tp-link.com', 'netgear.com', 'dlink.com',
  'linksys.com', 'synology.com', 'qnap.com', 'asustor.com', 'philips.com', 'siemens.com',
  'bosch.com', 'ge.com', 'honeywell.com', 'schneider-electric.com', 'abb.com', 'eaton.com',
  'emerson.com', 'rockwellautomation.com', '3m.com', 'dow.com', 'dupont.com', 'basf.com',
  'bayer.com', 'pfizer.com', 'novartis.com', 'roche.com', 'merck.com', 'sanofi.com',
  'astrazeneca.com', 'gsk.com', 'jnj.com', 'abbott.com', 'medtronic.com', 'siemens-healthineers.com',
  'zeiss.com', 'leica-microsystems.com', 'thermofisher.com', 'agilent.com', 'waters.com', 'shimadzu.com',
  'keysight.com', 'tek.com', 'rohde-schwarz.com', 'ni.com', 'fluke.com', 'omron.com',
  'fanuc.com', 'yaskawa.com', 'mitsubishielectric.com', 'kuka.com', 'universal-robots.com', 'bostondynamics.com',
  'asml.com', 'tsmc.com', 'umc.com', 'globalfoundries.com', 'smics.com', 'appliedmaterials.com',
  'lamresearch.com', 'kla.com', 'synopsys.com', 'cadence.com', 'mentor.com', 'ansys.com',
  'altair.com', 'dassaultsystemes.com', '3ds.com', 'ptc.com', 'autodesk.com', 'hexagon.com',
  'trimble.com', 'bentley.com', 'nemetschek.com', 'digikey.com', 'mouser.com', 'newark.com',
  'rs-online.com', 'farnell.com', 'jlcpcb.com', 'pcbway.com', 'seeedstudio.com', 'adafruit.com',
  'sparkfun.com', 'pololu.com', 'robotshop.com', 'mcmaster.com', 'grainger.com', 'fastenal.com',
  'misumi-ec.com', 'toyota.com', 'honda.com', 'nissanusa.com', 'nissan-global.com', 'mazda.com',
  'subaru.com', 'suzuki.com', 'mitsubishi-motors.com', 'kia.com', 'genesis.com', 'ford.com',
  'chevrolet.com', 'gm.com', 'gmc.com', 'cadillac.com', 'buick.com', 'chrysler.com',
  'dodge.com', 'jeep.com', 'ramtrucks.com', 'tesla.com', 'rivian.com', 'lucidmotors.com',
  'polestar.com', 'volvocars.com', 'volkswagen.com', 'vw.com', 'audi.com', 'bmw.com',
  'mercedes-benz.com', 'porsche.com', 'opel.com', 'skoda-auto.com', 'seat.com', 'cupraofficial.com',
  'peugeot.com', 'renault.com', 'citroen.com', 'fiat.com', 'alfaromeo.com', 'maserati.com',
  'ferrari.com', 'lamborghini.com', 'mclaren.com', 'astonmartin.com', 'rolls-roycemotorcars.com', 'jaguar.com',
  'landrover.com', 'yamaha-motor.com', 'kawasaki.com', 'ducati.com', 'harley-davidson.com', 'triumphmotorcycles.com',
  'ktm.com', 'aprilia.com', 'michelin.com', 'bridgestone.com', 'goodyear.com', 'continental.com',
  'pirelli.com', 'hankooktire.com', 'yokohama-online.com', 'toyo.com', 'denso.com', 'zf.com',
  'magna.com', 'valeo.com', 'borgwarner.com', 'aptiv.com', 'lear.com', 'faurecia.com',
  'boeing.com', 'airbus.com', 'lockheedmartin.com', 'northropgrumman.com', 'spacex.com', 'nasa.gov',
  'esa.int', 'jaxa.jp', 'dhl.com', 'fedex.com', 'ups.com', 'usps.com',
  'royalmail.com', 'dpd.com', 'aramex.com', 'maersk.com', 'msc.com', 'cma-cgm.com',
  'hapag-lloyd.com', 'cat.com', 'deere.com', 'komatsu.com', 'hitachicm.com', 'volvoce.com',
  'liebherr.com', 'scania.com', 'volvotrucks.com', 'daimlertruck.com', 'man.eu', 'iveco.com',
  'paccar.com', 'cummins.com', 'att.com', 't-mobile.com', 'vodafone.com', 'orange.com',
  'telefonica.com', 'deutschetelekom.com', 'telekom.com', 'bt.com', 'ee.co.uk', 'o2.co.uk',
  'three.co.uk', 'virginmedia.com', 'comcast.com', 'xfinity.com', 'charter.com', 'spectrum.com',
  'cox.com', 'centurylink.com', 'lumen.com', 'frontier.com', 'bell.ca', 'rogers.com',
  'telus.com', 'shaw.ca', 'telstra.com.au', 'optus.com.au', 'docomo.ne.jp', 'softbank.jp',
  'kddi.com', 'au.com', 'sktelecom.com', 'kt.com', 'chinamobileltd.com', 'singtel.com',
  'starhub.com', 'm1.com.sg', 'ais.th', 'truecorp.co.th', 'telkomsel.com', 'globe.com.ph',
  'airtel.in', 'jio.com', 'etisalat.ae', 'du.ae', 'ooredoo.com', 'stc.com.sa',
  'zain.com', 'turkcell.com.tr', 'turktelekom.com.tr', 'swisscom.ch', 'sunrise.ch', 'salt.ch',
  'kpn.com', 'telenet.be', 'bouyguestelecom.fr', 'sfr.fr', 'free.fr', 'tim.it',
  'windtre.it', 'fastweb.it', 'movistar.es', 'masmovil.es', 'ericsson.com', 'salesforce.com',
  'oracle.com', 'sap.com', 'ibm.com', 'workday.com', 'servicenow.com', 'snowflake.com',
  'databricks.com', 'twilio.com', 'sendgrid.com', 'mailchimp.com', 'klaviyo.com', 'convertkit.com',
  'activecampaign.com', 'postmarkapp.com', 'mailgun.com', 'zoho.com', 'box.com', 'dropbox.com',
  'sync.com', '1password.com', 'bitwarden.com', 'dashlane.com', 'lastpass.com', 'okta.com',
  'auth0.com', 'onelogin.com', 'duo.com', 'yubico.com', 'pagerduty.com', 'opsgenie.com',
  'pingdom.com', 'gtmetrix.com', 'webpagetest.org', 'browserstack.com', 'saucelabs.com', 'typeform.com',
  'surveymonkey.com', 'jotform.com', 'tally.so', 'calendly.com', 'cal.com', 'doodle.com',
  'loom.com', 'whimsical.com', 'lucidchart.com', 'draw.io', 'diagrams.net', 'excalidraw.com',
  'obsidian.md', 'evernote.com', 'todoist.com', 'ticktick.com', 'any.do', 'basecamp.com',
  'harvest.com', 'toggl.com', 'clockify.me', 'zapier.com', 'make.com', 'ifttt.com',
  'n8n.io', 'segment.com', 'mixpanel.com', 'amplitude.com', 'posthog.com', 'plausible.io',
  'fathom.com', 'matomo.org', 'hotjar.com', 'clarity.microsoft.com', 'fullstory.com', 'adobe.com',
  'sketch.com', 'zeplin.io', 'lottiefiles.com', 'rive.app', 'unity.com', 'unrealengine.com',
  'godotengine.org', 'blender.org', 'gimp.org', 'krita.org', 'inkscape.org', 'audacityteam.org',
  'obsproject.com', 'videolan.org', 'kodi.tv', 'handbrake.fr', 'ffmpeg.org', '7-zip.org',
  'notepad-plus-plus.org', 'mozilla.org', 'firefox.com', 'thunderbird.net', 'visa.com', 'mastercard.com',
  'americanexpress.com', 'discover.com', 'paypal.com', 'stripe.com', 'squareup.com', 'adyen.com',
  'wise.com', 'revolut.com', 'monzo.com', 'n26.com', 'klarna.com', 'affirm.com',
  'plaid.com', 'tradingview.com', 'investing.com', 'morningstar.com', 'nasdaq.com', 'nyse.com',
  'londonstockexchange.com', 'euronext.com', 'jpmorganchase.com', 'bankofamerica.com', 'wellsfargo.com', 'citigroup.com',
  'goldmansachs.com', 'morganstanley.com', 'blackrock.com', 'vanguard.com', 'fidelity.com', 'schwab.com',
  'hsbc.com', 'barclays.co.uk', 'lloydsbank.com', 'natwest.com', 'ubs.com', 'db.com',
  'bnpparibas.com', 'ing.com', 'santander.com', 'bbva.com', 'allianz.com', 'axa.com',
  'zurich.com', 'prudential.com', 'metlife.com', 'aig.com', 'amazon.com', 'ebay.com',
  'walmart.com', 'target.com', 'bestbuy.com', 'costco.com', 'homedepot.com', 'lowes.com',
  'ikea.com', 'wayfair.com', 'etsy.com', 'aliexpress.com', 'alibaba.com', 'asos.com',
  'zalando.com', 'zara.com', 'hm.com', 'uniqlo.com', 'nike.com', 'adidas.com',
  'puma.com', 'underarmour.com', 'newbalance.com', 'asics.com', 'reebok.com', 'lululemon.com',
  'patagonia.com', 'thenorthface.com', 'columbia.com', 'levi.com', 'gap.com', 'macys.com',
  'nordstrom.com', 'sephora.com', 'tesco.com', 'carrefour.com', 'aldi.com', 'lidl.com',
  'rakuten.co.jp', 'mercadolibre.com', 'booking.com', 'airbnb.com', 'expedia.com', 'hotels.com',
  'agoda.com', 'tripadvisor.com', 'trivago.com', 'kayak.com', 'skyscanner.net', 'marriott.com',
  'hilton.com', 'hyatt.com', 'ihg.com', 'accor.com', 'wyndhamhotels.com', 'fourseasons.com',
  'delta.com', 'united.com', 'aa.com', 'southwest.com', 'lufthansa.com', 'britishairways.com',
  'airfrance.com', 'klm.com', 'emirates.com', 'qatarairways.com', 'etihad.com', 'turkishairlines.com',
  'singaporeair.com', 'ana.co.jp', 'jal.co.jp', 'cathaypacific.com', 'qantas.com', 'ryanair.com',
  'easyjet.com', 'uber.com', 'starbucks.com', 'mcdonalds.com', 'kfc.com', 'dominos.com',
  'britannica.com', 'wikipedia.org', 'wikimedia.org', 'wiktionary.org', 'wikidata.org', 'wikisource.org',
  'archive.org', 'gutenberg.org', 'openlibrary.org', 'worldcat.org', 'loc.gov', 'bl.uk',
  'bnf.fr', 'europeana.eu', 'dp.la', 'coursera.org', 'edx.org', 'udemy.com',
  'khanacademy.org', 'udacity.com', 'pluralsight.com', 'codecademy.com', 'datacamp.com', 'brilliant.org',
  'duolingo.com', 'quizlet.com', 'chegg.com', 'overleaf.com', 'mathworks.com', 'wolframalpha.com',
  'wolfram.com', 'desmos.com', 'geogebra.org', 'symbolab.com', 'photomath.com', 'mathway.com',
  'weather.com', 'accuweather.com', 'windy.com', 'ventusky.com', 'yr.no', 'timeanddate.com',
  'worldometers.info', 'flightradar24.com', 'flightaware.com', 'marinetraffic.com', 'openstreetmap.org', 'mapbox.com',
  'carto.com', 'esri.com', 'here.com', 'tomtom.com', 'strava.com', 'komoot.com',
  'alltrails.com', 'myfitnesspal.com', 'webmd.com', 'mayoclinic.org', 'healthline.com', 'clevelandclinic.org',
  'hopkinsmedicine.org', 'medlineplus.gov', 'un.org', 'worldbank.org', 'imf.org', 'oecd.org',
  'weforum.org', 'noaa.gov', 'usgs.gov', 'nist.gov', 'usa.gov', 'gov.uk',
  'europa.eu', 'canada.ca', 'australia.gov.au', 'japan.go.jp', 'gov.sg', 'tradingeconomics.com',
  'statista.com', 'ourworldindata.org', 'gapminder.org', 'numbeo.com', 'xe.com', 'oanda.com',
  'deepl.com', 'translate.google.com', 'grammarly.com', 'quillbot.com', 'linguee.com', 'reverso.net',
  'wordreference.com', 'merriam-webster.com', 'dictionary.com', 'oxfordlearnersdictionaries.com', 'thesaurus.com', 'fonts.google.com',
  'fonts.googleapis.com', 'fonts.gstatic.com', 'use.typekit.net', 'typekit.com', 'fontshare.com', 'dafont.com',
  'fontsquirrel.com', 'unsplash.com', 'pexels.com', 'pixabay.com', 'freepik.com', 'flaticon.com',
  'thenounproject.com', 'svgrepo.com', 'undraw.co', 'behance.net', 'dribbble.com', 'awwwards.com',
  'producthunt.com', 'news.ycombinator.com', 'ycombinator.com', 'crunchbase.com', 'angel.co', 'wellfound.com',
  'glassdoor.com', 'indeed.com', 'monster.com', 'fiverr.com', 'upwork.com', 'toptal.com',
  'freelancer.com', 'lichess.org', 'chess24.com', 'formula1.com', 'motogp.com', 'fifa.com',
  'uefa.com', 'olympics.com', 'nba.com', 'nfl.com', 'mlb.com', 'nhl.com',
  'espn.com', 'transfermarkt.com', 'sofascore.com', 'flashscore.com', 'livescore.com', 'gsmarena.com',
  'notebookcheck.net', 'rtings.com', 'ifixit.com', 'tomshardware.com', 'anandtech.com', 'pcmag.com',
  'techradar.com', 'tomsguide.com', 'cnet.com', 'zdnet.com', 'howtogeek.com', 'makeuseof.com',
  'hackaday.com', 'instructables.com', 'thingiverse.com', 'printables.com', 'makerworld.com', 'newegg.com',
  'microcenter.com', 'bhphotovideo.com', 'adorama.com', 'thomann.de', 'discogs.com', 'last.fm',
  'musescore.com', 'allmusic.com', 'imdb.com', 'letterboxd.com', 'goodreads.com', 'themoviedb.org',
  'thetvdb.com', 'shopify.com', 'woocommerce.com', 'magento.com', 'prestashop.com', 'opencart.com',
  'bigcommerce.com', 'wix.com', 'squarespace.com', 'webflow.com', 'framer.com', 'carrd.co',
  'ghost.org', 'wordpress.org', 'wordpress.com', 'substack.com', 'medium.com', 'dev.to',
  'hashnode.com', 'readthedocs.io', 'readthedocs.org', 'gitbook.com', 'mintlify.com', 'docusaurus.io',
  'mkdocs.org', 'sphinx-doc.org', 'doxygen.nl', 'javadoc.io', 'typedoc.org', 'rustdoc.org',
  'pkg.dev', 'docs.rs', 'docs.python.org', 'docs.github.com', 'docs.docker.com', 'docs.oracle.com',
  'docs.aws.amazon.com', 'cloud.google.com', 'azure.microsoft.com', 'aws.amazon.com', 'dns.google', 'dns.quad9.net',
  'doh.opendns.com', 'whois.icann.org', 'rdap.org', 'arin.net', 'ripe.net', 'apnic.net',
  'lacnic.net', 'afrinic.net', 'peeringdb.com', 'pch.net', 'root-servers.org', 'verisign.com',
  'pir.org', 'sentry-cdn.com', 'algolia.com', 'algolianet.com', 'meilisearch.com', 'typesense.org',
  'opensearch.org', 'grafana.net', 'kibana.org', 'fluentd.org', 'fluentbit.io', 'logstash.net',
  'jaegertracing.io', 'opentelemetry.io', 'zipkin.io', 'keycloak.org', 'dexidp.io', 'ory.sh',
  'supertokens.com', 'clerk.com', 'stytch.com', 'descope.com', 'workos.com', 'frontegg.com',
  'fusionauth.io', 'launchdarkly.com', 'split.io', 'flagsmith.com', 'unleash.io', 'statsig.com',
  'growthbook.io', 'configcat.com', 'appconfig.io', 'retool.com', 'appsmith.com', 'tooljet.com',
  'budibase.com', 'nocodb.com', 'baserow.io', 'directus.io', 'strapi.io', 'sanity.io',
  'contentful.com', 'prismic.io', 'storyblok.com', 'hygraph.com', 'datocms.com', 'payloadcms.com',
  'medusajs.com', 'saleor.io', 'vendure.io', 'bagisto.com', 'sylius.com', 'spreecommerce.org',
  'shopware.com', 'vtiger.com', 'odoo.com', 'erpnext.com', 'frappe.io', 'metabase.com',
  'superset.apache.org', 'redash.io', 'lightdash.com', 'looker.com', 'tableau.com', 'powerbi.microsoft.com',
  'qlik.com', 'domo.com', 'sisense.com', 'thoughtspot.com', 'hex.tech', 'deepnote.com',
  'observable.com', 'prefect.io', 'airflow.apache.org', 'dagster.io', 'luigi.readthedocs.io', 'temporal.io',
  'cadenceworkflow.io', 'ray.io', 'dask.org', 'spark.apache.org', 'flink.apache.org', 'kafka.apache.org',
  'rabbitmq.com', 'nats.io', 'zeromq.org', 'nanomsg.org', 'grpc.io', 'protobuf.dev',
  'thrift.apache.org', 'avro.apache.org', 'parquet.apache.org', 'arrow.apache.org', 'iceberg.apache.org', 'delta.io',
  'hudi.apache.org', 'trino.io', 'prestodb.io', 'starrocks.io', 'doris.apache.org', 'pinot.apache.org',
  'druid.apache.org', 'greenplum.org', 'timescaledb.com', 'citusdata.com', 'vitess.io', 'tidb.io',
  'ydb.tech', 'tarantool.io', 'foundationdb.org', 'etcd.io', 'zookeeper.apache.org', 'rocksdb.org',
  'leveldb.org', 'lmdb.tech', 'badgerdb.io', 'bbolt.io', 'pebble.io', 'tikv.org',
  'caddy.community', 'konghq.com', 'tyk.io', 'krakend.io', 'apisix.apache.org', 'traefik.com',
  'haproxy.com', 'varnish-cache.org', 'squid-cache.org', 'ats.apache.org', 'trafficserver.apache.org', 'coredns.io',
  'unbound.net', 'bind9.net', 'powerdns.com', 'knot-dns.cz', 'openssh.com', 'dropbear.nl',
  'putty.org', 'winscp.net', 'filezilla-project.org', 'cyberduck.io', 'rclone.org', 'restic.net',
  'borgbackup.org', 'duplicati.com', 'syncthing.net', 'nextcloud.com', 'owncloud.com', 'seafile.com',
  'immich.app', 'photoprism.app', 'jellyfin.org', 'plex.tv', 'emby.media', 'navidrome.org',
  'home-assistant.io', 'openhab.org', 'domoticz.com', 'esphome.io', 'tasmota.github.io', 'zigbee2mqtt.io',
  'mosquitto.org', 'emqx.io', 'hivemq.com', 'vernemq.com', 'nodered.org', 'grafana.org',
  'zabbix.com', 'nagios.org', 'icinga.com', 'librenms.org', 'observium.org', 'netdata.cloud',
  'checkmk.com', 'prtg.paessler.com', 'solarwinds.com', 'manageengine.com', 'teamviewer.com', 'anydesk.com',
  'rustdesk.com', 'parsec.app', 'moonlight-stream.org', 'nomachine.com', 'realvnc.com', 'tightvnc.com',
  'tigervnc.org', 'xrdp.org', 'virtualbox.org', 'vmware.com', 'proxmox.com', 'xcp-ng.org',
  'qemu.org', 'kvm-project.org', 'libvirt.org', 'lxc.linuxcontainers.org', 'canonical.com', 'redhat.com',
  'suse.com', 'oraclelinux.com', 'freebsd.org', 'openbsd.org', 'netbsd.org', 'dragonflybsd.org',
  'truenas.com', 'unraid.net', 'openmediavault.org', 'opnsense.org', 'pfsense.org', 'openwrt.org',
  'vyos.io', 'frrouting.org', 'bird.network.cz', 'gobgp.org', 'exabgp.org', 'netboxlabs.com',
  'nautobot.com', 'ipfabric.io', 'nmap.org', 'wireshark.org', 'tcpdump.org', 'zeek.org',
  'suricata.io', 'snort.org', 'wazuh.com', 'ossec.net', 'falco.org', 'trivy.dev',
  'aquasec.com', 'anchore.com', 'clair.io', 'crowdstrike.com', 'sentinelone.com', 'sophos.com',
  'eset.com', 'kaspersky.com', 'bitdefender.com', 'malwarebytes.com', 'avast.com', 'avg.com',
  'clamav.net', 'virustotal.com', 'hybrid-analysis.com', 'any.run', 'urlscan.io', 'phishtank.org',
  'spamhaus.org', 'abuseipdb.com', 'greynoise.io', 'recordedfuture.com', 'rapid7.com', 'tenable.com',
  'qualys.com', 'nessus.org', 'metasploit.com', 'kali.org', 'parrotsec.org', 'tails.net',
  'whonix.org', 'qubes-os.org', 'grapheneos.org', 'calyxos.org', 'lineageos.org', 'f-droid.org',
] as const;

export const CORE_MASQUE_WHITELIST_SNIS = MASQUE_WHITELIST_SNIS.slice(0, 23);

export const DNS_RECORD_TYPES = [
  'TXT',
  'AAAA',
  'CNAME',
  'A',
  'MX',
  'NS',
  'SRV',
  'NULL',
  'CAA',
] as const;

export const EXTENDED_OFFLINE_RESOLVERS = [
  { ip: '178.22.122.100', label: 'Shecan IR Primary (شکن)' },
  { ip: '185.51.200.2', label: 'Shecan IR Secondary (شکن ۲)' },
  { ip: '10.202.10.202', label: '403.online IR (۴۰۳ آنلاین)' },
  { ip: '10.202.10.102', label: '403.online IR Backup' },
  { ip: '10.202.10.10', label: 'Radar Game IR Primary' },
  { ip: '10.202.10.11', label: 'Radar Game IR Secondary' },
  { ip: '78.157.42.100', label: 'Electro Team IR (الکترو)' },
  { ip: '78.157.42.101', label: 'Electro Team IR 2' },
  { ip: '185.55.226.26', label: 'Begzar IR Primary (بگذر)' },
  { ip: '185.55.225.25', label: 'Begzar IR Secondary' },
  { ip: '194.36.174.161', label: 'Shecan / Anti-Sanction IR' },
  { ip: '172.29.0.100', label: 'HostIran / Anti-Sanction IR' },
  { ip: '172.29.2.100', label: 'HostIran / Anti-Sanction IR 2' },
  { ip: '217.218.155.155', label: 'TCI / Mokhaberat IR' },
  { ip: '217.218.127.127', label: 'TCI / Mokhaberat IR 2' },
  { ip: '195.46.39.39', label: 'SafeDNS / Anti-Sanction' },
  { ip: '195.46.39.40', label: 'SafeDNS / Anti-Sanction 2' },
  { ip: '85.15.1.14', label: 'Shatel IR (شاتل)' },
  { ip: '85.15.1.15', label: 'Shatel IR 2' },
  { ip: '91.99.101.1', label: 'ParsOnline IR (پارس‌آنلاین)' },
  { ip: '91.99.102.1', label: 'ParsOnline IR 2' },
  { ip: '185.143.232.143', label: 'AbrArvan Anycast IR' },
  { ip: '94.182.226.1', label: 'Asiatech IR (آسیاتک)' },
  { ip: '5.202.100.100', label: 'Rightel / IR Core' },
  { ip: '5.202.100.101', label: 'Rightel / IR Core 2' },
  { ip: '5.200.200.200', label: 'HiWeb / IR Core' },
  { ip: '5.200.200.100', label: 'HiWeb / IR Core 2' },
  { ip: '31.24.234.100', label: 'Zitel / IR Core' },
  { ip: '37.156.29.50', label: 'Pishgaman IR' },
  { ip: '185.141.171.100', label: 'Asiatech Edge IR' },
  { ip: '185.113.59.253', label: 'IR Anti-Sanction Pool' },
  { ip: '194.225.0.1', label: 'IRANET Academic Core' },
  { ip: '193.189.123.1', label: 'IPM / IR Academic' },
  { ip: '1.1.1.1', label: 'Cloudflare Anycast' },
  { ip: '1.0.0.1', label: 'Cloudflare Secondary' },
  { ip: '8.8.8.8', label: 'Google Public DNS' },
  { ip: '8.8.4.4', label: 'Google Public DNS 2' },
  { ip: '9.9.9.9', label: 'Quad9 Filtered/Unfiltered' },
  { ip: '149.112.112.112', label: 'Quad9 Secondary' },
  { ip: '94.140.14.14', label: 'AdGuard Public DNS' },
  { ip: '94.140.15.15', label: 'AdGuard Public DNS 2' },
  { ip: '208.67.222.222', label: 'OpenDNS Primary' },
  { ip: '208.67.220.220', label: 'OpenDNS Secondary' },
  { ip: '76.76.2.0', label: 'ControlD Free' },
  { ip: '76.76.10.0', label: 'ControlD Secondary' },
  { ip: '185.228.168.9', label: 'CleanBrowsing Security' },
  { ip: '45.90.28.0', label: 'NextDNS Anycast' },
  { ip: '77.88.8.8', label: 'Yandex DNS' },
  { ip: '84.200.69.80', label: 'DNS.Watch Primary' },
  { ip: '156.154.70.1', label: 'Neustar UltraDNS' },
  { ip: '64.6.64.6', label: 'Verisign Public DNS' },
  { ip: '80.80.80.80', label: 'Freenom World DNS' },
] as const;

export interface DnsCidrBlockSpec {
  label: string;
  startIp: number;
  count: number;
  isIr: boolean;
}

function ip4Num(a: number, b: number, c: number, d: number): number {
  return (((a & 255) << 24) | ((b & 255) << 16) | ((c & 255) << 8) | (d & 255)) >>> 0;
}

export const MULTI_MILLION_DNS_CIDRS: ReadonlyArray<DnsCidrBlockSpec> = [
  { label: 'IR-TCI-5.112/13', startIp: ip4Num(5, 112, 0, 0), count: 1 << 19, isIr: true },
  { label: 'IR-Irancell-5.160/13', startIp: ip4Num(5, 160, 0, 0), count: 1 << 19, isIr: true },
  { label: 'IR-TCI-2.176/13', startIp: ip4Num(2, 176, 0, 0), count: 1 << 19, isIr: true },
  { label: 'IR-TCI-151.232/13', startIp: ip4Num(151, 232, 0, 0), count: 1 << 19, isIr: true },
  { label: 'IR-MCI-188.208/14', startIp: ip4Num(188, 208, 0, 0), count: 1 << 18, isIr: true },
  { label: 'IR-Rightel-31.56/14', startIp: ip4Num(31, 56, 0, 0), count: 1 << 18, isIr: true },
  { label: 'IR-Pars-46.224/14', startIp: ip4Num(46, 224, 0, 0), count: 1 << 18, isIr: true },
  { label: 'IR-MCI-37.254/15', startIp: ip4Num(37, 254, 0, 0), count: 1 << 17, isIr: true },
  { label: 'IR-TIC-78.38/15', startIp: ip4Num(78, 38, 0, 0), count: 1 << 17, isIr: true },
  { label: 'IR-Pars-91.98/15', startIp: ip4Num(91, 98, 0, 0), count: 1 << 17, isIr: true },
  { label: 'IR-Asiatech-94.182/15', startIp: ip4Num(94, 182, 0, 0), count: 1 << 17, isIr: true },
  { label: 'IR-Shatel-85.15/16', startIp: ip4Num(85, 15, 0, 0), count: 1 << 16, isIr: true },
  { label: 'IR-Afranet-79.127/16', startIp: ip4Num(79, 127, 0, 0), count: 1 << 16, isIr: true },
  { label: 'IR-Asiatech-89.165/16', startIp: ip4Num(89, 165, 0, 0), count: 1 << 16, isIr: true },
  { label: 'IR-Afranet-109.122.192/18', startIp: ip4Num(109, 122, 192, 0), count: 1 << 14, isIr: true },
  { label: 'IR-DC-176.65.192/18', startIp: ip4Num(176, 65, 192, 0), count: 1 << 14, isIr: true },
  { label: 'IR-Shecan-178.22.120/21', startIp: ip4Num(178, 22, 120, 0), count: 1 << 11, isIr: true },
  { label: 'IR-Arvan-185.143.232/22', startIp: ip4Num(185, 143, 232, 0), count: 1 << 10, isIr: true },
  { label: 'IR-Begzar-185.51.200/22', startIp: ip4Num(185, 51, 200, 0), count: 1 << 10, isIr: true },
  { label: 'IR-Respina-185.88.152/22', startIp: ip4Num(185, 88, 152, 0), count: 1 << 10, isIr: true },
  { label: 'IR-Mobinnet-185.105.236/22', startIp: ip4Num(185, 105, 236, 0), count: 1 << 10, isIr: true },
  { label: 'IR-Anycast-194.36.172/22', startIp: ip4Num(194, 36, 172, 0), count: 1 << 10, isIr: true },
  { label: 'GL-AWS-34.192/12', startIp: ip4Num(34, 192, 0, 0), count: 1 << 20, isIr: false },
  { label: 'GL-Cloudflare-104.16/13', startIp: ip4Num(104, 16, 0, 0), count: 1 << 19, isIr: false },
  { label: 'GL-Cloudflare-172.64/13', startIp: ip4Num(172, 64, 0, 0), count: 1 << 19, isIr: false },
  { label: 'GL-CloudFront-13.224/14', startIp: ip4Num(13, 224, 0, 0), count: 1 << 18, isIr: false },
  { label: 'GL-Cloudflare-162.158/15', startIp: ip4Num(162, 158, 0, 0), count: 1 << 17, isIr: false },
  { label: 'GL-Fastly-151.101/16', startIp: ip4Num(151, 101, 0, 0), count: 1 << 16, isIr: false },
  { label: 'GL-Fastly-199.232/16', startIp: ip4Num(199, 232, 0, 0), count: 1 << 16, isIr: false },
  { label: 'GL-Cloudflare-141.101.64/18', startIp: ip4Num(141, 101, 64, 0), count: 1 << 14, isIr: false },
  { label: 'GL-Cloudflare-188.114.96/20', startIp: ip4Num(188, 114, 96, 0), count: 1 << 12, isIr: false },
  { label: 'GL-OpenDNS-208.67.220/22', startIp: ip4Num(208, 67, 220, 0), count: 1 << 10, isIr: false },
  { label: 'GL-NextDNS-45.90.28/22', startIp: ip4Num(45, 90, 28, 0), count: 1 << 10, isIr: false },
  { label: 'GL-CleanBrowsing-185.228.168/23', startIp: ip4Num(185, 228, 168, 0), count: 1 << 9, isIr: false },
  { label: 'GL-AdGuard-94.140.14/23', startIp: ip4Num(94, 140, 14, 0), count: 1 << 9, isIr: false },
  { label: 'GL-Cloudflare-1.1.1/24', startIp: ip4Num(1, 1, 1, 0), count: 1 << 8, isIr: false },
  { label: 'GL-Cloudflare-1.0.0/24', startIp: ip4Num(1, 0, 0, 0), count: 1 << 8, isIr: false },
  { label: 'GL-Google-8.8.8/24', startIp: ip4Num(8, 8, 8, 0), count: 1 << 8, isIr: false },
  { label: 'GL-Google-8.8.4/24', startIp: ip4Num(8, 8, 4, 0), count: 1 << 8, isIr: false },
  { label: 'GL-Quad9-9.9.9/24', startIp: ip4Num(9, 9, 9, 0), count: 1 << 8, isIr: false },
  { label: 'GL-Quad9-149.112.112/24', startIp: ip4Num(149, 112, 112, 0), count: 1 << 8, isIr: false },
];

export function computeMultiMillionPoolCapacity(irOnly = false): number {
  let cidrSum = 0;
  for (const blk of MULTI_MILLION_DNS_CIDRS) {
    if (irOnly && !blk.isIr) continue;
    cidrSum += blk.count;
  }
  const curatedCount = irOnly ? EXTENDED_OFFLINE_RESOLVERS.length : 60000;
  return cidrSum + curatedCount;
}

function gcdNum(a: number, b: number): number {
  let x = a;
  let y = b;
  while (y !== 0) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

export function sampleResolversFromPool(options: {
  count: number;
  source: 'all' | 'slipnet' | 'ir' | 'custom';
  customResolvers?: string[];
  seedOffset?: number;
}): string[] {
  const limit = Math.max(1, Math.min(2000, Math.round(options.count || 64)));
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (ip: string) => {
    const clean = ip.trim().replace(/:53$/, '');
    if (!clean || seen.has(clean)) return;
    seen.add(clean);
    out.push(clean);
  };

  if (options.customResolvers) {
    for (const r of options.customResolvers) {
      add(r);
      if (out.length >= limit) return out;
    }
  }
  if (options.source === 'custom') {
    return out.slice(0, limit);
  }
  for (const r of EXTENDED_OFFLINE_RESOLVERS) {
    add(r.ip);
    if (out.length >= limit) return out;
  }
  if (options.source === 'slipnet') {
    return out.slice(0, limit);
  }

  const blocks = MULTI_MILLION_DNS_CIDRS.filter((b) => options.source !== 'ir' || b.isIr);
  const blockTotal = blocks.reduce((acc, b) => acc + b.count, 0);
  if (blockTotal <= 0) return out;

  let stride = Math.max(17, Math.floor(blockTotal * 0.61803398875));
  if (stride >= blockTotal) stride = Math.max(1, blockTotal - 1);
  while (gcdNum(stride, blockTotal) !== 1) {
    stride = stride + 1 >= blockTotal ? 1 : stride + 1;
  }

  const offset = Math.abs(Math.round(options.seedOffset || 0)) % blockTotal;
  const maxIters = Math.min(blockTotal, (limit - out.length) * 3 + 32);
  for (let i = 0; i < maxIters && out.length < limit; i++) {
    let slot = Number((BigInt(i + offset) * BigInt(stride)) % BigInt(blockTotal));
    for (const blk of blocks) {
      if (slot < blk.count) {
        let ip = (blk.startIp + slot) >>> 0;
        const lastOct = ip & 0xff;
        if (lastOct === 0) ip = (ip | 1) >>> 0;
        else if (lastOct === 255) ip = (ip - 1) >>> 0;
        const ipStr = `${(ip >>> 24) & 255}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`;
        add(ipStr);
        break;
      }
      slot -= blk.count;
    }
  }
  return out;
}

export function createDefaultDnsServerProfile(
  partial: Partial<DnsTunnelProfile> = {}
): SavedDnsTunnelProfile {
  const seedResolvers =
    partial.resolvers && partial.resolvers.length > 0
      ? partial.resolvers
      : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4);
  const maxSel = Math.min(12, Math.max(1, partial.maxSelectedResolvers ?? 4));
  const seedActive =
    partial.activeResolvers && partial.activeResolvers.length > 0
      ? partial.activeResolvers.filter((r) => seedResolvers.includes(r)).slice(0, maxSel)
      : seedResolvers.slice(0, maxSel);
  return {
    id: partial.id || `dns_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    name: partial.name || 'سرور DNS ضدقطعی',
    engine: partial.engine || 'soar',
    domain: partial.domain ?? 't.ramer-dns.org',
    pubKey: partial.pubKey ?? '',
    dohUrl: partial.dohUrl ?? 'https://1.1.1.1/dns-query',
    transport: partial.transport ?? 'udp',
    recordType: partial.recordType ?? '',
    resolvers: seedResolvers,
    activeResolvers: seedActive.length > 0 ? seedActive : seedResolvers.slice(0, 1),
    maxSelectedResolvers: maxSel,
    qpsPerResolver: Math.min(
      MAX_QPS_PER_RESOLVER,
      Math.max(1, partial.qpsPerResolver ?? DEFAULT_QPS_PER_RESOLVER)
    ),
    tcpMode: partial.tcpMode ?? 'auto',
    discoveryEnabled: partial.discoveryEnabled ?? true,
    discoveryCountry: partial.discoveryCountry ?? 'IR',
    discoveryList: partial.discoveryList ?? 'soar',
    resolverMode: partial.resolverMode ?? 'roundrobin',
    dnsttCompat: partial.dnsttCompat ?? false,
    sshEnabled: partial.sshEnabled ?? false,
    sshHost: partial.sshHost ?? '127.0.0.1',
    sshPort: partial.sshPort ?? 22,
    sshUser: partial.sshUser ?? '',
    sshPass: partial.sshPass ?? '',
    sshAuthType: partial.sshAuthType ?? 'password',
    sshPrivKey: partial.sshPrivKey ?? '',
    sshPassphrase: partial.sshPassphrase ?? '',
  };
}

export function parseResolverImportText(raw: string, maxTotal = 512): string[] {
  const normalizedDigits = raw
    .trim()
    .replace(/^\uFEFF/, '')
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660));
  if (!normalizedDigits) return [];
  const out = new Set<string>();
  const tokenRegex = /(\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2}|:\d{1,5})?)/g;
  for (const m of normalizedDigits.matchAll(tokenRegex)) {
    if (out.size >= maxTotal) break;
    const token = m[1].trim();
    const octetsPart = token.split('/')[0].split(':')[0];
    const octets = octetsPart.split('.');
    if (octets.length !== 4) continue;
    const nums = octets.map((o) => Number(o));
    if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) continue;
    if (token.includes('/')) {
      const prefix = Number(token.split('/')[1]);
      if (!Number.isInteger(prefix) || prefix < 16 || prefix > 32) continue;
      if (prefix >= 27) {
        const baseIp =
          (((nums[0] << 24) >>> 0) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0;
        const hostBits = 32 - prefix;
        const count = 1 << hostBits;
        const mask = hostBits === 0 ? 0xffffffff : ((0xffffffff << hostBits) >>> 0);
        const net = (baseIp & mask) >>> 0;
        for (let offset = 0; offset < count; offset++) {
          if (prefix < 31 && (offset === 0 || offset === count - 1)) continue;
          const ipVal = (net + offset) >>> 0;
          const ipStr = `${(ipVal >>> 24) & 255}.${(ipVal >>> 16) & 255}.${(ipVal >>> 8) & 255}.${ipVal & 255}`;
          out.add(ipStr);
          if (out.size >= maxTotal) break;
        }
      } else {
        out.add(token);
      }
    } else if (token.includes(':')) {
      const port = Number(token.split(':')[1]);
      if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
      out.add(port === 53 ? octetsPart : `${octetsPart}:${port}`);
    } else {
      out.add(octetsPart);
    }
  }
  return Array.from(out);
}

export const REGIME_PROFILES: Record<
  ThreatRegime,
  {
    id: ThreatRegime;
    title: string;
    summary: string;
    transportStrategy: string;
    expectedThroughput: string;
  }
> = {
  auto: {
    id: 'auto',
    title: 'خودکار هوشمند Aether',
    summary: 'اتصال مستقیم و مستقل از طریق هسته بازنویسی‌شده Aether با رقابت همزمان رنج‌های تمیز کلودفلر (MASQUE HTTP/2، HTTP/3 و WireGuard) بدون گیر کردن روی آی‌پی ثابت.',
    transportStrategy: 'Aether Diversified Multi-Subnet Race (MASQUE H2/H3 + WireGuard)',
    expectedThroughput: 'سرعت بالا و اتصال مستقیم روی همه شبکه‌ها بدون زنجیره‌سازی بین هسته‌ها',
  },
  direct: {
    id: 'direct',
    title: 'مستقیم (Direct · ضدقطعی DNS)',
    summary: 'ارسال مستقیم بسته‌های DNS بدون واسطه روی ریزالورهای سالم داخلی ایران (Soar/Unbar, VayDNS, DNSTT, SayeDNS, DoH) برای عبور کل دستگاه هنگام قطعی سراسری.',
    transportStrategy: 'Direct UDP/TCP/DoH DNS Tunnel (Soar + VayDNS + DNSTT + Bundled IR Resolvers)',
    expectedThroughput: 'پایدار در شرایط قطعی کامل بین‌الملل با تونل تمام‌سیستم',
  },
  'flow-rotate': {
    id: 'flow-rotate',
    title: 'چرخشی ضدتراتل (تازه‌سازی هوشمند سشن)',
    summary: 'مخصوص پروتکل IKEv2: جلوگیری از افت سرعت آپلود و دانلود پس از ۲۰-۳۰ دقیقه با تازه‌سازی بدون قطعی سشن (پورت مبدأ و کلیدهای جدید هر ۱۲ دقیقه) و بازیابی خودکار با چرخش ۴۵۰۰↔۵۰۰ هنگام جهش پینگ یا افت سرعت.',
    transportStrategy: 'IKEv2 Make-Before-Break Flow Rotation (Fresh UDP Src Port + New SPIs + 4500/500 Fallback)',
    expectedThroughput: 'پایداری مداوم سرعت آپلود و دانلود در اتصال‌های طولانی بدون تراتل اپراتور',
  },
  masque: {
    id: 'masque',
    title: 'MASQUE (HTTP/2 & HTTP/3 ضدتراتل)',
    summary: 'اتصال مستقیم MASQUE روی آی‌پی‌های تمیز پورت ۴۴۳ کلودفلر با پشتیبانی HTTP/2 (TCP) و HTTP/3 (QUIC) بدون امضای WireGuard.',
    transportStrategy: 'Cloudflare Clean 443 + MASQUE H2/H3 + Multi-Edge',
    expectedThroughput: 'سرعت بسیار بالا و عبور مطمئن از مسدودسازی UDP',
  },
  mci: {
    id: 'mci',
    title: 'همراه اول (بسته ویژه)',
    summary: 'چرخش پورت‌های ۵۰۰/۸۵۴/۸۶۴/۸۸۰/۸۹۴/۴۵۰۰ و بهینه‌سازی MTU برای اپراتورهای محدودکننده.',
    transportStrategy: 'MASQUE H2 + Clean Multi-Port Roam',
    expectedThroughput: 'پایدار بدون افت سرعت مصنوعی روی همراه اول و ایرانسل',
  },
  extreme: {
    id: 'extreme',
    title: 'فیلترینگ شدید (بسته پیشرفته)',
    summary: 'اجرای همزمان روش‌های تودرتو (WARP-in-MASQUE / MASQUE-in-MASQUE) و چرخش ۱۲ پورت با MTU 1200.',
    transportStrategy: 'Nested Aether + 12P WG MTU 1200',
    expectedThroughput: 'حداکثر پایداری در شدیدترین محدودیت و تراتل اپراتور',
  },
  hyper: {
    id: 'hyper',
    title: 'هایپر پرسرعت و پایدار (Hyper-Flow)',
    summary: 'مهندسی‌شده برای سرعت بالا و پایداری مداوم سایفون: تقطیع سبک هدر ضدتراتل + بافر ۶۴KB + چرخش مداوم لبه CDN.',
    transportStrategy: 'Hyper-Flow TLS Split + Edge Rotation',
    expectedThroughput: 'حداکثر سرعت و پایداری مداوم در سایفون',
  },
  standard: {
    id: 'standard',
    title: 'حالت عادی / مستقیم (بدون دستکاری)',
    summary: 'مناسب اینترنت بدون محدودیت یا کانفیگ‌های V2Ray و IKEv2 که باید بدون تقطیع اضافه اجرا شوند.',
    transportStrategy: 'اتصال استاندارد بدون تقطیع اضافه',
    expectedThroughput: 'حداکثر سرعت و کمترین پینگ',
  },
  normal: {
    id: 'normal',
    title: 'فیلترینگ عادی DPI',
    summary: 'تشخیص هدر WireGuard و SNI ساده، اما UDP 443 و TLS عادی هنوز برقرار است.',
    transportStrategy: 'Aether-Chaos (UDP Junk سبک) + TLS Fragment',
    expectedThroughput: 'سرعت کامل (مناسب استریم و دانلود)',
  },
  severe: {
    id: 'severe',
    title: 'اختلال شدید و بستن UDP',
    summary: 'بستن سراسری UDP 443، بازسازی جریان TCP توسط فایروال و تحلیل رفتاری ۵-تایی.',
    transportStrategy: 'چرخش سریع ۱۲ پورت Aether + MASQUE HTTP/2',
    expectedThroughput: 'پایدار و مقاوم در برابر تشخیص هوش مصنوعی DPI',
  },
  blackout: {
    id: 'blackout',
    title: 'اختلال ۱۸ و ۱۹ دی (مقابله با اختلال و Whitelist)',
    summary: 'محدودیت شدید مسیر مستقیم بین‌الملل، کندی یا افت بسته عمدی و باز ماندن محدود ریزالورهای DNS داخلی یا رله‌های مجاز.',
    transportStrategy: 'تقطیع هوشمند ضدتوقف + رقابت همزمان چندمسیره + DNS-over-QUIC',
    expectedThroughput: 'پایدارتر با افت و توقف کمتر در شرایط اختلال سنگین',
  },
};

export function allowedRegimesForProtocol(
  protocol: 'aether' | 'warp' | 'psiphon' | 'v2ray' | 'ikev2' | 'dns'
): ThreatRegime[] {
  if (protocol === 'aether' || protocol === 'warp') {
    return ['auto', 'normal', 'severe', 'blackout'];
  }
  if (protocol === 'psiphon') {
    return ['auto', 'hyper', 'normal', 'severe', 'blackout'];
  }
  if (protocol === 'dns') {
    return ['direct'];
  }
  if (protocol === 'ikev2') {
    return ['auto', 'flow-rotate', 'standard', 'normal', 'severe', 'blackout'];
  }
  return ['auto', 'standard', 'normal', 'severe', 'blackout'];
}

export function normalizeRegimeForProtocol(
  protocol: 'aether' | 'warp' | 'psiphon' | 'v2ray' | 'ikev2' | 'dns',
  current: ThreatRegime | 'anti-throttle'
): ThreatRegime {
  const mapped: ThreatRegime =
    protocol === 'ikev2' && current === 'anti-throttle' ? 'flow-rotate' : (current as ThreatRegime);
  const allowed = allowedRegimesForProtocol(protocol);
  if (allowed.includes(mapped)) return mapped;
  if (protocol === 'aether' || protocol === 'warp') return 'auto';
  if (protocol === 'psiphon') return mapped === 'standard' ? 'hyper' : 'auto';
  if (protocol === 'dns') return 'direct';
  return 'auto';
}

export function regimeTitleForProtocol(
  protocol: 'aether' | 'warp' | 'psiphon' | 'v2ray' | 'ikev2' | 'dns',
  regime: ThreatRegime
): string {
  if (protocol === 'dns') {
    return 'مستقیم (Direct)';
  }
  if (regime === 'auto') {
    if (protocol === 'v2ray') return 'خودکار V2Ray (انتخاب هوشمند بهترین مسیر شبکه)';
    if (protocol === 'ikev2') return 'خودکار IKEv2 (انتخاب هوشمند بهترین مسیر شبکه)';
    if (protocol === 'psiphon') return 'خودکار هوشمند Psiphon (Auto)';
  }
  if (regime === 'flow-rotate' && protocol === 'ikev2') {
    return 'چرخشی ضدتراتل IKEv2 (تازه‌سازی هوشمند سشن)';
  }
  return REGIME_PROFILES[regime]?.title || REGIME_PROFILES.auto.title;
}

export function generateDeterministicPath(seedText: string): string {
  let hash = 2166136261;
  for (let i = 0; i < seedText.length; i++) {
    hash ^= seedText.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const slug = Math.abs(hash).toString(36).slice(0, 6);
  return `/api/v2/assets/${slug}/chunk`;
}

export function buildWarpMasqueConfig(
  creds: WarpAccountCredentials,
  req: WarpProfileRequest,
  proxySettings: ProxyModeSettings = DEFAULT_PROXY_SETTINGS
): Record<string, unknown> {
  const safeRegime = normalizeRegimeForProtocol('aether', req.regime);
  const aetherProto = req.aetherProto || 'auto';
  const aetherTransport = req.aetherTransport || 'auto';
  const rawEndpointIp = (req.endpointIp || '').trim();
  const rawMasqueSni = (req.masqueSni || '').trim();
  const rawPortNum = req.endpointPort !== undefined && req.endpointPort !== null ? Number(req.endpointPort) : 0;
  const customOverrideEnabled =
    req.customOverrideEnabled ?? (Boolean(rawEndpointIp) || Boolean(rawMasqueSni));
  const effectiveServerIp = customOverrideEnabled ? rawEndpointIp : '';
  const effectiveServerPort = customOverrideEnabled
    ? Number.isFinite(rawPortNum) && rawPortNum >= 1 && rawPortNum <= 65535
      ? Math.trunc(rawPortNum)
      : 0
    : 443;
  const effectiveMasqueSni = customOverrideEnabled ? rawMasqueSni : '';
  const cleanListenIp = proxySettings.listenIp.trim() || '127.0.0.1';
  const socksPort = Math.min(65535, Math.max(1024, Number(proxySettings.socksPort) || 10808));
  const httpPort = Math.min(65535, Math.max(1024, Number(proxySettings.httpPort) || 10809));
  const hasAuth = Boolean(proxySettings.authUser.trim());
  const useTcpH2 =
    aetherTransport === 'h2' ||
    (aetherTransport !== 'h3' &&
      (safeRegime === 'auto' || safeRegime === 'masque' || safeRegime === 'severe' || safeRegime === 'extreme') &&
      req.enableH2Fallback);
  const mtu =
    safeRegime === 'mci'
      ? 1120
      : safeRegime === 'auto' || safeRegime === 'masque' || safeRegime === 'severe' || safeRegime === 'extreme' || safeRegime === 'blackout'
      ? 1200
      : 1280;
  const routeRules: Array<Record<string, unknown>> = [
    { protocol: 'dns', action: 'hijack-dns' },
    { ip_is_private: true, outbound: 'direct' },
  ];

  if (req.domesticSplitTunnel) {
    routeRules.push({
      domain_suffix: ['.ir', '.bankmellat.ir', '.shaparak.ir', '.gov.ir'],
      outbound: 'direct',
    });
  }

  const isMultiLayer = safeRegime === 'auto' || safeRegime === 'severe' || safeRegime === 'blackout';

  const tunOrProxyInbounds =
    proxySettings.connectionMode === 'proxy'
      ? [
          {
            type: 'socks',
            tag: 'socks-in',
            listen: cleanListenIp,
            listen_port: socksPort,
            ...(hasAuth ? { users: [{ username: proxySettings.authUser.trim(), password: proxySettings.authPass }] } : {}),
          },
          {
            type: 'http',
            tag: 'http-in',
            listen: cleanListenIp,
            listen_port: httpPort,
            ...(hasAuth ? { users: [{ username: proxySettings.authUser.trim(), password: proxySettings.authPass }] } : {}),
          },
        ]
      : [
          {
            type: 'tun',
            tag: 'tun-in',
            interface_name: 'ramer0',
            address: [creds.ipv4, creds.ipv6],
            mtu,
            auto_route: true,
            strict_route: true,
          },
        ];

  return {
    log: { level: 'error' },
    connection_mode: proxySettings.connectionMode,
    local_socks_addr: `${cleanListenIp}:${socksPort}`,
    local_http_addr: `${cleanListenIp}:${httpPort}`,
    proxy_auth_enabled: hasAuth,
    dns: {
      servers: [
        {
          tag: 'dns-remote',
          address: 'tcp://1.1.1.1',
          detour: 'ramer-aether-masque',
        },
        {
          tag: 'dns-local',
          address: req.domesticSplitTunnel ? '178.22.122.100' : 'local',
          detour: 'direct',
        },
      ],
      rules: req.domesticSplitTunnel
        ? [{ domain_suffix: ['.ir'], server: 'dns-local' }]
        : [],
      strategy: req.scanIpMode === 'ipv6' || req.preferIpv6 ? 'prefer_ipv6' : 'ipv4_only',
    },
    inbounds: tunOrProxyInbounds,
    outbounds: [
      {
        type: 'masque',
        tag: 'ramer-aether-masque',
        aether_proto: aetherProto,
        aether_transport: aetherTransport,
        aether_h3_opener: req.aetherH3Opener || 'auto',
        aether_nat64_country: req.aetherNat64Country || 'off',
        aether_handshake_via: (req.aetherHandshakeVia || 'off').trim() || 'off',
        aether_custom_enabled: customOverrideEnabled,
        server: effectiveServerIp,
        server_port: effectiveServerPort,
        local_address: [creds.ipv4, creds.ipv6],
        private_key: creds.privateKey,
        peer_public_key: creds.peerPublicKey,
        transport_mode: useTcpH2 ? 'h2-fallback' : 'quic-masque',
        masque_sni: effectiveMasqueSni,
        masque_deep_sni: Boolean(req.masqueDeepSni),
        scan_ip_mode: req.scanIpMode || 'all',
        tls: {
          enabled: true,
          server_name: effectiveMasqueSni || 'www.cloudflare.com',
          alpn: useTcpH2 ? ['h2'] : ['h3'],
          ...(effectiveMasqueSni
            ? { sni_strategy: 'custom-only', sni_candidates: effectiveMasqueSni.split(/[\s,;]+/).filter(Boolean) }
            : {
                sni_strategy: 'auto-whitelist-rotation',
                whitelist_snis: req.masqueDeepSni ? MASQUE_WHITELIST_SNIS : CORE_MASQUE_WHITELIST_SNIS,
                ipv6_fallback: req.scanIpMode !== 'ipv4',
              }),
        },
        ramer_obfuscation: {
          quic_crypto_split: req.enableCryptoSplit && !useTcpH2,
          padding_min_bytes: req.paddingRange[0],
          padding_max_bytes: req.paddingRange[1],
          keepalive_interval_sec: isMultiLayer ? 12 : 35,
          junk_packet_count: isMultiLayer ? 6 : safeRegime === 'normal' ? 2 : 4,
          warp_deep_scan: Boolean(req.deepScan),
          masque_deep_sni: Boolean(req.masqueDeepSni),
          ...(isMultiLayer
            ? {
                mci_multi_port_roaming: true,
                mci_cps_mimicry: 'quic-dns',
                mci_http_data_probe: true,
                mci_tls_frag_rescue: safeRegime !== 'auto' && req.enableH2Fallback,
                ...(safeRegime === 'auto' ? { masque_direct_priority: true, direct_aether_only: true } : {}),
              }
            : {}),
        },
      },
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      rules: routeRules,
      final: 'ramer-aether-masque',
      auto_detect_interface: true,
    },
  };
}

export function defaultSniForPsiphonCdnProvider(provider?: string): string {
  switch ((provider || 'auto').toLowerCase()) {
    case 'fastly-pypi':
    case 'fastly-http':
    case 'auto':
      return 'pypi.org';
    case 'akamai':
      return 'digikala.com';
    case 'cloudfront':
      return 'd1.cloudfront.net';
    case 'fastly':
      return 'global.fastly.net';
    case 'azure':
      return 'ajax.aspnetcdn.com';
    case 'google':
      return 'fonts.googleapis.com';
    case 'cloudflare':
      return 'cloudflare-dns.com';
    default:
      return 'pypi.org';
  }
}

function normalizePsiphonDigitsTs(raw: string): string {
  return raw
    .replace(/[۰-۹]/g, (ch) => String(ch.charCodeAt(0) - '۰'.charCodeAt(0)))
    .replace(/[٠-٩]/g, (ch) => String(ch.charCodeAt(0) - '٠'.charCodeAt(0)))
    .replace(/[،、؛|]/g, ' ')
    .replace(/：/g, ':')
    .replace(/[٫۔。]/g, '.');
}

function isValidPortTs(p: string): boolean {
  if (!/^\d{1,5}$/.test(p)) return false;
  const n = Number(p);
  return n >= 1 && n <= 65535;
}

function expandIpv4CidrSampleTs(cidr: string, maxSamples = 8): string[] {
  const m = cidr.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!m) return [];
  const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  const bits = Number(m[5]);
  if (octs.some((o) => o < 0 || o > 255) || bits < 0 || bits > 32) return [];
  if (bits === 32) return [`${octs.join('.')}:443`];
  const rawBase = (((octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3]) >>> 0);
  const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
  let base = (rawBase & mask) >>> 0;
  let size = Math.pow(2, 32 - bits);
  if (size > 4) {
    base = (base + 1) >>> 0;
    size -= 2;
  }
  const n = Math.min(maxSamples, Math.max(1, size));
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const off = size > n ? ((BigInt(i) * 2654435761n + BigInt(i) * 31n) % BigInt(size)) : BigInt(i);
    const val = (base + Number(off)) >>> 0;
    const a = (val >>> 24) & 255;
    const b = (val >>> 16) & 255;
    const c = (val >>> 8) & 255;
    let d = val & 255;
    if (d === 0) d = 1;
    else if (d === 255) d = 254;
    out.push(`${a}.${b}.${c}.${d}:443`);
  }
  return out;
}

/**
 * Accepts Psiphon CDN Fronting IPs/CIDRs/endpoints in almost any user format:
 * spaces, commas, Arabic commas, semicolons, pipes, newlines, dot-runs ("..", "...", "....."),
 * Persian/Arabic digits, glued IPv4 tokens, [ipv6]:port, or CIDR ranges.
 */
export function parsePsiphonEdgeIps(raw: string): string[] {
  if (!raw || !raw.trim()) return [];
  const norm = normalizePsiphonDigitsTs(raw);
  const tokens = norm.split(/[\s,;]+|\.{2,}/).map((t) => t.trim()).filter(Boolean);
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (ep: string) => {
    if (ep && !seen.has(ep)) {
      seen.add(ep);
      out.push(ep);
    }
  };
  const validIpv4 = (s: string) => {
    const parts = s.split('.');
    if (parts.length !== 4) return false;
    return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  };
  for (const tok of tokens) {
    if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(tok)) {
      for (const ep of expandIpv4CidrSampleTs(tok, 8)) add(ep);
      continue;
    }
    const v6Port = tok.match(/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/);
    if (v6Port && isValidPortTs(v6Port[2])) {
      add(`[${v6Port[1].toLowerCase()}]:${v6Port[2]}`);
      continue;
    }
    if (tok.includes(':') && /^[0-9a-fA-F:]+$/.test(tok) && tok.split(':').length >= 3) {
      add(`[${tok.toLowerCase()}]:443`);
      continue;
    }
    const v4Port = tok.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
    if (v4Port) {
      if (validIpv4(v4Port[1]) && isValidPortTs(v4Port[2])) {
        const octNorm = v4Port[1].split('.').map(Number).join('.');
        add(`${octNorm}:${v4Port[2]}`);
      }
      continue;
    }
    if (validIpv4(tok)) {
      const octNorm = tok.split('.').map(Number).join('.');
      add(`${octNorm}:443`);
      continue;
    }
    // Extract glued IPv4(+optional :port or /cidr) inside messy chunks
    const re = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d{1,5})|\/(\d{1,2}))?/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(tok)) !== null) {
      if (!validIpv4(match[1])) continue;
      if (match[3]) {
        for (const ep of expandIpv4CidrSampleTs(`${match[1]}/${match[3]}`, 8)) add(ep);
      } else {
        const octNorm = match[1].split('.').map(Number).join('.');
        const port = match[2] && isValidPortTs(match[2]) ? match[2] : '443';
        add(`${octNorm}:${port}`);
      }
    }
  }
  return out;
}

export const PSIPHON_CDN_PROTOS = [
  { id: 'auto', label: 'خودکار (همه پروتکل‌های CDN Fronting)' },
  { id: 'FRONTED-MEEK-OSSH', label: 'FRONTED-MEEK-OSSH (HTTPS TLS 443)' },
  { id: 'FRONTED-MEEK-HTTP-OSSH', label: 'FRONTED-MEEK-HTTP-OSSH (HTTP 80 No-SNI)' },
  { id: 'FRONTED-MEEK-QUIC-OSSH', label: 'FRONTED-MEEK-QUIC-OSSH (QUIC UDP)' },
  { id: 'FRONTED-MEEK-CDN-OSSH', label: 'FRONTED-MEEK-CDN-OSSH (CDN Edge)' },
] as const;

export function buildPsiphonProfile(
  cfg: PsiphonConfig,
  regime: ThreatRegime,
  proxySettings: ProxyModeSettings = DEFAULT_PROXY_SETTINGS
): Record<string, unknown> {
  const cdnProvider = cfg.cdnProvider || 'auto';
  const cdnProto = cfg.cdnProto || 'auto';
  const edgeIps = (cfg.cdnEdgeIps || '').trim();
  const cleanListenIp = proxySettings.listenIp.trim() || '127.0.0.1';
  const socksPort = Math.min(65535, Math.max(1024, Number(proxySettings.socksPort) || 10808));
  const httpPort = Math.min(65535, Math.max(1024, Number(proxySettings.httpPort) || 10809));
  const hasAuth = Boolean(proxySettings.authUser.trim());
  const effectiveSubProto =
    cfg.tunnelMode === 'turbo-steady' ? cfg.turboStrategy || cfg.directProto || 'auto' : cfg.directProto || 'auto';
  return {
    mode: 'psiphon',
    regime,
    connection_mode: proxySettings.connectionMode,
    local_listen_ip: cleanListenIp,
    local_socks_port: socksPort,
    local_http_port: httpPort,
    proxy_auth_enabled: hasAuth,
    ...(hasAuth ? { proxy_auth_user: proxySettings.authUser.trim() } : {}),
    psiphon_mode: cfg.tunnelMode,
    psiphon_direct_proto: effectiveSubProto,
    psiphon_region: cfg.region,
    psiphon_cdn_provider: cdnProvider,
    psiphon_cdn_proto: cdnProto,
    psiphon_cdn_host: cfg.cdnHost.trim() || defaultSniForPsiphonCdnProvider(cdnProvider),
    ...(edgeIps ? { psiphon_cdn_edge_ips: edgeIps } : {}),
    endpoint: cfg.sshEndpoint.trim(),
    psiphon_ssh_user: cfg.sshUser.trim(),
    psiphon_ssh_pass: cfg.sshPass ? '***configured***' : '',
    fragment_size: regime === 'standard' ? 0 : 5,
    domestic_suffixes: cfg.domesticSplitTunnel ? ['.ir', '.shaparak.ir', '.gov.ir'] : [],
    psiphon_beast_mode: cfg.beastMode ?? true,
    psiphon_deep_scan: Boolean(cfg.deepScan),
    psiphon_via_aether: Boolean(cfg.proxyEnabled) ? false : (cfg.viaAether ?? true),
    psiphon_proxy_enabled: Boolean(cfg.proxyEnabled),
    ...(cfg.proxyEnabled
      ? {
          psiphon_proxy_mode: cfg.proxyMode || 'custom',
          ...(cfg.proxyMode !== 'system'
            ? {
                psiphon_proxy_host: (cfg.proxyHost || '127.0.0.1').trim(),
                psiphon_proxy_port: Math.min(65535, Math.max(1, Number(cfg.proxyPort) || 10808)),
                psiphon_proxy_auth: Boolean(cfg.proxyUseAuth),
                ...(cfg.proxyUseAuth
                  ? {
                      psiphon_proxy_user: (cfg.proxyUsername || '').trim(),
                      psiphon_proxy_pass: cfg.proxyPassword ? '***configured***' : '',
                      psiphon_proxy_domain: (cfg.proxyDomain || '').trim(),
                    }
                  : {}),
              }
            : {}),
        }
      : {}),
    connect_timeout_sec: 300,
  };
}

function normalizeRealityPublicKey(rawPbk: string): string {
  const trimmed = rawPbk.trim();
  if (!trimmed) return '';
  return trimmed.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function parseRawQueryPreservePlus(rawQuery: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!rawQuery) return out;
  for (const pair of rawQuery.split('&')) {
    if (!pair) continue;
    const idx = pair.indexOf('=');
    const rawK = idx >= 0 ? pair.slice(0, idx) : pair;
    const rawV = idx >= 0 ? pair.slice(idx + 1) : '';
    const k = decodeURIComponent(rawK.replace(/\+/g, '%2B'));
    const v = decodeURIComponent(rawV.replace(/\+/g, '%2B'));
    if (k) out[k] = v;
  }
  return out;
}

export function stripJsonCommentsAndTrailingCommas(raw: string): string {
  let s = raw.trim().replace(/^\uFEFF/, '');
  if (s.startsWith('```')) {
    const nl = s.indexOf('\n');
    if (nl >= 0) s = s.slice(nl + 1).trim();
    const endFence = s.lastIndexOf('```');
    if (endFence >= 0) s = s.slice(0, endFence).trim();
  }
  if (!s) return '';
  let noComments = '';
  let inString = false;
  let escaped = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inString) {
      noComments += c;
      if (escaped) {
        escaped = false;
      } else if (c === '\\') {
        escaped = true;
      } else if (c === '"') {
        inString = false;
      }
      continue;
    }
    if (c === '"') {
      inString = true;
      noComments += c;
      continue;
    }
    if (c === '/' && i + 1 < s.length) {
      if (s[i + 1] === '/') {
        i += 2;
        while (i < s.length && s[i] !== '\n') i++;
        if (i < s.length && s[i] === '\n') noComments += '\n';
        continue;
      }
      if (s[i + 1] === '*') {
        i += 2;
        while (i + 1 < s.length && !(s[i] === '*' && s[i + 1] === '/')) i++;
        i++;
        continue;
      }
    }
    noComments += c;
  }

  let out = '';
  inString = false;
  escaped = false;
  for (let i = 0; i < noComments.length; i++) {
    const c = noComments[i];
    if (inString) {
      out += c;
      if (escaped) {
        escaped = false;
      } else if (c === '\\') {
        escaped = true;
      } else if (c === '"') {
        inString = false;
      }
      continue;
    }
    if (c === '"') {
      inString = true;
      out += c;
      continue;
    }
    if (c === ',') {
      let j = i + 1;
      while (j < noComments.length && /\s/.test(noComments[j])) j++;
      if (j < noComments.length && (noComments[j] === '}' || noComments[j] === ']')) {
        continue;
      }
    }
    out += c;
  }
  return out.trim();
}

function extractRemarkFromJsonObj(obj: Record<string, unknown> | null | undefined): string {
  if (!obj) return '';
  for (const key of ['remarks', 'ps', 'name', 'title', 'remark']) {
    const v = obj[key];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return '';
}

function jsonToPositiveInt(val: unknown, fallback: number): number {
  if (typeof val === 'number' && Number.isFinite(val) && val > 0) return Math.round(val);
  if (typeof val === 'string') {
    const p = Number(val.trim());
    if (Number.isFinite(p) && p > 0) return Math.round(p);
  }
  return fallback;
}

function convertSingBoxOutboundToXrayTs(ob: Record<string, unknown>): Record<string, unknown> {
  if (typeof ob.protocol === 'string' && ob.protocol.trim()) return ob;
  const sbType = String(ob.type || '').trim().toLowerCase();
  if (!sbType) return ob;
  const tag = String(ob.tag || '').trim() || 'proxy';
  if (sbType === 'direct' || sbType === 'freedom') return { tag, protocol: 'freedom' };
  if (sbType === 'block' || sbType === 'blackhole') return { tag, protocol: 'blackhole' };
  if (sbType === 'dns') return { tag, protocol: 'dns' };

  const server = String(ob.server || '').trim();
  const port = jsonToPositiveInt(ob.server_port, 443);
  if (!server) return ob;

  const xrayOut: Record<string, unknown> = { tag };
  if (sbType === 'vless') {
    xrayOut.protocol = 'vless';
    const user: Record<string, unknown> = {
      id: String(ob.uuid || '').trim(),
      encryption: 'none',
    };
    const fl = String(ob.flow || '').trim();
    if (fl && fl.toLowerCase() !== 'none') user.flow = fl;
    xrayOut.settings = { vnext: [{ address: server, port, users: [user] }] };
  } else if (sbType === 'vmess') {
    xrayOut.protocol = 'vmess';
    xrayOut.settings = {
      vnext: [
        {
          address: server,
          port,
          users: [
            {
              id: String(ob.uuid || '').trim(),
              alterId: typeof ob.alter_id === 'number' ? ob.alter_id : Number(ob.alter_id || 0) || 0,
              security: String(ob.security || 'auto').trim() || 'auto',
            },
          ],
        },
      ],
    };
  } else if (sbType === 'trojan') {
    xrayOut.protocol = 'trojan';
    xrayOut.settings = { servers: [{ address: server, port, password: String(ob.password || '') }] };
  } else if (sbType === 'shadowsocks' || sbType === 'ss') {
    xrayOut.protocol = 'shadowsocks';
    xrayOut.settings = {
      servers: [
        {
          address: server,
          port,
          method: String(ob.method || 'aes-256-gcm').trim() || 'aes-256-gcm',
          password: String(ob.password || ''),
        },
      ],
    };
  } else if (sbType === 'socks' || sbType === 'http') {
    xrayOut.protocol = sbType;
    const srv: Record<string, unknown> = { address: server, port };
    const u = String(ob.username || '');
    if (u) srv.users = [{ user: u, pass: String(ob.password || '') }];
    xrayOut.settings = { servers: [srv] };
  } else {
    return ob;
  }

  const stream: Record<string, unknown> = { network: 'tcp', security: 'none' };
  const tlsObj = ob.tls && typeof ob.tls === 'object' ? (ob.tls as Record<string, unknown>) : null;
  if (tlsObj && tlsObj.enabled === true) {
    const sni = String(tlsObj.server_name || '').trim();
    const utlsFp = String((tlsObj.utls as Record<string, unknown> | undefined)?.fingerprint || '').trim();
    const realityObj = tlsObj.reality && typeof tlsObj.reality === 'object'
      ? (tlsObj.reality as Record<string, unknown>)
      : null;
    if (realityObj && realityObj.enabled === true) {
      stream.security = 'reality';
      stream.realitySettings = {
        serverName: sni,
        fingerprint: utlsFp || 'chrome',
        publicKey: normalizeRealityPublicKey(String(realityObj.public_key || '')),
        shortId: String(realityObj.short_id || '').trim(),
        spiderX: '/',
      };
    } else {
      stream.security = 'tls';
      const tlsSet: Record<string, unknown> = {
        serverName: sni,
        allowInsecure: Boolean(tlsObj.insecure),
      };
      if (Array.isArray(tlsObj.alpn) && tlsObj.alpn.length > 0) tlsSet.alpn = tlsObj.alpn;
      if (utlsFp) tlsSet.fingerprint = utlsFp;
      stream.tlsSettings = tlsSet;
    }
  }
  const trObj = ob.transport && typeof ob.transport === 'object'
    ? (ob.transport as Record<string, unknown>)
    : null;
  if (trObj) {
    const trType = String(trObj.type || '').trim().toLowerCase();
    const trPath = String(trObj.path || '/') || '/';
    if (trType === 'ws') {
      stream.network = 'ws';
      const wsSet: Record<string, unknown> = { path: trPath };
      if (trObj.headers && typeof trObj.headers === 'object') wsSet.headers = trObj.headers;
      stream.wsSettings = wsSet;
    } else if (trType === 'grpc') {
      stream.network = 'grpc';
      stream.grpcSettings = { serviceName: String(trObj.service_name || '') };
    } else if (trType === 'http') {
      stream.network = 'http';
      const httpSet: Record<string, unknown> = { path: trPath };
      if (Array.isArray(trObj.host)) httpSet.host = trObj.host;
      else if (typeof trObj.host === 'string' && trObj.host.trim()) httpSet.host = [trObj.host.trim()];
      stream.httpSettings = httpSet;
    } else if (trType === 'httpupgrade') {
      stream.network = 'httpupgrade';
      const huSet: Record<string, unknown> = { path: trPath };
      if (typeof trObj.host === 'string' && trObj.host.trim()) huSet.host = trObj.host.trim();
      stream.httpupgradeSettings = huSet;
    } else if (trType === 'xhttp' || trType === 'splithttp') {
      stream.network = 'xhttp';
      const xhSet: Record<string, unknown> = { path: trPath };
      if (typeof trObj.host === 'string' && trObj.host.trim()) xhSet.host = trObj.host.trim();
      if (typeof trObj.mode === 'string' && trObj.mode.trim()) xhSet.mode = trObj.mode.trim();
      stream.xhttpSettings = xhSet;
    }
  }
  xrayOut.streamSettings = stream;
  return xrayOut;
}

const ADBLOCKER_DOMAINS_TS = [
  'domain:doubleclick.net',
  'domain:googlesyndication.com',
  'domain:googleadservices.com',
  'domain:adservice.google.com',
  'domain:pagead2.googlesyndication.com',
  'domain:ads.youtube.com',
  'domain:app-measurement.com',
  'domain:adnxs.com',
  'domain:adsrvr.org',
  'domain:taboola.com',
  'domain:outbrain.com',
  'domain:rubiconproject.com',
  'domain:pubmatic.com',
  'domain:criteo.com',
  'domain:yektanet.com',
  'domain:tapsell.ir',
  'domain:adivery.com',
  'domain:sabavision.com',
];

export function isValidVlessEncryption(raw?: string | null): boolean {
  const clean = (raw || '').trim();
  if (!clean) return false;
  if (clean.toLowerCase() === 'none') return true;
  return /^mlkem768x25519plus\.(native|xorpub|random)\.(0rtt|1rtt)\..+$/i.test(clean);
}

export function normalizeVlessEncryption(raw?: string | null): string {
  const clean = (raw || '').trim();
  return isValidVlessEncryption(clean) ? (clean.toLowerCase() === 'none' ? 'none' : clean) : 'none';
}

function parseFinalMaskObjectTs(raw?: string | null): Record<string, unknown> | null {
  const clean = (raw || '').trim();
  if (!clean || clean.toLowerCase() === 'default' || clean.toLowerCase() === 'none') return null;
  if (!clean.startsWith('{')) return null;
  try {
    const parsed = JSON.parse(clean) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function normalizeXrayRootTs(root: Record<string, unknown>): void {
  if (root.log && typeof root.log === 'object' && !Array.isArray(root.log)) {
    const logObj = root.log as Record<string, unknown>;
    delete logObj.access;
    delete logObj.error;
    if (!logObj.loglevel) logObj.loglevel = 'error';
  }
  if (!Array.isArray(root.outbounds)) return;
  let assignedPrimaryTag = false;
  root.outbounds = root.outbounds.map((item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
    const ob = convertSingBoxOutboundToXrayTs(item as Record<string, unknown>);
    const proto = String(ob.protocol || '').trim().toLowerCase();
    if (proto) ob.protocol = proto;

    if (proto && proto !== 'freedom' && proto !== 'blackhole' && proto !== 'dns') {
      const curTag = String(ob.tag || '').trim();
      if (!curTag && !assignedPrimaryTag) {
        ob.tag = 'proxy';
        assignedPrimaryTag = true;
      } else if (curTag === 'proxy') {
        assignedPrimaryTag = true;
      }
    }

    const stream = ob.streamSettings && typeof ob.streamSettings === 'object'
      ? (ob.streamSettings as Record<string, unknown>)
      : null;
    let netName = String(stream?.network || 'tcp').trim().toLowerCase() || 'tcp';
    if (netName === 'raw') netName = 'tcp';
    else if (netName === 'splithttp' || netName === 'h2' || netName === 'http') netName = 'xhttp';
    else if (netName === 'mkcp') netName = 'kcp';
    const secName = String(stream?.security || 'none').trim().toLowerCase() || 'none';
    if (stream) {
      stream.network = netName;
      stream.security = secName;
      delete stream.dialMode;
      delete stream.browserDialer;
      if (typeof stream.finalmask === 'string') {
        const fmObj = parseFinalMaskObjectTs(stream.finalmask);
        if (fmObj) stream.finalmask = fmObj;
        else delete stream.finalmask;
      }
      if (stream.tlsSettings && typeof stream.tlsSettings === 'object' && !Array.isArray(stream.tlsSettings)) {
        delete (stream.tlsSettings as Record<string, unknown>).allowInsecure;
      }
      if (netName === 'xhttp' && !stream.xhttpSettings && stream.httpSettings && typeof stream.httpSettings === 'object') {
        const hs = stream.httpSettings as Record<string, unknown>;
        const xh: Record<string, unknown> = { path: String(hs.path || '/') || '/' };
        if (Array.isArray(hs.host) && hs.host.length > 0) xh.host = String(hs.host[0] || '');
        else if (typeof hs.host === 'string' && hs.host.trim()) xh.host = hs.host.trim();
        stream.xhttpSettings = xh;
        delete stream.httpSettings;
      }
    }

    const settings = ob.settings && typeof ob.settings === 'object'
      ? (ob.settings as Record<string, unknown>)
      : null;
    if (settings) {
      if ('port' in settings) settings.port = jsonToPositiveInt(settings.port, 443);
      if (Array.isArray(settings.vnext)) {
        for (const vItem of settings.vnext) {
          if (!vItem || typeof vItem !== 'object') continue;
          const vObj = vItem as Record<string, unknown>;
          vObj.port = jsonToPositiveInt(vObj.port, 443);
          if (Array.isArray(vObj.users)) {
            for (const uItem of vObj.users) {
              if (!uItem || typeof uItem !== 'object') continue;
              const uObj = uItem as Record<string, unknown>;
              if (proto === 'vless') {
                uObj.encryption = normalizeVlessEncryption(String(uObj.encryption || ''));
                if ('flow' in uObj) {
                  const fl = String(uObj.flow || '').trim();
                  if (!fl || fl.toLowerCase() === 'none' || netName !== 'tcp' || (secName !== 'tls' && secName !== 'reality')) {
                    delete uObj.flow;
                  } else {
                    uObj.flow = fl;
                  }
                }
              } else if (proto === 'vmess') {
                if ('alterId' in uObj) {
                  uObj.alterId = typeof uObj.alterId === 'number' ? uObj.alterId : Number(uObj.alterId || 0) || 0;
                }
                if (!String(uObj.security || '').trim()) uObj.security = 'auto';
              }
            }
          }
        }
      }
      if (Array.isArray(settings.servers)) {
        for (const sItem of settings.servers) {
          if (!sItem || typeof sItem !== 'object') continue;
          const sObj = sItem as Record<string, unknown>;
          sObj.port = jsonToPositiveInt(sObj.port, 443);
        }
      }
    }
    return ob;
  });
}

function jsonNonBlankStringTs(ob: Record<string, unknown>, ...keys: string[]): string {
  for (const k of keys) {
    const v = ob[k];
    if (v === undefined || v === null) continue;
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      const s = String(v).trim();
      if (s && s.toLowerCase() !== 'null') return s;
    }
  }
  return '';
}

function jsonFirstNonNullValueTs(ob: Record<string, unknown>, ...keys: string[]): unknown {
  for (const k of keys) {
    const v = ob[k];
    if (v === undefined || v === null) continue;
    if (typeof v === 'string' && !v.trim()) continue;
    return v;
  }
  return undefined;
}

function parseSingBoxSnellOutboundTs(
  ob: Record<string, unknown>,
  fallbackRemark = ''
): { ok: true; parsed: ParsedProxyUri } | { ok: false; error: string } {
  const typeName = jsonNonBlankStringTs(ob, 'type', 'protocol').toLowerCase();
  if (typeName !== 'snell') {
    return { ok: false, error: 'نوع خروجی Snell معتبر نیست.' };
  }
  const server = jsonNonBlankStringTs(ob, 'server', 'address').replace(/^\[|\]$/g, '');
  if (!server) {
    return { ok: false, error: 'آدرس سرور (server) در کانفیگ Snell خالی است.' };
  }
  const rawPort = jsonFirstNonNullValueTs(ob, 'server_port', 'port');
  if (rawPort === undefined) {
    return { ok: false, error: 'پورت سرور (server_port) در کانفیگ Snell مشخص نشده است.' };
  }
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: `پورت سرور Snell نامعتبر است: ${String(rawPort)}` };
  }
  const psk = jsonNonBlankStringTs(ob, 'psk', 'password');
  if (!psk) {
    return { ok: false, error: 'کلید PSK در کانفیگ Snell خالی است.' };
  }
  let ver = 4;
  if (ob.version !== undefined && ob.version !== null && ob.version !== '') {
    const vNorm = typeof ob.version === 'string' ? ob.version.trim().replace(/^v/i, '') : ob.version;
    const parsedVer = Number(vNorm);
    if (!Number.isInteger(parsedVer) || parsedVer < 1 || parsedVer > 5) {
      return { ok: false, error: `نسخه Snell نامعتبر یا پشتیبانی‌نشده است (${String(ob.version)}). فقط نسخه‌های ۱ تا ۵ در هسته فعلی پشتیبانی می‌شوند.` };
    }
    ver = parsedVer;
  }
  const obfsObj =
    (ob.obfs_mode && typeof ob.obfs_mode === 'object' && !Array.isArray(ob.obfs_mode)
      ? (ob.obfs_mode as Record<string, unknown>)
      : ob.obfs && typeof ob.obfs === 'object' && !Array.isArray(ob.obfs)
      ? (ob.obfs as Record<string, unknown>)
      : null);
  let rawObfs = '';
  if (obfsObj) {
    if (obfsObj.enabled === false) {
      rawObfs = '';
    } else {
      rawObfs = jsonNonBlankStringTs(obfsObj, 'mode', 'type');
    }
  } else if (ob.obfs_mode !== undefined && ob.obfs_mode !== null) {
    rawObfs = ob.obfs_mode === false ? '' : String(ob.obfs_mode).trim();
  } else if (ob.obfs !== undefined && ob.obfs !== null) {
    rawObfs = ob.obfs === false ? '' : String(ob.obfs).trim();
  }
  rawObfs = rawObfs.toLowerCase();
  if (
    rawObfs &&
    rawObfs !== 'none' &&
    rawObfs !== 'off' &&
    rawObfs !== 'false' &&
    rawObfs !== 'plain' &&
    rawObfs !== 'disabled' &&
    rawObfs !== 'http' &&
    rawObfs !== 'obfs-http' &&
    rawObfs !== 'tls' &&
    rawObfs !== 'obfs-tls'
  ) {
    return { ok: false, error: `حالت مبهم‌سازی (obfs_mode) نامعتبر یا پشتیبانی‌نشده در Snell: ${rawObfs}` };
  }
  const obfsNorm =
    rawObfs === 'http' || rawObfs === 'obfs-http'
      ? 'http'
      : rawObfs === 'tls' || rawObfs === 'obfs-tls'
      ? 'tls'
      : '';
  const obfsHost = (obfsObj ? jsonNonBlankStringTs(obfsObj, 'host') : '') || jsonNonBlankStringTs(ob, 'obfs_host', 'obfs-host');
  const obfsUri = (obfsObj ? jsonNonBlankStringTs(obfsObj, 'uri') : '') || jsonNonBlankStringTs(ob, 'obfs_uri', 'obfs-uri');
  const userKey = jsonNonBlankStringTs(ob, 'user_key', 'userkey', 'client_id');
  if (new TextEncoder().encode(userKey).length > 255) {
    return { ok: false, error: 'طول user_key در Snell نباید بیشتر از ۲۵۵ بایت باشد.' };
  }
  const tag = jsonNonBlankStringTs(ob, 'tag', 'remarks') || fallbackRemark.trim() || `Snell-v${ver}-${server}`;
  const draft: ParsedProxyUri = {
    scheme: 'snell',
    tag,
    host: server,
    port,
    idOrPassword: psk,
    sni: obfsHost || server,
    network: 'tcp',
    security: obfsNorm || 'none',
    path: obfsUri || '/',
    wsHost: obfsHost || undefined,
    snellVersion: ver,
    snellObfs: obfsNorm,
    snellObfsHost: obfsHost || undefined,
    snellObfsUri: obfsUri || undefined,
    snellUserKey: userKey || undefined,
  };
  draft.rawConfigText = buildProxyUriFromParsed(draft);
  return { ok: true, parsed: draft };
}

function convertSingBoxOutboundToEntryTs(
  ob: Record<string, unknown>,
  diagnostics?: string[]
): string | null {
  const rawProto = jsonNonBlankStringTs(ob, 'protocol').toLowerCase();
  if (rawProto) {
    if (rawProto === 'freedom' || rawProto === 'blackhole' || rawProto === 'dns') return null;
    const tag = jsonNonBlankStringTs(ob, 'tag') || rawProto.toUpperCase();
    return JSON.stringify({ remarks: tag, outbounds: [ob] });
  }
  const sbType = jsonNonBlankStringTs(ob, 'type').toLowerCase();
  if (!sbType || ['direct', 'block', 'dns', 'selector', 'urltest', 'freedom', 'blackhole'].includes(sbType)) {
    return null;
  }
  const tag = jsonNonBlankStringTs(ob, 'tag');
  if (sbType === 'snell') {
    const res = parseSingBoxSnellOutboundTs(ob);
    if (res.ok) {
      return res.parsed.rawConfigText || buildProxyUriFromParsed(res.parsed);
    }
    diagnostics?.push(`Snell(${tag || jsonNonBlankStringTs(ob, 'server', 'address') || '?'}): ${res.error}`);
    return null;
  }
  if (sbType === 'anytls') {
    const server = jsonNonBlankStringTs(ob, 'server', 'address');
    const port = Number(jsonFirstNonNullValueTs(ob, 'server_port', 'port') ?? 443);
    const pass = jsonNonBlankStringTs(ob, 'password');
    if (!server || !pass || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    const tlsObj = ob.tls && typeof ob.tls === 'object' && !Array.isArray(ob.tls) ? (ob.tls as Record<string, unknown>) : null;
    const sni = (tlsObj ? jsonNonBlankStringTs(tlsObj, 'server_name') : '') || server;
    const insecure = tlsObj?.insecure === true;
    const alpn = Array.isArray(tlsObj?.alpn) ? tlsObj.alpn.map((x) => String(x).trim()).filter(Boolean).join(',') : '';
    const qp = [`sni=${encodeURIComponent(sni)}`];
    if (alpn) qp.push(`alpn=${encodeURIComponent(alpn)}`);
    if (insecure) qp.push('insecure=1');
    const label = tag || `AnyTLS-${server}`;
    return `anytls://${encodeURIComponent(pass)}@${server.includes(':') ? `[${server}]` : server}:${port}?${qp.join('&')}#${encodeURIComponent(label)}`;
  }
  if (sbType === 'wireguard') {
    const peers = Array.isArray(ob.peers) ? ob.peers : [];
    const peer0 = peers[0] && typeof peers[0] === 'object' ? (peers[0] as Record<string, unknown>) : null;
    const server = (peer0 ? jsonNonBlankStringTs(peer0, 'address') : '') || jsonNonBlankStringTs(ob, 'server', 'address');
    const port = Number((peer0 ? jsonFirstNonNullValueTs(peer0, 'port') : undefined) ?? jsonFirstNonNullValueTs(ob, 'server_port', 'port') ?? 51820);
    const priv = jsonNonBlankStringTs(ob, 'private_key');
    const peerPub = (peer0 ? jsonNonBlankStringTs(peer0, 'public_key') : '') || jsonNonBlankStringTs(ob, 'peer_public_key');
    if (!server || !priv || !peerPub || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    const localIp = Array.isArray(ob.local_address)
      ? ob.local_address.map((x) => String(x).trim()).filter(Boolean).join(',')
      : Array.isArray(ob.address)
      ? ob.address.map((x) => String(x).trim()).filter(Boolean).join(',')
      : jsonNonBlankStringTs(ob, 'local_address') || '172.16.0.2/32';
    const qp = [`publickey=${encodeURIComponent(peerPub)}`, `address=${encodeURIComponent(localIp)}`];
    const psk = (peer0 ? jsonNonBlankStringTs(peer0, 'pre_shared_key') : '') || jsonNonBlankStringTs(ob, 'pre_shared_key');
    if (psk) qp.push(`presharedkey=${encodeURIComponent(psk)}`);
    const label = tag || `WireGuard-${server}`;
    return `wireguard://${encodeURIComponent(priv)}@${server.includes(':') ? `[${server}]` : server}:${port}?${qp.join('&')}#${encodeURIComponent(label)}`;
  }
  if (['vless', 'vmess', 'trojan', 'shadowsocks', 'ss', 'socks', 'http'].includes(sbType)) {
    const converted = convertSingBoxOutboundToXrayTs(ob);
    if (!converted.protocol) return null;
    return JSON.stringify({ remarks: tag || sbType.toUpperCase(), outbounds: [converted] });
  }
  return null;
}

function parseCustomXrayJson(
  rawInput: string
): { ok: true; parsed: ParsedProxyUri } | { ok: false; error: string } {
  let candidate = rawInput.trim().replace(/^\uFEFF/, '');
  let fallbackRemark = '';
  if (candidate.toLowerCase().startsWith('json://')) {
    const after = candidate.slice('json://'.length);
    const hashIdx = after.indexOf('#');
    if (hashIdx >= 0) {
      try {
        fallbackRemark = decodeURIComponent(after.slice(hashIdx + 1));
      } catch {
        fallbackRemark = after.slice(hashIdx + 1);
      }
    }
    const payload = (hashIdx >= 0 ? after.slice(0, hashIdx) : after).trim();
    if (payload.startsWith('{') || payload.startsWith('[')) {
      candidate = payload;
    } else {
      let decodedUri = '';
      try {
        decodedUri = decodeURIComponent(payload).trim();
      } catch {
        decodedUri = '';
      }
      if (decodedUri.startsWith('{') || decodedUri.startsWith('[')) {
        candidate = decodedUri;
      } else {
        try {
          candidate = decodeBase64Utf8(payload).trim();
        } catch {
          candidate = payload;
        }
      }
    }
  } else if (!candidate.startsWith('{') && !candidate.startsWith('[') && !candidate.startsWith('```') && !candidate.includes('://')) {
    try {
      const b64Decoded = decodeBase64Utf8(candidate).trim();
      if (b64Decoded.startsWith('{') || b64Decoded.startsWith('[')) {
        candidate = b64Decoded;
      } else {
        return { ok: false, error: 'فرمت JSON یا لینک کانفیگ معتبر نیست.' };
      }
    } catch {
      return { ok: false, error: 'فرمت JSON یا لینک کانفیگ معتبر نیست.' };
    }
  }

  const cleaned = stripJsonCommentsAndTrailingCommas(candidate);
  if (!cleaned.startsWith('{') && !cleaned.startsWith('[')) {
    return { ok: false, error: 'فرمت JSON واردشده معتبر نیست.' };
  }

  try {
    const parsedUnknown = JSON.parse(cleaned) as unknown;
    let outerRemark = fallbackRemark;

    const resolveObj = (node: unknown, depth: number): Record<string, unknown> | null => {
      if (depth > 4 || !node || typeof node !== 'object') return null;
      if (Array.isArray(node)) {
        if (node.length === 0) return null;
        const first = node[0];
        if (first && typeof first === 'object' && !Array.isArray(first)) {
          const rec = first as Record<string, unknown>;
          if (Array.isArray(rec.outbounds)) return rec;
          if (typeof rec.protocol === 'string' || typeof rec.type === 'string') return { outbounds: node };
          return resolveObj(rec, depth + 1);
        }
        return null;
      }
      const rec = node as Record<string, unknown>;
      if (!outerRemark) outerRemark = extractRemarkFromJsonObj(rec);
      if (Array.isArray(rec.outbounds)) return rec;
      if (typeof rec.protocol === 'string' || (typeof rec.type === 'string' && typeof rec.server === 'string')) {
        return { outbounds: [rec] };
      }
      for (const key of ['fullConfig', 'config', 'xray_config_json']) {
        const sub = rec[key];
        if (!sub) continue;
        if (typeof sub === 'string') {
          const subClean = stripJsonCommentsAndTrailingCommas(sub);
          if (subClean.startsWith('{') || subClean.startsWith('[')) {
            const inner = resolveObj(JSON.parse(subClean), depth + 1);
            if (inner) return inner;
          }
        } else {
          const inner = resolveObj(sub, depth + 1);
          if (inner) return inner;
        }
      }
      return null;
    };

    const root = resolveObj(parsedUnknown, 0);
    if (!root || !Array.isArray(root.outbounds) || root.outbounds.length === 0) {
      return { ok: false, error: 'فایل JSON فاقد بخش outbounds یا protocol معتبر Xray است.' };
    }

    // Intercept sing-box Snell outbound(s) BEFORE Xray normalization so no fields are lost or clamped.
    for (const item of root.outbounds) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const rec = item as Record<string, unknown>;
        const obType = String(rec.type || rec.protocol || '').trim().toLowerCase();
        if (obType === 'snell') {
          return parseSingBoxSnellOutboundTs(rec, outerRemark);
        }
      }
    }

    normalizeXrayRootTs(root);

    const outbounds = root.outbounds.filter(
      (item): item is Record<string, unknown> => Boolean(item && typeof item === 'object')
    );
    const primaryOut =
      outbounds.find((ob) => {
        const p = String(ob.protocol || '').trim().toLowerCase();
        return p !== '' && p !== 'freedom' && p !== 'blackhole' && p !== 'dns';
      }) || outbounds[0];

    if (!primaryOut) {
      return { ok: false, error: 'خروجی معتبر در outbounds پیدا نشد.' };
    }

    const protoRaw = String(primaryOut.protocol || 'xray').trim().toLowerCase() || 'xray';
    if (!String(primaryOut.tag || '').trim()) {
      primaryOut.tag = 'proxy';
    }
    const obTag = String(primaryOut.tag || 'proxy').trim();

    let host = 'custom-xray';
    let port = 443;
    const settings =
      primaryOut.settings && typeof primaryOut.settings === 'object'
        ? (primaryOut.settings as Record<string, unknown>)
        : null;
    if (settings) {
      const vnext = Array.isArray(settings.vnext) ? (settings.vnext[0] as Record<string, unknown> | undefined) : undefined;
      const servers = Array.isArray(settings.servers) ? (settings.servers[0] as Record<string, unknown> | undefined) : undefined;
      const peers = Array.isArray(settings.peers) ? (settings.peers[0] as Record<string, unknown> | undefined) : undefined;
      if (vnext) {
        host = String(vnext.address || host).trim() || host;
        const pNum = Number(vnext.port);
        if (Number.isFinite(pNum) && pNum >= 1 && pNum <= 65535) port = pNum;
      } else if (servers) {
        host = String(servers.address || host).trim() || host;
        const pNum = Number(servers.port);
        if (Number.isFinite(pNum) && pNum >= 1 && pNum <= 65535) port = pNum;
      } else if (peers && typeof peers.endpoint === 'string') {
        const ep = peers.endpoint.trim();
        const colonIdx = ep.lastIndexOf(':');
        if (colonIdx > 0) {
          host = ep.slice(0, colonIdx).replace(/^\[|\]$/g, '');
          const pNum = Number(ep.slice(colonIdx + 1));
          if (Number.isFinite(pNum) && pNum >= 1 && pNum <= 65535) port = pNum;
        }
      } else if (typeof settings.address === 'string' && settings.address.trim()) {
        host = settings.address.trim();
        const pNum = Number(settings.port);
        if (Number.isFinite(pNum) && pNum >= 1 && pNum <= 65535) port = pNum;
      }
    }

    const stream =
      primaryOut.streamSettings && typeof primaryOut.streamSettings === 'object'
        ? (primaryOut.streamSettings as Record<string, unknown>)
        : null;
    const netType = String(stream?.network || 'tcp').trim() || 'tcp';
    const secType = String(stream?.security || 'none').trim() || 'none';
    const tlsObj = stream?.tlsSettings as Record<string, unknown> | undefined;
    const realityObj = stream?.realitySettings as Record<string, unknown> | undefined;
    const xhttpObj = stream?.xhttpSettings as Record<string, unknown> | undefined;
    const wsObj = stream?.wsSettings as Record<string, unknown> | undefined;
    const grpcObj = stream?.grpcSettings as Record<string, unknown> | undefined;
    const sni =
      String(tlsObj?.serverName || realityObj?.serverName || '').trim() || '';

    let userEncryption = 'none';
    let userFlow = '';
    let userId = 'json';
    if (settings) {
      const vnext0 = Array.isArray(settings.vnext) ? (settings.vnext[0] as Record<string, unknown> | undefined) : undefined;
      const srv0 = Array.isArray(settings.servers) ? (settings.servers[0] as Record<string, unknown> | undefined) : undefined;
      const u0 = vnext0 && Array.isArray(vnext0.users) ? (vnext0.users[0] as Record<string, unknown> | undefined) : undefined;
      if (u0) {
        if (typeof u0.id === 'string' && u0.id.trim()) userId = u0.id.trim();
        if (typeof u0.encryption === 'string' && u0.encryption.trim()) userEncryption = u0.encryption.trim();
        if (typeof u0.flow === 'string' && u0.flow.trim()) userFlow = u0.flow.trim();
      } else if (srv0 && typeof srv0.password === 'string' && srv0.password.trim()) {
        userId = srv0.password.trim();
      }
    }
    const routingObj = root.routing as Record<string, unknown> | undefined;
    const targetStrat = String(routingObj?.domainStrategy || 'AsIs').trim() || 'AsIs';
    const fmRaw =
      stream?.finalmask && typeof stream.finalmask === 'object' ? JSON.stringify(stream.finalmask) : '';
    const extraRaw =
      xhttpObj?.extra && typeof xhttpObj.extra === 'object'
        ? JSON.stringify(xhttpObj.extra)
        : typeof xhttpObj?.extra === 'string'
          ? xhttpObj.extra
          : '';
    const alpnVal = Array.isArray(tlsObj?.alpn)
      ? tlsObj.alpn.map((a) => String(a)).join(',')
      : typeof tlsObj?.alpn === 'string'
        ? tlsObj.alpn
        : '';
    const curveVal = Array.isArray(tlsObj?.curvePreferences)
      ? tlsObj.curvePreferences.map((c) => String(c)).join(',')
      : typeof tlsObj?.curvePreferences === 'string'
        ? tlsObj.curvePreferences
        : '';

    const displayTag =
      outerRemark ||
      extractRemarkFromJsonObj(root) ||
      extractRemarkFromJsonObj(primaryOut) ||
      (obTag && obTag !== 'proxy'
        ? obTag
        : host !== 'custom-xray'
          ? `Xray-${protoRaw.toUpperCase()} (${host})`
          : `Xray-JSON (${protoRaw})`);

    const normalizedScheme: ParsedProxyUri['scheme'] =
      protoRaw === 'vless' ||
      protoRaw === 'vmess' ||
      protoRaw === 'trojan' ||
      protoRaw === 'wireguard' ||
      protoRaw === 'socks' ||
      protoRaw === 'http'
        ? protoRaw
        : protoRaw === 'shadowsocks' || protoRaw === 'ss'
          ? 'ss'
          : 'xray';

    return {
      ok: true,
      parsed: {
        scheme: normalizedScheme,
        tag: displayTag,
        host,
        port,
        idOrPassword: userId,
        sni,
        network: netType,
        security: secType,
        path: String(xhttpObj?.path || wsObj?.path || '/'),
        wsHost: String(xhttpObj?.host || (wsObj?.headers as Record<string, unknown> | undefined)?.Host || ''),
        mode: String(xhttpObj?.mode || ''),
        extra: extraRaw,
        serviceName: String(grpcObj?.serviceName || ''),
        authority: String(grpcObj?.authority || ''),
        encryption: normalizedScheme === 'vless' ? normalizeVlessEncryption(userEncryption) : userEncryption,
        flow: userFlow,
        finalMask: fmRaw,
        targetStrategy: targetStrat,
        fp: String(tlsObj?.fingerprint || realityObj?.fingerprint || ''),
        alpn: alpnVal,
        pcs: String(tlsObj?.pinnedPeerCertSha256 || ''),
        vcn: String(tlsObj?.verifyPeerCertByName || ''),
        ech: String(tlsObj?.echConfigList || ''),
        echForceQuery: String(tlsObj?.echForceQuery || ''),
        curve: curveVal,
        pbk: String(realityObj?.publicKey || ''),
        sid: String(realityObj?.shortId || ''),
        spx: String(realityObj?.spiderX || ''),
        pqv: String(realityObj?.mldsa65Verify || ''),
        rawXrayJson: JSON.stringify(root),
      },
    };
  } catch {
    return { ok: false, error: 'فرمت JSON واردشده معتبر نیست.' };
  }
}

const FIXED_LEN_BITS = new Uint8Array(288);
for (let i = 0; i <= 143; i++) FIXED_LEN_BITS[i] = 8;
for (let i = 144; i <= 255; i++) FIXED_LEN_BITS[i] = 9;
for (let i = 256; i <= 279; i++) FIXED_LEN_BITS[i] = 7;
for (let i = 280; i <= 287; i++) FIXED_LEN_BITS[i] = 8;
const FIXED_DIST_BITS = new Uint8Array(32).fill(5);
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
const LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
  35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
  3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
  257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
  7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];

interface HuffTable {
  maxBits: number;
  counts: number[];
  symbols: number[];
}

function buildHuffTable(lengths: ArrayLike<number>): HuffTable {
  let maxBits = 0;
  for (let i = 0; i < lengths.length; i++) {
    if (lengths[i] > maxBits) maxBits = lengths[i];
  }
  const counts = new Array(maxBits + 1).fill(0);
  for (let i = 0; i < lengths.length; i++) {
    if (lengths[i] > 0) counts[lengths[i]]++;
  }
  const offsets = new Array(maxBits + 1).fill(0);
  let left = 1;
  for (let b = 1; b <= maxBits; b++) {
    left <<= 1;
    left -= counts[b];
    if (left < 0) throw new Error('Invalid Huffman tree');
    offsets[b] = offsets[b - 1] + counts[b - 1];
  }
  const symbols = new Array(lengths.length).fill(0);
  for (let sym = 0; sym < lengths.length; sym++) {
    const len = lengths[sym];
    if (len > 0) {
      symbols[offsets[len]++] = sym;
    }
  }
  return { maxBits, counts, symbols };
}

function inflateZlibSync(src: Uint8Array): Uint8Array {
  if (src.length < 6) throw new Error('Too short for zlib stream');
  let offset = 0;
  const cmf = src[0];
  const flg = src[1];
  if ((cmf & 0x0f) === 8 && (((cmf << 8) | flg) % 31) === 0) {
    offset = (flg & 0x20) !== 0 ? 6 : 2;
  }
  let bitPos = offset * 8;
  const readBits = (n: number): number => {
    let val = 0;
    for (let i = 0; i < n; i++) {
      const byteIdx = bitPos >> 3;
      if (byteIdx >= src.length) throw new Error('Unexpected EOF in deflate stream');
      const bit = (src[byteIdx] >> (bitPos & 7)) & 1;
      val |= bit << i;
      bitPos++;
    }
    return val;
  };
  const decodeSym = (t: HuffTable): number => {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= t.maxBits; len++) {
      code |= readBits(1);
      const count = t.counts[len];
      if (code - count < first) {
        return t.symbols[index + (code - first)];
      }
      index += count;
      first += count;
      first <<= 1;
      code <<= 1;
    }
    throw new Error('Invalid Huffman symbol');
  };

  const out: number[] = [];
  let bfinal = 0;
  do {
    bfinal = readBits(1);
    const btype = readBits(2);
    if (btype === 0) {
      bitPos = (bitPos + 7) & ~7;
      const byteOff = bitPos >> 3;
      if (byteOff + 4 > src.length) throw new Error('Truncated stored block');
      const len = src[byteOff] | (src[byteOff + 1] << 8);
      bitPos += 32;
      const start = bitPos >> 3;
      if (start + len > src.length) throw new Error('Truncated stored payload');
      for (let i = 0; i < len; i++) out.push(src[start + i]);
      bitPos += len * 8;
    } else if (btype === 1 || btype === 2) {
      let litTable: HuffTable;
      let distTable: HuffTable;
      if (btype === 1) {
        litTable = buildHuffTable(FIXED_LEN_BITS);
        distTable = buildHuffTable(FIXED_DIST_BITS);
      } else {
        const hlit = readBits(5) + 257;
        const hdist = readBits(5) + 1;
        const hclen = readBits(4) + 4;
        const clLens = new Uint8Array(19);
        for (let i = 0; i < hclen; i++) clLens[CL_ORDER[i]] = readBits(3);
        const clTable = buildHuffTable(clLens);
        const allLens = new Uint8Array(hlit + hdist);
        let idx = 0;
        while (idx < allLens.length) {
          const sym = decodeSym(clTable);
          if (sym < 16) {
            allLens[idx++] = sym;
          } else {
            let rep = 0;
            let fill = 0;
            if (sym === 16) {
              if (idx === 0) throw new Error('Invalid RLE');
              fill = allLens[idx - 1];
              rep = 3 + readBits(2);
            } else if (sym === 17) {
              rep = 3 + readBits(3);
            } else {
              rep = 11 + readBits(7);
            }
            for (let r = 0; r < rep && idx < allLens.length; r++) {
              allLens[idx++] = fill;
            }
          }
        }
        litTable = buildHuffTable(allLens.subarray(0, hlit));
        distTable = buildHuffTable(allLens.subarray(hlit));
      }

      while (true) {
        const sym = decodeSym(litTable);
        if (sym < 256) {
          out.push(sym);
        } else if (sym === 256) {
          break;
        } else {
          const lIdx = sym - 257;
          if (lIdx >= LEN_BASE.length) throw new Error('Invalid length symbol');
          const length = LEN_BASE[lIdx] + readBits(LEN_EXTRA[lIdx]);
          const dSym = decodeSym(distTable);
          if (dSym >= DIST_BASE.length) throw new Error('Invalid distance symbol');
          const dist = DIST_BASE[dSym] + readBits(DIST_EXTRA[dSym]);
          for (let i = 0; i < length; i++) {
            out.push(out[out.length - dist] ?? 0);
          }
        }
      }
    } else {
      throw new Error('Reserved deflate block type');
    }
  } while (bfinal === 0);

  return new Uint8Array(out);
}

function splitEndpointHostPort(rawEp: string, defaultPort = 51820): { host: string; port: number } {
  const clean = rawEp.trim();
  if (!clean) return { host: '', port: defaultPort };
  if (clean.startsWith('[')) {
    const endBracket = clean.indexOf(']');
    if (endBracket > 0) {
      const innerRaw = clean.slice(1, endBracket).trim();
      const innerNoPath = innerRaw.split('/')[0].trim();
      const rest = clean.slice(endBracket + 1).trim().split('/')[0].trim();
      const outerRaw = rest.startsWith(':') ? Number(rest.slice(1).trim()) : NaN;
      const outerPort =
        Number.isFinite(outerRaw) && outerRaw >= 1 && outerRaw <= 65535 ? outerRaw : undefined;
      // Handle malformed bracketed host:port/ links like [example.xyz:51821/]:51820
      const innerFirstColon = innerNoPath.indexOf(':');
      const innerLastColon = innerNoPath.lastIndexOf(':');
      if (innerLastColon > 0 && innerFirstColon === innerLastColon) {
        const innerHost = innerNoPath.slice(0, innerLastColon).trim();
        const innerPortNum = Number(innerNoPath.slice(innerLastColon + 1).trim());
        const innerPort =
          Number.isFinite(innerPortNum) && innerPortNum >= 1 && innerPortNum <= 65535
            ? innerPortNum
            : undefined;
        if (innerHost) {
          return { host: innerHost, port: innerPort ?? outerPort ?? defaultPort };
        }
      }
      return { host: innerNoPath, port: outerPort ?? defaultPort };
    }
  }
  const noPath = clean.split('/')[0].trim();
  const firstColon = noPath.indexOf(':');
  const lastColon = noPath.lastIndexOf(':');
  if (lastColon > 0 && firstColon === lastColon) {
    const host = noPath.slice(0, lastColon).trim();
    const port = Number(noPath.slice(lastColon + 1).trim());
    if (Number.isFinite(port) && port >= 1 && port <= 65535) {
      return { host, port };
    }
  }
  return { host: noPath.replace(/^\[|\]$/g, ''), port: defaultPort };
}

function parseWireguardOrAmneziaIni(
  rawIni: string,
  tagHint = ''
): { ok: true; parsed: ParsedProxyUri } | { ok: false; error: string } {
  const clean = rawIni.trim().replace(/^\uFEFF/, '');
  let section = '';
  const iface: Record<string, string> = {};
  const peer: Record<string, string> = {};
  let inlineTag = tagHint;

  for (const rawLine of clean.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('#') || trimmed.startsWith(';')) {
      const commentBody = trimmed.slice(1).trim();
      if (!inlineTag && commentBody && !commentBody.includes('=')) {
        inlineTag = commentBody;
      }
      continue;
    }
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      section = trimmed.slice(1, -1).trim().toLowerCase();
      continue;
    }
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim().toLowerCase();
    const rawVal = trimmed.slice(eq + 1).trim();
    const val =
      key === 'i1' ||
      key === 'i2' ||
      key === 'i3' ||
      key === 'i4' ||
      key === 'i5' ||
      key === 'privatekey' ||
      key === 'publickey' ||
      key === 'presharedkey'
        ? rawVal
        : rawVal.replace(/\s+[#;].*$/, '').trim();
    if (section === 'interface') {
      iface[key] = val;
    } else if (section === 'peer') {
      peer[key] = val;
    }
  }

  const privKey = (iface.privatekey || '').trim();
  const peerPub = (peer.publickey || '').trim();
  const ep = splitEndpointHostPort(peer.endpoint || '', 51820);
  if (!privKey || !peerPub || !ep.host) {
    return {
      ok: false,
      error: 'فایل WireGuard/AmneziaWG فاقد PrivateKey، PublicKey یا Endpoint معتبر است.',
    };
  }

  const numOrUndef = (v?: string): number | undefined => {
    if (!v) return undefined;
    const n = Number(v.trim());
    return Number.isFinite(n) ? Math.round(n) : undefined;
  };
  const jc = numOrUndef(iface.jc);
  const jmin = numOrUndef(iface.jmin);
  const jmax = numOrUndef(iface.jmax);
  const s1 = numOrUndef(iface.s1);
  const s2 = numOrUndef(iface.s2);
  const h1 = numOrUndef(iface.h1);
  const h2 = numOrUndef(iface.h2);
  const h3 = numOrUndef(iface.h3);
  const h4 = numOrUndef(iface.h4);
  const i1 = (iface.i1 || '').trim() || undefined;
  const i2 = (iface.i2 || '').trim() || undefined;
  const i3 = (iface.i3 || '').trim() || undefined;
  const i4 = (iface.i4 || '').trim() || undefined;
  const i5 = (iface.i5 || '').trim() || undefined;
  const isAmnezia =
    jc !== undefined ||
    s1 !== undefined ||
    s2 !== undefined ||
    h1 !== undefined ||
    Boolean(i1 || i2 || i3 || i4 || i5);

  const mtuRaw = Number(iface.mtu || (isAmnezia ? 1376 : 1280));
  const mtu = Number.isFinite(mtuRaw) && mtuRaw >= 576 && mtuRaw <= 1500 ? Math.round(mtuRaw) : 1280;
  const localIp = (iface.address || '10.8.0.2/32').trim();
  const dns = (iface.dns || '1.1.1.1,8.8.8.8').trim();
  const psk = (peer.presharedkey || iface.presharedkey || '').trim() || undefined;

  return {
    ok: true,
    parsed: {
      scheme: isAmnezia ? 'amneziawg' : 'wireguard',
      tag: inlineTag || `${isAmnezia ? 'AmneziaWG' : 'WireGuard'}-${ep.host}`,
      host: ep.host,
      port: ep.port,
      idOrPassword: privKey,
      sni: '',
      network: 'udp',
      security: isAmnezia ? 'amneziawg' : 'wireguard',
      path: '/',
      pbk: peerPub,
      presharedKey: psk,
      localIp,
      dns,
      mtu,
      jc,
      jmin,
      jmax,
      s1,
      s2,
      h1,
      h2,
      h3,
      h4,
      i1,
      i2,
      i3,
      i4,
      i5,
      rawConfigText: clean,
    },
  };
}

function parseAmneziaVpnUri(rawUri: string): { ok: true; parsed: ParsedProxyUri } | { ok: false; error: string } {
  const afterScheme = rawUri.slice('vpn://'.length);
  const fragRaw = afterScheme.includes('#') ? afterScheme.slice(afterScheme.indexOf('#') + 1) : '';
  let tagHint = '';
  if (fragRaw) {
    try {
      tagHint = decodeURIComponent(fragRaw).trim();
    } catch {
      tagHint = fragRaw.trim();
    }
  }
  const payload = afterScheme.split('#')[0].trim();
  if (!payload) {
    return { ok: false, error: 'لینک vpn:// (AmneziaVPN) خالی است.' };
  }
  try {
    const rawBytes = decodeBase64Bytes(payload);
    let jsonStr = '';
    if (rawBytes.length > 4) {
      const candidates = [rawBytes.subarray(4), rawBytes];
      for (const cand of candidates) {
        try {
          const inf = inflateZlibSync(cand);
          const txt = new TextDecoder().decode(inf).trim();
          if (txt.startsWith('{')) {
            jsonStr = txt;
            break;
          }
        } catch {
          // try next offset
        }
      }
    }
    if (!jsonStr) {
      const plain = new TextDecoder().decode(rawBytes).trim();
      if (plain.startsWith('{')) jsonStr = plain;
    }
    if (!jsonStr) {
      return { ok: false, error: 'فشرده‌سازی باینری لینک vpn:// Amnezia قابل رمزگشایی نیست.' };
    }
    const obj = JSON.parse(jsonStr) as Record<string, unknown>;
    const desc = String(obj.description || '').trim();
    const defaultTag = tagHint || desc || 'AmneziaVPN';
    const containers = Array.isArray(obj.containers) ? (obj.containers as Array<Record<string, unknown>>) : [];
    const preferredName = String(obj.defaultContainer || '').trim();
    const picked =
      containers.find((c) => c.container === preferredName) ||
      containers.find((c) => Boolean(c.awg) || Boolean(c.wireguard)) ||
      containers[0];
    if (picked) {
      const awgObj = (picked.awg || picked.wireguard) as Record<string, unknown> | undefined;
      const lastConfig = String(awgObj?.last_config || '').trim();
      if (lastConfig.startsWith('{')) {
        const inner = JSON.parse(lastConfig) as Record<string, unknown>;
        if (typeof inner.config === 'string' && inner.config.includes('[Interface]')) {
          const parsedIni = parseWireguardOrAmneziaIni(inner.config, defaultTag);
          if (parsedIni.ok) {
            parsedIni.parsed.rawConfigText = rawUri;
            return parsedIni;
          }
        }
      } else if (lastConfig.includes('[Interface]')) {
        const parsedIni = parseWireguardOrAmneziaIni(lastConfig, defaultTag);
        if (parsedIni.ok) {
          parsedIni.parsed.rawConfigText = rawUri;
          return parsedIni;
        }
      }
      const xrayObj = picked.xray as Record<string, unknown> | undefined;
      const xrayCfg = xrayObj?.last_config ? String(xrayObj.last_config).trim() : '';
      if (xrayCfg.startsWith('{')) {
        return parseCustomXrayJson(xrayCfg);
      }
    }
    return { ok: false, error: 'پروتکل پشتیبانی‌شده در بسته Amnezia vpn:// پیدا نشد.' };
  } catch {
    return { ok: false, error: 'ساختار لینک vpn:// (AmneziaVPN) نامعتبر است.' };
  }
}

export function parseProxyUri(rawUri: string): { ok: true; parsed: ParsedProxyUri } | { ok: false; error: string } {
  const trimmed = rawUri.trim().replace(/^\uFEFF/, '');
  if (!trimmed) {
    return {
      ok: false,
      error: 'لطفاً ابتدا یک لینک VLESS، VMess، Trojan، Shadowsocks، WireGuard، AmneziaVPN، SOCKS/HTTP یا JSON وارد کنید.',
    };
  }

  const lowerTrim = trimmed.toLowerCase();
  if (lowerTrim.startsWith('vpn://')) {
    return parseAmneziaVpnUri(trimmed);
  }

  if (
    (/\[interface\]/i.test(trimmed) && /\[peer\]/i.test(trimmed)) ||
    (/^\s*privatekey\s*=/im.test(trimmed) && /^\s*endpoint\s*=/im.test(trimmed))
  ) {
    return parseWireguardOrAmneziaIni(trimmed);
  }

  if (
    trimmed.startsWith('{') ||
    trimmed.startsWith('[') ||
    trimmed.startsWith('```') ||
    lowerTrim.startsWith('json://') ||
    !trimmed.includes('://')
  ) {
    const jsonTry = parseCustomXrayJson(trimmed);
    if (jsonTry.ok) return jsonTry;
    if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('```') || lowerTrim.startsWith('json://')) {
      return jsonTry;
    }
  }

  if (lowerTrim.startsWith('vmess://')) {
    const b64 = trimmed.slice('vmess://'.length).split('#')[0].trim();
    if (!b64) {
      return { ok: false, error: 'ساختار لینک VMess ناقص است.' };
    }
    try {
      const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
      const jsonStr =
        typeof atob === 'function'
          ? decodeURIComponent(escape(atob(normalized)))
          : Buffer.from(normalized, 'base64').toString('utf8');
      const data = JSON.parse(jsonStr) as Record<string, unknown>;
      const host = String(data.add || '').trim();
      const port = Number(data.port || 443);
      const id = String(data.id || '').trim();
      if (!host || !id || !Number.isFinite(port) || port < 1 || port > 65535) {
        return { ok: false, error: 'فیلدهای آدرس، پورت یا UUID در لینک VMess نامعتبر است.' };
      }
      return {
        ok: true,
        parsed: {
          scheme: 'vmess',
          tag: String(data.ps || 'ramer-vmess'),
          host,
          port,
          idOrPassword: id,
          sni: String(data.sni || data.host || host),
          network: String(data.net || 'ws'),
          security: String(data.tls || 'tls'),
          path: String(data.path || '/'),
        },
      };
    } catch {
      return { ok: false, error: 'کدگذاری Base64 یا JSON لینک VMess قابل خواندن نیست.' };
    }
  }

  // Handle socks:// / socks4:// / socks4a:// / socks5:// / socks5h:// with full-base64 or base64 userinfo
  const socksSchemeMatch = trimmed.match(/^(socks5h?|socks4a?|socks):\/\//i);
  if (socksSchemeMatch) {
    const sockVer = socksSchemeMatch[1].toLowerCase();
    const afterScheme = trimmed.slice(socksSchemeMatch[0].length);
    const hashIdx = afterScheme.indexOf('#');
    const fragRaw = hashIdx >= 0 ? afterScheme.slice(hashIdx + 1) : '';
    let tag = 'SOCKS';
    if (fragRaw) {
      try {
        tag = decodeURIComponent(fragRaw).trim() || 'SOCKS';
      } catch {
        tag = fragRaw.trim() || 'SOCKS';
      }
    }
    let body = (hashIdx >= 0 ? afterScheme.slice(0, hashIdx) : afterScheme).trim();
    const qIdx = body.indexOf('?');
    const rawQuery = qIdx >= 0 ? body.slice(qIdx + 1) : '';
    body = qIdx >= 0 ? body.slice(0, qIdx).trim() : body;
    const params = parseRawQueryPreservePlus(rawQuery);
    if (tag === 'SOCKS' && (params.remarks || params.remark || params.name)) {
      tag = params.remarks || params.remark || params.name;
    }

    if (!body.includes(':') && !body.includes('@')) {
      try {
        const b64 = decodeBase64Utf8(body).trim();
        if (b64.includes(':') || b64.includes('@')) body = b64;
      } catch {
        // leave body as-is
      }
    }

    let userPart = '';
    let passPart = '';
    let hostPortPart = body;
    const atIdx = body.lastIndexOf('@');
    if (atIdx >= 0) {
      let authRaw = body.slice(0, atIdx);
      hostPortPart = body.slice(atIdx + 1);
      try {
        authRaw = decodeURIComponent(authRaw);
      } catch {
        // keep literal auth
      }
      if (!authRaw.includes(':') && authRaw.length >= 4 && !/^(null|none)$/i.test(authRaw)) {
        try {
          const decodedAuth = decodeBase64Utf8(authRaw).trim();
          if (decodedAuth.includes(':')) authRaw = decodedAuth;
        } catch {
          // leave literal username
        }
      }
      const cIdx = authRaw.indexOf(':');
      if (cIdx >= 0) {
        userPart = authRaw.slice(0, cIdx);
        passPart = authRaw.slice(cIdx + 1);
      } else {
        userPart = authRaw;
      }
    }
    if (!userPart && (params.user || params.username)) {
      userPart = params.user || params.username;
      passPart = params.pass || params.password || passPart;
    }
    const { host, port } = splitEndpointHostPort(hostPortPart, 1080);
    if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
      return { ok: false, error: 'آدرس سرور یا شماره پورت در لینک SOCKS نامعتبر است.' };
    }
    return {
      ok: true,
      parsed: {
        scheme: 'socks',
        tag: tag === 'SOCKS' ? `SOCKS-${host}` : tag,
        host,
        port,
        idOrPassword: passPart,
        method: userPart || undefined,
        sni: params.sni || host,
        network: 'tcp',
        security: params.security === 'tls' ? 'tls' : 'none',
        path: '/',
        socksVersion: sockVer,
        targetStrategy: 'AsIs',
      },
    };
  }

  if (lowerTrim.startsWith('ss://')) {
    return parseShadowsocksUriTs(trimmed);
  }

  let schemePrefix = '';
  let normalizedUri = trimmed;
  if (/^wg:\/\//i.test(trimmed)) {
    schemePrefix = 'wireguard://';
    normalizedUri = `wireguard://${trimmed.slice(5)}`;
  } else if (/^awg:\/\//i.test(trimmed)) {
    schemePrefix = 'amneziawg://';
    normalizedUri = `amneziawg://${trimmed.slice(6)}`;
  } else {
    const matched = [
      'vless://',
      'trojan://',
      'ss://',
      'anytls://',
      'snell://',
      'wireguard://',
      'amneziawg://',
      'http://',
      'https://',
    ].find((p) => lowerTrim.startsWith(p));
    if (!matched) {
      return {
        ok: false,
        error: 'فرمت لینک باید با vless:// ،vmess:// ،trojan:// ،ss:// ،anytls:// ،snell:// ،wireguard:// ،amneziawg:// ،vpn:// ،socks:// ،http:// یا {JSON} شروع شود.',
      };
    }
    schemePrefix = matched;
    normalizedUri = `${matched}${trimmed.slice(matched.length)}`;
  }

  if (schemePrefix === 'wireguard://' || schemePrefix === 'amneziawg://') {
    try {
      const scheme: ParsedProxyUri['scheme'] =
        schemePrefix === 'amneziawg://' ? 'amneziawg' : 'wireguard';
      const rawAfterScheme = normalizedUri.slice(schemePrefix.length);
      const hashIdx = rawAfterScheme.indexOf('#');
      const beforeHash = hashIdx >= 0 ? rawAfterScheme.slice(0, hashIdx) : rawAfterScheme;
      const rawFrag = hashIdx >= 0 ? rawAfterScheme.slice(hashIdx + 1) : '';
      const qIdx = beforeHash.indexOf('?');
      const hostAndAuth = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
      const rawQuery = qIdx >= 0 ? beforeHash.slice(qIdx + 1) : '';
      const atIdx = hostAndAuth.lastIndexOf('@');
      const safeDecodePreservePlus = (rawPart: string): string => {
        if (!rawPart) return '';
        try {
          return decodeURIComponent(rawPart.replace(/\+/g, '%2B')).trim();
        } catch {
          return rawPart.trim();
        }
      };
      const rawUserInfo = atIdx >= 0 ? safeDecodePreservePlus(hostAndAuth.slice(0, atIdx)) : '';
      const hostPortPart = atIdx >= 0 ? hostAndAuth.slice(atIdx + 1) : hostAndAuth;
      const { host, port } = splitEndpointHostPort(hostPortPart, 51820);
      if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
        return { ok: false, error: 'آدرس سرور یا شماره پورت در لینک WireGuard/AmneziaWG نامعتبر است.' };
      }
      const params = parseRawQueryPreservePlus(rawQuery);
      const tag = safeDecodePreservePlus(rawFrag) || `ramer-${scheme}`;
      const privKey = rawUserInfo || params.privatekey || params.privateKey || params.secretKey || '';
      const peerPub = params.publickey || params.publicKey || params.peerPublicKey || '';
      if (!privKey || !peerPub) {
        return { ok: false, error: 'کلید خصوصی یا کلید عمومی (publickey) در لینک WireGuard/AmneziaWG پیدا نشد.' };
      }
      const qInt = (k: string): number | undefined => {
        const rawV = params[k];
        if (!rawV) return undefined;
        const n = Number(rawV);
        return Number.isFinite(n) ? Math.round(n) : undefined;
      };
      const jc = qInt('jc');
      const jmin = qInt('jmin');
      const jmax = qInt('jmax');
      const s1 = qInt('s1');
      const s2 = qInt('s2');
      const h1 = qInt('h1');
      const h2 = qInt('h2');
      const h3 = qInt('h3');
      const h4 = qInt('h4');
      const isAmz =
        scheme === 'amneziawg' ||
        jc !== undefined ||
        s1 !== undefined ||
        s2 !== undefined ||
        h1 !== undefined ||
        Boolean(params.i1 || params.i2 || params.i3 || params.i4 || params.i5);
      const mtuRaw = Number(params.mtu || (isAmz ? 1376 : 1280));
      return {
        ok: true,
        parsed: {
          scheme: isAmz ? 'amneziawg' : 'wireguard',
          tag,
          host,
          port,
          idOrPassword: privKey,
          sni: '',
          network: 'udp',
          security: isAmz ? 'amneziawg' : 'wireguard',
          path: '/',
          pbk: peerPub,
          presharedKey: params.presharedkey || params.psk || undefined,
          localIp: params.address || params.ip || '172.16.0.2/32',
          dns: params.dns || '1.1.1.1,8.8.8.8',
          mtu: Number.isFinite(mtuRaw) && mtuRaw >= 576 && mtuRaw <= 1500 ? Math.round(mtuRaw) : 1280,
          reserved: params.reserved || undefined,
          jc,
          jmin,
          jmax,
          s1,
          s2,
          h1,
          h2,
          h3,
          h4,
          i1: params.i1 || undefined,
          i2: params.i2 || undefined,
          i3: params.i3 || undefined,
          i4: params.i4 || undefined,
          i5: params.i5 || undefined,
          rawConfigText: trimmed,
        },
      };
    } catch {
      return { ok: false, error: 'لینک WireGuard/AmneziaWG قابل تجزیه نیست؛ فرمت آن را بررسی کنید.' };
    }
  }

  try {
    const scheme: ParsedProxyUri['scheme'] =
      schemePrefix === 'https://'
        ? 'http'
        : (schemePrefix.slice(0, -3) as ParsedProxyUri['scheme']);
    const url = new URL(normalizedUri);
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const defaultPort =
      schemePrefix === 'https://'
        ? 443
        : scheme === 'http'
          ? 8080
          : 443;
    const port = url.port ? Number(url.port) : defaultPort;
    const rawUser = url.password
      ? `${decodeURIComponent(url.username)}:${decodeURIComponent(url.password)}`
      : decodeURIComponent(url.username || '');
    if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
      return { ok: false, error: 'آدرس سرور یا شماره پورت در لینک نامعتبر است.' };
    }

    const rawQuery = url.search.startsWith('?') ? url.search.slice(1) : '';
    const params = parseRawQueryPreservePlus(rawQuery);
    const tag = decodeURIComponent(url.hash.replace(/^#/, '')) || `ramer-${scheme}`;

    if (scheme === 'http') {
      const colonIdx = rawUser.indexOf(':');
      const userPart = colonIdx >= 0 ? rawUser.slice(0, colonIdx) : rawUser;
      const passPart = colonIdx >= 0 ? rawUser.slice(colonIdx + 1) : '';
      return {
        ok: true,
        parsed: {
          scheme,
          tag,
          host,
          port,
          idOrPassword: passPart,
          method: userPart || undefined,
          sni: params.sni || host,
          network: 'tcp',
          security: schemePrefix === 'https://' || params.security === 'tls' ? 'tls' : 'none',
          path: '/',
        },
      };
    }

    if (scheme === 'anytls') {
      if (!rawUser) {
        return { ok: false, error: 'رمز عبور (password) در لینک AnyTLS پیدا نشد.' };
      }
      const allowInsec = ['1', 'true', 'yes'].includes(
        (params.allowInsecure || params.insecure || '0').toLowerCase(),
      );
      return {
        ok: true,
        parsed: {
          scheme: 'anytls',
          tag: tag || `AnyTLS-${host}`,
          host,
          port,
          idOrPassword: rawUser,
          sni: params.sni || params.peer || host,
          network: 'tcp',
          security: 'tls',
          path: '/',
          alpn: params.alpn || undefined,
          allowInsecure: allowInsec,
        },
      };
    }

    if (scheme === 'snell') {
      if (!rawUser) {
        return { ok: false, error: 'کلید PSK در لینک Snell پیدا نشد.' };
      }
      const verParam = (params.version ?? params.v ?? '').trim();
      let ver = 4;
      if (verParam !== '') {
        const parsedVer = Number(verParam);
        if (!Number.isInteger(parsedVer) || parsedVer < 1 || parsedVer > 5) {
          return { ok: false, error: `نسخه Snell نامعتبر یا پشتیبانی‌نشده است (${verParam}). فقط نسخه‌های ۱ تا ۵ پشتیبانی می‌شوند.` };
        }
        ver = parsedVer;
      }
      const rawObfs = (params.obfs || params['obfs-mode'] || params.obfs_mode || '').trim().toLowerCase();
      if (rawObfs && rawObfs !== 'none' && rawObfs !== 'off' && rawObfs !== 'http' && rawObfs !== 'tls') {
        return { ok: false, error: `حالت مبهم‌سازی (obfs) نامعتبر یا پشتیبانی‌نشده در Snell: ${rawObfs}` };
      }
      const obfsNorm = rawObfs === 'http' || rawObfs === 'tls' ? rawObfs : '';
      const obfsHost = (params['obfs-host'] || params.obfs_host || params.obfshost || params.host || '').trim();
      const obfsUri = (params['obfs-uri'] || params.obfs_uri || '').trim();
      const userKey = (params.userkey || params['user-key'] || params.user_key || params.client_id || '').trim();
      if (new TextEncoder().encode(userKey).length > 255) {
        return { ok: false, error: 'طول user_key در Snell نباید بیشتر از ۲۵۵ بایت باشد.' };
      }
      const draft: ParsedProxyUri = {
        scheme: 'snell',
        tag: tag || `Snell-v${ver}-${host}`,
        host,
        port,
        idOrPassword: rawUser,
        sni: obfsHost || host,
        network: 'tcp',
        security: obfsNorm || 'none',
        path: obfsUri || '/',
        wsHost: obfsHost || undefined,
        snellVersion: ver,
        snellObfs: obfsNorm,
        snellObfsHost: obfsHost || undefined,
        snellObfsUri: obfsUri || undefined,
        snellUserKey: userKey || undefined,
      };
      draft.rawConfigText = buildProxyUriFromParsed(draft);
      return { ok: true, parsed: draft };
    }

    if (!rawUser) {
      return { ok: false, error: 'شناسه کاربری (UUID/Password) در لینک پیدا نشد.' };
    }

    const pbk = normalizeRealityPublicKey(params.pbk || params.publicKey || '');
    const security = params.security || (pbk ? 'reality' : 'tls');
    const netType = (params.type || 'tcp').trim() || 'tcp';
    const rawEnc = params.encryption || '';
    const encryption = scheme === 'vless' ? normalizeVlessEncryption(rawEnc) : rawEnc || 'auto';
    const fmRaw = (params.fm || params.finalmask || params.finalMask || '').trim();
    const cleanFm = fmRaw.toLowerCase() === 'default' || fmRaw.toLowerCase() === 'none' ? '' : fmRaw;
    return {
      ok: true,
      parsed: {
        scheme,
        tag,
        host,
        port,
        idOrPassword: rawUser,
        sni: params.sni || params.host || host,
        network: netType,
        security,
        path: params.path || '/',
        wsHost: params.host || undefined,
        method: scheme === 'ss' ? '2022-blake3-aes-128-gcm' : undefined,
        pbk: pbk || undefined,
        sid: params.sid || undefined,
        spx: params.spx || undefined,
        serviceName: params.serviceName || undefined,
        authority: params.authority || undefined,
        extra: params.extra || undefined,
        mode: params.mode || undefined,
        flow: params.flow || undefined,
        encryption,
        finalMask: cleanFm || undefined,
        dialMode: params.dialMode || undefined,
        browserDialer: params.browserDialer === '1' || params.browserDialer === 'true',
        targetStrategy: params.targetStrategy || 'AsIs',
        pcs: params.pcs || undefined,
        vcn: params.vcn || undefined,
        curve: params.curve || undefined,
        ech: params.ech || params.echConfigList || undefined,
        echForceQuery: params.echForceQuery || undefined,
        fp: params.fp || undefined,
        alpn: params.alpn || undefined,
        pqv: params.pqv || undefined,
      },
    };
  } catch {
    return { ok: false, error: 'ساختار URL لینک ورودی نامعتبر است.' };
  }
}

export function normalizeShadowsocksMethod(raw?: string): string {
  const m = (raw || '').trim().toLowerCase();
  if (!m) return 'aes-256-gcm';
  switch (m) {
    case 'plain':
    case 'dummy':
    case 'none':
      return 'none';
    case 'chacha20-poly1305':
    case 'xchacha20-poly1305':
    case 'aead_chacha20_poly1305':
      return 'chacha20-ietf-poly1305';
    case 'aead_aes_256_gcm':
    case 'aes-256-ietf-gcm':
      return 'aes-256-gcm';
    case 'aead_aes_128_gcm':
    case 'aes-128-ietf-gcm':
      return 'aes-128-gcm';
    case 'aead_aes_192_gcm':
    case 'aes-192-ietf-gcm':
      return 'aes-192-gcm';
    case 'chacha20':
      return 'chacha20-ietf';
    case '2022-blake3-chacha20-ietf-poly1305':
      return '2022-blake3-chacha20-poly1305';
    default:
      return m;
  }
}

function isKnownShadowsocksMethod(raw: string): boolean {
  const m = raw.trim().toLowerCase();
  if (!m) return false;
  return (
    m.startsWith('2022-blake3-') ||
    m.startsWith('aes-') ||
    m.startsWith('aead_') ||
    m.startsWith('chacha20') ||
    m.startsWith('xchacha20') ||
    m.startsWith('rc4') ||
    m.startsWith('camellia-') ||
    m.startsWith('salsa20') ||
    ['none', 'plain', 'dummy', 'bf-cfb', 'cast5-cfb', 'des-cfb', 'idea-cfb', 'seed-cfb'].includes(m)
  );
}

function safeDecodePreservePlusTs(rawPart: string): string {
  if (!rawPart) return '';
  try {
    return decodeURIComponent(rawPart.replace(/\+/g, '%2B'));
  } catch {
    return rawPart;
  }
}

function encodeBase64UrlNoPad(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function parseShadowsocksUriTs(trimmed: string): { ok: true; parsed: ParsedProxyUri } | { ok: false; error: string } {
  try {
    const withoutScheme = trimmed.slice(5);
    const hashIdx = withoutScheme.indexOf('#');
    const beforeFrag = hashIdx >= 0 ? withoutScheme.slice(0, hashIdx) : withoutScheme;
    const fragPart = hashIdx >= 0 ? withoutScheme.slice(hashIdx + 1) : '';
    const tag = safeDecodePreservePlusTs(fragPart).trim() || 'Shadowsocks';
    const qIdx = beforeFrag.indexOf('?');
    const mainPart = (qIdx >= 0 ? beforeFrag.slice(0, qIdx) : beforeFrag).trim().replace(/\/+$/, '');
    const rawQuery = qIdx >= 0 ? beforeFrag.slice(qIdx + 1) : '';

    let methodPassHostPort = '';
    if (mainPart.includes('@')) {
      const atIdx = mainPart.lastIndexOf('@');
      const rawUserPart = safeDecodePreservePlusTs(mainPart.slice(0, atIdx)).trim();
      const hostPortPart = mainPart.slice(atIdx + 1).trim().replace(/\/+$/, '');
      let decodedUser = rawUserPart;
      if (rawUserPart.includes(':') && isKnownShadowsocksMethod(rawUserPart.split(':')[0])) {
        decodedUser = rawUserPart;
      } else {
        try {
          const b64Decoded = decodeBase64Utf8(rawUserPart);
          if (b64Decoded.includes(':') && isKnownShadowsocksMethod(b64Decoded.split(':')[0])) {
            decodedUser = b64Decoded;
          } else if (!rawUserPart.includes(':') && b64Decoded.includes(':')) {
            decodedUser = b64Decoded;
          }
        } catch {
          decodedUser = rawUserPart;
        }
      }
      methodPassHostPort = `${decodedUser}@${hostPortPart}`;
    } else {
      methodPassHostPort = decodeBase64Utf8(safeDecodePreservePlusTs(mainPart).trim());
    }

    const splitAt = methodPassHostPort.lastIndexOf('@');
    if (splitAt <= 0 || splitAt >= methodPassHostPort.length - 1) {
      return { ok: false, error: 'ساختار لینک Shadowsocks نامعتبر است.' };
    }
    const creds = methodPassHostPort.slice(0, splitAt);
    if (!creds.includes(':')) {
      return { ok: false, error: 'متد رمزنگاری یا رمز عبور Shadowsocks یافت نشد.' };
    }
    const colonIdx = creds.indexOf(':');
    const method = normalizeShadowsocksMethod(creds.slice(0, colonIdx));
    const password = creds.slice(colonIdx + 1);
    const hostPort = methodPassHostPort.slice(splitAt + 1).trim().replace(/\/+$/, '');
    const { host, port } = splitEndpointHostPort(hostPort, 8388);
    if (!host || !Number.isFinite(port) || port < 1 || port > 65535 || !method || (!password && method !== 'none')) {
      return { ok: false, error: 'پارامترهای لینک Shadowsocks ناقص است.' };
    }

    const qp = parseRawQueryPreservePlus(rawQuery);
    const pluginRaw = safeDecodePreservePlusTs((qp.plugin || '').trim());
    const uotFlag = ['1', 'true', 'yes'].includes((qp.uot || qp['udp-over-tcp'] || '').toLowerCase());
    let network = 'tcp';
    let security = 'none';
    let sni = '';
    let wsHost = '';
    let path = '/';
    let serviceName = '';
    let alpn = '';
    let fp = '';

    if (pluginRaw) {
      const pParts = pluginRaw.split(';');
      const pName = (pParts[0] || '').trim().toLowerCase();
      const pOpts: Record<string, string> = {};
      for (const seg of pParts.slice(1)) {
        const eq = seg.indexOf('=');
        if (eq > 0) {
          pOpts[seg.slice(0, eq).trim().toLowerCase()] = safeDecodePreservePlusTs(seg.slice(eq + 1).trim());
        } else if (seg.trim()) {
          pOpts[seg.trim().toLowerCase()] = 'true';
        }
      }
      if (pName.includes('v2ray-plugin')) {
        const pMode = (pOpts.mode || 'websocket').toLowerCase();
        if (pMode === 'websocket' || pMode === 'ws') network = 'ws';
        else if (pMode === 'grpc') {
          network = 'grpc';
          serviceName = pOpts.servicename || pOpts['service-name'] || (pOpts.path || '').replace(/^\/+/, '');
        } else if (pMode === 'quic') {
          network = 'quic';
        }
        if ('tls' in pOpts && !['false', '0', 'no'].includes(pOpts.tls.toLowerCase())) {
          security = 'tls';
        }
        wsHost = pOpts.host || '';
        sni = pOpts.sni || wsHost;
        alpn = pOpts.alpn || '';
        fp = pOpts.fp || '';
        if (pOpts.path) path = pOpts.path.startsWith('/') ? pOpts.path : `/${pOpts.path}`;
      } else if (pName.includes('obfs')) {
        const obfsMode = (pOpts.obfs || '').toLowerCase();
        if (obfsMode === 'http') {
          wsHost = pOpts['obfs-host'] || '';
        } else if (obfsMode === 'tls') {
          sni = pOpts['obfs-host'] || '';
        }
      }
    }

    return {
      ok: true,
      parsed: {
        scheme: 'ss',
        tag,
        host,
        port,
        idOrPassword: password,
        method,
        sni,
        network,
        security,
        path,
        wsHost: wsHost || undefined,
        serviceName: serviceName || undefined,
        alpn: alpn || undefined,
        fp: fp || undefined,
        ssPlugin: pluginRaw || undefined,
        ssUot: uotFlag || undefined,
        rawConfigText: trimmed,
      },
    };
  } catch {
    return { ok: false, error: 'خطا در خواندن لینک Shadowsocks.' };
  }
}

export function buildProxyUriFromParsed(p: ParsedProxyUri): string {
  if (p.rawXrayJson) {
    try {
      const root = JSON.parse(p.rawXrayJson) as Record<string, unknown>;
      if (p.tag) root.remarks = p.tag;
      if (p.targetStrategy) {
        const routing = (root.routing as Record<string, unknown> | undefined) || {};
        routing.domainStrategy = p.targetStrategy;
        root.routing = routing;
      }
      normalizeXrayRootTs(root);
      return JSON.stringify(root);
    } catch {
      return p.rawXrayJson;
    }
  }
  const hostFmt = p.host.includes(':') && !p.host.startsWith('[') ? `[${p.host}]` : p.host;
  const frag = p.tag ? `#${encodeURIComponent(p.tag)}` : '';

  if (p.scheme === 'ss') {
    const method = normalizeShadowsocksMethod(p.method);
    const userInfoB64 = encodeBase64UrlNoPad(`${method}:${p.idOrPassword}`);
    const q = new URLSearchParams();
    const effPlugin =
      (p.ssPlugin || '').trim() ||
      (p.network === 'ws'
        ? [
            'v2ray-plugin',
            'mode=websocket',
            ...(p.security === 'tls' ? ['tls'] : []),
            ...(p.wsHost ? [`host=${p.wsHost}`] : []),
            ...(p.path && p.path !== '/' ? [`path=${p.path}`] : []),
          ].join(';')
        : '');
    if (effPlugin) q.set('plugin', effPlugin);
    if (p.ssUot) q.set('uot', '1');
    const qs = q.toString() ? `?${q.toString()}` : '';
    return `ss://${userInfoB64}@${hostFmt}:${p.port || 8388}${qs}${frag}`;
  }

  if (p.scheme === 'anytls') {
    const q = new URLSearchParams();
    if (p.sni && p.sni !== p.host) q.set('sni', p.sni);
    if (p.alpn) q.set('alpn', p.alpn);
    if (p.allowInsecure) q.set('insecure', '1');
    const qs = q.toString() ? `?${q.toString()}` : '';
    return `anytls://${encodeURIComponent(p.idOrPassword)}@${hostFmt}:${p.port || 443}${qs}${frag}`;
  }

  if (p.scheme === 'snell') {
    const q = new URLSearchParams();
    q.set('version', String(Math.min(5, Math.max(1, p.snellVersion || 4))));
    const obfs = (p.snellObfs || '').trim().toLowerCase();
    if (obfs === 'http' || obfs === 'tls') {
      q.set('obfs', obfs);
      const oh = (p.snellObfsHost || p.wsHost || '').trim();
      if (oh) q.set('obfs-host', oh);
      const ou = (p.snellObfsUri || '').trim();
      if (ou && obfs === 'http') q.set('obfs-uri', ou);
    }
    const uk = (p.snellUserKey || '').trim();
    if (uk) q.set('userkey', uk);
    return `snell://${encodeURIComponent(p.idOrPassword)}@${hostFmt}:${p.port || 443}?${q.toString()}${frag}`;
  }

  if (p.scheme === 'socks' || p.scheme === 'http') {
    const schemeStr = p.scheme === 'http' && p.security === 'tls' ? 'https' : p.scheme;
    const u = (p.method || '').trim();
    const pass = p.idOrPassword || '';
    const authPart = u
      ? pass
        ? `${encodeURIComponent(u)}:${encodeURIComponent(pass)}@`
        : `${encodeURIComponent(u)}@`
      : '';
    const qParts = new URLSearchParams();
    if (p.scheme === 'socks' && p.security === 'tls') qParts.set('security', 'tls');
    if (p.sni && p.sni !== p.host) qParts.set('sni', p.sni);
    const qs = qParts.toString() ? `?${qParts.toString()}` : '';
    return `${schemeStr}://${authPart}${hostFmt}:${p.port || (p.scheme === 'socks' ? 1080 : 8080)}${qs}${frag}`;
  }

  if (p.scheme === 'wireguard' || p.scheme === 'amneziawg') {
    const q = new URLSearchParams();
    if (p.pbk) q.set('publickey', p.pbk);
    if (p.presharedKey) q.set('presharedkey', p.presharedKey);
    if (p.localIp) q.set('address', p.localIp);
    if (p.dns) q.set('dns', p.dns);
    if (p.mtu) q.set('mtu', String(p.mtu));
    if (p.reserved) q.set('reserved', p.reserved);
    if (p.jc !== undefined) q.set('jc', String(p.jc));
    if (p.jmin !== undefined) q.set('jmin', String(p.jmin));
    if (p.jmax !== undefined) q.set('jmax', String(p.jmax));
    if (p.s1 !== undefined) q.set('s1', String(p.s1));
    if (p.s2 !== undefined) q.set('s2', String(p.s2));
    if (p.h1 !== undefined) q.set('h1', String(p.h1));
    if (p.h2 !== undefined) q.set('h2', String(p.h2));
    if (p.h3 !== undefined) q.set('h3', String(p.h3));
    if (p.h4 !== undefined) q.set('h4', String(p.h4));
    if (p.i1) q.set('i1', p.i1);
    if (p.i2) q.set('i2', p.i2);
    if (p.i3) q.set('i3', p.i3);
    if (p.i4) q.set('i4', p.i4);
    if (p.i5) q.set('i5', p.i5);
    return `${p.scheme}://${encodeURIComponent(p.idOrPassword)}@${hostFmt}:${p.port || 51820}?${q.toString()}${frag}`;
  }

  const params = new URLSearchParams();
  if (p.scheme === 'vless') params.set('encryption', normalizeVlessEncryption(p.encryption));
  params.set('type', (p.network || 'tcp').trim() || 'tcp');
  params.set('security', (p.security || 'none').trim() || 'none');
  if (p.flow) params.set('flow', p.flow);
  if (p.mode) params.set('mode', p.mode);
  if (p.wsHost) params.set('host', p.wsHost);
  if (p.path && p.path !== '/') params.set('path', p.path);
  if (p.extra) params.set('extra', p.extra);
  if (p.serviceName) params.set('serviceName', p.serviceName);
  if (p.authority) params.set('authority', p.authority);
  const cleanFm = (p.finalMask || '').trim();
  if (cleanFm && cleanFm.toLowerCase() !== 'default' && cleanFm.toLowerCase() !== 'none') {
    params.set('fm', cleanFm);
  }
  if (p.dialMode) params.set('dialMode', p.dialMode);
  if (p.browserDialer) params.set('browserDialer', '1');
  if (p.targetStrategy && p.targetStrategy !== 'AsIs') params.set('targetStrategy', p.targetStrategy);
  if (p.sni) params.set('sni', p.sni);
  if (p.alpn) params.set('alpn', p.alpn);
  if (p.fp) params.set('fp', p.fp);
  if (p.pcs) params.set('pcs', p.pcs);
  if (p.vcn) params.set('vcn', p.vcn);
  if (p.ech) params.set('ech', p.ech);
  if (p.echForceQuery) params.set('echForceQuery', p.echForceQuery);
  if (p.curve) params.set('curve', p.curve);
  if (p.pbk) params.set('pbk', normalizeRealityPublicKey(p.pbk));
  if (p.sid) params.set('sid', p.sid);
  if (p.spx) params.set('spx', p.spx);
  if (p.pqv) params.set('pqv', p.pqv);
  return `${p.scheme}://${encodeURIComponent(p.idOrPassword)}@${hostFmt}:${p.port || 443}?${params.toString()}${frag}`;
}

export function buildHardenedProxyConfig(
  parsed: ParsedProxyUri,
  options: HardenerOptions,
  proxySettings: ProxyModeSettings = DEFAULT_PROXY_SETTINGS
): Record<string, unknown> {
  const cleanListenIp = proxySettings.listenIp.trim() || '127.0.0.1';
  const socksPort = Math.min(65535, Math.max(1024, Number(proxySettings.socksPort) || 10808));
  const httpPort = Math.min(65535, Math.max(1024, Number(proxySettings.httpPort) || 10809));
  const hasAuth = Boolean(proxySettings.authUser.trim());
  const socksInbound: Record<string, unknown> = {
    tag: 'socks-in',
    listen: cleanListenIp,
    port: socksPort,
    protocol: 'socks',
    settings: hasAuth
      ? {
          auth: 'password',
          accounts: [{ user: proxySettings.authUser.trim(), pass: proxySettings.authPass }],
          udp: true,
          ip: cleanListenIp,
        }
      : { auth: 'noauth', udp: true, ip: cleanListenIp },
    sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true },
  };
  const httpInbound: Record<string, unknown> = {
    tag: 'http-in',
    listen: cleanListenIp,
    port: httpPort,
    protocol: 'http',
    settings: hasAuth
      ? {
          accounts: [{ user: proxySettings.authUser.trim(), pass: proxySettings.authPass }],
          allowTransparent: false,
        }
      : { allowTransparent: false },
  };

  if (parsed.scheme === 'wireguard' || parsed.scheme === 'amneziawg') {
    return {
      log: { level: 'error' },
      connection_mode: proxySettings.connectionMode,
      local_socks_addr: `${cleanListenIp}:${socksPort}`,
      local_http_addr: `${cleanListenIp}:${httpPort}`,
      proxy_auth_enabled: hasAuth,
      mode: parsed.scheme,
      outbound: {
        type: parsed.scheme,
        tag: parsed.tag,
        endpoint: `${parsed.host}:${parsed.port}`,
        local_address: parsed.localIp || '172.16.0.2/32',
        dns: parsed.dns || '1.1.1.1,8.8.8.8',
        mtu: parsed.mtu || (parsed.scheme === 'amneziawg' ? 1376 : 1280),
        private_key: '***configured***',
        peer_public_key: parsed.pbk || '',
        has_preshared_key: Boolean(parsed.presharedKey),
        amnezia_obfuscation:
          parsed.scheme === 'amneziawg'
            ? {
                jc: parsed.jc ?? 4,
                jmin: parsed.jmin ?? 40,
                jmax: parsed.jmax ?? 70,
                s1: parsed.s1 ?? 0,
                s2: parsed.s2 ?? 0,
                h1: parsed.h1 ?? 1,
                h2: parsed.h2 ?? 2,
                h3: parsed.h3 ?? 3,
                h4: parsed.h4 ?? 4,
                i1: parsed.i1,
                i2: parsed.i2,
                i3: parsed.i3,
                i4: parsed.i4,
                i5: parsed.i5,
              }
            : undefined,
      },
      inbounds: [socksInbound, httpInbound],
    };
  }

  if (parsed.rawXrayJson) {
    try {
      const root = JSON.parse(parsed.rawXrayJson) as Record<string, unknown>;
      normalizeXrayRootTs(root);
      root.log = { level: 'error', loglevel: 'error' };
      root.inbounds = [socksInbound, httpInbound];
      const cleanSni = (options.customSni || '').trim();
      const outs = Array.isArray(root.outbounds)
        ? (root.outbounds as Array<Record<string, unknown>>)
        : [];
      const primaryOut = outs.find((ob) => {
        const p = String(ob.protocol || '').toLowerCase();
        return p !== '' && p !== 'freedom' && p !== 'blackhole' && p !== 'dns';
      });
      if (primaryOut && cleanSni) {
        const stream = primaryOut.streamSettings as Record<string, unknown> | undefined;
        if (stream) {
          if (stream.tlsSettings && typeof stream.tlsSettings === 'object') {
            (stream.tlsSettings as Record<string, unknown>).serverName = cleanSni;
          }
          if (stream.realitySettings && typeof stream.realitySettings === 'object') {
            (stream.realitySettings as Record<string, unknown>).serverName = cleanSni;
          }
        }
      }
      if (
        primaryOut &&
        options.fragmentPackets &&
        options.regime !== 'standard' &&
        String((primaryOut.streamSettings as Record<string, unknown> | undefined)?.security || '').toLowerCase() === 'tls'
      ) {
        const stream = primaryOut.streamSettings as Record<string, unknown>;
        const sockopt = (stream.sockopt as Record<string, unknown> | undefined) || {};
        sockopt.dialerProxy = 'fragment';
        sockopt.tcpNoDelay = true;
        stream.sockopt = sockopt;
        if (!outs.some((o) => o.tag === 'fragment')) {
          outs.push({
            tag: 'fragment',
            protocol: 'freedom',
            settings: {
              fragment: {
                packets: options.regime === 'severe' ? '1-3' : 'tlshello',
                length: options.regime === 'severe' ? '10-30' : options.regime === 'blackout' ? '12-28' : '40-80',
                interval: options.regime === 'severe' ? '5-15' : options.regime === 'blackout' ? '2-6' : '2-8',
              },
            },
          });
          root.outbounds = outs;
        }
      }
      return root;
    } catch {
      // Fallback to standard synthesis
    }
  }

  if (parsed.scheme === 'socks' || parsed.scheme === 'http') {
    const srv: Record<string, unknown> = { address: parsed.host, port: parsed.port };
    const u = (parsed.method || '').trim();
    if (u || parsed.idOrPassword) {
      srv.users = [{ user: u, pass: parsed.idOrPassword }];
    }
    return {
      log: { level: 'error' },
      connection_mode: proxySettings.connectionMode,
      inbounds: [socksInbound, httpInbound],
      dns: {
        queryStrategy: 'UseIPv4',
        servers: ['tcp://1.1.1.1', 'tcp://8.8.8.8'],
      },
      outbounds: [
        {
          protocol: parsed.scheme,
          tag: 'proxy',
          settings: { servers: [srv] },
          streamSettings: {
            network: 'tcp',
            security: parsed.security || 'none',
            ...(parsed.security === 'tls' ? { tlsSettings: { serverName: parsed.sni || parsed.host } } : {}),
            sockopt: { tcpNoDelay: true, tcpKeepAliveInterval: 15 },
          },
        },
        { protocol: 'freedom', tag: 'direct' },
        { protocol: 'blackhole', tag: 'block' },
      ],
      routing: {
        domainStrategy: 'AsIs',
        rules: [
          ...(options.adBlocker ? [{ type: 'field', domain: ADBLOCKER_DOMAINS_TS, outboundTag: 'block' }] : []),
          { type: 'field', network: 'tcp,udp', outboundTag: 'proxy' },
        ],
      },
    };
  }

  const effectiveSni = (options.customSni || '').trim() || parsed.sni || parsed.host;
  const sessionPath = options.randomizeSessionPath
    ? generateDeterministicPath(`${parsed.host}:${parsed.port}:${effectiveSni}`)
    : parsed.path || '/xhttp';

  const baseOutbound: Record<string, unknown> = {
    type: parsed.scheme === 'ss' ? 'shadowsocks' : parsed.scheme,
    tag: 'ramer-hardened-out',
    server: parsed.host,
    server_port: parsed.port,
  };

  if (parsed.scheme === 'vless') {
    baseOutbound.uuid = parsed.idOrPassword;
    baseOutbound.encryption = normalizeVlessEncryption(parsed.encryption);
    if (parsed.flow) baseOutbound.flow = parsed.flow;
    else if (options.mode === 'xhttp-reality') baseOutbound.flow = 'xtls-rprx-vision';
  } else if (parsed.scheme === 'vmess') {
    baseOutbound.uuid = parsed.idOrPassword;
    baseOutbound.security = parsed.encryption || 'auto';
  } else if (parsed.scheme === 'trojan') {
    baseOutbound.password = parsed.idOrPassword;
  } else {
    baseOutbound.password = parsed.idOrPassword;
    baseOutbound.method = normalizeShadowsocksMethod(parsed.method);
    if (parsed.ssUot) baseOutbound.udp_over_tcp = true;
  }

  baseOutbound.tls = {
    enabled: parsed.security !== 'none',
    server_name: effectiveSni,
    ...(parsed.alpn ? { alpn: parsed.alpn.split(',').map((s) => s.trim()).filter(Boolean) } : {}),
    ...(parsed.pcs ? { pinnedPeerCertSha256: parsed.pcs } : {}),
    ...(parsed.vcn ? { verifyPeerCertByName: parsed.vcn } : {}),
    ...(parsed.curve ? { curvePreferences: parsed.curve.split(',').map((s) => s.trim()).filter(Boolean) } : {}),
    ...(parsed.pbk
      ? {
          reality: {
            enabled: true,
            public_key: parsed.pbk,
            short_id: parsed.sid || '',
            spider_x: parsed.spx || '/',
            ...(parsed.pqv ? { mldsa65Verify: parsed.pqv } : {}),
          },
        }
      : {}),
    utls: { enabled: true, fingerprint: parsed.fp || 'chrome' },
    ...(options.mode === 'cdn-ech' || parsed.ech
      ? {
          ech: {
            enabled: true,
            ...(parsed.ech ? { config_list: parsed.ech } : {}),
            ...(parsed.echForceQuery ? { force_query: parsed.echForceQuery } : {}),
            pq_signature_schemes_enabled: true,
          },
        }
      : {}),
    ...(options.fragmentPackets
      ? {
          fragment: true,
          fragment_fallback_delay: '25ms',
          record_fragment: true,
        }
      : {}),
  };

  if (options.mode === 'asymmetric-split') {
    baseOutbound.transport = {
      type: 'xhttp',
      mode: parsed.mode || 'split-uplink-downlink',
      path: sessionPath,
      host: parsed.wsHost || effectiveSni,
      ...(parsed.extra ? { extra: parsed.extra } : {}),
      uplink_channel: {
        strategy: 'short-doh-burst',
        max_payload_bytes: 1200,
        jitter_ms: [15, 65],
      },
      downlink_channel: {
        strategy: 'chunked-http2-stream',
        mimic_content_type: 'application/octet-stream',
      },
    };
  } else {
    baseOutbound.transport = {
      type: 'xhttp',
      mode: parsed.mode || 'packet-up',
      path: sessionPath,
      host: parsed.wsHost || effectiveSni,
      ...(parsed.extra ? { extra: parsed.extra } : {}),
      sc_max_each_post_bytes: 1000000,
      sc_min_posts_interval_ms: 30,
      x_padding_bytes: '128-960',
    };
  }

  const fmObj = parseFinalMaskObjectTs(parsed.finalMask);
  if (fmObj) {
    baseOutbound.finalmask = fmObj;
  }

  const routeRules: Array<Record<string, unknown>> = [];
  if (options.adBlocker) {
    routeRules.push({ domain: ADBLOCKER_DOMAINS_TS, outbound: 'block' });
  }
  routeRules.push({ ip_is_private: true, outbound: 'direct' });
  if (options.domesticSplitTunnel) {
    routeRules.push({ domain_suffix: ['.ir', '.shaparak.ir'], outbound: 'direct' });
  }

  return {
    log: { level: 'error' },
    connection_mode: proxySettings.connectionMode,
    local_socks_addr: `${cleanListenIp}:${socksPort}`,
    local_http_addr: `${cleanListenIp}:${httpPort}`,
    proxy_auth_enabled: hasAuth,
    dns: {
      queryStrategy: 'UseIPv4',
      servers: ['tcp://1.1.1.1', 'tcp://8.8.8.8'],
    },
    inbounds:
      proxySettings.connectionMode === 'proxy'
        ? [socksInbound, httpInbound]
        : [
            {
              type: 'tun',
              tag: 'tun-in',
              address: ['172.19.0.1/30'],
              auto_route: true,
            },
          ],
    outbounds: [baseOutbound, { type: 'direct', tag: 'direct' }, { type: 'blackhole', tag: 'block' }],
    route: {
      domainStrategy: parsed.targetStrategy || 'AsIs',
      rules: routeRules,
      final: 'ramer-hardened-out',
    },
  };
}

export function validateLegacyServerInput(input: LegacyServerInput): string | null {
  if (!input.host.trim()) {
    return 'آدرس IP یا دامنه سرور IKEv2 را وارد کنید.';
  }
  if (!Number.isFinite(input.port) || input.port < 1 || input.port > 65535) {
    return 'پورت سرور IKEv2 باید بین ۱ تا ۶۵۵۳۵ باشد.';
  }
  if (!input.username.trim() || !input.psk.trim()) {
    return 'نام کاربری و رمز عبور EAP-MSCHAPv2 برای اتصال IKEv2 الزامی است.';
  }
  return null;
}

export function buildIkev2ShareUri(input: {
  name?: string;
  host: string;
  port: number;
  serverIdentity?: string;
  username: string;
  psk: string;
  autoCa?: boolean;
}): string {
  const cleanHost = input.host.trim();
  const hostFmt = cleanHost.includes(':') && !cleanHost.startsWith('[') ? `[${cleanHost}]` : cleanHost;
  const cleanPort = input.port || 4500;
  const cleanName = (input.name || '').trim() || `${cleanHost}:${cleanPort}`;
  const cleanId = (input.serverIdentity || '').trim();
  const autoCa = input.autoCa ?? true;
  const q = new URLSearchParams();
  if (cleanId) q.set('identity', cleanId);
  q.set('autoca', String(autoCa));
  return `ikev2://${encodeURIComponent(input.username.trim())}:${encodeURIComponent(input.psk)}@${hostFmt}:${cleanPort}/?${q.toString()}#${encodeURIComponent(cleanName)}`;
}

export function parseIkev2ShareUri(
  rawUri: string
): { ok: true; server: LegacyServerInput } | { ok: false; error: string } {
  const trimmed = (rawUri || '').trim().replace(/^\uFEFF/, '');
  if (!/^ikev2:\/\//i.test(trimmed)) {
    return { ok: false, error: 'لینک IKEv2 باید با ikev2:// شروع شود.' };
  }
  try {
    const u = new URL(`https://${trimmed.slice('ikev2://'.length)}`);
    const host = u.hostname.replace(/^\[|\]$/g, '');
    const port = u.port ? Number(u.port) : 4500;
    const username = decodeURIComponent(u.username || '').trim();
    const psk = decodeURIComponent(u.password || '');
    const serverIdentity = (u.searchParams.get('identity') || '').trim();
    const autoCaRaw = (u.searchParams.get('autoca') || 'true').toLowerCase();
    const autoCa = autoCaRaw !== 'false' && autoCaRaw !== '0';
    const name = decodeURIComponent(u.hash.replace(/^#/, '') || '').trim() || `${host}:${port}`;
    const candidate: LegacyServerInput = {
      protocol: 'ikev2',
      name,
      host,
      port,
      serverIdentity,
      username,
      psk,
      viaAether: true,
      autoCa,
    };
    const err = validateLegacyServerInput(candidate);
    if (err) return { ok: false, error: err };
    return { ok: true, server: candidate };
  } catch {
    return { ok: false, error: 'ساختار لینک ikev2:// معتبر نیست.' };
  }
}

export function buildLegacyIkev2EapProfile(
  input: LegacyServerInput,
  proxySettings: ProxyModeSettings = DEFAULT_PROXY_SETTINGS
): {
  androidApiTarget: string;
  clientConfig: Record<string, unknown>;
} {
  const primaryPort = input.port || 4500;
  const effIdentity = (input.serverIdentity || '').trim();
  const viaAether = input.viaAether ?? false;
  const autoCa = input.autoCa ?? true;
  const cleanListenIp = proxySettings.listenIp.trim() || '127.0.0.1';
  const socksPort = Math.min(65535, Math.max(1024, Number(proxySettings.socksPort) || 10808));
  const httpPort = Math.min(65535, Math.max(1024, Number(proxySettings.httpPort) || 10809));
  const hasAuth = Boolean(proxySettings.authUser.trim());

  return {
    androidApiTarget: 'هسته اختصاصی strongSwan Go (IKEv2 + ESP + Netstack)',
    clientConfig: {
      mode: 'ikev2',
      ramer_mode: 'ikev2',
      legacy_protocol: 'ikev2',
      auth_method: 'EAP-MSCHAPv2',
      connection_mode: proxySettings.connectionMode,
      local_listen_ip: cleanListenIp,
      local_socks_port: socksPort,
      local_http_port: httpPort,
      proxy_auth_enabled: hasAuth,
      ikev2_host: input.host.trim(),
      ikev2_port: primaryPort,
      ikev2_server_identity: effIdentity,
      ikev2_user: input.username.trim(),
      ikev2_via_aether: viaAether,
      ikev2_auto_ca: autoCa,
      aether_chain_enabled: viaAether,
      password_protected: true,
      mtu: viaAether ? 1140 : 1260,
    },
  };
}

export function evaluateSafetyGuardrails(
  guardrails: SafetyGuardrails,
  qpsPerResolver: number,
  resolverCount: number
): SafetyAuditResult {
  const totalQps = qpsPerResolver * Math.max(1, resolverCount);
  const checks: SafetyAuditResult['checks'] = [];

  checks.push({
    id: 'split-tunnel',
    title: 'تفکیک ترافیک داخلی و بانکی (.ir / شبکه‌های داخلی)',
    detail: guardrails.domesticSplitTunnel
      ? 'دامنه‌ها و IPهای داخلی مستقیم عبور می‌کنند تا اپ‌های بانکی و پیام‌رسان‌های داخلی دچار اختلال نشوند.'
      : 'غیرفعال است؛ تمام ترافیک از تونل می‌گذرد که ممکن است سرعت بانک‌ها را کم کند.',
    status: guardrails.domesticSplitTunnel ? 'pass' : 'warn',
  });

  const batteryOk = guardrails.batterySafeQpsCap <= 12 && totalQps <= 60;
  checks.push({
    id: 'battery-qps',
    title: 'محدودیت نرخ بسته‌ها برای حفظ باتری گوشی و جلوگیری از گرمای بیش از حد',
    detail: batteryOk
      ? `سقف ایمن فعال است (${qpsPerResolver} کوئری بر ثانیه روی هر ریزالور — مصرف بهینه باتری).`
      : `نرخ بالا (${totalQps} QPS مجموع) می‌تواند باتری گوشی را سریع خالی کرده و دستگاه را گرم کند.`,
    status: batteryOk ? 'pass' : 'warn',
  });

  checks.push({
    id: 'e2e-crypto',
    title: 'رمزنگاری سرتاسری (Noise / TLS 1.3) روی ریزالورها و رله‌ها',
    detail: guardrails.enforceE2eEncryption
      ? 'تمامی بسته‌های DNS/HTTP پیش از خروج از گوشی رمزنگاری می‌شوند؛ سرور واسط محتوا را نمی‌بیند.'
      : 'خطر امنیتی: بدون رمزنگاری سرتاسری ترافیک می‌تواند توسط ریزالور میانی شنود شود.',
    status: guardrails.enforceE2eEncryption ? 'pass' : 'fail',
  });

  checks.push({
    id: 'non-root',
    title: 'اجرای تمام‌سیستم با VpnService استاندارد (Soar / VayDNS / DNSTT / DoH + بایپس داخلی)',
    detail: guardrails.nonRootVpnService
      ? 'از API رسمی اندروید استفاده می‌شود و کل ترافیک دستگاه با استثنای برنامه‌ها و بانک‌های ایرانی از تونل DNS عبور می‌کند.'
      : 'حالت غیر استاندارد فعال است که ریسک ناسازگاری روی برخی گوشی‌ها دارد.',
    status: guardrails.nonRootVpnService ? 'pass' : 'warn',
  });

  checks.push({
    id: 'anti-amp',
    title: 'محافظت ضدتکثیر (Anti-Amplification) برای سرور/طرف مقابل',
    detail: guardrails.antiAmplification
      ? 'نسبت پاسخ به درخواست کنترل شده است تا رله مقابل درگیر حملات بازتابی DDoS نشود.'
      : 'عدم محدودیت تکثیر می‌تواند مصرف پهنای باند سرور میزبان را ناگهانی بالا ببرد.',
    status: guardrails.antiAmplification ? 'pass' : 'warn',
  });

  checks.push({
    id: 'dns-leak',
    title: 'جلوگیری از نشت DNS و قطع ایمن (Kill Switch)',
    detail:
      guardrails.dnsLeakProtection && guardrails.killSwitch
        ? 'در صورت قطع ناگهانی تونل، درخواست‌های حساس خارج از تونل نشت نمی‌کنند.'
        : 'یکی از لایه‌های Kill Switch یا محافظت نشت DNS غیرفعال است.',
    status: guardrails.dnsLeakProtection && guardrails.killSwitch ? 'pass' : 'warn',
  });

  const failCount = checks.filter((c) => c.status === 'fail').length;
  const passCount = checks.filter((c) => c.status === 'pass').length;
  const riskLevel = failCount > 0 ? 'unsafe' : passCount === checks.length ? 'safe' : 'caution';
  const batteryImpactLabel = totalQps <= 36 ? 'بهینه (مصرف کم)' : totalQps <= 60 ? 'متعادل' : 'سنگین (نیاز به کاهش QPS)';

  return {
    passedCount: passCount,
    totalChecks: checks.length,
    riskLevel,
    batteryImpactLabel,
    checks,
  };
}

export function buildBlackoutDnsBundle(
  cfg: BlackoutDnsConfig,
  proxySettings: ProxyModeSettings = DEFAULT_PROXY_SETTINGS
): Record<string, unknown> {
  const cleanResolvers = cfg.resolvers.map((r) => r.trim()).filter(Boolean);
  const engine: DnsEngineType = cfg.engine || 'soar';
  const rrType = (cfg.recordType || '').trim().toUpperCase();
  const cleanListenIp = proxySettings.listenIp.trim() || '127.0.0.1';
  const socksPort = Math.min(65535, Math.max(1024, Number(proxySettings.socksPort) || 10808));
  const httpPort = Math.min(65535, Math.max(1024, Number(proxySettings.httpPort) || 10809));
  const hasAuth = Boolean(proxySettings.authUser.trim());
  return {
    ramer_profile: 'blackout-full-device-dns-vpn',
    connection_mode: proxySettings.connectionMode,
    local_socks_addr: `${cleanListenIp}:${socksPort}`,
    local_http_addr: `${cleanListenIp}:${httpPort}`,
    proxy_auth_enabled: hasAuth,
    dns_engine: engine,
    dns_domain: cfg.tunnelDomain.trim() || 't.example-relay.org',
    dns_pubkey: (cfg.pubKey || '').trim(),
    dns_doh_url: (cfg.dohUrl || 'https://1.1.1.1/dns-query').trim(),
    dns_transport: cfg.transport || (engine === 'doh' ? 'doh' : 'udp'),
    dns_record_type: rrType || undefined,
    dns_tcp_mode: cfg.tcpMode || 'auto',
    dns_discovery_bundled_ir: cfg.useBundledIr ?? true,
    dns_country: cfg.discoveryCountry ?? 'IR',
    dns_discovery_list: cfg.discoveryList || 'soar',
    dns_resolver_mode: cfg.resolverMode || 'roundrobin',
    dns_rr_spread: cfg.rrSpreadCount ?? 0,
    dns_dnstt_compat: Boolean(cfg.dnsttCompat),
    dns_payload_size: cfg.dnsPayloadSize || undefined,
    dns_max_qname_len: cfg.maxQnameLen || undefined,
    dns_max_num_labels: cfg.maxNumLabels || undefined,
    dns_client_id_size: cfg.clientIdSize || undefined,
    dns_rps: cfg.rps || undefined,
    dns_idle_timeout_sec: cfg.idleTimeout || undefined,
    dns_keepalive_sec: cfg.keepalive || undefined,
    dns_udp_timeout_ms: cfg.udpTimeout || undefined,
    dns_max_answer: cfg.maxAnswer || undefined,
    dns_safe_qname: cfg.safeQname || undefined,
    split_tunnel_scope: 'full-device-with-ir-bypass',
    allowed_regimes: allowedRegimesForProtocol('dns'),
    multipath_scheduler: {
      strategy: 'adaptive-rtt-stability-scanner',
      max_concurrent_resolvers: Math.min(cfg.maxConcurrentPaths, cleanResolvers.length || 1),
      qps_cap_per_resolver: Math.min(cfg.qpsPerResolver, cfg.guardrails.batterySafeQpsCap),
      resolvers: cleanResolvers.length > 0 ? cleanResolvers : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
    },
    transport: {
      outer: engine === 'doh' ? 'dns-over-https' : `${engine}-dns-tunnel`,
      dns_transport: cfg.transport || 'udp',
      record_type: rrType || 'auto',
      fallback_relay: cfg.fallbackTurnRelay.trim() || 'turn:stun.ramer-relay.org:3478',
      encryption: cfg.guardrails.enforceE2eEncryption ? 'noise-ik-chacha20poly1305' : 'none',
      anti_amplification: cfg.guardrails.antiAmplification,
      ssh_over_dns: Boolean(cfg.sshEnabled)
        ? {
            enabled: true,
            host: (cfg.sshHost || '127.0.0.1').trim(),
            port: cfg.sshPort || 22,
            user: (cfg.sshUser || '').trim(),
            auth_type: cfg.sshAuthType || 'password',
          }
        : { enabled: false },
    },
    device_safety: {
      android_vpn_service_non_root: cfg.guardrails.nonRootVpnService,
      full_device_vpn: proxySettings.connectionMode !== 'proxy',
      domestic_split_tunnel_ir: cfg.guardrails.domesticSplitTunnel,
      kill_switch: cfg.guardrails.killSwitch,
      ad_blocker: Boolean(cfg.guardrails.adBlocker),
      custom_dns_enabled: Boolean(cfg.guardrails.customDnsEnabled),
      custom_dns: (cfg.guardrails.customDns || '').trim(),
      ai_unlock_enabled: Boolean(cfg.guardrails.aiUnlockEnabled),
      ai_unlock_dns: (cfg.guardrails.aiUnlockDns || '').trim(),
      dns_leak_guard: cfg.guardrails.dnsLeakProtection,
    },
  };
}

function normalizeDnsEngineName(
  raw: string,
  pubKey: string,
  dnsttCompat: boolean,
  hasSsh: boolean
): DnsEngineType {
  const v = raw.trim().toLowerCase();
  if (v === 'doh') return 'doh';
  if (v.includes('saye') || v.includes('noiz')) {
    return hasSsh || v.includes('ssh') ? 'sayedns_ssh' : 'sayedns';
  }
  if (v.includes('soar') || v.includes('unbar')) {
    return hasSsh || v.includes('ssh') ? 'soar_ssh' : 'soar';
  }
  if (v.includes('dnst') || v.includes('slipstream')) {
    return hasSsh || v.includes('ssh') ? 'dnstt_ssh' : 'dnstt';
  }
  if (v.includes('vay')) {
    return hasSsh || v.includes('ssh') ? 'vaydns_ssh' : 'vaydns';
  }
  if (dnsttCompat) return hasSsh ? 'dnstt_ssh' : 'dnstt';
  if (pubKey.trim().length === 64) return hasSsh ? 'vaydns_ssh' : 'vaydns';
  return hasSsh ? 'soar_ssh' : 'soar';
}

function splitResolverList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[,;\n\s]+/)
        .map((s) => {
          const t = s.trim();
          if (!t) return '';
          const parts = t.split(':');
          if (parts.length === 3 && /^\d+\.\d+\.\d+\.\d+$/.test(parts[0])) {
            return parts[1] && parts[1] !== '53' ? `${parts[0]}:${parts[1]}` : parts[0];
          }
          return t;
        })
        .filter(Boolean)
    )
  );
}

function normalizeDnsRecordType(raw?: string | null): DnsTunnelProfile['recordType'] {
  const clean = (raw || '').trim().toUpperCase();
  if ((DNS_RECORD_TYPES as readonly string[]).includes(clean)) {
    return clean as DnsTunnelProfile['recordType'];
  }
  return '';
}

function normalizeTcpMode(raw?: string | null): DnsTunnelProfile['tcpMode'] {
  const v = (raw || '').trim().toLowerCase();
  if (v === 'on' || v === 'tcp') return 'on';
  if (v === 'only') return 'only';
  if (v === 'off' || v === 'udp') return 'off';
  return 'auto';
}

function safeTryBase64Utf8(raw?: string | null): string {
  const t = (raw || '').trim();
  if (!t) return '';
  try {
    return decodeBase64Utf8(t).trim();
  } catch {
    return t;
  }
}

function tryUnwrapPlainSlipnetEncryptedTs(rawInput: string): string | null {
  const raw = (rawInput || '').trim();
  const isHex = /^slipnet-enc:\/\//i.test(raw);
  const isBundle = /^slipnet-bundle-enc:\/\//i.test(raw);
  if (!isHex && !isBundle) return null;
  const prefixLen = isHex ? 'slipnet-enc://'.length : 'slipnet-bundle-enc://'.length;
  const b64 = raw.slice(prefixLen).split('#')[0].trim();
  if (!b64) return null;
  try {
    const decoded = decodeBase64Utf8(b64).trim();
    if (
      decoded.startsWith('{') ||
      /^(slipnet|unbar|soar|dnstt|dnst|vaydns|sayedns|noizdns|doh):\/\//i.test(decoded)
    ) {
      return decoded;
    }
    if ((decoded.match(/\|/g) || []).length >= 3) {
      return `slipnet://${b64}`;
    }
  } catch {
    return null;
  }
  return null;
}

export function detectDnsEncryptedScheme(rawInput: string): 'hex' | 'password' | null {
  const raw = (rawInput || '').trim();
  if (tryUnwrapPlainSlipnetEncryptedTs(raw) !== null) return null;
  if (/^slipnet-enc:\/\//i.test(raw)) return 'hex';
  if (/^slipnet-bundle-enc:\/\//i.test(raw)) return 'password';
  return null;
}

function decodeBase64Bytes(raw: string): Uint8Array {
  const clean = raw.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (clean.length % 4)) % 4;
  const padded = clean + '='.repeat(padLen);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  }
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function decryptSlipnetEncryptedUri(
  rawInput: string,
  secret: string
): Promise<{ ok: true; decrypted: string } | { ok: false; error: string }> {
  const raw = (rawInput || '').trim();
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return { ok: false, error: 'مرورگر از Web Crypto AES-GCM پشتیبانی نمی‌کند.' };
  }
  const cleanSecret = (secret || '').trim();
  if (/^slipnet-enc:\/\//i.test(raw)) {
    const b64 = raw.slice('slipnet-enc://'.length).split('#')[0].trim();
    if (!/^[0-9a-fA-F]{64}$/.test(cleanSecret)) {
      return {
        ok: false,
        error: 'لینک slipnet-enc:// نیازمند کلید رمزگشایی ۶۴ کاراکتری Hex ناشر است.',
      };
    }
    try {
      const payload = decodeBase64Bytes(b64);
      if (payload.length < 1 + 12 + 16 || payload[0] !== 0x01) {
        return { ok: false, error: 'فرمت باینری slipnet-enc:// نامعتبر است.' };
      }
      const keyBytes = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        keyBytes[i] = parseInt(cleanSecret.slice(i * 2, i * 2 + 2), 16);
      }
      const iv = payload.slice(1, 13);
      const ct = payload.slice(13);
      const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
      const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
      return { ok: true, decrypted: new TextDecoder().decode(plainBuf).trim() };
    } catch {
      return { ok: false, error: 'رمزگشایی slipnet-enc:// ناموفق بود؛ کلید ۶۴ کاراکتری را بررسی کنید.' };
    }
  }
  if (/^slipnet-bundle-enc:\/\//i.test(raw)) {
    const b64 = raw.slice('slipnet-bundle-enc://'.length).split('#')[0].trim();
    if (!cleanSecret) {
      return { ok: false, error: 'برای باز کردن لینک slipnet-bundle-enc:// باید رمز عبور بسته را وارد کنید.' };
    }
    try {
      const payload = decodeBase64Bytes(b64);
      if (payload.length < 1 + 16 + 12 + 16 || payload[0] !== 0x01) {
        return { ok: false, error: 'فرمت باینری slipnet-bundle-enc:// نامعتبر است.' };
      }
      const salt = payload.slice(1, 17);
      const iv = payload.slice(17, 29);
      const ct = payload.slice(29);
      const baseKey = await subtle.importKey(
        'raw',
        new TextEncoder().encode(cleanSecret),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      const aesKey = await subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );
      const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
      return { ok: true, decrypted: new TextDecoder().decode(plainBuf).trim() };
    } catch {
      return { ok: false, error: 'رمز عبور slipnet-bundle-enc:// اشتباه است یا محتوا خراب است.' };
    }
  }
  return { ok: true, decrypted: raw };
}

export async function parseDnsConfigUriAsync(
  rawInput: string,
  secret?: string
): Promise<{ ok: true; profile: DnsTunnelProfile } | { ok: false; error: string; needsSecret?: 'hex' | 'password' }> {
  const unwrapped = tryUnwrapPlainSlipnetEncryptedTs(rawInput);
  if (unwrapped !== null) {
    return parseDnsConfigUri(unwrapped);
  }
  const kind = detectDnsEncryptedScheme(rawInput);
  if (kind) {
    if (!secret || !secret.trim()) {
      return {
        ok: false,
        needsSecret: kind,
        error:
          kind === 'hex'
            ? 'این لینک با AES-256-GCM رمزگذاری شده است؛ کلید ۶۴ کاراکتری Hex ناشر را وارد کنید یا از لینک باز soar:// / unbar:// / slipnet:// استفاده نمایید.'
            : 'این لینک بسته رمزنگاری‌شده (slipnet-bundle-enc://) است؛ رمز عبور را وارد کنید.',
      };
    }
    const dec = await decryptSlipnetEncryptedUri(rawInput, secret);
    if (!dec.ok) {
      return { ok: false, needsSecret: kind, error: dec.error };
    }
    const inner = dec.decrypted;
    const target = /^(slipnet|unbar|soar|dnstt|dnst|vaydns|sayedns|noizdns|doh):\/\//i.test(inner) || inner.startsWith('{')
      ? inner
      : `slipnet://${inner}`;
    return parseDnsConfigUri(target);
  }
  return parseDnsConfigUri(rawInput);
}

export function parseDnsConfigUri(
  rawInput: string
): { ok: true; profile: DnsTunnelProfile } | { ok: false; error: string; needsSecret?: 'hex' | 'password' } {
  const raw = (rawInput || '').trim().replace(/^\uFEFF/, '');
  if (!raw) {
    return {
      ok: false,
      error: 'لطفاً لینک soar://، unbar://، slipnet://، slipnet-enc://، slipnet-bundle-enc://، dnstt://، vaydns:// یا JSON را وارد کنید.',
    };
  }
  const unwrapped = tryUnwrapPlainSlipnetEncryptedTs(raw);
  if (unwrapped !== null) {
    return parseDnsConfigUri(unwrapped);
  }
  if (/^slipnet-enc:\/\//i.test(raw)) {
    return {
      ok: false,
      needsSecret: 'hex',
      error:
        'لینک slipnet-enc:// با AES-256-GCM قفل شده است؛ کلید ۶۴ کاراکتری ناشر را وارد کنید یا نسخه باز soar:// / slipnet:// را وارد نمایید.',
    };
  }
  if (/^slipnet-bundle-enc:\/\//i.test(raw)) {
    return {
      ok: false,
      needsSecret: 'password',
      error: 'لینک slipnet-bundle-enc:// با رمز عبور محافظت شده است؛ رمز بسته را وارد کنید.',
    };
  }

  const parseJsonObj = (jsonText: string): { ok: true; profile: DnsTunnelProfile } | { ok: false; error: string } => {
    try {
      const obj = JSON.parse(stripJsonCommentsAndTrailingCommas(jsonText)) as Record<string, unknown>;
      const domain = String(obj.zone || obj.domain || obj.dns_domain || obj.tunnel_domain || '')
        .trim()
        .replace(/\.+$/, '');
      const pubKey = String(obj.server_key || obj.pubkey || obj.dns_pubkey || obj.public_key || '').trim();
      const dohUrl = String(obj.doh_url || obj.dns_doh_url || 'https://1.1.1.1/dns-query').trim();
      const resRaw = obj.resolvers;
      const resolvers = Array.isArray(resRaw)
        ? resRaw.map((x) => String(x).trim()).filter(Boolean)
        : typeof resRaw === 'string'
          ? splitResolverList(resRaw)
          : [];
      const sshUser = String(obj.ssh_user || obj.dns_ssh_user || '').trim();
      const sshHost = String(obj.ssh_host || obj.dns_ssh_host || '127.0.0.1').trim();
      const sshPort = Number(obj.ssh_port || obj.dns_ssh_port || 22) || 22;
      const sshPass = String(obj.ssh_pass || obj.dns_ssh_pass || '');
      const hasSsh = Boolean(obj.ssh_enabled ?? obj.dns_ssh_enabled ?? sshUser.length > 0);
      const dnsttCompat = Boolean(obj.dnstt_compat ?? obj.dns_dnstt_compat ?? false);
      const engine = normalizeDnsEngineName(
        String(obj.engine || obj.dns_engine || ''),
        pubKey,
        dnsttCompat,
        hasSsh
      );
      if (!domain && engine !== 'doh') {
        return { ok: false, error: 'فیلد دامنه (zone یا domain) در JSON پیدا نشد.' };
      }
      const modeVal = String(obj.resolverMode || obj.resolver_mode || obj.dns_resolver_mode || 'roundrobin').toLowerCase();
      return {
        ok: true,
        profile: {
          name: String(obj.name || obj.remarks || domain || 'DNS Profile').trim(),
          engine,
          domain,
          pubKey,
          dohUrl,
          transport: String(obj.transport || obj.dns_transport || 'udp').toLowerCase() === 'doh'
            ? 'doh'
            : String(obj.transport || obj.dns_transport || 'udp').toLowerCase() === 'dot'
              ? 'dot'
              : 'udp',
          recordType: normalizeDnsRecordType(String(obj.record_type || obj.dns_record_type || obj.rr || '')),
          resolvers: resolvers.length > 0 ? resolvers : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
          tcpMode: normalizeTcpMode(String(obj.tcp || obj.dns_tcp_mode || 'auto')),
          discoveryEnabled: obj.dns_discovery !== false,
          discoveryCountry: String(obj.country || obj.dns_country || 'IR').toUpperCase(),
          discoveryList: (String(obj.discovery_list || obj.dns_discovery_list || 'soar').toLowerCase() as 'soar' | 'app' | 'custom'),
          discoveryCustom: String(obj.discovery_custom || obj.dns_discovery_custom || ''),
          resolverMode: modeVal === 'fanout' ? 'fanout' : 'roundrobin',
          rrSpreadCount: Number(obj.rr_spread || obj.dns_rr_spread || 0) || 0,
          dnsttCompat,
          dnsPayloadSize: Number(obj.payload_size || obj.dns_payload_size || 0) || 0,
          maxQnameLen: Number(obj.max_qname_len || obj.dns_max_qname_len || 0) || 0,
          maxNumLabels: Number(obj.max_num_labels || obj.dns_max_num_labels || 0) || 0,
          clientIdSize: Number(obj.client_id_size || obj.dns_client_id_size || 0) || 0,
          rps: Number(obj.rps || obj.dns_rps || 0) || 0,
          idleTimeout: Number(obj.idle_timeout || obj.dns_idle_timeout_sec || 0) || 0,
          keepalive: Number(obj.keepalive || obj.dns_keepalive_sec || 0) || 0,
          udpTimeout: Number(obj.udp_timeout || obj.dns_udp_timeout_ms || 0) || 0,
          maxAnswer: Number(obj.max_answer || obj.dns_max_answer || 0) || 0,
          safeQname: Number(obj.safe_qname || obj.dns_safe_qname || 0) || 0,
          sshEnabled: hasSsh,
          sshHost,
          sshPort,
          sshUser,
          sshPass,
          rawUri: raw,
        },
      };
    } catch {
      return { ok: false, error: 'ساختار JSON پروفایل DNS معتبر نیست.' };
    }
  };

  if (raw.startsWith('{')) {
    return parseJsonObj(raw);
  }

  const lower = raw.toLowerCase();
  if (lower.startsWith('unbar://') || lower.startsWith('soar://')) {
    const isSoarScheme = lower.startsWith('soar://');
    const schemeLabel = isSoarScheme ? 'soar' : 'unbar';
    const rest = raw.slice(isSoarScheme ? 'soar://'.length : 'unbar://'.length);
    if (!rest.includes('?') && !rest.includes('@') && !rest.includes('.')) {
      try {
        const decoded = decodeBase64Utf8(rest.split('#')[0]).trim();
        if (decoded.startsWith('{')) return parseJsonObj(decoded);
        if ((decoded.match(/\|/g) || []).length >= 2) {
          const parts = decoded.split('|');
          const pDomain = (parts[0] || '').trim().replace(/\.+$/, '');
          const pKey = (parts[1] || '').trim();
          const pRes = splitResolverList(parts[2] || '');
          const frag = rest.includes('#') ? decodeURIComponent(rest.split('#').slice(1).join('#')) : '';
          const pName = frag || (parts[3] || '').trim() || `Soar (${pDomain})`;
          if (pDomain && pKey) {
            return {
              ok: true,
              profile: {
                name: pName,
                engine: 'soar',
                domain: pDomain,
                pubKey: pKey,
                dohUrl: 'https://1.1.1.1/dns-query',
                transport: 'udp',
                resolvers: pRes.length > 0 ? pRes : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
                tcpMode: 'auto',
                discoveryEnabled: true,
                discoveryCountry: 'IR',
                discoveryList: 'soar',
                dnsttCompat: false,
                sshEnabled: false,
                sshHost: '127.0.0.1',
                sshPort: 22,
                sshUser: '',
                sshPass: '',
                rawUri: raw,
              },
            };
          }
        }
      } catch {
        // ignore base64 fallback error
      }
    }
    try {
      const hasExplicitHost = !rest.startsWith('?') && !rest.startsWith('#') && !rest.startsWith('/');
      const normalized = hasExplicitHost
        ? `https://${rest}`
        : `https://ramer-empty-host.invalid${rest.startsWith('/') ? '' : '/'}${rest}`;
      const u = new URL(normalized);
      const q = u.searchParams;
      const dataParam = q.get('data') || q.get('config');
      if (dataParam) {
        try {
          const decodedData = decodeBase64Utf8(dataParam).trim();
          if (decodedData.startsWith('{')) return parseJsonObj(decodedData);
        } catch {
          // continue param parsing
        }
      }
      const hostFallback = u.hostname === 'ramer-empty-host.invalid' ? '' : u.hostname;
      const domain = (q.get('zone') || q.get('domain') || q.get('ns') || q.get('server') || hostFallback || '').trim().replace(/\.+$/, '');
      const pubKey = (q.get('key') || q.get('pubkey') || q.get('pk') || q.get('server_key') || q.get('public_key') || decodeURIComponent(u.username || '')).trim();
      const resList = splitResolverList(q.get('resolver') || q.get('resolvers') || q.get('dns') || '');
      const sshUser = (q.get('ssh_user') || '').trim();
      const hasSsh = q.get('ssh') === '1' || q.get('ssh') === 'true' || sshUser.length > 0;
      const engine = normalizeDnsEngineName(q.get('engine') || 'soar', pubKey, false, hasSsh);
      const fallbackName = isSoarScheme ? `Soar (${domain})` : `Unbar (${domain})`;
      const name = decodeURIComponent(u.hash.replace(/^#/, '') || '') || q.get('name') || q.get('remark') || fallbackName;
      if (!domain || !pubKey) {
        return { ok: false, error: `لینک ${schemeLabel}:// باید شامل دامنه (zone/domain) و کلید عمومی (key/pubkey) باشد.` };
      }
      return {
        ok: true,
        profile: {
          name,
          engine,
          domain,
          pubKey,
          dohUrl: q.get('doh') || q.get('doh_url') || 'https://1.1.1.1/dns-query',
          transport: q.get('transport') === 'doh' ? 'doh' : q.get('transport') === 'dot' ? 'dot' : 'udp',
          recordType: normalizeDnsRecordType(q.get('type') || q.get('record_type') || q.get('rr')),
          resolvers: resList.length > 0 ? resList : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
          tcpMode: normalizeTcpMode(q.get('tcp')),
          discoveryEnabled: q.get('discovery') !== '0',
          discoveryCountry: (q.get('country') || 'IR').toUpperCase(),
          discoveryList: ((): 'soar' | 'app' | 'custom' => {
            const v = (q.get('list') || q.get('discovery_list') || 'soar').toLowerCase();
            return v === 'app' || v === 'custom' ? v : 'soar';
          })(),
          dnsttCompat: false,
          maxQnameLen: Number(q.get('max_qname') || 0) || 0,
          maxAnswer: Number(q.get('max_answer') || 0) || 0,
          safeQname: Number(q.get('safe_qname') || 0) || 0,
          sshEnabled: hasSsh,
          sshHost: (q.get('ssh_host') || '127.0.0.1').trim(),
          sshPort: Number(q.get('ssh_port') || 22) || 22,
          sshUser,
          sshPass: q.get('ssh_pass') || '',
          rawUri: raw,
        },
      };
    } catch {
      return { ok: false, error: 'خطا در خواندن لینک unbar://.' };
    }
  }

  if (lower.startsWith('slipnet://')) {
    const bodyPart = raw.slice('slipnet://'.length).split('#')[0].trim();
    const frag = raw.includes('#') ? decodeURIComponent(raw.split('#')[1] || '').trim() : '';
    let decoded = '';
    try {
      decoded = decodeBase64Utf8(bodyPart).trim();
    } catch {
      return { ok: false, error: 'محتوای Base64 لینک slipnet:// نامعتبر است.' };
    }
    if (decoded.startsWith('{')) return parseJsonObj(decoded);
    const f = decoded.split('|');
    if (f.length < 4) {
      return { ok: false, error: 'ساختار پروفایل slipnet:// کامل نیست.' };
    }
    const versionNum = /^\d+$/.test((f[0] || '').trim()) ? Number(f[0].trim()) : 0;
    const off = versionNum > 0 ? 1 : 0;
    const rawType = (f[off] || '').trim();
    const name = frag || (f[off + 1] || '').trim();
    const domain = (f[off + 2] || '').trim().replace(/\.+$/, '');
    const resBase = splitResolverList(f[off + 3] || '');
    // Full SlipNet pipe field map (v1-v30, offsets shifted relative to version field `off`)
    const fieldAt = (v1IndexWithVersion: number): string => {
      const idx = off === 1 ? v1IndexWithVersion : v1IndexWithVersion - 1;
      return idx >= 0 && idx < f.length ? (f[idx] || '').trim() : '';
    };

    let pubKey = fieldAt(8);
    if (!pubKey || (!/^[0-9a-fA-F]{64}$/.test(pubKey) && pubKey.length < 40)) {
      pubKey = '';
      for (let i = off + 4; i < f.length; i++) {
        const tf = (f[i] || '').trim();
        if (/^[0-9a-fA-F]{64}$/.test(tf) || (tf.length >= 43 && tf.length <= 44 && !tf.includes('://') && !tf.includes('.'))) {
          pubKey = tf;
          break;
        }
      }
    }
    let dohUrl = fieldAt(10);
    if (!dohUrl.startsWith('https://')) {
      dohUrl =
        f
          .slice(off + 4)
          .map((x) => x.trim())
          .find((x) => x.startsWith('https://')) || 'https://1.1.1.1/dns-query';
    }

    const socksUser = fieldAt(12);
    const socksPass = fieldAt(13);
    const sshHost = fieldAt(15) || '127.0.0.1';
    const sshPort = Number(fieldAt(16) || 22) || 22;
    const sshUser = fieldAt(17);
    const sshPass = fieldAt(18);
    const rawTransport = fieldAt(22).toLowerCase();
    const transport: DnsTunnelProfile['transport'] =
      rawTransport === 'doh' ? 'doh' : rawTransport === 'dot' ? 'dot' : /doh/i.test(rawType) ? 'doh' : 'udp';
    const sshAuthRaw = fieldAt(23).toLowerCase();
    const sshAuthType: 'password' | 'key' = sshAuthRaw === 'key' ? 'key' : 'password';
    const sshPrivKey = fieldAt(24) ? safeTryBase64Utf8(fieldAt(24)) : '';
    const sshPassphrase = fieldAt(25) ? safeTryBase64Utf8(fieldAt(25)) : '';
    const hiddenFlag = fieldAt(36) === '1' || fieldAt(36) === 'true';
    const hiddenRes = hiddenFlag && fieldAt(37) ? splitResolverList(safeTryBase64Utf8(fieldAt(37))) : [];
    const resolvers = Array.from(new Set([...resBase, ...hiddenRes]));

    const dnsPayloadSize = Number(fieldAt(39) || 0) || 0;
    const vaydnsDnsttCompatFlag = fieldAt(41) === '1' || fieldAt(41) === 'true';
    let recordType = normalizeDnsRecordType(fieldAt(42));
    if (!recordType) {
      const scanRr = f
        .slice(off + 4)
        .map((x) => normalizeDnsRecordType(x))
        .find(Boolean);
      recordType = scanRr || '';
    }
    const maxQnameLen = Number(fieldAt(43) || 0) || 0;
    const rps = Number(fieldAt(44) || 0) || 0;
    const idleTimeout = Number(fieldAt(45) || 0) || 0;
    const keepalive = Number(fieldAt(46) || 0) || 0;
    const udpTimeout = Number(fieldAt(47) || 0) || 0;
    const maxNumLabels = Number(fieldAt(48) || 0) || 0;
    const clientIdSize = Number(fieldAt(49) || 0) || 0;
    const resolverMode = fieldAt(60).toLowerCase() === 'fanout' ? 'fanout' : 'roundrobin';
    const rrSpreadCount = Number(fieldAt(61) || 0) || 0;
    const soarDiscoveryRaw = fieldAt(79);
    const discoveryEnabled = soarDiscoveryRaw ? soarDiscoveryRaw !== '0' && soarDiscoveryRaw !== 'false' : true;
    const discoveryCountry = (fieldAt(80) || 'IR').toUpperCase();
    const tcpMode = normalizeTcpMode(fieldAt(81) || 'auto');
    const discListRaw = fieldAt(82).toLowerCase();
    const discoveryList: 'soar' | 'app' | 'custom' =
      discListRaw === 'app' ? 'app' : discListRaw === 'custom' ? 'custom' : 'soar';
    const discoveryCustom = fieldAt(83);

    const hasSsh = /ssh/i.test(rawType) || sshUser.length > 0 || sshPrivKey.length > 0;
    const dnsttCompat = vaydnsDnsttCompatFlag || /dnstt|noiz|saye|slipstream/i.test(rawType);
    const engine = normalizeDnsEngineName(rawType, pubKey, dnsttCompat, hasSsh);
    if (!domain && engine !== 'doh') {
      return { ok: false, error: 'دامنه سرور DNS در لینک slipnet:// پیدا نشد.' };
    }
    return {
      ok: true,
      profile: {
        name: name || `SlipNet (${domain})`,
        engine,
        domain,
        pubKey,
        dohUrl,
        transport,
        recordType,
        resolvers: resolvers.length > 0 ? resolvers : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
        tcpMode,
        discoveryEnabled,
        discoveryCountry,
        discoveryList,
        discoveryCustom,
        resolverMode,
        rrSpreadCount,
        dnsttCompat,
        dnsPayloadSize,
        maxQnameLen,
        maxNumLabels,
        clientIdSize,
        rps,
        idleTimeout,
        keepalive,
        udpTimeout,
        socksUser,
        socksPass,
        sshEnabled: hasSsh,
        sshHost,
        sshPort,
        sshUser,
        sshPass,
        sshAuthType,
        sshPrivKey,
        sshPassphrase,
        rawUri: raw,
      },
    };
  }

  if (/^(dnstt|dnst|vaydns|sayedns|noizdns|slipstream|doh|dns):\/\//i.test(raw)) {
    const scheme = raw.split('://')[0].toLowerCase();
    const rest = raw.slice(scheme.length + 3);
    try {
      const hasExplicitHost = !rest.startsWith('?') && !rest.startsWith('#') && !rest.startsWith('/');
      const normalized = hasExplicitHost
        ? `https://${rest}`
        : `https://ramer-empty-host.invalid${rest.startsWith('/') ? '' : '/'}${rest}`;
      const u = new URL(normalized);
      const q = u.searchParams;
      const hostFallback = u.hostname === 'ramer-empty-host.invalid' ? '' : u.hostname;
      const domain = (q.get('domain') || q.get('ns') || q.get('zone') || hostFallback || '').trim().replace(/\.+$/, '');
      const pubKey = (q.get('key') || q.get('pubkey') || q.get('pk') || decodeURIComponent(u.username || '')).trim();
      const resList = splitResolverList(q.get('resolver') || q.get('resolvers') || q.get('dns') || '');
      const dohUrl = (q.get('doh') || q.get('doh_url') || (scheme === 'doh' && domain ? `https://${domain}/dns-query` : 'https://1.1.1.1/dns-query')).trim();
      const dnsttCompat = scheme.startsWith('dnst') || scheme.startsWith('sayedns') || scheme.startsWith('noizdns') || q.get('dnstt') === '1' || q.get('dnstt') === 'true';
      const sshUser = (q.get('ssh_user') || '').trim();
      const hasSsh = q.get('ssh') === '1' || q.get('ssh') === 'true' || sshUser.length > 0;
      const defaultEng = scheme === 'vaydns'
        ? 'vaydns'
        : scheme === 'doh'
          ? 'doh'
          : scheme === 'sayedns' || scheme === 'noizdns'
            ? 'sayedns'
            : 'dnstt';
      const engine = normalizeDnsEngineName(q.get('engine') || defaultEng, pubKey, dnsttCompat, hasSsh);
      if (!domain && engine !== 'doh') {
        return { ok: false, error: `لینک ${scheme}:// نیاز به دامنه (domain) و کلید عمومی (key/pubkey) دارد.` };
      }
      if (engine !== 'doh' && !pubKey) {
        return { ok: false, error: `لینک ${scheme}:// نیاز به کلید عمومی (key/pubkey) دارد.` };
      }
      const trRaw = (q.get('transport') || (engine === 'doh' || q.get('doh') ? 'doh' : 'udp')).toLowerCase();
      return {
        ok: true,
        profile: {
          name: decodeURIComponent(u.hash.replace(/^#/, '') || '') || q.get('name') || `${engine.toUpperCase()} (${domain})`,
          engine,
          domain,
          pubKey,
          dohUrl,
          transport: trRaw === 'doh' ? 'doh' : trRaw === 'dot' ? 'dot' : 'udp',
          recordType: normalizeDnsRecordType(q.get('type') || q.get('record_type') || q.get('rr')),
          resolvers: resList.length > 0 ? resList : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
          tcpMode: normalizeTcpMode(q.get('tcp') || 'auto'),
          discoveryEnabled: q.get('discovery') !== '0',
          dnsttCompat,
          maxQnameLen: Number(q.get('qname') || q.get('max_qname') || 0) || 0,
          maxNumLabels: Number(q.get('labels') || q.get('max_labels') || 0) || 0,
          clientIdSize: Number(q.get('clientid') || q.get('client_id_size') || 0) || 0,
          rps: Number(q.get('rps') || 0) || 0,
          idleTimeout: Number(q.get('idle') || 0) || 0,
          keepalive: Number(q.get('keepalive') || 0) || 0,
          sshEnabled: hasSsh,
          sshHost: (q.get('ssh_host') || '127.0.0.1').trim(),
          sshPort: Number(q.get('ssh_port') || 22) || 22,
          sshUser,
          sshPass: q.get('ssh_pass') || '',
          rawUri: raw,
        },
      };
    } catch {
      return { ok: false, error: `خطا در تحلیل لینک ${scheme}://.` };
    }
  }

  return {
    ok: false,
    error: 'فرمت لینک DNS پشتیبانی نمی‌شود. از soar://، unbar://، slipnet://، slipnet-enc://، slipnet-bundle-enc://، dnstt://، vaydns:// یا JSON استفاده کنید.',
  };
}

function decodeBase64Utf8(raw: string): string {
  const clean = raw.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (clean.length % 4)) % 4;
  const padded = clean + '='.repeat(padLen);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(padded, 'base64').toString('utf8');
  }
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

export function decodeSubscriptionHeaderTitle(rawHeader?: string | null): string {
  const val = (rawHeader || '').trim();
  if (!val) return '';
  if (val.toLowerCase().startsWith('base64:')) {
    try {
      return decodeBase64Utf8(val.slice('base64:'.length)).trim();
    } catch {
      return val;
    }
  }
  try {
    return decodeURIComponent(val).trim();
  } catch {
    return val;
  }
}

export function extractFilenameFromContentDisposition(header?: string | null): string {
  const raw = (header || '').trim();
  if (!raw) return '';
  const utf8Match = raw.match(/filename\*\s*=\s*(?:utf-8|UTF-8)''([^;]+)/);
  if (utf8Match && utf8Match[1]) {
    try {
      return decodeURIComponent(utf8Match[1].trim().replace(/^["']|["']$/g, ''));
    } catch {
      return utf8Match[1].trim();
    }
  }
  const plainMatch = raw.match(/filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;\s]+)/i);
  const picked = (plainMatch?.[1] || plainMatch?.[2] || '').trim();
  return picked.replace(/^["']|["']$/g, '');
}

export function parseSubscriptionUserinfo(rawHeader?: string | null): V2raySubscriptionUserInfo {
  const out: V2raySubscriptionUserInfo = {
    uploadBytes: 0,
    downloadBytes: 0,
    totalBytes: 0,
    expireUnixSec: 0,
  };
  const raw = (rawHeader || '').trim();
  if (!raw) return out;
  for (const part of raw.split(/[;\s,]+/)) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const numVal = Number(part.slice(eqIdx + 1).trim());
    if (!Number.isFinite(numVal) || numVal < 0) continue;
    if (key === 'upload') out.uploadBytes = Math.round(numVal);
    else if (key === 'download') out.downloadBytes = Math.round(numVal);
    else if (key === 'total') out.totalBytes = Math.round(numVal);
    else if (key === 'expire') {
      out.expireUnixSec = numVal > 1e12 ? Math.round(numVal / 1000) : Math.round(numVal);
    }
  }
  return out;
}

export function formatBytesCompact(bytes: number): string {
  const safe = Math.max(0, bytes);
  if (safe < 1024) return `${Math.round(safe)} B`;
  if (safe < 1024 * 1024) return `${(safe / 1024).toFixed(1)} KB`;
  if (safe < 1024 * 1024 * 1024) return `${(safe / (1024 * 1024)).toFixed(1)} MB`;
  if (safe < 1024 * 1024 * 1024 * 1024) return `${(safe / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  return `${(safe / (1024 * 1024 * 1024 * 1024)).toFixed(2)} TB`;
}

export function computeSubscriptionMetrics(
  info: Pick<V2raySubscriptionItem, 'uploadBytes' | 'downloadBytes' | 'totalBytes' | 'expireUnixSec'>,
  nowMs: number = Date.now()
): V2raySubscriptionMetrics {
  const usedBytes = Math.max(0, (info.uploadBytes || 0) + (info.downloadBytes || 0));
  const hasVolumeLimit = (info.totalBytes || 0) > 0;
  const totalBytes = hasVolumeLimit ? info.totalBytes : null;
  const remainingBytes = hasVolumeLimit ? Math.max(0, info.totalBytes - usedBytes) : null;
  const usagePercent = hasVolumeLimit
    ? Math.min(100, Math.max(0, Math.round((usedBytes / info.totalBytes) * 100)))
    : null;

  const hasExpiry = (info.expireUnixSec || 0) > 0;
  const nowSec = Math.floor(nowMs / 1000);
  const remainingSeconds = hasExpiry ? info.expireUnixSec - nowSec : null;

  let expiryLabel = 'نامحدود';
  if (hasExpiry && remainingSeconds !== null) {
    if (remainingSeconds <= 0) {
      expiryLabel = 'منقضی شده';
    } else if (remainingSeconds < 3600) {
      expiryLabel = `${Math.max(1, Math.ceil(remainingSeconds / 60))} دقیقه مانده`;
    } else if (remainingSeconds < 86400) {
      expiryLabel = `${Math.ceil(remainingSeconds / 3600)} ساعت مانده`;
    } else {
      const days = Math.floor(remainingSeconds / 86400);
      const hours = Math.floor((remainingSeconds % 86400) / 3600);
      expiryLabel = hours > 0 && days < 7 ? `${days} روز و ${hours} ساعت مانده` : `${days} روز مانده`;
    }
  }

  const isExpired = hasExpiry && remainingSeconds !== null && remainingSeconds <= 0;
  const isDepleted = hasVolumeLimit && remainingBytes !== null && remainingBytes <= 0;
  const isNearVolume = hasVolumeLimit && usagePercent !== null && usagePercent >= 80;
  const isNearExpiry = hasExpiry && remainingSeconds !== null && remainingSeconds > 0 && remainingSeconds <= 3 * 86400;

  let status: SubscriptionStatus = 'active';
  if (isExpired) status = 'expired';
  else if (isDepleted) status = 'depleted';
  else if (isNearVolume || isNearExpiry) status = 'warning';
  else if (!hasVolumeLimit && !hasExpiry) status = 'unlimited';

  const statusLabel =
    status === 'expired'
      ? 'منقضی شده'
      : status === 'depleted'
        ? 'اتمام حجم'
        : status === 'warning'
          ? 'رو به اتمام'
          : status === 'unlimited'
            ? 'نامحدود'
            : 'فعال';

  const volumeSummaryLabel = hasVolumeLimit && totalBytes !== null
    ? `${formatBytesCompact(usedBytes)} مصرف از ${formatBytesCompact(totalBytes)}`
    : usedBytes > 0
      ? `${formatBytesCompact(usedBytes)} مصرف (حجم نامحدود)`
      : 'حجم نامحدود';

  const remainingVolumeLabel = hasVolumeLimit && remainingBytes !== null
    ? `${formatBytesCompact(remainingBytes)} باقیمانده`
    : 'نامحدود';

  return {
    usedBytes,
    remainingBytes,
    totalBytes,
    usagePercent,
    hasVolumeLimit,
    hasExpiry,
    remainingSeconds,
    status,
    volumeSummaryLabel,
    remainingVolumeLabel,
    expiryLabel,
    statusLabel,
  };
}

export function buildDnsShareUri(p: DnsTunnelProfile): string {
  if (p.rawUri && p.rawUri.trim()) {
    return p.rawUri.trim();
  }
  const q = new URLSearchParams();
  if (p.domain) q.set('zone', p.domain);
  if (p.pubKey) q.set('key', p.pubKey);
  if (p.engine) q.set('engine', p.engine);
  if (p.resolvers.length > 0) q.set('resolvers', p.resolvers.join(','));
  if (p.transport) q.set('transport', p.transport);
  if (p.recordType) q.set('type', p.recordType);
  if (p.dohUrl && p.transport === 'doh') q.set('doh', p.dohUrl);
  if (p.tcpMode && p.tcpMode !== 'auto') q.set('tcp', p.tcpMode);
  if (p.sshEnabled && p.sshUser) {
    q.set('ssh', '1');
    q.set('ssh_host', p.sshHost || '127.0.0.1');
    q.set('ssh_port', String(p.sshPort || 22));
    q.set('ssh_user', p.sshUser);
    if (p.sshPass) q.set('ssh_pass', p.sshPass);
  }
  const frag = p.name ? `#${encodeURIComponent(p.name)}` : '';
  return `unbar://?${q.toString()}${frag}`;
}

const SUB_URI_LINE_RE = /^(vless|vmess|trojan|ss|wireguard|wg|amneziawg|awg|vpn|socks|socks4|socks4a|socks5|socks5h|http|https|json):\/\//i;
const INLINE_PROXY_URI_RE = /(vless|vmess|trojan|ss|wireguard|wg|amneziawg|awg|vpn|socks|socks4|socks4a|socks5|socks5h|http|https):\/\/[^\s<>"'`]+/gi;

export function extractMultipleProxyUris(rawText: string, maxItems = 100): string[] {
  const raw = (rawText || '').trim().replace(/^\uFEFF/, '');
  if (!raw) return [];
  const sub = parseV2raySubscriptionPayload({ url: '', body: raw });
  if (sub.ok && sub.subscription.uris.length > 0) {
    return sub.subscription.uris.slice(0, maxItems);
  }
  const single = parseProxyUri(raw);
  if (single.ok) {
    const canonical = single.parsed.rawXrayJson || buildProxyUriFromParsed(single.parsed) || raw;
    return [canonical];
  }
  return [];
}

export function parseV2raySubscriptionPayload(params: {
  url: string;
  body: string;
  customTitle?: string | null;
  userinfoHeader?: string | null;
  profileTitleHeader?: string | null;
  updateIntervalHeader?: string | null;
  contentDispositionHeader?: string | null;
}): { ok: true; subscription: V2raySubscriptionItem; skippedCount: number; skippedDiagnostics: string[] } | { ok: false; error: string } {
  const rawBody = (params.body || '').trim().replace(/^\uFEFF/, '');
  if (!rawBody) {
    return { ok: false, error: 'پاسخ لینک اشتراک خالی است.' };
  }

  let decodedText = rawBody;
  const looksRawJson = rawBody.startsWith('{') || rawBody.startsWith('[');
  const hasWireguardIni = /\[interface\]/i.test(rawBody) && /\[peer\]/i.test(rawBody);
  const hasDirectProxyLines =
    !looksRawJson &&
    (hasWireguardIni ||
      INLINE_PROXY_URI_RE.test(rawBody) ||
      rawBody
        .split(/\r?\n/)
        .some((line) => {
          const t = line.trim();
          return SUB_URI_LINE_RE.test(t) || t.startsWith('{') || t.startsWith('[');
        }));
  INLINE_PROXY_URI_RE.lastIndex = 0;

  if (!looksRawJson && !hasDirectProxyLines && !rawBody.includes('#profile-title') && !rawBody.includes('#subscription-userinfo')) {
    try {
      const candidate = decodeBase64Utf8(rawBody.replace(/\s+/g, '')).trim().replace(/^\uFEFF/, '');
      if (
        candidate &&
        (SUB_URI_LINE_RE.test(candidate) ||
          INLINE_PROXY_URI_RE.test(candidate) ||
          (/\[interface\]/i.test(candidate) && /\[peer\]/i.test(candidate)) ||
          candidate.includes('://') ||
          candidate.includes('#profile-title') ||
          candidate.startsWith('{') ||
          candidate.startsWith('['))
      ) {
        decodedText = candidate;
      }
      INLINE_PROXY_URI_RE.lastIndex = 0;
    } catch {
      // Keep raw text as fallback
    }
  }

  let bodyTitle = '';
  let bodyUserInfo = '';
  let bodyUpdateHours = 0;
  const validUris: string[] = [];
  const seen = new Set<string>();
  let skippedCount = 0;
  const skippedDiagnostics: string[] = [];

  const addCandidate = (candidateText: string) => {
    const parsed = parseProxyUri(candidateText);
    if (!parsed.ok) {
      skippedCount++;
      if (parsed.error) skippedDiagnostics.push(parsed.error);
      return;
    }
    const stored = parsed.parsed.rawXrayJson || buildProxyUriFromParsed(parsed.parsed) || candidateText.trim();
    if (!seen.has(stored)) {
      seen.add(stored);
      validUris.push(stored);
    }
  };

  // Support WireGuard / AmneziaWG INI .conf subscription or imported file (including multi-section INI files)
  if (/\[interface\]/i.test(decodedText) && /\[peer\]/i.test(decodedText)) {
    const iniChunks = decodedText
      .split(/(?=^\[Interface\])/im)
      .map((chunk) => chunk.trim())
      .filter((chunk) => /\[interface\]/i.test(chunk) && /\[peer\]/i.test(chunk));
    for (const chunk of iniChunks) {
      addCandidate(chunk);
    }
  }

  const cleanedWholeJson = stripJsonCommentsAndTrailingCommas(decodedText);
  if (validUris.length === 0 && (cleanedWholeJson.startsWith('[') || cleanedWholeJson.startsWith('{'))) {
    try {
      const wholeParsed = JSON.parse(cleanedWholeJson) as unknown;
      if (Array.isArray(wholeParsed)) {
        for (const item of wholeParsed) {
          if (!item || typeof item !== 'object') {
            skippedCount++;
            continue;
          }
          const rec = item as Record<string, unknown>;
          const extracted = convertSingBoxOutboundToEntryTs(rec, skippedDiagnostics);
          if (extracted) {
            addCandidate(extracted);
          } else {
            addCandidate(JSON.stringify(rec));
          }
        }
      } else if (wholeParsed && typeof wholeParsed === 'object') {
        const rootObj = wholeParsed as Record<string, unknown>;
        const outbounds = Array.isArray(rootObj.outbounds) ? rootObj.outbounds : null;
        const endpoints = Array.isArray(rootObj.endpoints) ? rootObj.endpoints : null;
        if (outbounds || endpoints) {
          for (const list of [outbounds, endpoints]) {
            if (!list) continue;
            for (const item of list) {
              if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
              const rec = item as Record<string, unknown>;
              const beforeDiag = skippedDiagnostics.length;
              const entry = convertSingBoxOutboundToEntryTs(rec, skippedDiagnostics);
              if (entry) {
                addCandidate(entry);
              } else if (skippedDiagnostics.length > beforeDiag) {
                skippedCount++;
              }
            }
          }
        }
        if (validUris.length === 0) {
          addCandidate(cleanedWholeJson);
        }
      }
    } catch {
      // Fall back to line-by-line parsing
    }
  }

  if (validUris.length === 0) {
    for (const rawLine of decodedText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith('#')) {
        const lower = line.toLowerCase();
        if (lower.startsWith('#profile-title:')) {
          bodyTitle = decodeSubscriptionHeaderTitle(line.slice('#profile-title:'.length));
        } else if (lower.startsWith('#subscription-userinfo:')) {
          bodyUserInfo = line.slice('#subscription-userinfo:'.length).trim();
        } else if (lower.startsWith('#profile-update-interval:')) {
          const hrs = Number(line.slice('#profile-update-interval:'.length).trim());
          if (Number.isFinite(hrs) && hrs > 0) bodyUpdateHours = Math.round(hrs);
        }
        continue;
      }
      if (SUB_URI_LINE_RE.test(line) || line.startsWith('{') || line.startsWith('[')) {
        const inlineMatches = line.match(INLINE_PROXY_URI_RE);
        if (inlineMatches && inlineMatches.length > 1) {
          inlineMatches.forEach((m) => addCandidate(m));
        } else {
          addCandidate(line);
        }
      } else {
        const inlineMatches = line.match(INLINE_PROXY_URI_RE);
        if (inlineMatches && inlineMatches.length > 0) {
          inlineMatches.forEach((m) => addCandidate(m));
        } else {
          skippedCount++;
        }
      }
    }
  }

  if (validUris.length === 0) {
    const detail = skippedDiagnostics[0] ? ` (دلیل: ${skippedDiagnostics[0]})` : '';
    return { ok: false, error: `هیچ کانفیگ معتبر V2Ray، WireGuard، Amnezia یا JSON در لینک اشتراک پیدا نشد.${detail}` };
  }

  const userinfo = parseSubscriptionUserinfo(params.userinfoHeader || bodyUserInfo);
  const headerTitle = decodeSubscriptionHeaderTitle(params.profileTitleHeader);
  const fileTitle = extractFilenameFromContentDisposition(params.contentDispositionHeader);
  let fallbackHostTitle = 'اشتراک V2Ray';
  try {
    if (params.url.trim()) {
      fallbackHostTitle = new URL(params.url.trim()).hostname || fallbackHostTitle;
    }
  } catch {
    // Keep fallback title
  }
  const cleanCustomTitle = (params.customTitle || '').trim();
  const title = cleanCustomTitle || headerTitle || bodyTitle || fileTitle || fallbackHostTitle;
  const headerHours = Number((params.updateIntervalHeader || '').trim());
  const updateIntervalHours = Number.isFinite(headerHours) && headerHours > 0 ? Math.round(headerHours) : bodyUpdateHours || undefined;

  return {
    ok: true,
    skippedCount,
    skippedDiagnostics,
    subscription: {
      id: `sub_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      title,
      hasCustomTitle: Boolean(cleanCustomTitle),
      url: params.url.trim(),
      uploadBytes: userinfo.uploadBytes,
      downloadBytes: userinfo.downloadBytes,
      totalBytes: userinfo.totalBytes,
      expireUnixSec: userinfo.expireUnixSec,
      updateIntervalHours,
      updatedAtMs: Date.now(),
      uris: validUris,
    },
  };
}

export const NO_DATA_RESTART_MS = 15_000;
export const MAX_CONSECUTIVE_STALL_RESTARTS = 5;

export function shouldRestartForNoData(params: {
  connected: boolean;
  bytesDown: number;
  lastBytesDown: number;
  nowMs: number;
  lastTrafficChangeMs: number;
  consecutiveRestarts: number;
  timeoutMs?: number;
}): boolean {
  if (!params.connected) return false;
  if (params.bytesDown > params.lastBytesDown) return false;
  if (params.lastTrafficChangeMs <= 0) return false;
  if (params.consecutiveRestarts >= MAX_CONSECUTIVE_STALL_RESTARTS) return false;
  const threshold = params.timeoutMs ?? NO_DATA_RESTART_MS;
  return params.nowMs - params.lastTrafficChangeMs >= threshold;
}
