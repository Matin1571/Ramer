import type {
  BlackoutDnsConfig,
  HardenerOptions,
  LegacyServerInput,
  ParsedProxyUri,
  PsiphonConfig,
  SafetyAuditResult,
  SafetyGuardrails,
  ThreatRegime,
  WarpAccountCredentials,
  WarpProfileRequest,
} from '../types/ramer';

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
    title: 'قطعی سراسری / Whitelist (الگوی ۱۸-۱۹ دی)',
    summary: 'بسته شدن مسیر مستقیم بین‌الملل و باز ماندن محدود ریزالورهای DNS داخلی (تلگرام) یا رله‌های مجاز.',
    transportStrategy: 'Multipath DNS-over-QUIC (مخصوص تلگرام) + ایمنی باتری',
    expectedThroughput: 'متوسط/سبک (مناسب پیام‌رسان، تلگرام و وب سبک)',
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
    return ['severe', 'blackout'];
  }
  return ['standard', 'normal', 'severe', 'blackout'];
}

export function normalizeRegimeForProtocol(
  protocol: 'aether' | 'warp' | 'psiphon' | 'v2ray' | 'ikev2' | 'dns',
  current: ThreatRegime
): ThreatRegime {
  const allowed = allowedRegimesForProtocol(protocol);
  if (allowed.includes(current)) return current;
  if (protocol === 'aether' || protocol === 'warp') return 'auto';
  if (protocol === 'psiphon') return current === 'standard' ? 'hyper' : 'auto';
  if (protocol === 'dns') return 'severe';
  return 'standard';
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
  req: WarpProfileRequest
): Record<string, unknown> {
  const safeRegime = normalizeRegimeForProtocol('aether', req.regime);
  const aetherProto = req.aetherProto || 'auto';
  const aetherTransport = req.aetherTransport || 'auto';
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

  return {
    log: { level: 'error' },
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
      strategy: req.preferIpv6 ? 'prefer_ipv6' : 'ipv4_only',
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        interface_name: 'ramer0',
        address: [creds.ipv4, creds.ipv6],
        mtu,
        auto_route: true,
        strict_route: true,
      },
    ],
    outbounds: [
      {
        type: 'masque',
        tag: 'ramer-aether-masque',
        aether_proto: aetherProto,
        aether_transport: aetherTransport,
        server: req.endpointIp.trim(),
        server_port: req.endpointPort,
        local_address: [creds.ipv4, creds.ipv6],
        private_key: creds.privateKey,
        peer_public_key: creds.peerPublicKey,
        transport_mode: useTcpH2 ? 'h2-fallback' : 'quic-masque',
        tls: {
          enabled: true,
          server_name: 'www.cloudflare.com',
          alpn: useTcpH2 ? ['h2'] : ['h3'],
        },
        ramer_obfuscation: {
          quic_crypto_split: req.enableCryptoSplit && !useTcpH2,
          padding_min_bytes: req.paddingRange[0],
          padding_max_bytes: req.paddingRange[1],
          keepalive_interval_sec: isMultiLayer ? 12 : 35,
          junk_packet_count: isMultiLayer ? 6 : safeRegime === 'normal' ? 2 : 4,
          warp_deep_scan: Boolean(req.deepScan),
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

export const PSIPHON_CDN_PROTOS = [
  { id: 'auto', label: 'خودکار (همه پروتکل‌های CDN Fronting)' },
  { id: 'FRONTED-MEEK-OSSH', label: 'FRONTED-MEEK-OSSH (HTTPS TLS 443)' },
  { id: 'FRONTED-MEEK-HTTP-OSSH', label: 'FRONTED-MEEK-HTTP-OSSH (HTTP 80 No-SNI)' },
  { id: 'FRONTED-MEEK-QUIC-OSSH', label: 'FRONTED-MEEK-QUIC-OSSH (QUIC UDP)' },
  { id: 'FRONTED-MEEK-CDN-OSSH', label: 'FRONTED-MEEK-CDN-OSSH (CDN Edge)' },
] as const;

export function buildPsiphonProfile(
  cfg: PsiphonConfig,
  regime: ThreatRegime
): Record<string, unknown> {
  const cdnProvider = cfg.cdnProvider || 'auto';
  const cdnProto = cfg.cdnProto || 'auto';
  const edgeIps = (cfg.cdnEdgeIps || '').trim();
  const effectiveSubProto =
    cfg.tunnelMode === 'turbo-steady' ? cfg.turboStrategy || cfg.directProto || 'auto' : cfg.directProto || 'auto';
  return {
    mode: 'psiphon',
    regime,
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
    psiphon_via_aether: cfg.viaAether ?? true,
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

export function parseProxyUri(rawUri: string): { ok: true; parsed: ParsedProxyUri } | { ok: false; error: string } {
  const trimmed = rawUri.trim();
  if (!trimmed) {
    return {
      ok: false,
      error: 'لطفاً ابتدا یک لینک VLESS، VMess، Trojan، Shadowsocks، WireGuard یا SOCKS/HTTP وارد کنید.',
    };
  }

  if (trimmed.startsWith('vmess://')) {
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

  const normalizedUri = trimmed.startsWith('wg://')
    ? `wireguard://${trimmed.slice('wg://'.length)}`
    : trimmed.startsWith('socks5://')
      ? `socks://${trimmed.slice('socks5://'.length)}`
      : trimmed;

  const supportedPrefixes = [
    'vless://',
    'trojan://',
    'ss://',
    'wireguard://',
    'socks://',
    'http://',
    'https://',
  ] as const;
  const matchedPrefix = supportedPrefixes.find((p) => normalizedUri.startsWith(p));
  if (!matchedPrefix) {
    return {
      ok: false,
      error: 'فرمت لینک باید با vless:// ،vmess:// ،trojan:// ،ss:// ،wireguard:// ،socks:// یا http:// شروع شود.',
    };
  }

  try {
    const scheme =
      matchedPrefix === 'https://'
        ? 'http'
        : (matchedPrefix.slice(0, -3) as ParsedProxyUri['scheme']);
    const url = new URL(normalizedUri);
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const defaultPort =
      scheme === 'wireguard'
        ? 51820
        : scheme === 'socks'
          ? 1080
          : matchedPrefix === 'https://'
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

    if (scheme === 'wireguard') {
      const privKey = rawUser || params.privatekey || params.privateKey || '';
      const peerPub = params.publickey || params.publicKey || params.peerPublicKey || '';
      if (!privKey || !peerPub) {
        return { ok: false, error: 'کلید خصوصی یا کلید عمومی (publickey) در لینک WireGuard پیدا نشد.' };
      }
      return {
        ok: true,
        parsed: {
          scheme: 'wireguard',
          tag,
          host,
          port,
          idOrPassword: privKey,
          sni: '',
          network: 'udp',
          security: 'wireguard',
          path: '/',
          pbk: peerPub,
        },
      };
    }

    if (scheme === 'socks' || scheme === 'http') {
      return {
        ok: true,
        parsed: {
          scheme,
          tag,
          host,
          port,
          idOrPassword: rawUser,
          sni: params.sni || host,
          network: 'tcp',
          security: matchedPrefix === 'https://' || params.security === 'tls' ? 'tls' : 'none',
          path: '/',
        },
      };
    }

    if (!rawUser) {
      return { ok: false, error: 'شناسه کاربری (UUID/Password) در لینک پیدا نشد.' };
    }

    const pbk = normalizeRealityPublicKey(params.pbk || params.publicKey || '');
    const security = params.security || (pbk ? 'reality' : 'tls');
    return {
      ok: true,
      parsed: {
        scheme,
        tag,
        host,
        port,
        idOrPassword: rawUser,
        sni: params.sni || params.host || host,
        network: params.type || 'tcp',
        security,
        path: params.path || '/',
        method: scheme === 'ss' ? '2022-blake3-aes-128-gcm' : undefined,
        pbk: pbk || undefined,
        authority: params.authority || undefined,
        extra: params.extra || undefined,
        ech: params.ech || params.echConfigList || undefined,
        fp: params.fp || undefined,
        alpn: params.alpn || undefined,
      },
    };
  } catch {
    return { ok: false, error: 'ساختار URL لینک ورودی نامعتبر است.' };
  }
}

export function buildHardenedProxyConfig(
  parsed: ParsedProxyUri,
  options: HardenerOptions
): Record<string, unknown> {
  const effectiveSni = options.customSni.trim() || parsed.sni || parsed.host;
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
    baseOutbound.flow = options.mode === 'xhttp-reality' ? 'xtls-rprx-vision' : '';
  } else if (parsed.scheme === 'vmess') {
    baseOutbound.uuid = parsed.idOrPassword;
    baseOutbound.security = 'auto';
  } else if (parsed.scheme === 'trojan') {
    baseOutbound.password = parsed.idOrPassword;
  } else {
    baseOutbound.password = parsed.idOrPassword;
    baseOutbound.method = parsed.method || '2022-blake3-aes-128-gcm';
  }

  baseOutbound.tls = {
    enabled: true,
    server_name: effectiveSni,
    utls: { enabled: true, fingerprint: 'chrome' },
    ...(options.mode === 'cdn-ech'
      ? { ech: { enabled: true, pq_signature_schemes_enabled: true } }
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
      mode: 'split-uplink-downlink',
      path: sessionPath,
      host: effectiveSni,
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
      mode: 'packet-up',
      path: sessionPath,
      host: effectiveSni,
      sc_max_each_post_bytes: 1000000,
      sc_min_posts_interval_ms: 30,
      x_padding_bytes: '128-960',
    };
  }

  return {
    log: { level: 'error' },
    dns: {
      queryStrategy: 'UseIPv4',
      servers: ['tcp://1.1.1.1', 'tcp://8.8.8.8'],
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        address: ['172.19.0.1/30'],
        auto_route: true,
      },
    ],
    outbounds: [baseOutbound, { type: 'direct', tag: 'direct' }],
    route: {
      rules: options.domesticSplitTunnel
        ? [
            { ip_is_private: true, outbound: 'direct' },
            { domain_suffix: ['.ir', '.shaparak.ir'], outbound: 'direct' },
          ]
        : [{ ip_is_private: true, outbound: 'direct' }],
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

export function buildLegacyIkev2EapProfile(input: LegacyServerInput): {
  androidApiTarget: string;
  clientConfig: Record<string, unknown>;
} {
  const primaryPort = input.port || 4500;
  const effIdentity = (input.serverIdentity || '').trim();
  const viaAether = input.viaAether ?? true;
  const autoCa = input.autoCa ?? true;

  return {
    androidApiTarget: 'هسته اختصاصی strongSwan Go (IKEv2 + ESP + Netstack)',
    clientConfig: {
      mode: 'ikev2',
      ramer_mode: 'ikev2',
      legacy_protocol: 'ikev2',
      auth_method: 'EAP-MSCHAPv2',
      ikev2_host: input.host.trim(),
      ikev2_port: primaryPort,
      ikev2_server_identity: effIdentity,
      ikev2_user: input.username.trim(),
      ikev2_via_aether: viaAether,
      ikev2_auto_ca: autoCa,
      aether_chain_enabled: viaAether,
      password_protected: true,
      mtu: viaAether ? 1140 : 1200,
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
    title: 'اجرای ایمن با VpnService استاندارد (فقط تلگرام در حالت DNS قطعی)',
    detail: guardrails.nonRootVpnService
      ? 'از API رسمی اندروید استفاده می‌شود و در تونل DNS فقط تلگرام از VPN عبور می‌کند.'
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

export function buildBlackoutDnsBundle(cfg: BlackoutDnsConfig): Record<string, unknown> {
  const cleanResolvers = cfg.resolvers.map((r) => r.trim()).filter(Boolean);
  return {
    ramer_profile: 'blackout-multipath-dns-quic-telegram-only',
    tunnel_domain: cfg.tunnelDomain.trim() || 't.example-relay.org',
    split_tunnel_scope: 'telegram-only',
    allowed_regimes: allowedRegimesForProtocol('dns'),
    multipath_scheduler: {
      strategy: 'adaptive-rtt-weighted',
      max_concurrent_resolvers: Math.min(cfg.maxConcurrentPaths, cleanResolvers.length || 1),
      qps_cap_per_resolver: Math.min(cfg.qpsPerResolver, cfg.guardrails.batterySafeQpsCap),
      resolvers: cleanResolvers.length > 0 ? cleanResolvers : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
    },
    transport: {
      outer: 'dns-over-quic-udp53',
      fallback_relay: cfg.fallbackTurnRelay.trim() || 'turn:stun.ramer-relay.org:3478',
      encryption: cfg.guardrails.enforceE2eEncryption ? 'noise-ik-chacha20poly1305' : 'none',
      anti_amplification: cfg.guardrails.antiAmplification,
    },
    device_safety: {
      android_vpn_service_non_root: cfg.guardrails.nonRootVpnService,
      telegram_only_allowed_apps: true,
      domestic_split_tunnel_ir: cfg.guardrails.domesticSplitTunnel,
      kill_switch: cfg.guardrails.killSwitch,
      dns_leak_guard: cfg.guardrails.dnsLeakProtection,
    },
  };
}
