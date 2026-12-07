import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardPaste,
  Copy,
  Link2,
  Plus,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type { DnsEngineType, SafetyGuardrails } from '../types/ramer';
import {
  buildBlackoutDnsBundle,
  DEFAULT_DOMESTIC_RESOLVERS,
  evaluateSafetyGuardrails,
  parseDnsConfigUri,
} from '../utils/protocolEngine';

interface BlackoutSafetyProps {
  guardrails: SafetyGuardrails;
  onChangeGuardrails: (next: SafetyGuardrails) => void;
}

const DNS_ENGINE_OPTIONS: Array<{
  id: 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh';
  label: string;
  subtitle: string;
}> = [
  { id: 'soar', label: 'Soar (Unbar · پیشنهادی)', subtitle: 'هسته ضدقطعی Unbar با پشتیبانی QUIC/KCP و کشف هوشمند ریزالور' },
  { id: 'vaydns', label: 'VayDNS (پروتکل SlipNet)', subtitle: 'مبتنی بر SlipNet با بسته‌بندی پایدار KCP/Noise و بازیابی سریع' },
  { id: 'dnstt', label: 'DNSTT کلاسیک', subtitle: 'سازگار با تمامی سرورهای dnstt و کلید عمومی Noise ۶۴ کاراکتری' },
  { id: 'saye', label: 'Noiz / SayeDNS', subtitle: 'مبهم‌سازی چندمقیاسه کوئری‌ها برای عبور از فایروال سخت‌گیر DNS' },
  { id: 'doh', label: 'DoH مستقیم (DNS-over-HTTPS)', subtitle: 'عبور مستقیم از بستر HTTPS در صورت باز بودن دسترسی به سرور DoH' },
];

const SAMPLE_UNBAR_URI =
  'unbar://?zone=t.ramer-dns.org&key=9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d&resolver=178.22.122.100,185.51.200.2&engine=soar#Unbar-IR';

const SAMPLE_SLIPNET_URI =
  'slipnet://' +
  btoa('1|vaydns|SlipNet-IR|s.ramer-dns.org|178.22.122.100,185.51.200.2|9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d') +
  '#SlipNet-IR';

function baseEngineOf(engine: DnsEngineType): 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh' {
  if (engine.startsWith('vaydns')) return 'vaydns';
  if (engine.startsWith('dnstt')) return 'dnstt';
  if (engine === 'saye') return 'saye';
  if (engine === 'doh') return 'doh';
  return 'soar';
}

function combineEngineWithSsh(
  base: 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh',
  sshEnabled: boolean
): DnsEngineType {
  if (!sshEnabled) return base;
  if (base === 'vaydns') return 'vaydns_ssh';
  if (base === 'dnstt') return 'dnstt_ssh';
  if (base === 'soar') return 'soar_ssh';
  return base;
}

export function BlackoutSafety({ guardrails, onChangeGuardrails }: BlackoutSafetyProps) {
  const [uriInput, setUriInput] = useState<string>('');
  const [uriError, setUriError] = useState<string | null>(null);
  const [uriStatus, setUriStatus] = useState<string | null>(null);

  const [baseEngine, setBaseEngine] = useState<'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh'>('soar');
  const [tunnelDomain, setTunnelDomain] = useState<string>('t.ramer-dns.org');
  const [pubKey, setPubKey] = useState<string>('');
  const [dohUrl, setDohUrl] = useState<string>('https://1.1.1.1/dns-query');
  const [tcpMode, setTcpMode] = useState<'auto' | 'tcp' | 'udp'>('auto');
  const [useBundledIr, setUseBundledIr] = useState<boolean>(true);

  const [sshEnabled, setSshEnabled] = useState<boolean>(false);
  const [sshHost, setSshHost] = useState<string>('127.0.0.1');
  const [sshPort, setSshPort] = useState<number>(22);
  const [sshUser, setSshUser] = useState<string>('');

  const [resolvers, setResolvers] = useState<string[]>(DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4));
  const [newResolver, setNewResolver] = useState<string>('');
  const [resolverError, setResolverError] = useState<string | null>(null);
  const [qpsPerResolver, setQpsPerResolver] = useState<number>(8);
  const [maxConcurrentPaths, setMaxConcurrentPaths] = useState<number>(4);
  const [fallbackTurnRelay, setFallbackTurnRelay] = useState<string>('turn:relay.ramer-net.org:3478');
  const [copied, setCopied] = useState<boolean>(false);

  const activeEngine = combineEngineWithSsh(baseEngine, sshEnabled);

  const audit = useMemo(
    () => evaluateSafetyGuardrails(guardrails, qpsPerResolver, resolvers.length),
    [guardrails, qpsPerResolver, resolvers.length]
  );

  const dnsBundleJson = useMemo(
    () =>
      JSON.stringify(
        buildBlackoutDnsBundle({
          engine: activeEngine,
          tunnelDomain,
          pubKey,
          dohUrl,
          tcpMode,
          useBundledIr,
          sshEnabled,
          sshHost,
          sshPort,
          sshUser,
          resolvers,
          qpsPerResolver,
          maxConcurrentPaths,
          fallbackTurnRelay,
          guardrails,
        }),
        null,
        2
      ),
    [
      activeEngine,
      tunnelDomain,
      pubKey,
      dohUrl,
      tcpMode,
      useBundledIr,
      sshEnabled,
      sshHost,
      sshPort,
      sshUser,
      resolvers,
      qpsPerResolver,
      maxConcurrentPaths,
      fallbackTurnRelay,
      guardrails,
    ]
  );

  const applyImportedUri = (rawText: string) => {
    setUriError(null);
    setUriStatus(null);
    const res = parseDnsConfigUri(rawText);
    if (!res.ok) {
      setUriError(res.error);
      return;
    }
    const p = res.profile;
    setBaseEngine(baseEngineOf(p.engine));
    setTunnelDomain(p.domain);
    setPubKey(p.pubKey);
    setDohUrl(p.dohUrl || 'https://1.1.1.1/dns-query');
    setTcpMode(p.tcpMode);
    setUseBundledIr(p.discoveryEnabled);
    setSshEnabled(p.sshEnabled);
    setSshHost(p.sshHost || '127.0.0.1');
    setSshPort(p.sshPort || 22);
    setSshUser(p.sshUser || '');
    if (p.resolvers.length > 0) {
      setResolvers(p.resolvers);
    }
    setUriStatus(
      `پروفایل «${p.name}» با هسته ${p.engine.toUpperCase()} (${p.resolvers.length} ریزالور) با موفقیت وارد شد.`
    );
  };

  const handlePasteUri = async () => {
    setUriError(null);
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (!text) {
        setUriError('کلیپ‌بورد خالی است.');
        return;
      }
      setUriInput(text);
      applyImportedUri(text);
    } catch {
      setUriError('دسترسی خودکار کلیپ‌بورد محدود است؛ لینک را داخل کادر بچسبانید.');
    }
  };

  const handleAddResolver = () => {
    const clean = newResolver.trim();
    const ipv4OrCidrRegex = /^(\d{1,3}\.){3}\d{1,3}(?::\d{1,5}|\/\d{1,2})?$/;
    if (!clean || !ipv4OrCidrRegex.test(clean)) {
      setResolverError('لطفاً یک IPv4 یا رنج CIDR معتبر وارد کنید (مثلاً 178.22.122.100 یا 185.51.200.0/24).');
      return;
    }
    if (resolvers.includes(clean)) {
      setResolverError('این ریزالور قبلاً در فهرست وجود دارد.');
      return;
    }
    setResolverError(null);
    setResolvers((prev) => [...prev, clean]);
    setNewResolver('');
  };

  const handleRemoveResolver = (ip: string) => {
    if (resolvers.length <= 1) return;
    setResolvers((prev) => prev.filter((item) => item !== ip));
  };

  const handleCopy = async () => {
    await navigator.clipboard.writeText(dnsBundleJson);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const updateGuardrail = <K extends keyof SafetyGuardrails>(key: K, val: SafetyGuardrails[K]) => {
    onChangeGuardrails({ ...guardrails, [key]: val });
  };

  return (
    <section aria-labelledby="blackout-heading" className="space-y-8">
      <div className="flex flex-col gap-3 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="blackout-heading" className="text-2xl font-bold text-slate-900">
            تونل کامل DNS ضدقطعی{' '}
            <span dir="ltr" className="inline-block">
              (Unbar / Soar + SlipNet / VayDNS / DNSTT)
            </span>
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            هنگام قطعی سراسری اینترنت و باز ماندن پورت ۵۳، کل ترافیک دستگاه با بایپس اپ‌های ایرانی از طریق هسته‌های ضدقطعی DNS عبور می‌کند. وضعیت شبکه در این پروتکل همیشه روی حالت مستقیم قفل است.
          </p>
        </div>
        <div className="flex flex-col items-start md:items-end gap-1.5 shrink-0">
          <div className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-1.5 text-xs font-semibold text-teal-900">
            حالت شبکه DNS: مستقیم (Direct)
          </div>
          <div className="text-xs text-slate-600 whitespace-nowrap">
            وضعیت ایمنی:{' '}
            <strong
              className={
                audit.riskLevel === 'safe'
                  ? 'text-emerald-700'
                  : audit.riskLevel === 'caution'
                    ? 'text-amber-700'
                    : 'text-red-700'
              }
            >
              {audit.riskLevel === 'safe' ? 'ایمن کامل' : audit.riskLevel === 'caution' ? 'نیاز به بررسی' : 'ناامن'}
            </strong>{' '}
            <span className="font-mono tabular-nums">({audit.passedCount}/{audit.totalChecks})</span>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        {/* Left: Importer + Engine + Resolvers + Safety Toggles */}
        <div className="lg:col-span-6 space-y-6">
          {/* Universal DNS URI Importer */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  ۱. ورود سریع لینک یا پروفایل DNS
                </h2>
                <p className="text-xs text-slate-500">
                  پشتیبانی از <span dir="ltr" className="font-mono">unbar://</span>،{' '}
                  <span dir="ltr" className="font-mono">slipnet://</span>،{' '}
                  <span dir="ltr" className="font-mono">dnstt://</span>،{' '}
                  <span dir="ltr" className="font-mono">vaydns://</span> و JSON
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setUriInput(SAMPLE_UNBAR_URI);
                    applyImportedUri(SAMPLE_UNBAR_URI);
                  }}
                  className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
                >
                  نمونه Unbar
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUriInput(SAMPLE_SLIPNET_URI);
                    applyImportedUri(SAMPLE_SLIPNET_URI);
                  }}
                  className="text-xs font-medium text-slate-700 hover:text-teal-700 hover:underline whitespace-nowrap"
                >
                  نمونه SlipNet
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="dns-uri-input" className="sr-only">
                لینک پروفایل DNS
              </label>
              <textarea
                id="dns-uri-input"
                dir="ltr"
                rows={2}
                value={uriInput}
                onChange={(e) => setUriInput(e.target.value)}
                placeholder="unbar://... یا slipnet://... یا dnstt://... یا JSON"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handlePasteUri}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
                <span>چسباندن</span>
              </button>
              <button
                type="button"
                onClick={() => applyImportedUri(uriInput)}
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-teal-700 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-800 transition-colors"
              >
                <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>وارد کردن پروفایل DNS</span>
              </button>
            </div>

            {uriError && (
              <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                {uriError}
              </div>
            )}
            {uriStatus && (
              <div role="status" className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-900">
                {uriStatus}
              </div>
            )}
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <h2 className="text-base font-semibold text-slate-900 border-b border-slate-100 pb-3">
              ۲. انتخاب هسته ضدقطعی و تنظیمات دامنه
            </h2>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="انتخاب هسته DNS">
              {DNS_ENGINE_OPTIONS.map((opt) => {
                const selected = baseEngine === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    onClick={() => setBaseEngine(opt.id)}
                    className={`rounded-lg border px-3 py-2.5 text-right transition-colors ${
                      selected
                        ? 'border-teal-700 bg-teal-50/60 text-teal-900'
                        : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300'
                    }`}
                  >
                    <span className="block text-xs font-semibold">{opt.label}</span>
                    <span className="mt-1 block text-[11px] leading-snug text-slate-500">{opt.subtitle}</span>
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="tunnel-domain" className="block text-xs font-medium text-slate-700 mb-1">
                  دامنه سرور Authoritative
                </label>
                <input
                  id="tunnel-domain"
                  type="text"
                  dir="ltr"
                  value={tunnelDomain}
                  onChange={(e) => setTunnelDomain(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="dns-pubkey" className="block text-xs font-medium text-slate-700 mb-1">
                  کلید عمومی (Noise PubKey)
                </label>
                <input
                  id="dns-pubkey"
                  type="text"
                  dir="ltr"
                  value={pubKey}
                  onChange={(e) => setPubKey(e.target.value)}
                  placeholder="هگز ۶۴ کاراکتری یا Base64"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>

            {baseEngine === 'doh' && (
              <div>
                <label htmlFor="dns-doh-url" className="block text-xs font-medium text-slate-700 mb-1">
                  آدرس سرور DoH
                </label>
                <input
                  id="dns-doh-url"
                  type="url"
                  dir="ltr"
                  value={dohUrl}
                  onChange={(e) => setDohUrl(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="turn-fallback" className="block text-xs font-medium text-slate-700 mb-1">
                  رله پشتیبان WebRTC TURN
                </label>
                <input
                  id="turn-fallback"
                  type="text"
                  dir="ltr"
                  value={fallbackTurnRelay}
                  onChange={(e) => setFallbackTurnRelay(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div className="flex flex-col justify-end gap-2">
                <label className="flex items-center gap-2 cursor-pointer text-xs text-slate-700">
                  <input
                    type="checkbox"
                    checked={tcpMode === 'tcp'}
                    onChange={(e) => setTcpMode(e.target.checked ? 'tcp' : 'auto')}
                    className="h-4 w-4 accent-teal-700 rounded"
                  />
                  <span>جایگزین خودکار TCP پورت ۵۳</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer text-xs text-slate-700">
                  <input
                    type="checkbox"
                    checked={useBundledIr}
                    onChange={(e) => setUseBundledIr(e.target.checked)}
                    className="h-4 w-4 accent-teal-700 rounded"
                  />
                  <span>اسکن خودکار ۲۳۰۰+ ریزالور داخلی ایران</span>
                </label>
              </div>
            </div>

            <div className="border-t border-slate-100 pt-3 space-y-3">
              <label className="flex items-center gap-2 cursor-pointer text-xs font-medium text-slate-800">
                <input
                  type="checkbox"
                  checked={sshEnabled}
                  onChange={(e) => setSshEnabled(e.target.checked)}
                  className="h-4 w-4 accent-teal-700 rounded"
                />
                <span>تونل SSH روی DNS (سربار رمزنگاری دوم مشابه SlipNet)</span>
              </label>

              {sshEnabled && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div>
                    <label htmlFor="dns-ssh-host" className="block text-[11px] font-medium text-slate-700 mb-1">
                      هاست SSH
                    </label>
                    <input
                      id="dns-ssh-host"
                      type="text"
                      dir="ltr"
                      value={sshHost}
                      onChange={(e) => setSshHost(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                    />
                  </div>
                  <div>
                    <label htmlFor="dns-ssh-port" className="block text-[11px] font-medium text-slate-700 mb-1">
                      پورت SSH
                    </label>
                    <input
                      id="dns-ssh-port"
                      type="number"
                      dir="ltr"
                      value={sshPort}
                      onChange={(e) => setSshPort(Number(e.target.value) || 22)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                    />
                  </div>
                  <div>
                    <label htmlFor="dns-ssh-user" className="block text-[11px] font-medium text-slate-700 mb-1">
                      نام کاربری SSH
                    </label>
                    <input
                      id="dns-ssh-user"
                      type="text"
                      dir="ltr"
                      value={sshUser}
                      onChange={(e) => setSshUser(e.target.value)}
                      placeholder="root / tunnel"
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                    />
                  </div>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 pt-2">
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <label htmlFor="qps-range" className="font-medium text-slate-700">
                    نرخ درخواست (QPS / ریزالور)
                  </label>
                  <span className="font-mono tabular-nums text-slate-900">{qpsPerResolver} QPS</span>
                </div>
                <input
                  id="qps-range"
                  type="range"
                  min={2}
                  max={20}
                  value={qpsPerResolver}
                  onChange={(e) => setQpsPerResolver(Number(e.target.value))}
                  className="w-full accent-teal-700"
                />
              </div>
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <label htmlFor="paths-range" className="font-medium text-slate-700">
                    تعداد مسیر موازی (Multipath)
                  </label>
                  <span className="font-mono tabular-nums text-slate-900">{maxConcurrentPaths} مسیر</span>
                </div>
                <input
                  id="paths-range"
                  type="range"
                  min={1}
                  max={8}
                  value={maxConcurrentPaths}
                  onChange={(e) => setMaxConcurrentPaths(Number(e.target.value))}
                  className="w-full accent-teal-700"
                />
              </div>
            </div>

            <div className="space-y-2 border-t border-slate-100 pt-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-700">ریزالورهای DNS فعال ({resolvers.length})</span>
                <span className="text-xs text-slate-500">مصرف باتری: {audit.batteryImpactLabel}</span>
              </div>

              <div className="flex gap-2">
                <input
                  type="text"
                  dir="ltr"
                  aria-label="افزودن IP یا CIDR ریزالور DNS"
                  value={newResolver}
                  onChange={(e) => setNewResolver(e.target.value)}
                  placeholder="مثلاً 178.22.122.100 یا 185.51.200.0/24"
                  className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handleAddResolver}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>افزودن</span>
                </button>
              </div>
              {resolverError && (
                <p role="alert" className="text-xs text-red-700">
                  {resolverError}
                </p>
              )}

              <ul className="divide-y divide-slate-100 border-t border-slate-100">
                {resolvers.map((ip) => (
                  <li key={ip} className="flex items-center justify-between py-2 text-xs">
                    <span dir="ltr" className="font-mono tabular-nums text-slate-800">
                      {ip.includes('/') || ip.includes(':') ? ip : `${ip}:53`}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleRemoveResolver(ip)}
                      disabled={resolvers.length <= 1}
                      aria-label={`حذف ریزالور ${ip}`}
                      className="text-slate-400 hover:text-red-600 disabled:opacity-30 p-1"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
            <h2 className="text-base font-semibold text-slate-900 border-b border-slate-100 pb-3">
              ۳. محافظت‌های ایمنی گوشی و طرف مقابل
            </h2>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.enforceE2eEncryption}
                onChange={(e) => updateGuardrail('enforceE2eEncryption', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">رمزنگاری اجباری سرتاسری (Noise-IK):</strong> جلوگیری کامل از شنود ترافیک در ریزالورها یا رله‌های واسط.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.domesticSplitTunnel}
                onChange={(e) => updateGuardrail('domesticSplitTunnel', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">استثنای اپ‌های بانکی و داخلی (.ir):</strong> ترافیک داخلی مستقیم می‌ماند و کند نمی‌شود.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.antiAmplification}
                onChange={(e) => updateGuardrail('antiAmplification', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">قفل ضدتکثیر (Anti-Amplification):</strong> جلوگیری از مصرف غیرمتعارف پهنای باند سرور طرف مقابل.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.killSwitch && guardrails.dnsLeakProtection}
                onChange={(e) =>
                  onChangeGuardrails({
                    ...guardrails,
                    killSwitch: e.target.checked,
                    dnsLeakProtection: e.target.checked,
                  })
                }
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">Kill Switch و مسدودسازی نشت DNS:</strong> قطع فوری مسیر ناامن در زمان ناپایداری تونل (پیش‌فرض خاموش).
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(guardrails.adBlocker)}
                onChange={(e) => updateGuardrail('adBlocker', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">مسدودکننده تبلیغات و ردیاب‌ها (AdBlocker):</strong> مسدودسازی دامنه‌های تبلیغاتی و ردیاب در سطح مسیریابی بدون نیاز به فایل خارجی (پیش‌فرض خاموش).
              </span>
            </label>
          </div>
        </div>

        {/* Right: Safety Audit Results & Exportable Profile */}
        <div className="lg:col-span-6 space-y-6">
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">گزارش ممیزی امنیتی و سلامت دستگاه</h2>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {audit.passedCount} از {audit.totalChecks} مورد تایید
              </span>
            </div>

            <ul className="divide-y divide-slate-100">
              {audit.checks.map((chk) => (
                <li key={chk.id} className="flex items-start gap-3 py-3">
                  {chk.status === 'pass' ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
                  ) : chk.status === 'warn' ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-600" aria-hidden="true" />
                  )}
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-900">{chk.title}</span>
                      <span className="text-xs text-slate-400">·</span>
                      <span
                        className={`text-xs font-medium ${
                          chk.status === 'pass'
                            ? 'text-emerald-700'
                            : chk.status === 'warn'
                              ? 'text-amber-700'
                              : 'text-red-700'
                        }`}
                      >
                        {chk.status === 'pass' ? 'تایید' : chk.status === 'warn' ? 'هشدار' : 'خطر'}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-slate-600">{chk.detail}</p>
                  </div>
                </li>
              ))}
            </ul>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">پروفایل آماده حالت قطعی (Blackout JSON)</h2>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                <span>{copied ? 'کپی شد' : 'کپی پروفایل'}</span>
              </button>
            </div>
            <pre
              dir="ltr"
              className="max-h-96 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
            >
              <code>{dnsBundleJson}</code>
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}
