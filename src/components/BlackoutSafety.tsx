import { useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ClipboardPaste,
  Copy,
  FileUp,
  KeyRound,
  Link2,
  Plus,
  QrCode,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  DnsEngineType,
  DnsRecordType,
  DnsTransportType,
  ProxyModeSettings,
  SafetyGuardrails,
} from '../types/ramer';
import {
  buildBlackoutDnsBundle,
  buildDnsShareUri,
  DEFAULT_DOMESTIC_RESOLVERS,
  DEFAULT_PROXY_SETTINGS,
  detectDnsEncryptedScheme,
  DNS_RECORD_TYPES,
  evaluateSafetyGuardrails,
  EXTENDED_OFFLINE_RESOLVERS,
  parseDnsConfigUriAsync,
} from '../utils/protocolEngine';
import { QrShareModal } from './QrShareModal';
import { QrScannerModal } from './QrScannerModal';

interface BlackoutSafetyProps {
  guardrails: SafetyGuardrails;
  onChangeGuardrails: (next: SafetyGuardrails) => void;
  proxySettings?: ProxyModeSettings;
}

const DNS_ENGINE_OPTIONS: Array<{
  id: 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh';
  label: string;
  subtitle: string;
}> = [
  { id: 'soar', label: 'Soar (Unbar · پیشنهادی)', subtitle: 'هسته ضدقطعی Unbar با پشتیبانی QUIC/KCP و کشف هوشمند ریزالور' },
  { id: 'vaydns', label: 'VayDNS (پروتکل SlipNet)', subtitle: 'مبتنی بر SlipNet با بسته‌بندی پایدار KCP/Noise و همه رکوردهای DNS' },
  { id: 'dnstt', label: 'DNSTT کلاسیک / Slipstream', subtitle: 'سازگار با تمامی سرورهای dnstt و کلید عمومی Noise ۶۴ کاراکتری' },
  { id: 'saye', label: 'Noiz / SayeDNS', subtitle: 'مبهم‌سازی چندمقیاسه کوئری‌ها برای عبور از فایروال سخت‌گیر DNS' },
  { id: 'doh', label: 'DoH مستقیم (DNS-over-HTTPS)', subtitle: 'عبور مستقیم از بستر HTTPS در صورت باز بودن دسترسی به سرور DoH' },
];

const SAMPLE_UNBAR_URI =
  'unbar://?zone=t.ramer-dns.org&key=9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d&resolver=178.22.122.100,185.51.200.2&engine=soar&rr=TXT#Unbar-IR';

const SAMPLE_SLIPNET_URI =
  'slipnet://' +
  btoa('1|vaydns|SlipNet-IR|s.ramer-dns.org|178.22.122.100,185.51.200.2|9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d') +
  '#SlipNet-IR';

function baseEngineOf(engine: DnsEngineType): 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh' {
  if (engine.startsWith('vaydns')) return 'vaydns';
  if (engine.startsWith('dnstt')) return 'dnstt';
  if (engine === 'saye' || engine.startsWith('sayedns') || engine.startsWith('noizdns')) return 'saye';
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
  if (base === 'saye') return 'sayedns_ssh';
  if (base === 'soar') return 'soar_ssh';
  return base;
}

export function BlackoutSafety({
  guardrails,
  onChangeGuardrails,
  proxySettings = DEFAULT_PROXY_SETTINGS,
}: BlackoutSafetyProps) {
  const dnsFileInputRef = useRef<HTMLInputElement | null>(null);
  const [uriInput, setUriInput] = useState<string>('');
  const [uriError, setUriError] = useState<string | null>(null);
  const [uriStatus, setUriStatus] = useState<string | null>(null);
  const [showQrScanner, setShowQrScanner] = useState<boolean>(false);
  const [shareDnsModal, setShareDnsModal] = useState<{ title: string; value: string } | null>(null);

  // Encrypted SlipNet link prompt state
  const [pendingEncryptedRaw, setPendingEncryptedRaw] = useState<string | null>(null);
  const [pendingSecretKind, setPendingSecretKind] = useState<'hex' | 'password' | null>(null);
  const [encryptedSecretInput, setEncryptedSecretInput] = useState<string>('');
  const [isDecrypting, setIsDecrypting] = useState<boolean>(false);

  const [baseEngine, setBaseEngine] = useState<'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh'>('soar');
  const [tunnelDomain, setTunnelDomain] = useState<string>('t.ramer-dns.org');
  const [pubKey, setPubKey] = useState<string>('');
  const [dohUrl, setDohUrl] = useState<string>('https://1.1.1.1/dns-query');
  const [transport, setTransport] = useState<DnsTransportType>('udp');
  const [recordType, setRecordType] = useState<DnsRecordType>('');
  const [tcpMode, setTcpMode] = useState<'auto' | 'on' | 'only' | 'off' | 'tcp' | 'udp'>('auto');
  const [useBundledIr, setUseBundledIr] = useState<boolean>(true);
  const [discoveryCountry, setDiscoveryCountry] = useState<string>('IR');
  const [discoveryList, setDiscoveryList] = useState<'soar' | 'app' | 'custom'>('soar');
  const [resolverMode, setResolverMode] = useState<'roundrobin' | 'fanout'>('roundrobin');

  // Wire & protocol tuning (SlipNet / VayDNS / Unbar)
  const [showAdvancedWire, setShowAdvancedWire] = useState<boolean>(false);
  const [dnsPayloadSize, setDnsPayloadSize] = useState<number>(0);
  const [maxQnameLen, setMaxQnameLen] = useState<number>(0);
  const [maxNumLabels, setMaxNumLabels] = useState<number>(0);
  const [clientIdSize, setClientIdSize] = useState<number>(0);
  const [rps, setRps] = useState<number>(0);
  const [idleTimeout, setIdleTimeout] = useState<number>(0);
  const [keepalive, setKeepalive] = useState<number>(0);
  const [udpTimeout, setUdpTimeout] = useState<number>(0);
  const [maxAnswer, setMaxAnswer] = useState<number>(0);
  const [safeQname, setSafeQname] = useState<number>(0);

  const [sshEnabled, setSshEnabled] = useState<boolean>(false);
  const [sshHost, setSshHost] = useState<string>('127.0.0.1');
  const [sshPort, setSshPort] = useState<number>(22);
  const [sshUser, setSshUser] = useState<string>('');
  const [sshPass, setSshPass] = useState<string>('');
  const [sshAuthType, setSshAuthType] = useState<'password' | 'key'>('password');
  const [sshPrivKey, setSshPrivKey] = useState<string>('');
  const [sshPassphrase, setSshPassphrase] = useState<string>('');

  const [resolvers, setResolvers] = useState<string[]>(DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4));
  const [newResolver, setNewResolver] = useState<string>('');
  const [resolverError, setResolverError] = useState<string | null>(null);
  const [resolverPings, setResolverPings] = useState<Record<string, { loading?: boolean; label: string; ok?: boolean }>>({});
  const [configPingState, setConfigPingState] = useState<{ loading: boolean; ok?: boolean; label: string; detail?: string } | null>(null);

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
        buildBlackoutDnsBundle(
          {
            engine: activeEngine,
            tunnelDomain,
            pubKey,
            dohUrl,
            transport,
            recordType,
            tcpMode,
            useBundledIr,
            discoveryCountry,
            discoveryList,
            resolverMode,
            dnsPayloadSize,
            maxQnameLen,
            maxNumLabels,
            clientIdSize,
            rps,
            idleTimeout,
            keepalive,
            udpTimeout,
            maxAnswer,
            safeQname,
            sshEnabled,
            sshHost,
            sshPort,
            sshUser,
            sshPass,
            sshAuthType,
            sshPrivKey,
            sshPassphrase,
            resolvers,
            qpsPerResolver,
            maxConcurrentPaths,
            fallbackTurnRelay,
            guardrails,
          },
          proxySettings
        ),
        null,
        2
      ),
    [
      activeEngine,
      tunnelDomain,
      pubKey,
      dohUrl,
      transport,
      recordType,
      tcpMode,
      useBundledIr,
      discoveryCountry,
      discoveryList,
      resolverMode,
      dnsPayloadSize,
      maxQnameLen,
      maxNumLabels,
      clientIdSize,
      rps,
      idleTimeout,
      keepalive,
      udpTimeout,
      maxAnswer,
      safeQname,
      sshEnabled,
      sshHost,
      sshPort,
      sshUser,
      sshPass,
      sshAuthType,
      sshPrivKey,
      sshPassphrase,
      resolvers,
      qpsPerResolver,
      maxConcurrentPaths,
      fallbackTurnRelay,
      guardrails,
      proxySettings,
    ]
  );

  const applyImportedUri = async (rawText: string, secret?: string) => {
    setUriError(null);
    setUriStatus(null);
    const encKind = detectDnsEncryptedScheme(rawText);
    if (encKind && !secret) {
      setPendingEncryptedRaw(rawText);
      setPendingSecretKind(encKind);
      setEncryptedSecretInput('');
      return;
    }

    setIsDecrypting(Boolean(encKind));
    try {
      const res = await parseDnsConfigUriAsync(rawText, secret);
      if (!res.ok) {
        if ('needsSecret' in res && res.needsSecret && !pendingEncryptedRaw) {
          setPendingEncryptedRaw(rawText);
          setPendingSecretKind(res.needsSecret);
        }
        setUriError(res.error);
        return;
      }
      setPendingEncryptedRaw(null);
      setPendingSecretKind(null);
      setEncryptedSecretInput('');

      const p = res.profile;
      setBaseEngine(baseEngineOf(p.engine));
      setTunnelDomain(p.domain || 't.ramer-dns.org');
      setPubKey(p.pubKey || '');
      setDohUrl(p.dohUrl || 'https://1.1.1.1/dns-query');
      setTransport(p.transport || (p.engine === 'doh' ? 'doh' : 'udp'));
      setRecordType(p.recordType || '');
      setTcpMode(p.tcpMode || 'auto');
      setUseBundledIr(p.discoveryEnabled);
      setDiscoveryCountry(p.discoveryCountry || 'IR');
      setDiscoveryList(p.discoveryList || 'soar');
      setResolverMode(p.resolverMode || 'roundrobin');

      setDnsPayloadSize(p.dnsPayloadSize || 0);
      setMaxQnameLen(p.maxQnameLen || 0);
      setMaxNumLabels(p.maxNumLabels || 0);
      setClientIdSize(p.clientIdSize || 0);
      setRps(p.rps || 0);
      setIdleTimeout(p.idleTimeout || 0);
      setKeepalive(p.keepalive || 0);
      setUdpTimeout(p.udpTimeout || 0);
      setMaxAnswer(p.maxAnswer || 0);
      setSafeQname(p.safeQname || 0);

      setSshEnabled(p.sshEnabled);
      setSshHost(p.sshHost || '127.0.0.1');
      setSshPort(p.sshPort || 22);
      setSshUser(p.sshUser || '');
      setSshPass(p.sshPass || '');
      setSshAuthType(p.sshAuthType || 'password');
      setSshPrivKey(p.sshPrivKey || '');
      setSshPassphrase(p.sshPassphrase || '');

      if (p.resolvers.length > 0) {
        setResolvers(p.resolvers);
      }
      setUriStatus(
        `پروفایل «${p.name}» با هسته ${p.engine.toUpperCase()} (${p.recordType || 'Auto'} · ${p.resolvers.length} ریزالور) با موفقیت وارد شد.`
      );
    } finally {
      setIsDecrypting(false);
    }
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
      void applyImportedUri(text);
    } catch {
      setUriError('دسترسی خودکار کلیپ‌بورد محدود است؛ لینک را داخل کادر بچسبانید.');
    }
  };

  const handleImportDnsFile = async (file?: File | null) => {
    if (!file) return;
    setUriError(null);
    try {
      const text = (await file.text()).trim();
      if (!text) {
        setUriError('فایل انتخاب‌شده خالی است.');
        return;
      }
      setUriInput(text);
      void applyImportedUri(text);
    } catch {
      setUriError('خواندن فایل پروفایل DNS ناموفق بود.');
    }
  };

  const handleOpenShareDnsModal = () => {
    const shareUri = buildDnsShareUri({
      name: tunnelDomain.trim() || 'RAM-DNS',
      engine: activeEngine,
      domain: tunnelDomain.trim() || 't.ramer-dns.org',
      pubKey: pubKey.trim(),
      dohUrl: dohUrl.trim(),
      transport,
      recordType,
      resolvers,
      tcpMode,
      discoveryEnabled: useBundledIr,
      dnsttCompat: baseEngine === 'dnstt' || baseEngine === 'saye',
      sshEnabled,
      sshHost,
      sshPort,
      sshUser,
      sshPass,
    });
    setShareDnsModal({
      title: `اشتراک‌گذاری پروفایل DNS (${tunnelDomain.trim() || 'RAM-DNS'})`,
      value: shareUri,
    });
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

  const handleAddExtendedResolvers = () => {
    setResolverError(null);
    setResolvers((prev) => {
      const merged = Array.from(new Set([...prev, ...EXTENDED_OFFLINE_RESOLVERS.map((r) => r.ip)]));
      return merged;
    });
    setUriStatus(`${EXTENDED_OFFLINE_RESOLVERS.length} ریزالور آفلاین پیشنهادی به فهرست اضافه شد.`);
  };

  const handleRemoveResolver = (ip: string) => {
    if (resolvers.length <= 1) return;
    setResolvers((prev) => prev.filter((item) => item !== ip));
  };

  const handlePingResolver = async (ip: string) => {
    setResolverPings((prev) => ({
      ...prev,
      [ip]: { loading: true, label: 'در حال پینگ...' },
    }));
    try {
      const res = await fetch('/api/dns/ping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          resolver: ip,
          domain: tunnelDomain || 'google.com',
          recordType: recordType || 'TXT',
          transport: baseEngine === 'doh' ? 'doh' : transport,
          dohUrl,
        }),
      });
      const data = (await res.json()) as { ok?: boolean; delayMs?: number; error?: string };
      if (data.ok && typeof data.delayMs === 'number' && data.delayMs > 0) {
        setResolverPings((prev) => ({
          ...prev,
          [ip]: { ok: true, label: `${data.delayMs} ms` },
        }));
      } else {
        setResolverPings((prev) => ({
          ...prev,
          [ip]: { ok: false, label: data.error || 'خطا' },
        }));
      }
    } catch {
      setResolverPings((prev) => ({
        ...prev,
        [ip]: { ok: false, label: 'ناموفق' },
      }));
    }
  };

  const handlePingDnsConfig = async () => {
    const cleanTarget =
      baseEngine === 'doh' || transport === 'doh'
        ? dohUrl
        : resolvers[0] || DEFAULT_DOMESTIC_RESOLVERS[0];
    setConfigPingState({ loading: true, label: 'در حال تست پینگ و کوئری DNS...' });
    try {
      const res = await fetch('/api/dns/ping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          resolver: cleanTarget,
          domain: tunnelDomain || 'google.com',
          recordType: recordType || 'TXT',
          transport: baseEngine === 'doh' ? 'doh' : transport,
          dohUrl,
        }),
      });
      const data = (await res.json()) as { ok?: boolean; delayMs?: number; rcode?: number; error?: string };
      if (data.ok && typeof data.delayMs === 'number' && data.delayMs > 0) {
        setConfigPingState({
          loading: false,
          ok: true,
          label: 'متصل',
          detail: `${data.delayMs} ms · RCODE=${data.rcode ?? 0} · ${recordType || 'TXT'}`,
        });
      } else {
        setConfigPingState({
          loading: false,
          ok: false,
          label: `پاسخ دریافت نشد: ${data.error || 'تایم‌اوت'}`,
        });
      }
    } catch {
      setConfigPingState({ loading: false, ok: false, label: 'خطا در ارتباط با سرور تست پینگ' });
    }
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
            هنگام قطعی سراسری اینترنت و باز ماندن پورت ۵۳، کل ترافیک دستگاه با پشتیبانی ۶۰٬۰۰۰+ ریزالور آفلاین، تمامی رکوردهای DNS و لینک‌های رمزگذاری‌شده از هسته‌های ضدقطعی عبور می‌کند. حالت شبکه در این پروتکل همیشه مستقیم است.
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
                  <span dir="ltr" className="font-mono">slipnet-enc://</span>،{' '}
                  <span dir="ltr" className="font-mono">slipnet-bundle-enc://</span>،{' '}
                  <span dir="ltr" className="font-mono">vaydns://</span>،{' '}
                  <span dir="ltr" className="font-mono">dnstt://</span> و JSON
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setUriInput(SAMPLE_UNBAR_URI);
                    void applyImportedUri(SAMPLE_UNBAR_URI);
                  }}
                  className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
                >
                  نمونه Unbar
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUriInput(SAMPLE_SLIPNET_URI);
                    void applyImportedUri(SAMPLE_SLIPNET_URI);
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
                placeholder="unbar://... یا slipnet://... یا slipnet-enc://... یا slipnet-bundle-enc://..."
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            {pendingEncryptedRaw && pendingSecretKind && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-950">
                  <KeyRound className="h-3.5 w-3.5 text-amber-700" aria-hidden="true" />
                  <span>
                    {pendingSecretKind === 'hex'
                      ? 'کلید ۶۴ کاراکتری Hex ناشر برای رمزگشایی slipnet-enc://'
                      : 'رمز عبور بسته برای رمزگشایی slipnet-bundle-enc://'}
                  </span>
                </div>
                <div className="flex gap-2">
                  <input
                    type={pendingSecretKind === 'password' ? 'password' : 'text'}
                    dir="ltr"
                    value={encryptedSecretInput}
                    onChange={(e) => setEncryptedSecretInput(e.target.value)}
                    placeholder={pendingSecretKind === 'hex' ? '64 hex chars (AES-256-GCM key)' : 'Password'}
                    className="flex-1 rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={isDecrypting}
                    onClick={() => void applyImportedUri(pendingEncryptedRaw, encryptedSecretInput)}
                    className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-800 disabled:opacity-50 whitespace-nowrap"
                  >
                    {isDecrypting ? 'در حال رمزگشایی...' : 'باز کردن'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingEncryptedRaw(null);
                      setPendingSecretKind(null);
                      setEncryptedSecretInput('');
                    }}
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700 hover:bg-slate-50"
                  >
                    لغو
                  </button>
                </div>
              </div>
            )}

            <input
              ref={dnsFileInputRef}
              type="file"
              accept=".txt,.json,.conf,.sub,*/*"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = '';
                void handleImportDnsFile(f);
              }}
            />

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
                onClick={() => dnsFileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                <span>وارد کردن فایل</span>
              </button>
              <button
                type="button"
                onClick={() => setShowQrScanner(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                <span>اسکن QR</span>
              </button>
              <button
                type="button"
                onClick={() => void applyImportedUri(uriInput)}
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
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">
                ۲. انتخاب هسته ضدقطعی، رکورد DNS و تنظیمات دامنه
              </h2>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleOpenShareDnsModal}
                  aria-label="اشتراک‌گذاری QR و لینک پروفایل DNS"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>اشتراک QR / لینک</span>
                </button>
                <button
                  type="button"
                  data-testid="ping-dns-config-btn"
                  onClick={() => void handlePingDnsConfig()}
                  disabled={configPingState?.loading}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-teal-700 bg-teal-50 px-3 py-1.5 text-xs font-semibold text-teal-900 hover:bg-teal-100 disabled:opacity-60"
                >
                  <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>تست پینگ کانفیگ DNS</span>
                </button>
              </div>
            </div>

            {configPingState && (
              <div
                role="status"
                className={`rounded-lg border px-3 py-2 text-xs font-medium ${
                  configPingState.loading
                    ? 'border-slate-200 bg-slate-50 text-slate-700'
                    : configPingState.ok
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                      : 'border-red-200 bg-red-50 text-red-800'
                }`}
              >
                {configPingState.label}
                {configPingState.detail && (
                  <>
                    {' '}
                    <span dir="ltr" className="inline-block font-mono">
                      ({configPingState.detail})
                    </span>
                  </>
                )}
              </div>
            )}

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

            {/* Record Type, Transport, TCP Fallback */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor="dns-record-type" className="block text-xs font-medium text-slate-700 mb-1">
                  نوع رکورد DNS
                </label>
                <select
                  id="dns-record-type"
                  dir="ltr"
                  value={recordType}
                  onChange={(e) => setRecordType(e.target.value as DnsRecordType)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                >
                  <option value="">Auto (TXT default)</option>
                  {DNS_RECORD_TYPES.map((rr) => (
                    <option key={rr} value={rr}>
                      {rr}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="dns-transport-type" className="block text-xs font-medium text-slate-700 mb-1">
                  بستر انتقال (Transport)
                </label>
                <select
                  id="dns-transport-type"
                  dir="ltr"
                  value={transport}
                  onChange={(e) => setTransport(e.target.value as DnsTransportType)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                >
                  <option value="udp">UDP (Port 53)</option>
                  <option value="dot">DoT (TLS 853)</option>
                  <option value="doh">DoH (HTTPS 443)</option>
                </select>
              </div>
              <div>
                <label htmlFor="dns-tcp-mode" className="block text-xs font-medium text-slate-700 mb-1">
                  حالت جایگزین TCP
                </label>
                <select
                  id="dns-tcp-mode"
                  dir="ltr"
                  value={tcpMode}
                  onChange={(e) =>
                    setTcpMode(e.target.value as 'auto' | 'on' | 'only' | 'off' | 'tcp' | 'udp')
                  }
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                >
                  <option value="auto">Auto</option>
                  <option value="on">TCP Fallback On</option>
                  <option value="only">TCP Only</option>
                  <option value="off">UDP Only (Off)</option>
                </select>
              </div>
            </div>

            {(baseEngine === 'doh' || transport === 'doh') && (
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

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor="dns-country" className="block text-xs font-medium text-slate-700 mb-1">
                  کشور کشف ریزالور (Soar)
                </label>
                <select
                  id="dns-country"
                  dir="ltr"
                  value={discoveryCountry}
                  onChange={(e) => setDiscoveryCountry(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900"
                >
                  <option value="IR">IR (ایران)</option>
                  <option value="RU">RU</option>
                  <option value="CN">CN</option>
                  <option value="GLOBAL">GLOBAL</option>
                </select>
              </div>
              <div>
                <label htmlFor="dns-discovery-list" className="block text-xs font-medium text-slate-700 mb-1">
                  منبع استخر آفلاین
                </label>
                <select
                  id="dns-discovery-list"
                  dir="ltr"
                  value={discoveryList}
                  onChange={(e) => setDiscoveryList(e.target.value as 'soar' | 'app' | 'custom')}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900"
                >
                  <option value="soar">Soar 60K+ Offline Pool</option>
                  <option value="app">App Domestic IR</option>
                  <option value="custom">Custom List</option>
                </select>
              </div>
              <div>
                <label htmlFor="dns-resolver-mode" className="block text-xs font-medium text-slate-700 mb-1">
                  حالت ارسال ریزالورها
                </label>
                <select
                  id="dns-resolver-mode"
                  dir="ltr"
                  value={resolverMode}
                  onChange={(e) => setResolverMode(e.target.value as 'roundrobin' | 'fanout')}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900"
                >
                  <option value="roundrobin">Round-Robin</option>
                  <option value="fanout">Fanout (Multipath)</option>
                </select>
              </div>
            </div>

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
                    checked={useBundledIr}
                    onChange={(e) => setUseBundledIr(e.target.checked)}
                    className="h-4 w-4 accent-teal-700 rounded"
                  />
                  <span>اسکن خودکار ۶۰٬۰۰۰+ ریزالور آفلاین داخلی/بین‌المللی</span>
                </label>
              </div>
            </div>

            {/* Collapsible Wire & Timing Parameters (SlipNet / Unbar) */}
            <div className="border-t border-slate-100 pt-3 space-y-3">
              <button
                type="button"
                onClick={() => setShowAdvancedWire((prev) => !prev)}
                className="flex w-full items-center justify-between text-xs font-semibold text-slate-800 hover:text-teal-800"
              >
                <span>تنظیمات پیشرفته بسته‌ها و تایم‌اوت SlipNet / Unbar</span>
                <ChevronDown
                  className={`h-4 w-4 transition-transform ${showAdvancedWire ? 'rotate-180' : ''}`}
                  aria-hidden="true"
                />
              </button>

              {showAdvancedWire && (
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5 rounded-lg border border-slate-200 bg-slate-50 p-3">
                  {[
                    { id: 'wire-payload', label: 'Payload Size', val: dnsPayloadSize, set: setDnsPayloadSize },
                    { id: 'wire-qname', label: 'Max QName', val: maxQnameLen, set: setMaxQnameLen },
                    { id: 'wire-labels', label: 'Max Labels', val: maxNumLabels, set: setMaxNumLabels },
                    { id: 'wire-cid', label: 'ClientID Size', val: clientIdSize, set: setClientIdSize },
                    { id: 'wire-rps', label: 'RPS Limit', val: rps, set: setRps },
                    { id: 'wire-idle', label: 'Idle (s)', val: idleTimeout, set: setIdleTimeout },
                    { id: 'wire-keepalive', label: 'Keepalive (s)', val: keepalive, set: setKeepalive },
                    { id: 'wire-udpto', label: 'UDP Timeout (ms)', val: udpTimeout, set: setUdpTimeout },
                    { id: 'wire-maxans', label: 'Max Answer', val: maxAnswer, set: setMaxAnswer },
                    { id: 'wire-safeq', label: 'Safe QName', val: safeQname, set: setSafeQname },
                  ].map((f) => (
                    <div key={f.id}>
                      <label htmlFor={f.id} className="block text-[10px] font-mono text-slate-600 mb-1">
                        {f.label}
                      </label>
                      <input
                        id={f.id}
                        type="number"
                        dir="ltr"
                        min={0}
                        value={f.val}
                        onChange={(e) => f.set(Math.max(0, Number(e.target.value) || 0))}
                        className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs font-mono text-slate-900"
                      />
                    </div>
                  ))}
                </div>
              )}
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
                <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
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
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div>
                      <label htmlFor="dns-ssh-auth" className="block text-[11px] font-medium text-slate-700 mb-1">
                        نوع احراز هویت SSH
                      </label>
                      <select
                        id="dns-ssh-auth"
                        dir="ltr"
                        value={sshAuthType}
                        onChange={(e) => setSshAuthType(e.target.value === 'key' ? 'key' : 'password')}
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                      >
                        <option value="password">Password</option>
                        <option value="key">Private Key (PEM)</option>
                      </select>
                    </div>
                    {sshAuthType === 'password' ? (
                      <div>
                        <label htmlFor="dns-ssh-pass" className="block text-[11px] font-medium text-slate-700 mb-1">
                          رمز عبور SSH
                        </label>
                        <input
                          id="dns-ssh-pass"
                          type="password"
                          dir="ltr"
                          value={sshPass}
                          onChange={(e) => setSshPass(e.target.value)}
                          className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                        />
                      </div>
                    ) : (
                      <div>
                        <label htmlFor="dns-ssh-passphrase" className="block text-[11px] font-medium text-slate-700 mb-1">
                          گذرواژه کلید (Passphrase)
                        </label>
                        <input
                          id="dns-ssh-passphrase"
                          type="password"
                          dir="ltr"
                          value={sshPassphrase}
                          onChange={(e) => setSshPassphrase(e.target.value)}
                          className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                        />
                      </div>
                    )}
                  </div>
                  {sshAuthType === 'key' && (
                    <div>
                      <label htmlFor="dns-ssh-privkey" className="block text-[11px] font-medium text-slate-700 mb-1">
                        کلید خصوصی SSH (Private Key)
                      </label>
                      <textarea
                        id="dns-ssh-privkey"
                        dir="ltr"
                        rows={2}
                        value={sshPrivKey}
                        onChange={(e) => setSshPrivKey(e.target.value)}
                        placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                        className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-mono text-slate-900"
                      />
                    </div>
                  )}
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
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-700">ریزالورهای DNS فعال ({resolvers.length})</span>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={handleAddExtendedResolvers}
                    className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
                  >
                    + افزودن ریزالورهای آفلاین پیشنهادی
                  </button>
                  <span className="text-xs text-slate-500">مصرف باتری: {audit.batteryImpactLabel}</span>
                </div>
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

              <ul className="max-h-72 overflow-y-auto divide-y divide-slate-100 border-t border-slate-100">
                {resolvers.map((ip) => {
                  const pingInfo = resolverPings[ip];
                  return (
                    <li key={ip} className="flex items-center justify-between gap-2 py-2 text-xs">
                      <span dir="ltr" className="font-mono tabular-nums text-slate-800 truncate">
                        {ip.includes('/') || ip.includes(':') ? ip : `${ip}:53`}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handlePingResolver(ip)}
                          disabled={pingInfo?.loading}
                          className={`rounded border px-2 py-1 text-[11px] font-semibold transition-colors ${
                            pingInfo?.ok
                              ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                              : pingInfo && pingInfo.ok === false
                                ? 'border-red-200 bg-red-50 text-red-700'
                                : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
                          }`}
                        >
                          {pingInfo ? pingInfo.label : 'تست پینگ'}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleRemoveResolver(ip)}
                          disabled={resolvers.length <= 1}
                          aria-label={`حذف ریزالور ${ip}`}
                          className="text-slate-400 hover:text-red-600 disabled:opacity-30 p-1"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </li>
                  );
                })}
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
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">پروفایل آماده حالت قطعی (Blackout JSON)</h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleOpenShareDnsModal}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>لینک و QR</span>
                </button>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                  <span>{copied ? 'کپی شد' : 'کپی پروفایل'}</span>
                </button>
              </div>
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

      <QrScannerModal
        open={showQrScanner}
        title="اسکن QR پروفایل DNS"
        onDecoded={(decoded) => {
          setUriInput(decoded);
          void applyImportedUri(decoded);
        }}
        onClose={() => setShowQrScanner(false)}
      />

      <QrShareModal
        open={Boolean(shareDnsModal)}
        title={shareDnsModal?.title || ''}
        subtitle="می‌توانید این لینک را کپی کنید یا با اسکن QR به دستگاه دیگر منتقل نمایید."
        value={shareDnsModal?.value || ''}
        onClose={() => setShareDnsModal(null)}
      />
    </section>
  );
}
