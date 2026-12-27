import { useMemo, useState } from 'react';
import { Check, Copy, Download, KeyRound, ShieldCheck } from 'lucide-react';
import { ConfigMoreMenu } from './ConfigMoreMenu';
import type {
  AetherH3Opener,
  AetherNat64Country,
  AetherProto,
  AetherTransport,
  ProxyModeSettings,
  ThreatRegime,
  WarpAccountCredentials,
  WarpProfileRequest,
  WarpScanIpMode,
} from '../types/ramer';
import {
  allowedRegimesForProtocol,
  buildWarpMasqueConfig,
  CLEAN_WARP_ENDPOINTS,
  CORE_MASQUE_WHITELIST_SNIS,
  DEFAULT_PROXY_SETTINGS,
  MASQUE_WHITELIST_SNIS,
  normalizeRegimeForProtocol,
  REGIME_PROFILES,
} from '../utils/protocolEngine';

interface WarpStudioProps {
  regime: ThreatRegime;
  onChangeRegime: (regime: ThreatRegime) => void;
  credentials: WarpAccountCredentials | null;
  onGenerateCredentials: () => Promise<void>;
  isGenerating: boolean;
  generationError: string | null;
  proxySettings?: ProxyModeSettings;
}

const AETHER_PROTO_OPTIONS: Array<{ id: AetherProto; label: string }> = [
  { id: 'auto', label: 'خودکار (MASQUE + WireGuard)' },
  { id: 'masque', label: 'MASQUE (H2 & H3)' },
  { id: 'wireguard', label: 'WireGuard' },
  { id: 'warp-in-masque', label: 'WARP-in-MASQUE (Gool)' },
  { id: 'warp-in-warp', label: 'WARP-in-WARP (Gool تو در تو)' },
  { id: 'masque-in-masque', label: 'MASQUE-in-MASQUE (H2 تو در تو)' },
];

const AETHER_OPENER_OPTIONS: Array<{ id: AetherH3Opener; label: string }> = [
  { id: 'auto', label: 'خودکار (STUN تماس + QUIC v2 + Mimicry)' },
  { id: 'stun', label: 'فقط STUN (رفع قطع UDP بعد از ۱۵ پکت)' },
  { id: 'quic-v2', label: 'فقط QUIC v2 Bait' },
  { id: 'off', label: 'خاموش' },
];

const AETHER_NAT64_OPTIONS: Array<{ id: AetherNat64Country; label: string }> = [
  { id: 'off', label: 'خاموش (مسیر پیش‌فرض)' },
  { id: 'auto', label: 'خودکار (انتخاب هوشمند)' },
  { id: 'NL', label: 'هلند (NL)' },
  { id: 'GB', label: 'انگلیس (GB)' },
  { id: 'FI', label: 'فنلاند (FI)' },
  { id: 'US', label: 'آمریکا (US)' },
  { id: 'DE', label: 'آلمان (DE)' },
];

const AETHER_TRANSPORT_OPTIONS: Array<{ id: AetherTransport; label: string }> = [
  { id: 'auto', label: 'خودکار (HTTP/2 + HTTP/3)' },
  { id: 'h2', label: 'HTTP/2 (TCP Anti-DPI)' },
  { id: 'h3', label: 'HTTP/3 (QUIC)' },
];

export function WarpStudio({
  regime,
  onChangeRegime,
  credentials,
  onGenerateCredentials,
  isGenerating,
  generationError,
  proxySettings = DEFAULT_PROXY_SETTINGS,
}: WarpStudioProps) {
  const [customOverrideEnabled, setCustomOverrideEnabled] = useState<boolean>(false);
  const [endpointIp, setEndpointIp] = useState<string>('');
  const [endpointPort, setEndpointPort] = useState<string>('');
  const [aetherProto, setAetherProto] = useState<AetherProto>('auto');
  const [aetherTransport, setAetherTransport] = useState<AetherTransport>('auto');
  const [aetherH3Opener, setAetherH3Opener] = useState<AetherH3Opener>('auto');
  const [aetherNat64Country, setAetherNat64Country] = useState<AetherNat64Country>('off');
  const [aetherHandshakeVia, setAetherHandshakeVia] = useState<string>('off');
  const [masqueSni, setMasqueSni] = useState<string>('');
  const [preferIpv6, setPreferIpv6] = useState<boolean>(false);
  const [scanIpMode, setScanIpMode] = useState<WarpScanIpMode>('all');
  const [enableCryptoSplit, setEnableCryptoSplit] = useState<boolean>(true);
  const [enableH2Fallback, setEnableH2Fallback] = useState<boolean>(true);
  const [domesticSplitTunnel, setDomesticSplitTunnel] = useState<boolean>(true);
  const [deepScan, setDeepScan] = useState<boolean>(false);
  const [masqueDeepSni, setMasqueDeepSni] = useState<boolean>(false);
  const [paddingMin, setPaddingMin] = useState<number>(64);
  const [paddingMax, setPaddingMax] = useState<number>(256);
  const [copied, setCopied] = useState<boolean>(false);
  const [warpNotice, setWarpNotice] = useState<string | null>(null);

  const warpRegimes = allowedRegimesForProtocol('aether');
  const effectiveRegime = normalizeRegimeForProtocol('aether', regime);
  const activeWhitelistSnis = masqueDeepSni ? MASQUE_WHITELIST_SNIS : CORE_MASQUE_WHITELIST_SNIS;
  const visibleEndpoints = useMemo(() => {
    if (scanIpMode === 'ipv4') return CLEAN_WARP_ENDPOINTS.filter((ep) => ep.family === 'IPv4');
    if (scanIpMode === 'ipv6') return CLEAN_WARP_ENDPOINTS.filter((ep) => ep.family === 'IPv6');
    return CLEAN_WARP_ENDPOINTS;
  }, [scanIpMode]);

  const parsedCustomPort = useMemo(() => {
    const trimmed = endpointPort.trim();
    if (!trimmed) return undefined;
    const num = Number(trimmed);
    return Number.isFinite(num) && num >= 1 && num <= 65535 ? Math.trunc(num) : undefined;
  }, [endpointPort]);

  const warpConfigJson = useMemo(() => {
    if (!credentials) return '';
    const req: WarpProfileRequest = {
      regime: effectiveRegime,
      aetherProto,
      aetherTransport,
      aetherH3Opener,
      aetherNat64Country,
      aetherHandshakeVia,
      customOverrideEnabled,
      endpointIp: customOverrideEnabled ? endpointIp : '',
      endpointPort: customOverrideEnabled ? parsedCustomPort : 443,
      preferIpv6: preferIpv6 || scanIpMode === 'ipv6',
      scanIpMode,
      enableCryptoSplit,
      paddingRange: [paddingMin, Math.max(paddingMin, paddingMax)],
      enableH2Fallback,
      domesticSplitTunnel,
      deepScan,
      masqueDeepSni,
      masqueSni: customOverrideEnabled ? masqueSni.trim() || undefined : undefined,
    };
    return JSON.stringify(buildWarpMasqueConfig(credentials, req, proxySettings), null, 2);
  }, [
    credentials,
    effectiveRegime,
    aetherProto,
    aetherTransport,
    aetherH3Opener,
    aetherNat64Country,
    aetherHandshakeVia,
    customOverrideEnabled,
    endpointIp,
    parsedCustomPort,
    preferIpv6,
    scanIpMode,
    enableCryptoSplit,
    paddingMin,
    paddingMax,
    enableH2Fallback,
    domesticSplitTunnel,
    deepScan,
    masqueDeepSni,
    masqueSni,
    proxySettings,
  ]);

  const handleCopy = async () => {
    if (!warpConfigJson) return;
    await navigator.clipboard.writeText(warpConfigJson);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadJson = () => {
    if (!warpConfigJson) return;
    const blob = new Blob([warpConfigJson], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ramer-warp-${effectiveRegime}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeRegimeInfo = REGIME_PROFILES[effectiveRegime];

  return (
    <section aria-labelledby="warp-studio-heading" className="space-y-8">
      <div className="flex flex-col gap-3 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="warp-studio-heading" className="text-2xl font-bold text-slate-900">
            پروتکل مستقیم Aether (MASQUE HTTP/2 + WireGuard)
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            برای Aether چهار حالت شبکه شامل خودکار هوشمند (رقابت همزمان رنج‌های تمیز کلودفلر)، DPI عادی، اختلال شدید و اختلال ۱۸ و ۱۹ دی فعال است؛ هر ۶ پروتکل زیرلایه از جمله{' '}
            <span dir="ltr" className="inline-block font-mono text-xs text-slate-800">WARP-in-WARP</span>{' '}
            و{' '}
            <span dir="ltr" className="inline-block font-mono text-xs text-slate-800">MASQUE-in-MASQUE</span>{' '}
            در تنظیمات کانفیگ قابل انتخاب هستند.
          </p>
        </div>
        <button
          type="button"
          onClick={onGenerateCredentials}
          disabled={isGenerating}
          className="inline-flex items-center justify-center gap-2 rounded-lg bg-teal-700 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-teal-800 disabled:opacity-60 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2"
        >
          <KeyRound className="h-4 w-4" aria-hidden="true" />
          <span>{isGenerating ? 'در حال تولید کلید...' : 'ساخت کلید و پروفایل رایگان Aether'}</span>
        </button>
      </div>

      {/* Aether Network Regime Selector (4 clean modes) */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900">۱. انتخاب وضعیت شبکه Aether (۴ حالت اصلی)</h2>
          <span className="text-xs text-slate-500">استراتژی فعال: {activeRegimeInfo.transportStrategy}</span>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4" role="radiogroup" aria-label="وضعیت شبکه Aether">
          {warpRegimes.map((key) => {
            const item = REGIME_PROFILES[key];
            const selected = effectiveRegime === key;
            return (
              <button
                key={key}
                type="button"
                role="radio"
                aria-checked={selected}
                onClick={() => onChangeRegime(key)}
                className={`flex flex-col items-start gap-2 rounded-lg border p-4 text-right transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 ${
                  selected
                    ? 'border-teal-700 bg-teal-50/40'
                    : 'border-slate-200 bg-white hover:border-slate-300'
                }`}
              >
                <div className="flex w-full items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900">{item.title}</span>
                  <span className={`text-xs font-medium ${selected ? 'text-teal-700' : 'text-slate-400'}`}>
                    {selected ? 'فعال' : 'انتخاب'}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-slate-600">{item.summary}</p>
                <p className="pt-1 text-xs text-slate-500">بازدهی: {item.expectedThroughput}</p>
              </button>
            );
          })}
        </div>
      </div>

      {generationError && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          {generationError}
        </div>
      )}

      {warpNotice && (
        <div role="status" className="rounded-lg border border-teal-200 bg-teal-50 px-4 py-2.5 text-xs font-medium text-teal-900">
          {warpNotice}
        </div>
      )}

      {/* Main Split Grid: Configuration Controls + Generated Profile */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-5">
          <div className="flex items-start justify-between gap-2 border-b border-slate-100 pb-3">
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-slate-900">۲. تنظیمات ضدفیلتر Aether &amp; MASQUE</h2>
              <p className="text-xs text-slate-500">
                انتخاب ۶ پروتکل زیرلایه و بستر HTTP/2 یا HTTP/3 روی آی‌پی‌های تمیز کلودفلر.
              </p>
            </div>
            <ConfigMoreMenu
              ariaLabel="شخصی‌سازی تنظیمات Aether"
              title="شخصی‌سازی Aether"
              testId="aether-more-menu-btn"
              items={[
                {
                  id: 'aether-antidpi',
                  label: 'حداکثر استتار ضد DPI',
                  description: 'MASQUE H2 + Split کریپتو + اسکن عمیق و چرخش SNI',
                  onSelect: () => {
                    setAetherProto('masque');
                    setAetherTransport('h2');
                    setEnableCryptoSplit(true);
                    setEnableH2Fallback(true);
                    setDeepScan(true);
                    setPaddingMin(96);
                    setPaddingMax(384);
                    setCustomOverrideEnabled(true);
                    setMasqueSni(MASQUE_WHITELIST_SNIS[0] || 'chatgpt.com');
                    setWarpNotice('✓ حالت حداکثر استتار ضد DPI روی Aether اعمال شد.');
                  },
                },
                {
                  id: 'aether-fast-auto',
                  label: 'حالت سرعت هوشمند (Auto)',
                  description: 'پروتکل خودکار + انتقال خودکار + Split مسیرهای داخلی',
                  onSelect: () => {
                    onChangeRegime('auto');
                    setAetherProto('auto');
                    setAetherTransport('auto');
                    setDomesticSplitTunnel(true);
                    setEnableCryptoSplit(true);
                    setDeepScan(false);
                    setWarpNotice('✓ حالت سرعت هوشمند (Auto) فعال شد.');
                  },
                },
                {
                  id: 'aether-clear-custom',
                  label: 'پاک کردن IP و SNI سفارشی',
                  description: 'بازگشت نقطه پایانی و SNI به انتخاب خودکار کلودفلر',
                  onSelect: () => {
                    setCustomOverrideEnabled(false);
                    setEndpointIp('');
                    setEndpointPort('');
                    setMasqueSni('');
                    setPreferIpv6(false);
                    setWarpNotice('تنظیم شخصی خاموش و IP و SNI سفارشی پاک شدند (حالت خودکار فعال است).');
                  },
                },
                {
                  id: 'aether-copy-json',
                  label: 'کپی پروفایل JSON فعلی',
                  disabled: !warpConfigJson,
                  onSelect: () => {
                    void handleCopy();
                    setWarpNotice('پروفایل JSON در کلیپ‌بورد کپی شد.');
                  },
                },
                {
                  id: 'aether-reset',
                  label: 'بازگردانی به تنظیمات پیش‌فرض',
                  danger: true,
                  onSelect: () => {
                    onChangeRegime('auto');
                    setAetherProto('auto');
                    setAetherTransport('auto');
                    setCustomOverrideEnabled(false);
                    setEndpointIp('');
                    setEndpointPort('');
                    setMasqueSni('');
                    setPreferIpv6(false);
                    setScanIpMode('all');
                    setEnableCryptoSplit(true);
                    setEnableH2Fallback(true);
                    setDomesticSplitTunnel(true);
                    setDeepScan(false);
                    setMasqueDeepSni(false);
                    setPaddingMin(64);
                    setPaddingMax(256);
                    setWarpNotice('تنظیمات Aether به مقادیر پیش‌فرض بازگردانی شد.');
                  },
                },
              ]}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="aether-proto" className="block text-xs font-medium text-slate-700 mb-1">
                پروتکل Aether
              </label>
              <select
                id="aether-proto"
                value={aetherProto}
                onChange={(e) => setAetherProto(e.target.value as AetherProto)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-teal-600 focus:outline-none"
              >
                {AETHER_PROTO_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="aether-transport" className="block text-xs font-medium text-slate-700 mb-1">
                بستر انتقال (Transport)
              </label>
              <select
                id="aether-transport"
                value={aetherTransport}
                onChange={(e) => setAetherTransport(e.target.value as AetherTransport)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-teal-600 focus:outline-none"
              >
                {AETHER_TRANSPORT_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 border-t border-slate-100 pt-3">
            <div>
              <label htmlFor="aether-h3-opener" className="block text-xs font-medium text-slate-700 mb-1">
                افتتاحگر H3 (STUN)
              </label>
              <select
                id="aether-h3-opener"
                value={aetherH3Opener}
                onChange={(e) => setAetherH3Opener(e.target.value as AetherH3Opener)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-teal-600 focus:outline-none"
              >
                {AETHER_OPENER_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="aether-nat64-country" className="block text-xs font-medium text-slate-700 mb-1">
                کشور خروجی Gool (NAT64)
              </label>
              <select
                id="aether-nat64-country"
                value={aetherNat64Country}
                onChange={(e) => setAetherNat64Country(e.target.value as AetherNat64Country)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-teal-600 focus:outline-none"
              >
                {AETHER_NAT64_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="aether-handshake-via" className="block text-xs font-medium text-slate-700 mb-1">
                هندشیک H3 خارجی (handshake-via)
              </label>
              <input
                id="aether-handshake-via"
                type="text"
                dir="ltr"
                value={aetherHandshakeVia}
                onChange={(e) => setAetherHandshakeVia(e.target.value)}
                placeholder="off یا DE یا host:port"
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-2 border-t border-slate-100 pt-3">
            <span className="block text-xs font-medium text-slate-700">حالت اسکن و اتصال IP تمیز (IPv4 / IPv6)</span>
            <div className="grid grid-cols-3 gap-2" role="group" aria-label="حالت اسکن IP">
              {(
                [
                  { id: 'all', label: 'هر دو (IPv4 + IPv6)' },
                  { id: 'ipv4', label: 'فقط IPv4' },
                  { id: 'ipv6', label: 'فقط IPv6' },
                ] as const
              ).map((opt) => {
                const active = scanIpMode === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    data-testid={`warp-scan-ip-${opt.id}`}
                    aria-pressed={active}
                    onClick={() => {
                      setScanIpMode(opt.id);
                      setPreferIpv6(opt.id === 'ipv6');
                    }}
                    className={`rounded-lg border px-2 py-1.5 text-[11px] font-semibold transition-colors ${
                      active
                        ? 'border-teal-700 bg-teal-700 text-white'
                        : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <div className="flex items-center justify-between gap-3 border-b border-slate-200 pb-2.5">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">تنظیم شخصی</h3>
                <p className="text-[11px] text-slate-500">
                  در حالت خاموش، انتخاب IP، پورت و SNI قفل است و برنامه خودش انتخاب می‌کند. با روشن کردن، هر موردی را خالی بگذارید به‌صورت خودکار انتخاب می‌شود و با وارد کردن IP و پورت فقط روی همان تست می‌شود.
                </p>
              </div>
              <label className="inline-flex items-center gap-2 cursor-pointer shrink-0">
                <input
                  type="checkbox"
                  role="switch"
                  aria-label="تنظیم شخصی Aether"
                  data-testid="warp-custom-override-toggle"
                  checked={customOverrideEnabled}
                  onChange={(e) => setCustomOverrideEnabled(e.target.checked)}
                  className="h-4 w-4 accent-teal-700 rounded"
                />
                <span className={`text-xs font-semibold ${customOverrideEnabled ? 'text-teal-700' : 'text-slate-500'}`}>
                  {customOverrideEnabled ? 'روشن' : 'خاموش'}
                </span>
              </label>
            </div>

            <div className={`space-y-3 transition-opacity ${customOverrideEnabled ? 'opacity-100' : 'opacity-45'}`}>
              <label htmlFor="warp-endpoint" className="block text-xs font-medium text-slate-700">
                نقطه پایانی تمیز (Clean Cloudflare / MASQUE Anycast)
              </label>
              <select
                id="warp-endpoint"
                dir="auto"
                disabled={!customOverrideEnabled}
                value={endpointIp}
                onChange={(e) => {
                  const chosen = CLEAN_WARP_ENDPOINTS.find((ep) => ep.ip === e.target.value);
                  setEndpointIp(e.target.value);
                  if (chosen) {
                    setEndpointPort(String(chosen.port));
                    setPreferIpv6(chosen.family === 'IPv6');
                  }
                }}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 font-mono tabular-nums focus:border-teal-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
              >
                {visibleEndpoints.map((ep) => (
                  <option key={`${ep.ip}:${ep.port}`} value={ep.ip}>
                    {ep.ip}:{ep.port} — {ep.family} ({ep.label})
                  </option>
                ))}
                <option value="">خودکار هوشمند (رقابت همزمان IPv4 + IPv6 و H2/H3)</option>
              </select>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="warp-custom-ip" className="block text-xs font-medium text-slate-700 mb-1">
                    IP دلخواه اسکن‌شده
                  </label>
                  <input
                    id="warp-custom-ip"
                    type="text"
                    dir="ltr"
                    disabled={!customOverrideEnabled}
                    value={endpointIp}
                    placeholder="خالی = انتخاب خودکار"
                    onChange={(e) => setEndpointIp(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                  />
                </div>
                <div>
                  <label htmlFor="warp-port" className="block text-xs font-medium text-slate-700 mb-1">
                    پورت اتصال
                  </label>
                  <input
                    id="warp-port"
                    type="number"
                    dir="ltr"
                    min={1}
                    max={65535}
                    disabled={!customOverrideEnabled}
                    value={endpointPort}
                    placeholder="خالی = خودکار"
                    onChange={(e) => setEndpointPort(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                  />
                </div>
              </div>

              <div className="space-y-2 border-t border-slate-200 pt-3">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div>
                    <label htmlFor="warp-masque-sni-preset" className="block text-xs font-medium text-slate-700 mb-1">
                      SNIهای سالم MASQUE H2/H3 ({activeWhitelistSnis.length} دامنه فعال)
                    </label>
                    <select
                      id="warp-masque-sni-preset"
                      data-testid="warp-masque-sni-preset"
                      dir="ltr"
                      disabled={!customOverrideEnabled}
                      value={activeWhitelistSnis.includes(masqueSni as (typeof MASQUE_WHITELIST_SNIS)[number]) ? masqueSni : ''}
                      onChange={(e) => setMasqueSni(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                    >
                      <option value="">Auto Whitelist Rotation (IPv4 + IPv6 fallback)</option>
                      {activeWhitelistSnis.map((domain) => (
                        <option key={domain} value={domain}>
                          {domain}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="warp-masque-sni" className="block text-xs font-medium text-slate-700 mb-1">
                      SNI سفارشی MASQUE
                    </label>
                    <input
                      id="warp-masque-sni"
                      type="text"
                      dir="ltr"
                      disabled={!customOverrideEnabled}
                      value={masqueSni}
                      onChange={(e) => setMasqueSni(e.target.value)}
                      placeholder="خالی = انتخاب خودکار"
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                    />
                  </div>
                </div>
                <p className="text-[11px] leading-relaxed text-slate-500">
                  به دلیل مسدودسازی برخی دامنه‌ها مانند{' '}
                  <span dir="ltr" className="font-mono text-slate-700">www.cloudflare.com</span> روی IPv4، از SNIهای وایت‌لیست (مانند{' '}
                  <span dir="ltr" className="font-mono text-slate-700">chatgpt.com</span> یا{' '}
                  <span dir="ltr" className="font-mono text-slate-700">github.com</span>) همراه با فال‌بک خودکار IPv6 استفاده می‌شود.
                </p>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 border-t border-slate-100 pt-4">
            <div>
              <label htmlFor="pad-min" className="block text-xs font-medium text-slate-700 mb-1">
                حداقل Padding (بایت)
              </label>
              <input
                id="pad-min"
                type="number"
                dir="ltr"
                min={16}
                max={512}
                value={paddingMin}
                onChange={(e) => setPaddingMin(Number(e.target.value) || 32)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="pad-max" className="block text-xs font-medium text-slate-700 mb-1">
                حداکثر Padding (بایت)
              </label>
              <input
                id="pad-max"
                type="number"
                dir="ltr"
                min={64}
                max={1024}
                value={paddingMax}
                onChange={(e) => setPaddingMax(Number(e.target.value) || 256)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>
          </div>

          <div className="space-y-3 border-t border-slate-100 pt-4">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={enableCryptoSplit}
                onChange={(e) => setEnableCryptoSplit(e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">تکه‌تکه کردن فریم CRYPTO در QUIC:</strong> شکستن ClientHello بین چند دتاگرام UDP برای گمراه‌کردن DPI.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={enableH2Fallback}
                onChange={(e) => setEnableH2Fallback(e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">سوییچ خودکار به HTTP/2 (TCP):</strong> فعال‌سازی خودکار روی TCP 443 در صورت مسدودی UDP.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={domesticSplitTunnel}
                onChange={(e) => setDomesticSplitTunnel(e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">عبور مستقیم سایت‌ها و بانک‌های ایرانی (.ir):</strong> حفظ سرعت و امنیت اپ‌های بانکی داخلی.
              </span>
            </label>

            <label className="flex items-start gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3 cursor-pointer hover:border-teal-400 transition-colors">
              <input
                type="checkbox"
                data-testid="warp-deep-scan-toggle"
                checked={deepScan}
                onChange={(e) => setDeepScan(e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">Deep Scan (اسکن عمیق رنج IP و پورت‌های Aether):</strong> بررسی رنج‌های گسترده 162.159 و 188.114 همراه IPv6 و پورت‌های جایگزین (پیش‌فرض خاموش).
              </span>
            </label>

            <label className="flex items-start gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3 cursor-pointer hover:border-teal-400 transition-colors">
              <input
                type="checkbox"
                data-testid="warp-masque-deep-sni-toggle"
                checked={masqueDeepSni}
                onChange={(e) => setMasqueDeepSni(e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">اسکن عمیق MASQUE SNI ({MASQUE_WHITELIST_SNIS.length} دامنه):</strong> خاموش = ۲۳ دامنه سریع و منتخب · روشن = بررسی گسترده تمام دامنه‌های ضد فیلتر MASQUE H2/H3 (پیش‌فرض خاموش).
              </span>
            </label>
          </div>
        </div>

        {/* Right Result Column */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">پروفایل خروجی Ramer-Aether</h2>
              {credentials ? (
                <p className="text-xs text-slate-500 mt-0.5">
                  وضعیت کلید: {credentials.registrationMode === 'cloudflare-live' ? 'ثبت زنده کلودفلر' : 'جفت‌کلید واقعی X25519 محلی'} · شناسه{' '}
                  <span className="font-mono tabular-nums">{credentials.deviceId.slice(0, 12)}</span>
                </p>
              ) : (
                <p className="text-xs text-slate-500 mt-0.5">آماده ساخت کلید رمزنگاری X25519</p>
              )}
            </div>

            {credentials && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                  <span>{copied ? 'کپی شد' : 'کپی JSON'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadJson}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>دانلود</span>
                </button>
              </div>
            )}
          </div>

          {!credentials ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50/70 px-6 py-12 text-center space-y-3">
              <ShieldCheck className="h-8 w-8 text-teal-700" aria-hidden="true" />
              <div className="space-y-1">
                <p className="text-sm font-semibold text-slate-900">هنوز پروفایل Aether ساخته نشده است</p>
                <p className="max-w-md text-xs leading-relaxed text-slate-600">
                  با کلیک روی دکمه ساخت کلید، یک جفت‌کلید امن X25519 ساخته و به همراه تنظیمات MASQUE و ضد DPI در قالب استاندارد JSON آماده می‌شود.
                </p>
              </div>
              <button
                type="button"
                onClick={onGenerateCredentials}
                disabled={isGenerating}
                className="rounded-lg bg-teal-700 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-800 disabled:opacity-60"
              >
                {isGenerating ? 'در حال ساخت...' : 'ساخت فوری پروفایل رایگان'}
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              <p className="text-xs text-slate-600">{credentials.statusNote}</p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs border-y border-slate-100 py-2.5">
                <div>
                  <span className="text-slate-500">آدرس تونل IPv4: </span>
                  <span dir="ltr" className="font-mono tabular-nums text-slate-900">{credentials.ipv4}</span>
                </div>
                <div>
                  <span className="text-slate-500">آدرس تونل IPv6: </span>
                  <span dir="ltr" className="font-mono tabular-nums text-slate-900">{credentials.ipv6}</span>
                </div>
              </div>
              <pre
                dir="ltr"
                className="max-h-[420px] overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
              >
                <code>{warpConfigJson}</code>
              </pre>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
