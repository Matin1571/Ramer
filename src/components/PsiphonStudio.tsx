import { useMemo, useState } from 'react';
import { Check, Copy, Download, Globe } from 'lucide-react';
import { ConfigMoreMenu } from './ConfigMoreMenu';
import type {
  ProxyModeSettings,
  PsiphonCdnProto,
  PsiphonCdnProvider,
  PsiphonConfig,
  PsiphonDirectProto,
  PsiphonTunnelMode,
  PsiphonTurboStrategy,
  ThreatRegime,
} from '../types/ramer';
import {
  allowedRegimesForProtocol,
  buildPsiphonProfile,
  DEFAULT_PROXY_SETTINGS,
  defaultSniForPsiphonCdnProvider,
  normalizeRegimeForProtocol,
  PSIPHON_CDN_PROTOS,
  REGIME_PROFILES,
} from '../utils/protocolEngine';

interface PsiphonStudioProps {
  regime: ThreatRegime;
  onChangeRegime: (regime: ThreatRegime) => void;
  proxySettings?: ProxyModeSettings;
}

const TUNNEL_MODES: Array<{ id: PsiphonTunnelMode; title: string; desc: string }> = [
  {
    id: 'auto',
    title: 'خودکار (Auto)',
    desc: 'رقابت همزمان استاندارد سایفون (مشابه اپلیکیشن رسمی) بدون چرخش کند کشور-به-کشور؛ اتصال در حدود ۱۵ ثانیه',
  },
  {
    id: 'turbo-steady',
    title: 'توربو ضدافت (Turbo Steady)',
    desc: '۴ تونل همزمان، چرخش مداوم لبه CDN و قطع مسیر تراتل‌شده برای جلوگیری از افت سرعت پس از اتصال',
  },
  {
    id: 'direct',
    title: 'مستقیم (Direct · بدون CDN)',
    desc: 'اتصال مستقیم بدون اسکن IP با انتخاب پروتکل TLS-OSSH، OSSH، Meek یا QUIC-OSSH',
  },
  {
    id: 'cdn-fronting',
    title: 'CDN Fronting (سبک شیر و خورشید)',
    desc: 'انتخاب دستی شبکه CDN، دامنه SNI (مثل pypi.org یا digikala.com) و اسکن IP لبه تمیز',
  },
  {
    id: 'conduit',
    title: 'کاندویت (Conduit P2P)',
    desc: 'استفاده از رله‌های همتا (InProxy WebRTC) و fallback خودکار در اختلال شدید',
  },
];

const TURBO_STRATEGIES: Array<{ id: PsiphonTurboStrategy; label: string }> = [
  { id: 'auto', label: 'توربو خودکار (۴ تونل + چرخش لبه + ضدافت هوشمند)' },
  { id: 'multi-cdn', label: 'چند-CDN همزمان (Fastly + Akamai + Cloudflare)' },
  { id: 'quic-tls', label: 'ترکیب پرسرعت TLS-OSSH + QUIC کم‌تاخیر' },
  { id: 'meek-stealth', label: 'Meek چندلبه ضدتراتل اپراتور' },
];

const DIRECT_PROTOS: Array<{ id: PsiphonDirectProto; label: string }> = [
  { id: 'auto', label: 'خودکار مستقیم (TLS-OSSH + OSSH + Meek + QUIC)' },
  { id: 'tls-ossh', label: 'TLS-OSSH مستقیم (استتار HTTPS بدون CDN)' },
  { id: 'ossh', label: 'OSSH مستقیم (کم‌تاخیر و سبک)' },
  { id: 'meek', label: 'Unfronted Meek (HTTP مستقیم)' },
  { id: 'quic-obfs', label: 'QUIC-OSSH مستقیم (UDP ضدفیلتر)' },
];

const PSIPHON_REGION_OPTIONS: Array<{ code: string; label: string }> = [
  { code: 'auto', label: 'سریع‌ترین کشور (Auto · تست همه کشورها)' },
  { code: 'de', label: 'آلمان (DE)' },
  { code: 'nl', label: 'هلند (NL)' },
  { code: 'gb', label: 'انگلیس (GB)' },
  { code: 'us', label: 'آمریکا (US)' },
  { code: 'fr', label: 'فرانسه (FR)' },
  { code: 'ca', label: 'کانادا (CA)' },
  { code: 'ch', label: 'سوئیس (CH)' },
  { code: 'at', label: 'اتریش (AT)' },
  { code: 'se', label: 'سوئد (SE)' },
  { code: 'no', label: 'نروژ (NO)' },
  { code: 'fi', label: 'فنلاند (FI)' },
  { code: 'dk', label: 'دانمارک (DK)' },
  { code: 'be', label: 'بلژیک (BE)' },
  { code: 'es', label: 'اسپانیا (ES)' },
  { code: 'it', label: 'ایتالیا (IT)' },
  { code: 'ie', label: 'ایرلند (IE)' },
  { code: 'pl', label: 'لهستان (PL)' },
  { code: 'cz', label: 'جمهوری چک (CZ)' },
  { code: 'ro', label: 'رومانی (RO)' },
  { code: 'rs', label: 'صربستان (RS)' },
  { code: 'lt', label: 'لیتوانی (LT)' },
  { code: 'jp', label: 'ژاپن (JP)' },
  { code: 'sg', label: 'سنگاپور (SG)' },
  { code: 'in', label: 'هند (IN)' },
  { code: 'id', label: 'اندونزی (ID)' },
  { code: 'au', label: 'استرالیا (AU)' },
];

const CDN_PROVIDERS: Array<{ id: PsiphonCdnProvider; label: string }> = [
  { id: 'auto', label: 'خودکار شیر و خورشید (Fastly pypi.org + No SNI + Akamai)' },
  { id: 'fastly-pypi', label: 'Fastly + pypi.org TLS Split (روش اصلی شیر و خورشید)' },
  { id: 'fastly-http', label: 'Fastly HTTP بدون SNI (پورت ۸۰ ضد فیلتر)' },
  { id: 'akamai', label: 'Akamai Clean Edge + SNI بومی (digikala.com)' },
  { id: 'cloudfront', label: 'Amazon CloudFront + Edge تمیز' },
  { id: 'cloudflare', label: 'Cloudflare / Fastly Combined' },
];

const PSIPHON_REGIME_TITLES: Partial<Record<ThreatRegime, string>> = {
  auto: 'خودکار سریع (Psiphon Auto)',
};

const PSIPHON_REGIME_NOTES: Partial<Record<ThreatRegime, string>> = {
  auto: 'سنجش لحظه‌ای پینگ Fastly/Akamai و انتخاب خودکار سریع‌ترین و کم‌اختلال‌ترین حالت شبکه برای سایفون.',
  hyper: 'هایپر پرسرعت و پایدار (Hyper-Flow): تقطیع سبک ۱۲-۲۲ بایتی ضدتراتل + بافر ۶۴KB + چرخش لبه برای حفظ سرعت مداوم.',
  normal: 'Multi-DNS ضد مسموم‌سازی + تقطیع ملایم رکوردهای TLS برای عبور از فیلترینگ SNI.',
  severe: 'حالت Beast + ارتقای :80 FRONTED-MEEK-HTTP به pypi.org TLS یا HTTP No-SNI و تست Edge تمیز.',
  blackout: 'تقطیع هوشمند متعادل رکورد TLS (8-16B / 4-9B) + رقابت همزمان ۴ مسیر Fastly pypi.org، پورت ۸۰ بدون SNI و Akamai در اختلال ۱۸ و ۱۹ دی.',
};

export function PsiphonStudio({
  regime,
  onChangeRegime,
  proxySettings = DEFAULT_PROXY_SETTINGS,
}: PsiphonStudioProps) {
  const [config, setConfig] = useState<PsiphonConfig>({
    tunnelMode: 'auto',
    turboStrategy: 'auto',
    directProto: 'auto',
    region: 'auto',
    cdnProvider: 'auto',
    cdnProto: 'auto',
    cdnHost: 'pypi.org',
    cdnEdgeIps: '',
    sshEndpoint: '',
    sshUser: '',
    sshPass: '',
    domesticSplitTunnel: true,
    beastMode: true,
    deepScan: false,
    viaAether: true,
    proxyEnabled: false,
    proxyMode: 'custom',
    proxyHost: '127.0.0.1',
    proxyPort: 10808,
    proxyUseAuth: false,
    proxyUsername: '',
    proxyPassword: '',
    proxyDomain: '',
  });
  const [proxyPortInput, setProxyPortInput] = useState<string>('10808');
  const [copied, setCopied] = useState(false);
  const [psiphonNotice, setPsiphonNotice] = useState<string | null>(null);

  const psiphonRegimes = allowedRegimesForProtocol('psiphon');
  const effectiveRegime = normalizeRegimeForProtocol('psiphon', regime);

  const profileJson = useMemo(
    () => JSON.stringify(buildPsiphonProfile(config, effectiveRegime, proxySettings), null, 2),
    [config, effectiveRegime, proxySettings]
  );

  const handleCopy = async () => {
    await navigator.clipboard.writeText(profileJson);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = () => {
    const blob = new Blob([profileJson], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ramvpn-psiphon-${config.tunnelMode}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section aria-labelledby="psiphon-heading" className="space-y-8">
      <div className="flex flex-col gap-3 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="psiphon-heading" className="text-2xl font-bold text-slate-900">
            پروتکل رایگان سایفون (Auto مستقل و پرسرعت)
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            هسته مستقل سایفون مشابه اپلیکیشن رسمی: رقابت همزمان و سریع روی آخرین سرور موفق (Last-Good)، مسیرهای مستقیم و CDN Fronting (بدون اتکا به هسته Aether و بدون چرخش کند کشور-به-کشور) همراه با انتخاب دقیق زیرپروتکل CDN Fronting.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 rounded-lg border border-indigo-200 bg-indigo-50 px-3.5 py-2 text-xs font-semibold text-indigo-800 shrink-0">
          <Globe className="h-4 w-4" aria-hidden="true" />
          <span>Isolated Core · Fast Auto · FRONTED-MEEK</span>
        </div>
      </div>

      {/* All 5 Threat Regimes supported for Psiphon (no standard/direct network regime) */}
      <div className="space-y-3">
        <h2 className="text-sm font-semibold text-slate-900">۱. وضعیت شبکه برای Psiphon (۵ حالت پرسرعت و ضد DPI)</h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3" role="radiogroup" aria-label="وضعیت شبکه Psiphon">
          {psiphonRegimes.map((key) => {
            const item = REGIME_PROFILES[key];
            const selected = effectiveRegime === key;
            return (
              <button
                key={key}
                type="button"
                role="radio"
                aria-checked={selected}
                onClick={() => onChangeRegime(key)}
                className={`rounded-lg border p-3.5 text-right transition-colors ${
                  selected ? 'border-indigo-600 bg-indigo-50/50' : 'border-slate-200 bg-white hover:border-slate-300'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-slate-900">{PSIPHON_REGIME_TITLES[key] || item.title}</span>
                  <span className={`text-xs ${selected ? 'text-indigo-700 font-semibold' : 'text-slate-400'}`}>
                    {selected ? 'فعال' : 'انتخاب'}
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-600 leading-relaxed">
                  {PSIPHON_REGIME_NOTES[key] || item.summary}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      {psiphonNotice && (
        <div role="status" className="rounded-lg border border-indigo-200 bg-indigo-50 px-4 py-2.5 text-xs font-medium text-indigo-900">
          {psiphonNotice}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <div className="lg:col-span-6 rounded-lg border border-slate-200 bg-white p-5 space-y-5">
          <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <h2 className="text-base font-semibold text-slate-900">
              ۲. انتخاب حالت تونل Psiphon
            </h2>
            <ConfigMoreMenu
              ariaLabel="شخصی‌سازی تنظیمات سایفون"
              title="شخصی‌سازی Psiphon"
              testId="psiphon-more-menu-btn"
              items={[
                {
                  id: 'psiphon-auto',
                  label: 'حالت خودکار سریع (Auto)',
                  description: 'سریع‌ترین کشور + استراتژی ضدافت پیش‌فرض',
                  onSelect: () => {
                    onChangeRegime('auto');
                    setConfig((prev) => ({
                      ...prev,
                      tunnelMode: 'auto',
                      region: 'auto',
                      beastMode: true,
                    }));
                    setPsiphonNotice('✓ حالت خودکار سریع (Auto) برای سایفون فعال شد.');
                  },
                },
                {
                  id: 'psiphon-turbo',
                  label: 'حالت توربو ضدافت (Multi-CDN)',
                  description: '۴ تونل همزمان + چرخش لبه Fastly و Akamai',
                  onSelect: () => {
                    setConfig((prev) => ({
                      ...prev,
                      tunnelMode: 'turbo-steady',
                      turboStrategy: 'multi-cdn',
                      beastMode: true,
                    }));
                    setPsiphonNotice('✓ حالت توربو ضدافت Multi-CDN فعال شد.');
                  },
                },
                {
                  id: 'psiphon-cdn',
                  label: 'شیر و خورشید (Fastly + pypi.org)',
                  description: 'Fronting ضدقطعی روی SNI ایمن pypi.org',
                  onSelect: () => {
                    setConfig((prev) => ({
                      ...prev,
                      tunnelMode: 'cdn-fronting',
                      cdnProvider: 'fastly-pypi',
                      cdnHost: 'pypi.org',
                      deepScan: true,
                    }));
                    setPsiphonNotice('✓ حالت شیر و خورشید (Fastly pypi.org) فعال شد.');
                  },
                },
                {
                  id: 'psiphon-clear-edges',
                  label: 'پاک کردن IPهای لبه سفارشی',
                  onSelect: () => {
                    setConfig((prev) => ({ ...prev, cdnEdgeIps: '' }));
                    setPsiphonNotice('آی‌پی‌های لبه سفارشی پاک شدند.');
                  },
                },
                {
                  id: 'psiphon-copy',
                  label: 'کپی پروفایل JSON فعلی',
                  onSelect: () => {
                    void handleCopy();
                    setPsiphonNotice('پروفایل JSON سایفون کپی شد.');
                  },
                },
                {
                  id: 'psiphon-reset',
                  label: 'بازگردانی تنظیمات پیش‌فرض',
                  danger: true,
                  onSelect: () => {
                    onChangeRegime('auto');
                    setConfig({
                      tunnelMode: 'auto',
                      turboStrategy: 'auto',
                      directProto: 'auto',
                      region: 'auto',
                      cdnProvider: 'auto',
                      cdnProto: 'auto',
                      cdnHost: 'pypi.org',
                      cdnEdgeIps: '',
                      sshEndpoint: '',
                      sshUser: '',
                      sshPass: '',
                      domesticSplitTunnel: true,
                      beastMode: true,
                      deepScan: false,
                      viaAether: true,
                      proxyEnabled: false,
                      proxyMode: 'custom',
                      proxyHost: '127.0.0.1',
                      proxyPort: 10808,
                      proxyUseAuth: false,
                      proxyUsername: '',
                      proxyPassword: '',
                      proxyDomain: '',
                    });
                    setProxyPortInput('10808');
                    setPsiphonNotice('تنظیمات سایفون به حالت پیش‌فرض بازگشت.');
                  },
                },
              ]}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {TUNNEL_MODES.map((m) => {
              const active = config.tunnelMode === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setConfig((prev) => ({ ...prev, tunnelMode: m.id }))}
                  className={`rounded-lg border p-3 text-right transition-colors ${
                    active ? 'border-indigo-600 bg-indigo-50' : 'border-slate-200 hover:border-slate-300'
                  }`}
                >
                  <div className="text-xs font-bold text-slate-900">{m.title}</div>
                  <div className="mt-1 text-xs text-slate-600">{m.desc}</div>
                </button>
              );
            })}
          </div>

          <div>
            <label htmlFor="psiphon-region" className="block text-xs font-medium text-slate-700 mb-1">
              منطقه سرور
            </label>
              <select
                id="psiphon-region"
                value={config.region}
                onChange={(e) => setConfig((prev) => ({ ...prev, region: e.target.value }))}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-600 focus:outline-none"
              >
                {PSIPHON_REGION_OPTIONS.map((r) => (
                  <option key={r.code} value={r.code}>
                    {r.label}
                  </option>
                ))}
              </select>
          </div>

          {config.tunnelMode === 'cdn-fronting' && (
            <div data-testid="psiphon-cdn-section" className="space-y-4 rounded-lg border border-indigo-100 bg-indigo-50/40 p-4">
              <div>
                <label htmlFor="psiphon-cdn-provider" className="block text-xs font-medium text-slate-700 mb-1.5">
                  شبکه CDN Fronting (موتور شیر و خورشید)
                </label>
                <select
                  id="psiphon-cdn-provider"
                  value={config.cdnProvider || 'auto'}
                  onChange={(e) => {
                    const nextProv = e.target.value as PsiphonCdnProvider;
                    setConfig((prev) => ({
                      ...prev,
                      cdnProvider: nextProv,
                      cdnHost: defaultSniForPsiphonCdnProvider(nextProv),
                    }));
                  }}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-600 focus:outline-none"
                >
                  {CDN_PROVIDERS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="psiphon-cdn-proto" className="block text-xs font-medium text-slate-700 mb-1.5">
                  پروتکل CDN Fronting (انتخاب دقیق زیرپروتکل)
                </label>
                <select
                  id="psiphon-cdn-proto"
                  dir="ltr"
                  value={config.cdnProto || 'auto'}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      cdnProto: e.target.value as PsiphonCdnProto,
                    }))
                  }
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-600 focus:outline-none"
                >
                  {PSIPHON_CDN_PROTOS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="psiphon-cdn" className="block text-xs font-medium text-slate-700 mb-1">
                  SNI / دامنه CDN Fronting
                </label>
                <input
                  id="psiphon-cdn"
                  type="text"
                  dir="ltr"
                  value={config.cdnHost}
                  onChange={(e) => setConfig((prev) => ({ ...prev, cdnHost: e.target.value }))}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-mono text-slate-900 focus:border-indigo-600 focus:outline-none"
                />
              </div>

              <div>
                <label htmlFor="psiphon-cdn-edges" className="block text-xs font-medium text-slate-700 mb-1">
                  آیپی‌های تمیز CDN Fronting (اختیاری، با کاما جدا کنید)
                </label>
                <input
                  id="psiphon-cdn-edges"
                  type="text"
                  dir="ltr"
                  value={config.cdnEdgeIps || ''}
                  onChange={(e) => setConfig((prev) => ({ ...prev, cdnEdgeIps: e.target.value }))}
                  placeholder="151.101.1.57, 151.101.65.57, 23.215.0.206"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none"
                />
              </div>
            </div>
          )}

          {config.tunnelMode === 'turbo-steady' && (
            <div data-testid="psiphon-turbo-section" className="space-y-3 rounded-lg border border-indigo-200 bg-indigo-50/50 p-4">
              <div>
                <label htmlFor="psiphon-turbo-strategy" className="block text-xs font-medium text-slate-700 mb-1.5">
                  موتور ضدافت سرعت (۴ تونل همزمان + تعویض خودکار مسیر کند)
                </label>
                <select
                  id="psiphon-turbo-strategy"
                  value={config.turboStrategy || 'auto'}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      turboStrategy: e.target.value as PsiphonTurboStrategy,
                    }))
                  }
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-600 focus:outline-none"
                >
                  {TURBO_STRATEGIES.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>
              <p className="text-xs leading-relaxed text-indigo-900">
                در شبکه توربو ضدافت، ترافیک روی ۴ تونل موازی با چرخش خودکار IPهای لبه توزیع می‌شود تا در صورت محدودشدن یک مسیر بعد از اتصال اولیه، سرعت کلی افت نکند.
              </p>
            </div>
          )}

          {config.tunnelMode === 'direct' && (
            <div data-testid="psiphon-direct-section" className="space-y-3 rounded-lg border border-indigo-100 bg-indigo-50/40 p-4">
              <div>
                <label htmlFor="psiphon-direct-proto" className="block text-xs font-medium text-slate-700 mb-1.5">
                  زیرپروتکل اتصال مستقیم (بدون اسکن IP و بدون CDN)
                </label>
                <select
                  id="psiphon-direct-proto"
                  value={config.directProto}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      directProto: e.target.value as PsiphonDirectProto,
                    }))
                  }
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-600 focus:outline-none"
                >
                  {DIRECT_PROTOS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>
              <p className="text-xs leading-relaxed text-indigo-900">
                حالت مستقیم برای اتصال مستقیم بدون CDN Fronting و بدون اسکن IP کار می‌کند و از زیرپروتکل انتخاب‌شده استفاده می‌نماید.
              </p>
            </div>
          )}

          {(config.tunnelMode === 'auto' || config.tunnelMode === 'conduit') && (
            <div data-testid="psiphon-auto-summary" className="rounded-lg border border-indigo-100 bg-indigo-50/50 p-3.5 text-xs leading-relaxed text-indigo-900">
              {config.tunnelMode === 'conduit'
                ? 'در حالت Conduit تمام تمرکز روی رله‌های همتا (InProxy WebRTC) و fallback به مسیرهای Fronted-Meek است؛ نیازی به وارد کردن IP یا SSH نیست.'
                : config.viaAether ?? true
                  ? `در حالت Aether to Psiphon (${config.beastMode ? 'Beast Mode' : 'رقابت استاندارد'})، ابتدا تونل Aether متصل می‌شود و سپس سایفون از بستر Aether برای انتخاب کشور و لوکیشن دلخواه عبور می‌کند.`
                  : `در حالت خودکار (Auto)، هسته سایفون به‌صورت کاملاً مستقل و همزمان (${config.beastMode ? 'Beast Mode' : 'رقابت استاندارد'}) با اولویت آخرین سرور موفق و بدون تکیه به هسته Aether به سریع‌ترین سرور متصل می‌شود.`}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 border-t border-slate-100 pt-4 sm:grid-cols-2">
            <label className="sm:col-span-2 flex items-start gap-2.5 rounded-lg border border-indigo-200 bg-indigo-50/50 p-3 cursor-pointer hover:border-indigo-400 transition-colors">
              <input
                type="checkbox"
                data-testid="psiphon-via-aether-toggle"
                checked={config.viaAether ?? true}
                onChange={(e) => setConfig((prev) => ({ ...prev, viaAether: e.target.checked }))}
                className="mt-0.5 h-4 w-4 accent-indigo-600 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="block font-semibold text-slate-900">Aether to Psiphon (اول Aether بعد Psiphon)</strong>
                اتصال ابتدا به هسته Aether و سپس عبور سایفون از روی آن برای استفاده از لوکیشن‌های مختلف (پیش‌فرض روشن)
              </span>
            </label>

            <label className="flex items-start gap-2.5 rounded-lg border border-slate-200 bg-slate-50/70 p-3 cursor-pointer hover:border-indigo-300 transition-colors">
              <input
                type="checkbox"
                data-testid="psiphon-beast-mode-toggle"
                checked={config.beastMode ?? true}
                onChange={(e) => setConfig((prev) => ({ ...prev, beastMode: e.target.checked }))}
                className="mt-0.5 h-4 w-4 accent-indigo-600 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="block font-semibold text-slate-900">Beast Mode (۵۰ Worker)</strong>
                اتصال همزمان ۵۰ کارگر موازی روی CDN و سرورهای داخلی (پیش‌فرض روشن)
              </span>
            </label>

            <label className="flex items-start gap-2.5 rounded-lg border border-slate-200 bg-slate-50/70 p-3 cursor-pointer hover:border-indigo-300 transition-colors">
              <input
                type="checkbox"
                data-testid="psiphon-deep-scan-toggle"
                checked={Boolean(config.deepScan)}
                onChange={(e) => setConfig((prev) => ({ ...prev, deepScan: e.target.checked }))}
                className="mt-0.5 h-4 w-4 accent-indigo-600 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="block font-semibold text-slate-900">Deep Scan (اسکن عمیق CDN)</strong>
                پایش گسترده رنج‌های Fastly، Akamai و CloudFront هنگام اختلال شدید (پیش‌فرض خاموش)
              </span>
            </label>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={config.domesticSplitTunnel}
              onChange={(e) => setConfig((prev) => ({ ...prev, domesticSplitTunnel: e.target.checked }))}
              className="h-4 w-4 accent-indigo-600 rounded"
            />
            <span>عبور مستقیم سایت‌ها و بانک‌های ایرانی (.ir و شاپرک)</span>
          </label>

          {/* Psiphon HTTP Proxy Settings Card */}
          <div
            data-testid="psiphon-proxy-card"
            className="space-y-4 rounded-lg border border-slate-200 bg-slate-50/70 p-4"
          >
            <div className="flex items-center justify-between gap-2 border-b border-slate-200 pb-2.5">
              <h3 className="text-sm font-semibold text-indigo-700">تنظیمات پروکسی</h3>
              <span className="text-[11px] font-mono text-slate-400">HTTP Proxy</span>
            </div>

            <label className="flex items-center justify-between gap-3 cursor-pointer">
              <span className="text-xs font-medium text-slate-900">اتصال از طریق پروکسی HTTP</span>
              <input
                type="checkbox"
                data-testid="psiphon-proxy-enabled-toggle"
                checked={Boolean(config.proxyEnabled)}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    proxyEnabled: e.target.checked,
                    viaAether: e.target.checked ? false : prev.viaAether,
                  }))
                }
                className="h-4 w-4 accent-indigo-600 rounded"
              />
            </label>

            <div
              className={`space-y-3 transition-opacity ${
                config.proxyEnabled ? 'opacity-100' : 'opacity-45'
              }`}
            >
              <div className="space-y-2" role="radiogroup" aria-label="حالت پروکسی HTTP">
                <label
                  className={`flex items-center justify-between gap-2 rounded-md px-2 py-1.5 text-xs ${
                    config.proxyEnabled ? 'cursor-pointer text-slate-800 hover:bg-white' : 'cursor-not-allowed text-slate-400'
                  }`}
                >
                  <span>استفاده از تنظیمات شبکه سیستم</span>
                  <input
                    type="radio"
                    name="psiphon-proxy-mode"
                    data-testid="psiphon-proxy-mode-system"
                    disabled={!config.proxyEnabled}
                    checked={(config.proxyMode || 'custom') === 'system'}
                    onChange={() => setConfig((prev) => ({ ...prev, proxyMode: 'system' }))}
                    className="h-4 w-4 accent-indigo-600 disabled:cursor-not-allowed"
                  />
                </label>

                <label
                  className={`flex items-center justify-between gap-2 rounded-md px-2 py-1.5 text-xs ${
                    config.proxyEnabled ? 'cursor-pointer text-slate-800 hover:bg-white' : 'cursor-not-allowed text-slate-400'
                  }`}
                >
                  <span>استفاده از تنظیمات زیر:</span>
                  <input
                    type="radio"
                    name="psiphon-proxy-mode"
                    data-testid="psiphon-proxy-mode-custom"
                    disabled={!config.proxyEnabled}
                    checked={(config.proxyMode || 'custom') === 'custom'}
                    onChange={() => setConfig((prev) => ({ ...prev, proxyMode: 'custom' }))}
                    className="h-4 w-4 accent-indigo-600 disabled:cursor-not-allowed"
                  />
                </label>
              </div>

              {(() => {
                const customFieldsEnabled = Boolean(config.proxyEnabled) && (config.proxyMode || 'custom') === 'custom';
                const authFieldsEnabled = customFieldsEnabled && Boolean(config.proxyUseAuth);
                return (
                  <div className="space-y-3 border-t border-slate-200 pt-3">
                    <div
                      className={`grid grid-cols-1 gap-3 sm:grid-cols-2 transition-opacity ${
                        customFieldsEnabled ? 'opacity-100' : 'opacity-50'
                      }`}
                    >
                      <div>
                        <label htmlFor="psiphon-proxy-host" className="block text-xs font-medium text-slate-700 mb-1">
                          Host Address (آدرس هاست)
                        </label>
                        <input
                          id="psiphon-proxy-host"
                          type="text"
                          dir="ltr"
                          disabled={!customFieldsEnabled}
                          value={config.proxyHost ?? '127.0.0.1'}
                          placeholder="127.0.0.1"
                          onChange={(e) => setConfig((prev) => ({ ...prev, proxyHost: e.target.value }))}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                        />
                      </div>

                      <div>
                        <label htmlFor="psiphon-proxy-port" className="block text-xs font-medium text-slate-700 mb-1">
                          Port (پورت)
                        </label>
                        <input
                          id="psiphon-proxy-port"
                          type="number"
                          dir="ltr"
                          min={1}
                          max={65535}
                          disabled={!customFieldsEnabled}
                          value={proxyPortInput}
                          placeholder="10808"
                          onChange={(e) => {
                            const val = e.target.value;
                            setProxyPortInput(val);
                            const num = Number(val);
                            setConfig((prev) => ({
                              ...prev,
                              proxyPort: Number.isFinite(num) && num >= 1 && num <= 65535 ? Math.trunc(num) : 10808,
                            }));
                          }}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono tabular-nums text-slate-900 focus:border-indigo-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                        />
                      </div>
                    </div>

                    <label
                      className={`flex items-center justify-between gap-3 pt-1 ${
                        customFieldsEnabled ? 'cursor-pointer text-slate-800' : 'cursor-not-allowed text-slate-400'
                      }`}
                    >
                      <span className="text-xs font-medium">احراز هویت پروکسی (Use proxy authentication)</span>
                      <input
                        type="checkbox"
                        data-testid="psiphon-proxy-auth-toggle"
                        disabled={!customFieldsEnabled}
                        checked={Boolean(config.proxyUseAuth)}
                        onChange={(e) => setConfig((prev) => ({ ...prev, proxyUseAuth: e.target.checked }))}
                        className="h-4 w-4 accent-indigo-600 rounded disabled:cursor-not-allowed"
                      />
                    </label>

                    <div
                      className={`grid grid-cols-1 gap-3 sm:grid-cols-2 transition-opacity ${
                        authFieldsEnabled ? 'opacity-100' : 'opacity-50'
                      }`}
                    >
                      <div>
                        <label htmlFor="psiphon-proxy-user" className="block text-xs font-medium text-slate-700 mb-1">
                          نام کاربری پروکسی (Username)
                        </label>
                        <input
                          id="psiphon-proxy-user"
                          type="text"
                          dir="ltr"
                          disabled={!authFieldsEnabled}
                          value={config.proxyUsername || ''}
                          placeholder="Username"
                          onChange={(e) => setConfig((prev) => ({ ...prev, proxyUsername: e.target.value }))}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                        />
                      </div>

                      <div>
                        <label htmlFor="psiphon-proxy-pass" className="block text-xs font-medium text-slate-700 mb-1">
                          رمز عبور پروکسی (Password)
                        </label>
                        <input
                          id="psiphon-proxy-pass"
                          type="password"
                          dir="ltr"
                          disabled={!authFieldsEnabled}
                          value={config.proxyPassword || ''}
                          placeholder="••••••••"
                          onChange={(e) => setConfig((prev) => ({ ...prev, proxyPassword: e.target.value }))}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                        />
                      </div>

                      <div className="sm:col-span-2">
                        <label htmlFor="psiphon-proxy-domain" className="block text-xs font-medium text-slate-700 mb-1">
                          دامنه پروکسی (اختیاری - Proxy domain)
                        </label>
                        <input
                          id="psiphon-proxy-domain"
                          type="text"
                          dir="ltr"
                          disabled={!authFieldsEnabled}
                          value={config.proxyDomain || ''}
                          placeholder="Domain for proxy authentication"
                          onChange={(e) => setConfig((prev) => ({ ...prev, proxyDomain: e.target.value }))}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none disabled:bg-slate-100 disabled:text-slate-400 disabled:cursor-not-allowed"
                        />
                      </div>
                    </div>
                  </div>
                );
              })()}
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-100 pb-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">پیش‌نمایش پروفایل Psiphon</h2>
              <p className="text-xs text-slate-500">قابل اجرا مستقیم داخل اپلیکیشن اندروید RAM VPN</p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                <span>{copied ? 'کپی شد' : 'کپی'}</span>
              </button>
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>دانلود</span>
              </button>
            </div>
          </div>

          <pre
            dir="ltr"
            className="max-h-[420px] overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
          >
            <code>{profileJson}</code>
          </pre>
        </div>
      </div>
    </section>
  );
}
