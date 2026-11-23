import { useMemo, useState } from 'react';
import { Check, Copy, Download, Globe } from 'lucide-react';
import type {
  PsiphonCdnProvider,
  PsiphonConfig,
  PsiphonDirectProto,
  PsiphonTunnelMode,
  ThreatRegime,
} from '../types/ramer';
import {
  buildPsiphonProfile,
  defaultSniForPsiphonCdnProvider,
  normalizeRegimeForProtocol,
  REGIME_PROFILES,
} from '../utils/protocolEngine';

interface PsiphonStudioProps {
  regime: ThreatRegime;
  onChangeRegime: (regime: ThreatRegime) => void;
}

const TUNNEL_MODES: Array<{ id: PsiphonTunnelMode; title: string; desc: string }> = [
  {
    id: 'auto',
    title: 'هیولا (Beast Auto · ۳۰ Worker)',
    desc: 'رقابت همزمان بین Fastly pypi.org (TLS)، Fastly HTTP بدون SNI (پورت ۸۰)، Akamai و ۷۲ سرور امضاشده',
  },
  {
    id: 'cdn-fronting',
    title: 'CDN Fronting (سبک شیر و خورشید)',
    desc: 'انتخاب دستی شبکه CDN، دامنه SNI (مثل pypi.org یا digikala.com) و اسکن IP لبه تمیز',
  },
  {
    id: 'direct',
    title: 'مستقیم (Direct / SSH / OSSH)',
    desc: 'اتصال مستقیم فقط با زیرپروتکل‌های SSH / OSSH / TLS-OSSH / MEEK / QUIC بدون اسکن CDN',
  },
  {
    id: 'conduit',
    title: 'کاندویت (Conduit P2P)',
    desc: 'استفاده از رله‌های همتا (InProxy WebRTC) و fallback خودکار در اختلال شدید',
  },
];

const DIRECT_PROTOS: Array<{ id: PsiphonDirectProto; label: string }> = [
  { id: 'auto', label: 'Auto (انتخاب هوشمند)' },
  { id: 'ssh', label: 'SSH (تونل استاندارد)' },
  { id: 'ossh', label: 'OSSH (SSH استتارشده ضد DPI)' },
  { id: 'tls-ossh', label: 'TLS-OSSH (پوشش TLS پورت ۴۴۳)' },
  { id: 'meek', label: 'MEEK (شبیه‌سازی ترافیک CDN)' },
  { id: 'quic-obfs', label: 'QUIC-OBFS (مبتنی بر UDP مخفی)' },
];

const CDN_PROVIDERS: Array<{ id: PsiphonCdnProvider; label: string }> = [
  { id: 'auto', label: 'خودکار شیر و خورشید (Fastly pypi.org + No SNI + Akamai)' },
  { id: 'fastly-pypi', label: 'Fastly + pypi.org TLS Split (روش اصلی شیر و خورشید)' },
  { id: 'fastly-http', label: 'Fastly HTTP بدون SNI (پورت ۸۰ ضد فیلتر)' },
  { id: 'akamai', label: 'Akamai Clean Edge + SNI بومی (digikala.com)' },
  { id: 'cloudfront', label: 'Amazon CloudFront + Edge تمیز' },
  { id: 'cloudflare', label: 'Cloudflare / Fastly Combined' },
];

const PSIPHON_REGIME_NOTES: Partial<Record<ThreatRegime, string>> = {
  standard: 'اتصال سریع با هسته مستقیم Psiphon (۳۰ Worker همزمان) و بدون تقطیع سنگین.',
  normal: 'Multi-DNS ضد مسموم‌سازی + تقطیع ملایم رکوردهای TLS برای عبور از فیلترینگ SNI.',
  severe: 'حالت Beast + ارتقای :80 FRONTED-MEEK-HTTP به pypi.org TLS یا HTTP No-SNI و تست Edge تمیز.',
  blackout: 'حداکثر تقطیع رکورد TLS + رقابت همزمان Fastly pypi.org، پورت ۸۰ بدون SNI و Akamai در اختلال ۱۸-۱۹ دی.',
};

export function PsiphonStudio({ regime, onChangeRegime }: PsiphonStudioProps) {
  const [config, setConfig] = useState<PsiphonConfig>({
    tunnelMode: 'auto',
    directProto: 'auto',
    region: 'auto',
    cdnProvider: 'auto',
    cdnHost: 'pypi.org',
    cdnEdgeIps: '',
    sshEndpoint: '',
    sshUser: '',
    sshPass: '',
    domesticSplitTunnel: true,
  });
  const [copied, setCopied] = useState(false);

  const effectiveRegime = normalizeRegimeForProtocol('psiphon', regime);

  const profileJson = useMemo(
    () => JSON.stringify(buildPsiphonProfile(config, effectiveRegime), null, 2),
    [config, effectiveRegime]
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
            پروتکل رایگان سایفون (موتور Beast + CDN Fronting شیر و خورشید)
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            بازطراحی کامل سایفون با Controller بومی ۳۰ Worker، ۷۲ سرور امضاشده داخلی، ارتقای مسیر :80 به Fastly TLS (pypi.org) و HTTP بدون SNI، پشتیبانی از Akamai بومی و جداسازی کامل تنظیمات هر حالت تونل.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 rounded-lg border border-indigo-200 bg-indigo-50 px-3.5 py-2 text-xs font-semibold text-indigo-800 shrink-0">
          <Globe className="h-4 w-4" aria-hidden="true" />
          <span>Beast Mode (30 Workers) + Fastly pypi.org</span>
        </div>
      </div>

      {/* All 4 Threat Regimes supported for Psiphon */}
      <div className="space-y-3">
        <h2 className="text-sm font-semibold text-slate-900">۱. وضعیت شبکه برای Psiphon (۴ حالت ضد DPI)</h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {(['standard', 'normal', 'severe', 'blackout'] as ThreatRegime[]).map((key) => {
            const item = REGIME_PROFILES[key];
            const selected = effectiveRegime === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => onChangeRegime(key)}
                className={`rounded-lg border p-3.5 text-right transition-colors ${
                  selected ? 'border-indigo-600 bg-indigo-50/50' : 'border-slate-200 bg-white hover:border-slate-300'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-slate-900">{item.title}</span>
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

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <div className="lg:col-span-6 rounded-lg border border-slate-200 bg-white p-5 space-y-5">
          <h2 className="text-base font-semibold text-slate-900 border-b border-slate-100 pb-3">
            ۲. انتخاب حالت تونل Psiphon
          </h2>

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
              <option value="auto">خودکار (سریع‌ترین)</option>
              <option value="de">آلمان (DE)</option>
              <option value="nl">هلند (NL)</option>
              <option value="us">آمریکا (US)</option>
              <option value="gb">انگلیس (UK)</option>
              <option value="sg">سنگاپور (SG)</option>
              <option value="jp">ژاپن (JP)</option>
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

          {config.tunnelMode === 'direct' && (
            <div data-testid="psiphon-direct-section" className="space-y-4 rounded-lg border border-slate-200 bg-slate-50/70 p-4">
              <div>
                <label htmlFor="psiphon-direct-proto" className="block text-xs font-medium text-slate-700 mb-1.5">
                  زیرپروتکل Direct (SSH / OSSH / MEEK / QUIC)
                </label>
                <select
                  id="psiphon-direct-proto"
                  value={config.directProto}
                  onChange={(e) =>
                    setConfig((prev) => ({ ...prev, directProto: e.target.value as PsiphonDirectProto }))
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

              <div className="space-y-3 border-t border-slate-200 pt-3">
                <div className="text-xs font-semibold text-slate-800">
                  سرور SSH / OSSH شخصی (اختیاری — برای هسته رایگان خالی بگذارید)
                </div>
                <input
                  id="psiphon-ssh-endpoint"
                  type="text"
                  dir="ltr"
                  value={config.sshEndpoint}
                  onChange={(e) => setConfig((prev) => ({ ...prev, sshEndpoint: e.target.value }))}
                  placeholder="203.0.113.10:443"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none"
                />
                <div className="grid grid-cols-2 gap-3">
                  <input
                    id="psiphon-ssh-user"
                    type="text"
                    dir="ltr"
                    value={config.sshUser}
                    onChange={(e) => setConfig((prev) => ({ ...prev, sshUser: e.target.value }))}
                    placeholder="SSH Username"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none"
                  />
                  <input
                    id="psiphon-ssh-pass"
                    type="password"
                    dir="ltr"
                    value={config.sshPass}
                    onChange={(e) => setConfig((prev) => ({ ...prev, sshPass: e.target.value }))}
                    placeholder="SSH Password"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 focus:border-indigo-600 focus:outline-none"
                  />
                </div>
              </div>
            </div>
          )}

          {(config.tunnelMode === 'auto' || config.tunnelMode === 'conduit') && (
            <div data-testid="psiphon-auto-summary" className="rounded-lg border border-indigo-100 bg-indigo-50/50 p-3.5 text-xs leading-relaxed text-indigo-900">
              {config.tunnelMode === 'conduit'
                ? 'در حالت Conduit تمام تمرکز روی رله‌های همتا (InProxy WebRTC) و fallback به مسیرهای Fronted-Meek است؛ نیازی به وارد کردن IP یا SSH نیست.'
                : 'در حالت هیولا (Beast Auto)، ۳۰ ریس همزمان بین مسیرهای Fastly TLS (pypi.org)، HTTP بدون SNI روی پورت ۸۰ و Akamai مسابقه می‌دهند تا سریع‌ترین مسیر خودکار وصل شود.'}
            </div>
          )}

          <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={config.domesticSplitTunnel}
              onChange={(e) => setConfig((prev) => ({ ...prev, domesticSplitTunnel: e.target.checked }))}
              className="h-4 w-4 accent-indigo-600 rounded"
            />
            <span>عبور مستقیم سایت‌ها و بانک‌های ایرانی (.ir و شاپرک)</span>
          </label>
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
