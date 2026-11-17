import { useMemo, useState } from 'react';
import { Check, Copy, Download, KeyRound, ShieldCheck } from 'lucide-react';
import type {
  ThreatRegime,
  WarpAccountCredentials,
  WarpProfileRequest,
  WarpTransportProtocol,
} from '../types/ramer';
import {
  allowedRegimesForProtocol,
  buildWarpMasqueConfig,
  CLEAN_WARP_ENDPOINTS,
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
}

export function WarpStudio({
  regime,
  onChangeRegime,
  credentials,
  onGenerateCredentials,
  isGenerating,
  generationError,
}: WarpStudioProps) {
  const [warpProtocol, setWarpProtocol] = useState<WarpTransportProtocol>('warp');
  const [endpointIp, setEndpointIp] = useState<string>(CLEAN_WARP_ENDPOINTS[0].ip);
  const [endpointPort, setEndpointPort] = useState<number>(443);
  const [preferIpv6, setPreferIpv6] = useState<boolean>(false);
  const [enableCryptoSplit, setEnableCryptoSplit] = useState<boolean>(true);
  const [enableH2Fallback, setEnableH2Fallback] = useState<boolean>(true);
  const [domesticSplitTunnel, setDomesticSplitTunnel] = useState<boolean>(true);
  const [paddingMin, setPaddingMin] = useState<number>(64);
  const [paddingMax, setPaddingMax] = useState<number>(256);
  const [copied, setCopied] = useState<boolean>(false);

  const warpRegimes = allowedRegimesForProtocol('warp');
  const effectiveRegime = normalizeRegimeForProtocol('warp', regime);

  const warpConfigJson = useMemo(() => {
    if (!credentials) return '';
    const req: WarpProfileRequest = {
      regime: effectiveRegime,
      warpProtocol,
      endpointIp,
      endpointPort,
      preferIpv6,
      enableCryptoSplit,
      paddingRange: [paddingMin, Math.max(paddingMin, paddingMax)],
      enableH2Fallback,
      domesticSplitTunnel,
    };
    return JSON.stringify(buildWarpMasqueConfig(credentials, req), null, 2);
  }, [
    credentials,
    effectiveRegime,
    warpProtocol,
    endpointIp,
    endpointPort,
    preferIpv6,
    enableCryptoSplit,
    paddingMin,
    paddingMax,
    enableH2Fallback,
    domesticSplitTunnel,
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
    a.download = `ramer-${warpProtocol}-${effectiveRegime}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeRegimeInfo = REGIME_PROFILES[effectiveRegime];

  return (
    <section aria-labelledby="warp-studio-heading" className="space-y-8">
      <div className="flex flex-col gap-3 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="warp-studio-heading" className="text-2xl font-bold text-slate-900">
            حالت شبکه و اتصال رایگان WARP MASQUE-Chaos
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            برای WARP چهار حالت ضد فیلتر (بهینه همراه اول MCI با بسته‌های t2/t1، DPI عادی، اختلال شدید و قطعی ۱۸-۱۹ دی) به همراه انتخاب پروتکل WARP معمولی یا WARP in WARP (لوکیشن آلمان/اروپا) فعال است.
          </p>
        </div>
        <button
          type="button"
          onClick={onGenerateCredentials}
          disabled={isGenerating}
          className="inline-flex items-center justify-center gap-2 rounded-lg bg-teal-700 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-teal-800 disabled:opacity-60 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2"
        >
          <KeyRound className="h-4 w-4" aria-hidden="true" />
          <span>{isGenerating ? 'در حال تولید کلید...' : 'ساخت کلید و پروفایل رایگان WARP'}</span>
        </button>
      </div>

      {/* WARP Threat Regime Selector: 4 Anti-DPI Modes (MCI, Normal, Severe, Blackout) */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">۱. انتخاب وضعیت فیلترینگ WARP (۴ حالت)</h2>
          <span className="text-xs text-slate-500">استراتژی فعال: {activeRegimeInfo.transportStrategy}</span>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4" role="radiogroup" aria-label="وضعیت شبکه WARP">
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

      {/* Main Split Grid: Configuration Controls + Generated Profile */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-5">
          <div className="space-y-1 border-b border-slate-100 pb-3">
            <h2 className="text-base font-semibold text-slate-900">۲. تنظیمات پروتکل و ضدفیلتر WARP</h2>
            <p className="text-xs text-slate-500">
              انتخاب بین WARP معمولی (تک‌لایه سریع) یا WARP in WARP (دولایه Gool با لوکیشن آلمان/اروپا).
            </p>
          </div>

          <div className="space-y-2">
            <span className="block text-xs font-medium text-slate-700">
              نوع پروتکل WARP
            </span>
            <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="نوع پروتکل WARP">
              <button
                type="button"
                role="radio"
                aria-checked={warpProtocol === 'warp'}
                onClick={() => setWarpProtocol('warp')}
                className={`rounded-lg border px-3 py-2.5 text-right transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 ${
                  warpProtocol === 'warp'
                    ? 'border-teal-700 bg-teal-50/60 text-teal-950'
                    : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300'
                }`}
              >
                <div className="text-xs font-semibold">WARP معمولی (سریع)</div>
                <div className="mt-0.5 text-[11px] text-slate-500">امکان نمایش IP ایران</div>
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={warpProtocol === 'warp-in-warp'}
                onClick={() => setWarpProtocol('warp-in-warp')}
                className={`rounded-lg border px-3 py-2.5 text-right transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 ${
                  warpProtocol === 'warp-in-warp'
                    ? 'border-teal-700 bg-teal-50/60 text-teal-950'
                    : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300'
                }`}
              >
                <div className="text-xs font-semibold">WARP in WARP (آلمان)</div>
                <div className="mt-0.5 text-[11px] text-slate-500">تونل دولایه · خروج آلمان/اروپا</div>
              </button>
            </div>
            <p className="rounded-md border border-slate-100 bg-slate-50 px-3 py-2 text-[11px] leading-relaxed text-slate-600">
              {warpProtocol === 'warp-in-warp'
                ? 'WARP in WARP: ترافیک از لایه دوم تونل Gool عبور کرده و IP خروجی آلمان/اروپا نمایش داده می‌شود (در شبکه همراه اول با t2/t1 و MTU 1200 و در سایر شبکه‌ها با مسیر سریع).'
                : 'WARP معمولی: در شبکه‌های عادی و اختلال شدید از اتصال اصلی و سریع کلاسیک (MTU 1280 / t0) استفاده می‌کند و الگوی t2/t1 فقط روی شبکه اختصاصی همراه اول (MCI) اعمال می‌شود.'}
            </p>
          </div>

          <div className="space-y-3">
            <label htmlFor="warp-endpoint" className="block text-xs font-medium text-slate-700">
              نقطه پایانی تمیز (Clean Cloudflare Anycast)
            </label>
            <select
              id="warp-endpoint"
              dir="ltr"
              value={endpointIp}
              onChange={(e) => {
                const chosen = CLEAN_WARP_ENDPOINTS.find((ep) => ep.ip === e.target.value);
                setEndpointIp(e.target.value);
                if (chosen) {
                  setEndpointPort(chosen.port);
                  setPreferIpv6(chosen.family === 'IPv6');
                }
              }}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 font-mono tabular-nums focus:border-teal-600 focus:outline-none"
            >
              {CLEAN_WARP_ENDPOINTS.map((ep) => (
                <option key={ep.ip} value={ep.ip}>
                  {ep.ip}:{ep.port} — {ep.family} ({ep.label})
                </option>
              ))}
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
                  value={endpointIp}
                  onChange={(e) => setEndpointIp(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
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
                  value={endpointPort}
                  onChange={(e) => setEndpointPort(Number(e.target.value) || 443)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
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
          </div>
        </div>

        {/* Right Result Column */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">پروفایل خروجی Ramer-MASQUE</h2>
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
                <p className="text-sm font-semibold text-slate-900">هنوز پروفایل WARP ساخته نشده است</p>
                <p className="max-w-md text-xs leading-relaxed text-slate-600">
                  با کلیک روی دکمه ساخت کلید، یک جفت‌کلید امن X25519 ساخته و به همراه تنظیمات ضد DPI در قالب استاندارد JSON آماده می‌شود.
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
