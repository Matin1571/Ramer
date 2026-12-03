import { useMemo, useState } from 'react';
import { AlertTriangle, Check, CheckCircle2, Copy, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import type { SafetyGuardrails } from '../types/ramer';
import {
  buildBlackoutDnsBundle,
  DEFAULT_DOMESTIC_RESOLVERS,
  evaluateSafetyGuardrails,
} from '../utils/protocolEngine';

interface BlackoutSafetyProps {
  guardrails: SafetyGuardrails;
  onChangeGuardrails: (next: SafetyGuardrails) => void;
}

export function BlackoutSafety({ guardrails, onChangeGuardrails }: BlackoutSafetyProps) {
  const [tunnelDomain, setTunnelDomain] = useState<string>('t.ramer-dns.org');
  const [resolvers, setResolvers] = useState<string[]>(DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4));
  const [newResolver, setNewResolver] = useState<string>('');
  const [resolverError, setResolverError] = useState<string | null>(null);
  const [qpsPerResolver, setQpsPerResolver] = useState<number>(8);
  const [maxConcurrentPaths, setMaxConcurrentPaths] = useState<number>(4);
  const [fallbackTurnRelay, setFallbackTurnRelay] = useState<string>('turn:relay.ramer-net.org:3478');
  const [copied, setCopied] = useState<boolean>(false);

  const audit = useMemo(
    () => evaluateSafetyGuardrails(guardrails, qpsPerResolver, resolvers.length),
    [guardrails, qpsPerResolver, resolvers.length]
  );

  const dnsBundleJson = useMemo(
    () =>
      JSON.stringify(
        buildBlackoutDnsBundle({
          tunnelDomain,
          resolvers,
          qpsPerResolver,
          maxConcurrentPaths,
          fallbackTurnRelay,
          guardrails,
        }),
        null,
        2
      ),
    [tunnelDomain, resolvers, qpsPerResolver, maxConcurrentPaths, fallbackTurnRelay, guardrails]
  );

  const handleAddResolver = () => {
    const clean = newResolver.trim();
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (!clean || !ipv4Regex.test(clean)) {
      setResolverError('لطفاً یک آدرس IPv4 معتبر برای ریزالور DNS وارد کنید (مثلاً 178.22.122.100).');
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
            حالت بقای قطعی سراسری (Multipath DNS-QUIC) و ممیزی ایمنی
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            هنگام قطع شدید اینترنت (الگوی ۱۸-۱۹ دی) که فقط پورت ۵۳ باز می‌ماند، ترافیک بین چند ریزالور تقسیم می‌شود. تمام پارامترها برای محافظت از باتری گوشی، سیم‌کارت و امنیت دوطرف قفل ایمنی دارند.
          </p>
        </div>
        <div className="text-xs text-slate-600 whitespace-nowrap shrink-0">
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

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        {/* Left: Multipath DNS-QUIC & Safety Toggles */}
        <div className="lg:col-span-6 space-y-6">
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <h2 className="text-base font-semibold text-slate-900 border-b border-slate-100 pb-3">
              ۱. تنظیمات تونل چندمسیره DNS-over-QUIC
            </h2>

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
                  aria-label="افزودن IP ریزالور DNS"
                  value={newResolver}
                  onChange={(e) => setNewResolver(e.target.value)}
                  placeholder="مثلاً 178.22.122.100"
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
                      {ip}:53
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
              ۲. محافظت‌های ایمنی گوشی و طرف مقابل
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
              className="max-h-72 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
            >
              <code>{dnsBundleJson}</code>
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}
