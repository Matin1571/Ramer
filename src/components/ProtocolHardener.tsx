import { useState } from 'react';
import { Check, Copy, RefreshCw, Shield } from 'lucide-react';
import type { HardenerOptions, LegacyServerInput, ThreatRegime } from '../types/ramer';
import {
  buildHardenedProxyConfig,
  buildLegacyWrapBundle,
  parseProxyUri,
  validateLegacyServerInput,
} from '../utils/protocolEngine';

interface ProtocolHardenerProps {
  regime: ThreatRegime;
}

const SAMPLE_VLESS_URI =
  'vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#Ramer-Edge';

export function ProtocolHardener({ regime }: ProtocolHardenerProps) {
  const [subMode, setSubMode] = useState<'v2ray' | 'ikev2'>('v2ray');

  // V2Ray / Xray state
  const [rawUri, setRawUri] = useState<string>('');
  const [hardenerMode, setHardenerMode] = useState<HardenerOptions['mode']>('asymmetric-split');
  const [customSni, setCustomSni] = useState<string>('');
  const [fragmentPackets, setFragmentPackets] = useState<boolean>(false);
  const [randomizeSessionPath, setRandomizeSessionPath] = useState<boolean>(false);
  const [domesticSplitTunnel, setDomesticSplitTunnel] = useState<boolean>(true);
  const [v2rayError, setV2rayError] = useState<string | null>(null);
  const [hardenedJson, setHardenedJson] = useState<string>('');

  // IKEv2 state (L2TP removed completely)
  const [legacyInput, setLegacyInput] = useState<LegacyServerInput>({
    protocol: 'ikev2',
    host: '',
    port: 4500,
    serverIdentity: '',
    username: '',
    psk: '',
    bridgeDomain: 'cdn.ramer-bridge.org',
    bridgePort: 443,
  });
  const [legacyError, setLegacyError] = useState<string | null>(null);
  const [legacyOutput, setLegacyOutput] = useState<{
    serverScript: string;
    clientConfig: string;
  } | null>(null);

  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleTransformV2ray = () => {
    const res = parseProxyUri(rawUri);
    if (!res.ok) {
      setV2rayError(res.error);
      setHardenedJson('');
      return;
    }
    setV2rayError(null);
    const out = buildHardenedProxyConfig(res.parsed, {
      regime,
      mode: hardenerMode,
      fragmentPackets,
      randomizeSessionPath,
      domesticSplitTunnel,
      customSni,
    });
    setHardenedJson(JSON.stringify(out, null, 2));
  };

  const handleLoadSampleUri = () => {
    setRawUri(SAMPLE_VLESS_URI);
    setV2rayError(null);
  };

  const handleGenerateLegacyWrap = () => {
    const err = validateLegacyServerInput(legacyInput);
    if (err) {
      setLegacyError(err);
      setLegacyOutput(null);
      return;
    }
    setLegacyError(null);
    const bundle = buildLegacyWrapBundle(legacyInput);
    setLegacyOutput({
      serverScript: bundle.serverScript,
      clientConfig: JSON.stringify(bundle.clientBridgeConfig, null, 2),
    });
  };

  const handleLoadSampleLegacy = () => {
    setLegacyInput({
      protocol: 'ikev2',
      host: '198.51.100.42',
      port: 4500,
      serverIdentity: 'vpn.ramer-bridge.org',
      username: 'ramer_user',
      psk: 'RamerStrongPSK#2026',
      bridgeDomain: 'assets.ramer-bridge.org',
      bridgePort: 443,
    });
    setLegacyError(null);
  };

  const copyText = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  return (
    <section aria-labelledby="hardener-heading" className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="hardener-heading" className="text-2xl font-bold text-slate-900">
            مبدل مقاوم‌سازی V2Ray و پل سرورهای IKEv2
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            لینک‌های عادی VLESS/VMess/Trojan را به کانال نامتقارن Split-Plane و XHTTP تبدیل کنید یا سرورهای IKEv2 را با Server Identity مشخص در پوشش نامرئی TLS بسته‌بندی کنید.
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-1 shrink-0">
          <button
            type="button"
            onClick={() => setSubMode('v2ray')}
            className={`rounded-md px-4 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
              subMode === 'v2ray' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            V2Ray / Xray
          </button>
          <button
            type="button"
            onClick={() => setSubMode('ikev2')}
            className={`rounded-md px-4 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
              subMode === 'ikev2' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            پل IKEv2
          </button>
        </div>
      </div>

      {subMode === 'v2ray' ? (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
          <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">ورودی لینک کانفیگ</h2>
              <button
                type="button"
                onClick={handleLoadSampleUri}
                className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
              >
                بارگذاری نمونه VLESS
              </button>
            </div>

            <div>
              <label htmlFor="proxy-uri-input" className="block text-xs font-medium text-slate-700 mb-1.5">
                لینک ورودی (<span dir="ltr" className="font-mono">vless / vmess / trojan / ss</span>)
              </label>
              <textarea
                id="proxy-uri-input"
                dir="ltr"
                rows={4}
                value={rawUri}
                onChange={(e) => setRawUri(e.target.value)}
                placeholder="vless://uuid@host:443?security=tls&sni=example.com#tag"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="hardener-mode" className="block text-xs font-medium text-slate-700 mb-1.5">
                روش ضد DPI خروجی
              </label>
              <select
                id="hardener-mode"
                value={hardenerMode}
                onChange={(e) => setHardenerMode(e.target.value as HardenerOptions['mode'])}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-teal-600 focus:outline-none"
              >
                <option value="asymmetric-split">تونل نامتقارن Split-Plane (جداسازی رفت و برگشت)</option>
                <option value="xhttp-reality">XHTTP (SplitHTTP) + TLS Record Fragment</option>
                <option value="cdn-ech">CDN + Encrypted Client Hello (ECH + PQ)</option>
              </select>
            </div>

            <div>
              <label htmlFor="custom-sni" className="block text-xs font-medium text-slate-700 mb-1.5">
                جایگزینی SNI تمیز (اختیاری)
              </label>
              <input
                id="custom-sni"
                type="text"
                dir="ltr"
                value={customSni}
                onChange={(e) => setCustomSni(e.target.value)}
                placeholder="مثلاً cdn.example.org"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div className="space-y-2.5 border-t border-slate-100 pt-3">
              <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={fragmentPackets}
                  onChange={(e) => setFragmentPackets(e.target.checked)}
                  className="h-4 w-4 accent-teal-700 rounded"
                />
                <span>تکه‌تکه‌سازی رکورد TLS (مقاوم در برابر DPI خطی)</span>
              </label>
              <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={randomizeSessionPath}
                  onChange={(e) => setRandomizeSessionPath(e.target.checked)}
                  className="h-4 w-4 accent-teal-700 rounded"
                />
                <span>حذف مسیرهای پیش‌فرض قابل شناسایی در XHTTP</span>
              </label>
              <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={domesticSplitTunnel}
                  onChange={(e) => setDomesticSplitTunnel(e.target.checked)}
                  className="h-4 w-4 accent-teal-700 rounded"
                />
                <span>عبور مستقیم دامنه‌های داخلی (.ir و شاپرک)</span>
              </label>
            </div>

            {v2rayError && (
              <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                {v2rayError}
              </div>
            )}

            <button
              type="button"
              onClick={handleTransformV2ray}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 transition-colors"
            >
              <RefreshCw className="h-4 w-4" aria-hidden="true" />
              <span>تبدیل به کانفیگ مقاوم Ramer</span>
            </button>
          </div>

          <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">خروجی JSON مقاوم‌شده</h2>
                <p className="text-xs text-slate-500">سازگار با هسته Ramer، Xray-core و کلاینت‌های XHTTP</p>
              </div>
              {hardenedJson && (
                <button
                  type="button"
                  onClick={() => copyText('v2ray', hardenedJson)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  {copiedKey === 'v2ray' ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                  <span>{copiedKey === 'v2ray' ? 'کپی شد' : 'کپی JSON'}</span>
                </button>
              )}
            </div>

            {!hardenedJson ? (
              <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50/70 px-6 py-14 text-center space-y-2">
                <Shield className="h-7 w-7 text-slate-400" aria-hidden="true" />
                <p className="text-sm font-medium text-slate-800">لینک کانفیگ خود را وارد و تبدیل کنید</p>
                <p className="max-w-md text-xs text-slate-500">
                  در حالت Asymmetric Split-Plane، مسیر ارسال درخواست‌های کوچک و دریافت داده‌های حجیم از هم جدا می‌شوند تا الگوریتم تحلیل ترافیک نتواند جلسه را تشخیص دهد.
                </p>
              </div>
            ) : (
              <pre
                dir="ltr"
                className="max-h-[450px] overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
              >
                <code>{hardenedJson}</code>
              </pre>
            )}
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
          <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">مشخصات سرور IKEv2</h2>
              <button
                type="button"
                onClick={handleLoadSampleLegacy}
                className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
              >
                پر کردن نمونه تستی
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <span className="block text-xs font-medium text-slate-700 mb-1">پروتکل</span>
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-semibold text-teal-800">
                  IKEv2 (UDP 500/4500)
                </div>
              </div>
              <div>
                <label htmlFor="legacy-port" className="block text-xs font-medium text-slate-700 mb-1">
                  پورت سرویس
                </label>
                <input
                  id="legacy-port"
                  type="number"
                  dir="ltr"
                  value={legacyInput.port}
                  onChange={(e) =>
                    setLegacyInput((prev) => ({ ...prev, port: Number(e.target.value) || 4500 }))
                  }
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="legacy-host" className="block text-xs font-medium text-slate-700 mb-1">
                آدرس IP یا دامنه سرور IKEv2
              </label>
              <input
                id="legacy-host"
                type="text"
                dir="ltr"
                value={legacyInput.host}
                onChange={(e) => setLegacyInput((prev) => ({ ...prev, host: e.target.value }))}
                placeholder="198.51.100.42"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ikev2-server-identity" className="block text-xs font-medium text-slate-700 mb-1">
                Server Identity (شناسه سرور IKEv2)
              </label>
              <input
                id="ikev2-server-identity"
                type="text"
                dir="ltr"
                value={legacyInput.serverIdentity}
                onChange={(e) => setLegacyInput((prev) => ({ ...prev, serverIdentity: e.target.value }))}
                placeholder="vpn.example.com"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="legacy-user" className="block text-xs font-medium text-slate-700 mb-1">
                  نام کاربری
                </label>
                <input
                  id="legacy-user"
                  type="text"
                  dir="ltr"
                  value={legacyInput.username}
                  onChange={(e) => setLegacyInput((prev) => ({ ...prev, username: e.target.value }))}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="legacy-psk" className="block text-xs font-medium text-slate-700 mb-1">
                  کلید PSK / رمز
                </label>
                <input
                  id="legacy-psk"
                  type="password"
                  dir="ltr"
                  value={legacyInput.psk}
                  onChange={(e) => setLegacyInput((prev) => ({ ...prev, psk: e.target.value }))}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3 border-t border-slate-100 pt-3">
              <div className="col-span-2">
                <label htmlFor="bridge-domain" className="block text-xs font-medium text-slate-700 mb-1">
                  دامنه پوشش TLS (Bridge)
                </label>
                <input
                  id="bridge-domain"
                  type="text"
                  dir="ltr"
                  value={legacyInput.bridgeDomain}
                  onChange={(e) => setLegacyInput((prev) => ({ ...prev, bridgeDomain: e.target.value }))}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="bridge-port" className="block text-xs font-medium text-slate-700 mb-1">
                  پورت پل
                </label>
                <input
                  id="bridge-port"
                  type="number"
                  dir="ltr"
                  value={legacyInput.bridgePort}
                  onChange={(e) =>
                    setLegacyInput((prev) => ({ ...prev, bridgePort: Number(e.target.value) || 443 }))
                  }
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>

            {legacyError && (
              <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                {legacyError}
              </div>
            )}

            <button
              type="button"
              onClick={handleGenerateLegacyWrap}
              className="w-full rounded-lg bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 transition-colors"
            >
              ساخت پل پوششی IKEv2-Wrap
            </button>
          </div>

          <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">خروجی اسکریپت سرور و کلاینت IKEv2-Wrap</h2>
              <p className="text-xs text-slate-500">
                هدرهای IKEv2 روی شبکه دیده نمی‌شوند و با Server Identity دلخواه داخل XHTTP-TLS روی پورت ۴۴۳ منتقل می‌شوند.
              </p>
            </div>

            {!legacyOutput ? (
              <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50/70 px-6 py-14 text-center space-y-2">
                <p className="text-sm font-medium text-slate-800">مشخصات سرور IKEv2 و Server Identity را وارد کنید</p>
                <p className="text-xs text-slate-500">
                  این ماژول هم اسکریپت ایمن نصب پل روی سرور و هم فایل تنظیم کلاینت را بدون نیاز به تغییر کرنل تولید می‌کند.
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-800">۱. اسکریپت پل سمت سرور (install-ikev2-wrap.sh)</span>
                    <button
                      type="button"
                      onClick={() => copyText('legacy-srv', legacyOutput.serverScript)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:underline"
                    >
                      {copiedKey === 'legacy-srv' ? 'کپی شد' : 'کپی اسکریپت'}
                    </button>
                  </div>
                  <pre dir="ltr" className="max-h-52 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-3 text-xs text-slate-100 font-mono">
                    <code>{legacyOutput.serverScript}</code>
                  </pre>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-800">۲. تنظیمات کلاینت Ramer (ikev2-client.json)</span>
                    <button
                      type="button"
                      onClick={() => copyText('legacy-cli', legacyOutput.clientConfig)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:underline"
                    >
                      {copiedKey === 'legacy-cli' ? 'کپی شد' : 'کپی JSON'}
                    </button>
                  </div>
                  <pre dir="ltr" className="max-h-52 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-3 text-xs text-slate-100 font-mono">
                    <code>{legacyOutput.clientConfig}</code>
                  </pre>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
