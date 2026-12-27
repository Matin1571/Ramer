import { useEffect, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Compass,
  Minus,
  Moon,
  Plus,
  Power,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Sun,
} from 'lucide-react';
import {
  ConnectOrbCanvas,
  type OrbPreviewState,
  type PreviewProtocolKey,
} from './ConnectOrbCanvas';
import { GlobeCanvas } from './GlobeCanvas';

interface DestinationPreset {
  code: string;
  name: string;
  flag: string;
  lat: number;
  lon: number;
  pingMs: number;
}

const DESTINATIONS: DestinationPreset[] = [
  { code: 'DE', name: 'آلمان', flag: '🇩🇪', lat: 51.17, lon: 10.45, pingMs: 58 },
  { code: 'NL', name: 'هلند', flag: '🇳🇱', lat: 52.13, lon: 5.29, pingMs: 62 },
  { code: 'GB', name: 'بریتانیا', flag: '🇬🇧', lat: 55.38, lon: -3.44, pingMs: 74 },
  { code: 'FR', name: 'فرانسه', flag: '🇫🇷', lat: 46.23, lon: 2.21, pingMs: 69 },
  { code: 'CH', name: 'سوئیس', flag: '🇨🇭', lat: 46.82, lon: 8.23, pingMs: 64 },
  { code: 'TR', name: 'ترکیه', flag: '🇹🇷', lat: 38.96, lon: 35.24, pingMs: 41 },
  { code: 'US', name: 'آمریکا', flag: '🇺🇸', lat: 39.83, lon: -98.58, pingMs: 142 },
  { code: 'CA', name: 'کانادا', flag: '🇨🇦', lat: 56.13, lon: -106.35, pingMs: 149 },
  { code: 'JP', name: 'ژاپن', flag: '🇯🇵', lat: 36.2, lon: 138.25, pingMs: 168 },
  { code: 'SG', name: 'سنگاپور', flag: '🇸🇬', lat: 1.35, lon: 103.82, pingMs: 121 },
];

const PROTOCOL_OPTIONS: Array<{ id: PreviewProtocolKey; label: string }> = [
  { id: 'aether', label: 'Aether' },
  { id: 'firefox', label: 'Firefox' },
  { id: 'psiphon', label: 'Psiphon' },
  { id: 'tor', label: 'Tor' },
  { id: 'v2ray', label: 'V2Ray' },
  { id: 'ikev2', label: 'IKEv2' },
  { id: 'dns', label: 'DNS' },
];

function formatTimer(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return [h, m, s].map((v) => String(v).padStart(2, '0')).join(':');
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function DesignPreview() {
  const [orbState, setOrbState] = useState<OrbPreviewState>('disconnected');
  const [protocol, setProtocol] = useState<PreviewProtocolKey>('aether');
  const [isDay, setIsDay] = useState(false);
  const [dest, setDest] = useState<DestinationPreset>(DESTINATIONS[0]);
  const [focusMode, setFocusMode] = useState<'route' | 'caspian'>('route');
  const [zoom, setZoom] = useState(1.0);
  const [resetSignal, setResetSignal] = useState(0);

  const [burstKey, setBurstKey] = useState(0);
  const [recoilKey, setRecoilKey] = useState(0);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [downBytes, setDownBytes] = useState(0);
  const [upBytes, setUpBytes] = useState(0);
  const [buttonPop, setButtonPop] = useState(false);

  const connectTimerRef = useRef<number | null>(null);
  const popTimerRef = useRef<number | null>(null);
  const replayTimerRef = useRef<number | null>(null);

  const clearAllTimers = () => {
    if (connectTimerRef.current !== null) {
      window.clearTimeout(connectTimerRef.current);
      connectTimerRef.current = null;
    }
    if (popTimerRef.current !== null) {
      window.clearTimeout(popTimerRef.current);
      popTimerRef.current = null;
    }
    if (replayTimerRef.current !== null) {
      window.clearTimeout(replayTimerRef.current);
      replayTimerRef.current = null;
    }
  };

  useEffect(() => {
    return () => clearAllTimers();
  }, []);

  useEffect(() => {
    if (orbState !== 'connected') {
      setElapsedSec(0);
      setDownBytes(0);
      setUpBytes(0);
      return;
    }
    const id = window.setInterval(() => {
      setElapsedSec((prev) => prev + 1);
      setDownBytes((prev) => prev + 480_000 + Math.random() * 1_650_000);
      setUpBytes((prev) => prev + 110_000 + Math.random() * 380_000);
    }, 1000);
    return () => window.clearInterval(id);
  }, [orbState]);

  const startDemoConnect = () => {
    clearAllTimers();
    setOrbState('connecting');
    connectTimerRef.current = window.setTimeout(() => {
      connectTimerRef.current = null;
      setOrbState('connected');
      setBurstKey((k) => k + 1);
      setButtonPop(true);
      popTimerRef.current = window.setTimeout(() => {
        popTimerRef.current = null;
        setButtonPop(false);
      }, 520);
    }, 2200);
  };

  const handleToggleConnect = () => {
    if (orbState === 'disconnected') {
      startDemoConnect();
    } else {
      clearAllTimers();
      setButtonPop(false);
      setOrbState('disconnected');
      setRecoilKey((k) => k + 1);
    }
  };

  const handleReplay = () => {
    clearAllTimers();
    setButtonPop(false);
    setOrbState('disconnected');
    setRecoilKey((k) => k + 1);
    replayTimerRef.current = window.setTimeout(() => {
      replayTimerRef.current = null;
      startDemoConnect();
    }, 260);
  };

  const handleSelectDest = (preset: DestinationPreset) => {
    setDest(preset);
    setFocusMode('route');
    setZoom(1.0);
    setResetSignal((s) => s + 1);
  };

  const handleInspectCaspian = () => {
    setFocusMode('caspian');
    setZoom(2.15);
    setResetSignal((s) => s + 1);
  };

  const protoLabel = PROTOCOL_OPTIONS.find((p) => p.id === protocol)?.label ?? 'Aether';

  const coreButtonClass =
    orbState === 'connected'
      ? 'bg-gradient-to-br from-emerald-500 via-teal-600 to-emerald-700 text-white shadow-[0_12px_36px_rgba(16,185,129,0.48)] border-emerald-300/60'
      : orbState === 'connecting'
        ? 'bg-gradient-to-br from-amber-500 via-orange-500 to-amber-600 text-white shadow-[0_12px_34px_rgba(245,158,11,0.45)] border-amber-200/70'
        : isDay
          ? 'bg-gradient-to-br from-white via-sky-50 to-slate-100 text-slate-900 shadow-[0_12px_30px_rgba(2,132,199,0.2)] border-sky-200'
          : 'bg-gradient-to-br from-slate-800 via-slate-900 to-slate-950 text-slate-50 shadow-[0_14px_38px_rgba(2,6,23,0.75)] border-sky-400/35';

  const phoneShellBg = isDay
    ? 'bg-gradient-to-b from-slate-50 via-sky-50/70 to-emerald-50/50 border-slate-300 text-slate-900'
    : 'bg-gradient-to-b from-[#071122] via-[#050C1B] to-[#08152A] border-slate-700/80 text-slate-100';

  const heroCardBg =
    orbState === 'connected'
      ? isDay
        ? 'bg-gradient-to-b from-emerald-50/90 to-white border-emerald-200'
        : 'bg-gradient-to-b from-emerald-950/50 to-slate-900/70 border-emerald-500/30'
      : isDay
        ? 'bg-white/85 border-slate-200'
        : 'bg-slate-900/60 border-slate-700/60';

  return (
    <section
      aria-label="پیش‌نمایش زنده انیمیشن اتصال و کره زمین"
      className="space-y-6"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between border-b border-slate-200 pb-4">
        <div className="space-y-1">
          <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900">
            پیش‌نمایش زنده طراحی اتصال و کره زمین
          </h1>
          <p className="text-xs sm:text-sm text-slate-600">
            حالت نمایشی طراحی — اتصال واقعی در مرورگر برقرار نمی‌شود؛ می‌توانید انیمیشن «اتصال» و کره زمین را مستقیم بررسی کنید.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsDay((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap"
          >
            {isDay ? (
              <>
                <Moon className="h-3.5 w-3.5 text-indigo-600" aria-hidden="true" />
                حالت شب
              </>
            ) : (
              <>
                <Sun className="h-3.5 w-3.5 text-amber-500" aria-hidden="true" />
                حالت روز
              </>
            )}
          </button>
          <button
            type="button"
            onClick={handleReplay}
            className="inline-flex items-center gap-1.5 rounded-lg border border-teal-200 bg-teal-50 px-3 py-1.5 text-xs font-semibold text-teal-800 hover:bg-teal-100 whitespace-nowrap"
          >
            <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            تکرار انیمیشن
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Interactive Phone Hero Connection Simulator */}
        <div className="lg:col-span-5 flex flex-col items-center">
          <div
            data-testid="phone-preview-shell"
            className={`w-full max-w-[380px] rounded-[2rem] border p-4 sm:p-5 shadow-xl transition-colors duration-300 ${phoneShellBg}`}
          >
            {/* Minimal Phone Header */}
            <div className="flex items-center justify-between px-1 pb-3 text-[11px] font-medium opacity-80">
              <span className="font-bold tracking-tight">RAM VPN</span>
              <span dir="ltr" className="font-mono text-[10px]">
                {protoLabel} · DEMO
              </span>
            </div>

            {/* Hero Connection Card */}
            <div className={`rounded-3xl border p-4 flex flex-col items-center transition-colors duration-300 ${heroCardBg}`}>
              <div className="relative flex items-center justify-center" style={{ width: 284, height: 284 }}>
                <ConnectOrbCanvas
                  state={orbState}
                  protocol={protocol}
                  isDay={isDay}
                  burstKey={burstKey}
                  recoilKey={recoilKey}
                  size={284}
                />
                <button
                  type="button"
                  onClick={handleToggleConnect}
                  data-testid="demo-connect-button"
                  aria-label={
                    orbState === 'disconnected'
                      ? 'شروع اتصال نمایشی'
                      : orbState === 'connecting'
                        ? 'لغو اتصال نمایشی'
                        : 'قطع اتصال نمایشی'
                  }
                  className={`absolute flex flex-col items-center justify-center rounded-full border-2 cursor-pointer transition-all duration-300 focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-teal-400/60 ${coreButtonClass} ${
                    buttonPop ? 'scale-105' : 'scale-100 hover:scale-[1.03] active:scale-95'
                  }`}
                  style={{ width: 156, height: 156 }}
                >
                  <Power
                    className={`h-11 w-11 transition-transform duration-300 ${
                      orbState === 'connecting'
                        ? 'animate-pulse text-amber-100'
                        : orbState === 'connected'
                          ? 'text-emerald-100'
                          : isDay
                            ? 'text-sky-600'
                            : 'text-sky-300'
                    }`}
                    aria-hidden="true"
                  />
                  <span className="mt-1.5 text-sm font-bold whitespace-nowrap">
                    {orbState === 'disconnected'
                      ? 'اتصال'
                      : orbState === 'connecting'
                        ? 'لغو'
                        : 'قطع اتصال'}
                  </span>
                </button>
              </div>

              {/* Status readout */}
              <div className="mt-1 text-center space-y-1.5">
                <p
                  data-testid="demo-status-text"
                  className={`text-sm font-bold ${
                    orbState === 'connected'
                      ? isDay
                        ? 'text-emerald-700'
                        : 'text-emerald-300'
                      : ''
                  }`}
                >
                  {orbState === 'connected'
                    ? `متصل و ایمن (${protoLabel})`
                    : orbState === 'connecting'
                      ? `در حال اتصال به ${protoLabel}…`
                      : `آماده اتصال (${protoLabel})`}
                </p>

                {orbState === 'connected' && (
                  <div className="flex flex-wrap items-center justify-center gap-2 pt-0.5">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 text-xs font-medium ${
                        isDay
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                          : 'border-emerald-500/40 bg-emerald-950/60 text-emerald-200'
                      }`}
                    >
                      <span aria-hidden="true">{dest.flag}</span>
                      <span>{dest.name}</span>
                      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    </span>
                    <span dir="ltr" className="font-mono text-xs opacity-80">
                      {formatTimer(elapsedSec)} · {dest.pingMs} ms
                    </span>
                  </div>
                )}
              </div>

              {/* Traffic Telemetry Strip */}
              <div
                className={`mt-4 grid w-full grid-cols-2 gap-2 border-t pt-3 text-xs ${
                  isDay ? 'border-slate-200 text-slate-700' : 'border-slate-700/60 text-slate-300'
                }`}
              >
                <div className="flex items-center justify-center gap-1.5">
                  <ArrowDown className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
                  <span dir="ltr" className="font-mono font-semibold">
                    {formatBytes(downBytes)}
                  </span>
                </div>
                <div className="flex items-center justify-center gap-1.5">
                  <ArrowUp className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                  <span dir="ltr" className="font-mono font-semibold">
                    {formatBytes(upBytes)}
                  </span>
                </div>
              </div>
            </div>

            {/* Protocol Palette Switcher */}
            <div className="mt-4 space-y-2">
              <div className="flex items-center justify-between text-[11px] font-semibold opacity-75 px-0.5">
                <span>رنگ‌بندی پروتکل</span>
                <span className="font-mono" dir="ltr">
                  {protoLabel}
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {PROTOCOL_OPTIONS.map((opt) => {
                  const active = protocol === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setProtocol(opt.id)}
                      className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition-colors whitespace-nowrap ${
                        active
                          ? 'bg-teal-600 text-white'
                          : isDay
                            ? 'bg-white text-slate-700 border border-slate-200 hover:bg-slate-100'
                            : 'bg-slate-800/80 text-slate-200 border border-slate-700 hover:bg-slate-700'
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>

        {/* Right: Upgraded Interactive 3D Globe Showcase */}
        <div className="lg:col-span-7 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5">
              <h2 className="text-base font-bold text-slate-900">
                کره زمین سه‌بعدی با مرزهای دقیق
              </h2>
              <p className="text-xs text-slate-600">
                بکشید تا بچرخد · دو انگشت یا اسکرول برای زوم و برگشت · دابل‌کلیک برای بازنشانی مرکز
              </p>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={handleInspectCaspian}
                data-testid="globe-caspian-preset"
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-semibold border whitespace-nowrap transition-colors ${
                  focusMode === 'caspian'
                    ? 'border-sky-500 bg-sky-600 text-white'
                    : 'border-sky-200 bg-sky-50 text-sky-800 hover:bg-sky-100'
                }`}
              >
                <Compass className="h-3.5 w-3.5" aria-hidden="true" />
                ایران و دریای کاسپین
              </button>
              <button
                type="button"
                aria-label="بزرگ‌نمایی کره"
                onClick={() => setZoom((z) => Math.min(3.2, Number((z + 0.35).toFixed(2))))}
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
              >
                <Plus className="h-4 w-4" aria-hidden="true" />
              </button>
              <button
                type="button"
                aria-label="کوچک‌نمایی کره"
                onClick={() => setZoom((z) => Math.max(1.0, Number((z - 0.35).toFixed(2))))}
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
              >
                <Minus className="h-4 w-4" aria-hidden="true" />
              </button>
              <button
                type="button"
                aria-label="بازنشانی نمای کره"
                onClick={() => {
                  setFocusMode('route');
                  setZoom(1.0);
                  setResetSignal((s) => s + 1);
                }}
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>

          <GlobeCanvas
            destCode={dest.code}
            destLat={dest.lat}
            destLon={dest.lon}
            isDay={isDay}
            focusMode={focusMode}
            zoom={zoom}
            onZoomChange={setZoom}
            resetSignal={resetSignal}
            showRouteArc={true}
          />

          {/* Destination Presets */}
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-600">
              <span className="font-semibold text-slate-800">مقصد مسیر نمایشی</span>
              <span dir="ltr" className="font-mono text-[11px]">
                IR → {dest.code} · {zoom.toFixed(2)}×
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {DESTINATIONS.map((item) => {
                const active = focusMode === 'route' && dest.code === item.code;
                return (
                  <button
                    key={item.code}
                    type="button"
                    onClick={() => handleSelectDest(item)}
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                      active
                        ? 'border-emerald-600 bg-emerald-600 text-white'
                        : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    <span aria-hidden="true">{item.flag}</span>
                    <span>{item.name}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
