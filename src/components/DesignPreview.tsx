import { useEffect, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Compass,
  Minus,
  Moon,
  Play,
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
import { HomeBackdropCanvas, type BackdropStyle } from './HomeBackdropCanvas';
import { LaunchSplashPreview } from './LaunchSplashPreview';

type PreviewLang = 'fa' | 'en' | 'ru' | 'zh';

const LANG_OPTIONS: Array<{ id: PreviewLang; label: string; dir: 'rtl' | 'ltr' }> = [
  { id: 'fa', label: '🇮🇷 فارسی', dir: 'rtl' },
  { id: 'en', label: '🇬🇧 English', dir: 'ltr' },
  { id: 'ru', label: '🇷🇺 Русский', dir: 'ltr' },
  { id: 'zh', label: '🇨🇳 中文', dir: 'ltr' },
];

const PREVIEW_COPY: Record<
  PreviewLang,
  {
    badge: string;
    btnConnect: string;
    btnCancel: string;
    btnDisconnect: string;
    ready: (proto: string) => string;
    connecting: (proto: string) => string;
    connected: (proto: string) => string;
    subIdle: string;
    subConnecting: string;
    splashSubtitle: string;
    noDataNotice: string;
  }
> = {
  fa: {
    badge: 'نمایشی',
    btnConnect: 'اتصال',
    btnCancel: 'لغو',
    btnDisconnect: 'قطع اتصال',
    ready: (p) => `آماده اتصال (${p})`,
    connecting: (p) => `در حال اتصال به ${p}…`,
    connected: (p) => `متصل و ایمن (${p})`,
    subIdle: 'برای بررسی انیمیشن، روی دکمه اتصال بزنید',
    subConnecting: 'برقراری کانال رمزنگاری‌شده…',
    splashSubtitle: 'در حال آماده‌سازی هسته امن...',
    noDataNotice: 'دیتا دریافت نشد (۱۵ ثانیه) — در حال راه‌اندازی مجدد اتصال...',
  },
  en: {
    badge: 'Preview',
    btnConnect: 'Connect',
    btnCancel: 'Cancel',
    btnDisconnect: 'Disconnect',
    ready: (p) => `Ready to connect (${p})`,
    connecting: (p) => `Connecting to ${p}…`,
    connected: (p) => `Connected & Protected (${p})`,
    subIdle: 'Tap Connect to preview the Aurora animation',
    subConnecting: 'Establishing encrypted channel…',
    splashSubtitle: 'Initializing secure Aurora core...',
    noDataNotice: 'No data received for 15 seconds — restarting connection...',
  },
  ru: {
    badge: 'Демо',
    btnConnect: 'Подкл.',
    btnCancel: 'Отмена',
    btnDisconnect: 'Отключить',
    ready: (p) => `Готово к подключению (${p})`,
    connecting: (p) => `Подключение к ${p}…`,
    connected: (p) => `Подключено и защищено (${p})`,
    subIdle: 'Нажмите, чтобы проверить анимацию Авроры',
    subConnecting: 'Установка шифрованного канала…',
    splashSubtitle: 'Запуск защищённого ядра...',
    noDataNotice: 'Нет данных 15 сек — перезапуск подключения...',
  },
  zh: {
    badge: '预览',
    btnConnect: '连接',
    btnCancel: '取消',
    btnDisconnect: '断开连接',
    ready: (p) => `准备就绪 (${p})`,
    connecting: (p) => `正在连接 ${p}…`,
    connected: (p) => `已安全连接 (${p})`,
    subIdle: '点击连接预览极光动画',
    subConnecting: '正在建立加密通道…',
    splashSubtitle: '正在启动安全极光核心...',
    noDataNotice: '15 秒未收到数据，正在重启连接...',
  },
};

const BACKDROP_STYLES: Array<{ id: BackdropStyle; label: string }> = [
  { id: 'aurora', label: 'شفق کیهانی' },
  { id: 'horizon', label: 'افق نوری' },
  { id: 'orbital', label: 'شبکه مداری' },
];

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
  const [backdropStyle, setBackdropStyle] = useState<BackdropStyle>('aurora');
  const [previewLang, setPreviewLang] = useState<PreviewLang>('fa');
  const [splashVisible, setSplashVisible] = useState(false);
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
  const langMeta = LANG_OPTIONS.find((l) => l.id === previewLang) ?? LANG_OPTIONS[0];
  const copy = PREVIEW_COPY[previewLang];

  const protoIdleNight: Record<PreviewProtocolKey, { border: string; icon: string }> = {
    aether: { border: 'border-sky-300/45 shadow-[0_18px_46px_rgba(0,0,0,0.68),0_0_34px_rgba(56,189,248,0.24),inset_0_1px_1px_rgba(224,242,254,0.25)]', icon: 'text-sky-300' },
    v2ray: { border: 'border-indigo-300/45 shadow-[0_18px_46px_rgba(0,0,0,0.68),0_0_34px_rgba(99,102,241,0.28),inset_0_1px_1px_rgba(224,231,255,0.25)]', icon: 'text-indigo-300' },
    ikev2: { border: 'border-yellow-300/45 shadow-[0_18px_46px_rgba(0,0,0,0.68),0_0_34px_rgba(250,204,21,0.24),inset_0_1px_1px_rgba(254,249,195,0.25)]', icon: 'text-yellow-300' },
    firefox: { border: 'border-orange-300/45 shadow-[0_18px_46px_rgba(0,0,0,0.68),0_0_34px_rgba(251,146,60,0.26),inset_0_1px_1px_rgba(255,237,213,0.25)]', icon: 'text-orange-300' },
    psiphon: { border: 'border-pink-300/45 shadow-[0_18px_46px_rgba(0,0,0,0.68),0_0_34px_rgba(236,72,153,0.26),inset_0_1px_1px_rgba(252,231,243,0.25)]', icon: 'text-pink-300' },
    tor: { border: 'border-purple-300/45 shadow-[0_18px_46px_rgba(0,0,0,0.68),0_0_34px_rgba(168,85,247,0.28),inset_0_1px_1px_rgba(243,232,255,0.25)]', icon: 'text-purple-300' },
    dns: { border: 'border-teal-300/45 shadow-[0_18px_46px_rgba(0,0,0,0.68),0_0_34px_rgba(45,212,191,0.25),inset_0_1px_1px_rgba(204,251,241,0.25)]', icon: 'text-teal-300' },
  };
  const protoIdleDay: Record<PreviewProtocolKey, { icon: string }> = {
    aether: { icon: 'text-sky-600' },
    v2ray: { icon: 'text-indigo-700' },
    ikev2: { icon: 'text-yellow-600' },
    firefox: { icon: 'text-orange-600' },
    psiphon: { icon: 'text-pink-600' },
    tor: { icon: 'text-purple-700' },
    dns: { icon: 'text-teal-700' },
  };

  const coreButtonClass =
    orbState === 'connected'
      ? 'bg-gradient-to-br from-emerald-400 via-emerald-600 to-teal-800 text-white shadow-[0_0_42px_rgba(16,185,129,0.52),inset_0_1px_1px_rgba(255,255,255,0.45)] border-emerald-200/75'
      : orbState === 'connecting'
        ? 'bg-gradient-to-br from-amber-400 via-orange-500 to-amber-700 text-white shadow-[0_0_40px_rgba(245,158,11,0.48),inset_0_1px_1px_rgba(255,255,255,0.45)] border-amber-100/80'
        : isDay
          ? 'bg-gradient-to-br from-white via-sky-50/95 to-slate-100 text-slate-900 shadow-[0_14px_38px_rgba(2,132,199,0.22),inset_0_1px_2px_rgba(255,255,255,0.95)] border-white'
          : `bg-gradient-to-br from-slate-800/95 via-slate-900/95 to-[#060E1F] text-slate-50 ${protoIdleNight[protocol].border}`;

  const phoneBezelClass = isDay
    ? 'bg-gradient-to-b from-slate-200 via-slate-300 to-slate-200 shadow-[0_24px_60px_rgba(15,23,42,0.16)]'
    : 'bg-gradient-to-b from-slate-700/80 via-slate-800/70 to-slate-900/90 shadow-[0_28px_72px_rgba(2,6,23,0.48)]';

  const phoneTextTone = isDay ? 'text-slate-900' : 'text-slate-100';
  const phoneMutedTone = isDay ? 'text-slate-600' : 'text-slate-300/80';
  const phoneHairline = isDay ? 'border-slate-900/10' : 'border-white/10';
  const glassDockClass = isDay
    ? 'bg-white/55 backdrop-blur-md border border-white/80 shadow-[0_6px_20px_rgba(15,23,42,0.06)]'
    : 'bg-white/[0.045] backdrop-blur-md border border-white/[0.09] shadow-[0_10px_28px_rgba(0,0,0,0.28)]';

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
            data-testid="play-splash-button"
            onClick={() => setSplashVisible(true)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-200 bg-sky-50 px-3 py-1.5 text-xs font-semibold text-sky-800 hover:bg-sky-100 whitespace-nowrap"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            پخش انیمیشن ورود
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
        {/* Left: Interactive Phone Hero Connection Simulator with Full-Bleed Atmospheric Backdrop */}
        <div className="lg:col-span-5 flex flex-col items-center gap-3.5">
          <div className={`w-full max-w-[388px] rounded-[2.6rem] p-[3px] transition-all duration-300 ${phoneBezelClass}`}>
            <div
              data-testid="phone-preview-shell"
              dir={langMeta.dir}
              className={`relative flex min-h-[612px] w-full flex-col justify-between overflow-hidden rounded-[2.45rem] px-5 pt-5 pb-5 transition-colors duration-500 ${phoneTextTone}`}
            >
              {/* Replayable Aurora Launch Splash Overlay */}
              <LaunchSplashPreview
                visible={splashVisible}
                isDay={isDay}
                subtitle={copy.splashSubtitle}
                onFinished={() => setSplashVisible(false)}
              />

              {/* Full-bleed living atmospheric background (no box trapping the orb!) */}
              <HomeBackdropCanvas
                state={orbState}
                protocol={protocol}
                isDay={isDay}
                styleVariant={backdropStyle}
              />

              {/* Subtle top specular glass lip */}
              <div
                aria-hidden="true"
                className={`pointer-events-none absolute inset-x-0 top-0 h-20 ${
                  isDay
                    ? 'bg-gradient-to-b from-white/50 to-transparent'
                    : 'bg-gradient-to-b from-white/[0.06] to-transparent'
                }`}
              />

              {/* Minimal Top Bar — clean unboxed typography */}
              <div className="relative z-10 flex items-center justify-between px-1">
                <span className="text-[13px] font-bold tracking-tight">RAM VPN</span>
                <span className={`text-[11px] font-medium ${phoneMutedTone}`}>
                  <span dir="ltr" className="font-mono">
                    {protoLabel}
                  </span>{' '}
                  · {copy.badge}
                </span>
              </div>

              {/* Open Atmospheric Hero Stage — Orb breathes freely on full canvas */}
              <div className="relative z-10 my-auto flex flex-col items-center py-4">
                <div className="relative flex items-center justify-center" style={{ width: 292, height: 292 }}>
                  <ConnectOrbCanvas
                    state={orbState}
                    protocol={protocol}
                    isDay={isDay}
                    burstKey={burstKey}
                    recoilKey={recoilKey}
                    size={292}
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
                    className={`absolute flex flex-col items-center justify-center rounded-full border cursor-pointer transition-all duration-300 focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-teal-400/60 ${coreButtonClass} ${
                      buttonPop ? 'scale-105' : 'scale-100 hover:scale-[1.03] active:scale-95'
                    }`}
                    style={{ width: 158, height: 158 }}
                  >
                    <Power
                      className={`h-11 w-11 transition-transform duration-300 ${
                        orbState === 'connecting'
                          ? 'animate-pulse text-amber-50'
                          : orbState === 'connected'
                            ? 'text-emerald-50'
                            : isDay
                              ? protoIdleDay[protocol].icon
                              : protoIdleNight[protocol].icon
                      }`}
                      aria-hidden="true"
                    />
                    <span className="mt-1.5 text-sm font-bold tracking-wide whitespace-nowrap">
                      {orbState === 'disconnected'
                        ? copy.btnConnect
                        : orbState === 'connecting'
                          ? copy.btnCancel
                          : copy.btnDisconnect}
                    </span>
                  </button>
                </div>

                {/* Unboxed Atmospheric Status Readout */}
                <div className="mt-2 flex min-h-[54px] flex-col items-center justify-start text-center space-y-1.5">
                  <p
                    data-testid="demo-status-text"
                    className={`text-[15px] font-bold tracking-tight ${
                      orbState === 'connected'
                        ? isDay
                          ? 'text-emerald-700'
                          : 'text-emerald-200'
                        : orbState === 'connecting'
                          ? isDay
                            ? 'text-amber-700'
                            : 'text-amber-200'
                          : phoneTextTone
                    }`}
                  >
                    {orbState === 'connected'
                      ? copy.connected(protoLabel)
                      : orbState === 'connecting'
                        ? copy.connecting(protoLabel)
                        : copy.ready(protoLabel)}
                  </p>

                  {orbState === 'connected' ? (
                    <div className={`flex flex-wrap items-center justify-center gap-2 text-xs ${phoneMutedTone}`}>
                      <span className="inline-flex items-center gap-1 font-medium">
                        <span aria-hidden="true">{dest.flag}</span>
                        <span>{dest.name}</span>
                        <ShieldCheck
                          className={`h-3.5 w-3.5 ${isDay ? 'text-emerald-600' : 'text-emerald-300'}`}
                          aria-hidden="true"
                        />
                      </span>
                      <span aria-hidden="true">·</span>
                      <span dir="ltr" className="font-mono tabular-nums">
                        {formatTimer(elapsedSec)}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span dir="ltr" className="font-mono tabular-nums">
                        {dest.pingMs} ms
                      </span>
                    </div>
                  ) : (
                    <p className={`text-xs ${phoneMutedTone}`}>
                      {orbState === 'connecting' ? copy.subConnecting : copy.subIdle}
                    </p>
                  )}
                </div>
              </div>

              {/* Lower Horizon Frosted Area — Traffic + Protocol Selector */}
              <div className="relative z-10 space-y-3">
                <div className={`grid grid-cols-2 items-center border-t pt-3 text-xs ${phoneHairline}`}>
                  <div className="flex items-center justify-center gap-1.5">
                    <ArrowDown className={`h-3.5 w-3.5 ${isDay ? 'text-emerald-600' : 'text-emerald-300'}`} aria-hidden="true" />
                    <span dir="ltr" className="font-mono font-semibold tabular-nums">
                      {formatBytes(downBytes)}
                    </span>
                  </div>
                  <div className={`flex items-center justify-center gap-1.5 border-r ${phoneHairline}`}>
                    <ArrowUp className={`h-3.5 w-3.5 ${isDay ? 'text-sky-600' : 'text-sky-300'}`} aria-hidden="true" />
                    <span dir="ltr" className="font-mono font-semibold tabular-nums">
                      {formatBytes(upBytes)}
                    </span>
                  </div>
                </div>

                {/* Frosted Protocol Switcher Dock */}
                <div className={`rounded-2xl p-1.5 ${glassDockClass}`}>
                  <div className="flex flex-wrap justify-center gap-0.5">
                    {PROTOCOL_OPTIONS.map((opt) => {
                      const active = protocol === opt.id;
                      const activeStyle: Record<PreviewProtocolKey, string> = isDay
                        ? {
                            aether: 'bg-sky-600 text-white shadow-sm shadow-sky-600/30',
                            v2ray: 'bg-indigo-600 text-white shadow-sm shadow-indigo-600/30',
                            ikev2: 'bg-amber-400 text-slate-950 shadow-sm shadow-amber-500/35',
                            psiphon: 'bg-pink-600 text-white shadow-sm shadow-pink-600/30',
                            firefox: 'bg-orange-500 text-white shadow-sm shadow-orange-500/30',
                            tor: 'bg-purple-600 text-white shadow-sm shadow-purple-600/30',
                            dns: 'bg-teal-600 text-white shadow-sm shadow-teal-600/30',
                          }
                        : {
                            aether: 'bg-sky-500/90 text-slate-950 shadow-sm shadow-sky-400/35 ring-1 ring-sky-300/60',
                            v2ray: 'bg-indigo-500/90 text-white shadow-sm shadow-indigo-400/35 ring-1 ring-indigo-300/50',
                            ikev2: 'bg-amber-400/95 text-slate-950 shadow-sm shadow-amber-300/40 ring-1 ring-amber-200/70',
                            psiphon: 'bg-pink-500/90 text-white shadow-sm shadow-pink-400/35 ring-1 ring-pink-300/50',
                            firefox: 'bg-orange-500/90 text-white shadow-sm shadow-orange-400/35 ring-1 ring-orange-300/50',
                            tor: 'bg-purple-500/90 text-white shadow-sm shadow-purple-400/35 ring-1 ring-purple-300/50',
                            dns: 'bg-teal-400/90 text-slate-950 shadow-sm shadow-teal-300/35 ring-1 ring-teal-200/60',
                          };
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          data-testid={`protocol-btn-${opt.id}`}
                          onClick={() => setProtocol(opt.id)}
                          className={`rounded-lg px-2 py-1 text-[10px] font-semibold whitespace-nowrap transition-all duration-300 ${
                            active
                              ? activeStyle[opt.id]
                              : isDay
                                ? 'text-slate-700 hover:bg-slate-900/5'
                                : 'text-slate-300 hover:bg-white/10 hover:text-white'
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
          </div>

          {/* 4-Language Live Switcher + Backdrop Style Switcher */}
          <div className="w-full max-w-[388px] space-y-2.5">
            <div className="space-y-1">
              <p className="text-[11px] font-semibold text-slate-600 px-1">
                زبان برنامه (پیش‌نمایش زنده RTL / LTR)
              </p>
              <div className="grid grid-cols-4 gap-1 rounded-xl bg-slate-100 p-1 border border-slate-200/80">
                {LANG_OPTIONS.map((opt) => {
                  const active = previewLang === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      data-testid={`preview-lang-${opt.id}`}
                      onClick={() => setPreviewLang(opt.id)}
                      className={`rounded-lg px-1.5 py-1.5 text-[11px] font-semibold whitespace-nowrap transition-colors ${
                        active
                          ? 'bg-indigo-600 text-white shadow-sm'
                          : 'text-slate-700 hover:bg-white/80'
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-semibold text-slate-600 px-1">
                سبک پس‌زمینه صفحه اصلی (شفق قطبی پیش‌فرض)
              </p>
              <div className="grid grid-cols-3 gap-1.5 rounded-xl bg-slate-100 p-1 border border-slate-200/80">
                {BACKDROP_STYLES.map((st) => {
                  const active = backdropStyle === st.id;
                  return (
                    <button
                      key={st.id}
                      type="button"
                      data-testid={`backdrop-style-${st.id}`}
                      onClick={() => setBackdropStyle(st.id)}
                      className={`rounded-lg px-2 py-1.5 text-xs font-semibold whitespace-nowrap transition-colors ${
                        active
                          ? 'bg-slate-900 text-white shadow-sm'
                          : 'text-slate-600 hover:text-slate-900 hover:bg-white/70'
                      }`}
                    >
                      {st.label}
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
