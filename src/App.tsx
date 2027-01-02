import { useEffect, useState } from 'react';
import { TopBar } from './components/TopBar';
import { WarpStudio } from './components/WarpStudio';
import { PsiphonStudio } from './components/PsiphonStudio';
import { ProtocolHardener } from './components/ProtocolHardener';
import { BlackoutSafety } from './components/BlackoutSafety';
import { GithubBuilder } from './components/GithubBuilder';
import { DesignPreview } from './components/DesignPreview';
import { SubscriptionQuotaCard } from './components/SubscriptionQuotaCard';
import { QrShareModal } from './components/QrShareModal';
import {
  DEFAULT_PROXY_SETTINGS,
  TELEGRAM_CHANNEL_URL,
  TRON_DONATE_ADDRESS,
  X_CHANNEL_URL,
} from './utils/protocolEngine';
import { apiFetch } from './utils/apiClient';
import type {
  GithubBuildConfig,
  ProxyModeSettings,
  SafetyGuardrails,
  ThreatRegime,
  V2raySubscriptionItem,
  WarpAccountCredentials,
  WorkspaceTab,
} from './types/ramer';

const STORAGE_KEY = 'ramer_workbench_state_v5';

interface PersistedState {
  regime: ThreatRegime;
  credentials: WarpAccountCredentials | null;
  guardrails: SafetyGuardrails;
  buildConfig: GithubBuildConfig;
  proxySettings?: ProxyModeSettings;
  v2raySubscriptions?: V2raySubscriptionItem[];
  activeV2raySubId?: string | null;
}

import { ExternalLink, ShieldCheck } from 'lucide-react';

const GUARDRAILS_ON_MIGRATION_KEY = 'ramer_guardrails_default_on_v119b';
const WARP_PSIPHON_POLICY_ACCEPTED_KEY = 'ramer_warp_psiphon_policy_accepted_v1';
const WARP_PSIPHON_FIRST_PROMPT_KEY = 'ramer_warp_psiphon_first_prompt_v1';
const SUB_AUTO_REFRESH_INTERVAL_MS = 60 * 60 * 1000;
const WARP_PRIVACY_URL = 'https://www.cloudflare.com/application/privacypolicy/';
const PSIPHON_PRIVACY_URL = 'https://psiphon.ca/en/privacy.html';

const DEFAULT_GUARDRAILS: SafetyGuardrails = {
  domesticSplitTunnel: true,
  batterySafeQpsCap: 10,
  enforceE2eEncryption: true,
  nonRootVpnService: true,
  killSwitch: true,
  adBlocker: false,
  customDnsEnabled: false,
  customDns: '',
  aiUnlockEnabled: false,
  aiUnlockDns: '',
  antiAmplification: true,
  dnsLeakProtection: true,
};

const DEFAULT_BUILD_CONFIG: GithubBuildConfig = {
  githubOwner: 'Matin1571',
  githubRepo: 'Ramer',
  appName: 'Ramer',
  packageId: 'org.ramer.client',
  version: '1.6.1',
  includeAndroidApk: true,
  defaultRegime: 'auto',
};

const REMOVED_AETHER_REGIMES: ThreatRegime[] = ['masque', 'mci', 'extreme'];

export default function App() {
  const [policyAccepted, setPolicyAccepted] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    try {
      return window.localStorage.getItem(WARP_PSIPHON_POLICY_ACCEPTED_KEY) === '1';
    } catch {
      return false;
    }
  });
  const [showPrivacyModal, setShowPrivacyModal] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    try {
      const accepted = window.localStorage.getItem(WARP_PSIPHON_POLICY_ACCEPTED_KEY) === '1';
      const prompted = window.localStorage.getItem(WARP_PSIPHON_FIRST_PROMPT_KEY) === '1';
      return !accepted && !prompted;
    } catch {
      return false;
    }
  });
  const [pendingPolicyTab, setPendingPolicyTab] = useState<WorkspaceTab | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>(() => {
    if (typeof window === 'undefined') return 'warp';
    try {
      const accepted = window.localStorage.getItem(WARP_PSIPHON_POLICY_ACCEPTED_KEY) === '1';
      const prompted = window.localStorage.getItem(WARP_PSIPHON_FIRST_PROMPT_KEY) === '1';
      if (!accepted && prompted) return 'hardener';
    } catch {
      // fallback
    }
    return 'warp';
  });
  const [regime, setRegime] = useState<ThreatRegime>('auto');
  const [credentials, setCredentials] = useState<WarpAccountCredentials | null>(null);
  const [guardrails, setGuardrails] = useState<SafetyGuardrails>(DEFAULT_GUARDRAILS);
  const [buildConfig, setBuildConfig] = useState<GithubBuildConfig>(DEFAULT_BUILD_CONFIG);
  const [proxySettings, setProxySettings] = useState<ProxyModeSettings>(DEFAULT_PROXY_SETTINGS);
  const [activeShareModal, setActiveShareModal] = useState<null | 'telegram' | 'donate'>(null);
  const [v2raySubscriptions, setV2raySubscriptions] = useState<V2raySubscriptionItem[]>([]);
  const [activeV2raySubId, setActiveV2raySubId] = useState<string | null>(null);
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null);

  const [isGeneratingWarp, setIsGeneratingWarp] = useState<boolean>(false);
  const [warpError, setWarpError] = useState<string | null>(null);
  const [isExportingSource, setIsExportingSource] = useState<boolean>(false);
  const [sourceNotice, setSourceNotice] = useState<string | null>(null);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (!saved) return;
      const parsed = JSON.parse(saved) as Partial<PersistedState>;
      if (parsed.regime) {
        setRegime(REMOVED_AETHER_REGIMES.includes(parsed.regime) ? 'auto' : parsed.regime);
      }
      if (parsed.credentials) setCredentials(parsed.credentials);
      if (parsed.guardrails) {
        const migratedOn = localStorage.getItem(GUARDRAILS_ON_MIGRATION_KEY) === '1';
        if (!migratedOn) {
          localStorage.setItem(GUARDRAILS_ON_MIGRATION_KEY, '1');
          setGuardrails({
            ...DEFAULT_GUARDRAILS,
            ...parsed.guardrails,
            killSwitch: true,
            dnsLeakProtection: true,
          });
        } else {
          setGuardrails({
            ...DEFAULT_GUARDRAILS,
            ...parsed.guardrails,
          });
        }
      } else {
        localStorage.setItem(GUARDRAILS_ON_MIGRATION_KEY, '1');
      }
      if (Array.isArray(parsed.v2raySubscriptions)) {
        setV2raySubscriptions(parsed.v2raySubscriptions);
        const foundActive = parsed.activeV2raySubId
          ? parsed.v2raySubscriptions.find((s) => s.id === parsed.activeV2raySubId)
          : parsed.v2raySubscriptions[0];
        setActiveV2raySubId(foundActive ? foundActive.id : null);
      }
      if (parsed.proxySettings) {
        setProxySettings({
          ...DEFAULT_PROXY_SETTINGS,
          ...parsed.proxySettings,
        });
      }
      if (parsed.buildConfig) {
        const nextVersion =
          !parsed.buildConfig.version ||
          parsed.buildConfig.version === '1.0.0' ||
          parsed.buildConfig.version === '1.0.1' ||
          parsed.buildConfig.version === '1.0.2' ||
          parsed.buildConfig.version === '1.0.3' ||
          parsed.buildConfig.version === '1.0.4' ||
          parsed.buildConfig.version === '1.0.5' ||
          parsed.buildConfig.version === '1.0.6' ||
          parsed.buildConfig.version === '1.0.7' ||
          parsed.buildConfig.version === '1.0.8' ||
            parsed.buildConfig.version === '1.0.9' ||
            parsed.buildConfig.version === '1.1.0' ||
            parsed.buildConfig.version === '1.1.1' ||
            parsed.buildConfig.version === '1.1.2' ||
            parsed.buildConfig.version === '1.1.3' ||
            parsed.buildConfig.version === '1.1.4' ||
            parsed.buildConfig.version === '1.1.5' ||
            parsed.buildConfig.version === '1.1.6' ||
            parsed.buildConfig.version === '1.1.7' ||
            parsed.buildConfig.version === '1.1.8' ||
            parsed.buildConfig.version === '1.1.9' ||
            parsed.buildConfig.version === '1.2.0' ||
            parsed.buildConfig.version === '1.2.1' ||
            parsed.buildConfig.version === '1.2.2' ||
            parsed.buildConfig.version === '1.2.3' ||
            parsed.buildConfig.version === '1.2.4' ||
            parsed.buildConfig.version === '1.3.0' ||
            parsed.buildConfig.version === '1.3.5' ||
            parsed.buildConfig.version === '1.3.6' ||
            parsed.buildConfig.version === '1.3.7' ||
            parsed.buildConfig.version === '1.3.8' ||
            parsed.buildConfig.version === '1.3.9' ||
            parsed.buildConfig.version === '1.3.10' ||
            parsed.buildConfig.version === '1.3.11' ||
            parsed.buildConfig.version === '1.3.12' ||
            parsed.buildConfig.version === '1.3.13' ||
            parsed.buildConfig.version === '1.3.14' ||
            parsed.buildConfig.version === '1.3.15' ||
            parsed.buildConfig.version === '1.3.16' ||
            parsed.buildConfig.version === '1.3.17' ||
            parsed.buildConfig.version === '1.3.18' ||
            parsed.buildConfig.version === '1.3.19' ||
            parsed.buildConfig.version === '1.3.20' ||
            parsed.buildConfig.version === '1.4.0' ||
            parsed.buildConfig.version === '1.4.1' ||
            parsed.buildConfig.version === '1.4.2' ||
            parsed.buildConfig.version === '1.4.5' ||
            parsed.buildConfig.version === '1.4.6' ||
            parsed.buildConfig.version === '1.4.7' ||
            parsed.buildConfig.version === '1.4.8' ||
            parsed.buildConfig.version === '1.4.9' ||
            parsed.buildConfig.version === '1.5.0' ||
            parsed.buildConfig.version === '1.5.1' ||
            parsed.buildConfig.version === '1.5.2' ||
            parsed.buildConfig.version === '1.5.3' ||
            parsed.buildConfig.version === '1.5.4' ||
            parsed.buildConfig.version === '1.5.5' ||
            parsed.buildConfig.version === '1.5.6' ||
            parsed.buildConfig.version === '1.5.7' ||
            parsed.buildConfig.version === '1.5.8' ||
            parsed.buildConfig.version === '1.5.9' ||
            parsed.buildConfig.version === '1.5.10' ||
            parsed.buildConfig.version === '1.5.11' ||
            parsed.buildConfig.version === '1.5.12' ||
            parsed.buildConfig.version === '1.5.13' ||
            parsed.buildConfig.version === '1.5.14' ||
            parsed.buildConfig.version === '1.6.0'
            ? '1.6.1'
            : parsed.buildConfig.version;
        const nextDefaultRegime =
          parsed.buildConfig.defaultRegime &&
          !REMOVED_AETHER_REGIMES.includes(parsed.buildConfig.defaultRegime)
            ? parsed.buildConfig.defaultRegime
            : 'auto';
        setBuildConfig({
          ...DEFAULT_BUILD_CONFIG,
          ...parsed.buildConfig,
          version: nextVersion,
          defaultRegime: nextDefaultRegime,
        });
      }
    } catch {
      // Ignore corrupted local storage
    }
  }, []);

  useEffect(() => {
    try {
      const state: PersistedState = {
        regime,
        credentials,
        guardrails,
        buildConfig,
        proxySettings,
        v2raySubscriptions,
        activeV2raySubId,
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota issues
    }
  }, [regime, credentials, guardrails, buildConfig, proxySettings, v2raySubscriptions, activeV2raySubId]);

  const handleSaveSubscription = (item: V2raySubscriptionItem) => {
    setV2raySubscriptions((prev) => {
      const match = item.url
        ? prev.find((s) => s.url === item.url)
        : prev.find((s) => s.id === item.id);
      if (match) {
        const updated: V2raySubscriptionItem = {
          ...item,
          id: match.id,
          title: item.hasCustomTitle ? item.title : match.hasCustomTitle ? match.title : item.title,
          hasCustomTitle: item.hasCustomTitle || match.hasCustomTitle,
        };
        setActiveV2raySubId(match.id);
        return prev.map((s) => (s.id === match.id ? updated : s));
      }
      setActiveV2raySubId(item.id);
      return [item, ...prev];
    });
  };

  const handleDeleteSubscription = (id: string) => {
    setV2raySubscriptions((prev) => {
      const next = prev.filter((s) => s.id !== id);
      if (activeV2raySubId === id) {
        setActiveV2raySubId(next[0]?.id ?? null);
      }
      return next;
    });
  };

  const handleRefreshSubscription = async (sub: V2raySubscriptionItem) => {
    if (!sub.url) return;
    setRefreshingSubId(sub.id);
    setSourceNotice(null);
    try {
      const res = await apiFetch('/api/subscription/fetch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: sub.url,
          customTitle: sub.hasCustomTitle ? sub.title : undefined,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        subscription?: V2raySubscriptionItem;
      };
      if (!res.ok || !data.subscription) {
        throw new Error(data.error || 'خطا در به‌روزرسانی لینک اشتراک V2Ray');
      }
      const merged: V2raySubscriptionItem = {
        ...data.subscription,
        id: sub.id,
        title: sub.hasCustomTitle ? sub.title : data.subscription.title,
        hasCustomTitle: sub.hasCustomTitle || data.subscription.hasCustomTitle,
      };
      setV2raySubscriptions((prev) => prev.map((s) => (s.id === sub.id ? merged : s)));
      setActiveV2raySubId(sub.id);
    } catch (err) {
      setSourceNotice(err instanceof Error ? err.message : 'خطا در به‌روزرسانی اشتراک');
    } finally {
      setRefreshingSubId(null);
    }
  };

  useEffect(() => {
    const checkDueSubscriptions = () => {
      const now = Date.now();
      const due = v2raySubscriptions.find(
        (s) => Boolean(s.url) && now - s.updatedAtMs >= SUB_AUTO_REFRESH_INTERVAL_MS
      );
      if (due && refreshingSubId !== due.id) {
        void handleRefreshSubscription(due);
      }
    };
    const timer = window.setInterval(checkDueSubscriptions, 60_000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [v2raySubscriptions, refreshingSubId]);

  const activeSubscription =
    v2raySubscriptions.find((s) => s.id === activeV2raySubId) ?? v2raySubscriptions[0] ?? null;

  const handleSelectWorkspaceTab = (nextTab: WorkspaceTab) => {
    if ((nextTab === 'warp' || nextTab === 'psiphon') && !policyAccepted) {
      setPendingPolicyTab(nextTab);
      setShowPrivacyModal(true);
      return;
    }
    if (nextTab !== activeTab && typeof window !== 'undefined') {
      window.scrollTo({ top: 0, behavior: 'auto' });
    }
    setActiveTab(nextTab);
  };

  const handleAcceptWarpPsiphonPolicy = () => {
    try {
      localStorage.setItem(WARP_PSIPHON_POLICY_ACCEPTED_KEY, '1');
      localStorage.setItem(WARP_PSIPHON_FIRST_PROMPT_KEY, '1');
    } catch {
      // ignore storage failure
    }
    setPolicyAccepted(true);
    setShowPrivacyModal(false);
    setSourceNotice('با سیاست و حریم خصوصی وارپ (WARP) و سایفون (Psiphon) موافقت شد؛ دسترسی فعال است.');
    if (pendingPolicyTab) {
      setActiveTab(pendingPolicyTab);
      setPendingPolicyTab(null);
    }
  };

  const handleDeclineWarpPsiphonPolicy = () => {
    try {
      localStorage.setItem(WARP_PSIPHON_POLICY_ACCEPTED_KEY, '0');
      localStorage.setItem(WARP_PSIPHON_FIRST_PROMPT_KEY, '1');
    } catch {
      // ignore storage failure
    }
    setPolicyAccepted(false);
    setShowPrivacyModal(false);
    setPendingPolicyTab(null);
    if (activeTab === 'warp' || activeTab === 'psiphon') {
      setActiveTab('hardener');
    }
    setSourceNotice('بدون موافقت با سیاست حریم خصوصی، استفاده از Aether (WARP) و سایفون مجاز نیست.');
  };

  const handleGenerateWarp = async () => {
    if (!policyAccepted) {
      setPendingPolicyTab('warp');
      setShowPrivacyModal(true);
      return;
    }
    setIsGeneratingWarp(true);
    setWarpError(null);
    try {
      const res = await apiFetch('/api/warp/register', { method: 'POST' });
      if (!res.ok) {
        throw new Error('خطا در ارتباط با سرور برای تولید کلید Aether');
      }
      const data = (await res.json()) as WarpAccountCredentials;
      setCredentials(data);
    } catch (err) {
      setWarpError(err instanceof Error ? err.message : 'خطای غیرمنتظره رخ داد');
    } finally {
      setIsGeneratingWarp(false);
    }
  };

  const handleExportSourceForGit = async () => {
    setIsExportingSource(true);
    setSourceNotice(null);
    try {
      const res = await apiFetch('/api/export-repo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(buildConfig),
      });
      if (!res.ok) {
        throw new Error('آماده‌سازی سورس مخزن با خطا مواجه شد.');
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${buildConfig.appName.toLowerCase().replace(/[^a-z0-9-_]+/g, '-')}-source-template.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 15000);
      setSourceNotice('فایل‌های اولیه مخزن و ورک‌فلو آماده Push به گیت‌هاب ذخیره شدند.');
    } catch (err) {
      setSourceNotice(err instanceof Error ? err.message : 'خطا در خروجی سورس');
    } finally {
      setIsExportingSource(false);
    }
  };

  return (
    <div id="top" className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      <TopBar
        activeTab={activeTab}
        onSelectTab={handleSelectWorkspaceTab}
        githubOwner={buildConfig.githubOwner}
        githubRepo={buildConfig.githubRepo}
        onOpenTelegram={() => setActiveShareModal('telegram')}
        onOpenDonate={() => setActiveShareModal('donate')}
      />

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 space-y-6">
        {sourceNotice && (
          <div
            role="status"
            className="ramer-card-reveal flex items-center justify-between rounded-lg border border-teal-200 bg-teal-50 px-4 py-2.5 text-xs font-medium text-teal-900"
          >
            <span>{sourceNotice}</span>
            <button
              type="button"
              onClick={() => setSourceNotice(null)}
              className="text-teal-700 hover:underline mr-4"
            >
              بستن
            </button>
          </div>
        )}

        {/* Global VPN vs Local Proxy (SOCKS5 / HTTP) Mode Strip */}
        {activeTab !== 'preview' && (
        <section
          aria-label="تنظیمات حالت اتصال VPN یا Proxy"
          className="rounded-lg border border-slate-200 bg-white px-4 py-3 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-0.5">
              <span className="text-xs font-semibold text-slate-900">
                حالت اجرا روی همه پروتکل‌ها (VPN تمام‌سیستم یا Proxy لوکال)
              </span>
              <p className="text-[11px] text-slate-500">
                در حالت Proxy، هسته بدون ساخت TUN فقط پورت‌های محلی SOCKS5 و HTTP را روی IP انتخابی باز می‌کند.
              </p>
            </div>
            <div
              role="radiogroup"
              aria-label="انتخاب حالت VPN یا Proxy"
              className="inline-flex max-w-full flex-wrap items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1"
            >
              <button
                type="button"
                role="radio"
                aria-checked={proxySettings.connectionMode === 'vpn'}
                onClick={() => setProxySettings((prev) => ({ ...prev, connectionMode: 'vpn' }))}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                  proxySettings.connectionMode === 'vpn'
                    ? 'bg-white text-teal-800 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                حالت VPN (تمام‌سیستم)
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={proxySettings.connectionMode === 'proxy'}
                onClick={() => setProxySettings((prev) => ({ ...prev, connectionMode: 'proxy' }))}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                  proxySettings.connectionMode === 'proxy'
                    ? 'bg-white text-teal-800 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                حالت Proxy (SOCKS5 / HTTP)
              </button>
            </div>
          </div>

          {proxySettings.connectionMode === 'proxy' && (
            <div
              data-testid="proxy-mode-settings-panel"
              className="ramer-card-reveal grid grid-cols-1 gap-2.5 border-t border-slate-100 pt-3 sm:grid-cols-2 lg:grid-cols-5"
            >
              <div>
                <label htmlFor="proxy-listen-ip" className="block text-[11px] font-medium text-slate-700 mb-1">
                  Listen IP
                </label>
                <input
                  id="proxy-listen-ip"
                  type="text"
                  dir="ltr"
                  value={proxySettings.listenIp}
                  onChange={(e) => setProxySettings((prev) => ({ ...prev, listenIp: e.target.value }))}
                  placeholder="127.0.0.1 یا 0.0.0.0"
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="proxy-socks-port" className="block text-[11px] font-medium text-slate-700 mb-1">
                  پورت SOCKS5
                </label>
                <input
                  id="proxy-socks-port"
                  type="number"
                  dir="ltr"
                  min={1024}
                  max={65535}
                  value={proxySettings.socksPort}
                  onChange={(e) =>
                    setProxySettings((prev) => ({ ...prev, socksPort: Number(e.target.value) || 10808 }))
                  }
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="proxy-http-port" className="block text-[11px] font-medium text-slate-700 mb-1">
                  پورت HTTP
                </label>
                <input
                  id="proxy-http-port"
                  type="number"
                  dir="ltr"
                  min={1024}
                  max={65535}
                  value={proxySettings.httpPort}
                  onChange={(e) =>
                    setProxySettings((prev) => ({ ...prev, httpPort: Number(e.target.value) || 10809 }))
                  }
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="proxy-auth-user" className="block text-[11px] font-medium text-slate-700 mb-1">
                  نام کاربری (اختیاری)
                </label>
                <input
                  id="proxy-auth-user"
                  type="text"
                  dir="ltr"
                  value={proxySettings.authUser}
                  onChange={(e) => setProxySettings((prev) => ({ ...prev, authUser: e.target.value }))}
                  placeholder="بدون احراز هویت"
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="proxy-auth-pass" className="block text-[11px] font-medium text-slate-700 mb-1">
                  رمز عبور (اختیاری)
                </label>
                <input
                  id="proxy-auth-pass"
                  type="password"
                  dir="ltr"
                  value={proxySettings.authPass}
                  onChange={(e) => setProxySettings((prev) => ({ ...prev, authPass: e.target.value }))}
                  placeholder="اختیاری"
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>
          )}
        </section>
        )}

        <div key={activeTab} className="ramer-panel-enter space-y-6">
          {activeTab === 'warp' && activeSubscription && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
                <span className="font-semibold text-slate-800">وضعیت اشتراک فعال V2Ray</span>
                {v2raySubscriptions.length > 1 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {v2raySubscriptions.map((sub) => (
                      <button
                        key={sub.id}
                        type="button"
                        onClick={() => setActiveV2raySubId(sub.id)}
                        className={`rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors ${
                          sub.id === activeSubscription.id
                            ? 'border-teal-600 bg-teal-50 text-teal-800'
                            : 'border-slate-200 bg-white text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        {sub.title}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <SubscriptionQuotaCard
                subscription={activeSubscription}
                variant="home"
                isRefreshing={refreshingSubId === activeSubscription.id}
                onRefresh={handleRefreshSubscription}
                onOpenConfigs={() => setActiveTab('hardener')}
              />
            </div>
          )}

          {activeTab === 'warp' &&
            (policyAccepted ? (
              <WarpStudio
                regime={regime}
                onChangeRegime={setRegime}
                credentials={credentials}
                onGenerateCredentials={handleGenerateWarp}
                isGenerating={isGeneratingWarp}
                generationError={warpError}
                proxySettings={proxySettings}
              />
            ) : (
              <section
                data-testid="warp-policy-locked-card"
                className="rounded-xl border border-amber-200 bg-amber-50/70 p-6 text-center space-y-3"
              >
                <ShieldCheck className="mx-auto h-8 w-8 text-amber-700" aria-hidden="true" />
                <h2 className="text-base font-bold text-slate-900">
                  استفاده از Aether (WARP) نیازمند پذیرش سیاست حریم خصوصی است
                </h2>
                <p className="mx-auto max-w-xl text-xs leading-relaxed text-slate-600">
                  برای استفاده از Aether و WARP باید با سیاست حریم خصوصی رسمی{' '}
                  <a
                    href={WARP_PRIVACY_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-semibold text-teal-700 underline hover:text-teal-900"
                  >
                    وارپ (WARP)
                  </a>{' '}
                  و{' '}
                  <a
                    href={PSIPHON_PRIVACY_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-semibold text-teal-700 underline hover:text-teal-900"
                  >
                    سایفون (Psiphon)
                  </a>{' '}
                  موافقت کنید.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setPendingPolicyTab('warp');
                    setShowPrivacyModal(true);
                  }}
                  className="inline-flex items-center justify-center rounded-lg bg-teal-700 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-800"
                >
                  مشاهده و موافقت با سیاست حریم خصوصی
                </button>
              </section>
            ))}

          {activeTab === 'psiphon' &&
            (policyAccepted ? (
              <PsiphonStudio regime={regime} onChangeRegime={setRegime} proxySettings={proxySettings} />
            ) : (
              <section
                data-testid="psiphon-policy-locked-card"
                className="rounded-xl border border-amber-200 bg-amber-50/70 p-6 text-center space-y-3"
              >
                <ShieldCheck className="mx-auto h-8 w-8 text-amber-700" aria-hidden="true" />
                <h2 className="text-base font-bold text-slate-900">
                  استفاده از سایفون نیازمند پذیرش سیاست حریم خصوصی است
                </h2>
                <p className="mx-auto max-w-xl text-xs leading-relaxed text-slate-600">
                  بدون موافقت با سیاست حریم خصوصی{' '}
                  <a
                    href={WARP_PRIVACY_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-semibold text-teal-700 underline hover:text-teal-900"
                  >
                    وارپ (WARP)
                  </a>{' '}
                  و{' '}
                  <a
                    href={PSIPHON_PRIVACY_URL}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-semibold text-teal-700 underline hover:text-teal-900"
                  >
                    سایفون (Psiphon)
                  </a>{' '}
                  اجازه استفاده از سایفون داده نمی‌شود.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setPendingPolicyTab('psiphon');
                    setShowPrivacyModal(true);
                  }}
                  className="inline-flex items-center justify-center rounded-lg bg-teal-700 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-800"
                >
                  مشاهده و موافقت با سیاست حریم خصوصی
                </button>
              </section>
            ))}

          {activeTab === 'hardener' && (
            <ProtocolHardener
              regime={regime}
              onChangeRegime={setRegime}
              proxySettings={proxySettings}
              subscriptions={v2raySubscriptions}
              activeSubscriptionId={activeSubscription?.id ?? null}
              refreshingSubId={refreshingSubId}
              onSaveSubscription={handleSaveSubscription}
              onSelectSubscription={setActiveV2raySubId}
              onRefreshSubscription={handleRefreshSubscription}
              onDeleteSubscription={handleDeleteSubscription}
            />
          )}

          {activeTab === 'blackout' && (
            <BlackoutSafety
              guardrails={guardrails}
              onChangeGuardrails={setGuardrails}
              proxySettings={proxySettings}
            />
          )}

          {activeTab === 'preview' && <DesignPreview />}

          {activeTab === 'github' && (
            <GithubBuilder
              buildConfig={buildConfig}
              onChangeBuildConfig={setBuildConfig}
              onExportSourceForGit={handleExportSourceForGit}
              isExportingSource={isExportingSource}
            />
          )}
        </div>
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-4 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>Ramer · مهندسی اتصال مقاوم، ایمن و بدون دسترسی Root</span>
          <span>بیلد رسمی اپلیکیشن از طریق GitHub Actions منتشر می‌شود</span>
        </div>
      </footer>

      <QrShareModal
        open={activeShareModal === 'telegram'}
        title="کانال تلگرام و X (توییتر) رسمی RAM VPN"
        subtitle="برای دریافت آخرین اخبار، آپدیت‌ها و کانفیگ‌ها از هر دو کانال رسمی ما بازدید کنید."
        value={TELEGRAM_CHANNEL_URL}
        links={[
          {
            id: 'telegram',
            label: 'کانال تلگرام (Telegram)',
            url: TELEGRAM_CHANNEL_URL,
            actionLabel: 'باز کردن تلگرام',
          },
          {
            id: 'x',
            label: 'چنل X (توییتر سابق)',
            url: X_CHANNEL_URL,
            actionLabel: 'باز کردن چنل X',
          },
        ]}
        onClose={() => setActiveShareModal(null)}
      />

      <QrShareModal
        open={activeShareModal === 'donate'}
        title="حمایت مالی از پروژه (TRON · TRC20)"
        subtitle="آدرس ولت ترون (TRX / USDT TRC20) برای حمایت اختیاری از توسعه پروژه:"
        value={TRON_DONATE_ADDRESS}
        onClose={() => setActiveShareModal(null)}
      />

      {showPrivacyModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="warp-psiphon-privacy-title"
          data-testid="warp-psiphon-privacy-modal"
          className="ramer-backdrop-enter fixed inset-0 z-[70] flex items-center justify-center bg-slate-950/65 p-4"
        >
          <div className="ramer-modal-enter w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="h-5 w-5 text-teal-700 shrink-0" aria-hidden="true" />
              <h2 id="warp-psiphon-privacy-title" className="text-base font-bold text-slate-900">
                سیاست و حریم خصوصی وارپ و سایفون
              </h2>
            </div>
            <p className="text-xs leading-relaxed text-slate-700">
              برای استفاده از سرویس‌های Aether /{' '}
              <a
                href={WARP_PRIVACY_URL}
                target="_blank"
                rel="noopener noreferrer"
                data-testid="link-warp-privacy"
                className="inline-flex items-center gap-0.5 font-bold text-teal-700 underline hover:text-teal-900"
              >
                <span>وارپ (WARP)</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>{' '}
              و{' '}
              <a
                href={PSIPHON_PRIVACY_URL}
                target="_blank"
                rel="noopener noreferrer"
                data-testid="link-psiphon-privacy"
                className="inline-flex items-center gap-0.5 font-bold text-teal-700 underline hover:text-teal-900"
              >
                <span>سایفون (Psiphon)</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>{' '}
              باید با سیاست و حریم خصوصی آن‌ها موافقت کنید. در صورت عدم موافقت، دسترسی به بخش‌های Aether، WARP و Psiphon مسدود می‌ماند و فقط از بخش‌های V2Ray، IKEv2 و DNS می‌توانید استفاده کنید.
            </p>
            <div className="flex flex-wrap items-center justify-end gap-2 pt-2 border-t border-slate-100">
              <button
                type="button"
                data-testid="btn-decline-warp-psiphon-policy"
                onClick={handleDeclineWarpPsiphonPolicy}
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
              >
                مخالفم
              </button>
              <button
                type="button"
                data-testid="btn-accept-warp-psiphon-policy"
                onClick={handleAcceptWarpPsiphonPolicy}
                className="rounded-lg bg-teal-700 px-5 py-2 text-xs font-bold text-white hover:bg-teal-800 cursor-pointer"
              >
                موافقم و ادامه می‌دهم
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
