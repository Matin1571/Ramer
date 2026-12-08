import { useEffect, useState } from 'react';
import { TopBar } from './components/TopBar';
import { WarpStudio } from './components/WarpStudio';
import { PsiphonStudio } from './components/PsiphonStudio';
import { ProtocolHardener } from './components/ProtocolHardener';
import { BlackoutSafety } from './components/BlackoutSafety';
import { GithubBuilder } from './components/GithubBuilder';
import { SubscriptionQuotaCard } from './components/SubscriptionQuotaCard';
import type {
  GithubBuildConfig,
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
  v2raySubscriptions?: V2raySubscriptionItem[];
  activeV2raySubId?: string | null;
}

const GUARDRAILS_OFF_MIGRATION_KEY = 'ramer_guardrails_default_off_v110';

const DEFAULT_GUARDRAILS: SafetyGuardrails = {
  domesticSplitTunnel: true,
  batterySafeQpsCap: 10,
  enforceE2eEncryption: true,
  nonRootVpnService: true,
  killSwitch: false,
  adBlocker: false,
  antiAmplification: true,
  dnsLeakProtection: false,
};

const DEFAULT_BUILD_CONFIG: GithubBuildConfig = {
  githubOwner: 'Matin1571',
  githubRepo: 'Ramer',
  appName: 'Ramer',
  packageId: 'org.ramer.client',
  version: '1.1.1',
  includeAndroidApk: true,
  defaultRegime: 'auto',
};

const REMOVED_AETHER_REGIMES: ThreatRegime[] = ['masque', 'mci', 'extreme'];

export default function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('warp');
  const [regime, setRegime] = useState<ThreatRegime>('auto');
  const [credentials, setCredentials] = useState<WarpAccountCredentials | null>(null);
  const [guardrails, setGuardrails] = useState<SafetyGuardrails>(DEFAULT_GUARDRAILS);
  const [buildConfig, setBuildConfig] = useState<GithubBuildConfig>(DEFAULT_BUILD_CONFIG);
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
        const migratedOff = localStorage.getItem(GUARDRAILS_OFF_MIGRATION_KEY) === '1';
        if (!migratedOff) {
          localStorage.setItem(GUARDRAILS_OFF_MIGRATION_KEY, '1');
          setGuardrails({
            ...DEFAULT_GUARDRAILS,
            ...parsed.guardrails,
            killSwitch: false,
            adBlocker: false,
            dnsLeakProtection: false,
          });
        } else {
          setGuardrails({
            ...DEFAULT_GUARDRAILS,
            ...parsed.guardrails,
          });
        }
      } else {
        localStorage.setItem(GUARDRAILS_OFF_MIGRATION_KEY, '1');
      }
      if (Array.isArray(parsed.v2raySubscriptions)) {
        setV2raySubscriptions(parsed.v2raySubscriptions);
        const foundActive = parsed.activeV2raySubId
          ? parsed.v2raySubscriptions.find((s) => s.id === parsed.activeV2raySubId)
          : parsed.v2raySubscriptions[0];
        setActiveV2raySubId(foundActive ? foundActive.id : null);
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
          parsed.buildConfig.version === '1.1.0'
            ? '1.1.1'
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
        v2raySubscriptions,
        activeV2raySubId,
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota issues
    }
  }, [regime, credentials, guardrails, buildConfig, v2raySubscriptions, activeV2raySubId]);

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
      const res = await fetch('/api/subscription/fetch', {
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

  const activeSubscription =
    v2raySubscriptions.find((s) => s.id === activeV2raySubId) ?? v2raySubscriptions[0] ?? null;

  const handleGenerateWarp = async () => {
    setIsGeneratingWarp(true);
    setWarpError(null);
    try {
      const res = await fetch('/api/warp/register', { method: 'POST' });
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
      const res = await fetch('/api/export-repo', {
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
        onSelectTab={setActiveTab}
        githubOwner={buildConfig.githubOwner}
        githubRepo={buildConfig.githubRepo}
      />

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6 space-y-6">
        {sourceNotice && (
          <div
            role="status"
            className="flex items-center justify-between rounded-lg border border-teal-200 bg-teal-50 px-4 py-2.5 text-xs font-medium text-teal-900"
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

        {activeTab === 'warp' && (
          <WarpStudio
            regime={regime}
            onChangeRegime={setRegime}
            credentials={credentials}
            onGenerateCredentials={handleGenerateWarp}
            isGenerating={isGeneratingWarp}
            generationError={warpError}
          />
        )}

        {activeTab === 'psiphon' && (
          <PsiphonStudio regime={regime} onChangeRegime={setRegime} />
        )}

        {activeTab === 'hardener' && (
          <ProtocolHardener
            regime={regime}
            onChangeRegime={setRegime}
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
          <BlackoutSafety guardrails={guardrails} onChangeGuardrails={setGuardrails} />
        )}

        {activeTab === 'github' && (
          <GithubBuilder
            buildConfig={buildConfig}
            onChangeBuildConfig={setBuildConfig}
            onExportSourceForGit={handleExportSourceForGit}
            isExportingSource={isExportingSource}
          />
        )}
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-4 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>Ramer · مهندسی اتصال مقاوم، ایمن و بدون دسترسی Root</span>
          <span>بیلد رسمی اپلیکیشن از طریق GitHub Actions منتشر می‌شود</span>
        </div>
      </footer>
    </div>
  );
}
