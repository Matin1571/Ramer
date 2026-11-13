import { useEffect, useState } from 'react';
import { TopBar } from './components/TopBar';
import { WarpStudio } from './components/WarpStudio';
import { ProtocolHardener } from './components/ProtocolHardener';
import { BlackoutSafety } from './components/BlackoutSafety';
import { GithubBuilder } from './components/GithubBuilder';
import type {
  GithubBuildConfig,
  SafetyGuardrails,
  ThreatRegime,
  WarpAccountCredentials,
  WorkspaceTab,
} from './types/ramer';

const STORAGE_KEY = 'ramer_workbench_state_v1';

interface PersistedState {
  regime: ThreatRegime;
  credentials: WarpAccountCredentials | null;
  guardrails: SafetyGuardrails;
  buildConfig: GithubBuildConfig;
}

const DEFAULT_GUARDRAILS: SafetyGuardrails = {
  domesticSplitTunnel: true,
  batterySafeQpsCap: 10,
  enforceE2eEncryption: true,
  nonRootVpnService: true,
  killSwitch: true,
  antiAmplification: true,
  dnsLeakProtection: true,
};

const DEFAULT_BUILD_CONFIG: GithubBuildConfig = {
  appName: 'Ramer',
  packageId: 'org.ramer.client',
  version: '1.0.0',
  includeAndroidApk: true,
  includeWindowsExe: true,
  includeLinuxBin: true,
  includeServerBridge: true,
  defaultRegime: 'blackout',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('warp');
  const [regime, setRegime] = useState<ThreatRegime>('severe');
  const [credentials, setCredentials] = useState<WarpAccountCredentials | null>(null);
  const [guardrails, setGuardrails] = useState<SafetyGuardrails>(DEFAULT_GUARDRAILS);
  const [buildConfig, setBuildConfig] = useState<GithubBuildConfig>(DEFAULT_BUILD_CONFIG);

  const [isGeneratingWarp, setIsGeneratingWarp] = useState<boolean>(false);
  const [warpError, setWarpError] = useState<string | null>(null);
  const [isExportingRepo, setIsExportingRepo] = useState<boolean>(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (!saved) return;
      const parsed = JSON.parse(saved) as Partial<PersistedState>;
      if (parsed.regime) setRegime(parsed.regime);
      if (parsed.credentials) setCredentials(parsed.credentials);
      if (parsed.guardrails) setGuardrails(parsed.guardrails);
      if (parsed.buildConfig) setBuildConfig(parsed.buildConfig);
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
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota issues
    }
  }, [regime, credentials, guardrails, buildConfig]);

  const handleGenerateWarp = async () => {
    setIsGeneratingWarp(true);
    setWarpError(null);
    try {
      const res = await fetch('/api/warp/register', { method: 'POST' });
      if (!res.ok) {
        throw new Error('خطا در ارتباط با سرور برای تولید کلید WARP');
      }
      const data = (await res.json()) as WarpAccountCredentials;
      setCredentials(data);
    } catch (err) {
      setWarpError(err instanceof Error ? err.message : 'خطای غیرمنتظره رخ داد');
    } finally {
      setIsGeneratingWarp(false);
    }
  };

  const handleExportRepo = async () => {
    setIsExportingRepo(true);
    setExportNotice(null);
    try {
      const res = await fetch('/api/export-repo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(buildConfig),
      });
      if (!res.ok) {
        throw new Error('ساخت فایل فشرده مخزن با خطا مواجه شد.');
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${buildConfig.appName.toLowerCase().replace(/[^a-z0-9-_]+/g, '-')}-github-repo.zip`;
      a.click();
      URL.revokeObjectURL(url);
      setExportNotice('پکیج کامل مخزن گیت‌هاب و ورک‌فلو GitHub Actions با موفقیت دانلود شد.');
    } catch (err) {
      setExportNotice(err instanceof Error ? err.message : 'خطا در دانلود مخزن');
    } finally {
      setIsExportingRepo(false);
    }
  };

  return (
    <div id="top" className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onExportRepo={handleExportRepo}
        isExporting={isExportingRepo}
      />

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6 space-y-6">
        {exportNotice && (
          <div
            role="status"
            className="flex items-center justify-between rounded-lg border border-teal-200 bg-teal-50 px-4 py-2.5 text-xs font-medium text-teal-900"
          >
            <span>{exportNotice}</span>
            <button
              type="button"
              onClick={() => setExportNotice(null)}
              className="text-teal-700 hover:underline mr-4"
            >
              بستن
            </button>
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

        {activeTab === 'hardener' && <ProtocolHardener regime={regime} />}

        {activeTab === 'blackout' && (
          <BlackoutSafety guardrails={guardrails} onChangeGuardrails={setGuardrails} />
        )}

        {activeTab === 'github' && (
          <GithubBuilder
            buildConfig={buildConfig}
            onChangeBuildConfig={setBuildConfig}
            onExportRepo={handleExportRepo}
            isExporting={isExportingRepo}
          />
        )}
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-4 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>Ramer · مهندسی اتصال مقاوم، ایمن و بدون دسترسی Root</span>
          <span>تمامی کلیدها و پروفایل‌ها به صورت محلی پردازش و رمزنگاری سرتاسری می‌شوند</span>
        </div>
      </footer>
    </div>
  );
}
