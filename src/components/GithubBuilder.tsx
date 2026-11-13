import { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, FolderGit2 } from 'lucide-react';
import type { GithubBuildConfig, ThreatRegime } from '../types/ramer';
import { generateGithubRepoFiles } from '../utils/githubTemplates';

interface GithubBuilderProps {
  buildConfig: GithubBuildConfig;
  onChangeBuildConfig: (next: GithubBuildConfig) => void;
  onExportRepo: () => Promise<void>;
  isExporting: boolean;
}

export function GithubBuilder({
  buildConfig,
  onChangeBuildConfig,
  onExportRepo,
  isExporting,
}: GithubBuilderProps) {
  const files = useMemo(() => generateGithubRepoFiles(buildConfig), [buildConfig]);
  const [selectedPath, setSelectedPath] = useState<string>(files[0].path);
  const [copiedFile, setCopiedFile] = useState<boolean>(false);

  const activeFile = files.find((f) => f.path === selectedPath) || files[0];

  const handleCopyFile = async () => {
    await navigator.clipboard.writeText(activeFile.content);
    setCopiedFile(true);
    setTimeout(() => setCopiedFile(false), 1800);
  };

  return (
    <section aria-labelledby="github-heading" className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="github-heading" className="text-2xl font-bold text-slate-900">
            ساخت اپلیکیشن با GitHub Actions و خروجی هسته Go
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            کل ساختار مخزن شامل ورک‌فلو <span className="font-mono">build-ramer.yml</span>، هسته Go (مقاوم با Padding و Split-Plane)، سرویس غیرروت اندروید (<span className="font-mono">VpnService</span>) و نصب‌کننده امن سرور را دانلود کرده و روی GitHub خود Push کنید تا APK و نسخه ویندوز/لینوکس خودکار ساخته شوند.
          </p>
        </div>

        <button
          type="button"
          onClick={onExportRepo}
          disabled={isExporting}
          className="inline-flex items-center justify-center gap-2 rounded-lg bg-teal-700 px-5 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 disabled:opacity-60 whitespace-nowrap shrink-0"
        >
          <Download className="h-4 w-4" aria-hidden="true" />
          <span>{isExporting ? 'در حال فشرده‌سازی ZIP...' : 'دانلود پکیج کامل مخزن (.zip)'}</span>
        </button>
      </div>

      {/* Build Options Row */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label htmlFor="gh-app-name" className="block text-xs font-medium text-slate-700 mb-1">
              نام اپلیکیشن
            </label>
            <input
              id="gh-app-name"
              type="text"
              dir="ltr"
              value={buildConfig.appName}
              onChange={(e) => onChangeBuildConfig({ ...buildConfig, appName: e.target.value })}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="gh-pkg-id" className="block text-xs font-medium text-slate-700 mb-1">
              شناسه بسته اندروید (Application ID)
            </label>
            <input
              id="gh-pkg-id"
              type="text"
              dir="ltr"
              value={buildConfig.packageId}
              onChange={(e) => onChangeBuildConfig({ ...buildConfig, packageId: e.target.value })}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="gh-version" className="block text-xs font-medium text-slate-700 mb-1">
              نسخه انتشار
            </label>
            <input
              id="gh-version"
              type="text"
              dir="ltr"
              value={buildConfig.version}
              onChange={(e) => onChangeBuildConfig({ ...buildConfig, version: e.target.value })}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="gh-regime" className="block text-xs font-medium text-slate-700 mb-1">
              رژیم پیش‌فرض هسته
            </label>
            <select
              id="gh-regime"
              value={buildConfig.defaultRegime}
              onChange={(e) =>
                onChangeBuildConfig({
                  ...buildConfig,
                  defaultRegime: e.target.value as ThreatRegime,
                })
              }
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-teal-600 focus:outline-none"
            >
              <option value="normal">عادی · MASQUE-Chaos</option>
              <option value="severe">شدید · H2 + Split-Plane</option>
              <option value="blackout">قطعی · Multi-DNS QUIC</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 border-t border-slate-100 pt-4 text-xs text-slate-700">
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={buildConfig.includeAndroidApk}
              onChange={(e) =>
                onChangeBuildConfig({ ...buildConfig, includeAndroidApk: e.target.checked })
              }
              className="h-4 w-4 accent-teal-700 rounded"
            />
            <span>بیلد خودکار Android APK (gomobile + Gradle)</span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={buildConfig.includeWindowsExe}
              onChange={(e) =>
                onChangeBuildConfig({ ...buildConfig, includeWindowsExe: e.target.checked })
              }
              className="h-4 w-4 accent-teal-700 rounded"
            />
            <span>بیلد Windows (amd64 .exe)</span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={buildConfig.includeLinuxBin}
              onChange={(e) =>
                onChangeBuildConfig({ ...buildConfig, includeLinuxBin: e.target.checked })
              }
              className="h-4 w-4 accent-teal-700 rounded"
            />
            <span>بیلد Linux (amd64)</span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={buildConfig.includeServerBridge}
              onChange={(e) =>
                onChangeBuildConfig({ ...buildConfig, includeServerBridge: e.target.checked })
              }
              className="h-4 w-4 accent-teal-700 rounded"
            />
            <span>باینری پل سرور (Legacy-Wrap / Relay)</span>
          </label>
        </div>
      </div>

      {/* File Explorer + Code Preview */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <div className="lg:col-span-4 rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="flex items-center gap-2 border-b border-slate-100 px-4 py-3 text-sm font-semibold text-slate-900">
            <FolderGit2 className="h-4 w-4 text-teal-700" aria-hidden="true" />
            <span>ساختار فایل‌های مخزن ({files.length})</span>
          </div>
          <ul className="divide-y divide-slate-100">
            {files.map((file) => {
              const isSelected = file.path === activeFile.path;
              return (
                <li key={file.path}>
                  <button
                    type="button"
                    onClick={() => setSelectedPath(file.path)}
                    className={`flex w-full items-center justify-between gap-2 px-4 py-3 text-right transition-colors ${
                      isSelected ? 'bg-teal-50/70 text-teal-900' : 'hover:bg-slate-50 text-slate-700'
                    }`}
                  >
                    <span dir="ltr" className="truncate font-mono text-xs font-medium">
                      {file.path}
                    </span>
                    <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        <div className="lg:col-span-8 rounded-lg border border-slate-200 bg-white p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
            <div>
              <h2 dir="ltr" className="text-sm font-semibold font-mono text-slate-900">
                {activeFile.path}
              </h2>
              <p className="text-xs text-slate-600 mt-0.5">{activeFile.description}</p>
            </div>
            <button
              type="button"
              onClick={handleCopyFile}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              {copiedFile ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
              <span>{copiedFile ? 'کپی شد' : 'کپی این فایل'}</span>
            </button>
          </div>

          <pre
            dir="ltr"
            className="max-h-[460px] overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
          >
            <code>{activeFile.content}</code>
          </pre>
        </div>
      </div>
    </section>
  );
}
