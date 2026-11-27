import { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  FolderGit2,
  RefreshCw,
} from 'lucide-react';
import type { GithubActionsStatus, GithubBuildConfig, ThreatRegime } from '../types/ramer';
import { generateGithubRepoFiles } from '../utils/githubTemplates';

interface GithubBuilderProps {
  buildConfig: GithubBuildConfig;
  onChangeBuildConfig: (next: GithubBuildConfig) => void;
  onExportSourceForGit: () => Promise<void>;
  isExportingSource: boolean;
}

export function GithubBuilder({
  buildConfig,
  onChangeBuildConfig,
  onExportSourceForGit,
  isExportingSource,
}: GithubBuilderProps) {
  const files = useMemo(() => generateGithubRepoFiles(buildConfig), [buildConfig]);
  const [selectedPath, setSelectedPath] = useState<string>(files[0].path);
  const [copiedFile, setCopiedFile] = useState<boolean>(false);
  const [copiedGitCmd, setCopiedGitCmd] = useState<boolean>(false);

  const [actionsStatus, setActionsStatus] = useState<GithubActionsStatus | null>(null);
  const [actionsError, setActionsError] = useState<string | null>(null);
  const [isCheckingActions, setIsCheckingActions] = useState<boolean>(false);

  const activeFile = files.find((f) => f.path === selectedPath) || files[0];
  const owner = buildConfig.githubOwner.trim() || 'your-username';
  const repo = buildConfig.githubRepo.trim() || 'ramer';
  const actionsUrl = `https://github.com/${owner}/${repo}/actions`;
  const releasesUrl = `https://github.com/${owner}/${repo}/releases`;

  const gitPushCommands = `git init && git add . && git commit -m "init ${buildConfig.appName}"
git branch -M main
git remote add origin https://github.com/${owner}/${repo}.git
git push -u origin main`;

  const handleCheckGithubActions = async () => {
    const cleanOwner = buildConfig.githubOwner.trim();
    const cleanRepo = buildConfig.githubRepo.trim();
    if (!cleanOwner || !cleanRepo || cleanOwner === 'your-username') {
      setActionsError('لطفاً نام کاربری گیت‌هاب (Owner) و نام مخزن (Repo) خود را وارد کنید.');
      return;
    }
    setIsCheckingActions(true);
    setActionsError(null);
    try {
      const res = await fetch(
        `/api/github/actions?owner=${encodeURIComponent(cleanOwner)}&repo=${encodeURIComponent(cleanRepo)}`
      );
      const data = (await res.json()) as GithubActionsStatus & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'خطا در بررسی وضعیت مخزن گیت‌هاب');
      }
      setActionsStatus(data);
    } catch (err) {
      setActionsError(err instanceof Error ? err.message : 'خطا در اتصال به گیت‌هاب');
    } finally {
      setIsCheckingActions(false);
    }
  };

  const handleCopyFile = async () => {
    await navigator.clipboard.writeText(activeFile.content);
    setCopiedFile(true);
    setTimeout(() => setCopiedFile(false), 1800);
  };

  const handleCopyGitCmd = async () => {
    await navigator.clipboard.writeText(gitPushCommands);
    setCopiedGitCmd(true);
    setTimeout(() => setCopiedGitCmd(false), 1800);
  };

  return (
    <section aria-labelledby="github-heading" className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="github-heading" className="text-2xl font-bold text-slate-900">
            دریافت مستقیم برنامه از بخش GitHub Actions
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            نسخه نهایی اپلیکیشن اندروید (APK کلاینت کامل همراه با هسته Go و VpnService غیرروت) مستقیماً روی سرورهای امن GitHub در بخش <span className="font-mono">Actions</span> بیلد و منتشر می‌شود.
          </p>
        </div>

        <a
          href={actionsUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center justify-center gap-2 rounded-lg bg-teal-700 px-5 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 transition-colors whitespace-nowrap shrink-0"
        >
          <span>باز کردن GitHub Actions</span>
          <ExternalLink className="h-4 w-4" aria-hidden="true" />
        </a>
      </div>

      {/* Live GitHub Actions Connector + Repo Config */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-5">
        <div className="flex flex-col gap-2 border-b border-slate-100 pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              ۱. اتصال به مخزن گیت‌هاب و مشاهده بیلدهای Actions
            </h2>
            <p className="text-xs text-slate-500">
              نام کاربری و مخزن گیت‌هاب خود را وارد کنید تا وضعیت آخرین بیلدهای Android APK و لینک دانلود مستقیم از گیت‌هاب نمایش داده شود.
            </p>
          </div>
          <button
            type="button"
            onClick={handleCheckGithubActions}
            disabled={isCheckingActions}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isCheckingActions ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{isCheckingActions ? 'در حال بررسی...' : 'بررسی بیلدهای Actions'}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <label htmlFor="gh-owner" className="block text-xs font-medium text-slate-700 mb-1">
              نام کاربری گیت‌هاب (Owner)
            </label>
            <input
              id="gh-owner"
              type="text"
              dir="ltr"
              value={buildConfig.githubOwner}
              onChange={(e) => onChangeBuildConfig({ ...buildConfig, githubOwner: e.target.value })}
              placeholder="username"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="gh-repo" className="block text-xs font-medium text-slate-700 mb-1">
              نام مخزن (Repo)
            </label>
            <input
              id="gh-repo"
              type="text"
              dir="ltr"
              value={buildConfig.githubRepo}
              onChange={(e) => onChangeBuildConfig({ ...buildConfig, githubRepo: e.target.value })}
              placeholder="ramer"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
            />
          </div>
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
              شناسه بسته اندروید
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
              <option value="auto">خودکار هوشمند (Auto · سریع‌ترین حالت)</option>
              <option value="masque">MASQUE (HTTP/2 و HTTP/3 ضدتراتل)</option>
              <option value="mci">ghost-MASQUE (بهینه همراه اول)</option>
              <option value="extreme">فیلترینگ شدید (ترکیب ghost-MASQUE + اختلال شدید)</option>
              <option value="hyper">هایپر پرسرعت و پایدار (Hyper-Flow سایفون)</option>
              <option value="standard">حالت عادی / مستقیم (V2Ray / IKEv2)</option>
              <option value="normal">فیلترینگ عادی · Aether-Chaos</option>
              <option value="severe">شدید · چرخش پورت + Fragment</option>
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
            <span>بیلد خودکار اپلیکیشن اندروید (Android APK · NDK JNI + Gradle، بدون نسخه ویندوز)</span>
          </label>
        </div>

        {actionsError && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
            {actionsError}
          </div>
        )}

        {actionsStatus && (
          <div className="space-y-3 border-t border-slate-100 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-slate-700">{actionsStatus.note}</span>
              <div className="flex items-center gap-3">
                <a
                  href={actionsStatus.actionsUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-semibold text-teal-700 hover:underline"
                >
                  صفحه Actions
                </a>
                <span className="text-slate-300">·</span>
                <a
                  href={actionsStatus.releasesUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-semibold text-teal-700 hover:underline"
                >
                  صفحه Releases
                </a>
              </div>
            </div>

            {actionsStatus.runs.length > 0 && (
              <div className="overflow-x-auto border border-slate-200 rounded-lg">
                <table className="w-full text-right text-xs">
                  <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
                    <tr>
                      <th className="px-3 py-2 font-medium">ورک‌فلو</th>
                      <th className="px-3 py-2 font-medium">شاخه / کامیت</th>
                      <th className="px-3 py-2 font-medium">وضعیت</th>
                      <th className="px-3 py-2 font-medium">دانلود از گیت‌هاب</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {actionsStatus.runs.map((run) => (
                      <tr key={run.id} className="hover:bg-slate-50/70">
                        <td className="px-3 py-2.5 font-medium text-slate-900">{run.name}</td>
                        <td dir="ltr" className="px-3 py-2.5 font-mono tabular-nums text-slate-600 text-right">
                          {run.branch} · {run.shortSha}
                        </td>
                        <td className="px-3 py-2.5">
                          <span
                            className={
                              run.conclusion === 'success'
                                ? 'text-emerald-700 font-medium'
                                : run.conclusion === 'failure'
                                  ? 'text-red-700 font-medium'
                                  : 'text-amber-700 font-medium'
                            }
                          >
                            {run.conclusion || run.status}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <a
                            href={run.htmlUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-teal-700 font-semibold hover:underline"
                          >
                            <span>مشاهده و دانلود Artifact</span>
                            <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          </a>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {actionsStatus.latestRelease && actionsStatus.latestRelease.assets.length > 0 && (
              <div className="space-y-2 pt-1">
                <div className="text-xs font-semibold text-slate-800">
                  فایل‌های آماده در آخرین Release ({actionsStatus.latestRelease.tagName}):
                </div>
                <ul className="divide-y divide-slate-100 border border-slate-200 rounded-lg">
                  {actionsStatus.latestRelease.assets.map((asset) => (
                    <li key={asset.name} className="flex items-center justify-between px-3 py-2 text-xs">
                      <span dir="ltr" className="font-mono text-slate-800">
                        {asset.name}
                      </span>
                      <a
                        href={asset.downloadUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 font-semibold text-teal-700 hover:underline"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>دانلود مستقیم از گیت‌هاب</span>
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Initial Git Push Guide + File Browser for Developer */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
        <div className="flex flex-col gap-3 border-b border-slate-100 pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              ۲. سورس‌کد اولیه مخزن (فقط برای Push اولیه به گیت‌هاب)
            </h2>
            <p className="text-xs text-slate-500">
              فقط یک‌بار سورس پروژه و ورک‌فلو <span className="font-mono">build-ramer.yml</span> را روی مخزن خود Push کنید تا از آن به بعد همه خروجی‌ها از بخش Actions گیت‌هاب دانلود شوند.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopyGitCmd}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              {copiedGitCmd ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
              <span>{copiedGitCmd ? 'دستورات Git کپی شد' : 'کپی دستورات Push'}</span>
            </button>
            <button
              type="button"
              onClick={onExportSourceForGit}
              disabled={isExportingSource}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{isExportingSource ? 'در حال آماده‌سازی...' : 'دریافت سورس اولیه (.zip)'}</span>
            </button>
          </div>
        </div>

        <pre
          dir="ltr"
          className="overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-3 text-xs text-slate-100 font-mono"
        >
          <code>{gitPushCommands}</code>
        </pre>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start pt-2">
          <div className="lg:col-span-4 rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex items-center gap-2 border-b border-slate-100 px-4 py-3 text-sm font-semibold text-slate-900">
              <FolderGit2 className="h-4 w-4 text-teal-700" aria-hidden="true" />
              <span>فایل‌های مخزن ({files.length})</span>
            </div>
            <ul className="divide-y divide-slate-100 max-h-[420px] overflow-auto">
              {files.map((file) => {
                const isSelected = file.path === activeFile.path;
                return (
                  <li key={file.path}>
                    <button
                      type="button"
                      onClick={() => setSelectedPath(file.path)}
                      className={`flex w-full items-center justify-between gap-2 px-4 py-2.5 text-right transition-colors ${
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

          <div className="lg:col-span-8 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
              <div>
                <h3 dir="ltr" className="text-sm font-semibold font-mono text-slate-900">
                  {activeFile.path}
                </h3>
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

            {activeFile.isBase64 ? (
              <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-slate-200 bg-slate-950 p-6 text-center">
                {activeFile.path.endsWith('.png') ? (
                  <img
                    src={`data:image/png;base64,${activeFile.content}`}
                    alt={activeFile.path}
                    className="h-24 w-24 rounded-xl border border-slate-700 object-contain"
                  />
                ) : (
                  <FileCode2 className="h-12 w-12 text-teal-400" aria-hidden="true" />
                )}
                <span className="text-xs text-slate-300 font-mono" dir="ltr">
                  {activeFile.path.endsWith('.png') ? 'PNG Binary Asset' : 'PKCS#12 Binary Keystore'} ({Math.round((activeFile.content.length * 3) / 4 / 1024) || 1} KB)
                </span>
              </div>
            ) : (
              <pre
                dir="ltr"
                className="max-h-[400px] overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
              >
                <code>{activeFile.content}</code>
              </pre>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
