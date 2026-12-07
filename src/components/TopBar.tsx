import { ExternalLink } from 'lucide-react';
import type { WorkspaceTab } from '../types/ramer';

interface TopBarProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  githubOwner: string;
  githubRepo: string;
}

const NAV_ITEMS: Array<{ id: WorkspaceTab; label: string }> = [
  { id: 'warp', label: 'Aether رایگان و شبکه' },
  { id: 'psiphon', label: 'Psiphon رایگان' },
  { id: 'hardener', label: 'مبدل V2Ray و IKEv2' },
  { id: 'blackout', label: 'تونل کامل DNS (ضدقطعی)' },
  { id: 'github', label: 'دریافت از GitHub Actions' },
];

export function TopBar({ activeTab, onSelectTab, githubOwner, githubRepo }: TopBarProps) {
  const hasRealRepo =
    githubOwner.trim().length > 0 &&
    githubRepo.trim().length > 0 &&
    githubOwner.trim() !== 'your-username';
  const actionsHref = `https://github.com/${githubOwner.trim()}/${githubRepo.trim()}/actions`;

  return (
    <header className="border-b border-slate-200 bg-white">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-2 sm:gap-6 px-4 py-3 sm:px-6 sm:py-3.5">
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            onSelectTab('warp');
          }}
          className="flex items-center gap-2 text-base sm:text-xl font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 rounded"
        >
          <img
            src="/assets/aistudio/file_00000000609071f4b3b81d9c6b25a31c_6805be43.png"
            alt="لوگوی RAM VPN"
            className="h-7 w-7 sm:h-8 sm:w-8 rounded-lg object-cover border border-slate-200"
          />
          <span>RAM VPN · Ramer</span>
        </a>

        <nav aria-label="بخش‌های اصلی" className="hidden lg:flex items-center gap-5">
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`py-1.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 border-b-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 ${
                  isActive
                    ? 'border-teal-600 text-slate-900'
                    : 'border-transparent text-slate-600 hover:text-slate-900 hover:border-slate-300'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center shrink-0">
          {hasRealRepo ? (
            <a
              href={actionsHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-3 sm:px-4 py-1.5 sm:py-2 text-xs font-semibold text-white transition-colors hover:bg-teal-800 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2"
            >
              <span className="sm:hidden">GitHub Actions</span>
              <span className="hidden sm:inline">دانلود از GitHub Actions</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          ) : (
            <button
              type="button"
              onClick={() => onSelectTab('github')}
              className="rounded-lg bg-teal-700 px-3 sm:px-4 py-1.5 sm:py-2 text-xs font-semibold text-white transition-colors hover:bg-teal-800 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2"
            >
              بخش GitHub Actions
            </button>
          )}
        </div>
      </div>

      <div className="border-t border-slate-100 bg-slate-50 px-4 py-2 lg:hidden">
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`rounded-md px-2.5 py-2 text-xs font-medium whitespace-nowrap text-center transition-colors ${
                  isActive
                    ? 'bg-white text-slate-900 border border-slate-200'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      </div>
    </header>
  );
}
