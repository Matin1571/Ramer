import { CalendarClock, HardDrive, RefreshCw, Server, Trash2 } from 'lucide-react';
import type { V2raySubscriptionItem } from '../types/ramer';
import { computeSubscriptionMetrics, formatBytesCompact } from '../utils/protocolEngine';

interface SubscriptionQuotaCardProps {
  subscription: V2raySubscriptionItem;
  variant: 'home' | 'configs';
  isRefreshing?: boolean;
  onRefresh?: (sub: V2raySubscriptionItem) => void;
  onDelete?: (id: string) => void;
  onOpenConfigs?: () => void;
}

export function SubscriptionQuotaCard({
  subscription,
  variant,
  isRefreshing = false,
  onRefresh,
  onDelete,
  onOpenConfigs,
}: SubscriptionQuotaCardProps) {
  const metrics = computeSubscriptionMetrics(subscription);

  const barColorClass =
    metrics.status === 'expired' || metrics.status === 'depleted'
      ? 'bg-red-600'
      : metrics.status === 'warning'
        ? 'bg-amber-500'
        : 'bg-teal-600';

  const statusToneClass =
    metrics.status === 'expired' || metrics.status === 'depleted'
      ? 'text-red-700'
      : metrics.status === 'warning'
        ? 'text-amber-700'
        : 'text-teal-700';

  const progressWidth =
    metrics.hasVolumeLimit && metrics.usagePercent !== null
      ? Math.max(metrics.usagePercent > 0 ? 4 : 0, Math.min(100, metrics.usagePercent))
      : 100;

  return (
    <article
      data-testid={variant === 'home' ? 'home-subscription-card' : 'configs-subscription-card'}
      className="rounded-lg border border-slate-200 bg-white px-5 py-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900">
            <span className="truncate">{subscription.title}</span>
            <span className="text-slate-300" aria-hidden="true">
              ·
            </span>
            <span className={`text-xs font-semibold ${statusToneClass}`}>{metrics.statusLabel}</span>
            <span className="text-slate-300" aria-hidden="true">
              ·
            </span>
            <span className="inline-flex items-center gap-1 text-xs font-normal text-slate-600 tabular-nums">
              <Server className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              <span>{subscription.uris.length} سرور</span>
            </span>
          </div>
          {subscription.url && (
            <p dir="ltr" className="truncate text-[11px] font-mono text-slate-500">
              {subscription.url}
            </p>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {subscription.url && onRefresh && (
            <button
              type="button"
              onClick={() => onRefresh(subscription)}
              disabled={isRefreshing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 text-teal-700 ${isRefreshing ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{isRefreshing ? 'در حال بروزرسانی...' : 'بروزرسانی'}</span>
            </button>
          )}

          {variant === 'home' && onOpenConfigs && (
            <button
              type="button"
              onClick={onOpenConfigs}
              className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-800 whitespace-nowrap"
            >
              مدیریت اشتراک V2Ray
            </button>
          )}

          {variant === 'configs' && onDelete && (
            <button
              type="button"
              aria-label={`حذف اشتراک ${subscription.title}`}
              onClick={() => onDelete(subscription.id)}
              className="inline-flex items-center gap-1 rounded-lg border border-red-200 bg-white px-2.5 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 whitespace-nowrap"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>حذف</span>
            </button>
          )}
        </div>
      </div>

      {/* Volume Progress Bar */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 tabular-nums">
            <HardDrive className="h-3.5 w-3.5 text-slate-400 shrink-0" aria-hidden="true" />
            {metrics.hasVolumeLimit && metrics.totalBytes !== null ? (
              <span dir="rtl" className="inline-flex items-center gap-1">
                <span>مصرف</span>
                <bdi dir="ltr" className="font-mono font-semibold text-slate-900">
                  {formatBytesCompact(metrics.usedBytes)}
                </bdi>
                <span>از</span>
                <bdi dir="ltr" className="font-mono font-semibold text-slate-900">
                  {formatBytesCompact(metrics.totalBytes)}
                </bdi>
              </span>
            ) : (
              <span>{metrics.volumeSummaryLabel}</span>
            )}
          </span>
          {metrics.hasVolumeLimit && metrics.usagePercent !== null ? (
            <span className={`text-xs font-semibold tabular-nums ${statusToneClass}`}>
              <bdi dir="ltr" className="font-mono">{metrics.usagePercent}%</bdi>{' '}
              <span>مصرف</span>
            </span>
          ) : (
            <span className="text-xs text-slate-500">بدون سقف حجم</span>
          )}
        </div>

        <div
          role="progressbar"
          aria-label="میزان مصرف حجم اشتراک"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={metrics.usagePercent ?? 100}
          className="h-2 w-full overflow-hidden rounded-full bg-slate-100"
        >
          <div
            className={`h-full transition-all duration-300 ${
              metrics.hasVolumeLimit ? barColorClass : 'bg-slate-300'
            }`}
            style={{ width: `${progressWidth}%` }}
          />
        </div>
      </div>

      {/* Quota & Expiry Strip */}
      <div className="grid grid-cols-1 gap-2 border-t border-slate-100 pt-2.5 text-xs sm:grid-cols-3">
        <div className="flex items-center justify-between sm:justify-start sm:gap-2">
          <span className="text-slate-500">حجم باقیمانده:</span>
          {metrics.hasVolumeLimit && metrics.remainingBytes !== null ? (
            <bdi dir="ltr" className="font-mono font-semibold text-slate-900 tabular-nums">
              {formatBytesCompact(metrics.remainingBytes)}
            </bdi>
          ) : (
            <span className="font-semibold text-slate-900">نامحدود</span>
          )}
        </div>
        <div className="flex items-center justify-between sm:justify-start sm:gap-2">
          <span className="inline-flex items-center gap-1 text-slate-500">
            <CalendarClock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            <span>اعتبار زمانی:</span>
          </span>
          <span className={`font-semibold tabular-nums ${metrics.hasExpiry ? statusToneClass : 'text-slate-700'}`}>
            {metrics.expiryLabel}
          </span>
        </div>
        <div className="flex items-center justify-between sm:justify-end sm:gap-2">
          <span className="text-slate-500">آخرین همگام‌سازی:</span>
          <span className="font-mono text-slate-700 tabular-nums">
            {new Date(subscription.updatedAtMs).toLocaleTimeString('fa-IR', {
              hour: '2-digit',
              minute: '2-digit',
            })}
          </span>
        </div>
      </div>
    </article>
  );
}
