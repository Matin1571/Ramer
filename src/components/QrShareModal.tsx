import { useEffect, useState } from 'react';
import { Check, Copy, ExternalLink, X } from 'lucide-react';
import { generateQrDataUrl } from '../utils/qrCodec';

interface QrShareModalProps {
  open: boolean;
  title: string;
  subtitle?: string;
  value: string;
  actionLabel?: string;
  actionHref?: string;
  onClose: () => void;
}

export function QrShareModal({
  open,
  title,
  subtitle,
  value,
  actionLabel,
  actionHref,
  onClose,
}: QrShareModalProps) {
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [qrError, setQrError] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    if (!open || !value.trim()) {
      setQrDataUrl('');
      setQrError(null);
      return;
    }
    let cancelled = false;
    setQrError(null);
    void generateQrDataUrl(value)
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrError('تولید تصویر QR با خطا مواجه شد (متن ممکن است بیش از حد طولانی باشد).');
      });
    return () => {
      cancelled = true;
    };
  }, [open, value]);

  if (!open) return null;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="qr-share-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-5 shadow-xl space-y-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-100 pb-3">
          <div className="min-w-0 space-y-0.5">
            <h3 id="qr-share-modal-title" className="text-sm font-bold text-slate-900 truncate">
              {title}
            </h3>
            {subtitle && <p className="text-xs text-slate-500">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="بستن پنجره اشتراک‌گذاری"
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 shrink-0"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex flex-col items-center justify-center rounded-lg border border-slate-200 bg-slate-50 p-4">
          {qrDataUrl ? (
            <img
              src={qrDataUrl}
              alt={`کد QR برای ${title}`}
              className="h-52 w-52 rounded-lg border border-slate-200 bg-white p-2 object-contain"
            />
          ) : qrError ? (
            <p className="text-xs text-red-700 text-center py-8">{qrError}</p>
          ) : (
            <p className="text-xs text-slate-500 py-10">در حال ساخت QR کد...</p>
          )}
        </div>

        <div className="space-y-1.5">
          <label htmlFor="qr-share-value-box" className="block text-[11px] font-medium text-slate-600">
            لینک / مقدار قابل کپی
          </label>
          <textarea
            id="qr-share-value-box"
            readOnly
            dir="ltr"
            rows={value.length > 90 ? 3 : 2}
            value={value}
            onFocus={(e) => e.currentTarget.select()}
            className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-100 pt-3">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-teal-700 bg-white px-3.5 py-2 text-xs font-semibold text-teal-800 hover:bg-teal-50"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
            <span>{copied ? 'کپی شد' : 'کپی لینک'}</span>
          </button>
          {actionHref && actionLabel && (
            <a
              href={actionHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-teal-800"
            >
              <span>{actionLabel}</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          )}
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
          >
            بستن
          </button>
        </div>
      </div>
    </div>
  );
}
