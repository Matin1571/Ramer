import { useEffect, useRef, useState } from 'react';
import { Camera, ImageUp, X } from 'lucide-react';
import { decodeQrFromImageData, decodeQrFromImageFile } from '../utils/qrCodec';

interface QrScannerModalProps {
  open: boolean;
  title?: string;
  onDecoded: (decodedText: string) => void;
  onClose: () => void;
}

export function QrScannerModal({
  open,
  title = 'اسکن یا بارگذاری تصویر QR کد',
  onDecoded,
  onClose,
}: QrScannerModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const [cameraActive, setCameraActive] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const stopCamera = () => {
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    setCameraActive(false);
  };

  useEffect(() => {
    if (!open) {
      stopCamera();
      setScanError(null);
    }
    return () => {
      stopCamera();
    };
  }, [open]);

  useEffect(() => {
    if (!open || !cameraActive) return;
    let rafId = 0;
    let stopped = false;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');

    const tick = () => {
      if (stopped) return;
      const vid = videoRef.current;
      if (vid && vid.readyState >= 2 && vid.videoWidth > 0 && vid.videoHeight > 0 && ctx) {
        canvas.width = vid.videoWidth;
        canvas.height = vid.videoHeight;
        ctx.drawImage(vid, 0, 0, canvas.width, canvas.height);
        const frame = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = decodeQrFromImageData(frame.data, frame.width, frame.height);
        if (decoded) {
          stopCamera();
          onDecoded(decoded);
          onClose();
          return;
        }
      }
      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => {
      stopped = true;
      cancelAnimationFrame(rafId);
    };
  }, [open, cameraActive, onDecoded, onClose]);

  if (!open) return null;

  const handleStartCamera = async () => {
    setScanError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setScanError('دوربین زنده در این مرورگر در دسترس نیست؛ از دکمه انتخاب تصویر QR استفاده کنید.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
        audio: false,
      });
      streamRef.current = stream;
      setCameraActive(true);
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play().catch(() => {});
      }
    } catch {
      setScanError('دسترسی به دوربین تایید نشد یا دوربین متصل نیست؛ تصویر QR را از گالری انتخاب کنید.');
    }
  };

  const handleFileChange = async (file?: File | null) => {
    if (!file) return;
    setScanError(null);
    try {
      const decoded = await decodeQrFromImageFile(file);
      stopCamera();
      onDecoded(decoded);
      onClose();
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'خواندن تصویر QR ناموفق بود.');
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="qr-scanner-modal-title"
      className="ramer-backdrop-enter fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4"
      onClick={onClose}
    >
      <div
        className="ramer-modal-enter w-full max-w-md rounded-xl border border-slate-200 bg-white p-5 shadow-xl space-y-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-100 pb-3">
          <div>
            <h3 id="qr-scanner-modal-title" className="text-sm font-bold text-slate-900">
              {title}
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              تصویر اسکرین‌شات QR را انتخاب کنید یا با دوربین اسکن نمایید
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="بستن پنجره اسکن QR"
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <input
          ref={fileInputRef}
          type="file"
          accept="image/*"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = '';
            void handleFileChange(f);
          }}
        />

        {cameraActive && (
          <div className="overflow-hidden rounded-lg border border-slate-200 bg-slate-950">
            <video ref={videoRef} playsInline muted className="h-56 w-full object-cover" />
          </div>
        )}

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2.5 text-xs font-semibold text-white hover:bg-teal-800"
          >
            <ImageUp className="h-4 w-4" aria-hidden="true" />
            <span>انتخاب تصویر QR</span>
          </button>
          <button
            type="button"
            onClick={() => (cameraActive ? stopCamera() : void handleStartCamera())}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-xs font-semibold text-slate-800 hover:bg-slate-50"
          >
            <Camera className="h-4 w-4" aria-hidden="true" />
            <span>{cameraActive ? 'توقف دوربین' : 'اسکن با دوربین'}</span>
          </button>
        </div>

        {scanError && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
            {scanError}
          </div>
        )}
      </div>
    </div>
  );
}
