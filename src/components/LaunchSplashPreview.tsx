import { useEffect, useRef } from 'react';
import { ShieldCheck } from 'lucide-react';

interface LaunchSplashPreviewProps {
  visible: boolean;
  isDay: boolean;
  subtitle: string;
  onFinished: () => void;
}

/**
 * Web preview counterpart to Android LaunchSplashView.kt:
 * unfolding aurora plumes, sweeping horology rings, crystalline shockwave,
 * radiating light rays, glowing shield crest, and silky dissolve reveal.
 */
export function LaunchSplashPreview({
  visible,
  isDay,
  subtitle,
  onFinished,
}: LaunchSplashPreviewProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const onFinishedRef = useRef(onFinished);
  onFinishedRef.current = onFinished;

  useEffect(() => {
    if (!visible) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const parent = canvas.parentElement;
    const w = parent ? parent.clientWidth : 382;
    const h = parent ? parent.clientHeight : 612;
    canvas.width = Math.max(1, Math.round(w * dpr));
    canvas.height = Math.max(1, Math.round(h * dpr));
    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const sparks = Array.from({ length: 36 }, (_, i) => {
      const seed = (i + 1) * 91.7;
      return {
        angle: (i / 36) * Math.PI * 2 + Math.sin(seed) * 0.14,
        distFrac: 0.24 + (Math.sin(seed * 3.17) * 0.5 + 0.5) * 0.42,
        r: 1.2 + (Math.cos(seed * 5.13) * 0.5 + 0.5) * 2.2,
        phase: seed % 6.28,
      };
    });

    const durationMs = 1750;
    const startTs = performance.now();
    let rafId = 0;
    let doneCalled = false;

    const draw = (now: number) => {
      const elapsed = now - startTs;
      const p = Math.min(1, Math.max(0, elapsed / 1450));
      const easeOut = 1 - Math.pow(1 - p, 3);
      const t = elapsed / 1000;

      const cx = w * 0.5;
      const cy = h * 0.44;
      const minDim = Math.min(w, h);

      // 1. Deep sky base
      const bg = ctx.createLinearGradient(0, 0, 0, h);
      if (isDay) {
        bg.addColorStop(0, '#EAF3FF');
        bg.addColorStop(0.5, '#F5F9FF');
        bg.addColorStop(1, '#DFECFA');
      } else {
        bg.addColorStop(0, '#020815');
        bg.addColorStop(0.5, '#051128');
        bg.addColorStop(1, '#030A18');
      }
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, w, h);

      // 2. Unfolding aurora plumes
      const bloom = 0.35 + 0.65 * easeOut;
      const plumes: Array<[number, number, string]> = [
        [0.22, 0.24, '16, 185, 129'],
        [0.78, 0.26, '56, 189, 248'],
        [0.5, 0.42, '99, 102, 241'],
        [0.32, 0.62, '45, 212, 191'],
      ];
      plumes.forEach(([fx, fy, rgb], idx) => {
        const px = w * fx + Math.sin(t * 0.7 + idx * 1.4) * w * 0.05;
        const py = h * fy + Math.cos(t * 0.55 + idx * 1.9) * h * 0.025;
        const rad = minDim * (0.48 + idx * 0.07) * (0.65 + 0.35 * bloom);
        const peak = (isDay ? 0.24 : 0.34) * bloom;
        ctx.save();
        ctx.translate(px, py);
        ctx.scale(1.35, 0.72);
        const rg = ctx.createRadialGradient(0, 0, 0, 0, 0, rad);
        rg.addColorStop(0, `rgba(${rgb}, ${peak.toFixed(3)})`);
        rg.addColorStop(0.48, `rgba(${rgb}, ${(peak * 0.36).toFixed(3)})`);
        rg.addColorStop(1, `rgba(${rgb}, 0)`);
        ctx.fillStyle = rg;
        ctx.beginPath();
        ctx.arc(0, 0, rad, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      });

      // 3. Shockwave ring
      const waveP = Math.min(1, Math.max(0, (p - 0.12) / 0.72));
      if (waveP > 0 && waveP < 1) {
        const waveR = minDim * (0.12 + waveP * 0.56);
        const waveAlpha = Math.pow(1 - waveP, 1.6) * (isDay ? 0.6 : 0.85);
        ctx.strokeStyle = `rgba(56, 189, 248, ${waveAlpha.toFixed(3)})`;
        ctx.lineWidth = Math.max(0.8, 2.6 - waveP * 1.8);
        ctx.beginPath();
        ctx.arc(cx, cy, waveR, 0, Math.PI * 2);
        ctx.stroke();
      }

      // 4. Radiating rays
      const rayCount = 12;
      for (let i = 0; i < rayCount; i++) {
        const ang = (i / rayCount) * Math.PI * 2 + t * 0.22;
        const rIn = minDim * 0.19;
        const rOut = minDim * (0.29 + 0.06 * Math.sin(t * 2 + i));
        const a = easeOut * (isDay ? 0.22 : 0.36) * (i % 2 === 0 ? 1 : 0.7);
        ctx.strokeStyle = i % 2 === 0 ? `rgba(52, 211, 153, ${a.toFixed(3)})` : `rgba(56, 189, 248, ${a.toFixed(3)})`;
        ctx.lineWidth = 1.2;
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(ang) * rIn, cy + Math.sin(ang) * rIn);
        ctx.lineTo(cx + Math.cos(ang) * rOut, cy + Math.sin(ang) * rOut);
        ctx.stroke();
      }

      // 5. Outward crystalline sparks
      sparks.forEach((s) => {
        const burst = Math.min(1, Math.max(0, (p - 0.08) / 0.85));
        const bEase = 1 - Math.pow(1 - burst, 2.2);
        const dist = minDim * (0.09 + s.distFrac * bEase);
        const sx = cx + Math.cos(s.angle + t * 0.12) * dist;
        const sy = cy + Math.sin(s.angle + t * 0.12) * dist;
        const tw = 0.45 + 0.55 * Math.sin(t * 3.1 + s.phase);
        const a = easeOut * tw * (isDay ? 0.5 : 0.75);
        ctx.fillStyle = `rgba(186, 230, 253, ${a.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(sx, sy, s.r * 0.65, 0, Math.PI * 2);
        ctx.fill();
      });

      // 6. Dual precision horology rings & tick dial
      const outerR = minDim * 0.255;
      const innerR = minDim * 0.202;
      for (let i = 0; i < 36; i++) {
        const ang = (i / 36) * Math.PI * 2 - Math.PI / 2;
        const len = i % 3 === 0 ? 8 : 4.2;
        const a = easeOut * (i % 3 === 0 ? 0.58 : 0.28);
        ctx.strokeStyle = isDay ? `rgba(3, 105, 161, ${a.toFixed(3)})` : `rgba(125, 211, 252, ${a.toFixed(3)})`;
        ctx.lineWidth = 1.1;
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(ang) * (outerR - len * 0.5), cy + Math.sin(ang) * (outerR - len * 0.5));
        ctx.lineTo(cx + Math.cos(ang) * (outerR + len * 0.5), cy + Math.sin(ang) * (outerR + len * 0.5));
        ctx.stroke();
      }

      // Sweeping outer gradient arc
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(t * 0.5 - Math.PI / 2);
      const sg = ctx.createLinearGradient(-outerR, 0, outerR, outerR);
      sg.addColorStop(0, 'rgba(56, 189, 248, 0.85)');
      sg.addColorStop(0.55, 'rgba(16, 185, 129, 0.95)');
      sg.addColorStop(1, 'rgba(129, 140, 248, 0.35)');
      ctx.strokeStyle = sg;
      ctx.lineWidth = 2.6;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.arc(0, 0, outerR, 0, Math.PI * 2 * easeOut);
      ctx.stroke();
      ctx.restore();

      // Inner counter-rotating arc
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(-t * 0.68 + 1.05);
      ctx.strokeStyle = `rgba(52, 211, 153, ${(easeOut * (isDay ? 0.65 : 0.78)).toFixed(3)})`;
      ctx.lineWidth = 1.8;
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.arc(0, 0, innerR, 0, (220 / 180) * Math.PI * easeOut);
      ctx.stroke();
      ctx.beginPath();
      ctx.arc(0, 0, innerR, (248 / 180) * Math.PI, ((248 + 68 * easeOut) / 180) * Math.PI);
      ctx.stroke();
      ctx.restore();

      // 7. Central glowing shield crest
      const shScale = 0.72 + 0.28 * easeOut;
      const shR = minDim * 0.145 * shScale;
      ctx.beginPath();
      ctx.moveTo(cx, cy - shR * 1.15);
      ctx.bezierCurveTo(cx + shR * 0.58, cy - shR * 0.96, cx + shR * 1.02, cy - shR * 0.8, cx + shR * 0.98, cy - shR * 0.2);
      ctx.bezierCurveTo(cx + shR * 0.92, cy + shR * 0.54, cx + shR * 0.44, cy + shR * 0.96, cx, cy + shR * 1.18);
      ctx.bezierCurveTo(cx - shR * 0.44, cy + shR * 0.96, cx - shR * 0.92, cy + shR * 0.54, cx - shR * 0.98, cy - shR * 0.2);
      ctx.bezierCurveTo(cx - shR * 1.02, cy - shR * 0.8, cx - shR * 0.58, cy - shR * 0.96, cx, cy - shR * 1.15);
      ctx.closePath();

      const sfg = ctx.createRadialGradient(cx, cy - shR * 0.25, 0, cx, cy, shR * 1.45);
      sfg.addColorStop(0, `rgba(52, 211, 153, ${(easeOut * 0.38).toFixed(3)})`);
      sfg.addColorStop(0.55, `rgba(56, 189, 248, ${(easeOut * 0.24).toFixed(3)})`);
      sfg.addColorStop(1, `rgba(99, 102, 241, ${(easeOut * 0.08).toFixed(3)})`);
      ctx.fillStyle = sfg;
      ctx.fill();
      ctx.strokeStyle = `rgba(125, 211, 252, ${(easeOut * (isDay ? 0.78 : 0.9)).toFixed(3)})`;
      ctx.lineWidth = 1.9;
      ctx.stroke();

      if (elapsed < durationMs) {
        rafId = window.requestAnimationFrame(draw);
      } else if (!doneCalled) {
        doneCalled = true;
        onFinishedRef.current();
      }
    };

    rafId = window.requestAnimationFrame(draw);
    return () => {
      window.cancelAnimationFrame(rafId);
    };
  }, [visible, isDay]);

  if (!visible) return null;

  return (
    <div
      data-testid="launch-splash-overlay"
      onClick={onFinished}
      className="absolute inset-0 z-30 flex flex-col items-center justify-center rounded-[2.45rem] overflow-hidden cursor-pointer"
      role="status"
      aria-label="انیمیشن ورود RAM VPN"
    >
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />
      <div className="relative z-10 flex flex-col items-center text-center -mt-12">
        <div
          className={`flex h-20 w-20 items-center justify-center rounded-3xl border shadow-2xl ${
            isDay
              ? 'bg-white/80 border-sky-200 text-sky-700'
              : 'bg-slate-900/70 border-sky-300/40 text-emerald-300'
          } backdrop-blur-md`}
        >
          <ShieldCheck className="h-11 w-11" aria-hidden="true" />
        </div>
        <p
          className={`mt-7 text-2xl font-bold tracking-[0.18em] ${
            isDay ? 'text-slate-900' : 'text-slate-50'
          }`}
          dir="ltr"
        >
          RAM VPN
        </p>
        <p
          className={`mt-1.5 text-xs font-semibold ${
            isDay ? 'text-sky-700' : 'text-sky-300'
          }`}
        >
          {subtitle}
        </p>
      </div>
    </div>
  );
}
