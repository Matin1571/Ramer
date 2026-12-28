import { useEffect, useRef } from 'react';

export type OrbPreviewState = 'disconnected' | 'connecting' | 'connected';
export type PreviewProtocolKey = 'aether' | 'firefox' | 'psiphon' | 'tor' | 'v2ray' | 'ikev2' | 'dns';

interface ConnectOrbCanvasProps {
  state: OrbPreviewState;
  protocol: PreviewProtocolKey;
  isDay: boolean;
  burstKey: number;
  recoilKey: number;
  size?: number;
}

interface Palette {
  primary: string;
  secondary: string;
  connected: string;
  connecting: string;
}

function resolvePalette(protocol: PreviewProtocolKey, isDay: boolean): Palette {
  const connected = isDay ? '#059669' : '#10B981';
  switch (protocol) {
    case 'firefox':
      return {
        primary: isDay ? '#EA580C' : '#FB923C',
        secondary: isDay ? '#C2410C' : '#F97316',
        connecting: isDay ? '#D97706' : '#FDBA74',
        connected,
      };
    case 'psiphon':
      return {
        primary: isDay ? '#DB2777' : '#EC4899',
        secondary: isDay ? '#BE185D' : '#F472B6',
        connecting: isDay ? '#DB2777' : '#F9A8D4',
        connected,
      };
    case 'tor':
      return {
        primary: isDay ? '#7C3AED' : '#A855F7',
        secondary: isDay ? '#9333EA' : '#C084FC',
        connecting: isDay ? '#7C3AED' : '#D8B4FE',
        connected,
      };
    case 'v2ray':
      return {
        primary: isDay ? '#4338CA' : '#6366F1',
        secondary: isDay ? '#4F46E5' : '#818CF8',
        connecting: isDay ? '#4F46E5' : '#A5B4FC',
        connected,
      };
    case 'ikev2':
      return {
        primary: isDay ? '#CA8A04' : '#FACC15',
        secondary: isDay ? '#EAB308' : '#FDE047',
        connecting: isDay ? '#CA8A04' : '#FEF08A',
        connected,
      };
    case 'dns':
      return {
        primary: isDay ? '#0D9488' : '#2DD4BF',
        secondary: isDay ? '#0F766E' : '#14B8A6',
        connecting: isDay ? '#0D9488' : '#5EEAD4',
        connected,
      };
    default:
      // Aether — Electric Sky / Cyan
      return {
        primary: isDay ? '#0284C7' : '#38BDF8',
        secondary: isDay ? '#0EA5E9' : '#22D3EE',
        connecting: isDay ? '#D97706' : '#FBBF24',
        connected,
      };
  }
}

function hexToRgba(hex: string, alpha: number): string {
  const h = hex.replace('#', '');
  const r = parseInt(h.slice(0, 2), 16);
  const g = parseInt(h.slice(2, 4), 16);
  const b = parseInt(h.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${Math.max(0, Math.min(1, alpha)).toFixed(3)})`;
}

const SPARK_COUNT = 22;
const SPARKS = Array.from({ length: SPARK_COUNT }, (_, i) => {
  const baseAngle = (i / SPARK_COUNT) * Math.PI * 2;
  const jitter = (((i * 37) % 13) - 6) * 0.025;
  return {
    angle: baseAngle + jitter,
    speed: 0.72 + ((i * 53) % 11) * 0.048,
    length: 10 + ((i * 29) % 9) * 1.9,
    size: 1.6 + ((i * 17) % 5) * 0.42,
    tint: i % 3, // 0=white, 1=primary, 2=connected
  };
});

const NODE_COUNT = 6;
const NODES = Array.from({ length: NODE_COUNT }, (_, i) => ({
  angle: (i / NODE_COUNT) * Math.PI * 2,
  speed: i % 2 === 0 ? 0.28 + (i % 4) * 0.08 : -(0.22 + (i % 3) * 0.09),
  phase: i * 0.91,
}));

export function ConnectOrbCanvas({
  state,
  protocol,
  isDay,
  burstKey,
  recoilKey,
  size = 284,
}: ConnectOrbCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const stateRef = useRef<OrbPreviewState>(state);
  const protocolRef = useRef<PreviewProtocolKey>(protocol);
  const dayRef = useRef<boolean>(isDay);
  const burstRef = useRef<number>(-1);
  const recoilRef = useRef<number>(-1);
  const timeRef = useRef<number>(0);

  useEffect(() => {
    stateRef.current = state;
  }, [state]);

  useEffect(() => {
    protocolRef.current = protocol;
  }, [protocol]);

  useEffect(() => {
    dayRef.current = isDay;
  }, [isDay]);

  useEffect(() => {
    if (burstKey > 0) {
      burstRef.current = 0;
      recoilRef.current = -1;
    }
  }, [burstKey]);

  useEffect(() => {
    if (recoilKey > 0) {
      recoilRef.current = 0;
      burstRef.current = -1;
    }
  }, [recoilKey]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(size * dpr);
    canvas.height = Math.round(size * dpr);

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    let rafId = 0;
    let lastTs = performance.now();

    const draw = (ts: number) => {
      const dt = Math.min(0.06, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;

      if (!reducedMotion) {
        timeRef.current += dt;
      }
      if (burstRef.current >= 0) {
        burstRef.current += dt / 0.95;
        if (burstRef.current >= 1) burstRef.current = -1;
      }
      if (recoilRef.current >= 0) {
        recoilRef.current += dt / 0.48;
        if (recoilRef.current >= 1) recoilRef.current = -1;
      }

      const t = timeRef.current;
      const curState = stateRef.current;
      const curDay = dayRef.current;
      const pal = resolvePalette(protocolRef.current, curDay);

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, size, size);

      const cx = size * 0.5;
      const cy = size * 0.5;
      const maxR = size * 0.49;
      const coreR = maxR * 0.59;
      const breath = (Math.sin(t * 1.9) + 1) * 0.5;

      if (curState === 'disconnected') {
        // 1) Calm breathing ambient aura
        const grad = ctx.createRadialGradient(cx, cy, maxR * 0.42, cx, cy, maxR * (0.91 + breath * 0.05));
        grad.addColorStop(0, hexToRgba(pal.primary, curDay ? 0.22 : 0.28 + breath * 0.08));
        grad.addColorStop(0.6, hexToRgba(pal.primary, curDay ? 0.09 : 0.12));
        grad.addColorStop(1, hexToRgba(pal.primary, 0));
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(cx, cy, maxR * 0.98, 0, Math.PI * 2);
        ctx.fill();

        // 2) Precision compass/horology ticks rotating slowly
        const tickOuter = maxR * 0.89;
        const tickInner = maxR * 0.835;
        const tickCardinal = maxR * 0.785;
        const slowAngle = t * 0.09;
        ctx.lineCap = 'round';
        for (let i = 0; i < 48; i++) {
          const isMajor = i % 12 === 0;
          const isMid = i % 6 === 0;
          const ang = slowAngle + (i * Math.PI * 2) / 48;
          const ca = Math.cos(ang);
          const sa = Math.sin(ang);
          const inner = isMajor ? tickCardinal : isMid ? tickInner - 2 : tickInner;
          ctx.strokeStyle = hexToRgba(
            pal.primary,
            isMajor ? (curDay ? 0.58 : 0.65) : isMid ? (curDay ? 0.36 : 0.38) : curDay ? 0.2 : 0.22,
          );
          ctx.lineWidth = isMajor ? 1.7 : 0.95;
          ctx.beginPath();
          ctx.moveTo(cx + ca * inner, cy + sa * inner);
          ctx.lineTo(cx + ca * tickOuter, cy + sa * tickOuter);
          ctx.stroke();
        }

        // 3) Subtle dotted outer track
        ctx.save();
        ctx.setLineDash([2.4, 5.8]);
        ctx.strokeStyle = hexToRgba(pal.primary, curDay ? 0.34 : 0.28);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(cx, cy, maxR * 0.935, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();

        // 4) Counter-drifting twin hairline arcs hugging button
        const midR = coreR * 1.18;
        const rot = t * 0.38;
        ctx.lineCap = 'round';
        ctx.lineWidth = 2.0;
        ctx.strokeStyle = hexToRgba(pal.primary, curDay ? 0.68 : 0.72);
        ctx.beginPath();
        ctx.arc(cx, cy, midR, rot, rot + 1.36);
        ctx.stroke();
        ctx.strokeStyle = hexToRgba(pal.secondary, curDay ? 0.52 : 0.58);
        ctx.beginPath();
        ctx.arc(cx, cy, midR, rot + Math.PI, rot + Math.PI + 1.08);
        ctx.stroke();

        // 5) Soft inner silhouette halo
        ctx.strokeStyle = hexToRgba(pal.primary, (curDay ? 0.22 : 0.26) + breath * 0.14);
        ctx.lineWidth = 1.0;
        ctx.beginPath();
        ctx.arc(cx, cy, coreR * 1.08, 0, Math.PI * 2);
        ctx.stroke();

        // 6) Quiet orbiting pearl marker on outer track
        const orbA = t * 0.48;
        const ox = cx + Math.cos(orbA) * maxR * 0.935;
        const oy = cy + Math.sin(orbA) * maxR * 0.935;
        ctx.fillStyle = hexToRgba(pal.primary, curDay ? 0.35 : 0.45);
        ctx.beginPath();
        ctx.arc(ox, oy, 5.4, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = curDay ? pal.primary : '#FFFFFF';
        ctx.beginPath();
        ctx.arc(ox, oy, 2.3, 0, Math.PI * 2);
        ctx.fill();
      } else if (curState === 'connecting') {
        const pulse = (Math.sin(t * 5.2) + 1) * 0.5;

        // 1) Charging radial aura
        const grad = ctx.createRadialGradient(cx, cy, maxR * 0.38, cx, cy, maxR * (0.94 + pulse * 0.04));
        grad.addColorStop(0, hexToRgba(pal.connecting, curDay ? 0.28 : 0.38));
        grad.addColorStop(0.62, hexToRgba(pal.primary, curDay ? 0.13 : 0.18));
        grad.addColorStop(1, hexToRgba(pal.connecting, 0));
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(cx, cy, maxR, 0, Math.PI * 2);
        ctx.fill();

        // 2) Seamless silky radar sweep wedge using conic gradient
        const radarR = maxR * 0.94;
        const sweepRad = (t * 4.1) % (Math.PI * 2);
        const wedgeSpan = 1.65;
        if (typeof ctx.createConicGradient === 'function') {
          const conic = ctx.createConicGradient(sweepRad - wedgeSpan, cx, cy);
          conic.addColorStop(0, hexToRgba(pal.connecting, 0));
          conic.addColorStop(0.14, hexToRgba(pal.connecting, curDay ? 0.16 : 0.22));
          conic.addColorStop(wedgeSpan / (Math.PI * 2), hexToRgba(pal.primary, curDay ? 0.34 : 0.42));
          conic.addColorStop(Math.min(1, wedgeSpan / (Math.PI * 2) + 0.008), hexToRgba(pal.primary, 0));
          conic.addColorStop(1, hexToRgba(pal.connecting, 0));
          ctx.fillStyle = conic;
          ctx.beginPath();
          ctx.moveTo(cx, cy);
          ctx.arc(cx, cy, radarR, sweepRad - wedgeSpan, sweepRad);
          ctx.closePath();
          ctx.fill();
        } else {
          ctx.fillStyle = hexToRgba(pal.primary, curDay ? 0.16 : 0.22);
          ctx.beginPath();
          ctx.moveTo(cx, cy);
          ctx.arc(cx, cy, radarR, sweepRad - wedgeSpan * 0.65, sweepRad);
          ctx.closePath();
          ctx.fill();
        }

        // Crisp leading radar beam edge
        ctx.strokeStyle = hexToRgba(pal.primary, curDay ? 0.65 : 0.85);
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.moveTo(cx + Math.cos(sweepRad) * coreR, cy + Math.sin(sweepRad) * coreR);
        ctx.lineTo(cx + Math.cos(sweepRad) * radarR, cy + Math.sin(sweepRad) * radarR);
        ctx.stroke();

        // 3) 3 staggered sonar pulse rings
        for (let i = 0; i < 3; i++) {
          const phase = (t * 0.85 + i * 0.333) % 1;
          const ease = 1 - Math.pow(1 - phase, 2.2);
          const rad = coreR * 0.98 + ease * (maxR * 0.97 - coreR * 0.98);
          const alpha = Math.pow(1 - phase, 1.4) * (curDay ? 0.6 : 0.74);
          ctx.strokeStyle = hexToRgba(i === 1 ? pal.primary : pal.connecting, alpha);
          ctx.lineWidth = 2.1 - ease * 1.1;
          ctx.beginPath();
          ctx.arc(cx, cy, rad, 0, Math.PI * 2);
          ctx.stroke();
        }

        // 4) Illuminated telemetry ticks brightened near sweep
        const tickOuter = maxR * 0.91;
        const tickInner = maxR * 0.85;
        ctx.lineCap = 'round';
        for (let i = 0; i < 48; i++) {
          const ang = (i * Math.PI * 2) / 48;
          let diff = (sweepRad - ang) % (Math.PI * 2);
          if (diff < 0) diff += Math.PI * 2;
          const wake = diff < 1.3 ? 1 - diff / 1.3 : 0;
          const isMajor = i % 6 === 0;
          ctx.strokeStyle = hexToRgba(
            wake > 0.4 ? pal.connecting : pal.primary,
            Math.min(1, 0.2 + wake * 0.75 + (isMajor ? 0.12 : 0)),
          );
          ctx.lineWidth = isMajor ? 1.7 : 1.0;
          ctx.beginPath();
          ctx.moveTo(cx + Math.cos(ang) * tickInner, cy + Math.sin(ang) * tickInner);
          ctx.lineTo(cx + Math.cos(ang) * tickOuter, cy + Math.sin(ang) * tickOuter);
          ctx.stroke();
        }

        // 5) Counter-rotating kinetic segmented arcs
        const rOut = maxR * 0.78;
        const rIn = coreR * 1.13;
        const fastCw = t * 3.4;
        const medCcw = -t * 2.45;
        ctx.lineCap = 'round';
        ctx.lineWidth = 2.9;
        ctx.strokeStyle = hexToRgba(pal.connecting, curDay ? 0.86 : 0.92);
        for (let k = 0; k < 3; k++) {
          const a = fastCw + k * ((Math.PI * 2) / 3);
          ctx.beginPath();
          ctx.arc(cx, cy, rOut, a, a + 0.9);
          ctx.stroke();
        }
        ctx.lineWidth = 2.3;
        ctx.strokeStyle = hexToRgba(pal.primary, curDay ? 0.8 : 0.88);
        for (let k = 0; k < 2; k++) {
          const a = medCcw + k * Math.PI;
          ctx.beginPath();
          ctx.arc(cx, cy, rIn, a, a + 1.65);
          ctx.stroke();
        }

        // 6) Orbiting kinetic nodes
        for (const node of NODES) {
          const a = node.angle + t * node.speed * 3.8;
          const rN = maxR * (0.71 + (Math.sin(t * 2.8 + node.phase) + 1) * 0.085);
          const nx = cx + Math.cos(a) * rN;
          const ny = cy + Math.sin(a) * rN;
          ctx.fillStyle = hexToRgba(pal.connecting, 0.44);
          ctx.beginPath();
          ctx.arc(nx, ny, 4.5, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = '#FFFFFF';
          ctx.beginPath();
          ctx.arc(nx, ny, 1.9, 0, Math.PI * 2);
          ctx.fill();
        }
      } else {
        // CONNECTED — serene luminous shield choreography
        const grad = ctx.createRadialGradient(cx, cy, maxR * 0.4, cx, cy, maxR * (0.94 + breath * 0.045));
        grad.addColorStop(0, hexToRgba(pal.connected, curDay ? 0.28 : 0.42));
        grad.addColorStop(0.62, hexToRgba(pal.primary, curDay ? 0.12 : 0.19));
        grad.addColorStop(1, hexToRgba(pal.connected, 0));
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(cx, cy, maxR, 0, Math.PI * 2);
        ctx.fill();

        // 2) Crisp radial crown ticks pulsing softly
        const tickOuter = maxR * 0.9;
        const tickInnerBase = maxR * 0.845;
        ctx.lineCap = 'round';
        for (let i = 0; i < 60; i++) {
          const ang = (i * Math.PI * 2) / 60;
          const isMajor = i % 5 === 0;
          const wave = (Math.sin(ang * 3 - t * 2.6) + 1) * 0.5;
          ctx.strokeStyle = hexToRgba(
            isMajor ? pal.connected : pal.primary,
            (isMajor ? 0.42 : 0.2) + wave * (isMajor ? 0.46 : 0.22),
          );
          ctx.lineWidth = isMajor ? 1.65 : 0.85;
          const inner = isMajor ? tickInnerBase - (1.8 + wave * 2.1) : tickInnerBase;
          ctx.beginPath();
          ctx.moveTo(cx + Math.cos(ang) * inner, cy + Math.sin(ang) * inner);
          ctx.lineTo(cx + Math.cos(ang) * tickOuter, cy + Math.sin(ang) * tickOuter);
          ctx.stroke();
        }

        // 3) Quiet breathing shield halo rings
        ctx.strokeStyle = hexToRgba(pal.connected, (curDay ? 0.3 : 0.38) + breath * 0.24);
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.arc(cx, cy, coreR * (1.1 + breath * 0.048), 0, Math.PI * 2);
        ctx.stroke();

        ctx.strokeStyle = hexToRgba(pal.primary, curDay ? 0.22 : 0.25);
        ctx.lineWidth = 0.85;
        ctx.beginPath();
        ctx.arc(cx, cy, maxR * 0.94, 0, Math.PI * 2);
        ctx.stroke();

        // 4) Harmonic dual flowing energy arcs
        const rOut = maxR * 0.81;
        const rIn = coreR * 1.17;
        const slowOrbit = t * 0.8;
        const counterOrbit = -t * 0.52;

        ctx.lineCap = 'round';
        ctx.lineWidth = 2.6;
        ctx.strokeStyle = hexToRgba(pal.connected, curDay ? 0.85 : 0.92);
        ctx.beginPath();
        ctx.arc(cx, cy, rOut, slowOrbit, slowOrbit + 2.05);
        ctx.stroke();
        ctx.strokeStyle = hexToRgba(pal.primary, curDay ? 0.62 : 0.68);
        ctx.beginPath();
        ctx.arc(cx, cy, rOut, slowOrbit + Math.PI, slowOrbit + Math.PI + 1.64);
        ctx.stroke();

        ctx.lineWidth = 1.85;
        ctx.strokeStyle = hexToRgba(pal.secondary, curDay ? 0.66 : 0.74);
        ctx.beginPath();
        ctx.arc(cx, cy, rIn, counterOrbit, counterOrbit + 2.3);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(cx, cy, rIn, counterOrbit + Math.PI, counterOrbit + Math.PI + 2.3);
        ctx.stroke();

        // 5) 3 tranquil orbiting shield pearls
        for (let i = 0; i < 3; i++) {
          const a = slowOrbit + i * ((Math.PI * 2) / 3);
          const px = cx + Math.cos(a) * rOut;
          const py = cy + Math.sin(a) * rOut;
          ctx.fillStyle = hexToRgba(pal.connected, 0.42);
          ctx.beginPath();
          ctx.arc(px, py, 6.2, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = curDay ? pal.connected : '#FFFFFF';
          ctx.beginPath();
          ctx.arc(px, py, 2.3, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // Transient disconnect recoil contraction ring
      const rp = recoilRef.current;
      if (rp >= 0 && rp <= 1) {
        const ease = 1 - Math.pow(1 - rp, 2);
        const rad = coreR * (1.28 - ease * 0.34);
        ctx.strokeStyle = hexToRgba(pal.primary, (1 - ease) * (curDay ? 0.6 : 0.75));
        ctx.lineWidth = 2.6 - ease * 1.4;
        ctx.beginPath();
        ctx.arc(cx, cy, rad, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Transient connect-success dual shockwave + radial sparks
      const bp = burstRef.current;
      if (bp >= 0 && bp <= 1) {
        const easeOut = 1 - Math.pow(1 - bp, 3);
        const fade = Math.pow(1 - bp, 1.45);

        if (bp < 0.45) {
          const f = 1 - bp / 0.45;
          ctx.strokeStyle = hexToRgba(curDay ? pal.connected : '#FFFFFF', f * 0.62);
          ctx.lineWidth = 8 * f + 2;
          ctx.beginPath();
          ctx.arc(cx, cy, coreR * (1 + (1 - f) * 0.24), 0, Math.PI * 2);
          ctx.stroke();
        }

        const rWave1 = coreR * 0.96 + easeOut * (maxR * 1.05 - coreR * 0.96);
        ctx.strokeStyle = hexToRgba(pal.connected, fade * 0.94);
        ctx.lineWidth = 3.6 * (1 - bp) + 0.6;
        ctx.beginPath();
        ctx.arc(cx, cy, rWave1, 0, Math.PI * 2);
        ctx.stroke();

        if (bp > 0.12) {
          const p2 = Math.min(1, (bp - 0.12) / 0.88);
          const ease2 = 1 - Math.pow(1 - p2, 2.5);
          const rWave2 = coreR * 0.98 + ease2 * (maxR * 1.08 - coreR * 0.98);
          ctx.strokeStyle = hexToRgba(pal.primary, Math.pow(1 - p2, 1.6) * 0.72);
          ctx.lineWidth = 2.2 * (1 - p2) + 0.4;
          ctx.beginPath();
          ctx.arc(cx, cy, rWave2, 0, Math.PI * 2);
          ctx.stroke();
        }

        ctx.lineCap = 'round';
        for (const sp of SPARKS) {
          const dist = coreR * 0.96 + easeOut * sp.speed * (maxR * 0.44);
          const tailLen = sp.length * (1 - bp * 0.72);
          const ca = Math.cos(sp.angle);
          const sa = Math.sin(sp.angle);
          const r0 = Math.max(coreR * 0.85, dist - tailLen);
          const tint =
            sp.tint === 0 ? (curDay ? pal.connected : '#FFFFFF') : sp.tint === 1 ? pal.primary : pal.connected;
          ctx.strokeStyle = hexToRgba(tint, fade * 0.92);
          ctx.lineWidth = sp.size * (1 - bp * 0.5);
          ctx.beginPath();
          ctx.moveTo(cx + ca * r0, cy + sa * r0);
          ctx.lineTo(cx + ca * dist, cy + sa * dist);
          ctx.stroke();
        }
      }

      rafId = window.requestAnimationFrame(draw);
    };

    rafId = window.requestAnimationFrame(draw);
    return () => {
      window.cancelAnimationFrame(rafId);
    };
  }, [size]);

  return (
    <canvas
      ref={canvasRef}
      data-testid="connect-orb-canvas"
      data-state={state}
      style={{ width: size, height: size }}
      className="pointer-events-none select-none block"
      aria-hidden="true"
    />
  );
}
