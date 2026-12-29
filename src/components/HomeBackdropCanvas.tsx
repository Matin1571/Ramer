import { useEffect, useRef } from 'react';
import type { OrbPreviewState, PreviewProtocolKey } from './ConnectOrbCanvas';

export type BackdropStyle = 'aurora' | 'horizon' | 'orbital';

interface HomeBackdropCanvasProps {
  state: OrbPreviewState;
  protocol: PreviewProtocolKey;
  isDay: boolean;
  styleVariant: BackdropStyle;
}

type Rgb = [number, number, number];

interface AtmosphereTarget {
  bgTop: Rgb;
  bgMid: Rgb;
  bgBot: Rgb;
  primary: Rgb;
  secondary: Rgb;
  horizonGlow: Rgb;
  auroraA: Rgb;
  auroraB: Rgb;
  intensity: number;
  dayFactor: number;
}

function resolveProtocolRgb(protocol: PreviewProtocolKey, isDay: boolean): { primary: Rgb; secondary: Rgb } {
  switch (protocol) {
    case 'firefox':
      return isDay
        ? { primary: [234, 88, 12], secondary: [194, 65, 12] }
        : { primary: [251, 146, 60], secondary: [249, 115, 22] };
    case 'psiphon':
      return isDay
        ? { primary: [219, 39, 119], secondary: [190, 24, 93] }
        : { primary: [236, 72, 153], secondary: [244, 114, 182] };
    case 'tor':
      return isDay
        ? { primary: [124, 58, 237], secondary: [147, 51, 234] }
        : { primary: [168, 85, 247], secondary: [192, 132, 252] };
    case 'v2ray':
      return isDay
        ? { primary: [67, 56, 202], secondary: [79, 70, 229] }
        : { primary: [99, 102, 241], secondary: [129, 140, 248] };
    case 'ikev2':
      return isDay
        ? { primary: [202, 138, 4], secondary: [234, 179, 8] }
        : { primary: [250, 204, 21], secondary: [253, 224, 71] };
    case 'dns':
      return isDay
        ? { primary: [13, 148, 136], secondary: [15, 118, 110] }
        : { primary: [45, 212, 191], secondary: [20, 184, 166] };
    default:
      // Aether — Electric Sky / Cyan
      return isDay
        ? { primary: [2, 132, 199], secondary: [14, 165, 233] }
        : { primary: [56, 189, 248], secondary: [34, 211, 238] };
  }
}

function resolveAtmosphere(
  state: OrbPreviewState,
  protocol: PreviewProtocolKey,
  isDay: boolean,
): AtmosphereTarget {
  const proto = resolveProtocolRgb(protocol, isDay);

  if (isDay) {
    if (state === 'connected') {
      // Blend top ~25% in active protocol color (auroraA/secondary) fading into rich emerald below
      return {
        bgTop: [232, 242, 250],
        bgMid: [234, 248, 244],
        bgBot: [210, 238, 230],
        primary: [5, 150, 105],
        secondary: proto.primary,
        horizonGlow: [16, 185, 129],
        auroraA: proto.primary,
        auroraB: [16, 185, 129],
        intensity: 1.0,
        dayFactor: 1,
      };
    }
    if (state === 'connecting') {
      return {
        bgTop: [250, 244, 232],
        bgMid: [242, 247, 252],
        bgBot: [228, 238, 248],
        primary: [245, 158, 11],
        secondary: proto.primary,
        horizonGlow: [251, 191, 36],
        auroraA: [245, 158, 11],
        auroraB: proto.primary,
        intensity: 0.9,
        dayFactor: 1,
      };
    }
    return {
      bgTop: [241, 247, 253],
      bgMid: [246, 250, 254],
      bgBot: [224, 236, 247],
      primary: proto.primary,
      secondary: proto.secondary,
      horizonGlow: proto.primary,
      auroraA: proto.primary,
      auroraB: proto.secondary,
      intensity: 0.78,
      dayFactor: 1,
    };
  }

  // Night atmospheres — deep velvet obsidian/navy with restrained luminous scatter
  if (state === 'connected') {
    // Upper ~25% Aurora preserves active protocol color, fading smoothly into vibrant emerald green below
    return {
      bgTop: [5, 10, 22],
      bgMid: [3, 28, 30],
      bgBot: [2, 16, 18],
      primary: [16, 204, 134],
      secondary: proto.primary,
      horizonGlow: [52, 211, 153],
      auroraA: proto.primary,
      auroraB: [16, 204, 134],
      intensity: 1.14,
      dayFactor: 0,
    };
  }
  if (state === 'connecting') {
    return {
      bgTop: [9, 11, 26],
      bgMid: [11, 18, 38],
      bgBot: [4, 8, 20],
      primary: [245, 158, 11],
      secondary: proto.primary,
      horizonGlow: [251, 191, 36],
      auroraA: [245, 158, 11],
      auroraB: proto.primary,
      intensity: 0.96,
      dayFactor: 0,
    };
  }
  return {
    bgTop: [4, 9, 22],
    bgMid: [6, 16, 36],
    bgBot: [2, 5, 14],
    primary: proto.primary,
    secondary: proto.secondary,
    horizonGlow: proto.primary,
    auroraA: proto.primary,
    auroraB: proto.secondary,
    intensity: 0.88,
    dayFactor: 0,
  };
}

function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

function lerpRgb(cur: Rgb, target: Rgb, t: number): void {
  cur[0] = lerp(cur[0], target[0], t);
  cur[1] = lerp(cur[1], target[1], t);
  cur[2] = lerp(cur[2], target[2], t);
}

function rgba(rgb: Rgb, alpha: number): string {
  return `rgba(${Math.round(rgb[0])},${Math.round(rgb[1])},${Math.round(rgb[2])},${Math.max(0, Math.min(1, alpha)).toFixed(3)})`;
}

// Deterministic celestial starfield & subtle atmospheric dust
const STARS: Array<[number, number, number, number, number]> = Array.from({ length: 46 }, (_, i) => {
  const s1 = Math.sin(i * 127.1 + 311.7) * 43758.5453;
  const s2 = Math.sin(i * 269.5 + 183.3) * 43758.5453;
  const s3 = Math.sin(i * 419.2 + 71.1) * 43758.5453;
  const rx = s1 - Math.floor(s1);
  const ry = s2 - Math.floor(s2);
  const rr = s3 - Math.floor(s3);
  return [
    0.04 + rx * 0.92,
    0.03 + ry * 0.72,
    0.55 + rr * 1.15,
    i * 0.73,
    i % 5 === 0 ? 1 : 0, // slight warm/cool tint
  ];
});

let cachedGrainCanvas: HTMLCanvasElement | null = null;
function getGrainCanvas(): HTMLCanvasElement | null {
  if (typeof document === 'undefined') return null;
  if (cachedGrainCanvas) return cachedGrainCanvas;
  const c = document.createElement('canvas');
  c.width = 256;
  c.height = 256;
  const gctx = c.getContext('2d');
  if (!gctx) return null;
  const img = gctx.createImageData(256, 256);
  const d = img.data;
  let seed = 424242;
  for (let i = 0; i < d.length; i += 4) {
    seed = (seed * 16807) % 2147483647;
    const v = 108 + (seed % 40);
    d[i] = v;
    d[i + 1] = v;
    d[i + 2] = v;
    d[i + 3] = 255;
  }
  gctx.putImageData(img, 0, 0);
  cachedGrainCanvas = c;
  return c;
}

export function HomeBackdropCanvas({
  state,
  protocol,
  isDay,
  styleVariant,
}: HomeBackdropCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const targetRef = useRef<AtmosphereTarget>(resolveAtmosphere(state, protocol, isDay));
  const styleRef = useRef<BackdropStyle>(styleVariant);

  targetRef.current = resolveAtmosphere(state, protocol, isDay);
  styleRef.current = styleVariant;

  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    let width = container.clientWidth || 380;
    let height = container.clientHeight || 660;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      width = Math.max(200, container.clientWidth || 380);
      height = Math.max(360, container.clientHeight || 660);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(container);

    const grainCanvas = getGrainCanvas();
    const grainPattern = grainCanvas ? ctx.createPattern(grainCanvas, 'repeat') : null;

    // Live smoothly interpolated atmosphere state
    const cur: AtmosphereTarget = {
      bgTop: [...targetRef.current.bgTop] as Rgb,
      bgMid: [...targetRef.current.bgMid] as Rgb,
      bgBot: [...targetRef.current.bgBot] as Rgb,
      primary: [...targetRef.current.primary] as Rgb,
      secondary: [...targetRef.current.secondary] as Rgb,
      horizonGlow: [...targetRef.current.horizonGlow] as Rgb,
      auroraA: [...targetRef.current.auroraA] as Rgb,
      auroraB: [...targetRef.current.auroraB] as Rgb,
      intensity: targetRef.current.intensity,
      dayFactor: targetRef.current.dayFactor,
    };

    let active = true;
    let rafId = 0;
    let timeSec = 0;
    let lastTs = performance.now();

    const drawRibbon = (
      baseY: number,
      amp: number,
      freq: number,
      phase: number,
      thickness: number,
      color: Rgb,
      alpha: number,
    ) => {
      // Soft overlapping feathered radial plumes along a flowing sine path — zero hard edges anywhere
      const count = 9;
      ctx.save();
      for (let i = 0; i < count; i++) {
        const u = i / (count - 1);
        const px = -24 + u * (width + 48);
        const py =
          baseY +
          Math.sin(u * Math.PI * freq + phase) * amp +
          Math.cos(u * Math.PI * (freq * 0.55) - phase * 0.7) * (amp * 0.35);
        const edgeFade = Math.pow(Math.sin(u * Math.PI), 0.75);
        const rx = width * 0.34;
        const ry = thickness * (0.95 + 0.35 * Math.sin(u * Math.PI + phase * 0.5));
        ctx.save();
        ctx.translate(px, py);
        ctx.rotate(Math.sin(u * Math.PI * freq + phase) * 0.16);
        ctx.scale(rx, ry);
        const g = ctx.createRadialGradient(0, 0, 0, 0, 0, 1);
        const peak = alpha * 0.38 * (0.35 + 0.65 * edgeFade);
        g.addColorStop(0, rgba(color, peak));
        g.addColorStop(0.38, rgba(color, peak * 0.55));
        g.addColorStop(0.72, rgba(color, peak * 0.16));
        g.addColorStop(1, rgba(color, 0));
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(0, 0, 1, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }
      ctx.restore();
    };

    const drawEarthLimb = (orbY: number, glowColor: Rgb, alphaScale: number, isLightBlend: number) => {
      const limbR = width * 2.15;
      const limbCy = height + limbR - height * 0.14;

      // Soft upward atmospheric scatter above horizon arc
      const scatter = ctx.createRadialGradient(
        width * 0.5,
        limbCy - limbR,
        4,
        width * 0.5,
        limbCy - limbR,
        width * 0.92,
      );
      scatter.addColorStop(0, rgba(glowColor, (isLightBlend > 0.5 ? 0.28 : 0.34) * alphaScale));
      scatter.addColorStop(0.42, rgba(cur.secondary, (isLightBlend > 0.5 ? 0.12 : 0.14) * alphaScale));
      scatter.addColorStop(1, rgba(glowColor, 0));
      ctx.fillStyle = scatter;
      ctx.fillRect(0, orbY + 20, width, height - (orbY + 20));

      // Planetary limb fill beneath the curve
      const bodyGrad = ctx.createLinearGradient(0, height * 0.78, 0, height);
      if (isLightBlend > 0.5) {
        bodyGrad.addColorStop(0, `rgba(255,255,255,${(0.72 * Math.min(1, isLightBlend)).toFixed(3)})`);
        bodyGrad.addColorStop(1, rgba(cur.bgBot, 0.92));
      } else {
        bodyGrad.addColorStop(0, rgba(cur.bgMid, 0.58));
        bodyGrad.addColorStop(0.35, rgba(cur.bgBot, 0.88));
        bodyGrad.addColorStop(1, rgba([1, 4, 12], 0.96));
      }
      ctx.beginPath();
      ctx.arc(width * 0.5, limbCy, limbR, Math.PI * 1.32, Math.PI * 1.68);
      ctx.lineTo(width + 40, height + 40);
      ctx.lineTo(-40, height + 40);
      ctx.closePath();
      ctx.fillStyle = bodyGrad;
      ctx.fill();

      // Razor-thin specular limb highlight line with subtle halo bloom
      ctx.save();
      const rimGrad = ctx.createLinearGradient(0, 0, width, 0);
      rimGrad.addColorStop(0, rgba(glowColor, 0));
      rimGrad.addColorStop(0.22, rgba(glowColor, (isLightBlend > 0.5 ? 0.34 : 0.45) * alphaScale));
      rimGrad.addColorStop(
        0.5,
        rgba(isLightBlend > 0.5 ? [255, 255, 255] : [224, 242, 254], (isLightBlend > 0.5 ? 0.92 : 0.82) * alphaScale),
      );
      rimGrad.addColorStop(0.78, rgba(glowColor, (isLightBlend > 0.5 ? 0.34 : 0.45) * alphaScale));
      rimGrad.addColorStop(1, rgba(glowColor, 0));
      ctx.strokeStyle = rimGrad;
      ctx.lineWidth = 4.5;
      ctx.globalAlpha = isLightBlend > 0.5 ? 0.28 : 0.24;
      ctx.beginPath();
      ctx.arc(width * 0.5, limbCy, limbR, Math.PI * 1.36, Math.PI * 1.64);
      ctx.stroke();
      ctx.globalAlpha = 1;
      ctx.lineWidth = 1.45;
      ctx.beginPath();
      ctx.arc(width * 0.5, limbCy, limbR, Math.PI * 1.36, Math.PI * 1.64);
      ctx.stroke();
      ctx.restore();
    };

    const drawOrbitalGeometry = (cx: number, cy: number, variant: BackdropStyle, d: number, t: number) => {
      ctx.save();
      const subtleAlpha = variant === 'orbital' ? (d > 0.5 ? 0.14 : 0.16) : d > 0.5 ? 0.07 : 0.075;

      // Concentric instrument rings fading gently outward
      const radii = variant === 'orbital' ? [126, 178, 232, 294, 362] : [148, 212, 286];
      for (let i = 0; i < radii.length; i++) {
        const rad = radii[i];
        const fade = 1 - i / (radii.length + 0.6);
        ctx.strokeStyle = rgba(cur.primary, subtleAlpha * fade * cur.intensity);
        ctx.lineWidth = i === 0 && variant === 'orbital' ? 1.1 : 0.75;
        if (i % 2 === 1) {
          ctx.setLineDash([3, 7]);
        } else {
          ctx.setLineDash([]);
        }
        ctx.beginPath();
        ctx.arc(cx, cy, rad, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.setLineDash([]);

      // Tilted grand orbital ellipses uniting the home screen with the 3D globe
      if (variant === 'orbital') {
        const tiltSets: Array<[number, number, number, number]> = [
          [-0.36, 204, 72, 0.22],
          [0.44, 246, 88, 0.16],
          [-0.08, 310, 128, 0.1],
        ];
        for (const [rot, rx, ry, aBoost] of tiltSets) {
          ctx.save();
          ctx.translate(cx, cy);
          ctx.rotate(rot + Math.sin(t * 0.16 + rot * 4) * 0.04);
          ctx.strokeStyle = rgba(cur.secondary, aBoost * (d > 0.5 ? 0.62 : 0.72));
          ctx.lineWidth = 0.85;
          ctx.beginPath();
          ctx.ellipse(0, 0, rx, ry, 0, 0, Math.PI * 2);
          ctx.stroke();

          // Tiny quiet node gliding along the first two orbital paths
          if (aBoost > 0.14) {
            const ang = t * (rot < 0 ? 0.22 : -0.17) + rot * 5;
            const nx = Math.cos(ang) * rx;
            const ny = Math.sin(ang) * ry;
            ctx.fillStyle = rgba(cur.primary, d > 0.5 ? 0.45 : 0.55);
            ctx.beginPath();
            ctx.arc(nx, ny, 2.2, 0, Math.PI * 2);
            ctx.fill();
          }
          ctx.restore();
        }

        // Faint astronomical meridian crosshair clipped quietly behind orb
        ctx.strokeStyle = rgba(cur.primary, d > 0.5 ? 0.07 : 0.065);
        ctx.lineWidth = 0.7;
        ctx.beginPath();
        ctx.moveTo(cx, 24);
        ctx.lineTo(cx, height - 110);
        ctx.moveTo(24, cy);
        ctx.lineTo(width - 24, cy);
        ctx.stroke();

        // Outer compass tick marks at 30-degree intervals
        const tickR = 232;
        ctx.strokeStyle = rgba(cur.primary, d > 0.5 ? 0.18 : 0.18);
        ctx.lineWidth = 1.0;
        for (let i = 0; i < 12; i++) {
          const ang = (i * Math.PI * 2) / 12 + t * 0.015;
          ctx.beginPath();
          ctx.moveTo(cx + Math.cos(ang) * (tickR - 6), cy + Math.sin(ang) * (tickR - 6));
          ctx.lineTo(cx + Math.cos(ang) * (tickR + 6), cy + Math.sin(ang) * (tickR + 6));
          ctx.stroke();
        }
      }
      ctx.restore();
    };

    const frame = (ts: number) => {
      if (!active) return;
      const dt = Math.min(0.05, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;
      if (!reducedMotion) timeSec += dt;

      // Gentle mist/fog crossfade (~2.4s settle) so state and protocol color shifts glide smoothly
      const ease = 1 - Math.exp(-dt * 1.25);
      const tgt = targetRef.current;
      lerpRgb(cur.bgTop, tgt.bgTop, ease);
      lerpRgb(cur.bgMid, tgt.bgMid, ease);
      lerpRgb(cur.bgBot, tgt.bgBot, ease);
      lerpRgb(cur.primary, tgt.primary, ease);
      lerpRgb(cur.secondary, tgt.secondary, ease);
      lerpRgb(cur.horizonGlow, tgt.horizonGlow, ease);
      lerpRgb(cur.auroraA, tgt.auroraA, ease);
      lerpRgb(cur.auroraB, tgt.auroraB, ease);
      cur.intensity = lerp(cur.intensity, tgt.intensity, ease);
      cur.dayFactor = lerp(cur.dayFactor, tgt.dayFactor, ease);

      const d = cur.dayFactor;
      const variant = styleRef.current;
      const cx = width * 0.5;
      const orbY = height * 0.375;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // 1) Rich multi-stop seamless base canvas
      const baseGrad = ctx.createLinearGradient(0, 0, 0, height);
      baseGrad.addColorStop(0, rgba(cur.bgTop, 1));
      baseGrad.addColorStop(0.46, rgba(cur.bgMid, 1));
      baseGrad.addColorStop(1, rgba(cur.bgBot, 1));
      ctx.fillStyle = baseGrad;
      ctx.fillRect(0, 0, width, height);

      // 2) Upper ~25% protocol crown skylight wash (distinctly preserves protocol tint when CONNECTED)
      const topWash = ctx.createLinearGradient(0, 0, 0, height * 0.40);
      topWash.addColorStop(0, rgba(cur.secondary, (d > 0.5 ? 0.24 : 0.34) * cur.intensity));
      topWash.addColorStop(0.55, rgba(cur.secondary, (d > 0.5 ? 0.09 : 0.14) * cur.intensity));
      topWash.addColorStop(1, rgba(cur.secondary, 0));
      ctx.fillStyle = topWash;
      ctx.fillRect(0, 0, width, height * 0.40);

      // 3) Quiet starfield (fades out gracefully in Day mode)
      if (d < 0.92) {
        const starVis = 1 - d;
        for (const [sx, sy, sr, ph, tint] of STARS) {
          const tw = 0.28 + 0.72 * ((Math.sin(timeSec * 1.15 + ph) + 1) * 0.5);
          const alpha = tw * 0.52 * starVis;
          ctx.fillStyle =
            tint === 1
              ? `rgba(186,230,253,${alpha.toFixed(3)})`
              : `rgba(241,245,249,${alpha.toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(sx * width, sy * height, sr, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // 4) Variant-specific signature atmospheric composition
      if (variant === 'aurora') {
        const breathe = 0.88 + 0.12 * Math.sin(timeSec * 0.7);
        // Upper ~25% ribbon keeps active protocol hue when CONNECTED
        drawRibbon(
          height * 0.15,
          24,
          1.45,
          timeSec * 0.28,
          76,
          cur.auroraA,
          (d > 0.5 ? 0.26 : 0.32) * cur.intensity * breathe,
        );
        // Mid transition ribbon blends smoothly into vibrant emerald when CONNECTED
        drawRibbon(
          height * 0.35,
          24,
          1.15,
          -timeSec * 0.22 + 1.8,
          98,
          cur.auroraB,
          (d > 0.5 ? 0.24 : 0.30) * cur.intensity,
        );
        // Lower horizon curtain in glowing emerald when CONNECTED
        drawRibbon(
          height * 0.58,
          18,
          1.6,
          timeSec * 0.18 + 3.2,
          78,
          cur.horizonGlow,
          (d > 0.5 ? 0.20 : 0.26) * cur.intensity,
        );
      } else if (variant === 'horizon') {
        // Serene atmospheric sanctuary glow behind orb (no heavy ribbons)
        const dome = ctx.createRadialGradient(cx, orbY, 24, cx, orbY, width * 0.82);
        dome.addColorStop(0, rgba(cur.primary, (d > 0.5 ? 0.18 : 0.24) * cur.intensity));
        dome.addColorStop(0.5, rgba(cur.secondary, (d > 0.5 ? 0.08 : 0.1) * cur.intensity));
        dome.addColorStop(1, rgba(cur.primary, 0));
        ctx.fillStyle = dome;
        ctx.fillRect(0, 0, width, height);
      } else {
        // Subtle sweeping silk veil behind precision orbital rings
        drawRibbon(
          orbY + 12,
          20,
          1.2,
          timeSec * 0.18,
          74,
          cur.auroraA,
          (d > 0.5 ? 0.12 : 0.14) * cur.intensity,
        );
      }

      // 5) Focused radial sanctuary spotlight centered directly behind the orb button
      const spotR = Math.min(width, height) * 0.72;
      const spot = ctx.createRadialGradient(cx, orbY, 18, cx, orbY, spotR);
      if (d > 0.5) {
        spot.addColorStop(0, `rgba(255,255,255,${(0.76 * d).toFixed(3)})`);
        spot.addColorStop(0.42, rgba(cur.primary, 0.1 * cur.intensity));
        spot.addColorStop(1, rgba(cur.primary, 0));
      } else {
        spot.addColorStop(0, rgba(cur.primary, 0.22 * cur.intensity));
        spot.addColorStop(0.44, rgba(cur.secondary, 0.09 * cur.intensity));
        spot.addColorStop(1, rgba(cur.bgBot, 0));
      }
      ctx.fillStyle = spot;
      ctx.beginPath();
      ctx.arc(cx, orbY, spotR, 0, Math.PI * 2);
      ctx.fill();

      // 6) Delicate geometric orbital arcs tying the orb to the 3D globe
      drawOrbitalGeometry(cx, orbY, variant, d, timeSec);

      // 7) Subtle curved planetary horizon limb anchored across the lower edge
      drawEarthLimb(orbY, cur.horizonGlow, cur.intensity, d);

      // 8) Subtle top-down edge vignette for OLED flagship depth
      if (d < 0.7) {
        const vig = ctx.createRadialGradient(cx, orbY, width * 0.34, cx, height * 0.5, height * 0.74);
        vig.addColorStop(0, 'rgba(0,0,0,0)');
        vig.addColorStop(1, `rgba(1,4,12,${(0.48 * (1 - d)).toFixed(3)})`);
        ctx.fillStyle = vig;
        ctx.fillRect(0, 0, width, height);
      }

      // 9) Ultra-subtle film micro-grain to eliminate all radial gradient banding
      if (grainPattern) {
        ctx.save();
        ctx.globalAlpha = d > 0.5 ? 0.01 : 0.018;
        ctx.fillStyle = grainPattern;
        ctx.fillRect(0, 0, width, height);
        ctx.restore();
      }

      rafId = window.requestAnimationFrame(frame);
    };

    rafId = window.requestAnimationFrame(frame);
    return () => {
      active = false;
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, []);

  return (
    <div
      ref={containerRef}
      className="pointer-events-none absolute inset-0 overflow-hidden"
      aria-hidden="true"
    >
      <canvas
        ref={canvasRef}
        data-testid="home-backdrop-canvas"
        data-style={styleVariant}
        data-state={state}
        data-protocol={protocol}
        data-theme={isDay ? 'day' : 'night'}
        className="block h-full w-full"
      />
    </div>
  );
}
