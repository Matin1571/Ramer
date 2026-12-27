import { useEffect, useRef, useState } from 'react';

export interface GlobeCanvasProps {
  destCode: string;
  destLat: number;
  destLon: number;
  isDay: boolean;
  focusMode: 'route' | 'caspian';
  zoom: number;
  onZoomChange: (nextZoom: number) => void;
  resetSignal: number;
  showRouteArc?: boolean;
}

interface CountryShape {
  code: string;
  ringsVec: Float32Array[];
  cx: number;
  cy: number;
  cz: number;
  cosBound: number;
}

const ORIGIN_LAT = 32.4279;
const ORIGIN_LON = 53.688;
const CASPIAN_LAT = 41.2;
const CASPIAN_LON = 50.8;
const ARC_STEPS = 48;

const STARS: Array<[number, number, number, number, number]> = [
  [0.05, 0.11, 1.4, 0.0, 0],
  [0.13, 0.24, 0.9, 1.1, 1],
  [0.08, 0.44, 1.1, 2.3, 2],
  [0.15, 0.68, 1.5, 0.7, 0],
  [0.21, 0.86, 1.0, 3.1, 1],
  [0.04, 0.78, 0.85, 4.2, 0],
  [0.28, 0.09, 1.15, 1.9, 1],
  [0.72, 0.08, 1.25, 0.4, 2],
  [0.84, 0.15, 1.6, 2.6, 0],
  [0.92, 0.26, 0.95, 1.3, 1],
  [0.88, 0.48, 1.1, 3.7, 0],
  [0.95, 0.64, 1.35, 0.9, 2],
  [0.85, 0.78, 1.45, 2.0, 0],
  [0.76, 0.9, 0.9, 4.8, 1],
  [0.38, 0.93, 0.8, 1.5, 0],
  [0.6, 0.92, 0.95, 3.2, 2],
  [0.47, 0.05, 0.85, 2.9, 1],
  [0.94, 0.88, 1.05, 0.2, 0],
  [0.19, 0.5, 0.75, 4.0, 1],
  [0.8, 0.36, 0.85, 5.1, 0],
  [0.03, 0.31, 0.75, 1.7, 1],
  [0.97, 0.41, 0.9, 2.2, 1],
  [0.33, 0.95, 0.75, 3.9, 2],
  [0.66, 0.04, 1.0, 0.6, 0],
  [0.24, 0.16, 0.7, 4.5, 1],
  [0.78, 0.72, 0.75, 1.2, 1],
  [0.11, 0.91, 1.2, 2.8, 0],
  [0.9, 0.07, 1.15, 5.5, 1],
];

function latLonToVec(latDeg: number, lonDeg: number): [number, number, number] {
  const lat = (latDeg * Math.PI) / 180;
  const lon = (lonDeg * Math.PI) / 180;
  return [Math.cos(lat) * Math.cos(lon), Math.cos(lat) * Math.sin(lon), Math.sin(lat)];
}

function projectVec3d(
  vx: number,
  vy: number,
  vz: number,
  cx: number,
  cy: number,
  r: number,
  cLat: number,
  cLon: number,
): [number, number, number] {
  const cosLon = Math.cos(cLon);
  const sinLon = Math.sin(cLon);
  const rx = vx * cosLon + vy * sinLon;
  const ry = -vx * sinLon + vy * cosLon;
  const x = ry;
  const y = Math.cos(cLat) * vz - Math.sin(cLat) * rx;
  const z = Math.sin(cLat) * vz + Math.cos(cLat) * rx;
  return [cx + x * r, cy - y * r, z];
}

function project3d(
  latDeg: number,
  lonDeg: number,
  cx: number,
  cy: number,
  r: number,
  cLat: number,
  cLon: number,
): [number, number, number] {
  const lat = (latDeg * Math.PI) / 180;
  const lon = (lonDeg * Math.PI) / 180;
  const dLon = lon - cLon;
  const x = Math.cos(lat) * Math.sin(dLon);
  const y = Math.cos(cLat) * Math.sin(lat) - Math.sin(cLat) * Math.cos(lat) * Math.cos(dLon);
  const z = Math.sin(cLat) * Math.sin(lat) + Math.cos(cLat) * Math.cos(lat) * Math.cos(dLon);
  return [cx + x * r, cy - y * r, z];
}

function angleDiff(a: number, b: number): number {
  let d = b - a;
  while (d > Math.PI) d -= Math.PI * 2;
  while (d < -Math.PI) d += Math.PI * 2;
  return d;
}

let cachedWorldData: { countries: CountryShape[]; lakes: CountryShape[] } | null = null;
let loadingPromise: Promise<{ countries: CountryShape[]; lakes: CountryShape[] }> | null = null;

async function fetchWorldBorders(): Promise<{ countries: CountryShape[]; lakes: CountryShape[] }> {
  if (cachedWorldData) return cachedWorldData;
  if (loadingPromise) return loadingPromise;
  loadingPromise = fetch('/world_borders.json')
    .then((res) => {
      if (!res.ok) throw new Error('world_borders_load_failed');
      return res.json();
    })
    .then((raw: Array<{ c: string; p: number[][] }>) => {
      const countries: CountryShape[] = [];
      const lakes: CountryShape[] = [];
      for (const item of raw) {
        const code = String(item.c || '').trim().toUpperCase();
        const ringsVec: Float32Array[] = [];
        let sumX = 0;
        let sumY = 0;
        let sumZ = 0;
        let count = 0;
        for (const ringArr of item.p || []) {
          const vertCount = Math.floor(ringArr.length / 2);
          if (vertCount < 3) continue;
          const vecs = new Float32Array(vertCount * 3);
          for (let k = 0; k < vertCount; k++) {
            const latRad = (ringArr[k * 2] * Math.PI) / 180;
            const lonRad = (ringArr[k * 2 + 1] * Math.PI) / 180;
            const cosLa = Math.cos(latRad);
            const vx = cosLa * Math.cos(lonRad);
            const vy = cosLa * Math.sin(lonRad);
            const vz = Math.sin(latRad);
            vecs[k * 3] = vx;
            vecs[k * 3 + 1] = vy;
            vecs[k * 3 + 2] = vz;
            sumX += vx;
            sumY += vy;
            sumZ += vz;
            count++;
          }
          ringsVec.push(vecs);
        }
        if (ringsVec.length > 0 && count > 0) {
          const len = Math.hypot(sumX, sumY, sumZ) || 1;
          const cx = sumX / len;
          const cy = sumY / len;
          const cz = sumZ / len;
          let minDot = 1;
          for (const ring of ringsVec) {
            for (let k = 0; k < ring.length; k += 3) {
              const d = ring[k] * cx + ring[k + 1] * cy + ring[k + 2] * cz;
              if (d < minDot) minDot = d;
            }
          }
          // For huge shapes (Russia/Antarctica/lakes), disable aggressive cull (-1)
          const shape: CountryShape = {
            code,
            ringsVec,
            cx,
            cy,
            cz,
            cosBound: minDot < 0 ? -1 : Math.acos(Math.max(-1, minDot)),
          };
          if (code === '__LAKE__') lakes.push(shape);
          else countries.push(shape);
        }
      }
      cachedWorldData = { countries, lakes };
      return cachedWorldData;
    })
    .catch(() => ({ countries: [], lakes: [] }));
  return loadingPromise;
}

export function GlobeCanvas({
  destCode,
  destLat,
  destLon,
  isDay,
  focusMode,
  zoom,
  onZoomChange,
  resetSignal,
  showRouteArc = true,
}: GlobeCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [loaded, setLoaded] = useState(Boolean(cachedWorldData));

  const dataRef = useRef<{ countries: CountryShape[]; lakes: CountryShape[] }>(
    cachedWorldData || { countries: [], lakes: [] },
  );
  const propsRef = useRef({ destCode, destLat, destLon, isDay, focusMode, zoom, showRouteArc });
  propsRef.current = { destCode, destLat, destLon, isDay, focusMode, zoom, showRouteArc };

  const onZoomChangeRef = useRef(onZoomChange);
  onZoomChangeRef.current = onZoomChange;

  const pointersRef = useRef<Map<number, { x: number; y: number }>>(new Map());
  const pinchRef = useRef<{ lastDist: number | null; wasPinching: boolean }>({
    lastDist: null,
    wasPinching: false,
  });

  // Smooth camera state
  const dragRef = useRef({
    yawOffset: 0,
    pitchOffset: 0,
    velYaw: 0,
    velPitch: 0,
    dragging: false,
    lastX: 0,
    lastY: 0,
    lastTime: 0,
    curLon: (ORIGIN_LON * Math.PI) / 180,
    curLat: (ORIGIN_LAT * Math.PI) / 180,
    curZoom: zoom,
  });

  useEffect(() => {
    let active = true;
    fetchWorldBorders().then((d) => {
      if (!active) return;
      dataRef.current = d;
      setLoaded(true);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    dragRef.current.yawOffset = 0;
    dragRef.current.pitchOffset = 0;
    dragRef.current.velYaw = 0;
    dragRef.current.velPitch = 0;
  }, [resetSignal, focusMode, destCode]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let active = true;

    const handleNativeWheel = (e: WheelEvent) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.14 : 0.88;
      const next = Math.max(1.0, Math.min(3.2, Number((propsRef.current.zoom * factor).toFixed(2))));
      onZoomChangeRef.current(next);
    };
    canvas.addEventListener('wheel', handleNativeWheel, { passive: false });

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    let width = container.clientWidth || 560;
    let height = container.clientHeight || 420;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      width = Math.max(260, container.clientWidth || 560);
      height = Math.max(280, container.clientHeight || 420);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(container);

    // Reusable clipping buffers
    let clipX = new Float32Array(2048);
    let clipY = new Float32Array(2048);
    let clipZ = new Float32Array(2048);
    const ensureClipCap = (n: number) => {
      if (clipX.length < n) {
        const next = Math.max(n, clipX.length * 2);
        clipX = new Float32Array(next);
        clipY = new Float32Array(next);
        clipZ = new Float32Array(next);
      }
    };

    const appendShapeToPath = (
      shape: CountryShape,
      cx: number,
      cy: number,
      r: number,
      cosLon: number,
      sinLon: number,
      cosLat: number,
      sinLat: number,
      fillPath: Path2D | null,
      strokePath: Path2D | null,
    ) => {
      for (const ring of shape.ringsVec) {
        const n = ring.length / 3;
        if (n < 3) continue;
        ensureClipCap(n);
        let anyFront = false;
        let anyBack = false;
        for (let i = 0; i < n; i++) {
          const b = i * 3;
          const vx = ring[b];
          const vy = ring[b + 1];
          const vz = ring[b + 2];
          const rx = vx * cosLon + vy * sinLon;
          const ry = -vx * sinLon + vy * cosLon;
          const x = ry;
          const y = cosLat * vz - sinLat * rx;
          const z = sinLat * vz + cosLat * rx;
          clipX[i] = x;
          clipY[i] = y;
          clipZ[i] = z;
          if (z >= 0) anyFront = true;
          else anyBack = true;
        }
        if (!anyFront) continue;

        if (!anyBack) {
          if (fillPath) {
            for (let i = 0; i < n; i++) {
              const sx = cx + clipX[i] * r;
              const sy = cy - clipY[i] * r;
              if (i === 0) fillPath.moveTo(sx, sy);
              else fillPath.lineTo(sx, sy);
            }
            fillPath.closePath();
          }
          if (strokePath) {
            for (let i = 0; i < n; i++) {
              const sx = cx + clipX[i] * r;
              const sy = cy - clipY[i] * r;
              if (i === 0) strokePath.moveTo(sx, sy);
              else strokePath.lineTo(sx, sy);
            }
            strokePath.closePath();
          }
          continue;
        }

        // Exact Sutherland-Hodgman horizon clip z >= 0
        const polyPts: Array<[number, number]> = [];
        let lastExit: [number, number] | null = null;
        let firstEnter: [number, number] | null = null;
        const firstOutside = clipZ[0] < 0;

        const emitArc = (x1: number, y1: number, x2: number, y2: number) => {
          const a1 = Math.atan2(y1 - cy, x1 - cx);
          const a2 = Math.atan2(y2 - cy, x2 - cx);
          const delta = angleDiff(a1, a2);
          const steps = Math.min(20, Math.max(0, Math.floor(Math.abs(delta) / 0.16)));
          for (let s = 1; s <= steps; s++) {
            const a = a1 + delta * (s / (steps + 1));
            polyPts.push([cx + Math.cos(a) * r, cy + Math.sin(a) * r]);
          }
        };

        for (let i = 0; i < n; i++) {
          const j = (i + 1) % n;
          const ax = clipX[i];
          const ay = clipY[i];
          const az = clipZ[i];
          const bx = clipX[j];
          const by = clipY[j];
          const bz = clipZ[j];
          const aIn = az >= 0;
          const bIn = bz >= 0;

          if (aIn && bIn) {
            const sx1 = cx + ax * r;
            const sy1 = cy - ay * r;
            const sx2 = cx + bx * r;
            const sy2 = cy - by * r;
            if (fillPath) {
              if (i === 0) polyPts.push([sx1, sy1]);
              polyPts.push([sx2, sy2]);
            }
            if (strokePath) {
              strokePath.moveTo(sx1, sy1);
              strokePath.lineTo(sx2, sy2);
            }
          } else if (aIn && !bIn) {
            const t = az / (az - bz);
            let ix = ax + t * (bx - ax);
            let iy = ay + t * (by - ay);
            const len = Math.max(0.0001, Math.hypot(ix, iy));
            ix /= len;
            iy /= len;
            const sx1 = cx + ax * r;
            const sy1 = cy - ay * r;
            const ex = cx + ix * r;
            const ey = cy - iy * r;
            if (fillPath) {
              if (i === 0) polyPts.push([sx1, sy1]);
              polyPts.push([ex, ey]);
              lastExit = [ex, ey];
            }
            if (strokePath) {
              strokePath.moveTo(sx1, sy1);
              strokePath.lineTo(ex, ey);
            }
          } else if (!aIn && bIn) {
            const t = az / (az - bz);
            let ix = ax + t * (bx - ax);
            let iy = ay + t * (by - ay);
            const len = Math.max(0.0001, Math.hypot(ix, iy));
            ix /= len;
            iy /= len;
            const ex = cx + ix * r;
            const ey = cy - iy * r;
            const sx2 = cx + bx * r;
            const sy2 = cy - by * r;
            if (fillPath) {
              if (lastExit) {
                emitArc(lastExit[0], lastExit[1], ex, ey);
                lastExit = null;
              } else if (firstOutside && polyPts.length === 0) {
                firstEnter = [ex, ey];
              }
              polyPts.push([ex, ey]);
              polyPts.push([sx2, sy2]);
            }
            if (strokePath) {
              strokePath.moveTo(ex, ey);
              strokePath.lineTo(sx2, sy2);
            }
          }
        }
        if (fillPath && lastExit && firstOutside && firstEnter) {
          emitArc(lastExit[0], lastExit[1], firstEnter[0], firstEnter[1]);
        }
        if (fillPath && polyPts.length >= 3) {
          fillPath.moveTo(polyPts[0][0], polyPts[0][1]);
          for (let k = 1; k < polyPts.length; k++) {
            fillPath.lineTo(polyPts[k][0], polyPts[k][1]);
          }
          fillPath.closePath();
        }
      }
    };

    const mainCtx = ctx;
    let activeCtx: CanvasRenderingContext2D = mainCtx;

    const drawRingList = (
      shape: CountryShape,
      cx: number,
      cy: number,
      r: number,
      cosLon: number,
      sinLon: number,
      cosLat: number,
      sinLat: number,
      fillStyle: string | CanvasGradient | null,
      strokeStyle: string,
      strokeWidth: number,
    ) => {
      const fp = fillStyle ? new Path2D() : null;
      const sp = new Path2D();
      appendShapeToPath(shape, cx, cy, r, cosLon, sinLon, cosLat, sinLat, fp, sp);
      activeCtx.lineJoin = 'round';
      activeCtx.lineCap = 'round';
      if (fp && fillStyle) {
        activeCtx.fillStyle = fillStyle;
        activeCtx.fill(fp);
      }
      activeCtx.lineWidth = strokeWidth;
      activeCtx.strokeStyle = strokeStyle;
      activeCtx.stroke(sp);
    };

    const sphereCache = document.createElement('canvas');
    const sphereCtx = sphereCache.getContext('2d');
    let cacheKey = '';

    let rafId = 0;
    let timeSec = 0;
    let lastTs = performance.now();

    const frame = (ts: number) => {
      if (!active) return;
      const dt = Math.min(0.05, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;
      if (!reducedMotion) timeSec += dt;

      const {
        destCode: dCode,
        destLat: dLat,
        destLon: dLon,
        isDay: day,
        focusMode: fMode,
        zoom: targetZoom,
        showRouteArc: showArc,
      } = propsRef.current;

      const cam = dragRef.current;
      if (!cam.dragging && (Math.abs(cam.velYaw) > 0.0002 || Math.abs(cam.velPitch) > 0.0002)) {
        cam.yawOffset += cam.velYaw;
        cam.pitchOffset = Math.max(-1.2, Math.min(1.2, cam.pitchOffset + cam.velPitch));
        cam.velYaw *= 0.92;
        cam.velPitch *= 0.92;
      }

      const oVec = latLonToVec(ORIGIN_LAT, ORIGIN_LON);
      const dVec = latLonToVec(dLat, dLon);

      let targetLon = 0;
      let targetLat = 0;
      if (fMode === 'caspian') {
        targetLon = (CASPIAN_LON * Math.PI) / 180;
        targetLat = (CASPIAN_LAT * Math.PI) / 180;
      } else {
        const mx = oVec[0] + dVec[0];
        const my = oVec[1] + dVec[1];
        const mz = oVec[2] + dVec[2];
        const mlen = Math.hypot(mx, my, mz);
        targetLon = mlen > 1e-4 ? Math.atan2(my, mx) : (ORIGIN_LON * Math.PI) / 180;
        targetLat = mlen > 1e-4 ? Math.atan2(mz, Math.hypot(mx, my)) : (ORIGIN_LAT * Math.PI) / 180;
      }
      const clampedTargetLat = Math.max(-0.7, Math.min(0.95, targetLat));
      const dLonStep = angleDiff(cam.curLon, targetLon);
      const dLatStep = clampedTargetLat - cam.curLat;
      const dZoomStep = targetZoom - cam.curZoom;
      cam.curLon += Math.abs(dLonStep) < 0.0005 ? dLonStep : dLonStep * 0.14;
      cam.curLat += Math.abs(dLatStep) < 0.0005 ? dLatStep : dLatStep * 0.14;
      if (pinchRef.current.lastDist === null) {
        cam.curZoom += Math.abs(dZoomStep) < 0.001 ? dZoomStep : dZoomStep * 0.18;
      }

      const centerLon = cam.curLon + cam.yawOffset;
      const centerLat = Math.max(-1.22, Math.min(1.22, cam.curLat + cam.pitchOffset));

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const cx = width * 0.5;
      const cy = height * 0.5;
      const baseR = Math.min(width, height) * 0.39;
      const r = baseR * cam.curZoom;

      // 1) Deep aerospace backdrop
      const bg = ctx.createLinearGradient(0, 0, width, height);
      if (day) {
        bg.addColorStop(0, '#E0F2FE');
        bg.addColorStop(0.54, '#DBEAFE');
        bg.addColorStop(1, '#ECFDF5');
      } else {
        bg.addColorStop(0, '#02050E');
        bg.addColorStop(0.54, '#061327');
        bg.addColorStop(1, '#0A1D36');
      }
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, width, height);

      // 2) Twinkling multi-tint starfield (night)
      if (!day) {
        for (const [sx, sy, sr, ph, tint] of STARS) {
          const tw = 0.3 + 0.7 * ((Math.sin(timeSec * 1.65 + ph) + 1) * 0.5);
          const alpha = Math.max(0.14, Math.min(0.92, tw * 0.88));
          ctx.fillStyle =
            tint === 0
              ? `rgba(186,230,253,${alpha})`
              : tint === 1
                ? `rgba(241,245,249,${alpha})`
                : `rgba(254,243,199,${alpha})`;
          ctx.beginPath();
          ctx.arc(sx * width, sy * height, sr, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // 3) Outer multi-layer Rayleigh halo
      const halo = ctx.createRadialGradient(cx, cy, r * 0.72, cx, cy, r * 1.44);
      if (day) {
        halo.addColorStop(0, 'rgba(56,189,248,0.48)');
        halo.addColorStop(0.56, 'rgba(16,185,129,0.18)');
        halo.addColorStop(1, 'rgba(56,189,248,0)');
      } else {
        halo.addColorStop(0, 'rgba(14,165,233,0.62)');
        halo.addColorStop(0.45, 'rgba(16,185,129,0.32)');
        halo.addColorStop(0.75, 'rgba(56,189,248,0.12)');
        halo.addColorStop(1, 'rgba(2,5,14,0)');
      }
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, r * 1.44, 0, Math.PI * 2);
      ctx.fill();

      // Back half of tilted orbital ring
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate((-18 * Math.PI) / 180);
      ctx.strokeStyle = day ? 'rgba(14,165,233,0.22)' : 'rgba(125,211,252,0.2)';
      ctx.lineWidth = 0.9;
      ctx.beginPath();
      ctx.ellipse(0, 0, r * 1.24, r * 0.34, 0, Math.PI, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      // 4-8) Cached static sphere (ocean, graticule, double-pass country borders, lakes, lighting, rim)
      const nextKey = [
        width,
        height,
        dpr,
        day ? 1 : 0,
        dCode,
        fMode,
        dataRef.current.countries.length,
        centerLon.toFixed(4),
        centerLat.toFixed(4),
        cam.curZoom.toFixed(3),
      ].join('|');

      if (sphereCtx && cacheKey !== nextKey) {
        cacheKey = nextKey;
        const cw = Math.round(width * dpr);
        const ch = Math.round(height * dpr);
        if (sphereCache.width !== cw || sphereCache.height !== ch) {
          sphereCache.width = cw;
          sphereCache.height = ch;
        }
        sphereCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
        sphereCtx.clearRect(0, 0, width, height);
        activeCtx = sphereCtx;

        const ocean = sphereCtx.createRadialGradient(cx - r * 0.34, cy - r * 0.36, r * 0.08, cx, cy, r * 1.28);
        if (day) {
          ocean.addColorStop(0, '#38BDF8');
          ocean.addColorStop(0.56, '#0284C7');
          ocean.addColorStop(1, '#0B3B5E');
        } else {
          ocean.addColorStop(0, '#102C52');
          ocean.addColorStop(0.56, '#051428');
          ocean.addColorStop(1, '#01050E');
        }
        sphereCtx.fillStyle = ocean;
        sphereCtx.beginPath();
        sphereCtx.arc(cx, cy, r, 0, Math.PI * 2);
        sphereCtx.fill();

        sphereCtx.save();
        sphereCtx.beginPath();
        sphereCtx.arc(cx, cy, r - 0.6, 0, Math.PI * 2);
        sphereCtx.clip();

        sphereCtx.lineWidth = 0.65;
        for (let lat = -60; lat <= 60; lat += 30) {
          sphereCtx.save();
          if (lat === 0) {
            sphereCtx.setLineDash([4.5, 3.5]);
            sphereCtx.strokeStyle = day ? 'rgba(255,255,255,0.34)' : 'rgba(56,189,248,0.24)';
          } else {
            sphereCtx.strokeStyle = day ? 'rgba(255,255,255,0.16)' : 'rgba(125,211,252,0.11)';
          }
          sphereCtx.beginPath();
          let started = false;
          for (let lon = -180; lon <= 180; lon += 5) {
            const [px, py, pz] = project3d(lat, lon, cx, cy, r, centerLat, centerLon);
            if (pz >= 0) {
              if (!started) {
                sphereCtx.moveTo(px, py);
                started = true;
              } else sphereCtx.lineTo(px, py);
            } else started = false;
          }
          sphereCtx.stroke();
          sphereCtx.restore();
        }
        sphereCtx.strokeStyle = day ? 'rgba(255,255,255,0.16)' : 'rgba(125,211,252,0.11)';
        for (let lon = -180; lon <= 150; lon += 30) {
          sphereCtx.beginPath();
          let started = false;
          for (let lat = -84; lat <= 84; lat += 5) {
            const [px, py, pz] = project3d(lat, lon, cx, cy, r, centerLat, centerLon);
            if (pz >= 0) {
              if (!started) {
                sphereCtx.moveTo(px, py);
                started = true;
              } else sphereCtx.lineTo(px, py);
            } else started = false;
          }
          sphereCtx.stroke();
        }

        const cosLon = Math.cos(centerLon);
        const sinLon = Math.sin(centerLon);
        const cosLat = Math.cos(centerLat);
        const sinLat = Math.sin(centerLat);
        const borderScale = Math.max(0.6, Math.min(1.0, 1 / Math.sqrt(Math.max(1, cam.curZoom))));

        const landGrad = sphereCtx.createLinearGradient(cx - r, cy - r, cx + r, cy + r);
        if (day) {
          landGrad.addColorStop(0, '#ECF8F2');
          landGrad.addColorStop(1, '#D1ECE5');
        } else {
          landGrad.addColorStop(0, '#275778');
          landGrad.addColorStop(1, '#16364F');
        }

        const casingColor = day ? 'rgba(15,76,92,0.36)' : 'rgba(1,8,18,0.68)';
        const borderColor = day ? 'rgba(13,148,136,0.88)' : 'rgba(125,211,252,0.88)';
        const lakeStroke = day ? 'rgba(13,148,136,0.74)' : 'rgba(56,189,248,0.68)';

        const origins: CountryShape[] = [];
        const dests: CountryShape[] = [];
        const camFx = cosLat * cosLon;
        const camFy = cosLat * sinLon;
        const camFz = sinLat;

        const landFillPath = new Path2D();
        const landStrokePath = new Path2D();
        for (const c of dataRef.current.countries) {
          if (c.code === 'IR') {
            origins.push(c);
            continue;
          }
          if (c.code === dCode) {
            dests.push(c);
            continue;
          }
          if (c.cosBound >= 0) {
            const dotC = c.cx * camFx + c.cy * camFy + c.cz * camFz;
            if (dotC < -Math.sin(Math.min(Math.PI * 0.49, c.cosBound + 0.08))) continue;
          }
          appendShapeToPath(c, cx, cy, r, cosLon, sinLon, cosLat, sinLat, landFillPath, landStrokePath);
        }

        sphereCtx.lineJoin = 'round';
        sphereCtx.lineCap = 'round';
        sphereCtx.fillStyle = landGrad;
        sphereCtx.fill(landFillPath);

        sphereCtx.lineWidth = 1.7 * borderScale;
        sphereCtx.strokeStyle = casingColor;
        sphereCtx.stroke(landStrokePath);

        sphereCtx.lineWidth = 0.78 * borderScale;
        sphereCtx.strokeStyle = borderColor;
        sphereCtx.stroke(landStrokePath);

        for (const lake of dataRef.current.lakes) {
          drawRingList(lake, cx, cy, r, cosLon, sinLon, cosLat, sinLat, ocean, lakeStroke, 0.65 * borderScale);
        }
        for (const c of origins) {
          drawRingList(
            c,
            cx,
            cy,
            r,
            cosLon,
            sinLon,
            cosLat,
            sinLat,
            day ? 'rgba(253,224,71,0.94)' : 'rgba(245,158,11,0.86)',
            day ? '#B45309' : '#FDE68A',
            1.55 * borderScale,
          );
        }
        if (dCode !== 'IR') {
          for (const c of dests) {
            drawRingList(
              c,
              cx,
              cy,
              r,
              cosLon,
              sinLon,
              cosLat,
              sinLat,
              day ? 'rgba(52,211,153,0.94)' : 'rgba(16,185,129,0.86)',
              day ? '#047857' : '#A7F3D0',
              1.65 * borderScale,
            );
          }
        }

        const spec = sphereCtx.createRadialGradient(cx - r * 0.36, cy - r * 0.38, r * 0.04, cx - r * 0.36, cy - r * 0.38, r * 0.92);
        spec.addColorStop(0, day ? 'rgba(255,255,255,0.34)' : 'rgba(125,211,252,0.22)');
        spec.addColorStop(1, 'rgba(255,255,255,0)');
        sphereCtx.fillStyle = spec;
        sphereCtx.beginPath();
        sphereCtx.arc(cx, cy, r, 0, Math.PI * 2);
        sphereCtx.fill();

        const shade = sphereCtx.createRadialGradient(cx + r * 0.42, cy + r * 0.44, r * 0.35, cx + r * 0.42, cy + r * 0.44, r * 1.15);
        shade.addColorStop(0, 'rgba(2,6,18,0)');
        shade.addColorStop(1, day ? 'rgba(12,74,110,0.26)' : 'rgba(2,6,18,0.58)');
        sphereCtx.fillStyle = shade;
        sphereCtx.beginPath();
        sphereCtx.arc(cx, cy, r, 0, Math.PI * 2);
        sphereCtx.fill();

        sphereCtx.strokeStyle = day ? 'rgba(186,230,253,0.24)' : 'rgba(56,189,248,0.22)';
        sphereCtx.lineWidth = 6.5;
        sphereCtx.beginPath();
        sphereCtx.arc(cx, cy, r - 2.4, 0, Math.PI * 2);
        sphereCtx.stroke();

        sphereCtx.restore();

        const rim = sphereCtx.createLinearGradient(cx - r, cy - r, cx + r, cy + r);
        if (day) {
          rim.addColorStop(0, 'rgba(255,255,255,0.9)');
          rim.addColorStop(0.5, 'rgba(14,165,233,0.72)');
          rim.addColorStop(1, 'rgba(16,185,129,0.55)');
        } else {
          rim.addColorStop(0, 'rgba(125,211,252,0.85)');
          rim.addColorStop(0.5, 'rgba(16,185,129,0.58)');
          rim.addColorStop(1, 'rgba(14,116,144,0.34)');
        }
        sphereCtx.strokeStyle = rim;
        sphereCtx.lineWidth = 1.7;
        sphereCtx.beginPath();
        sphereCtx.arc(cx, cy, r, 0, Math.PI * 2);
        sphereCtx.stroke();
        activeCtx = mainCtx;
      }

      if (sphereCache.width > 0 && sphereCache.height > 0) {
        ctx.drawImage(sphereCache, 0, 0, width, height);
      }

      // Front half of tilted orbital ring + quiet orbiting satellite
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate((-18 * Math.PI) / 180);
      ctx.strokeStyle = day ? 'rgba(14,165,233,0.3)' : 'rgba(125,211,252,0.32)';
      ctx.lineWidth = 0.9;
      ctx.beginPath();
      ctx.ellipse(0, 0, r * 1.24, r * 0.34, 0, 0, Math.PI);
      ctx.stroke();
      const satA = timeSec * 0.95;
      if (Math.sin(satA) >= 0) {
        const sx = Math.cos(satA) * r * 1.24;
        const sy = Math.sin(satA) * r * 0.34;
        ctx.fillStyle = day ? 'rgba(14,165,233,0.38)' : 'rgba(56,189,248,0.46)';
        ctx.beginPath();
        ctx.arc(sx, sy, 4.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = day ? '#0284C7' : '#FFFFFF';
        ctx.beginPath();
        ctx.arc(sx, sy, 1.9, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();

      // Caspian Sea label centered cleanly in open water with readable halo stroke
      if (fMode === 'caspian') {
        const [cxC, cyC, czC] = project3d(42.0, 50.8, cx, cy, r, centerLat, centerLon);
        if (czC > 0.15) {
          ctx.save();
          ctx.font = '700 11px Vazirmatn, Manrope, sans-serif';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.lineJoin = 'round';
          ctx.lineWidth = 3.2;
          ctx.strokeStyle = day ? 'rgba(255,255,255,0.88)' : 'rgba(2,12,27,0.85)';
          ctx.strokeText('دریای کاسپین', cxC, cyC);
          ctx.fillStyle = day ? '#075985' : '#E0F2FE';
          ctx.fillText('دریای کاسپین', cxC, cyC);
          ctx.restore();
        }
      }

      // 9) Animated elevated 3D great-circle SLERP route arc
      if (showArc && dCode !== 'IR' && fMode === 'route') {
        const dot = Math.max(-1, Math.min(1, oVec[0] * dVec[0] + oVec[1] * dVec[1] + oVec[2] * dVec[2]));
        const omega = Math.acos(dot);
        const sinOmega = Math.sin(omega);
        const maxLift = Math.max(0.06, Math.min(0.3, 0.06 + (omega / Math.PI) * 0.24));

        const pts: Array<[number, number, boolean]> = [];
        for (let i = 0; i <= ARC_STEPS; i++) {
          const u = i / ARC_STEPS;
          let vx: number;
          let vy: number;
          let vz: number;
          if (sinOmega < 1e-4) {
            vx = oVec[0] * (1 - u) + dVec[0] * u;
            vy = oVec[1] * (1 - u) + dVec[1] * u;
            vz = oVec[2] * (1 - u) + dVec[2] * u;
          } else {
            const a = Math.sin((1 - u) * omega) / sinOmega;
            const b = Math.sin(u * omega) / sinOmega;
            vx = a * oVec[0] + b * dVec[0];
            vy = a * oVec[1] + b * dVec[1];
            vz = a * oVec[2] + b * dVec[2];
          }
          const lift = 1 + Math.sin(u * Math.PI) * maxLift;
          const [px, py, pz] = projectVec3d(vx * lift, vy * lift, vz * lift, cx, cy, r, centerLat, centerLon);
          pts.push([px, py, pz >= -0.06]);
        }

        // Glow base
        ctx.save();
        ctx.lineCap = 'round';
        ctx.lineWidth = 3.8;
        ctx.strokeStyle = day ? 'rgba(14,165,233,0.24)' : 'rgba(56,189,248,0.28)';
        ctx.beginPath();
        let started = false;
        for (const [px, py, front] of pts) {
          if (front) {
            if (!started) {
              ctx.moveTo(px, py);
              started = true;
            } else ctx.lineTo(px, py);
          } else started = false;
        }
        ctx.stroke();

        // Dashed route flow
        ctx.setLineDash([5, 4]);
        ctx.lineDashOffset = -timeSec * 22;
        ctx.lineWidth = 1.6;
        ctx.strokeStyle = day ? 'rgba(245,158,11,0.72)' : 'rgba(252,211,77,0.76)';
        ctx.stroke();
        ctx.restore();

        // Tapered luminous comet
        const phase = (timeSec * 0.28) % 1;
        const cometIdx = phase * ARC_STEPS;
        const tailLen = 14;
        ctx.lineCap = 'round';
        for (let i = 0; i < ARC_STEPS; i++) {
          const p1 = pts[i];
          const p2 = pts[i + 1];
          if (!p1[2] || !p2[2]) continue;
          let dist = cometIdx - i;
          if (dist < 0) dist += ARC_STEPS;
          if (dist >= 0 && dist <= tailLen) {
            const strength = 1 - dist / tailLen;
            ctx.strokeStyle = day
              ? `rgba(16,185,129,${(strength * 0.92).toFixed(3)})`
              : `rgba(110,231,183,${(strength * 0.96).toFixed(3)})`;
            ctx.lineWidth = 1.6 + strength * 2.8;
            ctx.beginPath();
            ctx.moveTo(p1[0], p1[1]);
            ctx.lineTo(p2[0], p2[1]);
            ctx.stroke();
          }
        }
        const hPt = pts[Math.min(ARC_STEPS, Math.max(0, Math.floor(cometIdx)))];
        if (hPt[2]) {
          ctx.fillStyle = 'rgba(110,231,183,0.58)';
          ctx.beginPath();
          ctx.arc(hPt[0], hPt[1], 5.8, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = '#FFFFFF';
          ctx.beginPath();
          ctx.arc(hPt[0], hPt[1], 2.5, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // 10) Origin & Destination radar pins
      const drawPin = (lat: number, lon: number, code: string, rgb: string, phaseOffset: number) => {
        const [px, py, pz] = project3d(lat, lon, cx, cy, r, centerLat, centerLon);
        if (pz < -0.1) return;
        const alpha = pz >= 0 ? 1 : 0.4;
        const ph = (timeSec * 0.55 + phaseOffset) % 1;
        const ph2 = (ph + 0.5) % 1;

        ctx.strokeStyle = `rgba(${rgb},${((1 - ph) * 0.72 * alpha).toFixed(3)})`;
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(px, py, 5 + ph * 16, 0, Math.PI * 2);
        ctx.stroke();

        ctx.strokeStyle = `rgba(${rgb},${((1 - ph2) * 0.45 * alpha).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(px, py, 5 + ph2 * 16, 0, Math.PI * 2);
        ctx.stroke();

        ctx.fillStyle = `rgba(${rgb},${(0.38 * alpha).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(px, py, 7.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = `rgba(${rgb},${alpha})`;
        ctx.beginPath();
        ctx.arc(px, py, 4.4, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = `rgba(255,255,255,${alpha})`;
        ctx.beginPath();
        ctx.arc(px, py, 2.0, 0, Math.PI * 2);
        ctx.fill();

        // Compact badge label
        ctx.font = '700 10px Manrope, sans-serif';
        const tw = ctx.measureText(code).width;
        const bw = tw + 11;
        const bh = 16;
        const bx = px - bw / 2;
        const by = py - 24;
        ctx.fillStyle = day ? `rgba(255,255,255,${0.92 * alpha})` : `rgba(7,16,33,${0.88 * alpha})`;
        ctx.strokeStyle = `rgba(${rgb},${0.75 * alpha})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(bx, by, bw, bh, 6);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = `rgba(${rgb},${alpha})`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(code, px, by + bh / 2 + 0.5);
      };

      drawPin(ORIGIN_LAT, ORIGIN_LON, 'IR', '245,158,11', 0.35);
      if (dCode !== 'IR' && fMode === 'route') {
        drawPin(dLat, dLon, dCode, '16,185,129', 0);
      }

      const activelyMoving =
        cam.dragging ||
        Math.abs(cam.velYaw) > 0.0005 ||
        Math.abs(cam.velPitch) > 0.0005 ||
        Math.abs(targetZoom - cam.curZoom) > 0.01;
      if (activelyMoving) {
        rafId = window.requestAnimationFrame(frame);
      } else {
        timerId = window.setTimeout(() => {
          if (active) rafId = window.requestAnimationFrame(frame);
        }, 33);
      }
    };

    let timerId = 0;
    rafId = window.requestAnimationFrame(frame);
    return () => {
      active = false;
      canvas.removeEventListener('wheel', handleNativeWheel);
      window.cancelAnimationFrame(rafId);
      window.clearTimeout(timerId);
      ro.disconnect();
    };
  }, [loaded]);

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // Ignore environments that disallow pointer capture
    }
    const pts = pointersRef.current;
    pts.set(e.pointerId, { x: e.clientX, y: e.clientY });
    const cam = dragRef.current;
    if (pts.size >= 2) {
      const [p1, p2] = Array.from(pts.values());
      pinchRef.current.lastDist = Math.hypot(p2.x - p1.x, p2.y - p1.y);
      pinchRef.current.wasPinching = true;
      cam.dragging = true;
      cam.velYaw = 0;
      cam.velPitch = 0;
    } else {
      pinchRef.current.lastDist = null;
      pinchRef.current.wasPinching = false;
      cam.dragging = true;
      cam.velYaw = 0;
      cam.velPitch = 0;
      cam.lastX = e.clientX;
      cam.lastY = e.clientY;
      cam.lastTime = e.timeStamp;
    }
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const pts = pointersRef.current;
    if (!pts.has(e.pointerId)) return;
    pts.set(e.pointerId, { x: e.clientX, y: e.clientY });
    const cam = dragRef.current;

    if (pts.size >= 2) {
      const [p1, p2] = Array.from(pts.values());
      const dist = Math.hypot(p2.x - p1.x, p2.y - p1.y);
      const prevDist = pinchRef.current.lastDist;
      if (prevDist !== null && prevDist > 6 && dist > 6) {
        const factor = dist / prevDist;
        const nextZoom = Math.max(0.92, Math.min(3.2, cam.curZoom * factor));
        cam.curZoom = nextZoom;
        const reported = Math.max(1.0, Math.min(3.2, Number(nextZoom.toFixed(2))));
        propsRef.current.zoom = reported;
        onZoomChangeRef.current(reported);
      }
      pinchRef.current.lastDist = dist;
      pinchRef.current.wasPinching = true;
      cam.velYaw = 0;
      cam.velPitch = 0;
      return;
    }

    if (!cam.dragging) return;
    if (pinchRef.current.wasPinching) {
      // Re-anchor remaining single finger after pinch release to prevent spin jump
      pinchRef.current.wasPinching = false;
      cam.lastX = e.clientX;
      cam.lastY = e.clientY;
      cam.lastTime = e.timeStamp;
      return;
    }

    const dx = e.clientX - cam.lastX;
    const dy = e.clientY - cam.lastY;
    const dt = Math.max(8, e.timeStamp - cam.lastTime) / 16;
    const rect = e.currentTarget.getBoundingClientRect();
    const scale = Math.max(
      0.0018,
      Math.min(0.011, 2.5 / Math.max(160, Math.min(rect.width, rect.height)) / Math.max(1, cam.curZoom)),
    );
    const dyaw = -dx * scale;
    const dpitch = dy * scale;
    cam.yawOffset += dyaw;
    cam.pitchOffset = Math.max(-1.2, Math.min(1.2, cam.pitchOffset + dpitch));
    cam.velYaw = Math.max(-0.08, Math.min(0.08, dyaw / dt));
    cam.velPitch = Math.max(-0.06, Math.min(0.06, dpitch / dt));
    cam.lastX = e.clientX;
    cam.lastY = e.clientY;
    cam.lastTime = e.timeStamp;
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      // Ignore if capture was already released
    }
    const pts = pointersRef.current;
    pts.delete(e.pointerId);
    const cam = dragRef.current;

    if (pts.size >= 2) {
      const [p1, p2] = Array.from(pts.values());
      pinchRef.current.lastDist = Math.hypot(p2.x - p1.x, p2.y - p1.y);
      return;
    }

    if (pts.size === 1) {
      const [remaining] = Array.from(pts.values());
      pinchRef.current.lastDist = null;
      pinchRef.current.wasPinching = true;
      cam.velYaw = 0;
      cam.velPitch = 0;
      cam.lastX = remaining.x;
      cam.lastY = remaining.y;
      cam.lastTime = e.timeStamp;
      if (cam.curZoom < 1.06) {
        propsRef.current.zoom = 1.0;
        onZoomChangeRef.current(1.0);
      }
      return;
    }

    pinchRef.current.lastDist = null;
    pinchRef.current.wasPinching = false;
    cam.dragging = false;
    if (cam.curZoom < 1.06) {
      propsRef.current.zoom = 1.0;
      onZoomChangeRef.current(1.0);
    }
  };

  const handleDoubleClick = () => {
    dragRef.current.yawOffset = 0;
    dragRef.current.pitchOffset = 0;
    dragRef.current.velYaw = 0;
    dragRef.current.velPitch = 0;
    onZoomChange(focusMode === 'caspian' ? 2.15 : 1.0);
  };

  return (
    <div
      ref={containerRef}
      className="relative h-[380px] sm:h-[430px] w-full overflow-hidden rounded-2xl border border-slate-800/40 select-none touch-none"
    >
      <canvas
        ref={canvasRef}
        data-testid="globe-preview-canvas"
        data-loaded={loaded ? 'true' : 'false'}
        data-focus={focusMode}
        data-zoom={zoom.toFixed(2)}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerUp}
        onDoubleClick={handleDoubleClick}
        className="block h-full w-full cursor-grab active:cursor-grabbing touch-none"
        aria-label="کره زمین سه‌بعدی تعاملی با مرزهای دقیق کشورها"
      />
      {!loaded && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-slate-950/60 text-xs text-slate-200">
          در حال بارگذاری نقشه دقیق جهان…
        </div>
      )}
    </div>
  );
}
