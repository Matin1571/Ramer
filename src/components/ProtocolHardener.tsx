import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Check,
  ChevronDown,
  ClipboardPaste,
  Code2,
  Copy,
  FileUp,
  Link2,
  Plus,
  QrCode,
  RefreshCw,
  Shield,
  Trash2,
} from 'lucide-react';
import type {
  HardenerOptions,
  LegacyServerInput,
  ParsedProxyUri,
  ProxyModeSettings,
  SavedIkev2ServerItem,
  ThreatRegime,
  V2raySubscriptionItem,
} from '../types/ramer';
import {
  allowedRegimesForProtocol,
  buildHardenedProxyConfig,
  buildIkev2ShareUri,
  buildLegacyIkev2EapProfile,
  buildProxyUriFromParsed,
  dedupeByKey,
  DEFAULT_PROXY_SETTINGS,
  extractMultipleProxyUris,
  FREE_V2RAY_REPOS,
  FREE_V2RAY_WARNING_TEXT,
  isRecommendedFreeRepoId,
  normalizeRegimeForProtocol,
  parseIkev2ShareUri,
  parsePingDelayMs,
  parseProxyUri,
  parseV2raySubscriptionPayload,
  regimeTitleForProtocol,
  REGIME_PROFILES,
  removeFailedItems,
  sortItemsByPing,
  validateLegacyServerInput,
} from '../utils/protocolEngine';
import { SubscriptionQuotaCard } from './SubscriptionQuotaCard';
import { QrShareModal } from './QrShareModal';
import { QrScannerModal } from './QrScannerModal';
import { ConfigMoreMenu } from './ConfigMoreMenu';

interface ProtocolHardenerProps {
  regime: ThreatRegime;
  onChangeRegime: (regime: ThreatRegime) => void;
  proxySettings?: ProxyModeSettings;
  subscriptions: V2raySubscriptionItem[];
  activeSubscriptionId: string | null;
  refreshingSubId: string | null;
  onSaveSubscription: (sub: V2raySubscriptionItem) => void;
  onSelectSubscription: (id: string) => void;
  onRefreshSubscription: (sub: V2raySubscriptionItem) => void;
  onDeleteSubscription: (id: string) => void;
}

const MANUAL_V2RAY_STORAGE_KEY = 'ramer_manual_v2ray_configs_v1';
const FREE_V2RAY_REPO_STORAGE_KEY = 'ramer_active_free_repo_v1';
const FREE_V2RAY_CONSENT_KEY = 'ramer_free_v2ray_consent_accepted_v1';
const FREE_HIGH_SECURITY_STORAGE_KEY = 'ramer_free_high_security_v1';

const SAMPLE_VLESS_URI =
  'vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#Ramer-Edge';

const SAMPLE_XRAY_JSON = `{
  // نمونه کانفیگ کدنویسی‌شده Xray (با پشتیبانی کامنت و JSON)
  "remarks": "Ramer-Custom-JSON",
  "protocol": "vless",
  "settings": {
    "vnext": [{
      "address": "188.114.97.3",
      "port": 443,
      "users": [{ "id": "9f8c2a10-4b3e-4d91-a211-1234567890ab", "encryption": "none" }]
    }]
  },
  "streamSettings": {
    "network": "ws",
    "security": "tls",
    "tlsSettings": { "serverName": "edge.ramer-demo.org" },
    "wsSettings": { "path": "/ws" }
  }
}`;

const REGIME_SHORT_LABELS: Record<ThreatRegime, string> = {
  auto: 'خودکار (Auto)',
  direct: 'مستقیم (Direct)',
  'anti-throttle': 'ضد افت سرعت',
  standard: 'عادی / مستقیم',
  normal: 'فیلترینگ عادی DPI',
  severe: 'اختلال شدید / بستن UDP',
  blackout: 'قطعی / ۱۸-۱۹ دی',
  hyper: 'هایپر پرسرعت',
  masque: 'MASQUE',
  mci: 'همراه اول',
  extreme: 'شدید',
};

function summarizeUriLine(uri: string, index: number): { tag: string; scheme: string; endpoint: string } {
  const res = parseProxyUri(uri);
  if (res.ok) {
    return {
      tag: res.parsed.tag || `سرور ${index + 1}`,
      scheme: res.parsed.scheme.toUpperCase(),
      endpoint: `${res.parsed.host}:${res.parsed.port}`,
    };
  }
  const schemePart = uri.split('://')[0]?.toUpperCase() || 'PROXY';
  return {
    tag: `سرور ${index + 1}`,
    scheme: schemePart,
    endpoint: uri.slice(0, 40),
  };
}

export function ProtocolHardener({
  regime,
  onChangeRegime,
  proxySettings = DEFAULT_PROXY_SETTINGS,
  subscriptions,
  activeSubscriptionId,
  refreshingSubId,
  onSaveSubscription,
  onSelectSubscription,
  onRefreshSubscription,
  onDeleteSubscription,
}: ProtocolHardenerProps) {
  const [subMode, setSubMode] = useState<'v2ray' | 'ikev2'>('v2ray');
  const subFileInputRef = useRef<HTMLInputElement | null>(null);
  const manualFileInputRef = useRef<HTMLInputElement | null>(null);
  const ikev2FileInputRef = useRef<HTMLInputElement | null>(null);
  const [qrScannerTarget, setQrScannerTarget] = useState<null | 'subscription' | 'manual' | 'ikev2'>(null);
  const [shareModal, setShareModal] = useState<{ title: string; subtitle?: string; value: string } | null>(null);

  // V2Ray / Xray state
  const [rawUri, setRawUri] = useState<string>('');
  const [hardenerMode, setHardenerMode] = useState<HardenerOptions['mode']>('asymmetric-split');
  const [customSni, setCustomSni] = useState<string>('');
  const [fragmentPackets, setFragmentPackets] = useState<boolean>(false);
  const [randomizeSessionPath, setRandomizeSessionPath] = useState<boolean>(false);
  const [domesticSplitTunnel, setDomesticSplitTunnel] = useState<boolean>(true);
  const [adBlocker, setAdBlocker] = useState<boolean>(false);
  const [v2rayError, setV2rayError] = useState<string | null>(null);
  const [hardenedJson, setHardenedJson] = useState<string>('');
  const [showManualEditor, setShowManualEditor] = useState<boolean>(false);
  const [showAdvancedV2ray, setShowAdvancedV2ray] = useState<boolean>(false);
  const [advFields, setAdvFields] = useState<Partial<ParsedProxyUri>>({});
  const [activeV2rayGroup, setActiveV2rayGroup] = useState<string>('manual');
  const [selectedFreeRepoId, setSelectedFreeRepoId] = useState<string | null>(() => {
    if (typeof window === 'undefined') return null;
    try {
      const saved = window.localStorage.getItem(FREE_V2RAY_REPO_STORAGE_KEY);
      return saved && FREE_V2RAY_REPOS.some((r) => r.id === saved) ? saved : null;
    } catch {
      return null;
    }
  });
  const [freeHighSecurityEnabled, setFreeHighSecurityEnabled] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    try {
      return window.localStorage.getItem(FREE_HIGH_SECURITY_STORAGE_KEY) === '1';
    } catch {
      return false;
    }
  });
  const [freeRepoNotice, setFreeRepoNotice] = useState<string | null>(null);
  const [pendingFreeRepo, setPendingFreeRepo] = useState<{ id: string; title: string } | null>(null);
  const [showGermanHighSecurityModal, setShowGermanHighSecurityModal] = useState<boolean>(false);
  const [freeWarningCountdown, setFreeWarningCountdown] = useState<number>(10);

  useEffect(() => {
    if (!pendingFreeRepo) {
      setShowGermanHighSecurityModal(false);
      return;
    }
    setFreeWarningCountdown(10);
    const interval = setInterval(() => {
      setFreeWarningCountdown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => clearInterval(interval);
  }, [pendingFreeRepo]);
  const [manualConfigs, setManualConfigs] = useState<string[]>(() => {
    if (typeof window === 'undefined') return [];
    try {
      const raw = window.localStorage.getItem(MANUAL_V2RAY_STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string' && x.trim().length > 0) : [];
    } catch {
      return [];
    }
  });
  const [nodePingResults, setNodePingResults] = useState<Record<string, string>>({});
  const [pingProgress, setPingProgress] = useState<{ done: number; total: number } | null>(null);
  const pingBatchRunIdRef = useRef<number>(0);

  // V2Ray Subscription state
  const [subTitleInput, setSubTitleInput] = useState<string>('');
  const [subUrlInput, setSubUrlInput] = useState<string>('');
  const [isAddingSub, setIsAddingSub] = useState<boolean>(false);
  const [subError, setSubError] = useState<string | null>(null);
  const [subNotice, setSubNotice] = useState<string | null>(null);
  const [manualNotice, setManualNotice] = useState<string | null>(null);
  const [showManualSubDrawer, setShowManualSubDrawer] = useState<boolean>(false);
  const [manualSubTitle, setManualSubTitle] = useState<string>('');
  const [manualUserinfo, setManualUserinfo] = useState<string>('');
  const [manualSubBody, setManualSubBody] = useState<string>('');
  const [selectedNodeUri, setSelectedNodeUri] = useState<string | null>(null);

  // IKEv2 EAP state (strongSwan-compatible native Go engine + optional Aether upstream chain)
  const [legacyInput, setLegacyInput] = useState<LegacyServerInput>({
    protocol: 'ikev2',
    name: '',
    host: '',
    port: 4500,
    serverIdentity: '',
    username: '',
    psk: '',
    viaAether: true,
    autoCa: true,
  });
  const [savedIkev2Servers, setSavedIkev2Servers] = useState<SavedIkev2ServerItem[]>([]);
  const [selectedIkev2Id, setSelectedIkev2Id] = useState<string | null>(null);
  const [legacyError, setLegacyError] = useState<string | null>(null);
  const [legacyOutput, setLegacyOutput] = useState<{
    androidApiTarget: string;
    clientConfig: string;
  } | null>(null);

  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const activeRegimes = allowedRegimesForProtocol(subMode);
  const effectiveRegime = normalizeRegimeForProtocol(subMode, regime);
  const activeSubscription =
    subscriptions.find(
      (s) =>
        s.id ===
        (activeV2rayGroup !== 'manual' && activeV2rayGroup !== 'free' ? activeV2rayGroup : activeSubscriptionId)
    ) ??
    subscriptions[0] ??
    null;
  const effectiveV2rayGroup =
    activeV2rayGroup === 'free'
      ? 'free'
      : activeV2rayGroup !== 'manual' && subscriptions.some((s) => s.id === activeV2rayGroup)
        ? activeV2rayGroup
        : 'manual';

  useEffect(() => {
    try {
      window.localStorage.setItem(MANUAL_V2RAY_STORAGE_KEY, JSON.stringify(manualConfigs));
    } catch {
      // ignore storage errors
    }
  }, [manualConfigs]);

  useEffect(() => {
    try {
      if (selectedFreeRepoId) {
        window.localStorage.setItem(FREE_V2RAY_REPO_STORAGE_KEY, selectedFreeRepoId);
      } else {
        window.localStorage.removeItem(FREE_V2RAY_REPO_STORAGE_KEY);
      }
    } catch {
      // ignore storage errors
    }
  }, [selectedFreeRepoId]);

  useEffect(() => {
    try {
      window.localStorage.setItem(FREE_HIGH_SECURITY_STORAGE_KEY, freeHighSecurityEnabled ? '1' : '0');
    } catch {
      // ignore storage errors
    }
  }, [freeHighSecurityEnabled]);

  useEffect(() => {
    const res = rawUri.trim() ? parseProxyUri(rawUri) : null;
    if (res && res.ok) {
      setAdvFields({
        tag: res.parsed.tag,
        host: res.parsed.host,
        port: res.parsed.port,
        idOrPassword: res.parsed.idOrPassword,
        encryption: res.parsed.encryption || 'none',
        flow: res.parsed.flow || '',
        network: res.parsed.network,
        mode: res.parsed.mode || '',
        wsHost: res.parsed.wsHost || '',
        path: res.parsed.path || '/',
        extra: res.parsed.extra || '',
        finalMask: res.parsed.finalMask || '',
        dialMode: res.parsed.dialMode || '',
        browserDialer: Boolean(res.parsed.browserDialer),
        targetStrategy: res.parsed.targetStrategy || 'AsIs',
        security: res.parsed.security,
        sni: res.parsed.sni,
        alpn: res.parsed.alpn || '',
        fp: res.parsed.fp || '',
        pcs: res.parsed.pcs || '',
        vcn: res.parsed.vcn || '',
        ech: res.parsed.ech || '',
        echForceQuery: res.parsed.echForceQuery || '',
        curve: res.parsed.curve || '',
        pbk: res.parsed.pbk || '',
        sid: res.parsed.sid || '',
        spx: res.parsed.spx || '',
        pqv: res.parsed.pqv || '',
      });
    }
  }, [rawUri]);

  const parsedPreview = rawUri.trim() ? parseProxyUri(rawUri) : null;

  const handleApplyAdvancedFields = () => {
    const existing = parsedPreview && parsedPreview.ok ? parsedPreview.parsed : null;
    const host = (advFields.host ?? existing?.host ?? '').trim();
    const idOrPassword = (advFields.idOrPassword ?? existing?.idOrPassword ?? '').trim();
    if (!host || !idOrPassword) {
      setV2rayError('آدرس سرور و شناسه (UUID یا پسورد) الزامی است.');
      return;
    }
    const rebuilt = buildProxyUriFromParsed({
      scheme: existing?.scheme ?? 'vless',
      tag: (advFields.tag ?? existing?.tag ?? 'RAM-V2Ray').trim(),
      host,
      port: Number(advFields.port || existing?.port || 443) || 443,
      idOrPassword,
      sni: (advFields.sni ?? existing?.sni ?? '').trim(),
      network: (advFields.network ?? existing?.network ?? 'tcp').trim() || 'tcp',
      security: (advFields.security ?? existing?.security ?? 'none').trim() || 'none',
      path: (advFields.path ?? existing?.path ?? '/').trim() || '/',
      wsHost: (advFields.wsHost ?? existing?.wsHost ?? '').trim(),
      encryption: (advFields.encryption ?? existing?.encryption ?? 'none').trim() || 'none',
      flow: (advFields.flow ?? existing?.flow ?? '').trim(),
      mode: (advFields.mode ?? existing?.mode ?? '').trim(),
      extra: (advFields.extra ?? existing?.extra ?? '').trim(),
      finalMask: (advFields.finalMask ?? existing?.finalMask ?? '').trim(),
      dialMode: (advFields.dialMode ?? existing?.dialMode ?? '').trim(),
      browserDialer: Boolean(advFields.browserDialer),
      targetStrategy: (advFields.targetStrategy ?? existing?.targetStrategy ?? 'AsIs').trim() || 'AsIs',
      alpn: (advFields.alpn ?? existing?.alpn ?? '').trim(),
      fp: (advFields.fp ?? existing?.fp ?? '').trim(),
      pcs: (advFields.pcs ?? existing?.pcs ?? '').trim(),
      vcn: (advFields.vcn ?? existing?.vcn ?? '').trim(),
      ech: (advFields.ech ?? existing?.ech ?? '').trim(),
      echForceQuery: (advFields.echForceQuery ?? existing?.echForceQuery ?? '').trim(),
      curve: (advFields.curve ?? existing?.curve ?? '').trim(),
      pbk: (advFields.pbk ?? existing?.pbk ?? '').trim(),
      sid: (advFields.sid ?? existing?.sid ?? '').trim(),
      spx: (advFields.spx ?? existing?.spx ?? '').trim(),
      pqv: (advFields.pqv ?? existing?.pqv ?? '').trim(),
      rawXrayJson: existing?.rawXrayJson,
    });
    setRawUri(rebuilt);
    buildV2rayOutputForUri(rebuilt, effectiveRegime);
  };

  const buildV2rayOutputForUri = (uriText: string, targetRegime: ThreatRegime) => {
    const res = parseProxyUri(uriText);
    if (!res.ok) {
      setV2rayError(res.error);
      setHardenedJson('');
      return null;
    }
    setV2rayError(null);
    const canonical = res.parsed.rawXrayJson ?? uriText.trim();
    const out = buildHardenedProxyConfig(
      res.parsed,
      {
        regime: targetRegime,
        mode: hardenerMode,
        fragmentPackets,
        randomizeSessionPath,
        domesticSplitTunnel,
        customSni,
        adBlocker,
      },
      proxySettings
    );
    setHardenedJson(JSON.stringify(out, null, 2));
    return { parsed: res.parsed, canonical };
  };

  useEffect(() => {
    if (subMode === 'v2ray' && rawUri.trim() && hardenedJson) {
      buildV2rayOutputForUri(rawUri, effectiveRegime);
    } else if (subMode === 'ikev2' && legacyOutput && validateLegacyServerInput(legacyInput) === null) {
      const bundle = buildLegacyIkev2EapProfile(legacyInput, proxySettings);
      setLegacyOutput({
        androidApiTarget: bundle.androidApiTarget,
        clientConfig: JSON.stringify({ ...bundle.clientConfig, regime: effectiveRegime }, null, 2),
      });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [proxySettings]);

  const handleSaveManualConfigText = (inputText: string) => {
    setManualNotice(null);
    const trimmed = inputText.trim();
    if (!trimmed) {
      setV2rayError('لینک کانفیگ یا کد JSON را وارد کنید.');
      setShowManualEditor(true);
      return false;
    }
    const extracted = extractMultipleProxyUris(trimmed, 100);
    if (extracted.length > 1) {
      const firstParsed = parseProxyUri(extracted[0]);
      setSelectedFreeRepoId(null);
      setFreeRepoNotice(null);
      setRawUri(extracted[0]);
      setSelectedNodeUri(extracted[0]);
      setManualConfigs((prev) => {
        const extractedSet = new Set(extracted);
        return [...extracted, ...prev.filter((item) => !extractedSet.has(item))].slice(0, 100);
      });
      setActiveV2rayGroup('manual');
      buildV2rayOutputForUri(extracted[0], effectiveRegime);
      setManualNotice(
        `${extracted.length} کانفیگ به‌صورت جداگانه در بخش دستی ذخیره شد${firstParsed.ok ? ` (فعال: ${firstParsed.parsed.tag})` : ''}.`
      );
      return true;
    }

    const singleCandidate = extracted[0] ?? trimmed;
    const res = parseProxyUri(singleCandidate);
    if (!res.ok) {
      setV2rayError(res.error);
      setShowManualEditor(true);
      return false;
    }
    const canonical = res.parsed.rawXrayJson ?? singleCandidate;
    setSelectedFreeRepoId(null);
    setFreeRepoNotice(null);
    setRawUri(canonical);
    setSelectedNodeUri(canonical);
    setManualConfigs((prev) => (prev.includes(canonical) ? prev : [canonical, ...prev].slice(0, 100)));
    setActiveV2rayGroup('manual');
    buildV2rayOutputForUri(canonical, effectiveRegime);
    setManualNotice(`کانفیگ «${res.parsed.tag}» در بخش دستی انتخاب و ذخیره شد.`);
    return true;
  };

  const handleTransformV2ray = () => {
    const extracted = extractMultipleProxyUris(rawUri, 100);
    if (extracted.length > 1) {
      handleSaveManualConfigText(rawUri);
      return;
    }
    const res = buildV2rayOutputForUri(rawUri, effectiveRegime);
    if (res) {
      const inAnySub = subscriptions.some((sub) => sub.uris.includes(res.canonical));
      if (!inAnySub) {
        setManualConfigs((prev) => (prev.includes(res.canonical) ? prev : [res.canonical, ...prev].slice(0, 100)));
        setManualNotice(`کانفیگ «${res.parsed.tag}» تبدیل و در بخش دستی ذخیره شد.`);
      }
    }
  };

  const handleSelectRegime = (nextRegime: ThreatRegime) => {
    onChangeRegime(nextRegime);
    if (subMode === 'v2ray' && rawUri.trim()) {
      buildV2rayOutputForUri(rawUri, nextRegime);
    } else if (subMode === 'ikev2' && legacyOutput && validateLegacyServerInput(legacyInput) === null) {
      const bundle = buildLegacyIkev2EapProfile(legacyInput, proxySettings);
      setLegacyOutput({
        androidApiTarget: bundle.androidApiTarget,
        clientConfig: JSON.stringify({ ...bundle.clientConfig, regime: nextRegime }, null, 2),
      });
    }
  };

  const handleLoadSampleUri = () => {
    setShowManualEditor(true);
    setRawUri(SAMPLE_VLESS_URI);
    setSelectedNodeUri(SAMPLE_VLESS_URI);
    setV2rayError(null);
    buildV2rayOutputForUri(SAMPLE_VLESS_URI, effectiveRegime);
  };

  const handleLoadSampleJson = () => {
    setShowManualEditor(true);
    setRawUri(SAMPLE_XRAY_JSON);
    setSelectedNodeUri(SAMPLE_XRAY_JSON);
    setV2rayError(null);
    buildV2rayOutputForUri(SAMPLE_XRAY_JSON, effectiveRegime);
  };

  const handlePasteQuickManual = async () => {
    setManualNotice(null);
    setV2rayError(null);
    try {
      const clipText = (await navigator.clipboard.readText()).trim();
      if (!clipText) {
        setShowManualEditor(true);
        setManualNotice('کلیپ‌بورد خالی است؛ لینک یا کد JSON را داخل کادر دستی وارد کنید.');
        return;
      }
      setRawUri(clipText);
      handleSaveManualConfigText(clipText);
    } catch {
      setShowManualEditor(true);
      setManualNotice('دسترسی خودکار کلیپ‌بورد در مرورگر محدود است؛ متن لینک یا JSON را داخل ویرایشگر دستی بچسبانید.');
    }
  };

  const handlePasteSubUrl = async () => {
    setSubError(null);
    try {
      const clipText = (await navigator.clipboard.readText()).trim();
      if (clipText) {
        setSubUrlInput(clipText);
      } else {
        setSubError('کلیپ‌بورد خالی است.');
      }
    } catch {
      setSubError('دسترسی خودکار کلیپ‌بورد محدود است؛ لینک اشتراک را مستقیماً داخل کادر بچسبانید.');
    }
  };

  const testV2rayNodePing = async (uriStr: string) => {
    const parsedRes = parseProxyUri(uriStr);
    if (!parsedRes.ok) {
      setNodePingResults((prev) => ({ ...prev, [uriStr]: 'نامعتبر' }));
      return;
    }
    setNodePingResults((prev) => ({ ...prev, [uriStr]: '...' }));
    try {
      const res = await fetch('/api/proxy/tcping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: parsedRes.parsed.host, port: parsedRes.parsed.port }),
      });
      const data = (await res.json()) as { ok?: boolean; delayMs?: number; error?: string };
      const label = data.ok && typeof data.delayMs === 'number' && data.delayMs > 0
        ? `${data.delayMs} ms`
        : data.error || 'خطا';
      setNodePingResults((prev) => ({ ...prev, [uriStr]: label }));
    } catch {
      setNodePingResults((prev) => ({ ...prev, [uriStr]: 'خطا' }));
    }
  };

  const handlePingGroupNodes = async (uris: string[]) => {
    const queue = Array.from(new Set(uris));
    if (queue.length === 0) return;
    const runId = ++pingBatchRunIdRef.current;
    setPingProgress({ done: 0, total: queue.length });
    let nextIndex = 0;
    let doneCount = 0;
    const workerCount = Math.min(3, queue.length);
    try {
      const workers = Array.from({ length: workerCount }, async () => {
        while (pingBatchRunIdRef.current === runId) {
          const idx = nextIndex++;
          if (idx >= queue.length) break;
          await testV2rayNodePing(queue[idx]);
          doneCount++;
          if (pingBatchRunIdRef.current === runId) {
            setPingProgress({ done: doneCount, total: queue.length });
          }
        }
      });
      await Promise.all(workers);
    } finally {
      if (pingBatchRunIdRef.current === runId) {
        setPingProgress(null);
      }
    }
  };

  const fetchSubscriptionUrl = async (targetUrl: string, targetTitle?: string) => {
    const cleanUrl = targetUrl.trim();
    const cleanTitle = (targetTitle || '').trim();
    if (!cleanUrl) {
      setSubError('آدرس لینک اشتراک (http:// یا https://) را وارد کنید.');
      return;
    }
    setIsAddingSub(true);
    setSubError(null);
    setSubNotice(null);
    try {
      const res = await fetch('/api/subscription/fetch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: cleanUrl,
          customTitle: cleanTitle || undefined,
        }),
      });
      const data = (await res.json()) as {
        error?: string;
        subscription?: V2raySubscriptionItem;
        skippedCount?: number;
      };
      if (!res.ok || !data.subscription) {
        throw new Error(data.error || 'دریافت لینک اشتراک ناموفق بود.');
      }
      onSaveSubscription(data.subscription);
      setActiveV2rayGroup(data.subscription.id);
      setSubUrlInput('');
      setSubTitleInput('');
      setSubNotice(
        `اشتراک «${data.subscription.title}» با ${data.subscription.uris.length} سرور اضافه شد.`
      );
      if (data.subscription.uris[0]) {
        setRawUri(data.subscription.uris[0]);
        setSelectedNodeUri(data.subscription.uris[0]);
        buildV2rayOutputForUri(data.subscription.uris[0], effectiveRegime);
      }
    } catch (err) {
      setSubError(err instanceof Error ? err.message : 'خطا در افزودن اشتراک');
    } finally {
      setIsAddingSub(false);
    }
  };

  const handleAddSubscriptionUrl = async () => {
    await fetchSubscriptionUrl(subUrlInput, subTitleInput);
  };

  const importSubscriptionPayloadText = (bodyText: string, explicitTitle?: string) => {
    setSubError(null);
    setSubNotice(null);
    const chosenTitle = (explicitTitle ?? manualSubTitle).trim() || subTitleInput.trim();
    const parsed = parseV2raySubscriptionPayload({
      url: '',
      body: bodyText,
      customTitle: chosenTitle || undefined,
      userinfoHeader: manualUserinfo.trim() || undefined,
      profileTitleHeader: chosenTitle || undefined,
    });
    if (!parsed.ok) {
      setSubError(parsed.error);
      return;
    }
    onSaveSubscription(parsed.subscription);
    setActiveV2rayGroup(parsed.subscription.id);
    setManualSubBody('');
    setManualUserinfo('');
    setManualSubTitle('');
    setSubTitleInput('');
    setShowManualSubDrawer(false);
    setSubNotice(
      `اشتراک «${parsed.subscription.title}» با ${parsed.subscription.uris.length} سرور ثبت شد.`
    );
    if (parsed.subscription.uris[0]) {
      setRawUri(parsed.subscription.uris[0]);
      setSelectedNodeUri(parsed.subscription.uris[0]);
      buildV2rayOutputForUri(parsed.subscription.uris[0], effectiveRegime);
    }
  };

  const handleImportManualSubscription = () => {
    importSubscriptionPayloadText(manualSubBody);
  };

  const handleImportSubscriptionFile = async (file?: File | null) => {
    if (!file) return;
    setSubError(null);
    setSubNotice(null);
    try {
      const content = (await file.text()).trim();
      if (!content) {
        setSubError('فایل انتخاب‌شده خالی است.');
        return;
      }
      if (/^https?:\/\//i.test(content) && !content.includes('\n')) {
        setSubUrlInput(content);
        await fetchSubscriptionUrl(content, subTitleInput || file.name.replace(/\.[^.]+$/, ''));
        return;
      }
      const fallbackTitle = subTitleInput.trim() || file.name.replace(/\.[^.]+$/, '');
      importSubscriptionPayloadText(content, fallbackTitle);
    } catch {
      setSubError('خواندن فایل اشتراک ناموفق بود.');
    }
  };

  const handleImportManualFile = async (file?: File | null) => {
    if (!file) return;
    setManualNotice(null);
    setV2rayError(null);
    try {
      const content = (await file.text()).trim();
      if (!content) {
        setV2rayError('فایل انتخاب‌شده خالی است.');
        return;
      }
      setRawUri(content);
      handleSaveManualConfigText(content);
    } catch {
      setV2rayError('خواندن فایل کانفیگ ناموفق بود.');
    }
  };

  const handleSelectSubscriptionNode = (uri: string) => {
    setSelectedFreeRepoId(null);
    setFreeRepoNotice(null);
    setRawUri(uri);
    setSelectedNodeUri(uri);
    buildV2rayOutputForUri(uri, effectiveRegime);
  };

  const applyFreeRepoSelection = (repoId: string, repoTitle: string, withHighSec = freeHighSecurityEnabled) => {
    setSelectedFreeRepoId(repoId);
    setSelectedNodeUri(null);
    setHardenedJson('');
    setV2rayError(null);
    setFreeRepoNotice(
      withHighSec
        ? `🛡️ امنیت بالا (WARP-in-WARP آلمان) برای مخزن «${repoTitle}» فعال و انتخاب شد؛ ترافیک ابتدا از سرور مخزن عبور کرده و سپس وارد تونل WARP-in-WARP آلمان می‌شود.`
        : `مخزن «${repoTitle}» انتخاب شد؛ سرورها مخفی می‌مانند و با زدن «اتصال» در صفحه اصلی اپلیکیشن، بهترین سرور خودکار انتخاب و در حافظه ذخیره می‌شود.`
    );
  };

  const handleSelectFreeRepo = (repoId: string, repoTitle: string) => {
    try {
      if (typeof window !== 'undefined' && window.localStorage.getItem(FREE_V2RAY_CONSENT_KEY) === '1') {
        applyFreeRepoSelection(repoId, repoTitle);
        return;
      }
    } catch {
      // fallback to showing warning
    }
    setPendingFreeRepo({ id: repoId, title: repoTitle });
  };

  const confirmPendingFreeRepo = () => {
    if (!pendingFreeRepo || freeWarningCountdown > 0) return;
    try {
      if (typeof window !== 'undefined') {
        window.localStorage.setItem(FREE_V2RAY_CONSENT_KEY, '1');
      }
    } catch {
      // ignore storage errors
    }
    applyFreeRepoSelection(pendingFreeRepo.id, pendingFreeRepo.title, freeHighSecurityEnabled);
    setPendingFreeRepo(null);
  };

  const handleActivateHighSecurityFromWarning = () => {
    if (!pendingFreeRepo) return;
    setFreeHighSecurityEnabled(true);
    try {
      if (typeof window !== 'undefined') {
        window.localStorage.setItem(FREE_V2RAY_CONSENT_KEY, '1');
        window.localStorage.setItem(FREE_HIGH_SECURITY_STORAGE_KEY, '1');
      }
    } catch {
      // ignore storage errors
    }
    applyFreeRepoSelection(pendingFreeRepo.id, pendingFreeRepo.title, true);
    setShowGermanHighSecurityModal(false);
    setPendingFreeRepo(null);
  };

  const regenerateOutputIfVisible = (nextInput: LegacyServerInput) => {
    if (!legacyOutput) return;
    if (validateLegacyServerInput(nextInput) === null) {
      const bundle = buildLegacyIkev2EapProfile(nextInput, proxySettings);
      setLegacyOutput({
        androidApiTarget: bundle.androidApiTarget,
        clientConfig: JSON.stringify({ ...bundle.clientConfig, regime: effectiveRegime }, null, 2),
      });
    }
  };

  const handleGenerateLegacyEap = () => {
    const err = validateLegacyServerInput(legacyInput);
    if (err) {
      setLegacyError(err);
      setLegacyOutput(null);
      return;
    }
    setLegacyError(null);
    const bundle = buildLegacyIkev2EapProfile(legacyInput, proxySettings);
    setLegacyOutput({
      androidApiTarget: bundle.androidApiTarget,
      clientConfig: JSON.stringify({ ...bundle.clientConfig, regime: effectiveRegime }, null, 2),
    });
  };

  const handleSaveIkev2Server = () => {
    const err = validateLegacyServerInput(legacyInput);
    if (err) {
      setLegacyError(err);
      return;
    }
    setLegacyError(null);
    const cleanHost = legacyInput.host.trim();
    const cleanPort = legacyInput.port || 4500;
    const cleanId = (legacyInput.serverIdentity || '').trim();
    const cleanName = (legacyInput.name || '').trim() || `${cleanHost}:${cleanPort}`;
    const existing = savedIkev2Servers.find(
      (s) => s.host === cleanHost && s.port === cleanPort && s.username === legacyInput.username.trim()
    );
    const itemId = existing?.id || `${cleanHost}-${cleanPort}-${Date.now()}`;
    const newItem: SavedIkev2ServerItem = {
      id: itemId,
      name: cleanName,
      host: cleanHost,
      port: cleanPort,
      serverIdentity: cleanId,
      username: legacyInput.username.trim(),
      psk: legacyInput.psk,
      autoCa: legacyInput.autoCa ?? true,
      delayLabel: existing?.delayLabel,
    };
    setSavedIkev2Servers((prev) =>
      existing ? prev.map((s) => (s.id === existing.id ? newItem : s)) : [newItem, ...prev]
    );
    setSelectedIkev2Id(itemId);
  };

  const handleSelectIkev2Server = (item: SavedIkev2ServerItem) => {
    const nextInput: LegacyServerInput = {
      protocol: 'ikev2',
      name: item.name,
      host: item.host,
      port: item.port,
      serverIdentity: item.serverIdentity,
      username: item.username,
      psk: item.psk,
      viaAether: legacyInput.viaAether ?? true,
      autoCa: item.autoCa ?? legacyInput.autoCa ?? true,
    };
    setLegacyInput(nextInput);
    setSelectedIkev2Id(item.id);
    setLegacyError(null);
    regenerateOutputIfVisible(nextInput);
  };

  const handleDeleteIkev2Server = (id: string) => {
    setSavedIkev2Servers((prev) => prev.filter((s) => s.id !== id));
    if (selectedIkev2Id === id) {
      setSelectedIkev2Id(null);
    }
  };

  const handleMarkRealDelayStatus = (id?: string) => {
    const note =
      (legacyInput.viaAether ?? true)
        ? 'آماده تست Real Delay روی اندروید (مسیر Aether ← IKEv2)'
        : 'آماده تست Real Delay روی اندروید (مسیر مستقیم UDP)';
    setSavedIkev2Servers((prev) =>
      prev.map((s) => (!id || s.id === id ? { ...s, delayLabel: note } : s))
    );
  };

  const handleLoadSampleLegacy = () => {
    const sample: LegacyServerInput = {
      protocol: 'ikev2',
      name: 'StrongSwan-DE',
      host: '198.51.100.42',
      port: 4500,
      serverIdentity: 'vpn.ramer-bridge.org',
      username: 'ramer_user',
      psk: 'RamerStrongEAP#2026',
      viaAether: legacyInput.viaAether ?? true,
      autoCa: legacyInput.autoCa ?? true,
    };
    setLegacyInput(sample);
    setLegacyError(null);
    regenerateOutputIfVisible(sample);
  };

  const handleImportIkev2Text = (rawText: string) => {
    const parsed = parseIkev2ShareUri(rawText);
    if (!parsed.ok) {
      setLegacyError(parsed.error);
      return;
    }
    setLegacyError(null);
    const next = { ...parsed.server, viaAether: legacyInput.viaAether ?? true };
    setLegacyInput(next);
    const bundle = buildLegacyIkev2EapProfile(next, proxySettings);
    setLegacyOutput({
      androidApiTarget: bundle.androidApiTarget,
      clientConfig: JSON.stringify({ ...bundle.clientConfig, regime: effectiveRegime }, null, 2),
    });
  };

  const copyText = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  return (
    <section aria-labelledby="hardener-heading" className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="hardener-heading" className="text-2xl font-bold text-slate-900">
            مبدل مقاوم‌سازی V2Ray و پیکربندی IKEv2 EAP
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            لینک‌های تکی یا لینک اشتراک (Subscription) V2Ray را همراه با نمایش حجم و تاریخ انقضا مدیریت کنید، یا سرورهای IKEv2 EAP-MSCHAPv2 را با انتخاب خودکار بهترین شبکه تنظیم کنید.
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-1 shrink-0">
          <button
            type="button"
            onClick={() => setSubMode('v2ray')}
            className={`rounded-md px-4 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
              subMode === 'v2ray' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            V2Ray / Xray
          </button>
          <button
            type="button"
            onClick={() => setSubMode('ikev2')}
            className={`rounded-md px-4 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
              subMode === 'ikev2' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            IKEv2 EAP
          </button>
        </div>
      </div>

      {/* Network Mode Selector (Shared for V2Ray and IKEv2 with Auto option) */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-slate-900">
            وضعیت شبکه {subMode === 'v2ray' ? 'V2Ray / Xray' : 'IKEv2 EAP'}
          </span>
          <span className="text-xs text-slate-500">
            حالت فعال: {regimeTitleForProtocol(subMode, effectiveRegime)}
          </span>
        </div>

        <div
          className={`grid grid-cols-2 gap-2 sm:grid-cols-3 ${
            subMode === 'ikev2' ? 'lg:grid-cols-6' : 'lg:grid-cols-5'
          }`}
          role="radiogroup"
          aria-label={`انتخاب وضعیت شبکه ${subMode === 'v2ray' ? 'V2Ray' : 'IKEv2'}`}
        >
          {activeRegimes.map((itemRegime) => {
            const selected = effectiveRegime === itemRegime;
            return (
              <button
                key={itemRegime}
                type="button"
                role="radio"
                aria-checked={selected}
                onClick={() => handleSelectRegime(itemRegime)}
                className={`rounded-lg border px-3 py-2 text-right transition-colors ${
                  selected
                    ? 'border-teal-700 bg-teal-50/50 text-teal-900'
                    : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300'
                }`}
              >
                <span className="block text-xs font-semibold">{REGIME_SHORT_LABELS[itemRegime]}</span>
                <span className="mt-1 block text-[11px] leading-snug text-slate-500 line-clamp-2">
                  {itemRegime === 'auto'
                    ? 'انتخاب هوشمند بهترین مسیر'
                    : REGIME_PROFILES[itemRegime].transportStrategy}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {subMode === 'v2ray' ? (
        <div className="space-y-5">
          {/* Top 2 Compact Importer Boxes (Always visible at top without scrolling past lists) */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 items-start">
            {/* Box 1: Subscription Link Importer */}
            <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2.5">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    ۱. لینک اشتراک (Subscription)
                  </h2>
                  <p className="text-[11px] text-slate-500">
                    دریافت حجم، تاریخ انقضا و گروه‌بندی خودکار سرورها با نام اشتراک
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowManualSubDrawer((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:underline"
                >
                  <span>ورود دستی متن اشتراک</span>
                  <ChevronDown
                    className={`h-3.5 w-3.5 transition-transform ${showManualSubDrawer ? 'rotate-180' : ''}`}
                    aria-hidden="true"
                  />
                </button>
              </div>

              <div className="space-y-2">
                <div>
                  <label htmlFor="v2ray-sub-title-input" className="sr-only">
                    نام دلخواه اشتراک V2Ray
                  </label>
                  <input
                    id="v2ray-sub-title-input"
                    type="text"
                    value={subTitleInput}
                    onChange={(e) => setSubTitleInput(e.target.value)}
                    placeholder="نام دلخواه اشتراک (اختیاری)"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                </div>

                <div className="flex flex-col gap-2 sm:flex-row">
                  <label htmlFor="v2ray-sub-url-input" className="sr-only">
                    آدرس لینک اشتراک V2Ray
                  </label>
                  <input
                    id="v2ray-sub-url-input"
                    type="url"
                    dir="ltr"
                    value={subUrlInput}
                    onChange={(e) => setSubUrlInput(e.target.value)}
                    placeholder="https://sub.example.com/api/v1/client/subscribe?token=..."
                    className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={handlePasteSubUrl}
                    className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 shrink-0"
                  >
                    <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>چسباندن</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleAddSubscriptionUrl}
                    disabled={isAddingSub}
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-teal-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                  >
                    <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{isAddingSub ? 'دریافت...' : 'افزودن'}</span>
                  </button>
                </div>

                <input
                  ref={subFileInputRef}
                  type="file"
                  accept=".txt,.conf,.json,.sub,.yaml,.yml,*/*"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    e.target.value = '';
                    void handleImportSubscriptionFile(f);
                  }}
                />
                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <button
                    type="button"
                    onClick={() => subFileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>وارد کردن فایل اشتراک</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setQrScannerTarget('subscription')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>اسکن QR اشتراک</span>
                  </button>
                </div>
              </div>

              {showManualSubDrawer && (
                <div className="space-y-2.5 border-t border-slate-100 pt-2.5">
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div>
                      <label htmlFor="manual-sub-title" className="block text-[11px] font-medium text-slate-700 mb-1">
                        نام اشتراک (اختیاری)
                      </label>
                      <input
                        id="manual-sub-title"
                        type="text"
                        value={manualSubTitle}
                        onChange={(e) => setManualSubTitle(e.target.value)}
                        placeholder="مثلاً اشتراک آلمان"
                        className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900 focus:border-teal-600 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label htmlFor="manual-sub-userinfo" className="block text-[11px] font-medium text-slate-700 mb-1">
                        هدر Subscription-Userinfo (اختیاری)
                      </label>
                      <input
                        id="manual-sub-userinfo"
                        type="text"
                        dir="ltr"
                        value={manualUserinfo}
                        onChange={(e) => setManualUserinfo(e.target.value)}
                        placeholder="upload=...; download=...; total=...; expire=..."
                        className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                      />
                    </div>
                  </div>
                  <div>
                    <label htmlFor="manual-sub-body" className="block text-[11px] font-medium text-slate-700 mb-1">
                      محتوای Base64، لیست لینک‌ها یا آرایه JSON
                    </label>
                    <textarea
                      id="manual-sub-body"
                      dir="ltr"
                      rows={3}
                      value={manualSubBody}
                      onChange={(e) => setManualSubBody(e.target.value)}
                      placeholder="vless://...&#10;vmess://... یا [{...}]"
                      className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={handleImportManualSubscription}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-teal-700 bg-white px-3.5 py-1.5 text-xs font-semibold text-teal-800 hover:bg-teal-50"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>ثبت و تجزیه اشتراک</span>
                  </button>
                </div>
              )}

              {subError && (
                <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                  {subError}
                </div>
              )}

              {subNotice && (
                <div role="status" className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-900">
                  {subNotice}
                </div>
              )}
            </div>

            {/* Box 2: Quick Paste Single Link / Custom JSON Importer */}
            <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2.5">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">
                    ۲. افزودن سریع کانفیگ یا JSON کدنویسی‌شده
                  </h2>
                  <p className="text-[11px] text-slate-500">
                    پشتیبانی از لینک تکی یا چندتایی، WireGuard / AmneziaWG (.conf)، SOCKS، json:// و کد JSON
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleLoadSampleUri}
                    className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
                  >
                    نمونه VLESS
                  </button>
                  <button
                    type="button"
                    onClick={handleLoadSampleJson}
                    className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-teal-700 hover:underline whitespace-nowrap"
                  >
                    <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>نمونه JSON</span>
                  </button>
                </div>
              </div>

              <input
                ref={manualFileInputRef}
                type="file"
                accept=".txt,.conf,.json,.sub,.yaml,.yml,*/*"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = '';
                  void handleImportManualFile(f);
                }}
              />

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handlePasteQuickManual}
                  className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-teal-800 transition-colors whitespace-nowrap"
                >
                  <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>چسباندن لینک یا JSON</span>
                </button>
                <button
                  type="button"
                  onClick={() => manualFileInputRef.current?.click()}
                  className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>فایل / conf</span>
                </button>
                <button
                  type="button"
                  onClick={() => setQrScannerTarget('manual')}
                  className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>اسکن QR</span>
                </button>
                <button
                  type="button"
                  onClick={() => setShowManualEditor((prev) => !prev)}
                  aria-expanded={showManualEditor}
                  className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  <span>ویرایش دستی و ضد DPI</span>
                  <ChevronDown
                    className={`h-3.5 w-3.5 transition-transform ${showManualEditor ? 'rotate-180' : ''}`}
                    aria-hidden="true"
                  />
                </button>
              </div>

              <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700">
                {parsedPreview && parsedPreview.ok ? (
                  <span className="font-medium text-teal-900">
                    ✓ {parsedPreview.parsed.tag} · {parsedPreview.parsed.scheme.toUpperCase()} ·{' '}
                    <span dir="ltr" className="font-mono">
                      {parsedPreview.parsed.host}:{parsedPreview.parsed.port}
                    </span>
                  </span>
                ) : parsedPreview && !parsedPreview.ok ? (
                  <span className="text-red-700">{parsedPreview.error}</span>
                ) : (
                  <span className="text-slate-500">
                    با یک کلیک لینک یا کد JSON را به بخش دستی اضافه کنید.
                  </span>
                )}
              </div>

              {manualNotice && (
                <div role="status" className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-900">
                  {manualNotice}
                </div>
              )}
            </div>
          </div>

          {/* Folder / Group Tabs Strip: Manual vs Named Subscriptions */}
          <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
            <div
              role="tablist"
              aria-label="پوشه‌های کانفیگ V2Ray"
              className="flex flex-wrap items-center gap-2 border-b border-slate-100 pb-3"
            >
              <button
                type="button"
                role="tab"
                aria-selected={effectiveV2rayGroup === 'manual'}
                onClick={() => setActiveV2rayGroup('manual')}
                className={`rounded-lg border px-3.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                  effectiveV2rayGroup === 'manual'
                    ? 'border-teal-700 bg-teal-700 text-white'
                    : 'border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300'
                }`}
              >
                دستی (Manual) ({manualConfigs.length})
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={effectiveV2rayGroup === 'free'}
                onClick={() => setActiveV2rayGroup('free')}
                className={`rounded-lg border px-3.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                  effectiveV2rayGroup === 'free'
                    ? 'border-teal-700 bg-teal-700 text-white'
                    : 'border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300'
                }`}
              >
                Free ({FREE_V2RAY_REPOS.length})
              </button>

              {subscriptions.map((sub) => {
                const isActive = effectiveV2rayGroup === sub.id;
                return (
                  <button
                    key={sub.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => {
                      setActiveV2rayGroup(sub.id);
                      onSelectSubscription(sub.id);
                    }}
                    className={`rounded-lg border px-3.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                      isActive
                        ? 'border-teal-700 bg-teal-700 text-white'
                        : 'border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300'
                    }`}
                  >
                    {sub.title} ({sub.uris.length})
                  </button>
                );
              })}
            </div>

            {effectiveV2rayGroup === 'manual' ? (
              <div className="ramer-card-reveal space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">
                      کانفیگ‌های دستی (Manual)
                    </h3>
                    <p className="text-xs text-slate-500">
                      تنها کانفیگ‌های لینک تکی و JSON که دستی اضافه شده‌اند (جدا از اشتراک‌ها)
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {manualConfigs.length > 0 && (
                      <button
                        type="button"
                        onClick={() => void handlePingGroupNodes(manualConfigs)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-teal-700 bg-white px-3 py-1.5 text-xs font-semibold text-teal-800 hover:bg-teal-50"
                      >
                        <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {pingProgress ? `تست پینگ (${pingProgress.done}/${pingProgress.total})` : 'تست پینگ'}
                        </span>
                      </button>
                    )}
                    <ConfigMoreMenu
                      ariaLabel="شخصی‌سازی کانفیگ‌های دستی V2Ray"
                      title="شخصی‌سازی لیست دستی"
                      testId="v2ray-manual-more-menu"
                      items={[
                        {
                          id: 'manual-ping-all',
                          label: 'تست پینگ همه سرورها',
                          disabled: manualConfigs.length === 0,
                          onSelect: () => void handlePingGroupNodes(manualConfigs),
                        },
                        {
                          id: 'manual-sort-ping',
                          label: 'مرتب‌سازی بر اساس بهترین پینگ',
                          disabled: manualConfigs.length < 2,
                          onSelect: () => {
                            setManualConfigs((prev) => sortItemsByPing(prev, (u) => nodePingResults[u]));
                            setManualNotice('✓ سرورهای دستی بر اساس کمترین پینگ مرتب شدند.');
                          },
                        },
                        {
                          id: 'manual-select-fastest',
                          label: 'انتخاب و فعال‌سازی سریع‌ترین نود',
                          disabled: manualConfigs.length === 0,
                          onSelect: () => {
                            const sorted = sortItemsByPing(manualConfigs, (u) => nodePingResults[u]);
                            const fastest = sorted[0];
                            if (fastest) {
                              handleSelectSubscriptionNode(fastest);
                              setManualNotice('✓ سریع‌ترین نود موجود انتخاب شد.');
                            }
                          },
                        },
                        {
                          id: 'manual-remove-failed',
                          label: 'حذف سرورهای ناموفق / تایم‌اوت',
                          danger: true,
                          disabled: manualConfigs.length === 0,
                          onSelect: () => {
                            const before = manualConfigs.length;
                            const filtered = removeFailedItems(manualConfigs, (u) => nodePingResults[u]);
                            setManualConfigs(filtered);
                            if (selectedNodeUri && !filtered.includes(selectedNodeUri)) {
                              setSelectedNodeUri(filtered[0] ?? null);
                            }
                            setManualNotice(`✓ ${before - filtered.length} سرور ناموفق حذف شد.`);
                          },
                        },
                        {
                          id: 'manual-dedupe',
                          label: 'حذف کانفیگ‌های تکراری',
                          disabled: manualConfigs.length < 2,
                          onSelect: () => {
                            const before = manualConfigs.length;
                            const deduped = dedupeByKey(manualConfigs, (u) => u.trim());
                            setManualConfigs(deduped);
                            setManualNotice(`✓ ${before - deduped.length} مورد تکراری حذف شد.`);
                          },
                        },
                        {
                          id: 'manual-sort-alpha',
                          label: 'مرتب‌سازی الفبایی بر اساس نام',
                          disabled: manualConfigs.length < 2,
                          onSelect: () => {
                            setManualConfigs((prev) =>
                              [...prev].sort((a, b) =>
                                summarizeUriLine(a, 0).tag.localeCompare(summarizeUriLine(b, 0).tag, 'fa')
                              )
                            );
                            setManualNotice('✓ لیست بر اساس نام سرور مرتب شد.');
                          },
                        },
                        {
                          id: 'manual-copy-healthy',
                          label: 'کپی لینک سرورهای سالم',
                          disabled: manualConfigs.length === 0,
                          onSelect: () => {
                            const healthy = removeFailedItems(manualConfigs, (u) => nodePingResults[u]);
                            void navigator.clipboard.writeText(healthy.join('\n'));
                            setManualNotice(`✓ ${healthy.length} کانفیگ سالم کپی شد.`);
                          },
                        },
                        {
                          id: 'manual-clear-all',
                          label: 'پاک‌سازی کامل لیست دستی',
                          danger: true,
                          disabled: manualConfigs.length === 0,
                          onSelect: () => {
                            setManualConfigs([]);
                            setSelectedNodeUri(null);
                            setManualNotice('لیست کانفیگ‌های دستی پاک شد.');
                          },
                        },
                      ]}
                    />
                  </div>
                </div>

                {manualConfigs.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50 px-4 py-6 text-center text-xs text-slate-600">
                    هنوز کانفیگ دستی اضافه نشده است؛ دکمه «چسباندن لینک یا JSON» یا «ویرایش دستی» در بالای صفحه را بزنید.
                  </div>
                ) : (
                  <div className="max-h-64 overflow-y-auto divide-y divide-slate-100 rounded-lg border border-slate-200">
                    {manualConfigs.map((uri, idx) => {
                      const info = summarizeUriLine(uri, idx);
                      const isSelected = selectedNodeUri === uri;
                      const pingLabel = nodePingResults[uri];
                      return (
                        <div
                          key={`${idx}-${uri.slice(0, 28)}`}
                          className={`flex items-center justify-between gap-2 px-3 py-2 transition-colors ${
                            isSelected ? 'bg-teal-50/70' : 'bg-white hover:bg-slate-50'
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => handleSelectSubscriptionNode(uri)}
                            className="min-w-0 flex-1 flex items-center justify-between gap-3 text-right text-xs"
                          >
                            <div className="min-w-0 flex items-center gap-2">
                              <span className="font-mono text-[11px] font-semibold text-teal-700 shrink-0">
                                {info.scheme}
                              </span>
                              <span className="font-medium text-slate-900 truncate">{info.tag}</span>
                            </div>
                            <span dir="ltr" className="font-mono text-[11px] text-slate-500 truncate">
                              {info.endpoint}
                            </span>
                          </button>
                          <button
                            type="button"
                            aria-label={`اشتراک‌گذاری QR و لینک ${info.tag}`}
                            title="نمایش لینک و QR کد"
                            onClick={() =>
                              setShareModal({
                                title: `اشتراک‌گذاری کانفیگ (${info.tag})`,
                                subtitle: `${info.scheme} · ${info.endpoint}`,
                                value: uri,
                              })
                            }
                            className="rounded border border-slate-300 bg-white p-1.5 text-slate-700 hover:bg-slate-50 shrink-0"
                          >
                            <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => testV2rayNodePing(uri)}
                            className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-800 hover:bg-slate-50 shrink-0"
                          >
                            {pingLabel || 'تست پینگ'}
                          </button>
                          <button
                            type="button"
                            aria-label={`حذف کانفیگ ${info.tag}`}
                            onClick={() => {
                              setManualConfigs((prev) => prev.filter((item) => item !== uri));
                              if (selectedNodeUri === uri) setSelectedNodeUri(null);
                            }}
                            className="rounded border border-red-200 bg-white p-1.5 text-red-600 hover:bg-red-50 shrink-0"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : effectiveV2rayGroup === 'free' ? (
              <div className="ramer-card-reveal space-y-3.5" data-testid="free-repos-panel">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">
                      مخازن رایگان گیت‌هاب (Free)
                    </h3>
                    <p className="text-xs text-slate-500 mt-0.5">
                      هیچ‌کدام از سرورهای مخازن نمایش داده نمی‌شوند؛ برای «همایون»، «انونیموس» و «xsparvin» تا ۲۵ سرور سالم انتخاب و ذخیره می‌شود.
                    </p>
                  </div>
                  <ConfigMoreMenu
                    ariaLabel="شخصی‌سازی مخازن رایگان"
                    title="انتخاب سریع مخازن Free"
                    testId="v2ray-free-more-menu"
                    items={[
                      {
                        id: 'free-pick-homayoun',
                        label: 'انتخاب مخزن اول (همایون · پیشنهادی)',
                        description: 'تست و کش تا ۲۵ سرور سالم',
                        onSelect: () => {
                          const repo = FREE_V2RAY_REPOS.find((r) => r.id === 'homayoun');
                          if (repo) handleSelectFreeRepo(repo.id, repo.title);
                        },
                      },
                      {
                        id: 'free-pick-anonymous',
                        label: 'انتخاب مخزن دوم (انونیموس · پیشنهادی)',
                        description: 'تست و کش تا ۲۵ سرور سالم',
                        onSelect: () => {
                          const repo = FREE_V2RAY_REPOS.find((r) => r.id === 'anonymous');
                          if (repo) handleSelectFreeRepo(repo.id, repo.title);
                        },
                      },
                      {
                        id: 'free-pick-xsparvin',
                        label: 'انتخاب مخزن xsparvin (اسپاروین)',
                        description: 'تست و کش تا ۲۵ سرور سالم',
                        onSelect: () => {
                          const repo = FREE_V2RAY_REPOS.find((r) => r.id === 'xsparvin');
                          if (repo) handleSelectFreeRepo(repo.id, repo.title);
                        },
                      },
                      {
                        id: 'free-clear-selection',
                        label: 'لغو انتخاب مخزن رایگان',
                        danger: true,
                        disabled: !selectedFreeRepoId,
                        onSelect: () => {
                          setSelectedFreeRepoId(null);
                          setFreeRepoNotice('انتخاب مخزن رایگان لغو شد.');
                        },
                      },
                    ]}
                  />
                </div>

                {/* High Security Germany WARP-in-WARP Toggle inside Free Section */}
                <div
                  data-testid="free-high-security-card"
                  className={`rounded-lg border p-3.5 transition-colors ${
                    freeHighSecurityEnabled
                      ? 'border-indigo-300 bg-indigo-50/70'
                      : 'border-slate-200 bg-slate-50/70'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Shield
                          className={`h-4 w-4 shrink-0 ${
                            freeHighSecurityEnabled ? 'text-indigo-700' : 'text-slate-500'
                          }`}
                          aria-hidden="true"
                        />
                        <span className="text-xs font-bold text-slate-900">
                          امنیت بالا روی مخازن رایگان (WARP-in-WARP · لوکیشن آلمان)
                        </span>
                        <span
                          className={`text-[11px] font-semibold ${
                            freeHighSecurityEnabled ? 'text-indigo-700' : 'text-slate-500'
                          }`}
                        >
                          {freeHighSecurityEnabled ? 'فعال' : 'خاموش'}
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed text-slate-600">
                        هنگام اتصال به مخازن رایگان، ترافیک پس از سرور مخزن وارد تونل مضاعف WARP-in-WARP با لوکیشن آلمان می‌شود تا سرور رایگان و اپراتور هیچ دسترسی به داده‌های شما نداشته باشند.
                      </p>
                      <p dir="ltr" className="text-[11px] font-mono text-slate-500 text-right">
                        {freeHighSecurityEnabled
                          ? 'Phone -> Free Repo Server -> WARP-in-WARP (Germany DE)'
                          : 'Phone -> Free Repo Server (Direct)'}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={freeHighSecurityEnabled}
                      aria-label="تغییر وضعیت امنیت بالا WARP-in-WARP آلمان"
                      data-testid="free-high-security-toggle"
                      onClick={() => {
                        const next = !freeHighSecurityEnabled;
                        setFreeHighSecurityEnabled(next);
                        setFreeRepoNotice(
                          next
                            ? '🛡️ امنیت بالا (WARP-in-WARP آلمان) برای تمام مخازن رایگان روشن شد.'
                            : 'امنیت بالا برای مخازن رایگان خاموش شد.'
                        );
                      }}
                      className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-600 ${
                        freeHighSecurityEnabled
                          ? 'border-indigo-700 bg-indigo-600'
                          : 'border-slate-300 bg-slate-300'
                      }`}
                    >
                      <span
                        className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-xs transition-transform ${
                          freeHighSecurityEnabled ? '-translate-x-6' : '-translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {FREE_V2RAY_REPOS.map((repo) => {
                    const isSelected = selectedFreeRepoId === repo.id;
                    const isRecommended = isRecommendedFreeRepoId(repo.id);
                    const isTopHomayoun = repo.id === 'homayoun';
                    return (
                      <button
                        key={repo.id}
                        type="button"
                        aria-pressed={isSelected}
                        onClick={() => handleSelectFreeRepo(repo.id, repo.title)}
                        className={`rounded-lg border p-3.5 text-right transition-all ${
                          isSelected
                            ? 'border-teal-700 bg-teal-50/70 text-teal-950 shadow-xs'
                            : isRecommended
                              ? 'border-emerald-400 bg-emerald-50/50 text-slate-900 hover:border-emerald-500 hover:bg-emerald-50'
                              : 'border-slate-200 bg-white text-slate-800 hover:border-slate-300 hover:bg-slate-50/70'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-semibold text-slate-900">{repo.title}</span>
                          {isRecommended ? (
                            <span
                              className={`inline-flex items-center rounded-md px-2.5 py-1 text-xs font-bold text-white shrink-0 ${
                                isSelected ? 'bg-teal-700' : 'bg-emerald-600'
                              }`}
                            >
                              {isSelected
                                ? '✓ انتخاب‌شده · ★ پیشنهادی'
                                : isTopHomayoun
                                  ? '★ پیشنهادی ویژه'
                                  : '★ پیشنهادی'}
                            </span>
                          ) : (
                            <span
                              className={`text-[11px] font-semibold shrink-0 ${
                                isSelected ? 'text-teal-700' : 'text-slate-400'
                              }`}
                            >
                              {isSelected ? '✓ انتخاب‌شده' : 'انتخاب'}
                            </span>
                          )}
                        </div>
                        <p className="mt-1.5 text-xs leading-relaxed text-slate-600">{repo.subtitle}</p>
                      </button>
                    );
                  })}
                </div>

                {freeRepoNotice && (
                  <div
                    role="status"
                    className="ramer-card-reveal rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-900"
                  >
                    {freeRepoNotice}
                  </div>
                )}
              </div>
            ) : activeSubscription ? (
              <div className="ramer-card-reveal space-y-4">
                <SubscriptionQuotaCard
                  subscription={activeSubscription}
                  variant="configs"
                  isRefreshing={refreshingSubId === activeSubscription.id}
                  onRefresh={onRefreshSubscription}
                  onDelete={(id) => {
                    onDeleteSubscription(id);
                    const nextSub = subscriptions.find((s) => s.id !== id);
                    setActiveV2rayGroup(nextSub ? nextSub.id : 'manual');
                  }}
                />

                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
                    <div>
                      <span className="font-semibold text-slate-800">
                        سرورهای اشتراک «{activeSubscription.title}»
                      </span>
                      <span className="mr-2 text-slate-500">
                        ({activeSubscription.uris.length} نود)
                      </span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => void handlePingGroupNodes(activeSubscription.uris)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-teal-700 bg-white px-3 py-1.5 text-xs font-semibold text-teal-800 hover:bg-teal-50"
                      >
                        <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>
                          {pingProgress ? `تست پینگ (${pingProgress.done}/${pingProgress.total})` : 'تست پینگ'}
                        </span>
                      </button>
                      <ConfigMoreMenu
                        ariaLabel={`شخصی‌سازی سرورهای اشتراک ${activeSubscription.title}`}
                        title="شخصی‌سازی نودهای اشتراک"
                        testId="v2ray-sub-more-menu"
                        items={[
                          {
                            id: 'sub-ping-all',
                            label: 'تست پینگ همه نودها',
                            disabled: activeSubscription.uris.length === 0,
                            onSelect: () => void handlePingGroupNodes(activeSubscription.uris),
                          },
                          {
                            id: 'sub-sort-ping',
                            label: 'مرتب‌سازی بر اساس بهترین پینگ',
                            disabled: activeSubscription.uris.length < 2,
                            onSelect: () => {
                              const sorted = sortItemsByPing(activeSubscription.uris, (u) => nodePingResults[u]);
                              onSaveSubscription({ ...activeSubscription, uris: sorted });
                              setSubNotice('✓ نودهای اشتراک بر اساس بهترین پینگ مرتب شدند.');
                            },
                          },
                          {
                            id: 'sub-select-fastest',
                            label: 'انتخاب سریع‌ترین نود',
                            disabled: activeSubscription.uris.length === 0,
                            onSelect: () => {
                              const sorted = sortItemsByPing(activeSubscription.uris, (u) => nodePingResults[u]);
                              if (sorted[0]) {
                                handleSelectSubscriptionNode(sorted[0]);
                                setSubNotice('✓ سریع‌ترین نود اشتراک انتخاب شد.');
                              }
                            },
                          },
                          {
                            id: 'sub-remove-failed',
                            label: 'حذف سرورهای ناموفق / تایم‌اوت',
                            danger: true,
                            disabled: activeSubscription.uris.length === 0,
                            onSelect: () => {
                              const before = activeSubscription.uris.length;
                              const filtered = removeFailedItems(activeSubscription.uris, (u) => nodePingResults[u]);
                              if (filtered.length > 0) {
                                onSaveSubscription({ ...activeSubscription, uris: filtered });
                                setSubNotice(`✓ ${before - filtered.length} سرور ناموفق از این اشتراک حذف شد.`);
                              } else {
                                setSubNotice('همه نودها ناموفق بودند یا هنوز تستی انجام نشده است.');
                              }
                            },
                          },
                          {
                            id: 'sub-dedupe',
                            label: 'حذف نودهای تکراری',
                            disabled: activeSubscription.uris.length < 2,
                            onSelect: () => {
                              const before = activeSubscription.uris.length;
                              const deduped = dedupeByKey(activeSubscription.uris, (u) => u.trim());
                              onSaveSubscription({ ...activeSubscription, uris: deduped });
                              setSubNotice(`✓ ${before - deduped.length} نود تکراری حذف شد.`);
                            },
                          },
                          {
                            id: 'sub-copy-healthy',
                            label: 'کپی لیست سرورهای سالم',
                            disabled: activeSubscription.uris.length === 0,
                            onSelect: () => {
                              const healthy = removeFailedItems(activeSubscription.uris, (u) => nodePingResults[u]);
                              void navigator.clipboard.writeText(healthy.join('\n'));
                              setSubNotice(`✓ ${healthy.length} نود سالم کپی شد.`);
                            },
                          },
                        ]}
                      />
                    </div>
                  </div>

                  <div className="max-h-64 overflow-y-auto divide-y divide-slate-100 rounded-lg border border-slate-200">
                    {activeSubscription.uris.map((uri, idx) => {
                      const info = summarizeUriLine(uri, idx);
                      const isSelected = selectedNodeUri === uri;
                      const pingLabel = nodePingResults[uri];
                      return (
                        <div
                          key={`${idx}-${uri.slice(0, 28)}`}
                          className={`flex items-center justify-between gap-2 px-3 py-2 transition-colors ${
                            isSelected ? 'bg-teal-50/70' : 'bg-white hover:bg-slate-50'
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => handleSelectSubscriptionNode(uri)}
                            className="min-w-0 flex-1 flex items-center justify-between gap-3 text-right text-xs"
                          >
                            <div className="min-w-0 flex items-center gap-2">
                              <span className="font-mono text-[11px] font-semibold text-teal-700 shrink-0">
                                {info.scheme}
                              </span>
                              <span className="font-medium text-slate-900 truncate">{info.tag}</span>
                            </div>
                            <span dir="ltr" className="font-mono text-[11px] text-slate-500 truncate">
                              {info.endpoint}
                            </span>
                          </button>
                          <button
                            type="button"
                            aria-label={`اشتراک‌گذاری QR و لینک ${info.tag}`}
                            title="نمایش لینک و QR کد"
                            onClick={() =>
                              setShareModal({
                                title: `اشتراک‌گذاری سرور (${info.tag})`,
                                subtitle: `${info.scheme} · ${info.endpoint}`,
                                value: uri,
                              })
                            }
                            className="rounded border border-slate-300 bg-white p-1.5 text-slate-700 hover:bg-slate-50 shrink-0"
                          >
                            <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => testV2rayNodePing(uri)}
                            className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-800 hover:bg-slate-50 shrink-0"
                          >
                            {pingLabel || 'تست پینگ'}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            ) : null}
          </div>

          {/* Collapsible Manual Editor & Anti-DPI Options + Hardened JSON Output */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
            {showManualEditor && (
              <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
                <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                  <h2 className="text-base font-semibold text-slate-900">ویرایشگر دستی و تنظیمات ضد DPI</h2>
                  <button
                    type="button"
                    onClick={() => setShowManualEditor(false)}
                    className="text-xs font-medium text-slate-500 hover:text-slate-800"
                  >
                    بستن
                  </button>
                </div>

                <div>
                  <label htmlFor="proxy-uri-input" className="block text-xs font-medium text-slate-700 mb-1.5">
                    لینک یا کد JSON / Conf (<span dir="ltr" className="font-mono">vless / vmess / trojan / ss / wireguard / amneziawg / socks / json</span>)
                  </label>
                  <textarea
                    id="proxy-uri-input"
                    dir="ltr"
                    rows={5}
                    value={rawUri}
                    onChange={(e) => setRawUri(e.target.value)}
                    placeholder='چند لینک پشت سر هم یا تک‌لینک: vless://... | wireguard://... | amneziawg://... | socks5://...'
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                </div>

                <div>
                  <button
                    type="button"
                    onClick={() => setShowAdvancedV2ray((prev) => !prev)}
                    aria-expanded={showAdvancedV2ray}
                    className="w-full inline-flex items-center justify-between rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-100"
                  >
                    <span>تنظیمات کامل V2Ray / Xray (Network, XHTTP, TLS/REALITY, PQ)</span>
                    <ChevronDown
                      className={`h-3.5 w-3.5 transition-transform ${showAdvancedV2ray ? 'rotate-180' : ''}`}
                      aria-hidden="true"
                    />
                  </button>

                  {showAdvancedV2ray && (
                    <div className="mt-2.5 space-y-2.5 rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <div>
                          <label htmlFor="adv-tag" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            remarks (نام کانفیگ)
                          </label>
                          <input
                            id="adv-tag"
                            type="text"
                            value={advFields.tag ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, tag: e.target.value }))}
                            placeholder="Ramer-Node"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-strategy" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            targetStrategy
                          </label>
                          <input
                            id="adv-strategy"
                            type="text"
                            dir="ltr"
                            value={advFields.targetStrategy ?? 'AsIs'}
                            onChange={(e) => setAdvFields((p) => ({ ...p, targetStrategy: e.target.value }))}
                            placeholder="AsIs / IPIfNonMatch"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-host" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            address
                          </label>
                          <input
                            id="adv-host"
                            type="text"
                            dir="ltr"
                            value={advFields.host ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, host: e.target.value }))}
                            placeholder="example.com"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-port" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            port
                          </label>
                          <input
                            id="adv-port"
                            type="number"
                            dir="ltr"
                            value={advFields.port ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, port: Number(e.target.value) || 443 }))}
                            placeholder="443"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div className="sm:col-span-2">
                          <label htmlFor="adv-id" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            id / password
                          </label>
                          <input
                            id="adv-id"
                            type="text"
                            dir="ltr"
                            value={advFields.idOrPassword ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, idOrPassword: e.target.value }))}
                            placeholder="UUID / Password"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-encryption" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            encryption (none / mlkem768*)
                          </label>
                          <input
                            id="adv-encryption"
                            type="text"
                            dir="ltr"
                            value={advFields.encryption ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, encryption: e.target.value }))}
                            placeholder="none"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-flow" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            flow
                          </label>
                          <input
                            id="adv-flow"
                            type="text"
                            dir="ltr"
                            value={advFields.flow ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, flow: e.target.value }))}
                            placeholder="xtls-rprx-vision"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-network" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            Network
                          </label>
                          <input
                            id="adv-network"
                            type="text"
                            dir="ltr"
                            value={advFields.network ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, network: e.target.value }))}
                            placeholder="tcp / xhttp / ws / grpc"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-mode" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            XHTTP Mode
                          </label>
                          <input
                            id="adv-mode"
                            type="text"
                            dir="ltr"
                            value={advFields.mode ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, mode: e.target.value }))}
                            placeholder="auto / packet-up"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-wshost" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            http host / authority
                          </label>
                          <input
                            id="adv-wshost"
                            type="text"
                            dir="ltr"
                            value={advFields.wsHost ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, wsHost: e.target.value }))}
                            placeholder="cdn.example.com"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-path" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            path / serviceName
                          </label>
                          <input
                            id="adv-path"
                            type="text"
                            dir="ltr"
                            value={advFields.path ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, path: e.target.value }))}
                            placeholder="/xhttp"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div className="sm:col-span-2">
                          <label htmlFor="adv-extra" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            XHTTP Extra JSON
                          </label>
                          <input
                            id="adv-extra"
                            type="text"
                            dir="ltr"
                            value={advFields.extra ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, extra: e.target.value }))}
                            placeholder='{"xPaddingBytes":"100-1000"}'
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-finalmask" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            finalMask (raw JSON)
                          </label>
                          <input
                            id="adv-finalmask"
                            type="text"
                            dir="ltr"
                            value={advFields.finalMask ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, finalMask: e.target.value }))}
                            placeholder="{...}"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-dialmode" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            dialMode
                          </label>
                          <input
                            id="adv-dialmode"
                            type="text"
                            dir="ltr"
                            value={advFields.dialMode ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, dialMode: e.target.value }))}
                            placeholder="direct"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-security" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            security
                          </label>
                          <input
                            id="adv-security"
                            type="text"
                            dir="ltr"
                            value={advFields.security ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, security: e.target.value }))}
                            placeholder="tls / reality / none"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-sni" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            SNI
                          </label>
                          <input
                            id="adv-sni"
                            type="text"
                            dir="ltr"
                            value={advFields.sni ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, sni: e.target.value }))}
                            placeholder="sni.example.com"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-alpn" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            ALPN
                          </label>
                          <input
                            id="adv-alpn"
                            type="text"
                            dir="ltr"
                            value={advFields.alpn ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, alpn: e.target.value }))}
                            placeholder="h2,http/1.1"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-fp" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            Fingerprint
                          </label>
                          <input
                            id="adv-fp"
                            type="text"
                            dir="ltr"
                            value={advFields.fp ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, fp: e.target.value }))}
                            placeholder="chrome"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-pcs" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            pcs (pinnedPeerCertSha256)
                          </label>
                          <input
                            id="adv-pcs"
                            type="text"
                            dir="ltr"
                            value={advFields.pcs ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, pcs: e.target.value }))}
                            placeholder="sha256"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-vcn" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            vcn (verifyPeerCertByName)
                          </label>
                          <input
                            id="adv-vcn"
                            type="text"
                            dir="ltr"
                            value={advFields.vcn ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, vcn: e.target.value }))}
                            placeholder="peer.example.com"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-ech" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            ech (echConfigList)
                          </label>
                          <input
                            id="adv-ech"
                            type="text"
                            dir="ltr"
                            value={advFields.ech ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, ech: e.target.value }))}
                            placeholder="cloudflare-ech.com"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-echfq" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            echForceQuery
                          </label>
                          <input
                            id="adv-echfq"
                            type="text"
                            dir="ltr"
                            value={advFields.echForceQuery ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, echForceQuery: e.target.value }))}
                            placeholder="full / half / none"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-curve" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            curvePreferences
                          </label>
                          <input
                            id="adv-curve"
                            type="text"
                            dir="ltr"
                            value={advFields.curve ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, curve: e.target.value }))}
                            placeholder="X25519MLKEM768"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-pbk" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            REALITY pbk
                          </label>
                          <input
                            id="adv-pbk"
                            type="text"
                            dir="ltr"
                            value={advFields.pbk ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, pbk: e.target.value }))}
                            placeholder="Public Key"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-sid" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            shortId (sid)
                          </label>
                          <input
                            id="adv-sid"
                            type="text"
                            dir="ltr"
                            value={advFields.sid ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, sid: e.target.value }))}
                            placeholder="a1b2"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div>
                          <label htmlFor="adv-spx" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            spiderX (spx)
                          </label>
                          <input
                            id="adv-spx"
                            type="text"
                            dir="ltr"
                            value={advFields.spx ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, spx: e.target.value }))}
                            placeholder="/"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                        <div className="sm:col-span-2">
                          <label htmlFor="adv-pqv" className="block text-[10px] font-medium text-slate-600 mb-0.5">
                            mldsa65Verify (pqv)
                          </label>
                          <input
                            id="adv-pqv"
                            type="text"
                            dir="ltr"
                            value={advFields.pqv ?? ''}
                            onChange={(e) => setAdvFields((p) => ({ ...p, pqv: e.target.value }))}
                            placeholder="ML-DSA-65 Verify Key"
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono text-slate-900"
                          />
                        </div>
                      </div>
                      <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={Boolean(advFields.browserDialer)}
                          onChange={(e) => setAdvFields((p) => ({ ...p, browserDialer: e.target.checked }))}
                          className="h-3.5 w-3.5 accent-teal-700 rounded"
                        />
                        <span>Enable Browser Dialer</span>
                      </label>
                      <button
                        type="button"
                        onClick={handleApplyAdvancedFields}
                        className="w-full rounded-lg border border-teal-700 bg-white px-3 py-1.5 text-xs font-semibold text-teal-800 hover:bg-teal-50"
                      >
                        اعمال فیلدهای کامل به لینک کانفیگ
                      </button>
                    </div>
                  )}
                </div>

                <div>
                  <label htmlFor="hardener-mode" className="block text-xs font-medium text-slate-700 mb-1.5">
                    روش ضد DPI خروجی
                  </label>
                  <select
                    id="hardener-mode"
                    value={hardenerMode}
                    onChange={(e) => setHardenerMode(e.target.value as HardenerOptions['mode'])}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-teal-600 focus:outline-none"
                  >
                    <option value="asymmetric-split">تونل نامتقارن Split-Plane (جداسازی رفت و برگشت)</option>
                    <option value="xhttp-reality">XHTTP (SplitHTTP) + TLS Record Fragment</option>
                    <option value="cdn-ech">CDN + Encrypted Client Hello (ECH + PQ)</option>
                  </select>
                </div>

                <div>
                  <label htmlFor="custom-sni" className="block text-xs font-medium text-slate-700 mb-1.5">
                    جایگزینی SNI تمیز (اختیاری)
                  </label>
                  <input
                    id="custom-sni"
                    type="text"
                    dir="ltr"
                    value={customSni}
                    onChange={(e) => setCustomSni(e.target.value)}
                    placeholder="مثلاً cdn.example.org"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                </div>

                <div className="space-y-2.5 border-t border-slate-100 pt-3">
                  <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={fragmentPackets}
                      onChange={(e) => setFragmentPackets(e.target.checked)}
                      className="h-4 w-4 accent-teal-700 rounded"
                    />
                    <span>تکه‌تکه‌سازی رکورد TLS (مقاوم در برابر DPI خطی)</span>
                  </label>
                  <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={randomizeSessionPath}
                      onChange={(e) => setRandomizeSessionPath(e.target.checked)}
                      className="h-4 w-4 accent-teal-700 rounded"
                    />
                    <span>حذف مسیرهای پیش‌فرض قابل شناسایی در XHTTP</span>
                  </label>
                  <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={domesticSplitTunnel}
                      onChange={(e) => setDomesticSplitTunnel(e.target.checked)}
                      className="h-4 w-4 accent-teal-700 rounded"
                    />
                    <span>عبور مستقیم دامنه‌های داخلی (.ir و شاپرک)</span>
                  </label>
                  <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={adBlocker}
                      onChange={(e) => setAdBlocker(e.target.checked)}
                      className="h-4 w-4 accent-teal-700 rounded"
                    />
                    <span>مسدودکننده تبلیغات و ردیاب‌ها (AdBlocker — پیش‌فرض خاموش)</span>
                  </label>
                </div>

                {v2rayError && (
                  <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                    {v2rayError}
                  </div>
                )}

                <div className="grid grid-cols-2 gap-2.5">
                  <button
                    type="button"
                    onClick={() => handleSaveManualConfigText(rawUri)}
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-teal-700 bg-white px-3 py-2.5 text-xs font-semibold text-teal-800 hover:bg-teal-50 transition-colors"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>ذخیره در دستی</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleTransformV2ray}
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-teal-700 px-3 py-2.5 text-xs font-semibold text-white hover:bg-teal-800 transition-colors"
                  >
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>تبدیل و ساخت JSON</span>
                  </button>
                </div>
              </div>
            )}

            <div className={`${showManualEditor ? 'lg:col-span-7' : 'lg:col-span-12'} rounded-lg border border-slate-200 bg-white p-5 space-y-4`}>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-900">خروجی JSON مقاوم‌شده</h2>
                  <p className="text-xs text-slate-500">سازگار با هسته Ramer، Xray-core، WireGuard، AmneziaWG و SOCKS</p>
                </div>
                {hardenedJson && (
                  <div className="flex items-center gap-2">
                    {(selectedNodeUri || rawUri.trim()) && (
                      <button
                        type="button"
                        onClick={() => {
                          const target = (selectedNodeUri || rawUri).trim();
                          setShareModal({
                            title: `اشتراک‌گذاری کانفیگ (${parsedPreview?.ok ? parsedPreview.parsed.tag : 'RAM VPN'})`,
                            value: target,
                          });
                        }}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>لینک و QR</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => copyText('v2ray', hardenedJson)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      {copiedKey === 'v2ray' ? <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                      <span>{copiedKey === 'v2ray' ? 'کپی شد' : 'کپی JSON'}</span>
                    </button>
                  </div>
                )}
              </div>

              {!hardenedJson ? (
                <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-200 bg-slate-50/70 px-6 py-12 text-center space-y-2">
                  <Shield className="h-7 w-7 text-slate-400" aria-hidden="true" />
                  <p className="text-sm font-medium text-slate-800">لینک کانفیگ یا کد JSON وارد کنید یا یکی از نودهای تب‌ها را انتخاب کنید</p>
                  <p className="max-w-md text-xs text-slate-500">
                    کانفیگ‌های دستی و لینک‌های اشتراک اکنون در تب‌های مجزا قرار دارند و فایل‌های JSON دلخواه Xray مستقیماً استانداردسازی می‌شوند.
                  </p>
                </div>
              ) : (
                <pre
                  dir="ltr"
                  className="max-h-[450px] overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
                >
                  <code>{hardenedJson}</code>
                </pre>
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
          <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">مشخصات سرور IKEv2</h2>
              <div className="flex items-center gap-2">
                <input
                  ref={ikev2FileInputRef}
                  type="file"
                  accept=".txt,.conf,.json,*/*"
                  className="hidden"
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    e.target.value = '';
                    if (!f) return;
                    const txt = await f.text();
                    handleImportIkev2Text(txt);
                  }}
                />
                <button
                  type="button"
                  onClick={() => ikev2FileInputRef.current?.click()}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                >
                  <FileUp className="h-3 w-3" aria-hidden="true" />
                  <span>فایل</span>
                </button>
                <button
                  type="button"
                  onClick={() => setQrScannerTarget('ikev2')}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                >
                  <QrCode className="h-3 w-3" aria-hidden="true" />
                  <span>اسکن QR</span>
                </button>
                <button
                  type="button"
                  onClick={handleLoadSampleLegacy}
                  className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
                >
                  پر کردن نمونه تستی
                </button>
              </div>
            </div>

            <div className="rounded-lg border border-teal-200 bg-teal-50/50 p-3">
              <label htmlFor="ikev2-via-aether" className="flex items-center justify-between gap-3 cursor-pointer">
                <div>
                  <span className="block text-xs font-semibold text-slate-900">Aether to IKEv2 (پیش‌فرض روشن)</span>
                  <span className="block text-[11px] text-slate-600 mt-0.5">
                    اتصال اول به Aether سپس تونل IKEv2 strongSwan (تغییر موقعیت و عبور از فیلتر UDP)
                  </span>
                </div>
                <input
                  id="ikev2-via-aether"
                  type="checkbox"
                  checked={legacyInput.viaAether ?? true}
                  onChange={(e) => {
                    const next = { ...legacyInput, viaAether: e.target.checked };
                    setLegacyInput(next);
                    regenerateOutputIfVisible(next);
                  }}
                  className="h-4 w-4 accent-teal-700 rounded shrink-0"
                />
              </label>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
              <label htmlFor="ikev2-auto-ca" className="flex items-center justify-between gap-3 cursor-pointer">
                <div>
                  <span className="block text-xs font-semibold text-slate-900">
                    گواهی CA: انتخاب خودکار (Select automatically)
                  </span>
                  <span className="block text-[11px] text-slate-600 mt-0.5">
                    ارسال CERTREQ و اعتبارسنجی خودکار گواهی سرور با گواهی‌های سیستم (پیش‌فرض روشن)
                  </span>
                </div>
                <input
                  id="ikev2-auto-ca"
                  type="checkbox"
                  checked={legacyInput.autoCa ?? true}
                  onChange={(e) => {
                    const next = { ...legacyInput, autoCa: e.target.checked };
                    setLegacyInput(next);
                    regenerateOutputIfVisible(next);
                  }}
                  className="h-4 w-4 accent-teal-700 rounded shrink-0"
                />
              </label>
            </div>

            <div>
              <label htmlFor="ikev2-name" className="block text-xs font-medium text-slate-700 mb-1">
                نام دلخواه سرور (اختیاری)
              </label>
              <input
                id="ikev2-name"
                type="text"
                value={legacyInput.name || ''}
                onChange={(e) => setLegacyInput((prev) => ({ ...prev, name: e.target.value }))}
                placeholder="مثلاً سرور آلمان ۱"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <span className="block text-xs font-medium text-slate-700 mb-1">پروتکل</span>
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-semibold text-teal-800">
                  IKEv2 (strongSwan Go)
                </div>
              </div>
              <div>
                <label htmlFor="legacy-port" className="block text-xs font-medium text-slate-700 mb-1">
                  پورت سرویس
                </label>
                <input
                  id="legacy-port"
                  type="number"
                  dir="ltr"
                  value={legacyInput.port}
                  onChange={(e) =>
                    setLegacyInput((prev) => ({ ...prev, port: Number(e.target.value) || 4500 }))
                  }
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono tabular-nums text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="legacy-host" className="block text-xs font-medium text-slate-700 mb-1">
                آدرس IP یا دامنه سرور IKEv2
              </label>
              <input
                id="legacy-host"
                type="text"
                dir="ltr"
                value={legacyInput.host}
                onChange={(e) => setLegacyInput((prev) => ({ ...prev, host: e.target.value }))}
                placeholder="198.51.100.42"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ikev2-server-identity" className="block text-xs font-medium text-slate-700 mb-1">
                Server Identity (شناسه سرور IKEv2)
              </label>
              <input
                id="ikev2-server-identity"
                type="text"
                dir="ltr"
                value={legacyInput.serverIdentity}
                onChange={(e) => setLegacyInput((prev) => ({ ...prev, serverIdentity: e.target.value }))}
                placeholder="vpn.example.com"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="legacy-user" className="block text-xs font-medium text-slate-700 mb-1">
                  نام کاربری EAP
                </label>
                <input
                  id="legacy-user"
                  type="text"
                  dir="ltr"
                  value={legacyInput.username}
                  onChange={(e) => setLegacyInput((prev) => ({ ...prev, username: e.target.value }))}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="legacy-psk" className="block text-xs font-medium text-slate-700 mb-1">
                  رمز عبور EAP
                </label>
                <input
                  id="legacy-psk"
                  type="password"
                  dir="ltr"
                  value={legacyInput.psk}
                  onChange={(e) => setLegacyInput((prev) => ({ ...prev, psk: e.target.value }))}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>

            {legacyError && (
              <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                {legacyError}
              </div>
            )}

            <div className="grid grid-cols-2 gap-2.5">
              <button
                type="button"
                onClick={handleSaveIkev2Server}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-teal-700 bg-white px-3 py-2.5 text-xs font-semibold text-teal-800 hover:bg-teal-50 transition-colors"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>ذخیره در لیست سرورها</span>
              </button>
              <button
                type="button"
                onClick={handleGenerateLegacyEap}
                className="rounded-lg bg-teal-700 px-3 py-2.5 text-xs font-semibold text-white hover:bg-teal-800 transition-colors"
              >
                ساخت پروفایل IKEv2 EAP
              </button>
            </div>
          </div>

          <div className="lg:col-span-7 space-y-4">
            <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
              <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-900">سرورهای ذخیره‌شده IKEv2 ({savedIkev2Servers.length})</h2>
                  <p className="text-xs text-slate-500">امکان ذخیره چند سرور و تست پینگ واقعی (Real Delay) در اپلیکیشن اندروید</p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {savedIkev2Servers.length > 0 && (
                    <button
                      type="button"
                      onClick={() => handleMarkRealDelayStatus()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      <Activity className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" />
                      <span>وضعیت Real Delay همه</span>
                    </button>
                  )}
                  <ConfigMoreMenu
                    ariaLabel="شخصی‌سازی سرورهای IKEv2"
                    title="شخصی‌سازی سرورهای IKEv2"
                    testId="ikev2-list-more-menu"
                    items={[
                      {
                        id: 'ikev2-sort-ping',
                        label: 'مرتب‌سازی بر اساس پینگ',
                        disabled: savedIkev2Servers.length < 2,
                        onSelect: () => {
                          setSavedIkev2Servers((prev) =>
                            [...prev].sort((a, b) => {
                              const da = parsePingDelayMs(a.delayLabel) ?? 999999;
                              const db = parsePingDelayMs(b.delayLabel) ?? 999999;
                              return da - db;
                            })
                          );
                        },
                      },
                      {
                        id: 'ikev2-sort-name',
                        label: 'مرتب‌سازی بر اساس نام سرور',
                        disabled: savedIkev2Servers.length < 2,
                        onSelect: () => {
                          setSavedIkev2Servers((prev) =>
                            [...prev].sort((a, b) => a.name.localeCompare(b.name, 'fa'))
                          );
                        },
                      },
                      {
                        id: 'ikev2-remove-failed',
                        label: 'حذف سرورهای ناموفق / ناقص',
                        danger: true,
                        disabled: savedIkev2Servers.length === 0,
                        onSelect: () => {
                          setSavedIkev2Servers((prev) =>
                            removeFailedItems(prev, (s) => s.delayLabel)
                          );
                        },
                      },
                      {
                        id: 'ikev2-dedupe',
                        label: 'حذف سرورهای تکراری',
                        disabled: savedIkev2Servers.length < 2,
                        onSelect: () => {
                          setSavedIkev2Servers((prev) =>
                            dedupeByKey(prev, (s) => `${s.host}:${s.port}:${s.username}`)
                          );
                        },
                      },
                      {
                        id: 'ikev2-clear-all',
                        label: 'پاک‌سازی همه سرورهای ذخیره‌شده',
                        danger: true,
                        disabled: savedIkev2Servers.length === 0,
                        onSelect: () => {
                          setSavedIkev2Servers([]);
                          setSelectedIkev2Id(null);
                        },
                      },
                    ]}
                  />
                </div>
              </div>

              {savedIkev2Servers.length === 0 ? (
                <p className="rounded-lg border border-dashed border-slate-200 bg-slate-50 px-4 py-4 text-xs text-slate-600 text-center">
                  هنوز سروری ذخیره نشده است؛ مشخصات سرور را پر کرده و «ذخیره در لیست سرورها» را بزنید.
                </p>
              ) : (
                <ul className="space-y-2">
                  {savedIkev2Servers.map((item) => {
                    const isSelected = selectedIkev2Id === item.id;
                    return (
                      <li
                        key={item.id}
                        className={`flex flex-col gap-2 rounded-lg border p-3 sm:flex-row sm:items-center sm:justify-between ${
                          isSelected ? 'border-teal-600 bg-teal-50/40' : 'border-slate-200 bg-white'
                        }`}
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-semibold text-slate-900 truncate">{item.name}</span>
                            {isSelected && (
                              <span className="rounded bg-teal-700 px-1.5 py-0.5 text-[10px] font-medium text-white">
                                فعال
                              </span>
                            )}
                          </div>
                          <p dir="ltr" className="text-[11px] font-mono text-slate-600 truncate">
                            {item.host}:{item.port} • ID: {item.serverIdentity || 'auto'} • User: {item.username}
                          </p>
                          {item.delayLabel && (
                            <p className="text-[11px] font-medium text-teal-800">{item.delayLabel}</p>
                          )}
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => handleSelectIkev2Server(item)}
                            className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
                          >
                            انتخاب
                          </button>
                          <button
                            type="button"
                            onClick={() => handleMarkRealDelayStatus(item.id)}
                            className="rounded border border-teal-200 bg-teal-50 px-2.5 py-1 text-xs font-medium text-teal-800 hover:bg-teal-100"
                          >
                            تست Real Delay
                          </button>
                          <button
                            type="button"
                            aria-label={`اشتراک‌گذاری QR و لینک ${item.name}`}
                            title="نمایش لینک و QR کد IKEv2"
                            onClick={() =>
                              setShareModal({
                                title: `اشتراک‌گذاری سرور IKEv2 (${item.name})`,
                                subtitle: `${item.host}:${item.port}`,
                                value: buildIkev2ShareUri(item),
                              })
                            }
                            className="rounded border border-slate-300 bg-white p-1.5 text-slate-700 hover:bg-slate-50"
                          >
                            <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            aria-label={`حذف سرور ${item.name}`}
                            onClick={() => handleDeleteIkev2Server(item.id)}
                            className="rounded border border-red-200 bg-white p-1.5 text-red-600 hover:bg-red-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
              <div className="border-b border-slate-100 pb-3">
                <h2 className="text-base font-semibold text-slate-900">خروجی پروفایل استاندارد IKEv2 EAP-MSCHAPv2</h2>
                <p className="text-xs text-slate-500">
                  مبتنی بر هسته اختصاصی strongSwan Go (RFC 7296 + ESP + Netstack)؛ بدون وابستگی به VpnManager سیستم و با پشتیبانی Aether to IKEv2.
                </p>
              </div>

              {!legacyOutput ? (
                <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50/70 px-6 py-10 text-center space-y-2">
                  <p className="text-sm font-medium text-slate-800">مشخصات سرور، Server Identity، نام کاربری و رمز عبور EAP را وارد کنید</p>
                  <p className="text-xs text-slate-500">
                    در اپلیکیشن اندروید RAM VPN می‌توانید چند سرور ذخیره کنید، Real Delay بگیرید و با سوییچ Aether to IKEv2 از تونل دوطبقه استفاده کنید.
                  </p>
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="rounded-lg border border-teal-200 bg-teal-50/60 px-3 py-2 text-xs font-medium text-teal-900">
                    بستر اجرا در اپ اندروید: <span className="font-semibold">{legacyOutput.androidApiTarget}</span>
                  </div>

                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-800">تنظیمات کلاینت IKEv2 EAP (ikev2-eap-profile.json)</span>
                      <div className="flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() =>
                            setShareModal({
                              title: `اشتراک‌گذاری سرور IKEv2 (${legacyInput.name || legacyInput.host})`,
                              subtitle: `${legacyInput.host}:${legacyInput.port}`,
                              value: buildIkev2ShareUri(legacyInput),
                            })
                          }
                          className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-teal-700"
                        >
                          <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>لینک و QR</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => copyText('legacy-cli', legacyOutput.clientConfig)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:underline"
                        >
                          {copiedKey === 'legacy-cli' ? 'کپی شد' : 'کپی JSON'}
                        </button>
                      </div>
                    </div>
                    <pre dir="ltr" className="max-h-64 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-3 text-xs text-slate-100 font-mono">
                      <code>{legacyOutput.clientConfig}</code>
                    </pre>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
      {pendingFreeRepo && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="free-v2ray-warning-title"
          data-testid="free-repo-warning-modal"
          className="ramer-backdrop-enter fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4"
        >
          <div className="ramer-modal-enter w-full max-w-lg rounded-xl border border-slate-200 bg-white p-5 shadow-xl space-y-4">
            <h3 id="free-v2ray-warning-title" className="text-sm font-bold text-slate-900">
              هشدار امنیتی مخزن رایگان ({pendingFreeRepo.title})
            </h3>
            <p className="whitespace-pre-line text-xs leading-relaxed text-slate-700">
              {FREE_V2RAY_WARNING_TEXT}
            </p>
            <div className="space-y-2.5 pt-2 border-t border-slate-100">
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setPendingFreeRepo(null)}
                  className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  نه
                </button>
                <button
                  type="button"
                  disabled={freeWarningCountdown > 0}
                  onClick={confirmPendingFreeRepo}
                  className={`rounded-lg px-4 py-2 text-xs font-semibold text-white transition-all ${
                    freeWarningCountdown > 0
                      ? 'bg-teal-700 opacity-40 cursor-not-allowed'
                      : 'bg-teal-700 opacity-100 hover:bg-teal-800 cursor-pointer'
                  }`}
                >
                  {freeWarningCountdown > 0 ? `موافقت (${freeWarningCountdown})` : 'موافقت'}
                </button>
              </div>
              <button
                type="button"
                data-testid="btn-free-high-security"
                onClick={() => setShowGermanHighSecurityModal(true)}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-xs font-bold text-white transition-colors hover:bg-indigo-700 cursor-pointer"
              >
                <Shield className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>فعال‌سازی امنیت بالا (WARP-in-WARP آلمان)</span>
              </button>
            </div>
          </div>
        </div>
      )}
      {pendingFreeRepo && showGermanHighSecurityModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="free-german-layer-title"
          data-testid="free-german-layer-modal"
          className="ramer-backdrop-enter fixed inset-0 z-[60] flex items-center justify-center bg-slate-950/65 p-4"
        >
          <div className="ramer-modal-enter w-full max-w-md rounded-xl border border-indigo-200 bg-white p-5 shadow-2xl space-y-4">
            <div className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-indigo-700 shrink-0" aria-hidden="true" />
              <h3 id="free-german-layer-title" className="text-sm font-bold text-indigo-950">
                لایه امنیت بالا (WARP-in-WARP آلمان)
              </h3>
            </div>
            <div className="space-y-2 text-xs leading-relaxed text-slate-700">
              <p>
                این گزینه یک لایه امنیتی اضافی با <strong>لوکیشن آلمان</strong> است که ترافیک شما را پس از عبور از سرور مخزن رایگان، مجدداً درون تونل رمزنگاری‌شده <strong>WARP-in-WARP</strong> می‌پیچد.
              </p>
              <ul className="list-disc pr-4 space-y-1 text-slate-600">
                <li>نه اپراتور اینترنت و نه مالک سرور رایگان دسترسی به محتوای ترافیک و مقصد واقعی شما نخواهند داشت.</li>
                <li>کل ترافیک از طریق زنجیره <span dir="ltr" className="font-mono">گوشی ← سرور مخزن رایگان ← WARP-in-WARP آلمان</span> عبور می‌کند.</li>
                <li>هر زمان بخواهید می‌توانید از داخل بخش «Free» این لایه را خاموش یا روشن کنید.</li>
              </ul>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100">
              <button
                type="button"
                data-testid="btn-cancel-german-layer"
                onClick={() => setShowGermanHighSecurityModal(false)}
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 cursor-pointer"
              >
                لغو
              </button>
              <button
                type="button"
                data-testid="btn-activate-german-layer"
                onClick={handleActivateHighSecurityFromWarning}
                className="rounded-lg bg-indigo-600 px-5 py-2 text-xs font-bold text-white hover:bg-indigo-700 transition-colors cursor-pointer"
              >
                فعال‌سازی
              </button>
            </div>
          </div>
        </div>
      )}
      <QrScannerModal
        open={Boolean(qrScannerTarget)}
        title={
          qrScannerTarget === 'subscription'
            ? 'اسکن QR لینک یا بسته اشتراک'
            : qrScannerTarget === 'ikev2'
              ? 'اسکن QR سرور IKEv2'
              : 'اسکن QR کانفیگ V2Ray / WireGuard / SOCKS'
        }
        onDecoded={(decoded) => {
          const target = qrScannerTarget;
          setQrScannerTarget(null);
          if (target === 'subscription') {
            if (/^https?:\/\//i.test(decoded.trim()) && !decoded.includes('\n')) {
              setSubUrlInput(decoded.trim());
              void fetchSubscriptionUrl(decoded.trim(), subTitleInput);
            } else {
              importSubscriptionPayloadText(decoded);
            }
          } else if (target === 'ikev2') {
            handleImportIkev2Text(decoded);
          } else if (target === 'manual') {
            setRawUri(decoded);
            handleSaveManualConfigText(decoded);
          }
        }}
        onClose={() => setQrScannerTarget(null)}
      />

      <QrShareModal
        open={Boolean(shareModal)}
        title={shareModal?.title || ''}
        subtitle={shareModal?.subtitle}
        value={shareModal?.value || ''}
        onClose={() => setShareModal(null)}
      />
    </section>
  );
}
