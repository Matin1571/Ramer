import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ClipboardPaste,
  Copy,
  FileUp,
  KeyRound,
  Link2,
  MoreVertical,
  Plus,
  QrCode,
  Search,
  Server,
  ShieldAlert,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch } from '../utils/apiClient';
import type {
  DnsEngineType,
  DnsRecordType,
  DnsResolverSearchResult,
  DnsTransportType,
  DnsTunnelProfile,
  ProxyModeSettings,
  SafetyGuardrails,
  SavedDnsTunnelProfile,
} from '../types/ramer';
import {
  buildBlackoutDnsBundle,
  buildDnsShareUri,
  computeMultiMillionPoolCapacity,
  createDefaultDnsServerProfile,
  customizeDnsSearchResults,
  dedupeByKey,
  DEFAULT_DOMESTIC_RESOLVERS,
  DEFAULT_PROXY_SETTINGS,
  DEFAULT_QPS_PER_RESOLVER,
  detectDnsEncryptedScheme,
  DNS_RECORD_TYPES,
  evaluateSafetyGuardrails,
  EXTENDED_OFFLINE_RESOLVERS,
  MAX_QPS_PER_RESOLVER,
  parseDnsConfigUriAsync,
  parseResolverImportText,
  removeSearchResolverByAddr,
  sampleResolversFromPool,
  updateSearchResolverProbeResult,
} from '../utils/protocolEngine';
import { QrShareModal } from './QrShareModal';
import { QrScannerModal } from './QrScannerModal';
import { ConfigMoreMenu } from './ConfigMoreMenu';

interface BlackoutSafetyProps {
  guardrails: SafetyGuardrails;
  onChangeGuardrails: (next: SafetyGuardrails) => void;
  proxySettings?: ProxyModeSettings;
}

const DNS_SERVERS_STORAGE_KEY = 'ramer_dns_servers_v1';
const DNS_ACTIVE_ID_STORAGE_KEY = 'ramer_dns_active_id_v1';

const DNS_ENGINE_OPTIONS: Array<{
  id: 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh';
  label: string;
  subtitle: string;
}> = [
  { id: 'soar', label: 'Soar (Unbar · پیشنهادی)', subtitle: 'هسته ضدقطعی Unbar با پشتیبانی QUIC/KCP و کشف هوشمند ریزالور' },
  { id: 'vaydns', label: 'VayDNS (پروتکل SlipNet)', subtitle: 'مبتنی بر SlipNet با بسته‌بندی پایدار KCP/Noise و همه رکوردهای DNS' },
  { id: 'dnstt', label: 'DNSTT کلاسیک / Slipstream', subtitle: 'سازگار با تمامی سرورهای dnstt و کلید عمومی Noise ۶۴ کاراکتری' },
  { id: 'saye', label: 'Noiz / SayeDNS', subtitle: 'مبهم‌سازی چندمقیاسه کوئری‌ها برای عبور از فایروال سخت‌گیر DNS' },
  { id: 'doh', label: 'DoH مستقیم (DNS-over-HTTPS)', subtitle: 'عبور مستقیم از بستر HTTPS در صورت باز بودن دسترسی به سرور DoH' },
];

const SCAN_DEPTH_PRESETS: Array<{ id: string; label: string; count: number }> = [
  { id: '500', label: '۵۰۰', count: 500 },
  { id: '10k', label: '۱۰٬۰۰۰', count: 10000 },
  { id: '100k', label: '۱۰۰٬۰۰۰', count: 100000 },
  { id: '1m', label: '۱٬۰۰۰٬۰۰۰', count: 1000000 },
  { id: 'all', label: 'کل استخر', count: -1 },
  { id: 'custom', label: 'دلخواه', count: 0 },
];

const SAMPLE_UNBAR_URI =
  'unbar://?zone=t.ramer-dns.org&key=9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d&resolver=178.22.122.100,185.51.200.2&engine=soar&rr=TXT#Unbar-IR';

const SAMPLE_SLIPNET_URI =
  'slipnet://' +
  btoa('1|vaydns|SlipNet-IR|s.ramer-dns.org|178.22.122.100,185.51.200.2|9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d') +
  '#SlipNet-IR';

function baseEngineOf(engine: DnsEngineType): 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh' {
  if (engine.startsWith('vaydns')) return 'vaydns';
  if (engine.startsWith('dnstt')) return 'dnstt';
  if (engine === 'saye' || engine.startsWith('sayedns') || engine.startsWith('noizdns')) return 'saye';
  if (engine === 'doh') return 'doh';
  return 'soar';
}

function combineEngineWithSsh(
  base: 'soar' | 'vaydns' | 'dnstt' | 'saye' | 'doh',
  sshEnabled: boolean
): DnsEngineType {
  if (!sshEnabled) return base;
  if (base === 'vaydns') return 'vaydns_ssh';
  if (base === 'dnstt') return 'dnstt_ssh';
  if (base === 'saye') return 'sayedns_ssh';
  if (base === 'soar') return 'soar_ssh';
  return base;
}

function loadInitialServers(): SavedDnsTunnelProfile[] {
  try {
    const raw = localStorage.getItem(DNS_SERVERS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed.map((item) => createDefaultDnsServerProfile(item as Partial<DnsTunnelProfile>));
      }
    }
  } catch {
    // Ignore storage errors
  }
  return [
    createDefaultDnsServerProfile({
      id: 'dns_default_unbar',
      name: 'سرور پیش‌فرض Unbar IR',
      engine: 'soar',
      domain: 't.ramer-dns.org',
      resolvers: DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
      activeResolvers: DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4),
    }),
  ];
}

function loadInitialSelectedServerId(servers: SavedDnsTunnelProfile[]): string | null {
  try {
    const saved = localStorage.getItem(DNS_ACTIVE_ID_STORAGE_KEY);
    if (saved === '') return null;
    if (saved && servers.some((s) => s.id === saved)) return saved;
  } catch {
    // Ignore storage errors
  }
  return servers[0]?.id ?? null;
}

export function BlackoutSafety({
  guardrails,
  onChangeGuardrails,
  proxySettings = DEFAULT_PROXY_SETTINGS,
}: BlackoutSafetyProps) {
  const dnsFileInputRef = useRef<HTMLInputElement | null>(null);
  const searchFileInputRef = useRef<HTMLInputElement | null>(null);
  const scanAbortRef = useRef<AbortController | null>(null);

  const [dnsServers, setDnsServers] = useState<SavedDnsTunnelProfile[]>(() => loadInitialServers());
  const [selectedServerId, setSelectedServerId] = useState<string | null>(() =>
    loadInitialSelectedServerId(loadInitialServers())
  );
  const [editingServerId, setEditingServerId] = useState<string | null>(null);
  const [draftServer, setDraftServer] = useState<SavedDnsTunnelProfile | null>(null);

  // Quick URI import state
  const [uriInput, setUriInput] = useState<string>('');
  const [uriError, setUriError] = useState<string | null>(null);
  const [uriStatus, setUriStatus] = useState<string | null>(null);
  const [showQrScanner, setShowQrScanner] = useState<boolean>(false);
  const [shareDnsModal, setShareDnsModal] = useState<{ title: string; value: string } | null>(null);

  // Encrypted SlipNet link prompt state
  const [pendingEncryptedRaw, setPendingEncryptedRaw] = useState<string | null>(null);
  const [pendingSecretKind, setPendingSecretKind] = useState<'hex' | 'password' | null>(null);
  const [encryptedSecretInput, setEncryptedSecretInput] = useState<string>('');
  const [isDecrypting, setIsDecrypting] = useState<boolean>(false);

  // Modal resolver management & advanced wire toggle (strictly no search inside ⋮)
  const [newResolverInput, setNewResolverInput] = useState<string>('');
  const [modalError, setModalError] = useState<string | null>(null);
  const [modalNotice, setModalNotice] = useState<string | null>(null);
  const [showAdvancedWire, setShowAdvancedWire] = useState<boolean>(false);
  const [resolverPings, setResolverPings] = useState<
    Record<string, { loading?: boolean; label: string; delayMs?: number; ok?: boolean }>
  >({});

  // Global multipaths / TURN relay + active server ping
  const [maxConcurrentPaths, setMaxConcurrentPaths] = useState<number>(4);
  const [fallbackTurnRelay, setFallbackTurnRelay] = useState<string>('turn:relay.ramer-net.org:3478');
  const [configPingState, setConfigPingState] = useState<{
    loading: boolean;
    ok?: boolean;
    label: string;
    detail?: string;
  } | null>(null);
  const [copiedBundle, setCopiedBundle] = useState<boolean>(false);

  // Dedicated Bottom Resolver Search State ("جست و جو ریزالور")
  const [scanPreset, setScanPreset] = useState<string>('500');
  const [customScanCount, setCustomScanCount] = useState<number>(2500);
  const [scanSource, setScanSource] = useState<'all' | 'slipnet' | 'ir' | 'custom'>('all');
  const [scanWorkers, setScanWorkers] = useState<number>(6);
  const [customSearchPool, setCustomSearchPool] = useState<string[]>([]);
  const [searchNotice, setSearchNotice] = useState<string | null>(null);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [scanProgress, setScanProgress] = useState<{
    scanning: boolean;
    tested: number;
    target: number;
    healthy: number;
    verified: number;
    speedPerSec: number;
  }>({
    scanning: false,
    tested: 0,
    target: 0,
    healthy: 0,
    verified: 0,
    speedPerSec: 0,
  });
  const [searchResults, setSearchResults] = useState<DnsResolverSearchResult[]>([]);
  const [checkedSearchIps, setCheckedSearchIps] = useState<string[]>([]);
  const [copiedSearchIp, setCopiedSearchIp] = useState<string | null>(null);
  const [copiedAllSearch, setCopiedAllSearch] = useState<boolean>(false);
  const [testingSearchIp, setTestingSearchIp] = useState<string | null>(null);
  const [testingAllOnServer, setTestingAllOnServer] = useState<boolean>(false);
  const [showAllSearchResults, setShowAllSearchResults] = useState<boolean>(false);

  useEffect(() => {
    try {
      localStorage.setItem(DNS_SERVERS_STORAGE_KEY, JSON.stringify(dnsServers));
    } catch {
      // Ignore quota errors
    }
  }, [dnsServers]);

  useEffect(() => {
    try {
      localStorage.setItem(DNS_ACTIVE_ID_STORAGE_KEY, selectedServerId ?? '');
    } catch {
      // Ignore quota errors
    }
  }, [selectedServerId]);

  const selectedServer = useMemo(
    () => (selectedServerId ? dnsServers.find((s) => s.id === selectedServerId) ?? null : null),
    [dnsServers, selectedServerId]
  );

  const effectiveBundleProfile = useMemo(() => {
    return (
      selectedServer ||
      dnsServers[0] ||
      createDefaultDnsServerProfile({ id: 'dns_preview', name: 'پیش‌نمایش DNS' })
    );
  }, [selectedServer, dnsServers]);

  const effectiveActiveResolversForProfile = (prof: DnsTunnelProfile): string[] => {
    const maxSel = Math.min(12, Math.max(1, prof.maxSelectedResolvers ?? 4));
    const list = (prof.activeResolvers ?? []).filter((r) => prof.resolvers.includes(r)).slice(0, maxSel);
    return list.length > 0 ? list : prof.resolvers.slice(0, maxSel);
  };

  const bundleActiveResolvers = useMemo(
    () => effectiveActiveResolversForProfile(effectiveBundleProfile),
    [effectiveBundleProfile]
  );

  const effectiveQps = effectiveBundleProfile.qpsPerResolver ?? DEFAULT_QPS_PER_RESOLVER;
  const audit = useMemo(
    () => evaluateSafetyGuardrails(guardrails, effectiveQps, bundleActiveResolvers.length),
    [guardrails, effectiveQps, bundleActiveResolvers.length]
  );

  const dnsBundleJson = useMemo(
    () =>
      JSON.stringify(
        buildBlackoutDnsBundle(
          {
            engine: effectiveBundleProfile.engine,
            tunnelDomain: effectiveBundleProfile.domain,
            pubKey: effectiveBundleProfile.pubKey,
            dohUrl: effectiveBundleProfile.dohUrl,
            transport: effectiveBundleProfile.transport,
            recordType: effectiveBundleProfile.recordType,
            tcpMode: effectiveBundleProfile.tcpMode,
            useBundledIr: effectiveBundleProfile.discoveryEnabled,
            discoveryCountry: effectiveBundleProfile.discoveryCountry || 'IR',
            discoveryList: effectiveBundleProfile.discoveryList || 'soar',
            resolverMode: effectiveBundleProfile.resolverMode || 'roundrobin',
            dnsPayloadSize: effectiveBundleProfile.dnsPayloadSize,
            maxQnameLen: effectiveBundleProfile.maxQnameLen,
            maxNumLabels: effectiveBundleProfile.maxNumLabels,
            clientIdSize: effectiveBundleProfile.clientIdSize,
            rps: effectiveBundleProfile.rps,
            idleTimeout: effectiveBundleProfile.idleTimeout,
            keepalive: effectiveBundleProfile.keepalive,
            udpTimeout: effectiveBundleProfile.udpTimeout,
            maxAnswer: effectiveBundleProfile.maxAnswer,
            safeQname: effectiveBundleProfile.safeQname,
            sshEnabled: effectiveBundleProfile.sshEnabled,
            sshHost: effectiveBundleProfile.sshHost,
            sshPort: effectiveBundleProfile.sshPort,
            sshUser: effectiveBundleProfile.sshUser,
            sshPass: effectiveBundleProfile.sshPass,
            sshAuthType: effectiveBundleProfile.sshAuthType,
            sshPrivKey: effectiveBundleProfile.sshPrivKey,
            sshPassphrase: effectiveBundleProfile.sshPassphrase,
            resolvers: bundleActiveResolvers,
            qpsPerResolver: effectiveQps,
            maxConcurrentPaths,
            fallbackTurnRelay,
            guardrails,
          },
          proxySettings
        ),
        null,
        2
      ),
    [
      effectiveBundleProfile,
      bundleActiveResolvers,
      effectiveQps,
      maxConcurrentPaths,
      fallbackTurnRelay,
      guardrails,
      proxySettings,
    ]
  );

  const totalPoolCapacity = useMemo(
    () =>
      scanSource === 'custom'
        ? customSearchPool.length
        : scanSource === 'slipnet'
          ? 60000
          : computeMultiMillionPoolCapacity(scanSource === 'ir'),
    [scanSource, customSearchPool.length]
  );

  // Close settings modal on Escape
  useEffect(() => {
    if (!editingServerId) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setEditingServerId(null);
        setDraftServer(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [editingServerId]);

  const applyImportedUri = async (rawText: string, secret?: string) => {
    setUriError(null);
    setUriStatus(null);
    const encKind = detectDnsEncryptedScheme(rawText);
    if (encKind && !secret) {
      setPendingEncryptedRaw(rawText);
      setPendingSecretKind(encKind);
      setEncryptedSecretInput('');
      return;
    }

    setIsDecrypting(Boolean(encKind));
    try {
      const res = await parseDnsConfigUriAsync(rawText, secret);
      if (!res.ok) {
        if ('needsSecret' in res && res.needsSecret && !pendingEncryptedRaw) {
          setPendingEncryptedRaw(rawText);
          setPendingSecretKind(res.needsSecret);
        }
        setUriError(res.error);
        return;
      }
      setPendingEncryptedRaw(null);
      setPendingSecretKind(null);
      setEncryptedSecretInput('');

      const newProfile = createDefaultDnsServerProfile({
        ...res.profile,
        id: `dns_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      });
      setDnsServers((prev) => [newProfile, ...prev]);
      setSelectedServerId(newProfile.id);
      setUriInput('');
      setUriStatus(
        `سرور «${newProfile.name}» با هسته ${newProfile.engine.toUpperCase()} (${newProfile.resolvers.length} ریزالور) اضافه و انتخاب شد.`
      );
    } finally {
      setIsDecrypting(false);
    }
  };

  const handleCreateBlankServer = () => {
    setUriError(null);
    setUriStatus(null);
    const newProfile = createDefaultDnsServerProfile({
      id: `dns_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      name: `سرور DNS ${dnsServers.length + 1}`,
    });
    setDnsServers((prev) => [newProfile, ...prev]);
    setSelectedServerId(newProfile.id);
    openServerSettingsModal(newProfile);
  };

  const handlePasteUri = async () => {
    setUriError(null);
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (!text) {
        setUriError('کلیپ‌بورد خالی است.');
        return;
      }
      setUriInput(text);
      void applyImportedUri(text);
    } catch {
      setUriError('دسترسی خودکار کلیپ‌بورد محدود است؛ لینک را داخل کادر بچسبانید.');
    }
  };

  const handleImportDnsFile = async (file?: File | null) => {
    if (!file) return;
    setUriError(null);
    try {
      const text = (await file.text()).trim();
      if (!text) {
        setUriError('فایل انتخاب‌شده خالی است.');
        return;
      }
      setUriInput(text);
      void applyImportedUri(text);
    } catch {
      setUriError('خواندن فایل پروفایل DNS ناموفق بود.');
    }
  };

  const handleOpenShareServer = (srv: DnsTunnelProfile) => {
    const shareUri = buildDnsShareUri({
      ...srv,
      resolvers: srv.resolvers,
    });
    setShareDnsModal({
      title: `اشتراک‌گذاری سرور DNS (${srv.name || srv.domain})`,
      value: shareUri,
    });
  };

  const openServerSettingsModal = (srv: SavedDnsTunnelProfile) => {
    setModalError(null);
    setModalNotice(null);
    setNewResolverInput('');
    setDraftServer(createDefaultDnsServerProfile({ ...srv }));
    setEditingServerId(srv.id);
  };

  const handleSaveServerModal = () => {
    if (!draftServer) return;
    const cleanDomain = (draftServer.domain || '').trim();
    if (!cleanDomain && baseEngineOf(draftServer.engine) !== 'doh') {
      setModalError('دامنه سرور Authoritative نباید خالی باشد.');
      return;
    }
    const maxSel = Math.min(12, Math.max(1, draftServer.maxSelectedResolvers ?? 4));
    const resolversList = draftServer.resolvers.length > 0 ? draftServer.resolvers : DEFAULT_DOMESTIC_RESOLVERS.slice(0, 4);
    const activeList = (draftServer.activeResolvers ?? []).filter((r) => resolversList.includes(r)).slice(0, maxSel);
    const normalized: SavedDnsTunnelProfile = {
      ...draftServer,
      name: draftServer.name.trim() || cleanDomain || 'سرور DNS',
      domain: cleanDomain || 't.ramer-dns.org',
      resolvers: resolversList,
      activeResolvers: activeList.length > 0 ? activeList : resolversList.slice(0, 1),
      maxSelectedResolvers: maxSel,
    };
    setDnsServers((prev) => prev.map((item) => (item.id === normalized.id ? normalized : item)));
    setEditingServerId(null);
    setDraftServer(null);
  };

  const handleDeleteServerInModal = (id: string) => {
    setDnsServers((prev) => {
      const remaining = prev.filter((item) => item.id !== id);
      if (selectedServerId === id) {
        setSelectedServerId(remaining[0]?.id ?? null);
      }
      return remaining;
    });
    setEditingServerId(null);
    setDraftServer(null);
  };

  const probeSingleResolver = async (
    ip: string,
    targetDomain: string,
    rrType: DnsRecordType,
    transportMode: DnsTransportType,
    dohEndpoint: string,
    signal?: AbortSignal
  ): Promise<{ ok: boolean; delayMs?: number; label: string }> => {
    try {
      const res = await apiFetch('/api/dns/ping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal,
        body: JSON.stringify({
          resolver: ip,
          domain: targetDomain || 'google.com',
          recordType: rrType || 'TXT',
          transport: transportMode,
          dohUrl: dohEndpoint,
        }),
      });
      const data = (await res.json()) as { ok?: boolean; delayMs?: number; error?: string };
      if (data.ok && typeof data.delayMs === 'number' && data.delayMs > 0) {
        return { ok: true, delayMs: data.delayMs, label: `${data.delayMs} ms` };
      }
      return { ok: false, label: data.error || 'خطا' };
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return { ok: false, label: 'متوقف شد' };
      }
      return { ok: false, label: 'ناموفق' };
    }
  };

  // Modal resolver handlers (strictly scoped to draftServer)
  const handleAddModalResolver = () => {
    if (!draftServer) return;
    const clean = newResolverInput.trim();
    const ipv4OrCidrRegex = /^(\d{1,3}\.){3}\d{1,3}(?::\d{1,5}|\/\d{1,2})?$/;
    if (!clean || !ipv4OrCidrRegex.test(clean)) {
      setModalError('لطفاً یک IPv4 یا رنج CIDR معتبر وارد کنید.');
      return;
    }
    if (draftServer.resolvers.includes(clean)) {
      setModalError('این ریزالور قبلاً روی این سرور ثبت شده است.');
      return;
    }
    setModalError(null);
    const maxSel = draftServer.maxSelectedResolvers ?? 4;
    const curActive = draftServer.activeResolvers ?? [];
    setDraftServer({
      ...draftServer,
      resolvers: [clean, ...draftServer.resolvers],
      activeResolvers: curActive.length < maxSel ? [...curActive, clean] : curActive,
    });
    setNewResolverInput('');
  };

  const handleToggleModalResolver = (ip: string) => {
    if (!draftServer) return;
    setModalError(null);
    const maxSel = draftServer.maxSelectedResolvers ?? 4;
    const cur = (draftServer.activeResolvers ?? []).filter((r) => draftServer.resolvers.includes(r)).slice(0, maxSel);
    if (cur.includes(ip)) {
      if (cur.length <= 1) {
        setModalError('حداقل ۱ ریزالور باید روی این سرور فعال بماند.');
        return;
      }
      setDraftServer({ ...draftServer, activeResolvers: cur.filter((r) => r !== ip) });
      return;
    }
    if (cur.length >= maxSel) {
      setModalError(`سقف انتخاب همزمان روی ${maxSel} ریزالور است (با + قابل افزایش تا ۱۲).`);
      return;
    }
    setDraftServer({ ...draftServer, activeResolvers: [...cur, ip] });
  };

  const handleRemoveModalResolver = (ip: string) => {
    if (!draftServer || draftServer.resolvers.length <= 1) return;
    const remaining = draftServer.resolvers.filter((r) => r !== ip);
    const remainingActive = (draftServer.activeResolvers ?? []).filter((r) => r !== ip);
    setDraftServer({
      ...draftServer,
      resolvers: remaining,
      activeResolvers: remainingActive.length > 0 ? remainingActive : remaining.slice(0, 1),
    });
  };

  const handleAdjustModalMaxResolvers = (delta: number) => {
    if (!draftServer) return;
    setModalError(null);
    const nextMax = Math.min(12, Math.max(1, (draftServer.maxSelectedResolvers ?? 4) + delta));
    const curActive = (draftServer.activeResolvers ?? []).filter((r) => draftServer.resolvers.includes(r)).slice(0, nextMax);
    while (curActive.length < nextMax) {
      const cand = draftServer.resolvers.find((r) => !curActive.includes(r));
      if (!cand) break;
      curActive.push(cand);
    }
    setDraftServer({
      ...draftServer,
      maxSelectedResolvers: nextMax,
      activeResolvers: curActive,
    });
  };

  const handlePingModalResolver = async (ip: string) => {
    if (!draftServer) return;
    setResolverPings((prev) => ({ ...prev, [ip]: { loading: true, label: 'در حال پینگ...' } }));
    const result = await probeSingleResolver(
      ip,
      draftServer.domain,
      draftServer.recordType,
      baseEngineOf(draftServer.engine) === 'doh' ? 'doh' : draftServer.transport,
      draftServer.dohUrl
    );
    setResolverPings((prev) => ({ ...prev, [ip]: result }));
  };

  const handlePingActiveServer = async () => {
    if (!selectedServer) return;
    const targetResolver =
      baseEngineOf(selectedServer.engine) === 'doh' || selectedServer.transport === 'doh'
        ? selectedServer.dohUrl
        : effectiveActiveResolversForProfile(selectedServer)[0] || DEFAULT_DOMESTIC_RESOLVERS[0];
    setConfigPingState({ loading: true, label: `در حال تست پینگ سرور «${selectedServer.name}»...` });
    try {
      const res = await apiFetch('/api/dns/ping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          resolver: targetResolver,
          domain: selectedServer.domain || 'google.com',
          recordType: selectedServer.recordType || 'TXT',
          transport: baseEngineOf(selectedServer.engine) === 'doh' ? 'doh' : selectedServer.transport,
          dohUrl: selectedServer.dohUrl,
        }),
      });
      const data = (await res.json()) as { ok?: boolean; delayMs?: number; rcode?: number; error?: string };
      if (data.ok && typeof data.delayMs === 'number' && data.delayMs > 0) {
        setConfigPingState({
          loading: false,
          ok: true,
          label: 'متصل',
          detail: `${data.delayMs} ms · RCODE=${data.rcode ?? 0} · ${selectedServer.recordType || 'TXT'}`,
        });
      } else {
        setConfigPingState({
          loading: false,
          ok: false,
          label: `پاسخ دریافت نشد: ${data.error || 'تایم‌اوت'}`,
        });
      }
    } catch {
      setConfigPingState({ loading: false, ok: false, label: 'خطا در ارتباط با سرور تست پینگ' });
    }
  };

  // Bottom dedicated Resolver Search Handlers
  const resolveRequestedSampleCount = (): number => {
    const presetObj = SCAN_DEPTH_PRESETS.find((p) => p.id === scanPreset);
    const rawLimit =
      scanPreset === 'custom'
        ? Math.max(10, customScanCount)
        : presetObj?.count === -1
          ? totalPoolCapacity
          : presetObj?.count || 500;
    // In browser demo/workbench mode, cap real HTTP roundtrip pings to a snappy slice while preserving pool telemetry
    return Math.min(rawLimit, scanSource === 'custom' ? Math.max(customSearchPool.length, 48) : 64);
  };

  const handleImportSearchFile = async (file?: File | null) => {
    if (!file) return;
    setSearchError(null);
    setSearchNotice(null);
    try {
      const raw = (await file.text()).trim();
      const parsed = parseResolverImportText(raw, 2000);
      if (parsed.length === 0) {
        setSearchError('هیچ IPv4 یا رنج CIDR معتبری در فایل انتخاب‌شده پیدا نشد.');
        return;
      }
      setCustomSearchPool(parsed);
      setScanSource('custom');
      setSearchNotice(`✓ ${parsed.length} ریزالور از فایل برای اسکن بارگذاری شد.`);
    } catch {
      setSearchError('خواندن فایل ریزالورها با خطا مواجه شد.');
    }
  };

  const handleStartBottomScan = async () => {
    if (scanProgress.scanning) return;
    setSearchError(null);
    setSearchNotice(null);

    if (scanSource === 'custom' && customSearchPool.length === 0) {
      setSearchError('برای حالت «لیست فایل/دستی» ابتدا فایل ریزالورها را وارد کنید.');
      return;
    }

    const sampleCount = resolveRequestedSampleCount();
    const candidates = sampleResolversFromPool({
      count: sampleCount,
      source: scanSource,
      customResolvers: customSearchPool,
      seedOffset: Date.now() % 100000,
    });

    if (candidates.length === 0) {
      setSearchError('ریزالوری برای اسکن یافت نشد.');
      return;
    }

    const controller = new AbortController();
    scanAbortRef.current = controller;
    setSearchResults([]);
    setCheckedSearchIps([]);
    const startMs = performance.now();
    setScanProgress({
      scanning: true,
      tested: 0,
      target: candidates.length,
      healthy: 0,
      verified: 0,
      speedPerSec: 0,
    });

    let nextIdx = 0;
    let testedCount = 0;
    let healthyCount = 0;
    const found: DnsResolverSearchResult[] = [];
    const targetProf = selectedServer || effectiveBundleProfile;
    const workerCount = Math.min(scanWorkers, candidates.length);

    const workers = Array.from({ length: workerCount }, async () => {
      while (!controller.signal.aborted) {
        const idx = nextIdx++;
        if (idx >= candidates.length) break;
        const ip = candidates[idx];
        const res = await probeSingleResolver(
          ip,
          targetProf.domain || 'google.com',
          targetProf.recordType || 'TXT',
          baseEngineOf(targetProf.engine) === 'doh' ? 'doh' : targetProf.transport || 'udp',
          targetProf.dohUrl,
          controller.signal
        );
        if (controller.signal.aborted) break;
        testedCount++;
        if (res.ok && res.delayMs) {
          healthyCount++;
          found.push({
            addr: ip,
            rttMs: res.delayMs,
            transport: targetProf.transport === 'doh' ? 'doh' : 'udp',
            verified: false,
            responding: true,
          });
          found.sort((a, b) => a.rttMs - b.rttMs);
          setSearchResults([...found]);
        }
        const elapsedSec = Math.max(0.25, (performance.now() - startMs) / 1000);
        setScanProgress({
          scanning: true,
          tested: testedCount,
          target: candidates.length,
          healthy: healthyCount,
          verified: 0,
          speedPerSec: Math.round(testedCount / elapsedSec),
        });
      }
    });

    await Promise.all(workers);
    const wasAborted = controller.signal.aborted;
    scanAbortRef.current = null;
    const elapsedSec = Math.max(0.25, (performance.now() - startMs) / 1000);
    setScanProgress({
      scanning: false,
      tested: testedCount,
      target: candidates.length,
      healthy: healthyCount,
      verified: 0,
      speedPerSec: Math.round(testedCount / elapsedSec),
    });

    if (wasAborted) {
      setSearchNotice(`اسکن متوقف شد (${testedCount} مورد تست و ${healthyCount} ریزالور سالم پیدا شد).`);
    } else if (healthyCount === 0) {
      setSearchNotice(`از ${testedCount} ریزالور تست‌شده، مورد پاسخگویی در محیط مرورگر یافت نشد.`);
    } else {
      setSearchNotice(`✓ از ${testedCount} ریزالور اسکن‌شده، ${healthyCount} ریزالور سالم پیدا و مرتب شد.`);
    }
  };

  const handleStopBottomScan = () => {
    scanAbortRef.current?.abort();
  };

  const handleToggleCheckedSearchIp = (ip: string) => {
    setCheckedSearchIps((prev) => (prev.includes(ip) ? prev.filter((item) => item !== ip) : [...prev, ip]));
  };

  const addIpsToSelectedServer = (ipsToAdd: string[]) => {
    if (!selectedServer || ipsToAdd.length === 0) return;
    let addedCount = 0;
    setDnsServers((prev) =>
      prev.map((srv) => {
        if (srv.id !== selectedServer.id) return srv;
        const maxSel = Math.min(12, Math.max(1, srv.maxSelectedResolvers ?? 4));
        const nextResolvers = [...srv.resolvers];
        const nextActive = [...(srv.activeResolvers ?? [])];
        for (const rawIp of ipsToAdd) {
          const clean = rawIp.trim();
          if (!clean) continue;
          if (!nextResolvers.includes(clean)) {
            nextResolvers.unshift(clean);
            addedCount++;
          }
          if (nextActive.length < maxSel && !nextActive.includes(clean)) {
            nextActive.push(clean);
          }
        }
        return {
          ...srv,
          resolvers: nextResolvers.slice(0, 512),
          activeResolvers: nextActive,
        };
      })
    );
    setCheckedSearchIps([]);
    setSearchNotice(
      `✓ ${ipsToAdd.length} ریزالور روی سرور «${selectedServer.name}» ثبت شد (${addedCount} مورد جدید).`
    );
  };

  const handleCopySingleSearchIp = async (ip: string) => {
    await navigator.clipboard.writeText(ip);
    setCopiedSearchIp(ip);
    setTimeout(() => setCopiedSearchIp((cur) => (cur === ip ? null : cur)), 1500);
  };

  const handleCopyAllHealthySearch = async () => {
    if (searchResults.length === 0) return;
    await navigator.clipboard.writeText(searchResults.map((r) => r.addr).join('\n'));
    setCopiedAllSearch(true);
    setTimeout(() => setCopiedAllSearch(false), 1800);
  };

  const handleTestSingleSearchOnServer = async (ip: string) => {
    const targetProf = selectedServer || effectiveBundleProfile;
    setTestingSearchIp(ip);
    setSearchNotice(`در حال تست ریزالور ${ip} روی سرور «${targetProf.name}» (${targetProf.domain || 'google.com'})...`);
    try {
      const result = await probeSingleResolver(
        ip,
        targetProf.domain || 'google.com',
        targetProf.recordType || 'TXT',
        baseEngineOf(targetProf.engine) === 'doh' ? 'doh' : targetProf.transport || 'udp',
        targetProf.dohUrl
      );
      setSearchResults((prev) =>
        updateSearchResolverProbeResult(prev, ip, {
          ok: result.ok,
          rttMs: result.delayMs,
          verified: result.ok,
        })
      );
      if (result.ok) {
        setSearchNotice(`✓ ریزالور ${ip} روی سرور «${targetProf.name}» تأیید شد (${result.delayMs} ms).`);
      } else {
        setSearchNotice(`✕ ریزالور ${ip} روی سرور «${targetProf.name}» پاسخ نداد (${result.label}).`);
      }
    } finally {
      setTestingSearchIp((cur) => (cur === ip ? null : cur));
    }
  };

  const handleTestAllSearchOnServer = async () => {
    if (searchResults.length === 0 || testingAllOnServer) return;
    const targetProf = selectedServer || effectiveBundleProfile;
    const slice = searchResults.slice(0, 24);
    setTestingAllOnServer(true);
    setSearchNotice(`در حال تست ${slice.length} ریزالور یافت‌شده روی سرور «${targetProf.name}»...`);
    let okCount = 0;
    let idx = 0;
    try {
      const workers = Array.from({ length: Math.min(4, slice.length) }, async () => {
        while (idx < slice.length) {
          const item = slice[idx++];
          const res = await probeSingleResolver(
            item.addr,
            targetProf.domain || 'google.com',
            targetProf.recordType || 'TXT',
            baseEngineOf(targetProf.engine) === 'doh' ? 'doh' : targetProf.transport || 'udp',
            targetProf.dohUrl
          );
          if (res.ok) okCount++;
          setSearchResults((prev) =>
            updateSearchResolverProbeResult(prev, item.addr, {
              ok: res.ok,
              rttMs: res.delayMs,
              verified: res.ok,
            })
          );
        }
      });
      await Promise.all(workers);
      setSearchNotice(`✓ تست روی سرور «${targetProf.name}» تمام شد: ${okCount} از ${slice.length} ریزالور تأیید شدند.`);
    } finally {
      setTestingAllOnServer(false);
    }
  };

  const handleRemoveSingleSearchResult = (ip: string) => {
    setSearchResults((prev) => removeSearchResolverByAddr(prev, ip));
    setCheckedSearchIps((prev) => prev.filter((item) => item !== ip));
    setSearchNotice(`ریزالور ${ip} از لیست نتایج حذف شد.`);
  };

  const handleCreateServerWithSearchIp = (ip: string) => {
    const clean = ip.trim();
    if (!clean) return;
    const created = createDefaultDnsServerProfile({
      id: `dns_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      name: `سرور با ${clean}`,
      resolvers: [clean],
      activeResolvers: [clean],
      maxSelectedResolvers: 4,
    });
    setDnsServers((prev) => [created, ...prev]);
    setSelectedServerId(created.id);
    setSearchNotice(`✓ سرور جدید «${created.name}» با ریزالور ${clean} ساخته و انتخاب شد.`);
  };

  const buildSearchMenuItems = () => [
    {
      id: 'search-test-on-server',
      label: testingAllOnServer ? 'در حال تست روی سرور...' : `تست همه نتایج روی سرور (${effectiveBundleProfile.name})`,
      disabled: searchResults.length === 0 || testingAllOnServer,
      onSelect: () => void handleTestAllSearchOnServer(),
    },
    {
      id: 'search-sort-rtt',
      label: 'مرتب‌سازی بر اساس کمترین پینگ',
      disabled: searchResults.length < 2,
      onSelect: () => {
        setSearchResults((prev) => customizeDnsSearchResults(prev, 'sort-rtt'));
        setSearchNotice('✓ نتایج جست و جو بر اساس کمترین پینگ مرتب شدند.');
      },
    },
    {
      id: 'search-sort-verified',
      label: 'تأییدشده‌ها اول + کمترین پینگ',
      disabled: searchResults.length < 2,
      onSelect: () => {
        setSearchResults((prev) => customizeDnsSearchResults(prev, 'sort-verified-rtt'));
        setSearchNotice('✓ ریزالورهای تأییدشده با کمترین پینگ در صدر قرار گرفتند.');
      },
    },
    {
      id: 'search-keep-verified',
      label: 'فقط تأییدشده‌های سرور بمانند',
      disabled: searchResults.length === 0,
      onSelect: () => {
        const before = searchResults.length;
        const next = customizeDnsSearchResults(searchResults, 'remove-unverified');
        setSearchResults(next);
        setCheckedSearchIps((cur) => cur.filter((ip) => next.some((r) => r.addr === ip)));
        setSearchNotice(`✓ ${before - next.length} ریزالور تأییدنشده حذف شد (${next.length} مورد باقی ماند).`);
      },
    },
    {
      id: 'search-remove-fast250',
      label: 'حذف ریزالورهای کند (>250ms)',
      danger: true,
      disabled: searchResults.length === 0,
      onSelect: () => {
        const before = searchResults.length;
        const next = customizeDnsSearchResults(searchResults, 'remove-fast250');
        setSearchResults(next);
        setCheckedSearchIps((cur) => cur.filter((ip) => next.some((r) => r.addr === ip)));
        setSearchNotice(`✓ ${before - next.length} ریزالور بالای ۲۵۰ میلی‌ثانیه حذف شد.`);
      },
    },
    {
      id: 'search-remove-slow',
      label: 'حذف ریزالورهای کند (>500ms) و ناموفق',
      danger: true,
      disabled: searchResults.length === 0,
      onSelect: () => {
        const before = searchResults.length;
        const next = customizeDnsSearchResults(searchResults, 'remove-slow');
        setSearchResults(next);
        setCheckedSearchIps((cur) => cur.filter((ip) => next.some((r) => r.addr === ip)));
        setSearchNotice(`✓ ${before - next.length} ریزالور کند یا ناموفق حذف شد.`);
      },
    },
    {
      id: 'search-dedupe',
      label: 'حذف آی‌پی‌های تکراری',
      disabled: searchResults.length < 2,
      onSelect: () => {
        const before = searchResults.length;
        const next = customizeDnsSearchResults(searchResults, 'dedupe');
        setSearchResults(next);
        setSearchNotice(`✓ ${before - next.length} آی‌پی تکراری حذف شد.`);
      },
    },
    {
      id: 'search-select-top5',
      label: 'انتخاب ۵ ریزالور سریع‌ترین برای سرور',
      disabled: !selectedServer || searchResults.length === 0,
      onSelect: () => {
        const sorted = customizeDnsSearchResults(searchResults, 'sort-rtt');
        const topIps = sorted.slice(0, 5).map((r) => r.addr);
        setCheckedSearchIps(topIps);
        setSearchNotice(`✓ ${topIps.length} ریزالور سریع‌ترین انتخاب شدند.`);
      },
    },
    {
      id: 'search-clear-selection',
      label: 'لغو انتخاب همه چک‌باکس‌ها',
      disabled: checkedSearchIps.length === 0,
      onSelect: () => {
        setCheckedSearchIps([]);
      },
    },
    {
      id: 'search-copy-all',
      label: 'کپی کل ریزالورهای سالم',
      disabled: searchResults.length === 0,
      onSelect: () => void handleCopyAllHealthySearch(),
    },
    {
      id: 'search-clear-results',
      label: 'پاک کردن نتایج جست و جو',
      danger: true,
      disabled: searchResults.length === 0,
      onSelect: () => {
        setSearchResults([]);
        setCheckedSearchIps([]);
        setSearchNotice('نتایج جست و جو پاک شدند.');
      },
    },
  ];

  const handleCopyBundle = async () => {
    await navigator.clipboard.writeText(dnsBundleJson);
    setCopiedBundle(true);
    setTimeout(() => setCopiedBundle(false), 1800);
  };

  const updateGuardrail = <K extends keyof SafetyGuardrails>(key: K, val: SafetyGuardrails[K]) => {
    onChangeGuardrails({ ...guardrails, [key]: val });
  };

  return (
    <section aria-labelledby="blackout-heading" className="space-y-8">
      <div className="flex flex-col gap-3 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <h1 id="blackout-heading" className="text-2xl font-bold text-slate-900">
            تونل کامل DNS ضدقطعی{' '}
            <span dir="ltr" className="inline-block">
              (Unbar / Soar + SlipNet / VayDNS / DNSTT)
            </span>
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-600">
            مدیریت چند سرور DNS با صفحه تنظیمات مجزا روی دکمه سه‌نقطه و بخش جست و جوی مستقل ریزالور با ظرفیت بیش از ۵٫۳۸ میلیون IP.
          </p>
        </div>
        <div className="flex flex-col items-start md:items-end gap-1.5 shrink-0">
          <div className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-1.5 text-xs font-semibold text-teal-900">
            حالت شبکه DNS: مستقیم (Direct)
          </div>
          <div className="text-xs text-slate-600 whitespace-nowrap">
            وضعیت ایمنی:{' '}
            <strong
              className={
                audit.riskLevel === 'safe'
                  ? 'text-emerald-700'
                  : audit.riskLevel === 'caution'
                    ? 'text-amber-700'
                    : 'text-red-700'
              }
            >
              {audit.riskLevel === 'safe' ? 'ایمن کامل' : audit.riskLevel === 'caution' ? 'نیاز به بررسی' : 'ناامن'}
            </strong>{' '}
            <span className="font-mono tabular-nums">({audit.passedCount}/{audit.totalChecks})</span>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        {/* Left: Compact Quick Import + Saved Servers List + Safety Toggles */}
        <div className="lg:col-span-6 space-y-6">
          {/* Card 1: Quick DNS Import & New Server */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  ۱. افزودن یا وارد کردن سرور DNS
                </h2>
                <p className="text-xs text-slate-500">
                  پشتیبانی از <span dir="ltr" className="font-mono">unbar://</span>،{' '}
                  <span dir="ltr" className="font-mono">slipnet://</span>،{' '}
                  <span dir="ltr" className="font-mono">slipnet-enc://</span>،{' '}
                  <span dir="ltr" className="font-mono">vaydns://</span>،{' '}
                  <span dir="ltr" className="font-mono">dnstt://</span> و JSON
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setUriInput(SAMPLE_UNBAR_URI);
                    void applyImportedUri(SAMPLE_UNBAR_URI);
                  }}
                  className="text-xs font-medium text-teal-700 hover:underline whitespace-nowrap"
                >
                  نمونه Unbar
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUriInput(SAMPLE_SLIPNET_URI);
                    void applyImportedUri(SAMPLE_SLIPNET_URI);
                  }}
                  className="text-xs font-medium text-slate-700 hover:text-teal-700 hover:underline whitespace-nowrap"
                >
                  نمونه SlipNet
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="dns-uri-input" className="sr-only">
                لینک پروفایل DNS
              </label>
              <textarea
                id="dns-uri-input"
                dir="ltr"
                rows={2}
                value={uriInput}
                onChange={(e) => setUriInput(e.target.value)}
                placeholder="unbar://... یا slipnet://... یا slipnet-enc://..."
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
              />
            </div>

            {pendingEncryptedRaw && pendingSecretKind && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-950">
                  <KeyRound className="h-3.5 w-3.5 text-amber-700" aria-hidden="true" />
                  <span>
                    {pendingSecretKind === 'hex'
                      ? 'کلید ۶۴ کاراکتری Hex ناشر برای رمزگشایی slipnet-enc://'
                      : 'رمز عبور بسته برای رمزگشایی slipnet-bundle-enc://'}
                  </span>
                </div>
                <div className="flex gap-2">
                  <input
                    type={pendingSecretKind === 'password' ? 'password' : 'text'}
                    dir="ltr"
                    value={encryptedSecretInput}
                    onChange={(e) => setEncryptedSecretInput(e.target.value)}
                    placeholder={pendingSecretKind === 'hex' ? '64 hex chars (AES-256-GCM key)' : 'Password'}
                    className="flex-1 rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={isDecrypting}
                    onClick={() => void applyImportedUri(pendingEncryptedRaw, encryptedSecretInput)}
                    className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-800 disabled:opacity-50 whitespace-nowrap"
                  >
                    {isDecrypting ? 'در حال رمزگشایی...' : 'باز کردن'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setPendingEncryptedRaw(null);
                      setPendingSecretKind(null);
                      setEncryptedSecretInput('');
                    }}
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700 hover:bg-slate-50"
                  >
                    لغو
                  </button>
                </div>
              </div>
            )}

            <input
              ref={dnsFileInputRef}
              type="file"
              accept=".txt,.json,.conf,.sub,*/*"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = '';
                void handleImportDnsFile(f);
              }}
            />

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handlePasteUri}
                className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
                <span>چسباندن</span>
              </button>
              <button
                type="button"
                onClick={() => dnsFileInputRef.current?.click()}
                className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
                <span>فایل</span>
              </button>
              <button
                type="button"
                onClick={() => setShowQrScanner(true)}
                className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                <span>اسکن QR</span>
              </button>
              <button
                type="button"
                onClick={() => void applyImportedUri(uriInput)}
                className="inline-flex min-w-[112px] flex-1 whitespace-nowrap items-center justify-center gap-1.5 rounded-lg bg-teal-700 px-3 py-2 text-xs font-semibold text-white hover:bg-teal-800 transition-colors"
              >
                <Link2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>افزودن لینک</span>
              </button>
              <button
                type="button"
                data-testid="new-dns-server-btn"
                onClick={handleCreateBlankServer}
                className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 rounded-lg border border-teal-700 bg-teal-50 px-3 py-2 text-xs font-semibold text-teal-900 hover:bg-teal-100"
              >
                <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>ساخت سرور جدید</span>
              </button>
            </div>

            {uriError && (
              <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                {uriError}
              </div>
            )}
            {uriStatus && (
              <div role="status" className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-900">
                {uriStatus}
              </div>
            )}
          </div>

          {/* Card 2: Compact Multi-Server DNS List */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  ۲. سرورهای DNS ذخیره‌شده ({dnsServers.length})
                </h2>
                <p className="text-xs text-slate-500">
                  روی سرور بزنید تا انتخاب یا از انتخاب خارج شود؛ برای تنظیمات و ریزالورهای آن، روی سه‌نقطه (⋮) بزنید.
                </p>
              </div>
              <ConfigMoreMenu
                ariaLabel="شخصی‌سازی لیست سرورهای DNS"
                title="شخصی‌سازی سرورهای DNS"
                testId="dns-servers-list-more-menu"
                items={[
                  {
                    id: 'dns-srv-sort-res',
                    label: 'مرتب‌سازی بر اساس تعداد ریزالور',
                    disabled: dnsServers.length < 2,
                    onSelect: () => {
                      setDnsServers((prev) => [...prev].sort((a, b) => b.resolvers.length - a.resolvers.length));
                      setUriStatus('✓ سرورهای DNS بر اساس تعداد ریزالور مرتب شدند.');
                    },
                  },
                  {
                    id: 'dns-srv-sort-alpha',
                    label: 'مرتب‌سازی الفبایی بر اساس نام',
                    disabled: dnsServers.length < 2,
                    onSelect: () => {
                      setDnsServers((prev) => [...prev].sort((a, b) => a.name.localeCompare(b.name, 'fa')));
                      setUriStatus('✓ سرورهای DNS بر اساس نام مرتب شدند.');
                    },
                  },
                  {
                    id: 'dns-srv-dedupe',
                    label: 'حذف سرورهای تکراری (دامنه یکسان)',
                    disabled: dnsServers.length < 2,
                    onSelect: () => {
                      const before = dnsServers.length;
                      const deduped = dedupeByKey(
                        dnsServers,
                        (s) => `${baseEngineOf(s.engine)}|${s.domain.trim().toLowerCase()}|${s.dohUrl.trim().toLowerCase()}`
                      );
                      setDnsServers(deduped);
                      setUriStatus(`✓ ${before - deduped.length} سرور تکراری حذف شد.`);
                    },
                  },
                  {
                    id: 'dns-srv-clean-active-res',
                    label: 'حذف ریزالورهای ناموفق/تکراری سرور فعال',
                    disabled: !selectedServer,
                    onSelect: () => {
                      if (!selectedServer) return;
                      const clean = dedupeByKey(selectedServer.resolvers, (r) => r.trim()).filter((ip) => {
                        const ping = resolverPings[ip];
                        return !ping || ping.loading || ping.ok;
                      });
                      const finalList = clean.length > 0 ? clean : selectedServer.resolvers.slice(0, 1);
                      setDnsServers((prev) =>
                        prev.map((s) => (s.id === selectedServer.id ? { ...s, resolvers: finalList } : s))
                      );
                      setUriStatus(`✓ لیست ریزالورهای سرور «${selectedServer.name}» پاکسازی شد (${finalList.length} مورد).`);
                    },
                  },
                  {
                    id: 'dns-srv-ping-active',
                    label: 'تست پینگ سرور انتخاب‌شده',
                    disabled: !selectedServer,
                    onSelect: () => void handlePingActiveServer(),
                  },
                ]}
              />
            </div>

            {dnsServers.length === 0 ? (
              <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50 p-6 text-center space-y-2">
                <p className="text-xs text-slate-600">هنوز سرور DNS اضافه نشده است.</p>
                <button
                  type="button"
                  onClick={handleCreateBlankServer}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-800"
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>ساخت اولین سرور DNS</span>
                </button>
              </div>
            ) : (
              <ul className="space-y-2.5" data-testid="dns-servers-list">
                {dnsServers.map((srv) => {
                  const isSelected = srv.id === selectedServerId;
                  const activeRes = effectiveActiveResolversForProfile(srv);
                  return (
                    <li
                      key={srv.id}
                      className={`flex items-center justify-between gap-2 rounded-lg border p-3 transition-colors ${
                        isSelected
                          ? 'border-teal-700 bg-teal-50/70'
                          : 'border-slate-200 bg-white hover:border-slate-300'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => setSelectedServerId((cur) => (cur === srv.id ? null : srv.id))}
                        aria-pressed={isSelected}
                        className="flex flex-1 min-w-0 items-center gap-3 text-right"
                      >
                        <span
                          className={`inline-flex h-5 w-5 items-center justify-center rounded-full border text-xs font-bold shrink-0 ${
                            isSelected
                              ? 'border-teal-700 bg-teal-700 text-white'
                              : 'border-slate-300 bg-white text-transparent'
                          }`}
                        >
                          ✓
                        </span>
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-slate-900 truncate">{srv.name}</span>
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-700">
                              {srv.engine}
                            </span>
                            <span className="text-[11px] font-medium text-teal-800">
                              {activeRes.length} فعال از {srv.resolvers.length} ریزالور
                            </span>
                          </div>
                          <div dir="ltr" className="text-xs font-mono text-slate-500 truncate">
                            {srv.domain || srv.dohUrl} · {(srv.transport || 'udp').toUpperCase()} · {srv.recordType || 'TXT'}
                          </div>
                        </div>
                      </button>

                      <button
                        type="button"
                        onClick={() => openServerSettingsModal(srv)}
                        aria-label={`تنظیمات سرور ${srv.name}`}
                        title="تنظیمات و ریزالورهای این سرور"
                        className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 shrink-0"
                      >
                        <MoreVertical className="h-4 w-4" aria-hidden="true" />
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}

            {selectedServer ? (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3">
                <div className="text-xs text-slate-600">
                  سرور انتخابی فعلی: <strong className="text-slate-900">{selectedServer.name}</strong>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleOpenShareServer(selectedServer)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                  >
                    <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>اشتراک QR / لینک</span>
                  </button>
                  <button
                    type="button"
                    data-testid="ping-dns-config-btn"
                    onClick={() => void handlePingActiveServer()}
                    disabled={configPingState?.loading}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-teal-700 bg-teal-50 px-3 py-1.5 text-xs font-semibold text-teal-900 hover:bg-teal-100 disabled:opacity-60"
                  >
                    <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>تست پینگ سرور فعال</span>
                  </button>
                </div>
              </div>
            ) : (
              <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600">
                هیچ سروری انتخاب نشده است — یک سرور را از بالا انتخاب کنید یا مستقیماً از بخش «جست و جو ریزالور» در پایین استفاده کنید.
              </div>
            )}

            {configPingState && (
              <div
                role="status"
                className={`rounded-lg border px-3 py-2 text-xs font-medium ${
                  configPingState.loading
                    ? 'border-slate-200 bg-slate-50 text-slate-700'
                    : configPingState.ok
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                      : 'border-red-200 bg-red-50 text-red-800'
                }`}
              >
                {configPingState.label}
                {configPingState.detail && (
                  <>
                    {' '}
                    <span dir="ltr" className="inline-block font-mono">
                      ({configPingState.detail})
                    </span>
                  </>
                )}
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 border-t border-slate-100 pt-3 sm:grid-cols-2">
              <div>
                <div className="flex justify-between text-xs mb-1">
                  <label htmlFor="paths-range" className="font-medium text-slate-700">
                    تعداد مسیر موازی (Multipath)
                  </label>
                  <span className="font-mono tabular-nums text-slate-900">{maxConcurrentPaths} مسیر</span>
                </div>
                <input
                  id="paths-range"
                  type="range"
                  min={1}
                  max={8}
                  value={maxConcurrentPaths}
                  onChange={(e) => setMaxConcurrentPaths(Number(e.target.value))}
                  className="w-full accent-teal-700"
                />
              </div>
              <div>
                <label htmlFor="turn-fallback" className="block text-xs font-medium text-slate-700 mb-1">
                  رله پشتیبان WebRTC TURN
                </label>
                <input
                  id="turn-fallback"
                  type="text"
                  dir="ltr"
                  value={fallbackTurnRelay}
                  onChange={(e) => setFallbackTurnRelay(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>
            </div>
          </div>

          {/* Card 3: Safety Guardrails */}
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
            <h2 className="text-base font-semibold text-slate-900 border-b border-slate-100 pb-3">
              ۳. محافظت‌های ایمنی گوشی و طرف مقابل
            </h2>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.enforceE2eEncryption}
                onChange={(e) => updateGuardrail('enforceE2eEncryption', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">رمزنگاری اجباری سرتاسری (Noise-IK):</strong> جلوگیری کامل از شنود ترافیک در ریزالورها یا رله‌های واسط.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.domesticSplitTunnel}
                onChange={(e) => updateGuardrail('domesticSplitTunnel', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">استثنای اپ‌های بانکی و داخلی (.ir):</strong> ترافیک داخلی مستقیم می‌ماند و کند نمی‌شود.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.antiAmplification}
                onChange={(e) => updateGuardrail('antiAmplification', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">قفل ضدتکثیر (Anti-Amplification):</strong> جلوگیری از مصرف غیرمتعارف پهنای باند سرور طرف مقابل.
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={guardrails.killSwitch && guardrails.dnsLeakProtection}
                onChange={(e) =>
                  onChangeGuardrails({
                    ...guardrails,
                    killSwitch: e.target.checked,
                    dnsLeakProtection: e.target.checked,
                  })
                }
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">Kill Switch و مسدودسازی نشت DNS:</strong> قطع فوری مسیر ناامن در زمان ناپایداری تونل (پیش‌فرض روشن).
              </span>
            </label>

            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(guardrails.adBlocker)}
                onChange={(e) => updateGuardrail('adBlocker', e.target.checked)}
                className="mt-1 h-4 w-4 accent-teal-700 rounded"
              />
              <span className="text-xs leading-relaxed text-slate-700">
                <strong className="font-semibold text-slate-900">مسدودکننده تبلیغات و ردیاب‌ها (AdBlocker):</strong> مسدودسازی دامنه‌های تبلیغاتی و ردیاب در سطح مسیریابی بدون نیاز به فایل خارجی (پیش‌فرض خاموش).
              </span>
            </label>

            <div className="space-y-2 border-t border-slate-100 pt-3">
              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(guardrails.customDnsEnabled)}
                  onChange={(e) => updateGuardrail('customDnsEnabled', e.target.checked)}
                  className="mt-1 h-4 w-4 accent-teal-700 rounded"
                />
                <span className="text-xs leading-relaxed text-slate-700">
                  <strong className="font-semibold text-slate-900">DNS دلخواه (Custom DNS):</strong> آدرس IPv4/IPv6 یا DoH (با کاما جدا کنید) تا اتصال از طریق DNS دلخواه شما انجام شود.
                </span>
              </label>
              {guardrails.customDnsEnabled && (
                <input
                  type="text"
                  dir="ltr"
                  value={guardrails.customDns || ''}
                  onChange={(e) => updateGuardrail('customDns', e.target.value)}
                  placeholder="1.1.1.1, 8.8.8.8 یا https://dns.quad9.net/dns-query"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none"
                />
              )}
            </div>

            <div className="space-y-2 border-t border-slate-100 pt-3">
              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={Boolean(guardrails.aiUnlockEnabled)}
                  onChange={(e) => updateGuardrail('aiUnlockEnabled', e.target.checked)}
                  className="mt-1 h-4 w-4 accent-teal-700 rounded"
                />
                <span className="text-xs leading-relaxed text-slate-700">
                  <strong className="font-semibold text-slate-900">فعال‌سازی هوش مصنوعی (ChatGPT, Gemini, Claude و ...):</strong> تمام دامنه‌های هوش مصنوعی را با DNS تمیز و ترجیح IPv4 داخل تونل نگه می‌دارد تا خطای لو رفتن DNS یا ناسازگاری منطقه رفع شود. توجه: اگر IP سرور فعلی مستقیماً مسدود باشد، تغییر سرور یا کشور همچنان لازم است.
                </span>
              </label>
              {guardrails.aiUnlockEnabled && (
                <input
                  type="text"
                  dir="ltr"
                  value={guardrails.aiUnlockDns || ''}
                  onChange={(e) => updateGuardrail('aiUnlockDns', e.target.value)}
                  placeholder="اختیاری: Smart DNS یا DoH مخصوص هوش مصنوعی (خالی = خودکار 1.1.1.1)"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none"
                />
              )}
            </div>
          </div>
        </div>

        {/* Right: Safety Audit & Blackout JSON */}
        <div className="lg:col-span-6 space-y-6">
          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">گزارش ممیزی امنیتی و سلامت دستگاه</h2>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {audit.passedCount} از {audit.totalChecks} مورد تایید
              </span>
            </div>

            <ul className="divide-y divide-slate-100">
              {audit.checks.map((chk) => (
                <li key={chk.id} className="flex items-start gap-3 py-3">
                  {chk.status === 'pass' ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" aria-hidden="true" />
                  ) : chk.status === 'warn' ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-600" aria-hidden="true" />
                  )}
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-900">{chk.title}</span>
                      <span className="text-xs text-slate-400">·</span>
                      <span
                        className={`text-xs font-medium ${
                          chk.status === 'pass'
                            ? 'text-emerald-700'
                            : chk.status === 'warn'
                              ? 'text-amber-700'
                              : 'text-red-700'
                        }`}
                      >
                        {chk.status === 'pass' ? 'تایید' : chk.status === 'warn' ? 'هشدار' : 'خطر'}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-slate-600">{chk.detail}</p>
                  </div>
                </li>
              ))}
            </ul>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">پروفایل آماده حالت قطعی (Blackout JSON)</h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleOpenShareServer(effectiveBundleProfile)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>لینک و QR</span>
                </button>
                <button
                  type="button"
                  onClick={handleCopyBundle}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  {copiedBundle ? (
                    <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>{copiedBundle ? 'کپی شد' : 'کپی پروفایل'}</span>
                </button>
              </div>
            </div>
            <pre
              dir="ltr"
              className="max-h-96 overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 text-xs leading-relaxed text-slate-100 font-mono"
            >
              <code>{dnsBundleJson}</code>
            </pre>
          </div>
        </div>
      </div>

      {/* Bottom Full-Width Dedicated Section: جست و جو ریزالور */}
      <div
        id="dns-resolver-search-section"
        data-testid="dns-resolver-search-section"
        className="rounded-lg border border-slate-200 bg-white p-5 space-y-4"
      >
        <div className="flex flex-col gap-2 border-b border-slate-100 pb-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Search className="h-4 w-4 text-teal-700" aria-hidden="true" />
              <h2 className="text-lg font-bold text-slate-900">جست و جو ریزالور (پوینده استخر چندمیلیونی)</h2>
            </div>
            <p className="mt-1 text-xs text-slate-500">
              اسکن فوق‌سریع با الگوریتم استریم بدون مصرف حافظه روی رنج‌های ایران، لیست ۶۰٬۰۰۰+ SlipNet و رنج‌های جهانی
            </p>
          </div>
          <div className="flex items-center gap-2 self-start sm:self-center">
            <div className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-1.5 text-xs font-semibold text-teal-900 whitespace-nowrap">
              ظرفیت استخر: {totalPoolCapacity.toLocaleString('fa-IR')} IP
            </div>
            <ConfigMoreMenu
              ariaLabel="شخصی‌سازی نتایج جست و جو ریزالور"
              title="شخصی‌سازی نتایج ریزالور"
              testId="dns-search-more-menu"
              items={buildSearchMenuItems()}
            />
          </div>
        </div>

        {/* Context-aware Server Banner */}
        <div
          className={`rounded-lg border px-3.5 py-2.5 text-xs font-medium flex flex-wrap items-center justify-between gap-2 ${
            selectedServer
              ? 'border-teal-200 bg-teal-50/80 text-teal-950'
              : 'border-slate-200 bg-slate-50 text-slate-700'
          }`}
        >
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              {selectedServer
                ? `سرور انتخاب‌شده: «${selectedServer.name}» — پس از اسکن می‌توانید ریزالورهای سالم را تیک زده و مستقیم به این سرور اضافه کنید.`
                : 'حالت جست و جو مستقل (بدون سرور انتخابی) — می‌توانید آزادانه اسکن کنید، پینگ بگیرید و ریزالورها را کپی کنید.'}
            </span>
          </div>
          {selectedServer && (
            <button
              type="button"
              onClick={() => setSelectedServerId(null)}
              className="text-xs font-semibold text-teal-800 hover:underline whitespace-nowrap"
            >
              خروج از انتخاب سرور
            </button>
          )}
        </div>

        {/* Scan Depth Presets + Source + Workers */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 items-end">
          <div className="lg:col-span-6 space-y-1.5">
            <span className="block text-xs font-medium text-slate-700">تعداد اسکن ریزالور</span>
            <div className="flex flex-wrap gap-1.5">
              {SCAN_DEPTH_PRESETS.map((preset) => {
                const active = scanPreset === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => setScanPreset(preset.id)}
                    aria-pressed={active}
                    className={`rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                      active
                        ? 'border-teal-700 bg-teal-700 text-white'
                        : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>
            {scanPreset === 'custom' && (
              <input
                type="number"
                dir="ltr"
                min={10}
                max={totalPoolCapacity || 5400000}
                value={customScanCount}
                onChange={(e) => setCustomScanCount(Math.max(10, Number(e.target.value) || 500))}
                aria-label="تعداد دلخواه اسکن"
                className="mt-2 w-48 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-mono text-slate-900"
              />
            )}
          </div>

          <div className="lg:col-span-3">
            <label htmlFor="bottom-scan-source" className="block text-xs font-medium text-slate-700 mb-1">
              منبع جست و جو
            </label>
            <select
              id="bottom-scan-source"
              value={scanSource}
              onChange={(e) => setScanSource(e.target.value as 'all' | 'slipnet' | 'ir' | 'custom')}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-900"
            >
              <option value="all">همه (۵٫۳۸ میلیون+ · کل استخر)</option>
              <option value="slipnet">فقط لیست SlipNet (۶۰٬۰۰۰+)</option>
              <option value="ir">فقط رنج‌های ایران و ضدتحریم</option>
              <option value="custom">فایل یا لیست دلخواه ({customSearchPool.length})</option>
            </select>
          </div>

          <div className="lg:col-span-3">
            <label htmlFor="bottom-scan-workers" className="block text-xs font-medium text-slate-700 mb-1">
              سرعت / رشته‌های همزمان
            </label>
            <select
              id="bottom-scan-workers"
              value={scanWorkers}
              onChange={(e) => setScanWorkers(Number(e.target.value) || 6)}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono text-slate-900"
            >
              <option value={2}>2 همزمان (ملایم)</option>
              <option value={4}>4 همزمان (متعادل)</option>
              <option value={6}>6 همزمان (سریع)</option>
              <option value={12}>12 همزمان (توربو)</option>
            </select>
          </div>
        </div>

        <input
          ref={searchFileInputRef}
          type="file"
          accept=".txt,.csv,.json,.conf,*/*"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = '';
            void handleImportSearchFile(f);
          }}
        />

        {/* Scan Action Buttons */}
        <div className="flex flex-wrap items-center gap-2">
          {!scanProgress.scanning ? (
            <button
              type="button"
              data-testid="start-bottom-dns-scan-btn"
              onClick={() => void handleStartBottomScan()}
              className="inline-flex items-center gap-2 rounded-lg bg-teal-700 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-800"
            >
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              <span>شروع جست و جو ریزالور</span>
            </button>
          ) : (
            <button
              type="button"
              data-testid="stop-bottom-dns-scan-btn"
              onClick={handleStopBottomScan}
              className="inline-flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-700"
            >
              <Square className="h-3.5 w-3.5" aria-hidden="true" />
              <span>توقف اسکن</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => searchFileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
            <span>ورود فایل لیست</span>
          </button>

          {searchResults.length > 0 && (
            <button
              type="button"
              onClick={() => void handleCopyAllHealthySearch()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              {copiedAllSearch ? (
                <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{copiedAllSearch ? 'همه کپی شدند' : `کپی همه سالم‌ها (${searchResults.length})`}</span>
            </button>
          )}

          {selectedServer && checkedSearchIps.length > 0 && (
            <button
              type="button"
              data-testid="add-checked-search-to-server-btn"
              onClick={() => addIpsToSelectedServer(checkedSearchIps)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-800"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                افزودن {checkedSearchIps.length} مورد به «{selectedServer.name}»
              </span>
            </button>
          )}
        </div>

        {searchError && (
          <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
            {searchError}
          </div>
        )}
        {searchNotice && (
          <div role="status" className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-900">
            {searchNotice}
          </div>
        )}

        {/* Live Telemetry & Progress Bar */}
        {(scanProgress.scanning || scanProgress.tested > 0) && (
          <div className="rounded-lg border border-sky-200 bg-sky-50/70 p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-sky-950">
              <span>
                تست‌شده: <strong className="font-mono">{scanProgress.tested}</strong> از{' '}
                <strong className="font-mono">{scanProgress.target}</strong> · سالم:{' '}
                <strong className="font-mono text-emerald-700">{scanProgress.healthy}</strong>
              </span>
              <span className="font-mono text-[11px] text-sky-800">{scanProgress.speedPerSec} IP/s</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-sky-200">
              <div
                className="h-full bg-teal-700 transition-all duration-150"
                style={{
                  width: `${scanProgress.target > 0 ? Math.min(100, Math.round((scanProgress.tested / scanProgress.target) * 100)) : 0}%`,
                }}
              />
            </div>
          </div>
        )}

        {/* Discovered Resolvers Results */}
        {searchResults.length > 0 && (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <div className="text-xs font-semibold text-slate-800">
                نتایج یافت‌شده ({searchResults.length} ریزالور
                {searchResults.some((r) => r.verified)
                  ? ` · ${searchResults.filter((r) => r.verified).length} تأییدشده`
                  : ''}
                )
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={testingAllOnServer}
                  onClick={() => void handleTestAllSearchOnServer()}
                  className="inline-flex items-center gap-1 rounded-md border border-teal-700 bg-white px-2.5 py-1 text-[11px] font-semibold text-teal-800 hover:bg-teal-50 disabled:opacity-50"
                >
                  <Activity className="h-3 w-3 shrink-0" aria-hidden="true" />
                  <span>{testingAllOnServer ? 'در حال تست...' : 'تست روی سرور'}</span>
                </button>
                <ConfigMoreMenu
                  ariaLabel="شخصی‌سازی نتایج یافت‌شده"
                  title="شخصی‌سازی ریزالورهای یافت‌شده"
                  testId="dns-search-results-bar-menu"
                  items={buildSearchMenuItems()}
                />
              </div>
            </div>

            <ul
              className="overflow-visible divide-y divide-slate-100 rounded-lg border border-slate-200"
              data-testid="dns-search-results-list"
            >
              {(showAllSearchResults ? searchResults : searchResults.slice(0, 25)).map((item) => {
                const checked = checkedSearchIps.includes(item.addr);
                const isTestingThis = testingSearchIp === item.addr;
                const activeTargetName = (selectedServer || effectiveBundleProfile).name;
                return (
                  <li
                    key={item.addr}
                    className={`relative focus-within:z-30 flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs ${
                      checked ? 'bg-teal-50/70' : 'bg-white'
                    }`}
                  >
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      {selectedServer && (
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => handleToggleCheckedSearchIp(item.addr)}
                          aria-label={`انتخاب ریزالور ${item.addr} برای افزودن به سرور`}
                          className="h-4 w-4 accent-teal-700 rounded shrink-0"
                        />
                      )}
                      <span dir="ltr" className="font-mono font-semibold text-slate-900">
                        {item.addr}:53
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold shrink-0 ${
                          item.responding === false
                            ? 'bg-red-100 text-red-700'
                            : 'bg-emerald-100 text-emerald-800'
                        }`}
                      >
                        {item.responding === false ? 'ناموفق' : `${item.rttMs} ms`}
                      </span>
                      {item.verified && (
                        <span className="rounded bg-teal-100 px-1.5 py-0.5 text-[10px] font-semibold text-teal-800 shrink-0">
                          ✓ تأیید سرور
                        </span>
                      )}
                      <span className="font-mono text-[10px] uppercase text-slate-500 shrink-0">{item.transport}</span>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0 mr-auto">
                      {selectedServer && (
                        <button
                          type="button"
                          onClick={() => addIpsToSelectedServer([item.addr])}
                          className="inline-flex items-center gap-1 whitespace-nowrap rounded border border-teal-700 bg-teal-50 px-2 py-1 text-[11px] font-semibold text-teal-900 hover:bg-teal-100"
                        >
                          <Plus className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span>افزودن به سرور</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleCopySingleSearchIp(item.addr)}
                        className="inline-flex items-center gap-1 whitespace-nowrap rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                      >
                        {copiedSearchIp === item.addr ? (
                          <Check className="h-3 w-3 shrink-0 text-teal-700" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3 w-3 shrink-0" aria-hidden="true" />
                        )}
                        <span>{copiedSearchIp === item.addr ? 'کپی شد' : 'کپی'}</span>
                      </button>
                      <ConfigMoreMenu
                        ariaLabel={`شخصی‌سازی ریزالور ${item.addr}`}
                        title={`ریزالور ${item.addr}`}
                        testId={`dns-search-item-menu-${item.addr}`}
                        items={[
                          {
                            id: `item-test-${item.addr}`,
                            label: isTestingThis ? 'در حال تست...' : `تست روی سرور (${activeTargetName})`,
                            disabled: isTestingThis,
                            onSelect: () => void handleTestSingleSearchOnServer(item.addr),
                          },
                          {
                            id: `item-add-${item.addr}`,
                            label: selectedServer
                              ? `افزودن به سرور (${selectedServer.name})`
                              : 'افزودن به سرور پیش‌فرض',
                            onSelect: () => {
                              if (selectedServer) {
                                addIpsToSelectedServer([item.addr]);
                              } else if (dnsServers[0]) {
                                setSelectedServerId(dnsServers[0].id);
                                setSearchNotice(`ابتدا سرور «${dnsServers[0].name}» انتخاب شد؛ دوباره افزودن را بزنید.`);
                              }
                            },
                          },
                          {
                            id: `item-new-srv-${item.addr}`,
                            label: 'ساخت سرور جدید DNS با این ریزالور',
                            onSelect: () => handleCreateServerWithSearchIp(item.addr),
                          },
                          {
                            id: `item-copy-${item.addr}`,
                            label: 'کپی آی‌پی ریزالور',
                            onSelect: () => void handleCopySingleSearchIp(item.addr),
                          },
                          {
                            id: `item-remove-${item.addr}`,
                            label: 'حذف از نتایج جست و جو',
                            danger: true,
                            onSelect: () => handleRemoveSingleSearchResult(item.addr),
                          },
                        ]}
                      />
                    </div>
                  </li>
                );
              })}
            </ul>
            {searchResults.length > 25 && (
              <div className="flex justify-center pt-1">
                <button
                  type="button"
                  onClick={() => setShowAllSearchResults((prev) => !prev)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  {showAllSearchResults
                    ? 'نمایش ۲۵ نتیجه برتر'
                    : `نمایش همه ${searchResults.length} ریزالور یافت‌شده`}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* ⋮ Per-Server Settings Modal (Contains config & ONLY that server's resolvers — ZERO search/scanner!) */}
      {editingServerId && draftServer && (
        <div
          className="ramer-backdrop-enter fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="dns-server-settings-modal-title"
          data-testid="dns-server-settings-modal"
        >
          <div className="ramer-modal-enter flex max-h-[90vh] w-full max-w-2xl flex-col rounded-xl border border-slate-200 bg-white shadow-xl">
            <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
              <h3 id="dns-server-settings-modal-title" className="text-base font-bold text-slate-900">
                تنظیمات سرور DNS: {draftServer.name}
              </h3>
              <button
                type="button"
                aria-label="بستن تنظیمات سرور"
                onClick={() => {
                  setEditingServerId(null);
                  setDraftServer(null);
                }}
                className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5 space-y-4">
              {modalError && (
                <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                  {modalError}
                </div>
              )}
              {modalNotice && (
                <div role="status" className="rounded-lg border border-teal-200 bg-teal-50 px-3 py-2 text-xs text-teal-900">
                  {modalNotice}
                </div>
              )}

              <div>
                <label htmlFor="modal-dns-name" className="block text-xs font-medium text-slate-700 mb-1">
                  نام نمایشی سرور
                </label>
                <input
                  id="modal-dns-name"
                  type="text"
                  value={draftServer.name}
                  onChange={(e) => setDraftServer({ ...draftServer, name: e.target.value })}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-teal-600 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="انتخاب هسته سرور">
                {DNS_ENGINE_OPTIONS.map((opt) => {
                  const selected = baseEngineOf(draftServer.engine) === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() =>
                        setDraftServer({
                          ...draftServer,
                          engine: combineEngineWithSsh(opt.id, draftServer.sshEnabled),
                        })
                      }
                      className={`rounded-lg border px-3 py-2 text-right transition-colors ${
                        selected
                          ? 'border-teal-700 bg-teal-50/70 text-teal-950'
                          : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300'
                      }`}
                    >
                      <span className="block text-xs font-semibold">{opt.label}</span>
                      <span className="mt-0.5 block text-[11px] text-slate-500">{opt.subtitle}</span>
                    </button>
                  );
                })}
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="modal-tunnel-domain" className="block text-xs font-medium text-slate-700 mb-1">
                    دامنه سرور Authoritative
                  </label>
                  <input
                    id="modal-tunnel-domain"
                    type="text"
                    dir="ltr"
                    value={draftServer.domain}
                    onChange={(e) => setDraftServer({ ...draftServer, domain: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="modal-dns-pubkey" className="block text-xs font-medium text-slate-700 mb-1">
                    کلید عمومی (Noise PubKey)
                  </label>
                  <input
                    id="modal-dns-pubkey"
                    type="text"
                    dir="ltr"
                    value={draftServer.pubKey}
                    onChange={(e) => setDraftServer({ ...draftServer, pubKey: e.target.value })}
                    placeholder="هگز ۶۴ کاراکتری یا Base64"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900 focus:border-teal-600 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label htmlFor="modal-dns-rr" className="block text-xs font-medium text-slate-700 mb-1">
                    نوع رکورد DNS
                  </label>
                  <select
                    id="modal-dns-rr"
                    dir="ltr"
                    value={draftServer.recordType}
                    onChange={(e) =>
                      setDraftServer({ ...draftServer, recordType: e.target.value as DnsRecordType })
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900"
                  >
                    <option value="">Auto (TXT default)</option>
                    {DNS_RECORD_TYPES.map((rr) => (
                      <option key={rr} value={rr}>
                        {rr}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="modal-dns-transport" className="block text-xs font-medium text-slate-700 mb-1">
                    بستر انتقال (Transport)
                  </label>
                  <select
                    id="modal-dns-transport"
                    dir="ltr"
                    value={draftServer.transport}
                    onChange={(e) =>
                      setDraftServer({ ...draftServer, transport: e.target.value as DnsTransportType })
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900"
                  >
                    <option value="udp">UDP (Port 53)</option>
                    <option value="dot">DoT (TLS 853)</option>
                    <option value="doh">DoH (HTTPS 443)</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="modal-dns-tcp" className="block text-xs font-medium text-slate-700 mb-1">
                    حالت جایگزین TCP
                  </label>
                  <select
                    id="modal-dns-tcp"
                    dir="ltr"
                    value={draftServer.tcpMode}
                    onChange={(e) =>
                      setDraftServer({
                        ...draftServer,
                        tcpMode: e.target.value as DnsTunnelProfile['tcpMode'],
                      })
                    }
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900"
                  >
                    <option value="auto">Auto</option>
                    <option value="on">TCP Fallback On</option>
                    <option value="only">TCP Only</option>
                    <option value="off">UDP Only (Off)</option>
                  </select>
                </div>
              </div>

              {(baseEngineOf(draftServer.engine) === 'doh' || draftServer.transport === 'doh') && (
                <div>
                  <label htmlFor="modal-dns-doh" className="block text-xs font-medium text-slate-700 mb-1">
                    آدرس سرور DoH
                  </label>
                  <input
                    id="modal-dns-doh"
                    type="url"
                    dir="ltr"
                    value={draftServer.dohUrl}
                    onChange={(e) => setDraftServer({ ...draftServer, dohUrl: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900"
                  />
                </div>
              )}

              <div>
                <div className="flex justify-between text-xs mb-1">
                  <label htmlFor="modal-qps-range" className="font-medium text-slate-700">
                    نرخ درخواست (۱ تا {MAX_QPS_PER_RESOLVER} · پیش‌فرض {DEFAULT_QPS_PER_RESOLVER} QPS)
                  </label>
                  <span className="font-mono text-slate-900">
                    {draftServer.qpsPerResolver ?? DEFAULT_QPS_PER_RESOLVER} QPS
                  </span>
                </div>
                <input
                  id="modal-qps-range"
                  type="range"
                  min={1}
                  max={MAX_QPS_PER_RESOLVER}
                  value={draftServer.qpsPerResolver ?? DEFAULT_QPS_PER_RESOLVER}
                  onChange={(e) =>
                    setDraftServer({ ...draftServer, qpsPerResolver: Number(e.target.value) })
                  }
                  className="w-full accent-teal-700"
                />
              </div>

              {/* Advanced Wire & SSH */}
              <div className="border-t border-slate-100 pt-3 space-y-2.5">
                <button
                  type="button"
                  onClick={() => setShowAdvancedWire((prev) => !prev)}
                  className="flex w-full items-center justify-between text-xs font-semibold text-slate-800 hover:text-teal-800"
                >
                  <span>تنظیمات پیشرفته بسته‌ها و تایم‌اوت SlipNet / Unbar</span>
                  <ChevronDown
                    className={`h-4 w-4 transition-transform ${showAdvancedWire ? 'rotate-180' : ''}`}
                    aria-hidden="true"
                  />
                </button>
                {showAdvancedWire && (
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 rounded-lg border border-slate-200 bg-slate-50 p-3">
                    <div>
                      <label htmlFor="modal-wire-payload" className="block text-[10px] font-mono text-slate-600 mb-1">
                        Payload Size
                      </label>
                      <input
                        id="modal-wire-payload"
                        type="number"
                        dir="ltr"
                        min={0}
                        value={draftServer.dnsPayloadSize || 0}
                        onChange={(e) =>
                          setDraftServer({
                            ...draftServer,
                            dnsPayloadSize: Math.max(0, Number(e.target.value) || 0),
                          })
                        }
                        className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs font-mono text-slate-900"
                      />
                    </div>
                    <div>
                      <label htmlFor="modal-wire-qname" className="block text-[10px] font-mono text-slate-600 mb-1">
                        Max QName
                      </label>
                      <input
                        id="modal-wire-qname"
                        type="number"
                        dir="ltr"
                        min={0}
                        value={draftServer.maxQnameLen || 0}
                        onChange={(e) =>
                          setDraftServer({
                            ...draftServer,
                            maxQnameLen: Math.max(0, Number(e.target.value) || 0),
                          })
                        }
                        className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs font-mono text-slate-900"
                      />
                    </div>
                    <div>
                      <label htmlFor="modal-wire-rps" className="block text-[10px] font-mono text-slate-600 mb-1">
                        RPS Limit
                      </label>
                      <input
                        id="modal-wire-rps"
                        type="number"
                        dir="ltr"
                        min={0}
                        value={draftServer.rps || 0}
                        onChange={(e) =>
                          setDraftServer({
                            ...draftServer,
                            rps: Math.max(0, Number(e.target.value) || 0),
                          })
                        }
                        className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs font-mono text-slate-900"
                      />
                    </div>
                    <div>
                      <label htmlFor="modal-wire-safeq" className="block text-[10px] font-mono text-slate-600 mb-1">
                        Safe QName
                      </label>
                      <input
                        id="modal-wire-safeq"
                        type="number"
                        dir="ltr"
                        min={0}
                        value={draftServer.safeQname || 0}
                        onChange={(e) =>
                          setDraftServer({
                            ...draftServer,
                            safeQname: Math.max(0, Number(e.target.value) || 0),
                          })
                        }
                        className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs font-mono text-slate-900"
                      />
                    </div>
                  </div>
                )}

                <label className="flex items-center gap-2 cursor-pointer text-xs font-medium text-slate-800">
                  <input
                    type="checkbox"
                    checked={draftServer.sshEnabled}
                    onChange={(e) =>
                      setDraftServer({
                        ...draftServer,
                        sshEnabled: e.target.checked,
                        engine: combineEngineWithSsh(baseEngineOf(draftServer.engine), e.target.checked),
                      })
                    }
                    className="h-4 w-4 accent-teal-700 rounded"
                  />
                  <span>تونل SSH روی DNS (سربار رمزنگاری دوم مشابه SlipNet)</span>
                </label>

                {draftServer.sshEnabled && (
                  <div className="grid grid-cols-1 gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 sm:grid-cols-3">
                    <input
                      type="text"
                      dir="ltr"
                      placeholder="SSH Host"
                      value={draftServer.sshHost}
                      onChange={(e) => setDraftServer({ ...draftServer, sshHost: e.target.value })}
                      className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="number"
                      dir="ltr"
                      placeholder="22"
                      value={draftServer.sshPort}
                      onChange={(e) =>
                        setDraftServer({ ...draftServer, sshPort: Number(e.target.value) || 22 })
                      }
                      className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="text"
                      dir="ltr"
                      placeholder="SSH Username"
                      value={draftServer.sshUser}
                      onChange={(e) => setDraftServer({ ...draftServer, sshUser: e.target.value })}
                      className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                    />
                  </div>
                )}
              </div>

              {/* Resolvers belonging ONLY to this server (ZERO search inside ⋮ modal!) */}
              <div className="border-t border-slate-200 pt-4 space-y-3" data-testid="modal-server-resolvers-section">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h4 className="text-xs font-bold text-slate-900">
                      ریزالورهای این سرور ({effectiveActiveResolversForProfile(draftServer).length} فعال از{' '}
                      {draftServer.resolvers.length})
                    </h4>
                    <p className="text-[11px] text-slate-500">
                      تیک ریزالورها را برای فعال‌سازی روی این سرور بزنید یا دستی اضافه/حذف کنید.
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleAdjustModalMaxResolvers(-1)}
                      aria-label="کاهش سقف انتخاب ریزالور سرور"
                      className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-bold text-slate-700 hover:bg-slate-50"
                    >
                      −
                    </button>
                    <span className="font-mono text-xs font-semibold text-slate-800 px-1">
                      سقف: {draftServer.maxSelectedResolvers ?? 4}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleAdjustModalMaxResolvers(1)}
                      aria-label="افزایش سقف انتخاب ریزالور سرور"
                      className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-bold text-slate-700 hover:bg-slate-50"
                    >
                      +
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        const merged = Array.from(
                          new Set([...draftServer.resolvers, ...EXTENDED_OFFLINE_RESOLVERS.map((r) => r.ip)])
                        );
                        setDraftServer({ ...draftServer, resolvers: merged });
                        setModalNotice(`${EXTENDED_OFFLINE_RESOLVERS.length} ریزالور آفلاین به این سرور اضافه شد.`);
                      }}
                      className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-teal-700 hover:bg-slate-50"
                    >
                      + مخزن آفلاین
                    </button>
                  </div>
                </div>

                <div className="flex gap-2">
                  <input
                    type="text"
                    dir="ltr"
                    aria-label="افزودن IP ریزالور به این سرور"
                    value={newResolverInput}
                    onChange={(e) => setNewResolverInput(e.target.value)}
                    placeholder="مثلاً 178.22.122.100 یا 185.51.200.0/24"
                    className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-mono text-slate-900"
                  />
                  <button
                    type="button"
                    onClick={handleAddModalResolver}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>افزودن</span>
                  </button>
                </div>

                <ul className="max-h-56 overflow-y-auto divide-y divide-slate-100 rounded-lg border border-slate-200">
                  {draftServer.resolvers.map((ip) => {
                    const isActive = effectiveActiveResolversForProfile(draftServer).includes(ip);
                    const pingInfo = resolverPings[ip];
                    return (
                      <li
                        key={ip}
                        className={`flex items-center justify-between gap-2 px-3 py-2 text-xs ${
                          isActive ? 'bg-teal-50/70' : 'bg-white'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => handleToggleModalResolver(ip)}
                          aria-pressed={isActive}
                          className="flex flex-1 min-w-0 items-center gap-2 text-right"
                        >
                          <span
                            className={`inline-flex h-4 w-4 items-center justify-center rounded border text-[10px] font-bold shrink-0 ${
                              isActive
                                ? 'border-teal-700 bg-teal-700 text-white'
                                : 'border-slate-300 bg-white text-transparent'
                            }`}
                          >
                            ✓
                          </span>
                          <span dir="ltr" className="font-mono text-slate-800 truncate">
                            {ip.includes('/') || ip.includes(':') ? ip : `${ip}:53`}
                          </span>
                        </button>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => void handlePingModalResolver(ip)}
                            disabled={pingInfo?.loading}
                            className={`rounded border px-2 py-1 text-[11px] font-semibold ${
                              pingInfo?.ok
                                ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                                : pingInfo && pingInfo.ok === false
                                  ? 'border-red-200 bg-red-50 text-red-700'
                                  : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
                            }`}
                          >
                            {pingInfo ? pingInfo.label : 'تست پینگ'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleRemoveModalResolver(ip)}
                            disabled={draftServer.resolvers.length <= 1}
                            aria-label={`حذف ریزالور ${ip}`}
                            className="p-1 text-slate-400 hover:text-red-600 disabled:opacity-30"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 bg-slate-50 px-5 py-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleDeleteServerInModal(draftServer.id)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-white px-3 py-1.5 text-xs font-semibold text-red-700 hover:bg-red-50"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>حذف سرور</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleOpenShareServer(draftServer)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100"
                >
                  <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>QR / اشتراک</span>
                </button>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setEditingServerId(null);
                    setDraftServer(null);
                  }}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100"
                >
                  بستن
                </button>
                <button
                  type="button"
                  data-testid="save-dns-server-modal-btn"
                  onClick={handleSaveServerModal}
                  className="rounded-lg bg-teal-700 px-4 py-1.5 text-xs font-semibold text-white hover:bg-teal-800"
                >
                  ذخیره تنظیمات
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <QrScannerModal
        open={showQrScanner}
        title="اسکن QR پروفایل DNS"
        onDecoded={(decoded) => {
          setUriInput(decoded);
          void applyImportedUri(decoded);
        }}
        onClose={() => setShowQrScanner(false)}
      />

      <QrShareModal
        open={Boolean(shareDnsModal)}
        title={shareDnsModal?.title || ''}
        subtitle="می‌توانید این لینک را کپی کنید یا با اسکن QR به دستگاه دیگر منتقل نمایید."
        value={shareDnsModal?.value || ''}
        onClose={() => setShareDnsModal(null)}
      />
    </section>
  );
}
