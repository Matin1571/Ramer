export type ThreatRegime =
  | 'auto'
  | 'direct'
  | 'flow-rotate'
  | 'masque'
  | 'mci'
  | 'extreme'
  | 'standard'
  | 'hyper'
  | 'normal'
  | 'severe'
  | 'blackout';

export type AetherProto = 'auto' | 'masque' | 'wireguard' | 'warp-in-masque' | 'warp-in-warp' | 'masque-in-masque';
export type AetherTransport = 'auto' | 'h2' | 'h3';
export type AetherH3Opener = 'auto' | 'stun' | 'quic-v2' | 'off';
export type AetherNat64Country = 'off' | 'auto' | 'NL' | 'GB' | 'FI' | 'US' | 'DE';
export type WarpTransportProtocol = 'warp' | AetherProto;
export type WarpScanIpMode = 'all' | 'ipv4' | 'ipv6';

export type WorkspaceTab = 'warp' | 'psiphon' | 'hardener' | 'blackout' | 'preview' | 'github';

export interface WarpProfileRequest {
  regime: ThreatRegime;
  warpProtocol?: WarpTransportProtocol;
  aetherProto?: AetherProto;
  aetherTransport?: AetherTransport;
  aetherH3Opener?: AetherH3Opener;
  aetherNat64Country?: AetherNat64Country;
  aetherHandshakeVia?: string;
  endpointIp: string;
  endpointPort?: number;
  customOverrideEnabled?: boolean;
  preferIpv6: boolean;
  scanIpMode?: WarpScanIpMode;
  enableCryptoSplit: boolean;
  paddingRange: [number, number];
  enableH2Fallback: boolean;
  domesticSplitTunnel: boolean;
  deepScan?: boolean;
  masqueDeepSni?: boolean;
  masqueSni?: string;
}

export interface WarpAccountCredentials {
  deviceId: string;
  privateKey: string;
  publicKey: string;
  ipv4: string;
  ipv6: string;
  peerPublicKey: string;
  registrationMode: 'cloudflare-live' | 'local-x25519';
  statusNote: string;
}

export type PsiphonTunnelMode = 'auto' | 'turbo-steady' | 'direct' | 'conduit' | 'cdn-fronting';
export type PsiphonTurboStrategy = 'auto' | 'multi-cdn' | 'quic-tls' | 'meek-stealth';
export type PsiphonDirectProto = 'auto' | 'ossh' | 'tls-ossh' | 'meek' | 'quic-obfs';
export type PsiphonCdnProto =
  | 'auto'
  | 'FRONTED-MEEK-OSSH'
  | 'FRONTED-MEEK-HTTP-OSSH'
  | 'FRONTED-MEEK-QUIC-OSSH'
  | 'FRONTED-MEEK-CDN-OSSH';
export type PsiphonCdnProvider =
  | 'auto'
  | 'fastly-pypi'
  | 'fastly-http'
  | 'akamai'
  | 'cloudfront'
  | 'fastly'
  | 'cloudflare'
  | 'azure'
  | 'google';

export interface PsiphonConfig {
  tunnelMode: PsiphonTunnelMode;
  turboStrategy?: PsiphonTurboStrategy;
  directProto: PsiphonDirectProto | PsiphonTurboStrategy;
  region: string;
  cdnProvider?: PsiphonCdnProvider;
  cdnProto?: PsiphonCdnProto;
  cdnHost: string;
  cdnEdgeIps?: string;
  sshEndpoint: string;
  sshUser: string;
  sshPass: string;
  domesticSplitTunnel: boolean;
  beastMode?: boolean;
  deepScan?: boolean;
  viaAether?: boolean;
  proxyEnabled?: boolean;
  proxyMode?: 'system' | 'custom';
  proxyHost?: string;
  proxyPort?: number;
  proxyUseAuth?: boolean;
  proxyUsername?: string;
  proxyPassword?: string;
  proxyDomain?: string;
}

export interface ParsedProxyUri {
  scheme: 'vless' | 'vmess' | 'trojan' | 'ss' | 'anytls' | 'snell' | 'wireguard' | 'amneziawg' | 'socks' | 'http' | 'xray';
  tag: string;
  host: string;
  port: number;
  idOrPassword: string;
  sni: string;
  network: string;
  security: string;
  path: string;
  wsHost?: string;
  method?: string;
  pbk?: string;
  sid?: string;
  spx?: string;
  serviceName?: string;
  authority?: string;
  extra?: string;
  seed?: string;
  flow?: string;
  mode?: string;
  encryption?: string;
  finalMask?: string;
  dialMode?: string;
  browserDialer?: boolean;
  targetStrategy?: string;
  pcs?: string;
  vcn?: string;
  curve?: string;
  ech?: string;
  echForceQuery?: string;
  fp?: string;
  alpn?: string;
  pqv?: string;
  presharedKey?: string;
  localIp?: string;
  dns?: string;
  mtu?: number;
  reserved?: string;
  jc?: number;
  jmin?: number;
  jmax?: number;
  s1?: number;
  s2?: number;
  h1?: number;
  h2?: number;
  h3?: number;
  h4?: number;
  i1?: string;
  i2?: string;
  i3?: string;
  i4?: string;
  i5?: string;
  socksVersion?: string;
  allowInsecure?: boolean;
  snellVersion?: number;
  snellObfs?: string;
  snellObfsHost?: string;
  snellObfsUri?: string;
  snellUserKey?: string;
  ssPlugin?: string;
  ssUot?: boolean;
  rawConfigText?: string;
  rawXrayJson?: string;
}

export type ConnectionMode = 'vpn' | 'proxy';

export interface ProxyModeSettings {
  connectionMode: ConnectionMode;
  listenIp: string;
  socksPort: number;
  httpPort: number;
  authUser: string;
  authPass: string;
}

export interface LegacyServerInput {
  protocol: 'ikev2';
  name?: string;
  host: string;
  port: number;
  serverIdentity: string;
  username: string;
  psk: string;
  viaAether?: boolean;
  autoCa?: boolean;
}

export interface SavedIkev2ServerItem {
  id: string;
  name: string;
  host: string;
  port: number;
  serverIdentity: string;
  username: string;
  psk: string;
  autoCa?: boolean;
  delayLabel?: string;
}

export interface HardenerOptions {
  regime: ThreatRegime;
  mode: 'xhttp-reality' | 'asymmetric-split' | 'cdn-ech';
  fragmentPackets: boolean;
  randomizeSessionPath: boolean;
  domesticSplitTunnel: boolean;
  customSni: string;
  adBlocker?: boolean;
}

export type SubscriptionStatus = 'active' | 'warning' | 'depleted' | 'expired' | 'unlimited';

export interface V2raySubscriptionUserInfo {
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireUnixSec: number;
}

export interface V2raySubscriptionMetrics {
  usedBytes: number;
  remainingBytes: number | null;
  totalBytes: number | null;
  usagePercent: number | null;
  hasVolumeLimit: boolean;
  hasExpiry: boolean;
  remainingSeconds: number | null;
  status: SubscriptionStatus;
  volumeSummaryLabel: string;
  remainingVolumeLabel: string;
  expiryLabel: string;
  statusLabel: string;
}

export interface V2raySubscriptionItem {
  id: string;
  title: string;
  hasCustomTitle?: boolean;
  url: string;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireUnixSec: number;
  updateIntervalHours?: number;
  updatedAtMs: number;
  uris: string[];
  rawText?: string;
}

export interface FreeV2rayRepo {
  id: string;
  title: string;
  subtitle: string;
  url: string;
}

export interface SafetyGuardrails {
  domesticSplitTunnel: boolean;
  batterySafeQpsCap: number;
  enforceE2eEncryption: boolean;
  nonRootVpnService: boolean;
  killSwitch: boolean;
  adBlocker?: boolean;
  customDnsEnabled?: boolean;
  customDns?: string;
  aiUnlockEnabled?: boolean;
  aiUnlockDns?: string;
  antiAmplification: boolean;
  dnsLeakProtection: boolean;
}

export interface SafetyAuditResult {
  passedCount: number;
  totalChecks: number;
  riskLevel: 'safe' | 'caution' | 'unsafe';
  batteryImpactLabel: string;
  checks: Array<{
    id: string;
    title: string;
    detail: string;
    status: 'pass' | 'warn' | 'fail';
  }>;
}

export type DnsEngineType =
  | 'soar'
  | 'vaydns'
  | 'dnstt'
  | 'saye'
  | 'sayedns'
  | 'noizdns'
  | 'doh'
  | 'soar_ssh'
  | 'vaydns_ssh'
  | 'dnstt_ssh'
  | 'sayedns_ssh';

export type DnsRecordType = '' | 'TXT' | 'CNAME' | 'A' | 'AAAA' | 'MX' | 'NS' | 'SRV' | 'NULL' | 'CAA';

export type DnsTransportType = 'udp' | 'dot' | 'doh';

export interface DnsTunnelProfile {
  id?: string;
  name: string;
  engine: DnsEngineType;
  domain: string;
  pubKey: string;
  dohUrl: string;
  transport?: DnsTransportType;
  recordType?: DnsRecordType;
  resolvers: string[];
  activeResolvers?: string[];
  maxSelectedResolvers?: number;
  qpsPerResolver?: number;
  tcpMode: 'auto' | 'on' | 'only' | 'off' | 'tcp' | 'udp';
  discoveryEnabled: boolean;
  discoveryCountry?: string;
  discoveryList?: 'soar' | 'app' | 'custom';
  discoveryCustom?: string;
  resolverMode?: 'roundrobin' | 'fanout';
  rrSpreadCount?: number;
  dnsttCompat: boolean;
  dnsPayloadSize?: number;
  maxQnameLen?: number;
  maxNumLabels?: number;
  clientIdSize?: number;
  rps?: number;
  idleTimeout?: number;
  keepalive?: number;
  udpTimeout?: number;
  maxAnswer?: number;
  safeQname?: number;
  socksUser?: string;
  socksPass?: string;
  sshEnabled: boolean;
  sshHost: string;
  sshPort: number;
  sshUser: string;
  sshPass?: string;
  sshAuthType?: 'password' | 'key';
  sshPrivKey?: string;
  sshPassphrase?: string;
  rawUri?: string;
}

export interface SavedDnsTunnelProfile extends DnsTunnelProfile {
  id: string;
  transport: DnsTransportType;
  recordType: DnsRecordType;
  activeResolvers: string[];
  maxSelectedResolvers: number;
  qpsPerResolver: number;
}

export interface DnsResolverSearchResult {
  addr: string;
  rttMs: number;
  verified: boolean;
  transport?: DnsTransportType;
  responding?: boolean;
  tcpSupported?: boolean;
  source?: string;
}

export interface BlackoutDnsConfig {
  engine?: DnsEngineType;
  tunnelDomain: string;
  pubKey?: string;
  dohUrl?: string;
  transport?: DnsTransportType;
  recordType?: DnsRecordType;
  tcpMode?: 'auto' | 'on' | 'only' | 'off' | 'tcp' | 'udp';
  useBundledIr?: boolean;
  discoveryCountry?: string;
  discoveryList?: 'soar' | 'app' | 'custom';
  discoveryCustom?: string;
  resolverMode?: 'roundrobin' | 'fanout';
  rrSpreadCount?: number;
  dnsttCompat?: boolean;
  dnsPayloadSize?: number;
  maxQnameLen?: number;
  maxNumLabels?: number;
  clientIdSize?: number;
  rps?: number;
  idleTimeout?: number;
  keepalive?: number;
  udpTimeout?: number;
  maxAnswer?: number;
  safeQname?: number;
  socksUser?: string;
  socksPass?: string;
  sshEnabled?: boolean;
  sshHost?: string;
  sshPort?: number;
  sshUser?: string;
  sshPass?: string;
  sshAuthType?: 'password' | 'key';
  sshPrivKey?: string;
  sshPassphrase?: string;
  resolvers: string[];
  qpsPerResolver: number;
  maxConcurrentPaths: number;
  fallbackTurnRelay: string;
  guardrails: SafetyGuardrails;
}

export interface GithubBuildConfig {
  githubOwner: string;
  githubRepo: string;
  appName: string;
  packageId: string;
  version: string;
  includeAndroidApk: boolean;
  defaultRegime: ThreatRegime;
}

export interface GithubWorkflowRun {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  htmlUrl: string;
  branch: string;
  shortSha: string;
  createdAt: string;
}

export interface GithubReleaseAsset {
  name: string;
  sizeBytes: number;
  downloadUrl: string;
}

export interface GithubActionsStatus {
  repoFullName: string;
  actionsUrl: string;
  releasesUrl: string;
  runs: GithubWorkflowRun[];
  latestRelease: {
    tagName: string;
    name: string;
    htmlUrl: string;
    assets: GithubReleaseAsset[];
  } | null;
  note: string;
}

export interface RepoFileEntry {
  path: string;
  language: string;
  description: string;
  content: string;
  isBase64?: boolean;
}
