export type ThreatRegime = 'normal' | 'severe' | 'blackout';

export type WorkspaceTab = 'warp' | 'hardener' | 'blackout' | 'github';

export interface WarpProfileRequest {
  regime: ThreatRegime;
  endpointIp: string;
  endpointPort: number;
  preferIpv6: boolean;
  enableCryptoSplit: boolean;
  paddingRange: [number, number];
  enableH2Fallback: boolean;
  domesticSplitTunnel: boolean;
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

export interface ParsedProxyUri {
  scheme: 'vless' | 'vmess' | 'trojan' | 'ss';
  tag: string;
  host: string;
  port: number;
  idOrPassword: string;
  sni: string;
  network: string;
  security: string;
  path: string;
  method?: string;
}

export interface LegacyServerInput {
  protocol: 'l2tp' | 'ikev2';
  host: string;
  port: number;
  username: string;
  psk: string;
  bridgeDomain: string;
  bridgePort: number;
}

export interface HardenerOptions {
  regime: ThreatRegime;
  mode: 'xhttp-reality' | 'asymmetric-split' | 'cdn-ech';
  fragmentPackets: boolean;
  randomizeSessionPath: boolean;
  domesticSplitTunnel: boolean;
  customSni: string;
}

export interface SafetyGuardrails {
  domesticSplitTunnel: boolean;
  batterySafeQpsCap: number;
  enforceE2eEncryption: boolean;
  nonRootVpnService: boolean;
  killSwitch: boolean;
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

export interface BlackoutDnsConfig {
  tunnelDomain: string;
  resolvers: string[];
  qpsPerResolver: number;
  maxConcurrentPaths: number;
  fallbackTurnRelay: string;
  guardrails: SafetyGuardrails;
}

export interface GithubBuildConfig {
  appName: string;
  packageId: string;
  version: string;
  includeAndroidApk: boolean;
  includeWindowsExe: boolean;
  includeLinuxBin: boolean;
  includeServerBridge: boolean;
  defaultRegime: ThreatRegime;
}

export interface RepoFileEntry {
  path: string;
  language: string;
  description: string;
  content: string;
}
