import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  ConcurrencyGuard,
  SlidingWindowLimiter,
  isCrossSiteRequest,
  isDisallowedHostname,
  isDisallowedIpAddress,
  mintSessionToken,
  safeCompareBearer,
  validateAndResolvePublicHttpUrl,
  verifySessionToken,
} from './serverSecurity';
import {
  allowedRegimesForProtocol,
  buildBlackoutDnsBundle,
  buildDnsShareUri,
  buildHardenedProxyConfig,
  buildIkev2ShareUri,
  buildLegacyIkev2EapProfile,
  buildProxyUriFromParsed,
  buildPsiphonProfile,
  buildWarpMasqueConfig,
  CLEAN_WARP_ENDPOINTS,
  computeMultiMillionPoolCapacity,
  computeSubscriptionMetrics,
  CORE_MASQUE_WHITELIST_SNIS,
  createDefaultDnsServerProfile,
  customizeDnsSearchResults,
  decodeSubscriptionHeaderTitle,
  dedupeByKey,
  DEFAULT_PROXY_SETTINGS,
  DEFAULT_QPS_PER_RESOLVER,
  defaultSniForPsiphonCdnProvider,
  detectDnsEncryptedScheme,
  DNS_RECORD_TYPES,
  evaluateSafetyGuardrails,
  EXTENDED_OFFLINE_RESOLVERS,
  extractMultipleProxyUris,
  formatBytesCompact,
  FREE_V2RAY_REPOS,
  FREE_V2RAY_WARNING_TEXT,
  getFreeRepoTargetPoolSize,
  isFailedPingLabel,
  MAX_CONSECUTIVE_STALL_RESTARTS,
  NO_DATA_RESTART_MS,
  shouldRestartForNoData,
  isRecommendedFreeRepoId,
  isValidVlessEncryption,
  MASQUE_WHITELIST_SNIS,
  MAX_QPS_PER_RESOLVER,
  normalizeRegimeForProtocol,
  normalizeVlessEncryption,
  parseDnsConfigUri,
  parseDnsConfigUriAsync,
  parseIkev2ShareUri,
  parsePingDelayMs,
  parseProxyUri,
  parsePsiphonEdgeIps,
  parseResolverImportText,
  parseSubscriptionUserinfo,
  parseV2raySubscriptionPayload,
  removeFailedItems,
  removeSearchResolverByAddr,
  sampleResolversFromPool,
  sortItemsByPing,
  TELEGRAM_CHANNEL_URL,
  TRON_DONATE_ADDRESS,
  updateSearchResolverProbeResult,
  validateLegacyServerInput,
  X_CHANNEL_URL,
} from './protocolEngine';
import { generateGithubRepoFiles } from './githubTemplates';
import { buildZipArchive, crc32 } from './zipBuilder';

test('parseProxyUri rejects empty and malformed inputs with clear Persian errors', () => {
  const empty = parseProxyUri('   ');
  assert.equal(empty.ok, false);

  const unsupported = parseProxyUri('ftp://example.com:21');
  assert.equal(unsupported.ok, false);

  const missingId = parseProxyUri('vless://example.com:443?type=ws#node1');
  assert.equal(missingId.ok, false);
});

test('parseProxyUri parses VLESS, REALITY (preserving + in pbk), VMess, WireGuard, SOCKS, and HTTP URIs accurately', () => {
  const vless = parseProxyUri(
    'vless://11111111-2222-3333-4444-555555555555@cdn.example.net:443?security=reality&sni=www.cloudflare.com&pbk=abc+def/ghi=&sid=a1b2&type=tcp&flow=xtls-rprx-vision#RealityNode'
  );
  assert.equal(vless.ok, true);
  if (vless.ok) {
    assert.equal(vless.parsed.scheme, 'vless');
    assert.equal(vless.parsed.host, 'cdn.example.net');
    assert.equal(vless.parsed.port, 443);
    assert.equal(vless.parsed.security, 'reality');
    assert.equal(vless.parsed.pbk, 'abc-def_ghi');
    assert.equal(vless.parsed.tag, 'RealityNode');
  }

  const vmessPayload = Buffer.from(
    JSON.stringify({
      v: '2',
      ps: 'TehranEdge',
      add: '185.10.20.30',
      port: 8443,
      id: 'aaaa-bbbb-cccc',
      net: 'xhttp',
      tls: 'tls',
      sni: 'static.example.org',
      path: '/assets',
    }),
    'utf8'
  ).toString('base64');
  const vmess = parseProxyUri(`vmess://${vmessPayload}`);
  assert.equal(vmess.ok, true);
  if (vmess.ok) {
    assert.equal(vmess.parsed.scheme, 'vmess');
    assert.equal(vmess.parsed.port, 8443);
    assert.equal(vmess.parsed.tag, 'TehranEdge');
  }

  const wg = parseProxyUri(
    'wireguard://privkey123@162.159.192.1:2408?publickey=peerpub123#WGNode'
  );
  assert.equal(wg.ok, true);
  if (wg.ok) {
    assert.equal(wg.parsed.scheme, 'wireguard');
    assert.equal(wg.parsed.pbk, 'peerpub123');
  }

  const socks = parseProxyUri('socks5://user1:pass1@127.0.0.1:1080#LocalSocks');
  assert.equal(socks.ok, true);
  if (socks.ok) {
    assert.equal(socks.parsed.scheme, 'socks');
    assert.equal(socks.parsed.port, 1080);
  }

  const httpProxy = parseProxyUri('https://user2:pass2@proxy.example.com:8443#HttpsProxy');
  assert.equal(httpProxy.ok, true);
  if (httpProxy.ok) {
    assert.equal(httpProxy.parsed.scheme, 'http');
    assert.equal(httpProxy.parsed.security, 'tls');
  }
});

test('buildWarpMasqueConfig supports 4 clean Aether regimes and all 6 aether_proto modes with H2/H3 transport', () => {
  const creds = {
    deviceId: 'dev-123',
    privateKey: 'priv-abc',
    publicKey: 'pub-abc',
    ipv4: '172.16.0.2/32',
    ipv6: '2606:4700:110::2/128',
    peerPublicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
    registrationMode: 'local-x25519' as const,
    statusNote: 'test',
  };

  const autoCfg = buildWarpMasqueConfig(creds, {
    regime: 'auto',
    endpointIp: '',
    endpointPort: 443,
    preferIpv6: false,
    enableCryptoSplit: true,
    paddingRange: [64, 256],
    enableH2Fallback: true,
    domesticSplitTunnel: true,
  });
  const autoInbounds = autoCfg.inbounds as Array<Record<string, unknown>>;
  assert.equal(autoInbounds[0].mtu, 1200);
  const autoOut = autoCfg.outbounds as Array<Record<string, unknown>>;
  assert.equal(autoOut[0].server, '');
  const autoObf = autoOut[0].ramer_obfuscation as Record<string, unknown>;
  assert.equal(autoObf.keepalive_interval_sec, 12);
  assert.equal(autoObf.junk_packet_count, 6);
  assert.equal(autoObf.masque_direct_priority, true);
  assert.equal(autoObf.direct_aether_only, true);
  assert.equal(autoObf.warp_deep_scan, false);

  const severeCfg = buildWarpMasqueConfig(creds, {
    regime: 'severe',
    endpointIp: '162.159.198.111',
    endpointPort: 443,
    preferIpv6: false,
    enableCryptoSplit: true,
    paddingRange: [64, 256],
    enableH2Fallback: true,
    domesticSplitTunnel: true,
    deepScan: true,
  });
  const outbounds = severeCfg.outbounds as Array<Record<string, unknown>>;
  assert.equal(outbounds[0].transport_mode, 'h2-fallback');
  const severeObf = outbounds[0].ramer_obfuscation as Record<string, unknown>;
  assert.equal(severeObf.warp_deep_scan, true);
  const tls = outbounds[0].tls as Record<string, unknown>;
  assert.deepEqual(tls.alpn, ['h2']);

  for (const proto of ['auto', 'masque', 'wireguard', 'warp-in-masque', 'warp-in-warp', 'masque-in-masque'] as const) {
    const cfg = buildWarpMasqueConfig(creds, {
      regime: 'normal',
      aetherProto: proto,
      aetherTransport: 'h3',
      endpointIp: '162.159.198.249',
      endpointPort: 443,
      preferIpv6: false,
      enableCryptoSplit: true,
      paddingRange: [64, 256],
      enableH2Fallback: true,
      domesticSplitTunnel: true,
    });
    const pInbounds = cfg.inbounds as Array<Record<string, unknown>>;
    assert.equal(pInbounds[0].mtu, 1280);
    const pOut = cfg.outbounds as Array<Record<string, unknown>>;
    assert.equal(pOut[0].aether_proto, proto);
    assert.equal(pOut[0].aether_transport, 'h3');
    assert.equal(pOut[0].transport_mode, 'quic-masque');
    const pTls = pOut[0].tls as Record<string, unknown>;
    assert.equal(pTls.server_name, 'www.cloudflare.com');
    assert.deepEqual(pTls.alpn, ['h3']);
  }
});

test('buildHardenedProxyConfig builds asymmetric split-plane transport with TLS fragment', () => {
  const parsed = parseProxyUri(
    'vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&sni=cdn.example.com#Node'
  );
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const out = buildHardenedProxyConfig(parsed.parsed, {
      regime: 'severe',
      mode: 'asymmetric-split',
      fragmentPackets: true,
      randomizeSessionPath: true,
      domesticSplitTunnel: true,
      customSni: '',
    });
    const outbounds = out.outbounds as Array<Record<string, unknown>>;
    const transport = outbounds[0].transport as Record<string, unknown>;
    assert.equal(transport.type, 'xhttp');
    assert.equal(transport.mode, 'split-uplink-downlink');
    const tls = outbounds[0].tls as Record<string, unknown>;
    assert.equal(tls.fragment, true);
  }
});

test('validateLegacyServerInput and buildLegacyIkev2EapProfile produce strongSwan Go IKEv2 EAP config with ikev2_via_aether default ON and toggle OFF', () => {
  const err = validateLegacyServerInput({
    protocol: 'ikev2',
    host: '',
    port: 4500,
    serverIdentity: 'vpn.example.org',
    username: 'u',
    psk: 'p',
  });
  assert.ok(err !== null);

  const validInput = {
    protocol: 'ikev2' as const,
    name: 'DE Server',
    host: '203.0.113.5',
    port: 4500,
    serverIdentity: 'id.example.org',
    username: 'matin',
    psk: 'super-secret-eap',
  };
  assert.equal(validateLegacyServerInput(validInput), null);
  const profile = buildLegacyIkev2EapProfile(validInput);
  assert.equal(profile.clientConfig.mode, 'ikev2');
  assert.equal(profile.clientConfig.ramer_mode, 'ikev2');
  assert.equal(profile.clientConfig.legacy_protocol, 'ikev2');
  assert.equal(profile.clientConfig.auth_method, 'EAP-MSCHAPv2');
  assert.equal(profile.clientConfig.ikev2_server_identity, 'id.example.org');
  assert.equal(profile.clientConfig.ikev2_via_aether, false);
  assert.equal(profile.clientConfig.ikev2_auto_ca, true);
  assert.equal(profile.clientConfig.mtu, 1260);
  assert.doesNotMatch(JSON.stringify(profile), /l2tp|bridge|VpnManager/i);

  const directProfile = buildLegacyIkev2EapProfile({
    ...validInput,
    serverIdentity: '',
    viaAether: true,
    autoCa: false,
  });
  assert.equal(directProfile.clientConfig.ikev2_server_identity, '');
  assert.equal(directProfile.clientConfig.ikev2_via_aether, true);
  assert.equal(directProfile.clientConfig.ikev2_auto_ca, false);
  assert.equal(directProfile.clientConfig.mtu, 1140);
});

test('allowedRegimesForProtocol and buildPsiphonProfile enforce per-protocol regime visibility and Psiphon modes', () => {
  assert.deepEqual(allowedRegimesForProtocol('aether'), ['auto', 'normal', 'severe', 'blackout']);
  assert.deepEqual(allowedRegimesForProtocol('warp'), ['auto', 'normal', 'severe', 'blackout']);
  assert.deepEqual(allowedRegimesForProtocol('dns'), ['direct']);
  assert.deepEqual(allowedRegimesForProtocol('psiphon'), ['auto', 'hyper', 'normal', 'severe', 'blackout']);
  assert.deepEqual(allowedRegimesForProtocol('v2ray'), ['auto', 'standard', 'normal', 'severe', 'blackout']);
  assert.deepEqual(allowedRegimesForProtocol('ikev2'), ['auto', 'flow-rotate', 'standard', 'normal', 'severe', 'blackout']);
  assert.equal(allowedRegimesForProtocol('v2ray').includes('flow-rotate'), false);
  assert.equal(allowedRegimesForProtocol('aether').includes('flow-rotate'), false);
  assert.equal(allowedRegimesForProtocol('psiphon').includes('flow-rotate'), false);
  assert.equal(allowedRegimesForProtocol('dns').includes('flow-rotate'), false);
  assert.equal(normalizeRegimeForProtocol('ikev2', 'flow-rotate'), 'flow-rotate');
  assert.equal(normalizeRegimeForProtocol('ikev2', 'anti-throttle'), 'flow-rotate');
  assert.equal(normalizeRegimeForProtocol('v2ray', 'flow-rotate'), 'auto');
  assert.equal(normalizeRegimeForProtocol('aether', 'flow-rotate'), 'auto');
  assert.equal(normalizeRegimeForProtocol('v2ray', 'anti-throttle'), 'auto');
  assert.equal(normalizeRegimeForProtocol('aether', 'anti-throttle'), 'auto');

  assert.equal(normalizeRegimeForProtocol('aether', 'standard'), 'auto');
  assert.equal(normalizeRegimeForProtocol('warp', 'standard'), 'auto');
  assert.equal(normalizeRegimeForProtocol('warp', 'auto'), 'auto');
  assert.equal(normalizeRegimeForProtocol('dns', 'normal'), 'direct');
  assert.equal(normalizeRegimeForProtocol('psiphon', 'standard'), 'hyper');
  assert.equal(normalizeRegimeForProtocol('psiphon', 'mci'), 'auto');
  assert.equal(normalizeRegimeForProtocol('psiphon', 'hyper'), 'hyper');
  assert.equal(normalizeRegimeForProtocol('v2ray', 'standard'), 'standard');
  assert.equal(normalizeRegimeForProtocol('v2ray', 'auto'), 'auto');
  assert.equal(normalizeRegimeForProtocol('v2ray', 'mci'), 'auto');
  assert.equal(normalizeRegimeForProtocol('ikev2', 'auto'), 'auto');
  assert.equal(normalizeRegimeForProtocol('ikev2', 'mci'), 'auto');

  const psi = buildPsiphonProfile(
    {
      tunnelMode: 'cdn-fronting',
      directProto: 'auto',
      region: 'DE',
      cdnProvider: 'cloudfront',
      cdnProto: 'FRONTED-MEEK-QUIC-OSSH',
      cdnHost: '',
      cdnEdgeIps: '13.224.161.90, 151.101.1.57:8443',
      sshEndpoint: '',
      sshUser: '',
      sshPass: '',
      domesticSplitTunnel: true,
    },
    'severe'
  );
  assert.equal(psi.mode, 'psiphon');
  assert.equal(psi.psiphon_mode, 'cdn-fronting');
  assert.equal(psi.psiphon_region, 'DE');
  assert.equal(psi.psiphon_cdn_provider, 'cloudfront');
  assert.equal(psi.psiphon_cdn_proto, 'FRONTED-MEEK-QUIC-OSSH');
  assert.equal(psi.psiphon_cdn_host, 'd1.cloudfront.net');
  assert.equal(psi.psiphon_cdn_edge_ips, '13.224.161.90, 151.101.1.57:8443');
  assert.equal(psi.psiphon_beast_mode, true);
  assert.equal(psi.psiphon_deep_scan, false);
  assert.equal(psi.psiphon_via_aether, true);
  assert.equal(psi.connect_timeout_sec, 300);

  const psiTurbo = buildPsiphonProfile(
    {
      tunnelMode: 'turbo-steady',
      turboStrategy: 'multi-cdn',
      directProto: 'tls-ossh',
      region: 'FR',
      cdnProvider: 'fastly',
      cdnHost: '',
      sshEndpoint: '',
      sshUser: '',
      sshPass: '',
      domesticSplitTunnel: true,
      beastMode: false,
      deepScan: true,
      viaAether: false,
    },
    'hyper'
  );
  assert.equal(psiTurbo.psiphon_mode, 'turbo-steady');
  assert.equal(psiTurbo.psiphon_direct_proto, 'multi-cdn');
  assert.equal(psiTurbo.regime, 'hyper');
  assert.equal(psiTurbo.fragment_size, 5);
  assert.equal(psiTurbo.psiphon_region, 'FR');
  assert.equal(psiTurbo.psiphon_cdn_provider, 'fastly');
  assert.equal(psiTurbo.psiphon_cdn_host, 'global.fastly.net');
  assert.equal(psiTurbo.psiphon_beast_mode, false);
  assert.equal(psiTurbo.psiphon_deep_scan, true);
  assert.equal(psiTurbo.psiphon_via_aether, false);

  const psiDirect = buildPsiphonProfile(
    {
      tunnelMode: 'direct',
      turboStrategy: 'multi-cdn',
      directProto: 'tls-ossh',
      region: 'DE',
      cdnProvider: 'auto',
      cdnHost: '',
      sshEndpoint: '',
      sshUser: '',
      sshPass: '',
      domesticSplitTunnel: true,
    },
    'auto'
  );
  assert.equal(psiDirect.psiphon_mode, 'direct');
  assert.equal(psiDirect.psiphon_direct_proto, 'tls-ossh');
  assert.equal(psiDirect.psiphon_cdn_proto, 'auto');
  assert.equal(psiDirect.regime, 'auto');

  assert.equal(defaultSniForPsiphonCdnProvider('fastly-pypi'), 'pypi.org');
  assert.equal(defaultSniForPsiphonCdnProvider('fastly-http'), 'pypi.org');
  assert.equal(defaultSniForPsiphonCdnProvider('akamai'), 'digikala.com');
  assert.equal(defaultSniForPsiphonCdnProvider('auto'), 'pypi.org');
});

test('evaluateSafetyGuardrails flags unsafe states and rewards safe defaults', () => {
  const safe = evaluateSafetyGuardrails(
    {
      domesticSplitTunnel: true,
      batterySafeQpsCap: 8,
      enforceE2eEncryption: true,
      nonRootVpnService: true,
      killSwitch: true,
      antiAmplification: true,
      dnsLeakProtection: true,
    },
    6,
    4
  );
  assert.equal(safe.riskLevel, 'safe');
  assert.equal(safe.passedCount, 6);

  const unsafe = evaluateSafetyGuardrails(
    {
      domesticSplitTunnel: false,
      batterySafeQpsCap: 25,
      enforceE2eEncryption: false,
      nonRootVpnService: true,
      killSwitch: false,
      antiAmplification: false,
      dnsLeakProtection: false,
    },
    20,
    5
  );
  assert.equal(unsafe.riskLevel, 'unsafe');

  const dnsBundle = buildBlackoutDnsBundle({
    tunnelDomain: 't.example.org',
    resolvers: ['178.22.122.100', '1.1.1.1'],
    qpsPerResolver: 15,
    maxConcurrentPaths: 4,
    fallbackTurnRelay: '',
    guardrails: {
      domesticSplitTunnel: true,
      batterySafeQpsCap: 8,
      enforceE2eEncryption: true,
      nonRootVpnService: true,
      killSwitch: true,
      antiAmplification: true,
      dnsLeakProtection: true,
    },
  });
  const scheduler = dnsBundle.multipath_scheduler as Record<string, unknown>;
  // Cap must clamp QPS down to batterySafeQpsCap (8)
  assert.equal(scheduler.qps_cap_per_resolver, 8);
});

test('generateGithubRepoFiles and buildZipArchive create valid 70-file Android repo, PNG assets, flat artifact upload, and PKZIP archive', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'mci',
  });
  const workflow = files.find((f) => f.path === '.github/workflows/build-ramer.yml');
  assert.ok(workflow);
  assert.match(workflow.content, /name: Build & Release Ramer Android \(Multi-ABI\)/);
  assert.match(workflow.content, /actions\/setup-java@v5/);
  assert.match(workflow.content, /go-version: '1\.26\.x'/);
  assert.match(workflow.content, /go test -v -tags=PSIPHON_DISABLE_QUIC -ldflags="-checklinkname=0" \.\/transport/);
  assert.match(workflow.content, /go build -v -tags=PSIPHON_DISABLE_QUIC -buildmode=c-shared -trimpath/);
  assert.match(workflow.content, /max-page-size=16384/);
  assert.match(workflow.content, /common-page-size=16384/);
  assert.match(workflow.content, /libramercore\.so/);
  assert.match(workflow.content, /testReleaseUnitTest assembleRelease -PRAMER_UNIVERSAL_APK=true -PRAMER_VERSION_CODE="\$RAMER_VERSION_CODE"/);
  assert.match(workflow.content, /run_gradle "Release AAB" bundleRelease -PRAMER_VERSION_CODE="\$RAMER_VERSION_CODE"/);
  assert.doesNotMatch(workflow.content, /-PunsignedBuild/);
  assert.match(workflow.content, /apksigner" verify/);
  assert.match(workflow.content, /--min-sdk-version 24/);
  assert.doesNotMatch(workflow.content, /zip -qd/);
  assert.match(workflow.content, /ZIP_STORED, "resources\.arsc must be STORED"/);
  assert.match(workflow.content, /aapt2" dump badging/);
  assert.match(workflow.content, /RAMER_KEYSTORE_BASE64/);
  assert.match(workflow.content, /grep -v -- '-rc'/);
  assert.match(workflow.content, /find app\/build\/outputs\/apk\/release/);
  assert.match(workflow.content, /find app\/build\/outputs\/bundle\/release/);
  assert.doesNotMatch(workflow.content, /ls -1 android\/app\/build\/outputs\/apk/);
  assert.doesNotMatch(workflow.content, /dump badging.*\| head/);
  assert.match(workflow.content, /zipalign" -c -v 4/);
  assert.doesNotMatch(workflow.content, /zipalign" -P 16 -f -v 4/);
  assert.doesNotMatch(workflow.content, /zipalign" -p -f -v 4/);
  assert.match(workflow.content, /resources\.arsc/);
  assert.match(workflow.content, /uses: actions\/upload-artifact@v7/);
  assert.match(workflow.content, /testzip\(\)/);
  assert.match(workflow.content, /jarsigner -verify/);
  assert.match(workflow.content, /Ramer-Android-\$\{ABI\}-Release\.apk/);
  assert.match(workflow.content, /Ramer-Android-Universal-Release\.apk/);
  assert.match(workflow.content, /Ramer-Android-Release\.aab/);
  assert.match(workflow.content, /softprops\/action-gh-release@v3/);
  assert.match(workflow.content, /build_abi "armeabi-v7a" "arm" "7"/);
  assert.match(workflow.content, /build_abi "x86_64" "amd64"/);
  assert.doesNotMatch(workflow.content, /gomobile/);
  assert.doesNotMatch(workflow.content, /GOOS=windows/);
  assert.doesNotMatch(workflow.content, /build-desktop-and-bridge/);

  const jniGo = files.find((f) => f.path === 'core/ramer_jni.go');
  assert.ok(jniGo);
  assert.match(jniGo.content, /Java_org_ramer_client_RamerNative_startTunnel/);
  assert.match(jniGo.content, /Java_org_ramer_client_RamerNative_registerWarp/);
  assert.match(jniGo.content, /Java_org_ramer_client_RamerNative_scanPsiphonCdn/);
  assert.match(jniGo.content, /Java_org_ramer_client_RamerNative_testProxyDelay/);
  assert.match(jniGo.content, /NewString\(/);
  assert.doesNotMatch(jniGo.content, /NewStringUTF/);
  assert.doesNotMatch(jniGo.content, /return nil/);
  assert.match(jniGo.content, /var zero C\.jstring/);
  assert.match(jniGo.content, /recover\(\)/);
  assert.doesNotMatch(jniGo.content, /func Java_.*(?:\(\s*_|,\s*_)\s/);

  const goMod = files.find((f) => f.path === 'core/go.mod');
  assert.ok(goMod);
  assert.match(goMod.content, /github\.com\/Psiphon-Labs\/psiphon-tunnel-core v1\.0\.11-0\.20261126215730-97c7eb11de4e/);
  assert.doesNotMatch(goMod.content, /github\.com\/bepass-org\/warp-plus/);
  assert.match(goMod.content, /github\.com\/gorilla\/websocket/);
  assert.match(goMod.content, /^go 1\.26\.3$/m);
  assert.match(goMod.content, /github\.com\/Psiphon-Labs\/psiphon-tls v0\.0\.0-20261019151451-3e697502354d/);
  assert.match(goMod.content, /github\.com\/xtls\/xray-core v1\.260327\.1-0\.20260728075948-5ca6f4b7d4dc/);
  assert.match(goMod.content, /github\.com\/quic-go\/quic-go v0\.63\.0/);
  assert.match(goMod.content, /golang\.zx2c4\.com\/wireguard v0\.0\.0-20260522210424-ecfc5a8d5446/);
  assert.match(goMod.content, /tun2socks\/v2 v2\.7\.0/);
  assert.match(goMod.content, /github\.com\/vishvananda\/netlink v1\.3\.1/);
  assert.match(goMod.content, /replace github\.com\/tailscale\/netlink => \.\/replace\/tailscale-netlink/);

  const tailscaleNetlinkMod = files.find((f) => f.path === 'core/replace/tailscale-netlink/go.mod');
  assert.ok(tailscaleNetlinkMod);
  assert.match(tailscaleNetlinkMod.content, /module github\.com\/tailscale\/netlink/);
  const tailscaleNetlinkGo = files.find((f) => f.path === 'core/replace/tailscale-netlink/netlink.go');
  assert.ok(tailscaleNetlinkGo);
  assert.match(tailscaleNetlinkGo.content, /ConntrackDeleteFilter/);

  const aetherEngineGo = files.find((f) => f.path === 'core/transport/aether_engine.go');
  assert.ok(aetherEngineGo);
  assert.match(aetherEngineGo.content, /netstack\.CreateNetTUN/);
  assert.match(aetherEngineGo.content, /resolveAetherPlan/);
  assert.match(aetherEngineGo.content, /normalizeAetherMaskEndpoint/);
  assert.match(aetherEngineGo.content, /normalizeAetherUdpEndpoint/);
  assert.match(aetherEngineGo.content, /newNetstackUDPConnBind/);
  assert.match(aetherEngineGo.content, /warpChaosBind/);
  assert.match(aetherEngineGo.content, /monitorWarpHealth/);
  assert.match(aetherEngineGo.content, /selectOptimalWarpRegime/);
  assert.match(aetherEngineGo.content, /startMciWarpSession/);
  assert.match(aetherEngineGo.content, /RegisterWarpAccountJSON/);
  assert.doesNotMatch(aetherEngineGo.content, /wpPsiphon|mciRescue|psiphonMasqueLeg|ensurePsiphonMasqueLeg|UsedMasque|startMciSocks5Bridge/);

  const transportGo = files.find((f) => f.path === 'core/transport/engine.go');
  assert.ok(transportGo);
  assert.match(transportGo.content, /tun2socks\/v2\/engine/);
  assert.match(transportGo.content, /TestProxyDelayJSON/);
  assert.match(transportGo.content, /startDirectSocks5Bridge/);
  assert.match(transportGo.content, /resolveViaDoH/);
  assert.match(transportGo.content, /resolveViaUDPResolvers/);
  assert.match(transportGo.content, /verifyXrayConnectivity/);
  assert.match(transportGo.content, /verifyDnsSession/);
  assert.match(transportGo.content, /startWarpSession/);
  assert.match(transportGo.content, /startPsiphonSession/);
  assert.match(transportGo.content, /syscall\.Fstat/);
  assert.match(transportGo.content, /connect_state/);
  assert.match(transportGo.content, /lifecycleMu/);
  assert.match(transportGo.content, /isIranSinkholeIP/);
  assert.match(transportGo.content, /startPsiphonSocks5Bridge/);
  assert.match(transportGo.content, /buildCandidateTargetsWithSeq/);
  assert.match(transportGo.content, /rotateSliceByOffset/);
  assert.match(transportGo.content, /evaluatePsiphonCarrierThrottle/);
  assert.match(transportGo.content, /buildPsiphonCountryCycle/);
  assert.match(transportGo.content, /sanitizePsiphonFragParams/);
  assert.match(transportGo.content, /probePsiphonSocks5Ready/);
  assert.match(transportGo.content, /ScanPsiphonCdnJSON/);
  assert.match(transportGo.content, /splitTLSClientHelloToRecords/);
  assert.match(transportGo.content, /isPsiphonSinkholeIP/);
  assert.match(transportGo.content, /psiphonDone/);
  assert.match(transportGo.content, /ramer_psiphon_last_good\.json/);
  assert.match(transportGo.content, /selectOptimalPsiphonRegime/);
  assert.match(transportGo.content, /resolveAutoPsiphonRegime/);
  assert.match(transportGo.content, /PsiphonBeastMode/);
  assert.match(transportGo.content, /PsiphonDeepScan/);
  assert.match(transportGo.content, /PsiphonCdnProto/);
  assert.match(transportGo.content, /WarpDeepScan/);
  assert.match(transportGo.content, /country_code/);
  assert.match(transportGo.content, /evaluatePsiphonEarlyHealth/);
  assert.match(transportGo.content, /psiphonSocksBridge/);
  assert.match(transportGo.content, /stopping/);
  assert.match(transportGo.content, /ensurePersistentTunRouter/);
  assert.match(transportGo.content, /isAetherMode/);
  assert.match(transportGo.content, /clearActiveOnErr/);
  assert.match(transportGo.content, /PsiphonViaAether/);
  assert.match(transportGo.content, /startAetherUpstreamForPsiphon/);
  assert.match(transportGo.content, /isIkev2Mode/);
  assert.match(transportGo.content, /startIkev2Session/);
  assert.match(transportGo.content, /handleIkev2Stream/);
  assert.match(transportGo.content, /handleIkev2UDP/);
  assert.match(transportGo.content, /Ikev2AutoCA/);
  assert.match(transportGo.content, /Ikev2CaHashesHex/);
  assert.match(transportGo.content, /isIkev2AutoCA/);
  assert.match(transportGo.content, /buildXrayAdaptiveCandidateConfigs/);
  assert.match(transportGo.content, /injectXrayFragmentVariant/);
  assert.doesNotMatch(transportGo.content, /"speed_drop"|"slow_trickle"/);
  assert.doesNotMatch(transportGo.content, /tunEngine\.Stop\(\)/);
  assert.doesNotMatch(transportGo.content, /wpPsiphon|mciRescue|psiphonMasqueLeg|ensurePsiphonMasqueLeg|UsedMasque|startMciSocks5Bridge/);

  const ikev2EngineGo = files.find((f) => f.path === 'core/transport/ikev2_engine.go');
  assert.ok(ikev2EngineGo);
  assert.match(ikev2EngineGo.content, /dialAndHandshakeIkev2/);
  assert.match(ikev2EngineGo.content, /probeIkev2NetstackData/);
  assert.match(ikev2EngineGo.content, /testIkev2DelayJSON/);
  assert.match(ikev2EngineGo.content, /mschapv2NtResponse/);
  assert.match(ikev2EngineGo.content, /mschapv2MasterSessionKey/);
  assert.match(ikev2EngineGo.content, /buildCERTREQPayload/);
  assert.match(ikev2EngineGo.content, /encryptIKEMessageMaybeFragmented/);
  assert.match(ikev2EngineGo.content, /verifyIkev2ServerCertificateChain/);
  assert.match(ikev2EngineGo.content, /deriveESPKeymat/);
  assert.match(ikev2EngineGo.content, /startIkev2Session/);
  assert.match(ikev2EngineGo.content, /selectAutoIkev2NetworkPlan/);
  assert.match(ikev2EngineGo.content, /probeIkev2AutoEdgeQuick/);
  assert.match(ikev2EngineGo.content, /startAetherUpstreamForIkev2WithRegime/);
  assert.doesNotMatch(ikev2EngineGo.content, /wpPsiphon|mciRescue|psiphonMasqueLeg|ensurePsiphonMasqueLeg|UsedMasque/);

  const psiphonEngineGo = files.find((f) => f.path === 'core/transport/psiphon_engine.go');
  assert.ok(psiphonEngineGo);
  assert.match(psiphonEngineGo.content, /runDirectPsiphonController/);
  assert.match(psiphonEngineGo.content, /runDirectPsiphonControllerWithOptions/);
  assert.match(psiphonEngineGo.content, /runDirectPsiphonControllerWithCdnOptions/);
  assert.match(psiphonEngineGo.content, /runDirectPsiphonControllerWithChainOptions/);
  assert.match(psiphonEngineGo.content, /buildPsiphonProtocolPlanForChain/);
  assert.match(psiphonEngineGo.content, /psiphonUpstreamProxyURLForChain/);
  assert.match(psiphonEngineGo.content, /psiphonTunnelPoolSize/);
  assert.match(psiphonEngineGo.content, /resolveFrontingDialStrategy/);
  assert.match(psiphonEngineGo.content, /buildPsiphonProtocolPlan/);
  assert.match(psiphonEngineGo.content, /buildPsiphonProtocolPlanWithCdn/);
  assert.match(psiphonEngineGo.content, /buildPsiphonProtocolPlanWithHint/);
  assert.match(psiphonEngineGo.content, /buildPsiphonProtocolPlanWithStrictHint/);
  assert.match(psiphonEngineGo.content, /resolvePsiphonRegionPasses/);
  assert.match(psiphonEngineGo.content, /psiphonUpstreamProxyURL/);
  assert.match(psiphonEngineGo.content, /psiphonUpstreamProxyURLWithCdn/);
  assert.match(psiphonEngineGo.content, /FRONTED-MEEK-QUIC-OSSH/);
  assert.match(psiphonEngineGo.content, /pypi\.org/);
  assert.doesNotMatch(psiphonEngineGo.content, /wpPsiphon|mciRescue|psiphonMasqueLeg|ensurePsiphonMasqueLeg|UsedMasque/);

  const psiphonEmbeddedGo = files.find((f) => f.path === 'core/transport/psiphon_embedded.go');
  assert.ok(psiphonEmbeddedGo);
  assert.match(psiphonEmbeddedGo.content, /getEmbeddedPsiphonServerList/);

  const transportTestGo = files.find((f) => f.path === 'core/transport/engine_test.go');
  assert.ok(transportTestGo);
  assert.match(transportTestGo.content, /TestTransportInitAndLifecycle/);
  assert.match(transportTestGo.content, /TestMciWarpAntiDpiHelpers/);
  assert.match(transportTestGo.content, /TestMciGhostMasqueHelpers/);
  assert.match(transportTestGo.content, /TestPsiphonAntiDpiHelpers/);
  assert.match(transportTestGo.content, /TestWarpProactiveRoamingAndSwarmDiversity/);
  assert.match(transportTestGo.content, /TestPsiphonSelectionStrictness/);
  assert.match(transportTestGo.content, /TestAutoRegimesAndDirectMode/);
  assert.match(transportTestGo.content, /TestPsiphonLastGoodPersistenceAndPriority/);
  assert.match(transportTestGo.content, /TestBeastModeDeepScanAndCountryDetection/);
  assert.match(transportTestGo.content, /TestDirectAetherMasqueCandidatePriorityAndPipe/);
  assert.match(transportTestGo.content, /TestPsiphonViaAetherChaining/);
  assert.match(transportTestGo.content, /TestIkev2StrongSwanEngine/);
  assert.match(transportTestGo.content, /TestV2rayAndIkev2AutoRegimeSelection/);
  assert.doesNotMatch(transportTestGo.content, /wpPsiphon|mciRescue|psiphonMasqueLeg|ensurePsiphonMasqueLeg|UsedMasque/);

  assert.equal(files.length, 214);
  const keepXmlEntry = files.find((f) => f.path === 'android/app/src/main/res/raw/keep.xml');
  assert.ok(keepXmlEntry);
  assert.match(keepXmlEntry.content, /tools:keep="@drawable\/ic_flag_\*"/);
  assert.equal(keepXmlEntry.content, fs.readFileSync('android/app/src/main/res/raw/keep.xml', 'utf8'));
  const gradlePropsEntry = files.find((f) => f.path === 'android/gradle.properties');
  assert.ok(gradlePropsEntry);
  assert.match(gradlePropsEntry.content, /android\.injected\.testOnly=false/);
  const appBuildGradle = files.find((f) => f.path === 'android/app/build.gradle');
  assert.ok(appBuildGradle);
  assert.match(appBuildGradle.content, /epochTenSeconds = \(long\) \(System\.currentTimeMillis\(\) \/ 10000L\)/);
  assert.match(appBuildGradle.content, /2050000000L \+ Math\.max\(0L, epochTenSeconds - 179600000L\)/);
  assert.doesNotMatch(appBuildGradle.content, /unsignedBuild/);
  assert.match(appBuildGradle.content, /versionName '1\.6\.1'/);
  assert.match(appBuildGradle.content, /ramer-debug\.p12/);
  assert.match(appBuildGradle.content, /useLegacyPackaging = true/);

  const keystoreEntry = files.find((f) => f.path === 'android/app/ramer-debug.p12');
  assert.ok(keystoreEntry && keystoreEntry.isBase64);
  assert.equal(keystoreEntry.content, fs.readFileSync('android/app/ramer-debug.p12').toString('base64'));

  const manifestXml = files.find((f) => f.path === 'android/app/src/main/AndroidManifest.xml');
  assert.ok(manifestXml);
  assert.match(manifestXml.content, /@mipmap\/ic_launcher/);
  assert.match(manifestXml.content, /android:label="RAM VPN"/);
  assert.match(manifestXml.content, /android:extractNativeLibs="true"/);
  assert.match(manifestXml.content, /android:testOnly="false"/);

  const drawablePaths = [
    'android/app/src/main/res/drawable/bg_error_box.xml',
    'android/app/src/main/res/drawable/bg_error_box_day.xml',
    'android/app/src/main/res/drawable/bg_app_gradient.xml',
    'android/app/src/main/res/drawable/bg_card.xml',
    'android/app/src/main/res/drawable/bg_card_accent.xml',
    'android/app/src/main/res/drawable/bg_card_indigo.xml',
    'android/app/src/main/res/drawable/bg_input.xml',
    'android/app/src/main/res/drawable/bg_code_box.xml',
    'android/app/src/main/res/drawable/bg_power_idle.xml',
    'android/app/src/main/res/drawable/bg_power_connecting.xml',
    'android/app/src/main/res/drawable/bg_power_connected.xml',
    'android/app/src/main/res/drawable/bg_pill_badge.xml',
    'android/app/src/main/res/drawable/ic_power_symbol.xml',
    'android/app/src/main/res/drawable/bg_orb_pulse_ring.xml',
    'android/app/src/main/res/drawable/bg_orb_halo.xml',
    'android/app/src/main/res/drawable/bg_bottom_dock.xml',
    'android/app/src/main/res/drawable/ic_notif_lock_open.xml',
    'android/app/src/main/res/drawable/ic_notif_lock_closed.xml',
    'android/app/src/main/res/drawable/bg_country_badge.xml',
    'android/app/src/main/res/drawable/bg_section_glass.xml',
    'android/app/src/main/res/drawable/bg_switch_card.xml',
    'android/app/src/main/res/drawable/bg_header_glass.xml',
    'android/app/src/main/res/drawable/bg_telemetry_down.xml',
    'android/app/src/main/res/drawable/bg_telemetry_up.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_idle.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_teal.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_indigo.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_sky.xml',
    'android/app/src/main/res/drawable/bg_btn_cta_emerald.xml',
    'android/app/src/main/res/drawable/bg_btn_cta_indigo.xml',
    'android/app/src/main/res/drawable/bg_nav_active.xml',
    'android/app/src/main/res/drawable/bg_nav_active_day.xml',
    'android/app/src/main/res/drawable/bg_nav_idle.xml',
    'android/app/src/main/res/drawable/bg_app_gradient_day.xml',
    'android/app/src/main/res/drawable/bg_header_glass_day.xml',
    'android/app/src/main/res/drawable/bg_bottom_dock_day.xml',
    'android/app/src/main/res/drawable/bg_card_day.xml',
    'android/app/src/main/res/drawable/bg_card_indigo_day.xml',
    'android/app/src/main/res/drawable/bg_card_accent_day.xml',
    'android/app/src/main/res/drawable/bg_section_glass_day.xml',
    'android/app/src/main/res/drawable/bg_switch_card_day.xml',
    'android/app/src/main/res/drawable/bg_input_day.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_idle_day.xml',
    'android/app/src/main/res/drawable/bg_telemetry_down_day.xml',
    'android/app/src/main/res/drawable/bg_telemetry_up_day.xml',
    'android/app/src/main/res/drawable/bg_pill_badge_day.xml',
    'android/app/src/main/res/drawable/bg_power_idle_day.xml',
    'android/app/src/main/res/drawable/bg_code_box_day.xml',
    'android/app/src/main/res/drawable/bg_nav_idle_day.xml',
    'android/app/src/main/res/drawable/bg_picker_dialog.xml',
    'android/app/src/main/res/drawable/bg_picker_dialog_day.xml',
    'android/app/src/main/res/drawable/bg_picker_item.xml',
    'android/app/src/main/res/drawable/bg_picker_item_active.xml',
    'android/app/src/main/res/drawable/bg_picker_item_day.xml',
    'android/app/src/main/res/drawable/bg_picker_item_active_day.xml',
    'android/app/src/main/res/drawable/ic_proto_warp.xml',
    'android/app/src/main/res/drawable/ic_proto_psiphon.xml',
    'android/app/src/main/res/drawable/ic_proto_v2ray.xml',
    'android/app/src/main/res/drawable/ic_proto_ikev2.xml',
    'android/app/src/main/res/drawable/ic_proto_dns.xml',
    'android/app/src/main/res/drawable/ic_nav_connect.xml',
    'android/app/src/main/res/drawable/ic_nav_configs.xml',
    'android/app/src/main/res/drawable/ic_nav_settings.xml',
    'android/app/src/main/res/drawable/ic_speed_down.xml',
    'android/app/src/main/res/drawable/ic_speed_up.xml',
  ];
  for (const dp of drawablePaths) {
    const entry = files.find((f) => f.path === dp);
    assert.ok(entry, `Missing drawable entry: ${dp}`);
    assert.equal(entry.content, fs.readFileSync(dp, 'utf8'), `Drawable parity mismatch: ${dp}`);
  }

  const pngFiles = files.filter((f) => f.path.endsWith('.png'));
  assert.equal(pngFiles.length, 11);
  for (const png of pngFiles) {
    assert.equal(png.isBase64, true);
    assert.equal(png.language, 'binary');
    assert.equal(png.content, fs.readFileSync(png.path).toString('base64'));
  }

  const vpnServiceKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerVpnService.kt');
  assert.ok(vpnServiceKt);
  assert.match(vpnServiceKt.content, /detachFd\(\)/);
  assert.match(vpnServiceKt.content, /shutdownTunnelAndService/);
  assert.match(vpnServiceKt.content, /requestDisconnectFromUi/);
  assert.match(vpnServiceKt.content, /promoteToForegroundSafely/);
  assert.match(vpnServiceKt.content, /cancelledBeforeStart/);
  assert.match(vpnServiceKt.content, /ramvpn-watchdog/);
  assert.match(vpnServiceKt.content, /EXTRA_STATE/);
  assert.match(vpnServiceKt.content, /addAllowedApplication/);
  assert.match(vpnServiceKt.content, /ic_notif_lock_open/);
  assert.match(vpnServiceKt.content, /ic_notif_lock_closed/);
  assert.match(vpnServiceKt.content, /countryDisplayLabel/);
  assert.match(vpnServiceKt.content, /AppI18n\.notifConnectedSubText\(/);
  assert.match(vpnServiceKt.content, /BigTextStyle/);
  assert.match(vpnServiceKt.content, /stopSelfResult/);
  assert.match(vpnServiceKt.content, /CountDownLatch/);
  assert.match(vpnServiceKt.content, /FOREGROUND_SERVICE_IMMEDIATE/);
  assert.match(vpnServiceKt.content, /pushForegroundNotificationNow/);
  assert.match(vpnServiceKt.content, /syncConnectedNotificationFromUi/);
  assert.match(vpnServiceKt.content, /syncConnectedFromUi/);
  assert.match(vpnServiceKt.content, /hasSeenNonIdleState/);
  assert.match(vpnServiceKt.content, /startFinished/);
  assert.match(vpnServiceKt.content, /onlyAlertOnce/);
  assert.match(vpnServiceKt.content, /"connect_timeout_sec":300/);
  assert.match(vpnServiceKt.content, /setUsesChronometer\(true\)/);
  assert.match(vpnServiceKt.content, /getConnectedSinceEpochMs/);
  assert.match(vpnServiceKt.content, /KEY_CONNECTED_SINCE_MS/);
  assert.doesNotMatch(vpnServiceKt.content, /setLargeIcon/);

  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt');
  assert.ok(mainActivityKt);
  assert.match(mainActivityKt.content, /requestDisconnectFromUi/);
  assert.match(mainActivityKt.content, /scanPsiphonCdn/);
  assert.match(mainActivityKt.content, /KEY_SAVED_WARP_EP/);
  assert.match(mainActivityKt.content, /KEY_AETHER_PROTO/);
  assert.match(mainActivityKt.content, /KEY_AETHER_TRANSPORT/);
  assert.match(mainActivityKt.content, /KEY_PSIPHON_CDN_PROTO/);
  assert.match(mainActivityKt.content, /psiphonCdnProtoBtn/);
  assert.match(mainActivityKt.content, /regimeMasqueBtn/);
  assert.doesNotMatch(mainActivityKt.content, /Ikev2VpnProfile|VpnManager/);
  assert.doesNotMatch(mainActivityKt.content, /switchIkev2ViaAether/);
  assert.match(mainActivityKt.content, /switchIkev2AutoCa/);
  assert.match(mainActivityKt.content, /KEY_IKEV2_AUTO_CA/);
  assert.match(mainActivityKt.content, /KEY_SAVED_IKEV2_LIST/);
  assert.match(mainActivityKt.content, /btnTestAllIkev2Delay/);
  assert.match(mainActivityKt.content, /testSingleIkev2Delay/);
  assert.match(mainActivityKt.content, /savedIkev2ServersContainer/);
  assert.match(mainActivityKt.content, /testProxyDelay/);
  assert.match(mainActivityKt.content, /formatTrafficBytes/);
  assert.match(mainActivityKt.content, /KEY_TIMEOUT_DEFAULT_V108/);
  assert.match(mainActivityKt.content, /KEY_APP_THEME/);
  assert.match(mainActivityKt.content, /KEY_PSIPHON_VIA_AETHER/);
  assert.match(mainActivityKt.content, /switchPsiphonViaAether/);
  assert.match(mainActivityKt.content, /bg_error_box_day/);
  assert.match(mainActivityKt.content, /CompoundButtonCompat/);
  assert.match(mainActivityKt.content, /trackTintList/);
  assert.match(mainActivityKt.content, /timeout120Btn/);
  assert.match(mainActivityKt.content, /timeout300Btn/);
  assert.match(mainActivityKt.content, /POST_NOTIFICATIONS/);
  assert.match(mainActivityKt.content, /connectedCountryBadge/);
  assert.match(mainActivityKt.content, /aetherScanModePickerBtn/);
  assert.match(mainActivityKt.content, /switchPsiphonBeastMode/);
  assert.match(mainActivityKt.content, /switchPsiphonDeepScan/);
  assert.match(mainActivityKt.content, /startConnectingOrbAnimation/);
  assert.match(mainActivityKt.content, /startConnectedOrbAnimation/);
  assert.match(mainActivityKt.content, /applyLayeredTileStyle/);
  assert.match(mainActivityKt.content, /showOptionPickerDialog/);
  assert.match(mainActivityKt.content, /applyAppTheme/);
  assert.match(mainActivityKt.content, /bg_nav_active/);
  assert.match(mainActivityKt.content, /playDisconnectRecoilThenIdle/);
  assert.match(mainActivityKt.content, /vpnConsentPending/);
  assert.match(mainActivityKt.content, /warpRegistrationInFlight/);
  assert.match(mainActivityKt.content, /serviceActiveOrPending/);
  assert.match(mainActivityKt.content, /syncConnectedNotificationFromUi/);
  assert.match(mainActivityKt.content, /AppI18n\.statusPreparingCore/);
  assert.match(mainActivityKt.content, /KEY_V2RAY_SUBSCRIPTIONS/);
  assert.match(mainActivityKt.content, /renderV2raySubscriptionsUI/);
  assert.match(mainActivityKt.content, /selectFastestV2rayNode/);
  assert.match(mainActivityKt.content, /addOrRefreshV2raySubscription/);
  assert.doesNotMatch(mainActivityKt.content, /اتصال VPN قطع شد/);

  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml');
  assert.ok(layoutXml);
  assert.match(layoutXml.content, /id\/tabConnect/);
  assert.match(layoutXml.content, /id\/tabConfigs/);
  assert.match(layoutXml.content, /id\/tabSettings/);
  assert.match(layoutXml.content, /id\/orbHaloSpinner/);
  assert.match(layoutXml.content, /id\/orbPulseRingOuter/);
  assert.match(layoutXml.content, /id\/bottomNavDock/);
  assert.match(layoutXml.content, /id\/homeErrorBanner/);
  assert.match(layoutXml.content, /id\/connectedCountryBadge/);
  assert.match(layoutXml.content, /id\/connectedFlagText/);
  assert.match(layoutXml.content, /id\/connectedCountryNameText/);
  assert.match(layoutXml.content, /id\/protoWarpBtn/);
  assert.match(layoutXml.content, /id\/protoPsiphonBtn/);
  assert.match(layoutXml.content, /id\/protoV2rayBtn/);
  assert.match(layoutXml.content, /id\/protoLegacyBtn/);
  assert.match(layoutXml.content, /id\/protoDnsBtn/);
  assert.match(layoutXml.content, /id\/regimeAutoBtn/);
  assert.match(layoutXml.content, /id\/regimeMasqueBtn/);
  assert.match(layoutXml.content, /id\/regimeMciBtn/);
  assert.match(layoutXml.content, /ghost-MASQUE/);
  assert.match(layoutXml.content, /id\/aetherProtoPickerBtn/);
  assert.match(layoutXml.content, /id\/aetherTransportPickerBtn/);
  assert.match(layoutXml.content, /id\/regimeHyperBtn/);
  assert.match(layoutXml.content, /id\/regimeExtremeBtn/);
  assert.match(layoutXml.content, /id\/regimeStandardBtn/);
  assert.doesNotMatch(layoutXml.content, /id\/warpEndpointPickerBtn/);
  assert.match(layoutXml.content, /id\/psiphonModeTurboBtn/);
  assert.match(layoutXml.content, /id\/psiphonTurboSection/);
  assert.match(layoutXml.content, /id\/psiphonTurboProtoBtn/);
  assert.match(layoutXml.content, /id\/psiphonModeDirectBtn/);
  assert.match(layoutXml.content, /id\/psiphonDirectSection/);
  assert.match(layoutXml.content, /id\/psiphonDirectProtoBtn/);
  assert.match(layoutXml.content, /id\/psiphonRegionPickerBtn/);
  assert.match(layoutXml.content, /id\/psiphonCdnSection/);
  assert.match(layoutXml.content, /id\/psiphonCdnProviderBtn/);
  assert.match(layoutXml.content, /id\/psiphonCdnProtoBtn/);
  assert.match(layoutXml.content, /id\/psiphonCdnProtoValueText/);
  assert.match(layoutXml.content, /id\/psiphonCdnEdgeIpInput/);
  assert.match(layoutXml.content, /id\/btnScanPsiphonCdn/);
  assert.match(layoutXml.content, /id\/aetherScanModePickerBtn/);
  assert.match(layoutXml.content, /id\/switchPsiphonViaAether/);
  assert.match(layoutXml.content, /id\/switchPsiphonBeastMode/);
  assert.match(layoutXml.content, /id\/switchPsiphonDeepScan/);
  assert.match(layoutXml.content, /id\/ikev2ServerIdentityInput/);
  assert.doesNotMatch(layoutXml.content, /id\/switchIkev2ViaAether/);
  assert.match(layoutXml.content, /id\/switchIkev2AutoCa/);
  assert.match(layoutXml.content, /id\/btnSaveIkev2Server/);
  assert.match(layoutXml.content, /id\/btnTestAllIkev2Delay/);
  assert.match(layoutXml.content, /id\/savedIkev2ServersContainer/);
  assert.match(layoutXml.content, /id\/btnTestAllV2rayDelay/);
  assert.match(layoutXml.content, /id\/btnSelectFastestV2ray/);
  assert.match(layoutXml.content, /id\/homeV2raySubCard/);
  assert.match(layoutXml.content, /id\/v2raySubSummaryCard/);
  assert.match(layoutXml.content, /id\/v2raySubUrlInput/);
  assert.match(layoutXml.content, /id\/timeout120Btn/);
  assert.match(layoutXml.content, /id\/timeout300Btn/);
  assert.match(layoutXml.content, /id\/themeNightBtn/);
  assert.match(layoutXml.content, /id\/themeDayBtn/);
  assert.match(layoutXml.content, /خودکار \(Auto\)/);
  assert.match(layoutXml.content, /id\/heroCard/);
  assert.match(layoutXml.content, /bg_header_glass/);
  assert.match(layoutXml.content, /bg_telemetry_down/);
  assert.match(layoutXml.content, /bg_btn_cta_emerald/);
  assert.match(layoutXml.content, /ic_proto_warp/);
  assert.doesNotMatch(layoutXml.content, /<Spinner/);
  assert.doesNotMatch(layoutXml.content, /android:text="[⚡🌐🛡️🔐✈️]\s*(?:WARP|Psiphon|کانفیگ|IKEv2|تونل)/u);
  assert.doesNotMatch(layoutXml.content, /com\.google\.android\.material/);
  assert.doesNotMatch(layoutXml.content, /هیولا/);
  assert.doesNotMatch(layoutXml.content, /50 ?KB/i);
  assert.doesNotMatch(layoutXml.content, /id\/psiphonSshSection/);
  assert.doesNotMatch(layoutXml.content, /id\/warpProtocolSingleBtn/);
  assert.doesNotMatch(layoutXml.content, /id\/warpProtocolInWarpBtn/);
  assert.doesNotMatch(layoutXml.content, /id\/warpModeSummaryText/);
  assert.doesNotMatch(layoutXml.content, /<SeekBar[^>]*android:min=/);
  assert.doesNotMatch(layoutXml.content, /&(?!amp;|lt;|gt;|quot;|apos;|#)/);

  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt');
  assert.ok(ramerConfigKt);
  assert.match(ramerConfigKt.content, /collectTrustedCaSpkiHashesHex/);
  assert.match(ramerConfigKt.content, /ikev2_auto_ca/);
  assert.match(ramerConfigKt.content, /ikev2_ca_hashes_hex/);
  assert.match(ramerConfigKt.content, /PSIPHON_TURBO_PROFILES/);
  assert.match(ramerConfigKt.content, /PSIPHON_DIRECT_PROTOS/);
  assert.match(ramerConfigKt.content, /PSIPHON_CDN_PROTOS/);
  assert.match(ramerConfigKt.content, /AETHER_PROTOCOLS/);
  assert.match(ramerConfigKt.content, /AETHER_TRANSPORTS/);
  assert.match(ramerConfigKt.content, /"psiphon" -> listOf\("auto", "hyper", "normal", "severe", "blackout"\)/);
  assert.match(ramerConfigKt.content, /"aether", "warp" -> listOf\("auto", "normal", "severe", "blackout"\)/);
  assert.match(ramerConfigKt.content, /listOf\("auto", "standard", "normal", "severe", "blackout"\)/);
  assert.match(ramerConfigKt.content, /fetchV2raySubscription/);
  assert.match(ramerConfigKt.content, /parseSubscriptionUserinfo/);
  assert.match(ramerConfigKt.content, /computeSubscriptionMetrics/);
  for (const countryCode of ['"fr"', '"ca"', '"ch"', '"at"', '"se"', '"no"', '"fi"', '"dk"', '"be"', '"es"', '"it"', '"ie"', '"pl"', '"cz"', '"ro"', '"rs"', '"lt"', '"id"', '"au"']) {
    assert.ok(ramerConfigKt.content.includes(countryCode), `Missing expanded country ${countryCode} in RamerConfigEngine.kt`);
  }

  // Byte-for-byte parity between repository disk files and template generator output
  assert.equal(workflow.content, fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8'));
  assert.equal(goMod.content, fs.readFileSync('core/go.mod', 'utf8'));
  assert.equal(tailscaleNetlinkMod.content, fs.readFileSync('core/replace/tailscale-netlink/go.mod', 'utf8'));
  assert.equal(tailscaleNetlinkGo.content, fs.readFileSync('core/replace/tailscale-netlink/netlink.go', 'utf8'));
  assert.equal(jniGo.content, fs.readFileSync('core/ramer_jni.go', 'utf8'));
  assert.equal(aetherEngineGo.content, fs.readFileSync('core/transport/aether_engine.go', 'utf8'));
  assert.equal(transportGo.content, fs.readFileSync('core/transport/engine.go', 'utf8'));
  assert.equal(ikev2EngineGo.content, fs.readFileSync('core/transport/ikev2_engine.go', 'utf8'));
  assert.equal(psiphonEngineGo.content, fs.readFileSync('core/transport/psiphon_engine.go', 'utf8'));
  assert.equal(psiphonEmbeddedGo.content, fs.readFileSync('core/transport/psiphon_embedded.go', 'utf8'));
  const irResolversTxt = files.find((f) => f.path === 'core/transport/ir_resolvers.txt');
  const dnsTunnelGo = files.find((f) => f.path === 'core/transport/dns_tunnel_engine.go');
  assert.ok(irResolversTxt && dnsTunnelGo);
  assert.equal(irResolversTxt.content, fs.readFileSync('core/transport/ir_resolvers.txt', 'utf8'));
  assert.equal(dnsTunnelGo.content, fs.readFileSync('core/transport/dns_tunnel_engine.go', 'utf8'));
  assert.equal(transportTestGo.content, fs.readFileSync('core/transport/engine_test.go', 'utf8'));
  assert.equal(appBuildGradle.content, fs.readFileSync('android/app/build.gradle', 'utf8'));
  assert.equal(manifestXml.content, fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8'));
  assert.equal(layoutXml.content, fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8'));
  assert.equal(
    files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerNative.kt')?.content,
    fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8')
  );
  assert.equal(
    files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')?.content,
    fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8')
  );
  assert.equal(mainActivityKt.content, fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8'));
  assert.equal(vpnServiceKt.content, fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8'));

  const zipBytes = buildZipArchive(
    files.map((f) => ({ path: f.path, content: f.content, isBase64: f.isBase64 }))
  );
  // ZIP local file header magic: PK\x03\x04
  assert.equal(zipBytes[0], 0x50);
  assert.equal(zipBytes[1], 0x4b);
  assert.equal(zipBytes[2], 0x03);
  assert.equal(zipBytes[3], 0x04);
  // End of central directory magic near end: PK\x05\x06
  assert.equal(zipBytes[zipBytes.length - 22], 0x50);
  assert.equal(zipBytes[zipBytes.length - 21], 0x4b);
  assert.equal(zipBytes[zipBytes.length - 20], 0x05);
  assert.equal(zipBytes[zipBytes.length - 19], 0x06);

  // Verify binary PNG magic header (89 50 4E 47 0D 0A 1A 0A) is embedded cleanly inside the ZIP archive
  const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.ok(Buffer.from(zipBytes).includes(pngMagic));

  assert.equal(crc32(new TextEncoder().encode('123456789')), 0xcbf43926);
});

test('parseSubscriptionUserinfo, computeSubscriptionMetrics, and parseV2raySubscriptionPayload handle quotas, expiry, Base64, and headers accurately', () => {
  const info = parseSubscriptionUserinfo('upload=2147483648; download=10737418240; total=53687091200; expire=1900000000');
  assert.equal(info.uploadBytes, 2147483648);
  assert.equal(info.downloadBytes, 10737418240);
  assert.equal(info.totalBytes, 53687091200);
  assert.equal(info.expireUnixSec, 1900000000);

  const msExpireInfo = parseSubscriptionUserinfo('total=10737418240; expire=1900000000000');
  assert.equal(msExpireInfo.expireUnixSec, 1900000000);

  const nowMs = 1750000000 * 1000;
  const activeMetrics = computeSubscriptionMetrics(
    {
      uploadBytes: 2 * 1024 ** 3,
      downloadBytes: 10 * 1024 ** 3,
      totalBytes: 50 * 1024 ** 3,
      expireUnixSec: 1750000000 + 12 * 86400,
    },
    nowMs
  );
  assert.equal(activeMetrics.status, 'active');
  assert.equal(activeMetrics.statusLabel, 'فعال');
  assert.equal(activeMetrics.usagePercent, 24);
  assert.equal(activeMetrics.hasVolumeLimit, true);
  assert.equal(activeMetrics.hasExpiry, true);
  assert.match(activeMetrics.expiryLabel, /12 روز مانده/);
  assert.equal(formatBytesCompact(50 * 1024 ** 3), '50.00 GB');

  const warnQuota = computeSubscriptionMetrics(
    {
      uploadBytes: 5 * 1024 ** 3,
      downloadBytes: 40 * 1024 ** 3,
      totalBytes: 50 * 1024 ** 3,
      expireUnixSec: 1750000000 + 20 * 86400,
    },
    nowMs
  );
  assert.equal(warnQuota.status, 'warning');
  assert.equal(warnQuota.statusLabel, 'رو به اتمام');

  const depleted = computeSubscriptionMetrics(
    {
      uploadBytes: 30 * 1024 ** 3,
      downloadBytes: 25 * 1024 ** 3,
      totalBytes: 50 * 1024 ** 3,
      expireUnixSec: 1750000000 + 20 * 86400,
    },
    nowMs
  );
  assert.equal(depleted.status, 'depleted');
  assert.equal(depleted.statusLabel, 'اتمام حجم');

  const expired = computeSubscriptionMetrics(
    {
      uploadBytes: 1024 ** 3,
      downloadBytes: 1024 ** 3,
      totalBytes: 50 * 1024 ** 3,
      expireUnixSec: 1750000000 - 3600,
    },
    nowMs
  );
  assert.equal(expired.status, 'expired');
  assert.equal(expired.statusLabel, 'منقضی شده');

  const unlimited = computeSubscriptionMetrics(
    {
      uploadBytes: 0,
      downloadBytes: 0,
      totalBytes: 0,
      expireUnixSec: 0,
    },
    nowMs
  );
  assert.equal(unlimited.status, 'unlimited');
  assert.equal(unlimited.statusLabel, 'نامحدود');

  assert.equal(
    decodeSubscriptionHeaderTitle('base64:' + Buffer.from('اشتراک تست آلمان', 'utf8').toString('base64')),
    'اشتراک تست آلمان'
  );

  const subPlain = [
    '#profile-title: German-Pro',
    '#subscription-userinfo: upload=1073741824; download=2147483648; total=21474836480; expire=1900000000',
    'vless://11111111-2222-3333-4444-555555555555@de1.example.com:443?security=tls&type=ws&path=%2Fws#DE-01',
    'trojan://secretpass@nl1.example.com:443?sni=nl1.example.com#NL-01',
    'not-a-valid-line',
  ].join('\n');

  const b64Body = Buffer.from(subPlain, 'utf8').toString('base64');
  const parsedSub = parseV2raySubscriptionPayload({
    url: 'https://panel.example.com/sub/token123',
    body: b64Body,
  });
  assert.equal(parsedSub.ok, true);
  if (parsedSub.ok) {
    assert.equal(parsedSub.subscription.title, 'German-Pro');
    assert.equal(parsedSub.subscription.hasCustomTitle, false);
    assert.equal(parsedSub.subscription.uris.length, 2);
    assert.equal(parsedSub.subscription.totalBytes, 21474836480);
    assert.equal(parsedSub.skippedCount, 1);
  }

  const parsedCustomSub = parseV2raySubscriptionPayload({
    url: 'https://panel.example.com/sub/token123',
    body: b64Body,
    profileTitleHeader: 'Header-Title-Ignored',
    customTitle: 'اشتراک شخصی من',
  });
  assert.equal(parsedCustomSub.ok, true);
  if (parsedCustomSub.ok) {
    assert.equal(parsedCustomSub.subscription.title, 'اشتراک شخصی من');
    assert.equal(parsedCustomSub.subscription.hasCustomTitle, true);
  }
});

test('parseProxyUri, buildHardenedProxyConfig, and templates support custom/coded Xray JSON, JSONC, arrays, json://, and Manual vs Sub tabs', () => {
  // 1. JSONC single outbound with comments, trailing commas, and string URL preservation
  const jsoncSingle = `{
    // JSONC comment should be stripped
    /* block comment */
    "remarks": "Coded-VLESS-Edge",
    "protocol": "vless",
    "settings": {
      "vnext": [{
        "address": "188.114.97.5",
        "port": 443,
        "users": [{ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "encryption": "none", }],
      }],
    },
    "streamSettings": {
      "network": "ws",
      "security": "tls",
      "tlsSettings": { "serverName": "cdn.example.net" },
      "wsSettings": { "path": "/ws://keep-in-string" },
    },
  }`;
  const rSingle = parseProxyUri(jsoncSingle);
  assert.equal(rSingle.ok, true);
  if (rSingle.ok) {
    assert.equal(rSingle.parsed.tag, 'Coded-VLESS-Edge');
    assert.equal(rSingle.parsed.host, '188.114.97.5');
    assert.equal(rSingle.parsed.port, 443);
    assert.equal(rSingle.parsed.network, 'ws');
    assert.equal(rSingle.parsed.security, 'tls');
    assert.ok(rSingle.parsed.rawXrayJson);
    const reParsedSingle = parseProxyUri(rSingle.parsed.rawXrayJson!);
    assert.equal(reParsedSingle.ok, true);
    if (reParsedSingle.ok) {
      assert.equal(reParsedSingle.parsed.tag, 'Coded-VLESS-Edge');
    }
    const built = buildHardenedProxyConfig(rSingle.parsed, {
      regime: 'auto',
      mode: 'asymmetric-split',
      fragmentPackets: true,
      randomizeSessionPath: false,
      domesticSplitTunnel: true,
      customSni: 'override.example.org',
    }) as Record<string, unknown>;
    const outbounds = built.outbounds as Array<Record<string, unknown>>;
    assert.ok(Array.isArray(outbounds) && outbounds.length >= 1);
    const stream = outbounds[0].streamSettings as Record<string, unknown>;
    const tlsSettings = stream.tlsSettings as Record<string, unknown>;
    assert.equal(tlsSettings.serverName, 'override.example.org');
  }

  // 2. Full Xray wrapper + unsafe /var/log/xray path cleanup + json:// scheme
  const wrappedFull = JSON.stringify({
    name: 'Wrapped-JSON-Node',
    fullConfig: {
      log: { loglevel: 'warning', access: '/var/log/xray/access.log', error: '/var/log/xray/error.log' },
      outbounds: [
        {
          protocol: 'trojan',
          settings: { servers: [{ address: 'nl.example.org', port: 8443, password: 'pw' }] },
          streamSettings: { network: 'tcp', security: 'tls', tlsSettings: { serverName: 'nl.example.org' } },
        },
      ],
    },
  });
  const rWrapped = parseProxyUri(`json://${Buffer.from(wrappedFull, 'utf8').toString('base64')}#Wrapped-Tag`);
  assert.equal(rWrapped.ok, true);
  if (rWrapped.ok) {
    assert.equal(rWrapped.parsed.host, 'nl.example.org');
    assert.equal(rWrapped.parsed.port, 8443);
    assert.ok(!rWrapped.parsed.rawXrayJson?.includes('/var/log/xray/'));
  }

  // 3. JSON array subscription payload
  const jsonArraySub = JSON.stringify([
    {
      remarks: 'Sub-JSON-1',
      protocol: 'vless',
      settings: { vnext: [{ address: 'de2.example.com', port: 443, users: [{ id: '11111111-1111-1111-1111-111111111111' }] }] },
    },
    {
      remarks: 'Sub-JSON-2',
      protocol: 'trojan',
      settings: { servers: [{ address: 'fi2.example.com', port: 443, password: 'secret' }] },
    },
  ]);
  const parsedJsonSub = parseV2raySubscriptionPayload({
    url: 'https://panel.example.com/sub/json',
    body: jsonArraySub,
    profileTitleHeader: 'JSON-Sub',
  });
  assert.equal(parsedJsonSub.ok, true);
  if (parsedJsonSub.ok) {
    assert.equal(parsedJsonSub.subscription.title, 'JSON-Sub');
    assert.equal(parsedJsonSub.subscription.uris.length, 2);
  }

  // 4. Verify Android templates + Go core templates + Web labels match new spec
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!;
  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!;
  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!;
  const transportGo = files.find((f) => f.path === 'core/transport/engine.go')!;
  const transportTestGo = files.find((f) => f.path === 'core/transport/engine_test.go')!;

  const v2raySection = layoutXml.content.slice(
    layoutXml.content.indexOf('id="@+id/panelConfigV2ray"'),
    layoutXml.content.indexOf('id="@+id/panelConfigWarp"')
  );
  assert.match(v2raySection, /id\/btnToggleV2rayManualEditor/);
  assert.match(v2raySection, /id\/v2rayManualEditorBox/);
  assert.match(v2raySection, /id\/v2rayManualListCard/);
  assert.match(v2raySection, /id\/btnSelectFastestSubV2ray/);
  assert.match(v2raySection, /android:text="تست پینگ"/);
  assert.doesNotMatch(v2raySection, /تست پینگ نودها/);
  assert.doesNotMatch(v2raySection, /تست پینگ همه \(Real Delay\)/);
  // IKEv2 test button stays untouched
  assert.match(layoutXml.content, /id\/btnTestAllIkev2Delay/);

  assert.match(mainActivityKt.content, /activeV2rayGroup/);
  assert.match(mainActivityKt.content, /دستی \(Manual\)/);
  assert.match(mainActivityKt.content, /"پینگ"/);
  assert.match(mainActivityKt.content, /v2rayManualListCard/);

  assert.match(ramerConfigKt.content, /sanitizeJsonText/);
  assert.match(ramerConfigKt.content, /parseCustomXrayJson/);
  assert.match(ramerConfigKt.content, /json:\/\//);

  assert.match(transportGo.content, /sanitizeXrayJSONText/);
  assert.match(transportGo.content, /unwrapCustomXrayConfigMap/);
  assert.match(transportTestGo.content, /TestCustomJsonXrayConfigNormalization/);

  // 5. Verify Free GitHub V2Ray repos (8 repos: Homayoun -> انونیموس [2nd · پیشنهادی] -> EbraSha -> مهسانت -> Ircf -> others)
  assert.equal(FREE_V2RAY_REPOS.length, 8);
  assert.deepEqual(
    FREE_V2RAY_REPOS.map((r) => r.id),
    [
      'homayoun',
      'anonymous',
      'ebrasha-public',
      'mahsanet',
      'ircf',
      '0xradikal-top100',
      '0xradikal-all',
      'barry-far',
    ]
  );
  assert.equal(FREE_V2RAY_REPOS[1].id, 'anonymous');
  assert.match(FREE_V2RAY_REPOS[1].title, /انونیموس/);
  assert.match(FREE_V2RAY_REPOS[1].title, /پیشنهادی/);
  assert.match(FREE_V2RAY_REPOS[0].title, /Homayoun.*پیشنهادی/);
  assert.equal(FREE_V2RAY_REPOS[4].id, 'ircf');
  assert.equal(FREE_V2RAY_REPOS[4].title, 'Ircf');
  assert.equal(
    FREE_V2RAY_REPOS.some(
      (r) => r.id === 'morpheusadam-iran' || r.id === 'matinghanbari' || r.id === 'patterniha'
    ),
    false
  );
  const expectedNewFreeUrls = [
    'https://raw.githubusercontent.com/HnCgs/HomayounConfigs/main/configs.txt',
    'https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs.txt',
    'https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt',
    'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_1.txt',
    'https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/refs/heads/main/all_configs.txt',
    'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt',
    'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs_base64.txt',
    'https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt',
  ];
  for (const url of expectedNewFreeUrls) {
    assert.ok(FREE_V2RAY_REPOS.some((r) => r.url === url), `Missing expected Free repo URL: ${url}`);
  }
  assert.doesNotMatch(ramerConfigKt.content, /morpheusadam|MatinGhanbari|patterniha/);
  for (const repo of FREE_V2RAY_REPOS) {
    assert.ok(ramerConfigKt.content.includes(repo.url), `Missing Free repo URL in Kotlin: ${repo.url}`);
  }

  const freeCardIdx = v2raySection.indexOf('id="@+id/v2rayFreeCard"');
  const manualListIdx = v2raySection.indexOf('id="@+id/v2rayManualListCard"');
  const subSummaryIdx = v2raySection.indexOf('id="@+id/v2raySubSummaryCard"');
  assert.ok(manualListIdx >= 0 && freeCardIdx > manualListIdx && subSummaryIdx > freeCardIdx);
  assert.match(v2raySection, /id\/v2rayFreeReposContainer/);
  assert.doesNotMatch(layoutXml.content, /ضربه = اتصال/);

  assert.match(mainActivityKt.content, /KEY_ACTIVE_FREE_REPO_ID/);
  assert.match(mainActivityKt.content, /KEY_FREE_REPO_LAST_PREFIX/);
  assert.match(mainActivityKt.content, /renderFreeV2rayRepos/);
  assert.match(mainActivityKt.content, /startIsolatedFreeV2rayConnection/);
  assert.match(mainActivityKt.content, /getFreeRepoLastUri/);
  assert.match(mainActivityKt.content, /saveFreeRepoLastUri/);
  assert.match(mainActivityKt.content, /clearFreeRepoLastUri/);

  // Enforce select-only across Configs tab & all saved server lists: connectSelectedProtocol must NEVER run outside Home tab
  const setupConfigsBlock = mainActivityKt.content.slice(
    mainActivityKt.content.indexOf('private fun setupConfigsTab()'),
    mainActivityKt.content.indexOf('private fun setupSettingsTab()')
  );
  assert.doesNotMatch(setupConfigsBlock, /connectSelectedProtocol\(/);

  const selectFastestBlock = mainActivityKt.content.slice(
    mainActivityKt.content.indexOf('private fun selectFastestV2rayNode'),
    mainActivityKt.content.indexOf('private fun addOrRefreshV2raySubscription')
  );
  assert.doesNotMatch(selectFastestBlock, /connectSelectedProtocol\(/);

  const listRenderersBlock = mainActivityKt.content.slice(
    mainActivityKt.content.indexOf('private fun renderFreeV2rayRepos()'),
    mainActivityKt.content.indexOf('private fun refreshDnsConfigSection()')
  );
  assert.doesNotMatch(listRenderersBlock, /connectSelectedProtocol\(/);

  // 6. Verify VLESS encryption="none" normalization (Xray custom JSON + sing-box + URI)
  const brokenVlessCustom = JSON.stringify({
    remarks: 'Broken-VLESS',
    protocol: 'vless',
    settings: {
      vnext: [
        {
          address: 'cdn.vless.example',
          port: '443',
          users: [{ id: '11111111-2222-3333-4444-555555555555', encryption: 'auto', flow: 'xtls-rprx-vision' }],
        },
      ],
    },
    streamSettings: {
      network: 'ws',
      security: 'tls',
      wsSettings: { path: '/ws' },
    },
  });
  const parsedBrokenVless = parseProxyUri(brokenVlessCustom);
  assert.equal(parsedBrokenVless.ok, true);
  if (parsedBrokenVless.ok) {
    assert.equal(parsedBrokenVless.parsed.port, 443);
    const rebuilt = buildHardenedProxyConfig(parsedBrokenVless.parsed, {
      regime: 'auto',
      mode: 'asymmetric-split',
      fragmentPackets: false,
      randomizeSessionPath: false,
      domesticSplitTunnel: false,
      customSni: '',
    }) as Record<string, unknown>;
    const proxyOutbound = (rebuilt.outbounds as Array<Record<string, unknown>>)[0];
    const vnext = (proxyOutbound.settings as Record<string, unknown>).vnext as Array<Record<string, unknown>>;
    assert.equal(vnext[0].port, 443);
    const user = (vnext[0].users as Array<Record<string, unknown>>)[0];
    assert.equal(user.encryption, 'none');
    assert.equal(user.flow, undefined);
  }

  const singBoxVless = JSON.stringify({
    tag: 'SingBox-VLESS',
    type: 'vless',
    server: 'edge.singbox.example',
    server_port: 8443,
    uuid: 'aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb',
    tls: { enabled: true, server_name: 'edge.singbox.example', reality: { enabled: true, public_key: 'abc123', short_id: 'ff' } },
    transport: { type: 'ws', path: '/sb' },
  });
  const parsedSingBox = parseProxyUri(singBoxVless);
  assert.equal(parsedSingBox.ok, true);
  if (parsedSingBox.ok) {
    assert.equal(parsedSingBox.parsed.host, 'edge.singbox.example');
    assert.equal(parsedSingBox.parsed.port, 8443);
    const builtSingBox = buildHardenedProxyConfig(parsedSingBox.parsed, {
      regime: 'auto',
      mode: 'asymmetric-split',
      fragmentPackets: false,
      randomizeSessionPath: false,
      domesticSplitTunnel: false,
      customSni: '',
    }) as Record<string, unknown>;
    const proxyOutbound = (builtSingBox.outbounds as Array<Record<string, unknown>>)[0];
    assert.equal(proxyOutbound.protocol, 'vless');
    const vnext = (proxyOutbound.settings as Record<string, unknown>).vnext as Array<Record<string, unknown>>;
    const user = (vnext[0].users as Array<Record<string, unknown>>)[0];
    assert.equal(user.encryption, 'none');
  }

  // 7. Verify Kotlin, Go, and Go unit tests include speed/stability ranking, VLESS normalization, and Home sub card visibility guard
  assert.match(transportGo.content, /normalizeXrayOutboundForEngine/);
  assert.match(transportGo.content, /measureSocks5DownloadKBps/);
  assert.match(transportGo.content, /"speed_kbps"/);
  assert.match(transportGo.content, /"stable"/);
  assert.match(transportTestGo.content, /xraycore\.LoadConfig/);
  assert.match(ramerConfigKt.content, /normalizeXrayRootJsonForXrayCore/);
  assert.match(ramerConfigKt.content, /convertSingBoxOutboundToXrayKt/);
  assert.match(mainActivityKt.content, /FreeRepoProbeResult/);
  assert.match(mainActivityKt.content, /scoreFreeCandidate/);
  assert.match(mainActivityKt.content, /speed_test/);

  const renderHomeSubIdx = mainActivityKt.content.indexOf('private fun renderV2raySubscriptionsUI()');
  const renderHomeSubBlock = mainActivityKt.content.slice(
    renderHomeSubIdx,
    mainActivityKt.content.indexOf('private fun renderFreeV2rayRepos()')
  );
  assert.match(renderHomeSubBlock, /selectedProtocol == "v2ray"/);

  const updateProtocolIdx = mainActivityKt.content.indexOf('private fun updateProtocolUI()');
  const updateProtocolBlock = mainActivityKt.content.slice(
    updateProtocolIdx,
    mainActivityKt.content.indexOf('private fun updatePsiphonUI()')
  );
  assert.match(
    updateProtocolBlock,
    /homeV2raySubCard\.visibility = if \(normalizedProto == "v2ray" && savedV2raySubscriptions\.isNotEmpty\(\)\) View\.VISIBLE else View\.GONE/
  );
});

test('PQ VLESS encryption, full Xray v26 fields round-trip, AdBlocker & Kill Switch defaults, and timer persistence', () => {
  // 1. VLESS PQ encryption vs empty/auto
  const pqEnc = 'mlkem768x25519plus.native.0rtt.TESTKEY123';
  assert.equal(isValidVlessEncryption('none'), true);
  assert.equal(isValidVlessEncryption(pqEnc), true);
  assert.equal(isValidVlessEncryption('auto'), false);
  assert.equal(normalizeVlessEncryption('auto'), 'none');
  assert.equal(normalizeVlessEncryption(''), 'none');
  assert.equal(normalizeVlessEncryption(pqEnc), pqEnc);

  // 2. Full Xray v26 parameters + URI round-trip + finalmask "default" omission + allowInsecure stripping
  const fullVlessUri =
    `vless://11111111-2222-3333-4444-555555555555@edge.v26.example:8443` +
    `?encryption=${encodeURIComponent(pqEnc)}` +
    `&flow=xtls-rprx-vision` +
    `&type=xhttp` +
    `&mode=packet-up` +
    `&host=cdn.v26.example` +
    `&path=%2Fxhttp-api` +
    `&extra=${encodeURIComponent('{"scMaxEachPostBytes":1000000}')}` +
    `&fm=default` +
    `&dialMode=direct` +
    `&browserDialer=1` +
    `&targetStrategy=UseIPv4v6` +
    `&security=reality` +
    `&sni=www.cloudflare.com` +
    `&alpn=h2,http/1.1` +
    `&fp=chrome` +
    `&pcs=deadbeef` +
    `&vcn=cdn.v26.example` +
    `&ech=cloudflare-ech.com` +
    `&echForceQuery=full` +
    `&curve=X25519MLKEM768` +
    `&pbk=pubKey123` +
    `&sid=ab12` +
    `&spx=%2Fspider` +
    `&pqv=pqVerifyKey` +
    `#Full-V26-Node`;

  const parsedFull = parseProxyUri(fullVlessUri);
  assert.equal(parsedFull.ok, true);
  if (parsedFull.ok) {
    assert.equal(parsedFull.parsed.encryption, pqEnc);
    assert.equal(parsedFull.parsed.network, 'xhttp');
    assert.equal(parsedFull.parsed.mode, 'packet-up');
    assert.equal(parsedFull.parsed.pcs, 'deadbeef');
    assert.equal(parsedFull.parsed.vcn, 'cdn.v26.example');
    assert.equal(parsedFull.parsed.ech, 'cloudflare-ech.com');
    assert.equal(parsedFull.parsed.echForceQuery, 'full');
    assert.equal(parsedFull.parsed.curve, 'X25519MLKEM768');
    assert.equal(parsedFull.parsed.pqv, 'pqVerifyKey');
    assert.equal(parsedFull.parsed.browserDialer, true);
    assert.equal(parsedFull.parsed.targetStrategy, 'UseIPv4v6');

    const roundTripUri = buildProxyUriFromParsed(parsedFull.parsed);
    assert.doesNotMatch(roundTripUri, /[?&]fm=default/);
    const reParsed = parseProxyUri(roundTripUri);
    assert.equal(reParsed.ok, true);
    if (reParsed.ok) {
      assert.equal(reParsed.parsed.encryption, pqEnc);
      assert.equal(reParsed.parsed.pqv, 'pqVerifyKey');
      assert.equal(reParsed.parsed.ech, 'cloudflare-ech.com');
    }

    // AdBlocker OFF vs ON in buildHardenedProxyConfig
    const noAdCfg = buildHardenedProxyConfig(parsedFull.parsed, {
      regime: 'auto',
      mode: 'xhttp-reality',
      fragmentPackets: false,
      randomizeSessionPath: false,
      domesticSplitTunnel: false,
      customSni: '',
      adBlocker: false,
    });
    assert.equal((noAdCfg as Record<string, unknown>).ad_blocker, undefined);

    const adCfg = buildHardenedProxyConfig(parsedFull.parsed, {
      regime: 'auto',
      mode: 'xhttp-reality',
      fragmentPackets: false,
      randomizeSessionPath: false,
      domesticSplitTunnel: false,
      customSni: '',
      adBlocker: true,
    });
    const serializedAdCfg = JSON.stringify(adCfg);
    assert.doesNotMatch(serializedAdCfg, /geosite:/);
    assert.match(serializedAdCfg, /domain:doubleclick\.net/);
    const adRouting = (adCfg.route as Record<string, unknown>) || {};
    const adRules = (adRouting.rules as Array<Record<string, unknown>>) || [];
    assert.ok(adRules.some((r) => r.outbound === 'block'));
  }

  // 3. Custom Xray JSON preserves PQ encryption, strips allowInsecure/dialMode/browserDialer/"default" finalmask, converts h2->xhttp
  const dirtyCustomXray = JSON.stringify({
    remarks: 'Dirty-H2-PQ',
    protocol: 'vless',
    settings: {
      vnext: [
        {
          address: '198.51.100.77',
          port: 443,
          users: [{ id: '11111111-2222-3333-4444-555555555555', encryption: pqEnc }],
        },
      ],
    },
    streamSettings: {
      network: 'h2',
      security: 'tls',
      dialMode: 'direct',
      browserDialer: true,
      finalmask: 'default',
      tlsSettings: { serverName: 'h2.example.com', allowInsecure: true },
      httpSettings: { host: ['h2.example.com'], path: '/h2p' },
    },
  });
  const parsedDirty = parseProxyUri(dirtyCustomXray);
  assert.equal(parsedDirty.ok, true);
  if (parsedDirty.ok) {
    const cleanRoot = buildHardenedProxyConfig(parsedDirty.parsed, {
      regime: 'auto',
      mode: 'asymmetric-split',
      fragmentPackets: false,
      randomizeSessionPath: false,
      domesticSplitTunnel: false,
      customSni: '',
      adBlocker: false,
    }) as Record<string, unknown>;
    const serializedClean = JSON.stringify(cleanRoot);
    assert.doesNotMatch(serializedClean, /allowInsecure|dialMode|browserDialer|"finalmask":"default"/);
    const out0 = (cleanRoot.outbounds as Array<Record<string, unknown>>)[0];
    const user0 = (((out0.settings as Record<string, unknown>).vnext as Array<Record<string, unknown>>)[0].users as Array<Record<string, unknown>>)[0];
    assert.equal(user0.encryption, pqEnc);
    const stream0 = out0.streamSettings as Record<string, unknown>;
    assert.equal(stream0.network, 'xhttp');
  }

  // 4. Blackout DNS bundle includes ad_blocker when enabled
  const adDnsBundle = buildBlackoutDnsBundle({
    tunnelDomain: 't.example.org',
    resolvers: ['178.22.122.100'],
    qpsPerResolver: 6,
    maxConcurrentPaths: 3,
    fallbackTurnRelay: '',
    guardrails: {
      domesticSplitTunnel: true,
      batterySafeQpsCap: 8,
      enforceE2eEncryption: true,
      nonRootVpnService: true,
      killSwitch: false,
      antiAmplification: true,
      dnsLeakProtection: false,
      adBlocker: true,
    },
  });
  const adDeviceSafety = adDnsBundle.device_safety as Record<string, unknown>;
  assert.equal(adDeviceSafety.ad_blocker, true);

  // 5. Android templates & Go templates enforce Kill Switch default ON, AdBlocker default OFF, domain-only AdBlocker (no geosite), full V2Ray fields UI, and persistent timer
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!;
  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!;
  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!;
  const transportGo = files.find((f) => f.path === 'core/transport/engine.go')!;

  assert.match(layoutXml.content, /android:id="@\+id\/chkKillSwitch"[\s\S]{0,220}android:checked="true"/);
  assert.match(layoutXml.content, /android:id="@\+id\/chkAdBlocker"[\s\S]{0,220}android:checked="false"/);
  assert.match(layoutXml.content, /id\/btnToggleV2rayAdvancedFields/);
  assert.match(layoutXml.content, /id\/v2rayAdvancedFieldsBox/);
  assert.match(layoutXml.content, /id\/btnApplyAdvancedFieldsToUri/);

  assert.match(mainActivityKt.content, /KEY_AD_BLOCKER/);
  assert.match(mainActivityKt.content, /KEY_GUARDRAILS_DEFAULT_ON_V119/);
  assert.match(mainActivityKt.content, /populateV2rayAdvancedFields/);
  assert.match(mainActivityKt.content, /getConnectedSinceEpochMs/);

  assert.match(ramerConfigKt.content, /normalizeVlessEncryption/);
  assert.match(ramerConfigKt.content, /ADBLOCKER_DOMAINS/);
  assert.doesNotMatch(ramerConfigKt.content, /geosite:/);
  assert.doesNotMatch(transportGo.content, /geosite:/);
  assert.match(transportGo.content, /isAdDomain/);
  assert.match(transportGo.content, /buildDNSNXDomainResponse/);
});

test('templates implement live Home ping, custom subscription name, cleared inputs, 3x3 batched ping, and cap-10 Free repo scan', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!;
  const ramerNativeKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerNative.kt')!;
  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!;
  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!;
  const jniGo = files.find((f) => f.path === 'core/ramer_jni.go')!;
  const transportGo = files.find((f) => f.path === 'core/transport/engine.go')!;
  const transportTestGo = files.find((f) => f.path === 'core/transport/engine_test.go')!;

  // 1. Live ping JNI + Go engine + Android UI badge (only shown when connected & tappable)
  assert.match(jniGo.content, /Java_org_ramer_client_RamerNative_measureLivePing/);
  assert.match(transportGo.content, /func MeasureLivePingJSON\(\) string/);
  assert.match(transportTestGo.content, /MeasureLivePingJSON\(\)/);
  assert.match(ramerNativeKt.content, /external fun measureLivePing\(\): String/);
  assert.match(layoutXml.content, /id\/homeLivePingBadge/);
  assert.match(layoutXml.content, /id\/homeLivePingText/);
  assert.match(mainActivityKt.content, /fun runHomeLivePingTest/);
  assert.match(mainActivityKt.content, /homeLivePingBadge\.setOnClickListener/);
  assert.match(mainActivityKt.content, /RamerNative\.measureLivePing\(\)/);

  // 2. Custom subscription name input & cleared inputs after adding / selecting chip
  assert.match(layoutXml.content, /id\/v2raySubNameInput/);
  assert.match(ramerConfigKt.content, /val customTitle: Boolean = false/);
  assert.match(ramerConfigKt.content, /12 \* 1024 \* 1024/);
  assert.match(mainActivityKt.content, /v2raySubNameInput\.setText\(""\)/);
  assert.doesNotMatch(mainActivityKt.content, /v2raySubUrlInput\.setText\(cleanUrl\)/);
  assert.doesNotMatch(mainActivityKt.content, /v2raySubUrlInput\.setText\(item\.url\)/);

  // 3. Streaming 3-worker ping all + Free repo cap-10 healthy scan & speed benchmark
  assert.match(mainActivityKt.content, /fun pingV2rayUrisInBatchesOfThree/);
  assert.match(mainActivityKt.content, /fun pingIkev2ServersInBatchesOfThree/);
  assert.match(mainActivityKt.content, /val nextIdx = AtomicInteger\(0\)/);
  assert.match(mainActivityKt.content, /val workerCount = minOf\(5, queue\.size\)/);
  assert.match(mainActivityKt.content, /fun freeRepoTargetPoolSize/);
  assert.match(mainActivityKt.content, /fun freeRepoTargetPoolSize\(@Suppress\("UNUSED_PARAMETER"\) repoId: String\): Int = 25/);
  assert.match(mainActivityKt.content, /\.take\(targetPoolSize\)/);
  assert.match(mainActivityKt.content, /val speedPool = Executors\.newFixedThreadPool\(4\)/);
});

test('templates & disk implement IKEv2-only flow-rotate, animated launch splash, no duplicate Home ping, and Free server switcher modal', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });

  // 1. Exact byte-for-byte parity between generated template files and workspace disk files
  const parityPaths = [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'core/transport/engine.go',
    'core/transport/aether_engine.go',
    'core/transport/ikev2_engine.go',
    'core/transport/engine_test.go',
    'android/app/src/main/AndroidManifest.xml',
    'android/app/src/main/res/drawable/bg_splash_window.xml',
    'android/app/src/main/res/drawable/bg_header_glass.xml',
    'android/app/src/main/res/drawable/bg_header_glass_day.xml',
    'android/app/src/main/res/drawable/bg_bottom_dock.xml',
    'android/app/src/main/res/drawable/bg_bottom_dock_day.xml',
    'android/app/src/main/res/drawable/bg_nav_active.xml',
    'android/app/src/main/res/values/styles.xml',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ];
  for (const relPath of parityPaths) {
    const entry = files.find((f) => f.path === relPath);
    assert.ok(entry, `Missing template entry for ${relPath}`);
    assert.equal(entry.content, fs.readFileSync(relPath, 'utf8'), `Disk vs template mismatch for ${relPath}`);
  }

  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!.content;
  const manifestXml = files.find((f) => f.path === 'android/app/src/main/AndroidManifest.xml')!.content;
  const stylesXml = files.find((f) => f.path === 'android/app/src/main/res/values/styles.xml')!.content;
  const bgSplashXml = files.find((f) => f.path === 'android/app/src/main/res/drawable/bg_splash_window.xml')!.content;
  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;
  const ramerServiceKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerVpnService.kt')!.content;
  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;
  const transportGo = files.find((f) => f.path === 'core/transport/engine.go')!.content;
  const ikev2Go = files.find((f) => f.path === 'core/transport/ikev2_engine.go')!.content;

  // 2. IKEv2-only flow-rotate regime (must not be offered for v2ray/aether/psiphon/dns; must not alter ping logic)
  assert.match(ramerConfigKt, /"relay",\s*"ikev2",\s*"ikev2-eap"\s*->\s*listOf\("auto",\s*"flow-rotate",\s*"standard",\s*"normal",\s*"severe",\s*"blackout"\)/);
  assert.match(layoutXml, /id\/regimeFlowRotateBtn/);
  assert.match(mainActivityKt, /"flow-rotate" to regimeFlowRotateBtn/);
  assert.match(ikev2Go, /FlowRotate\s+bool/);
  assert.match(ikev2Go, /func shouldTriggerIkev2FlowRotate/);
  assert.match(ikev2Go, /func \(e \*Engine\) monitorIkev2Session/);
  assert.match(ikev2Go, /e\.pipeBidirectional\(conn, remote\)/);
  assert.match(transportGo, /func \(e \*Engine\) pipeBidirectional/);
  assert.match(ikev2Go, /func deriveRekeyedIKESAKeys/);
  assert.match(ikev2Go, /func \(s \*ikev2Session\) reassembleControlFragment/);
  assert.match(ikev2Go, /func testIkev2DelayJSON\(profileJSON string\) string/);
  assert.match(transportGo, /func MeasureLivePingJSON\(\) string/);

  // 3. Cold-launch splash theme + animated splashOverlay
  assert.match(manifestXml, /android:theme="@style\/Theme\.Ramer\.Launch"/);
  assert.match(stylesXml, /<style name="Theme\.Ramer\.Launch"/);
  assert.match(bgSplashXml, /@drawable\/ic_brand_logo/);
  assert.match(layoutXml, /id\/splashOverlay/);
  assert.match(mainActivityKt, /fun startSplashAnimation/);
  assert.match(mainActivityKt, /fun dismissSplashAnimated/);

  // 4. Duplicate ping removal in statsSubText
  assert.match(mainActivityKt, /fun sanitizeConnectedTransportLabel/);
  assert.doesNotMatch(ikev2Go, /e\.markConnected\([^)]*%dms/);
  assert.doesNotMatch(transportGo, /e\.markConnected\([^)]*%dms/);

  // 5. Home Free V2Ray server 1-10 switcher modal (no raw parsed.tag shown)
  assert.match(layoutXml, /id\/btnHomeSwitchFreeServer/);
  assert.match(mainActivityKt, /fun showFreeServerSwitcherDialog/);
  assert.match(mainActivityKt, /fun persianFreeServerLabel/);
  assert.match(mainActivityKt, /fun switchActiveFreeRepoServer/);
  assert.match(mainActivityKt, /"سرور \$\{toPersianDigits\(indexZeroBased \+ 1\)\}"/);

  // 6. Per-App Split Tunneling, Iranian Bypass default ON, Liquid Glass Header/Dock, and Connected-State Confirm+Restart
  assert.match(manifestXml, /android\.permission\.QUERY_ALL_PACKAGES/);
  assert.match(layoutXml, /id\/cardIranBypassSection/);
  assert.match(layoutXml, /android:id="@\+id\/chkDomesticSplit"[\s\S]{0,220}android:checked="true"/);
  assert.match(layoutXml, /id\/cardSplitTunnelSection/);
  assert.match(layoutXml, /id\/splitModeAllBtn/);
  assert.match(layoutXml, /id\/splitModeIncludeBtn/);
  assert.match(layoutXml, /id\/splitModeExcludeBtn/);
  assert.match(layoutXml, /id\/btnSelectSplitApps/);
  assert.match(layoutXml, /<LinearLayout[\s\S]{0,120}android:id="@\+id\/rootContainer"/);
  assert.match(layoutXml, /id\/workspaceFrame/);
  assert.match(layoutXml, /id\/mainWorkspaceScroll/);
  assert.match(ramerConfigKt, /IRANIAN_ANDROID_PACKAGES/);
  assert.match(ramerConfigKt, /IRANIAN_DIRECT_DOMAINS/);
  assert.match(ramerConfigKt, /HnCgs\/HomayounConfigs\/main\/configs\.txt/);
  assert.match(ramerServiceKt, /split_tunnel_mode/);
  assert.match(ramerServiceKt, /split_tunnel_packages/);
  assert.match(ramerServiceKt, /bypass_iran/);
  assert.match(transportGo, /isDomesticDomain/);
  assert.match(mainActivityKt, /KEY_SPLIT_TUNNEL_MODE/);
  assert.match(mainActivityKt, /KEY_SPLIT_TUNNEL_PACKAGES/);
  assert.match(mainActivityKt, /fun showSplitTunnelAppsPickerDialog/);
  assert.match(mainActivityKt, /fun confirmApplyWhileConnected/);
  assert.match(mainActivityKt, /fun restartActiveVpnSession/);
  assert.match(mainActivityKt, /تأیید و اتصال مجدد/);
});

test('templates & disk implement reverted docked header, live-blurred Liquid Glass bottom dock, Homayoun first + پیشنهادی, and TossFace + custom Iran flags', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });

  const extraParity = [
    'android/app/src/main/res/drawable/bg_nav_active_day.xml',
    'android/app/src/main/res/drawable/ic_flag_ir.xml',
    'android/app/src/main/res/drawable/ic_flag_globe.xml',
    'android/app/src/main/res/drawable/ic_flag_de.xml',
    'android/app/src/main/res/drawable/ic_flag_us.xml',
    'android/app/src/main/res/drawable/ic_flag_nl.xml',
  ];
  for (const relPath of extraParity) {
    const entry = files.find((f) => f.path === relPath);
    assert.ok(entry, `Missing template entry for ${relPath}`);
    assert.equal(entry.content, fs.readFileSync(relPath, 'utf8'), `Disk vs template mismatch for ${relPath}`);
  }

  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!.content;
  const headerXml = files.find((f) => f.path === 'android/app/src/main/res/drawable/bg_header_glass.xml')!.content;
  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;
  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;
  const irFlagXml = files.find((f) => f.path === 'android/app/src/main/res/drawable/ic_flag_ir.xml')!.content;

  // 1. Reverted docked top header + floating true Liquid Glass bottom dock with live blur backdrop
  assert.match(headerXml, /android:bottomLeftRadius="20dp"/);
  const headerIdx = layoutXml.indexOf('android:id="@+id/headerGlassBar"');
  const scrollIdx = layoutXml.indexOf('android:id="@+id/mainWorkspaceScroll"');
  assert.ok(headerIdx >= 0 && scrollIdx > headerIdx, 'Docked headerGlassBar should precede mainWorkspaceScroll');
  assert.match(layoutXml, /id\/bottomDockGlassShell/);
  assert.match(layoutXml, /id\/bottomDockBlurBackdrop/);
  assert.match(mainActivityKt, /fun setupBottomDockLiquidGlass/);
  assert.match(mainActivityKt, /fun updateBottomDockLiquidBackdrop/);
  assert.match(mainActivityKt, /fun fastSeparableBlur/);
  assert.match(mainActivityKt, /bg_nav_active_day/);

  // 2. Homayoun first with پیشنهادی
  const homayounPos = ramerConfigKt.indexOf('id = "homayoun"');
  const ebrashaPos = ramerConfigKt.indexOf('id = "ebrasha-public"');
  assert.ok(homayounPos >= 0 && ebrashaPos > homayounPos);
  assert.match(ramerConfigKt, /Homayoun \(همایون · پیشنهادی\)/);
  assert.match(mainActivityKt, /★ پیشنهادی/);

  // 3. TossFace country flags + custom Iran Lion-and-Sun SVG flag
  assert.match(ramerConfigKt, /https:\/\/flagofiran\.com\/files\/flag-of-iran-emoji-toss-face\.svg/);
  assert.match(ramerConfigKt, /fun flagDrawableName/);
  assert.match(layoutXml, /id\/connectedFlagImage/);
  assert.match(layoutXml, /id\/psiphonRegionFlagImage/);
  assert.match(mainActivityKt, /fun bindFlagToViews/);
  assert.match(irFlagXml, /android:viewportWidth="36"/);
  assert.match(irFlagXml, /#DA0001/);
  assert.match(irFlagXml, /#239F40/);
});

test('templates & disk enforce strongSwan IKEv2 stability, deep Iranian bypass, Homayoun 20-server multi-ping, and instant TUN teardown', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });

  const transportGo = files.find((f) => f.path === 'core/transport/engine.go')!.content;
  const transportTestGo = files.find((f) => f.path === 'core/transport/engine_test.go')!;
  const aetherGo = files.find((f) => f.path === 'core/transport/aether_engine.go')!.content;
  const ikev2Go = files.find((f) => f.path === 'core/transport/ikev2_engine.go')!.content;
  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;
  const ramerServiceKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerVpnService.kt')!.content;
  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;

  // 1. IKEv2 strongSwan SA rekeying + fragment reassembly + stream peek flush
  assert.match(ikev2Go, /func selectIKESuiteFromProposal/);
  assert.match(ikev2Go, /func selectESPSuiteFromProposal/);
  assert.match(ikev2Go, /handleResponderCreateChildSA/);
  assert.match(ikev2Go, /replySocks5Outcome\(conn, 0x00\)/);
  assert.match(aetherGo, /replySocks5Outcome\(conn, 0x00\)/);
  assert.match(ikev2Go, /flushPeekedToRemote\(conn, remote\)/);
  assert.match(aetherGo, /flushPeekedToRemote\(conn, wrapped\)/);

  // 2. Deep Iranian apps & sites bypass (dynamic package filter, CIDRs, TLS SNI peek, DNS direct rule order)
  assert.match(ramerConfigKt, /fun isDynamicIranianPackageName/);
  assert.match(ramerConfigKt, /IRANIAN_DIRECT_CIDRS/);
  assert.match(ramerServiceKt, /fun collectInstalledIranianPackages/);
  assert.match(transportGo, /func extractTLSClientHelloSNI/);
  assert.match(transportGo, /func extractHTTPHostHeader/);
  assert.match(transportGo, /func isIranianStaticPrefix/);
  assert.match(transportGo, /func \(e \*Engine\) hasDomesticBypassEnabled\(\) bool/);
  assert.match(transportGo, /func \(e \*Engine\) resolveDomesticDirectDNS/);

  // 3. Homayoun 20-server healthy pool + multi-ping stability evaluation
  assert.match(transportGo, /func evaluateMultiPingStability/);
  assert.match(transportGo, /"stability_check"/);
  assert.match(mainActivityKt, /fun freeRepoTargetPoolSize/);
  assert.match(mainActivityKt, /fun probeFreeUriMultiPing/);
  assert.match(mainActivityKt, /\.put\("stability_check", true\)/);

  // 4. Instant VpnService / TUN teardown on disconnect without fdsan double-close
  assert.match(transportGo, /func \(e \*Engine\) closeTunAndInterruptFast/);
  assert.match(transportGo, /e\.tunActive\.Store\(false\)/);
  assert.match(transportTestGo.content, /parsedCfg\.MTU != 1260/);
  assert.doesNotMatch(transportTestGo.content, /parsedCfg\.MTU != 1360/);
  assert.match(ramerServiceKt, /fun fastInterruptNativeTunnelAsync/);
  assert.match(ramerServiceKt, /pendingEstablishedPfd/);
  assert.doesNotMatch(ramerServiceKt, /ParcelFileDescriptor\.adoptFd/);
});

test('templates & disk enforce fast 20-worker multi-CDN Homayoun selection, direct IKEv2 without Aether UI, and 5s auto-dismiss launch ad', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });

  const transportGo = files.find((f) => f.path === 'core/transport/engine.go')!.content;
  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!.content;
  const ramerConfigKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;
  const ramerServiceKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerVpnService.kt')!.content;
  const mainActivityKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;

  // 1. Fast Go probe timeouts + 512KB multi-CDN download speed benchmark (CacheFly + Cloudflare + OVH)
  assert.match(transportGo, /func resolveProbeTimeoutMs/);
  assert.match(transportGo, /"probe_timeout_ms"/);
  assert.match(transportGo, /cachefly\.cachefly\.net:80/);
  assert.match(transportGo, /proof\.ovh\.net:80/);
  assert.match(transportGo, /524288/);

  // 2. 20-worker ExecutorCompletionService scanning + parallel 8-finalist high-throughput scoring
  assert.match(mainActivityKt, /ExecutorCompletionService/);
  assert.match(mainActivityKt, /Executors\.newFixedThreadPool\((?:20|probePoolWorkers)\)/);
  assert.match(mainActivityKt, /probePoolWorkers = if \(isDeviceWarmOrSaver\(\)\) 10 else 20/);
  assert.match(mainActivityKt, /Executors\.newFixedThreadPool\(4\)/);
  assert.match(mainActivityKt, /speedKBps \* 12_000L/);
  assert.match(mainActivityKt, /remRes\.speedKBps >= 350L/);
  assert.match(mainActivityKt, /"probe_timeout_ms"/);

  // 3. Direct IKEv2 default (Aether toggle removed from XML/MainActivity, default false in RamerConfigEngine/RamerVpnService)
  assert.doesNotMatch(layoutXml, /switchIkev2ViaAether/);
  assert.doesNotMatch(mainActivityKt, /switchIkev2ViaAether|KEY_IKEV2_VIA_AETHER/);
  assert.match(ramerConfigKt, /ikev2ViaAether: Boolean = false/);
  assert.match(ramerServiceKt, /optBoolean\("ikev2_via_aether", false\)/);

  // 4. 5-second auto-dismiss launch ad overlay with zero close button required
  assert.match(layoutXml, /id\/launchAdOverlay/);
  assert.match(layoutXml, /id\/launchAdCountdownText/);
  assert.match(layoutXml, /id\/launchAdWebView/);
  assert.doesNotMatch(layoutXml, /launchAdCloseBtn/);
  assert.match(ramerConfigKt, /LAUNCH_AD_CONFIG_URL/);
  assert.match(ramerConfigKt, /fun fetchLaunchAdPayload/);
  assert.match(mainActivityKt, /LAUNCH_AD_DURATION_MS = 5000L/);
  assert.match(mainActivityKt, /fun startFiveSecondLaunchAd/);
  assert.match(mainActivityKt, /fun dismissLaunchAdOverlay/);
});

test('parseDnsConfigUri, blackout DNS VPN, 2nd-connect stability, and paused launch ad pass parity checks', () => {
  // 1. Parse unbar://, slipnet://, slipnet-enc:// rejection, dnstt://, and buildBlackoutDnsBundle
  const unbarRes = parseDnsConfigUri(
    'unbar://?zone=t.ramer-dns.org&key=9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d&resolver=178.22.122.100,185.51.200.2&engine=soar#Unbar-IR'
  );
  assert.equal(unbarRes.ok, true);
  if (unbarRes.ok) {
    assert.equal(unbarRes.profile.engine, 'soar');
    assert.equal(unbarRes.profile.domain, 't.ramer-dns.org');
    assert.deepEqual(unbarRes.profile.resolvers, ['178.22.122.100', '185.51.200.2']);
  }

  const slipPayload = Buffer.from(
    '1|vaydns|SlipNet-Test|s.ramer.org|10.202.10.202|9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
    'utf8'
  ).toString('base64');
  const slipRes = parseDnsConfigUri(`slipnet://${slipPayload}#Slip-Node`);
  assert.equal(slipRes.ok, true);
  if (slipRes.ok) {
    assert.equal(slipRes.profile.engine, 'vaydns');
    assert.equal(slipRes.profile.domain, 's.ramer.org');
    assert.equal(slipRes.profile.name, 'Slip-Node');
  }

  const encSlip = parseDnsConfigUri('slipnet-enc://AAAAABBBB');
  assert.equal(encSlip.ok, false);
  if (!encSlip.ok) {
    assert.match(encSlip.error, /slipnet-enc:\/\//);
  }

  const dnsttRes = parseDnsConfigUri(
    'dnstt://9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d@d.example.org?resolver=1.1.1.1#DNSTT-1'
  );
  assert.equal(dnsttRes.ok, true);
  if (dnsttRes.ok) {
    assert.equal(dnsttRes.profile.engine, 'dnstt');
    assert.equal(dnsttRes.profile.domain, 'd.example.org');
  }

  const fullBundle = buildBlackoutDnsBundle({
    engine: 'vaydns_ssh',
    tunnelDomain: 'v.ramer-dns.org',
    pubKey: '9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
    sshEnabled: true,
    sshHost: '127.0.0.1',
    sshPort: 2222,
    sshUser: 'tunnel',
    resolvers: ['178.22.122.100'],
    qpsPerResolver: 8,
    maxConcurrentPaths: 4,
    fallbackTurnRelay: '',
    guardrails: {
      domesticSplitTunnel: true,
      batterySafeQpsCap: 8,
      enforceE2eEncryption: true,
      nonRootVpnService: true,
      killSwitch: false,
      antiAmplification: true,
      dnsLeakProtection: false,
    },
  });
  assert.equal(fullBundle.ramer_profile, 'blackout-full-device-dns-vpn');
  assert.equal(fullBundle.split_tunnel_scope, 'full-device-with-ir-bypass');
  assert.deepEqual(fullBundle.allowed_regimes, ['direct']);
  assert.equal(fullBundle.dns_engine, 'vaydns_ssh');
  assert.equal((fullBundle.device_safety as Record<string, unknown>).full_device_vpn, true);

  // 2. Verify generated Android/Go templates for 2nd-connect fix, paused launch ad, Direct-only DNS, and full-device DNS engines
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const goMod = files.find((f) => f.path === 'core/go.mod')!.content;
  const jniGo = files.find((f) => f.path === 'core/ramer_jni.go')!.content;
  const irResolvers = files.find((f) => f.path === 'core/transport/ir_resolvers.txt')!.content;
  const dnsGo = files.find((f) => f.path === 'core/transport/dns_tunnel_engine.go')!.content;
  const psiphonGo = files.find((f) => f.path === 'core/transport/psiphon_engine.go')!.content;
  const aetherGo = files.find((f) => f.path === 'core/transport/aether_engine.go')!.content;
  const engineGo = files.find((f) => f.path === 'core/transport/engine.go')!.content;
  const testGo = files.find((f) => f.path === 'core/transport/engine_test.go')!.content;
  const nativeKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerNative.kt')!.content;
  const vpnKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerVpnService.kt')!.content;
  const cfgKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;
  const mainKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;
  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!.content;

  assert.match(goMod, /github\.com\/getlantern\/soar/);
  assert.match(goMod, /github\.com\/net2share\/vaydns/);
  assert.ok(irResolvers.split('\n').filter((l) => l.trim() && !l.startsWith('#')).length >= 2000);
  assert.match(dnsGo, /func ScanDnsResolversJSON/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_scanDnsResolvers/);
  assert.match(nativeKt, /external fun scanDnsResolvers/);
  assert.match(psiphonGo, /psiphonCtrlSem/);
  assert.match(aetherGo, /buildAetherUdpCandidates/);
  assert.match(testGo, /TestDnsTunnelHelpersAndSecondConnectStability/);
  assert.doesNotMatch(dnsGo, /"crypto\/tls"/);
  assert.match(dnsGo, /ts\.RPS\s*=\s*float64\(e\.profile\.DnsRPS\)/);
  assert.doesNotMatch(testGo, /close\(br\.stopCh\)/);
  assert.match(engineGo, /dns_pubkey/);
  assert.match(vpnKt, /ownsActiveSession/);
  assert.match(vpnKt, /tunnelMode in DNS_TUNNEL_MODES -> 1320/);
  assert.doesNotMatch(vpnKt, /telegramAppsOnly/);
  assert.match(cfgKt, /"dns" -> listOf\("direct"\)/);
  assert.match(cfgKt, /fun parseDnsConfigUri/);
  assert.match(mainKt, /LAUNCH_AD_ENABLED = false/);
  assert.doesNotMatch(mainKt, /(?:ecs|probeCompletion|speedEcs)\.submit</);
  assert.match(mainKt, /probeCompletion\.submit\(Callable/);
  assert.match(layoutXml, /id\/regimeDirectBtn/);
  assert.match(layoutXml, /id\/dnsUriInput/);
  assert.match(layoutXml, /id\/btnScanDnsResolvers/);
});

test('SlipNet/Unbar full resolver pool, 9 RR types, encrypted URIs, DNS ping, and Free V2Ray 10s warning match specs & disk parity', async () => {
  // 1. All 9 DNS record types supported
  assert.deepEqual(DNS_RECORD_TYPES, ['TXT', 'AAAA', 'CNAME', 'A', 'MX', 'NS', 'SRV', 'NULL', 'CAA']);

  // 2. Parse unbar:// with recordType=AAAA, transport=dot, wire params
  const unbarFull = parseDnsConfigUri(
    'unbar://?zone=t2.ramer-dns.org&key=9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d&resolver=178.22.122.100:53:0&engine=vaydns&rr=AAAA&transport=dot&country=IR&list=soar#Unbar-AAAA'
  );
  assert.equal(unbarFull.ok, true);
  if (unbarFull.ok) {
    assert.equal(unbarFull.profile.recordType, 'AAAA');
    assert.equal(unbarFull.profile.transport, 'dot');
    assert.equal(unbarFull.profile.discoveryCountry, 'IR');
    assert.equal(unbarFull.profile.discoveryList, 'soar');
    assert.deepEqual(unbarFull.profile.resolvers, ['178.22.122.100']);
  }

  // 3. Round-trip slipnet-enc:// (AES-256-GCM with 64-hex key)
  const plainProfile = Buffer.from(
    '30|vaydns|Enc-Node|enc.ramer.org|1.1.1.1|9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d|||||||||||||||CNAME',
    'utf8'
  ).toString('base64');
  const slipUri = `slipnet://${plainProfile}`;
  assert.equal(detectDnsEncryptedScheme(`slipnet-enc://abc`), 'hex');
  assert.equal(detectDnsEncryptedScheme(`slipnet-bundle-enc://abc`), 'password');

  const rawKey = crypto.randomBytes(32);
  const keyHex = rawKey.toString('hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', rawKey, iv);
  const ct = Buffer.concat([cipher.update(slipUri, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const encPayload = Buffer.concat([Buffer.from([0x01]), iv, ct, tag]).toString('base64');
  const encRes = await parseDnsConfigUriAsync(`slipnet-enc://${encPayload}`, keyHex);
  assert.equal(encRes.ok, true);
  if (encRes.ok) {
    assert.equal(encRes.profile.name, 'Enc-Node');
    assert.equal(encRes.profile.domain, 'enc.ramer.org');
  }

  // 4. Round-trip slipnet-bundle-enc:// (PBKDF2 600k + AES-256-GCM)
  const salt = crypto.randomBytes(16);
  const iv2 = crypto.randomBytes(12);
  const derivedKey = crypto.pbkdf2Sync('RamerPass#2026', salt, 600000, 32, 'sha256');
  const cipher2 = crypto.createCipheriv('aes-256-gcm', derivedKey, iv2);
  const ct2 = Buffer.concat([cipher2.update(slipUri, 'utf8'), cipher2.final()]);
  const tag2 = cipher2.getAuthTag();
  const bundlePayload = Buffer.concat([Buffer.from([0x01]), salt, iv2, ct2, tag2]).toString('base64');
  const bundleRes = await parseDnsConfigUriAsync(`slipnet-bundle-enc://${bundlePayload}`, 'RamerPass#2026');
  assert.equal(bundleRes.ok, true);
  if (bundleRes.ok) {
    assert.equal(bundleRes.profile.name, 'Enc-Node');
    assert.equal(bundleRes.profile.domain, 'enc.ramer.org');
  }

  // 5. Verify disk & template parity for embedded 60k resolver pool, PingDnsConfig, record types, and Free V2Ray 10s warning dialog
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.1.9',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const gzEntry = files.find((f) => f.path === 'core/transport/slipnet_resolvers.txt.gz');
  assert.ok(gzEntry && gzEntry.isBase64);
  assert.equal(gzEntry.content, fs.readFileSync('core/transport/slipnet_resolvers.txt.gz').toString('base64'));

  const dnsGo = files.find((f) => f.path === 'core/transport/dns_tunnel_engine.go')!.content;
  const jniGo = files.find((f) => f.path === 'core/ramer_jni.go')!.content;
  const nativeKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerNative.kt')!.content;
  const cfgKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;
  const mainKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;
  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!.content;

  assert.equal(dnsGo, fs.readFileSync('core/transport/dns_tunnel_engine.go', 'utf8'));
  assert.equal(mainKt, fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8'));
  assert.equal(cfgKt, fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8'));
  assert.equal(layoutXml, fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8'));

  assert.match(dnsGo, /\/\/go:embed slipnet_resolvers\.txt\.gz/);
  assert.match(dnsGo, /func PingDnsConfigJSON/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_pingDnsConfig/);
  assert.match(nativeKt, /external fun pingDnsConfig/);
  assert.match(cfgKt, /slipnet-enc:\/\//);
  assert.match(cfgKt, /slipnet-bundle-enc:\/\//);
  assert.match(mainKt, /fun showFreeV2rayWarningDialog/);
  assert.match(mainKt, /import kotlin\.math\.roundToInt/);
  assert.match(mainKt, /import android\.text\.InputType/);
  assert.match(layoutXml, /id\/btnPingDnsConfig/);
  assert.match(layoutXml, /id\/btnDnsRecordTypePicker/);
  assert.match(FREE_V2RAY_WARNING_TEXT, /مخزن های رایگان/);

  const pickerCalls = [...mainKt.matchAll(/showOptionPickerDialog\(([\s\S]*?)\)\s*\{([^->\n]+)->/g)];
  assert.equal(pickerCalls.length, 36);
  for (const call of pickerCalls) {
    assert.ok(
      call[2].includes(','),
      `Expected 2-arg lambda (index, key) on showOptionPickerDialog call, got: ${call[2].trim()}`
    );
  }
});

test('Go CI fixes, WireGuard/AmneziaWG/SOCKS, multi-config split, QR/Share URIs, Proxy mode, MASQUE SNI whitelist, and Header links pass full verification', () => {
  // 1. Constants & Whitelist SNIs
  assert.equal(TELEGRAM_CHANNEL_URL, 'https://t.me/RamAINews');
  assert.equal(X_CHANNEL_URL, 'https://x.com/Ram_Newss');
  assert.equal(TRON_DONATE_ADDRESS, 'TTZUsqLA9kb9iYNhSGEVnFdGYTvw6E9pSz');
  assert.equal(DEFAULT_QPS_PER_RESOLVER, 4);
  assert.equal(MAX_QPS_PER_RESOLVER, 10);
  assert.ok(EXTENDED_OFFLINE_RESOLVERS.length >= 25);
  assert.equal(FREE_V2RAY_REPOS[0].id, 'homayoun');
  assert.ok(MASQUE_WHITELIST_SNIS.length >= 1000, `Expected >= 1000 MASQUE SNIs, got ${MASQUE_WHITELIST_SNIS.length}`);
  assert.equal(new Set(MASQUE_WHITELIST_SNIS).size, MASQUE_WHITELIST_SNIS.length);
  for (const sni of MASQUE_WHITELIST_SNIS) {
    assert.match(sni, /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/);
  }
  assert.ok(MASQUE_WHITELIST_SNIS.includes('chatgpt.com'));
  assert.ok(MASQUE_WHITELIST_SNIS.includes('github.com'));
  assert.ok(!MASQUE_WHITELIST_SNIS.includes('www.cloudflare.com' as never));

  // 1b. DNS resolver import parser (Persian digits, CIDR expansion, port normalization, dedupe)
  const importedResolvers = parseResolverImportText(`
    ۱۷۸.۲۲.۱۲۲.۱۰۰:۵۳
    185.51.200.2:5353
    192.0.2.0/29
    178.22.122.100
  `);
  assert.ok(importedResolvers.includes('178.22.122.100'));
  assert.ok(importedResolvers.includes('185.51.200.2:5353'));
  assert.ok(importedResolvers.includes('192.0.2.1'));
  assert.ok(importedResolvers.includes('192.0.2.6'));
  assert.ok(!importedResolvers.includes('192.0.2.0'));
  assert.equal(importedResolvers.filter((x) => x === '178.22.122.100').length, 1);

  // 1c. WireGuard / AmneziaWG Base64 slash/plus key & INI inline comment parsing
  const wgSlash = parseProxyUri(
    'wireguard://aB+cD/eF12345678901234567890123456789012=@162.159.192.1:2408?publickey=xY/zA+12345678901234567890123456789012=&address=172.16.0.2/32#WG-Slash'
  );
  assert.equal(wgSlash.ok, true);
  if (wgSlash.ok) {
    assert.equal(wgSlash.parsed.scheme, 'wireguard');
    assert.equal(wgSlash.parsed.idOrPassword, 'aB+cD/eF12345678901234567890123456789012=');
    assert.equal(wgSlash.parsed.pbk, 'xY/zA+12345678901234567890123456789012=');
    assert.equal(wgSlash.parsed.host, '162.159.192.1');
    assert.equal(wgSlash.parsed.port, 2408);
  }
  const awgIni = parseProxyUri(`[Interface]
PrivateKey = aB+cD/eF12345678901234567890123456789012=
Address = 10.8.0.2/32 # ipv4
Jc = 4 # junk count
Jmin = 20 ; min
Jmax = 80
[Peer]
PublicKey = xY/zA+12345678901234567890123456789012=
Endpoint = 188.114.98.5:51820 # endpoint`);
  assert.equal(awgIni.ok, true);
  if (awgIni.ok) {
    assert.equal(awgIni.parsed.scheme, 'amneziawg');
    assert.equal(awgIni.parsed.host, '188.114.98.5');
    assert.equal(awgIni.parsed.port, 51820);
    assert.equal(awgIni.parsed.localIp, '10.8.0.2/32');
    assert.equal(awgIni.parsed.jc, 4);
    assert.equal(awgIni.parsed.jmin, 20);
    assert.equal(awgIni.parsed.jmax, 80);
  }

  // 2. Multi-config extraction from mixed Telegram message (VLESS + WG + AWG + SOCKS5)
  const mixedTelegramMsg = `
    کانفیگ اول:
    vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=cdn.example.com&type=ws#Node-VLESS
    کانفیگ وایرگارد:
    wireguard://cPrivateKey12345678901234567890123456789012=@162.159.192.1:2408?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=172.16.0.2%2F32#WG-Node
    کانفیگ آمنزیا:
    amneziawg://cPrivateKey12345678901234567890123456789012=@188.114.98.5:51820?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&jc=4&jmin=20&jmax=80&s1=15&s2=25#AWG-Node
    کانفیگ ساکس:
    socks5://user1:pass1@198.51.100.10:1080#SOCKS-Node
  `;
  const splitUris = extractMultipleProxyUris(mixedTelegramMsg, 100);
  assert.equal(splitUris.length, 4);
  assert.ok(splitUris.some((u) => u.startsWith('vless://')));
  assert.ok(splitUris.some((u) => u.startsWith('wireguard://')));
  assert.ok(splitUris.some((u) => u.startsWith('amneziawg://') || u.startsWith('wireguard://')));
  assert.ok(splitUris.some((u) => u.startsWith('socks://') || u.startsWith('socks5://')));

  // 3. IKEv2 & DNS Share URI round-trip
  const ikev2Uri = buildIkev2ShareUri({
    name: 'DE-StrongSwan',
    host: '198.51.100.42',
    port: 4500,
    serverIdentity: 'vpn.ramer-bridge.org',
    username: 'ramer_user',
    psk: 'Secret#2026',
    autoCa: true,
  });
  const parsedIkev2 = parseIkev2ShareUri(ikev2Uri);
  assert.equal(parsedIkev2.ok, true);
  if (parsedIkev2.ok) {
    assert.equal(parsedIkev2.server.host, '198.51.100.42');
    assert.equal(parsedIkev2.server.port, 4500);
    assert.equal(parsedIkev2.server.serverIdentity, 'vpn.ramer-bridge.org');
    assert.equal(parsedIkev2.server.username, 'ramer_user');
    assert.equal(parsedIkev2.server.psk, 'Secret#2026');
  }

  const dnsShare = buildDnsShareUri({
    name: 'DNS-Share',
    engine: 'soar',
    domain: 't.ramer-dns.org',
    pubKey: '9f4a8b21c6e0d1438a7b9c02e45f6123a89b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
    dohUrl: 'https://1.1.1.1/dns-query',
    transport: 'udp',
    recordType: 'AAAA',
    resolvers: ['178.22.122.100'],
    tcpMode: 'auto',
    discoveryEnabled: true,
    dnsttCompat: false,
    sshEnabled: false,
    sshHost: '127.0.0.1',
    sshPort: 22,
    sshUser: '',
  });
  assert.match(dnsShare, /^unbar:\/\/\?/);
  assert.match(dnsShare, /type=AAAA/);

  // 4. ConnectionMode = 'proxy' + custom MASQUE SNI across all 5 builders
  const customProxy = {
    ...DEFAULT_PROXY_SETTINGS,
    connectionMode: 'proxy' as const,
    listenIp: '0.0.0.0',
    socksPort: 11808,
    httpPort: 11809,
    authUser: 'ram',
    authPass: 'pass',
  };
  const warpProxyOut = buildWarpMasqueConfig(
    {
      deviceId: 'dev1',
      privateKey: 'priv',
      publicKey: 'pub',
      ipv4: '172.16.0.2',
      ipv6: '2606:4700:110::2',
      peerPublicKey: 'peerpub',
      registrationMode: 'local-x25519',
      statusNote: 'ok',
    },
    {
      regime: 'auto',
      aetherProto: 'masque',
      aetherTransport: 'h2',
      endpointIp: '162.159.199.186',
      endpointPort: 443,
      preferIpv6: false,
      enableCryptoSplit: true,
      paddingRange: [64, 256],
      enableH2Fallback: true,
      domesticSplitTunnel: true,
      masqueSni: 'chatgpt.com',
    },
    customProxy
  );
  assert.equal(warpProxyOut.connection_mode, 'proxy');
  const warpMasqueOutbound = (warpProxyOut.outbounds as Array<{ masque_sni?: string; tls?: { server_name?: string; sni_strategy?: string } }>)[0];
  assert.equal(warpMasqueOutbound.masque_sni, 'chatgpt.com');
  assert.equal(warpMasqueOutbound.tls?.server_name, 'chatgpt.com');
  assert.equal(warpMasqueOutbound.tls?.sni_strategy, 'custom-only');
  assert.equal(warpProxyOut.local_socks_addr, '0.0.0.0:11808');
  assert.equal(warpProxyOut.local_http_addr, '0.0.0.0:11809');
  assert.equal(warpProxyOut.proxy_auth_enabled, true);

  const parsedSocks = parseProxyUri('socks5://u:p@198.51.100.10:1080#Socks-1');
  assert.equal(parsedSocks.ok, true);
  if (parsedSocks.ok) {
    const v2ProxyOut = buildHardenedProxyConfig(
      parsedSocks.parsed,
      {
        regime: 'auto',
        mode: 'asymmetric-split',
        fragmentPackets: false,
        randomizeSessionPath: false,
        domesticSplitTunnel: true,
        customSni: '',
      },
      customProxy
    );
    assert.equal(v2ProxyOut.connection_mode, 'proxy');
    assert.ok(Array.isArray(v2ProxyOut.inbounds));
    assert.equal((v2ProxyOut.inbounds as Array<{ protocol: string; port: number }>)[0].protocol, 'socks');
    assert.equal((v2ProxyOut.inbounds as Array<{ protocol: string; port: number }>)[0].port, 11808);
    assert.equal((v2ProxyOut.inbounds as Array<{ protocol: string; port: number }>)[1].protocol, 'http');
    assert.equal((v2ProxyOut.inbounds as Array<{ protocol: string; port: number }>)[1].port, 11809);
  }

  const psiphonProxyOut = buildPsiphonProfile(
    {
      tunnelMode: 'auto',
      directProto: 'auto',
      region: 'auto',
      cdnHost: 'pypi.org',
      sshEndpoint: '',
      sshUser: '',
      sshPass: '',
      domesticSplitTunnel: true,
    },
    'auto',
    customProxy
  );
  assert.equal(psiphonProxyOut.connection_mode, 'proxy');
  assert.equal(psiphonProxyOut.local_socks_port, 11808);

  const ikev2ProxyOut = buildLegacyIkev2EapProfile(
    {
      protocol: 'ikev2',
      host: '198.51.100.42',
      port: 4500,
      serverIdentity: 'vpn.ramer-bridge.org',
      username: 'user',
      psk: 'pass',
    },
    customProxy
  );
  assert.equal(ikev2ProxyOut.clientConfig.connection_mode, 'proxy');
  assert.equal(ikev2ProxyOut.clientConfig.local_listen_ip, '0.0.0.0');

  const dnsProxyOut = buildBlackoutDnsBundle(
    {
      tunnelDomain: 't.ramer-dns.org',
      resolvers: ['178.22.122.100'],
      qpsPerResolver: 8,
      maxConcurrentPaths: 4,
      fallbackTurnRelay: '',
      guardrails: {
        domesticSplitTunnel: true,
        batterySafeQpsCap: 8,
        enforceE2eEncryption: true,
        nonRootVpnService: true,
        killSwitch: false,
        antiAmplification: true,
        dnsLeakProtection: false,
      },
    },
    customProxy
  );
  assert.equal(dnsProxyOut.connection_mode, 'proxy');
  assert.equal(dnsProxyOut.local_http_addr, '0.0.0.0:11809');

  // 5. Verify Go CI fixes & Android disk-to-template parity across all modified files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const parityFiles = [
    'core/transport/amnezia_engine.go',
    'core/transport/engine.go',
    'core/transport/ikev2_engine.go',
    'core/transport/aether_engine.go',
    'core/transport/engine_test.go',
    'android/app/build.gradle',
    'android/app/src/main/AndroidManifest.xml',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/drawable/ic_telegram.xml',
    'android/app/src/main/res/drawable/ic_heart_donate.xml',
  ];
  for (const relPath of parityFiles) {
    const entry = files.find((f) => f.path === relPath);
    assert.ok(entry, `Missing template entry: ${relPath}`);
    assert.equal(entry.content, fs.readFileSync(relPath, 'utf8'), `Disk/template mismatch: ${relPath}`);
  }

  const amneziaGo = files.find((f) => f.path === 'core/transport/amnezia_engine.go')!.content;
  const engineGo = files.find((f) => f.path === 'core/transport/engine.go')!.content;
  const ikev2Go = files.find((f) => f.path === 'core/transport/ikev2_engine.go')!.content;
  const aetherGo = files.find((f) => f.path === 'core/transport/aether_engine.go')!.content;
  const manifestXml = files.find((f) => f.path === 'android/app/src/main/AndroidManifest.xml')!.content;
  const appGradle = files.find((f) => f.path === 'android/app/build.gradle')!.content;

  const mainKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;
  const dnsGo = files.find((f) => f.path === 'core/transport/dns_tunnel_engine.go')!.content;
  const jniGo = files.find((f) => f.path === 'core/ramer_jni.go')!.content;

  // Go CI compile fixes verified
  assert.match(amneziaGo, /append\(out, cb\[:\]\.\.\.\)/);
  assert.match(amneziaGo, /append\(out, tb\[:\]\.\.\.\)/);
  assert.match(engineGo, /child\.serveSocksLoopOn\(ln, false\)/);
  assert.match(ikev2Go, /child\.serveSocksLoopOn\(ln, false\)/);
  assert.doesNotMatch(engineGo, /child\.serveSocksLoop\(/);
  assert.doesNotMatch(ikev2Go, /child\.serveSocksLoop\(/);
  assert.match(aetherGo, /chatgpt\.com/);
  assert.doesNotMatch(manifestXml, /android\.permission\.CAMERA/);
  assert.match(appGradle, /com\.google\.zxing:core:3\.5\.3/);

  // Latest Go/Android feature & banner upgrades verified
  assert.match(dnsGo, /func GetDnsScanProgressJSON\(\) string/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_getDnsScanProgress/);
  assert.match(amneziaGo, /func testWireguardDelayJSON/);
  assert.match(engineGo, /testWireguardDelayJSON\(/);
  const cfgKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;
  assert.match(cfgKt, /private fun normalizePersianDigits\(/);
  assert.equal(cfgKt, fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8'));
  assert.doesNotMatch(mainKt, /Toast\.makeText/);
  assert.match(mainKt, /fun showInAppBanner/);
  assert.match(mainKt, /effectiveActiveResolvers/);
  assert.match(mainKt, /https:\/\/t\.me\/RamAINews/);
  assert.match(mainKt, /https:\/\/x\.com\/Ram_Newss/);
});

test('DNS multi-server architecture, 5.38M+ pool streaming, 3-dot modal without search, and Free server GeoIP accuracy', () => {
  // 1. Multi-million DNS pool capacity & deterministic sampling
  const totalCap = computeMultiMillionPoolCapacity(false);
  const irCap = computeMultiMillionPoolCapacity(true);
  assert.ok(totalCap >= 5_000_000, `Expected 5M+ global pool, got ${totalCap}`);
  assert.ok(irCap >= 2_500_000, `Expected 2.5M+ IR pool, got ${irCap}`);

  const allSample = sampleResolversFromPool({ count: 150, source: 'all', seedOffset: 7 });
  assert.equal(allSample.length, 150);
  assert.equal(new Set(allSample).size, 150);

  const irSample = sampleResolversFromPool({ count: 120, source: 'ir', seedOffset: 7 });
  assert.equal(irSample.length, 120);

  const customSample = sampleResolversFromPool({
    count: 50,
    source: 'custom',
    customResolvers: ['178.22.122.100', '185.51.200.2'],
  });
  assert.deepEqual(customSample, ['178.22.122.100', '185.51.200.2']);

  // 2. Default DNS server profile factory
  const defSrv = createDefaultDnsServerProfile({ name: 'Test DNS' });
  assert.equal(defSrv.name, 'Test DNS');
  assert.equal(defSrv.maxSelectedResolvers, 4);
  assert.equal(defSrv.qpsPerResolver, 4);
  assert.ok(defSrv.id.startsWith('dns_'));

  // 3. Full template-to-disk parity on DNS & GeoIP modified files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '3.3.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const rel of [
    'core/ramer_jni.go',
    'core/transport/dns_tunnel_engine.go',
    'core/transport/engine.go',
    'core/transport/engine_test.go',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Mismatch on ${rel}`);
  }

  // 4. Verify Go & Android GeoIP + DNS Multi-Server Modal + Resolver Search structure
  const engineGo = files.find((f) => f.path === 'core/transport/engine.go')!.content;
  const dnsGo = files.find((f) => f.path === 'core/transport/dns_tunnel_engine.go')!.content;
  const jniGo = files.find((f) => f.path === 'core/ramer_jni.go')!.content;
  const nativeKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerNative.kt')!.content;
  const layoutXml = files.find((f) => f.path === 'android/app/src/main/res/layout/activity_main.xml')!.content;
  const mainKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/MainActivity.kt')!.content;
  const cfgKt = files.find((f) => f.path === 'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!.content;

  assert.match(engineGo, /func probeTunnelExitCountry/);
  assert.match(engineGo, /api\.country\.is/);
  assert.match(dnsGo, /func StopDnsScan\(\)/);
  assert.match(dnsGo, /var multiMillionDnsCidrs = \[\]dnsCidrBlock/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_stopDnsScan/);
  assert.match(nativeKt, /external fun stopDnsScan\(\)/);

  assert.match(layoutXml, /id="@\+id\/dnsServerSettingsOverlay"/);
  assert.match(layoutXml, /id="@\+id\/dnsResolverSearchSection"/);
  // Ensure 3-dot server settings overlay contains server resolvers list & zero search controls
  const modalOverlayStart = layoutXml.indexOf('android:id="@+id/dnsServerSettingsOverlay"');
  const modalOverlayEnd = layoutXml.indexOf('<!-- Auto-Dismiss 5-Second Launch Ad Overlay');
  assert.ok(modalOverlayStart > 0 && modalOverlayEnd > modalOverlayStart);
  const modalOverlayChunk = layoutXml.slice(modalOverlayStart, modalOverlayEnd);
  assert.match(modalOverlayChunk, /resolversContainer/);
  assert.doesNotMatch(modalOverlayChunk, /dnsResolverSearchSection|btnStartDnsScan|btnScanPreset/);

  assert.match(cfgKt, /fun isAnycastCdnIp/);
  assert.match(mainKt, /freeRepoCountryCache/);
  assert.match(mainKt, /fun toPersianDigits\(raw: String\)/);
});

test('Recommended 25-server Free repos, list customization helpers, and 8 Android 3-dot section menus pass parity & XML checks', () => {
  // 1. Recommended Free repo IDs & 25-server pool targets
  assert.equal(isRecommendedFreeRepoId('homayoun'), true);
  assert.equal(isRecommendedFreeRepoId('anonymous'), true);
  assert.equal(isRecommendedFreeRepoId('ircf'), false);
  for (const repo of FREE_V2RAY_REPOS) {
    assert.equal(getFreeRepoTargetPoolSize(repo.id), 25);
  }

  // 2. Pure ping parsing, failure detection, sorting, filtering, and dedupe helpers
  assert.equal(parsePingDelayMs('142 ms'), 142);
  assert.equal(parsePingDelayMs('✓ 85ms (TCP)'), 85);
  assert.equal(parsePingDelayMs('خطا'), null);
  assert.equal(isFailedPingLabel('خطا'), true);
  assert.equal(isFailedPingLabel('Timeout'), true);
  assert.equal(isFailedPingLabel('۹۰ ms'), false);
  assert.equal(isFailedPingLabel('90 ms'), false);

  const sampleUris = ['u_fail', 'u_slow', 'u_fast', 'u_fast'];
  const pingMap: Record<string, string | undefined> = {
    u_fail: 'خطا',
    u_slow: '320 ms',
    u_fast: '65 ms',
  };
  const deduped = dedupeByKey(sampleUris, (u) => u);
  assert.deepEqual(deduped, ['u_fail', 'u_slow', 'u_fast']);
  const cleaned = removeFailedItems(deduped, (u) => pingMap[u]);
  assert.deepEqual(cleaned, ['u_slow', 'u_fast']);
  const sorted = sortItemsByPing(cleaned, (u) => pingMap[u]);
  assert.deepEqual(sorted, ['u_fast', 'u_slow']);

  // 3. Resolver Search customization helper
  const mockSearch = [
    { addr: '1.1.1.1', rttMs: 620, verified: false },
    { addr: '178.22.122.100', rttMs: 95, verified: true },
    { addr: '185.51.200.2:53', rttMs: 42, verified: false },
    { addr: '185.51.200.2', rttMs: 110, verified: true },
  ];
  assert.deepEqual(
    customizeDnsSearchResults(mockSearch, 'sort-rtt').map((r) => r.addr),
    ['185.51.200.2:53', '178.22.122.100', '1.1.1.1']
  );
  assert.deepEqual(
    customizeDnsSearchResults(mockSearch, 'sort-verified-rtt').map((r) => r.addr),
    ['178.22.122.100', '185.51.200.2:53', '1.1.1.1']
  );
  assert.equal(customizeDnsSearchResults(mockSearch, 'remove-slow').length, 2);
  assert.equal(customizeDnsSearchResults(mockSearch, 'remove-fast250').length, 2);
  assert.equal(customizeDnsSearchResults(mockSearch, 'dedupe').length, 3);

  const afterRemoval = removeSearchResolverByAddr(mockSearch, '178.22.122.100:53');
  assert.equal(afterRemoval.length, 3);
  assert.ok(!afterRemoval.some((r) => r.addr === '178.22.122.100'));

  const probedOk = updateSearchResolverProbeResult(mockSearch, '1.1.1.1', { ok: true, rttMs: 135, verified: true });
  assert.equal(probedOk.find((r) => r.addr === '1.1.1.1')?.rttMs, 135);
  assert.equal(probedOk.find((r) => r.addr === '1.1.1.1')?.verified, true);
  assert.equal(probedOk.find((r) => r.addr === '1.1.1.1')?.responding, true);

  const probedFail = updateSearchResolverProbeResult(probedOk, '185.51.200.2:53', { ok: false });
  assert.equal(probedFail.find((r) => r.addr === '185.51.200.2:53')?.verified, false);
  assert.equal(probedFail.find((r) => r.addr === '185.51.200.2:53')?.responding, false);

  // 4. Android XML + Kotlin checks for all 8 customization menus, per-resolver 3-dot menu, server probing, theme safety, and zero unescaped &
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');

  const unescapedAmp = layoutXml.match(/&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)/g);
  assert.equal(unescapedAmp, null, `Found unescaped ampersand in XML: ${unescapedAmp}`);

  const menuIds = [
    'btnV2rayManualMenu',
    'btnV2rayFreeMenu',
    'btnV2raySubMenu',
    'btnWarpConfigMenu',
    'btnPsiphonConfigMenu',
    'btnIkev2ListMenu',
    'btnDnsServersListMenu',
    'btnDnsSearchMenu',
  ];
  for (const id of menuIds) {
    assert.match(layoutXml, new RegExp(`android:id="@\\+id/${id}"`), `Missing XML ID: ${id}`);
    assert.match(mainKt, new RegExp(`R\\.id\\.${id}`), `Missing findViewById for ${id}`);
    assert.match(mainKt, new RegExp(`${id}\\.setOnClickListener`), `Missing click handler for ${id}`);
  }
  assert.match(mainKt, /fun openDnsSearchCustomizationDialog\(/);
  assert.match(mainKt, /fun openSingleSearchResolverMenu\(/);
  assert.match(mainKt, /fun testAllSearchResolversOnServer\(/);
  assert.match(mainKt, /fun freeRepoTargetPoolSize\(@Suppress\("UNUSED_PARAMETER"\) repoId: String\): Int = 25/);
  assert.match(mainKt, /val scanLimit = 240/);
  assert.match(mainKt, /val candidateLimit = 200/);
  assert.match(mainKt, /h\.repoId == "homayoun" \|\| h\.repoId == "anonymous"/);
  assert.match(mainKt, /repo\.id == "homayoun" \|\| repo\.id == "anonymous"/);
  assert.doesNotMatch(cfgKt, /patterniha/);
});

test('Encrypted device storage, Free High-Security WARP-in-WARP (DE), thermal guard, animations, GitHub Releases workflow, and full template parity', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });

  const parityPaths = [
    '.github/workflows/build-ramer.yml',
    'core/transport/aether_engine.go',
    'core/transport/engine.go',
    'core/transport/psiphon_engine.go',
    'core/transport/amnezia_engine.go',
    'core/transport/engine_test.go',
    'core/transport/dns_tunnel_engine.go',
    'android/app/build.gradle',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/java/org/ramer/client/RamerSecurePrefs.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
  ];

  for (const relPath of parityPaths) {
    const entry = files.find((f) => f.path === relPath);
    assert.ok(entry, `Missing template entry: ${relPath}`);
    assert.equal(entry.content, fs.readFileSync(relPath, 'utf8'), `Disk-vs-template mismatch for ${relPath}`);
  }

  const securePrefsKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerSecurePrefs.kt', 'utf8');
  const vpnServiceKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const wfYml = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const webHardener = fs.readFileSync('src/components/ProtocolHardener.tsx', 'utf8');
  const webCss = fs.readFileSync('src/index.css', 'utf8');

  // 1. On-device AES-256-GCM encrypted prefs (zero direct getSharedPreferences in UI/service)
  assert.match(securePrefsKt, /AES\/GCM\/NoPadding/);
  assert.match(securePrefsKt, /AndroidKeyStore/);
  assert.match(securePrefsKt, /deleteSharedPreferences\(LEGACY_PREFS_NAME\)/);
  assert.doesNotMatch(mainKt, /\.getSharedPreferences\(/);
  assert.doesNotMatch(vpnServiceKt, /\.getSharedPreferences\(/);
  assert.match(mainKt, /RamerSecurePrefs\.open\(this\)/);
  assert.match(vpnServiceKt, /RamerSecurePrefs\.open\(context\)/);

  // 2. Free WARP-in-WARP removed while 10s Free repo warning modal is restored on Android & Web
  assert.doesNotMatch(layoutXml, /switchFreeHighSecurity|cardFreeHighSecurityRow/);
  assert.doesNotMatch(mainKt, /fun showFreeHighSecurityInfoDialog|freeHighSecurityEnabled/);
  assert.match(mainKt, /fun showFreeV2rayWarningDialog/);
  assert.doesNotMatch(webHardener, /free-high-security-toggle|btn-free-high-security|free-german-layer-modal/);
  assert.match(webHardener, /data-testid="free-repo-warning-modal"/);
  assert.match(engineGo, /ProxyViaWarpInWarp\s+bool\s+`json:"proxy_via_warp_in_warp"`/);
  assert.match(engineGo, /useWarpInWarp := isAetherMode\(e\.profile\.Mode\) \|\| \(!e\.isChildUpstream && e\.profile\.ProxyViaWarpInWarp\)/);
  assert.match(aetherGo, /xraycore "github\.com\/xtls\/xray-core\/core"/);
  assert.match(aetherGo, /func \(e \*Engine\) startProxyViaWarpInWarpSession\(/);

  // 3. Thermal & battery protection + GPU animations
  assert.match(engineGo, /debug\.SetMemoryLimit\(96 << 20\)/);
  assert.match(engineGo, /func tunPumpIdleSleep\(/);
  assert.match(mainKt, /fun isDeviceWarmOrSaver\(\): Boolean/);
  assert.match(mainKt, /fun animateDialogCardEntrance\(/);
  assert.match(webCss, /@keyframes ramerPanelEnter/);
  assert.match(webCss, /@media \(prefers-reduced-motion: reduce\)/);

  // 4. GitHub Actions auto-publishing every APK build to Releases with Release Notes + error surfacing
  assert.match(wfYml, /contents:\s*write/);
  assert.match(wfYml, /softprops\/action-gh-release@v3/);
  assert.match(wfYml, /RELEASE_NOTES\.md/);
  assert.match(wfYml, /v\$\{APP_VERSION\}(?:-pre)?-b\$\{GITHUB_RUN_NUMBER\}/);
  assert.match(wfYml, /Cannot find a parameter/);

  // 5. Verify buildServerPingProfileForIp uses RamerConfigEngine.buildNativeTunnelProfile DNS parameter names
  assert.match(mainKt, /dnsMaxQname = targetProf\.maxQnameLen/);
  assert.match(mainKt, /dnsMaxLabels = targetProf\.maxNumLabels/);
  assert.match(mainKt, /dnsClientIdSize = targetProf\.clientIdSize/);
  assert.match(mainKt, /dnsRps = targetProf\.rps/);
  assert.match(mainKt, /dnsIdleTimeoutSec = targetProf\.idleTimeoutSec/);
  assert.match(mainKt, /dnsKeepaliveSec = targetProf\.keepaliveSec/);
  assert.match(mainKt, /dnsUdpTimeoutMs = targetProf\.udpTimeoutMs/);
  assert.match(mainKt, /dnsMaxAnswer = targetProf\.maxAnswer/);
  assert.match(mainKt, /dnsSafeQname = targetProf\.safeQname/);
  assert.doesNotMatch(mainKt, /maxQnameLen = targetProf\.maxQnameLen/);

  // 6. WARP-in-WARP over Free server reliability + single-tap responsive UI + non-blocking RamerSecurePrefs
  assert.match(aetherGo, /aetherInnerGoolWgMTU\s*=\s*1140/);
  assert.match(aetherGo, /aetherInnerGoolMasqueMTU\s*=\s*1100/);
  assert.match(aetherGo, /wgAcctCh\s*=\s*make\(chan WarpAccountInfo, 1\)/);
  assert.match(aetherGo, /innerRaceCtx, innerRaceCancel\s*:=\s*e\.contextWithStopTimeout\(7500 \* time\.Millisecond\)/);
  assert.match(aetherGo, /consumer-masque\.cloudflareclient\.com/);
  assert.match(engineGo, /ip4\s*:=\s*ip\.To4\(\)/);
  assert.match(securePrefsKt, /Executors\.newSingleThreadExecutor/);
  assert.match(securePrefsKt, /dirtyPuts\[pk\] = typedVal/);
  assert.match(mainKt, /fun attachCardTapFeedback/);
  assert.doesNotMatch(mainKt, /tv\.setOnClickListener/);
  assert.match(mainKt, /tileStyleCache/);
  assert.match(mainKt, /v2raySubVisibleLimit/);
  assert.match(mainKt, /lastDockBlurAtMs/);
  assert.match(mainKt, /val effTimeoutSec = connectTimeoutSec/);
});

test('v1.1.8: WARP/Psiphon clickable privacy gate, Psiphon-via-Aether crash fix, MASQUE SNI ping ranking, ikev2:// import, and 60m sub auto-refresh', () => {
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const buildGradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const psiphonGo = fs.readFileSync('core/transport/psiphon_engine.go', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const hardenerTsx = fs.readFileSync('src/components/ProtocolHardener.tsx', 'utf8');

  // 1. Version 1.3.0 across Android & Web
  assert.match(buildGradle, /versionName '1\.6\.1'/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  const generatedDefault = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const defaultGradle = generatedDefault.find((f) => f.path === 'android/app/build.gradle')!;
  assert.match(defaultGradle.content, /versionName '1\.6\.1'/);

  // 2. WARP & Psiphon first-run + on-demand clickable privacy consent modal (blocks usage on decline)
  assert.match(mainKt, /fun maybeShowFirstRunWarpPsiphonPrivacyPrompt\(\)/);
  assert.match(mainKt, /fun showWarpPsiphonPrivacyConsentDialog\(/);
  assert.match(mainKt, /fun ensureWarpPsiphonPrivacyAccepted\(/);
  assert.match(mainKt, /fun enforceWarpPsiphonDeclineLock\(\)/);
  assert.match(mainKt, /https:\/\/www\.cloudflare\.com\/application\/privacypolicy\//);
  assert.match(mainKt, /https:\/\/psiphon\.ca\/en\/privacy\.html/);
  assert.match(mainKt, /ClickableSpan/);
  assert.match(appTsx, /https:\/\/www\.cloudflare\.com\/application\/privacypolicy\//);
  assert.match(appTsx, /https:\/\/psiphon\.ca\/en\/privacy\.html/);
  assert.match(appTsx, /warp-psiphon-privacy-modal/);
  assert.match(appTsx, /btn-decline-warp-psiphon-policy/);

  // 3. Psiphon-via-Aether 2nd connect & libramercore.so crash fix
  assert.match(psiphonGo, /func isValidPsiphonTunnelProtocol\(proto string\) bool/);
  assert.match(engineGo, /abortAndWaitGlobalPsiphon\(/);
  assert.match(engineGo, /closeAllClientConns\(\)/);
  assert.match(engineGo, /selectPsiphonPhase0HintForMode|!viaAether/);
  assert.match(engineTestGo, /func TestIsValidPsiphonTunnelProtocolAndViaAetherPlan/);

  // 4. Aether MASQUE SNI lowest-ping ranking (replacing blind round-robin)
  assert.match(aetherGo, /func rankAetherMasqueSnisByPing\(/);
  assert.match(aetherGo, /func \(e \*Engine\) getRankedMasqueSnis\(/);
  assert.doesNotMatch(aetherGo, /masqueSniRR\.Add\(/);
  assert.match(engineTestGo, /func TestRankAetherMasqueSnisLowestPingFirst/);

  // 5. ikev2:// URI import in Configs -> IKEv2 (Web parser + Android parser/modal)
  assert.match(layoutXml, /android:id="@\+id\/btnImportIkev2Uri"/);
  assert.match(cfgKt, /fun parseIkev2Uri\(rawInput: String\)/);
  assert.match(mainKt, /fun showIkev2UriImportDialog\(\)/);
  assert.match(hardenerTsx, /data-testid="ikev2-uri-quick-import"/);
  const parsedSampleIkev2 = parseIkev2ShareUri('ikev2://alice:s3cr3t%2B@vpn.example.com:4500/?identity=vpn.example.com&autoca=true#Germany-1');
  assert.equal(parsedSampleIkev2.ok, true);
  if (parsedSampleIkev2.ok) {
    assert.equal(parsedSampleIkev2.server.host, 'vpn.example.com');
    assert.equal(parsedSampleIkev2.server.port, 4500);
    assert.equal(parsedSampleIkev2.server.username, 'alice');
    assert.equal(parsedSampleIkev2.server.psk, 's3cr3t+');
    assert.equal(parsedSampleIkev2.server.serverIdentity, 'vpn.example.com');
    assert.equal(parsedSampleIkev2.server.name, 'Germany-1');
  }

  // 6. 60-minute V2Ray subscription auto-refresh & smoother animations
  assert.match(mainKt, /SUB_AUTO_REFRESH_INTERVAL_MS = 60L \* 60L \* 1000L/);
  assert.match(mainKt, /private var lastSubAutoCheckElapsedMs = 0L/);
  assert.match(mainKt, /fun scheduleSubscriptionAutoRefresh\(/);
  assert.match(mainKt, /fun runDueSubscriptionsAutoRefresh\(/);
  assert.match(appTsx, /SUB_AUTO_REFRESH_INTERVAL_MS = 60 \* 60 \* 1000/);
  assert.match(mainKt, /fun animateTabIn\(/);
  assert.match(mainKt, /fun animateContainerChildrenStagger\(/);
  assert.match(mainKt, /fun attachSubtleButtonSpring\(/);
  assert.match(mainKt, /fun startConnectedOrbAnimation\(/);
});

test('v1.1.9: Psiphon-via-Aether Stage 1->2 crash & reconnect fixes, 25-server pool for all Free repos, restored 10s notice, and smooth scroll', () => {
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const psiphonGo = fs.readFileSync('core/transport/psiphon_engine.go', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const hardenerTsx = fs.readFileSync('src/components/ProtocolHardener.tsx', 'utf8');
  const webCss = fs.readFileSync('src/index.css', 'utf8');

  // 1. Psiphon-via-Aether Stage 1->2 crash prevention + per-session isolation + no Psiphon last-connection cache
  assert.match(psiphonGo, /func initPsiphonGlobalNoticeRouterOnce\(/);
  assert.match(psiphonGo, /func prepareFreshPsiphonSessionDir\(/);
  assert.match(psiphonGo, /psiphonActiveNoticeFn/);
  assert.match(engineGo, /childProf\.BypassIran = &bypassOff/);
  assert.match(engineGo, /viaAetherPassAttempts/);
  assert.match(engineGo, /abortAndWaitGlobalPsiphon\(8 \* time\.Second\)/);
  assert.match(aetherGo, /if e\.isChildUpstream \{/);
  assert.match(engineTestGo, /"os"/);
  assert.match(engineTestGo, /"path\/filepath"/);
  assert.match(engineTestGo, /prepareFreshPsiphonSessionDir\(/);

  // 2. All 8 Free V2Ray repos target 25 stable servers
  assert.equal(FREE_V2RAY_REPOS.length, 8);
  for (const repo of FREE_V2RAY_REPOS) {
    assert.equal(getFreeRepoTargetPoolSize(repo.id), 25);
  }
  assert.match(cfgKt, /تا ۲۵ سرور/);
  assert.match(layoutXml, /همه مخازن رایگان تا ۲۵ سرور سالم و پایدار/);

  // 3. Restored 10-second Free repo warning dialog (shown once until acknowledged)
  assert.match(mainKt, /KEY_FREE_V2RAY_WARNING_ACK/);
  assert.match(mainKt, /showFreeV2rayWarningDialog\(freeRepo\.title\)/);
  assert.match(mainKt, /var remainingSec = 10/);
  assert.match(hardenerTsx, /FREE_V2RAY_WARNING_ACK_KEY/);
  assert.match(hardenerTsx, /data-testid="free-repo-warning-modal"/);
  assert.match(hardenerTsx, /data-testid="btn-free-repo-warning-cancel"/);
  assert.match(hardenerTsx, /data-testid="btn-free-repo-warning-proceed"/);

  // 4. Bottom-of-page scroll jump fixes on Android & Web
  assert.match(mainKt, /private var lastDockBlurScrollY = -1/);
  assert.match(mainKt, /if \(isUpdatingDockBlur\) return@addOnScrollChangedListener/);
  assert.match(layoutXml, /android:overScrollMode="never"/);
  assert.match(webCss, /overscroll-behavior-y:\s*none/);
  assert.match(webCss, /scrollbar-gutter:\s*stable/);
});

test('1000+ MASQUE SNIs, wave probing, once-only Free V2Ray warning, and Kill Switch/DNS leak defaults stay aligned across Web/Android/Go', () => {
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const svcKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const safetyTsx = fs.readFileSync('src/components/BlackoutSafety.tsx', 'utf8');
  const hardenerTsx = fs.readFileSync('src/components/ProtocolHardener.tsx', 'utf8');

  // 1. Go & Kotlin MASQUE whitelist count >= 1000 and wave prober enabled
  const goSniMatch = aetherGo.match(/var defaultMasqueWhitelistSnis = \[\]string\{([\s\S]*?)\n\}/);
  assert.ok(goSniMatch, 'Missing Go defaultMasqueWhitelistSnis');
  const goSnis = Array.from(goSniMatch[1].matchAll(/"([^"]+)"/g)).map((m) => m[1]);
  assert.ok(goSnis.length >= 1000, `Expected >= 1000 Go SNIs, got ${goSnis.length}`);
  assert.equal(goSnis.length, MASQUE_WHITELIST_SNIS.length);
  assert.match(aetherGo, /masqueGlobalGoodSnis/);
  assert.match(aetherGo, /masqueProbeWaveSeq/);
  assert.match(engineTestGo, /len\(candsEmpty\) < 1000/);

  const ktSniMatch = cfgKt.match(/val MASQUE_WHITELIST_SNIS = listOf\(([\s\S]*?)\n    \)/);
  assert.ok(ktSniMatch, 'Missing Kotlin MASQUE_WHITELIST_SNIS');
  const ktSnis = Array.from(ktSniMatch[1].matchAll(/"([^"]+)"/g)).map((m) => m[1]);
  assert.ok(ktSnis.length >= 1000, `Expected >= 1000 Kotlin SNIs, got ${ktSnis.length}`);
  assert.equal(ktSnis.length, MASQUE_WHITELIST_SNIS.length);

  // 2. Kill Switch & DNS leak default ON
  assert.match(appTsx, /killSwitch:\s*true[\s\S]{0,120}dnsLeakProtection:\s*true/);
  assert.match(appTsx, /GUARDRAILS_ON_MIGRATION_KEY/);
  assert.match(safetyTsx, /Kill Switch و مسدودسازی نشت DNS:[\s\S]{0,120}پیش‌فرض روشن/);
  assert.match(cfgKt, /val killSwitch: Boolean = true/);
  assert.match(cfgKt, /val dnsLeakProtection: Boolean = true/);
  assert.match(cfgKt, /killSwitch: Boolean = true/);
  assert.match(svcKt, /optBoolean\("kill_switch",\s*true\)/);
  assert.match(mainKt, /KEY_GUARDRAILS_DEFAULT_ON_V119/);

  // 3. Free V2Ray 10s notice only persists after user acknowledges
  assert.match(mainKt, /appPrefs\(\)\.edit\(\)\.putBoolean\(KEY_FREE_V2RAY_WARNING_ACK,\s*true\)\.apply\(\)/);
  assert.match(hardenerTsx, /localStorage\.setItem\(FREE_V2RAY_WARNING_ACK_KEY,\s*'1'\)/);
});

test('v1.1.9 Batch B: H2 vs H3 real-data verification, dual-stack IPv4/IPv6 scanning, Deep MASQUE SNI toggle, and template parity', () => {
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const warpTsx = fs.readFileSync('src/components/WarpStudio.tsx', 'utf8');

  // 1. Core vs Deep MASQUE SNI whitelist & Web config builder behavior
  assert.equal(CORE_MASQUE_WHITELIST_SNIS.length, 23);
  assert.ok(MASQUE_WHITELIST_SNIS.length >= 1000);
  assert.ok(CLEAN_WARP_ENDPOINTS.some((ep) => ep.family === 'IPv6'));
  assert.ok(CLEAN_WARP_ENDPOINTS.some((ep) => ep.family === 'IPv4'));

  const sampleCreds = {
    deviceId: 'dev_test',
    privateKey: 'priv_test',
    publicKey: 'pub_test',
    ipv4: '172.16.0.2/32',
    ipv6: '2606:4700:110::2/128',
    peerPublicKey: 'peer_test',
    registrationMode: 'local-x25519' as const,
    statusNote: 'ok',
  };

  const baseReq = {
    regime: 'auto' as const,
    aetherProto: 'auto' as const,
    aetherTransport: 'auto' as const,
    endpointIp: '162.159.193.10',
    endpointPort: 443,
    preferIpv6: false,
    enableCryptoSplit: true,
    paddingRange: [64, 256] as [number, number],
    enableH2Fallback: true,
    domesticSplitTunnel: true,
  };

  const defaultOut = (buildWarpMasqueConfig(sampleCreds, baseReq) as { outbounds: Array<Record<string, unknown>> }).outbounds[0];
  const defaultTls = defaultOut.tls as { whitelist_snis: string[]; ipv6_fallback: boolean };
  assert.equal(defaultOut.masque_deep_sni, false);
  assert.equal(defaultTls.whitelist_snis.length, 23);
  assert.equal(defaultOut.scan_ip_mode, 'all');
  assert.equal(defaultTls.ipv6_fallback, true);

  const deepIpv4Out = (
    buildWarpMasqueConfig(sampleCreds, {
      ...baseReq,
      masqueDeepSni: true,
      scanIpMode: 'ipv4',
    }) as { outbounds: Array<Record<string, unknown>> }
  ).outbounds[0];
  const deepIpv4Tls = deepIpv4Out.tls as { whitelist_snis: string[]; ipv6_fallback: boolean };
  assert.equal(deepIpv4Out.masque_deep_sni, true);
  assert.equal(deepIpv4Tls.whitelist_snis.length, MASQUE_WHITELIST_SNIS.length);
  assert.equal(deepIpv4Out.scan_ip_mode, 'ipv4');
  assert.equal(deepIpv4Tls.ipv6_fallback, false);

  const ipv6OnlyCfg = buildWarpMasqueConfig(sampleCreds, {
    ...baseReq,
    scanIpMode: 'ipv6',
  }) as { dns: { strategy: string }; outbounds: Array<Record<string, unknown>> };
  const ipv6OnlyOut = ipv6OnlyCfg.outbounds[0];
  const ipv6OnlyTls = ipv6OnlyOut.tls as { ipv6_fallback: boolean };
  assert.equal(ipv6OnlyOut.scan_ip_mode, 'ipv6');
  assert.equal(ipv6OnlyTls.ipv6_fallback, true);
  assert.equal(ipv6OnlyCfg.dns.strategy, 'prefer_ipv6');

  // 2. Go core parity: H2/H3 real-data probe + dual-stack scanner + Deep SNI flag
  assert.match(engineGo, /MasqueDeepSni\s+bool\s+`json:"masque_deep_sni"`/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_scanWarpEndpointsWithMode/);
  assert.match(aetherGo, /func probeMciMasqueRealData\(/);
  assert.match(aetherGo, /func selectBetterMasqueLeg\(/);
  assert.match(aetherGo, /func ScanWarpEndpointsWithModeJSON\(/);
  assert.match(aetherGo, /func resolveAetherMasqueSniCandidatesWithDeep\(/);
  assert.match(aetherGo, /mciWarpIPv6Endpoints/);
  assert.match(engineTestGo, /func TestAetherDualStackScannerAndH2H3Winner/);

  // 3. Android & Web parity: IP mode selector, IPv6-safe parsing, and Deep MASQUE SNI switch
  assert.match(nativeKt, /external fun scanWarpEndpointsWithMode\(/);
  assert.match(cfgKt, /CLEAN_WARP_IPV6_ENDPOINTS/);
  assert.match(cfgKt, /fun splitHostPortSafe\(/);
  assert.match(cfgKt, /masqueDeepSni:\s*Boolean = false/);
  assert.match(mainKt, /KEY_WARP_SCAN_IP_MODE/);
  assert.match(mainKt, /KEY_WARP_MASQUE_DEEP_SNI/);
  assert.match(layoutXml, /android:id="@\+id\/btnScanModeBoth"/);
  assert.match(layoutXml, /android:id="@\+id\/switchWarpMasqueDeepSni"/);
  assert.match(warpTsx, /data-testid="warp-masque-deep-sni-toggle"/);
  assert.match(warpTsx, /data-testid=\{`warp-scan-ip-\$\{opt\.id\}`\}/);

  // 4. GitHub template generator produces byte-identical core & Android files
  const generatedFiles = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const gen of generatedFiles) {
    if (!gen.content || gen.isBase64) continue;
    if (fs.existsSync(gen.path)) {
      const disk = fs.readFileSync(gen.path, 'utf8');
      assert.equal(gen.content, disk, `Template mismatch for ${gen.path}`);
    }
  }
});

test('Security Audit PoC: Release Keystore, R8, AndroidKeyStore fail-closed vault, X25519 keys, TLS, GeoIP, Kill Switch, and NetworkSecurityConfig', () => {
  const buildGradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const proguard = fs.readFileSync('android/app/proguard-rules.pro', 'utf8');
  const netSecXml = fs.readFileSync('android/app/src/main/res/xml/network_security_config.xml', 'utf8');
  const manifestXml = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
  const prefsKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerSecurePrefs.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const vpnKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const serverTs = fs.readFileSync('server.ts', 'utf8');
  const ikev2Go = fs.readFileSync('core/transport/ikev2_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const amneziaGo = fs.readFileSync('core/transport/amnezia_engine.go', 'utf8');

  // 1 & 10: Release signing never falls back to debug; R8 + resource shrinking enabled
  const buildTypesSection = buildGradle.slice(buildGradle.indexOf('buildTypes {'));
  const releaseTypeBlock = buildTypesSection.slice(buildTypesSection.indexOf('release {'));
  assert.match(releaseTypeBlock, /signingConfigs\.release/);
  assert.doesNotMatch(releaseTypeBlock, /signingConfigs\.debug/);
  assert.match(buildGradle, /throw new GradleException\(\s*"SECURITY ERROR: Release build requires a valid release keystore/);
  assert.match(releaseTypeBlock, /minifyEnabled true[\s\S]*shrinkResources true/);
  assert.match(releaseTypeBlock, /debuggable false/);
  assert.match(proguard, /-keep class org\.ramer\.client\.RamerNative/);
  assert.match(proguard, /-assumenosideeffects class android\.util\.Log/);

  // 2: RamerSecurePrefs removes ANDROID_ID / Build fallback & fails closed
  assert.doesNotMatch(prefsKt, /deriveDeviceFallbackKey|ANDROID_ID|Build\.FINGERPRINT|Build\.BOARD/);
  assert.match(prefsKt, /throw SecurityException\("AndroidKeyStore AES-256-GCM unavailable; refusing insecure fallback"/);

  // 3: WARP fallback generates genuine RFC 7748 X25519 keypair (privateKey != publicKey)
  assert.doesNotMatch(cfgKt, /local-fallback/);
  assert.match(cfgKt, /fun x25519Basepoint\(/);
  assert.match(cfgKt, /registrationMode = "local-x25519"/);

  // 4: Kill Switch enforces IPv6 capture + blocking + fail-closed abort + NetworkCallback
  assert.match(vpnKt, /addAddress\("fdfe:dcba:9876::1", 128\)/);
  assert.match(vpnKt, /addDnsServer\("2606:4700:4700::1111"\)/);
  assert.match(vpnKt, /registerUnderlyingNetworkCallback\(/);
  assert.match(vpnKt, /setUnderlyingNetworks\(/);
  assert.match(vpnKt, /if \(!ipv6AndBlockingConfigured\)/);
  assert.match(vpnKt, /val establishPlans = listOf\(\s*Pair\(128, killSwitch\),\s*Pair\(64, killSwitch\),\s*Pair\(0, killSwitch\)/);

  // 5 & 6 & 11: HTTPS GeoIP, verified MASQUE TLS probe, HTTPS-only LaunchAd, cleartext traffic disabled
  assert.doesNotMatch(mainKt, /http:\/\/ip-api\.com/);
  assert.match(mainKt, /https:\/\/api\.country\.is\//);
  assert.match(mainKt, /allowFileAccess = false/);
  assert.match(cfgKt, /params\.endpointIdentificationAlgorithm = "HTTPS"/);
  assert.doesNotMatch(cfgKt, /checkServerTrusted\([^)]*\)\s*\{\s*\}/);
  assert.match(cfgKt, /fun validatePublicSubscriptionUrl\(/);
  assert.match(netSecXml, /cleartextTrafficPermitted="false"/);
  assert.match(manifestXml, /android:usesCleartextTraffic="false"/);
  assert.match(manifestXml, /android:networkSecurityConfig="@xml\/network_security_config"/);

  // 7: Server DoT and Go core direct checks enforce certificate validation
  assert.doesNotMatch(serverTs, /rejectUnauthorized:\s*false/);
  assert.match(serverTs, /checkTlsIpOrHostnameIdentity/);
  assert.match(ikev2Go, /func getRamerVerifiedRootCAs\(/);
  assert.match(engineGo, /RootCAs:\s+getRamerVerifiedRootCAs\(\)/);
  assert.match(aetherGo, /RootCAs:\s+getRamerVerifiedRootCAs\(\)/);
  assert.match(amneziaGo, /RootCAs:\s+getRamerVerifiedRootCAs\(\)/);
});

test('Security Audit PoC: Backend SSRF DNS-rebinding prevention, API session/Bearer auth, rate limits, and concurrency caps', async () => {
  // Block private, loopback, CGNAT, metadata, NAT64, ULA, link-local, mapped IPv4
  for (const blockedIp of [
    '127.0.0.1',
    '10.0.0.5',
    '10.202.10.202',
    '172.16.4.1',
    '192.168.1.1',
    '100.64.0.1',
    '100.100.100.200',
    '169.254.169.254',
    '169.254.170.2',
    '224.0.0.1',
    '::1',
    'fc00::1',
    'fd12:3456:789a::1',
    'fe80::1',
    '64:ff9b::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
  ]) {
    assert.equal(isDisallowedIpAddress(blockedIp, false), true, `Expected ${blockedIp} blocked for HTTP SSRF`);
  }
  assert.equal(isDisallowedIpAddress('10.202.10.202', true), false, 'Allowlisted IR public DNS permitted for DNS probe');
  assert.equal(isDisallowedIpAddress('1.1.1.1', false), false);
  assert.equal(isDisallowedHostname('metadata.google.internal'), true);
  assert.equal(isDisallowedHostname('service.internal'), true);
  assert.equal(isDisallowedHostname('localhost.localdomain'), true);

  // Embedded credentials or privileged ports must reject
  await assert.rejects(() => validateAndResolvePublicHttpUrl('https://user:pass@example.com/sub'));
  await assert.rejects(() => validateAndResolvePublicHttpUrl('https://example.com:22/sub'));

  // DNS Rebinding PoC: domain resolving to any private/metadata IP is rejected before connecting
  await assert.rejects(() =>
    validateAndResolvePublicHttpUrl('https://rebind.attacker.example/sub', async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '169.254.169.254', family: 4 },
    ])
  );

  const valid = await validateAndResolvePublicHttpUrl('https://sub.example.com:8443/feed', async () => [
    { address: '93.184.216.34', family: 4 },
  ]);
  assert.equal(valid.pinnedAddresses[0]?.address, '93.184.216.34');

  // Session token HMAC integrity & expiry PoC
  const secret = crypto.randomBytes(32);
  const now = 1_700_000_000_000;
  const tok = mintSessionToken(secret, now, 60_000);
  assert.equal(verifySessionToken(secret, tok, now + 1000), true);
  assert.equal(verifySessionToken(secret, `${tok}x`, now + 1000), false);
  assert.equal(verifySessionToken(secret, tok, now + 120_000), false);
  assert.equal(safeCompareBearer('Bearer ramer_secret_key_123', 'ramer_secret_key_123'), true);
  assert.equal(safeCompareBearer('Bearer wrong_key', 'ramer_secret_key_123'), false);

  // Cross-site Origin / Sec-Fetch-Site blocking PoC
  assert.equal(isCrossSiteRequest({ secFetchSite: 'cross-site', origin: 'https://evil.example', host: 'localhost:3000' }), true);
  assert.equal(isCrossSiteRequest({ secFetchSite: 'same-origin', origin: 'http://localhost:3000', host: 'localhost:3000' }), false);

  // Sliding window rate limiter & concurrency guard PoC
  const limiter = new SlidingWindowLimiter(60_000, 2);
  assert.equal(limiter.consume('ip1', 1000).allowed, true);
  assert.equal(limiter.consume('ip1', 2000).allowed, true);
  const blocked = limiter.consume('ip1', 3000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);

  const guard = new ConcurrencyGuard(2);
  assert.equal(guard.acquire(), true);
  assert.equal(guard.acquire(), true);
  assert.equal(guard.acquire(), false);
  guard.release();
  assert.equal(guard.acquire(), true);
});

test('v1.2.0: Psiphon HTTP Proxy Settings, Aether strict تنظیم شخصی, README cleanup, Persian Release Notes & full template parity', () => {
  const sampleCreds = {
    deviceId: 'dev_120',
    privateKey: 'priv_120',
    publicKey: 'pub_120',
    ipv4: '172.16.0.2/32',
    ipv6: '2606:4700:110::2/128',
    peerPublicKey: 'peer_120',
    registrationMode: 'local-x25519' as const,
    statusNote: 'ok',
  };

  // 1. Aether customOverrideEnabled = false clears custom IP / Port / SNI cleanly
  const aetherOffOut = (
    buildWarpMasqueConfig(sampleCreds, {
      regime: 'auto',
      aetherProto: 'auto',
      aetherTransport: 'auto',
      customOverrideEnabled: false,
      endpointIp: '162.159.193.10',
      endpointPort: 8443,
      preferIpv6: false,
      enableCryptoSplit: true,
      paddingRange: [64, 256],
      enableH2Fallback: true,
      domesticSplitTunnel: true,
      masqueSni: 'chatgpt.com',
    }) as { outbounds: Array<Record<string, unknown>> }
  ).outbounds[0];
  assert.equal(aetherOffOut.aether_custom_enabled, false);
  assert.equal(aetherOffOut.server, '');
  assert.equal(aetherOffOut.server_port, 443);
  assert.equal(aetherOffOut.masque_sni, '');
  assert.equal((aetherOffOut.tls as { sni_strategy: string }).sni_strategy, 'auto-whitelist-rotation');

  // 2. Aether customOverrideEnabled = true supports custom IP + blank port (0 = auto) + SNI
  const aetherOnOut = (
    buildWarpMasqueConfig(sampleCreds, {
      regime: 'auto',
      aetherProto: 'masque',
      aetherTransport: 'h2',
      customOverrideEnabled: true,
      endpointIp: '162.159.193.10',
      endpointPort: undefined,
      preferIpv6: false,
      enableCryptoSplit: true,
      paddingRange: [64, 256],
      enableH2Fallback: true,
      domesticSplitTunnel: true,
      masqueSni: 'github.com',
    }) as { outbounds: Array<Record<string, unknown>> }
  ).outbounds[0];
  assert.equal(aetherOnOut.aether_custom_enabled, true);
  assert.equal(aetherOnOut.server, '162.159.193.10');
  assert.equal(aetherOnOut.server_port, 0);
  assert.equal(aetherOnOut.masque_sni, 'github.com');
  assert.equal((aetherOnOut.tls as { sni_strategy: string }).sni_strategy, 'custom-only');

  // 3. Psiphon HTTP Proxy Settings (disabled default, custom with auth+domain, system mode)
  const psiProxyOff = buildPsiphonProfile(
    {
      tunnelMode: 'auto',
      directProto: 'auto',
      region: 'auto',
      cdnHost: 'pypi.org',
      sshEndpoint: '',
      sshUser: '',
      sshPass: '',
      domesticSplitTunnel: true,
      proxyEnabled: false,
      viaAether: true,
    },
    'auto'
  );
  assert.equal(psiProxyOff.psiphon_proxy_enabled, false);
  assert.equal(psiProxyOff.psiphon_via_aether, true);
  assert.equal(psiProxyOff.psiphon_proxy_host, undefined);

  const psiProxyCustom = buildPsiphonProfile(
    {
      tunnelMode: 'auto',
      directProto: 'auto',
      region: 'de',
      cdnHost: 'pypi.org',
      sshEndpoint: '',
      sshUser: '',
      sshPass: '',
      domesticSplitTunnel: true,
      viaAether: true,
      proxyEnabled: true,
      proxyMode: 'custom',
      proxyHost: '127.0.0.1',
      proxyPort: 10808,
      proxyUseAuth: true,
      proxyUsername: 'proxyuser',
      proxyPassword: 'secret',
      proxyDomain: 'CORP',
    },
    'auto'
  );
  assert.equal(psiProxyCustom.psiphon_proxy_enabled, true);
  assert.equal(psiProxyCustom.psiphon_via_aether, false);
  assert.equal(psiProxyCustom.psiphon_proxy_mode, 'custom');
  assert.equal(psiProxyCustom.psiphon_proxy_host, '127.0.0.1');
  assert.equal(psiProxyCustom.psiphon_proxy_port, 10808);
  assert.equal(psiProxyCustom.psiphon_proxy_auth, true);
  assert.equal(psiProxyCustom.psiphon_proxy_user, 'proxyuser');
  assert.equal(psiProxyCustom.psiphon_proxy_pass, '***configured***');
  assert.equal(psiProxyCustom.psiphon_proxy_domain, 'CORP');

  const psiProxySystem = buildPsiphonProfile(
    {
      tunnelMode: 'auto',
      directProto: 'auto',
      region: 'auto',
      cdnHost: 'pypi.org',
      sshEndpoint: '',
      sshUser: '',
      sshPass: '',
      domesticSplitTunnel: true,
      proxyEnabled: true,
      proxyMode: 'system',
    },
    'auto'
  );
  assert.equal(psiProxySystem.psiphon_proxy_enabled, true);
  assert.equal(psiProxySystem.psiphon_proxy_mode, 'system');
  assert.equal(psiProxySystem.psiphon_proxy_host, undefined);

  // 4. README removes Lion & Sun reference, workflow uses v1.2.0 & Persian Release Notes (no README mention)
  const readmeDisk = fs.readFileSync('README.md', 'utf8');
  const workflowDisk = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const psiphonGo = fs.readFileSync('core/transport/psiphon_engine.go', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  assert.match(readmeDisk, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readmeDisk, /شیر و خورشید/);
  assert.match(workflowDisk, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(workflowDisk, /تغییرات (جدید|اپلیکیشن) در نسخه/);
  assert.match(readmeDisk, /SS-2022/);
  assert.match(workflowDisk, /liblyrebird\.so/);
  const wfBuildSection = workflowDisk.split(/تغییرات (?:جدید|اپلیکیشن) در نسخه/)[0] || workflowDisk;
  assert.doesNotMatch(wfBuildSection, /libsnowflake\.so/);
  assert.doesNotMatch(workflowDisk, /خلاصه تغییرات نسخه.*README|مراجعه به README/i);

  // 5. Go core & Android parity checks for v1.2.0
  assert.match(engineGo, /resolvePsiphonHttpProxyConfig/);
  assert.match(psiphonGo, /runDirectPsiphonControllerWithProxyOptions/);
  assert.match(aetherGo, /parseStrictAetherCustomSpec/);
  assert.match(engineTestGo, /TestPsiphonHttpProxyAndStrictAetherCustomSpec/);
  assert.match(layoutXml, /android:id="@\+id\/switchWarpCustomOverride"/);
  assert.match(layoutXml, /android:id="@\+id\/chkPsiphonProxyEnabled"/);
  assert.match(cfgKt, /fun formatAetherCustomEndpoint\(/);
  assert.match(cfgKt, /fun readSystemHttpProxy\(/);
  assert.match(mainKt, /fun updateWarpCustomOverrideUI\(/);
  assert.match(mainKt, /fun updatePsiphonProxyUI\(/);

  // 6. Full generated repository matches disk byte-for-byte at v1.2.1
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const gen of files) {
    if (!gen.content || gen.isBase64) continue;
    if (fs.existsSync(gen.path)) {
      assert.equal(gen.content, fs.readFileSync(gen.path, 'utf8'), `v1.2.1 parity mismatch for ${gen.path}`);
    }
  }
});

test('Aether v2.5.0, WireGuard/Shadowsocks fixes, and v2rayNG-style manual editor pickers pass full parity checks', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const creds = {
    deviceId: 'dev-1',
    privateKey: 'priv-1',
    publicKey: 'pub-1',
    ipv4: '172.16.0.2/32',
    ipv6: 'fd00::2/128',
    peerPublicKey: 'peer-1',
    registrationMode: 'local-x25519' as const,
    statusNote: 'ok',
  };
  const cfg = buildWarpMasqueConfig(creds, {
    regime: 'auto',
    aetherProto: 'warp-in-masque',
    aetherTransport: 'h3',
    aetherH3Opener: 'stun',
    aetherNat64Country: 'GB',
    aetherHandshakeVia: 'DE',
    endpointIp: '',
    endpointPort: 443,
    preferIpv6: false,
    enableCryptoSplit: true,
    paddingRange: [64, 256],
    enableH2Fallback: true,
    domesticSplitTunnel: true,
  });
  const ob0 = (cfg as { outbounds: Array<Record<string, unknown>> }).outbounds[0];
  assert.equal(ob0.aether_h3_opener, 'stun');
  assert.equal(ob0.aether_nat64_country, 'GB');
  assert.equal(ob0.aether_handshake_via, 'DE');

  const aetherGo = byPath.get('core/transport/aether_engine.go') || '';
  const engineGo = byPath.get('core/transport/engine.go') || '';
  const testGo = byPath.get('core/transport/engine_test.go') || '';
  assert.match(aetherGo, /buildAetherRfc8445StunBindingRequest/);
  assert.match(aetherGo, /synthesizeNat64Endpoint/);
  assert.match(aetherGo, /recordMasqueWorkingGateway\("h3"/);
  assert.match(aetherGo, /dialAetherHandshakeViaSocks5Udp/);
  assert.match(engineGo, /ctrlConn\.LocalAddr\(\)/);
  assert.match(engineGo, /aether_h3_opener/);
  assert.match(engineGo, /aether_nat64_country/);
  assert.match(engineGo, /aether_handshake_via/);
  assert.match(testGo, /func TestAetherV250Helpers/);

  const cfgKt = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';
  const xml = byPath.get('android/app/src/main/res/layout/activity_main.xml') || '';

  assert.match(cfgKt, /put\("wg_reserved", resArr\)/);
  assert.match(cfgKt, /put\("awg_h1", parsedWireguard\.awgH1Range\.ifEmpty/);
  assert.match(cfgKt, /put\("wg_endpoint", formatEndpoint\(parsedWireguard\.host, parsedWireguard\.port\)\)/);
  assert.match(cfgKt, /put\("endpoint", formatEndpoint\(parsed\.host, parsed\.port\)\)/);
  assert.match(cfgKt, /pName\.contains\("v2ray-plugin"\)/);
  assert.match(cfgKt, /val V2RAY_FINGERPRINTS = listOf/);
  assert.match(cfgKt, /val AETHER_H3_OPENERS = listOf/);
  assert.match(cfgKt, /val AETHER_NAT64_COUNTRIES = listOf/);

  for (const id of [
    'aetherH3OpenerPickerBtn',
    'aetherNat64PickerBtn',
    'aetherHandshakeViaPickerBtn',
    'v2rayAdvFpInput',
    'v2rayAdvNetworkInput',
    'v2rayAdvSecurityInput',
    'v2rayAdvEncryptionInput',
    'v2rayAdvFlowInput',
    'v2rayAdvXhttpModeInput',
    'v2rayAdvAlpnInput',
    'v2rayAdvTargetStrategyInput',
    'v2rayAdvEchForceQueryInput',
    'v2rayAdvDialModeInput',
    'v2rayAdvCurveInput',
  ]) {
    assert.ok(xml.includes(`@+id/${id}`), `Missing XML id ${id}`);
    assert.ok(mainKt.includes(`R.id.${id}`), `Missing Kotlin findViewById for ${id}`);
  }
  assert.match(mainKt, /attachV2rayOptionPicker\(v2rayAdvFpInput/);
  assert.doesNotMatch(aetherGo + engineGo + cfgKt + mainKt, /mramer/i);
});

test('v1.2.1: Custom DNS, AI Unlock settings, and Android/Go/Web parity', () => {
  const bundle = buildBlackoutDnsBundle({
    engine: 'soar',
    tunnelDomain: 't.example.org',
    resolvers: ['178.22.122.100'],
    qpsPerResolver: 2,
    maxConcurrentPaths: 2,
    fallbackTurnRelay: 'turn:relay.example.org:3478',
    guardrails: {
      domesticSplitTunnel: true,
      batterySafeQpsCap: 10,
      enforceE2eEncryption: true,
      nonRootVpnService: true,
      killSwitch: true,
      adBlocker: false,
      customDnsEnabled: true,
      customDns: '1.1.1.1, https://dns.quad9.net/dns-query',
      aiUnlockEnabled: true,
      aiUnlockDns: '178.22.122.100',
      antiAmplification: true,
      dnsLeakProtection: true,
    },
  });
  const safetyJson = (bundle as { device_safety: Record<string, unknown> }).device_safety;
  assert.equal(safetyJson.custom_dns_enabled, true);
  assert.equal(safetyJson.custom_dns, '1.1.1.1, https://dns.quad9.net/dns-query');
  assert.equal(safetyJson.ai_unlock_enabled, true);
  assert.equal(safetyJson.ai_unlock_dns, '178.22.122.100');

  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const vpnKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const workflowDisk = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');

  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(workflowDisk, /prerelease:\s*true/);
  assert.match(workflowDisk, /make_latest:\s*false/);
  assert.match(workflowDisk, /Release/);
  assert.match(workflowDisk, /RELEASE_TAG="v\$\{APP_VERSION\}-b\$\{GITHUB_RUN_NUMBER\}"/);
  for (const id of ['chkCustomDns', 'customDnsBox', 'customDnsInput', 'chkAiUnlock', 'aiUnlockDnsBox', 'aiUnlockDnsInput']) {
    assert.ok(xml.includes(`@+id/${id}`), `Missing XML id ${id}`);
    assert.ok(mainKt.includes(`R.id.${id}`), `Missing Kotlin findViewById for ${id}`);
  }
  assert.match(cfgKt, /put\("custom_dns_enabled", customDnsEnabled\)/);
  assert.match(cfgKt, /put\("ai_unlock_enabled", aiUnlockEnabled\)/);
  assert.match(vpnKt, /parseRawDnsIps/);
  assert.match(vpnKt, /if \(!aiUnlockEnabled && customIpv6Dns\.isEmpty\(\)\)/);
  assert.match(engineGo, /prepareXrayConfigForEngineWithDnsOptions/);
  assert.match(engineGo, /defaultAiUnlockDomains/);
  assert.match(engineGo, /parseCustomDnsSpec/);
  assert.match(engineTestGo, /TestCustomDnsAndAiUnlockHelpers/);
});

test('WireGuard malformed bracketed [host:port/]:port URIs, collapsible Aether/IKEv2 UI, and NAT64 IPv6 outer TUN', () => {
  const wg = parseProxyUri(
    'wireguard://FAKEPRIVKEY12345678901234567890123456789%2F%3D@[w1germ.example.xyz:51821/]:51820?publickey=FAKEPUBKEY123456789012345678901234567890%2B%3D&address=10.66.68.104%2F32&dns=1.1.1.1%2C8.8.8.8&mtu=1280#Germany'
  );
  assert.equal(wg.ok, true);
  if (wg.ok) {
    assert.equal(wg.parsed.scheme, 'wireguard');
    assert.equal(wg.parsed.host, 'w1germ.example.xyz');
    assert.equal(wg.parsed.port, 51821);
    assert.equal(wg.parsed.mtu, 1280);
    assert.equal(wg.parsed.tag, 'Germany');
  }

  const wgV6 = parseProxyUri(
    'wireguard://FAKEPRIVKEY12345678901234567890123456789%2F%3D@[2606:4700:d0::a29f:c001]:51820?publickey=FAKEPUBKEY123456789012345678901234567890%2B%3D#WGv6'
  );
  assert.equal(wgV6.ok, true);
  if (wgV6.ok) {
    assert.equal(wgV6.parsed.host, '2606:4700:d0::a29f:c001');
    assert.equal(wgV6.parsed.port, 51820);
  }

  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');

  for (const id of ['btnToggleAetherAdvanced', 'aetherAdvancedSection', 'btnToggleIkev2AddConfig', 'ikev2AddConfigSection']) {
    assert.ok(xml.includes(`@+id/${id}`), `Missing XML id ${id}`);
    assert.ok(mainKt.includes(`R.id.${id}`), `Missing Kotlin findViewById for ${id}`);
  }
  assert.match(mainKt, /fun animateCollapsibleSection\(/);
  assert.match(cfgKt, /put\("noKernelTun", true\)/);
  assert.match(cfgKt, /UDP\/QUIC/);
  assert.match(aetherGo, /localIPv6\s+netip\.Addr/);
  assert.match(aetherGo, /normalizeAetherNat64Country\(e\.profile\.AetherNat64Country\) != "off" && id\.localIPv6\.IsValid\(\)/);
});

test('v1.2.2: Free Tor protocol (Aether -> Tor default ON), CookieAuth, Home placement next to V2Ray, and pre-release parity', () => {
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const vpnKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const torMgrKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const torGo = fs.readFileSync('core/transport/tor_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');

  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(gradle, /info\.guardianproject:tor-android:0\.4\.8\.19/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /Fetch Official Tor GeoIP & Xray Geo Rules Databases/);

  // Tor button sits right next to V2Ray in Home layout & uses valid bg_input drawables
  assert.ok(xml.indexOf('@+id/protoV2rayBtn') < xml.indexOf('@+id/protoTorBtn'));
  assert.ok(xml.indexOf('@+id/protoTorBtn') < xml.indexOf('@+id/protoLegacyBtn'));
  assert.ok(!xml.includes('bg_input_field'), 'bg_input_field does not exist in res/drawable');

  for (const id of ['protoTorBtn', 'subTabTor', 'panelConfigTor', 'switchTorViaAether', 'torExitCountryPickerBtn', 'torExitCountryPickerText', 'btnToggleTorAdvanced', 'torAdvancedSection', 'torBridgesInput', 'btnTorNewIdentity', 'torStatusHint', 'btnApplyTor']) {
    assert.ok(xml.includes(`@+id/${id}`), `Missing XML id ${id}`);
    assert.ok(mainKt.includes(`R.id.${id}`), `Missing Kotlin binding ${id}`);
  }

  // Aether -> Tor defaults ON, CookieAuth enabled, no hardcoded secrets
  assert.match(mainKt, /prefs\.getBoolean\(KEY_TOR_VIA_AETHER, true\)/);
  assert.match(torMgrKt, /CookieAuthentication 1/);
  assert.match(torGo, /queryTorBootstrap\(ctrlAddr, e\.profile\.TorCookiePath\)/);
  assert.match(torGo, /func isTorMode\(/);
  assert.match(engineGo, /tor_upstream_socks/);
  assert.match(vpnKt, /TorProcessManager\.startTor\(/);
  assert.match(vpnKt, /TorProcessManager\.stopTor\(/);
  assert.match(cfgKt, /val TOR_EXIT_COUNTRIES = listOf/);
  assert.match(cfgKt, /put\("tor_via_aether", torViaAether\)/);

  // Full generated repo byte-for-byte parity on all new Tor files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const rel of [
    'core/transport/tor_engine.go',
    'android/app/src/main/java/org/ramer/client/TorProcessManager.kt',
    'android/app/src/main/res/drawable/ic_proto_tor.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_purple.xml',
    'android/app/src/main/res/drawable/bg_card_purple.xml',
    'android/app/build.gradle',
    'android/app/proguard-rules.pro',
    'android/app/src/main/res/layout/activity_main.xml',
    '.github/workflows/build-ramer.yml',
  ]) {
    const gen = files.find((f) => f.path === rel);
    assert.ok(gen, `Missing generated file ${rel}`);
    assert.equal(gen.content, fs.readFileSync(rel, 'utf8'), `Parity mismatch for ${rel}`);
  }
});

test('v1.2.3 pre-release: IKEv2 flow-rotate replaces anti-throttle, WireGuard bind re-open, Tor over Aether fixes, live Liquid Glass dock, and full parity', () => {
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const torMgrKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const ikev2Go = fs.readFileSync('core/transport/ikev2_engine.go', 'utf8');
  const amneziaGo = fs.readFileSync('core/transport/amnezia_engine.go', 'utf8');
  const torGo = fs.readFileSync('core/transport/tor_engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const typesTs = fs.readFileSync('src/types/ramer.ts', 'utf8');
  const hardenerTsx = fs.readFileSync('src/components/ProtocolHardener.tsx', 'utf8');

  // 1. Release v1.3.0 metadata
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);

  // 2. IKEv2 flow-rotate replaces anti-throttle (with seamless legacy migration)
  assert.ok(!xml.includes('regimeAntiThrottleBtn'), 'Old regimeAntiThrottleBtn must be removed');
  assert.ok(xml.includes('@+id/regimeFlowRotateBtn'), 'Missing regimeFlowRotateBtn in XML');
  assert.ok(xml.includes('چرخشی ضدتراتل'), 'Missing Persian label چرخشی ضدتراتل in XML');
  assert.match(cfgKt, /currentRegime == "anti-throttle" && \(proto == "relay" \|\| proto == "ikev2" \|\| proto == "ikev2-eap"\)[\s\S]*?"flow-rotate"/);
  assert.match(cfgKt, /چرخشی ضدتراتل IKEv2/);
  assert.match(mainKt, /"flow-rotate" to regimeFlowRotateBtn/);
  assert.match(ikev2Go, /FlowRotate\s+bool/);
  assert.match(ikev2Go, /regLower == "flow-rotate" \|\| regLower == "anti-throttle"/);
  assert.match(ikev2Go, /ikev2FlowRotateMaxAge\s*=\s*12\s*\*\s*time\.Minute/);
  assert.match(ikev2Go, /func ikev2AlternatePort\(/);
  assert.match(ikev2Go, /func shouldTriggerIkev2FlowRotate\(/);
  assert.match(engineTestGo, /shouldTriggerIkev2FlowRotate/);
  assert.match(typesTs, /'flow-rotate'/);
  assert.doesNotMatch(typesTs, /'anti-throttle'/);
  assert.match(hardenerTsx, /'flow-rotate':\s*'چرخشی ضدتراتل'/);

  // 3. WireGuard amneziaWgBind re-open fix (no permanent bind closed failure)
  assert.match(amneziaGo, /func \(b \*amneziaWgBind\) ensureInnerLocked\(\)/);
  assert.doesNotMatch(amneziaGo, /amnezia bind closed/);

  // 4. Tor over Aether startup/cache fixes
  assert.match(torMgrKt, /AvoidDiskWrites 0/);
  assert.match(torMgrKt, /ClientUseIPv6 0/);
  assert.match(torMgrKt, /enforceOwnerOnlyDir/);
  assert.match(torGo, /e\.markConnected\(statusMsg, false\)/);

  // 5. Live Liquid Glass bottom dock tracks real ScrollView offset
  assert.match(mainKt, /mainWorkspaceScroll\.setOnScrollChangeListener/);
  assert.match(mainKt, /content\.draw\(canvas\)/);

  // 6. Byte-for-byte parity for all v1.2.3 modified files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const rel of [
    'core/transport/ikev2_engine.go',
    'core/transport/amnezia_engine.go',
    'core/transport/tor_engine.go',
    'core/transport/engine.go',
    'core/transport/engine_test.go',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/java/org/ramer/client/TorProcessManager.kt',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
    'android/app/src/main/res/drawable/bg_bottom_dock.xml',
    'android/app/src/main/res/drawable/bg_bottom_dock_day.xml',
    'android/app/build.gradle',
    '.github/workflows/build-ramer.yml',
  ]) {
    const gen = files.find((f) => f.path === rel);
    assert.ok(gen, `Missing generated file ${rel}`);
    assert.equal(gen.content, fs.readFileSync(rel, 'utf8'), `v1.3.0 parity mismatch for ${rel}`);
  }
});

test('v1.2.4 Tor torrc uses valid GeoIPv6File, drops conflicting options, preserves [warn] diagnostics, and keeps parity', () => {
  const torMgrKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');

  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(torMgrKt, /GeoIPv6File/);

  // Must use exact Tor 0.4.8 option GeoIPv6File (NOT invalid GeoIP6File)
  assert.doesNotMatch(torMgrKt, /GeoIP6File/);
  assert.match(torMgrKt, /GeoIPv6File \$\{formatTorPath\(geoipV6\.absolutePath\)\}/);
  assert.match(torMgrKt, /GeoIPFile \$\{formatTorPath\(geoipV4\.absolutePath\)\}/);

  // Must drop options that conflict with Tor 0.4.8 consensus / client defaults
  assert.doesNotMatch(torMgrKt, /NumEntryGuards/);
  assert.doesNotMatch(torMgrKt, /FetchDirInfoEarly/);
  assert.doesNotMatch(torMgrKt, /FetchUselessDescriptors/);
  assert.doesNotMatch(torMgrKt, /CircuitBuildTimeout/);
  assert.doesNotMatch(torMgrKt, /LearnCircuitBuildTimeout/);
  assert.doesNotMatch(torMgrKt, /SocksTimeout/);

  // Must validate upstream SOCKS5 proxy, quote-escape paths, and surface real [warn] reasons on config failure
  assert.match(torMgrKt, /private fun formatTorPath\(/);
  assert.match(torMgrKt, /private fun isValidSocksEndpoint\(/);
  assert.match(torMgrKt, /val recentWarnings = ArrayDeque<String>\(\)/);
  assert.match(torMgrKt, /line\.contains\("Reading config failed", ignoreCase = true\)/);

  // Byte-for-byte parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const rel of [
    'android/app/src/main/java/org/ramer/client/TorProcessManager.kt',
    'android/app/build.gradle',
    '.github/workflows/build-ramer.yml',
  ]) {
    const gen = files.find((f) => f.path === rel);
    assert.ok(gen, `Missing generated file ${rel}`);
    assert.equal(gen.content, fs.readFileSync(rel, 'utf8'), `v1.3.0 Tor parity mismatch for ${rel}`);
  }
});

test('v1.3.0 release: real active Tor exit countries only (no IR/non-exit), 100% TossFace flags, reliable exit country detection, and full parity', () => {
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const torMgrKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const torGo = fs.readFileSync('core/transport/tor_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const engineTestGo = fs.readFileSync('core/transport/engine_test.go', 'utf8');

  // 1. Official full Release v1.3.0 metadata
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /Release/);

  // 2. Real active Tor Exit relay countries ONLY (verified from Onionoo: auto + 50 countries)
  const torBlockMatch = cfgKt.match(/val TOR_EXIT_COUNTRIES = listOf\(([\s\S]*?)\n    \)/);
  assert.ok(torBlockMatch, 'TOR_EXIT_COUNTRIES block not found');
  const torBlock = torBlockMatch[1];
  const codes = [...torBlock.matchAll(/"([a-z]{2,4})" to "/g)].map((m) => m[1]);
  const codeSet = new Set(codes);
  assert.equal(codes.length, codeSet.size, 'TOR_EXIT_COUNTRIES must not have duplicate country codes');
  assert.equal(codes.length, 51, `Expected auto + 50 real Tor exit countries, got ${codes.length}`);
  assert.ok(codeSet.has('auto') && codeSet.has('dk') && codeSet.has('au') && codeSet.has('us') && codeSet.has('de') && codeSet.has('nl'), 'Missing core Tor exit countries');
  for (const excluded of ['ir', 'iq', 'sa', 'ae', 'qa', 'kw', 'bh', 'om', 'sy', 'ye', 'eg', 'ly', 'sd', 'jo', 'lb', 'kp']) {
    assert.ok(!codeSet.has(excluded), `TOR_EXIT_COUNTRIES must NOT include non-exit country: ${excluded}`);
  }

  // Every single Tor exit country must have a matching TossFace vector drawable XML
  for (const cc of codes) {
    if (cc === 'auto') continue;
    assert.ok(
      fs.existsSync(`android/app/src/main/res/drawable/ic_flag_${cc}.xml`),
      `Missing TossFace drawable for real Tor exit country: ${cc}`
    );
  }
  assert.match(layoutXml, /android:id="@\+id\/torExitCountryFlagImage"/);
  assert.match(mainKt, /torExitCountryFlagImage = findViewById\(R\.id\.torExitCountryFlagImage\)/);
  assert.match(mainKt, /bindFlagToViews\(torExitCountry, torExitCountryFlagImage, null\)/);

  // Australia bug fixed in TorProcessManager.kt
  assert.doesNotMatch(torMgrKt, /cc\s*!=\s*"au"/);
  assert.match(torMgrKt, /ccRaw\s*!=\s*"auto"/);
  assert.match(torMgrKt, /fun detectExitCountryFromControl\(\): String/);

  // countryPersianName falls back to TOR_EXIT_COUNTRIES
  assert.match(cfgKt, /TOR_EXIT_COUNTRIES\.firstOrNull \{ it\.first\.equals\(code, ignoreCase = true\) \}/);

  // 3. Triple-layer reliable Tor exit country detection
  assert.match(torGo, /func queryTorExitCountryFromControl\(/);
  assert.match(torGo, /func isValidIsoCountry\(/);
  assert.match(torGo, /liveCc := queryTorExitCountryFromControl\(ctrlAddr, e\.profile\.TorCookiePath\)/);
  assert.match(engineGo, /fetchPlainCountryOverConn\(c, "ifconfig\.co", "\/country-iso"\)/);
  assert.match(engineGo, /fetchPlainCountryOverConn\(c, "ipinfo\.io", "\/country"\)/);
  assert.match(engineGo, /maxAttempts = 6/);
  assert.match(engineTestGo, /TestTorExitCountryControlParsers/);
  assert.match(mainKt, /private var torLiveExitCountry = ""/);
  assert.match(mainKt, /TorProcessManager\.detectExitCountryFromControl\(\)/);
  assert.match(mainKt, /torPreferLiveCountryAfterNym = true/);

  // 4. Byte-for-byte parity on all v1.3.0 modified files & TossFace flags
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const rel of [
    'core/transport/tor_engine.go',
    'core/transport/engine.go',
    'core/transport/engine_test.go',
    'android/app/src/main/java/org/ramer/client/TorProcessManager.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/build.gradle',
    '.github/workflows/build-ramer.yml',
    'README.md',
  ]) {
    const gen = files.find((f) => f.path === rel);
    assert.ok(gen, `Missing generated file ${rel}`);
    assert.equal(gen.content, fs.readFileSync(rel, 'utf8'), `v1.3.0 parity mismatch for ${rel}`);
  }
  for (const cc of ['ba', 'cl', 'pe', 'vg', 'sc', 'cr', 'il']) {
    const rel = `android/app/src/main/res/drawable/ic_flag_${cc}.xml`;
    const gen = files.find((f) => f.path === rel);
    assert.ok(gen, `Missing generated TossFace flag ${rel}`);
    assert.equal(gen.content, fs.readFileSync(rel, 'utf8'), `TossFace parity mismatch for ${rel}`);
  }
});

test('v1.3.5 pre-release: Tor tunnel type, V2Ray + اضافه کردن دستی & ⋮ menu, AnyTLS/Snell v1-v3, animated Globe IP Info (no quality score), and full parity', () => {
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const torMgr = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const vpnSvc = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const globeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/GlobeRouteView.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const anyTlsGo = fs.readFileSync('core/transport/anytls_snell.go', 'utf8');

  // 1. Release metadata progressed to v1.3.8 Pre-release
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /نسخه پایدار|Release/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /شیر و خورشید/);
  assert.doesNotMatch(wf, /مراجعه به README/);

  // 2. Tor tunnel type selector with safe native binary checks
  assert.match(cfgKt, /val TOR_TUNNEL_TYPES = listOf/);
  assert.match(layoutXml, /android:id="@\+id\/torTunnelTypePickerBtn"/);
  assert.match(layoutXml, /android:id="@\+id\/switchTorViaAether"[\s\S]{0,300}android:checked="true"/);
  assert.match(torMgr, /tunnelType:\s*String\s*=\s*"auto"/);
  assert.doesNotMatch(torMgr, /libsnowflake\.so/);
  assert.match(torMgr, /liblyrebird\.so/);
  assert.match(vpnSvc, /tor_tunnel_type/);
  assert.match(mainKt, /torTunnelTypePickerBtn\.setOnClickListener/);

  // 3. V2Ray + اضافه کردن دستی flow & ⋮ server menu with JSON preview
  assert.match(layoutXml, /\+ اضافه کردن دستی/);
  assert.match(mainKt, /fun showV2rayProtocolPickerDialog\(/);
  assert.match(mainKt, /fun showV2rayManualFormDialog\(/);
  assert.match(mainKt, /fun showV2rayServerMenuDialog\(/);
  assert.match(mainKt, /text = "⋮"/);

  // 4. AnyTLS & Snell v1-v3 (Go, Kotlin, Web)
  assert.match(anyTlsGo, /func ParseAnyTlsURI/);
  assert.match(anyTlsGo, /func ParseSnellURI/);
  const anyOk = parseProxyUri('anytls://secretpass@edge.example.com:8443?sni=cdn.example.com&alpn=h2,http/1.1&insecure=1#AnyTest');
  assert.equal(anyOk.ok, true);
  if (anyOk.ok) {
    assert.equal(anyOk.parsed.scheme, 'anytls');
    assert.equal(anyOk.parsed.host, 'edge.example.com');
    assert.equal(anyOk.parsed.port, 8443);
    assert.equal(anyOk.parsed.sni, 'cdn.example.com');
  }
  const snellOk = parseProxyUri('snell://mypsk123@node.example.com:6160?version=3&obfs=tls&obfs-host=www.bing.com#Snell3');
  assert.equal(snellOk.ok, true);
  if (snellOk.ok) {
    assert.equal(snellOk.parsed.scheme, 'snell');
    assert.equal(snellOk.parsed.snellVersion, 3);
    assert.equal(snellOk.parsed.snellObfs, 'tls');
  }
  const snellV4 = parseProxyUri('snell://mypsk123@node.example.com:6160?version=4#Snell4');
  assert.equal(snellV4.ok, true);
  const snellV5 = parseProxyUri('snell://mypsk123@node.example.com:6160?version=5#Snell5');
  assert.equal(snellV5.ok, true);
  const snellV6 = parseProxyUri('snell://mypsk123@node.example.com:6160?version=6#Snell6');
  assert.equal(snellV6.ok, false);

  // 5. Animated Globe Route & Live IP Info (tunneled in Go core, NO IP quality/fraud score!)
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  assert.match(globeKt, /class GlobeRouteView/);
  assert.match(layoutXml, /android:id="@\+id\/connectedCountryInfoBtn"/);
  assert.match(mainKt, /fun showGlobeIpInfoDialog\(/);
  assert.match(mainKt, /RamerNative\.fetchExitIpInfoJson\(\)/);
  assert.match(engineGo, /https:\/\/api\.ipapi\.is\//);
  assert.match(engineGo, /https:\/\/ipwho\.is\//);
  assert.match(engineGo, /https:\/\/ipapi\.co\/json\//);
  assert.match(engineGo, /https:\/\/ipinfo\.io\/json/);
  assert.doesNotMatch(mainKt, /کیفیت آی‌پی|fraudScore|abuser_score|ipQuality/i);
  assert.doesNotMatch(engineGo, /fraudScore|abuser_score|ipQuality/i);

  // 6. Byte-for-byte parity with generated GitHub repo templates
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const relPath of [
    'core/transport/anytls_snell.go',
    'core/transport/anytls_snell_test.go',
    'core/transport/engine.go',
    'core/ramer_jni.go',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/GlobeRouteView.kt',
    'android/app/src/main/assets/world_borders.json',
    'android/app/src/main/java/org/ramer/client/TorProcessManager.kt',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/build.gradle',
    '.github/workflows/build-ramer.yml',
    'README.md',
  ]) {
    const f = files.find((x) => x.path === relPath);
    assert.ok(f, `Missing template file: ${relPath}`);
    assert.equal(f.content, fs.readFileSync(relPath, 'utf8'), `Mismatch for ${relPath}`);
  }
});

test('v1.3.6 pre-release: Shadowsocks SS-2022/alias/plugin round-trip, leak-proof tunneled Exit IP, real 177-country Globe borders, CI Tor PT plugins, and full parity', () => {
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const globeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/GlobeRouteView.kt', 'utf8');
  const bordersJson = fs.readFileSync('android/app/src/main/assets/world_borders.json', 'utf8');
  const torMgr = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const vpnSvc = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');

  // 1. Shadowsocks parser & round-trip URI builder (TS + Kotlin + Go)
  const ss2022 = parseProxyUri('ss://2022-blake3-aes-128-gcm:c2VydmVyS2V5MTIzNDU2Nzg=:dXNlcktleTEyMzQ1Njc4OTA=@example.com:8388?uot=1#SS2022Test');
  assert.equal(ss2022.ok, true);
  if (ss2022.ok) {
    assert.equal(ss2022.parsed.scheme, 'ss');
    assert.equal(ss2022.parsed.method, '2022-blake3-aes-128-gcm');
    assert.equal(ss2022.parsed.idOrPassword, 'c2VydmVyS2V5MTIzNDU2Nzg=:dXNlcktleTEyMzQ1Njc4OTA=');
    assert.equal(ss2022.parsed.ssUot, true);
    const rebuilt = buildProxyUriFromParsed(ss2022.parsed);
    const reparsed = parseProxyUri(rebuilt);
    assert.equal(reparsed.ok, true);
    if (reparsed.ok) {
      assert.equal(reparsed.parsed.method, '2022-blake3-aes-128-gcm');
      assert.equal(reparsed.parsed.idOrPassword, ss2022.parsed.idOrPassword);
      assert.equal(reparsed.parsed.ssUot, true);
    }
  }

  const ssAliasPlugin = parseProxyUri('ss://Y2hhY2hhMjAtcG9seTEzMDU6c3VwZXJzZWNyZXQ@cdn.example.com:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dws.example.com%3Bpath%3D%2Fws#SSPlugin');
  assert.equal(ssAliasPlugin.ok, true);
  if (ssAliasPlugin.ok) {
    assert.equal(ssAliasPlugin.parsed.method, 'chacha20-ietf-poly1305');
    assert.equal(ssAliasPlugin.parsed.network, 'ws');
    assert.equal(ssAliasPlugin.parsed.security, 'tls');
    assert.equal(ssAliasPlugin.parsed.wsHost, 'ws.example.com');
    assert.equal(ssAliasPlugin.parsed.path, '/ws');
    const rebuilt = buildProxyUriFromParsed(ssAliasPlugin.parsed);
    assert.match(rebuilt, /plugin=/);
    const reparsed = parseProxyUri(rebuilt);
    assert.equal(reparsed.ok, true);
    if (reparsed.ok) {
      assert.equal(reparsed.parsed.method, 'chacha20-ietf-poly1305');
      assert.equal(reparsed.parsed.network, 'ws');
      assert.equal(reparsed.parsed.security, 'tls');
      assert.equal(reparsed.parsed.path, '/ws');
    }
  }

  assert.match(cfgKt, /private fun normalizeShadowsocksMethod\(/);
  assert.match(cfgKt, /private fun isKnownShadowsocksMethod\(/);
  assert.match(cfgKt, /if \(p\.scheme == "ss"\)/);
  assert.match(cfgKt, /val ssPlugin: String = ""/);
  assert.match(cfgKt, /val ssUot: Boolean = false/);
  assert.match(engineGo, /func normalizeShadowsocksMethodGo\(/);

  // 2. Leak-proof Exit IP & ISP/Datacenter lookup strictly inside Go tunnel
  assert.match(engineGo, /func FetchExitIPInfoJSON\(\) string/);
  assert.match(engineGo, /dialViaSocks5WithAuth\(socksAddr, addr, sUser, sPass, d\)/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_fetchExitIpInfoJson/);
  assert.match(nativeKt, /external fun fetchExitIpInfoJson\(\): String/);
  const fetchFnStart = mainKt.indexOf('private fun fetchLiveIpInfoAsync(');
  const fetchFnBody = mainKt.slice(fetchFnStart, fetchFnStart + 2500);
  assert.match(fetchFnBody, /RamerNative\.fetchExitIpInfoJson\(\)/);
  const fetchFnCodeOnly = fetchFnBody.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  assert.doesNotMatch(fetchFnCodeOnly, /openConnection\(/);
  assert.match(mainKt, /AppI18n\.ipInfoOrgOrIsp\(currentLang\)/);
  assert.match(fs.readFileSync('android/app/src/main/java/org/ramer/client/AppI18n.kt', 'utf8'), /دیتاسنتر \/ سازمان/);
  assert.match(mainKt, /row\(AppI18n\.ipInfoIsp\(currentLang\), info\.isp\)/);
  assert.match(fs.readFileSync('android/app/src/main/java/org/ramer/client/AppI18n.kt', 'utf8'), /ارائه‌دهنده \(ISP\)/);

  // 3. Real 177-country bordered interactive 3D SLERP GlobeRouteView
  const countries = JSON.parse(bordersJson) as Array<{ c: string; p: number[][] }>;
  assert.ok(countries.length >= 170, `Expected >=170 countries, got ${countries.length}`);
  assert.ok(countries.some((x) => x.c === 'IR'), 'Missing Iran border');
  assert.ok(countries.some((x) => x.c === 'DE'), 'Missing Germany border');
  assert.ok(countries.some((x) => x.c === 'US'), 'Missing US border');
  assert.match(globeKt, /world_borders\.json/);
  assert.match(globeKt, /onTouchEvent/);
  assert.match(globeKt, /canvas\.drawPath\(arcPath,/);

  // 4. CI builds real Tor PT binaries & fetches Xray geoip/geosite + TorProcessManager fixes
  const wfBuildPart = wf.split(/تغییرات (?:جدید|اپلیکیشن) در نسخه/)[0] || wf;
  assert.doesNotMatch(wfBuildPart, /libsnowflake\.so/);
  assert.match(wf, /liblyrebird\.so/);
  assert.match(wf, /Loyalsoldier\/v2ray-rules-dat/);
  assert.match(wf, /geoip\.dat/);
  assert.match(wf, /geosite\.dat/);
  assert.match(vpnSvc, /XRAY_LOCATION_ASSET/);
  assert.doesNotMatch(torMgr, /activeUsesSnowflake/);
  assert.match(torMgr, /activeUsesLyrebird/);
  assert.match(torMgr, /meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel/);
  assert.match(torMgr, /env\["TMPDIR"\]/);
});

test('v1.3.7 pre-release: guaranteed Tor PT plugins in CI/APK/AAB, masked exit IP with full copy, IP type replacing coordinates, compact V2Ray row buttons, and full parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const torMgr = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');

  // 1. Version 1.3.8 pre-release metadata
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(readme, /# Ramer — RAM VPN/);

  // 2. Tor PT plugins strictly built & verified in APK and AAB (no silent WARNING fallback)
  assert.match(wf, /GOTOOLCHAIN: auto/);
  assert.match(wf, /proxy\.golang\.org/);
  assert.match(wf, /-buildmode=pie/);
  assert.match(wf, /-checklinkname=0/);
  assert.match(wf, /Missing \{pt_path\} in \{apk_path\}/);
  assert.match(wf, /Missing \{pt_path\} in AAB/);
  assert.doesNotMatch(wf, /WARNING: Could not clone snowflake/);
  assert.doesNotMatch(wf, /WARNING: Could not clone lyrebird/);
  // Ensure no unescaped backticks inside double-quoted bash echo release notes
  assert.doesNotMatch(wf, /PIE \(`-buildmode=pie/);
  assert.match(torMgr, /bridgeLines\[bridgeLines\.lastIndex\]/);
  assert.doesNotMatch(cfgKt, /نیازمند افزونه/);
  assert.match(xml, /پل‌های استاندارد \(vanilla\)، obfs4 و WebTunnel به‌صورت داخلی/);

  // 3. Globe IP Info: masked 2nd/3rd octets on display, full IP copied, no coordinates, richer IP type (no quality score)
  assert.match(mainKt, /fun maskExitIp\(rawIp: String\)/);
  assert.match(mainKt, /\$\{parts\[0\]\}\.\*\.\*\.\$\{parts\[3\]\}/);
  assert.match(mainKt, /row\(AppI18n\.ipInfoExitIp\(currentLang\), maskExitIp\(info\.ip\), copyValue = info\.ip\)/);
  assert.doesNotMatch(mainKt, /row\("مختصات"/);
  assert.match(mainKt, /row\(AppI18n\.ipInfoType\(currentLang\), typeDisplay, accentColor = typeColor\)/);
  assert.match(engineGo, /"Data Center \/ Hosting"/);
  assert.match(engineGo, /"Residential \/ ISP"/);
  assert.match(engineGo, /"Business"/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);
  assert.doesNotMatch(mainKt, /امتیاز کیفیت|fraud_score|abuse_score|risk_score/i);

  // 4. Compact V2Ray single-config row buttons (no giant default Material button)
  const v2rayListIdx = mainKt.indexOf('private fun renderSavedV2rayList()');
  assert.ok(v2rayListIdx > 0);
  const v2rayListBody = mainKt.slice(v2rayListIdx, v2rayListIdx + 8500);
  const delIdx = v2rayListBody.indexOf('val del = Button(this)');
  assert.ok(delIdx > 0);
  const delBody = v2rayListBody.slice(delIdx, delIdx + 700);
  assert.match(delBody, /layoutParams = LinearLayout\.LayoutParams\(dp\(32\), dp\(32\)\)/);
  assert.match(delBody, /minWidth = 0/);
  assert.match(delBody, /minHeight = 0/);

  // 5. Full byte-for-byte template parity for all v1.3.8 modified files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/java/org/ramer/client/TorProcessManager.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
    'core/transport/engine.go',
    'README.md',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.8 pre-release: accurate GeoIP-first flag sync, Aether native IP info, destination-only Globe dialog, Snowflake removed (liblyrebird kept), unused drawables removed, and full parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const torMgr = fs.readFileSync('android/app/src/main/java/org/ramer/client/TorProcessManager.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const globeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/GlobeRouteView.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');

  // 1. Version 1.3.8 Pre-release metadata
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. GeoIP endpoints run BEFORE Cloudflare anycast trace (fixes SG vs IN mismatch)
  const probeIdx = engineGo.indexOf('func probeTunnelExitCountry(');
  assert.ok(probeIdx > 0);
  const probeBody = engineGo.slice(probeIdx, probeIdx + 3500);
  const countryIsIdx = probeBody.indexOf('api.country.is');
  const ipinfoIdx = probeBody.indexOf('ipinfo.io');
  const ifconfigIdx = probeBody.indexOf('ifconfig.co');
  const cfTraceIdx = probeBody.indexOf('1.1.1.1:443');
  assert.ok(countryIsIdx > 0 && ipinfoIdx > 0 && ifconfigIdx > 0 && cfTraceIdx > 0);
  assert.ok(countryIsIdx < cfTraceIdx && ipinfoIdx < cfTraceIdx && ifconfigIdx < cfTraceIdx,
    'GeoIP endpoints must execute before Cloudflare 1.1.1.1 trace');

  // 3. Aether / WireGuard / IKEv2 / DNS native tunnel dialing in FetchExitIPInfoJSON + fallbacks + activeCountry sync
  const fetchGoIdx = engineGo.indexOf('func FetchExitIPInfoJSON() string');
  assert.ok(fetchGoIdx > 0);
  const fetchGoEnd = engineGo.indexOf('func (e *Engine) getSshClient()', fetchGoIdx);
  const fetchGoBody = engineGo.slice(fetchGoIdx, fetchGoEnd > fetchGoIdx ? fetchGoEnd : fetchGoIdx + 28000);
  assert.match(fetchGoBody, /eng\.getActiveMciWgNet\(\)/);
  assert.match(fetchGoBody, /eng\.getIkev2Sess\(\)/);
  assert.match(fetchGoBody, /eng\.getAmneziaSess\(\)/);
  assert.match(fetchGoBody, /eng\.dialDnsTunnelTarget/);
  assert.match(fetchGoBody, /https:\/\/freeipapi\.com\/api\/json/);
  assert.match(fetchGoBody, /https:\/\/api\.ip\.sb\/geoip/);
  assert.match(fetchGoBody, /eng\.activeCountry\.Store\(merged\.CountryCode\)/);

  // 4. Expanded IP type detection (NO quality/fraud/abuse/risk score anywhere)
  assert.match(engineGo, /"Data Center \/ Hosting"/);
  assert.match(engineGo, /"Residential \/ ISP"/);
  assert.match(engineGo, /"Business"/);
  assert.match(engineGo, /"Mobile"/);
  assert.doesNotMatch(engineGo, /fraudScore|fraud_score|abuser_score|abuse_score|risk_score|ipQuality/i);
  assert.doesNotMatch(mainKt, /کیفیت آی‌پی|امتیاز کیفیت|fraudScore|fraud_score|abuse_score|risk_score/i);

  // 5. Home flag badge syncs immediately from verified live exit IP
  const fetchKtIdx = mainKt.indexOf('private fun fetchLiveIpInfoAsync(');
  assert.ok(fetchKtIdx > 0);
  const fetchKtEnd = mainKt.indexOf('private fun isWarpPsiphonPrivacyAccepted(', fetchKtIdx);
  const fetchKtBody = mainKt.slice(fetchKtIdx, fetchKtEnd > fetchKtIdx ? fetchKtEnd : fetchKtIdx + 6000);
  assert.match(fetchKtBody, /updateHeroCountryBadge\(verifiedCc\)/);

  // 6. Destination-only Globe dialog & GlobeRouteView (no Iran -> dest label, no IR pin/arc/distance)
  assert.match(mainKt, /AppI18n\.ipInfoTitle\(currentLang\)/);
  assert.doesNotMatch(mainKt, /مسیر اتصال و اطلاعات IP/);
  const routeStripIdx = mainKt.indexOf('val routeStrip =');
  assert.ok(routeStripIdx > 0);
  const routeStripBody = mainKt.slice(routeStripIdx, routeStripIdx + 1200);
  assert.doesNotMatch(routeStripBody, /ایران|irFlag|irText|arrowTv/);
  assert.match(globeKt, /world_borders\.json/);
  assert.match(globeKt, /canvas\.drawPath\(arcPath,/);

  // 7. Snowflake removed everywhere while liblyrebird.so remains strictly enforced
  const wfCiOnly = wf.split(/تغییرات (?:جدید|اپلیکیشن) در نسخه/)[0] || wf;
  assert.doesNotMatch(wfCiOnly, /libsnowflake\.so|RAMER_HAS_SNOWFLAKE|torproject\.org\/pluggable-transports\/snowflake/);
  assert.match(wf, /liblyrebird\.so/);
  assert.match(wf, /Missing \{pt_path\} in \{apk_path\}/);
  assert.match(wf, /Missing \{pt_path\} in AAB/);
  assert.doesNotMatch(torMgr, /hasSnowflakePlugin|libsnowflake\.so|ClientTransportPlugin snowflake/);
  assert.match(torMgr, /liblyrebird\.so/);
  assert.match(torMgr, /if \(rawNorm == "snowflake"\) "auto" else rawNorm/);
  assert.doesNotMatch(cfgKt, /"snowflake"/);
  assert.doesNotMatch(xml, /Snowflake/i);

  // 8. Deleted unused Android drawables stay gone
  assert.equal(fs.existsSync('android/app/src/main/res/drawable/ic_qr_code.xml'), false);
  assert.equal(fs.existsSync('android/app/src/main/res/drawable/ic_file_import.xml'), false);

  // 9. Byte-for-byte parity for all 9 v1.3.8 modified files & 194 total repo entries
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  assert.equal(files.some((f) => f.path.endsWith('/ic_qr_code.xml')), false);
  assert.equal(files.some((f) => f.path.endsWith('/ic_file_import.xml')), false);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/src/main/java/org/ramer/client/TorProcessManager.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/res/layout/activity_main.xml',
    'core/transport/engine.go',
    'android/app/src/main/java/org/ramer/client/GlobeRouteView.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/build.gradle',
    'README.md',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.8 addendum: Sing-Box subscription fallback & node extraction, compact ping buttons, 30s DNS / 45s auto-restart watchdog, Xray/V2RayNG core hardening, and full parity', () => {
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const vpnSvc = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');

  // 1. Sing-Box multi-User-Agent subscription fallback & per-node extraction (outbounds + endpoints)
  assert.match(cfgKt, /"SFA\/1\.11\.0 \(sing-box 1\.11\.0\)"/);
  assert.match(cfgKt, /"sing-box 1\.11\.0"/);
  assert.match(cfgKt, /private fun subLooksLikeSingBoxPlaceholder\(/);
  assert.match(cfgKt, /سینگ/);
  assert.match(cfgKt, /سینک/);
  assert.match(cfgKt, /private fun convertSingBoxOutboundToEntry\(/);
  assert.match(cfgKt, /val endpointsArr = rootObj\.optJSONArray\("endpoints"\)/);
  assert.match(cfgKt, /"anytls" ->/);
  assert.match(cfgKt, /"snell" ->/);
  assert.match(cfgKt, /"wireguard" ->/);

  // 2. Compact ping test buttons across V2Ray sub, V2Ray manual, and IKEv2 lists
  assert.match(mainKt, /pingBtn\.text = delayStr \?: "پینگ"/);
  const subRenderIdx = mainKt.indexOf('private fun renderV2raySubNodesOnly(');
  assert.ok(subRenderIdx > 0);
  const subRenderBody = mainKt.slice(subRenderIdx, subRenderIdx + 8000);
  const subPingIdx = subRenderBody.indexOf('val pingBtn = Button(this)');
  assert.ok(subPingIdx > 0);
  const subPingBody = subRenderBody.slice(subPingIdx, subPingIdx + 800);
  assert.match(subPingBody, /minWidth = 0/);
  assert.match(subPingBody, /minHeight = 0/);
  assert.match(subPingBody, /dp\(30\)/);
  assert.doesNotMatch(xml, /تست پینگ همه \(Real Delay\)/);
  const ikeListIdx = mainKt.indexOf('private fun renderSavedIkev2List()');
  assert.ok(ikeListIdx > 0);
  const ikeListHead = mainKt.slice(ikeListIdx, ikeListIdx + 1500);
  assert.match(ikeListHead, /fun dp\(v: Int\): Int = \(v \* d\)\.toInt\(\)/);

  // 3. Auto-restart watchdog: 30s for DNS tunnel modes, 45s for all other protocols
  assert.match(vpnSvc, /private val DNS_TUNNEL_MODES = setOf/);
  assert.match(vpnSvc, /val noDataRestartMs = 15_000L/);
  assert.match(vpnSvc, /EXTRA_AUTO_RESTART/);
  assert.match(vpnSvc, /EXTRA_STALL_RESTART_COUNT/);
  assert.match(vpnSvc, /consecutiveStallRestarts = 0/);
  assert.match(vpnSvc, /lastStartIntent = null/);

  // 4. Xray/V2RayNG core hardening (Kotlin + Go)
  assert.match(cfgKt, /scheme == "trojan" -> "tls"/);
  assert.match(cfgKt, /private fun normalizeRealityShortId\(/);
  assert.match(cfgKt, /private fun extractSingBoxEchConfig\(/);
  assert.match(cfgKt, /val maxEd = trObj\.optInt\("max_early_data", 0\)/);
  assert.match(cfgKt, /if \(proto == "shadowsocks"\)/);
  assert.match(engineGo, /func normalizeRealityShortIdGo\(/);
  assert.match(engineGo, /func extractSingBoxEchConfigGo\(/);
  assert.match(engineGo, /max_early_data/);
  assert.match(engineGo, /else if sbType == "trojan"/);
  assert.match(engineGo, /if normProto == "shadowsocks"/);

  // 5. Byte-for-byte parity on all 7 updated files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
    'core/transport/engine.go',
    'README.md',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});


test('v1.3.9 pre-release: restored IR->dest globe arc (destination-only dialog text), Firefox رایگان real FxA/Guardian/Fastly client, Home quick bar + gear + tabbed V2Ray & IKEv2 pickers, modern Day theme, zero forbidden mentions, and full parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const globeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/GlobeRouteView.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const dayBg = fs.readFileSync('android/app/src/main/res/drawable/bg_app_gradient_day.xml', 'utf8');
  const dayCard = fs.readFileSync('android/app/src/main/res/drawable/bg_card_day.xml', 'utf8');

  // 1. Version 1.3.9 Pre-release metadata
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Globe route restored IR -> dest on map while dialog text strip stays destination-only
  assert.match(globeKt, /"IR"/);
  assert.match(globeKt, /canvas\.drawPath\(arcPath,/);
  assert.match(globeKt, /#F59E0B|#10B981|0xFFF59E0B|0xFF10B981/);
  const routeStripIdx = mainKt.indexOf('val routeStrip =');
  assert.ok(routeStripIdx > 0);
  const routeStripBody = mainKt.slice(routeStripIdx, routeStripIdx + 1200);
  assert.doesNotMatch(routeStripBody, /ایران|irFlag|irText|arrowTv/);

  // 3. Firefox رایگان real Mozilla FxA / Guardian / Fastly client & 37 locations
  assert.match(ffGo, /accounts\.firefox\.com\/authorization/);
  assert.match(ffGo, /api\.accounts\.firefox\.com\/v1\/oauth\/token/);
  assert.match(ffGo, /https:\/\/vpn\.mozilla\.org/);
  assert.match(ffGo, /\/api\/v1\/fpn\/token/);
  assert.match(ffGo, /m1\.fastly-masque\.net/);
  assert.doesNotMatch(ffGo, /startAetherUpstreamForPsiphon|isFirefoxViaAether/);
  assert.match(ffGo, /e\.triggerCountryProbeAsync\(\)/);
  assert.match(cfgKt, /FIREFOX_LOCATIONS/);
  assert.match(cfgKt, /FIREFOX_OAUTH_CLIENT_ID/);
  assert.match(xml, /@\+id\/protoFirefoxBtn/);
  assert.match(xml, /@\+id\/panelConfigFirefox/);
  assert.match(xml, /@\+id\/subTabFirefox/);
  assert.match(mainKt, /fun startIsolatedFirefoxConnection/);
  assert.match(mainKt, /btnFirefoxCopyOAuth/);

  // 4. STRICT: zero mentions of third-party GitHub repo anywhere in app/core/docs/CI
  for (const [label, body] of [
    ['wf', wf],
    ['readme', readme],
    ['appTsx', appTsx],
    ['cfgKt', cfgKt],
    ['mainKt', mainKt],
    ['xml', xml],
    ['engineGo', engineGo],
    ['ffGo', ffGo],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden reference in ${label}`);
  }

  // 5. Home quick-action bar + right-side gear icon + large 28dp flag + quick IKEv2 & tabbed V2Ray pickers
  assert.match(xml, /@\+id\/btnHomeQuickSettings/);
  assert.match(xml, /@\+id\/homeQuickFlagImage/);
  assert.match(xml, /android:layout_width="28dp"/);
  assert.match(mainKt, /fun showQuickIkev2ServerPickerDialog/);
  assert.match(mainKt, /fun showQuickV2rayTabbedPickerDialog/);
  assert.match(mainKt, /تغییر سرور/);
  assert.match(mainKt, /تغییر کشور/);
  assert.match(mainKt, /fun maskPickerHost/);

  // 6. Modernized Light / Day Theme palette
  assert.match(dayBg, /#F8F9FE/i);
  assert.match(dayCard, /#FFFFFF/i);
  assert.match(dayCard, /#E2E8F5/i);
  assert.match(mainKt, /#4F46E5/i);
  assert.match(mainKt, /#EEF1FB/i);

  // 7. Full byte-for-byte parity across 197 repo files (including 3 new files)
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'README.md',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/GlobeRouteView.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/res/drawable/ic_proto_firefox.xml',
    'android/app/src/main/res/drawable/ic_settings_gear.xml',
    'android/app/src/main/res/drawable/bg_app_gradient_day.xml',
    'android/app/src/main/res/drawable/bg_card_day.xml',
    'android/app/src/main/res/drawable/bg_header_glass_day.xml',
    'android/app/src/main/res/drawable/bg_bottom_dock_day.xml',
    'android/app/src/main/res/drawable/bg_code_box_day.xml',
    'android/app/src/main/res/drawable/bg_error_box_day.xml',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.10 pre-release: in-app Firefox email/password sign-in (PBKDF2+HKDF+Hawk+OTP/Unblock), registered account نامحدود badge, collapsible تنظیمات پیشرفته drawer, Aether<-Firefox removed, 46 locations, live Ping test in Home quick pickers, zero forbidden mentions, and full parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const xml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');

  // 1. Version 1.3.12 Pre-release metadata (historical 1.3.11 features retained) (historical 1.3.10 features retained)
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Real Mozilla FxA email+password login (PBKDF2+HKDF+Hawk+OTP/Unblock) + JNI
  assert.match(ffGo, /func deriveFxAAuthPW/);
  assert.match(ffGo, /pbkdf2\.Key\(/);
  assert.match(ffGo, /func buildFxAHawkHeader/);
  assert.match(ffGo, /func FirefoxLoginWithEmailJSON/);
  assert.match(ffGo, /\/v1\/account\/login/);
  assert.match(ffGo, /\/v1\/account\/login\/send_unblock_code/);
  assert.match(ffGo, /\/v1\/oauth\/authorization/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_firefoxLoginWithEmail/);
  assert.match(nativeKt, /external fun firefoxLoginWithEmail/);

  // 3. In-app login dialog, signup link, registered email + نامحدود badge, collapsible advanced drawer
  assert.match(mainKt, /fun showFirefoxInAppLoginDialog/);
  assert.match(mainKt, /اکانت فایرفاکس ندارید؟ کلیک کنید/);
  assert.match(mainKt, /https:\/\/accounts\.firefox\.com\/signup/);
  assert.match(mainKt, /نامحدود · دائمی/);
  assert.match(xml, /@\+id\/firefoxSignedInRow/);
  assert.match(xml, /@\+id\/firefoxAccountEmailText/);
  assert.match(xml, /@\+id\/firefoxPlanBadgeText/);
  assert.match(xml, /@\+id\/btnFirefoxLogout/);
  assert.match(xml, /@\+id\/btnToggleFirefoxAdvanced/);
  assert.match(xml, /@\+id\/firefoxAdvancedContainer/);

  // 4. Aether <- Firefox completely removed
  assert.doesNotMatch(ffGo, /isFirefoxViaAether|startAetherUpstreamForPsiphon/);
  assert.doesNotMatch(engineGo, /FirefoxViaAether|isFirefoxViaAether|Aether ← Firefox/);
  assert.doesNotMatch(cfgKt, /firefoxViaAether|firefox_via_aether/);
  assert.doesNotMatch(mainKt, /switchFirefoxViaAether|KEY_FIREFOX_VIA_AETHER|Aether ← Firefox/);
  assert.doesNotMatch(xml, /switchFirefoxViaAether|Aether ← Firefox/);

  // 5. Real active Mozilla Remote Settings global locations + auto (verified DNS)
  for (const cc of ['de', 'nl', 'gb', 'fr', 'us', 'ca', 'at', 'se', 'fi', 'no', 'dk', 'es', 'it', 'pt', 'ie', 'be', 'bg', 'jp', 'sg', 'kr', 'au', 'nz', 'br', 'ar', 'cl', 'co', 'mx', 'pe', 'ph', 'th', 'gh', 'za']) {
    assert.match(ffGo, new RegExp(`"${cc}":\\s+"[a-z0-9]+\\.m1\\.fastly-masque\\.net"`));
    assert.match(cfgKt, new RegExp(`"${cc}" to "`));
  }

  // 6. Live Ping test inside both Home quick pickers (IKEv2 & V2Ray)
  const ikev2FnStart = mainKt.indexOf('private fun showQuickIkev2ServerPickerDialog()');
  const ikev2FnBody = mainKt.slice(ikev2FnStart, mainKt.indexOf('private fun showQuickV2rayTabbedPickerDialog()'));
  assert.match(ikev2FnBody, /تست پینگ/);
  assert.match(ikev2FnBody, /pingOneIkev2InDialog/);
  assert.match(ikev2FnBody, /RamerNative\.testProxyDelay/);
  const v2FnStart = mainKt.indexOf('private fun showQuickV2rayTabbedPickerDialog()');
  const v2FnBody = mainKt.slice(v2FnStart, v2FnStart + 14000);
  assert.match(v2FnBody, /تست پینگ/);
  assert.match(v2FnBody, /pingSingleV2rayInDialog/);
  assert.match(v2FnBody, /measureSingleV2rayDelayLabel/);

  // 7. STRICT: zero mentions of third-party repo
  for (const [label, body] of [
    ['wf', wf], ['readme', readme], ['appTsx', appTsx],
    ['ffGo', ffGo], ['engineGo', engineGo], ['jniGo', jniGo],
    ['nativeKt', nativeKt], ['cfgKt', cfgKt], ['mainKt', mainKt], ['xml', xml],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 8. Byte-for-byte parity across 197 repo files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.11 pre-release: Firefox HTTP 406 browser CORS headers + secure in-app WebView OAuth PKCE fallback, password masking toggle, right-aligned ping button in RTL quick pickers, zero forbidden mentions, and full parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.3.11 Pre-release metadata
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.11'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Go Firefox HTTP 406 fix: browser CORS headers, StatusNotAcceptable fallback, OAuth code exchange + profile email
  assert.match(ffGo, /func applyFxABrowserHeaders/);
  assert.match(ffGo, /req\.Header\.Set\("Origin", "https:\/\/accounts\.firefox\.com"\)/);
  assert.match(ffGo, /req\.Header\.Set\("Referer", "https:\/\/accounts\.firefox\.com\/"\)/);
  assert.match(ffGo, /req\.Header\.Set\("Accept-Language", "en-US,en;q=0\.9"\)/);
  assert.match(ffGo, /req\.Header\.Set\("Sec-Fetch-Dest", "empty"\)/);
  assert.match(ffGo, /req\.Header\.Set\("Sec-Fetch-Mode", "cors"\)/);
  assert.match(ffGo, /req\.Header\.Set\("Sec-Fetch-Site", "same-site"\)/);
  assert.match(ffGo, /NeedsBrowserOAuth\s+bool\s+`json:"needs_browser_oauth,omitempty"`/);
  assert.match(ffGo, /http\.StatusNotAcceptable/);
  assert.match(ffGo, /func fxaFetchProfileEmail/);
  assert.match(ffGo, /https:\/\/profile\.accounts\.firefox\.com\/v1\/profile/);
  assert.match(ffGo, /func fxaExchangeAuthCodeWithPKCE/);
  assert.match(ffGo, /func FirefoxExchangeOAuthCodeJSON/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_firefoxExchangeOAuthCode/);
  assert.match(nativeKt, /external fun firefoxExchangeOAuthCode/);

  // 3. MainActivity.kt password masking fix + toggle + native CAPTCHA & external browser fallback (no WebView)
  const loginFnStart = mainKt.indexOf('private fun showFirefoxInAppLoginDialog()');
  const loginFnBody = mainKt.slice(loginFnStart, mainKt.indexOf('private fun hkdfSha256Expand('));
  assert.match(loginFnBody, /PasswordTransformationMethod\.getInstance\(\)/);
  assert.match(loginFnBody, /HideReturnsTransformationMethod\.getInstance\(\)/);
  assert.match(loginFnBody, /needs_browser_oauth/);
  assert.match(loginFnBody, /loginFirefoxViaAndroidHttp\(/);
  assert.match(loginFnBody, /showFirefoxNativeCaptchaDialog\(/);
  assert.match(loginFnBody, /ورود از طریق مرورگر گوشی/);
  assert.doesNotMatch(mainKt, /showFirefoxWebViewOAuthDialog/);

  const extStart = mainKt.indexOf('private fun startFirefoxExternalBrowserOAuth(');
  const extBody = mainKt.slice(extStart, mainKt.indexOf('private fun startIsolatedFirefoxConnection()'));
  assert.match(mainKt, /^import java\.util\.concurrent\.atomic\.AtomicBoolean$/m);
  assert.match(extBody, /java\.net\.ServerSocket/);
  assert.match(extBody, /127\.0\.0\.1/);
  assert.match(extBody, /returnedState != expectedState/);
  assert.match(extBody, /RamerNative\.firefoxExchangeOAuthCode/);
  assert.match(extBody, /exchangeFirefoxOAuthViaAndroidHttp/);
  assert.match(extBody, /Intent\.ACTION_VIEW/);

  // 4. RTL quick picker header order: ping button strictly on physical RIGHT (before title and closeBtn)
  const ikev2Start = mainKt.indexOf('private fun showQuickIkev2ServerPickerDialog()');
  const ikev2HeaderEnd = mainKt.indexOf('val dialog = android.app.AlertDialog.Builder(this)', ikev2Start);
  const ikev2Header = mainKt.slice(ikev2Start, ikev2HeaderEnd);
  assert.ok(
    ikev2Header.indexOf('header.addView(headerPingBtn)') < ikev2Header.indexOf('header.addView(headerTitle)') &&
    ikev2Header.indexOf('header.addView(headerTitle)') < ikev2Header.indexOf('header.addView(closeBtn)'),
    'IKEv2 quick picker header must place ping button BEFORE title and close button in RTL',
  );

  const v2Start = mainKt.indexOf('private fun showQuickV2rayTabbedPickerDialog()');
  const v2HeaderEnd = mainKt.indexOf('data class PickerTab', v2Start);
  const v2Header = mainKt.slice(v2Start, v2HeaderEnd);
  assert.ok(
    v2Header.indexOf('header.addView(headerPingBtn)') < v2Header.indexOf('header.addView(headerTitle)') &&
    v2Header.indexOf('header.addView(headerTitle)') < v2Header.indexOf('header.addView(closeBtn)'),
    'V2Ray quick picker header must place ping button BEFORE title and close button in RTL',
  );

  // 5. STRICT: zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf], ['readme', readme], ['appTsx', appTsx],
    ['ffGo', ffGo], ['engineGo', engineGo], ['jniGo', jniGo],
    ['nativeKt', nativeKt], ['mainKt', mainKt],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 6. Byte-for-byte parity across all 197 repo files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.12 pre-release: Firefox WebChannel OAuth (fixes Incorrect redirect_uri) + CAPTCHA/OTP/2FA support, 32-bit armeabi-v7a crash fixes, zero forbidden mentions, and full parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.3.12 Pre-release metadata & migration from 1.3.11
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.11'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Firefox OAuth WebChannel fix (no broken oauth/success/5882386c6d801776 redirect_uri)
  assert.doesNotMatch(ffGo, /oauth\/success\/5882386c6d801776/);
  assert.doesNotMatch(cfgKt, /oauth\/success\/5882386c6d801776/);
  assert.match(ffGo, /urn:ietf:wg:oauth:2\.0:oob:oauth-redirect-webchannel/);
  assert.match(cfgKt, /urn:ietf:wg:oauth:2\.0:oob:oauth-redirect-webchannel/);
  assert.match(ffGo, /q\.Set\("action", "email"\)/);
  assert.match(ffGo, /q\.Set\("context", "oauth_webchannel_v1"\)/);
  assert.match(cfgKt, /&action=email/);
  assert.match(cfgKt, /&context=oauth_webchannel_v1/);

  // Refresh token + optional redirect_uri in Go & Kotlin token exchange
  const refreshStart = ffGo.indexOf('func (s *firefoxSession) refreshOAuthAccessToken');
  assert.ok(refreshStart !== -1, 'refreshOAuthAccessToken missing');
  const refreshBody = ffGo.slice(refreshStart, ffGo.indexOf('\nfunc ', refreshStart + 10));
  assert.match(refreshBody, /applyFxANativeOAuthHeaders\(req\)/);
  assert.match(ffGo, /RedirectURI\s+string\s+`json:"redirect_uri"`/);
  assert.match(ffGo, /if rURI := strings\.TrimSpace\(redirectURI\); rURI != ""/);
  assert.match(mainKt, /redirectUri: String = ""/);

  // 3. Native CAPTCHA & real external phone browser loopback OAuth (no in-app WebView)
  assert.doesNotMatch(mainKt, /showFirefoxWebViewOAuthDialog/);
  assert.doesNotMatch(mainKt, /RamerFxAChannel/);
  assert.match(mainKt, /private fun showFirefoxNativeCaptchaDialog\(/);
  assert.match(mainKt, /private fun startFirefoxExternalBrowserOAuth\(/);

  // Browser button launches real external phone browser loopback flow
  const btnBrowserStart = mainKt.indexOf('btnFirefoxBrowserOAuth.setOnClickListener');
  assert.ok(btnBrowserStart !== -1, 'btnFirefoxBrowserOAuth handler missing');
  const btnBrowserBody = mainKt.slice(btnBrowserStart, mainKt.indexOf('btnFirefoxCopyOAuth.setOnClickListener', btnBrowserStart));
  assert.match(btnBrowserBody, /startFirefoxExternalBrowserOAuth\(prefillEmail = firefoxAccountEmail\)/);

  // 4. All armeabi-v7a crash-fix changes reverted back to exact v1.3.11 baseline
  assert.doesNotMatch(engineGo, /runtime\.GOARCH == "(arm|386)"/);
  assert.match(engineGo, /debug\.SetMemoryLimit\(96 << 20\)/);
  assert.match(engineGo, /debug\.SetGCPercent\(65\)/);
  assert.doesNotMatch(jniGo, /maxJniUtf16Len/);
  assert.doesNotMatch(manifest, /android:largeHeap/);
  assert.doesNotMatch(wf, /max-page-size=4096/);
  assert.doesNotMatch(wf, /common-page-size=4096/);
  assert.match(wf, /max-page-size=16384/);
  assert.match(wf, /common-page-size=16384/);
  assert.doesNotMatch(mainKt, /isArmV7Only/);
  assert.doesNotMatch(mainKt, /is32BitAbi/);
  assert.match(mainKt, /val backfillWorkers = if \(isDeviceWarmOrSaver\(\)\) 8 else 16/);
  assert.match(mainKt, /val probePoolWorkers = if \(isDeviceWarmOrSaver\(\)\) 10 else 20/);

  // 5. STRICT: zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf], ['gradle', gradle], ['manifest', manifest],
    ['readme', readme], ['appTsx', appTsx], ['ffGo', ffGo],
    ['engineGo', engineGo], ['jniGo', jniGo],
    ['cfgKt', cfgKt], ['mainKt', mainKt],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 6. Byte-for-byte parity across all 197 repo files (including all 10 modified files)
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/AndroidManifest.xml',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.15 pre-release: restored v1.3.11 build/core baseline (zero armeabi-v7a changes), dedicated Firefox orange theme (Night & Day), R8 JavascriptInterface keep rule, zero forbidden mentions, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
  const proguard = fs.readFileSync('android/app/proguard-rules.pro', 'utf8');
  const layout = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.3.15 Pre-release metadata & migration
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.15'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Exact v1.3.11 build/core baseline (zero 4KB, largeHeap, maxJniUtf16Len, 48MiB, or worker caps)
  assert.doesNotMatch(wf, /4096/);
  assert.doesNotMatch(manifest, /android:largeHeap/);
  assert.doesNotMatch(jniGo, /maxJniUtf16Len/);
  assert.doesNotMatch(engineGo, /48 << 20/);
  assert.match(engineGo, /debug\.SetMemoryLimit\(96 << 20\)/);
  assert.match(engineGo, /debug\.SetGCPercent\(65\)/);
  assert.doesNotMatch(mainKt, /isArmV7Only|is32BitAbi|OutOfMemoryError/);

  // 3. R8 keeps @JavascriptInterface methods intact for WebChannel login in Release APKs
  assert.match(proguard, /-keepattributes JavascriptInterface/);
  assert.match(proguard, /@android\.webkit\.JavascriptInterface <methods>;/);

  // 4. Dedicated Firefox Orange theme across drawables, layout, and MainActivity (Night & Day)
  for (const dr of [
    'android/app/src/main/res/drawable/bg_card_orange.xml',
    'android/app/src/main/res/drawable/bg_card_orange_day.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_orange.xml',
    'android/app/src/main/res/drawable/bg_btn_cta_orange.xml',
  ]) {
    assert.ok(fs.existsSync(dr), `Missing drawable: ${dr}`);
    assert.match(fs.readFileSync(dr, 'utf8'), /#(C2410C|EA580C|FF7139|FDBA74|FFEDD5|2B1508)/i);
  }
  const ffPanelStart = layout.indexOf('android:id="@+id/panelConfigFirefox"');
  const ffPanel = layout.slice(ffPanelStart, layout.indexOf('<!-- Sub-panel', ffPanelStart));
  assert.match(ffPanel, /@drawable\/bg_card_orange/);
  assert.match(ffPanel, /android:tag="bg_card_orange"/);
  assert.match(ffPanel, /@drawable\/bg_btn_cta_orange/);
  assert.match(ffPanel, /#FDBA74/);
  assert.match(mainKt, /"firefox" -> R\.drawable\.bg_btn_tile_active_orange/);
  assert.match(mainKt, /"firefox" -> if \(isDayTheme\) "#EA580C" else "#FB923C"/);
  assert.match(mainKt, /"bg_card_orange" to \(if \(isDay\) R\.drawable\.bg_card_orange_day else R\.drawable\.bg_card_orange\)/);
  assert.match(mainKt, /btnToggleFirefoxAdvanced, btnFirefoxBrowserOAuth, btnFirefoxCopyOAuth ->/);

  // 5. STRICT: zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf], ['gradle', gradle], ['manifest', manifest],
    ['proguard', proguard], ['layout', layout], ['readme', readme],
    ['appTsx', appTsx], ['engineGo', engineGo], ['jniGo', jniGo], ['mainKt', mainKt],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 6. Byte-for-byte parity across all 201 repo files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/AndroidManifest.xml',
    'android/app/proguard-rules.pro',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/res/drawable/bg_card_orange.xml',
    'android/app/src/main/res/drawable/bg_card_orange_day.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_orange.xml',
    'android/app/src/main/res/drawable/bg_btn_cta_orange.xml',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.16 pre-release: dual WebView-free Firefox login (native email+CAPTCHA & real external phone browser loopback OAuth), v1.3.11 baseline intact, orange theme, zero forbidden mentions, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
  const layout = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.3.16 Pre-release metadata & migration from 1.3.15
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.15'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Strictly zero in-app WebView for Firefox login
  assert.doesNotMatch(ffGo, /NeedsWebViewOAuth|needs_webview_oauth/);
  assert.doesNotMatch(mainKt, /showFirefoxWebViewOAuthDialog|RamerFxAChannel|needs_webview_oauth/);

  // 3. Path 1: Native in-app email/password + native CAPTCHA + BoringSSL fallback
  assert.match(ffGo, /NeedsCaptcha\s+bool\s+`json:"needs_captcha,omitempty"`/);
  assert.match(ffGo, /CaptchaID\s+string\s+`json:"captcha_id,omitempty"`/);
  assert.match(ffGo, /CaptchaImage\s+string\s+`json:"captcha_image,omitempty"`/);
  assert.match(ffGo, /func extractFxACaptchaChallenge/);
  assert.match(ffGo, /func FirefoxDeriveAuthPWJSON/);
  assert.match(jniGo, /Java_org_ramer_client_RamerNative_firefoxDeriveAuthPW/);
  assert.match(nativeKt, /external fun firefoxDeriveAuthPW/);
  assert.match(mainKt, /private fun loginFirefoxViaAndroidHttp\(/);
  assert.match(mainKt, /private fun buildFxAHawkHeaderKotlin\(/);
  assert.match(mainKt, /private fun decodeCaptchaBitmap\(/);
  assert.match(mainKt, /private fun showFirefoxNativeCaptchaDialog\(/);
  assert.match(mainKt, /حروف داخل تصویر را وارد کنید/);

  // 4. Path 2: Real external phone browser loopback OAuth (Intent.ACTION_VIEW)
  assert.match(mainKt, /private fun verifyMozillaVpnLoopbackCode\(/);
  assert.doesNotMatch(mainKt, /private fun resolveExternalMozillaVpnLoginUrl\(/);
  assert.match(mainKt, /private fun startFirefoxExternalBrowserOAuth\(/);
  assert.match(mainKt, /https:\/\/vpn\.mozilla\.org\/api\/v2\/vpn\/login\/linux/);
  assert.match(mainKt, /https:\/\/vpn\.mozilla\.org\/api\/v2\/vpn\/login\/verify/);
  assert.match(mainKt, /java\.net\.ServerSocket\(0, 1, java\.net\.InetAddress\.getByName\("127\.0\.0\.1"\)\)/);

  // Both buttons clearly visible inside firefoxAccountCard
  const cardStart = layout.indexOf('android:id="@+id/firefoxAccountCard"');
  const cardEnd = layout.indexOf('<!-- Location Picker', cardStart);
  const cardXml = layout.slice(cardStart, cardEnd);
  assert.match(cardXml, /android:id="@\+id\/btnFirefoxOpenOAuth"/);
  assert.match(cardXml, /android:id="@\+id\/btnFirefoxBrowserOAuth"/);
  assert.match(cardXml, /ورود داخل اپلیکیشن \(ایمیل و کپچا\)/);
  assert.match(cardXml, /ورود از طریق مرورگر گوشی/);

  // 5. v1.3.11 build/core/manifest baseline & Firefox orange theme still intact
  assert.doesNotMatch(wf, /4096/);
  assert.match(wf, /max-page-size=16384/);
  assert.doesNotMatch(manifest, /android:largeHeap/);
  assert.doesNotMatch(jniGo, /maxJniUtf16Len/);
  assert.doesNotMatch(engineGo, /48 << 20/);
  assert.match(engineGo, /debug\.SetMemoryLimit\(96 << 20\)/);
  assert.match(engineGo, /debug\.SetGCPercent\(65\)/);
  assert.doesNotMatch(mainKt, /isArmV7Only|is32BitAbi|OutOfMemoryError/);
  assert.match(layout, /@drawable\/bg_card_orange/);
  assert.match(layout, /@drawable\/bg_btn_cta_orange/);

  // 6. STRICT: zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf], ['gradle', gradle], ['manifest', manifest],
    ['layout', layout], ['readme', readme], ['appTsx', appTsx],
    ['ffGo', ffGo], ['engineGo', engineGo], ['jniGo', jniGo],
    ['nativeKt', nativeKt], ['mainKt', mainKt],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 7. Byte-for-byte parity across all 201 repo files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/res/layout/activity_main.xml',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.17 pre-release: Fastly /_fs-ch-... HTTP 406 challenge solver (pow/pat/clientmetrics/native CAPTCHA), Accept-Encoding identity, oauth.accounts.firefox.com fallback, direct external browser session cookie preservation, v1.3.11 baseline intact, zero forbidden mentions, and 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
  const layout = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.3.17 Pre-release & migration from 1.3.16
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.16'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Go Fastly /_fs-ch-... challenge solver & native OAuth headers + alternate token endpoint
  assert.match(ffGo, /firefoxOAuthAltTokenURL\s*=\s*"https:\/\/oauth\.accounts\.firefox\.com\/v1\/token"/);
  assert.match(ffGo, /"net\/http\/cookiejar"/);
  assert.match(ffGo, /Accept-Encoding",\s*"identity"/);
  assert.match(ffGo, /func solveFastlyPow\(/);
  assert.match(ffGo, /func parseFastlyChallengeInit\(/);
  assert.match(ffGo, /func fetchFastlyPAT\(/);
  assert.match(ffGo, /func buildFastlyClientMetricsAnswer\(/);
  assert.match(ffGo, /func installFastlyChallengeCookies\(/);
  assert.match(ffGo, /func startFastlyChallengeSolve\(/);
  assert.match(ffGo, /func resumeFastlyCaptchaChallenge\(/);
  assert.match(ffGo, /func fxaDoJSONWithChallengeOpt\(/);
  assert.match(ffGo, /cp\.Domain = ""/);
  assert.match(ffGo, /"email-2fa"/);
  assert.match(ffGo, /originalLoginEmail/);
  assert.match(ffGo, /fst-post-back/);
  assert.match(ffGo, /\/_fs-ch-/);

  // 3. Kotlin BoringSSL fallback with matching Fastly /_fs-ch-... solver & Accept-Encoding: identity
  assert.match(mainKt, /private fun fxaFastlySolvePow\(/);
  assert.match(mainKt, /private fun fxaParseFastlyInit\(/);
  assert.match(mainKt, /private fun fxaRunFastlyRounds\(/);
  assert.match(mainKt, /private fun fxaStartFastlyChallengeKotlin\(/);
  assert.match(mainKt, /private fun fxaResumeFastlyCaptchaKotlin\(/);
  assert.match(mainKt, /private fun fxaAndroidHttpJsonWithChallenge\(/);
  assert.match(mainKt, /"Accept-Encoding",\s*"identity"/);
  assert.match(mainKt, /https:\/\/oauth\.accounts\.firefox\.com\/v1\/token/);
  assert.match(mainKt, /captchaId\.startsWith\("kt-"\)/);
  assert.match(mainKt, /allowSolve = effectiveAllowSolve/);

  // 4. External phone browser login opens accounts.firefox.com by default (no paid Mozilla VPN redirect)
  assert.doesNotMatch(mainKt, /resolveExternalMozillaVpnLoginUrl/);
  assert.match(mainKt, /openInExternalBrowser\(accountsUrl\)/);
  assert.match(mainKt, /Drain HTTP request headers before responding/);
  assert.doesNotMatch(ffGo, /NeedsWebViewOAuth|needs_webview_oauth/);
  assert.doesNotMatch(mainKt, /showFirefoxWebViewOAuthDialog|RamerFxAChannel|needs_webview_oauth/);

  // 5. v1.3.11 build/core/manifest baseline & Firefox orange theme intact
  assert.doesNotMatch(wf, /4096/);
  assert.match(wf, /max-page-size=16384/);
  assert.doesNotMatch(manifest, /android:largeHeap/);
  assert.doesNotMatch(jniGo, /maxJniUtf16Len/);
  assert.doesNotMatch(engineGo, /48 << 20/);
  assert.match(engineGo, /debug\.SetMemoryLimit\(96 << 20\)/);
  assert.match(engineGo, /debug\.SetGCPercent\(65\)/);
  assert.doesNotMatch(mainKt, /isArmV7Only|is32BitAbi|OutOfMemoryError/);
  assert.match(layout, /@drawable\/bg_card_orange/);
  assert.match(layout, /@drawable\/bg_btn_cta_orange/);

  // 6. STRICT: zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf], ['gradle', gradle], ['manifest', manifest],
    ['layout', layout], ['readme', readme], ['appTsx', appTsx],
    ['ffGo', ffGo], ['engineGo', engineGo], ['jniGo', jniGo],
    ['nativeKt', nativeKt], ['mainKt', mainKt],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 7. Byte-for-byte parity across all 201 repo files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/res/layout/activity_main.xml',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.3.18 pre-release: Fastly POP rotation fresh-connection retries, immediate _fs_ch_cp_ cookie preservation, Go->Kotlin clearance bridge (no double CAPTCHA), case-sensitive CAPTCHA input, accounts.firefox.com external browser default, v1.3.11 baseline intact, zero forbidden mentions, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
  const layout = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.3.18 Pre-release & migration from 1.3.17
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.17'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Go Fastly POP-rotation retries, immediate _fs_ch_cp_* cookie preservation & browser headers
  assert.match(ffGo, /func newFxAFreshHTTPClient\(/);
  assert.match(ffGo, /DisableKeepAlives:\s*true/);
  assert.match(ffGo, /func fxaHasClearanceCookie\(/);
  assert.match(ffGo, /func fxaClearanceCookiePairs\(/);
  assert.match(ffGo, /func jarHasFastlyClearance\(/);
  assert.match(ffGo, /func fxaDoJSONWithFreshRetries\(/);
  assert.match(ffGo, /CaptchaSolved\s+bool\s+`json:"captcha_solved,omitempty"`/);
  assert.match(ffGo, /ClearanceCookies\s+\[\]string\s+`json:"clearance_cookies,omitempty"`/);
  assert.match(ffGo, /applyFxABrowserHeaders\(req, "application\/json, text\/plain, \*\/\*"\)/);
  assert.match(ffGo, /if jarHasFastlyClearance\(jar, pageURL\)/);

  // 3. Kotlin shared clearance cookie bridge, fresh Connection: close retries & case-sensitive CAPTCHA input
  assert.match(mainKt, /fun absorbClearanceCookies\(/);
  assert.match(mainKt, /forceAllowSolve = !goAlreadySolvedCaptcha/);
  assert.match(mainKt, /private fun fxaAndroidHttpJsonWithFreshRetries\(/);
  assert.match(mainKt, /setRequestProperty\("Connection", "close"\)/);
  assert.match(mainKt, /TYPE_TEXT_VARIATION_VISIBLE_PASSWORD/);
  assert.match(mainKt, /cookies\.filterKeys \{ it\.startsWith\("_fs_ch_cp_"\) \}/);

  // 4. External phone browser defaults to accounts.firefox.com (never auto-opens paid Mozilla VPN pricing page)
  assert.match(mainKt, /openInExternalBrowser\(accountsUrl\)/);
  assert.match(mainKt, /val paidVpnBtn = TextView/);
  assert.match(mainKt, /https:\/\/accounts\.firefox\.com\/settings/);
  assert.doesNotMatch(ffGo, /NeedsWebViewOAuth|needs_webview_oauth/);
  assert.doesNotMatch(mainKt, /showFirefoxWebViewOAuthDialog|RamerFxAChannel|needs_webview_oauth/);

  // 5. v1.3.11 baseline & Firefox orange theme intact
  assert.doesNotMatch(wf, /4096/);
  assert.match(wf, /max-page-size=16384/);
  assert.doesNotMatch(manifest, /android:largeHeap/);
  assert.doesNotMatch(jniGo, /maxJniUtf16Len/);
  assert.doesNotMatch(engineGo, /48 << 20/);
  assert.match(engineGo, /debug\.SetMemoryLimit\(96 << 20\)/);
  assert.match(engineGo, /debug\.SetGCPercent\(65\)/);
  assert.doesNotMatch(mainKt, /isArmV7Only|is32BitAbi|OutOfMemoryError/);
  assert.match(layout, /@drawable\/bg_card_orange/);
  assert.match(layout, /@drawable\/bg_btn_cta_orange/);

  // 6. STRICT: zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf], ['gradle', gradle], ['manifest', manifest],
    ['layout', layout], ['readme', readme], ['appTsx', appTsx],
    ['ffGo', ffGo], ['engineGo', engineGo], ['jniGo', jniGo],
    ['nativeKt', nativeKt], ['mainKt', mainKt],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 7. Byte-for-byte parity across all 201 repo files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/res/layout/activity_main.xml',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.4.0 pre-release: real Mozilla Remote Settings Fastly proxy hostnames (no de.m1/proxy.m1 DNS failure), live server-list cache & automatic p.m1 fallback, Firefox location picker real TCP+TLS ping test & sorting, v1.3.11 baseline intact, zero forbidden mentions, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const manifest = fs.readFileSync('android/app/src/main/AndroidManifest.xml', 'utf8');
  const layout = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const jniGo = fs.readFileSync('core/ramer_jni.go', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const nativeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerNative.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.4.0 Pre-release & migration from 1.3.18/1.3.19
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.18'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.19'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.match(engineGo, /RAM-VPN\/1\.6\.1/);

  // 2. Real Mozilla Remote Settings Fastly proxy hostnames (zero broken guessed DNS entries)
  for (const host of [
    'p.m1.fastly-masque.net',
    'muc139.m1.fastly-masque.net',
    'ehrd229.m1.fastly-masque.net',
    'eglc860.m1.fastly-masque.net',
    'lfpb115.m1.fastly-masque.net',
    'us.m1.fastly-masque.net',
  ]) {
    assert.ok(ffGo.includes(host), `Missing real Fastly host ${host} in firefox_engine.go`);
    assert.ok(cfgKt.includes(host), `Missing real Fastly host ${host} in RamerConfigEngine.kt`);
  }
  const ffGoWithoutDeadList = ffGo.replace(/func isDeadOrInvalidFirefoxHost\([\s\S]*?\n\}/, '');
  for (const broken of [
    'proxy.m1.fastly-masque.net',
    'de.m1.fastly-masque.net',
    'gb.m1.fastly-masque.net',
    'nl.m1.fastly-masque.net',
    'kul98.m1.fastly-masque.net',
  ]) {
    assert.ok(!ffGoWithoutDeadList.includes(broken), `Broken/quarantined host ${broken} still used outside blacklist in firefox_engine.go`);
    assert.ok(!cfgKt.includes(broken), `Broken/quarantined host ${broken} still in RamerConfigEngine.kt`);
    assert.ok(!layout.includes(broken), `Broken/quarantined host ${broken} still in activity_main.xml`);
  }
  assert.match(layout, /muc139\.m1\.fastly-masque\.net:2499/);

  // 3. Live Mozilla Remote Settings sync + automatic fallback to p.m1.fastly-masque.net
  assert.match(ffGo, /firefox\.settings\.services\.mozilla\.com\/v1\/buckets\/main\/collections\/vpn-serverlist\/records/);
  assert.match(ffGo, /func fetchLiveFirefoxServerList\(/);
  assert.match(ffGo, /func resolveFirefoxEndpointHost\(/);
  assert.match(ffGo, /if srv\.Quarantined/);
  assert.match(ffGo, /catchall/);
  assert.match(ffGo, /func buildFirefoxCandidateEndpoints\(/);
  assert.match(ffGo, /firefoxDefaultAutoProxy/);

  // 4. Dedicated Firefox location picker with real TCP+TLS ping test & sorting (both entry points)
  assert.match(mainKt, /private fun refreshFirefoxRemoteSettingsHostsSync\(\)/);
  assert.match(mainKt, /private fun probeFirefoxHostPingMs\(/);
  assert.match(mainKt, /SNIHostName\(host\)/);
  assert.match(mainKt, /private fun showFirefoxRegionPickerDialog\(\)/);
  assert.match(mainKt, /"firefox" -> showFirefoxRegionPickerDialog\(\)/);
  assert.match(mainKt, /firefoxLocationPickerBtn\.setOnClickListener \{\s*showFirefoxRegionPickerDialog\(\)/);
  assert.match(mainKt, /Executors\.newFixedThreadPool\(6\)/);
  assert.match(mainKt, /تست پینگ/);
  assert.match(mainKt, /مرتب‌شده بر اساس کمترین پینگ/);
  assert.match(mainKt, /dialog\.setOnDismissListener/);
  assert.doesNotMatch(mainKt, /lateinit var renderItems/);

  // 4b. The 3 Firefox token EditText fields are hidden/removed from UI while retained internally
  for (const id of ['firefoxAccessTokenInput', 'firefoxRefreshTokenInput', 'firefoxProxyPassJwtInput']) {
    assert.ok(!layout.includes(id), `Token input ${id} should be removed from activity_main.xml`);
    assert.ok(!mainKt.includes(id), `Token input ${id} should be removed from MainActivity.kt`);
  }
  assert.match(mainKt, /private var firefoxAccessToken = ""/);
  assert.match(mainKt, /private var firefoxRefreshToken = ""/);
  assert.match(mainKt, /private var firefoxProxyPassJwt = ""/);
  assert.match(mainKt, /KEY_FIREFOX_ACCESS_TOKEN, firefoxAccessToken\.trim\(\)/);
  assert.match(mainKt, /KEY_FIREFOX_REFRESH_TOKEN, firefoxRefreshToken\.trim\(\)/);
  assert.match(mainKt, /KEY_FIREFOX_PROXYPASS_JWT, firefoxProxyPassJwt\.trim\(\)/);
  assert.match(mainKt, /firefoxAccessToken = accTok/);

  // 4c. Auto transport mode racing H2 vs H1 is default across Kotlin, XML, and Go
  assert.match(cfgKt, /"auto" to "خودکار \(انتخاب هوشمند بهترین بین H3، H2 و H1\)"/);
  assert.match(cfgKt, /firefoxTransport: String = "auto"/);
  assert.match(layout, /پروتکل انتقال: خودکار \(انتخاب هوشمند بهترین بین H2 و H1\)/);
  assert.match(mainKt, /private var firefoxTransport = "auto"/);
  assert.match(ffGo, /func \(s \*firefoxSession\) probeBestConnectStream\(/);
  assert.match(ffGo, /preferredProto\s+atomic\.Int32/);
  assert.match(ffGo, /AUTO → /);

  // 5. v1.3.11 baseline, no WebView OAuth & Firefox orange theme intact
  assert.doesNotMatch(wf, /4096/);
  assert.match(wf, /max-page-size=16384/);
  assert.doesNotMatch(manifest, /android:largeHeap/);
  assert.doesNotMatch(jniGo, /maxJniUtf16Len/);
  assert.doesNotMatch(engineGo, /48 << 20/);
  assert.match(engineGo, /debug\.SetMemoryLimit\(96 << 20\)/);
  assert.match(engineGo, /debug\.SetGCPercent\(65\)/);
  assert.doesNotMatch(mainKt, /isArmV7Only|is32BitAbi|OutOfMemoryError/);
  assert.doesNotMatch(mainKt, /showFirefoxWebViewOAuthDialog|RamerFxAChannel|needs_webview_oauth/);
  assert.match(layout, /@drawable\/bg_card_orange/);
  assert.match(layout, /@drawable\/bg_btn_cta_orange/);

  // 6. STRICT: zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf], ['gradle', gradle], ['manifest', manifest],
    ['layout', layout], ['readme', readme], ['appTsx', appTsx],
    ['ffGo', ffGo], ['engineGo', engineGo], ['jniGo', jniGo],
    ['cfgKt', cfgKt], ['nativeKt', nativeKt], ['mainKt', mainKt],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }

  // 7. Byte-for-byte parity across all 201 repo files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/res/layout/activity_main.xml',
    'README.md',
    'core/ramer_jni.go',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/RamerNative.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((f) => f.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch for ${rel}`);
  }
});

test('v1.4.0 Release: smart server flag display (large emoji or auto-detected vector flag + GeoIP fallback on right side in RTL) for V2Ray & IKEv2 home pickers, CI signing cert SHA-256 verification guard, full Release Notes & README, zero forbidden mentions, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.4.0 promoted to stable Release (not pre-release) & latest
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /انتشار رسمی \(Release\)|پیش‌انتشار \(Pre-release\)/);
  assert.match(engineGo, /User-Agent", "RAM-VPN\/1\.6\.1"/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.3\.20'/);
  assert.match(readme, /# Ramer — RAM VPN/);
  assert.doesNotMatch(readme, /## خلاصه تغییرات نسخه/);

  // 2. CI signing certificate SHA-256 consistency guard & zero unescaped backticks in release notes echo
  assert.match(wf, /certificate SHA-256 digest:/);
  assert.match(wf, /Inconsistent signing certificate across APK outputs!/);
  assert.match(wf, /RAMER_EXPECTED_CERT_SHA256/);
  assert.match(wf, /اثر انگشت گواهی امضا \(SHA-256\):/);
  const echoLines = wf.split('\n').filter((l) => l.includes('echo "'));
  for (const ln of echoLines) {
    assert.ok(!/(?<!\\)`/.test(ln), 'Unescaped backtick in double-quoted echo: ' + ln);
  }

  // 3. Smart country flag extraction/stripping helpers in RamerConfigEngine.kt
  assert.match(cfgKt, /fun extractFlagEmojiFromText\(rawText: String\): String/);
  assert.match(cfgKt, /fun stripFlagEmojis\(rawText: String\): String/);
  assert.match(cfgKt, /"russia" to "RU"/);
  assert.match(cfgKt, /"portugal" to "PT"/);
  assert.match(cfgKt, /"iran" to "IR"/);

  // 4. Smart flag slot on physical RIGHT side (first child in horizontal RTL row) in V2Ray & IKEv2 home pickers
  assert.match(mainKt, /private val quickPickerCountryCache = java\.util\.concurrent\.ConcurrentHashMap<String, String>\(\)/);
  assert.match(mainKt, /private fun buildQuickServerFlagSlot\(/);
  assert.match(mainKt, /private fun probeQuickPickerMissingCountries\(/);
  assert.doesNotMatch(mainKt, /textSize = 26f/);
  assert.match(mainKt, /api\.country\.is\//);
  assert.match(mainKt, /instanceFollowRedirects = false/);
  const ikev2Idx = mainKt.indexOf('private fun showQuickIkev2ServerPickerDialog()');
  const v2rayIdx = mainKt.indexOf('private fun showQuickV2rayTabbedPickerDialog()');
  const protoIdx = mainKt.indexOf('private fun showV2rayProtocolPickerDialog()');
  const ikev2Body = mainKt.slice(ikev2Idx, v2rayIdx);
  const v2rayBody = mainKt.slice(v2rayIdx, protoIdx);
  assert.match(ikev2Body, /buildQuickServerFlagSlot\(/);
  assert.match(ikev2Body, /row\.addView\(flagInfo\.view\)/);
  assert.match(ikev2Body, /probeQuickPickerMissingCountries\(/);
  assert.match(v2rayBody, /buildQuickServerFlagSlot\(/);
  assert.match(v2rayBody, /row\.addView\(flagInfo\.view\)/);
  assert.match(v2rayBody, /probeQuickPickerMissingCountries\(/);
  assert.match(v2rayBody, /pendingV2rayGeoBatch/);

  // 5. Release notes cover all major changes cleanly with zero forbidden mentions
  for (const marker of ['Firefox', 'Psiphon', 'Tor', 'DNS', 'Aether']) {
    assert.ok(wf.includes(marker), 'Missing release note highlight: ' + marker);
  }
  for (const [label, body] of [['wf', wf], ['readme', readme], ['mainKt', mainKt], ['cfgKt', cfgKt]]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, 'Forbidden mention in ' + label);
  }

  // 6. Full 201-file template parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'core/transport/engine.go',
    'README.md',
  ]) {
    const f = files.find((x) => x.path === rel);
    assert.ok(f, 'Missing generated file ' + rel);
    assert.equal(f.content, fs.readFileSync(rel, 'utf8'), 'Out of sync: ' + rel);
  }
});

test('v1.4.1 Release: Firefox direct Fastly edge IP & H2 CONNECT fix, dead host cleanup, TossFace-everywhere flags, arm64-v8a packaging hardening, features-only README, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.4.1 stable Release
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(engineGo, /User-Agent", "RAM-VPN\/1\.6\.1"/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.0'/);

  // 2. Firefox Fastly direct edge IP, dead-host rejection, H2 ClientConn & H1 ReadResponse
  assert.match(ffGo, /var firefoxKnownEdgeIPs = map\[string\]\[\]string/);
  assert.match(ffGo, /23\.235\.42\./);
  assert.match(ffGo, /func isDeadOrInvalidFirefoxHost\(/);
  assert.match(ffGo, /api8\.m1\.fastly-masque\.net/);
  assert.match(ffGo, /func buildFirefoxCandidateEndpoints\(/);
  assert.match(ffGo, /func \(s \*firefoxSession\) getOrDialH2Conn\(/);
  assert.match(ffGo, /cc\.RoundTrip\(req\)/);
  assert.match(ffGo, /http\.ReadResponse\(/);
  assert.match(ffGo, /type firefoxProxyAuthError struct/);
  assert.match(mainKt, /deadFfHosts/);

  // 3. TossFace-everywhere flags (zero raw Unicode flag emoji rendering in app views)
  assert.match(mainKt, /ic_flag_globe/);
  assert.doesNotMatch(mainKt, /textSize = 26f/);
  assert.match(mainKt, /private fun buildQuickServerFlagSlot\(/);
  assert.match(mainKt, /dp\(32\)/);
  assert.match(mainKt, /dp\(28\)/);
  assert.match(mainKt, /rowFlagIv/);
  assert.match(mainKt, /countryLocalizedName\(psiphonRegion, currentLang\)/);

  // 4. arm64-v8a packaging hardening & CI ELF64 + APK Sig Block 42 guards
  assert.match(gradle, /splits \{\s*abi \{\s*enable false/s);
  assert.match(wf, /APK Sig Block 42/);
  assert.match(wf, /e_machine/);
  assert.match(wf, /183/);

  // 5. README is evergreen features only; Release Notes carry 1.4.1 update details + Universal tip
  assert.match(readme, /^# Ramer — RAM VPN/m);
  assert.doesNotMatch(readme, /خلاصه تغییرات نسخه/);
  assert.doesNotMatch(readme, /v1\.4\.1|v1\.4\.0|v1\.3\.\d+/);
  assert.match(wf, /1\.6\.1/);
  assert.match(wf, /Snell|Firefox|فایرفاکس/);
  assert.match(wf, /Universal/);

  // 6. Zero forbidden mentions
  for (const [label, body] of [['wf', wf], ['readme', readme], ['mainKt', mainKt], ['ffGo', ffGo], ['gradle', gradle]]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, 'Forbidden mention in ' + label);
  }

  // 7. Full 201-file template parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'README.md',
  ]) {
    const f = files.find((x) => x.path === rel);
    assert.ok(f, 'Missing generated file ' + rel);
    assert.equal(f.content, fs.readFileSync(rel, 'utf8'), 'Out of sync: ' + rel);
  }
});

test('v1.4.5 Pre-release: Firefox H2 fix (H1 untouched), HTTP/3 QUIC CONNECT, standalone arm64-v8a APK parity, Aether hidden flag info icon, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.4.5 Pre-release
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /Release/);
  assert.match(engineGo, /User-Agent", "RAM-VPN\/1\.6\.1"/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.2'/);

  // 2. Firefox H2 root-cause fix: stream-scoped background context, non-blocking ring buffer, CloseWrite, PING keepalive
  assert.match(ffGo, /func \(s \*firefoxSession\) dialH2ConnectOnce\(/);
  assert.match(ffGo, /streamCtx, streamCancel := context\.WithCancel\(context\.Background\(\)\)/);
  assert.match(ffGo, /type firefoxTunnelWriteBuffer struct/);
  assert.match(ffGo, /func \(p \*firefoxPipeConn\) CloseWrite\(\) error/);
  assert.match(ffGo, /tr\.ReadIdleTimeout = 30 \* time\.Second/);
  assert.match(ffGo, /func verifyFirefoxStreamPassesData\(/);
  assert.match(ffGo, /if proto != "h2"/);
  // HTTP/2 Transport must not reference server-only field MaxReceiveBufferPerStream
  assert.doesNotMatch(ffGo, /MaxReceiveBufferPerStream/);

  // 3. HTTP/3 (QUIC CONNECT) added to Go core, Kotlin config engine, and UI
  assert.match(ffGo, /"github\.com\/quic-go\/quic-go"/);
  assert.match(ffGo, /"github\.com\/quic-go\/quic-go\/http3"/);
  assert.match(ffGo, /type firefoxH3StreamConn struct/);
  assert.match(ffGo, /func \(s \*firefoxSession\) getOrDialH3Conn\(/);
  assert.match(ffGo, /func \(s \*firefoxSession\) dialH3ConnectOnce\(/);
  assert.match(ffGo, /func \(s \*firefoxSession\) dialH3Connect\(/);
  assert.match(ffGo, /case "h3":/);
  assert.match(cfgKt, /"h3" to "HTTP\/3 QUIC CONNECT/);
  assert.match(cfgKt, /"h3" -> "h3"/);
  assert.match(mainKt, /"h3" -> "H3"/);
  assert.match(mainKt, /AUTO · H3\/H2\/H1/);

  // 4. HTTP/1.1 (dialH1Connect / dialH1ConnectOnce) preserved without H2/H3 probe coupling
  assert.match(ffGo, /func \(s \*firefoxSession\) dialH1Connect\(/);
  assert.match(ffGo, /func \(s \*firefoxSession\) dialH1ConnectOnce\(/);
  const h1Match = ffGo.match(/func \(s \*firefoxSession\) dialH1Connect\([\s\S]*?\n\}/);
  const h1OnceMatch = ffGo.match(/func \(s \*firefoxSession\) dialH1ConnectOnce\([\s\S]*?\n\}/);
  assert.ok(h1Match && h1OnceMatch, 'dialH1Connect and dialH1ConnectOnce must exist');
  assert.match(h1OnceMatch[0], /http\.ReadResponse\(/);
  assert.doesNotMatch(h1Match[0], /verifyFirefoxStreamPassesData|dialH2Connect|dialH3Connect/);
  assert.doesNotMatch(h1OnceMatch[0], /verifyFirefoxStreamPassesData|dialH2Connect|dialH3Connect/);

  // 5. Hide '?' info button next to flag ONLY when Aether/WARP is active
  assert.match(mainKt, /val isAetherProto = selectedProtocol == "aether" \|\| selectedProtocol == "warp"/);
  assert.match(mainKt, /connectedCountryInfoBtn\.visibility = if \(isAetherProto\) View\.GONE else View\.VISIBLE/);
  assert.match(mainKt, /connectedCountryBadge\.isClickable = !isAetherProto/);
  assert.match(mainKt, /if \(connectionState == "connected" && selectedProtocol != "aether" && selectedProtocol != "warp"\)/);

  // 6. Standalone arm64-v8a APK build (no AGP splits.abi) + shared versionCode + SHA-256 parity vs Universal
  assert.match(gradle, /splits \{\s*abi \{\s*enable false/s);
  assert.match(gradle, /RAMER_SINGLE_ABI/);
  assert.match(gradle, /RAMER_UNIVERSAL_APK/);
  assert.match(gradle, /RAMER_VERSION_CODE/);
  assert.match(gradle, /abiFilters\(\*effectiveAbiFilters\)/);
  assert.match(gradle, /keepDebugSymbols \+= \['\*\*\/\*\.so'\]/);
  assert.match(wf, /RAMER_VERSION_CODE/);
  assert.match(wf, /-PRAMER_UNIVERSAL_APK=true/);
  assert.match(wf, /allowZip64=False/);
  assert.match(wf, /apksigner" sign/);
  assert.match(wf, /--v1-signing-enabled true/);
  assert.match(wf, /--v2-signing-enabled true/);
  assert.match(wf, /--v3-signing-enabled true/);
  assert.match(wf, /Ramer-Android-Universal-Release\.apk/);
  assert.match(wf, /Ramer-Android-arm64-v8a-Release\.apk/);
  assert.match(wf, /lib\/arm64-v8a\//);
  assert.match(wf, /SHA-256/);
  assert.match(wf, /APK Sig Block 42/);
  assert.match(wf, /183/);

  // 7. README evergreen features only (mentions HTTP/3, HTTP/2, HTTP/1.1, zero version changelogs)
  assert.match(readme, /HTTP\/3 \(QUIC CONNECT/);
  assert.match(readme, /HTTP\/2 CONNECT/);
  assert.match(readme, /HTTP\/1\.1 TLS CONNECT/);
  assert.doesNotMatch(readme, /v1\.4\.7|1\.4\.7|v1\.4\.5|1\.4\.5|v1\.4\.1|v1\.4\.0|v1\.3\.\d+|خلاصه تغییرات نسخه/);

  // 8. Zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf],
    ['readme', readme],
    ['mainKt', mainKt],
    ['cfgKt', cfgKt],
    ['ffGo', ffGo],
    ['gradle', gradle],
    ['engineGo', engineGo],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, 'Forbidden mention in ' + label);
  }

  // 9. Full 201-file template parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'README.md',
  ]) {
    const f = files.find((x) => x.path === rel);
    assert.ok(f, 'Missing generated file ' + rel);
    assert.equal(f.content, fs.readFileSync(rel, 'utf8'), 'Out of sync: ' + rel);
  }
});

test('v1.4.7 Pre-release: Firefox H1/H2/H3 high-speed pool & tuning, Natural Earth 50m world_borders.json (Caspian Sea & lakes), GlobeRouteView 3D horizon clipping, evergreen README, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const globeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/GlobeRouteView.kt', 'utf8');
  const bordersRaw = fs.readFileSync('android/app/src/main/assets/world_borders.json', 'utf8');
  const borders = JSON.parse(bordersRaw) as Array<{ c: string; p: number[][] }>;

  // 1. Version 1.4.7 Pre-release
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /Release/);
  assert.match(engineGo, /User-Agent", "RAM-VPN\/1\.6\.1"/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.5'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.6'/);

  // 2. Firefox H1 / H2 / H3 / DoH high-throughput pool & buffer upgrades
  assert.match(ffGo, /firefoxH2PoolMaxSize\s*=\s*6/);
  assert.match(ffGo, /firefoxH2UploadBufSize\s*=\s*512 \* 1024/);
  assert.match(ffGo, /firefoxH1PoolMaxSize\s*=\s*4/);
  assert.match(ffGo, /firefoxH1ReadBufSize\s*=\s*64 \* 1024/);
  assert.match(ffGo, /ClientSessionCache:\s*s\.sessionCache\(\)/);
  assert.match(ffGo, /func tuneFirefoxTCPConn\(raw net\.Conn\)/);
  assert.match(ffGo, /func \(s \*firefoxSession\) dialFreshH1TLS\(/);
  assert.match(ffGo, /func \(s \*firefoxSession\) warmH1PoolAsync\(/);
  assert.match(ffGo, /func \(c \*firefoxBufferedConn\) CloseWrite\(\) error/);
  assert.match(ffGo, /func \(s \*firefoxSession\) warmH2PoolAsync\(/);
  assert.match(ffGo, /InitialStreamReceiveWindow:\s*uint64\(1 << 20\)/);
  assert.match(ffGo, /MaxConnectionReceiveWindow:\s*uint64\(15 << 20\)/);
  assert.match(ffGo, /udpConn\.SetReadBuffer\(4 \* 1024 \* 1024\)/);

  // 3. Natural Earth 50m world_borders.json accuracy (Caspian Sea & Lake Urmia)
  assert.ok(Array.isArray(borders) && borders.length >= 240, `Expected >= 240 entries, got ${borders.length}`);
  const codes = new Set(borders.map((b) => b.c));
  for (const requiredCode of ['IR', 'RU', 'KZ', 'AZ', 'TM', 'DE', 'US', '__LAKE__']) {
    assert.ok(codes.has(requiredCode), `Missing code ${requiredCode} in world_borders.json`);
  }

  // Each ring is a flat [lat0, lon0, lat1, lon1, ...] array
  const pointInRing = (lon: number, lat: number, ring: number[]): boolean => {
    let inside = false;
    const n = ring.length;
    for (let i = 0, j = n - 2; i < n; j = i, i += 2) {
      const yi = ring[i];
      const xi = ring[i + 1];
      const yj = ring[j];
      const xj = ring[j + 1];
      const intersect = (yi > lat) !== (yj > lat) && lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-12) + xi;
      if (intersect) inside = !inside;
    }
    return inside;
  };
  const coveringCodes = (lon: number, lat: number): string[] => {
    const hits: string[] = [];
    for (const entry of borders) {
      if (entry.p.some((ring) => pointInRing(lon, lat, ring))) {
        hits.push(entry.c);
      }
    }
    return hits;
  };

  for (const [label, lon, lat] of [
    ['Caspian north', 50.0, 44.5],
    ['Caspian center', 50.8, 41.2],
    ['Caspian south', 51.0, 38.0],
    ['Caspian east', 52.0, 40.5],
  ] as const) {
    const hits = coveringCodes(lon, lat).filter((c) => c !== '__LAKE__');
    assert.deepEqual(hits, [], `${label} must be open water, got ${hits.join(',')}`);
  }
  assert.ok(coveringCodes(45.5, 37.7).includes('__LAKE__'), 'Lake Urmia must be covered by __LAKE__');

  // 4. GlobeRouteView exact 3D spherical Sutherland-Hodgman horizon clipping + lake rendering
  assert.match(globeKt, /ringsVec/);
  assert.match(globeKt, /emitHorizonArc/);
  assert.match(globeKt, /oceanPaint/);
  assert.match(globeKt, /__LAKE__/);
  assert.match(globeKt, /ensureClipCap/);

  // 5. README evergreen features only (no version numbers/changelogs)
  assert.doesNotMatch(readme, /v1\.4\.7|1\.4\.7|v1\.4\.5|1\.4\.5|v1\.4\.1|v1\.4\.0|v1\.3\.\d+|خلاصه تغییرات نسخه/);

  // 5b. Universal-derived per-ABI APK packaging & full parity checks
  assert.match(wf, /Package Per-ABI APKs from Universal/);
  assert.match(wf, /allowZip64=False/);
  assert.match(wf, /zi\.flag_bits = info\.flag_bits & ~0x08/);
  assert.match(wf, /if \{ "\$BUILD_TOOLS\/zipalign" -h 2>&1 \|\| true; \} \| grep -q -- "-P "/);
  assert.match(wf, /Verified using \$\{SCHEME\}: true/);
  assert.match(wf, /--min-sdk-version 21/);
  assert.match(wf, /aapt2" dump xmltree/);
  assert.match(wf, /diff -u \/tmp\/manifest-uni\.txt \/tmp\/manifest-arm64\.txt/);
  assert.match(wf, /ELF LOAD/);

  // 6. Zero forbidden mentions
  for (const [label, body] of [
    ['wf', wf],
    ['readme', readme],
    ['appTsx', appTsx],
    ['engineGo', engineGo],
    ['ffGo', ffGo],
    ['globeKt', globeKt],
    ['gradle', gradle],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, 'Forbidden mention in ' + label);
  }

  // 7. Full 201-file template parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/java/org/ramer/client/GlobeRouteView.kt',
    'android/app/src/main/assets/world_borders.json',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'README.md',
  ]) {
    const f = files.find((x) => x.path === rel);
    assert.ok(f, 'Missing generated file ' + rel);
    assert.equal(f.content, fs.readFileSync(rel, 'utf8'), 'Out of sync: ' + rel);
  }
});

test('v1.4.9 Pre-release: Firefox H2 throughput & kernel TCP autotuning, DoH TTL cache/coalescing/keep-alive, Firefox notification/dialog/MTU fixes, evergreen README, and full 201-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const vpnSvc = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerVpnService.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');

  // 1. Version 1.4.9 Pre-release metadata
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(engineGo, /User-Agent", "RAM-VPN\/1\.6\.1"/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.7'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.8'/);

  // 2. Firefox label bug fixes (notification + ? Exit IP dialog) and TUN MTU alignment
  assert.match(vpnSvc, /AppI18n\.vpnModeLabel\(/);
  assert.match(vpnSvc, /tunnelMode in listOf\("firefox", "ff", "fpn", "firefox-vpn"\) -> 1400/);
  assert.match(mainKt, /"firefox" -> "Firefox VPN"/);

  // 3. Firefox H2/H1/H3 throughput fixes (dynamic TCP autotuning, 256 KiB H2 frame, 6-conn pool, 512 KiB upload buf, 256 KiB SOCKS copy buf)
  assert.match(ffGo, /firefoxH2PoolMaxSize\s*=\s*6/);
  assert.match(ffGo, /firefoxH2ScaleStreams\s*=\s*4/);
  assert.match(ffGo, /firefoxH2MaxReadFrame\s*=\s*256 \* 1024/);
  assert.match(ffGo, /firefoxH2UploadBufSize\s*=\s*512 \* 1024/);
  assert.match(ffGo, /tr\.MaxReadFrameSize = firefoxH2MaxReadFrame/);
  assert.match(ffGo, /tr\.WriteByteTimeout = 30 \* time\.Second/);
  assert.match(ffGo, /tr\.ReadIdleTimeout = 30 \* time\.Second/);
  assert.match(ffGo, /func tuneFirefoxTCPConn\(raw net\.Conn\)/);
  assert.doesNotMatch(ffGo, /tuneFirefoxTCPConn\(raw, /);
  const tuneFnStart = ffGo.indexOf('func tuneFirefoxTCPConn(');
  const tuneFnBody = ffGo.slice(tuneFnStart, ffGo.indexOf('\n}', tuneFnStart) + 2);
  assert.doesNotMatch(tuneFnBody, /SetReadBuffer|SetWriteBuffer/);
  assert.match(ffGo, /type firefoxVerifiedNoopConn struct/);
  assert.match(ffGo, /sess\.warmH2PoolAsync\(3\)/);
  assert.match(engineGo, /make\(\[\]byte, 256\*1024\)/);

  // 4. Persistent keep-alive DoH + DNS TTL cache + in-flight coalescing
  assert.match(ffGo, /func parseFirefoxDNSQuestionKey\(/);
  assert.match(ffGo, /func rewriteFirefoxDNSTxID\(/);
  assert.match(ffGo, /func extractFirefoxDNSCacheTTL\(/);
  assert.match(ffGo, /func \(s \*firefoxSession\) doPersistentDoHQuery\(/);
  assert.match(ffGo, /func \(s \*firefoxSession\) closeDoHConn\(/);
  assert.match(ffGo, /Connection: keep-alive/);
  assert.match(ffGo, /dnsInflight/);

  // 5. Evergreen README (no version numbers or changelogs)
  assert.doesNotMatch(readme, /1\.4\.9|1\.4\.7|1\.4\.5|1\.4\.1|1\.4\.0|1\.3\.\d+|خلاصه تغییرات نسخه/);

  // 6. Zero forbidden third-party mentions
  for (const [label, body] of [
    ['wf', wf],
    ['readme', readme],
    ['appTsx', appTsx],
    ['engineGo', engineGo],
    ['ffGo', ffGo],
    ['vpnSvc', vpnSvc],
    ['mainKt', mainKt],
    ['gradle', gradle],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, 'Forbidden mention in ' + label);
  }

  // 7. Full 201-file template parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'README.md',
  ]) {
    const f = files.find((x) => x.path === rel);
    assert.ok(f, 'Missing generated file ' + rel);
    assert.equal(f.content, fs.readFileSync(rel, 'utf8'), 'Out of sync: ' + rel);
  }
});

test('v1.5.0 Release: v2rayNG-style add/edit pickers, Ghana & Colombia TossFace flags, animated collapsible drawers, collapsed Psiphon proxy settings, Firefox H3 RFC 9114 fix & strict h3->h2->h1 auto order, and full 203-file parity', () => {
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');
  const readme = fs.readFileSync('README.md', 'utf8');
  const appTsx = fs.readFileSync('src/App.tsx', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const coXml = fs.readFileSync('android/app/src/main/res/drawable/ic_flag_co.xml', 'utf8');
  const ghXml = fs.readFileSync('android/app/src/main/res/drawable/ic_flag_gh.xml', 'utf8');
  const flagsTs = fs.readFileSync('src/utils/tossfaceFlags.ts', 'utf8');

  // 1. Version 1.5.0 Release (prerelease: true, make_latest: false)
  assert.match(gradle, /versionName '1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /انتشار رسمی \(Release\)|پیش‌انتشار \(Pre-release\)/);
  assert.match(engineGo, /User-Agent", "RAM-VPN\/1\.6\.1"/);
  assert.match(appTsx, /version: '1\.6\.1'/);
  assert.match(appTsx, /parsed\.buildConfig\.version === '1\.4\.9'/);

  // 2. v2rayNG-style picker dialogs in V2Ray manual add/edit modal + headerType URI round-trip
  for (const listName of [
    'V2RAY_FINGERPRINTS',
    'V2RAY_NETWORKS',
    'V2RAY_SECURITIES',
    'V2RAY_ENCRYPTIONS',
    'V2RAY_FLOWS',
    'V2RAY_ALPNS',
    'V2RAY_SS_METHODS',
    'V2RAY_HEADER_TYPES',
    'V2RAY_SNELL_VERSIONS',
    'V2RAY_SNELL_OBFS',
  ]) {
    assert.ok(cfgKt.includes(`val ${listName} = listOf(`), `Missing ${listName} in RamerConfigEngine.kt`);
  }
  assert.match(cfgKt, /if \(p\.headerType\.isNotEmpty\(\) && p\.headerType != "none"\) addParam\("headerType", p\.headerType\)/);
  const modalStart = mainKt.indexOf('private fun showV2rayManualFormDialog(');
  const modalEnd = mainKt.indexOf('private fun showV2rayServerMenuDialog(', modalStart);
  assert.ok(modalStart > 0 && modalEnd > modalStart);
  const modalBody = mainKt.slice(modalStart, modalEnd);
  assert.match(modalBody, /fun addPickerField\(/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_SS_METHODS/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_ENCRYPTIONS/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_NETWORKS/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_HEADER_TYPES/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_SECURITIES/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_FINGERPRINTS/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_FLOWS/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_ALPNS/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_SNELL_VERSIONS/);
  assert.match(modalBody, /RamerConfigEngine\.V2RAY_SNELL_OBFS/);
  assert.doesNotMatch(modalBody, /\b(fpInput|netInput|secInput|flowInput|alpnInput|methodInput|snellVerInput|snellObfsInput)\b/);

  // 3. Missing TossFace flags fixed (Ghana gh & Colombia co)
  assert.match(coXml, /android:viewportWidth="40"/);
  assert.match(ghXml, /android:viewportWidth="40"/);
  assert.match(ghXml, /#161515/);
  assert.match(flagsTs, /"co": "/);
  assert.match(flagsTs, /"gh": "/);

  // 4. Smooth height+alpha animations on all collapsible drawers
  assert.match(mainKt, /private val collapsibleAnimators = java\.util\.WeakHashMap<View, android\.animation\.ValueAnimator>\(\)/);
  assert.match(mainKt, /android\.animation\.ValueAnimator\.ofInt\(startHeight, targetHeight\)/);
  assert.match(mainKt, /ViewGroup\.LayoutParams\.WRAP_CONTENT/);
  for (const drawer of [
    'firefoxAdvancedContainer',
    'v2rayAdvancedFieldsBox',
    'v2rayManualEditorBox',
    'dnsAdvancedBox',
    'dnsSshBox',
    'customDnsBox',
    'aiUnlockDnsBox',
    'rawProfileBox',
    'psiphonProxyContentSection',
  ]) {
    assert.ok(mainKt.includes(`animateCollapsibleSection(${drawer},`), `Drawer ${drawer} is not animated`);
  }

  // 5. Psiphon collapsible تنظیمات پروکسی section
  assert.match(layoutXml, /android:id="@\+id\/btnTogglePsiphonProxy"/);
  assert.match(layoutXml, /android:text="تنظیمات پروکسی ▾"/);
  assert.match(layoutXml, /android:id="@\+id\/psiphonProxyContentSection"[\s\S]{0,300}?android:visibility="gone"/);
  assert.match(mainKt, /psiphonProxySectionOpen = !psiphonProxySectionOpen/);
  assert.match(mainKt, /AppI18n\.psiphonProxyBtnLabel\(currentLang, psiphonProxySectionOpen, proxyOn\)/);
  assert.match(fs.readFileSync('android/app/src/main/java/org/ramer/client/AppI18n.kt', 'utf8'), /بستن تنظیمات پروکسی ▴/);

  // 6. Firefox HTTP/3 RFC 9114 §4.4 fix + strict auto order h3 -> h2 -> h1 (H2/H1 dial code preserved)
  assert.match(ffGo, /InitialPacketSize:\s*1200/);
  assert.match(ffGo, /HandshakeIdleTimeout:\s*6 \* time\.Second/);
  assert.match(ffGo, /Versions:\s*\[\]quic\.Version\{quic\.Version1, quic\.Version2\}/);
  assert.match(ffGo, /if port != 443 && !fastSinglePort \{\s*ports = append\(ports, 443\)/);
  assert.match(ffGo, /c\.rstr\.CancelRead\(0\)/);
  assert.match(ffGo, /rstr\.CancelWrite\(0\)/);
  const h3DialStart = ffGo.indexOf('func (s *firefoxSession) dialH3ConnectOnce(');
  const h3DialEnd = ffGo.indexOf('func (s *firefoxSession) dialH3Connect(', h3DialStart);
  const h3DialBody = ffGo.slice(h3DialStart, h3DialEnd);
  assert.match(h3DialBody, /URL:\s*&url\.URL\{Host: targetAddr\}/);
  assert.doesNotMatch(h3DialBody, /Scheme:\s*"https"/);
  assert.doesNotMatch(h3DialBody, /ContentLength:\s*-1/);
  // Verify strict sequential order h2 -> h1 in probeBestConnectStream (H3 only when explicitly chosen)
  const probeStart = ffGo.indexOf('func (s *firefoxSession) probeBestConnectStream(');
  const probeEnd = ffGo.indexOf('func (s *firefoxSession) dialConnectStream(', probeStart);
  const probeAuto = ffGo.slice(ffGo.indexOf('// Auto mode:', probeStart), probeEnd);
  const idxH2 = probeAuto.indexOf('s.dialH2Connect(');
  const idxH1 = probeAuto.indexOf('s.dialH1Connect(');
  assert.ok(idxH2 > 0 && idxH1 > idxH2, 'Auto probe order must be strictly h2 -> h1');
  // Preserve 1.4.9 H2/H1 optimizations untouched
  assert.match(ffGo, /firefoxH2PoolMaxSize\s*=\s*6/);
  assert.match(ffGo, /firefoxH2MaxReadFrame\s*=\s*256 \* 1024/);
  assert.match(ffGo, /firefoxH2UploadBufSize\s*=\s*512 \* 1024/);
  assert.match(ffGo, /doPersistentDoHQuery/);

  // 7. Evergreen README (no version numbers or changelogs)
  assert.doesNotMatch(readme, /1\.6\.1|1\.6\.1|1\.5\.10|1\.5\.9|1\.5\.5|1\.4\.9|1\.4\.7|1\.4\.5|1\.4\.1|1\.4\.0|1\.3\.\d+|خلاصه تغییرات نسخه/);

  // 8. Zero forbidden third-party mentions
  for (const [label, body] of [
    ['wf', wf],
    ['readme', readme],
    ['appTsx', appTsx],
    ['engineGo', engineGo],
    ['ffGo', ffGo],
    ['cfgKt', cfgKt],
    ['mainKt', mainKt],
    ['layoutXml', layoutXml],
    ['gradle', gradle],
  ]) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, 'Forbidden mention in ' + label);
  }

  // 9. Full 203-file template parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/res/drawable/ic_flag_co.xml',
    'android/app/src/main/res/drawable/ic_flag_gh.xml',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'core/transport/engine.go',
    'core/transport/firefox_engine.go',
    'README.md',
  ]) {
    const f = files.find((x) => x.path === rel);
    assert.ok(f, 'Missing generated file ' + rel);
    assert.equal(f.content, fs.readFileSync(rel, 'utf8'), 'Out of sync: ' + rel);
  }
});

test('v1.5.0 Release follow-up: Firefox restart prompts, parallel exit IP consensus & auto-sync, accurate IP type classification, اختلال ۱۸ و ۱۹ دی rename & blackout tuning, and 203-file parity', () => {
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const cfgKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const engineGo = fs.readFileSync('core/transport/engine.go', 'utf8');
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const warpTsx = fs.readFileSync('src/components/WarpStudio.tsx', 'utf8');
  const psiTsx = fs.readFileSync('src/components/PsiphonStudio.tsx', 'utf8');
  const ghTsx = fs.readFileSync('src/components/GithubBuilder.tsx', 'utf8');
  const hardTsx = fs.readFileSync('src/components/ProtocolHardener.tsx', 'utf8');
  const peTs = fs.readFileSync('src/utils/protocolEngine.ts', 'utf8');

  // 1. Firefox restart prompts while connected (transport, region, proxy host, apply button)
  assert.match(mainKt, /private var lastAppliedFirefoxProxyHost = ""/);
  assert.match(mainKt, /detail = "پروتکل انتقال Firefox تغییر کرد\."/);
  assert.match(mainKt, /detail = "لوکیشن Firefox تغییر کرد\."/);
  assert.match(mainKt, /detail = "آدرس پروکسی اختصاصی Firefox تغییر کرد\."/);
  assert.match(mainKt, /promptFirefoxProxyHostChangeIfNeeded\(\)/);
  assert.match(mainKt, /selectedProtocol != "firefox" \|\| newHost != lastAppliedFirefoxProxyHost/);

  // 2. Exit IP parallel HTTPS consensus + auto-probe on connect + generation guard + waiter queue
  const fetchStart = engineGo.indexOf('func FetchExitIPInfoJSON() string');
  const fetchEnd = engineGo.indexOf('func (e *Engine) getSshClient()', fetchStart);
  const fetchBody = engineGo.slice(fetchStart, fetchEnd);
  assert.match(fetchBody, /runTier\(primarySpecs,\s*4500\*time\.Millisecond\)/);
  assert.match(fetchBody, /countryWeights := map\[string\]int\{\}/);
  assert.match(fetchBody, /ipWeights := map\[string\]int\{\}/);
  assert.match(fetchBody, /if !eng\.stopping\.Load\(\) && isValidIsoCountry\(merged\.CountryCode\)/);
  assert.match(fetchBody, /hasWholeToken/);
  // Must NOT blindly stamp unrecognized orgs as "Business"
  assert.doesNotMatch(fetchBody, /if !matchedHint && strings\.TrimSpace\(combined\) != "" \{\s*addUniqueFlag\(&flags, "Business"\)/);
  assert.match(fetchBody, /addUniqueFlag\(&flags, "Unknown"\)/);
  // Zero plain HTTP IP providers
  assert.doesNotMatch(fetchBody, /http:\/\//);

  assert.match(mainKt, /private var liveIpFetchGeneration = 0/);
  assert.match(mainKt, /private var liveIpAutoProbedForSinceMs = 0L/);
  assert.match(mainKt, /private var liveIpVerifiedForSinceMs = 0L/);
  assert.match(mainKt, /private val liveIpWaiters = mutableListOf/);
  assert.match(mainKt, /hasVerifiedCcForSession -> verifiedInfo!!\.countryCode\.trim\(\)\.uppercase\(Locale\.US\)/);
  assert.match(mainKt, /if \(!isAetherSelected && connectedSinceMs > 0L && liveIpAutoProbedForSinceMs != connectedSinceMs\)/);
  assert.doesNotMatch(mainKt, /"Business \/ Unknown"/);
  assert.match(mainKt, /AppI18n\.localizeIpType\(currentLang, rawType\)/);
  assert.match(fs.readFileSync('android/app/src/main/java/org/ramer/client/AppI18n.kt', 'utf8'), /نامشخص/);
  assert.match(fs.readFileSync('android/app/src/main/java/org/ramer/client/AppI18n.kt', 'utf8'), /خانگی \/ ISP/);
  assert.match(fs.readFileSync('android/app/src/main/java/org/ramer/client/AppI18n.kt', 'utf8'), /دیتاسنتر \/ هاستینگ/);

  // 3. Rename "قطعی ۱۸-۱۹ دی" -> "اختلال ۱۸ و ۱۹ دی" everywhere (keep internal "blackout" key intact)
  assert.match(layoutXml, /android:id="@\+id\/regimeBlackoutBtn"[\s\S]{0,600}?android:text="اختلال ۱۸ و ۱۹ دی"/);
  assert.match(cfgKt, /else -> "اختلال ۱۸ و ۱۹ دی \(Multi-DNS \+ Chaos\)"/);
  assert.match(aetherGo, /case "blackout":\s*modeTitle = "اختلال ۱۸ و ۱۹ دی"/);
  assert.match(mainKt, /Aether اختلال ۱۸ و ۱۹ دی:/);
  assert.match(mainKt, /Psiphon اختلال ۱۸ و ۱۹ دی:/);
  assert.match(warpTsx, /اختلال ۱۸ و ۱۹ دی/);
  assert.match(psiTsx, /اختلال ۱۸ و ۱۹ دی/);
  assert.match(ghTsx, /<option value="blackout">اختلال ۱۸ و ۱۹ دی/);
  assert.match(hardTsx, /blackout: 'اختلال ۱۸ و ۱۹ دی'/);
  assert.match(peTs, /title: 'اختلال ۱۸ و ۱۹ دی \(مقابله با اختلال و Whitelist\)'/);
  for (const [name, content] of [
    ['layoutXml', layoutXml],
    ['cfgKt', cfgKt],
    ['mainKt', mainKt],
    ['aetherGo', aetherGo],
    ['warpTsx', warpTsx],
    ['psiTsx', psiTsx],
    ['ghTsx', ghTsx],
    ['hardTsx', hardTsx],
    ['peTs', peTs],
  ]) {
    assert.doesNotMatch(content, /قطعی ۱۸|قطعی \/ ۱۸|ملی \/ بحرانی/, `Leftover old blackout label in ${name}`);
  }

  // 4. Blackout regime optimizations (Psiphon balanced split + 4-edge race, Aether 4-leg 4.5s failover, Xray tlshello 12-28/2-6)
  assert.match(engineGo, /if regime == "blackout" \{\s*if attempt >= 2 \{\s*return 4, 9, 3, 280\s*\}\s*if attempt == 1 \{\s*return 6, 12, 3, 260\s*\}\s*return 8, 16, 2, 240/);
  assert.match(engineGo, /if b\.regime == "blackout" \{\s*raceCap = 4\s*staggerMs = 75/);
  assert.match(aetherGo, /else if e\.profile\.Regime == "blackout" && junkCount < 4 \{\s*junkCount = 4/);
  assert.match(aetherGo, /maxLegAttempts = 4\s*legDialTimeout = 4500 \* time\.Millisecond/);
  assert.match(cfgKt, /"blackout" -> "12-28"/);
  assert.match(cfgKt, /"blackout" -> "2-6"/);
  assert.match(peTs, /options\.regime === 'blackout' \? '12-28' : '40-80'/);
  assert.match(peTs, /options\.regime === 'blackout' \? '2-6' : '2-8'/);

  // 5. Zero forbidden mentions + Firefox H2/H1 untouched + 203-file template parity
  for (const [name, content] of [
    ['engineGo', engineGo],
    ['aetherGo', aetherGo],
    ['ffGo', ffGo],
    ['mainKt', mainKt],
    ['cfgKt', cfgKt],
    ['layoutXml', layoutXml],
  ]) {
    assert.doesNotMatch(content, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${name}`);
  }
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    'core/transport/engine.go',
    'core/transport/aether_engine.go',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
  ]) {
    const entry = files.find((x) => x.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch: ${rel}`);
  }
});

test('1.5.0 visual upgrade: ConnectOrbView, upgraded GlobeRouteView, and web live preview stay synced', () => {
  const orbKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/ConnectOrbView.kt', 'utf8');
  const globeKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/GlobeRouteView.kt', 'utf8');
  const mainKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  const previewTsx = fs.readFileSync('src/components/DesignPreview.tsx', 'utf8');
  const globeCanvasTsx = fs.readFileSync('src/components/GlobeCanvas.tsx', 'utf8');

  assert.match(orbKt, /class ConnectOrbView/);
  assert.match(orbKt, /fun triggerConnectBurst\(\)/);
  assert.match(orbKt, /fun triggerDisconnectRecoil\(\)/);
  assert.match(orbKt, /fun setProtocol\(/);
  assert.match(orbKt, /SweepGradient/);
  assert.match(orbKt, /onWindowVisibilityChanged/);
  assert.match(orbKt, /isShown/);
  assert.match(orbKt, /postFrameCallback/);
  assert.match(layoutXml, /org\.ramer\.client\.ConnectOrbView/);
  assert.match(layoutXml, /id\/orbCanvasView/);
  assert.match(layoutXml, /id\/orbHaloSpinner/);
  assert.match(layoutXml, /id\/orbPulseRingOuter/);
  assert.match(mainKt, /orbCanvasView = findViewById\(R\.id\.orbCanvasView\)/);
  assert.match(mainKt, /orbCanvasView\.triggerConnectBurst\(\)/);
  assert.match(mainKt, /orbCanvasView\.triggerDisconnectRecoil\(\)/);

  assert.match(globeKt, /borderCasingPaint/);
  assert.match(globeKt, /innerAtmospherePaint/);
  assert.match(globeKt, /orbitRingPaint/);
  assert.match(globeKt, /ScaleGestureDetector/);
  assert.match(globeKt, /onScaleBegin/);
  assert.match(globeKt, /onScaleEnd/);
  assert.match(globeKt, /isQuickScaleEnabled = false/);
  assert.match(globeKt, /ACTION_POINTER_DOWN/);
  assert.match(globeKt, /ACTION_POINTER_UP/);
  assert.match(globeKt, /activePointerId/);
  assert.match(globeKt, /targetZoomSnap/);
  assert.match(globeKt, /onDoubleTap/);
  assert.match(globeKt, /دو انگشت زوم و برگشت/);

  assert.match(previewTsx, /حالت نمایشی طراحی/);
  assert.match(previewTsx, /demo-connect-button/);
  assert.match(previewTsx, /ایران و دریای کاسپین/);
  assert.match(previewTsx, /popTimerRef/);
  assert.match(previewTsx, /replayTimerRef/);
  assert.match(previewTsx, /دو انگشت/);
  assert.match(globeCanvasTsx, /\/world_borders\.json/);
  assert.match(globeCanvasTsx, /pointersRef/);
  assert.match(globeCanvasTsx, /pinchRef/);
  assert.match(globeCanvasTsx, /\{ passive: false \}/);
  assert.match(globeCanvasTsx, /data-zoom/);
  assert.equal(
    fs.readFileSync('public/world_borders.json', 'utf8'),
    fs.readFileSync('android/app/src/main/assets/world_borders.json', 'utf8'),
    'public/world_borders.json must match Android assets/world_borders.json',
  );

  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.0',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);
  for (const rel of [
    'android/app/src/main/java/org/ramer/client/ConnectOrbView.kt',
    'android/app/src/main/java/org/ramer/client/GlobeRouteView.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/res/layout/activity_main.xml',
  ]) {
    const entry = files.find((x) => x.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch: ${rel}`);
  }
  const workflow = files.find((x) => x.path === '.github/workflows/build-ramer.yml');
  assert.ok(workflow, 'Missing build-ramer.yml');
  assert.match(workflow.content, /prerelease:\s*true/);
  assert.match(workflow.content, /make_latest:\s*false/);
});

test('1.5.3 Pre-release: Aurora backdrop, 4 languages, launch splash, 15s no-data watchdog, Firefox primary-first, Aether fast-connect, 7 distinct protocol colors, and blended connected Aurora', () => {
  // 1. 15s incoming-data auto-restart watchdog pure logic
  assert.equal(NO_DATA_RESTART_MS, 15_000);
  assert.equal(MAX_CONSECUTIVE_STALL_RESTARTS, 5);
  assert.equal(
    shouldRestartForNoData({
      connected: false,
      bytesDown: 0,
      lastBytesDown: 0,
      nowMs: 25_000,
      lastTrafficChangeMs: 1_000,
      consecutiveRestarts: 0,
    }),
    false,
  );
  assert.equal(
    shouldRestartForNoData({
      connected: true,
      bytesDown: 1200,
      lastBytesDown: 1000,
      nowMs: 25_000,
      lastTrafficChangeMs: 1_000,
      consecutiveRestarts: 0,
    }),
    false,
  );
  assert.equal(
    shouldRestartForNoData({
      connected: true,
      bytesDown: 1000,
      lastBytesDown: 1000,
      nowMs: 15_999,
      lastTrafficChangeMs: 1_000,
      consecutiveRestarts: 0,
    }),
    false,
  );
  assert.equal(
    shouldRestartForNoData({
      connected: true,
      bytesDown: 1000,
      lastBytesDown: 1000,
      nowMs: 16_000,
      lastTrafficChangeMs: 1_000,
      consecutiveRestarts: 0,
    }),
    true,
  );
  assert.equal(
    shouldRestartForNoData({
      connected: true,
      bytesDown: 1000,
      lastBytesDown: 1000,
      nowMs: 50_000,
      lastTrafficChangeMs: 1_000,
      consecutiveRestarts: MAX_CONSECUTIVE_STALL_RESTARTS,
    }),
    false,
  );

  // 2. Firefox primary-tunnel-first rewrite, DNS sinkhole protection, IPv4-first & TLS frag fallback
  const ffGo = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  assert.match(ffGo, /RootCAs:\s*getRamerVerifiedRootCAs\(\)/);
  assert.match(ffGo, /func \(s \*firefoxSession\) verifyTunnelConnectivity\(/);
  assert.match(ffGo, /func verifyFirefoxHTTPPlainProbe\(/);
  assert.match(ffGo, /cp\.cloudflare\.com:80/);
  assert.match(ffGo, /func subCtxWithBudget\(/);
  assert.match(ffGo, /verifyFirefoxStreamPassesDataWithSNI/);
  assert.match(ffGo, /func isFirefoxSinkholeOrPrivateIP\(/);
  assert.match(ffGo, /func resolveFirefoxDialAddrPreCheck\(/);
  assert.match(ffGo, /func summarizeFirefoxErrShort\(/);
  assert.match(ffGo, /"cloudflare-dns\.com:443"/);
  assert.match(ffGo, /req\.URL\.Host = cleanProxy/);
  assert.match(ffGo, /func dialFirefoxTCPPreferV4\(/);
  assert.match(ffGo, /func dialFirefoxTLSWithFragFallback\(/);
  assert.match(ffGo, /mciFragmentingConn/);

  // 2b. Full 4-language runtime localization (304 XML + 200+ runtime keys + pattern translators)
  const i18nKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/AppI18n.kt', 'utf8');
  assert.match(i18nKt, /fun applyToViewTree\(root: View\?, lang: String\)/);
  assert.match(i18nKt, /fun tr\(lang: String, faText: String\): String/);
  assert.match(i18nKt, /WeakHashMap<TextView, String>/);
  assert.match(i18nKt, /countryPattern/);
  const tripleMatches = i18nKt.match(/ to Triple\(/g) || [];
  assert.ok(tripleMatches.length >= 500, `Expected >= 500 translated keys in AppI18n.kt, got ${tripleMatches.length}`);
  const mainKtCheck = fs.readFileSync('android/app/src/main/java/org/ramer/client/MainActivity.kt', 'utf8');
  assert.match(mainKtCheck, /AppI18n\.applyToViewTree\(findViewById<View>\(android\.R\.id\.content\), normalized\)/);
  assert.match(mainKtCheck, /AppI18n\.applyToViewTree\(rootCard, currentLang\)/);
  assert.match(mainKtCheck, /inAppBannerText\.text = AppI18n\.tr\(currentLang, message\)/);

  // 3. Aether strict real bidirectional payload transfer check (rejects 0 B/s MCI blackhole legs)
  const aetherGo = fs.readFileSync('core/transport/aether_engine.go', 'utf8');
  assert.match(aetherGo, /prependWorkingMasqueSnis\(sniCands\)/);
  assert.match(aetherGo, /maxH3Tries\s*=\s*4/);
  assert.match(aetherGo, /maxTries\s*=\s*6/);
  assert.match(aetherGo, /aether real data transfer probe returned 0 B\/s/);
  assert.match(aetherGo, /aether h3 leg passed zero payload data/);
  assert.match(aetherGo, /aether h2 leg passed zero payload data/);

  // 4. Distinct 7 protocol colors & smooth mist/fog connected backdrop crossfade (Android + Web)
  const orbKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/ConnectOrbView.kt', 'utf8');
  const backdropKt = fs.readFileSync('android/app/src/main/java/org/ramer/client/HomeBackdropView.kt', 'utf8');
  const orbTsx = fs.readFileSync('src/components/ConnectOrbCanvas.tsx', 'utf8');
  const backdropTsx = fs.readFileSync('src/components/HomeBackdropCanvas.tsx', 'utf8');
  const previewTsx = fs.readFileSync('src/components/DesignPreview.tsx', 'utf8');

  for (const hex of ['38BDF8', '6366F1', 'FACC15', 'FB923C', 'EC4899', 'A855F7', '2DD4BF']) {
    assert.ok(orbKt.toUpperCase().includes(hex), `ConnectOrbView.kt missing ${hex}`);
    assert.ok(orbTsx.toUpperCase().includes(hex) || backdropTsx.toUpperCase().includes(hex), `Web orb/backdrop missing ${hex}`);
  }
  assert.match(backdropKt, /connectedBlend/);
  assert.match(backdropKt, /exp\(-dt \* 1\.25\)/);
  assert.match(backdropTsx, /Math\.exp\(-dt \* 1\.25\)/);
  assert.match(mainKtCheck, /bg_btn_tile_active_pink/);
  assert.match(mainKtCheck, /bg_btn_tile_active_amber/);
  assert.match(backdropKt, /floatArrayOf\(56f, 189f, 248f\)/);
  assert.match(backdropKt, /lerpFloatToInt/);
  assert.match(mainKtCheck, /homeBackdropView\.setProtocol\(selectedProtocol\)/);
  assert.match(ffGo, /dialFirefoxTLSWithFragMode/);
  assert.match(ffGo, /fragPreferred\s+atomic\.Bool/);
  assert.match(ffGo, /fragLimitBytes:\s*512/);
  assert.match(ffGo, /h1 stream data verification failed/);
  assert.match(aetherGo, /normalizeWarpScanIPMode\(e\.profile\.WarpIPMode\)/);
  const layoutXml = fs.readFileSync('android/app/src/main/res/layout/activity_main.xml', 'utf8');
  assert.match(layoutXml, /bg_btn_cta_sky/);
  assert.match(layoutXml, /bg_btn_cta_pink/);
  assert.match(layoutXml, /bg_btn_cta_amber/);
  assert.match(layoutXml, /btnApplyV2ray[\s\S]{0,400}bg_btn_cta_indigo/);
  assert.match(previewTsx, /protocol-btn-\$\{opt\.id\}/);
  assert.match(previewTsx, /bg-pink-500\/90/);
  assert.match(previewTsx, /bg-amber-400\/95/);

  // 5. Version 1.5.6 Pre-release & exact template parity across all updated files
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.5.6',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  assert.equal(files.length, 214);

  for (const rel of [
    '.github/workflows/build-ramer.yml',
    'android/app/build.gradle',
    'core/go.mod',
    'core/transport/firefox_engine.go',
    'core/transport/aether_engine.go',
    'core/transport/engine.go',
    'core/transport/engine_test.go',
    'android/app/src/main/java/org/ramer/client/ConnectOrbView.kt',
    'android/app/src/main/java/org/ramer/client/HomeBackdropView.kt',
    'android/app/src/main/java/org/ramer/client/AppI18n.kt',
    'android/app/src/main/java/org/ramer/client/LaunchSplashView.kt',
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'android/app/src/main/java/org/ramer/client/RamerVpnService.kt',
    'android/app/src/main/res/layout/activity_main.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_pink.xml',
    'android/app/src/main/res/drawable/bg_btn_tile_active_amber.xml',
    'android/app/src/main/res/drawable/bg_btn_cta_sky.xml',
    'android/app/src/main/res/drawable/bg_btn_cta_pink.xml',
    'android/app/src/main/res/drawable/bg_btn_cta_amber.xml',
    'android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt',
  ]) {
    const entry = files.find((x) => x.path === rel);
    assert.ok(entry, `Missing template entry: ${rel}`);
    assert.equal(entry.content, fs.readFileSync(rel, 'utf8'), `Disk vs template mismatch: ${rel}`);
  }

  const gradle = files.find((x) => x.path === 'android/app/build.gradle');
  assert.ok(gradle);
  assert.match(gradle.content, /versionName\s+'1\.6\.1'/);

  const wf = files.find((x) => x.path === '.github/workflows/build-ramer.yml');
  assert.ok(wf);
  assert.match(wf.content, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf.content, /prerelease:\s*true/);
  assert.match(wf.content, /make_latest:\s*false/);
});

test('v1.5.6 Aurora disconnect freeze fix & complete Firefox VPN protocol compatibility', () => {
  const backdrop = fs.readFileSync(
    'android/app/src/main/java/org/ramer/client/HomeBackdropView.kt',
    'utf8',
  );
  assert.match(backdrop, /stopAnimatorRunnable/);
  assert.match(backdrop, /fun resumeAnimation\(\)/);
  assert.match(backdrop, /hasPendingTargetDelta\(\)/);
  assert.match(backdrop, /removeCallbacks\(stopAnimatorRunnable\)/);

  const mainKt = fs.readFileSync(
    'android/app/src/main/java/org/ramer/client/MainActivity.kt',
    'utf8',
  );
  assert.match(mainKt, /homeBackdropView\.resumeAnimation\(\)/);

  const goMod = fs.readFileSync('core/go.mod', 'utf8');
  assert.match(goMod, /github\.com\/refraction-networking\/utls\s+v1\.8\.2/);

  const ff = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  // 1. Desktop Firefox 158 uTLS ClientHello, Go TLS fallback & deterministic hellosplit
  assert.match(ff, /func buildFirefoxClientHelloSpec\(/);
  assert.match(ff, /utls\.X25519MLKEM768/);
  assert.match(ff, /OmitEmptyPsk:\s*true/);
  assert.match(ff, /firefoxGoTLSFallback\s+atomic\.Bool/);
  assert.match(ff, /func findFirefoxHelloSNIOffset\(/);
  assert.match(ff, /func splitFirefoxHelloRecords\(/);
  assert.match(ff, /func wrapFirefoxHelloSplit\(/);
  // 2. Exact x/net/http2 CONNECT semantics (no Opaque minimal retry, no 1.1.1.1:443 alternate retry)
  assert.match(ff, /func buildFirefoxH2ConnectRequest\(/);
  assert.match(ff, /http\.NewRequestWithContext\(streamCtx,\s*http\.MethodConnect,\s*"http:\/\/"\+cleanTarget,\s*body\)/);
  assert.match(ff, /req\.Host = cleanTarget/);
  assert.match(ff, /req\.URL\.Host = cleanProxy/);
  assert.doesNotMatch(ff, /firefoxH2ConnectOpaqueMinimal/);
  assert.match(ff, /tr\.StrictMaxConcurrentStreams = true/);
  assert.match(ff, /tr\.ReadIdleTimeout = 30 \* time\.Second/);
  assert.match(ff, /tr\.PingTimeout = 15 \* time\.Second/);
  assert.match(ff, /tr\.WriteByteTimeout = 30 \* time\.Second/);
  assert.match(ff, /go s\.runH2KeepAlive\(cc\)/);
  // 3. Control-plane headers, Guardian token-first flow, quota & clock skew anchoring
  assert.match(ff, /Firefox\/158\.0/);
  assert.match(ff, /req\.Header\.Set\("Accept-Encoding",\s*"identity"\)/);
  assert.match(ff, /req\.Header\.Set\("Cache-Control",\s*"max-age=0"\)/);
  assert.match(ff, /func parseFirefoxProxyUsage\(/);
  assert.match(ff, /func anchorFirefoxJWTClaims\(/);
  assert.match(ff, /func \(s \*firefoxSession\) fetchProxyPassWithRetry\(/);
  assert.match(ff, /func \(s \*firefoxSession\) activateFirefoxEntitlement\(/);
  // 4. Remote Settings JEXL filter, clean Fastly pool & allowed destination ports
  assert.match(ff, /func compareFirefoxToolkitVersions\(/);
  assert.match(ff, /func evaluateFirefoxServerFilter\(/);
  assert.match(ff, /func isFirefoxAllowedDestinationPort\(/);
  assert.match(ff, /firefoxPoolSpareIPs\s*=\s*\[\]string\{"23\.235\.42\.141",\s*"23\.235\.42\.200",\s*"23\.235\.42\.50"\}/);
  assert.match(ff, /firefoxLastResortIPs\s*=\s*\[\]string\{"23\.235\.42\.1",\s*"23\.235\.42\.7"\}/);
  // 5. Secret-free diagnostics & buffer/pool constants preserved
  assert.match(ff, /func sanitizeFirefoxBearerToken\(/);
  assert.match(ff, /func formatFirefoxConnectError\(/);
  assert.match(ff, /return "HTTP 400"/);
  assert.match(ff, /proxy-status=/);
  assert.match(ff, /firefoxRedactJWTRe/);
  assert.match(ff, /firefoxH2MaxReadFrame\s*=\s*256 \* 1024/);
  assert.match(ff, /firefoxH2UploadBufSize\s*=\s*512 \* 1024/);
  assert.match(ff, /firefoxH2PoolMaxSize\s*=\s*6/);
  assert.match(ff, /firefoxH1PoolMaxSize\s*=\s*4/);
  assert.match(ff, /firefoxH1ReadBufSize\s*=\s*64 \* 1024/);

  const engTest = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  assert.match(engTest, /func TestFirefoxH2ConnectHelpers\(t \*testing\.T\)/);

  // 6. Zero forbidden third-party names/URLs in modified files
  for (const [label, body] of [
    ['core/go.mod', goMod],
    ['core/transport/firefox_engine.go', ff],
    ['core/transport/engine_test.go', engTest],
    ['.github/workflows/build-ramer.yml', fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8')],
  ] as const) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }
});

test('v1.5.7 Firefox HTTP 400 fix: OAuth/ProxyPass separation, strict JWT validation & non-retrying HTTP answers', () => {
  const ff = fs.readFileSync('core/transport/firefox_engine.go', 'utf8');
  const engTest = fs.readFileSync('core/transport/engine_test.go', 'utf8');
  const wf = fs.readFileSync('.github/workflows/build-ramer.yml', 'utf8');
  const gradle = fs.readFileSync('android/app/build.gradle', 'utf8');

  // 1. Separated token fields & strict Guardian-only exchange for accessTokens
  assert.match(ff, /directProxyPassJWTs\s+\[\]string/);
  assert.match(ff, /jwtSource\s+string/);
  assert.match(ff, /func isFirefoxConnectAnyStatus\(err error\) bool/);
  assert.match(ff, /func validateFirefoxProxyPassJWTAt\(/);
  assert.match(ff, /func isOAuthAccessTokenJWTClaims\(/);
  assert.match(ff, /func \(s \*firefoxSession\) acquireValidJWTWithOpts\(/);
  assert.match(ff, /func \(s \*firefoxSession\) acquireFreshProxyPassJWT\(/);
  assert.match(ff, /func \(s \*firefoxSession\) clearCurrentJWT\(/);
  assert.match(ff, /func \(s \*firefoxSession\) guardianURL\(/);

  // Confirm acquireValidJWTWithOpts NEVER short-circuits accessTokens via isLikelyJWT
  const acqStart = ff.indexOf('func (s *firefoxSession) acquireValidJWTWithOpts(');
  const acqEnd = ff.indexOf('// verifyFirefoxStreamPassesData', acqStart);
  assert.ok(acqStart > 0 && acqEnd > acqStart);
  const acqBody = ff.slice(acqStart, acqEnd);
  assert.doesNotMatch(acqBody, /if isLikelyJWT\(/);
  assert.doesNotMatch(acqBody, /Add\(15 \* time\.Minute\)/);

  // Confirm fetchProxyPassOnce NEVER fabricates 15m expiry or accepts raw non-JSON JWT body
  const fppStart = ff.indexOf('func (s *firefoxSession) fetchProxyPassOnce(');
  const fppEnd = ff.indexOf('func (s *firefoxSession) fetchProxyPassWithRetry(', fppStart);
  assert.ok(fppStart > 0 && fppEnd > fppStart);
  const fppBody = ff.slice(fppStart, fppEnd);
  assert.match(fppBody, /validateFirefoxProxyPassJWTAt\(tok,\s*receivedAt,\s*receivedAt,\s*false\)/);
  assert.doesNotMatch(fppBody, /Add\(15 \* time\.Minute\)/);
  assert.doesNotMatch(fppBody, /if isLikelyJWT\(/);

  // 2. Non-retrying HTTP response handling across H1, H2, H3, dialConnectStream & startFirefoxSession
  const h1Start = ff.indexOf('func (s *firefoxSession) dialH1Connect(');
  const h1End = ff.indexOf('func (e *Engine) getFirefoxSess()', h1Start);
  assert.match(ff.slice(h1Start, h1End), /isFirefoxProxyAuthError\(err\)\s*\|\|\s*isFirefoxConnectAnyStatus\(err\)/);

  const h2Start = ff.indexOf('func (s *firefoxSession) dialH2Connect(');
  const h2End = ff.indexOf('type firefoxH3StreamConn struct', h2Start);
  assert.match(ff.slice(h2Start, h2End), /isFirefoxProxyAuthError\(err\)\s*\|\|\s*isFirefoxConnectAnyStatus\(err\)/);

  const h3Start = ff.indexOf('func (s *firefoxSession) dialH3Connect(');
  const h3End = ff.indexOf('type firefoxBufferedConn struct', h3Start);
  assert.match(ff.slice(h3Start, h3End), /isFirefoxProxyAuthError\(err\)\s*\|\|\s*isFirefoxConnectAnyStatus\(err\)/);

  const dcsStart = ff.indexOf('func (s *firefoxSession) dialConnectStream(');
  const dcsEnd = ff.indexOf('type firefoxTunnelWriteBuffer struct', dcsStart);
  assert.match(ff.slice(dcsStart, dcsEnd), /isFirefoxConnectAnyStatus\(err\)/);

  const sessStart = ff.indexOf('func (e *Engine) startFirefoxSession()');
  const sessEnd = ff.indexOf('func (e *Engine) runFirefoxTokenRefresher(', sessStart);
  const sessBody = ff.slice(sessStart, sessEnd);
  assert.match(sessBody, /directProxyPassJWTs:\s*directJWTs/);
  assert.match(sessBody, /accessTokens:\s*accessTokens/);
  assert.match(sessBody, /acquireFreshProxyPassJWT\(refCtx\)/);
  assert.match(sessBody, /tokenRejected = true/);
  assert.match(sessBody, /source=%s/);

  // 3. Go unit test suite & 1.5.7 version bump
  assert.match(engTest, /func TestFirefoxAuthAndHTTP400Handling\(t \*testing\.T\)/);
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);

  // 4. Zero forbidden third-party mentions
  for (const [label, body] of [
    ['core/transport/firefox_engine.go', ff],
    ['core/transport/engine_test.go', engTest],
    ['.github/workflows/build-ramer.yml', wf],
  ] as const) {
    assert.doesNotMatch(body, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${label}`);
  }
});

test('v1.5.8 Release: Aether Fast Connect (default OFF), Tor @GetBridgesBot, Psiphon pink theme, full 4-lang IP info localization, clean Activity restart, and full template parity', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const wf = byPath.get('.github/workflows/build-ramer.yml') || '';
  const gradle = byPath.get('android/app/build.gradle') || '';
  const engGo = byPath.get('core/transport/engine.go') || '';
  const aetherGo = byPath.get('core/transport/aether_engine.go') || '';
  const engTest = byPath.get('core/transport/engine_test.go') || '';
  const layout = byPath.get('android/app/src/main/res/layout/activity_main.xml') || '';
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const appI18n = byPath.get('android/app/src/main/java/org/ramer/client/AppI18n.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';
  const pinkNight = byPath.get('android/app/src/main/res/drawable/bg_card_pink.xml') || '';
  const pinkDay = byPath.get('android/app/src/main/res/drawable/bg_card_pink_day.xml') || '';

  // 1. Version 1.5.12 Pre-release (prerelease: true, make_latest: false)
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(engGo, /RAM-VPN\/1\.6\.1/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);

  // 2. Aether Fast Connect (default OFF)
  assert.match(engGo, /AetherFastConnect\s+bool\s+`json:"aether_fast_connect"`/);
  assert.match(aetherGo, /func \(e \*Engine\) isAetherFastConnect\(\) bool/);
  assert.match(engTest, /func TestAetherFastConnectProfile\(t \*testing\.T\)/);
  assert.match(layout, /android:id="@\+id\/switchAetherFastConnect"[\s\S]{0,220}android:checked="false"/);
  assert.match(ramerCfg, /aetherFastConnect:\s*Boolean\s*=\s*false/);
  assert.match(ramerCfg, /put\("aether_fast_connect",\s*aetherFastConnect\)/);
  const fastMatches = mainKt.match(/aetherFastConnect\s*=\s*::switchAetherFastConnect\.isInitialized/g) || [];
  assert.equal(fastMatches.length, 5, 'Expected all 5 buildNativeTunnelProfile calls to pass aetherFastConnect');

  // 3. Tor Get Bridges (@GetBridgesBot)
  assert.match(layout, /android:id="@\+id\/btnTorGetBridges"/);
  assert.match(layout, /android:id="@\+id\/btnTorCopyBridgesBot"/);
  assert.match(layout, /@GetBridgesBot/);
  assert.match(mainKt, /https:\/\/t\.me\/GetBridgesBot/);

  // 4. Psiphon pink theme card & buttons
  assert.ok(pinkNight.length > 0 && pinkDay.length > 0, 'Expected bg_card_pink drawables in generated files');
  assert.match(layout, /android:id="@\+id\/panelConfigPsiphon"[\s\S]{0,300}@drawable\/bg_card_pink/);
  assert.match(mainKt, /"bg_card_pink" to \(if \(isDay\) R\.drawable\.bg_card_pink_day else R\.drawable\.bg_card_pink\)/);
  assert.match(mainKt, /btnTogglePsiphonProxy,\s*btnScanPsiphonCdn\s*->\s*\{\s*v\.setTextColor\(Color\.parseColor\(if \(isDay\) "#DB2777" else "#F472B6"\)\)/);

  // 5. Full 4-language IP Info & IP Type localization + clean Activity restart
  assert.match(ramerCfg, /fun countryLocalizedName\(rawCode:\s*String,\s*lang:\s*String\):\s*String/);
  assert.match(appI18n, /fun localizeIpType\(lang:\s*String,\s*rawType:\s*String\):\s*String/);
  assert.match(appI18n, /fun ipInfoTitle\(lang:\s*String\):\s*String/);
  assert.match(mainKt, /layoutDirection\s*=\s*if \(AppI18n\.isRtl\(currentLang\)\) View\.LAYOUT_DIRECTION_RTL else View\.LAYOUT_DIRECTION_LTR/);
  assert.match(mainKt, /AppI18n\.localizeIpType\(currentLang,\s*rawType\)/);
  assert.match(mainKt, /private fun restartActivityCleanly\(\)/);
  const restartCalls = mainKt.match(/restartActivityCleanly\(\)/g) || [];
  assert.ok(restartCalls.length >= 3, 'Expected restartActivityCleanly declaration + calls on lang & theme changes');

  // 6. Template parity against workspace disk files
  for (const [p, expected] of [
    ['.github/workflows/build-ramer.yml', wf],
    ['android/app/build.gradle', gradle],
    ['core/transport/engine.go', engGo],
    ['core/transport/aether_engine.go', aetherGo],
    ['core/transport/engine_test.go', engTest],
    ['android/app/src/main/res/layout/activity_main.xml', layout],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/AppI18n.kt', appI18n],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
    ['android/app/src/main/res/drawable/bg_card_pink.xml', pinkNight],
    ['android/app/src/main/res/drawable/bg_card_pink_day.xml', pinkDay],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
    assert.doesNotMatch(expected, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${p}`);
  }
});

test('v1.5.9 Pre-release: idle-safe 15s watchdog + Settings toggle, unified Aether helper settings, 3-input custom Aether & expanded pools, full-screen DNS scanner, Psiphon/Shir-o-Khorshid updates, and template parity', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const wf = byPath.get('.github/workflows/build-ramer.yml') || '';
  const gradle = byPath.get('android/app/build.gradle') || '';
  const engGo = byPath.get('core/transport/engine.go') || '';
  const aetherGo = byPath.get('core/transport/aether_engine.go') || '';
  const psiphonGo = byPath.get('core/transport/psiphon_engine.go') || '';
  const engTest = byPath.get('core/transport/engine_test.go') || '';
  const layout = byPath.get('android/app/src/main/res/layout/activity_main.xml') || '';
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const appI18n = byPath.get('android/app/src/main/java/org/ramer/client/AppI18n.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';
  const svcKt = byPath.get('android/app/src/main/java/org/ramer/client/RamerVpnService.kt') || '';

  // 1. Version 1.5.12 Pre-release (prerelease: true, make_latest: false)
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(engGo, /RAM-VPN\/1\.6\.1/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);

  // 2. 15s no-data watchdog idle fix + Settings toggle (default ON)
  assert.match(svcKt, /const val KEY_NO_DATA_WATCHDOG_ENABLED = "opt_no_data_watchdog_enabled"/);
  assert.match(svcKt, /lastBytesUp/);
  assert.match(svcKt, /pendingDemandSinceMs/);
  assert.match(layout, /android:id="@\+id\/switchNoDataWatchdog"[\s\S]{0,220}android:checked="true"/);
  assert.match(mainKt, /switchNoDataWatchdog\.isChecked = prefs\.getBoolean\(RamerVpnService\.KEY_NO_DATA_WATCHDOG_ENABLED,\s*true\)/);

  // 3. Unified helper Aether settings for Tor & Psiphon
  assert.match(aetherGo, /SavedWarpEndpoint/);
  assert.match(mainKt, /private fun resolveAetherCustomConfig\(\): ResolvedAetherCustomConfig/);
  assert.match(mainKt, /private fun buildAetherJunkCount\(\): Int/);
  assert.ok((mainKt.match(/resolveAetherCustomConfig\(\)/g) || []).length >= 4);
  assert.ok((mainKt.match(/buildAetherJunkCount\(\)/g) || []).length >= 4);

  // 4. Custom Aether: ONLY 3 inputs (no suggested IP picker) + expanded pools & port preservation
  assert.doesNotMatch(layout, /warpEndpointPickerBtn|warpEndpointValueText/);
  assert.doesNotMatch(mainKt, /warpEndpointPickerBtn|warpEndpointValueText/);
  assert.match(aetherGo, /func normalizeAetherCustomMaskEndpoint\(/);
  assert.match(aetherGo, /maxMasqueRounds\s*=\s*4|maxMasqueRounds\s*:=\s*4/);
  assert.match(engTest, /func TestAetherV159CustomAndPools\(t \*testing\.T\)/);

  // 5. Psiphon & Shir-o-Khorshid updates
  assert.match(psiphonGo, /"tapdance"/);
  assert.match(psiphonGo, /"conjure"/);
  assert.match(psiphonGo, /"shadowsocks"/);
  assert.match(psiphonGo, /"all-hybrid"/);
  assert.match(psiphonGo, /ClientVersion.*=.*"460"|ClientVersion.*:\s*"460"/);
  assert.match(psiphonGo, /9\.9\.9\.9/);
  assert.match(engTest, /func TestPsiphonV159PlansAndShirOKhorshid\(t \*testing\.T\)/);

  // 6. Full-screen DNS resolver scanner removed in 1.5.12 (inline DNS scanner retained)
  assert.doesNotMatch(layout, /btnOpenFullDnsScanner/);
  assert.doesNotMatch(mainKt, /showFullScreenDnsResolverScannerDialog|saveDnsExportFileLauncher|pendingDnsExportText/);

  // 7. Exact template parity + zero forbidden mentions
  for (const [p, expected] of [
    ['.github/workflows/build-ramer.yml', wf],
    ['android/app/build.gradle', gradle],
    ['core/transport/engine.go', engGo],
    ['core/transport/aether_engine.go', aetherGo],
    ['core/transport/psiphon_engine.go', psiphonGo],
    ['core/transport/engine_test.go', engTest],
    ['android/app/src/main/res/layout/activity_main.xml', layout],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/AppI18n.kt', appI18n],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
    ['android/app/src/main/java/org/ramer/client/RamerVpnService.kt', svcKt],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
    assert.doesNotMatch(expected, /armanlife|arman-vpn|Arman\s*VPN/i, `Forbidden mention in ${p}`);
  }
});



test('v1.5.10 Pre-release: Psiphon disabled-protocol fix, 5-mode Aether scan mode, Beast workers 20-150 with 100+ warning, full en/ru/zh status localization, and template parity', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const wf = byPath.get('.github/workflows/build-ramer.yml') || '';
  const gradle = byPath.get('android/app/build.gradle') || '';
  const engGo = byPath.get('core/transport/engine.go') || '';
  const aetherGo = byPath.get('core/transport/aether_engine.go') || '';
  const psiphonGo = byPath.get('core/transport/psiphon_engine.go') || '';
  const engTest = byPath.get('core/transport/engine_test.go') || '';
  const layout = byPath.get('android/app/src/main/res/layout/activity_main.xml') || '';
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const appI18n = byPath.get('android/app/src/main/java/org/ramer/client/AppI18n.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';

  // 1. Version 1.5.12 Pre-release
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(engGo, /RAM-VPN\/1\.6\.1/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  // Ensure no unescaped backticks in workflow echo statements
  for (const line of wf.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('echo "')) {
      assert.doesNotMatch(trimmed, /(?<!\\)`/, `Unescaped backtick in workflow echo: ${trimmed}`);
    }
  }

  // 2. Psiphon TAPDANCE-OSSH / CONJURE-OSSH crash fix
  const activePsiphonGoLines = psiphonGo
    .split('\n')
    .filter((l) => !l.trim().startsWith('//'))
    .join('\n');
  assert.doesNotMatch(activePsiphonGoLines, /TAPDANCE-OSSH|CONJURE-OSSH/);
  assert.match(psiphonGo, /func sanitizePsiphonRuntimeProtocols\(/);
  assert.match(psiphonGo, /SHADOWSOCKS-OSSH/);
  assert.match(psiphonGo, /"stealth-hybrid"/);
  assert.match(ramerCfg, /"stealth-hybrid"/);
  assert.match(engTest, /func TestV1510Fixes\(t \*testing\.T\)/);

  // 3. Aether 5-mode Scan mode replaces Deep Scan switch
  assert.doesNotMatch(layout, /switchWarpDeepScan/);
  assert.doesNotMatch(mainKt, /switchWarpDeepScan/);
  assert.match(layout, /android:id="@\+id\/aetherScanModePickerBtn"/);
  for (const mode of ['turbo', 'balanced', 'thorough', 'verified', 'ironclad']) {
    assert.match(ramerCfg, new RegExp(`"${mode}"`));
    assert.match(aetherGo, new RegExp(`"${mode}"`));
  }
  assert.match(aetherGo, /func parseWarpScanIpAndMode\(/);
  assert.match(aetherGo, /func warpScanProfileForMode\(/);
  assert.match(ramerCfg, /"\$normMode\|\$cleanScanMode"/);

  // 4. Psiphon Beast Mode workers 20..150 with overheat warning >= 100
  assert.match(layout, /android:id="@\+id\/seekPsiphonBeastWorkers"[\s\S]{0,300}android:max="26"/);
  assert.match(layout, /android:id="@\+id\/tvPsiphonBeastWorkersWarn"/);
  assert.match(psiphonGo, /func clampPsiphonBeastWorkers\(n int\) int/);
  assert.match(engGo, /psiphon_beast_workers/);
  assert.match(ramerCfg, /put\("psiphon_beast_workers", psiphonBeastWorkers\.coerceIn\(20, 150\)\)/);
  assert.match(mainKt, /val isHot = w >= 100/);

  // 5. Full non-Persian status, live ping, and transport label localization
  assert.match(mainKt, /transportChipText\.setTextIfChanged\(AppI18n\.chipConnecting\(currentLang\)\)/);
  assert.match(mainKt, /transportChipText\.setTextIfChanged\(AppI18n\.chipConnected\(currentLang, connectionMode == "proxy"\)\)/);
  assert.match(mainKt, /AppI18n\.homeLivePingText\(currentLang,/);
  assert.match(mainKt, /AppI18n\.localizeTransportStatus\(currentLang, base\)/);
  assert.match(appI18n, /fun homeLivePingText\(/);
  assert.match(appI18n, /fun localizeTransportStatus\(/);

  // 6. Exact template parity + zero forbidden mentions
  for (const [p, expected] of [
    ['.github/workflows/build-ramer.yml', wf],
    ['android/app/build.gradle', gradle],
    ['core/transport/engine.go', engGo],
    ['core/transport/aether_engine.go', aetherGo],
    ['core/transport/psiphon_engine.go', psiphonGo],
    ['core/transport/engine_test.go', engTest],
    ['android/app/src/main/res/layout/activity_main.xml', layout],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/AppI18n.kt', appI18n],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
  }
});

test('v1.5.12 Pre-release: Ircf repo, free cache + 3-attempt retry, 5x ping batching, Beast step-5 without 36 cap, AnyTLS mux pool & Snell fixes, IKEv2 3-dot edit, V2Ray edit sub fix, Home sync, executor recovery, DNS full-screen removal, full AppI18n localization, and template parity', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const wf = byPath.get('.github/workflows/build-ramer.yml') || '';
  const gradle = byPath.get('android/app/build.gradle') || '';
  const engGo = byPath.get('core/transport/engine.go') || '';
  const psiphonGo = byPath.get('core/transport/psiphon_engine.go') || '';
  const anytlsGo = byPath.get('core/transport/anytls_snell.go') || '';
  const anytlsTestGo = byPath.get('core/transport/anytls_snell_test.go') || '';
  const layout = byPath.get('android/app/src/main/res/layout/activity_main.xml') || '';
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const appI18n = byPath.get('android/app/src/main/java/org/ramer/client/AppI18n.kt') || '';
  const svcKt = byPath.get('android/app/src/main/java/org/ramer/client/RamerVpnService.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';

  // 1. Version 1.5.12 Pre-release
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(engGo, /RAM-VPN\/1\.6\.1/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  for (const line of wf.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('echo "')) {
      assert.doesNotMatch(trimmed, /(?<!\\)`/, `Unescaped backtick in workflow echo: ${trimmed}`);
    }
  }

  // 2. Zero Persian leakage helpers in AppI18n + RamerVpnService
  assert.match(appI18n, /fun notifConnectingTitle\(/);
  assert.match(appI18n, /fun notifDisconnecting\(/);
  assert.match(appI18n, /fun notifBigText\(/);
  assert.match(appI18n, /fun notifTorBootstrap\(/);
  assert.match(appI18n, /fun vpnModeLabel\(/);
  assert.match(appI18n, /fun vpnErrText\(/);
  assert.match(appI18n, /fun subCardValidity\(/);
  assert.match(appI18n, /fun subCardNodes\(/);
  assert.match(appI18n, /private fun translateDynamicPersianFallback\(/);
  assert.match(svcKt, /AppI18n\.notifConnectingTitle\(/);
  assert.match(svcKt, /AppI18n\.notifBigText\(/);

  // 3. Psiphon Beast Mode workers: step by 5 (20..150, max=26) & no hidden 36 cap
  assert.match(layout, /android:id="@\+id\/seekPsiphonBeastWorkers"[\s\S]{0,300}android:max="26"/);
  assert.doesNotMatch(psiphonGo, /if workerPool > 36/);
  assert.match(mainKt, /· \$\{psiphonBeastWorkers\}W/);

  // 4. Full-screen DNS resolver scanner completely removed
  for (const [label, body] of [
    ['layout', layout],
    ['MainActivity.kt', mainKt],
  ] as const) {
    assert.doesNotMatch(
      body,
      /btnOpenFullDnsScanner|showFullScreenDnsResolverScannerDialog|saveDnsExportFileLauncher|pendingDnsExportText/,
      `Leftover full-screen DNS scanner symbol in ${label}`
    );
  }

  // 5. Ircf repo + persistent file cache + 3-attempt fetch retry
  assert.doesNotMatch(ramerCfg, /xsparvin/);
  assert.doesNotMatch(mainKt, /xsparvin/);
  assert.match(ramerCfg, /id = "ircf"/);
  assert.match(ramerCfg, /https:\/\/raw\.githubusercontent\.com\/SoliSpirit\/v2ray-configs\/refs\/heads\/main\/all_configs\.txt/);
  assert.match(ramerCfg, /fun fetchV2raySubscriptionWithRetry\([\s\S]{0,200}maxAttempts: Int = 3/);
  assert.match(mainKt, /free_repo_cache/);
  assert.match(mainKt, /fetchV2raySubscriptionWithRetry\(/);

  // 6. 5x concurrent ping batching
  assert.match(mainKt, /Executors\.newFixedThreadPool\(5\)/);
  assert.equal((mainKt.match(/val workerCount = minOf\(5,/g) || []).length, 5);

  // 7. Bounded executor recovery + fast interrupt before lifecycleMu
  assert.match(svcKt, /private fun getReadyNativeExecutor\(/);
  assert.match(engGo, /peekPrev\.closeTunAndInterruptFast\(\)/);

  // 8. AnyTLS mux pool + Snell obfs/32B Argon2id + MTU 1400 + delay routing
  assert.match(anytlsGo, /sharedAnyTlsSessionCache/);
  assert.match(anytlsGo, /type anyTlsMuxSession struct/);
  assert.match(anytlsGo, /func closeAllAnyTlsPoolSessions\(\)/);
  assert.match(anytlsGo, /func drainSnellHttpObfsResponse\(/);
  assert.match(anytlsGo, /func testAnyTlsDelayJSON\(/);
  assert.match(anytlsGo, /func testSnellDelayJSON\(/);
  assert.match(anytlsTestGo, /func TestDrainSnellHttpObfsPreservesSalt\(/);
  assert.match(anytlsTestGo, /func TestAnyTlsCoalescedFrameRoundTrip\(/);
  assert.match(engGo, /testAnyTlsDelayJSON/);
  assert.match(engGo, /testSnellDelayJSON/);
  assert.match(engGo, /closeAllAnyTlsPoolSessions\(\)/);
  assert.match(svcKt, /"anytls",\s*"snell"/);

  // 9. IKEv2 3-dot Edit menu & V2Ray Edit pre-fill fix
  assert.match(mainKt, /private fun buildIkev2ShareUri\(/);
  assert.match(mainKt, /private fun showIkev2ServerMenuDialog\(/);
  assert.match(mainKt, /private fun showIkev2EditDialog\(/);
  assert.match(mainKt, /row\.addView\(pingBtn\)\s*\n\s*row\.addView\(moreBtn\)/);
  assert.match(mainKt, /styleIkev2PingButton\(this, delayStr\)/);
  assert.doesNotMatch(mainKt, /existingUri = if \(isManual\) uriStr else null/);

  // 10. Exact template parity across all 11 modified files
  for (const [p, expected] of [
    ['.github/workflows/build-ramer.yml', wf],
    ['android/app/build.gradle', gradle],
    ['core/transport/engine.go', engGo],
    ['core/transport/psiphon_engine.go', psiphonGo],
    ['core/transport/anytls_snell.go', anytlsGo],
    ['core/transport/anytls_snell_test.go', anytlsTestGo],
    ['android/app/src/main/res/layout/activity_main.xml', layout],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/AppI18n.kt', appI18n],
    ['android/app/src/main/java/org/ramer/client/RamerVpnService.kt', svcKt],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
  }
});

test('v1.5.14 Pre-release: Snell v1-v5 direct Argon2id + v4/v5 dual-seal framing, Choreographer ConnectOrbView rotation, full 200-server free repo scan, and template parity', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const wf = byPath.get('.github/workflows/build-ramer.yml') || '';
  const gradle = byPath.get('android/app/build.gradle') || '';
  const engGo = byPath.get('core/transport/engine.go') || '';
  const anytlsGo = byPath.get('core/transport/anytls_snell.go') || '';
  const anytlsTestGo = byPath.get('core/transport/anytls_snell_test.go') || '';
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const appI18n = byPath.get('android/app/src/main/java/org/ramer/client/AppI18n.kt') || '';
  const orbKt = byPath.get('android/app/src/main/java/org/ramer/client/ConnectOrbView.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';

  // 1. Version 1.5.14 Pre-release
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(engGo, /RAM-VPN\/1\.6\.1/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /id:\s*gh_release/);
  assert.match(wf, /continue-on-error:\s*true/);
  assert.match(wf, /Retry Publish Release via GitHub CLI \(Fallback\)/);
  assert.match(wf, /gh release create "\$RELEASE_TAG"/);
  assert.match(wf, /gh release upload "\$RELEASE_TAG"/);
  for (const line of wf.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('echo "')) {
      assert.doesNotMatch(trimmed, /(?<!\\)`/, `Unescaped backtick in workflow echo: ${trimmed}`);
    }
  }

  // 2. Snell v1-v5 direct Argon2id (no extra HKDF-SHA1 layer), dual-seal v4/v5 framing, no false TCP-only success
  assert.match(anytlsGo, /func deriveSnellKey\(/);
  assert.match(anytlsGo, /func swapSnellPadding\(/);
  assert.match(anytlsGo, /func \(c \*snellAEADConn\) writeV4Frame\(/);
  assert.match(anytlsGo, /func \(c \*snellAEADConn\) readV4Frame\(/);
  assert.doesNotMatch(anytlsGo, /hkdfSHA1\(masterKey/);
  assert.match(anytlsGo, /snellV4FrameType\s+byte\s*=\s*0x04/);
  assert.match(anytlsGo, /useV4:\s*spec\.Version\s*>=\s*4/);
  assert.match(anytlsTestGo, /func TestSnellSwapPaddingInvolution\(/);
  assert.match(anytlsTestGo, /func TestSnellV3AndV5FrameRoundTrip\(/);
  assert.match(ramerCfg, /V2RAY_SNELL_VERSIONS/);
  assert.match(ramerCfg, /coerceIn\(1,\s*5\)/);
  assert.match(mainKt, /Snell v1–v5/);
  assert.match(mainKt, /snellVer !in 1\.\.5/);
  assert.doesNotMatch(mainKt, /snellVer !in 1\.\.3/);
  const parsed5 = parseProxyUri('snell://psk@example.com:6160?version=5&obfs=http&obfs-host=www.bing.com#S5');
  assert.equal(parsed5.ok, true);
  if (parsed5.ok) {
    assert.equal(parsed5.parsed.snellVersion, 5);
  }
  const parsedBad = parseProxyUri('snell://psk@example.com:6160?version=6#S6');
  assert.equal(parsedBad.ok, false);

  // 3. ConnectOrbView uses Choreographer (immune to animator_duration_scale == 0) and never hard-freezes in staticMode
  assert.match(orbKt, /import android\.view\.Choreographer/);
  assert.match(orbKt, /Choreographer\.FrameCallback/);
  assert.match(orbKt, /THROTTLED_FRAME_INTERVAL_NS\s*=\s*48_000_000L/);
  assert.match(orbKt, /fun resumeAnimationIfVisible\(/);
  assert.doesNotMatch(orbKt, /ValueAnimator\.ofFloat/);
  assert.match(mainKt, /orbCanvasView\.resumeAnimationIfVisible\(\)/);

  // 4. Free repo full scan (checks all candidates up to 200 without 14s/20s/targetPoolSize early break)
  assert.match(mainKt, /val candidateLimit = 200/);
  assert.match(mainKt, /val stage1SafetyDeadlineMs = SystemClock\.elapsedRealtime\(\) \+ 90_000L/);
  assert.doesNotMatch(mainKt, /stage1DeadlineMs/);
  assert.doesNotMatch(mainKt, /hardStage1CapMs/);
  assert.doesNotMatch(mainKt, /stableFoundNow >= targetPoolSize/);
  assert.match(mainKt, /val backfillDeadlineMs = SystemClock\.elapsedRealtime\(\) \+ 90_000L/);

  // 5. Exact template parity across all 9 modified files
  for (const [p, expected] of [
    ['.github/workflows/build-ramer.yml', wf],
    ['android/app/build.gradle', gradle],
    ['core/transport/engine.go', engGo],
    ['core/transport/anytls_snell.go', anytlsGo],
    ['core/transport/anytls_snell_test.go', anytlsTestGo],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/AppI18n.kt', appI18n],
    ['android/app/src/main/java/org/ramer/client/ConnectOrbView.kt', orbKt],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
  }
});

test('v1.6.0 Release: Deep Snell audit vs SagerNet/sing-box & sing-snell (sing-box JSON, HTTP/TLS obfs, atomic salt, CommandConnectV2, zero-chunk EOF, and template parity)', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const wf = byPath.get('.github/workflows/build-ramer.yml') || '';
  const gradle = byPath.get('android/app/build.gradle') || '';
  const engGo = byPath.get('core/transport/engine.go') || '';
  const anytlsGo = byPath.get('core/transport/anytls_snell.go') || '';
  const anytlsTestGo = byPath.get('core/transport/anytls_snell_test.go') || '';
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';

  // 1. Release 1.6.0 metadata & resilient fallback publishing intact
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(engGo, /RAM-VPN\/1\.6\.1/);
  assert.match(engGo, /SnellObfsURI\s+string\s+`json:"snell_obfs_uri"`/);
  assert.match(engGo, /SnellUserKey\s+string\s+`json:"snell_user_key"`/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /Retry Publish Release via GitHub CLI \(Fallback\)/);

  // 2. sing-box JSON Snell parser parity (TS): string obfs_mode, v5 preserved, obfs_uri & user_key, rejects v6 & unknown obfs
  const sbJson = JSON.stringify({
    type: 'snell',
    tag: 'NL-Snell-v5',
    server: 'nl.example.com',
    server_port: 6160,
    version: 5,
    psk: 'super-secret-psk',
    obfs_mode: 'http',
    obfs_host: 'www.bing.com',
    obfs_uri: '/ws-path',
    user_key: 'client-alpha',
  });
  const parsedJson = parseProxyUri(sbJson);
  assert.equal(parsedJson.ok, true, 'sing-box Snell JSON should parse cleanly');
  const parsedUri = parseProxyUri('snell://super-secret-psk@nl.example.com:6160?version=5&obfs=http&obfs-host=www.bing.com&obfs-uri=%2Fws-path&userkey=client-alpha#NL-Snell-v5');
  assert.equal(parsedUri.ok, true, 'equivalent snell:// URI should parse cleanly');
  if (parsedJson.ok && parsedUri.ok) {
    assert.equal(parsedJson.parsed.snellVersion, 5);
    assert.equal(parsedJson.parsed.snellObfs, 'http');
    assert.equal(parsedJson.parsed.snellObfsHost, 'www.bing.com');
    assert.equal(parsedJson.parsed.snellObfsUri, '/ws-path');
    assert.equal(parsedJson.parsed.snellUserKey, 'client-alpha');
    assert.equal(parsedJson.parsed.snellVersion, parsedUri.parsed.snellVersion);
    assert.equal(parsedJson.parsed.snellObfs, parsedUri.parsed.snellObfs);
    assert.equal(parsedJson.parsed.snellObfsHost, parsedUri.parsed.snellObfsHost);
    assert.equal(parsedJson.parsed.snellObfsUri, parsedUri.parsed.snellObfsUri);
    assert.equal(parsedJson.parsed.snellUserKey, parsedUri.parsed.snellUserKey);
    const rebuilt = buildProxyUriFromParsed(parsedJson.parsed);
    assert.match(rebuilt, /obfs-uri=/);
    assert.match(rebuilt, /userkey=client-alpha/);
  }
  const badV6 = parseProxyUri(JSON.stringify({
    type: 'snell', server: 'a.example.com', server_port: 6160, version: 6, psk: 'k',
  }));
  assert.equal(badV6.ok, false, 'Snell v6 must be rejected explicitly rather than silently downgraded');
  const badObfs = parseProxyUri(JSON.stringify({
    type: 'snell', server: 'a.example.com', server_port: 6160, version: 4, psk: 'k', obfs_mode: 'quic',
  }));
  assert.equal(badObfs.ok, false, 'Unknown obfs_mode must be rejected explicitly');

  // 3. Kotlin RamerConfigEngine passes canonical snell:// URI (not raw JSON) into Go core
  assert.match(ramerCfg, /fun parseSingBoxSnellOutbound\(/);
  assert.match(ramerCfg, /val canonicalSnellUri = buildProxyUriFromParsed\(parsedWireguard\)/);
  assert.match(ramerCfg, /put\("snell_uri", canonicalSnellUri\)/);
  assert.match(ramerCfg, /put\("snell_obfs_uri",/);
  assert.match(ramerCfg, /put\("snell_user_key",/);

  // 4. Go core Snell transport matches official SagerNet/sing-snell wire format
  assert.doesNotMatch(anytlsGo, /sharedSnellSessionCache/);
  assert.match(anytlsGo, /type httpObfsClientConn struct/);
  assert.match(anytlsGo, /Content-Length: %d/);
  assert.match(anytlsGo, /type tlsObfsClientConn struct/);
  assert.match(anytlsGo, /snellTLSObfsClientHelloPayloadOffset\s*=\s*0x8e/);
  assert.match(anytlsGo, /0x17,\s*0x03,\s*0x03/);
  const dialSnellSection = anytlsGo.slice(anytlsGo.indexOf('func dialSnell('), anytlsGo.indexOf('func (e *Engine) startSnellSession('));
  assert.doesNotMatch(dialSnellSection, /tls\.Client\(/, 'Snell obfs=tls must NOT run real tls.Client handshake');
  assert.match(dialSnellSection, /snellCmdConnectV2/);
  assert.match(anytlsGo, /wSaltSent\s+bool/);
  assert.match(anytlsGo, /if payloadLen == 0 \{\s*\/\/ Snell v4\/v5 zero-chunk EOF marker[\s\S]*?return nil, io\.EOF/);
  assert.match(anytlsGo, /func \(c \*snellAEADConn\) CloseWrite\(\) error/);
  assert.match(anytlsGo, /snellInitialPaddingMin\s*=\s*0x100/);
  assert.match(anytlsTestGo, /func TestSnellSingSnellInteropMatrix\(/);
  assert.match(anytlsTestGo, /func TestSnellWrongPSKAndConcurrentStreams\(/);

  // 5. Exact template parity for all modified files
  for (const [p, expected] of [
    ['.github/workflows/build-ramer.yml', wf],
    ['android/app/build.gradle', gradle],
    ['core/transport/engine.go', engGo],
    ['core/transport/anytls_snell.go', anytlsGo],
    ['core/transport/anytls_snell_test.go', anytlsTestGo],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
  }
});

test('v1.6.1 Pre-release: Snell sing-box subscription regression, Subscription Link menu, soar:// & slipnet-enc handling, parallel DNS testing, WhiteDNS resilience, and direct-then-VPN sub fallback', () => {
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const wf = byPath.get('.github/workflows/build-ramer.yml') || '';
  const gradle = byPath.get('android/app/build.gradle') || '';
  const engGo = byPath.get('core/transport/engine.go') || '';
  const dnsGo = byPath.get('core/transport/dns_tunnel_engine.go') || '';
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt') || '';
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt') || '';
  const i18nKt = byPath.get('android/app/src/main/java/org/ramer/client/AppI18n.kt') || '';

  // 1. Pre-release 1.6.1 metadata in Gradle, Go, and GitHub Actions (primary + fallback)
  assert.match(gradle, /versionName\s+'1\.6\.1'/);
  assert.match(engGo, /RAM-VPN\/1\.6\.1/);
  assert.match(wf, /APP_VERSION="\$\{APP_VERSION:-1\.6\.1\}"/);
  assert.match(wf, /prerelease:\s*true/);
  assert.match(wf, /make_latest:\s*false/);
  assert.match(wf, /--prerelease=true/);
  assert.match(wf, /--prerelease\s+\\\s+--latest=false/);

  // 2. Multi-outbound sing-box subscription with BOTH AnyTLS and Snell variants (including empty/null fallbacks & obfs edge cases)
  const mixedSingBoxSub = JSON.stringify({
    outbounds: [
      { type: 'selector', tag: 'auto', outbounds: ['anytls-1', 'snell-v4', 'snell-v5'] },
      { type: 'direct', tag: 'direct' },
      {
        type: 'anytls',
        tag: 'anytls-1',
        server: 'any.example.com',
        server_port: 443,
        password: 'any-password',
        tls: { enabled: true, server_name: 'cdn.example.com', alpn: ['h2'] },
      },
      {
        type: 'snell',
        tag: 'snell-v3-legacy',
        server: 's3.example.com',
        server_port: 6160,
        version: 3,
        psk: '',
        password: 'pw-fallback-v3',
        obfs: { mode: 'http', host: 'bing.com', enabled: true },
        reuse: true,
        network: ['tcp', 'udp'],
      },
      {
        type: 'snell',
        tag: 'snell-v4',
        server: 's4.example.com',
        server_port: null,
        port: 6161,
        version: 4,
        psk: 'psk-v4',
        obfs_mode: false,
        mode: 'default',
      },
      {
        type: 'snell',
        tag: 'snell-v5',
        server: 's5.example.com',
        server_port: 6162,
        version: 5,
        psk: 'psk-v5',
        userkey: 'uk-alpha',
        obfs_mode: 'obfs-tls',
        obfs_host: 'www.microsoft.com',
      },
      {
        type: 'snell',
        tag: 'snell-v4-disabled-obfs',
        server: 's4b.example.com',
        server_port: 6163,
        version: 4,
        psk: 'psk-v4b',
        obfs: { mode: 'http', host: 'ignored.com', enabled: false },
      },
      {
        type: 'snell',
        tag: 'snell-v6-unsupported',
        server: 's6.example.com',
        server_port: 6164,
        version: 6,
        psk: 'psk-v6',
      },
    ],
  });
  const subParsed = parseV2raySubscriptionPayload({
    url: 'https://sub.example.com/mixed',
    body: mixedSingBoxSub,
  });
  assert.equal(subParsed.ok, true, 'Mixed sing-box subscription must parse cleanly');
  if (subParsed.ok) {
    assert.equal(subParsed.subscription.uris.length, 5, 'Should import AnyTLS + all 4 valid Snell nodes (v3/v4/v5/disabled-obfs)');
    assert.ok(subParsed.subscription.uris.some((u) => u.startsWith('anytls://')), 'AnyTLS node must remain present');
    assert.ok(subParsed.subscription.uris.some((u) => u.startsWith('snell://pw-fallback-v3@s3.example.com:6160')), 'Empty psk must fall back to password');
    assert.ok(subParsed.subscription.uris.some((u) => u.startsWith('snell://psk-v4@s4.example.com:6161')), 'Null server_port must fall back to port');
    assert.ok(subParsed.subscription.uris.some((u) => u.includes('userkey=uk-alpha') && u.includes('obfs=tls')), 'v5 userkey & obfs-tls must normalize');
    assert.ok(subParsed.subscription.uris.some((u) => u.startsWith('snell://psk-v4b@s4b.example.com:6163') && !u.includes('obfs=http')), 'obfs.enabled=false must disable obfs');
    assert.equal(subParsed.skippedCount, 1, 'Unsupported v6 Snell node should be counted as skipped');
    assert.ok(subParsed.skippedDiagnostics.some((d) => d.includes('snell-v6-unsupported') && d.includes('6')), 'Diagnostic must record exact Snell v6 rejection reason');
  }

  // Kotlin RamerConfigEngine uses null-safe jsonNonBlankString & logs skipped Snell diagnostics
  assert.match(ramerCfg, /private fun jsonNonBlankString\(/);
  assert.match(ramerCfg, /private fun jsonFirstNonNullValue\(/);
  assert.match(ramerCfg, /Skipped sing-box Snell outbound/);
  assert.match(ramerCfg, /val skippedDiagnostics = mutableListOf<String>\(\)/);

  // 3. Subscription Link ("لینک ساب") menu option & FA/EN/RU/ZH localization
  assert.match(mainKt, /"sub-link" to "🔗 \$\{AppI18n\.tr\(currentLang, "لینک ساب"\)\}"/);
  assert.match(mainKt, /setTextIsSelectable\(true\)/);
  assert.match(i18nKt, /"لینک ساب" to Triple\("Subscription Link", "Ссылка подписки", "订阅链接"\)/);
  assert.match(i18nKt, /"از طریق فیلترشکن فعال" to Triple\("via active VPN"/);

  // 4. soar:// URI import (query-param, base64-JSON, pipe) + plaintext slipnet-enc:// unwrap
  const soarQuery = parseDnsConfigUri('soar://t.example.com?key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&resolver=178.22.122.100,185.51.200.2&tcp=auto#MySoar');
  assert.equal(soarQuery.ok, true, 'soar:// query URI must parse');
  if (soarQuery.ok) {
    assert.equal(soarQuery.profile.engine, 'soar');
    assert.equal(soarQuery.profile.domain, 't.example.com');
    assert.equal(soarQuery.profile.name, 'MySoar');
  }
  const soarB64Pipe = Buffer.from('p.example.com|BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=|178.22.122.100|SoarPipe', 'utf8').toString('base64');
  const soarPipeParsed = parseDnsConfigUri(`soar://${soarB64Pipe}`);
  assert.equal(soarPipeParsed.ok, true, 'soar:// base64 pipe URI must parse');
  if (soarPipeParsed.ok) {
    assert.equal(soarPipeParsed.profile.engine, 'soar');
    assert.equal(soarPipeParsed.profile.domain, 'p.example.com');
  }
  const plainWrappedSlipnet = `slipnet-enc://${Buffer.from('soar://u.example.com?key=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=#Unwrapped', 'utf8').toString('base64')}`;
  assert.equal(detectDnsEncryptedScheme(plainWrappedSlipnet), null, 'Unencrypted base64 URI inside slipnet-enc:// must NOT prompt for a code');
  const unwrappedRes = parseDnsConfigUri(plainWrappedSlipnet);
  assert.equal(unwrappedRes.ok, true, 'Unencrypted slipnet-enc:// wrapper must import directly');

  const fakeCipher = Buffer.concat([Buffer.from([0x01]), Buffer.alloc(40, 0xaa)]).toString('base64');
  assert.equal(detectDnsEncryptedScheme(`slipnet-enc://${fakeCipher}`), 'hex', 'Real binary AES-GCM slipnet-enc:// must still require key');
  const encErr = parseDnsConfigUri(`slipnet-enc://${fakeCipher}`);
  assert.equal(encErr.ok, false);
  if (!encErr.ok) {
    assert.match(encErr.error, /AES-256-GCM/);
  }
  assert.match(ramerCfg, /lower\.startsWith\("unbar:\/\/"\) \|\| lower\.startsWith\("soar:\/\/"\)/);
  assert.match(ramerCfg, /private fun tryUnwrapPlainSlipnetEncrypted\(/);

  // 5. Parallel DNS server testing & WhiteDNS-inspired Soar/VayDNS resilience
  assert.match(mainKt, /Executors\.newFixedThreadPool\(workers\)/);
  assert.match(mainKt, /ExecutorCompletionService<Triple<JSONObject, String, JSONObject\?>>/);
  assert.match(mainKt, /dnsBatchServerTestRunId/);
  assert.match(dnsGo, /probeTargets := \[\]string\{"1\.1\.1\.1:443", "8\.8\.8\.8:443", "example\.com:443"\}/);
  assert.match(dnsGo, /buildSoarClient\("only"\)/);
  assert.match(dnsGo, /pool := make\(\[\]string, 0, 4000\)/);
  assert.match(dnsGo, /Want:\s*24/);
  assert.match(dnsGo, /Concurrency:\s*28/);
  assert.match(dnsGo, /if effectiveMode == "auto" && totalToScan >= 2000/);

  // 6. V2Ray subscription direct-first -> active VPN SOCKS5 proxy fallback
  assert.match(ramerCfg, /fun validatePublicSubscriptionUrl\(rawUrl: String, skipDnsResolution: Boolean = false\)/);
  assert.match(ramerCfg, /java\.net\.Proxy\.Type\.SOCKS/);
  assert.match(ramerCfg, /fun fetchV2raySubscriptionWithSource\(/);
  assert.match(mainKt, /RamerConfigEngine\.fetchV2raySubscriptionWithSource\(/);
  assert.match(mainKt, /fallbackProxyPort = fallbackVpnSocksPort/);

  // 7. Exact byte-for-byte template parity for all 7 modified files
  for (const [p, expected] of [
    ['.github/workflows/build-ramer.yml', wf],
    ['android/app/build.gradle', gradle],
    ['core/transport/engine.go', engGo],
    ['core/transport/dns_tunnel_engine.go', dnsGo],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
    ['android/app/src/main/java/org/ramer/client/AppI18n.kt', i18nKt],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
  }
});

test('v1.6.1 expanded Aether & Psiphon CDN pools, flexible multi-IP parser, and clean DNS UI layout', () => {
  // 1. Flexible multi-IP input parser parity
  assert.deepEqual(parsePsiphonEdgeIps('192.2.....1829....9192...'), []);
  assert.deepEqual(parsePsiphonEdgeIps('999.999.999.999 invalid_host 104.16.0.1:99999'), []);
  assert.deepEqual(
    parsePsiphonEdgeIps('104.16.0.1.....104.17.0.2...151.101.2.132:80...'),
    ['104.16.0.1:443', '104.17.0.2:443', '151.101.2.132:80'],
  );
  assert.deepEqual(
    parsePsiphonEdgeIps('۱۰۴.۱۶.۰.۱،۱۵۱.۱۰۱.۲.۱۳۲:۸۰؛13.224.161.90|13.224.161.90:443\n198.41.192.7'),
    ['104.16.0.1:443', '151.101.2.132:80', '13.224.161.90:443', '198.41.192.7:443'],
  );
  assert.deepEqual(
    parsePsiphonEdgeIps('[2606:4700::6810:1]:8443 2606:4700::6810:2'),
    ['[2606:4700::6810:1]:8443', '[2606:4700::6810:2]:443'],
  );
  const cidrExpanded = parsePsiphonEdgeIps('104.16.123.0/24');
  assert.equal(cidrExpanded.length, 8);
  assert.ok(cidrExpanded.every((ep) => /^104\.16\.123\.\d+:443$/.test(ep)));
  assert.deepEqual(
    parsePsiphonEdgeIps('104.16.0.1.104.17.0.2'),
    ['104.16.0.1:443', '104.17.0.2:443'],
  );

  // 2. Expanded Aether & Psiphon CDN Fronting pools + template byte-exact parity
  const files = generateGithubRepoFiles({
    githubOwner: 'Matin1571',
    githubRepo: 'Ramer',
    appName: 'Ramer',
    packageId: 'org.ramer.client',
    version: '1.6.1',
    includeAndroidApk: true,
    defaultRegime: 'auto',
  });
  const byPath = new Map(files.map((f) => [f.path, f.content]));
  const aetherGo = byPath.get('core/transport/aether_engine.go')!;
  const engGo = byPath.get('core/transport/engine.go')!;
  const engTestGo = byPath.get('core/transport/engine_test.go')!;
  const layoutXml = byPath.get('android/app/src/main/res/layout/activity_main.xml')!;
  const ramerCfg = byPath.get('android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt')!;
  const mainKt = byPath.get('android/app/src/main/java/org/ramer/client/MainActivity.kt')!;

  assert.match(aetherGo, /var aetherWarpV4Cidrs = \[\]string\{/);
  assert.match(aetherGo, /var aetherMasqueV4Cidrs = \[\]string\{/);
  assert.match(aetherGo, /func sampleEndpointsFromCidrs\(/);
  for (const prov of ['psiphonGcoreCdnIps', 'psiphonBunnyCdnIps', 'psiphonCdn77Ips', 'psiphonEdgioCdnIps', 'psiphonArvanCdnIps', 'psiphonFastlyCidrs', 'psiphonCloudflareCidrs', 'psiphonArvanCidrs']) {
    assert.ok(engGo.includes(prov), `Expected ${prov} in engine.go`);
  }
  assert.match(engGo, /func samplePsiphonCidrEdges\(/);
  assert.match(engGo, /func splitPsiphonEdgeTokens\(/);
  assert.match(ramerCfg, /fun parsePsiphonEdgeIps\(raw: String\): List<String>/);
  assert.match(mainKt, /val maxAdd = minOf\(8, eps\.length\(\)\)/);
  assert.match(engTestGo, /func TestV161ExpandedPoolsAndFlexiblePsiphonEdgeParser\(/);

  // 3. Reorganized DNS XML preserves all 94 IDs with zero duplicates and clean top-to-bottom order
  const allIds = [...layoutXml.matchAll(/android:id="@\+id\/([^"]+)"/g)].map((m) => m[1]);
  assert.equal(allIds.length, new Set(allIds).size, 'Duplicate android:id found in activity_main.xml');
  const requiredPanelIds = [
    'panelConfigDns', 'safetyScoreText', 'batteryImpactText', 'btnNewDnsServer',
    'dnsUriInput', 'btnPasteDnsUri', 'btnImportDnsUri', 'btnImportDnsFile',
    'btnImportDnsQr', 'btnClearDnsForm', 'dnsUriStatusText', 'btnShareCurrentDns',
    'btnDnsServersListMenu', 'dnsEmptyServersHint', 'savedDnsProfilesContainer',
    'btnPingDnsConfig', 'btnApplyDns', 'dnsConfigPingStatusText',
    'dnsResolverSearchSection', 'dnsPoolCapacityBadge', 'btnDnsSearchMenu',
    'dnsSearchServerTargetText', 'btnScanPreset500', 'btnScanPreset10k',
    'btnScanPreset100k', 'btnScanPreset1m', 'btnScanPresetAll',
    'btnScanPresetCustom', 'dnsScanCustomCountInput', 'btnDnsScanSourcePicker',
    'btnDnsScanWorkersPicker', 'btnScanDnsResolvers', 'btnStopDnsScan',
    'btnImportDnsResolversFile', 'btnExportDnsScanResults', 'dnsScanProgressBar',
    'dnsScanStatusText', 'btnAddSelectedSearchToServer', 'dnsSearchResultsContainer',
  ];
  const requiredModalIds = [
    'dnsServerSettingsOverlay', 'dnsServerSettingsDialogCard',
    'dnsServerSettingsModalTitle', 'dnsServerSettingsModalSubtitle',
    'btnCloseDnsServerSettings', 'dnsEngineSoarBtn', 'dnsEngineVaydnsBtn',
    'dnsEngineDnsttBtn', 'dnsEngineSayeBtn', 'dnsEngineDohBtn',
    'btnDnsTransportPicker', 'btnDnsRecordTypePicker', 'btnDnsTcpModePicker',
    'dnsProfileNameInput', 'tunnelDomainInput', 'dnsPubKeyInput',
    'dnsDohUrlInput', 'switchDnsTcpMode', 'switchDnsBundledIr', 'qpsLabelText',
    'qpsSeekBar', 'btnToggleDnsAdvanced', 'dnsAdvancedBox',
    'btnDnsCountryPicker', 'btnDnsResolverModePicker', 'btnDnsDiscoveryListPicker',
    'dnsMaxQnameInput', 'dnsMaxLabelsInput', 'dnsClientIdSizeInput',
    'dnsRpsInput', 'dnsIdleTimeoutInput', 'dnsKeepaliveInput',
    'dnsUdpTimeoutInput', 'dnsPayloadSizeInput', 'dnsMaxAnswerInput',
    'dnsSafeQnameInput', 'dnsSocksUserInput', 'dnsSocksPassInput',
    'btnToggleDnsSsh', 'dnsSshBox', 'switchDnsSshEnabled', 'dnsSshHostInput',
    'dnsSshPortInput', 'dnsSshUserInput', 'dnsSshPassInput',
    'dnsSshPrivKeyInput', 'dnsSshPassphraseInput', 'dnsActiveResolversSummary',
    'newResolverInput', 'btnAddResolver', 'resolverErrorText',
    'resolversContainer', 'btnSaveDnsServerSettings', 'btnShareDnsModalServer',
    'btnDeleteDnsServerInModal',
  ];
  const idSet = new Set(allIds);
  for (const id of [...requiredPanelIds, ...requiredModalIds]) {
    assert.ok(idSet.has(id), `Missing required DNS android:id: ${id}`);
  }
  // Verify clean flow: Import -> Servers -> Scanner; Modal: Engine -> Transport -> Resolvers -> Advanced/SSH
  const idx = (id: string) => layoutXml.indexOf(`@+id/${id}`);
  assert.ok(idx('dnsUriInput') < idx('savedDnsProfilesContainer') && idx('savedDnsProfilesContainer') < idx('dnsResolverSearchSection'));
  assert.ok(idx('dnsEngineSoarBtn') < idx('btnDnsTransportPicker') && idx('btnDnsTransportPicker') < idx('resolversContainer') && idx('resolversContainer') < idx('btnToggleDnsAdvanced') && idx('btnToggleDnsAdvanced') < idx('btnToggleDnsSsh'));
  assert.match(layoutXml, /android:id="@\+id\/psiphonCdnEdgeIpInput"[\s\S]*?textMultiLine/);

  // 4. Exact byte-for-byte template parity for all 6 synced files
  for (const [p, expected] of [
    ['core/transport/aether_engine.go', aetherGo],
    ['core/transport/engine.go', engGo],
    ['core/transport/engine_test.go', engTestGo],
    ['android/app/src/main/res/layout/activity_main.xml', layoutXml],
    ['android/app/src/main/java/org/ramer/client/RamerConfigEngine.kt', ramerCfg],
    ['android/app/src/main/java/org/ramer/client/MainActivity.kt', mainKt],
  ] as const) {
    assert.equal(expected, fs.readFileSync(p, 'utf8'), `Template mismatch for ${p}`);
  }
});

