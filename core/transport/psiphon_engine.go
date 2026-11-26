package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
)

const (
	psiphonRemoteServerListPubKey = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
	psiphonRemoteServerListURL    = "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed"
)

var (
	psiphonCoreControllerMu sync.Mutex
)

// psiphonTunnelPoolSize configures tunnel multiplexing; Auto uses 2 clean direct tunnels to avoid cellular congestion, while Turbo-Steady uses 4.
func psiphonTunnelPoolSize(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "turbo-steady":
		return 4
	case "auto", "cdn-fronting", "direct":
		return 2
	case "conduit":
		return 1
	default:
		return 2
	}
}

// buildPsiphonProtocolPlan maps user tunnel mode & sub-strategy to exact psiphon-tunnel-core protocol constraints.
func buildPsiphonProtocolPlan(mode, directProto string) (limit []string, initial []string, initialCount int) {
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	switch m {
	case "cdn-fronting":
		// FRONTED-MEEK-HTTP-OSSH first so our SOCKS5 bridge upgrades :80 fronting requests
		// either into TLS 1.3 (pypi.org / digikala.com SNI) or pure HTTP No-SNI header-split.
		return []string{
			"FRONTED-MEEK-HTTP-OSSH",
			"FRONTED-MEEK-OSSH",
			"FRONTED-MEEK-QUIC-OSSH",
		}, nil, 0
	case "turbo-steady":
		switch dp {
		case "multi-cdn":
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
			}, nil, 0
		case "quic-tls":
			return []string{
				"TLS-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
				"QUIC-OSSH",
				"OSSH",
				"FRONTED-MEEK-OSSH",
			}, nil, 0
		case "meek-stealth":
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}, nil, 0
		default:
			// Turbo Steady Auto: prioritize fast direct TLS-OSSH/OSSH/Unfronted ahead of CDN fronting
			// across 16 candidates feeding 4 parallel multiplexed tunnels (TunnelPoolSize=4).
			return nil, []string{
				"TLS-OSSH",
				"OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
			}, 16
		}
	case "direct":
		switch dp {
		case "tls-ossh":
			return []string{"TLS-OSSH"}, nil, 0
		case "ossh":
			return []string{"OSSH"}, nil, 0
		case "meek":
			return []string{
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}, nil, 0
		case "quic-obfs":
			return []string{"QUIC-OSSH"}, nil, 0
		default:
			return []string{
				"TLS-OSSH",
				"OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"QUIC-OSSH",
				"UNFRONTED-MEEK-OSSH",
			}, nil, 0
		}
	case "conduit":
		return []string{
			"INPROXY-WEBRTC-OSSH",
			"INPROXY-WEBRTC-QUIC-OSSH",
			"INPROXY-WEBRTC-FRONTED-MEEK-OSSH",
			"FRONTED-MEEK-HTTP-OSSH",
			"FRONTED-MEEK-OSSH",
		}, nil, 0
	default:
		// Auto mode: speed-first direct race (OSSH / TLS-OSSH / Unfronted Meek) with zero throttled CDN fronting
		// in initial candidates; native UDP QUIC & CDN-Fronting run as dedicated fallback rounds.
		return nil, []string{
			"OSSH",
			"TLS-OSSH",
			"UNFRONTED-MEEK-HTTPS-OSSH",
			"UNFRONTED-MEEK-OSSH",
		}, 16
	}
}

// buildPsiphonProtocolPlanWithHint prioritizes a verified last-working Psiphon tunnel protocol
// while honoring strict user mode/sub-protocol boundaries.
func buildPsiphonProtocolPlanWithHint(mode, directProto, hintProto string) (limit []string, initial []string, initialCount int) {
	return buildPsiphonProtocolPlanWithStrictHint(mode, directProto, hintProto, false)
}

// buildPsiphonProtocolPlanWithStrictHint prioritizes (or strictly locks when strictHint=true)
// the last verified working tunnel protocol while respecting mode/sub-protocol boundaries.
func buildPsiphonProtocolPlanWithStrictHint(mode, directProto, hintProto string, strictHint bool) (limit []string, initial []string, initialCount int) {
	limit, initial, initialCount = buildPsiphonProtocolPlan(mode, directProto)
	h := strings.ToUpper(strings.TrimSpace(hintProto))
	if h == "" {
		return limit, initial, initialCount
	}
	// If strict protocol limit exists (e.g. direct tls-ossh, cdn-fronting), only use hint if allowed inside limit
	if len(limit) > 0 {
		for idx, p := range limit {
			if strings.EqualFold(p, h) {
				if strictHint {
					return []string{p}, nil, 0
				}
				if idx == 0 {
					return limit, initial, initialCount
				}
				promoted := make([]string, 0, len(limit))
				promoted = append(promoted, p)
				promoted = append(promoted, limit[:idx]...)
				promoted = append(promoted, limit[idx+1:]...)
				return promoted, initial, initialCount
			}
		}
		return limit, initial, initialCount
	}
	// Open candidate modes ("auto", "turbo-steady"): lock strictly in Phase 0 when strictHint=true,
	// otherwise promote hint first across initial candidates.
	if strictHint {
		return []string{h}, nil, 0
	}
	reordered := make([]string, 0, len(initial)+1)
	reordered = append(reordered, h)
	for _, p := range initial {
		if !strings.EqualFold(p, h) {
			reordered = append(reordered, p)
		}
	}
	if initialCount < 16 {
		initialCount = 16
	}
	return nil, reordered, initialCount
}

func isCdnFrontingDomain(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	return strings.Contains(h, "fastly.net") ||
		strings.Contains(h, "fastlylb.net") ||
		strings.Contains(h, "akamaihd.net") ||
		strings.Contains(h, "akamai.net") ||
		strings.Contains(h, "edgesuite.net") ||
		strings.Contains(h, "cloudfront.net")
}

// resolveFrontingDialStrategy determines how psiphonSocksBridge should transform CDN fronting dials
// (port 80 FRONTED-MEEK-HTTP-OSSH -> TLS pypi.org/digikala.com on :443 OR HTTP No-SNI split on :80).
func resolveFrontingDialStrategy(
	host string,
	port int,
	mode string,
	cdnProvider string,
	customSni string,
	seq uint64,
) (allowed bool, detectedProv string, upgradeToTLS bool, targetPort int, sni string, routeLabel string) {
	detectedProv = classifyPsiphonCdnProvider(host, cdnProvider)
	if !isCdnFrontingDomain(host) || port != 80 {
		return true, detectedProv, false, port, "", ""
	}

	m := strings.ToLower(strings.TrimSpace(mode))
	pref := strings.ToLower(strings.TrimSpace(cdnProvider))
	userSni := strings.TrimSpace(customSni)

	// Normalize default placeholder SNIs so auto mode chooses best per-CDN decoy SNI
	isGenericDefaultSni := userSni == "" ||
		userSni == "d1.cloudfront.net" ||
		userSni == "global.fastly.net" ||
		userSni == "cloudflare-dns.com"

	if m == "cdn-fronting" {
		switch pref {
		case "fastly-pypi", "fastly":
			if detectedProv != "fastly" {
				return false, detectedProv, false, port, "", ""
			}
			effSni := userSni
			if isGenericDefaultSni {
				effSni = "pypi.org"
			}
			return true, "fastly", true, 443, effSni, fmt.Sprintf("Fastly + %s (TLS)", effSni)
		case "fastly-http":
			if detectedProv != "fastly" {
				return false, detectedProv, false, port, "", ""
			}
			return true, "fastly", false, 80, "", "Fastly HTTP (No SNI)"
		case "akamai":
			if detectedProv != "akamai" {
				return false, detectedProv, false, port, "", ""
			}
			effSni := userSni
			if isGenericDefaultSni || effSni == "pypi.org" {
				effSni = "digikala.com"
			}
			return true, "akamai", true, 443, effSni, fmt.Sprintf("Akamai + %s (TLS)", effSni)
		case "cloudfront":
			if detectedProv != "cloudfront" {
				return false, detectedProv, false, port, "", ""
			}
			effSni := userSni
			if effSni == "" || effSni == "pypi.org" {
				effSni = "d1.cloudfront.net"
			}
			return true, "cloudfront", true, 443, effSni, fmt.Sprintf("CloudFront + %s (TLS)", effSni)
		}
	}

	// "auto" Beast Mode, "turbo-steady", & "cdn-fronting" with pref=="auto"/"cloudflare":
	// Race BOTH Shir-o-Khorshid Fastly strategies (pypi.org TLS on 443 + HTTP No-SNI on 80) + Akamai native SNI!
	switch detectedProv {
	case "fastly":
		if seq%3 == 2 {
			return true, "fastly", false, 80, "", "Fastly HTTP (No SNI)"
		}
		effSni := userSni
		if isGenericDefaultSni {
			effSni = "pypi.org"
		}
		return true, "fastly", true, 443, effSni, fmt.Sprintf("Fastly + %s (TLS)", effSni)
	case "akamai":
		effSni := "digikala.com"
		if !isGenericDefaultSni && userSni != "pypi.org" {
			effSni = userSni
		} else if seq%3 == 2 {
			effSni = "aparat.com"
		}
		return true, "akamai", true, 443, effSni, fmt.Sprintf("Akamai + %s (TLS)", effSni)
	case "cloudfront":
		effSni := userSni
		if effSni == "" || effSni == "pypi.org" {
			effSni = "d1.cloudfront.net"
		}
		return true, "cloudfront", true, 443, effSni, fmt.Sprintf("CloudFront + %s (TLS)", effSni)
	default:
		effSni := userSni
		if effSni == "" {
			effSni = "pypi.org"
		}
		return true, detectedProv, true, 443, effSni, fmt.Sprintf("CDN + %s (TLS)", effSni)
	}
}

func resolvePsiphonRegionPasses(preferredRegion string) []string {
	norm := strings.ToUpper(strings.TrimSpace(preferredRegion))
	if norm == "" || norm == "AUTO" {
		// Test ALL major global PoPs including US and Auto ("") so Auto connects to whichever country is fastest & strongest.
		return []string{"", "DE", "NL", "GB", "US", "FR", "FI", "CH", "SE", "CA", "JP", "SG"}
	}
	return []string{norm}
}

func psiphonUpstreamProxyURL(mode, directProto string, bridgeAddrPort netip.AddrPort) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	// QUIC-OSSH uses UDP; passing a TCP-only SOCKS5 UpstreamProxyURL breaks direct QUIC tunnels.
	if dp == "quic-obfs" || m == "auto-quic" {
		return ""
	}
	if !bridgeAddrPort.IsValid() {
		return ""
	}
	return fmt.Sprintf("socks5://%s", bridgeAddrPort.String())
}

type psiphonNoticeEvent struct {
	Type string         `json:"noticeType"`
	Data map[string]any `json:"data"`
}

// runDirectPsiphonController executes psiphon-tunnel-core directly with:
// - 72 embedded live signed servers (all Fastly/Akamai FRONTED-MEEK + diverse OSSH/QUIC)
// - 50 concurrent connection workers in Beast Mode (or 16 standard) + TunnelPoolSize multiplexing (4 in Turbo-Steady)
// - Alternate uncensored DoH/DNS resolvers
// - Proper Controller.Run(ctx) lifetime (never killing itself on connect) and guaranteed CloseDataStore().
func runDirectPsiphonController(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	timeoutSec int,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithHint(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		"",
		timeoutSec,
		true,
		onNotice,
	)
}

func runDirectPsiphonControllerWithHint(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	hintProto string,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithOptions(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		hintProto,
		false,
		timeoutSec,
		beastMode,
		onNotice,
	)
}

func runDirectPsiphonControllerWithOptions(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	hintProto string,
	strictHint bool,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	psiphonCoreControllerMu.Lock()
	defer psiphonCoreControllerMu.Unlock()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	limitProtos, initProtos, initCount := buildPsiphonProtocolPlanWithStrictHint(mode, directProto, hintProto, strictHint)
	estTimeout := timeoutSec
	if estTimeout < 6 {
		estTimeout = 6
	}
	if estTimeout > 360 {
		estTimeout = 360
	}
	fragProb := 1.0
	egressRegion := strings.ToUpper(strings.TrimSpace(country))
	if egressRegion == "AUTO" {
		egressRegion = ""
	}
	upstreamProxy := psiphonUpstreamProxyURL(mode, directProto, bridgeAddrPort)
	workerPool := 16
	if strictHint {
		// Deterministic fast retry of the last verified connection without racing unrelated servers
		workerPool = 12
	} else if beastMode {
		workerPool = 50
	}
	tunnelPool := psiphonTunnelPoolSize(mode)

	cfg := psiphon.Config{
		EgressRegion:                       egressRegion,
		ListenInterface:                    "",
		LocalSocksProxyPort:                int(localSocksAddr.Port()),
		DisableLocalHTTPProxy:              true,
		UpstreamProxyURL:                   upstreamProxy,
		PropagationChannelId:               "FFFFFFFFFFFFFFFF",
		SponsorId:                          "FFFFFFFFFFFFFFFF",
		ClientPlatform:                     "Android_14_org.ramer.client",
		ClientVersion:                      "453",
		ConnectionWorkerPoolSize:           workerPool,
		TunnelPoolSize:                     tunnelPool,
		LimitTunnelProtocols:               limitProtos,
		InitialLimitTunnelProtocols:        initProtos,
		InitialLimitTunnelProtocolsCandidateCount: initCount,
		EstablishTunnelTimeoutSeconds:      &estTimeout,
		TLSFragmentClientHelloProbability:  &fragProb,
		AllowDefaultDNSResolverWithBindToDevice: true,
		DNSResolverAlternateServers:        []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"},
		RemoteServerListDownloadFilename:   "remote_server_list",
		RemoteServerListSignaturePublicKey: psiphonRemoteServerListPubKey,
		RemoteServerListUrl:                psiphonRemoteServerListURL,
		UpgradeDownloadClientVersionHeader: "X-Psiphon-Client-Version",
		DisableTunnels:                     false,
		EmitBytesTransferred:               true,
		DataRootDirectory:                  dataDir,
		MigrateDataStoreDirectory:          dataDir,
		MigrateObfuscatedServerListDownloadDirectory: dataDir,
		MigrateRemoteServerListDownloadFilename:      filepath.Join(dataDir, "server_list_compressed"),
	}

	if err := cfg.Commit(true); err != nil {
		return fmt.Errorf("psiphon config commit failed: %w", err)
	}

	psiphon.SetNoticeWriter(psiphon.NewNoticeReceiver(func(notice []byte) {
		defer func() { _ = recover() }()
		var ev psiphonNoticeEvent
		if err := json.Unmarshal(notice, &ev); err != nil {
			return
		}
		if onNotice != nil {
			onNotice(ev.Type, ev.Data)
		}
	}))
	defer psiphon.SetNoticeWriter(io.Discard)

	if err := psiphon.OpenDataStore(&cfg); err != nil {
		return fmt.Errorf("psiphon OpenDataStore failed: %w", err)
	}
	defer psiphon.CloseDataStore()

	if embedded := getEmbeddedPsiphonServerList(); embedded != "" {
		_ = psiphon.ImportEmbeddedServerEntries(ctx, &cfg, "", embedded)
	}

	controller, err := psiphon.NewController(&cfg)
	if err != nil {
		return fmt.Errorf("psiphon NewController failed: %w", err)
	}

	// Blocks until ctx is canceled or controller exits
	controller.Run(ctx)
	return ctx.Err()
}
