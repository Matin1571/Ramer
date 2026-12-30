package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
)

const (
	psiphonRemoteServerListPubKey = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
	psiphonRemoteServerListURL    = "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed"
)

type psiphonNoticeCallbackHolder struct {
	fn func(evType string, data map[string]any)
}

var (
	psiphonCtrlSem        = make(chan struct{}, 1)
	psiphonNoticeInitOnce sync.Once
	psiphonActiveNoticeFn atomic.Pointer[psiphonNoticeCallbackHolder]
	psiphonSessionSeq     atomic.Uint64
)

// prepareFreshPsiphonDataDir clears Psiphon's persistent datastore, server list caches, and last-good hint
// inside dataDir while psiphonCtrlSem is exclusively held so zero BoltDB mmap is open.
func prepareFreshPsiphonDataDir(dataDir string) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o700)
	cacheEntries := []string{
		"ramer_psiphon_last_good.json",
		"ramer_psiphon_last_good.json.tmp",
		"psiphon.boltdb",
		"psiphon.boltdb.lock",
		"psiphon.boltdb.tmp",
		"remote_server_list",
		"remote_server_list.etag",
		"remote_server_list.part",
		"server_list_compressed",
		"server_list_compressed.part",
		"datastore",
	}
	for _, name := range cacheEntries {
		_ = os.RemoveAll(filepath.Join(dir, name))
	}
}

// prepareFreshPsiphonSessionDir creates a brand-new isolated per-attempt directory under baseDir
// and prunes old root caches/previous session directories safely while psiphonCtrlSem is held,
// preventing BoltDB mmap reuse across sequential sessions in the same Android process.
func prepareFreshPsiphonSessionDir(baseDir string, canPruneOld bool) string {
	dir := strings.TrimSpace(baseDir)
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "ramvpn-psiphon")
	}
	prepareFreshPsiphonDataDir(dir)
	if canPruneOld {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, ent := range entries {
				if ent.IsDir() && strings.HasPrefix(ent.Name(), "sess-") {
					_ = os.RemoveAll(filepath.Join(dir, ent.Name()))
				}
			}
		}
	}
	sessDir := filepath.Join(dir, fmt.Sprintf("sess-%d-%d", psiphonSessionSeq.Add(1), time.Now().UnixNano()))
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		return dir
	}
	return sessDir
}

func initPsiphonGlobalNoticeRouterOnce() {
	psiphonNoticeInitOnce.Do(func() {
		psiphon.SetNoticeWriter(psiphon.NewNoticeReceiver(func(notice []byte) {
			defer func() { _ = recover() }()
			holder := psiphonActiveNoticeFn.Load()
			if holder == nil || holder.fn == nil {
				return
			}
			var ev psiphonNoticeEvent
			if err := json.Unmarshal(notice, &ev); err != nil {
				return
			}
			holder.fn(ev.Type, ev.Data)
		}))
	})
}

// psiphonTunnelPoolSize configures tunnel multiplexing; Auto uses 2 clean direct tunnels to avoid cellular congestion, while Turbo-Steady uses 5.
func psiphonTunnelPoolSize(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "turbo-steady":
		return 5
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
	return buildPsiphonProtocolPlanWithCdn(mode, directProto, "")
}

// buildPsiphonProtocolPlanWithCdn maps user tunnel mode, sub-strategy, and explicit CDN protocol
// selection to psiphon-tunnel-core protocol constraints.
func buildPsiphonProtocolPlanWithCdn(mode, directProto, cdnProto string) (limit []string, initial []string, initialCount int) {
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cp := strings.ToUpper(strings.TrimSpace(cdnProto))
	switch m {
	case "cdn-fronting":
		switch cp {
		case "FRONTED-MEEK-OSSH":
			return []string{"FRONTED-MEEK-OSSH"}, nil, 0
		case "FRONTED-MEEK-HTTP-OSSH":
			return []string{"FRONTED-MEEK-HTTP-OSSH"}, nil, 0
		case "FRONTED-MEEK-QUIC-OSSH":
			return []string{"FRONTED-MEEK-QUIC-OSSH"}, nil, 0
		case "FRONTED-MEEK-CDN-OSSH":
			// Upstream psiphon-tunnel-core Commit(true) rejects non-standard protocol names;
			// map FRONTED-MEEK-CDN-OSSH cleanly onto the standard TLS/HTTP fronted meek protocols.
			return []string{"FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH"}, nil, 0
		default:
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
			}, nil, 0
		}
	case "turbo-steady":
		switch dp {
		case "multi-cdn":
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
			}, nil, 0
		case "quic-tls":
			return []string{
				"TLS-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
				"QUIC-OSSH",
				"OSSH",
				"FRONTED-MEEK-OSSH",
				"SHADOWSOCKS-OSSH",
			}, nil, 0
		case "meek-stealth":
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}, nil, 0
		case "stealth-hybrid", "tapdance-conjure":
			return []string{
				"SHADOWSOCKS-OSSH",
				"TLS-OSSH",
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}, nil, 0
		case "all-hybrid":
			return nil, []string{
				"TLS-OSSH",
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"SHADOWSOCKS-OSSH",
				"QUIC-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
				"OSSH",
			}, 20
		default:
			return nil, []string{
				"TLS-OSSH",
				"OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"SHADOWSOCKS-OSSH",
				"QUIC-OSSH",
			}, 18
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
		case "session-ticket":
			return []string{"UNFRONTED-MEEK-SESSION-TICKET-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH"}, nil, 0
		case "quic-obfs":
			return []string{"QUIC-OSSH"}, nil, 0
		case "shadowsocks", "tapdance", "conjure":
			return []string{"SHADOWSOCKS-OSSH", "TLS-OSSH"}, nil, 0
		default:
			return []string{
				"TLS-OSSH",
				"OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
				"QUIC-OSSH",
				"SHADOWSOCKS-OSSH",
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
		// Native Psiphon Auto mode: unconstrained candidate race with prioritized fast/stealth initial wave
		// using only enabled psiphon-tunnel-core protocols (excludes disabled TAPDANCE-OSSH / CONJURE-OSSH).
		return nil, []string{
			"TLS-OSSH",
			"FRONTED-MEEK-HTTP-OSSH",
			"FRONTED-MEEK-OSSH",
			"UNFRONTED-MEEK-HTTPS-OSSH",
			"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			"QUIC-OSSH",
			"OSSH",
			"SHADOWSOCKS-OSSH",
		}, 16
	}
}

// buildPsiphonProtocolPlanWithHint prioritizes a verified last-working Psiphon tunnel protocol
// while honoring strict user mode/sub-protocol boundaries.
func buildPsiphonProtocolPlanWithHint(mode, directProto, hintProto string) (limit []string, initial []string, initialCount int) {
	return buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, "", hintProto, false)
}

// buildPsiphonProtocolPlanWithStrictHint prioritizes (or strictly locks when strictHint=true)
// the last verified working tunnel protocol while respecting mode/sub-protocol boundaries.
func buildPsiphonProtocolPlanWithStrictHint(mode, directProto, hintProto string, strictHint bool) (limit []string, initial []string, initialCount int) {
	return buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, "", hintProto, strictHint)
}

// isValidPsiphonTunnelProtocol validates that a candidate protocol hint is enabled in psiphon-tunnel-core.
// TAPDANCE-OSSH and CONJURE-OSSH are intentionally excluded because upstream psiphon-tunnel-core marks them
// disabled in TunnelProtocols.Validate() and rejects them on Config.Commit(true).
func isValidPsiphonTunnelProtocol(proto string) bool {
	switch strings.ToUpper(strings.TrimSpace(proto)) {
	case "SSH",
		"OSSH",
		"TLS-OSSH",
		"UNFRONTED-MEEK-OSSH",
		"UNFRONTED-MEEK-HTTPS-OSSH",
		"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
		"FRONTED-MEEK-OSSH",
		"FRONTED-MEEK-HTTP-OSSH",
		"FRONTED-MEEK-QUIC-OSSH",
		"QUIC-OSSH",
		"INPROXY-WEBRTC-OSSH",
		"INPROXY-WEBRTC-QUIC-OSSH",
		"INPROXY-WEBRTC-FRONTED-MEEK-OSSH",
		"INPROXY-WEBRTC-UNFRONTED-MEEK-OSSH",
		"SHADOWSOCKS-OSSH":
		return true
	default:
		return false
	}
}

// sanitizePsiphonRuntimeProtocols strips any disabled or unsupported protocol tokens before Config.Commit(true).
func sanitizePsiphonRuntimeProtocols(protos []string) []string {
	if len(protos) == 0 {
		return nil
	}
	out := make([]string, 0, len(protos))
	seen := make(map[string]bool, len(protos))
	for _, raw := range protos {
		p := strings.ToUpper(strings.TrimSpace(raw))
		if p == "" || seen[p] || !isValidPsiphonTunnelProtocol(p) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// clampPsiphonBeastWorkers clamps user-selected Beast Mode worker pool size to [20, 150], defaulting to 50.
func clampPsiphonBeastWorkers(n int) int {
	if n <= 0 {
		return 50
	}
	if n < 20 {
		return 20
	}
	if n > 150 {
		return 150
	}
	return n
}

// buildPsiphonProtocolPlanWithCdnStrictHint honors mode, directProto, cdnProto, and verified hint protocol.
func buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, cdnProto, hintProto string, strictHint bool) (limit []string, initial []string, initialCount int) {
	limit, initial, initialCount = buildPsiphonProtocolPlanWithCdn(mode, directProto, cdnProto)
	h := strings.ToUpper(strings.TrimSpace(hintProto))
	if h == "" || !isValidPsiphonTunnelProtocol(h) {
		return limit, initial, initialCount
	}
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
	if strictHint {
		return []string{h}, nil, 0
	}
	// If native unconstrained Auto has empty initial list, keep native unconstrained race unless strictHint
	if len(initial) == 0 {
		return nil, []string{h}, 6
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

func isPsiphonUdpOnlyProto(proto string) bool {
	p := strings.ToUpper(strings.TrimSpace(proto))
	return p == "QUIC-OSSH" ||
		p == "FRONTED-MEEK-QUIC-OSSH" ||
		p == "INPROXY-WEBRTC-QUIC-OSSH" ||
		p == "INPROXY-WEBRTC-OSSH"
}

func filterOutUdpPsiphonProtos(protos []string) []string {
	if len(protos) == 0 {
		return nil
	}
	out := make([]string, 0, len(protos))
	for _, p := range protos {
		if !isPsiphonUdpOnlyProto(p) {
			out = append(out, p)
		}
	}
	return out
}

// buildPsiphonProtocolPlanForChain adapts Psiphon protocol constraints when tunneling through Aether SOCKS5
// so UDP-only modes cleanly fall back to TCP-over-SOCKS5 transports instead of bypassing the Aether upstream.
func buildPsiphonProtocolPlanForChain(mode, directProto, cdnProto, hintProto string, strictHint, viaAether bool) (limit []string, initial []string, initialCount int) {
	if !viaAether {
		return buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, cdnProto, hintProto, strictHint)
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cp := strings.ToUpper(strings.TrimSpace(cdnProto))
	effDirect := dp
	if m == "direct" && dp == "quic-obfs" {
		effDirect = "auto"
	}
	effCdn := cp
	if m == "cdn-fronting" && cp == "FRONTED-MEEK-QUIC-OSSH" {
		effCdn = ""
	}
	effHint := hintProto
	if isPsiphonUdpOnlyProto(effHint) {
		effHint = ""
	}
	limit, initial, initialCount = buildPsiphonProtocolPlanWithCdnStrictHint(m, effDirect, effCdn, effHint, strictHint)
	limit = filterOutUdpPsiphonProtos(limit)
	initial = filterOutUdpPsiphonProtos(initial)
	if len(limit) == 0 {
		switch m {
		case "cdn-fronting":
			limit = []string{"FRONTED-MEEK-HTTP-OSSH", "FRONTED-MEEK-OSSH"}
			initial = nil
		case "conduit":
			limit = []string{"INPROXY-WEBRTC-FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH", "FRONTED-MEEK-OSSH", "TLS-OSSH"}
			initial = nil
		case "direct":
			limit = []string{"TLS-OSSH", "OSSH", "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-OSSH", "UNFRONTED-MEEK-SESSION-TICKET-OSSH"}
			initial = nil
		default:
			limit = []string{
				"TLS-OSSH",
				"OSSH",
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}
			if len(initial) == 0 {
				initial = []string{"TLS-OSSH", "OSSH", "FRONTED-MEEK-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH"}
				initialCount = 8
			}
		}
		h := strings.ToUpper(strings.TrimSpace(effHint))
		if h != "" {
			for idx, p := range limit {
				if strings.EqualFold(p, h) {
					if strictHint {
						return []string{p}, nil, 0
					}
					if idx > 0 {
						promoted := make([]string, 0, len(limit))
						promoted = append(promoted, p)
						promoted = append(promoted, limit[:idx]...)
						promoted = append(promoted, limit[idx+1:]...)
						limit = promoted
					}
					break
				}
			}
		}
	}
	if len(initial) == 0 {
		initialCount = 0
	}
	return limit, initial, initialCount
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
		// Native official-app Auto behavior: single concurrent pass with empty EgressRegion
		// so psiphon-tunnel-core automatically connects to the fastest global PoP (~15s).
		return []string{""}
	}
	return []string{norm}
}

func psiphonUpstreamProxyURL(mode, directProto string, bridgeAddrPort netip.AddrPort) string {
	return psiphonUpstreamProxyURLWithCdn(mode, directProto, "", bridgeAddrPort)
}

func psiphonUpstreamProxyURLWithCdn(mode, directProto, cdnProto string, bridgeAddrPort netip.AddrPort) string {
	return psiphonUpstreamProxyURLForChain(mode, directProto, cdnProto, bridgeAddrPort, false)
}

func psiphonUpstreamProxyURLForChain(mode, directProto, cdnProto string, bridgeAddrPort netip.AddrPort, viaAether bool) string {
	if !bridgeAddrPort.IsValid() {
		return ""
	}
	if viaAether {
		return fmt.Sprintf("socks5://%s", bridgeAddrPort.String())
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cp := strings.ToUpper(strings.TrimSpace(cdnProto))
	// QUIC protocols use UDP; passing a TCP-only SOCKS5 UpstreamProxyURL breaks direct QUIC tunnels.
	if dp == "quic-obfs" || m == "auto-quic" || (m == "cdn-fronting" && cp == "FRONTED-MEEK-QUIC-OSSH") {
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
	return runDirectPsiphonControllerWithCdnOptions(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		"",
		hintProto,
		strictHint,
		timeoutSec,
		beastMode,
		onNotice,
	)
}

func runDirectPsiphonControllerWithCdnOptions(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	cdnProto string,
	hintProto string,
	strictHint bool,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithChainOptions(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		cdnProto,
		hintProto,
		strictHint,
		false,
		timeoutSec,
		beastMode,
		onNotice,
	)
}

func runDirectPsiphonControllerWithChainOptions(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	cdnProto string,
	hintProto string,
	strictHint bool,
	viaAether bool,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithProxyOptions(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		cdnProto,
		hintProto,
		strictHint,
		viaAether,
		"",
		timeoutSec,
		beastMode,
		onNotice,
	)
}

func runDirectPsiphonControllerWithProxyOptions(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	cdnProto string,
	hintProto string,
	strictHint bool,
	viaAether bool,
	explicitUpstreamProxy string,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithProxyOptionsEx(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		cdnProto,
		hintProto,
		strictHint,
		viaAether,
		explicitUpstreamProxy,
		timeoutSec,
		beastMode,
		50,
		onNotice,
	)
}

func runDirectPsiphonControllerWithProxyOptionsEx(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	cdnProto string,
	hintProto string,
	strictHint bool,
	viaAether bool,
	explicitUpstreamProxy string,
	timeoutSec int,
	beastMode bool,
	beastWorkers int,
	onNotice func(evType string, data map[string]any),
) error {
	select {
	case psiphonCtrlSem <- struct{}{}:
		defer func() { <-psiphonCtrlSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	// Use an isolated per-attempt directory so psiphon.OpenDataStore NEVER reopens a previous
	// session's BoltDB mmap inode inside the same Android process.
	sessionDir := prepareFreshPsiphonSessionDir(dataDir, true)
	defer func() {
		defer func() { _ = recover() }()
		if sessionDir != "" && sessionDir != strings.TrimSpace(dataDir) {
			_ = os.RemoveAll(sessionDir)
		}
	}()

	cleanHttpProxy := strings.TrimSpace(explicitUpstreamProxy)
	tcpOnlyUpstream := viaAether || cleanHttpProxy != ""
	limitProtos, initProtos, initCount := buildPsiphonProtocolPlanForChain(mode, directProto, cdnProto, hintProto, strictHint, tcpOnlyUpstream)
	limitProtos = sanitizePsiphonRuntimeProtocols(limitProtos)
	initProtos = sanitizePsiphonRuntimeProtocols(initProtos)
	if len(initProtos) == 0 {
		initCount = 0
	}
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
	upstreamProxy := cleanHttpProxy
	if upstreamProxy == "" {
		upstreamProxy = psiphonUpstreamProxyURLForChain(mode, directProto, cdnProto, bridgeAddrPort, viaAether)
	}
	if upstreamProxy != "" || tcpOnlyUpstream {
		fragProb = 0.0
	}
	clampedBeastWorkers := clampPsiphonBeastWorkers(beastWorkers)
	workerPool := 16
	if strictHint {
		// Deterministic fast retry of the last verified connection without racing unrelated servers
		workerPool = 12
	} else if tcpOnlyUpstream {
		// Keep concurrent handshakes well balanced over upstream proxy / Aether netstack leg
		if beastMode {
			workerPool = clampedBeastWorkers
			if workerPool > 36 {
				workerPool = 36
			}
		} else {
			workerPool = 14
		}
	} else if beastMode {
		workerPool = clampedBeastWorkers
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
		ClientVersion:                      "460",
		ConnectionWorkerPoolSize:           workerPool,
		TunnelPoolSize:                     tunnelPool,
		LimitTunnelProtocols:               limitProtos,
		InitialLimitTunnelProtocols:        initProtos,
		InitialLimitTunnelProtocolsCandidateCount: initCount,
		EstablishTunnelTimeoutSeconds:      &estTimeout,
		TLSFragmentClientHelloProbability:  &fragProb,
		AllowDefaultDNSResolverWithBindToDevice: true,
		DNSResolverAlternateServers:        []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"},
		RemoteServerListDownloadFilename:   "remote_server_list",
		RemoteServerListSignaturePublicKey: psiphonRemoteServerListPubKey,
		RemoteServerListUrl:                psiphonRemoteServerListURL,
		UpgradeDownloadClientVersionHeader: "X-Psiphon-Client-Version",
		DisableTunnels:                     false,
		EmitBytesTransferred:               true,
		DataRootDirectory:                  sessionDir,
		MigrateDataStoreDirectory:          sessionDir,
		MigrateObfuscatedServerListDownloadDirectory: sessionDir,
		MigrateRemoteServerListDownloadFilename:      filepath.Join(sessionDir, "server_list_compressed"),
	}

	if err := cfg.Commit(true); err != nil {
		return fmt.Errorf("psiphon config commit failed: %w", err)
	}

	initPsiphonGlobalNoticeRouterOnce()
	psiphonActiveNoticeFn.Store(&psiphonNoticeCallbackHolder{fn: onNotice})
	defer func() {
		defer func() { _ = recover() }()
		psiphonActiveNoticeFn.Store(nil)
	}()

	if err := psiphon.OpenDataStore(&cfg); err != nil {
		return fmt.Errorf("psiphon OpenDataStore failed: %w", err)
	}
	defer func() {
		defer func() { _ = recover() }()
		psiphon.CloseDataStore()
	}()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	if embedded := getEmbeddedPsiphonServerList(); embedded != "" {
		_ = psiphon.ImportEmbeddedServerEntries(ctx, &cfg, "", embedded)
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	controller, err := psiphon.NewController(&cfg)
	if err != nil {
		return fmt.Errorf("psiphon NewController failed: %w", err)
	}

	// Blocks until ctx is canceled or controller exits cleanly; CloseDataStore runs synchronously on unwind
	controller.Run(ctx)
	return ctx.Err()
}
