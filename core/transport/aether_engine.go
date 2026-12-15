package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	xraycore "github.com/xtls/xray-core/core"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const defaultWarpPeerPubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

const (
	mciWarpMTU               = 1280
	aetherInnerGoolWgMTU     = 1140
	aetherInnerGoolMasqueMTU = 1100
	mciProbeTargetBytes      = 32768
	mciProbeWarmupBytes      = 12288
	mciMinSustainedBps       = 8 * 1024
	mciProactiveUdpRotateAge = 28 * time.Second
	mciProactiveUdpMinBytes  = 32 * 1024
)

var defaultWarpFallbackEndpoints = []string{
	"162.159.198.111:894",
	"162.159.199.161:894",
	"188.114.97.3:894",
	"162.159.192.1:2408",
	"162.159.198.249:500",
	"162.159.199.46:4500",
	"162.159.193.1:500",
	"162.159.195.1:4500",
	"188.114.96.12:1701",
	"162.159.192.8:859",
	"188.114.98.224:908",
	"162.159.195.15:2408",
	"188.114.96.191:880",
	"188.114.99.5:1018",
	"162.159.193.5:878",
	"188.114.97.14:4177",
}

var mciWarpExtraEndpoints = []string{
	"162.159.198.198:854",
	"162.159.199.13:500",
	"162.159.198.193:500",
	"162.159.199.161:4500",
	"162.159.198.193:4500",
	"162.159.199.46:500",
	"162.159.198.198:1701",
	"162.159.199.192:880",
	"162.159.199.13:4500",
	"162.159.199.13:864",
	"162.159.192.2:942",
	"188.114.96.3:3854",
	"162.159.193.10:7559",
	"188.114.98.12:8642",
	"162.159.195.8:2371",
	"188.114.97.7:5279",
	"162.159.192.9:8854",
	"188.114.99.8:4198",
	"162.159.193.6:939",
	"188.114.96.7:854",
	"188.114.98.5:928",
	"162.159.195.5:7156",
	"162.159.192.14:1074",
	"188.114.97.19:3476",
	"162.159.193.15:7103",
	"188.114.99.3:4500",
}

var warpDeepScanExtraEndpoints = []string{
	"162.159.192.3:864",
	"162.159.192.5:890",
	"162.159.192.12:908",
	"162.159.193.3:878",
	"162.159.193.8:928",
	"162.159.193.12:1701",
	"162.159.195.3:500",
	"162.159.195.11:939",
	"162.159.196.1:2408",
	"162.159.197.1:2408",
	"188.114.96.2:859",
	"188.114.96.19:880",
	"188.114.97.5:942",
	"188.114.97.11:1018",
	"188.114.98.3:2371",
	"188.114.98.18:3854",
	"188.114.99.2:4177",
	"188.114.99.12:7559",
	"188.114.96.45:8854",
	"8.6.112.1:2408",
}

const (
	defaultMasqueSni  = "www.cloudflare.com"
	fallbackMasqueSni = "consumer-masque.cloudflareclient.com"
	masqueSendBatchSz = 32 * 1024
)

// Whitelisted SNIs verified to bypass IPv4 MASQUE-H2 SNI filtering when www.cloudflare.com is blocked.
var defaultMasqueWhitelistSnis = []string{
	"chatgpt.com",
	"speedtest.net",
	"npmjs.com",
	"researchgate.net",
	"hcaptcha.com",
	"github.com",
	"chess.com",
	"cloudflareinsights.com",
	"grok.com",
	"elsevier.com",
	"qaraati.ir",
	"iranva.ir",
	"app.hubspot.com",
	"masterwow.ir",
	"ilovepdf.com",
	"tgju.org",
	"sciencedirect.com",
	"hyundai.com",
	"verizon.com",
	"scopus.com",
	"tandfonline.com",
	"yahoo.com",
	"samsung.com",
}

// Verified Cloudflare MASQUE IPv6 anycast seeds (IPv6 MASQUE-H2 is unaffected by IPv4 SNI blocks).
var mciMasqueIPv6Subnets = []string{
	"2606:4700:d0::a29f:c6b7",
	"2606:4700:d0::a29f:c001",
	"2606:4700:d1::a29f:c001",
	"2606:4700:d0::a29f:c101",
	"2606:4700:103::1",
}

var aetherMasquePins = []string{
	"eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555",
	"2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e",
	"3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040",
}

// Verified Cloudflare MASQUE gateways & anycast seeds (from CluvexStudio/Aether).
var mciMasqueSubnets = []string{
	"162.159.199.186",
	"162.159.198.183",
	"162.159.198.206",
	"162.159.198.2",
	"162.159.199.2",
	"162.159.198.226",
	"162.159.198.125",
	"162.159.198.72",
	"162.159.199.87",
	"162.159.199.117",
	"162.159.199.48",
	"162.159.198.1",
	"162.159.197.2",
	"162.159.196.1",
	"162.159.198.111",
	"162.159.199.161",
	"188.114.97.3",
	"104.28.214.161",
}

var mciMasqueEndpoints = []string{
	"162.159.199.186:443",
	"162.159.198.183:443",
	"162.159.198.206:443",
	"162.159.198.2:443",
	"162.159.199.2:443",
	"162.159.198.226:443",
	"162.159.198.125:443",
	"162.159.198.72:443",
	"162.159.199.87:443",
	"162.159.199.117:443",
	"162.159.199.48:443",
	"162.159.198.111:443",
	"162.159.199.161:443",
	"188.114.97.3:443",
	"104.28.214.161:443",
	"162.159.199.186:8443",
	"162.159.198.183:8443",
	"162.159.198.206:4443",
	"162.159.198.2:8095",
	"162.159.199.2:8443",
}

// WarpAccountInfo holds Cloudflare WARP WireGuard credentials obtained via Cloudflare registration API.
type WarpAccountInfo struct {
	DeviceID       string `json:"device_id"`
	PrivateKey     string `json:"private_key"`
	PublicKey      string `json:"public_key"`
	PeerPublicKey  string `json:"peer_public_key"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	Reserved       []int  `json:"reserved"`
	RegistrationOk bool   `json:"registration_ok"`
	StatusNote     string `json:"status_note"`
}

func isAllowedMasquePort(port string) bool {
	return port == "443" || port == "8443" || port == "4443" || port == "8095"
}

// normalizeAetherMaskEndpoint normalizes IP/IP:port strictly for TLS/TCP MASQUE (never rewrites :443 to UDP :894).
func normalizeAetherMaskEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		cleanH := strings.Trim(strings.TrimSpace(h), "[]")
		if cleanH == "" {
			return ""
		}
		if isAllowedMasquePort(p) {
			return net.JoinHostPort(cleanH, p)
		}
		return net.JoinHostPort(cleanH, "443")
	}
	cleanH := strings.Trim(ep, "[]")
	if ip := net.ParseIP(cleanH); ip != nil {
		return net.JoinHostPort(ip.String(), "443")
	}
	return net.JoinHostPort(cleanH, "443")
}

// normalizeAetherUdpEndpoint normalizes IP/IP:port strictly for UDP WireGuard (:443 maps to UDP ports 2408/894).
func normalizeAetherUdpEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		cleanH := strings.Trim(strings.TrimSpace(h), "[]")
		if cleanH == "" {
			return ""
		}
		if p == "443" {
			if cleanH == "162.159.198.1" || cleanH == "162.159.198.2" {
				return "162.159.192.1:2408"
			}
			return net.JoinHostPort(cleanH, "894")
		}
		if p == "" {
			return net.JoinHostPort(cleanH, "2408")
		}
		return net.JoinHostPort(cleanH, p)
	}
	cleanH := strings.Trim(ep, "[]")
	if ip := net.ParseIP(cleanH); ip != nil {
		return net.JoinHostPort(ip.String(), "2408")
	}
	return net.JoinHostPort(cleanH, "2408")
}

// normalizeWarpEndpoint preserves test compatibility while delegating to UDP endpoint normalization.
func normalizeWarpEndpoint(raw string) string {
	return normalizeAetherUdpEndpoint(raw)
}

func isMciWarpRegime(regime string) bool {
	r := strings.ToLower(strings.TrimSpace(regime))
	return r == "auto" || r == "masque" || r == "mci" || r == "extreme" || r == "severe" || r == "blackout"
}

func (e *Engine) mciNetMTU() int {
	if e != nil && strings.EqualFold(strings.TrimSpace(e.profile.Regime), "extreme") {
		return 1200
	}
	return mciWarpMTU
}

type aetherExecutionPlan struct {
	Regime         string
	Proto          string
	Transport      string
	AllowMasque    bool
	AllowWireGuard bool
	PreferMasque   bool
	PreferH2       bool
	PreferH3       bool
	UseGoolWGOverM bool
	UseGoolWGOverW bool
	UseMasqueInM   bool
	SendQuicDecoys bool
}

func resolveAetherMasqueSni(profileSni string) string {
	s := strings.TrimSpace(profileSni)
	if s == "" || strings.EqualFold(s, "cloudflare-dns.com") {
		return defaultMasqueSni
	}
	return s
}

func isIPv6MaskEndpoint(epAddr string) bool {
	h, _, err := net.SplitHostPort(strings.TrimSpace(epAddr))
	cleanH := strings.Trim(strings.TrimSpace(epAddr), "[]")
	if err == nil {
		cleanH = strings.Trim(strings.TrimSpace(h), "[]")
	}
	ip := net.ParseIP(cleanH)
	return ip != nil && ip.To4() == nil
}

// resolveAetherMasqueSniCandidates returns the SNI test list for Aether MASQUE.
// When custom masque_sni is provided, only the user's SNI(s) are used (custom override).
// When empty, it tests default + fallback + the whitelisted SNIs.
func resolveAetherMasqueSniCandidates(masqueSni, profileSni string) (candidates []string, isCustom bool) {
	trimmed := strings.TrimSpace(masqueSni)
	if trimmed != "" {
		fields := strings.FieldsFunc(trimmed, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
		})
		seen := make(map[string]bool, len(fields))
		out := make([]string, 0, len(fields))
		for _, f := range fields {
			s := strings.TrimSpace(f)
			if s == "" {
				continue
			}
			key := strings.ToLower(s)
			if !seen[key] {
				seen[key] = true
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out, true
		}
	}

	seen := make(map[string]bool, len(defaultMasqueWhitelistSnis)+4)
	out := make([]string, 0, len(defaultMasqueWhitelistSnis)+4)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		key := strings.ToLower(s)
		if !seen[key] {
			seen[key] = true
			out = append(out, s)
		}
	}

	primary := resolveAetherMasqueSni(profileSni)
	if primary != "" && !strings.EqualFold(primary, defaultMasqueSni) {
		add(primary)
	}
	add(defaultMasqueSni)
	for _, ws := range defaultMasqueWhitelistSnis {
		add(ws)
	}
	add(fallbackMasqueSni)
	return out, false
}

func verifyMasquePeerSpki(rawCerts [][]byte, expectedPub *ecdsa.PublicKey) error {
	if len(rawCerts) == 0 {
		return errors.New("empty masque peer certificates")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return err
	}
	if expectedPub != nil {
		if ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && ecPub.Equal(expectedPub) {
			return nil
		}
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(sum[:])
	for _, pin := range aetherMasquePins {
		if strings.EqualFold(spkiHex, pin) {
			return nil
		}
	}
	return errors.New("masque peer spki mismatch")
}

const masqueSniRankTTL = 4 * time.Minute

type masqueSniRankEntry struct {
	ranked    []string
	expiresAt time.Time
}

type masqueSniProbeResult struct {
	sni string
	idx int
	rtt time.Duration
	ok  bool
}

// rankAetherMasqueSnisByPing concurrently probes candidate SNIs via probeFn
// and returns reachable SNIs sorted strictly by lowest handshake ping (RTT) first,
// followed by unreachable/unprobed candidates in their original priority order.
func rankAetherMasqueSnisByPing(
	ctx context.Context,
	candidates []string,
	probeFn func(ctx context.Context, sni string) (time.Duration, bool),
) []string {
	if len(candidates) <= 1 || probeFn == nil {
		return append([]string(nil), candidates...)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 1650*time.Millisecond)
	defer cancel()

	maxProbe := len(candidates)
	if maxProbe > 10 {
		maxProbe = 10
	}

	results := make([]masqueSniProbeResult, maxProbe)
	var wg sync.WaitGroup
	for i := 0; i < maxProbe; i++ {
		wg.Add(1)
		go func(slot int, sni string) {
			defer func() { _ = recover() }()
			defer wg.Done()
			rtt, ok := probeFn(probeCtx, sni)
			results[slot] = masqueSniProbeResult{
				sni: sni,
				idx: slot,
				rtt: rtt,
				ok:  ok,
			}
		}(i, candidates[i])
	}
	wg.Wait()

	reachable := make([]masqueSniProbeResult, 0, maxProbe)
	failed := make([]masqueSniProbeResult, 0, maxProbe)
	for _, r := range results {
		if r.ok {
			if r.rtt <= 0 {
				r.rtt = time.Millisecond
			}
			reachable = append(reachable, r)
		} else {
			failed = append(failed, r)
		}
	}

	sort.SliceStable(reachable, func(i, j int) bool {
		if reachable[i].rtt != reachable[j].rtt {
			return reachable[i].rtt < reachable[j].rtt
		}
		return reachable[i].idx < reachable[j].idx
	})
	sort.SliceStable(failed, func(i, j int) bool {
		return failed[i].idx < failed[j].idx
	})

	if len(reachable) == 0 {
		return append([]string(nil), candidates...)
	}

	ranked := make([]string, 0, len(candidates))
	for _, r := range reachable {
		ranked = append(ranked, r.sni)
	}
	for _, f := range failed {
		ranked = append(ranked, f.sni)
	}
	if maxProbe < len(candidates) {
		ranked = append(ranked, candidates[maxProbe:]...)
	}
	return ranked
}

func (e *Engine) getRankedMasqueSnis(
	ctx context.Context,
	proto string,
	id *mciMasqueIdentity,
	epAddr string,
	candidates []string,
) []string {
	if len(candidates) <= 1 || id == nil {
		return candidates
	}
	normEp := normalizeAetherMaskEndpoint(epAddr)
	cacheKey := proto + "|" + normEp + "|" + strings.ToLower(strings.Join(candidates, ","))
	now := time.Now()

	e.masqueSniRankMu.Lock()
	if e.masqueSniRankCache != nil {
		if ent, ok := e.masqueSniRankCache[cacheKey]; ok && now.Before(ent.expiresAt) && len(ent.ranked) > 0 {
			out := append([]string(nil), ent.ranked...)
			e.masqueSniRankMu.Unlock()
			return out
		}
	}
	e.masqueSniRankMu.Unlock()

	var probeFn func(pCtx context.Context, sni string) (time.Duration, bool)
	if proto == "h3" {
		rAddr, rErr := net.ResolveUDPAddr("udp", normEp)
		if rErr != nil {
			return candidates
		}
		udpNet := "udp4"
		if rAddr.IP != nil && rAddr.IP.To4() == nil {
			udpNet = "udp6"
		}
		probeFn = func(pCtx context.Context, sni string) (time.Duration, bool) {
			uConn, uErr := net.ListenUDP(udpNet, nil)
			if uErr != nil {
				return 0, false
			}
			qtr := &quic.Transport{Conn: uConn, ConnectionIDLength: 16}
			defer func() {
				_ = qtr.Close()
				_ = uConn.Close()
			}()
			tCfg := &tls.Config{
				Certificates:       []tls.Certificate{id.clientCert},
				ServerName:         sni,
				NextProtos:         []string{"h3"},
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					return verifyMasquePeerSpki(rawCerts, id.serverPub)
				},
			}
			qConf := &quic.Config{
				EnableDatagrams: true,
				MaxIdleTimeout:  4 * time.Second,
			}
			t0 := time.Now()
			qc, qErr := qtr.Dial(pCtx, rAddr, tCfg, qConf)
			if qErr != nil {
				return 0, false
			}
			rtt := time.Since(t0)
			_ = qc.CloseWithError(0, "sni-ping")
			return rtt, true
		}
	} else {
		probeFn = func(pCtx context.Context, sni string) (time.Duration, bool) {
			d := &net.Dialer{Timeout: 1500 * time.Millisecond}
			rawConn, dErr := d.DialContext(pCtx, "tcp", normEp)
			if dErr != nil {
				return 0, false
			}
			tCfg := &tls.Config{
				Certificates:       []tls.Certificate{id.clientCert},
				ServerName:         sni,
				NextProtos:         []string{"h2", "http/1.1"},
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					return verifyMasquePeerSpki(rawCerts, id.serverPub)
				},
			}
			t0 := time.Now()
			tConn := tls.Client(rawConn, tCfg)
			hErr := tConn.HandshakeContext(pCtx)
			_ = rawConn.Close()
			if hErr != nil {
				return 0, false
			}
			return time.Since(t0), true
		}
	}

	ranked := rankAetherMasqueSnisByPing(ctx, candidates, probeFn)
	e.masqueSniRankMu.Lock()
	if e.masqueSniRankCache == nil {
		e.masqueSniRankCache = make(map[string]masqueSniRankEntry)
	}
	e.masqueSniRankCache[cacheKey] = masqueSniRankEntry{
		ranked:    append([]string(nil), ranked...),
		expiresAt: time.Now().Add(masqueSniRankTTL),
	}
	e.masqueSniRankMu.Unlock()
	return ranked
}

func resolveAetherPlan(regime, aetherProto, aetherTransport string) aetherExecutionPlan {
	r := strings.ToLower(strings.TrimSpace(regime))
	if r == "" {
		r = "auto"
	} else if r == "standard" {
		r = "normal"
	} else if r == "mci" {
		r = "masque"
	}

	p := strings.ToLower(strings.TrimSpace(aetherProto))
	if p == "" {
		p = "auto"
	}
	tr := strings.ToLower(strings.TrimSpace(aetherTransport))
	if tr == "" {
		tr = "auto"
	}

	plan := aetherExecutionPlan{
		Regime:    r,
		Proto:     p,
		Transport: tr,
	}

	switch tr {
	case "h2":
		plan.PreferH2 = true
	case "h3":
		plan.PreferH3 = true
	default:
		plan.PreferH2 = true
		plan.PreferH3 = true
	}

	switch p {
	case "masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
	case "wireguard":
		plan.AllowWireGuard = true
		plan.SendQuicDecoys = r == "severe" || r == "blackout" || r == "extreme" || tr == "h3"
	case "warp-in-masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
		plan.UseGoolWGOverM = true
	case "warp-in-warp":
		plan.AllowWireGuard = true
		plan.UseGoolWGOverW = true
		plan.SendQuicDecoys = tr == "h3" || tr == "auto" || r == "severe" || r == "blackout" || r == "extreme"
	case "masque-in-masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
		plan.UseMasqueInM = true
	default:
		plan.Proto = "auto"
		switch tr {
		case "h2":
			plan.AllowMasque = true
			plan.PreferMasque = true
		case "h3":
			plan.AllowMasque = true
			plan.AllowWireGuard = true
			plan.PreferMasque = true
			plan.SendQuicDecoys = true
		default:
			plan.AllowMasque = true
			plan.AllowWireGuard = true
			plan.PreferMasque = r != "normal"
			plan.SendQuicDecoys = r != "normal"
		}
	}

	return plan
}

func newCleanCloudflareHTTPClient(fragSize int, sniHosts ...string) *http.Client {
	return newCleanCloudflareHTTPClientWithDialer(fragSize, nil, sniHosts...)
}

func newCleanCloudflareHTTPClientWithDialer(
	fragSize int,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	sniHosts ...string,
) *http.Client {
	sniHost := "api.cloudflareclient.com"
	if len(sniHosts) > 0 && strings.TrimSpace(sniHosts[0]) != "" {
		sniHost = strings.TrimSpace(sniHosts[0])
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var rawConn net.Conn
			var err error
			if dialFn != nil {
				dCtx := ctx
				var dCancel context.CancelFunc
				if _, hasDl := ctx.Deadline(); !hasDl {
					dCtx, dCancel = context.WithTimeout(ctx, 8*time.Second)
				}
				rawConn, err = dialFn(dCtx, network, addr)
				if dCancel != nil {
					dCancel()
				}
			} else {
				rawConn, err = dialer.DialContext(ctx, network, addr)
			}
			if err != nil {
				return nil, err
			}
			if fragSize > 0 && dialFn == nil {
				return &fragmentingConn{Conn: rawConn, fragSize: fragSize}, nil
			}
			return rawConn, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: sniHost,
		},
		IdleConnTimeout: 15 * time.Second,
	}
	clientTimeout := 6 * time.Second
	if dialFn != nil {
		clientTimeout = 10 * time.Second
	}
	return &http.Client{Transport: tr, Timeout: clientTimeout}
}

// RegisterWarpAccountJSON enrolls a free Cloudflare WARP WireGuard keypair using concurrent direct + fragmented TLS racing.
func RegisterWarpAccountJSON() string {
	acct := registerWarpAccount()
	raw, err := json.Marshal(acct)
	if err != nil {
		return `{"registration_ok":false,"status_note":"marshal error"}`
	}
	return string(raw)
}

func registerWarpAccount() WarpAccountInfo {
	return registerWarpAccountWithDialer(nil)
}

func registerWarpAccountWithDialer(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) WarpAccountInfo {
	privB64, pubB64, err := GenerateX25519KeyPair()
	if err != nil {
		return WarpAccountInfo{
			PeerPublicKey:  defaultWarpPeerPubKey,
			IPv4:           "172.16.0.2/32",
			IPv6:           "2606:4700:110::2/128",
			Reserved:       []int{0, 0, 0},
			RegistrationOk: false,
			StatusNote:     "خطا در تولید کلید Curve25519",
		}
	}

	reqBody, _ := json.Marshal(map[string]string{
		"key":           pubB64,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "Android",
		"serial_number": "",
		"locale":        "fa_IR",
	})

	attempts := []struct {
		url      string
		hostHdr  string
		fragSize int
	}{
		{"https://104.24.4.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://162.159.199.186/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.111/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.199.161/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://188.114.97.3/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.192.1/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.135.42/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://104.28.214.161/v0a2158/reg", "api.cloudflareclient.com", 5},
		{"https://api.cloudflareclient.com/v0a4471/reg", "api.cloudflareclient.com", 0},
	}

	raceWait := 6500 * time.Millisecond
	if dialFn != nil {
		raceWait = 8500 * time.Millisecond
	}
	raceCtx, raceCancel := context.WithTimeout(context.Background(), raceWait)
	defer raceCancel()
	winCh := make(chan WarpAccountInfo, len(attempts))
	var wg sync.WaitGroup

	for _, att := range attempts {
		wg.Add(1)
		go func(targetURL, hostHdr string, frag int) {
			defer func() { _ = recover() }()
			defer wg.Done()

			client := newCleanCloudflareHTTPClientWithDialer(frag, dialFn, hostHdr)
			req, reqErr := http.NewRequestWithContext(raceCtx, "POST", targetURL, bytes.NewReader(reqBody))
			if reqErr != nil {
				return
			}
			req.Host = hostHdr
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			if strings.Contains(targetURL, "v0a4471") {
				req.Header.Set("User-Agent", "WARP for Android")
				req.Header.Set("CF-Client-Version", "a-6.35-4471")
			} else {
				req.Header.Set("User-Agent", "okhttp/3.12.1")
			}

			resp, doErr := client.Do(req)
			if doErr != nil {
				return
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
				return
			}

			var parsed struct {
				ID     string `json:"id"`
				Config struct {
					ClientID  string `json:"client_id"`
					Interface struct {
						Addresses struct {
							V4 string `json:"v4"`
							V6 string `json:"v6"`
						} `json:"addresses"`
					} `json:"interface"`
					Peers []struct {
						PublicKey string `json:"public_key"`
					} `json:"peers"`
				} `json:"config"`
			}
			if jsonErr := json.Unmarshal(body, &parsed); jsonErr != nil {
				return
			}

			reserved := []int{0, 0, 0}
			if parsed.Config.ClientID != "" {
				if dec, decErr := base64.StdEncoding.DecodeString(parsed.Config.ClientID); decErr == nil && len(dec) >= 3 {
					reserved = []int{int(dec[0]), int(dec[1]), int(dec[2])}
				}
			}

			peerKey := defaultWarpPeerPubKey
			if len(parsed.Config.Peers) > 0 && parsed.Config.Peers[0].PublicKey != "" {
				peerKey = parsed.Config.Peers[0].PublicKey
			}
			v4 := parsed.Config.Interface.Addresses.V4
			if v4 == "" {
				v4 = "172.16.0.2"
			}
			if !strings.Contains(v4, "/") {
				v4 += "/32"
			}
			v6 := parsed.Config.Interface.Addresses.V6
			if v6 == "" {
				v6 = "2606:4700:110::2"
			}
			if !strings.Contains(v6, "/") {
				v6 += "/128"
			}

			select {
			case winCh <- WarpAccountInfo{
				DeviceID:       parsed.ID,
				PrivateKey:     privB64,
				PublicKey:      pubB64,
				PeerPublicKey:  peerKey,
				IPv4:           v4,
				IPv6:           v6,
				Reserved:       reserved,
				RegistrationOk: true,
				StatusNote:     "ثبت‌نام زنده Aether با کلید X25519 و Client-ID کلودفلر انجام شد.",
			}:
			default:
			}
		}(att.url, att.hostHdr, att.fragSize)
	}

	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(winCh)
	}()

	select {
	case win, ok := <-winCh:
		raceCancel()
		if ok && win.RegistrationOk {
			return win
		}
	case <-raceCtx.Done():
	}

	return WarpAccountInfo{
		DeviceID:       fmt.Sprintf("local-%d", time.Now().Unix()),
		PrivateKey:     privB64,
		PublicKey:      pubB64,
		PeerPublicKey:  defaultWarpPeerPubKey,
		IPv4:           "172.16.0.2/32",
		IPv6:           "2606:4700:110::2/128",
		Reserved:       []int{0, 0, 0},
		RegistrationOk: false,
		StatusNote:     "ارتباط با API ثبت‌نام کلودفلر برقرار نشد.",
	}
}

// warpChaosBind wraps wireguard-go conn.Bind to inject optional UDP junk packets
// asynchronously before handshakes and populate Cloudflare WARP's 3-byte client_id reserved field.
type warpChaosBind struct {
	mu         sync.RWMutex
	inner      conn.Bind
	reserved   [3]byte
	junkCount  int
	junkActive atomic.Bool
	closed     atomic.Bool
}

func (b *warpChaosBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return nil, 0, errors.New("warp bind closed")
	}
	fns, actualPort, err := inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		origFn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rErr := origFn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 && packets[j][0] >= 1 && packets[j][0] <= 4 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, rErr
		}
	}
	return wrapped, actualPort, nil
}

func (b *warpChaosBind) Close() error {
	b.closed.Store(true)
	b.mu.Lock()
	inner := b.inner
	b.inner = nil
	b.mu.Unlock()
	if inner == nil {
		return nil
	}
	return inner.Close()
}

func (b *warpChaosBind) SetMark(mark uint32) error {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return nil
	}
	return inner.SetMark(mark)
}

func (b *warpChaosBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return nil, errors.New("warp bind closed")
	}
	return inner.ParseEndpoint(s)
}

func (b *warpChaosBind) BatchSize() int {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil {
		return 1
	}
	return inner.BatchSize()
}

func (b *warpChaosBind) emitJunkAsync(ep conn.Endpoint) {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil || ep == nil || b.junkCount <= 0 {
		return
	}
	if !b.junkActive.CompareAndSwap(false, true) {
		return
	}
	count := b.junkCount
	go func() {
		defer func() { _ = recover() }()
		defer b.junkActive.Store(false)
		for k := 0; k < count; k++ {
			if b.closed.Load() {
				return
			}
			var szBuf [1]byte
			_, _ = rand.Read(szBuf[:])
			sz := 44 + int(szBuf[0]%76)
			junk := make([]byte, sz)
			_, _ = rand.Read(junk)
			junk[0] = 0x42 + (junk[0] % 0x3b)
			_ = inner.Send([][]byte{junk}, ep)
			time.Sleep(800 * time.Microsecond)
		}
	}()
}

func (b *warpChaosBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.RLock()
	inner := b.inner
	closed := b.closed.Load()
	b.mu.RUnlock()
	if closed || inner == nil || ep == nil || len(bufs) == 0 {
		return nil
	}

	isHandshakeInit := false
	for _, p := range bufs {
		if len(p) >= 4 && p[0] == 1 {
			isHandshakeInit = true
			break
		}
	}

	if isHandshakeInit && b.junkCount > 0 {
		b.emitJunkAsync(ep)
	}

	hasReserved := (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0
	if !hasReserved {
		return inner.Send(bufs, ep)
	}

	outBufs := make([][]byte, len(bufs))
	for i, p := range bufs {
		if len(p) >= 4 {
			cp := append([]byte(nil), p...)
			cp[1] = b.reserved[0]
			cp[2] = b.reserved[1]
			cp[3] = b.reserved[2]
			outBufs[i] = cp
		} else {
			outBufs[i] = p
		}
	}
	return inner.Send(outBufs, ep)
}

// netstackUDPEndpoint implements conn.Endpoint for Gool nested WireGuard over an outer *netstack.Net.
type netstackUDPEndpoint struct {
	ap netip.AddrPort
}

func (e *netstackUDPEndpoint) ClearSrc()           {}
func (e *netstackUDPEndpoint) SrcToString() string { return "" }
func (e *netstackUDPEndpoint) DstToString() string { return e.ap.String() }
func (e *netstackUDPEndpoint) DstToBytes() []byte {
	b, _ := e.ap.MarshalBinary()
	return b
}
func (e *netstackUDPEndpoint) DstIP() netip.Addr { return e.ap.Addr() }
func (e *netstackUDPEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// netstackUDPConnBind implements wireguard-go's conn.Bind interface on top of an outer
// gVisor *netstack.Net so inner WireGuard packets tunnel cleanly through outer MASQUE or outer WireGuard (Gool).
type netstackUDPConnBind struct {
	outerNet  *netstack.Net
	reserved  [3]byte
	mu        sync.Mutex
	pc        net.Conn
	recvCh    chan []byte
	closeCh   chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

func newNetstackUDPConnBind(outerNet *netstack.Net, reserved [3]byte) *netstackUDPConnBind {
	return &netstackUDPConnBind{
		outerNet: outerNet,
		reserved: reserved,
		recvCh:   make(chan []byte, 128),
		closeCh:  make(chan struct{}),
	}
}

func (b *netstackUDPConnBind) Open(_ uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.closed.Load() || b.outerNet == nil {
		return nil, 0, errors.New("netstack bind closed or nil outer netstack")
	}
	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-b.closeCh:
			return 0, net.ErrClosed
		case pkt, ok := <-b.recvCh:
			if !ok {
				return 0, net.ErrClosed
			}
			if len(packets) == 0 || len(sizes) == 0 {
				return 0, nil
			}
			n := copy(packets[0], pkt)
			if n >= 4 && packets[0][0] >= 1 && packets[0][0] <= 4 {
				packets[0][1] = 0
				packets[0][2] = 0
				packets[0][3] = 0
			}
			sizes[0] = n
			if len(eps) > 0 {
				b.mu.Lock()
				curConn := b.pc
				b.mu.Unlock()
				if curConn != nil && curConn.RemoteAddr() != nil {
					if ap, err := netip.ParseAddrPort(curConn.RemoteAddr().String()); err == nil {
						eps[0] = &netstackUDPEndpoint{ap: ap}
					}
				}
			}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recvFn}, 0, nil
}

func (b *netstackUDPConnBind) Close() error {
	b.closed.Store(true)
	b.closeOnce.Do(func() {
		close(b.closeCh)
		b.mu.Lock()
		pc := b.pc
		b.pc = nil
		b.mu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
	})
	return nil
}

func (b *netstackUDPConnBind) SetMark(_ uint32) error { return nil }

func (b *netstackUDPConnBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	return &netstackUDPEndpoint{ap: ap}, nil
}

func (b *netstackUDPConnBind) BatchSize() int { return 1 }

func (b *netstackUDPConnBind) ensureConn(target string) (net.Conn, error) {
	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		return nil, net.ErrClosed
	}
	if b.pc != nil {
		pc := b.pc
		b.mu.Unlock()
		return pc, nil
	}
	b.mu.Unlock()

	dCtx, dCancel := context.WithTimeout(context.Background(), 4*time.Second)
	pc, err := b.outerNet.DialContext(dCtx, "udp", target)
	dCancel()
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if b.pc != nil {
		existing := b.pc
		b.mu.Unlock()
		_ = pc.Close()
		return existing, nil
	}
	b.pc = pc
	b.mu.Unlock()

	go func(c net.Conn) {
		defer func() { _ = recover() }()
		buf := make([]byte, 4096)
		for {
			n, rErr := c.Read(buf)
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				select {
				case b.recvCh <- cp:
				case <-b.closeCh:
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}(pc)

	return pc, nil
}

func (b *netstackUDPConnBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() || ep == nil || len(bufs) == 0 {
		return nil
	}
	pc, err := b.ensureConn(ep.DstToString())
	if err != nil {
		return err
	}
	hasReserved := (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0
	for _, p := range bufs {
		if len(p) == 0 {
			continue
		}
		out := p
		if hasReserved && len(p) >= 4 && p[0] >= 1 && p[0] <= 4 {
			cp := append([]byte(nil), p...)
			cp[1] = b.reserved[0]
			cp[2] = b.reserved[1]
			cp[3] = b.reserved[2]
			out = cp
		}
		if _, wErr := pc.Write(out); wErr != nil {
			b.mu.Lock()
			if b.pc == pc {
				b.pc = nil
			}
			b.mu.Unlock()
			_ = pc.Close()
			return wErr
		}
	}
	return nil
}

type warpProbeWin struct {
	ep  string
	dev *device.Device
	net *netstack.Net
}

func (e *Engine) probeWarpEndpoint(
	ctx context.Context,
	ep string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	junkCount int,
) (*warpProbeWin, error) {
	isMciOrHeavy := e.profile.Regime == "masque" || e.profile.Regime == "mci" || e.profile.Regime == "extreme" || e.profile.Regime == "severe" || e.profile.Regime == "blackout"
	mtu := 1280
	keepalive := 35
	if isMciOrHeavy {
		mtu = 1200
		keepalive = 15
	}
	if (e.profile.Regime == "masque" || e.profile.Regime == "mci" || e.profile.Regime == "extreme") && junkCount < 5 {
		junkCount = 5
	}

	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if err != nil {
		return nil, err
	}

	bind := &warpChaosBind{
		inner:     newMciMultiBind([3]byte{}, isMciOrHeavy || junkCount > 0),
		reserved:  reservedBytes,
		junkCount: junkCount,
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=%d\n",
		privHex,
		peerHex,
		ep,
		keepalive,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	probeDone := make(chan error, 1)
	go func() {
		defer func() { _ = recover() }()
		probeDone <- probeNetstackTLS(ctx, tnet)
	}()

	select {
	case err := <-probeDone:
		if err == nil {
			return &warpProbeWin{ep: ep, dev: dev, net: tnet}, nil
		}
		dev.Close()
		return nil, err
	case <-ctx.Done():
		dev.Close()
		return nil, ctx.Err()
	}
}

func probeNetstackTLS(ctx context.Context, tnet *netstack.Net) error {
	if tnet == nil {
		return errors.New("nil netstack")
	}
	targets := []string{"1.1.1.1:443", "1.0.0.1:443"}
	var lastErr error
	for _, tgt := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c, dErr := tnet.DialContext(ctx, "tcp", tgt)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		tConn := tls.Client(c, &tls.Config{
			ServerName:         "cloudflare-dns.com",
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		hErr := tConn.HandshakeContext(ctx)
		_ = tConn.Close()
		if hErr == nil {
			return nil
		}
		lastErr = hErr
	}
	return lastErr
}

func selectOptimalWarpRegime(masqueH2Ok bool, masqueRttMs int64, wgUdpOk bool, wgUdpRttMs int64) string {
	if !wgUdpOk {
		if !masqueH2Ok || masqueRttMs > 500 {
			return "extreme"
		}
		if masqueRttMs > 260 {
			return "severe"
		}
		return "masque"
	}
	if masqueH2Ok && (wgUdpRttMs > 240 || (wgUdpRttMs-masqueRttMs) > 65) {
		return "masque"
	}
	if wgUdpRttMs <= 140 {
		return "normal"
	}
	return "masque"
}

func (e *Engine) getWgNet() *netstack.Net {
	e.warpMu.Lock()
	defer e.warpMu.Unlock()
	return e.wgNet
}

func (e *Engine) buildAetherUdpCandidates(savedEp string) []string {
	seen := make(map[string]bool, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints)+8)
	out := make([]string, 0, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints)+8)
	addCand := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.Contains(trimmed, "->") {
			return
		}
		if _, p, err := net.SplitHostPort(trimmed); err == nil {
			if p == "443" || p == "8443" || p == "4443" || p == "8095" {
				return
			}
		}
		nep := normalizeAetherUdpEndpoint(trimmed)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			out = append(out, nep)
		}
	}

	// Explicit user/saved UDP endpoint takes strict priority only when configured.
	addCand(e.profile.Endpoint)
	addCand(savedEp)
	for _, fb := range e.profile.WarpFallbacks {
		addCand(fb)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addCand(def)
	}
	for _, ex := range mciWarpExtraEndpoints {
		addCand(ex)
	}
	if e.profile.WarpDeepScan {
		for _, ep := range warpDeepScanExtraEndpoints {
			addCand(ep)
		}
	}
	return out
}

func (e *Engine) dialGoolWgOverNetstack(
	ctx context.Context,
	outerClose func(),
	outerNet *netstack.Net,
	outerLabel string,
	innerEp string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	legKind string,
) (*mciSwarmLeg, error) {
	if outerNet == nil {
		return nil, errors.New("nil outer netstack for gool")
	}
	udpEp := normalizeAetherUdpEndpoint(innerEp)
	if udpEp == "" {
		udpEp = "162.159.192.1:2408"
	}
	tunDev, innerNet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		aetherInnerGoolWgMTU,
	)
	if err != nil {
		return nil, err
	}

	bind := newNetstackUDPConnBind(outerNet, reservedBytes)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))
	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=15\n",
		privHex,
		peerHex,
		udpEp,
		)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	probeDone := make(chan error, 1)
	go func() {
		defer func() { _ = recover() }()
		probeDone <- probeMciHTTPData(ctx, innerNet)
	}()

	select {
	case pErr := <-probeDone:
		if pErr != nil {
			dev.Close()
			return nil, pErr
		}
	case <-ctx.Done():
		dev.Close()
		return nil, ctx.Err()
	}

	leg := &mciSwarmLeg{
		id:        fmt.Sprintf("gool-%s-%d", legKind, time.Now().UnixNano()),
		kind:      legKind,
		ep:        outerLabel + " -> " + udpEp,
		dev:       dev,
		net:       innerNet,
		createdAt: time.Now(),
		masqueClose: func() {
			if outerClose != nil {
				outerClose()
			}
		},
	}
	leg.lastSpeedBps.Store(128 * 1024)
	leg.touchHealthy()
	return leg, nil
}

// startWarpSession is the unified Aether entry point supporting all 6 aether_proto modes
// and all 3 aether_transport modes with concurrent diversified Cloudflare subnet racing.
func (e *Engine) startWarpSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	privB64 := strings.TrimSpace(e.profile.WarpPrivateKey)
	peerPubB64 := strings.TrimSpace(e.profile.WarpPeerPublicKey)
	if peerPubB64 == "" {
		peerPubB64 = defaultWarpPeerPubKey
	}
	reservedBytes := [3]byte{}
	if len(e.profile.WarpReserved) >= 3 {
		reservedBytes = [3]byte{
			byte(e.profile.WarpReserved[0] & 0xff),
			byte(e.profile.WarpReserved[1] & 0xff),
			byte(e.profile.WarpReserved[2] & 0xff),
		}
	}
	localIPStr := strings.TrimSpace(strings.Split(e.profile.WarpLocalIP, "/")[0])
	if localIPStr == "" {
		localIPStr = "172.16.0.2"
	}

	needReg := privB64 == "" || (!e.profile.WarpRegOk && (reservedBytes[0]|reservedBytes[1]|reservedBytes[2]) == 0)
	if needReg {
		e.activeTransport.Store("در حال دریافت کلید Aether از کلودفلر...")
		acct := registerWarpAccount()
		if !acct.RegistrationOk && privB64 == "" {
			e.markFailed("ثبت‌نام Aether با کلودفلر برقرار نشد؛ اتصال اینترنت را بررسی کنید.", "خطای ثبت‌نام Aether")
			return
		}
		if acct.PrivateKey != "" {
			privB64 = acct.PrivateKey
		}
		if acct.PeerPublicKey != "" {
			peerPubB64 = acct.PeerPublicKey
		}
		if len(acct.Reserved) >= 3 {
			reservedBytes = [3]byte{
				byte(acct.Reserved[0] & 0xff),
				byte(acct.Reserved[1] & 0xff),
				byte(acct.Reserved[2] & 0xff),
			}
		}
		if acct.IPv4 != "" {
			localIPStr = strings.Split(acct.IPv4, "/")[0]
		}
	}

	privRaw, err1 := base64.StdEncoding.DecodeString(privB64)
	peerRaw, err2 := base64.StdEncoding.DecodeString(peerPubB64)
	localAddr, err3 := netip.ParseAddr(localIPStr)
	if err1 != nil || len(privRaw) != 32 || err2 != nil || len(peerRaw) != 32 || err3 != nil {
		e.markFailed("کلید Aether نامعتبر است؛ یک‌بار کلید جدید بسازید.", "کلید Aether نامعتبر")
		return
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)
	savedEp := strings.TrimSpace(e.profile.SavedWarpEndpoint)
	candidates := e.buildAetherUdpCandidates(savedEp)

	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)
	baseJunk := e.profile.WarpJunkCount
	if baseJunk == 0 {
		if plan.SendQuicDecoys {
			baseJunk = 5
		} else {
			baseJunk = 2
		}
	}

	// Single unified Aether engine (strictly zero Psiphon dependency).
	e.startMciWarpSession(deadline, privHex, peerHex, localAddr, reservedBytes, baseJunk, savedEp, candidates)
}

func (e *Engine) monitorWarpHealth(
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	baseJunk int,
	candidates []string,
) {
	defer func() { _ = recover() }()
	fails := 0
	recoveryMisses := 0
	lastDown := e.bytesDown.Load()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for e.running.Load() {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
		}
		if !e.running.Load() {
			return
		}

		curDown := e.bytesDown.Load()
		lastFlow := e.lastFlowNano.Load()
		if curDown-lastDown >= 16384 || (lastFlow > 0 && time.Now().UnixNano()-lastFlow < int64(8*time.Second)) {
			lastDown = curDown
			fails = 0
			recoveryMisses = 0
			continue
		}
		lastDown = curDown

		curNet := e.getWgNet()
		ctx, cancel := e.contextWithStopTimeout(4500 * time.Millisecond)
		err := probeNetstackTLS(ctx, curNet)
		cancel()
		if err == nil {
			fails = 0
			recoveryMisses = 0
			continue
		}

		fails++
		if fails < 2 {
			continue
		}

		e.activeTransport.Store("بازیابی مسیر Aether (تست اندپوینت جدید کلودفلر)...")
		recovered := false
		for _, ep := range candidates {
			if !e.running.Load() {
				return
			}
			pCtx, pCancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
			win, pErr := e.probeWarpEndpoint(pCtx, ep, privHex, peerHex, localAddr, reservedBytes, baseJunk)
			pCancel()
			if pErr == nil && win != nil {
				e.warpMu.Lock()
				if !e.running.Load() {
					e.warpMu.Unlock()
					win.dev.Close()
					return
				}
				oldDev := e.wgDevice
				e.wgDevice = win.dev
				e.wgNet = win.net
				e.warpMu.Unlock()
				if oldDev != nil {
					time.AfterFunc(15*time.Second, func() {
						defer func() { _ = recover() }()
						oldDev.Close()
					})
				}
				e.activeWarpEP.Store(win.ep)
				e.markConnected("Aether متصل ("+win.ep+")", true)
				fails = 0
				recoveryMisses = 0
				recovered = true
				break
			}
		}

		if !recovered && e.running.Load() {
			recoveryMisses++
			if recoveryMisses < 2 {
				select {
				case <-e.stopCh:
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
			e.markFailed(
				"مسیر UDP Aether توسط اپراتور مسدود یا قطع شد؛ لطفاً دوباره متصل شوید یا حالت MASQUE H2 را انتخاب کنید.",
				"قطع مسیر Aether",
			)
			return
		}
	}
}

// mciMultiBind maintains a single stable UDP socket (preventing mid-stream NAT/peer
// disconnections) and emits compact AetherNoize pre-handshake mimicry packets on Init.
type mciMultiBind struct {
	slotsMu     sync.RWMutex
	slots       []conn.Bind
	reserved    [3]byte
	sendDecoys  bool
	decoyActive atomic.Bool
	closed      atomic.Bool
}

func newMciMultiBind(reserved [3]byte, sendDecoys bool) *mciMultiBind {
	slots := []conn.Bind{conn.NewDefaultBind()}
	return &mciMultiBind{
		slots:      slots,
		reserved:   reserved,
		sendDecoys: sendDecoys,
	}
}

func (b *mciMultiBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.closed.Load() {
		return nil, 0, errors.New("mci bind closed")
	}
	b.slotsMu.RLock()
	var primary conn.Bind
	if len(b.slots) > 0 {
		primary = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if primary == nil {
		return nil, 0, errors.New("no udp slot")
	}

	fns, actualPort, err := primary.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		origFn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rErr := origFn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 && packets[j][0] >= 1 && packets[j][0] <= 4 {
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, rErr
		}
	}
	return wrapped, actualPort, nil
}

func (b *mciMultiBind) Close() error {
	b.closed.Store(true)
	b.slotsMu.Lock()
	slots := b.slots
	b.slots = nil
	b.slotsMu.Unlock()

	var firstErr error
	for _, s := range slots {
		if s != nil {
			if err := s.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (b *mciMultiBind) SetMark(mark uint32) error {
	if b.closed.Load() {
		return nil
	}
	b.slotsMu.RLock()
	var s0 conn.Bind
	if len(b.slots) > 0 {
		s0 = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if s0 == nil {
		return nil
	}
	return s0.SetMark(mark)
}

func (b *mciMultiBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.slotsMu.RLock()
	var s0 conn.Bind
	if !b.closed.Load() && len(b.slots) > 0 {
		s0 = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if s0 == nil {
		return nil, errors.New("no open udp slots")
	}
	return s0.ParseEndpoint(s)
}

func (b *mciMultiBind) BatchSize() int {
	b.slotsMu.RLock()
	var s0 conn.Bind
	if !b.closed.Load() && len(b.slots) > 0 {
		s0 = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if s0 == nil {
		return 1
	}
	return s0.BatchSize()
}

func buildMciQuicInitialDecoy(size int) []byte {
	if size < 64 {
		size = 64
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xc3
	pkt[1] = 0x00
	pkt[2] = 0x00
	pkt[3] = 0x00
	pkt[4] = 0x01
	pkt[5] = 0x08
	pkt[14] = 0x08
	pkt[23] = 0x00
	return pkt
}

func buildAetherQuicV2BaitDecoy(size int) []byte {
	if size < 1200 {
		size = 1200
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xc0 | (pkt[0] & 0x0f)
	pkt[1] = 0x6b
	pkt[2] = 0x33
	pkt[3] = 0x43
	pkt[4] = 0xcf
	pkt[5] = 0x08
	pkt[14] = 0x08
	return pkt
}

func buildMciQuicShortDecoy(size int) []byte {
	if size < 48 {
		size = 48
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0x43 | (pkt[0] & 0x3b)
	return pkt
}

func buildMciStunDecoy(size int) []byte {
	if size < 36 {
		size = 36
	}
	if size%4 != 0 {
		size += 4 - (size % 4)
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0x00
	pkt[1] = 0x01
	attrLen := uint16(size - 20)
	binary.BigEndian.PutUint16(pkt[2:4], attrLen)
	pkt[4] = 0x21
	pkt[5] = 0x12
	pkt[6] = 0xa4
	pkt[7] = 0x42
	if attrLen >= 4 {
		binary.BigEndian.PutUint16(pkt[20:22], 0x8022)
		binary.BigEndian.PutUint16(pkt[22:24], attrLen-4)
	}
	return pkt
}

func buildMciDnsDecoy() []byte {
	pkt := []byte{
		0x3a, 0x7c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'w', 'w', 'w', 0x0a, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	pkt[0] = id[0]
	pkt[1] = id[1]
	return pkt
}

func buildAetherCrLfDecoy() []byte {
	ts := time.Now().Unix()
	var buf [12]byte
	binary.BigEndian.PutUint64(buf[4:], uint64(ts))
	buf[0] = '\r'
	buf[1] = '\n'
	buf[2] = 'C'
	buf[3] = 'F'
	return buf[:]
}

func buildAetherHttpPostDecoy() []byte {
	return []byte("POST /submit HTTP/1.1\r\nHost: www.cloudflare.com\r\nContent-Length: 0\r\n\r\n")
}

func buildAetherNoizeMimicryPackets() [][]byte {
	return [][]byte{
		buildAetherCrLfDecoy(),
		buildAetherHttpPostDecoy(),
		buildMciStunDecoy(48 + int(mciRandByte()%24)),
		buildMciDnsDecoy(),
		buildMciQuicInitialDecoy(256 + int(mciRandByte()%128)),
		buildMciQuicShortDecoy(72 + int(mciRandByte()%48)),
	}
}

func (b *mciMultiBind) emitDecoyBurstAsync(slot conn.Bind, ep conn.Endpoint) {
	if b.closed.Load() || slot == nil || ep == nil || !b.sendDecoys {
		return
	}
	if !b.decoyActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		defer b.decoyActive.Store(false)
		for _, pkt := range buildAetherNoizeMimicryPackets() {
			if b.closed.Load() {
				return
			}
			_ = slot.Send([][]byte{pkt}, ep)
			time.Sleep(time.Duration(2+int(mciRandByte()%6)) * time.Millisecond)
		}
	}()
}

func (b *mciMultiBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() || ep == nil || len(bufs) == 0 {
		return nil
	}

	b.slotsMu.RLock()
	var activeSlot conn.Bind
	if !b.closed.Load() && len(b.slots) > 0 {
		activeSlot = b.slots[0]
	}
	b.slotsMu.RUnlock()

	if activeSlot == nil || b.closed.Load() {
		return nil
	}

	isHandshakeInit := false
	for _, p := range bufs {
		if len(p) >= 4 && p[0] == 1 {
			isHandshakeInit = true
			break
		}
	}
	if isHandshakeInit && b.sendDecoys {
		b.emitDecoyBurstAsync(activeSlot, ep)
	}

	outBufs := bufs
	if (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0 {
		outBufs = make([][]byte, len(bufs))
		for i, p := range bufs {
			if len(p) >= 4 {
				cp := append([]byte(nil), p...)
				cp[1] = b.reserved[0]
				cp[2] = b.reserved[1]
				cp[3] = b.reserved[2]
				outBufs[i] = cp
			} else {
				outBufs[i] = p
			}
		}
	}

	return activeSlot.Send(outBufs, ep)
}

func probeMciHTTPData(ctx context.Context, tnet *netstack.Net) error {
	if tnet == nil {
		return errors.New("nil netstack")
	}
	c, dErr := tnet.DialContext(ctx, "tcp", "1.1.1.1:443")
	if dErr == nil {
		tConn := tls.Client(c, &tls.Config{
			ServerName:         "cloudflare-dns.com",
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		if hErr := tConn.HandshakeContext(ctx); hErr == nil {
			dl := time.Now().Add(3800 * time.Millisecond)
			if ctxDl, ok := ctx.Deadline(); ok && ctxDl.Before(dl) {
				dl = ctxDl
			}
			_ = tConn.SetDeadline(dl)
			req := "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"
			if _, wErr := tConn.Write([]byte(req)); wErr == nil {
				var rbuf [128]byte
				if rn, _ := tConn.Read(rbuf[:]); rn > 0 && bytes.Contains(rbuf[:rn], []byte("HTTP/")) {
					_ = tConn.Close()
					return nil
				}
			}
		}
		_ = tConn.Close()
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	c2, dErr2 := tnet.DialContext(ctx, "tcp", "1.0.0.1:80")
	if dErr2 != nil {
		if dErr != nil {
			return dErr
		}
		return dErr2
	}
	defer c2.Close()
	if ctxDl, ok := ctx.Deadline(); ok {
		_ = c2.SetDeadline(ctxDl)
	} else {
		_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
	}
	httpReq := "HEAD /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n"
	if _, wErr := c2.Write([]byte(httpReq)); wErr != nil {
		return wErr
	}
	var head [16]byte
	if rn, rErr := c2.Read(head[:]); rErr != nil || rn < 8 || !bytes.HasPrefix(head[:rn], []byte("HTTP/")) {
		return errors.New("mci http probe invalid response")
	}
	return nil
}

type mciSpeedProbeTarget struct {
	addr string
	sni  string
	path string
	host string
}

var mciSpeedProbeTargets = []mciSpeedProbeTarget{
	{"104.16.123.96:443", "speed.cloudflare.com", "/__down?bytes=81920", "speed.cloudflare.com"},
	{"104.16.124.96:443", "speed.cloudflare.com", "/__down?bytes=81920", "speed.cloudflare.com"},
	{"162.159.135.42:443", "speed.cloudflare.com", "/__down?bytes=81920", "speed.cloudflare.com"},
}

func measureMciConnSpeed(ctx context.Context, raw net.Conn, pr mciSpeedProbeTarget, minBytes int, minTrailingBps int64) (int64, error) {
	if minBytes <= 0 {
		minBytes = mciProbeTargetBytes
	}
	tConn := tls.Client(raw, &tls.Config{
		ServerName:         pr.sni,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	})
	if hErr := tConn.HandshakeContext(ctx); hErr != nil {
		_ = tConn.Close()
		return 0, hErr
	}
	dl := time.Now().Add(4200 * time.Millisecond)
	if ctxDl, ok := ctx.Deadline(); ok && ctxDl.Before(dl) {
		dl = ctxDl
	}
	_ = tConn.SetDeadline(dl)

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36\r\nConnection: close\r\n\r\n", pr.path, pr.host)
	reqStart := time.Now()
	if _, wErr := tConn.Write([]byte(req)); wErr != nil {
		_ = tConn.Close()
		return 0, wErr
	}

	warmupCutoff := mciProbeWarmupBytes
	if minBytes <= warmupCutoff+4096 {
		warmupCutoff = minBytes / 3
	}

	buf := make([]byte, 8192)
	total := 0
	sawHTTP := false
	var tWarmup time.Time
	for {
		n, rErr := tConn.Read(buf)
		if n > 0 {
			if !sawHTTP && bytes.Contains(buf[:n], []byte("HTTP/")) {
				sawHTTP = true
			}
			total += n
			if sawHTTP && tWarmup.IsZero() && total >= warmupCutoff {
				tWarmup = time.Now()
			}
			if sawHTTP && !tWarmup.IsZero() && total > warmupCutoff && minTrailingBps > 0 {
				elapsedWarm := time.Since(tWarmup)
				if elapsedWarm >= 1800*time.Millisecond {
					curRate := int64(float64(total-warmupCutoff) / elapsedWarm.Seconds())
					if curRate < minTrailingBps/2 {
						_ = tConn.Close()
						return curRate, fmt.Errorf("mci early carrier throttle (%d B/s < %d B/s)", curRate, minTrailingBps)
					}
				}
			}
			if sawHTTP && total >= minBytes {
				_ = tConn.Close()
				totalDur := time.Since(reqStart).Seconds()
				if totalDur < 0.05 {
					totalDur = 0.05
				}
				overallBps := int64(float64(total) / totalDur)
				bps := overallBps
				if !tWarmup.IsZero() && total > warmupCutoff {
					trailDur := time.Since(tWarmup).Seconds()
					if trailDur < 0.03 {
						trailDur = 0.03
					}
					trailBps := int64(float64(total-warmupCutoff) / trailDur)
					if trailBps < bps {
						bps = trailBps
					}
				}
				if minTrailingBps > 0 && bps < minTrailingBps {
					return bps, fmt.Errorf("mci throttled after burst (%d B/s < %d B/s)", bps, minTrailingBps)
				}
				return bps, nil
			}
		}
		if rErr != nil {
			break
		}
	}
	_ = tConn.Close()
	return 0, fmt.Errorf("mci speed probe incomplete (%d/%d bytes)", total, minBytes)
}

func probeMciNetstackSpeed(ctx context.Context, tnet *netstack.Net, minBytes int, minTrailingBps int64) (int64, error) {
	if tnet == nil {
		return 0, errors.New("nil netstack")
	}
	var lastErr error
	for idx, pr := range mciSpeedProbeTargets {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		subCtx, subCancel := context.WithTimeout(ctx, 2800*time.Millisecond)
		if idx == len(mciSpeedProbeTargets)-1 {
			subCancel()
			subCtx, subCancel = context.WithTimeout(ctx, 3500*time.Millisecond)
		}
		c, dErr := tnet.DialContext(subCtx, "tcp", pr.addr)
		if dErr != nil {
			subCancel()
			lastErr = dErr
			continue
		}
		bps, err := measureMciConnSpeed(subCtx, c, pr, minBytes, minTrailingBps)
		subCancel()
		if err == nil {
			return bps, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("mci netstack speed check failed")
	}
	return 0, lastErr
}

func (e *Engine) probeMciWarpEndpointWithSpeed(
	ctx context.Context,
	ep string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	sendDecoys bool,
	requireThroughput bool,
) (*warpProbeWin, int64, error) {
	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		e.mciNetMTU(),
	)
	if err != nil {
		return nil, 0, err
	}

	bind := newMciMultiBind(reservedBytes, sendDecoys)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=15\n",
		privHex,
		peerHex,
		ep,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, 0, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, 0, err
	}

	type probeRes struct {
		bps int64
		err error
	}
	probeDone := make(chan probeRes, 1)
	go func() {
		defer func() { _ = recover() }()
		if requireThroughput {
			bps, sErr := probeMciNetstackSpeed(ctx, tnet, mciProbeTargetBytes, mciMinSustainedBps)
			probeDone <- probeRes{bps: bps, err: sErr}
		} else {
			probeDone <- probeRes{bps: 0, err: probeMciHTTPData(ctx, tnet)}
		}
	}()

	select {
	case res := <-probeDone:
		if res.err == nil {
			return &warpProbeWin{ep: ep, dev: dev, net: tnet}, res.bps, nil
		}
		dev.Close()
		return nil, 0, res.err
	case <-ctx.Done():
		dev.Close()
		return nil, 0, ctx.Err()
	}
}

type mciSwarmLeg struct {
	id               string
	kind             string // "masque" | "wg"
	subProto         string // "h2" | "h3" for masque legs
	ep               string
	dev              *device.Device
	masqueClose      func()
	net              *netstack.Net
	cancel           context.CancelFunc
	createdAt        time.Time
	lastSpeedBps     atomic.Int64
	lastHealthyNano  atomic.Int64
	penaltyUntilNano atomic.Int64
	activeConns      atomic.Int32
	consecutiveFails atomic.Int32
	retired          atomic.Bool
	closedOnce       sync.Once
}

func (l *mciSwarmLeg) touchHealthy() {
	if l != nil {
		l.lastHealthyNano.Store(time.Now().UnixNano())
	}
}

func (l *mciSwarmLeg) closeNow() {
	if l == nil {
		return
	}
	l.retired.Store(true)
	l.closedOnce.Do(func() {
		if l.dev != nil {
			l.dev.Close()
		}
		if l.masqueClose != nil {
			l.masqueClose()
		}
		if l.cancel != nil {
			l.cancel()
		}
	})
}

func (l *mciSwarmLeg) dialTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	if l == nil || l.retired.Load() || l.net == nil {
		return nil, errors.New("aether leg unavailable")
	}
	c, err := l.net.DialContext(ctx, "tcp", targetAddr)
	if err == nil {
		l.touchHealthy()
	}
	return c, err
}

func (l *mciSwarmLeg) isHealthyNow() bool {
	if l == nil || l.retired.Load() {
		return false
	}
	return time.Now().UnixNano() >= l.penaltyUntilNano.Load()
}

func (l *mciSwarmLeg) penalize(dur time.Duration) {
	if l == nil {
		return
	}
	l.penaltyUntilNano.Store(time.Now().Add(dur).UnixNano())
}

func evaluateMciStreamTrickle(txBytes, rxBytes int64, txAge time.Duration, winRx int64, winAge time.Duration) bool {
	if txBytes >= 12288 && rxBytes < 512 && txAge > 3500*time.Millisecond {
		return true
	}
	if winRx >= 4096 && winAge >= 3200*time.Millisecond {
		bps := (winRx * int64(time.Second)) / int64(winAge)
		if bps < 6144 {
			return true
		}
	}
	return false
}

type mciTrackedConn struct {
	net.Conn
	leg          *mciSwarmLeg
	eng          *Engine
	txBytes      atomic.Int64
	rxBytes      atomic.Int64
	firstTxNano  atomic.Int64
	winStartNano atomic.Int64
	winRxBytes   atomic.Int64
	lastRxNano   atomic.Int64
	stalledOnce  atomic.Bool
	closeOnce    sync.Once
}

func (c *mciTrackedConn) triggerLegDemotion() {
	if c.stalledOnce.CompareAndSwap(false, true) && c.leg != nil {
		c.leg.penalize(20 * time.Second)
		if c.eng != nil {
			c.eng.triggerMciStall()
		}
	}
}

func (c *mciTrackedConn) Write(p []byte) (int, error) {
	if len(p) > 0 {
		now := time.Now().UnixNano()
		c.firstTxNano.CompareAndSwap(0, now)
		tx := c.txBytes.Add(int64(len(p)))
		rx := c.rxBytes.Load()
		ft := c.firstTxNano.Load()
		txAge := time.Duration(0)
		if ft > 0 && now > ft {
			txAge = time.Duration(now - ft)
		}
		ws := c.winStartNano.Load()
		winAge := time.Duration(0)
		if ws > 0 && now > ws {
			winAge = time.Duration(now - ws)
		}
		if evaluateMciStreamTrickle(tx, rx, txAge, c.winRxBytes.Load(), winAge) {
			c.triggerLegDemotion()
		}
	}
	return c.Conn.Write(p)
}

func (c *mciTrackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		now := time.Now().UnixNano()
		rx := c.rxBytes.Add(int64(n))
		prev := c.lastRxNano.Swap(now)
		throttled := false
		if prev == 0 || now-prev > int64(2*time.Second) {
			c.winStartNano.Store(now)
			c.winRxBytes.Store(int64(n))
		} else {
			winRx := c.winRxBytes.Add(int64(n))
			ws := c.winStartNano.Load()
			if ws > 0 && now > ws {
				winAge := time.Duration(now - ws)
				if evaluateMciStreamTrickle(c.txBytes.Load(), rx, 0, winRx, winAge) {
					throttled = true
					c.triggerLegDemotion()
				}
			}
		}
		if !throttled && c.leg != nil && !c.stalledOnce.Load() {
			c.leg.lastHealthyNano.Store(now)
		}
	}
	return n, err
}

func (c *mciTrackedConn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return nil
}

func (c *mciTrackedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.Close()
		if c.leg != nil {
			rem := c.leg.activeConns.Add(-1)
			if rem <= 0 && c.leg.retired.Load() {
				c.leg.closeNow()
			}
		}
	})
	return err
}

func (e *Engine) triggerMciStall() {
	if e.mciStallSig == nil {
		return
	}
	select {
	case e.mciStallSig <- struct{}{}:
	default:
	}
}

func (e *Engine) addMciSwarmLeg(leg *mciSwarmLeg) {
	if leg == nil {
		return
	}
	e.mciSwarmMu.Lock()
	if !e.running.Load() {
		e.mciSwarmMu.Unlock()
		leg.closeNow()
		return
	}
	e.mciLegs = append(e.mciLegs, leg)
	e.mciSwarmMu.Unlock()

	if leg.net != nil {
		e.warpMu.Lock()
		e.wgNet = leg.net
		e.warpMu.Unlock()
		if leg.ep != "" {
			e.activeWarpEP.Store(leg.ep)
		}
	}
	e.refreshMciConnectedBanner()
}

func (e *Engine) retireMciLeg(leg *mciSwarmLeg) {
	if leg == nil {
		return
	}
	leg.retired.Store(true)

	e.mciSwarmMu.Lock()
	kept := make([]*mciSwarmLeg, 0, len(e.mciLegs))
	for _, cur := range e.mciLegs {
		if cur != leg {
			kept = append(kept, cur)
		}
	}
	e.mciLegs = kept
	var replacementWg *netstack.Net
	for _, cur := range kept {
		if cur.kind == "masque" && cur.net != nil {
			replacementWg = cur.net
			break
		}
	}
	if replacementWg == nil {
		for _, cur := range kept {
			if cur.net != nil {
				replacementWg = cur.net
				break
			}
		}
	}
	e.mciSwarmMu.Unlock()

	e.warpMu.Lock()
	e.wgNet = replacementWg
	e.warpMu.Unlock()

	if leg.activeConns.Load() <= 0 {
		leg.closeNow()
	} else {
		time.AfterFunc(45*time.Second, leg.closeNow)
	}
}

func (e *Engine) closeAllMciLegs() {
	e.mciSwarmMu.Lock()
	legs := e.mciLegs
	e.mciLegs = nil
	e.mciSwarmMu.Unlock()
	for _, leg := range legs {
		leg.closeNow()
	}
}

func (e *Engine) getOrderedMciLegs() []*mciSwarmLeg {
	e.mciSwarmMu.Lock()
	if len(e.mciLegs) == 0 {
		e.mciSwarmMu.Unlock()
		return nil
	}
	snap := make([]*mciSwarmLeg, len(e.mciLegs))
	copy(snap, e.mciLegs)
	e.mciSwarmMu.Unlock()

	masqueHealthy := make([]*mciSwarmLeg, 0, len(snap))
	wgHealthy := make([]*mciSwarmLeg, 0, len(snap))
	penalized := make([]*mciSwarmLeg, 0, len(snap))
	for _, l := range snap {
		if l.retired.Load() {
			continue
		}
		if !l.isHealthyNow() {
			penalized = append(penalized, l)
			continue
		}
		if l.kind == "masque" {
			masqueHealthy = append(masqueHealthy, l)
		} else {
			wgHealthy = append(wgHealthy, l)
		}
	}

	rr := int(e.mciRR.Add(1) - 1)
	if len(masqueHealthy) > 1 {
		start := rr % len(masqueHealthy)
		rotated := make([]*mciSwarmLeg, len(masqueHealthy))
		for i := range masqueHealthy {
			rotated[i] = masqueHealthy[(start+i)%len(masqueHealthy)]
		}
		sort.SliceStable(rotated, func(i, j int) bool {
			ci, cj := rotated[i].activeConns.Load(), rotated[j].activeConns.Load()
			if ci != cj {
				return ci < cj
			}
			return rotated[i].lastSpeedBps.Load() > rotated[j].lastSpeedBps.Load()
		})
		masqueHealthy = rotated
	}
	if len(wgHealthy) > 1 {
		start := rr % len(wgHealthy)
		rotatedWg := make([]*mciSwarmLeg, len(wgHealthy))
		for i := range wgHealthy {
			rotatedWg[i] = wgHealthy[(start+i)%len(wgHealthy)]
		}
		wgHealthy = rotatedWg
	}

	out := make([]*mciSwarmLeg, 0, len(masqueHealthy)+len(wgHealthy)+len(penalized))
	out = append(out, masqueHealthy...)
	out = append(out, wgHealthy...)
	out = append(out, penalized...)
	return out
}

func (e *Engine) getActiveMciWgNet() *netstack.Net {
	for _, leg := range e.getOrderedMciLegs() {
		if leg.net != nil && leg.isHealthyNow() {
			return leg.net
		}
	}
	return e.getWgNet()
}

func (e *Engine) hasTcpOnlyActiveMasqueLeg() bool {
	legs := e.snapshotMciLegs()
	if len(legs) == 0 {
		return false
	}
	hasH2 := false
	hasH3OrWg := false
	for _, l := range legs {
		if l == nil || l.retired.Load() {
			continue
		}
		if l.kind == "wg" || (l.kind == "masque" && l.subProto == "h3") {
			hasH3OrWg = true
		} else if l.kind == "masque" {
			hasH2 = true
		}
	}
	return hasH2 && !hasH3OrWg
}

func (e *Engine) snapshotMciLegs() []*mciSwarmLeg {
	e.mciSwarmMu.Lock()
	defer e.mciSwarmMu.Unlock()
	out := make([]*mciSwarmLeg, len(e.mciLegs))
	copy(out, e.mciLegs)
	return out
}

func (e *Engine) refreshMciConnectedBanner() {
	legs := e.snapshotMciLegs()
	if len(legs) == 0 {
		return
	}
	h2Cnt := 0
	h3Cnt := 0
	wgCnt := 0
	bestBps := int64(0)
	firstEp := ""
	for _, l := range legs {
		if l.retired.Load() {
			continue
		}
		if l.kind == "masque" {
			if l.subProto == "h3" {
				h3Cnt++
			} else {
				h2Cnt++
			}
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
		} else if l.kind == "wg" {
			wgCnt++
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
		}
		if spd := l.lastSpeedBps.Load(); spd > bestBps {
			bestBps = spd
		}
	}
	if firstEp != "" {
		e.activeWarpEP.Store(firstEp)
	} else {
		e.activeWarpEP.Store("")
	}
	masqueCnt := h2Cnt + h3Cnt
	masqueProtoLabel := "MASQUE H2"
	if h3Cnt > 0 && h2Cnt > 0 {
		masqueProtoLabel = "MASQUE H3+H2"
	} else if h3Cnt > 0 {
		masqueProtoLabel = "MASQUE H3"
	}

	protoTag := ""
	switch strings.ToLower(strings.TrimSpace(e.profile.AetherProto)) {
	case "warp-in-masque":
		protoTag = "Gool WG-in-MASQUE"
	case "warp-in-warp":
		protoTag = "Gool WG-in-WG"
	case "masque-in-masque":
		protoTag = "Gool MASQUE²"
	}

	modeTitle := "خودکار"
	switch strings.ToLower(strings.TrimSpace(e.profile.Regime)) {
	case "auto":
		modeTitle = "خودکار"
	case "normal":
		modeTitle = "عادی"
	case "severe":
		modeTitle = "شدید"
	case "blackout":
		modeTitle = "ملی / بحرانی"
	case "masque", "mci":
		modeTitle = "MASQUE"
	case "extreme":
		modeTitle = "فیلترینگ شدید"
	}

	if protoTag != "" {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s (%s)", modeTitle, protoTag, firstEp), true)
	} else if masqueCnt >= 2 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · چندمسیره (%d MASQUE + WG)", modeTitle, masqueCnt), true)
	} else if masqueCnt >= 2 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s چندمسیره (%d کانال)", modeTitle, masqueProtoLabel, masqueCnt), true)
	} else if masqueCnt == 1 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s + WireGuard (%s)", modeTitle, masqueProtoLabel, firstEp), true)
	} else if masqueCnt == 1 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s (%s)", modeTitle, masqueProtoLabel, firstEp), true)
	} else if wgCnt >= 2 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · چندمسیره (%d WireGuard)", modeTitle, wgCnt), true)
	} else if firstEp != "" {
		if bestBps > 0 {
			e.markConnected(fmt.Sprintf("Aether %s متصل (%s · %d KB/s)", modeTitle, firstEp, bestBps/1024), true)
		} else {
			e.markConnected(fmt.Sprintf("Aether %s متصل (%s)", modeTitle, firstEp), true)
		}
	} else {
		e.markConnected(fmt.Sprintf("Aether %s متصل", modeTitle), true)
	}
}

func (e *Engine) handleMciWarpStream(conn net.Conn, targetAddr string) {
	legs := e.getOrderedMciLegs()
	var remote net.Conn
	var usedLeg *mciSwarmLeg

	for idx, leg := range legs {
		if idx >= 3 || !e.running.Load() {
			break
		}
		ctx, cancel := e.contextWithStopTimeout(7 * time.Second)
		c, err := leg.dialTarget(ctx, targetAddr)
		cancel()
		if err == nil && c != nil {
			remote = c
			usedLeg = leg
			leg.consecutiveFails.Store(0)
			break
		}
		failThreshold := int32(2)
		if e.isChildUpstream {
			failThreshold = 6
		}
		if fails := leg.consecutiveFails.Add(1); fails >= failThreshold {
			leg.penalize(15 * time.Second)
			e.triggerMciStall()
		}
	}

	if remote == nil && e.running.Load() {
		if curNet := e.getWgNet(); curNet != nil && e.warpReady.Load() {
			ctx, cancel := e.contextWithStopTimeout(9 * time.Second)
			wgConn, err := curNet.DialContext(ctx, "tcp", targetAddr)
			cancel()
			if err == nil {
				remote = wgConn
			}
		}
	}

	if remote == nil {
		replySocks5Outcome(conn, 0x04)
		return
	}

	var wrapped net.Conn = remote
	if usedLeg != nil {
		usedLeg.activeConns.Add(1)
		wrapped = &mciTrackedConn{Conn: remote, leg: usedLeg, eng: e}
	}
	defer wrapped.Close()

	replySocks5Outcome(conn, 0x00)
	if fErr := flushPeekedToRemote(conn, wrapped); fErr != nil {
		return
	}
	e.pipeMciBidirectional(conn, wrapped)
}

func (e *Engine) pipeMciBidirectional(client net.Conn, remote net.Conn) {
	tuneTcpConnForSpeed(client)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		n, _ := io.CopyBuffer(remote, client, *bp)
		e.bytesUp.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		if wc, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = remote.SetReadDeadline(time.Now().Add(4 * time.Second))
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		bp := socksCopyBufPool.Get().(*[]byte)
		defer socksCopyBufPool.Put(bp)
		n, _ := io.CopyBuffer(client, remote, *bp)
		e.bytesDown.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		if wc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
}

type mciMasqueIdentity struct {
	clientCert    tls.Certificate
	serverPub     *ecdsa.PublicKey
	localIPv4     netip.Addr
	endpoints     []string
	ipv6Endpoints []string
}

func appendMciVarint(b []byte, v uint64) []byte {
	switch {
	case v <= 0x3f:
		return append(b, byte(v))
	case v <= 0x3fff:
		return append(b, byte(0x40|(v>>8)), byte(v))
	case v <= 0x3fffffff:
		return append(b, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b,
			byte(0xc0|(v>>56)),
			byte(v>>48),
			byte(v>>40),
			byte(v>>32),
			byte(v>>24),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		)
	}
}

func parseMciVarint(buf []byte) (val uint64, n int, ok bool) {
	if len(buf) == 0 {
		return 0, 0, false
	}
	n = 1 << (buf[0] >> 6)
	if len(buf) < n {
		return 0, 0, false
	}
	val = uint64(buf[0] & 0x3f)
	for i := 1; i < n; i++ {
		val = (val << 8) | uint64(buf[i])
	}
	return val, n, true
}

func parseMciCapsule(buf []byte) (capsuleType uint64, payload []byte, consumed int, ok bool, err error) {
	capsuleType, typeLen, okType := parseMciVarint(buf)
	if !okType {
		return 0, nil, 0, false, nil
	}
	payloadLen, lenBytes, okLen := parseMciVarint(buf[typeLen:])
	if !okLen {
		return 0, nil, 0, false, nil
	}
	if payloadLen > 65536 {
		return 0, nil, 0, false, errors.New("masque capsule too large")
	}
	headerLen := typeLen + lenBytes
	totalLen := headerLen + int(payloadLen)
	if len(buf) < totalLen {
		return 0, nil, 0, false, nil
	}
	return capsuleType, buf[headerLen:totalLen], totalLen, true, nil
}

func buildMciDatagramCapsule(ipPkt []byte) []byte {
	frame := make([]byte, 0, 4+len(ipPkt))
	frame = appendMciVarint(frame, 0)
	frame = appendMciVarint(frame, uint64(len(ipPkt)))
	frame = append(frame, ipPkt...)
	return frame
}

func appendMciDatagramCapsule(out []byte, ipPkt []byte) []byte {
	out = appendMciVarint(out, 0)
	out = appendMciVarint(out, uint64(len(ipPkt)))
	return append(out, ipPkt...)
}

func stripMciDatagramContext(payload []byte) ([]byte, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	if ctxID, n, ok := parseMciVarint(payload); ok && ctxID == 0 {
		inner := payload[n:]
		if len(inner) >= 20 {
			ver := inner[0] >> 4
			if ver == 4 || ver == 6 {
				return inner, true
			}
		}
	}
	if len(payload) >= 20 {
		ver := payload[0] >> 4
		if ver == 4 || ver == 6 {
			return payload, true
		}
	}
	return nil, false
}

func generateMciMasqueClientCert() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 120)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil || serial.Sign() <= 0 {
		serial = big.NewInt(time.Now().UnixNano())
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "consumer-masque.cloudflareclient.com"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}
	return cert, base64.StdEncoding.EncodeToString(spkiDER), nil
}

func decodeMciServerECDSAPubKey(pemStr string) *ecdsa.PublicKey {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil
	}
	return ecPub
}

// mciCapsulePipe provides a non-blocking buffered byte pipe for RFC 9484 CONNECT-IP capsules.
type mciCapsulePipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newMciCapsulePipe() *mciCapsulePipe {
	p := &mciCapsulePipe{buf: make([]byte, 0, 64*1024)}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *mciCapsulePipe) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) >= 256*1024 && !p.closed {
		p.cond.Wait()
	}
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	p.buf = append(p.buf, data...)
	p.cond.Signal()
	return len(data), nil
}

func (p *mciCapsulePipe) Read(out []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && !p.closed {
		p.cond.Wait()
	}
	if len(p.buf) == 0 && p.closed {
		return 0, io.EOF
	}
	n := copy(out, p.buf)
	if n == len(p.buf) {
		p.buf = p.buf[:0]
	} else {
		copy(p.buf, p.buf[n:])
		p.buf = p.buf[:len(p.buf)-n]
	}
	p.cond.Broadcast()
	return n, nil
}

func (p *mciCapsulePipe) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.cond.Broadcast()
	}
	p.mu.Unlock()
	return nil
}

// buildMciMasqueCandidateList places explicit user/saved preferences first ONLY when specified,
// then interleaves diverse clean Cloudflare subnets across ports 443, 8443, 4443, 8095.
func buildMciMasqueCandidateList(enrolledHost string, preferred ...string) []string {
	ports := []string{"443", "8443", "4443", "8095"}
	hosts := make([]string, 0, len(mciMasqueSubnets)+4)
	seenHost := make(map[string]bool, len(mciMasqueSubnets)+4)
	addHost := func(h string) {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean != "" && !seenHost[clean] {
			seenHost[clean] = true
			hosts = append(hosts, clean)
		}
	}

	seenEp := make(map[string]bool, 40)
	out := make([]string, 0, 40)
	addEp := func(ep string) {
		norm := normalizeAetherMaskEndpoint(ep)
		if norm != "" && !seenEp[norm] {
			seenEp[norm] = true
			out = append(out, norm)
		}
	}

	for _, rawPref := range preferred {
		trimmed := strings.TrimSpace(rawPref)
		if trimmed == "" {
			continue
		}
		normPref := normalizeAetherMaskEndpoint(trimmed)
		if normPref != "" {
			if h, _, err := net.SplitHostPort(normPref); err == nil && h != "" {
				addHost(h)
			}
			addEp(normPref)
		}
	}

	for _, subHost := range mciMasqueSubnets {
		addHost(subHost)
	}
	addHost(enrolledHost)

	for pi, port := range ports {
		for hi := range hosts {
			h := hosts[(hi+pi)%len(hosts)]
			addEp(net.JoinHostPort(h, port))
		}
	}
	for _, ep := range mciMasqueEndpoints {
		addEp(ep)
	}
	return out
}

// enrollMciMasqueIdentity races all Cloudflare MASQUE registration URLs concurrently
// so blocked/throttled endpoints never stall startup sequentially.
func enrollMciMasqueIdentity(ctx context.Context) (*mciMasqueIdentity, error) {
	return enrollMciMasqueIdentityWithDialer(ctx, nil)
}

func enrollMciMasqueIdentityWithDialer(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (*mciMasqueIdentity, error) {
	clientCert, spkiB64, err := generateMciMasqueClientCert()
	if err != nil {
		return nil, err
	}
	_, wgPubB64, err := GenerateX25519KeyPair()
	if err != nil {
		return nil, err
	}

	regBody, _ := json.Marshal(map[string]string{
		"key":           wgPubB64,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "PC",
		"serial_number": "",
		"locale":        "en_US",
	})
	patchBody, _ := json.Marshal(map[string]string{
		"key":         spkiB64,
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	})

	bases := []struct {
		baseURL  string
		hostHdr  string
		fragSize int
	}{
		{"https://104.24.4.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://104.18.0.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://162.159.199.186/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.183/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.2/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.111/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://188.114.97.3/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://api.cloudflareclient.com/v0a4471/reg", "api.cloudflareclient.com", 0},
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type enrollRes struct {
		id  *mciMasqueIdentity
		err error
	}
	resCh := make(chan enrollRes, len(bases))
	var wg sync.WaitGroup

	for _, att := range bases {
		wg.Add(1)
		go func(baseURL, hostHdr string, fragSize int) {
			defer func() { _ = recover() }()
			defer wg.Done()

			if raceCtx.Err() != nil {
				return
			}
			client := newCleanCloudflareHTTPClientWithDialer(fragSize, dialFn, hostHdr)
			req, reqErr := http.NewRequestWithContext(raceCtx, "POST", baseURL, bytes.NewReader(regBody))
			if reqErr != nil {
				resCh <- enrollRes{err: reqErr}
				return
			}
			req.Host = hostHdr
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			req.Header.Set("User-Agent", "WARP for Android")
			req.Header.Set("CF-Client-Version", "a-6.35-4471")

			resp, doErr := client.Do(req)
			if doErr != nil {
				resCh <- enrollRes{err: doErr}
				return
			}
			rawReg, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
				resCh <- enrollRes{err: fmt.Errorf("masque reg status %d", resp.StatusCode)}
				return
			}

			var regParsed struct {
				ID    string `json:"id"`
				Token string `json:"token"`
			}
			if jErr := json.Unmarshal(rawReg, &regParsed); jErr != nil || regParsed.ID == "" || regParsed.Token == "" {
				resCh <- enrollRes{err: errors.New("invalid masque reg payload")}
				return
			}

			patchReq, pReqErr := http.NewRequestWithContext(raceCtx, "PATCH", baseURL+"/"+regParsed.ID, bytes.NewReader(patchBody))
			if pReqErr != nil {
				resCh <- enrollRes{err: pReqErr}
				return
			}
			patchReq.Host = hostHdr
			patchReq.Header.Set("Content-Type", "application/json; charset=UTF-8")
			patchReq.Header.Set("User-Agent", "WARP for Android")
			patchReq.Header.Set("CF-Client-Version", "a-6.35-4471")
			patchReq.Header.Set("Authorization", "Bearer "+regParsed.Token)

			pResp, pErr := client.Do(patchReq)
			if pErr != nil {
				resCh <- enrollRes{err: pErr}
				return
			}
			rawPatch, pReadErr := io.ReadAll(io.LimitReader(pResp.Body, 65536))
			_ = pResp.Body.Close()
			if pResp.StatusCode < 200 || pResp.StatusCode >= 300 || pReadErr != nil {
				resCh <- enrollRes{err: fmt.Errorf("masque patch status %d", pResp.StatusCode)}
				return
			}

			var patchParsed struct {
				Config struct {
					Interface struct {
						Addresses struct {
							V4 string `json:"v4"`
						} `json:"addresses"`
					} `json:"interface"`
					Peers []struct {
						PublicKey string `json:"public_key"`
						Endpoint  struct {
							V4 string `json:"v4"`
							V6 string `json:"v6"`
						} `json:"endpoint"`
					} `json:"peers"`
				} `json:"config"`
			}
			if jErr := json.Unmarshal(rawPatch, &patchParsed); jErr != nil {
				resCh <- enrollRes{err: jErr}
				return
			}

			v4Str := strings.TrimSpace(strings.Split(patchParsed.Config.Interface.Addresses.V4, "/")[0])
			localV4, addrErr := netip.ParseAddr(v4Str)
			if addrErr != nil {
				localV4 = netip.MustParseAddr("172.16.0.2")
			}

			var serverPub *ecdsa.PublicKey
			enrolledHost := ""
			var enrolledV6 []string
			if len(patchParsed.Config.Peers) > 0 {
				serverPub = decodeMciServerECDSAPubKey(patchParsed.Config.Peers[0].PublicKey)
				epRaw := strings.TrimSpace(patchParsed.Config.Peers[0].Endpoint.V4)
				if h, _, splitErr := net.SplitHostPort(epRaw); splitErr == nil {
					enrolledHost = h
				} else if ip := net.ParseIP(epRaw); ip != nil {
					enrolledHost = ip.String()
				}
				epV6Raw := strings.TrimSpace(patchParsed.Config.Peers[0].Endpoint.V6)
				if epV6Raw != "" {
					if normV6 := normalizeAetherMaskEndpoint(epV6Raw); normV6 != "" && isIPv6MaskEndpoint(normV6) {
						enrolledV6 = append(enrolledV6, normV6)
					}
					h6 := strings.Trim(epV6Raw, "[]")
					if h, _, splitErr := net.SplitHostPort(epV6Raw); splitErr == nil {
						h6 = strings.Trim(h, "[]")
					}
					if ip6 := net.ParseIP(h6); ip6 != nil && ip6.To4() == nil {
						enrolledV6 = append(enrolledV6, net.JoinHostPort(ip6.String(), "443"))
					}
				}
			}

			resCh <- enrollRes{
				id: &mciMasqueIdentity{
					clientCert:    clientCert,
					serverPub:     serverPub,
					localIPv4:     localV4,
					endpoints:     buildMciMasqueCandidateList(enrolledHost),
					ipv6Endpoints: enrolledV6,
				},
			}
		}(att.baseURL, att.hostHdr, att.fragSize)
	}

	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(resCh)
	}()

	var lastErr error
	for {
		select {
		case res, ok := <-resCh:
			if !ok {
				if lastErr == nil {
					lastErr = errors.New("masque enrollment failed")
				}
				return nil, lastErr
			}
			if res.err == nil && res.id != nil {
				raceCancel()
				return res.id, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (e *Engine) getOrEnrollMciMasque(ctx context.Context) (*mciMasqueIdentity, error) {
	e.mciMasqueMu.Lock()
	cached := e.mciMasqueID
	e.mciMasqueMu.Unlock()
	if cached != nil {
		return cached, nil
	}
	id, err := enrollMciMasqueIdentity(ctx)
	if err != nil {
		return nil, err
	}
	e.mciMasqueMu.Lock()
	if e.mciMasqueID == nil {
		e.mciMasqueID = id
	} else {
		id = e.mciMasqueID
	}
	e.mciMasqueMu.Unlock()
	return id, nil
}

func (e *Engine) dialMciMasqueLeg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string) (*mciSwarmLeg, error) {
	return e.dialMciMasqueLegWithDialer(ctx, id, epAddr, legID, nil, e.mciNetMTU(), nil)
}

func (e *Engine) dialMciMasqueAutoLeg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string, plan aetherExecutionPlan) (*mciSwarmLeg, error) {
	if plan.PreferH3 && !plan.PreferH2 {
		return e.dialMciMasqueH3Leg(ctx, id, epAddr, legID)
	}
	if plan.PreferH2 && !plan.PreferH3 {
		return e.dialMciMasqueLeg(ctx, id, epAddr, legID)
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	winCh := make(chan *mciSwarmLeg, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		leg, err := e.dialMciMasqueH3Leg(raceCtx, id, epAddr, legID+"-h3")
		if err == nil && leg != nil {
			select {
			case winCh <- leg:
			default:
				leg.closeNow()
			}
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		leg, err := e.dialMciMasqueLeg(raceCtx, id, epAddr, legID+"-h2")
		if err == nil && leg != nil {
			select {
			case winCh <- leg:
			default:
				leg.closeNow()
			}
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(winCh)
	}()

	select {
	case leg, ok := <-winCh:
		if ok && leg != nil {
			cancel()
			go func() {
				defer func() { _ = recover() }()
				for extra := range winCh {
					if extra != nil {
						extra.closeNow()
					}
				}
			}()
			return leg, nil
		}
		return nil, errors.New("masque h3/h2 race failed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *Engine) dialMciMasqueH3Leg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string) (*mciSwarmLeg, error) {
	if id == nil {
		return nil, errors.New("nil masque identity")
	}
	localAddr := id.localIPv4
	if !localAddr.IsValid() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}
	mtu := e.mciNetMTU()

	rAddr, rErr := net.ResolveUDPAddr("udp", normalizeAetherMaskEndpoint(epAddr))
	if rErr != nil {
		return nil, rErr
	}
	udpNet := "udp4"
	if rAddr.IP != nil && rAddr.IP.To4() == nil {
		udpNet = "udp6"
	}
	udpConn, uErr := net.ListenUDP(udpNet, nil)
	if uErr != nil {
		return nil, uErr
	}
	_ = udpConn.SetReadBuffer(512 * 1024)
	_ = udpConn.SetWriteBuffer(512 * 1024)

	// CluvexStudio/Aether QUIC v2 version-negotiation bait + compact AetherNoize pre-handshake mimicry
	_, _ = udpConn.WriteToUDP(buildAetherQuicV2BaitDecoy(1200), rAddr)
	for _, mPkt := range buildAetherNoizeMimicryPackets() {
		_, _ = udpConn.WriteToUDP(mPkt, rAddr)
	}

	sniCands, isCustomSni := resolveAetherMasqueSniCandidates(e.profile.MasqueSni, e.profile.Sni)
	if len(sniCands) > 1 {
		sniCands = e.getRankedMasqueSnis(ctx, "h3", id, epAddr, sniCands)
	}
	startIdx := 0
	baseH3Tls := &tls.Config{
		Certificates:       []tls.Certificate{id.clientCert},
		ServerName:         sniCands[startIdx],
		NextProtos:         []string{"h3"},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, id.serverPub)
		},
	}

	qtr := &quic.Transport{
		Conn:               udpConn,
		ConnectionIDLength: 16,
	}
	quicConf := &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 15 * time.Second,
	}
	maxH3Tries := len(sniCands)
	if !isCustomSni && maxH3Tries > 5 {
		maxH3Tries = 5
	}
	var qConn *quic.Conn
	var qErr error
	for tryIdx := 0; tryIdx < maxH3Tries; tryIdx++ {
		if ctx.Err() != nil {
			break
		}
		candSni := sniCands[(startIdx+tryIdx)%len(sniCands)]
		tlsCfg := baseH3Tls.Clone()
		tlsCfg.ServerName = candSni
		qConn, qErr = qtr.Dial(ctx, rAddr, tlsCfg, quicConf)
		if qErr == nil {
			break
		}
	}
	if qErr != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, qErr
	}

	h3Tr := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
		AdditionalSettings: map[uint64]uint64{0x276: 1},
	}
	h3Conn := h3Tr.NewClientConn(qConn)

	select {
	case <-h3Conn.ReceivedSettings():
	case <-h3Conn.Context().Done():
		_ = qConn.CloseWithError(0, "settings failed")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, errors.New("masque h3 closed before settings")
	case <-ctx.Done():
		_ = qConn.CloseWithError(0, "timeout")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, ctx.Err()
	}
	if st := h3Conn.Settings(); st != nil && !st.EnableDatagrams {
		_ = qConn.CloseWithError(0, "datagrams disabled")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, errors.New("masque h3 server did not enable datagrams")
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	rstr, sErr := h3Conn.OpenRequestStream(streamCtx)
	if sErr != nil {
		streamCancel()
		_ = qConn.CloseWithError(0, "stream open fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, sErr
	}

	u, _ := url.Parse("https://cloudflareaccess.com/")
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "cf-connect-ip",
		Host:   "cloudflareaccess.com",
		URL:    u,
		Header: http.Header{
			"Capsule-Protocol": []string{"?1"},
			"User-Agent":       []string{""},
		},
	}
	if hErr := rstr.SendRequestHeader(req); hErr != nil {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "header fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, hErr
	}
	rsp, rspErr := rstr.ReadResponse()
	if rspErr != nil || rsp == nil || rsp.StatusCode < 200 || rsp.StatusCode >= 300 {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "connect rejected")
		_ = qtr.Close()
		_ = udpConn.Close()
		if rspErr != nil {
			return nil, rspErr
		}
		if rsp != nil {
			return nil, fmt.Errorf("masque h3 connect status %d", rsp.StatusCode)
		}
		return nil, errors.New("nil masque h3 response")
	}

	tunDev, tnet, tunErr := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if tunErr != nil {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "tun fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, tunErr
	}

	sessClosed := make(chan struct{})
	var closeOnce sync.Once
	closeSession := func() {
		closeOnce.Do(func() {
			close(sessClosed)
			streamCancel()
			_ = rstr.Close()
			_ = qConn.CloseWithError(0, "closed")
			_ = qtr.Close()
			_ = udpConn.Close()
			_ = tunDev.Close()
		})
	}

	go func() {
		defer func() { _ = recover() }()
		select {
		case <-e.stopCh:
			closeSession()
		case <-sessClosed:
		}
	}()

	// TX: Read packets from gVisor netstack -> prepend Context ID 0x00 -> SendDatagram
	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		pktBuf := make([]byte, mtu+128)
		bufs := [][]byte{pktBuf}
		sizes := make([]int, 1)
		for {
			n, rErr := tunDev.Read(bufs, sizes, 0)
			if rErr != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				dgram := make([]byte, 1+sizes[0])
				dgram[0] = 0x00
				copy(dgram[1:], pktBuf[:sizes[0]])
				if dErr := rstr.SendDatagram(dgram); dErr != nil {
					return
				}
			}
		}
	}()

	// RX: ReceiveDatagram -> strip Context ID 0x00 -> Write IP packet into gVisor netstack
	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		inBufs := make([][]byte, 1)
		for {
			dgram, dErr := rstr.ReceiveDatagram(streamCtx)
			if dErr != nil {
				return
			}
			if ipPkt, ok := stripMciDatagramContext(dgram); ok {
				inBufs[0] = ipPkt
				if _, wErr := tunDev.Write(inBufs, 0); wErr != nil {
					return
				}
			}
		}
	}()

	probeCtx, probeCancel := context.WithTimeout(ctx, 3200*time.Millisecond)
	pErr := probeMciHTTPData(probeCtx, tnet)
	probeCancel()
	if pErr != nil {
		closeSession()
		return nil, pErr
	}

	leg := &mciSwarmLeg{
		id:          legID,
		kind:        "masque",
		subProto:    "h3",
		ep:          rAddr.String(),
		net:         tnet,
		masqueClose: closeSession,
		createdAt:   time.Now(),
	}
	leg.lastSpeedBps.Store(192 * 1024)
	leg.touchHealthy()
	return leg, nil
}

func (e *Engine) dialMciMasqueLegWithDialer(
	ctx context.Context,
	id *mciMasqueIdentity,
	epAddr string,
	legID string,
	customDialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	mtuOverride int,
	extraClose func(),
) (*mciSwarmLeg, error) {
	if id == nil {
		return nil, errors.New("nil masque identity")
	}
	localAddr := id.localIPv4
	if !localAddr.IsValid() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}
	if mtuOverride <= 0 {
		mtuOverride = e.mciNetMTU()
	}

	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtuOverride,
	)
	if err != nil {
		return nil, err
	}

	var sniCands []string
	var isCustomSni bool
	startIdx := 0
	if customDialFn != nil {
		// Upstream proxy or outer MASQUE already exits Iran: never pollute Cloudflare MASQUE TLS
		// with upstream V2Ray node SNIs or .ir anti-DPI whitelist domains.
		seenSni := make(map[string]bool, 6)
		addCleanSni := func(s string) {
			clean := strings.TrimSpace(s)
			if clean == "" {
				return
			}
			lk := strings.ToLower(clean)
			if !seenSni[lk] {
				seenSni[lk] = true
				sniCands = append(sniCands, clean)
			}
		}
		if strings.TrimSpace(e.profile.MasqueSni) != "" {
			explicitCands, _ := resolveAetherMasqueSniCandidates(e.profile.MasqueSni, "")
			for _, cs := range explicitCands {
				addCleanSni(cs)
			}
			isCustomSni = true
		}
		addCleanSni(fallbackMasqueSni) // consumer-masque.cloudflareclient.com
		addCleanSni(defaultMasqueSni)  // www.cloudflare.com
		addCleanSni("cloudflareaccess.com")
		addCleanSni("zero-trust-client.cloudflareclient.com")
	} else {
		sniCands, isCustomSni = resolveAetherMasqueSniCandidates(e.profile.MasqueSni, e.profile.Sni)
		if len(sniCands) > 1 {
			sniCands = e.getRankedMasqueSnis(ctx, "h2", id, epAddr, sniCands)
		}
	}
	primarySni := sniCands[startIdx]
	baseTlsCfg := &tls.Config{
		Certificates:       []tls.Certificate{id.clientCert},
		ServerName:         primarySni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, id.serverPub)
		},
	}

	dialSingleTLS := func(dCtx context.Context, sni string, splitFrag bool) (net.Conn, net.Conn, error) {
		var rawConn net.Conn
		var dErr error
		if customDialFn != nil {
			rawConn, dErr = customDialFn(dCtx, "tcp", epAddr)
		} else {
			rawDialer := &net.Dialer{Timeout: 4200 * time.Millisecond}
			rawConn, dErr = rawDialer.DialContext(dCtx, "tcp", epAddr)
		}
		if dErr != nil {
			return nil, nil, dErr
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
			_ = tc.SetReadBuffer(512 * 1024)
			_ = tc.SetWriteBuffer(512 * 1024)
		}
		var baseConn net.Conn = rawConn
		if splitFrag && customDialFn == nil {
			baseConn = &mciFragmentingConn{
				Conn:           rawConn,
				fragMin:        32,
				fragMax:        64,
				maxFragWrites:  1,
				fragLimitBytes: 256,
				noDelay:        true,
			}
		}
		cfg := baseTlsCfg.Clone()
		cfg.ServerName = sni
		tConn := tls.Client(baseConn, cfg)
		if hErr := tConn.HandshakeContext(dCtx); hErr != nil {
			_ = rawConn.Close()
			return nil, nil, hErr
		}
		return tConn, rawConn, nil
	}

	var rawMu sync.Mutex
	var activeRaw net.Conn
	tr := &http2.Transport{
		DisableCompression: true,
		ReadIdleTimeout:    15 * time.Second,
		PingTimeout:        10 * time.Second,
		MaxHeaderListSize:  65536,
		DialTLSContext: func(dCtx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			maxTries := len(sniCands)
			if customDialFn != nil && maxTries > 3 {
				maxTries = 3
			} else if !isCustomSni && maxTries > 6 {
				maxTries = 6
			}
			var tConn, rawConn net.Conn
			var err error
			for tryIdx := 0; tryIdx < maxTries; tryIdx++ {
				if dCtx.Err() != nil {
					break
				}
				candSni := sniCands[(startIdx+tryIdx)%len(sniCands)]
				useFrag := customDialFn == nil && tryIdx > 0
				tConn, rawConn, err = dialSingleTLS(dCtx, candSni, useFrag)
				if err == nil {
					break
				}
			}
			if err != nil && customDialFn == nil && dCtx.Err() == nil {
				tConn, rawConn, err = dialSingleTLS(dCtx, primarySni, true)
			}
			if err != nil {
				return nil, err
			}
			rawMu.Lock()
			activeRaw = rawConn
			rawMu.Unlock()
			return tConn, nil
		},
	}

	pipe := newMciCapsulePipe()
	streamCtx, streamCancel := context.WithCancel(context.Background())
	req, reqErr := http.NewRequestWithContext(streamCtx, http.MethodConnect, "https://cloudflareaccess.com", pipe)
	if reqErr != nil {
		streamCancel()
		_ = pipe.Close()
		_ = tunDev.Close()
		return nil, reqErr
	}
	req.Host = "cloudflareaccess.com:443"
	req.ContentLength = -1
	req.Header = http.Header{
		"Cf-Connect-Proto": []string{"cf-connect-ip"},
		"Pq-Enabled":       []string{"false"},
		"User-Agent":       []string{""},
	}

	handshakeDone := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
		select {
		case <-ctx.Done():
			streamCancel()
		case <-e.stopCh:
			streamCancel()
		case <-handshakeDone:
		}
	}()

	h2Client := &http.Client{Transport: tr}
	rsp, doErr := h2Client.Do(req)
	close(handshakeDone)

	if doErr != nil || rsp == nil {
		streamCancel()
		_ = pipe.Close()
		rawMu.Lock()
		rc := activeRaw
		rawMu.Unlock()
		if rc != nil {
			_ = rc.Close()
		}
		tr.CloseIdleConnections()
		_ = tunDev.Close()
		if doErr == nil {
			return nil, errors.New("nil masque h2 response")
		}
		return nil, doErr
	}
	if rsp.StatusCode < 200 || rsp.StatusCode >= 300 {
		_ = rsp.Body.Close()
		streamCancel()
		_ = pipe.Close()
		rawMu.Lock()
		rc := activeRaw
		rawMu.Unlock()
		if rc != nil {
			_ = rc.Close()
		}
		tr.CloseIdleConnections()
		_ = tunDev.Close()
		return nil, fmt.Errorf("masque connect status %d", rsp.StatusCode)
	}

	sessClosed := make(chan struct{})
	var closeOnce sync.Once
	closeSession := func() {
		closeOnce.Do(func() {
			close(sessClosed)
			streamCancel()
			_ = pipe.Close()
			_ = rsp.Body.Close()
			rawMu.Lock()
			rc := activeRaw
			rawMu.Unlock()
			if rc != nil {
				_ = rc.Close()
			}
			tr.CloseIdleConnections()
			_ = tunDev.Close()
			if extraClose != nil {
				extraClose()
			}
		})
	}

	go func() {
		defer func() { _ = recover() }()
		select {
		case <-e.stopCh:
			closeSession()
		case <-sessClosed:
		}
	}()

	// Coalescing TX pipeline: reader pulls packets from tunDev, batcher combines up to 32KB per H2 frame.
	outCh := make(chan []byte, 256)
	go func() {
		defer func() {
			_ = recover()
			close(outCh)
			closeSession()
		}()
		pktBuf := make([]byte, mtuOverride+128)
		bufs := [][]byte{pktBuf}
		sizes := make([]int, 1)
		for {
			n, rErr := tunDev.Read(bufs, sizes, 0)
			if rErr != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				cp := append([]byte(nil), pktBuf[:sizes[0]]...)
				select {
				case outCh <- cp:
				case <-sessClosed:
					return
				}
			}
		}
	}()

	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		batch := make([]byte, 0, masqueSendBatchSz)
		for {
			pkt, ok := <-outCh
			if !ok {
				return
			}
			batch = appendMciDatagramCapsule(batch[:0], pkt)
			for len(batch) < masqueSendBatchSz {
				select {
				case nextPkt, more := <-outCh:
					if !more {
						_, _ = pipe.Write(batch)
						return
					}
					batch = appendMciDatagramCapsule(batch, nextPkt)
				default:
					goto flushBatch
				}
			}
		flushBatch:
			if _, wErr := pipe.Write(batch); wErr != nil {
				return
			}
		}
	}()

	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		recvBuf := make([]byte, 0, 65536)
		tmp := make([]byte, 32768)
		inBufs := make([][]byte, 1)
		for {
			for {
				capType, payload, consumed, ok, pErr := parseMciCapsule(recvBuf)
				if pErr != nil {
					return
				}
				if !ok {
					break
				}
				if capType == 0 {
					if ipPkt, valid := stripMciDatagramContext(payload); valid {
						inBufs[0] = ipPkt
						if _, wErr := tunDev.Write(inBufs, 0); wErr != nil {
							return
						}
					}
				}
				rem := len(recvBuf) - consumed
				copy(recvBuf[:rem], recvBuf[consumed:])
				recvBuf = recvBuf[:rem]
			}
			rn, rErr := rsp.Body.Read(tmp)
			if rn > 0 {
				if len(recvBuf)+rn > 256*1024 {
					recvBuf = recvBuf[:0]
				}
				recvBuf = append(recvBuf, tmp[:rn]...)
			}
			if rErr != nil {
				return
			}
		}
	}()

	probeTimeout := 3200 * time.Millisecond
	if customDialFn != nil {
		probeTimeout = 4500 * time.Millisecond
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, probeTimeout)
	pErr := probeMciHTTPData(probeCtx, tnet)
	probeCancel()
	if pErr != nil {
		closeSession()
		return nil, pErr
	}

	leg := &mciSwarmLeg{
		id:          legID,
		kind:        "masque",
		subProto:    "h2",
		ep:          epAddr,
		net:         tnet,
		masqueClose: closeSession,
		createdAt:   time.Now(),
	}
	leg.lastSpeedBps.Store(128 * 1024)
	leg.touchHealthy()
	return leg, nil
}

func (e *Engine) buildAetherMaskDialList(id *mciMasqueIdentity, savedEp string) []string {
	var prefs []string
	if ep := normalizeAetherMaskEndpoint(strings.Split(e.profile.Endpoint, "->")[0]); ep != "" {
		prefs = append(prefs, ep)
	}
	if sep := normalizeAetherMaskEndpoint(strings.Split(savedEp, "->")[0]); sep != "" {
		prefs = append(prefs, sep)
	}
	orderedMasqueEps := buildMciMasqueCandidateList("", prefs...)
	idLen := 0
	if id != nil {
		idLen = len(id.endpoints) + len(id.ipv6Endpoints)
	}
	seenM := make(map[string]bool, len(orderedMasqueEps)+idLen+len(mciMasqueIPv6Subnets)*2)

	v4Pool := make([]string, 0, len(orderedMasqueEps)+idLen)
	v6Pool := make([]string, 0, len(mciMasqueIPv6Subnets)*2+4)
	addCandidate := func(ep string) {
		if ep == "" || seenM[ep] {
			return
		}
		seenM[ep] = true
		if isIPv6MaskEndpoint(ep) {
			v6Pool = append(v6Pool, ep)
		} else {
			v4Pool = append(v4Pool, ep)
		}
	}

	for _, ep := range orderedMasqueEps {
		addCandidate(ep)
	}
	if id != nil {
		for _, ep := range id.endpoints {
			addCandidate(ep)
		}
		for _, ep6 := range id.ipv6Endpoints {
			addCandidate(ep6)
		}
	}
	for _, h6 := range mciMasqueIPv6Subnets {
		addCandidate(net.JoinHostPort(h6, "443"))
		addCandidate(net.JoinHostPort(h6, "8443"))
	}

	// Interleave 1 IPv6 MASQUE endpoint per batch of 4 (3 IPv4 + 1 IPv6) so IPv6-capable
	// networks immediately connect even if all IPv4 SNIs are filtered, while IPv4-only
	// devices see sub-millisecond EHOSTUNREACH on IPv6 slots without delaying IPv4 workers.
	dialList := make([]string, 0, len(v4Pool)+len(v6Pool))
	i4, i6 := 0, 0
	for i4 < len(v4Pool) || i6 < len(v6Pool) {
		for k := 0; k < 3 && i4 < len(v4Pool); k++ {
			dialList = append(dialList, v4Pool[i4])
			i4++
		}
		if i6 < len(v6Pool) {
			dialList = append(dialList, v6Pool[i6])
			i6++
		} else if i4 < len(v4Pool) {
			dialList = append(dialList, v4Pool[i4])
			i4++
		}
	}
	return dialList
}

// startMciWarpSession races diversified Cloudflare MASQUE H2 & WireGuard UDP endpoints concurrently
// from t=0 (supporting all 6 aether_proto modes and all 3 aether_transport modes) with zero Psiphon coupling.
func (e *Engine) startMciWarpSession(
	deadline time.Time,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	baseJunk int,
	savedEp string,
	baseCandidates []string,
) {
	_ = baseJunk
	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)

	seen := make(map[string]bool, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints))
	wgCandidates := make([]string, 0, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints))
	addWg := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.Contains(trimmed, "->") {
			return
		}
		if _, p, err := net.SplitHostPort(trimmed); err == nil {
			if p == "443" || p == "8443" || p == "4443" || p == "8095" {
				return
			}
		}
		nep := normalizeAetherUdpEndpoint(trimmed)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			wgCandidates = append(wgCandidates, nep)
		}
	}
	addWg(e.profile.Endpoint)
	addWg(savedEp)
	for _, c := range baseCandidates {
		addWg(c)
	}
	for _, ex := range mciWarpExtraEndpoints {
		addWg(ex)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addWg(def)
	}

	switch plan.Proto {
	case "warp-in-masque":
		e.activeTransport.Store("Aether Gool (WARP-in-MASQUE): تست همزمان ساب‌نت‌های کلودفلر...")
	case "warp-in-warp":
		e.activeTransport.Store("Aether Gool (WARP-in-WARP): برقراری تونل تو در تو...")
	case "masque-in-masque":
		e.activeTransport.Store("Aether Gool (MASQUE-in-MASQUE): برقراری دو لایه H2...")
	case "masque":
		if plan.PreferH3 && !plan.PreferH2 {
			e.activeTransport.Store("Aether MASQUE H3: تست همزمان ساب‌نت‌های تمیز کلودفلر...")
		} else if plan.PreferH2 && !plan.PreferH3 {
			e.activeTransport.Store("Aether MASQUE H2: تست همزمان ساب‌نت‌های تمیز کلودفلر...")
		} else {
			e.activeTransport.Store("Aether MASQUE H3/H2: تست همزمان ساب‌نت‌های کلودفلر...")
		}
	case "wireguard":
		e.activeTransport.Store("Aether WireGuard: اسکن همزمان پورت‌های تمیز UDP...")
	default:
		if plan.Transport == "h3" {
			e.activeTransport.Store("Aether (H3 QUIC-Mimicry): اسکن همزمان اندپوینت‌ها...")
		} else {
			e.activeTransport.Store("Aether: تست همزمان MASQUE H2/H3 و WireGuard روی ساب‌نت‌های کلودفلر...")
		}
	}

	masqueWinCh := make(chan *mciSwarmLeg, 1)
	masqueCtx, masqueCancel := context.WithCancel(context.Background())
	wgCtx, wgCancel := context.WithCancel(context.Background())
	go func() {
		defer func() { _ = recover() }()
		select {
		case <-e.stopCh:
			masqueCancel()
			wgCancel()
		case <-masqueCtx.Done():
			select {
			case <-e.stopCh:
				wgCancel()
			case <-wgCtx.Done():
			}
		}
	}()
	if !plan.AllowMasque {
		close(masqueWinCh)
	} else {
		go func() {
			defer func() { _ = recover() }()
			sent := false
			defer func() {
				if !sent {
					close(masqueWinCh)
				}
			}()
			mCtx, mCancel := context.WithTimeout(masqueCtx, 12*time.Second)
			id, err := e.getOrEnrollMciMasque(mCtx)
			mCancel()
			if err != nil || id == nil {
				return
			}
			dialList := e.buildAetherMaskDialList(id, savedEp)
			if len(dialList) == 0 {
				return
			}

			for masqueRound := 0; e.running.Load() && masqueCtx.Err() == nil && time.Now().Before(deadline); masqueRound++ {
				if masqueRound > 0 {
					select {
					case <-masqueCtx.Done():
						return
					case <-e.stopCh:
						return
					case <-time.After(450 * time.Millisecond):
					}
				}
				for i := 0; i < len(dialList); i += 4 {
					if !e.running.Load() || masqueCtx.Err() != nil || !time.Now().Before(deadline) {
						break
					}
					end := i + 4
					if end > len(dialList) {
						end = len(dialList)
					}
					batch := dialList[i:end]
					bCtx, bCancel := context.WithTimeout(masqueCtx, 6500*time.Millisecond)
					gotCh := make(chan *mciSwarmLeg, len(batch))
					var bwg sync.WaitGroup
					for j, ep := range batch {
						bwg.Add(1)
						go func(epAddr string, slot int) {
							defer func() { _ = recover() }()
							defer bwg.Done()
							outerLeg, dErr := e.dialMciMasqueAutoLeg(bCtx, id, epAddr, fmt.Sprintf("masque-r%d-p%d-%d", masqueRound, i+slot, time.Now().UnixNano()), plan)
							if dErr != nil || outerLeg == nil {
								return
							}

							finalLeg := outerLeg
							if plan.UseGoolWGOverM {
								innerEp := "162.159.192.1:2408"
								if len(wgCandidates) > 0 {
									innerEp = wgCandidates[(i+slot)%len(wgCandidates)]
								}
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								gLeg, gErr := e.dialGoolWgOverNetstack(
									gCtx,
									outerLeg.closeNow,
									outerLeg.net,
									epAddr,
									innerEp,
									privHex,
									peerHex,
									localAddr,
									reservedBytes,
									"wg",
								)
								gCancel()
								if gErr != nil || gLeg == nil {
									outerLeg.closeNow()
									return
								}
								finalLeg = gLeg
							} else if plan.UseMasqueInM {
								innerEp := dialList[(i+slot+1)%len(dialList)]
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								inLeg, gErr := e.dialMciMasqueLegWithDialer(
									gCtx,
									id,
									innerEp,
									fmt.Sprintf("masque2-r%d-p%d-%d", masqueRound, i+slot, time.Now().UnixNano()),
									outerLeg.net.DialContext,
									aetherInnerGoolMasqueMTU,
									outerLeg.closeNow,
								)
								gCancel()
								if gErr != nil || inLeg == nil {
									outerLeg.closeNow()
									return
								}
								inLeg.ep = epAddr + " -> " + innerEp
								finalLeg = inLeg
							}

							select {
							case gotCh <- finalLeg:
							default:
								finalLeg.closeNow()
							}
						}(ep, j)
					}
					go func() {
						defer func() { _ = recover() }()
						bwg.Wait()
						close(gotCh)
					}()
					winner := <-gotCh
					bCancel()
					if winner != nil {
						go func() {
							defer func() { _ = recover() }()
							for extra := range gotCh {
								if extra != nil {
									extra.closeNow()
								}
							}
						}()
						select {
						case masqueWinCh <- winner:
							sent = true
						default:
							winner.closeNow()
						}
						return
					}
				}
			}
		}()
	}

	wgWinCh := make(chan *mciSwarmLeg, 1)
	if !plan.AllowWireGuard {
		close(wgWinCh)
	} else {
		go func() {
			defer func() { _ = recover() }()
			sent := false
			defer func() {
				if !sent {
					close(wgWinCh)
				}
			}()

			// Zero artificial sleep! Race WireGuard concurrently from t=0 on diverse UDP endpoints.
			for wgRound := 0; e.running.Load() && wgCtx.Err() == nil && time.Now().Before(deadline); wgRound++ {
				if wgRound > 0 {
					select {
					case <-wgCtx.Done():
						return
					case <-e.stopCh:
						return
					case <-time.After(450 * time.Millisecond):
					}
				}
				for i := 0; i < len(wgCandidates); i += 4 {
					if !e.running.Load() || wgCtx.Err() != nil || !time.Now().Before(deadline) {
						break
					}
					end := i + 4
					if end > len(wgCandidates) {
						end = len(wgCandidates)
					}
					batch := wgCandidates[i:end]
					bCtx, bCancel := context.WithTimeout(wgCtx, 5500*time.Millisecond)
					gotCh := make(chan *mciSwarmLeg, len(batch))
					var bwg sync.WaitGroup
					for j, ep := range batch {
						bwg.Add(1)
						go func(epAddr string, slot int) {
							defer func() { _ = recover() }()
							defer bwg.Done()
							w, bps, err := e.probeMciWarpEndpointWithSpeed(
								bCtx,
								epAddr,
								privHex,
								peerHex,
								localAddr,
								reservedBytes,
								plan.SendQuicDecoys,
								false,
							)
							if err != nil || w == nil {
								return
							}
							var finalLeg *mciSwarmLeg
							if plan.UseGoolWGOverW {
								innerEp := wgCandidates[(i+slot+1)%len(wgCandidates)]
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								gLeg, gErr := e.dialGoolWgOverNetstack(
									gCtx,
									func() { w.dev.Close() },
									w.net,
									w.ep,
									innerEp,
									privHex,
									peerHex,
									localAddr,
									reservedBytes,
									"wg",
								)
								gCancel()
								if gErr != nil || gLeg == nil {
									w.dev.Close()
									return
								}
								finalLeg = gLeg
							} else {
								finalLeg = &mciSwarmLeg{
									id:        fmt.Sprintf("wg-r%d-p%d-%d", wgRound, i+slot, time.Now().UnixNano()),
									kind:      "wg",
									ep:        w.ep,
									dev:       w.dev,
									net:       w.net,
									createdAt: time.Now(),
								}
								if bps > 0 {
									finalLeg.lastSpeedBps.Store(bps)
								}
								finalLeg.touchHealthy()
							}
							select {
							case gotCh <- finalLeg:
							default:
								finalLeg.closeNow()
							}
						}(ep, j)
					}
					go func() {
						defer func() { _ = recover() }()
						bwg.Wait()
						close(gotCh)
					}()
					wLeg := <-gotCh
					bCancel()
					if wLeg != nil {
						go func() {
							defer func() { _ = recover() }()
							for extra := range gotCh {
								if extra != nil {
									extra.closeNow()
								}
							}
						}()
						select {
						case wgWinCh <- wLeg:
							sent = true
						default:
							wLeg.closeNow()
						}
						return
					}
				}
			}
		}()
	}

	masqueWon := false
	wgWon := false
	defer func() {
		if !masqueWon {
			masqueCancel()
		}
		if !wgWon {
			wgCancel()
		}
	}()

	var mWinCh <-chan *mciSwarmLeg = masqueWinCh
	var wWinCh <-chan *mciSwarmLeg = wgWinCh
	for e.running.Load() && time.Now().Before(deadline) {
		if mWinCh == nil && wWinCh == nil {
			break
		}
		remTimer := time.NewTimer(time.Until(deadline))
		select {
		case <-e.stopCh:
			remTimer.Stop()
			return
		case mLeg, ok := <-mWinCh:
			remTimer.Stop()
			if !ok {
				mWinCh = nil
				continue
			}
			if mLeg != nil {
				masqueWon = true
				wgWon = true
				e.addMciSwarmLeg(mLeg)
				if wWinCh != nil && !plan.UseGoolWGOverM && !plan.UseMasqueInM {
					go func() {
						defer func() { _ = recover() }()
						defer wgCancel()
						select {
						case extraWg, okW := <-wWinCh:
							if okW && extraWg != nil {
								e.addMciSwarmLeg(extraWg)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					wgCancel()
				}
				go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, wgCandidates)
				return
			}
		case wLeg, ok := <-wWinCh:
			remTimer.Stop()
			if !ok {
				wWinCh = nil
				continue
			}
			if wLeg != nil {
				wgWon = true
				masqueWon = true
				e.addMciSwarmLeg(wLeg)
				if mWinCh != nil && !plan.UseGoolWGOverW {
					go func() {
						defer func() { _ = recover() }()
						defer masqueCancel()
						select {
						case extraMasque, ok2 := <-mWinCh:
							if ok2 && extraMasque != nil {
								e.addMciSwarmLeg(extraMasque)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					masqueCancel()
				}
				go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, wgCandidates)
				return
			}
		case <-remTimer.C:
			mWinCh = nil
			wWinCh = nil
		}
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Aether تا %d ثانیه برقرار نشد؛ لطفاً اینترنت یا حالت انتقال (H2/H3) را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
		e.markFailed(failMsg, "اتصال Aether ناموفق")
	}
}

func (e *Engine) probeLegHealth(leg *mciSwarmLeg, timeout time.Duration, deepSpeed bool) (int64, error) {
	ctx, cancel := e.contextWithStopTimeout(timeout)
	defer cancel()
	if err := probeMciHTTPData(ctx, leg.net); err != nil {
		return 0, err
	}
	if deepSpeed {
		return probeMciNetstackSpeed(ctx, leg.net, mciProbeTargetBytes, mciMinSustainedBps)
	}
	return leg.lastSpeedBps.Load(), nil
}

func shouldSkipActiveProbe(leg *mciSwarmLeg, isStallWakeup bool, nowNano int64) bool {
	if leg == nil || isStallWakeup || leg.retired.Load() {
		return false
	}
	if nowNano < leg.penaltyUntilNano.Load() {
		return false
	}
	if leg.activeConns.Load() <= 0 {
		return false
	}
	lastHealthy := leg.lastHealthyNano.Load()
	return lastHealthy > 0 && (nowNano-lastHealthy) < int64(14*time.Second)
}

func selectDistinctMciMasqueCandidates(endpoints []string, usedLegs []*mciSwarmLeg, maxWanted int) []string {
	if maxWanted <= 0 || len(endpoints) == 0 {
		return nil
	}
	usedEps := make(map[string]bool, len(usedLegs))
	usedHosts := make(map[string]bool, len(usedLegs))
	for _, l := range usedLegs {
		if l == nil || l.retired.Load() || l.kind != "masque" || l.ep == "" {
			continue
		}
		usedEps[l.ep] = true
		if h, _, err := net.SplitHostPort(l.ep); err == nil && h != "" {
			usedHosts[h] = true
		}
	}

	out := make([]string, 0, maxWanted)
	pickedEps := make(map[string]bool, maxWanted)
	pickedHosts := make(map[string]bool, maxWanted)

	for _, ep := range endpoints {
		if len(out) >= maxWanted {
			break
		}
		if usedEps[ep] || pickedEps[ep] {
			continue
		}
		h, _, _ := net.SplitHostPort(ep)
		if h != "" && (usedHosts[h] || pickedHosts[h]) {
			continue
		}
		out = append(out, ep)
		pickedEps[ep] = true
		if h != "" {
			pickedHosts[h] = true
		}
	}

	for _, ep := range endpoints {
		if len(out) >= maxWanted {
			break
		}
		if usedEps[ep] || pickedEps[ep] {
			continue
		}
		out = append(out, ep)
		pickedEps[ep] = true
	}
	return out
}

func (e *Engine) mciSwarmSupervisor(
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	candidates []string,
) {
	defer func() { _ = recover() }()

	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)
	// Single nested Gool channels skip raw MASQUE warmup unless base proto is MASQUE
	allowMasquePool := plan.AllowMasque && !plan.UseGoolWGOverM && !plan.UseMasqueInM
	targetMasqueLegs := 3
	if plan.Regime == "extreme" || plan.Regime == "blackout" {
		targetMasqueLegs = 4
	}
	masqueCursor := 1
	ensureMasqueCapacity := func() {
		if !allowMasquePool || !e.running.Load() {
			return
		}
		legs := e.snapshotMciLegs()
		masqueCnt := 0
		for _, l := range legs {
			if l.kind == "masque" && !l.retired.Load() && l.isHealthyNow() {
				masqueCnt++
			}
		}
		needed := targetMasqueLegs - masqueCnt
		if needed <= 0 {
			return
		}
		idCtx, idCancel := e.contextWithStopTimeout(5 * time.Second)
		id, err := e.getOrEnrollMciMasque(idCtx)
		idCancel()
		if err != nil || id == nil || len(id.endpoints) == 0 {
			return
		}
		picks := selectDistinctMciMasqueCandidates(id.endpoints, legs, needed+2)
		added := 0
		for _, ep := range picks {
			if !e.running.Load() || added >= needed {
				break
			}
			dCtx, dCancel := e.contextWithStopTimeout(5200 * time.Millisecond)
			leg, dErr := e.dialMciMasqueAutoLeg(dCtx, id, ep, fmt.Sprintf("masque-ch-%d", time.Now().UnixNano()), plan)
			dCancel()
			if dErr == nil && leg != nil {
				e.addMciSwarmLeg(leg)
				added++
			}
		}
	}

	warmupDelay := 3 * time.Second
	if e.isChildUpstream {
		warmupDelay = 250 * time.Millisecond
	}
	select {
	case <-e.stopCh:
		return
	case <-time.After(warmupDelay):
	}
	ensureMasqueCapacity()

	ticker := time.NewTicker(14 * time.Second)
	defer ticker.Stop()

	candCursor := 0
	for firstAudit := true; e.running.Load(); firstAudit = false {
		isStallWakeup := false
		if !firstAudit {
			select {
			case <-e.stopCh:
				return
			case <-e.mciStallSig:
				isStallWakeup = true
			case <-ticker.C:
				ensureMasqueCapacity()
			}
		}
		if !e.running.Load() {
			return
		}

		legs := e.snapshotMciLegs()
		healthyCount := 0
		nowNano := time.Now().UnixNano()
		for _, leg := range legs {
			if leg.retired.Load() {
				continue
			}
			if shouldSkipActiveProbe(leg, isStallWakeup, nowNano) {
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}
			spd, err := e.probeLegHealth(leg, 5*time.Second, true)
			if err == nil {
				if spd > 0 {
					leg.lastSpeedBps.Store(spd)
				}
				leg.touchHealthy()
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}

			select {
			case <-e.stopCh:
				return
			case <-time.After(350 * time.Millisecond):
			}
			spd2, err2 := e.probeLegHealth(leg, 5*time.Second, true)
			if err2 == nil {
				if spd2 > 0 {
					leg.lastSpeedBps.Store(spd2)
				}
				leg.touchHealthy()
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}

			leg.penalize(45 * time.Second)

			recovered := false
			if allowMasquePool {
				idCtx, idCancel := e.contextWithStopTimeout(5 * time.Second)
				id, idErr := e.getOrEnrollMciMasque(idCtx)
				idCancel()
				if idErr == nil && id != nil && len(id.endpoints) > 0 {
					picks := selectDistinctMciMasqueCandidates(id.endpoints, e.snapshotMciLegs(), 3)
					if len(picks) == 0 {
						for k := 0; k < 3; k++ {
							picks = append(picks, id.endpoints[(masqueCursor+k)%len(id.endpoints)])
						}
						masqueCursor += 3
					}
					for _, ep := range picks {
						if !e.running.Load() {
							break
						}
						dCtx, dCancel := e.contextWithStopTimeout(5500 * time.Millisecond)
						newLeg, dErr := e.dialMciMasqueAutoLeg(dCtx, id, ep, fmt.Sprintf("masque-rot-%d", time.Now().UnixNano()), plan)
						dCancel()
						if dErr == nil && newLeg != nil {
							e.addMciSwarmLeg(newLeg)
							e.retireMciLeg(leg)
							recovered = true
							healthyCount++
							break
						}
					}
				}
			}

			if !recovered && plan.AllowWireGuard {
				for tried := 0; tried < 3 && len(candidates) > 0 && e.running.Load(); tried++ {
					ep := candidates[candCursor%len(candidates)]
					candCursor++
					pCtx, pCancel := e.contextWithStopTimeout(5200 * time.Millisecond)
					win, newBps, pErr := e.probeMciWarpEndpointWithSpeed(pCtx, ep, privHex, peerHex, localAddr, reservedBytes, plan.SendQuicDecoys, true)
					pCancel()
					if pErr == nil && win != nil {
						newLeg := &mciSwarmLeg{
							id:        fmt.Sprintf("wg-rot-%d", time.Now().UnixNano()),
							kind:      "wg",
							ep:        win.ep,
							dev:       win.dev,
							net:       win.net,
							createdAt: time.Now(),
						}
						newLeg.lastSpeedBps.Store(newBps)
						newLeg.touchHealthy()
						e.addMciSwarmLeg(newLeg)
						e.retireMciLeg(leg)
						recovered = true
						healthyCount++
						break
					}
				}
			}

			if !recovered && e.running.Load() {
				e.retireMciLeg(leg)
			}
		}

		if healthyCount > 0 {
			e.refreshMciConnectedBanner()
			continue
		}

		if e.running.Load() {
			ensureMasqueCapacity()
			hasLiveLeg := false
			for _, cur := range e.snapshotMciLegs() {
				if cur != nil && !cur.retired.Load() {
					hasLiveLeg = true
					break
				}
			}
			if hasLiveLeg {
				e.refreshMciConnectedBanner()
				continue
			}
			if e.running.Load() {
				e.markFailed(
					"مسیر Aether قطع شد؛ لطفاً اینترنت را بررسی کرده و دوباره متصل شوید.",
					"قطع مسیر Aether",
				)
				return
			}
		}
	}
}

func (e *Engine) resolveMciFastDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	resCh := make(chan []byte, 2)

	if curNet := e.getActiveMciWgNet(); curNet != nil && e.warpReady.Load() {
		go func(wgN *netstack.Net) {
			defer func() { _ = recover() }()
			ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
			defer cancel()
			wgUDP, err := wgN.DialContext(ctx, "udp", "1.1.1.1:53")
			if err != nil {
				return
			}
			defer wgUDP.Close()
			_ = wgUDP.SetDeadline(time.Now().Add(1600 * time.Millisecond))
			if _, wErr := wgUDP.Write(query); wErr != nil {
				return
			}
			rbuf := make([]byte, 4096)
			if rn, rErr := wgUDP.Read(rbuf); rErr == nil && rn > 12 {
				select {
				case resCh <- append([]byte(nil), rbuf[:rn]...):
				default:
				}
			}
		}(curNet)
	}

	go func() {
		defer func() { _ = recover() }()
		if resp, err := e.resolveViaDoH(query); err == nil && len(resp) > 12 {
			select {
			case resCh <- resp:
			default:
			}
		}
	}()

	select {
	case resp := <-resCh:
		return resp, nil
	case <-time.After(2600 * time.Millisecond):
		return nil, errors.New("mci fast dns timeout")
	}
}

type WarpScannedEndpoint struct {
	Endpoint  string `json:"endpoint"`
	LatencyMs int64  `json:"latency_ms"`
	Ok        bool   `json:"ok"`
}

type warpScanResponse struct {
	Ok        bool                  `json:"ok"`
	Endpoints []WarpScannedEndpoint `json:"endpoints"`
	Best      string                `json:"best,omitempty"`
	Error     string                `json:"error"`
}

// ScanWarpEndpointsJSON probes candidate Cloudflare WARP endpoints and returns reachable ones sorted by latency.
func ScanWarpEndpointsJSON(privB64, peerPubB64 string) string {
	return ScanWarpEndpointsDeepJSON(privB64, peerPubB64, false)
}

func probeMasqueTlsLatencyMs(ctx context.Context, ep string) (int64, bool) {
	normEp := normalizeAetherMaskEndpoint(ep)
	if normEp == "" {
		return 0, false
	}
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	t0 := time.Now()
	raw, err := d.DialContext(ctx, "tcp", normEp)
	if err != nil {
		return 0, false
	}
	tConn := tls.Client(raw, &tls.Config{
		ServerName:         defaultMasqueSni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, nil)
		},
	})
	hErr := tConn.HandshakeContext(ctx)
	_ = tConn.Close()
	if hErr != nil {
		return 0, false
	}
	ms := time.Since(t0).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

// ScanWarpEndpointsDeepJSON probes both Cloudflare MASQUE (TLS/SPKI-pinned) and WireGuard UDP
// endpoints concurrently and returns strictly verified results sorted by real latency.
func ScanWarpEndpointsDeepJSON(privB64, peerPubB64 string, deepScan bool) string {
	encodeScan := func(resp warpScanResponse) string {
		if resp.Endpoints == nil {
			resp.Endpoints = []WarpScannedEndpoint{}
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return `{"ok":false,"endpoints":[],"error":"marshal error"}`
		}
		return string(b)
	}

	privRaw, err1 := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err1 != nil || len(privRaw) != 32 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "کلید خصوصی Aether نامعتبر است",
		})
	}

	peerStr := strings.TrimSpace(peerPubB64)
	if peerStr == "" {
		peerStr = defaultWarpPeerPubKey
	}
	peerRaw, err2 := base64.StdEncoding.DecodeString(peerStr)
	if err2 != nil || len(peerRaw) != 32 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "کلید عمومی سرور Aether نامعتبر است",
		})
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)
	localAddr := netip.MustParseAddr("172.16.0.2")

	// Build MASQUE H2/H3 TLS candidate list + WireGuard UDP candidate list
	masqueSeen := make(map[string]bool, 32)
	masqueCandidates := make([]string, 0, 32)
	addMasque := func(raw string) {
		norm := normalizeAetherMaskEndpoint(raw)
		if norm != "" && !masqueSeen[norm] {
			masqueSeen[norm] = true
			masqueCandidates = append(masqueCandidates, norm)
		}
	}
	for _, ep := range mciMasqueEndpoints {
		addMasque(ep)
	}
	if deepScan {
		for _, sub := range mciMasqueSubnets {
			addMasque(net.JoinHostPort(sub, "443"))
			addMasque(net.JoinHostPort(sub, "8443"))
		}
	}

	capHint := len(defaultWarpFallbackEndpoints) + len(mciWarpExtraEndpoints)
	if deepScan {
		capHint += len(warpDeepScanExtraEndpoints)
	}
	wgCandidates := make([]string, 0, capHint)
	seen := make(map[string]bool, capHint)
	addCand := func(raw string) {
		nep := normalizeAetherUdpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			wgCandidates = append(wgCandidates, nep)
		}
	}
	for _, ep := range defaultWarpFallbackEndpoints {
		addCand(ep)
	}
	for _, ep := range mciWarpExtraEndpoints {
		addCand(ep)
	}
	if deepScan {
		for _, ep := range warpDeepScanExtraEndpoints {
			addCand(ep)
		}
	}

	budget := 7 * time.Second
	workers := 8
	if deepScan {
		budget = 11 * time.Second
		workers = 12
	}
	scanCtx, scanCancel := context.WithTimeout(context.Background(), budget)
	defer scanCancel()

	tmpEng := &Engine{
		profile: ClientProfile{
			Mode:   "aether",
			Regime: "masque",
		},
	}

	var mu sync.Mutex
	results := make([]WarpScannedEndpoint, 0, len(masqueCandidates)+len(wgCandidates))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	// 1. Scan MASQUE TLS/SPKI-pinned endpoints (highest success rate on MCI / blocked UDP)
	for _, ep := range masqueCandidates {
		if scanCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(candidate string) {
			defer func() { _ = recover() }()
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-scanCtx.Done():
				return
			}
			defer func() { <-sem }()

			epCtx, epCancel := context.WithTimeout(scanCtx, 2800*time.Millisecond)
			ms, ok := probeMasqueTlsLatencyMs(epCtx, candidate)
			epCancel()
			if ok {
				mu.Lock()
				results = append(results, WarpScannedEndpoint{
					Endpoint:  candidate,
					LatencyMs: ms,
					Ok:        true,
				})
				mu.Unlock()
			}
		}(ep)
	}

	// 2. Scan WireGuard UDP endpoints with genuine Noise handshake + netstack TLS verification
	for _, ep := range wgCandidates {
		if scanCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(candidate string) {
			defer func() { _ = recover() }()
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-scanCtx.Done():
				return
			}
			defer func() { <-sem }()

			epCtx, epCancel := context.WithTimeout(scanCtx, 3200*time.Millisecond)
			t0 := time.Now()
			win, pErr := tmpEng.probeWarpEndpoint(epCtx, candidate, privHex, peerHex, localAddr, [3]byte{}, 4)
			epCancel()
			if pErr == nil && win != nil {
				ms := time.Since(t0).Milliseconds()
				if ms < 1 {
					ms = 1
				}
				if win.dev != nil {
					win.dev.Close()
				}
				mu.Lock()
				results = append(results, WarpScannedEndpoint{
					Endpoint:  win.ep,
					LatencyMs: ms,
					Ok:        true,
				})
				mu.Unlock()
			}
		}(ep)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].LatencyMs < results[j].LatencyMs
	})

	if len(results) == 0 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "هیچ اندپوینت Aether پاسخ نداد",
		})
	}
	return encodeScan(warpScanResponse{
		Ok:        true,
		Endpoints: results,
		Best:      results[0].Endpoint,
		Error:     "",
	})
}

// startXrayWithWarpInWarpSession verifies the internal Free Xray bridge (with auto-regime anti-DPI fallback)
// and chains nested Aether WARP-in-WARP (Germany/EU shield) strictly over that Free Xray tunnel.
func (e *Engine) startXrayWithWarpInWarpSession() {
	defer func() { _ = recover() }()
	bridgeAddr := strings.TrimSpace(e.freeBridgeSocksAddr)
	if bridgeAddr == "" {
		e.markFailed("پورت داخلی پل Xray آماده نیست.", "خطای راه‌اندازی لایه امنیت بالا")
		return
	}

	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	isAutoRegime := strings.EqualFold(strings.TrimSpace(e.profile.Regime), "auto")
	domesticSplit := e.hasDomesticBypassEnabled()
	var candidates []xrayCandidateSpec
	if isAutoRegime {
		candidates = buildXrayAdaptiveCandidateConfigsWithOptions(e.profile.XrayConfigJSON, e.profile.Regime, 0, e.profile.AdBlocker, domesticSplit)
	}

	bridgeReady := false
	for attempt := 0; attempt < 3 && e.running.Load() && time.Now().Before(deadline); attempt++ {
		if probeSocks5Target(bridgeAddr, "1.1.1.1", 443, "cloudflare-dns.com", 4500*time.Millisecond) == nil {
			bridgeReady = true
			break
		}
		if probeSocks5Target(bridgeAddr, "cp.cloudflare.com", 80, "", 3800*time.Millisecond) == nil {
			bridgeReady = true
			break
		}
		if isAutoRegime && attempt == 0 && len(candidates) > 1 {
			_, bridgePort := splitHostPortWithDefault(bridgeAddr, "127.0.0.1", 0)
			for _, cand := range candidates[1:] {
				if !e.running.Load() || !time.Now().Before(deadline) {
					break
				}
				e.activeTransport.Store("امنیت بالا (۱/۲): آزمایش مسیر " + cand.Label + " روی سرور رایگان...")
				ap, apErr := allocateFreeLoopbackAddrPort()
				if apErr != nil {
					continue
				}
				probeCfgJSON := prepareXrayConfigForEngineWithAllOptions(cand.ConfigJSON, int(ap.Port()), e.profile.AdBlocker, domesticSplit)
				xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(probeCfgJSON))
				if loadErr != nil {
					continue
				}
				probeSrv, newErr := xraycore.New(xcfg)
				if newErr != nil {
					continue
				}
				if sErr := probeSrv.Start(); sErr != nil {
					_ = probeSrv.Close()
					continue
				}
				pErr := probeSocks5Target(ap.String(), "1.1.1.1", 443, "cloudflare-dns.com", 4500*time.Millisecond)
				if pErr != nil {
					pErr = probeSocks5Target(ap.String(), "cp.cloudflare.com", 80, "", 4000*time.Millisecond)
				}
				_ = probeSrv.Close()
				if pErr == nil && e.running.Load() && bridgePort > 0 {
					e.mu.Lock()
					oldSrv := e.xrayServer
					e.xrayServer = nil
					e.mu.Unlock()
					if oldSrv != nil {
						_ = oldSrv.Close()
					}
					finalJSON := prepareXrayConfigForEngineWithProxyOptions(
						cand.ConfigJSON,
						"127.0.0.1",
						bridgePort,
						"",
						"",
						"",
						0,
						e.profile.AdBlocker,
						domesticSplit,
					)
					if fCfg, fLoadErr := xraycore.LoadConfig("json", strings.NewReader(finalJSON)); fLoadErr == nil {
						if fSrv, fNewErr := xraycore.New(fCfg); fNewErr == nil {
							if fStartErr := fSrv.Start(); fStartErr == nil {
								e.mu.Lock()
								if e.running.Load() {
									e.xrayServer = fSrv
									e.mu.Unlock()
									bridgeReady = true
									break
								}
								e.mu.Unlock()
								_ = fSrv.Close()
							} else {
								_ = fSrv.Close()
							}
						}
					}
				}
			}
			if bridgeReady {
				break
			}
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(350 * time.Millisecond):
		}
	}

	if !e.running.Load() {
		return
	}
	if !bridgeReady {
		e.markFailed("سرور رایگان V2Ray پاسخگو نبود؛ لطفاً سرور دیگری از مخزن انتخاب کنید.", "خطای مرحله اول (سرور رایگان)")
		return
	}

	upstreamDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		timeout := 8 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem > 0 && rem < timeout {
				timeout = rem
			}
		}
		return dialViaSocks5(bridgeAddr, addr, timeout)
	}
	e.startProxyViaWarpInWarpSession("سرور رایگان V2Ray", deadline, upstreamDial)
}

// startWireguardWithWarpInWarpSession brings up an internal WireGuard/AmneziaWG Free server session
// and chains nested Aether WARP-in-WARP (Germany/EU shield) strictly through it.
func (e *Engine) startWireguardWithWarpInWarpSession() {
	defer func() { _ = recover() }()
	e.activeTransport.Store("امنیت بالا (۱/۲): در حال اتصال به سرور رایگان WireGuard...")
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	awgSess, err := e.connectAmneziaWireguardInternal(deadline)
	if err != nil || awgSess == nil {
		if e.running.Load() {
			msg := "اتصال مرحله اول به سرور رایگان WireGuard برقرار نشد"
			if err != nil {
				msg += ": " + err.Error()
			}
			e.markFailed(msg, "خطای مرحله اول WireGuard")
		}
		return
	}
	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		awgSess.Close()
		return
	}
	e.awgSess = awgSess
	e.mu.Unlock()

	upstreamDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return awgSess.Dial(ctx, network, addr)
	}
	e.startProxyViaWarpInWarpSession("سرور رایگان WireGuard", deadline, upstreamDial)
}

// startProxyViaWarpInWarpSession constructs a 2-layer nested WARP-in-WARP (Gool) session
// dialed strictly through the connected Free server upstreamDial so neither ISP nor the Free server
// can observe real user destinations or plaintext payloads.
func (e *Engine) startProxyViaWarpInWarpSession(
	upstreamLabel string,
	deadline time.Time,
	upstreamDial func(ctx context.Context, network, addr string) (net.Conn, error),
) {
	if !e.running.Load() || upstreamDial == nil {
		return
	}
	e.activeTransport.Store("امنیت بالا (۲/۲): دریافت کلید WARP-in-WARP آلمان از طریق " + upstreamLabel + "...")

	privB64 := strings.TrimSpace(e.profile.WarpPrivateKey)
	peerPubB64 := strings.TrimSpace(e.profile.WarpPeerPublicKey)
	if peerPubB64 == "" {
		peerPubB64 = defaultWarpPeerPubKey
	}
	reservedBytes := [3]byte{}
	if len(e.profile.WarpReserved) >= 3 {
		reservedBytes = [3]byte{
			byte(e.profile.WarpReserved[0] & 0xff),
			byte(e.profile.WarpReserved[1] & 0xff),
			byte(e.profile.WarpReserved[2] & 0xff),
		}
	}
	localIPStr := strings.TrimSpace(strings.Split(e.profile.WarpLocalIP, "/")[0])
	if localIPStr == "" {
		localIPStr = "172.16.0.2"
	}

	needWgReg := privB64 == "" || (reservedBytes[0]|reservedBytes[1]|reservedBytes[2]) == 0
	var wgAcctCh chan WarpAccountInfo
	if needWgReg {
		wgAcctCh = make(chan WarpAccountInfo, 1)
		go func() {
			defer func() { _ = recover() }()
			wgAcctCh <- registerWarpAccountWithDialer(upstreamDial)
		}()
	}

	enrollCtx, enrollCancel := e.contextWithStopTimeout(15 * time.Second)
	masqueID, mErr := enrollMciMasqueIdentityWithDialer(enrollCtx, upstreamDial)
	enrollCancel()
	if mErr != nil || masqueID == nil {
		if e.running.Load() {
			errTxt := "ثبت‌نام لایه WARP-in-WARP از طریق سرور رایگان برقرار نشد"
			if mErr != nil {
				errTxt += ": " + mErr.Error()
			}
			e.markFailed(errTxt, "خطای لایه امنیت بالا")
		}
		return
	}

	if needWgReg && wgAcctCh != nil {
		select {
		case acct := <-wgAcctCh:
			if acct.PrivateKey != "" {
				privB64 = acct.PrivateKey
			}
			if acct.PeerPublicKey != "" {
				peerPubB64 = acct.PeerPublicKey
			}
			if len(acct.Reserved) >= 3 {
				reservedBytes = [3]byte{
					byte(acct.Reserved[0] & 0xff),
					byte(acct.Reserved[1] & 0xff),
					byte(acct.Reserved[2] & 0xff),
				}
			}
			if acct.IPv4 != "" {
				localIPStr = strings.Split(acct.IPv4, "/")[0]
			}
		case <-time.After(1200 * time.Millisecond):
			// Drain in non-blocking way if already ready, otherwise proceed immediately with MASQUE-in-MASQUE
			select {
			case acct := <-wgAcctCh:
				if acct.PrivateKey != "" {
					privB64 = acct.PrivateKey
				}
				if acct.PeerPublicKey != "" {
					peerPubB64 = acct.PeerPublicKey
				}
				if len(acct.Reserved) >= 3 {
					reservedBytes = [3]byte{
						byte(acct.Reserved[0] & 0xff),
						byte(acct.Reserved[1] & 0xff),
						byte(acct.Reserved[2] & 0xff),
					}
				}
				if acct.IPv4 != "" {
					localIPStr = strings.Split(acct.IPv4, "/")[0]
				}
			default:
			}
		case <-e.stopCh:
			return
		}
	}

	privRaw, err1 := base64.StdEncoding.DecodeString(privB64)
	peerRaw, err2 := base64.StdEncoding.DecodeString(peerPubB64)
	localAddr, err3 := netip.ParseAddr(localIPStr)
	hasWgCreds := err1 == nil && len(privRaw) == 32 && err2 == nil && len(peerRaw) == 32 && err3 == nil
	privHex := ""
	peerHex := ""
	if hasWgCreds {
		privHex = hex.EncodeToString(privRaw)
		peerHex = hex.EncodeToString(peerRaw)
	}

	// Proven Cloudflare MASQUE gateways + enrolled endpoints + consumer-masque hostname fallback
	euMaskList := []string{
		"162.159.199.186:443",
		"162.159.198.183:443",
		"162.159.198.2:443",
		"162.159.199.2:443",
		"162.159.198.206:443",
		"162.159.199.48:443",
		"162.159.198.111:443",
		"162.159.199.161:443",
		"188.114.97.3:443",
		"consumer-masque.cloudflareclient.com:443",
	}
	seenEp := make(map[string]bool, len(euMaskList)+10)
	dialEps := make([]string, 0, len(euMaskList)+10)
	for _, ep := range euMaskList {
		if !seenEp[ep] {
			seenEp[ep] = true
			dialEps = append(dialEps, ep)
		}
	}
	for _, ep := range masqueID.endpoints {
		if len(dialEps) >= 16 {
			break
		}
		if !seenEp[ep] && !isIPv6MaskEndpoint(ep) {
			seenEp[ep] = true
			dialEps = append(dialEps, ep)
		}
	}

	innerWgEps := []string{
		"162.159.192.1:2408",
		"162.159.195.15:2408",
		"8.6.112.1:2408",
		"162.159.198.249:500",
	}

	dialNestedWarpLeg := func() (*mciSwarmLeg, error) {
		var errMu sync.Mutex
		var lastErr error
		setLastErr := func(err error) {
			if err == nil {
				return
			}
			errMu.Lock()
			if lastErr == nil {
				lastErr = err
			}
			errMu.Unlock()
		}

		for i := 0; i < len(dialEps) && i < 12 && e.running.Load() && time.Now().Before(deadline); i += 3 {
			end := i + 3
			if end > len(dialEps) {
				end = len(dialEps)
			}
			batchCtx, batchCancel := e.contextWithStopTimeout(15 * time.Second)
			winCh := make(chan *mciSwarmLeg, 3)
			var wg sync.WaitGroup
			batchBase := i
			for j, epAddr := range dialEps[i:end] {
				wg.Add(1)
				go func(ep string, slot int, baseIdx int) {
					defer func() { _ = recover() }()
					defer wg.Done()
					outerCtx, outerCancel := context.WithTimeout(batchCtx, 8*time.Second)
					outerLeg, oErr := e.dialMciMasqueLegWithDialer(
						outerCtx,
						masqueID,
						ep,
						fmt.Sprintf("free-outer-%d-%d", baseIdx+slot, time.Now().UnixNano()),
						upstreamDial,
						mciWarpMTU,
						nil,
					)
					outerCancel()
					if oErr != nil || outerLeg == nil {
						setLastErr(oErr)
						return
					}

					// Race BOTH inner WireGuard-over-MASQUE AND inner MASQUE-in-MASQUE concurrently
					// with fresh independent timeouts so one slow inner probe never starves the other.
					innerMaskEp := dialEps[(baseIdx+slot+1)%len(dialEps)]
					if innerMaskEp == ep && len(dialEps) > 1 {
						innerMaskEp = dialEps[(baseIdx+slot+2)%len(dialEps)]
					}
					innerCount := 1
					if hasWgCreds {
						innerCount = 2
					}
					innerWinCh := make(chan *mciSwarmLeg, innerCount)
					innerRaceCtx, innerRaceCancel := e.contextWithStopTimeout(7500 * time.Millisecond)
					var innerWg sync.WaitGroup

					if hasWgCreds {
						innerWg.Add(1)
						go func() {
							defer func() { _ = recover() }()
							defer innerWg.Done()
							innerWgEp := innerWgEps[(baseIdx+slot)%len(innerWgEps)]
							gLeg, gErr := e.dialGoolWgOverNetstack(
								innerRaceCtx,
								nil,
								outerLeg.net,
								"Free->"+ep,
								innerWgEp,
								privHex,
								peerHex,
								localAddr,
								reservedBytes,
								"wg",
							)
							if gErr != nil || gLeg == nil {
								setLastErr(gErr)
								return
							}
							select {
							case innerWinCh <- gLeg:
							default:
								gLeg.closeNow()
							}
						}()
					}

					innerWg.Add(1)
					go func() {
						defer func() { _ = recover() }()
						defer innerWg.Done()
						m2Leg, m2Err := e.dialMciMasqueLegWithDialer(
							innerRaceCtx,
							masqueID,
							innerMaskEp,
							fmt.Sprintf("free-inner-%d-%d", baseIdx+slot, time.Now().UnixNano()),
							outerLeg.net.DialContext,
							aetherInnerGoolMasqueMTU,
							nil,
						)
						if m2Err != nil || m2Leg == nil {
							setLastErr(m2Err)
							return
						}
						m2Leg.ep = "Free->" + ep + " -> " + innerMaskEp
						select {
						case innerWinCh <- m2Leg:
						default:
							m2Leg.closeNow()
						}
					}()

					go func() {
						defer func() { _ = recover() }()
						innerWg.Wait()
						close(innerWinCh)
					}()

					finalLeg := <-innerWinCh
					innerRaceCancel()
					if finalLeg == nil {
						outerLeg.closeNow()
						return
					}
					var outerCloseOnce sync.Once
					prevCancel := finalLeg.cancel
					finalLeg.cancel = func() {
						if prevCancel != nil {
							prevCancel()
						}
						outerCloseOnce.Do(func() {
							outerLeg.closeNow()
						})
					}
					go func() {
						defer func() { _ = recover() }()
						for extraInner := range innerWinCh {
							if extraInner != nil {
								extraInner.closeNow()
							}
						}
					}()

					select {
					case winCh <- finalLeg:
					default:
						finalLeg.closeNow()
					}
				}(epAddr, j, batchBase)
			}
			go func() {
				defer func() { _ = recover() }()
				wg.Wait()
				close(winCh)
			}()
			winner := <-winCh
			batchCancel()
			if winner != nil {
				go func() {
					defer func() { _ = recover() }()
					for extra := range winCh {
						if extra != nil {
							extra.closeNow()
						}
					}
				}()
				return winner, nil
			}
		}
		errMu.Lock()
		finalErr := lastErr
		errMu.Unlock()
		if finalErr == nil {
			finalErr = errors.New("proxy via warp-in-warp failed")
		}
		return nil, finalErr
	}

	e.activeTransport.Store("امنیت بالا (۲/۲): برقراری تونل دولایه WARP-in-WARP آلمان...")
	winLeg, wErr := dialNestedWarpLeg()
	if wErr != nil || winLeg == nil {
		if e.running.Load() {
			errMsg := "لایه امنیت بالا (WARP-in-WARP آلمان) روی این سرور رایگان پاسخ نداد؛ لطفاً سرور یا مخزن دیگری را امتحان کنید."
			if wErr != nil && strings.TrimSpace(wErr.Error()) != "" {
				errMsg += " (" + wErr.Error() + ")"
			}
			e.markFailed(errMsg, "خطای WARP-in-WARP")
		}
		return
	}

	e.addMciSwarmLeg(winLeg)
	e.activeWarpEP.Store(winLeg.ep)
	e.markConnected("امنیت بالا فعال · سرور رایگان ← WARP-in-WARP آلمان", true)

	// Thermal-conscious supervisor: keeps traffic strictly inside Free -> WARP-in-WARP (zero direct leak)
	go func() {
		defer func() { _ = recover() }()
		ticker := time.NewTicker(18 * time.Second)
		defer ticker.Stop()
		for e.running.Load() {
			select {
			case <-e.stopCh:
				return
			case <-e.mciStallSig:
			case <-ticker.C:
			}
			if !e.running.Load() {
				return
			}
			legs := e.snapshotMciLegs()
			healthy := 0
			nowNano := time.Now().UnixNano()
			for _, leg := range legs {
				if leg == nil || leg.retired.Load() {
					continue
				}
				if shouldSkipActiveProbe(leg, false, nowNano) {
					healthy++
					continue
				}
				if _, err := e.probeLegHealth(leg, 5*time.Second, false); err == nil {
					leg.touchHealthy()
					healthy++
				} else {
					if newLeg, rErr := dialNestedWarpLeg(); rErr == nil && newLeg != nil {
						e.addMciSwarmLeg(newLeg)
						e.retireMciLeg(leg)
						e.activeWarpEP.Store(newLeg.ep)
						healthy++
					}
				}
			}
			if healthy == 0 && e.running.Load() {
				if newLeg, rErr := dialNestedWarpLeg(); rErr == nil && newLeg != nil {
					e.addMciSwarmLeg(newLeg)
					e.activeWarpEP.Store(newLeg.ep)
				}
			}
		}
	}()
}

