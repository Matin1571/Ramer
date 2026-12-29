package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"github.com/refraction-networking/utls/dicttls"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/net/http2"
)

const (
	firefoxOAuthClientID      = "5882386c6d801776"
	firefoxOAuthAuthURL       = "https://accounts.firefox.com/authorization"
	firefoxOAuthTokenURL      = "https://api.accounts.firefox.com/v1/oauth/token"
	firefoxOAuthAltTokenURL   = "https://oauth.accounts.firefox.com/v1/token"
	firefoxOAuthScope         = "profile https://identity.mozilla.com/apps/vpn"
	firefoxOAuthRedirectURI   = "urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel"
	firefoxGuardianBaseURL    = "https://vpn.mozilla.org"
	firefoxDefaultProxyPort    = "2499"
	firefoxDefaultEdgeSuffix   = ".m1.fastly-masque.net"
	firefoxDefaultAutoProxy    = "p.m1.fastly-masque.net"
	firefoxRemoteSettingsURL   = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"
	firefoxServerListCacheTTL  = 6 * time.Hour
	firefoxDefaultUserAgent      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0"
	firefoxDefaultFilterVersion  = "160.0a1"
	firefoxTokenRefreshMargin    = 45 * time.Second
	firefoxClaimTimeTolerance    = time.Minute
	firefoxGuardianRetryInitial  = 500 * time.Millisecond
	firefoxGuardianRetryBudget   = 30 * time.Second
	firefoxH2KeepAliveInterval   = 5 * time.Second
	firefoxH2KeepAlivePingTimeout = 4 * time.Second
	firefoxH2KeepAliveRetry      = 1 * time.Second
	firefoxH2KeepAliveMisses     = 2
)

// firefoxLocationEndpoints maps active ISO 3166-1 alpha-2 country codes to official
// Mozilla Remote Settings Fastly MASQUE proxy hostnames (verified DNS + TLSv1.3 h2 on port 2499).
var firefoxLocationEndpoints = map[string]string{
	"auto": "p.m1.fastly-masque.net",
	"ar":   "eze223.m1.fastly-masque.net",
	"at":   "vie63.m1.fastly-masque.net",
	"au":   "ysbk106.m1.fastly-masque.net",
	"be":   "bru148.m1.fastly-masque.net",
	"bg":   "sof151.m1.fastly-masque.net",
	"br":   "sbsp209.m1.fastly-masque.net",
	"ca":   "ca.m1.fastly-masque.net",
	"cl":   "scl222.m1.fastly-masque.net",
	"co":   "skbo234.m1.fastly-masque.net",
	"de":   "muc139.m1.fastly-masque.net",
	"dk":   "cph232.m1.fastly-masque.net",
	"es":   "leto235.m1.fastly-masque.net",
	"fi":   "hel141.m1.fastly-masque.net",
	"fr":   "lfpb115.m1.fastly-masque.net",
	"gb":   "eglc860.m1.fastly-masque.net",
	"uk":   "eglc860.m1.fastly-masque.net",
	"gh":   "acc96.m1.fastly-masque.net",
	"ie":   "dub43.m1.fastly-masque.net",
	"it":   "lime121.m1.fastly-masque.net",
	"jp":   "rjtf770.m1.fastly-masque.net",
	"kr":   "icn145.m1.fastly-masque.net",
	"mx":   "mmqt107.m1.fastly-masque.net",
	"nl":   "ehrd229.m1.fastly-masque.net",
	"no":   "osl65.m1.fastly-masque.net",
	"nz":   "akl103.m1.fastly-masque.net",
	"pe":   "spjc128.m1.fastly-masque.net",
	"ph":   "mnl215.m1.fastly-masque.net",
	"pt":   "lis149.m1.fastly-masque.net",
	"se":   "essb127.m1.fastly-masque.net",
	"sg":   "wsat188.m1.fastly-masque.net",
	"th":   "bkk228.m1.fastly-masque.net",
	"us":   "us.m1.fastly-masque.net",
	"za":   "faor73.m1.fastly-masque.net",
}

// firefoxKnownEdgeIPs maps verified Fastly MASQUE hostnames to their real
// Fastly edge IPv4 addresses on port 2499 (TLSv1.3 h2, *.m1.fastly-masque.net).
// Used when local DNS fails, is poisoned, or stalls.
var firefoxKnownEdgeIPs = map[string][]string{
	"p.m1.fastly-masque.net":       {"23.235.42.11", "23.235.42.141", "23.235.42.200", "23.235.42.50"},
	"us.m1.fastly-masque.net":      {"23.235.42.1", "23.235.42.4"},
	"ca.m1.fastly-masque.net":      {"23.235.42.2", "23.235.42.5", "23.235.42.13"},
	"muc139.m1.fastly-masque.net":  {"23.235.42.8"},
	"lfpb115.m1.fastly-masque.net": {"23.235.42.9"},
	"eglc860.m1.fastly-masque.net": {"23.235.42.10"},
}

var (
	// Recommended pool stand-ins (Fastly nearest-site pool, distinct from single-city endpoints).
	firefoxPoolSpareIPs = []string{"23.235.42.141", "23.235.42.200", "23.235.42.50"}
	// Last-resort edge IPs outside the nearest-site pool for networks that block the pool.
	firefoxLastResortIPs = []string{"23.235.42.1", "23.235.42.7"}
)

// isFirefoxSinkholeOrPrivateIP flags ISP DNS-poisoning sinkholes (e.g. 10.10.34.x)
// and non-routable local addresses so Firefox VPN skips straight to clean Fastly edge IPs.
func isFirefoxSinkholeOrPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 10 && v4[1] == 10 && v4[2] == 34 {
			return true
		}
		if v4[0] == 0 || v4[0] >= 224 {
			return true
		}
	}
	return false
}

// resolveFirefoxDialAddrPreCheck resolves a hostname briefly while filtering out poisoned
// ISP DNS sinkholes; returns empty string if DNS fails/times out or yields only poisoned IPs.
func resolveFirefoxDialAddrPreCheck(ctx context.Context, dialAddr string) (resolvedAddr string, poisoned bool) {
	host, port, err := net.SplitHostPort(dialAddr)
	if err != nil {
		return dialAddr, false
	}
	if ip := net.ParseIP(host); ip != nil {
		if isFirefoxSinkholeOrPrivateIP(ip) {
			return "", true
		}
		return dialAddr, false
	}
	rCtx, cancel := subCtxWithBudget(ctx, 2500*time.Millisecond)
	defer cancel()
	ips, lErr := net.DefaultResolver.LookupIPAddr(rCtx, host)
	if lErr != nil || len(ips) == 0 {
		return "", false
	}
	var cleanV4, cleanV6 net.IP
	sawBad := false
	for _, entry := range ips {
		if isFirefoxSinkholeOrPrivateIP(entry.IP) {
			sawBad = true
			continue
		}
		if entry.IP.To4() != nil {
			if cleanV4 == nil {
				cleanV4 = entry.IP
			}
		} else if cleanV6 == nil {
			cleanV6 = entry.IP
		}
	}
	if cleanV4 != nil {
		return net.JoinHostPort(cleanV4.String(), port), false
	}
	if cleanV6 != nil {
		return net.JoinHostPort(cleanV6.String(), port), false
	}
	return "", sawBad
}

func summarizeFirefoxErrShort(err error) string {
	if err == nil {
		return ""
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "407") || strings.Contains(low, "401") || strings.Contains(low, "proxy auth"):
		return "Auth 401/407"
	case strings.Contains(low, "400"):
		return "HTTP 400"
	case strings.Contains(low, "403"):
		return "HTTP 403"
	case strings.Contains(low, "451"):
		return "HTTP 451"
	case strings.Contains(low, "502") || strings.Contains(low, "503"):
		return "HTTP 502/503"
	case strings.Contains(low, "x509") || strings.Contains(low, "certificate"):
		return "TLS Cert"
	case strings.Contains(low, "no such host") || strings.Contains(low, "dns") || strings.Contains(low, "sinkhole"):
		return "DNS"
	case strings.Contains(low, "deadline") || strings.Contains(low, "timeout"):
		return "Timeout"
	case strings.Contains(low, "connection reset") || strings.Contains(low, "broken pipe"):
		return "Reset"
	case strings.Contains(low, "connection refused"):
		return "Refused"
	case strings.Contains(low, "eof"):
		return "EOF"
	default:
		return "Network"
	}
}

var (
	firefoxLiveEndpointsMu        sync.RWMutex
	firefoxLiveEndpoints          map[string]string
	firefoxLiveEndpointsFetchedAt time.Time
)

func isDeadOrInvalidFirefoxHost(raw string) bool {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	h = strings.TrimRight(h, "/")
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = strings.ToLower(strings.TrimSpace(hostOnly))
	}
	if h == "" || strings.ContainsAny(h, " \t\r\n/\\") {
		return true
	}
	// Reject known non-existent/retired edge hostnames that would always fail DNS.
	switch h {
	case "api8.m1.fastly-masque.net", "proxy.m1.fastly-masque.net", "de.m1.fastly-masque.net", "gb.m1.fastly-masque.net", "nl.m1.fastly-masque.net":
		return true
	}
	return false
}

type firefoxProxyAuthError struct {
	statusCode int
	msg        string
}

func (e *firefoxProxyAuthError) Error() string { return e.msg }

func isFirefoxProxyAuthError(err error) bool {
	var ae *firefoxProxyAuthError
	return errors.As(err, &ae)
}

type firefoxConnectStatusError struct {
	proto      string
	statusCode int
	msg        string
}

func (e *firefoxConnectStatusError) Error() string { return e.msg }

func isFirefoxConnectStatus(err error, statusCode int) bool {
	var se *firefoxConnectStatusError
	return errors.As(err, &se) && se.statusCode == statusCode
}

func isFirefoxConnectAnyStatus(err error) bool {
	var se *firefoxConnectStatusError
	return errors.As(err, &se)
}

var (
	firefoxRedactBearerRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)
	firefoxRedactJWTRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*`)
	firefoxRedactKVRe     = regexp.MustCompile(`(?i)\b(access_token|refresh_token|id_token|token|password|passwd|secret|proxy-authorization|authorization|set-cookie|cookie)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s;,]+)`)
)

// sanitizeFirefoxBearerToken strips surrounding whitespace, quotes, and any repeated
// "Bearer " prefix, and rejects tokens containing internal whitespace or control characters.
func sanitizeFirefoxBearerToken(raw string) string {
	tok := strings.TrimSpace(raw)
	for {
		trimmed := strings.Trim(tok, "\"'`")
		trimmed = strings.TrimSpace(trimmed)
		if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "bearer ") {
			trimmed = strings.TrimSpace(trimmed[7:])
		}
		if trimmed == tok {
			break
		}
		tok = trimmed
	}
	if tok == "" {
		return ""
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c <= 0x20 || c == 0x7f || c == '"' || c == '\'' {
			return ""
		}
	}
	return tok
}

func sanitizeFirefoxDiagText(raw string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 160
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = firefoxRedactBearerRe.ReplaceAllString(s, "Bearer [redacted]")
	s = firefoxRedactJWTRe.ReplaceAllString(s, "[jwt-redacted]")
	s = firefoxRedactKVRe.ReplaceAllString(s, "$1$2[redacted]")
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxLen {
		out = strings.TrimSpace(out[:maxLen]) + "..."
	}
	return out
}

// applyFirefoxControlPlaneHeaders sets the desktop Firefox request headers for
// Guardian, Firefox Accounts, and Remote Settings calls. Accept-Encoding is
// pinned to identity to prevent HTTP 406 rejections on HTTP/1.1 OAuth paths.
func applyFirefoxControlPlaneHeaders(req *http.Request) {
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
}

// applyFirefoxGuardianHeaders sets the headers expected by Guardian API calls.
func applyFirefoxGuardianHeaders(req *http.Request, accessToken string) {
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "max-age=0")
	applyFirefoxControlPlaneHeaders(req)
}

// isFirefoxAllowedDestinationPort reports whether port is in the set of TCP
// destination ports accepted by the upstream CONNECT proxy (others return 502).
func isFirefoxAllowedDestinationPort(port string) bool {
	switch strings.TrimSpace(port) {
	case "80", "443", "8080", "8443":
		return true
	}
	return false
}

func formatFirefoxConnectError(proto string, resp *http.Response) error {
	if resp == nil {
		return fmt.Errorf("firefox %s connect empty response", proto)
	}
	var parts []string
	if ps := sanitizeFirefoxDiagText(resp.Header.Get("Proxy-Status"), 100); ps != "" {
		parts = append(parts, "proxy-status="+ps)
	}
	if srv := sanitizeFirefoxDiagText(resp.Header.Get("Server"), 60); srv != "" {
		parts = append(parts, "server="+srv)
	}
	if ct := sanitizeFirefoxDiagText(resp.Header.Get("Content-Type"), 50); ct != "" {
		parts = append(parts, "ct="+ct)
	}
	if ra := sanitizeFirefoxDiagText(resp.Header.Get("Retry-After"), 24); ra != "" {
		parts = append(parts, "retry-after="+ra)
	}
	if resp.Body != nil {
		if rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 512)); err == nil && len(rawBody) > 0 {
			if snippet := sanitizeFirefoxDiagText(string(rawBody), 140); snippet != "" {
				parts = append(parts, "body="+snippet)
			}
		}
	}
	base := fmt.Sprintf("firefox %s connect status %d", proto, resp.StatusCode)
	if len(parts) > 0 {
		base += " (" + strings.Join(parts, "; ") + ")"
	}
	return &firefoxConnectStatusError{
		proto:      proto,
		statusCode: resp.StatusCode,
		msg:        base,
	}
}

type firefoxCandidateEndpoint struct {
	sniHost  string
	dialAddr string
	region   string
}

func splitFirefoxHostPortDefault(raw string) (host, addr string) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(strings.TrimPrefix(cleaned, "https://"), "http://")
	cleaned = strings.TrimRight(cleaned, "/")
	if h, p, err := net.SplitHostPort(cleaned); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h), net.JoinHostPort(strings.TrimSpace(h), strings.TrimSpace(p))
	}
	return cleaned, net.JoinHostPort(cleaned, firefoxDefaultProxyPort)
}

func buildFirefoxCandidateEndpoints(region, resolvedAddr, customHost string) []firefoxCandidateEndpoint {
	normRegion := normalizeFirefoxRegion(region)
	var out []firefoxCandidateEndpoint
	seen := make(map[string]struct{})
	add := func(sniHost, dialAddr, reg string) {
		sni := strings.TrimSpace(sniHost)
		dial := strings.TrimSpace(dialAddr)
		if sni == "" || dial == "" || isDeadOrInvalidFirefoxHost(sni) {
			return
		}
		key := strings.ToLower(sni) + "|" + strings.ToLower(dial)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, firefoxCandidateEndpoint{sniHost: sni, dialAddr: dial, region: reg})
	}

	// 1) Custom host (only if valid & not a known dead hostname).
	if strings.TrimSpace(customHost) != "" && !isDeadOrInvalidFirefoxHost(customHost) {
		cHost, cAddr := splitFirefoxHostPortDefault(customHost)
		add(cHost, cAddr, normRegion)
	}

	// 2) Selected region's live/static hostname via DNS, same hostname on port 443 fallback,
	// then via verified direct IP(s).
	if strings.TrimSpace(resolvedAddr) != "" {
		rHost, rAddr := splitFirefoxHostPortDefault(resolvedAddr)
		_, rPort, err := net.SplitHostPort(rAddr)
		if err != nil || rPort == "" {
			rPort = firefoxDefaultProxyPort
		}
		add(rHost, rAddr, normRegion)
		if ips, ok := firefoxKnownEdgeIPs[strings.ToLower(rHost)]; ok {
			for _, ip := range ips {
				add(rHost, net.JoinHostPort(ip, rPort), normRegion)
			}
		}
		if rPort != "443" {
			add(rHost, net.JoinHostPort(rHost, "443"), normRegion)
		}
	}

	// 3) Auto/recommended Fastly anycast hostname via DNS (port 2499, then 443 fallback).
	autoAddr := net.JoinHostPort(firefoxDefaultAutoProxy, firefoxDefaultProxyPort)
	add(firefoxDefaultAutoProxy, autoAddr, "auto")
	if firefoxDefaultProxyPort != "443" {
		add(firefoxDefaultAutoProxy, net.JoinHostPort(firefoxDefaultAutoProxy, "443"), "auto")
	}

	// 4) Verified Fastly pool direct IPs with p.m1.fastly-masque.net SNI (bypasses broken/poisoned DNS).
	for _, ip := range firefoxPoolSpareIPs {
		add(firefoxDefaultAutoProxy, net.JoinHostPort(ip, firefoxDefaultProxyPort), "auto")
	}

	// 5) Last-resort Fastly edge IPs outside the nearest pool.
	for _, ip := range firefoxLastResortIPs {
		add(firefoxDefaultAutoProxy, net.JoinHostPort(ip, firefoxDefaultProxyPort), "auto")
	}
	return out
}

var (
	firefoxFilterVersionTermRe = regexp.MustCompile(`^env\.version\s*\|\s*versionCompare\(\s*(?:"([^"]*)"|'([^']*)')\s*\)\s*(<=|>=|===|!==|==|!=|<|>)\s*(-?\d+)$`)
	firefoxFilterCountryTermRe = regexp.MustCompile(`^env\.country\s*(===|!==|==|!=)\s*(?:"([^"]*)"|'([^']*)')$`)
)

type firefoxVersionPart struct {
	numA   int64
	strB   string
	hasB   bool
	numC   int64
	extraD string
	hasD   bool
}

func firefoxLeadingInt(s string) (int64, string) {
	end := 0
	if end < len(s) && (s[end] == '-' || s[end] == '+') {
		end++
	}
	digitsStart := end
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == digitsStart {
		return 0, s
	}
	n, err := strconv.ParseInt(s[:end], 10, 64)
	if err != nil {
		return 0, s[end:]
	}
	return n, s[end:]
}

func parseFirefoxVersionPart(part string) firefoxVersionPart {
	var vp firefoxVersionPart
	if part == "" {
		return vp
	}
	if part == "*" {
		vp.numA = 1<<31 - 1
		return vp
	}
	numA, rest := firefoxLeadingInt(part)
	vp.numA = numA
	if strings.HasPrefix(rest, "+") {
		vp.numA++
		vp.strB, vp.hasB = "pre", true
		return vp
	}
	if rest == "" {
		return vp
	}
	idx := strings.IndexAny(rest, "0123456789+-")
	if idx < 0 {
		vp.strB, vp.hasB = rest, true
		return vp
	}
	if idx > 0 {
		vp.strB, vp.hasB = rest[:idx], true
	}
	numC, extra := firefoxLeadingInt(rest[idx:])
	vp.numC = numC
	if extra != "" {
		vp.extraD, vp.hasD = extra, true
	}
	return vp
}

func compareFirefoxInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func compareFirefoxOptStr(a string, hasA bool, b string, hasB bool) int {
	switch {
	case !hasA && !hasB:
		return 0
	case !hasA:
		return 1
	case !hasB:
		return -1
	}
	return strings.Compare(a, b)
}

// compareFirefoxToolkitVersions implements Mozilla nsIVersionComparator semantics.
func compareFirefoxToolkitVersions(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	for i := 0; i < len(aParts) || i < len(bParts); i++ {
		var ap, bp string
		if i < len(aParts) {
			ap = aParts[i]
		}
		if i < len(bParts) {
			bp = bParts[i]
		}
		pa, pb := parseFirefoxVersionPart(ap), parseFirefoxVersionPart(bp)
		if c := compareFirefoxInt64(pa.numA, pb.numA); c != 0 {
			return c
		}
		if c := compareFirefoxOptStr(pa.strB, pa.hasB, pb.strB, pb.hasB); c != 0 {
			return c
		}
		if c := compareFirefoxInt64(pa.numC, pb.numC); c != 0 {
			return c
		}
		if c := compareFirefoxOptStr(pa.extraD, pa.hasD, pb.extraD, pb.hasD); c != 0 {
			return c
		}
	}
	return 0
}

func compareFirefoxInts(got int, op string, want int) bool {
	switch op {
	case "<":
		return got < want
	case "<=":
		return got <= want
	case ">":
		return got > want
	case ">=":
		return got >= want
	case "==", "===":
		return got == want
	case "!=", "!==":
		return got != want
	}
	return false
}

// evaluateFirefoxServerFilter evaluates the Remote Settings JEXL subset
// (conjunctions of env.version versionCompare and env.country equality terms).
// Unsupported expressions fail closed.
func evaluateFirefoxServerFilter(expr, firefoxVer, country string) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil
	}
	if strings.Contains(expr, "||") {
		return false, fmt.Errorf("unsupported filter expression %q", expr)
	}
	for _, rawTerm := range strings.Split(expr, "&&") {
		term := strings.TrimSpace(rawTerm)
		for strings.HasPrefix(term, "(") && strings.HasSuffix(term, ")") {
			term = strings.TrimSpace(term[1 : len(term)-1])
		}
		if m := firefoxFilterVersionTermRe.FindStringSubmatch(term); m != nil {
			version := strings.TrimSpace(firefoxVer)
			if version == "" {
				version = firefoxDefaultFilterVersion
			}
			want, err := strconv.Atoi(m[4])
			if err != nil {
				return false, fmt.Errorf("unsupported filter expression %q", expr)
			}
			if !compareFirefoxInts(compareFirefoxToolkitVersions(version, m[1]+m[2]), m[3], want) {
				return false, nil
			}
			continue
		}
		if m := firefoxFilterCountryTermRe.FindStringSubmatch(term); m != nil {
			equal := strings.EqualFold(strings.TrimSpace(country), m[2]+m[3])
			if (m[1] == "==" || m[1] == "===") != equal {
				return false, nil
			}
			continue
		}
		return false, fmt.Errorf("unsupported filter expression term %q", term)
	}
	return true, nil
}

func fetchLiveFirefoxServerList(ctx context.Context) map[string]string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, firefoxRemoteSettingsURL, nil)
	if err != nil {
		return nil
	}
	applyFirefoxControlPlaneHeaders(req)
	req.Header.Set("Accept", "application/json")
	cli := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil
	}
	var payload struct {
		Data []struct {
			Code             string `json:"code"`
			Name             string `json:"name"`
			FilterExpression string `json:"filter_expression"`
			Cities           []struct {
				Servers []struct {
					Hostname    string `json:"hostname"`
					Port        int    `json:"port"`
					Quarantined bool   `json:"quarantined"`
					Protocols   []struct {
						Name   string `json:"name"`
						Scheme string `json:"scheme"`
						Host   string `json:"host"`
						Port   int    `json:"port"`
					} `json:"protocols"`
				} `json:"servers"`
			} `json:"cities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil
	}
	out := make(map[string]string)
	for _, rec := range payload.Data {
		if matched, fErr := evaluateFirefoxServerFilter(rec.FilterExpression, firefoxDefaultFilterVersion, ""); fErr != nil || !matched {
			continue
		}
		code := strings.ToLower(strings.TrimSpace(rec.Code))
		if code == "rec" {
			code = "auto"
		}
		if code != "auto" && len(code) != 2 {
			continue
		}
		nameLower := strings.ToLower(strings.TrimSpace(rec.Name))
		for _, city := range rec.Cities {
			for _, srv := range city.Servers {
				if srv.Quarantined {
					continue
				}
				host := strings.TrimSpace(srv.Hostname)
				port := srv.Port
				for _, proto := range srv.Protocols {
					pName := strings.ToLower(strings.TrimSpace(proto.Name))
					if pName == "connect" || pName == "masque" {
						if ph := strings.TrimSpace(proto.Host); ph != "" {
							host = ph
						}
						if proto.Port > 0 {
							port = proto.Port
						}
						if pName == "connect" {
							break
						}
					}
				}
				if host == "" || isDeadOrInvalidFirefoxHost(host) {
					continue
				}
				if !strings.HasSuffix(strings.ToLower(host), ".fastly-masque.net") && !strings.Contains(host, ".") {
					continue
				}
				if port <= 0 {
					port = 443
				}
				addr := net.JoinHostPort(host, strconv.Itoa(port))
				// Avoid replacing the dedicated US endpoint with the CatchAll anycast record.
				if code == "us" {
					if existing, exists := out["us"]; exists && existing != "" {
						if strings.Contains(nameLower, "catchall") || strings.HasPrefix(strings.ToLower(host), "p.") {
							continue
						}
					}
				}
				if _, exists := out[code]; !exists || (code == "us" && strings.Contains(nameLower, "united states")) {
					out[code] = addr
				}
				break
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func resolveFirefoxEndpointHost(ctx context.Context, normRegion string) string {
	firefoxLiveEndpointsMu.RLock()
	cached := firefoxLiveEndpoints
	fetchedAt := firefoxLiveEndpointsFetchedAt
	firefoxLiveEndpointsMu.RUnlock()

	if cached == nil || time.Since(fetchedAt) > firefoxServerListCacheTTL {
		if fresh := fetchLiveFirefoxServerList(ctx); len(fresh) > 0 {
			firefoxLiveEndpointsMu.Lock()
			firefoxLiveEndpoints = fresh
			firefoxLiveEndpointsFetchedAt = time.Now()
			cached = fresh
			firefoxLiveEndpointsMu.Unlock()
		}
	}
	if cached != nil {
		if host, ok := cached[normRegion]; ok && strings.TrimSpace(host) != "" {
			return strings.TrimSpace(host)
		}
	}
	if host, ok := firefoxLocationEndpoints[normRegion]; ok && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return firefoxDefaultAutoProxy
}

func isFirefoxMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "firefox" || m == "ff" || m == "fpn" || m == "firefox-vpn"
}

func normalizeFirefoxRegion(region string) string {
	r := strings.ToLower(strings.TrimSpace(region))
	if r == "" || r == "auto" {
		return "auto"
	}
	if r == "uk" {
		return "gb"
	}
	if len(r) == 2 {
		if _, ok := firefoxLocationEndpoints[r]; ok {
			return r
		}
	}
	return "auto"
}

func firefoxProxyHostForRegion(region, customHost string) string {
	custom := strings.TrimSpace(customHost)
	if custom != "" && !isDeadOrInvalidFirefoxHost(custom) {
		_, addr := splitFirefoxHostPortDefault(custom)
		return addr
	}
	norm := normalizeFirefoxRegion(region)
	if host, ok := firefoxLocationEndpoints[norm]; ok {
		return net.JoinHostPort(host, firefoxDefaultProxyPort)
	}
	return net.JoinHostPort(firefoxDefaultAutoProxy, firefoxDefaultProxyPort)
}

func parseFirefoxTokenCandidates(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	}) {
		tok := sanitizeFirefoxBearerToken(part)
		if tok == "" {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

func buildFirefoxOAuthPKCEURL(codeChallenge, state string) string {
	q := url.Values{}
	q.Set("client_id", firefoxOAuthClientID)
	q.Set("scope", firefoxOAuthScope)
	q.Set("response_type", "code")
	q.Set("access_type", "offline")
	q.Set("action", "email")
	q.Set("context", "oauth_webchannel_v1")
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", strings.TrimSpace(codeChallenge))
	q.Set("state", strings.TrimSpace(state))
	return firefoxOAuthAuthURL + "?" + q.Encode()
}

func generateFirefoxPKCEPair() (verifier, challenge, state string, err error) {
	vBytes := make([]byte, 32)
	if _, err = rand.Read(vBytes); err != nil {
		return "", "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(vBytes)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])

	sBytes := make([]byte, 16)
	if _, err = rand.Read(sBytes); err != nil {
		return "", "", "", err
	}
	state = base64.RawURLEncoding.EncodeToString(sBytes)
	return verifier, challenge, state, nil
}

func isLikelyJWT(tok string) bool {
	cleaned := sanitizeFirefoxBearerToken(tok)
	if cleaned == "" {
		return false
	}
	parts := strings.Split(cleaned, ".")
	return len(parts) == 3 && len(parts[0]) >= 8 && len(parts[1]) >= 8 && len(parts[2]) >= 8
}

func parseJWTExpiry(tok string) time.Time {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0)
}

const (
	firefoxH2PoolMaxSize     = 6
	firefoxH2ScaleStreams    = 4
	firefoxH2MaxReadFrame    = 256 * 1024
	firefoxH1PoolMaxSize     = 4
	firefoxH1PoolMaxIdleAge  = 18 * time.Second
	firefoxH2UploadBufSize   = 512 * 1024
	firefoxH1ReadBufSize     = 64 * 1024
	firefoxDNSCacheMax       = 512
	firefoxDNSCacheMinTTL    = 15 * time.Second
	firefoxDNSCacheMaxTTL    = 5 * time.Minute
	firefoxDoHIdleMaxAge     = 55 * time.Second
)

type firefoxDNSCacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

type firefoxDNSInflight struct {
	done chan struct{}
	resp []byte
	err  error
}

type firefoxH2PoolEntry struct {
	cc      *http2.ClientConn
	tlsConn net.Conn
}

type firefoxH1PoolEntry struct {
	conn      net.Conn
	createdAt time.Time
}

type firefoxSession struct {
	mu                   sync.RWMutex
	proxyAddr            string
	proxyHost            string
	dialAddr             string
	transportMode        string // "auto" | "h3" | "h2" | "h1"
	ipMode               string // "all" | "ipv4" | "ipv6"
	fragPreferred        atomic.Bool
	preferredProto       atomic.Int32 // 0 = h2, 1 = h1, 2 = h3
	region               string
	jwt                  string
	jwtExpiry            time.Time
	jwtSource            string // "guardian" | "direct-jwt"
	directProxyPassJWTs  []string
	accessTokens         []string
	refreshToken         string
	tokenIdx             int
	guardianBaseURL      string
	httpClientOverride   *http.Client
	refreshingMidSession atomic.Bool
	dialUpstream         func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsCache             tls.ClientSessionCache
	ffTLSCache           utls.ClientSessionCache
	h1Mu                 sync.Mutex
	h1Pool               []firefoxH1PoolEntry
	h1Warming            atomic.Int32
	h2Mu                 sync.Mutex
	h2CC                 *http2.ClientConn
	h2TLSConn            net.Conn
	h2Pool               []firefoxH2PoolEntry
	h2Transport          *http2.Transport
	h2RR                 uint64
	h2Warming            atomic.Int32
	h3Mu                 sync.Mutex
	h3Conn               *http3.ClientConn
	h3QConn              *quic.Conn
	h3Tr                 *http3.Transport
	h3QTr                *quic.Transport
	h3UDPConn            *net.UDPConn
	dohMu                sync.Mutex
	dohRW                io.ReadWriteCloser
	dohTLS               *tls.Conn
	dohBR                *bufio.Reader
	dohLastUsed          time.Time
	dnsMu                sync.Mutex
	dnsCache             map[string]firefoxDNSCacheEntry
	dnsInflight          map[string]*firefoxDNSInflight
	stopCh               chan struct{}
	closed               atomic.Bool
}

var (
	errFirefoxH2Unavailable = errors.New("proxy did not negotiate HTTP/2")
	errFirefoxH1Unavailable = errors.New("proxy did not take HTTP/1.1")
	firefoxGoTLSFallback    atomic.Bool
)

// isFirefoxH2SpecificError reports whether err is specific to HTTP/2 framing/ALPN
// negotiation, justifying fallback from HTTP/2 to HTTP/1.1 on the same TCP path.
func isFirefoxH2SpecificError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errFirefoxH2Unavailable) {
		return true
	}
	var connErr http2.ConnectionError
	var goAwayErr http2.GoAwayError
	if errors.As(err, &connErr) || errors.As(err, &goAwayErr) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "h2 alpn mismatch")
}

// buildFirefoxClientHelloSpec returns the desktop Firefox 158 ClientHello spec
// (cipher suites, extensions, and post-quantum X25519MLKEM768 key share order)
// offering the given ALPN protocols.
func buildFirefoxClientHelloSpec(alpn ...string) *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384, utls.CurveP521,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: alpn},
			&utls.StatusRequestExtension{},
			&utls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP521AndSHA512, utls.ECDSAWithSHA1,
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519MLKEM768}, {Group: utls.X25519}, {Group: utls.CurveP256},
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP521AndSHA512,
				utls.PSSWithSHA256, utls.PSSWithSHA384, utls.PSSWithSHA512,
				utls.PKCS1WithSHA256, utls.PKCS1WithSHA384, utls.PKCS1WithSHA512,
				utls.ECDSAWithSHA1, utls.PKCS1WithSHA1,
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.FakeRecordSizeLimitExtension{Limit: 0x4001},
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
				utls.CertCompressionZlib, utls.CertCompressionBrotli, utls.CertCompressionZstd,
			}},
			&utls.GREASEEncryptedClientHelloExtension{
				CandidateCipherSuites: []utls.HPKESymmetricCipherSuite{
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM},
					{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305},
				},
				CandidatePayloadLens: []uint16{224},
			},
			&utls.UtlsPreSharedKeyExtension{},
		},
	}
}

// ClientHello split modes for SNI-based middlebox evasion.
const (
	firefoxHelloSplitAuto      = "auto"
	firefoxHelloSplitOff       = "off"
	firefoxHelloSplitFirstByte = "first-byte"
	firefoxHelloSplitSNI       = "sni"
	firefoxHelloSplitRecord    = "record"
)

type firefoxHelloSplitConn struct {
	net.Conn
	mode string
}

func isFirefoxClientHelloRecord(p []byte) bool {
	return len(p) > 5 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x01
}

// findFirefoxHelloSNIOffset returns the offset of the first byte of the server
// name inside a single TLS ClientHello record.
func findFirefoxHelloSNIOffset(p []byte) (int, error) {
	errBad := errors.New("not a ClientHello with a server name")
	at := 5 + 4 + 2 + 32 // record header, handshake header, version, random
	skip := func(lengthBytes int) bool {
		if at+lengthBytes > len(p) {
			return false
		}
		n := 0
		for _, b := range p[at : at+lengthBytes] {
			n = n<<8 | int(b)
		}
		at += lengthBytes + n
		return at <= len(p)
	}
	if !skip(1) || !skip(2) || !skip(1) || at+2 > len(p) {
		return 0, errBad
	}
	end := at + 2 + int(binary.BigEndian.Uint16(p[at:]))
	at += 2
	if end > len(p) {
		end = len(p)
	}
	for at+4 <= end {
		kind := binary.BigEndian.Uint16(p[at:])
		size := int(binary.BigEndian.Uint16(p[at+2:]))
		body := at + 4
		if body+size > end {
			return 0, errBad
		}
		if kind == 0 {
			if size < 6 || p[body+2] != 0 {
				return 0, errBad
			}
			nameLen := int(binary.BigEndian.Uint16(p[body+3:]))
			if nameLen == 0 || body+5+nameLen > end {
				return 0, errBad
			}
			return body + 5, nil
		}
		at = body + size
	}
	return 0, errBad
}

// splitFirefoxHelloRecords frames a single ClientHello record as two TLS
// records split right after the first byte of the SNI hostname.
func splitFirefoxHelloRecords(p []byte) ([]byte, error) {
	const headerLen = 5
	if len(p) <= headerLen || int(binary.BigEndian.Uint16(p[3:])) != len(p)-headerLen {
		return nil, errors.New("not one whole ClientHello record")
	}
	start, err := findFirefoxHelloSNIOffset(p)
	if err != nil {
		return nil, err
	}
	cut := start + 1
	out := make([]byte, 0, len(p)+headerLen)
	out = append(out, p[:3]...)
	out = binary.BigEndian.AppendUint16(out, uint16(cut-headerLen))
	out = append(out, p[headerLen:cut]...)
	out = append(out, p[:3]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(p)-cut))
	return append(out, p[cut:]...), nil
}

func wrapFirefoxHelloSplit(conn net.Conn, mode string) net.Conn {
	switch mode {
	case firefoxHelloSplitFirstByte, firefoxHelloSplitSNI, firefoxHelloSplitRecord:
		return &firefoxHelloSplitConn{Conn: conn, mode: mode}
	}
	return conn
}

func (c *firefoxHelloSplitConn) Write(p []byte) (int, error) {
	if !isFirefoxClientHelloRecord(p) {
		return c.Conn.Write(p)
	}
	if c.mode == firefoxHelloSplitRecord {
		out, err := splitFirefoxHelloRecords(p)
		if err != nil {
			return c.Conn.Write(p)
		}
		if _, err := c.Conn.Write(out); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	var segments [][]byte
	switch c.mode {
	case firefoxHelloSplitFirstByte:
		segments = [][]byte{p[:1], p[1:]}
	case firefoxHelloSplitSNI:
		start, err := findFirefoxHelloSNIOffset(p)
		if err != nil || start+1 >= len(p) {
			return c.Conn.Write(p)
		}
		segments = [][]byte{p[:start], p[start : start+1], p[start+1:]}
	default:
		return c.Conn.Write(p)
	}
	total := 0
	for _, seg := range segments {
		n, err := c.Conn.Write(seg)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// tuneFirefoxTCPConn enables TCP_NODELAY and keep-alive while intentionally leaving
// SO_RCVBUF/SO_SNDBUF unset so Android's Linux kernel keeps dynamic TCP window autotuning
// active (explicit SetReadBuffer/SetWriteBuffer locks the socket to 2*rmem_max and can
// cap single-TCP HTTP/2 downloads far below tcp_rmem max on mobile kernels).
func tuneFirefoxTCPConn(raw net.Conn) {
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

func dialFirefoxTCPPreferV4(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), addr string) (net.Conn, error) {
	return dialFirefoxTCPWithIPMode(ctx, dial, addr, "all")
}

func dialFirefoxTCPWithIPMode(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), addr, ipMode string) (net.Conn, error) {
	normMode := normalizeWarpScanIPMode(ipMode)
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() == nil {
				if normMode == "ipv4" {
					return nil, errors.New("ipv6 endpoint skipped in ipv4-only mode")
				}
				return dial(ctx, "tcp6", addr)
			}
			if normMode == "ipv6" {
				return nil, errors.New("ipv4 endpoint skipped in ipv6-only mode")
			}
			return dial(ctx, "tcp4", addr)
		}
	}
	if normMode == "ipv6" {
		return dial(ctx, "tcp6", addr)
	}
	if normMode == "ipv4" {
		return dial(ctx, "tcp4", addr)
	}
	v4Ctx, v4Cancel := subCtxWithBudget(ctx, 2800*time.Millisecond)
	conn, err4 := dial(v4Ctx, "tcp4", addr)
	v4Cancel()
	if err4 == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, err4
	}
	return dial(ctx, "tcp", addr)
}

func shouldRetryFirefoxTLSWithFrag(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "x509") || strings.Contains(low, "certificate") || strings.Contains(low, "unknown authority") ||
		strings.Contains(low, "skipped in ipv4-only") || strings.Contains(low, "skipped in ipv6-only") {
		return false
	}
	return true
}

func wrapFirefoxFragConn(raw net.Conn) net.Conn {
	return &mciFragmentingConn{
		Conn:           raw,
		fragMin:        12,
		fragMax:        32,
		maxFragWrites:  1,
		fragLimitBytes: 512,
		noDelay:        false,
	}
}

// dialFirefoxTLSWithFragFallback connects using the selected IP mode and falls back to
// ClientHello TCP segmentation (mciFragmentingConn) when SNI-based DPI drops the handshake.
func dialFirefoxTLSWithFragFallback(
	ctx context.Context,
	dial func(context.Context, string, string) (net.Conn, error),
	addr string,
	tlsCfg *tls.Config,
) (*tls.Conn, error) {
	tc, _, err := dialFirefoxTLSWithFragMode(ctx, dial, addr, tlsCfg, "all", false)
	return tc, err
}

func dialFirefoxTLSWithFragMode(
	ctx context.Context,
	dial func(context.Context, string, string) (net.Conn, error),
	addr string,
	tlsCfg *tls.Config,
	ipMode string,
	preferFrag bool,
) (*tls.Conn, bool, error) {
	if preferFrag {
		rawF, errF := dialFirefoxTCPWithIPMode(ctx, dial, addr, ipMode)
		if errF == nil {
			tuneFirefoxTCPConn(rawF)
			tcF := tls.Client(wrapFirefoxFragConn(rawF), tlsCfg.Clone())
			if hErrF := tcF.HandshakeContext(ctx); hErrF == nil {
				return tcF, true, nil
			}
			_ = rawF.Close()
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
	}

	raw, err := dialFirefoxTCPWithIPMode(ctx, dial, addr, ipMode)
	if err != nil {
		return nil, false, err
	}
	tuneFirefoxTCPConn(raw)
	tryCtx, tryCancel := subCtxWithBudget(ctx, 2500*time.Millisecond)
	tc := tls.Client(raw, tlsCfg.Clone())
	hErr := tc.HandshakeContext(tryCtx)
	tryCancel()
	if hErr == nil {
		return tc, false, nil
	}
	_ = raw.Close()
	if !shouldRetryFirefoxTLSWithFrag(hErr) || ctx.Err() != nil {
		return nil, false, hErr
	}
	// Retry once with irregular ClientHello TCP fragmentation (up to 512 bytes)
	// so SNI and TLS 1.3 extensions are split across separate TCP segments.
	raw2, err2 := dialFirefoxTCPWithIPMode(ctx, dial, addr, ipMode)
	if err2 != nil {
		return nil, false, hErr
	}
	tuneFirefoxTCPConn(raw2)
	tc2 := tls.Client(wrapFirefoxFragConn(raw2), tlsCfg.Clone())
	if hErr2 := tc2.HandshakeContext(ctx); hErr2 != nil {
		_ = raw2.Close()
		return nil, false, hErr2
	}
	return tc2, true, nil
}

func dialFirefoxUTLSOnce(
	ctx context.Context,
	dial func(context.Context, string, string) (net.Conn, error),
	addr, sniHost, ipMode, splitMode string,
	ffCache utls.ClientSessionCache,
	alpn ...string,
) (net.Conn, string, error) {
	raw, err := dialFirefoxTCPWithIPMode(ctx, dial, addr, ipMode)
	if err != nil {
		return nil, "", err
	}
	tuneFirefoxTCPConn(raw)
	wrapped := raw
	if splitMode != "" && splitMode != firefoxHelloSplitAuto && splitMode != firefoxHelloSplitOff {
		wrapped = wrapFirefoxHelloSplit(raw, splitMode)
	}
	uConn := utls.UClient(wrapped, &utls.Config{
		RootCAs:            getRamerVerifiedRootCAs(),
		ServerName:         sniHost,
		ClientSessionCache: ffCache,
		OmitEmptyPsk:       true,
	}, utls.HelloCustom)
	if err := uConn.ApplyPreset(buildFirefoxClientHelloSpec(alpn...)); err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	return uConn, uConn.ConnectionState().NegotiatedProtocol, nil
}

// dialFirefoxUpstreamTLS dials using desktop Firefox 158 uTLS ClientHello first
// (reserving half the context deadline budget) and falls back to Go crypto/tls
// if the network drops or rejects Firefox's hello. Deterministic SNI splitting is
// applied when DPI drops the initial ClientHello.
func dialFirefoxUpstreamTLS(
	ctx context.Context,
	dial func(context.Context, string, string) (net.Conn, error),
	addr, sniHost, ipMode string,
	alpn []string,
	goCache tls.ClientSessionCache,
	ffCache utls.ClientSessionCache,
	preferFrag bool,
) (net.Conn, string, bool, error) {
	wantH2 := len(alpn) > 0 && alpn[0] == "h2"
	checkALPN := func(got string) error {
		if wantH2 {
			if got != "h2" {
				return fmt.Errorf("%w: negotiated %q", errFirefoxH2Unavailable, got)
			}
			return nil
		}
		if got == "http/1.1" || got == "" {
			return nil
		}
		return fmt.Errorf("%w: negotiated %q", errFirefoxH1Unavailable, got)
	}
	halfCtx := func(parent context.Context) (context.Context, context.CancelFunc) {
		dl, ok := parent.Deadline()
		if !ok {
			return context.WithCancel(parent)
		}
		rem := time.Until(dl)
		if rem <= 400*time.Millisecond {
			return context.WithCancel(parent)
		}
		return context.WithTimeout(parent, rem/2)
	}
	tryGoTLS := func(parent context.Context, split bool) (net.Conn, string, bool, error) {
		tc, usedFrag, err := dialFirefoxTLSWithFragMode(parent, dial, addr, &tls.Config{
			ServerName:         sniHost,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         alpn,
			ClientSessionCache: goCache,
			RootCAs:            getRamerVerifiedRootCAs(),
		}, ipMode, split)
		if err != nil {
			return nil, "", usedFrag, err
		}
		got := tc.ConnectionState().NegotiatedProtocol
		if aErr := checkALPN(got); aErr != nil {
			_ = tc.Close()
			return nil, got, usedFrag, aErr
		}
		return tc, got, usedFrag, nil
	}

	if firefoxGoTLSFallback.Load() {
		return tryGoTLS(ctx, preferFrag)
	}

	ffCtx, ffCancel := halfCtx(ctx)
	defer ffCancel()
	splitMode := firefoxHelloSplitAuto
	if preferFrag {
		splitMode = firefoxHelloSplitSNI
	}
	conn, got, err := dialFirefoxUTLSOnce(ffCtx, dial, addr, sniHost, ipMode, splitMode, ffCache, alpn...)
	if err == nil {
		if aErr := checkALPN(got); aErr != nil {
			_ = conn.Close()
			return nil, got, preferFrag, aErr
		}
		return conn, got, preferFrag, nil
	}
	if !shouldRetryFirefoxTLSWithFrag(err) || ctx.Err() != nil {
		return nil, "", false, err
	}
	// If unsplit Firefox hello failed, try deterministic SNI split before falling back to Go TLS.
	if splitMode == firefoxHelloSplitAuto {
		splitCtx, splitCancel := subCtxWithBudget(ffCtx, 2500*time.Millisecond)
		sConn, sGot, sErr := dialFirefoxUTLSOnce(splitCtx, dial, addr, sniHost, ipMode, firefoxHelloSplitSNI, ffCache, alpn...)
		splitCancel()
		if sErr == nil {
			if aErr := checkALPN(sGot); aErr != nil {
				_ = sConn.Close()
				return nil, sGot, true, aErr
			}
			return sConn, sGot, true, nil
		}
	}
	// Fallback to Go crypto/tls; latch only if Go succeeds where Firefox hello failed.
	gConn, gGot, gFrag, gErr := tryGoTLS(ctx, preferFrag)
	if gErr == nil {
		firefoxGoTLSFallback.CompareAndSwap(false, true)
		return gConn, gGot, gFrag, nil
	}
	return nil, gGot, gFrag, gErr
}

func (s *firefoxSession) sessionCache() tls.ClientSessionCache {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsCache == nil {
		s.tlsCache = tls.NewLRUClientSessionCache(128)
	}
	return s.tlsCache
}

func (s *firefoxSession) firefoxSessionCache() utls.ClientSessionCache {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ffTLSCache == nil {
		s.ffTLSCache = utls.NewLRUClientSessionCache(32)
	}
	return s.ffTLSCache
}

func (s *firefoxSession) currentJWT() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.jwt
}

func (s *firefoxSession) currentJWTSource() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.jwtSource == "" {
		return "unknown"
	}
	return s.jwtSource
}

func (s *firefoxSession) setJWT(tok string, exp time.Time) {
	s.setJWTWithSource(tok, exp, "guardian")
}

func (s *firefoxSession) setJWTWithSource(tok string, exp time.Time, source string) {
	s.mu.Lock()
	s.jwt = sanitizeFirefoxBearerToken(tok)
	s.jwtExpiry = exp
	s.jwtSource = source
	s.mu.Unlock()
}

func (s *firefoxSession) clearCurrentJWT() {
	s.mu.Lock()
	s.jwt = ""
	s.jwtExpiry = time.Time{}
	s.jwtSource = ""
	s.mu.Unlock()
}

func (s *firefoxSession) hasOAuthCredentials() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.accessTokens) > 0 || strings.TrimSpace(s.refreshToken) != ""
}

func (s *firefoxSession) guardianURL(path string) string {
	base := strings.TrimRight(strings.TrimSpace(s.guardianBaseURL), "/")
	if base == "" {
		base = firefoxGuardianBaseURL
	}
	return base + path
}

func (s *firefoxSession) endpointSnapshot() (dialAddr, sniHost string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d := strings.TrimSpace(s.dialAddr)
	if d == "" {
		d = s.proxyAddr
	}
	return d, s.proxyHost
}

func (s *firefoxSession) proxyAddrSnapshot() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if strings.TrimSpace(s.proxyAddr) != "" {
		return s.proxyAddr
	}
	return net.JoinHostPort(s.proxyHost, firefoxDefaultProxyPort)
}

func (s *firefoxSession) closeH1Pool() {
	s.h1Mu.Lock()
	items := s.h1Pool
	s.h1Pool = nil
	s.h1Mu.Unlock()
	for _, it := range items {
		if it.conn != nil {
			_ = it.conn.Close()
		}
	}
}

func (s *firefoxSession) popH1Conn() net.Conn {
	now := time.Now()
	s.h1Mu.Lock()
	defer s.h1Mu.Unlock()
	for len(s.h1Pool) > 0 {
		idx := len(s.h1Pool) - 1
		it := s.h1Pool[idx]
		s.h1Pool = s.h1Pool[:idx]
		if it.conn == nil {
			continue
		}
		if now.Sub(it.createdAt) > firefoxH1PoolMaxIdleAge {
			_ = it.conn.Close()
			continue
		}
		return it.conn
	}
	return nil
}

func (s *firefoxSession) pushH1Conn(tc net.Conn) bool {
	if tc == nil || s.closed.Load() {
		if tc != nil {
			_ = tc.Close()
		}
		return false
	}
	now := time.Now()
	s.h1Mu.Lock()
	// Prune stale entries first
	alive := s.h1Pool[:0]
	for _, it := range s.h1Pool {
		if it.conn != nil && now.Sub(it.createdAt) <= firefoxH1PoolMaxIdleAge {
			alive = append(alive, it)
		} else if it.conn != nil {
			_ = it.conn.Close()
		}
	}
	s.h1Pool = alive
	if len(s.h1Pool) >= firefoxH1PoolMaxSize {
		s.h1Mu.Unlock()
		_ = tc.Close()
		return false
	}
	s.h1Pool = append(s.h1Pool, firefoxH1PoolEntry{conn: tc, createdAt: now})
	s.h1Mu.Unlock()
	return true
}

func (s *firefoxSession) dialFreshH1TLS(ctx context.Context) (net.Conn, error) {
	dialAddr, sniHost := s.endpointSnapshot()
	dial := s.dialUpstream
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
		dial = d.DialContext
	}
	tc, _, usedFrag, err := dialFirefoxUpstreamTLS(
		ctx,
		dial,
		dialAddr,
		sniHost,
		s.ipMode,
		[]string{"http/1.1"},
		s.sessionCache(),
		s.firefoxSessionCache(),
		s.fragPreferred.Load(),
	)
	if err == nil && usedFrag {
		s.fragPreferred.Store(true)
	}
	return tc, err
}

func (s *firefoxSession) warmH1PoolAsync(targetIdle int) {
	if s.closed.Load() {
		return
	}
	if targetIdle > firefoxH1PoolMaxSize {
		targetIdle = firefoxH1PoolMaxSize
	}
	s.h1Mu.Lock()
	cur := len(s.h1Pool)
	s.h1Mu.Unlock()
	if cur >= targetIdle {
		return
	}
	if !s.h1Warming.CompareAndSwap(0, 1) {
		return
	}
	go func() {
		defer func() {
			s.h1Warming.Store(0)
			_ = recover()
		}()
		for i := cur; i < targetIdle; i++ {
			if s.closed.Load() {
				return
			}
			select {
			case <-s.stopCh:
				return
			default:
			}
			wCtx, wCancel := context.WithTimeout(context.Background(), 6*time.Second)
			tc, err := s.dialFreshH1TLS(wCtx)
			wCancel()
			if err != nil {
				return
			}
			if !s.pushH1Conn(tc) {
				return
			}
		}
	}()
}

func (s *firefoxSession) closeH2Conn() {
	s.h2Mu.Lock()
	pool := s.h2Pool
	s.h2Pool = nil
	ccLegacy := s.h2CC
	tlsLegacy := s.h2TLSConn
	s.h2CC = nil
	s.h2TLSConn = nil
	s.h2Transport = nil
	s.h2Mu.Unlock()
	closedCC := make(map[*http2.ClientConn]struct{}, len(pool)+1)
	for _, entry := range pool {
		if entry.cc != nil {
			closedCC[entry.cc] = struct{}{}
			_ = entry.cc.Close()
		}
		if entry.tlsConn != nil {
			_ = entry.tlsConn.Close()
		}
	}
	if ccLegacy != nil {
		if _, done := closedCC[ccLegacy]; !done {
			_ = ccLegacy.Close()
		}
		if tlsLegacy != nil {
			_ = tlsLegacy.Close()
		}
	}
}

func (s *firefoxSession) invalidateH2Conn(expected *http2.ClientConn) {
	if expected == nil {
		return
	}
	s.h2Mu.Lock()
	var deadEntry firefoxH2PoolEntry
	found := false
	next := s.h2Pool[:0]
	for _, entry := range s.h2Pool {
		if entry.cc == expected {
			deadEntry = entry
			found = true
			continue
		}
		if entry.cc == nil {
			if entry.tlsConn != nil {
				_ = entry.tlsConn.Close()
			}
			continue
		}
		st := entry.cc.State()
		if st.Closed || st.Closing {
			_ = entry.cc.Close()
			if entry.tlsConn != nil {
				_ = entry.tlsConn.Close()
			}
			continue
		}
		next = append(next, entry)
	}
	s.h2Pool = next
	if s.h2CC == expected {
		if len(s.h2Pool) > 0 {
			s.h2CC = s.h2Pool[0].cc
			s.h2TLSConn = s.h2Pool[0].tlsConn
		} else {
			s.h2CC = nil
			s.h2TLSConn = nil
		}
	}
	s.h2Mu.Unlock()
	if found {
		_ = deadEntry.cc.Close()
		if deadEntry.tlsConn != nil {
			_ = deadEntry.tlsConn.Close()
		}
	} else {
		_ = expected.Close()
	}
}

func (s *firefoxSession) closeH3Conn() {
	s.h3Mu.Lock()
	qConn := s.h3QConn
	qTr := s.h3QTr
	udpConn := s.h3UDPConn
	s.h3Conn = nil
	s.h3QConn = nil
	s.h3Tr = nil
	s.h3QTr = nil
	s.h3UDPConn = nil
	s.h3Mu.Unlock()
	if qConn != nil {
		_ = qConn.CloseWithError(0, "session reset")
	}
	if qTr != nil {
		_ = qTr.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
}

func (s *firefoxSession) invalidateH3Conn(expected *http3.ClientConn) {
	s.h3Mu.Lock()
	if s.h3Conn != expected {
		s.h3Mu.Unlock()
		return
	}
	qConn := s.h3QConn
	qTr := s.h3QTr
	udpConn := s.h3UDPConn
	s.h3Conn = nil
	s.h3QConn = nil
	s.h3Tr = nil
	s.h3QTr = nil
	s.h3UDPConn = nil
	s.h3Mu.Unlock()
	if qConn != nil {
		_ = qConn.CloseWithError(0, "stream error")
	}
	if qTr != nil {
		_ = qTr.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
}

func (s *firefoxSession) closeDoHConn() {
	s.dohMu.Lock()
	tc := s.dohTLS
	rw := s.dohRW
	s.dohTLS = nil
	s.dohRW = nil
	s.dohBR = nil
	s.dohLastUsed = time.Time{}
	s.dohMu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
	if rw != nil {
		_ = rw.Close()
	}
}

func (s *firefoxSession) resetEndpoint(cand firefoxCandidateEndpoint) {
	s.closeDoHConn()
	s.closeH1Pool()
	s.closeH2Conn()
	s.closeH3Conn()

	s.mu.Lock()
	s.proxyHost = cand.sniHost
	s.dialAddr = cand.dialAddr
	s.proxyAddr = net.JoinHostPort(cand.sniHost, firefoxDefaultProxyPort)
	if _, port, err := net.SplitHostPort(cand.dialAddr); err == nil && port != "" {
		s.proxyAddr = net.JoinHostPort(cand.sniHost, port)
	}
	s.region = cand.region
	s.mu.Unlock()
	s.preferredProto.Store(0)
}

func (s *firefoxSession) close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	close(s.stopCh)
	s.closeDoHConn()
	s.closeH1Pool()
	s.closeH2Conn()
	s.closeH3Conn()
}

func (s *firefoxSession) buildHTTPClient(timeout time.Duration) *http.Client {
	if s.httpClientOverride != nil {
		return s.httpClientOverride
	}
	dial := s.dialUpstream
	if dial == nil {
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 25 * time.Second}
		dial = d.DialContext
	}
	rootCAs := getRamerVerifiedRootCAs()
	tr := &http.Transport{
		DialContext: dial,
		DialTLSContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			sni := addr
			if h, _, err := net.SplitHostPort(addr); err == nil {
				sni = h
			}
			// Negotiate http/1.1 so net/http.Transport never mismatches framing on custom DialTLSContext.
			tc, _, usedFrag, err := dialFirefoxUpstreamTLS(
				ctx,
				dial,
				addr,
				sni,
				s.ipMode,
				[]string{"http/1.1"},
				s.sessionCache(),
				s.firefoxSessionCache(),
				s.fragPreferred.Load(),
			)
			if err == nil && usedFrag {
				s.fragPreferred.Store(true)
			}
			return tc, err
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
		},
		IdleConnTimeout: 30 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func (s *firefoxSession) runH2KeepAlive(cc *http2.ClientConn) {
	defer func() { _ = recover() }()
	timer := time.NewTimer(firefoxH2KeepAliveInterval)
	defer timer.Stop()
	misses := 0
	for {
		select {
		case <-s.stopCh:
			return
		case <-timer.C:
			st := cc.State()
			if st.Closed || st.Closing {
				s.invalidateH2Conn(cc)
				return
			}
			pCtx, pCancel := context.WithTimeout(context.Background(), firefoxH2KeepAlivePingTimeout)
			err := cc.Ping(pCtx)
			pCancel()
			if err == nil {
				misses = 0
				timer.Reset(firefoxH2KeepAliveInterval)
				continue
			}
			closed := cc.State().Closed
			if misses++; misses < firefoxH2KeepAliveMisses && !closed {
				timer.Reset(firefoxH2KeepAliveRetry)
				continue
			}
			s.invalidateH2Conn(cc)
			return
		}
	}
}

func (s *firefoxSession) dialNewH2Entry(ctx context.Context) (firefoxH2PoolEntry, error) {
	dialAddr, sniHost := s.endpointSnapshot()
	dial := s.dialUpstream
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
		dial = d.DialContext
	}
	tlsConn, proto, usedFrag, err := dialFirefoxUpstreamTLS(
		ctx,
		dial,
		dialAddr,
		sniHost,
		s.ipMode,
		[]string{"h2", "http/1.1"},
		s.sessionCache(),
		s.firefoxSessionCache(),
		s.fragPreferred.Load(),
	)
	if err != nil {
		return firefoxH2PoolEntry{}, err
	}
	if usedFrag {
		s.fragPreferred.Store(true)
	}
	if proto != "h2" {
		_ = tlsConn.Close()
		return firefoxH2PoolEntry{}, fmt.Errorf("%w: negotiated %q", errFirefoxH2Unavailable, proto)
	}
	s.h2Mu.Lock()
	tr := s.h2Transport
	if tr == nil {
		var cfgErr error
		tr, cfgErr = http2.ConfigureTransports(&http.Transport{})
		if cfgErr != nil {
			s.h2Mu.Unlock()
			_ = tlsConn.Close()
			return firefoxH2PoolEntry{}, cfgErr
		}
		tr.StrictMaxConcurrentStreams = true
		tr.DisableCompression = true
		tr.MaxReadFrameSize = firefoxH2MaxReadFrame
		tr.ReadIdleTimeout = 30 * time.Second
		tr.PingTimeout = 15 * time.Second
		tr.WriteByteTimeout = 30 * time.Second
		s.h2Transport = tr
	}
	s.h2Mu.Unlock()
	cc, err := tr.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return firefoxH2PoolEntry{}, err
	}
	go s.runH2KeepAlive(cc)
	return firefoxH2PoolEntry{cc: cc, tlsConn: tlsConn}, nil
}

func (s *firefoxSession) warmH2PoolAsync(targetCount int) {
	if s.closed.Load() {
		return
	}
	if targetCount > firefoxH2PoolMaxSize {
		targetCount = firefoxH2PoolMaxSize
	}
	s.h2Mu.Lock()
	cur := len(s.h2Pool)
	s.h2Mu.Unlock()
	if cur >= targetCount {
		return
	}
	if !s.h2Warming.CompareAndSwap(0, 1) {
		return
	}
	go func() {
		defer func() {
			s.h2Warming.Store(0)
			_ = recover()
		}()
		for i := cur; i < targetCount; i++ {
			if s.closed.Load() {
				return
			}
			select {
			case <-s.stopCh:
				return
			default:
			}
			wCtx, wCancel := context.WithTimeout(context.Background(), 8*time.Second)
			entry, err := s.dialNewH2Entry(wCtx)
			wCancel()
			if err != nil {
				return
			}
			s.h2Mu.Lock()
			if s.closed.Load() || len(s.h2Pool) >= firefoxH2PoolMaxSize {
				s.h2Mu.Unlock()
				_ = entry.cc.Close()
				_ = entry.tlsConn.Close()
				return
			}
			s.h2Pool = append(s.h2Pool, entry)
			s.h2CC = s.h2Pool[0].cc
			s.h2TLSConn = s.h2Pool[0].tlsConn
			s.h2Mu.Unlock()
		}
	}()
}

func (s *firefoxSession) getOrDialH2Conn(ctx context.Context) (*http2.ClientConn, error) {
	s.h2Mu.Lock()
	// Prune closed/closing connections and pick the least-loaded healthy H2 conn
	alive := s.h2Pool[:0]
	var best *http2.ClientConn
	bestLoad := int(^uint(0) >> 1)
	for _, entry := range s.h2Pool {
		if entry.cc == nil {
			if entry.tlsConn != nil {
				_ = entry.tlsConn.Close()
			}
			continue
		}
		st := entry.cc.State()
		if st.Closed || st.Closing {
			_ = entry.cc.Close()
			if entry.tlsConn != nil {
				_ = entry.tlsConn.Close()
			}
			continue
		}
		alive = append(alive, entry)
		if entry.cc.CanTakeNewRequest() && st.StreamsActive < bestLoad {
			best = entry.cc
			bestLoad = st.StreamsActive
		}
	}
	s.h2Pool = alive
	poolLen := len(s.h2Pool)
	if best != nil {
		// Scale out in background if current connection is getting busy
		needScale := bestLoad >= firefoxH2ScaleStreams && poolLen < firefoxH2PoolMaxSize
		s.h2RR++
		// Rotate across healthy connections evenly when loads are similar
		if poolLen > 1 && bestLoad < firefoxH2ScaleStreams {
			start := int(s.h2RR % uint64(poolLen))
			for off := 0; off < poolLen; off++ {
				cand := s.h2Pool[(start+off)%poolLen].cc
				st := cand.State()
				if cand.CanTakeNewRequest() && st.StreamsActive <= bestLoad+2 {
					best = cand
					break
				}
			}
		}
		s.h2CC = best
		s.h2Mu.Unlock()
		if needScale {
			s.warmH2PoolAsync(poolLen + 1)
		}
		return best, nil
	}
	s.h2Mu.Unlock()

	entry, err := s.dialNewH2Entry(ctx)
	if err != nil {
		return nil, err
	}
	s.h2Mu.Lock()
	if s.closed.Load() {
		s.h2Mu.Unlock()
		_ = entry.cc.Close()
		_ = entry.tlsConn.Close()
		return nil, errors.New("firefox session closed")
	}
	if len(s.h2Pool) < firefoxH2PoolMaxSize {
		s.h2Pool = append(s.h2Pool, entry)
	}
	s.h2CC = entry.cc
	s.h2TLSConn = entry.tlsConn
	poolNow := len(s.h2Pool)
	s.h2Mu.Unlock()
	if poolNow < 3 {
		s.warmH2PoolAsync(3)
	}
	return entry.cc, nil
}

func (s *firefoxSession) getOrDialH3Conn(ctx context.Context) (*http3.ClientConn, error) {
	s.h3Mu.Lock()
	defer s.h3Mu.Unlock()
	if s.h3Conn != nil {
		select {
		case <-s.h3Conn.Context().Done():
			qConn := s.h3QConn
			qTr := s.h3QTr
			udpConn := s.h3UDPConn
			s.h3Conn = nil
			s.h3QConn = nil
			s.h3Tr = nil
			s.h3QTr = nil
			s.h3UDPConn = nil
			if qConn != nil {
				_ = qConn.CloseWithError(0, "dead")
			}
			if qTr != nil {
				_ = qTr.Close()
			}
			if udpConn != nil {
				_ = udpConn.Close()
			}
		default:
			return s.h3Conn, nil
		}
	}

	dialAddr, sniHost := s.endpointSnapshot()
	host, portStr, err := net.SplitHostPort(dialAddr)
	if err != nil {
		host = sniHost
		portStr = firefoxDefaultProxyPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		port = 2499
	}

	normIPMode := normalizeWarpScanIPMode(s.ipMode)
	var rIP net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		if normIPMode == "ipv6" && parsed.To4() != nil {
			return nil, errors.New("ipv4 h3 endpoint skipped in ipv6-only mode")
		}
		if normIPMode == "ipv4" && parsed.To4() == nil {
			return nil, errors.New("ipv6 h3 endpoint skipped in ipv4-only mode")
		}
		rIP = parsed
	} else {
		ips, lErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lErr != nil || len(ips) == 0 {
			if lErr == nil {
				lErr = fmt.Errorf("no IP found for %s", host)
			}
			return nil, lErr
		}
		for _, ipAddr := range ips {
			isV4 := ipAddr.IP.To4() != nil
			if normIPMode == "ipv6" && isV4 {
				continue
			}
			if normIPMode == "ipv4" && !isV4 {
				continue
			}
			if rIP == nil {
				rIP = ipAddr.IP
			}
			if normIPMode == "all" && isV4 {
				rIP = ipAddr.IP
				break
			}
		}
		if rIP == nil {
			return nil, fmt.Errorf("no %s IP found for %s", normIPMode, host)
		}
	}

	network := "udp4"
	if rIP.To4() == nil {
		network = "udp6"
	}

	dialH3OnPort := func(attemptCtx context.Context, targetPort int) (*http3.ClientConn, *quic.Conn, *http3.Transport, *quic.Transport, *net.UDPConn, error) {
		rAddr := &net.UDPAddr{IP: rIP, Port: targetPort}
		udpConn, lErr := net.ListenUDP(network, nil)
		if lErr != nil {
			udpConn, lErr = net.ListenUDP("udp", nil)
			if lErr != nil {
				return nil, nil, nil, nil, nil, lErr
			}
		}
		_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
		_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)

		qTr := &quic.Transport{Conn: udpConn}
		quicConf := &quic.Config{
			Versions:                       []quic.Version{quic.Version1, quic.Version2},
			HandshakeIdleTimeout:           6 * time.Second,
			MaxIdleTimeout:                 30 * time.Second,
			KeepAlivePeriod:                10 * time.Second,
			InitialPacketSize:              1200,
			EnableDatagrams:                false,
			MaxIncomingStreams:             0,
			InitialStreamReceiveWindow:     uint64(1 << 20),
			MaxStreamReceiveWindow:         uint64(6 << 20),
			InitialConnectionReceiveWindow: uint64(2 << 20),
			MaxConnectionReceiveWindow:     uint64(15 << 20),
		}
		tlsCfg := &tls.Config{
			ServerName:         sniHost,
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"h3"},
			ClientSessionCache: s.sessionCache(),
			RootCAs:            getRamerVerifiedRootCAs(),
		}
		qConn, dErr := qTr.Dial(attemptCtx, rAddr, tlsCfg, quicConf)
		if dErr != nil {
			_ = qTr.Close()
			_ = udpConn.Close()
			return nil, nil, nil, nil, nil, dErr
		}

		h3Tr := &http3.Transport{
			DisableCompression: true,
		}
		h3Conn := h3Tr.NewClientConn(qConn)

		select {
		case <-h3Conn.ReceivedSettings():
			return h3Conn, qConn, h3Tr, qTr, udpConn, nil
		case <-h3Conn.Context().Done():
			_ = qConn.CloseWithError(0, "settings failed")
			_ = qTr.Close()
			_ = udpConn.Close()
			return nil, nil, nil, nil, nil, errors.New("firefox h3 closed before settings")
		case <-attemptCtx.Done():
			_ = qConn.CloseWithError(0, "timeout")
			_ = qTr.Close()
			_ = udpConn.Close()
			return nil, nil, nil, nil, nil, attemptCtx.Err()
		}
	}

	ports := []int{port}
	// In auto mode fast-fail probes (<= 3.2s remaining), only try the primary port
	// so blocked UDP/QUIC fails over swiftly without starving HTTP/2 and HTTP/1.1.
	fastSinglePort := false
	if s.transportMode == "auto" {
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= 3200*time.Millisecond {
			fastSinglePort = true
		}
	}
	if port != 443 && !fastSinglePort {
		ports = append(ports, 443)
	}
	var lastErr error
	for i, targetPort := range ports {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx := ctx
		var cancelAttempt context.CancelFunc
		if len(ports) > 1 && i == 0 {
			if deadline, ok := ctx.Deadline(); ok {
				rem := time.Until(deadline)
				if rem > 3200*time.Millisecond {
					attemptCtx, cancelAttempt = context.WithTimeout(ctx, 2500*time.Millisecond)
				}
			} else {
				attemptCtx, cancelAttempt = context.WithTimeout(ctx, 2500*time.Millisecond)
			}
		}
		h3Conn, qConn, h3Tr, qTr, udpConn, dErr := dialH3OnPort(attemptCtx, targetPort)
		if cancelAttempt != nil {
			cancelAttempt()
		}
		if dErr == nil {
			s.h3Conn = h3Conn
			s.h3QConn = qConn
			s.h3Tr = h3Tr
			s.h3QTr = qTr
			s.h3UDPConn = udpConn
			return h3Conn, nil
		}
		lastErr = dErr
	}
	if lastErr == nil {
		lastErr = errors.New("firefox h3 dial failed")
	}
	return nil, lastErr
}

func (s *firefoxSession) refreshOAuthAccessToken(ctx context.Context) (string, error) {
	s.mu.RLock()
	rt := strings.TrimSpace(s.refreshToken)
	s.mu.RUnlock()
	if rt == "" {
		return "", errors.New("missing refresh token")
	}
	payload := map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     firefoxOAuthClientID,
		"refresh_token": rt,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	cli := s.buildHTTPClient(15 * time.Second)
	cli.Jar = sharedFxACookieJar()
	if tr, ok := cli.Transport.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.DisableKeepAlives = true
		cli.Transport = cloned
	} else {
		cli.Transport = &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		}
	}

	var lastErr error
	for _, endpoint := range []string{firefoxOAuthAltTokenURL, firefoxOAuthTokenURL} {
		for tryIdx := 0; tryIdx < 3; tryIdx++ {
			if tryIdx > 0 {
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(time.Duration(140*tryIdx) * time.Millisecond):
				}
			}
			req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
			if rErr != nil {
				lastErr = rErr
				break
			}
			applyFxANativeOAuthHeaders(req)
			req.Close = true
			resp, dErr := cli.Do(req)
			if dErr != nil {
				lastErr = dErr
				break
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotAcceptable {
				lastErr = fmt.Errorf("fxa token refresh http %d", resp.StatusCode)
				continue
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return "", fmt.Errorf("fxa token refresh http %d", resp.StatusCode)
			}
			var out struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			if err := json.Unmarshal(body, &out); err != nil {
				return "", err
			}
			if strings.TrimSpace(out.AccessToken) == "" {
				return "", errors.New("empty access_token from fxa")
			}
			freshAccess := strings.TrimSpace(out.AccessToken)
			s.mu.Lock()
			if strings.TrimSpace(out.RefreshToken) != "" {
				s.refreshToken = strings.TrimSpace(out.RefreshToken)
			}
			// Keep the refreshed OAuth access token at the head of rotation so later
			// Guardian calls do not retry the expired access token first.
			if len(s.accessTokens) == 0 {
				s.accessTokens = []string{freshAccess}
				s.tokenIdx = 0
			} else {
				replaced := false
				for i, existing := range s.accessTokens {
					if existing == freshAccess {
						s.tokenIdx = i
						replaced = true
						break
					}
				}
				if !replaced {
					idx := s.tokenIdx
					if idx < 0 || idx >= len(s.accessTokens) {
						idx = 0
					}
					s.accessTokens[idx] = freshAccess
					s.tokenIdx = idx
				}
			}
			s.mu.Unlock()
			return freshAccess, nil
		}
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("fxa token refresh failed")
}

type firefoxProxyUsage struct {
	Unlimited bool
	Limit     int64
	Remaining int64
	Reset     time.Time
}

type firefoxGuardianEntitlement struct {
	Subscribed       bool   `json:"subscribed"`
	UID              int    `json:"uid"`
	MaxBytes         string `json:"maxBytes"`
	LimitedBandwidth bool   `json:"limited_bandwidth"`
}

func parseFirefoxProxyUsage(h http.Header) (*firefoxProxyUsage, bool) {
	if h == nil {
		return nil, false
	}
	rawUnlim := strings.TrimSpace(h.Get("X-Quota-Unlimited"))
	rawLimit := strings.TrimSpace(h.Get("X-Quota-Limit"))
	rawRem := strings.TrimSpace(h.Get("X-Quota-Remaining"))
	rawReset := strings.TrimSpace(h.Get("X-Quota-Reset"))
	if rawUnlim == "" && rawLimit == "" && rawRem == "" && rawReset == "" {
		return nil, false
	}
	u := &firefoxProxyUsage{}
	if strings.EqualFold(rawUnlim, "true") || rawUnlim == "1" {
		u.Unlimited = true
	}
	if v, err := strconv.ParseInt(rawLimit, 10, 64); err == nil {
		u.Limit = v
	}
	if v, err := strconv.ParseInt(rawRem, 10, 64); err == nil {
		u.Remaining = v
	}
	if rawReset != "" {
		if ts, err := time.Parse(time.RFC3339Nano, rawReset); err == nil {
			u.Reset = ts
		} else if unixSec, err := strconv.ParseInt(rawReset, 10, 64); err == nil && unixSec > 0 {
			u.Reset = time.Unix(unixSec, 0)
		}
	}
	return u, true
}

func parseFirefoxRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

// anchorFirefoxJWTClaims anchors JWT lifetime against local receipt time when
// clock skew exceeds firefoxClaimTimeTolerance (1m).
func anchorFirefoxJWTClaims(iat, nbf, exp int64, receivedAt time.Time) (time.Duration, error) {
	if exp <= 0 {
		return 0, errors.New("proxy pass has no exp claim")
	}
	var start time.Time
	hasStart := false
	if nbf > 0 {
		start = time.Unix(nbf, 0)
		hasStart = true
	} else if iat > 0 {
		start = time.Unix(iat, 0)
		hasStart = true
	}
	if !hasStart {
		return 0, nil
	}
	if exp <= start.Unix() {
		return 0, errors.New("proxy pass exp claim is not after its start claim")
	}
	offset := receivedAt.Sub(start).Truncate(time.Second)
	if offset >= -firefoxClaimTimeTolerance && offset <= firefoxClaimTimeTolerance {
		return 0, nil
	}
	return offset, nil
}

type firefoxJWTAudience string

func (a *firefoxJWTAudience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = firefoxJWTAudience(single)
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return errors.New("aud claim must be a string or an array of strings")
	}
	*a = firefoxJWTAudience(strings.Join(many, ","))
	return nil
}

type firefoxProxyPassClaims struct {
	Sub      string             `json:"sub"`
	Aud      firefoxJWTAudience `json:"aud"`
	Iss      string             `json:"iss"`
	Iat      int64              `json:"iat"`
	Nbf      int64              `json:"nbf"`
	Exp      int64              `json:"exp"`
	ClientID string             `json:"client_id"`
	Scope    string             `json:"scope"`
}

func parseFirefoxProxyPassClaims(tok string) (*firefoxProxyPassClaims, error) {
	cleaned := sanitizeFirefoxBearerToken(tok)
	parts := strings.Split(cleaned, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("invalid JWT: expected 3 non-empty segments")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil {
		return nil, fmt.Errorf("decoding JWT header: %w", err)
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("parsing JWT header: %w", err)
	}
	if strings.TrimSpace(hdr.Alg) == "" || strings.EqualFold(strings.TrimSpace(hdr.Alg), "none") {
		return nil, errors.New("invalid JWT alg claim")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, fmt.Errorf("decoding JWT payload: %w", err)
	}
	var claims firefoxProxyPassClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("parsing JWT payload: %w", err)
	}
	return &claims, nil
}

func isOAuthAccessTokenJWTClaims(claims *firefoxProxyPassClaims) bool {
	if claims == nil {
		return false
	}
	if strings.TrimSpace(claims.ClientID) != "" {
		return true
	}
	scopeLower := strings.ToLower(strings.TrimSpace(claims.Scope))
	if scopeLower != "" && (strings.Contains(scopeLower, "identity.mozilla.com/apps/vpn") ||
		scopeLower == "profile" || strings.HasPrefix(scopeLower, "profile ") || strings.Contains(scopeLower, " profile")) {
		return true
	}
	return false
}

// validateFirefoxProxyPassJWTAt strictly validates a ProxyPass JWT without ever
// fabricating an expiry timestamp. When rejectOAuthShape is true (direct user-supplied
// or pre-existing tokens), JWT-shaped Firefox Account OAuth access tokens are rejected
// and clock-skew re-anchoring is disabled so expired pasted tokens cannot be extended
// forward indefinitely. Clock-skew re-anchoring runs only for freshly received Guardian
// responses (rejectOAuthShape == false).
func validateFirefoxProxyPassJWTAt(tok string, receivedAt, now time.Time, rejectOAuthShape bool) (time.Time, error) {
	claims, err := parseFirefoxProxyPassClaims(tok)
	if err != nil {
		return time.Time{}, err
	}
	if rejectOAuthShape && isOAuthAccessTokenJWTClaims(claims) {
		return time.Time{}, errors.New("token appears to be an OAuth access token, not a Guardian ProxyPass JWT")
	}
	if claims.Exp <= 0 {
		return time.Time{}, errors.New("proxy pass has no exp claim")
	}
	var start int64
	if claims.Nbf > 0 {
		start = claims.Nbf
	} else if claims.Iat > 0 {
		start = claims.Iat
	}
	if start > 0 && claims.Exp <= start {
		return time.Time{}, errors.New("proxy pass exp claim is not after its start claim")
	}
	exp := time.Unix(claims.Exp, 0)
	if !rejectOAuthShape {
		offset, aErr := anchorFirefoxJWTClaims(claims.Iat, claims.Nbf, claims.Exp, receivedAt)
		if aErr != nil {
			return time.Time{}, aErr
		}
		exp = exp.Add(offset)
	}
	if exp.Sub(now) <= 10*time.Second {
		return time.Time{}, errors.New("proxy pass JWT is expired")
	}
	return exp, nil
}

func parseFirefoxJWTClaimsAll(tok string) (iat, nbf, exp int64, ok bool) {
	claims, err := parseFirefoxProxyPassClaims(tok)
	if err != nil {
		return 0, 0, 0, false
	}
	return claims.Iat, claims.Nbf, claims.Exp, true
}

func (s *firefoxSession) fetchFirefoxGuardianStatus(ctx context.Context, bearer string) (*firefoxGuardianEntitlement, int, error) {
	cleanBearer := sanitizeFirefoxBearerToken(bearer)
	if cleanBearer == "" {
		return nil, http.StatusUnauthorized, errors.New("empty firefox bearer token")
	}
	cli := s.buildHTTPClient(15 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.guardianURL("/api/v1/fpn/status"), nil)
	if err != nil {
		return nil, 0, err
	}
	applyFirefoxGuardianHeaders(req, cleanBearer)
	resp, err := cli.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("guardian status http %d", resp.StatusCode)
	}
	var ent firefoxGuardianEntitlement
	if err := json.Unmarshal(body, &ent); err != nil {
		return nil, resp.StatusCode, err
	}
	return &ent, resp.StatusCode, nil
}

func (s *firefoxSession) activateFirefoxEntitlement(ctx context.Context, bearer string) (int, error) {
	cleanBearer := sanitizeFirefoxBearerToken(bearer)
	if cleanBearer == "" {
		return http.StatusUnauthorized, errors.New("empty firefox bearer token")
	}
	cli := s.buildHTTPClient(15 * time.Second)
	// Match Firefox client: POST /api/v1/fpn/activate with nil body and Guardian headers.
	actReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.guardianURL("/api/v1/fpn/activate"), nil)
	if err != nil {
		return 0, err
	}
	applyFirefoxGuardianHeaders(actReq, cleanBearer)
	resp, err := cli.Do(actReq)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("guardian activate http %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (s *firefoxSession) fetchProxyPassOnce(ctx context.Context, bearer string) (string, time.Time, *firefoxProxyUsage, int, time.Duration, error) {
	cleanBearer := sanitizeFirefoxBearerToken(bearer)
	if cleanBearer == "" {
		return "", time.Time{}, nil, http.StatusUnauthorized, 0, errors.New("empty firefox bearer token")
	}
	cli := s.buildHTTPClient(15 * time.Second)
	tokReq, err := http.NewRequestWithContext(ctx, http.MethodGet, s.guardianURL("/api/v1/fpn/token"), nil)
	if err != nil {
		return "", time.Time{}, nil, 0, 0, err
	}
	applyFirefoxGuardianHeaders(tokReq, cleanBearer)
	resp, err := cli.Do(tokReq)
	if err != nil {
		return "", time.Time{}, nil, 0, 0, err
	}
	defer resp.Body.Close()
	receivedAt := time.Now()
	usage, _ := parseFirefoxProxyUsage(resp.Header)
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode != http.StatusOK {
		var retryAfter time.Duration
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			retryAfter = parseFirefoxRetryAfter(resp.Header.Get("Retry-After"), receivedAt)
		}
		return "", time.Time{}, usage, resp.StatusCode, retryAfter, fmt.Errorf("guardian token http %d", resp.StatusCode)
	}
	var parsed struct {
		Token string `json:"token"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", time.Time{}, usage, resp.StatusCode, 0, fmt.Errorf("parsing proxy pass response: %w", err)
	}
	tok := sanitizeFirefoxBearerToken(parsed.Token)
	if tok == "" {
		return "", time.Time{}, usage, resp.StatusCode, 0, errors.New("empty proxypass jwt in guardian response")
	}
	exp, vErr := validateFirefoxProxyPassJWTAt(tok, receivedAt, receivedAt, false)
	if vErr != nil {
		return "", time.Time{}, usage, resp.StatusCode, 0, fmt.Errorf("invalid proxypass jwt from guardian: %w", vErr)
	}
	return tok, exp, usage, resp.StatusCode, 0, nil
}

// fetchProxyPassWithRetry retries transient transport errors and HTTP 5xx using
// 500ms doubling backoff inside a 30s budget while honoring Retry-After.
func (s *firefoxSession) fetchProxyPassWithRetry(ctx context.Context, bearer string) (string, time.Time, *firefoxProxyUsage, int, error) {
	budgetCtx, cancelBudget := subCtxWithBudget(ctx, firefoxGuardianRetryBudget)
	defer cancelBudget()
	delay := firefoxGuardianRetryInitial
	for {
		tok, exp, usage, code, retryAfter, err := s.fetchProxyPassOnce(budgetCtx, bearer)
		transient := err != nil && ctx.Err() == nil && (code == 0 || (code >= 500 && code <= 599))
		if err == nil || !transient {
			return tok, exp, usage, code, err
		}
		wait := delay
		if retryAfter > wait {
			wait = retryAfter
		}
		if dl, ok := budgetCtx.Deadline(); ok && time.Until(dl) < wait {
			return "", time.Time{}, usage, code, err
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-budgetCtx.Done():
			timer.Stop()
			return "", time.Time{}, usage, code, err
		}
		delay *= 2
	}
}

// activateAndFetchJWT calls GET /api/v1/fpn/token FIRST and only calls
// POST /api/v1/fpn/activate (nil body) when Guardian returns HTTP 403.
func (s *firefoxSession) activateAndFetchJWT(ctx context.Context, bearer string) (string, time.Time, int, error) {
	jwt, exp, _, code, err := s.fetchProxyPassWithRetry(ctx, bearer)
	if err == nil && jwt != "" {
		return jwt, exp, code, nil
	}
	if code == http.StatusForbidden {
		actCode, actErr := s.activateFirefoxEntitlement(ctx, bearer)
		if actErr != nil {
			if actCode == http.StatusUnavailableForLegalReasons {
				return "", time.Time{}, actCode, actErr
			}
			return "", time.Time{}, code, err
		}
		jwt2, exp2, _, code2, err2 := s.fetchProxyPassWithRetry(ctx, bearer)
		return jwt2, exp2, code2, err2
	}
	return "", time.Time{}, code, err
}

func (s *firefoxSession) acquireValidJWT(ctx context.Context) (string, error) {
	return s.acquireValidJWTWithOpts(ctx, false)
}

func (s *firefoxSession) acquireFreshProxyPassJWT(ctx context.Context) (string, error) {
	return s.acquireValidJWTWithOpts(ctx, true)
}

// acquireValidJWTWithOpts ALWAYS exchanges OAuth access tokens via Guardian
// (never sending an OAuth access token directly to Fastly even if it is JWT-shaped).
// Direct user-supplied ProxyPass JWTs are only used when no OAuth/refresh credential
// yielded a Guardian-issued pass and skipDirectCache is false, and they must pass
// strict JWT claim and expiry validation.
func (s *firefoxSession) acquireValidJWTWithOpts(ctx context.Context, skipDirectCache bool) (string, error) {
	s.mu.RLock()
	accessCandidates := append([]string(nil), s.accessTokens...)
	directCandidates := append([]string(nil), s.directProxyPassJWTs...)
	startIdx := s.tokenIdx
	hasRefresh := strings.TrimSpace(s.refreshToken) != ""
	s.mu.RUnlock()

	var lastStatus int
	var lastErr error

	// 1. Exchange OAuth access tokens via Guardian: GET /api/v1/fpn/token first,
	//    POST /api/v1/fpn/activate only on HTTP 403. NEVER bypass Guardian via isLikelyJWT.
	for i := 0; i < len(accessCandidates); i++ {
		idx := (startIdx + i) % len(accessCandidates)
		tok := accessCandidates[idx]
		jwt, exp, code, err := s.activateAndFetchJWT(ctx, tok)
		if err == nil && jwt != "" {
			s.mu.Lock()
			s.tokenIdx = idx
			s.mu.Unlock()
			s.setJWTWithSource(jwt, exp, "guardian")
			return jwt, nil
		}
		lastStatus = code
		lastErr = err
		if code == http.StatusUnauthorized && hasRefresh {
			break
		}
	}

	// 2. Refresh OAuth access token on HTTP 401 or when no access token succeeded.
	if hasRefresh {
		accessTok, err := s.refreshOAuthAccessToken(ctx)
		if err == nil && accessTok != "" {
			jwt, exp, code, gErr := s.activateAndFetchJWT(ctx, accessTok)
			if gErr == nil && jwt != "" {
				s.setJWTWithSource(jwt, exp, "guardian")
				return jwt, nil
			}
			lastStatus = code
			lastErr = gErr
		} else if err != nil {
			lastErr = err
		}
	}

	// 3. Fallback to explicitly supplied ProxyPass JWT only if Guardian exchange did not
	//    succeed and we are not forcing a fresh Guardian re-fetch after a Fastly rejection.
	if !skipDirectCache && len(directCandidates) > 0 {
		now := time.Now()
		for _, rawDirect := range directCandidates {
			exp, vErr := validateFirefoxProxyPassJWTAt(rawDirect, now, now, true)
			if vErr != nil {
				if lastErr == nil {
					lastErr = fmt.Errorf("direct proxypass jwt rejected: %w", vErr)
				}
				continue
			}
			s.setJWTWithSource(rawDirect, exp, "direct-jwt")
			return sanitizeFirefoxBearerToken(rawDirect), nil
		}
	}

	switch lastStatus {
	case http.StatusUnauthorized:
		return "", errors.New("توکن حساب Firefox نامعتبر یا منقضی شده است؛ لطفاً توکن جدید وارد کنید.")
	case http.StatusForbidden:
		return "", errors.New("حساب Firefox فعلی مجوز سرویس IP Protection را ندارد (HTTP 403).")
	case http.StatusTooManyRequests:
		return "", errors.New("سهمیه ماهانه حساب Firefox VPN به پایان رسیده است (HTTP 429).")
	case http.StatusUnavailableForLegalReasons:
		return "", errors.New("دسترسی مستقیم به سرور Mozilla محدود شده است (HTTP 451)؛ گزینه «عبور از مسیر کمکی Aether» را فعال کنید.")
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("هیچ توکن معتبری برای Firefox VPN تنظیم نشده است.")
}

// verifyFirefoxStreamPassesData performs a real TLS handshake over an H2/H3 CONNECT
// stream to 1.1.1.1:443 (using verified Android/bundled RootCAs) so transports that
// accept CONNECT headers but drop DATA frames are caught reliably.
func verifyFirefoxStreamPassesData(ctx context.Context, rw io.ReadWriteCloser) error {
	return verifyFirefoxStreamPassesDataWithSNI(ctx, rw, "cloudflare-dns.com")
}

func verifyFirefoxStreamPassesDataWithSNI(ctx context.Context, rw io.ReadWriteCloser, serverName string) error {
	wait := 5200 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < wait {
			wait = rem
		}
	}
	vCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tlsConn := tls.Client(&firefoxNetConnAdapter{rwc: rw}, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    getRamerVerifiedRootCAs(),
	})
	errCh := make(chan error, 1)
	go func() {
		errCh <- tlsConn.HandshakeContext(vCtx)
	}()
	select {
	case err := <-errCh:
		_ = tlsConn.Close()
		return err
	case <-vCtx.Done():
		_ = rw.Close()
		return vCtx.Err()
	}
}

// verifyFirefoxHTTPPlainProbe verifies bidirectional HTTP data over a CONNECT stream
// opened specifically to cp.cloudflare.com:80 (fallback when TLS to 1.1.1.1:443 resets).
func verifyFirefoxHTTPPlainProbe(ctx context.Context, rw io.ReadWriteCloser) error {
	wait := 4000 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < wait {
			wait = rem
		}
	}
	vCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		req := "HEAD /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n"
		if _, wErr := rw.Write([]byte(req)); wErr != nil {
			errCh <- wErr
			return
		}
		var buf [128]byte
		n, rErr := rw.Read(buf[:])
		if n > 0 && bytes.Contains(buf[:n], []byte("HTTP/")) {
			errCh <- nil
			return
		}
		if rErr != nil {
			errCh <- rErr
			return
		}
		errCh <- errors.New("empty http probe response")
	}()
	select {
	case err := <-errCh:
		_ = rw.Close()
		return err
	case <-vCtx.Done():
		_ = rw.Close()
		return vCtx.Err()
	}
}

func (s *firefoxSession) verifyTunnelConnectivity(
	ctx context.Context,
	dialFn func(context.Context, string, string) (io.ReadWriteCloser, error),
	firstRW io.ReadWriteCloser,
	jwt string,
) error {
	vErr := verifyFirefoxStreamPassesData(ctx, firstRW)
	_ = firstRW.Close()
	if vErr == nil {
		return nil
	}
	select {
	case <-s.stopCh:
		return vErr
	default:
	}
	// Fallback verification: HTTP 200 CONNECT succeeded, so test lightweight targets
	// (cp.cloudflare.com:80 plain HTTP, then 1.1.1.1:443 TLS) before discarding a valid tunnel.
	fbCtx, fbCancel := subCtxWithBudget(context.Background(), 4200*time.Millisecond)
	defer fbCancel()
	if fbRW, fbErr := dialFn(fbCtx, "cp.cloudflare.com:80", jwt); fbErr == nil && fbRW != nil {
		if hErr := verifyFirefoxHTTPPlainProbe(fbCtx, fbRW); hErr == nil {
			return nil
		}
	}
	fbCtx2, fbCancel2 := subCtxWithBudget(context.Background(), 4200*time.Millisecond)
	defer fbCancel2()
	if fbRW2, fbErr2 := dialFn(fbCtx2, "1.1.1.1:443", jwt); fbErr2 == nil && fbRW2 != nil {
		tErr := verifyFirefoxStreamPassesData(fbCtx2, fbRW2)
		_ = fbRW2.Close()
		if tErr == nil {
			return nil
		}
	}
	return vErr
}

type firefoxVerifiedNoopConn struct{}

func (firefoxVerifiedNoopConn) Read([]byte) (int, error)  { return 0, io.EOF }
func (firefoxVerifiedNoopConn) Write(p []byte) (int, error) { return len(p), nil }
func (firefoxVerifiedNoopConn) Close() error              { return nil }

func subCtxWithBudget(parent context.Context, maxDur time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		return context.WithTimeout(context.Background(), maxDur)
	}
	if dl, ok := parent.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < maxDur {
			return context.WithTimeout(parent, rem)
		}
	}
	return context.WithTimeout(parent, maxDur)
}

func (s *firefoxSession) probeBestConnectStream(ctx context.Context, targetAddr string) (io.ReadWriteCloser, string, error) {
	jwt := s.currentJWT()
	if jwt == "" {
		return nil, "", errors.New("firefox proxypass token missing")
	}
	if s.transportMode == "h1" {
		rw, err := s.dialH1Connect(ctx, targetAddr, jwt)
		if err == nil {
			s.preferredProto.Store(1)
			return rw, "h1", nil
		}
		return nil, "h1", err
	}
	if s.transportMode == "h2" {
		rw, err := s.dialH2Connect(ctx, targetAddr, jwt)
		if err != nil {
			return nil, "h2", err
		}
		if vErr := s.verifyTunnelConnectivity(ctx, s.dialH2Connect, rw, jwt); vErr != nil {
			s.closeH2Conn()
			return nil, "h2", fmt.Errorf("h2 stream data verification failed: %w", vErr)
		}
		s.preferredProto.Store(0)
		return firefoxVerifiedNoopConn{}, "h2", nil
	}
	if s.transportMode == "h3" {
		rw, err := s.dialH3Connect(ctx, targetAddr, jwt)
		if err != nil {
			return nil, "h3", err
		}
		if vErr := s.verifyTunnelConnectivity(ctx, s.dialH3Connect, rw, jwt); vErr != nil {
			s.closeH3Conn()
			return nil, "h3", fmt.Errorf("h3 stream data verification failed: %w", vErr)
		}
		s.preferredProto.Store(2)
		return firefoxVerifiedNoopConn{}, "h3", nil
	}

	// Auto mode: strictly try HTTP/2 -> HTTP/1.1. HTTP/3 is tried only when explicitly selected.
	var lastErr error
	h2Ctx, cancelH2 := subCtxWithBudget(ctx, 12000*time.Millisecond)
	h2RW, h2Err := s.dialH2Connect(h2Ctx, targetAddr, jwt)
	if h2Err == nil && h2RW != nil {
		if vErr := s.verifyTunnelConnectivity(h2Ctx, s.dialH2Connect, h2RW, jwt); vErr == nil {
			cancelH2()
			s.preferredProto.Store(0)
			return firefoxVerifiedNoopConn{}, "h2", nil
		} else {
			s.closeH2Conn()
			lastErr = fmt.Errorf("h2 stream data verification failed: %w", vErr)
		}
	} else {
		s.closeH2Conn()
		if h2Err != nil {
			lastErr = h2Err
		}
	}
	cancelH2()
	if ctx.Err() != nil {
		return nil, "auto", ctx.Err()
	}
	if isFirefoxProxyAuthError(lastErr) || !isFirefoxH2SpecificError(lastErr) {
		return nil, "h2", lastErr
	}

	// Advance to HTTP/1.1 only when HTTP/2 itself failed (ALPN/protocol error).
	h1Ctx, cancelH1 := subCtxWithBudget(ctx, 8500*time.Millisecond)
	h1RW, h1Err := s.dialH1Connect(h1Ctx, targetAddr, jwt)
	if h1Err == nil && h1RW != nil {
		if vErr := s.verifyTunnelConnectivity(h1Ctx, s.dialH1Connect, h1RW, jwt); vErr == nil {
			cancelH1()
			s.preferredProto.Store(1)
			return firefoxVerifiedNoopConn{}, "h1", nil
		} else {
			s.closeH1Pool()
			lastErr = fmt.Errorf("h1 stream data verification failed: %w", vErr)
		}
	}
	cancelH1()
	if h1Err != nil {
		lastErr = h1Err
	}
	if lastErr == nil {
		lastErr = errors.New("all firefox transports failed")
	}
	return nil, "auto", lastErr
}

func (s *firefoxSession) dialConnectStream(ctx context.Context, targetAddr string) (io.ReadWriteCloser, error) {
	jwt := s.currentJWT()
	if jwt == "" {
		return nil, errors.New("firefox proxypass token missing")
	}
	switch s.transportMode {
	case "h1":
		return s.dialH1Connect(ctx, targetAddr, jwt)
	case "h2":
		return s.dialH2Connect(ctx, targetAddr, jwt)
	case "h3":
		return s.dialH3Connect(ctx, targetAddr, jwt)
	}
	if s.preferredProto.Load() == 1 {
		rw, err := s.dialH1Connect(ctx, targetAddr, jwt)
		if err == nil || isFirefoxProxyAuthError(err) || isFirefoxConnectAnyStatus(err) || ctx.Err() != nil {
			return rw, err
		}
		rw2, err2 := s.dialH2Connect(ctx, targetAddr, jwt)
		if err2 == nil {
			s.preferredProto.Store(0)
		}
		return rw2, err2
	}
	// Default auto transport order: h2 -> h1 (fallback to h1 only on HTTP/2-specific errors).
	rw, err := s.dialH2Connect(ctx, targetAddr, jwt)
	if err == nil {
		s.preferredProto.Store(0)
		return rw, nil
	}
	if !isFirefoxH2SpecificError(err) || isFirefoxProxyAuthError(err) || isFirefoxConnectAnyStatus(err) || ctx.Err() != nil {
		return nil, err
	}
	rw1, err1 := s.dialH1Connect(ctx, targetAddr, jwt)
	if err1 == nil {
		s.preferredProto.Store(1)
		return rw1, nil
	}
	return nil, err1
}

// firefoxTunnelWriteBuffer is a bounded non-blocking ring buffer used as the
// HTTP/2 CONNECT request body so uploads and half-closes never deadlock io.Pipe.
type firefoxTunnelWriteBuffer struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	rpos   int
	wpos   int
	count  int
	closed bool
	err    error
}

func newFirefoxTunnelWriteBuffer(size int) *firefoxTunnelWriteBuffer {
	if size < 4096 {
		size = 64 * 1024
	}
	b := &firefoxTunnelWriteBuffer{buf: make([]byte, size)}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *firefoxTunnelWriteBuffer) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.count == 0 && !b.closed && b.err == nil {
		b.cond.Wait()
	}
	if b.count == 0 {
		if b.err != nil {
			return 0, b.err
		}
		return 0, io.EOF
	}
	n := len(p)
	if n > b.count {
		n = b.count
	}
	first := len(b.buf) - b.rpos
	if first > n {
		first = n
	}
	copy(p, b.buf[b.rpos:b.rpos+first])
	if n > first {
		copy(p[first:], b.buf[:n-first])
	}
	b.rpos = (b.rpos + n) % len(b.buf)
	b.count -= n
	b.cond.Signal()
	return n, nil
}

func (b *firefoxTunnelWriteBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := 0
	for len(p) > 0 {
		for b.count == len(b.buf) && !b.closed && b.err == nil {
			b.cond.Wait()
		}
		if b.err != nil {
			return total, b.err
		}
		if b.closed {
			return total, io.ErrClosedPipe
		}
		free := len(b.buf) - b.count
		n := len(p)
		if n > free {
			n = free
		}
		first := len(b.buf) - b.wpos
		if first > n {
			first = n
		}
		copy(b.buf[b.wpos:b.wpos+first], p[:first])
		if n > first {
			copy(b.buf[:n-first], p[first:n])
		}
		b.wpos = (b.wpos + n) % len(b.buf)
		b.count += n
		p = p[n:]
		total += n
		b.cond.Signal()
	}
	return total, nil
}

func (b *firefoxTunnelWriteBuffer) Close() error {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
	return nil
}

func (b *firefoxTunnelWriteBuffer) fail(err error) {
	b.mu.Lock()
	if b.err == nil {
		b.err = err
	}
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
}

type firefoxPipeConn struct {
	reader     io.ReadCloser
	writer     *firefoxTunnelWriteBuffer
	cancel     context.CancelFunc
	stopWatch  func() bool
	writeOnce  sync.Once
	closeOnce  sync.Once
}

func (p *firefoxPipeConn) Read(b []byte) (int, error)  { return p.reader.Read(b) }
func (p *firefoxPipeConn) Write(b []byte) (int, error) { return p.writer.Write(b) }
func (p *firefoxPipeConn) CloseWrite() error {
	var err error
	p.writeOnce.Do(func() {
		if p.writer != nil {
			err = p.writer.Close()
		}
	})
	return err
}
func (p *firefoxPipeConn) Close() error {
	var err error
	p.closeOnce.Do(func() {
		if p.stopWatch != nil {
			p.stopWatch()
		}
		if p.writer != nil {
			p.writer.fail(io.ErrClosedPipe)
		}
		if p.cancel != nil {
			p.cancel()
		}
		if p.reader != nil {
			err = p.reader.Close()
		}
	})
	return err
}

// buildFirefoxH2ConnectRequest matches golang.org/x/net/http2 ClientConn.RoundTrip
// semantics for Fastly HTTP/2 CONNECT: scheme "http", URL.Host = proxyHost,
// req.Host = target authority, and ContentLength left as initialized by
// http.NewRequestWithContext (never forced to -1).
func buildFirefoxH2ConnectRequest(streamCtx context.Context, proxyHost, targetAddr, jwt string, body io.ReadCloser) (*http.Request, error) {
	cleanJWT := sanitizeFirefoxBearerToken(jwt)
	if cleanJWT == "" {
		return nil, errors.New("firefox h2 proxypass token invalid or empty")
	}
	cleanTarget := strings.TrimSpace(targetAddr)
	if cleanTarget == "" {
		return nil, errors.New("firefox h2 target authority empty")
	}
	cleanProxy := strings.TrimSpace(proxyHost)
	if cleanProxy == "" {
		cleanProxy = net.JoinHostPort(firefoxDefaultAutoProxy, firefoxDefaultProxyPort)
	}
	req, err := http.NewRequestWithContext(streamCtx, http.MethodConnect, "http://"+cleanTarget, body)
	if err != nil {
		return nil, err
	}
	req.Host = cleanTarget
	req.URL.Host = cleanProxy
	req.Header.Set("Proxy-Authorization", "Bearer "+cleanJWT)
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
	// Strip hop-by-hop headers forbidden in HTTP/2 CONNECT (RFC 9113 §8.2.2).
	req.Header.Del("Connection")
	req.Header.Del("Keep-Alive")
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Transfer-Encoding")
	req.Header.Del("Upgrade")
	return req, nil
}

func (s *firefoxSession) dialH2ConnectOnce(ctx context.Context, cc *http2.ClientConn, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	// Derive stream context from background + session stopCh — NEVER from the short dial ctx —
	// so cancelling dial ctx after RoundTrip returns does not abort live HTTP/2 DATA frames.
	streamCtx, streamCancel := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	stopWatch := func() bool {
		select {
		case <-watchDone:
			return false
		default:
			close(watchDone)
			return true
		}
	}
	go func() {
		select {
		case <-s.stopCh:
			streamCancel()
		case <-watchDone:
		}
	}()

	wb := newFirefoxTunnelWriteBuffer(firefoxH2UploadBufSize)
	req, err := buildFirefoxH2ConnectRequest(streamCtx, s.proxyAddrSnapshot(), targetAddr, jwt, wb)
	if err != nil {
		stopWatch()
		streamCancel()
		wb.fail(err)
		return nil, err
	}

	type rtRes struct {
		resp *http.Response
		err  error
	}
	rtCh := make(chan rtRes, 1)
	go func() {
		resp, rErr := cc.RoundTrip(req)
		rtCh <- rtRes{resp: resp, err: rErr}
	}()

	var resp *http.Response
	select {
	case res := <-rtCh:
		if res.err != nil {
			stopWatch()
			streamCancel()
			wb.fail(res.err)
			return nil, res.err
		}
		resp = res.resp
	case <-ctx.Done():
		stopWatch()
		streamCancel()
		wb.fail(ctx.Err())
		go func() {
			late := <-rtCh
			if late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
		}()
		return nil, ctx.Err()
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		diagErr := formatFirefoxConnectError("h2", resp)
		if resp.StatusCode == http.StatusBadGateway {
			if _, port, spErr := net.SplitHostPort(targetAddr); spErr == nil && !isFirefoxAllowedDestinationPort(port) {
				diagErr = fmt.Errorf("%w [disallowed destination port %s; allowed: 80,443,8080,8443]", diagErr, port)
			}
		}
		_ = resp.Body.Close()
		stopWatch()
		streamCancel()
		wb.fail(io.ErrClosedPipe)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusProxyAuthRequired {
			return nil, &firefoxProxyAuthError{
				statusCode: resp.StatusCode,
				msg:        fmt.Sprintf("firefox h2 proxy auth rejected (HTTP %d): %s", resp.StatusCode, diagErr.Error()),
			}
		}
		return nil, diagErr
	}
	return &firefoxPipeConn{
		reader:    resp.Body,
		writer:    wb,
		cancel:    streamCancel,
		stopWatch: stopWatch,
	}, nil
}

func (s *firefoxSession) dialH2Connect(ctx context.Context, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	cc, err := s.getOrDialH2Conn(ctx)
	if err != nil {
		return nil, err
	}
	rw, err := s.dialH2ConnectOnce(ctx, cc, targetAddr, jwt)
	if err == nil || isFirefoxProxyAuthError(err) || isFirefoxConnectAnyStatus(err) || ctx.Err() != nil {
		return rw, err
	}
	// Stale multiplexed H2 connection (e.g. GOAWAY / mobile network switch): reconnect once.
	s.invalidateH2Conn(cc)
	cc2, err2 := s.getOrDialH2Conn(ctx)
	if err2 != nil {
		return nil, err2
	}
	return s.dialH2ConnectOnce(ctx, cc2, targetAddr, jwt)
}

type firefoxH3StreamConn struct {
	rstr      *http3.RequestStream
	cancel    context.CancelFunc
	stopWatch func() bool
	writeOnce sync.Once
	closeOnce sync.Once
}

func (c *firefoxH3StreamConn) Read(b []byte) (int, error)  { return c.rstr.Read(b) }
func (c *firefoxH3StreamConn) Write(b []byte) (int, error) { return c.rstr.Write(b) }
func (c *firefoxH3StreamConn) CloseWrite() error {
	var err error
	c.writeOnce.Do(func() {
		if c.rstr != nil {
			err = c.rstr.Close()
		}
	})
	return err
}
func (c *firefoxH3StreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.stopWatch != nil {
			c.stopWatch()
		}
		if c.cancel != nil {
			c.cancel()
		}
		if c.rstr != nil {
			c.rstr.CancelRead(0)
			err = c.rstr.Close()
		}
	})
	return err
}

func (s *firefoxSession) dialH3ConnectOnce(ctx context.Context, h3Conn *http3.ClientConn, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	// Stream context stays alive after dial ctx is canceled when handleFirefoxStream proceeds to pipeBidirectional.
	streamCtx, streamCancel := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	stopWatch := func() bool {
		select {
		case <-watchDone:
			return false
		default:
			close(watchDone)
			return true
		}
	}
	go func() {
		select {
		case <-s.stopCh:
			streamCancel()
		case <-watchDone:
		}
	}()

	rstr, err := h3Conn.OpenRequestStream(streamCtx)
	if err != nil {
		stopWatch()
		streamCancel()
		return nil, err
	}

	// RFC 9114 §4.4: standard HTTP/3 CONNECT MUST omit :scheme and :path,
	// setting only :method = CONNECT and :authority = targetAddr.
	cleanJWT := sanitizeFirefoxBearerToken(jwt)
	if cleanJWT == "" {
		stopWatch()
		streamCancel()
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		_ = rstr.Close()
		return nil, errors.New("firefox h3 proxypass token invalid or empty")
	}
	req := &http.Request{
		Method: http.MethodConnect,
		Host:   targetAddr,
		URL:    &url.URL{Host: targetAddr},
		Header: http.Header{
			"Proxy-Authorization": []string{"Bearer " + cleanJWT},
			"User-Agent":          []string{firefoxDefaultUserAgent},
		},
	}
	if err := rstr.SendRequestHeader(req); err != nil {
		stopWatch()
		streamCancel()
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		_ = rstr.Close()
		return nil, err
	}

	type rspRes struct {
		rsp *http.Response
		err error
	}
	rspCh := make(chan rspRes, 1)
	go func() {
		rsp, rErr := rstr.ReadResponse()
		rspCh <- rspRes{rsp: rsp, err: rErr}
	}()

	var rsp *http.Response
	select {
	case res := <-rspCh:
		if res.err != nil {
			stopWatch()
			streamCancel()
			rstr.CancelRead(0)
			rstr.CancelWrite(0)
			_ = rstr.Close()
			return nil, res.err
		}
		rsp = res.rsp
	case <-h3Conn.Context().Done():
		stopWatch()
		streamCancel()
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		_ = rstr.Close()
		return nil, errors.New("firefox h3 connection closed during connect")
	case <-ctx.Done():
		stopWatch()
		streamCancel()
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		_ = rstr.Close()
		return nil, ctx.Err()
	}

	if rsp == nil || rsp.StatusCode < 200 || rsp.StatusCode >= 300 {
		diagErr := formatFirefoxConnectError("h3", rsp)
		stopWatch()
		streamCancel()
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		_ = rstr.Close()
		if rsp != nil && (rsp.StatusCode == http.StatusUnauthorized || rsp.StatusCode == http.StatusProxyAuthRequired) {
			return nil, &firefoxProxyAuthError{
				statusCode: rsp.StatusCode,
				msg:        fmt.Sprintf("firefox h3 proxy auth rejected (HTTP %d): %s", rsp.StatusCode, diagErr.Error()),
			}
		}
		return nil, diagErr
	}
	return &firefoxH3StreamConn{
		rstr:      rstr,
		cancel:    streamCancel,
		stopWatch: stopWatch,
	}, nil
}

func (s *firefoxSession) dialH3Connect(ctx context.Context, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	h3Conn, err := s.getOrDialH3Conn(ctx)
	if err != nil {
		return nil, err
	}
	rw, err := s.dialH3ConnectOnce(ctx, h3Conn, targetAddr, jwt)
	if err == nil || isFirefoxProxyAuthError(err) || isFirefoxConnectAnyStatus(err) || ctx.Err() != nil {
		return rw, err
	}
	s.invalidateH3Conn(h3Conn)
	h3Conn2, err2 := s.getOrDialH3Conn(ctx)
	if err2 != nil {
		return nil, err2
	}
	return s.dialH3ConnectOnce(ctx, h3Conn2, targetAddr, jwt)
}

type firefoxBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *firefoxBufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *firefoxBufferedConn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return nil
}

func (s *firefoxSession) dialH1ConnectOnce(tlsConn net.Conn, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	cleanJWT := sanitizeFirefoxBearerToken(jwt)
	if cleanJWT == "" {
		_ = tlsConn.Close()
		return nil, errors.New("firefox h1 proxypass token invalid or empty")
	}
	reqStr := fmt.Sprintf(
		"CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\nUser-Agent: %s\r\n\r\n",
		targetAddr, targetAddr, cleanJWT, firefoxDefaultUserAgent,
	)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(tlsConn, firefoxH1ReadBufSize)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		diagErr := formatFirefoxConnectError("h1", resp)
		_ = resp.Body.Close()
		_ = tlsConn.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusProxyAuthRequired {
			return nil, &firefoxProxyAuthError{
				statusCode: resp.StatusCode,
				msg:        fmt.Sprintf("firefox h1 proxy auth rejected (HTTP %d): %s", resp.StatusCode, diagErr.Error()),
			}
		}
		return nil, diagErr
	}
	return &firefoxBufferedConn{Conn: tlsConn, r: br}, nil
}

func (s *firefoxSession) dialH1Connect(ctx context.Context, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	// Fast path: reuse a pre-warmed TLS 1.3 socket (skips TCP+TLS handshake entirely).
	if pooled := s.popH1Conn(); pooled != nil {
		if deadline, ok := ctx.Deadline(); ok {
			_ = pooled.SetDeadline(deadline)
		}
		rw, err := s.dialH1ConnectOnce(pooled, targetAddr, jwt)
		if err == nil {
			_ = pooled.SetDeadline(time.Time{})
			s.warmH1PoolAsync(2)
			return rw, nil
		}
		if isFirefoxProxyAuthError(err) || isFirefoxConnectAnyStatus(err) || ctx.Err() != nil {
			return nil, err
		}
		// Stale pooled TLS socket (no HTTP response received) — retry on a fresh TCP+TLS handshake.
	}
	tlsConn, err := s.dialFreshH1TLS(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	}
	rw, err := s.dialH1ConnectOnce(tlsConn, targetAddr, jwt)
	if err != nil {
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	s.warmH1PoolAsync(2)
	return rw, nil
}

func (e *Engine) getFirefoxSess() *firefoxSession {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.firefoxSess
}

func (e *Engine) startFirefoxSession() {
	defer func() { _ = recover() }()
	e.activeTransport.Store("در حال آماده‌سازی اتصال Firefox VPN (Fastly Proxy)...")

	region := normalizeFirefoxRegion(e.profile.FirefoxRegion)
	customHost := strings.TrimSpace(e.profile.FirefoxProxyHost)
	if isDeadOrInvalidFirefoxHost(customHost) {
		customHost = ""
	}
	rsCtx, rsCancel := e.contextWithStopTimeout(3500 * time.Millisecond)
	resolved := resolveFirefoxEndpointHost(rsCtx, region)
	rsCancel()
	if _, _, splitErr := net.SplitHostPort(resolved); splitErr != nil {
		resolved = net.JoinHostPort(resolved, firefoxDefaultProxyPort)
	}
	candidates := buildFirefoxCandidateEndpoints(region, resolved, customHost)
	if len(candidates) == 0 {
		candidates = []firefoxCandidateEndpoint{
			{
				sniHost:  firefoxDefaultAutoProxy,
				dialAddr: net.JoinHostPort(firefoxDefaultAutoProxy, firefoxDefaultProxyPort),
				region:   "auto",
			},
		}
	}
	firstCand := candidates[0]
	proxyHost := firstCand.sniHost
	proxyAddr := net.JoinHostPort(firstCand.sniHost, firefoxDefaultProxyPort)
	tMode := strings.ToLower(strings.TrimSpace(e.profile.FirefoxTransport))
	if tMode != "h1" && tMode != "h2" && tMode != "h3" {
		tMode = "auto"
	}

	var directJWTs []string
	if directJWT := strings.TrimSpace(e.profile.FirefoxProxyPassJWT); directJWT != "" {
		directJWTs = append(directJWTs, parseFirefoxTokenCandidates(directJWT)...)
	}
	var accessTokens []string
	if rawAccess := strings.TrimSpace(e.profile.FirefoxAccessToken); rawAccess != "" {
		accessTokens = append(accessTokens, parseFirefoxTokenCandidates(rawAccess)...)
	}
	refreshTok := strings.TrimSpace(e.profile.FirefoxRefreshToken)

	if len(directJWTs) == 0 && len(accessTokens) == 0 && refreshTok == "" {
		e.markFailed(
			"برای اتصال به Firefox VPN، وارد کردن توکن حساب Firefox (Access/Refresh Token یا ProxyPass JWT) لازم است.",
			"نیاز به ورود حساب Firefox",
		)
		return
	}

	directDialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 25 * time.Second}
	upstreamDial := directDialer.DialContext

	ipMode := normalizeWarpScanIPMode(e.profile.WarpIPMode)
	sess := &firefoxSession{
		proxyAddr:           proxyAddr,
		proxyHost:           proxyHost,
		dialAddr:            firstCand.dialAddr,
		transportMode:       tMode,
		ipMode:              ipMode,
		region:              firstCand.region,
		directProxyPassJWTs: directJWTs,
		accessTokens:        accessTokens,
		refreshToken:        refreshTok,
		dialUpstream:        upstreamDial,
		stopCh:              make(chan struct{}),
	}

	ctx, cancel := e.contextWithStopTimeout(22 * time.Second)
	jwt, aErr := sess.acquireValidJWT(ctx)
	cancel()
	if aErr != nil || jwt == "" {
		sess.close()
		msg := "دریافت مجوز اتصال از Mozilla Guardian ناموفق بود."
		if aErr != nil {
			msg = aErr.Error()
		}
		e.markFailed(msg, "خطای احراز هویت Firefox")
		return
	}

	if !e.running.Load() || e.stopping.Load() {
		sess.close()
		return
	}

	// Always try the PRIMARY tunnel first (patiently, with retry) instead of blindly
	// replacing it via a raw TCP+TLS race that might pick a backup IP refusing CONNECT.
	primaryHost := strings.ToLower(strings.TrimSpace(firstCand.sniHost))
	primaryTimeout := 22 * time.Second
	if tMode != "auto" {
		primaryTimeout = 15 * time.Second
	}

	var probeConn io.ReadWriteCloser
	var chosenProto string
	var pErr error
	backupIdx := 0
	totalBackups := 0
	for i := 1; i < len(candidates); i++ {
		if strings.ToLower(strings.TrimSpace(candidates[i].sniHost)) != primaryHost {
			totalBackups++
		}
	}

	tokenRefreshAttempted := false
	tokenRejected := false
	rejectedSource := ""

	for idx, cand := range candidates {
		if !e.running.Load() || e.stopping.Load() {
			sess.close()
			return
		}
		isPrimary := idx == 0
		isSameHostIP := !isPrimary && strings.ToLower(strings.TrimSpace(cand.sniHost)) == primaryHost

		maxTries := 1
		timeout := 10 * time.Second
		if isPrimary {
			maxTries = 2
			timeout = primaryTimeout
		} else if isSameHostIP {
			timeout = 12 * time.Second
		}

		// Pre-resolve hostnames briefly so ISP DNS poisoning (e.g. 10.10.34.x) is skipped
		// immediately instead of burning the entire probe budget on a sinkhole IP.
		effectiveCand := cand
		if ch, _, spErr := net.SplitHostPort(cand.dialAddr); spErr == nil {
			if cip := net.ParseIP(ch); cip != nil {
				if ipMode == "ipv6" && cip.To4() != nil {
					continue
				}
				if ipMode == "ipv4" && cip.To4() == nil {
					continue
				}
			}
		}
		preCtx, preCancel := e.contextWithStopTimeout(2800 * time.Millisecond)
		resolvedDial, isPoisoned := resolveFirefoxDialAddrPreCheck(preCtx, cand.dialAddr)
		preCancel()
		if isPoisoned {
			pErr = errors.New("dns sinkhole detected for " + cand.sniHost)
			e.activeTransport.Store(fmt.Sprintf("تشخیص DNS مسموم برای %s — سوئیچ به IP تمیز...", strings.ToUpper(cand.region)))
			continue
		}
		if resolvedDial != "" {
			effectiveCand.dialAddr = resolvedDial
		}

		for attempt := 0; attempt < maxTries; attempt++ {
			if !e.running.Load() || e.stopping.Load() {
				sess.close()
				return
			}
			errSuffix := ""
			if pErr != nil && (attempt > 0 || !isPrimary) {
				if tag := summarizeFirefoxErrShort(pErr); tag != "" {
					errSuffix = " [" + tag + "]"
				}
			}
			if isPrimary {
				if attempt == 0 {
					e.activeTransport.Store(fmt.Sprintf("در حال آزمایش تونل اصلی Fastly (%s · %s)...", strings.ToUpper(cand.region), strings.ToUpper(tMode)))
				} else {
					e.activeTransport.Store(fmt.Sprintf("تلاش مجدد روی تونل اصلی Fastly (%s · %s)%s...", strings.ToUpper(cand.region), strings.ToUpper(tMode), errSuffix))
				}
			} else if isSameHostIP {
				e.activeTransport.Store(fmt.Sprintf("در حال آزمایش مسیر مستقیم تونل اصلی (%s)%s...", strings.ToUpper(cand.region), errSuffix))
			} else {
				if attempt == 0 {
					backupIdx++
				}
				if totalBackups > 0 {
					e.activeTransport.Store(fmt.Sprintf("تلاش با سرور کمکی Fastly (%d/%d)%s...", backupIdx, totalBackups, errSuffix))
				} else {
					e.activeTransport.Store(fmt.Sprintf("تلاش با سرور کمکی Fastly%s...", errSuffix))
				}
			}

			sess.resetEndpoint(effectiveCand)
			probeCtx, probeCancel := e.contextWithStopTimeout(timeout)
			probeConn, chosenProto, pErr = sess.probeBestConnectStream(probeCtx, "cloudflare-dns.com:443")
			probeCancel()
			if pErr == nil && probeConn != nil {
				region = effectiveCand.region
				break
			}
			if isFirefoxProxyAuthError(pErr) || isFirefoxConnectStatus(pErr, http.StatusBadRequest) {
				rejectedSource = sess.currentJWTSource()
				// On the first auth/400 rejection, request ONE fresh Guardian ProxyPass JWT
				// (skipping any cached direct JWT) and retry this same endpoint once.
				if !tokenRefreshAttempted && sess.hasOAuthCredentials() {
					tokenRefreshAttempted = true
					sess.clearCurrentJWT()
					e.activeTransport.Store("در حال تازه‌سازی توکن ProxyPass از Mozilla Guardian...")
					refCtx, refCancel := e.contextWithStopTimeout(18 * time.Second)
					newJWT, refErr := sess.acquireFreshProxyPassJWT(refCtx)
					refCancel()
					if refErr == nil && newJWT != "" {
						probeCtx2, probeCancel2 := e.contextWithStopTimeout(timeout)
						probeConn, chosenProto, pErr = sess.probeBestConnectStream(probeCtx2, "cloudflare-dns.com:443")
						probeCancel2()
						if pErr == nil && probeConn != nil {
							region = effectiveCand.region
							break
						}
						rejectedSource = sess.currentJWTSource()
					} else if refErr != nil {
						pErr = fmt.Errorf("%w; guardian refresh failed: %v", pErr, refErr)
					}
				}
				tokenRejected = true
				break
			}
			if isPrimary && attempt == 0 && e.running.Load() && !e.stopping.Load() {
				select {
				case <-e.stopCh:
					sess.close()
					return
				case <-time.After(450 * time.Millisecond):
				}
			}
		}
		if (pErr == nil && probeConn != nil) || tokenRejected {
			break
		}
	}
	if pErr != nil || probeConn == nil {
		sess.close()
		if isFirefoxProxyAuthError(pErr) {
			e.markFailed(
				fmt.Sprintf("مجوز اتصال (ProxyPass JWT, source=%s) توسط سرور Fastly رد شد: %s", rejectedSource, pErr.Error()),
				"خطای احراز هویت Fastly",
			)
		} else if isFirefoxConnectStatus(pErr, http.StatusBadRequest) {
			hint := ""
			if rejectedSource == "direct-jwt" {
				hint = " — توکن دستی واردشده رد شد؛ لطفاً با حساب Firefox وارد شوید."
			}
			e.markFailed(
				fmt.Sprintf("درخواست CONNECT توسط Fastly رد شد (source=%s): %s%s", rejectedSource, pErr.Error(), hint),
				"خطای HTTP 400 Fastly",
			)
		} else {
			errTxt := "پاسخی از سرورهای Fastly دریافت نشد."
			if pErr != nil {
				errTxt = pErr.Error()
			}
			e.markFailed("اتصال به سرور Fastly Proxy ناموفق بود: "+errTxt, "خطای اتصال Fastly")
		}
		return
	}
	_ = probeConn.Close()

	e.mu.Lock()
	if !e.running.Load() || e.stopping.Load() {
		e.mu.Unlock()
		sess.close()
		return
	}
	e.firefoxSess = sess
	e.mu.Unlock()

	protoDisplay := strings.ToUpper(chosenProto)
	if tMode == "auto" {
		protoDisplay = "AUTO → " + strings.ToUpper(chosenProto)
	}
	e.proxyReady.Store(true)
	e.connectState.Store("connected")
	e.activeTransport.Store(fmt.Sprintf("Firefox VPN متصل (%s · %s)", strings.ToUpper(region), protoDisplay))
	e.lastError.Store("")
	if region != "auto" {
		e.activeCountry.Store(strings.ToUpper(region))
	}
	e.triggerCountryProbeAsync()
	// Pre-warm parallel sockets for instant first-page loading & multi-stream throughput.
	switch chosenProto {
	case "h1":
		sess.warmH1PoolAsync(3)
	case "h2":
		sess.warmH2PoolAsync(3)
	}
	go e.runFirefoxTokenRefresher(sess)
}

func (e *Engine) runFirefoxTokenRefresher(sess *firefoxSession) {
	defer func() { _ = recover() }()
	for {
		sess.mu.RLock()
		exp := sess.jwtExpiry
		sess.mu.RUnlock()

		wait := 8 * time.Minute
		if !exp.IsZero() {
			rem := time.Until(exp) - firefoxTokenRefreshMargin
			if rem < 20*time.Second {
				rem = 20 * time.Second
			}
			if rem < wait {
				wait = rem
			}
		}
		select {
		case <-e.stopCh:
			return
		case <-sess.stopCh:
			return
		case <-time.After(wait):
			if !e.running.Load() || e.stopping.Load() {
				return
			}
			ctx, cancel := e.contextWithStopTimeout(18 * time.Second)
			_, _ = sess.acquireValidJWT(ctx)
			cancel()
		}
	}
}

func (e *Engine) handleFirefoxStream(clientConn net.Conn, targetAddr string) {
	sess := e.getFirefoxSess()
	if sess == nil || !e.proxyReady.Load() {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	ctx, cancel := e.contextWithStopTimeout(15 * time.Second)
	remote, err := sess.dialConnectStream(ctx, targetAddr)
	cancel()
	if err != nil {
		if (isFirefoxProxyAuthError(err) || isFirefoxConnectStatus(err, http.StatusBadRequest)) &&
			sess.hasOAuthCredentials() && sess.refreshingMidSession.CompareAndSwap(false, true) {
			go func() {
				defer sess.refreshingMidSession.Store(false)
				refCtx, refCancel := e.contextWithStopTimeout(18 * time.Second)
				defer refCancel()
				_, _ = sess.acquireFreshProxyPassJWT(refCtx)
			}()
		}
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	defer remote.Close()
	replySocks5Outcome(clientConn, 0x00)
	e.pipeBidirectional(clientConn, remote)
}

func parseFirefoxDNSQuestionKey(query []byte) string {
	if len(query) < 17 {
		return ""
	}
	qdcount := int(query[4])<<8 | int(query[5])
	if qdcount != 1 {
		return ""
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(query) {
			return ""
		}
		l := int(query[pos])
		pos++
		if l == 0 {
			break
		}
		if (l&0xC0) != 0 || pos+l > len(query) {
			return ""
		}
		labels = append(labels, strings.ToLower(string(query[pos:pos+l])))
		pos += l
	}
	if pos+4 > len(query) || len(labels) == 0 {
		return ""
	}
	qtype := int(query[pos])<<8 | int(query[pos+1])
	qclass := int(query[pos+2])<<8 | int(query[pos+3])
	return strings.Join(labels, ".") + "|" + strconv.Itoa(qtype) + "|" + strconv.Itoa(qclass)
}

func rewriteFirefoxDNSTxID(resp, query []byte) []byte {
	out := make([]byte, len(resp))
	copy(out, resp)
	if len(out) >= 2 && len(query) >= 2 {
		out[0] = query[0]
		out[1] = query[1]
	}
	return out
}

func extractFirefoxDNSCacheTTL(resp []byte) (time.Duration, bool) {
	if len(resp) < 12 {
		return 0, false
	}
	rcode := resp[3] & 0x0F
	if rcode != 0 {
		return 0, false
	}
	qdcount := int(resp[4])<<8 | int(resp[5])
	ancount := int(resp[6])<<8 | int(resp[7])
	if ancount == 0 {
		return 0, false
	}
	pos := 12
	skipName := func() bool {
		for steps := 0; steps < 64; steps++ {
			if pos >= len(resp) {
				return false
			}
			l := int(resp[pos])
			if l == 0 {
				pos++
				return true
			}
			if (l & 0xC0) == 0xC0 {
				if pos+2 > len(resp) {
					return false
				}
				pos += 2
				return true
			}
			if (l & 0xC0) != 0 {
				return false
			}
			pos += 1 + l
			if pos > len(resp) {
				return false
			}
		}
		return false
	}
	for i := 0; i < qdcount; i++ {
		if !skipName() || pos+4 > len(resp) {
			return 0, false
		}
		pos += 4
	}
	var minTTL uint32
	found := false
	for i := 0; i < ancount; i++ {
		if !skipName() || pos+10 > len(resp) {
			break
		}
		ttl := uint32(resp[pos+4])<<24 | uint32(resp[pos+5])<<16 | uint32(resp[pos+6])<<8 | uint32(resp[pos+7])
		rdlen := int(resp[pos+8])<<8 | int(resp[pos+9])
		pos += 10
		if pos+rdlen > len(resp) {
			break
		}
		pos += rdlen
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
	}
	if !found {
		return 0, false
	}
	d := time.Duration(minTTL) * time.Second
	if d < firefoxDNSCacheMinTTL {
		d = firefoxDNSCacheMinTTL
	}
	if d > firefoxDNSCacheMaxTTL {
		d = firefoxDNSCacheMaxTTL
	}
	return d, true
}

func (s *firefoxSession) lookupDNSCache(key string, query []byte) ([]byte, bool) {
	if key == "" {
		return nil, false
	}
	now := time.Now()
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	if s.dnsCache == nil {
		return nil, false
	}
	ent, ok := s.dnsCache[key]
	if !ok {
		return nil, false
	}
	if now.After(ent.expiresAt) {
		delete(s.dnsCache, key)
		return nil, false
	}
	return rewriteFirefoxDNSTxID(ent.resp, query), true
}

func (s *firefoxSession) storeDNSCache(key string, resp []byte) {
	if key == "" || len(resp) < 12 {
		return
	}
	ttl, ok := extractFirefoxDNSCacheTTL(resp)
	if !ok {
		return
	}
	copied := make([]byte, len(resp))
	copy(copied, resp)
	now := time.Now()
	s.dnsMu.Lock()
	if s.dnsCache == nil {
		s.dnsCache = make(map[string]firefoxDNSCacheEntry, 128)
	}
	if len(s.dnsCache) >= firefoxDNSCacheMax {
		for k, v := range s.dnsCache {
			if now.After(v.expiresAt) {
				delete(s.dnsCache, k)
			}
		}
		if len(s.dnsCache) >= firefoxDNSCacheMax {
			for k := range s.dnsCache {
				delete(s.dnsCache, k)
				if len(s.dnsCache) < firefoxDNSCacheMax*3/4 {
					break
				}
			}
		}
	}
	s.dnsCache[key] = firefoxDNSCacheEntry{
		resp:      copied,
		expiresAt: now.Add(ttl),
	}
	s.dnsMu.Unlock()
}

func (s *firefoxSession) doPersistentDoHQuery(ctx context.Context, query []byte) ([]byte, error) {
	s.dohMu.Lock()
	defer s.dohMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		if s.closed.Load() {
			return nil, errors.New("firefox session closed")
		}
		if s.dohTLS != nil && time.Since(s.dohLastUsed) > firefoxDoHIdleMaxAge {
			_ = s.dohTLS.Close()
			if s.dohRW != nil {
				_ = s.dohRW.Close()
			}
			s.dohTLS = nil
			s.dohRW = nil
			s.dohBR = nil
		}
		if s.dohTLS == nil || s.dohBR == nil {
			rw, err := s.dialConnectStream(ctx, "cloudflare-dns.com:443")
			if err != nil {
				rw, err = s.dialConnectStream(ctx, "1.1.1.1:443")
			}
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(&firefoxNetConnAdapter{rwc: rw}, &tls.Config{
				ServerName:         "cloudflare-dns.com",
				MinVersion:         tls.VersionTLS12,
				NextProtos:         []string{"http/1.1"},
				ClientSessionCache: s.sessionCache(),
				RootCAs:            getRamerVerifiedRootCAs(),
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = tlsConn.Close()
				_ = rw.Close()
				return nil, err
			}
			s.dohRW = rw
			s.dohTLS = tlsConn
			s.dohBR = bufio.NewReaderSize(tlsConn, 16*1024)
		}

		reqStr := fmt.Sprintf(
			"POST /dns-query HTTP/1.1\r\nHost: cloudflare-dns.com\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n",
			len(query),
		)
		if _, err := io.WriteString(s.dohTLS, reqStr); err == nil {
			if _, err = s.dohTLS.Write(query); err == nil {
				resp, rErr := http.ReadResponse(s.dohBR, nil)
				if rErr == nil {
					body, bErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
					_ = resp.Body.Close()
					s.dohLastUsed = time.Now()
					if resp.Close {
						_ = s.dohTLS.Close()
						if s.dohRW != nil {
							_ = s.dohRW.Close()
						}
						s.dohTLS = nil
						s.dohRW = nil
						s.dohBR = nil
					}
					if bErr == nil && resp.StatusCode == http.StatusOK && len(body) > 0 {
						return body, nil
					}
					if bErr == nil && resp.StatusCode != http.StatusOK {
						return nil, fmt.Errorf("doh status %d", resp.StatusCode)
					}
				}
			}
		}

		// Reset broken persistent DoH pipe and retry once on a fresh tunnel stream.
		if s.dohTLS != nil {
			_ = s.dohTLS.Close()
		}
		if s.dohRW != nil {
			_ = s.dohRW.Close()
		}
		s.dohTLS = nil
		s.dohRW = nil
		s.dohBR = nil
		s.dohLastUsed = time.Time{}
	}
	return nil, errors.New("doh persistent query failed")
}

func (e *Engine) resolveFirefoxTunneledDNS(query []byte) ([]byte, error) {
	sess := e.getFirefoxSess()
	if sess == nil || !e.proxyReady.Load() {
		return nil, errors.New("firefox session not ready")
	}
	key := parseFirefoxDNSQuestionKey(query)
	if cached, ok := sess.lookupDNSCache(key, query); ok {
		return cached, nil
	}

	var flight *firefoxDNSInflight
	isLeader := false
	if key != "" {
		sess.dnsMu.Lock()
		if sess.dnsInflight == nil {
			sess.dnsInflight = make(map[string]*firefoxDNSInflight, 32)
		}
		if existing, ok := sess.dnsInflight[key]; ok {
			flight = existing
		} else {
			flight = &firefoxDNSInflight{done: make(chan struct{})}
			sess.dnsInflight[key] = flight
			isLeader = true
		}
		sess.dnsMu.Unlock()
		if !isLeader {
			select {
			case <-flight.done:
				if flight.err != nil {
					return nil, flight.err
				}
				return rewriteFirefoxDNSTxID(flight.resp, query), nil
			case <-e.stopCh:
				return nil, errors.New("engine stopped")
			case <-time.After(6 * time.Second):
				return nil, errors.New("doh coalesced wait timeout")
			}
		}
	}

	ctx, cancel := e.contextWithStopTimeout(6 * time.Second)
	body, err := sess.doPersistentDoHQuery(ctx, query)
	cancel()
	if err == nil && len(body) > 0 {
		sess.storeDNSCache(key, body)
	}
	if isLeader && flight != nil {
		flight.resp = body
		flight.err = err
		sess.dnsMu.Lock()
		delete(sess.dnsInflight, key)
		sess.dnsMu.Unlock()
		close(flight.done)
	}
	if err != nil {
		return nil, err
	}
	return rewriteFirefoxDNSTxID(body, query), nil
}

// firefoxNetConnAdapter wraps an io.ReadWriteCloser as a minimal net.Conn for TLS handshakes over H2 CONNECT pipes.
type firefoxNetConnAdapter struct {
	rwc io.ReadWriteCloser
}

func (a *firefoxNetConnAdapter) Read(b []byte) (int, error)         { return a.rwc.Read(b) }
func (a *firefoxNetConnAdapter) Write(b []byte) (int, error)        { return a.rwc.Write(b) }
func (a *firefoxNetConnAdapter) Close() error                       { return a.rwc.Close() }
func (a *firefoxNetConnAdapter) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (a *firefoxNetConnAdapter) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (a *firefoxNetConnAdapter) SetDeadline(t time.Time) error      { return nil }
func (a *firefoxNetConnAdapter) SetReadDeadline(t time.Time) error  { return nil }
func (a *firefoxNetConnAdapter) SetWriteDeadline(t time.Time) error { return nil }

const (
	firefoxFxAAccountBaseURL = "https://api.accounts.firefox.com"
	firefoxFxASiteBaseURL    = "https://accounts.firefox.com"
	fastlyPowAlphabet        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	fastlyMaxPostBackRounds  = 8
	fastlyPendingTTL         = 5 * time.Minute
	fastlyMaxAutoSolves      = 2
)

var (
	fastlyChallengePrefixRe = regexp.MustCompile(`/_fs-ch-[A-Za-z0-9]+`)
	fastlyInitStartRe       = regexp.MustCompile(`\binit\s*\(\s*\[`)
	fastlyInitCallRe        = regexp.MustCompile(`^init\((\[[^\]]*\]),\s*"([^"]+)",\s*"([^"]+)"`)

	fxaJarOnce sync.Once
	fxaJarInst http.CookieJar

	fastlyPendingMu  sync.Mutex
	fastlyPendingMap = make(map[string]*fastlyPendingCaptchaState)
)

func sharedFxACookieJar() http.CookieJar {
	fxaJarOnce.Do(func() {
		j, _ := cookiejar.New(nil)
		fxaJarInst = j
	})
	return fxaJarInst
}

func newFxAHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Jar:     sharedFxACookieJar(),
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
}

func newFxAFreshHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Jar:     sharedFxACookieJar(),
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
	}
}

func fxaHasClearanceCookie(jar http.CookieJar) bool {
	if jar == nil {
		return false
	}
	u, err := url.Parse(firefoxFxAAccountBaseURL + "/")
	if err != nil {
		return false
	}
	for _, c := range jar.Cookies(u) {
		if strings.HasPrefix(c.Name, "_fs_ch_cp_") && strings.TrimSpace(c.Value) != "" {
			return true
		}
	}
	return false
}

func fxaClearanceCookiePairs(jar http.CookieJar) []string {
	if jar == nil {
		return nil
	}
	u, err := url.Parse(firefoxFxAAccountBaseURL + "/")
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, c := range jar.Cookies(u) {
		if strings.HasPrefix(c.Name, "_fs_ch_cp_") && strings.TrimSpace(c.Value) != "" && !seen[c.Name] {
			seen[c.Name] = true
			out = append(out, c.Name+"="+c.Value)
		}
	}
	return out
}

type fastlyChallengeTask struct {
	Ty   string          `json:"ty"`
	Data json.RawMessage `json:"data"`
}

type fastlyPowData struct {
	Base    string `json:"base"`
	Expires string `json:"expires"`
	HMAC    string `json:"hmac"`
	Hash    string `json:"hash"`
}

type fastlyPostBackPayload struct {
	Token string        `json:"token"`
	Data  []interface{} `json:"data"`
}

type fastlyPostBackResponse struct {
	Status string                `json:"status"`
	Ch     []fastlyChallengeTask `json:"ch"`
	Tok    string                `json:"tok"`
}

type fastlyPendingCaptchaState struct {
	base       string
	prefix     string
	token      string
	jar        http.CookieJar
	remaining  []fastlyChallengeTask
	answered   []interface{}
	createdAt  time.Time
}

func pruneFastlyPendingLocked(now time.Time) {
	for k, v := range fastlyPendingMap {
		if now.Sub(v.createdAt) > fastlyPendingTTL {
			delete(fastlyPendingMap, k)
		}
	}
}

func saveFastlyPendingState(st *fastlyPendingCaptchaState) string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	id := "go-" + hex.EncodeToString(raw[:])
	now := time.Now()
	st.createdAt = now
	fastlyPendingMu.Lock()
	pruneFastlyPendingLocked(now)
	fastlyPendingMap[id] = st
	fastlyPendingMu.Unlock()
	return id
}

func takeFastlyPendingState(id string) (*fastlyPendingCaptchaState, bool) {
	clean := strings.TrimSpace(id)
	if clean == "" {
		return nil, false
	}
	now := time.Now()
	fastlyPendingMu.Lock()
	pruneFastlyPendingLocked(now)
	st, ok := fastlyPendingMap[clean]
	if ok {
		delete(fastlyPendingMap, clean)
	}
	fastlyPendingMu.Unlock()
	return st, ok
}

func fastlyBaseOrigin(prefixURL string) string {
	if idx := strings.Index(prefixURL, "/_fs-ch-"); idx > 0 {
		return prefixURL[:idx]
	}
	return prefixURL
}

func solveFastlyPow(base, targetHex string) (string, bool) {
	target, err := hex.DecodeString(strings.TrimSpace(targetHex))
	if err != nil || len(target) != sha256.Size {
		return "", false
	}
	buf := make([]byte, len(base)+2)
	copy(buf, base)
	for i := 0; i < len(fastlyPowAlphabet); i++ {
		buf[len(base)] = fastlyPowAlphabet[i]
		for j := 0; j < len(fastlyPowAlphabet); j++ {
			buf[len(base)+1] = fastlyPowAlphabet[j]
			sum := sha256.Sum256(buf)
			if bytes.Equal(sum[:], target) {
				return string(buf[len(base):]), true
			}
		}
	}
	return "", false
}

func decodeFastlyInitArgs(rest string, destinations ...interface{}) (string, bool) {
	for i, dest := range destinations {
		if i > 0 {
			var ok bool
			rest, ok = strings.CutPrefix(rest, ",")
			if !ok {
				return "", false
			}
		}
		dec := json.NewDecoder(strings.NewReader(rest))
		if err := dec.Decode(dest); err != nil {
			return "", false
		}
		rest = strings.TrimSpace(rest[dec.InputOffset():])
	}
	return rest, true
}

func hasFastlyInitDelimiter(rest string) bool {
	if strings.HasPrefix(rest, ")") {
		return true
	}
	after, ok := strings.CutPrefix(rest, ",")
	return ok && strings.TrimSpace(after) != ""
}

func hasFastlyLegacyInitDelimiter(rest string) bool {
	for strings.HasPrefix(rest, "/*") {
		_, after, ok := strings.Cut(rest[2:], "*/")
		if !ok {
			return false
		}
		rest = strings.TrimSpace(after)
	}
	return hasFastlyInitDelimiter(rest)
}

func parseFastlyChallengeInit(script, prefix string) ([]fastlyChallengeTask, string, error) {
	calls := fastlyInitStartRe.FindAllStringIndex(script, -1)
	var legacyTasks []fastlyChallengeTask
	var legacyToken string
	for i := len(calls) - 1; i >= 0; i-- {
		call := calls[i]
		var tasks []fastlyChallengeTask
		var token, scriptPrefix string
		rest, ok := decodeFastlyInitArgs(script[call[1]-1:], &tasks, &token, &scriptPrefix)
		if !ok || scriptPrefix != prefix || token == "" || len(tasks) == 0 {
			continue
		}
		missingTy := false
		for _, t := range tasks {
			if t.Ty == "" {
				missingTy = true
				break
			}
		}
		if missingTy {
			continue
		}
		if hasFastlyInitDelimiter(rest) {
			return tasks, token, nil
		}
		if legacyTasks == nil && fastlyInitCallRe.MatchString(script[call[0]:len(script)-len(rest)]) && hasFastlyLegacyInitDelimiter(rest) {
			legacyTasks, legacyToken = tasks, token
		}
	}
	if legacyTasks != nil {
		return legacyTasks, legacyToken, nil
	}
	return nil, "", errors.New("challenge init call not found")
}

func fetchFastlyText(ctx context.Context, cli *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	applyFxAChallengeHeaders(req, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	return string(data), nil
}

func fetchFastlyChallengePage(ctx context.Context, cli *http.Client, pageURL string) (string, bool, error) {
	body, err := fetchFastlyText(ctx, cli, pageURL)
	if err != nil {
		return "", false, err
	}
	isChal := strings.Contains(body, "/_fs-ch-") && strings.Contains(body, "Client Challenge")
	return body, isChal, nil
}

func fetchFastlyPAT(ctx context.Context, cli *http.Client, prefixURL, token string) (string, error) {
	patURL := prefixURL + "/pat?token=" + url.QueryEscape(token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, patURL, nil)
	if err != nil {
		return "", err
	}
	applyFxAChallengeHeaders(req, "text/plain")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", fastlyBaseOrigin(prefixURL))
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("PAT returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Auth string `json:"auth"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	return out.Auth, nil
}

func buildFastlyClientMetricsAnswer() map[string]interface{} {
	return map[string]interface{}{
		"ty":                   "clientmetrics",
		"webdriver":            false,
		"bot_detection_result": map[string]interface{}{"bot_detected": false, "bot_kind": nil},
		"browser_metrics":      map[string]interface{}{"client_data": "{}", "error_trace": nil},
		"detector_results":     map[string]interface{}{},
		"v":                    2,
	}
}

func jarHasFastlyClearance(jar http.CookieJar, pageURL string) bool {
	if jar == nil {
		return false
	}
	parsed, err := url.Parse(pageURL)
	if err != nil {
		return false
	}
	for _, c := range jar.Cookies(parsed) {
		if strings.HasPrefix(c.Name, "_fs_ch_cp_") && strings.TrimSpace(c.Value) != "" {
			return true
		}
	}
	return false
}

func installFastlyChallengeCookies(srcJar http.CookieJar, pageURL string) error {
	parsed, err := url.Parse(pageURL)
	if err != nil {
		return err
	}
	cookies := srcJar.Cookies(parsed)
	if len(cookies) == 0 {
		return errors.New("challenge completed without cookies")
	}
	// Prefer long-lived Fastly clearance cookies (_fs_ch_cp_*) over 10-second state cookies (_fs_ch_st_*).
	var clearance []*http.Cookie
	for _, c := range cookies {
		if strings.HasPrefix(c.Name, "_fs_ch_cp_") && strings.TrimSpace(c.Value) != "" {
			clearance = append(clearance, c)
		}
	}
	toInstall := cookies
	if len(clearance) > 0 {
		toInstall = clearance
	}
	dstJar := sharedFxACookieJar()
	for _, target := range []string{
		firefoxFxAAccountBaseURL + "/v1/",
		firefoxFxAAccountBaseURL + "/",
		"https://oauth.accounts.firefox.com/",
		firefoxFxASiteBaseURL + "/",
		firefoxGuardianBaseURL + "/",
	} {
		u, uErr := url.Parse(target)
		if uErr != nil {
			continue
		}
		cloned := make([]*http.Cookie, 0, len(toInstall))
		for _, c := range toInstall {
			cp := *c
			cp.Domain = ""
			cp.Path = "/"
			cloned = append(cloned, &cp)
		}
		dstJar.SetCookies(u, cloned)
	}
	return nil
}

// runFastlyChallengeRounds processes remaining tasks in a Fastly challenge round.
// If an image CAPTCHA is requested, it saves the solver state in memory and returns
// (false, captchaID, dataImageURL, nil) so the native Android UI can display it.
func runFastlyChallengeRounds(
	ctx context.Context,
	base, prefix, token string,
	jar http.CookieJar,
	tasks []fastlyChallengeTask,
	answered []interface{},
) (solved bool, captchaID string, captchaImage string, err error) {
	cli := &http.Client{
		Timeout: 20 * time.Second,
		Jar:     jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	prefixURL := base + prefix
	pageURL := base + "/"

	for round := 0; round < fastlyMaxPostBackRounds; round++ {
		for idx, ch := range tasks {
			switch ch.Ty {
			case "pow":
				var d fastlyPowData
				if uErr := json.Unmarshal(ch.Data, &d); uErr != nil {
					return false, "", "", uErr
				}
				ans, ok := solveFastlyPow(d.Base, d.Hash)
				if !ok {
					return false, "", "", errors.New("pow solution not found")
				}
				answered = append(answered, map[string]interface{}{
					"ty":      "pow",
					"base":    d.Base,
					"answer":  ans,
					"hmac":    d.HMAC,
					"expires": d.Expires,
				})
			case "pat":
				auth, pErr := fetchFastlyPAT(ctx, cli, prefixURL, token)
				if pErr != nil {
					return false, "", "", pErr
				}
				answered = append(answered, map[string]interface{}{
					"ty":   "pat",
					"auth": auth,
				})
			case "clientmetrics":
				answered = append(answered, buildFastlyClientMetricsAnswer())
			case "captcha":
				var d struct {
					Image string `json:"image_b64"`
				}
				if uErr := json.Unmarshal(ch.Data, &d); uErr != nil || !strings.HasPrefix(d.Image, "data:image/") {
					return false, "", "", errors.New("unrecognized captcha challenge payload")
				}
				st := &fastlyPendingCaptchaState{
					base:      base,
					prefix:    prefix,
					token:     token,
					jar:       jar,
					remaining: append([]fastlyChallengeTask(nil), tasks[idx+1:]...),
					answered:  append([]interface{}(nil), answered...),
				}
				return false, saveFastlyPendingState(st), d.Image, nil
			default:
				return false, "", "", fmt.Errorf("unsupported challenge type %q", ch.Ty)
			}
		}

		pbBytes, mErr := json.Marshal(fastlyPostBackPayload{Token: token, Data: answered})
		if mErr != nil {
			return false, "", "", mErr
		}
		pbReq, rErr := http.NewRequestWithContext(ctx, http.MethodPost, prefixURL+"/fst-post-back", bytes.NewReader(pbBytes))
		if rErr != nil {
			return false, "", "", rErr
		}
		applyFxAChallengeHeaders(pbReq, "application/json")
		pbReq.Header.Set("Content-Type", "application/json")
		pbReq.Header.Set("Origin", fastlyBaseOrigin(prefixURL))
		resp, dErr := cli.Do(pbReq)
		if dErr != nil {
			return false, "", "", dErr
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false, "", "", fmt.Errorf("challenge post-back HTTP %d", resp.StatusCode)
		}
		var pbResp fastlyPostBackResponse
		if uErr := json.Unmarshal(data, &pbResp); uErr != nil {
			return false, "", "", uErr
		}
		if pbResp.Status == "success" {
			// Fastly sets _fs_ch_cp_* (Max-Age=3600) directly on fst-post-back. Install it
			// immediately without risking a follow-up GET landing on a different POP and
			// discarding a valid clearance cookie.
			if jarHasFastlyClearance(jar, pageURL) {
				if cErr := installFastlyChallengeCookies(jar, pageURL); cErr != nil {
					return false, "", "", cErr
				}
				return true, "", "", nil
			}
			_, stillChallenged, pErr := fetchFastlyChallengePage(ctx, cli, pageURL)
			if pErr != nil {
				return false, "", "", pErr
			}
			if stillChallenged {
				return false, "", "", errors.New("challenge cookie not accepted")
			}
			if cErr := installFastlyChallengeCookies(jar, pageURL); cErr != nil {
				return false, "", "", cErr
			}
			return true, "", "", nil
		}
		if len(pbResp.Ch) == 0 || pbResp.Tok == "" {
			return false, "", "", errors.New("challenge post-back missing next round")
		}
		tasks = pbResp.Ch
		token = pbResp.Tok
		answered = nil
	}
	return false, "", "", errors.New("challenge exceeded max rounds")
}

func startFastlyChallengeSolve(ctx context.Context) (solved bool, captchaID string, captchaImage string, err error) {
	var lastErr error
	for _, base := range []string{firefoxFxAAccountBaseURL, firefoxFxASiteBaseURL} {
		jar, jErr := cookiejar.New(nil)
		if jErr != nil {
			return false, "", "", jErr
		}
		cli := &http.Client{
			Timeout: 18 * time.Second,
			Jar:     jar,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
		}
		page, isChal, pErr := fetchFastlyChallengePage(ctx, cli, base+"/")
		if pErr != nil {
			lastErr = pErr
			continue
		}
		if !isChal {
			continue
		}
		prefix := fastlyChallengePrefixRe.FindString(page)
		if prefix == "" {
			lastErr = errors.New("challenge prefix missing")
			continue
		}
		script, sErr := fetchFastlyText(ctx, cli, base+prefix+"/script.js?reload=true")
		if sErr != nil {
			lastErr = sErr
			continue
		}
		tasks, token, iErr := parseFastlyChallengeInit(script, prefix)
		if iErr != nil {
			lastErr = iErr
			continue
		}
		return runFastlyChallengeRounds(ctx, base, prefix, token, jar, tasks, nil)
	}
	if lastErr == nil {
		lastErr = errors.New("no challenge page returned")
	}
	return false, "", "", lastErr
}

func resumeFastlyCaptchaChallenge(ctx context.Context, captchaID, answer string) (solved bool, nextID string, nextImg string, err error) {
	st, ok := takeFastlyPendingState(captchaID)
	if !ok {
		return startFastlyChallengeSolve(ctx)
	}
	answered := append(st.answered, map[string]interface{}{
		"ty":     "captcha",
		"answer": strings.TrimSpace(answer),
	})
	return runFastlyChallengeRounds(ctx, st.base, st.prefix, st.token, st.jar, st.remaining, answered)
}

// deriveFxAAuthPW implements Mozilla Accounts key stretching:
// PBKDF2-HMAC-SHA256(password, "identity.mozilla.com/picl/v1/quickStretch:"+lower(email), 1000, 32)
// followed by HKDF-SHA256(quickStretchedPW, nil, "identity.mozilla.com/picl/v1/authPW", 32).
func deriveFxAAuthPW(email, password string) (string, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || password == "" {
		return "", errors.New("ایمیل و رمز عبور الزامی هستند")
	}
	salt := "identity.mozilla.com/picl/v1/quickStretch:" + normEmail
	quickStretched := pbkdf2.Key([]byte(password), []byte(salt), 1000, 32, sha256.New)
	r := hkdf.New(sha256.New, quickStretched, nil, []byte("identity.mozilla.com/picl/v1/authPW"))
	authPW := make([]byte, 32)
	if _, err := io.ReadFull(r, authPW); err != nil {
		return "", err
	}
	return hex.EncodeToString(authPW), nil
}

// buildFxAHawkHeader derives Hawk credentials from a hex FxA sessionToken and signs the HTTP request.
func buildFxAHawkHeader(sessionTokenHex, method, rawURL, contentType string, body []byte) (string, error) {
	tokBytes, err := hex.DecodeString(strings.TrimSpace(sessionTokenHex))
	if err != nil || len(tokBytes) == 0 {
		return "", errors.New("invalid sessionToken hex")
	}
	r := hkdf.New(sha256.New, tokBytes, nil, []byte("identity.mozilla.com/picl/v1/sessionToken"))
	derived := make([]byte, 64)
	if _, err := io.ReadFull(r, derived); err != nil {
		return "", err
	}
	tokenID := hex.EncodeToString(derived[:32])
	reqHMACKey := derived[32:64]

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	nonceBytes := make([]byte, 6)
	_, _ = rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)
	ts := strconv.FormatInt(time.Now().Unix(), 10)

	ctNorm := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	pHash := ""
	if len(body) > 0 || ctNorm != "" {
		h := sha256.New()
		h.Write([]byte("hawk.1.payload\n"))
		h.Write([]byte(ctNorm + "\n"))
		h.Write(body)
		h.Write([]byte("\n"))
		pHash = base64.StdEncoding.EncodeToString(h.Sum(nil))
	}

	normalized := strings.Join([]string{
		"hawk.1.header",
		ts,
		nonce,
		strings.ToUpper(method),
		reqURI,
		strings.ToLower(host),
		port,
		pHash,
		"",
		"",
	}, "\n") + "\n"

	mac := hmac.New(sha256.New, reqHMACKey)
	mac.Write([]byte(normalized))
	macB64 := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	if pHash != "" {
		return fmt.Sprintf(`Hawk id="%s", ts="%s", nonce="%s", hash="%s", mac="%s"`, tokenID, ts, nonce, pHash, macB64), nil
	}
	return fmt.Sprintf(`Hawk id="%s", ts="%s", nonce="%s", mac="%s"`, tokenID, ts, nonce, macB64), nil
}

type fxaLoginRequest struct {
	Email              string `json:"email"`
	Password           string `json:"password"`
	UnblockCode        string `json:"unblock_code"`
	OTPCode            string `json:"otp_code"`
	CaptchaID          string `json:"captcha_id"`
	CaptchaCode        string `json:"captcha_code"`
	SessionToken       string `json:"session_token"`
	VerificationMethod string `json:"verification_method"`
}

type fxaLoginResponse struct {
	OK                 bool     `json:"ok"`
	Email              string   `json:"email,omitempty"`
	AccessToken        string   `json:"access_token,omitempty"`
	RefreshToken       string   `json:"refresh_token,omitempty"`
	SessionToken       string   `json:"session_token,omitempty"`
	NeedsUnblock       bool     `json:"needs_unblock,omitempty"`
	NeedsOTP           bool     `json:"needs_otp,omitempty"`
	NeedsCaptcha       bool     `json:"needs_captcha,omitempty"`
	CaptchaID          string   `json:"captcha_id,omitempty"`
	CaptchaImage       string   `json:"captcha_image,omitempty"`
	CaptchaSolved      bool     `json:"captcha_solved,omitempty"`
	ClearanceCookies   []string `json:"clearance_cookies,omitempty"`
	NeedsBrowserOAuth  bool     `json:"needs_browser_oauth,omitempty"`
	HTTPStatus         int      `json:"http_status,omitempty"`
	VerificationMethod string   `json:"verification_method,omitempty"`
	Error              string   `json:"error,omitempty"`
}

// extractFxACaptchaChallenge parses genuine CAPTCHA image challenge fields returned by
// Mozilla Accounts or an upstream auth gateway. It never synthesizes fake CAPTCHA images.
func extractFxACaptchaChallenge(body []byte) (captchaID, captchaImage string, ok bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return "", "", false
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return "", "", false
	}
	strOf := func(keys ...string) string {
		for _, k := range keys {
			if v, exists := raw[k]; exists {
				if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	cid := strOf("captcha_id", "captchaId", "challenge_id", "challengeId")
	img := strOf("captcha_image", "captchaImage", "captcha_svg", "captcha_url", "captchaUrl", "image")
	if img == "" {
		if nested, exists := raw["captcha"].(map[string]interface{}); exists {
			if s, isStr := nested["id"].(string); isStr && cid == "" {
				cid = strings.TrimSpace(s)
			}
			for _, nk := range []string{"image", "data", "svg", "url"} {
				if s, isStr := nested[nk].(string); isStr && strings.TrimSpace(s) != "" {
					img = strings.TrimSpace(s)
					break
				}
			}
		}
	}
	if img == "" {
		return cid, "", false
	}
	return cid, img, true
}

// FirefoxDeriveAuthPWJSON exposes the tested PBKDF2+HKDF authPW derivation to Android's
// native BoringSSL HTTP fallback so Go and Kotlin share the exact same key stretching logic.
func FirefoxDeriveAuthPWJSON(reqJSON string) string {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(reqJSON)), &req); err != nil {
		return `{"ok":false,"error":"درخواست نامعتبر است."}`
	}
	authPW, err := deriveFxAAuthPW(req.Email, req.Password)
	if err != nil {
		b, _ := json.Marshal(map[string]interface{}{"ok": false, "error": err.Error()})
		return string(b)
	}
	b, _ := json.Marshal(map[string]interface{}{"ok": true, "auth_pw": authPW})
	return string(b)
}

func marshalFxaResp(r fxaLoginResponse) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func applyFxAChallengeHeaders(req *http.Request, accept string) {
	if strings.TrimSpace(accept) == "" {
		accept = "*/*"
	}
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Encoding", "identity")
}

func applyFxANativeOAuthHeaders(req *http.Request) {
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
	req.Header.Set("Accept", "application/json;q=0.9,*/*;q=0.2")
	req.Header.Set("Accept-Language", "en-US, en")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "no-cors")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Priority", "u=4")
}

func applyFxABrowserHeaders(req *http.Request, accept string) {
	if strings.TrimSpace(accept) == "" {
		accept = "application/json, text/plain, */*"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Origin", "https://accounts.firefox.com")
	req.Header.Set("Referer", "https://accounts.firefox.com/")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	req.Header.Set("DNT", "1")
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
}

func fxaDoJSON(ctx context.Context, cli *http.Client, method, fullURL, hawkSessionHex string, payload interface{}) (int, []byte, error) {
	var body []byte
	var ct string
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = b
		ct = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	applyFxABrowserHeaders(req, "application/json, text/plain, */*")
	req.Close = true
	if strings.TrimSpace(hawkSessionHex) != "" {
		hdr, hErr := buildFxAHawkHeader(hawkSessionHex, method, fullURL, ct, body)
		if hErr != nil {
			return 0, nil, hErr
		}
		req.Header.Set("Authorization", hdr)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, respBody, nil
}

// fxaDoJSONWithChallenge sends an FxA JSON request and transparently runs the
// Fastly /_fs-ch-... anti-bot solver when all fresh-connection edge retries return HTTP 406.
func fxaDoJSONWithChallenge(ctx context.Context, cli *http.Client, method, fullURL, hawkSessionHex string, payload interface{}) (status int, respBody []byte, capID string, capImg string, needsCap bool, err error) {
	return fxaDoJSONWithChallengeOpt(ctx, cli, method, fullURL, hawkSessionHex, payload, true)
}

func fxaDoJSONWithFreshRetries(ctx context.Context, method, fullURL, hawkSessionHex string, payload interface{}, maxTries int) (status int, respBody []byte, err error) {
	if maxTries < 1 {
		maxTries = 1
	}
	for i := 0; i < maxTries; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return 0, nil, ctx.Err()
			case <-time.After(time.Duration(140+i*60) * time.Millisecond):
			}
		}
		fresh := newFxAFreshHTTPClient(20 * time.Second)
		status, respBody, err = fxaDoJSON(ctx, fresh, method, fullURL, hawkSessionHex, payload)
		if err != nil || status != http.StatusNotAcceptable {
			return status, respBody, err
		}
	}
	return status, respBody, err
}

func fxaDoJSONWithChallengeOpt(ctx context.Context, cli *http.Client, method, fullURL, hawkSessionHex string, payload interface{}, allowSolve bool) (status int, respBody []byte, capID string, capImg string, needsCap bool, err error) {
	_ = cli
	for attempt := 0; attempt <= fastlyMaxAutoSolves; attempt++ {
		// api.accounts.firefox.com rotates across Fastly POPs (one POP enforces 406 while another accepts
		// valid requests / _fs_ch_cp_* clearance cookies). Retry across fresh connections first.
		hasClearance := fxaHasClearanceCookie(sharedFxACookieJar())
		retries := 4
		if hasClearance || !allowSolve {
			retries = 6
		}
		status, respBody, err = fxaDoJSONWithFreshRetries(ctx, method, fullURL, hawkSessionHex, payload, retries)
		if err != nil || status != http.StatusNotAcceptable || !allowSolve || hasClearance || attempt == fastlyMaxAutoSolves {
			return status, respBody, "", "", false, err
		}
		solved, cid, cImg, cErr := startFastlyChallengeSolve(ctx)
		if cErr != nil {
			return status, respBody, "", "", false, nil
		}
		if !solved && cImg != "" {
			return status, respBody, cid, cImg, true, nil
		}
		if !solved {
			return status, respBody, "", "", false, nil
		}
	}
	return status, respBody, "", "", false, err
}

func fxaFetchProfileEmail(ctx context.Context, cli *http.Client, accessToken string) string {
	tok := strings.TrimSpace(accessToken)
	if tok == "" {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://profile.accounts.firefox.com/v1/profile", nil)
	if err != nil {
		return ""
	}
	applyFxABrowserHeaders(req, "application/json, text/plain, */*")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := cli.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	var prof struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &prof); err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(prof.Email))
}

func fxaExchangeAuthCodeWithPKCE(ctx context.Context, cli *http.Client, code, verifier, knownEmail, redirectURI string) fxaLoginResponse {
	cleanCode := strings.TrimSpace(code)
	cleanVerifier := strings.TrimSpace(verifier)
	if cleanCode == "" || cleanVerifier == "" {
		return fxaLoginResponse{OK: false, Error: "کد OAuth یا کلید PKCE نامعتبر است."}
	}
	payload := map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     firefoxOAuthClientID,
		"code":          cleanCode,
		"code_verifier": cleanVerifier,
	}
	if rURI := strings.TrimSpace(redirectURI); rURI != "" {
		payload["redirect_uri"] = rURI
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fxaLoginResponse{OK: false, Error: err.Error()}
	}

	freshCli := newFxAFreshHTTPClient(18 * time.Second)
	var lastStatus int
	var lastErr error
	for _, endpoint := range []string{firefoxOAuthAltTokenURL, firefoxOAuthTokenURL} {
		for tryIdx := 0; tryIdx < 3; tryIdx++ {
			if tryIdx > 0 {
				select {
				case <-ctx.Done():
					return fxaLoginResponse{OK: false, Error: ctx.Err().Error()}
				case <-time.After(time.Duration(140*tryIdx) * time.Millisecond):
				}
			}
			req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
			if rErr != nil {
				lastErr = rErr
				break
			}
			applyFxANativeOAuthHeaders(req)
			req.Close = true
			resp, dErr := freshCli.Do(req)
			if dErr != nil {
				lastErr = dErr
				break
			}
			tBody, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
			_ = resp.Body.Close()
			lastStatus = resp.StatusCode
			if resp.StatusCode == http.StatusNotAcceptable {
				continue
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return fxaLoginResponse{
					OK:         false,
					HTTPStatus: resp.StatusCode,
					Error:      fmt.Sprintf("تبدیل کد OAuth به توکن ناموفق بود (HTTP %d).", resp.StatusCode),
				}
			}
			var tokOut struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			if err := json.Unmarshal(tBody, &tokOut); err != nil || strings.TrimSpace(tokOut.AccessToken) == "" {
				return fxaLoginResponse{OK: false, Error: "پاسخ توکن فایرفاکس نامعتبر بود."}
			}
			accTok := strings.TrimSpace(tokOut.AccessToken)
			refTok := strings.TrimSpace(tokOut.RefreshToken)
			finalEmail := strings.ToLower(strings.TrimSpace(knownEmail))
			if finalEmail == "" {
				finalEmail = fxaFetchProfileEmail(ctx, freshCli, accTok)
			}
			return fxaLoginResponse{
				OK:               true,
				Email:            finalEmail,
				AccessToken:      accTok,
				RefreshToken:     refTok,
				ClearanceCookies: fxaClearanceCookiePairs(sharedFxACookieJar()),
			}
		}
	}
	if lastStatus == http.StatusNotAcceptable {
		return fxaLoginResponse{
			OK:                false,
			NeedsBrowserOAuth: true,
			HTTPStatus:        lastStatus,
			ClearanceCookies:  fxaClearanceCookiePairs(sharedFxACookieJar()),
			Error:             "سرور فایرفاکس دریافت توکن را محدود کرد (HTTP 406).",
		}
	}
	errMsg := "دریافت توکن از فایرفاکس ناموفق بود."
	if lastErr != nil {
		errMsg = "دریافت توکن از فایرفاکس ناموفق بود: " + lastErr.Error()
	}
	return fxaLoginResponse{OK: false, HTTPStatus: lastStatus, Error: errMsg}
}

// FirefoxExchangeOAuthCodeJSON exchanges a Mozilla Accounts OAuth PKCE authorization code
// for access_token/refresh_token and fetches the account email from the profile endpoint.
func FirefoxExchangeOAuthCodeJSON(reqJSON string) string {
	var req struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
		Email        string `json:"email"`
		RedirectURI  string `json:"redirect_uri"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(reqJSON)), &req); err != nil {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "درخواست تبدیل کد OAuth نامعتبر است."})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	defer cancel()
	cli := newFxAHTTPClient(18 * time.Second)
	return marshalFxaResp(fxaExchangeAuthCodeWithPKCE(ctx, cli, req.Code, req.CodeVerifier, req.Email, req.RedirectURI))
}

func fxaExchangeSessionForOAuth(ctx context.Context, cli *http.Client, email, sessionToken string) fxaLoginResponse {
	verifier, challenge, state, err := generateFirefoxPKCEPair()
	if err != nil {
		return fxaLoginResponse{OK: false, Error: "خطا در تولید کلید PKCE"}
	}
	authURL := firefoxFxAAccountBaseURL + "/v1/oauth/authorization"
	authPayload := map[string]interface{}{
		"client_id":             firefoxOAuthClientID,
		"scope":                 firefoxOAuthScope,
		"access_type":           "offline",
		"response_type":         "code",
		"state":                 state,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}
	st, body, cid, cImg, needsCap, err := fxaDoJSONWithChallenge(ctx, cli, http.MethodPost, authURL, sessionToken, authPayload)
	if err != nil {
		return fxaLoginResponse{OK: false, Error: "خطا در ارتباط با سرور OAuth فایرفاکس: " + err.Error()}
	}
	if needsCap {
		return fxaLoginResponse{
			OK:           false,
			NeedsCaptcha: true,
			CaptchaID:    cid,
			CaptchaImage: cImg,
			HTTPStatus:   st,
			Error:        "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.",
		}
	}
	if st == http.StatusNotAcceptable {
		return fxaLoginResponse{
			OK:                false,
			NeedsBrowserOAuth: true,
			CaptchaSolved:     fxaHasClearanceCookie(sharedFxACookieJar()),
			ClearanceCookies:  fxaClearanceCookiePairs(sharedFxACookieJar()),
			HTTPStatus:        st,
			Error:             "فایرفاکس درخواست مستقیم API را محدود کرد (HTTP 406).",
		}
	}
	if st < 200 || st >= 300 {
		var fxaErr struct {
			Errno   int    `json:"errno"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &fxaErr)
		if fxaErr.Errno == 138 {
			return fxaLoginResponse{
				OK:                 false,
				NeedsOTP:           true,
				SessionToken:       sessionToken,
				VerificationMethod: "email-otp",
				Error:              "این حساب نیاز به تایید دارد؛ کد ارسال‌شده به ایمیل فایرفاکس را وارد کنید.",
			}
		}
		msg := strings.TrimSpace(fxaErr.Message)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", st)
		}
		return fxaLoginResponse{OK: false, HTTPStatus: st, Error: "صدور مجوز OAuth ناموفق بود: " + msg}
	}
	var authOut struct {
		Code  string `json:"code"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(body, &authOut); err != nil || strings.TrimSpace(authOut.Code) == "" || (authOut.State != "" && authOut.State != state) {
		return fxaLoginResponse{OK: false, Error: "کد OAuth از سرور فایرفاکس دریافت نشد."}
	}
	return fxaExchangeAuthCodeWithPKCE(ctx, cli, authOut.Code, verifier, email, "")
}

// FirefoxLoginWithEmailJSON performs a real Mozilla Accounts (FxA) sign-in using PBKDF2+HKDF authPW,
// transparently solves Fastly /_fs-ch-... anti-bot challenges (pow/pat/clientmetrics) and surfaces
// genuine Fastly image CAPTCHAs natively inside the app (no WebView). Passwords are never stored or echoed.
func FirefoxLoginWithEmailJSON(reqJSON string) string {
	var req fxaLoginRequest
	if err := json.Unmarshal([]byte(strings.TrimSpace(reqJSON)), &req); err != nil {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "درخواست ورود نامعتبر است."})
	}
	email := strings.TrimSpace(req.Email)
	if email == "" || !strings.Contains(email, "@") {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "لطفاً یک ایمیل معتبر فایرفاکس وارد کنید."})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cli := newFxAHTTPClient(22 * time.Second)

	// If the user just answered a Fastly image CAPTCHA, resume and verify it first so
	// earned anti-bot cookies are installed before replaying the FxA API call.
	justSolvedCap := false
	if cid := strings.TrimSpace(req.CaptchaID); strings.HasPrefix(cid, "go-") && strings.TrimSpace(req.CaptchaCode) != "" {
		solved, nextID, nextImg, cErr := resumeFastlyCaptchaChallenge(ctx, cid, req.CaptchaCode)
		if cErr != nil {
			return marshalFxaResp(fxaLoginResponse{
				OK:                false,
				NeedsBrowserOAuth: true,
				CaptchaSolved:     false,
				ClearanceCookies:  fxaClearanceCookiePairs(sharedFxACookieJar()),
				HTTPStatus:        http.StatusNotAcceptable,
				Error:             "بررسی امنیتی ناموفق بود؛ دوباره تلاش کنید.",
			})
		}
		if !solved && nextImg != "" {
			return marshalFxaResp(fxaLoginResponse{
				OK:           false,
				NeedsCaptcha: true,
				CaptchaID:    nextID,
				CaptchaImage: nextImg,
				HTTPStatus:   http.StatusNotAcceptable,
				Error:        "حروف واردشده نادرست بود (به حروف کوچک و بزرگ دقت کنید)؛ تصویر جدید را وارد کنید.",
			})
		}
		justSolvedCap = solved
	}

	// Step 2: Verify OTP / TOTP using existing sessionToken
	otp := strings.TrimSpace(req.OTPCode)
	sessTok := strings.TrimSpace(req.SessionToken)
	if otp != "" && sessTok != "" {
		vMethod := strings.ToLower(strings.TrimSpace(req.VerificationMethod))
		endpoint := "/v1/session/verify_code"
		payload := map[string]interface{}{"code": otp}
		if vMethod == "totp-2fa" || vMethod == "totp" {
			endpoint = "/v1/session/verify/totp"
		}
		st, body, cid, cImg, needsCap, err := fxaDoJSONWithChallengeOpt(ctx, cli, http.MethodPost, firefoxFxAAccountBaseURL+endpoint, sessTok, payload, !justSolvedCap)
		if err != nil {
			return marshalFxaResp(fxaLoginResponse{OK: false, NeedsOTP: true, SessionToken: sessTok, VerificationMethod: vMethod, Error: "خطا در تایید کد: " + err.Error()})
		}
		if needsCap {
			return marshalFxaResp(fxaLoginResponse{
				OK:                 false,
				NeedsCaptcha:       true,
				CaptchaID:          cid,
				CaptchaImage:       cImg,
				SessionToken:       sessTok,
				VerificationMethod: vMethod,
				HTTPStatus:         st,
				Error:              "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.",
			})
		}
		if st == http.StatusNotAcceptable {
			return marshalFxaResp(fxaLoginResponse{
				OK:                false,
				NeedsBrowserOAuth: true,
				CaptchaSolved:     justSolvedCap || fxaHasClearanceCookie(sharedFxACookieJar()),
				ClearanceCookies:  fxaClearanceCookiePairs(sharedFxACookieJar()),
				HTTPStatus:        st,
				Error:             "فایرفاکس درخواست مستقیم API را محدود کرد (HTTP 406).",
			})
		}
		if st < 200 || st >= 300 {
			var fxaErr struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(body, &fxaErr)
			msg := strings.TrimSpace(fxaErr.Message)
			if msg == "" {
				msg = "کد تایید نادرست یا منقضی شده است."
			}
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, NeedsOTP: true, SessionToken: sessTok, VerificationMethod: vMethod, Error: msg})
		}
		return marshalFxaResp(fxaExchangeSessionForOAuth(ctx, cli, strings.ToLower(email), sessTok))
	}

	// Step 1: Login with email + PBKDF2/HKDF stretched authPW (with canonical email-case & verificationMethod fallback)
	attemptLogin := func(loginEmail, origEmail, verifyMethod string) (int, []byte, string, string, bool, error) {
		authPW, err := deriveFxAAuthPW(loginEmail, req.Password)
		if err != nil {
			return 0, nil, "", "", false, err
		}
		loginPayload := map[string]interface{}{
			"email":  loginEmail,
			"authPW": authPW,
		}
		if origEmail != "" {
			loginPayload["originalLoginEmail"] = origEmail
		}
		if verifyMethod != "" {
			loginPayload["verificationMethod"] = verifyMethod
		}
		if ub := strings.TrimSpace(req.UnblockCode); ub != "" {
			loginPayload["unblockCode"] = strings.ToUpper(ub)
		}
		return fxaDoJSONWithChallengeOpt(ctx, cli, http.MethodPost, firefoxFxAAccountBaseURL+"/v1/account/login", "", loginPayload, !justSolvedCap)
	}

	normEmail := strings.ToLower(email)
	st, body, cid, cImg, needsCap, err := attemptLogin(normEmail, "", "email-2fa")
	if err != nil {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "اتصال به سرور Mozilla Accounts برقرار نشد: " + err.Error()})
	}
	if needsCap {
		return marshalFxaResp(fxaLoginResponse{
			OK:           false,
			HTTPStatus:   st,
			NeedsCaptcha: true,
			CaptchaID:    cid,
			CaptchaImage: cImg,
			Error:        "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.",
		})
	}
	if st < 200 || st >= 300 {
		var checkErr struct {
			Errno int    `json:"errno"`
			Email string `json:"email"`
		}
		_ = json.Unmarshal(body, &checkErr)
		if checkErr.Errno == 107 {
			st, body, cid, cImg, needsCap, err = attemptLogin(normEmail, "", "")
			if err != nil {
				return marshalFxaResp(fxaLoginResponse{OK: false, Error: "اتصال به سرور Mozilla Accounts برقرار نشد: " + err.Error()})
			}
			if needsCap {
				return marshalFxaResp(fxaLoginResponse{
					OK:           false,
					HTTPStatus:   st,
					NeedsCaptcha: true,
					CaptchaID:    cid,
					CaptchaImage: cImg,
					Error:        "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.",
				})
			}
		} else if checkErr.Errno == 120 && strings.TrimSpace(checkErr.Email) != "" && checkErr.Email != normEmail {
			normEmail = strings.TrimSpace(checkErr.Email)
			st, body, cid, cImg, needsCap, err = attemptLogin(normEmail, email, "email-2fa")
			if err != nil {
				return marshalFxaResp(fxaLoginResponse{OK: false, Error: "اتصال به سرور Mozilla Accounts برقرار نشد: " + err.Error()})
			}
			if needsCap {
				return marshalFxaResp(fxaLoginResponse{
					OK:           false,
					HTTPStatus:   st,
					NeedsCaptcha: true,
					CaptchaID:    cid,
					CaptchaImage: cImg,
					Error:        "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.",
				})
			}
		}
	}
	if st == http.StatusNotAcceptable {
		return marshalFxaResp(fxaLoginResponse{
			OK:                false,
			NeedsBrowserOAuth: true,
			CaptchaSolved:     justSolvedCap || fxaHasClearanceCookie(sharedFxACookieJar()),
			ClearanceCookies:  fxaClearanceCookiePairs(sharedFxACookieJar()),
			HTTPStatus:        st,
			Error:             "سرور فایرفاکس ورود مستقیم API را محدود کرد (HTTP 406).",
		})
	}
	if st < 200 || st >= 300 {
		if cid, cImg, hasCaptcha := extractFxACaptchaChallenge(body); hasCaptcha {
			return marshalFxaResp(fxaLoginResponse{
				OK:           false,
				HTTPStatus:   st,
				NeedsCaptcha: true,
				CaptchaID:    cid,
				CaptchaImage: cImg,
				Error:        "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.",
			})
		}
		var fxaErr struct {
			Errno   int    `json:"errno"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &fxaErr)
		switch fxaErr.Errno {
		case 102:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "حسابی با این ایمیل در فایرفاکس یافت نشد. ابتدا ثبت‌نام کنید."})
		case 103:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "رمز عبور نادرست است."})
		case 114:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "تعداد تلاش‌ها زیاد بوده است؛ چند دقیقه دیگر امتحان کنید."})
		case 125:
			// Mozilla anti-bot/unblock challenge: request unblock code to the user's email
			_, _, _, _, _, _ = fxaDoJSONWithChallenge(ctx, cli, http.MethodPost, firefoxFxAAccountBaseURL+"/v1/account/login/send_unblock_code", "", map[string]interface{}{"email": normEmail})
			return marshalFxaResp(fxaLoginResponse{
				OK:           false,
				HTTPStatus:   st,
				NeedsUnblock: true,
				Error:        "فایرفاکس درخواست تایید امنیتی (Unblock Code) داد و کد را به ایمیل شما ارسال کرد. کد ۸ حرفی ایمیل را وارد کنید و دوباره بزنید.",
			})
		case 127:
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, NeedsUnblock: true, Error: "کد امنیتی (Unblock Code) نامعتبر است؛ کد جدید را از ایمیل وارد کنید."})
		default:
			msg := strings.TrimSpace(fxaErr.Message)
			if msg == "" {
				msg = fmt.Sprintf("HTTP %d", st)
			}
			return marshalFxaResp(fxaLoginResponse{OK: false, HTTPStatus: st, Error: "ورود ناموفق بود: " + msg})
		}
	}

	var loginOut struct {
		SessionToken       string `json:"sessionToken"`
		Verified           bool   `json:"verified"`
		VerificationMethod string `json:"verificationMethod"`
	}
	if err := json.Unmarshal(body, &loginOut); err != nil || strings.TrimSpace(loginOut.SessionToken) == "" {
		return marshalFxaResp(fxaLoginResponse{OK: false, Error: "پاسخ ورود از فایرفاکس ناقص بود."})
	}
	if !loginOut.Verified {
		vMethod := strings.TrimSpace(loginOut.VerificationMethod)
		if vMethod == "" {
			vMethod = "email-2fa"
		}
		promptMsg := "کد تایید ارسال‌شده به ایمیل فایرفاکس شما را وارد کنید."
		if vMethod == "totp-2fa" {
			promptMsg = "کد ۶ رقمی اپلیکیشن احراز هویت (2FA) را وارد کنید."
		}
		return marshalFxaResp(fxaLoginResponse{
			OK:                 false,
			NeedsOTP:           true,
			SessionToken:       strings.TrimSpace(loginOut.SessionToken),
			VerificationMethod: vMethod,
			Error:              promptMsg,
		})
	}
	return marshalFxaResp(fxaExchangeSessionForOAuth(ctx, cli, strings.ToLower(normEmail), strings.TrimSpace(loginOut.SessionToken)))
}
