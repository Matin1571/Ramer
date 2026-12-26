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
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/net/http2"
)

const (
	firefoxOAuthClientID            = "5882386c6d801776"
	firefoxOAuthAuthURL             = "https://accounts.firefox.com/authorization"
	firefoxOAuthTokenURL            = "https://api.accounts.firefox.com/v1/oauth/token"
	firefoxOAuthAltTokenURL         = "https://oauth.accounts.firefox.com/v1/token"
	firefoxOAuthScope               = "profile https://identity.mozilla.com/apps/vpn"
	firefoxOAuthRedirectURI         = "urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel"
	firefoxGuardianBaseURL          = "https://vpn.mozilla.org"
	firefoxDefaultProxyPort         = "2499"
	firefoxDefaultEdgeSuffix        = ".m1.fastly-masque.net"
	firefoxDefaultAutoProxy         = "p.m1.fastly-masque.net"
	firefoxRemoteSettingsURL        = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"
	firefoxServerListCacheTTL       = 6 * time.Hour
	firefoxDefaultUserAgent         = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0"
	firefoxTokenRefreshMargin       = 45 * time.Second
	firefoxEdgeScanWorkers          = 16
	firefoxEdgeScanSample           = 32
	firefoxEdgeScanWant             = 8
	firefoxEdgeScanTimeout          = 3 * time.Second
	firefoxEdgeDataTimeout          = 4 * time.Second
	firefoxSpareStagger             = 1500 * time.Millisecond
	firefoxSparesPerRace            = 3
	firefoxOwnAvoidTTL              = 5 * time.Minute
	firefoxStallAvoidTTL            = 10 * time.Minute
	firefoxStreamWindow             = 1 << 20
	firefoxTunnelWriteBufSize       = 64 << 10
	firefoxH1SpareMaxAge            = 20 * time.Second
	firefoxKeepAliveInterval        = 5 * time.Second
	firefoxKeepAlivePingTimeout     = 4 * time.Second
	firefoxKeepAliveRetry           = 1 * time.Second
	firefoxKeepAliveMisses          = 2
	firefoxGuardianRetryInitial     = 500 * time.Millisecond
	firefoxGuardianRetryBudget      = 30 * time.Second
	firefoxAetherHeadStart          = 5 * time.Second
	firefoxAetherReadyBudget        = 75 * time.Second
	firefoxFastlyPoolFirst          = "23.235.42.42"
	firefoxFastlyPoolLast           = "23.235.42.254"
	firefoxHelloSplitAuto           = "auto"
	firefoxHelloSplitOff            = "off"
	firefoxHelloSplitSNI            = "sni"
	firefoxHelloSplitFirstByte      = "first-byte"
	firefoxHelloSplitRecord         = "record"
)

// firefoxDefaultDoHServers are queried concurrently for Mozilla proxy hostnames
// so local DNS poisoning cannot hijack lookups.
var firefoxDefaultDoHServers = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.9/dns-query",
}

// firefoxIranBlockPageV6 holds the IPv6 prefix used by domestic filtering block pages.
var firefoxIranBlockPageV6 = netip.MustParsePrefix("2001:4188:2:600:10:10:34:0/112")

// firefoxLocationEndpoints maps active ISO 3166-1 alpha-2 country codes to official
// Mozilla Remote Settings Fastly MASQUE proxy hostnames.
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
// Fastly edge IPv4 addresses on port 2499.
var firefoxKnownEdgeIPs = map[string][]string{
	"p.m1.fastly-masque.net":       {"23.235.42.11", "23.235.42.141", "23.235.42.200", "23.235.42.50"},
	"us.m1.fastly-masque.net":      {"23.235.42.1", "23.235.42.4"},
	"ca.m1.fastly-masque.net":      {"23.235.42.2", "23.235.42.5", "23.235.42.13"},
	"muc139.m1.fastly-masque.net":  {"23.235.42.8"},
	"lfpb115.m1.fastly-masque.net": {"23.235.42.9"},
	"eglc860.m1.fastly-masque.net": {"23.235.42.10"},
}

var (
	firefoxPoolSpareIPs  = []string{"23.235.42.141", "23.235.42.200", "23.235.42.50", "23.235.42.11"}
	firefoxLastResortIPs = []string{"23.235.42.1", "23.235.42.7"}
)

var (
	firefoxLiveEndpointsMu        sync.RWMutex
	firefoxLiveEndpoints          map[string]string
	firefoxLiveEndpointsFetchedAt time.Time

	firefoxScannedEdgesMu sync.RWMutex
	firefoxScannedEdges   []string

	firefoxWorkingSpares sync.Map // lower(host) -> string(ip)
	firefoxOwnFailed     sync.Map // lower(host) -> time.Time
	firefoxStalledEdges  sync.Map // lower(host)+"|"+ip -> time.Time

	firefoxTLSSessionCache = tls.NewLRUClientSessionCache(32)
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
	switch h {
	case "api8.m1.fastly-masque.net", "proxy.m1.fastly-masque.net", "de.m1.fastly-masque.net", "gb.m1.fastly-masque.net", "nl.m1.fastly-masque.net":
		return true
	}
	return false
}

func isFirefoxBlockPageIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || firefoxIranBlockPageV6.Contains(addr)
}

func normalizeFirefoxIPVersion(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dual", "ipv6_first", "ipv4", "ipv6":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "auto"
	}
}

func normalizeFirefoxHelloSplit(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case firefoxHelloSplitOff, firefoxHelloSplitSNI, firefoxHelloSplitFirstByte, firefoxHelloSplitRecord:
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return firefoxHelloSplitAuto
	}
}

func normalizeFirefoxViaAether(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "always", "off":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "auto"
	}
}

func parseFirefoxEdgePrefix(spec string) (netip.Prefix, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(spec, "/") {
		p, err := netip.ParsePrefix(spec)
		if err != nil {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(spec)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

func pickFirefoxAddrInPrefix(p netip.Prefix) netip.Addr {
	base := p.Addr()
	hostBits := base.BitLen() - p.Bits()
	if hostBits <= 0 {
		return base
	}
	var rngBytes [8]byte
	_, _ = rand.Read(rngBytes[:])
	rVal := binary.BigEndian.Uint64(rngBytes[:])
	if base.Is4() {
		size := uint64(1) << hostBits
		offset := rVal % size
		if size > 2 {
			offset = 1 + (rVal % (size - 2))
		}
		b := base.As4()
		binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])+uint32(offset))
		return netip.AddrFrom4(b)
	}
	if hostBits > 64 {
		hostBits = 64
	}
	b := base.As16()
	var mask uint64
	if hostBits == 64 {
		mask = ^uint64(0)
	} else {
		mask = (uint64(1) << hostBits) - 1
	}
	low := binary.BigEndian.Uint64(b[8:]) | (rVal & mask)
	binary.BigEndian.PutUint64(b[8:], low)
	return netip.AddrFrom16(b)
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

func firefoxIsOwnFailedRecently(host string) bool {
	v, ok := firefoxOwnFailed.Load(strings.ToLower(strings.TrimSpace(host)))
	if !ok {
		return false
	}
	t, ok := v.(time.Time)
	return ok && time.Since(t) < firefoxOwnAvoidTTL
}

func firefoxIsEdgeStalled(host, ip string) bool {
	v, ok := firefoxStalledEdges.Load(strings.ToLower(strings.TrimSpace(host)) + "|" + strings.TrimSpace(ip))
	if !ok {
		return false
	}
	t, ok := v.(time.Time)
	return ok && time.Since(t) < firefoxStallAvoidTTL
}

func firefoxRememberWorkingEdge(host, dialAddr string) {
	key := strings.ToLower(strings.TrimSpace(host))
	if key == "" {
		return
	}
	ip, _, err := net.SplitHostPort(strings.TrimSpace(dialAddr))
	if err != nil {
		return
	}
	if _, parseErr := netip.ParseAddr(ip); parseErr != nil {
		firefoxOwnFailed.Delete(key)
		firefoxWorkingSpares.Delete(key)
		return
	}
	firefoxWorkingSpares.Store(key, ip)
}

func firefoxGetWorkingEdge(host string) string {
	v, ok := firefoxWorkingSpares.Load(strings.ToLower(strings.TrimSpace(host)))
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func firefoxGetScannedEdges() []string {
	firefoxScannedEdgesMu.RLock()
	defer firefoxScannedEdgesMu.RUnlock()
	if len(firefoxScannedEdges) == 0 {
		return nil
	}
	out := make([]string, len(firefoxScannedEdges))
	copy(out, firefoxScannedEdges)
	return out
}

func firefoxSetScannedEdges(ips []string) {
	firefoxScannedEdgesMu.Lock()
	firefoxScannedEdges = append([]string(nil), ips...)
	firefoxScannedEdgesMu.Unlock()
}

// firefoxHelloSplitConn fragments the initial TLS ClientHello across TCP
// segments or TLS records so SNI-based filters cannot inspect it in one packet.
type firefoxHelloSplitConn struct {
	net.Conn
	mode string
}

func wrapFirefoxHelloSplit(conn net.Conn, mode string) net.Conn {
	switch normalizeFirefoxHelloSplit(mode) {
	case firefoxHelloSplitFirstByte, firefoxHelloSplitSNI, firefoxHelloSplitRecord:
		return &firefoxHelloSplitConn{Conn: conn, mode: normalizeFirefoxHelloSplit(mode)}
	default:
		return conn
	}
}

func (c *firefoxHelloSplitConn) Write(p []byte) (int, error) {
	if !isFirefoxTLSClientHello(p) {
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
	segs, err := splitFirefoxHelloSegments(p, c.mode)
	if err != nil {
		return c.Conn.Write(p)
	}
	total := 0
	for _, seg := range segs {
		n, err := c.Conn.Write(seg)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func isFirefoxTLSClientHello(p []byte) bool {
	return len(p) > 5 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x01
}

func splitFirefoxHelloRecords(p []byte) ([]byte, error) {
	const hdrLen = 5
	if len(p) < hdrLen+1 || int(binary.BigEndian.Uint16(p[3:5])) != len(p)-hdrLen {
		return nil, errors.New("not a single ClientHello record")
	}
	start, err := findFirefoxHelloSNIOffset(p)
	if err != nil {
		return nil, err
	}
	cut := start + 1
	out := make([]byte, 0, len(p)+hdrLen)
	out = append(out, p[:3]...)
	out = binary.BigEndian.AppendUint16(out, uint16(cut-hdrLen))
	out = append(out, p[hdrLen:cut]...)
	out = append(out, p[:3]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(p)-cut))
	return append(out, p[cut:]...), nil
}

func splitFirefoxHelloSegments(p []byte, mode string) ([][]byte, error) {
	switch mode {
	case firefoxHelloSplitFirstByte:
		if len(p) < 2 {
			return nil, errors.New("ClientHello too short")
		}
		return [][]byte{p[:1], p[1:]}, nil
	case firefoxHelloSplitSNI:
		start, err := findFirefoxHelloSNIOffset(p)
		if err != nil {
			return nil, err
		}
		return [][]byte{p[:start], p[start : start+1], p[start+1:]}, nil
	default:
		return nil, errors.New("unknown split mode")
	}
}

func findFirefoxHelloSNIOffset(p []byte) (int, error) {
	errBad := errors.New("not a ClientHello with SNI")
	at := 5 + 4 + 2 + 32
	skip := func(lb int) bool {
		if at+lb > len(p) {
			return false
		}
		n := 0
		for i := 0; i < lb; i++ {
			n = (n << 8) | int(p[at+i])
		}
		at += lb + n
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

// buildFirefoxDNSQuery builds a minimal RFC 1035 wire-format DNS query (qtype 1=A, 28=AAAA).
func buildFirefoxDNSQuery(host string, qtype uint16) ([]byte, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return nil, errors.New("empty dns host")
	}
	var buf bytes.Buffer
	// Header: ID, RD=1, QDCOUNT=1
	var hdr [12]byte
	_, _ = rand.Read(hdr[:2])
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr[:])
	for _, lbl := range strings.Split(h, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, errors.New("invalid dns label")
		}
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf.Write(tail[:])
	return buf.Bytes(), nil
}

func skipFirefoxDNSName(msg []byte, off int) (int, bool) {
	for i := 0; i < 64 && off < len(msg); i++ {
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		off += 1 + l
	}
	return 0, false
}

func parseFirefoxDNSResponse(msg []byte) []netip.Addr {
	if len(msg) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qdCount; i++ {
		var ok bool
		off, ok = skipFirefoxDNSName(msg, off)
		if !ok || off+4 > len(msg) {
			return nil
		}
		off += 4
	}
	var out []netip.Addr
	for i := 0; i < anCount; i++ {
		var ok bool
		off, ok = skipFirefoxDNSName(msg, off)
		if !ok || off+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rlen > len(msg) {
			break
		}
		if rtype == 1 && rlen == 4 {
			var b [4]byte
			copy(b[:], msg[off:off+4])
			a := netip.AddrFrom4(b)
			if !isFirefoxBlockPageIP(a) {
				out = append(out, a)
			}
		} else if rtype == 28 && rlen == 16 {
			var b [16]byte
			copy(b[:], msg[off:off+16])
			a := netip.AddrFrom16(b)
			if !isFirefoxBlockPageIP(a) {
				out = append(out, a)
			}
		}
		off += rlen
	}
	return out
}

func resolveFirefoxHostDoH(ctx context.Context, host string, qtype uint16, dial func(context.Context, string, string) (net.Conn, error)) []netip.Addr {
	query, err := buildFirefoxDNSQuery(host, qtype)
	if err != nil {
		return nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	resCh := make(chan []netip.Addr, len(firefoxDefaultDoHServers))
	tr := &http.Transport{
		DialContext:     dial,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 3200 * time.Millisecond}
	for _, endpoint := range firefoxDefaultDoHServers {
		ep := endpoint
		go func() {
			req, rErr := http.NewRequestWithContext(qCtx, http.MethodPost, ep, bytes.NewReader(query))
			if rErr != nil {
				resCh <- nil
				return
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			req.Header.Set("User-Agent", firefoxDefaultUserAgent)
			resp, dErr := cli.Do(req)
			if dErr != nil {
				resCh <- nil
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				resCh <- nil
				return
			}
			addrs := parseFirefoxDNSResponse(body)
			resCh <- addrs
		}()
	}
	for i := 0; i < len(firefoxDefaultDoHServers); i++ {
		select {
		case <-qCtx.Done():
			return nil
		case addrs := <-resCh:
			if len(addrs) > 0 {
				cancel()
				return addrs
			}
		}
	}
	return nil
}

func resolveFirefoxHostAddrs(ctx context.Context, host, ipVersion string, dial func(context.Context, string, string) (net.Conn, error)) []netip.Addr {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if a, err := netip.ParseAddr(clean); err == nil {
		return []netip.Addr{a}
	}
	ipVer := normalizeFirefoxIPVersion(ipVersion)
	var v4, v6 []netip.Addr
	wantV4 := ipVer != "ipv6"
	wantV6 := ipVer != "ipv4"
	var wg sync.WaitGroup
	if wantV4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v4 = resolveFirefoxHostDoH(ctx, clean, 1, dial)
		}()
	}
	if wantV6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v6 = resolveFirefoxHostDoH(ctx, clean, 28, dial)
		}()
	}
	wg.Wait()
	if len(v4) == 0 && len(v6) == 0 {
		if sysIPs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", clean); err == nil {
			for _, a := range sysIPs {
				if isFirefoxBlockPageIP(a) {
					continue
				}
				if a.Is4() && wantV4 {
					v4 = append(v4, a)
				} else if a.Is6() && wantV6 {
					v6 = append(v6, a)
				}
			}
		}
	}
	switch ipVer {
	case "ipv6":
		return v6
	case "ipv4":
		return v4
	case "ipv6_first":
		return append(append([]netip.Addr(nil), v6...), v4...)
	case "dual":
		var out []netip.Addr
		maxLen := len(v4)
		if len(v6) > maxLen {
			maxLen = len(v6)
		}
		for i := 0; i < maxLen; i++ {
			if i < len(v4) {
				out = append(out, v4[i])
			}
			if i < len(v6) {
				out = append(out, v6[i])
			}
		}
		return out
	default: // auto: IPv4 first, IPv6 fallback
		return append(append([]netip.Addr(nil), v4...), v6...)
	}
}

func dialFirefoxTCPWithPolicy(ctx context.Context, addr, ipVersion string, baseDial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return baseDial(ctx, "tcp", addr)
	}
	if _, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
		return baseDial(ctx, "tcp", addr)
	}
	addrs := resolveFirefoxHostAddrs(ctx, host, ipVersion, baseDial)
	if len(addrs) == 0 {
		return baseDial(ctx, "tcp", addr)
	}
	var lastErr error
	for _, a := range addrs {
		if ctx.Err() != nil {
			break
		}
		netName := "tcp4"
		if a.Is6() {
			netName = "tcp6"
		}
		tryCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		c, dErr := baseDial(tryCtx, netName, net.JoinHostPort(a.String(), port))
		cancel()
		if dErr == nil {
			return c, nil
		}
		lastErr = dErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return baseDial(ctx, "tcp", addr)
}

// dialFirefoxViaSocks5 establishes a TCP tunnel through a local SOCKS5 proxy
// (such as our isolated Aether child engine) without extra dependencies.
func dialFirefoxViaSocks5(ctx context.Context, proxyAddr, targetAddr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 25 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	}
	// Greeting: VER=5, NMETHODS=1, NO AUTH=0
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %v", greet)
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid socks5 target port: %s", portStr)
	}
	var req []byte
	req = append(req, 0x05, 0x01, 0x00)
	if a, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
		if a.Is4() {
			req = append(req, 0x01)
			b := a.As4()
			req = append(req, b[:]...)
		} else {
			req = append(req, 0x04)
			b := a.As16()
			req = append(req, b[:]...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, errors.New("socks5 domain too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(portNum>>8), byte(portNum))
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rep [4]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: code %d", rep[1])
	}
	switch rep[3] {
	case 0x01:
		var skip [6]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case 0x04:
		var skip [18]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skip := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(conn, skip); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// buildFirefoxFastlyPoolCandidates samples random IPs from 23.235.42.42..254.
func buildFirefoxFastlyPoolCandidates(sample int) []string {
	first := netip.MustParseAddr(firefoxFastlyPoolFirst)
	last := netip.MustParseAddr(firefoxFastlyPoolLast)
	var all []string
	for a := first; a.IsValid() && a.Compare(last) <= 0; a = a.Next() {
		all = append(all, a.String())
	}
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	if sample > 0 && len(all) > sample {
		return all[:sample]
	}
	return all
}

// scanFirefoxFastlyEdges probes random Fastly pool IPs concurrently using TLS +
// an unauthenticated HTTP/2 GET request to confirm real bidirectional data flow.
func scanFirefoxFastlyEdges(ctx context.Context, sniHost, port, helloSplit string, baseDial func(context.Context, string, string) (net.Conn, error)) []string {
	if port == "" {
		port = firefoxDefaultProxyPort
	}
	candidates := buildFirefoxFastlyPoolCandidates(firefoxEdgeScanSample)
	if len(candidates) == 0 {
		return nil
	}
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type edgeHit struct {
		ip string
		ms int64
	}
	var (
		mu   sync.Mutex
		hits []edgeHit
		wg   sync.WaitGroup
	)
	jobs := make(chan string)
	for i := 0; i < firefoxEdgeScanWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				started := time.Now()
				tryCtx, tCancel := context.WithTimeout(scanCtx, firefoxEdgeScanTimeout)
				raw, err := baseDial(tryCtx, "tcp4", net.JoinHostPort(ip, port))
				if err != nil {
					tCancel()
					continue
				}
				tlsConn := tls.Client(wrapFirefoxHelloSplit(raw, helloSplit), &tls.Config{
					ServerName:         sniHost,
					MinVersion:         tls.VersionTLS12,
					NextProtos:         []string{"h2"},
					ClientSessionCache: firefoxTLSSessionCache,
				})
				err = tlsConn.HandshakeContext(tryCtx)
				tCancel()
				if err != nil {
					_ = raw.Close()
					continue
				}
				dataCtx, dCancel := context.WithTimeout(scanCtx, firefoxEdgeDataTimeout)
				cc, ccErr := (&http2.Transport{}).NewClientConn(tlsConn)
				if ccErr == nil {
					req, rErr := http.NewRequestWithContext(dataCtx, http.MethodGet, "https://"+sniHost+"/", nil)
					if rErr == nil {
						req.Header.Set("User-Agent", firefoxDefaultUserAgent)
						resp, rtErr := cc.RoundTrip(req)
						if rtErr == nil {
							_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
							_ = resp.Body.Close()
						} else {
							ccErr = rtErr
						}
					} else {
						ccErr = rErr
					}
					_ = cc.Close()
				}
				dCancel()
				_ = tlsConn.Close()
				if ccErr != nil {
					continue
				}
				ms := time.Since(started).Milliseconds()
				if ms < 1 {
					ms = 1
				}
				mu.Lock()
				if len(hits) < firefoxEdgeScanWant {
					hits = append(hits, edgeHit{ip: ip, ms: ms})
					if len(hits) >= firefoxEdgeScanWant {
						cancel()
					}
				}
				mu.Unlock()
			}
		}()
	}
	for _, ip := range candidates {
		select {
		case jobs <- ip:
		case <-scanCtx.Done():
		}
		if scanCtx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return hits[i].ms < hits[j].ms })
	out := make([]string, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.ip)
	}
	if len(out) > 0 {
		firefoxSetScannedEdges(out)
	}
	return out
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
	return buildFirefoxCandidateEndpointsWithEdge(region, resolvedAddr, customHost, "")
}

func buildFirefoxCandidateEndpointsWithEdge(region, resolvedAddr, customHost, customEdgeSpec string) []firefoxCandidateEndpoint {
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
		_, cPort, err := net.SplitHostPort(cAddr)
		if err != nil || cPort == "" {
			cPort = firefoxDefaultProxyPort
		}
		if p, ok := parseFirefoxEdgePrefix(customEdgeSpec); ok {
			add(cHost, net.JoinHostPort(pickFirefoxAddrInPrefix(p).String(), cPort), normRegion)
		}
		add(cHost, cAddr, normRegion)
	}

	// 2) Selected region's live/static hostname (custom edge IP/CIDR first when set).
	if strings.TrimSpace(resolvedAddr) != "" {
		rHost, rAddr := splitFirefoxHostPortDefault(resolvedAddr)
		_, rPort, err := net.SplitHostPort(rAddr)
		if err != nil || rPort == "" {
			rPort = firefoxDefaultProxyPort
		}
		if p, ok := parseFirefoxEdgePrefix(customEdgeSpec); ok && normRegion == "auto" {
			add(rHost, net.JoinHostPort(pickFirefoxAddrInPrefix(p).String(), rPort), normRegion)
		}
		working := firefoxGetWorkingEdge(rHost)
		ownFailed := firefoxIsOwnFailedRecently(rHost)
		if working != "" && !firefoxIsEdgeStalled(rHost, working) {
			add(rHost, net.JoinHostPort(working, rPort), normRegion)
		}
		if !ownFailed {
			add(rHost, rAddr, normRegion)
		}
		if ips, ok := firefoxKnownEdgeIPs[strings.ToLower(rHost)]; ok {
			for _, ip := range ips {
				if !firefoxIsEdgeStalled(rHost, ip) {
					add(rHost, net.JoinHostPort(ip, rPort), normRegion)
				}
			}
		}
		if ownFailed {
			add(rHost, rAddr, normRegion)
		}
	}

	// 3) Auto/recommended Fastly anycast hostname + previously scanned fast edges.
	autoAddr := net.JoinHostPort(firefoxDefaultAutoProxy, firefoxDefaultProxyPort)
	if p, ok := parseFirefoxEdgePrefix(customEdgeSpec); ok {
		add(firefoxDefaultAutoProxy, net.JoinHostPort(pickFirefoxAddrInPrefix(p).String(), firefoxDefaultProxyPort), "auto")
	}
	if working := firefoxGetWorkingEdge(firefoxDefaultAutoProxy); working != "" && !firefoxIsEdgeStalled(firefoxDefaultAutoProxy, working) {
		add(firefoxDefaultAutoProxy, net.JoinHostPort(working, firefoxDefaultProxyPort), "auto")
	}
	for _, ip := range firefoxGetScannedEdges() {
		if !firefoxIsEdgeStalled(firefoxDefaultAutoProxy, ip) {
			add(firefoxDefaultAutoProxy, net.JoinHostPort(ip, firefoxDefaultProxyPort), "auto")
		}
	}
	if !firefoxIsOwnFailedRecently(firefoxDefaultAutoProxy) {
		add(firefoxDefaultAutoProxy, autoAddr, "auto")
	}

	// 4) Verified Fastly pool direct IPs with p.m1.fastly-masque.net SNI.
	for _, ip := range firefoxPoolSpareIPs {
		if !firefoxIsEdgeStalled(firefoxDefaultAutoProxy, ip) {
			add(firefoxDefaultAutoProxy, net.JoinHostPort(ip, firefoxDefaultProxyPort), "auto")
		}
	}
	if firefoxIsOwnFailedRecently(firefoxDefaultAutoProxy) {
		add(firefoxDefaultAutoProxy, autoAddr, "auto")
	}

	// 5) Last-resort Fastly edge IPs outside the nearest pool.
	for _, ip := range firefoxLastResortIPs {
		add(firefoxDefaultAutoProxy, net.JoinHostPort(ip, firefoxDefaultProxyPort), "auto")
	}
	return out
}

func fetchLiveFirefoxServerList(ctx context.Context) map[string]string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, firefoxRemoteSettingsURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)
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
			Code   string `json:"code"`
			Name   string `json:"name"`
			Cities []struct {
				Servers []struct {
					Hostname    string `json:"hostname"`
					Port        int    `json:"port"`
					Quarantined bool   `json:"quarantined"`
					Protocols   []struct {
						Name   string `json:"name"`
						Host   string `json:"host"`
						Port   int    `json:"port"`
						Scheme string `json:"scheme"`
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
				srvPort := srv.Port
				if srvPort <= 0 {
					srvPort = 443
				}
				host := strings.TrimSpace(srv.Hostname)
				port := srvPort
				if len(srv.Protocols) > 0 {
					for _, proto := range srv.Protocols {
						if !strings.EqualFold(proto.Name, "connect") {
							continue
						}
						if proto.Scheme != "" && !strings.EqualFold(proto.Scheme, "https") {
							continue
						}
						if strings.TrimSpace(proto.Host) != "" {
							host = strings.TrimSpace(proto.Host)
						}
						if proto.Port > 0 {
							port = proto.Port
						}
						break
					}
				}
				if host == "" || isDeadOrInvalidFirefoxHost(host) {
					continue
				}
				if !strings.HasSuffix(strings.ToLower(host), ".fastly-masque.net") && !strings.Contains(host, ".") {
					continue
				}
				addr := host
				if port > 0 && port != 2499 {
					addr = net.JoinHostPort(host, strconv.Itoa(port))
				}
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
		tok := strings.TrimSpace(part)
		tok = strings.TrimPrefix(tok, "Bearer ")
		tok = strings.TrimPrefix(tok, "bearer ")
		tok = strings.TrimSpace(tok)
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
	parts := strings.Split(strings.TrimSpace(tok), ".")
	return len(parts) == 3 && len(parts[0]) >= 8 && len(parts[1]) >= 8 && len(parts[2]) >= 8
}

func parseJWTExpiry(tok string) time.Time {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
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

// firefoxTunnelWriteBuffer is a bounded 64 KiB ring buffer replacing blocking io.Pipe
// for HTTP/2 CONNECT upload streams.
type firefoxTunnelWriteBuffer struct {
	mu       sync.Mutex
	notEmpty *sync.Cond
	notFull  *sync.Cond
	buf      []byte
	n        int
	off      int
	closed   bool
	readErr  error
}

func newFirefoxTunnelWriteBuffer(size int) *firefoxTunnelWriteBuffer {
	if size < 1 {
		size = firefoxTunnelWriteBufSize
	}
	b := &firefoxTunnelWriteBuffer{buf: make([]byte, size)}
	b.notEmpty = sync.NewCond(&b.mu)
	b.notFull = sync.NewCond(&b.mu)
	return b
}

func (b *firefoxTunnelWriteBuffer) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.n == 0 && b.readErr == nil && !b.closed {
		b.notEmpty.Wait()
	}
	if b.n == 0 {
		if b.readErr != nil {
			return 0, b.readErr
		}
		return 0, io.EOF
	}
	head := len(b.buf) - b.off
	if head > b.n {
		head = b.n
	}
	if head > len(p) {
		head = len(p)
	}
	copy(p, b.buf[b.off:b.off+head])
	b.off = (b.off + head) % len(b.buf)
	b.n -= head
	b.notFull.Signal()
	return head, nil
}

func (b *firefoxTunnelWriteBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	written := 0
	for written < len(p) {
		for b.n == len(b.buf) && !b.closed && b.readErr == nil {
			b.notFull.Wait()
		}
		if b.closed || b.readErr != nil {
			return written, io.ErrClosedPipe
		}
		pos := (b.off + b.n) % len(b.buf)
		space := len(b.buf) - pos
		free := len(b.buf) - b.n
		if space > free {
			space = free
		}
		rem := len(p) - written
		if space > rem {
			space = rem
		}
		copy(b.buf[pos:pos+space], p[written:written+space])
		b.n += space
		written += space
		b.notEmpty.Signal()
	}
	return written, nil
}

func (b *firefoxTunnelWriteBuffer) failRead(err error) {
	b.mu.Lock()
	if b.readErr == nil {
		b.readErr = err
	}
	b.closed = true
	b.notEmpty.Broadcast()
	b.notFull.Broadcast()
	b.mu.Unlock()
}

func (b *firefoxTunnelWriteBuffer) Close() error {
	b.mu.Lock()
	b.closed = true
	b.notEmpty.Broadcast()
	b.notFull.Broadcast()
	b.mu.Unlock()
	return nil
}

type firefoxSession struct {
	mu             sync.RWMutex
	proxyAddr      string
	proxyHost      string
	dialAddr       string
	transportMode  string // "auto" | "h2" | "h1"
	ipVersion      string // "auto" | "dual" | "ipv6_first" | "ipv4" | "ipv6"
	helloSplit     string // "auto" | "off" | "first-byte" | "sni" | "record"
	viaAether      bool
	preferredProto atomic.Int32 // 0 = h2, 1 = h1
	region         string
	jwt            string
	jwtExpiry      time.Time
	accessTokens   []string
	refreshToken   string
	tokenIdx       int
	dialUpstream   func(ctx context.Context, network, addr string) (net.Conn, error)
	h2Mu           sync.Mutex
	h2CC           *http2.ClientConn
	h2TLSConn      net.Conn
	h2Transport    *http2.Transport
	h2CancelKA     context.CancelFunc
	h1Mu           sync.Mutex
	h1Spare        net.Conn
	h1SpareAt      time.Time
	h1Filling      bool
	stopCh         chan struct{}
	closed         atomic.Bool
}

func (s *firefoxSession) currentJWT() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.jwt
}

func (s *firefoxSession) setJWT(tok string, exp time.Time) {
	s.mu.Lock()
	s.jwt = strings.TrimSpace(tok)
	s.jwtExpiry = exp
	s.mu.Unlock()
}

func (s *firefoxSession) endpointSnapshot() (dialAddr, sniHost, proxyAddr string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d := strings.TrimSpace(s.dialAddr)
	if d == "" {
		d = s.proxyAddr
	}
	return d, s.proxyHost, s.proxyAddr
}

func (s *firefoxSession) setDialUpstream(fn func(ctx context.Context, network, addr string) (net.Conn, error), viaAether bool) {
	s.mu.Lock()
	s.dialUpstream = fn
	s.viaAether = viaAether
	s.mu.Unlock()
	s.closeH2Conn()
	s.closeH1Spare()
}

func (s *firefoxSession) closeH2Conn() {
	s.h2Mu.Lock()
	cc := s.h2CC
	tlsConn := s.h2TLSConn
	cancelKA := s.h2CancelKA
	s.h2CC = nil
	s.h2TLSConn = nil
	s.h2Transport = nil
	s.h2CancelKA = nil
	s.h2Mu.Unlock()
	if cancelKA != nil {
		cancelKA()
	}
	if cc != nil {
		_ = cc.Close()
	}
	if tlsConn != nil {
		_ = tlsConn.Close()
	}
}

func (s *firefoxSession) closeH1Spare() {
	s.h1Mu.Lock()
	sp := s.h1Spare
	s.h1Spare = nil
	s.h1Mu.Unlock()
	if sp != nil {
		_ = sp.Close()
	}
}

func (s *firefoxSession) resetEndpoint(cand firefoxCandidateEndpoint) {
	s.closeH2Conn()
	s.closeH1Spare()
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
	s.closeH2Conn()
	s.closeH1Spare()
}

func (s *firefoxSession) dialRaw(ctx context.Context, addr string) (net.Conn, error) {
	s.mu.RLock()
	dial := s.dialUpstream
	ipVer := s.ipVersion
	viaAether := s.viaAether
	s.mu.RUnlock()
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 25 * time.Second}
		dial = d.DialContext
	}
	if viaAether {
		return dial(ctx, "tcp", addr)
	}
	return dialTCPFirefoxDirect(ctx, addr, ipVer, dial)
}

func dialTCPFirefoxDirect(ctx context.Context, addr, ipVersion string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	return dialFirefoxTCPWithPolicy(ctx, addr, ipVersion, dial)
}

func (s *firefoxSession) buildHTTPClient(timeout time.Duration) *http.Client {
	s.mu.RLock()
	dial := s.dialUpstream
	s.mu.RUnlock()
	if dial == nil {
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 25 * time.Second}
		dial = d.DialContext
	}
	tr := &http.Transport{
		DialContext: dial,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		IdleConnTimeout: 30 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func (s *firefoxSession) dialTLSWithHelloPolicy(ctx context.Context, raw net.Conn, sniHost string, alpn []string) (*tls.Conn, error) {
	s.mu.RLock()
	splitMode := s.helloSplit
	s.mu.RUnlock()
	wrapped := raw
	if splitMode != firefoxHelloSplitAuto && splitMode != firefoxHelloSplitOff {
		wrapped = wrapFirefoxHelloSplit(raw, splitMode)
	}
	tlsConn := tls.Client(wrapped, &tls.Config{
		ServerName:         sniHost,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         alpn,
		ClientSessionCache: firefoxTLSSessionCache,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tlsConn, nil
}

func (s *firefoxSession) runH2KeepAlive(ctx context.Context, cc *http2.ClientConn) {
	timer := time.NewTimer(firefoxKeepAliveInterval)
	defer timer.Stop()
	misses := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-timer.C:
			pingCtx, cancel := context.WithTimeout(ctx, firefoxKeepAlivePingTimeout)
			err := cc.Ping(pingCtx)
			cancel()
			if err == nil {
				misses = 0
				timer.Reset(firefoxKeepAliveInterval)
				continue
			}
			if ctx.Err() != nil {
				return
			}
			if cc.State().Closed {
				return
			}
			misses++
			if misses < firefoxKeepAliveMisses {
				timer.Reset(firefoxKeepAliveRetry)
				continue
			}
			_ = cc.Close()
			return
		}
	}
}

func (s *firefoxSession) getOrDialH2Conn(ctx context.Context) (*http2.ClientConn, error) {
	s.h2Mu.Lock()
	defer s.h2Mu.Unlock()
	if s.h2CC != nil {
		st := s.h2CC.State()
		if !st.Closed && !st.Closing {
			return s.h2CC, nil
		}
		if s.h2CancelKA != nil {
			s.h2CancelKA()
			s.h2CancelKA = nil
		}
		_ = s.h2CC.Close()
		if s.h2TLSConn != nil {
			_ = s.h2TLSConn.Close()
		}
		s.h2CC = nil
		s.h2TLSConn = nil
	}
	dialAddr, sniHost, _ := s.endpointSnapshot()
	raw, err := s.dialRaw(ctx, dialAddr)
	if err != nil {
		return nil, err
	}
	tlsConn, err := s.dialTLSWithHelloPolicy(ctx, raw, sniHost, []string{"h2"})
	if err != nil {
		return nil, err
	}
	if s.h2Transport == nil {
		tr, cfgErr := http2.ConfigureTransports(&http.Transport{
			HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: firefoxStreamWindow},
		})
		if cfgErr != nil {
			_ = tlsConn.Close()
			return nil, cfgErr
		}
		tr.StrictMaxConcurrentStreams = true
		tr.ReadIdleTimeout = 30 * time.Second
		tr.PingTimeout = 15 * time.Second
		tr.WriteByteTimeout = 30 * time.Second
		s.h2Transport = tr
	}
	cc, err := s.h2Transport.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	kaCtx, kaCancel := context.WithCancel(context.Background())
	s.h2TLSConn = tlsConn
	s.h2CC = cc
	s.h2CancelKA = kaCancel
	go s.runH2KeepAlive(kaCtx, cc)
	return cc, nil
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
			s.mu.Lock()
			if strings.TrimSpace(out.RefreshToken) != "" {
				s.refreshToken = strings.TrimSpace(out.RefreshToken)
			}
			s.mu.Unlock()
			return strings.TrimSpace(out.AccessToken), nil
		}
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("fxa token refresh failed")
}

func (s *firefoxSession) guardianDoWithRetry(ctx context.Context, cli *http.Client, method, path, bearer string, body []byte) (*http.Response, error) {
	budgetCtx, cancelBudget := context.WithTimeout(ctx, firefoxGuardianRetryBudget)
	defer cancelBudget()
	delay := firefoxGuardianRetryInitial
	authHeader := "Bearer " + strings.TrimSpace(bearer)

	doOnce := func(targetURL string) (*http.Response, error) {
		var rdr io.Reader
		if len(body) > 0 {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(budgetCtx, method, targetURL, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", authHeader)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", firefoxDefaultUserAgent)
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		return cli.Do(req)
	}

	fullURL := firefoxGuardianBaseURL + path
	for attempt := 0; attempt < 5; attempt++ {
		resp, err := doOnce(fullURL)
		if err == nil && resp.StatusCode == http.StatusUnavailableForLegalReasons {
			// Direct doubled-path retry used for HTTP 451 region gates.
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			altPath := strings.Replace(path, "/api/v1/", "/api/v1//", 1)
			altResp, altErr := doOnce(firefoxGuardianBaseURL + altPath)
			if altErr == nil {
				return altResp, nil
			}
			err = altErr
		} else if err == nil && resp.StatusCode < 500 {
			return resp, nil
		}
		if resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		if budgetCtx.Err() != nil {
			if err != nil {
				return nil, err
			}
			return nil, budgetCtx.Err()
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-budgetCtx.Done():
			timer.Stop()
			if err != nil {
				return nil, err
			}
			return nil, budgetCtx.Err()
		}
		delay *= 2
	}
	return doOnce(fullURL)
}

func (s *firefoxSession) activateAndFetchJWT(ctx context.Context, bearer string) (string, time.Time, int, error) {
	cli := s.buildHTTPClient(15 * time.Second)

	// 1) Activate entitlement (best-effort; 200/201/204/409 are acceptable).
	if actResp, actErr := s.guardianDoWithRetry(ctx, cli, http.MethodPost, "/api/v1/fpn/activate", bearer, []byte("{}")); actErr == nil && actResp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(actResp.Body, 4096))
		_ = actResp.Body.Close()
		if actResp.StatusCode == http.StatusUnauthorized || actResp.StatusCode == http.StatusForbidden || actResp.StatusCode == http.StatusUnavailableForLegalReasons {
			return "", time.Time{}, actResp.StatusCode, fmt.Errorf("guardian activate http %d", actResp.StatusCode)
		}
	}

	// 2) Fetch short-lived ProxyPass JWT token.
	resp, err := s.guardianDoWithRetry(ctx, cli, http.MethodGet, "/api/v1/fpn/token", bearer, nil)
	if err != nil {
		return "", time.Time{}, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", time.Time{}, resp.StatusCode, fmt.Errorf("guardian token http %d", resp.StatusCode)
	}
	var parsed struct {
		Token string `json:"token"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		rawStr := strings.TrimSpace(string(body))
		if isLikelyJWT(rawStr) {
			return rawStr, parseJWTExpiry(rawStr), resp.StatusCode, nil
		}
		return "", time.Time{}, resp.StatusCode, err
	}
	tok := strings.TrimSpace(parsed.Token)
	if tok == "" {
		return "", time.Time{}, resp.StatusCode, errors.New("empty proxypass jwt")
	}
	exp := parseJWTExpiry(tok)
	if exp.IsZero() && parsed.Exp > 0 {
		exp = time.Unix(parsed.Exp, 0)
	}
	if exp.IsZero() {
		exp = time.Now().Add(15 * time.Minute)
	}
	return tok, exp, resp.StatusCode, nil
}

func (s *firefoxSession) acquireValidJWT(ctx context.Context) (string, error) {
	s.mu.RLock()
	candidates := append([]string(nil), s.accessTokens...)
	startIdx := s.tokenIdx
	hasRefresh := strings.TrimSpace(s.refreshToken) != ""
	s.mu.RUnlock()

	var lastStatus int
	var lastErr error

	for i := 0; i < len(candidates); i++ {
		idx := (startIdx + i) % len(candidates)
		tok := candidates[idx]
		if isLikelyJWT(tok) {
			exp := parseJWTExpiry(tok)
			if exp.IsZero() || time.Until(exp) > 10*time.Second {
				s.mu.Lock()
				s.tokenIdx = idx
				s.mu.Unlock()
				if exp.IsZero() {
					exp = time.Now().Add(15 * time.Minute)
				}
				s.setJWT(tok, exp)
				return tok, nil
			}
		}
		jwt, exp, code, err := s.activateAndFetchJWT(ctx, tok)
		if err == nil && jwt != "" {
			s.mu.Lock()
			s.tokenIdx = idx
			s.mu.Unlock()
			s.setJWT(jwt, exp)
			return jwt, nil
		}
		lastStatus = code
		lastErr = err
	}

	if hasRefresh {
		accessTok, err := s.refreshOAuthAccessToken(ctx)
		if err == nil && accessTok != "" {
			jwt, exp, code, gErr := s.activateAndFetchJWT(ctx, accessTok)
			if gErr == nil && jwt != "" {
				s.setJWT(jwt, exp)
				return jwt, nil
			}
			lastStatus = code
			lastErr = gErr
		} else if err != nil {
			lastErr = err
		}
	}

	switch lastStatus {
	case http.StatusUnauthorized:
		return "", errors.New("توکن حساب Firefox نامعتبر یا منقضی شده است؛ لطفاً توکن جدید وارد کنید.")
	case http.StatusForbidden:
		return "", errors.New("حساب Firefox فعلی مجوز سرویس IP Protection را ندارد (HTTP 403).")
	case http.StatusUnavailableForLegalReasons:
		return "", errors.New("دسترسی مستقیم به سرور Mozilla محدود شده است (HTTP 451)؛ گزینه «مسیر کمکی خودکار Aether» را فعال نگه دارید.")
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("هیچ توکن معتبری برای Firefox VPN تنظیم نشده است.")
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
		if rw, err := s.dialH2Connect(ctx, targetAddr, jwt); err == nil {
			s.preferredProto.Store(0)
			return rw, "h2", nil
		} else if isFirefoxProxyAuthError(err) {
			return nil, "h2", err
		}
		rw, err := s.dialH1Connect(ctx, targetAddr, jwt)
		if err == nil {
			s.preferredProto.Store(1)
			return rw, "h1", nil
		}
		return nil, "h2", err
	}

	// Auto mode: race H2 and H1 with a short 80ms head-start for H2.
	type probeResult struct {
		rw    io.ReadWriteCloser
		proto string
		err   error
	}
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	resCh := make(chan probeResult, 2)

	go func() {
		rw, err := s.dialH2Connect(probeCtx, targetAddr, jwt)
		resCh <- probeResult{rw: rw, proto: "h2", err: err}
	}()
	go func() {
		t := time.NewTimer(80 * time.Millisecond)
		defer t.Stop()
		select {
		case <-probeCtx.Done():
			resCh <- probeResult{proto: "h1", err: probeCtx.Err()}
			return
		case <-t.C:
		}
		rw, err := s.dialH1Connect(probeCtx, targetAddr, jwt)
		resCh <- probeResult{rw: rw, proto: "h1", err: err}
	}()

	var lastErr error
	for i := 0; i < 2; i++ {
		r := <-resCh
		if r.err == nil && r.rw != nil {
			cancel()
			if r.proto == "h1" {
				s.preferredProto.Store(1)
			} else {
				s.preferredProto.Store(0)
			}
			if i == 0 {
				go func() {
					late := <-resCh
					if late.rw != nil {
						_ = late.rw.Close()
					}
				}()
			}
			return r.rw, r.proto, nil
		}
		if r.err != nil {
			lastErr = r.err
			if isFirefoxProxyAuthError(r.err) {
				cancel()
				return nil, r.proto, r.err
			}
		}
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
	if s.transportMode == "h1" {
		return s.dialH1Connect(ctx, targetAddr, jwt)
	}
	if s.transportMode == "auto" && s.preferredProto.Load() == 1 {
		if rw, err := s.dialH1Connect(ctx, targetAddr, jwt); err == nil {
			return rw, nil
		}
		if rw, err := s.dialH2Connect(ctx, targetAddr, jwt); err == nil {
			s.preferredProto.Store(0)
			return rw, nil
		}
		return nil, errors.New("firefox auto connect failed")
	}
	if rw, err := s.dialH2Connect(ctx, targetAddr, jwt); err == nil {
		return rw, nil
	}
	rw, err := s.dialH1Connect(ctx, targetAddr, jwt)
	if err == nil && s.transportMode == "auto" {
		s.preferredProto.Store(1)
	}
	return rw, err
}

type firefoxPipeConn struct {
	reader  io.ReadCloser
	writer  io.WriteCloser
	reqBuf  *firefoxTunnelWriteBuffer
	once    sync.Once
}

func (p *firefoxPipeConn) Read(b []byte) (int, error)  { return p.reader.Read(b) }
func (p *firefoxPipeConn) Write(b []byte) (int, error) { return p.writer.Write(b) }
func (p *firefoxPipeConn) Close() error {
	var err error
	p.once.Do(func() {
		if p.reqBuf != nil {
			_ = p.reqBuf.Close()
		} else if p.writer != nil {
			_ = p.writer.Close()
		}
		if p.reader != nil {
			err = p.reader.Close()
		}
	})
	return err
}

func (s *firefoxSession) dialH2Connect(ctx context.Context, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	cc, err := s.getOrDialH2Conn(ctx)
	if err != nil {
		return nil, err
	}
	_, _, proxyAddr := s.endpointSnapshot()
	reqBuf := newFirefoxTunnelWriteBuffer(firefoxTunnelWriteBufSize)
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "http://"+targetAddr, reqBuf)
	if err != nil {
		reqBuf.failRead(io.ErrClosedPipe)
		return nil, err
	}
	req.Host = targetAddr
	req.URL.Host = proxyAddr
	req.Header.Set("Proxy-Authorization", "Bearer "+jwt)
	req.Header.Set("User-Agent", firefoxDefaultUserAgent)

	resp, err := cc.RoundTrip(req)
	if err != nil {
		reqBuf.failRead(io.ErrClosedPipe)
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		reqBuf.failRead(io.ErrClosedPipe)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusProxyAuthRequired {
			return nil, &firefoxProxyAuthError{
				statusCode: resp.StatusCode,
				msg:        fmt.Sprintf("firefox h2 proxy auth rejected (HTTP %d)", resp.StatusCode),
			}
		}
		return nil, fmt.Errorf("firefox h2 connect status %d", resp.StatusCode)
	}
	return &firefoxPipeConn{reader: resp.Body, writer: reqBuf, reqBuf: reqBuf}, nil
}

type firefoxBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *firefoxBufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (s *firefoxSession) takeH1Spare() net.Conn {
	s.h1Mu.Lock()
	defer s.h1Mu.Unlock()
	conn := s.h1Spare
	s.h1Spare = nil
	if conn != nil && time.Since(s.h1SpareAt) > firefoxH1SpareMaxAge {
		_ = conn.Close()
		conn = nil
	}
	if !s.closed.Load() && !s.h1Filling {
		s.h1Filling = true
		go s.fillH1Spare()
	}
	return conn
}

func (s *firefoxSession) fillH1Spare() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := s.dialH1TLS(ctx)
	s.h1Mu.Lock()
	s.h1Filling = false
	if err != nil {
		s.h1Mu.Unlock()
		return
	}
	if s.closed.Load() || s.h1Spare != nil {
		s.h1Mu.Unlock()
		_ = conn.Close()
		return
	}
	s.h1Spare = conn
	s.h1SpareAt = time.Now()
	s.h1Mu.Unlock()
}

func (s *firefoxSession) dialH1TLS(ctx context.Context) (net.Conn, error) {
	dialAddr, sniHost, _ := s.endpointSnapshot()
	raw, err := s.dialRaw(ctx, dialAddr)
	if err != nil {
		return nil, err
	}
	return s.dialTLSWithHelloPolicy(ctx, raw, sniHost, []string{"http/1.1"})
}

func (s *firefoxSession) sendH1Connect(tlsConn net.Conn, targetAddr, jwt string) (io.ReadWriteCloser, bool, error) {
	reqStr := fmt.Sprintf(
		"CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\nUser-Agent: %s\r\n\r\n",
		targetAddr, targetAddr, jwt, firefoxDefaultUserAgent,
	)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		_ = tlsConn.Close()
		return nil, false, err
	}
	br := bufio.NewReaderSize(tlsConn, 4096)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = tlsConn.Close()
		return nil, false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = tlsConn.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusProxyAuthRequired {
			return nil, true, &firefoxProxyAuthError{
				statusCode: resp.StatusCode,
				msg:        fmt.Sprintf("firefox h1 proxy auth rejected (HTTP %d)", resp.StatusCode),
			}
		}
		return nil, true, fmt.Errorf("firefox h1 connect rejected: %s", strings.TrimSpace(resp.Status))
	}
	return &firefoxBufferedConn{Conn: tlsConn, r: br}, true, nil
}

func (s *firefoxSession) dialH1Connect(ctx context.Context, targetAddr, jwt string) (io.ReadWriteCloser, error) {
	if spare := s.takeH1Spare(); spare != nil {
		rw, answered, err := s.sendH1Connect(spare, targetAddr, jwt)
		if err == nil || answered {
			return rw, err
		}
	}
	tlsConn, err := s.dialH1TLS(ctx)
	if err != nil {
		return nil, err
	}
	rw, _, err := s.sendH1Connect(tlsConn, targetAddr, jwt)
	return rw, err
}

// raceFirefoxEndpoints races candidate Fastly endpoints staggered by 1500ms,
// immediately starting the next candidate on failure and cancelling losers on win.
func (e *Engine) raceFirefoxEndpoints(
	ctx context.Context,
	candidates []firefoxCandidateEndpoint,
	jwt string,
	tMode, ipVer, helloSplit string,
	viaAether bool,
	dial func(context.Context, string, string) (net.Conn, error),
) (firefoxCandidateEndpoint, string, error) {
	if len(candidates) == 0 {
		return firefoxCandidateEndpoint{}, "", errors.New("no fastly candidates")
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type raceOutcome struct {
		cand  firefoxCandidateEndpoint
		proto string
		err   error
	}
	done := make(chan raceOutcome, len(candidates))
	started, finished := 0, 0
	startNext := func() {
		cand := candidates[started]
		started++
		go func(c firefoxCandidateEndpoint) {
			tryCtx, tCancel := context.WithTimeout(raceCtx, 6500*time.Millisecond)
			defer tCancel()
			probe := &firefoxSession{
				proxyHost:     c.sniHost,
				dialAddr:      c.dialAddr,
				proxyAddr:     net.JoinHostPort(c.sniHost, firefoxDefaultProxyPort),
				transportMode: tMode,
				ipVersion:     ipVer,
				helloSplit:    helloSplit,
				viaAether:     viaAether,
				region:        c.region,
				jwt:           jwt,
				dialUpstream:  dial,
				stopCh:        make(chan struct{}),
			}
			if _, port, err := net.SplitHostPort(c.dialAddr); err == nil && port != "" {
				probe.proxyAddr = net.JoinHostPort(c.sniHost, port)
			}
			rw, proto, err := probe.probeBestConnectStream(tryCtx, "1.1.1.1:443")
			if rw != nil {
				_ = rw.Close()
			}
			probe.close()
			done <- raceOutcome{cand: c, proto: proto, err: err}
		}(cand)
	}

	startNext()
	timer := time.NewTimer(firefoxSpareStagger)
	defer timer.Stop()
	var lastErr error
	for finished < started {
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return firefoxCandidateEndpoint{}, "", lastErr
			}
			return firefoxCandidateEndpoint{}, "", ctx.Err()
		case <-timer.C:
			if started < len(candidates) && raceCtx.Err() == nil {
				startNext()
				timer.Reset(firefoxSpareStagger)
			}
		case o := <-done:
			finished++
			if o.err == nil {
				cancel()
				firefoxRememberWorkingEdge(o.cand.sniHost, o.cand.dialAddr)
				return o.cand, o.proto, nil
			}
			lastErr = o.err
			if isFirefoxProxyAuthError(o.err) {
				cancel()
				return o.cand, o.proto, o.err
			}
			if !viaAether {
				ip, _, splitErr := net.SplitHostPort(o.cand.dialAddr)
				if splitErr != nil || net.ParseIP(ip) == nil {
					firefoxOwnFailed.Store(strings.ToLower(o.cand.sniHost), time.Now())
				}
			}
			if started < len(candidates) && raceCtx.Err() == nil {
				startNext()
				timer.Reset(firefoxSpareStagger)
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all fastly endpoints failed")
	}
	return firefoxCandidateEndpoint{}, "", lastErr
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
	tMode := strings.ToLower(strings.TrimSpace(e.profile.FirefoxTransport))
	if tMode != "h1" && tMode != "h2" {
		tMode = "auto"
	}
	ipVer := normalizeFirefoxIPVersion(e.profile.FirefoxIPVersion)
	helloSplit := normalizeFirefoxHelloSplit(e.profile.FirefoxHelloSplit)
	viaAetherMode := normalizeFirefoxViaAether(e.profile.FirefoxViaAether)
	customEdge := strings.TrimSpace(e.profile.FirefoxEdge)

	var tokens []string
	if directJWT := strings.TrimSpace(e.profile.FirefoxProxyPassJWT); directJWT != "" {
		tokens = append(tokens, parseFirefoxTokenCandidates(directJWT)...)
	}
	if rawAccess := strings.TrimSpace(e.profile.FirefoxAccessToken); rawAccess != "" {
		tokens = append(tokens, parseFirefoxTokenCandidates(rawAccess)...)
	}
	refreshTok := strings.TrimSpace(e.profile.FirefoxRefreshToken)

	if len(tokens) == 0 && refreshTok == "" {
		e.markFailed(
			"برای اتصال به Firefox VPN، وارد کردن توکن حساب Firefox (Access/Refresh Token یا ProxyPass JWT) لازم است.",
			"نیاز به ورود حساب Firefox",
		)
		return
	}

	rsCtx, rsCancel := e.contextWithStopTimeout(8 * time.Second)
	resolved := resolveFirefoxEndpointHost(rsCtx, region)
	rsCancel()
	if _, _, splitErr := net.SplitHostPort(resolved); splitErr != nil {
		resolved = net.JoinHostPort(resolved, firefoxDefaultProxyPort)
	}
	candidates := buildFirefoxCandidateEndpointsWithEdge(region, resolved, customHost, customEdge)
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
	directDialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 25 * time.Second}
	directDial := directDialer.DialContext

	sess := &firefoxSession{
		proxyAddr:     net.JoinHostPort(firstCand.sniHost, firefoxDefaultProxyPort),
		proxyHost:     firstCand.sniHost,
		dialAddr:      firstCand.dialAddr,
		transportMode: tMode,
		ipVersion:     ipVer,
		helloSplit:    helloSplit,
		viaAether:     viaAetherMode == "always",
		region:        firstCand.region,
		accessTokens:  tokens,
		refreshToken:  refreshTok,
		dialUpstream:  directDial,
		stopCh:        make(chan struct{}),
	}

	// Optional helper to launch our isolated Aether child engine once when needed.
	var (
		aetherOnce sync.Once
		aetherAddr netip.AddrPort
		aetherErr  error
	)
	ensureAetherDial := func() (func(context.Context, string, string) (net.Conn, error), error) {
		aetherOnce.Do(func() {
			e.activeTransport.Store("مسیر مستقیم پاسخ نداد؛ در حال راه‌اندازی مسیر کمکی خودکار Aether...")
			ap, _, err := e.startAetherUpstreamForPsiphon(time.Now().Add(firefoxAetherReadyBudget))
			if err != nil {
				aetherErr = err
				return
			}
			aetherAddr = ap
		})
		if aetherErr != nil {
			return nil, aetherErr
		}
		if !aetherAddr.IsValid() {
			return nil, errors.New("aether upstream unavailable")
		}
		addrStr := aetherAddr.String()
		return func(ctx context.Context, _, targetAddr string) (net.Conn, error) {
			return dialFirefoxViaSocks5(ctx, addrStr, targetAddr)
		}, nil
	}

	if viaAetherMode == "always" {
		aDial, err := ensureAetherDial()
		if err != nil {
			sess.close()
			e.markFailed("راه‌اندازی مسیر کمکی Aether ناموفق بود: "+err.Error(), "خطای مسیر کمکی Aether")
			return
		}
		sess.setDialUpstream(aDial, true)
	}

	ctx, cancel := e.contextWithStopTimeout(26 * time.Second)
	jwt, aErr := sess.acquireValidJWT(ctx)
	cancel()
	if (aErr != nil || jwt == "") && viaAetherMode == "auto" && e.running.Load() && !e.stopping.Load() {
		if aDial, err := ensureAetherDial(); err == nil {
			sess.setDialUpstream(aDial, true)
			ctx2, cancel2 := e.contextWithStopTimeout(26 * time.Second)
			jwt, aErr = sess.acquireValidJWT(ctx2)
			cancel2()
		}
	}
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

	// Race primary + spare endpoints staggered by 1500ms; if auto hello_split fails, retry with sni/record.
	usedViaAether := sess.viaAether
	var winCand firefoxCandidateEndpoint
	var chosenProto string
	var pErr error

	// Background warm-up of Aether after 6s head start when viaAetherMode == "auto".
	var bgAetherStop chan struct{}
	var directWon atomic.Bool
	if viaAetherMode == "auto" && !usedViaAether {
		bgAetherStop = make(chan struct{})
		go func() {
			t := time.NewTimer(6 * time.Second)
			defer t.Stop()
			select {
			case <-bgAetherStop:
				return
			case <-e.stopCh:
				return
			case <-t.C:
				if directWon.Load() {
					return
				}
				_, _ = ensureAetherDial()
				if directWon.Load() {
					e.mu.Lock()
					idleUp := e.aetherUpstream
					e.aetherUpstream = nil
					e.mu.Unlock()
					if idleUp != nil {
						go idleUp.Stop()
					}
				}
			}
		}()
	}

	tryRace := func(cands []firefoxCandidateEndpoint, splitMode string, viaAether bool, dial func(context.Context, string, string) (net.Conn, error), budget time.Duration) (firefoxCandidateEndpoint, string, error) {
		rCtx, rCancel := e.contextWithStopTimeout(budget)
		defer rCancel()
		return e.raceFirefoxEndpoints(rCtx, cands, jwt, tMode, ipVer, splitMode, viaAether, dial)
	}

	if usedViaAether {
		sess.mu.RLock()
		aDial := sess.dialUpstream
		sess.mu.RUnlock()
		e.activeTransport.Store("در حال اتصال به Fastly Proxy از مسیر کمکی Aether...")
		winCand, chosenProto, pErr = tryRace(candidates, firefoxHelloSplitOff, true, aDial, 22*time.Second)
	} else {
		e.activeTransport.Store(fmt.Sprintf("در حال اتصال همزمان به Fastly (%s · %s)...", strings.ToUpper(region), strings.ToUpper(tMode)))
		winCand, chosenProto, pErr = tryRace(candidates, helloSplit, false, directDial, 10*time.Second)

		// If direct failed & hello_split is auto, try SNI fragmentation across Fastly pool.
		if pErr != nil && !isFirefoxProxyAuthError(pErr) && helloSplit == firefoxHelloSplitAuto && e.running.Load() && !e.stopping.Load() {
			e.activeTransport.Store("در حال آزمایش تکه‌بندی SNI روی سرورهای Fastly...")
			winCand, chosenProto, pErr = tryRace(candidates, firefoxHelloSplitSNI, false, directDial, 8*time.Second)
		}

		// Scan 32 random IPs from 23.235.42.42..254 when static spares fail.
		if pErr != nil && !isFirefoxProxyAuthError(pErr) && e.running.Load() && !e.stopping.Load() {
			e.activeTransport.Store("در حال اسکن خودکار IPهای لبه Fastly (23.235.42.42-254)...")
			scanCtx, scanCancel := e.contextWithStopTimeout(10 * time.Second)
			found := scanFirefoxFastlyEdges(scanCtx, firefoxDefaultAutoProxy, firefoxDefaultProxyPort, helloSplit, directDial)
			scanCancel()
			if len(found) > 0 {
				var scannedCands []firefoxCandidateEndpoint
				for _, ip := range found {
					scannedCands = append(scannedCands, firefoxCandidateEndpoint{
						sniHost:  firefoxDefaultAutoProxy,
						dialAddr: net.JoinHostPort(ip, firefoxDefaultProxyPort),
						region:   "auto",
					})
				}
				winCand, chosenProto, pErr = tryRace(scannedCands, helloSplit, false, directDial, 8*time.Second)
			}
		}

		// Final automatic fallback: route Fastly Proxy through our isolated Aether child engine.
		if pErr != nil && !isFirefoxProxyAuthError(pErr) && viaAetherMode == "auto" && e.running.Load() && !e.stopping.Load() {
			e.activeTransport.Store("در حال اتصال خودکار Fastly از مسیر کمکی Aether...")
			if aDial, aErr2 := ensureAetherDial(); aErr2 == nil {
				sess.setDialUpstream(aDial, true)
				usedViaAether = true
				winCand, chosenProto, pErr = tryRace(candidates, firefoxHelloSplitOff, true, aDial, 24*time.Second)
			} else {
				pErr = fmt.Errorf("%v (Aether: %v)", pErr, aErr2)
			}
		}
	}

	if !usedViaAether && pErr == nil {
		directWon.Store(true)
	}
	if bgAetherStop != nil {
		close(bgAetherStop)
	}
	if !usedViaAether {
		e.mu.Lock()
		idleUp := e.aetherUpstream
		e.aetherUpstream = nil
		e.mu.Unlock()
		if idleUp != nil {
			go idleUp.Stop()
		}
	}

	if pErr != nil {
		sess.close()
		if isFirefoxProxyAuthError(pErr) {
			e.markFailed("مجوز اتصال (ProxyPass JWT) توسط سرور Fastly رد شد؛ لطفاً دوباره وارد حساب Firefox شوید.", "خطای احراز هویت Fastly")
		} else {
			e.markFailed("اتصال به سرور Fastly Proxy ناموفق بود: "+pErr.Error(), "خطای اتصال Fastly")
		}
		return
	}

	sess.resetEndpoint(winCand)
	if chosenProto == "h1" {
		sess.preferredProto.Store(1)
	} else {
		sess.preferredProto.Store(0)
	}
	region = winCand.region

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
	if usedViaAether {
		protoDisplay += " · Aether"
	}
	e.proxyReady.Store(true)
	e.connectState.Store("connected")
	e.activeTransport.Store(fmt.Sprintf("Firefox VPN متصل (%s · %s)", strings.ToUpper(region), protoDisplay))
	e.lastError.Store("")
	if region != "auto" {
		e.activeCountry.Store(strings.ToUpper(region))
	}
	e.triggerCountryProbeAsync()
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
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	defer remote.Close()
	replySocks5Outcome(clientConn, 0x00)
	e.pipeBidirectional(clientConn, remote)
}

func (e *Engine) resolveFirefoxTunneledDNS(query []byte) ([]byte, error) {
	sess := e.getFirefoxSess()
	if sess == nil || !e.proxyReady.Load() {
		return nil, errors.New("firefox session not ready")
	}
	ctx, cancel := e.contextWithStopTimeout(6 * time.Second)
	defer cancel()
	rw, err := sess.dialConnectStream(ctx, "1.1.1.1:443")
	if err != nil {
		return nil, err
	}
	defer rw.Close()

	tlsConn := tls.Client(&firefoxNetConnAdapter{rwc: rw}, &tls.Config{
		ServerName: "cloudflare-dns.com",
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	reqStr := fmt.Sprintf(
		"POST /dns-query HTTP/1.1\r\nHost: cloudflare-dns.com\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		len(query),
	)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		return nil, err
	}
	if _, err := tlsConn.Write(query); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8192))
}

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
