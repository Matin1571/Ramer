package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/soar"
	vayclient "github.com/net2share/vaydns/client"
	vaydnsmsg "github.com/net2share/vaydns/dns"
	"golang.org/x/crypto/ssh"
)

//go:embed ir_resolvers.txt
var bundledIrResolversRaw string

//go:embed slipnet_resolvers.txt.gz
var bundledSlipnetResolversGz []byte

var bundledIranianResolvers = parseBundledIranianResolvers(bundledIrResolversRaw)
var bundledSlipnetResolvers = parseBundledSlipnetGzipResolvers(bundledSlipnetResolversGz)

func parseBundledSlipnetGzipResolvers(gz []byte) []string {
	if len(gz) == 0 {
		return nil
	}
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil
	}
	defer r.Close()
	rawBytes, err := io.ReadAll(r)
	if err != nil {
		return nil
	}
	return parseBundledIranianResolvers(string(rawBytes))
}

func parseBundledIranianResolvers(raw string) []string {
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		norm := normalizeDnsResolverAddr(line)
		if norm == "" {
			continue
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func isDnsTunnelMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "dns", "blackout-dns", "soar", "soar_ssh", "dnstt", "dnstt_ssh", "vaydns", "vaydns_ssh", "sayedns", "sayedns_ssh", "noizdns", "noizdns_ssh", "doh":
		return true
	default:
		return false
	}
}

func normalizePersianDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= '۰' && r <= '۹':
			b.WriteRune('0' + (r - '۰'))
		case r >= '٠' && r <= '٩':
			b.WriteRune('0' + (r - '٠'))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeDnsResolverAddr(raw string) string {
	s := normalizePersianDigits(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	// Strip SlipNet auth suffix "ip:port:auth" or "host:port:0"
	if strings.Count(s, ":") == 2 && !strings.HasPrefix(s, "[") {
		parts := strings.Split(s, ":")
		if net.ParseIP(parts[0]) != nil {
			p := strings.TrimSpace(parts[1])
			if p == "" {
				p = "53"
			}
			return net.JoinHostPort(parts[0], p)
		}
	}
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "tls://") {
		return s
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53).String()
	}
	if host, port, err := net.SplitHostPort(s); err == nil && host != "" {
		if port == "" {
			port = "53"
		}
		return net.JoinHostPort(host, port)
	}
	return s + ":53"
}

const (
	maxDnsRangeExpand     = 4096
	maxDnsExpandedTotal   = 5000
	defaultDnsSafeQName   = 101
	defaultDnsMaxQName    = 253
	defaultDnsSoarStreams = 256
	defaultDnsSoarInflight = 512
)

func expandDnsResolverSpecs(specs []string) []string {
	seen := make(map[string]struct{}, len(specs))
	out := make([]string, 0, len(specs))
	add := func(entry string) {
		if entry == "" || len(out) >= maxDnsExpandedTotal {
			return
		}
		if _, dup := seen[entry]; dup {
			return
		}
		seen[entry] = struct{}{}
		out = append(out, entry)
	}

	for _, rawSpec := range specs {
		for _, tok := range strings.FieldsFunc(normalizePersianDigits(rawSpec), func(r rune) bool {
			return r == ',' || r == '\n' || r == ';'
		}) {
			entry := strings.TrimSpace(tok)
			if entry == "" {
				continue
			}
			if strings.Contains(entry, "/") && !strings.HasPrefix(entry, "https://") && !strings.HasPrefix(entry, "http://") {
				ip, ipNet, err := net.ParseCIDR(entry)
				if err != nil {
					continue
				}
				ip4 := ip.To4()
				if ip4 == nil || len(ipNet.Mask) != 4 {
					continue
				}
				ones, bits := ipNet.Mask.Size()
				if bits-ones > 12 {
					continue
				}
				base := ip4.Mask(ipNet.Mask)
				startIP := binary.BigEndian.Uint32(base)
				hostBits := uint32(bits - ones)
				total := uint32(1) << hostBits
				if total > maxDnsRangeExpand {
					continue
				}
				for idx := uint32(0); idx < total; idx++ {
					if total >= 4 && (idx == 0 || idx == total-1) {
						continue
					}
					var cur [4]byte
					binary.BigEndian.PutUint32(cur[:], startIP+idx)
					add(fmt.Sprintf("%d.%d.%d.%d:53", cur[0], cur[1], cur[2], cur[3]))
					if len(out) >= maxDnsExpandedTotal {
						return out
					}
				}
				continue
			}
			add(normalizeDnsResolverAddr(entry))
		}
	}
	return out
}

// decodeDnsServerPubKey accepts either 32-byte Base64/Base64URL (Unbar/Soar)
// or 64-character hex (DNSTT/VayDNS/NoizDNS) and returns both raw 32 bytes and canonical 64-char hex.
func decodeDnsServerPubKey(raw string) ([]byte, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "", errors.New("کلید عمومی سرور DNS خالی است")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return b, strings.ToLower(s), nil
		}
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return b, hex.EncodeToString(b), nil
		}
	}
	return nil, "", errors.New("فرمت کلید عمومی نامعتبر است؛ باید Base64 (۳۲ بایت) یا Hex (۶۴ کاراکتر) باشد")
}

func resolveEffectiveDnsEngine(prof ClientProfile) string {
	eng := strings.ToLower(strings.TrimSpace(prof.DnsEngine))
	mode := strings.ToLower(strings.TrimSpace(prof.Mode))
	if eng == "" || eng == "auto" {
		switch mode {
		case "soar", "soar_ssh", "unbar":
			eng = mode
		case "dnstt", "dnstt_ssh", "sayedns", "sayedns_ssh", "noizdns", "noizdns_ssh", "vaydns", "vaydns_ssh", "doh":
			eng = mode
		}
	}
	switch eng {
	case "unbar":
		return "soar"
	case "noizdns":
		return "sayedns"
	case "noizdns_ssh":
		return "sayedns_ssh"
	case "soar", "soar_ssh", "dnstt", "dnstt_ssh", "vaydns", "vaydns_ssh", "sayedns", "sayedns_ssh", "doh":
		return eng
	}
	if strings.TrimSpace(prof.DnsDoHUrl) != "" && strings.TrimSpace(prof.DnsDomain) == "" && strings.TrimSpace(prof.DnsPubKey) == "" {
		return "doh"
	}
	key := strings.TrimSpace(prof.DnsPubKey)
	if len(key) == 64 {
		if _, err := hex.DecodeString(key); err == nil {
			if prof.DnsDnsttCompat {
				return "dnstt"
			}
			return "vaydns"
		}
	}
	return "soar"
}

type dnsTunnelSession struct {
	engineKind string
	soarClient *soar.Client
	vayTunnel  *vayclient.Tunnel
	sshClient  *ssh.Client
	socksUser  string
	socksPass  string
	mu         sync.Mutex
	dnsCache   map[string]cachedDnsEntry
	closed     atomic.Bool
	stopCh     chan struct{}
}

type cachedDnsEntry struct {
	resp      []byte
	expiresAt time.Time
}

func (s *dnsTunnelSession) close() {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return
	}
	close(s.stopCh)
	s.mu.Lock()
	sc := s.soarClient
	s.soarClient = nil
	vt := s.vayTunnel
	s.vayTunnel = nil
	sshc := s.sshClient
	s.sshClient = nil
	s.mu.Unlock()
	if sshc != nil {
		_ = sshc.Close()
	}
	if vt != nil {
		_ = vt.Close()
	}
	if sc != nil {
		_ = sc.Close()
	}
}

func (e *Engine) getDnsTunnel() *dnsTunnelSession {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dnsSession
}

func (e *Engine) setDnsTunnel(sess *dnsTunnelSession) {
	e.mu.Lock()
	old := e.dnsSession
	e.dnsSession = sess
	e.mu.Unlock()
	if old != nil && old != sess {
		old.close()
	}
}

func (e *Engine) effectiveDnsDomainAndKey() (string, []byte, string, error) {
	domain := strings.TrimSpace(e.profile.DnsDomain)
	if domain == "" {
		cand := strings.TrimSpace(e.profile.SharedSecret)
		if cand != "" && cand != "ramer-session-key" && cand != "ramer-dns-key" && strings.Contains(cand, ".") {
			domain = cand
		}
	}
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return "", nil, "", errors.New("دامنه سرور DNS (Zone / Domain) خالی است؛ در بخش کانفیگ‌ها یک لینک Unbar / SlipNet / DNSTT وارد کنید یا دامنه و کلید عمومی را تنظیم نمایید")
	}
	keyBytes, keyHex, err := decodeDnsServerPubKey(e.profile.DnsPubKey)
	if err != nil {
		return domain, nil, "", err
	}
	return domain, keyBytes, keyHex, nil
}

func (e *Engine) effectiveDnsTimeout() time.Duration {
	sec := e.timeoutSec
	if sec < 20 {
		sec = 25
	}
	if sec > 120 {
		sec = 120
	}
	return time.Duration(sec) * time.Second
}

func (e *Engine) contextWithStopTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	baseCtx, cancel := context.WithTimeout(context.Background(), d)
	if e == nil || e.stopCh == nil {
		return baseCtx, cancel
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-e.stopCh:
			cancel()
		case <-done:
		case <-baseCtx.Done():
		}
	}()
	return baseCtx, func() {
		close(done)
		cancel()
	}
}

func (e *Engine) startDnsTunnelSession() {
	defer func() { _ = recover() }()
	kind := resolveEffectiveDnsEngine(e.profile)
	if kind == "doh" {
		e.startDohOnlySession()
		return
	}

	domain, keyBytes, keyHex, err := e.effectiveDnsDomainAndKey()
	if err != nil {
		e.markFailed(err.Error(), "تنظیمات تانل DNS ناقص است")
		return
	}

	if kind == "soar" || kind == "soar_ssh" {
		e.startSoarSession(kind, domain, keyBytes)
		return
	}
	e.startVaydnsEngineSession(kind, domain, keyHex)
}

func (e *Engine) startDohOnlySession() {
	e.activeTransport.Store("در حال راه‌اندازی تانل DoH (DNS رمزنگاری‌شده)...")
	dnsQuery := buildDNSQueryPacket("cloudflare.com", 1)
	if _, err := e.resolveViaDoH(dnsQuery); err != nil {
		if _, udpErr := e.resolveViaUDPResolvers(dnsQuery); udpErr != nil {
			e.markFailed("پاسخی از سرور DoH دریافت نشد؛ لینک DoH یا اینترنت را بررسی کنید.", "DoH در دسترس نیست")
			return
		}
	}
	sess := &dnsTunnelSession{
		engineKind: "doh",
		dnsCache:   make(map[string]cachedDnsEntry),
		stopCh:     make(chan struct{}),
	}
	e.setDnsTunnel(sess)
	e.dnsReady.Store(true)
	e.markConnected("تانل DoH رمزنگاری‌شده متصل (مسیر مستقیم)", true)
	e.triggerCountryProbeAsync()
}

func (e *Engine) startSoarSession(kind, zone string, keyBytes []byte) {
	e.activeTransport.Store("در حال اتصال تانل کامل Soar / Unbar روی پورت ۵۳...")
	resolvers := expandDnsResolverSpecs(e.profile.Resolvers)
	discoveryEnabled := true
	if e.profile.DnsDiscovery != nil {
		discoveryEnabled = *e.profile.DnsDiscovery
	}
	country := strings.ToUpper(strings.TrimSpace(e.profile.DnsCountry))
	switch country {
	case "GLOBAL", "ALL", "NONE":
		country = ""
	case "":
		country = "IR"
	}
	tcpMode := strings.ToLower(strings.TrimSpace(e.profile.DnsTcpMode))
	switch tcpMode {
	case "auto", "on", "only", "off":
	default:
		tcpMode = "auto"
	}
	maxQName := e.profile.DnsMaxQnameLen
	if maxQName <= 0 {
		maxQName = defaultDnsMaxQName
	}
	safeQName := e.profile.DnsSafeQName
	if safeQName <= 0 {
		safeQName = defaultDnsSafeQName
	}

	discListMode := strings.ToLower(strings.TrimSpace(e.profile.DnsDiscoveryList))
	var candidates []string
	if discListMode == "custom" && strings.TrimSpace(e.profile.DnsDiscoveryCustom) != "" {
		candidates = expandDnsResolverSpecs([]string{e.profile.DnsDiscoveryCustom})
	} else if discoveryEnabled {
		pool := make([]string, 0, 4000)
		seenC := make(map[string]struct{}, 4000)
		for _, r := range bundledIranianResolvers {
			if _, ok := seenC[r]; !ok {
				seenC[r] = struct{}{}
				pool = append(pool, r)
			}
		}
		if discListMode == "app" || len(pool) < 2000 {
			for _, r := range bundledSlipnetResolvers {
				if _, ok := seenC[r]; !ok {
					seenC[r] = struct{}{}
					pool = append(pool, r)
					if len(pool) >= 4000 {
						break
					}
				}
			}
		}
		candidates = pool
	} else if len(resolvers) == 0 && len(bundledIranianResolvers) > 0 {
		limit := 96
		if len(bundledIranianResolvers) < limit {
			limit = len(bundledIranianResolvers)
		}
		resolvers = append([]string(nil), bundledIranianResolvers[:limit]...)
	}

	buildSoarClient := func(mode string) (*soar.Client, error) {
		return soar.NewClient(soar.Config{
			Zone:      zone,
			ServerKey: ed25519.PublicKey(keyBytes),
			Resolvers: resolvers,
			Discovery: soar.Discovery{
				Enabled:     discoveryEnabled,
				Country:     country,
				Candidates:  candidates,
				Want:        24,
				Concurrency: 28,
			},
			TCP:         mode,
			MaxStreams:  defaultDnsSoarStreams,
			MaxInflight: defaultDnsSoarInflight,
			MaxAnswer:   e.profile.DnsMaxAnswer,
			SafeQName:   safeQName,
			MaxQName:    maxQName,
		})
	}

	client, err := buildSoarClient(tcpMode)
	if err != nil {
		e.markFailed("خطای راه‌اندازی موتور Soar: "+err.Error(), "خطای Soar")
		return
	}

	sess := &dnsTunnelSession{
		engineKind: kind,
		soarClient: client,
		dnsCache:   make(map[string]cachedDnsEntry),
		stopCh:     make(chan struct{}),
	}
	e.setDnsTunnel(sess)

	timeout := e.effectiveDnsTimeout()
	if timeout > 35*time.Second {
		timeout = 35 * time.Second
	}
	probeCtx, probeCancel := e.contextWithStopTimeout(timeout)
	defer probeCancel()

	if kind == "soar_ssh" || e.profile.DnsSshEnabled {
		sshHost := strings.TrimSpace(e.profile.DnsSshHost)
		if sshHost == "" {
			sshHost = "127.0.0.1"
		}
		sshPort := e.profile.DnsSshPort
		if sshPort <= 0 {
			sshPort = 22
		}
		sshTarget := net.JoinHostPort(sshHost, strconv.Itoa(sshPort))
		rawConn, dErr := client.DialContext(probeCtx, "tcp", sshTarget)
		if dErr != nil {
			e.markFailed("تانل Soar به سرور SSH متصل نشد: "+dErr.Error(), "خطای اتصال Soar+SSH")
			return
		}
		sshCli, sErr := dialSSHOverExistingConn(rawConn, sshTarget, e.profile)
		if sErr != nil {
			_ = rawConn.Close()
			e.markFailed("احراز هویت SSH روی تانل Soar ناموفق بود: "+sErr.Error(), "خطای SSH روی Soar")
			return
		}
		sess.mu.Lock()
		sess.sshClient = sshCli
		sess.mu.Unlock()
		e.dnsReady.Store(true)
		e.markConnected("تانل کامل DNS (Soar + SSH) متصل شد", true)
		e.triggerCountryProbeAsync()
		return
	}

	// WhiteDNS-inspired multi-target exit probing before declaring Soar unreachable
	probeTargets := []string{"1.1.1.1:443", "8.8.8.8:443", "example.com:443"}
	var probeConn net.Conn
	var pErr error
	for idx, target := range probeTargets {
		if !e.running.Load() || e.stopping.Load() {
			return
		}
		if idx == 0 {
			probeConn, pErr = client.DialContext(probeCtx, "tcp", target)
		} else {
			pCtx, pCancel := e.contextWithStopTimeout(9 * time.Second)
			probeConn, pErr = client.DialContext(pCtx, "tcp", target)
			pCancel()
		}
		if pErr == nil && probeConn != nil {
			break
		}
	}

	// Automatic TCP-only fallback when UDP/53 is severely throttled in auto mode
	if pErr != nil && tcpMode == "auto" && e.running.Load() && !e.stopping.Load() {
		e.activeTransport.Store("مسیر UDP مسدود بود؛ تلاش خودکار Soar روی DNS-TCP...")
		if tcpClient, tcErr := buildSoarClient("only"); tcErr == nil {
			_ = client.Close()
			sess.mu.Lock()
			sess.soarClient = tcpClient
			sess.mu.Unlock()
			client = tcpClient
			tCtx, tCancel := e.contextWithStopTimeout(16 * time.Second)
			probeConn, pErr = client.DialContext(tCtx, "tcp", "1.1.1.1:443")
			if pErr != nil && e.running.Load() && !e.stopping.Load() {
				tCtx2, tCancel2 := e.contextWithStopTimeout(10 * time.Second)
				probeConn, pErr = client.DialContext(tCtx2, "tcp", "example.com:443")
				tCancel2()
			}
			tCancel()
			if pErr == nil && probeConn != nil {
				_ = probeConn.Close()
				e.dnsReady.Store(true)
				e.markConnected("تانل کامل DNS (Soar / TCP Fallback) متصل شد", true)
				e.triggerCountryProbeAsync()
				return
			}
		}
	}

	if pErr != nil {
		if e.running.Load() && !e.stopping.Load() {
			e.markFailed("دست‌دهی با سرور Soar انجام نشد (ریزالور سالم یا دامنه/کلید عمومی را بررسی کنید): "+pErr.Error(), "خطای اتصال Soar")
		}
		return
	}
	_ = probeConn.Close()
	e.dnsReady.Store(true)
	e.markConnected("تانل کامل DNS (Soar / Unbar) متصل شد", true)
	e.triggerCountryProbeAsync()
}

func dialSSHOverExistingConn(conn net.Conn, addr string, prof ClientProfile) (*ssh.Client, error) {
	user := strings.TrimSpace(prof.DnsSshUser)
	if user == "" {
		user = strings.TrimSpace(prof.DnsSocksUser)
	}
	if user == "" {
		return nil, errors.New("نام کاربری SSH خالی است")
	}
	var auths []ssh.AuthMethod
	if strings.TrimSpace(prof.DnsSshPrivKey) != "" {
		var signer ssh.Signer
		var kErr error
		if prof.DnsSshPassphrase != "" {
			signer, kErr = ssh.ParsePrivateKeyWithPassphrase([]byte(prof.DnsSshPrivKey), []byte(prof.DnsSshPassphrase))
		} else {
			signer, kErr = ssh.ParsePrivateKey([]byte(prof.DnsSshPrivKey))
		}
		if kErr == nil && signer != nil {
			auths = append(auths, ssh.PublicKeys(signer))
		}
	}
	if prof.DnsSshPass != "" {
		auths = append(auths, ssh.Password(prof.DnsSshPass))
	}
	if len(auths) == 0 {
		return nil, errors.New("رمز یا کلید خصوصی SSH تنظیم نشده است")
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         20 * time.Second,
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return nil, err
	}
	client := ssh.NewClient(c, chans, reqs)
	go func() {
		defer func() { _ = recover() }()
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for range t.C {
			if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				return
			}
		}
	}()
	return client, nil
}

func buildVaydnsResolver(transportKind string, targetAddr string, dohURL string, udpTimeoutMs int) (vayclient.Resolver, error) {
	t := strings.ToLower(strings.TrimSpace(transportKind))
	utlsID, _ := vayclient.SampleUTLSDistribution("4*random,3*Firefox_120,3*Chrome_120,1*iOS_14")
	switch t {
	case "doh", "https":
		u := strings.TrimSpace(dohURL)
		if u == "" {
			if strings.HasPrefix(targetAddr, "https://") {
				u = targetAddr
			} else {
				host, _, err := net.SplitHostPort(targetAddr)
				if err != nil || host == "" {
					host = "1.1.1.1"
				}
				u = "https://" + host + "/dns-query"
			}
		}
		r, err := vayclient.NewResolver(vayclient.ResolverTypeDOH, u)
		if err != nil {
			return vayclient.Resolver{}, err
		}
		r.UTLSClientHelloID = utlsID
		return r, nil
	case "dot", "tls":
		addr := strings.TrimPrefix(strings.TrimSpace(targetAddr), "tls://")
		if h, p, err := net.SplitHostPort(addr); err == nil && (p == "" || p == "53") {
			addr = net.JoinHostPort(h, "853")
		} else if !strings.Contains(addr, ":") {
			addr += ":853"
		}
		r, err := vayclient.NewResolver(vayclient.ResolverTypeDOT, addr)
		if err != nil {
			return vayclient.Resolver{}, err
		}
		r.UTLSClientHelloID = utlsID
		return r, nil
	default:
		r, err := vayclient.NewResolver(vayclient.ResolverTypeUDP, normalizeDnsResolverAddr(targetAddr))
		if err != nil {
			return vayclient.Resolver{}, err
		}
		r.UDPWorkers = 48
		if udpTimeoutMs > 0 {
			r.UDPTimeout = time.Duration(udpTimeoutMs) * time.Millisecond
		} else {
			r.UDPTimeout = 900 * time.Millisecond
		}
		return r, nil
	}
}

func (e *Engine) buildVaydnsTunnelForAddr(kind, domain, keyHex, targetAddr string) (*vayclient.Tunnel, error) {
	tKind := strings.ToLower(strings.TrimSpace(e.profile.DnsTransport))
	if tKind == "" {
		tKind = "udp"
	}
	res, err := buildVaydnsResolver(tKind, targetAddr, e.profile.DnsDoHUrl, e.profile.DnsUdpTimeoutMs)
	if err != nil {
		return nil, err
	}
	ts, err := vayclient.NewTunnelServer(domain, keyHex)
	if err != nil {
		return nil, err
	}
	if kind == "dnstt" || kind == "dnstt_ssh" || kind == "sayedns" || kind == "sayedns_ssh" || e.profile.DnsDnsttCompat {
		ts.DnsttCompat = true
	}
	if rt := strings.ToUpper(strings.TrimSpace(e.profile.DnsRecordType)); rt != "" && ensureVaydnsRRTypeValid(rt) {
		ts.RecordType = rt
	}
	if e.profile.DnsMaxQnameLen > 0 {
		ts.MaxQnameLen = e.profile.DnsMaxQnameLen
	}
	if e.profile.DnsMaxNumLabels > 0 {
		ts.MaxNumLabels = e.profile.DnsMaxNumLabels
	}
	if e.profile.DnsRPS > 0 {
		ts.RPS = float64(e.profile.DnsRPS)
	}
	if e.profile.DnsClientIDSize > 0 {
		ts.ClientIDSize = e.profile.DnsClientIDSize
	}
	if e.profile.DnsPayloadSize >= 512 && e.profile.DnsPayloadSize <= 1400 {
		ts.MTU = e.profile.DnsPayloadSize
	}

	tun, err := vayclient.NewTunnel(res, ts)
	if err != nil {
		return nil, err
	}
	if e.profile.DnsIdleTimeoutSec > 0 {
		tun.IdleTimeout = time.Duration(e.profile.DnsIdleTimeoutSec) * time.Second
	}
	if e.profile.DnsKeepaliveSec > 0 {
		tun.KeepAlive = time.Duration(e.profile.DnsKeepaliveSec) * time.Second
	}
	if err := tun.InitiateResolverConnection(); err != nil {
		_ = tun.Close()
		return nil, err
	}
	if err := tun.InitiateDNSPacketConn(ts.Addr); err != nil {
		_ = tun.Close()
		return nil, err
	}
	if err := tun.InitiateKCPConn(0); err != nil {
		_ = tun.Close()
		return nil, err
	}
	if err := tun.InitiateNoiseChannel(); err != nil {
		_ = tun.Close()
		return nil, err
	}
	if err := tun.InitiateSmuxSession(); err != nil {
		_ = tun.Close()
		return nil, err
	}
	return tun, nil
}

func (e *Engine) startVaydnsEngineSession(kind, domain, keyHex string) {
	label := "VayDNS"
	if kind == "dnstt" || kind == "dnstt_ssh" {
		label = "DNSTT"
	} else if kind == "sayedns" || kind == "sayedns_ssh" {
		label = "NoizDNS"
	}
	e.activeTransport.Store("در حال اتصال تانل کامل " + label + " (Noise + KCP + Smux)...")

	candidates := expandDnsResolverSpecs(e.profile.Resolvers)
	tKind := strings.ToLower(strings.TrimSpace(e.profile.DnsTransport))
	if tKind == "doh" || tKind == "https" {
		if len(candidates) == 0 {
			candidates = []string{strings.TrimSpace(e.profile.DnsDoHUrl)}
		}
	} else {
		if len(candidates) == 0 {
			// Parallel pre-select of responsive Iranian resolvers from bundled pool
			probe := scanDnsResolversStage1(bundledIranianResolvers, 128, "udp", 900*time.Millisecond)
			for _, p := range probe {
				if p.Responding {
					candidates = append(candidates, p.Addr)
				}
				if len(candidates) >= 16 {
					break
				}
			}
			if len(candidates) == 0 && len(bundledIranianResolvers) > 0 {
				limit := 12
				if len(bundledIranianResolvers) < limit {
					limit = len(bundledIranianResolvers)
				}
				candidates = append([]string(nil), bundledIranianResolvers[:limit]...)
			}
		} else if len(candidates) > 4 {
			// Fast parallel sort of user-provided resolvers by stage-1 RTT while keeping all in fallback queue
			probe := scanDnsResolversStage1(candidates, 48, "udp", 900*time.Millisecond)
			sorted := make([]string, 0, len(candidates))
			seen := make(map[string]struct{}, len(candidates))
			for _, p := range probe {
				if p.Responding {
					sorted = append(sorted, p.Addr)
					seen[p.Addr] = struct{}{}
				}
			}
			for _, c := range candidates {
				if _, ok := seen[c]; !ok {
					sorted = append(sorted, c)
				}
			}
			candidates = sorted
		}
	}

	sshNeeded := strings.HasSuffix(kind, "_ssh") || e.profile.DnsSshEnabled
	var lastErr error
	maxTries := len(candidates)
	if maxTries > 16 {
		maxTries = 16
	}

	for i := 0; i < maxTries && e.running.Load() && !e.stopping.Load(); i++ {
		resAddr := candidates[i]
		tun, err := e.buildVaydnsTunnelForAddr(kind, domain, keyHex, resAddr)
		if err != nil {
			lastErr = err
			continue
		}

		sess := &dnsTunnelSession{
			engineKind: kind,
			vayTunnel:  tun,
			socksUser:  strings.TrimSpace(e.profile.DnsSocksUser),
			socksPass:  e.profile.DnsSocksPass,
			dnsCache:   make(map[string]cachedDnsEntry),
			stopCh:     make(chan struct{}),
		}

		if sshNeeded {
			rawStream, sErr := tun.OpenStream()
			if sErr != nil {
				_ = tun.Close()
				lastErr = sErr
				continue
			}
			sshHost := strings.TrimSpace(e.profile.DnsSshHost)
			if sshHost == "" {
				sshHost = "127.0.0.1"
			}
			sshPort := e.profile.DnsSshPort
			if sshPort <= 0 {
				sshPort = 22
			}
			sshTarget := net.JoinHostPort(sshHost, strconv.Itoa(sshPort))
			sshCli, authErr := dialSSHOverExistingConn(rawStream, sshTarget, e.profile)
			if authErr != nil {
				_ = rawStream.Close()
				_ = tun.Close()
				lastErr = authErr
				continue
			}
			sess.sshClient = sshCli
			e.setDnsTunnel(sess)
			e.dnsReady.Store(true)
			e.markConnected(fmt.Sprintf("تانل کامل %s+SSH متصل (%s)", label, resAddr), true)
			e.triggerCountryProbeAsync()
			return
		}

		// Verify SOCKS5 forwarding over stream with WhiteDNS-inspired multi-target fallback
		verifyTargets := []string{"1.1.1.1:443", "8.8.8.8:443", "example.com:443"}
		var verified bool
		for _, vt := range verifyTargets {
			verifyConn, vErr := openSocks5TargetOverVaydns(tun, sess.socksUser, sess.socksPass, vt)
			if vErr == nil {
				_ = verifyConn.Close()
				verified = true
				break
			}
			lastErr = vErr
		}
		if verified {
			e.setDnsTunnel(sess)
			e.dnsReady.Store(true)
			e.markConnected(fmt.Sprintf("تانل کامل %s متصل (%s)", label, resAddr), true)
			e.triggerCountryProbeAsync()
			return
		}
		_ = tun.Close()
	}

	errText := "ریزالورهای DNS پاسخ دست‌دهی ندادند"
	if lastErr != nil {
		errText += ": " + lastErr.Error()
	}
	e.markFailed(errText, "خطای اتصال "+label)
}

func openSocks5TargetOverVaydns(tun *vayclient.Tunnel, user, pass, targetAddr string) (net.Conn, error) {
	if tun == nil {
		return nil, errors.New("vaydns tunnel not initialized")
	}
	stream, err := tun.OpenStream()
	if err != nil {
		return nil, err
	}
	_ = stream.SetDeadline(time.Now().Add(12 * time.Second))
	if err := performSocks5ClientHandshake(stream, user, pass, targetAddr); err != nil {
		_ = stream.Close()
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
	return stream, nil
}

func performSocks5ClientHandshake(conn net.Conn, user, pass, targetAddr string) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return errors.New("invalid target port")
	}

	if user != "" {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	}
	var authMethod [2]byte
	if _, err := io.ReadFull(conn, authMethod[:]); err != nil {
		return err
	}
	if authMethod[0] != 0x05 {
		return errors.New("unexpected upstream socks version")
	}
	switch authMethod[1] {
	case 0x00:
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("socks credentials too long")
		}
		req := make([]byte, 0, 3+len(user)+len(pass))
		req = append(req, 0x01, byte(len(user)))
		req = append(req, user...)
		req = append(req, byte(len(pass)))
		req = append(req, pass...)
		if _, err := conn.Write(req); err != nil {
			return err
		}
		var authRes [2]byte
		if _, err := io.ReadFull(conn, authRes[:]); err != nil || authRes[1] != 0x00 {
			return errors.New("socks5 upstream auth rejected")
		}
	default:
		return errors.New("socks5 auth method rejected")
	}

	req := make([]byte, 0, 10+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("target hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(portNum>>8), byte(portNum&0xff))
	if _, err := conn.Write(req); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 upstream connect status %d", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		var rest [6]byte
		_, err = io.ReadFull(conn, rest[:])
	case 0x03:
		var dLen [1]byte
		if _, err = io.ReadFull(conn, dLen[:]); err == nil {
			rest := make([]byte, int(dLen[0])+2)
			_, err = io.ReadFull(conn, rest)
		}
	case 0x04:
		var rest [18]byte
		_, err = io.ReadFull(conn, rest[:])
	}
	return err
}

func (e *Engine) dialDnsTunnelTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	sess := e.getDnsTunnel()
	if sess == nil || sess.closed.Load() {
		return nil, errors.New("dns tunnel not ready")
	}
	sess.mu.Lock()
	sc := sess.soarClient
	vt := sess.vayTunnel
	sshCli := sess.sshClient
	user := sess.socksUser
	pass := sess.socksPass
	kind := sess.engineKind
	sess.mu.Unlock()

	if sshCli != nil {
		type dialRes struct {
			c   net.Conn
			err error
		}
		ch := make(chan dialRes, 1)
		go func() {
			c, err := sshCli.Dial("tcp", targetAddr)
			ch <- dialRes{c: c, err: err}
		}()
		select {
		case res := <-ch:
			return res.c, res.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if sc != nil {
		return sc.DialContext(ctx, "tcp", targetAddr)
	}
	if vt != nil {
		return openSocks5TargetOverVaydns(vt, user, pass, targetAddr)
	}
	if kind == "doh" {
		d := &net.Dialer{Timeout: 8 * time.Second}
		return d.DialContext(ctx, "tcp", targetAddr)
	}
	return nil, errors.New("dns tunnel transport unavailable")
}

func (e *Engine) handleDnsTunnelStream(clientConn net.Conn, targetAddr string) {
	if !e.dnsReady.Load() {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	ctx, cancel := e.contextWithStopTimeout(14 * time.Second)
	defer cancel()
	remote, err := e.dialDnsTunnelTarget(ctx, targetAddr)
	if err != nil {
		replySocks5Outcome(clientConn, 0x04)
		return
	}
	defer remote.Close()
	replySocks5Outcome(clientConn, 0x00)
	if err := flushPeekedToRemote(clientConn, remote); err != nil {
		return
	}
	e.pipeBidirectional(clientConn, remote)
}

// resolveDnsViaActiveTunnel tunnels DNS UDP queries through the active DNS VPN stream
// (DNS-over-TCP inside the encrypted DNS tunnel + fast TTL cache) so zero DNS leaks occur.
func (e *Engine) resolveDnsViaActiveTunnel(query []byte) ([]byte, error) {
	sess := e.getDnsTunnel()
	if sess == nil || sess.closed.Load() {
		return nil, errors.New("dns tunnel not active")
	}
	if sess.engineKind == "doh" {
		return e.resolveViaDoH(query)
	}

	cacheKey := ""
	if len(query) >= 12 {
		cacheKey = extractDNSQueryDomain(query) + ":" + strconv.Itoa(int(extractDNSQueryType(query)))
		sess.mu.Lock()
		ent, ok := sess.dnsCache[cacheKey]
		sess.mu.Unlock()
		if ok && time.Now().Before(ent.expiresAt) && len(ent.resp) >= 12 {
			cloned := append([]byte(nil), ent.resp...)
			cloned[0] = query[0]
			cloned[1] = query[1]
			return cloned, nil
		}
	}

	ctx, cancel := e.contextWithStopTimeout(8 * time.Second)
	defer cancel()
	dnsTargets := []string{"1.1.1.1:53", "8.8.8.8:53"}
	if prefDns, _ := e.preferredCustomDnsIPsForQuery(query); len(prefDns) > 0 {
		var prefTargets []string
		for _, ip := range prefDns {
			prefTargets = append(prefTargets, net.JoinHostPort(ip, "53"))
		}
		dnsTargets = appendUniqueStrings(prefTargets, dnsTargets)
	}
	var conn net.Conn
	var err error
	for _, tgt := range dnsTargets {
		conn, err = e.dialDnsTunnelTarget(ctx, tgt)
		if err == nil && conn != nil {
			break
		}
	}
	if err != nil || conn == nil {
		if err == nil {
			err = errors.New("dns tunnel tcp dns dial failed")
		}
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(7 * time.Second))

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 8192 {
		return nil, errors.New("invalid dns over tcp response size")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if cacheKey != "" {
		sess.mu.Lock()
		if len(sess.dnsCache) > 256 {
			sess.dnsCache = make(map[string]cachedDnsEntry)
		}
		sess.dnsCache[cacheKey] = cachedDnsEntry{
			resp:      append([]byte(nil), resp...),
			expiresAt: time.Now().Add(45 * time.Second),
		}
		sess.mu.Unlock()
	}
	return resp, nil
}

func extractDNSQueryType(pkt []byte) uint16 {
	if len(pkt) < 17 {
		return 1
	}
	off := 12
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			off++
			break
		}
		if l&0xc0 == 0xc0 {
			off += 2
			break
		}
		off += 1 + l
	}
	if off+2 <= len(pkt) {
		return binary.BigEndian.Uint16(pkt[off : off+2])
	}
	return 1
}

type dnsResolverProbeItem struct {
	Addr       string `json:"addr"`
	RTTMs      int64  `json:"rtt_ms"`
	Transport  string `json:"transport"`
	Verified   bool   `json:"verified"`
	Responding bool   `json:"responding"`
}

type dnsCidrBlock struct {
	Label string
	Start uint32
	Count uint32
	IsIR  bool
}

func ip4Uint32(a, b, c, d byte) uint32 {
	return uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)
}

func uint32ToAddr53(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d:53", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// multiMillionDnsCidrs represents a compact multi-million IPv4 search space (~5.35M+ IPs)
// with zero heap allocation, spanning Iranian ISP/transit/anti-sanction blocks and global public resolvers/anycast edges.
var multiMillionDnsCidrs = []dnsCidrBlock{
	// Iranian ISPs, Mobile Operators, Datacenters & Anti-Sanction Pools (~3,220,000+ IPs)
	{Label: "IR-TCI-5.112/13", Start: ip4Uint32(5, 112, 0, 0), Count: 1 << 19, IsIR: true},
	{Label: "IR-Irancell-5.160/13", Start: ip4Uint32(5, 160, 0, 0), Count: 1 << 19, IsIR: true},
	{Label: "IR-TCI-2.176/13", Start: ip4Uint32(2, 176, 0, 0), Count: 1 << 19, IsIR: true},
	{Label: "IR-TCI-151.232/13", Start: ip4Uint32(151, 232, 0, 0), Count: 1 << 19, IsIR: true},
	{Label: "IR-MCI-188.208/14", Start: ip4Uint32(188, 208, 0, 0), Count: 1 << 18, IsIR: true},
	{Label: "IR-Rightel-31.56/14", Start: ip4Uint32(31, 56, 0, 0), Count: 1 << 18, IsIR: true},
	{Label: "IR-Pars-46.224/14", Start: ip4Uint32(46, 224, 0, 0), Count: 1 << 18, IsIR: true},
	{Label: "IR-MCI-37.254/15", Start: ip4Uint32(37, 254, 0, 0), Count: 1 << 17, IsIR: true},
	{Label: "IR-TIC-78.38/15", Start: ip4Uint32(78, 38, 0, 0), Count: 1 << 17, IsIR: true},
	{Label: "IR-Pars-91.98/15", Start: ip4Uint32(91, 98, 0, 0), Count: 1 << 17, IsIR: true},
	{Label: "IR-Asiatech-94.182/15", Start: ip4Uint32(94, 182, 0, 0), Count: 1 << 17, IsIR: true},
	{Label: "IR-Shatel-85.15/16", Start: ip4Uint32(85, 15, 0, 0), Count: 1 << 16, IsIR: true},
	{Label: "IR-Afranet-79.127/16", Start: ip4Uint32(79, 127, 0, 0), Count: 1 << 16, IsIR: true},
	{Label: "IR-Asiatech-89.165/16", Start: ip4Uint32(89, 165, 0, 0), Count: 1 << 16, IsIR: true},
	{Label: "IR-Afranet-109.122.192/18", Start: ip4Uint32(109, 122, 192, 0), Count: 1 << 14, IsIR: true},
	{Label: "IR-DC-176.65.192/18", Start: ip4Uint32(176, 65, 192, 0), Count: 1 << 14, IsIR: true},
	{Label: "IR-Shecan-178.22.120/21", Start: ip4Uint32(178, 22, 120, 0), Count: 1 << 11, IsIR: true},
	{Label: "IR-Arvan-185.143.232/22", Start: ip4Uint32(185, 143, 232, 0), Count: 1 << 10, IsIR: true},
	{Label: "IR-Begzar-185.51.200/22", Start: ip4Uint32(185, 51, 200, 0), Count: 1 << 10, IsIR: true},
	{Label: "IR-Respina-185.88.152/22", Start: ip4Uint32(185, 88, 152, 0), Count: 1 << 10, IsIR: true},
	{Label: "IR-Mobinnet-185.105.236/22", Start: ip4Uint32(185, 105, 236, 0), Count: 1 << 10, IsIR: true},
	{Label: "IR-Anycast-194.36.172/22", Start: ip4Uint32(194, 36, 172, 0), Count: 1 << 10, IsIR: true},

	// Global Anycast, Public DNS & Transit Pools (~2,500,000+ IPs)
	{Label: "GL-AWS-34.192/12", Start: ip4Uint32(34, 192, 0, 0), Count: 1 << 20, IsIR: false},
	{Label: "GL-Cloudflare-104.16/13", Start: ip4Uint32(104, 16, 0, 0), Count: 1 << 19, IsIR: false},
	{Label: "GL-Cloudflare-172.64/13", Start: ip4Uint32(172, 64, 0, 0), Count: 1 << 19, IsIR: false},
	{Label: "GL-CloudFront-13.224/14", Start: ip4Uint32(13, 224, 0, 0), Count: 1 << 18, IsIR: false},
	{Label: "GL-Cloudflare-162.158/15", Start: ip4Uint32(162, 158, 0, 0), Count: 1 << 17, IsIR: false},
	{Label: "GL-Fastly-151.101/16", Start: ip4Uint32(151, 101, 0, 0), Count: 1 << 16, IsIR: false},
	{Label: "GL-Fastly-199.232/16", Start: ip4Uint32(199, 232, 0, 0), Count: 1 << 16, IsIR: false},
	{Label: "GL-Cloudflare-141.101.64/18", Start: ip4Uint32(141, 101, 64, 0), Count: 1 << 14, IsIR: false},
	{Label: "GL-Cloudflare-188.114.96/20", Start: ip4Uint32(188, 114, 96, 0), Count: 1 << 12, IsIR: false},
	{Label: "GL-OpenDNS-208.67.220/22", Start: ip4Uint32(208, 67, 220, 0), Count: 1 << 10, IsIR: false},
	{Label: "GL-NextDNS-45.90.28/22", Start: ip4Uint32(45, 90, 28, 0), Count: 1 << 10, IsIR: false},
	{Label: "GL-CleanBrowsing-185.228.168/23", Start: ip4Uint32(185, 228, 168, 0), Count: 1 << 9, IsIR: false},
	{Label: "GL-AdGuard-94.140.14/23", Start: ip4Uint32(94, 140, 14, 0), Count: 1 << 9, IsIR: false},
	{Label: "GL-Cloudflare-1.1.1/24", Start: ip4Uint32(1, 1, 1, 0), Count: 1 << 8, IsIR: false},
	{Label: "GL-Cloudflare-1.0.0/24", Start: ip4Uint32(1, 0, 0, 0), Count: 1 << 8, IsIR: false},
	{Label: "GL-Google-8.8.8/24", Start: ip4Uint32(8, 8, 8, 0), Count: 1 << 8, IsIR: false},
	{Label: "GL-Google-8.8.4/24", Start: ip4Uint32(8, 8, 4, 0), Count: 1 << 8, IsIR: false},
	{Label: "GL-Quad9-9.9.9/24", Start: ip4Uint32(9, 9, 9, 0), Count: 1 << 8, IsIR: false},
	{Label: "GL-Quad9-149.112.112/24", Start: ip4Uint32(149, 112, 112, 0), Count: 1 << 8, IsIR: false},
}

func gcdUint64(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// computeMultiMillionPoolCapacity returns the total candidate count of the multi-million CIDR pool + embedded curated pools.
func computeMultiMillionPoolCapacity(irOnly bool) int64 {
	var cidrSum int64
	for _, blk := range multiMillionDnsCidrs {
		if irOnly && !blk.IsIR {
			continue
		}
		cidrSum += int64(blk.Count)
	}
	curated := int64(len(bundledIranianResolvers))
	if !irOnly {
		curated += int64(len(bundledSlipnetResolvers))
	}
	return cidrSum + curated
}

// buildDnsCidrBlocksForSource returns CIDR blocks matching the requested scan source.
func buildDnsCidrBlocksForSource(source string) []dnsCidrBlock {
	if source == "slipnet" || source == "custom" || source == "single" {
		return nil
	}
	irOnly := source == "ir"
	blocks := make([]dnsCidrBlock, 0, len(multiMillionDnsCidrs))
	for _, blk := range multiMillionDnsCidrs {
		if irOnly && !blk.IsIR {
			continue
		}
		blocks = append(blocks, blk)
	}
	return blocks
}

// dnsResolverStream iterates curated seed resolvers first and then uniformly covers multi-million CIDRs via coprime modular stride in O(1) memory.
type dnsResolverStream struct {
	seeds      []string
	blocks     []dnsCidrBlock
	blockTotal uint64
	stride     uint64
	totalCap   int64
}

func newDnsResolverStream(seeds []string, blocks []dnsCidrBlock) *dnsResolverStream {
	var blockTotal uint64
	for _, blk := range blocks {
		blockTotal += uint64(blk.Count)
	}
	var stride uint64 = 1
	if blockTotal > 3 {
		// Golden-ratio stride coprime to blockTotal guarantees uniform coverage across subnets with zero duplicates
		cand := uint64(float64(blockTotal) * 0.61803398875)
		if cand < 17 {
			cand = 17
		}
		if cand >= blockTotal {
			cand = blockTotal - 1
		}
		for gcdUint64(cand, blockTotal) != 1 {
			cand++
			if cand >= blockTotal {
				cand = 1
			}
		}
		stride = cand
	}
	return &dnsResolverStream{
		seeds:      seeds,
		blocks:     blocks,
		blockTotal: blockTotal,
		stride:     stride,
		totalCap:   int64(len(seeds)) + int64(blockTotal),
	}
}

func (s *dnsResolverStream) at(index int64) string {
	if index < 0 || index >= s.totalCap {
		return ""
	}
	if index < int64(len(s.seeds)) {
		return s.seeds[index]
	}
	if s.blockTotal == 0 {
		return ""
	}
	rel := uint64(index - int64(len(s.seeds)))
	// Avoid uint64 multiplication overflow by splitting hi/lo when blockTotal is large
	slot := mulModUint64(rel, s.stride, s.blockTotal)
	for _, blk := range s.blocks {
		cnt := uint64(blk.Count)
		if slot < cnt {
			ip := blk.Start + uint32(slot)
			lastOct := ip & 0xff
			if lastOct == 0 {
				ip |= 1
			} else if lastOct == 255 {
				ip--
			}
			return uint32ToAddr53(ip)
		}
		slot -= cnt
	}
	return ""
}

func mulModUint64(a, b, mod uint64) uint64 {
	if mod == 0 {
		return 0
	}
	var res uint64
	a %= mod
	for b > 0 {
		if b&1 == 1 {
			res = (res + a) % mod
		}
		a = (a << 1) % mod
		b >>= 1
	}
	return res
}

func probePlainDnsResolver(addr string, mode string, timeout time.Duration) dnsResolverProbeItem {
	query := buildDNSQueryPacket("example.com", 1)
	if mode != "tcp" && mode != "only" {
		start := time.Now()
		c, err := net.DialTimeout("udp", addr, timeout)
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(timeout))
			if _, wErr := c.Write(query); wErr == nil {
				buf := make([]byte, 512)
				if n, rErr := c.Read(buf); rErr == nil && n >= 12 {
					_ = c.Close()
					return dnsResolverProbeItem{
						Addr:       addr,
						RTTMs:      max(int64(1), time.Since(start).Milliseconds()),
						Transport:  "udp",
						Responding: true,
					}
				}
			}
			_ = c.Close()
		}
	}
	if mode == "tcp" || mode == "only" || mode == "on" || mode == "auto" {
		start := time.Now()
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(timeout))
			frame := make([]byte, 2+len(query))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
			copy(frame[2:], query)
			if _, wErr := c.Write(frame); wErr == nil {
				var lenBuf [2]byte
				if _, rErr := io.ReadFull(c, lenBuf[:]); rErr == nil {
					_ = c.Close()
					return dnsResolverProbeItem{
						Addr:       addr,
						RTTMs:      max(int64(1), time.Since(start).Milliseconds()),
						Transport:  "tcp",
						Responding: true,
					}
				}
			}
			_ = c.Close()
		}
	}
	return dnsResolverProbeItem{Addr: addr}
}

var (
	dnsScanActive       atomic.Bool
	dnsScanStage        atomic.Value
	dnsScanTotal        atomic.Int64
	dnsScanTested       atomic.Int64
	dnsScanHealthy      atomic.Int64
	dnsScanVerified     atomic.Int64
	dnsScanPoolCapacity atomic.Int64
	dnsScanStartNano    atomic.Int64

	dnsScanCancelMu sync.Mutex
	dnsScanCancel   context.CancelFunc

	dnsScanResultsMu sync.Mutex
	dnsScanTopItems  []dnsResolverProbeItem
)

const maxDnsTopStored = 250

func recordDnsTopResultLocked(item dnsResolverProbeItem) {
	for i := range dnsScanTopItems {
		if dnsScanTopItems[i].Addr == item.Addr {
			if item.Verified && !dnsScanTopItems[i].Verified || item.RTTMs < dnsScanTopItems[i].RTTMs {
				dnsScanTopItems[i] = item
			}
			return
		}
	}
	dnsScanTopItems = append(dnsScanTopItems, item)
	sort.Slice(dnsScanTopItems, func(i, j int) bool {
		if dnsScanTopItems[i].Verified != dnsScanTopItems[j].Verified {
			return dnsScanTopItems[i].Verified
		}
		return dnsScanTopItems[i].RTTMs < dnsScanTopItems[j].RTTMs
	})
	if len(dnsScanTopItems) > maxDnsTopStored {
		dnsScanTopItems = dnsScanTopItems[:maxDnsTopStored]
	}
}

// StopDnsScan cancels an in-flight DNS resolver scan immediately.
func StopDnsScan() {
	dnsScanCancelMu.Lock()
	cancel := dnsScanCancel
	dnsScanCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// GetDnsScanProgressJSON returns real-time progress and top discovered resolvers for an in-flight or completed DNS resolver scan.
func GetDnsScanProgressJSON() string {
	stage, _ := dnsScanStage.Load().(string)
	if stage == "" {
		stage = "idle"
	}
	tested := dnsScanTested.Load()
	var speedPerSec int64
	if startNs := dnsScanStartNano.Load(); startNs > 0 && tested > 0 {
		elapsedMs := max(int64(250), (time.Now().UnixNano()-startNs)/1e6)
		speedPerSec = (tested * 1000) / elapsedMs
	}
	poolCap := dnsScanPoolCapacity.Load()
	if poolCap <= 0 {
		poolCap = computeMultiMillionPoolCapacity(false)
	}
	dnsScanResultsMu.Lock()
	topCopy := append([]dnsResolverProbeItem(nil), dnsScanTopItems...)
	dnsScanResultsMu.Unlock()
	if len(topCopy) > 80 {
		topCopy = topCopy[:80]
	}

	b, _ := json.Marshal(struct {
		Active       bool                   `json:"active"`
		Stage        string                 `json:"stage"`
		Total        int64                  `json:"total"`
		Tested       int64                  `json:"tested"`
		Healthy      int64                  `json:"healthy"`
		Verified     int64                  `json:"verified"`
		PoolCapacity int64                  `json:"pool_capacity"`
		SpeedPerSec  int64                  `json:"speed_per_sec"`
		TopResults   []dnsResolverProbeItem `json:"top_results,omitempty"`
	}{
		Active:       dnsScanActive.Load(),
		Stage:        stage,
		Total:        dnsScanTotal.Load(),
		Tested:       tested,
		Healthy:      dnsScanHealthy.Load(),
		Verified:     dnsScanVerified.Load(),
		PoolCapacity: poolCap,
		SpeedPerSec:  speedPerSec,
		TopResults:   topCopy,
	})
	return string(b)
}

func scanDnsResolversStage1(candidates []string, limit int, mode string, timeout time.Duration) []dnsResolverProbeItem {
	stream := newDnsResolverStream(candidates, nil)
	return scanDnsResolverStreamTracked(context.Background(), stream, int64(len(candidates)), mode, 36, timeout, false)
}

func scanDnsResolverStreamTracked(ctx context.Context, stream *dnsResolverStream, limit int64, mode string, workers int, timeout time.Duration, trackProgress bool) []dnsResolverProbeItem {
	if stream == nil || stream.totalCap <= 0 {
		return nil
	}
	totalToScan := stream.totalCap
	if limit > 0 && limit < totalToScan {
		totalToScan = limit
	}
	if workers <= 0 {
		workers = 64
	}
	if workers > 256 {
		workers = 256
	}
	if int64(workers) > totalToScan {
		workers = int(totalToScan)
	}
	if workers < 1 {
		workers = 1
	}

	// For medium/large scans (>= 2000 IPs) in auto mode, avoid double-timeout TCP fallback on every dead IP so scan speed stays > 3000 IPs/s
	effectiveMode := mode
	if effectiveMode == "auto" && totalToScan >= 2000 {
		effectiveMode = "udp"
	}

	if trackProgress {
		dnsScanTotal.Store(totalToScan)
		dnsScanTested.Store(0)
		dnsScanHealthy.Store(0)
		dnsScanStartNano.Store(time.Now().UnixNano())
	}

	var idx atomic.Int64
	var wg sync.WaitGroup
	var localMu sync.Mutex
	var localTop []dnsResolverProbeItem

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				i := idx.Add(1) - 1
				if i >= totalToScan {
					return
				}
				addr := stream.at(i)
				if addr == "" {
					continue
				}
				res := probePlainDnsResolver(addr, effectiveMode, timeout)
				if trackProgress {
					dnsScanTested.Add(1)
				}
				if res.Responding {
					if trackProgress {
						dnsScanHealthy.Add(1)
						dnsScanResultsMu.Lock()
						recordDnsTopResultLocked(res)
						dnsScanResultsMu.Unlock()
					} else {
						localMu.Lock()
						localTop = append(localTop, res)
						localMu.Unlock()
					}
				}
			}
		}()
	}
	wg.Wait()

	if trackProgress {
		dnsScanResultsMu.Lock()
		out := append([]dnsResolverProbeItem(nil), dnsScanTopItems...)
		dnsScanResultsMu.Unlock()
		return out
	}
	sort.Slice(localTop, func(i, j int) bool {
		return localTop[i].RTTMs < localTop[j].RTTMs
	})
	return localTop
}

// ScanDnsResolversJSON probes the multi-million CIDR pool + curated DNS resolvers for Stage-1 UDP/TCP reachability
// and optional Stage-2 authenticated Soar handshake vetting when domain + pubkey are present.
func ScanDnsResolversJSON(profileJSON string) string {
	type scanResp struct {
		Ok           bool                   `json:"ok"`
		Cancelled    bool                   `json:"cancelled,omitempty"`
		TotalTested  int64                  `json:"total_tested"`
		PoolCapacity int64                  `json:"pool_capacity"`
		Stage1Ok     int64                  `json:"stage1_ok"`
		VerifiedCnt  int                    `json:"verified_count"`
		Resolvers    []dnsResolverProbeItem `json:"resolvers"`
		Error        string                 `json:"error,omitempty"`
	}
	encode := func(r scanResp) string {
		b, _ := json.Marshal(r)
		return string(b)
	}

	// Cancel any stale scan before starting a fresh one
	StopDnsScan()
	ctx, cancel := context.WithCancel(context.Background())
	dnsScanCancelMu.Lock()
	dnsScanCancel = cancel
	dnsScanCancelMu.Unlock()

	dnsScanActive.Store(true)
	dnsScanStage.Store("preparing")
	dnsScanTotal.Store(0)
	dnsScanTested.Store(0)
	dnsScanHealthy.Store(0)
	dnsScanVerified.Store(0)
	dnsScanStartNano.Store(time.Now().UnixNano())
	dnsScanResultsMu.Lock()
	dnsScanTopItems = nil
	dnsScanResultsMu.Unlock()

	defer func() {
		_ = recover()
		cancel()
		dnsScanCancelMu.Lock()
		dnsScanCancel = nil
		dnsScanCancelMu.Unlock()
		dnsScanActive.Store(false)
		dnsScanStage.Store("done")
	}()

	var prof ClientProfile
	if strings.TrimSpace(profileJSON) != "" {
		_ = json.Unmarshal([]byte(profileJSON), &prof)
	}

	source := strings.ToLower(strings.TrimSpace(prof.DnsScanSource))
	if source == "" {
		discMode := strings.ToLower(strings.TrimSpace(prof.DnsDiscoveryList))
		switch discMode {
		case "custom":
			source = "custom"
		case "single":
			source = "custom"
		default:
			source = "all"
		}
	}

	totalPoolCap := computeMultiMillionPoolCapacity(source == "ir")
	if source == "slipnet" {
		totalPoolCap = int64(len(bundledSlipnetResolvers))
	}
	dnsScanPoolCapacity.Store(totalPoolCap)

	// Build curated seeds (custom imports + profile resolvers + bundled lists matching source)
	seeds := make([]string, 0, 4096)
	seen := make(map[string]struct{}, 4096)
	appendSeed := func(addr string) {
		if addr == "" {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		seeds = append(seeds, addr)
	}

	if strings.TrimSpace(prof.DnsDiscoveryCustom) != "" {
		for _, r := range expandDnsResolverSpecs([]string{prof.DnsDiscoveryCustom}) {
			appendSeed(r)
		}
	}
	if source != "slipnet" {
		for _, r := range expandDnsResolverSpecs(prof.Resolvers) {
			appendSeed(r)
		}
	}
	if source == "all" || source == "ir" {
		for _, r := range bundledIranianResolvers {
			appendSeed(r)
		}
	}
	if source == "all" || source == "slipnet" {
		for _, r := range bundledSlipnetResolvers {
			appendSeed(r)
		}
	}
	if source == "custom" {
		totalPoolCap = int64(len(seeds))
		dnsScanPoolCapacity.Store(totalPoolCap)
	}

	cidrBlocks := buildDnsCidrBlocksForSource(source)
	stream := newDnsResolverStream(seeds, cidrBlocks)
	if stream.totalCap == 0 {
		return encode(scanResp{Ok: false, PoolCapacity: totalPoolCap, Error: "لیست ریزالور خالی است"})
	}

	scanLimit := int64(prof.DnsScanLimit)
	if scanLimit == 0 {
		scanLimit = 2500
	} else if scanLimit < 0 {
		// -1 = Full multi-million pool scan
		scanLimit = stream.totalCap
	}
	if scanLimit > stream.totalCap {
		scanLimit = stream.totalCap
	}

	workers := prof.DnsScanWorkers
	if workers <= 0 {
		if scanLimit >= 100000 {
			workers = 192
		} else if scanLimit >= 10000 {
			workers = 128
		} else {
			workers = 64
		}
	}
	probeTimeout := 1100 * time.Millisecond
	if scanLimit >= 10000 {
		probeTimeout = 800 * time.Millisecond
	}

	tcpMode := strings.ToLower(strings.TrimSpace(prof.DnsTcpMode))
	if tcpMode == "" {
		tcpMode = "auto"
	}
	dnsScanStage.Store("probing")
	stage1 := scanDnsResolverStreamTracked(ctx, stream, scanLimit, tcpMode, workers, probeTimeout, true)
	wasCancelled := ctx.Err() != nil
	testedTotal := dnsScanTested.Load()
	healthyTotal := dnsScanHealthy.Load()

	if len(stage1) == 0 {
		errMsg := "هیچ ریزالور پاسخگویی یافت نشد؛ اتصال شبکه یا محدوده اسکن را بررسی کنید."
		if wasCancelled {
			errMsg = "اسکن توسط کاربر متوقف شد."
		}
		return encode(scanResp{
			Ok:           false,
			Cancelled:    wasCancelled,
			TotalTested:  testedTotal,
			PoolCapacity: totalPoolCap,
			Error:        errMsg,
		})
	}

	// Stage 2: If Soar zone & pubkey are provided (and scan wasn't cancelled), cryptographically verify top 40 responders
	verifiedMap := make(map[string]int64)
	zone := strings.TrimSuffix(strings.TrimSpace(prof.DnsDomain), ".")
	if !wasCancelled && zone != "" && strings.TrimSpace(prof.DnsPubKey) != "" {
		if keyBytes, _, err := decodeDnsServerPubKey(prof.DnsPubKey); err == nil {
			engKind := resolveEffectiveDnsEngine(prof)
			if engKind == "soar" || engKind == "soar_ssh" {
				dnsScanStage.Store("verifying")
				vetList := make([]string, 0, 40)
				for _, item := range stage1 {
					vetList = append(vetList, item.Addr)
					if len(vetList) >= 40 {
						break
					}
				}
				vc, vErr := soar.NewClient(soar.Config{
					Zone:        zone,
					ServerKey:   ed25519.PublicKey(keyBytes),
					Resolvers:   vetList,
					TCP:         tcpMode,
					MaxStreams:  32,
					MaxInflight: 64,
				})
				if vErr == nil {
					vCtx, vCancel := context.WithTimeout(ctx, 6*time.Second)
					if conn, dErr := vc.DialContext(vCtx, "tcp", "example.com:443"); dErr == nil {
						_ = conn.Close()
					}
					vCancel()
					for _, ps := range vc.PathStats() {
						if ps.Verified && !ps.Suspended {
							verifiedMap[ps.Resolver] = max(int64(1), ps.RTT.Milliseconds())
						}
					}
					_ = vc.Close()
				}
				dnsScanVerified.Store(int64(len(verifiedMap)))
			}
		}
	}

	for i := range stage1 {
		if rtt, ok := verifiedMap[stage1[i].Addr]; ok {
			stage1[i].Verified = true
			stage1[i].RTTMs = rtt
		}
	}
	sort.Slice(stage1, func(i, j int) bool {
		if stage1[i].Verified != stage1[j].Verified {
			return stage1[i].Verified
		}
		return stage1[i].RTTMs < stage1[j].RTTMs
	})
	if len(stage1) > 150 {
		stage1 = stage1[:150]
	}

	return encode(scanResp{
		Ok:           true,
		Cancelled:    wasCancelled,
		TotalTested:  testedTotal,
		PoolCapacity: totalPoolCap,
		Stage1Ok:     healthyTotal,
		VerifiedCnt:  len(verifiedMap),
		Resolvers:    stage1,
	})
}

// PingDnsConfigJSON runs an end-to-end handshake + RTT test against the configured DNS tunnel profile
// (Soar/Unbar, VayDNS, DNSTT, NoizDNS, or DoH) without replacing an active VPN session.
func PingDnsConfigJSON(profileJSON string) string {
	type pingResp struct {
		Ok          bool   `json:"ok"`
		DelayMs     int64  `json:"delay_ms"`
		Engine      string `json:"engine"`
		Resolver    string `json:"resolver,omitempty"`
		VerifiedCnt int    `json:"verified_count,omitempty"`
		Error       string `json:"error,omitempty"`
	}
	encode := func(r pingResp) string {
		b, _ := json.Marshal(r)
		return string(b)
	}
	defer func() { _ = recover() }()

	var prof ClientProfile
	if strings.TrimSpace(profileJSON) == "" {
		return encode(pingResp{Ok: false, DelayMs: -1, Error: "پروفایل DNS خالی است"})
	}
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return encode(pingResp{Ok: false, DelayMs: -1, Error: "خطا در خواندن JSON پروفایل DNS"})
	}
	tmpEng := &Engine{profile: prof, stopCh: make(chan struct{})}
	kind := resolveEffectiveDnsEngine(prof)

	if kind == "doh" {
		start := time.Now()
		q := buildDNSQueryPacket("cloudflare.com", 1)
		if _, err := tmpEng.resolveViaDoH(q); err != nil {
			return encode(pingResp{Ok: false, DelayMs: -1, Engine: "doh", Error: err.Error()})
		}
		return encode(pingResp{
			Ok:          true,
			DelayMs:     max(int64(1), time.Since(start).Milliseconds()),
			Engine:      "doh",
			Resolver:    strings.TrimSpace(prof.DnsDoHUrl),
			VerifiedCnt: 1,
		})
	}

	domain, keyBytes, keyHex, dErr := tmpEng.effectiveDnsDomainAndKey()
	if dErr != nil {
		return encode(pingResp{Ok: false, DelayMs: -1, Engine: kind, Error: dErr.Error()})
	}

	candidates := expandDnsResolverSpecs(prof.Resolvers)
	if len(candidates) == 0 && len(bundledIranianResolvers) > 0 {
		probe := scanDnsResolversStage1(bundledIranianResolvers, 48, "udp", 1000*time.Millisecond)
		for _, item := range probe {
			if item.Responding {
				candidates = append(candidates, item.Addr)
			}
			if len(candidates) >= 8 {
				break
			}
		}
		if len(candidates) == 0 {
			limit := min(8, len(bundledIranianResolvers))
			candidates = append(candidates, bundledIranianResolvers[:limit]...)
		}
	}

	if kind == "soar" || kind == "soar_ssh" {
		tcpMode := strings.ToLower(strings.TrimSpace(prof.DnsTcpMode))
		switch tcpMode {
		case "auto", "on", "only", "off":
		default:
			tcpMode = "auto"
		}
		maxQName := prof.DnsMaxQnameLen
		if maxQName <= 0 {
			maxQName = defaultDnsMaxQName
		}
		safeQName := prof.DnsSafeQName
		if safeQName <= 0 {
			safeQName = defaultDnsSafeQName
		}
		start := time.Now()
		vc, err := soar.NewClient(soar.Config{
			Zone:        domain,
			ServerKey:   ed25519.PublicKey(keyBytes),
			Resolvers:   candidates,
			TCP:         tcpMode,
			MaxStreams:  32,
			MaxInflight: 64,
			MaxAnswer:   prof.DnsMaxAnswer,
			SafeQName:   safeQName,
			MaxQName:    maxQName,
		})
		if err != nil {
			return encode(pingResp{Ok: false, DelayMs: -1, Engine: kind, Error: err.Error()})
		}
		defer vc.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		conn, pErr := vc.DialContext(ctx, "tcp", "1.1.1.1:443")
		if pErr != nil {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 6*time.Second)
			conn, pErr = vc.DialContext(ctx2, "tcp", "example.com:443")
			cancel2()
		}
		cancel()
		elapsed := max(int64(1), time.Since(start).Milliseconds())
		var bestRes string
		var bestRtt int64
		verifiedCnt := 0
		for _, ps := range vc.PathStats() {
			if ps.Verified && !ps.Suspended {
				verifiedCnt++
				ms := max(int64(1), ps.RTT.Milliseconds())
				if bestRtt == 0 || ms < bestRtt {
					bestRtt = ms
					bestRes = ps.Resolver
				}
			}
		}
		if pErr != nil && verifiedCnt == 0 {
			return encode(pingResp{Ok: false, DelayMs: -1, Engine: kind, Error: pErr.Error()})
		}
		if conn != nil {
			_ = conn.Close()
		}
		if bestRtt > 0 {
			elapsed = bestRtt
		}
		return encode(pingResp{
			Ok:          true,
			DelayMs:     elapsed,
			Engine:      kind,
			Resolver:    bestRes,
			VerifiedCnt: verifiedCnt,
		})
	}

	// VayDNS / DNSTT / NoizDNS
	tKind := strings.ToLower(strings.TrimSpace(prof.DnsTransport))
	if tKind == "doh" || tKind == "https" {
		candidates = []string{strings.TrimSpace(prof.DnsDoHUrl)}
	}
	maxTries := min(4, len(candidates))
	var lastErr error
	for i := 0; i < maxTries; i++ {
		resAddr := candidates[i]
		start := time.Now()
		tun, err := tmpEng.buildVaydnsTunnelForAddr(kind, domain, keyHex, resAddr)
		if err != nil {
			lastErr = err
			continue
		}
		elapsed := max(int64(1), time.Since(start).Milliseconds())
		_ = tun.Close()
		return encode(pingResp{
			Ok:          true,
			DelayMs:     elapsed,
			Engine:      kind,
			Resolver:    resAddr,
			VerifiedCnt: 1,
		})
	}
	errMsg := "پاسخی از سرور DNS دریافت نشد"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	return encode(pingResp{Ok: false, DelayMs: -1, Engine: kind, Error: errMsg})
}

func isValidDoHHttpStatus(code int) bool {
	return code == http.StatusOK || code == http.StatusNoContent
}

func ensureVaydnsRRTypeValid(rt string) bool {
	_, err := vaydnsmsg.ParseRecordType(rt)
	return err == nil
}
