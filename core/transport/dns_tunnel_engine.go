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
		pool := make([]string, 0, 2600)
		seenC := make(map[string]struct{}, 2600)
		for _, r := range bundledIranianResolvers {
			if _, ok := seenC[r]; !ok {
				seenC[r] = struct{}{}
				pool = append(pool, r)
			}
		}
		if discListMode == "app" || len(pool) < 1200 {
			for _, r := range bundledSlipnetResolvers {
				if _, ok := seenC[r]; !ok {
					seenC[r] = struct{}{}
					pool = append(pool, r)
					if len(pool) >= 2600 {
						break
					}
				}
			}
		}
		candidates = pool
	} else if len(resolvers) == 0 && len(bundledIranianResolvers) > 0 {
		limit := 64
		if len(bundledIranianResolvers) < limit {
			limit = len(bundledIranianResolvers)
		}
		resolvers = append([]string(nil), bundledIranianResolvers[:limit]...)
	}

	cfg := soar.Config{
		Zone:      zone,
		ServerKey: ed25519.PublicKey(keyBytes),
		Resolvers: resolvers,
		Discovery: soar.Discovery{
			Enabled:     discoveryEnabled,
			Country:     country,
			Candidates:  candidates,
			Want:        20,
			Concurrency: 20,
		},
		TCP:         tcpMode,
		MaxStreams:  defaultDnsSoarStreams,
		MaxInflight: defaultDnsSoarInflight,
		MaxAnswer:   e.profile.DnsMaxAnswer,
		SafeQName:   safeQName,
		MaxQName:    maxQName,
	}

	client, err := soar.NewClient(cfg)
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

	probeConn, pErr := client.DialContext(probeCtx, "tcp", "1.1.1.1:443")
	if pErr != nil && e.running.Load() && !e.stopping.Load() {
		// Retry once with example.com:443 in case 1.1.1.1:443 is blocked on exit
		probeCtx2, probeCancel2 := e.contextWithStopTimeout(12 * time.Second)
		probeConn, pErr = client.DialContext(probeCtx2, "tcp", "example.com:443")
		probeCancel2()
		if pErr != nil {
			e.markFailed("دست‌دهی با سرور Soar انجام نشد (ریزالور سالم یا دامنه/کلید عمومی را بررسی کنید): "+pErr.Error(), "خطای اتصال Soar")
			return
		}
	} else if pErr != nil {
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
			// Pre-select responsive Iranian resolvers from bundled list
			probe := scanDnsResolversStage1(bundledIranianResolvers, 80, "udp", 1200*time.Millisecond)
			for _, p := range probe {
				if p.Responding {
					candidates = append(candidates, p.Addr)
				}
				if len(candidates) >= 12 {
					break
				}
			}
			if len(candidates) == 0 && len(bundledIranianResolvers) > 0 {
				limit := 8
				if len(bundledIranianResolvers) < limit {
					limit = len(bundledIranianResolvers)
				}
				candidates = append([]string(nil), bundledIranianResolvers[:limit]...)
			}
		} else if len(candidates) > 4 {
			// Sort user-provided resolvers by stage-1 speed while keeping all in fallback queue
			probe := scanDnsResolversStage1(candidates, 24, "udp", 1100*time.Millisecond)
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
	if maxTries > 10 {
		maxTries = 10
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

		// Verify SOCKS5 forwarding over stream works cleanly
		verifyConn, vErr := openSocks5TargetOverVaydns(tun, sess.socksUser, sess.socksPass, "1.1.1.1:443")
		if vErr == nil {
			_ = verifyConn.Close()
			e.setDnsTunnel(sess)
			e.dnsReady.Store(true)
			e.markConnected(fmt.Sprintf("تانل کامل %s متصل (%s)", label, resAddr), true)
			e.triggerCountryProbeAsync()
			return
		}
		// Fallback check: perhaps server only allows DNS port or example.com:443
		verifyConn2, vErr2 := openSocks5TargetOverVaydns(tun, sess.socksUser, sess.socksPass, "example.com:443")
		if vErr2 == nil {
			_ = verifyConn2.Close()
			e.setDnsTunnel(sess)
			e.dnsReady.Store(true)
			e.markConnected(fmt.Sprintf("تانل کامل %s متصل (%s)", label, resAddr), true)
			e.triggerCountryProbeAsync()
			return
		}
		_ = tun.Close()
		lastErr = vErr2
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
	conn, err := e.dialDnsTunnelTarget(ctx, "1.1.1.1:53")
	if err != nil {
		conn, err = e.dialDnsTunnelTarget(ctx, "8.8.8.8:53")
		if err != nil {
			return nil, err
		}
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

func probePlainDnsResolver(addr string, mode string, timeout time.Duration) dnsResolverProbeItem {
	query := buildDNSQueryPacket("example.com", 1)
	if mode != "tcp" {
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
	if mode == "tcp" || mode == "auto" {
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
	dnsScanActive   atomic.Bool
	dnsScanStage    atomic.Value
	dnsScanTotal    atomic.Int64
	dnsScanTested   atomic.Int64
	dnsScanHealthy  atomic.Int64
	dnsScanVerified atomic.Int64
)

// GetDnsScanProgressJSON returns real-time progress for an in-flight or completed DNS resolver scan.
func GetDnsScanProgressJSON() string {
	stage, _ := dnsScanStage.Load().(string)
	if stage == "" {
		stage = "idle"
	}
	b, _ := json.Marshal(struct {
		Active   bool   `json:"active"`
		Stage    string `json:"stage"`
		Total    int64  `json:"total"`
		Tested   int64  `json:"tested"`
		Healthy  int64  `json:"healthy"`
		Verified int64  `json:"verified"`
	}{
		Active:   dnsScanActive.Load(),
		Stage:    stage,
		Total:    dnsScanTotal.Load(),
		Tested:   dnsScanTested.Load(),
		Healthy:  dnsScanHealthy.Load(),
		Verified: dnsScanVerified.Load(),
	})
	return string(b)
}

func scanDnsResolversStage1(candidates []string, limit int, mode string, timeout time.Duration) []dnsResolverProbeItem {
	return scanDnsResolversStage1Tracked(candidates, limit, mode, timeout, false)
}

func scanDnsResolversStage1Tracked(candidates []string, limit int, mode string, timeout time.Duration, trackProgress bool) []dnsResolverProbeItem {
	if limit > 0 && len(candidates) > limit {
		candidates = candidates[:limit]
	}
	if len(candidates) == 0 {
		return nil
	}
	if trackProgress {
		dnsScanTotal.Store(int64(len(candidates)))
		dnsScanTested.Store(0)
		dnsScanHealthy.Store(0)
	}
	workers := 36
	if len(candidates) < workers {
		workers = len(candidates)
	}
	var idx atomic.Int64
	var mu sync.Mutex
	out := make([]dnsResolverProbeItem, 0, len(candidates))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= len(candidates) {
					return
				}
				res := probePlainDnsResolver(candidates[i], mode, timeout)
				if trackProgress {
					dnsScanTested.Add(1)
				}
				if res.Responding {
					if trackProgress {
						dnsScanHealthy.Add(1)
					}
					mu.Lock()
					out = append(out, res)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		return out[i].RTTMs < out[j].RTTMs
	})
	return out
}

// ScanDnsResolversJSON probes Iranian/custom DNS resolvers for Stage-1 UDP/TCP reachability
// and optional Stage-2 authenticated Soar handshake vetting when domain + pubkey are present.
func ScanDnsResolversJSON(profileJSON string) string {
	type scanResp struct {
		Ok          bool                   `json:"ok"`
		TotalTested int                    `json:"total_tested"`
		Stage1Ok    int                    `json:"stage1_ok"`
		VerifiedCnt int                    `json:"verified_count"`
		Resolvers   []dnsResolverProbeItem `json:"resolvers"`
		Error       string                 `json:"error,omitempty"`
	}
	encode := func(r scanResp) string {
		b, _ := json.Marshal(r)
		return string(b)
	}
	dnsScanActive.Store(true)
	dnsScanStage.Store("preparing")
	dnsScanTotal.Store(0)
	dnsScanTested.Store(0)
	dnsScanHealthy.Store(0)
	dnsScanVerified.Store(0)
	defer func() {
		_ = recover()
		dnsScanActive.Store(false)
		dnsScanStage.Store("done")
	}()

	var prof ClientProfile
	if strings.TrimSpace(profileJSON) != "" {
		_ = json.Unmarshal([]byte(profileJSON), &prof)
	}

	pool := make([]string, 0, 1400)
	seen := make(map[string]struct{}, 1400)
	discMode := strings.ToLower(strings.TrimSpace(prof.DnsDiscoveryList))
	if (discMode == "custom" || strings.TrimSpace(prof.DnsDiscoveryCustom) != "") && strings.TrimSpace(prof.DnsDiscoveryCustom) != "" {
		for _, r := range expandDnsResolverSpecs([]string{prof.DnsDiscoveryCustom}) {
			if _, ok := seen[r]; !ok {
				seen[r] = struct{}{}
				pool = append(pool, r)
			}
		}
	}
	for _, r := range expandDnsResolverSpecs(prof.Resolvers) {
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			pool = append(pool, r)
		}
	}
	if discMode != "single" {
		for _, r := range bundledIranianResolvers {
			if len(pool) >= 750 {
				break
			}
			if _, ok := seen[r]; !ok {
				seen[r] = struct{}{}
				pool = append(pool, r)
			}
		}
		targetCap := 950
		if discMode == "app" {
			targetCap = 1350
		}
		for _, r := range bundledSlipnetResolvers {
			if len(pool) >= targetCap {
				break
			}
			if _, ok := seen[r]; !ok {
				seen[r] = struct{}{}
				pool = append(pool, r)
			}
		}
	}
	if len(pool) == 0 {
		return encode(scanResp{Ok: false, Error: "لیست ریزالور خالی است"})
	}

	tcpMode := strings.ToLower(strings.TrimSpace(prof.DnsTcpMode))
	if tcpMode == "" {
		tcpMode = "auto"
	}
	dnsScanStage.Store("probing")
	stage1 := scanDnsResolversStage1Tracked(pool, len(pool), tcpMode, 1200*time.Millisecond, true)
	if len(stage1) == 0 {
		return encode(scanResp{
			Ok:          false,
			TotalTested: len(pool),
			Error:       "هیچ ریزالور پاسخگویی یافت نشد؛ اتصال شبکه یا لیست را بررسی کنید.",
		})
	}

	// Stage 2: If Soar zone & pubkey are provided, cryptographically verify top 40 responders
	verifiedMap := make(map[string]int64)
	zone := strings.TrimSuffix(strings.TrimSpace(prof.DnsDomain), ".")
	if zone != "" && strings.TrimSpace(prof.DnsPubKey) != "" {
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
					ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
					if conn, dErr := vc.DialContext(ctx, "tcp", "example.com:443"); dErr == nil {
						_ = conn.Close()
					}
					cancel()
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
	stage1OkCount := len(stage1)
	if len(stage1) > 120 {
		stage1 = stage1[:120]
	}

	return encode(scanResp{
		Ok:          true,
		TotalTested: len(pool),
		Stage1Ok:    stage1OkCount,
		VerifiedCnt: len(verifiedMap),
		Resolvers:   stage1,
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
