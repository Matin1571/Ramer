package transport

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type torWireDnsCacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

var (
	torWireDnsMu       sync.Mutex
	torWireDnsCache    = make(map[string]torWireDnsCacheEntry)
	torBootstrapProgRe = regexp.MustCompile(`PROGRESS=(\d+)`)
	torBootstrapSumRe  = regexp.MustCompile(`SUMMARY="([^"]*)"`)
)

func isTorMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "tor" || m == "onion" || m == "tor-aether"
}

func (p ClientProfile) isTorViaAether() bool {
	if p.TorViaAether == nil {
		return true
	}
	return *p.TorViaAether
}

func (e *Engine) getTorSocksAddr() string {
	v, _ := e.torSocksAddr.Load().(string)
	return strings.TrimSpace(v)
}

func (e *Engine) getTorUpstreamSocksAddr() string {
	v, _ := e.torUpstreamSocks.Load().(string)
	return strings.TrimSpace(v)
}

// queryTorBootstrap queries Tor's local ControlPort for bootstrap progress (0..100),
// authenticating with Tor's app-private 32-byte cookie file when available.
func queryTorBootstrap(controlAddr, cookiePath string) (int, string, error) {
	conn, err := net.DialTimeout("tcp", controlAddr, 1200*time.Millisecond)
	if err != nil {
		return -1, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1800 * time.Millisecond))

	authCmd := "AUTHENTICATE \"\"\r\n"
	if cp := strings.TrimSpace(cookiePath); cp != "" {
		raw, rErr := os.ReadFile(cp)
		if rErr != nil || len(raw) != 32 {
			return -1, "", errors.New("tor control cookie not ready")
		}
		authCmd = "AUTHENTICATE " + hex.EncodeToString(raw) + "\r\n"
	}

	if _, err := io.WriteString(conn, authCmd+"GETINFO status/bootstrap-phase\r\nQUIT\r\n"); err != nil {
		return -1, "", err
	}
	br := bufio.NewReader(conn)
	prog := -1
	summary := ""
	for {
		line, rErr := br.ReadString('\n')
		if len(line) > 0 {
			if strings.Contains(line, "status/bootstrap-phase=") {
				if m := torBootstrapProgRe.FindStringSubmatch(line); len(m) == 2 {
					if v, cErr := strconv.Atoi(m[1]); cErr == nil {
						prog = v
					}
				}
				if m := torBootstrapSumRe.FindStringSubmatch(line); len(m) == 2 {
					summary = m[1]
				}
			}
			if strings.HasPrefix(line, "250 OK") && prog >= 0 {
				break
			}
			if strings.HasPrefix(line, "515 ") || strings.HasPrefix(line, "510 ") || strings.HasPrefix(line, "551 ") {
				return -1, "", errors.New(strings.TrimSpace(line))
			}
		}
		if rErr != nil {
			break
		}
	}
	if prog < 0 {
		return -1, "", errors.New("tor control status unavailable")
	}
	return prog, summary, nil
}

func isValidIsoCountry(code string) bool {
	cc := strings.ToUpper(strings.TrimSpace(code))
	if len(cc) != 2 {
		return false
	}
	if cc == "XX" || cc == "A1" || cc == "A2" || cc == "O1" {
		return false
	}
	return cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z'
}

func extractTorExitFingerprintFromCircuitStatus(body string) string {
	var fallback string
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.Contains(line, " BUILT ") {
			continue
		}
		if strings.Contains(line, "PURPOSE=HS_") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		pathToken := parts[2]
		hops := strings.Split(pathToken, ",")
		if len(hops) < 2 {
			continue
		}
		lastHop := strings.TrimSpace(hops[len(hops)-1])
		if !strings.HasPrefix(lastHop, "$") {
			continue
		}
		fp := strings.TrimPrefix(lastHop, "$")
		if idx := strings.IndexAny(fp, "~="); idx > 0 {
			fp = fp[:idx]
		}
		fp = strings.ToUpper(strings.TrimSpace(fp))
		if len(fp) < 16 {
			continue
		}
		if strings.Contains(line, "PURPOSE=GENERAL") && len(hops) >= 3 {
			return fp
		}
		if fallback == "" && len(hops) >= 3 {
			fallback = fp
		}
	}
	return fallback
}

func extractTorRouterIPv4FromNs(body string) string {
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "r ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 7 {
			ipStr := strings.TrimSpace(fields[6])
			if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
				return ip.String()
			}
		}
	}
	return ""
}

func parseTorIpToCountry(line string) string {
	const prefix = "ip-to-country/"
	idx := strings.Index(line, prefix)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(prefix):]
	eq := strings.IndexByte(rest, '=')
	if eq < 0 || eq+1 >= len(rest) {
		return ""
	}
	val := strings.ToUpper(strings.TrimSpace(rest[eq+1:]))
	if isValidIsoCountry(val) {
		return val
	}
	return ""
}

func sendTorControlGetInfo(br *bufio.Reader, conn net.Conn, key string) (string, error) {
	if _, err := io.WriteString(conn, "GETINFO "+key+"\r\n"); err != nil {
		return "", err
	}
	var out strings.Builder
	for {
		line, rErr := br.ReadString('\n')
		if len(line) > 0 {
			if strings.HasPrefix(line, "250 OK") {
				break
			}
			if strings.HasPrefix(line, "5") {
				return "", errors.New(strings.TrimSpace(line))
			}
			out.WriteString(line)
		}
		if rErr != nil {
			if out.Len() > 0 {
				break
			}
			return "", rErr
		}
	}
	return out.String(), nil
}

// queryTorExitCountryFromControl resolves the actual active exit relay's 2-letter ISO country code
// directly from Tor's local ControlPort + geoip database (0 external network calls, immune to CDN blocks).
func queryTorExitCountryFromControl(controlAddr, cookiePath string) string {
	conn, err := net.DialTimeout("tcp", controlAddr, 1200*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	authCmd := "AUTHENTICATE \"\"\r\n"
	if cp := strings.TrimSpace(cookiePath); cp != "" {
		raw, rErr := os.ReadFile(cp)
		if rErr != nil || len(raw) != 32 {
			return ""
		}
		authCmd = "AUTHENTICATE " + hex.EncodeToString(raw) + "\r\n"
	}
	if _, err := io.WriteString(conn, authCmd); err != nil {
		return ""
	}
	br := bufio.NewReader(conn)
	authLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(authLine, "250") {
		return ""
	}

	circBody, err := sendTorControlGetInfo(br, conn, "circuit-status")
	if err != nil {
		return ""
	}
	fp := extractTorExitFingerprintFromCircuitStatus(circBody)
	if fp == "" {
		return ""
	}
	nsBody, err := sendTorControlGetInfo(br, conn, "ns/id/"+fp)
	if err != nil {
		return ""
	}
	ip := extractTorRouterIPv4FromNs(nsBody)
	if ip == "" {
		return ""
	}
	ccBody, err := sendTorControlGetInfo(br, conn, "ip-to-country/"+ip)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(ccBody, "\n") {
		if cc := parseTorIpToCountry(line); cc != "" {
			return cc
		}
	}
	return ""
}

// startTorSession connects Tor directly OR chained over Aether (Aether -> Tor, default ON).
// Go handles Stage 1 Aether upstream (if enabled), exposes "tor_upstream_socks" in GetStatsJSON()
// for Android's bundled libtor.so process, polls Tor ControlPort for real 0..100% bootstrap progress,
// and marks the tunnel connected once Tor SOCKS5 is actually ready.
func (e *Engine) startTorSession() {
	defer func() { _ = recover() }()
	timeout := e.timeoutSec
	if timeout < 90 {
		// Tor bootstrap (especially chained over Aether on filtered networks) needs generous room.
		timeout = 150
	}
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	viaAether := e.profile.isTorViaAether()

	socksPort := e.profile.TorSocksPort
	if socksPort <= 0 || socksPort > 65535 {
		socksPort = 19050
	}
	ctrlPort := e.profile.TorControlPort
	if ctrlPort <= 0 || ctrlPort > 65535 {
		ctrlPort = 19051
	}
	socksAddr := fmt.Sprintf("127.0.0.1:%d", socksPort)
	ctrlAddr := fmt.Sprintf("127.0.0.1:%d", ctrlPort)
	e.torSocksAddr.Store(socksAddr)

	if viaAether {
		e.torUpstreamSocks.Store("")
		e.activeTransport.Store("مرحله ۱/۲ (Aether ← Tor): در حال اتصال اولیه به هسته Aether...")
		aetherDeadline := deadline
		if maxFirst := time.Now().Add(75 * time.Second); maxFirst.Before(aetherDeadline) {
			aetherDeadline = maxFirst
		}
		ap, _, aErr := e.startAetherUpstreamForPsiphon(aetherDeadline)
		if aErr != nil {
			if e.running.Load() {
				e.markFailed(
					"اتصال مرحله اول (Aether) برقرار نشد: "+aErr.Error()+" (می‌توانید در بخش کانفیگ Tor گزینه اتصال از طریق Aether را خاموش کنید)",
					"خطای مرحله اول Aether",
				)
			}
			return
		}
		e.torUpstreamSocks.Store(ap.String())
		e.activeTransport.Store("مرحله ۲/۲ (Aether ← Tor): Aether متصل شد · در حال راه‌اندازی هسته Tor...")
	} else {
		e.torUpstreamSocks.Store("direct")
		e.activeTransport.Store("Tor مستقیم: در حال راه‌اندازی هسته Tor...")
	}

	// Ensure Android has plenty of time to spawn libtor.so and finish bootstrapping.
	if time.Until(deadline) < 75*time.Second {
		deadline = time.Now().Add(75 * time.Second)
	}

	lastProg := -1
	socksOpen := false
	for e.running.Load() && !e.stopping.Load() && time.Now().Before(deadline) {
		prog, summary, cErr := queryTorBootstrap(ctrlAddr, e.profile.TorCookiePath)
		if cErr == nil && prog >= 0 {
			if prog != lastProg {
				lastProg = prog
				prefix := "Tor مستقیم"
				if viaAether {
					prefix = "مرحله ۲/۲ (Aether ← Tor)"
				}
				if summary != "" {
					e.activeTransport.Store(fmt.Sprintf("%s: راه‌اندازی شبکه تور %d%% (%s)", prefix, prog, summary))
				} else {
					e.activeTransport.Store(fmt.Sprintf("%s: راه‌اندازی شبکه تور %d%%", prefix, prog))
				}
			}
			if prog >= 100 {
				if conn, dErr := net.DialTimeout("tcp", socksAddr, 1200*time.Millisecond); dErr == nil {
					_ = conn.Close()
					socksOpen = true
					break
				}
			}
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(350 * time.Millisecond):
		}
	}

	if !e.running.Load() || e.stopping.Load() {
		return
	}
	if !socksOpen {
		if viaAether {
			e.markFailed(
				fmt.Sprintf("هسته Tor از طریق Aether نتوانست به ۱۰۰٪ برسد (آخرین وضعیت: %d%%). یک‌بار دیگر تلاش کنید یا گزینه «اتصال از طریق Aether» را خاموش کرده و از پل‌های Tor استفاده کنید.", maxInt(0, lastProg)),
				"تایم‌اوت راه‌اندازی Tor",
			)
		} else {
			e.markFailed(
				fmt.Sprintf("اتصال مستقیم Tor برقرار نشد (آخرین وضعیت: %d%%). گزینه «اتصال از طریق Aether» را روشن کنید یا پل Tor وارد کنید.", maxInt(0, lastProg)),
				"تایم‌اوت راه‌اندازی Tor",
			)
		}
		return
	}

	ccLabel := strings.ToUpper(strings.TrimSpace(e.profile.TorExitCountry))
	if isValidIsoCountry(ccLabel) {
		e.activeCountry.Store(ccLabel)
	} else if liveCc := queryTorExitCountryFromControl(ctrlAddr, e.profile.TorCookiePath); liveCc != "" {
		e.activeCountry.Store(liveCc)
	}
	e.torReady.Store(true)
	statusMsg := "Tor مستقیم متصل شد (رایگان)"
	if viaAether {
		if isValidIsoCountry(ccLabel) {
			statusMsg = fmt.Sprintf("Aether ← Tor متصل شد (خروجی: %s)", ccLabel)
		} else {
			statusMsg = "Aether ← Tor متصل شد (رایگان · ضد سانسور)"
		}
	} else if isValidIsoCountry(ccLabel) {
		statusMsg = fmt.Sprintf("Tor مستقیم متصل شد (خروجی: %s)", ccLabel)
	}
	e.activeWarpEP.Store(socksAddr)
	e.markConnected(statusMsg, false)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (e *Engine) handleTorStream(clientConn net.Conn, targetAddr string) {
	if !e.torReady.Load() {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	sAddr := e.getTorSocksAddr()
	if sAddr == "" {
		replySocks5Outcome(clientConn, 0x05)
		return
	}
	upstream, err := dialViaSocks5(sAddr, targetAddr, 25*time.Second)
	if err != nil {
		replySocks5Outcome(clientConn, 0x04)
		return
	}
	defer upstream.Close()
	replySocks5Outcome(clientConn, 0x00)
	if fErr := flushPeekedToRemote(clientConn, upstream); fErr != nil {
		return
	}
	e.pipeBidirectional(clientConn, upstream)
}

// resolveTorTunneledDNS resolves raw UDP:53 queries strictly inside Tor via RFC 1035 DNS-over-TCP,
// honoring Custom DNS and AI Unlock DNS settings while avoiding any ISP DNS leaks.
func (e *Engine) resolveTorTunneledDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	if !e.torReady.Load() {
		return nil, errors.New("tor tunnel not ready")
	}
	socksAddr := e.getTorSocksAddr()
	if socksAddr == "" {
		return nil, errors.New("tor socks unavailable")
	}

	qKey := dnsWireQuestionKey(query)
	if qKey != "" {
		torWireDnsMu.Lock()
		ent, ok := torWireDnsCache[qKey]
		torWireDnsMu.Unlock()
		if ok && time.Now().Before(ent.expiresAt) && len(ent.resp) >= 12 {
			cloned := append([]byte(nil), ent.resp...)
			cloned[0] = query[0]
			cloned[1] = query[1]
			return cloned, nil
		}
	}

	resolvers := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	qDom := extractDNSQueryDomain(query)
	var priority []string
	if e.profile.AiUnlockEnabled && isAiUnlockDomain(qDom) && strings.TrimSpace(e.profile.AiUnlockDns) != "" {
		aIPs, _ := parseCustomDnsSpec(e.profile.AiUnlockDns)
		for _, ip := range aIPs {
			priority = append(priority, net.JoinHostPort(ip, "53"))
		}
	} else if e.profile.CustomDnsEnabled && strings.TrimSpace(e.profile.CustomDns) != "" {
		cIPs, _ := parseCustomDnsSpec(e.profile.CustomDns)
		for _, ip := range cIPs {
			priority = append(priority, net.JoinHostPort(ip, "53"))
		}
	}
	if len(priority) > 0 {
		resolvers = appendUniqueStrings(priority, resolvers)
	}

	tcpPkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpPkt[:2], uint16(len(query)))
	copy(tcpPkt[2:], query)

	var lastErr error
	for _, rAddr := range resolvers {
		if !e.running.Load() || e.stopping.Load() {
			break
		}
		c, dErr := dialViaSocks5(socksAddr, rAddr, 8*time.Second)
		if dErr != nil || c == nil {
			lastErr = dErr
			continue
		}
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, wErr := c.Write(tcpPkt); wErr != nil {
			_ = c.Close()
			lastErr = wErr
			continue
		}
		var lenBuf [2]byte
		if _, rErr := io.ReadFull(c, lenBuf[:]); rErr != nil {
			_ = c.Close()
			lastErr = rErr
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 4096 {
			_ = c.Close()
			lastErr = errors.New("invalid tor dns response length")
			continue
		}
		respBuf := make([]byte, respLen)
		if _, rErr := io.ReadFull(c, respBuf); rErr != nil {
			_ = c.Close()
			lastErr = rErr
			continue
		}
		_ = c.Close()
		if dnsWireHasSinkholeIP(respBuf) {
			lastErr = errors.New("dns sinkhole rejected")
			continue
		}
		if qKey != "" {
			torWireDnsMu.Lock()
			if len(torWireDnsCache) > 512 {
				torWireDnsCache = make(map[string]torWireDnsCacheEntry)
			}
			torWireDnsCache[qKey] = torWireDnsCacheEntry{
				resp:      append([]byte(nil), respBuf...),
				expiresAt: time.Now().Add(60 * time.Second),
			}
			torWireDnsMu.Unlock()
		}
		return respBuf, nil
	}
	if lastErr == nil {
		lastErr = errors.New("tor tunneled dns failed")
	}
	return nil, lastErr
}
