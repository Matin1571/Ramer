package transport

import (
	"bytes"
	"context"
	"crypto/cipher"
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
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xjasonlyu/tun2socks/v2/engine"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ClientProfile represents a parsed Ramer JSON configuration exported from Android or the web workbench.
type ClientProfile struct {
	Mode              string   `json:"mode"`
	Regime            string   `json:"regime"`
	Endpoint          string   `json:"endpoint"`
	Sni               string   `json:"sni"`
	SharedSecret      string   `json:"shared_secret"`
	MaxQPS            int      `json:"max_qps_per_resolver"`
	Resolvers         []string `json:"resolvers"`
	DomesticSuffixes  []string `json:"domestic_suffixes"`
	EnforceE2E        bool     `json:"enforce_e2e_encryption"`
	AntiAmpLock       bool     `json:"anti_amplification_lock"`
	LocalSocksAddr    string   `json:"local_socks_addr"`
	FragmentSize      int      `json:"fragment_size"`
	WarpPrivateKey    string   `json:"warp_private_key"`
	WarpPeerPublicKey string   `json:"warp_peer_public_key"`
	WarpLocalIP       string   `json:"warp_local_ip"`
	WarpReserved      []int    `json:"warp_reserved"`
	WarpJunkCount     int      `json:"warp_junk_count"`
	WarpFallbacks     []string `json:"warp_fallbacks"`
	ProxyUuid         string   `json:"proxy_uuid"`
	ProxyPassword     string   `json:"proxy_password"`
	ProxyNetwork      string   `json:"proxy_network"`
	ProxyPath         string   `json:"proxy_path"`
	ProxySecurity     string   `json:"proxy_security"`
}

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

const defaultWarpPeerPubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

var defaultWarpFallbackEndpoints = []string{
	"162.159.192.1:2408",
	"188.114.97.3:894",
	"162.159.193.1:500",
	"162.159.195.1:4500",
	"188.114.96.12:1701",
	"162.159.192.8:859",
}

var (
	activeMu     sync.Mutex
	activeEngine *Engine
)

// Engine runs TUN packet processing (tun2socks), obfuscated WireGuard/WARP netstack, VLESS/Trojan, DoH DNS, and TLS fragmentation.
type Engine struct {
	running         atomic.Bool
	tunFd           atomic.Int64
	profile         ClientProfile
	aead            cipher.AEAD
	listener        net.Listener
	httpClient      *http.Client
	wgDevice        *device.Device
	wgNet           *netstack.Net
	warpReady       atomic.Bool
	activeTransport atomic.Value
	stopCh          chan struct{}
	bytesUp         atomic.Int64
	bytesDown       atomic.Int64
	tunActive       bool
}

// GenerateX25519KeyPair produces a genuine RFC 7748 Curve25519 private/public keypair in base64.
func GenerateX25519KeyPair() (string, string, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// RegisterWarpAccountJSON enrolls a free Cloudflare WARP WireGuard keypair using TLS-fragmented HTTP.
func RegisterWarpAccountJSON() string {
	acct := registerWarpAccount()
	raw, err := json.Marshal(acct)
	if err != nil {
		return `{"registration_ok":false,"status_note":"marshal error"}`
	}
	return string(raw)
}

func registerWarpAccount() WarpAccountInfo {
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

	client := newCleanCloudflareHTTPClient(5)
	endpoints := []string{
		"https://api.cloudflareclient.com/v0a2158/reg",
		"https://162.159.135.42/v0a2158/reg",
	}

	for _, ep := range endpoints {
		req, reqErr := http.NewRequest("POST", ep, bytes.NewReader(reqBody))
		if reqErr != nil {
			continue
		}
		if strings.Contains(ep, "162.159.135.42") {
			req.Host = "api.cloudflareclient.com"
		}
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("User-Agent", "okhttp/3.12.1")

		resp, doErr := client.Do(req)
		if doErr != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
			continue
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
			continue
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

		return WarpAccountInfo{
			DeviceID:       parsed.ID,
			PrivateKey:     privB64,
			PublicKey:      pubB64,
			PeerPublicKey:  peerKey,
			IPv4:           v4,
			IPv6:           v6,
			Reserved:       reserved,
			RegistrationOk: true,
			StatusNote:     "ثبت‌نام زنده WARP (با Client-ID و کلید واقعی X25519) روی سرور کلودفلر انجام شد.",
		}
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
		StatusNote:     "API ثبت‌نام کلودفلر پاسخ نداد؛ کلید واقعی X25519 آفلاین ساخته شد و مسیر TLS-Desync آماده است.",
	}
}

// DeriveAEAD derives a shared ChaCha20-Poly1305 AEAD cipher from the session secret.
func DeriveAEAD(secret string) (cipher.AEAD, error) {
	sum := sha256.Sum256([]byte("ramer-e2e-v1:" + secret))
	return chacha20poly1305.New(sum[:])
}

// UnsealPacket verifies and decrypts a framed ChaCha20-Poly1305 packet.
func UnsealPacket(aead cipher.AEAD, packet []byte) ([]byte, error) {
	nonceSize := aead.NonceSize()
	minLen := nonceSize + aead.Overhead()
	if len(packet) < minLen {
		return nil, errors.New("packet too short")
	}
	return aead.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
}

// fragmentingConn splits the initial TLS ClientHello TCP write into small slices with jitter to evade SNI DPI.
type fragmentingConn struct {
	net.Conn
	fragSize int
	doneOnce sync.Once
}

func (c *fragmentingConn) Write(p []byte) (int, error) {
	didFrag := false
	var fragErr error
	var fragWritten int

	c.doneOnce.Do(func() {
		if c.fragSize > 0 && len(p) > c.fragSize && len(p) >= 3 && p[0] == 0x16 && p[1] == 0x03 {
			didFrag = true
			if tcpConn, ok := c.Conn.(*net.TCPConn); ok {
				_ = tcpConn.SetNoDelay(true)
			}
			for off := 0; off < len(p); {
				end := off + c.fragSize
				if end > len(p) {
					end = len(p)
				}
				n, err := c.Conn.Write(p[off:end])
				fragWritten += n
				if err != nil {
					fragErr = err
					return
				}
				off = end
				if off < len(p) {
					time.Sleep(5 * time.Millisecond)
				}
			}
		}
	})
	if didFrag {
		return fragWritten, fragErr
	}
	return c.Conn.Write(p)
}

func newCleanCloudflareHTTPClient(fragSize int) *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &fragmentingConn{Conn: conn, fragSize: fragSize}, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         "api.cloudflareclient.com",
			InsecureSkipVerify: false,
		},
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func newFragmentedHTTPClient(fragSize int) *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &fragmentingConn{Conn: conn, fragSize: fragSize}, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "cloudflare-dns.com",
		},
	}
	return &http.Client{Transport: tr, Timeout: 4 * time.Second}
}

// warpChaosBind wraps wireguard-go conn.Bind to inject anti-DPI UDP junk packets before handshakes
// and populate Cloudflare WARP's 3-byte client_id reserved field inside WireGuard headers.
type warpChaosBind struct {
	inner     conn.Bind
	reserved  [3]byte
	junkCount int
}

func (b *warpChaosBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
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
	return b.inner.Close()
}

func (b *warpChaosBind) SetMark(mark uint32) error {
	return b.inner.SetMark(mark)
}

func (b *warpChaosBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *warpChaosBind) BatchSize() int {
	return b.inner.BatchSize()
}

func (b *warpChaosBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep == nil || len(bufs) == 0 {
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
		for k := 0; k < b.junkCount; k++ {
			var szBuf [1]byte
			_, _ = rand.Read(szBuf[:])
			sz := 44 + int(szBuf[0]%72)
			junk := make([]byte, sz)
			_, _ = rand.Read(junk)
			// Ensure first byte never mimics WG packet types 0x01..0x04
			junk[0] = 0x42 + (junk[0] % 0x3b)
			_ = b.inner.Send([][]byte{junk}, ep)
			time.Sleep(2 * time.Millisecond)
		}
	}

	hasReserved := (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0
	if !hasReserved {
		return b.inner.Send(bufs, ep)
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
	return b.inner.Send(outBufs, ep)
}

func StartTunnel(tunFd int64, profileJSON string) error {
	activeMu.Lock()
	defer activeMu.Unlock()

	if activeEngine != nil {
		activeEngine.Stop()
		activeEngine = nil
	}

	var prof ClientProfile
	if strings.TrimSpace(profileJSON) != "" {
		if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
			return fmt.Errorf("invalid profile json: %w", err)
		}
	}
	if prof.MaxQPS <= 0 || prof.MaxQPS > 15 {
		prof.MaxQPS = 8
	}
	if prof.LocalSocksAddr == "" {
		prof.LocalSocksAddr = "127.0.0.1:10808"
	}
	if prof.SharedSecret == "" {
		prof.SharedSecret = "ramer-default-session-key"
	}
	if prof.FragmentSize <= 0 || prof.FragmentSize > 64 {
		prof.FragmentSize = 5
	}
	if prof.WarpJunkCount <= 0 || prof.WarpJunkCount > 12 {
		prof.WarpJunkCount = 5
	}
	if len(prof.DomesticSuffixes) == 0 {
		prof.DomesticSuffixes = []string{".ir", ".shaparak.ir", ".gov.ir"}
	}
	if prof.Mode == "" {
		prof.Mode = "warp"
	}

	aead, err := DeriveAEAD(prof.SharedSecret)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", prof.LocalSocksAddr)
	if err != nil {
		return fmt.Errorf("socks listener failed: %w", err)
	}

	eng := &Engine{
		profile:    prof,
		aead:       aead,
		listener:   ln,
		httpClient: newFragmentedHTTPClient(prof.FragmentSize),
		stopCh:     make(chan struct{}),
	}
	eng.tunFd.Store(tunFd)
	eng.activeTransport.Store("در حال برقراری...")
	eng.running.Store(true)
	activeEngine = eng

	if prof.Mode == "warp" || prof.WarpPrivateKey != "" {
		go eng.startWarpSession()
	} else {
		eng.activeTransport.Store(strings.ToUpper(prof.Mode))
	}

	go eng.serveSocksLoop()

	if tunFd > 0 {
		key := &engine.Key{
			Device:   fmt.Sprintf("fd://%d", tunFd),
			Proxy:    "socks5://" + prof.LocalSocksAddr,
			MTU:      1280,
			LogLevel: "warn",
		}
		engine.Insert(key)
		engine.Start()
		eng.tunActive = true
	}

	return nil
}

func (e *Engine) startWarpSession() {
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

	// Ensure valid Curve25519 private key & Cloudflare client_id registration if missing
	if privB64 == "" || (reservedBytes[0]|reservedBytes[1]|reservedBytes[2]) == 0 {
		acct := registerWarpAccount()
		if privB64 == "" && acct.PrivateKey != "" {
			privB64 = acct.PrivateKey
		}
		if peerPubB64 == "" && acct.PeerPublicKey != "" {
			peerPubB64 = acct.PeerPublicKey
		}
		if len(acct.Reserved) >= 3 && (reservedBytes[0]|reservedBytes[1]|reservedBytes[2]) == 0 {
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
		e.activeTransport.Store("TLS-Desync (کلید نامعتبر · مسیر جایگزین)")
		return
	}

	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		1280,
	)
	if err != nil {
		e.activeTransport.Store("TLS-Desync (خطای Netstack)")
		return
	}

	bind := &warpChaosBind{
		inner:     conn.NewDefaultBind(),
		reserved:  reservedBytes,
		junkCount: e.profile.WarpJunkCount,
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	candidates := make([]string, 0, len(defaultWarpFallbackEndpoints)+1)
	if ep := normalizeWarpEndpoint(e.profile.Endpoint); ep != "" {
		candidates = append(candidates, ep)
	}
	for _, fb := range e.profile.WarpFallbacks {
		if nep := normalizeWarpEndpoint(fb); nep != "" {
			candidates = append(candidates, nep)
		}
	}
	for _, def := range defaultWarpFallbackEndpoints {
		candidates = append(candidates, def)
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)

	firstEp := candidates[0]
	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n",
		privHex,
		peerHex,
		firstEp,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		e.activeTransport.Store("TLS-Desync (خطای IPC)")
		return
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		e.activeTransport.Store("TLS-Desync (مسیر جایگزین)")
		return
	}

	activeMu.Lock()
	if !e.running.Load() {
		activeMu.Unlock()
		dev.Close()
		return
	}
	e.wgDevice = dev
	e.wgNet = tnet
	activeMu.Unlock()

	// Probe & auto-rotate across clean WARP UDP ports until Handshake succeeds
	seen := map[string]bool{}
	for _, ep := range candidates {
		if !e.running.Load() {
			return
		}
		if seen[ep] {
			continue
		}
		seen[ep] = true

		_ = dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\n", peerHex, ep))
		e.activeTransport.Store("تست هندشیک WARP روی " + ep)

		ctx, cancel := context.WithTimeout(context.Background(), 2400*time.Millisecond)
		probeConn, probeErr := tnet.DialContext(ctx, "tcp", "1.1.1.1:443")
		cancel()
		if probeErr == nil {
			_ = probeConn.Close()
			e.warpReady.Store(true)
			e.activeTransport.Store("WARP-Chaos متصل (" + ep + ")")
			return
		}
	}

	// If carrier blocked 100% of UDP ports, fall back cleanly to TLS-Fragment + Clean Cloudflare DoH
	e.warpReady.Store(false)
	e.activeTransport.Store("TLS-Desync (UDP بسته · تقطیع TLS فعال)")
}

func normalizeWarpEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	// Replace MASQUE-only :443 endpoints with WireGuard-capable WARP port 894/2408
	if strings.HasSuffix(ep, ":443") {
		host := strings.TrimSuffix(ep, ":443")
		if host == "162.159.198.1" || host == "162.159.198.2" {
			return "162.159.192.1:2408"
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), "894")
	}
	return ep
}

func StopTunnel() {
	activeMu.Lock()
	defer activeMu.Unlock()
	if activeEngine != nil {
		activeEngine.Stop()
		activeEngine = nil
	}
}

func GetStatsJSON() string {
	activeMu.Lock()
	eng := activeEngine
	activeMu.Unlock()
	if eng == nil {
		return `{"running":false,"tun_active":false,"warp_ready":false,"transport":"قطع","bytes_up":0,"bytes_down":0}`
	}
	tr, _ := eng.activeTransport.Load().(string)
	return fmt.Sprintf(
		`{"running":%t,"tun_active":%t,"warp_ready":%t,"transport":%q,"regime":%q,"bytes_up":%d,"bytes_down":%d,"max_qps":%d}`,
		eng.running.Load(),
		eng.tunActive,
		eng.warpReady.Load(),
		tr,
		eng.profile.Regime,
		eng.bytesUp.Load(),
		eng.bytesDown.Load(),
		eng.profile.MaxQPS,
	)
}

func (e *Engine) Stop() {
	if !e.running.Swap(false) {
		return
	}
	e.warpReady.Store(false)
	close(e.stopCh)
	if e.tunActive {
		engine.Stop()
	}
	if e.wgDevice != nil {
		e.wgDevice.Close()
	}
	if e.listener != nil {
		_ = e.listener.Close()
	}
	if fd := e.tunFd.Swap(-1); fd > 0 {
		_ = syscall.Close(int(fd))
	}
}

func (e *Engine) serveSocksLoop() {
	for e.running.Load() {
		conn, err := e.listener.Accept()
		if err != nil {
			select {
			case <-e.stopCh:
				return
			default:
				time.Sleep(40 * time.Millisecond)
				continue
			}
		}
		go e.handleClientConn(conn)
	}
}

func (e *Engine) handleClientConn(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, 512)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil || buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nMethods]); err != nil {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00})

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return
	}
	cmd := buf[1]
	atyp := buf[3]

	var targetHost string
	switch atyp {
	case 0x01:
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return
		}
		targetHost = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return
		}
		dLen := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:dLen]); err != nil {
			return
		}
		targetHost = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return
		}
		targetHost = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])

	if cmd == 0x03 {
		e.handleUDPAssociate(conn)
		return
	}
	if cmd != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	targetAddr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", port))

	if isDomesticDomain(targetHost, e.profile.DomesticSuffixes) {
		upstream, err := net.DialTimeout("tcp", targetAddr, 7*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		e.pipeBidirectional(conn, upstream)
		return
	}

	// 1) Preferred: Active Obfuscated WARP WireGuard Tunnel
	if e.wgNet != nil && e.warpReady.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		wgConn, err := e.wgNet.DialContext(ctx, "tcp", targetAddr)
		cancel()
		if err == nil {
			defer wgConn.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, wgConn)
			return
		}
	}

	// 2) Imported VLESS / Trojan over TLS-Fragment
	if e.profile.Endpoint != "" && (e.profile.Mode == "vless" || e.profile.Mode == "trojan") {
		remote, err := e.dialProxyOutbound(targetHost, port)
		if err == nil {
			defer remote.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, remote)
			return
		}
	}

	// 3) Legacy Bridge / Encrypted Ramer Relay
	if e.profile.Endpoint != "" && e.profile.Mode == "ramer-relay" {
		remote, err := e.dialHardenedTransport(targetAddr)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		e.pipeBidirectional(conn, remote)
		return
	}

	// 4) Fallback Direct DPI-bypass: TLS ClientHello fragmentation
	upstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	fragConn := &fragmentingConn{Conn: upstream, fragSize: e.profile.FragmentSize}
	e.pipeBidirectional(conn, fragConn)
}

func (e *Engine) pipeBidirectional(client net.Conn, remote io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(remote, client)
		e.bytesUp.Add(n)
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, remote)
		e.bytesDown.Add(n)
	}()
	wg.Wait()
}

func (e *Engine) handleUDPAssociate(ctrlConn net.Conn) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(localAddr.Port >> 8), byte(localAddr.Port & 0xff)}
	if _, err := ctrlConn.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, ctrlConn)
	}()

	go func() {
		<-done
		_ = udpConn.Close()
	}()

	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0x00 {
			continue
		}
		packetCopy := append([]byte(nil), buf[:n]...)
		go e.processUDPPacket(udpConn, clientAddr, packetCopy)
	}
}

func (e *Engine) processUDPPacket(udpConn *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
	atyp := pkt[3]
	offset := 4
	var host string
	switch atyp {
	case 0x01:
		if len(pkt) < offset+4+2 {
			return
		}
		host = net.IP(pkt[offset : offset+4]).String()
		offset += 4
	case 0x03:
		if len(pkt) < offset+1 {
			return
		}
		dLen := int(pkt[offset])
		offset++
		if len(pkt) < offset+dLen+2 {
			return
		}
		host = string(pkt[offset : offset+dLen])
		offset += dLen
	case 0x04:
		if len(pkt) < offset+16+2 {
			return
		}
		host = net.IP(pkt[offset : offset+16]).String()
		offset += 16
	default:
		return
	}
	port := int(pkt[offset])<<8 | int(pkt[offset+1])
	offset += 2
	hdr := pkt[:offset]
	payload := pkt[offset:]
	e.bytesUp.Add(int64(len(payload)))

	// If WARP is connected, forward ALL UDP (including DNS 53!) inside the WireGuard tunnel
	if e.wgNet != nil && e.warpReady.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		wgUDP, err := e.wgNet.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
		cancel()
		if err == nil {
			defer wgUDP.Close()
			_ = wgUDP.SetDeadline(time.Now().Add(4 * time.Second))
			if _, wErr := wgUDP.Write(payload); wErr == nil {
				rbuf := make([]byte, 4096)
				if rn, rErr := wgUDP.Read(rbuf); rErr == nil && rn > 0 {
					e.bytesDown.Add(int64(rn))
					out := append(append([]byte(nil), hdr...), rbuf[:rn]...)
					_, _ = udpConn.WriteToUDP(out, clientAddr)
					return
				}
			}
		}
	}

	if port == 53 {
		if resp, err := e.resolveViaDoH(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
		if resp, err := e.resolveViaUDPResolvers(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
	}

	dstAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return
	}
	remote, err := net.DialUDP("udp", nil, dstAddr)
	if err != nil {
		return
	}
	defer remote.Close()
	_ = remote.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := remote.Write(payload); err != nil {
		return
	}
	rbuf := make([]byte, 4096)
	rn, err := remote.Read(rbuf)
	if err != nil || rn <= 0 {
		return
	}
	e.bytesDown.Add(int64(rn))
	out := append(append([]byte(nil), hdr...), rbuf[:rn]...)
	_, _ = udpConn.WriteToUDP(out, clientAddr)
}

func (e *Engine) resolveViaUDPResolvers(query []byte) ([]byte, error) {
	if len(e.profile.Resolvers) == 0 {
		return nil, errors.New("no configured resolvers")
	}
	var lastErr error
	for _, r := range e.profile.Resolvers {
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(strings.TrimSpace(r), "53"))
		if err != nil {
			lastErr = err
			continue
		}
		c, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2000 * time.Millisecond))
		_, err = c.Write(query)
		if err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		rbuf := make([]byte, 4096)
		rn, err := c.Read(rbuf)
		_ = c.Close()
		if err == nil && rn > 0 {
			return rbuf[:rn], nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (e *Engine) resolveViaDoH(query []byte) ([]byte, error) {
	endpoints := []string{
		"https://188.114.97.3/dns-query",
		"https://162.159.198.1/dns-query",
		"https://1.0.0.1/dns-query",
	}
	var lastErr error
	for _, endpoint := range endpoints {
		req, err := http.NewRequest("POST", endpoint, bytes.NewReader(query))
		if err != nil {
			lastErr = err
			continue
		}
		req.Host = "cloudflare-dns.com"
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := e.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && readErr == nil && len(body) > 0 {
			return body, nil
		}
		lastErr = fmt.Errorf("doh %s status %d", endpoint, resp.StatusCode)
	}
	return nil, lastErr
}

func (e *Engine) dialProxyOutbound(targetHost string, targetPort int) (net.Conn, error) {
	sni := e.profile.Sni
	if sni == "" {
		sni, _, _ = net.SplitHostPort(e.profile.Endpoint)
	}

	dialTLS := func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 7 * time.Second}
		raw, err := d.DialContext(ctx, network, e.profile.Endpoint)
		if err != nil {
			return nil, err
		}
		frag := &fragmentingConn{Conn: raw, fragSize: e.profile.FragmentSize}
		if e.profile.ProxySecurity == "none" {
			return frag, nil
		}
		tConn := tls.Client(frag, &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		})
		if err := tConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tConn, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()

	var transportConn net.Conn
	if strings.EqualFold(e.profile.ProxyNetwork, "ws") {
		path := e.profile.ProxyPath
		if path == "" {
			path = "/"
		}
		scheme := "wss"
		if e.profile.ProxySecurity == "none" {
			scheme = "ws"
		}
		dialer := websocket.Dialer{
			NetDialTLSContext: func(c context.Context, netw, addr string) (net.Conn, error) {
				return dialTLS(c, netw, addr)
			},
			NetDialContext: func(c context.Context, netw, addr string) (net.Conn, error) {
				return dialTLS(c, netw, addr)
			},
			HandshakeTimeout: 8 * time.Second,
		}
		hdr := http.Header{}
		hdr.Set("Host", sni)
		wsConn, _, err := dialer.DialContext(ctx, fmt.Sprintf("%s://%s%s", scheme, e.profile.Endpoint, path), hdr)
		if err != nil {
			return nil, err
		}
		transportConn = &wsNetConn{ws: wsConn}
	} else {
		var err error
		transportConn, err = dialTLS(ctx, "tcp", e.profile.Endpoint)
		if err != nil {
			return nil, err
		}
	}

	if e.profile.Mode == "trojan" {
		pass := e.profile.ProxyPassword
		if pass == "" {
			pass = e.profile.SharedSecret
		}
		sum := sha256.Sum224([]byte(pass))
		hashHex := hex.EncodeToString(sum[:])

		var pkt bytes.Buffer
		pkt.WriteString(hashHex)
		pkt.WriteString("\r\n")
		pkt.WriteByte(0x01)
		writeSocksAddr(&pkt, targetHost, targetPort)
		pkt.WriteString("\r\n")
		if _, err := transportConn.Write(pkt.Bytes()); err != nil {
			_ = transportConn.Close()
			return nil, err
		}
		return transportConn, nil
	}

	// VLESS v0 handshake
	uuidHex := strings.ReplaceAll(strings.TrimSpace(e.profile.ProxyUuid), "-", "")
	if uuidHex == "" {
		uuidHex = strings.ReplaceAll(strings.TrimSpace(e.profile.SharedSecret), "-", "")
	}
	uuidBytes, err := hex.DecodeString(uuidHex)
	if err != nil || len(uuidBytes) != 16 {
		_ = transportConn.Close()
		return nil, errors.New("invalid vless uuid")
	}

	var pkt bytes.Buffer
	pkt.WriteByte(0x00)
	pkt.Write(uuidBytes)
	pkt.WriteByte(0x00) // addons length = 0
	pkt.WriteByte(0x01) // TCP
	_ = binary.Write(&pkt, binary.BigEndian, uint16(targetPort))
	writeVlessAddr(&pkt, targetHost)

	if _, err := transportConn.Write(pkt.Bytes()); err != nil {
		_ = transportConn.Close()
		return nil, err
	}
	return &vlessRespConn{Conn: transportConn}, nil
}

func writeSocksAddr(buf *bytes.Buffer, host string, port int) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(0x01)
			buf.Write(ip4)
		} else {
			buf.WriteByte(0x04)
			buf.Write(ip.To16())
		}
	} else {
		buf.WriteByte(0x03)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	_ = binary.Write(buf, binary.BigEndian, uint16(port))
}

func writeVlessAddr(buf *bytes.Buffer, host string) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(0x01)
			buf.Write(ip4)
			return
		}
		buf.WriteByte(0x03)
		buf.Write(ip.To16())
		return
	}
	buf.WriteByte(0x02)
	buf.WriteByte(byte(len(host)))
	buf.WriteString(host)
}

type vlessRespConn struct {
	net.Conn
	headerRead bool
}

func (c *vlessRespConn) Read(p []byte) (int, error) {
	if !c.headerRead {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		if hdr[1] > 0 {
			addon := make([]byte, hdr[1])
			if _, err := io.ReadFull(c.Conn, addon); err != nil {
				return 0, err
			}
		}
		c.headerRead = true
	}
	return c.Conn.Read(p)
}

type wsNetConn struct {
	ws     *websocket.Conn
	reader io.Reader
	mu     sync.Mutex
}

func (w *wsNetConn) Read(p []byte) (int, error) {
	for {
		if w.reader == nil {
			_, r, err := w.ws.NextReader()
			if err != nil {
				return 0, err
			}
			w.reader = r
		}
		n, err := w.reader.Read(p)
		if err == io.EOF {
			w.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (w *wsNetConn) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsNetConn) Close() error                       { return w.ws.Close() }
func (w *wsNetConn) LocalAddr() net.Addr                { return w.ws.LocalAddr() }
func (w *wsNetConn) RemoteAddr() net.Addr               { return w.ws.RemoteAddr() }
func (w *wsNetConn) SetDeadline(t time.Time) error      { return w.ws.UnderlyingConn().SetDeadline(t) }
func (w *wsNetConn) SetReadDeadline(t time.Time) error  { return w.ws.SetReadDeadline(t) }
func (w *wsNetConn) SetWriteDeadline(t time.Time) error { return w.ws.SetWriteDeadline(t) }

func isDomesticDomain(host string, suffixes []string) bool {
	lower := strings.ToLower(host)
	for _, s := range suffixes {
		sLower := strings.ToLower(s)
		if len(lower) >= len(sLower) && lower[len(lower)-len(sLower):] == sLower {
			return true
		}
	}
	return false
}

func (e *Engine) SealPacket(plain []byte) ([]byte, error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return e.aead.Seal(nonce, nonce, plain, nil), nil
}

func (e *Engine) dialHardenedTransport(targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := dialer.Dial("tcp", e.profile.Endpoint)
	if err != nil {
		return nil, err
	}
	fragRaw := &fragmentingConn{Conn: rawConn, fragSize: e.profile.FragmentSize}
	conf := &tls.Config{
		ServerName: e.profile.Sni,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	conn := tls.Client(fragRaw, conf)
	if err := conn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	sealed, err := e.SealPacket([]byte(targetAddr))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(sealed)))
	if _, err := conn.Write(append(hdr[:], sealed...)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write target frame: %w", err)
	}
	return conn, nil
}
