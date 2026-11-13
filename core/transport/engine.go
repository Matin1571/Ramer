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
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	xraycore "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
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
	SavedWarpEndpoint string   `json:"saved_warp_endpoint"`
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
	XrayConfigJSON    string   `json:"xray_config_json"`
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
	"188.114.98.224:908",
	"162.159.195.15:2408",
	"188.114.96.191:880",
}

var (
	activeMu     sync.Mutex
	activeEngine *Engine
)

// Engine orchestrates TUN packet capture (tun2socks), embedded Xray-core,
// isolated-probe WARP WireGuard netstack, DoH DNS, and TLS fragmentation.
type Engine struct {
	running         atomic.Bool
	tunFd           atomic.Int64
	profile         ClientProfile
	aead            cipher.AEAD
	listener        net.Listener
	xrayServer      *xraycore.Instance
	httpClient      *http.Client
	wgDevice        *device.Device
	wgNet           *netstack.Net
	warpReady       atomic.Bool
	proxyReady      atomic.Bool
	activeWarpEP    atomic.Value
	activeTransport atomic.Value
	lastError       atomic.Value
	stopCh          chan struct{}
	baseUp          int64
	baseDown        int64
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

// RegisterWarpAccountJSON enrolls a free Cloudflare WARP WireGuard keypair using clean direct + fragmented TLS fallbacks.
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

	attempts := []struct {
		url      string
		fragSize int
	}{
		{"https://api.cloudflareclient.com/v0a2158/reg", 0},
		{"https://162.159.135.42/v0a2158/reg", 5},
		{"https://188.114.97.3/v0a2158/reg", 5},
		{"https://162.159.198.1/v0a2158/reg", 5},
		{"https://162.159.192.1/v0a2158/reg", 5},
	}

	for _, att := range attempts {
		client := newCleanCloudflareHTTPClient(att.fragSize)
		req, reqErr := http.NewRequest("POST", att.url, bytes.NewReader(reqBody))
		if reqErr != nil {
			continue
		}
		req.Host = "api.cloudflareclient.com"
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
			StatusNote:     "ثبت‌نام زنده WARP با کلید X25519 و Client-ID کلودفلر انجام شد.",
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
		StatusNote:     "ثبت‌نام آنلاین کلودفلر در دسترس نبود؛ کلید آفلاین آماده است.",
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

// fragmentingConn splits the initial TLS ClientHello TCP write into small slices when fragSize > 0.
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
					time.Sleep(4 * time.Millisecond)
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
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if fragSize > 0 {
				return &fragmentingConn{Conn: rawConn, fragSize: fragSize}, nil
			}
			return rawConn, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "api.cloudflareclient.com",
		},
	}
	return &http.Client{Transport: tr, Timeout: 4 * time.Second}
}

func newFragmentedHTTPClient(fragSize int) *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if fragSize > 0 {
				return &fragmentingConn{Conn: rawConn, fragSize: fragSize}, nil
			}
			return rawConn, nil
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: "cloudflare-dns.com",
		},
	}
	return &http.Client{Transport: tr, Timeout: 4 * time.Second}
}

// warpChaosBind wraps wireguard-go conn.Bind to inject optional UDP junk packets
// before handshakes and populate Cloudflare WARP's 3-byte client_id reserved field.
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

func (b *warpChaosBind) Close() error                       { return b.inner.Close() }
func (b *warpChaosBind) SetMark(mark uint32) error          { return b.inner.SetMark(mark) }
func (b *warpChaosBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }
func (b *warpChaosBind) BatchSize() int                     { return b.inner.BatchSize() }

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
			sz := 44 + int(szBuf[0]%80)
			junk := make([]byte, sz)
			_, _ = rand.Read(junk)
			junk[0] = 0x42 + (junk[0] % 0x3b)
			_ = b.inner.Send([][]byte{junk}, ep)
			time.Sleep(1500 * time.Microsecond)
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
	if prof.Regime == "" {
		prof.Regime = "standard"
	}
	if prof.FragmentSize < 0 || prof.FragmentSize > 64 {
		if prof.Regime == "standard" {
			prof.FragmentSize = 0
		} else {
			prof.FragmentSize = 5
		}
	}
	if prof.WarpJunkCount < 0 || prof.WarpJunkCount > 12 {
		switch prof.Regime {
		case "standard":
			prof.WarpJunkCount = 0
		case "normal":
			prof.WarpJunkCount = 3
		default:
			prof.WarpJunkCount = 5
		}
	}
	if prof.Mode == "" {
		prof.Mode = "warp"
	}

	aead, err := DeriveAEAD(prof.SharedSecret)
	if err != nil {
		return err
	}

	snap := statistic.DefaultManager.Snapshot()
	eng := &Engine{
		profile:    prof,
		aead:       aead,
		httpClient: newFragmentedHTTPClient(prof.FragmentSize),
		stopCh:     make(chan struct{}),
		baseUp:     int64(snap.UploadTotal),
		baseDown:   int64(snap.DownloadTotal),
	}
	eng.tunFd.Store(tunFd)
	eng.activeWarpEP.Store("")
	eng.lastError.Store("")
	eng.activeTransport.Store("در حال راه‌اندازی...")
	eng.running.Store(true)

	isXrayMode := prof.Mode == "xray" || prof.Mode == "vless" || prof.Mode == "vmess" || prof.Mode == "trojan" || prof.Mode == "ss"
	if isXrayMode && strings.TrimSpace(prof.XrayConfigJSON) != "" {
		xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(prof.XrayConfigJSON))
		if loadErr != nil {
			eng.lastError.Store("خطای پیکربندی Xray: " + loadErr.Error())
			eng.activeTransport.Store("خطای پیکربندی Xray")
			eng.running.Store(false)
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			eng.lastError.Store("خطای ساخت هسته Xray: " + newErr.Error())
			eng.activeTransport.Store("خطای ساخت هسته Xray")
			eng.running.Store(false)
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			eng.lastError.Store("خطای اجرای Xray: " + startErr.Error())
			eng.activeTransport.Store("خطای اجرای Xray")
			eng.running.Store(false)
			return fmt.Errorf("xray start error: %w", startErr)
		}
		eng.xrayServer = xsrv
		eng.proxyReady.Store(true)
		eng.activeTransport.Store("Xray متصل (" + strings.ToUpper(prof.Mode) + ")")
	} else {
		ln, lErr := net.Listen("tcp", prof.LocalSocksAddr)
		if lErr != nil {
			eng.running.Store(false)
			return fmt.Errorf("socks listener failed: %w", lErr)
		}
		eng.listener = ln
		go eng.serveSocksLoop()

		if prof.Mode == "warp" {
			go eng.startWarpSession()
		} else {
			eng.proxyReady.Store(true)
			eng.activeTransport.Store(strings.ToUpper(prof.Mode))
		}
	}

	activeEngine = eng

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
	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		1280,
	)
	if err != nil {
		return nil, err
	}

	bind := &warpChaosBind{
		inner:     conn.NewDefaultBind(),
		reserved:  reservedBytes,
		junkCount: junkCount,
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n",
		privHex,
		peerHex,
		ep,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}

	// Probe reachability inside the encrypted WireGuard tunnel (cancels cleanly when context ends)
	probeDone := make(chan error, 1)
	go func() {
		targets := []string{"1.1.1.1:443", "1.0.0.1:443"}
		var lastErr error
		for _, tgt := range targets {
			if ctx.Err() != nil {
				probeDone <- ctx.Err()
				return
			}
			c, dErr := tnet.DialContext(ctx, "tcp", tgt)
			if dErr == nil {
				_ = c.Close()
				probeDone <- nil
				return
			}
			lastErr = dErr
		}
		probeDone <- lastErr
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
		e.lastError.Store("کلید WARP نامعتبر است")
		e.activeTransport.Store("TLS-Desync (کلید نامعتبر)")
		return
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)

	// Build prioritized deduplicated candidate list: saved working IP FIRST!
	candidates := make([]string, 0, len(defaultWarpFallbackEndpoints)+3)
	seen := map[string]bool{}
	addCand := func(raw string) {
		nep := normalizeWarpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			candidates = append(candidates, nep)
		}
	}

	addCand(e.profile.SavedWarpEndpoint)
	addCand(e.profile.Endpoint)
	for _, fb := range e.profile.WarpFallbacks {
		addCand(fb)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addCand(def)
	}

	junkCount := e.profile.WarpJunkCount
	if e.profile.Regime == "standard" {
		junkCount = 0
	} else if junkCount == 0 && (e.profile.Regime == "severe" || e.profile.Regime == "blackout") {
		junkCount = 5
	}

	// Step 1: Fast-path test on the prioritized/saved endpoint FIRST
	if len(candidates) > 0 && e.running.Load() {
		firstEp := candidates[0]
		e.activeTransport.Store("تست سریع IP اولویت: " + firstEp)
		ctx, cancel := context.WithTimeout(context.Background(), 2600*time.Millisecond)
		win, pErr := e.probeWarpEndpoint(ctx, firstEp, privHex, peerHex, localAddr, reservedBytes, junkCount)
		cancel()
		if pErr == nil && win != nil {
			e.activateWarpWinner(win)
			return
		}
	}

	// Step 2: Isolated parallel batches of 3 so WireGuard RekeyTimeout never stalls fallbacks!
	rest := candidates
	if len(candidates) > 1 {
		rest = candidates[1:]
	}
	for i := 0; i < len(rest); i += 3 {
		if !e.running.Load() {
			return
		}
		end := i + 3
		if end > len(rest) {
			end = len(rest)
		}
		batch := rest[i:end]
		e.activeTransport.Store(fmt.Sprintf("جستجوی موازی WARP (%s...)", batch[0]))

		batchCtx, batchCancel := context.WithTimeout(context.Background(), 3200*time.Millisecond)
		winCh := make(chan *warpProbeWin, len(batch))
		var wg sync.WaitGroup
		for _, ep := range batch {
			wg.Add(1)
			go func(candidate string) {
				defer wg.Done()
				// In severe/blackout, vary junk count subtly if first failed
				jk := junkCount
				w, err := e.probeWarpEndpoint(batchCtx, candidate, privHex, peerHex, localAddr, reservedBytes, jk)
				if err == nil && w != nil {
					select {
					case winCh <- w:
					default:
						w.dev.Close()
					}
				}
			}(ep)
		}
		go func() {
			wg.Wait()
			close(winCh)
		}()

		winner := <-winCh
		batchCancel()
		if winner != nil {
			// Close any extra winners that raced in simultaneously
			go func() {
				for extra := range winCh {
					if extra != nil && extra.dev != nil {
						extra.dev.Close()
					}
				}
			}()
			e.activateWarpWinner(winner)
			return
		}
	}

	// If carrier blocked 100% of tested WARP UDP endpoints, engage TLS-Desync + report honest state
	e.warpReady.Store(false)
	e.lastError.Store("پورت‌های UDP وارپ روی این شبکه بسته بود؛ مسیر جایگزین TLS-Desync فعال شد")
	e.activeTransport.Store("TLS-Desync (UDP بسته · تقطیع TLS)")
}

func (e *Engine) activateWarpWinner(win *warpProbeWin) {
	activeMu.Lock()
	if !e.running.Load() {
		activeMu.Unlock()
		win.dev.Close()
		return
	}
	e.wgDevice = win.dev
	e.wgNet = win.net
	activeMu.Unlock()

	e.activeWarpEP.Store(win.ep)
	e.warpReady.Store(true)
	e.proxyReady.Store(true)
	e.lastError.Store("")
	e.activeTransport.Store("WARP متصل (" + win.ep + ")")
}

func normalizeWarpEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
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
		return fmt.Sprintf(`{"running":false,"tun_active":false,"warp_ready":false,"proxy_ready":false,"active_warp_endpoint":"","transport":"قطع","last_error":"","bytes_up":0,"bytes_down":0,"xray_version":%q}`, xraycore.Version())
	}
	tr, _ := eng.activeTransport.Load().(string)
	ep, _ := eng.activeWarpEP.Load().(string)
	lerr, _ := eng.lastError.Load().(string)

	snap := statistic.DefaultManager.Snapshot()
	up := int64(snap.UploadTotal) - eng.baseUp
	if up < 0 {
		up = 0
	}
	down := int64(snap.DownloadTotal) - eng.baseDown
	if down < 0 {
		down = 0
	}
	if manualUp := eng.bytesUp.Load(); manualUp > up {
		up = manualUp
	}
	if manualDown := eng.bytesDown.Load(); manualDown > down {
		down = manualDown
	}

	return fmt.Sprintf(
		`{"running":%t,"tun_active":%t,"warp_ready":%t,"proxy_ready":%t,"active_warp_endpoint":%q,"transport":%q,"last_error":%q,"regime":%q,"bytes_up":%d,"bytes_down":%d,"xray_version":%q}`,
		eng.running.Load(),
		eng.tunActive,
		eng.warpReady.Load(),
		eng.proxyReady.Load(),
		ep,
		tr,
		lerr,
		eng.profile.Regime,
		up,
		down,
		xraycore.Version(),
	)
}

func (e *Engine) Stop() {
	if !e.running.Swap(false) {
		return
	}
	e.warpReady.Store(false)
	e.proxyReady.Store(false)
	close(e.stopCh)
	if e.tunActive {
		engine.Stop()
	}
	if e.xrayServer != nil {
		_ = e.xrayServer.Close()
		e.xrayServer = nil
	}
	if e.wgDevice != nil {
		e.wgDevice.Close()
		e.wgDevice = nil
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

	// 1) Active WARP WireGuard Tunnel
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

	// 2) Fallback raw VLESS/Trojan if Xray JSON wasn't attached
	if e.profile.Endpoint != "" && (e.profile.Mode == "vless" || e.profile.Mode == "trojan") {
		remote, err := e.dialProxyOutbound(targetHost, port)
		if err == nil {
			defer remote.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, remote)
			return
		}
	}

	// 3) Encrypted Ramer Bridge Relay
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

	// 4) Direct DPI-bypass TLS ClientHello fragmentation
	upstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	fragSize := e.profile.FragmentSize
	if fragSize <= 0 {
		fragSize = 5
	}
	fragConn := &fragmentingConn{Conn: upstream, fragSize: fragSize}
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
		var base net.Conn = raw
		if e.profile.FragmentSize > 0 {
			base = &fragmentingConn{Conn: raw, fragSize: e.profile.FragmentSize}
		}
		if e.profile.ProxySecurity == "none" {
			return base, nil
		}
		tConn := tls.Client(base, &tls.Config{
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
	pkt.WriteByte(0x00)
	pkt.WriteByte(0x01)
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
	var base net.Conn = rawConn
	if e.profile.FragmentSize > 0 {
		base = &fragmentingConn{Conn: rawConn, fragSize: e.profile.FragmentSize}
	}
	conf := &tls.Config{
		ServerName: e.profile.Sni,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	conn := tls.Client(base, conf)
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
