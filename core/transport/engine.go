package transport

import (
	"bytes"
	"context"
	"crypto/cipher"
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
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	wpPsiphon "github.com/bepass-org/warp-plus/psiphon"
	"github.com/gorilla/websocket"
	"github.com/xjasonlyu/tun2socks/v2/engine"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	xraycore "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ClientProfile represents a parsed RAM VPN JSON configuration exported from Android.
type ClientProfile struct {
	Mode               string   `json:"mode"`
	Regime             string   `json:"regime"`
	Endpoint           string   `json:"endpoint"`
	SavedWarpEndpoint  string   `json:"saved_warp_endpoint"`
	WarpRegOk          bool     `json:"warp_registration_ok"`
	ConnectTimeoutSec  int      `json:"connect_timeout_sec"`
	Sni                string   `json:"sni"`
	SharedSecret       string   `json:"shared_secret"`
	MaxQPS             int      `json:"max_qps_per_resolver"`
	Resolvers          []string `json:"resolvers"`
	DomesticSuffixes   []string `json:"domestic_suffixes"`
	EnforceE2E         bool     `json:"enforce_e2e_encryption"`
	AntiAmpLock        bool     `json:"anti_amplification_lock"`
	LocalSocksAddr     string   `json:"local_socks_addr"`
	FragmentSize       int      `json:"fragment_size"`
	WarpPrivateKey     string   `json:"warp_private_key"`
	WarpPeerPublicKey  string   `json:"warp_peer_public_key"`
	WarpLocalIP        string   `json:"warp_local_ip"`
	WarpReserved       []int    `json:"warp_reserved"`
	WarpJunkCount      int      `json:"warp_junk_count"`
	WarpFallbacks      []string `json:"warp_fallbacks"`
	XrayConfigJSON     string   `json:"xray_config_json"`
	ProxyUuid          string   `json:"proxy_uuid"`
	ProxyPassword      string   `json:"proxy_password"`
	ProxyNetwork       string   `json:"proxy_network"`
	ProxyPath          string   `json:"proxy_path"`
	ProxySecurity      string   `json:"proxy_security"`
	PsiphonMode        string   `json:"psiphon_mode"`
	PsiphonDirectProto string   `json:"psiphon_direct_proto"`
	PsiphonRegion      string   `json:"psiphon_region"`
	PsiphonCdnHost     string   `json:"psiphon_cdn_host"`
	PsiphonCdnProvider string   `json:"psiphon_cdn_provider"`
	PsiphonCdnEdgeIps  string   `json:"psiphon_cdn_edge_ips"`
	PsiphonSshUser     string   `json:"psiphon_ssh_user"`
	PsiphonSshPass     string   `json:"psiphon_ssh_pass"`
	PsiphonDataDir     string   `json:"psiphon_data_dir"`
	PsiphonBeastMode   *bool    `json:"psiphon_beast_mode"`
	PsiphonDeepScan    bool     `json:"psiphon_deep_scan"`
	WarpDeepScan       bool     `json:"warp_deep_scan"`
	AetherProto        string   `json:"aether_proto"`
	AetherTransport    string   `json:"aether_transport"`
}

func isAetherMode(mode string) bool {
	return mode == "aether" || mode == "warp"
}

func (p ClientProfile) isPsiphonBeastMode() bool {
	if p.PsiphonBeastMode == nil {
		return true
	}
	return *p.PsiphonBeastMode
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
	"188.114.99.5:1018",
	"162.159.193.5:878",
	"188.114.97.14:4177",
}

var mciWarpExtraEndpoints = []string{
	"162.159.198.198:854",
	"162.159.199.13:500",
	"162.159.198.193:500",
	"162.159.199.161:894",
	"162.159.198.193:4500",
	"162.159.199.46:500",
	"162.159.198.198:1701",
	"162.159.199.192:880",
	"162.159.199.13:4500",
	"162.159.199.46:4500",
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

var defaultCdnFrontingIps = []string{
	"13.224.161.90:443",
	"18.64.174.12:443",
	"151.101.1.57:443",
	"104.16.123.96:443",
	"162.159.135.42:443",
	"188.114.97.3:443",
}

var psiphonCloudFrontIps = []string{
	"13.224.161.90:443",
	"13.32.208.110:443",
	"18.64.174.12:443",
	"18.160.10.22:443",
	"52.84.150.40:443",
	"54.192.18.21:443",
	"99.84.208.15:443",
	"108.156.22.14:443",
}

// Live-verified Fastly anycast IPs serving Psiphon meek backend (.132 / .223 / .63 maps)
var psiphonFastlyIps = []string{
	"151.101.2.132:443",
	"151.101.66.132:443",
	"151.101.130.132:443",
	"151.101.194.132:443",
	"146.75.46.132:443",
	"151.101.1.223:443",
	"151.101.0.223:443",
	"151.101.1.63:443",
	"199.232.16.132:443",
}

var psiphonFastlyHttpIps = []string{
	"199.232.16.132:80",
	"151.101.2.132:80",
	"151.101.66.132:80",
	"151.101.130.132:80",
	"151.101.194.132:80",
	"146.75.46.132:80",
}

// Live-verified Akamai clean edge IPs (Shir o Khorshid curated + meek-verified)
var psiphonAkamaiIps = []string{
	"23.215.0.206:443",
	"23.215.0.203:443",
	"92.123.102.43:443",
	"23.48.200.145:443",
	"23.215.0.200:443",
}

var psiphonCloudflareCdnIps = []string{
	"104.16.123.96:443",
	"104.17.148.22:443",
	"104.18.2.161:443",
	"172.64.155.1:443",
	"162.159.135.42:443",
	"188.114.97.3:443",
}

var psiphonAzureCdnIps = []string{
	"13.107.246.40:443",
	"13.107.213.40:443",
	"204.79.197.200:443",
}

var psiphonGoogleCdnIps = []string{
	"142.250.185.78:443",
	"172.217.16.78:443",
	"216.58.214.174:443",
	"142.251.36.46:443",
}

// Expanded Deep Scan clean CDN edge pools across multiple /16 & /24 CIDRs
var psiphonDeepFastlyIps = []string{
	"151.101.1.194:443",
	"151.101.65.194:443",
	"151.101.129.194:443",
	"151.101.193.194:443",
	"146.75.34.132:443",
	"146.75.78.132:443",
	"199.232.34.132:443",
	"199.232.64.132:443",
	"151.101.3.132:443",
	"151.101.195.132:443",
}

var psiphonDeepFastlyHttpIps = []string{
	"151.101.1.194:80",
	"151.101.65.194:80",
	"146.75.34.132:80",
	"199.232.34.132:80",
}

var psiphonDeepAkamaiIps = []string{
	"23.215.0.195:443",
	"23.215.0.198:443",
	"23.48.200.140:443",
	"92.123.102.40:443",
	"104.86.110.145:443",
	"23.203.160.45:443",
	"23.59.240.20:443",
}

var psiphonDeepCloudFrontIps = []string{
	"13.224.29.10:443",
	"13.35.16.12:443",
	"18.65.25.14:443",
	"52.85.151.40:443",
	"99.86.4.18:443",
	"108.157.4.22:443",
}

var psiphonDeepCloudflareIps = []string{
	"104.16.132.229:443",
	"104.17.175.85:443",
	"104.18.25.120:443",
	"162.159.136.42:443",
	"162.159.138.42:443",
	"172.64.148.10:443",
}

// Expanded Deep Scan Cloudflare WARP UDP endpoints across clean IP ranges & ports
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

var (
	lifecycleMu       sync.Mutex
	activeMu          sync.Mutex
	activeEngine      *Engine
	tunMu             sync.Mutex
	tunStatsMu        sync.RWMutex
	tunEngineOn       bool
	tunInitOnce       sync.Once
	tunInitErr        error
	tunRouterLn       net.Listener
	tunRouterAddr     string
	tunBridgeClient   *os.File
	activeTunFile     atomic.Pointer[os.File]
	activeSocksTarget atomic.Value // stores current session SOCKS5 addr or ""
	tunRouterConnsMu  sync.Mutex
	tunRouterConns    = make(map[net.Conn]struct{})
	activePsiphonMu   sync.Mutex
	activePsiphonDone chan struct{}
)

func trackTunRouterConn(c net.Conn) {
	if c == nil {
		return
	}
	tunRouterConnsMu.Lock()
	tunRouterConns[c] = struct{}{}
	tunRouterConnsMu.Unlock()
}

func untrackTunRouterConn(c net.Conn) {
	if c == nil {
		return
	}
	tunRouterConnsMu.Lock()
	delete(tunRouterConns, c)
	tunRouterConnsMu.Unlock()
}

func closeAllTunRouterConns() {
	tunRouterConnsMu.Lock()
	conns := make([]net.Conn, 0, len(tunRouterConns))
	for c := range tunRouterConns {
		conns = append(conns, c)
	}
	tunRouterConns = make(map[net.Conn]struct{})
	tunRouterConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func pipeTunRouterPair(a, b net.Conn) {
	defer func() { _ = recover() }()
	trackTunRouterConn(a)
	trackTunRouterConn(b)
	defer func() {
		untrackTunRouterConn(a)
		untrackTunRouterConn(b)
		_ = a.Close()
		_ = b.Close()
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(b, a, buf)
		if wc, ok := b.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = b.Close()
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(a, b, buf)
		if wc, ok := a.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = a.Close()
		}
	}()
	wg.Wait()
}

// ensurePersistentTunRouter starts tun2socks AT MOST ONCE per process over an AF_UNIX SOCK_DGRAM
// socketpair and routes all TCP/UDP SOCKS5 streams dynamically via activeSocksTarget.
// Never calling engine.Stop()/Start() a second time prevents gVisor/tun2socks v2.6.0 teardown
// double-close crashes (fdsan SIGABRT in libramercore.so) on 2nd+ VPN disconnects.
func ensurePersistentTunRouter() error {
	tunInitOnce.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			tunInitErr = fmt.Errorf("tun router listen failed: %w", err)
			return
		}
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			_ = ln.Close()
			tunInitErr = fmt.Errorf("tun socketpair failed: %w", err)
			return
		}
		for _, fd := range fds {
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 2*1024*1024)
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2*1024*1024)
		}
		_ = syscall.SetNonblock(fds[0], true)
		clientFile := os.NewFile(uintptr(fds[0]), "ramer-tun-bridge")
		if clientFile == nil {
			_ = syscall.Close(fds[0])
			_ = syscall.Close(fds[1])
			_ = ln.Close()
			tunInitErr = errors.New("tun bridge file init failed")
			return
		}

		tunRouterLn = ln
		tunRouterAddr = ln.Addr().String()
		tunBridgeClient = clientFile

		// Permanent SOCKS5 TCP/UDP forwarder to whichever session activeSocksTarget points to
		go func() {
			defer func() { _ = recover() }()
			for {
				c, accErr := ln.Accept()
				if accErr != nil {
					time.Sleep(25 * time.Millisecond)
					continue
				}
				target, _ := activeSocksTarget.Load().(string)
				if target == "" {
					_ = c.Close()
					continue
				}
				go func(cli net.Conn, dst string) {
					defer func() { _ = recover() }()
					up, dErr := net.DialTimeout("tcp", dst, 6*time.Second)
					if dErr != nil {
						_ = cli.Close()
						return
					}
					pipeTunRouterPair(cli, up)
				}(c, target)
			}
		}()

		// Permanent single-instance downlink reader: tun2socks -> activeTunFile
		go func() {
			defer func() { _ = recover() }()
			buf := make([]byte, 4096)
			for {
				n, rErr := clientFile.Read(buf)
				if n > 0 {
					if tf := activeTunFile.Load(); tf != nil {
						_, _ = tf.Write(buf[:n])
					}
				}
				if rErr != nil {
					if errors.Is(rErr, os.ErrDeadlineExceeded) {
						continue
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
		}()

		key := &engine.Key{
			Device:   fmt.Sprintf("fd://%d", fds[1]),
			Proxy:    "socks5://" + tunRouterAddr,
			MTU:      1280,
			LogLevel: "error",
		}
		tunMu.Lock()
		engine.Insert(key)
		engine.Start()
		tunStatsMu.Lock()
		tunEngineOn = true
		tunStatsMu.Unlock()
		tunMu.Unlock()
	})
	return tunInitErr
}

// Engine orchestrates strict protocol-isolated tunneling:
// Xray-core (V2Ray/REALITY/WG), Aether (MASQUE + WireGuard netstack), standalone Psiphon Core, or Telegram-only DNS.
type Engine struct {
	running            atomic.Bool
	tunFd              atomic.Int64
	tunFile            *os.File
	tunFileCloseOnce   sync.Once
	tunPumpDone        chan struct{}
	profile            ClientProfile
	timeoutSec         int
	aead               cipher.AEAD
	mu                 sync.Mutex
	listener           net.Listener
	xrayServer         *xraycore.Instance
	httpClient         *http.Client
	warpMu             sync.Mutex
	wgDevice           *device.Device
	wgNet              *netstack.Net
	mciMasqueMu        sync.Mutex
	mciMasqueID        *mciMasqueIdentity
	mciRescueMu        sync.Mutex
	mciRescueCancel    context.CancelFunc
	mciRescueBridgeLn  net.Listener
	mciRescueSocksAddr string
	mciRescueDone      chan struct{}
	mciSwarmMu         sync.Mutex
	mciLegs            []*mciSwarmLeg
	mciRR              atomic.Uint64
	mciDialTracker     *mciDialGuard
	mciLastCountryIdx  atomic.Int32
	mciStallSig        chan struct{}
	sshClient          *ssh.Client
	psiphonCancel      context.CancelFunc
	psiphonBridgeLn    net.Listener
	psiphonBridgeSrv   *psiphonSocksBridge
	psiphonSocksAddr   string
	psiphonDialTracker *mciDialGuard
	psiphonDone        chan struct{}
	psiphonMasqueLeg   *mciSwarmLeg
	psiphonTempDir     string
	clientConnsMu      sync.Mutex
	clientConns        map[net.Conn]struct{}
	warpReady          atomic.Bool
	psiphonReady       atomic.Bool
	proxyReady         atomic.Bool
	connectState       atomic.Value // "connecting" | "connected" | "failed"
	activeWarpEP       atomic.Value
	activeTransport    atomic.Value
	activeCountry      atomic.Value
	countryProbeOnce   sync.Once
	lastError          atomic.Value
	stopCh             chan struct{}
	stopOnce           sync.Once
	stopping           atomic.Bool
	baseUp             int64
	baseDown           int64
	bytesUp            atomic.Int64
	bytesDown          atomic.Int64
	lastFlowNano       atomic.Int64
	tunActive          atomic.Bool
}

func (e *Engine) closeSessionTunFile() {
	if e == nil {
		return
	}
	e.tunFileCloseOnce.Do(func() {
		if e.tunFile != nil {
			activeTunFile.CompareAndSwap(e.tunFile, nil)
			_ = e.tunFile.Close()
			e.tunFile = nil
		}
		if fd := e.tunFd.Swap(-1); fd > 0 {
			_ = syscall.Close(int(fd))
		}
	})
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
		{"https://162.159.137.42/v0a2158/reg", 5},
		{"https://104.16.123.96/v0a2158/reg", 5},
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
		StatusNote:     "ارتباط با API ثبت‌نام کلودفلر برقرار نشد.",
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
			for off := 0; off < len(p); off += c.fragSize {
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
				if end < len(p) {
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
			ServerName: "api.cloudflareclient.com",
		},
		IdleConnTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func newFragmentedHTTPClient(fragSize int) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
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
		IdleConnTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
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

func StartTunnel(tunFd int64, profileJSON string) error {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	activeMu.Lock()
	prev := activeEngine
	activeEngine = nil
	activeMu.Unlock()

	if prev != nil {
		prev.Stop()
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
		prof.Regime = "normal"
	}
	if prof.ConnectTimeoutSec < 15 || prof.ConnectTimeoutSec > 360 {
		prof.ConnectTimeoutSec = 300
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
			prof.WarpJunkCount = 2
		case "extreme", "mci":
			prof.WarpJunkCount = 6
		default:
			prof.WarpJunkCount = 4
		}
	}
	if prof.Mode == "" {
		prof.Mode = "aether"
	}

	aead, err := DeriveAEAD(prof.SharedSecret)
	if err != nil {
		return err
	}

	var baseUp, baseDown int64
	tunStatsMu.RLock()
	if tunEngineOn {
		snap := statistic.DefaultManager.Snapshot()
		baseUp = int64(snap.UploadTotal)
		baseDown = int64(snap.DownloadTotal)
	}
	tunStatsMu.RUnlock()
	eng := &Engine{
		profile:            prof,
		timeoutSec:         prof.ConnectTimeoutSec,
		aead:               aead,
		httpClient:         newFragmentedHTTPClient(prof.FragmentSize),
		stopCh:             make(chan struct{}),
		mciDialTracker:     newMciDialGuard(),
		psiphonDialTracker: newMciDialGuard(),
		mciStallSig:        make(chan struct{}, 8),
		baseUp:             baseUp,
		baseDown:           baseDown,
	}
	eng.tunFd.Store(tunFd)
	eng.activeWarpEP.Store("")
	eng.activeCountry.Store("")
	eng.lastError.Store("")
	eng.connectState.Store("connecting")
	eng.activeTransport.Store("در حال آماده‌سازی هسته اتصال...")
	eng.running.Store(true)

	isXrayMode := prof.Mode == "xray" || prof.Mode == "vless" || prof.Mode == "vmess" || prof.Mode == "trojan" || prof.Mode == "ss" || prof.Mode == "wireguard" || prof.Mode == "socks" || prof.Mode == "http"
	if isXrayMode {
		if strings.TrimSpace(prof.XrayConfigJSON) == "" {
			eng.markFailed("پیکربندی Xray خالی است؛ لطفاً لینک V2Ray معتبر وارد کنید.", "خطای پیکربندی V2Ray")
			eng.closeSessionTunFile()
			return errors.New("empty xray config json")
		}
		overridePort := 0
		if testLn, testErr := net.Listen("tcp", prof.LocalSocksAddr); testErr == nil {
			_ = testLn.Close()
		} else if ap, apErr := allocateFreeLoopbackAddrPort(); apErr == nil {
			overridePort = int(ap.Port())
			prof.LocalSocksAddr = ap.String()
			eng.profile.LocalSocksAddr = prof.LocalSocksAddr
		}
		preparedJSON := prepareXrayConfigForEngine(prof.XrayConfigJSON, overridePort)
		xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(preparedJSON))
		if loadErr != nil {
			eng.markFailed("خطای پیکربندی Xray: "+loadErr.Error(), "خطای پیکربندی V2Ray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			eng.markFailed("خطای ساخت هسته Xray: "+newErr.Error(), "خطای ساخت هسته Xray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			eng.markFailed("خطای اجرای Xray: "+startErr.Error(), "خطای اجرای Xray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray start error: %w", startErr)
		}
		eng.xrayServer = xsrv
		eng.activeTransport.Store("در حال برقراری ارتباط واقعی با سرور V2Ray...")
		go eng.verifyXrayConnectivity()
	} else {
		ln, lErr := net.Listen("tcp", prof.LocalSocksAddr)
		if lErr != nil {
			ln, lErr = net.Listen("tcp", "127.0.0.1:0")
			if lErr != nil {
				eng.running.Store(false)
				eng.closeSessionTunFile()
				return fmt.Errorf("socks listener failed: %w", lErr)
			}
			prof.LocalSocksAddr = ln.Addr().String()
			eng.profile.LocalSocksAddr = prof.LocalSocksAddr
		}
		eng.listener = ln
		go eng.serveSocksLoop()

		switch {
		case isAetherMode(prof.Mode):
			go eng.startWarpSession()
		case prof.Mode == "psiphon":
			go eng.startPsiphonSession()
		case prof.Mode == "blackout-dns":
			go eng.verifyDnsSession()
		default:
			eng.markFailed("پروتکل انتخابی ناشناخته است: "+prof.Mode, "پروتکل نامعتبر")
		}
	}

	activeMu.Lock()
	activeEngine = eng
	activeMu.Unlock()

	if tunFd > 0 {
		var st syscall.Stat_t
		if fErr := syscall.Fstat(int(tunFd), &st); fErr != nil {
			activeMu.Lock()
			if activeEngine == eng {
				activeEngine = nil
			}
			activeMu.Unlock()
			eng.tunFd.Store(-1)
			eng.Stop()
			return fmt.Errorf("invalid tun fd %d: %w", tunFd, fErr)
		}
		if _, _, hpErr := net.SplitHostPort(prof.LocalSocksAddr); hpErr != nil {
			prof.LocalSocksAddr = "127.0.0.1:10808"
		}
		if err := ensurePersistentTunRouter(); err != nil {
			activeMu.Lock()
			if activeEngine == eng {
				activeEngine = nil
			}
			activeMu.Unlock()
			eng.Stop()
			return err
		}
		_ = syscall.SetNonblock(int(tunFd), true)
		tunFile := os.NewFile(uintptr(tunFd), "ramer-tun")
		if tunFile == nil {
			activeMu.Lock()
			if activeEngine == eng {
				activeEngine = nil
			}
			activeMu.Unlock()
			eng.Stop()
			return errors.New("tun file wrap failed")
		}
		eng.tunFd.Store(-1)
		eng.tunFile = tunFile
		eng.tunPumpDone = make(chan struct{})
		activeSocksTarget.Store(prof.LocalSocksAddr)
		activeTunFile.Store(tunFile)
		eng.tunActive.Store(true)

		go func(tf *os.File, done chan struct{}) {
			defer func() { _ = recover() }()
			defer close(done)
			buf := make([]byte, 4096)
			for {
				n, rErr := tf.Read(buf)
				if n > 0 && tunBridgeClient != nil {
					_, _ = tunBridgeClient.Write(buf[:n])
				}
				if rErr != nil {
					return
				}
			}
		}(tunFile, eng.tunPumpDone)
	}

	return nil
}

func (e *Engine) markFailed(errMsg, transportMsg string) {
	if e.stopping.Load() || !e.running.Load() {
		return
	}
	e.warpReady.Store(false)
	e.psiphonReady.Store(false)
	e.proxyReady.Store(false)
	e.lastError.Store(errMsg)
	e.activeTransport.Store(transportMsg)
	e.connectState.Store("failed")
}

func parseCloudflareTraceCountry(body string) string {
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "loc=") {
			code := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "loc=")))
			if len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' && code != "XX" && code != "T1" {
				return code
			}
		}
	}
	return ""
}

func fetchCloudflareTraceCountry(rawConn net.Conn) string {
	if rawConn == nil {
		return ""
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	tConn := tls.Client(rawConn, &tls.Config{
		ServerName:         "1.1.1.1",
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	})
	if err := tConn.Handshake(); err != nil {
		_ = tConn.Close()
		return ""
	}
	defer tConn.Close()
	if _, wErr := io.WriteString(tConn, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: RAMVPN\r\nConnection: close\r\n\r\n"); wErr != nil {
		return ""
	}
	buf := make([]byte, 2048)
	n, _ := io.ReadFull(tConn, buf)
	if n <= 0 {
		// Short responses return io.ErrUnexpectedEOF with n > 0; check raw Read fallback
		if n == 0 {
			return ""
		}
	}
	return parseCloudflareTraceCountry(string(buf[:n]))
}

func (e *Engine) triggerCountryProbeAsync() {
	if !e.running.Load() || e.profile.Mode == "blackout-dns" {
		return
	}
	e.countryProbeOnce.Do(func() {
		go func() {
			defer func() { _ = recover() }()
			if cur, _ := e.activeCountry.Load().(string); cur != "" {
				return
			}
			for attempt := 0; attempt < 2 && e.running.Load(); attempt++ {
				if cur, _ := e.activeCountry.Load().(string); cur != "" {
					return
				}
				var code string
				switch e.profile.Mode {
				case "psiphon":
					if sAddr := e.getPsiphonSocksAddr(); sAddr != "" {
						if c, err := dialViaSocks5(sAddr, "1.1.1.1:443", 4*time.Second); err == nil {
							code = fetchCloudflareTraceCountry(c)
						}
					}
				case "xray", "vless", "vmess", "trojan", "ss", "wireguard", "socks", "http":
					if c, err := dialViaSocks5(e.profile.LocalSocksAddr, "1.1.1.1:443", 4*time.Second); err == nil {
						code = fetchCloudflareTraceCountry(c)
					}
				case "aether", "warp":
					if wgN := e.getActiveMciWgNet(); wgN != nil {
						ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
						c, err := wgN.DialContext(ctx, "tcp", "1.1.1.1:443")
						cancel()
						if err == nil {
							code = fetchCloudflareTraceCountry(c)
						}
					}
					if code == "" {
						if sAddr := e.getMciRescueSocks(); sAddr != "" {
							if c, err := dialViaSocks5(sAddr, "1.1.1.1:443", 4*time.Second); err == nil {
								code = fetchCloudflareTraceCountry(c)
							}
						}
					}
				}
				if code != "" && e.running.Load() {
					e.activeCountry.Store(code)
					return
				}
				select {
				case <-e.stopCh:
					return
				case <-time.After(1200 * time.Millisecond):
				}
			}
		}()
	})
}

func (e *Engine) markConnected(transportMsg string, isWarp bool) {
	if !e.running.Load() {
		return
	}
	if isWarp {
		e.warpReady.Store(true)
	}
	e.proxyReady.Store(true)
	e.lastError.Store("")
	e.activeTransport.Store(transportMsg)
	e.connectState.Store("connected")
	e.triggerCountryProbeAsync()
}

// verifyXrayConnectivity dials through local Xray SOCKS5 and verifies real end-to-end HTTP or TLS data transfer.
func (e *Engine) verifyXrayConnectivity() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	targets := []struct {
		host string
		port uint16
		sni  string
	}{
		{"cp.cloudflare.com", 80, ""},
		{"www.gstatic.com", 80, ""},
		{"1.1.1.1", 443, "cloudflare-dns.com"},
		{"8.8.8.8", 443, "dns.google"},
	}

	attempt := 0
	for e.running.Load() && time.Now().Before(deadline) {
		tgt := targets[attempt%len(targets)]
		attempt++
		start := time.Now()
		stepTimeout := time.Until(deadline)
		if stepTimeout > 6500*time.Millisecond {
			stepTimeout = 6500 * time.Millisecond
		}
		if dialErr := probeSocks5Target(e.profile.LocalSocksAddr, tgt.host, tgt.port, tgt.sni, stepTimeout); dialErr == nil {
			ms := time.Since(start).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			e.markConnected(fmt.Sprintf("V2Ray متصل (%dms)", ms), false)
			return
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(450 * time.Millisecond):
		}
	}

	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال V2Ray برقرار نشد یا داده‌ای دریافت نشد (تایم‌اوت %d ثانیه). لطفاً صحت کانفیگ یا حالت شبکه را بررسی کنید.", e.timeoutSec),
			"اتصال V2Ray ناموفق",
		)
	}
}

// TestProxyDelayJSON spins up an isolated ephemeral Xray-core instance and probes real end-to-end delay in milliseconds.
func TestProxyDelayJSON(profileJSON string) string {
	type delayResp struct {
		Ok      bool   `json:"ok"`
		DelayMs int64  `json:"delay_ms"`
		Error   string `json:"error"`
	}
	encodeResp := func(ok bool, ms int64, errStr string) string {
		b, _ := json.Marshal(delayResp{Ok: ok, DelayMs: ms, Error: errStr})
		return string(b)
	}

	var rawXray string
	var wrapper struct {
		XrayConfigJSON string `json:"xray_config_json"`
	}
	if err := json.Unmarshal([]byte(profileJSON), &wrapper); err == nil && strings.TrimSpace(wrapper.XrayConfigJSON) != "" {
		rawXray = wrapper.XrayConfigJSON
	} else {
		rawXray = profileJSON
	}
	if strings.TrimSpace(rawXray) == "" {
		return encodeResp(false, -1, "empty xray config")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	prepared := prepareXrayConfigForEngine(rawXray, port)
	xcfg, err := xraycore.LoadConfig("json", strings.NewReader(prepared))
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}
	xsrv, err := xraycore.New(xcfg)
	if err != nil {
		return encodeResp(false, -1, err.Error())
	}
	if err := xsrv.Start(); err != nil {
		_ = xsrv.Close()
		return encodeResp(false, -1, err.Error())
	}
	defer func() { _ = xsrv.Close() }()

	socksAddr := fmt.Sprintf("127.0.0.1:%d", port)
	start := time.Now()
	if pErr := probeSocks5Target(socksAddr, "cp.cloudflare.com", 80, "", 6*time.Second); pErr == nil {
		ms := time.Since(start).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		return encodeResp(true, ms, "")
	}
	start2 := time.Now()
	if pErr := probeSocks5Target(socksAddr, "1.1.1.1", 443, "cloudflare-dns.com", 5500*time.Millisecond); pErr == nil {
		ms := time.Since(start2).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		return encodeResp(true, ms, "")
	} else {
		return encodeResp(false, -1, pErr.Error())
	}
}

func prepareXrayConfigForEngine(rawJSON string, overridePort int) string {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		return rawJSON
	}

	if overridePort > 0 {
		if inbounds, ok := cfg["inbounds"].([]any); ok && len(inbounds) > 0 {
			if firstIn, ok := inbounds[0].(map[string]any); ok {
				firstIn["listen"] = "127.0.0.1"
				firstIn["port"] = overridePort
			}
		}
	}

	primaryTag := "proxy"
	serverHosts := make([]string, 0, 2)
	if outbounds, ok := cfg["outbounds"].([]any); ok {
		for _, obRaw := range outbounds {
			ob, ok := obRaw.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := ob["tag"].(string)
			proto, _ := ob["protocol"].(string)
			if proto != "freedom" && proto != "blackhole" && proto != "dns" && tag != "" {
				if primaryTag == "proxy" && tag != "proxy" {
					primaryTag = tag
				} else if tag == "proxy" {
					primaryTag = "proxy"
				}
			}
			settings, _ := ob["settings"].(map[string]any)
			if settings == nil {
				continue
			}
			extractAddr := func(v any) {
				if m, ok := v.(map[string]any); ok {
					if a, ok := m["address"].(string); ok && a != "" {
						serverHosts = append(serverHosts, a)
					}
					if ep, ok := m["endpoint"].(string); ok && ep != "" {
						h, _, splitErr := net.SplitHostPort(ep)
						if splitErr == nil && h != "" {
							serverHosts = append(serverHosts, h)
						}
					}
				}
			}
			if vnext, ok := settings["vnext"].([]any); ok {
				for _, item := range vnext {
					extractAddr(item)
				}
			}
			if servers, ok := settings["servers"].([]any); ok {
				for _, item := range servers {
					extractAddr(item)
				}
			}
			if peers, ok := settings["peers"].([]any); ok {
				for _, item := range peers {
					extractAddr(item)
				}
			}
		}
	}

	// Pre-resolve outbound server hostnames into dns.hosts so Xray never deadlocks on ISP DNS blocks.
	if len(serverHosts) > 0 {
		dnsMap, _ := cfg["dns"].(map[string]any)
		if dnsMap == nil {
			dnsMap = map[string]any{"queryStrategy": "UseIPv4", "servers": []any{"1.1.1.1", "8.8.8.8"}}
			cfg["dns"] = dnsMap
		}
		if _, exists := dnsMap["tag"]; !exists {
			dnsMap["tag"] = "dns-internal"
		}
		hostsMap, _ := dnsMap["hosts"].(map[string]any)
		if hostsMap == nil {
			hostsMap = map[string]any{}
		}
		for _, h := range serverHosts {
			clean := strings.Trim(strings.TrimSpace(h), "[]")
			if clean == "" || net.ParseIP(clean) != nil {
				continue
			}
			if _, already := hostsMap[clean]; already {
				continue
			}
			if resolvedIP := resolveHostnameIPv4WithFallback(clean); resolvedIP != "" {
				hostsMap[clean] = resolvedIP
			}
		}
		if len(hostsMap) > 0 {
			dnsMap["hosts"] = hostsMap
		}
	}

	routingMap, _ := cfg["routing"].(map[string]any)
	if routingMap == nil {
		routingMap = map[string]any{"domainStrategy": "IPIfNonMatch", "rules": []any{}}
		cfg["routing"] = routingMap
	}
	rulesList, _ := routingMap["rules"].([]any)
	hasDnsInternalRule := false
	hasCatchAllProxy := false
	for _, rRaw := range rulesList {
		rMap, ok := rRaw.(map[string]any)
		if !ok {
			continue
		}
		if inTags, ok := rMap["inboundTag"].([]any); ok {
			for _, it := range inTags {
				if it == "dns-internal" {
					hasDnsInternalRule = true
				}
			}
		}
		if nw, ok := rMap["network"].(string); ok && nw == "tcp,udp" && rMap["port"] == nil && rMap["inboundTag"] == nil && rMap["ip"] == nil && rMap["domain"] == nil {
			hasCatchAllProxy = true
		}
	}
	if !hasDnsInternalRule {
		rulesList = append([]any{map[string]any{
			"type":        "field",
			"inboundTag":  []any{"dns-internal"},
			"outboundTag": primaryTag,
		}}, rulesList...)
	}
	if !hasCatchAllProxy {
		rulesList = append(rulesList, map[string]any{
			"type":        "field",
			"network":     "tcp,udp",
			"outboundTag": primaryTag,
		})
	}
	routingMap["rules"] = rulesList

	outBytes, err := json.Marshal(cfg)
	if err != nil {
		return rawJSON
	}
	return string(outBytes)
}

func resolveHostnameIPv4WithFallback(host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	q := buildDNSQueryPacket(host, 1)
	if q != nil {
		tmpEng := &Engine{httpClient: newFragmentedHTTPClient(5)}
		if resp, err := tmpEng.resolveViaDoH(q); err == nil {
			if ip := extractFirstARecord(resp); ip != "" {
				return ip
			}
		}
	}
	return ""
}

func buildDNSQueryPacket(domain string, qtype uint16) []byte {
	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	if len(labels) == 0 {
		return nil
	}
	var buf bytes.Buffer
	buf.Write([]byte{0x42, 0x19, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, lb := range labels {
		if len(lb) == 0 || len(lb) > 63 {
			return nil
		}
		buf.WriteByte(byte(len(lb)))
		buf.WriteString(lb)
	}
	buf.WriteByte(0x00)
	_ = binary.Write(&buf, binary.BigEndian, qtype)
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	return buf.Bytes()
}

func extractFirstARecord(pkt []byte) string {
	if len(pkt) < 12 {
		return ""
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := 12
	skipName := func(p int) (int, bool) {
		for steps := 0; steps < 64 && p < len(pkt); steps++ {
			l := int(pkt[p])
			if l == 0 {
				return p + 1, true
			}
			if l&0xc0 == 0xc0 {
				if p+1 >= len(pkt) {
					return 0, false
				}
				return p + 2, true
			}
			p += 1 + l
		}
		return 0, false
	}
	for i := 0; i < qdCount; i++ {
		var ok bool
		off, ok = skipName(off)
		if !ok || off+4 > len(pkt) {
			return ""
		}
		off += 4
	}
	for i := 0; i < anCount; i++ {
		var ok bool
		off, ok = skipName(off)
		if !ok || off+10 > len(pkt) {
			return ""
		}
		rtype := binary.BigEndian.Uint16(pkt[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			return ""
		}
		if rtype == 1 && rdlen == 4 {
			return net.IP(pkt[off : off+4]).String()
		}
		off += rdlen
	}
	return ""
}

func (e *Engine) verifyDnsSession() {
	defer func() { _ = recover() }()
	e.activeTransport.Store("در حال تست تونل DNS مخصوص تلگرام...")
	dnsQuery := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := e.resolveViaDoH(dnsQuery); err == nil {
		e.markConnected("تونل DNS متصل (فقط تلگرام)", false)
		return
	}
	if _, err := e.resolveViaUDPResolvers(dnsQuery); err == nil {
		e.markConnected("تونل DNS (UDP 53) متصل (فقط تلگرام)", false)
		return
	}
	e.markFailed("هیچ‌کدام از ریزالورهای DNS پاسخ ندادند؛ اینترنت یا ریزالورها را بررسی کنید.", "DNS در دسترس نیست")
}

func selectOptimalPsiphonRegime(fastlyTlsOk bool, fastlyRttMs int64, akamaiTlsOk bool, akamaiRttMs int64, dohOk bool) string {
	bestRtt := int64(99999)
	if fastlyTlsOk && fastlyRttMs < bestRtt {
		bestRtt = fastlyRttMs
	}
	if akamaiTlsOk && akamaiRttMs < bestRtt {
		bestRtt = akamaiRttMs
	}
	if fastlyTlsOk && akamaiTlsOk {
		if bestRtt <= 320 {
			return "hyper"
		}
		if bestRtt <= 650 {
			return "normal"
		}
		return "severe"
	}
	if fastlyTlsOk || akamaiTlsOk {
		if bestRtt <= 380 {
			return "hyper"
		}
		return "severe"
	}
	if dohOk {
		return "severe"
	}
	return "blackout"
}

func (e *Engine) resolveAutoPsiphonRegime() string {
	type probeRes struct {
		ok  bool
		rtt int64
	}
	probeTLS := func(ipPort, sni string) probeRes {
		start := time.Now()
		d := &net.Dialer{Timeout: 1700 * time.Millisecond}
		ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
		defer cancel()
		raw, err := d.DialContext(ctx, "tcp4", ipPort)
		if err != nil {
			return probeRes{}
		}
		defer raw.Close()
		tc := tls.Client(raw, &tls.Config{
			ServerName:         sni,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			return probeRes{}
		}
		rtt := time.Since(start).Milliseconds()
		if rtt < 1 {
			rtt = 1
		}
		return probeRes{ok: true, rtt: rtt}
	}

	var wg sync.WaitGroup
	var fastlyRes, akamaiRes probeRes
	var dohOk atomic.Bool

	wg.Add(3)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		fastlyRes = probeTLS("151.101.2.132:443", "pypi.org")
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		akamaiRes = probeTLS("23.215.0.206:443", "digikala.com")
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		c, err := net.DialTimeout("tcp4", "1.1.1.1:443", 1400*time.Millisecond)
		if err == nil {
			_ = c.Close()
			dohOk.Store(true)
		}
	}()
	wg.Wait()

	return selectOptimalPsiphonRegime(fastlyRes.ok, fastlyRes.rtt, akamaiRes.ok, akamaiRes.rtt, dohOk.Load())
}

// startPsiphonSession connects Psiphon using user SSH/OSSH/Conduit/Multi-CDN Fronting
// (Amazon CloudFront, Fastly, Cloudflare, Azure, Google) and regime-adapted TLS-Record-Split + Ghost-MASQUE rescue.
func (e *Engine) startPsiphonSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	mode := strings.ToLower(strings.TrimSpace(e.profile.PsiphonMode))
	if mode == "" {
		mode = "auto"
	}
	if strings.EqualFold(e.profile.Regime, "auto") {
		e.activeTransport.Store("Psiphon (Auto): سنجش پینگ Fastly/Akamai و انتخاب سریع‌ترین حالت شبکه...")
		resolved := e.resolveAutoPsiphonRegime()
		e.profile.Regime = resolved
	} else if strings.EqualFold(e.profile.Regime, "standard") {
		e.profile.Regime = "hyper"
	}
	directProto := strings.ToLower(strings.TrimSpace(e.profile.PsiphonDirectProto))
	if directProto == "" {
		directProto = "auto"
	}
	cdnProvider := strings.ToLower(strings.TrimSpace(e.profile.PsiphonCdnProvider))
	if cdnProvider == "" {
		cdnProvider = "auto"
	}
	cdnHost := strings.TrimSpace(e.profile.PsiphonCdnHost)
	if cdnHost == "" {
		cdnHost = strings.TrimSpace(e.profile.Sni)
	}
	if cdnHost == "" {
		cdnHost = psiphonDefaultSniForProvider(cdnProvider)
	}

	e.activeTransport.Store(fmt.Sprintf("Psiphon (%s/%s/%s): آماده‌سازی هسته ضد فیلتر...", mode, e.profile.Regime, cdnProvider))

	// Path 1: Built-in Free Psiphon Engine with Multi-CDN Clean Edge Steering, 4-Tunnel Turbo-Steady Pool, Direct & TLS Record Split
	var label string
	switch mode {
	case "cdn-fronting":
		label = "CDN-Fronting"
		e.activeTransport.Store(fmt.Sprintf("Psiphon CDN Fronting (%s): اسکن IPهای تمیز CloudFront/Fastly/CF...", cdnProvider))
	case "conduit":
		label = "Conduit"
		e.activeTransport.Store("Psiphon Conduit: تست رله اشتراکی + چندمسیره...")
	case "turbo-steady":
		label = "Turbo-Steady"
		e.activeTransport.Store(fmt.Sprintf("Psiphon توربو ضدافت (%s): راه‌اندازی ۴ تونل همزمان + چرخش لبه ضدتراتل...", strings.ToUpper(directProto)))
	case "direct":
		label = "Direct"
		e.activeTransport.Store(fmt.Sprintf("Psiphon مستقیم (%s · بدون CDN): آماده‌سازی اتصال مستقیم...", strings.ToUpper(directProto)))
	default:
		label = "Auto"
	}

	userEdges := parsePsiphonEdgeIPs(e.profile.PsiphonCdnEdgeIps)
	e.establishPsiphonFreeBackbone(deadline, label, mode, directProto, cdnProvider, cdnHost, userEdges)
}

func (e *Engine) dialPsiphonSSH(endpoint, user, pass, directProto, cdnHost string) (*ssh.Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	dialNet := "tcp4"
	dialTarget := endpoint
	if h, p, splitErr := net.SplitHostPort(endpoint); splitErr == nil {
		if ip := net.ParseIP(h); ip != nil {
			if ip.To4() == nil {
				dialNet = "tcp6"
			}
		} else if resolved := resolveMciCleanIPv4(h); resolved != "" {
			dialTarget = net.JoinHostPort(resolved, p)
		} else {
			dialNet = "tcp"
		}
	}

	d := &net.Dialer{Timeout: 9 * time.Second}
	raw, err := d.DialContext(ctx, dialNet, dialTarget)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}

	fMin, fMax, maxW, lim := sanitizePsiphonFragParams(e.profile.Regime, 0)
	var transport net.Conn = &mciFragmentingConn{
		Conn:           raw,
		fragMin:        fMin,
		fragMax:        fMax,
		maxFragWrites:  maxW,
		fragLimitBytes: lim,
	}

	if directProto == "tls-ossh" {
		tConn := tls.Client(transport, &tls.Config{
			ServerName:         cdnHost,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		if err := tConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		transport = tConn
	}

	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}
	cc, chans, reqs, err := ssh.NewClientConn(transport, endpoint, sshCfg)
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

func psiphonDefaultSniForProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "fastly-pypi", "fastly-http":
		return "pypi.org"
	case "fastly":
		return "global.fastly.net"
	case "akamai":
		return "digikala.com"
	case "cloudfront":
		return "d1.cloudfront.net"
	case "azure":
		return "ajax.aspnetcdn.com"
	case "google":
		return "fonts.googleapis.com"
	case "cloudflare":
		return "cloudflare-dns.com"
	default:
		return "pypi.org"
	}
}

func classifyPsiphonCdnProvider(host, preferredProvider string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "" {
		switch {
		case strings.Contains(h, "s3.amazonaws.com") || strings.Contains(h, "github.com") || strings.Contains(h, "raw.githubusercontent.com"):
			return "direct"
		case strings.Contains(h, "cloudfront.net"):
			return "cloudfront"
		case strings.Contains(h, "fastly.net") || strings.Contains(h, "fastlylb.net") || strings.Contains(h, "fastly") || h == "pypi.org" || h == "www.python.org":
			return "fastly"
		case strings.Contains(h, "akamai") || strings.Contains(h, "edgesuite") || h == "digikala.com" || h == "aparat.com":
			return "akamai"
		case strings.Contains(h, "azureedge.net") || strings.Contains(h, "msecnd.net") || strings.Contains(h, "aspnetcdn.com") || strings.Contains(h, "trafficmanager.net"):
			return "azure"
		case strings.Contains(h, "googleapis.com") || strings.Contains(h, "appspot.com") || strings.Contains(h, "gstatic.com") || strings.Contains(h, "googleusercontent.com") || strings.Contains(h, "ggpht.com"):
			return "google"
		case strings.Contains(h, "cloudflare") || strings.Contains(h, "workers.dev") || strings.Contains(h, "pages.dev"):
			return "cloudflare"
		}
	}
	pref := strings.ToLower(strings.TrimSpace(preferredProvider))
	if pref == "fastly-pypi" || pref == "fastly-http" {
		return "fastly"
	}
	if pref != "" && pref != "auto" {
		return pref
	}
	return "auto"
}

func parsePsiphonEdgeIPs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	})
	var out []string
	seen := make(map[string]bool)
	for _, f := range fields {
		tok := strings.TrimSpace(f)
		if tok == "" {
			continue
		}
		if h, p, err := net.SplitHostPort(tok); err == nil {
			if ip := net.ParseIP(h); ip != nil && p != "" {
				norm := net.JoinHostPort(ip.String(), p)
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
			}
			continue
		}
		if ip := net.ParseIP(tok); ip != nil {
			norm := net.JoinHostPort(ip.String(), "443")
			if !seen[norm] {
				seen[norm] = true
				out = append(out, norm)
			}
		}
	}
	return out
}

func poolForPsiphonProvider(provider string) []string {
	return poolForPsiphonProviderWithMode(provider, false)
}

func poolForPsiphonProviderWithMode(provider string, deepScan bool) []string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "fastly-pypi", "fastly":
		out := append([]string(nil), psiphonFastlyIps...)
		if deepScan {
			out = append(out, psiphonDeepFastlyIps...)
		}
		return out
	case "fastly-http":
		out := append([]string(nil), psiphonFastlyHttpIps...)
		if deepScan {
			out = append(out, psiphonDeepFastlyHttpIps...)
		}
		return out
	case "akamai":
		out := append([]string(nil), psiphonAkamaiIps...)
		if deepScan {
			out = append(out, psiphonDeepAkamaiIps...)
		}
		return out
	case "cloudfront":
		out := append([]string(nil), psiphonCloudFrontIps...)
		if deepScan {
			out = append(out, psiphonDeepCloudFrontIps...)
		}
		return out
	case "cloudflare":
		out := append([]string(nil), psiphonCloudflareCdnIps...)
		if deepScan {
			out = append(out, psiphonDeepCloudflareIps...)
		}
		return out
	case "azure":
		return append([]string(nil), psiphonAzureCdnIps...)
	case "google":
		return append([]string(nil), psiphonGoogleCdnIps...)
	default:
		out := make([]string, 0, 64)
		if deepScan {
			out = append(out, psiphonFastlyIps...)
			out = append(out, psiphonDeepFastlyIps...)
			out = append(out, psiphonAkamaiIps...)
			out = append(out, psiphonDeepAkamaiIps...)
			out = append(out, psiphonFastlyHttpIps...)
			out = append(out, psiphonDeepFastlyHttpIps...)
			out = append(out, psiphonCloudFrontIps...)
			out = append(out, psiphonDeepCloudFrontIps...)
			out = append(out, psiphonCloudflareCdnIps...)
			out = append(out, psiphonDeepCloudflareIps...)
		} else {
			out = append(out, psiphonFastlyIps[:6]...)
			out = append(out, psiphonAkamaiIps[:4]...)
			out = append(out, psiphonFastlyHttpIps[:3]...)
			out = append(out, psiphonCloudFrontIps[:3]...)
			out = append(out, psiphonCloudflareCdnIps[:3]...)
		}
		return out
	}
}

// isPsiphonSinkholeIP catches Iran ISP DNS sinkholes (10.10.34.x) as well as spoofed loopback/private/CG-NAT/multicast IPs.
func isPsiphonSinkholeIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// RFC 6598 CG-NAT 100.64.0.0/10 frequently used as ISP transparent block-page / sinkhole
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return isIranSinkholeIP(ip4)
}

func skipDNSName(pkt []byte, p int) (int, bool) {
	for steps := 0; steps < 64 && p < len(pkt); steps++ {
		l := int(pkt[p])
		if l == 0 {
			return p + 1, true
		}
		if l&0xc0 == 0xc0 {
			if p+1 >= len(pkt) {
				return 0, false
			}
			return p + 2, true
		}
		if l&0xc0 != 0 || p+1+l >= len(pkt) {
			return 0, false
		}
		p += 1 + l
	}
	return 0, false
}

func extractAllARecords(dnsPacket []byte) []string {
	if len(dnsPacket) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(dnsPacket[4:6]))
	anCount := int(binary.BigEndian.Uint16(dnsPacket[6:8]))
	off := 12
	for q := 0; q < qdCount && off < len(dnsPacket); q++ {
		next, ok := skipDNSName(dnsPacket, off)
		if !ok || next+4 > len(dnsPacket) {
			return nil
		}
		off = next + 4
	}
	var ips []string
	seen := make(map[string]bool)
	for a := 0; a < anCount && off < len(dnsPacket); a++ {
		next, ok := skipDNSName(dnsPacket, off)
		if !ok || next+10 > len(dnsPacket) {
			break
		}
		rType := binary.BigEndian.Uint16(dnsPacket[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(dnsPacket[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(dnsPacket) {
			break
		}
		if rType == 1 && rdLen == 4 {
			ip := net.IP(dnsPacket[rdataOff : rdataOff+4])
			if !isPsiphonSinkholeIP(ip) {
				s := ip.String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			}
		}
		off = rdataOff + rdLen
	}
	return ips
}

type psiphonMultiDnsCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

var (
	psiphonDnsCacheMu sync.Mutex
	psiphonDnsCache   = make(map[string]psiphonMultiDnsCacheEntry)
)

// resolvePsiphonCleanIPs resolves via Multi-Provider TLS-Fragmented DoH FIRST in filtered regimes so poisoned ISP DNS is bypassed.
func resolvePsiphonCleanIPs(host string, regime string) []string {
	clean := strings.TrimSpace(host)
	if clean == "" {
		return nil
	}
	if ip := net.ParseIP(clean); ip != nil {
		if isPsiphonSinkholeIP(ip) {
			return nil
		}
		return []string{ip.String()}
	}

	psiphonDnsCacheMu.Lock()
	if ent, ok := psiphonDnsCache[clean]; ok && time.Now().Before(ent.expiresAt) && len(ent.ips) > 0 {
		res := append([]string(nil), ent.ips...)
		psiphonDnsCacheMu.Unlock()
		return res
	}
	psiphonDnsCacheMu.Unlock()

	if regime != "standard" {
		if q := buildDNSQueryPacket(clean, 1); q != nil {
			if resp := resolvePsiphonViaMultiDoH(q); len(resp) > 0 {
				if ips := extractAllARecords(resp); len(ips) > 0 {
					psiphonDnsCacheMu.Lock()
					psiphonDnsCache[clean] = psiphonMultiDnsCacheEntry{ips: ips, expiresAt: time.Now().Add(4 * time.Minute)}
					psiphonDnsCacheMu.Unlock()
					return append([]string(nil), ips...)
				}
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
	defer cancel()
	if rawIPs, err := net.DefaultResolver.LookupIP(ctx, "ip4", clean); err == nil {
		var out []string
		for _, ip := range rawIPs {
			if ip4 := ip.To4(); ip4 != nil && !isPsiphonSinkholeIP(ip4) {
				out = append(out, ip4.String())
			}
		}
		if len(out) > 0 {
			psiphonDnsCacheMu.Lock()
			psiphonDnsCache[clean] = psiphonMultiDnsCacheEntry{ips: out, expiresAt: time.Now().Add(3 * time.Minute)}
			psiphonDnsCacheMu.Unlock()
			return out
		}
	}

	if q := buildDNSQueryPacket(clean, 1); q != nil {
		if resp := resolvePsiphonViaMultiDoH(q); len(resp) > 0 {
			if ips := extractAllARecords(resp); len(ips) > 0 {
				psiphonDnsCacheMu.Lock()
				psiphonDnsCache[clean] = psiphonMultiDnsCacheEntry{ips: ips, expiresAt: time.Now().Add(4 * time.Minute)}
				psiphonDnsCacheMu.Unlock()
				return append([]string(nil), ips...)
			}
		}
	}
	return nil
}

func resolvePsiphonViaMultiDoH(query []byte) []byte {
	type dohTarget struct {
		url  string
		host string
	}
	targets := []dohTarget{
		{"https://188.114.97.3/dns-query", "cloudflare-dns.com"},
		{"https://8.8.8.8/dns-query", "dns.google"},
		{"https://162.159.135.42/dns-query", "cloudflare-dns.com"},
		{"https://9.9.9.9:5053/dns-query", "dns.quad9.net"},
		{"https://8.8.4.4/dns-query", "dns.google"},
	}
	client := newFragmentedHTTPClient(9)
	for _, tgt := range targets {
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 2600*time.Millisecond)
		req, err := http.NewRequestWithContext(reqCtx, "POST", tgt.url, bytes.NewReader(query))
		if err != nil {
			reqCancel()
			continue
		}
		req.Host = tgt.host
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			reqCancel()
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		reqCancel()
		if resp.StatusCode == http.StatusOK && rErr == nil && len(body) > 12 {
			return body
		}
	}
	return nil
}

// probePsiphonCdnEdge verifies real Psiphon-meek reachability:
// - For port 80 HTTP No-SNI edges: sends split HTTP request to Fastly Psiphon host
// - For port 443 TLS edges: performs TLS Record-Split handshake with fake clean SNI (e.g., pypi.org / digikala.com)
//   and checks that the CDN forwards a real HTTP response (filtering out 503/DPI resets).
func probePsiphonCdnEdge(ipPort, sni, regime string, timeout time.Duration) (int64, bool) {
	if timeout < 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}
	start := time.Now()
	_, portStr, _ := net.SplitHostPort(ipPort)
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp4", ipPort)
	if err != nil {
		return 0, false
	}
	defer raw.Close()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))

	fragConn := &psiphonSmartConn{
		Conn:   raw,
		regime: regime,
	}
	if fragConn.regime == "standard" {
		fragConn.regime = "severe"
	}

	if portStr == "80" {
		probeReq := "HEAD / HTTP/1.1\r\nHost: nonink-sectrojan-shat.psiphon3.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
		if _, wErr := io.WriteString(fragConn, probeReq); wErr != nil {
			return 0, false
		}
		buf := make([]byte, 128)
		rn, _ := raw.Read(buf)
		if rn <= 0 {
			return 0, false
		}
		headStr := string(buf[:rn])
		if !strings.HasPrefix(headStr, "HTTP/") || strings.Contains(headStr, " 403 ") || strings.Contains(headStr, " 503 ") {
			return 0, false
		}
		rtt := time.Since(start).Milliseconds()
		if rtt < 1 {
			rtt = 1
		}
		return rtt, true
	}

	tlsSni := strings.TrimSpace(sni)
	if tlsSni == "" {
		tlsSni = "pypi.org"
	}
	tConn := tls.Client(fragConn, &tls.Config{
		ServerName:         tlsSni,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: true,
	})
	if err := tConn.Handshake(); err != nil {
		return 0, false
	}
	testHost := tlsSni
	if tlsSni == "pypi.org" || tlsSni == "www.python.org" || tlsSni == "global.fastly.net" {
		// Verify this Fastly PoP actually routes Psiphon meek backend (404/200 OK, not 503)
		testHost = "nonink-sectrojan-shat.psiphon3.com"
	} else if tlsSni == "digikala.com" || tlsSni == "aparat.com" || tlsSni == "www.akamai.com" {
		testHost = "engual-enity-vireacy.psiphon3.com"
	}
	_, wErr := io.WriteString(tConn, fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", testHost))
	if wErr != nil {
		_ = tConn.Close()
		return 0, false
	}
	buf := make([]byte, 128)
	rn, _ := tConn.Read(buf)
	_ = tConn.Close()
	if rn <= 0 {
		return 0, false
	}
	headStr := string(buf[:rn])
	if !strings.HasPrefix(headStr, "HTTP/") || strings.Contains(headStr, " 503 ") || strings.Contains(headStr, " 403 ") {
		return 0, false
	}
	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}
	return rtt, true
}

type PsiphonCdnScannedEdge struct {
	Endpoint  string `json:"endpoint"`
	Provider  string `json:"provider"`
	Sni       string `json:"sni"`
	LatencyMs int64  `json:"latency_ms"`
}

type psiphonCdnScanResponse struct {
	Ok        bool                    `json:"ok"`
	Best      string                  `json:"best"`
	Endpoints []PsiphonCdnScannedEdge `json:"endpoints"`
	Error     string                  `json:"error"`
}

func scanPsiphonCdnEdges(provider, sni, regime string, extraEdges []string, maxBudget time.Duration) []PsiphonCdnScannedEdge {
	return scanPsiphonCdnEdgesWithMode(provider, sni, regime, extraEdges, maxBudget, false)
}

func scanPsiphonCdnEdgesWithMode(provider, sni, regime string, extraEdges []string, maxBudget time.Duration, deepScan bool) []PsiphonCdnScannedEdge {
	provNorm := strings.ToLower(strings.TrimSpace(provider))
	if provNorm == "" {
		provNorm = "auto"
	}
	effSni := strings.TrimSpace(sni)
	if effSni == "" {
		effSni = psiphonDefaultSniForProvider(provNorm)
	}

	type cand struct {
		ep   string
		prov string
		sni  string
	}
	var cands []cand
	seen := make(map[string]bool)
	addCand := func(ep, p, s string) {
		if ep == "" || seen[ep] {
			return
		}
		seen[ep] = true
		cands = append(cands, cand{ep: ep, prov: p, sni: s})
	}

	for _, u := range extraEdges {
		addCand(u, classifyPsiphonCdnProvider("", provNorm), effSni)
	}
	if provNorm == "auto" {
		fastlyList := psiphonFastlyIps[:6]
		akamaiList := psiphonAkamaiIps[:4]
		fastlyHttpList := psiphonFastlyHttpIps[:3]
		cfFrontList := psiphonCloudFrontIps[:3]
		cfCdnList := psiphonCloudflareCdnIps[:3]
		if deepScan {
			fastlyList = append(append([]string(nil), psiphonFastlyIps...), psiphonDeepFastlyIps...)
			akamaiList = append(append([]string(nil), psiphonAkamaiIps...), psiphonDeepAkamaiIps...)
			fastlyHttpList = append(append([]string(nil), psiphonFastlyHttpIps...), psiphonDeepFastlyHttpIps...)
			cfFrontList = append(append([]string(nil), psiphonCloudFrontIps...), psiphonDeepCloudFrontIps...)
			cfCdnList = append(append([]string(nil), psiphonCloudflareCdnIps...), psiphonDeepCloudflareIps...)
		}
		for _, ep := range fastlyList {
			addCand(ep, "fastly", "pypi.org")
		}
		for _, ep := range akamaiList {
			addCand(ep, "akamai", "digikala.com")
		}
		for _, ep := range fastlyHttpList {
			addCand(ep, "fastly", "no-sni")
		}
		for _, ep := range cfFrontList {
			addCand(ep, "cloudfront", "d1.cloudfront.net")
		}
		for _, ep := range cfCdnList {
			addCand(ep, "cloudflare", "cloudflare-dns.com")
		}
	} else {
		pKey := classifyPsiphonCdnProvider("", provNorm)
		for _, ep := range poolForPsiphonProviderWithMode(provNorm, deepScan) {
			addCand(ep, pKey, effSni)
		}
	}

	if len(cands) == 0 {
		return nil
	}
	if maxBudget < 1500*time.Millisecond {
		maxBudget = 2800 * time.Millisecond
	}

	workers := 8
	if deepScan {
		workers = 12
	}

	var mu sync.Mutex
	var results []PsiphonCdnScannedEdge
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	stopDeadline := time.Now().Add(maxBudget)

	for _, c := range cands {
		if time.Now().After(stopDeadline) {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(item cand) {
			defer func() { _ = recover() }()
			defer wg.Done()
			defer func() { <-sem }()
			rem := time.Until(stopDeadline)
			if rem < 900*time.Millisecond {
				rem = 900 * time.Millisecond
			}
			if rem > 2600*time.Millisecond {
				rem = 2600 * time.Millisecond
			}
			if rtt, ok := probePsiphonCdnEdge(item.ep, item.sni, regime, rem); ok {
				mu.Lock()
				results = append(results, PsiphonCdnScannedEdge{
					Endpoint:  item.ep,
					Provider:  item.prov,
					Sni:       item.sni,
					LatencyMs: rtt,
				})
				mu.Unlock()
			}
		}(c)
	}
	wg.Wait()

	for i := 1; i < len(results); i++ {
		cur := results[i]
		j := i - 1
		for j >= 0 && results[j].LatencyMs > cur.LatencyMs {
			results[j+1] = results[j]
			j--
		}
		results[j+1] = cur
	}
	return results
}

// ScanPsiphonCdnJSON scans clean multi-CDN edge IPs (Fastly pypi.org/HTTP, Akamai, CloudFront, Cloudflare).
func ScanPsiphonCdnJSON(provider, sni string) string {
	return ScanPsiphonCdnDeepJSON(provider, sni, false)
}

// ScanPsiphonCdnDeepJSON runs standard or expanded Deep Scan over multi-CDN edge IPs for Psiphon.
func ScanPsiphonCdnDeepJSON(provider, sni string, deepScan bool) string {
	encode := func(r psiphonCdnScanResponse) string {
		b, err := json.Marshal(r)
		if err != nil {
			return `{"ok":false,"endpoints":[],"error":"marshal error"}`
		}
		return string(b)
	}
	budget := 5500 * time.Millisecond
	if deepScan {
		budget = 8500 * time.Millisecond
	}
	results := scanPsiphonCdnEdgesWithMode(provider, sni, "severe", nil, budget, deepScan)
	if len(results) == 0 {
		return encode(psiphonCdnScanResponse{
			Ok:        false,
			Endpoints: []PsiphonCdnScannedEdge{},
			Error:     "هیچ IP تمیز CDN به تونل سایفون پاسخ نداد؛ حالت Auto (Fastly pypi.org / No SNI) را امتحان کنید.",
		})
	}
	return encode(psiphonCdnScanResponse{
		Ok:        true,
		Best:      results[0].Endpoint,
		Endpoints: results,
		Error:     "",
	})
}

func (e *Engine) verifyCdnFrontingPool(cdnHost string) string {
	edges := scanPsiphonCdnEdges("auto", cdnHost, "severe", nil, 3200*time.Millisecond)
	if len(edges) > 0 {
		return edges[0].Endpoint
	}
	return ""
}

func buildPsiphonCountryCycle(preferred string) []string {
	norm := strings.ToUpper(strings.TrimSpace(preferred))
	if norm == "AUTO" {
		norm = ""
	}
	defaults := []string{"DE", "NL", "GB", "FI", "SE", "CH", "FR", "AT", "", "US"}
	out := make([]string, 0, len(defaults)+1)
	seen := make(map[string]bool, len(defaults)+1)
	out = append(out, norm)
	seen[norm] = true
	for _, c := range defaults {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func sanitizePsiphonFragParams(regime string, attempt int) (fragMin, fragMax, maxWrites, limitBytes int) {
	if regime == "hyper" && attempt == 0 {
		return 12, 22, 1, 180
	}
	if regime == "standard" && attempt == 0 {
		return 14, 24, 1, 220
	}
	if regime == "blackout" || attempt >= 2 {
		return 3, 7, 3, 280
	}
	if regime == "severe" || attempt == 1 {
		return 5, 11, 3, 256
	}
	return 8, 16, 2, 220
}

// splitTLSClientHelloToRecords splits a monolithic TLS 1.2/1.3 ClientHello record (0x16 0x03 ...)
// into multiple compliant RFC TLS Handshake records so DPI SNI extractors fail while CDNs reassemble cleanly.
func splitTLSClientHelloToRecords(pkt []byte, chunkMin, chunkMax int) [][]byte {
	if len(pkt) < 6 || pkt[0] != 0x16 || pkt[1] != 0x03 {
		return [][]byte{pkt}
	}
	recLen := int(pkt[3])<<8 | int(pkt[4])
	if recLen <= 0 || 5+recLen > len(pkt) {
		return [][]byte{pkt}
	}
	if chunkMin < 2 {
		chunkMin = 3
	}
	if chunkMax < chunkMin {
		chunkMax = chunkMin + 5
	}
	verMajor := pkt[1]
	verMinor := pkt[2]
	hsPayload := pkt[5 : 5+recLen]
	tail := pkt[5+recLen:]

	if len(hsPayload) <= chunkMin {
		return [][]byte{pkt}
	}

	var records [][]byte
	span := chunkMax - chunkMin + 1
	for off := 0; off < len(hsPayload); {
		step := chunkMin + (int(mciRandByte()) % span)
		if len(hsPayload)-off < step {
			step = len(hsPayload) - off
		}
		chunk := hsPayload[off : off+step]
		rec := make([]byte, 5+len(chunk))
		rec[0] = 0x16
		rec[1] = verMajor
		rec[2] = verMinor
		rec[3] = byte(len(chunk) >> 8)
		rec[4] = byte(len(chunk))
		copy(rec[5:], chunk)
		records = append(records, rec)
		off += step
	}
	if len(tail) > 0 {
		records = append(records, tail)
	}
	return records
}

// psiphonSmartConn applies RFC-compliant TLS Record Splitting for TLS handshakes, HTTP header fragmentation
// for cleartext Meek/HTTP requests, and light banner-safe splitting for binary OSSH/SSH.
type psiphonSmartConn struct {
	net.Conn
	regime     string
	attempt    int
	mu         sync.Mutex
	writesDone int
}

func (c *psiphonSmartConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.writesDone == 0 && len(p) > 6 && p[0] == 0x16 && p[1] == 0x03 {
		c.writesDone++
		if c.regime == "standard" && c.attempt == 0 {
			return c.Conn.Write(p)
		}
		fMin, fMax, _, _ := sanitizePsiphonFragParams(c.regime, c.attempt)
		records := splitTLSClientHelloToRecords(p, fMin, fMax)
		if len(records) <= 1 {
			return c.Conn.Write(p)
		}
		for i, rec := range records {
			if _, err := c.Conn.Write(rec); err != nil {
				return 0, err
			}
			if i+1 < len(records) {
				time.Sleep(time.Duration(1+(int(mciRandByte())%3)) * time.Millisecond)
			}
		}
		return len(p), nil
	}

	if c.writesDone == 0 && (bytes.HasPrefix(p, []byte("GET ")) || bytes.HasPrefix(p, []byte("POST ")) || bytes.HasPrefix(p, []byte("CONNECT ")) || bytes.HasPrefix(p, []byte("HEAD "))) {
		c.writesDone++
		if c.regime == "standard" && c.attempt == 0 {
			return c.Conn.Write(p)
		}
		fMin, fMax, _, _ := sanitizePsiphonFragParams(c.regime, c.attempt)
		span := fMax - fMin + 1
		if span < 1 {
			span = 1
		}
		limit := len(p)
		if limit > 180 {
			limit = 180
		}
		written := 0
		for off := 0; off < limit; {
			step := fMin + (int(mciRandByte()) % span)
			end := off + step
			if end > limit {
				end = limit
			}
			n, err := c.Conn.Write(p[off:end])
			written += n
			if err != nil {
				return written, err
			}
			off = end
			if off < limit {
				time.Sleep(time.Duration(1+(int(mciRandByte())%3)) * time.Millisecond)
			}
		}
		if limit < len(p) {
			n2, err2 := c.Conn.Write(p[limit:])
			written += n2
			return written, err2
		}
		return written, nil
	}

	// Non-TLS binary SSH/OSSH banner/initial writes: preserve framing speed in standard/hyper/normal, gentle split in severe/blackout
	if c.writesDone < 2 && len(p) > 20 && c.regime != "standard" && c.regime != "hyper" {
		c.writesDone++
		fMin, fMax, _, lim := sanitizePsiphonFragParams(c.regime, c.attempt)
		if c.regime == "normal" {
			fMin, fMax, lim = 14, 24, 96
		}
		span := fMax - fMin + 1
		if span < 1 {
			span = 1
		}
		limit := len(p)
		if lim > 0 && limit > lim {
			limit = lim
		}
		written := 0
		for off := 0; off < limit; {
			step := fMin + (int(mciRandByte()) % span)
			end := off + step
			if end > limit {
				end = limit
			}
			n, err := c.Conn.Write(p[off:end])
			written += n
			if err != nil {
				return written, err
			}
			off = end
		}
		if limit < len(p) {
			n2, err2 := c.Conn.Write(p[limit:])
			written += n2
			return written, err2
		}
		return written, nil
	}
	c.writesDone++
	return c.Conn.Write(p)
}

func (c *psiphonSmartConn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return nil
}

func probePsiphonSocks5Ready(socksAddr string, budget time.Duration) error {
	if budget < 900*time.Millisecond {
		budget = 900 * time.Millisecond
	}
	sub := budget / 2
	if sub < 800*time.Millisecond {
		sub = budget
	}
	if err := probeSocks5Target(socksAddr, "cp.cloudflare.com", 80, "", sub); err == nil {
		return nil
	}
	if err := probeSocks5Target(socksAddr, "www.gstatic.com", 80, "", sub); err == nil {
		return nil
	}
	return probeSocks5Target(socksAddr, "1.1.1.1", 443, "cloudflare-dns.com", sub)
}

func (e *Engine) ensurePsiphonMasqueLeg(ctx context.Context) *mciSwarmLeg {
	if ctx.Err() != nil || !e.running.Load() {
		return nil
	}
	idCtx, idCancel := context.WithTimeout(ctx, 8*time.Second)
	id, err := e.getOrEnrollMciMasque(idCtx)
	idCancel()
	if err != nil || id == nil {
		return nil
	}

	endpoints := id.endpoints
	if len(endpoints) == 0 {
		endpoints = mciMasqueEndpoints
	}

	type dialRes struct {
		leg *mciSwarmLeg
	}
	winCh := make(chan dialRes, 1)
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()

	maxTry := len(endpoints)
	if maxTry > 4 {
		maxTry = 4
	}
	var wg sync.WaitGroup
	for i := 0; i < maxTry; i++ {
		ep := endpoints[i]
		wg.Add(1)
		go func(idx int, epAddr string) {
			defer func() { _ = recover() }()
			defer wg.Done()
			leg, dErr := e.dialMciMasqueLeg(dialCtx, id, epAddr, fmt.Sprintf("psi-masq-%d", idx))
			if dErr != nil || leg == nil {
				return
			}
			select {
			case winCh <- dialRes{leg: leg}:
			default:
				leg.closeNow()
			}
		}(i, ep)
	}
	doneAll := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(doneAll)
	}()

	select {
	case res := <-winCh:
		dialCancel()
		return res.leg
	case <-doneAll:
		select {
		case res := <-winCh:
			return res.leg
		default:
			return nil
		}
	case <-dialCtx.Done():
		select {
		case res := <-winCh:
			return res.leg
		default:
			return nil
		}
	}
}

func copyFileSimple(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// clonePsiphonDbInto preserves Psiphon's learned psiphon.boltdb across stage escalations instead of cold-starting empty.
func clonePsiphonDbInto(srcDir, dstDir string) {
	if srcDir == "" || dstDir == "" || srcDir == dstDir {
		return
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	_ = os.MkdirAll(dstDir, 0o700)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".lock") {
			continue
		}
		_ = copyFileSimple(filepath.Join(srcDir, name), filepath.Join(dstDir, name))
	}
}

const psiphonLastGoodFileName = "ramer_psiphon_last_good.json"

type psiphonLastGoodConfig struct {
	Mode           string `json:"mode"`
	DirectProto    string `json:"direct_proto"`
	TunnelProtocol string `json:"tunnel_protocol"`
	CdnProvider    string `json:"cdn_provider"`
	CdnHost        string `json:"cdn_host"`
	EdgeEndpoint   string `json:"edge_endpoint"`
	ServerRegion   string `json:"server_region"`
	RouteLabel     string `json:"route_label"`
	UsedMasque     bool   `json:"used_masque"`
	SavedAtUnix    int64  `json:"saved_at_unix"`
}

var psiphonLastGoodMu sync.Mutex

func savePsiphonLastGood(baseDir string, cfg psiphonLastGoodConfig) error {
	if strings.TrimSpace(baseDir) == "" {
		return errors.New("empty psiphon baseDir")
	}
	if cfg.SavedAtUnix == 0 {
		cfg.SavedAtUnix = time.Now().Unix()
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	psiphonLastGoodMu.Lock()
	defer psiphonLastGoodMu.Unlock()
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return err
	}
	target := filepath.Join(baseDir, psiphonLastGoodFileName)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func loadPsiphonLastGood(baseDir string) (psiphonLastGoodConfig, bool) {
	var cfg psiphonLastGoodConfig
	if strings.TrimSpace(baseDir) == "" {
		return cfg, false
	}
	psiphonLastGoodMu.Lock()
	defer psiphonLastGoodMu.Unlock()
	raw, err := os.ReadFile(filepath.Join(baseDir, psiphonLastGoodFileName))
	if err != nil || len(raw) == 0 {
		return cfg, false
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return psiphonLastGoodConfig{}, false
	}
	if cfg.Mode == "" && cfg.EdgeEndpoint == "" && cfg.TunnelProtocol == "" {
		return psiphonLastGoodConfig{}, false
	}
	return cfg, true
}

func updatePsiphonLastGoodRegion(baseDir, region string) {
	reg := strings.ToUpper(strings.TrimSpace(region))
	if reg == "" || strings.TrimSpace(baseDir) == "" {
		return
	}
	cfg, ok := loadPsiphonLastGood(baseDir)
	if !ok || strings.EqualFold(cfg.ServerRegion, reg) {
		return
	}
	cfg.ServerRegion = reg
	cfg.SavedAtUnix = time.Now().Unix()
	_ = savePsiphonLastGood(baseDir, cfg)
}

func isPsiphonLastGoodCompatible(mode, directProto string, cfg psiphonLastGoodConfig) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	cm := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cm == "" {
		return false
	}
	// Never lock future Auto connections into slow throttled CDN fronting; Auto should always retry fast direct routes first.
	if m == "auto" && (cm == "cdn-fronting" || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(cfg.TunnelProtocol)), "FRONTED-")) {
		return false
	}
	if m != "" && m != "auto" && m != cm {
		return false
	}
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cdp := strings.ToLower(strings.TrimSpace(cfg.DirectProto))
	if m == "direct" && dp != "" && dp != "auto" && cdp != "" && dp != cdp {
		return false
	}
	return cfg.EdgeEndpoint != "" || cfg.TunnelProtocol != "" || cfg.RouteLabel != "" || cfg.UsedMasque
}

func prependUniqueEdge(edge string, edges []string) []string {
	cleaned := strings.TrimSpace(edge)
	out := make([]string, 0, len(edges)+1)
	seen := map[string]bool{}
	if cleaned != "" {
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	for _, item := range edges {
		t := strings.TrimSpace(item)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func probePsiphonSavedEdgeReachable(edgeEP, sni string, timeout time.Duration) bool {
	edgeEP = strings.TrimSpace(edgeEP)
	if edgeEP == "" {
		return false
	}
	h, p, err := net.SplitHostPort(edgeEP)
	if err != nil || h == "" {
		return false
	}
	if p == "" {
		p = "443"
		edgeEP = net.JoinHostPort(h, p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", edgeEP)
	if err != nil {
		return false
	}
	if p == "443" || p == "8443" {
		srvName := strings.TrimSpace(sni)
		if srvName == "" {
			srvName = "pypi.org"
		}
		tc := tls.Client(raw, &tls.Config{
			ServerName:         srvName,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
			InsecureSkipVerify: true,
		})
		hsErr := tc.HandshakeContext(ctx)
		_ = tc.Close()
		return hsErr == nil
	}
	_ = raw.Close()
	return true
}

type psiphonActiveHandle struct {
	cancel          context.CancelFunc
	done            chan struct{}
	runErrCh        chan error
	connectedAt     time.Time
	savedConfig     psiphonLastGoodConfig
	connectedProto  string
	connectedRegion string
	edgeEndpoint    string
}

// evaluatePsiphonEarlyHealth switches ONLY on true controller exit/disconnect
// so slow/bursty mobile browsing or light streams are never torn down mid-session.
func evaluatePsiphonEarlyHealth(
	elapsed time.Duration,
	exited bool,
	activeTxDelta int64,
	rxDelta int64,
	sinceLastRx time.Duration,
	peakRxBps int64,
	currentRxBps int64,
) (bool, string) {
	_ = elapsed
	_ = activeTxDelta
	_ = rxDelta
	_ = sinceLastRx
	_ = peakRxBps
	_ = currentRxBps
	if exited {
		return true, "disconnect"
	}
	return false, ""
}

// establishPsiphonFreeBackbone runs direct psiphon-tunnel-core with embedded live servers,
// strict last-working connection Phase 0 test, 50 Beast-Mode workers, strong European PoP priority,
// and automatic reconnect only when the tunnel genuinely exits/disconnects.
func (e *Engine) establishPsiphonFreeBackbone(
	deadline time.Time,
	modeLabel string,
	mode string,
	directProto string,
	cdnProvider string,
	cdnHost string,
	userEdges []string,
) {
	defer func() { _ = recover() }()

	// Wait cleanly for any previous controller instance to release BoltDB before starting
	activePsiphonMu.Lock()
	prevGlobalDone := activePsiphonDone
	activePsiphonMu.Unlock()
	if prevGlobalDone != nil {
		select {
		case <-prevGlobalDone:
		case <-e.stopCh:
			return
		case <-time.After(2200 * time.Millisecond):
		}
	}

	bridge, bridgeLn, bridgeAddrPort, err := startPsiphonSocks5Bridge(e.profile.Regime, e.psiphonDialTracker, "", e.stopCh)
	if err != nil {
		if e.running.Load() {
			e.markFailed("خطا در آماده‌سازی پل ارتباطی Psiphon: "+err.Error(), "خطای Psiphon")
		}
		return
	}
	bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)

	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		_ = bridgeLn.Close()
		bridge.closeAllConns()
		return
	}
	e.psiphonBridgeLn = bridgeLn
	e.psiphonBridgeSrv = bridge
	e.mu.Unlock()

	// Always use one stable persistent datastore directory per app install — NEVER rm -rf while BoltDB is open!
	baseDir := strings.TrimSpace(e.profile.PsiphonDataDir)
	if baseDir == "" {
		baseDir = filepath.Join(os.TempDir(), "ramvpn-psiphon")
	}
	if mkErr := os.MkdirAll(baseDir, 0o700); mkErr != nil {
		if e.running.Load() {
			e.markFailed("عدم دسترسی به پوشه ذخیره Psiphon: "+mkErr.Error(), "خطای حافظه Psiphon")
		}
		return
	}

	// Background Ghost-MASQUE warmer in Auto / Turbo-Steady / Conduit (never interrupts CDN Fronting)
	var bgMasqueOnce sync.Once
	startBgMasqueWarmup := func(curMode string) {
		if curMode == "cdn-fronting" {
			return
		}
		bgMasqueOnce.Do(func() {
			go func() {
				defer func() { _ = recover() }()
				mCtx, mCancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer mCancel()
				leg := e.ensurePsiphonMasqueLeg(mCtx)
				if leg == nil {
					return
				}
				e.mu.Lock()
				if e.running.Load() && !e.psiphonReady.Load() {
					e.psiphonMasqueLeg = leg
					bridge.masqueLeg.Store(leg)
				} else {
					leg.closeNow()
				}
				e.mu.Unlock()
			}()
		})
	}

	runControllerPass := func(
		passAttempt int,
		passDeadline time.Time,
		passMode string,
		passDirectProto string,
		passCdnProv string,
		passCdnHost string,
		passCountry string,
		passHintProto string,
		strictHint bool,
		passBudget time.Duration,
		passDesc string,
	) (*psiphonActiveHandle, bool, string) {
		if !e.running.Load() || passBudget < 3*time.Second {
			return nil, false, ""
		}

		bridge.resetWin()
		bridge.attempt.Store(int32(passAttempt))
		bridge.strictWebPorts.Store(passMode == "cdn-fronting")

		psiphonAddrPort, apErr := allocateFreeLoopbackAddrPort()
		if apErr != nil {
			return nil, false, apErr.Error()
		}
		psiphonAddrStr := psiphonAddrPort.String()

		pCtx, pCancel := context.WithCancel(context.Background())
		attemptDone := make(chan struct{})
		e.mu.Lock()
		if !e.running.Load() {
			e.mu.Unlock()
			pCancel()
			close(attemptDone)
			return nil, false, ""
		}
		e.psiphonCancel = pCancel
		e.psiphonDone = attemptDone
		e.mu.Unlock()

		activePsiphonMu.Lock()
		activePsiphonDone = attemptDone
		activePsiphonMu.Unlock()

		tunnelUpCh := make(chan string, 2)
		runErrCh := make(chan error, 1)
		var connectedProto atomic.Value
		connectedProto.Store("")
		var connectedRegion atomic.Value
		connectedRegion.Store("")

		go func(cCode string, ap netip.AddrPort) {
			defer close(attemptDone)
			defer func() {
				if r := recover(); r != nil {
					select {
					case runErrCh <- fmt.Errorf("psiphon panic: %v", r):
					default:
					}
				}
			}()
			err := runDirectPsiphonControllerWithOptions(
				pCtx,
				bridgeAddrPort,
				baseDir,
				ap,
				cCode,
				passMode,
				passDirectProto,
				passHintProto,
				strictHint,
				int(passBudget.Seconds()),
				e.profile.isPsiphonBeastMode(),
				func(evType string, data map[string]any) {
					switch evType {
					case "ConnectingServer":
						if tp, ok := data["tunnelProtocol"].(string); ok && tp != "" {
							connectedProto.Store(tp)
						}
					case "ConnectedServerRegion":
						if reg, ok := data["serverRegion"].(string); ok && reg != "" {
							regUpper := strings.ToUpper(strings.TrimSpace(reg))
							connectedRegion.Store(regUpper)
							if len(regUpper) == 2 {
								e.activeCountry.Store(regUpper)
							}
							if e.running.Load() && e.psiphonReady.Load() {
								tp, _ := connectedProto.Load().(string)
								if tp != "" {
									e.activeTransport.Store(fmt.Sprintf("Psiphon متصل (%s · %s)", tp, regUpper))
								}
								updatePsiphonLastGoodRegion(baseDir, regUpper)
							}
						}
					case "Tunnels":
						if cnt, ok := data["count"].(float64); ok && cnt > 0 {
							tp, _ := connectedProto.Load().(string)
							if tp == "" {
								tp = passDesc
							}
							select {
							case tunnelUpCh <- tp:
							default:
							}
						}
					case "EstablishTunnelTimeout":
						select {
						case runErrCh <- errors.New("establish tunnel timeout"):
						default:
						}
					}
				},
			)
			select {
			case runErrCh <- err:
			default:
			}
		}(passCountry, psiphonAddrPort)

		e.activeTransport.Store(passDesc)

		attemptDeadline := time.Now().Add(passBudget)
		if attemptDeadline.After(passDeadline) {
			attemptDeadline = passDeadline
		}
		attemptStart := time.Now()
		bgWarmupTriggered := false
		exitedEarly := false
		connectedViaNotice := false
		connectedProtoName := passDesc
		var errMsg string

		buildSavedConfig := func() psiphonLastGoodConfig {
			win := bridge.snapshotWin()
			tpRaw, _ := connectedProto.Load().(string)
			if tpRaw == "" {
				tpRaw = passHintProto
			}
			srvReg, _ := connectedRegion.Load().(string)
			if srvReg == "" {
				srvReg = strings.ToUpper(strings.TrimSpace(passCountry))
			}
			effProv := win.CdnProvider
			if effProv == "" {
				effProv = passCdnProv
			}
			effHost := win.CdnHost
			if effHost == "" {
				effHost = passCdnHost
			}
			effRoute := win.RouteLabel
			if effRoute == "" {
				effRoute = bridge.lastRouteLabel()
			}
			return psiphonLastGoodConfig{
				Mode:           passMode,
				DirectProto:    passDirectProto,
				TunnelProtocol: tpRaw,
				CdnProvider:    effProv,
				CdnHost:        effHost,
				EdgeEndpoint:   win.EdgeEndpoint,
				ServerRegion:   srvReg,
				RouteLabel:     effRoute,
				UsedMasque:     win.UsedMasque,
				SavedAtUnix:    time.Now().Unix(),
			}
		}

		markPassConnected := func(bannerText string) *psiphonActiveHandle {
			saved := buildSavedConfig()
			_ = savePsiphonLastGood(baseDir, saved)
			if len(saved.ServerRegion) == 2 && saved.ServerRegion != "AUTO" {
				e.activeCountry.Store(saved.ServerRegion)
			}
			e.markConnected(bannerText, false)
			return &psiphonActiveHandle{
				cancel:          pCancel,
				done:            attemptDone,
				runErrCh:        runErrCh,
				connectedAt:     time.Now(),
				savedConfig:     saved,
				connectedProto:  saved.TunnelProtocol,
				connectedRegion: saved.ServerRegion,
				edgeEndpoint:    saved.EdgeEndpoint,
			}
		}

		for e.running.Load() && time.Now().Before(attemptDeadline) {
			if !bgWarmupTriggered && time.Since(attemptStart) >= 12*time.Second &&
				(passMode == "conduit" || e.profile.Regime == "hyper" || ((passMode == "auto" || passMode == "turbo-steady") && (e.profile.Regime == "severe" || e.profile.Regime == "blackout"))) {
				bgWarmupTriggered = true
				startBgMasqueWarmup(passMode)
			}

			select {
			case <-e.stopCh:
				pCancel()
				bridge.closeAllConns()
				select {
				case <-attemptDone:
				case <-time.After(1200 * time.Millisecond):
				}
				return nil, false, ""
			case protoName := <-tunnelUpCh:
				connectedViaNotice = true
				if protoName != "" {
					connectedProtoName = protoName
				}
			case rErr := <-runErrCh:
				if rErr != nil {
					errMsg = rErr.Error()
				}
				exitedEarly = true
			case <-time.After(300 * time.Millisecond):
			}
			if exitedEarly {
				break
			}

			// When Tunnels count > 0, confirm local SOCKS5 port accepts data and markConnected WITHOUT canceling pCtx!
			if connectedViaNotice || time.Since(attemptStart) >= 2000*time.Millisecond {
				stepBudget := 2200 * time.Millisecond
				if rem := time.Until(attemptDeadline); rem < stepBudget {
					stepBudget = rem
				}
				if stepBudget >= 600*time.Millisecond {
					if connectedViaNotice {
						if lnTest, dErr := net.DialTimeout("tcp", psiphonAddrStr, 1200*time.Millisecond); dErr == nil {
							_ = lnTest.Close()
							e.mu.Lock()
							if !e.running.Load() {
								e.mu.Unlock()
								pCancel()
								bridge.closeAllConns()
								select {
								case <-attemptDone:
								case <-time.After(1200 * time.Millisecond):
								}
								return nil, false, ""
							}
							e.psiphonSocksAddr = psiphonAddrStr
							e.mu.Unlock()
							e.psiphonReady.Store(true)
							routeInfo := bridge.lastRouteLabel()
							srvReg, _ := connectedRegion.Load().(string)
							bannerParts := []string{connectedProtoName}
							if srvReg != "" {
								bannerParts = append(bannerParts, srvReg)
							}
							if routeInfo != "" {
								bannerParts = append(bannerParts, routeInfo)
							}
							h := markPassConnected(fmt.Sprintf("Psiphon متصل (%s)", strings.Join(bannerParts, " · ")))
							return h, true, ""
						}
					} else if probeErr := probePsiphonSocks5Ready(psiphonAddrStr, stepBudget); probeErr == nil {
						e.mu.Lock()
						if !e.running.Load() {
							e.mu.Unlock()
							pCancel()
							bridge.closeAllConns()
							select {
							case <-attemptDone:
							case <-time.After(1200 * time.Millisecond):
							}
							return nil, false, ""
						}
						e.psiphonSocksAddr = psiphonAddrStr
						e.mu.Unlock()
						e.psiphonReady.Store(true)
						srvReg, _ := connectedRegion.Load().(string)
						banner := fmt.Sprintf("Psiphon متصل (%s · %s)", modeLabel, connectedProtoName)
						if srvReg != "" {
							banner = fmt.Sprintf("Psiphon متصل (%s · %s · %s)", modeLabel, srvReg, connectedProtoName)
						}
						h := markPassConnected(banner)
						return h, true, ""
					}
				}
			}
		}

		// Failed or timed out -> cancel cleanly and wait for CloseDataStore before next pass
		pCancel()
		bridge.closeAllConns()
		select {
		case <-attemptDone:
		case <-e.stopCh:
			return nil, false, ""
		case <-time.After(2200 * time.Millisecond):
		}
		if e.psiphonDialTracker != nil {
			e.psiphonDialTracker.quarantineRecent(30 * time.Second)
		}
		return nil, false, errMsg
	}

	prevLastGood, hasPrevLastGood := loadPsiphonLastGood(baseDir)
	lastErrMsg := ""
	tryLastGoodPhase0 := true
	activeDeadline := deadline
	regionPasses := resolvePsiphonRegionPasses(e.profile.PsiphonRegion)
	preferredCountry := regionPasses[0]
	workerTag := "16W"
	if e.profile.isPsiphonBeastMode() {
		workerTag = "Beast 50W"
	}
	preScanned := false

	for e.running.Load() {
		var activeHandle *psiphonActiveHandle

		// Phase 0: Strict Save-and-Retry-First — test ONLY the verified last successful protocol, IP, SNI & region first!
		if tryLastGoodPhase0 {
			tryLastGoodPhase0 = false
			if hasPrevLastGood && isPsiphonLastGoodCompatible(mode, directProto, prevLastGood) && e.running.Load() && time.Until(activeDeadline) > 8*time.Second {
				lgMode := prevLastGood.Mode
				if lgMode == "" {
					lgMode = mode
				}
				lgDirectProto := prevLastGood.DirectProto
				if lgDirectProto == "" {
					lgDirectProto = directProto
				}
				lgCdnProv := prevLastGood.CdnProvider
				if lgCdnProv == "" {
					lgCdnProv = cdnProvider
				}
				lgCdnHost := prevLastGood.CdnHost
				if lgCdnHost == "" {
					lgCdnHost = cdnHost
				}
				lgRegion := ""
				reqReg := strings.ToUpper(strings.TrimSpace(e.profile.PsiphonRegion))
				if reqReg != "" && reqReg != "AUTO" {
					lgRegion = reqReg
				} else {
					lgRegion = strings.ToUpper(strings.TrimSpace(prevLastGood.ServerRegion))
				}

				edgeReachable := true
				if lgMode != "direct" && !prevLastGood.UsedMasque && prevLastGood.EdgeEndpoint != "" {
					e.activeTransport.Store(fmt.Sprintf("Psiphon: تست اول آخرین اتصال موفق (%s)...", prevLastGood.EdgeEndpoint))
					edgeReachable = probePsiphonSavedEdgeReachable(prevLastGood.EdgeEndpoint, lgCdnHost, 1600*time.Millisecond)
				}
				if edgeReachable {
					mergedEdges := prependUniqueEdge(prevLastGood.EdgeEndpoint, userEdges)
					bridge.setOptions(lgMode, lgDirectProto, lgCdnProv, lgCdnHost, mergedEdges)
					bridge.setPreferredEdge(prevLastGood.EdgeEndpoint, true)
					if prevLastGood.EdgeEndpoint != "" && lgCdnProv != "" {
						bridge.updateVerifiedEdges([]PsiphonCdnScannedEdge{{
							Provider:  lgCdnProv,
							Endpoint:  prevLastGood.EdgeEndpoint,
							Sni:       lgCdnHost,
							LatencyMs: 40,
						}})
					}

					fastBudget := 9 * time.Second
					if rem := time.Until(activeDeadline); rem < fastBudget*2 {
						fastBudget = rem / 2
					}
					hintDesc := prevLastGood.TunnelProtocol
					if hintDesc == "" {
						hintDesc = prevLastGood.RouteLabel
					}
					if hintDesc == "" {
						hintDesc = lgMode
					}
					if prevLastGood.EdgeEndpoint != "" {
						hintDesc = fmt.Sprintf("%s · %s", hintDesc, prevLastGood.EdgeEndpoint)
					}
					if lgRegion != "" {
						hintDesc = fmt.Sprintf("%s · %s", hintDesc, lgRegion)
					}
					h, ok, err0 := runControllerPass(
						0,
						activeDeadline,
						lgMode,
						lgDirectProto,
						lgCdnProv,
						lgCdnHost,
						lgRegion,
						prevLastGood.TunnelProtocol,
						true,
						fastBudget,
						fmt.Sprintf("Psiphon: تست آخرین اتصال موفق (%s)...", hintDesc),
					)
					if ok && h != nil {
						activeHandle = h
					} else if err0 != "" {
						lastErrMsg = err0
					}
				} else if e.psiphonDialTracker != nil && prevLastGood.EdgeEndpoint != "" {
					if eh, _, sErr := net.SplitHostPort(prevLastGood.EdgeEndpoint); sErr == nil && eh != "" {
						e.psiphonDialTracker.markBad(eh, 30*time.Second)
					}
				}
				if activeHandle == nil && e.running.Load() {
					bridge.setPreferredEdge("", false)
					bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
					e.activeTransport.Store("Psiphon: آخرین مسیر پاسخ نداد؛ ورود سریع به سرورهای پرسرعت...")
				}
			}
		}

		// Lazy CDN edge scanner helper: runs upfront for cdn-fronting/turbo-steady, OR only when Auto escalates past direct routes.
		ensureCdnScanned := func() {
			if preScanned || !e.running.Load() || time.Until(activeDeadline) <= 8*time.Second {
				return
			}
			preScanned = true
			scanBudget := 2200 * time.Millisecond
			if e.profile.PsiphonDeepScan {
				scanBudget = 4500 * time.Millisecond
				e.activeTransport.Store(fmt.Sprintf("Psiphon (%s): اسکن عمیق (Deep Scan) لبه‌های CDN...", modeLabel))
			}
			edges := scanPsiphonCdnEdgesWithMode(cdnProvider, cdnHost, e.profile.Regime, userEdges, scanBudget, e.profile.PsiphonDeepScan)
			if len(edges) > 0 {
				bridge.updateVerifiedEdges(edges)
				e.activeTransport.Store(fmt.Sprintf("Psiphon (%s): %d لبه تمیز CDN آماده شد (%dms)", modeLabel, len(edges), edges[0].LatencyMs))
			}
		}

		if activeHandle == nil && (mode == "cdn-fronting" || mode == "turbo-steady") {
			ensureCdnScanned()
		}

		// Search all country passes (including US) in multi-round loops across full activeDeadline;
		// in Auto mode: Direct Fast (OSSH/TLS/Unfronted) -> Direct Native UDP QUIC -> Turbo-Steady (4T) -> CDN Fronting last-resort.
		if activeHandle == nil {
			type autoRoundSpec struct {
				roundMode   string
				roundDirect string
			}
			autoRounds := []autoRoundSpec{
				{roundMode: "auto", roundDirect: directProto},
				{roundMode: "direct", roundDirect: "quic-obfs"},
				{roundMode: "turbo-steady", roundDirect: directProto},
				{roundMode: "cdn-fronting", roundDirect: directProto},
			}
			totalPassIdx := 0
			for searchRound := 0; e.running.Load() && activeHandle == nil && time.Until(activeDeadline) > 3*time.Second; searchRound++ {
				if searchRound > 0 {
					select {
					case <-e.stopCh:
						return
					case <-time.After(300 * time.Millisecond):
					}
				}
				roundMode := mode
				roundDirect := directProto
				if mode == "auto" {
					spec := autoRounds[searchRound%len(autoRounds)]
					roundMode = spec.roundMode
					roundDirect = spec.roundDirect
				}
				if roundMode == "turbo-steady" || roundMode == "cdn-fronting" {
					ensureCdnScanned()
				}
				bridge.setOptions(roundMode, roundDirect, cdnProvider, cdnHost, userEdges)

				for attempt, country := range regionPasses {
					if !e.running.Load() || time.Now().After(activeDeadline) {
						break
					}
					remTotal := time.Until(activeDeadline)
					if remTotal < 3*time.Second {
						break
					}
					totalPassIdx++

					countryLabel := country
					if countryLabel == "" {
						countryLabel = "Auto"
					}
					stageDesc := fmt.Sprintf("%s · %s", workerTag, countryLabel)
					switch {
					case roundMode == "cdn-fronting":
						stageDesc = fmt.Sprintf("CDN Fronting (%s · %s · %s)", cdnProvider, workerTag, countryLabel)
					case roundMode == "turbo-steady":
						stageDesc = fmt.Sprintf("توربو ضدافت 4T (%s · %s)", workerTag, countryLabel)
					case roundMode == "direct" && roundDirect == "quic-obfs":
						stageDesc = fmt.Sprintf("QUIC-OSSH مستقیم (%s · %s)", workerTag, countryLabel)
					case roundMode == "direct":
						stageDesc = fmt.Sprintf("Direct %s (%s · %s)", strings.ToUpper(roundDirect), workerTag, countryLabel)
					case roundMode == "auto":
						stageDesc = fmt.Sprintf("Auto مستقیم پرسرعت · %s (%s)", workerTag, countryLabel)
					}

					stageBudget := remTotal
					if len(regionPasses) > 1 {
						budgetsSec := []int{15, 13, 12, 11, 10, 10}
						if mode == "auto" && (roundMode == "auto" || roundMode == "direct") {
							budgetsSec = []int{11, 10, 9, 8, 8, 8}
						}
						maxCap := time.Duration(budgetsSec[len(budgetsSec)-1]) * time.Second
						if attempt < len(budgetsSec) {
							maxCap = time.Duration(budgetsSec[attempt]) * time.Second
						}
						if remTotal > maxCap {
							stageBudget = maxCap
						}
					} else if mode == "auto" && remTotal > 22*time.Second {
						stageBudget = 22 * time.Second
					}

					h, ok, errStr := runControllerPass(
						totalPassIdx,
						activeDeadline,
						roundMode,
						roundDirect,
						cdnProvider,
						cdnHost,
						country,
						"",
						false,
						stageBudget,
						fmt.Sprintf("Psiphon (%s): %s...", modeLabel, stageDesc),
					)
					if ok && h != nil {
						activeHandle = h
						break
					}
					if errStr != "" {
						lastErrMsg = errStr
					}
				}
			}
		}

		if activeHandle == nil {
			break
		}

		// Post-connect monitor: saves last_good after 15s and only switches when the Psiphon tunnel genuinely exits
		stabilized := false
		shouldSwitch := false

		e.triggerCountryProbeAsync()

		ticker := time.NewTicker(1500 * time.Millisecond)
		for e.running.Load() {
			select {
			case <-e.stopCh:
				ticker.Stop()
				activeHandle.cancel()
				bridge.closeAllConns()
				select {
				case <-activeHandle.done:
				case <-time.After(2200 * time.Millisecond):
				}
				return
			case <-activeHandle.done:
				shouldSwitch = true
			case rErr := <-activeHandle.runErrCh:
				if rErr != nil {
					lastErrMsg = rErr.Error()
				}
				shouldSwitch = true
			case now := <-ticker.C:
				elapsed := now.Sub(activeHandle.connectedAt)
				if !stabilized && elapsed >= 15*time.Second {
					stabilized = true
					latest := activeHandle.savedConfig
					if curReg, _ := e.activeCountry.Load().(string); len(curReg) == 2 {
						latest.ServerRegion = curReg
					}
					if win := bridge.snapshotWin(); win.EdgeEndpoint != "" {
						latest.EdgeEndpoint = win.EdgeEndpoint
						if win.RouteLabel != "" {
							latest.RouteLabel = win.RouteLabel
						}
					}
					latest.SavedAtUnix = time.Now().Unix()
					_ = savePsiphonLastGood(baseDir, latest)
					prevLastGood = latest
					hasPrevLastGood = true
				}
			}

			if shouldSwitch {
				break
			}
		}
		ticker.Stop()

		if !shouldSwitch || !e.running.Load() {
			activeHandle.cancel()
			bridge.closeAllConns()
			select {
			case <-activeHandle.done:
			case <-time.After(2200 * time.Millisecond):
			}
			return
		}

		if !stabilized && hasPrevLastGood {
			_ = savePsiphonLastGood(baseDir, prevLastGood)
		}
		if e.psiphonDialTracker != nil {
			if activeHandle.edgeEndpoint != "" {
				if eh, _, sErr := net.SplitHostPort(activeHandle.edgeEndpoint); sErr == nil && eh != "" {
					e.psiphonDialTracker.markBad(eh, 60*time.Second)
				}
			}
			e.psiphonDialTracker.quarantineRecent(45 * time.Second)
		}

		e.psiphonReady.Store(false)
		e.connectState.Store("connecting")
		e.activeTransport.Store("Psiphon: قطع ناگهانی سرور؛ انتقال سریع به سرور جدید...")

		activeHandle.cancel()
		bridge.closeAllConns()
		select {
		case <-activeHandle.done:
		case <-e.stopCh:
			return
		case <-time.After(2200 * time.Millisecond):
		}

		bridge.setPreferredEdge("", false)
		bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
		failoverSec := e.timeoutSec
		if failoverSec < 90 {
			failoverSec = 90
		}
		activeDeadline = time.Now().Add(time.Duration(failoverSec) * time.Second)
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Psiphon (%s) تا %d ثانیه برقرار نشد؛ لطفاً حالت توربو ضدافت (Turbo Steady) یا Auto یا CDN Fronting را امتحان کنید.", modeLabel, e.timeoutSec)
		if mode == "cdn-fronting" && preferredCountry != "" {
			failMsg = fmt.Sprintf("در حالت CDN Fronting سرور فعالی برای کشور %s یافت نشد؛ منطقه را روی Auto بگذارید یا از حالت توربو ضدافت استفاده کنید.", preferredCountry)
		}
		if lastErrMsg != "" {
			failMsg += " (" + lastErrMsg + ")"
		}
		e.markFailed(failMsg, "اتصال Psiphon ناموفق")
	}
}

func allocateFreeLoopbackAddrPort() (netip.AddrPort, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port)), nil
}

type psiphonBridgeWinDetails struct {
	EdgeEndpoint string
	CdnProvider  string
	CdnHost      string
	RouteLabel   string
	UsedMasque   bool
}

type psiphonSocksBridge struct {
	regime           string
	optsMu           sync.RWMutex
	mode             string
	directProto      string
	cdnProvider      string
	cdnHost          string
	userEdges        []string
	edgesMu          sync.RWMutex
	edgesByProv      map[string][]string
	allScanned       []string
	guard            *mciDialGuard
	frontIp          string
	attempt          atomic.Int32
	connSeq          atomic.Uint64
	lastRoute        atomic.Value
	preferredEdge    atomic.Value
	preferExactFirst atomic.Bool
	strictWebPorts   atomic.Bool
	masqueLeg        atomic.Pointer[mciSwarmLeg]
	winMu            sync.Mutex
	lastWin          psiphonBridgeWinDetails
	totalTxBytes     atomic.Int64
	totalRxBytes     atomic.Int64
	lastTxNano       atomic.Int64
	lastRxNano       atomic.Int64
	connsMu          sync.Mutex
	activeConns      map[net.Conn]struct{}
}

func (b *psiphonSocksBridge) setOptions(mode, directProto, cdnProvider, cdnHost string, userEdges []string) {
	b.optsMu.Lock()
	b.mode = strings.ToLower(strings.TrimSpace(mode))
	b.directProto = strings.ToLower(strings.TrimSpace(directProto))
	b.cdnProvider = strings.ToLower(strings.TrimSpace(cdnProvider))
	b.cdnHost = strings.TrimSpace(cdnHost)
	b.userEdges = append([]string(nil), userEdges...)
	b.optsMu.Unlock()
	b.lastRoute.Store("")
}

func (b *psiphonSocksBridge) snapshotOptions() (mode, directProto, cdnProvider, cdnHost string, userEdges []string) {
	b.optsMu.RLock()
	mode = b.mode
	directProto = b.directProto
	cdnProvider = b.cdnProvider
	cdnHost = b.cdnHost
	if len(b.userEdges) > 0 {
		userEdges = append([]string(nil), b.userEdges...)
	}
	b.optsMu.RUnlock()
	return mode, directProto, cdnProvider, cdnHost, userEdges
}

func (b *psiphonSocksBridge) setPreferredEdge(edge string, exactFirst bool) {
	b.preferredEdge.Store(strings.TrimSpace(edge))
	b.preferExactFirst.Store(exactFirst)
}

func (b *psiphonSocksBridge) resetWin() {
	b.winMu.Lock()
	b.lastWin = psiphonBridgeWinDetails{}
	b.winMu.Unlock()
	b.lastRoute.Store("")
}

func (b *psiphonSocksBridge) recordWin(edgeEP, cdnProv, cdnHost, routeLabel string, usedMasque bool) {
	b.winMu.Lock()
	b.lastWin = psiphonBridgeWinDetails{
		EdgeEndpoint: strings.TrimSpace(edgeEP),
		CdnProvider:  strings.TrimSpace(cdnProv),
		CdnHost:      strings.TrimSpace(cdnHost),
		RouteLabel:   strings.TrimSpace(routeLabel),
		UsedMasque:   usedMasque,
	}
	b.winMu.Unlock()
}

func (b *psiphonSocksBridge) snapshotWin() psiphonBridgeWinDetails {
	b.winMu.Lock()
	defer b.winMu.Unlock()
	return b.lastWin
}

func (b *psiphonSocksBridge) lastRouteLabel() string {
	v, _ := b.lastRoute.Load().(string)
	return v
}

func (b *psiphonSocksBridge) updateVerifiedEdges(edges []PsiphonCdnScannedEdge) {
	b.edgesMu.Lock()
	defer b.edgesMu.Unlock()
	if b.edgesByProv == nil {
		b.edgesByProv = make(map[string][]string)
	}
	var all []string
	for _, ed := range edges {
		b.edgesByProv[ed.Provider] = append(b.edgesByProv[ed.Provider], ed.Endpoint)
		all = append(all, ed.Endpoint)
	}
	b.allScanned = all
}

func (b *psiphonSocksBridge) trackConn(c net.Conn) {
	if c == nil {
		return
	}
	b.connsMu.Lock()
	if b.activeConns == nil {
		b.activeConns = make(map[net.Conn]struct{})
	}
	b.activeConns[c] = struct{}{}
	b.connsMu.Unlock()
}

func (b *psiphonSocksBridge) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	b.connsMu.Lock()
	delete(b.activeConns, c)
	b.connsMu.Unlock()
}

func (b *psiphonSocksBridge) closeAllConns() {
	b.connsMu.Lock()
	conns := make([]net.Conn, 0, len(b.activeConns))
	for c := range b.activeConns {
		conns = append(conns, c)
	}
	b.activeConns = make(map[net.Conn]struct{})
	b.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func rotateSliceByOffset(items []string, offset uint64) []string {
	if len(items) <= 1 || offset == 0 {
		return append([]string(nil), items...)
	}
	shift := int(offset % uint64(len(items)))
	if shift == 0 {
		return append([]string(nil), items...)
	}
	out := make([]string, 0, len(items))
	out = append(out, items[shift:]...)
	out = append(out, items[:shift]...)
	return out
}

// evaluatePsiphonCarrierThrottle detects complete zero-RX DPI blackholing
// without severing legitimate slow or bursty traffic.
func evaluatePsiphonCarrierThrottle(
	txSinceRx int64,
	sinceLastRx time.Duration,
	sinceLastTx time.Duration,
	windowElapsed time.Duration,
	windowTx int64,
	windowRx int64,
) bool {
	_ = windowElapsed
	_ = windowTx
	_ = windowRx
	if txSinceRx >= 64*1024 && sinceLastRx >= 12*time.Second && sinceLastTx <= 5*time.Second {
		return true
	}
	return false
}

func (b *psiphonSocksBridge) buildCandidateTargets(host string, port int) []string {
	return b.buildCandidateTargetsWithSeq(host, port, 0)
}

func (b *psiphonSocksBridge) buildCandidateTargetsWithSeq(host string, port int, seq uint64) []string {
	portStr := strconv.Itoa(port)
	var out []string
	seen := make(map[string]bool)
	addTargetTo := func(dst *[]string, addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" || seen[addr] {
			return
		}
		hOnly, _, _ := net.SplitHostPort(addr)
		if hOnly == "" {
			hOnly = addr
		}
		if b.guard != nil && b.guard.isBad(hOnly) {
			return
		}
		seen[addr] = true
		*dst = append(*dst, addr)
	}

	snapMode, snapDirectProto, snapCdnProv, _, snapUserEdges := b.snapshotOptions()
	isWebPort := port == 443 || port == 80 || port == 8443 || port == 2053 || port == 2083
	parsedIP := net.ParseIP(host)
	isStrictDirect := snapMode == "direct" && snapDirectProto != "meek" && !isCdnFrontingDomain(host)
	provFallback := snapCdnProv
	if isStrictDirect {
		provFallback = "direct"
	}
	prov := classifyPsiphonCdnProvider(host, provFallback)

	var cdnCandidates []string
	// 0. Saved last-good edge IP stays un-rotated at index 0 when exact-first retry is active
	prefEdge, _ := b.preferredEdge.Load().(string)
	exactFirst := b.preferExactFirst.Load() && prefEdge != ""
	if exactFirst && !isStrictDirect && isWebPort {
		if ph, _, pErr := net.SplitHostPort(prefEdge); pErr == nil && ph != "" {
			addTargetTo(&out, net.JoinHostPort(ph, portStr))
		} else if cleanPref := strings.Trim(prefEdge, "[]"); cleanPref != "" {
			addTargetTo(&out, net.JoinHostPort(cleanPref, portStr))
		}
	}

	// 1. User-supplied clean CDN Edge IPs (Shir-o-Khorshid style) take top priority for CDN fronting dials
	if !isStrictDirect && isWebPort && len(snapUserEdges) > 0 && (snapMode == "cdn-fronting" || snapMode == "auto" || snapMode == "turbo-steady" || isCdnFrontingDomain(host)) {
		for _, ue := range snapUserEdges {
			ue = strings.TrimSpace(ue)
			if uh, _, err := net.SplitHostPort(ue); err == nil && uh != "" {
				addTargetTo(&cdnCandidates, net.JoinHostPort(uh, portStr))
			} else if cleanHost := strings.Trim(ue, "[]"); cleanHost != "" {
				addTargetTo(&cdnCandidates, net.JoinHostPort(cleanHost, portStr))
			}
		}
	}

	// 2. Scanned & curated verified clean CDN edge IPs matching the detected CDN provider
	if !isStrictDirect && isWebPort && parsedIP == nil && prov != "direct" {
		b.edgesMu.RLock()
		if list := b.edgesByProv[prov]; len(list) > 0 {
			for _, ep := range list {
				if eh, _, err := net.SplitHostPort(ep); err == nil {
					addTargetTo(&cdnCandidates, net.JoinHostPort(eh, portStr))
				}
			}
		}
		if prov != "auto" {
			poolKey := prov
			if prov == "fastly" && port == 80 {
				poolKey = "fastly-http"
			}
			for _, ep := range poolForPsiphonProvider(poolKey) {
				if len(cdnCandidates) >= 7 {
					break
				}
				if eh, _, err := net.SplitHostPort(ep); err == nil {
					addTargetTo(&cdnCandidates, net.JoinHostPort(eh, portStr))
				}
			}
		}
		b.edgesMu.RUnlock()
	}

	// Distribute parallel tunnels across distinct CDN edge IPs in Turbo-Steady & Auto modes (skipping rotation during exact-first probe)
	if !exactFirst && len(cdnCandidates) > 1 && seq > 0 && (snapMode == "turbo-steady" || snapMode == "auto") {
		cdnCandidates = rotateSliceByOffset(cdnCandidates, seq)
	}
	out = append(out, cdnCandidates...)

	// 3. DoH / clean resolved A-records for domain targets
	if parsedIP != nil {
		if !isPsiphonSinkholeIP(parsedIP) {
			addTargetTo(&out, net.JoinHostPort(parsedIP.String(), portStr))
		}
	} else {
		for _, ipStr := range resolvePsiphonCleanIPs(host, b.regime) {
			addTargetTo(&out, net.JoinHostPort(ipStr, portStr))
		}
		if len(out) == 0 {
			addTargetTo(&out, net.JoinHostPort(host, portStr))
		}
	}

	// 4. Optional legacy single frontIp fallback
	if !isStrictDirect && b.frontIp != "" && port == 443 && parsedIP == nil && prov != "direct" {
		if fHost, _, fErr := net.SplitHostPort(b.frontIp); fErr == nil && fHost != "" {
			addTargetTo(&out, net.JoinHostPort(fHost, "443"))
		}
	}

	// 5. Fallback scanned CDN edge IPs if hostname isn't resolving in blackout mode
	if !isStrictDirect && b.regime == "blackout" && port == 443 && parsedIP == nil && prov != "direct" && len(out) < 3 {
		b.edgesMu.RLock()
		for _, ep := range b.allScanned {
			if len(out) >= 4 {
				break
			}
			addTargetTo(&out, ep)
		}
		b.edgesMu.RUnlock()
	}
	return out
}

// racePsiphonDial performs Happy-Eyeballs concurrent dialing across up to 3 candidate targets so blocked IPs never stall.
func (b *psiphonSocksBridge) racePsiphonDial(candidates []string, timeout time.Duration) (net.Conn, string, error) {
	if len(candidates) == 0 {
		return nil, "", errors.New("no dial candidates")
	}
	maxRace := len(candidates)
	if maxRace > 3 {
		maxRace = 3
	}
	if maxRace == 1 {
		c, err := net.DialTimeout("tcp", candidates[0], timeout)
		h, _, _ := net.SplitHostPort(candidates[0])
		return c, h, err
	}

	type dialAttempt struct {
		c    net.Conn
		host string
		err  error
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resCh := make(chan dialAttempt, maxRace)

	for i := 0; i < maxRace; i++ {
		addr := candidates[i]
		go func(idx int, tgt string) {
			defer func() { _ = recover() }()
			if idx > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(idx*110) * time.Millisecond):
				}
			}
			d := &net.Dialer{Timeout: timeout}
			c, err := d.DialContext(ctx, "tcp", tgt)
			h, _, _ := net.SplitHostPort(tgt)
			if err == nil && c != nil {
				select {
				case resCh <- dialAttempt{c: c, host: h}:
				case <-ctx.Done():
					_ = c.Close()
				}
				return
			}
			select {
			case resCh <- dialAttempt{host: h, err: err}:
			case <-ctx.Done():
			}
		}(i, addr)
	}

	var lastErr error
	failures := 0
	for failures < maxRace {
		select {
		case res := <-resCh:
			if res.c != nil && res.err == nil {
				cancel()
				return res.c, res.host, nil
			}
			if res.err != nil {
				lastErr = res.err
				if b.guard != nil && res.host != "" {
					b.guard.markBad(res.host, 20*time.Second)
				}
			}
			failures++
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, "", lastErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all psiphon dial candidates failed")
	}
	return nil, "", lastErr
}

// startDirectSocks5Bridge keeps backward-compatible bridge creation forwarding to Psiphon's Anti-DPI bridge.
func startDirectSocks5Bridge(fragSize int, stopCh <-chan struct{}) (net.Listener, netip.AddrPort, error) {
	regime := "normal"
	if fragSize == 0 {
		regime = "standard"
	}
	_, ln, ap, err := startPsiphonSocks5Bridge(regime, nil, "", stopCh)
	return ln, ap, err
}

// startPsiphonSocks5Bridge serves a Shir-o-Khorshid style Multi-CDN Anti-DPI SOCKS5 relay for Psiphon
// supporting TLS-Upgraded Clean-SNI Fronting (pypi.org / digikala.com on :443), HTTP No-SNI Header Splitting (:80),
// TLS ClientHello Record Splitting, and Multi-DoH sinkhole defense.
func startPsiphonSocks5Bridge(
	regime string,
	guard *mciDialGuard,
	frontIp string,
	stopCh <-chan struct{},
) (*psiphonSocksBridge, net.Listener, netip.AddrPort, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, netip.AddrPort{}, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(tcpAddr.Port))
	bridge := &psiphonSocksBridge{
		regime:      regime,
		guard:       guard,
		frontIp:     strings.TrimSpace(frontIp),
		edgesByProv: make(map[string][]string),
		activeConns: make(map[net.Conn]struct{}),
	}

	go func() {
		defer func() { _ = recover() }()
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
					return
				}
			}
			go bridge.serveConn(c)
		}
	}()
	return bridge, ln, ap, nil
}

func (b *psiphonSocksBridge) serveConn(c net.Conn) {
	defer func() { _ = recover() }()
	b.trackConn(c)
	defer func() {
		b.untrackConn(c)
		_ = c.Close()
	}()

	buf := make([]byte, 512)
	if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 0x01 {
		return
	}
	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		dLen := int(buf[0])
		if _, err := io.ReadFull(c, buf[:dLen]); err != nil {
			return
		}
		host = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])

	isWebPort := port == 443 || port == 80 || port == 8443 || port == 2053 || port == 2083
	// In strict CDN-Fronting mode, reject non-web ports immediately so all 30 workers focus on CDN fronting
	if b.strictWebPorts.Load() && !isWebPort {
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	seq := b.connSeq.Add(1)
	snapMode, _, snapCdnProv, snapCdnHost, _ := b.snapshotOptions()
	allowed, detectedProv, upgradeToTLS, effPort, frontSni, routeLabel := resolveFrontingDialStrategy(
		host, port, snapMode, snapCdnProv, snapCdnHost, seq,
	)
	if !allowed {
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	candidates := b.buildCandidateTargetsWithSeq(host, effPort, seq)
	if len(candidates) == 0 {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Stage-2/3 Rescue Feeder: if Ghost-MASQUE HTTP/2 leg is active, carry Psiphon inside it.
	var remote net.Conn
	usedMasque := false
	if leg := b.masqueLeg.Load(); leg != nil && !leg.retired.Load() && !upgradeToTLS {
		dCtx, dCancel := context.WithTimeout(context.Background(), 5500*time.Millisecond)
		mConn, mErr := leg.dialTarget(dCtx, candidates[0])
		dCancel()
		if mErr != nil && net.ParseIP(host) == nil {
			dCtx2, dCancel2 := context.WithTimeout(context.Background(), 5500*time.Millisecond)
			mConn, mErr = leg.dialTarget(dCtx2, net.JoinHostPort(host, strconv.Itoa(effPort)))
			dCancel2()
		}
		if mErr == nil && mConn != nil {
			remote = mConn
			usedMasque = true
		}
	}

	dialHost := ""
	if remote == nil {
		dialTimeout := 4200 * time.Millisecond
		if b.regime == "standard" {
			dialTimeout = 5000 * time.Millisecond
		}
		var err error
		remote, dialHost, err = b.racePsiphonDial(candidates, dialTimeout)
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		if b.guard != nil && dialHost != "" {
			b.guard.recordRecent(dialHost)
		}
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
			_ = tc.SetReadBuffer(256 * 1024)
			_ = tc.SetWriteBuffer(256 * 1024)
		}
	}

	b.trackConn(remote)
	defer func() {
		b.untrackConn(remote)
		_ = remote.Close()
	}()

	var dst net.Conn = remote
	if !usedMasque {
		fragRegime := b.regime
		if upgradeToTLS && fragRegime == "standard" {
			// Apply gentle TLS Record Split even in standard mode when DPI is inspecting SNI
			fragRegime = "normal"
		}
		smartConn := &psiphonSmartConn{
			Conn:    remote,
			regime:  fragRegime,
			attempt: int(b.attempt.Load()),
		}
		dst = smartConn

		// Shir-o-Khorshid core trick: upgrade Psiphon's :80 FRONTED-MEEK-HTTP plaintext request
		// into TLS 1.3/1.2 with clean whitelisted SNI (pypi.org / digikala.com) over clean CDN edge :443!
		if upgradeToTLS && frontSni != "" {
			hsCtx, hsCancel := context.WithTimeout(context.Background(), 4200*time.Millisecond)
			tlsConn := tls.Client(smartConn, &tls.Config{
				ServerName:         frontSni,
				MinVersion:         tls.VersionTLS12,
				NextProtos:         []string{"http/1.1"},
				InsecureSkipVerify: true,
			})
			hsErr := tlsConn.HandshakeContext(hsCtx)
			hsCancel()
			if hsErr != nil {
				if b.guard != nil && dialHost != "" {
					b.guard.markBad(dialHost, 30*time.Second)
				}
				_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			b.trackConn(tlsConn)
			defer b.untrackConn(tlsConn)
			dst = tlsConn
		}
	}

	if routeLabel != "" {
		b.lastRoute.Store(routeLabel)
	}
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	var firstReadOk atomic.Bool
	var txTotal atomic.Int64
	var rxTotal atomic.Int64
	var txSinceRx atomic.Int64
	var lastTxNano atomic.Int64
	var lastRxNano atomic.Int64
	nowNano := time.Now().UnixNano()
	lastTxNano.Store(nowNano)
	lastRxNano.Store(nowNano)

	watchStop := make(chan struct{})
	defer close(watchStop)
	if snapMode == "auto" || snapMode == "turbo-steady" || snapMode == "cdn-fronting" || b.regime == "hyper" {
		go func() {
			defer func() { _ = recover() }()
			tk := time.NewTicker(2 * time.Second)
			defer tk.Stop()
			winStart := time.Now()
			winTxBase := txTotal.Load()
			winRxBase := rxTotal.Load()
			for {
				select {
				case <-watchStop:
					return
				case now := <-tk.C:
					curTx := txTotal.Load()
					curRx := rxTotal.Load()
					winElapsed := now.Sub(winStart)
					sinceRx := time.Duration(now.UnixNano() - lastRxNano.Load())
					sinceTx := time.Duration(now.UnixNano() - lastTxNano.Load())
					if evaluatePsiphonCarrierThrottle(
						txSinceRx.Load(),
						sinceRx,
						sinceTx,
						winElapsed,
						curTx-winTxBase,
						curRx-winRxBase,
					) {
						if !usedMasque && b.guard != nil && dialHost != "" {
							b.guard.markBad(dialHost, 25*time.Second)
						}
						_ = dst.Close()
						_ = remote.Close()
						return
					}
					if winElapsed >= 10*time.Second {
						winStart = now
						winTxBase = curTx
						winRxBase = curRx
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		cpBuf := make([]byte, 64*1024)
		for {
			n, rErr := c.Read(cpBuf)
			if n > 0 {
				txTotal.Add(int64(n))
				txSinceRx.Add(int64(n))
				nowTs := time.Now().UnixNano()
				lastTxNano.Store(nowTs)
				b.totalTxBytes.Add(int64(n))
				b.lastTxNano.Store(nowTs)
				if _, wErr := dst.Write(cpBuf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		closeMciWriteHalf(dst)
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		cpBuf := make([]byte, 64*1024)
		for {
			n, rErr := dst.Read(cpBuf)
			if n > 0 {
				if firstReadOk.CompareAndSwap(false, true) {
					edgeEP := ""
					if !usedMasque && dialHost != "" {
						edgeEP = net.JoinHostPort(dialHost, strconv.Itoa(effPort))
					}
					b.recordWin(edgeEP, detectedProv, frontSni, routeLabel, usedMasque)
				}
				rxTotal.Add(int64(n))
				txSinceRx.Store(0)
				nowTs := time.Now().UnixNano()
				lastRxNano.Store(nowTs)
				b.totalRxBytes.Add(int64(n))
				b.lastRxNano.Store(nowTs)
				if _, wErr := c.Write(cpBuf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		if !firstReadOk.Load() && !usedMasque && b.guard != nil && dialHost != "" {
			b.guard.markBad(dialHost, 35*time.Second)
		}
		closeMciWriteHalf(c)
	}()
	wg.Wait()
}

func dialViaSocks5(socksAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	pInt, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = c.Close()
		return nil, err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp[0] != 0x05 || authResp[1] != 0x00 {
		_ = c.Close()
		return nil, errors.New("socks5 auth rejected")
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(pInt>>8), byte(pInt&0xff))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	var resp [4]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil || resp[1] != 0x00 {
		_ = c.Close()
		return nil, errors.New("socks5 connect failed")
	}
	switch resp[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, c, 6)
	case 0x04:
		_, _ = io.CopyN(io.Discard, c, 18)
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err == nil {
			_, _ = io.CopyN(io.Discard, c, int64(l[0])+2)
		}
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func probeSocks5Target(socksAddr, host string, port uint16, sni string, timeout time.Duration) error {
	c, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp[0] != 0x05 || authResp[1] != 0x00 {
		return errors.New("socks5 auth failed")
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := c.Write(req); err != nil {
		return err
	}

	var connResp [4]byte
	if _, err := io.ReadFull(c, connResp[:]); err != nil {
		return err
	}
	if connResp[1] != 0x00 {
		return fmt.Errorf("socks5 connect error code %d", connResp[1])
	}
	switch connResp[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, c, 6)
	case 0x04:
		_, _ = io.CopyN(io.Discard, c, 18)
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err == nil {
			_, _ = io.CopyN(io.Discard, c, int64(l[0])+2)
		}
	}

	if port == 80 {
		httpReq := fmt.Sprintf("HEAD /generate_204 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		if _, err := c.Write([]byte(httpReq)); err != nil {
			return err
		}
		var first [12]byte
		if _, err := io.ReadFull(c, first[:]); err != nil {
			return err
		}
		if !bytes.HasPrefix(first[:], []byte("HTTP/")) {
			return errors.New("invalid http response through proxy")
		}
		return nil
	}

	// Verify port 443 with a REAL TLS handshake through the V2Ray tunnel (prevents fake local SOCKS5 success!)
	serverName := sni
	if serverName == "" {
		serverName = host
	}
	tConn := tls.Client(c, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	hCtx, hCancel := context.WithTimeout(context.Background(), timeout)
	defer hCancel()
	return tConn.HandshakeContext(hCtx)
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
	isMciOrHeavy := e.profile.Regime == "mci" || e.profile.Regime == "extreme" || e.profile.Regime == "severe" || e.profile.Regime == "blackout"
	mtu := 1280
	keepalive := 35
	if isMciOrHeavy {
		mtu = 1200
		keepalive = 15
	}
	if (e.profile.Regime == "mci" || e.profile.Regime == "extreme") && junkCount < 5 {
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
		return "mci"
	}
	if masqueH2Ok && (wgUdpRttMs > 240 || (wgUdpRttMs-masqueRttMs) > 65) {
		return "mci"
	}
	if wgUdpRttMs <= 140 {
		return "normal"
	}
	return "mci"
}

func (e *Engine) probeMasqueH2Auto() (bool, int64) {
	targets := []string{"104.28.214.161:443", "162.159.198.111:443", "162.159.198.2:443", "188.114.97.3:443"}
	for _, tgt := range targets {
		start := time.Now()
		d := &net.Dialer{Timeout: 1600 * time.Millisecond}
		ctx, cancel := context.WithTimeout(context.Background(), 1700*time.Millisecond)
		raw, err := d.DialContext(ctx, "tcp4", tgt)
		if err != nil {
			cancel()
			continue
		}
		tc := tls.Client(raw, &tls.Config{
			ServerName:         "consumer-masque.cloudflareclient.com",
			NextProtos:         []string{"h2"},
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		hErr := tc.HandshakeContext(ctx)
		cancel()
		_ = tc.Close()
		if hErr == nil {
			rtt := time.Since(start).Milliseconds()
			if rtt < 1 {
				rtt = 1
			}
			return true, rtt
		}
	}
	return false, 0
}

func (e *Engine) resolveAutoWarpRegimeWithCreds(
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	warpEp string,
) string {
	var wg sync.WaitGroup
	var masqueOk atomic.Bool
	var masqueRtt atomic.Int64
	var wgUdpOk atomic.Bool
	var wgUdpRtt atomic.Int64

	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		ok, rtt := e.probeMasqueH2Auto()
		masqueOk.Store(ok)
		masqueRtt.Store(rtt)
	}()

	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		ep := normalizeWarpEndpoint(warpEp)
		if ep == "" {
			ep = "162.159.192.1:2408"
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 2300*time.Millisecond)
		defer cancel()
		// Real Noise_IK WireGuard + inner TLS handshake to 1.1.1.1:443 (immune to ISP DNS UDP:53 hijacking!)
		win, err := e.probeWarpEndpoint(ctx, ep, privHex, peerHex, localAddr, reservedBytes, 4)
		if err == nil && win != nil {
			win.dev.Close()
			rtt := time.Since(start).Milliseconds()
			if rtt < 1 {
				rtt = 1
			}
			wgUdpOk.Store(true)
			wgUdpRtt.Store(rtt)
		}
	}()

	wg.Wait()
	return selectOptimalWarpRegime(masqueOk.Load(), masqueRtt.Load(), wgUdpOk.Load(), wgUdpRtt.Load())
}

func (e *Engine) resolveAutoWarpRegime() string {
	// Fallback probe avoiding hijacked port 53 when called without WireGuard credentials
	masqueOk, masqueRtt := e.probeMasqueH2Auto()
	return selectOptimalWarpRegime(masqueOk, masqueRtt, false, 0)
}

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

	savedEp := normalizeWarpEndpoint(e.profile.SavedWarpEndpoint)
	candidates := make([]string, 0, len(defaultWarpFallbackEndpoints)+3)
	seen := map[string]bool{}
	addCand := func(raw string) {
		nep := normalizeWarpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			candidates = append(candidates, nep)
		}
	}

	addCand(savedEp)
	addCand(e.profile.Endpoint)
	for _, fb := range e.profile.WarpFallbacks {
		addCand(fb)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addCand(def)
	}
	if e.profile.WarpDeepScan {
		for _, ep := range mciWarpExtraEndpoints {
			addCand(ep)
		}
		for _, ep := range warpDeepScanExtraEndpoints {
			addCand(ep)
		}
	}

	aetherProto := strings.ToLower(strings.TrimSpace(e.profile.AetherProto))
	aetherTransport := strings.ToLower(strings.TrimSpace(e.profile.AetherTransport))
	wasAuto := strings.EqualFold(e.profile.Regime, "auto")

	baseJunk := e.profile.WarpJunkCount
	if baseJunk == 0 && (wasAuto || e.profile.Regime == "masque" || e.profile.Regime == "mci" || e.profile.Regime == "extreme" || e.profile.Regime == "severe" || e.profile.Regime == "blackout") {
		baseJunk = 5
	} else if baseJunk == 0 && e.profile.Regime == "normal" {
		baseJunk = 2
	}

	// Auto mode connects DIRECTLY via Aether (MASQUE over HTTP/2 TCP prioritized on 104.28.214.161) without Psiphon chaining.
	useMasqueMesh := wasAuto ||
		isMciWarpRegime(e.profile.Regime) ||
		e.profile.Regime == "severe" ||
		e.profile.Regime == "blackout" ||
		aetherProto == "masque" ||
		aetherProto == "warp-in-masque" ||
		aetherProto == "masque-in-masque"
	if useMasqueMesh && aetherProto != "wireguard" && aetherTransport != "h3" {
		e.startMciWarpSession(deadline, privHex, peerHex, localAddr, reservedBytes, baseJunk, savedEp, candidates)
		return
	}
	if aetherTransport == "h3" && aetherProto != "wireguard" {
		e.startMciWarpSession(deadline, privHex, peerHex, localAddr, reservedBytes, baseJunk, savedEp, candidates)
		return
	}

	// Step 1: When a saved working IP exists, give it at least 15 FULL SECONDS of patient multi-attempt probing before rotating!
	if savedEp != "" && e.running.Load() && time.Now().Before(deadline) {
		savedDeadline := time.Now().Add(15500 * time.Millisecond)
		if deadline.Before(savedDeadline) {
			savedDeadline = deadline
		}
		e.activeTransport.Store("در حال اتصال به آخرین IP موفق: " + savedEp)
		junkSequence := []int{baseJunk, 3, 0, baseJunk, 5}
		attempt := 0
		for e.running.Load() && time.Now().Before(savedDeadline) {
			rem := time.Until(savedDeadline)
			stepDur := 3500 * time.Millisecond
			if rem < stepDur {
				stepDur = rem
			}
			if stepDur < 400*time.Millisecond {
				break
			}
			jk := junkSequence[attempt%len(junkSequence)]
			attempt++
			ctx, cancel := context.WithTimeout(context.Background(), stepDur)
			win, pErr := e.probeWarpEndpoint(ctx, savedEp, privHex, peerHex, localAddr, reservedBytes, jk)
			cancel()
			if pErr == nil && win != nil {
				e.activateWarpWinner(win, privHex, peerHex, localAddr, reservedBytes, baseJunk, candidates)
				return
			}
			select {
			case <-e.stopCh:
				return
			case <-time.After(300 * time.Millisecond):
			}
		}
	} else if len(candidates) > 0 && e.running.Load() && time.Now().Before(deadline) {
		firstEp := candidates[0]
		e.activeTransport.Store("در حال تست IP اولویت: " + firstEp)
		probeBudget := 4000 * time.Millisecond
		if rem := time.Until(deadline); rem < probeBudget {
			probeBudget = rem
		}
		ctx, cancel := context.WithTimeout(context.Background(), probeBudget)
		win, pErr := e.probeWarpEndpoint(ctx, firstEp, privHex, peerHex, localAddr, reservedBytes, baseJunk)
		cancel()
		if pErr == nil && win != nil {
			e.activateWarpWinner(win, privHex, peerHex, localAddr, reservedBytes, baseJunk, candidates)
			return
		}
	}

	// Step 2: Parallel batches of 3 across remaining clean Cloudflare ports;
	// retry rounds across the full deadline unless Auto escalates immediately to Ghost-MASQUE.
	rest := candidates
	if len(candidates) > 1 {
		rest = candidates[1:]
	}
	for warpRound := 0; e.running.Load() && time.Now().Before(deadline); warpRound++ {
		if warpRound > 0 {
			if wasAuto {
				break
			}
			select {
			case <-e.stopCh:
				return
			case <-time.After(450 * time.Millisecond):
			}
		}
		for i := 0; i < len(rest); i += 3 {
			if !e.running.Load() || !time.Now().Before(deadline) {
				break
			}
			end := i + 3
			if end > len(rest) {
				end = len(rest)
			}
			batch := rest[i:end]
			e.activeTransport.Store(fmt.Sprintf("جست‌وجوی موازی درگاه‌های Aether (%s...)", batch[0]))

			stepBudget := 5000 * time.Millisecond
			if rem := time.Until(deadline); rem < stepBudget {
				stepBudget = rem
			}
			batchCtx, batchCancel := context.WithTimeout(context.Background(), stepBudget)
			winCh := make(chan *warpProbeWin, len(batch))
			var wg sync.WaitGroup
			for idx, ep := range batch {
				wg.Add(1)
				go func(candidate string, slot int) {
					defer func() { _ = recover() }()
					defer wg.Done()
					jk := baseJunk
					if e.profile.Regime == "mci" || e.profile.Regime == "extreme" || e.profile.Regime == "severe" || e.profile.Regime == "blackout" {
						switch slot % 3 {
						case 1:
							jk = 3
						case 2:
							jk = 0
						}
					}
					w, err := e.probeWarpEndpoint(batchCtx, candidate, privHex, peerHex, localAddr, reservedBytes, jk)
					if err == nil && w != nil {
						select {
						case winCh <- w:
						default:
							w.dev.Close()
						}
					}
				}(ep, idx)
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
						if extra != nil && extra.dev != nil {
							extra.dev.Close()
						}
					}
				}()
				e.activateWarpWinner(winner, privHex, peerHex, localAddr, reservedBytes, baseJunk, candidates)
				return
			}
		}
		if wasAuto {
			break
		}
	}

	// Auto fallback escalation: if UDP-only pass finished and time remains, escalate seamlessly to MASQUE mesh!
	if wasAuto && aetherProto != "wireguard" && e.running.Load() && time.Until(deadline) > 6*time.Second {
		e.profile.Regime = "masque"
		e.activeTransport.Store("Aether (Auto): ارتقای خودکار به MASQUE + TLS-Frag برای عبور از اختلال...")
		e.startMciWarpSession(deadline, privHex, peerHex, localAddr, reservedBytes, 6, savedEp, candidates)
		return
	}

	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال Aether برقرار نشد (تایم‌اوت %d ثانیه). احتمالاً پورت‌های UDP روی این اپراتور بسته است؛ حالت MASQUE یا Psiphon را امتحان کنید.", e.timeoutSec),
			"اتصال Aether ناموفق",
		)
	}
}

func (e *Engine) getWgNet() *netstack.Net {
	e.warpMu.Lock()
	defer e.warpMu.Unlock()
	return e.wgNet
}

func (e *Engine) activateWarpWinner(
	win *warpProbeWin,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	baseJunk int,
	candidates []string,
) {
	e.warpMu.Lock()
	if !e.running.Load() {
		e.warpMu.Unlock()
		win.dev.Close()
		return
	}
	e.wgDevice = win.dev
	e.wgNet = win.net
	e.warpMu.Unlock()

	e.activeWarpEP.Store(win.ep)
	e.markConnected("Aether متصل ("+win.ep+")", true)
	go e.monitorWarpHealth(privHex, peerHex, localAddr, reservedBytes, baseJunk, candidates)
}

// monitorWarpHealth detects carrier UDP session drops, skips probes while real traffic is flowing,
// and performs Make-Before-Break hot-swaps (graceful old-device drain) without snapping live sockets.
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
		ctx, cancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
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

		e.activeTransport.Store("بازیابی Make-Before-Break مسیر WARP (پورت جدید ضد قطع اپراتور)...")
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
				e.markConnected("WARP متصل ("+win.ep+")", true)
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
				"مسیر UDP وارپ توسط اپراتور مسدود یا قطع شد؛ لطفاً دوباره متصل شوید یا از Psiphon / V2Ray استفاده کنید.",
				"قطع مسیر WARP",
			)
			return
		}
	}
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

// --- Dedicated MCI (Hamrah-e-Aval) & Extreme (فیلترینگ شدید) Ghost-MASQUE HTTP/2 & Adaptive Mesh Engine ---

func isMciWarpRegime(regime string) bool {
	return regime == "masque" || regime == "mci" || regime == "extreme"
}

func (e *Engine) mciNetMTU() int {
	if e != nil && e.profile.Regime == "extreme" {
		return 1200
	}
	return mciWarpMTU
}

const (
	mciWarpMTU          = 1280
	mciProbeTargetBytes = 32768
	mciProbeWarmupBytes = 12288
	mciMinSustainedBps  = 8 * 1024 // >= 8 KB/s sustained floor after warmup
	mciMaxUdpSlotBytes  = 96 * 1024
	mciMaxUdpSlotAge    = 3200 * time.Millisecond
)

var mciMasqueEndpoints = []string{
	"104.28.214.161:443",
	"162.159.198.111:443",
	"162.159.198.249:443",
	"162.159.199.161:443",
	"162.159.199.46:443",
	"162.159.198.2:443",
	"162.159.198.3:8443",
	"162.159.198.4:4443",
	"162.159.198.2:8095",
	"162.159.198.3:443",
	"162.159.198.4:8443",
	"162.159.198.2:8443",
	"162.159.198.3:4443",
	"162.159.198.4:8095",
	"162.159.198.2:4443",
	"162.159.198.3:8095",
	"162.159.198.4:443",
}

var mciPsiphonCountries = []string{"", "DE", "NL", "GB", "CH", "SE", "AT"}

const (
	mciProactiveUdpRotateAge = 28 * time.Second
	mciProactiveUdpMinBytes  = 32 * 1024
)

// mciMultiBind keeps 8 UDP sockets for proactive 5-tuple source-port hopping and
// sliding-window anti-trickle failover, emits non-blocking QUIC/STUN/DNS mimicry bursts
// ahead of WireGuard handshakes and hops, and disguises 32-byte WG keepalives.
type mciMultiBind struct {
	slotsMu                  sync.RWMutex
	slots                    []conn.Bind
	reserved                 [3]byte
	sendDecoys               bool
	decoyActive              atomic.Bool
	closed                   atomic.Bool
	proactiveRotIntervalNano int64
	activeIdx                atomic.Int32
	txSinceRx                atomic.Int64
	txDataCount              atomic.Uint64
	lastRxNano               atomic.Int64
	awaitingRxNano           atomic.Int64
	lastRotateNano           atomic.Int64
	winStartNano             atomic.Int64
	winTxBytes               atomic.Int64
	winRxBytes               atomic.Int64
	slotTxBytes              atomic.Int64
}

func newMciMultiBind(reserved [3]byte, sendDecoys bool) *mciMultiBind {
	slots := make([]conn.Bind, 8)
	for i := range slots {
		slots[i] = conn.NewDefaultBind()
	}
	now := time.Now().UnixNano()
	b := &mciMultiBind{
		slots:      slots,
		reserved:   reserved,
		sendDecoys: sendDecoys,
	}
	b.lastRxNano.Store(now)
	b.lastRotateNano.Store(now)
	b.winStartNano.Store(now)
	return b
}

func (b *mciMultiBind) recordRxBytes(rxLen int) {
	if rxLen <= 0 {
		return
	}
	now := time.Now().UnixNano()
	b.lastRxNano.Store(now)
	winRx := b.winRxBytes.Add(int64(rxLen))
	// Only clear txSinceRx once genuine multi-packet downlink flow arrives in this window
	// so MCI 1-packet/sec UDP trickling cannot suppress anti-throttle rotation.
	if winRx >= 256 || rxLen >= 92 {
		b.awaitingRxNano.Store(0)
		b.txSinceRx.Store(0)
	}
}

func (b *mciMultiBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.closed.Load() {
		return nil, 0, errors.New("mci bind closed")
	}
	b.slotsMu.RLock()
	origSlots := append([]conn.Bind(nil), b.slots...)
	b.slotsMu.RUnlock()

	var allFns []conn.ReceiveFunc
	var primaryPort uint16
	compacted := make([]conn.Bind, 0, len(origSlots))

	for i, s := range origSlots {
		if s == nil {
			continue
		}
		reqPort := uint16(0)
		if i == 0 {
			reqPort = port
		}
		fns, actualPort, err := s.Open(reqPort)
		if err != nil {
			if i == 0 {
				for _, openedSlot := range compacted {
					_ = openedSlot.Close()
				}
				return nil, 0, err
			}
			continue
		}
		if i == 0 {
			primaryPort = actualPort
		}
		compacted = append(compacted, s)
		for _, fn := range fns {
			origFn := fn
			allFns = append(allFns, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
				n, rErr := origFn(packets, sizes, eps)
				rxTotal := 0
				for j := 0; j < n; j++ {
					if sizes[j] > 0 {
						rxTotal += sizes[j]
					}
					if sizes[j] >= 4 && packets[j][0] >= 1 && packets[j][0] <= 4 {
						packets[j][1] = 0
						packets[j][2] = 0
						packets[j][3] = 0
					}
				}
				if rxTotal > 0 {
					b.recordRxBytes(rxTotal)
				}
				return n, rErr
			})
		}
	}
	b.slotsMu.Lock()
	b.slots = compacted
	b.slotsMu.Unlock()
	return allFns, primaryPort, nil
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
	slots := append([]conn.Bind(nil), b.slots...)
	b.slotsMu.RUnlock()

	var firstErr error
	for _, s := range slots {
		if s != nil {
			if err := s.SetMark(mark); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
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

func mciRandByte() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
}

func (b *mciMultiBind) sendDecoyBurst(slot conn.Bind, ep conn.Endpoint, full bool) {
	if b.closed.Load() || slot == nil || ep == nil || !b.sendDecoys {
		return
	}
	if !full {
		warm := [][]byte{
			buildMciStunDecoy(48 + int(mciRandByte()%36)),
			buildMciQuicShortDecoy(76 + int(mciRandByte()%72)),
			buildMciQuicShortDecoy(64 + int(mciRandByte()%48)),
		}
		for _, p := range warm {
			if b.closed.Load() {
				return
			}
			_ = slot.Send([][]byte{p}, ep)
			time.Sleep(250 * time.Microsecond)
		}
		return
	}

	extraCount := int(mciRandByte() % 6)
	decoys := make([][]byte, 0, 10+extraCount)
	decoys = append(decoys,
		buildMciDnsDecoy(),
		buildMciQuicInitialDecoy(1200+int(mciRandByte()%48)),
		buildMciStunDecoy(44+int(mciRandByte()%40)),
		buildMciQuicShortDecoy(88+int(mciRandByte()%96)),
		buildMciStunDecoy(52+int(mciRandByte()%36)),
		buildMciQuicInitialDecoy(1200+int(mciRandByte()%36)),
		buildMciDnsDecoy(),
		buildMciQuicShortDecoy(64+int(mciRandByte()%84)),
		buildMciStunDecoy(40+int(mciRandByte()%44)),
		buildMciQuicShortDecoy(72+int(mciRandByte()%104)),
	)
	for i := 0; i < extraCount; i++ {
		switch i % 3 {
		case 0:
			decoys = append(decoys, buildMciStunDecoy(44+int(mciRandByte()%48)))
		case 1:
			decoys = append(decoys, buildMciQuicShortDecoy(64+int(mciRandByte()%120)))
		default:
			decoys = append(decoys, buildMciDnsDecoy())
		}
	}
	for _, d := range decoys {
		if b.closed.Load() {
			return
		}
		_ = slot.Send([][]byte{d}, ep)
		time.Sleep(time.Duration(300+int(mciRandByte()%140)*4) * time.Microsecond)
	}
}

func (b *mciMultiBind) emitDecoyBurstAsync(slot conn.Bind, ep conn.Endpoint, full bool) {
	if b.closed.Load() || slot == nil || ep == nil || !b.sendDecoys {
		return
	}
	if !b.decoyActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		defer b.decoyActive.Store(false)
		if b.closed.Load() {
			return
		}
		b.sendDecoyBurst(slot, ep, full)
	}()
}

func (b *mciMultiBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() || ep == nil || len(bufs) == 0 {
		return nil
	}

	b.slotsMu.RLock()
	if b.closed.Load() || len(b.slots) == 0 {
		b.slotsMu.RUnlock()
		return nil
	}

	isHandshakeInit := false
	hasData := false
	isKeepaliveOnly := false
	batchBytes := 0
	for _, p := range bufs {
		batchBytes += len(p)
		if len(p) >= 4 {
			if p[0] == 1 {
				isHandshakeInit = true
				break
			}
			if p[0] == 4 {
				if len(p) > 32 {
					hasData = true
				} else if len(p) == 32 && !hasData {
					isKeepaliveOnly = true
				}
			}
		}
	}

	nSlots := int32(len(b.slots))
	idx := b.activeIdx.Load()
	if idx < 0 || idx >= nSlots {
		idx = 0
	}
	now := time.Now().UnixNano()
	if hasData && nSlots > 1 {
		b.awaitingRxNano.CompareAndSwap(0, now)
		txStreak := b.txSinceRx.Add(1)
		winTx := b.winTxBytes.Add(int64(batchBytes))
		slotTx := b.slotTxBytes.Add(int64(batchBytes))
		winStart := b.winStartNano.Load()
		winElapsed := now - winStart
		if winElapsed > int64(1400*time.Millisecond) {
			if b.winStartNano.CompareAndSwap(winStart, now) {
				b.winTxBytes.Store(int64(batchBytes))
				b.winRxBytes.Store(0)
				winTx = int64(batchBytes)
				winElapsed = 0
			}
		}
		winRx := b.winRxBytes.Load()
		awaiting := b.awaitingRxNano.Load()
		lastRx := b.lastRxNano.Load()
		lastRot := b.lastRotateNano.Load()

		rotInterval := b.proactiveRotIntervalNano
		if rotInterval <= 0 {
			rotInterval = int64(mciProactiveUdpRotateAge)
		}
		asymmetricDrop := txStreak >= 14 && (now-lastRot) > int64(700*time.Millisecond)
		trickleThrottle := winTx >= 8192 && winRx < 1536 && winElapsed >= int64(600*time.Millisecond) &&
			(now-lastRot) > int64(700*time.Millisecond)
		rxStall := awaiting > 0 && (now-awaiting) > int64(1500*time.Millisecond) &&
			(now-lastRx) > int64(1500*time.Millisecond) && (now-lastRot) > int64(900*time.Millisecond)
		proactiveRotate := slotTx >= mciProactiveUdpMinBytes && (now-lastRot) >= rotInterval

		if asymmetricDrop || trickleThrottle || rxStall || proactiveRotate {
			nextIdx := (idx + 1) % nSlots
			if b.lastRotateNano.CompareAndSwap(lastRot, now) {
				b.activeIdx.Store(nextIdx)
				b.awaitingRxNano.Store(0)
				b.txSinceRx.Store(0)
				b.slotTxBytes.Store(0)
				b.winStartNano.Store(now)
				b.winTxBytes.Store(0)
				b.winRxBytes.Store(0)
				idx = nextIdx
				b.emitDecoyBurstAsync(b.slots[idx], ep, false)
			}
		}
	}

	activeSlot := b.slots[idx]
	var fallbackSlot conn.Bind
	var fallbackIdx int32
	if nSlots > 1 {
		fallbackIdx = (idx + 1) % nSlots
		fallbackSlot = b.slots[fallbackIdx]
	}
	b.slotsMu.RUnlock()

	if activeSlot == nil || b.closed.Load() {
		return nil
	}
	if isHandshakeInit {
		b.emitDecoyBurstAsync(activeSlot, ep, true)
	}
	_ = isKeepaliveOnly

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

	err := activeSlot.Send(outBufs, ep)
	if err != nil && fallbackSlot != nil && !b.closed.Load() {
		b.activeIdx.Store(fallbackIdx)
		return fallbackSlot.Send(outBufs, ep)
	}
	return err
}

// probeMciHTTPData runs a fast HTTP/TLS reachability check over WireGuard.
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
			dl := time.Now().Add(2500 * time.Millisecond)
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

// measureMciConnSpeed runs a TLS GET and checks both sustained total bytes AND
// post-warmup trailing throughput (so initial 16KB unthrottled bursts cannot mask
// MCI's post-connect 1-4 KB/s carrier shaping).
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
			// Fail fast if carrier chokes post-warmup flow to extreme trickle (< 4 KB/s over >= 1.8s)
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

func probeMciSocks5Speed(ctx context.Context, socksAddr string, minBytes int, minTrailingBps int64) (int64, error) {
	if strings.TrimSpace(socksAddr) == "" {
		return 0, errors.New("empty socks addr")
	}
	var lastErr error
	for _, pr := range mciSpeedProbeTargets {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		dialTimeout := 2800 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < dialTimeout {
				dialTimeout = rem
			}
		}
		if dialTimeout < 400*time.Millisecond {
			return 0, context.DeadlineExceeded
		}
		c, dErr := dialViaSocks5(socksAddr, pr.addr, dialTimeout)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		subCtx, subCancel := context.WithTimeout(ctx, 2800*time.Millisecond)
		bps, err := measureMciConnSpeed(subCtx, c, pr, minBytes, minTrailingBps)
		subCancel()
		if err == nil {
			return bps, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("mci socks5 speed check failed")
	}
	return 0, lastErr
}

// probeMciThroughput verifies sustained post-warmup downlink delivery over the
// active WireGuard netstack so MCI post-handshake bandwidth choking is caught early.
func probeMciThroughput(ctx context.Context, tnet *netstack.Net, minBytes int) error {
	if minBytes <= 0 {
		minBytes = mciProbeTargetBytes
	}
	minRate := int64(mciMinSustainedBps)
	if minBytes < mciProbeTargetBytes {
		minRate = 0
	}
	_, err := probeMciNetstackSpeed(ctx, tnet, minBytes, minRate)
	return err
}

func (e *Engine) probeMciWarpEndpoint(
	ctx context.Context,
	ep string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	sendDecoys bool,
	requireThroughput bool,
) (*warpProbeWin, error) {
	win, _, err := e.probeMciWarpEndpointWithSpeed(ctx, ep, privHex, peerHex, localAddr, reservedBytes, sendDecoys, requireThroughput)
	return win, err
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
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=8\n",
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
	kind             string // "masque" | "wg" | "socks"
	ep               string
	country          string
	dev              *device.Device
	masqueClose      func()
	net              *netstack.Net
	socksAddr        string
	bridgeLn         net.Listener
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
		if l.masqueClose != nil {
			l.masqueClose()
		}
		if l.cancel != nil {
			l.cancel()
		}
		if l.bridgeLn != nil {
			_ = l.bridgeLn.Close()
		}
		if l.dev != nil {
			l.dev.Close()
		}
	})
}

func (l *mciSwarmLeg) dialTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	if l == nil || l.retired.Load() {
		return nil, errors.New("mci leg retired")
	}
	if l.kind == "socks" {
		dl := 9 * time.Second
		if d, ok := ctx.Deadline(); ok {
			if rem := time.Until(d); rem < dl {
				dl = rem
			}
		}
		c, err := dialViaSocks5(l.socksAddr, targetAddr, dl)
		if err == nil {
			l.touchHealthy()
		}
		return c, err
	}
	if l.net == nil {
		return nil, errors.New("nil wg netstack")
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

// evaluateMciStreamTrickle flags both hard blackholes (TX without RX) and
// MCI's signature slow-trickle shaping (active reading throttled below 6 KB/s
// for >= 3.2s) while resetting across idle keepalive pauses.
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

// mciTrackedConn observes live app TCP streams through a swarm leg so both
// TX-without-RX stalls and MCI slow-trickle throttling immediately trigger failover,
// while healthy active reads update leg.lastHealthyNano to avoid competing probes.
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
		// Reset rolling window across idle pauses > 2s so keepalive sockets don't false-trigger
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

	if (leg.kind == "masque" || leg.kind == "wg") && leg.net != nil {
		e.warpMu.Lock()
		e.wgNet = leg.net
		e.warpMu.Unlock()
		if leg.ep != "" {
			e.activeWarpEP.Store(leg.ep)
		}
	} else if leg.kind == "socks" && leg.socksAddr != "" {
		e.mciRescueMu.Lock()
		e.mciRescueSocksAddr = leg.socksAddr
		e.mciRescueMu.Unlock()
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
	var replacementSocks string
	for _, cur := range kept {
		if cur.kind == "masque" && cur.net != nil {
			replacementWg = cur.net
			break
		}
	}
	if replacementWg == nil {
		for _, cur := range kept {
			if cur.kind == "wg" && cur.net != nil {
				replacementWg = cur.net
				break
			}
		}
	}
	for _, cur := range kept {
		if cur.kind == "socks" && cur.socksAddr != "" {
			replacementSocks = cur.socksAddr
			break
		}
	}
	e.mciSwarmMu.Unlock()

	e.warpMu.Lock()
	e.wgNet = replacementWg
	e.warpMu.Unlock()

	e.mciRescueMu.Lock()
	if e.mciRescueSocksAddr == leg.socksAddr {
		e.mciRescueSocksAddr = replacementSocks
	}
	e.mciRescueMu.Unlock()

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
	otherHealthy := make([]*mciSwarmLeg, 0, len(snap))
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
			otherHealthy = append(otherHealthy, l)
		}
	}

	rr := int(e.mciRR.Add(1) - 1)
	if len(masqueHealthy) > 1 {
		// Rotate first for RR tie-breaking, then order by active load (lowest first) and speed (highest first)
		// to spread parallel browser streams across distinct H2 channels and avoid TCP HoL blocking.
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
	out := make([]*mciSwarmLeg, 0, len(masqueHealthy)+len(otherHealthy)+len(penalized))
	out = append(out, masqueHealthy...)
	if len(otherHealthy) > 0 {
		start := rr % len(otherHealthy)
		for i := 0; i < len(otherHealthy); i++ {
			out = append(out, otherHealthy[(start+i)%len(otherHealthy)])
		}
	}
	out = append(out, penalized...)
	return out
}

func (e *Engine) getActiveMciWgNet() *netstack.Net {
	for _, leg := range e.getOrderedMciLegs() {
		if (leg.kind == "masque" || leg.kind == "wg") && leg.net != nil && leg.isHealthyNow() {
			return leg.net
		}
	}
	return e.getWgNet()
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
	masqueCnt := 0
	wgCnt := 0
	socksCnt := 0
	bestBps := int64(0)
	firstEp := ""
	for _, l := range legs {
		if l.retired.Load() {
			continue
		}
		if l.kind == "masque" {
			masqueCnt++
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
		} else if l.kind == "wg" {
			wgCnt++
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
		} else if l.kind == "socks" {
			socksCnt++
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
	modeTitle := "مستقیم"
	switch e.profile.Regime {
	case "auto":
		modeTitle = "مستقیم"
	case "masque":
		modeTitle = "MASQUE"
	case "mci":
		modeTitle = "ghost-MASQUE"
	case "extreme":
		modeTitle = "فیلترینگ شدید"
	case "severe":
		modeTitle = "اختلال شدید"
	case "blackout":
		modeTitle = "قطعی"
	}
	if masqueCnt >= 2 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · مش ترکیبی (%d MASQUE + TLS-Frag)", modeTitle, masqueCnt), true)
	} else if masqueCnt >= 2 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · MASQUE H2 چندمسیره (%d جریان TLS)", modeTitle, masqueCnt), true)
	} else if masqueCnt >= 1 && wgCnt > 0 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · ۳لایه (MASQUE + WG + TLS-Frag)", modeTitle), true)
	} else if masqueCnt == 1 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · MASQUE + TLS-Frag (%s)", modeTitle, firstEp), true)
	} else if masqueCnt == 1 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · MASQUE H2 + WireGuard (%s)", modeTitle, firstEp), true)
	} else if masqueCnt == 1 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · MASQUE H2 (%s)", modeTitle, firstEp), true)
	} else if wgCnt > 0 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · شبکه ترکیبی (%d مسیر)", modeTitle, wgCnt+socksCnt), true)
	} else if socksCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · استتار TLS-Fragment", modeTitle), true)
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
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		c, err := leg.dialTarget(ctx, targetAddr)
		cancel()
		if err == nil && c != nil {
			remote = c
			usedLeg = leg
			leg.consecutiveFails.Store(0)
			break
		}
		if fails := leg.consecutiveFails.Add(1); fails >= 2 {
			leg.penalize(15 * time.Second)
			e.triggerMciStall()
		}
	}

	if remote == nil {
		if rescueAddr := e.getMciRescueSocks(); rescueAddr != "" && e.warpReady.Load() {
			if rConn, err := dialViaSocks5(rescueAddr, targetAddr, 9*time.Second); err == nil {
				remote = rConn
			}
		}
	}
	if remote == nil {
		if curNet := e.getWgNet(); curNet != nil && e.warpReady.Load() {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			wgConn, err := curNet.DialContext(ctx, "tcp", targetAddr)
			cancel()
			if err == nil {
				remote = wgConn
			}
		}
	}

	if remote == nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var wrapped net.Conn = remote
	if usedLeg != nil {
		usedLeg.activeConns.Add(1)
		wrapped = &mciTrackedConn{Conn: remote, leg: usedLeg, eng: e}
	}
	defer wrapped.Close()

	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	e.pipeMciBidirectional(conn, wrapped)
}

func (e *Engine) pipeMciBidirectional(client net.Conn, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 64*1024)
		n, _ := io.CopyBuffer(remote, client, buf)
		e.bytesUp.Add(n)
		if wc, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = remote.SetReadDeadline(time.Now().Add(4 * time.Second))
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 64*1024)
		n, _ := io.CopyBuffer(client, remote, buf)
		e.bytesDown.Add(n)
		if wc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
}

type mciMasqueIdentity struct {
	clientCert tls.Certificate
	serverPub  *ecdsa.PublicKey
	localIPv4  netip.Addr
	endpoints  []string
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

// mciCapsulePipe provides a non-blocking buffered byte pipe for RFC 9484 CONNECT-IP capsules
// so TUN outbound packets never stall synchronously per-packet on HTTP/2 frame writes.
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

func buildMciMasqueCandidateList(enrolledHost string, preferred ...string) []string {
	ports := []string{"443", "8443", "4443", "8095"}
	hosts := make([]string, 0, 10)
	seenHost := make(map[string]bool, 10)
	addHost := func(h string) {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean != "" && !seenHost[clean] {
			seenHost[clean] = true
			hosts = append(hosts, clean)
		}
	}

	seenEp := make(map[string]bool, 32)
	out := make([]string, 0, 32)
	addEp := func(ep string) {
		if ep != "" && !seenEp[ep] {
			seenEp[ep] = true
			out = append(out, ep)
		}
	}

	for _, rawPref := range preferred {
		trimmed := strings.TrimSpace(rawPref)
		if trimmed == "" {
			continue
		}
		if h, p, err := net.SplitHostPort(trimmed); err == nil && h != "" {
			addHost(h)
			if p == "443" || p == "8443" || p == "4443" || p == "8095" {
				addEp(net.JoinHostPort(strings.Trim(h, "[]"), p))
			} else {
				addEp(net.JoinHostPort(strings.Trim(h, "[]"), "443"))
			}
		} else if ip := net.ParseIP(strings.Trim(trimmed, "[]")); ip != nil {
			addHost(ip.String())
			addEp(net.JoinHostPort(ip.String(), "443"))
		}
	}

	addHost("104.28.214.161")
	addHost("162.159.198.111")
	addHost("162.159.198.249")
	addHost("162.159.199.161")
	addHost("162.159.199.46")
	addHost("162.159.198.2")
	addHost("162.159.198.3")
	addHost("162.159.198.4")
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

func enrollMciMasqueIdentity(ctx context.Context) (*mciMasqueIdentity, error) {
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
		fragSize int
	}{
		{"https://104.28.214.161/v0a4471/reg", 5},
		{"https://162.159.135.42/v0a4471/reg", 5},
		{"https://162.159.198.1/v0a4471/reg", 5},
		{"https://188.114.97.3/v0a4471/reg", 5},
		{"https://api.cloudflareclient.com/v0a4471/reg", 0},
		{"https://162.159.192.1/v0a4471/reg", 5},
		{"https://104.16.123.96/v0a4471/reg", 5},
	}

	var lastErr error
	for _, att := range bases {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		client := newCleanCloudflareHTTPClient(att.fragSize)
		req, reqErr := http.NewRequestWithContext(ctx, "POST", att.baseURL, bytes.NewReader(regBody))
		if reqErr != nil {
			lastErr = reqErr
			continue
		}
		req.Host = "api.cloudflareclient.com"
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("User-Agent", "WARP for Android")
		req.Header.Set("CF-Client-Version", "a-6.35-4471")

		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = doErr
			continue
		}
		rawReg, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
			lastErr = fmt.Errorf("masque reg status %d", resp.StatusCode)
			continue
		}

		var regParsed struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		}
		if jErr := json.Unmarshal(rawReg, &regParsed); jErr != nil || regParsed.ID == "" || regParsed.Token == "" {
			lastErr = errors.New("invalid masque reg payload")
			continue
		}

		patchReq, pReqErr := http.NewRequestWithContext(ctx, "PATCH", att.baseURL+"/"+regParsed.ID, bytes.NewReader(patchBody))
		if pReqErr != nil {
			lastErr = pReqErr
			continue
		}
		patchReq.Host = "api.cloudflareclient.com"
		patchReq.Header.Set("Content-Type", "application/json; charset=UTF-8")
		patchReq.Header.Set("User-Agent", "WARP for Android")
		patchReq.Header.Set("CF-Client-Version", "a-6.35-4471")
		patchReq.Header.Set("Authorization", "Bearer "+regParsed.Token)

		pResp, pErr := client.Do(patchReq)
		if pErr != nil {
			lastErr = pErr
			continue
		}
		rawPatch, pReadErr := io.ReadAll(io.LimitReader(pResp.Body, 65536))
		_ = pResp.Body.Close()
		if pResp.StatusCode < 200 || pResp.StatusCode >= 300 || pReadErr != nil {
			lastErr = fmt.Errorf("masque patch status %d", pResp.StatusCode)
			continue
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
					} `json:"endpoint"`
				} `json:"peers"`
			} `json:"config"`
		}
		if jErr := json.Unmarshal(rawPatch, &patchParsed); jErr != nil {
			lastErr = jErr
			continue
		}

		v4Str := strings.TrimSpace(strings.Split(patchParsed.Config.Interface.Addresses.V4, "/")[0])
		localV4, addrErr := netip.ParseAddr(v4Str)
		if addrErr != nil {
			localV4 = netip.MustParseAddr("172.16.0.2")
		}

		var serverPub *ecdsa.PublicKey
		enrolledHost := ""
		if len(patchParsed.Config.Peers) > 0 {
			serverPub = decodeMciServerECDSAPubKey(patchParsed.Config.Peers[0].PublicKey)
			epRaw := strings.TrimSpace(patchParsed.Config.Peers[0].Endpoint.V4)
			if h, _, splitErr := net.SplitHostPort(epRaw); splitErr == nil {
				enrolledHost = h
			} else if ip := net.ParseIP(epRaw); ip != nil {
				enrolledHost = ip.String()
			}
		}

		return &mciMasqueIdentity{
			clientCert: clientCert,
			serverPub:  serverPub,
			localIPv4:  localV4,
			endpoints:  buildMciMasqueCandidateList(enrolledHost),
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("masque enrollment failed")
	}
	return nil, lastErr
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
	if id == nil {
		return nil, errors.New("nil masque identity")
	}
	localAddr := id.localIPv4
	if !localAddr.IsValid() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}

	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		e.mciNetMTU(),
	)
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		Certificates:       []tls.Certificate{id.clientCert},
		ServerName:         "consumer-masque.cloudflareclient.com",
		NextProtos:         []string{"h2"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if id.serverPub == nil || len(rawCerts) == 0 {
				return nil
			}
			cert, parseErr := x509.ParseCertificate(rawCerts[0])
			if parseErr != nil {
				return parseErr
			}
			ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				return errors.New("unexpected masque peer key type")
			}
			if !ecPub.Equal(id.serverPub) {
				return errors.New("masque peer key mismatch")
			}
			return nil
		},
	}

	var rawMu sync.Mutex
	var activeRaw net.Conn
	tr := &http2.Transport{
		DisableCompression: true,
		ReadIdleTimeout:    12 * time.Second,
		PingTimeout:        5 * time.Second,
		MaxHeaderListSize:  65536,
		DialTLSContext: func(dCtx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			rawDialer := &net.Dialer{Timeout: 4500 * time.Millisecond}
			rawConn, dErr := rawDialer.DialContext(dCtx, "tcp", epAddr)
			if dErr != nil {
				return nil, dErr
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(15 * time.Second)
				_ = tc.SetReadBuffer(512 * 1024)
				_ = tc.SetWriteBuffer(512 * 1024)
			}
			rawMu.Lock()
			activeRaw = rawConn
			rawMu.Unlock()

			fragConn := &mciFragmentingConn{
				Conn:           rawConn,
				fragMin:        14,
				fragMax:        24,
				maxFragWrites:  1,
				fragLimitBytes: 320,
			}
			tConn := tls.Client(fragConn, tlsCfg.Clone())
			if hErr := tConn.HandshakeContext(dCtx); hErr != nil {
				_ = rawConn.Close()
				return nil, hErr
			}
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

	// Outbound pump: gVisor netstack -> RFC 9484 DATAGRAM capsule -> buffered HTTP/2 CONNECT stream
	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		pktBuf := make([]byte, mciWarpMTU+128)
		bufs := [][]byte{pktBuf}
		sizes := make([]int, 1)
		for {
			n, rErr := tunDev.Read(bufs, sizes, 0)
			if rErr != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				frame := buildMciDatagramCapsule(pktBuf[:sizes[0]])
				if _, wErr := pipe.Write(frame); wErr != nil {
					return
				}
			}
		}
	}()

	// Inbound pump: HTTP/2 CONNECT stream -> RFC 9484 DATAGRAM capsule -> gVisor netstack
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
				if capType == 0 && len(payload) >= 20 {
					inBufs[0] = payload
					if _, wErr := tunDev.Write(inBufs, 0); wErr != nil {
						return
					}
				}
				rem := len(recvBuf) - consumed
				copy(recvBuf[:rem], recvBuf[consumed:])
				recvBuf = recvBuf[:rem]
			}
			rn, rErr := rsp.Body.Read(tmp)
			if rn > 0 {
				recvBuf = append(recvBuf, tmp[:rn]...)
			}
			if rErr != nil {
				return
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

	// On direct Aether Auto connect (or when Psiphon rescue is disabled), return immediately after TLS+HTTP data proof;
	// mciSwarmSupervisor validates sustained throughput in background without delaying connect or eating extra bytes.
	var bps int64 = 128 * 1024
	if !strings.EqualFold(e.profile.Regime, "auto") && strings.TrimSpace(e.profile.PsiphonDataDir) != "" {
		speedCtx, speedCancel := context.WithTimeout(ctx, 4200*time.Millisecond)
		measuredBps, sErr := probeMciNetstackSpeed(speedCtx, tnet, mciProbeTargetBytes, mciMinSustainedBps)
		speedCancel()
		if sErr != nil {
			closeSession()
			return nil, sErr
		}
		bps = measuredBps
	}

	leg := &mciSwarmLeg{
		id:          legID,
		kind:        "masque",
		ep:          epAddr,
		net:         tnet,
		masqueClose: closeSession,
		createdAt:   time.Now(),
	}
	leg.lastSpeedBps.Store(bps)
	leg.touchHealthy()
	return leg, nil
}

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
	isExtreme := e.profile.Regime == "extreme"
	sendDecoys := true
	seen := make(map[string]bool, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints))
	mciCandidates := make([]string, 0, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints))
	addMci := func(raw string) {
		nep := normalizeWarpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			mciCandidates = append(mciCandidates, nep)
		}
	}
	if savedEp != "" {
		addMci(savedEp)
	}
	for _, c := range baseCandidates {
		addMci(c)
	}
	for _, ex := range mciWarpExtraEndpoints {
		addMci(ex)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addMci(def)
	}

	directAetherOnly := strings.EqualFold(e.profile.Regime, "auto") || strings.TrimSpace(e.profile.PsiphonDataDir) == ""
	aetherProto := strings.ToLower(strings.TrimSpace(e.profile.AetherProto))
	aetherTransport := strings.ToLower(strings.TrimSpace(e.profile.AetherTransport))
	wasAuto := strings.EqualFold(e.profile.Regime, "auto")

	if directAetherOnly {
		e.activeTransport.Store("Aether مستقیم: اتصال پرسرعت MASQUE HTTP/2 روی 104.28.214.161...")
	} else if isExtreme {
		e.activeTransport.Store("فیلترینگ شدید: اجرای همزمان ۳لایه (MASQUE + 12P WG + TLS-Frag)...")
	} else if e.profile.Regime == "masque" {
		e.activeTransport.Store("Aether MASQUE: تست سرعت H2/H3 با IPهای تمیز کلودفلر...")
	} else {
		e.activeTransport.Store("ghost-MASQUE: تست سرعت HTTP/2 ضدThrottle...")
	}

	// Plane 1 (Primary): Direct Aether MASQUE HTTP/2 over TLS-Fragmented TCP (104.28.214.161 first)
	masqueWinCh := make(chan *mciSwarmLeg, 1)
	masqueCtx, masqueCancel := context.WithCancel(context.Background())
	defer masqueCancel()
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
		if err != nil || id == nil || len(id.endpoints) == 0 {
			return
		}
		var orderedMasqueEps []string
		if wasAuto {
			orderedMasqueEps = buildMciMasqueCandidateList("", "104.28.214.161:443", savedEp, e.profile.Endpoint)
		} else {
			orderedMasqueEps = buildMciMasqueCandidateList("", savedEp, e.profile.Endpoint, "104.28.214.161:443")
		}
		seenM := make(map[string]bool, len(orderedMasqueEps)+len(id.endpoints))
		dialList := make([]string, 0, len(orderedMasqueEps)+len(id.endpoints))
		for _, ep := range orderedMasqueEps {
			if ep != "" && !seenM[ep] {
				seenM[ep] = true
				dialList = append(dialList, ep)
			}
		}
		for _, ep := range id.endpoints {
			if ep != "" && !seenM[ep] {
				seenM[ep] = true
				dialList = append(dialList, ep)
			}
		}

		for masqueRound := 0; e.running.Load() && masqueCtx.Err() == nil && time.Now().Before(deadline); masqueRound++ {
			if masqueRound > 0 {
				select {
				case <-masqueCtx.Done():
					return
				case <-e.stopCh:
					return
				case <-time.After(650 * time.Millisecond):
				}
			}
			for i := 0; i < len(dialList); i += 3 {
				if !e.running.Load() || masqueCtx.Err() != nil || !time.Now().Before(deadline) {
					break
				}
				end := i + 3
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
						leg, dErr := e.dialMciMasqueLeg(bCtx, id, epAddr, fmt.Sprintf("masque-r%d-p%d-%d", masqueRound, i+slot, time.Now().UnixNano()))
						if dErr == nil && leg != nil {
							select {
							case gotCh <- leg:
							default:
								leg.closeNow()
							}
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

	// Plane 2 (Backup/Parallel): WireGuard UDP with MultiBind 8-socket hopping
	// Skipped when explicit MASQUE / H2 is selected, and delayed briefly in Auto so MASQUE HTTP/2 (104.28.214.161) wins cleanly first.
	wgWinCh := make(chan *warpProbeWin, 1)
	wgCtx, wgCancel := context.WithCancel(context.Background())
	defer wgCancel()
	skipWgPlane := aetherProto == "masque" || aetherProto == "masque-in-masque" || aetherTransport == "h2"
	if skipWgPlane {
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
			if wasAuto {
				select {
				case <-wgCtx.Done():
					return
				case <-e.stopCh:
					return
				case <-time.After(1500 * time.Millisecond):
				}
			}
			if savedEp != "" && e.running.Load() && wgCtx.Err() == nil && time.Now().Before(deadline) {
				stepCtx, stepCancel := context.WithTimeout(wgCtx, 5500*time.Millisecond)
			win, _, pErr := e.probeMciWarpEndpointWithSpeed(stepCtx, savedEp, privHex, peerHex, localAddr, reservedBytes, sendDecoys, true)
			stepCancel()
			if pErr == nil && win != nil {
				select {
				case wgWinCh <- win:
					sent = true
				default:
					win.dev.Close()
				}
				return
			}
		}
		for wgRound := 0; e.running.Load() && wgCtx.Err() == nil && time.Now().Before(deadline); wgRound++ {
			if wgRound > 0 {
				select {
				case <-wgCtx.Done():
					return
				case <-e.stopCh:
					return
				case <-time.After(650 * time.Millisecond):
				}
			}
			for i := 0; i < len(mciCandidates); i += 4 {
				if !e.running.Load() || wgCtx.Err() != nil || !time.Now().Before(deadline) {
					break
				}
				end := i + 4
				if end > len(mciCandidates) {
					end = len(mciCandidates)
				}
				batch := mciCandidates[i:end]
				bCtx, bCancel := context.WithTimeout(wgCtx, 5800*time.Millisecond)
				gotCh := make(chan *warpProbeWin, len(batch))
				var bwg sync.WaitGroup
				for _, ep := range batch {
					bwg.Add(1)
					go func(epAddr string) {
						defer func() { _ = recover() }()
						defer bwg.Done()
						w, _, err := e.probeMciWarpEndpointWithSpeed(bCtx, epAddr, privHex, peerHex, localAddr, reservedBytes, true, true)
						if err == nil && w != nil {
							select {
							case gotCh <- w:
							default:
								w.dev.Close()
							}
						}
					}(ep)
				}
				go func() {
					defer func() { _ = recover() }()
					bwg.Wait()
					close(gotCh)
				}()
				wWin := <-gotCh
				bCancel()
				if wWin != nil {
					go func() {
						defer func() { _ = recover() }()
						for extra := range gotCh {
							if extra != nil && extra.dev != nil {
								extra.dev.Close()
							}
						}
					}()
					select {
					case wgWinCh <- wWin:
						sent = true
					default:
						wWin.dev.Close()
					}
					return
				}
			}
		}
	}()
	}

	// Direct Aether Auto connects purely via Aether (MASQUE H2 + native Aether WG) and never chains through Psiphon.
	rescueWinCh := make(chan bool, 1)
	rescueCtx, rescueCancel := context.WithCancel(context.Background())
	rescueWon := false
	rescueStarted := false
	defer func() {
		if !rescueWon {
			rescueCancel()
		}
	}()
	startPlane3 := func() {
		if directAetherOnly {
			return
		}
		if rescueStarted {
			return
		}
		rescueStarted = true
		go func() {
			defer func() { _ = recover() }()
			ok := e.startMciRescueBridgeWithContext(rescueCtx, deadline)
			select {
			case rescueWinCh <- ok:
			default:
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

	if isExtreme {
		startPlane3()
	} else {
		raceTimer := time.NewTimer(2600 * time.Millisecond)
		defer raceTimer.Stop()
		waitEarly := true
		for waitEarly && e.running.Load() && time.Now().Before(deadline) {
			if masqueWinCh == nil && wgWinCh == nil {
				break
			}
			remTimer := time.NewTimer(time.Until(deadline))
			select {
			case <-e.stopCh:
				remTimer.Stop()
				return
			case mLeg, ok := <-masqueWinCh:
				remTimer.Stop()
				if !ok {
					masqueWinCh = nil
					continue
				}
				if mLeg != nil {
					masqueWon = true
					wgWon = true
					e.addMciSwarmLeg(mLeg)
					// Keep WireGuard UDP race alive briefly so healthy native UDP joins the swarm alongside MASQUE
					if wgWinCh != nil {
						go func() {
							defer func() { _ = recover() }()
							defer wgCancel()
							select {
							case wWin, okW := <-wgWinCh:
								if okW && wWin != nil {
									wgLeg := &mciSwarmLeg{
										id:        "wg-primary",
										kind:      "wg",
										ep:        wWin.ep,
										dev:       wWin.dev,
										net:       wWin.net,
										createdAt: time.Now(),
									}
									wgLeg.touchHealthy()
									e.addMciSwarmLeg(wgLeg)
								}
							case <-time.After(5 * time.Second):
							case <-e.stopCh:
							}
						}()
					} else {
						wgCancel()
					}
					go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, mciCandidates)
					return
				}
			case wWin, ok := <-wgWinCh:
				remTimer.Stop()
				if !ok {
					wgWinCh = nil
					continue
				}
				if wWin != nil {
					wgWon = true
					masqueWon = true
					wgLeg := &mciSwarmLeg{
						id:        "wg-primary",
						kind:      "wg",
						ep:        wWin.ep,
						dev:       wWin.dev,
						net:       wWin.net,
						createdAt: time.Now(),
					}
					wgLeg.touchHealthy()
					e.addMciSwarmLeg(wgLeg)
					if masqueWinCh != nil {
						go func() {
							defer func() { _ = recover() }()
							defer masqueCancel()
							select {
							case mLeg, ok2 := <-masqueWinCh:
								if ok2 && mLeg != nil {
									e.addMciSwarmLeg(mLeg)
								}
							case <-time.After(6 * time.Second):
							case <-e.stopCh:
							}
						}()
					} else {
						masqueCancel()
					}
					go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, mciCandidates)
					return
				}
			case <-raceTimer.C:
				remTimer.Stop()
				waitEarly = false
			case <-remTimer.C:
				waitEarly = false
			}
		}
		if e.running.Load() && time.Now().Before(deadline) {
			if directAetherOnly {
				e.activeTransport.Store("Aether مستقیم: ادامه رقابت MASQUE HTTP/2 و پورت‌های تمیز Aether...")
				close(rescueWinCh)
				rescueWinCh = nil
			} else {
				e.activeTransport.Store("همراه اول: تلاش همزمان Ghost-MASQUE + WG + مسیر نجات TLS-Fragment...")
				startPlane3()
			}
		}
	}

	// Full 3-plane race (MASQUE H2 vs WG 12P vs Stealth Rescue TLS-Frag)
	var promotedFirst bool
	for e.running.Load() && time.Now().Before(deadline) {
		if masqueWinCh == nil && wgWinCh == nil && rescueWinCh == nil {
			break
		}
		remTimer := time.NewTimer(time.Until(deadline))
		select {
		case <-e.stopCh:
			remTimer.Stop()
			return
		case mLeg, ok := <-masqueWinCh:
			remTimer.Stop()
			if !ok {
				masqueWinCh = nil
				continue
			}
			if mLeg != nil {
				masqueWon = true
				wgWon = true
				e.addMciSwarmLeg(mLeg)
				if wgWinCh != nil {
					go func() {
						defer func() { _ = recover() }()
						defer wgCancel()
						select {
						case wWin, okW := <-wgWinCh:
							if okW && wWin != nil {
								wgLeg := &mciSwarmLeg{
									id:        "wg-primary",
									kind:      "wg",
									ep:        wWin.ep,
									dev:       wWin.dev,
									net:       wWin.net,
									createdAt: time.Now(),
								}
								wgLeg.touchHealthy()
								e.addMciSwarmLeg(wgLeg)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					wgCancel()
				}
				if !isExtreme {
					rescueCancel()
				} else {
					rescueWon = true
				}
				promotedFirst = true
			}
		case wWin, ok := <-wgWinCh:
			remTimer.Stop()
			if !ok {
				wgWinCh = nil
				continue
			}
			if wWin != nil {
				wgWon = true
				masqueWon = true
				wgLeg := &mciSwarmLeg{
					id:        "wg-primary",
					kind:      "wg",
					ep:        wWin.ep,
					dev:       wWin.dev,
					net:       wWin.net,
					createdAt: time.Now(),
				}
				wgLeg.touchHealthy()
				e.addMciSwarmLeg(wgLeg)
				if masqueWinCh != nil {
					go func() {
						defer func() { _ = recover() }()
						defer masqueCancel()
						select {
						case mLeg, ok2 := <-masqueWinCh:
							if ok2 && mLeg != nil {
								e.addMciSwarmLeg(mLeg)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					masqueCancel()
				}
				if !isExtreme {
					rescueCancel()
				} else {
					rescueWon = true
				}
				promotedFirst = true
			}
		case ok := <-rescueWinCh:
			remTimer.Stop()
			rescueWinCh = nil
			if ok {
				rescueWon = true
				if !isExtreme {
					masqueCancel()
					wgCancel()
				}
				promotedFirst = true
			}
		case <-remTimer.C:
			masqueWinCh = nil
			wgWinCh = nil
			rescueWinCh = nil
		}
		if promotedFirst {
			go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, mciCandidates)
			return
		}
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Aether تا %d ثانیه برقرار نشد؛ لطفاً اینترنت را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
		failTitle := "اتصال Aether ناموفق"
		if directAetherOnly || wasAuto {
			failMsg = fmt.Sprintf("اتصال مستقیم Aether تا %d ثانیه برقرار نشد؛ لطفاً اینترنت را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
		} else if e.profile.Regime == "masque" {
			failMsg = fmt.Sprintf("اتصال Aether MASQUE تا %d ثانیه برقرار نشد؛ لطفاً اینترنت را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
			failTitle = "اتصال Aether MASQUE ناموفق"
		} else if isExtreme {
			failMsg = fmt.Sprintf("اتصال Aether فیلترینگ شدید تا %d ثانیه برقرار نشد؛ لطفاً اینترنت را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
			failTitle = "اتصال فیلترینگ شدید ناموفق"
		}
		e.markFailed(failMsg, failTitle)
	}
}

func (e *Engine) probeLegHealth(leg *mciSwarmLeg, timeout time.Duration, deepSpeed bool) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if leg.kind == "socks" {
		if err := probeSocks5Target(leg.socksAddr, "cp.cloudflare.com", 80, "", timeout); err != nil {
			return 0, err
		}
		if deepSpeed {
			return probeMciSocks5Speed(ctx, leg.socksAddr, mciProbeTargetBytes, mciMinSustainedBps)
		}
		return leg.lastSpeedBps.Load(), nil
	}
	if err := probeMciHTTPData(ctx, leg.net); err != nil {
		return 0, err
	}
	if deepSpeed {
		return probeMciNetstackSpeed(ctx, leg.net, mciProbeTargetBytes, mciMinSustainedBps)
	}
	return leg.lastSpeedBps.Load(), nil
}

func (e *Engine) probeLegSpeed(leg *mciSwarmLeg, timeout time.Duration) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if leg.kind == "socks" {
		return probeMciSocks5Speed(ctx, leg.socksAddr, mciProbeTargetBytes, mciMinSustainedBps)
	}
	return probeMciNetstackSpeed(ctx, leg.net, mciProbeTargetBytes, mciMinSustainedBps)
}

// shouldSkipActiveProbe avoids competing 32KB test downloads while real user traffic is flowing smoothly.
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

// selectDistinctMciMasqueCandidates selects up to maxWanted MASQUE endpoints prioritizing distinct IPs not already in use.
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

	// Pass 1: completely unused edge IPs (best diversity & zero shared TCP bottlenecks)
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

	// Pass 2: unused endpoint IP:port combinations if distinct-IP pool is already covered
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

	isExtreme := e.profile.Regime == "extreme"
	directAetherOnly := strings.EqualFold(e.profile.Regime, "auto") || strings.TrimSpace(e.profile.PsiphonDataDir) == ""
	targetMasqueLegs := 3
	if isExtreme {
		targetMasqueLegs = 4
	}
	masqueCursor := 1
	ensureMasqueCapacity := func() {
		if !e.running.Load() {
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
		idCtx, idCancel := context.WithTimeout(context.Background(), 5*time.Second)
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
			dCtx, dCancel := context.WithTimeout(context.Background(), 5200*time.Millisecond)
			leg, dErr := e.dialMciMasqueLeg(dCtx, id, ep, fmt.Sprintf("masque-ch-%d", time.Now().UnixNano()))
			dCancel()
			if dErr == nil && leg != nil {
				e.addMciSwarmLeg(leg)
				added++
			}
		}
	}

	// Fast initial post-connect capacity warm-up (+3s) so multi-channel Ghost-MASQUE fills to 3-4 distinct-IP H2 channels
	select {
	case <-e.stopCh:
		return
	case <-time.After(3 * time.Second):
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

		// ALWAYS perform true post-warmup sustained speed validation (deepCheck = true) when idle or stalled;
		// skip competing probes on legs actively forwarding healthy user streams.
		deepCheck := true
		legs := e.snapshotMciLegs()
		healthyCount := 0
		hasSocks := false
		nowNano := time.Now().UnixNano()
		for _, leg := range legs {
			if leg.retired.Load() {
				continue
			}
			if leg.kind == "socks" {
				hasSocks = true
			}
			if shouldSkipActiveProbe(leg, isStallWakeup, nowNano) {
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}
			spd, err := e.probeLegHealth(leg, 5*time.Second, deepCheck)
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
			// CRITICAL: retry MUST preserve deepCheck=true so throttled MCI legs are never falsely marked healthy!
			spd2, err2 := e.probeLegHealth(leg, 5*time.Second, deepCheck)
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
			if leg.kind == "socks" && e.mciDialTracker != nil {
				e.mciDialTracker.quarantineRecent(75 * time.Second)
			}

			recovered := false
			idCtx, idCancel := context.WithTimeout(context.Background(), 5*time.Second)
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
					dCtx, dCancel := context.WithTimeout(context.Background(), 5500*time.Millisecond)
					newLeg, dErr := e.dialMciMasqueLeg(dCtx, id, ep, fmt.Sprintf("masque-rot-%d", time.Now().UnixNano()))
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

			if !recovered {
				for tried := 0; tried < 3 && len(candidates) > 0 && e.running.Load(); tried++ {
					ep := candidates[candCursor%len(candidates)]
					candCursor++
					pCtx, pCancel := context.WithTimeout(context.Background(), 5200*time.Millisecond)
					win, newBps, pErr := e.probeMciWarpEndpointWithSpeed(pCtx, ep, privHex, peerHex, localAddr, reservedBytes, true, true)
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
				if !directAetherOnly && (leg.kind == "socks" || (!hasSocks && !e.isMciRescueBusyOrReady())) {
					e.activeTransport.Store("مسیر کند یا محدود شد؛ تعویض به مسیر نجات چندگانه TLS-Fragment...")
					if e.startMciRescueBridgeWithContext(context.Background(), time.Now().Add(26*time.Second)) {
						recovered = true
						healthyCount++
						hasSocks = true
					}
				}
			}
		}

		// Keep backup bridge warm ONLY when Psiphon rescue is enabled (never in direct Aether Auto mode)
		if !directAetherOnly && (isExtreme || healthyCount <= 1) && !hasSocks && !e.isMciRescueBusyOrReady() && e.running.Load() {
			go func() {
				defer func() { _ = recover() }()
				if e.startMciRescueBridgeWithContext(context.Background(), time.Now().Add(18*time.Second)) {
					e.refreshMciConnectedBanner()
				}
			}()
		}

		if healthyCount > 0 {
			e.refreshMciConnectedBanner()
			continue
		}

		if e.running.Load() {
			if directAetherOnly {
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
						"مسیر مستقیم Aether MASQUE قطع شد؛ لطفاً دوباره متصل شوید.",
						"قطع مسیر Aether",
					)
					return
				}
			} else {
				e.activeTransport.Store("تلاش برای بازیابی مسیر پرسرعت ۳لایه...")
				if !e.startMciRescueBridgeWithContext(context.Background(), time.Now().Add(25*time.Second)) {
					if e.running.Load() {
						e.markFailed(
							"مسیر اتصال Aether به‌دلیل محدودیت شدید اپراتور قطع یا کند شد؛ لطفاً دوباره متصل شوید.",
							"قطع مسیر Aether",
						)
						return
					}
				}
			}
		}
	}
}

func (e *Engine) isMciRescueBusyOrReady() bool {
	e.mciRescueMu.Lock()
	defer e.mciRescueMu.Unlock()
	return e.mciRescueCancel != nil || e.mciRescueSocksAddr != ""
}

func (e *Engine) getMciRescueSocks() string {
	e.mciRescueMu.Lock()
	defer e.mciRescueMu.Unlock()
	return e.mciRescueSocksAddr
}

func resolveDnsOverSocks5TCP(socksAddr string, query []byte, timeout time.Duration) ([]byte, error) {
	if len(query) == 0 || len(query) > 4096 {
		return nil, errors.New("invalid dns query size")
	}
	servers := []string{"1.1.1.1:53", "8.8.8.8:53"}
	var lastErr error
	for _, srv := range servers {
		conn, err := dialViaSocks5(socksAddr, srv, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		var pkt bytes.Buffer
		_ = binary.Write(&pkt, binary.BigEndian, uint16(len(query)))
		pkt.Write(query)
		if _, wErr := conn.Write(pkt.Bytes()); wErr != nil {
			_ = conn.Close()
			lastErr = wErr
			continue
		}
		var lenBuf [2]byte
		if _, rErr := io.ReadFull(conn, lenBuf[:]); rErr != nil {
			_ = conn.Close()
			lastErr = rErr
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen <= 12 || respLen > 4096 {
			_ = conn.Close()
			lastErr = errors.New("invalid dns tcp response length")
			continue
		}
		resp := make([]byte, respLen)
		if _, rErr := io.ReadFull(conn, resp); rErr != nil {
			_ = conn.Close()
			lastErr = rErr
			continue
		}
		_ = conn.Close()
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("dns over socks5 tcp failed")
	}
	return nil, lastErr
}

// mciFragmentingConn splits initial outgoing TCP writes (both TLS 1.2/1.3 ClientHello
// AND non-TLS OSSH/SSH/HTTP handshakes) into irregular sub-segments with micro-delays
// so MCI DPI cannot fingerprint or retroactively shape any TCP relay tunnel.
type mciFragmentingConn struct {
	net.Conn
	fragMin        int
	fragMax        int
	maxFragWrites  int
	fragLimitBytes int
	mu             sync.Mutex
	writesDone     int
}

func (c *mciFragmentingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	maxWrites := c.maxFragWrites
	if maxWrites <= 0 {
		maxWrites = 1
	}
	fMin := c.fragMin
	if fMin <= 0 {
		fMin = 8
	}
	fMax := c.fragMax
	if fMax < fMin {
		fMax = fMin + 6
	}

	if c.writesDone < maxWrites && len(p) > fMin {
		c.writesDone++
		limit := len(p)
		if c.fragLimitBytes > 0 && limit > c.fragLimitBytes {
			limit = c.fragLimitBytes
		}
		span := fMax - fMin + 1
		written := 0
		for off := 0; off < limit; {
			step := fMin + (int(mciRandByte()) % span)
			end := off + step
			if end > limit {
				end = limit
			}
			n, err := c.Conn.Write(p[off:end])
			written += n
			if err != nil {
				return written, err
			}
			off = end
			if off < limit {
				time.Sleep(time.Duration(1+(int(mciRandByte())%4)) * time.Millisecond)
			}
		}
		if limit < len(p) {
			n2, err2 := c.Conn.Write(p[limit:])
			written += n2
			return written, err2
		}
		return written, nil
	}
	return c.Conn.Write(p)
}

func (c *mciFragmentingConn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return nil
}

// mciDialGuard remembers recently dialed non-probe remote relay IPs and temporarily
// quarantines IPs that stalled or throttled after handshake so fresh Psiphon runs skip them.
type mciDialGuard struct {
	mu       sync.Mutex
	recent   []string
	badUntil map[string]time.Time
}

func newMciDialGuard() *mciDialGuard {
	return &mciDialGuard{
		badUntil: make(map[string]time.Time),
	}
}

func isMciProtectedProbeHost(host string) bool {
	switch strings.TrimSpace(host) {
	case "1.1.1.1", "1.0.0.1", "8.8.8.8", "104.16.123.96", "104.16.124.96", "162.159.135.42", "162.159.198.1", "188.114.97.3", "speed.cloudflare.com", "cloudflare-dns.com", "cp.cloudflare.com":
		return true
	default:
		return false
	}
}

func (g *mciDialGuard) recordRecent(host string) {
	if g == nil || host == "" || isMciProtectedProbeHost(host) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range g.recent {
		if r == host {
			return
		}
	}
	if len(g.recent) >= 16 {
		g.recent = append(g.recent[1:], host)
	} else {
		g.recent = append(g.recent, host)
	}
}

func (g *mciDialGuard) markBad(host string, dur time.Duration) {
	if g == nil || host == "" || isMciProtectedProbeHost(host) {
		return
	}
	g.mu.Lock()
	g.badUntil[host] = time.Now().Add(dur)
	g.mu.Unlock()
}

func (g *mciDialGuard) isBad(host string) bool {
	if g == nil || host == "" || isMciProtectedProbeHost(host) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	exp, ok := g.badUntil[host]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(g.badUntil, host)
		return false
	}
	return true
}

func (g *mciDialGuard) quarantineRecent(dur time.Duration) {
	if g == nil {
		return
	}
	g.mu.Lock()
	until := time.Now().Add(dur)
	for _, h := range g.recent {
		if !isMciProtectedProbeHost(h) {
			g.badUntil[h] = until
		}
	}
	g.recent = nil
	g.mu.Unlock()
}

type mciDnsCacheEntry struct {
	ip        string
	expiresAt time.Time
}

var (
	mciDnsCacheMu sync.Mutex
	mciDnsCache   = make(map[string]mciDnsCacheEntry)
)

func isIranSinkholeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// MCI / Iran DPI DNS hijacking subnet (10.10.34.0/24)
	return ip4[0] == 10 && ip4[1] == 10 && ip4[2] == 34
}

func resolveMciCleanIPv4(host string) string {
	clean := strings.TrimSpace(host)
	if clean == "" {
		return ""
	}
	mciDnsCacheMu.Lock()
	if ent, ok := mciDnsCache[clean]; ok && time.Now().Before(ent.expiresAt) {
		mciDnsCacheMu.Unlock()
		return ent.ip
	}
	mciDnsCacheMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", clean); err == nil {
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil && !isIranSinkholeIP(ip4) {
				resolved := ip4.String()
				mciDnsCacheMu.Lock()
				mciDnsCache[clean] = mciDnsCacheEntry{ip: resolved, expiresAt: time.Now().Add(3 * time.Minute)}
				mciDnsCacheMu.Unlock()
				return resolved
			}
		}
	}

	// Fallback to TLS-fragmented Cloudflare DoH if carrier DNS failed or sinkholed to 10.10.34.*
	if q := buildDNSQueryPacket(clean, 1); q != nil {
		tmpEng := &Engine{httpClient: newFragmentedHTTPClient(12)}
		if resp, err := tmpEng.resolveViaDoH(q); err == nil {
			if ipStr := extractFirstARecord(resp); ipStr != "" {
				if parsed := net.ParseIP(ipStr); parsed != nil && !isIranSinkholeIP(parsed) {
					mciDnsCacheMu.Lock()
					mciDnsCache[clean] = mciDnsCacheEntry{ip: ipStr, expiresAt: time.Now().Add(3 * time.Minute)}
					mciDnsCacheMu.Unlock()
					return ipStr
				}
			}
		}
	}
	return ""
}

func startMciSocks5Bridge(stopCh <-chan struct{}) (net.Listener, netip.AddrPort, error) {
	return startMciSocks5BridgeWithGuard(stopCh, nil)
}

func startMciSocks5BridgeWithGuard(stopCh <-chan struct{}, guard *mciDialGuard) (net.Listener, netip.AddrPort, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(tcpAddr.Port))

	go func() {
		defer func() { _ = recover() }()
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
					return
				}
			}
			go serveMciSocks5ConnWithGuard(c, guard)
		}
	}()
	return ln, ap, nil
}

func closeMciWriteHalf(w any) {
	switch c := w.(type) {
	case interface{ CloseWrite() error }:
		_ = c.CloseWrite()
	case *net.TCPConn:
		_ = c.CloseWrite()
	case *mciFragmentingConn:
		if tc, ok := c.Conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
}

func serveMciSocks5Conn(c net.Conn) {
	serveMciSocks5ConnWithGuard(c, nil)
}

func serveMciSocks5ConnWithGuard(c net.Conn, guard *mciDialGuard) {
	defer func() { _ = recover() }()
	defer c.Close()
	buf := make([]byte, 512)
	if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 0x05 {
		return
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00})
	if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 0x01 {
		return
	}
	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		dLen := int(buf[0])
		if _, err := io.ReadFull(c, buf[:dLen]); err != nil {
			return
		}
		host = string(buf[:dLen])
	case 0x04:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])

	dialNet := "tcp4"
	dialHost := host
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			dialNet = "tcp6"
		}
	} else if resolved := resolveMciCleanIPv4(host); resolved != "" {
		dialHost = resolved
	} else {
		dialNet = "tcp"
	}

	if guard != nil && guard.isBad(dialHost) {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	remote, err := net.DialTimeout(dialNet, net.JoinHostPort(dialHost, strconv.Itoa(port)), 6500*time.Millisecond)
	if err != nil {
		if guard != nil {
			guard.markBad(dialHost, 45*time.Second)
		}
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if guard != nil {
		guard.recordRecent(dialHost)
	}
	defer remote.Close()
	if tc, ok := remote.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	dst := &mciFragmentingConn{
		Conn:           remote,
		fragMin:        7,
		fragMax:        15,
		maxFragWrites:  3,
		fragLimitBytes: 240,
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		cpBuf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(dst, c, cpBuf)
		closeMciWriteHalf(dst)
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		cpBuf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(c, dst, cpBuf)
		closeMciWriteHalf(c)
	}()
	wg.Wait()
}

func (e *Engine) startMciRescueBridge(deadline time.Time) bool {
	return e.startMciRescueBridgeWithContext(context.Background(), deadline)
}

func (e *Engine) startMciRescueBridgeWithContext(ctx context.Context, deadline time.Time) bool {
	if ctx.Err() != nil {
		return false
	}

	// Ensure any previous wpPsiphon controller finishes releasing OpenDataStore cleanly
	// before opening another instance (singleton-safe sequential rotation).
	e.mciRescueMu.Lock()
	prevCancel := e.mciRescueCancel
	prevBridge := e.mciRescueBridgeLn
	prevDone := e.mciRescueDone
	e.mciRescueCancel = nil
	e.mciRescueBridgeLn = nil
	e.mciRescueDone = nil
	e.mciRescueSocksAddr = ""
	e.mciRescueMu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
	if prevBridge != nil {
		_ = prevBridge.Close()
	}
	if prevDone != nil {
		select {
		case <-prevDone:
		case <-time.After(1800 * time.Millisecond):
		}
	}

	bridgeLn, bridgeAddrPort, err := startMciSocks5BridgeWithGuard(e.stopCh, e.mciDialTracker)
	if err != nil {
		return false
	}
	rescueAddrPort, err := allocateFreeLoopbackAddrPort()
	if err != nil {
		_ = bridgeLn.Close()
		return false
	}

	dataDir := strings.TrimSpace(e.profile.PsiphonDataDir)
	if dataDir == "" {
		dataDir = filepath.Join(os.TempDir(), "ramvpn-mci-warp")
	}
	if mkErr := os.MkdirAll(dataDir, 0o700); mkErr != nil {
		tmpDir, tmpErr := os.MkdirTemp("", "ramvpn-mci-*")
		if tmpErr != nil {
			_ = bridgeLn.Close()
			return false
		}
		dataDir = tmpDir
	}

	cIdx := int(e.mciLastCountryIdx.Add(1)-1) % len(mciPsiphonCountries)
	country := mciPsiphonCountries[cIdx]

	pCtx, pCancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	e.mciRescueMu.Lock()
	if !e.running.Load() {
		e.mciRescueMu.Unlock()
		pCancel()
		_ = bridgeLn.Close()
		close(doneCh)
		return false
	}
	e.mciRescueCancel = pCancel
	e.mciRescueBridgeLn = bridgeLn
	e.mciRescueDone = doneCh
	e.mciRescueMu.Unlock()

	cleanupLocal := func() {
		pCancel()
		e.mciRescueMu.Lock()
		if e.mciRescueBridgeLn == bridgeLn {
			e.mciRescueBridgeLn = nil
			e.mciRescueCancel = nil
		}
		e.mciRescueMu.Unlock()
		_ = bridgeLn.Close()
	}

	runErrCh := make(chan error, 1)
	go func() {
		defer close(doneCh)
		defer func() {
			if r := recover(); r != nil {
				select {
				case runErrCh <- fmt.Errorf("mci rescue panic: %v", r):
				default:
				}
			}
		}()
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		runErrCh <- wpPsiphon.RunPsiphon(pCtx, logger, bridgeAddrPort, dataDir, rescueAddrPort, country)
	}()

	rescueAddrStr := rescueAddrPort.String()
	for e.running.Load() && ctx.Err() == nil && time.Now().Before(deadline) {
		select {
		case <-e.stopCh:
			cleanupLocal()
			return false
		case <-ctx.Done():
			cleanupLocal()
			return false
		case <-runErrCh:
			cleanupLocal()
			return false
		default:
		}

		stepBudget := 3800 * time.Millisecond
		if rem := time.Until(deadline); rem < stepBudget {
			stepBudget = rem
		}
		if stepBudget < 800*time.Millisecond {
			break
		}

		sErr := probeSocks5Target(rescueAddrStr, "cp.cloudflare.com", 80, "", stepBudget)
		if sErr != nil {
			sErr = probeSocks5Target(rescueAddrStr, "1.1.1.1", 443, "cloudflare-dns.com", stepBudget)
		}
		if sErr == nil {
			e.mciRescueMu.Lock()
			if !e.running.Load() || ctx.Err() != nil {
				e.mciRescueMu.Unlock()
				cleanupLocal()
				return false
			}
			e.mciRescueSocksAddr = rescueAddrStr
			e.mciRescueMu.Unlock()

			leg := &mciSwarmLeg{
				id:        fmt.Sprintf("stealth-%d", time.Now().UnixNano()),
				kind:      "socks",
				country:   country,
				socksAddr: rescueAddrStr,
				bridgeLn:  bridgeLn,
				cancel:    pCancel,
				createdAt: time.Now(),
			}
			e.addMciSwarmLeg(leg)
			return true
		}

		if e.mciDialTracker != nil {
			e.mciDialTracker.quarantineRecent(45 * time.Second)
		}

		select {
		case <-e.stopCh:
			cleanupLocal()
			return false
		case <-ctx.Done():
			cleanupLocal()
			return false
		case <-time.After(450 * time.Millisecond):
		}
	}

	cleanupLocal()
	return false
}

func (e *Engine) resolveMciFastDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	resCh := make(chan []byte, 3)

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

	if rescueAddr := e.getMciRescueSocks(); rescueAddr != "" {
		go func(sAddr string) {
			defer func() { _ = recover() }()
			if resp, err := resolveDnsOverSocks5TCP(sAddr, query, 2200*time.Millisecond); err == nil && len(resp) > 12 {
				select {
				case resCh <- resp:
				default:
				}
			}
		}(rescueAddr)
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

// ScanWarpEndpointsDeepJSON runs standard or expanded Deep Scan over Cloudflare WARP IP/port ranges.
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
			Error:     "کلید خصوصی WARP نامعتبر است",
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
			Error:     "کلید عمومی سرور WARP نامعتبر است",
		})
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)
	localAddr := netip.MustParseAddr("172.16.0.2")

	capHint := len(defaultWarpFallbackEndpoints) + len(mciWarpExtraEndpoints)
	if deepScan {
		capHint += len(warpDeepScanExtraEndpoints)
	}
	candidates := make([]string, 0, capHint)
	seen := make(map[string]bool, capHint)
	addCand := func(raw string) {
		nep := normalizeWarpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			candidates = append(candidates, nep)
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
	workers := 6
	if deepScan {
		budget = 11 * time.Second
		workers = 10
	}
	scanCtx, scanCancel := context.WithTimeout(context.Background(), budget)
	defer scanCancel()

	tmpEng := &Engine{
		profile: ClientProfile{
			Mode:   "warp",
			Regime: "mci",
		},
	}

	var mu sync.Mutex
	results := make([]WarpScannedEndpoint, 0, len(candidates))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for _, ep := range candidates {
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

			epCtx, epCancel := context.WithTimeout(scanCtx, 3500*time.Millisecond)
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

	for i := 1; i < len(results); i++ {
		cur := results[i]
		j := i - 1
		for j >= 0 && results[j].LatencyMs > cur.LatencyMs {
			results[j+1] = results[j]
			j--
		}
		results[j+1] = cur
	}

	if len(results) == 0 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "هیچ اندپوینت WARP پاسخ نداد",
		})
	}
	return encodeScan(warpScanResponse{
		Ok:        true,
		Endpoints: results,
		Best:      results[0].Endpoint,
		Error:     "",
	})
}

func StopTunnel() {
	defer func() { _ = recover() }()
	// Signal teardown immediately so GetStatsJSON stops touching live engine/tun2socks state
	activeMu.Lock()
	peekEng := activeEngine
	if peekEng != nil {
		peekEng.stopping.Store(true)
	}
	activeMu.Unlock()

	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	activeMu.Lock()
	eng := activeEngine
	activeEngine = nil
	activeMu.Unlock()
	if eng != nil {
		eng.Stop()
	}
}

func GetStatsJSON() string {
	defer func() { _ = recover() }()
	activeMu.Lock()
	eng := activeEngine
	activeMu.Unlock()
	if eng == nil || eng.stopping.Load() || !eng.running.Load() {
		return fmt.Sprintf(`{"running":false,"tun_active":false,"connect_state":"idle","warp_ready":false,"proxy_ready":false,"active_warp_endpoint":"","country_code":"","transport":"قطع","last_error":"","bytes_up":0,"bytes_down":0,"xray_version":%q}`, xraycore.Version())
	}
	tr, _ := eng.activeTransport.Load().(string)
	ep, _ := eng.activeWarpEP.Load().(string)
	cc, _ := eng.activeCountry.Load().(string)
	lerr, _ := eng.lastError.Load().(string)
	cstate, _ := eng.connectState.Load().(string)
	if cstate == "" {
		cstate = "connecting"
	}

	var up, down int64
	tunStatsMu.RLock()
	if tunEngineOn && !eng.stopping.Load() && eng.running.Load() {
		snap := statistic.DefaultManager.Snapshot()
		up = int64(snap.UploadTotal) - eng.baseUp
		down = int64(snap.DownloadTotal) - eng.baseDown
	}
	tunStatsMu.RUnlock()
	if up < 0 {
		up = 0
	}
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
		`{"running":%t,"tun_active":%t,"connect_state":%q,"connect_timeout_sec":%d,"warp_ready":%t,"proxy_ready":%t,"active_warp_endpoint":%q,"country_code":%q,"transport":%q,"last_error":%q,"regime":%q,"bytes_up":%d,"bytes_down":%d,"xray_version":%q}`,
		eng.running.Load(),
		eng.tunActive.Load(),
		cstate,
		eng.timeoutSec,
		eng.warpReady.Load(),
		eng.proxyReady.Load(),
		ep,
		cc,
		tr,
		lerr,
		eng.profile.Regime,
		up,
		down,
		xraycore.Version(),
	)
}

func (e *Engine) getSshClient() *ssh.Client {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sshClient
}

func (e *Engine) getPsiphonSocksAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.psiphonSocksAddr
}

func (e *Engine) trackClientConn(c net.Conn) {
	if c == nil {
		return
	}
	e.clientConnsMu.Lock()
	if e.clientConns == nil {
		e.clientConns = make(map[net.Conn]struct{})
	}
	e.clientConns[c] = struct{}{}
	e.clientConnsMu.Unlock()
}

func (e *Engine) untrackClientConn(c net.Conn) {
	if c == nil {
		return
	}
	e.clientConnsMu.Lock()
	delete(e.clientConns, c)
	e.clientConnsMu.Unlock()
}

func (e *Engine) closeAllClientConns() {
	e.clientConnsMu.Lock()
	conns := make([]net.Conn, 0, len(e.clientConns))
	for c := range e.clientConns {
		conns = append(conns, c)
	}
	e.clientConns = make(map[net.Conn]struct{})
	e.clientConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (e *Engine) Stop() {
	e.stopping.Store(true)
	e.stopOnce.Do(func() {
		defer func() { _ = recover() }()
		e.running.Store(false)
		e.warpReady.Store(false)
		e.psiphonReady.Store(false)
		e.proxyReady.Store(false)
		close(e.stopCh)

		e.mu.Lock()
		pCancel := e.psiphonCancel
		e.psiphonCancel = nil
		pBridge := e.psiphonBridgeLn
		e.psiphonBridgeLn = nil
		pBridgeSrv := e.psiphonBridgeSrv
		e.psiphonBridgeSrv = nil
		pDone := e.psiphonDone
		e.psiphonDone = nil
		pMasque := e.psiphonMasqueLeg
		e.psiphonMasqueLeg = nil
		pTmpDir := e.psiphonTempDir
		e.psiphonTempDir = ""
		e.psiphonSocksAddr = ""
		xsrv := e.xrayServer
		e.xrayServer = nil
		sshCli := e.sshClient
		e.sshClient = nil
		ln := e.listener
		e.listener = nil
		e.mu.Unlock()

		e.mciRescueMu.Lock()
		mciCancel := e.mciRescueCancel
		e.mciRescueCancel = nil
		mciBridge := e.mciRescueBridgeLn
		e.mciRescueBridgeLn = nil
		e.mciRescueSocksAddr = ""
		e.mciRescueMu.Unlock()

		// 1. Interrupt all upstream/bridge/client sockets FIRST so tun2socks gVisor teardown never stalls!
		if pCancel != nil {
			pCancel()
		}
		if pBridge != nil {
			_ = pBridge.Close()
		}
		if pBridgeSrv != nil {
			pBridgeSrv.closeAllConns()
		}
		if pMasque != nil {
			pMasque.closeNow()
		}
		if mciCancel != nil {
			mciCancel()
		}
		if mciBridge != nil {
			_ = mciBridge.Close()
		}
		if xsrv != nil {
			_ = xsrv.Close()
		}
		if sshCli != nil {
			_ = sshCli.Close()
		}
		if ln != nil {
			_ = ln.Close()
		}
		e.closeAllClientConns()
		e.closeAllMciLegs()
		e.warpMu.Lock()
		if e.wgDevice != nil {
			e.wgDevice.Close()
			e.wgDevice = nil
		}
		e.wgNet = nil
		e.warpMu.Unlock()

		// 2 & 3. Tear down persistent TUN router targets cleanly & close ONLY this session's detached TUN fd.
		// Never call tun2socks engine.Stop() repeatedly (prevents v2.6.0 gVisor teardown double-close crashes).
		activeSocksTarget.Store("")
		closeAllTunRouterConns()
		e.closeSessionTunFile()

		var stopWg sync.WaitGroup
		if e.tunPumpDone != nil {
			pumpDone := e.tunPumpDone
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				<-pumpDone
			}()
		}

		if pDone != nil {
			stopWg.Add(1)
			go func() {
				defer stopWg.Done()
				defer func() { _ = recover() }()
				<-pDone
			}()
		}

		allDone := make(chan struct{})
		go func() {
			defer func() { _ = recover() }()
			stopWg.Wait()
			close(allDone)
		}()
		select {
		case <-allDone:
		case <-time.After(4500 * time.Millisecond):
		}
		_ = pTmpDir
	})
}

func (e *Engine) serveSocksLoop() {
	defer func() { _ = recover() }()
	for e.running.Load() {
		e.mu.Lock()
		ln := e.listener
		e.mu.Unlock()
		if ln == nil {
			return
		}
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-e.stopCh:
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		go e.handleClientConn(conn)
	}
}

func (e *Engine) handleClientConn(conn net.Conn) {
	defer func() { _ = recover() }()
	e.trackClientConn(conn)
	defer func() {
		e.untrackClientConn(conn)
		_ = conn.Close()
	}()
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

	switch e.profile.Mode {
	case "aether", "warp":
		if isMciWarpRegime(e.profile.Regime) {
			e.handleMciWarpStream(conn, targetAddr)
			return
		}
		if rescueAddr := e.getMciRescueSocks(); rescueAddr != "" && e.warpReady.Load() {
			rConn, err := dialViaSocks5(rescueAddr, targetAddr, 12*time.Second)
			if err != nil {
				_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			defer rConn.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, rConn)
			return
		}
		curNet := e.getWgNet()
		if curNet == nil || !e.warpReady.Load() {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		wgConn, err := curNet.DialContext(ctx, "tcp", targetAddr)
		cancel()
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer wgConn.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		e.pipeBidirectional(conn, wgConn)
		return

	case "psiphon":
		if !e.psiphonReady.Load() {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		if sshCli := e.getSshClient(); sshCli != nil {
			sConn, err := sshCli.Dial("tcp", targetAddr)
			if err != nil {
				_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			defer sConn.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, sConn)
			return
		}
		if pAddr := e.getPsiphonSocksAddr(); pAddr != "" {
			pConn, err := dialViaSocks5(pAddr, targetAddr, 12*time.Second)
			if err != nil {
				_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			defer pConn.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			e.pipeBidirectional(conn, pConn)
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return

	default:
		// blackout-dns (Telegram-only mode): TLS fragment + DoH assistance
		upstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		var dst net.Conn = upstream
		if e.profile.FragmentSize > 0 {
			dst = &fragmentingConn{Conn: upstream, fragSize: e.profile.FragmentSize}
		}
		e.pipeBidirectional(conn, dst)
	}
}

func (e *Engine) pipeBidirectional(client net.Conn, remote io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 64*1024)
		n, _ := io.CopyBuffer(remote, client, buf)
		e.bytesUp.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		_ = remote.Close()
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		buf := make([]byte, 64*1024)
		n, _ := io.CopyBuffer(client, remote, buf)
		e.bytesDown.Add(n)
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
		_ = client.Close()
	}()
	wg.Wait()
}

func (e *Engine) handleUDPAssociate(ctrlConn net.Conn) {
	defer func() { _ = recover() }()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	localAddr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok || localAddr == nil {
		_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(localAddr.Port >> 8), byte(localAddr.Port & 0xff)}
	if _, err := ctrlConn.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
		defer close(done)
		_, _ = io.Copy(io.Discard, ctrlConn)
	}()

	go func() {
		defer func() { _ = recover() }()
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
	defer func() { _ = recover() }()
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

	if port == 53 && isAetherMode(e.profile.Mode) && isMciWarpRegime(e.profile.Regime) {
		if resp, err := e.resolveMciFastDNS(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
	}

	// Prevent QUIC UDP:443 leaks & UDP goroutine stalling on MCI / MASQUE / Extreme (browsers cleanly use TCP TLS/HTTP2)
	if isAetherMode(e.profile.Mode) && isMciWarpRegime(e.profile.Regime) && (port == 443 || e.getMciRescueSocks() != "") {
		return
	}

	curNet := e.getWgNet()
	if isAetherMode(e.profile.Mode) && isMciWarpRegime(e.profile.Regime) {
		curNet = e.getActiveMciWgNet()
	}
	if isAetherMode(e.profile.Mode) && e.warpReady.Load() && curNet != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		wgUDP, err := curNet.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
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
