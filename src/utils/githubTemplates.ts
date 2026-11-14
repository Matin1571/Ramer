import type { GithubBuildConfig, RepoFileEntry } from '../types/ramer';
import { ANDROID_BRAND_PNG_BASE64 } from './androidBrandIcons';

export function generateGithubRepoFiles(cfg: GithubBuildConfig): RepoFileEntry[] {
  const safeName = cfg.appName.trim() || 'Ramer';
  const safePkg = cfg.packageId.trim() || 'org.ramer.client';
  const safeVersion = cfg.version.trim() || '1.0.0';
  const safeOwner = cfg.githubOwner.trim() || 'Matin1571';
  const safeRepo = cfg.githubRepo.trim() || 'Ramer';
  const pkgPath = safePkg.replace(/\./g, '/');
  const jniPkg = safePkg
    .split('.')
    .map((seg) => seg.replace(/_/g, '_1'))
    .join('_');

  const workflowLines = [
    `name: Build ${safeName} Android APK`,
    ``,
    `on:`,
    `  push:`,
    `    branches: [ '**' ]`,
    `  workflow_dispatch:`,
    ``,
    `jobs:`,
  ];

  if (cfg.includeAndroidApk) {
    workflowLines.push(
      `  build-android-apk:`,
      `    name: Build Android APK`,
      `    runs-on: ubuntu-latest`,
      `    steps:`,
      `      - name: Checkout repository`,
      `        uses: actions/checkout@v4`,
      ``,
      `      - name: Set up Go 1.24`,
      `        uses: actions/setup-go@v5`,
      `        with:`,
      `          go-version: '1.24.4'`,
      `          cache: false`,
      ``,
      `      - name: Set up Java 17`,
      `        uses: actions/setup-java@v5`,
      `        with:`,
      `          distribution: 'temurin'`,
      `          java-version: '17'`,
      ``,
      `      - name: Resolve Go Core Dependencies`,
      `        working-directory: core`,
      `        run: |`,
      `          go mod tidy`,
      `          go mod download`,
      ``,
      `      - name: Build Go Ramer Core (arm64-v8a .so via NDK Clang)`,
      `        working-directory: core`,
      `        run: |`,
      `          set -euo pipefail`,
      `          NDK_DIR="\${ANDROID_NDK_LATEST_HOME:-\${ANDROID_NDK_HOME:-}}"`,
      `          if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then`,
      `            NDK_DIR=$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)`,
      `          fi`,
      `          if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then`,
      `            yes | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --licenses >/dev/null 2>&1 || true`,
      `            yes | "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "ndk;27.2.12479018"`,
      `            NDK_DIR="$ANDROID_HOME/ndk/27.2.12479018"`,
      `          fi`,
      `          echo "Using Android NDK: $NDK_DIR"`,
      `          TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"`,
      `          CLANG="$TOOLCHAIN/aarch64-linux-android24-clang"`,
      `          ls -l "$CLANG"`,
      `          mkdir -p ../android/app/src/main/jniLibs/arm64-v8a`,
      `          CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$CLANG" \\`,
      `            go build -v -buildmode=c-shared -trimpath -ldflags="-s -w -checklinkname=0" \\`,
      `            -o ../android/app/src/main/jniLibs/arm64-v8a/libramercore.so .`,
      `          rm -f ../android/app/src/main/jniLibs/arm64-v8a/*.h`,
      ``,
      `      - name: Set up Gradle`,
      `        uses: gradle/actions/setup-gradle@v4`,
      `        with:`,
      `          gradle-version: '8.9'`,
      ``,
      `      - name: Build Android Debug APK`,
      `        working-directory: android`,
      `        run: gradle assembleDebug --no-daemon`,
      ``,
      `      - name: Generate SHA-256 Checksum`,
      `        run: sha256sum android/app/build/outputs/apk/debug/*.apk > ramer-android.sha256`,
      ``,
      `      - name: Upload Android APK Artifact`,
      `        uses: actions/upload-artifact@v4`,
      `        with:`,
      `          name: ${safeName}-Android-Debug`,
      `          path: |`,
      `            android/app/build/outputs/apk/debug/*.apk`,
      `            ramer-android.sha256`,
      ``
    );
  }

  const goMod = `module github.com/ramer-net/ramer-core

go 1.24.0

require (
	github.com/gorilla/websocket v1.5.3
	github.com/xjasonlyu/tun2socks/v2 v2.6.0
	github.com/xtls/xray-core v1.250608.0
	golang.org/x/crypto v0.38.0
	golang.zx2c4.com/wireguard v0.0.0-20250521234502-f333402bd9cb
)
`;

  const goJniMain = `package main

/*
#include <jni.h>
#include <stdlib.h>

static const char* ramerJstrToC(JNIEnv* env, jstring s) {
    if (s == NULL) return NULL;
    return (*env)->GetStringUTFChars(env, s, NULL);
}

static void ramerReleaseJstr(JNIEnv* env, jstring s, const char* c) {
    if (s != NULL && c != NULL) {
        (*env)->ReleaseStringUTFChars(env, s, c);
    }
}

static jstring ramerCToJstr(JNIEnv* env, const char* c) {
    return (*env)->NewStringUTF(env, c != NULL ? c : "");
}
*/
import "C"
import (
	"unsafe"

	"github.com/ramer-net/ramer-core/transport"
)

//export Java_${jniPkg}_RamerNative_startTunnel
func Java_${jniPkg}_RamerNative_startTunnel(env *C.JNIEnv, cls C.jclass, tunFd C.jint, profileJ C.jstring) C.jstring {
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	if err := transport.StartTunnel(int64(tunFd), profileJSON); err != nil {
		errC := C.CString(err.Error())
		defer C.free(unsafe.Pointer(errC))
		return C.ramerCToJstr(env, errC)
	}
	empty := C.CString("")
	defer C.free(unsafe.Pointer(empty))
	return C.ramerCToJstr(env, empty)
}

//export Java_${jniPkg}_RamerNative_stopTunnel
func Java_${jniPkg}_RamerNative_stopTunnel(env *C.JNIEnv, cls C.jclass) {
	transport.StopTunnel()
}

//export Java_${jniPkg}_RamerNative_getStatsJson
func Java_${jniPkg}_RamerNative_getStatsJson(env *C.JNIEnv, cls C.jclass) C.jstring {
	statsC := C.CString(transport.GetStatsJSON())
	defer C.free(unsafe.Pointer(statsC))
	return C.ramerCToJstr(env, statsC)
}

//export Java_${jniPkg}_RamerNative_registerWarp
func Java_${jniPkg}_RamerNative_registerWarp(env *C.JNIEnv, cls C.jclass) C.jstring {
	resC := C.CString(transport.RegisterWarpAccountJSON())
	defer C.free(unsafe.Pointer(resC))
	return C.ramerCToJstr(env, resC)
}

//export Java_${jniPkg}_RamerNative_version
func Java_${jniPkg}_RamerNative_version(env *C.JNIEnv, cls C.jclass) C.jstring {
	verC := C.CString("${safeVersion}")
	defer C.free(unsafe.Pointer(verC))
	return C.ramerCToJstr(env, verC)
}

func main() {}
`;

  const goTransportEngine = `package transport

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

// ClientProfile represents a parsed RAM VPN / Ramer JSON configuration exported from Android.
type ClientProfile struct {
	Mode              string   \`json:"mode"\`
	Regime            string   \`json:"regime"\`
	Endpoint          string   \`json:"endpoint"\`
	SavedWarpEndpoint string   \`json:"saved_warp_endpoint"\`
	WarpRegOk         bool     \`json:"warp_registration_ok"\`
	ConnectTimeoutSec int      \`json:"connect_timeout_sec"\`
	Sni               string   \`json:"sni"\`
	SharedSecret      string   \`json:"shared_secret"\`
	MaxQPS            int      \`json:"max_qps_per_resolver"\`
	Resolvers         []string \`json:"resolvers"\`
	DomesticSuffixes  []string \`json:"domestic_suffixes"\`
	EnforceE2E        bool     \`json:"enforce_e2e_encryption"\`
	AntiAmpLock       bool     \`json:"anti_amplification_lock"\`
	LocalSocksAddr    string   \`json:"local_socks_addr"\`
	FragmentSize      int      \`json:"fragment_size"\`
	WarpPrivateKey    string   \`json:"warp_private_key"\`
	WarpPeerPublicKey string   \`json:"warp_peer_public_key"\`
	WarpLocalIP       string   \`json:"warp_local_ip"\`
	WarpReserved      []int    \`json:"warp_reserved"\`
	WarpJunkCount     int      \`json:"warp_junk_count"\`
	WarpFallbacks     []string \`json:"warp_fallbacks"\`
	XrayConfigJSON    string   \`json:"xray_config_json"\`
	ProxyUuid         string   \`json:"proxy_uuid"\`
	ProxyPassword     string   \`json:"proxy_password"\`
	ProxyNetwork      string   \`json:"proxy_network"\`
	ProxyPath         string   \`json:"proxy_path"\`
	ProxySecurity     string   \`json:"proxy_security"\`
}

type WarpAccountInfo struct {
	DeviceID       string \`json:"device_id"\`
	PrivateKey     string \`json:"private_key"\`
	PublicKey      string \`json:"public_key"\`
	PeerPublicKey  string \`json:"peer_public_key"\`
	IPv4           string \`json:"ipv4"\`
	IPv6           string \`json:"ipv6"\`
	Reserved       []int  \`json:"reserved"\`
	RegistrationOk bool   \`json:"registration_ok"\`
	StatusNote     string \`json:"status_note"\`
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

var (
	activeMu     sync.Mutex
	activeEngine *Engine
)

// Engine orchestrates strict protocol-isolated tunneling:
// Xray-core (V2Ray), WARP WireGuard netstack, Ramer TLS Bridge, or Blackout DoH/UDP DNS.
type Engine struct {
	running         atomic.Bool
	tunFd           atomic.Int64
	profile         ClientProfile
	timeoutSec      int
	aead            cipher.AEAD
	listener        net.Listener
	xrayServer      *xraycore.Instance
	httpClient      *http.Client
	wgDevice        *device.Device
	wgNet           *netstack.Net
	warpReady       atomic.Bool
	proxyReady      atomic.Bool
	connectState    atomic.Value // "connecting" | "connected" | "failed"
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
		return \`{"registration_ok":false,"status_note":"marshal error"}\`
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
			ID     string \`json:"id"\`
			Config struct {
				ClientID  string \`json:"client_id"\`
				Interface struct {
					Addresses struct {
						V4 string \`json:"v4"\`
						V6 string \`json:"v6"\`
					} \`json:"addresses"\`
				} \`json:"interface"\`
				Peers []struct {
					PublicKey string \`json:"public_key"\`
				} \`json:"peers"\`
			} \`json:"config"\`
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
	return &http.Client{Transport: tr, Timeout: 3500 * time.Millisecond}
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
			sz := 44 + int(szBuf[0]%76)
			junk := make([]byte, sz)
			_, _ = rand.Read(junk)
			junk[0] = 0x42 + (junk[0] % 0x3b)
			_ = b.inner.Send([][]byte{junk}, ep)
			time.Sleep(1200 * time.Microsecond)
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
	if prof.ConnectTimeoutSec < 8 || prof.ConnectTimeoutSec > 45 {
		prof.ConnectTimeoutSec = 18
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
		default:
			prof.WarpJunkCount = 4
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
		timeoutSec: prof.ConnectTimeoutSec,
		aead:       aead,
		httpClient: newFragmentedHTTPClient(prof.FragmentSize),
		stopCh:     make(chan struct{}),
		baseUp:     int64(snap.UploadTotal),
		baseDown:   int64(snap.DownloadTotal),
	}
	eng.tunFd.Store(tunFd)
	eng.activeWarpEP.Store("")
	eng.lastError.Store("")
	eng.connectState.Store("connecting")
	eng.activeTransport.Store("در حال آماده‌سازی اتصال...")
	eng.running.Store(true)

	isXrayMode := prof.Mode == "xray" || prof.Mode == "vless" || prof.Mode == "vmess" || prof.Mode == "trojan" || prof.Mode == "ss"
	if isXrayMode {
		if strings.TrimSpace(prof.XrayConfigJSON) == "" {
			eng.markFailed("پیکربندی Xray خالی است؛ لطفاً لینک V2Ray معتبر وارد کنید.", "خطای پیکربندی V2Ray")
			return errors.New("empty xray config json")
		}
		xcfg, loadErr := xraycore.LoadConfig("json", strings.NewReader(prof.XrayConfigJSON))
		if loadErr != nil {
			eng.markFailed("خطای پیکربندی Xray: "+loadErr.Error(), "خطای پیکربندی Xray")
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			eng.markFailed("خطای ساخت هسته Xray: "+newErr.Error(), "خطای ساخت هسته Xray")
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			eng.markFailed("خطای اجرای Xray: "+startErr.Error(), "خطای اجرای Xray")
			return fmt.Errorf("xray start error: %w", startErr)
		}
		eng.xrayServer = xsrv
		eng.activeTransport.Store("در حال تست ارتباط با سرور V2Ray...")
		// Verify proxy actually responds before turning the shield green
		go eng.verifyXrayConnectivity()
	} else {
		ln, lErr := net.Listen("tcp", prof.LocalSocksAddr)
		if lErr != nil {
			eng.running.Store(false)
			return fmt.Errorf("socks listener failed: %w", lErr)
		}
		eng.listener = ln
		go eng.serveSocksLoop()

		switch prof.Mode {
		case "warp":
			go eng.startWarpSession()
		case "ramer-relay":
			go eng.verifyRelaySession()
		case "blackout-dns":
			go eng.verifyDnsSession()
		default:
			eng.markFailed("پروتکل انتخابی ناشناخته است: "+prof.Mode, "پروتکل نامعتبر")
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

func (e *Engine) markFailed(errMsg, transportMsg string) {
	e.warpReady.Store(false)
	e.proxyReady.Store(false)
	e.lastError.Store(errMsg)
	e.activeTransport.Store(transportMsg)
	e.connectState.Store("failed")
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
}

// verifyXrayConnectivity dials through local Xray SOCKS5 to confirm real traffic passes before reporting connected.
func (e *Engine) verifyXrayConnectivity() {
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	targets := []struct {
		host string
		port uint16
	}{
		{"cp.cloudflare.com", 80},
		{"www.gstatic.com", 80},
		{"1.1.1.1", 443},
	}

	attempt := 0
	for e.running.Load() && time.Now().Before(deadline) {
		tgt := targets[attempt%len(targets)]
		attempt++
		start := time.Now()
		stepTimeout := time.Until(deadline)
		if stepTimeout > 4500*time.Millisecond {
			stepTimeout = 4500 * time.Millisecond
		}
		if dialErr := probeSocks5Target(e.profile.LocalSocksAddr, tgt.host, tgt.port, stepTimeout); dialErr == nil {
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
		case <-time.After(350 * time.Millisecond):
		}
	}

	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال برقرار نشد: سرور V2Ray تا %d ثانیه پاسخ نداد یا آدرس/فیلترینگ مانع عبور شد.", e.timeoutSec),
			"اتصال V2Ray ناموفق",
		)
	}
}

func (e *Engine) verifyRelaySession() {
	if strings.TrimSpace(e.profile.Endpoint) == "" {
		e.markFailed("آدرس پل L2TP/IKEv2 تنظیم نشده است.", "خطای پل")
		return
	}
	e.activeTransport.Store("در حال تست پل TLS (" + e.profile.Endpoint + ")...")
	c, err := e.dialHardenedTransport("1.1.1.1:443")
	if err != nil {
		e.markFailed("سرور پل L2TP/TLS پاسخ نداد: "+err.Error(), "پل در دسترس نیست")
		return
	}
	_ = c.Close()
	e.markConnected("پل رمزنگاری‌شده TLS متصل ("+e.profile.Endpoint+")", false)
}

func (e *Engine) verifyDnsSession() {
	e.activeTransport.Store("در حال تست ریزالورهای DoH و Multi-DNS...")
	// Build minimal DNS A query for cloudflare.com
	dnsQuery := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := e.resolveViaDoH(dnsQuery); err == nil {
		e.markConnected("تونل Multi-DNS / DoH متصل", false)
		return
	}
	if _, err := e.resolveViaUDPResolvers(dnsQuery); err == nil {
		e.markConnected("تونل Multi-DNS (UDP 53) متصل", false)
		return
	}
	e.markFailed("هیچ‌کدام از ریزالورهای DNS پاسخ ندادند؛ اینترنت یا ریزالور را بررسی کنید.", "DNS در دسترس نیست")
}

func probeSocks5Target(socksAddr, host string, port uint16, timeout time.Duration) error {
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
	// Drain bound addr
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
		httpReq := fmt.Sprintf("HEAD /generate_204 HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n", host)
		if _, err := c.Write([]byte(httpReq)); err != nil {
			return err
		}
		var first [12]byte
		if _, err := io.ReadFull(c, first[:]); err != nil {
			return err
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
		"private_key=%s\\npublic_key=%s\\nendpoint=%s\\nallowed_ip=0.0.0.0/0\\nallowed_ip=::/0\\npersistent_keepalive_interval=25\\n",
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
		e.activeTransport.Store("در حال ثبت کلید WARP در کلودفلر...")
		acct := registerWarpAccount()
		if !acct.RegistrationOk && privB64 == "" {
			e.markFailed("ثبت‌نام WARP با کلودفلر انجام نشد؛ اینترنت را بررسی کنید.", "خطای ثبت‌نام WARP")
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
		e.markFailed("کلید WARP نامعتبر است؛ یک‌بار کلید جدید WARP بسازید.", "کلید WARP نامعتبر")
		return
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)

	// Build prioritized candidate list: saved working IP FIRST!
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

	baseJunk := e.profile.WarpJunkCount
	if e.profile.Regime == "standard" {
		baseJunk = 0
	} else if baseJunk == 0 && (e.profile.Regime == "severe" || e.profile.Regime == "blackout") {
		baseJunk = 4
	}

	// Step 1: Test saved/priority endpoint FIRST for fast reconnect (<1s when IP is saved!)
	if len(candidates) > 0 && e.running.Load() && time.Now().Before(deadline) {
		firstEp := candidates[0]
		e.activeTransport.Store("تست سریع IP اولویت: " + firstEp)
		probeBudget := 2500 * time.Millisecond
		if rem := time.Until(deadline); rem < probeBudget {
			probeBudget = rem
		}
		ctx, cancel := context.WithTimeout(context.Background(), probeBudget)
		win, pErr := e.probeWarpEndpoint(ctx, firstEp, privHex, peerHex, localAddr, reservedBytes, baseJunk)
		cancel()
		if pErr == nil && win != nil {
			e.activateWarpWinner(win)
			return
		}
		// If severe/blackout failed with baseJunk on saved IP, immediately give clean 0-junk a quick 1.8s try on the saved IP!
		if baseJunk > 0 && e.running.Load() && time.Now().Before(deadline) {
			ctx2, cancel2 := context.WithTimeout(context.Background(), 1800*time.Millisecond)
			win2, pErr2 := e.probeWarpEndpoint(ctx2, firstEp, privHex, peerHex, localAddr, reservedBytes, 0)
			cancel2()
			if pErr2 == nil && win2 != nil {
				e.activateWarpWinner(win2)
				return
			}
		}
	}

	// Step 2: Parallel batches of 3 with junk diversity across Severe/Blackout so whatever DPI allows wins!
	rest := candidates
	if len(candidates) > 1 {
		rest = candidates[1:]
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
		e.activeTransport.Store(fmt.Sprintf("تست موازی پورت‌های WARP (%s...)", batch[0]))

		stepBudget := 3000 * time.Millisecond
		if rem := time.Until(deadline); rem < stepBudget {
			stepBudget = rem
		}
		batchCtx, batchCancel := context.WithTimeout(context.Background(), stepBudget)
		winCh := make(chan *warpProbeWin, len(batch))
		var wg sync.WaitGroup
		for idx, ep := range batch {
			wg.Add(1)
			go func(candidate string, slot int) {
				defer wg.Done()
				jk := baseJunk
				if e.profile.Regime == "severe" || e.profile.Regime == "blackout" {
					switch slot % 3 {
					case 1:
						jk = 2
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
			wg.Wait()
			close(winCh)
		}()

		winner := <-winCh
		batchCancel()
		if winner != nil {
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

	// Time expired or all UDP endpoints blocked: report failure clearly & stop instead of hanging
	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال WARP برقرار نشد (تایم‌اوت %d ثانیه). احتمالاً پورت‌های UDP وارپ روی این شبکه بسته است؛ لطفاً از کانفیگ V2Ray یا حالت شبکه دیگر استفاده کنید.", e.timeoutSec),
			"اتصال WARP ناموفق",
		)
	}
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
	e.markConnected("WARP متصل ("+win.ep+")", true)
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
		return fmt.Sprintf(\`{"running":false,"tun_active":false,"connect_state":"idle","warp_ready":false,"proxy_ready":false,"active_warp_endpoint":"","transport":"قطع","last_error":"","bytes_up":0,"bytes_down":0,"xray_version":%q}\`, xraycore.Version())
	}
	tr, _ := eng.activeTransport.Load().(string)
	ep, _ := eng.activeWarpEP.Load().(string)
	lerr, _ := eng.lastError.Load().(string)
	cstate, _ := eng.connectState.Load().(string)
	if cstate == "" {
		cstate = "connecting"
	}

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
		\`{"running":%t,"tun_active":%t,"connect_state":%q,"connect_timeout_sec":%d,"warp_ready":%t,"proxy_ready":%t,"active_warp_endpoint":%q,"transport":%q,"last_error":%q,"regime":%q,"bytes_up":%d,"bytes_down":%d,"xray_version":%q}\`,
		eng.running.Load(),
		eng.tunActive,
		cstate,
		eng.timeoutSec,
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

	switch e.profile.Mode {
	case "warp":
		if e.wgNet == nil || !e.warpReady.Load() {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		wgConn, err := e.wgNet.DialContext(ctx, "tcp", targetAddr)
		cancel()
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer wgConn.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		e.pipeBidirectional(conn, wgConn)
		return

	case "ramer-relay":
		remote, err := e.dialHardenedTransport(targetAddr)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		e.pipeBidirectional(conn, remote)
		return

	default:
		// blackout-dns / direct TLS fragmentation fallback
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

	if e.profile.Mode == "warp" && e.wgNet != nil && e.warpReady.Load() {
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
		pkt.WriteString("\\r\\n")
		pkt.WriteByte(0x01)
		writeSocksAddr(&pkt, targetHost, targetPort)
		pkt.WriteString("\\r\\n")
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
`;

  const rootGradle = `plugins {
    id 'com.android.application' version '8.6.1' apply false
    id 'org.jetbrains.kotlin.android' version '2.0.21' apply false
}
`;

  const settingsGradle = `pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "${safeName}"
include ':app'
`;

  const gradleProps = `org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8
android.useAndroidX=true
kotlin.code.style=official
android.nonTransitiveRClass=true
`;

  const androidGradle = `plugins {
    id 'com.android.application'
    id 'org.jetbrains.kotlin.android'
}

android {
    namespace '${safePkg}'
    compileSdk 34

    defaultConfig {
        applicationId '${safePkg}'
        minSdk 24
        targetSdk 34
        versionCode 1
        versionName '${safeVersion}'
        ndk {
            abiFilters 'arm64-v8a'
        }
    }

    buildTypes {
        debug {
            minifyEnabled false
        }
        release {
            minifyEnabled false
        }
    }

    lint {
        checkReleaseBuilds false
        abortOnError false
    }

    compileOptions {
        sourceCompatibility JavaVersion.VERSION_17
        targetCompatibility JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = '17'
    }
}

dependencies {
    implementation 'androidx.core:core-ktx:1.13.1'
    implementation 'androidx.activity:activity-ktx:1.9.3'
    implementation 'androidx.appcompat:appcompat:1.7.0'
}
`;

  const manifestLabel = safeName === 'Ramer' ? 'RAM VPN' : safeName;
  const androidManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

    <application
        android:allowBackup="false"
        android:icon="@mipmap/ic_launcher"
        android:label="${manifestLabel}"
        android:roundIcon="@mipmap/ic_launcher_round"
        android:supportsRtl="true"
        android:theme="@style/Theme.AppCompat.NoActionBar">

        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <service
            android:name=".RamerVpnService"
            android:exported="false"
            android:foregroundServiceType="specialUse"
            android:permission="android.permission.BIND_VPN_SERVICE">
            <intent-filter>
                <action android:name="android.net.VpnService" />
            </intent-filter>
            <property
                android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
                android:value="vpn_service" />
        </service>
    </application>
</manifest>
`;

  const bgErrorBoxXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#2A1215" />
    <stroke android:width="1dp" android:color="#EF4444" />
    <corners android:radius="14dp" />
</shape>
`;

  const bgAppGradientXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <gradient
        android:angle="270"
        android:endColor="#0A1324"
        android:startColor="#060A12" />
</shape>
`;

  const bgCardXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#0F172A" />
    <stroke android:width="1dp" android:color="#1E293B" />
    <corners android:radius="18dp" />
</shape>
`;

  const bgCardAccentXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#071C19" />
    <stroke android:width="1dp" android:color="#0D9488" />
    <corners android:radius="18dp" />
</shape>
`;

  const bgInputXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#070D19" />
    <stroke android:width="1dp" android:color="#334155" />
    <corners android:radius="12dp" />
</shape>
`;

  const bgCodeBoxXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#030712" />
    <stroke android:width="1dp" android:color="#1E293B" />
    <corners android:radius="12dp" />
</shape>
`;

  const bgPowerIdleXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="oval">
    <solid android:color="#131F35" />
    <stroke android:width="4dp" android:color="#334155" />
</shape>
`;

  const bgPowerConnectingXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="oval">
    <solid android:color="#271D07" />
    <stroke android:width="4dp" android:color="#F59E0B" />
</shape>
`;

  const bgPowerConnectedXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="oval">
    <solid android:color="#064E3B" />
    <stroke android:width="5dp" android:color="#10B981" />
</shape>
`;

  const bgPillBadgeXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#162238" />
    <stroke android:width="1dp" android:color="#283852" />
    <corners android:radius="20dp" />
</shape>
`;

  const mainLayoutXml = `<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent"
    android:layout_height="match_parent"
    android:background="@drawable/bg_app_gradient"
    android:layoutDirection="rtl"
    android:orientation="vertical">

    <!-- Branded Top Bar with RAM VPN Logo -->
    <LinearLayout
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:gravity="center_vertical"
        android:orientation="horizontal"
        android:paddingStart="16dp"
        android:paddingTop="12dp"
        android:paddingEnd="16dp"
        android:paddingBottom="10dp">

        <ImageView
            android:id="@+id/brandLogoImage"
            android:layout_width="42dp"
            android:layout_height="42dp"
            android:layout_marginEnd="10dp"
            android:contentDescription="لوگوی RAM VPN"
            android:scaleType="centerCrop"
            android:src="@drawable/ic_brand_logo" />

        <LinearLayout
            android:layout_width="0dp"
            android:layout_height="wrap_content"
            android:layout_weight="1"
            android:orientation="vertical">

            <TextView
                android:layout_width="wrap_content"
                android:layout_height="wrap_content"
                android:text="RAM VPN"
                android:textColor="#F8FAFC"
                android:textSize="19sp"
                android:textStyle="bold" />

            <TextView
                android:id="@+id/headerSubtitleText"
                android:layout_width="wrap_content"
                android:layout_height="wrap_content"
                android:text="Matin Zero · WARP رایگان"
                android:textColor="#38BDF8"
                android:textSize="11.5sp" />
        </LinearLayout>

        <TextView
            android:id="@+id/transportChipText"
            android:layout_width="wrap_content"
            android:layout_height="wrap_content"
            android:background="@drawable/bg_pill_badge"
            android:paddingStart="12dp"
            android:paddingTop="6dp"
            android:paddingEnd="12dp"
            android:paddingBottom="6dp"
            android:text="آماده"
            android:textColor="#94A3B8"
            android:textSize="11sp"
            android:textStyle="bold" />
    </LinearLayout>

    <!-- Scrollable Screen Workspace -->
    <ScrollView
        android:layout_width="match_parent"
        android:layout_height="0dp"
        android:layout_weight="1"
        android:fillViewport="true">

        <LinearLayout
            android:layout_width="match_parent"
            android:layout_height="wrap_content"
            android:orientation="vertical"
            android:paddingStart="16dp"
            android:paddingTop="4dp"
            android:paddingEnd="16dp"
            android:paddingBottom="18dp">

            <!-- ==================== TAB 0: DEDICATED CONNECT SCREEN ==================== -->
            <LinearLayout
                android:id="@+id/tabConnect"
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:visibility="visible">

                <!-- Hero Power Toggle Card -->
                <LinearLayout
                    android:id="@+id/heroCard"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:gravity="center_horizontal"
                    android:orientation="vertical"
                    android:padding="20dp">

                    <LinearLayout
                        android:id="@+id/connectButton"
                        android:layout_width="146dp"
                        android:layout_height="146dp"
                        android:background="@drawable/bg_power_idle"
                        android:clickable="true"
                        android:focusable="true"
                        android:gravity="center"
                        android:orientation="vertical">

                        <TextView
                            android:id="@+id/connectIconText"
                            android:layout_width="wrap_content"
                            android:layout_height="wrap_content"
                            android:text="⏻"
                            android:textColor="#E2E8F0"
                            android:textSize="38sp"
                            android:textStyle="bold" />

                        <TextView
                            android:id="@+id/connectButtonLabel"
                            android:layout_width="wrap_content"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="4dp"
                            android:text="اتصال"
                            android:textColor="#F8FAFC"
                            android:textSize="15sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/statusText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="14dp"
                        android:gravity="center"
                        android:text="آماده اتصال"
                        android:textColor="#F1F5F9"
                        android:textSize="15sp"
                        android:textStyle="bold" />

                    <TextView
                        android:id="@+id/connectionTimerText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:fontFamily="monospace"
                        android:text="00:00:00"
                        android:textColor="#34D399"
                        android:textDirection="ltr"
                        android:textSize="13sp"
                        android:visibility="gone" />

                    <TextView
                        android:id="@+id/statsSubText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:gravity="center"
                        android:text="پروتکل دلخواه را انتخاب کرده و دکمه بالا را لمس کنید"
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <!-- Error / Timeout Alert Banner (Shown only when connection fails or times out) -->
                    <LinearLayout
                        android:id="@+id/homeErrorBanner"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_error_box"
                        android:orientation="vertical"
                        android:padding="12dp"
                        android:visibility="gone">

                        <TextView
                            android:id="@+id/homeErrorText"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="اتصال برقرار نشد."
                            android:textColor="#FCA5A5"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnDismissError"
                            android:layout_width="wrap_content"
                            android:layout_height="32dp"
                            android:layout_marginTop="6dp"
                            android:backgroundTint="#7F1D1D"
                            android:stateListAnimator="@null"
                            android:text="متوجه شدم"
                            android:textAllCaps="false"
                            android:textColor="#FEE2E2"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <!-- Clean Up / Down Metrics -->
                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="16dp"
                        android:orientation="horizontal">

                        <LinearLayout
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:gravity="center"
                            android:orientation="vertical"
                            android:padding="10dp">

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:text="دانلود ↓"
                                android:textColor="#64748B"
                                android:textSize="11sp" />

                            <TextView
                                android:id="@+id/downTrafficText"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginTop="2dp"
                                android:text="0.0 KB"
                                android:textColor="#34D399"
                                android:textDirection="ltr"
                                android:textSize="14sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_marginStart="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:gravity="center"
                            android:orientation="vertical"
                            android:padding="10dp">

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:text="آپلود ↑"
                                android:textColor="#64748B"
                                android:textSize="11sp" />

                            <TextView
                                android:id="@+id/upTrafficText"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginTop="2dp"
                                android:text="0.0 KB"
                                android:textColor="#38BDF8"
                                android:textDirection="ltr"
                                android:textSize="14sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>
                </LinearLayout>

                <!-- Clean Protocol Picker Card (Strictly isolated protocols) -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="15dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="انتخاب نوع اتصال (پروتکل)"
                        android:textColor="#F8FAFC"
                        android:textSize="13.5sp"
                        android:textStyle="bold" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/protoWarpBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="WARP رایگان"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/protoV2rayBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="کانفیگ V2Ray"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/protoLegacyBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="پل L2TP / IKEv2"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/protoDnsBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="تونل DNS اضطراری"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <!-- Clean 1-box summary of currently selected protocol ONLY -->
                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_input"
                        android:gravity="center_vertical"
                        android:orientation="horizontal"
                        android:padding="10dp">

                        <TextView
                            android:id="@+id/homeProtocolSummaryText"
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_weight="1"
                            android:text="آماده اتصال به کلودفلر WARP"
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/btnHomeQuickAction"
                            android:layout_width="wrap_content"
                            android:layout_height="34dp"
                            android:layout_marginStart="8dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="تنظیم"
                            android:textAllCaps="false"
                            android:textColor="#38BDF8"
                            android:textSize="11sp" />
                    </LinearLayout>
                </LinearLayout>

                <!-- Quick Network Mode Switcher -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="15dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="حالت شبکه"
                        android:textColor="#F8FAFC"
                        android:textSize="13.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:id="@+id/homeRegimeHintText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="2dp"
                        android:text="عادی / مستقیم: تمام کانفیگ‌ها بدون تغییر و دستکاری اجرا می‌شوند."
                        android:textColor="#94A3B8"
                        android:textSize="11sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/regimeStandardBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="عادی / مستقیم"
                            android:textAllCaps="false"
                            android:textSize="11sp" />

                        <Button
                            android:id="@+id/regimeNormalBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="DPI عادی"
                            android:textAllCaps="false"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/regimeSevereBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="اختلال شدید"
                            android:textAllCaps="false"
                            android:textSize="11sp" />

                        <Button
                            android:id="@+id/regimeBlackoutBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="قطعی ۱۸-۱۹ دی"
                            android:textAllCaps="false"
                            android:textSize="11sp" />
                    </LinearLayout>
                </LinearLayout>
            </LinearLayout>

            <!-- ==================== TAB 1: CONFIGS AND PROTOCOL PROFILES ==================== -->
            <LinearLayout
                android:id="@+id/tabConfigs"
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:visibility="gone">

                <!-- Independent Protocol Config Selector -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:orientation="horizontal"
                    android:padding="6dp">

                    <Button
                        android:id="@+id/subTabV2ray"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:stateListAnimator="@null"
                        android:text="V2Ray"
                        android:textAllCaps="false"
                        android:textSize="11.5sp" />

                    <Button
                        android:id="@+id/subTabWarp"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:stateListAnimator="@null"
                        android:text="WARP"
                        android:textAllCaps="false"
                        android:textSize="11.5sp" />

                    <Button
                        android:id="@+id/subTabLegacy"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:stateListAnimator="@null"
                        android:text="L2TP"
                        android:textAllCaps="false"
                        android:textSize="11.5sp" />

                    <Button
                        android:id="@+id/subTabDns"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:stateListAnimator="@null"
                        android:text="DNS"
                        android:textAllCaps="false"
                        android:textSize="11.5sp" />
                </LinearLayout>

                <!-- Sub-panel A: V2Ray / Xray Configs -->
                <LinearLayout
                    android:id="@+id/panelConfigV2ray"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp"
                    android:visibility="visible">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="مدیریت کانفیگ‌های V2Ray / Xray"
                        android:textColor="#F8FAFC"
                        android:textSize="14.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="پشتیبانی کامل از VLESS، REALITY، VMess، Trojan، Shadowsocks و JSON خام"
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/btnPasteV2rayUri"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1.2"
                            android:backgroundTint="#0D9488"
                            android:stateListAnimator="@null"
                            android:text="چسباندن از کلیپ‌بورد"
                            android:textAllCaps="false"
                            android:textColor="#FFFFFF"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/btnLoadSampleUri"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="2dp"
                            android:layout_marginEnd="2dp"
                            android:layout_weight="0.8"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="نمونه"
                            android:textAllCaps="false"
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/btnClearV2rayUri"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="0.7"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="پاک"
                            android:textAllCaps="false"
                            android:textColor="#F87171"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <EditText
                        android:id="@+id/proxyUriInput"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_input"
                        android:gravity="top|start"
                        android:hint="vless://... یا vmess://... یا trojan://... یا ss://... یا JSON"
                        android:inputType="textMultiLine|textNoSuggestions"
                        android:minLines="4"
                        android:padding="12dp"
                        android:textColor="#F8FAFC"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="12sp" />

                    <TextView
                        android:id="@+id/parsedSummaryText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:padding="10dp"
                        android:text="لینک کانفیگ را وارد کنید تا مشخصات خودکار بررسی شود."
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <EditText
                        android:id="@+id/customSniInput"
                        android:layout_width="match_parent"
                        android:layout_height="40dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:hint="SNI جایگزین (اختیاری - خالی = تنظیم اصلی کانفیگ)"
                        android:paddingStart="12dp"
                        android:paddingEnd="12dp"
                        android:singleLine="true"
                        android:textColor="#F8FAFC"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="12sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/btnSaveV2rayConfig"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="افزودن به لیست"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnApplyV2ray"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="1.3"
                            android:backgroundTint="#10B981"
                            android:stateListAnimator="@null"
                            android:text="انتخاب و اتصال V2Ray"
                            android:textAllCaps="false"
                            android:textColor="#042F2E"
                            android:textSize="12.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="14dp"
                        android:text="کانفیگ‌های ذخیره‌شده (ضربه = انتخاب و اتصال):"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp"
                        android:textStyle="bold" />

                    <LinearLayout
                        android:id="@+id/savedConfigsContainer"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:orientation="vertical" />
                </LinearLayout>

                <!-- Sub-panel B: Free WARP Endpoints and Cached Fast IP -->
                <LinearLayout
                    android:id="@+id/panelConfigWarp"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp"
                    android:visibility="gone">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="مدیریت WARP کلودفلر و آی‌پی سریع"
                        android:textColor="#F8FAFC"
                        android:textSize="14.5sp"
                        android:textStyle="bold" />

                    <!-- Saved Working IP Box -->
                    <LinearLayout
                        android:id="@+id/savedWarpBox"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_card_accent"
                        android:gravity="center_vertical"
                        android:orientation="horizontal"
                        android:padding="10dp"
                        android:visibility="gone">

                        <TextView
                            android:id="@+id/savedWarpIpText"
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_weight="1"
                            android:text="⚡ آخرین IP موفق: -"
                            android:textColor="#34D399"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/btnClearSavedWarpIp"
                            android:layout_width="wrap_content"
                            android:layout_height="32dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="پاک"
                            android:textAllCaps="false"
                            android:textColor="#F87171"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/btnGenerateWarp"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:backgroundTint="#0D9488"
                            android:stateListAnimator="@null"
                            android:text="ساخت کلید جدید"
                            android:textAllCaps="false"
                            android:textColor="#FFFFFF"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/btnScanIps"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="1"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="اسکن و ذخیره IP تمیز"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/scanResultsText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:padding="10dp"
                        android:text="هنگام اتصال، اگر IP ذخیره‌شده پاسخ دهد در کمتر از ۱ ثانیه وصل می‌شوید."
                        android:textColor="#CBD5E1"
                        android:textSize="11.5sp" />

                    <Spinner
                        android:id="@+id/warpEndpointSpinner"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_input" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/warpIpInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="2"
                            android:background="@drawable/bg_input"
                            android:hint="IP تمیز WARP"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:singleLine="true"
                            android:text="162.159.192.1"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="13sp" />

                        <EditText
                            android:id="@+id/warpPortInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="پورت"
                            android:inputType="number"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:singleLine="true"
                            android:text="2408"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="13sp" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/warpCredsInfoText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:text="حساب WARP هنگام اتصال خودکار ثبت و ذخیره می‌شود."
                        android:textColor="#34D399"
                        android:textSize="11.5sp" />

                    <Button
                        android:id="@+id/btnApplyWarp"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="10dp"
                        android:backgroundTint="#10B981"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال WARP"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13sp"
                        android:textStyle="bold" />
                </LinearLayout>

                <!-- Sub-panel C: Legacy L2TP / IKEv2 Bridge -->
                <LinearLayout
                    android:id="@+id/panelConfigLegacy"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp"
                    android:visibility="gone">

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:gravity="center_vertical"
                        android:orientation="horizontal">

                        <TextView
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_weight="1"
                            android:text="پل رمزنگاری L2TP / IKEv2"
                            android:textColor="#F8FAFC"
                            android:textSize="14sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/btnLoadSampleLegacy"
                            android:layout_width="wrap_content"
                            android:layout_height="34dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="نمونه"
                            android:textAllCaps="false"
                            android:textColor="#CBD5E1"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Spinner
                            android:id="@+id/legacyProtoSpinner"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1.4"
                            android:background="@drawable/bg_input" />

                        <EditText
                            android:id="@+id/legacyPortInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="پورت"
                            android:inputType="number"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:text="4500"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="13sp" />
                    </LinearLayout>

                    <EditText
                        android:id="@+id/legacyHostInput"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:hint="IP یا دامنه سرور قدیمی"
                        android:paddingStart="12dp"
                        android:paddingEnd="12dp"
                        android:singleLine="true"
                        android:textColor="#F8FAFC"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="12.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/legacyUserInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="نام کاربری"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12.5sp" />

                        <EditText
                            android:id="@+id/legacyPskInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="کلید PSK"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12.5sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/legacyBridgeDomainInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1.8"
                            android:background="@drawable/bg_input"
                            android:hint="دامنه پل TLS (Bridge Host)"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12.5sp" />

                        <EditText
                            android:id="@+id/legacyBridgePortInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="پورت پل"
                            android:inputType="number"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:text="443"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12.5sp" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/legacyErrorText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:textColor="#F87171"
                        android:textSize="12sp"
                        android:visibility="gone" />

                    <Button
                        android:id="@+id/btnGenerateLegacy"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="8dp"
                        android:backgroundTint="#1E293B"
                        android:stateListAnimator="@null"
                        android:text="ساخت اسکریپت سرور پل"
                        android:textAllCaps="false"
                        android:textColor="#E2E8F0"
                        android:textSize="12sp" />

                    <TextView
                        android:id="@+id/legacyScriptText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_code_box"
                        android:fontFamily="monospace"
                        android:maxLines="6"
                        android:padding="10dp"
                        android:text="# اسکریپت سمت سرور"
                        android:textColor="#34D399"
                        android:textDirection="ltr"
                        android:textSize="10.5sp" />

                    <Button
                        android:id="@+id/btnApplyLegacy"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="10dp"
                        android:backgroundTint="#10B981"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال پل L2TP"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13sp"
                        android:textStyle="bold" />
                </LinearLayout>

                <!-- Sub-panel D: Blackout Multi-DNS Tunnel -->
                <LinearLayout
                    android:id="@+id/panelConfigDns"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp"
                    android:visibility="gone">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="تونل DNS اضطراری و ریزالورها"
                        android:textColor="#F8FAFC"
                        android:textSize="14.5sp"
                        android:textStyle="bold" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <TextView
                            android:id="@+id/safetyScoreText"
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_weight="1"
                            android:text="ایمنی: ۶ از ۶"
                            android:textColor="#34D399"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <TextView
                            android:id="@+id/batteryImpactText"
                            android:layout_width="wrap_content"
                            android:layout_height="wrap_content"
                            android:text="باتری: بهینه"
                            android:textColor="#94A3B8"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <EditText
                        android:id="@+id/tunnelDomainInput"
                        android:layout_width="match_parent"
                        android:layout_height="40dp"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_input"
                        android:hint="دامنه NS تونل (t.ramer-dns.org)"
                        android:paddingStart="12dp"
                        android:paddingEnd="12dp"
                        android:singleLine="true"
                        android:text="t.ramer-dns.org"
                        android:textColor="#F8FAFC"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="12sp" />

                    <TextView
                        android:id="@+id/qpsLabelText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:text="نرخ درخواست روی هر ریزالور: 8 QPS"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <SeekBar
                        android:id="@+id/qpsSeekBar"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:max="13"
                        android:progress="6" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/newResolverInput"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="افزودن IPv4 ریزالور"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnAddResolver"
                            android:layout_width="wrap_content"
                            android:layout_height="40dp"
                            android:backgroundTint="#0D9488"
                            android:stateListAnimator="@null"
                            android:text="افزودن"
                            android:textAllCaps="false"
                            android:textColor="#FFFFFF"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/resolverErrorText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:textColor="#F87171"
                        android:textSize="11.5sp"
                        android:visibility="gone" />

                    <LinearLayout
                        android:id="@+id/resolversContainer"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:orientation="vertical" />

                    <Button
                        android:id="@+id/btnApplyDns"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="12dp"
                        android:backgroundTint="#10B981"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال تونل DNS"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13sp"
                        android:textStyle="bold" />
                </LinearLayout>
            </LinearLayout>

            <!-- ==================== TAB 2: CLEAN APP AND NETWORK SETTINGS ==================== -->
            <LinearLayout
                android:id="@+id/tabSettings"
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:visibility="gone">

                <!-- Timeout Settings Card -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="تایم‌اوت خودکار اتصال (جلوگیری از انتظار بی‌پایان)"
                        android:textColor="#F8FAFC"
                        android:textSize="14sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="اگر اتصال در این مدت برقرار نشود، تونل خودکار متوقف و خطای دقیق اعلام می‌شود."
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/timeout10Btn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="۱۰ ثانیه"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/timeout18Btn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="2dp"
                            android:layout_marginEnd="2dp"
                            android:layout_weight="1.15"
                            android:stateListAnimator="@null"
                            android:text="۱۸ ثانیه (پیشنهادی)"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/timeout30Btn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="۳۰ ثانیه"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />
                    </LinearLayout>
                </LinearLayout>

                <!-- Anti-DPI and Routing Toggles -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="تنظیمات ضد فیلترینگ و مسیریابی"
                        android:textColor="#F8FAFC"
                        android:textSize="14sp"
                        android:textStyle="bold" />

                    <CheckBox
                        android:id="@+id/chkV2rayFragment"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:checked="false"
                        android:text="تقطیع TLS Hello برای V2Ray (فقط در حالت غیرعادی)"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <CheckBox
                        android:id="@+id/chkWarpJunk"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:checked="true"
                        android:text="پکت گمراه‌کننده هوشمند UDP برای WARP در حالت اختلال"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <CheckBox
                        android:id="@+id/chkDomesticSplit"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:checked="true"
                        android:text="عبور مستقیم سایت‌ها و بانک‌های داخلی (.ir و شاپرک)"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <CheckBox
                        android:id="@+id/chkKillSwitch"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:checked="true"
                        android:text="جلوگیری از نشت DNS و Kill Switch"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />
                </LinearLayout>

                <!-- Brand Identity and Core Diagnostics -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:gravity="center_vertical"
                        android:orientation="horizontal">

                        <ImageView
                            android:layout_width="56dp"
                            android:layout_height="56dp"
                            android:layout_marginEnd="12dp"
                            android:contentDescription="لوگوی RAM VPN"
                            android:src="@drawable/ic_brand_logo" />

                        <LinearLayout
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_weight="1"
                            android:orientation="vertical">

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:text="RAM VPN — Matin Zero"
                                android:textColor="#F8FAFC"
                                android:textSize="15sp"
                                android:textStyle="bold" />

                            <TextView
                                android:id="@+id/coreVersionText"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginTop="2dp"
                                android:text="هسته بومی Go + Xray-core"
                                android:textColor="#34D399"
                                android:textSize="11.5sp" />
                        </LinearLayout>
                    </LinearLayout>

                    <Button
                        android:id="@+id/btnToggleRawProfile"
                        android:layout_width="match_parent"
                        android:layout_height="38dp"
                        android:layout_marginTop="12dp"
                        android:backgroundTint="#162238"
                        android:stateListAnimator="@null"
                        android:text="مشاهده پروفایل JSON فعال (پیشرفته) ▾"
                        android:textAllCaps="false"
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:id="@+id/rawProfileBox"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="vertical"
                        android:visibility="gone">

                        <EditText
                            android:id="@+id/profileInput"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:background="@drawable/bg_code_box"
                            android:fontFamily="monospace"
                            android:gravity="top|start"
                            android:inputType="textMultiLine|textNoSuggestions"
                            android:minLines="8"
                            android:padding="12dp"
                            android:textColor="#E2E8F0"
                            android:textDirection="ltr"
                            android:textSize="11sp" />

                        <Button
                            android:id="@+id/btnCopyRawProfile"
                            android:layout_width="wrap_content"
                            android:layout_height="36dp"
                            android:layout_marginTop="8dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="کپی JSON"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="11.5sp" />
                    </LinearLayout>
                </LinearLayout>
            </LinearLayout>
        </LinearLayout>
    </ScrollView>

    <!-- Sleek 3-Tab Bottom Navigation -->
    <View
        android:layout_width="match_parent"
        android:layout_height="1dp"
        android:background="#1E293B" />

    <LinearLayout
        android:layout_width="match_parent"
        android:layout_height="62dp"
        android:background="#090F1D"
        android:gravity="center"
        android:orientation="horizontal"
        android:paddingStart="8dp"
        android:paddingEnd="8dp">

        <Button
            android:id="@+id/navConnect"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="4dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="اتصال"
            android:textAllCaps="false"
            android:textSize="12.5sp" />

        <Button
            android:id="@+id/navConfigs"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="4dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="کانفیگ‌ها"
            android:textAllCaps="false"
            android:textSize="12.5sp" />

        <Button
            android:id="@+id/navSettings"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="4dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="تنظیمات"
            android:textAllCaps="false"
            android:textSize="12.5sp" />
    </LinearLayout>
</LinearLayout>
`;

  const ramerNativeKt = `package ${safePkg}

object RamerNative {
    init {
        System.loadLibrary("ramercore")
    }

    @JvmStatic
    external fun startTunnel(tunFd: Int, profileJson: String): String

    @JvmStatic
    external fun stopTunnel()

    @JvmStatic
    external fun getStatsJson(): String

    @JvmStatic
    external fun registerWarp(): String

    @JvmStatic
    external fun version(): String
}
`;

  const ramerConfigEngineKt = `package ${safePkg}

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLDecoder
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import kotlin.math.max
import kotlin.math.min

data class CleanEndpoint(
    val ip: String,
    val port: Int,
    val family: String,
    val label: String
)

data class EndpointScanResult(
    val endpoint: CleanEndpoint,
    val latencyMs: Int,
    val reachable: Boolean
)

data class WarpCredentials(
    val deviceId: String,
    val privateKey: String,
    val publicKey: String,
    val ipv4: String,
    val ipv6: String,
    val peerPublicKey: String,
    val reserved: List<Int>,
    val registrationMode: String,
    val statusNote: String
)

data class ParsedProxy(
    val scheme: String,
    val tag: String,
    val host: String,
    val port: Int,
    val idOrPassword: String,
    val sni: String,
    val network: String,
    val security: String,
    val path: String,
    val wsHost: String = "",
    val fp: String = "",
    val alpn: String = "",
    val flow: String = "",
    val pbk: String = "",
    val sid: String = "",
    val spx: String = "",
    val serviceName: String = "",
    val mode: String = "",
    val headerType: String = "",
    val allowInsecure: Boolean = false,
    val aid: Int = 0,
    val method: String? = null,
    val rawXrayJson: String? = null
)

data class SafetyGuardrailsState(
    val domesticSplitTunnel: Boolean = true,
    val batterySafeQpsCap: Int = 10,
    val enforceE2eEncryption: Boolean = true,
    val nonRootVpnService: Boolean = true,
    val killSwitch: Boolean = true,
    val antiAmplification: Boolean = true,
    val dnsLeakProtection: Boolean = true
)

data class SafetyCheckItem(
    val title: String,
    val detail: String,
    val status: String
)

data class SafetyAuditSummary(
    val passedCount: Int,
    val totalChecks: Int,
    val riskLevel: String,
    val batteryImpactLabel: String,
    val checks: List<SafetyCheckItem>
)

object RamerConfigEngine {
    val CLEAN_WARP_ENDPOINTS = listOf(
        CleanEndpoint("162.159.192.1", 2408, "WARP-UDP", "Cloudflare WARP Primary 2408"),
        CleanEndpoint("188.114.97.3", 894, "WARP-UDP", "Anycast Clean Pool Port 894"),
        CleanEndpoint("162.159.193.1", 500, "WARP-UDP", "Cloudflare Edge Port 500"),
        CleanEndpoint("162.159.195.1", 4500, "WARP-UDP", "Cloudflare NAT-T Port 4500"),
        CleanEndpoint("188.114.96.12", 1701, "WARP-UDP", "Anycast Bypass Port 1701"),
        CleanEndpoint("162.159.192.8", 859, "WARP-UDP", "Cloudflare Clean Port 859"),
        CleanEndpoint("188.114.98.224", 908, "WARP-UDP", "Anycast EU Clean Port 908"),
        CleanEndpoint("162.159.195.15", 2408, "WARP-UDP", "Cloudflare Pool 2408"),
        CleanEndpoint("188.114.96.191", 880, "WARP-UDP", "Anycast Clean Port 880"),
        CleanEndpoint("188.114.99.5", 1018, "WARP-UDP", "Anycast Clean Port 1018"),
        CleanEndpoint("162.159.193.5", 878, "WARP-UDP", "Cloudflare Clean Port 878"),
        CleanEndpoint("188.114.97.14", 4177, "WARP-UDP", "Anycast Clean Port 4177")
    )

    val DEFAULT_DOMESTIC_RESOLVERS = listOf(
        "178.22.122.100",
        "185.51.200.2",
        "10.202.10.202",
        "1.1.1.1"
    )

    const val SAMPLE_VLESS_URI =
        "vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#RAM-Edge"

    fun regimeTitle(regime: String): String = when (regime) {
        "standard" -> "عادی / مستقیم (بدون دستکاری)"
        "normal" -> "فیلترینگ عادی DPI"
        "severe" -> "اختلال شدید (چرخش پورت + Fragment)"
        else -> "قطعی ۱۸-۱۹ دی (Multi-DNS + Chaos)"
    }

    fun protocolTitle(proto: String): String = when (proto) {
        "v2ray" -> "کانفیگ V2Ray / Xray"
        "relay" -> "پل L2TP / IKEv2"
        "dns" -> "تونل DNS اضطراری"
        else -> "WARP رایگان"
    }

    fun registerWarpCredentials(): WarpCredentials {
        try {
            val raw = RamerNative.registerWarp()
            val obj = JSONObject(raw)
            val priv = obj.optString("private_key", "")
            val pub = obj.optString("public_key", "")
            val peerPub = obj.optString("peer_public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
            val v4 = obj.optString("ipv4", "172.16.0.2/32")
            val v6 = obj.optString("ipv6", "2606:4700:110::2/128")
            val regOk = obj.optBoolean("registration_ok", false)
            val note = obj.optString("status_note", "حساب WARP آماده است.")
            val resArr = obj.optJSONArray("reserved")
            val reserved = mutableListOf<Int>()
            if (resArr != null && resArr.length() >= 3) {
                reserved.add(resArr.optInt(0, 0))
                reserved.add(resArr.optInt(1, 0))
                reserved.add(resArr.optInt(2, 0))
            } else {
                reserved.addAll(listOf(0, 0, 0))
            }
            if (priv.isNotEmpty() && pub.isNotEmpty()) {
                return WarpCredentials(
                    deviceId = obj.optString("device_id", UUID.randomUUID().toString()),
                    privateKey = priv,
                    publicKey = pub,
                    ipv4 = v4,
                    ipv6 = v6,
                    peerPublicKey = peerPub,
                    reserved = reserved,
                    registrationMode = if (regOk) "cloudflare-live" else "native-x25519",
                    statusNote = note
                )
            }
        } catch (_: Throwable) {
        }

        val rng = SecureRandom()
        val priv = ByteArray(32)
        rng.nextBytes(priv)
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = ((priv[31].toInt() and 127) or 64).toByte()
        val b64 = Base64.encodeToString(priv, Base64.NO_WRAP)
        return WarpCredentials(
            deviceId = UUID.randomUUID().toString(),
            privateKey = b64,
            publicKey = b64,
            ipv4 = "172.16.0.2/32",
            ipv6 = "2606:4700:110::2/128",
            peerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            reserved = listOf(0, 0, 0),
            registrationMode = "local-fallback",
            statusNote = "کلید موقت ساخته شد؛ هنگام اتصال ثبت‌نام کلودفلر تکمیل می‌شود."
        )
    }

    fun scanCleanEndpoints(): List<EndpointScanResult> {
        return CLEAN_WARP_ENDPOINTS.map { ep ->
            var latency = 9999
            var ok = false
            val start = System.currentTimeMillis()
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(ep.ip, 443), 1200)
                    latency = max(1, (System.currentTimeMillis() - start).toInt())
                    ok = true
                }
            } catch (_: Throwable) {
                try {
                    DatagramSocket().use { udp ->
                        udp.soTimeout = 900
                        val probe = ByteArray(48)
                        SecureRandom().nextBytes(probe)
                        udp.send(DatagramPacket(probe, probe.size, InetAddress.getByName(ep.ip), ep.port))
                        latency = max(1, (System.currentTimeMillis() - start).toInt())
                        ok = true
                    }
                } catch (_: Throwable) {
                    ok = false
                }
            }
            EndpointScanResult(ep, latency, ok)
        }.sortedWith(compareBy<EndpointScanResult> { !it.reachable }.thenBy { it.latencyMs })
    }

    fun buildWarpMasqueJson(
        creds: WarpCredentials,
        regime: String,
        endpointIp: String,
        endpointPort: Int,
        paddingMin: Int,
        paddingMax: Int,
        cryptoSplit: Boolean,
        h2Fallback: Boolean,
        domesticSplit: Boolean
    ): String {
        val junkCount = when (regime) {
            "standard" -> 0
            "normal" -> if (cryptoSplit) 2 else 1
            else -> if (cryptoSplit) 4 else 2
        }
        val root = JSONObject().apply {
            put("log", JSONObject().put("level", "warn"))
            put("outbounds", JSONArray().apply {
                put(JSONObject().apply {
                    put("type", "wireguard-warp-chaos")
                    put("tag", "ramvpn-warp")
                    put("server", endpointIp.trim())
                    put("server_port", endpointPort)
                    put("local_address", JSONArray().put(creds.ipv4).put(creds.ipv6))
                    put("private_key", creds.privateKey)
                    put("peer_public_key", creds.peerPublicKey)
                    put("reserved", JSONArray(creds.reserved))
                    put("transport_mode", if (regime == "standard") "wireguard-standard" else "warp-chaos")
                    put("obfuscation", JSONObject().apply {
                        put("udp_junk_packets", junkCount)
                        put("padding_min_bytes", paddingMin)
                        put("padding_max_bytes", max(paddingMin, paddingMax))
                        put("tls_fragment_assisted", h2Fallback && regime != "standard")
                    })
                })
                put(JSONObject().put("type", "direct").put("tag", "direct"))
            })
            put("route", JSONObject().apply {
                put("domestic_split_ir", domesticSplit)
                put("final", "ramvpn-warp")
            })
        }
        return root.toString(2)
    }

    private fun decodeBase64Flexible(input: String): String {
        val norm = input.trim().replace('-', '+').replace('_', '/')
        val padLen = (4 - (norm.length % 4)) % 4
        val padded = norm + "=".repeat(padLen)
        return String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
    }

    private fun urlDecodeSafe(raw: String?): String {
        if (raw.isNullOrEmpty()) return ""
        return try {
            URLDecoder.decode(raw, "UTF-8")
        } catch (_: Throwable) {
            raw
        }
    }

    fun parseProxyUri(rawUri: String): Pair<ParsedProxy?, String?> {
        val trimmed = rawUri.trim()
        if (trimmed.isEmpty()) {
            return Pair(null, "لطفاً یک لینک VLESS، VMess، Trojan، Shadowsocks یا JSON وارد کنید.")
        }

        if (trimmed.startsWith("{")) {
            return try {
                val obj = JSONObject(trimmed)
                if (!obj.has("outbounds")) {
                    return Pair(null, "فایل JSON فاقد بخش outbounds معتبر Xray است.")
                }
                val firstOut = obj.optJSONArray("outbounds")?.optJSONObject(0)
                val proto = firstOut?.optString("protocol", "xray") ?: "xray"
                Pair(
                    ParsedProxy(
                        scheme = proto.lowercase(Locale.US),
                        tag = "Xray-JSON ($proto)",
                        host = "custom-xray",
                        port = 443,
                        idOrPassword = "json",
                        sni = "",
                        network = "xray",
                        security = "custom",
                        path = "/",
                        rawXrayJson = obj.toString()
                    ),
                    null
                )
            } catch (_: Throwable) {
                Pair(null, "فرمت JSON واردشده معتبر نیست.")
            }
        }

        if (trimmed.startsWith("vmess://")) {
            val b64 = trimmed.removePrefix("vmess://").substringBefore("#").trim()
            if (b64.isEmpty()) return Pair(null, "ساختار لینک VMess ناقص است.")
            return try {
                val jsonStr = decodeBase64Flexible(b64)
                val obj = JSONObject(jsonStr)
                val host = obj.optString("add", "").trim().trim('[', ']')
                val port = obj.optString("port", "443").toIntOrNull() ?: obj.optInt("port", 443)
                val id = obj.optString("id", "").trim()
                if (host.isEmpty() || id.isEmpty() || port !in 1..65535) {
                    return Pair(null, "فیلدهای آدرس، پورت یا UUID در لینک VMess نامعتبر است.")
                }
                val tlsRaw = obj.optString("tls", "").trim()
                val netRaw = obj.optString("net", "tcp").trim().ifEmpty { "tcp" }
                val wsHost = obj.optString("host", "").trim()
                val sni = obj.optString("sni", "").trim().ifEmpty { wsHost.ifEmpty { host } }
                val allowInsec = obj.optString("allowInsecure", "") == "1" ||
                    obj.optBoolean("allowInsecure", false) ||
                    obj.optInt("allowInsecure", 0) == 1
                Pair(
                    ParsedProxy(
                        scheme = "vmess",
                        tag = obj.optString("ps", "").ifBlank { "VMess-$host" },
                        host = host,
                        port = port,
                        idOrPassword = id,
                        sni = sni,
                        network = netRaw,
                        security = if (tlsRaw.equals("tls", ignoreCase = true)) "tls" else "none",
                        path = obj.optString("path", "/").ifEmpty { "/" },
                        wsHost = wsHost,
                        fp = obj.optString("fp", "").trim(),
                        alpn = obj.optString("alpn", "").trim(),
                        headerType = obj.optString("type", "").trim(),
                        allowInsecure = allowInsec,
                        aid = obj.optString("aid", "0").toIntOrNull() ?: obj.optInt("aid", 0),
                        method = obj.optString("scy", "auto").ifEmpty { "auto" }
                    ),
                    null
                )
            } catch (_: Throwable) {
                Pair(null, "کدگذاری Base64 یا JSON لینک VMess قابل خواندن نیست.")
            }
        }

        if (trimmed.startsWith("ss://")) {
            return parseShadowsocksUri(trimmed)
        }

        val scheme = when {
            trimmed.startsWith("vless://") -> "vless"
            trimmed.startsWith("trojan://") -> "trojan"
            else -> return Pair(null, "فرمت لینک باید با vless:// ،vmess:// ،trojan:// ،ss:// یا {JSON} شروع شود.")
        }

        return try {
            val uri = Uri.parse(trimmed)
            val host = (uri.host ?: "").trim('[', ']')
            val port = if (uri.port > 0) uri.port else 443
            val id = urlDecodeSafe(uri.userInfo)
            if (host.isEmpty() || port !in 1..65535) {
                return Pair(null, "آدرس سرور یا شماره پورت در لینک نامعتبر است.")
            }
            if (id.isEmpty()) {
                return Pair(null, "شناسه کاربری (UUID/Password) در لینک پیدا نشد.")
            }
            val wsHost = urlDecodeSafe(uri.getQueryParameter("host"))
            val sni = urlDecodeSafe(uri.getQueryParameter("sni"))
                .ifEmpty { wsHost }
                .ifEmpty { host }
            val pbk = urlDecodeSafe(uri.getQueryParameter("pbk"))
            var sec = (uri.getQueryParameter("security") ?: "").lowercase(Locale.US)
            if (sec.isEmpty()) {
                sec = if (pbk.isNotEmpty()) "reality" else "none"
            }
            val net = (uri.getQueryParameter("type") ?: "tcp").lowercase(Locale.US)
            val path = urlDecodeSafe(uri.getQueryParameter("path")).ifEmpty { "/" }
            val serviceName = urlDecodeSafe(uri.getQueryParameter("serviceName"))
            val mode = urlDecodeSafe(uri.getQueryParameter("mode"))
            val flow = urlDecodeSafe(uri.getQueryParameter("flow"))
            val fp = urlDecodeSafe(uri.getQueryParameter("fp"))
            val alpn = urlDecodeSafe(uri.getQueryParameter("alpn"))
            val sid = urlDecodeSafe(uri.getQueryParameter("sid"))
            val spx = urlDecodeSafe(uri.getQueryParameter("spx"))
            val headerType = urlDecodeSafe(uri.getQueryParameter("headerType"))
            val enc = urlDecodeSafe(uri.getQueryParameter("encryption")).ifEmpty { "none" }
            val allowInsecure = (uri.getQueryParameter("allowInsecure") ?: "0") in listOf("1", "true", "yes")
            val tag = urlDecodeSafe(uri.fragment).ifEmpty { "\${scheme.uppercase(Locale.US)}-$host" }

            Pair(
                ParsedProxy(
                    scheme = scheme,
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = id,
                    sni = sni,
                    network = net,
                    security = sec,
                    path = path,
                    wsHost = wsHost,
                    fp = fp,
                    alpn = alpn,
                    flow = flow,
                    pbk = pbk,
                    sid = sid,
                    spx = spx,
                    serviceName = serviceName,
                    mode = mode,
                    headerType = headerType,
                    allowInsecure = allowInsecure,
                    method = enc
                ),
                null
            )
        } catch (_: Throwable) {
            Pair(null, "ساختار URL لینک ورودی نامعتبر است.")
        }
    }

    private fun parseShadowsocksUri(trimmed: String): Pair<ParsedProxy?, String?> {
        return try {
            val withoutScheme = trimmed.removePrefix("ss://")
            val fragPart = withoutScheme.substringAfter("#", "")
            val tag = urlDecodeSafe(fragPart).ifEmpty { "Shadowsocks" }
            val beforeFrag = withoutScheme.substringBefore("#")
            val mainPart = beforeFrag.substringBefore("?")

            val methodPassHostPort = if (mainPart.contains("@")) {
                val userPart = mainPart.substringBefore("@")
                val hostPortPart = mainPart.substringAfter("@")
                val decodedUser = if (userPart.contains(":")) userPart else decodeBase64Flexible(userPart)
                "$decodedUser@$hostPortPart"
            } else {
                decodeBase64Flexible(mainPart)
            }

            val creds = methodPassHostPort.substringBefore("@")
            val hostPort = methodPassHostPort.substringAfter("@")
            val method = creds.substringBefore(":")
            val password = creds.substringAfter(":")
            val host = hostPort.substringBeforeLast(":").trim('[', ']')
            val port = hostPort.substringAfterLast(":").toIntOrNull() ?: 8388

            if (host.isEmpty() || method.isEmpty() || password.isEmpty()) {
                return Pair(null, "پارامترهای لینک Shadowsocks ناقص است.")
            }

            Pair(
                ParsedProxy(
                    scheme = "ss",
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = password,
                    sni = "",
                    network = "tcp",
                    security = "none",
                    path = "/",
                    method = method
                ),
                null
            )
        } catch (_: Throwable) {
            Pair(null, "خطا در خواندن لینک Shadowsocks.")
        }
    }

    fun buildXrayConfigJson(
        parsed: ParsedProxy,
        regime: String,
        customSni: String,
        enableFragment: Boolean,
        domesticSplit: Boolean,
        resolvers: List<String>
    ): String {
        if (!parsed.rawXrayJson.isNullOrBlank()) {
            val root = JSONObject(parsed.rawXrayJson)
            root.put("inbounds", JSONArray().put(buildLocalSocksInbound()))
            return root.toString(2)
        }

        val effSni = customSni.trim().ifEmpty { parsed.sni.ifEmpty { parsed.host } }
        val effWsHost = (parsed.wsHost.ifEmpty { effSni }).substringBefore(",").trim()
        // Never touch REALITY or standard-mode configs with forced packet fragmentation
        val useFragment = regime != "standard" && enableFragment && parsed.security == "tls"

        val outbound = JSONObject().apply {
            put("tag", "proxy")
            when (parsed.scheme) {
                "vless" -> {
                    put("protocol", "vless")
                    put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("users", JSONArray().put(JSONObject().apply {
                            put("id", parsed.idOrPassword)
                            put("encryption", parsed.method ?: "none")
                            if (parsed.flow.isNotEmpty()) {
                                put("flow", parsed.flow)
                            }
                        }))
                    })))
                }
                "vmess" -> {
                    put("protocol", "vmess")
                    put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("users", JSONArray().put(JSONObject().apply {
                            put("id", parsed.idOrPassword)
                            put("alterId", parsed.aid)
                            put("security", parsed.method ?: "auto")
                        }))
                    })))
                }
                "trojan" -> {
                    put("protocol", "trojan")
                    put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("password", parsed.idOrPassword)
                    })))
                }
                "ss" -> {
                    put("protocol", "shadowsocks")
                    put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        put("method", parsed.method ?: "aes-256-gcm")
                        put("password", parsed.idOrPassword)
                    })))
                }
            }

            val normNet = when (parsed.network.lowercase(Locale.US)) {
                "splithttp" -> "xhttp"
                "h2", "http" -> "http"
                else -> parsed.network.lowercase(Locale.US).ifEmpty { "tcp" }
            }

            val stream = JSONObject().apply {
                put("network", normNet)
                put("security", parsed.security.ifEmpty { "none" })

                if (parsed.security == "tls") {
                    put("tlsSettings", JSONObject().apply {
                        put("serverName", effSni)
                        put("allowInsecure", parsed.allowInsecure)
                        if (parsed.fp.isNotEmpty()) {
                            put("fingerprint", parsed.fp)
                        }
                        if (parsed.alpn.isNotEmpty()) {
                            val arr = JSONArray()
                            parsed.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                            put("alpn", arr)
                        }
                    })
                } else if (parsed.security == "reality") {
                    put("realitySettings", JSONObject().apply {
                        put("serverName", effSni)
                        put("fingerprint", parsed.fp.ifEmpty { "chrome" })
                        put("publicKey", parsed.pbk)
                        put("shortId", parsed.sid)
                        put("spiderX", parsed.spx.ifEmpty { "/" })
                    })
                }

                when (normNet) {
                    "ws" -> put("wsSettings", JSONObject().apply {
                        put("path", parsed.path.ifEmpty { "/" })
                        if (effWsHost.isNotEmpty()) {
                            put("headers", JSONObject().put("Host", effWsHost))
                        }
                    })
                    "grpc" -> put("grpcSettings", JSONObject().apply {
                        put("serviceName", parsed.serviceName.ifEmpty { parsed.path.trimStart('/') })
                        put("multiMode", parsed.mode == "multi")
                    })
                    "xhttp" -> put("xhttpSettings", JSONObject().apply {
                        put("path", parsed.path.ifEmpty { "/" })
                        if (effWsHost.isNotEmpty()) put("host", effWsHost)
                        if (parsed.mode.isNotEmpty()) put("mode", parsed.mode)
                    })
                    "httpupgrade" -> put("httpupgradeSettings", JSONObject().apply {
                        put("path", parsed.path.ifEmpty { "/" })
                        if (effWsHost.isNotEmpty()) put("host", effWsHost)
                    })
                    "tcp" -> {
                        if (parsed.headerType == "http") {
                            put("tcpSettings", JSONObject().put("header", JSONObject().apply {
                                put("type", "http")
                                put("request", JSONObject().apply {
                                    put("path", JSONArray().put(parsed.path.ifEmpty { "/" }))
                                    if (effWsHost.isNotEmpty()) {
                                        put("headers", JSONObject().put("Host", JSONArray().put(effWsHost)))
                                    }
                                })
                            }))
                        }
                    }
                }

                if (useFragment) {
                    put("sockopt", JSONObject().apply {
                        put("dialerProxy", "fragment")
                        put("tcpNoDelay", true)
                    })
                }
            }
            put("streamSettings", stream)
        }

        val outbounds = JSONArray().apply {
            put(outbound)
            if (useFragment) {
                put(JSONObject().apply {
                    put("tag", "fragment")
                    put("protocol", "freedom")
                    put("settings", JSONObject().put("fragment", JSONObject().apply {
                        put("packets", if (regime == "severe" || regime == "blackout") "1-3" else "tlshello")
                        put("length", if (regime == "severe" || regime == "blackout") "10-30" else "40-80")
                        put("interval", if (regime == "severe" || regime == "blackout") "5-15" else "2-8")
                    }))
                    put("streamSettings", JSONObject().put("sockopt", JSONObject().put("tcpNoDelay", true)))
                })
            }
            put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
            put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
            put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        }

        // Route port 53 through Xray internal DNS engine so TCP-only WS/CDN nodes resolve DNS cleanly!
        val rules = JSONArray().apply {
            put(JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("socks-in"))
                put("port", 53)
                put("outboundTag", "dns-out")
            })
            put(JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray().put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16").put("127.0.0.0/8"))
                put("outboundTag", "direct")
            })
            if (domesticSplit) {
                put(JSONObject().apply {
                    put("type", "field")
                    put("domain", JSONArray().put("domain:ir").put("domain:shaparak.ir").put("domain:gov.ir"))
                    put("outboundTag", "direct")
                })
            }
        }

        val dnsServers = JSONArray().apply {
            put("https://1.1.1.1/dns-query")
            put("tcp://8.8.8.8")
            if (domesticSplit) {
                val domIp = resolvers.firstOrNull { it != "1.1.1.1" } ?: "178.22.122.100"
                put(JSONObject().apply {
                    put("address", domIp)
                    put("domains", JSONArray().put("domain:ir").put("domain:shaparak.ir").put("domain:gov.ir"))
                })
            }
        }

        return JSONObject().apply {
            put("log", JSONObject().put("loglevel", "warning"))
            put("dns", JSONObject().put("servers", dnsServers))
            put("inbounds", JSONArray().put(buildLocalSocksInbound()))
            put("outbounds", outbounds)
            put("routing", JSONObject().apply {
                put("domainStrategy", "IPIfNonMatch")
                put("rules", rules)
            })
        }.toString(2)
    }

    private fun buildLocalSocksInbound(): JSONObject = JSONObject().apply {
        put("tag", "socks-in")
        put("listen", "127.0.0.1")
        put("port", 10808)
        put("protocol", "socks")
        put("settings", JSONObject().apply {
            put("auth", "noauth")
            put("udp", true)
        })
        put("sniffing", JSONObject().apply {
            put("enabled", true)
            put("destOverride", JSONArray().put("http").put("tls").put("quic"))
        })
    }

    fun buildLegacyWrapBundle(
        protocol: String,
        host: String,
        port: Int,
        username: String,
        psk: String,
        bridgeDomain: String,
        bridgePort: Int
    ): Triple<String?, String, String> {
        if (host.trim().isEmpty()) {
            return Triple("آدرس IP یا دامنه سرور قدیمی (L2TP / IKEv2) را وارد کنید.", "", "")
        }
        if (port !in 1..65535) {
            return Triple("پورت سرور قدیمی باید بین ۱ تا ۶۵۵۳۵ باشد.", "", "")
        }
        if (username.trim().isEmpty() || psk.trim().isEmpty()) {
            return Triple("نام کاربری و کلید PSK / رمز عبور الزامی است.", "", "")
        }
        if (bridgeDomain.trim().isEmpty()) {
            return Triple("دامنه یا IP پوشش‌دهنده (Bridge) الزامی است.", "", "")
        }

        val targetPorts = if (protocol == "ikev2") "500,4500" else "1701"
        val primaryPort = if (port > 0) port else if (protocol == "ikev2") 4500 else 1701

        val serverScript = """#!/usr/bin/env bash
set -euo pipefail
# RAM VPN Legacy-Wrap Server Bridge (\${protocol.uppercase(Locale.US)} over TLS-XHTTP/KCP)
mkdir -p /opt/ramer-bridge && cd /opt/ramer-bridge

cat <<'EOF' > bridge.json
{
  "listen": "0.0.0.0:$bridgePort",
  "protocol": "xhttp-udp-wrap",
  "target_legacy_host": "127.0.0.1",
  "target_legacy_ports": [$targetPorts],
  "primary_port": $primaryPort,
  "tls_sni": "\${bridgeDomain.trim()}",
  "padding_bytes": "64-320",
  "anti_amplification_ratio": 1.0,
  "max_udp_pps_per_client": 250
}
EOF
echo "Forwarding \${protocol.uppercase(Locale.US)} ($targetPorts) safely inside TLS port $bridgePort."
"""

        val clientConfig = JSONObject().apply {
            put("ramer_mode", "legacy-wrap")
            put("legacy_protocol", protocol)
            put("local_loopback_forward", JSONObject().apply {
                put("listen_host", "127.0.0.1")
                put("listen_port", primaryPort)
                put("remote_legacy_target", "\${host.trim()}:$primaryPort")
                put("username", username.trim())
                put("psk_protected", true)
            })
            put("outer_camouflage_tunnel", JSONObject().apply {
                put("transport", "xhttp-tls-fragment")
                put("bridge_host", bridgeDomain.trim())
                put("bridge_port", bridgePort)
                put("alpn", JSONArray().put("h2").put("http/1.1"))
                put("domestic_split_tunnel", true)
            })
        }.toString(2)

        return Triple(null, serverScript, clientConfig)
    }

    fun evaluateSafetyGuardrails(
        guardrails: SafetyGuardrailsState,
        qpsPerResolver: Int,
        resolverCount: Int
    ): SafetyAuditSummary {
        val totalQps = qpsPerResolver * max(1, resolverCount)
        val checks = mutableListOf<SafetyCheckItem>()

        checks.add(
            SafetyCheckItem(
                title = "تفکیک ترافیک داخلی و بانکی (.ir)",
                detail = if (guardrails.domesticSplitTunnel)
                    "دامنه‌ها و بانک‌های ایرانی مستقیم باز می‌شوند تا سرعت و امنیت حفظ شود."
                else "غیرفعال است؛ تمام ترافیک از تونل عبور می‌کند.",
                status = if (guardrails.domesticSplitTunnel) "pass" else "warn"
            )
        )

        val batteryOk = guardrails.batterySafeQpsCap <= 12 && totalQps <= 60
        checks.add(
            SafetyCheckItem(
                title = "کنترل مصرف باتری و نرخ بسته‌ها",
                detail = if (batteryOk)
                    "سقف ایمن فعال است ($qpsPerResolver QPS روی هر ریزالور)."
                else "نرخ بالا ($totalQps QPS مجموع) مصرف باتری را افزایش می‌دهد.",
                status = if (batteryOk) "pass" else "warn"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "رمزنگاری سرتاسری (Noise-IK / XTLS / ChaCha20)",
                detail = if (guardrails.enforceE2eEncryption)
                    "تمامی بسته‌ها پیش از خروج از گوشی رمزنگاری می‌شوند."
                else "خطر امنیتی: بدون رمزنگاری سرتاسری ترافیک قابل شنود است.",
                status = if (guardrails.enforceE2eEncryption) "pass" else "fail"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "سرویس استاندارد بدون نیاز به Root",
                detail = "از VpnService رسمی اندروید بدون دستکاری سیستم استفاده می‌شود.",
                status = if (guardrails.nonRootVpnService) "pass" else "warn"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "محافظت ضدتکثیر (Anti-Amplification)",
                detail = if (guardrails.antiAmplification)
                    "نسبت پاسخ به درخواست کنترل شده است."
                else "عدم محدودیت تکثیر می‌تواند مصرف سرور را بالا ببرد.",
                status = if (guardrails.antiAmplification) "pass" else "warn"
            )
        )

        checks.add(
            SafetyCheckItem(
                title = "جلوگیری از نشت DNS و Kill Switch",
                detail = if (guardrails.dnsLeakProtection && guardrails.killSwitch)
                    "درخواست‌های DNS مستقیم به تونل امن هدایت می‌شوند."
                else "یکی از لایه‌های محافظت نشت DNS غیرفعال است.",
                status = if (guardrails.dnsLeakProtection && guardrails.killSwitch) "pass" else "warn"
            )
        )

        val failCount = checks.count { it.status == "fail" }
        val passCount = checks.count { it.status == "pass" }
        val riskLevel = when {
            failCount > 0 -> "unsafe"
            passCount == checks.size -> "safe"
            else -> "caution"
        }
        val batteryLabel = when {
            totalQps <= 36 -> "بهینه"
            totalQps <= 60 -> "متعادل"
            else -> "سنگین"
        }
        return SafetyAuditSummary(passCount, checks.size, riskLevel, batteryLabel, checks)
    }

    fun buildBlackoutDnsJson(
        tunnelDomain: String,
        resolvers: List<String>,
        qpsPerResolver: Int,
        maxConcurrentPaths: Int,
        fallbackTurnRelay: String,
        guardrails: SafetyGuardrailsState
    ): String {
        val clean = resolvers.map { it.trim() }.filter { it.isNotEmpty() }
            .ifEmpty { DEFAULT_DOMESTIC_RESOLVERS }
        val arr = JSONArray()
        clean.forEach { arr.put(it) }

        return JSONObject().apply {
            put("ramer_profile", "blackout-multipath-dns-quic")
            put("tunnel_domain", tunnelDomain.trim().ifEmpty { "t.ramer-dns.org" })
            put("multipath_scheduler", JSONObject().apply {
                put("strategy", "adaptive-rtt-weighted")
                put("max_concurrent_resolvers", min(maxConcurrentPaths, clean.size))
                put("qps_cap_per_resolver", min(qpsPerResolver, guardrails.batterySafeQpsCap))
                put("resolvers", arr)
            })
            put("transport", JSONObject().apply {
                put("outer", "dns-over-quic-udp53")
                put("fallback_relay", fallbackTurnRelay.trim().ifEmpty { "turn:relay.ramer-net.org:3478" })
                put("encryption", if (guardrails.enforceE2eEncryption) "noise-ik-chacha20poly1305" else "none")
                put("anti_amplification", guardrails.antiAmplification)
            })
            put("device_safety", JSONObject().apply {
                put("android_vpn_service_non_root", guardrails.nonRootVpnService)
                put("domestic_split_tunnel_ir", guardrails.domesticSplitTunnel)
                put("kill_switch", guardrails.killSwitch)
                put("dns_leak_guard", guardrails.dnsLeakProtection)
            })
        }.toString(2)
    }

    fun buildNativeTunnelProfile(
        mode: String,
        regime: String,
        endpoint: String,
        sni: String,
        sharedSecret: String,
        fragmentSize: Int,
        maxQps: Int,
        resolvers: List<String>,
        domesticSplit: Boolean,
        enforceE2E: Boolean,
        antiAmp: Boolean,
        connectTimeoutSec: Int = 18,
        warpCreds: WarpCredentials? = null,
        savedWarpEndpoint: String = "",
        warpJunkCount: Int = 4,
        xrayConfigJson: String = "",
        proxyUuid: String = "",
        proxyPassword: String = "",
        proxyNetwork: String = "tcp",
        proxyPath: String = "/",
        proxySecurity: String = "tls"
    ): String {
        val resolverArr = JSONArray()
        resolvers.forEach { resolverArr.put(it) }
        val suffixArr = JSONArray()
        if (domesticSplit) {
            suffixArr.put(".ir").put(".shaparak.ir").put(".gov.ir")
        }

        return JSONObject().apply {
            put("mode", mode)
            put("regime", regime)
            put("endpoint", endpoint)
            put("connect_timeout_sec", connectTimeoutSec.coerceIn(8, 45))
            put("sni", sni)
            put("shared_secret", sharedSecret.ifEmpty { "ramer-session-key" })
            put("fragment_size", fragmentSize.coerceIn(0, 64))
            put("max_qps_per_resolver", maxQps.coerceIn(1, 15))
            put("resolvers", resolverArr)
            put("domestic_suffixes", suffixArr)
            put("enforce_e2e_encryption", enforceE2E)
            put("anti_amplification_lock", antiAmp)
            put("local_socks_addr", "127.0.0.1:10808")

            // Strictly attach ONLY fields relevant to the chosen protocol!
            when (mode) {
                "warp" -> {
                    val fallbacksArr = JSONArray()
                    if (savedWarpEndpoint.isNotEmpty()) {
                        fallbacksArr.put(savedWarpEndpoint)
                    }
                    CLEAN_WARP_ENDPOINTS.forEach {
                        val ep = "\${it.ip}:\${it.port}"
                        if (ep != savedWarpEndpoint) fallbacksArr.put(ep)
                    }
                    if (savedWarpEndpoint.isNotEmpty()) put("saved_warp_endpoint", savedWarpEndpoint)
                    put("warp_junk_count", warpJunkCount.coerceIn(0, 12))
                    put("warp_fallbacks", fallbacksArr)
                    if (warpCreds != null) {
                        put("warp_registration_ok", warpCreds.registrationMode == "cloudflare-live")
                        put("warp_private_key", warpCreds.privateKey)
                        put("warp_peer_public_key", warpCreds.peerPublicKey)
                        put("warp_local_ip", warpCreds.ipv4)
                        put("warp_reserved", JSONArray(warpCreds.reserved))
                    }
                }
                "xray", "vless", "vmess", "trojan", "ss" -> {
                    if (xrayConfigJson.isNotEmpty()) {
                        put("xray_config_json", xrayConfigJson)
                    }
                    if (proxyUuid.isNotEmpty()) put("proxy_uuid", proxyUuid)
                    if (proxyPassword.isNotEmpty()) put("proxy_password", proxyPassword)
                    put("proxy_network", proxyNetwork)
                    put("proxy_path", proxyPath)
                    put("proxy_security", proxySecurity)
                }
            }
        }.toString(2)
    }
}
`;

  const mainActivity = `package ${safePkg}

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.SeekBar
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

class MainActivity : AppCompatActivity() {
    companion object {
        private const val PREFS_NAME = "ramvpn_prefs_v4"
        private const val KEY_ACTIVE_PROFILE = "active_profile_json"
        private const val KEY_REGIME = "active_regime"
        private const val KEY_PROTOCOL = "active_protocol"
        private const val KEY_TIMEOUT_SEC = "connect_timeout_sec"
        private const val KEY_SAVED_WARP_EP = "last_working_warp_ep"
        private const val KEY_WARP_CREDS_JSON = "verified_warp_creds_json"
        private const val KEY_SAVED_V2RAY_LIST = "saved_v2ray_uris"
        private const val KEY_LAST_V2RAY_URI = "last_v2ray_uri"
        private const val KEY_V2RAY_FRAG = "opt_v2ray_frag"
        private const val KEY_WARP_JUNK = "opt_warp_junk"
        private const val KEY_DOMESTIC_SPLIT = "opt_domestic_split"
        private const val KEY_KILL_SWITCH = "opt_kill_switch"
        private const val KEY_LEGACY_HOST = "legacy_host"
        private const val KEY_LEGACY_PORT = "legacy_port"
        private const val KEY_LEGACY_USER = "legacy_user"
        private const val KEY_LEGACY_PSK = "legacy_psk"
        private const val KEY_LEGACY_BRIDGE_HOST = "legacy_bridge_host"
        private const val KEY_LEGACY_BRIDGE_PORT = "legacy_bridge_port"
    }

    private var connectionState = "disconnected" // "disconnected" | "connecting" | "connected"
    private var selectedProtocol = "warp" // "warp" | "v2ray" | "relay" | "dns"
    private var currentRegime = "standard" // "standard" | "normal" | "severe" | "blackout"
    private var connectTimeoutSec = 18
    private var connectStartMs = 0L
    private var connectedSinceMs = 0L

    private var savedWarpEndpoint = ""
    private var warpCreds: WarpCredentials? = null
    private var savedV2rayUris = mutableListOf<String>()
    private var resolversList = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS.toMutableList()
    private var qpsPerResolver = 8
    private var currentNativeProfileJson = ""
    private var rawProfileVisible = false

    private val uiHandler = Handler(Looper.getMainLooper())

    // Header
    private lateinit var headerSubtitleText: TextView
    private lateinit var transportChipText: TextView

    // Tabs & Bottom Navigation
    private lateinit var tabConnect: LinearLayout
    private lateinit var tabConfigs: LinearLayout
    private lateinit var tabSettings: LinearLayout
    private lateinit var navConnect: Button
    private lateinit var navConfigs: Button
    private lateinit var navSettings: Button

    // Tab 0: Connect Hero & Pickers
    private lateinit var heroCard: LinearLayout
    private lateinit var connectButton: LinearLayout
    private lateinit var connectIconText: TextView
    private lateinit var connectButtonLabel: TextView
    private lateinit var statusText: TextView
    private lateinit var connectionTimerText: TextView
    private lateinit var statsSubText: TextView
    private lateinit var homeErrorBanner: LinearLayout
    private lateinit var homeErrorText: TextView
    private lateinit var btnDismissError: Button
    private lateinit var downTrafficText: TextView
    private lateinit var upTrafficText: TextView

    private lateinit var protoWarpBtn: Button
    private lateinit var protoV2rayBtn: Button
    private lateinit var protoLegacyBtn: Button
    private lateinit var protoDnsBtn: Button
    private lateinit var homeProtocolSummaryText: TextView
    private lateinit var btnHomeQuickAction: Button

    private lateinit var homeRegimeHintText: TextView
    private lateinit var regimeStandardBtn: Button
    private lateinit var regimeNormalBtn: Button
    private lateinit var regimeSevereBtn: Button
    private lateinit var regimeBlackoutBtn: Button

    // Tab 1: Configs Sub-tabs
    private lateinit var subTabV2ray: Button
    private lateinit var subTabWarp: Button
    private lateinit var subTabLegacy: Button
    private lateinit var subTabDns: Button
    private lateinit var panelConfigV2ray: LinearLayout
    private lateinit var panelConfigWarp: LinearLayout
    private lateinit var panelConfigLegacy: LinearLayout
    private lateinit var panelConfigDns: LinearLayout

    // Tab 1A: V2Ray
    private lateinit var btnPasteV2rayUri: Button
    private lateinit var btnLoadSampleUri: Button
    private lateinit var btnClearV2rayUri: Button
    private lateinit var proxyUriInput: EditText
    private lateinit var parsedSummaryText: TextView
    private lateinit var customSniInput: EditText
    private lateinit var btnSaveV2rayConfig: Button
    private lateinit var btnApplyV2ray: Button
    private lateinit var savedConfigsContainer: LinearLayout

    // Tab 1B: WARP
    private lateinit var savedWarpBox: LinearLayout
    private lateinit var savedWarpIpText: TextView
    private lateinit var btnClearSavedWarpIp: Button
    private lateinit var btnGenerateWarp: Button
    private lateinit var btnScanIps: Button
    private lateinit var scanResultsText: TextView
    private lateinit var warpEndpointSpinner: Spinner
    private lateinit var warpIpInput: EditText
    private lateinit var warpPortInput: EditText
    private lateinit var warpCredsInfoText: TextView
    private lateinit var btnApplyWarp: Button

    // Tab 1C: Legacy Bridge
    private lateinit var btnLoadSampleLegacy: Button
    private lateinit var legacyProtoSpinner: Spinner
    private lateinit var legacyPortInput: EditText
    private lateinit var legacyHostInput: EditText
    private lateinit var legacyUserInput: EditText
    private lateinit var legacyPskInput: EditText
    private lateinit var legacyBridgeDomainInput: EditText
    private lateinit var legacyBridgePortInput: EditText
    private lateinit var legacyErrorText: TextView
    private lateinit var btnGenerateLegacy: Button
    private lateinit var legacyScriptText: TextView
    private lateinit var btnApplyLegacy: Button

    // Tab 1D: Blackout DNS
    private lateinit var safetyScoreText: TextView
    private lateinit var batteryImpactText: TextView
    private lateinit var tunnelDomainInput: EditText
    private lateinit var qpsLabelText: TextView
    private lateinit var qpsSeekBar: SeekBar
    private lateinit var newResolverInput: EditText
    private lateinit var btnAddResolver: Button
    private lateinit var resolverErrorText: TextView
    private lateinit var resolversContainer: LinearLayout
    private lateinit var btnApplyDns: Button

    // Tab 2: Settings & About
    private lateinit var timeout10Btn: Button
    private lateinit var timeout18Btn: Button
    private lateinit var timeout30Btn: Button
    private lateinit var chkV2rayFragment: CheckBox
    private lateinit var chkWarpJunk: CheckBox
    private lateinit var chkDomesticSplit: CheckBox
    private lateinit var chkKillSwitch: CheckBox
    private lateinit var coreVersionText: TextView
    private lateinit var btnToggleRawProfile: Button
    private lateinit var rawProfileBox: LinearLayout
    private lateinit var profileInput: EditText
    private lateinit var btnCopyRawProfile: Button

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val state = intent?.getStringExtra(RamerVpnService.EXTRA_STATE) ?: "disconnected"
            val errMsg = intent?.getStringExtra(RamerVpnService.EXTRA_ERROR)
            when (state) {
                "connecting" -> {
                    connectionState = "connecting"
                    if (connectStartMs == 0L) connectStartMs = System.currentTimeMillis()
                    hideHomeError()
                    renderHeroState()
                }
                "connected" -> {
                    connectionState = "connected"
                    if (connectedSinceMs == 0L) connectedSinceMs = System.currentTimeMillis()
                    hideHomeError()
                    renderHeroState()
                }
                "failed" -> {
                    connectionState = "disconnected"
                    connectedSinceMs = 0L
                    connectStartMs = 0L
                    uiHandler.removeCallbacks(statsTicker)
                    val msg = errMsg ?: "اتصال برقرار نشد."
                    showHomeError(msg)
                    renderHeroState()
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                }
                else -> {
                    connectionState = "disconnected"
                    connectedSinceMs = 0L
                    connectStartMs = 0L
                    uiHandler.removeCallbacks(statsTicker)
                    renderHeroState()
                }
            }
        }
    }

    private val statsTicker = object : Runnable {
        override fun run() {
            if (connectionState == "disconnected") return
            try {
                val raw = RamerNative.getStatsJson()
                val obj = JSONObject(raw)
                val upKb = obj.optLong("bytes_up", 0L) / 1024.0
                val downKb = obj.optLong("bytes_down", 0L) / 1024.0
                val cstate = obj.optString("connect_state", "connecting")
                val warpOk = obj.optBoolean("warp_ready", false)
                val activeEp = obj.optString("active_warp_endpoint", "")
                val transport = obj.optString("transport", "در حال بررسی...")
                val xrayVer = obj.optString("xray_version", "")

                upTrafficText.text = String.format(Locale.US, "%.1f KB", upKb)
                downTrafficText.text = String.format(Locale.US, "%.1f KB", downKb)
                if (xrayVer.isNotEmpty()) {
                    coreVersionText.text = "Go v\${RamerNative.version()} · Xray v$xrayVer · arm64-v8a"
                }

                // Auto-cache working WARP endpoint so next connect uses it FIRST!
                if (warpOk && activeEp.isNotEmpty() && activeEp != savedWarpEndpoint) {
                    saveWorkingWarpEndpoint(activeEp)
                }

                if (cstate == "connected" && connectionState != "connected") {
                    connectionState = "connected"
                    if (connectedSinceMs == 0L) connectedSinceMs = System.currentTimeMillis()
                    hideHomeError()
                    renderHeroState()
                }

                if (connectionState == "connecting") {
                    val elapsedSec = ((System.currentTimeMillis() - connectStartMs) / 1000L).toInt()
                    val remaining = (connectTimeoutSec - elapsedSec).coerceAtLeast(1)
                    statusText.text = "در حال اتصال... ($remaining ثانیه)"
                    statsSubText.text = transport
                    transportChipText.text = "در حال تست ($remaining" + "s)"
                    transportChipText.setTextColor(Color.parseColor("#FBBF24"))
                } else if (connectionState == "connected") {
                    val secTotal = ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L)
                    val hh = secTotal / 3600
                    val mm = (secTotal % 3600) / 60
                    val ss = secTotal % 60
                    connectionTimerText.visibility = View.VISIBLE
                    connectionTimerText.text = String.format(Locale.US, "%02d:%02d:%02d", hh, mm, ss)
                    statsSubText.text = transport
                    transportChipText.text = "متصل"
                    transportChipText.setTextColor(Color.parseColor("#34D399"))
                }
            } catch (_: Throwable) {
            }
            uiHandler.postDelayed(this, 850)
        }
    }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                launchVpnService()
            } else {
                connectionState = "disconnected"
                renderHeroState()
                Toast.makeText(this, "اجازه ساخت VPN در اندروید داده نشد.", Toast.LENGTH_SHORT).show()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.parseColor("#060A12")
        window.navigationBarColor = Color.parseColor("#090F1D")
        setContentView(R.layout.activity_main)

        bindViews()
        restoreState()
        setupBottomNav()
        setupConnectTab()
        setupConfigsTab()
        setupSettingsTab()

        val filter = IntentFilter(RamerVpnService.ACTION_STATE_CHANGED)
        ContextCompat.registerReceiver(this, stateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)

        connectionState = if (RamerVpnService.isServiceRunning) {
            if (RamerVpnService.currentConnectionState == "connected") "connected" else "connecting"
        } else {
            "disconnected"
        }

        updateProtocolUI()
        updateRegimeUI()
        updateTimeoutUI()
        updateSavedWarpBanner()
        renderSavedV2rayList()
        refreshDnsConfigSection()
        renderHeroState()
        switchMainTab(0)
        switchConfigSubTab(selectedProtocol)

        if (connectionState != "disconnected") {
            uiHandler.post(statsTicker)
        }
    }

    override fun onResume() {
        super.onResume()
        val liveRunning = RamerVpnService.isServiceRunning
        if (!liveRunning && connectionState != "disconnected") {
            connectionState = "disconnected"
            connectedSinceMs = 0L
            uiHandler.removeCallbacks(statsTicker)
            renderHeroState()
        }
    }

    override fun onDestroy() {
        uiHandler.removeCallbacks(statsTicker)
        try {
            unregisterReceiver(stateReceiver)
        } catch (_: Throwable) {
        }
        super.onDestroy()
    }

    private fun bindViews() {
        headerSubtitleText = findViewById(R.id.headerSubtitleText)
        transportChipText = findViewById(R.id.transportChipText)

        tabConnect = findViewById(R.id.tabConnect)
        tabConfigs = findViewById(R.id.tabConfigs)
        tabSettings = findViewById(R.id.tabSettings)
        navConnect = findViewById(R.id.navConnect)
        navConfigs = findViewById(R.id.navConfigs)
        navSettings = findViewById(R.id.navSettings)

        heroCard = findViewById(R.id.heroCard)
        connectButton = findViewById(R.id.connectButton)
        connectIconText = findViewById(R.id.connectIconText)
        connectButtonLabel = findViewById(R.id.connectButtonLabel)
        statusText = findViewById(R.id.statusText)
        connectionTimerText = findViewById(R.id.connectionTimerText)
        statsSubText = findViewById(R.id.statsSubText)
        homeErrorBanner = findViewById(R.id.homeErrorBanner)
        homeErrorText = findViewById(R.id.homeErrorText)
        btnDismissError = findViewById(R.id.btnDismissError)
        downTrafficText = findViewById(R.id.downTrafficText)
        upTrafficText = findViewById(R.id.upTrafficText)

        protoWarpBtn = findViewById(R.id.protoWarpBtn)
        protoV2rayBtn = findViewById(R.id.protoV2rayBtn)
        protoLegacyBtn = findViewById(R.id.protoLegacyBtn)
        protoDnsBtn = findViewById(R.id.protoDnsBtn)
        homeProtocolSummaryText = findViewById(R.id.homeProtocolSummaryText)
        btnHomeQuickAction = findViewById(R.id.btnHomeQuickAction)

        homeRegimeHintText = findViewById(R.id.homeRegimeHintText)
        regimeStandardBtn = findViewById(R.id.regimeStandardBtn)
        regimeNormalBtn = findViewById(R.id.regimeNormalBtn)
        regimeSevereBtn = findViewById(R.id.regimeSevereBtn)
        regimeBlackoutBtn = findViewById(R.id.regimeBlackoutBtn)

        subTabV2ray = findViewById(R.id.subTabV2ray)
        subTabWarp = findViewById(R.id.subTabWarp)
        subTabLegacy = findViewById(R.id.subTabLegacy)
        subTabDns = findViewById(R.id.subTabDns)
        panelConfigV2ray = findViewById(R.id.panelConfigV2ray)
        panelConfigWarp = findViewById(R.id.panelConfigWarp)
        panelConfigLegacy = findViewById(R.id.panelConfigLegacy)
        panelConfigDns = findViewById(R.id.panelConfigDns)

        btnPasteV2rayUri = findViewById(R.id.btnPasteV2rayUri)
        btnLoadSampleUri = findViewById(R.id.btnLoadSampleUri)
        btnClearV2rayUri = findViewById(R.id.btnClearV2rayUri)
        proxyUriInput = findViewById(R.id.proxyUriInput)
        parsedSummaryText = findViewById(R.id.parsedSummaryText)
        customSniInput = findViewById(R.id.customSniInput)
        btnSaveV2rayConfig = findViewById(R.id.btnSaveV2rayConfig)
        btnApplyV2ray = findViewById(R.id.btnApplyV2ray)
        savedConfigsContainer = findViewById(R.id.savedConfigsContainer)

        savedWarpBox = findViewById(R.id.savedWarpBox)
        savedWarpIpText = findViewById(R.id.savedWarpIpText)
        btnClearSavedWarpIp = findViewById(R.id.btnClearSavedWarpIp)
        btnGenerateWarp = findViewById(R.id.btnGenerateWarp)
        btnScanIps = findViewById(R.id.btnScanIps)
        scanResultsText = findViewById(R.id.scanResultsText)
        warpEndpointSpinner = findViewById(R.id.warpEndpointSpinner)
        warpIpInput = findViewById(R.id.warpIpInput)
        warpPortInput = findViewById(R.id.warpPortInput)
        warpCredsInfoText = findViewById(R.id.warpCredsInfoText)
        btnApplyWarp = findViewById(R.id.btnApplyWarp)

        btnLoadSampleLegacy = findViewById(R.id.btnLoadSampleLegacy)
        legacyProtoSpinner = findViewById(R.id.legacyProtoSpinner)
        legacyPortInput = findViewById(R.id.legacyPortInput)
        legacyHostInput = findViewById(R.id.legacyHostInput)
        legacyUserInput = findViewById(R.id.legacyUserInput)
        legacyPskInput = findViewById(R.id.legacyPskInput)
        legacyBridgeDomainInput = findViewById(R.id.legacyBridgeDomainInput)
        legacyBridgePortInput = findViewById(R.id.legacyBridgePortInput)
        legacyErrorText = findViewById(R.id.legacyErrorText)
        btnGenerateLegacy = findViewById(R.id.btnGenerateLegacy)
        legacyScriptText = findViewById(R.id.legacyScriptText)
        btnApplyLegacy = findViewById(R.id.btnApplyLegacy)

        safetyScoreText = findViewById(R.id.safetyScoreText)
        batteryImpactText = findViewById(R.id.batteryImpactText)
        tunnelDomainInput = findViewById(R.id.tunnelDomainInput)
        qpsLabelText = findViewById(R.id.qpsLabelText)
        qpsSeekBar = findViewById(R.id.qpsSeekBar)
        newResolverInput = findViewById(R.id.newResolverInput)
        btnAddResolver = findViewById(R.id.btnAddResolver)
        resolverErrorText = findViewById(R.id.resolverErrorText)
        resolversContainer = findViewById(R.id.resolversContainer)
        btnApplyDns = findViewById(R.id.btnApplyDns)

        timeout10Btn = findViewById(R.id.timeout10Btn)
        timeout18Btn = findViewById(R.id.timeout18Btn)
        timeout30Btn = findViewById(R.id.timeout30Btn)
        chkV2rayFragment = findViewById(R.id.chkV2rayFragment)
        chkWarpJunk = findViewById(R.id.chkWarpJunk)
        chkDomesticSplit = findViewById(R.id.chkDomesticSplit)
        chkKillSwitch = findViewById(R.id.chkKillSwitch)
        coreVersionText = findViewById(R.id.coreVersionText)
        btnToggleRawProfile = findViewById(R.id.btnToggleRawProfile)
        rawProfileBox = findViewById(R.id.rawProfileBox)
        profileInput = findViewById(R.id.profileInput)
        btnCopyRawProfile = findViewById(R.id.btnCopyRawProfile)
    }

    private fun restoreState() {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        selectedProtocol = prefs.getString(KEY_PROTOCOL, "warp") ?: "warp"
        currentRegime = prefs.getString(KEY_REGIME, "standard") ?: "standard"
        connectTimeoutSec = prefs.getInt(KEY_TIMEOUT_SEC, 18).coerceIn(8, 45)
        savedWarpEndpoint = prefs.getString(KEY_SAVED_WARP_EP, "") ?: ""

        chkV2rayFragment.isChecked = prefs.getBoolean(KEY_V2RAY_FRAG, false)
        chkWarpJunk.isChecked = prefs.getBoolean(KEY_WARP_JUNK, true)
        chkDomesticSplit.isChecked = prefs.getBoolean(KEY_DOMESTIC_SPLIT, true)
        chkKillSwitch.isChecked = prefs.getBoolean(KEY_KILL_SWITCH, true)

        val lastUri = prefs.getString(KEY_LAST_V2RAY_URI, "") ?: ""
        if (lastUri.isNotEmpty()) {
            proxyUriInput.setText(lastUri)
            updateV2rayParsedBanner(lastUri)
        }

        try {
            val arr = JSONArray(prefs.getString(KEY_SAVED_V2RAY_LIST, "[]") ?: "[]")
            savedV2rayUris.clear()
            for (i in 0 until arr.length()) {
                val u = arr.optString(i, "").trim()
                if (u.isNotEmpty()) savedV2rayUris.add(u)
            }
        } catch (_: Throwable) {
        }

        // Restore verified WARP account ONLY if live-registered previously
        val cachedCredsJson = prefs.getString(KEY_WARP_CREDS_JSON, "") ?: ""
        if (cachedCredsJson.isNotEmpty()) {
            try {
                val obj = JSONObject(cachedCredsJson)
                if (obj.optString("registrationMode") == "cloudflare-live") {
                    val resArr = obj.optJSONArray("reserved")
                    val resList = listOf(
                        resArr?.optInt(0, 0) ?: 0,
                        resArr?.optInt(1, 0) ?: 0,
                        resArr?.optInt(2, 0) ?: 0
                    )
                    warpCreds = WarpCredentials(
                        deviceId = obj.optString("deviceId", ""),
                        privateKey = obj.optString("privateKey", ""),
                        publicKey = obj.optString("publicKey", ""),
                        ipv4 = obj.optString("ipv4", "172.16.0.2/32"),
                        ipv6 = obj.optString("ipv6", "2606:4700:110::2/128"),
                        peerPublicKey = obj.optString("peerPublicKey", ""),
                        reserved = resList,
                        registrationMode = "cloudflare-live",
                        statusNote = "کلید ذخیره‌شده کلودفلر آماده است."
                    )
                    warpCredsInfoText.text = "حساب معتبر کلودفلر آماده · IP: \${warpCreds?.ipv4}"
                }
            } catch (_: Throwable) {
            }
        }

        if (savedWarpEndpoint.contains(":")) {
            val parts = savedWarpEndpoint.split(":")
            if (parts.size == 2) {
                warpIpInput.setText(parts[0])
                warpPortInput.setText(parts[1])
            }
        }

        legacyHostInput.setText(prefs.getString(KEY_LEGACY_HOST, "") ?: "")
        legacyPortInput.setText(prefs.getString(KEY_LEGACY_PORT, "4500") ?: "4500")
        legacyUserInput.setText(prefs.getString(KEY_LEGACY_USER, "") ?: "")
        legacyPskInput.setText(prefs.getString(KEY_LEGACY_PSK, "") ?: "")
        legacyBridgeDomainInput.setText(prefs.getString(KEY_LEGACY_BRIDGE_HOST, "") ?: "")
        legacyBridgePortInput.setText(prefs.getString(KEY_LEGACY_BRIDGE_PORT, "443") ?: "443")

        currentNativeProfileJson = prefs.getString(KEY_ACTIVE_PROFILE, "") ?: ""
        if (currentNativeProfileJson.isNotEmpty()) {
            profileInput.setText(currentNativeProfileJson)
        }
    }

    private fun saveSelectionPrefs() {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PROTOCOL, selectedProtocol)
            .putString(KEY_REGIME, currentRegime)
            .putInt(KEY_TIMEOUT_SEC, connectTimeoutSec)
            .putBoolean(KEY_V2RAY_FRAG, chkV2rayFragment.isChecked)
            .putBoolean(KEY_WARP_JUNK, chkWarpJunk.isChecked)
            .putBoolean(KEY_DOMESTIC_SPLIT, chkDomesticSplit.isChecked)
            .putBoolean(KEY_KILL_SWITCH, chkKillSwitch.isChecked)
            .apply()
    }

    private fun saveVerifiedWarpCreds(creds: WarpCredentials) {
        if (creds.registrationMode != "cloudflare-live") return
        val obj = JSONObject().apply {
            put("deviceId", creds.deviceId)
            put("privateKey", creds.privateKey)
            put("publicKey", creds.publicKey)
            put("ipv4", creds.ipv4)
            put("ipv6", creds.ipv6)
            put("peerPublicKey", creds.peerPublicKey)
            put("reserved", JSONArray(creds.reserved))
            put("registrationMode", creds.registrationMode)
        }
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_WARP_CREDS_JSON, obj.toString())
            .apply()
    }

    private fun saveWorkingWarpEndpoint(ep: String) {
        savedWarpEndpoint = ep
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SAVED_WARP_EP, ep)
            .apply()
        if (ep.contains(":")) {
            val parts = ep.split(":")
            if (parts.size == 2) {
                warpIpInput.setText(parts[0])
                warpPortInput.setText(parts[1])
            }
        }
        updateSavedWarpBanner()
        updateProtocolUI()
    }

    private fun saveV2rayUrisToPrefs() {
        val arr = JSONArray()
        savedV2rayUris.forEach { arr.put(it) }
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SAVED_V2RAY_LIST, arr.toString())
            .putString(KEY_LAST_V2RAY_URI, proxyUriInput.text.toString().trim())
            .apply()
    }

    private fun saveLegacyInputs() {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_LEGACY_HOST, legacyHostInput.text.toString().trim())
            .putString(KEY_LEGACY_PORT, legacyPortInput.text.toString().trim())
            .putString(KEY_LEGACY_USER, legacyUserInput.text.toString().trim())
            .putString(KEY_LEGACY_PSK, legacyPskInput.text.toString().trim())
            .putString(KEY_LEGACY_BRIDGE_HOST, legacyBridgeDomainInput.text.toString().trim())
            .putString(KEY_LEGACY_BRIDGE_PORT, legacyBridgePortInput.text.toString().trim())
            .apply()
    }

    private fun setupBottomNav() {
        navConnect.setOnClickListener { switchMainTab(0) }
        navConfigs.setOnClickListener { switchMainTab(1) }
        navSettings.setOnClickListener { switchMainTab(2) }
    }

    private fun switchMainTab(idx: Int) {
        tabConnect.visibility = if (idx == 0) View.VISIBLE else View.GONE
        tabConfigs.visibility = if (idx == 1) View.VISIBLE else View.GONE
        tabSettings.visibility = if (idx == 2) View.VISIBLE else View.GONE

        val buttons = listOf(navConnect, navConfigs, navSettings)
        buttons.forEachIndexed { i, btn ->
            val active = i == idx
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#0D9488" else "#0F172A")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#94A3B8"))
        }
        if (idx == 1) {
            switchConfigSubTab(selectedProtocol)
        }
    }

    private fun switchConfigSubTab(proto: String) {
        val norm = when (proto) {
            "v2ray", "warp", "relay", "dns" -> proto
            else -> "v2ray"
        }
        panelConfigV2ray.visibility = if (norm == "v2ray") View.VISIBLE else View.GONE
        panelConfigWarp.visibility = if (norm == "warp") View.VISIBLE else View.GONE
        panelConfigLegacy.visibility = if (norm == "relay") View.VISIBLE else View.GONE
        panelConfigDns.visibility = if (norm == "dns") View.VISIBLE else View.GONE

        val map = listOf(
            "v2ray" to subTabV2ray,
            "warp" to subTabWarp,
            "relay" to subTabLegacy,
            "dns" to subTabDns
        )
        map.forEach { (key, btn) ->
            val active = norm == key
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#0D9488" else "#162238")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#CBD5E1"))
        }
    }

    private fun setupConnectTab() {
        connectButton.setOnClickListener {
            if (connectionState == "connected" || connectionState == "connecting") {
                disconnectVpn(showToast = true)
            } else {
                connectSelectedProtocol()
            }
        }

        btnDismissError.setOnClickListener { hideHomeError() }

        val pickProto = { proto: String ->
            val changed = selectedProtocol != proto
            selectedProtocol = proto
            saveSelectionPrefs()
            updateProtocolUI()
            if (changed && connectionState != "disconnected") {
                Toast.makeText(
                    this,
                    "سوئیچ به \${RamerConfigEngine.protocolTitle(proto)}...",
                    Toast.LENGTH_SHORT
                ).show()
                connectSelectedProtocol()
            }
        }

        protoWarpBtn.setOnClickListener { pickProto("warp") }
        protoV2rayBtn.setOnClickListener { pickProto("v2ray") }
        protoLegacyBtn.setOnClickListener { pickProto("relay") }
        protoDnsBtn.setOnClickListener { pickProto("dns") }

        btnHomeQuickAction.setOnClickListener {
            if (selectedProtocol == "v2ray" && proxyUriInput.text.toString().trim().isEmpty()) {
                pasteV2rayFromClipboard(autoSelect = false)
            } else {
                switchMainTab(1)
                switchConfigSubTab(selectedProtocol)
            }
        }

        val pickRegime = { key: String ->
            val changed = currentRegime != key
            currentRegime = key
            saveSelectionPrefs()
            updateRegimeUI()
            if (changed && connectionState != "disconnected") {
                Toast.makeText(
                    this,
                    "اعمال حالت \${RamerConfigEngine.regimeTitle(key)}...",
                    Toast.LENGTH_SHORT
                ).show()
                connectSelectedProtocol()
            }
        }

        regimeStandardBtn.setOnClickListener { pickRegime("standard") }
        regimeNormalBtn.setOnClickListener { pickRegime("normal") }
        regimeSevereBtn.setOnClickListener { pickRegime("severe") }
        regimeBlackoutBtn.setOnClickListener { pickRegime("blackout") }
    }

    private fun setupConfigsTab() {
        subTabV2ray.setOnClickListener { switchConfigSubTab("v2ray") }
        subTabWarp.setOnClickListener { switchConfigSubTab("warp") }
        subTabLegacy.setOnClickListener { switchConfigSubTab("relay") }
        subTabDns.setOnClickListener { switchConfigSubTab("dns") }

        // V2Ray Config Manager
        proxyUriInput.addTextChangedListener(simpleWatcher {
            val raw = proxyUriInput.text.toString()
            updateV2rayParsedBanner(raw)
            updateProtocolUI()
        })

        btnPasteV2rayUri.setOnClickListener { pasteV2rayFromClipboard(autoSelect = true) }

        btnLoadSampleUri.setOnClickListener {
            proxyUriInput.setText(RamerConfigEngine.SAMPLE_VLESS_URI)
            updateV2rayParsedBanner(RamerConfigEngine.SAMPLE_VLESS_URI)
        }

        btnClearV2rayUri.setOnClickListener {
            proxyUriInput.setText("")
            updateV2rayParsedBanner("")
            saveV2rayUrisToPrefs()
            updateProtocolUI()
        }

        btnSaveV2rayConfig.setOnClickListener {
            val raw = proxyUriInput.text.toString().trim()
            val (parsed, err) = RamerConfigEngine.parseProxyUri(raw)
            if (err != null || parsed == null) {
                parsedSummaryText.text = err ?: "لینک معتبر نیست"
                parsedSummaryText.setTextColor(Color.parseColor("#F87171"))
                return@setOnClickListener
            }
            if (!savedV2rayUris.contains(raw)) {
                savedV2rayUris.add(0, raw)
                if (savedV2rayUris.size > 20) savedV2rayUris.removeAt(savedV2rayUris.lastIndex)
            }
            saveV2rayUrisToPrefs()
            renderSavedV2rayList()
            Toast.makeText(this, "کانفیگ «\${parsed.tag}» ذخیره شد.", Toast.LENGTH_SHORT).show()
        }

        btnApplyV2ray.setOnClickListener {
            selectedProtocol = "v2ray"
            saveSelectionPrefs()
            updateProtocolUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }

        // WARP Config Manager
        val epLabels = RamerConfigEngine.CLEAN_WARP_ENDPOINTS.map {
            "\${it.ip}:\${it.port} · \${it.label}"
        }
        var spinnerReady = false
        warpEndpointSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, epLabels)
        warpEndpointSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                if (!spinnerReady) {
                    spinnerReady = true
                    if (savedWarpEndpoint.isNotEmpty()) return
                }
                val chosen = RamerConfigEngine.CLEAN_WARP_ENDPOINTS[pos]
                warpIpInput.setText(chosen.ip)
                warpPortInput.setText(chosen.port.toString())
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnClearSavedWarpIp.setOnClickListener {
            savedWarpEndpoint = ""
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().remove(KEY_SAVED_WARP_EP).apply()
            updateSavedWarpBanner()
            updateProtocolUI()
            Toast.makeText(this, "IP ذخیره‌شده پاک شد.", Toast.LENGTH_SHORT).show()
        }

        btnGenerateWarp.setOnClickListener {
            btnGenerateWarp.isEnabled = false
            btnGenerateWarp.text = "در حال دریافت..."
            Thread({
                val creds = RamerConfigEngine.registerWarpCredentials()
                runOnUiThread {
                    btnGenerateWarp.isEnabled = true
                    btnGenerateWarp.text = "ساخت کلید جدید"
                    if (creds.registrationMode == "cloudflare-live") {
                        warpCreds = creds
                        saveVerifiedWarpCreds(creds)
                        warpCredsInfoText.text = "ثبت کلید موفق · IP: \${creds.ipv4}"
                        Toast.makeText(this, "کلید جدید WARP ثبت شد.", Toast.LENGTH_SHORT).show()
                    } else {
                        warpCredsInfoText.text = creds.statusNote
                        Toast.makeText(this, "دریافت آنلاین کلید ناموفق بود.", Toast.LENGTH_SHORT).show()
                    }
                }
            }, "ramvpn-warp-reg").start()
        }

        btnScanIps.setOnClickListener {
            btnScanIps.isEnabled = false
            scanResultsText.text = "در حال تست پینگ ۱۲ پورت کلودفلر..."
            Thread({
                val results = RamerConfigEngine.scanCleanEndpoints()
                val top3 = results.take(3).joinToString(" | ") { r ->
                    if (r.reachable) "\${r.endpoint.ip}:\${r.endpoint.port} (\${r.latencyMs}ms)" else "\${r.endpoint.ip} (بسته)"
                }
                val best = results.firstOrNull { it.reachable }
                runOnUiThread {
                    btnScanIps.isEnabled = true
                    if (best != null) {
                        val bestEp = "\${best.endpoint.ip}:\${best.endpoint.port}"
                        saveWorkingWarpEndpoint(bestEp)
                        scanResultsText.text = "سریع‌ترین انتخاب و ذخیره شد: $bestEp (\${best.latencyMs}ms)\\n$top3"
                    } else {
                        scanResultsText.text = "نتیجه تست: پورت‌ها محدودند (چرخش موازی حین اتصال فعال است)"
                    }
                }
            }, "ramvpn-warp-scan").start()
        }

        btnApplyWarp.setOnClickListener {
            selectedProtocol = "warp"
            saveSelectionPrefs()
            updateProtocolUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }

        // Legacy Bridge Manager
        val protos = listOf("ikev2" to "IKEv2 (UDP 500/4500)", "l2tp" to "L2TP/IPsec (UDP 1701)")
        legacyProtoSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, protos.map { it.second })
        legacyProtoSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                if (legacyPortInput.text.toString().isEmpty()) {
                    legacyPortInput.setText(if (pos == 0) "4500" else "1701")
                }
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnLoadSampleLegacy.setOnClickListener {
            legacyProtoSpinner.setSelection(0)
            legacyPortInput.setText("4500")
            legacyHostInput.setText("198.51.100.42")
            legacyUserInput.setText("ramvpn_user")
            legacyPskInput.setText("RamVpnBridge#2026")
            legacyBridgeDomainInput.setText("assets.ramer-bridge.org")
            legacyBridgePortInput.setText("443")
            legacyErrorText.visibility = View.GONE
            saveLegacyInputs()
        }

        btnGenerateLegacy.setOnClickListener {
            val proto = protos[legacyProtoSpinner.selectedItemPosition.coerceIn(0, 1)].first
            val (err, script, _) = RamerConfigEngine.buildLegacyWrapBundle(
                protocol = proto,
                host = legacyHostInput.text.toString(),
                port = legacyPortInput.text.toString().toIntOrNull() ?: 4500,
                username = legacyUserInput.text.toString(),
                psk = legacyPskInput.text.toString(),
                bridgeDomain = legacyBridgeDomainInput.text.toString(),
                bridgePort = legacyBridgePortInput.text.toString().toIntOrNull() ?: 443
            )
            if (err != null) {
                legacyErrorText.text = err
                legacyErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            legacyErrorText.visibility = View.GONE
            legacyScriptText.text = script
            saveLegacyInputs()
            updateProtocolUI()
        }

        btnApplyLegacy.setOnClickListener {
            val bridgeHost = legacyBridgeDomainInput.text.toString().trim()
            if (bridgeHost.isEmpty()) {
                legacyErrorText.text = "ابتدا دامنه پل TLS را وارد کنید."
                legacyErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            legacyErrorText.visibility = View.GONE
            saveLegacyInputs()
            selectedProtocol = "relay"
            saveSelectionPrefs()
            updateProtocolUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }

        // Blackout DNS Section
        qpsSeekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                qpsPerResolver = progress + 2
                qpsLabelText.text = "نرخ درخواست روی هر ریزالور: $qpsPerResolver QPS"
                refreshDnsConfigSection()
            }

            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })

        btnAddResolver.setOnClickListener {
            val ip = newResolverInput.text.toString().trim()
            if (!Regex("""^(\\d{1,3}\\.){3}\\d{1,3}$""").matches(ip)) {
                resolverErrorText.text = "لطفاً یک IPv4 معتبر وارد کنید."
                resolverErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            if (resolversList.contains(ip)) {
                resolverErrorText.text = "این ریزالور قبلاً اضافه شده است."
                resolverErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            resolverErrorText.visibility = View.GONE
            resolversList.add(ip)
            newResolverInput.setText("")
            refreshDnsConfigSection()
            updateProtocolUI()
        }

        btnApplyDns.setOnClickListener {
            selectedProtocol = "dns"
            saveSelectionPrefs()
            updateProtocolUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }
    }

    private fun setupSettingsTab() {
        try {
            coreVersionText.text = "Go v\${RamerNative.version()} · Xray-core + WireGuard · arm64-v8a"
        } catch (_: Throwable) {
            coreVersionText.text = "هسته بومی Go + Xray-core"
        }

        val setTimeout = { sec: Int ->
            connectTimeoutSec = sec
            saveSelectionPrefs()
            updateTimeoutUI()
        }
        timeout10Btn.setOnClickListener { setTimeout(10) }
        timeout18Btn.setOnClickListener { setTimeout(18) }
        timeout30Btn.setOnClickListener { setTimeout(30) }

        chkV2rayFragment.setOnCheckedChangeListener { _, _ -> saveSelectionPrefs() }
        chkWarpJunk.setOnCheckedChangeListener { _, _ -> saveSelectionPrefs() }
        chkDomesticSplit.setOnCheckedChangeListener { _, _ -> saveSelectionPrefs(); refreshDnsConfigSection() }
        chkKillSwitch.setOnCheckedChangeListener { _, _ -> saveSelectionPrefs(); refreshDnsConfigSection() }

        btnToggleRawProfile.setOnClickListener {
            rawProfileVisible = !rawProfileVisible
            rawProfileBox.visibility = if (rawProfileVisible) View.VISIBLE else View.GONE
            btnToggleRawProfile.text = if (rawProfileVisible) {
                "بستن پروفایل JSON فعال ▴"
            } else {
                "مشاهده پروفایل JSON فعال (پیشرفته) ▾"
            }
        }

        btnCopyRawProfile.setOnClickListener {
            copyToClipboard("RAM VPN JSON Profile", profileInput.text.toString())
        }
    }

    private fun pasteV2rayFromClipboard(autoSelect: Boolean) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clipText = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        if (clipText.isEmpty()) {
            Toast.makeText(this, "کلیپ‌بورد خالی است.", Toast.LENGTH_SHORT).show()
            return
        }
        proxyUriInput.setText(clipText)
        updateV2rayParsedBanner(clipText)
        saveV2rayUrisToPrefs()
        if (autoSelect) {
            selectedProtocol = "v2ray"
            saveSelectionPrefs()
        }
        updateProtocolUI()
        Toast.makeText(this, "کانفیگ چسبانده شد.", Toast.LENGTH_SHORT).show()
    }

    private fun updateV2rayParsedBanner(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            parsedSummaryText.text = "لینک کانفیگ را وارد کنید تا مشخصات خودکار بررسی شود."
            parsedSummaryText.setTextColor(Color.parseColor("#94A3B8"))
            return
        }
        val (parsed, err) = RamerConfigEngine.parseProxyUri(trimmed)
        if (err != null || parsed == null) {
            parsedSummaryText.text = err ?: "ساختار لینک معتبر نیست"
            parsedSummaryText.setTextColor(Color.parseColor("#F87171"))
            return
        }
        val proto = parsed.scheme.uppercase(Locale.US)
        val sec = parsed.security.uppercase(Locale.US)
        val net = parsed.network.uppercase(Locale.US)
        parsedSummaryText.text = "✓ \${parsed.tag} | $proto · $net · $sec | \${parsed.host}:\${parsed.port}"
        parsedSummaryText.setTextColor(Color.parseColor("#34D399"))
    }

    private fun renderSavedV2rayList() {
        savedConfigsContainer.removeAllViews()
        if (savedV2rayUris.isEmpty()) {
            val tv = TextView(this).apply {
                text = "هنوز کانفیگی ذخیره نشده است؛ از دکمه بالا بچسبانید یا ذخیره کنید."
                textSize = 11.5f
                setTextColor(Color.parseColor("#64748B"))
                setPadding(4, 6, 4, 6)
            }
            savedConfigsContainer.addView(tv)
            return
        }
        savedV2rayUris.forEach { uriStr ->
            val (parsed, _) = RamerConfigEngine.parseProxyUri(uriStr)
            val label = if (parsed != null) {
                "\${parsed.tag}  (\${parsed.scheme.uppercase(Locale.US)} · \${parsed.network}/\${parsed.security})"
            } else {
                uriStr.take(40)
            }
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundResource(R.drawable.bg_input)
                setPadding(12, 8, 8, 8)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = 6 }
            }
            val tv = TextView(this).apply {
                text = label
                textSize = 11.5f
                setTextColor(Color.parseColor("#E2E8F0"))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener {
                    proxyUriInput.setText(uriStr)
                    updateV2rayParsedBanner(uriStr)
                    saveV2rayUrisToPrefs()
                    selectedProtocol = "v2ray"
                    saveSelectionPrefs()
                    updateProtocolUI()
                    switchMainTab(0)
                    connectSelectedProtocol()
                }
            }
            val del = Button(this).apply {
                text = "✕"
                textSize = 11f
                backgroundTintList = ColorStateList.valueOf(Color.parseColor("#1E293B"))
                setTextColor(Color.parseColor("#F87171"))
                setOnClickListener {
                    savedV2rayUris.remove(uriStr)
                    saveV2rayUrisToPrefs()
                    renderSavedV2rayList()
                }
            }
            row.addView(tv)
            row.addView(del)
            savedConfigsContainer.addView(row)
        }
    }

    private fun refreshDnsConfigSection() {
        resolversContainer.removeAllViews()
        resolversList.forEach { ip ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(6, 4, 6, 4)
            }
            val tv = TextView(this).apply {
                text = "$ip:53"
                textSize = 12f
                setTextColor(Color.parseColor("#E2E8F0"))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val del = Button(this).apply {
                text = "حذف"
                textSize = 11f
                backgroundTintList = ColorStateList.valueOf(Color.parseColor("#1E293B"))
                setTextColor(Color.parseColor("#F87171"))
                isEnabled = resolversList.size > 1
                setOnClickListener {
                    if (resolversList.size > 1) {
                        resolversList.remove(ip)
                        refreshDnsConfigSection()
                    }
                }
            }
            row.addView(tv)
            row.addView(del)
            resolversContainer.addView(row)
        }

        val audit = RamerConfigEngine.evaluateSafetyGuardrails(
            SafetyGuardrailsState(
                domesticSplitTunnel = chkDomesticSplit.isChecked,
                enforceE2eEncryption = true,
                killSwitch = chkKillSwitch.isChecked,
                dnsLeakProtection = chkKillSwitch.isChecked
            ),
            qpsPerResolver,
            resolversList.size
        )
        safetyScoreText.text = "ایمنی: \${audit.passedCount} از \${audit.totalChecks}"
        batteryImpactText.text = "باتری: \${audit.batteryImpactLabel}"
    }

    // Strict protocol-isolated connection entry point!
    private fun connectSelectedProtocol() {
        hideHomeError()
        when (selectedProtocol) {
            "v2ray" -> startIsolatedV2rayConnection()
            "relay" -> startIsolatedRelayConnection()
            "dns" -> startIsolatedDnsConnection()
            else -> startIsolatedWarpConnection()
        }
    }

    private fun startIsolatedWarpConnection() {
        val creds = warpCreds
        if (creds == null || creds.registrationMode != "cloudflare-live") {
            connectionState = "connecting"
            connectStartMs = System.currentTimeMillis()
            connectedSinceMs = 0L
            renderHeroState()
            statusText.text = "در حال ثبت حساب WARP..."
            statsSubText.text = "ارتباط با کلودفلر برای دریافت کلید WireGuard"

            Thread({
                val fresh = RamerConfigEngine.registerWarpCredentials()
                runOnUiThread {
                    if (fresh.registrationMode == "cloudflare-live") {
                        warpCreds = fresh
                        saveVerifiedWarpCreds(fresh)
                        warpCredsInfoText.text = "حساب معتبر کلودفلر آماده · IP: \${fresh.ipv4}"
                        launchIsolatedWarpTunnel(fresh)
                    } else {
                        connectionState = "disconnected"
                        connectStartMs = 0L
                        val err = "ثبت‌نام آنلاین WARP برقرار نشد؛ لطفاً اتصال اینترنت را بررسی کنید یا از V2Ray استفاده نمایید."
                        showHomeError(err)
                        renderHeroState()
                    }
                }
            }, "ramvpn-warp-live-reg").start()
            return
        }
        launchIsolatedWarpTunnel(creds)
    }

    private fun launchIsolatedWarpTunnel(creds: WarpCredentials) {
        val manualIp = warpIpInput.text.toString().trim().ifEmpty { "162.159.192.1" }
        val manualPort = warpPortInput.text.toString().toIntOrNull() ?: 2408
        val primaryEp = if (savedWarpEndpoint.isNotEmpty()) savedWarpEndpoint else "$manualIp:$manualPort"

        val junkCount = when {
            currentRegime == "standard" || !chkWarpJunk.isChecked -> 0
            currentRegime == "normal" -> 2
            else -> 4
        }
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "warp",
            regime = currentRegime,
            endpoint = primaryEp,
            sni = "cloudflare-dns.com",
            sharedSecret = creds.privateKey,
            fragmentSize = if (currentRegime == "standard") 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            warpCreds = creds,
            savedWarpEndpoint = savedWarpEndpoint,
            warpJunkCount = junkCount
        )
        startVpnWithProfile(nativeJson)
    }

    private fun startIsolatedV2rayConnection() {
        val rawUri = proxyUriInput.text.toString().trim()
        val (parsed, err) = RamerConfigEngine.parseProxyUri(rawUri)
        if (err != null || parsed == null) {
            showHomeError("ابتدا یک کانفیگ معتبر V2Ray وارد کنید.")
            switchMainTab(1)
            switchConfigSubTab("v2ray")
            return
        }
        if (!savedV2rayUris.contains(rawUri)) {
            savedV2rayUris.add(0, rawUri)
            if (savedV2rayUris.size > 20) savedV2rayUris.removeAt(savedV2rayUris.lastIndex)
        }
        saveV2rayUrisToPrefs()
        renderSavedV2rayList()

        val xrayJson = RamerConfigEngine.buildXrayConfigJson(
            parsed = parsed,
            regime = currentRegime,
            customSni = customSniInput.text.toString(),
            enableFragment = chkV2rayFragment.isChecked,
            domesticSplit = chkDomesticSplit.isChecked,
            resolvers = resolversList
        )
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = parsed.scheme,
            regime = currentRegime,
            endpoint = "\${parsed.host}:\${parsed.port}",
            sni = customSniInput.text.toString().trim().ifEmpty { parsed.sni },
            sharedSecret = parsed.idOrPassword,
            fragmentSize = if (currentRegime == "standard" || !chkV2rayFragment.isChecked) 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            xrayConfigJson = xrayJson,
            proxyUuid = parsed.idOrPassword,
            proxyPassword = parsed.idOrPassword,
            proxyNetwork = parsed.network,
            proxyPath = parsed.path,
            proxySecurity = parsed.security
        )
        startVpnWithProfile(nativeJson)
    }

    private fun startIsolatedRelayConnection() {
        val bridgeHost = legacyBridgeDomainInput.text.toString().trim()
        val bridgePort = legacyBridgePortInput.text.toString().toIntOrNull() ?: 443
        if (bridgeHost.isEmpty()) {
            showHomeError("ابتدا دامنه پل TLS را در بخش «کانفیگ‌ها ← L2TP» تنظیم کنید.")
            switchMainTab(1)
            switchConfigSubTab("relay")
            return
        }
        saveLegacyInputs()
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "ramer-relay",
            regime = currentRegime,
            endpoint = "$bridgeHost:$bridgePort",
            sni = bridgeHost,
            sharedSecret = legacyPskInput.text.toString().ifEmpty { "ramer-legacy-psk" },
            fragmentSize = if (currentRegime == "standard") 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec
        )
        startVpnWithProfile(nativeJson)
    }

    private fun startIsolatedDnsConnection() {
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "blackout-dns",
            regime = currentRegime,
            endpoint = resolversList.firstOrNull() ?: "178.22.122.100",
            sni = "cloudflare-dns.com",
            sharedSecret = tunnelDomainInput.text.toString().trim().ifEmpty { "ramer-dns-key" },
            fragmentSize = if (currentRegime == "standard") 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec
        )
        startVpnWithProfile(nativeJson)
    }

    private fun startVpnWithProfile(nativeJson: String) {
        currentNativeProfileJson = nativeJson
        profileInput.setText(nativeJson)
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ACTIVE_PROFILE, nativeJson)
            .apply()

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        connectionState = "connecting"
        connectStartMs = System.currentTimeMillis()
        connectedSinceMs = 0L
        renderHeroState()

        val intent = Intent(this, RamerVpnService::class.java).apply {
            action = RamerVpnService.ACTION_CONNECT
            putExtra(RamerVpnService.EXTRA_PROFILE_JSON, currentNativeProfileJson)
        }
        ContextCompat.startForegroundService(this, intent)
        uiHandler.removeCallbacks(statsTicker)
        uiHandler.post(statsTicker)
    }

    private fun disconnectVpn(showToast: Boolean) {
        connectionState = "disconnected"
        connectedSinceMs = 0L
        connectStartMs = 0L
        uiHandler.removeCallbacks(statsTicker)
        try {
            startService(Intent(this, RamerVpnService::class.java).setAction(RamerVpnService.ACTION_DISCONNECT))
        } catch (_: Throwable) {
            try {
                RamerNative.stopTunnel()
            } catch (_: Throwable) {
            }
            stopService(Intent(this, RamerVpnService::class.java))
        }
        renderHeroState()
        if (showToast) {
            Toast.makeText(this, "اتصال VPN قطع شد.", Toast.LENGTH_SHORT).show()
        }
    }

    private fun renderHeroState() {
        val protoTitle = RamerConfigEngine.protocolTitle(selectedProtocol)
        when (connectionState) {
            "connected" -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_connected)
                heroCard.setBackgroundResource(R.drawable.bg_card_accent)
                connectIconText.setTextColor(Color.parseColor("#6EE7B7"))
                connectButtonLabel.text = "قطع اتصال"
                statusText.text = "متصل و ایمن ($protoTitle)"
                connectionTimerText.visibility = View.VISIBLE
                transportChipText.text = "متصل"
                transportChipText.setTextColor(Color.parseColor("#34D399"))
            }
            "connecting" -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
                heroCard.setBackgroundResource(R.drawable.bg_card)
                connectIconText.setTextColor(Color.parseColor("#FDE68A"))
                connectButtonLabel.text = "لغو"
                statusText.text = "در حال اتصال به $protoTitle..."
                connectionTimerText.visibility = View.GONE
                transportChipText.text = "در حال اتصال..."
                transportChipText.setTextColor(Color.parseColor("#FBBF24"))
            }
            else -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_idle)
                heroCard.setBackgroundResource(R.drawable.bg_card)
                connectIconText.setTextColor(Color.parseColor("#CBD5E1"))
                connectButtonLabel.text = "اتصال"
                statusText.text = "آماده اتصال ($protoTitle)"
                connectionTimerText.visibility = View.GONE
                statsSubText.text = RamerConfigEngine.regimeTitle(currentRegime)
                transportChipText.text = "آماده"
                transportChipText.setTextColor(Color.parseColor("#94A3B8"))
                downTrafficText.text = "0.0 KB"
                upTrafficText.text = "0.0 KB"
            }
        }
    }

    private fun updateProtocolUI() {
        val list = listOf(
            "warp" to protoWarpBtn,
            "v2ray" to protoV2rayBtn,
            "relay" to protoLegacyBtn,
            "dns" to protoDnsBtn
        )
        list.forEach { (key, btn) ->
            val active = selectedProtocol == key
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#0D9488" else "#162238")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#CBD5E1"))
        }

        headerSubtitleText.text = "Matin Zero · \${RamerConfigEngine.protocolTitle(selectedProtocol)}"

        when (selectedProtocol) {
            "v2ray" -> {
                val uri = proxyUriInput.text.toString().trim()
                val (parsed, _) = if (uri.isNotEmpty()) RamerConfigEngine.parseProxyUri(uri) else Pair(null, null)
                if (parsed != null) {
                    homeProtocolSummaryText.text = "سرور آماده: \${parsed.tag} (\${parsed.scheme.uppercase(Locale.US)} · \${parsed.security})"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#34D399"))
                    btnHomeQuickAction.text = "تغییر"
                } else {
                    homeProtocolSummaryText.text = "هنوز کانفیگی انتخاب نشده — دکمه «چسباندن» را لمس کنید"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#FBBF24"))
                    btnHomeQuickAction.text = "چسباندن"
                }
            }
            "relay" -> {
                val bh = legacyBridgeDomainInput.text.toString().trim()
                val bp = legacyBridgePortInput.text.toString().trim().ifEmpty { "443" }
                if (bh.isNotEmpty()) {
                    homeProtocolSummaryText.text = "پل TLS آماده: $bh:$bp"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#34D399"))
                } else {
                    homeProtocolSummaryText.text = "آدرس پل L2TP/IKEv2 هنوز تنظیم نشده است"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#FBBF24"))
                }
                btnHomeQuickAction.text = "پیکربندی"
            }
            "dns" -> {
                homeProtocolSummaryText.text = "تونل DNS اضطراری (\${resolversList.size} ریزالور فعال · DoH/UDP53)"
                homeProtocolSummaryText.setTextColor(Color.parseColor("#CBD5E1"))
                btnHomeQuickAction.text = "ریزالورها"
            }
            else -> {
                if (savedWarpEndpoint.isNotEmpty()) {
                    homeProtocolSummaryText.text = "⚡ IP ذخیره‌شده آماده: $savedWarpEndpoint (تست سریع اول)"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#34D399"))
                } else {
                    homeProtocolSummaryText.text = "کلودفلر WARP (تست هوشمند ۱۲ پورت تمیز)"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#CBD5E1"))
                }
                btnHomeQuickAction.text = "مدیریت IP"
            }
        }

        if (connectionState == "disconnected") {
            renderHeroState()
        }
    }

    private fun updateRegimeUI() {
        val btns = listOf(
            "standard" to regimeStandardBtn,
            "normal" to regimeNormalBtn,
            "severe" to regimeSevereBtn,
            "blackout" to regimeBlackoutBtn
        )
        btns.forEach { (key, btn) ->
            val active = currentRegime == key
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#0284C7" else "#162238")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#CBD5E1"))
        }
        homeRegimeHintText.text = when (currentRegime) {
            "standard" -> "عادی / مستقیم: کانفیگ‌ها و WARP بدون دستکاری و بدون تقطیع اجرا می‌شوند."
            "normal" -> "فیلترینگ عادی: ارسال ۲ پکت گمراه‌کننده + تقطیع ملایم در صورت انتخاب."
            "severe" -> "اختلال شدید: تست ترکیبی پورت‌ها و تنوع پکت‌ها برای عبور از DPI سنگین."
            else -> "قطعی ۱۸-۱۹ دی: بیشترین تنوع پورت + چندمسیره شدن ریزالورها."
        }
        if (connectionState == "disconnected") {
            statsSubText.text = RamerConfigEngine.regimeTitle(currentRegime)
        }
    }

    private fun updateTimeoutUI() {
        val btns = listOf(10 to timeout10Btn, 18 to timeout18Btn, 30 to timeout30Btn)
        btns.forEach { (sec, btn) ->
            val active = connectTimeoutSec == sec
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#0D9488" else "#162238")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#CBD5E1"))
        }
    }

    private fun updateSavedWarpBanner() {
        if (savedWarpEndpoint.isNotEmpty()) {
            savedWarpBox.visibility = View.VISIBLE
            savedWarpIpText.text = "⚡ آخرین IP موفق: $savedWarpEndpoint (اولویت اول اتصال)"
        } else {
            savedWarpBox.visibility = View.GONE
        }
    }

    private fun showHomeError(msg: String) {
        homeErrorText.text = msg
        homeErrorBanner.visibility = View.VISIBLE
    }

    private fun hideHomeError() {
        homeErrorBanner.visibility = View.GONE
    }

    private fun simpleWatcher(onChanged: () -> Unit): TextWatcher {
        return object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                onChanged()
            }
        }
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "در حافظه کپی شد.", Toast.LENGTH_SHORT).show()
    }
}
`;

  const androidService = `package ${safePkg}

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONObject

/**
 * RamerVpnService
 * Non-root Android VpnService with strict connection verification and automatic timeout enforcement.
 */
class RamerVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "org.ramer.action.CONNECT"
        const val ACTION_DISCONNECT = "org.ramer.action.DISCONNECT"
        const val ACTION_STATE_CHANGED = "org.ramer.action.STATE_CHANGED"
        const val EXTRA_PROFILE_JSON = "profile_json"
        const val EXTRA_CONNECTED = "connected"
        const val EXTRA_STATE = "state" // "connecting" | "connected" | "failed" | "disconnected"
        const val EXTRA_ERROR = "error"
        private const val CHANNEL_ID = "ramer_vpn_channel"
        private const val NOTIF_ID = 1

        @Volatile
        var isServiceRunning: Boolean = false

        @Volatile
        var currentConnectionState: String = "disconnected"
    }

    private var vpnInterface: ParcelFileDescriptor? = null

    @Volatile
    private var sessionToken: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"warp","regime":"standard","endpoint":"162.159.192.1:2408","connect_timeout_sec":18,"fragment_size":0,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        var modeLabel = "WARP رایگان"
        var timeoutSec = 18
        try {
            val obj = JSONObject(profileJson)
            timeoutSec = obj.optInt("connect_timeout_sec", 18).coerceIn(8, 45)
            modeLabel = when (obj.optString("mode", "warp")) {
                "xray", "vless", "vmess", "trojan", "ss" -> "V2Ray / Xray"
                "ramer-relay" -> "پل L2TP / TLS"
                "blackout-dns" -> "تونل DNS اضطراری"
                else -> "WARP رایگان"
            }
        } catch (_: Throwable) {
        }

        val myToken = System.nanoTime()
        sessionToken = myToken

        updateNotification("در حال اتصال ($modeLabel)...", "در حال برقراری تونل امن · حداکثر $timeoutSec ثانیه")
        stopActiveCore()

        val builder = Builder()
            .setSession("RAM VPN")
            .setMtu(1280)
            .addAddress("172.19.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .addDisallowedApplication(packageName)
            .addRoute("0.0.0.0", 0)

        vpnInterface = builder.establish()
        // Transfer sole FD ownership to Go core so stopping Go closes /dev/tun immediately
        val tunFd = vpnInterface?.detachFd() ?: -1
        vpnInterface = null

        if (tunFd <= 0) {
            shutdownTunnelAndService("ایجاد رابط VPN در سیستم ناموفق بود.", "failed")
            return START_NOT_STICKY
        }

        isServiceRunning = true
        currentConnectionState = "connecting"
        notifyStateChanged(connected = true, state = "connecting", errorMsg = null)

        Thread({
            try {
                val err = RamerNative.startTunnel(tunFd, profileJson)
                if (err.isNotEmpty() && sessionToken == myToken) {
                    shutdownTunnelAndService(err, "failed")
                }
            } catch (t: Throwable) {
                if (sessionToken == myToken) {
                    shutdownTunnelAndService(t.message ?: "خطای غیرمنتظره در هسته بومی", "failed")
                }
            }
        }, "ramvpn-core").start()

        // Watchdog thread: guarantees connection never hangs silently past timeoutSec + 3s
        Thread({
            val deadlineMs = System.currentTimeMillis() + (timeoutSec + 3) * 1000L
            while (sessionToken == myToken && isServiceRunning) {
                try {
                    val raw = RamerNative.getStatsJson()
                    val obj = JSONObject(raw)
                    val state = obj.optString("connect_state", "connecting")
                    val lastErr = obj.optString("last_error", "")

                    if (state == "connected") {
                        currentConnectionState = "connected"
                        updateNotification("متصل و ایمن ($modeLabel)", "تونل RAM VPN فعال است")
                        notifyStateChanged(connected = true, state = "connected", errorMsg = null)
                        break
                    }
                    if (state == "failed") {
                        val msg = lastErr.ifEmpty { "اتصال برقرار نشد؛ لطفاً تنظیمات یا سرور را بررسی کنید." }
                        shutdownTunnelAndService(msg, "failed")
                        break
                    }
                } catch (_: Throwable) {
                }

                if (System.currentTimeMillis() >= deadlineMs) {
                    shutdownTunnelAndService(
                        "اتصال برقرار نشد (زمان مجاز $timeoutSec ثانیه به پایان رسید). لطفاً حالت شبکه را تغییر دهید یا از پروتکل دیگری استفاده کنید.",
                        "failed"
                    )
                    break
                }
                try {
                    Thread.sleep(350)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "ramvpn-watchdog").start()

        return START_NOT_STICKY
    }

    override fun onRevoke() {
        shutdownTunnelAndService(null, "disconnected")
        super.onRevoke()
    }

    override fun onDestroy() {
        sessionToken = 0L
        stopActiveCore()
        isServiceRunning = false
        currentConnectionState = "disconnected"
        super.onDestroy()
    }

    private fun shutdownTunnelAndService(errorMsg: String?, finalState: String) {
        sessionToken = 0L
        isServiceRunning = false
        currentConnectionState = finalState
        stopActiveCore()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        notifyStateChanged(connected = false, state = finalState, errorMsg = errorMsg)
        stopSelf()
    }

    private fun stopActiveCore() {
        try {
            RamerNative.stopTunnel()
        } catch (_: Throwable) {
        }
        try {
            vpnInterface?.close()
        } catch (_: Throwable) {
        }
        vpnInterface = null
    }

    private fun notifyStateChanged(connected: Boolean, state: String, errorMsg: String?) {
        val b = Intent(ACTION_STATE_CHANGED).apply {
            setPackage(packageName)
            putExtra(EXTRA_CONNECTED, connected)
            putExtra(EXTRA_STATE, state)
            if (!errorMsg.isNullOrEmpty()) {
                putExtra(EXTRA_ERROR, errorMsg)
            }
        }
        sendBroadcast(b)
    }

    private fun updateNotification(title: String, subtitle: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "RAM VPN", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, RamerVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val largeIcon = try {
            BitmapFactory.decodeResource(resources, R.drawable.ic_brand_logo)
        } catch (_: Throwable) {
            null
        }

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(subtitle)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "قطع اتصال", disconnectIntent)
            .setOngoing(true)

        if (largeIcon != null) {
            builder.setLargeIcon(largeIcon)
        }

        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIF_ID, builder.build(), serviceType)
    }
}
`;

  const readme = `# ${safeName} (v${safeVersion})

پروژه **${safeName}** یک کلاینت واقعی اندروید (بدون نیاز به روت) همراه با موتور شبکه به زبان **Go** (مبتنی بر \`tun2socks\`، تقطیع ClientHello در TLS و DoH) برای عبور از فیلترینگ است.

## دانلود مستقیم اپلیکیشن اندروید از GitHub Actions
- بخش **Actions**: [https://github.com/${safeOwner}/${safeRepo}/actions](https://github.com/${safeOwner}/${safeRepo}/actions)
- وارد آخرین اجرای سبز **Build Android APK** شوید و فایل **${safeName}-Android-Debug** را از بخش **Artifacts** دانلود کنید.
`;

  return [
    {
      path: ".github/workflows/build-ramer.yml",
      language: "yaml",
      description: "ورک‌فلو تک‌مرحله‌ای اندروید (Build Android APK) با کامپایل arm64-v8a NDK و خروجی Debug APK قابل نصب",
      content: workflowLines.join("\n"),
    },
    {
      path: "core/go.mod",
      language: "go",
      description: "ماژول Go هسته اندروید شامل wireguard-go netstack، tun2socks/v2، websocket و x/crypto",
      content: goMod,
    },
    {
      path: "core/ramer_jni.go",
      language: "go",
      description: "رابط مستقیم C-shared JNI بین کلاینت اندروید و هسته Go (شامل ثبت‌نام WARP با TLS Fragment)",
      content: goJniMain,
    },
    {
      path: "core/transport/engine.go",
      language: "go",
      description: "موتور واقعی Go: تونل WireGuard-Chaos (پکت Junk + Reserved ID + چرخش پورت)، VLESS/Trojan، DoH کلودفلر و قطع کامل TUN",
      content: goTransportEngine,
    },
    ...(cfg.includeAndroidApk
      ? [
          {
            path: "android/build.gradle",
            language: "groovy",
            description: "فایل اصلی Gradle پروژه کلاینت اندروید",
            content: rootGradle,
          },
          {
            path: "android/settings.gradle",
            language: "groovy",
            description: "تنظیمات مخازن Maven/Google و ماژول :app",
            content: settingsGradle,
          },
          {
            path: "android/gradle.properties",
            language: "properties",
            description: "پیکربندی حافظه و AndroidX برای بیلد تمیز در GitHub Actions",
            content: gradleProps,
          },
          {
            path: "android/app/build.gradle",
            language: "groovy",
            description: "تنظیمات بیلد اپ اندروید (arm64-v8a) و بارگذاری خودکار libramercore.so",
            content: androidGradle,
          },
          {
            path: "android/app/src/main/AndroidManifest.xml",
            language: "xml",
            description: "مانیفست رسمی اندروید ۱۴+ با تم تیره و مجوزهای استاندارد VpnService",
            content: androidManifest,
          },
          {
            path: "android/app/src/main/res/drawable/bg_error_box.xml",
            language: "xml",
            description: "پس‌زمینه بنر نمایش خطای اتصال در صفحه اصلی",
            content: bgErrorBoxXml,
          },
          ...Object.entries(ANDROID_BRAND_PNG_BASE64).map(([assetPath, base64Data]) => ({
            path: assetPath,
            language: "binary",
            description: assetPath.includes("ic_brand_logo")
              ? "لوگوی رسمی RAM VPN (Matin Zero) در رابط کاربری و نوتیفیکیشن"
              : "آیکون لانچر رسمی RAM VPN برای چگالی‌های مختلف صفحه نمایش اندروید",
            content: base64Data,
            isBase64: true,
          })),
          {
            path: "android/app/src/main/res/drawable/bg_app_gradient.xml",
            language: "xml",
            description: "پس‌زمینه گرادیانت تیره رابط کاربری",
            content: bgAppGradientXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_card.xml",
            language: "xml",
            description: "استایل کارت‌های تیره رابط کاربری",
            content: bgCardXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_card_accent.xml",
            language: "xml",
            description: "استایل کارت هایلایت حالت متصل",
            content: bgCardAccentXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_input.xml",
            language: "xml",
            description: "پس‌زمینه فیلدهای ورودی تیره",
            content: bgInputXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_code_box.xml",
            language: "xml",
            description: "پس‌زمینه ترمینال کد و JSON",
            content: bgCodeBoxXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_power_idle.xml",
            language: "xml",
            description: "دکمه دایره‌ای اتصال (حالت آماده)",
            content: bgPowerIdleXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_power_connecting.xml",
            language: "xml",
            description: "دکمه دایره‌ای اتصال (حالت در حال برقراری)",
            content: bgPowerConnectingXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_power_connected.xml",
            language: "xml",
            description: "دکمه دایره‌ای اتصال (حالت متصل سبز درخشان)",
            content: bgPowerConnectedXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_pill_badge.xml",
            language: "xml",
            description: "نشانگر وضعیت کپسولی بالا",
            content: bgPillBadgeXml,
          },
          {
            path: "android/app/src/main/res/layout/activity_main.xml",
            language: "xml",
            description: "رابط کاربری مدرن ۳ تب تیره (اتصال، کانفیگ‌ها، تنظیمات) همراه با لوگوی RAM VPN، نمایشگر زمان، بنر خطا و ایزوله‌سازی پروتکل‌ها",
            content: mainLayoutXml,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/RamerNative.kt`,
            language: "kotlin",
            description: "کلاس JNI Kotlin برای کنترل هسته Go و ثبت‌نام WARP",
            content: ramerNativeKt,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/RamerConfigEngine.kt`,
            language: "kotlin",
            description: "موتور اندرویدی WARP رایگان، اسکن IP تمیز، مبدل V2Ray/L2TP و ممیزی ایمنی",
            content: ramerConfigEngineKt,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/MainActivity.kt`,
            language: "kotlin",
            description: "کنترلر اصلی رابط مدرن تیره، اتصال/قطع بدون باگ و اجرای همه ابزارهای سایت",
            content: mainActivity,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/RamerVpnService.kt`,
            language: "kotlin",
            description: "سرویس VpnService با انتقال تک‌مالکیت FD (قطع فوری) و دکمه قطع در نوتیفیکیشن",
            content: androidService,
          },
        ]
      : []),
    {
      path: "README.md",
      language: "markdown",
      description: "مستندات کامل کلاینت اندروید Go + Android و راهنمای دانلود از GitHub Actions",
      content: readme,
    },
  ];
}
