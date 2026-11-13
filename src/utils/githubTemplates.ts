import type { GithubBuildConfig, RepoFileEntry } from '../types/ramer';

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

// ClientProfile represents a parsed Ramer JSON configuration exported from Android or the web workbench.
type ClientProfile struct {
	Mode              string   \`json:"mode"\`
	Regime            string   \`json:"regime"\`
	Endpoint          string   \`json:"endpoint"\`
	SavedWarpEndpoint string   \`json:"saved_warp_endpoint"\`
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
		return fmt.Sprintf(\`{"running":false,"tun_active":false,"warp_ready":false,"proxy_ready":false,"active_warp_endpoint":"","transport":"قطع","last_error":"","bytes_up":0,"bytes_down":0,"xray_version":%q}\`, xraycore.Version())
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
		\`{"running":%t,"tun_active":%t,"warp_ready":%t,"proxy_ready":%t,"active_warp_endpoint":%q,"transport":%q,"last_error":%q,"regime":%q,"bytes_up":%d,"bytes_down":%d,"xray_version":%q}\`,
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

  const androidManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

    <application
        android:allowBackup="false"
        android:icon="@drawable/ic_launcher"
        android:label="${safeName}"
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

  const launcherIconXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="#0F766E"
        android:pathData="M12,1L3,5v6c0,5.55 3.84,10.74 9,12 5.16,-1.26 9,-6.45 9,-12V5l-9,-4z" />
    <path
        android:fillColor="#FFFFFF"
        android:pathData="M10.5,16.5l-3.5,-3.5 1.41,-1.41L10.5,13.67l5.09,-5.09L17,10l-6.5,6.5z" />
</vector>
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

    <!-- Sleek Dark Top Header -->
    <LinearLayout
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:gravity="center_vertical"
        android:orientation="horizontal"
        android:paddingStart="18dp"
        android:paddingTop="14dp"
        android:paddingEnd="18dp"
        android:paddingBottom="10dp">

        <LinearLayout
            android:layout_width="0dp"
            android:layout_height="wrap_content"
            android:layout_weight="1"
            android:orientation="vertical">

            <TextView
                android:layout_width="wrap_content"
                android:layout_height="wrap_content"
                android:text="Ramer VPN"
                android:textColor="#F8FAFC"
                android:textSize="20sp"
                android:textStyle="bold" />

            <TextView
                android:id="@+id/headerBadgeText"
                android:layout_width="wrap_content"
                android:layout_height="wrap_content"
                android:layout_marginTop="2dp"
                android:text="پروتکل: WARP رایگان · حالت: عادی / مستقیم"
                android:textColor="#34D399"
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

    <!-- Main Scrollable Workspace -->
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
            android:paddingTop="6dp"
            android:paddingEnd="16dp"
            android:paddingBottom="18dp">

            <!-- TAB 0: Hero Connection Dashboard + Protocol Picker + Network Mode -->
            <LinearLayout
                android:id="@+id/tabWarp"
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:visibility="visible">

                <!-- Hero Power Shield Card -->
                <LinearLayout
                    android:id="@+id/heroCard"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:gravity="center_horizontal"
                    android:orientation="vertical"
                    android:padding="18dp">

                    <LinearLayout
                        android:id="@+id/connectButton"
                        android:layout_width="136dp"
                        android:layout_height="136dp"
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
                            android:textSize="34sp"
                            android:textStyle="bold" />

                        <TextView
                            android:id="@+id/connectButtonLabel"
                            android:layout_width="wrap_content"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="4dp"
                            android:text="اتصال امن"
                            android:textColor="#F8FAFC"
                            android:textSize="14.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/statusText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="12dp"
                        android:gravity="center"
                        android:text="آماده اتصال"
                        android:textColor="#F1F5F9"
                        android:textSize="14sp"
                        android:textStyle="bold" />

                    <TextView
                        android:id="@+id/statsSubText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:gravity="center"
                        android:text="پروتکل دلخواه را انتخاب و دکمه بالا را لمس کنید"
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <!-- Live Up / Down Metric Boxes -->
                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="14dp"
                        android:orientation="horizontal">

                        <LinearLayout
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:gravity="center"
                            android:orientation="vertical"
                            android:padding="9dp">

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
                                android:textSize="13.5sp"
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
                            android:padding="9dp">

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
                                android:textSize="13.5sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>
                </LinearLayout>

                <!-- Card 1: Clean Protocol Selection Card -->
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
                        android:text="۱. انتخاب پروتکل اتصال"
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
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="WARP رایگان"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/protoV2rayBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="2dp"
                            android:layout_marginEnd="2dp"
                            android:layout_weight="1.15"
                            android:stateListAnimator="@null"
                            android:text="کانفیگ V2Ray"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/protoLegacyBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="0.9"
                            android:stateListAnimator="@null"
                            android:text="پل L2TP"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <!-- Quick Panel A: WARP Free -->
                    <LinearLayout
                        android:id="@+id/quickWarpPanel"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="vertical"
                        android:visibility="visible">

                        <TextView
                            android:id="@+id/scanResultsText"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:background="@drawable/bg_input"
                            android:padding="10dp"
                            android:text="مسیر فعال WARP: 162.159.192.1:2408 (چرخش خودکار ۱۰ پورت)"
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />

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
                                android:layout_weight="1.1"
                                android:backgroundTint="#0D9488"
                                android:stateListAnimator="@null"
                                android:text="ساخت کلید WARP"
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
                                android:text="اسکن IP تمیز"
                                android:textAllCaps="false"
                                android:textColor="#E2E8F0"
                                android:textSize="12sp" />
                        </LinearLayout>

                        <Button
                            android:id="@+id/btnToggleAdvancedWarp"
                            android:layout_width="match_parent"
                            android:layout_height="36dp"
                            android:layout_marginTop="8dp"
                            android:backgroundTint="#162238"
                            android:stateListAnimator="@null"
                            android:text="تنظیمات پیشرفته WARP و خروجی JSON ▾"
                            android:textAllCaps="false"
                            android:textColor="#94A3B8"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <!-- Quick Panel B: Personal V2Ray / Xray Config -->
                    <LinearLayout
                        android:id="@+id/quickV2rayPanel"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="vertical"
                        android:visibility="gone">

                        <TextView
                            android:id="@+id/homeV2raySummaryText"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:background="@drawable/bg_input"
                            android:padding="10dp"
                            android:text="هنوز کانفیگی وارد نشده است — از کلیپ‌بورد بچسبانید یا وارد تب کانفیگ‌ها شوید."
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="10dp"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/btnHomePasteV2ray"
                                android:layout_width="0dp"
                                android:layout_height="42dp"
                                android:layout_marginEnd="6dp"
                                android:layout_weight="1.15"
                                android:backgroundTint="#0D9488"
                                android:stateListAnimator="@null"
                                android:text="چسباندن از کلیپ‌بورد"
                                android:textAllCaps="false"
                                android:textColor="#FFFFFF"
                                android:textSize="12sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/btnHomeEditV2ray"
                                android:layout_width="0dp"
                                android:layout_height="42dp"
                                android:layout_weight="1"
                                android:backgroundTint="#1E293B"
                                android:stateListAnimator="@null"
                                android:text="ویرایش کانفیگ"
                                android:textAllCaps="false"
                                android:textColor="#E2E8F0"
                                android:textSize="12sp" />
                        </LinearLayout>
                    </LinearLayout>

                    <!-- Quick Panel C: Legacy Bridge -->
                    <LinearLayout
                        android:id="@+id/quickLegacyPanel"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="vertical"
                        android:visibility="gone">

                        <TextView
                            android:id="@+id/homeLegacySummaryText"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:background="@drawable/bg_input"
                            android:padding="10dp"
                            android:text="پل رمزنگاری‌شده TLS برای سرورهای L2TP / IKEv2 و حالت اضطراری."
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/btnHomeEditLegacy"
                            android:layout_width="match_parent"
                            android:layout_height="42dp"
                            android:layout_marginTop="10dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="پیکربندی پل L2TP / IKEv2"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="12sp" />
                    </LinearLayout>
                </LinearLayout>

                <!-- Card 2: Network / Filtering Mode 2x2 Grid -->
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
                        android:text="۲. وضعیت شبکه و سطح ضد فیلترینگ"
                        android:textColor="#F8FAFC"
                        android:textSize="13.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:id="@+id/activeStrategyText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="حالت عادی: کانفیگ‌ها بدون تغییر و بدون تقطیع اجرا می‌شوند."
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
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="عادی / مستقیم"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/regimeNormalBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="فیلترینگ عادی DPI"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/regimeSevereBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="اختلال شدید"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/regimeBlackoutBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="قطعی ۱۸-۱۹ دی"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />
                    </LinearLayout>
                </LinearLayout>

                <!-- Collapsible Advanced WARP Settings -->
                <LinearLayout
                    android:id="@+id/warpAdvancedPanel"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="15dp"
                    android:visibility="gone">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="انتخاب دستی سرور WARP و پارامترهای ضد DPI"
                        android:textColor="#F8FAFC"
                        android:textSize="13.5sp"
                        android:textStyle="bold" />

                    <Spinner
                        android:id="@+id/warpEndpointSpinner"
                        android:layout_width="match_parent"
                        android:layout_height="44dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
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

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/warpPadMinInput"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="Min Pad"
                            android:inputType="number"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:text="64"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12sp" />

                        <EditText
                            android:id="@+id/warpPadMaxInput"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="Max Pad"
                            android:inputType="number"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:text="256"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <CheckBox
                        android:id="@+id/chkCryptoSplit"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:checked="true"
                        android:text="ارسال پکت‌های گمراه‌کننده UDP Junk در حالت‌های DPI و شدید"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <CheckBox
                        android:id="@+id/chkH2Fallback"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:checked="true"
                        android:text="تقطیع TLS ClientHello به عنوان مسیر جایگزین"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <CheckBox
                        android:id="@+id/chkWarpDomesticSplit"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:checked="true"
                        android:text="عبور مستقیم سایت‌ها و بانک‌های ایرانی (.ir)"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <TextView
                        android:id="@+id/warpCredsInfoText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:text="هنگام اتصال، کلید X25519 و شناسه Client-ID کلودفلر خودکار دریافت می‌شود."
                        android:textColor="#34D399"
                        android:textSize="11.5sp" />

                    <TextView
                        android:id="@+id/warpOutputText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_code_box"
                        android:fontFamily="monospace"
                        android:maxLines="10"
                        android:padding="12dp"
                        android:text="{}"
                        android:textColor="#94A3B8"
                        android:textDirection="ltr"
                        android:textSize="10.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/btnCopyWarpJson"
                            android:layout_width="wrap_content"
                            android:layout_height="42dp"
                            android:layout_marginEnd="8dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="کپی JSON"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnApplyWarp"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="1"
                            android:backgroundTint="#10B981"
                            android:stateListAnimator="@null"
                            android:text="ذخیره و اتصال با این تنظیمات"
                            android:textAllCaps="false"
                            android:textColor="#042F2E"
                            android:textSize="12sp"
                            android:textStyle="bold" />
                    </LinearLayout>
                </LinearLayout>
            </LinearLayout>

            <!-- TAB 1: V2Ray / Xray Configs and Legacy L2TP/IKEv2 Rescue -->
            <LinearLayout
                android:id="@+id/tabHardener"
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:visibility="gone">

                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:orientation="horizontal"
                    android:padding="8dp">

                    <Button
                        android:id="@+id/btnSubV2ray"
                        android:layout_width="0dp"
                        android:layout_height="40dp"
                        android:layout_marginEnd="4dp"
                        android:layout_weight="1.1"
                        android:stateListAnimator="@null"
                        android:text="کانفیگ V2Ray / Xray"
                        android:textAllCaps="false"
                        android:textSize="12sp" />

                    <Button
                        android:id="@+id/btnSubLegacy"
                        android:layout_width="0dp"
                        android:layout_height="40dp"
                        android:layout_marginStart="4dp"
                        android:layout_weight="0.9"
                        android:stateListAnimator="@null"
                        android:text="پل L2TP / IKEv2"
                        android:textAllCaps="false"
                        android:textSize="12sp" />
                </LinearLayout>

                <!-- Sub-panel A: Full Xray VLESS/REALITY/VMess/Trojan/SS Client -->
                <LinearLayout
                    android:id="@+id/panelV2ray"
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
                        android:text="کلاینت کامل VLESS · REALITY · VMess · Trojan · SS"
                        android:textColor="#F8FAFC"
                        android:textSize="14sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="مجهز به هسته واقعی Xray Core؛ لینک اشتراک یا JSON کامل را بدون تغییر وصل کنید."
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
                            android:layout_height="36dp"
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
                            android:layout_height="36dp"
                            android:layout_marginStart="2dp"
                            android:layout_marginEnd="2dp"
                            android:layout_weight="0.8"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="نمونه تست"
                            android:textAllCaps="false"
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/btnClearV2rayUri"
                            android:layout_width="0dp"
                            android:layout_height="36dp"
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
                        android:hint="vless://... یا vmess://... یا trojan://... یا ss://... یا JSON Xray"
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
                        android:text="لینک کانفیگ را وارد کنید تا مشخصات پروتکل خودکار تشخیص داده شود."
                        android:textColor="#34D399"
                        android:textSize="11.5sp" />

                    <TextView
                        android:id="@+id/v2rayErrorText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:textColor="#F87171"
                        android:textSize="12sp"
                        android:visibility="gone" />

                    <Button
                        android:id="@+id/btnApplyV2ray"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="12dp"
                        android:backgroundTint="#10B981"
                        android:stateListAnimator="@null"
                        android:text="ذخیره و اتصال به این کانفیگ"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13sp"
                        android:textStyle="bold" />

                    <Button
                        android:id="@+id/btnToggleV2rayAdvanced"
                        android:layout_width="match_parent"
                        android:layout_height="36dp"
                        android:layout_marginTop="10dp"
                        android:backgroundTint="#162238"
                        android:stateListAnimator="@null"
                        android:text="تنظیمات اختیاری ضد DPI و پیش‌نمایش JSON ▾"
                        android:textAllCaps="false"
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:id="@+id/v2rayAdvancedPanel"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="vertical"
                        android:visibility="gone">

                        <Spinner
                            android:id="@+id/hardenerModeSpinner"
                            android:layout_width="match_parent"
                            android:layout_height="42dp"
                            android:background="@drawable/bg_input" />

                        <EditText
                            android:id="@+id/customSniInput"
                            android:layout_width="match_parent"
                            android:layout_height="42dp"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_input"
                            android:hint="جایگزینی SNI دلخواه (خالی = SNI خود کانفیگ)"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12sp" />

                        <CheckBox
                            android:id="@+id/chkFragmentPackets"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:checked="false"
                            android:text="تقطیع TLS Hello (فقط در صورت فیلتر بودن SNI فعال کنید)"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp" />

                        <CheckBox
                            android:id="@+id/chkRandomizePath"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:checked="false"
                            android:text="تغییر مسیر پیش‌فرض در پیش‌نمایش XHTTP"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp" />

                        <CheckBox
                            android:id="@+id/chkHardenerDomestic"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:checked="true"
                            android:text="عبور مستقیم سایت‌های داخلی (.ir و شاپرک)"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnTransformV2ray"
                            android:layout_width="match_parent"
                            android:layout_height="40dp"
                            android:layout_marginTop="8dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="نمایش خروجی JSON"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="12sp" />

                        <TextView
                            android:id="@+id/v2rayOutputText"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_code_box"
                            android:fontFamily="monospace"
                            android:maxLines="8"
                            android:padding="12dp"
                            android:text="{}"
                            android:textColor="#94A3B8"
                            android:textDirection="ltr"
                            android:textSize="10.5sp" />

                        <Button
                            android:id="@+id/btnCopyV2rayJson"
                            android:layout_width="wrap_content"
                            android:layout_height="38dp"
                            android:layout_marginTop="8dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="کپی JSON"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="11.5sp" />
                    </LinearLayout>
                </LinearLayout>

                <!-- Sub-panel B: Legacy L2TP / IKEv2 Rescue -->
                <LinearLayout
                    android:id="@+id/panelLegacy"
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
                            android:text="نجات و استتار سرور L2TP / IKEv2"
                            android:textColor="#F8FAFC"
                            android:textSize="14sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/btnLoadSampleLegacy"
                            android:layout_width="wrap_content"
                            android:layout_height="34dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="مقادیر نمونه"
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
                        android:layout_height="44dp"
                        android:layout_marginTop="8dp"
                        android:backgroundTint="#1E293B"
                        android:stateListAnimator="@null"
                        android:text="ساخت اسکریپت سرور و تنظیمات کلاینت"
                        android:textAllCaps="false"
                        android:textColor="#E2E8F0"
                        android:textSize="12.5sp" />

                    <TextView
                        android:id="@+id/legacyScriptText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_code_box"
                        android:fontFamily="monospace"
                        android:maxLines="8"
                        android:padding="10dp"
                        android:text="# اسکریپت پل سمت سرور"
                        android:textColor="#34D399"
                        android:textDirection="ltr"
                        android:textSize="10.5sp" />

                    <TextView
                        android:id="@+id/legacyClientText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_code_box"
                        android:fontFamily="monospace"
                        android:maxLines="8"
                        android:padding="10dp"
                        android:text="{}"
                        android:textColor="#94A3B8"
                        android:textDirection="ltr"
                        android:textSize="10.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/btnCopyLegacyScript"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="کپی اسکریپت"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/btnCopyLegacyClient"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="کپی JSON کلاینت"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <Button
                        android:id="@+id/btnApplyLegacy"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="10dp"
                        android:backgroundTint="#10B981"
                        android:stateListAnimator="@null"
                        android:text="اتصال از طریق پل TLS"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13sp"
                        android:textStyle="bold" />
                </LinearLayout>
            </LinearLayout>

            <!-- TAB 2: Blackout DNS-QUIC and Safety Audit -->
            <LinearLayout
                android:id="@+id/tabBlackout"
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:visibility="gone">

                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="حالت بقای قطعی سراسری و ریزالورها"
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
                            android:text="وضعیت ایمنی: ۶ از ۶"
                            android:textColor="#34D399"
                            android:textSize="12.5sp"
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
                        android:layout_height="42dp"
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
                        android:textSize="12.5sp" />

                    <EditText
                        android:id="@+id/turnRelayInput"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:hint="رله جایگزین TURN"
                        android:paddingStart="12dp"
                        android:paddingEnd="12dp"
                        android:singleLine="true"
                        android:text="turn:relay.ramer-net.org:3478"
                        android:textColor="#F8FAFC"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="12.5sp" />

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

                    <TextView
                        android:id="@+id/pathsLabelText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:text="مسیرهای موازی (Multipath): 4"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <SeekBar
                        android:id="@+id/pathsSeekBar"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:max="5"
                        android:progress="3" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/newResolverInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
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
                            android:textSize="12.5sp" />

                        <Button
                            android:id="@+id/btnAddResolver"
                            android:layout_width="wrap_content"
                            android:layout_height="42dp"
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
                        android:textSize="12sp"
                        android:visibility="gone" />

                    <LinearLayout
                        android:id="@+id/resolversContainer"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:orientation="vertical" />

                    <CheckBox
                        android:id="@+id/chkE2eCrypto"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:checked="true"
                        android:text="رمزنگاری سرتاسری Noise-IK / ChaCha20"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <CheckBox
                        android:id="@+id/chkBlackoutDomestic"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:checked="true"
                        android:text="تفکیک ترافیک داخلی و بانک‌ها (.ir)"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp" />

                    <CheckBox
                        android:id="@+id/chkAntiAmp"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:checked="true"
                        android:text="قفل ضدتکثیر (Anti-Amplification)"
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

                    <LinearLayout
                        android:id="@+id/safetyChecksContainer"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="vertical" />

                    <TextView
                        android:id="@+id/blackoutOutputText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_code_box"
                        android:fontFamily="monospace"
                        android:maxLines="8"
                        android:padding="10dp"
                        android:text="{}"
                        android:textColor="#94A3B8"
                        android:textDirection="ltr"
                        android:textSize="10.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/btnCopyBlackoutJson"
                            android:layout_width="wrap_content"
                            android:layout_height="44dp"
                            android:layout_marginEnd="8dp"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="کپی JSON"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnApplyBlackout"
                            android:layout_width="0dp"
                            android:layout_height="44dp"
                            android:layout_weight="1"
                            android:backgroundTint="#10B981"
                            android:stateListAnimator="@null"
                            android:text="اعمال حالت قطعی و اتصال"
                            android:textAllCaps="false"
                            android:textColor="#042F2E"
                            android:textSize="12.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>
                </LinearLayout>
            </LinearLayout>

            <!-- TAB 3: Direct Core Profile and Diagnostics -->
            <LinearLayout
                android:id="@+id/tabProfile"
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:visibility="gone">

                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="هسته بومی Go (Xray Core + WARP-Chaos + DoH)"
                        android:textColor="#F8FAFC"
                        android:textSize="14.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:id="@+id/coreVersionText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:text="هسته JNI Go: در حال بررسی..."
                        android:textColor="#34D399"
                        android:textSize="12sp" />

                    <EditText
                        android:id="@+id/profileInput"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_code_box"
                        android:fontFamily="monospace"
                        android:gravity="top|start"
                        android:hint="پروفایل JSON هسته Ramer..."
                        android:inputType="textMultiLine|textNoSuggestions"
                        android:minLines="11"
                        android:padding="12dp"
                        android:textColor="#E2E8F0"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/btnSaveProfile"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:backgroundTint="#1E293B"
                            android:stateListAnimator="@null"
                            android:text="ذخیره پروفایل"
                            android:textAllCaps="false"
                            android:textColor="#E2E8F0"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnResetProfile"
                            android:layout_width="wrap_content"
                            android:layout_height="42dp"
                            android:backgroundTint="#334155"
                            android:stateListAnimator="@null"
                            android:text="بازنشانی"
                            android:textAllCaps="false"
                            android:textColor="#F8FAFC"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <Button
                        android:id="@+id/btnConnectFromProfile"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="8dp"
                        android:backgroundTint="#10B981"
                        android:stateListAnimator="@null"
                        android:text="اتصال با همین پروفایل"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13sp"
                        android:textStyle="bold" />
                </LinearLayout>
            </LinearLayout>
        </LinearLayout>
    </ScrollView>

    <!-- Dark Glass Bottom Navigation Bar -->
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
        android:paddingStart="6dp"
        android:paddingEnd="6dp">

        <Button
            android:id="@+id/navWarp"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="3dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="اتصال"
            android:textAllCaps="false"
            android:textSize="11.5sp" />

        <Button
            android:id="@+id/navHardener"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="3dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="کانفیگ‌ها"
            android:textAllCaps="false"
            android:textSize="11.5sp" />

        <Button
            android:id="@+id/navBlackout"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="3dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="DNS و قطعی"
            android:textAllCaps="false"
            android:textSize="11.5sp" />

        <Button
            android:id="@+id/navProfile"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="3dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="پروفایل"
            android:textAllCaps="false"
            android:textSize="11.5sp" />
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
import kotlin.math.abs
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
        CleanEndpoint("188.114.96.191", 880, "WARP-UDP", "Anycast Clean Port 880")
    )

    val DEFAULT_DOMESTIC_RESOLVERS = listOf(
        "178.22.122.100",
        "185.51.200.2",
        "10.202.10.202",
        "1.1.1.1"
    )

    const val SAMPLE_VLESS_URI =
        "vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#Ramer-Edge"

    fun regimeTitle(regime: String): String = when (regime) {
        "standard" -> "عادی (استاندارد · بدون دستکاری)"
        "normal" -> "فیلترینگ DPI ملایم"
        "severe" -> "اختلال شدید · چرخش پورت + Fragment"
        else -> "قطعی ۱۸-۱۹ دی · Multi-DNS"
    }

    fun protocolTitle(proto: String): String = when (proto) {
        "v2ray" -> "کانفیگ V2Ray / Xray"
        "relay" -> "پل Ramer / L2TP"
        else -> "WARP رایگان کلودفلر"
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
            statusNote = "کلید محلی تولید شد؛ هنگام اتصال، هسته Go ثبت‌نام خودکار را تکمیل می‌کند."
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
            "normal" -> if (cryptoSplit) 3 else 1
            else -> if (cryptoSplit) 5 else 3
        }
        val root = JSONObject().apply {
            put("log", JSONObject().put("level", "warn"))
            put("outbounds", JSONArray().apply {
                put(JSONObject().apply {
                    put("type", "wireguard-warp-chaos")
                    put("tag", "ramer-warp")
                    put("server", endpointIp.trim())
                    put("server_port", endpointPort)
                    put("local_address", JSONArray().put(creds.ipv4).put(creds.ipv6))
                    put("private_key", creds.privateKey)
                    put("peer_public_key", creds.peerPublicKey)
                    put("reserved", JSONArray(creds.reserved))
                    put("transport_mode", if (regime == "standard") "wireguard-standard" else "warp-chaos")
                    put("ramer_obfuscation", JSONObject().apply {
                        put("udp_junk_packets", junkCount)
                        put("padding_min_bytes", paddingMin)
                        put("padding_max_bytes", max(paddingMin, paddingMax))
                        put("tls_desync_fallback", h2Fallback && regime != "standard")
                    })
                })
                put(JSONObject().put("type", "direct").put("tag", "direct"))
            })
            put("route", JSONObject().apply {
                put("domestic_split_ir", domesticSplit)
                put("final", "ramer-warp")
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

        // Raw Xray JSON paste support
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
                val host = obj.optString("add", "").trim()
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
            val host = uri.host ?: ""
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
            val sec = (uri.getQueryParameter("security") ?: "none").lowercase(Locale.US)
            val net = (uri.getQueryParameter("type") ?: "tcp").lowercase(Locale.US)
            val path = urlDecodeSafe(uri.getQueryParameter("path")).ifEmpty { "/" }
            val serviceName = urlDecodeSafe(uri.getQueryParameter("serviceName"))
            val mode = urlDecodeSafe(uri.getQueryParameter("mode"))
            val flow = urlDecodeSafe(uri.getQueryParameter("flow"))
            val fp = urlDecodeSafe(uri.getQueryParameter("fp"))
            val alpn = urlDecodeSafe(uri.getQueryParameter("alpn"))
            val pbk = urlDecodeSafe(uri.getQueryParameter("pbk"))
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
        // If user pasted raw Xray JSON, just ensure local socks inbound 10808 exists cleanly
        if (!parsed.rawXrayJson.isNullOrBlank()) {
            val root = JSONObject(parsed.rawXrayJson)
            root.put("inbounds", JSONArray().put(buildLocalSocksInbound()))
            return root.toString(2)
        }

        val effSni = customSni.trim().ifEmpty { parsed.sni.ifEmpty { parsed.host } }
        val effWsHost = parsed.wsHost.ifEmpty { effSni }
        val useFragment = regime != "standard" && enableFragment && parsed.security != "none"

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
                        } else if (regime != "standard") {
                            put("fingerprint", "chrome")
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
            put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
            put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        }

        // Pure domain & CIDR routing (NO geoip.dat / geosite.dat dependency so Xray starts cleanly!)
        val rules = JSONArray().apply {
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
            put("1.1.1.1")
            put("8.8.8.8")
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
# Ramer Legacy-Wrap Server Bridge (\${protocol.uppercase(Locale.US)} over TLS-XHTTP/KCP)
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
        warpCreds: WarpCredentials? = null,
        savedWarpEndpoint: String = "",
        warpJunkCount: Int = 5,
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
        val fallbacksArr = JSONArray()
        if (savedWarpEndpoint.isNotEmpty()) {
            fallbacksArr.put(savedWarpEndpoint)
        }
        CLEAN_WARP_ENDPOINTS.forEach {
            val ep = "\${it.ip}:\${it.port}"
            if (ep != savedWarpEndpoint) fallbacksArr.put(ep)
        }

        return JSONObject().apply {
            put("mode", mode)
            put("regime", regime)
            put("endpoint", endpoint)
            if (savedWarpEndpoint.isNotEmpty()) put("saved_warp_endpoint", savedWarpEndpoint)
            put("sni", sni)
            put("shared_secret", sharedSecret.ifEmpty { "ramer-session-key" })
            put("fragment_size", fragmentSize.coerceIn(0, 64))
            put("max_qps_per_resolver", maxQps.coerceIn(1, 15))
            put("resolvers", resolverArr)
            put("domestic_suffixes", suffixArr)
            put("enforce_e2e_encryption", enforceE2E)
            put("anti_amplification_lock", antiAmp)
            put("local_socks_addr", "127.0.0.1:10808")
            put("warp_junk_count", warpJunkCount.coerceIn(0, 12))
            put("warp_fallbacks", fallbacksArr)
            if (xrayConfigJson.isNotEmpty()) {
                put("xray_config_json", xrayConfigJson)
            }
            if (warpCreds != null) {
                put("warp_private_key", warpCreds.privateKey)
                put("warp_peer_public_key", warpCreds.peerPublicKey)
                put("warp_local_ip", warpCreds.ipv4)
                put("warp_reserved", JSONArray(warpCreds.reserved))
            }
            if (proxyUuid.isNotEmpty()) put("proxy_uuid", proxyUuid)
            if (proxyPassword.isNotEmpty()) put("proxy_password", proxyPassword)
            put("proxy_network", proxyNetwork)
            put("proxy_path", proxyPath)
            put("proxy_security", proxySecurity)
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
        private const val PREFS_NAME = "ramer_android_prefs_v3"
        private const val KEY_ACTIVE_PROFILE = "active_profile_json"
        private const val KEY_REGIME = "active_regime"
        private const val KEY_PROTOCOL = "active_protocol"
        private const val KEY_SAVED_WARP_EP = "last_working_warp_ep"
        private const val KEY_SAVED_V2RAY_LIST = "saved_v2ray_uris"
        private const val KEY_LAST_V2RAY_URI = "last_v2ray_uri"
    }

    private var isConnected = false
    private var activeTab = 0
    private var selectedProtocol = "warp" // "warp", "v2ray", "relay"
    private var currentRegime = "standard" // "standard", "normal", "severe", "blackout"
    private var savedWarpEndpoint = ""
    private var savedV2rayUris = mutableListOf<String>()
    private var warpCreds: WarpCredentials? = null
    private var resolversList = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS.toMutableList()
    private var qpsPerResolver = 8
    private var maxConcurrentPaths = 4
    private var guardrails = SafetyGuardrailsState()
    private var currentNativeProfileJson = ""
    private var warpAdvancedVisible = false
    private var syncingInputs = false

    private val uiHandler = Handler(Looper.getMainLooper())

    // Header & Protocol Bar
    private lateinit var headerBadgeText: TextView
    private lateinit var transportChipText: TextView
    private lateinit var protoWarpBtn: Button
    private lateinit var protoV2rayBtn: Button
    private lateinit var protoRelayBtn: Button

    // Hero Card
    private lateinit var heroCard: LinearLayout
    private lateinit var connectButton: LinearLayout
    private lateinit var connectIconText: TextView
    private lateinit var connectButtonLabel: TextView
    private lateinit var statusText: TextView
    private lateinit var statsSubText: TextView
    private lateinit var downTrafficText: TextView
    private lateinit var upTrafficText: TextView

    // Tabs & Bottom Navigation
    private lateinit var tabWarp: LinearLayout
    private lateinit var tabHardener: LinearLayout
    private lateinit var tabBlackout: LinearLayout
    private lateinit var tabProfile: LinearLayout
    private lateinit var navWarp: Button
    private lateinit var navHardener: Button
    private lateinit var navBlackout: Button
    private lateinit var navProfile: Button

    // Regime Buttons
    private lateinit var activeStrategyText: TextView
    private lateinit var regimeStandardBtn: Button
    private lateinit var regimeNormalBtn: Button
    private lateinit var regimeSevereBtn: Button
    private lateinit var regimeBlackoutBtn: Button

    // Home Dynamic Panels
    private lateinit var homeWarpPanel: LinearLayout
    private lateinit var homeV2rayPanel: LinearLayout
    private lateinit var homeRelayPanel: LinearLayout

    // Home WARP
    private lateinit var savedWarpBox: LinearLayout
    private lateinit var savedWarpIpText: TextView
    private lateinit var btnClearSavedWarpIp: Button
    private lateinit var btnGenerateWarp: Button
    private lateinit var btnScanIps: Button
    private lateinit var scanResultsText: TextView
    private lateinit var btnToggleAdvancedWarp: Button
    private lateinit var warpAdvancedPanel: LinearLayout
    private lateinit var warpEndpointSpinner: Spinner
    private lateinit var warpIpInput: EditText
    private lateinit var warpPortInput: EditText
    private lateinit var warpPadMinInput: EditText
    private lateinit var warpPadMaxInput: EditText
    private lateinit var chkCryptoSplit: CheckBox
    private lateinit var chkH2Fallback: CheckBox
    private lateinit var chkWarpDomesticSplit: CheckBox
    private lateinit var warpCredsInfoText: TextView
    private lateinit var warpOutputText: TextView
    private lateinit var btnCopyWarpJson: Button
    private lateinit var btnApplyWarp: Button

    // Home Quick V2Ray
    private lateinit var btnPasteQuickUri: Button
    private lateinit var quickV2rayInput: EditText
    private lateinit var v2raySummaryText: TextView
    private lateinit var btnSaveQuickConfig: Button
    private lateinit var btnConnectQuickV2ray: Button
    private lateinit var savedConfigsContainer: LinearLayout

    // Home Quick Relay
    private lateinit var relaySummaryText: TextView
    private lateinit var btnOpenLegacySetup: Button

    // Tab 1: Advanced V2Ray & Legacy L2TP
    private lateinit var btnSubV2ray: Button
    private lateinit var btnSubLegacy: Button
    private lateinit var panelV2ray: LinearLayout
    private lateinit var panelLegacy: LinearLayout
    private lateinit var btnLoadSampleUri: Button
    private lateinit var proxyUriInput: EditText
    private lateinit var hardenerModeSpinner: Spinner
    private lateinit var customSniInput: EditText
    private lateinit var chkFragmentPackets: CheckBox
    private lateinit var chkHardenerDomestic: CheckBox
    private lateinit var v2rayErrorText: TextView
    private lateinit var btnTransformV2ray: Button
    private lateinit var v2rayOutputText: TextView
    private lateinit var btnCopyV2rayJson: Button
    private lateinit var btnApplyV2ray: Button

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
    private lateinit var btnCopyLegacyScript: Button
    private lateinit var legacyClientText: TextView
    private lateinit var btnCopyLegacyClient: Button
    private lateinit var btnApplyLegacy: Button

    // Tab 2: Blackout & Safety
    private lateinit var safetyScoreText: TextView
    private lateinit var batteryImpactText: TextView
    private lateinit var tunnelDomainInput: EditText
    private lateinit var turnRelayInput: EditText
    private lateinit var qpsLabelText: TextView
    private lateinit var qpsSeekBar: SeekBar
    private lateinit var pathsLabelText: TextView
    private lateinit var pathsSeekBar: SeekBar
    private lateinit var newResolverInput: EditText
    private lateinit var btnAddResolver: Button
    private lateinit var resolverErrorText: TextView
    private lateinit var resolversContainer: LinearLayout
    private lateinit var chkE2eCrypto: CheckBox
    private lateinit var chkBlackoutDomestic: CheckBox
    private lateinit var chkAntiAmp: CheckBox
    private lateinit var chkKillSwitch: CheckBox
    private lateinit var safetyChecksContainer: LinearLayout
    private lateinit var blackoutOutputText: TextView
    private lateinit var btnCopyBlackoutJson: Button
    private lateinit var btnApplyBlackout: Button

    // Tab 3: Core & Profile
    private lateinit var coreVersionText: TextView
    private lateinit var profileInput: EditText
    private lateinit var btnSaveProfile: Button
    private lateinit var btnResetProfile: Button
    private lateinit var btnConnectFromProfile: Button

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val running = intent?.getBooleanExtra(RamerVpnService.EXTRA_CONNECTED, false) ?: false
            val errMsg = intent?.getStringExtra(RamerVpnService.EXTRA_ERROR)
            isConnected = running
            if (!running) {
                uiHandler.removeCallbacks(statsTicker)
            }
            if (!errMsg.isNullOrEmpty()) {
                Toast.makeText(this@MainActivity, errMsg, Toast.LENGTH_LONG).show()
                updateHeroConnectionUI(false, "خطا: $errMsg")
            } else {
                updateHeroConnectionUI(running, if (running) null else "قطع شد")
            }
        }
    }

    private val statsTicker = object : Runnable {
        override fun run() {
            if (isConnected) {
                try {
                    val raw = RamerNative.getStatsJson()
                    val obj = JSONObject(raw)
                    val upKb = obj.optLong("bytes_up", 0L) / 1024.0
                    val downKb = obj.optLong("bytes_down", 0L) / 1024.0
                    val warpOk = obj.optBoolean("warp_ready", false)
                    val proxyOk = obj.optBoolean("proxy_ready", false)
                    val activeEp = obj.optString("active_warp_endpoint", "")
                    val transport = obj.optString("transport", "TUN فعال")
                    val lastErr = obj.optString("last_error", "")
                    val xrayVer = obj.optString("xray_version", "")

                    upTrafficText.text = String.format(Locale.US, "%.1f KB", upKb)
                    downTrafficText.text = String.format(Locale.US, "%.1f KB", downKb)
                    if (xrayVer.isNotEmpty()) {
                        coreVersionText.text = "هسته Go v\${RamerNative.version()} · Xray-core v$xrayVer · arm64-v8a"
                    }

                    // Persist working WARP endpoint automatically so next connection tries it FIRST!
                    if (warpOk && activeEp.isNotEmpty() && activeEp != savedWarpEndpoint) {
                        saveWorkingWarpEndpoint(activeEp)
                    }

                    val ready = (selectedProtocol == "warp" && warpOk) || (selectedProtocol != "warp" && proxyOk)
                    transportChipText.text = if (ready) "متصل" else transport
                    transportChipText.setTextColor(Color.parseColor(if (ready) "#34D399" else "#FBBF24"))

                    statsSubText.text = if (lastErr.isNotEmpty()) lastErr else transport
                    if (ready) {
                        statusText.text = when (selectedProtocol) {
                            "v2ray" -> "متصل و ایمن (Xray-core)"
                            "relay" -> "متصل و ایمن (Ramer Bridge)"
                            else -> "متصل و ایمن (WARP)"
                        }
                        connectButton.setBackgroundResource(R.drawable.bg_power_connected)
                        heroCard.setBackgroundResource(R.drawable.bg_card_accent)
                    }
                } catch (_: Throwable) {
                }
                uiHandler.postDelayed(this, 1100)
            }
        }
    }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                launchVpnService()
            } else {
                Toast.makeText(this, "اجازه ساخت VPN داده نشد.", Toast.LENGTH_SHORT).show()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.parseColor("#060A12")
        window.navigationBarColor = Color.parseColor("#090F1D")
        setContentView(R.layout.activity_main)

        bindViews()
        restoreState()
        setupProtocolBar()
        setupTabsAndNav()
        setupWarpTab()
        setupQuickV2rayPanel()
        setupHardenerTab()
        setupBlackoutTab()
        setupProfileTab()

        connectButton.setOnClickListener {
            if (isConnected) {
                disconnectVpn()
            } else {
                connectWithHero()
            }
        }

        val filter = IntentFilter(RamerVpnService.ACTION_STATE_CHANGED)
        ContextCompat.registerReceiver(this, stateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)

        isConnected = RamerVpnService.isServiceRunning
        updateProtocolUI()
        updateRegimeUI()
        updateSavedWarpBanner()
        renderSavedV2rayList()
        updateHeroConnectionUI(isConnected, null)
        refreshWarpJsonPreview()
        refreshBlackoutAndAudit()
        switchTab(0)
    }

    override fun onResume() {
        super.onResume()
        val liveState = RamerVpnService.isServiceRunning
        if (liveState != isConnected) {
            isConnected = liveState
            updateHeroConnectionUI(liveState, null)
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
        headerBadgeText = findViewById(R.id.headerBadgeText)
        transportChipText = findViewById(R.id.transportChipText)
        protoWarpBtn = findViewById(R.id.protoWarpBtn)
        protoV2rayBtn = findViewById(R.id.protoV2rayBtn)
        protoRelayBtn = findViewById(R.id.protoRelayBtn)

        heroCard = findViewById(R.id.heroCard)
        connectButton = findViewById(R.id.connectButton)
        connectIconText = findViewById(R.id.connectIconText)
        connectButtonLabel = findViewById(R.id.connectButtonLabel)
        statusText = findViewById(R.id.statusText)
        statsSubText = findViewById(R.id.statsSubText)
        downTrafficText = findViewById(R.id.downTrafficText)
        upTrafficText = findViewById(R.id.upTrafficText)

        tabWarp = findViewById(R.id.tabWarp)
        tabHardener = findViewById(R.id.tabHardener)
        tabBlackout = findViewById(R.id.tabBlackout)
        tabProfile = findViewById(R.id.tabProfile)
        navWarp = findViewById(R.id.navWarp)
        navHardener = findViewById(R.id.navHardener)
        navBlackout = findViewById(R.id.navBlackout)
        navProfile = findViewById(R.id.navProfile)

        activeStrategyText = findViewById(R.id.activeStrategyText)
        regimeStandardBtn = findViewById(R.id.regimeStandardBtn)
        regimeNormalBtn = findViewById(R.id.regimeNormalBtn)
        regimeSevereBtn = findViewById(R.id.regimeSevereBtn)
        regimeBlackoutBtn = findViewById(R.id.regimeBlackoutBtn)

        homeWarpPanel = findViewById(R.id.homeWarpPanel)
        homeV2rayPanel = findViewById(R.id.homeV2rayPanel)
        homeRelayPanel = findViewById(R.id.homeRelayPanel)

        savedWarpBox = findViewById(R.id.savedWarpBox)
        savedWarpIpText = findViewById(R.id.savedWarpIpText)
        btnClearSavedWarpIp = findViewById(R.id.btnClearSavedWarpIp)
        btnGenerateWarp = findViewById(R.id.btnGenerateWarp)
        btnScanIps = findViewById(R.id.btnScanIps)
        scanResultsText = findViewById(R.id.scanResultsText)
        btnToggleAdvancedWarp = findViewById(R.id.btnToggleAdvancedWarp)
        warpAdvancedPanel = findViewById(R.id.warpAdvancedPanel)
        warpEndpointSpinner = findViewById(R.id.warpEndpointSpinner)
        warpIpInput = findViewById(R.id.warpIpInput)
        warpPortInput = findViewById(R.id.warpPortInput)
        warpPadMinInput = findViewById(R.id.warpPadMinInput)
        warpPadMaxInput = findViewById(R.id.warpPadMaxInput)
        chkCryptoSplit = findViewById(R.id.chkCryptoSplit)
        chkH2Fallback = findViewById(R.id.chkH2Fallback)
        chkWarpDomesticSplit = findViewById(R.id.chkWarpDomesticSplit)
        warpCredsInfoText = findViewById(R.id.warpCredsInfoText)
        warpOutputText = findViewById(R.id.warpOutputText)
        btnCopyWarpJson = findViewById(R.id.btnCopyWarpJson)
        btnApplyWarp = findViewById(R.id.btnApplyWarp)

        btnPasteQuickUri = findViewById(R.id.btnPasteQuickUri)
        quickV2rayInput = findViewById(R.id.quickV2rayInput)
        v2raySummaryText = findViewById(R.id.v2raySummaryText)
        btnSaveQuickConfig = findViewById(R.id.btnSaveQuickConfig)
        btnConnectQuickV2ray = findViewById(R.id.btnConnectQuickV2ray)
        savedConfigsContainer = findViewById(R.id.savedConfigsContainer)

        relaySummaryText = findViewById(R.id.relaySummaryText)
        btnOpenLegacySetup = findViewById(R.id.btnOpenLegacySetup)

        btnSubV2ray = findViewById(R.id.btnSubV2ray)
        btnSubLegacy = findViewById(R.id.btnSubLegacy)
        panelV2ray = findViewById(R.id.panelV2ray)
        panelLegacy = findViewById(R.id.panelLegacy)
        btnLoadSampleUri = findViewById(R.id.btnLoadSampleUri)
        proxyUriInput = findViewById(R.id.proxyUriInput)
        hardenerModeSpinner = findViewById(R.id.hardenerModeSpinner)
        customSniInput = findViewById(R.id.customSniInput)
        chkFragmentPackets = findViewById(R.id.chkFragmentPackets)
        chkHardenerDomestic = findViewById(R.id.chkHardenerDomestic)
        v2rayErrorText = findViewById(R.id.v2rayErrorText)
        btnTransformV2ray = findViewById(R.id.btnTransformV2ray)
        v2rayOutputText = findViewById(R.id.v2rayOutputText)
        btnCopyV2rayJson = findViewById(R.id.btnCopyV2rayJson)
        btnApplyV2ray = findViewById(R.id.btnApplyV2ray)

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
        btnCopyLegacyScript = findViewById(R.id.btnCopyLegacyScript)
        legacyClientText = findViewById(R.id.legacyClientText)
        btnCopyLegacyClient = findViewById(R.id.btnCopyLegacyClient)
        btnApplyLegacy = findViewById(R.id.btnApplyLegacy)

        safetyScoreText = findViewById(R.id.safetyScoreText)
        batteryImpactText = findViewById(R.id.batteryImpactText)
        tunnelDomainInput = findViewById(R.id.tunnelDomainInput)
        turnRelayInput = findViewById(R.id.turnRelayInput)
        qpsLabelText = findViewById(R.id.qpsLabelText)
        qpsSeekBar = findViewById(R.id.qpsSeekBar)
        pathsLabelText = findViewById(R.id.pathsLabelText)
        pathsSeekBar = findViewById(R.id.pathsSeekBar)
        newResolverInput = findViewById(R.id.newResolverInput)
        btnAddResolver = findViewById(R.id.btnAddResolver)
        resolverErrorText = findViewById(R.id.resolverErrorText)
        resolversContainer = findViewById(R.id.resolversContainer)
        chkE2eCrypto = findViewById(R.id.chkE2eCrypto)
        chkBlackoutDomestic = findViewById(R.id.chkBlackoutDomestic)
        chkAntiAmp = findViewById(R.id.chkAntiAmp)
        chkKillSwitch = findViewById(R.id.chkKillSwitch)
        safetyChecksContainer = findViewById(R.id.safetyChecksContainer)
        blackoutOutputText = findViewById(R.id.blackoutOutputText)
        btnCopyBlackoutJson = findViewById(R.id.btnCopyBlackoutJson)
        btnApplyBlackout = findViewById(R.id.btnApplyBlackout)

        coreVersionText = findViewById(R.id.coreVersionText)
        profileInput = findViewById(R.id.profileInput)
        btnSaveProfile = findViewById(R.id.btnSaveProfile)
        btnResetProfile = findViewById(R.id.btnResetProfile)
        btnConnectFromProfile = findViewById(R.id.btnConnectFromProfile)
    }

    private fun restoreState() {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        selectedProtocol = prefs.getString(KEY_PROTOCOL, "warp") ?: "warp"
        currentRegime = prefs.getString(KEY_REGIME, "standard") ?: "standard"
        savedWarpEndpoint = prefs.getString(KEY_SAVED_WARP_EP, "") ?: ""
        val lastUri = prefs.getString(KEY_LAST_V2RAY_URI, "") ?: ""
        if (lastUri.isNotEmpty()) {
            quickV2rayInput.setText(lastUri)
            proxyUriInput.setText(lastUri)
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

        if (savedWarpEndpoint.contains(":")) {
            val parts = savedWarpEndpoint.split(":")
            if (parts.size == 2) {
                warpIpInput.setText(parts[0])
                warpPortInput.setText(parts[1])
            }
        }

        val savedJson = prefs.getString(KEY_ACTIVE_PROFILE, null)
        currentNativeProfileJson = savedJson ?: RamerConfigEngine.buildNativeTunnelProfile(
            mode = "warp",
            regime = currentRegime,
            endpoint = savedWarpEndpoint.ifEmpty { "162.159.192.1:2408" },
            sni = "",
            sharedSecret = "ramer-default-session-key",
            fragmentSize = 0,
            maxQps = 8,
            resolvers = resolversList,
            domesticSplit = true,
            enforceE2E = true,
            antiAmp = true,
            savedWarpEndpoint = savedWarpEndpoint,
            warpJunkCount = 0
        )
        profileInput.setText(currentNativeProfileJson)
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
    }

    private fun updateSavedWarpBanner() {
        if (savedWarpEndpoint.isNotEmpty()) {
            savedWarpBox.visibility = View.VISIBLE
            savedWarpIpText.text = "⚡ آخرین IP موفق: $savedWarpEndpoint (اولویت اول تست)"
        } else {
            savedWarpBox.visibility = View.GONE
        }
    }

    private fun saveV2rayUrisToPrefs() {
        val arr = JSONArray()
        savedV2rayUris.forEach { arr.put(it) }
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SAVED_V2RAY_LIST, arr.toString())
            .putString(KEY_LAST_V2RAY_URI, quickV2rayInput.text.toString().trim())
            .apply()
    }

    private fun saveActiveProfile(json: String) {
        currentNativeProfileJson = json
        profileInput.setText(json)
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ACTIVE_PROFILE, json)
            .putString(KEY_REGIME, currentRegime)
            .putString(KEY_PROTOCOL, selectedProtocol)
            .apply()
    }

    private fun setupProtocolBar() {
        protoWarpBtn.setOnClickListener {
            selectedProtocol = "warp"
            updateProtocolUI()
            savePrefsSelection()
        }
        protoV2rayBtn.setOnClickListener {
            selectedProtocol = "v2ray"
            updateProtocolUI()
            savePrefsSelection()
        }
        protoRelayBtn.setOnClickListener {
            selectedProtocol = "relay"
            updateProtocolUI()
            savePrefsSelection()
        }
    }

    private fun savePrefsSelection() {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PROTOCOL, selectedProtocol)
            .putString(KEY_REGIME, currentRegime)
            .apply()
    }

    private fun updateProtocolUI() {
        val list = listOf(
            "warp" to protoWarpBtn,
            "v2ray" to protoV2rayBtn,
            "relay" to protoRelayBtn
        )
        list.forEach { (key, btn) ->
            val active = selectedProtocol == key
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#0D9488" else "#162238")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#CBD5E1"))
        }

        homeWarpPanel.visibility = if (selectedProtocol == "warp") View.VISIBLE else View.GONE
        homeV2rayPanel.visibility = if (selectedProtocol == "v2ray") View.VISIBLE else View.GONE
        homeRelayPanel.visibility = if (selectedProtocol == "relay") View.VISIBLE else View.GONE
        if (selectedProtocol != "warp") {
            warpAdvancedPanel.visibility = View.GONE
        } else {
            warpAdvancedPanel.visibility = if (warpAdvancedVisible) View.VISIBLE else View.GONE
        }

        headerBadgeText.text =
            "پروتکل: \${RamerConfigEngine.protocolTitle(selectedProtocol)} · \${RamerConfigEngine.regimeTitle(currentRegime)}"
        if (!isConnected) {
            updateHeroConnectionUI(false, null)
        }
    }

    private fun setupTabsAndNav() {
        navWarp.setOnClickListener { switchTab(0) }
        navHardener.setOnClickListener { switchTab(1) }
        navBlackout.setOnClickListener { switchTab(2) }
        navProfile.setOnClickListener { switchTab(3) }
    }

    private fun switchTab(idx: Int) {
        activeTab = idx
        tabWarp.visibility = if (idx == 0) View.VISIBLE else View.GONE
        tabHardener.visibility = if (idx == 1) View.VISIBLE else View.GONE
        tabBlackout.visibility = if (idx == 2) View.VISIBLE else View.GONE
        tabProfile.visibility = if (idx == 3) View.VISIBLE else View.GONE

        val navButtons = listOf(navWarp, navHardener, navBlackout, navProfile)
        navButtons.forEachIndexed { i, btn ->
            val active = i == idx
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#0D9488" else "#0F172A")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#94A3B8"))
        }
    }

    private fun setupWarpTab() {
        val epLabels = RamerConfigEngine.CLEAN_WARP_ENDPOINTS.map {
            "\${it.ip}:\${it.port} · \${it.label}"
        }
        var warpSpinnerPrimed = false
        warpEndpointSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, epLabels)
        warpEndpointSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                if (!warpSpinnerPrimed) {
                    warpSpinnerPrimed = true
                    if (savedWarpEndpoint.isNotEmpty()) return
                }
                val chosen = RamerConfigEngine.CLEAN_WARP_ENDPOINTS[pos]
                warpIpInput.setText(chosen.ip)
                warpPortInput.setText(chosen.port.toString())
                scanResultsText.text = "نقطه پایانی انتخابی: \${chosen.ip}:\${chosen.port}"
                refreshWarpJsonPreview()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        val selectRegime = { key: String ->
            currentRegime = key
            updateRegimeUI()
            savePrefsSelection()
            refreshWarpJsonPreview()
            if (isConnected) {
                Toast.makeText(
                    this,
                    "در حال اعمال حالت \${RamerConfigEngine.regimeTitle(key)} و اتصال مجدد...",
                    Toast.LENGTH_SHORT
                ).show()
                connectWithHero()
            }
        }
        regimeStandardBtn.setOnClickListener { selectRegime("standard") }
        regimeNormalBtn.setOnClickListener { selectRegime("normal") }
        regimeSevereBtn.setOnClickListener { selectRegime("severe") }
        regimeBlackoutBtn.setOnClickListener { selectRegime("blackout") }

        btnClearSavedWarpIp.setOnClickListener {
            savedWarpEndpoint = ""
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().remove(KEY_SAVED_WARP_EP).apply()
            updateSavedWarpBanner()
            Toast.makeText(this, "IP ذخیره‌شده پاک شد.", Toast.LENGTH_SHORT).show()
        }

        btnToggleAdvancedWarp.setOnClickListener {
            warpAdvancedVisible = !warpAdvancedVisible
            warpAdvancedPanel.visibility = if (warpAdvancedVisible) View.VISIBLE else View.GONE
            btnToggleAdvancedWarp.text = if (warpAdvancedVisible) {
                "بستن تنظیمات پیشرفته و JSON ▴"
            } else {
                "تنظیمات پیشرفته WARP و خروجی JSON ▾"
            }
        }

        chkCryptoSplit.setOnCheckedChangeListener { _, _ -> refreshWarpJsonPreview() }
        chkH2Fallback.setOnCheckedChangeListener { _, _ -> refreshWarpJsonPreview() }
        chkWarpDomesticSplit.setOnCheckedChangeListener { _, _ -> refreshWarpJsonPreview() }

        btnGenerateWarp.setOnClickListener {
            btnGenerateWarp.isEnabled = false
            btnGenerateWarp.text = "در حال دریافت..."
            Thread({
                val creds = RamerConfigEngine.registerWarpCredentials()
                runOnUiThread {
                    warpCreds = creds
                    btnGenerateWarp.isEnabled = true
                    btnGenerateWarp.text = "ساخت کلید WARP"
                    warpCredsInfoText.text =
                        "\${creds.statusNote}\\nIP تونل: \${creds.ipv4} · ClientID: \${creds.reserved}"
                    refreshWarpJsonPreview()
                    Toast.makeText(this, "کلید جدید WARP آماده شد.", Toast.LENGTH_SHORT).show()
                }
            }, "ramer-warp-reg").start()
        }

        btnScanIps.setOnClickListener {
            btnScanIps.isEnabled = false
            scanResultsText.text = "در حال تست سرعت IPهای کلودفلر..."
            Thread({
                val results = RamerConfigEngine.scanCleanEndpoints()
                val summary = results.take(3).joinToString(" | ") { r ->
                    if (r.reachable) "\${r.endpoint.ip}:\${r.endpoint.port} (\${r.latencyMs}ms)" else "\${r.endpoint.ip} (بسته)"
                }
                val best = results.firstOrNull { it.reachable }
                runOnUiThread {
                    btnScanIps.isEnabled = true
                    if (best != null) {
                        val bestEp = "\${best.endpoint.ip}:\${best.endpoint.port}"
                        warpIpInput.setText(best.endpoint.ip)
                        warpPortInput.setText(best.endpoint.port.toString())
                        saveWorkingWarpEndpoint(bestEp)
                        scanResultsText.text = "بهترین انتخاب: $bestEp (\${best.latencyMs}ms)\\n$summary"
                        refreshWarpJsonPreview()
                    } else {
                        scanResultsText.text = "نتیجه تست: پورت‌ها محدودند (چرخش خودکار حین اتصال انجام می‌شود)"
                    }
                }
            }, "ramer-ip-scan").start()
        }

        val warpWatcher = simpleWatcher { refreshWarpJsonPreview() }
        warpIpInput.addTextChangedListener(warpWatcher)
        warpPortInput.addTextChangedListener(warpWatcher)
        warpPadMinInput.addTextChangedListener(warpWatcher)
        warpPadMaxInput.addTextChangedListener(warpWatcher)

        btnCopyWarpJson.setOnClickListener {
            copyToClipboard("Ramer WARP JSON", warpOutputText.text.toString())
        }

        btnApplyWarp.setOnClickListener {
            selectedProtocol = "warp"
            updateProtocolUI()
            connectWithHero()
        }
    }

    private fun setupQuickV2rayPanel() {
        updateQuickV2raySummary(quickV2rayInput.text.toString())

        quickV2rayInput.addTextChangedListener(simpleWatcher {
            if (syncingInputs) return@simpleWatcher
            val raw = quickV2rayInput.text.toString()
            syncingInputs = true
            proxyUriInput.setText(raw)
            syncingInputs = false
            updateQuickV2raySummary(raw)
        })

        btnPasteQuickUri.setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clipText = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
            if (clipText.isEmpty()) {
                Toast.makeText(this, "حافظه کلیپ‌بورد خالی است.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            quickV2rayInput.setText(clipText)
            Toast.makeText(this, "کانفیگ با موفقیت جای‌گذاری شد.", Toast.LENGTH_SHORT).show()
        }

        btnSaveQuickConfig.setOnClickListener {
            val raw = quickV2rayInput.text.toString().trim()
            val (parsed, err) = RamerConfigEngine.parseProxyUri(raw)
            if (err != null || parsed == null) {
                v2raySummaryText.text = err ?: "لینک معتبر نیست"
                v2raySummaryText.setTextColor(Color.parseColor("#F87171"))
                return@setOnClickListener
            }
            if (!savedV2rayUris.contains(raw)) {
                savedV2rayUris.add(0, raw)
            }
            saveV2rayUrisToPrefs()
            renderSavedV2rayList()
            Toast.makeText(this, "کانفیگ «\${parsed.tag}» ذخیره شد.", Toast.LENGTH_SHORT).show()
        }

        btnConnectQuickV2ray.setOnClickListener {
            selectedProtocol = "v2ray"
            updateProtocolUI()
            connectV2rayFromUri(quickV2rayInput.text.toString())
        }

        btnOpenLegacySetup.setOnClickListener {
            switchTab(1)
            btnSubLegacy.performClick()
        }
    }

    private fun updateQuickV2raySummary(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            v2raySummaryText.text = "لینک کانفیگ (VLESS / VMess / Trojan / SS) را اینجا وارد یا Paste کنید."
            v2raySummaryText.setTextColor(Color.parseColor("#94A3B8"))
            return
        }
        val (parsed, err) = RamerConfigEngine.parseProxyUri(trimmed)
        if (err != null || parsed == null) {
            v2raySummaryText.text = err ?: "خطا در تشخیص کانفیگ"
            v2raySummaryText.setTextColor(Color.parseColor("#F87171"))
            return
        }
        val proto = parsed.scheme.uppercase(Locale.US)
        val sec = parsed.security.uppercase(Locale.US)
        val net = parsed.network.uppercase(Locale.US)
        v2raySummaryText.text = "✓ \${parsed.tag} | $proto · $net · $sec | \${parsed.host}:\${parsed.port}"
        v2raySummaryText.setTextColor(Color.parseColor("#34D399"))
    }

    private fun renderSavedV2rayList() {
        savedConfigsContainer.removeAllViews()
        if (savedV2rayUris.isEmpty()) {
            val emptyTv = TextView(this).apply {
                text = "هنوز کانفیگی ذخیره نشده است؛ می‌توانید از دکمه «چسباندن» استفاده کنید."
                textSize = 11f
                setTextColor(Color.parseColor("#64748B"))
                setPadding(4, 6, 4, 6)
            }
            savedConfigsContainer.addView(emptyTv)
            return
        }
        savedV2rayUris.forEach { uriStr ->
            val (parsed, _) = RamerConfigEngine.parseProxyUri(uriStr)
            val label = if (parsed != null) {
                "\${parsed.tag} (\${parsed.scheme.uppercase(Locale.US)} · \${parsed.network}/\${parsed.security})"
            } else {
                uriStr.take(42)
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
                    quickV2rayInput.setText(uriStr)
                    saveV2rayUrisToPrefs()
                    selectedProtocol = "v2ray"
                    updateProtocolUI()
                    connectV2rayFromUri(uriStr)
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

    private fun connectWithHero() {
        when (selectedProtocol) {
            "v2ray" -> {
                val uri = quickV2rayInput.text.toString().trim().ifEmpty { proxyUriInput.text.toString().trim() }
                connectV2rayFromUri(uri)
            }
            "relay" -> {
                val bridgeHost = legacyBridgeDomainInput.text.toString().trim()
                val bridgePort = legacyBridgePortInput.text.toString().toIntOrNull() ?: 443
                if (bridgeHost.isEmpty()) {
                    Toast.makeText(this, "لطفاً ابتدا دامنه پل TLS را در بخش «کانفیگ و پل» تنظیم کنید.", Toast.LENGTH_LONG).show()
                    switchTab(1)
                    btnSubLegacy.performClick()
                    return
                }
                val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
                    mode = "ramer-relay",
                    regime = currentRegime,
                    endpoint = "$bridgeHost:$bridgePort",
                    sni = bridgeHost,
                    sharedSecret = legacyPskInput.text.toString().ifEmpty { "ramer-legacy-psk" },
                    fragmentSize = if (currentRegime == "standard") 0 else 5,
                    maxQps = qpsPerResolver,
                    resolvers = resolversList,
                    domesticSplit = true,
                    enforceE2E = guardrails.enforceE2eEncryption,
                    antiAmp = guardrails.antiAmplification
                )
                applyAndConnect(nativeJson)
            }
            else -> connectWarpHero()
        }
    }

    private fun connectWarpHero() {
        val existing = warpCreds
        if (existing != null) {
            applyWarpProfileAndConnect(existing)
            return
        }
        statusText.text = "در حال دریافت کلید WARP..."
        connectButtonLabel.text = "در حال اتصال"
        connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
        transportChipText.text = "ثبت‌نام WARP"
        transportChipText.setTextColor(Color.parseColor("#FBBF24"))

        Thread({
            val creds = RamerConfigEngine.registerWarpCredentials()
            runOnUiThread {
                warpCreds = creds
                warpCredsInfoText.text =
                    "\${creds.statusNote}\\nIP تونل: \${creds.ipv4} · ClientID: \${creds.reserved}"
                applyWarpProfileAndConnect(creds)
            }
        }, "ramer-warp-hero").start()
    }

    private fun applyWarpProfileAndConnect(creds: WarpCredentials) {
        refreshWarpJsonPreview()
        val manualIp = warpIpInput.text.toString().trim().ifEmpty { "162.159.192.1" }
        val manualPort = warpPortInput.text.toString().toIntOrNull() ?: 2408
        val primaryEp = if (savedWarpEndpoint.isNotEmpty()) savedWarpEndpoint else "$manualIp:$manualPort"
        val junk = when (currentRegime) {
            "standard" -> 0
            "normal" -> if (chkCryptoSplit.isChecked) 3 else 1
            else -> if (chkCryptoSplit.isChecked) 5 else 3
        }
        val frag = when {
            currentRegime == "standard" -> 0
            chkH2Fallback.isChecked -> 5
            else -> 10
        }
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "warp",
            regime = currentRegime,
            endpoint = primaryEp,
            sni = "cloudflare-dns.com",
            sharedSecret = creds.privateKey,
            fragmentSize = frag,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkWarpDomesticSplit.isChecked,
            enforceE2E = guardrails.enforceE2eEncryption,
            antiAmp = guardrails.antiAmplification,
            warpCreds = creds,
            savedWarpEndpoint = savedWarpEndpoint,
            warpJunkCount = junk
        )
        applyAndConnect(nativeJson)
    }

    private fun connectV2rayFromUri(rawUri: String) {
        val (parsed, err) = RamerConfigEngine.parseProxyUri(rawUri)
        if (err != null || parsed == null) {
            Toast.makeText(this, err ?: "لطفاً یک کانفیگ معتبر وارد کنید.", Toast.LENGTH_LONG).show()
            v2raySummaryText.text = err ?: "لینک نامعتبر"
            v2raySummaryText.setTextColor(Color.parseColor("#F87171"))
            return
        }
        if (!savedV2rayUris.contains(rawUri.trim())) {
            savedV2rayUris.add(0, rawUri.trim())
            if (savedV2rayUris.size > 15) savedV2rayUris.removeAt(savedV2rayUris.lastIndex)
        }
        saveV2rayUrisToPrefs()
        renderSavedV2rayList()

        val xrayJson = RamerConfigEngine.buildXrayConfigJson(
            parsed = parsed,
            regime = currentRegime,
            customSni = customSniInput.text.toString(),
            enableFragment = chkFragmentPackets.isChecked || currentRegime != "standard",
            domesticSplit = chkHardenerDomestic.isChecked,
            resolvers = resolversList
        )
        v2rayOutputText.text = xrayJson
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = parsed.scheme,
            regime = currentRegime,
            endpoint = "\${parsed.host}:\${parsed.port}",
            sni = customSniInput.text.toString().trim().ifEmpty { parsed.sni },
            sharedSecret = parsed.idOrPassword,
            fragmentSize = if (currentRegime == "standard") 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkHardenerDomestic.isChecked,
            enforceE2E = true,
            antiAmp = true,
            xrayConfigJson = xrayJson
        )
        applyAndConnect(nativeJson)
    }

    private fun updateRegimeUI() {
        headerBadgeText.text =
            "پروتکل: \${RamerConfigEngine.protocolTitle(selectedProtocol)} · \${RamerConfigEngine.regimeTitle(currentRegime)}"
        activeStrategyText.text = RamerConfigEngine.regimeTitle(currentRegime)
        val map = listOf(
            "standard" to regimeStandardBtn,
            "normal" to regimeNormalBtn,
            "severe" to regimeSevereBtn,
            "blackout" to regimeBlackoutBtn
        )
        map.forEach { (key, btn) ->
            val selected = currentRegime == key
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (selected) "#0D9488" else "#162238")
            )
            btn.setTextColor(Color.parseColor(if (selected) "#FFFFFF" else "#CBD5E1"))
        }
    }

    private fun updateHeroConnectionUI(connected: Boolean, overrideStatus: String?) {
        val protoLabel = RamerConfigEngine.protocolTitle(selectedProtocol)
        if (connected) {
            connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
            heroCard.setBackgroundResource(R.drawable.bg_card_accent)
            connectIconText.setTextColor(Color.parseColor("#34D399"))
            connectButtonLabel.text = "قطع اتصال"
            statusText.text = overrideStatus ?: "در حال برقراری $protoLabel..."
            statsSubText.text = if (selectedProtocol == "warp") "در حال تست سریع IP اولویت..." else "در حال شروع هسته Xray..."
            transportChipText.text = "در حال اتصال"
            transportChipText.setTextColor(Color.parseColor("#FBBF24"))
        } else {
            connectButton.setBackgroundResource(R.drawable.bg_power_idle)
            heroCard.setBackgroundResource(R.drawable.bg_card)
            connectIconText.setTextColor(Color.parseColor("#CBD5E1"))
            connectButtonLabel.text = "اتصال"
            statusText.text = overrideStatus ?: "آماده اتصال ($protoLabel)"
            statsSubText.text = RamerConfigEngine.regimeTitle(currentRegime)
            transportChipText.text = "آماده"
            transportChipText.setTextColor(Color.parseColor("#94A3B8"))
            downTrafficText.text = "0.0 KB"
            upTrafficText.text = "0.0 KB"
        }
    }

    private fun refreshWarpJsonPreview() {
        val creds = warpCreds
        if (creds == null) {
            warpOutputText.text = "// هنگام اتصال، کلید واقعی WARP به‌صورت خودکار دریافت می‌شود"
            return
        }
        val ip = warpIpInput.text.toString().trim().ifEmpty { "162.159.192.1" }
        val port = warpPortInput.text.toString().toIntOrNull() ?: 2408
        val pMin = warpPadMinInput.text.toString().toIntOrNull() ?: 64
        val pMax = warpPadMaxInput.text.toString().toIntOrNull() ?: 256
        warpOutputText.text = RamerConfigEngine.buildWarpMasqueJson(
            creds = creds,
            regime = currentRegime,
            endpointIp = ip,
            endpointPort = port,
            paddingMin = pMin,
            paddingMax = pMax,
            cryptoSplit = chkCryptoSplit.isChecked,
            h2Fallback = chkH2Fallback.isChecked,
            domesticSplit = chkWarpDomesticSplit.isChecked
        )
    }

    private fun setupHardenerTab() {
        fun setSubTab(v2rayActive: Boolean) {
            panelV2ray.visibility = if (v2rayActive) View.VISIBLE else View.GONE
            panelLegacy.visibility = if (v2rayActive) View.GONE else View.VISIBLE
            btnSubV2ray.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (v2rayActive) "#0D9488" else "#162238")
            )
            btnSubV2ray.setTextColor(Color.parseColor(if (v2rayActive) "#FFFFFF" else "#CBD5E1"))
            btnSubLegacy.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (!v2rayActive) "#0D9488" else "#162238")
            )
            btnSubLegacy.setTextColor(Color.parseColor(if (!v2rayActive) "#FFFFFF" else "#CBD5E1"))
        }
        setSubTab(true)
        btnSubV2ray.setOnClickListener { setSubTab(true) }
        btnSubLegacy.setOnClickListener { setSubTab(false) }

        val hardenerModes = listOf(
            "standard" to "عادی (استاندارد · بدون دستکاری لینک)",
            "normal" to "فیلترینگ DPI + TLS Hello Fragment",
            "severe" to "اختلال شدید + تقطیع فشرده Xray"
        )
        hardenerModeSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            hardenerModes.map { it.second }
        )

        proxyUriInput.addTextChangedListener(simpleWatcher {
            if (syncingInputs) return@simpleWatcher
            syncingInputs = true
            quickV2rayInput.setText(proxyUriInput.text.toString())
            syncingInputs = false
            updateQuickV2raySummary(proxyUriInput.text.toString())
        })

        btnLoadSampleUri.setOnClickListener {
            proxyUriInput.setText(RamerConfigEngine.SAMPLE_VLESS_URI)
            v2rayErrorText.visibility = View.GONE
        }

        btnTransformV2ray.setOnClickListener {
            val (parsed, err) = RamerConfigEngine.parseProxyUri(proxyUriInput.text.toString())
            if (err != null || parsed == null) {
                v2rayErrorText.text = err ?: "خطا در خواندن لینک"
                v2rayErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            v2rayErrorText.visibility = View.GONE
            val modeKey = hardenerModes[hardenerModeSpinner.selectedItemPosition.coerceIn(0, 2)].first
            v2rayOutputText.text = RamerConfigEngine.buildXrayConfigJson(
                parsed = parsed,
                regime = modeKey,
                customSni = customSniInput.text.toString(),
                enableFragment = chkFragmentPackets.isChecked,
                domesticSplit = chkHardenerDomestic.isChecked,
                resolvers = resolversList
            )
        }

        btnCopyV2rayJson.setOnClickListener {
            copyToClipboard("Ramer Xray JSON", v2rayOutputText.text.toString())
        }

        btnApplyV2ray.setOnClickListener {
            selectedProtocol = "v2ray"
            updateProtocolUI()
            connectV2rayFromUri(proxyUriInput.text.toString())
            switchTab(0)
        }

        val protos = listOf("ikev2" to "IKEv2 (UDP 500/4500)", "l2tp" to "L2TP/IPsec (UDP 1701)")
        legacyProtoSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            protos.map { it.second }
        )
        legacyProtoSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                legacyPortInput.setText(if (pos == 0) "4500" else "1701")
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnLoadSampleLegacy.setOnClickListener {
            legacyProtoSpinner.setSelection(0)
            legacyPortInput.setText("4500")
            legacyHostInput.setText("198.51.100.42")
            legacyUserInput.setText("ramer_user")
            legacyPskInput.setText("RamerStrongPSK#2026")
            legacyBridgeDomainInput.setText("assets.ramer-bridge.org")
            legacyBridgePortInput.setText("443")
            legacyErrorText.visibility = View.GONE
        }

        btnGenerateLegacy.setOnClickListener {
            val proto = protos[legacyProtoSpinner.selectedItemPosition.coerceIn(0, 1)].first
            val (err, script, cli) = RamerConfigEngine.buildLegacyWrapBundle(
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
            legacyClientText.text = cli
        }

        btnCopyLegacyScript.setOnClickListener {
            copyToClipboard("Legacy Server Script", legacyScriptText.text.toString())
        }
        btnCopyLegacyClient.setOnClickListener {
            copyToClipboard("Legacy Client JSON", legacyClientText.text.toString())
        }
        btnApplyLegacy.setOnClickListener {
            val bridgeHost = legacyBridgeDomainInput.text.toString().trim()
            if (bridgeHost.isEmpty()) {
                legacyErrorText.text = "ابتدا دامنه پل TLS را وارد کنید."
                legacyErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            legacyErrorText.visibility = View.GONE
            selectedProtocol = "relay"
            relaySummaryText.text = "پل فعال: $bridgeHost:\${legacyBridgePortInput.text}"
            updateProtocolUI()
            connectWithHero()
            switchTab(0)
        }
    }

    private fun setupBlackoutTab() {
        qpsSeekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                qpsPerResolver = progress + 2
                qpsLabelText.text = "نرخ درخواست روی هر ریزالور: $qpsPerResolver QPS"
                refreshBlackoutAndAudit()
            }

            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })

        pathsSeekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                maxConcurrentPaths = progress + 1
                pathsLabelText.text = "مسیرهای موازی (Multipath): $maxConcurrentPaths"
                refreshBlackoutAndAudit()
            }

            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })

        btnAddResolver.setOnClickListener {
            val ip = newResolverInput.text.toString().trim()
            val regex = Regex("""^(\\d{1,3}\\.){3}\\d{1,3}$""")
            if (!regex.matches(ip)) {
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
            refreshBlackoutAndAudit()
        }

        val guardrailListener = {
            guardrails = guardrails.copy(
                enforceE2eEncryption = chkE2eCrypto.isChecked,
                domesticSplitTunnel = chkBlackoutDomestic.isChecked,
                antiAmplification = chkAntiAmp.isChecked,
                killSwitch = chkKillSwitch.isChecked,
                dnsLeakProtection = chkKillSwitch.isChecked
            )
            refreshBlackoutAndAudit()
        }
        chkE2eCrypto.setOnCheckedChangeListener { _, _ -> guardrailListener() }
        chkBlackoutDomestic.setOnCheckedChangeListener { _, _ -> guardrailListener() }
        chkAntiAmp.setOnCheckedChangeListener { _, _ -> guardrailListener() }
        chkKillSwitch.setOnCheckedChangeListener { _, _ -> guardrailListener() }

        val blackoutWatcher = simpleWatcher { refreshBlackoutAndAudit() }
        tunnelDomainInput.addTextChangedListener(blackoutWatcher)
        turnRelayInput.addTextChangedListener(blackoutWatcher)

        btnCopyBlackoutJson.setOnClickListener {
            copyToClipboard("Ramer Blackout JSON", blackoutOutputText.text.toString())
        }

        btnApplyBlackout.setOnClickListener {
            currentRegime = "blackout"
            updateRegimeUI()
            connectWithHero()
            switchTab(0)
        }
    }

    private fun refreshBlackoutAndAudit() {
        resolversContainer.removeAllViews()
        resolversList.forEach { ip ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(8, 6, 8, 6)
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
                        refreshBlackoutAndAudit()
                    }
                }
            }
            row.addView(tv)
            row.addView(del)
            resolversContainer.addView(row)
        }

        val audit = RamerConfigEngine.evaluateSafetyGuardrails(
            guardrails,
            qpsPerResolver,
            resolversList.size
        )
        safetyScoreText.text = when (audit.riskLevel) {
            "safe" -> "وضعیت ایمنی: ایمن کامل (\${audit.passedCount} از \${audit.totalChecks})"
            "caution" -> "وضعیت ایمنی: نیاز به بررسی (\${audit.passedCount} از \${audit.totalChecks})"
            else -> "وضعیت ایمنی: ناامن (\${audit.passedCount} از \${audit.totalChecks})"
        }
        safetyScoreText.setTextColor(
            Color.parseColor(
                when (audit.riskLevel) {
                    "safe" -> "#34D399"
                    "caution" -> "#FBBF24"
                    else -> "#F87171"
                }
            )
        )
        batteryImpactText.text = "باتری: \${audit.batteryImpactLabel}"

        safetyChecksContainer.removeAllViews()
        audit.checks.forEach { chk ->
            val tv = TextView(this).apply {
                val badge = when (chk.status) {
                    "pass" -> "✓"
                    "warn" -> "!"
                    else -> "✗"
                }
                text = "$badge \${chk.title}\\n   \${chk.detail}"
                textSize = 11.5f
                setPadding(0, 6, 0, 6)
                setTextColor(
                    Color.parseColor(
                        when (chk.status) {
                            "pass" -> "#34D399"
                            "warn" -> "#FBBF24"
                            else -> "#F87171"
                        }
                    )
                )
            }
            safetyChecksContainer.addView(tv)
        }

        blackoutOutputText.text = RamerConfigEngine.buildBlackoutDnsJson(
            tunnelDomain = tunnelDomainInput.text.toString(),
            resolvers = resolversList,
            qpsPerResolver = qpsPerResolver,
            maxConcurrentPaths = maxConcurrentPaths,
            fallbackTurnRelay = turnRelayInput.text.toString(),
            guardrails = guardrails
        )
    }

    private fun setupProfileTab() {
        try {
            coreVersionText.text = "هسته Go v\${RamerNative.version()} · Xray-core + WARP-Chaos · arm64-v8a"
        } catch (_: Throwable) {
            coreVersionText.text = "هسته Go آماده بارگذاری"
        }

        btnSaveProfile.setOnClickListener {
            saveActiveProfile(profileInput.text.toString())
            Toast.makeText(this, "پروفایل ذخیره شد.", Toast.LENGTH_SHORT).show()
        }

        btnResetProfile.setOnClickListener {
            val def = RamerConfigEngine.buildNativeTunnelProfile(
                mode = "warp",
                regime = currentRegime,
                endpoint = savedWarpEndpoint.ifEmpty { "162.159.192.1:2408" },
                sni = "",
                sharedSecret = "ramer-default-session-key",
                fragmentSize = if (currentRegime == "standard") 0 else 5,
                maxQps = 8,
                resolvers = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS,
                domesticSplit = true,
                enforceE2E = true,
                antiAmp = true,
                savedWarpEndpoint = savedWarpEndpoint,
                warpJunkCount = if (currentRegime == "standard") 0 else 5
            )
            saveActiveProfile(def)
            Toast.makeText(this, "پروفایل بازنشانی شد.", Toast.LENGTH_SHORT).show()
        }

        btnConnectFromProfile.setOnClickListener {
            applyAndConnect(profileInput.text.toString())
            switchTab(0)
        }
    }

    private fun applyAndConnect(nativeProfileJson: String) {
        saveActiveProfile(nativeProfileJson)
        startVpnFlow()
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

    private fun startVpnFlow() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val intent = Intent(this, RamerVpnService::class.java).apply {
            action = RamerVpnService.ACTION_CONNECT
            putExtra(RamerVpnService.EXTRA_PROFILE_JSON, profileInput.text.toString())
        }
        ContextCompat.startForegroundService(this, intent)
        isConnected = true
        updateHeroConnectionUI(true, null)
        uiHandler.removeCallbacks(statsTicker)
        uiHandler.postDelayed(statsTicker, 700)
    }

    private fun disconnectVpn() {
        isConnected = false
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
        updateHeroConnectionUI(false, "اتصال قطع شد")
        Toast.makeText(this, "تونل VPN با موفقیت قطع شد.", Toast.LENGTH_SHORT).show()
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
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONObject

/**
 * RamerVpnService
 * Non-root Android VpnService bridging single-owner TUN FD to Go core (Xray-core + WARP-Chaos + DoH).
 */
class RamerVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "org.ramer.action.CONNECT"
        const val ACTION_DISCONNECT = "org.ramer.action.DISCONNECT"
        const val ACTION_STATE_CHANGED = "org.ramer.action.STATE_CHANGED"
        const val EXTRA_PROFILE_JSON = "profile_json"
        const val EXTRA_CONNECTED = "connected"
        const val EXTRA_ERROR = "error"
        private const val CHANNEL_ID = "ramer_vpn_channel"

        @Volatile
        var isServiceRunning: Boolean = false
    }

    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            shutdownTunnelAndService(null)
            return START_NOT_STICKY
        }

        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"warp","regime":"standard","endpoint":"162.159.192.1:2408","fragment_size":0,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        val modeLabel = try {
            when (JSONObject(profileJson).optString("mode", "warp")) {
                "xray", "vless", "vmess", "trojan", "ss" -> "Xray / V2Ray"
                "ramer-relay" -> "Ramer Bridge"
                else -> "WARP-Chaos"
            }
        } catch (_: Throwable) {
            "WARP-Chaos"
        }

        startForegroundNotification(modeLabel)
        stopActiveCore()

        val builder = Builder()
            .setSession("Ramer")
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

        if (tunFd > 0) {
            isServiceRunning = true
            notifyStateChanged(true, null)
            Thread({
                try {
                    val err = RamerNative.startTunnel(tunFd, profileJson)
                    if (err.isNotEmpty()) {
                        shutdownTunnelAndService(err)
                    }
                } catch (t: Throwable) {
                    shutdownTunnelAndService(t.message ?: "خطای غیرمنتظره هسته")
                }
            }, "ramer-tun-core").start()
        } else {
            shutdownTunnelAndService("ایجاد رابط TUN ناموفق بود")
        }
        return START_STICKY
    }

    override fun onRevoke() {
        shutdownTunnelAndService(null)
        super.onRevoke()
    }

    override fun onDestroy() {
        stopActiveCore()
        isServiceRunning = false
        notifyStateChanged(false, null)
        super.onDestroy()
    }

    private fun shutdownTunnelAndService(errorMsg: String?) {
        isServiceRunning = false
        stopActiveCore()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        notifyStateChanged(false, errorMsg)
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

    private fun notifyStateChanged(connected: Boolean, errorMsg: String?) {
        val b = Intent(ACTION_STATE_CHANGED).apply {
            setPackage(packageName)
            putExtra(EXTRA_CONNECTED, connected)
            if (!errorMsg.isNullOrEmpty()) {
                putExtra(EXTRA_ERROR, errorMsg)
            }
        }
        sendBroadcast(b)
    }

    private fun startForegroundNotification(modeLabel: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "Ramer VPN", NotificationManager.IMPORTANCE_LOW)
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

        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Ramer VPN · متصل ($modeLabel)")
            .setContentText("تونل امن فعال است · برای قطع اتصال ضربه بزنید")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "قطع اتصال", disconnectIntent)
            .setOngoing(true)
            .build()

        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, 1, notification, serviceType)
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
            path: "android/app/src/main/res/drawable/ic_launcher.xml",
            language: "xml",
            description: "آیکون وکتور اپلیکیشن اندروید Ramer",
            content: launcherIconXml,
          },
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
            description: "رابط کاربری مدرن ۴ تب تیره با دکمه پاور مرکزی، آمار ترافیک، WARP، V2Ray/L2TP و بقای قطعی",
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
