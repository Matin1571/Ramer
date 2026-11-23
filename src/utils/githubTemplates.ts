import type { GithubBuildConfig, RepoFileEntry } from '../types/ramer';
import { ANDROID_BRAND_PNG_BASE64 } from './androidBrandIcons';

export function generateGithubRepoFiles(cfg: GithubBuildConfig): RepoFileEntry[] {
  const safeName = cfg.appName.trim() || 'Ramer';
  const safePkg = cfg.packageId.trim() || 'org.ramer.client';
  const safeVersion = cfg.version.trim() || '1.0.7';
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
      `      - name: Resolve & Verify Go Core Dependencies`,
      `        working-directory: core`,
      `        run: |`,
      `          go mod tidy`,
      `          go mod download`,
      `          go test -v -ldflags="-checklinkname=0" ./transport`,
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
      `            CGO_LDFLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384" \\`,
      `            go build -v -buildmode=c-shared -trimpath \\`,
      `            -ldflags="-s -w -checklinkname=0 -extldflags=-Wl,-soname,libramercore.so,-z,max-page-size=16384,-z,common-page-size=16384" \\`,
      `            -o ../android/app/src/main/jniLibs/arm64-v8a/libramercore.so .`,
      `          "$TOOLCHAIN/llvm-objdump" -p ../android/app/src/main/jniLibs/arm64-v8a/libramercore.so | grep LOAD || true`,
      `          rm -f ../android/app/src/main/jniLibs/arm64-v8a/*.h`,
      ``,
      `      - name: Set up Gradle`,
      `        uses: gradle/actions/setup-gradle@v4`,
      `        with:`,
      `          gradle-version: '8.9'`,
      ``,
      `      - name: Build Android Debug APK`,
      `        working-directory: android`,
      `        run: |`,
      `          set -o pipefail`,
      `          gradle assembleDebug --no-daemon --console=plain 2>&1 | tee /tmp/gradle-build.log || {`,
      `            echo "=== KOTLIN / GRADLE ERROR DETAILS ==="`,
      `            grep -nE "^e:|Compilation error|FAILURE:|Execution failed|Unresolved reference|Type mismatch" -A 3 /tmp/gradle-build.log | tail -n 45 || tail -n 50 /tmp/gradle-build.log`,
      `            exit 1`,
      `          }`,
      ``,
      `      - name: Prepare Flat Android APK & SHA-256 Checksum`,
      `        run: |`,
      `          cp android/app/build/outputs/apk/debug/*.apk "${safeName}-Android-Debug.apk"`,
      `          sha256sum "${safeName}-Android-Debug.apk" | tee ramer-android.sha256`,
      ``,
      `      - name: Upload Android APK Artifact`,
      `        uses: actions/upload-artifact@v4`,
      `        with:`,
      `          name: ${safeName}-Android-Debug`,
      `          path: ${safeName}-Android-Debug.apk`,
      ``
    );
  }

  const goMod = `module github.com/ramer-net/ramer-core

go 1.24.0

require (
	github.com/bepass-org/warp-plus v1.2.6
	github.com/gorilla/websocket v1.5.3
	github.com/xjasonlyu/tun2socks/v2 v2.6.0
	github.com/xtls/xray-core v1.250803.0
	golang.org/x/crypto v0.40.0
	golang.zx2c4.com/wireguard v0.0.0-20250521234502-f333402bd9cb
)

require (
	github.com/Psiphon-Labs/psiphon-tls v0.0.0-20250318183125-2a2fae2db378 // indirect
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

static jstring ramerCToJstrUTF16(JNIEnv* env, const jchar* chars, jsize len) {
    if (chars == NULL || len <= 0) {
        jchar empty = 0;
        return (*env)->NewString(env, &empty, 0);
    }
    return (*env)->NewString(env, chars, len);
}
*/
import "C"
import (
	"strings"
	"unicode/utf16"
	"unsafe"

	"github.com/ramer-net/ramer-core/transport"
)

func returnCStringToJava(env *C.JNIEnv, val string) C.jstring {
	if env == nil {
		var zero C.jstring
		return zero
	}
	clean := strings.ToValidUTF8(val, "\\uFFFD")
	u16 := utf16.Encode([]rune(clean))
	if len(u16) == 0 {
		return C.ramerCToJstrUTF16(env, nil, 0)
	}
	buf := C.malloc(C.size_t(len(u16) * 2))
	if buf == nil {
		return C.ramerCToJstrUTF16(env, nil, 0)
	}
	defer C.free(buf)
	dst := unsafe.Slice((*uint16)(buf), len(u16))
	copy(dst, u16)
	return C.ramerCToJstrUTF16(env, (*C.jchar)(buf), C.jsize(len(u16)))
}

//export Java_${jniPkg}_RamerNative_startTunnel
func Java_${jniPkg}_RamerNative_startTunnel(env *C.JNIEnv, cls C.jclass, tunFd C.jint, profileJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, "native core panic recovered during start")
		}
	}()
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	if err := transport.StartTunnel(int64(tunFd), profileJSON); err != nil {
		return returnCStringToJava(env, err.Error())
	}
	return returnCStringToJava(env, "")
}

//export Java_${jniPkg}_RamerNative_stopTunnel
func Java_${jniPkg}_RamerNative_stopTunnel(env *C.JNIEnv, cls C.jclass) {
	defer func() {
		_ = recover()
	}()
	transport.StopTunnel()
}

//export Java_${jniPkg}_RamerNative_getStatsJson
func Java_${jniPkg}_RamerNative_getStatsJson(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, \`{"running":false,"connect_state":"idle"}\`)
		}
	}()
	return returnCStringToJava(env, transport.GetStatsJSON())
}

//export Java_${jniPkg}_RamerNative_registerWarp
func Java_${jniPkg}_RamerNative_registerWarp(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, \`{"registration_ok":false,"status_note":"native panic recovered"}\`)
		}
	}()
	return returnCStringToJava(env, transport.RegisterWarpAccountJSON())
}

//export Java_${jniPkg}_RamerNative_scanWarpEndpoints
func Java_${jniPkg}_RamerNative_scanWarpEndpoints(env *C.JNIEnv, cls C.jclass, privJ C.jstring, peerPubJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, \`{"ok":false,"endpoints":[],"error":"native panic recovered"}\`)
		}
	}()
	privC := C.ramerJstrToC(env, privJ)
	privStr := ""
	if privC != nil {
		privStr = C.GoString(privC)
		C.ramerReleaseJstr(env, privJ, privC)
	}
	peerC := C.ramerJstrToC(env, peerPubJ)
	peerStr := ""
	if peerC != nil {
		peerStr = C.GoString(peerC)
		C.ramerReleaseJstr(env, peerPubJ, peerC)
	}
	return returnCStringToJava(env, transport.ScanWarpEndpointsJSON(privStr, peerStr))
}

//export Java_${jniPkg}_RamerNative_testProxyDelay
func Java_${jniPkg}_RamerNative_testProxyDelay(env *C.JNIEnv, cls C.jclass, profileJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, \`{"ok":false,"delay_ms":-1,"error":"panic recovered"}\`)
		}
	}()
	cStr := C.ramerJstrToC(env, profileJ)
	profileJSON := ""
	if cStr != nil {
		profileJSON = C.GoString(cStr)
		C.ramerReleaseJstr(env, profileJ, cStr)
	}
	return returnCStringToJava(env, transport.TestProxyDelayJSON(profileJSON))
}

//export Java_${jniPkg}_RamerNative_scanPsiphonCdn
func Java_${jniPkg}_RamerNative_scanPsiphonCdn(env *C.JNIEnv, cls C.jclass, providerJ C.jstring, sniJ C.jstring) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, \`{"ok":false,"endpoints":[],"error":"native panic recovered"}\`)
		}
	}()
	provC := C.ramerJstrToC(env, providerJ)
	provStr := ""
	if provC != nil {
		provStr = C.GoString(provC)
		C.ramerReleaseJstr(env, providerJ, provC)
	}
	sniC := C.ramerJstrToC(env, sniJ)
	sniStr := ""
	if sniC != nil {
		sniStr = C.GoString(sniC)
		C.ramerReleaseJstr(env, sniJ, sniC)
	}
	return returnCStringToJava(env, transport.ScanPsiphonCdnJSON(provStr, sniStr))
}

//export Java_${jniPkg}_RamerNative_version
func Java_${jniPkg}_RamerNative_version(env *C.JNIEnv, cls C.jclass) (out C.jstring) {
	defer func() {
		if r := recover(); r != nil {
			out = returnCStringToJava(env, "3.3.0")
		}
	}()
	return returnCStringToJava(env, "3.3.0")
}

func main() {}
`;

  const goTransportEngine = `package transport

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
	Mode               string   \`json:"mode"\`
	Regime             string   \`json:"regime"\`
	Endpoint           string   \`json:"endpoint"\`
	SavedWarpEndpoint  string   \`json:"saved_warp_endpoint"\`
	WarpRegOk          bool     \`json:"warp_registration_ok"\`
	ConnectTimeoutSec  int      \`json:"connect_timeout_sec"\`
	Sni                string   \`json:"sni"\`
	SharedSecret       string   \`json:"shared_secret"\`
	MaxQPS             int      \`json:"max_qps_per_resolver"\`
	Resolvers          []string \`json:"resolvers"\`
	DomesticSuffixes   []string \`json:"domestic_suffixes"\`
	EnforceE2E         bool     \`json:"enforce_e2e_encryption"\`
	AntiAmpLock        bool     \`json:"anti_amplification_lock"\`
	LocalSocksAddr     string   \`json:"local_socks_addr"\`
	FragmentSize       int      \`json:"fragment_size"\`
	WarpPrivateKey     string   \`json:"warp_private_key"\`
	WarpPeerPublicKey  string   \`json:"warp_peer_public_key"\`
	WarpLocalIP        string   \`json:"warp_local_ip"\`
	WarpReserved       []int    \`json:"warp_reserved"\`
	WarpJunkCount      int      \`json:"warp_junk_count"\`
	WarpFallbacks      []string \`json:"warp_fallbacks"\`
	XrayConfigJSON     string   \`json:"xray_config_json"\`
	ProxyUuid          string   \`json:"proxy_uuid"\`
	ProxyPassword      string   \`json:"proxy_password"\`
	ProxyNetwork       string   \`json:"proxy_network"\`
	ProxyPath          string   \`json:"proxy_path"\`
	ProxySecurity      string   \`json:"proxy_security"\`
	PsiphonMode        string   \`json:"psiphon_mode"\`
	PsiphonDirectProto string   \`json:"psiphon_direct_proto"\`
	PsiphonRegion      string   \`json:"psiphon_region"\`
	PsiphonCdnHost     string   \`json:"psiphon_cdn_host"\`
	PsiphonCdnProvider string   \`json:"psiphon_cdn_provider"\`
	PsiphonCdnEdgeIps  string   \`json:"psiphon_cdn_edge_ips"\`
	PsiphonSshUser     string   \`json:"psiphon_ssh_user"\`
	PsiphonSshPass     string   \`json:"psiphon_ssh_pass"\`
	PsiphonDataDir     string   \`json:"psiphon_data_dir"\`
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

var mciWarpExtraEndpoints = []string{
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
	"143.204.68.18:443",
	"3.162.100.12:443",
}

var psiphonFastlyIps = []string{
	"151.101.1.57:443",
	"151.101.65.57:443",
	"151.101.129.57:443",
	"151.101.193.57:443",
	"146.75.78.133:443",
	"199.232.210.133:443",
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

var (
	lifecycleMu       sync.Mutex
	activeMu          sync.Mutex
	activeEngine      *Engine
	tunMu             sync.Mutex
	tunEngineOn       bool
	activePsiphonMu   sync.Mutex
	activePsiphonDone chan struct{}
)

// Engine orchestrates strict protocol-isolated tunneling:
// Xray-core (V2Ray/REALITY/WG), WARP WireGuard netstack, standalone Psiphon Core, or Telegram-only DNS.
type Engine struct {
	running            atomic.Bool
	tunFd              atomic.Int64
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
	connectState     atomic.Value // "connecting" | "connected" | "failed"
	activeWarpEP     atomic.Value
	activeTransport  atomic.Value
	lastError        atomic.Value
	stopCh           chan struct{}
	stopOnce         sync.Once
	baseUp           int64
	baseDown         int64
	bytesUp          atomic.Int64
	bytesDown        atomic.Int64
	tunActive        bool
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
	if prof.ConnectTimeoutSec < 15 || prof.ConnectTimeoutSec > 180 {
		prof.ConnectTimeoutSec = 120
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
		prof.Mode = "warp"
	}

	aead, err := DeriveAEAD(prof.SharedSecret)
	if err != nil {
		return err
	}

	snap := statistic.DefaultManager.Snapshot()
	eng := &Engine{
		profile:            prof,
		timeoutSec:         prof.ConnectTimeoutSec,
		aead:               aead,
		httpClient:         newFragmentedHTTPClient(prof.FragmentSize),
		stopCh:             make(chan struct{}),
		mciDialTracker:     newMciDialGuard(),
		psiphonDialTracker: newMciDialGuard(),
		mciStallSig:        make(chan struct{}, 8),
		baseUp:             int64(snap.UploadTotal),
		baseDown:           int64(snap.DownloadTotal),
	}
	eng.tunFd.Store(tunFd)
	eng.activeWarpEP.Store("")
	eng.lastError.Store("")
	eng.connectState.Store("connecting")
	eng.activeTransport.Store("در حال آماده‌سازی هسته اتصال...")
	eng.running.Store(true)

	isXrayMode := prof.Mode == "xray" || prof.Mode == "vless" || prof.Mode == "vmess" || prof.Mode == "trojan" || prof.Mode == "ss" || prof.Mode == "wireguard" || prof.Mode == "socks" || prof.Mode == "http"
	if isXrayMode {
		if strings.TrimSpace(prof.XrayConfigJSON) == "" {
			eng.markFailed("پیکربندی Xray خالی است؛ لطفاً لینک V2Ray معتبر وارد کنید.", "خطای پیکربندی V2Ray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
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
			eng.markFailed("خطای پیکربندی Xray: "+loadErr.Error(), "خطای پیکربندی Xray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			eng.markFailed("خطای ساخت هسته Xray: "+newErr.Error(), "خطای ساخت هسته Xray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			eng.markFailed("خطای اجرای Xray: "+startErr.Error(), "خطای اجرای Xray")
			if fd := eng.tunFd.Swap(-1); fd > 0 {
				_ = syscall.Close(int(fd))
			}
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
				if fd := eng.tunFd.Swap(-1); fd > 0 {
					_ = syscall.Close(int(fd))
				}
				return fmt.Errorf("socks listener failed: %w", lErr)
			}
			prof.LocalSocksAddr = ln.Addr().String()
			eng.profile.LocalSocksAddr = prof.LocalSocksAddr
		}
		eng.listener = ln
		go eng.serveSocksLoop()

		switch prof.Mode {
		case "warp":
			go eng.startWarpSession()
		case "psiphon":
			go eng.startPsiphonSession()
		case "blackout-dns":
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
		tunMtu := 1280
		if prof.Mode == "warp" && (prof.Regime == "severe" || prof.Regime == "blackout" || prof.Regime == "extreme") {
			tunMtu = 1200
		}
		key := &engine.Key{
			Device:   fmt.Sprintf("fd://%d", tunFd),
			Proxy:    "socks5://" + prof.LocalSocksAddr,
			MTU:      tunMtu,
			LogLevel: "error",
		}
		tunMu.Lock()
		if tunEngineOn {
			engine.Stop()
			tunEngineOn = false
			time.Sleep(50 * time.Millisecond)
		}
		engine.Insert(key)
		engine.Start()
		tunEngineOn = true
		tunMu.Unlock()
		eng.tunActive = true
	}

	return nil
}

func (e *Engine) markFailed(errMsg, transportMsg string) {
	e.warpReady.Store(false)
	e.psiphonReady.Store(false)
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
		Ok      bool   \`json:"ok"\`
		DelayMs int64  \`json:"delay_ms"\`
		Error   string \`json:"error"\`
	}
	encodeResp := func(ok bool, ms int64, errStr string) string {
		b, _ := json.Marshal(delayResp{Ok: ok, DelayMs: ms, Error: errStr})
		return string(b)
	}

	var rawXray string
	var wrapper struct {
		XrayConfigJSON string \`json:"xray_config_json"\`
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

// startPsiphonSession connects Psiphon using user SSH/OSSH/Conduit/Multi-CDN Fronting
// (Amazon CloudFront, Fastly, Cloudflare, Azure, Google) and regime-adapted TLS-Record-Split + Ghost-MASQUE rescue.
func (e *Engine) startPsiphonSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	mode := strings.ToLower(strings.TrimSpace(e.profile.PsiphonMode))
	if mode == "" {
		mode = "auto"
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

	e.activeTransport.Store(fmt.Sprintf("Psiphon (%s/%s): آماده‌سازی هسته ضد فیلتر...", mode, cdnProvider))

	// Path 1: Custom SSH / OSSH / TLS-OSSH server if user provided endpoint + credentials
	ep := strings.TrimSpace(e.profile.Endpoint)
	sshUser := strings.TrimSpace(e.profile.PsiphonSshUser)
	sshPass := strings.TrimSpace(e.profile.PsiphonSshPass)
	if ep != "" && sshUser != "" && (mode == "direct" || mode == "auto" || mode == "cdn-fronting") {
		e.activeTransport.Store(fmt.Sprintf("Psiphon SSH/OSSH (%s): در حال احراز هویت...", ep))
		client, err := e.dialPsiphonSSH(ep, sshUser, sshPass, directProto, cdnHost)
		if err == nil && client != nil {
			e.mu.Lock()
			if !e.running.Load() {
				e.mu.Unlock()
				_ = client.Close()
				return
			}
			e.sshClient = client
			e.mu.Unlock()
			e.psiphonReady.Store(true)
			e.markConnected(fmt.Sprintf("Psiphon متصل (%s · %s)", strings.ToUpper(directProto), ep), false)
			return
		}
		if mode == "direct" && (directProto == "ssh" || directProto == "ossh" || directProto == "tls-ossh") {
			errStr := "اتصال Psiphon SSH/OSSH ناموفق بود"
			if err != nil {
				errStr += ": " + err.Error()
			}
			e.markFailed(errStr, "خطای Psiphon SSH")
			return
		}
	}

	// Path 2: Built-in Free Psiphon Engine with Multi-CDN Clean Edge Steering + TLS Record Split
	var label string
	switch mode {
	case "cdn-fronting":
		label = "CDN-Fronting"
		e.activeTransport.Store(fmt.Sprintf("Psiphon CDN Fronting (%s): اسکن IPهای تمیز CloudFront/Fastly/CF...", cdnProvider))
	case "conduit":
		label = "Conduit"
		e.activeTransport.Store("Psiphon Conduit: تست رله اشتراکی + چندمسیره...")
	case "direct":
		label = "Direct-" + strings.ToUpper(directProto)
		if directProto == "meek" {
			label = "Meek-CDN"
		}
	default:
		label = "Auto"
		if directProto == "meek" {
			label = "Meek"
		}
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
	case "cloudfront":
		return "d1.cloudfront.net"
	case "fastly":
		return "global.fastly.net"
	case "azure":
		return "ajax.aspnetcdn.com"
	case "google":
		return "fonts.googleapis.com"
	case "cloudflare":
		return "cloudflare-dns.com"
	default:
		return "d1.cloudfront.net"
	}
}

func classifyPsiphonCdnProvider(host, preferredProvider string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "" {
		switch {
		case strings.Contains(h, "cloudfront.net") || strings.Contains(h, "amazonaws.com"):
			return "cloudfront"
		case strings.Contains(h, "fastly.net") || strings.Contains(h, "fastlylb.net") || strings.Contains(h, "fastly"):
			return "fastly"
		case strings.Contains(h, "azureedge.net") || strings.Contains(h, "msecnd.net") || strings.Contains(h, "aspnetcdn.com") || strings.Contains(h, "trafficmanager.net"):
			return "azure"
		case strings.Contains(h, "googleapis.com") || strings.Contains(h, "appspot.com") || strings.Contains(h, "gstatic.com") || strings.Contains(h, "googleusercontent.com") || strings.Contains(h, "ggpht.com"):
			return "google"
		case strings.Contains(h, "cloudflare") || strings.Contains(h, "workers.dev") || strings.Contains(h, "pages.dev"):
			return "cloudflare"
		case strings.Contains(h, "akamai") || strings.Contains(h, "edgesuite"):
			return "fastly"
		}
	}
	pref := strings.ToLower(strings.TrimSpace(preferredProvider))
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
		return r == ',' || r == ';' || r == ' ' || r == '\\n' || r == '\\r' || r == '\\t'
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
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "cloudfront":
		return append([]string(nil), psiphonCloudFrontIps...)
	case "fastly":
		return append([]string(nil), psiphonFastlyIps...)
	case "cloudflare":
		return append([]string(nil), psiphonCloudflareCdnIps...)
	case "azure":
		return append([]string(nil), psiphonAzureCdnIps...)
	case "google":
		return append([]string(nil), psiphonGoogleCdnIps...)
	default:
		out := make([]string, 0, 20)
		out = append(out, psiphonCloudFrontIps[:5]...)
		out = append(out, psiphonFastlyIps[:4]...)
		out = append(out, psiphonCloudflareCdnIps[:4]...)
		out = append(out, psiphonAzureCdnIps[:2]...)
		out = append(out, psiphonGoogleCdnIps[:2]...)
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

// probePsiphonCdnEdge verifies real reachability (TCP -> TLS Record-Split Handshake -> HTTPS response)
// so ISP-throttled or TLS-resetting CDN IPs are automatically filtered out.
func probePsiphonCdnEdge(ipPort, sni, regime string, timeout time.Duration) (int64, bool) {
	if timeout < 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}
	start := time.Now()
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
	tlsSni := strings.TrimSpace(sni)
	if tlsSni == "" {
		tlsSni = "d1.cloudfront.net"
	}
	tConn := tls.Client(fragConn, &tls.Config{
		ServerName:         tlsSni,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	})
	if err := tConn.Handshake(); err != nil {
		return 0, false
	}
	// Verify real HTTP/TLS data flows back (catches post-ClientHello passive blackholes)
	_, wErr := io.WriteString(tConn, fmt.Sprintf("HEAD / HTTP/1.1\\r\\nHost: %s\\r\\nUser-Agent: Mozilla/5.0\\r\\nConnection: close\\r\\n\\r\\n", tlsSni))
	if wErr != nil {
		_ = tConn.Close()
		return 0, false
	}
	buf := make([]byte, 32)
	rn, _ := tConn.Read(buf)
	_ = tConn.Close()
	if rn <= 0 {
		return 0, false
	}
	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}
	return rtt, true
}

type PsiphonCdnScannedEdge struct {
	Endpoint  string \`json:"endpoint"\`
	Provider  string \`json:"provider"\`
	Sni       string \`json:"sni"\`
	LatencyMs int64  \`json:"latency_ms"\`
}

type psiphonCdnScanResponse struct {
	Ok        bool                    \`json:"ok"\`
	Best      string                  \`json:"best"\`
	Endpoints []PsiphonCdnScannedEdge \`json:"endpoints"\`
	Error     string                  \`json:"error"\`
}

func scanPsiphonCdnEdges(provider, sni, regime string, extraEdges []string, maxBudget time.Duration) []PsiphonCdnScannedEdge {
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
		addCand(u, provNorm, effSni)
	}
	if provNorm == "auto" {
		for _, ep := range psiphonCloudFrontIps[:5] {
			addCand(ep, "cloudfront", "d1.cloudfront.net")
		}
		for _, ep := range psiphonFastlyIps[:4] {
			addCand(ep, "fastly", "global.fastly.net")
		}
		for _, ep := range psiphonCloudflareCdnIps[:4] {
			addCand(ep, "cloudflare", "cloudflare-dns.com")
		}
		for _, ep := range psiphonAzureCdnIps[:2] {
			addCand(ep, "azure", "ajax.aspnetcdn.com")
		}
		for _, ep := range psiphonGoogleCdnIps[:2] {
			addCand(ep, "google", "fonts.googleapis.com")
		}
	} else {
		for _, ep := range poolForPsiphonProvider(provNorm) {
			addCand(ep, provNorm, effSni)
		}
	}

	if len(cands) == 0 {
		return nil
	}
	if maxBudget < 1500*time.Millisecond {
		maxBudget = 2800 * time.Millisecond
	}

	var mu sync.Mutex
	var results []PsiphonCdnScannedEdge
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	stopDeadline := time.Now().Add(maxBudget)

	for _, c := range cands {
		if time.Now().After(stopDeadline) {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(item cand) {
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

// ScanPsiphonCdnJSON scans clean multi-CDN edge IPs (CloudFront, Fastly, Cloudflare, Azure, Google) for Shir-o-Khorshid CDN Fronting.
func ScanPsiphonCdnJSON(provider, sni string) string {
	encode := func(r psiphonCdnScanResponse) string {
		b, err := json.Marshal(r)
		if err != nil {
			return \`{"ok":false,"endpoints":[],"error":"marshal error"}\`
		}
		return string(b)
	}
	results := scanPsiphonCdnEdges(provider, sni, "severe", nil, 5500*time.Millisecond)
	if len(results) == 0 {
		return encode(psiphonCdnScanResponse{
			Ok:        false,
			Endpoints: []PsiphonCdnScannedEdge{},
			Error:     "هیچ IP تمیز CDN پاسخ HTTPS نداد؛ می‌توانید IP دلخواه از اسکنر شیر و خورشید وارد کنید.",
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
	defaults := []string{"", "DE", "NL", "GB", "AT", "CH", "US", "FI", "FR"}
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

	// Non-TLS binary SSH/OSSH banner/initial writes: preserve framing speed in standard/normal, gentle split in severe/blackout
	if c.writesDone < 2 && len(p) > 20 && c.regime != "standard" {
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

// establishPsiphonFreeBackbone runs Psiphon Tunnel Core standalone with Multi-CDN Fronting Edge Steering,
// Shir-o-Khorshid style clean Edge IP warming, persistent BoltDB discovery, and background Ghost-MASQUE rescue.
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

	// Ensure any previous wpPsiphon controller releases psiphon.boltdb cleanly before starting.
	activePsiphonMu.Lock()
	prevGlobalDone := activePsiphonDone
	activePsiphonMu.Unlock()
	if prevGlobalDone != nil {
		select {
		case <-prevGlobalDone:
		case <-e.stopCh:
			return
		case <-time.After(1400 * time.Millisecond):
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

	// Warm up clean CDN edges (CloudFront / Fastly / Cloudflare / Azure / Google) before Psiphon starts dialing
	if mode == "cdn-fronting" || mode == "auto" || directProto == "meek" || e.profile.Regime == "severe" || e.profile.Regime == "blackout" {
		if e.running.Load() && time.Until(deadline) > 12*time.Second {
			edges := scanPsiphonCdnEdges(cdnProvider, cdnHost, e.profile.Regime, userEdges, 2800*time.Millisecond)
			if len(edges) > 0 {
				bridge.updateVerifiedEdges(edges)
				e.activeTransport.Store(fmt.Sprintf("Psiphon (%s): %d IP تمیز CDN آماده شد (%dms)", modeLabel, len(edges), edges[0].LatencyMs))
			}
		}
	}

	baseDir := strings.TrimSpace(e.profile.PsiphonDataDir)
	if baseDir == "" {
		baseDir = filepath.Join(os.TempDir(), "ramvpn-psiphon")
	}
	if mkErr := os.MkdirAll(baseDir, 0o700); mkErr != nil {
		if tmpBase, tmpErr := os.MkdirTemp("", "ramvpn-psiphon-base-*"); tmpErr == nil {
			baseDir = tmpBase
		} else {
			if e.running.Load() {
				e.markFailed("عدم دسترسی به پوشه ذخیره Psiphon: "+mkErr.Error(), "خطای حافظه Psiphon")
			}
			return
		}
	}
	primaryDir := filepath.Join(baseDir, "primary")
	_ = os.MkdirAll(primaryDir, 0o700)

	countries := buildPsiphonCountryCycle(e.profile.PsiphonRegion)
	lastErrMsg := ""

	// Background Ghost-MASQUE pre-warmer for severe/blackout/conduit/attempt>=1 so failover adds ZERO extra delay
	var bgMasqueOnce sync.Once
	startBgMasqueWarmup := func() {
		bgMasqueOnce.Do(func() {
			go func() {
				defer func() { _ = recover() }()
				mCtx, mCancel := context.WithTimeout(context.Background(), 14*time.Second)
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

	for attempt := 0; e.running.Load() && time.Now().Before(deadline); attempt++ {
		remTotal := time.Until(deadline)
		if remTotal < 3*time.Second {
			break
		}

		bridge.attempt.Store(int32(attempt))
		country := countries[attempt%len(countries)]
		countryLabel := country
		if countryLabel == "" {
			countryLabel = "Auto"
		}

		var stageDesc string
		var stageBudget time.Duration
		switch attempt {
		case 0:
			// Patient 46s runway preserving BoltDB so OSL/Tactics/Fronted-Meek bootstrap cleanly without premature kill!
			stageBudget = 46 * time.Second
			if mode == "cdn-fronting" {
				bridge.strictWebPorts.Store(true)
				stageDesc = fmt.Sprintf("CDN Fronting (%s · %s)", cdnProvider, countryLabel)
			} else if e.profile.Regime == "blackout" {
				stageDesc = fmt.Sprintf("ضد قطعی Multi-CDN + TLS Split (%s)", countryLabel)
			} else if e.profile.Regime == "severe" {
				stageDesc = fmt.Sprintf("ضد اختلال شدید + Fronted Meek (%s)", countryLabel)
			} else {
				stageDesc = fmt.Sprintf("مسیر هوشمند %s (%s)", modeLabel, countryLabel)
			}
		case 1:
			bridge.strictWebPorts.Store(false)
			startBgMasqueWarmup()
			stageBudget = 36 * time.Second
			if leg := bridge.masqueLeg.Load(); leg != nil && !leg.retired.Load() {
				stageDesc = fmt.Sprintf("Ghost-MASQUE H2 + %s (%s)", modeLabel, countryLabel)
			} else {
				stageDesc = fmt.Sprintf("اسکن عمیق CDN + TLS Split (%s)", countryLabel)
			}
		default:
			bridge.strictWebPorts.Store(false)
			startBgMasqueWarmup()
			stageBudget = 34 * time.Second
			if leg := bridge.masqueLeg.Load(); leg != nil && !leg.retired.Load() {
				stageDesc = fmt.Sprintf("Ghost-MASQUE + %s (%s)", modeLabel, countryLabel)
			} else {
				stageDesc = fmt.Sprintf("چرخش کشور و پورت (%s)", countryLabel)
			}
		}

		if rem := time.Until(deadline); rem < stageBudget || rem <= 24*time.Second {
			stageBudget = rem
		}
		if stageBudget < 2*time.Second {
			break
		}

		attemptDataDir := primaryDir
		isTempDir := false
		if attempt > 0 {
			if tmpSub, tErr := os.MkdirTemp("", "ramvpn-psi-*"); tErr == nil {
				clonePsiphonDbInto(primaryDir, tmpSub)
				attemptDataDir = tmpSub
				isTempDir = true
			}
		}

		psiphonAddrPort, apErr := allocateFreeLoopbackAddrPort()
		if apErr != nil {
			lastErrMsg = apErr.Error()
			continue
		}

		pCtx, pCancel := context.WithCancel(context.Background())
		attemptDone := make(chan struct{})
		e.mu.Lock()
		if !e.running.Load() {
			e.mu.Unlock()
			pCancel()
			close(attemptDone)
			if isTempDir {
				_ = os.RemoveAll(attemptDataDir)
			}
			return
		}
		e.psiphonCancel = pCancel
		e.psiphonDone = attemptDone
		e.mu.Unlock()

		activePsiphonMu.Lock()
		activePsiphonDone = attemptDone
		activePsiphonMu.Unlock()

		runErrCh := make(chan error, 1)
		go func(dir string, cCode string, ap netip.AddrPort) {
			defer close(attemptDone)
			defer func() {
				if r := recover(); r != nil {
					select {
					case runErrCh <- fmt.Errorf("psiphon panic: %v", r):
					default:
					}
				}
			}()
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			runErrCh <- wpPsiphon.RunPsiphon(pCtx, logger, bridgeAddrPort, dir, ap, cCode)
		}(attemptDataDir, country, psiphonAddrPort)

		psiphonAddrStr := psiphonAddrPort.String()
		e.activeTransport.Store(fmt.Sprintf("Psiphon (%s): %s...", modeLabel, stageDesc))

		attemptDeadline := time.Now().Add(stageBudget)
		if attemptDeadline.After(deadline) {
			attemptDeadline = deadline
		}
		attemptStart := time.Now()
		bgWarmupTriggered := false
		firstWait := true
		exitedEarly := false

		for e.running.Load() && time.Now().Before(attemptDeadline) {
			if !bgWarmupTriggered && time.Since(attemptStart) >= 16*time.Second &&
				(e.profile.Regime == "severe" || e.profile.Regime == "blackout" || mode == "conduit" || mode == "auto") {
				bgWarmupTriggered = true
				startBgMasqueWarmup()
			}
			if firstWait {
				firstWait = false
				select {
				case <-e.stopCh:
					pCancel()
					return
				case rErr := <-runErrCh:
					if rErr != nil {
						lastErrMsg = rErr.Error()
					}
					exitedEarly = true
				case <-time.After(450 * time.Millisecond):
				}
				if exitedEarly {
					break
				}
			}

			select {
			case <-e.stopCh:
				pCancel()
				return
			case rErr := <-runErrCh:
				if rErr != nil {
					lastErrMsg = rErr.Error()
				}
				exitedEarly = true
			default:
			}
			if exitedEarly {
				break
			}

			stepBudget := 3000 * time.Millisecond
			if rem := time.Until(attemptDeadline); rem < stepBudget {
				stepBudget = rem
			}
			if stepBudget < 800*time.Millisecond {
				break
			}

			if probeErr := probePsiphonSocks5Ready(psiphonAddrStr, stepBudget); probeErr == nil {
				e.mu.Lock()
				if !e.running.Load() {
					e.mu.Unlock()
					pCancel()
					return
				}
				e.psiphonSocksAddr = psiphonAddrStr
				if isTempDir {
					e.psiphonTempDir = attemptDataDir
				}
				e.mu.Unlock()
				e.psiphonReady.Store(true)
				e.markConnected(fmt.Sprintf("Psiphon متصل (%s · %s)", modeLabel, stageDesc), false)
				return
			}

			select {
			case <-e.stopCh:
				pCancel()
				return
			case rErr := <-runErrCh:
				if rErr != nil {
					lastErrMsg = rErr.Error()
				}
				exitedEarly = true
			case <-time.After(400 * time.Millisecond):
			}
			if exitedEarly {
				break
			}
		}

		// Fast cancel + interrupt bridge sockets before advancing to next stage
		pCancel()
		bridge.closeAllConns()
		select {
		case <-attemptDone:
		case <-e.stopCh:
			if isTempDir {
				go func(dir string) { _ = os.RemoveAll(dir) }(attemptDataDir)
			}
			return
		case <-time.After(900 * time.Millisecond):
		}
		if e.psiphonDialTracker != nil {
			e.psiphonDialTracker.quarantineRecent(40 * time.Second)
		}
		if isTempDir {
			go func(dir string) { _ = os.RemoveAll(dir) }(attemptDataDir)
		}
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Psiphon (%s) تا %d ثانیه برقرار نشد؛ لطفاً کشور، حالت شبکه یا IP تمیز CDN (شیر و خورشید) را بررسی کنید.", modeLabel, e.timeoutSec)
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

type psiphonSocksBridge struct {
	regime         string
	mode           string
	directProto    string
	cdnProvider    string
	cdnHost        string
	userEdges      []string
	edgesMu        sync.RWMutex
	edgesByProv    map[string][]string
	allScanned     []string
	guard          *mciDialGuard
	frontIp        string
	attempt        atomic.Int32
	strictWebPorts atomic.Bool
	masqueLeg      atomic.Pointer[mciSwarmLeg]
	connsMu        sync.Mutex
	activeConns    map[net.Conn]struct{}
}

func (b *psiphonSocksBridge) setOptions(mode, directProto, cdnProvider, cdnHost string, userEdges []string) {
	b.mode = strings.ToLower(strings.TrimSpace(mode))
	b.directProto = strings.ToLower(strings.TrimSpace(directProto))
	b.cdnProvider = strings.ToLower(strings.TrimSpace(cdnProvider))
	b.cdnHost = strings.TrimSpace(cdnHost)
	b.userEdges = append([]string(nil), userEdges...)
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

func (b *psiphonSocksBridge) buildCandidateTargets(host string, port int) []string {
	portStr := strconv.Itoa(port)
	var out []string
	seen := make(map[string]bool)
	addTarget := func(addr string) {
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
		out = append(out, addr)
	}

	isWebPort := port == 443 || port == 80 || port == 8443 || port == 2053 || port == 2083
	parsedIP := net.ParseIP(host)
	prov := classifyPsiphonCdnProvider(host, b.cdnProvider)

	// 1. User-supplied clean CDN Edge IPs (Shir-o-Khorshid style) take top priority for HTTPS/HTTP CDN dials
	if isWebPort && len(b.userEdges) > 0 && (b.mode == "cdn-fronting" || b.directProto == "meek" || parsedIP == nil) {
		for _, ue := range b.userEdges {
			ue = strings.TrimSpace(ue)
			if uh, _, err := net.SplitHostPort(ue); err == nil && uh != "" {
				addTarget(net.JoinHostPort(uh, portStr))
			} else if cleanHost := strings.Trim(ue, "[]"); cleanHost != "" {
				addTarget(net.JoinHostPort(cleanHost, portStr))
			}
		}
	}

	// 2. Scanned verified clean CDN edge IPs matching the detected CDN provider
	if isWebPort && parsedIP == nil {
		b.edgesMu.RLock()
		if list := b.edgesByProv[prov]; len(list) > 0 {
			for _, ep := range list {
				if eh, _, err := net.SplitHostPort(ep); err == nil {
					addTarget(net.JoinHostPort(eh, portStr))
				}
			}
		}
		// If detected prov is known CDN, prioritize matching pool BEFORE resolved IPs (carrier may throttle default CDN edge)
		if prov != "auto" && (b.mode == "cdn-fronting" || b.regime == "severe" || b.regime == "blackout") {
			for _, ep := range poolForPsiphonProvider(prov) {
				if len(out) >= 5 {
					break
				}
				if eh, _, err := net.SplitHostPort(ep); err == nil {
					addTarget(net.JoinHostPort(eh, portStr))
				}
			}
		}
		b.edgesMu.RUnlock()
	}

	// 3. DoH / clean resolved A-records for domain targets
	if parsedIP != nil {
		if !isPsiphonSinkholeIP(parsedIP) {
			addTarget(net.JoinHostPort(parsedIP.String(), portStr))
		}
	} else {
		for _, ipStr := range resolvePsiphonCleanIPs(host, b.regime) {
			addTarget(net.JoinHostPort(ipStr, portStr))
		}
		if len(out) == 0 {
			addTarget(net.JoinHostPort(host, portStr))
		}
	}

	// 4. Optional legacy single frontIp fallback
	if b.frontIp != "" && port == 443 && parsedIP == nil {
		if fHost, _, fErr := net.SplitHostPort(b.frontIp); fErr == nil && fHost != "" {
			addTarget(net.JoinHostPort(fHost, "443"))
		}
	}

	// 5. Fallback scanned CDN edge IPs if hostname isn't resolving in blackout mode
	if b.regime == "blackout" && port == 443 && parsedIP == nil && len(out) < 3 {
		b.edgesMu.RLock()
		for _, ep := range b.allScanned {
			if len(out) >= 4 {
				break
			}
			addTarget(ep)
		}
		b.edgesMu.RUnlock()
	}
	return out
}

// racePsiphonDial performs Happy-Eyeballs concurrent dialing across up to 3 candidate targets so blocked IPs never stall 6.5s.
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
			if idx > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Duration(idx*120) * time.Millisecond):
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
					b.guard.markBad(res.host, 25*time.Second)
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
// with anti-sinkhole Multi-DoH resolution, TLS Record Splitting, Happy-Eyeballs CDN steering, and Ghost-MASQUE failover.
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
	// In strict CDN-Fronting Stage 1, skip raw blocked SSH/OSSH random-port workers immediately so Psiphon converges on CDN Fronting
	if b.strictWebPorts.Load() && !isWebPort {
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	candidates := b.buildCandidateTargets(host, port)
	if len(candidates) == 0 {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Stage-2/3 Rescue Feeder: if Ghost-MASQUE HTTP/2 leg is active, carry Psiphon inside it.
	var remote net.Conn
	usedMasque := false
	if leg := b.masqueLeg.Load(); leg != nil && !leg.retired.Load() {
		dCtx, dCancel := context.WithTimeout(context.Background(), 5500*time.Millisecond)
		mConn, mErr := leg.dialTarget(dCtx, candidates[0])
		dCancel()
		if mErr != nil && net.ParseIP(host) == nil {
			dCtx2, dCancel2 := context.WithTimeout(context.Background(), 5500*time.Millisecond)
			mConn, mErr = leg.dialTarget(dCtx2, net.JoinHostPort(host, strconv.Itoa(port)))
			dCancel2()
		}
		if mErr == nil && mConn != nil {
			remote = mConn
			usedMasque = true
		}
	}

	dialHost := ""
	if remote == nil {
		dialTimeout := 3800 * time.Millisecond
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
		}
	}

	b.trackConn(remote)
	defer func() {
		b.untrackConn(remote)
		_ = remote.Close()
	}()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	var dst net.Conn = remote
	if !usedMasque {
		dst = &psiphonSmartConn{
			Conn:    remote,
			regime:  b.regime,
			attempt: int(b.attempt.Load()),
		}
	}

	var firstReadOk atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cpBuf := make([]byte, 16*1024)
		_, _ = io.CopyBuffer(dst, c, cpBuf)
		closeMciWriteHalf(dst)
	}()
	go func() {
		defer wg.Done()
		cpBuf := make([]byte, 16*1024)
		for {
			n, rErr := dst.Read(cpBuf)
			if n > 0 {
				firstReadOk.Store(true)
				if _, wErr := c.Write(cpBuf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		if !firstReadOk.Load() && !usedMasque && b.guard != nil && dialHost != "" {
			b.guard.markBad(dialHost, 40*time.Second)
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
		httpReq := fmt.Sprintf("HEAD /generate_204 HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n", host)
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
		inner:     conn.NewDefaultBind(),
		reserved:  reservedBytes,
		junkCount: junkCount,
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	ipc := fmt.Sprintf(
		"private_key=%s\\npublic_key=%s\\nendpoint=%s\\nallowed_ip=0.0.0.0/0\\nallowed_ip=::/0\\npersistent_keepalive_interval=%d\\n",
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
		e.activeTransport.Store("در حال دریافت کلید WARP از کلودفلر...")
		acct := registerWarpAccount()
		if !acct.RegistrationOk && privB64 == "" {
			e.markFailed("ثبت‌نام WARP با کلودفلر برقرار نشد؛ اتصال اینترنت را بررسی کنید.", "خطای ثبت‌نام WARP")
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
		e.markFailed("کلید WARP نامعتبر است؛ یک‌بار کلید جدید بسازید.", "کلید WARP نامعتبر")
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

	baseJunk := e.profile.WarpJunkCount
	if baseJunk == 0 && (e.profile.Regime == "mci" || e.profile.Regime == "extreme" || e.profile.Regime == "severe" || e.profile.Regime == "blackout") {
		baseJunk = 5
	} else if baseJunk == 0 && e.profile.Regime == "normal" {
		baseJunk = 2
	}

	if isMciWarpRegime(e.profile.Regime) {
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

	// Step 2: Parallel batches of 3 across remaining clean Cloudflare ports with junk diversity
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
		e.activeTransport.Store(fmt.Sprintf("جست‌وجوی موازی درگاه‌های WARP (%s...)", batch[0]))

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
			e.activateWarpWinner(winner, privHex, peerHex, localAddr, reservedBytes, baseJunk, candidates)
			return
		}
	}

	if e.running.Load() {
		e.markFailed(
			fmt.Sprintf("اتصال WARP برقرار نشد (تایم‌اوت %d ثانیه). احتمالاً پورت‌های UDP وارپ روی این اپراتور بسته است؛ از Psiphon یا V2Ray استفاده کنید.", e.timeoutSec),
			"اتصال WARP ناموفق",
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
	e.markConnected("WARP متصل ("+win.ep+")", true)
	go e.monitorWarpHealth(privHex, peerHex, localAddr, reservedBytes, baseJunk, candidates)
}

// monitorWarpHealth detects carrier UDP session drops (common on MCI / Hamrah-e-Aval) and hot-swaps to a fresh port/endpoint.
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

		curNet := e.getWgNet()
		ctx, cancel := context.WithTimeout(context.Background(), 4500*time.Millisecond)
		err := probeNetstackTLS(ctx, curNet)
		cancel()
		if err == nil {
			fails = 0
			continue
		}

		fails++
		if fails < 2 {
			continue
		}

		e.activeTransport.Store("بازیابی مسیر WARP (تغییر پورت جدید ضد قطع اپراتور)...")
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
					oldDev.Close()
				}
				e.activeWarpEP.Store(win.ep)
				e.markConnected("WARP متصل ("+win.ep+")", true)
				fails = 0
				recovered = true
				break
			}
		}

		if !recovered && e.running.Load() {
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
	return regime == "mci" || regime == "extreme"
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

// mciMultiBind keeps 8 UDP sockets for proactive 5-tuple source-port hopping and
// sliding-window anti-trickle failover, emits QUIC/STUN/DNS mimicry bursts ahead
// of WireGuard handshakes and hops, and disguises 32-byte WG keepalives.
type mciMultiBind struct {
	slots          []conn.Bind
	reserved       [3]byte
	sendDecoys     bool
	activeIdx      atomic.Int32
	txSinceRx      atomic.Int64
	txDataCount    atomic.Uint64
	lastRxNano     atomic.Int64
	awaitingRxNano atomic.Int64
	lastRotateNano atomic.Int64
	winStartNano   atomic.Int64
	winTxBytes     atomic.Int64
	winRxBytes     atomic.Int64
	slotTxBytes    atomic.Int64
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
	var allFns []conn.ReceiveFunc
	var primaryPort uint16
	opened := 0

	for i, s := range b.slots {
		reqPort := uint16(0)
		if i == 0 {
			reqPort = port
		}
		fns, actualPort, err := s.Open(reqPort)
		if err != nil {
			if i == 0 {
				for j := 0; j < opened; j++ {
					_ = b.slots[j].Close()
				}
				return nil, 0, err
			}
			b.slots[i] = nil
			continue
		}
		if i == 0 {
			primaryPort = actualPort
		}
		opened++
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
	compacted := make([]conn.Bind, 0, len(b.slots))
	for _, s := range b.slots {
		if s != nil {
			compacted = append(compacted, s)
		}
	}
	b.slots = compacted
	return allFns, primaryPort, nil
}

func (b *mciMultiBind) Close() error {
	var firstErr error
	for _, s := range b.slots {
		if s != nil {
			if err := s.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (b *mciMultiBind) SetMark(mark uint32) error {
	var firstErr error
	for _, s := range b.slots {
		if s != nil {
			if err := s.SetMark(mark); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (b *mciMultiBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if len(b.slots) == 0 {
		return nil, errors.New("no open udp slots")
	}
	return b.slots[0].ParseEndpoint(s)
}

func (b *mciMultiBind) BatchSize() int {
	if len(b.slots) == 0 {
		return 1
	}
	return b.slots[0].BatchSize()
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
	if slot == nil || ep == nil || !b.sendDecoys {
		return
	}
	if !full {
		warm := [][]byte{
			buildMciStunDecoy(48 + int(mciRandByte()%36)),
			buildMciQuicShortDecoy(76 + int(mciRandByte()%72)),
			buildMciQuicShortDecoy(64 + int(mciRandByte()%48)),
		}
		for _, p := range warm {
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
		_ = slot.Send([][]byte{d}, ep)
		time.Sleep(time.Duration(300+int(mciRandByte()%140)*4) * time.Microsecond)
	}
}

func (b *mciMultiBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep == nil || len(bufs) == 0 || len(b.slots) == 0 {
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
		_ = b.slotTxBytes.Add(int64(batchBytes))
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

		asymmetricDrop := txStreak >= 14 && (now-lastRot) > int64(700*time.Millisecond)
		trickleThrottle := winTx >= 8192 && winRx < 1536 && winElapsed >= int64(600*time.Millisecond) &&
			(now-lastRot) > int64(700*time.Millisecond)
		rxStall := awaiting > 0 && (now-awaiting) > int64(1500*time.Millisecond) &&
			(now-lastRx) > int64(1500*time.Millisecond) && (now-lastRot) > int64(900*time.Millisecond)

		if asymmetricDrop || trickleThrottle || rxStall {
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
				b.sendDecoyBurst(b.slots[idx], ep, false)
			}
		}
	}

	activeSlot := b.slots[idx]
	if isHandshakeInit {
		b.sendDecoyBurst(activeSlot, ep, true)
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
	if err != nil && nSlots > 1 {
		nextIdx := (idx + 1) % nSlots
		b.activeIdx.Store(nextIdx)
		return b.slots[nextIdx].Send(outBufs, ep)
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
			req := "GET /cdn-cgi/trace HTTP/1.1\\r\\nHost: 1.1.1.1\\r\\nConnection: close\\r\\n\\r\\n"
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
	httpReq := "HEAD /generate_204 HTTP/1.1\\r\\nHost: cp.cloudflare.com\\r\\nConnection: close\\r\\n\\r\\n"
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

	req := fmt.Sprintf("GET %s HTTP/1.1\\r\\nHost: %s\\r\\nAccept-Encoding: identity\\r\\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36\\r\\nConnection: close\\r\\n\\r\\n", pr.path, pr.host)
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
		"private_key=%s\\npublic_key=%s\\nendpoint=%s\\nallowed_ip=0.0.0.0/0\\nallowed_ip=::/0\\npersistent_keepalive_interval=8\\n",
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
	penaltyUntilNano atomic.Int64
	activeConns      atomic.Int32
	consecutiveFails atomic.Int32
	retired          atomic.Bool
	closedOnce       sync.Once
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
		return dialViaSocks5(l.socksAddr, targetAddr, dl)
	}
	if l.net == nil {
		return nil, errors.New("nil wg netstack")
	}
	return l.net.DialContext(ctx, "tcp", targetAddr)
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
// TX-without-RX stalls and MCI slow-trickle throttling immediately trigger failover.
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
					c.triggerLegDemotion()
				}
			}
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
		time.AfterFunc(12*time.Second, leg.closeNow)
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
	out := make([]*mciSwarmLeg, 0, len(masqueHealthy)+len(otherHealthy)+len(penalized))
	if len(masqueHealthy) > 0 {
		start := rr % len(masqueHealthy)
		for i := 0; i < len(masqueHealthy); i++ {
			out = append(out, masqueHealthy[(start+i)%len(masqueHealthy)])
		}
	}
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
	modeTitle := "همراه اول"
	if e.profile.Regime == "extreme" {
		modeTitle = "فیلترینگ شدید"
	}
	if masqueCnt >= 2 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · مش ترکیبی (%d MASQUE + TLS-Frag)", modeTitle, masqueCnt), true)
	} else if masqueCnt >= 2 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · Ghost-MASQUE H2 چندمسیره (%d جریان TLS)", modeTitle, masqueCnt), true)
	} else if masqueCnt >= 1 && wgCnt > 0 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · ۳لایه (MASQUE + WG + TLS-Frag)", modeTitle), true)
	} else if masqueCnt == 1 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · Ghost-MASQUE + TLS-Frag (%s)", modeTitle, firstEp), true)
	} else if masqueCnt == 1 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · Ghost-MASQUE H2 + WireGuard (%s)", modeTitle, firstEp), true)
	} else if masqueCnt == 1 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · Ghost-MASQUE H2 (%s)", modeTitle, firstEp), true)
	} else if wgCnt > 0 && socksCnt > 0 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · شبکه ترکیبی (%d مسیر)", modeTitle, wgCnt+socksCnt), true)
	} else if socksCnt > 0 {
		e.markConnected(fmt.Sprintf("WARP %s متصل · استتار TLS-Fragment", modeTitle), true)
	} else if firstEp != "" {
		if bestBps > 0 {
			e.markConnected(fmt.Sprintf("WARP %s متصل (%s · %d KB/s)", modeTitle, firstEp, bestBps/1024), true)
		} else {
			e.markConnected(fmt.Sprintf("WARP %s متصل (%s)", modeTitle, firstEp), true)
		}
	} else {
		e.markConnected(fmt.Sprintf("WARP %s متصل", modeTitle), true)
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
		defer wg.Done()
		buf := make([]byte, 16*1024)
		n, _ := io.CopyBuffer(remote, client, buf)
		e.bytesUp.Add(n)
		if wc, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = remote.SetReadDeadline(time.Now().Add(4 * time.Second))
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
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

func buildMciMasqueCandidateList(enrolledHost string) []string {
	ports := []string{"443", "8443", "4443", "8095"}
	hosts := make([]string, 0, 4)
	seenHost := make(map[string]bool, 4)
	addHost := func(h string) {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean != "" && !seenHost[clean] {
			seenHost[clean] = true
			hosts = append(hosts, clean)
		}
	}
	addHost(enrolledHost)
	addHost("162.159.198.2")
	addHost("162.159.198.3")
	addHost("162.159.198.4")

	seenEp := make(map[string]bool, len(hosts)*len(ports)+len(mciMasqueEndpoints))
	out := make([]string, 0, len(hosts)*len(ports)+len(mciMasqueEndpoints))
	addEp := func(ep string) {
		if ep != "" && !seenEp[ep] {
			seenEp[ep] = true
			out = append(out, ep)
		}
	}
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
			ID    string \`json:"id"\`
			Token string \`json:"token"\`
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
						V4 string \`json:"v4"\`
					} \`json:"addresses"\`
				} \`json:"interface"\`
				Peers []struct {
					PublicKey string \`json:"public_key"\`
					Endpoint  struct {
						V4 string \`json:"v4"\`
					} \`json:"endpoint"\`
				} \`json:"peers"\`
			} \`json:"config"\`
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
		ReadIdleTimeout:    25 * time.Second,
		PingTimeout:        8 * time.Second,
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

	pr, pw := io.Pipe()
	streamCtx, streamCancel := context.WithCancel(context.Background())
	req, reqErr := http.NewRequestWithContext(streamCtx, http.MethodConnect, "https://cloudflareaccess.com", pr)
	if reqErr != nil {
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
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
		_ = pr.Close()
		_ = pw.Close()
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
		_ = pr.Close()
		_ = pw.Close()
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
			_ = pw.Close()
			_ = pr.Close()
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

	// Outbound pump: gVisor netstack -> RFC 9484 DATAGRAM capsule -> HTTP/2 CONNECT stream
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
				if _, wErr := pw.Write(frame); wErr != nil {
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
		recvBuf := make([]byte, 0, 16384)
		tmp := make([]byte, 8192)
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

	// Verify real post-warmup speed so MCI carrier shaping cannot pass via 200-byte trace bursts
	speedCtx, speedCancel := context.WithTimeout(ctx, 4200*time.Millisecond)
	bps, sErr := probeMciNetstackSpeed(speedCtx, tnet, mciProbeTargetBytes, mciMinSustainedBps)
	speedCancel()
	if sErr != nil {
		closeSession()
		return nil, sErr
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

	if isExtreme {
		e.activeTransport.Store("فیلترینگ شدید: اجرای همزمان ۳لایه (Ghost-MASQUE + 12P WG + TLS-Frag)...")
	} else {
		e.activeTransport.Store("همراه اول: تست سرعت Ghost-MASQUE H2 ضدThrottle...")
	}

	// Plane 1 (Primary): Ghost-MASQUE HTTP/2 over TLS-Fragmented TCP (with post-warmup speed gate)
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
		for i := 0; i < len(id.endpoints); i += 3 {
			if !e.running.Load() || masqueCtx.Err() != nil || !time.Now().Before(deadline) {
				break
			}
			end := i + 3
			if end > len(id.endpoints) {
				end = len(id.endpoints)
			}
			batch := id.endpoints[i:end]
			bCtx, bCancel := context.WithTimeout(masqueCtx, 6500*time.Millisecond)
			gotCh := make(chan *mciSwarmLeg, len(batch))
			var bwg sync.WaitGroup
			for j, ep := range batch {
				bwg.Add(1)
				go func(epAddr string, slot int) {
					defer func() { _ = recover() }()
					defer bwg.Done()
					leg, dErr := e.dialMciMasqueLeg(bCtx, id, epAddr, fmt.Sprintf("masque-p%d-%d", i+slot, time.Now().UnixNano()))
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
				bwg.Wait()
				close(gotCh)
			}()
			winner := <-gotCh
			bCancel()
			if winner != nil {
				go func() {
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
	}()

	// Plane 2 (Parallel): WireGuard UDP with MultiBind 8-socket hopping & sustained throughput gate
	wgWinCh := make(chan *warpProbeWin, 1)
	wgCtx, wgCancel := context.WithCancel(context.Background())
	defer wgCancel()
	go func() {
		defer func() { _ = recover() }()
		sent := false
		defer func() {
			if !sent {
				close(wgWinCh)
			}
		}()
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
				bwg.Wait()
				close(gotCh)
			}()
			wWin := <-gotCh
			bCancel()
			if wWin != nil {
				go func() {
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
	}()

	// In 'extreme' mode launch Plane 3 (Stealth Rescue TLS-Fragmented multi-relay) immediately at t=0;
	// in 'mci' mode race MASQUE + WG briefly (2.6s) before bringing Plane 3 in so carrier throttling never stalls connect.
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
					wgCancel()
					e.addMciSwarmLeg(mLeg)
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
					wgLeg := &mciSwarmLeg{
						id:        "wg-primary",
						kind:      "wg",
						ep:        wWin.ep,
						dev:       wWin.dev,
						net:       wWin.net,
						createdAt: time.Now(),
					}
					e.addMciSwarmLeg(wgLeg)
					if masqueWinCh != nil {
						select {
						case mLeg, ok2 := <-masqueWinCh:
							if ok2 && mLeg != nil {
								e.addMciSwarmLeg(mLeg)
							}
						case <-time.After(1500 * time.Millisecond):
						case <-e.stopCh:
							return
						}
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
			e.activeTransport.Store("همراه اول: تلاش همزمان Ghost-MASQUE + WG + مسیر نجات TLS-Fragment...")
			startPlane3()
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
				e.addMciSwarmLeg(mLeg)
				if !isExtreme {
					wgCancel()
					rescueCancel()
				} else {
					// In extreme keep Stealth Rescue running too so 3-layer mesh operates concurrently!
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
				wgLeg := &mciSwarmLeg{
					id:        "wg-primary",
					kind:      "wg",
					ep:        wWin.ep,
					dev:       wWin.dev,
					net:       wWin.net,
					createdAt: time.Now(),
				}
				e.addMciSwarmLeg(wgLeg)
				if !isExtreme {
					masqueCancel()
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
		failMsg := fmt.Sprintf("اتصال WARP همراه اول تا %d ثانیه برقرار نشد؛ لطفاً اینترنت را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
		failTitle := "اتصال WARP همراه اول ناموفق"
		if isExtreme {
			failMsg = fmt.Sprintf("اتصال WARP فیلترینگ شدید تا %d ثانیه برقرار نشد؛ لطفاً اینترنت را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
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

func (e *Engine) mciSwarmSupervisor(
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	candidates []string,
) {
	defer func() { _ = recover() }()

	isExtreme := e.profile.Regime == "extreme"
	masqueCursor := 1
	tryAddSecondMasqueLeg := func() {
		if !e.running.Load() {
			return
		}
		legs := e.snapshotMciLegs()
		masqueCnt := 0
		usedEp := ""
		for _, l := range legs {
			if l.kind == "masque" && !l.retired.Load() {
				masqueCnt++
				usedEp = l.ep
			}
		}
		if masqueCnt >= 2 {
			return
		}
		idCtx, idCancel := context.WithTimeout(context.Background(), 5*time.Second)
		id, err := e.getOrEnrollMciMasque(idCtx)
		idCancel()
		if err != nil || id == nil || len(id.endpoints) == 0 {
			return
		}
		for tried := 0; tried < 3 && e.running.Load(); tried++ {
			ep := id.endpoints[masqueCursor%len(id.endpoints)]
			masqueCursor++
			if ep == usedEp {
				continue
			}
			dCtx, dCancel := context.WithTimeout(context.Background(), 5200*time.Millisecond)
			leg, dErr := e.dialMciMasqueLeg(dCtx, id, ep, fmt.Sprintf("masque-sec-%d", time.Now().UnixNano()))
			dCancel()
			if dErr == nil && leg != nil {
				e.addMciSwarmLeg(leg)
				return
			}
		}
	}

	// Fast initial post-connect anti-trickle audit at +3s so carrier shaping is caught immediately
	select {
	case <-e.stopCh:
		return
	case <-time.After(3 * time.Second):
	}
	tryAddSecondMasqueLeg()

	ticker := time.NewTicker(8 * time.Second)
	defer ticker.Stop()

	candCursor := 0
	for firstAudit := true; e.running.Load(); firstAudit = false {
		if !firstAudit {
			select {
			case <-e.stopCh:
				return
			case <-e.mciStallSig:
			case <-ticker.C:
				tryAddSecondMasqueLeg()
			}
		}
		if !e.running.Load() {
			return
		}

		// ALWAYS perform true post-warmup sustained speed validation (deepCheck = true)
		// because MCI passes 200-byte trace probes even when shaping speeds down to 1-3 KB/s!
		deepCheck := true
		legs := e.snapshotMciLegs()
		healthyCount := 0
		hasSocks := false
		for _, leg := range legs {
			if leg.retired.Load() {
				continue
			}
			if leg.kind == "socks" {
				hasSocks = true
			}
			spd, err := e.probeLegHealth(leg, 5*time.Second, deepCheck)
			if err == nil {
				if spd > 0 {
					leg.lastSpeedBps.Store(spd)
				}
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
				for tried := 0; tried < 3 && e.running.Load(); tried++ {
					ep := id.endpoints[masqueCursor%len(id.endpoints)]
					masqueCursor++
					if ep == leg.ep && len(id.endpoints) > 1 {
						continue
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
				if leg.kind == "socks" || (!hasSocks && !e.isMciRescueBusyOrReady()) {
					e.activeTransport.Store("مسیر کند یا محدود شد؛ تعویض به مسیر نجات چندگانه TLS-Fragment...")
					if e.startMciRescueBridgeWithContext(context.Background(), time.Now().Add(26*time.Second)) {
						recovered = true
						healthyCount++
						hasSocks = true
					}
				}
			}
		}

		// In 'extreme' mode (or whenever primary path has no multi-plane backup), keep Stealth Rescue warm alongside MASQUE/WG
		if (isExtreme || healthyCount <= 1) && !hasSocks && !e.isMciRescueBusyOrReady() && e.running.Load() {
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
			e.activeTransport.Store("تلاش برای بازیابی مسیر پرسرعت ۳لایه...")
			if !e.startMciRescueBridgeWithContext(context.Background(), time.Now().Add(25*time.Second)) {
				if e.running.Load() {
					e.markFailed(
						"مسیر اتصال WARP به‌دلیل محدودیت شدید اپراتور قطع یا کند شد؛ لطفاً دوباره متصل شوید.",
						"قطع مسیر WARP",
					)
					return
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
		defer wg.Done()
		cpBuf := make([]byte, 16*1024)
		_, _ = io.CopyBuffer(dst, c, cpBuf)
		closeMciWriteHalf(dst)
	}()
	go func() {
		defer wg.Done()
		cpBuf := make([]byte, 16*1024)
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
	Endpoint  string \`json:"endpoint"\`
	LatencyMs int64  \`json:"latency_ms"\`
	Ok        bool   \`json:"ok"\`
}

type warpScanResponse struct {
	Ok        bool                  \`json:"ok"\`
	Endpoints []WarpScannedEndpoint \`json:"endpoints"\`
	Best      string                \`json:"best,omitempty"\`
	Error     string                \`json:"error"\`
}

// ScanWarpEndpointsJSON probes candidate Cloudflare WARP endpoints and returns reachable ones sorted by latency.
func ScanWarpEndpointsJSON(privB64, peerPubB64 string) string {
	encodeScan := func(resp warpScanResponse) string {
		if resp.Endpoints == nil {
			resp.Endpoints = []WarpScannedEndpoint{}
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return \`{"ok":false,"endpoints":[],"error":"marshal error"}\`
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

	candidates := make([]string, 0, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints))
	seen := make(map[string]bool, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints))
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

	scanCtx, scanCancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer scanCancel()

	tmpEng := &Engine{
		profile: ClientProfile{
			Mode:   "warp",
			Regime: "mci",
		},
	}

	var mu sync.Mutex
	results := make([]WarpScannedEndpoint, 0, len(candidates))
	sem := make(chan struct{}, 6)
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
	activeMu.Lock()
	eng := activeEngine
	activeMu.Unlock()
	if eng == nil || !eng.running.Load() {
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

		// 2. Stop tun2socks with bounded wait so Android disconnect never freezes/ANRs
		if e.tunActive {
			tunDone := make(chan struct{})
			go func() {
				defer close(tunDone)
				defer func() { _ = recover() }()
				tunMu.Lock()
				if tunEngineOn {
					engine.Stop()
					tunEngineOn = false
				}
				tunMu.Unlock()
			}()
			select {
			case <-tunDone:
			case <-time.After(650 * time.Millisecond):
			}
			e.tunFd.Store(-1)
		} else if fd := e.tunFd.Swap(-1); fd > 0 {
			_ = syscall.Close(int(fd))
		}

		// 3. Brief wait for Psiphon shutdown, finish slow temp dir removal asynchronously
		if pDone != nil {
			select {
			case <-pDone:
			case <-time.After(250 * time.Millisecond):
			}
		}
		if pTmpDir != "" {
			go func(dir string) { _ = os.RemoveAll(dir) }(pTmpDir)
		}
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
	case "warp":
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
		defer wg.Done()
		buf := make([]byte, 16*1024)
		n, _ := io.CopyBuffer(remote, client, buf)
		e.bytesUp.Add(n)
		_ = remote.Close()
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		n, _ := io.CopyBuffer(client, remote, buf)
		e.bytesDown.Add(n)
		_ = client.Close()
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

	if port == 53 && e.profile.Mode == "warp" && isMciWarpRegime(e.profile.Regime) {
		if resp, err := e.resolveMciFastDNS(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
	}

	// Prevent QUIC UDP:443 leaks & UDP goroutine stalling on MCI / Extreme (browsers cleanly use TCP TLS/HTTP2)
	if e.profile.Mode == "warp" && isMciWarpRegime(e.profile.Regime) && (port == 443 || e.getMciRescueSocks() != "") {
		return
	}

	curNet := e.getWgNet()
	if e.profile.Mode == "warp" && isMciWarpRegime(e.profile.Regime) {
		curNet = e.getActiveMciWgNet()
	}
	if e.profile.Mode == "warp" && e.warpReady.Load() && curNet != nil {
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
`;

  const goTransportEngineTest = `package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	wpPsiphon "github.com/bepass-org/warp-plus/psiphon"
)

func TestTransportInitAndLifecycle(t *testing.T) {
	stats := GetStatsJSON()
	if !strings.Contains(stats, \`"xray_version"\`) {
		t.Fatalf("unexpected GetStatsJSON output: %s", stats)
	}

	priv, pub, err := GenerateX25519KeyPair()
	if err != nil || priv == "" || pub == "" {
		t.Fatalf("GenerateX25519KeyPair failed: %v", err)
	}

	xrayCfg, _ := json.Marshal(map[string]any{
		"inbounds":  []any{map[string]any{"port": 10808, "listen": "127.0.0.1", "protocol": "socks"}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	})
	payload, _ := json.Marshal(map[string]any{
		"mode":             "xray",
		"xray_config_json": string(xrayCfg),
	})
	delayOut := TestProxyDelayJSON(string(payload))
	var delayParsed map[string]any
	if err := json.Unmarshal([]byte(delayOut), &delayParsed); err != nil {
		t.Fatalf("TestProxyDelayJSON returned invalid json: %s (%v)", delayOut, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_ = wpPsiphon.RunPsiphon(
		ctx,
		logger,
		netip.MustParseAddrPort("127.0.0.1:1"),
		t.TempDir(),
		netip.MustParseAddrPort("127.0.0.1:0"),
		"",
	)

	StopTunnel()
}

func TestMciWarpAntiDpiHelpers(t *testing.T) {
	quicPkt := buildMciQuicInitialDecoy(96)
	if len(quicPkt) != 96 || quicPkt[0] != 0xc3 || quicPkt[4] != 0x01 {
		t.Fatalf("unexpected QUIC Initial decoy packet: len=%d head=%x", len(quicPkt), quicPkt[:5])
	}
	quicFull := buildMciQuicInitialDecoy(1200)
	if len(quicFull) != 1200 || quicFull[0] != 0xc3 {
		t.Fatalf("unexpected 1200B QUIC Initial decoy length: %d", len(quicFull))
	}
	quicShort := buildMciQuicShortDecoy(96)
	if len(quicShort) != 96 || (quicShort[0]&0x40) == 0 {
		t.Fatalf("unexpected QUIC short decoy: len=%d head=%x", len(quicShort), quicShort[0])
	}

	stunPkt := buildMciStunDecoy(45)
	if len(stunPkt) != 48 || stunPkt[0] != 0x00 || stunPkt[1] != 0x01 ||
		stunPkt[4] != 0x21 || stunPkt[5] != 0x12 || stunPkt[6] != 0xa4 || stunPkt[7] != 0x42 {
		t.Fatalf("unexpected STUN decoy packet: len=%d head=%x", len(stunPkt), stunPkt[:8])
	}

	dnsPkt := buildMciDnsDecoy()
	if len(dnsPkt) < 32 {
		t.Fatalf("unexpected DNS decoy packet length: %d", len(dnsPkt))
	}

	if !isIranSinkholeIP(net.ParseIP("10.10.34.35")) || !isIranSinkholeIP(net.ParseIP("10.10.34.36")) {
		t.Fatalf("expected 10.10.34.x to be flagged as Iran DPI sinkhole")
	}
	if isIranSinkholeIP(net.ParseIP("1.1.1.1")) || isIranSinkholeIP(net.ParseIP("162.159.192.1")) {
		t.Fatalf("clean Cloudflare IP falsely flagged as sinkhole")
	}

	// Test mciFragmentingConn splits initial TLS ClientHello (0x16 0x03 ...) cleanly
	cli, srv := net.Pipe()
	frag := &mciFragmentingConn{Conn: cli, fragMin: 18, fragMax: 24}
	hello := make([]byte, 75)
	hello[0] = 0x16
	hello[1] = 0x03
	hello[2] = 0x01
	for i := 3; i < len(hello); i++ {
		hello[i] = byte(i)
	}
	var chunkSizes []int
	var received bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 128)
		for received.Len() < len(hello) {
			n, rErr := srv.Read(buf)
			if n > 0 {
				chunkSizes = append(chunkSizes, n)
				received.Write(buf[:n])
			}
			if rErr != nil {
				break
			}
		}
	}()
	if nw, wErr := frag.Write(hello); wErr != nil || nw != len(hello) {
		t.Fatalf("mciFragmentingConn write failed: n=%d err=%v", nw, wErr)
	}
	_ = frag.Close()
	<-readDone
	_ = srv.Close()
	if !bytes.Equal(received.Bytes(), hello) || len(chunkSizes) < 3 {
		t.Fatalf("expected fragmented reassembly across >=3 writes, got chunks=%v len=%d", chunkSizes, received.Len())
	}

	bind := newMciMultiBind([3]byte{1, 2, 3}, false)
	if bind == nil || len(bind.slots) != 8 {
		t.Fatalf("expected 8 UDP slots in mciMultiBind")
	}
	if _, _, err := bind.Open(0); err == nil {
		defer bind.Close()
		if ep, epErr := bind.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			bind.lastRotateNano.Store(time.Now().Add(-2 * time.Second).UnixNano())
			dataPkt := make([]byte, 64)
			dataPkt[0] = 4
			for i := 0; i < 15; i++ {
				_ = bind.Send([][]byte{dataPkt}, ep)
			}
			if bind.activeIdx.Load() == 0 {
				t.Fatalf("expected mciMultiBind to rotate slot after txSinceRx >= 14 asymmetric streak")
			}
		}
	}

	if got := normalizeWarpEndpoint("162.159.198.1:443"); got != "162.159.192.1:2408" {
		t.Fatalf("unexpected normalized endpoint: %s", got)
	}

	// Test sliding-window trickle detection in mciMultiBind even when tiny RX packets trickle back
	bindTrickle := newMciMultiBind([3]byte{0, 0, 0}, false)
	if _, _, bErr := bindTrickle.Open(0); bErr == nil {
		defer bindTrickle.Close()
		if ep, epErr := bindTrickle.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			bindTrickle.lastRotateNano.Store(time.Now().Add(-1500 * time.Millisecond).UnixNano())
			bindTrickle.winStartNano.Store(time.Now().Add(-700 * time.Millisecond).UnixNano())
			bigData := make([]byte, 1024)
			bigData[0] = 4
			for i := 0; i < 9; i++ {
				bindTrickle.recordRxBytes(64) // trickle RX must not reset window rotation
				_ = bindTrickle.Send([][]byte{bigData}, ep)
			}
			if bindTrickle.activeIdx.Load() == 0 {
				t.Fatalf("expected sliding-window trickle detector to rotate UDP slot despite small RX")
			}
		}
	}

	// Test protocol-agnostic non-TLS (OSSH/SSH) initial fragmentation across multiple writes
	nCli, nSrv := net.Pipe()
	nFrag := &mciFragmentingConn{Conn: nCli, fragMin: 7, fragMax: 12, maxFragWrites: 2, fragLimitBytes: 120}
	osshHdr := []byte("SSH-2.0-Psiphon_OSSH_Stealth_Handshake_Payload_For_MCI_DPI_Bypass")
	var nChunks []int
	var nGot bytes.Buffer
	nDone := make(chan struct{})
	go func() {
		defer close(nDone)
		buf := make([]byte, 256)
		for nGot.Len() < len(osshHdr) {
			n, rErr := nSrv.Read(buf)
			if n > 0 {
				nChunks = append(nChunks, n)
				nGot.Write(buf[:n])
			}
			if rErr != nil {
				break
			}
		}
	}()
	if nw, wErr := nFrag.Write(osshHdr); wErr != nil || nw != len(osshHdr) {
		t.Fatalf("non-TLS mciFragmentingConn write failed: n=%d err=%v", nw, wErr)
	}
	_ = nFrag.Close()
	<-nDone
	_ = nSrv.Close()
	if !bytes.Equal(nGot.Bytes(), osshHdr) || len(nChunks) < 4 {
		t.Fatalf("expected non-TLS OSSH payload split into >=4 chunks, got %v len=%d", nChunks, nGot.Len())
	}

	// Test mciDialGuard quarantines recent relay IPs while preserving core Cloudflare probes
	guard := newMciDialGuard()
	guard.recordRecent("203.0.113.55")
	guard.recordRecent("104.16.123.96")
	guard.quarantineRecent(30 * time.Second)
	if !guard.isBad("203.0.113.55") {
		t.Fatalf("expected recent non-probe relay IP to be quarantined")
	}
	if guard.isBad("104.16.123.96") {
		t.Fatalf("expected core Cloudflare speed probe IP to never be quarantined")
	}

	// Test MCI swarm leg round-robin & penalty demotion
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	legA := &mciSwarmLeg{id: "leg-a", kind: "wg", ep: "162.159.192.2:942"}
	legB := &mciSwarmLeg{id: "leg-b", kind: "socks", socksAddr: "127.0.0.1:19999"}
	eng.mciLegs = []*mciSwarmLeg{legA, legB}
	legA.penalize(10 * time.Second)
	ordered := eng.getOrderedMciLegs()
	if len(ordered) != 2 || ordered[0].id != "leg-b" {
		t.Fatalf("expected penalized leg-a to be demoted behind healthy leg-b, got %+v", ordered)
	}
	eng.closeAllMciLegs()

	scanRaw := ScanWarpEndpointsJSON("", "")
	var scanParsed map[string]any
	if err := json.Unmarshal([]byte(scanRaw), &scanParsed); err != nil {
		t.Fatalf("ScanWarpEndpointsJSON returned invalid json: %s (%v)", scanRaw, err)
	}
	if okVal, _ := scanParsed["ok"].(bool); okVal {
		t.Fatalf("expected ScanWarpEndpointsJSON with empty key to return ok=false")
	}
}

func TestMciGhostMasqueHelpers(t *testing.T) {
	// 1. QUIC varint round-trip across 1, 2, 4, and 8 byte encodings
	for _, v := range []uint64{0, 1, 63, 64, 16383, 16384, 1073741823, 1073741824} {
		enc := appendMciVarint(nil, v)
		got, n, ok := parseMciVarint(enc)
		if !ok || n != len(enc) || got != v {
			t.Fatalf("varint round-trip failed for %d: got=%d n=%d ok=%v enc=%x", v, got, n, ok, enc)
		}
	}

	// 2. RFC 9484 CONNECT-IP DATAGRAM capsule framing & partial-buffer reassembly
	pkt1 := bytes.Repeat([]byte{0x45, 0x00}, 20)
	pkt2 := bytes.Repeat([]byte{0x60, 0x11}, 24)
	ctrlCap := append(appendMciVarint(nil, 1), appendMciVarint(nil, 2)...)
	ctrlCap = append(ctrlCap, 0xaa, 0xbb)
	stream := append([]byte{}, ctrlCap...)
	stream = append(stream, buildMciDatagramCapsule(pkt1)...)
	stream = append(stream, buildMciDatagramCapsule(pkt2)...)

	if _, _, _, ok, err := parseMciCapsule(ctrlCap[:len(ctrlCap)-1]); err != nil || ok {
		t.Fatalf("expected truncated control capsule to wait for more bytes, ok=%v err=%v", ok, err)
	}
	if _, _, _, ok, err := parseMciCapsule(stream[len(ctrlCap) : len(ctrlCap)+5]); err != nil || ok {
		t.Fatalf("expected truncated datagram capsule to wait for more bytes, ok=%v err=%v", ok, err)
	}

	var decodedDatagrams [][]byte
	rest := stream
	for len(rest) > 0 {
		capType, payload, consumed, ok, err := parseMciCapsule(rest)
		if err != nil || !ok {
			t.Fatalf("parseMciCapsule failed: ok=%v err=%v", ok, err)
		}
		if capType == 0 {
			decodedDatagrams = append(decodedDatagrams, append([]byte(nil), payload...))
		}
		rest = rest[consumed:]
	}
	if len(decodedDatagrams) != 2 || !bytes.Equal(decodedDatagrams[0], pkt1) || !bytes.Equal(decodedDatagrams[1], pkt2) {
		t.Fatalf("decoded MASQUE capsules mismatch: count=%d", len(decodedDatagrams))
	}

	// 3. Ephemeral P-256 client identity & SPKI DER key encoding
	cert, spkiB64, err := generateMciMasqueClientCert()
	if err != nil || len(cert.Certificate) == 0 || spkiB64 == "" {
		t.Fatalf("generateMciMasqueClientCert failed: %v", err)
	}
	spkiBytes, err := base64.StdEncoding.DecodeString(spkiB64)
	if err != nil {
		t.Fatalf("invalid SPKI base64: %v", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(spkiBytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey failed: %v", err)
	}
	ecPub, ok := pubAny.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", pubAny)
	}
	ecPriv, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !ecPub.Equal(&ecPriv.PublicKey) {
		t.Fatalf("MASQUE client private/public key mismatch")
	}

	// 4. Multi-port MASQUE candidate ordering
	cands := buildMciMasqueCandidateList("162.159.198.9")
	joined := strings.Join(cands, ",")
	for _, want := range []string{"162.159.198.9:443", "162.159.198.2:443", "162.159.198.3:8443", "162.159.198.4:4443", "162.159.198.2:8095"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected MASQUE candidates to contain %s, got %s", want, joined)
		}
	}

	// 5. Swarm ordering prioritizes healthy Ghost-MASQUE H2 legs above WG/SOCKS and demotes penalized ones
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	legWg := &mciSwarmLeg{id: "wg1", kind: "wg", ep: "162.159.192.1:2408"}
	legSocks := &mciSwarmLeg{id: "sock1", kind: "socks", socksAddr: "127.0.0.1:19998"}
	legMasque := &mciSwarmLeg{id: "masq1", kind: "masque", ep: "162.159.198.2:443"}
	eng.mciLegs = []*mciSwarmLeg{legWg, legSocks, legMasque}
	ordered := eng.getOrderedMciLegs()
	if len(ordered) != 3 || ordered[0].id != "masq1" {
		t.Fatalf("expected healthy masque leg to be prioritized first, got %+v", ordered)
	}
	legMasque.penalize(10 * time.Second)
	orderedPenalized := eng.getOrderedMciLegs()
	if len(orderedPenalized) != 3 || orderedPenalized[2].id != "masq1" {
		t.Fatalf("expected penalized masque leg to be demoted last, got %+v", orderedPenalized)
	}

	// 6. Extreme & MCI regime classification + MTU parity + carrier trickle shaping detection
	if !isMciWarpRegime("mci") || !isMciWarpRegime("extreme") || isMciWarpRegime("normal") || isMciWarpRegime("severe") {
		t.Fatalf("unexpected isMciWarpRegime routing classification")
	}
	engMci := &Engine{profile: ClientProfile{Regime: "mci"}}
	engExt := &Engine{profile: ClientProfile{Regime: "extreme"}}
	if engMci.mciNetMTU() != 1280 || engExt.mciNetMTU() != 1200 {
		t.Fatalf("unexpected mciNetMTU: mci=%d extreme=%d", engMci.mciNetMTU(), engExt.mciNetMTU())
	}
	if !evaluateMciStreamTrickle(16384, 128, 4*time.Second, 0, 0) {
		t.Fatalf("expected TX-without-RX stall to trigger trickle demotion")
	}
	if !evaluateMciStreamTrickle(2048, 8192, time.Second, 8192, 4*time.Second) {
		t.Fatalf("expected MCI 2 KB/s active trickle (8KB over 4s) to trigger demotion")
	}
	if evaluateMciStreamTrickle(2048, 65536, time.Second, 65536, 1*time.Second) {
		t.Fatalf("healthy 64 KB/s stream must not be flagged as trickle")
	}
	eng.closeAllMciLegs()
}

func TestPsiphonAntiDpiHelpers(t *testing.T) {
	cycleAuto := buildPsiphonCountryCycle("auto")
	if len(cycleAuto) < 6 || cycleAuto[0] != "" {
		t.Fatalf("expected empty primary entry for auto region, got %v", cycleAuto)
	}
	cycleDe := buildPsiphonCountryCycle("de")
	if cycleDe[0] != "DE" {
		t.Fatalf("expected DE first in country cycle, got %v", cycleDe)
	}
	seen := make(map[string]bool)
	for _, c := range cycleDe {
		if seen[c] {
			t.Fatalf("duplicate country in cycle: %v", cycleDe)
		}
		seen[c] = true
	}

	fMin0, fMax0, w0, _ := sanitizePsiphonFragParams("standard", 0)
	if fMin0 < 10 || fMax0 < fMin0 || w0 < 1 {
		t.Fatalf("unexpected standard initial frag params: %d..%d w=%d", fMin0, fMax0, w0)
	}
	fMin1, fMax1, w1, _ := sanitizePsiphonFragParams("severe", 0)
	if fMin1 != 5 || fMax1 != 11 || w1 != 3 {
		t.Fatalf("unexpected severe stage-1 frag params: %d..%d w=%d", fMin1, fMax1, w1)
	}
	fMin2, fMax2, w2, _ := sanitizePsiphonFragParams("severe", 2)
	if fMin2 != 3 || fMax2 != 7 || w2 != 3 {
		t.Fatalf("unexpected escalated stage-3 frag params: %d..%d w=%d", fMin2, fMax2, w2)
	}

	// Verify startPsiphonSocks5Bridge initializes cleanly, builds CDN targets, and handles stop signal
	stopCh := make(chan struct{})
	bridge, ln, ap, err := startPsiphonSocks5Bridge("severe", newMciDialGuard(), "162.159.198.1:443", stopCh)
	if err != nil || bridge == nil || ln == nil || !ap.IsValid() {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	bridge.setOptions("cdn-fronting", "meek", "cloudfront", "d1.cloudfront.net", []string{"13.224.161.90", "13.224.161.90:443", "151.101.1.57:8443"})
	targets := bridge.buildCandidateTargets("d111111abcdef8.cloudfront.net", 443)
	if len(targets) < 3 || targets[0] != "13.224.161.90:443" {
		t.Fatalf("expected user CDN edge prioritized first for CloudFront target, got %v", targets)
	}
	bridge.closeAllConns()
	close(stopCh)
	_ = ln.Close()

	// Verify RFC TLS Record Splitting reconstructs exact original ClientHello handshake payload
	helloPayload := make([]byte, 84)
	helloPayload[0] = 0x01 // ClientHello
	for i := 1; i < len(helloPayload); i++ {
		helloPayload[i] = byte(i * 3)
	}
	origHello := make([]byte, 5+len(helloPayload))
	origHello[0] = 0x16
	origHello[1] = 0x03
	origHello[2] = 0x01
	origHello[3] = byte(len(helloPayload) >> 8)
	origHello[4] = byte(len(helloPayload))
	copy(origHello[5:], helloPayload)

	recs := splitTLSClientHelloToRecords(origHello, 5, 11)
	if len(recs) < 4 {
		t.Fatalf("expected ClientHello split across >=4 TLS records, got %d", len(recs))
	}
	var reassembled []byte
	for idx, rec := range recs {
		if len(rec) < 6 || rec[0] != 0x16 || rec[1] != 0x03 || rec[2] != 0x01 {
			t.Fatalf("invalid TLS record header #%d: %x", idx, rec)
		}
		rLen := int(rec[3])<<8 | int(rec[4])
		if 5+rLen != len(rec) {
			t.Fatalf("mismatched TLS record length #%d: want %d got %d", idx, rLen, len(rec)-5)
		}
		reassembled = append(reassembled, rec[5:]...)
	}
	if !bytes.Equal(reassembled, helloPayload) {
		t.Fatalf("reassembled ClientHello handshake bytes mismatch")
	}

	// Verify sinkhole filter and CDN provider classifier + edge IP parser
	for _, bad := range []string{"10.10.34.35", "127.0.0.1", "100.64.1.1", "192.168.1.1"} {
		if !isPsiphonSinkholeIP(net.ParseIP(bad)) {
			t.Fatalf("expected %s to be blocked as sinkhole/private IP", bad)
		}
	}
	for _, clean := range []string{"13.224.161.90", "151.101.1.57", "104.16.123.96"} {
		if isPsiphonSinkholeIP(net.ParseIP(clean)) {
			t.Fatalf("clean CDN IP %s falsely flagged as sinkhole", clean)
		}
	}
	if classifyPsiphonCdnProvider("d2abc.cloudfront.net", "auto") != "cloudfront" ||
		classifyPsiphonCdnProvider("cdn.fastly.net", "auto") != "fastly" ||
		classifyPsiphonCdnProvider("ajax.aspnetcdn.com", "auto") != "azure" ||
		classifyPsiphonCdnProvider("fonts.googleapis.com", "auto") != "google" ||
		classifyPsiphonCdnProvider("cloudflare-dns.com", "auto") != "cloudflare" ||
		classifyPsiphonCdnProvider("custom.example.com", "fastly") != "fastly" {
		t.Fatalf("classifyPsiphonCdnProvider returned unexpected classification")
	}
	parsedEdges := parsePsiphonEdgeIPs("13.224.161.90, 13.224.161.90:443\\n151.101.1.57:8443 invalid_host")
	if len(parsedEdges) != 2 || parsedEdges[0] != "13.224.161.90:443" || parsedEdges[1] != "151.101.1.57:8443" {
		t.Fatalf("unexpected parsePsiphonEdgeIPs result: %v", parsedEdges)
	}

	// Verify ScanPsiphonCdnJSON returns valid structured JSON
	cdnScanRaw := ScanPsiphonCdnJSON("auto", "d1.cloudfront.net")
	var cdnScanObj map[string]any
	if uErr := json.Unmarshal([]byte(cdnScanRaw), &cdnScanObj); uErr != nil {
		t.Fatalf("ScanPsiphonCdnJSON returned invalid JSON: %s (%v)", cdnScanRaw, uErr)
	}
	if _, hasOk := cdnScanObj["ok"]; !hasOk {
		t.Fatalf("expected 'ok' key in ScanPsiphonCdnJSON output: %s", cdnScanRaw)
	}
	if _, hasEps := cdnScanObj["endpoints"]; !hasEps {
		t.Fatalf("expected 'endpoints' key in ScanPsiphonCdnJSON output: %s", cdnScanRaw)
	}

	// Verify skipDNSName + extractAllARecords handle compressed DNS answers and filter Iran ISP sinkholes
	dnsResp := []byte{
		0x42, 0x19, 0x81, 0x80, // Header
		0x00, 0x01, 0x00, 0x02, // QD=1, AN=2
		0x00, 0x00, 0x00, 0x00, // NS=0, AR=0
		// Question: d1.cloudfront.net (offset 12)
		0x02, 'd', '1', 0x0a, 'c', 'l', 'o', 'u', 'd', 'f', 'r', 'o', 'n', 't', 0x03, 'n', 'e', 't', 0x00,
		0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
		// Answer 1: compressed ptr 0xC00C, A=10.10.34.35 (sinkhole -> must be filtered out)
		0xc0, 0x0c,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
		10, 10, 34, 35,
		// Answer 2: compressed ptr 0xC00C, A=13.224.161.90 (clean CloudFront IP)
		0xc0, 0x0c,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
		13, 224, 161, 90,
	}
	if nextOff, ok := skipDNSName(dnsResp, 12); !ok || nextOff != 31 {
		t.Fatalf("skipDNSName expected nextOff=31 ok=true, got nextOff=%d ok=%v", nextOff, ok)
	}
	if nextPtr, ok := skipDNSName(dnsResp, 35); !ok || nextPtr != 37 {
		t.Fatalf("skipDNSName compressed ptr expected nextPtr=37 ok=true, got nextPtr=%d ok=%v", nextPtr, ok)
	}
	if _, ok := skipDNSName([]byte{0xc0}, 0); ok {
		t.Fatalf("skipDNSName should reject truncated compression pointer")
	}
	gotARecords := extractAllARecords(dnsResp)
	if len(gotARecords) != 1 || gotARecords[0] != "13.224.161.90" {
		t.Fatalf("extractAllARecords expected [13.224.161.90], got %v", gotARecords)
	}

	// Verify Engine.Stop completes rapidly without hanging
	stopEng := &Engine{stopCh: make(chan struct{}), clientConns: make(map[net.Conn]struct{})}
	stopEng.running.Store(true)
	t0 := time.Now()
	stopEng.Stop()
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("Engine.Stop took too long (%v); risk of UI disconnect freeze", elapsed)
	}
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
        versionCode 8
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

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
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
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

    <application
        android:allowBackup="false"
        android:extractNativeLibs="false"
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
        android:startColor="#040815"
        android:centerColor="#0A1429"
        android:endColor="#071020" />
</shape>
`;

  const bgCardXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <gradient
        android:angle="315"
        android:startColor="#131E36"
        android:endColor="#0C1426" />
    <stroke android:width="1.2dp" android:color="#273D66" />
    <corners android:radius="20dp" />
</shape>
`;

  const bgCardAccentXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <gradient
        android:angle="315"
        android:startColor="#07312C"
        android:endColor="#061D22" />
    <stroke android:width="1.5dp" android:color="#14B8A6" />
    <corners android:radius="20dp" />
</shape>
`;

  const bgCardIndigoXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <gradient
        android:angle="315"
        android:startColor="#151C42"
        android:endColor="#0D142E" />
    <stroke android:width="1.5dp" android:color="#6366F1" />
    <corners android:radius="20dp" />
</shape>
`;

  const bgInputXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#070E1E" />
    <stroke android:width="1dp" android:color="#283C61" />
    <corners android:radius="14dp" />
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
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="oval">
            <solid android:color="#1638BDF8" />
            <stroke android:width="1.5dp" android:color="#3338BDF8" />
        </shape>
    </item>
    <item
        android:bottom="11dp"
        android:left="11dp"
        android:right="11dp"
        android:top="11dp">
        <shape android:shape="oval">
            <gradient
                android:angle="315"
                android:centerColor="#162E59"
                android:endColor="#0A1429"
                android:startColor="#244B86" />
            <stroke android:width="3.5dp" android:color="#38BDF8" />
        </shape>
    </item>
</layer-list>
`;

  const bgPowerConnectingXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="oval">
            <solid android:color="#22FBBF24" />
            <stroke android:width="2dp" android:color="#55FBBF24" />
        </shape>
    </item>
    <item
        android:bottom="11dp"
        android:left="11dp"
        android:right="11dp"
        android:top="11dp">
        <shape android:shape="oval">
            <gradient
                android:angle="315"
                android:centerColor="#4F2B06"
                android:endColor="#1D1103"
                android:startColor="#78420A" />
            <stroke android:width="4dp" android:color="#FBBF24" />
        </shape>
    </item>
</layer-list>
`;

  const bgPowerConnectedXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="oval">
            <solid android:color="#2434D399" />
            <stroke android:width="2dp" android:color="#6634D399" />
        </shape>
    </item>
    <item
        android:bottom="11dp"
        android:left="11dp"
        android:right="11dp"
        android:top="11dp">
        <shape android:shape="oval">
            <gradient
                android:angle="315"
                android:centerColor="#076B50"
                android:endColor="#032C24"
                android:startColor="#0D9670" />
            <stroke android:width="4dp" android:color="#34D399" />
        </shape>
    </item>
</layer-list>
`;

  const icPowerSymbolXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="44dp"
    android:height="44dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,2.5 L12,11.5"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2.3" />
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M17.66,6.34 A8,8 0 1,1 6.34,6.34"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2.3" />
</vector>
`;

  const bgPillBadgeXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <gradient
        android:angle="0"
        android:startColor="#16294B"
        android:endColor="#11203B" />
    <stroke android:width="1dp" android:color="#38BDF8" />
    <corners android:radius="24dp" />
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
            android:layout_width="44dp"
            android:layout_height="44dp"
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
                android:textSize="19.5sp"
                android:textStyle="bold" />

            <TextView
                android:id="@+id/headerSubtitleText"
                android:layout_width="wrap_content"
                android:layout_height="wrap_content"
                android:text="Matin Zero · WARP رایگان"
                android:textColor="#38BDF8"
                android:textSize="11.5sp"
                android:textStyle="bold" />
        </LinearLayout>

        <TextView
            android:id="@+id/transportChipText"
            android:layout_width="wrap_content"
            android:layout_height="wrap_content"
            android:background="@drawable/bg_pill_badge"
            android:paddingStart="13dp"
            android:paddingTop="6dp"
            android:paddingEnd="13dp"
            android:paddingBottom="6dp"
            android:text="آماده"
            android:textColor="#38BDF8"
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
            android:paddingBottom="20dp">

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
                    android:background="@drawable/bg_card_indigo"
                    android:gravity="center_horizontal"
                    android:orientation="vertical"
                    android:padding="20dp">

                    <LinearLayout
                        android:id="@+id/connectButton"
                        android:layout_width="168dp"
                        android:layout_height="168dp"
                        android:background="@drawable/bg_power_idle"
                        android:clickable="true"
                        android:focusable="true"
                        android:gravity="center"
                        android:orientation="vertical">

                        <ImageView
                            android:id="@+id/connectIconImage"
                            android:layout_width="46dp"
                            android:layout_height="46dp"
                            android:contentDescription="آیکون اتصال"
                            android:src="@drawable/ic_power_symbol"
                            android:tint="#7DD3FC" />

                        <TextView
                            android:id="@+id/connectButtonLabel"
                            android:layout_width="wrap_content"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="6dp"
                            android:text="اتصال"
                            android:textColor="#F8FAFC"
                            android:textSize="16sp"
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
                        android:textSize="15.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:id="@+id/connectionTimerText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:fontFamily="monospace"
                        android:text="00:00:00"
                        android:textColor="#34D399"
                        android:textDirection="ltr"
                        android:textSize="13.5sp"
                        android:textStyle="bold"
                        android:visibility="gone" />

                    <TextView
                        android:id="@+id/statsSubText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:gravity="center"
                        android:text="پروتکل موردنظر را انتخاب کرده و دکمه بالا را لمس کنید"
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <!-- Error / Timeout Alert Banner -->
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

                    <!-- Clean Up / Down Metrics with Dynamic B / KB / MB / GB Units -->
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
                                android:textColor="#6EE7B7"
                                android:textSize="11sp"
                                android:textStyle="bold" />

                            <TextView
                                android:id="@+id/downTrafficText"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginTop="3dp"
                                android:text="0 B"
                                android:textColor="#34D399"
                                android:textDirection="ltr"
                                android:textSize="14.5sp"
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
                                android:textColor="#7DD3FC"
                                android:textSize="11sp"
                                android:textStyle="bold" />

                            <TextView
                                android:id="@+id/upTrafficText"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginTop="3dp"
                                android:text="0 B"
                                android:textColor="#38BDF8"
                                android:textDirection="ltr"
                                android:textSize="14.5sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>
                </LinearLayout>

                <!-- Protocol Picker Card (5 Distinct Protocols) -->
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
                        android:text="انتخاب سرویس و پروتکل اتصال"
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
                            android:layout_height="44dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="⚡ WARP رایگان"
                            android:textAllCaps="false"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/protoPsiphonBtn"
                            android:layout_width="0dp"
                            android:layout_height="44dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="🌐 Psiphon رایگان"
                            android:textAllCaps="false"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/protoV2rayBtn"
                            android:layout_width="0dp"
                            android:layout_height="44dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="🛡 کانفیگ V2Ray"
                            android:textAllCaps="false"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/protoLegacyBtn"
                            android:layout_width="0dp"
                            android:layout_height="44dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="🔐 IKEv2 EAP"
                            android:textAllCaps="false"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <Button
                        android:id="@+id/protoDnsBtn"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="8dp"
                        android:stateListAnimator="@null"
                        android:text="✈ تونل DNS (فقط تلگرام در زمان قطعی)"
                        android:textAllCaps="false"
                        android:textSize="11.5sp"
                        android:textStyle="bold" />

                    <!-- Clean 1-box summary of currently selected protocol -->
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

                <!-- Dynamic Network Mode Switcher (Per-Protocol Rules) -->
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
                        android:text="حالت شبکه و دور زدن فیلترینگ"
                        android:textColor="#F8FAFC"
                        android:textSize="13.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:id="@+id/homeRegimeHintText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="حالت شبکه متناسب با وضعیت فعلی اینترنت"
                        android:textColor="#94A3B8"
                        android:textSize="11sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/regimeMciBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="همراه اول (MCI)"
                            android:textAllCaps="false"
                            android:textSize="11sp"
                            android:visibility="gone" />

                        <Button
                            android:id="@+id/regimeStandardBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="عادی / مستقیم"
                            android:textAllCaps="false"
                            android:textSize="11sp" />

                        <Button
                            android:id="@+id/regimeNormalBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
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
                            android:id="@+id/regimeExtremeBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="3dp"
                            android:layout_weight="1"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="فیلترینگ شدید"
                            android:textAllCaps="false"
                            android:textSize="10.5sp"
                            android:visibility="gone" />

                        <Button
                            android:id="@+id/regimeSevereBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="3dp"
                            android:layout_marginEnd="3dp"
                            android:layout_weight="1"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="اختلال شدید"
                            android:textAllCaps="false"
                            android:textSize="10.5sp" />

                        <Button
                            android:id="@+id/regimeBlackoutBtn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="3dp"
                            android:layout_weight="1"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="قطعی ۱۸-۱۹ دی"
                            android:textAllCaps="false"
                            android:textSize="10.5sp" />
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

                <!-- Independent 5-Protocol Config Selector -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:orientation="horizontal"
                    android:padding="5dp">

                    <Button
                        android:id="@+id/subTabV2ray"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="V2Ray"
                        android:textAllCaps="false"
                        android:textSize="10.5sp" />

                    <Button
                        android:id="@+id/subTabWarp"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="WARP"
                        android:textAllCaps="false"
                        android:textSize="10.5sp" />

                    <Button
                        android:id="@+id/subTabPsiphon"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1.15"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="Psiphon"
                        android:textAllCaps="false"
                        android:textSize="10.5sp" />

                    <Button
                        android:id="@+id/subTabLegacy"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="IKEv2"
                        android:textAllCaps="false"
                        android:textSize="10.5sp" />

                    <Button
                        android:id="@+id/subTabDns"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="0.9"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="DNS"
                        android:textAllCaps="false"
                        android:textSize="10.5sp" />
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
                        android:text="پشتیبانی کامل از VLESS، REALITY، VMess، Trojan، SS، WireGuard، SOCKS/HTTP و JSON"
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
                        android:hint="vless://... یا vmess://... یا trojan://... یا ss://... یا wireguard://... یا JSON"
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

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="14dp"
                        android:gravity="center_vertical"
                        android:orientation="horizontal">

                        <TextView
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_weight="1"
                            android:text="کانفیگ‌های ذخیره‌شده (ضربه = اتصال):"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/btnTestAllV2rayDelay"
                            android:layout_width="wrap_content"
                            android:layout_height="34dp"
                            android:backgroundTint="#0F2942"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:stateListAnimator="@null"
                            android:text="تست پینگ همه (Real Delay)"
                            android:textAllCaps="false"
                            android:textColor="#38BDF8"
                            android:textSize="11sp"
                            android:textStyle="bold" />
                    </LinearLayout>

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
                        android:text="اسکن واقعی با پکت‌های t1/t2 و هندشیک Noise-IK روی تمام رنج IPها و ۵۵ پورت کلودفلر انجام می‌شود."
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

                <!-- Sub-panel P: Free Multi-Transport Psiphon -->
                <LinearLayout
                    android:id="@+id/panelConfigPsiphon"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card_indigo"
                    android:orientation="vertical"
                    android:padding="16dp"
                    android:visibility="gone">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="سایفون رایگان و چندحالته (Psiphon)"
                        android:textColor="#F8FAFC"
                        android:textSize="14.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="اتصال رایگان چندپروتکلی با پشتیبانی از حالت Direct (SSH / OSSH / TLS-OSSH / MEEK / QUIC)، کاندویت و CDN Fronting"
                        android:textColor="#A5B4FC"
                        android:textSize="11.5sp" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="12dp"
                        android:text="حالت تونل Psiphon:"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp"
                        android:textStyle="bold" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/psiphonModeAutoBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="خودکار (Auto)"
                            android:textAllCaps="false"
                            android:textSize="11sp" />

                        <Button
                            android:id="@+id/psiphonModeDirectBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="مستقیم (Direct)"
                            android:textAllCaps="false"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/psiphonModeConduitBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="کاندویت (Conduit)"
                            android:textAllCaps="false"
                            android:textSize="11sp" />

                        <Button
                            android:id="@+id/psiphonModeCdnBtn"
                            android:layout_width="0dp"
                            android:layout_height="38dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="CDN Fronting"
                            android:textAllCaps="false"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <!-- Direct Sub-Mode Selector (SSH / OSSH / TLS-OSSH / MEEK / QUIC-OBFS) -->
                    <LinearLayout
                        android:id="@+id/psiphonDirectSection"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="vertical"
                        android:visibility="visible">

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="زیرپروتکل Direct:"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <Spinner
                            android:id="@+id/psiphonDirectProtoSpinner"
                            android:layout_width="match_parent"
                            android:layout_height="42dp"
                            android:layout_marginTop="6dp"
                            android:background="@drawable/bg_input" />
                    </LinearLayout>

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:text="منطقه سرور:"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp"
                        android:textStyle="bold" />

                    <Spinner
                        android:id="@+id/psiphonRegionSpinner"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="6dp"
                        android:background="@drawable/bg_input" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:text="تامین‌کننده CDN Fronting (سبک شیر و خورشید):"
                        android:textColor="#CBD5E1"
                        android:textSize="12sp"
                        android:textStyle="bold" />

                    <Spinner
                        android:id="@+id/psiphonCdnProviderSpinner"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="6dp"
                        android:background="@drawable/bg_input" />

                    <EditText
                        android:id="@+id/psiphonCdnHostInput"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:hint="SNI / دامنه CDN Fronting (مثلاً d1.cloudfront.net یا global.fastly.net)"
                        android:paddingStart="12dp"
                        android:paddingEnd="12dp"
                        android:singleLine="true"
                        android:text="d1.cloudfront.net"
                        android:textColor="#F8FAFC"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="12.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:gravity="center_vertical"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/psiphonCdnEdgeIpInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="IP تمیز CDN (اختیاری، با کاما جدا کنید)"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12sp" />

                        <Button
                            android:id="@+id/btnScanPsiphonCdn"
                            android:layout_width="wrap_content"
                            android:layout_height="42dp"
                            android:backgroundTint="#0F2942"
                            android:stateListAnimator="@null"
                            android:text="اسکن IP تمیز CDN"
                            android:textAllCaps="false"
                            android:textColor="#38BDF8"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/psiphonScanStatusText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:text="اسکن Multi-CDN آیپی‌های سالم CloudFront / Fastly / Cloudflare / Azure را پیدا می‌کند"
                        android:textColor="#94A3B8"
                        android:textSize="11sp" />

                    <EditText
                        android:id="@+id/psiphonSshEndpointInput"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:hint="سرور اختیاری SSH/OSSH (خالی = هسته رایگان خودکار)"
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
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <EditText
                            android:id="@+id/psiphonSshUserInput"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="نام کاربری SSH (اختیاری)"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12sp" />

                        <EditText
                            android:id="@+id/psiphonSshPassInput"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_input"
                            android:hint="رمز SSH (اختیاری)"
                            android:inputType="textPassword"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/psiphonSummaryText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:padding="10dp"
                        android:text="آماده اتصال رایگان با حالت خودکار Psiphon (Auto)"
                        android:textColor="#A5B4FC"
                        android:textSize="11.5sp" />

                    <Button
                        android:id="@+id/btnApplyPsiphon"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="10dp"
                        android:backgroundTint="#6366F1"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال Psiphon رایگان"
                        android:textAllCaps="false"
                        android:textColor="#FFFFFF"
                        android:textSize="13sp"
                        android:textStyle="bold" />
                </LinearLayout>

                <!-- Sub-panel C: Native IKEv2 EAP-MSCHAPv2 (Zero TLS Bridge / Zero Port 443 Bridge) -->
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
                            android:text="اتصال IKEv2 EAP (بومی اندروید)"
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

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:text="اتصال مستقیم با نام کاربری و رمز عبور EAP-MSCHAPv2 (بدون نیاز به دامنه یا پورت پل TLS)"
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:gravity="center_vertical"
                        android:orientation="horizontal">

                        <TextView
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="6dp"
                            android:layout_weight="1.4"
                            android:background="@drawable/bg_input"
                            android:gravity="center"
                            android:text="IKEv2 EAP-MSCHAPv2 · اندروید ۱۱+"
                            android:textColor="#38BDF8"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />

                        <EditText
                            android:id="@+id/legacyPortInput"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_weight="0.8"
                            android:background="@drawable/bg_input"
                            android:hint="پورت (500/4500)"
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
                        android:hint="آدرس IP یا دامنه سرور IKEv2"
                        android:paddingStart="12dp"
                        android:paddingEnd="12dp"
                        android:singleLine="true"
                        android:textColor="#F8FAFC"
                        android:textColorHint="#64748B"
                        android:textDirection="ltr"
                        android:textSize="12.5sp" />

                    <EditText
                        android:id="@+id/ikev2ServerIdentityInput"
                        android:layout_width="match_parent"
                        android:layout_height="42dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_input"
                        android:hint="Server Identity (اختیاری - خالی = آدرس سرور)"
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
                            android:hint="نام کاربری EAP"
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
                            android:hint="رمز عبور EAP"
                            android:inputType="textPassword"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
                            android:singleLine="true"
                            android:textColor="#F8FAFC"
                            android:textColorHint="#64748B"
                            android:textDirection="ltr"
                            android:textSize="12.5sp" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/legacyErrorText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:textColor="#F87171"
                        android:textSize="12sp"
                        android:visibility="gone" />

                    <Button
                        android:id="@+id/btnApplyLegacy"
                        android:layout_width="match_parent"
                        android:layout_height="46dp"
                        android:layout_marginTop="12dp"
                        android:backgroundTint="#10B981"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال IKEv2 EAP"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13sp"
                        android:textStyle="bold" />
                </LinearLayout>

                <!-- Sub-panel D: Blackout Multi-DNS Tunnel (Telegram Only!) -->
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
                        android:text="تونل DNS اضطراری (فقط مخصوص تلگرام)"
                        android:textColor="#F8FAFC"
                        android:textSize="14.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="4dp"
                        android:background="@drawable/bg_card_accent"
                        android:padding="10dp"
                        android:text="این حالت برای باز کردن تلگرام در زمان قطعی شدید طراحی شده و فقط ترافیک تلگرام را از تونل عبور می‌دهد تا مصرف باتری و گرمای گوشی به حداقل برسد."
                        android:textColor="#6EE7B7"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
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
                        android:text="انتخاب و اتصال تونل DNS (تلگرام)"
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

                <!-- Timeout Settings Card (30 / 60 / 90 / 120s for Iran's High Latency) -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="حداکثر زمان صبر برای اتصال (مناسب اینترنت ایران)"
                        android:textColor="#F8FAFC"
                        android:textSize="14sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="برای عبور چندمرحله‌ای از فیلترینگ ایران، زمان ۱۲۰ ثانیه به‌عنوان پیش‌فرض پیشنهاد می‌شود تا اتصال با حوصله برقرار شود."
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/timeout30Btn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="۳۰ ثانیه"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/timeout60Btn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="۶۰ ثانیه"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="6dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/timeout90Btn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:stateListAnimator="@null"
                            android:text="۹۰ ثانیه"
                            android:textAllCaps="false"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/timeout120Btn"
                            android:layout_width="0dp"
                            android:layout_height="40dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1.2"
                            android:stateListAnimator="@null"
                            android:text="۱۲۰ ثانیه (پیش‌فرض)"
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
                    android:background="@drawable/bg_card_indigo"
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
                                android:text="هسته بومی Go + Xray-core + Psiphon"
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
        android:background="#070E1D"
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
            android:textSize="12.5sp"
            android:textStyle="bold" />

        <Button
            android:id="@+id/navConfigs"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="4dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="کانفیگ‌ها"
            android:textAllCaps="false"
            android:textSize="12.5sp"
            android:textStyle="bold" />

        <Button
            android:id="@+id/navSettings"
            android:layout_width="0dp"
            android:layout_height="46dp"
            android:layout_margin="4dp"
            android:layout_weight="1"
            android:stateListAnimator="@null"
            android:text="تنظیمات"
            android:textAllCaps="false"
            android:textSize="12.5sp"
            android:textStyle="bold" />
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
    external fun scanWarpEndpoints(privKey: String, peerPubKey: String): String

    @JvmStatic
    external fun scanPsiphonCdn(cdnProvider: String, cdnSni: String): String

    @JvmStatic
    external fun testProxyDelay(profileJson: String): String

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
    val authority: String = "",
    val extra: String = "",
    val seed: String = "",
    val ech: String = "",
    val mtu: Int = 1280,
    val reserved: String = "",
    val localIp: String = "",
    val mode: String = "",
    val headerType: String = "",
    val allowInsecure: Boolean = false,
    val aid: Int = 0,
    val method: String? = null,
    val peerPublicKey: String = "",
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

    val TELEGRAM_ANDROID_PACKAGES = listOf(
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "org.telegram.plus",
        "org.thunderdog.challegram",
        "ir.ilmili.telegraph",
        "com.xplus.messenger",
        "org.vidogram.messenger",
        "org.telegram.BifToGram",
        "telegeram.messenger"
    )

    val PSIPHON_DIRECT_PROTOS = listOf(
        "auto" to "Auto (انتخاب خودکار بهترین مسیر)",
        "ssh" to "SSH (تونل مستقیم استاندارد)",
        "ossh" to "OSSH (تونل SSH مخفی‌سازی‌شده)",
        "tls-ossh" to "TLS-OSSH (پوشش TLS پورت ۴۴۳)",
        "meek" to "MEEK (شبیه‌سازی ترافیک وب / CDN)",
        "quic-obfs" to "QUIC-OBFS (پشتیبانی پرسرعت UDP)"
    )

    val PSIPHON_REGIONS = listOf(
        "auto" to "سریع‌ترین کشور (Auto)",
        "de" to "آلمان (Germany)",
        "nl" to "هلند (Netherlands)",
        "us" to "آمریکا (United States)",
        "gb" to "انگلیس (United Kingdom)",
        "sg" to "سنگاپور (Singapore)",
        "jp" to "ژاپن (Japan)"
    )

    val PSIPHON_CDN_PROVIDERS = listOf(
        "auto" to "Auto Multi-CDN (CloudFront + Fastly + CF + Azure)",
        "cloudfront" to "Amazon CloudFront (سبک شیر و خورشید)",
        "fastly" to "Fastly CDN (آیپی‌های پرسرعت)",
        "cloudflare" to "Cloudflare CDN Edge",
        "azure" to "Microsoft Azure CDN (Edge)",
        "google" to "Google Front / Cloud CDN"
    )

    fun defaultSniForPsiphonProvider(provider: String): String = when (provider.lowercase(Locale.US)) {
        "cloudfront" -> "d1.cloudfront.net"
        "fastly" -> "global.fastly.net"
        "azure" -> "ajax.aspnetcdn.com"
        "google" -> "fonts.googleapis.com"
        "cloudflare" -> "cloudflare-dns.com"
        else -> "d1.cloudfront.net"
    }

    const val SAMPLE_VLESS_URI =
        "vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#RAM-Edge"

    fun allowedRegimesForProtocol(proto: String): List<String> = when (proto) {
        "warp" -> listOf("mci", "extreme", "normal", "severe", "blackout")
        "dns" -> listOf("severe", "blackout")
        else -> listOf("standard", "normal", "severe", "blackout")
    }

    fun normalizeRegimeForProtocol(proto: String, currentRegime: String): String {
        val allowed = allowedRegimesForProtocol(proto)
        if (currentRegime in allowed) return currentRegime
        return when (proto) {
            "warp" -> "mci"
            "dns" -> "severe"
            else -> "standard"
        }
    }

    fun regimeTitle(regime: String): String = when (regime) {
        "mci" -> "بهینه همراه اول (MCI Anti-DPI)"
        "extreme" -> "فیلترینگ شدید (همراه اول + اختلال شدید)"
        "standard" -> "عادی / مستقیم (بدون دستکاری)"
        "normal" -> "فیلترینگ عادی DPI"
        "severe" -> "اختلال شدید (چرخش پورت + Fragment)"
        else -> "قطعی ۱۸-۱۹ دی (Multi-DNS + Chaos)"
    }

    fun protocolTitle(proto: String): String = when (proto) {
        "v2ray" -> "کانفیگ V2Ray / Xray"
        "psiphon" -> "Psiphon رایگان"
        "relay" -> "IKEv2 (EAP)"
        "dns" -> "تونل DNS (فقط تلگرام)"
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

    private fun decodeBase64Flexible(input: String): String {
        val norm = input.trim().replace('-', '+').replace('_', '/')
        val padLen = (4 - (norm.length % 4)) % 4
        val padded = norm + "=".repeat(padLen)
        return String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
    }

    private fun urlDecodePreservePlus(raw: String?): String {
        if (raw.isNullOrEmpty()) return ""
        return try {
            // Preserve literal '+' characters inside base64 keys/paths while still decoding %2F/%2B/etc.
            URLDecoder.decode(raw.replace("+", "%2B"), "UTF-8")
        } catch (_: Throwable) {
            raw
        }
    }

    private fun parseRawQueryMap(encodedQuery: String?): Map<String, String> {
        val out = mutableMapOf<String, String>()
        if (encodedQuery.isNullOrEmpty()) return out
        encodedQuery.split("&").forEach { pair ->
            if (pair.isEmpty()) return@forEach
            val idx = pair.indexOf('=')
            val k = if (idx >= 0) urlDecodePreservePlus(pair.substring(0, idx)) else urlDecodePreservePlus(pair)
            val v = if (idx >= 0) urlDecodePreservePlus(pair.substring(idx + 1)) else ""
            if (k.isNotEmpty()) out[k] = v
        }
        return out
    }

    private fun normalizeRealityPublicKey(rawPbk: String): String {
        val trimmed = rawPbk.trim()
        if (trimmed.isEmpty()) return ""
        // Convert Standard Base64 to Unpadded RawURL Base64 required by Xray REALITY x25519 keys
        return trimmed
            .replace('+', '-')
            .replace('/', '_')
            .trimEnd('=')
    }

    fun parseProxyUri(rawUri: String): Pair<ParsedProxy?, String?> {
        val trimmed = rawUri.trim()
        if (trimmed.isEmpty()) {
            return Pair(null, "لطفاً یک لینک VLESS، VMess، Trojan، Shadowsocks، WireGuard، SOCKS/HTTP یا JSON وارد کنید.")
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
            trimmed.startsWith("wireguard://") || trimmed.startsWith("wg://") -> "wireguard"
            trimmed.startsWith("socks5://") || trimmed.startsWith("socks://") -> "socks"
            trimmed.startsWith("https://") || trimmed.startsWith("http://") -> "http"
            else -> return Pair(
                null,
                "فرمت لینک باید با vless:// ،vmess:// ،trojan:// ،ss:// ،wireguard:// ،socks:// ،http:// یا {JSON} شروع شود."
            )
        }

        return try {
            val uri = Uri.parse(trimmed)
            val host = (uri.host ?: "").trim('[', ']')
            val defaultPort = when (scheme) {
                "socks" -> 1080
                "http" -> if (trimmed.startsWith("https://")) 443 else 8080
                "wireguard" -> 51820
                else -> 443
            }
            val port = if (uri.port > 0) uri.port else defaultPort
            val rawUserInfo = urlDecodePreservePlus(uri.userInfo)
            if (host.isEmpty() || port !in 1..65535) {
                return Pair(null, "آدرس سرور یا شماره پورت در لینک نامعتبر است.")
            }

            // Parse raw encodedQuery manually so base64 '+' characters in pbk/sid/path/publickey are NEVER corrupted!
            val qp = parseRawQueryMap(uri.encodedQuery)
            val tag = urlDecodePreservePlus(uri.encodedFragment).ifEmpty { "\${scheme.uppercase(Locale.US)}-$host" }

            if (scheme == "wireguard") {
                val privKey = rawUserInfo.ifEmpty { qp["privatekey"] ?: qp["privateKey"] ?: "" }
                val peerPub = qp["publickey"] ?: qp["publicKey"] ?: qp["peerPublicKey"] ?: ""
                if (privKey.isEmpty() || peerPub.isEmpty()) {
                    return Pair(null, "کلید خصوصی یا کلید عمومی (publickey) در لینک WireGuard پیدا نشد.")
                }
                val mtu = (qp["mtu"]?.toIntOrNull() ?: 1280).coerceIn(576, 1500)
                val reserved = qp["reserved"] ?: ""
                val localIp = qp["address"] ?: qp["ip"] ?: "172.16.0.2/32"
                return Pair(
                    ParsedProxy(
                        scheme = "wireguard",
                        tag = tag,
                        host = host,
                        port = port,
                        idOrPassword = privKey,
                        sni = "",
                        network = "udp",
                        security = "wireguard",
                        path = "/",
                        mtu = mtu,
                        reserved = reserved,
                        localIp = localIp,
                        peerPublicKey = peerPub
                    ),
                    null
                )
            }

            if (scheme == "socks" || scheme == "http") {
                val userPart = if (rawUserInfo.contains(":")) rawUserInfo.substringBefore(":") else rawUserInfo
                val passPart = if (rawUserInfo.contains(":")) rawUserInfo.substringAfter(":") else ""
                val useTls = trimmed.startsWith("https://") || (qp["security"] ?: "").equals("tls", ignoreCase = true)
                return Pair(
                    ParsedProxy(
                        scheme = scheme,
                        tag = tag,
                        host = host,
                        port = port,
                        idOrPassword = passPart,
                        sni = qp["sni"] ?: host,
                        network = "tcp",
                        security = if (useTls) "tls" else "none",
                        path = "/",
                        method = userPart
                    ),
                    null
                )
            }

            if (rawUserInfo.isEmpty()) {
                return Pair(null, "شناسه کاربری (UUID/Password) در لینک پیدا نشد.")
            }

            val wsHost = qp["host"] ?: ""
            val sni = (qp["sni"] ?: "").ifEmpty { wsHost }.ifEmpty { host }
            val pbk = normalizeRealityPublicKey(qp["pbk"] ?: qp["publicKey"] ?: "")
            var sec = (qp["security"] ?: "").lowercase(Locale.US)
            if (sec.isEmpty()) {
                sec = if (pbk.isNotEmpty()) "reality" else "none"
            }
            val net = (qp["type"] ?: "tcp").lowercase(Locale.US)
            val path = (qp["path"] ?: "").ifEmpty { "/" }
            val serviceName = qp["serviceName"] ?: ""
            val authority = qp["authority"] ?: ""
            val extra = qp["extra"] ?: ""
            val seed = qp["seed"] ?: ""
            val ech = qp["ech"] ?: qp["echConfigList"] ?: ""
            val mode = qp["mode"] ?: ""
            val flow = qp["flow"] ?: ""
            val fp = qp["fp"] ?: ""
            val alpn = qp["alpn"] ?: ""
            val sid = qp["sid"] ?: ""
            val spx = qp["spx"] ?: ""
            val headerType = qp["headerType"] ?: ""
            val enc = (qp["encryption"] ?: "").ifEmpty { "none" }
            val allowInsecureRaw = (qp["allowInsecure"] ?: qp["insecure"] ?: "0").lowercase(Locale.US)
            val allowInsecure = allowInsecureRaw in listOf("1", "true", "yes")

            Pair(
                ParsedProxy(
                    scheme = scheme,
                    tag = tag,
                    host = host,
                    port = port,
                    idOrPassword = rawUserInfo,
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
                    authority = authority,
                    extra = extra,
                    seed = seed,
                    ech = ech,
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
            val tag = urlDecodePreservePlus(fragPart).ifEmpty { "Shadowsocks" }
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

        val normNet = when (parsed.network.lowercase(Locale.US)) {
            "raw", "" -> "tcp"
            "splithttp" -> "xhttp"
            "h2", "http" -> "http"
            "mkcp" -> "kcp"
            else -> parsed.network.lowercase(Locale.US)
        }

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
                            // Xray strictly allows flow (xtls-rprx-vision) ONLY over tcp/raw transport!
                            if (parsed.flow.isNotEmpty() && normNet == "tcp") {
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
                "wireguard" -> {
                    put("protocol", "wireguard")
                    put("settings", JSONObject().apply {
                        put("secretKey", parsed.idOrPassword)
                        val addrArr = JSONArray()
                        parsed.localIp.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { addrArr.put(it) }
                        if (addrArr.length() == 0) addrArr.put("172.16.0.2/32")
                        put("address", addrArr)
                        put("mtu", parsed.mtu.coerceIn(576, 1500))
                        if (parsed.reserved.isNotEmpty()) {
                            val resArr = JSONArray()
                            parsed.reserved.split(",").mapNotNull { it.trim().toIntOrNull() }.forEach { resArr.put(it) }
                            if (resArr.length() == 3) put("reserved", resArr)
                        }
                        put("peers", JSONArray().put(JSONObject().apply {
                            put("publicKey", parsed.peerPublicKey)
                            put("endpoint", "\${parsed.host}:\${parsed.port}")
                            put("keepAlive", 20)
                        }))
                    })
                }
                "socks", "http" -> {
                    put("protocol", parsed.scheme)
                    put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                        put("address", parsed.host)
                        put("port", parsed.port)
                        val u = (parsed.method ?: "").trim()
                        if (u.isNotEmpty()) {
                            put("users", JSONArray().put(JSONObject().apply {
                                put("user", u)
                                put("pass", parsed.idOrPassword)
                            }))
                        }
                    })))
                }
            }

            if (parsed.scheme != "wireguard") {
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
                            if (parsed.ech.isNotEmpty()) {
                                put("echConfigList", parsed.ech)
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
                            put("publicKey", normalizeRealityPublicKey(parsed.pbk))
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
                            if (parsed.authority.isNotEmpty()) {
                                put("authority", parsed.authority)
                            }
                        })
                        "xhttp" -> put("xhttpSettings", JSONObject().apply {
                            put("path", parsed.path.ifEmpty { "/" })
                            if (effWsHost.isNotEmpty()) put("host", effWsHost)
                            if (parsed.mode.isNotEmpty()) put("mode", parsed.mode)
                            if (parsed.extra.isNotEmpty()) {
                                try {
                                    put("extra", JSONObject(parsed.extra))
                                } catch (_: Throwable) {
                                }
                            }
                        })
                        "httpupgrade" -> put("httpupgradeSettings", JSONObject().apply {
                            put("path", parsed.path.ifEmpty { "/" })
                            if (effWsHost.isNotEmpty()) put("host", effWsHost)
                        })
                        "http" -> put("httpSettings", JSONObject().apply {
                            put("path", parsed.path.ifEmpty { "/" })
                            if (effWsHost.isNotEmpty()) {
                                put("host", JSONArray().put(effWsHost))
                            }
                        })
                        "kcp" -> put("kcpSettings", JSONObject().apply {
                            if (parsed.headerType.isNotEmpty()) {
                                put("header", JSONObject().put("type", parsed.headerType))
                            }
                            if (parsed.seed.isNotEmpty()) {
                                put("seed", parsed.seed)
                            }
                        })
                        "quic" -> put("quicSettings", JSONObject().apply {
                            put("security", parsed.method?.ifEmpty { "none" } ?: "none")
                            if (parsed.path.isNotEmpty() && parsed.path != "/") put("key", parsed.path.trimStart('/'))
                            if (parsed.headerType.isNotEmpty()) {
                                put("header", JSONObject().put("type", parsed.headerType))
                            }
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
        }

        val outbounds = JSONArray().apply {
            put(outbound)
            if (useFragment && parsed.scheme != "wireguard") {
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

        val isTcpOnlyTransport = normNet in listOf("ws", "xhttp", "httpupgrade", "http")
        val rules = JSONArray().apply {
            // Route internal DNS queries through proxy so ISP DNS tampering cannot hang connections
            put(JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("dns-internal"))
                put("outboundTag", "proxy")
            })
            // Route both TCP and UDP port 53 through Xray internal DNS engine
            put(JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("socks-in"))
                put("network", "tcp,udp")
                put("port", 53)
                put("outboundTag", "dns-out")
            })
            // For TCP-only CDN transports (ws/xhttp/httpupgrade/http), reject UDP/443 QUIC so browsers use TCP HTTPS cleanly with zero hang!
            if (isTcpOnlyTransport) {
                put(JSONObject().apply {
                    put("type", "field")
                    put("network", "udp")
                    put("port", 443)
                    put("outboundTag", "block")
                })
            }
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
            // Explicit catch-all default route to proxy outbound
            put(JSONObject().apply {
                put("type", "field")
                put("network", "tcp,udp")
                put("outboundTag", "proxy")
            })
        }

        // Use tcp://1.1.1.1 + tcp://8.8.8.8 + 1.1.1.1 to avoid DoH TLS-inside-TLS deadlock!
        val dnsServers = JSONArray().apply {
            put("tcp://1.1.1.1")
            put("tcp://8.8.8.8")
            put("1.1.1.1")
            if (domesticSplit) {
                val domIp = resolvers.firstOrNull { it != "1.1.1.1" && it != "8.8.8.8" } ?: "178.22.122.100"
                put(JSONObject().apply {
                    put("address", domIp)
                    put("domains", JSONArray().put("domain:ir").put("domain:shaparak.ir").put("domain:gov.ir"))
                })
            }
        }

        // Low-heat policy & error log level to prevent battery drain and thermal throttling
        val policy = JSONObject().apply {
            put("levels", JSONObject().put("0", JSONObject().apply {
                put("handshake", 6)
                put("connIdle", 120)
                put("uplinkOnly", 2)
                put("downlinkOnly", 5)
                put("bufferSize", 16)
            }))
            put("system", JSONObject().apply {
                put("statsInboundUplink", false)
                put("statsInboundDownlink", false)
            })
        }

        return JSONObject().apply {
            put("log", JSONObject().put("loglevel", "error"))
            put("policy", policy)
            put("dns", JSONObject().apply {
                put("tag", "dns-internal")
                put("queryStrategy", "UseIPv4")
                put("servers", dnsServers)
            })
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
            put("ip", "127.0.0.1")
        })
        put("sniffing", JSONObject().apply {
            put("enabled", true)
            put("destOverride", JSONArray().put("http").put("tls").put("quic"))
            put("routeOnly", true)
        })
    }

    fun validateIkev2EapInput(
        host: String,
        username: String,
        password: String
    ): String? {
        if (host.trim().isEmpty()) {
            return "آدرس IP یا دامنه سرور IKEv2 را وارد کنید."
        }
        if (username.trim().isEmpty() || password.trim().isEmpty()) {
            return "نام کاربری و رمز عبور EAP الزامی است."
        }
        return null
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
        connectTimeoutSec: Int = 120,
        warpCreds: WarpCredentials? = null,
        savedWarpEndpoint: String = "",
        warpJunkCount: Int = 4,
        xrayConfigJson: String = "",
        proxyUuid: String = "",
        proxyPassword: String = "",
        proxyNetwork: String = "tcp",
        proxyPath: String = "/",
        proxySecurity: String = "tls",
        ikev2ServerIdentity: String = "",
        psiphonMode: String = "auto",
        psiphonDirectProto: String = "auto",
        psiphonRegion: String = "auto",
        psiphonCdnProvider: String = "auto",
        psiphonCdnHost: String = "",
        psiphonCdnEdgeIps: String = "",
        psiphonSshUser: String = "",
        psiphonSshPass: String = "",
        psiphonDataDir: String = ""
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
            put("connect_timeout_sec", connectTimeoutSec.coerceIn(15, 180))
            put("sni", sni)
            put("shared_secret", sharedSecret.ifEmpty { "ramer-session-key" })
            put("fragment_size", fragmentSize.coerceIn(0, 64))
            put("max_qps_per_resolver", maxQps.coerceIn(1, 15))
            put("resolvers", resolverArr)
            put("domestic_suffixes", suffixArr)
            put("enforce_e2e_encryption", enforceE2E)
            put("anti_amplification_lock", antiAmp)
            put("local_socks_addr", "127.0.0.1:10808")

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
                    if (psiphonDataDir.isNotEmpty()) put("psiphon_data_dir", psiphonDataDir)
                    if (warpCreds != null) {
                        put("warp_registration_ok", warpCreds.registrationMode == "cloudflare-live")
                        put("warp_private_key", warpCreds.privateKey)
                        put("warp_peer_public_key", warpCreds.peerPublicKey)
                        put("warp_local_ip", warpCreds.ipv4)
                        put("warp_reserved", JSONArray(warpCreds.reserved))
                    }
                }
                "psiphon" -> {
                    val effCdnProvider = psiphonCdnProvider.ifEmpty { "auto" }
                    put("psiphon_mode", psiphonMode)
                    put("psiphon_direct_proto", psiphonDirectProto)
                    put("psiphon_region", psiphonRegion)
                    put("psiphon_cdn_provider", effCdnProvider)
                    put("psiphon_cdn_host", psiphonCdnHost.ifEmpty { defaultSniForPsiphonProvider(effCdnProvider) })
                    if (psiphonCdnEdgeIps.trim().isNotEmpty()) put("psiphon_cdn_edge_ips", psiphonCdnEdgeIps.trim())
                    if (psiphonSshUser.isNotEmpty()) put("psiphon_ssh_user", psiphonSshUser)
                    if (psiphonSshPass.isNotEmpty()) put("psiphon_ssh_pass", psiphonSshPass)
                    if (psiphonDataDir.isNotEmpty()) put("psiphon_data_dir", psiphonDataDir)
                }
                "xray", "vless", "vmess", "trojan", "ss", "wireguard", "socks", "http" -> {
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
import android.net.ConnectivityManager
import android.net.Ikev2VpnProfile
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnManager
import android.net.VpnService
import android.os.Build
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
import android.widget.ImageView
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
import java.io.File
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    companion object {
        private const val PREFS_NAME = "ramvpn_prefs_v5"
        private const val KEY_ACTIVE_PROFILE = "active_profile_json"
        private const val KEY_REGIME = "active_regime"
        private const val KEY_PROTOCOL = "active_protocol"
        private const val KEY_TIMEOUT_SEC = "connect_timeout_sec"
        private const val KEY_TIMEOUT_DEFAULT_V106 = "timeout_v106_default_120"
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
        private const val KEY_IKEV2_SERVER_IDENTITY = "ikev2_server_identity"
        private const val KEY_PSIPHON_MODE = "psiphon_mode"
        private const val KEY_PSIPHON_DIRECT_PROTO = "psiphon_direct_proto"
        private const val KEY_PSIPHON_REGION = "psiphon_region"
        private const val KEY_PSIPHON_CDN_PROVIDER = "psiphon_cdn_provider"
        private const val KEY_PSIPHON_CDN_HOST = "psiphon_cdn_host"
        private const val KEY_PSIPHON_CDN_EDGE_IPS = "psiphon_cdn_edge_ips"
        private const val KEY_PSIPHON_SSH_EP = "psiphon_ssh_ep"
        private const val KEY_PSIPHON_SSH_USER = "psiphon_ssh_user"
        private const val KEY_PSIPHON_SSH_PASS = "psiphon_ssh_pass"
    }

    private var connectionState = "disconnected" // "disconnected" | "connecting" | "connected"
    private var selectedProtocol = "warp" // "warp" | "psiphon" | "v2ray" | "relay" | "dns"
    private var currentRegime = "mci" // "mci" | "standard" | "normal" | "severe" | "blackout"
    private var connectTimeoutSec = 120
    private var connectedSinceMs = 0L

    private var savedWarpEndpoint = ""
    private var warpCreds: WarpCredentials? = null
    private var savedV2rayUris = mutableListOf<String>()
    private val v2rayDelayCache = mutableMapOf<String, String>()
    private val delayTestExecutor = Executors.newFixedThreadPool(3)
    private val statsExecutor = Executors.newSingleThreadExecutor()
    @Volatile
    private var cachedCoreVersion = "3.3.0"
    @Volatile
    private var coreVersionLoaded = false
    @Volatile
    private var connectAttemptId = 0L
    private var resolversList = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS.toMutableList()
    private var qpsPerResolver = 8
    private var currentNativeProfileJson = ""
    private var rawProfileVisible = false

    private var psiphonMode = "auto" // "auto" | "direct" | "conduit" | "cdn-fronting"
    private var psiphonDirectProto = "auto"
    private var psiphonRegion = "auto"
    private var psiphonCdnProvider = "auto"

    private var ikev2VpnActive = false
    private var ikev2StartedAtMs = 0L
    private var pendingIkev2ProfileObj: Any? = null
    private var ikev2NetworkCallback: ConnectivityManager.NetworkCallback? = null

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
    private lateinit var connectIconImage: ImageView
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
    private lateinit var protoPsiphonBtn: Button
    private lateinit var protoV2rayBtn: Button
    private lateinit var protoLegacyBtn: Button
    private lateinit var protoDnsBtn: Button
    private lateinit var homeProtocolSummaryText: TextView
    private lateinit var btnHomeQuickAction: Button

    private lateinit var homeRegimeHintText: TextView
    private lateinit var regimeMciBtn: Button
    private lateinit var regimeExtremeBtn: Button
    private lateinit var regimeStandardBtn: Button
    private lateinit var regimeNormalBtn: Button
    private lateinit var regimeSevereBtn: Button
    private lateinit var regimeBlackoutBtn: Button

    // Tab 1: Configs Sub-tabs
    private lateinit var subTabV2ray: Button
    private lateinit var subTabWarp: Button
    private lateinit var subTabPsiphon: Button
    private lateinit var subTabLegacy: Button
    private lateinit var subTabDns: Button
    private lateinit var panelConfigV2ray: LinearLayout
    private lateinit var panelConfigWarp: LinearLayout
    private lateinit var panelConfigPsiphon: LinearLayout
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
    private lateinit var btnTestAllV2rayDelay: Button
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

    // Tab 1P: Psiphon
    private lateinit var psiphonModeAutoBtn: Button
    private lateinit var psiphonModeDirectBtn: Button
    private lateinit var psiphonModeConduitBtn: Button
    private lateinit var psiphonModeCdnBtn: Button
    private lateinit var psiphonDirectSection: LinearLayout
    private lateinit var psiphonDirectProtoSpinner: Spinner
    private lateinit var psiphonRegionSpinner: Spinner
    private lateinit var psiphonCdnProviderSpinner: Spinner
    private lateinit var psiphonCdnHostInput: EditText
    private lateinit var psiphonCdnEdgeIpInput: EditText
    private lateinit var btnScanPsiphonCdn: Button
    private lateinit var psiphonScanStatusText: TextView
    private lateinit var psiphonSshEndpointInput: EditText
    private lateinit var psiphonSshUserInput: EditText
    private lateinit var psiphonSshPassInput: EditText
    private lateinit var psiphonSummaryText: TextView
    private lateinit var btnApplyPsiphon: Button

    // Tab 1C: IKEv2 EAP (Native Android VpnManager)
    private lateinit var btnLoadSampleLegacy: Button
    private lateinit var legacyPortInput: EditText
    private lateinit var legacyHostInput: EditText
    private lateinit var ikev2ServerIdentityInput: EditText
    private lateinit var legacyUserInput: EditText
    private lateinit var legacyPskInput: EditText
    private lateinit var legacyErrorText: TextView
    private lateinit var btnApplyLegacy: Button

    // Tab 1D: Blackout DNS (Telegram Only)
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
    private lateinit var timeout30Btn: Button
    private lateinit var timeout60Btn: Button
    private lateinit var timeout90Btn: Button
    private lateinit var timeout120Btn: Button
    private lateinit var chkV2rayFragment: CheckBox
    private lateinit var chkWarpJunk: CheckBox
    private lateinit var chkDomesticSplit: CheckBox
    private lateinit var chkKillSwitch: CheckBox
    private lateinit var coreVersionText: TextView
    private lateinit var btnToggleRawProfile: Button
    private lateinit var rawProfileBox: LinearLayout
    private lateinit var profileInput: EditText
    private lateinit var btnCopyRawProfile: Button

    private val stateReceiver: BroadcastReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (isFinishing || isDestroyed) return
            val state = intent?.getStringExtra(RamerVpnService.EXTRA_STATE) ?: "disconnected"
            val errMsg = intent?.getStringExtra(RamerVpnService.EXTRA_ERROR)
            when (state) {
                "connecting" -> {
                    connectionState = "connecting"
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
                    uiHandler.removeCallbacks(statsTicker)
                    val msg = errMsg ?: "اتصال برقرار نشد."
                    showHomeError(msg)
                    renderHeroState()
                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                }
                else -> {
                    connectionState = "disconnected"
                    connectedSinceMs = 0L
                    uiHandler.removeCallbacks(statsTicker)
                    renderHeroState()
                }
            }
        }
    }

    private val statsTicker: Runnable = object : Runnable {
        override fun run() {
            if (isFinishing || isDestroyed || connectionState == "disconnected") return
            if (ikev2VpnActive) {
                if (isSystemVpnTransportActive()) {
                    if (connectionState != "connected") {
                        connectionState = "connected"
                        if (connectedSinceMs == 0L) connectedSinceMs = System.currentTimeMillis()
                        hideHomeError()
                        renderHeroState()
                    }
                    val secTotal = ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L)
                    val hh = secTotal / 3600
                    val mm = (secTotal % 3600) / 60
                    val ss = secTotal % 60
                    connectionTimerText.visibility = View.VISIBLE
                    connectionTimerText.text = String.format(Locale.US, "%02d:%02d:%02d", hh, mm, ss)
                    statsSubText.text = "IKEv2 EAP-MSCHAPv2 · متصل (بومی سیستم)"
                    transportChipText.text = "متصل"
                    transportChipText.setTextColor(Color.parseColor("#34D399"))
                } else if (System.currentTimeMillis() - ikev2StartedAtMs > connectTimeoutSec * 1000L) {
                    ikev2VpnActive = false
                    connectionState = "disconnected"
                    connectedSinceMs = 0L
                    showHomeError("اتصال IKEv2 برقرار نشد؛ مشخصات سرور، نام کاربری و رمز عبور EAP را بررسی کنید.")
                    renderHeroState()
                    return
                } else {
                    statusText.text = "در حال اتصال به IKEv2 EAP..."
                    connectionTimerText.visibility = View.GONE
                    statsSubText.text = "در حال مذاکره IKEv2 EAP-MSCHAPv2 با سرور..."
                    transportChipText.text = "در حال اتصال"
                    transportChipText.setTextColor(Color.parseColor("#FBBF24"))
                }
                uiHandler.postDelayed(this, 1000)
                return
            }

            if (!statsExecutor.isShutdown) {
                try {
                    statsExecutor.execute {
                        val raw = try {
                            RamerNative.getStatsJson()
                        } catch (_: Throwable) {
                            return@execute
                        }
                        runOnUiThread {
                            if (isFinishing || isDestroyed || connectionState == "disconnected" || ikev2VpnActive) return@runOnUiThread
                            try {
                                val obj = JSONObject(raw)
                                val bytesUp = obj.optLong("bytes_up", 0L)
                                val bytesDown = obj.optLong("bytes_down", 0L)
                                val cstate = obj.optString("connect_state", "connecting")
                                val warpOk = obj.optBoolean("warp_ready", false)
                                val activeEp = obj.optString("active_warp_endpoint", "")
                                val transport = obj.optString("transport", "در حال بررسی...")
                                val lastErr = obj.optString("last_error", "")
                                val xrayVer = obj.optString("xray_version", "")

                                upTrafficText.text = formatTrafficBytes(bytesUp)
                                downTrafficText.text = formatTrafficBytes(bytesDown)
                                if (xrayVer.isNotEmpty()) {
                                    coreVersionText.text = "Go v$cachedCoreVersion · Xray v$xrayVer · Psiphon · arm64-v8a"
                                }

                                if (cstate == "failed") {
                                    val errMsg = lastErr.ifEmpty { transport.ifEmpty { "اتصال برقرار نشد." } }
                                    connectAttemptId++
                                    connectionState = "disconnected"
                                    connectedSinceMs = 0L
                                    uiHandler.removeCallbacks(statsTicker)
                                    RamerVpnService.requestDisconnectFromUi(this@MainActivity)
                                    showHomeError(errMsg)
                                    renderHeroState()
                                    return@runOnUiThread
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
                                    // Never show countdown timer while connecting!
                                    statusText.text = "در حال برقراری اتصال..."
                                    connectionTimerText.visibility = View.GONE
                                    statsSubText.text = transport
                                    transportChipText.text = "در حال اتصال"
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
                        }
                    }
                } catch (_: Throwable) {
                }
            }
            // Relaxed 1200ms poll interval to keep battery usage and phone temperature low
            uiHandler.postDelayed(this, 1200)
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

    private val ikev2ConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val prof = pendingIkev2ProfileObj as? Ikev2VpnProfile
                pendingIkev2ProfileObj = null
                val vm = getSystemService(VpnManager::class.java)
                if (prof != null && vm != null) {
                    try {
                        vm.provisionVpnProfile(prof)
                    } catch (_: Throwable) {
                    }
                    startProvisionedIkev2(vm)
                } else {
                    ikev2VpnActive = false
                    connectionState = "disconnected"
                    renderHeroState()
                }
            } else {
                pendingIkev2ProfileObj = null
                ikev2VpnActive = false
                connectionState = "disconnected"
                renderHeroState()
                Toast.makeText(this, "اجازه پروفایل IKEv2 سیستم داده نشد.", Toast.LENGTH_SHORT).show()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.parseColor("#040815")
        window.navigationBarColor = Color.parseColor("#070E1D")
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

        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, currentRegime)
        updateProtocolUI()
        updateRegimeUI()
        updateTimeoutUI()
        updatePsiphonUI()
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
        val liveRunning = RamerVpnService.isServiceRunning || (ikev2VpnActive && isSystemVpnTransportActive())
        if (!liveRunning && !ikev2VpnActive && connectionState != "disconnected") {
            connectionState = "disconnected"
            connectedSinceMs = 0L
            uiHandler.removeCallbacks(statsTicker)
            renderHeroState()
        } else if (RamerVpnService.isServiceRunning) {
            connectionState = if (RamerVpnService.currentConnectionState == "connected") "connected" else "connecting"
            renderHeroState()
            uiHandler.removeCallbacks(statsTicker)
            uiHandler.post(statsTicker)
        } else if (ikev2VpnActive) {
            connectionState = if (isSystemVpnTransportActive()) "connected" else "connecting"
            renderHeroState()
            uiHandler.removeCallbacks(statsTicker)
            uiHandler.post(statsTicker)
        }
    }

    override fun onPause() {
        super.onPause()
        // Stop polling UI stats while screen is backgrounded to avoid warming up the phone
        uiHandler.removeCallbacks(statsTicker)
    }

    override fun onDestroy() {
        uiHandler.removeCallbacks(statsTicker)
        unregisterIkev2NetworkCallback()
        try {
            delayTestExecutor.shutdownNow()
        } catch (_: Throwable) {
        }
        try {
            statsExecutor.shutdownNow()
        } catch (_: Throwable) {
        }
        try {
            unregisterReceiver(stateReceiver)
        } catch (_: Throwable) {
        }
        super.onDestroy()
    }

    private fun formatTrafficBytes(bytes: Long): String {
        val safe = bytes.coerceAtLeast(0L)
        return when {
            safe < 1024L -> "$safe B"
            safe < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", safe / 1024.0)
            safe < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f MB", safe / (1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f GB", safe / (1024.0 * 1024.0 * 1024.0))
        }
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
        connectIconImage = findViewById(R.id.connectIconImage)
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
        protoPsiphonBtn = findViewById(R.id.protoPsiphonBtn)
        protoV2rayBtn = findViewById(R.id.protoV2rayBtn)
        protoLegacyBtn = findViewById(R.id.protoLegacyBtn)
        protoDnsBtn = findViewById(R.id.protoDnsBtn)
        homeProtocolSummaryText = findViewById(R.id.homeProtocolSummaryText)
        btnHomeQuickAction = findViewById(R.id.btnHomeQuickAction)

        homeRegimeHintText = findViewById(R.id.homeRegimeHintText)
        regimeMciBtn = findViewById(R.id.regimeMciBtn)
        regimeExtremeBtn = findViewById(R.id.regimeExtremeBtn)
        regimeStandardBtn = findViewById(R.id.regimeStandardBtn)
        regimeNormalBtn = findViewById(R.id.regimeNormalBtn)
        regimeSevereBtn = findViewById(R.id.regimeSevereBtn)
        regimeBlackoutBtn = findViewById(R.id.regimeBlackoutBtn)

        subTabV2ray = findViewById(R.id.subTabV2ray)
        subTabWarp = findViewById(R.id.subTabWarp)
        subTabPsiphon = findViewById(R.id.subTabPsiphon)
        subTabLegacy = findViewById(R.id.subTabLegacy)
        subTabDns = findViewById(R.id.subTabDns)
        panelConfigV2ray = findViewById(R.id.panelConfigV2ray)
        panelConfigWarp = findViewById(R.id.panelConfigWarp)
        panelConfigPsiphon = findViewById(R.id.panelConfigPsiphon)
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
        btnTestAllV2rayDelay = findViewById(R.id.btnTestAllV2rayDelay)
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

        psiphonModeAutoBtn = findViewById(R.id.psiphonModeAutoBtn)
        psiphonModeDirectBtn = findViewById(R.id.psiphonModeDirectBtn)
        psiphonModeConduitBtn = findViewById(R.id.psiphonModeConduitBtn)
        psiphonModeCdnBtn = findViewById(R.id.psiphonModeCdnBtn)
        psiphonDirectSection = findViewById(R.id.psiphonDirectSection)
        psiphonDirectProtoSpinner = findViewById(R.id.psiphonDirectProtoSpinner)
        psiphonRegionSpinner = findViewById(R.id.psiphonRegionSpinner)
        psiphonCdnProviderSpinner = findViewById(R.id.psiphonCdnProviderSpinner)
        psiphonCdnHostInput = findViewById(R.id.psiphonCdnHostInput)
        psiphonCdnEdgeIpInput = findViewById(R.id.psiphonCdnEdgeIpInput)
        btnScanPsiphonCdn = findViewById(R.id.btnScanPsiphonCdn)
        psiphonScanStatusText = findViewById(R.id.psiphonScanStatusText)
        psiphonSshEndpointInput = findViewById(R.id.psiphonSshEndpointInput)
        psiphonSshUserInput = findViewById(R.id.psiphonSshUserInput)
        psiphonSshPassInput = findViewById(R.id.psiphonSshPassInput)
        psiphonSummaryText = findViewById(R.id.psiphonSummaryText)
        btnApplyPsiphon = findViewById(R.id.btnApplyPsiphon)

        btnLoadSampleLegacy = findViewById(R.id.btnLoadSampleLegacy)
        legacyPortInput = findViewById(R.id.legacyPortInput)
        legacyHostInput = findViewById(R.id.legacyHostInput)
        ikev2ServerIdentityInput = findViewById(R.id.ikev2ServerIdentityInput)
        legacyUserInput = findViewById(R.id.legacyUserInput)
        legacyPskInput = findViewById(R.id.legacyPskInput)
        legacyErrorText = findViewById(R.id.legacyErrorText)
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

        timeout30Btn = findViewById(R.id.timeout30Btn)
        timeout60Btn = findViewById(R.id.timeout60Btn)
        timeout90Btn = findViewById(R.id.timeout90Btn)
        timeout120Btn = findViewById(R.id.timeout120Btn)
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
        val rawRegime = prefs.getString(KEY_REGIME, "mci") ?: "mci"
        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, rawRegime)
        if (!prefs.getBoolean(KEY_TIMEOUT_DEFAULT_V106, false)) {
            connectTimeoutSec = 120
            prefs.edit()
                .putInt(KEY_TIMEOUT_SEC, 120)
                .putBoolean(KEY_TIMEOUT_DEFAULT_V106, true)
                .apply()
        } else {
            connectTimeoutSec = prefs.getInt(KEY_TIMEOUT_SEC, 120).coerceIn(15, 180)
        }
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

        psiphonMode = prefs.getString(KEY_PSIPHON_MODE, "auto") ?: "auto"
        psiphonDirectProto = prefs.getString(KEY_PSIPHON_DIRECT_PROTO, "auto") ?: "auto"
        psiphonRegion = prefs.getString(KEY_PSIPHON_REGION, "auto") ?: "auto"
        psiphonCdnProvider = prefs.getString(KEY_PSIPHON_CDN_PROVIDER, "auto") ?: "auto"
        val defCdnSni = RamerConfigEngine.defaultSniForPsiphonProvider(psiphonCdnProvider)
        psiphonCdnHostInput.setText(prefs.getString(KEY_PSIPHON_CDN_HOST, defCdnSni) ?: defCdnSni)
        psiphonCdnEdgeIpInput.setText(prefs.getString(KEY_PSIPHON_CDN_EDGE_IPS, "") ?: "")
        psiphonSshEndpointInput.setText(prefs.getString(KEY_PSIPHON_SSH_EP, "") ?: "")
        psiphonSshUserInput.setText(prefs.getString(KEY_PSIPHON_SSH_USER, "") ?: "")
        psiphonSshPassInput.setText(prefs.getString(KEY_PSIPHON_SSH_PASS, "") ?: "")

        legacyHostInput.setText(prefs.getString(KEY_LEGACY_HOST, "") ?: "")
        legacyPortInput.setText(prefs.getString(KEY_LEGACY_PORT, "4500") ?: "4500")
        ikev2ServerIdentityInput.setText(prefs.getString(KEY_IKEV2_SERVER_IDENTITY, "") ?: "")
        legacyUserInput.setText(prefs.getString(KEY_LEGACY_USER, "") ?: "")
        legacyPskInput.setText(prefs.getString(KEY_LEGACY_PSK, "") ?: "")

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

    private fun savePsiphonPrefs() {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PSIPHON_MODE, psiphonMode)
            .putString(KEY_PSIPHON_DIRECT_PROTO, psiphonDirectProto)
            .putString(KEY_PSIPHON_REGION, psiphonRegion)
            .putString(KEY_PSIPHON_CDN_PROVIDER, psiphonCdnProvider)
            .putString(KEY_PSIPHON_CDN_HOST, psiphonCdnHostInput.text.toString().trim())
            .putString(KEY_PSIPHON_CDN_EDGE_IPS, psiphonCdnEdgeIpInput.text.toString().trim())
            .putString(KEY_PSIPHON_SSH_EP, psiphonSshEndpointInput.text.toString().trim())
            .putString(KEY_PSIPHON_SSH_USER, psiphonSshUserInput.text.toString().trim())
            .putString(KEY_PSIPHON_SSH_PASS, psiphonSshPassInput.text.toString())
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
            .putString(KEY_IKEV2_SERVER_IDENTITY, ikev2ServerIdentityInput.text.toString().trim())
            .putString(KEY_LEGACY_USER, legacyUserInput.text.toString().trim())
            .putString(KEY_LEGACY_PSK, legacyPskInput.text.toString().trim())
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
        } else if (idx == 2 && !coreVersionLoaded && !statsExecutor.isShutdown) {
            coreVersionLoaded = true
            try {
                statsExecutor.execute {
                    val v = try {
                        RamerNative.version()
                    } catch (_: Throwable) {
                        cachedCoreVersion
                    }
                    cachedCoreVersion = v
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            coreVersionText.text = "Go v$cachedCoreVersion · Xray-core + Psiphon · arm64-v8a"
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }
    }

    private fun switchConfigSubTab(proto: String) {
        val norm = when (proto) {
            "v2ray", "warp", "psiphon", "relay", "dns" -> proto
            else -> "v2ray"
        }
        panelConfigV2ray.visibility = if (norm == "v2ray") View.VISIBLE else View.GONE
        panelConfigWarp.visibility = if (norm == "warp") View.VISIBLE else View.GONE
        panelConfigPsiphon.visibility = if (norm == "psiphon") View.VISIBLE else View.GONE
        panelConfigLegacy.visibility = if (norm == "relay") View.VISIBLE else View.GONE
        panelConfigDns.visibility = if (norm == "dns") View.VISIBLE else View.GONE

        val map = listOf(
            "v2ray" to subTabV2ray,
            "warp" to subTabWarp,
            "psiphon" to subTabPsiphon,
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
            // Dynamically enforce valid threat regimes for the selected protocol!
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(proto, currentRegime)
            saveSelectionPrefs()
            updateProtocolUI()
            updateRegimeUI()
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
        protoPsiphonBtn.setOnClickListener { pickProto("psiphon") }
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
            val allowed = RamerConfigEngine.allowedRegimesForProtocol(selectedProtocol)
            if (key in allowed) {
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
        }

        regimeMciBtn.setOnClickListener { pickRegime("mci") }
        regimeExtremeBtn.setOnClickListener { pickRegime("extreme") }
        regimeStandardBtn.setOnClickListener { pickRegime("standard") }
        regimeNormalBtn.setOnClickListener { pickRegime("normal") }
        regimeSevereBtn.setOnClickListener { pickRegime("severe") }
        regimeBlackoutBtn.setOnClickListener { pickRegime("blackout") }
    }

    private fun setupConfigsTab() {
        subTabV2ray.setOnClickListener { switchConfigSubTab("v2ray") }
        subTabWarp.setOnClickListener { switchConfigSubTab("warp") }
        subTabPsiphon.setOnClickListener { switchConfigSubTab("psiphon") }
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
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
            saveSelectionPrefs()
            updateProtocolUI()
            updateRegimeUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }

        btnTestAllV2rayDelay.setOnClickListener {
            if (savedV2rayUris.isEmpty()) {
                Toast.makeText(this, "لیست کانفیگ‌های ذخیره‌شده خالی است.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            savedV2rayUris.forEach { uri -> testSingleV2rayDelay(uri) }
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
                if (pos !in RamerConfigEngine.CLEAN_WARP_ENDPOINTS.indices) return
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
                    if (isFinishing || isDestroyed) return@runOnUiThread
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
                    if (isFinishing || isDestroyed) return@runOnUiThread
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
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("warp", currentRegime)
            saveSelectionPrefs()
            updateProtocolUI()
            updateRegimeUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }

        // Psiphon Config Manager
        val pickPsiphonMode = { m: String ->
            psiphonMode = m
            savePsiphonPrefs()
            updatePsiphonUI()
            updateProtocolUI()
        }
        psiphonModeAutoBtn.setOnClickListener { pickPsiphonMode("auto") }
        psiphonModeDirectBtn.setOnClickListener { pickPsiphonMode("direct") }
        psiphonModeConduitBtn.setOnClickListener { pickPsiphonMode("conduit") }
        psiphonModeCdnBtn.setOnClickListener { pickPsiphonMode("cdn-fronting") }

        var psiphonDirectSpinnerReady = false
        psiphonDirectProtoSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            RamerConfigEngine.PSIPHON_DIRECT_PROTOS.map { it.second }
        )
        val initialDirectIdx = RamerConfigEngine.PSIPHON_DIRECT_PROTOS.indexOfFirst { it.first == psiphonDirectProto }.coerceAtLeast(0)
        psiphonDirectProtoSpinner.setSelection(initialDirectIdx, false)
        psiphonDirectProtoSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                if (!psiphonDirectSpinnerReady) {
                    psiphonDirectSpinnerReady = true
                    return
                }
                if (pos !in RamerConfigEngine.PSIPHON_DIRECT_PROTOS.indices) return
                psiphonDirectProto = RamerConfigEngine.PSIPHON_DIRECT_PROTOS[pos].first
                savePsiphonPrefs()
                updatePsiphonUI()
                updateProtocolUI()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        var psiphonRegionSpinnerReady = false
        psiphonRegionSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            RamerConfigEngine.PSIPHON_REGIONS.map { it.second }
        )
        val initialRegionIdx = RamerConfigEngine.PSIPHON_REGIONS.indexOfFirst { it.first == psiphonRegion }.coerceAtLeast(0)
        psiphonRegionSpinner.setSelection(initialRegionIdx, false)
        psiphonRegionSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                if (!psiphonRegionSpinnerReady) {
                    psiphonRegionSpinnerReady = true
                    return
                }
                if (pos !in RamerConfigEngine.PSIPHON_REGIONS.indices) return
                psiphonRegion = RamerConfigEngine.PSIPHON_REGIONS[pos].first
                savePsiphonPrefs()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        var psiphonCdnProviderReady = false
        psiphonCdnProviderSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            RamerConfigEngine.PSIPHON_CDN_PROVIDERS.map { it.second }
        )
        val initialCdnIdx = RamerConfigEngine.PSIPHON_CDN_PROVIDERS.indexOfFirst { it.first == psiphonCdnProvider }.coerceAtLeast(0)
        psiphonCdnProviderSpinner.setSelection(initialCdnIdx, false)
        psiphonCdnProviderSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                if (!psiphonCdnProviderReady) {
                    psiphonCdnProviderReady = true
                    return
                }
                if (pos !in RamerConfigEngine.PSIPHON_CDN_PROVIDERS.indices) return
                psiphonCdnProvider = RamerConfigEngine.PSIPHON_CDN_PROVIDERS[pos].first
                val currentSni = psiphonCdnHostInput.text.toString().trim()
                val standardSnis = setOf("", "cloudflare-dns.com", "d1.cloudfront.net", "global.fastly.net", "ajax.aspnetcdn.com", "fonts.googleapis.com")
                if (currentSni in standardSnis) {
                    psiphonCdnHostInput.setText(RamerConfigEngine.defaultSniForPsiphonProvider(psiphonCdnProvider))
                }
                savePsiphonPrefs()
                updatePsiphonUI()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnScanPsiphonCdn.setOnClickListener {
            val sniNow = psiphonCdnHostInput.text.toString().trim().ifEmpty {
                RamerConfigEngine.defaultSniForPsiphonProvider(psiphonCdnProvider)
            }
            btnScanPsiphonCdn.isEnabled = false
            psiphonScanStatusText.text = "در حال اسکن واقعی HTTPS و TLS Split روی CDNها..."
            psiphonScanStatusText.setTextColor(Color.parseColor("#FBBF24"))
            Thread({
                val raw = try {
                    RamerNative.scanPsiphonCdn(psiphonCdnProvider, sniNow)
                } catch (_: Throwable) {
                    "{}"
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    btnScanPsiphonCdn.isEnabled = true
                    try {
                        val obj = JSONObject(raw)
                        val ok = obj.optBoolean("ok", false)
                        val eps = obj.optJSONArray("endpoints")
                        if (ok && eps != null && eps.length() > 0) {
                            val topList = mutableListOf<String>()
                            val previewList = mutableListOf<String>()
                            val maxAdd = minOf(3, eps.length())
                            for (i in 0 until maxAdd) {
                                val item = eps.optJSONObject(i) ?: continue
                                val ep = item.optString("endpoint", "")
                                val prov = item.optString("provider", "")
                                val rtt = item.optLong("latency_ms", 0L)
                                if (ep.isNotEmpty()) {
                                    topList.add(ep)
                                    previewList.add("$ep ($prov · \${rtt}ms)")
                                }
                            }
                            if (topList.isNotEmpty()) {
                                psiphonCdnEdgeIpInput.setText(topList.joinToString(", "))
                                savePsiphonPrefs()
                                updatePsiphonUI()
                                psiphonScanStatusText.text = "✓ \${eps.length()} آیپی سالم پیدا شد: \${previewList.joinToString(" | ")}"
                                psiphonScanStatusText.setTextColor(Color.parseColor("#34D399"))
                                return@runOnUiThread
                            }
                        }
                        val errMsg = obj.optString("error", "هیچ IP تمیز CDN پاسخ نداد؛ از حالت Auto یا IP دلخواه استفاده کنید.")
                        psiphonScanStatusText.text = errMsg
                        psiphonScanStatusText.setTextColor(Color.parseColor("#F87171"))
                    } catch (_: Throwable) {
                        psiphonScanStatusText.text = "اسکن ناموفق بود؛ می‌توانید IP را دستی وارد کنید."
                        psiphonScanStatusText.setTextColor(Color.parseColor("#F87171"))
                    }
                }
            }, "ramvpn-psiphon-cdn-scan").start()
        }

        btnApplyPsiphon.setOnClickListener {
            savePsiphonPrefs()
            selectedProtocol = "psiphon"
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("psiphon", currentRegime)
            saveSelectionPrefs()
            updateProtocolUI()
            updateRegimeUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }

        // IKEv2 EAP-MSCHAPv2 Manager (Native Android VpnManager, Zero TLS Bridge)
        btnLoadSampleLegacy.setOnClickListener {
            legacyPortInput.setText("4500")
            legacyHostInput.setText("vpn.example.com")
            ikev2ServerIdentityInput.setText("vpn.example.com")
            legacyUserInput.setText("ramvpn_user")
            legacyPskInput.setText("EapPassword#2026")
            legacyErrorText.visibility = View.GONE
            saveLegacyInputs()
        }

        btnApplyLegacy.setOnClickListener {
            val host = legacyHostInput.text.toString().trim()
            val user = legacyUserInput.text.toString().trim()
            val pass = legacyPskInput.text.toString()
            val err = RamerConfigEngine.validateIkev2EapInput(host, user, pass)
            if (err != null) {
                legacyErrorText.text = err
                legacyErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            legacyErrorText.visibility = View.GONE
            saveLegacyInputs()
            selectedProtocol = "relay"
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("relay", currentRegime)
            saveSelectionPrefs()
            updateProtocolUI()
            updateRegimeUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }

        // Blackout DNS Section (Telegram Only)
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
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("dns", currentRegime)
            saveSelectionPrefs()
            updateProtocolUI()
            updateRegimeUI()
            switchMainTab(0)
            connectSelectedProtocol()
        }
    }

    private fun setupSettingsTab() {
        coreVersionText.text = "Go v$cachedCoreVersion · Xray-core + Psiphon · arm64-v8a"

        val setTimeout = { sec: Int ->
            connectTimeoutSec = sec
            saveSelectionPrefs()
            updateTimeoutUI()
        }
        timeout30Btn.setOnClickListener { setTimeout(30) }
        timeout60Btn.setOnClickListener { setTimeout(60) }
        timeout90Btn.setOnClickListener { setTimeout(90) }
        timeout120Btn.setOnClickListener { setTimeout(120) }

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
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = try {
            cm?.primaryClip
        } catch (_: Throwable) {
            null
        }
        val clipText = if (clip != null && clip.itemCount > 0) {
            clip.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        } else {
            ""
        }
        if (clipText.isEmpty()) {
            Toast.makeText(this, "کلیپ‌بورد خالی است.", Toast.LENGTH_SHORT).show()
            return
        }
        proxyUriInput.setText(clipText)
        updateV2rayParsedBanner(clipText)
        saveV2rayUrisToPrefs()
        if (autoSelect) {
            selectedProtocol = "v2ray"
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
            saveSelectionPrefs()
            updateRegimeUI()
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

    private fun testSingleV2rayDelay(uriStr: String) {
        val (parsed, _) = RamerConfigEngine.parseProxyUri(uriStr)
        if (parsed == null) {
            v2rayDelayCache[uriStr] = "نامعتبر"
            renderSavedV2rayList()
            return
        }
        v2rayDelayCache[uriStr] = "..."
        renderSavedV2rayList()

        val xrayJson = RamerConfigEngine.buildXrayConfigJson(
            parsed = parsed,
            regime = currentRegime,
            customSni = customSniInput.text.toString(),
            enableFragment = chkV2rayFragment.isChecked,
            domesticSplit = chkDomesticSplit.isChecked,
            resolvers = resolversList
        )
        val payload = JSONObject().put("xray_config_json", xrayJson).toString()
        if (delayTestExecutor.isShutdown) return
        try {
            delayTestExecutor.execute {
                var label = "خطا"
                try {
                    val resRaw = RamerNative.testProxyDelay(payload)
                    val obj = JSONObject(resRaw)
                    val ok = obj.optBoolean("ok", false)
                    val ms = obj.optLong("delay_ms", -1L)
                    label = if (ok && ms > 0L) "$ms ms" else "خطا"
                } catch (_: Throwable) {
                    label = "خطا"
                }
                v2rayDelayCache[uriStr] = label
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        renderSavedV2rayList()
                    }
                }
            }
        } catch (_: Throwable) {
        }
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
            val delayStr = v2rayDelayCache[uriStr]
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
                    currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                    saveSelectionPrefs()
                    updateProtocolUI()
                    updateRegimeUI()
                    switchMainTab(0)
                    connectSelectedProtocol()
                }
            }
            val pingBtn = Button(this).apply {
                text = delayStr ?: "تست"
                textSize = 10.5f
                setAllCaps(false)
                backgroundTintList = ColorStateList.valueOf(Color.parseColor("#0F2942"))
                val pingColor = when {
                    delayStr == null || delayStr == "..." -> "#38BDF8"
                    delayStr.endsWith("ms") -> "#34D399"
                    else -> "#F87171"
                }
                setTextColor(Color.parseColor(pingColor))
                setOnClickListener { testSingleV2rayDelay(uriStr) }
            }
            val del = Button(this).apply {
                text = "✕"
                textSize = 11f
                backgroundTintList = ColorStateList.valueOf(Color.parseColor("#1E293B"))
                setTextColor(Color.parseColor("#F87171"))
                setOnClickListener {
                    savedV2rayUris.remove(uriStr)
                    v2rayDelayCache.remove(uriStr)
                    saveV2rayUrisToPrefs()
                    renderSavedV2rayList()
                }
            }
            row.addView(tv)
            row.addView(pingBtn)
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

    // Strict protocol-isolated connection entry point
    private fun connectSelectedProtocol() {
        hideHomeError()
        val attemptId = ++connectAttemptId
        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, currentRegime)
        updateRegimeUI()
        when (selectedProtocol) {
            "psiphon" -> startIsolatedPsiphonConnection()
            "v2ray" -> startIsolatedV2rayConnection()
            "relay" -> startIsolatedRelayConnection()
            "dns" -> startIsolatedDnsConnection()
            else -> startIsolatedWarpConnection(attemptId)
        }
    }

    private fun startIsolatedWarpConnection(attemptId: Long) {
        val creds = warpCreds
        if (creds == null || creds.registrationMode != "cloudflare-live") {
            connectionState = "connecting"
            connectedSinceMs = 0L
            renderHeroState()
            statusText.text = "در حال ثبت حساب WARP..."
            statsSubText.text = "ارتباط با کلودفلر برای دریافت کلید WireGuard"

            Thread({
                val fresh = RamerConfigEngine.registerWarpCredentials()
                runOnUiThread {
                    if (isFinishing || isDestroyed || attemptId != connectAttemptId) return@runOnUiThread
                    if (fresh.registrationMode == "cloudflare-live") {
                        warpCreds = fresh
                        saveVerifiedWarpCreds(fresh)
                        warpCredsInfoText.text = "حساب معتبر کلودفلر آماده · IP: \${fresh.ipv4}"
                        launchIsolatedWarpTunnel(fresh)
                    } else {
                        connectionState = "disconnected"
                        val err = "ثبت‌نام آنلاین WARP برقرار نشد؛ لطفاً اتصال اینترنت را بررسی کنید یا از Psiphon / V2Ray استفاده نمایید."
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
            !chkWarpJunk.isChecked -> 0
            currentRegime == "mci" || currentRegime == "extreme" -> 6
            currentRegime == "normal" -> 2
            else -> 4
        }
        val mciDataDir = if (currentRegime == "mci" || currentRegime == "extreme") {
            File(filesDir, "psiphon-mci").apply { mkdirs() }.absolutePath
        } else {
            ""
        }
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "warp",
            regime = currentRegime,
            endpoint = primaryEp,
            sni = "cloudflare-dns.com",
            sharedSecret = creds.privateKey,
            fragmentSize = 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            warpCreds = creds,
            savedWarpEndpoint = savedWarpEndpoint,
            warpJunkCount = junkCount,
            psiphonDataDir = mciDataDir
        )
        startVpnWithProfile(nativeJson)
    }

    private fun startIsolatedPsiphonConnection() {
        savePsiphonPrefs()
        val effProvider = psiphonCdnProvider.ifEmpty { "auto" }
        val cdnHost = psiphonCdnHostInput.text.toString().trim().ifEmpty {
            RamerConfigEngine.defaultSniForPsiphonProvider(effProvider)
        }
        val cdnEdgeIps = psiphonCdnEdgeIpInput.text.toString().trim()
        val sshEp = psiphonSshEndpointInput.text.toString().trim()
        val sshUser = psiphonSshUserInput.text.toString().trim()
        val sshPass = psiphonSshPassInput.text.toString()
        val psiphonDataDir = File(filesDir, "psiphon").apply { mkdirs() }.absolutePath

        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "psiphon",
            regime = currentRegime,
            endpoint = sshEp,
            sni = cdnHost,
            sharedSecret = "ramer-psiphon-session",
            fragmentSize = if (currentRegime == "standard") 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            psiphonMode = psiphonMode,
            psiphonDirectProto = psiphonDirectProto,
            psiphonRegion = psiphonRegion,
            psiphonCdnProvider = effProvider,
            psiphonCdnHost = cdnHost,
            psiphonCdnEdgeIps = cdnEdgeIps,
            psiphonSshUser = sshUser,
            psiphonSshPass = sshPass,
            psiphonDataDir = psiphonDataDir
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
        val host = legacyHostInput.text.toString().trim()
        val user = legacyUserInput.text.toString().trim()
        val pass = legacyPskInput.text.toString()
        val serverIdentity = ikev2ServerIdentityInput.text.toString().trim()
        val validationErr = RamerConfigEngine.validateIkev2EapInput(host, user, pass)
        if (validationErr != null) {
            showHomeError("ابتدا آدرس سرور، نام کاربری و رمز عبور IKEv2 EAP را در بخش «کانفیگ‌ها ← IKEv2» وارد کنید.")
            switchMainTab(1)
            switchConfigSubTab("relay")
            return
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            showHomeError("اتصال بومی IKEv2 EAP نیازمند اندروید ۱۱ (API 30) یا بالاتر است.")
            return
        }
        saveLegacyInputs()

        // Ensure custom VpnService is stopped cleanly before starting system IKEv2 VPN
        if (RamerVpnService.isServiceRunning || RamerVpnService.pendingStartRequest) {
            RamerVpnService.requestDisconnectFromUi(this)
        }

        val effIdentity = serverIdentity.ifEmpty { host }
        val profile = try {
            Ikev2VpnProfile.Builder(host, effIdentity)
                .setAuthUsernamePassword(user, pass, null)
                .setBypassable(false)
                .setMaxMtu(1280)
                .build()
        } catch (t: Throwable) {
            showHomeError("خطا در ساخت پروفایل IKEv2 EAP: \${t.message}")
            return
        }

        val vm = getSystemService(VpnManager::class.java)
        if (vm == null) {
            showHomeError("سرویس IKEv2 سیستم روی این دستگاه در دسترس نیست.")
            return
        }
        val consentIntent = try {
            vm.provisionVpnProfile(profile)
        } catch (t: Throwable) {
            showHomeError("خطا در آماده‌سازی IKEv2 EAP: \${t.message}")
            return
        }

        if (consentIntent != null) {
            pendingIkev2ProfileObj = profile
            connectionState = "connecting"
            renderHeroState()
            ikev2ConsentLauncher.launch(consentIntent)
        } else {
            startProvisionedIkev2(vm)
        }
    }

    private fun startProvisionedIkev2(vm: VpnManager) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        try {
            ikev2VpnActive = true
            ikev2StartedAtMs = System.currentTimeMillis()
            connectedSinceMs = 0L
            connectionState = "connecting"
            registerIkev2NetworkCallback()
            renderHeroState()

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                vm.startProvisionedVpnProfileSession()
            } else {
                @Suppress("DEPRECATION")
                vm.startProvisionedVpnProfile()
            }
            uiHandler.removeCallbacks(statsTicker)
            uiHandler.post(statsTicker)
        } catch (t: Throwable) {
            ikev2VpnActive = false
            connectionState = "disconnected"
            showHomeError("شروع IKEv2 EAP ناموفق بود: \${t.message}")
            renderHeroState()
        }
    }

    private fun isSystemVpnTransportActive(): Boolean {
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val net = cm.activeNetwork
            val caps = cm.getNetworkCapabilities(net)
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                true
            } else {
                @Suppress("DEPRECATION")
                cm.allNetworks.any { n ->
                    cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                }
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun registerIkev2NetworkCallback() {
        unregisterIkev2NetworkCallback()
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    runOnUiThread {
                        if (ikev2VpnActive && !isFinishing && !isDestroyed) {
                            connectionState = "connected"
                            if (connectedSinceMs == 0L) connectedSinceMs = System.currentTimeMillis()
                            hideHomeError()
                            renderHeroState()
                        }
                    }
                }

                override fun onLost(network: Network) {
                    runOnUiThread {
                        if (ikev2VpnActive && !isSystemVpnTransportActive() && !isFinishing && !isDestroyed) {
                            ikev2VpnActive = false
                            connectionState = "disconnected"
                            connectedSinceMs = 0L
                            renderHeroState()
                        }
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            ikev2NetworkCallback = cb
        } catch (_: Throwable) {
        }
    }

    private fun unregisterIkev2NetworkCallback() {
        val cb = ikev2NetworkCallback ?: return
        ikev2NetworkCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    private fun startIsolatedDnsConnection() {
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "blackout-dns",
            regime = currentRegime,
            endpoint = resolversList.firstOrNull() ?: "178.22.122.100",
            sni = "cloudflare-dns.com",
            sharedSecret = tunnelDomainInput.text.toString().trim().ifEmpty { "ramer-dns-key" },
            fragmentSize = 5,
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
        if (ikev2VpnActive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                getSystemService(VpnManager::class.java)?.stopProvisionedVpnProfile()
            } catch (_: Throwable) {
            }
            ikev2VpnActive = false
            unregisterIkev2NetworkCallback()
        }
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
        connectedSinceMs = 0L
        renderHeroState()

        val intent = Intent(this, RamerVpnService::class.java).apply {
            action = RamerVpnService.ACTION_CONNECT
            putExtra(RamerVpnService.EXTRA_PROFILE_JSON, currentNativeProfileJson)
        }
        try {
            RamerVpnService.cancelledBeforeStart = false
            RamerVpnService.pendingStartRequest = true
            ContextCompat.startForegroundService(this, intent)
            uiHandler.removeCallbacks(statsTicker)
            uiHandler.post(statsTicker)
        } catch (t: Throwable) {
            RamerVpnService.pendingStartRequest = false
            connectionState = "disconnected"
            connectedSinceMs = 0L
            showHomeError("اجرای سرویس VPN با خطا مواجه شد: \${t.message ?: "خطای سیستمی"}")
            renderHeroState()
        }
    }

    private fun disconnectVpn(showToast: Boolean) {
        connectAttemptId++
        connectionState = "disconnected"
        connectedSinceMs = 0L
        uiHandler.removeCallbacks(statsTicker)
        if (ikev2VpnActive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                getSystemService(VpnManager::class.java)?.stopProvisionedVpnProfile()
            } catch (_: Throwable) {
            }
        }
        ikev2VpnActive = false
        unregisterIkev2NetworkCallback()
        if (RamerVpnService.isServiceRunning || RamerVpnService.pendingStartRequest || RamerVpnService.currentConnectionState != "disconnected") {
            RamerVpnService.requestDisconnectFromUi(this)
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
                connectIconImage.setColorFilter(Color.parseColor("#6EE7B7"))
                connectButtonLabel.text = "قطع اتصال"
                statusText.text = "متصل و ایمن ($protoTitle)"
                connectionTimerText.visibility = View.VISIBLE
                transportChipText.text = "متصل"
                transportChipText.setTextColor(Color.parseColor("#34D399"))
            }
            "connecting" -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
                heroCard.setBackgroundResource(R.drawable.bg_card_indigo)
                connectIconImage.setColorFilter(Color.parseColor("#FDE68A"))
                connectButtonLabel.text = "لغو"
                statusText.text = "در حال اتصال به $protoTitle..."
                connectionTimerText.visibility = View.GONE
                transportChipText.text = "در حال اتصال"
                transportChipText.setTextColor(Color.parseColor("#FBBF24"))
            }
            else -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_idle)
                heroCard.setBackgroundResource(R.drawable.bg_card_indigo)
                connectIconImage.setColorFilter(Color.parseColor("#7DD3FC"))
                connectButtonLabel.text = "اتصال"
                statusText.text = "آماده اتصال ($protoTitle)"
                connectionTimerText.visibility = View.GONE
                statsSubText.text = RamerConfigEngine.regimeTitle(currentRegime)
                transportChipText.text = "آماده"
                transportChipText.setTextColor(Color.parseColor("#38BDF8"))
                downTrafficText.text = "0 B"
                upTrafficText.text = "0 B"
            }
        }
    }

    private fun updateProtocolUI() {
        val list = listOf(
            "warp" to protoWarpBtn,
            "psiphon" to protoPsiphonBtn,
            "v2ray" to protoV2rayBtn,
            "relay" to protoLegacyBtn,
            "dns" to protoDnsBtn
        )
        list.forEach { (key, btn) ->
            val active = selectedProtocol == key
            val activeColor = when (key) {
                "psiphon" -> "#6366F1"
                "dns" -> "#0284C7"
                else -> "#0D9488"
            }
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) activeColor else "#162238")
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
            "psiphon" -> {
                homeProtocolSummaryText.text = "Psiphon رایگان · حالت $psiphonMode (زیرپروتکل: $psiphonDirectProto)"
                homeProtocolSummaryText.setTextColor(Color.parseColor("#A5B4FC"))
                btnHomeQuickAction.text = "تنظیم Psiphon"
            }
            "relay" -> {
                val host = legacyHostInput.text.toString().trim()
                val user = legacyUserInput.text.toString().trim()
                val idStr = ikev2ServerIdentityInput.text.toString().trim()
                if (host.isNotEmpty() && user.isNotEmpty()) {
                    val idSuffix = if (idStr.isNotEmpty()) " · ID: $idStr" else ""
                    homeProtocolSummaryText.text = "IKEv2 EAP آماده: $host ($user)$idSuffix"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#34D399"))
                } else {
                    homeProtocolSummaryText.text = "مشخصات سرور و نام کاربری IKEv2 EAP هنوز تنظیم نشده است"
                    homeProtocolSummaryText.setTextColor(Color.parseColor("#FBBF24"))
                }
                btnHomeQuickAction.text = "پیکربندی"
            }
            "dns" -> {
                homeProtocolSummaryText.text = "تونل DNS مخصوص تلگرام (\${resolversList.size} ریزالور فعال · فقط ترافیک تلگرام)"
                homeProtocolSummaryText.setTextColor(Color.parseColor("#6EE7B7"))
                btnHomeQuickAction.text = "ریزالورها"
            }
            else -> {
                if (savedWarpEndpoint.isNotEmpty()) {
                    homeProtocolSummaryText.text = "⚡ IP ذخیره‌شده آماده: $savedWarpEndpoint (تست صبورانه ۱۵ ثانیه‌ای اول)"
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

    private fun updatePsiphonUI() {
        val modeBtns = listOf(
            "auto" to psiphonModeAutoBtn,
            "direct" to psiphonModeDirectBtn,
            "conduit" to psiphonModeConduitBtn,
            "cdn-fronting" to psiphonModeCdnBtn
        )
        modeBtns.forEach { (key, btn) ->
            val active = psiphonMode == key
            btn.backgroundTintList = ColorStateList.valueOf(
                Color.parseColor(if (active) "#6366F1" else "#162238")
            )
            btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#CBD5E1"))
        }
        // Show Direct sub-mode options (SSH, OSSH, TLS-OSSH, MEEK, QUIC-OBFS) for both "direct" and "auto"
        psiphonDirectSection.visibility = if (psiphonMode == "direct" || psiphonMode == "auto") View.VISIBLE else View.GONE
        psiphonSummaryText.text = when (psiphonMode) {
            "direct" -> "حالت مستقیم Psiphon · زیرپروتکل: \${psiphonDirectProto.uppercase(Locale.US)} · CDN: \${psiphonCdnProvider.uppercase(Locale.US)}"
            "conduit" -> "حالت Conduit · عبور همتا + Ghost-MASQUE در اختلال شدید"
            "cdn-fronting" -> "حالت CDN Fronting (سبک شیر و خورشید) · \${psiphonCdnProvider.uppercase(Locale.US)} روی پورت‌های وب"
            else -> "حالت خودکار Multi-CDN (شیر و خورشید) · اسکن CloudFront/Fastly/CF + TLS Record Split"
        }
    }

    private fun updateRegimeUI() {
        val allowed = RamerConfigEngine.allowedRegimesForProtocol(selectedProtocol)
        val btns = listOf(
            "mci" to regimeMciBtn,
            "extreme" to regimeExtremeBtn,
            "standard" to regimeStandardBtn,
            "normal" to regimeNormalBtn,
            "severe" to regimeSevereBtn,
            "blackout" to regimeBlackoutBtn
        )
        btns.forEach { (key, btn) ->
            if (key in allowed) {
                btn.visibility = View.VISIBLE
                val active = currentRegime == key
                val activeColor = if (key == "mci" || key == "extreme") "#0D9488" else "#0284C7"
                btn.backgroundTintList = ColorStateList.valueOf(
                    Color.parseColor(if (active) activeColor else "#162238")
                )
                btn.setTextColor(Color.parseColor(if (active) "#FFFFFF" else "#CBD5E1"))
            } else {
                btn.visibility = View.GONE
            }
        }
        homeRegimeHintText.text = when (selectedProtocol) {
            "warp" -> "WARP با ۵ حالت ضد فیلتر (همراه اول MCI ضدتراتل، فیلترینگ شدید ترکیبی، عادی، اختلال شدید و قطعی) تنظیم شده است."
            "dns" -> "تونل DNS تلگرام فقط در ۲ حالت اختلال شدید و قطعی ۱۸-۱۹ دی کار می‌کند."
            "psiphon" -> when (currentRegime) {
                "standard" -> "Psiphon عادی: اتصال سریع با Multi-CDN بدون تقطیع سنگین."
                "normal" -> "Psiphon فیلترینگ عادی: DoH ضد مسموم‌سازی + تقطیع رکورد TLS."
                "severe" -> "Psiphon اختلال شدید: اسکن خودکار CloudFront/Fastly/CF + TLS Record Split + پیش‌گرمایش Ghost-MASQUE."
                else -> "Psiphon قطعی ۱۸-۱۹ دی: حداکثر تقطیع رکورد TLS (3-7B) + Happy-Eyeballs Multi-CDN + پناهگاه Ghost-MASQUE."
            }
            else -> when (currentRegime) {
                "standard" -> "عادی / مستقیم: کانفیگ‌ها بدون دستکاری و بدون تقطیع اجرا می‌شوند."
                "normal" -> "DPI عادی: پکت گمراه‌کننده + تقطیع ملایم در صورت نیاز."
                "severe" -> "اختلال شدید: تست ترکیبی پورت‌ها و Fragment برای عبور از DPI سنگین."
                else -> "قطعی ۱۸-۱۹ دی: بیشترین تنوع پورت + چندمسیره شدن ریزالورها."
            }
        }
        if (connectionState == "disconnected") {
            statsSubText.text = RamerConfigEngine.regimeTitle(currentRegime)
        }
    }

    private fun updateTimeoutUI() {
        val btns = listOf(
            30 to timeout30Btn,
            60 to timeout60Btn,
            90 to timeout90Btn,
            120 to timeout120Btn
        )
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
            savedWarpIpText.text = "⚡ آخرین IP موفق: $savedWarpEndpoint (تست اول · حداقل ۱۵ ثانیه)"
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
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            cm.setPrimaryClip(ClipData.newPlainText(label, text))
            Toast.makeText(this, "در حافظه کپی شد.", Toast.LENGTH_SHORT).show()
        } catch (_: Throwable) {
        }
    }
}
`;

  const androidService = `package ${safePkg}

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * RamerVpnService
 * Non-root Android VpnService with Telegram-only DNS split-tunneling,
 * crash-proof Foreground Service transitions, strict FD lifecycle control,
 * and serialized native Go core teardown.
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

        private val nativeExecutor = Executors.newSingleThreadExecutor()
        private val nativeLifecycleLock = Any()
        private val shutdownLock = Any()

        @Volatile
        private var nativeCoreStarted: Boolean = false

        @Volatile
        private var activeInstance: RamerVpnService? = null

        @Volatile
        var isServiceRunning: Boolean = false

        @Volatile
        var pendingStartRequest: Boolean = false

        @Volatile
        var cancelledBeforeStart: Boolean = false

        @Volatile
        var currentConnectionState: String = "disconnected"

        fun requestDisconnectFromUi(context: Context) {
            cancelledBeforeStart = true
            pendingStartRequest = false
            isServiceRunning = false
            currentConnectionState = "disconnected"
            val inst = activeInstance
            if (inst != null) {
                inst.triggerUiDisconnect()
                return
            }
            try {
                nativeExecutor.execute {
                    synchronized(nativeLifecycleLock) {
                        if (nativeCoreStarted) {
                            nativeCoreStarted = false
                            try {
                                RamerNative.stopTunnel()
                            } catch (_: Throwable) {
                            }
                        }
                    }
                }
            } catch (_: Throwable) {
            }
            try {
                context.stopService(Intent(context, RamerVpnService::class.java))
            } catch (_: Throwable) {
            }
        }
    }

    @Volatile
    private var sessionToken: Long = 0L

    @Volatile
    private var foregroundPromoted: Boolean = false

    @Volatile
    private var lastCompletedSessionToken: Long = -1L

    private var cachedLargeIcon: Bitmap? = null

    fun triggerUiDisconnect() {
        cancelledBeforeStart = false
        shutdownTunnelAndService(null, "disconnected")
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        pendingStartRequest = false
        if (intent?.action == ACTION_DISCONNECT) {
            cancelledBeforeStart = false
            if (!foregroundPromoted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                promoteToForegroundSafely("RAM VPN", "در حال قطع اتصال...")
            }
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"warp","regime":"mci","endpoint":"162.159.192.1:2408","connect_timeout_sec":120,"fragment_size":5,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        var tunnelMode = "warp"
        var tunnelRegime = "mci"
        var modeLabel = "WARP رایگان"
        var timeoutSec = 120
        try {
            val obj = JSONObject(profileJson)
            timeoutSec = obj.optInt("connect_timeout_sec", 120).coerceIn(15, 180)
            tunnelMode = obj.optString("mode", "warp")
            tunnelRegime = obj.optString("regime", "mci")
            modeLabel = when (tunnelMode) {
                "xray", "vless", "vmess", "trojan", "ss", "wireguard", "socks", "http" -> "V2Ray / Xray"
                "psiphon" -> "Psiphon رایگان"
                "blackout-dns" -> "تونل DNS (فقط تلگرام)"
                else -> "WARP رایگان"
            }
        } catch (_: Throwable) {
        }

        val myToken = System.nanoTime()
        sessionToken = myToken
        lastCompletedSessionToken = -1L

        // Guarantee foreground promotion IMMEDIATELY before any return path
        promoteToForegroundSafely("در حال برقراری اتصال ($modeLabel)...", "در حال آماده‌سازی تونل امن...")

        if (cancelledBeforeStart) {
            cancelledBeforeStart = false
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val tunMtu = when {
            tunnelMode == "warp" && tunnelRegime == "mci" -> 1120
            tunnelMode == "warp" && tunnelRegime in listOf("severe", "blackout") -> 1200
            tunnelMode == "psiphon" && tunnelRegime in listOf("severe", "blackout") -> 1200
            else -> 1280
        }

        val builder = Builder()
            .setSession("RAM VPN")
            .setMtu(tunMtu)
            .addAddress("172.19.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
            .addRoute("0.0.0.0", 0)

        // Android VpnService forbids combining addAllowedApplication and addDisallowedApplication!
        if (tunnelMode == "blackout-dns") {
            val telegramPackages = findInstalledTelegramPackages()
            if (telegramPackages.isEmpty()) {
                shutdownTunnelAndService(
                    "هیچ نسخه تلگرامی روی گوشی نصب نیست؛ تونل DNS فقط مخصوص اپلیکیشن تلگرام است.",
                    "failed"
                )
                return START_NOT_STICKY
            }
            telegramPackages.forEach { pkg ->
                try {
                    builder.addAllowedApplication(pkg)
                } catch (_: Throwable) {
                }
            }
        } else {
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Throwable) {
            }
        }

        val established = try {
            builder.establish()
        } catch (_: Throwable) {
            null
        }
        val tunFd = try {
            established?.detachFd() ?: -1
        } catch (_: Throwable) {
            try {
                established?.close()
            } catch (_: Throwable) {
            }
            -1
        }

        if (tunFd <= 0) {
            shutdownTunnelAndService("ایجاد رابط VPN در سیستم ناموفق بود.", "failed")
            return START_NOT_STICKY
        }

        isServiceRunning = true
        currentConnectionState = "connecting"
        notifyStateChanged(connected = true, state = "connecting", errorMsg = null)

        try {
            nativeExecutor.execute {
                var err = ""
                try {
                    synchronized(nativeLifecycleLock) {
                        if (sessionToken != myToken) {
                            closeDetachedFdSafely(tunFd)
                            return@synchronized
                        }
                        stopActiveCoreLocked()
                        if (sessionToken != myToken) {
                            closeDetachedFdSafely(tunFd)
                            return@synchronized
                        }
                        nativeCoreStarted = true
                        err = RamerNative.startTunnel(tunFd, profileJson)
                        if (err.isNotEmpty()) {
                            nativeCoreStarted = false
                        }
                    }
                    if (err.isNotEmpty() && sessionToken == myToken) {
                        shutdownTunnelAndService(err, "failed")
                    }
                } catch (t: Throwable) {
                    nativeCoreStarted = false
                    if (sessionToken == myToken) {
                        shutdownTunnelAndService(t.message ?: "خطای غیرمنتظره در هسته بومی", "failed")
                    }
                }
            }
        } catch (_: Throwable) {
            closeDetachedFdSafely(tunFd)
            shutdownTunnelAndService("اجرای هسته بومی با خطا مواجه شد.", "failed")
            return START_NOT_STICKY
        }

        // Watchdog thread: patient timeout with graceful error notification
        Thread({
            val deadlineMs = System.currentTimeMillis() + (timeoutSec + 4) * 1000L
            while (sessionToken == myToken && isServiceRunning) {
                try {
                    val raw = RamerNative.getStatsJson()
                    val obj = JSONObject(raw)
                    val state = obj.optString("connect_state", "connecting")
                    val lastErr = obj.optString("last_error", "")

                    if (state == "connected" && sessionToken == myToken) {
                        currentConnectionState = "connected"
                        promoteToForegroundSafely("متصل و ایمن ($modeLabel)", "تونل RAM VPN فعال است")
                        notifyStateChanged(connected = true, state = "connected", errorMsg = null)
                        break
                    }
                    if (state == "failed" && sessionToken == myToken) {
                        val msg = lastErr.ifEmpty { "اتصال برقرار نشد؛ لطفاً تنظیمات یا سرور را بررسی کنید." }
                        shutdownTunnelAndService(msg, "failed")
                        break
                    }
                } catch (_: Throwable) {
                }

                if (System.currentTimeMillis() >= deadlineMs && sessionToken == myToken) {
                    shutdownTunnelAndService(
                        "اتصال در زمان مجاز برقرار نشد. لطفاً حالت شبکه را تغییر دهید یا از پروتکل دیگری استفاده کنید.",
                        "failed"
                    )
                    break
                }
                try {
                    Thread.sleep(450)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "ramvpn-watchdog").start()

        return START_NOT_STICKY
    }

    private fun findInstalledTelegramPackages(): List<String> {
        val pm = packageManager
        return RamerConfigEngine.TELEGRAM_ANDROID_PACKAGES.filter { pkg ->
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                true
            } catch (_: Throwable) {
                false
            }
        }
    }

    override fun onRevoke() {
        shutdownTunnelAndService(null, "disconnected")
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        sessionToken = 0L
        isServiceRunning = false
        foregroundPromoted = false
        currentConnectionState = "disconnected"
        try {
            nativeExecutor.execute {
                synchronized(nativeLifecycleLock) {
                    stopActiveCoreLocked()
                }
            }
        } catch (_: Throwable) {
        }
        super.onDestroy()
    }

    private fun shutdownTunnelAndService(errorMsg: String?, finalState: String) {
        synchronized(shutdownLock) {
            val prevToken = sessionToken
            if (prevToken == 0L && lastCompletedSessionToken == 0L && finalState == currentConnectionState && !isServiceRunning) {
                return
            }
            sessionToken = 0L
            lastCompletedSessionToken = prevToken
            isServiceRunning = false
            currentConnectionState = finalState
            notifyStateChanged(connected = false, state = finalState, errorMsg = errorMsg)
        }

        fun finishForegroundAndStopSelf() {
            if (sessionToken == 0L && !pendingStartRequest) {
                try {
                    ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                } catch (_: Throwable) {
                }
                foregroundPromoted = false
                try {
                    stopSelf()
                } catch (_: Throwable) {
                }
            }
        }

        // Daemon fallback ensures foreground removal & stopSelf complete even if nativeExecutor is momentarily busy
        Thread({
            try {
                Thread.sleep(1000)
            } catch (_: InterruptedException) {
            }
            finishForegroundAndStopSelf()
        }, "ramvpn-stop-watchdog").apply {
            setDaemon(true)
            start()
        }

        // Never block the Android Main Thread calling native Go StopTunnel(); serialize cleanly via shared executor
        try {
            nativeExecutor.execute {
                synchronized(nativeLifecycleLock) {
                    if (sessionToken == 0L) {
                        stopActiveCoreLocked()
                    }
                }
                finishForegroundAndStopSelf()
            }
        } catch (_: Throwable) {
            finishForegroundAndStopSelf()
        }
    }

    private fun stopActiveCoreLocked() {
        if (nativeCoreStarted) {
            nativeCoreStarted = false
            try {
                RamerNative.stopTunnel()
            } catch (_: Throwable) {
            }
        }
    }

    private fun closeDetachedFdSafely(fd: Int) {
        if (fd <= 0) return
        try {
            ParcelFileDescriptor.adoptFd(fd).close()
        } catch (_: Throwable) {
        }
    }

    private fun notifyStateChanged(connected: Boolean, state: String, errorMsg: String?) {
        try {
            val b = Intent(ACTION_STATE_CHANGED).apply {
                setPackage(packageName)
                putExtra(EXTRA_CONNECTED, connected)
                putExtra(EXTRA_STATE, state)
                if (!errorMsg.isNullOrEmpty()) {
                    putExtra(EXTRA_ERROR, errorMsg)
                }
            }
            sendBroadcast(b)
        } catch (_: Throwable) {
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                val nm = getSystemService(NotificationManager::class.java)
                val channel = NotificationChannel(CHANNEL_ID, "RAM VPN", NotificationManager.IMPORTANCE_LOW)
                nm?.createNotificationChannel(channel)
            } catch (_: Throwable) {
            }
        }
    }

    private fun promoteToForegroundSafely(title: String, subtitle: String) {
        ensureNotificationChannel()
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }

        try {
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

            if (cachedLargeIcon == null) {
                cachedLargeIcon = try {
                    val opts = BitmapFactory.Options().apply { inSampleSize = 2 }
                    BitmapFactory.decodeResource(resources, R.drawable.ic_brand_logo, opts)
                } catch (_: Throwable) {
                    null
                }
            }

            val builder = NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(title)
                .setContentText(subtitle)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openIntent)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "قطع اتصال", disconnectIntent)
                .setOngoing(true)

            cachedLargeIcon?.let { builder.setLargeIcon(it) }

            ServiceCompat.startForeground(this, NOTIF_ID, builder.build(), serviceType)
            foregroundPromoted = true
            return
        } catch (_: Throwable) {
        }

        // Guaranteed bare fallback so Android 12+ never throws ForegroundServiceDidNotStartInTimeException
        try {
            val fallback = NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(title)
                .setContentText(subtitle)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true)
                .build()
            startForeground(NOTIF_ID, fallback)
            foregroundPromoted = true
        } catch (_: Throwable) {
        }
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
      description: "موتور واقعی Go: تونل WireGuard-Chaos با تست صبورانه ۱۵ ثانیه‌ای IP ذخیره، Xray VLESS/VMess/Trojan بهینه، Psiphon چندحالته و قطع امن بدون کرش",
      content: goTransportEngine,
    },
    {
      path: "core/transport/engine_test.go",
      language: "go",
      description: "تست خودکار Go 1.24 برای اطمینان از عدم وقوع panic در مقداردهی psiphon-tls، Xray و WARP",
      content: goTransportEngineTest,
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
            path: "android/app/src/main/res/drawable/bg_card_indigo.xml",
            language: "xml",
            description: "استایل کارت بنفش-نیلی گرادیانی برای داشبورد وضعیت و دکمه اتصال",
            content: bgCardIndigoXml,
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
            path: "android/app/src/main/res/drawable/ic_power_symbol.xml",
            language: "xml",
            description: "آیکون برداری دکمه پاور در مرکز صفحه اتصال",
            content: icPowerSymbolXml,
          },
          {
            path: "android/app/src/main/res/layout/activity_main.xml",
            language: "xml",
            description: "رابط کاربری مدرن ۳ تب رنگی (اتصال، کانفیگ‌ها، تنظیمات) همراه با لوگوی RAM VPN، نمایشگر ترافیک پویا، Psiphon، IKEv2 و حالت‌های شبکه تفکیک‌شده",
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
            description: "موتور اندرویدی WARP رایگان، Psiphon، اسکن IP تمیز، مبدل V2Ray/IKEv2 و تونل تلگرام",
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
