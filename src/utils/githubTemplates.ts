import type { GithubBuildConfig, RepoFileEntry } from '../types/ramer';
import { ANDROID_BRAND_PNG_BASE64 } from './androidBrandIcons';
import { ANDROID_DEBUG_KEYSTORE_BASE64 } from './androidDebugKeystore';

export function generateGithubRepoFiles(cfg: GithubBuildConfig): RepoFileEntry[] {
  const safeName = cfg.appName.trim() || 'Ramer';
  const safePkg = cfg.packageId.trim() || 'org.ramer.client';
  const safeVersion = cfg.version.trim() || '1.1.0';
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
      `      - name: Verify Keystore & Build Android Debug APK`,
      `        working-directory: android`,
      `        run: |`,
      `          set -o pipefail`,
      `          keytool -list -keystore app/ramer-debug.p12 -storepass android -storetype PKCS12 >/dev/null`,
      `          gradle assembleDebug --no-daemon --console=plain 2>&1 | tee /tmp/gradle-build.log || {`,
      `            echo "=== KOTLIN / GRADLE ERROR DETAILS ==="`,
      `            grep -nE "^e:|Compilation error|FAILURE:|Execution failed|Unresolved reference|Type mismatch" -A 3 /tmp/gradle-build.log | tail -n 45 || tail -n 50 /tmp/gradle-build.log`,
      `            exit 1`,
      `          }`,
      ``,
      `      - name: Prepare 16KB-Aligned & Signed Flat Android APK`,
      `        run: |`,
      `          set -euo pipefail`,
      `          APK_SRC=$(ls -1 android/app/build/outputs/apk/debug/*.apk | head -n 1)`,
      `          BUILD_TOOLS=$(ls -d "$ANDROID_HOME"/build-tools/* 2>/dev/null | sort -V | tail -n 1 || true)`,
      `          if [ -n "$BUILD_TOOLS" ] && [ -x "$BUILD_TOOLS/zipalign" ] && [ -x "$BUILD_TOOLS/apksigner" ]; then`,
      `            echo "Using Android build-tools: $BUILD_TOOLS"`,
      `            cp "$APK_SRC" "${safeName}-Android-Debug-unsigned.apk"`,
      `            zip -qd "${safeName}-Android-Debug-unsigned.apk" 'META-INF/MANIFEST.MF' 'META-INF/*.SF' 'META-INF/*.RSA' 'META-INF/*.DSA' 'META-INF/*.EC' 2>/dev/null || true`,
      `            if "$BUILD_TOOLS/zipalign" -P 16 -f 4 "${safeName}-Android-Debug-unsigned.apk" "${safeName}-Android-Debug-aligned.apk" 2>/dev/null; then`,
      `              echo "16KB zipalign succeeded."`,
      `            else`,
      `              "$BUILD_TOOLS/zipalign" -p -f 4 "${safeName}-Android-Debug-unsigned.apk" "${safeName}-Android-Debug-aligned.apk"`,
      `            fi`,
      `            "$BUILD_TOOLS/apksigner" sign \\`,
      `              --ks android/app/ramer-debug.p12 \\`,
      `              --ks-type PKCS12 \\`,
      `              --ks-key-alias androiddebugkey \\`,
      `              --ks-pass pass:android \\`,
      `              --key-pass pass:android \\`,
      `              --min-sdk-version 24 \\`,
      `              --v1-signing-enabled true \\`,
      `              --v2-signing-enabled true \\`,
      `              --v3-signing-enabled true \\`,
      `              --out "${safeName}-Android-Debug.apk" \\`,
      `              "${safeName}-Android-Debug-aligned.apk"`,
      `            rm -f "${safeName}-Android-Debug-unsigned.apk" "${safeName}-Android-Debug-aligned.apk" "${safeName}-Android-Debug.apk.idsig"`,
      `            "$BUILD_TOOLS/zipalign" -c -P 16 4 "${safeName}-Android-Debug.apk" 2>/dev/null || "$BUILD_TOOLS/zipalign" -c 4 "${safeName}-Android-Debug.apk"`,
      `            "$BUILD_TOOLS/apksigner" verify --verbose --print-certs --min-sdk-version 24 "${safeName}-Android-Debug.apk"`,
      `            if [ -x "$BUILD_TOOLS/aapt2" ]; then`,
      `              "$BUILD_TOOLS/aapt2" dump badging "${safeName}-Android-Debug.apk" | head -n 25`,
      `            fi`,
      `          else`,
      `            cp "$APK_SRC" "${safeName}-Android-Debug.apk"`,
      `          fi`,
      `          unzip -t "${safeName}-Android-Debug.apk" >/dev/null`,
      `          sha256sum "${safeName}-Android-Debug.apk" | tee ramer-android.sha256`,
      ``,
      `      - name: Upload Android APK Artifact`,
      `        uses: actions/upload-artifact@v7`,
      `        with:`,
      `          name: ${safeName}-Android-Debug.apk`,
      `          path: ${safeName}-Android-Debug.apk`,
      `          archive: false`,
      ``
    );
  }

  const goMod = `module github.com/ramer-net/ramer-core

go 1.24.0

require (
	github.com/Psiphon-Labs/psiphon-tunnel-core v1.0.11-0.20250122170852-4ba6e22a08f1
	github.com/bepass-org/warp-plus v1.2.6
	github.com/gorilla/websocket v1.5.3
	github.com/quic-go/quic-go v0.54.0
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
func Java_${jniPkg}_RamerNative_scanWarpEndpoints(env *C.JNIEnv, cls C.jclass, privJ C.jstring, peerPubJ C.jstring, deepJ C.jboolean) (out C.jstring) {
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
	return returnCStringToJava(env, transport.ScanWarpEndpointsDeepJSON(privStr, peerStr, deepJ != 0))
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
func Java_${jniPkg}_RamerNative_scanPsiphonCdn(env *C.JNIEnv, cls C.jclass, providerJ C.jstring, sniJ C.jstring, deepJ C.jboolean) (out C.jstring) {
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
	return returnCStringToJava(env, transport.ScanPsiphonCdnDeepJSON(provStr, sniStr, deepJ != 0))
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

  const goAetherEngine = `package transport

import (
	"bytes"
	"context"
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
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const defaultWarpPeerPubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

const (
	mciWarpMTU               = 1280
	aetherInnerGoolWgMTU     = 1160
	aetherInnerGoolMasqueMTU = 1140
	mciProbeTargetBytes      = 32768
	mciProbeWarmupBytes      = 12288
	mciMinSustainedBps       = 8 * 1024
	mciProactiveUdpRotateAge = 28 * time.Second
	mciProactiveUdpMinBytes  = 32 * 1024
)

var defaultWarpFallbackEndpoints = []string{
	"162.159.198.111:894",
	"162.159.199.161:894",
	"188.114.97.3:894",
	"162.159.192.1:2408",
	"162.159.198.249:500",
	"162.159.199.46:4500",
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
	"162.159.199.161:4500",
	"162.159.198.193:4500",
	"162.159.199.46:500",
	"162.159.198.198:1701",
	"162.159.199.192:880",
	"162.159.199.13:4500",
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

const (
	defaultMasqueSni  = "www.cloudflare.com"
	fallbackMasqueSni = "consumer-masque.cloudflareclient.com"
	masqueSendBatchSz = 32 * 1024
)

var aetherMasquePins = []string{
	"eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555",
	"2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e",
	"3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040",
}

// Verified Cloudflare MASQUE gateways & anycast seeds (from CluvexStudio/Aether).
var mciMasqueSubnets = []string{
	"162.159.199.186",
	"162.159.198.183",
	"162.159.198.206",
	"162.159.198.2",
	"162.159.199.2",
	"162.159.198.226",
	"162.159.198.125",
	"162.159.198.72",
	"162.159.199.87",
	"162.159.199.117",
	"162.159.199.48",
	"162.159.198.1",
	"162.159.197.2",
	"162.159.196.1",
	"162.159.198.111",
	"162.159.199.161",
	"188.114.97.3",
	"104.28.214.161",
}

var mciMasqueEndpoints = []string{
	"162.159.199.186:443",
	"162.159.198.183:443",
	"162.159.198.206:443",
	"162.159.198.2:443",
	"162.159.199.2:443",
	"162.159.198.226:443",
	"162.159.198.125:443",
	"162.159.198.72:443",
	"162.159.199.87:443",
	"162.159.199.117:443",
	"162.159.199.48:443",
	"162.159.198.111:443",
	"162.159.199.161:443",
	"188.114.97.3:443",
	"104.28.214.161:443",
	"162.159.199.186:8443",
	"162.159.198.183:8443",
	"162.159.198.206:4443",
	"162.159.198.2:8095",
	"162.159.199.2:8443",
}

// WarpAccountInfo holds Cloudflare WARP WireGuard credentials obtained via Cloudflare registration API.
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

func isAllowedMasquePort(port string) bool {
	return port == "443" || port == "8443" || port == "4443" || port == "8095"
}

// normalizeAetherMaskEndpoint normalizes IP/IP:port strictly for TLS/TCP MASQUE (never rewrites :443 to UDP :894).
func normalizeAetherMaskEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		cleanH := strings.Trim(strings.TrimSpace(h), "[]")
		if cleanH == "" {
			return ""
		}
		if isAllowedMasquePort(p) {
			return net.JoinHostPort(cleanH, p)
		}
		return net.JoinHostPort(cleanH, "443")
	}
	cleanH := strings.Trim(ep, "[]")
	if ip := net.ParseIP(cleanH); ip != nil {
		return net.JoinHostPort(ip.String(), "443")
	}
	return net.JoinHostPort(cleanH, "443")
}

// normalizeAetherUdpEndpoint normalizes IP/IP:port strictly for UDP WireGuard (:443 maps to UDP ports 2408/894).
func normalizeAetherUdpEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(ep); err == nil {
		cleanH := strings.Trim(strings.TrimSpace(h), "[]")
		if cleanH == "" {
			return ""
		}
		if p == "443" {
			if cleanH == "162.159.198.1" || cleanH == "162.159.198.2" {
				return "162.159.192.1:2408"
			}
			return net.JoinHostPort(cleanH, "894")
		}
		if p == "" {
			return net.JoinHostPort(cleanH, "2408")
		}
		return net.JoinHostPort(cleanH, p)
	}
	cleanH := strings.Trim(ep, "[]")
	if ip := net.ParseIP(cleanH); ip != nil {
		return net.JoinHostPort(ip.String(), "2408")
	}
	return net.JoinHostPort(cleanH, "2408")
}

// normalizeWarpEndpoint preserves test compatibility while delegating to UDP endpoint normalization.
func normalizeWarpEndpoint(raw string) string {
	return normalizeAetherUdpEndpoint(raw)
}

func isMciWarpRegime(regime string) bool {
	r := strings.ToLower(strings.TrimSpace(regime))
	return r == "auto" || r == "masque" || r == "mci" || r == "extreme" || r == "severe" || r == "blackout"
}

func (e *Engine) mciNetMTU() int {
	if e != nil && strings.EqualFold(strings.TrimSpace(e.profile.Regime), "extreme") {
		return 1200
	}
	return mciWarpMTU
}

type aetherExecutionPlan struct {
	Regime         string
	Proto          string
	Transport      string
	AllowMasque    bool
	AllowWireGuard bool
	PreferMasque   bool
	PreferH2       bool
	PreferH3       bool
	UseGoolWGOverM bool
	UseGoolWGOverW bool
	UseMasqueInM   bool
	SendQuicDecoys bool
}

func resolveAetherMasqueSni(profileSni string) string {
	s := strings.TrimSpace(profileSni)
	if s == "" || strings.EqualFold(s, "cloudflare-dns.com") {
		return defaultMasqueSni
	}
	return s
}

func verifyMasquePeerSpki(rawCerts [][]byte, expectedPub *ecdsa.PublicKey) error {
	if len(rawCerts) == 0 {
		return errors.New("empty masque peer certificates")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return err
	}
	if expectedPub != nil {
		if ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && ecPub.Equal(expectedPub) {
			return nil
		}
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(sum[:])
	for _, pin := range aetherMasquePins {
		if strings.EqualFold(spkiHex, pin) {
			return nil
		}
	}
	return errors.New("masque peer spki mismatch")
}

func resolveAetherPlan(regime, aetherProto, aetherTransport string) aetherExecutionPlan {
	r := strings.ToLower(strings.TrimSpace(regime))
	if r == "" {
		r = "auto"
	} else if r == "standard" {
		r = "normal"
	} else if r == "mci" {
		r = "masque"
	}

	p := strings.ToLower(strings.TrimSpace(aetherProto))
	if p == "" {
		p = "auto"
	}
	tr := strings.ToLower(strings.TrimSpace(aetherTransport))
	if tr == "" {
		tr = "auto"
	}

	plan := aetherExecutionPlan{
		Regime:    r,
		Proto:     p,
		Transport: tr,
	}

	switch tr {
	case "h2":
		plan.PreferH2 = true
	case "h3":
		plan.PreferH3 = true
	default:
		plan.PreferH2 = true
		plan.PreferH3 = true
	}

	switch p {
	case "masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
	case "wireguard":
		plan.AllowWireGuard = true
		plan.SendQuicDecoys = r == "severe" || r == "blackout" || r == "extreme" || tr == "h3"
	case "warp-in-masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
		plan.UseGoolWGOverM = true
	case "warp-in-warp":
		plan.AllowWireGuard = true
		plan.UseGoolWGOverW = true
		plan.SendQuicDecoys = tr == "h3" || tr == "auto" || r == "severe" || r == "blackout" || r == "extreme"
	case "masque-in-masque":
		plan.AllowMasque = true
		plan.PreferMasque = true
		plan.UseMasqueInM = true
	default:
		plan.Proto = "auto"
		switch tr {
		case "h2":
			plan.AllowMasque = true
			plan.PreferMasque = true
		case "h3":
			plan.AllowMasque = true
			plan.AllowWireGuard = true
			plan.PreferMasque = true
			plan.SendQuicDecoys = true
		default:
			plan.AllowMasque = true
			plan.AllowWireGuard = true
			plan.PreferMasque = r != "normal"
			plan.SendQuicDecoys = r != "normal"
		}
	}

	return plan
}

func newCleanCloudflareHTTPClient(fragSize int, sniHosts ...string) *http.Client {
	sniHost := "api.cloudflareclient.com"
	if len(sniHosts) > 0 && strings.TrimSpace(sniHosts[0]) != "" {
		sniHost = strings.TrimSpace(sniHosts[0])
	}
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
			ServerName: sniHost,
		},
		IdleConnTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// RegisterWarpAccountJSON enrolls a free Cloudflare WARP WireGuard keypair using concurrent direct + fragmented TLS racing.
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
		{"https://162.159.198.111/v0a2158/reg", 5},
		{"https://162.159.199.161/v0a2158/reg", 5},
		{"https://188.114.97.3/v0a2158/reg", 5},
		{"https://162.159.192.1/v0a2158/reg", 5},
		{"https://162.159.135.42/v0a2158/reg", 5},
		{"https://104.28.214.161/v0a2158/reg", 5},
		{"https://api.cloudflareclient.com/v0a2158/reg", 0},
	}

	raceCtx, raceCancel := context.WithTimeout(context.Background(), 6500*time.Millisecond)
	defer raceCancel()
	winCh := make(chan WarpAccountInfo, len(attempts))
	var wg sync.WaitGroup

	for _, att := range attempts {
		wg.Add(1)
		go func(targetURL string, frag int) {
			defer func() { _ = recover() }()
			defer wg.Done()

			client := newCleanCloudflareHTTPClient(frag)
			req, reqErr := http.NewRequestWithContext(raceCtx, "POST", targetURL, bytes.NewReader(reqBody))
			if reqErr != nil {
				return
			}
			req.Host = "api.cloudflareclient.com"
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			req.Header.Set("User-Agent", "okhttp/3.12.1")

			resp, doErr := client.Do(req)
			if doErr != nil {
				return
			}
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
				return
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
				return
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

			select {
			case winCh <- WarpAccountInfo{
				DeviceID:       parsed.ID,
				PrivateKey:     privB64,
				PublicKey:      pubB64,
				PeerPublicKey:  peerKey,
				IPv4:           v4,
				IPv6:           v6,
				Reserved:       reserved,
				RegistrationOk: true,
				StatusNote:     "ثبت‌نام زنده Aether با کلید X25519 و Client-ID کلودفلر انجام شد.",
			}:
			default:
			}
		}(att.url, att.fragSize)
	}

	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(winCh)
	}()

	select {
	case win, ok := <-winCh:
		raceCancel()
		if ok && win.RegistrationOk {
			return win
		}
	case <-raceCtx.Done():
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

// netstackUDPEndpoint implements conn.Endpoint for Gool nested WireGuard over an outer *netstack.Net.
type netstackUDPEndpoint struct {
	ap netip.AddrPort
}

func (e *netstackUDPEndpoint) ClearSrc()           {}
func (e *netstackUDPEndpoint) SrcToString() string { return "" }
func (e *netstackUDPEndpoint) DstToString() string { return e.ap.String() }
func (e *netstackUDPEndpoint) DstToBytes() []byte {
	b, _ := e.ap.MarshalBinary()
	return b
}
func (e *netstackUDPEndpoint) DstIP() netip.Addr { return e.ap.Addr() }
func (e *netstackUDPEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// netstackUDPConnBind implements wireguard-go's conn.Bind interface on top of an outer
// gVisor *netstack.Net so inner WireGuard packets tunnel cleanly through outer MASQUE or outer WireGuard (Gool).
type netstackUDPConnBind struct {
	outerNet  *netstack.Net
	reserved  [3]byte
	mu        sync.Mutex
	pc        net.Conn
	recvCh    chan []byte
	closeCh   chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

func newNetstackUDPConnBind(outerNet *netstack.Net, reserved [3]byte) *netstackUDPConnBind {
	return &netstackUDPConnBind{
		outerNet: outerNet,
		reserved: reserved,
		recvCh:   make(chan []byte, 128),
		closeCh:  make(chan struct{}),
	}
}

func (b *netstackUDPConnBind) Open(_ uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.closed.Load() || b.outerNet == nil {
		return nil, 0, errors.New("netstack bind closed or nil outer netstack")
	}
	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-b.closeCh:
			return 0, net.ErrClosed
		case pkt, ok := <-b.recvCh:
			if !ok {
				return 0, net.ErrClosed
			}
			if len(packets) == 0 || len(sizes) == 0 {
				return 0, nil
			}
			n := copy(packets[0], pkt)
			if n >= 4 && packets[0][0] >= 1 && packets[0][0] <= 4 {
				packets[0][1] = 0
				packets[0][2] = 0
				packets[0][3] = 0
			}
			sizes[0] = n
			if len(eps) > 0 {
				b.mu.Lock()
				curConn := b.pc
				b.mu.Unlock()
				if curConn != nil && curConn.RemoteAddr() != nil {
					if ap, err := netip.ParseAddrPort(curConn.RemoteAddr().String()); err == nil {
						eps[0] = &netstackUDPEndpoint{ap: ap}
					}
				}
			}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recvFn}, 0, nil
}

func (b *netstackUDPConnBind) Close() error {
	b.closed.Store(true)
	b.closeOnce.Do(func() {
		close(b.closeCh)
		b.mu.Lock()
		pc := b.pc
		b.pc = nil
		b.mu.Unlock()
		if pc != nil {
			_ = pc.Close()
		}
	})
	return nil
}

func (b *netstackUDPConnBind) SetMark(_ uint32) error { return nil }

func (b *netstackUDPConnBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	return &netstackUDPEndpoint{ap: ap}, nil
}

func (b *netstackUDPConnBind) BatchSize() int { return 1 }

func (b *netstackUDPConnBind) ensureConn(target string) (net.Conn, error) {
	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		return nil, net.ErrClosed
	}
	if b.pc != nil {
		pc := b.pc
		b.mu.Unlock()
		return pc, nil
	}
	b.mu.Unlock()

	dCtx, dCancel := context.WithTimeout(context.Background(), 4*time.Second)
	pc, err := b.outerNet.DialContext(dCtx, "udp", target)
	dCancel()
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	if b.closed.Load() {
		b.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if b.pc != nil {
		existing := b.pc
		b.mu.Unlock()
		_ = pc.Close()
		return existing, nil
	}
	b.pc = pc
	b.mu.Unlock()

	go func(c net.Conn) {
		defer func() { _ = recover() }()
		buf := make([]byte, 4096)
		for {
			n, rErr := c.Read(buf)
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				select {
				case b.recvCh <- cp:
				case <-b.closeCh:
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}(pc)

	return pc, nil
}

func (b *netstackUDPConnBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() || ep == nil || len(bufs) == 0 {
		return nil
	}
	pc, err := b.ensureConn(ep.DstToString())
	if err != nil {
		return err
	}
	hasReserved := (b.reserved[0] | b.reserved[1] | b.reserved[2]) != 0
	for _, p := range bufs {
		if len(p) == 0 {
			continue
		}
		out := p
		if hasReserved && len(p) >= 4 && p[0] >= 1 && p[0] <= 4 {
			cp := append([]byte(nil), p...)
			cp[1] = b.reserved[0]
			cp[2] = b.reserved[1]
			cp[3] = b.reserved[2]
			out = cp
		}
		if _, wErr := pc.Write(out); wErr != nil {
			b.mu.Lock()
			if b.pc == pc {
				b.pc = nil
			}
			b.mu.Unlock()
			_ = pc.Close()
			return wErr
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
	isMciOrHeavy := e.profile.Regime == "masque" || e.profile.Regime == "mci" || e.profile.Regime == "extreme" || e.profile.Regime == "severe" || e.profile.Regime == "blackout"
	mtu := 1280
	keepalive := 35
	if isMciOrHeavy {
		mtu = 1200
		keepalive = 15
	}
	if (e.profile.Regime == "masque" || e.profile.Regime == "mci" || e.profile.Regime == "extreme") && junkCount < 5 {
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
		return "masque"
	}
	if masqueH2Ok && (wgUdpRttMs > 240 || (wgUdpRttMs-masqueRttMs) > 65) {
		return "masque"
	}
	if wgUdpRttMs <= 140 {
		return "normal"
	}
	return "masque"
}

func (e *Engine) getWgNet() *netstack.Net {
	e.warpMu.Lock()
	defer e.warpMu.Unlock()
	return e.wgNet
}

func (e *Engine) buildAetherUdpCandidates(savedEp string) []string {
	seen := make(map[string]bool, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints)+8)
	out := make([]string, 0, len(defaultWarpFallbackEndpoints)+len(mciWarpExtraEndpoints)+8)
	addCand := func(raw string) {
		nep := normalizeAetherUdpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			out = append(out, nep)
		}
	}

	// Explicit user/saved UDP endpoint takes strict priority only when configured.
	addCand(e.profile.Endpoint)
	addCand(savedEp)
	for _, fb := range e.profile.WarpFallbacks {
		addCand(fb)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addCand(def)
	}
	for _, ex := range mciWarpExtraEndpoints {
		addCand(ex)
	}
	if e.profile.WarpDeepScan {
		for _, ep := range warpDeepScanExtraEndpoints {
			addCand(ep)
		}
	}
	return out
}

func (e *Engine) dialGoolWgOverNetstack(
	ctx context.Context,
	outerClose func(),
	outerNet *netstack.Net,
	outerLabel string,
	innerEp string,
	privHex string,
	peerHex string,
	localAddr netip.Addr,
	reservedBytes [3]byte,
	legKind string,
) (*mciSwarmLeg, error) {
	if outerNet == nil {
		return nil, errors.New("nil outer netstack for gool")
	}
	udpEp := normalizeAetherUdpEndpoint(innerEp)
	if udpEp == "" {
		udpEp = "162.159.192.1:2408"
	}
	tunDev, innerNet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		aetherInnerGoolWgMTU,
	)
	if err != nil {
		return nil, err
	}

	bind := newNetstackUDPConnBind(outerNet, reservedBytes)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))
	ipc := fmt.Sprintf(
		"private_key=%s\\npublic_key=%s\\nendpoint=%s\\nallowed_ip=0.0.0.0/0\\nallowed_ip=::/0\\npersistent_keepalive_interval=15\\n",
		privHex,
		peerHex,
		udpEp,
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
		probeDone <- probeMciHTTPData(ctx, innerNet)
	}()

	select {
	case pErr := <-probeDone:
		if pErr != nil {
			dev.Close()
			return nil, pErr
		}
	case <-ctx.Done():
		dev.Close()
		return nil, ctx.Err()
	}

	leg := &mciSwarmLeg{
		id:        fmt.Sprintf("gool-%s-%d", legKind, time.Now().UnixNano()),
		kind:      legKind,
		ep:        outerLabel + " -> " + udpEp,
		dev:       dev,
		net:       innerNet,
		createdAt: time.Now(),
		masqueClose: func() {
			if outerClose != nil {
				outerClose()
			}
		},
	}
	leg.lastSpeedBps.Store(128 * 1024)
	leg.touchHealthy()
	return leg, nil
}

// startWarpSession is the unified Aether entry point supporting all 6 aether_proto modes
// and all 3 aether_transport modes with concurrent diversified Cloudflare subnet racing.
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
	savedEp := strings.TrimSpace(e.profile.SavedWarpEndpoint)
	candidates := e.buildAetherUdpCandidates(savedEp)

	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)
	baseJunk := e.profile.WarpJunkCount
	if baseJunk == 0 {
		if plan.SendQuicDecoys {
			baseJunk = 5
		} else {
			baseJunk = 2
		}
	}

	// Single unified Aether engine (strictly zero Psiphon dependency).
	e.startMciWarpSession(deadline, privHex, peerHex, localAddr, reservedBytes, baseJunk, savedEp, candidates)
}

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

		e.activeTransport.Store("بازیابی مسیر Aether (تست اندپوینت جدید کلودفلر)...")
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
				e.markConnected("Aether متصل ("+win.ep+")", true)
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
				"مسیر UDP Aether توسط اپراتور مسدود یا قطع شد؛ لطفاً دوباره متصل شوید یا حالت MASQUE H2 را انتخاب کنید.",
				"قطع مسیر Aether",
			)
			return
		}
	}
}

// mciMultiBind maintains a single stable UDP socket (preventing mid-stream NAT/peer
// disconnections) and emits compact AetherNoize pre-handshake mimicry packets on Init.
type mciMultiBind struct {
	slotsMu     sync.RWMutex
	slots       []conn.Bind
	reserved    [3]byte
	sendDecoys  bool
	decoyActive atomic.Bool
	closed      atomic.Bool
}

func newMciMultiBind(reserved [3]byte, sendDecoys bool) *mciMultiBind {
	slots := []conn.Bind{conn.NewDefaultBind()}
	return &mciMultiBind{
		slots:      slots,
		reserved:   reserved,
		sendDecoys: sendDecoys,
	}
}

func (b *mciMultiBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.closed.Load() {
		return nil, 0, errors.New("mci bind closed")
	}
	b.slotsMu.RLock()
	var primary conn.Bind
	if len(b.slots) > 0 {
		primary = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if primary == nil {
		return nil, 0, errors.New("no udp slot")
	}

	fns, actualPort, err := primary.Open(port)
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
	var s0 conn.Bind
	if len(b.slots) > 0 {
		s0 = b.slots[0]
	}
	b.slotsMu.RUnlock()
	if s0 == nil {
		return nil
	}
	return s0.SetMark(mark)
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

func buildAetherQuicV2BaitDecoy(size int) []byte {
	if size < 1200 {
		size = 1200
	}
	pkt := make([]byte, size)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xc0 | (pkt[0] & 0x0f)
	pkt[1] = 0x6b
	pkt[2] = 0x33
	pkt[3] = 0x43
	pkt[4] = 0xcf
	pkt[5] = 0x08
	pkt[14] = 0x08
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

func buildAetherCrLfDecoy() []byte {
	ts := time.Now().Unix()
	var buf [12]byte
	binary.BigEndian.PutUint64(buf[4:], uint64(ts))
	buf[0] = '\\r'
	buf[1] = '\\n'
	buf[2] = 'C'
	buf[3] = 'F'
	return buf[:]
}

func buildAetherHttpPostDecoy() []byte {
	return []byte("POST /submit HTTP/1.1\\r\\nHost: www.cloudflare.com\\r\\nContent-Length: 0\\r\\n\\r\\n")
}

func buildAetherNoizeMimicryPackets() [][]byte {
	return [][]byte{
		buildAetherCrLfDecoy(),
		buildAetherHttpPostDecoy(),
		buildMciStunDecoy(48 + int(mciRandByte()%24)),
		buildMciDnsDecoy(),
		buildMciQuicInitialDecoy(256 + int(mciRandByte()%128)),
		buildMciQuicShortDecoy(72 + int(mciRandByte()%48)),
	}
}

func (b *mciMultiBind) emitDecoyBurstAsync(slot conn.Bind, ep conn.Endpoint) {
	if b.closed.Load() || slot == nil || ep == nil || !b.sendDecoys {
		return
	}
	if !b.decoyActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		defer b.decoyActive.Store(false)
		for _, pkt := range buildAetherNoizeMimicryPackets() {
			if b.closed.Load() {
				return
			}
			_ = slot.Send([][]byte{pkt}, ep)
			time.Sleep(time.Duration(2+int(mciRandByte()%6)) * time.Millisecond)
		}
	}()
}

func (b *mciMultiBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.closed.Load() || ep == nil || len(bufs) == 0 {
		return nil
	}

	b.slotsMu.RLock()
	var activeSlot conn.Bind
	if !b.closed.Load() && len(b.slots) > 0 {
		activeSlot = b.slots[0]
	}
	b.slotsMu.RUnlock()

	if activeSlot == nil || b.closed.Load() {
		return nil
	}

	isHandshakeInit := false
	for _, p := range bufs {
		if len(p) >= 4 && p[0] == 1 {
			isHandshakeInit = true
			break
		}
	}
	if isHandshakeInit && b.sendDecoys {
		b.emitDecoyBurstAsync(activeSlot, ep)
	}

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

	return activeSlot.Send(outBufs, ep)
}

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
		"private_key=%s\\npublic_key=%s\\nendpoint=%s\\nallowed_ip=0.0.0.0/0\\nallowed_ip=::/0\\npersistent_keepalive_interval=15\\n",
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
	kind             string // "masque" | "wg"
	subProto         string // "h2" | "h3" for masque legs
	ep               string
	dev              *device.Device
	masqueClose      func()
	net              *netstack.Net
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
		if l.dev != nil {
			l.dev.Close()
		}
		if l.masqueClose != nil {
			l.masqueClose()
		}
		if l.cancel != nil {
			l.cancel()
		}
	})
}

func (l *mciSwarmLeg) dialTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	if l == nil || l.retired.Load() || l.net == nil {
		return nil, errors.New("aether leg unavailable")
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

	if leg.net != nil {
		e.warpMu.Lock()
		e.wgNet = leg.net
		e.warpMu.Unlock()
		if leg.ep != "" {
			e.activeWarpEP.Store(leg.ep)
		}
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
	for _, cur := range kept {
		if cur.kind == "masque" && cur.net != nil {
			replacementWg = cur.net
			break
		}
	}
	if replacementWg == nil {
		for _, cur := range kept {
			if cur.net != nil {
				replacementWg = cur.net
				break
			}
		}
	}
	e.mciSwarmMu.Unlock()

	e.warpMu.Lock()
	e.wgNet = replacementWg
	e.warpMu.Unlock()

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
	wgHealthy := make([]*mciSwarmLeg, 0, len(snap))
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
			wgHealthy = append(wgHealthy, l)
		}
	}

	rr := int(e.mciRR.Add(1) - 1)
	if len(masqueHealthy) > 1 {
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
	if len(wgHealthy) > 1 {
		start := rr % len(wgHealthy)
		rotatedWg := make([]*mciSwarmLeg, len(wgHealthy))
		for i := range wgHealthy {
			rotatedWg[i] = wgHealthy[(start+i)%len(wgHealthy)]
		}
		wgHealthy = rotatedWg
	}

	out := make([]*mciSwarmLeg, 0, len(masqueHealthy)+len(wgHealthy)+len(penalized))
	out = append(out, masqueHealthy...)
	out = append(out, wgHealthy...)
	out = append(out, penalized...)
	return out
}

func (e *Engine) getActiveMciWgNet() *netstack.Net {
	for _, leg := range e.getOrderedMciLegs() {
		if leg.net != nil && leg.isHealthyNow() {
			return leg.net
		}
	}
	return e.getWgNet()
}

func (e *Engine) hasTcpOnlyActiveMasqueLeg() bool {
	legs := e.snapshotMciLegs()
	if len(legs) == 0 {
		return false
	}
	hasH2 := false
	hasH3OrWg := false
	for _, l := range legs {
		if l == nil || l.retired.Load() {
			continue
		}
		if l.kind == "wg" || (l.kind == "masque" && l.subProto == "h3") {
			hasH3OrWg = true
		} else if l.kind == "masque" {
			hasH2 = true
		}
	}
	return hasH2 && !hasH3OrWg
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
	h2Cnt := 0
	h3Cnt := 0
	wgCnt := 0
	bestBps := int64(0)
	firstEp := ""
	for _, l := range legs {
		if l.retired.Load() {
			continue
		}
		if l.kind == "masque" {
			if l.subProto == "h3" {
				h3Cnt++
			} else {
				h2Cnt++
			}
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
		} else if l.kind == "wg" {
			wgCnt++
			if firstEp == "" && l.ep != "" {
				firstEp = l.ep
			}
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
	masqueCnt := h2Cnt + h3Cnt
	masqueProtoLabel := "MASQUE H2"
	if h3Cnt > 0 && h2Cnt > 0 {
		masqueProtoLabel = "MASQUE H3+H2"
	} else if h3Cnt > 0 {
		masqueProtoLabel = "MASQUE H3"
	}

	protoTag := ""
	switch strings.ToLower(strings.TrimSpace(e.profile.AetherProto)) {
	case "warp-in-masque":
		protoTag = "Gool WG-in-MASQUE"
	case "warp-in-warp":
		protoTag = "Gool WG-in-WG"
	case "masque-in-masque":
		protoTag = "Gool MASQUE²"
	}

	modeTitle := "خودکار"
	switch strings.ToLower(strings.TrimSpace(e.profile.Regime)) {
	case "auto":
		modeTitle = "خودکار"
	case "normal":
		modeTitle = "عادی"
	case "severe":
		modeTitle = "شدید"
	case "blackout":
		modeTitle = "ملی / بحرانی"
	case "masque", "mci":
		modeTitle = "MASQUE"
	case "extreme":
		modeTitle = "فیلترینگ شدید"
	}

	if protoTag != "" {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s (%s)", modeTitle, protoTag, firstEp), true)
	} else if masqueCnt >= 2 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · چندمسیره (%d MASQUE + WG)", modeTitle, masqueCnt), true)
	} else if masqueCnt >= 2 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s چندمسیره (%d کانال)", modeTitle, masqueProtoLabel, masqueCnt), true)
	} else if masqueCnt == 1 && wgCnt > 0 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s + WireGuard (%s)", modeTitle, masqueProtoLabel, firstEp), true)
	} else if masqueCnt == 1 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · %s (%s)", modeTitle, masqueProtoLabel, firstEp), true)
	} else if wgCnt >= 2 {
		e.markConnected(fmt.Sprintf("Aether %s متصل · چندمسیره (%d WireGuard)", modeTitle, wgCnt), true)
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
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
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
		if n > 0 {
			e.lastFlowNano.Store(time.Now().UnixNano())
		}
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

func appendMciDatagramCapsule(out []byte, ipPkt []byte) []byte {
	out = appendMciVarint(out, 0)
	out = appendMciVarint(out, uint64(len(ipPkt)))
	return append(out, ipPkt...)
}

func stripMciDatagramContext(payload []byte) ([]byte, bool) {
	if len(payload) == 0 {
		return nil, false
	}
	if ctxID, n, ok := parseMciVarint(payload); ok && ctxID == 0 {
		inner := payload[n:]
		if len(inner) >= 20 {
			ver := inner[0] >> 4
			if ver == 4 || ver == 6 {
				return inner, true
			}
		}
	}
	if len(payload) >= 20 {
		ver := payload[0] >> 4
		if ver == 4 || ver == 6 {
			return payload, true
		}
	}
	return nil, false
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

// mciCapsulePipe provides a non-blocking buffered byte pipe for RFC 9484 CONNECT-IP capsules.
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

// buildMciMasqueCandidateList places explicit user/saved preferences first ONLY when specified,
// then interleaves diverse clean Cloudflare subnets across ports 443, 8443, 4443, 8095.
func buildMciMasqueCandidateList(enrolledHost string, preferred ...string) []string {
	ports := []string{"443", "8443", "4443", "8095"}
	hosts := make([]string, 0, len(mciMasqueSubnets)+4)
	seenHost := make(map[string]bool, len(mciMasqueSubnets)+4)
	addHost := func(h string) {
		clean := strings.Trim(strings.TrimSpace(h), "[]")
		if clean != "" && !seenHost[clean] {
			seenHost[clean] = true
			hosts = append(hosts, clean)
		}
	}

	seenEp := make(map[string]bool, 40)
	out := make([]string, 0, 40)
	addEp := func(ep string) {
		norm := normalizeAetherMaskEndpoint(ep)
		if norm != "" && !seenEp[norm] {
			seenEp[norm] = true
			out = append(out, norm)
		}
	}

	for _, rawPref := range preferred {
		trimmed := strings.TrimSpace(rawPref)
		if trimmed == "" {
			continue
		}
		normPref := normalizeAetherMaskEndpoint(trimmed)
		if normPref != "" {
			if h, _, err := net.SplitHostPort(normPref); err == nil && h != "" {
				addHost(h)
			}
			addEp(normPref)
		}
	}

	for _, subHost := range mciMasqueSubnets {
		addHost(subHost)
	}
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

// enrollMciMasqueIdentity races all Cloudflare MASQUE registration URLs concurrently
// so blocked/throttled endpoints never stall startup sequentially.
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
		hostHdr  string
		fragSize int
	}{
		{"https://104.24.4.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://104.18.0.6/v0a4471/reg", "api.devices.cloudflare.com", 0},
		{"https://162.159.199.186/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.183/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.2/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://162.159.198.111/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://188.114.97.3/v0a4471/reg", "api.cloudflareclient.com", 5},
		{"https://api.cloudflareclient.com/v0a4471/reg", "api.cloudflareclient.com", 0},
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type enrollRes struct {
		id  *mciMasqueIdentity
		err error
	}
	resCh := make(chan enrollRes, len(bases))
	var wg sync.WaitGroup

	for _, att := range bases {
		wg.Add(1)
		go func(baseURL, hostHdr string, fragSize int) {
			defer func() { _ = recover() }()
			defer wg.Done()

			if raceCtx.Err() != nil {
				return
			}
			client := newCleanCloudflareHTTPClient(fragSize, hostHdr)
			req, reqErr := http.NewRequestWithContext(raceCtx, "POST", baseURL, bytes.NewReader(regBody))
			if reqErr != nil {
				resCh <- enrollRes{err: reqErr}
				return
			}
			req.Host = hostHdr
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			req.Header.Set("User-Agent", "WARP for Android")
			req.Header.Set("CF-Client-Version", "a-6.35-4471")

			resp, doErr := client.Do(req)
			if doErr != nil {
				resCh <- enrollRes{err: doErr}
				return
			}
			rawReg, readErr := io.ReadAll(io.LimitReader(resp.Body, 32768))
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || readErr != nil {
				resCh <- enrollRes{err: fmt.Errorf("masque reg status %d", resp.StatusCode)}
				return
			}

			var regParsed struct {
				ID    string \`json:"id"\`
				Token string \`json:"token"\`
			}
			if jErr := json.Unmarshal(rawReg, &regParsed); jErr != nil || regParsed.ID == "" || regParsed.Token == "" {
				resCh <- enrollRes{err: errors.New("invalid masque reg payload")}
				return
			}

			patchReq, pReqErr := http.NewRequestWithContext(raceCtx, "PATCH", baseURL+"/"+regParsed.ID, bytes.NewReader(patchBody))
			if pReqErr != nil {
				resCh <- enrollRes{err: pReqErr}
				return
			}
			patchReq.Host = hostHdr
			patchReq.Header.Set("Content-Type", "application/json; charset=UTF-8")
			patchReq.Header.Set("User-Agent", "WARP for Android")
			patchReq.Header.Set("CF-Client-Version", "a-6.35-4471")
			patchReq.Header.Set("Authorization", "Bearer "+regParsed.Token)

			pResp, pErr := client.Do(patchReq)
			if pErr != nil {
				resCh <- enrollRes{err: pErr}
				return
			}
			rawPatch, pReadErr := io.ReadAll(io.LimitReader(pResp.Body, 65536))
			_ = pResp.Body.Close()
			if pResp.StatusCode < 200 || pResp.StatusCode >= 300 || pReadErr != nil {
				resCh <- enrollRes{err: fmt.Errorf("masque patch status %d", pResp.StatusCode)}
				return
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
				resCh <- enrollRes{err: jErr}
				return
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

			resCh <- enrollRes{
				id: &mciMasqueIdentity{
					clientCert: clientCert,
					serverPub:  serverPub,
					localIPv4:  localV4,
					endpoints:  buildMciMasqueCandidateList(enrolledHost),
				},
			}
		}(att.baseURL, att.hostHdr, att.fragSize)
	}

	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(resCh)
	}()

	var lastErr error
	for {
		select {
		case res, ok := <-resCh:
			if !ok {
				if lastErr == nil {
					lastErr = errors.New("masque enrollment failed")
				}
				return nil, lastErr
			}
			if res.err == nil && res.id != nil {
				raceCancel()
				return res.id, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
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
	return e.dialMciMasqueLegWithDialer(ctx, id, epAddr, legID, nil, e.mciNetMTU(), nil)
}

func (e *Engine) dialMciMasqueAutoLeg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string, plan aetherExecutionPlan) (*mciSwarmLeg, error) {
	if plan.PreferH3 && !plan.PreferH2 {
		return e.dialMciMasqueH3Leg(ctx, id, epAddr, legID)
	}
	if plan.PreferH2 && !plan.PreferH3 {
		return e.dialMciMasqueLeg(ctx, id, epAddr, legID)
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	winCh := make(chan *mciSwarmLeg, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		leg, err := e.dialMciMasqueH3Leg(raceCtx, id, epAddr, legID+"-h3")
		if err == nil && leg != nil {
			select {
			case winCh <- leg:
			default:
				leg.closeNow()
			}
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		defer wg.Done()
		leg, err := e.dialMciMasqueLeg(raceCtx, id, epAddr, legID+"-h2")
		if err == nil && leg != nil {
			select {
			case winCh <- leg:
			default:
				leg.closeNow()
			}
		}
	}()
	go func() {
		defer func() { _ = recover() }()
		wg.Wait()
		close(winCh)
	}()

	select {
	case leg, ok := <-winCh:
		if ok && leg != nil {
			cancel()
			go func() {
				defer func() { _ = recover() }()
				for extra := range winCh {
					if extra != nil {
						extra.closeNow()
					}
				}
			}()
			return leg, nil
		}
		return nil, errors.New("masque h3/h2 race failed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *Engine) dialMciMasqueH3Leg(ctx context.Context, id *mciMasqueIdentity, epAddr, legID string) (*mciSwarmLeg, error) {
	if id == nil {
		return nil, errors.New("nil masque identity")
	}
	localAddr := id.localIPv4
	if !localAddr.IsValid() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}
	mtu := e.mciNetMTU()

	rAddr, rErr := net.ResolveUDPAddr("udp", normalizeAetherMaskEndpoint(epAddr))
	if rErr != nil {
		return nil, rErr
	}
	udpConn, uErr := net.ListenUDP("udp", nil)
	if uErr != nil {
		return nil, uErr
	}
	_ = udpConn.SetReadBuffer(512 * 1024)
	_ = udpConn.SetWriteBuffer(512 * 1024)

	// CluvexStudio/Aether QUIC v2 version-negotiation bait + compact AetherNoize pre-handshake mimicry
	_, _ = udpConn.WriteToUDP(buildAetherQuicV2BaitDecoy(1200), rAddr)
	for _, mPkt := range buildAetherNoizeMimicryPackets() {
		_, _ = udpConn.WriteToUDP(mPkt, rAddr)
	}

	sniHost := resolveAetherMasqueSni(e.profile.Sni)
	tlsCfg := &tls.Config{
		Certificates:       []tls.Certificate{id.clientCert},
		ServerName:         sniHost,
		NextProtos:         []string{"h3"},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, id.serverPub)
		},
	}

	qtr := &quic.Transport{
		Conn:               udpConn,
		ConnectionIDLength: 16,
	}
	quicConf := &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 15 * time.Second,
	}
	qConn, qErr := qtr.Dial(ctx, rAddr, tlsCfg, quicConf)
	if qErr != nil && sniHost != fallbackMasqueSni && ctx.Err() == nil {
		fbTls := tlsCfg.Clone()
		fbTls.ServerName = fallbackMasqueSni
		qConn, qErr = qtr.Dial(ctx, rAddr, fbTls, quicConf)
	}
	if qErr != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, qErr
	}

	h3Tr := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
		AdditionalSettings: map[uint64]uint64{0x276: 1},
	}
	h3Conn := h3Tr.NewClientConn(qConn)

	select {
	case <-h3Conn.ReceivedSettings():
	case <-h3Conn.Context().Done():
		_ = qConn.CloseWithError(0, "settings failed")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, errors.New("masque h3 closed before settings")
	case <-ctx.Done():
		_ = qConn.CloseWithError(0, "timeout")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, ctx.Err()
	}
	if st := h3Conn.Settings(); st != nil && !st.EnableDatagrams {
		_ = qConn.CloseWithError(0, "datagrams disabled")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, errors.New("masque h3 server did not enable datagrams")
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	rstr, sErr := h3Conn.OpenRequestStream(streamCtx)
	if sErr != nil {
		streamCancel()
		_ = qConn.CloseWithError(0, "stream open fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, sErr
	}

	u, _ := url.Parse("https://cloudflareaccess.com/")
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "cf-connect-ip",
		Host:   "cloudflareaccess.com",
		URL:    u,
		Header: http.Header{
			"Capsule-Protocol": []string{"?1"},
			"User-Agent":       []string{""},
		},
	}
	if hErr := rstr.SendRequestHeader(req); hErr != nil {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "header fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, hErr
	}
	rsp, rspErr := rstr.ReadResponse()
	if rspErr != nil || rsp == nil || rsp.StatusCode < 200 || rsp.StatusCode >= 300 {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "connect rejected")
		_ = qtr.Close()
		_ = udpConn.Close()
		if rspErr != nil {
			return nil, rspErr
		}
		if rsp != nil {
			return nil, fmt.Errorf("masque h3 connect status %d", rsp.StatusCode)
		}
		return nil, errors.New("nil masque h3 response")
	}

	tunDev, tnet, tunErr := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtu,
	)
	if tunErr != nil {
		streamCancel()
		_ = rstr.Close()
		_ = qConn.CloseWithError(0, "tun fail")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, tunErr
	}

	sessClosed := make(chan struct{})
	var closeOnce sync.Once
	closeSession := func() {
		closeOnce.Do(func() {
			close(sessClosed)
			streamCancel()
			_ = rstr.Close()
			_ = qConn.CloseWithError(0, "closed")
			_ = qtr.Close()
			_ = udpConn.Close()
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

	// TX: Read packets from gVisor netstack -> prepend Context ID 0x00 -> SendDatagram
	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		pktBuf := make([]byte, mtu+128)
		bufs := [][]byte{pktBuf}
		sizes := make([]int, 1)
		for {
			n, rErr := tunDev.Read(bufs, sizes, 0)
			if rErr != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				dgram := make([]byte, 1+sizes[0])
				dgram[0] = 0x00
				copy(dgram[1:], pktBuf[:sizes[0]])
				if dErr := rstr.SendDatagram(dgram); dErr != nil {
					return
				}
			}
		}
	}()

	// RX: ReceiveDatagram -> strip Context ID 0x00 -> Write IP packet into gVisor netstack
	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		inBufs := make([][]byte, 1)
		for {
			dgram, dErr := rstr.ReceiveDatagram(streamCtx)
			if dErr != nil {
				return
			}
			if ipPkt, ok := stripMciDatagramContext(dgram); ok {
				inBufs[0] = ipPkt
				if _, wErr := tunDev.Write(inBufs, 0); wErr != nil {
					return
				}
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

	leg := &mciSwarmLeg{
		id:          legID,
		kind:        "masque",
		subProto:    "h3",
		ep:          rAddr.String(),
		net:         tnet,
		masqueClose: closeSession,
		createdAt:   time.Now(),
	}
	leg.lastSpeedBps.Store(192 * 1024)
	leg.touchHealthy()
	return leg, nil
}

func (e *Engine) dialMciMasqueLegWithDialer(
	ctx context.Context,
	id *mciMasqueIdentity,
	epAddr string,
	legID string,
	customDialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	mtuOverride int,
	extraClose func(),
) (*mciSwarmLeg, error) {
	if id == nil {
		return nil, errors.New("nil masque identity")
	}
	localAddr := id.localIPv4
	if !localAddr.IsValid() {
		localAddr = netip.MustParseAddr("172.16.0.2")
	}
	if mtuOverride <= 0 {
		mtuOverride = e.mciNetMTU()
	}

	tunDev, tnet, err := netstack.CreateNetTUN(
		[]netip.Addr{localAddr},
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		mtuOverride,
	)
	if err != nil {
		return nil, err
	}

	primarySni := resolveAetherMasqueSni(e.profile.Sni)
	baseTlsCfg := &tls.Config{
		Certificates:       []tls.Certificate{id.clientCert},
		ServerName:         primarySni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, id.serverPub)
		},
	}

	dialSingleTLS := func(dCtx context.Context, sni string, splitFrag bool) (net.Conn, net.Conn, error) {
		var rawConn net.Conn
		var dErr error
		if customDialFn != nil {
			rawConn, dErr = customDialFn(dCtx, "tcp", epAddr)
		} else {
			rawDialer := &net.Dialer{Timeout: 4200 * time.Millisecond}
			rawConn, dErr = rawDialer.DialContext(dCtx, "tcp", epAddr)
		}
		if dErr != nil {
			return nil, nil, dErr
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
			_ = tc.SetReadBuffer(512 * 1024)
			_ = tc.SetWriteBuffer(512 * 1024)
		}
		var baseConn net.Conn = rawConn
		if splitFrag && customDialFn == nil {
			baseConn = &mciFragmentingConn{
				Conn:           rawConn,
				fragMin:        32,
				fragMax:        64,
				maxFragWrites:  1,
				fragLimitBytes: 256,
				noDelay:        true,
			}
		}
		cfg := baseTlsCfg.Clone()
		cfg.ServerName = sni
		tConn := tls.Client(baseConn, cfg)
		if hErr := tConn.HandshakeContext(dCtx); hErr != nil {
			_ = rawConn.Close()
			return nil, nil, hErr
		}
		return tConn, rawConn, nil
	}

	var rawMu sync.Mutex
	var activeRaw net.Conn
	tr := &http2.Transport{
		DisableCompression: true,
		ReadIdleTimeout:    15 * time.Second,
		PingTimeout:        10 * time.Second,
		MaxHeaderListSize:  65536,
		DialTLSContext: func(dCtx context.Context, _ string, _ string, _ *tls.Config) (net.Conn, error) {
			tConn, rawConn, err := dialSingleTLS(dCtx, primarySni, false)
			if err != nil && customDialFn == nil && dCtx.Err() == nil {
				fbSni := primarySni
				if fbSni != fallbackMasqueSni {
					tConn, rawConn, err = dialSingleTLS(dCtx, fallbackMasqueSni, true)
				} else {
					tConn, rawConn, err = dialSingleTLS(dCtx, primarySni, true)
				}
			}
			if err != nil {
				return nil, err
			}
			rawMu.Lock()
			activeRaw = rawConn
			rawMu.Unlock()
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
			if extraClose != nil {
				extraClose()
			}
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

	// Coalescing TX pipeline: reader pulls packets from tunDev, batcher combines up to 32KB per H2 frame.
	outCh := make(chan []byte, 256)
	go func() {
		defer func() {
			_ = recover()
			close(outCh)
			closeSession()
		}()
		pktBuf := make([]byte, mtuOverride+128)
		bufs := [][]byte{pktBuf}
		sizes := make([]int, 1)
		for {
			n, rErr := tunDev.Read(bufs, sizes, 0)
			if rErr != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				cp := append([]byte(nil), pktBuf[:sizes[0]]...)
				select {
				case outCh <- cp:
				case <-sessClosed:
					return
				}
			}
		}
	}()

	go func() {
		defer func() {
			_ = recover()
			closeSession()
		}()
		batch := make([]byte, 0, masqueSendBatchSz)
		for {
			pkt, ok := <-outCh
			if !ok {
				return
			}
			batch = appendMciDatagramCapsule(batch[:0], pkt)
			for len(batch) < masqueSendBatchSz {
				select {
				case nextPkt, more := <-outCh:
					if !more {
						_, _ = pipe.Write(batch)
						return
					}
					batch = appendMciDatagramCapsule(batch, nextPkt)
				default:
					goto flushBatch
				}
			}
		flushBatch:
			if _, wErr := pipe.Write(batch); wErr != nil {
				return
			}
		}
	}()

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
				if capType == 0 {
					if ipPkt, valid := stripMciDatagramContext(payload); valid {
						inBufs[0] = ipPkt
						if _, wErr := tunDev.Write(inBufs, 0); wErr != nil {
							return
						}
					}
				}
				rem := len(recvBuf) - consumed
				copy(recvBuf[:rem], recvBuf[consumed:])
				recvBuf = recvBuf[:rem]
			}
			rn, rErr := rsp.Body.Read(tmp)
			if rn > 0 {
				if len(recvBuf)+rn > 256*1024 {
					recvBuf = recvBuf[:0]
				}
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

	leg := &mciSwarmLeg{
		id:          legID,
		kind:        "masque",
		subProto:    "h2",
		ep:          epAddr,
		net:         tnet,
		masqueClose: closeSession,
		createdAt:   time.Now(),
	}
	leg.lastSpeedBps.Store(128 * 1024)
	leg.touchHealthy()
	return leg, nil
}

func (e *Engine) buildAetherMaskDialList(id *mciMasqueIdentity, savedEp string) []string {
	var prefs []string
	if ep := normalizeAetherMaskEndpoint(e.profile.Endpoint); ep != "" {
		prefs = append(prefs, ep)
	}
	if sep := normalizeAetherMaskEndpoint(savedEp); sep != "" {
		prefs = append(prefs, sep)
	}
	orderedMasqueEps := buildMciMasqueCandidateList("", prefs...)
	seenM := make(map[string]bool, len(orderedMasqueEps)+len(id.endpoints))
	dialList := make([]string, 0, len(orderedMasqueEps)+len(id.endpoints))
	for _, ep := range orderedMasqueEps {
		if ep != "" && !seenM[ep] {
			seenM[ep] = true
			dialList = append(dialList, ep)
		}
	}
	if id != nil {
		for _, ep := range id.endpoints {
			if ep != "" && !seenM[ep] {
				seenM[ep] = true
				dialList = append(dialList, ep)
			}
		}
	}
	return dialList
}

// startMciWarpSession races diversified Cloudflare MASQUE H2 & WireGuard UDP endpoints concurrently
// from t=0 (supporting all 6 aether_proto modes and all 3 aether_transport modes) with zero Psiphon coupling.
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
	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)

	seen := make(map[string]bool, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints))
	wgCandidates := make([]string, 0, len(baseCandidates)+len(mciWarpExtraEndpoints)+len(defaultWarpFallbackEndpoints))
	addWg := func(raw string) {
		nep := normalizeAetherUdpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			wgCandidates = append(wgCandidates, nep)
		}
	}
	addWg(e.profile.Endpoint)
	addWg(savedEp)
	for _, c := range baseCandidates {
		addWg(c)
	}
	for _, ex := range mciWarpExtraEndpoints {
		addWg(ex)
	}
	for _, def := range defaultWarpFallbackEndpoints {
		addWg(def)
	}

	switch plan.Proto {
	case "warp-in-masque":
		e.activeTransport.Store("Aether Gool (WARP-in-MASQUE): تست همزمان ساب‌نت‌های کلودفلر...")
	case "warp-in-warp":
		e.activeTransport.Store("Aether Gool (WARP-in-WARP): برقراری تونل تو در تو...")
	case "masque-in-masque":
		e.activeTransport.Store("Aether Gool (MASQUE-in-MASQUE): برقراری دو لایه H2...")
	case "masque":
		if plan.PreferH3 && !plan.PreferH2 {
			e.activeTransport.Store("Aether MASQUE H3: تست همزمان ساب‌نت‌های تمیز کلودفلر...")
		} else if plan.PreferH2 && !plan.PreferH3 {
			e.activeTransport.Store("Aether MASQUE H2: تست همزمان ساب‌نت‌های تمیز کلودفلر...")
		} else {
			e.activeTransport.Store("Aether MASQUE H3/H2: تست همزمان ساب‌نت‌های کلودفلر...")
		}
	case "wireguard":
		e.activeTransport.Store("Aether WireGuard: اسکن همزمان پورت‌های تمیز UDP...")
	default:
		if plan.Transport == "h3" {
			e.activeTransport.Store("Aether (H3 QUIC-Mimicry): اسکن همزمان اندپوینت‌ها...")
		} else {
			e.activeTransport.Store("Aether: تست همزمان MASQUE H2/H3 و WireGuard روی ساب‌نت‌های کلودفلر...")
		}
	}

	masqueWinCh := make(chan *mciSwarmLeg, 1)
	masqueCtx, masqueCancel := context.WithCancel(context.Background())
	if !plan.AllowMasque {
		close(masqueWinCh)
	} else {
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
			if err != nil || id == nil {
				return
			}
			dialList := e.buildAetherMaskDialList(id, savedEp)
			if len(dialList) == 0 {
				return
			}

			for masqueRound := 0; e.running.Load() && masqueCtx.Err() == nil && time.Now().Before(deadline); masqueRound++ {
				if masqueRound > 0 {
					select {
					case <-masqueCtx.Done():
						return
					case <-e.stopCh:
						return
					case <-time.After(450 * time.Millisecond):
					}
				}
				for i := 0; i < len(dialList); i += 4 {
					if !e.running.Load() || masqueCtx.Err() != nil || !time.Now().Before(deadline) {
						break
					}
					end := i + 4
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
							outerLeg, dErr := e.dialMciMasqueAutoLeg(bCtx, id, epAddr, fmt.Sprintf("masque-r%d-p%d-%d", masqueRound, i+slot, time.Now().UnixNano()), plan)
							if dErr != nil || outerLeg == nil {
								return
							}

							finalLeg := outerLeg
							if plan.UseGoolWGOverM {
								innerEp := "162.159.192.1:2408"
								if len(wgCandidates) > 0 {
									innerEp = wgCandidates[(i+slot)%len(wgCandidates)]
								}
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								gLeg, gErr := e.dialGoolWgOverNetstack(
									gCtx,
									outerLeg.closeNow,
									outerLeg.net,
									epAddr,
									innerEp,
									privHex,
									peerHex,
									localAddr,
									reservedBytes,
									"wg",
								)
								gCancel()
								if gErr != nil || gLeg == nil {
									outerLeg.closeNow()
									return
								}
								finalLeg = gLeg
							} else if plan.UseMasqueInM {
								innerEp := dialList[(i+slot+1)%len(dialList)]
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								inLeg, gErr := e.dialMciMasqueLegWithDialer(
									gCtx,
									id,
									innerEp,
									fmt.Sprintf("masque2-r%d-p%d-%d", masqueRound, i+slot, time.Now().UnixNano()),
									outerLeg.net.DialContext,
									aetherInnerGoolMasqueMTU,
									outerLeg.closeNow,
								)
								gCancel()
								if gErr != nil || inLeg == nil {
									outerLeg.closeNow()
									return
								}
								inLeg.ep = epAddr + " -> " + innerEp
								finalLeg = inLeg
							}

							select {
							case gotCh <- finalLeg:
							default:
								finalLeg.closeNow()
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
	}

	wgWinCh := make(chan *mciSwarmLeg, 1)
	wgCtx, wgCancel := context.WithCancel(context.Background())
	if !plan.AllowWireGuard {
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

			// Zero artificial sleep! Race WireGuard concurrently from t=0 on diverse UDP endpoints.
			for wgRound := 0; e.running.Load() && wgCtx.Err() == nil && time.Now().Before(deadline); wgRound++ {
				if wgRound > 0 {
					select {
					case <-wgCtx.Done():
						return
					case <-e.stopCh:
						return
					case <-time.After(450 * time.Millisecond):
					}
				}
				for i := 0; i < len(wgCandidates); i += 4 {
					if !e.running.Load() || wgCtx.Err() != nil || !time.Now().Before(deadline) {
						break
					}
					end := i + 4
					if end > len(wgCandidates) {
						end = len(wgCandidates)
					}
					batch := wgCandidates[i:end]
					bCtx, bCancel := context.WithTimeout(wgCtx, 5500*time.Millisecond)
					gotCh := make(chan *mciSwarmLeg, len(batch))
					var bwg sync.WaitGroup
					for j, ep := range batch {
						bwg.Add(1)
						go func(epAddr string, slot int) {
							defer func() { _ = recover() }()
							defer bwg.Done()
							w, bps, err := e.probeMciWarpEndpointWithSpeed(
								bCtx,
								epAddr,
								privHex,
								peerHex,
								localAddr,
								reservedBytes,
								plan.SendQuicDecoys,
								false,
							)
							if err != nil || w == nil {
								return
							}
							var finalLeg *mciSwarmLeg
							if plan.UseGoolWGOverW {
								innerEp := wgCandidates[(i+slot+1)%len(wgCandidates)]
								gCtx, gCancel := context.WithTimeout(bCtx, 5*time.Second)
								gLeg, gErr := e.dialGoolWgOverNetstack(
									gCtx,
									func() { w.dev.Close() },
									w.net,
									w.ep,
									innerEp,
									privHex,
									peerHex,
									localAddr,
									reservedBytes,
									"wg",
								)
								gCancel()
								if gErr != nil || gLeg == nil {
									w.dev.Close()
									return
								}
								finalLeg = gLeg
							} else {
								finalLeg = &mciSwarmLeg{
									id:        fmt.Sprintf("wg-r%d-p%d-%d", wgRound, i+slot, time.Now().UnixNano()),
									kind:      "wg",
									ep:        w.ep,
									dev:       w.dev,
									net:       w.net,
									createdAt: time.Now(),
								}
								if bps > 0 {
									finalLeg.lastSpeedBps.Store(bps)
								}
								finalLeg.touchHealthy()
							}
							select {
							case gotCh <- finalLeg:
							default:
								finalLeg.closeNow()
							}
						}(ep, j)
					}
					go func() {
						defer func() { _ = recover() }()
						bwg.Wait()
						close(gotCh)
					}()
					wLeg := <-gotCh
					bCancel()
					if wLeg != nil {
						go func() {
							defer func() { _ = recover() }()
							for extra := range gotCh {
								if extra != nil {
									extra.closeNow()
								}
							}
						}()
						select {
						case wgWinCh <- wLeg:
							sent = true
						default:
							wLeg.closeNow()
						}
						return
					}
				}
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

	var mWinCh <-chan *mciSwarmLeg = masqueWinCh
	var wWinCh <-chan *mciSwarmLeg = wgWinCh
	for e.running.Load() && time.Now().Before(deadline) {
		if mWinCh == nil && wWinCh == nil {
			break
		}
		remTimer := time.NewTimer(time.Until(deadline))
		select {
		case <-e.stopCh:
			remTimer.Stop()
			return
		case mLeg, ok := <-mWinCh:
			remTimer.Stop()
			if !ok {
				mWinCh = nil
				continue
			}
			if mLeg != nil {
				masqueWon = true
				wgWon = true
				e.addMciSwarmLeg(mLeg)
				if wWinCh != nil && !plan.UseGoolWGOverM && !plan.UseMasqueInM {
					go func() {
						defer func() { _ = recover() }()
						defer wgCancel()
						select {
						case extraWg, okW := <-wWinCh:
							if okW && extraWg != nil {
								e.addMciSwarmLeg(extraWg)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					wgCancel()
				}
				go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, wgCandidates)
				return
			}
		case wLeg, ok := <-wWinCh:
			remTimer.Stop()
			if !ok {
				wWinCh = nil
				continue
			}
			if wLeg != nil {
				wgWon = true
				masqueWon = true
				e.addMciSwarmLeg(wLeg)
				if mWinCh != nil && !plan.UseGoolWGOverW {
					go func() {
						defer func() { _ = recover() }()
						defer masqueCancel()
						select {
						case extraMasque, ok2 := <-mWinCh:
							if ok2 && extraMasque != nil {
								e.addMciSwarmLeg(extraMasque)
							}
						case <-time.After(5 * time.Second):
						case <-e.stopCh:
						}
					}()
				} else {
					masqueCancel()
				}
				go e.mciSwarmSupervisor(privHex, peerHex, localAddr, reservedBytes, wgCandidates)
				return
			}
		case <-remTimer.C:
			mWinCh = nil
			wWinCh = nil
		}
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Aether تا %d ثانیه برقرار نشد؛ لطفاً اینترنت یا حالت انتقال (H2/H3) را بررسی کرده و دوباره تلاش کنید.", e.timeoutSec)
		e.markFailed(failMsg, "اتصال Aether ناموفق")
	}
}

func (e *Engine) probeLegHealth(leg *mciSwarmLeg, timeout time.Duration, deepSpeed bool) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := probeMciHTTPData(ctx, leg.net); err != nil {
		return 0, err
	}
	if deepSpeed {
		return probeMciNetstackSpeed(ctx, leg.net, mciProbeTargetBytes, mciMinSustainedBps)
	}
	return leg.lastSpeedBps.Load(), nil
}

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

	plan := resolveAetherPlan(e.profile.Regime, e.profile.AetherProto, e.profile.AetherTransport)
	// Single nested Gool channels skip raw MASQUE warmup unless base proto is MASQUE
	allowMasquePool := plan.AllowMasque && !plan.UseGoolWGOverM && !plan.UseMasqueInM
	targetMasqueLegs := 3
	if plan.Regime == "extreme" || plan.Regime == "blackout" {
		targetMasqueLegs = 4
	}
	masqueCursor := 1
	ensureMasqueCapacity := func() {
		if !allowMasquePool || !e.running.Load() {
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
			leg, dErr := e.dialMciMasqueAutoLeg(dCtx, id, ep, fmt.Sprintf("masque-ch-%d", time.Now().UnixNano()), plan)
			dCancel()
			if dErr == nil && leg != nil {
				e.addMciSwarmLeg(leg)
				added++
			}
		}
	}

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

		legs := e.snapshotMciLegs()
		healthyCount := 0
		nowNano := time.Now().UnixNano()
		for _, leg := range legs {
			if leg.retired.Load() {
				continue
			}
			if shouldSkipActiveProbe(leg, isStallWakeup, nowNano) {
				leg.consecutiveFails.Store(0)
				healthyCount++
				continue
			}
			spd, err := e.probeLegHealth(leg, 5*time.Second, true)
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
			spd2, err2 := e.probeLegHealth(leg, 5*time.Second, true)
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

			recovered := false
			if allowMasquePool {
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
						newLeg, dErr := e.dialMciMasqueAutoLeg(dCtx, id, ep, fmt.Sprintf("masque-rot-%d", time.Now().UnixNano()), plan)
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
			}

			if !recovered && plan.AllowWireGuard {
				for tried := 0; tried < 3 && len(candidates) > 0 && e.running.Load(); tried++ {
					ep := candidates[candCursor%len(candidates)]
					candCursor++
					pCtx, pCancel := context.WithTimeout(context.Background(), 5200*time.Millisecond)
					win, newBps, pErr := e.probeMciWarpEndpointWithSpeed(pCtx, ep, privHex, peerHex, localAddr, reservedBytes, plan.SendQuicDecoys, true)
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
			}
		}

		if healthyCount > 0 {
			e.refreshMciConnectedBanner()
			continue
		}

		if e.running.Load() {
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
					"مسیر Aether قطع شد؛ لطفاً اینترنت را بررسی کرده و دوباره متصل شوید.",
					"قطع مسیر Aether",
				)
				return
			}
		}
	}
}

func (e *Engine) resolveMciFastDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	resCh := make(chan []byte, 2)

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
	return ScanWarpEndpointsDeepJSON(privB64, peerPubB64, false)
}

func probeMasqueTlsLatencyMs(ctx context.Context, ep string) (int64, bool) {
	normEp := normalizeAetherMaskEndpoint(ep)
	if normEp == "" {
		return 0, false
	}
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	t0 := time.Now()
	raw, err := d.DialContext(ctx, "tcp", normEp)
	if err != nil {
		return 0, false
	}
	tConn := tls.Client(raw, &tls.Config{
		ServerName:         defaultMasqueSni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyMasquePeerSpki(rawCerts, nil)
		},
	})
	hErr := tConn.HandshakeContext(ctx)
	_ = tConn.Close()
	if hErr != nil {
		return 0, false
	}
	ms := time.Since(t0).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

// ScanWarpEndpointsDeepJSON probes both Cloudflare MASQUE (TLS/SPKI-pinned) and WireGuard UDP
// endpoints concurrently and returns strictly verified results sorted by real latency.
func ScanWarpEndpointsDeepJSON(privB64, peerPubB64 string, deepScan bool) string {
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
			Error:     "کلید خصوصی Aether نامعتبر است",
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
			Error:     "کلید عمومی سرور Aether نامعتبر است",
		})
	}

	privHex := hex.EncodeToString(privRaw)
	peerHex := hex.EncodeToString(peerRaw)
	localAddr := netip.MustParseAddr("172.16.0.2")

	// Build MASQUE H2/H3 TLS candidate list + WireGuard UDP candidate list
	masqueSeen := make(map[string]bool, 32)
	masqueCandidates := make([]string, 0, 32)
	addMasque := func(raw string) {
		norm := normalizeAetherMaskEndpoint(raw)
		if norm != "" && !masqueSeen[norm] {
			masqueSeen[norm] = true
			masqueCandidates = append(masqueCandidates, norm)
		}
	}
	for _, ep := range mciMasqueEndpoints {
		addMasque(ep)
	}
	if deepScan {
		for _, sub := range mciMasqueSubnets {
			addMasque(net.JoinHostPort(sub, "443"))
			addMasque(net.JoinHostPort(sub, "8443"))
		}
	}

	capHint := len(defaultWarpFallbackEndpoints) + len(mciWarpExtraEndpoints)
	if deepScan {
		capHint += len(warpDeepScanExtraEndpoints)
	}
	wgCandidates := make([]string, 0, capHint)
	seen := make(map[string]bool, capHint)
	addCand := func(raw string) {
		nep := normalizeAetherUdpEndpoint(raw)
		if nep != "" && !seen[nep] {
			seen[nep] = true
			wgCandidates = append(wgCandidates, nep)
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
	workers := 8
	if deepScan {
		budget = 11 * time.Second
		workers = 12
	}
	scanCtx, scanCancel := context.WithTimeout(context.Background(), budget)
	defer scanCancel()

	tmpEng := &Engine{
		profile: ClientProfile{
			Mode:   "aether",
			Regime: "masque",
		},
	}

	var mu sync.Mutex
	results := make([]WarpScannedEndpoint, 0, len(masqueCandidates)+len(wgCandidates))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	// 1. Scan MASQUE TLS/SPKI-pinned endpoints (highest success rate on MCI / blocked UDP)
	for _, ep := range masqueCandidates {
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

			epCtx, epCancel := context.WithTimeout(scanCtx, 2800*time.Millisecond)
			ms, ok := probeMasqueTlsLatencyMs(epCtx, candidate)
			epCancel()
			if ok {
				mu.Lock()
				results = append(results, WarpScannedEndpoint{
					Endpoint:  candidate,
					LatencyMs: ms,
					Ok:        true,
				})
				mu.Unlock()
			}
		}(ep)
	}

	// 2. Scan WireGuard UDP endpoints with genuine Noise handshake + netstack TLS verification
	for _, ep := range wgCandidates {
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

			epCtx, epCancel := context.WithTimeout(scanCtx, 3200*time.Millisecond)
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

	sort.Slice(results, func(i, j int) bool {
		return results[i].LatencyMs < results[j].LatencyMs
	})

	if len(results) == 0 {
		return encodeScan(warpScanResponse{
			Ok:        false,
			Endpoints: []WarpScannedEndpoint{},
			Error:     "هیچ اندپوینت Aether پاسخ نداد",
		})
	}
	return encodeScan(warpScanResponse{
		Ok:        true,
		Endpoints: results,
		Best:      results[0].Endpoint,
		Error:     "",
	})
}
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
	"os"
	"path/filepath"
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
	"golang.org/x/crypto/ssh"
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
	PsiphonCdnProto    string   \`json:"psiphon_cdn_proto"\`
	PsiphonRegion      string   \`json:"psiphon_region"\`
	PsiphonCdnHost     string   \`json:"psiphon_cdn_host"\`
	PsiphonCdnProvider string   \`json:"psiphon_cdn_provider"\`
	PsiphonCdnEdgeIps  string   \`json:"psiphon_cdn_edge_ips"\`
	PsiphonSshUser     string   \`json:"psiphon_ssh_user"\`
	PsiphonSshPass     string   \`json:"psiphon_ssh_pass"\`
	PsiphonDataDir     string   \`json:"psiphon_data_dir"\`
	PsiphonBeastMode   *bool    \`json:"psiphon_beast_mode"\`
	PsiphonDeepScan    bool     \`json:"psiphon_deep_scan"\`
	PsiphonViaAether   *bool    \`json:"psiphon_via_aether"\`
	WarpDeepScan       bool     \`json:"warp_deep_scan"\`
	AetherProto        string   \`json:"aether_proto"\`
	AetherTransport    string   \`json:"aether_transport"\`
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

func (p ClientProfile) isPsiphonViaAether() bool {
	if p.PsiphonViaAether == nil {
		return true
	}
	return *p.PsiphonViaAether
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
	mciSwarmMu         sync.Mutex
	mciLegs            []*mciSwarmLeg
	mciRR              atomic.Uint64
	mciDialTracker     *mciDialGuard
	mciStallSig        chan struct{}
	sshClient          *ssh.Client
	psiphonCancel      context.CancelFunc
	psiphonBridgeLn    net.Listener
	psiphonBridgeSrv   *psiphonSocksBridge
	psiphonSocksAddr   string
	psiphonDialTracker *mciDialGuard
	psiphonDone        chan struct{}
	psiphonTempDir     string
	isChildUpstream    bool
	aetherUpstream     *Engine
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

	activeMu.Lock()
	activeEngine = eng
	activeMu.Unlock()

	clearActiveOnErr := func() {
		activeMu.Lock()
		if activeEngine == eng {
			activeEngine = nil
		}
		activeMu.Unlock()
	}

	isXrayMode := prof.Mode == "xray" || prof.Mode == "vless" || prof.Mode == "vmess" || prof.Mode == "trojan" || prof.Mode == "ss" || prof.Mode == "wireguard" || prof.Mode == "socks" || prof.Mode == "http"
	if isXrayMode {
		if strings.TrimSpace(prof.XrayConfigJSON) == "" {
			clearActiveOnErr()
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
			clearActiveOnErr()
			eng.markFailed("خطای پیکربندی Xray: "+loadErr.Error(), "خطای پیکربندی V2Ray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray config error: %w", loadErr)
		}
		xsrv, newErr := xraycore.New(xcfg)
		if newErr != nil {
			clearActiveOnErr()
			eng.markFailed("خطای ساخت هسته Xray: "+newErr.Error(), "خطای ساخت هسته Xray")
			eng.closeSessionTunFile()
			return fmt.Errorf("xray init error: %w", newErr)
		}
		if startErr := xsrv.Start(); startErr != nil {
			_ = xsrv.Close()
			clearActiveOnErr()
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
				clearActiveOnErr()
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
	for _, rawLine := range strings.Split(body, "\\n") {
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
	if _, wErr := io.WriteString(tConn, "GET /cdn-cgi/trace HTTP/1.1\\r\\nHost: 1.1.1.1\\r\\nUser-Agent: RAMVPN\\r\\nConnection: close\\r\\n\\r\\n"); wErr != nil {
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
	if !e.isChildUpstream {
		e.triggerCountryProbeAsync()
	}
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

// mapPsiphonRegimeToAether maps Psiphon regime names cleanly to valid Aether regimes without modifying aether_engine.go.
func mapPsiphonRegimeToAether(regime string, warpDeepScan bool) string {
	r := strings.ToLower(strings.TrimSpace(regime))
	switch r {
	case "normal", "severe", "blackout":
		return r
	default:
		if warpDeepScan {
			return "severe"
		}
		return "auto"
	}
}

// startAetherUpstreamForPsiphon launches a completely isolated child Aether Engine on 127.0.0.1:0
// using existing Aether MASQUE/WireGuard transport logic untouched, returning its ready SOCKS5 AddrPort.
func (e *Engine) startAetherUpstreamForPsiphon(deadline time.Time) (netip.AddrPort, *Engine, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, nil, fmt.Errorf("aether local listener failed: %w", err)
	}
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return netip.AddrPort{}, nil, err
	}

	childTimeout := int(time.Until(deadline).Seconds())
	if childTimeout < 20 {
		childTimeout = 20
	}
	if childTimeout > 180 {
		childTimeout = 180
	}

	childProf := e.profile
	childProf.Mode = "aether"
	childProf.Regime = mapPsiphonRegimeToAether(e.profile.Regime, e.profile.WarpDeepScan)
	childProf.LocalSocksAddr = ap.String()
	childProf.DomesticSuffixes = nil
	if childProf.WarpJunkCount < 0 || childProf.WarpJunkCount > 12 {
		childProf.WarpJunkCount = 4
	}

	child := &Engine{
		profile:            childProf,
		timeoutSec:         childTimeout,
		aead:               e.aead,
		httpClient:         e.httpClient,
		listener:           ln,
		isChildUpstream:    true,
		stopCh:             make(chan struct{}),
		mciDialTracker:     newMciDialGuard(),
		psiphonDialTracker: newMciDialGuard(),
		mciStallSig:        make(chan struct{}, 8),
	}
	child.tunFd.Store(-1)
	child.activeWarpEP.Store("")
	child.activeCountry.Store("")
	child.lastError.Store("")
	child.connectState.Store("connecting")
	child.activeTransport.Store("در حال آماده‌سازی هسته Aether...")
	child.running.Store(true)

	e.mu.Lock()
	if !e.running.Load() {
		e.mu.Unlock()
		child.Stop()
		return netip.AddrPort{}, nil, errors.New("parent engine stopped")
	}
	oldUpstream := e.aetherUpstream
	e.aetherUpstream = child
	e.mu.Unlock()
	if oldUpstream != nil {
		oldUpstream.Stop()
	}

	e.activeTransport.Store("مرحله ۱/۲ (Aether ← Psiphon): در حال اتصال اولیه به هسته Aether...")
	go child.serveSocksLoop()
	go child.startWarpSession()

	for e.running.Load() && time.Now().Before(deadline) {
		cState, _ := child.connectState.Load().(string)
		if cState == "connected" && child.warpReady.Load() {
			return ap, child, nil
		}
		if cState == "failed" {
			errTxt, _ := child.lastError.Load().(string)
			if errTxt == "" {
				errTxt = "Aether نتوانست به کلودفلر متصل شود"
			}
			e.mu.Lock()
			if e.aetherUpstream == child {
				e.aetherUpstream = nil
			}
			e.mu.Unlock()
			child.Stop()
			return netip.AddrPort{}, nil, errors.New(errTxt)
		}
		if tr, _ := child.activeTransport.Load().(string); strings.TrimSpace(tr) != "" {
			e.activeTransport.Store("مرحله ۱/۲ (Aether): " + tr)
		}
		select {
		case <-e.stopCh:
			e.mu.Lock()
			if e.aetherUpstream == child {
				e.aetherUpstream = nil
			}
			e.mu.Unlock()
			child.Stop()
			return netip.AddrPort{}, nil, errors.New("اتصال توسط کاربر لغو شد")
		case <-time.After(220 * time.Millisecond):
		}
	}

	e.mu.Lock()
	if e.aetherUpstream == child {
		e.aetherUpstream = nil
	}
	e.mu.Unlock()
	child.Stop()
	return netip.AddrPort{}, nil, fmt.Errorf("تایم‌اوت مرحله اول Aether پس از %d ثانیه", childTimeout)
}

// startPsiphonSession connects Psiphon using direct standalone paths OR (when psiphon_via_aether is ON)
// connects to Aether first and tunnels Psiphon through the live Aether SOCKS5 leg.
func (e *Engine) startPsiphonSession() {
	defer func() { _ = recover() }()
	deadline := time.Now().Add(time.Duration(e.timeoutSec) * time.Second)
	mode := strings.ToLower(strings.TrimSpace(e.profile.PsiphonMode))
	if mode == "" {
		mode = "auto"
	}
	viaAether := e.profile.isPsiphonViaAether()
	if viaAether {
		if strings.EqualFold(e.profile.Regime, "auto") || strings.EqualFold(e.profile.Regime, "standard") {
			e.profile.Regime = "hyper"
		}
	} else {
		if strings.EqualFold(e.profile.Regime, "auto") {
			e.activeTransport.Store("Psiphon (Auto): سنجش پینگ Fastly/Akamai و انتخاب سریع‌ترین حالت شبکه...")
			resolved := e.resolveAutoPsiphonRegime()
			e.profile.Regime = resolved
		} else if strings.EqualFold(e.profile.Regime, "standard") {
			e.profile.Regime = "hyper"
		}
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

	var viaAetherAddr netip.AddrPort
	if viaAether {
		ap, _, aErr := e.startAetherUpstreamForPsiphon(deadline)
		if aErr != nil {
			if e.running.Load() {
				e.markFailed(
					"اتصال مرحله اول (Aether) برقرار نشد: "+aErr.Error()+" (می‌توانید در بخش کانفیگ Psiphon گزینه Aether to Psiphon را خاموش کنید)",
					"خطای مرحله اول Aether",
				)
			}
			return
		}
		viaAetherAddr = ap
		e.activeTransport.Store("مرحله ۲/۲: Aether متصل شد · در حال اتصال Psiphon از طریق Aether...")
	} else {
		e.activeTransport.Store(fmt.Sprintf("Psiphon (%s/%s/%s): آماده‌سازی هسته ضد فیلتر...", mode, e.profile.Regime, cdnProvider))
	}

	// Path 1: Built-in Free Psiphon Engine (or chained Aether <- Psiphon when viaAether is enabled)
	var label string
	switch mode {
	case "cdn-fronting":
		label = "CDN-Fronting"
		if !viaAether {
			e.activeTransport.Store(fmt.Sprintf("Psiphon CDN Fronting (%s): اسکن IPهای تمیز CloudFront/Fastly/CF...", cdnProvider))
		}
	case "conduit":
		label = "Conduit"
		if !viaAether {
			e.activeTransport.Store("Psiphon Conduit: تست رله اشتراکی + چندمسیره...")
		}
	case "turbo-steady":
		label = "Turbo-Steady"
		if !viaAether {
			e.activeTransport.Store(fmt.Sprintf("Psiphon توربو ضدافت (%s): راه‌اندازی ۴ تونل همزمان + چرخش لبه ضدتراتل...", strings.ToUpper(directProto)))
		}
	case "direct":
		label = "Direct"
		if !viaAether {
			e.activeTransport.Store(fmt.Sprintf("Psiphon مستقیم (%s · بدون CDN): آماده‌سازی اتصال مستقیم...", strings.ToUpper(directProto)))
		}
	default:
		label = "Auto"
	}

	userEdges := parsePsiphonEdgeIPs(e.profile.PsiphonCdnEdgeIps)
	e.establishPsiphonFreeBackboneWithChain(deadline, label, mode, directProto, cdnProvider, cdnHost, userEdges, viaAether, viaAetherAddr)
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
		probeReq := "POST / HTTP/1.1\\r\\nHost: nonink-sectrojan-shat.psiphon3.com\\r\\nContent-Type: application/octet-stream\\r\\nContent-Length: 0\\r\\nUser-Agent: Mozilla/5.0\\r\\nConnection: close\\r\\n\\r\\n"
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
	_, wErr := io.WriteString(tConn, fmt.Sprintf("POST / HTTP/1.1\\r\\nHost: %s\\r\\nContent-Type: application/octet-stream\\r\\nContent-Length: 0\\r\\nUser-Agent: Mozilla/5.0\\r\\nConnection: close\\r\\n\\r\\n", testHost))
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
			return \`{"ok":false,"endpoints":[],"error":"marshal error"}\`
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
				time.Sleep(250 * time.Microsecond)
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
	Mode           string \`json:"mode"\`
	DirectProto    string \`json:"direct_proto"\`
	CdnProto       string \`json:"cdn_proto"\`
	TunnelProtocol string \`json:"tunnel_protocol"\`
	CdnProvider    string \`json:"cdn_provider"\`
	CdnHost        string \`json:"cdn_host"\`
	EdgeEndpoint   string \`json:"edge_endpoint"\`
	ServerRegion   string \`json:"server_region"\`
	RouteLabel     string \`json:"route_label"\`
	ViaAether      bool   \`json:"via_aether"\`
	SavedAtUnix    int64  \`json:"saved_at_unix"\`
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

func isPsiphonLastGoodCompatible(mode, directProto, cdnProvider, cdnProto, cdnHost, preferredRegion string, cfg psiphonLastGoodConfig) bool {
	return isPsiphonLastGoodCompatibleWithChain(mode, directProto, cdnProvider, cdnProto, cdnHost, preferredRegion, false, cfg)
}

func isPsiphonLastGoodCompatibleWithChain(mode, directProto, cdnProvider, cdnProto, cdnHost, preferredRegion string, viaAether bool, cfg psiphonLastGoodConfig) bool {
	if cfg.ViaAether != viaAether {
		return false
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	cm := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cm == "" {
		return false
	}
	// Never lock future Auto connections into slow throttled CDN fronting; Auto should always retry fast direct routes first.
	if !viaAether && m == "auto" && (cm == "cdn-fronting" || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(cfg.TunnelProtocol)), "FRONTED-")) {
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
	if m == "cdn-fronting" {
		cp := strings.ToLower(strings.TrimSpace(cdnProvider))
		ccp := strings.ToLower(strings.TrimSpace(cfg.CdnProvider))
		if cp != "" && cp != "auto" && ccp != "" && cp != ccp {
			return false
		}
		cpr := strings.ToUpper(strings.TrimSpace(cdnProto))
		ccpr := strings.ToUpper(strings.TrimSpace(cfg.CdnProto))
		if cpr != "" && cpr != "AUTO" && ccpr != "" && cpr != ccpr {
			return false
		}
		ch := strings.ToLower(strings.TrimSpace(cdnHost))
		cch := strings.ToLower(strings.TrimSpace(cfg.CdnHost))
		if ch != "" && cch != "" && ch != cch {
			return false
		}
	}
	reqReg := strings.ToUpper(strings.TrimSpace(preferredRegion))
	cfgReg := strings.ToUpper(strings.TrimSpace(cfg.ServerRegion))
	if reqReg != "" && reqReg != "AUTO" && cfgReg != "" && reqReg != cfgReg {
		return false
	}
	return cfg.EdgeEndpoint != "" || cfg.TunnelProtocol != "" || cfg.RouteLabel != ""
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

func (e *Engine) establishPsiphonFreeBackbone(
	deadline time.Time,
	modeLabel string,
	mode string,
	directProto string,
	cdnProvider string,
	cdnHost string,
	userEdges []string,
) {
	e.establishPsiphonFreeBackboneWithChain(deadline, modeLabel, mode, directProto, cdnProvider, cdnHost, userEdges, false, netip.AddrPort{})
}

func (e *Engine) establishPsiphonFreeBackboneWithChain(
	deadline time.Time,
	modeLabel string,
	mode string,
	directProto string,
	cdnProvider string,
	cdnHost string,
	userEdges []string,
	viaAether bool,
	viaAetherAddr netip.AddrPort,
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

	var bridge *psiphonSocksBridge
	var bridgeAddrPort netip.AddrPort
	if viaAether {
		bridgeAddrPort = viaAetherAddr
	} else {
		var bridgeLn net.Listener
		var bErr error
		bridge, bridgeLn, bridgeAddrPort, bErr = startPsiphonSocks5Bridge(e.profile.Regime, e.psiphonDialTracker, "", e.stopCh)
		if bErr != nil {
			if e.running.Load() {
				e.markFailed("خطا در آماده‌سازی پل ارتباطی Psiphon: "+bErr.Error(), "خطای Psiphon")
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
	}

	closeBridgeConns := func() {
		if bridge != nil {
			bridge.closeAllConns()
		}
	}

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

	runControllerPass := func(
		passAttempt int,
		passDeadline time.Time,
		passMode string,
		passDirectProto string,
		passCdnProto string,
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

		if bridge != nil {
			bridge.resetWin()
			bridge.attempt.Store(int32(passAttempt))
			bridge.strictWebPorts.Store(passMode == "cdn-fronting")
		}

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
			err := runDirectPsiphonControllerWithChainOptions(
				pCtx,
				bridgeAddrPort,
				baseDir,
				ap,
				cCode,
				passMode,
				passDirectProto,
				passCdnProto,
				passHintProto,
				strictHint,
				viaAether,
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
									if viaAether {
										e.activeTransport.Store(fmt.Sprintf("Aether ← Psiphon متصل (%s · %s)", tp, regUpper))
									} else {
										e.activeTransport.Store(fmt.Sprintf("Psiphon متصل (%s · %s)", tp, regUpper))
									}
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
		exitedEarly := false
		connectedViaNotice := false
		connectedProtoName := passDesc
		var errMsg string

		buildSavedConfig := func() psiphonLastGoodConfig {
			var win psiphonBridgeWinDetails
			var routeLbl string
			if bridge != nil {
				win = bridge.snapshotWin()
				routeLbl = win.RouteLabel
				if routeLbl == "" {
					routeLbl = bridge.lastRouteLabel()
				}
			} else if viaAether {
				routeLbl = "Aether ← Psiphon"
			}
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
			return psiphonLastGoodConfig{
				Mode:           passMode,
				DirectProto:    passDirectProto,
				CdnProto:       passCdnProto,
				TunnelProtocol: tpRaw,
				CdnProvider:    effProv,
				CdnHost:        effHost,
				EdgeEndpoint:   win.EdgeEndpoint,
				ServerRegion:   srvReg,
				RouteLabel:     routeLbl,
				ViaAether:      viaAether,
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
			select {
			case <-e.stopCh:
				pCancel()
				closeBridgeConns()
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
			case <-time.After(250 * time.Millisecond):
			}
			if exitedEarly {
				break
			}

			// Confirm connected ONLY after genuine Tunnels > 0 notice and live local SOCKS5 accept
			if connectedViaNotice {
				if lnTest, dErr := net.DialTimeout("tcp", psiphonAddrStr, 1200*time.Millisecond); dErr == nil {
					_ = lnTest.Close()
					e.mu.Lock()
					if !e.running.Load() {
						e.mu.Unlock()
						pCancel()
						closeBridgeConns()
						select {
						case <-attemptDone:
						case <-time.After(1200 * time.Millisecond):
						}
						return nil, false, ""
					}
					e.psiphonSocksAddr = psiphonAddrStr
					e.mu.Unlock()
					e.psiphonReady.Store(true)
					routeInfo := ""
					if bridge != nil {
						routeInfo = bridge.lastRouteLabel()
					}
					srvReg, _ := connectedRegion.Load().(string)
					bannerParts := []string{connectedProtoName}
					if srvReg != "" {
						bannerParts = append(bannerParts, srvReg)
					}
					if routeInfo != "" {
						bannerParts = append(bannerParts, routeInfo)
					}
					prefix := "Psiphon متصل"
					if viaAether {
						prefix = "Aether ← Psiphon متصل"
					}
					h := markPassConnected(fmt.Sprintf("%s (%s)", prefix, strings.Join(bannerParts, " · ")))
					return h, true, ""
				}
			}
		}

		// Failed or timed out -> cancel cleanly and wait for CloseDataStore before next pass
		pCancel()
		closeBridgeConns()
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

	cdnProto := strings.ToUpper(strings.TrimSpace(e.profile.PsiphonCdnProto))
	if cdnProto == "" {
		cdnProto = "auto"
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

		if viaAether {
			e.mu.Lock()
			upEng := e.aetherUpstream
			e.mu.Unlock()
			needUp := upEng == nil || !upEng.running.Load() || !upEng.warpReady.Load() || upEng.connectState.Load() == "failed"
			if needUp {
				ap, _, aErr := e.startAetherUpstreamForPsiphon(activeDeadline)
				if aErr != nil {
					lastErrMsg = aErr.Error()
					break
				}
				bridgeAddrPort = ap
			}
		}

		// Phase 0: Save-and-Retry-First (strictly validates mode, chain state, CDN proto/host/provider, and requested region)
		if tryLastGoodPhase0 {
			tryLastGoodPhase0 = false
			if hasPrevLastGood && isPsiphonLastGoodCompatibleWithChain(mode, directProto, cdnProvider, cdnProto, cdnHost, e.profile.PsiphonRegion, viaAether, prevLastGood) && e.running.Load() && time.Until(activeDeadline) > 8*time.Second {
				lgMode := prevLastGood.Mode
				if lgMode == "" {
					lgMode = mode
				}
				lgDirectProto := prevLastGood.DirectProto
				if lgDirectProto == "" {
					lgDirectProto = directProto
				}
				lgCdnProto := prevLastGood.CdnProto
				if lgCdnProto == "" {
					lgCdnProto = cdnProto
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
				if !viaAether && lgMode != "direct" && prevLastGood.EdgeEndpoint != "" {
					e.activeTransport.Store(fmt.Sprintf("Psiphon: تست اول آخرین اتصال موفق (%s)...", prevLastGood.EdgeEndpoint))
					edgeReachable = probePsiphonSavedEdgeReachable(prevLastGood.EdgeEndpoint, lgCdnHost, 1600*time.Millisecond)
				}
				if edgeReachable {
					if bridge != nil {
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
					if !viaAether && prevLastGood.EdgeEndpoint != "" {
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
						lgCdnProto,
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
					if bridge != nil {
						bridge.setPreferredEdge("", false)
						bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
					}
					if viaAether {
						e.activeTransport.Store("مرحله ۲/۲ (Aether ← Psiphon): تست همزمان سرورهای Psiphon...")
					} else {
						e.activeTransport.Store("Psiphon: ورود به تست همزمان همه سرورها...")
					}
				}
			}
		}

		// CDN edge scanner runs when cdn-fronting or turbo-steady is selected (skipped when tunneling via Aether)
		ensureCdnScanned := func() {
			if viaAether || preScanned || bridge == nil || !e.running.Load() || time.Until(activeDeadline) <= 8*time.Second {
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

		if !viaAether && activeHandle == nil && (mode == "cdn-fronting" || mode == "turbo-steady") {
			ensureCdnScanned()
		}

		// Native Official-App Pass: unconstrained single concurrent pass across all servers/PoPs (~15s connect)
		if activeHandle == nil && e.running.Load() && time.Until(activeDeadline) > 3*time.Second {
			if bridge != nil {
				bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
			}
			country := preferredCountry
			countryLabel := country
			if countryLabel == "" {
				countryLabel = "Auto"
			}
			stageDesc := fmt.Sprintf("Auto · %s · %s", workerTag, countryLabel)
			switch mode {
			case "cdn-fronting":
				stageDesc = fmt.Sprintf("CDN Fronting (%s · %s · %s)", cdnProvider, cdnProto, countryLabel)
			case "turbo-steady":
				stageDesc = fmt.Sprintf("توربو ضدافت 4T (%s · %s)", workerTag, countryLabel)
			case "direct":
				stageDesc = fmt.Sprintf("Direct %s (%s · %s)", strings.ToUpper(directProto), workerTag, countryLabel)
			case "conduit":
				stageDesc = fmt.Sprintf("Conduit (%s · %s)", workerTag, countryLabel)
			}

			remTotal := time.Until(activeDeadline)
			passPrefix := fmt.Sprintf("Psiphon (%s)", modeLabel)
			if viaAether {
				passPrefix = fmt.Sprintf("مرحله ۲/۲ (Aether ← Psiphon %s)", modeLabel)
			}
			h, ok, errStr := runControllerPass(
				1,
				activeDeadline,
				mode,
				directProto,
				cdnProto,
				cdnProvider,
				cdnHost,
				country,
				"",
				false,
				remTotal,
				fmt.Sprintf("%s: %s...", passPrefix, stageDesc),
			)
			if ok && h != nil {
				activeHandle = h
			} else if errStr != "" {
				lastErrMsg = errStr
			}
		}

		if activeHandle == nil {
			break
		}

		// Post-connect monitor: saves last_good after 15s and only switches when the Psiphon tunnel (or child Aether) genuinely exits
		stabilized := false
		shouldSwitch := false

		e.triggerCountryProbeAsync()

		ticker := time.NewTicker(1500 * time.Millisecond)
		for e.running.Load() {
			select {
			case <-e.stopCh:
				ticker.Stop()
				activeHandle.cancel()
				closeBridgeConns()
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
				if viaAether {
					e.mu.Lock()
					upEng := e.aetherUpstream
					e.mu.Unlock()
					if upEng == nil || !upEng.running.Load() || upEng.connectState.Load() == "failed" {
						lastErrMsg = "مسیر مرحله اول Aether قطع شد"
						shouldSwitch = true
						break
					}
				}
				elapsed := now.Sub(activeHandle.connectedAt)
				if !stabilized && elapsed >= 15*time.Second {
					stabilized = true
					latest := activeHandle.savedConfig
					if curReg, _ := e.activeCountry.Load().(string); len(curReg) == 2 {
						latest.ServerRegion = curReg
					}
					if bridge != nil {
						if win := bridge.snapshotWin(); win.EdgeEndpoint != "" {
							latest.EdgeEndpoint = win.EdgeEndpoint
							if win.RouteLabel != "" {
								latest.RouteLabel = win.RouteLabel
							}
						}
					}
					latest.ViaAether = viaAether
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
			closeBridgeConns()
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
		if viaAether {
			e.activeTransport.Store("Aether ← Psiphon: قطع ناگهانی مسیر؛ اتصال مجدد...")
		} else {
			e.activeTransport.Store("Psiphon: قطع ناگهانی سرور؛ انتقال سریع به سرور جدید...")
		}

		activeHandle.cancel()
		closeBridgeConns()
		select {
		case <-activeHandle.done:
		case <-e.stopCh:
			return
		case <-time.After(2200 * time.Millisecond):
		}

		if bridge != nil {
			bridge.setPreferredEdge("", false)
			bridge.setOptions(mode, directProto, cdnProvider, cdnHost, userEdges)
		}
		failoverSec := e.timeoutSec
		if failoverSec < 90 {
			failoverSec = 90
		}
		activeDeadline = time.Now().Add(time.Duration(failoverSec) * time.Second)
	}

	if e.running.Load() {
		failMsg := fmt.Sprintf("اتصال Psiphon (%s) تا %d ثانیه برقرار نشد؛ لطفاً حالت توربو ضدافت (Turbo Steady) یا Auto یا CDN Fronting را امتحان کنید.", modeLabel, e.timeoutSec)
		if viaAether {
			failMsg = fmt.Sprintf("اتصال مرحله دوم Psiphon از طریق Aether (%s) برقرار نشد؛ می‌توانید منطقه را روی Auto بگذارید یا Aether to Psiphon را تست کنید.", modeLabel)
		} else if mode == "cdn-fronting" && preferredCountry != "" {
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

func (b *psiphonSocksBridge) recordWin(edgeEP, cdnProv, cdnHost, routeLabel string) {
	b.winMu.Lock()
	b.lastWin = psiphonBridgeWinDetails{
		EdgeEndpoint: strings.TrimSpace(edgeEP),
		CdnProvider:  strings.TrimSpace(cdnProv),
		CdnHost:      strings.TrimSpace(cdnHost),
		RouteLabel:   strings.TrimSpace(routeLabel),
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

	// 6. Quarantine exhaustion fallback so dialing never returns an empty slice when all edges were marked bad
	if len(out) == 0 {
		if parsedIP != nil {
			out = append(out, net.JoinHostPort(parsedIP.String(), portStr))
		} else {
			for _, ipStr := range resolvePsiphonCleanIPs(host, b.regime) {
				out = append(out, net.JoinHostPort(ipStr, portStr))
			}
			if len(out) == 0 && strings.TrimSpace(host) != "" {
				out = append(out, net.JoinHostPort(strings.TrimSpace(host), portStr))
			}
		}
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

	dialTimeout := 4200 * time.Millisecond
	if b.regime == "standard" {
		dialTimeout = 5000 * time.Millisecond
	}
	remote, dialHost, err := b.racePsiphonDial(candidates, dialTimeout)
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

	b.trackConn(remote)
	defer func() {
		b.untrackConn(remote)
		_ = remote.Close()
	}()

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
	var dst net.Conn = smartConn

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
						if b.guard != nil && dialHost != "" {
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
					if dialHost != "" {
						edgeEP = net.JoinHostPort(dialHost, strconv.Itoa(effPort))
					}
					b.recordWin(edgeEP, detectedProv, frontSni, routeLabel)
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
		if !firstReadOk.Load() && b.guard != nil && dialHost != "" {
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

func mciRandByte() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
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
	noDelay        bool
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
			if off < limit && !c.noDelay {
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
		return fmt.Sprintf(\`{"running":false,"tun_active":false,"connect_state":"idle","warp_ready":false,"proxy_ready":false,"active_warp_endpoint":"","country_code":"","transport":"قطع","last_error":"","bytes_up":0,"bytes_down":0,"xray_version":%q}\`, xraycore.Version())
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
		\`{"running":%t,"tun_active":%t,"connect_state":%q,"connect_timeout_sec":%d,"warp_ready":%t,"proxy_ready":%t,"active_warp_endpoint":%q,"country_code":%q,"transport":%q,"last_error":%q,"regime":%q,"bytes_up":%d,"bytes_down":%d,"xray_version":%q}\`,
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
		pTmpDir := e.psiphonTempDir
		e.psiphonTempDir = ""
		e.psiphonSocksAddr = ""
		aetherUp := e.aetherUpstream
		e.aetherUpstream = nil
		xsrv := e.xrayServer
		e.xrayServer = nil
		sshCli := e.sshClient
		e.sshClient = nil
		ln := e.listener
		e.listener = nil
		e.mu.Unlock()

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
		if aetherUp != nil {
			aetherUp.Stop()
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
		// Never call tun2socks engine.Stop() repeatedly, and NEVER touch global TUN router from a child upstream engine!
		if !e.isChildUpstream {
			activeSocksTarget.Store("")
			closeAllTunRouterConns()
			e.closeSessionTunFile()
		}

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
		e.handleMciWarpStream(conn, targetAddr)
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
		if wc, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else if c, ok := remote.(net.Conn); ok {
			_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		} else {
			_ = remote.Close()
		}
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
		if wc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = wc.CloseWrite()
		} else {
			_ = client.Close()
		}
	}()
	wg.Wait()
	_ = remote.Close()
	_ = client.Close()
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

	if port == 53 && isAetherMode(e.profile.Mode) {
		if resp, err := e.resolveMciFastDNS(payload); err == nil && len(resp) > 0 {
			e.bytesDown.Add(int64(len(resp)))
			out := append(append([]byte(nil), hdr...), resp...)
			_, _ = udpConn.WriteToUDP(out, clientAddr)
			return
		}
	}

	// Route ALL Psiphon DNS queries strictly through the Psiphon tunnel via DNS-over-TCP,
	// and drop all non-DNS UDP (especially UDP:443 QUIC) so browsers/apps fall back cleanly to TCP.
	if e.profile.Mode == "psiphon" {
		if port == 53 {
			if resp, err := e.resolvePsiphonTunneledDNS(payload); err == nil && len(resp) > 0 {
				e.bytesDown.Add(int64(len(resp)))
				out := append(append([]byte(nil), hdr...), resp...)
				_, _ = udpConn.WriteToUDP(out, clientAddr)
			}
		}
		return
	}

	// Prevent QUIC UDP:443 leaks when running pure TCP MASQUE without UDP WireGuard leg
	if isAetherMode(e.profile.Mode) && port == 443 && e.hasTcpOnlyActiveMasqueLeg() {
		return
	}

	curNet := e.getActiveMciWgNet()
	if curNet == nil {
		curNet = e.getWgNet()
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

type psiphonWireDnsCacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

var (
	psiphonWireDnsMu    sync.Mutex
	psiphonWireDnsCache = make(map[string]psiphonWireDnsCacheEntry)
)

func dnsWireQuestionKey(query []byte) string {
	if len(query) <= 14 {
		return ""
	}
	off := 12
	for off < len(query) {
		l := int(query[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || off+l > len(query) {
			return ""
		}
		off += l
	}
	if off+4 > len(query) {
		return ""
	}
	return strings.ToLower(string(query[12:off+4]))
}

// dnsWireHasSinkholeIP inspects RFC 1035 IPv4 A records in a raw DNS wire response
// and flags Iran/MCI DPI sinkhole answers (10.10.34.0/24).
func dnsWireHasSinkholeIP(pkt []byte) bool {
	if len(pkt) < 12 {
		return false
	}
	ancount := int(binary.BigEndian.Uint16(pkt[6:8]))
	qdcount := int(binary.BigEndian.Uint16(pkt[4:6]))
	if ancount == 0 {
		return false
	}
	skipName := func(off int) int {
		for jumps := 0; off < len(pkt) && jumps < 16; jumps++ {
			l := int(pkt[off])
			if l == 0 {
				return off + 1
			}
			if l&0xc0 == 0xc0 {
				if off+2 > len(pkt) {
					return len(pkt)
				}
				return off + 2
			}
			off += 1 + l
		}
		return len(pkt)
	}
	off := 12
	for q := 0; q < qdcount && off < len(pkt); q++ {
		off = skipName(off)
		off += 4
	}
	for a := 0; a < ancount && off+10 <= len(pkt); a++ {
		off = skipName(off)
		if off+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			break
		}
		if rrType == 1 && rdLen == 4 {
			if pkt[off] == 10 && pkt[off+1] == 10 && pkt[off+2] == 34 {
				return true
			}
		}
		off += rdLen
	}
	return false
}

// resolvePsiphonTunneledDNS resolves raw UDP:53 DNS wire packets strictly inside the active
// Psiphon tunnel via RFC 1035 DNS-over-TCP (2-byte length prefix), preventing censored ISP DNS leaks.
func (e *Engine) resolvePsiphonTunneledDNS(query []byte) ([]byte, error) {
	if len(query) <= 12 {
		return nil, errors.New("invalid dns query")
	}
	if !e.psiphonReady.Load() {
		return nil, errors.New("psiphon tunnel not ready")
	}

	qKey := dnsWireQuestionKey(query)
	if qKey != "" {
		psiphonWireDnsMu.Lock()
		ent, ok := psiphonWireDnsCache[qKey]
		psiphonWireDnsMu.Unlock()
		if ok && time.Now().Before(ent.expiresAt) && len(ent.resp) >= 12 {
			cloned := append([]byte(nil), ent.resp...)
			cloned[0] = query[0]
			cloned[1] = query[1]
			return cloned, nil
		}
	}

	resolvers := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	socksAddr := e.getPsiphonSocksAddr()
	sshCli := e.getSshClient()
	if socksAddr == "" && sshCli == nil {
		return nil, errors.New("no active psiphon transport for dns")
	}

	tcpPkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpPkt[:2], uint16(len(query)))
	copy(tcpPkt[2:], query)

	var lastErr error
	for _, rAddr := range resolvers {
		if !e.running.Load() {
			break
		}
		var c net.Conn
		var dErr error
		if socksAddr != "" {
			c, dErr = dialViaSocks5(socksAddr, rAddr, 4*time.Second)
		} else if sshCli != nil {
			c, dErr = sshCli.Dial("tcp", rAddr)
		}
		if dErr != nil || c == nil {
			lastErr = dErr
			continue
		}
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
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
			lastErr = errors.New("invalid tunneled dns response length")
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
			psiphonWireDnsMu.Lock()
			if len(psiphonWireDnsCache) > 512 {
				psiphonWireDnsCache = make(map[string]psiphonWireDnsCacheEntry)
			}
			psiphonWireDnsCache[qKey] = psiphonWireDnsCacheEntry{
				resp:      append([]byte(nil), respBuf...),
				expiresAt: time.Now().Add(45 * time.Second),
			}
			psiphonWireDnsMu.Unlock()
		}
		return respBuf, nil
	}
	if lastErr == nil {
		lastErr = errors.New("psiphon tunneled dns failed")
	}
	return nil, lastErr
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
		if resp.StatusCode == http.StatusOK && readErr == nil && len(body) > 0 && !dnsWireHasSinkholeIP(body) {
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

  const goPsiphonEngine = `package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
)

const (
	psiphonRemoteServerListPubKey = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
	psiphonRemoteServerListURL    = "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed"
)

var (
	psiphonCoreControllerMu sync.Mutex
)

// psiphonTunnelPoolSize configures tunnel multiplexing; Auto uses 2 clean direct tunnels to avoid cellular congestion, while Turbo-Steady uses 4.
func psiphonTunnelPoolSize(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "turbo-steady":
		return 4
	case "auto", "cdn-fronting", "direct":
		return 2
	case "conduit":
		return 1
	default:
		return 2
	}
}

// buildPsiphonProtocolPlan maps user tunnel mode & sub-strategy to exact psiphon-tunnel-core protocol constraints.
func buildPsiphonProtocolPlan(mode, directProto string) (limit []string, initial []string, initialCount int) {
	return buildPsiphonProtocolPlanWithCdn(mode, directProto, "")
}

// buildPsiphonProtocolPlanWithCdn maps user tunnel mode, sub-strategy, and explicit CDN protocol
// selection to psiphon-tunnel-core protocol constraints.
func buildPsiphonProtocolPlanWithCdn(mode, directProto, cdnProto string) (limit []string, initial []string, initialCount int) {
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cp := strings.ToUpper(strings.TrimSpace(cdnProto))
	switch m {
	case "cdn-fronting":
		switch cp {
		case "FRONTED-MEEK-OSSH":
			return []string{"FRONTED-MEEK-OSSH"}, nil, 0
		case "FRONTED-MEEK-HTTP-OSSH":
			return []string{"FRONTED-MEEK-HTTP-OSSH"}, nil, 0
		case "FRONTED-MEEK-QUIC-OSSH":
			return []string{"FRONTED-MEEK-QUIC-OSSH"}, nil, 0
		case "FRONTED-MEEK-CDN-OSSH":
			// Upstream psiphon-tunnel-core Commit(true) rejects non-standard protocol names;
			// map FRONTED-MEEK-CDN-OSSH cleanly onto the standard TLS/HTTP fronted meek protocols.
			return []string{"FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH"}, nil, 0
		default:
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
			}, nil, 0
		}
	case "turbo-steady":
		switch dp {
		case "multi-cdn":
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
			}, nil, 0
		case "quic-tls":
			return []string{
				"TLS-OSSH",
				"FRONTED-MEEK-QUIC-OSSH",
				"QUIC-OSSH",
				"OSSH",
				"FRONTED-MEEK-OSSH",
			}, nil, 0
		case "meek-stealth":
			return []string{
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}, nil, 0
		default:
			return nil, []string{
				"TLS-OSSH",
				"OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
			}, 16
		}
	case "direct":
		switch dp {
		case "tls-ossh":
			return []string{"TLS-OSSH"}, nil, 0
		case "ossh":
			return []string{"OSSH"}, nil, 0
		case "meek":
			return []string{
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}, nil, 0
		case "quic-obfs":
			return []string{"QUIC-OSSH"}, nil, 0
		default:
			return []string{
				"TLS-OSSH",
				"OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"QUIC-OSSH",
				"UNFRONTED-MEEK-OSSH",
			}, nil, 0
		}
	case "conduit":
		return []string{
			"INPROXY-WEBRTC-OSSH",
			"INPROXY-WEBRTC-QUIC-OSSH",
			"INPROXY-WEBRTC-FRONTED-MEEK-OSSH",
			"FRONTED-MEEK-HTTP-OSSH",
			"FRONTED-MEEK-OSSH",
		}, nil, 0
	default:
		// Native Psiphon Auto mode: unconstrained candidate race (nil, nil, 0) just like the official
		// Psiphon client so psiphon-tunnel-core tests all protocols & regions concurrently in one fast pass.
		return nil, nil, 0
	}
}

// buildPsiphonProtocolPlanWithHint prioritizes a verified last-working Psiphon tunnel protocol
// while honoring strict user mode/sub-protocol boundaries.
func buildPsiphonProtocolPlanWithHint(mode, directProto, hintProto string) (limit []string, initial []string, initialCount int) {
	return buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, "", hintProto, false)
}

// buildPsiphonProtocolPlanWithStrictHint prioritizes (or strictly locks when strictHint=true)
// the last verified working tunnel protocol while respecting mode/sub-protocol boundaries.
func buildPsiphonProtocolPlanWithStrictHint(mode, directProto, hintProto string, strictHint bool) (limit []string, initial []string, initialCount int) {
	return buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, "", hintProto, strictHint)
}

// buildPsiphonProtocolPlanWithCdnStrictHint honors mode, directProto, cdnProto, and verified hint protocol.
func buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, cdnProto, hintProto string, strictHint bool) (limit []string, initial []string, initialCount int) {
	limit, initial, initialCount = buildPsiphonProtocolPlanWithCdn(mode, directProto, cdnProto)
	h := strings.ToUpper(strings.TrimSpace(hintProto))
	if h == "" {
		return limit, initial, initialCount
	}
	if len(limit) > 0 {
		for idx, p := range limit {
			if strings.EqualFold(p, h) {
				if strictHint {
					return []string{p}, nil, 0
				}
				if idx == 0 {
					return limit, initial, initialCount
				}
				promoted := make([]string, 0, len(limit))
				promoted = append(promoted, p)
				promoted = append(promoted, limit[:idx]...)
				promoted = append(promoted, limit[idx+1:]...)
				return promoted, initial, initialCount
			}
		}
		return limit, initial, initialCount
	}
	if strictHint {
		return []string{h}, nil, 0
	}
	// If native unconstrained Auto has empty initial list, keep native unconstrained race unless strictHint
	if len(initial) == 0 {
		return nil, []string{h}, 6
	}
	reordered := make([]string, 0, len(initial)+1)
	reordered = append(reordered, h)
	for _, p := range initial {
		if !strings.EqualFold(p, h) {
			reordered = append(reordered, p)
		}
	}
	if initialCount < 16 {
		initialCount = 16
	}
	return nil, reordered, initialCount
}

func isPsiphonUdpOnlyProto(proto string) bool {
	p := strings.ToUpper(strings.TrimSpace(proto))
	return p == "QUIC-OSSH" ||
		p == "FRONTED-MEEK-QUIC-OSSH" ||
		p == "INPROXY-WEBRTC-QUIC-OSSH" ||
		p == "INPROXY-WEBRTC-OSSH"
}

func filterOutUdpPsiphonProtos(protos []string) []string {
	if len(protos) == 0 {
		return nil
	}
	out := make([]string, 0, len(protos))
	for _, p := range protos {
		if !isPsiphonUdpOnlyProto(p) {
			out = append(out, p)
		}
	}
	return out
}

// buildPsiphonProtocolPlanForChain adapts Psiphon protocol constraints when tunneling through Aether SOCKS5
// so UDP-only modes cleanly fall back to TCP-over-SOCKS5 transports instead of bypassing the Aether upstream.
func buildPsiphonProtocolPlanForChain(mode, directProto, cdnProto, hintProto string, strictHint, viaAether bool) (limit []string, initial []string, initialCount int) {
	if !viaAether {
		return buildPsiphonProtocolPlanWithCdnStrictHint(mode, directProto, cdnProto, hintProto, strictHint)
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cp := strings.ToUpper(strings.TrimSpace(cdnProto))
	effDirect := dp
	if m == "direct" && dp == "quic-obfs" {
		effDirect = "auto"
	}
	effCdn := cp
	if m == "cdn-fronting" && cp == "FRONTED-MEEK-QUIC-OSSH" {
		effCdn = ""
	}
	effHint := hintProto
	if isPsiphonUdpOnlyProto(effHint) {
		effHint = ""
	}
	limit, initial, initialCount = buildPsiphonProtocolPlanWithCdnStrictHint(m, effDirect, effCdn, effHint, strictHint)
	limit = filterOutUdpPsiphonProtos(limit)
	initial = filterOutUdpPsiphonProtos(initial)
	if len(limit) == 0 {
		switch m {
		case "cdn-fronting":
			limit = []string{"FRONTED-MEEK-HTTP-OSSH", "FRONTED-MEEK-OSSH"}
			initial = nil
		case "conduit":
			limit = []string{"INPROXY-WEBRTC-FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH", "FRONTED-MEEK-OSSH", "TLS-OSSH"}
			initial = nil
		case "direct":
			limit = []string{"TLS-OSSH", "OSSH", "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-OSSH", "UNFRONTED-MEEK-SESSION-TICKET-OSSH"}
			initial = nil
		default:
			limit = []string{
				"TLS-OSSH",
				"OSSH",
				"FRONTED-MEEK-HTTP-OSSH",
				"FRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-HTTPS-OSSH",
				"UNFRONTED-MEEK-OSSH",
				"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
			}
			if len(initial) == 0 {
				initial = []string{"TLS-OSSH", "FRONTED-MEEK-OSSH", "OSSH"}
				initialCount = 6
			}
		}
		h := strings.ToUpper(strings.TrimSpace(effHint))
		if h != "" {
			for idx, p := range limit {
				if strings.EqualFold(p, h) {
					if strictHint {
						return []string{p}, nil, 0
					}
					if idx > 0 {
						promoted := make([]string, 0, len(limit))
						promoted = append(promoted, p)
						promoted = append(promoted, limit[:idx]...)
						promoted = append(promoted, limit[idx+1:]...)
						limit = promoted
					}
					break
				}
			}
		}
	}
	if len(initial) == 0 {
		initialCount = 0
	}
	return limit, initial, initialCount
}

func isCdnFrontingDomain(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	return strings.Contains(h, "fastly.net") ||
		strings.Contains(h, "fastlylb.net") ||
		strings.Contains(h, "akamaihd.net") ||
		strings.Contains(h, "akamai.net") ||
		strings.Contains(h, "edgesuite.net") ||
		strings.Contains(h, "cloudfront.net")
}

// resolveFrontingDialStrategy determines how psiphonSocksBridge should transform CDN fronting dials
// (port 80 FRONTED-MEEK-HTTP-OSSH -> TLS pypi.org/digikala.com on :443 OR HTTP No-SNI split on :80).
func resolveFrontingDialStrategy(
	host string,
	port int,
	mode string,
	cdnProvider string,
	customSni string,
	seq uint64,
) (allowed bool, detectedProv string, upgradeToTLS bool, targetPort int, sni string, routeLabel string) {
	detectedProv = classifyPsiphonCdnProvider(host, cdnProvider)
	if !isCdnFrontingDomain(host) || port != 80 {
		return true, detectedProv, false, port, "", ""
	}

	m := strings.ToLower(strings.TrimSpace(mode))
	pref := strings.ToLower(strings.TrimSpace(cdnProvider))
	userSni := strings.TrimSpace(customSni)

	// Normalize default placeholder SNIs so auto mode chooses best per-CDN decoy SNI
	isGenericDefaultSni := userSni == "" ||
		userSni == "d1.cloudfront.net" ||
		userSni == "global.fastly.net" ||
		userSni == "cloudflare-dns.com"

	if m == "cdn-fronting" {
		switch pref {
		case "fastly-pypi", "fastly":
			if detectedProv != "fastly" {
				return false, detectedProv, false, port, "", ""
			}
			effSni := userSni
			if isGenericDefaultSni {
				effSni = "pypi.org"
			}
			return true, "fastly", true, 443, effSni, fmt.Sprintf("Fastly + %s (TLS)", effSni)
		case "fastly-http":
			if detectedProv != "fastly" {
				return false, detectedProv, false, port, "", ""
			}
			return true, "fastly", false, 80, "", "Fastly HTTP (No SNI)"
		case "akamai":
			if detectedProv != "akamai" {
				return false, detectedProv, false, port, "", ""
			}
			effSni := userSni
			if isGenericDefaultSni || effSni == "pypi.org" {
				effSni = "digikala.com"
			}
			return true, "akamai", true, 443, effSni, fmt.Sprintf("Akamai + %s (TLS)", effSni)
		case "cloudfront":
			if detectedProv != "cloudfront" {
				return false, detectedProv, false, port, "", ""
			}
			effSni := userSni
			if effSni == "" || effSni == "pypi.org" {
				effSni = "d1.cloudfront.net"
			}
			return true, "cloudfront", true, 443, effSni, fmt.Sprintf("CloudFront + %s (TLS)", effSni)
		}
	}

	// "auto" Beast Mode, "turbo-steady", & "cdn-fronting" with pref=="auto"/"cloudflare":
	// Race BOTH Shir-o-Khorshid Fastly strategies (pypi.org TLS on 443 + HTTP No-SNI on 80) + Akamai native SNI!
	switch detectedProv {
	case "fastly":
		if seq%3 == 2 {
			return true, "fastly", false, 80, "", "Fastly HTTP (No SNI)"
		}
		effSni := userSni
		if isGenericDefaultSni {
			effSni = "pypi.org"
		}
		return true, "fastly", true, 443, effSni, fmt.Sprintf("Fastly + %s (TLS)", effSni)
	case "akamai":
		effSni := "digikala.com"
		if !isGenericDefaultSni && userSni != "pypi.org" {
			effSni = userSni
		} else if seq%3 == 2 {
			effSni = "aparat.com"
		}
		return true, "akamai", true, 443, effSni, fmt.Sprintf("Akamai + %s (TLS)", effSni)
	case "cloudfront":
		effSni := userSni
		if effSni == "" || effSni == "pypi.org" {
			effSni = "d1.cloudfront.net"
		}
		return true, "cloudfront", true, 443, effSni, fmt.Sprintf("CloudFront + %s (TLS)", effSni)
	default:
		effSni := userSni
		if effSni == "" {
			effSni = "pypi.org"
		}
		return true, detectedProv, true, 443, effSni, fmt.Sprintf("CDN + %s (TLS)", effSni)
	}
}

func resolvePsiphonRegionPasses(preferredRegion string) []string {
	norm := strings.ToUpper(strings.TrimSpace(preferredRegion))
	if norm == "" || norm == "AUTO" {
		// Native official-app Auto behavior: single concurrent pass with empty EgressRegion
		// so psiphon-tunnel-core automatically connects to the fastest global PoP (~15s).
		return []string{""}
	}
	return []string{norm}
}

func psiphonUpstreamProxyURL(mode, directProto string, bridgeAddrPort netip.AddrPort) string {
	return psiphonUpstreamProxyURLWithCdn(mode, directProto, "", bridgeAddrPort)
}

func psiphonUpstreamProxyURLWithCdn(mode, directProto, cdnProto string, bridgeAddrPort netip.AddrPort) string {
	return psiphonUpstreamProxyURLForChain(mode, directProto, cdnProto, bridgeAddrPort, false)
}

func psiphonUpstreamProxyURLForChain(mode, directProto, cdnProto string, bridgeAddrPort netip.AddrPort, viaAether bool) string {
	if !bridgeAddrPort.IsValid() {
		return ""
	}
	if viaAether {
		return fmt.Sprintf("socks5://%s", bridgeAddrPort.String())
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	dp := strings.ToLower(strings.TrimSpace(directProto))
	cp := strings.ToUpper(strings.TrimSpace(cdnProto))
	// QUIC protocols use UDP; passing a TCP-only SOCKS5 UpstreamProxyURL breaks direct QUIC tunnels.
	if dp == "quic-obfs" || m == "auto-quic" || (m == "cdn-fronting" && cp == "FRONTED-MEEK-QUIC-OSSH") {
		return ""
	}
	return fmt.Sprintf("socks5://%s", bridgeAddrPort.String())
}

type psiphonNoticeEvent struct {
	Type string         \`json:"noticeType"\`
	Data map[string]any \`json:"data"\`
}

// runDirectPsiphonController executes psiphon-tunnel-core directly with:
// - 72 embedded live signed servers (all Fastly/Akamai FRONTED-MEEK + diverse OSSH/QUIC)
// - 50 concurrent connection workers in Beast Mode (or 16 standard) + TunnelPoolSize multiplexing (4 in Turbo-Steady)
// - Alternate uncensored DoH/DNS resolvers
// - Proper Controller.Run(ctx) lifetime (never killing itself on connect) and guaranteed CloseDataStore().
func runDirectPsiphonController(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	timeoutSec int,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithHint(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		"",
		timeoutSec,
		true,
		onNotice,
	)
}

func runDirectPsiphonControllerWithHint(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	hintProto string,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithOptions(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		hintProto,
		false,
		timeoutSec,
		beastMode,
		onNotice,
	)
}

func runDirectPsiphonControllerWithOptions(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	hintProto string,
	strictHint bool,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithCdnOptions(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		"",
		hintProto,
		strictHint,
		timeoutSec,
		beastMode,
		onNotice,
	)
}

func runDirectPsiphonControllerWithCdnOptions(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	cdnProto string,
	hintProto string,
	strictHint bool,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	return runDirectPsiphonControllerWithChainOptions(
		ctx,
		bridgeAddrPort,
		dataDir,
		localSocksAddr,
		country,
		mode,
		directProto,
		cdnProto,
		hintProto,
		strictHint,
		false,
		timeoutSec,
		beastMode,
		onNotice,
	)
}

func runDirectPsiphonControllerWithChainOptions(
	ctx context.Context,
	bridgeAddrPort netip.AddrPort,
	dataDir string,
	localSocksAddr netip.AddrPort,
	country string,
	mode string,
	directProto string,
	cdnProto string,
	hintProto string,
	strictHint bool,
	viaAether bool,
	timeoutSec int,
	beastMode bool,
	onNotice func(evType string, data map[string]any),
) error {
	psiphonCoreControllerMu.Lock()
	defer psiphonCoreControllerMu.Unlock()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	limitProtos, initProtos, initCount := buildPsiphonProtocolPlanForChain(mode, directProto, cdnProto, hintProto, strictHint, viaAether)
	estTimeout := timeoutSec
	if estTimeout < 6 {
		estTimeout = 6
	}
	if estTimeout > 360 {
		estTimeout = 360
	}
	fragProb := 1.0
	egressRegion := strings.ToUpper(strings.TrimSpace(country))
	if egressRegion == "AUTO" {
		egressRegion = ""
	}
	upstreamProxy := psiphonUpstreamProxyURLForChain(mode, directProto, cdnProto, bridgeAddrPort, viaAether)
	if upstreamProxy != "" || viaAether {
		fragProb = 0.0
	}
	workerPool := 16
	if strictHint {
		// Deterministic fast retry of the last verified connection without racing unrelated servers
		workerPool = 12
	} else if beastMode {
		workerPool = 50
	}
	tunnelPool := psiphonTunnelPoolSize(mode)

	cfg := psiphon.Config{
		EgressRegion:                       egressRegion,
		ListenInterface:                    "",
		LocalSocksProxyPort:                int(localSocksAddr.Port()),
		DisableLocalHTTPProxy:              true,
		UpstreamProxyURL:                   upstreamProxy,
		PropagationChannelId:               "FFFFFFFFFFFFFFFF",
		SponsorId:                          "FFFFFFFFFFFFFFFF",
		ClientPlatform:                     "Android_14_org.ramer.client",
		ClientVersion:                      "453",
		ConnectionWorkerPoolSize:           workerPool,
		TunnelPoolSize:                     tunnelPool,
		LimitTunnelProtocols:               limitProtos,
		InitialLimitTunnelProtocols:        initProtos,
		InitialLimitTunnelProtocolsCandidateCount: initCount,
		EstablishTunnelTimeoutSeconds:      &estTimeout,
		TLSFragmentClientHelloProbability:  &fragProb,
		AllowDefaultDNSResolverWithBindToDevice: true,
		DNSResolverAlternateServers:        []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"},
		RemoteServerListDownloadFilename:   "remote_server_list",
		RemoteServerListSignaturePublicKey: psiphonRemoteServerListPubKey,
		RemoteServerListUrl:                psiphonRemoteServerListURL,
		UpgradeDownloadClientVersionHeader: "X-Psiphon-Client-Version",
		DisableTunnels:                     false,
		EmitBytesTransferred:               true,
		DataRootDirectory:                  dataDir,
		MigrateDataStoreDirectory:          dataDir,
		MigrateObfuscatedServerListDownloadDirectory: dataDir,
		MigrateRemoteServerListDownloadFilename:      filepath.Join(dataDir, "server_list_compressed"),
	}

	if err := cfg.Commit(true); err != nil {
		return fmt.Errorf("psiphon config commit failed: %w", err)
	}

	psiphon.SetNoticeWriter(psiphon.NewNoticeReceiver(func(notice []byte) {
		defer func() { _ = recover() }()
		var ev psiphonNoticeEvent
		if err := json.Unmarshal(notice, &ev); err != nil {
			return
		}
		if onNotice != nil {
			onNotice(ev.Type, ev.Data)
		}
	}))
	defer psiphon.SetNoticeWriter(io.Discard)

	if err := psiphon.OpenDataStore(&cfg); err != nil {
		return fmt.Errorf("psiphon OpenDataStore failed: %w", err)
	}
	defer psiphon.CloseDataStore()

	if embedded := getEmbeddedPsiphonServerList(); embedded != "" {
		_ = psiphon.ImportEmbeddedServerEntries(ctx, &cfg, "", embedded)
	}

	controller, err := psiphon.NewController(&cfg)
	if err != nil {
		return fmt.Errorf("psiphon NewController failed: %w", err)
	}

	// Blocks until ctx is canceled or controller exits
	controller.Run(ctx)
	return ctx.Err()
}
`;

  const goPsiphonEmbedded = `package transport

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"io"
	"sync"
)

// Curated signed live Psiphon bootstrap server entries (72 servers across all regions & CDN fronting transports)
// zlib-compressed + base64-encoded for zero cold-start delay in offline/censored Iranian networks.
const psiphonEmbeddedServerListZlibB64 = "" +
	"eNrsnWeC3EaWbv+/1QAIBywH6fa/hLnn3MiSo0RmqbLF7qfpkShWpQECYa75TFm2pfzqn3HZtl76Opa+9q0f/dqPUePPNsq2lbPF" +
	"70cZpe/bzVcd221s8dt1NF4zKq/brttWe9vqo95brfH/263e4s9WL9/57S3+utYS/z7i3+W7r15b45Xfe13d+Y+2bFu78cq4x0e/" +
	"9x53NkaLO1i9y/hZ63EfcY/5N+65VN/R41XxE19376Mt/H3wCZV3xFVUXh1XsXEH8XWlLCWupPRSy17WUmov8du81hjXpa7x3ur4" +
	"lRzf+GeN/yzbvWwl3h9/xvvK6t+X8nzvrcdo90vlLh79wvOpLa6qxJXH537cyxJPZeMZxiVc4luO+R29x1f0uLS6jbXWfm1H/KWN" +
	"3vYef90uddRLq/F8r/0S33oZ8QHx2iMu96zXHsMTI32pMfidu1rHHhd9+93V/W7Efnu3/LvFf/f40rHndfV129sl7vZWjnYb17LG" +
	"35b823b4u/m3EVc14mft2q7bfYurjk8s21Ee8d/buMbf4yr5p/C3ezzfa4zNdcRXP98VM/wS/8Q87s+f3ONa6nfuIv6M71od1xYj" +
	"eK+OasyltV8dmL9+9yO/MedWvPLk+cVTK2PldWOP3zI+zMDSb6yz315rj7v9wWvdY4aWMedlZ4bEbOc6t5t/i7U9WMExi3kufvOx" +
	"3WMGFeZnfFN8GrPR9XL7sW/71U7h/8XnxajEJze/I/cKvzlGkP/m0/fffscv74x3Ld3r47NdsXfv/xuvZnz87GWu5+bVrfG9v7qH" +
	"uQM87+LRWdvNEeddLVbAr9dKLWtfY5LH+ustVuMRL9xjLRYeUufnMfV7rPD4hyfW++bvWGHxibGJLSXuvgx+Hn+ufkp1Tzjiu3k1" +
	"r19Zk/H2mFK813Ufy+63Y96Ku5N7VFtivLd8un5ecSz+dF/iBmMBxhXF/sTiZ/GWuJ9a2aXWOZa5Jj92vxiv9tyH3RWHq6nm05yv" +
	"qLHTsofEPdY19pDYEWIaLC3mdjvin+reN8YRr7zUrRW+e5zx46Ne4r/v/Lk92ID6JX5+MprxVPZ6jX+O5okTMzG+vTI747ext8Vz" +
	"HTH6sbfH7h4/2eJTrlxXfFLsSPEBNc6Qo57xSK+FUbuw37U1Rr7Gu89417U/6nMW+S3PWfzrORDjlf+LZxXff/bY32PPO3hitX38" +
	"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"

var (
	psiphonEmbeddedOnce sync.Once
	psiphonEmbeddedText string
)

func getEmbeddedPsiphonServerList() string {
	psiphonEmbeddedOnce.Do(func() {
		rawComp, err := base64.StdEncoding.DecodeString(psiphonEmbeddedServerListZlibB64)
		if err != nil || len(rawComp) == 0 {
			return
		}
		r, err := zlib.NewReader(bytes.NewReader(rawComp))
		if err != nil {
			return
		}
		defer r.Close()
		dec, err := io.ReadAll(io.LimitReader(r, 4*1024*1024))
		if err == nil && len(dec) > 0 {
			psiphonEmbeddedText = string(dec)
		}
	})
	return psiphonEmbeddedText
}
`;

  const goTransportEngineTest = `package transport

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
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

	autoRegions := resolvePsiphonRegionPasses("auto")
	if len(autoRegions) != 1 || autoRegions[0] != "" {
		t.Fatalf("expected native Auto single concurrent pass [\\"\\"], got %v", autoRegions)
	}
	lim, init, initCnt := buildPsiphonProtocolPlanWithCdn("auto", "", "")
	if lim != nil || init != nil || initCnt != 0 {
		t.Fatalf("expected unconstrained native Auto protocol plan, got lim=%v init=%v cnt=%d", lim, init, initCnt)
	}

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
	if bind == nil || len(bind.slots) != 1 {
		t.Fatalf("expected 1 stable UDP slot in mciMultiBind, got %v", bind)
	}
	if _, _, err := bind.Open(0); err == nil {
		defer bind.Close()
		if ep, epErr := bind.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			dataPkt := make([]byte, 64)
			dataPkt[0] = 4
			for i := 0; i < 15; i++ {
				_ = bind.Send([][]byte{dataPkt}, ep)
			}
			if len(bind.slots) != 1 {
				t.Fatalf("expected single UDP socket preserved mid-stream without port hopping")
			}
		}
	}

	if got := normalizeAetherMaskEndpoint("162.159.198.1:443"); got != "162.159.198.1:443" {
		t.Fatalf("MASQUE normalization must keep :443, got %s", got)
	}
	if got := normalizeAetherUdpEndpoint("162.159.198.1:443"); got != "162.159.192.1:2408" {
		t.Fatalf("unexpected normalized UDP endpoint: %s", got)
	}
	if got := normalizeWarpEndpoint("162.159.198.1:443"); got != "162.159.192.1:2408" {
		t.Fatalf("unexpected normalized endpoint: %s", got)
	}

	mimicry := buildAetherNoizeMimicryPackets()
	if len(mimicry) < 5 {
		t.Fatalf("expected >=5 AetherNoize pre-handshake mimicry packets, got %d", len(mimicry))
	}
	quicV2 := buildAetherQuicV2BaitDecoy(1200)
	if len(quicV2) != 1200 || quicV2[1] != 0x6b || quicV2[2] != 0x33 || quicV2[3] != 0x43 || quicV2[4] != 0xcf {
		t.Fatalf("unexpected QUIC v2 version-negotiation bait packet")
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

	// Test Aether pure swarm leg round-robin & penalty demotion (zero cross-core SOCKS rescue)
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	legA := &mciSwarmLeg{id: "leg-a", kind: "wg", ep: "162.159.192.2:942"}
	legB := &mciSwarmLeg{id: "leg-b", kind: "wg", ep: "188.114.97.3:894"}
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

	// 4. Multi-port MASQUE candidate ordering with CluvexStudio/Aether verified gateways
	cands := buildMciMasqueCandidateList("162.159.198.9")
	joined := strings.Join(cands, ",")
	for _, want := range []string{"162.159.198.9:443", "162.159.199.186:443", "162.159.198.183:8443", "162.159.198.206:4443", "162.159.198.2:8095"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected MASQUE candidates to contain %s, got %s", want, joined)
		}
	}

	// 5. Swarm ordering prioritizes healthy MASQUE legs above WG and demotes penalized ones
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	legWg := &mciSwarmLeg{id: "wg1", kind: "wg", ep: "162.159.192.1:2408"}
	legWg2 := &mciSwarmLeg{id: "wg2", kind: "wg", ep: "188.114.97.3:894"}
	legMasque := &mciSwarmLeg{id: "masq1", kind: "masque", ep: "162.159.198.2:443"}
	eng.mciLegs = []*mciSwarmLeg{legWg, legWg2, legMasque}
	ordered := eng.getOrderedMciLegs()
	if len(ordered) != 3 || ordered[0].id != "masq1" {
		t.Fatalf("expected healthy masque leg to be prioritized first, got %+v", ordered)
	}
	legMasque.penalize(10 * time.Second)
	orderedPenalized := eng.getOrderedMciLegs()
	if len(orderedPenalized) != 3 || orderedPenalized[2].id != "masq1" {
		t.Fatalf("expected penalized masque leg to be demoted last, got %+v", orderedPenalized)
	}

	// 6. All 6 Aether protocols x 3 transports resolution + netstackUDPConnBind verification
	pAuto := resolveAetherPlan("auto", "auto", "auto")
	if !pAuto.AllowMasque || !pAuto.AllowWireGuard || !pAuto.PreferMasque || !pAuto.PreferH2 || !pAuto.PreferH3 {
		t.Fatalf("unexpected auto/auto plan: %+v", pAuto)
	}
	pAutoH2 := resolveAetherPlan("auto", "auto", "h2")
	if !pAutoH2.AllowMasque || pAutoH2.AllowWireGuard || !pAutoH2.PreferH2 || pAutoH2.PreferH3 {
		t.Fatalf("expected auto/h2 plan to focus strictly on MASQUE H2, got %+v", pAutoH2)
	}
	pAutoH3 := resolveAetherPlan("auto", "auto", "h3")
	if !pAutoH3.AllowMasque || !pAutoH3.AllowWireGuard || !pAutoH3.SendQuicDecoys || !pAutoH3.PreferH3 || pAutoH3.PreferH2 {
		t.Fatalf("expected auto/h3 plan to enable MASQUE H3 + QUIC-decoy WireGuard, got %+v", pAutoH3)
	}
	pMasque := resolveAetherPlan("auto", "masque", "auto")
	if !pMasque.AllowMasque || pMasque.AllowWireGuard || pMasque.UseGoolWGOverM || pMasque.UseMasqueInM {
		t.Fatalf("unexpected masque plan: %+v", pMasque)
	}
	pWg := resolveAetherPlan("normal", "wireguard", "auto")
	if pWg.AllowMasque || !pWg.AllowWireGuard || pWg.SendQuicDecoys {
		t.Fatalf("unexpected normal wireguard plan: %+v", pWg)
	}
	pWim := resolveAetherPlan("auto", "warp-in-masque", "auto")
	if !pWim.AllowMasque || !pWim.UseGoolWGOverM {
		t.Fatalf("expected warp-in-masque Gool flag, got %+v", pWim)
	}
	pWiw := resolveAetherPlan("auto", "warp-in-warp", "auto")
	if !pWiw.AllowWireGuard || !pWiw.UseGoolWGOverW {
		t.Fatalf("expected warp-in-warp nested WG flag, got %+v", pWiw)
	}
	pMim := resolveAetherPlan("auto", "masque-in-masque", "auto")
	if !pMim.AllowMasque || !pMim.UseMasqueInM {
		t.Fatalf("expected masque-in-masque nested flag, got %+v", pMim)
	}
	nsBind := newNetstackUDPConnBind(nil, [3]byte{1, 2, 3})
	if ep, epErr := nsBind.ParseEndpoint("162.159.192.1:2408"); epErr != nil || ep.DstToString() != "162.159.192.1:2408" {
		t.Fatalf("netstackUDPConnBind ParseEndpoint failed: ep=%v err=%v", ep, epErr)
	}
	if nsBind.BatchSize() != 1 {
		t.Fatalf("expected netstackUDPConnBind BatchSize=1, got %d", nsBind.BatchSize())
	}
	_ = nsBind.Close()

	// 7. Regime classification + Aether mode helpers + MTU parity
	if !isMciWarpRegime("auto") || !isMciWarpRegime("masque") || !isMciWarpRegime("severe") || !isMciWarpRegime("blackout") || !isMciWarpRegime("extreme") || isMciWarpRegime("normal") {
		t.Fatalf("unexpected isMciWarpRegime routing classification")
	}
	if !isAetherMode("aether") || !isAetherMode("warp") || isAetherMode("psiphon") {
		t.Fatalf("unexpected isAetherMode classification")
	}
	engMci := &Engine{profile: ClientProfile{Regime: "masque"}}
	engExt := &Engine{profile: ClientProfile{Regime: "extreme"}}
	if engMci.mciNetMTU() != 1280 || engExt.mciNetMTU() != 1200 {
		t.Fatalf("unexpected mciNetMTU: masque=%d extreme=%d", engMci.mciNetMTU(), engExt.mciNetMTU())
	}
	if !evaluateMciStreamTrickle(16384, 128, 4*time.Second, 0, 0) {
		t.Fatalf("expected TX-without-RX stall to trigger trickle demotion")
	}
	if !evaluateMciStreamTrickle(2048, 8192, time.Second, 8192, 4*time.Second) {
		t.Fatalf("expected active trickle (8KB over 4s) to trigger demotion")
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
		classifyPsiphonCdnProvider("a248.e.akamai.net", "auto") != "akamai" ||
		classifyPsiphonCdnProvider("s3.amazonaws.com", "auto") != "direct" ||
		classifyPsiphonCdnProvider("ajax.aspnetcdn.com", "auto") != "azure" ||
		classifyPsiphonCdnProvider("fonts.googleapis.com", "auto") != "google" ||
		classifyPsiphonCdnProvider("cloudflare-dns.com", "auto") != "cloudflare" ||
		classifyPsiphonCdnProvider("custom.example.com", "fastly") != "fastly" {
		t.Fatalf("classifyPsiphonCdnProvider returned unexpected classification")
	}

	// Verify Shir-o-Khorshid CDN Fronting strategy upgrades :80 FRONTED-MEEK-HTTP to pypi.org TLS (:443) or HTTP No-SNI (:80)
	okFastlyTls, provF, upgF, portF, sniF, _ := resolveFrontingDialStrategy("prod.global.ssl.fastly.net", 80, "cdn-fronting", "fastly-pypi", "pypi.org", 0)
	if !okFastlyTls || provF != "fastly" || !upgF || portF != 443 || sniF != "pypi.org" {
		t.Fatalf("unexpected fastly-pypi strategy: ok=%v prov=%s upg=%v port=%d sni=%s", okFastlyTls, provF, upgF, portF, sniF)
	}
	okFastlyHttp, provFH, upgFH, portFH, _, _ := resolveFrontingDialStrategy("prod.global.ssl.fastly.net", 80, "cdn-fronting", "fastly-http", "pypi.org", 0)
	if !okFastlyHttp || provFH != "fastly" || upgFH || portFH != 80 {
		t.Fatalf("unexpected fastly-http strategy: ok=%v prov=%s upg=%v port=%d", okFastlyHttp, provFH, upgFH, portFH)
	}
	okAkamai, provAk, upgAk, portAk, sniAk, _ := resolveFrontingDialStrategy("a248.e.akamai.net", 80, "cdn-fronting", "akamai", "", 0)
	if !okAkamai || provAk != "akamai" || !upgAk || portAk != 443 || sniAk != "digikala.com" {
		t.Fatalf("unexpected akamai strategy: ok=%v prov=%s upg=%v port=%d sni=%s", okAkamai, provAk, upgAk, portAk, sniAk)
	}

	// Verify CDN fronting & native unconstrained Auto protocol plans + embedded server list decode
	limCdn, _, _ := buildPsiphonProtocolPlan("cdn-fronting", "auto")
	if len(limCdn) == 0 || limCdn[0] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("expected FRONTED-MEEK-HTTP-OSSH prioritized in cdn-fronting plan, got %v", limCdn)
	}
	limBeast, initBeast, initCnt := buildPsiphonProtocolPlan("auto", "auto")
	if len(limBeast) != 0 || len(initBeast) != 0 || initCnt != 0 {
		t.Fatalf("expected native unconstrained Auto protocol plan (nil, nil, 0), got lim=%v init=%v cnt=%d", limBeast, initBeast, initCnt)
	}
	if emb := getEmbeddedPsiphonServerList(); len(emb) < 50000 {
		t.Fatalf("expected embedded Psiphon server list to decode cleanly, got len=%d", len(emb))
	}

	parsedEdges := parsePsiphonEdgeIPs("13.224.161.90, 13.224.161.90:443\\n151.101.1.57:8443 invalid_host")
	if len(parsedEdges) != 2 || parsedEdges[0] != "13.224.161.90:443" || parsedEdges[1] != "151.101.1.57:8443" {
		t.Fatalf("unexpected parsePsiphonEdgeIPs result: %v", parsedEdges)
	}

	// Verify ScanPsiphonCdnJSON returns valid structured JSON
	cdnScanRaw := ScanPsiphonCdnJSON("auto", "pypi.org")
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

func TestWarpProactiveRoamingAndSwarmDiversity(t *testing.T) {
	// 1. Verify single-socket mciMultiBind preserves its slot across TX packets and stamps WG reserved client_id bytes
	bind := newMciMultiBind([3]byte{0x11, 0x22, 0x33}, false)
	if _, _, err := bind.Open(0); err == nil {
		defer bind.Close()
		if ep, epErr := bind.ParseEndpoint("127.0.0.1:2408"); epErr == nil {
			pkt := make([]byte, 64)
			pkt[0] = 4
			for i := 0; i < 10; i++ {
				_ = bind.Send([][]byte{pkt}, ep)
			}
			if len(bind.slots) != 1 {
				t.Fatalf("expected single stable UDP slot in mciMultiBind, got %d", len(bind.slots))
			}
			if pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
				t.Fatalf("expected caller slice reserved bytes untouched when cloning TX packet, got %x", pkt[:4])
			}
		}
	}

	// 2. Verify shouldSkipActiveProbe skips competing active probes when real streams are healthy,
	//    but still probes on stall wakeups or idle/penalized legs.
	nowNano := time.Now().UnixNano()
	activeLeg := &mciSwarmLeg{id: "m1", kind: "masque"}
	activeLeg.activeConns.Store(2)
	activeLeg.lastHealthyNano.Store(nowNano - int64(3*time.Second))
	if !shouldSkipActiveProbe(activeLeg, false, nowNano) {
		t.Fatalf("expected healthy active leg to skip competing speed probe")
	}
	if shouldSkipActiveProbe(activeLeg, true, nowNano) {
		t.Fatalf("stall wakeup must force probe even on active leg")
	}
	activeLeg.penalize(15 * time.Second)
	if shouldSkipActiveProbe(activeLeg, false, nowNano) {
		t.Fatalf("penalized leg must not skip probe")
	}

	// 3. Verify selectDistinctMciMasqueCandidates prefers distinct unused edge IPs before reusing IPs on alt ports
	cands := []string{
		"162.159.198.2:443",
		"162.159.198.2:8443",
		"162.159.198.3:8443",
		"162.159.198.4:4443",
	}
	used := []*mciSwarmLeg{
		{id: "m0", kind: "masque", ep: "162.159.198.2:443"},
	}
	picks := selectDistinctMciMasqueCandidates(cands, used, 2)
	if len(picks) != 2 || picks[0] != "162.159.198.3:8443" || picks[1] != "162.159.198.4:4443" {
		t.Fatalf("expected distinct-IP MASQUE picks [.3:8443, .4:4443], got %v", picks)
	}

	// 4. Verify getOrderedMciLegs balances parallel connections across multi-channel MASQUE legs by active load then speed
	eng := &Engine{stopCh: make(chan struct{})}
	eng.running.Store(true)
	mBusy := &mciSwarmLeg{id: "masq-busy", kind: "masque", ep: "162.159.198.2:443"}
	mBusy.activeConns.Store(4)
	mBusy.lastSpeedBps.Store(500 * 1024)
	mFastIdle := &mciSwarmLeg{id: "masq-fast", kind: "masque", ep: "162.159.198.3:8443"}
	mFastIdle.activeConns.Store(0)
	mFastIdle.lastSpeedBps.Store(900 * 1024)
	mSlowIdle := &mciSwarmLeg{id: "masq-slow", kind: "masque", ep: "162.159.198.4:4443"}
	mSlowIdle.activeConns.Store(0)
	mSlowIdle.lastSpeedBps.Store(120 * 1024)
	eng.mciLegs = []*mciSwarmLeg{mBusy, mSlowIdle, mFastIdle}
	ordered := eng.getOrderedMciLegs()
	if len(ordered) != 3 || ordered[0].id != "masq-fast" || ordered[2].id != "masq-busy" {
		t.Fatalf("expected least-loaded fastest masque channel first and busy last, got %+v", ordered)
	}
	eng.closeAllMciLegs()
}

func TestPsiphonSelectionStrictness(t *testing.T) {
	// 1. Explicit countries (including newly expanded list) MUST NOT silently fall back to Auto ("")
	for _, cc := range []string{"de", "fr", "ca", "ch", "se", "au", "rs", "lt"} {
		got := resolvePsiphonRegionPasses(cc)
		want := strings.ToUpper(cc)
		if len(got) != 1 || got[0] != want {
			t.Fatalf("expected strict [%s] passes with no auto fallback, got %v", want, got)
		}
	}
	// 1b. Auto region uses a single unconstrained concurrent pass [""] so Psiphon picks fastest country automatically (no sequential slow loops)
	autoPasses := resolvePsiphonRegionPasses("auto")
	if len(autoPasses) != 1 || autoPasses[0] != "" {
		t.Fatalf("expected Auto region passes to be single unconstrained [\\"\\"], got %v", autoPasses)
	}
	cycle := buildPsiphonCountryCycle("auto")
	if len(cycle) < 4 || cycle[0] != "" || cycle[1] != "DE" || cycle[2] != "NL" {
		t.Fatalf("expected country cycle [\\"\\" DE NL ...], got %v", cycle)
	}
	usIdx, deIdx := -1, -1
	for i, c := range cycle {
		if c == "US" {
			usIdx = i
		}
		if c == "DE" {
			deIdx = i
		}
	}
	if deIdx < 0 || usIdx < 0 || deIdx >= usIdx {
		t.Fatalf("expected DE ahead of US in Psiphon country cycle, got %v", cycle)
	}

	// 1c. Official-app Auto protocol plan is unconstrained (nil, nil, 0) + explicit CDN fronting protocol options work cleanly
	limAuto, initAuto, cntAuto := buildPsiphonProtocolPlan("auto", "")
	if len(limAuto) != 0 || len(initAuto) != 0 || cntAuto != 0 {
		t.Fatalf("expected unconstrained native Auto protocol plan (nil, nil, 0), got lim=%v init=%v cnt=%d", limAuto, initAuto, cntAuto)
	}
	if gotOssh, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-OSSH"); len(gotOssh) != 1 || gotOssh[0] != "FRONTED-MEEK-OSSH" {
		t.Fatalf("expected [FRONTED-MEEK-OSSH], got %v", gotOssh)
	}
	if gotHttp, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-HTTP-OSSH"); len(gotHttp) != 1 || gotHttp[0] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("expected [FRONTED-MEEK-HTTP-OSSH], got %v", gotHttp)
	}
	if gotQuic, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH"); len(gotQuic) != 1 || gotQuic[0] != "FRONTED-MEEK-QUIC-OSSH" {
		t.Fatalf("expected [FRONTED-MEEK-QUIC-OSSH], got %v", gotQuic)
	}
	if gotCdnAlias, _, _ := buildPsiphonProtocolPlanWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-CDN-OSSH"); len(gotCdnAlias) != 2 || gotCdnAlias[0] != "FRONTED-MEEK-OSSH" || gotCdnAlias[1] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("expected FRONTED-MEEK-CDN-OSSH mapped safely to TLS+HTTP fronted meek, got %v", gotCdnAlias)
	}

	// 2. Auto uses 2 clean direct tunnels to avoid cellular congestion; Turbo-Steady activates 4 parallel tunnels
	if got := psiphonTunnelPoolSize("turbo-steady"); got != 4 {
		t.Fatalf("expected TunnelPoolSize=4 for turbo-steady, got %d", got)
	}
	if got := psiphonTunnelPoolSize("auto"); got != 2 {
		t.Fatalf("expected TunnelPoolSize=2 for auto, got %d", got)
	}
	limTurboAuto, initTurboAuto, cntTurboAuto := buildPsiphonProtocolPlan("turbo-steady", "auto")
	if len(limTurboAuto) != 0 || cntTurboAuto < 12 || len(initTurboAuto) < 4 {
		t.Fatalf("unexpected turbo-steady auto plan: lim=%v init=%v cnt=%d", limTurboAuto, initTurboAuto, cntTurboAuto)
	}
	if initTurboAuto[0] != "TLS-OSSH" || initTurboAuto[1] != "OSSH" {
		t.Fatalf("expected fast direct TLS-OSSH & OSSH ahead of CDN fronting in turbo-steady auto, got %v", initTurboAuto)
	}
	limMultiCdn, _, _ := buildPsiphonProtocolPlan("turbo-steady", "multi-cdn")
	if len(limMultiCdn) < 3 || limMultiCdn[0] != "FRONTED-MEEK-HTTP-OSSH" {
		t.Fatalf("unexpected turbo-steady multi-cdn plan: %v", limMultiCdn)
	}
	limQuicTls, _, _ := buildPsiphonProtocolPlan("turbo-steady", "quic-tls")
	if len(limQuicTls) < 3 || limQuicTls[0] != "TLS-OSSH" {
		t.Fatalf("unexpected turbo-steady quic-tls plan: %v", limQuicTls)
	}

	// 3. UpstreamProxyURL routes TCP through SOCKS5 bridge, while leaving UDP protocols (QUIC-OSSH & FRONTED-MEEK-QUIC-OSSH) proxy-free
	ap := netip.MustParseAddrPort("127.0.0.1:10855")
	if got := psiphonUpstreamProxyURL("turbo-steady", "auto", ap); got != "socks5://127.0.0.1:10855" {
		t.Fatalf("expected bridge socks5 URL for turbo-steady auto, got %q", got)
	}
	if got := psiphonUpstreamProxyURL("turbo-steady", "quic-tls", ap); got != "socks5://127.0.0.1:10855" {
		t.Fatalf("expected bridge socks5 URL for turbo-steady quic-tls, got %q", got)
	}
	if got := psiphonUpstreamProxyURL("auto", "quic-obfs", ap); got != "" {
		t.Fatalf("expected empty upstream proxy URL whenever directProto is quic-obfs, got %q", got)
	}
	if got := psiphonUpstreamProxyURLWithCdn("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH", ap); got != "" {
		t.Fatalf("expected empty upstream proxy URL whenever cdnProto is FRONTED-MEEK-QUIC-OSSH, got %q", got)
	}

	// 4. Turbo-Steady rotates CDN edge IPs across parallel tunnel connections (seq=0 vs seq=1)
	stopCh := make(chan struct{})
	defer close(stopCh)
	bridge, ln, _, err := startPsiphonSocks5Bridge("severe", nil, "", stopCh)
	if err != nil {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	defer ln.Close()
	defer bridge.closeAllConns()
	bridge.setOptions("turbo-steady", "auto", "auto", "pypi.org", []string{"151.101.2.132:443", "151.101.66.132:443", "151.101.130.132:443"})
	tSeq0 := bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, 0)
	tSeq1 := bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, 1)
	if len(tSeq0) < 3 || len(tSeq1) < 3 || tSeq0[0] == tSeq1[0] {
		t.Fatalf("expected distinct leading edge IPs across turbo-steady seq rotation, seq0=%v seq1=%v", tSeq0, tSeq1)
	}

	// 4b. Concurrent bridge.setOptions & buildCandidateTargetsWithSeq must remain race-free
	var bridgeWg sync.WaitGroup
	for g := 0; g < 4; g++ {
		bridgeWg.Add(1)
		go func(id int) {
			defer bridgeWg.Done()
			for step := 0; step < 30; step++ {
				bridge.setOptions("auto", "auto", "fastly-pypi", "pypi.org", []string{"151.101.2.132:443", "151.101.66.132:443"})
				_ = bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, uint64(id+step))
			}
		}(g)
	}
	bridgeWg.Wait()

	// 5. Post-connect DPI blackhole detector catches complete zero-RX dead sockets without dropping valid slow traffic
	if !evaluatePsiphonCarrierThrottle(64*1024, 12*time.Second, 500*time.Millisecond, 12*time.Second, 64*1024, 0) {
		t.Fatalf("expected active-TX zero-RX blackhole to trigger carrier failover")
	}
	if evaluatePsiphonCarrierThrottle(2*1024, 3500*time.Millisecond, 1*time.Second, 8*time.Second, 40*1024, 4*1024) {
		t.Fatalf("legitimate slow/interactive traffic must NOT be severed by carrier throttle watchdog")
	}
	if evaluatePsiphonCarrierThrottle(0, 30*time.Second, 30*time.Second, 10*time.Second, 0, 0) {
		t.Fatalf("idle tunnel must NEVER be dropped by carrier throttle watchdog")
	}
	if evaluatePsiphonCarrierThrottle(1024, 200*time.Millisecond, 200*time.Millisecond, 8*time.Second, 64*1024, 256*1024) {
		t.Fatalf("healthy high-throughput stream must NEVER be dropped by carrier throttle watchdog")
	}

	// 6. Disconnect-only health evaluator (never kills stable live tunnels on transient low throughput)
	if bad, why := evaluatePsiphonEarlyHealth(4*time.Second, true, 0, 0, 0, 0, 0); !bad || why != "disconnect" {
		t.Fatalf("expected early disconnect detection, got bad=%v why=%q", bad, why)
	}
	if bad, _ := evaluatePsiphonEarlyHealth(9*time.Second, false, 20*1024, 0, 4*time.Second, 180*1024, 30*1024); bad {
		t.Fatalf("transient speed fluctuations must NOT kill connected Psiphon tunnel")
	}
	if bad, _ := evaluatePsiphonEarlyHealth(45*time.Second, false, 16*1024, 25*1024, 3500*time.Millisecond, 120*1024, 35*1024); bad {
		t.Fatalf("live tunnel below 50 KB/s must stay connected without speed_drop churn")
	}
	if bad, _ := evaluatePsiphonEarlyHealth(45*time.Second, false, 0, 0, 20*time.Second, 0, 0); bad {
		t.Fatalf("idle tunnel after 15s must NOT trigger false switch")
	}

	// 7. Concurrent StopTunnel / GetStatsJSON & mciMultiBind Close must never panic
	mb := newMciMultiBind([3]byte{}, false)
	_ = mb.Close()
	if _, _, pErr := mb.Open(0); pErr == nil {
		t.Fatalf("expected error opening closed mciMultiBind")
	}
	StopTunnel()
	if stats := GetStatsJSON(); !strings.Contains(stats, \`"connect_state":"idle"\`) {
		t.Fatalf("expected idle stats JSON after StopTunnel, got %s", stats)
	}
}

func containsStringFold(items []string, needle string) bool {
	for _, it := range items {
		if strings.EqualFold(it, needle) {
			return true
		}
	}
	return false
}

func TestAutoRegimesAndDirectMode(t *testing.T) {
	// 1. Direct tunnel mode is distinct from turbo-steady and maps each sub-protocol strictly
	if got := psiphonTunnelPoolSize("direct"); got != 2 {
		t.Fatalf("expected TunnelPoolSize=2 for direct, got %d", got)
	}
	limTls, _, _ := buildPsiphonProtocolPlan("direct", "tls-ossh")
	if len(limTls) != 1 || limTls[0] != "TLS-OSSH" {
		t.Fatalf("expected direct tls-ossh plan [TLS-OSSH], got %v", limTls)
	}
	limOssh, _, _ := buildPsiphonProtocolPlan("direct", "ossh")
	if len(limOssh) != 1 || limOssh[0] != "OSSH" {
		t.Fatalf("expected direct ossh plan [OSSH], got %v", limOssh)
	}
	limQuic, _, _ := buildPsiphonProtocolPlan("direct", "quic-obfs")
	if len(limQuic) != 1 || limQuic[0] != "QUIC-OSSH" {
		t.Fatalf("expected direct quic-obfs plan [QUIC-OSSH], got %v", limQuic)
	}
	limMeek, _, _ := buildPsiphonProtocolPlan("direct", "meek")
	if len(limMeek) < 2 || limMeek[0] != "UNFRONTED-MEEK-HTTPS-OSSH" {
		t.Fatalf("expected direct meek plan starting with UNFRONTED-MEEK-HTTPS-OSSH, got %v", limMeek)
	}

	ap := netip.MustParseAddrPort("127.0.0.1:10855")
	if got := psiphonUpstreamProxyURL("direct", "quic-obfs", ap); got != "" {
		t.Fatalf("expected empty upstream proxy URL for direct quic-obfs (UDP), got %q", got)
	}
	if got := psiphonUpstreamProxyURL("direct", "tls-ossh", ap); got != "socks5://127.0.0.1:10855" {
		t.Fatalf("expected bridge socks5 URL for direct tls-ossh, got %q", got)
	}

	// 2. Direct mode must NOT rewrite non-CDN domains with user CDN edges
	stopCh := make(chan struct{})
	defer close(stopCh)
	bridge, ln, _, err := startPsiphonSocks5Bridge("hyper", nil, "", stopCh)
	if err != nil {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	defer ln.Close()
	defer bridge.closeAllConns()
	bridge.setOptions("direct", "tls-ossh", "auto", "pypi.org", []string{"151.101.2.132:443"})
	directTargets := bridge.buildCandidateTargetsWithSeq("198.51.100.42", 443, 0)
	if len(directTargets) != 1 || directTargets[0] != "198.51.100.42:443" {
		t.Fatalf("direct tls-ossh must bypass CDN edge injection, got %v", directTargets)
	}

	// 3. Psiphon Hyper-Flow frag params balance anti-throttle split with low latency
	hMin, hMax, hWrites, hLim := sanitizePsiphonFragParams("hyper", 0)
	if hMin < 10 || hMax < hMin || hWrites != 1 || hLim < 160 {
		t.Fatalf("unexpected hyper frag params: (%d,%d,%d,%d)", hMin, hMax, hWrites, hLim)
	}

	// 4. Auto network regime selectors pick optimal WARP & Psiphon strategies
	if got := selectOptimalWarpRegime(true, 110, true, 90); got != "normal" {
		t.Fatalf("expected normal when clean low-latency UDP works, got %q", got)
	}
	if got := selectOptimalWarpRegime(true, 140, false, 0); got != "masque" {
		t.Fatalf("expected masque when UDP blocked & MASQUE fast, got %q", got)
	}
	if got := selectOptimalWarpRegime(false, 0, false, 0); got != "extreme" {
		t.Fatalf("expected extreme when both probes blocked, got %q", got)
	}
	if got := selectOptimalPsiphonRegime(true, 140, true, 160, true); got != "hyper" {
		t.Fatalf("expected hyper when both Fastly and Akamai fast, got %q", got)
	}
	if got := selectOptimalPsiphonRegime(false, 0, false, 0, true); got != "severe" {
		t.Fatalf("expected severe fallback when TLS probes fail but DoH open, got %q", got)
	}
	if got := selectOptimalPsiphonRegime(false, 0, false, 0, false); got != "blackout" {
		t.Fatalf("expected blackout when everything blocked, got %q", got)
	}
}

func TestPsiphonLastGoodPersistenceAndPriority(t *testing.T) {
	tmpDir := t.TempDir()
	saved := psiphonLastGoodConfig{
		Mode:           "cdn-fronting",
		DirectProto:    "auto",
		CdnProto:       "FRONTED-MEEK-OSSH",
		TunnelProtocol: "FRONTED-MEEK-OSSH",
		CdnProvider:    "fastly",
		CdnHost:        "pypi.org",
		EdgeEndpoint:   "151.101.66.132:443",
		ServerRegion:   "NL",
		RouteLabel:     "Fastly + pypi.org (TLS)",
	}
	if err := savePsiphonLastGood(tmpDir, saved); err != nil {
		t.Fatalf("savePsiphonLastGood failed: %v", err)
	}

	loaded, ok := loadPsiphonLastGood(tmpDir)
	if !ok {
		t.Fatalf("expected loadPsiphonLastGood to find saved config")
	}
	if loaded.EdgeEndpoint != saved.EdgeEndpoint || loaded.TunnelProtocol != saved.TunnelProtocol || loaded.ServerRegion != "NL" || loaded.CdnProto != "FRONTED-MEEK-OSSH" {
		t.Fatalf("loaded last-good mismatch: %+v", loaded)
	}

	// Verify newer successful config cleanly overwrites previous last-good
	newer := psiphonLastGoodConfig{
		Mode:           "auto",
		DirectProto:    "auto",
		TunnelProtocol: "TLS-OSSH",
		ServerRegion:   "DE",
		RouteLabel:     "Auto TLS-OSSH",
		SavedAtUnix:    time.Now().Unix() + 5,
	}
	if err := savePsiphonLastGood(tmpDir, newer); err != nil {
		t.Fatalf("savePsiphonLastGood overwrite failed: %v", err)
	}
	loadedNew, ok := loadPsiphonLastGood(tmpDir)
	if !ok || loadedNew.TunnelProtocol != "TLS-OSSH" || loadedNew.ServerRegion != "DE" {
		t.Fatalf("expected newest saved config TLS-OSSH/DE, got %+v", loadedNew)
	}

	// Verify async region refinement updates ServerRegion cleanly
	updatePsiphonLastGoodRegion(tmpDir, "NL")
	updated, ok := loadPsiphonLastGood(tmpDir)
	if !ok || updated.ServerRegion != "NL" || updated.TunnelProtocol != "TLS-OSSH" {
		t.Fatalf("expected updated ServerRegion=NL with preserved TunnelProtocol, got %+v", updated)
	}

	// Verify compatibility rules across Auto, matching CDN provider/proto/host, and strict region
	if !isPsiphonLastGoodCompatible("auto", "auto", "auto", "auto", "", "auto", updated) {
		t.Fatalf("auto mode must accept saved auto last-good config")
	}
	if isPsiphonLastGoodCompatible("auto", "auto", "auto", "auto", "", "auto", saved) {
		t.Fatalf("auto mode must NOT lock Phase 0 into slow cdn-fronting last-good config")
	}
	if isPsiphonLastGoodCompatible("direct", "tls-ossh", "auto", "auto", "", "auto", saved) {
		t.Fatalf("strict direct mode must reject saved cdn-fronting last-good config")
	}
	if !isPsiphonLastGoodCompatible("cdn-fronting", "auto", "fastly", "FRONTED-MEEK-OSSH", "pypi.org", "NL", saved) {
		t.Fatalf("matching cdn-fronting provider/proto/host/region must match saved config")
	}
	if isPsiphonLastGoodCompatible("cdn-fronting", "auto", "fastly", "FRONTED-MEEK-QUIC-OSSH", "pypi.org", "NL", saved) {
		t.Fatalf("mismatched cdnProto must reject incompatible saved cdn-fronting config")
	}

	// Verify strictHint locks Phase 0 to exact last-working protocol without overriding strict boundaries
	strictAutoLim, strictAutoInit, strictAutoCnt := buildPsiphonProtocolPlanWithStrictHint("auto", "auto", "QUIC-OSSH", true)
	if len(strictAutoLim) != 1 || strictAutoLim[0] != "QUIC-OSSH" || len(strictAutoInit) != 0 || strictAutoCnt != 0 {
		t.Fatalf("expected Phase 0 strictHint to lock [QUIC-OSSH], got lim=%v init=%v cnt=%d", strictAutoLim, strictAutoInit, strictAutoCnt)
	}
	limCdn, _, _ := buildPsiphonProtocolPlanWithHint("cdn-fronting", "auto", "FRONTED-MEEK-OSSH")
	if len(limCdn) == 0 || limCdn[0] != "FRONTED-MEEK-OSSH" {
		t.Fatalf("expected FRONTED-MEEK-OSSH promoted first in cdn-fronting plan, got %v", limCdn)
	}
	limStrictDirect, _, _ := buildPsiphonProtocolPlanWithStrictHint("direct", "tls-ossh", "FRONTED-MEEK-HTTP-OSSH", true)
	if len(limStrictDirect) != 1 || limStrictDirect[0] != "TLS-OSSH" {
		t.Fatalf("disallowed strictHint must NEVER override strict direct tls-ossh boundary, got %v", limStrictDirect)
	}

	// Verify setPreferredEdge(..., true) pins exact saved edge IP at index 0 even when seq > 0
	stopCh := make(chan struct{})
	defer close(stopCh)
	bridge, ln, _, err := startPsiphonSocks5Bridge("hyper", nil, "", stopCh)
	if err != nil {
		t.Fatalf("startPsiphonSocks5Bridge failed: %v", err)
	}
	defer ln.Close()
	defer bridge.closeAllConns()
	bridge.setOptions("turbo-steady", "auto", "fastly", "pypi.org", []string{"151.101.2.132:443", "151.101.66.132:443", "151.101.130.132:443"})
	bridge.setPreferredEdge("151.101.66.132:443", true)
	targetsExact := bridge.buildCandidateTargetsWithSeq("prod.global.ssl.fastly.net", 443, 5)
	if len(targetsExact) == 0 || targetsExact[0] != "151.101.66.132:443" {
		t.Fatalf("expected preferredEdge pinned un-rotated at index 0 for seq=5, got %v", targetsExact)
	}

	// Verify additional WARP Auto edge cases (throttled UDP vs fast MASQUE H2)
	if got := selectOptimalWarpRegime(true, 85, true, 195); got != "masque" {
		t.Fatalf("expected masque when MASQUE H2 beats throttled UDP by >65ms, got %q", got)
	}
	if got := selectOptimalWarpRegime(true, 340, false, 0); got != "severe" {
		t.Fatalf("expected severe when UDP blocked and MASQUE slow (>260ms), got %q", got)
	}
}

func TestBeastModeDeepScanAndCountryDetection(t *testing.T) {
	// 1. PsiphonBeastMode defaults to true when omitted, respects explicit false/true
	var defaultProf ClientProfile
	if !defaultProf.isPsiphonBeastMode() {
		t.Fatalf("expected nil PsiphonBeastMode to default to true")
	}
	offVal := false
	offProf := ClientProfile{PsiphonBeastMode: &offVal}
	if offProf.isPsiphonBeastMode() {
		t.Fatalf("expected explicit PsiphonBeastMode=false to return false")
	}

	// 2. Deep Scan CDN pools significantly expand candidate surface vs normal scan
	normalAuto := poolForPsiphonProviderWithMode("auto", false)
	deepAuto := poolForPsiphonProviderWithMode("auto", true)
	if len(deepAuto) <= len(normalAuto)+10 {
		t.Fatalf("expected Deep Scan auto CDN pool (%d) > normal pool (%d)+10", len(deepAuto), len(normalAuto))
	}
	normalFastly := poolForPsiphonProviderWithMode("fastly", false)
	deepFastly := poolForPsiphonProviderWithMode("fastly", true)
	if len(deepFastly) <= len(normalFastly) {
		t.Fatalf("expected Deep Scan Fastly pool (%d) > normal (%d)", len(deepFastly), len(normalFastly))
	}
	if len(warpDeepScanExtraEndpoints) < 15 {
		t.Fatalf("expected expanded warpDeepScanExtraEndpoints list, got %d", len(warpDeepScanExtraEndpoints))
	}

	// 3. Exit country trace parser extracts 2-letter ISO codes and rejects XX/T1
	sampleTrace := "fl=12f34\\nh=1.1.1.1\\nip=1.2.3.4\\nts=1700000000\\nloc=DE\\ncolo=FRA\\n"
	if cc := parseCloudflareTraceCountry(sampleTrace); cc != "DE" {
		t.Fatalf("expected loc=DE from trace, got %q", cc)
	}
	if cc := parseCloudflareTraceCountry("loc=XX\\n"); cc != "" {
		t.Fatalf("expected XX to be rejected, got %q", cc)
	}
	if cc := parseCloudflareTraceCountry("loc=T1\\n"); cc != "" {
		t.Fatalf("expected T1 (Tor/unknown) to be rejected, got %q", cc)
	}

	// 4. Stats JSON exposes country_code and returns idle safely when stopping
	statsRaw := GetStatsJSON()
	if !strings.Contains(statsRaw, \`"country_code"\`) {
		t.Fatalf("expected country_code field in GetStatsJSON: %s", statsRaw)
	}
	dummy := &Engine{stopCh: make(chan struct{})}
	dummy.running.Store(true)
	dummy.stopping.Store(true)
	activeMu.Lock()
	prev := activeEngine
	activeEngine = dummy
	activeMu.Unlock()
	stoppingStats := GetStatsJSON()
	activeMu.Lock()
	activeEngine = prev
	activeMu.Unlock()
	if !strings.Contains(stoppingStats, \`"connect_state":"idle"\`) {
		t.Fatalf("expected idle stats when Engine.stopping=true, got %s", stoppingStats)
	}

	warpDeepRaw := ScanWarpEndpointsDeepJSON("", "", true)
	var parsed map[string]any
	if err := json.Unmarshal([]byte(warpDeepRaw), &parsed); err != nil {
		t.Fatalf("ScanWarpEndpointsDeepJSON returned invalid JSON: %v", err)
	}
}

func TestDirectAetherMasqueCandidatePriorityAndPipe(t *testing.T) {
	// 1. Default candidate list starts with CluvexStudio/Aether verified gateway 162.159.199.186:443
	defaultCands := buildMciMasqueCandidateList("162.159.198.2")
	if len(defaultCands) < 4 || defaultCands[0] != "162.159.199.186:443" {
		t.Fatalf("expected verified Aether gateway index 0 = 162.159.199.186:443, got %v", defaultCands)
	}
	if !containsStringFold(defaultCands, "104.28.214.161:443") {
		t.Fatalf("expected 104.28.214.161:443 retained in fallback pool, got %v", defaultCands)
	}

	// 2. Explicit user/saved endpoint is honored strictly at index 0
	cands := buildMciMasqueCandidateList("162.159.198.2", "104.28.214.161:443")
	if len(cands) < 4 || cands[0] != "104.28.214.161:443" {
		t.Fatalf("expected explicit preferred endpoint at index 0, got %v", cands)
	}

	// 3. mciCapsulePipe buffers consecutive writes cleanly without blocking writer and returns EOF on Close
	p := newMciCapsulePipe()
	n1, err1 := p.Write([]byte("abc"))
	n2, err2 := p.Write([]byte("defg"))
	if err1 != nil || err2 != nil || n1 != 3 || n2 != 4 {
		t.Fatalf("unexpected write results: (%d,%v) (%d,%v)", n1, err1, n2, err2)
	}
	var out [16]byte
	rn, rErr := p.Read(out[:])
	if rErr != nil || string(out[:rn]) != "abcdefg" {
		t.Fatalf("expected coalesced 'abcdefg', got %q err=%v", string(out[:rn]), rErr)
	}
	_ = p.Close()
	if _, errClosed := p.Write([]byte("x")); errClosed == nil {
		t.Fatalf("expected Write on closed pipe to return error")
	}
	if _, errEOF := p.Read(out[:]); errEOF == nil {
		t.Fatalf("expected Read on closed empty pipe to return EOF")
	}

	// 4. stripMciDatagramContext strips leading 0x00 Context-ID varint AND accepts raw IP packets
	rawIPv4 := make([]byte, 20)
	rawIPv4[0] = 0x45
	withCtx := append([]byte{0x00}, rawIPv4...)
	stripped, okStrip := stripMciDatagramContext(withCtx)
	if !okStrip || len(stripped) != 20 || stripped[0] != 0x45 {
		t.Fatalf("expected 0x00 Context-ID stripped leaving 20B IPv4, got ok=%v len=%d", okStrip, len(stripped))
	}
	directIP, okDirect := stripMciDatagramContext(rawIPv4)
	if !okDirect || len(directIP) != 20 || directIP[0] != 0x45 {
		t.Fatalf("expected raw IPv4 passthrough, got ok=%v len=%d", okDirect, len(directIP))
	}
	if _, okBad := stripMciDatagramContext([]byte{0x01, 0x45}); okBad {
		t.Fatalf("expected short/invalid context payload to be rejected")
	}

	// 5. SNI resolution and SPKI pinning verification
	if got := resolveAetherMasqueSni(""); got != "www.cloudflare.com" {
		t.Fatalf("expected default SNI www.cloudflare.com, got %q", got)
	}
	if got := resolveAetherMasqueSni("cloudflare-dns.com"); got != "www.cloudflare.com" {
		t.Fatalf("expected stale cloudflare-dns.com normalized to www.cloudflare.com, got %q", got)
	}
	if got := resolveAetherMasqueSni("speed.cloudflare.com"); got != "speed.cloudflare.com" {
		t.Fatalf("expected explicit SNI preserved, got %q", got)
	}
	if len(aetherMasquePins) != 3 {
		t.Fatalf("expected 3 Cloudflare MASQUE SPKI pins, got %d", len(aetherMasquePins))
	}
	if err := verifyMasquePeerSpki(nil, nil); err == nil {
		t.Fatalf("expected empty peer certs to fail SPKI pin check")
	}

	// 6. hasTcpOnlyActiveMasqueLeg only drops UDP:443 when active legs are H2-only
	engTcp := &Engine{stopCh: make(chan struct{})}
	engTcp.mciLegs = []*mciSwarmLeg{{id: "h2-1", kind: "masque", subProto: "h2"}}
	if !engTcp.hasTcpOnlyActiveMasqueLeg() {
		t.Fatalf("expected H2-only MASQUE leg to drop direct UDP:443")
	}
	engH3 := &Engine{stopCh: make(chan struct{})}
	engH3.mciLegs = []*mciSwarmLeg{{id: "h3-1", kind: "masque", subProto: "h3"}}
	if engH3.hasTcpOnlyActiveMasqueLeg() {
		t.Fatalf("expected H3 QUIC MASQUE leg to allow tunneled UDP:443")
	}

	// 7. Psiphon tunneled DNS wire key & Iran DPI 10.10.34.x sinkhole filter
	dnsQ := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x06, 'g', 'o', 'o', 'g', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if key := dnsWireQuestionKey(dnsQ); key == "" {
		t.Fatalf("expected non-empty DNS wire question key")
	}
	sinkResp := append([]byte(nil), dnsQ...)
	sinkResp[2] = 0x81
	sinkResp[3] = 0x80
	sinkResp[7] = 1
	sinkResp = append(sinkResp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 10, 34, 35)
	if !dnsWireHasSinkholeIP(sinkResp) {
		t.Fatalf("expected 10.10.34.35 A record flagged as ISP sinkhole")
	}
	cleanResp := append([]byte(nil), sinkResp[:len(sinkResp)-4]...)
	cleanResp = append(cleanResp, 142, 250, 185, 78)
	if dnsWireHasSinkholeIP(cleanResp) {
		t.Fatalf("clean public A record falsely flagged as sinkhole")
	}
}

func TestPsiphonViaAetherChaining(t *testing.T) {
	// 1. PsiphonViaAether defaults to true when nil/omitted, respects explicit false/true
	var defaultProf ClientProfile
	if !defaultProf.isPsiphonViaAether() {
		t.Fatalf("expected nil PsiphonViaAether to default to true")
	}
	offVal := false
	offProf := ClientProfile{PsiphonViaAether: &offVal}
	if offProf.isPsiphonViaAether() {
		t.Fatalf("expected explicit PsiphonViaAether=false to return false")
	}
	onVal := true
	onProf := ClientProfile{PsiphonViaAether: &onVal}
	if !onProf.isPsiphonViaAether() {
		t.Fatalf("expected explicit PsiphonViaAether=true to return true")
	}

	// 2. TCP-over-SOCKS5 protocol plan filters UDP-only QUIC/WebRTC protocols when viaAether=true
	limAuto, initAuto, _ := buildPsiphonProtocolPlanForChain("auto", "auto", "auto", "", false, true)
	if len(limAuto) == 0 || containsStringFold(limAuto, "QUIC-OSSH") || containsStringFold(limAuto, "FRONTED-MEEK-QUIC-OSSH") {
		t.Fatalf("expected viaAether auto plan to keep TCP-only protocols without QUIC/WebRTC, got %v", limAuto)
	}
	if !containsStringFold(limAuto, "TLS-OSSH") || !containsStringFold(limAuto, "FRONTED-MEEK-OSSH") {
		t.Fatalf("expected TCP TLS-OSSH and FRONTED-MEEK-OSSH preserved in viaAether plan, got %v (init=%v)", limAuto, initAuto)
	}
	limDirectQuic, _, _ := buildPsiphonProtocolPlanForChain("direct", "quic-obfs", "auto", "", false, true)
	if len(limDirectQuic) == 0 || limDirectQuic[0] != "TLS-OSSH" || containsStringFold(limDirectQuic, "QUIC-OSSH") {
		t.Fatalf("expected direct quic-obfs fallback to TCP protocols led by TLS-OSSH when viaAether=true, got %v", limDirectQuic)
	}
	limCdnQuic, _, _ := buildPsiphonProtocolPlanForChain("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH", "", false, true)
	if len(limCdnQuic) == 0 || !containsStringFold(limCdnQuic, "FRONTED-MEEK-OSSH") || containsStringFold(limCdnQuic, "FRONTED-MEEK-QUIC-OSSH") {
		t.Fatalf("expected FRONTED-MEEK-QUIC-OSSH fallback to TCP fronted protocols when viaAether=true, got %v", limCdnQuic)
	}
	limConduit, _, _ := buildPsiphonProtocolPlanForChain("conduit", "auto", "auto", "", false, true)
	if containsStringFold(limConduit, "INPROXY-WEBRTC-OSSH") || containsStringFold(limConduit, "INPROXY-WEBRTC-QUIC-OSSH") {
		t.Fatalf("expected conduit under viaAether to avoid WebRTC UDP protocols, got %v", limConduit)
	}

	// 3. UpstreamProxyURL forces SOCKS5 bridge URL unconditionally when viaAether=true
	ap := netip.MustParseAddrPort("127.0.0.1:41234")
	if got := psiphonUpstreamProxyURLForChain("direct", "quic-obfs", "auto", ap, true); got != "socks5://127.0.0.1:41234" {
		t.Fatalf("expected viaAether upstream socks5 URL even for quic-obfs, got %q", got)
	}
	if got := psiphonUpstreamProxyURLForChain("cdn-fronting", "auto", "FRONTED-MEEK-QUIC-OSSH", ap, true); got != "socks5://127.0.0.1:41234" {
		t.Fatalf("expected viaAether upstream socks5 URL even for FRONTED-MEEK-QUIC-OSSH, got %q", got)
	}
	if got := psiphonUpstreamProxyURLForChain("direct", "quic-obfs", "auto", ap, false); got != "" {
		t.Fatalf("expected direct quic-obfs with viaAether=false to bypass SOCKS5 proxy, got %q", got)
	}

	// 4. Last-good compatibility isolates viaAether vs standalone Psiphon caches
	savedViaAether := psiphonLastGoodConfig{
		Mode:           "auto",
		DirectProto:    "auto",
		TunnelProtocol: "TLS-OSSH",
		ServerRegion:   "DE",
		ViaAether:      true,
	}
	if !isPsiphonLastGoodCompatibleWithChain("auto", "auto", "auto", "auto", "", "DE", true, savedViaAether) {
		t.Fatalf("matching viaAether=true saved config should be compatible")
	}
	if isPsiphonLastGoodCompatibleWithChain("auto", "auto", "auto", "auto", "", "DE", false, savedViaAether) {
		t.Fatalf("standalone Psiphon (viaAether=false) must reject cached viaAether=true entry")
	}

	// 5. Psiphon regime mapping for child Aether upstream
	if got := mapPsiphonRegimeToAether("blackout", true); got != "blackout" {
		t.Fatalf("expected blackout mapped to blackout, got %q", got)
	}
	if got := mapPsiphonRegimeToAether("hyper", false); got != "auto" {
		t.Fatalf("expected hyper without deepScan mapped to auto, got %q", got)
	}
	if got := mapPsiphonRegimeToAether("hyper", true); got != "severe" {
		t.Fatalf("expected hyper with deepScan mapped to severe, got %q", got)
	}

	// 6. Stopping an isolated child upstream Engine must preserve global TUN activeSocksTarget
	activeSocksTarget.Store("127.0.0.1:19999")
	defer activeSocksTarget.Store("")
	child := &Engine{
		stopCh:          make(chan struct{}),
		clientConns:     make(map[net.Conn]struct{}),
		isChildUpstream: true,
		profile:         ClientProfile{Mode: "aether"},
	}
	child.running.Store(true)
	child.Stop()
	if got := activeSocksTarget.Load(); got != "127.0.0.1:19999" {
		t.Fatalf("child Engine.Stop must not clear global activeSocksTarget, got %q", got)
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
        versionCode 11
        versionName '${safeVersion}'
        ndk {
            abiFilters 'arm64-v8a'
        }
    }

    signingConfigs {
        debug {
            storeFile file('ramer-debug.p12')
            storePassword 'android'
            keyAlias 'androiddebugkey'
            keyPassword 'android'
            storeType 'PKCS12'
            enableV1Signing true
            enableV2Signing true
            enableV3Signing true
        }
    }

    buildTypes {
        debug {
            signingConfig signingConfigs.debug
            minifyEnabled false
        }
        release {
            signingConfig signingConfigs.debug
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
        android:testOnly="false"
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

  const bgErrorBoxDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#FEF2F2" />
    <stroke android:width="1.2dp" android:color="#EF4444" />
    <corners android:radius="14dp" />
</shape>
`;

  const bgAppGradientXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="270"
        android:centerColor="#070E20"
        android:endColor="#030712"
        android:startColor="#050B1A" />
</shape>
`;

  const bgCardXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#0D162D"
                android:endColor="#080E1E"
                android:startColor="#152445" />
            <stroke
                android:width="1.2dp"
                android:color="#2B4272" />
            <corners android:radius="22dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#10FFFFFF" />
            <corners android:radius="21dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgCardAccentXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#062B28"
                android:endColor="#04151B"
                android:startColor="#0D473F" />
            <stroke
                android:width="1.5dp"
                android:color="#2DD4BF" />
            <corners android:radius="26dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#166EE7B7" />
            <corners android:radius="25dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgCardIndigoXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#0F183B"
                android:endColor="#080F24"
                android:startColor="#1C2B63" />
            <stroke
                android:width="1.4dp"
                android:color="#4962D8" />
            <corners android:radius="26dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#14A5B4FC" />
            <corners android:radius="25dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgInputXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="270"
        android:endColor="#060C1A"
        android:startColor="#0A1429" />
    <stroke
        android:width="1dp"
        android:color="#263B66" />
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
    <!-- Outer soft cyan aura -->
    <item>
        <shape android:shape="oval">
            <gradient
                android:centerColor="#2838BDF8"
                android:endColor="#0038BDF8"
                android:gradientRadius="84dp"
                android:startColor="#4038BDF8"
                android:type="radial" />
        </shape>
    </item>
    <!-- Middle frosted bevel ring -->
    <item
        android:bottom="10dp"
        android:left="10dp"
        android:right="10dp"
        android:top="10dp">
        <shape android:shape="oval">
            <gradient
                android:angle="315"
                android:centerColor="#132952"
                android:endColor="#091327"
                android:startColor="#244B8A" />
            <stroke
                android:width="3dp"
                android:color="#38BDF8" />
        </shape>
    </item>
    <!-- Inner subtle glass core sheen -->
    <item
        android:bottom="20dp"
        android:left="20dp"
        android:right="20dp"
        android:top="20dp">
        <shape android:shape="oval">
            <gradient
                android:angle="270"
                android:endColor="#0D1D3B"
                android:startColor="#1D3D75" />
            <stroke
                android:width="1dp"
                android:color="#407DD3FC" />
        </shape>
    </item>
</layer-list>
`;

  const bgPowerConnectingXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- Outer amber energy aura -->
    <item>
        <shape android:shape="oval">
            <gradient
                android:centerColor="#32FBBF24"
                android:endColor="#00FBBF24"
                android:gradientRadius="84dp"
                android:startColor="#55FBBF24"
                android:type="radial" />
        </shape>
    </item>
    <!-- Middle golden scanning ring -->
    <item
        android:bottom="10dp"
        android:left="10dp"
        android:right="10dp"
        android:top="10dp">
        <shape android:shape="oval">
            <gradient
                android:angle="315"
                android:centerColor="#4F2B06"
                android:endColor="#1B0E03"
                android:startColor="#854B0D" />
            <stroke
                android:width="3.5dp"
                android:color="#FBBF24" />
        </shape>
    </item>
    <!-- Inner warm amber core -->
    <item
        android:bottom="20dp"
        android:left="20dp"
        android:right="20dp"
        android:top="20dp">
        <shape android:shape="oval">
            <gradient
                android:angle="270"
                android:endColor="#291605"
                android:startColor="#6E3B0A" />
            <stroke
                android:width="1dp"
                android:color="#55FDE68A" />
        </shape>
    </item>
</layer-list>
`;

  const bgPowerConnectedXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- Outer emerald shield aura -->
    <item>
        <shape android:shape="oval">
            <gradient
                android:centerColor="#3534D399"
                android:endColor="#0034D399"
                android:gradientRadius="84dp"
                android:startColor="#6010B981"
                android:type="radial" />
        </shape>
    </item>
    <!-- Middle emerald core ring -->
    <item
        android:bottom="10dp"
        android:left="10dp"
        android:right="10dp"
        android:top="10dp">
        <shape android:shape="oval">
            <gradient
                android:angle="315"
                android:centerColor="#076B50"
                android:endColor="#032B23"
                android:startColor="#10A379" />
            <stroke
                android:width="3.5dp"
                android:color="#34D399" />
        </shape>
    </item>
    <!-- Inner crisp teal glass surface -->
    <item
        android:bottom="20dp"
        android:left="20dp"
        android:right="20dp"
        android:top="20dp">
        <shape android:shape="oval">
            <gradient
                android:angle="270"
                android:endColor="#053E32"
                android:startColor="#0E8768" />
            <stroke
                android:width="1dp"
                android:color="#556EE7B7" />
        </shape>
    </item>
</layer-list>
`;

  const bgPillBadgeXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#112242"
        android:startColor="#19335E" />
    <stroke
        android:width="1.2dp"
        android:color="#38BDF8" />
    <corners android:radius="24dp" />
</shape>
`;

  const icPowerSymbolXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="44dp"
    android:height="44dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,2.5 L12,11.2"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2.5" />
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M17.8,6.2 A8.2,8.2 0 1,1 6.2,6.2"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2.5" />
</vector>
`;

  const bgOrbPulseRingXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="oval">
    <solid android:color="#0E38BDF8" />
    <stroke
        android:width="1.5dp"
        android:color="#5538BDF8" />
</shape>
`;

  const bgOrbHaloXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:innerRadiusRatio="2.18"
    android:shape="ring"
    android:thicknessRatio="42"
    android:useLevel="false">
    <gradient
        android:centerColor="#4438BDF8"
        android:endColor="#0038BDF8"
        android:startColor="#E638BDF8"
        android:type="sweep" />
</shape>
`;

  const bgBottomDockXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:endColor="#FA050B18"
                android:startColor="#F20E1932" />
            <stroke
                android:width="1.2dp"
                android:color="#314878" />
            <corners android:radius="28dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#12FFFFFF" />
            <corners android:radius="27dp" />
        </shape>
    </item>
</layer-list>
`;

  const icNotifLockOpenXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <!-- Open padlock shackle lifted and swung right -->
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M16.5,9.5 V6.75 C16.5,4.26 14.49,2.25 12,2.25 C9.85,2.25 8.05,3.75 7.6,5.76"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeLineJoin="round"
        android:strokeWidth="2.1" />
    <!-- Padlock body -->
    <path
        android:fillColor="#FFFFFF"
        android:pathData="M6.5,10 H17.5 C18.88,10 20,11.12 20,12.5 V19.5 C20,20.88 18.88,22 17.5,22 H6.5 C5.12,22 4,20.88 4,19.5 V12.5 C4,11.12 5.12,10 6.5,10 Z M12,13.6 C11.06,13.6 10.3,14.36 10.3,15.3 C10.3,15.96 10.68,16.54 11.24,16.82 V18.6 C11.24,19.02 11.58,19.36 12,19.36 C12.42,19.36 12.76,19.02 12.76,18.6 V16.82 C13.32,16.54 13.7,15.96 13.7,15.3 C13.7,14.36 12.94,13.6 12,13.6 Z"
        android:fillType="evenOdd" />
</vector>
`;

  const icNotifLockClosedXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <!-- Closed padlock shackle firmly locked -->
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M7.5,10 V6.75 C7.5,4.26 9.51,2.25 12,2.25 C14.49,2.25 16.5,4.26 16.5,6.75 V10"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeLineJoin="round"
        android:strokeWidth="2.1" />
    <!-- Padlock body with shield keyhole cutout -->
    <path
        android:fillColor="#FFFFFF"
        android:pathData="M6.5,10 H17.5 C18.88,10 20,11.12 20,12.5 V19.5 C20,20.88 18.88,22 17.5,22 H6.5 C5.12,22 4,20.88 4,19.5 V12.5 C4,11.12 5.12,10 6.5,10 Z M12,13.6 C11.06,13.6 10.3,14.36 10.3,15.3 C10.3,15.96 10.68,16.54 11.24,16.82 V18.6 C11.24,19.02 11.58,19.36 12,19.36 C12.42,19.36 12.76,19.02 12.76,18.6 V16.82 C13.32,16.54 13.7,15.96 13.7,15.3 C13.7,14.36 12.94,13.6 12,13.6 Z"
        android:fillType="evenOdd" />
</vector>
`;

  const bgCountryBadgeXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#072726"
        android:startColor="#0D3B38" />
    <stroke
        android:width="1.1dp"
        android:color="#34D399" />
    <corners android:radius="14dp" />
</shape>
`;

  const bgSectionGlassXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="315"
        android:centerColor="#091328"
        android:endColor="#060B18"
        android:startColor="#0E1B37" />
    <stroke
        android:width="1dp"
        android:color="#22365E" />
    <corners android:radius="16dp" />
</shape>
`;

  const bgSwitchCardXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#081124"
        android:startColor="#101D3B" />
    <stroke
        android:width="1dp"
        android:color="#2B4272" />
    <corners android:radius="16dp" />
</shape>
`;

  const bgHeaderGlassXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#99070D1D"
                android:startColor="#CC111E3C" />
            <stroke
                android:width="1dp"
                android:color="#283F6B" />
            <corners android:radius="20dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#10FFFFFF" />
            <corners android:radius="19dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgTelemetryDownXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#07121E"
                android:startColor="#0C262B" />
            <stroke
                android:width="1dp"
                android:color="#1F5E55" />
            <corners android:radius="18dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#1234D399" />
            <corners android:radius="17dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgTelemetryUpXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#071022"
                android:startColor="#0D223D" />
            <stroke
                android:width="1dp"
                android:color="#224C7A" />
            <corners android:radius="18dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#1238BDF8" />
            <corners android:radius="17dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgBtnTileIdleXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:endColor="#0A1326"
                android:startColor="#132140" />
            <stroke
                android:width="1dp"
                android:color="#283E6B" />
            <corners android:radius="14dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#0CFFFFFF" />
            <corners android:radius="13dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgBtnTileActiveTealXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#097969"
                android:startColor="#14B8A6" />
            <stroke
                android:width="1.2dp"
                android:color="#5EEAD4" />
            <corners android:radius="14dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#20FFFFFF" />
            <corners android:radius="13dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgBtnTileActiveIndigoXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#4338CA"
                android:startColor="#6366F1" />
            <stroke
                android:width="1.2dp"
                android:color="#A5B4FC" />
            <corners android:radius="14dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#20FFFFFF" />
            <corners android:radius="13dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgBtnTileActiveSkyXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#0369A1"
                android:startColor="#0EA5E9" />
            <stroke
                android:width="1.2dp"
                android:color="#7DD3FC" />
            <corners android:radius="14dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#20FFFFFF" />
            <corners android:radius="13dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgBtnCtaEmeraldXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#059669"
                android:startColor="#34D399" />
            <stroke
                android:width="1dp"
                android:color="#A7F3D0" />
            <corners android:radius="16dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#24FFFFFF" />
            <corners android:radius="15dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgBtnCtaIndigoXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#4F46E5"
                android:startColor="#818CF8" />
            <stroke
                android:width="1dp"
                android:color="#C7D2FE" />
            <corners android:radius="16dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#24FFFFFF" />
            <corners android:radius="15dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgNavActiveXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#0D9488"
                android:startColor="#14B8A6" />
            <stroke
                android:width="1dp"
                android:color="#5EEAD4" />
            <corners android:radius="22dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#22FFFFFF" />
            <corners android:radius="21dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgNavIdleXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <solid android:color="#00000000" />
    <corners android:radius="22dp" />
</shape>
`;

  const bgAppGradientDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="270"
        android:centerColor="#DCE6F5"
        android:endColor="#CFDCEF"
        android:startColor="#E8F0FA" />
</shape>
`;

  const bgHeaderGlassDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#F5F8FC"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1.1dp"
                android:color="#94A3B8" />
            <corners android:radius="20dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#60FFFFFF" />
            <corners android:radius="19dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgBottomDockDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:endColor="#F1F5F9"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1.2dp"
                android:color="#94A3B8" />
            <corners android:radius="28dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#80FFFFFF" />
            <corners android:radius="27dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgCardDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#FFFFFF"
                android:endColor="#F8FAFC"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1.2dp"
                android:color="#94A3B8" />
            <corners android:radius="22dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#60FFFFFF" />
            <corners android:radius="21dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgCardIndigoDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#F5F9FF"
                android:endColor="#EAF1FE"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1.4dp"
                android:color="#60A5FA" />
            <corners android:radius="26dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#80FFFFFF" />
            <corners android:radius="25dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgCardAccentDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#ECFDF5"
                android:endColor="#D1FAE5"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1.5dp"
                android:color="#10B981" />
            <corners android:radius="26dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#80FFFFFF" />
            <corners android:radius="25dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgSectionGlassDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="315"
        android:centerColor="#EDF2F9"
        android:endColor="#E5ECF6"
        android:startColor="#F1F5F9" />
    <stroke
        android:width="1dp"
        android:color="#CBD5E1" />
    <corners android:radius="16dp" />
</shape>
`;

  const bgSwitchCardDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#F8FAFC"
        android:startColor="#FFFFFF" />
    <stroke
        android:width="1.1dp"
        android:color="#B8C6D8" />
    <corners android:radius="16dp" />
</shape>
`;

  const bgInputDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="270"
        android:endColor="#F8FAFC"
        android:startColor="#FFFFFF" />
    <stroke
        android:width="1.2dp"
        android:color="#94A3B8" />
    <corners android:radius="14dp" />
</shape>
`;

  const bgBtnTileIdleDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:endColor="#EAF0F6"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1.1dp"
                android:color="#94A3B8" />
            <corners android:radius="14dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#60FFFFFF" />
            <corners android:radius="13dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgTelemetryDownDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#ECFDF5"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1dp"
                android:color="#6EE7B7" />
            <corners android:radius="18dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#4010B981" />
            <corners android:radius="17dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgTelemetryUpDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:endColor="#EFF6FF"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1dp"
                android:color="#7DD3FC" />
            <corners android:radius="18dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#300284C7" />
            <corners android:radius="17dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgPillBadgeDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#E0F2FE"
        android:startColor="#F0F9FF" />
    <stroke
        android:width="1.2dp"
        android:color="#0284C7" />
    <corners android:radius="24dp" />
</shape>
`;

  const bgPowerIdleDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- Outer soft sky aura -->
    <item>
        <shape android:shape="oval">
            <gradient
                android:centerColor="#300284C7"
                android:endColor="#000284C7"
                android:gradientRadius="84dp"
                android:startColor="#480284C7"
                android:type="radial" />
        </shape>
    </item>
    <!-- Middle frosted bevel ring -->
    <item
        android:bottom="10dp"
        android:left="10dp"
        android:right="10dp"
        android:top="10dp">
        <shape android:shape="oval">
            <gradient
                android:angle="315"
                android:centerColor="#E0F2FE"
                android:endColor="#BAE6FD"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="3dp"
                android:color="#0284C7" />
        </shape>
    </item>
    <!-- Inner subtle glass core sheen -->
    <item
        android:bottom="20dp"
        android:left="20dp"
        android:right="20dp"
        android:top="20dp">
        <shape android:shape="oval">
            <gradient
                android:angle="270"
                android:endColor="#E2E8F0"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1dp"
                android:color="#7DD3FC" />
        </shape>
    </item>
</layer-list>
`;

  const bgCodeBoxDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android" android:shape="rectangle">
    <solid android:color="#F8FAFC" />
    <stroke android:width="1.1dp" android:color="#94A3B8" />
    <corners android:radius="12dp" />
</shape>
`;

  const bgNavIdleDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <solid android:color="#00000000" />
    <corners android:radius="22dp" />
</shape>
`;

  const bgPickerDialogXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#0B1328"
                android:endColor="#060B18"
                android:startColor="#132142" />
            <stroke
                android:width="1.5dp"
                android:color="#3B82F6" />
            <corners android:radius="26dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#12FFFFFF" />
            <corners android:radius="25dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgPickerDialogDayXml = `<?xml version="1.0" encoding="utf-8"?>
<layer-list xmlns:android="http://schemas.android.com/apk/res/android">
    <item>
        <shape android:shape="rectangle">
            <gradient
                android:angle="315"
                android:centerColor="#F8FAFC"
                android:endColor="#EFF6FF"
                android:startColor="#FFFFFF" />
            <stroke
                android:width="1.5dp"
                android:color="#60A5FA" />
            <corners android:radius="26dp" />
        </shape>
    </item>
    <item
        android:bottom="1dp"
        android:left="1dp"
        android:right="1dp"
        android:top="1dp">
        <shape android:shape="rectangle">
            <gradient
                android:angle="270"
                android:centerColor="#00FFFFFF"
                android:endColor="#00FFFFFF"
                android:startColor="#80FFFFFF" />
            <corners android:radius="25dp" />
        </shape>
    </item>
</layer-list>
`;

  const bgPickerItemXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#0C1730"
        android:startColor="#132245" />
    <stroke
        android:width="1dp"
        android:color="#233761" />
    <corners android:radius="14dp" />
</shape>
`;

  const bgPickerItemActiveXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#0E2E4A"
        android:startColor="#174469" />
    <stroke
        android:width="1.4dp"
        android:color="#38BDF8" />
    <corners android:radius="14dp" />
</shape>
`;

  const bgPickerItemDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#F1F5F9"
        android:startColor="#FFFFFF" />
    <stroke
        android:width="1dp"
        android:color="#CBD5E1" />
    <corners android:radius="14dp" />
</shape>
`;

  const bgPickerItemActiveDayXml = `<?xml version="1.0" encoding="utf-8"?>
<shape xmlns:android="http://schemas.android.com/apk/res/android"
    android:shape="rectangle">
    <gradient
        android:angle="0"
        android:endColor="#DBEAFE"
        android:startColor="#E0F2FE" />
    <stroke
        android:width="1.4dp"
        android:color="#0284C7" />
    <corners android:radius="14dp" />
</shape>
`;

  const icProtoWarpXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="#FFFFFF"
        android:pathData="M13,2L4,14h6l-1,8l9,-12h-6l1,-8z" />
</vector>
`;

  const icProtoPsiphonXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,2.5A9.5,9.5 0 1,0 12,21.5A9.5,9.5 0 1,0 12,2.5z"
        android:strokeColor="#FFFFFF"
        android:strokeWidth="2" />
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M2.8,12H21.2M12,2.5C15.2,5.6 15.2,18.4 12,21.5M12,2.5C8.8,5.6 8.8,18.4 12,21.5"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="1.6" />
</vector>
`;

  const icProtoV2rayXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,2.5L4.5,5.8v5.5c0,4.9 3.2,9.3 7.5,10.5c4.3,-1.2 7.5,-5.6 7.5,-10.5V5.8L12,2.5z"
        android:strokeColor="#FFFFFF"
        android:strokeLineJoin="round"
        android:strokeWidth="2" />
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M9,12.2l2,2l4.2,-4.2"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeLineJoin="round"
        android:strokeWidth="2" />
</vector>
`;

  const icProtoIkev2Xml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M7,10.5V7.5a5,5 0 0,1 10,0v3"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2" />
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M6,10.5h12c1.1,0 2,0.9 2,2v7c0,1.1 -0.9,2 -2,2H6c-1.1,0 -2,-0.9 -2,-2v-7c0,-1.1 0.9,-2 2,-2z"
        android:strokeColor="#FFFFFF"
        android:strokeWidth="2" />
    <path
        android:fillColor="#FFFFFF"
        android:pathData="M12,14.5a1.5,1.5 0 1,0 0,3a1.5,1.5 0 1,0 0,-3z" />
</vector>
`;

  const icProtoDnsXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M21,3L10,14M21,3l-6.5,18l-3.8,-7.7L3,9.5L21,3z"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeLineJoin="round"
        android:strokeWidth="2" />
</vector>
`;

  const icNavConnectXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,3v8"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2.2" />
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M17.3,6.7A7.5,7.5 0 1,1 6.7,6.7"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2.2" />
</vector>
`;

  const icNavConfigsXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M4,7h16M4,12h16M4,17h16"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2" />
    <path
        android:fillColor="#FFFFFF"
        android:pathData="M8,5a2,2 0 1,0 0,4a2,2 0 1,0 0,-4zM16,10a2,2 0 1,0 0,4a2,2 0 1,0 0,-4zM10,15a2,2 0 1,0 0,4a2,2 0 1,0 0,-4z" />
</vector>
`;

  const icNavSettingsXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="18dp"
    android:height="18dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,8.5a3.5,3.5 0 1,0 0,7a3.5,3.5 0 1,0 0,-7z"
        android:strokeColor="#FFFFFF"
        android:strokeWidth="2" />
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,2.5v2.2M12,19.3v2.2M4.8,5.8l1.6,1.6M17.6,18.6l1.6,1.6M2.5,12h2.2M19.3,12h2.2M4.8,18.2l1.6,-1.6M17.6,5.4l1.6,-1.6"
        android:strokeColor="#FFFFFF"
        android:strokeLineCap="round"
        android:strokeWidth="2" />
</vector>
`;

  const icSpeedDownXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="16dp"
    android:height="16dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,4v14m0,0l-5.5,-5.5M12,18l5.5,-5.5"
        android:strokeColor="#34D399"
        android:strokeLineCap="round"
        android:strokeLineJoin="round"
        android:strokeWidth="2.4" />
</vector>
`;

  const icSpeedUpXml = `<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="16dp"
    android:height="16dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="@android:color/transparent"
        android:pathData="M12,20V6m0,0l-5.5,5.5M12,6l5.5,5.5"
        android:strokeColor="#38BDF8"
        android:strokeLineCap="round"
        android:strokeLineJoin="round"
        android:strokeWidth="2.4" />
</vector>
`;

  const mainLayoutXml = `<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:id="@+id/rootContainer"
    android:layout_width="match_parent"
    android:layout_height="match_parent"
    android:background="@drawable/bg_app_gradient"
    android:layoutDirection="rtl"
    android:orientation="vertical">

    <!-- Floating Glass Branded Top Bar with RAM VPN Logo -->
    <LinearLayout
        android:id="@+id/headerGlassBar"
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:layout_marginStart="14dp"
        android:layout_marginTop="10dp"
        android:layout_marginEnd="14dp"
        android:layout_marginBottom="6dp"
        android:background="@drawable/bg_header_glass"
        android:elevation="4dp"
        android:gravity="center_vertical"
        android:orientation="horizontal"
        android:paddingStart="14dp"
        android:paddingTop="10dp"
        android:paddingEnd="14dp"
        android:paddingBottom="10dp">

        <ImageView
            android:id="@+id/brandLogoImage"
            android:layout_width="40dp"
            android:layout_height="40dp"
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
                android:id="@+id/headerTitleText"
                android:layout_width="wrap_content"
                android:layout_height="wrap_content"
                android:letterSpacing="0.04"
                android:text="RAM VPN"
                android:textColor="#F8FAFC"
                android:textSize="19sp"
                android:textStyle="bold" />

            <TextView
                android:id="@+id/headerSubtitleText"
                android:layout_width="wrap_content"
                android:layout_height="wrap_content"
                android:text="Matin Zero · Aether رایگان"
                android:textColor="#38BDF8"
                android:textSize="11sp"
                android:textStyle="bold" />
        </LinearLayout>

        <TextView
            android:id="@+id/transportChipText"
            android:layout_width="wrap_content"
            android:layout_height="wrap_content"
            android:background="@drawable/bg_pill_badge"
            android:paddingStart="14dp"
            android:paddingTop="6dp"
            android:paddingEnd="14dp"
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
        android:clipToPadding="false"
        android:fillViewport="true"
        android:scrollbars="none">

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

                <!-- Modern Cyber-Glass Hero Power Toggle Card -->
                <LinearLayout
                    android:id="@+id/heroCard"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:background="@drawable/bg_card_indigo"
                    android:elevation="6dp"
                    android:gravity="center_horizontal"
                    android:orientation="vertical"
                    android:paddingStart="18dp"
                    android:paddingTop="20dp"
                    android:paddingEnd="18dp"
                    android:paddingBottom="18dp">

                    <FrameLayout
                        android:id="@+id/heroOrbContainer"
                        android:layout_width="224dp"
                        android:layout_height="224dp"
                        android:clipChildren="false"
                        android:clipToPadding="false">

                        <View
                            android:id="@+id/orbPulseRingOuter"
                            android:layout_width="216dp"
                            android:layout_height="216dp"
                            android:layout_gravity="center"
                            android:alpha="0"
                            android:background="@drawable/bg_orb_pulse_ring" />

                        <View
                            android:id="@+id/orbPulseRingInner"
                            android:layout_width="186dp"
                            android:layout_height="186dp"
                            android:layout_gravity="center"
                            android:alpha="0.35"
                            android:background="@drawable/bg_orb_pulse_ring" />

                        <View
                            android:id="@+id/orbHaloSpinner"
                            android:layout_width="184dp"
                            android:layout_height="184dp"
                            android:layout_gravity="center"
                            android:alpha="0.45"
                            android:background="@drawable/bg_orb_halo" />

                        <LinearLayout
                            android:id="@+id/connectButton"
                            android:layout_width="162dp"
                            android:layout_height="162dp"
                            android:layout_gravity="center"
                            android:background="@drawable/bg_power_idle"
                            android:clickable="true"
                            android:elevation="8dp"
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
                    </FrameLayout>

                    <TextView
                        android:id="@+id/statusText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:gravity="center"
                        android:text="آماده اتصال"
                        android:textColor="#F8FAFC"
                        android:textSize="16sp"
                        android:textStyle="bold" />

                    <LinearLayout
                        android:id="@+id/connectedCountryBadge"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_country_badge"
                        android:gravity="center_vertical"
                        android:orientation="horizontal"
                        android:paddingStart="14dp"
                        android:paddingTop="5dp"
                        android:paddingEnd="14dp"
                        android:paddingBottom="5dp"
                        android:visibility="gone">

                        <TextView
                            android:id="@+id/connectedFlagText"
                            android:layout_width="wrap_content"
                            android:layout_height="wrap_content"
                            android:layout_marginEnd="6dp"
                            android:text=""
                            android:textSize="15sp" />

                        <TextView
                            android:id="@+id/connectedCountryNameText"
                            android:layout_width="wrap_content"
                            android:layout_height="wrap_content"
                            android:text=""
                            android:textColor="#6EE7B7"
                            android:textSize="12.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/connectionTimerText"
                        android:layout_width="wrap_content"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="7dp"
                        android:background="@drawable/bg_pill_badge"
                        android:fontFamily="monospace"
                        android:paddingStart="16dp"
                        android:paddingTop="4dp"
                        android:paddingEnd="16dp"
                        android:paddingBottom="4dp"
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
                        android:layout_marginTop="6dp"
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
                            android:layout_height="34dp"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:stateListAnimator="@null"
                            android:text="متوجه شدم"
                            android:textAllCaps="false"
                            android:textColor="#FECACA"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <!-- Live Telemetry Glass Cards -->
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
                            android:background="@drawable/bg_telemetry_down"
                            android:gravity="center"
                            android:orientation="vertical"
                            android:padding="12dp">

                            <LinearLayout
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:gravity="center_vertical"
                                android:orientation="horizontal">

                                <ImageView
                                    android:layout_width="14dp"
                                    android:layout_height="14dp"
                                    android:layout_marginEnd="5dp"
                                    android:contentDescription="دریافت"
                                    android:src="@drawable/ic_speed_down" />

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:text="دریافت"
                                    android:textColor="#6EE7B7"
                                    android:textSize="11.5sp"
                                    android:textStyle="bold" />
                            </LinearLayout>

                            <TextView
                                android:id="@+id/downTrafficText"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginTop="4dp"
                                android:fontFamily="monospace"
                                android:text="0 B"
                                android:textColor="#34D399"
                                android:textDirection="ltr"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_marginStart="6dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_telemetry_up"
                            android:gravity="center"
                            android:orientation="vertical"
                            android:padding="12dp">

                            <LinearLayout
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:gravity="center_vertical"
                                android:orientation="horizontal">

                                <ImageView
                                    android:layout_width="14dp"
                                    android:layout_height="14dp"
                                    android:layout_marginEnd="5dp"
                                    android:contentDescription="ارسال"
                                    android:src="@drawable/ic_speed_up" />

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:text="ارسال"
                                    android:textColor="#7DD3FC"
                                    android:textSize="11.5sp"
                                    android:textStyle="bold" />
                            </LinearLayout>

                            <TextView
                                android:id="@+id/upTrafficText"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginTop="4dp"
                                android:fontFamily="monospace"
                                android:text="0 B"
                                android:textColor="#38BDF8"
                                android:textDirection="ltr"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>
                </LinearLayout>

                <!-- Protocol Picker Card (5 Distinct Layered Tiles) -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:elevation="4dp"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="انتخاب سرویس و پروتکل اتصال"
                        android:textColor="#F8FAFC"
                        android:textSize="14sp"
                        android:textStyle="bold" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="11dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/protoWarpBtn"
                            android:layout_width="0dp"
                            android:layout_height="46dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:drawablePadding="6dp"
                            android:drawableStart="@drawable/ic_proto_warp"
                            android:gravity="center"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:stateListAnimator="@null"
                            android:text="Aether رایگان"
                            android:textAllCaps="false"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/protoPsiphonBtn"
                            android:layout_width="0dp"
                            android:layout_height="46dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:drawablePadding="6dp"
                            android:drawableStart="@drawable/ic_proto_psiphon"
                            android:gravity="center"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:stateListAnimator="@null"
                            android:text="Psiphon رایگان"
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
                            android:layout_height="46dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:drawablePadding="6dp"
                            android:drawableStart="@drawable/ic_proto_v2ray"
                            android:gravity="center"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:stateListAnimator="@null"
                            android:text="کانفیگ V2Ray"
                            android:textAllCaps="false"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/protoLegacyBtn"
                            android:layout_width="0dp"
                            android:layout_height="46dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:drawablePadding="6dp"
                            android:drawableStart="@drawable/ic_proto_ikev2"
                            android:gravity="center"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:stateListAnimator="@null"
                            android:text="IKEv2 EAP"
                            android:textAllCaps="false"
                            android:textSize="11.5sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <Button
                        android:id="@+id/protoDnsBtn"
                        android:layout_width="match_parent"
                        android:layout_height="44dp"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_btn_tile_idle"
                        android:drawablePadding="6dp"
                        android:drawableStart="@drawable/ic_proto_dns"
                        android:gravity="center"
                        android:paddingStart="14dp"
                        android:paddingEnd="14dp"
                        android:stateListAnimator="@null"
                        android:text="تونل DNS (فقط تلگرام در زمان قطعی)"
                        android:textAllCaps="false"
                        android:textSize="11.5sp"
                        android:textStyle="bold" />

                    <!-- Clean 1-box summary of currently selected protocol -->
                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_section_glass"
                        android:gravity="center_vertical"
                        android:orientation="horizontal"
                        android:padding="11dp">

                        <TextView
                            android:id="@+id/homeProtocolSummaryText"
                            android:layout_width="0dp"
                            android:layout_height="wrap_content"
                            android:layout_weight="1"
                            android:text="آماده اتصال به شبکه Aether (MASQUE / WireGuard)"
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />

                        <Button
                            android:id="@+id/btnHomeQuickAction"
                            android:layout_width="wrap_content"
                            android:layout_height="34dp"
                            android:layout_marginStart="8dp"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:stateListAnimator="@null"
                            android:text="تنظیم"
                            android:textAllCaps="false"
                            android:textColor="#38BDF8"
                            android:textSize="11sp"
                            android:textStyle="bold" />
                    </LinearLayout>
                </LinearLayout>

                <!-- Dynamic Network Mode Switcher (Per-Protocol Rules) -->
                <LinearLayout
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginTop="12dp"
                    android:background="@drawable/bg_card"
                    android:elevation="4dp"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="حالت شبکه و دور زدن فیلترینگ"
                        android:textColor="#F8FAFC"
                        android:textSize="14sp"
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
                        android:layout_marginTop="11dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/regimeAutoBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="3dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="خودکار مستقیم (Auto)"
                            android:textAllCaps="false"
                            android:textSize="11sp"
                            android:textStyle="bold"
                            android:visibility="gone" />

                        <Button
                            android:id="@+id/regimeMasqueBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="3dp"
                            android:layout_marginEnd="3dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="MASQUE"
                            android:textAllCaps="false"
                            android:textSize="11sp"
                            android:textStyle="bold"
                            android:visibility="gone" />

                        <Button
                            android:id="@+id/regimeMciBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="3dp"
                            android:layout_marginEnd="3dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="ghost-MASQUE"
                            android:textAllCaps="false"
                            android:textSize="11sp"
                            android:textStyle="bold"
                            android:visibility="gone" />

                        <Button
                            android:id="@+id/regimeStandardBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="3dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="عادی / مستقیم"
                            android:textAllCaps="false"
                            android:textSize="11sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/regimeHyperBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="هایپر پرسرعت (Hyper)"
                            android:textAllCaps="false"
                            android:textSize="11sp"
                            android:textStyle="bold"
                            android:visibility="gone" />

                        <Button
                            android:id="@+id/regimeNormalBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:stateListAnimator="@null"
                            android:text="DPI عادی"
                            android:textAllCaps="false"
                            android:textSize="11sp"
                            android:textStyle="bold" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:orientation="horizontal">

                        <Button
                            android:id="@+id/regimeExtremeBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginEnd="3dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="فیلترینگ شدید"
                            android:textAllCaps="false"
                            android:textSize="10.5sp"
                            android:textStyle="bold"
                            android:visibility="gone" />

                        <Button
                            android:id="@+id/regimeSevereBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="3dp"
                            android:layout_marginEnd="3dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="اختلال شدید"
                            android:textAllCaps="false"
                            android:textSize="10.5sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/regimeBlackoutBtn"
                            android:layout_width="0dp"
                            android:layout_height="42dp"
                            android:layout_marginStart="3dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="4dp"
                            android:paddingEnd="4dp"
                            android:stateListAnimator="@null"
                            android:text="قطعی ۱۸-۱۹ دی"
                            android:textAllCaps="false"
                            android:textSize="10.5sp"
                            android:textStyle="bold" />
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
                    android:background="@drawable/bg_section_glass"
                    android:elevation="3dp"
                    android:orientation="horizontal"
                    android:padding="5dp">

                    <Button
                        android:id="@+id/subTabV2ray"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:background="@drawable/bg_btn_tile_idle"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="V2Ray"
                        android:textAllCaps="false"
                        android:textSize="10.5sp"
                        android:textStyle="bold" />

                    <Button
                        android:id="@+id/subTabWarp"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:background="@drawable/bg_btn_tile_idle"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="Aether"
                        android:textAllCaps="false"
                        android:textSize="10.5sp"
                        android:textStyle="bold" />

                    <Button
                        android:id="@+id/subTabPsiphon"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1.15"
                        android:background="@drawable/bg_btn_tile_idle"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="Psiphon"
                        android:textAllCaps="false"
                        android:textSize="10.5sp"
                        android:textStyle="bold" />

                    <Button
                        android:id="@+id/subTabLegacy"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="1"
                        android:background="@drawable/bg_btn_tile_idle"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="IKEv2"
                        android:textAllCaps="false"
                        android:textSize="10.5sp"
                        android:textStyle="bold" />

                    <Button
                        android:id="@+id/subTabDns"
                        android:layout_width="0dp"
                        android:layout_height="38dp"
                        android:layout_margin="2dp"
                        android:layout_weight="0.9"
                        android:background="@drawable/bg_btn_tile_idle"
                        android:paddingStart="2dp"
                        android:paddingEnd="2dp"
                        android:stateListAnimator="@null"
                        android:text="DNS"
                        android:textAllCaps="false"
                        android:textSize="10.5sp"
                        android:textStyle="bold" />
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
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp">

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/btnPasteV2rayUri"
                                android:layout_width="0dp"
                                android:layout_height="40dp"
                                android:layout_marginEnd="4dp"
                                android:layout_weight="1.2"
                                android:background="@drawable/bg_btn_tile_active_teal"
                                android:stateListAnimator="@null"
                                android:text="چسباندن از کلیپ‌بورد"
                                android:textAllCaps="false"
                                android:textColor="#FFFFFF"
                                android:textSize="11.5sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/btnLoadSampleUri"
                                android:layout_width="0dp"
                                android:layout_height="40dp"
                                android:layout_marginStart="2dp"
                                android:layout_marginEnd="2dp"
                                android:layout_weight="0.8"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="نمونه"
                                android:textAllCaps="false"
                                android:textColor="#CBD5E1"
                                android:textSize="11.5sp" />

                            <Button
                                android:id="@+id/btnClearV2rayUri"
                                android:layout_width="0dp"
                                android:layout_height="40dp"
                                android:layout_marginStart="4dp"
                                android:layout_weight="0.7"
                                android:background="@drawable/bg_btn_tile_idle"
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
                                android:layout_height="44dp"
                                android:layout_marginEnd="6dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="افزودن به لیست"
                                android:textAllCaps="false"
                                android:textColor="#E2E8F0"
                                android:textSize="12sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/btnApplyV2ray"
                                android:layout_width="0dp"
                                android:layout_height="44dp"
                                android:layout_weight="1.3"
                                android:background="@drawable/bg_btn_cta_emerald"
                                android:stateListAnimator="@null"
                                android:text="انتخاب و اتصال V2Ray"
                                android:textAllCaps="false"
                                android:textColor="#042F2E"
                                android:textSize="12.5sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp">

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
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
                                android:background="@drawable/bg_btn_tile_idle"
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
                            android:layout_marginTop="8dp"
                            android:orientation="vertical" />
                    </LinearLayout>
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
                        android:text="مدیریت Aether کلودفلر و آی‌پی سریع"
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
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="10dp"
                            android:paddingEnd="10dp"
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
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp">

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/btnGenerateWarp"
                                android:layout_width="0dp"
                                android:layout_height="44dp"
                                android:layout_marginEnd="6dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_active_teal"
                                android:stateListAnimator="@null"
                                android:text="ساخت کلید جدید"
                                android:textAllCaps="false"
                                android:textColor="#FFFFFF"
                                android:textSize="12sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/btnScanIps"
                                android:layout_width="0dp"
                                android:layout_height="44dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="اسکن و ذخیره IP تمیز"
                                android:textAllCaps="false"
                                android:textColor="#E2E8F0"
                                android:textSize="12sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="10dp"
                            android:background="@drawable/bg_switch_card"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="12dp"
                            android:paddingTop="10dp"
                            android:paddingEnd="12dp"
                            android:paddingBottom="10dp">

                            <LinearLayout
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_marginEnd="8dp"
                                android:layout_weight="1"
                                android:orientation="vertical">

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:text="Deep Scan (اسکن عمیق Aether)"
                                    android:textColor="#F8FAFC"
                                    android:textSize="12.5sp"
                                    android:textStyle="bold" />

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:layout_marginTop="2dp"
                                    android:text="جستجوی گسترده روی رنج‌های بیشتر و پورت‌های جایگزین کلودفلر"
                                    android:textColor="#94A3B8"
                                    android:textSize="10.5sp" />
                            </LinearLayout>

                            <androidx.appcompat.widget.SwitchCompat
                                android:id="@+id/switchWarpDeepScan"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:checked="false" />
                        </LinearLayout>

                        <TextView
                            android:id="@+id/scanResultsText"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_input"
                            android:padding="10dp"
                            android:text="اسکن واقعی با هندشیک Noise-IK روی IPها و پورت‌های تمیز کلودفلر انجام می‌شود."
                            android:textColor="#CBD5E1"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp">

                        <LinearLayout
                            android:id="@+id/aetherProtoPickerBtn"
                            android:layout_width="match_parent"
                            android:layout_height="44dp"
                            android:layout_marginBottom="8dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/aetherProtoValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="پروتکل: خودکار مستقیم (MASQUE H2 + پشتیبان)"
                                android:textColor="#F8FAFC"
                                android:textSize="12sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#38BDF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:id="@+id/aetherTransportPickerBtn"
                            android:layout_width="match_parent"
                            android:layout_height="44dp"
                            android:layout_marginBottom="8dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/aetherTransportValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="ترنسپورت: خودکار سریع (HTTP/2 TCP اولویت مستقیم)"
                                android:textColor="#F8FAFC"
                                android:textSize="12sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#38BDF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:id="@+id/warpEndpointPickerBtn"
                            android:layout_width="match_parent"
                            android:layout_height="46dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/warpEndpointValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="خودکار هوشمند (رقابت همزمان رنج‌های تمیز کلودفلر)"
                                android:textColor="#F8FAFC"
                                android:textSize="12.5sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#38BDF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>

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
                                android:hint="IP دلخواه Aether (خالی = خودکار)"
                                android:paddingStart="12dp"
                                android:paddingEnd="12dp"
                                android:singleLine="true"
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
                                android:hint="پورت (خودکار)"
                                android:inputType="number"
                                android:paddingStart="12dp"
                                android:paddingEnd="12dp"
                                android:singleLine="true"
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
                            android:text="حساب Aether هنگام اتصال خودکار ثبت و ذخیره می‌شود."
                            android:textColor="#34D399"
                            android:textSize="11.5sp" />
                    </LinearLayout>

                    <Button
                        android:id="@+id/btnApplyWarp"
                        android:layout_width="match_parent"
                        android:layout_height="48dp"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_btn_cta_emerald"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال Aether"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13.5sp"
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
                        android:text="سایفون هوشمند چندحالته (Psiphon)"
                        android:textColor="#F8FAFC"
                        android:textSize="14.5sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="اولین تست با آخرین اتصال موفق، تست تمام کشورها (آلمان، هلند، انگلیس، آمریکا، ژاپن و...) برای بالاترین سرعت، ترکیب توربو ضدافت و CDN Fronting با پایداری کامل"
                        android:textColor="#A5B4FC"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp">

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="حالت تونل Psiphon:"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/psiphonModeAutoBtn"
                                android:layout_width="0dp"
                                android:layout_height="40dp"
                                android:layout_marginEnd="4dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="خودکار (Auto)"
                                android:textAllCaps="false"
                                android:textSize="11sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/psiphonModeTurboBtn"
                                android:layout_width="0dp"
                                android:layout_height="40dp"
                                android:layout_marginStart="4dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="توربو ضدافت (Turbo)"
                                android:textAllCaps="false"
                                android:textSize="11sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="6dp"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/psiphonModeDirectBtn"
                                android:layout_width="0dp"
                                android:layout_height="40dp"
                                android:layout_marginEnd="4dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="مستقیم (Direct)"
                                android:textAllCaps="false"
                                android:textSize="11sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/psiphonModeCdnBtn"
                                android:layout_width="0dp"
                                android:layout_height="40dp"
                                android:layout_marginStart="4dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="CDN Fronting"
                                android:textAllCaps="false"
                                android:textSize="11sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="6dp"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/psiphonModeConduitBtn"
                                android:layout_width="match_parent"
                                android:layout_height="40dp"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="کاندویت (Conduit P2P)"
                                android:textAllCaps="false"
                                android:textSize="11sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>

                    <!-- Beast Mode (50 Workers, Default ON) and Deep Scan (Default OFF) -->
                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp">

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="موتور اتصال و اسکن Psiphon:"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_switch_card"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="12dp"
                            android:paddingTop="10dp"
                            android:paddingEnd="12dp"
                            android:paddingBottom="10dp">

                            <LinearLayout
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_marginEnd="8dp"
                                android:layout_weight="1"
                                android:orientation="vertical">

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:text="Aether to Psiphon (اول Aether بعد Psiphon)"
                                    android:textColor="#F8FAFC"
                                    android:textSize="12.5sp"
                                    android:textStyle="bold" />

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:layout_marginTop="2dp"
                                    android:text="اتصال مرحله‌ای از طریق تونل Aether به سایفون برای انتخاب کشور و لوکیشن دلخواه (پیش‌فرض روشن)"
                                    android:textColor="#94A3B8"
                                    android:textSize="10.5sp" />
                            </LinearLayout>

                            <androidx.appcompat.widget.SwitchCompat
                                android:id="@+id/switchPsiphonViaAether"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:checked="true" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_switch_card"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="12dp"
                            android:paddingTop="10dp"
                            android:paddingEnd="12dp"
                            android:paddingBottom="10dp">

                            <LinearLayout
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_marginEnd="8dp"
                                android:layout_weight="1"
                                android:orientation="vertical">

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:text="Beast Mode (۵۰ Worker)"
                                    android:textColor="#F8FAFC"
                                    android:textSize="12.5sp"
                                    android:textStyle="bold" />

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:layout_marginTop="2dp"
                                    android:text="تلاش همزمان با ۵۰ ورکر موازی برای اتصال سریع در فیلترینگ سنگین"
                                    android:textColor="#94A3B8"
                                    android:textSize="10.5sp" />
                            </LinearLayout>

                            <androidx.appcompat.widget.SwitchCompat
                                android:id="@+id/switchPsiphonBeastMode"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:checked="true" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_switch_card"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="12dp"
                            android:paddingTop="10dp"
                            android:paddingEnd="12dp"
                            android:paddingBottom="10dp">

                            <LinearLayout
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_marginEnd="8dp"
                                android:layout_weight="1"
                                android:orientation="vertical">

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:text="Deep Scan (اسکن عمیق CDN)"
                                    android:textColor="#F8FAFC"
                                    android:textSize="12.5sp"
                                    android:textStyle="bold" />

                                <TextView
                                    android:layout_width="wrap_content"
                                    android:layout_height="wrap_content"
                                    android:layout_marginTop="2dp"
                                    android:text="پایش عمیق لبه Fastly، Akamai، CloudFront و Cloudflare"
                                    android:textColor="#94A3B8"
                                    android:textSize="10.5sp" />
                            </LinearLayout>

                            <androidx.appcompat.widget.SwitchCompat
                                android:id="@+id/switchPsiphonDeepScan"
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:checked="false" />
                        </LinearLayout>
                    </LinearLayout>

                    <!-- Turbo Steady Anti-Throttle Section (ONLY visible in turbo-steady mode) -->
                    <LinearLayout
                        android:id="@+id/psiphonTurboSection"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp"
                        android:visibility="gone">

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="موتور ضدافت سرعت (۴ تونل همزمان + چرخش لبه):"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <LinearLayout
                            android:id="@+id/psiphonTurboProtoBtn"
                            android:layout_width="match_parent"
                            android:layout_height="46dp"
                            android:layout_marginTop="6dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/psiphonTurboProtoValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="توربو خودکار (۴ تونل + چرخش لبه + ضدافت هوشمند)"
                                android:textColor="#F8FAFC"
                                android:textSize="12.5sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#818CF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>

                    <!-- Direct Tunnel Sub-Protocol Section (ONLY visible in direct mode, zero CDN scanner) -->
                    <LinearLayout
                        android:id="@+id/psiphonDirectSection"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp"
                        android:visibility="gone">

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="پروتکل اتصال مستقیم (بدون اسکن IP و بدون CDN):"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <LinearLayout
                            android:id="@+id/psiphonDirectProtoBtn"
                            android:layout_width="match_parent"
                            android:layout_height="46dp"
                            android:layout_marginTop="6dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/psiphonDirectProtoValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="خودکار مستقیم (TLS-OSSH + OSSH + Meek + QUIC)"
                                android:textColor="#F8FAFC"
                                android:textSize="12.5sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#818CF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp">

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="منطقه سرور:"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <LinearLayout
                            android:id="@+id/psiphonRegionPickerBtn"
                            android:layout_width="match_parent"
                            android:layout_height="46dp"
                            android:layout_marginTop="6dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/psiphonRegionValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="🌐 سریع‌ترین کشور (Auto · تست همه کشورها)"
                                android:textColor="#F8FAFC"
                                android:textSize="12.5sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#38BDF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>
                    </LinearLayout>

                    <!-- CDN Fronting Section (ONLY visible when tunnelMode == "cdn-fronting") -->
                    <LinearLayout
                        android:id="@+id/psiphonCdnSection"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="12dp"
                        android:visibility="gone">

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:text="شبکه CDN Fronting (موتور شیر و خورشید):"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <LinearLayout
                            android:id="@+id/psiphonCdnProviderBtn"
                            android:layout_width="match_parent"
                            android:layout_height="46dp"
                            android:layout_marginTop="6dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/psiphonCdnProviderValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="خودکار شیر و خورشید (Fastly pypi.org + No SNI + Akamai)"
                                android:textColor="#F8FAFC"
                                android:textSize="12.5sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#818CF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <TextView
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="8dp"
                            android:text="پروتکل CDN Fronting (الزامی):"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <LinearLayout
                            android:id="@+id/psiphonCdnProtoBtn"
                            android:layout_width="match_parent"
                            android:layout_height="46dp"
                            android:layout_marginTop="6dp"
                            android:background="@drawable/bg_input"
                            android:clickable="true"
                            android:focusable="true"
                            android:gravity="center_vertical"
                            android:orientation="horizontal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp">

                            <TextView
                                android:id="@+id/psiphonCdnProtoValueText"
                                android:layout_width="0dp"
                                android:layout_height="wrap_content"
                                android:layout_weight="1"
                                android:ellipsize="end"
                                android:singleLine="true"
                                android:text="خودکار CDN (بهترین پروتکل Fronted Meek)"
                                android:textColor="#F8FAFC"
                                android:textSize="12sp"
                                android:textStyle="bold" />

                            <TextView
                                android:layout_width="wrap_content"
                                android:layout_height="wrap_content"
                                android:layout_marginStart="8dp"
                                android:text="▾"
                                android:textColor="#818CF8"
                                android:textSize="15sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <EditText
                            android:id="@+id/psiphonCdnHostInput"
                            android:layout_width="match_parent"
                            android:layout_height="42dp"
                            android:layout_marginTop="8dp"
                            android:background="@drawable/bg_input"
                            android:hint="SNI / دامنه CDN Fronting (مثلاً pypi.org یا digikala.com)"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
                            android:singleLine="true"
                            android:text="pypi.org"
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
                                android:background="@drawable/bg_btn_tile_idle"
                                android:paddingStart="12dp"
                                android:paddingEnd="12dp"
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
                            android:text="تست واقعی مسیر Psiphon Meek روی لبه Fastly (pypi.org / پورت ۸۰) و Akamai"
                            android:textColor="#94A3B8"
                            android:textSize="11sp" />
                    </LinearLayout>

                    <TextView
                        android:id="@+id/psiphonSummaryText"
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_input"
                        android:padding="10dp"
                        android:text="حالت خودکار (Auto) · آماده اتصال با Beast Mode (۵۰ Worker) و تست همه کشورها"
                        android:textColor="#A5B4FC"
                        android:textSize="11.5sp" />

                    <Button
                        android:id="@+id/btnApplyPsiphon"
                        android:layout_width="match_parent"
                        android:layout_height="48dp"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_btn_cta_indigo"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال Psiphon رایگان"
                        android:textAllCaps="false"
                        android:textColor="#FFFFFF"
                        android:textSize="13.5sp"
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
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="12dp"
                            android:paddingEnd="12dp"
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
                        android:layout_height="48dp"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_btn_cta_emerald"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال IKEv2 EAP"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13.5sp"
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
                            android:background="@drawable/bg_btn_tile_active_teal"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp"
                            android:stateListAnimator="@null"
                            android:text="افزودن"
                            android:textAllCaps="false"
                            android:textColor="#FFFFFF"
                            android:textSize="12sp"
                            android:textStyle="bold" />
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
                        android:layout_height="48dp"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_btn_cta_emerald"
                        android:stateListAnimator="@null"
                        android:text="انتخاب و اتصال تونل DNS (تلگرام)"
                        android:textAllCaps="false"
                        android:textColor="#042F2E"
                        android:textSize="13.5sp"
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

                <!-- Theme Mode Toggle Card (Night Default / Day Mode) -->
                <LinearLayout
                    android:id="@+id/settingsThemeCard"
                    android:layout_width="match_parent"
                    android:layout_height="wrap_content"
                    android:layout_marginBottom="12dp"
                    android:background="@drawable/bg_card"
                    android:orientation="vertical"
                    android:padding="16dp">

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:text="ظاهر و تم اپلیکیشن (شب / روز)"
                        android:textColor="#F8FAFC"
                        android:textSize="14sp"
                        android:textStyle="bold" />

                    <TextView
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="3dp"
                        android:text="حالت شب (تیره) به‌صورت پیش‌فرض فعال است؛ می‌توانید هر زمان به حالت روز (روشن) تغییر دهید."
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="horizontal"
                        android:padding="8dp">

                        <Button
                            android:id="@+id/themeNightBtn"
                            android:layout_width="0dp"
                            android:layout_height="44dp"
                            android:layout_marginEnd="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_active_indigo"
                            android:stateListAnimator="@null"
                            android:text="🌙 حالت شب (پیش‌فرض)"
                            android:textAllCaps="false"
                            android:textColor="#FFFFFF"
                            android:textSize="12sp"
                            android:textStyle="bold" />

                        <Button
                            android:id="@+id/themeDayBtn"
                            android:layout_width="0dp"
                            android:layout_height="44dp"
                            android:layout_marginStart="4dp"
                            android:layout_weight="1"
                            android:background="@drawable/bg_btn_tile_idle"
                            android:stateListAnimator="@null"
                            android:text="☀️ حالت روز"
                            android:textAllCaps="false"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp"
                            android:textStyle="bold" />
                    </LinearLayout>
                </LinearLayout>

                <!-- Timeout Settings Card (30 / 60 / 90 / 120 / 300s default for Iran's High Latency) -->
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
                        android:text="برای عبور چندمرحله‌ای از فیلترینگ ایران، زمان ۵ دقیقه (۳۰۰ ثانیه) به‌عنوان پیش‌فرض تنظیم شده تا اتصال با حوصله برقرار شود."
                        android:textColor="#94A3B8"
                        android:textSize="11.5sp" />

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_section_glass"
                        android:orientation="vertical"
                        android:padding="10dp">

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/timeout30Btn"
                                android:layout_width="0dp"
                                android:layout_height="42dp"
                                android:layout_marginEnd="4dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="۳۰ ثانیه"
                                android:textAllCaps="false"
                                android:textSize="11.5sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/timeout60Btn"
                                android:layout_width="0dp"
                                android:layout_height="42dp"
                                android:layout_marginStart="2dp"
                                android:layout_marginEnd="2dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="۶۰ ثانیه"
                                android:textAllCaps="false"
                                android:textSize="11.5sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/timeout90Btn"
                                android:layout_width="0dp"
                                android:layout_height="42dp"
                                android:layout_marginStart="4dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="۹۰ ثانیه"
                                android:textAllCaps="false"
                                android:textSize="11.5sp"
                                android:textStyle="bold" />
                        </LinearLayout>

                        <LinearLayout
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:layout_marginTop="6dp"
                            android:orientation="horizontal">

                            <Button
                                android:id="@+id/timeout120Btn"
                                android:layout_width="0dp"
                                android:layout_height="42dp"
                                android:layout_marginEnd="4dp"
                                android:layout_weight="1"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="۱۲۰ ثانیه"
                                android:textAllCaps="false"
                                android:textSize="11.5sp"
                                android:textStyle="bold" />

                            <Button
                                android:id="@+id/timeout300Btn"
                                android:layout_width="0dp"
                                android:layout_height="42dp"
                                android:layout_marginStart="4dp"
                                android:layout_weight="1.35"
                                android:background="@drawable/bg_btn_tile_idle"
                                android:stateListAnimator="@null"
                                android:text="۵ دقیقه (پیش‌فرض)"
                                android:textAllCaps="false"
                                android:textSize="11.5sp"
                                android:textStyle="bold" />
                        </LinearLayout>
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

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="10dp"
                        android:background="@drawable/bg_switch_card"
                        android:paddingStart="10dp"
                        android:paddingTop="6dp"
                        android:paddingEnd="10dp"
                        android:paddingBottom="6dp">

                        <CheckBox
                            android:id="@+id/chkV2rayFragment"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:checked="false"
                            android:text="تقطیع TLS Hello برای V2Ray (فقط در حالت غیرعادی)"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_switch_card"
                        android:paddingStart="10dp"
                        android:paddingTop="6dp"
                        android:paddingEnd="10dp"
                        android:paddingBottom="6dp">

                        <CheckBox
                            android:id="@+id/chkWarpJunk"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:checked="true"
                            android:text="پکت گمراه‌کننده هوشمند UDP برای Aether در حالت اختلال"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_switch_card"
                        android:paddingStart="10dp"
                        android:paddingTop="6dp"
                        android:paddingEnd="10dp"
                        android:paddingBottom="6dp">

                        <CheckBox
                            android:id="@+id/chkDomesticSplit"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:checked="true"
                            android:text="عبور مستقیم سایت‌ها و بانک‌های داخلی (.ir و شاپرک)"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp" />
                    </LinearLayout>

                    <LinearLayout
                        android:layout_width="match_parent"
                        android:layout_height="wrap_content"
                        android:layout_marginTop="8dp"
                        android:background="@drawable/bg_switch_card"
                        android:paddingStart="10dp"
                        android:paddingTop="6dp"
                        android:paddingEnd="10dp"
                        android:paddingBottom="6dp">

                        <CheckBox
                            android:id="@+id/chkKillSwitch"
                            android:layout_width="match_parent"
                            android:layout_height="wrap_content"
                            android:checked="true"
                            android:text="جلوگیری از نشت DNS و Kill Switch"
                            android:textColor="#CBD5E1"
                            android:textSize="12sp" />
                    </LinearLayout>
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
                        android:layout_height="40dp"
                        android:layout_marginTop="12dp"
                        android:background="@drawable/bg_btn_tile_idle"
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
                            android:background="@drawable/bg_btn_tile_idle"
                            android:paddingStart="14dp"
                            android:paddingEnd="14dp"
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

    <!-- Floating Glass 3-Tab Bottom Navigation Dock -->
    <LinearLayout
        android:id="@+id/bottomNavDock"
        android:layout_width="match_parent"
        android:layout_height="64dp"
        android:layout_marginStart="14dp"
        android:layout_marginTop="4dp"
        android:layout_marginEnd="14dp"
        android:layout_marginBottom="10dp"
        android:background="@drawable/bg_bottom_dock"
        android:elevation="10dp"
        android:gravity="center"
        android:orientation="horizontal"
        android:padding="6dp">

        <Button
            android:id="@+id/navConnect"
            android:layout_width="0dp"
            android:layout_height="48dp"
            android:layout_margin="2dp"
            android:layout_weight="1"
            android:background="@drawable/bg_nav_active"
            android:drawablePadding="5dp"
            android:drawableStart="@drawable/ic_nav_connect"
            android:gravity="center"
            android:paddingStart="10dp"
            android:paddingEnd="10dp"
            android:stateListAnimator="@null"
            android:text="اتصال"
            android:textAllCaps="false"
            android:textSize="12sp"
            android:textStyle="bold" />

        <Button
            android:id="@+id/navConfigs"
            android:layout_width="0dp"
            android:layout_height="48dp"
            android:layout_margin="2dp"
            android:layout_weight="1"
            android:background="@drawable/bg_nav_idle"
            android:drawablePadding="5dp"
            android:drawableStart="@drawable/ic_nav_configs"
            android:gravity="center"
            android:paddingStart="10dp"
            android:paddingEnd="10dp"
            android:stateListAnimator="@null"
            android:text="کانفیگ‌ها"
            android:textAllCaps="false"
            android:textSize="12sp"
            android:textStyle="bold" />

        <Button
            android:id="@+id/navSettings"
            android:layout_width="0dp"
            android:layout_height="48dp"
            android:layout_margin="2dp"
            android:layout_weight="1"
            android:background="@drawable/bg_nav_idle"
            android:drawablePadding="5dp"
            android:drawableStart="@drawable/ic_nav_settings"
            android:gravity="center"
            android:paddingStart="10dp"
            android:paddingEnd="10dp"
            android:stateListAnimator="@null"
            android:text="تنظیمات"
            android:textAllCaps="false"
            android:textSize="12sp"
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
    external fun scanWarpEndpoints(privKey: String, peerPubKey: String, deepScan: Boolean = false): String

    @JvmStatic
    external fun scanPsiphonCdn(cdnProvider: String, cdnSni: String, deepScan: Boolean = false): String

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
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.UUID
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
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
        CleanEndpoint("162.159.199.186", 443, "MASQUE", "Clean MASQUE Gateway 199.186"),
        CleanEndpoint("162.159.198.183", 443, "MASQUE", "Clean MASQUE Gateway 198.183"),
        CleanEndpoint("162.159.198.206", 443, "MASQUE", "Clean MASQUE Gateway 198.206"),
        CleanEndpoint("162.159.198.2", 443, "MASQUE", "Cloudflare MASQUE Seed 198.2"),
        CleanEndpoint("162.159.199.2", 443, "MASQUE", "Cloudflare MASQUE Seed 199.2"),
        CleanEndpoint("162.159.198.226", 443, "MASQUE", "Clean MASQUE Gateway 198.226"),
        CleanEndpoint("162.159.199.87", 443, "MASQUE", "Clean MASQUE Gateway 199.87"),
        CleanEndpoint("162.159.198.111", 443, "MASQUE", "Clean Edge 198.111 (H2/H3)"),
        CleanEndpoint("162.159.199.161", 443, "MASQUE", "Clean Edge 199.161 (H2/H3)"),
        CleanEndpoint("188.114.97.3", 443, "MASQUE", "Anycast Clean MASQUE 443"),
        CleanEndpoint("162.159.192.1", 443, "MASQUE", "Cloudflare Core MASQUE 443"),
        CleanEndpoint("162.159.198.198", 854, "Aether-UDP", "Clean Edge 198.198 Port 854"),
        CleanEndpoint("162.159.199.13", 500, "Aether-UDP", "Clean Edge 199.13 Port 500"),
        CleanEndpoint("162.159.198.193", 500, "Aether-UDP", "Clean Edge 198.193 Port 500"),
        CleanEndpoint("162.159.199.161", 894, "Aether-UDP", "Clean Edge 199.161 Port 894"),
        CleanEndpoint("162.159.198.193", 4500, "Aether-UDP", "Clean Edge 198.193 Port 4500"),
        CleanEndpoint("162.159.199.46", 500, "Aether-UDP", "Clean Edge 199.46 Port 500"),
        CleanEndpoint("162.159.198.198", 1701, "Aether-UDP", "Clean Edge 198.198 Port 1701"),
        CleanEndpoint("162.159.199.192", 880, "Aether-UDP", "Clean Edge 199.192 Port 880"),
        CleanEndpoint("162.159.199.13", 4500, "Aether-UDP", "Clean Edge 199.13 Port 4500"),
        CleanEndpoint("162.159.199.46", 4500, "Aether-UDP", "Clean Edge 199.46 Port 4500"),
        CleanEndpoint("162.159.192.1", 2408, "Aether-UDP", "Cloudflare Aether Primary 2408"),
        CleanEndpoint("188.114.97.3", 894, "Aether-UDP", "Anycast Clean Pool Port 894"),
        CleanEndpoint("162.159.193.1", 500, "Aether-UDP", "Cloudflare Edge Port 500"),
        CleanEndpoint("162.159.195.1", 4500, "Aether-UDP", "Cloudflare NAT-T Port 4500"),
        CleanEndpoint("188.114.96.12", 1701, "Aether-UDP", "Anycast Bypass Port 1701"),
        CleanEndpoint("162.159.192.8", 859, "Aether-UDP", "Cloudflare Clean Port 859"),
        CleanEndpoint("188.114.98.224", 908, "Aether-UDP", "Anycast EU Clean Port 908"),
        CleanEndpoint("162.159.195.15", 2408, "Aether-UDP", "Cloudflare Pool 2408"),
        CleanEndpoint("188.114.96.191", 880, "Aether-UDP", "Anycast Clean Port 880"),
        CleanEndpoint("188.114.99.5", 1018, "Aether-UDP", "Anycast Clean Port 1018"),
        CleanEndpoint("162.159.193.5", 878, "Aether-UDP", "Cloudflare Clean Port 878"),
        CleanEndpoint("188.114.97.14", 4177, "Aether-UDP", "Anycast Clean Port 4177")
    )

    val DEEP_WARP_ENDPOINTS = listOf(
        CleanEndpoint("162.159.199.188", 443, "MASQUE", "Clean MASQUE Gateway 199.188"),
        CleanEndpoint("162.159.199.187", 443, "MASQUE", "Clean MASQUE Gateway 199.187"),
        CleanEndpoint("162.159.198.125", 443, "MASQUE", "Clean MASQUE Gateway 198.125"),
        CleanEndpoint("162.159.198.72", 443, "MASQUE", "Clean MASQUE Gateway 198.72"),
        CleanEndpoint("162.159.199.117", 443, "MASQUE", "Clean MASQUE Gateway 199.117"),
        CleanEndpoint("162.159.199.13", 864, "Aether-UDP", "Clean Edge 199.13 Port 864"),
        CleanEndpoint("162.159.192.2", 500, "Aether-UDP", "Cloudflare Deep Pool 500"),
        CleanEndpoint("162.159.192.10", 4500, "Aether-UDP", "Cloudflare Deep Pool 4500"),
        CleanEndpoint("162.159.193.10", 854, "Aether-UDP", "Cloudflare Deep Pool 854"),
        CleanEndpoint("162.159.195.2", 859, "Aether-UDP", "Cloudflare Deep Pool 859"),
        CleanEndpoint("162.159.198.1", 2408, "Aether-UDP", "Cloudflare Deep Edge 2408"),
        CleanEndpoint("162.159.198.2", 894, "Aether-UDP", "Cloudflare Deep Edge 894"),
        CleanEndpoint("188.114.96.3", 864, "Aether-UDP", "Anycast Deep EU 864"),
        CleanEndpoint("188.114.96.66", 939, "Aether-UDP", "Anycast Deep EU 939"),
        CleanEndpoint("188.114.97.7", 942, "Aether-UDP", "Anycast Deep EU 942"),
        CleanEndpoint("188.114.97.99", 987, "Aether-UDP", "Anycast Deep EU 987"),
        CleanEndpoint("188.114.98.5", 1074, "Aether-UDP", "Anycast Deep Pool 1074"),
        CleanEndpoint("188.114.99.22", 2408, "Aether-UDP", "Anycast Deep Pool 2408")
    )

    val AETHER_PROTOCOLS = listOf(
        "auto" to "خودکار هوشمند (MASQUE H2 + WireGuard)",
        "masque" to "MASQUE",
        "wireguard" to "WireGuard",
        "warp-in-masque" to "WARP-in-MASQUE (Gool)",
        "warp-in-warp" to "WARP-in-WARP (Gool تو در تو)",
        "masque-in-masque" to "MASQUE-in-MASQUE"
    )

    val AETHER_TRANSPORTS = listOf(
        "auto" to "خودکار سریع (HTTP/2 TCP + UDPQUIC همزمان)",
        "h2" to "HTTP/2 (TCP Anti-DPI)",
        "h3" to "HTTP/3 (QUIC Decoy UDP)"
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

    val PSIPHON_TURBO_PROFILES = listOf(
        "auto" to "توربو خودکار (۴ تونل + چرخش لبه + ضدافت هوشمند)",
        "multi-cdn" to "چند-CDN همزمان (Fastly + Akamai + Cloudflare)",
        "quic-tls" to "ترکیب پرسرعت TLS-OSSH + QUIC کم‌تاخیر",
        "meek-stealth" to "Meek چندلبه ضدتراتل اپراتور"
    )

    val PSIPHON_DIRECT_PROTOS = listOf(
        "auto" to "خودکار مستقیم (TLS-OSSH + OSSH + Meek + QUIC)",
        "tls-ossh" to "TLS-OSSH مستقیم (استتار HTTPS بدون CDN)",
        "ossh" to "OSSH مستقیم (کم‌تاخیر و سبک)",
        "meek" to "Unfronted Meek (HTTP مستقیم)",
        "quic-obfs" to "QUIC-OSSH مستقیم (UDP ضدفیلتر)"
    )

    val PSIPHON_REGIONS = listOf(
        "auto" to "سریع‌ترین کشور (Auto · تست همه کشورها)",
        "de" to "آلمان (DE · Germany)",
        "nl" to "هلند (NL · Netherlands)",
        "gb" to "انگلیس (GB · United Kingdom)",
        "us" to "آمریکا (US · United States)",
        "fr" to "فرانسه (FR · France)",
        "ca" to "کانادا (CA · Canada)",
        "ch" to "سوئیس (CH · Switzerland)",
        "at" to "اتریش (AT · Austria)",
        "se" to "سوئد (SE · Sweden)",
        "no" to "نروژ (NO · Norway)",
        "fi" to "فنلاند (FI · Finland)",
        "dk" to "دانمارک (DK · Denmark)",
        "be" to "بلژیک (BE · Belgium)",
        "es" to "اسپانیا (ES · Spain)",
        "it" to "ایتالیا (IT · Italy)",
        "ie" to "ایرلند (IE · Ireland)",
        "pl" to "لهستان (PL · Poland)",
        "cz" to "جمهوری چک (CZ · Czechia)",
        "ro" to "رومانی (RO · Romania)",
        "rs" to "صربستان (RS · Serbia)",
        "lt" to "لیتوانی (LT · Lithuania)",
        "jp" to "ژاپن (JP · Japan)",
        "sg" to "سنگاپور (SG · Singapore)",
        "in" to "هند (IN · India)",
        "id" to "اندونزی (ID · Indonesia)",
        "au" to "استرالیا (AU · Australia)"
    )

    val PSIPHON_CDN_PROVIDERS = listOf(
        "auto" to "خودکار شیر و خورشید (Fastly pypi.org + No SNI + Akamai)",
        "fastly-pypi" to "Fastly + pypi.org TLS Split (روش اصلی شیر و خورشید)",
        "fastly-http" to "Fastly HTTP بدون SNI (پورت ۸۰ ضد فیلتر)",
        "akamai" to "Akamai Clean Edge + SNI بومی (digikala.com)",
        "cloudfront" to "Amazon CloudFront + Edge تمیز",
        "cloudflare" to "Cloudflare / Fastly Combined"
    )

    val PSIPHON_CDN_PROTOS = listOf(
        "auto" to "خودکار CDN (انتخاب خودکار بهترین پروتکل CDN)",
        "FRONTED-MEEK-OSSH" to "FRONTED-MEEK-OSSH (HTTPS TLS Fronting)",
        "FRONTED-MEEK-HTTP-OSSH" to "FRONTED-MEEK-HTTP-OSSH (HTTP Port 80 / No-SNI)",
        "FRONTED-MEEK-QUIC-OSSH" to "FRONTED-MEEK-QUIC-OSSH (QUIC UDP Fronting)",
        "FRONTED-MEEK-CDN-OSSH" to "FRONTED-MEEK-CDN-OSSH (ترکیبی Fronted CDN)"
    )

    fun defaultSniForPsiphonProvider(provider: String): String = when (provider.lowercase(Locale.US)) {
        "fastly-pypi", "fastly-http", "auto" -> "pypi.org"
        "fastly" -> "global.fastly.net"
        "akamai" -> "digikala.com"
        "cloudfront" -> "d1.cloudfront.net"
        "azure" -> "ajax.aspnetcdn.com"
        "google" -> "fonts.googleapis.com"
        "cloudflare" -> "cloudflare-dns.com"
        else -> "pypi.org"
    }

    const val SAMPLE_VLESS_URI =
        "vless://9f8c2a10-4b3e-4d91-a211-1234567890ab@188.114.97.3:443?security=tls&sni=edge.ramer-demo.org&type=ws&path=%2Fws#RAM-Edge"

    fun allowedRegimesForProtocol(proto: String): List<String> = when (proto) {
        "aether", "warp" -> listOf("auto", "normal", "severe", "blackout")
        "psiphon" -> listOf("auto", "hyper", "normal", "severe", "blackout")
        "dns" -> listOf("severe", "blackout")
        else -> listOf("standard", "normal", "severe", "blackout")
    }

    fun normalizeRegimeForProtocol(proto: String, currentRegime: String): String {
        val allowed = allowedRegimesForProtocol(proto)
        if (currentRegime in allowed) return currentRegime
        return when (proto) {
            "aether", "warp" -> "auto"
            "psiphon" -> if (currentRegime == "standard") "hyper" else "auto"
            "dns" -> "severe"
            else -> "standard"
        }
    }

    fun regimeTitle(regime: String): String = when (regime) {
        "auto" -> "خودکار هوشمند Aether (MASQUE / WireGuard)"
        "hyper" -> "هایپر پرسرعت و پایدار (Hyper-Flow)"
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
        else -> "Aether رایگان"
    }

    fun countryFlagEmoji(rawCode: String): String {
        val code = rawCode.trim().uppercase(Locale.US)
        if (code.length != 2 || code[0] !in 'A'..'Z' || code[1] !in 'A'..'Z') return ""
        val first = Character.toChars(0x1F1E6 + (code[0].code - 'A'.code))
        val second = Character.toChars(0x1F1E6 + (code[1].code - 'A'.code))
        return String(first) + String(second)
    }

    fun countryPersianName(rawCode: String): String = when (rawCode.trim().uppercase(Locale.US)) {
        "DE" -> "آلمان"
        "NL" -> "هلند"
        "GB", "UK" -> "انگلیس"
        "US" -> "آمریکا"
        "FR" -> "فرانسه"
        "CA" -> "کانادا"
        "CH" -> "سوئیس"
        "AT" -> "اتریش"
        "SE" -> "سوئد"
        "NO" -> "نروژ"
        "FI" -> "فنلاند"
        "DK" -> "دانمارک"
        "BE" -> "بلژیک"
        "ES" -> "اسپانیا"
        "IT" -> "ایتالیا"
        "IE" -> "ایرلند"
        "PL" -> "لهستان"
        "CZ" -> "جمهوری چک"
        "RO" -> "رومانی"
        "RS" -> "صربستان"
        "LT" -> "لیتوانی"
        "JP" -> "ژاپن"
        "SG" -> "سنگاپور"
        "IN" -> "هند"
        "ID" -> "اندونزی"
        "AU" -> "استرالیا"
        "TR" -> "ترکیه"
        "AE" -> "امارات"
        "HK" -> "هنگ‌کنگ"
        "KR" -> "کره جنوبی"
        "BG" -> "بلغارستان"
        "HU" -> "مجارستان"
        "LV" -> "لتونی"
        "EE" -> "استونی"
        "PT" -> "پرتغال"
        "UA" -> "اوکراین"
        "IR" -> "ایران"
        else -> rawCode.trim().uppercase(Locale.US)
    }

    fun countryDisplayLabel(rawCode: String): String {
        val code = rawCode.trim().uppercase(Locale.US)
        if (code.length != 2) return ""
        val flag = countryFlagEmoji(code)
        val name = countryPersianName(code)
        return "$flag $name".trim()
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
            val note = obj.optString("status_note", "حساب Aether آماده است.")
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

    private fun probeTlsMasqueEndpointMs(ip: String, port: Int, timeoutMs: Int): Int? {
        return try {
            val tm = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val sslCtx = SSLContext.getInstance("TLS")
            sslCtx.init(null, tm, SecureRandom())
            val start = System.currentTimeMillis()
            val rawSock = sslCtx.socketFactory.createSocket() as SSLSocket
            rawSock.use { ssl ->
                ssl.soTimeout = timeoutMs
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName("www.cloudflare.com"))
                params.applicationProtocols = arrayOf("h2", "http/1.1")
                ssl.sslParameters = params
                ssl.connect(InetSocketAddress(ip, port), timeoutMs)
                ssl.startHandshake()
                val rtt = (System.currentTimeMillis() - start).toInt()
                max(1, rtt)
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun scanCleanEndpoints(
        deepScan: Boolean = false,
        warpPrivKey: String = "",
        warpPeerPubKey: String = ""
    ): List<EndpointScanResult> {
        if (warpPrivKey.isNotEmpty()) {
            try {
                val raw = RamerNative.scanWarpEndpoints(
                    warpPrivKey,
                    warpPeerPubKey.ifEmpty { "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" },
                    deepScan
                )
                val obj = JSONObject(raw)
                val arr = obj.optJSONArray("endpoints")
                if (obj.optBoolean("ok", false) && arr != null && arr.length() > 0) {
                    val out = mutableListOf<EndpointScanResult>()
                    for (i in 0 until arr.length()) {
                        val item = arr.optJSONObject(i) ?: continue
                        val epStr = item.optString("endpoint", "").trim()
                        val parts = epStr.split(":")
                        if (parts.size == 2) {
                            val portNum = parts[1].toIntOrNull() ?: 443
                            val rtt = item.optInt("latency_ms", 9999)
                            val isOk = item.optBoolean("ok", true)
                            val labelPrefix = if (portNum == 443 || portNum == 8443 || portNum == 4443 || portNum == 8095) {
                                "MASQUE"
                            } else {
                                "Aether-UDP"
                            }
                            out.add(
                                EndpointScanResult(
                                    CleanEndpoint(parts[0], portNum, labelPrefix, "Aether $labelPrefix :$portNum"),
                                    rtt,
                                    isOk
                                )
                            )
                        }
                    }
                    if (out.isNotEmpty()) {
                        return out.sortedWith(compareBy<EndpointScanResult> { !it.reachable }.thenBy { it.latencyMs })
                    }
                }
            } catch (_: Throwable) {
            }
        }

        val pool = (if (deepScan) CLEAN_WARP_ENDPOINTS + DEEP_WARP_ENDPOINTS else CLEAN_WARP_ENDPOINTS)
            .filter { it.family == "MASQUE" }
        val tlsTimeout = if (deepScan) 1800 else 2200
        return pool.map { ep ->
            val rtt = probeTlsMasqueEndpointMs(ep.ip, ep.port, tlsTimeout)
            EndpointScanResult(ep, rtt ?: 9999, rtt != null)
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
        connectTimeoutSec: Int = 300,
        warpCreds: WarpCredentials? = null,
        savedWarpEndpoint: String = "",
        warpJunkCount: Int = 4,
        warpDeepScan: Boolean = false,
        aetherProto: String = "auto",
        aetherTransport: String = "auto",
        xrayConfigJson: String = "",
        proxyUuid: String = "",
        proxyPassword: String = "",
        proxyNetwork: String = "tcp",
        proxyPath: String = "/",
        proxySecurity: String = "tls",
        ikev2ServerIdentity: String = "",
        psiphonMode: String = "auto",
        psiphonDirectProto: String = "auto",
        psiphonCdnProto: String = "auto",
        psiphonRegion: String = "auto",
        psiphonCdnProvider: String = "auto",
        psiphonCdnHost: String = "",
        psiphonCdnEdgeIps: String = "",
        psiphonBeastMode: Boolean = true,
        psiphonDeepScan: Boolean = false,
        psiphonViaAether: Boolean = true,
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
            put("connect_timeout_sec", connectTimeoutSec.coerceIn(15, 360))
            put("sni", sni)
            put("shared_secret", sharedSecret.ifEmpty { "ramer-session-key" })
            put("fragment_size", fragmentSize.coerceIn(0, 64))
            put("max_qps_per_resolver", maxQps.coerceIn(1, 15))
            put("resolvers", resolverArr)
            put("domestic_suffixes", suffixArr)
            put("enforce_e2e_encryption", enforceE2E)
            put("anti_amplification_lock", antiAmp)
            put("local_socks_addr", "127.0.0.1:10808")

            fun appendAetherOptions() {
                val fallbacksArr = JSONArray()
                val seenEps = HashSet<String>()
                if (savedWarpEndpoint.isNotEmpty()) {
                    fallbacksArr.put(savedWarpEndpoint)
                    seenEps.add(savedWarpEndpoint)
                }
                CLEAN_WARP_ENDPOINTS.forEach {
                    val ep = "\${it.ip}:\${it.port}"
                    if (seenEps.add(ep)) fallbacksArr.put(ep)
                }
                if (warpDeepScan) {
                    DEEP_WARP_ENDPOINTS.forEach {
                        val ep = "\${it.ip}:\${it.port}"
                        if (seenEps.add(ep)) fallbacksArr.put(ep)
                    }
                }
                if (savedWarpEndpoint.isNotEmpty()) put("saved_warp_endpoint", savedWarpEndpoint)
                put("warp_junk_count", warpJunkCount.coerceIn(0, 12))
                put("warp_deep_scan", warpDeepScan)
                put("aether_proto", aetherProto.ifEmpty { "auto" })
                put("aether_transport", aetherTransport.ifEmpty { "auto" })
                put("warp_fallbacks", fallbacksArr)
                if (warpCreds != null) {
                    put("warp_registration_ok", warpCreds.registrationMode == "cloudflare-live")
                    put("warp_private_key", warpCreds.privateKey)
                    put("warp_peer_public_key", warpCreds.peerPublicKey)
                    put("warp_local_ip", warpCreds.ipv4)
                    put("warp_reserved", JSONArray(warpCreds.reserved))
                }
            }

            when (mode) {
                "aether", "warp" -> {
                    appendAetherOptions()
                    if (psiphonDataDir.isNotEmpty()) put("psiphon_data_dir", psiphonDataDir)
                }
                "psiphon" -> {
                    val effCdnProvider = psiphonCdnProvider.ifEmpty { "auto" }
                    put("psiphon_mode", psiphonMode)
                    put("psiphon_direct_proto", psiphonDirectProto)
                    put("psiphon_cdn_proto", psiphonCdnProto.ifEmpty { "auto" })
                    put("psiphon_region", psiphonRegion)
                    put("psiphon_cdn_provider", effCdnProvider)
                    put("psiphon_cdn_host", psiphonCdnHost.ifEmpty { defaultSniForPsiphonProvider(effCdnProvider) })
                    put("psiphon_beast_mode", psiphonBeastMode)
                    put("psiphon_deep_scan", psiphonDeepScan)
                    put("psiphon_via_aether", psiphonViaAether)
                    if (psiphonViaAether) {
                        appendAetherOptions()
                    }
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

import android.Manifest
import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.animation.ValueAnimator
import android.app.Activity
import android.app.AlertDialog
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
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
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.animation.AccelerateDecelerateInterpolator
import android.view.animation.LinearInterpolator
import android.view.animation.OvershootInterpolator
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import androidx.core.content.ContextCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.core.widget.CompoundButtonCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.WeakHashMap
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    companion object {
        private const val PREFS_NAME = "ramvpn_prefs_v5"
        private const val KEY_ACTIVE_PROFILE = "active_profile_json"
        private const val KEY_REGIME = "active_regime"
        private const val KEY_PROTOCOL = "active_protocol"
        private const val KEY_TIMEOUT_SEC = "connect_timeout_sec"
        private const val KEY_TIMEOUT_DEFAULT_V108 = "timeout_v108_default_300"
        private const val KEY_SAVED_WARP_EP = "last_working_warp_ep"
        private const val KEY_WARP_CREDS_JSON = "verified_warp_creds_json"
        private const val KEY_SAVED_V2RAY_LIST = "saved_v2ray_uris"
        private const val KEY_LAST_V2RAY_URI = "last_v2ray_uri"
        private const val KEY_V2RAY_FRAG = "opt_v2ray_frag"
        private const val KEY_WARP_JUNK = "opt_warp_junk"
        private const val KEY_WARP_DEEP_SCAN = "opt_warp_deep_scan"
        private const val KEY_AETHER_PROTO = "aether_proto"
        private const val KEY_AETHER_TRANSPORT = "aether_transport"
        private const val KEY_DOMESTIC_SPLIT = "opt_domestic_split"
        private const val KEY_KILL_SWITCH = "opt_kill_switch"
        private const val KEY_LEGACY_HOST = "legacy_host"
        private const val KEY_LEGACY_PORT = "legacy_port"
        private const val KEY_LEGACY_USER = "legacy_user"
        private const val KEY_LEGACY_PSK = "legacy_psk"
        private const val KEY_IKEV2_SERVER_IDENTITY = "ikev2_server_identity"
        private const val KEY_PSIPHON_MODE = "psiphon_mode"
        private const val KEY_PSIPHON_TURBO_PROTO = "psiphon_turbo_proto"
        private const val KEY_PSIPHON_DIRECT_PROTO = "psiphon_direct_proto"
        private const val KEY_PSIPHON_REGION = "psiphon_region"
        private const val KEY_PSIPHON_CDN_PROVIDER = "psiphon_cdn_provider"
        private const val KEY_PSIPHON_CDN_PROTO = "psiphon_cdn_proto"
        private const val KEY_PSIPHON_CDN_HOST = "psiphon_cdn_host"
        private const val KEY_PSIPHON_CDN_EDGE_IPS = "psiphon_cdn_edge_ips"
        private const val KEY_PSIPHON_BEAST_MODE = "psiphon_beast_mode"
        private const val KEY_PSIPHON_DEEP_SCAN = "psiphon_deep_scan"
        private const val KEY_PSIPHON_VIA_AETHER = "psiphon_via_aether"
        private const val KEY_PSIPHON_SSH_EP = "psiphon_ssh_ep"
        private const val KEY_PSIPHON_SSH_USER = "psiphon_ssh_user"
        private const val KEY_PSIPHON_SSH_PASS = "psiphon_ssh_pass"
        private const val KEY_APP_THEME = "app_theme"
    }

    @Volatile
    private var connectionState = "disconnected" // "disconnected" | "connecting" | "connected"
    private var selectedProtocol = "aether" // "aether" | "psiphon" | "v2ray" | "relay" | "dns"
    private var currentRegime = "auto" // "auto" | "standard" | "hyper" | "normal" | "severe" | "blackout"
    private var connectTimeoutSec = 300
    private var connectedSinceMs = 0L
    private var lastConnectClickMs = 0L
    private var lastCountryCode = ""
    private var isDayTheme = false
    private var selectedWarpEndpointIdx = 0
    private var aetherProto = "auto"
    private var aetherTransport = "auto"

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

    private var psiphonMode = "auto" // "auto" | "turbo-steady" | "direct" | "conduit" | "cdn-fronting"
    private var psiphonTurboProto = "auto"
    private var psiphonDirectProto = "auto"
    private var psiphonRegion = "auto"
    private var psiphonCdnProvider = "auto"
    private var psiphonCdnProto = "auto"

    @Volatile
    private var ikev2VpnActive = false
    @Volatile
    private var vpnConsentPending = false
    @Volatile
    private var warpRegistrationInFlight = false
    private var ikev2StartedAtMs = 0L
    private var pendingIkev2ProfileObj: Any? = null
    private var ikev2NetworkCallback: ConnectivityManager.NetworkCallback? = null

    private val uiHandler = Handler(Looper.getMainLooper())

    private var activeOrbAnimator: Animator? = null
    private var lastAnimatedState: String = ""
    private var lastMainTabIdx: Int = -1
    private val themeBgMap = WeakHashMap<View, String>()
    private val themeTextBaseColors = WeakHashMap<TextView, Int>()

    // Header & Containers
    private lateinit var rootContainer: LinearLayout
    private lateinit var headerGlassBar: LinearLayout
    private lateinit var headerTitleText: TextView
    private lateinit var headerSubtitleText: TextView
    private lateinit var transportChipText: TextView

    // Tabs & Bottom Navigation
    private lateinit var tabConnect: LinearLayout
    private lateinit var tabConfigs: LinearLayout
    private lateinit var tabSettings: LinearLayout
    private lateinit var bottomNavDock: LinearLayout
    private lateinit var navConnect: Button
    private lateinit var navConfigs: Button
    private lateinit var navSettings: Button

    // Tab 0: Connect Hero & Pickers
    private lateinit var heroCard: LinearLayout
    private lateinit var orbPulseRingOuter: View
    private lateinit var orbPulseRingInner: View
    private lateinit var orbHaloSpinner: View
    private lateinit var connectButton: LinearLayout
    private lateinit var connectIconImage: ImageView
    private lateinit var connectButtonLabel: TextView
    private lateinit var statusText: TextView
    private lateinit var connectedCountryBadge: LinearLayout
    private lateinit var connectedFlagText: TextView
    private lateinit var connectedCountryNameText: TextView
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
    private lateinit var regimeAutoBtn: Button
    private lateinit var regimeMasqueBtn: Button
    private lateinit var regimeMciBtn: Button
    private lateinit var regimeHyperBtn: Button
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

    // Tab 1B: Aether (MASQUE + WireGuard)
    private lateinit var savedWarpBox: LinearLayout
    private lateinit var savedWarpIpText: TextView
    private lateinit var btnClearSavedWarpIp: Button
    private lateinit var btnGenerateWarp: Button
    private lateinit var btnScanIps: Button
    private lateinit var switchWarpDeepScan: SwitchCompat
    private lateinit var scanResultsText: TextView
    private lateinit var aetherProtoPickerBtn: LinearLayout
    private lateinit var aetherProtoValueText: TextView
    private lateinit var aetherTransportPickerBtn: LinearLayout
    private lateinit var aetherTransportValueText: TextView
    private lateinit var warpEndpointPickerBtn: LinearLayout
    private lateinit var warpEndpointValueText: TextView
    private lateinit var warpIpInput: EditText
    private lateinit var warpPortInput: EditText
    private lateinit var warpCredsInfoText: TextView
    private lateinit var btnApplyWarp: Button

    // Tab 1P: Psiphon
    private lateinit var psiphonModeAutoBtn: Button
    private lateinit var psiphonModeTurboBtn: Button
    private lateinit var psiphonModeDirectBtn: Button
    private lateinit var psiphonModeConduitBtn: Button
    private lateinit var psiphonModeCdnBtn: Button
    private lateinit var switchPsiphonViaAether: SwitchCompat
    private lateinit var switchPsiphonBeastMode: SwitchCompat
    private lateinit var switchPsiphonDeepScan: SwitchCompat
    private lateinit var psiphonTurboSection: LinearLayout
    private lateinit var psiphonTurboProtoBtn: LinearLayout
    private lateinit var psiphonTurboProtoValueText: TextView
    private lateinit var psiphonDirectSection: LinearLayout
    private lateinit var psiphonDirectProtoBtn: LinearLayout
    private lateinit var psiphonDirectProtoValueText: TextView
    private lateinit var psiphonRegionPickerBtn: LinearLayout
    private lateinit var psiphonRegionValueText: TextView
    private lateinit var psiphonCdnSection: LinearLayout
    private lateinit var psiphonCdnProviderBtn: LinearLayout
    private lateinit var psiphonCdnProviderValueText: TextView
    private lateinit var psiphonCdnProtoBtn: LinearLayout
    private lateinit var psiphonCdnProtoValueText: TextView
    private lateinit var psiphonCdnHostInput: EditText
    private lateinit var psiphonCdnEdgeIpInput: EditText
    private lateinit var btnScanPsiphonCdn: Button
    private lateinit var psiphonScanStatusText: TextView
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
    private lateinit var themeNightBtn: Button
    private lateinit var themeDayBtn: Button
    private lateinit var timeout30Btn: Button
    private lateinit var timeout60Btn: Button
    private lateinit var timeout90Btn: Button
    private lateinit var timeout120Btn: Button
    private lateinit var timeout300Btn: Button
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
            try {
                val state = intent?.getStringExtra(RamerVpnService.EXTRA_STATE) ?: "disconnected"
                val errMsg = intent?.getStringExtra(RamerVpnService.EXTRA_ERROR)
                when (state) {
                    "connecting" -> {
                        connectionState = "connecting"
                        hideHomeError()
                        renderHeroState()
                        uiHandler.removeCallbacks(statsTicker)
                        uiHandler.post(statsTicker)
                    }
                    "connected" -> {
                        connectionState = "connected"
                        if (connectedSinceMs == 0L) connectedSinceMs = System.currentTimeMillis()
                        hideHomeError()
                        renderHeroState()
                        uiHandler.removeCallbacks(statsTicker)
                        uiHandler.post(statsTicker)
                    }
                    "failed" -> {
                        vpnConsentPending = false
                        warpRegistrationInFlight = false
                        connectionState = "disconnected"
                        connectedSinceMs = 0L
                        uiHandler.removeCallbacks(statsTicker)
                        val msg = errMsg ?: "اتصال برقرار نشد."
                        showHomeError(msg)
                        renderHeroState()
                        Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
                    }
                    else -> {
                        vpnConsentPending = false
                        warpRegistrationInFlight = false
                        val wasActive = connectionState != "disconnected"
                        connectionState = "disconnected"
                        connectedSinceMs = 0L
                        uiHandler.removeCallbacks(statsTicker)
                        if (wasActive || lastAnimatedState != "disconnected") {
                            renderHeroState()
                        }
                    }
                }
            } catch (_: Throwable) {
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
                    transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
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
                    transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
                }
                uiHandler.postDelayed(this, 1000)
                return
            }

            if (!statsExecutor.isShutdown) {
                try {
                    statsExecutor.execute {
                        if (isFinishing || isDestroyed || connectionState == "disconnected" || ikev2VpnActive) return@execute
                        val raw = try {
                            RamerNative.getStatsJson()
                        } catch (_: Throwable) {
                            return@execute
                        }
                        if (isFinishing || isDestroyed || connectionState == "disconnected" || ikev2VpnActive) return@execute
                        runOnUiThread {
                            if (isFinishing || isDestroyed || connectionState == "disconnected" || ikev2VpnActive) return@runOnUiThread
                            try {
                                val obj = JSONObject(raw)
                                val bytesUp = obj.optLong("bytes_up", 0L)
                                val bytesDown = obj.optLong("bytes_down", 0L)
                                val cstate = obj.optString("connect_state", "connecting")
                                val warpOk = obj.optBoolean("warp_ready", false)
                                val activeEp = obj.optString("active_warp_endpoint", "")
                                val countryCode = obj.optString("country_code", "").trim()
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
                                    RamerVpnService.syncConnectedNotificationFromUi(countryCode, bytesUp, bytesDown)
                                } else if (cstate == "connected" && RamerVpnService.isServiceRunning && RamerVpnService.currentConnectionState != "connected") {
                                    RamerVpnService.syncConnectedNotificationFromUi(countryCode, bytesUp, bytesDown)
                                }

                                if (connectionState == "connecting") {
                                    // Never show countdown timer or stale "قطع" while core is starting!
                                    statusText.text = "در حال برقراری اتصال..."
                                    connectionTimerText.visibility = View.GONE
                                    updateHeroCountryBadge("")
                                    val effTransport = if (cstate == "idle" || transport.isEmpty() || transport == "قطع") {
                                        "در حال آماده‌سازی هسته اتصال..."
                                    } else {
                                        transport
                                    }
                                    statsSubText.text = effTransport
                                    transportChipText.text = "در حال اتصال"
                                    transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
                                } else if (connectionState == "connected") {
                                    val secTotal = ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L)
                                    val hh = secTotal / 3600
                                    val mm = (secTotal % 3600) / 60
                                    val ss = secTotal % 60
                                    connectionTimerText.visibility = View.VISIBLE
                                    connectionTimerText.text = String.format(Locale.US, "%02d:%02d:%02d", hh, mm, ss)
                                    updateHeroCountryBadge(countryCode)
                                    statsSubText.text = transport
                                    transportChipText.text = "متصل"
                                    transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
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

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            vpnConsentPending = false
            if (result.resultCode == Activity.RESULT_OK) {
                launchVpnService()
            } else {
                connectionState = "disconnected"
                connectedSinceMs = 0L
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
        window.statusBarColor = Color.parseColor("#050B18")
        window.navigationBarColor = Color.parseColor("#040812")
        setContentView(R.layout.activity_main)

        bindViews()
        initThemeBaseline()
        restoreState()
        setupBottomNav()
        setupConnectTab()
        setupConfigsTab()
        setupSettingsTab()
        requestNotificationPermissionIfNeeded()

        val filter = IntentFilter(RamerVpnService.ACTION_STATE_CHANGED)
        ContextCompat.registerReceiver(this, stateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)

        connectionState = if (RamerVpnService.isServiceRunning) {
            if (RamerVpnService.currentConnectionState == "connected") "connected" else "connecting"
        } else {
            "disconnected"
        }

        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, currentRegime)
        updatePickerValueLabels()
        updateProtocolUI()
        updateRegimeUI()
        updateTimeoutUI()
        updatePsiphonUI()
        updateSavedWarpBanner()
        renderSavedV2rayList()
        refreshDnsConfigSection()
        applyAppTheme(isDayTheme, persist = false)
        renderHeroState()
        switchMainTab(0)
        switchConfigSubTab(selectedProtocol)

        if (connectionState != "disconnected") {
            uiHandler.post(statsTicker)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            try {
                if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            } catch (_: Throwable) {
            }
        }
    }

    override fun onResume() {
        super.onResume()
        val serviceActiveOrPending = RamerVpnService.isServiceRunning || RamerVpnService.pendingStartRequest
        val liveRunning = serviceActiveOrPending || (ikev2VpnActive && isSystemVpnTransportActive())
        if (!liveRunning && !ikev2VpnActive && !vpnConsentPending && !warpRegistrationInFlight && connectionState != "disconnected") {
            connectionState = "disconnected"
            connectedSinceMs = 0L
            uiHandler.removeCallbacks(statsTicker)
            renderHeroState()
        } else if (serviceActiveOrPending) {
            connectionState = if (RamerVpnService.isServiceRunning && RamerVpnService.currentConnectionState == "connected") "connected" else "connecting"
            if (connectionState == "connected" && connectedSinceMs == 0L) {
                connectedSinceMs = System.currentTimeMillis()
            }
            renderHeroState()
            uiHandler.removeCallbacks(statsTicker)
            uiHandler.post(statsTicker)
        } else if (ikev2VpnActive) {
            connectionState = if (isSystemVpnTransportActive()) "connected" else "connecting"
            renderHeroState()
            uiHandler.removeCallbacks(statsTicker)
            uiHandler.post(statsTicker)
        } else {
            renderHeroState()
        }
    }

    override fun onPause() {
        super.onPause()
        // Stop polling UI stats & ambient orb animations while screen is backgrounded to avoid warming up the phone
        uiHandler.removeCallbacks(statsTicker)
        cancelOrbAnimations()
        lastAnimatedState = ""
    }

    override fun onDestroy() {
        cancelOrbAnimations()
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
        rootContainer = findViewById(R.id.rootContainer)
        headerGlassBar = findViewById(R.id.headerGlassBar)
        headerTitleText = findViewById(R.id.headerTitleText)
        headerSubtitleText = findViewById(R.id.headerSubtitleText)
        transportChipText = findViewById(R.id.transportChipText)

        tabConnect = findViewById(R.id.tabConnect)
        tabConfigs = findViewById(R.id.tabConfigs)
        tabSettings = findViewById(R.id.tabSettings)
        bottomNavDock = findViewById(R.id.bottomNavDock)
        navConnect = findViewById(R.id.navConnect)
        navConfigs = findViewById(R.id.navConfigs)
        navSettings = findViewById(R.id.navSettings)

        heroCard = findViewById(R.id.heroCard)
        orbPulseRingOuter = findViewById(R.id.orbPulseRingOuter)
        orbPulseRingInner = findViewById(R.id.orbPulseRingInner)
        orbHaloSpinner = findViewById(R.id.orbHaloSpinner)
        connectButton = findViewById(R.id.connectButton)
        connectIconImage = findViewById(R.id.connectIconImage)
        connectButtonLabel = findViewById(R.id.connectButtonLabel)
        statusText = findViewById(R.id.statusText)
        connectedCountryBadge = findViewById(R.id.connectedCountryBadge)
        connectedFlagText = findViewById(R.id.connectedFlagText)
        connectedCountryNameText = findViewById(R.id.connectedCountryNameText)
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
        regimeAutoBtn = findViewById(R.id.regimeAutoBtn)
        regimeMasqueBtn = findViewById(R.id.regimeMasqueBtn)
        regimeMciBtn = findViewById(R.id.regimeMciBtn)
        regimeHyperBtn = findViewById(R.id.regimeHyperBtn)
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
        switchWarpDeepScan = findViewById(R.id.switchWarpDeepScan)
        scanResultsText = findViewById(R.id.scanResultsText)
        aetherProtoPickerBtn = findViewById(R.id.aetherProtoPickerBtn)
        aetherProtoValueText = findViewById(R.id.aetherProtoValueText)
        aetherTransportPickerBtn = findViewById(R.id.aetherTransportPickerBtn)
        aetherTransportValueText = findViewById(R.id.aetherTransportValueText)
        warpEndpointPickerBtn = findViewById(R.id.warpEndpointPickerBtn)
        warpEndpointValueText = findViewById(R.id.warpEndpointValueText)
        warpIpInput = findViewById(R.id.warpIpInput)
        warpPortInput = findViewById(R.id.warpPortInput)
        warpCredsInfoText = findViewById(R.id.warpCredsInfoText)
        btnApplyWarp = findViewById(R.id.btnApplyWarp)

        psiphonModeAutoBtn = findViewById(R.id.psiphonModeAutoBtn)
        psiphonModeTurboBtn = findViewById(R.id.psiphonModeTurboBtn)
        psiphonModeDirectBtn = findViewById(R.id.psiphonModeDirectBtn)
        psiphonModeConduitBtn = findViewById(R.id.psiphonModeConduitBtn)
        psiphonModeCdnBtn = findViewById(R.id.psiphonModeCdnBtn)
        switchPsiphonViaAether = findViewById(R.id.switchPsiphonViaAether)
        switchPsiphonBeastMode = findViewById(R.id.switchPsiphonBeastMode)
        switchPsiphonDeepScan = findViewById(R.id.switchPsiphonDeepScan)
        psiphonTurboSection = findViewById(R.id.psiphonTurboSection)
        psiphonTurboProtoBtn = findViewById(R.id.psiphonTurboProtoBtn)
        psiphonTurboProtoValueText = findViewById(R.id.psiphonTurboProtoValueText)
        psiphonDirectSection = findViewById(R.id.psiphonDirectSection)
        psiphonDirectProtoBtn = findViewById(R.id.psiphonDirectProtoBtn)
        psiphonDirectProtoValueText = findViewById(R.id.psiphonDirectProtoValueText)
        psiphonRegionPickerBtn = findViewById(R.id.psiphonRegionPickerBtn)
        psiphonRegionValueText = findViewById(R.id.psiphonRegionValueText)
        psiphonCdnSection = findViewById(R.id.psiphonCdnSection)
        psiphonCdnProviderBtn = findViewById(R.id.psiphonCdnProviderBtn)
        psiphonCdnProviderValueText = findViewById(R.id.psiphonCdnProviderValueText)
        psiphonCdnProtoBtn = findViewById(R.id.psiphonCdnProtoBtn)
        psiphonCdnProtoValueText = findViewById(R.id.psiphonCdnProtoValueText)
        psiphonCdnHostInput = findViewById(R.id.psiphonCdnHostInput)
        psiphonCdnEdgeIpInput = findViewById(R.id.psiphonCdnEdgeIpInput)
        btnScanPsiphonCdn = findViewById(R.id.btnScanPsiphonCdn)
        psiphonScanStatusText = findViewById(R.id.psiphonScanStatusText)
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

        themeNightBtn = findViewById(R.id.themeNightBtn)
        themeDayBtn = findViewById(R.id.themeDayBtn)
        timeout30Btn = findViewById(R.id.timeout30Btn)
        timeout60Btn = findViewById(R.id.timeout60Btn)
        timeout90Btn = findViewById(R.id.timeout90Btn)
        timeout120Btn = findViewById(R.id.timeout120Btn)
        timeout300Btn = findViewById(R.id.timeout300Btn)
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
        isDayTheme = (prefs.getString(KEY_APP_THEME, "dark") ?: "dark") == "light"
        val rawProto = prefs.getString(KEY_PROTOCOL, "aether") ?: "aether"
        selectedProtocol = if (rawProto == "warp" || rawProto.isEmpty()) "aether" else rawProto
        val rawRegime = prefs.getString(KEY_REGIME, "auto") ?: "auto"
        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, rawRegime)
        aetherProto = prefs.getString(KEY_AETHER_PROTO, "auto") ?: "auto"
        if (RamerConfigEngine.AETHER_PROTOCOLS.none { it.first == aetherProto }) aetherProto = "auto"
        aetherTransport = prefs.getString(KEY_AETHER_TRANSPORT, "auto") ?: "auto"
        if (RamerConfigEngine.AETHER_TRANSPORTS.none { it.first == aetherTransport }) aetherTransport = "auto"
        if (!prefs.getBoolean(KEY_TIMEOUT_DEFAULT_V108, false)) {
            connectTimeoutSec = 300
            prefs.edit()
                .putInt(KEY_TIMEOUT_SEC, 300)
                .putBoolean(KEY_TIMEOUT_DEFAULT_V108, true)
                .apply()
        } else {
            connectTimeoutSec = prefs.getInt(KEY_TIMEOUT_SEC, 300).coerceIn(15, 360)
        }
        savedWarpEndpoint = prefs.getString(KEY_SAVED_WARP_EP, "") ?: ""

        chkV2rayFragment.isChecked = prefs.getBoolean(KEY_V2RAY_FRAG, false)
        chkWarpJunk.isChecked = prefs.getBoolean(KEY_WARP_JUNK, true)
        switchWarpDeepScan.isChecked = prefs.getBoolean(KEY_WARP_DEEP_SCAN, false)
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

        val rawPsiMode = prefs.getString(KEY_PSIPHON_MODE, "auto") ?: "auto"
        psiphonMode = if (rawPsiMode in listOf("auto", "turbo-steady", "direct", "conduit", "cdn-fronting")) rawPsiMode else "auto"
        val rawDirectOrLegacy = prefs.getString(KEY_PSIPHON_DIRECT_PROTO, "auto") ?: "auto"
        val savedTurbo = prefs.getString(KEY_PSIPHON_TURBO_PROTO, null)
        val initialTurbo = savedTurbo ?: if (RamerConfigEngine.PSIPHON_TURBO_PROFILES.any { it.first == rawDirectOrLegacy }) rawDirectOrLegacy else "auto"
        psiphonTurboProto = if (RamerConfigEngine.PSIPHON_TURBO_PROFILES.any { it.first == initialTurbo }) initialTurbo else "auto"
        psiphonDirectProto = if (RamerConfigEngine.PSIPHON_DIRECT_PROTOS.any { it.first == rawDirectOrLegacy }) rawDirectOrLegacy else "auto"
        psiphonRegion = prefs.getString(KEY_PSIPHON_REGION, "auto") ?: "auto"
        psiphonCdnProvider = prefs.getString(KEY_PSIPHON_CDN_PROVIDER, "auto") ?: "auto"
        val rawCdnProto = prefs.getString(KEY_PSIPHON_CDN_PROTO, "auto") ?: "auto"
        psiphonCdnProto = if (RamerConfigEngine.PSIPHON_CDN_PROTOS.any { it.first == rawCdnProto }) rawCdnProto else "auto"
        val defCdnSni = RamerConfigEngine.defaultSniForPsiphonProvider(psiphonCdnProvider)
        var savedCdnHost = prefs.getString(KEY_PSIPHON_CDN_HOST, defCdnSni) ?: defCdnSni
        if ((psiphonCdnProvider == "auto" || psiphonCdnProvider == "fastly-pypi") && savedCdnHost == "d1.cloudfront.net") {
            savedCdnHost = "pypi.org"
        }
        psiphonCdnHostInput.setText(savedCdnHost)
        psiphonCdnEdgeIpInput.setText(prefs.getString(KEY_PSIPHON_CDN_EDGE_IPS, "") ?: "")
        switchPsiphonViaAether.isChecked = prefs.getBoolean(KEY_PSIPHON_VIA_AETHER, true)
        switchPsiphonBeastMode.isChecked = prefs.getBoolean(KEY_PSIPHON_BEAST_MODE, true)
        switchPsiphonDeepScan.isChecked = prefs.getBoolean(KEY_PSIPHON_DEEP_SCAN, false)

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
            .putString(KEY_AETHER_PROTO, aetherProto)
            .putString(KEY_AETHER_TRANSPORT, aetherTransport)
            .putBoolean(KEY_V2RAY_FRAG, chkV2rayFragment.isChecked)
            .putBoolean(KEY_WARP_JUNK, chkWarpJunk.isChecked)
            .putBoolean(KEY_WARP_DEEP_SCAN, switchWarpDeepScan.isChecked)
            .putBoolean(KEY_DOMESTIC_SPLIT, chkDomesticSplit.isChecked)
            .putBoolean(KEY_KILL_SWITCH, chkKillSwitch.isChecked)
            .apply()
    }

    private fun savePsiphonPrefs() {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PSIPHON_MODE, psiphonMode)
            .putString(KEY_PSIPHON_TURBO_PROTO, psiphonTurboProto)
            .putString(KEY_PSIPHON_DIRECT_PROTO, psiphonDirectProto)
            .putString(KEY_PSIPHON_REGION, psiphonRegion)
            .putString(KEY_PSIPHON_CDN_PROVIDER, psiphonCdnProvider)
            .putString(KEY_PSIPHON_CDN_PROTO, psiphonCdnProto)
            .putString(KEY_PSIPHON_CDN_HOST, psiphonCdnHostInput.text.toString().trim())
            .putString(KEY_PSIPHON_CDN_EDGE_IPS, psiphonCdnEdgeIpInput.text.toString().trim())
            .putBoolean(KEY_PSIPHON_VIA_AETHER, switchPsiphonViaAether.isChecked)
            .putBoolean(KEY_PSIPHON_BEAST_MODE, switchPsiphonBeastMode.isChecked)
            .putBoolean(KEY_PSIPHON_DEEP_SCAN, switchPsiphonDeepScan.isChecked)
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

    private fun animateTabIn(target: View) {
        target.animate().cancel()
        target.alpha = 0f
        target.translationY = 18f
        target.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(220L)
            .setInterpolator(AccelerateDecelerateInterpolator())
            .start()
    }

    private fun switchMainTab(idx: Int) {
        val tabChanged = lastMainTabIdx != idx && lastMainTabIdx != -1
        lastMainTabIdx = idx

        tabConnect.visibility = if (idx == 0) View.VISIBLE else View.GONE
        tabConfigs.visibility = if (idx == 1) View.VISIBLE else View.GONE
        tabSettings.visibility = if (idx == 2) View.VISIBLE else View.GONE

        if (tabChanged) {
            val activeView = when (idx) {
                0 -> tabConnect
                1 -> tabConfigs
                else -> tabSettings
            }
            animateTabIn(activeView)
        }

        val buttons = listOf(navConnect, navConfigs, navSettings)
        buttons.forEachIndexed { i, btn ->
            val active = i == idx
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_nav_active else navIdleBgRes(),
                textColorHex = if (active) "#FFFFFF" else navIdleTextHex(),
                iconColorHex = if (active) "#FFFFFF" else navIdleTextHex()
            )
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
            "v2ray", "aether", "psiphon", "relay", "dns" -> proto
            "warp" -> "aether"
            else -> "v2ray"
        }
        val activePanel = when (norm) {
            "v2ray" -> panelConfigV2ray
            "aether" -> panelConfigWarp
            "psiphon" -> panelConfigPsiphon
            "relay" -> panelConfigLegacy
            else -> panelConfigDns
        }
        val wasVisible = activePanel.visibility == View.VISIBLE
        panelConfigV2ray.visibility = if (norm == "v2ray") View.VISIBLE else View.GONE
        panelConfigWarp.visibility = if (norm == "aether") View.VISIBLE else View.GONE
        panelConfigPsiphon.visibility = if (norm == "psiphon") View.VISIBLE else View.GONE
        panelConfigLegacy.visibility = if (norm == "relay") View.VISIBLE else View.GONE
        panelConfigDns.visibility = if (norm == "dns") View.VISIBLE else View.GONE
        if (!wasVisible) {
            animateTabIn(activePanel)
        }

        val map = listOf(
            "v2ray" to subTabV2ray,
            "aether" to subTabWarp,
            "psiphon" to subTabPsiphon,
            "relay" to subTabLegacy,
            "dns" to subTabDns
        )
        map.forEach { (key, btn) ->
            val active = norm == key
            val activeRes = if (key == "psiphon") R.drawable.bg_btn_tile_active_indigo else R.drawable.bg_btn_tile_active_teal
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) activeRes else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }
    }

    @Suppress("ClickableViewAccessibility")
    private fun setupConnectButtonTouchSpring() {
        connectButton.setOnTouchListener { v, event ->
            if (isFinishing || isDestroyed) return@setOnTouchListener false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    v.animate().cancel()
                    v.animate()
                        .scaleX(0.92f)
                        .scaleY(0.92f)
                        .setDuration(110L)
                        .setInterpolator(AccelerateDecelerateInterpolator())
                        .start()
                }
                MotionEvent.ACTION_UP -> {
                    // Only spring back for idle->connecting; active disconnect runs playDisconnectRecoilThenIdle()
                    if (connectionState == "disconnected") {
                        v.animate().cancel()
                        v.animate()
                            .scaleX(1f)
                            .scaleY(1f)
                            .setDuration(240L)
                            .setInterpolator(OvershootInterpolator(1.6f))
                            .start()
                    }
                }
                MotionEvent.ACTION_CANCEL -> {
                    v.animate().cancel()
                    v.animate()
                        .scaleX(1f)
                        .scaleY(1f)
                        .setDuration(180L)
                        .start()
                }
            }
            false
        }
    }

    private fun setupConnectTab() {
        setupConnectButtonTouchSpring()
        connectButton.setOnClickListener {
            val nowMs = System.currentTimeMillis()
            if (nowMs - lastConnectClickMs < 350L) return@setOnClickListener
            lastConnectClickMs = nowMs
            try {
                if (connectionState == "connected" || connectionState == "connecting") {
                    disconnectVpn(showToast = false)
                } else {
                    connectSelectedProtocol()
                }
            } catch (_: Throwable) {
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
                connectSelectedProtocol()
            }
        }

        protoWarpBtn.setOnClickListener { pickProto("aether") }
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
                    connectSelectedProtocol()
                }
            }
        }

        regimeAutoBtn.setOnClickListener { pickRegime("auto") }
        regimeMasqueBtn.setOnClickListener { pickRegime("masque") }
        regimeMciBtn.setOnClickListener { pickRegime("mci") }
        regimeHyperBtn.setOnClickListener { pickRegime("hyper") }
        regimeExtremeBtn.setOnClickListener { pickRegime("extreme") }
        regimeStandardBtn.setOnClickListener { pickRegime("standard") }
        regimeNormalBtn.setOnClickListener { pickRegime("normal") }
        regimeSevereBtn.setOnClickListener { pickRegime("severe") }
        regimeBlackoutBtn.setOnClickListener { pickRegime("blackout") }
    }

    private fun setupConfigsTab() {
        subTabV2ray.setOnClickListener { switchConfigSubTab("v2ray") }
        subTabWarp.setOnClickListener { switchConfigSubTab("aether") }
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
                parsedSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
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

        // Aether Config Manager (Custom Modal Picker replacing native Spinner)
        aetherProtoPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب پروتکل Aether (MASQUE / WireGuard)",
                options = RamerConfigEngine.AETHER_PROTOCOLS,
                selectedKey = aetherProto,
                searchable = false
            ) { _, key ->
                aetherProto = key
                saveSelectionPrefs()
                updatePickerValueLabels()
                updateProtocolUI()
            }
        }

        aetherTransportPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب بستر انتقال (Transport)",
                options = RamerConfigEngine.AETHER_TRANSPORTS,
                selectedKey = aetherTransport,
                searchable = false
            ) { _, key ->
                aetherTransport = key
                saveSelectionPrefs()
                updatePickerValueLabels()
                updateProtocolUI()
            }
        }

        warpEndpointPickerBtn.setOnClickListener {
            val items = RamerConfigEngine.CLEAN_WARP_ENDPOINTS.map {
                "\${it.ip}:\${it.port}" to "\${it.ip}:\${it.port} · \${it.label}"
            }
            val currentEp = "\${warpIpInput.text.toString().trim()}:\${warpPortInput.text.toString().trim()}"
            showOptionPickerDialog(
                title = "انتخاب آی‌پی تمیز کلودفلر (Aether / MASQUE)",
                options = items,
                selectedKey = currentEp,
                searchable = true
            ) { idx, _ ->
                if (idx in RamerConfigEngine.CLEAN_WARP_ENDPOINTS.indices) {
                    selectedWarpEndpointIdx = idx
                    val chosen = RamerConfigEngine.CLEAN_WARP_ENDPOINTS[idx]
                    warpIpInput.setText(chosen.ip)
                    warpPortInput.setText(chosen.port.toString())
                    updatePickerValueLabels()
                }
            }
        }

        btnClearSavedWarpIp.setOnClickListener {
            savedWarpEndpoint = ""
            warpIpInput.setText("")
            warpPortInput.setText("")
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().remove(KEY_SAVED_WARP_EP).apply()
            updatePickerValueLabels()
            updateSavedWarpBanner()
            updateProtocolUI()
            Toast.makeText(this, "IP ذخیره‌شده پاک شد؛ اتصال از رنج خودکار استفاده می‌کند.", Toast.LENGTH_SHORT).show()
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
                        Toast.makeText(this, "کلید جدید Aether ثبت شد.", Toast.LENGTH_SHORT).show()
                    } else {
                        warpCredsInfoText.text = creds.statusNote
                        Toast.makeText(this, "دریافت آنلاین کلید ناموفق بود.", Toast.LENGTH_SHORT).show()
                    }
                }
            }, "ramvpn-warp-reg").start()
        }

        switchWarpDeepScan.setOnCheckedChangeListener { _, _ -> saveSelectionPrefs() }

        btnScanIps.setOnClickListener {
            val isDeep = switchWarpDeepScan.isChecked
            btnScanIps.isEnabled = false
            scanResultsText.text = if (isDeep) {
                "در حال اجرای Deep Scan روی رنج‌های گسترده کلودفلر..."
            } else {
                "در حال تست پینگ آی‌پی‌های تمیز کلودفلر (MASQUE / UDP)..."
            }
            val privKey = warpCreds?.privateKey ?: ""
            val peerPub = warpCreds?.peerPublicKey ?: ""
            Thread({
                val results = RamerConfigEngine.scanCleanEndpoints(isDeep, privKey, peerPub)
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
            selectedProtocol = "aether"
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("aether", currentRegime)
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
        psiphonModeTurboBtn.setOnClickListener { pickPsiphonMode("turbo-steady") }
        psiphonModeDirectBtn.setOnClickListener { pickPsiphonMode("direct") }
        psiphonModeConduitBtn.setOnClickListener { pickPsiphonMode("conduit") }
        psiphonModeCdnBtn.setOnClickListener { pickPsiphonMode("cdn-fronting") }
        switchPsiphonViaAether.setOnCheckedChangeListener { _, _ ->
            savePsiphonPrefs()
            updatePsiphonUI()
            updateProtocolUI()
        }
        switchPsiphonBeastMode.setOnCheckedChangeListener { _, _ ->
            savePsiphonPrefs()
            updatePsiphonUI()
            updateProtocolUI()
        }
        switchPsiphonDeepScan.setOnCheckedChangeListener { _, _ ->
            savePsiphonPrefs()
            updatePsiphonUI()
            updateProtocolUI()
        }

        psiphonTurboProtoBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "موتور ضدافت سرعت (Turbo Steady)",
                options = RamerConfigEngine.PSIPHON_TURBO_PROFILES,
                selectedKey = psiphonTurboProto,
                searchable = false
            ) { _, key ->
                psiphonTurboProto = key
                savePsiphonPrefs()
                updatePickerValueLabels()
                updatePsiphonUI()
                updateProtocolUI()
            }
        }

        psiphonDirectProtoBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "زیرپروتکل اتصال مستقیم (Direct)",
                options = RamerConfigEngine.PSIPHON_DIRECT_PROTOS,
                selectedKey = psiphonDirectProto,
                searchable = false
            ) { _, key ->
                psiphonDirectProto = key
                savePsiphonPrefs()
                updatePickerValueLabels()
                updatePsiphonUI()
                updateProtocolUI()
            }
        }

        psiphonRegionPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب کشور و سرور Psiphon",
                options = RamerConfigEngine.PSIPHON_REGIONS,
                selectedKey = psiphonRegion,
                searchable = true,
                withCountryFlags = true
            ) { _, key ->
                psiphonRegion = key
                savePsiphonPrefs()
                updatePickerValueLabels()
                updatePsiphonUI()
                updateProtocolUI()
            }
        }

        psiphonCdnProviderBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "شبکه CDN Fronting (موتور شیر و خورشید)",
                options = RamerConfigEngine.PSIPHON_CDN_PROVIDERS,
                selectedKey = psiphonCdnProvider,
                searchable = false
            ) { _, key ->
                psiphonCdnProvider = key
                val currentSni = psiphonCdnHostInput.text.toString().trim()
                val standardSnis = setOf(
                    "",
                    "pypi.org",
                    "digikala.com",
                    "aparat.com",
                    "cloudflare-dns.com",
                    "d1.cloudfront.net",
                    "global.fastly.net",
                    "ajax.aspnetcdn.com",
                    "fonts.googleapis.com"
                )
                if (currentSni in standardSnis) {
                    psiphonCdnHostInput.setText(RamerConfigEngine.defaultSniForPsiphonProvider(psiphonCdnProvider))
                }
                savePsiphonPrefs()
                updatePickerValueLabels()
                updatePsiphonUI()
                updateProtocolUI()
            }
        }

        psiphonCdnProtoBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "پروتکل CDN Fronting",
                options = RamerConfigEngine.PSIPHON_CDN_PROTOS,
                selectedKey = psiphonCdnProto,
                searchable = false
            ) { _, key ->
                psiphonCdnProto = key
                savePsiphonPrefs()
                updatePickerValueLabels()
                updatePsiphonUI()
                updateProtocolUI()
            }
        }

        btnScanPsiphonCdn.setOnClickListener {
            val sniNow = psiphonCdnHostInput.text.toString().trim().ifEmpty {
                RamerConfigEngine.defaultSniForPsiphonProvider(psiphonCdnProvider)
            }
            val deepNow = switchPsiphonDeepScan.isChecked
            btnScanPsiphonCdn.isEnabled = false
            psiphonScanStatusText.text = if (deepNow) {
                "در حال اجرای Deep Scan عمیق روی لبه Fastly، Akamai، CloudFront و Cloudflare..."
            } else {
                "در حال تست واقعی مسیر Psiphon Meek روی لبه Fastly و Akamai..."
            }
            psiphonScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#B45309" else "#FBBF24"))
            Thread({
                val raw = try {
                    RamerNative.scanPsiphonCdn(psiphonCdnProvider, sniNow, deepNow)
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
                                psiphonScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                                return@runOnUiThread
                            }
                        }
                        val errMsg = obj.optString("error", "هیچ IP تمیز CDN پاسخ نداد؛ از حالت Auto یا IP دلخواه استفاده کنید.")
                        psiphonScanStatusText.text = errMsg
                        psiphonScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
                    } catch (_: Throwable) {
                        psiphonScanStatusText.text = "اسکن ناموفق بود؛ می‌توانید IP را دستی وارد کنید."
                        psiphonScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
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

        themeNightBtn.setOnClickListener {
            if (isDayTheme) {
                applyAppTheme(isDay = false, persist = true)
            }
        }
        themeDayBtn.setOnClickListener {
            if (!isDayTheme) {
                applyAppTheme(isDay = true, persist = true)
            }
        }

        val setTimeout = { sec: Int ->
            connectTimeoutSec = sec
            saveSelectionPrefs()
            updateTimeoutUI()
        }
        timeout30Btn.setOnClickListener { setTimeout(30) }
        timeout60Btn.setOnClickListener { setTimeout(60) }
        timeout90Btn.setOnClickListener { setTimeout(90) }
        timeout120Btn.setOnClickListener { setTimeout(120) }
        timeout300Btn.setOnClickListener { setTimeout(300) }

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
            parsedSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            return
        }
        val (parsed, err) = RamerConfigEngine.parseProxyUri(trimmed)
        if (err != null || parsed == null) {
            parsedSummaryText.text = err ?: "ساختار لینک معتبر نیست"
            parsedSummaryText.setTextColor(Color.parseColor("#EF4444"))
            return
        }
        val proto = parsed.scheme.uppercase(Locale.US)
        val sec = parsed.security.uppercase(Locale.US)
        val net = parsed.network.uppercase(Locale.US)
        parsedSummaryText.text = "✓ \${parsed.tag} | $proto · $net · $sec | \${parsed.host}:\${parsed.port}"
        parsedSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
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
        val rowBg = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val labelColor = if (isDayTheme) "#1E293B" else "#E2E8F0"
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
                setBackgroundResource(rowBg)
                setPadding(12, 8, 8, 8)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = 6 }
            }
            val tv = TextView(this).apply {
                text = label
                textSize = 11.5f
                setTextColor(Color.parseColor(labelColor))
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
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                val pingColor = when {
                    delayStr == null || delayStr == "..." -> if (isDayTheme) "#0284C7" else "#38BDF8"
                    delayStr.endsWith("ms") -> if (isDayTheme) "#059669" else "#34D399"
                    else -> "#EF4444"
                }
                setTextColor(Color.parseColor(pingColor))
                setOnClickListener { testSingleV2rayDelay(uriStr) }
            }
            val del = Button(this).apply {
                text = "✕"
                textSize = 11f
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor("#EF4444"))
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
        val ipColor = if (isDayTheme) "#1E293B" else "#E2E8F0"
        resolversList.forEach { ip ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(6, 4, 6, 4)
            }
            val tv = TextView(this).apply {
                text = "$ip:53"
                textSize = 12f
                setTextColor(Color.parseColor(ipColor))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val del = Button(this).apply {
                text = "حذف"
                textSize = 11f
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor("#EF4444"))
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
            warpRegistrationInFlight = true
            connectionState = "connecting"
            connectedSinceMs = 0L
            renderHeroState()
            statusText.text = "در حال ثبت حساب Aether..."
            statsSubText.text = "ارتباط با کلودفلر برای دریافت کلید MASQUE / WireGuard"

            Thread({
                val fresh = RamerConfigEngine.registerWarpCredentials()
                runOnUiThread {
                    if (isFinishing || isDestroyed || attemptId != connectAttemptId) {
                        if (attemptId != connectAttemptId) {
                            warpRegistrationInFlight = false
                        }
                        return@runOnUiThread
                    }
                    warpRegistrationInFlight = false
                    if (fresh.registrationMode == "cloudflare-live") {
                        warpCreds = fresh
                        saveVerifiedWarpCreds(fresh)
                        warpCredsInfoText.text = "حساب معتبر کلودفلر آماده · IP: \${fresh.ipv4}"
                        launchIsolatedWarpTunnel(fresh)
                    } else {
                        connectionState = "disconnected"
                        val err = "ثبت‌نام آنلاین Aether برقرار نشد؛ لطفاً اتصال اینترنت را بررسی کنید یا از Psiphon / V2Ray استفاده نمایید."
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
        val manualIp = warpIpInput.text.toString().trim()
        val manualPortStr = warpPortInput.text.toString().trim()
        val manualPort = manualPortStr.toIntOrNull()?.takeIf { it in 1..65535 }
        val manualEp = when {
            manualIp.isNotEmpty() && manualPort != null -> "$manualIp:$manualPort"
            manualIp.isNotEmpty() -> manualIp
            else -> ""
        }
        // Strict manual override: typed/picked IP+Port ALWAYS wins over any previously saved endpoint;
        // blank IP leaves endpoint empty so Aether core races all diversified subnets concurrently.
        val primaryEp = manualEp
        val effSavedEp = manualEp

        val junkCount = when {
            !chkWarpJunk.isChecked -> 0
            currentRegime == "auto" -> 6
            currentRegime == "normal" -> 2
            else -> 4
        }
        // Direct Aether tunnel connects straight through Aether MASQUE/WireGuard without Psiphon chaining.
        val mciDataDir = ""
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "aether",
            regime = currentRegime,
            endpoint = primaryEp,
            sni = "www.cloudflare.com",
            sharedSecret = creds.privateKey,
            fragmentSize = 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            warpCreds = creds,
            savedWarpEndpoint = effSavedEp,
            warpJunkCount = junkCount,
            warpDeepScan = switchWarpDeepScan.isChecked,
            aetherProto = aetherProto,
            aetherTransport = aetherTransport,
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
        val psiphonDataDir = File(filesDir, "psiphon").apply { mkdirs() }.absolutePath
        val effectiveSubProto = if (psiphonMode == "turbo-steady") psiphonTurboProto else psiphonDirectProto
        val viaAether = switchPsiphonViaAether.isChecked
        val manualIp = warpIpInput.text.toString().trim()
        val manualPort = warpPortInput.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 }
        val manualEp = when {
            manualIp.isNotEmpty() && manualPort != null -> "$manualIp:$manualPort"
            manualIp.isNotEmpty() -> manualIp
            else -> ""
        }
        val junkCount = if (chkWarpJunk.isChecked) 6 else 0

        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "psiphon",
            regime = currentRegime,
            endpoint = "",
            sni = cdnHost,
            sharedSecret = "ramer-psiphon-session",
            fragmentSize = if (currentRegime == "standard") 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            warpCreds = if (viaAether) warpCreds else null,
            savedWarpEndpoint = if (viaAether) manualEp else "",
            warpJunkCount = junkCount,
            warpDeepScan = switchWarpDeepScan.isChecked,
            aetherProto = aetherProto,
            aetherTransport = aetherTransport,
            psiphonMode = psiphonMode,
            psiphonDirectProto = effectiveSubProto,
            psiphonCdnProto = psiphonCdnProto,
            psiphonRegion = psiphonRegion,
            psiphonCdnProvider = effProvider,
            psiphonCdnHost = cdnHost,
            psiphonCdnEdgeIps = cdnEdgeIps,
            psiphonBeastMode = switchPsiphonBeastMode.isChecked,
            psiphonDeepScan = switchPsiphonDeepScan.isChecked,
            psiphonViaAether = viaAether,
            psiphonSshUser = "",
            psiphonSshPass = "",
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
            vpnConsentPending = true
            connectionState = "connecting"
            connectedSinceMs = 0L
            renderHeroState()
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            vpnConsentPending = false
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        vpnConsentPending = false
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

    private fun disconnectVpn(@Suppress("UNUSED_PARAMETER") showToast: Boolean = false) {
        if (isFinishing || isDestroyed) return
        try {
            connectAttemptId++
            vpnConsentPending = false
            warpRegistrationInFlight = false
            connectionState = "disconnected"
            connectedSinceMs = 0L
            lastCountryCode = ""
            uiHandler.removeCallbacks(statsTicker)
            if (ikev2VpnActive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                try {
                    getSystemService(VpnManager::class.java)?.stopProvisionedVpnProfile()
                } catch (_: Throwable) {
                }
            }
            ikev2VpnActive = false
            unregisterIkev2NetworkCallback()
            try {
                if (RamerVpnService.isServiceRunning || RamerVpnService.pendingStartRequest || RamerVpnService.currentConnectionState != "disconnected") {
                    RamerVpnService.requestDisconnectFromUi(this)
                }
            } catch (_: Throwable) {
            }
            renderHeroState()
        } catch (_: Throwable) {
        }
    }

    private fun cancelOrbAnimations() {
        try {
            activeOrbAnimator?.cancel()
        } catch (_: Throwable) {
        }
        activeOrbAnimator = null
        try {
            connectButton.animate().cancel()
            orbPulseRingOuter.animate().cancel()
            orbPulseRingInner.animate().cancel()
            orbHaloSpinner.animate().cancel()
        } catch (_: Throwable) {
        }
    }

    private fun resetOrbTransforms() {
        connectButton.scaleX = 1f
        connectButton.scaleY = 1f
        connectIconImage.rotation = 0f
        orbPulseRingOuter.scaleX = 1f
        orbPulseRingOuter.scaleY = 1f
        orbPulseRingOuter.alpha = 0f
        orbPulseRingInner.scaleX = 1f
        orbPulseRingInner.scaleY = 1f
        orbPulseRingInner.alpha = 0.25f
        orbHaloSpinner.scaleX = 1f
        orbHaloSpinner.scaleY = 1f
        orbHaloSpinner.rotation = 0f
    }

    private fun startIdleOrbAnimation() {
        cancelOrbAnimations()
        resetOrbTransforms()
        orbHaloSpinner.alpha = 0.35f
        orbPulseRingInner.alpha = 0.28f

        val orbBreath = ObjectAnimator.ofPropertyValuesHolder(
            connectButton,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 1f, 1.022f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 1f, 1.022f)
        ).apply {
            duration = 2600L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        val ringBreath = ObjectAnimator.ofPropertyValuesHolder(
            orbPulseRingInner,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.96f, 1.05f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.96f, 1.05f),
            PropertyValuesHolder.ofFloat(View.ALPHA, 0.16f, 0.38f)
        ).apply {
            duration = 2600L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        val haloGlide = ObjectAnimator.ofFloat(orbHaloSpinner, View.ROTATION, 0f, 360f).apply {
            duration = 14000L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
        }

        activeOrbAnimator = AnimatorSet().apply {
            playTogether(orbBreath, ringBreath, haloGlide)
            start()
        }
    }

    private fun startConnectingOrbAnimation() {
        cancelOrbAnimations()
        resetOrbTransforms()
        orbHaloSpinner.alpha = 0.95f

        val haloSpin = ObjectAnimator.ofFloat(orbHaloSpinner, View.ROTATION, 0f, 360f).apply {
            duration = 1250L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
        }

        val waveInner = ObjectAnimator.ofPropertyValuesHolder(
            orbPulseRingInner,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.86f, 1.24f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.86f, 1.24f),
            PropertyValuesHolder.ofFloat(View.ALPHA, 0.78f, 0f)
        ).apply {
            duration = 1500L
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
        }

        val waveOuter = ObjectAnimator.ofPropertyValuesHolder(
            orbPulseRingOuter,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.88f, 1.34f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.88f, 1.34f),
            PropertyValuesHolder.ofFloat(View.ALPHA, 0.65f, 0f)
        ).apply {
            startDelay = 620L
            duration = 1500L
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
        }

        val coreBeat = ObjectAnimator.ofPropertyValuesHolder(
            connectButton,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.985f, 1.045f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.985f, 1.045f)
        ).apply {
            duration = 750L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        activeOrbAnimator = AnimatorSet().apply {
            playTogether(haloSpin, waveInner, waveOuter, coreBeat)
            start()
        }
    }

    private fun startConnectedOrbAnimation(withCelebrationPop: Boolean) {
        cancelOrbAnimations()
        resetOrbTransforms()
        orbHaloSpinner.alpha = 0.72f
        orbPulseRingInner.alpha = 0.42f

        val haloOrbit = ObjectAnimator.ofFloat(orbHaloSpinner, View.ROTATION, 0f, 360f).apply {
            duration = 6500L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
        }

        val steadyShieldPulse = ObjectAnimator.ofPropertyValuesHolder(
            orbPulseRingInner,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.98f, 1.08f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.98f, 1.08f),
            PropertyValuesHolder.ofFloat(View.ALPHA, 0.48f, 0.18f)
        ).apply {
            duration = 2200L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        val steadyOrbBreath = ObjectAnimator.ofPropertyValuesHolder(
            connectButton,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 1f, 1.028f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 1f, 1.028f)
        ).apply {
            duration = 2200L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        if (withCelebrationPop) {
            connectButton.scaleX = 0.90f
            connectButton.scaleY = 0.90f
            connectButton.animate()
                .scaleX(1f)
                .scaleY(1f)
                .setDuration(420L)
                .setInterpolator(OvershootInterpolator(2.1f))
                .start()

            orbPulseRingOuter.scaleX = 0.90f
            orbPulseRingOuter.scaleY = 0.90f
            orbPulseRingOuter.alpha = 0.92f
            orbPulseRingOuter.animate()
                .scaleX(1.42f)
                .scaleY(1.42f)
                .alpha(0f)
                .setDuration(680L)
                .setInterpolator(AccelerateDecelerateInterpolator())
                .start()
        }

        activeOrbAnimator = AnimatorSet().apply {
            playTogether(haloOrbit, steadyShieldPulse, steadyOrbBreath)
            start()
        }
    }

    private fun playDisconnectRecoilThenIdle() {
        cancelOrbAnimations()
        resetOrbTransforms()
        if (isFinishing || isDestroyed || !::rootContainer.isInitialized || !rootContainer.isAttachedToWindow) return
        try {
            orbPulseRingInner.alpha = 0.55f
            val ringCollapse = ObjectAnimator.ofPropertyValuesHolder(
                orbPulseRingInner,
                PropertyValuesHolder.ofFloat(View.SCALE_X, 1f, 0.84f),
                PropertyValuesHolder.ofFloat(View.SCALE_Y, 1f, 0.84f),
                PropertyValuesHolder.ofFloat(View.ALPHA, 0.55f, 0f)
            ).apply {
                duration = 280L
                interpolator = AccelerateDecelerateInterpolator()
            }
            val pressDown = ObjectAnimator.ofPropertyValuesHolder(
                connectButton,
                PropertyValuesHolder.ofFloat(View.SCALE_X, 1f, 0.93f),
                PropertyValuesHolder.ofFloat(View.SCALE_Y, 1f, 0.93f)
            ).apply {
                duration = 140L
                interpolator = AccelerateDecelerateInterpolator()
            }
            val springBack = ObjectAnimator.ofPropertyValuesHolder(
                connectButton,
                PropertyValuesHolder.ofFloat(View.SCALE_X, 0.93f, 1f),
                PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.93f, 1f)
            ).apply {
                duration = 220L
                interpolator = OvershootInterpolator(1.3f)
            }
            val buttonChain = AnimatorSet().apply {
                playSequentially(pressDown, springBack)
            }
            val recoilSet = AnimatorSet().apply {
                playTogether(ringCollapse, buttonChain)
                var cancelled = false
                addListener(object : AnimatorListenerAdapter() {
                    override fun onAnimationCancel(animation: Animator) {
                        cancelled = true
                    }

                    override fun onAnimationEnd(animation: Animator) {
                        if (!cancelled && !isFinishing && !isDestroyed && rootContainer.isAttachedToWindow && connectionState == "disconnected") {
                            startIdleOrbAnimation()
                        }
                    }
                })
                start()
            }
            activeOrbAnimator = recoilSet
        } catch (_: Throwable) {
            resetOrbTransforms()
        }
    }

    private fun updateHeroCountryBadge(rawCode: String) {
        if (isFinishing || isDestroyed || !::connectedCountryBadge.isInitialized) return
        val code = rawCode.trim().uppercase(Locale.US)
        if (connectionState != "connected" || code.length != 2) {
            lastCountryCode = ""
            connectedCountryBadge.animate().cancel()
            connectedCountryBadge.visibility = View.GONE
            return
        }
        val flag = RamerConfigEngine.countryFlagEmoji(code)
        val name = RamerConfigEngine.countryPersianName(code)
        if (flag.isEmpty() || name.isEmpty()) {
            connectedCountryBadge.animate().cancel()
            connectedCountryBadge.visibility = View.GONE
            return
        }
        connectedFlagText.text = flag
        connectedCountryNameText.text = name
        val wasHidden = connectedCountryBadge.visibility != View.VISIBLE
        if (wasHidden || lastCountryCode != code) {
            lastCountryCode = code
            connectedCountryBadge.animate().cancel()
            connectedCountryBadge.visibility = View.VISIBLE
            connectedCountryBadge.alpha = 0f
            connectedCountryBadge.scaleX = 0.90f
            connectedCountryBadge.scaleY = 0.90f
            connectedCountryBadge.animate()
                .alpha(1f)
                .scaleX(1f)
                .scaleY(1f)
                .setDuration(260L)
                .setInterpolator(OvershootInterpolator(1.3f))
                .start()
        }
    }

    private fun applyLayeredTileStyle(
        btn: Button,
        bgRes: Int,
        textColorHex: String,
        iconColorHex: String? = null
    ) {
        btn.backgroundTintList = null
        btn.setBackgroundResource(bgRes)
        btn.setTextColor(Color.parseColor(textColorHex))
        if (iconColorHex != null) {
            val tint = Color.parseColor(iconColorHex)
            val drawables = btn.compoundDrawablesRelative
            var mutated = false
            for (i in drawables.indices) {
                val d = drawables[i]
                if (d != null) {
                    val copy = d.mutate()
                    copy.setTint(tint)
                    drawables[i] = copy
                    mutated = true
                }
            }
            if (mutated) {
                btn.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    drawables[0],
                    drawables[1],
                    drawables[2],
                    drawables[3]
                )
            }
        }
    }

    private fun renderHeroState() {
        if (isFinishing || isDestroyed || !::connectButton.isInitialized) return
        val protoTitle = RamerConfigEngine.protocolTitle(selectedProtocol)
        val prevState = lastAnimatedState
        val stateChanged = prevState != connectionState
        lastAnimatedState = connectionState
        val canAnimate = ::rootContainer.isInitialized && rootContainer.isAttachedToWindow
        val cardAccent = if (isDayTheme) R.drawable.bg_card_accent_day else R.drawable.bg_card_accent
        val cardIndigo = if (isDayTheme) R.drawable.bg_card_indigo_day else R.drawable.bg_card_indigo
        val idlePowerBg = if (isDayTheme) R.drawable.bg_power_idle_day else R.drawable.bg_power_idle

        when (connectionState) {
            "connected" -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_connected)
                heroCard.setBackgroundResource(cardAccent)
                connectIconImage.setColorFilter(Color.parseColor("#6EE7B7"))
                connectButtonLabel.setTextColor(Color.parseColor("#FFFFFF"))
                connectButtonLabel.text = "قطع اتصال"
                statusText.setTextColor(Color.parseColor(if (isDayTheme) "#065F46" else "#F8FAFC"))
                statusText.text = "متصل و ایمن ($protoTitle)"
                connectionTimerText.visibility = View.VISIBLE
                transportChipText.text = "متصل"
                transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                if (stateChanged && canAnimate) {
                    startConnectedOrbAnimation(withCelebrationPop = prevState == "connecting")
                }
            }
            "connecting" -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
                heroCard.setBackgroundResource(cardIndigo)
                connectIconImage.setColorFilter(Color.parseColor("#FDE68A"))
                connectButtonLabel.setTextColor(Color.parseColor("#FFFFFF"))
                connectButtonLabel.text = "لغو"
                statusText.setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                statusText.text = "در حال اتصال به $protoTitle..."
                updateHeroCountryBadge("")
                connectionTimerText.visibility = View.GONE
                if (statsSubText.text.isNullOrEmpty() || statsSubText.text == "قطع") {
                    statsSubText.text = "در حال آماده‌سازی هسته اتصال..."
                }
                transportChipText.text = "در حال اتصال"
                transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
                if (stateChanged && canAnimate) {
                    startConnectingOrbAnimation()
                }
            }
            else -> {
                connectButton.setBackgroundResource(idlePowerBg)
                heroCard.setBackgroundResource(cardIndigo)
                connectIconImage.setColorFilter(Color.parseColor(if (isDayTheme) "#0284C7" else "#7DD3FC"))
                connectButtonLabel.setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                connectButtonLabel.text = "اتصال"
                statusText.setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                statusText.text = "آماده اتصال ($protoTitle)"
                updateHeroCountryBadge("")
                connectionTimerText.visibility = View.GONE
                statsSubText.text = RamerConfigEngine.regimeTitle(currentRegime)
                transportChipText.text = "آماده"
                transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#0284C7" else "#38BDF8"))
                downTrafficText.text = "0 B"
                upTrafficText.text = "0 B"
                if (stateChanged && canAnimate) {
                    if (prevState == "connected" || prevState == "connecting") {
                        playDisconnectRecoilThenIdle()
                    } else {
                        startIdleOrbAnimation()
                    }
                } else if (!canAnimate) {
                    cancelOrbAnimations()
                    resetOrbTransforms()
                }
            }
        }
    }

    private fun updateProtocolUI() {
        val normalizedProto = if (selectedProtocol == "warp") "aether" else selectedProtocol
        val list = listOf(
            "aether" to protoWarpBtn,
            "psiphon" to protoPsiphonBtn,
            "v2ray" to protoV2rayBtn,
            "relay" to protoLegacyBtn,
            "dns" to protoDnsBtn
        )
        list.forEach { (key, btn) ->
            val active = normalizedProto == key
            val activeBg = when (key) {
                "psiphon" -> R.drawable.bg_btn_tile_active_indigo
                "dns" -> R.drawable.bg_btn_tile_active_sky
                else -> R.drawable.bg_btn_tile_active_teal
            }
            val idleIconTint = when (key) {
                "aether" -> if (isDayTheme) "#D97706" else "#FBBF24"
                "psiphon" -> if (isDayTheme) "#4F46E5" else "#818CF8"
                "v2ray" -> if (isDayTheme) "#059669" else "#34D399"
                "relay" -> if (isDayTheme) "#B45309" else "#FCD34D"
                else -> if (isDayTheme) "#0284C7" else "#38BDF8"
            }
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) activeBg else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex(),
                iconColorHex = if (active) "#FFFFFF" else idleIconTint
            )
        }

        headerSubtitleText.text = "Matin Zero · \${RamerConfigEngine.protocolTitle(selectedProtocol)}"

        val okColor = if (isDayTheme) "#059669" else "#34D399"
        val warnColor = if (isDayTheme) "#D97706" else "#FBBF24"
        val indigoAccentColor = if (isDayTheme) "#4338CA" else "#A5B4FC"
        val mintAccentColor = if (isDayTheme) "#047857" else "#6EE7B7"
        when (selectedProtocol) {
            "v2ray" -> {
                val uri = proxyUriInput.text.toString().trim()
                val (parsed, _) = if (uri.isNotEmpty()) RamerConfigEngine.parseProxyUri(uri) else Pair(null, null)
                if (parsed != null) {
                    homeProtocolSummaryText.text = "سرور آماده: \${parsed.tag} (\${parsed.scheme.uppercase(Locale.US)} · \${parsed.security})"
                    homeProtocolSummaryText.setTextColor(Color.parseColor(okColor))
                    btnHomeQuickAction.text = "تغییر"
                } else {
                    homeProtocolSummaryText.text = "هنوز کانفیگی انتخاب نشده — دکمه «چسباندن» را لمس کنید"
                    homeProtocolSummaryText.setTextColor(Color.parseColor(warnColor))
                    btnHomeQuickAction.text = "چسباندن"
                }
            }
            "psiphon" -> {
                val regionLabel = if (psiphonRegion == "auto") "Auto · همه کشورها" else RamerConfigEngine.countryDisplayLabel(psiphonRegion).ifEmpty { psiphonRegion.uppercase(Locale.US) }
                val workersLabel = if (switchPsiphonBeastMode.isChecked) "Beast 50W" else "16W"
                val deepLabel = if (switchPsiphonDeepScan.isChecked) " · Deep Scan" else ""
                val chainPrefix = if (switchPsiphonViaAether.isChecked) "Aether ← Psiphon" else "Psiphon رایگان"
                val detail = when (psiphonMode) {
                    "cdn-fronting" -> "CDN: $psiphonCdnProvider (\${if (psiphonCdnProto == "auto") "Auto" else psiphonCdnProto}) · $regionLabel"
                    "turbo-steady" -> "توربو ضدافت (۴ تونل · $psiphonTurboProto) · $regionLabel"
                    "direct" -> "مستقیم ($psiphonDirectProto · بدون CDN) · $regionLabel"
                    "conduit" -> "شبکه همتا InProxy/WebRTC · $regionLabel"
                    else -> "حالت Auto ($workersLabel$deepLabel) · $regionLabel"
                }
                val modeTitle = when (psiphonMode) {
                    "turbo-steady" -> "Turbo Steady"
                    "direct" -> "Direct"
                    "auto" -> "Auto"
                    else -> psiphonMode
                }
                homeProtocolSummaryText.text = "$chainPrefix · $modeTitle ($detail)"
                homeProtocolSummaryText.setTextColor(Color.parseColor(indigoAccentColor))
                btnHomeQuickAction.text = "تنظیم Psiphon"
            }
            "relay" -> {
                val host = legacyHostInput.text.toString().trim()
                val user = legacyUserInput.text.toString().trim()
                val idStr = ikev2ServerIdentityInput.text.toString().trim()
                if (host.isNotEmpty() && user.isNotEmpty()) {
                    val idSuffix = if (idStr.isNotEmpty()) " · ID: $idStr" else ""
                    homeProtocolSummaryText.text = "IKEv2 EAP آماده: $host ($user)$idSuffix"
                    homeProtocolSummaryText.setTextColor(Color.parseColor(okColor))
                } else {
                    homeProtocolSummaryText.text = "مشخصات سرور و نام کاربری IKEv2 EAP هنوز تنظیم نشده است"
                    homeProtocolSummaryText.setTextColor(Color.parseColor(warnColor))
                }
                btnHomeQuickAction.text = "پیکربندی"
            }
            "dns" -> {
                homeProtocolSummaryText.text = "تونل DNS مخصوص تلگرام (\${resolversList.size} ریزالور فعال · فقط ترافیک تلگرام)"
                homeProtocolSummaryText.setTextColor(Color.parseColor(mintAccentColor))
                btnHomeQuickAction.text = "ریزالورها"
            }
            else -> {
                if (savedWarpEndpoint.isNotEmpty()) {
                    homeProtocolSummaryText.text = "⚡ IP ذخیره‌شده Aether آماده: $savedWarpEndpoint (تست سریع اول)"
                    homeProtocolSummaryText.setTextColor(Color.parseColor(okColor))
                } else {
                    homeProtocolSummaryText.text = "کلودفلر Aether مستقیم · رقابت همزمان MASQUE H2/H3 و WireGuard روی رنج‌های کلودفلر"
                    homeProtocolSummaryText.setTextColor(Color.parseColor(idleTileTextHex()))
                }
                btnHomeQuickAction.text = "مدیریت Aether"
            }
        }

        if (connectionState == "disconnected") {
            renderHeroState()
        }
    }

    private fun updatePsiphonUI() {
        val modeBtns = listOf(
            "auto" to psiphonModeAutoBtn,
            "turbo-steady" to psiphonModeTurboBtn,
            "direct" to psiphonModeDirectBtn,
            "conduit" to psiphonModeConduitBtn,
            "cdn-fronting" to psiphonModeCdnBtn
        )
        modeBtns.forEach { (key, btn) ->
            val active = psiphonMode == key
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }
        psiphonTurboSection.visibility = if (psiphonMode == "turbo-steady") View.VISIBLE else View.GONE
        psiphonDirectSection.visibility = if (psiphonMode == "direct") View.VISIBLE else View.GONE
        psiphonCdnSection.visibility = if (psiphonMode == "cdn-fronting") View.VISIBLE else View.GONE
        updatePickerValueLabels()
        val regionBadge = if (psiphonRegion == "auto") "کشور: خودکار (تست همه کشورها برای بالاترین سرعت)" else "کشور انتخابی: \${RamerConfigEngine.countryDisplayLabel(psiphonRegion)} (\${psiphonRegion.uppercase(Locale.US)})"
        val chainLabel = if (switchPsiphonViaAether.isChecked) "Aether ← Psiphon (اول Aether بعد سایفون) · " else ""
        val beastLabel = if (switchPsiphonBeastMode.isChecked) "Beast Mode فعال (۵۰ Worker)" else "حالت عادی (۱۶ Worker)"
        val deepLabel = if (switchPsiphonDeepScan.isChecked) " · Deep Scan روشن" else ""
        psiphonSummaryText.text = when (psiphonMode) {
            "turbo-steady" -> "\${chainLabel}شبکه توربو ضدافت (Turbo Steady) · $beastLabel$deepLabel · استراتژی: \${psiphonTurboProto.uppercase(Locale.US)} · $regionBadge"
            "direct" -> "\${chainLabel}حالت مستقیم (Direct · بدون CDN) · $beastLabel · پروتکل: \${psiphonDirectProto.uppercase(Locale.US)} · $regionBadge"
            "conduit" -> "\${chainLabel}حالت Conduit · عبور همتا · $beastLabel · $regionBadge"
            "cdn-fronting" -> "\${chainLabel}حالت CDN Fronting · \${psiphonCdnProvider.uppercase(Locale.US)} · \${psiphonCdnProto.uppercase(Locale.US)}$deepLabel · $regionBadge"
            else -> "\${chainLabel}حالت خودکار (Auto) · $beastLabel$deepLabel · $regionBadge"
        }
    }

    private fun updateRegimeUI() {
        val allowed = RamerConfigEngine.allowedRegimesForProtocol(selectedProtocol)
        val btns = listOf(
            "auto" to regimeAutoBtn,
            "masque" to regimeMasqueBtn,
            "mci" to regimeMciBtn,
            "hyper" to regimeHyperBtn,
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
                val activeBg = when (key) {
                    "auto" -> R.drawable.bg_btn_tile_active_indigo
                    "masque", "mci", "extreme", "hyper" -> R.drawable.bg_btn_tile_active_teal
                    else -> R.drawable.bg_btn_tile_active_sky
                }
                applyLayeredTileStyle(
                    btn = btn,
                    bgRes = if (active) activeBg else idleTileBgRes(),
                    textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
                )
            } else {
                btn.visibility = View.GONE
            }
        }
        homeRegimeHintText.text = when (selectedProtocol) {
            "aether", "warp" -> when (currentRegime) {
                "auto" -> "حالت خودکار مستقیم Aether (Auto): تست موازی و هوشمند رنج‌های تمیز کلودفلر با MASQUE و WireGuard روی تمام اپراتورها."
                "normal" -> "Aether DPI عادی: اتصال سریع با پکت گمراه‌کننده سبک و تطبیق پورت‌ها."
                "severe" -> "Aether اختلال شدید: ترکیب MASQUE HTTP/2 چندمسیره و چرخش ۱۲ پورت ضدتراتل."
                else -> "Aether قطعی ۱۸-۱۹ دی: حداکثر استتار و تحمل اختلال با چندپورته شدن ترافیک."
            }
            "dns" -> "تونل DNS تلگرام فقط در ۲ حالت اختلال شدید و قطعی ۱۸-۱۹ دی کار می‌کند."
            "psiphon" -> when (currentRegime) {
                "auto" -> "Psiphon خودکار هوشمند (Auto): رقابت همزمان پروتکل‌ها و سرورهای Psiphon در یک پاس سریع بدون معطلی کشوربه‌کشور."
                "hyper" -> "Psiphon هایپر پرسرعت (Hyper-Flow): تقطیع سبک ۱۲-۲۲ بایتی ضدتراتل + بافر ۶۴KB بدون افت سرعت."
                "normal" -> "Psiphon فیلترینگ عادی: DoH ضد مسموم‌سازی + تقطیع رکورد TLS."
                "severe" -> "Psiphon اختلال شدید: اسکن خودکار Fastly/Akamai/CloudFront + تقطیع پیشرفته رکورد TLS."
                else -> "Psiphon قطعی ۱۸-۱۹ دی: حداکثر تقطیع رکورد TLS (3-7B) + Happy-Eyeballs Multi-CDN مستقل."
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
            120 to timeout120Btn,
            300 to timeout300Btn
        )
        btns.forEach { (sec, btn) ->
            val active = connectTimeoutSec == sec
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_btn_tile_active_teal else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }
    }

    private fun idleTileBgRes(): Int = if (isDayTheme) R.drawable.bg_btn_tile_idle_day else R.drawable.bg_btn_tile_idle

    private fun idleTileTextHex(): String = if (isDayTheme) "#1E293B" else "#CBD5E1"

    private fun navIdleBgRes(): Int = if (isDayTheme) R.drawable.bg_nav_idle_day else R.drawable.bg_nav_idle

    private fun navIdleTextHex(): String = if (isDayTheme) "#334155" else "#94A3B8"

    private fun updatePickerValueLabels() {
        aetherProtoValueText.text = RamerConfigEngine.AETHER_PROTOCOLS.firstOrNull { it.first == aetherProto }?.second
            ?: RamerConfigEngine.AETHER_PROTOCOLS.first().second
        aetherTransportValueText.text = RamerConfigEngine.AETHER_TRANSPORTS.firstOrNull { it.first == aetherTransport }?.second
            ?: RamerConfigEngine.AETHER_TRANSPORTS.first().second

        val curIp = warpIpInput.text.toString().trim()
        val curPort = warpPortInput.text.toString().trim()
        if (curIp.isEmpty() && curPort.isEmpty()) {
            warpEndpointValueText.text = "خودکار هوشمند (رقابت همزمان رنج‌های تمیز کلودفلر)"
        } else {
            val currentEp = "$curIp:$curPort"
            val matchedEp = RamerConfigEngine.CLEAN_WARP_ENDPOINTS.firstOrNull { "\${it.ip}:\${it.port}" == currentEp }
            warpEndpointValueText.text = if (matchedEp != null) {
                "\${matchedEp.ip}:\${matchedEp.port} · \${matchedEp.label}"
            } else {
                "دستی: \${if (curPort.isNotEmpty()) currentEp else curIp}"
            }
        }

        psiphonTurboProtoValueText.text = RamerConfigEngine.PSIPHON_TURBO_PROFILES.firstOrNull { it.first == psiphonTurboProto }?.second
            ?: RamerConfigEngine.PSIPHON_TURBO_PROFILES.first().second
        psiphonDirectProtoValueText.text = RamerConfigEngine.PSIPHON_DIRECT_PROTOS.firstOrNull { it.first == psiphonDirectProto }?.second
            ?: RamerConfigEngine.PSIPHON_DIRECT_PROTOS.first().second
        val regionLabel = RamerConfigEngine.PSIPHON_REGIONS.firstOrNull { it.first == psiphonRegion }?.second
            ?: RamerConfigEngine.PSIPHON_REGIONS.first().second
        val regionFlag = if (psiphonRegion == "auto") "🌐" else RamerConfigEngine.countryFlagEmoji(psiphonRegion)
        psiphonRegionValueText.text = "$regionFlag $regionLabel".trim()
        psiphonCdnProviderValueText.text = RamerConfigEngine.PSIPHON_CDN_PROVIDERS.firstOrNull { it.first == psiphonCdnProvider }?.second
            ?: RamerConfigEngine.PSIPHON_CDN_PROVIDERS.first().second
        psiphonCdnProtoValueText.text = RamerConfigEngine.PSIPHON_CDN_PROTOS.firstOrNull { it.first == psiphonCdnProto }?.second
            ?: RamerConfigEngine.PSIPHON_CDN_PROTOS.first().second
    }

    private fun updateThemeButtonsUI() {
        applyLayeredTileStyle(
            btn = themeNightBtn,
            bgRes = if (!isDayTheme) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes(),
            textColorHex = if (!isDayTheme) "#FFFFFF" else idleTileTextHex()
        )
        applyLayeredTileStyle(
            btn = themeDayBtn,
            bgRes = if (isDayTheme) R.drawable.bg_btn_tile_active_sky else idleTileBgRes(),
            textColorHex = if (isDayTheme) "#FFFFFF" else idleTileTextHex()
        )
    }

    private fun showOptionPickerDialog(
        title: String,
        options: List<Pair<String, String>>,
        selectedKey: String,
        searchable: Boolean = false,
        withCountryFlags: Boolean = false,
        onPicked: (index: Int, key: String) -> Unit
    ) {
        if (isFinishing || isDestroyed) return
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val rootCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        val titleTv = TextView(this).apply {
            text = title
            textSize = 15.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val closeBtn = Button(this).apply {
            text = "✕"
            textSize = 13f
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
            setPadding(0, 0, 0, 0)
        }
        headerRow.addView(titleTv)
        headerRow.addView(closeBtn)
        rootCard.addView(headerRow)

        val listContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        val builder = AlertDialog.Builder(this).setView(rootCard)
        val dialog = builder.create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        closeBtn.setOnClickListener { dialog.dismiss() }

        fun renderItems(query: String) {
            listContainer.removeAllViews()
            val q = query.trim().lowercase(Locale.US)
            val filtered = options.mapIndexedNotNull { index, pair ->
                if (q.isEmpty() || pair.first.lowercase(Locale.US).contains(q) || pair.second.lowercase(Locale.US).contains(q)) {
                    Triple(index, pair.first, pair.second)
                } else {
                    null
                }
            }
            if (filtered.isEmpty()) {
                val emptyTv = TextView(this).apply {
                    text = "موردی یافت نشد."
                    textSize = 13f
                    gravity = Gravity.CENTER
                    setTextColor(Color.parseColor("#64748B"))
                    setPadding(dp(12), dp(22), dp(12), dp(22))
                }
                listContainer.addView(emptyTv)
                return
            }
            filtered.forEach { (origIdx, key, label) ->
                val isSelected = key.equals(selectedKey, ignoreCase = true)
                val itemBg = when {
                    isSelected && isDayTheme -> R.drawable.bg_picker_item_active_day
                    isSelected -> R.drawable.bg_picker_item_active
                    isDayTheme -> R.drawable.bg_picker_item_day
                    else -> R.drawable.bg_picker_item
                }
                val itemRow = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    isClickable = true
                    isFocusable = true
                    setBackgroundResource(itemBg)
                    setPadding(dp(14), dp(12), dp(14), dp(12))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(8) }
                    setOnClickListener {
                        dialog.dismiss()
                        onPicked(origIdx, key)
                    }
                }
                if (withCountryFlags) {
                    val flag = if (key == "auto") "🌐" else RamerConfigEngine.countryFlagEmoji(key)
                    if (flag.isNotEmpty()) {
                        val flagTv = TextView(this).apply {
                            text = flag
                            textSize = 18f
                            layoutParams = LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.WRAP_CONTENT,
                                LinearLayout.LayoutParams.WRAP_CONTENT
                            ).apply { marginEnd = dp(10) }
                        }
                        itemRow.addView(flagTv)
                    }
                }
                val labelTv = TextView(this).apply {
                    text = label
                    textSize = 13f
                    if (isSelected) {
                        setTypeface(typeface, android.graphics.Typeface.BOLD)
                    }
                    setTextColor(
                        Color.parseColor(
                            when {
                                isSelected && isDayTheme -> "#0F172A"
                                isSelected -> "#F8FAFC"
                                isDayTheme -> "#334155"
                                else -> "#CBD5E1"
                            }
                        )
                    )
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                itemRow.addView(labelTv)
                if (isSelected) {
                    val activeBadge = TextView(this).apply {
                        text = "✓ فعال"
                        textSize = 11f
                        setTypeface(typeface, android.graphics.Typeface.BOLD)
                        setTextColor(Color.parseColor(if (isDayTheme) "#0284C7" else "#38BDF8"))
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginStart = dp(8) }
                    }
                    itemRow.addView(activeBadge)
                }
                listContainer.addView(itemRow)
            }
        }

        if (searchable) {
            val searchEt = EditText(this).apply {
                hint = if (withCountryFlags) "جستجو (نام کشور یا کد، مثلاً آلمان یا DE)..." else "جستجو..."
                textSize = 12.5f
                isSingleLine = true
                setBackgroundResource(if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input)
                setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                setHintTextColor(Color.parseColor("#64748B"))
                setPadding(dp(12), dp(10), dp(12), dp(10))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    dp(44)
                ).apply { bottomMargin = dp(12) }
                addTextChangedListener(simpleWatcher {
                    renderItems(text.toString())
                })
            }
            rootCard.addView(searchEt)
        }

        val maxListPx = minOf(dp(390), (resources.displayMetrics.heightPixels * 0.56f).toInt())
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                maxListPx
            )
            addView(listContainer)
        }
        rootCard.addView(scroll)
        renderItems("")

        dialog.show()
        dialog.window?.let { w ->
            val widthPx = (resources.displayMetrics.widthPixels * 0.92f).toInt()
            w.setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    private fun initThemeBaseline() {
        val stateToKey = HashMap<android.graphics.drawable.Drawable.ConstantState, String>()
        val mapped = listOf(
            R.drawable.bg_card to "bg_card",
            R.drawable.bg_card_indigo to "bg_card_indigo",
            R.drawable.bg_card_accent to "bg_card_accent",
            R.drawable.bg_section_glass to "bg_section_glass",
            R.drawable.bg_switch_card to "bg_switch_card",
            R.drawable.bg_input to "bg_input",
            R.drawable.bg_btn_tile_idle to "bg_btn_tile_idle",
            R.drawable.bg_telemetry_down to "bg_telemetry_down",
            R.drawable.bg_telemetry_up to "bg_telemetry_up",
            R.drawable.bg_pill_badge to "bg_pill_badge",
            R.drawable.bg_code_box to "bg_code_box",
            R.drawable.bg_error_box to "bg_error_box",
            R.drawable.bg_nav_idle to "bg_nav_idle",
            R.drawable.bg_header_glass to "bg_header_glass",
            R.drawable.bg_bottom_dock to "bg_bottom_dock"
        )
        mapped.forEach { (resId, key) ->
            ContextCompat.getDrawable(this, resId)?.constantState?.let { st ->
                stateToKey[st] = key
            }
        }
        fun walk(v: View) {
            v.background?.constantState?.let { st ->
                stateToKey[st]?.let { key -> themeBgMap[v] = key }
            }
            if (v is TextView && v !is Button) {
                themeTextBaseColors[v] = v.currentTextColor
            }
            if (v is ViewGroup) {
                for (i in 0 until v.childCount) {
                    walk(v.getChildAt(i))
                }
            }
        }
        walk(rootContainer)
    }

    private fun applyAppTheme(isDay: Boolean, persist: Boolean) {
        isDayTheme = isDay
        if (persist) {
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_APP_THEME, if (isDay) "light" else "dark")
                .apply()
        }

        window.statusBarColor = Color.parseColor(if (isDay) "#E8F0FA" else "#050B18")
        window.navigationBarColor = Color.parseColor(if (isDay) "#CFDCEF" else "#040812")
        try {
            WindowInsetsControllerCompat(window, window.decorView).apply {
                isAppearanceLightStatusBars = isDay
                isAppearanceLightNavigationBars = isDay
            }
        } catch (_: Throwable) {
        }

        rootContainer.setBackgroundResource(if (isDay) R.drawable.bg_app_gradient_day else R.drawable.bg_app_gradient)
        headerGlassBar.setBackgroundResource(if (isDay) R.drawable.bg_header_glass_day else R.drawable.bg_header_glass)
        bottomNavDock.setBackgroundResource(if (isDay) R.drawable.bg_bottom_dock_day else R.drawable.bg_bottom_dock)
        headerTitleText.setTextColor(Color.parseColor(if (isDay) "#0F172A" else "#F8FAFC"))
        headerSubtitleText.setTextColor(Color.parseColor(if (isDay) "#0284C7" else "#38BDF8"))

        val bgResLookup = mapOf(
            "bg_card" to (if (isDay) R.drawable.bg_card_day else R.drawable.bg_card),
            "bg_card_indigo" to (if (isDay) R.drawable.bg_card_indigo_day else R.drawable.bg_card_indigo),
            "bg_card_accent" to (if (isDay) R.drawable.bg_card_accent_day else R.drawable.bg_card_accent),
            "bg_section_glass" to (if (isDay) R.drawable.bg_section_glass_day else R.drawable.bg_section_glass),
            "bg_switch_card" to (if (isDay) R.drawable.bg_switch_card_day else R.drawable.bg_switch_card),
            "bg_input" to (if (isDay) R.drawable.bg_input_day else R.drawable.bg_input),
            "bg_btn_tile_idle" to (if (isDay) R.drawable.bg_btn_tile_idle_day else R.drawable.bg_btn_tile_idle),
            "bg_telemetry_down" to (if (isDay) R.drawable.bg_telemetry_down_day else R.drawable.bg_telemetry_down),
            "bg_telemetry_up" to (if (isDay) R.drawable.bg_telemetry_up_day else R.drawable.bg_telemetry_up),
            "bg_pill_badge" to (if (isDay) R.drawable.bg_pill_badge_day else R.drawable.bg_pill_badge),
            "bg_code_box" to (if (isDay) R.drawable.bg_code_box_day else R.drawable.bg_code_box),
            "bg_error_box" to (if (isDay) R.drawable.bg_error_box_day else R.drawable.bg_error_box),
            "bg_nav_idle" to (if (isDay) R.drawable.bg_nav_idle_day else R.drawable.bg_nav_idle),
            "bg_header_glass" to (if (isDay) R.drawable.bg_header_glass_day else R.drawable.bg_header_glass),
            "bg_bottom_dock" to (if (isDay) R.drawable.bg_bottom_dock_day else R.drawable.bg_bottom_dock)
        )

        val nightToDayColor = mapOf(
            Color.parseColor("#F8FAFC") to Color.parseColor("#0F172A"),
            Color.parseColor("#E2E8F0") to Color.parseColor("#0F172A"),
            Color.parseColor("#CBD5E1") to Color.parseColor("#1E293B"),
            Color.parseColor("#94A3B8") to Color.parseColor("#475569"),
            Color.parseColor("#A5B4FC") to Color.parseColor("#3730A3"),
            Color.parseColor("#818CF8") to Color.parseColor("#4338CA"),
            Color.parseColor("#6EE7B7") to Color.parseColor("#047857"),
            Color.parseColor("#7DD3FC") to Color.parseColor("#0369A1"),
            Color.parseColor("#34D399") to Color.parseColor("#047857"),
            Color.parseColor("#38BDF8") to Color.parseColor("#0369A1"),
            Color.parseColor("#FCA5A5") to Color.parseColor("#991B1B"),
            Color.parseColor("#F87171") to Color.parseColor("#DC2626"),
            Color.parseColor("#FBBF24") to Color.parseColor("#B45309"),
            Color.parseColor("#FDE68A") to Color.parseColor("#92400E")
        )

        val checkboxTint = ColorStateList(
            arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
            intArrayOf(
                Color.parseColor(if (isDay) "#4F46E5" else "#6366F1"),
                Color.parseColor(if (isDay) "#64748B" else "#94A3B8")
            )
        )
        val switchThumbTint = ColorStateList(
            arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
            intArrayOf(
                Color.parseColor(if (isDay) "#4F46E5" else "#E0E7FF"),
                Color.parseColor(if (isDay) "#FFFFFF" else "#CBD5E1")
            )
        )
        val switchTrackTint = ColorStateList(
            arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
            intArrayOf(
                Color.parseColor(if (isDay) "#A5B4FC" else "#4F46E5"),
                Color.parseColor(if (isDay) "#CBD5E1" else "#334155")
            )
        )

        val protectedDarkContainerTexts = setOf<View>(
            connectButtonLabel,
            connectedFlagText,
            connectedCountryNameText
        )

        fun applyWalk(v: View) {
            if (v !== heroCard && v !== connectButton) {
                themeBgMap[v]?.let { key ->
                    bgResLookup[key]?.let { resId -> v.setBackgroundResource(resId) }
                }
            }
            when (v) {
                is CheckBox -> {
                    CompoundButtonCompat.setButtonTintList(v, checkboxTint)
                    v.setTextColor(Color.parseColor(if (isDay) "#0F172A" else "#CBD5E1"))
                }
                is SwitchCompat -> {
                    v.thumbTintList = switchThumbTint
                    v.trackTintList = switchTrackTint
                }
                is SeekBar -> {
                    val accent = ColorStateList.valueOf(Color.parseColor(if (isDay) "#4F46E5" else "#38BDF8"))
                    v.progressTintList = accent
                    v.thumbTintList = accent
                }
                is TextView -> {
                    if (v !is Button && v !in protectedDarkContainerTexts) {
                        val baseColor = themeTextBaseColors[v]
                        if (baseColor != null) {
                            val targetColor = if (isDay) (nightToDayColor[baseColor] ?: baseColor) else baseColor
                            v.setTextColor(targetColor)
                        }
                        if (v is EditText) {
                            v.setHintTextColor(Color.parseColor("#64748B"))
                        }
                    }
                }
            }
            if (v is Button) {
                val actionTileButtons = setOf<View>(
                    btnClearV2rayUri, btnLoadSampleUri, btnPasteV2rayUri, btnSaveV2rayConfig, btnTestAllV2rayDelay,
                    btnClearSavedWarpIp, btnScanIps, btnScanPsiphonCdn, btnLoadSampleLegacy, btnHomeQuickAction,
                    btnToggleRawProfile, btnCopyRawProfile, btnDismissError
                )
                if (v in actionTileButtons) {
                    v.backgroundTintList = null
                    v.setBackgroundResource(idleTileBgRes())
                    when (v) {
                        btnClearV2rayUri, btnClearSavedWarpIp, btnDismissError -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#DC2626" else "#F87171"))
                        }
                        btnPasteV2rayUri, btnLoadSampleUri, btnSaveV2rayConfig, btnScanIps, btnLoadSampleLegacy, btnCopyRawProfile -> {
                            v.setTextColor(Color.parseColor(idleTileTextHex()))
                        }
                        btnToggleRawProfile -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#334155" else "#94A3B8"))
                        }
                        btnTestAllV2rayDelay, btnScanPsiphonCdn, btnHomeQuickAction -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#0369A1" else "#38BDF8"))
                        }
                    }
                }
            }
            if (v is ViewGroup) {
                for (i in 0 until v.childCount) {
                    applyWalk(v.getChildAt(i))
                }
            }
        }
        applyWalk(rootContainer)

        val currentTab = if (lastMainTabIdx >= 0) lastMainTabIdx else 0
        val navButtons = listOf(navConnect, navConfigs, navSettings)
        navButtons.forEachIndexed { i, btn ->
            val active = i == currentTab
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_nav_active else navIdleBgRes(),
                textColorHex = if (active) "#FFFFFF" else navIdleTextHex(),
                iconColorHex = if (active) "#FFFFFF" else navIdleTextHex()
            )
        }

        updateThemeButtonsUI()
        switchConfigSubTab(selectedProtocol)
        updateProtocolUI()
        updateRegimeUI()
        updateTimeoutUI()
        updatePsiphonUI()
        updateV2rayParsedBanner(proxyUriInput.text.toString())
        renderSavedV2rayList()
        refreshDnsConfigSection()
        renderHeroState()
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
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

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
        const val ACTION_NOTIF_DISCONNECT = "org.ramer.action.NOTIF_DISCONNECT"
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
            val wasPending = pendingStartRequest
            pendingStartRequest = false
            val inst = activeInstance
            if (inst != null) {
                // Delegate atomically to active service instance before flipping state flags
                inst.triggerUiDisconnect()
                return
            }
            isServiceRunning = false
            currentConnectionState = "disconnected"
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
            // Do not stopService() while ContextCompat.startForegroundService() is pending;
            // let onStartCommand promote to foreground first and exit via cancelledBeforeStart.
            if (!wasPending) {
                try {
                    context.stopService(Intent(context, RamerVpnService::class.java))
                } catch (_: Throwable) {
                }
            }
        }

        fun syncConnectedNotificationFromUi(countryCode: String, bytesUp: Long, bytesDown: Long) {
            val inst = activeInstance ?: return
            inst.syncConnectedFromUi(countryCode, bytesUp, bytesDown)
        }
    }

    @Volatile
    private var sessionToken: Long = 0L

    @Volatile
    private var foregroundPromoted: Boolean = false

    @Volatile
    private var serviceDestroyed: Boolean = false

    @Volatile
    private var latestStartId: Int = 0

    @Volatile
    private var lastCompletedSessionToken: Long = -1L

    @Volatile
    private var watchdogThread: Thread? = null

    @Volatile
    private var lastNotifConnected: Boolean = false

    @Volatile
    private var lastNotifCountry: String = ""

    @Volatile
    private var lastNotifBytesDown: Long = -1L

    @Volatile
    private var lastNotifBytesUp: Long = -1L

    @Volatile
    private var lastNotifPushMs: Long = 0L

    @Volatile
    private var lastModeLabel: String = "Aether رایگان"

    private var notifReceiverRegistered: Boolean = false

    private val notifDisconnectReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == ACTION_NOTIF_DISCONNECT && !serviceDestroyed) {
                cancelledBeforeStart = false
                shutdownTunnelAndService(null, "disconnected")
            }
        }
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    fun triggerUiDisconnect() {
        cancelledBeforeStart = false
        shutdownTunnelAndService(null, "disconnected")
    }

    fun syncConnectedFromUi(countryCode: String, bytesUp: Long, bytesDown: Long) {
        val tok = sessionToken
        if (tok == 0L || serviceDestroyed || !isServiceRunning || currentConnectionState == "connected") {
            return
        }
        currentConnectionState = "connected"
        val countryLabel = RamerConfigEngine.countryDisplayLabel(countryCode.trim())
        updateLiveNotification(
            expectedToken = tok,
            title = "وصل شد ✅ · $lastModeLabel",
            subtitle = "متصل شد",
            isConnected = true,
            countryText = countryLabel,
            bytesDown = bytesDown.coerceAtLeast(0L),
            bytesUp = bytesUp.coerceAtLeast(0L),
            force = true
        )
    }

    override fun onCreate() {
        super.onCreate()
        serviceDestroyed = false
        activeInstance = this
        try {
            ContextCompat.registerReceiver(
                this,
                notifDisconnectReceiver,
                IntentFilter(ACTION_NOTIF_DISCONNECT),
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            notifReceiverRegistered = true
        } catch (_: Throwable) {
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        serviceDestroyed = false
        latestStartId = startId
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
            ?: """{"mode":"aether","regime":"auto","endpoint":"","connect_timeout_sec":300,"fragment_size":5,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        var tunnelMode = "aether"
        var tunnelRegime = "auto"
        var psiphonViaAether = true
        var modeLabel = "Aether رایگان"
        var timeoutSec = 300
        try {
            val obj = JSONObject(profileJson)
            timeoutSec = obj.optInt("connect_timeout_sec", 300).coerceIn(15, 360)
            tunnelMode = obj.optString("mode", "aether")
            tunnelRegime = obj.optString("regime", "auto")
            psiphonViaAether = obj.optBoolean("psiphon_via_aether", true)
            modeLabel = when (tunnelMode) {
                "xray", "vless", "vmess", "trojan", "ss", "wireguard", "socks", "http" -> "V2Ray / Xray"
                "psiphon" -> if (psiphonViaAether) "Aether ← Psiphon" else "Psiphon رایگان"
                "blackout-dns" -> "تونل DNS (فقط تلگرام)"
                else -> if (tunnelRegime == "auto") "Aether مستقیم" else "Aether رایگان"
            }
        } catch (_: Throwable) {
        }

        val myToken = System.nanoTime()
        sessionToken = myToken
        lastCompletedSessionToken = -1L
        lastModeLabel = modeLabel
        lastNotifConnected = false
        lastNotifCountry = ""
        lastNotifBytesDown = -1L
        lastNotifBytesUp = -1L
        lastNotifPushMs = 0L
        watchdogThread?.interrupt()
        watchdogThread = null

        // Guarantee foreground promotion IMMEDIATELY before any return path (open padlock = connecting)
        promoteToForegroundSafely(
            title = modeLabel,
            subtitle = "در حال اتصال...",
            isConnected = false
        )

        if (cancelledBeforeStart) {
            cancelledBeforeStart = false
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val tunMtu = when {
            (tunnelMode == "aether" || tunnelMode == "warp") && tunnelRegime == "mci" -> 1120
            (tunnelMode == "aether" || tunnelMode == "warp") && tunnelRegime in listOf("auto", "masque", "extreme", "severe", "blackout") -> 1200
            tunnelMode == "psiphon" && (psiphonViaAether || tunnelRegime in listOf("severe", "blackout")) -> 1200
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

        val startFinished = AtomicBoolean(false)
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
                } finally {
                    startFinished.set(true)
                }
            }
        } catch (_: Throwable) {
            startFinished.set(true)
            closeDetachedFdSafely(tunFd)
            shutdownTunnelAndService("اجرای هسته بومی با خطا مواجه شد.", "failed")
            return START_NOT_STICKY
        }

        // Watchdog thread: waits cleanly for StartTunnel() initialization before treating "idle" as stopped,
        // then drives Connecting -> Connected notification transition & BigTextStyle stats.
        val wt = Thread({
            val startWaitMs = System.currentTimeMillis()
            val deadlineMs = startWaitMs + (timeoutSec + 4) * 1000L
            var hasConnected = false
            var hasSeenNonIdleState = false

            while (sessionToken == myToken && isServiceRunning && !serviceDestroyed && !Thread.currentThread().isInterrupted) {
                try {
                    if (sessionToken != myToken || !isServiceRunning || serviceDestroyed) break
                    val raw = RamerNative.getStatsJson()
                    if (sessionToken != myToken || !isServiceRunning || serviceDestroyed) break
                    val obj = JSONObject(raw)
                    val state = obj.optString("connect_state", "connecting")
                    val lastErr = obj.optString("last_error", "")
                    val countryCode = obj.optString("country_code", "").trim()
                    val countryLabel = RamerConfigEngine.countryDisplayLabel(countryCode)
                    val bytesDown = obj.optLong("bytes_down", 0L).coerceAtLeast(0L)
                    val bytesUp = obj.optLong("bytes_up", 0L).coerceAtLeast(0L)
                    val nowMs = System.currentTimeMillis()

                    if (state == "idle") {
                        // Never exit prematurely at t=0 while nativeExecutor is still running stopActiveCoreLocked/StartTunnel!
                        if (hasSeenNonIdleState || (startFinished.get() && (nowMs - startWaitMs > 1500L))) {
                            break
                        }
                        try {
                            Thread.sleep(150L)
                        } catch (_: InterruptedException) {
                            break
                        }
                        continue
                    }
                    hasSeenNonIdleState = true

                    if (state == "failed" && sessionToken == myToken) {
                        val msg = lastErr.ifEmpty { "اتصال برقرار نشد؛ لطفاً تنظیمات یا سرور را بررسی کنید." }
                        shutdownTunnelAndService(msg, "failed")
                        break
                    }

                    if (!hasConnected) {
                        if (state == "connected" && sessionToken == myToken) {
                            hasConnected = true
                            currentConnectionState = "connected"
                            updateLiveNotification(
                                expectedToken = myToken,
                                title = "وصل شد ✅ · $modeLabel",
                                subtitle = "متصل شد",
                                isConnected = true,
                                countryText = countryLabel,
                                bytesDown = bytesDown,
                                bytesUp = bytesUp,
                                force = true
                            )
                            notifyStateChanged(connected = true, state = "connected", errorMsg = null)
                        } else if (nowMs >= deadlineMs && sessionToken == myToken) {
                            shutdownTunnelAndService(
                                "اتصال در زمان مجاز برقرار نشد. لطفاً حالت شبکه را تغییر دهید یا از پروتکل دیگری استفاده کنید.",
                                "failed"
                            )
                            break
                        }
                    } else if (sessionToken == myToken && isServiceRunning && !serviceDestroyed) {
                        updateLiveNotification(
                            expectedToken = myToken,
                            title = "وصل شد ✅ · $modeLabel",
                            subtitle = "متصل شد",
                            isConnected = true,
                            countryText = countryLabel,
                            bytesDown = bytesDown,
                            bytesUp = bytesUp,
                            force = false
                        )
                    }
                } catch (_: Throwable) {
                    if (!hasConnected && System.currentTimeMillis() >= deadlineMs && sessionToken == myToken) {
                        shutdownTunnelAndService(
                            "اتصال در زمان مجاز برقرار نشد. لطفاً حالت شبکه را تغییر دهید یا از پروتکل دیگری استفاده کنید.",
                            "failed"
                        )
                        break
                    }
                }
                try {
                    Thread.sleep(if (hasConnected) 2200L else 400L)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "ramvpn-watchdog")
        watchdogThread = wt
        wt.start()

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
        cancelledBeforeStart = false
        shutdownTunnelAndService(null, "disconnected")
        super.onRevoke()
    }

    override fun onDestroy() {
        serviceDestroyed = true
        watchdogThread?.interrupt()
        watchdogThread = null
        mainHandler.removeCallbacksAndMessages(null)
        if (notifReceiverRegistered) {
            notifReceiverRegistered = false
            try {
                unregisterReceiver(notifDisconnectReceiver)
            } catch (_: Throwable) {
            }
        }
        if (activeInstance === this) {
            activeInstance = null
        }
        sessionToken = 0L
        isServiceRunning = false
        foregroundPromoted = false
        currentConnectionState = "disconnected"
        try {
            getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID)
        } catch (_: Throwable) {
        }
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
        val targetStartId = latestStartId
        synchronized(shutdownLock) {
            val prevToken = sessionToken
            if (prevToken == 0L && lastCompletedSessionToken == 0L && finalState == currentConnectionState && !isServiceRunning) {
                return
            }
            sessionToken = 0L
            lastCompletedSessionToken = prevToken
            isServiceRunning = false
            currentConnectionState = finalState
            watchdogThread?.interrupt()
            watchdogThread = null
            notifyStateChanged(connected = false, state = finalState, errorMsg = errorMsg)
        }

        val stopDoneLatch = CountDownLatch(1)
        val finished = AtomicBoolean(false)

        fun finishForegroundAndStopSelf() {
            if (!finished.compareAndSet(false, true)) return
            mainHandler.post {
                if (!serviceDestroyed && sessionToken == 0L && !pendingStartRequest) {
                    try {
                        ServiceCompat.stopForeground(this@RamerVpnService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    } catch (_: Throwable) {
                    }
                    try {
                        getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID)
                    } catch (_: Throwable) {
                    }
                    foregroundPromoted = false
                    try {
                        if (targetStartId > 0) {
                            stopSelfResult(targetStartId)
                        } else {
                            stopSelf()
                        }
                    } catch (_: Throwable) {
                    }
                }
            }
        }

        // Wait cleanly for native StopTunnel() completion (bounded by 7500ms) so service teardown never races JNI unwind
        Thread({
            try {
                stopDoneLatch.await(7500L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
            }
            finishForegroundAndStopSelf()
        }, "ramvpn-stop-watchdog").apply {
            isDaemon = true
            start()
        }

        // Never block the Android Main Thread calling native Go StopTunnel(); serialize cleanly via shared executor
        try {
            nativeExecutor.execute {
                try {
                    synchronized(nativeLifecycleLock) {
                        if (sessionToken == 0L) {
                            stopActiveCoreLocked()
                        }
                    }
                } finally {
                    stopDoneLatch.countDown()
                }
                finishForegroundAndStopSelf()
            }
        } catch (_: Throwable) {
            stopDoneLatch.countDown()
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

    private fun formatNotifBytes(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(java.util.Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(java.util.Locale.US, "%.1f MB", mb)
        return String.format(java.util.Locale.US, "%.2f GB", mb / 1024.0)
    }

    private fun buildVpnNotification(
        title: String,
        subtitle: String,
        isConnected: Boolean,
        countryText: String = "",
        bytesDown: Long = 0L,
        bytesUp: Long = 0L,
        onlyAlertOnce: Boolean = true
    ): android.app.Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = PendingIntent.getBroadcast(
            this,
            1,
            Intent(ACTION_NOTIF_DISCONNECT).setPackage(packageName),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val lockSmallIcon = if (isConnected) R.drawable.ic_notif_lock_closed else R.drawable.ic_notif_lock_open
        val accentColor = if (isConnected) 0xFF10B981.toInt() else 0xFFF59E0B.toInt()
        val actionLabel = if (isConnected) "قطع اتصال" else "لغو"
        val serverName = countryText.ifEmpty { "بهینه" }
        val downStr = formatNotifBytes(bytesDown)
        val upStr = formatNotifBytes(bytesUp)
        val collapsedSubtitle = if (isConnected) {
            "متصل ($serverName) · ↓ $downStr · ↑ $upStr"
        } else {
            subtitle
        }

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(collapsedSubtitle)
            .setSmallIcon(lockSmallIcon)
            .setColor(accentColor)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, actionLabel, disconnectIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(onlyAlertOnce)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)

        if (isConnected) {
            builder.setSubText("متصل")
            builder.setStyle(
                NotificationCompat.BigTextStyle()
                    .setBigContentTitle(title)
                    .bigText("وضعیت: وصل شد ✅\\nسرور: $serverName · رمزنگاری فعال\\n↓ $downStr · ↑ $upStr")
            )
        }

        return builder.build()
    }

    private fun pushForegroundNotificationNow(notification: android.app.Notification) {
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIF_ID, notification, serviceType)
            return
        } catch (_: Throwable) {
        }
        try {
            getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, notification)
        } catch (_: Throwable) {
        }
    }

    private fun updateLiveNotification(
        expectedToken: Long,
        title: String,
        subtitle: String,
        isConnected: Boolean,
        countryText: String = "",
        bytesDown: Long = 0L,
        bytesUp: Long = 0L,
        force: Boolean = false
    ) {
        if (!foregroundPromoted || serviceDestroyed || !isServiceRunning || sessionToken != expectedToken) return
        val nowMs = System.currentTimeMillis()
        val countryChanged = countryText != lastNotifCountry
        val stateChanged = isConnected != lastNotifConnected
        val bytesChanged = bytesDown != lastNotifBytesDown || bytesUp != lastNotifBytesUp
        if (!force && !stateChanged && !countryChanged && (!bytesChanged || nowMs - lastNotifPushMs < 3500L)) {
            return
        }
        lastNotifConnected = isConnected
        lastNotifCountry = countryText
        lastNotifBytesDown = bytesDown
        lastNotifBytesUp = bytesUp
        lastNotifPushMs = nowMs

        val shouldConfirmPastCooldown = stateChanged && isConnected
        val allowFreshRender = force || stateChanged

        mainHandler.post {
            if (!foregroundPromoted || serviceDestroyed || !isServiceRunning || sessionToken != expectedToken) return@post
            try {
                val notif = buildVpnNotification(
                    title = title,
                    subtitle = subtitle,
                    isConnected = isConnected,
                    countryText = countryText,
                    bytesDown = bytesDown,
                    bytesUp = bytesUp,
                    onlyAlertOnce = !allowFreshRender
                )
                if (allowFreshRender) {
                    pushForegroundNotificationNow(notif)
                } else {
                    getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, notif)
                }
            } catch (_: Throwable) {
            }
        }

        // HyperOS / Android 14+ silently drops rapid updates within ~500ms of initial startForeground;
        // re-push the closed-lock Connected notification at +650ms so status bar & shade always flip.
        if (shouldConfirmPastCooldown) {
            mainHandler.postDelayed({
                if (!foregroundPromoted || serviceDestroyed || !isServiceRunning || sessionToken != expectedToken) return@postDelayed
                try {
                    val confirmNotif = buildVpnNotification(
                        title = title,
                        subtitle = subtitle,
                        isConnected = true,
                        countryText = lastNotifCountry,
                        bytesDown = lastNotifBytesDown.coerceAtLeast(0L),
                        bytesUp = lastNotifBytesUp.coerceAtLeast(0L),
                        onlyAlertOnce = true
                    )
                    pushForegroundNotificationNow(confirmNotif)
                } catch (_: Throwable) {
                }
            }, 650L)
        }
    }

    private fun promoteToForegroundSafely(
        title: String,
        subtitle: String,
        isConnected: Boolean = false,
        countryText: String = "",
        bytesDown: Long = 0L,
        bytesUp: Long = 0L
    ) {
        if (serviceDestroyed) return
        ensureNotificationChannel()
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }

        try {
            val notification = buildVpnNotification(title, subtitle, isConnected, countryText, bytesDown, bytesUp)
            ServiceCompat.startForeground(this, NOTIF_ID, notification, serviceType)
            foregroundPromoted = true
            return
        } catch (_: Throwable) {
        }

        // Guaranteed bare fallback so Android 12+ never throws ForegroundServiceDidNotStartInTimeException
        try {
            val fallbackIcon = if (isConnected) R.drawable.ic_notif_lock_closed else R.drawable.ic_notif_lock_open
            val fallback = NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle(title)
                .setContentText(subtitle)
                .setSmallIcon(fallbackIcon)
                .setOnlyAlertOnce(true)
                .setOngoing(true)
                .setShowWhen(false)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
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
      path: "core/transport/aether_engine.go",
      language: "go",
      description: "هسته مستقل و بازنویسی‌شده Aether (رقابت همزمان رنج‌های تمیز کلودفلر، ۶ پروتکل MASQUE/WireGuard/WARP-in-MASQUE/WARP-in-WARP/MASQUE-in-MASQUE و بستر H2/H3)",
      content: goAetherEngine,
    },
    {
      path: "core/transport/engine.go",
      language: "go",
      description: "موتور واقعی Go: تونل WireGuard-Chaos با تست صبورانه ۱۵ ثانیه‌ای IP ذخیره، Xray VLESS/VMess/Trojan بهینه، Psiphon چندحالته و قطع امن بدون کرش",
      content: goTransportEngine,
    },
    {
      path: "core/transport/psiphon_engine.go",
      language: "go",
      description: "موتور مستقیم Psiphon (حالت Auto با Beast Mode ۵۰ Worker، Deep Scan، انتخاب پروتکل Fastly/Akamai و ارتقای :80 به pypi.org TLS یا HTTP No-SNI)",
      content: goPsiphonEngine,
    },
    {
      path: "core/transport/psiphon_embedded.go",
      language: "go",
      description: "لیست ۷۲ سرور امضاشده و فشرده Psiphon (شامل مسیرهای Fastly/Akamai Fronted-Meek، OSSH و QUIC)",
      content: goPsiphonEmbedded,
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
            path: "android/app/ramer-debug.p12",
            language: "binary",
            description: "کی‌استور ثابت امضای Debug برای جلوگیری از خطای ناهماهنگی امضا و نصب مستقیم آپدیت روی گوشی",
            content: ANDROID_DEBUG_KEYSTORE_BASE64,
            isBase64: true,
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
          {
            path: "android/app/src/main/res/drawable/bg_error_box_day.xml",
            language: "xml",
            description: "پس‌زمینه روشن بنر نمایش خطای اتصال در تم روز",
            content: bgErrorBoxDayXml,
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
            path: "android/app/src/main/res/drawable/bg_orb_pulse_ring.xml",
            language: "xml",
            description: "حلقه پالس انیمیشن دکمه اتصال",
            content: bgOrbPulseRingXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_orb_halo.xml",
            language: "xml",
            description: "هاله نور چرخان دور دکمه اتصال",
            content: bgOrbHaloXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_bottom_dock.xml",
            language: "xml",
            description: "پس‌زمینه شیشه‌ای تیره نوار پایین",
            content: bgBottomDockXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_notif_lock_open.xml",
            language: "xml",
            description: "آیکون قفل باز نوتیفیکیشن هنگام اتصال",
            content: icNotifLockOpenXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_notif_lock_closed.xml",
            language: "xml",
            description: "آیکون قفل بسته نوتیفیکیشن پس از برقراری VPN",
            content: icNotifLockClosedXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_country_badge.xml",
            language: "xml",
            description: "پس‌زمینه نشانگر کشور متصل در کارت اصلی",
            content: bgCountryBadgeXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_section_glass.xml",
            language: "xml",
            description: "پس‌زمینه کارت شیشه‌ای تیره برای بخش‌های تنظیمات",
            content: bgSectionGlassXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_switch_card.xml",
            language: "xml",
            description: "پس‌زمینه کارت کلیدهای سوئیچ مدرن",
            content: bgSwitchCardXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_header_glass.xml",
            language: "xml",
            description: "هدر شیشه‌ای شناور بالای صفحه",
            content: bgHeaderGlassXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_telemetry_down.xml",
            language: "xml",
            description: "کارت شیشه‌ای نمایش سرعت دریافت با درخشش زمردی",
            content: bgTelemetryDownXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_telemetry_up.xml",
            language: "xml",
            description: "کارت شیشه‌ای نمایش سرعت ارسال با درخشش فیروزه‌ای",
            content: bgTelemetryUpXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_btn_tile_idle.xml",
            language: "xml",
            description: "کاشی دکمه پیش‌فرض شیشه‌ای تیره",
            content: bgBtnTileIdleXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_btn_tile_active_teal.xml",
            language: "xml",
            description: "کاشی دکمه فعال با گرادیانت زمردی",
            content: bgBtnTileActiveTealXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_btn_tile_active_indigo.xml",
            language: "xml",
            description: "کاشی دکمه فعال با گرادیانت نیلی",
            content: bgBtnTileActiveIndigoXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_btn_tile_active_sky.xml",
            language: "xml",
            description: "کاشی دکمه فعال با گرادیانت آسمانی",
            content: bgBtnTileActiveSkyXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_btn_cta_emerald.xml",
            language: "xml",
            description: "دکمه عملیات اصلی گرادیانت زمردی",
            content: bgBtnCtaEmeraldXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_btn_cta_indigo.xml",
            language: "xml",
            description: "دکمه عملیات اصلی گرادیانت نیلی",
            content: bgBtnCtaIndigoXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_nav_active.xml",
            language: "xml",
            description: "کپسول تب فعال نوار پایین",
            content: bgNavActiveXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_nav_idle.xml",
            language: "xml",
            description: "کپسول تب غیرفعال نوار پایین",
            content: bgNavIdleXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_app_gradient_day.xml",
            language: "xml",
            description: "استایل bg_app_gradient_day",
            content: bgAppGradientDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_header_glass_day.xml",
            language: "xml",
            description: "استایل bg_header_glass_day",
            content: bgHeaderGlassDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_bottom_dock_day.xml",
            language: "xml",
            description: "استایل bg_bottom_dock_day",
            content: bgBottomDockDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_card_day.xml",
            language: "xml",
            description: "استایل bg_card_day",
            content: bgCardDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_card_indigo_day.xml",
            language: "xml",
            description: "استایل bg_card_indigo_day",
            content: bgCardIndigoDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_card_accent_day.xml",
            language: "xml",
            description: "استایل bg_card_accent_day",
            content: bgCardAccentDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_section_glass_day.xml",
            language: "xml",
            description: "استایل bg_section_glass_day",
            content: bgSectionGlassDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_switch_card_day.xml",
            language: "xml",
            description: "استایل bg_switch_card_day",
            content: bgSwitchCardDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_input_day.xml",
            language: "xml",
            description: "استایل bg_input_day",
            content: bgInputDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_btn_tile_idle_day.xml",
            language: "xml",
            description: "استایل bg_btn_tile_idle_day",
            content: bgBtnTileIdleDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_telemetry_down_day.xml",
            language: "xml",
            description: "استایل bg_telemetry_down_day",
            content: bgTelemetryDownDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_telemetry_up_day.xml",
            language: "xml",
            description: "استایل bg_telemetry_up_day",
            content: bgTelemetryUpDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_pill_badge_day.xml",
            language: "xml",
            description: "استایل bg_pill_badge_day",
            content: bgPillBadgeDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_power_idle_day.xml",
            language: "xml",
            description: "استایل bg_power_idle_day",
            content: bgPowerIdleDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_code_box_day.xml",
            language: "xml",
            description: "استایل bg_code_box_day",
            content: bgCodeBoxDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_nav_idle_day.xml",
            language: "xml",
            description: "استایل bg_nav_idle_day",
            content: bgNavIdleDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_picker_dialog.xml",
            language: "xml",
            description: "استایل bg_picker_dialog",
            content: bgPickerDialogXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_picker_dialog_day.xml",
            language: "xml",
            description: "استایل bg_picker_dialog_day",
            content: bgPickerDialogDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_picker_item.xml",
            language: "xml",
            description: "استایل bg_picker_item",
            content: bgPickerItemXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_picker_item_active.xml",
            language: "xml",
            description: "استایل bg_picker_item_active",
            content: bgPickerItemActiveXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_picker_item_day.xml",
            language: "xml",
            description: "استایل bg_picker_item_day",
            content: bgPickerItemDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/bg_picker_item_active_day.xml",
            language: "xml",
            description: "استایل bg_picker_item_active_day",
            content: bgPickerItemActiveDayXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_proto_warp.xml",
            language: "xml",
            description: "آیکون برداری پروتکل WARP",
            content: icProtoWarpXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_proto_psiphon.xml",
            language: "xml",
            description: "آیکون برداری پروتکل Psiphon",
            content: icProtoPsiphonXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_proto_v2ray.xml",
            language: "xml",
            description: "آیکون برداری پروتکل V2Ray",
            content: icProtoV2rayXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_proto_ikev2.xml",
            language: "xml",
            description: "آیکون برداری پروتکل IKEv2",
            content: icProtoIkev2Xml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_proto_dns.xml",
            language: "xml",
            description: "آیکون برداری تونل DNS تلگرام",
            content: icProtoDnsXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_nav_connect.xml",
            language: "xml",
            description: "آیکون تب اتصال نوار پایین",
            content: icNavConnectXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_nav_configs.xml",
            language: "xml",
            description: "آیکون تب کانفیگ‌ها نوار پایین",
            content: icNavConfigsXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_nav_settings.xml",
            language: "xml",
            description: "آیکون تب تنظیمات نوار پایین",
            content: icNavSettingsXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_speed_down.xml",
            language: "xml",
            description: "آیکون فلش سرعت دریافت",
            content: icSpeedDownXml,
          },
          {
            path: "android/app/src/main/res/drawable/ic_speed_up.xml",
            language: "xml",
            description: "آیکون فلش سرعت ارسال",
            content: icSpeedUpXml,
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
