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
    `    tags: [ 'v*' ]`,
    `  workflow_dispatch:`,
    `    inputs:`,
    `      release_channel:`,
    `        description: 'Build channel (stable / nightly)'`,
    `        required: false`,
    `        default: 'stable'`,
    ``,
    `permissions:`,
    `  contents: write`,
    ``,
    `jobs:`,
  ];

  if (cfg.includeAndroidApk) {
    workflowLines.push(
      `  build-android-apk:`,
      `    runs-on: ubuntu-latest`,
      `    steps:`,
      `      - name: Checkout repository`,
      `        uses: actions/checkout@v4`,
      ``,
      `      - name: Set up Go 1.21`,
      `        uses: actions/setup-go@v5`,
      `        with:`,
      `          go-version: '1.21.13'`,
      `          cache: false`,
      ``,
      `      - name: Set up Java 17`,
      `        uses: actions/setup-java@v4`,
      `        with:`,
      `          distribution: 'temurin'`,
      `          java-version: '17'`,
      ``,
      `      - name: Set up Android SDK`,
      `        uses: android-actions/setup-android@v3`,
      ``,
      `      - name: Resolve Go Core Dependencies`,
      `        working-directory: core`,
      `        run: go mod tidy`,
      ``,
      `      - name: Build Go Ramer Core (.so via NDK Clang)`,
      `        working-directory: core`,
      `        run: |`,
      `          set -euo pipefail`,
      `          NDK_DIR="\${ANDROID_NDK_LATEST_HOME:-\${ANDROID_NDK_HOME:-}}"`,
      `          if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then`,
      `            NDK_DIR=$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)`,
      `          fi`,
      `          if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then`,
      `            sdkmanager "ndk;26.1.10909125"`,
      `            NDK_DIR="$ANDROID_HOME/ndk/26.1.10909125"`,
      `          fi`,
      `          echo "Using Android NDK: $NDK_DIR"`,
      `          TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"`,
      `          mkdir -p ../android/app/src/main/jniLibs/arm64-v8a ../android/app/src/main/jniLibs/armeabi-v7a`,
      `          CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$TOOLCHAIN/aarch64-linux-android24-clang" \\`,
      `            go build -buildmode=c-shared -trimpath -ldflags="-s -w" \\`,
      `            -o ../android/app/src/main/jniLibs/arm64-v8a/libramercore.so .`,
      `          CGO_ENABLED=1 GOOS=android GOARCH=arm GOARM=7 CC="$TOOLCHAIN/armv7a-linux-androideabi24-clang" \\`,
      `            go build -buildmode=c-shared -trimpath -ldflags="-s -w" \\`,
      `            -o ../android/app/src/main/jniLibs/armeabi-v7a/libramercore.so .`,
      `          rm -f ../android/app/src/main/jniLibs/*/*.h`,
      ``,
      `      - name: Set up Gradle`,
      `        uses: gradle/actions/setup-gradle@v4`,
      `        with:`,
      `          gradle-version: '8.9'`,
      ``,
      `      - name: Generate Android Release Signing Keystore`,
      `        working-directory: android/app`,
      `        run: |`,
      `          rm -f ramer-release.jks`,
      `          keytool -genkeypair -v -keystore ramer-release.jks -keyalg RSA -keysize 2048 -validity 10000 -alias ramer -storepass ramer123456 -keypass ramer123456 -dname "CN=${safeName}, O=RamerProject, C=IR"`,
      ``,
      `      - name: Build Signed Android Client APK`,
      `        working-directory: android`,
      `        run: gradle assembleRelease --no-daemon`,
      ``,
      `      - name: Generate SHA-256 Checksum`,
      `        run: sha256sum android/app/build/outputs/apk/release/*.apk > ramer-android.sha256`,
      ``,
      `      - name: Upload Android Client APK to Actions Artifacts`,
      `        uses: actions/upload-artifact@v4`,
      `        with:`,
      `          name: ${safeName.toLowerCase()}-android-client-apk`,
      `          path: |`,
      `            android/app/build/outputs/apk/release/*.apk`,
      `            ramer-android.sha256`,
      ``,
      `  publish-github-release:`,
      `    needs: [build-android-apk]`,
      `    if: startsWith(github.ref, 'refs/tags/v')`,
      `    runs-on: ubuntu-latest`,
      `    steps:`,
      `      - name: Download Android APK artifacts`,
      `        uses: actions/download-artifact@v4`,
      `        with:`,
      `          path: release-artifacts`,
      ``,
      `      - name: Create GitHub Release with Android APK`,
      `        env:`,
      `          GH_TOKEN: \${{ github.token }}`,
      `        run: |`,
      `          find release-artifacts -type f -print0 | xargs -0 gh release create "\${{ github.ref_name }}" --title "${safeName} \${{ github.ref_name }}" --notes "Automated Android APK build via GitHub Actions with SHA-256 verification."`,
      ``
    );
  }

  const goMod = `module github.com/ramer-net/ramer-core

go 1.21

require (
\tgithub.com/xjasonlyu/tun2socks/v2 v2.5.2
\tgolang.org/x/crypto v0.21.0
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
\t"unsafe"

\t"github.com/ramer-net/ramer-core/transport"
)

//export Java_${jniPkg}_RamerNative_startTunnel
func Java_${jniPkg}_RamerNative_startTunnel(env *C.JNIEnv, _ C.jclass, tunFd C.jint, profileJ C.jstring) C.jstring {
\tcStr := C.ramerJstrToC(env, profileJ)
\tprofileJSON := ""
\tif cStr != nil {
\t\tprofileJSON = C.GoString(cStr)
\t\tC.ramerReleaseJstr(env, profileJ, cStr)
\t}
\tif err := transport.StartTunnel(int64(tunFd), profileJSON); err != nil {
\t\terrC := C.CString(err.Error())
\t\tdefer C.free(unsafe.Pointer(errC))
\t\treturn C.ramerCToJstr(env, errC)
\t}
\tempty := C.CString("")
\tdefer C.free(unsafe.Pointer(empty))
\treturn C.ramerCToJstr(env, empty)
}

//export Java_${jniPkg}_RamerNative_stopTunnel
func Java_${jniPkg}_RamerNative_stopTunnel(_ *C.JNIEnv, _ C.jclass) {
\ttransport.StopTunnel()
}

//export Java_${jniPkg}_RamerNative_getStatsJson
func Java_${jniPkg}_RamerNative_getStatsJson(env *C.JNIEnv, _ C.jclass) C.jstring {
\tstatsC := C.CString(transport.GetStatsJSON())
\tdefer C.free(unsafe.Pointer(statsC))
\treturn C.ramerCToJstr(env, statsC)
}

//export Java_${jniPkg}_RamerNative_version
func Java_${jniPkg}_RamerNative_version(env *C.JNIEnv, _ C.jclass) C.jstring {
\tverC := C.CString("${safeVersion}")
\tdefer C.free(unsafe.Pointer(verC))
\treturn C.ramerCToJstr(env, verC)
}

func main() {}
`;

  const goTransportEngine = `package transport

import (
\t"bytes"
\t"context"
\t"crypto/cipher"
\t"crypto/rand"
\t"crypto/sha256"
\t"crypto/tls"
\t"encoding/binary"
\t"encoding/json"
\t"errors"
\t"fmt"
\t"io"
\t"net"
\t"net/http"
\t"strings"
\t"sync"
\t"sync/atomic"
\t"time"

\t"github.com/xjasonlyu/tun2socks/v2/engine"
\t"golang.org/x/crypto/chacha20poly1305"
)

// ClientProfile represents a parsed Ramer JSON configuration exported from the web workbench.
type ClientProfile struct {
\tMode             string   \`json:"mode"\`
\tRegime           string   \`json:"regime"\`
\tEndpoint         string   \`json:"endpoint"\`
\tSni              string   \`json:"sni"\`
\tSharedSecret     string   \`json:"shared_secret"\`
\tMaxQPS           int      \`json:"max_qps_per_resolver"\`
\tResolvers        []string \`json:"resolvers"\`
\tDomesticSuffixes []string \`json:"domestic_suffixes"\`
\tEnforceE2E       bool     \`json:"enforce_e2e_encryption"\`
\tAntiAmpLock      bool     \`json:"anti_amplification_lock"\`
\tLocalSocksAddr   string   \`json:"local_socks_addr"\`
\tFragmentSize     int      \`json:"fragment_size"\`
}

var (
\tactiveMu     sync.Mutex
\tactiveEngine *Engine
)

// Engine runs TUN packet processing (tun2socks), DoH DNS, TLS ClientHello fragmentation, and ChaCha20 relay.
type Engine struct {
\trunning    atomic.Bool
\tprofile    ClientProfile
\taead       cipher.AEAD
\tlistener   net.Listener
\thttpClient *http.Client
\tstopCh     chan struct{}
\tbytesUp    atomic.Int64
\tbytesDown  atomic.Int64
\ttunActive  bool
}

// DeriveAEAD derives a shared ChaCha20-Poly1305 AEAD cipher from the session secret.
func DeriveAEAD(secret string) (cipher.AEAD, error) {
\tsum := sha256.Sum256([]byte("ramer-e2e-v1:" + secret))
\treturn chacha20poly1305.New(sum[:])
}

// UnsealPacket verifies and decrypts a framed ChaCha20-Poly1305 packet.
func UnsealPacket(aead cipher.AEAD, packet []byte) ([]byte, error) {
\tnonceSize := aead.NonceSize()
\tminLen := nonceSize + aead.Overhead()
\tif len(packet) < minLen {
\t\treturn nil, errors.New("packet too short")
\t}
\treturn aead.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
}

// fragmentingConn splits the initial TLS ClientHello TCP write into small slices to evade SNI DPI.
type fragmentingConn struct {
\tnet.Conn
\tfragSize int
\tdoneOnce sync.Once
}

func (c *fragmentingConn) Write(p []byte) (int, error) {
\tdidFrag := false
\tvar fragErr error
\tvar fragWritten int

\tc.doneOnce.Do(func() {
\t\tif len(p) > c.fragSize && len(p) >= 3 && p[0] == 0x16 && p[1] == 0x03 {
\t\t\tdidFrag = true
\t\t\tif tcpConn, ok := c.Conn.(*net.TCPConn); ok {
\t\t\t\t_ = tcpConn.SetNoDelay(true)
\t\t\t}
\t\t\tfor off := 0; off < len(p); {
\t\t\t\tend := off + c.fragSize
\t\t\t\tif end > len(p) {
\t\t\t\t\tend = len(p)
\t\t\t\t}
\t\t\t\tn, err := c.Conn.Write(p[off:end])
\t\t\t\tfragWritten += n
\t\t\t\tif err != nil {
\t\t\t\t\tfragErr = err
\t\t\t\t\treturn
\t\t\t\t}
\t\t\t\toff = end
\t\t\t\tif off < len(p) {
\t\t\t\t\ttime.Sleep(6 * time.Millisecond)
\t\t\t\t}
\t\t\t}
\t\t}
\t})
\tif didFrag {
\t\treturn fragWritten, fragErr
\t}
\treturn c.Conn.Write(p)
}

func newFragmentedHTTPClient(fragSize int) *http.Client {
\tdialer := &net.Dialer{Timeout: 6 * time.Second}
\ttr := &http.Transport{
\t\tDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
\t\t\tconn, err := dialer.DialContext(ctx, network, addr)
\t\t\tif err != nil {
\t\t\t\treturn nil, err
\t\t\t}
\t\t\treturn &fragmentingConn{Conn: conn, fragSize: fragSize}, nil
\t\t},
\t\tTLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
\t}
\treturn &http.Client{Transport: tr, Timeout: 6 * time.Second}
}

func StartTunnel(tunFd int64, profileJSON string) error {
\tactiveMu.Lock()
\tdefer activeMu.Unlock()

\tif activeEngine != nil {
\t\tactiveEngine.Stop()
\t\tactiveEngine = nil
\t}

\tvar prof ClientProfile
\tif strings.TrimSpace(profileJSON) != "" {
\t\tif err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
\t\t\treturn fmt.Errorf("invalid profile json: %w", err)
\t\t}
\t}
\tif prof.MaxQPS <= 0 || prof.MaxQPS > 15 {
\t\tprof.MaxQPS = 8
\t}
\tif prof.LocalSocksAddr == "" {
\t\tprof.LocalSocksAddr = "127.0.0.1:10808"
\t}
\tif prof.SharedSecret == "" {
\t\tprof.SharedSecret = "ramer-default-session-key"
\t}
\tif prof.FragmentSize <= 0 || prof.FragmentSize > 64 {
\t\tprof.FragmentSize = 6
\t}
\tif len(prof.DomesticSuffixes) == 0 {
\t\tprof.DomesticSuffixes = []string{".ir"}
\t}

\taead, err := DeriveAEAD(prof.SharedSecret)
\tif err != nil {
\t\treturn err
\t}

\tln, err := net.Listen("tcp", prof.LocalSocksAddr)
\tif err != nil {
\t\treturn fmt.Errorf("socks listener failed: %w", err)
\t}

\teng := &Engine{
\t\tprofile:    prof,
\t\taead:       aead,
\t\tlistener:   ln,
\t\thttpClient: newFragmentedHTTPClient(prof.FragmentSize),
\t\tstopCh:     make(chan struct{}),
\t}
\teng.running.Store(true)
\tactiveEngine = eng

\tgo eng.serveSocksLoop()

\tif tunFd > 0 {
\t\tkey := &engine.Key{
\t\t\tDevice:   fmt.Sprintf("fd://%d", tunFd),
\t\t\tProxy:    "socks5://" + prof.LocalSocksAddr,
\t\t\tMTU:      1280,
\t\t\tLogLevel: "warn",
\t\t}
\t\tengine.Insert(key)
\t\tengine.Start()
\t\teng.tunActive = true
\t}

\treturn nil
}

func StopTunnel() {
\tactiveMu.Lock()
\tdefer activeMu.Unlock()
\tif activeEngine != nil {
\t\tactiveEngine.Stop()
\t\tactiveEngine = nil
\t}
}

func GetStatsJSON() string {
\tactiveMu.Lock()
\tdefer activeMu.Unlock()
\tif activeEngine == nil {
\t\treturn \`{"running":false,"bytes_up":0,"bytes_down":0}\`
\t}
\treturn fmt.Sprintf(
\t\t\`{"running":%t,"tun_active":%t,"regime":%q,"bytes_up":%d,"bytes_down":%d,"max_qps":%d}\`,
\t\tactiveEngine.running.Load(),
\t\tactiveEngine.tunActive,
\t\tactiveEngine.profile.Regime,
\t\tactiveEngine.bytesUp.Load(),
\t\tactiveEngine.bytesDown.Load(),
\t\tactiveEngine.profile.MaxQPS,
\t)
}

func (e *Engine) Stop() {
\tif !e.running.Swap(false) {
\t\treturn
\t}
\tclose(e.stopCh)
\tif e.tunActive {
\t\tengine.Stop()
\t}
\tif e.listener != nil {
\t\t_ = e.listener.Close()
\t}
}

func (e *Engine) serveSocksLoop() {
\tfor e.running.Load() {
\t\tconn, err := e.listener.Accept()
\t\tif err != nil {
\t\t\tselect {
\t\t\tcase <-e.stopCh:
\t\t\t\treturn
\t\t\tdefault:
\t\t\t\ttime.Sleep(40 * time.Millisecond)
\t\t\t\tcontinue
\t\t\t}
\t\t}
\t\tgo e.handleClientConn(conn)
\t}
}

func (e *Engine) handleClientConn(conn net.Conn) {
\tdefer conn.Close()
\tbuf := make([]byte, 512)
\tif _, err := io.ReadFull(conn, buf[:2]); err != nil || buf[0] != 0x05 {
\t\treturn
\t}
\tnMethods := int(buf[1])
\tif _, err := io.ReadFull(conn, buf[:nMethods]); err != nil {
\t\treturn
\t}
\t_, _ = conn.Write([]byte{0x05, 0x00})

\tif _, err := io.ReadFull(conn, buf[:4]); err != nil {
\t\treturn
\t}
\tcmd := buf[1]
\tatyp := buf[3]

\tvar targetHost string
\tswitch atyp {
\tcase 0x01:
\t\tif _, err := io.ReadFull(conn, buf[:4]); err != nil {
\t\t\treturn
\t\t}
\t\ttargetHost = net.IP(buf[:4]).String()
\tcase 0x03:
\t\tif _, err := io.ReadFull(conn, buf[:1]); err != nil {
\t\t\treturn
\t\t}
\t\tdLen := int(buf[0])
\t\tif _, err := io.ReadFull(conn, buf[:dLen]); err != nil {
\t\t\treturn
\t\t}
\t\ttargetHost = string(buf[:dLen])
\tcase 0x04:
\t\tif _, err := io.ReadFull(conn, buf[:16]); err != nil {
\t\t\treturn
\t\t}
\t\ttargetHost = net.IP(buf[:16]).String()
\tdefault:
\t\treturn
\t}
\tif _, err := io.ReadFull(conn, buf[:2]); err != nil {
\t\treturn
\t}
\tport := int(buf[0])<<8 | int(buf[1])

\tif cmd == 0x03 {
\t\te.handleUDPAssociate(conn)
\t\treturn
\t}
\tif cmd != 0x01 {
\t\t_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\treturn
\t}

\ttargetAddr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", port))

\tif isDomesticDomain(targetHost, e.profile.DomesticSuffixes) {
\t\tupstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
\t\tif err != nil {
\t\t\t_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\t\treturn
\t\t}
\t\tdefer upstream.Close()
\t\t_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\te.pipeBidirectional(conn, upstream)
\t\treturn
\t}

\tif e.profile.Endpoint != "" && e.profile.Mode == "ramer-relay" {
\t\tremote, err := e.dialHardenedTransport(targetAddr)
\t\tif err != nil {
\t\t\t_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\t\treturn
\t\t}
\t\tdefer remote.Close()
\t\t_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\te.pipeBidirectional(conn, remote)
\t\treturn
\t}

\t// Direct DPI-bypass path: TLS ClientHello fragmentation on port 443 / TLS streams
\tupstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
\tif err != nil {
\t\t_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\treturn
\t}
\tdefer upstream.Close()
\t_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\tfragConn := &fragmentingConn{Conn: upstream, fragSize: e.profile.FragmentSize}
\te.pipeBidirectional(conn, fragConn)
}

func (e *Engine) pipeBidirectional(client net.Conn, remote io.ReadWriteCloser) {
\tvar wg sync.WaitGroup
\twg.Add(2)
\tgo func() {
\t\tdefer wg.Done()
\t\tn, _ := io.Copy(remote, client)
\t\te.bytesUp.Add(n)
\t}()
\tgo func() {
\t\tdefer wg.Done()
\t\tn, _ := io.Copy(client, remote)
\t\te.bytesDown.Add(n)
\t}()
\twg.Wait()
}

func (e *Engine) handleUDPAssociate(ctrlConn net.Conn) {
\tudpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
\tif err != nil {
\t\t_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\treturn
\t}
\tdefer udpConn.Close()

\tlocalAddr := udpConn.LocalAddr().(*net.UDPAddr)
\treply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(localAddr.Port >> 8), byte(localAddr.Port & 0xff)}
\tif _, err := ctrlConn.Write(reply); err != nil {
\t\treturn
\t}

\tdone := make(chan struct{})
\tgo func() {
\t\tdefer close(done)
\t\t_, _ = io.Copy(io.Discard, ctrlConn)
\t}()

\tgo func() {
\t\t<-done
\t\t_ = udpConn.Close()
\t}()

\tbuf := make([]byte, 4096)
\tfor {
\t\tn, clientAddr, err := udpConn.ReadFromUDP(buf)
\t\tif err != nil {
\t\t\treturn
\t\t}
\t\tif n < 10 || buf[2] != 0x00 {
\t\t\tcontinue
\t\t}
\t\tpacketCopy := append([]byte(nil), buf[:n]...)
\t\tgo e.processUDPPacket(udpConn, clientAddr, packetCopy)
\t}
}

func (e *Engine) processUDPPacket(udpConn *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
\tatyp := pkt[3]
\toffset := 4
\tvar host string
\tswitch atyp {
\tcase 0x01:
\t\tif len(pkt) < offset+4+2 {
\t\t\treturn
\t\t}
\t\thost = net.IP(pkt[offset : offset+4]).String()
\t\toffset += 4
\tcase 0x03:
\t\tif len(pkt) < offset+1 {
\t\t\treturn
\t\t}
\t\tdLen := int(pkt[offset])
\t\toffset++
\t\tif len(pkt) < offset+dLen+2 {
\t\t\treturn
\t\t}
\t\thost = string(pkt[offset : offset+dLen])
\t\toffset += dLen
\tcase 0x04:
\t\tif len(pkt) < offset+16+2 {
\t\t\treturn
\t\t}
\t\thost = net.IP(pkt[offset : offset+16]).String()
\t\toffset += 16
\tdefault:
\t\treturn
\t}
\tport := int(pkt[offset])<<8 | int(pkt[offset+1])
\toffset += 2
\thdr := pkt[:offset]
\tpayload := pkt[offset:]
\te.bytesUp.Add(int64(len(payload)))

\tif port == 53 {
\t\tif resp, err := e.resolveViaDoH(payload); err == nil && len(resp) > 0 {
\t\t\te.bytesDown.Add(int64(len(resp)))
\t\t\tout := append(append([]byte(nil), hdr...), resp...)
\t\t\t_, _ = udpConn.WriteToUDP(out, clientAddr)
\t\t\treturn
\t\t}
\t}

\tdstAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
\tif err != nil {
\t\treturn
\t}
\tremote, err := net.DialUDP("udp", nil, dstAddr)
\tif err != nil {
\t\treturn
\t}
\tdefer remote.Close()
\t_ = remote.SetDeadline(time.Now().Add(6 * time.Second))
\tif _, err := remote.Write(payload); err != nil {
\t\treturn
\t}
\trbuf := make([]byte, 4096)
\trn, err := remote.Read(rbuf)
\tif err != nil || rn <= 0 {
\t\treturn
\t}
\te.bytesDown.Add(int64(rn))
\tout := append(append([]byte(nil), hdr...), rbuf[:rn]...)
\t_, _ = udpConn.WriteToUDP(out, clientAddr)
}

func (e *Engine) resolveViaDoH(query []byte) ([]byte, error) {
\treq, err := http.NewRequest("POST", "https://1.1.1.1/dns-query", bytes.NewReader(query))
\tif err != nil {
\t\treturn nil, err
\t}
\treq.Header.Set("Content-Type", "application/dns-message")
\treq.Header.Set("Accept", "application/dns-message")
\tresp, err := e.httpClient.Do(req)
\tif err != nil {
\t\treturn nil, err
\t}
\tdefer resp.Body.Close()
\tif resp.StatusCode != http.StatusOK {
\t\treturn nil, fmt.Errorf("doh status %d", resp.StatusCode)
\t}
\treturn io.ReadAll(io.LimitReader(resp.Body, 4096))
}

func isDomesticDomain(host string, suffixes []string) bool {
\tlower := strings.ToLower(host)
\tfor _, s := range suffixes {
\t\tsLower := strings.ToLower(s)
\t\tif len(lower) >= len(sLower) && lower[len(lower)-len(sLower):] == sLower {
\t\t\treturn true
\t\t}
\t}
\treturn false
}

func (e *Engine) SealPacket(plain []byte) ([]byte, error) {
\tnonce := make([]byte, e.aead.NonceSize())
\tif _, err := rand.Read(nonce); err != nil {
\t\treturn nil, err
\t}
\treturn e.aead.Seal(nonce, nonce, plain, nil), nil
}

func (e *Engine) dialHardenedTransport(targetAddr string) (net.Conn, error) {
\tdialer := &net.Dialer{Timeout: 8 * time.Second}
\trawConn, err := dialer.Dial("tcp", e.profile.Endpoint)
\tif err != nil {
\t\treturn nil, err
\t}
\tfragRaw := &fragmentingConn{Conn: rawConn, fragSize: e.profile.FragmentSize}
\tconf := &tls.Config{
\t\tServerName: e.profile.Sni,
\t\tMinVersion: tls.VersionTLS13,
\t\tNextProtos: []string{"h2", "http/1.1"},
\t}
\tconn := tls.Client(fragRaw, conf)
\tif err := conn.Handshake(); err != nil {
\t\t_ = rawConn.Close()
\t\treturn nil, err
\t}

\tsealed, err := e.SealPacket([]byte(targetAddr))
\tif err != nil {
\t\t_ = conn.Close()
\t\treturn nil, err
\t}
\tvar hdr [2]byte
\tbinary.BigEndian.PutUint16(hdr[:], uint16(len(sealed)))
\tif _, err := conn.Write(append(hdr[:], sealed...)); err != nil {
\t\t_ = conn.Close()
\t\treturn nil, fmt.Errorf("write target frame: %w", err)
\t}
\treturn conn, nil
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
    }

    signingConfigs {
        release {
            storeFile file('ramer-release.jks')
            storePassword 'ramer123456'
            keyAlias 'ramer'
            keyPassword 'ramer123456'
        }
    }

    buildTypes {
        release {
            signingConfig signingConfigs.release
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
        android:theme="@style/Theme.AppCompat.Light.NoActionBar">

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

  const mainLayoutXml = `<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent"
    android:layout_height="match_parent"
    android:orientation="vertical"
    android:padding="20dp"
    android:background="#F8FAFC">

    <TextView
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:text="${safeName} VPN Client"
        android:textSize="22sp"
        android:textStyle="bold"
        android:textColor="#0F172A"
        android:paddingBottom="8dp" />

    <TextView
        android:id="@+id/statusText"
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:text="وضعیت: آماده اتصال ایمن (TUN + TLS Fragment + DoH)"
        android:textSize="14sp"
        android:textColor="#475569"
        android:paddingBottom="16dp" />

    <EditText
        android:id="@+id/profileInput"
        android:layout_width="match_parent"
        android:layout_height="0dp"
        android:layout_weight="1"
        android:gravity="top|start"
        android:hint="پروفایل JSON خروجی از وب‌اپ Ramer را اینجا قرار دهید..."
        android:inputType="textMultiLine"
        android:textSize="12sp"
        android:padding="12dp"
        android:background="#FFFFFF" />

    <Button
        android:id="@+id/connectButton"
        android:layout_width="match_parent"
        android:layout_height="52dp"
        android:layout_marginTop="16dp"
        android:text="اتصال (Connect)"
        android:textColor="#FFFFFF"
        android:backgroundTint="#0F766E" />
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
    external fun version(): String
}
`;

  const mainActivity = `package ${safePkg}

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {
    private var isConnected = false
    private lateinit var statusText: TextView
    private lateinit var profileInput: EditText
    private lateinit var connectButton: Button
    private val uiHandler = Handler(Looper.getMainLooper())

    private val statsTicker = object : Runnable {
        override fun run() {
            if (isConnected) {
                try {
                    val stats = RamerNative.getStatsJson()
                    statusText.text = "متصل · $stats"
                } catch (_: Throwable) {
                }
                uiHandler.postDelayed(this, 1500)
            }
        }
    }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                launchVpnService()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusText = findViewById(R.id.statusText)
        profileInput = findViewById(R.id.profileInput)
        connectButton = findViewById(R.id.connectButton)

        if (profileInput.text.isNullOrBlank()) {
            profileInput.setText(
                """{"mode":"tls-fragment","regime":"${cfg.defaultRegime}","fragment_size":6,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true,"anti_amplification_lock":true,"local_socks_addr":"127.0.0.1:10808"}"""
            )
        }

        connectButton.setOnClickListener {
            if (isConnected) {
                stopService(Intent(this, RamerVpnService::class.java).setAction(RamerVpnService.ACTION_DISCONNECT))
                isConnected = false
                uiHandler.removeCallbacks(statsTicker)
                connectButton.text = "اتصال (Connect)"
                statusText.text = "وضعیت: قطع شد"
            } else {
                val prepareIntent = VpnService.prepare(this)
                if (prepareIntent != null) {
                    vpnPermissionLauncher.launch(prepareIntent)
                } else {
                    launchVpnService()
                }
            }
        }
    }

    override fun onDestroy() {
        uiHandler.removeCallbacks(statsTicker)
        super.onDestroy()
    }

    private fun launchVpnService() {
        val intent = Intent(this, RamerVpnService::class.java).apply {
            action = RamerVpnService.ACTION_CONNECT
            putExtra(RamerVpnService.EXTRA_PROFILE_JSON, profileInput.text.toString())
        }
        ContextCompat.startForegroundService(this, intent)
        isConnected = true
        connectButton.text = "قطع اتصال (Disconnect)"
        statusText.text = "وضعیت: در حال راه‌اندازی تونل Go (tun2socks + TLS Fragment)..."
        uiHandler.postDelayed(statsTicker, 1000)
    }
}
`;

  const androidService = `package ${safePkg}

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat

/**
 * RamerVpnService
 * Non-root Android VpnService bridging ParcelFileDescriptor to Go tun2socks + TLS Fragment + DoH core via JNI.
 */
class RamerVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "org.ramer.action.CONNECT"
        const val ACTION_DISCONNECT = "org.ramer.action.DISCONNECT"
        const val EXTRA_PROFILE_JSON = "profile_json"
        private const val CHANNEL_ID = "ramer_vpn_channel"
    }

    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            try {
                RamerNative.stopTunnel()
            } catch (_: Throwable) {
            }
            vpnInterface?.close()
            vpnInterface = null
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundNotification()
        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"tls-fragment","regime":"${cfg.defaultRegime}","fragment_size":6,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        val builder = Builder()
            .setSession("${safeName}")
            .setMtu(1280)
            .addAddress("172.19.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDisallowedApplication(packageName)
            .addRoute("0.0.0.0", 0)

        vpnInterface = builder.establish()
        val dupFd = vpnInterface?.let { ParcelFileDescriptor.dup(it.fileDescriptor).detachFd() } ?: -1
        if (dupFd > 0) {
            try {
                RamerNative.startTunnel(dupFd, profileJson)
            } catch (_: Throwable) {
            }
        }
        return START_STICKY
    }

    private fun startForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "${safeName} VPN", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("${safeName} متصل است")
            .setContentText("تونل ایمن با تقطیع TLS و DoH فعال است")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, 1, notification, serviceType)
    }

    override fun onDestroy() {
        try {
            RamerNative.stopTunnel()
        } catch (_: Throwable) {
        }
        vpnInterface?.close()
        vpnInterface = null
        super.onDestroy()
    }
}
`;

  const readme = `# ${safeName} (v${safeVersion})

پروژه **${safeName}** یک کلاینت واقعی اندروید (بدون نیاز به روت) همراه با موتور شبکه به زبان **Go** (مبتنی بر \`tun2socks\`، تقطیع ClientHello در TLS و DoH) برای عبور از فیلترینگ است.

## دانلود مستقیم اپلیکیشن اندروید از GitHub Actions و Releases
- بخش **Actions**: [https://github.com/${safeOwner}/${safeRepo}/actions](https://github.com/${safeOwner}/${safeRepo}/actions)
- بخش **Releases**: [https://github.com/${safeOwner}/${safeRepo}/releases](https://github.com/${safeOwner}/${safeRepo}/releases)
`;

  return [
    {
      path: '.github/workflows/build-ramer.yml',
      language: 'yaml',
      description: 'ورک‌فلو اختصاصی اندروید در GitHub Actions با کامپایل مستقیم NDK Clang (بدون gomobile و بدون ویندوز)',
      content: workflowLines.join('\n'),
    },
    {
      path: 'core/go.mod',
      language: 'go',
      description: 'تعریف ماژول Go هسته اندروید شامل tun2socks/v2 و رمزنگاری x/crypto',
      content: goMod,
    },
    {
      path: 'core/ramer_jni.go',
      language: 'go',
      description: 'رابط مستقیم C-shared JNI بین کلاینت اندروید و هسته Go (بدون نیاز به gomobile)',
      content: goJniMain,
    },
    {
      path: 'core/transport/engine.go',
      language: 'go',
      description: 'موتور واقعی Go: پردازش پکت‌های TUN با tun2socks، تقطیع TLS ClientHello، DoH و تفکیک دامنه‌های .ir',
      content: goTransportEngine,
    },
    ...(cfg.includeAndroidApk
      ? [
          {
            path: 'android/build.gradle',
            language: 'groovy',
            description: 'فایل اصلی Gradle پروژه کلاینت اندروید',
            content: rootGradle,
          },
          {
            path: 'android/settings.gradle',
            language: 'groovy',
            description: 'تنظیمات مخازن Maven/Google و ماژول :app',
            content: settingsGradle,
          },
          {
            path: 'android/gradle.properties',
            language: 'properties',
            description: 'پیکربندی حافظه و AndroidX برای بیلد تمیز در GitHub Actions',
            content: gradleProps,
          },
          {
            path: 'android/app/build.gradle',
            language: 'groovy',
            description: 'تنظیمات بیلد اپ اندروید همراه با امضای خودکار Release APK و بارگذاری libramercore.so',
            content: androidGradle,
          },
          {
            path: 'android/app/src/main/AndroidManifest.xml',
            language: 'xml',
            description: 'مانیفست رسمی اندروید ۱۴+ با کمترین دسترسی لازم و PROPERTY_SPECIAL_USE_FGS_SUBTYPE',
            content: androidManifest,
          },
          {
            path: 'android/app/src/main/res/drawable/ic_launcher.xml',
            language: 'xml',
            description: 'آیکون وکتور اپلیکیشن اندروید Ramer',
            content: launcherIconXml,
          },
          {
            path: 'android/app/src/main/res/layout/activity_main.xml',
            language: 'xml',
            description: 'رابط کاربری کلاینت موبایل شامل کادر پروفایل و دکمه اتصال',
            content: mainLayoutXml,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/RamerNative.kt`,
            language: 'kotlin',
            description: 'کلاس JNI Kotlin برای فراخوانی مستقیم libramercore.so',
            content: ramerNativeKt,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/MainActivity.kt`,
            language: 'kotlin',
            description: 'اکتیویتی اصلی کلاینت اندروید برای دریافت پروفایل، نمایش آمار و اتصال/قطع اتصال',
            content: mainActivity,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/RamerVpnService.kt`,
            language: 'kotlin',
            description: 'سرویس VpnService غیرروت اندروید متصل به موتور Go (tun2socks + TLS Fragment)',
            content: androidService,
          },
        ]
      : []),
    {
      path: 'README.md',
      language: 'markdown',
      description: 'مستندات کامل کلاینت اندروید Go + Android و راهنمای دانلود از GitHub Actions',
      content: readme,
    },
  ];
}
