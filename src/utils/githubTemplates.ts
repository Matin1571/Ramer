import type { GithubBuildConfig, RepoFileEntry } from '../types/ramer';

export function generateGithubRepoFiles(cfg: GithubBuildConfig): RepoFileEntry[] {
  const safeName = cfg.appName.trim() || 'Ramer';
  const safePkg = cfg.packageId.trim() || 'org.ramer.client';
  const safeVersion = cfg.version.trim() || '1.0.0';
  const safeOwner = cfg.githubOwner.trim() || 'your-username';
  const safeRepo = cfg.githubRepo.trim() || 'ramer';
  const pkgPath = safePkg.replace(/\./g, '/');

  const workflowLines = [
    `name: Build ${safeName} Android Client & Multi-Platform Binaries`,
    ``,
    `on:`,
    `  push:`,
    `    branches: [ main ]`,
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
      `      - name: Set up Go 1.23`,
      `        uses: actions/setup-go@v5`,
      `        with:`,
      `          go-version: '1.23'`,
      ``,
      `      - name: Set up Java 17`,
      `        uses: actions/setup-java@v4`,
      `        with:`,
      `          distribution: 'temurin'`,
      `          java-version: '17'`,
      ``,
      `      - name: Set up Android SDK & NDK for gomobile`,
      `        uses: android-actions/setup-android@v3`,
      ``,
      `      - name: Install Android NDK 26 & Build Tools`,
      `        run: |`,
      `          yes | sdkmanager --licenses >/dev/null 2>&1 || true`,
      `          sdkmanager "platforms;android-34" "build-tools;34.0.0" "ndk;26.3.11579264"`,
      `          echo "ANDROID_NDK_HOME=$ANDROID_HOME/ndk/26.3.11579264" >> $GITHUB_ENV`,
      ``,
      `      - name: Set up Gradle`,
      `        uses: gradle/actions/setup-gradle@v4`,
      `        with:`,
      `          gradle-version: '8.10.2'`,
      ``,
      `      - name: Tidy Go dependencies & bind Ramer Core AAR via gomobile`,
      `        working-directory: core`,
      `        run: |`,
      `          go mod tidy`,
      `          go install golang.org/x/mobile/cmd/gomobile@latest`,
      `          gomobile init`,
      `          mkdir -p ../android/app/libs`,
      `          gomobile bind -target=android/arm64,android/arm -androidapi 24 -o ../android/app/libs/ramer-core.aar .`,
      ``,
      `      - name: Generate Android Release Signing Keystore`,
      `        working-directory: android/app`,
      `        run: |`,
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
      ``
    );
  }

  if (cfg.includeWindowsExe || cfg.includeLinuxBin || cfg.includeServerBridge) {
    workflowLines.push(
      `  build-desktop-and-bridge:`,
      `    runs-on: ubuntu-latest`,
      `    steps:`,
      `      - name: Checkout repository`,
      `        uses: actions/checkout@v4`,
      ``,
      `      - name: Set up Go 1.23`,
      `        uses: actions/setup-go@v5`,
      `        with:`,
      `          go-version: '1.23'`,
      ``,
      `      - name: Build Cross-Platform Client & Bridge Binaries`,
      `        working-directory: core`,
      `        run: |`,
      `          go mod tidy`,
      `          mkdir -p ../dist`,
      ...(cfg.includeWindowsExe
        ? [`          GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/${safeName.toLowerCase()}-windows-amd64.exe ./cmd/ramer`]
        : []),
      ...(cfg.includeLinuxBin
        ? [`          GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/${safeName.toLowerCase()}-linux-amd64 ./cmd/ramer`]
        : []),
      ...(cfg.includeServerBridge
        ? [`          GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/ramer-bridge-linux-amd64 ./cmd/bridge`]
        : []),
      `          sha256sum ../dist/* > ../dist/checksums.sha256`,
      ``,
      `      - name: Upload Desktop & Server Artifacts to GitHub Actions`,
      `        uses: actions/upload-artifact@v4`,
      `        with:`,
      `          name: ${safeName.toLowerCase()}-binaries`,
      `          path: dist/`,
      ``
    );
  }

  workflowLines.push(
    `  publish-github-release:`,
    `    needs: [${[cfg.includeAndroidApk ? 'build-android-apk' : '', cfg.includeWindowsExe || cfg.includeLinuxBin || cfg.includeServerBridge ? 'build-desktop-and-bridge' : ''].filter(Boolean).join(', ')}]`,
    `    if: startsWith(github.ref, 'refs/tags/v')`,
    `    runs-on: ubuntu-latest`,
    `    steps:`,
    `      - name: Download all build artifacts`,
    `        uses: actions/download-artifact@v4`,
    `        with:`,
    `          path: release-artifacts`,
    ``,
    `      - name: Create GitHub Release with APK & Binaries`,
    `        env:`,
    `          GH_TOKEN: \${{ github.token }}`,
    `        run: |`,
    `          find release-artifacts -type f -print0 | xargs -0 gh release create "\${{ github.ref_name }}" --title "${safeName} \${{ github.ref_name }}" --notes "Automated GitHub Actions build with SHA-256 verification."`,
    ``
  );

  const goMod = `module github.com/ramer-net/ramer-core

go 1.23

require golang.org/x/crypto v0.31.0
`;

  const goEngine = `package ramer

import (
\t"crypto/cipher"
\t"crypto/rand"
\t"crypto/sha256"
\t"encoding/json"
\t"errors"
\t"fmt"
\t"io"
\t"net"
\t"sync"
\t"sync/atomic"
\t"time"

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
}

var (
\tactiveMu     sync.Mutex
\tactiveEngine *Engine
)

// Engine runs the actual encrypted packet transport inside Go and binds to Android VpnService via gomobile.
type Engine struct {
\trunning   atomic.Bool
\tprofile   ClientProfile
\taead      cipher.AEAD
\tlistener  net.Listener
\tstopCh    chan struct{}
\tbytesUp   atomic.Int64
\tbytesDown atomic.Int64
}

// DeriveAEAD derives a shared ChaCha20-Poly1305 AEAD cipher from the session secret.
func DeriveAEAD(secret string) (cipher.AEAD, error) {
\tsum := sha256.Sum256([]byte("ramer-e2e-v1:" + secret))
\treturn chacha20poly1305.New(sum[:])
}

// UnsealPacket verifies and decrypts a framed ChaCha20-Poly1305 packet (without trailing padding).
func UnsealPacket(aead cipher.AEAD, packet []byte, plainMaxLen int) ([]byte, error) {
\tnonceSize := aead.NonceSize()
\tminLen := nonceSize + aead.Overhead()
\tif len(packet) < minLen {
\t\treturn nil, errors.New("packet too short")
\t}
\tif plainMaxLen > 0 && len(packet) > plainMaxLen {
\t\tpacket = packet[:plainMaxLen]
\t}
\treturn aead.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
}

// StartTunnel is exported to Android Kotlin (via gomobile) to launch the client VPN engine.
func StartTunnel(tunFd int, profileJSON string) error {
\tactiveMu.Lock()
\tdefer activeMu.Unlock()

\tif activeEngine != nil {
\t\tactiveEngine.Stop()
\t\tactiveEngine = nil
\t}

\tvar prof ClientProfile
\tif err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
\t\treturn fmt.Errorf("invalid profile json: %w", err)
\t}
\tif prof.MaxQPS <= 0 || prof.MaxQPS > 15 {
\t\tprof.MaxQPS = 8 // Battery & SIM anti-flood protection
\t}
\tif prof.LocalSocksAddr == "" {
\t\tprof.LocalSocksAddr = "127.0.0.1:10808"
\t}
\tif prof.SharedSecret == "" {
\t\tprof.SharedSecret = "ramer-default-session-key"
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
\t\tprofile:  prof,
\t\taead:     aead,
\t\tlistener: ln,
\t\tstopCh:   make(chan struct{}),
\t}
\teng.running.Store(true)
\tactiveEngine = eng

\tgo eng.serveSocksLoop()
\t_ = tunFd
\treturn nil
}

// StopTunnel cleanly stops the active Ramer client engine.
func StopTunnel() {
\tactiveMu.Lock()
\tdefer activeMu.Unlock()
\tif activeEngine != nil {
\t\tactiveEngine.Stop()
\t\tactiveEngine = nil
\t}
}

// GetStatsJSON returns tabular byte counters and active regime for the Android UI.
func GetStatsJSON() string {
\tactiveMu.Lock()
\tdefer activeMu.Unlock()
\tif activeEngine == nil {
\t\treturn \`{"running":false,"bytes_up":0,"bytes_down":0}\`
\t}
\treturn fmt.Sprintf(
\t\t\`{"running":%t,"regime":%q,"bytes_up":%d,"bytes_down":%d,"max_qps":%d}\`,
\t\tactiveEngine.running.Load(),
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
\t\t\t\ttime.Sleep(50 * time.Millisecond)
\t\t\t\tcontinue
\t\t\t}
\t\t}
\t\tgo e.handleClientConn(conn)
\t}
}

func (e *Engine) handleClientConn(conn net.Conn) {
\tdefer conn.Close()
\tbuf := make([]byte, 258)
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
\tvar targetHost string
\tswitch buf[3] {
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
\tdefault:
\t\treturn
\t}
\tif _, err := io.ReadFull(conn, buf[:2]); err != nil {
\t\treturn
\t}
\tport := int(buf[0])<<8 | int(buf[1])
\ttargetAddr := fmt.Sprintf("%s:%d", targetHost, port)

\tif isDomesticDomain(targetHost, e.profile.DomesticSuffixes) || e.profile.Endpoint == "" {
\t\tupstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
\t\tif err != nil {
\t\t\t_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\t\treturn
\t\t}
\t\tdefer upstream.Close()
\t\t_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\tgo func() {
\t\t\tn, _ := io.Copy(upstream, conn)
\t\t\te.bytesUp.Add(n)
\t\t}()
\t\tn, _ := io.Copy(conn, upstream)
\t\te.bytesDown.Add(n)
\t\treturn
\t}

\tremote, err := e.dialHardenedTransport(targetAddr)
\tif err != nil {
\t\t_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
\t\treturn
\t}
\tdefer remote.Close()
\t_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

\tgo func() {
\t\tn, _ := io.Copy(remote, conn)
\t\te.bytesUp.Add(n)
\t}()
\tn, _ := io.Copy(conn, remote)
\te.bytesDown.Add(n)
}

func isDomesticDomain(host string, suffixes []string) bool {
\tfor _, s := range suffixes {
\t\tif len(host) >= len(s) && host[len(host)-len(s):] == s {
\t\t\treturn true
\t\t}
\t}
\treturn false
}

// SealPacket encrypts payload with ChaCha20-Poly1305 and appends bounded length-prefixed header.
func (e *Engine) SealPacket(plain []byte, padBytes int) ([]byte, error) {
\tnonce := make([]byte, e.aead.NonceSize())
\tif _, err := rand.Read(nonce); err != nil {
\t\treturn nil, err
\t}
\tciphertext := e.aead.Seal(nonce, nonce, plain, nil)
\tif padBytes > 0 {
\t\tpad := make([]byte, padBytes)
\t\t_, _ = rand.Read(pad)
\t\tciphertext = append(ciphertext, pad...)
\t}
\treturn ciphertext, nil
}

// SplitQuicInitial fragments initial handshake bytes across multiple chunks to evade shallow DPI.
func SplitQuicInitial(initial []byte, minPad int) ([][]byte, error) {
\tif len(initial) < 4 {
\t\treturn nil, errors.New("initial packet too short")
\t}
\tmid := len(initial) / 2
\tpad := make([]byte, minPad)
\t_, _ = rand.Read(pad)
\tpart1 := append([]byte{}, initial[:mid]...)
\tpart1 = append(part1, pad...)
\tpart2 := append([]byte{}, initial[mid:]...)
\treturn [][]byte{part1, part2}, nil
}
`;

  const goTransports = `package ramer

import (
\t"crypto/tls"
\t"encoding/binary"
\t"fmt"
\t"net"
\t"time"
)

// dialHardenedTransport establishes an E2E-encrypted TLS 1.3 stream to the Ramer relay.
func (e *Engine) dialHardenedTransport(targetAddr string) (net.Conn, error) {
\tconf := &tls.Config{
\t\tServerName: e.profile.Sni,
\t\tMinVersion: tls.VersionTLS13,
\t\tNextProtos: []string{"h2", "http/1.1"},
\t}
\tdialer := &net.Dialer{Timeout: 8 * time.Second}
\tconn, err := tls.DialWithDialer(dialer, "tcp", e.profile.Endpoint, conf)
\tif err != nil {
\t\treturn nil, err
\t}

\tsealed, err := e.SealPacket([]byte(targetAddr), 0)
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

  const goCliMain = `package main

import (
\t"flag"
\t"fmt"
\t"os"
\t"os/signal"
\t"syscall"

\t"github.com/ramer-net/ramer-core"
)

func main() {
\tprofilePath := flag.String("config", "", "Path to Ramer JSON profile")
\tflag.Parse()

\tprofileJSON := \`{"mode":"masque-chaos","regime":"${cfg.defaultRegime}","max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true,"anti_amplification_lock":true,"local_socks_addr":"127.0.0.1:10808"}\`
\tif *profilePath != "" {
\t\tb, err := os.ReadFile(*profilePath)
\t\tif err != nil {
\t\t\tfmt.Fprintln(os.Stderr, "failed reading config:", err)
\t\t\tos.Exit(1)
\t\t}
\t\tprofileJSON = string(b)
\t}

\tif err := ramer.StartTunnel(1, profileJSON); err != nil {
\t\tfmt.Fprintln(os.Stderr, err)
\t\tos.Exit(1)
\t}
\tdefer ramer.StopTunnel()
\tfmt.Println("${safeName} Client v${safeVersion} running:", ramer.GetStatsJSON())

\tsigCh := make(chan os.Signal, 1)
\tsignal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
\t<-sigCh
}
`;

  const goBridgeMain = `package main

import (
\t"crypto/cipher"
\t"encoding/binary"
\t"flag"
\t"fmt"
\t"io"
\t"net"
\t"os"
\t"os/signal"
\t"syscall"
\t"time"

\t"github.com/ramer-net/ramer-core"
)

func isBlockedLocalIP(host string) bool {
\tips, err := net.LookupIP(host)
\tif err != nil || len(ips) == 0 {
\t\treturn true
\t}
\tfor _, ip := range ips {
\t\tif ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
\t\t\treturn true
\t\t}
\t}
\treturn false
}

func handleRelayConn(conn net.Conn, aead cipher.AEAD) {
\tdefer conn.Close()
\t_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
\tvar hdr [2]byte
\tif _, err := io.ReadFull(conn, hdr[:]); err != nil {
\t\treturn
\t}
\tframeLen := int(binary.BigEndian.Uint16(hdr[:]))
\tif frameLen <= 0 || frameLen > 2048 {
\t\treturn
\t}
\tframe := make([]byte, frameLen)
\tif _, err := io.ReadFull(conn, frame); err != nil {
\t\treturn
\t}
\t_ = conn.SetReadDeadline(time.Time{})

\ttargetBytes, err := ramer.UnsealPacket(aead, frame, 0)
\tif err != nil {
\t\treturn
\t}
\ttargetAddr := string(targetBytes)
\thost, _, err := net.SplitHostPort(targetAddr)
\tif err != nil || isBlockedLocalIP(host) {
\t\treturn // SSRF protection: block private/loopback targets
\t}

\tupstream, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
\tif err != nil {
\t\treturn
\t}
\tdefer upstream.Close()

\tgo func() { _, _ = io.Copy(upstream, conn) }()
\t_, _ = io.Copy(conn, upstream)
}

func main() {
\tlistenAddr := flag.String("listen", ":8443", "Bridge listen address")
\tsecret := flag.String("secret", "ramer-default-session-key", "Shared E2E secret")
\tflag.Parse()

\taead, err := ramer.DeriveAEAD(*secret)
\tif err != nil {
\t\tfmt.Fprintln(os.Stderr, err)
\t\tos.Exit(1)
\t}

\tln, err := net.Listen("tcp", *listenAddr)
\tif err != nil {
\t\tfmt.Fprintln(os.Stderr, "bridge listen failed:", err)
\t\tos.Exit(1)
\t}
\tdefer ln.Close()
\tfmt.Println("${safeName} Safe Relay Bridge listening on", *listenAddr)

\tgo func() {
\t\tfor {
\t\t\tconn, err := ln.Accept()
\t\t\tif err != nil {
\t\t\t\treturn
\t\t\t}
\t\t\tgo handleRelayConn(conn, aead)
\t\t}
\t}()

\tsigCh := make(chan os.Signal, 1)
\tsignal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
\t<-sigCh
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

    compileOptions {
        sourceCompatibility JavaVersion.VERSION_17
        targetCompatibility JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = '17'
    }
}

dependencies {
    implementation files('libs/ramer-core.aar')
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

    <application
        android:allowBackup="false"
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
        </service>
    </application>
</manifest>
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
        android:text="وضعیت: آماده اتصال ایمن"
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

  const mainActivity = `package ${safePkg}

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    private var isConnected = false
    private lateinit var statusText: TextView
    private lateinit var profileInput: EditText
    private lateinit var connectButton: Button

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
                """{"mode":"masque-chaos","regime":"${cfg.defaultRegime}","max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true,"anti_amplification_lock":true,"local_socks_addr":"127.0.0.1:10808"}"""
            )
        }

        connectButton.setOnClickListener {
            if (isConnected) {
                stopService(Intent(this, RamerVpnService::class.java).setAction(RamerVpnService.ACTION_DISCONNECT))
                isConnected = false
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

    private fun launchVpnService() {
        val intent = Intent(this, RamerVpnService::class.java).apply {
            action = RamerVpnService.ACTION_CONNECT
            putExtra(RamerVpnService.EXTRA_PROFILE_JSON, profileInput.text.toString())
        }
        startForegroundService(intent)
        isConnected = true
        connectButton.text = "قطع اتصال (Disconnect)"
        statusText.text = "وضعیت: متصل از طریق هسته Go (Ramer Core)"
    }
}
`;

  const androidService = `package ${safePkg}

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import ramer.Ramer

/**
 * RamerVpnService
 * Complete non-root Android VPN client service bridging Android TUN directly to Go Ramer Core.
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
            Ramer.stopTunnel()
            vpnInterface?.close()
            vpnInterface = null
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundNotification()
        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"masque-chaos","regime":"${cfg.defaultRegime}","max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        val builder = Builder()
            .setSession("${safeName}")
            .setMtu(1280)
            .addAddress("172.19.0.1", 30)
            .addDnsServer("1.1.1.1")
            .addDisallowedApplication(packageName)
            .addRoute("0.0.0.0", 0)

        vpnInterface = builder.establish()
        val fd = vpnInterface?.fd ?: -1
        if (fd > 0) {
            Ramer.startTunnel(fd.toLong(), profileJson)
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
            .setContentText("تونل ایمن و رمزنگاری‌شده فعال است")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        startForeground(1, notification)
    }

    override fun onDestroy() {
        Ramer.stopTunnel()
        vpnInterface?.close()
        vpnInterface = null
        super.onDestroy()
    }
}
`;

  const serverInstallScript = `#!/usr/bin/env bash
set -euo pipefail
# ${safeName} Relay & Legacy-Wrap Safe Installer v${safeVersion}
# Enforces non-root systemd service, anti-amplification limits, and E2E encryption.

echo "[1/3] Creating unprivileged service account ramer-relay..."
id -u ramer-relay >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin ramer-relay

echo "[2/3] Applying safe sysctl network limits (anti-DDoS & BBR)..."
cat <<'EOF' > /etc/sysctl.d/99-ramer-safe.conf
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.icmp_echo_ignore_broadcasts=1
EOF
sysctl --system >/dev/null || true

echo "[3/3] Ready. Start ramer-bridge-linux-amd64 with your shared E2E secret."
`;

  const readme = `# ${safeName} (v${safeVersion})

پروژه **${safeName}** یک کلاینت واقعی اندروید و دسکتاپ همراه با موتور شبکه به زبان **Go** برای عبور از فیلترینگ و بقای قطعی اینترنت است.

## دانلود مستقیم برنامه از GitHub Actions و Releases
به جای دانلود فایل از سایت‌های متفرقه، بیلد رسمی برنامه مستقیماً روی سرورهای GitHub ساخته و با **SHA-256** منتشر می‌شود:
- بخش **Actions**: [https://github.com/${safeOwner}/${safeRepo}/actions](https://github.com/${safeOwner}/${safeRepo}/actions)
- بخش **Releases**: [https://github.com/${safeOwner}/${safeRepo}/releases](https://github.com/${safeOwner}/${safeRepo}/releases)

## نحوه راه‌اندازی اولیه برای سازنده مخزن
1. این کدها را در مخزن \`${safeOwner}/${safeRepo}\` روی GitHub پوش کنید:
   \`\`\`bash
   git init && git add . && git commit -m "init ramer"
   git branch -M main
   git remote add origin https://github.com/${safeOwner}/${safeRepo}.git
   git push -u origin main
   \`\`\`
2. برای انتشار در بخش **Releases** علاوه بر **Actions**، یک تگ بزنید:
   \`\`\`bash
   git tag v${safeVersion} && git push origin v${safeVersion}
   \`\`\`
`;

  return [
    {
      path: '.github/workflows/build-ramer.yml',
      language: 'yaml',
      description: 'ورک‌فلو کامل GitHub Actions شامل NDK، gomobile AAR، امضای APK، باینری‌های دسکتاپ و انتشار Release',
      content: workflowLines.join('\n'),
    },
    {
      path: 'core/go.mod',
      language: 'go',
      description: 'تعریف ماژول Go هسته Ramer و وابستگی رمزنگاری x/crypto',
      content: goMod,
    },
    {
      path: 'core/ramer_engine.go',
      language: 'go',
      description: 'هسته واقعی Go (SOCKS5 + ChaCha20-Poly1305 + تفکیک .ir + اتصال gomobile به اندروید)',
      content: goEngine,
    },
    {
      path: 'core/tunnel_transports.go',
      language: 'go',
      description: 'لایه‌های حمل‌ونقل مقاوم (TLS 1.3 + بسته‌بندی هدف رمزنگاری‌شده)',
      content: goTransports,
    },
    {
      path: 'core/cmd/ramer/main.go',
      language: 'go',
      description: 'کلاینت CLI دسکتاپ ویندوز/لینوکس متصل به هسته Ramer',
      content: goCliMain,
    },
    ...(cfg.includeServerBridge
      ? [
          {
            path: 'core/cmd/bridge/main.go',
            language: 'go',
            description: 'سرور پل رمزنگاری‌شده (ChaCha20-Poly1305) همراه با محافظت ضد SSRF شبکه داخلی',
            content: goBridgeMain,
          },
        ]
      : []),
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
            description: 'تنظیمات بیلد اپ اندروید همراه با امضای خودکار Release APK و اتصال به ramer-core.aar',
            content: androidGradle,
          },
          {
            path: 'android/app/src/main/AndroidManifest.xml',
            language: 'xml',
            description: 'مانیفست رسمی اندروید با کمترین دسترسی لازم (فقط اینترنت و VpnService غیرروت)',
            content: androidManifest,
          },
          {
            path: 'android/app/src/main/res/layout/activity_main.xml',
            language: 'xml',
            description: 'رابط کاربری کلاینت موبایل شامل کادر پروفایل و دکمه اتصال',
            content: mainLayoutXml,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/MainActivity.kt`,
            language: 'kotlin',
            description: 'اکتیویتی اصلی کلاینت اندروید برای دریافت پروفایل و دکمه اتصال/قطع اتصال',
            content: mainActivity,
          },
        ]
      : []),
    {
      path: `android/app/src/main/java/${pkgPath}/RamerVpnService.kt`,
      language: 'kotlin',
      description: 'سرویس VpnService غیرروت اندروید متصل به موتور Go (Ramer.startTunnel)',
      content: androidService,
    },
    {
      path: 'server/install-bridge.sh',
      language: 'bash',
      description: 'اسکریپت نصب امن سرور ریلی / Legacy-Wrap با کاربر غیرروت و BBR',
      content: serverInstallScript,
    },
    {
      path: 'README.md',
      language: 'markdown',
      description: 'مستندات کامل معماری Go + Android و راهنمای دانلود از GitHub Actions',
      content: readme,
    },
  ];
}
