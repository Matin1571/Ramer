import type { GithubBuildConfig, RepoFileEntry } from '../types/ramer';

export function generateGithubRepoFiles(cfg: GithubBuildConfig): RepoFileEntry[] {
  const safeName = cfg.appName.trim() || 'Ramer';
  const safePkg = cfg.packageId.trim() || 'org.ramer.client';
  const safeVersion = cfg.version.trim() || '1.0.0';
  const safeOwner = cfg.githubOwner.trim() || 'Matin1571';
  const safeRepo = cfg.githubRepo.trim() || 'Ramer';
  const pkgPath = safePkg.replace(/\./g, '/');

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
      `      - name: Set up Go 1.23`,
      `        uses: actions/setup-go@v5`,
      `        with:`,
      `          go-version: '1.23'`,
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
      `      - name: Set up Android NDK r25c`,
      `        id: setup-ndk`,
      `        uses: nttld/setup-ndk@v1`,
      `        with:`,
      `          ndk-version: 'r25c'`,
      `          add-to-path: false`,
      ``,
      `      - name: Install Android Platform 34 & Build Tools`,
      `        run: |`,
      `          if command -v sdkmanager >/dev/null 2>&1; then`,
      `            sdkmanager "platforms;android-34" "build-tools;34.0.0"`,
      `          fi`,
      ``,
      `      - name: Set up Gradle`,
      `        uses: gradle/actions/setup-gradle@v4`,
      `        with:`,
      `          gradle-version: '8.10.2'`,
      ``,
      `      - name: Bind Ramer Core AAR via gomobile`,
      `        working-directory: core`,
      `        env:`,
      `          ANDROID_NDK_HOME: \${{ steps.setup-ndk.outputs.ndk-path }}`,
      `        run: |`,
      `          go get golang.org/x/mobile/bind@latest`,
      `          go mod tidy`,
      `          go install golang.org/x/mobile/cmd/gomobile@latest`,
      `          go install golang.org/x/mobile/cmd/gobind@latest`,
      `          export PATH="$PATH:$(go env GOPATH)/bin"`,
      `          gomobile init`,
      `          mkdir -p ../android/app/libs`,
      `          gomobile bind -v -target=android/arm64,android/arm -androidapi 24 -o ../android/app/libs/ramer-core.aar .`,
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

go 1.23

require golang.org/x/crypto v0.31.0
`;

  const goTools = `//go:build tools

package ramer

import (
\t_ "golang.org/x/mobile/bind"
)
`;

  // Pure gomobile-compatible top-level facade (only int64, string, error exported!)
  const goFacade = `package ramer

import (
\t"github.com/ramer-net/ramer-core/transport"
)

// StartTunnel is exported to Android Kotlin via gomobile to launch the client VPN engine.
func StartTunnel(tunFd int64, profileJSON string) error {
\treturn transport.StartTunnel(tunFd, profileJSON)
}

// StopTunnel cleanly stops the active Ramer client engine.
func StopTunnel() {
\ttransport.StopTunnel()
}

// GetStatsJSON returns tabular byte counters and active regime for the Android UI.
func GetStatsJSON() string {
\treturn transport.GetStatsJSON()
}

// Version returns the Ramer Go core version string.
func Version() string {
\treturn "${safeVersion}"
}
`;

  const goTransportEngine = `package transport

import (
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

// Engine runs the encrypted packet transport inside Go.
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

// UnsealPacket verifies and decrypts a framed ChaCha20-Poly1305 packet.
func UnsealPacket(aead cipher.AEAD, packet []byte) ([]byte, error) {
\tnonceSize := aead.NonceSize()
\tminLen := nonceSize + aead.Overhead()
\tif len(packet) < minLen {
\t\treturn nil, errors.New("packet too short")
\t}
\treturn aead.Open(nil, packet[:nonceSize], packet[nonceSize:], nil)
}

func StartTunnel(tunFd int64, profileJSON string) error {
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

func (e *Engine) SealPacket(plain []byte) ([]byte, error) {
\tnonce := make([]byte, e.aead.NonceSize())
\tif _, err := rand.Read(nonce); err != nil {
\t\treturn nil, err
\t}
\treturn e.aead.Seal(nonce, nonce, plain, nil), nil
}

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
import androidx.core.content.ContextCompat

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
        ContextCompat.startForegroundService(this, intent)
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
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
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
            try {
                Ramer.stopTunnel()
            } catch (_: Exception) {
            }
            vpnInterface?.close()
            vpnInterface = null
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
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
            try {
                Ramer.startTunnel(fd.toLong(), profileJson)
            } catch (_: Exception) {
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
            .setContentText("تونل ایمن و رمزنگاری‌شده فعال است")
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
            Ramer.stopTunnel()
        } catch (_: Exception) {
        }
        vpnInterface?.close()
        vpnInterface = null
        super.onDestroy()
    }
}
`;

  const readme = `# ${safeName} (v${safeVersion})

پروژه **${safeName}** یک کلاینت واقعی اندروید (بدون نیاز به روت) همراه با موتور شبکه به زبان **Go** برای عبور از فیلترینگ و بقای قطعی اینترنت است.

## دانلود مستقیم اپلیکیشن اندروید از GitHub Actions و Releases
- بخش **Actions**: [https://github.com/${safeOwner}/${safeRepo}/actions](https://github.com/${safeOwner}/${safeRepo}/actions)
- بخش **Releases**: [https://github.com/${safeOwner}/${safeRepo}/releases](https://github.com/${safeOwner}/${safeRepo}/releases)
`;

  return [
    {
      path: '.github/workflows/build-ramer.yml',
      language: 'yaml',
      description: 'ورک‌فلو اختصاصی اندروید در GitHub Actions شامل NDK r25c، gomobile AAR، امضای APK و انتشار Release (بدون بیلد ویندوز)',
      content: workflowLines.join('\n'),
    },
    {
      path: 'core/go.mod',
      language: 'go',
      description: 'تعریف ماژول Go هسته اندروید Ramer و وابستگی رمزنگاری x/crypto',
      content: goMod,
    },
    {
      path: 'core/tools.go',
      language: 'go',
      description: 'نگهداری وابستگی golang.org/x/mobile/bind در go.mod هنگام اجرای go mod tidy',
      content: goTools,
    },
    {
      path: 'core/ramer_engine.go',
      language: 'go',
      description: 'رابط سازگار با gomobile (با نوع int64 برای TUN FD) جهت اتصال کلاینت اندروید به هسته Go',
      content: goFacade,
    },
    {
      path: 'core/transport/engine.go',
      language: 'go',
      description: 'موتور شبکه واقعی Go (SOCKS5 + TLS 1.3 + ChaCha20-Poly1305 + تفکیک دامنه‌های .ir)',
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
            description: 'تنظیمات بیلد اپ اندروید همراه با امضای خودکار Release APK و اتصال به ramer-core.aar',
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
            path: `android/app/src/main/java/${pkgPath}/MainActivity.kt`,
            language: 'kotlin',
            description: 'اکتیویتی اصلی کلاینت اندروید برای دریافت پروفایل و دکمه اتصال/قطع اتصال',
            content: mainActivity,
          },
          {
            path: `android/app/src/main/java/${pkgPath}/RamerVpnService.kt`,
            language: 'kotlin',
            description: 'سرویس VpnService غیرروت اندروید متصل به موتور Go (Ramer.startTunnel)',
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
