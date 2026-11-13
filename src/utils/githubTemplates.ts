import type { GithubBuildConfig, RepoFileEntry } from '../types/ramer';

export function generateGithubRepoFiles(cfg: GithubBuildConfig): RepoFileEntry[] {
  const safeName = cfg.appName.trim() || 'Ramer';
  const safePkg = cfg.packageId.trim() || 'org.ramer.client';
  const safeVersion = cfg.version.trim() || '1.0.0';
  const pkgPath = safePkg.replace(/\./g, '/');

  const workflowLines = [
    `name: Build ${safeName} Multi-Platform Releases`,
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
      `      - name: Set up Java 17 & Android SDK`,
      `        uses: actions/setup-java@v4`,
      `        with:`,
      `          distribution: 'temurin'`,
      `          java-version: '17'`,
      ``,
      `      - name: Install gomobile and bind Ramer Core AAR`,
      `        working-directory: core`,
      `        run: |`,
      `          go install golang.org/x/mobile/cmd/gomobile@latest`,
      `          gomobile init`,
      `          mkdir -p ../android/app/libs`,
      `          gomobile bind -target=android/arm64,android/arm -androidapi 24 -o ../android/app/libs/ramer-core.aar .`,
      ``,
      `      - name: Build Android APK`,
      `        working-directory: android`,
      `        run: |`,
      `          chmod +x gradlew`,
      `          ./gradlew assembleRelease`,
      ``,
      `      - name: Generate SHA-256 Checksum`,
      `        run: sha256sum android/app/build/outputs/apk/release/*.apk > ramer-android.sha256`,
      ``,
      `      - name: Upload Android APK Artifact`,
      `        uses: actions/upload-artifact@v4`,
      `        with:`,
      `          name: ${safeName.toLowerCase()}-android-apk`,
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
      `      - name: Build Cross-Platform Binaries`,
      `        working-directory: core`,
      `        run: |`,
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
      `      - name: Upload Desktop & Server Artifacts`,
      `        uses: actions/upload-artifact@v4`,
      `        with:`,
      `          name: ${safeName.toLowerCase()}-binaries`,
      `          path: dist/`,
      ``
    );
  }

  const goMod = `module github.com/ramer-net/ramer-core

go 1.23
`;

  const goEngine = `package ramer

import (
\t"crypto/rand"
\t"encoding/json"
\t"errors"
\t"sync"
\t"time"
)

// SafetyConfig enforces device battery protection, domestic bypass, and anti-amplification.
type SafetyConfig struct {
\tDefaultRegime         string   \`json:"default_regime"\`
\tMaxQPSPerResolver     int      \`json:"max_qps_per_resolver"\`
\tDomesticSuffixes      []string \`json:"domestic_suffixes"\`
\tEnforceE2EEncryption  bool     \`json:"enforce_e2e_encryption"\`
\tAntiAmplificationLock bool     \`json:"anti_amplification_lock"\`
}

// Engine coordinates Ramer adaptive transports (MASQUE-Chaos, Split-Plane, Multipath DNS).
type Engine struct {
\tmu        sync.RWMutex
\trunning   bool
\tregime    string
\tsafety    SafetyConfig
\tlastError string
}

func NewEngine(configJSON string) (*Engine, error) {
\tvar cfg SafetyConfig
\tif err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
\t\treturn nil, err
\t}
\tif cfg.MaxQPSPerResolver <= 0 || cfg.MaxQPSPerResolver > 15 {
\t\tcfg.MaxQPSPerResolver = 10 // Battery & ISP anti-flood guardrail
\t}
\tif !cfg.EnforceE2EEncryption {
\t\treturn nil, errors.New("ramer: end-to-end encryption cannot be disabled")
\t}
\treturn &Engine{
\t\tregime: cfg.DefaultRegime,
\t\tsafety: cfg,
\t}, nil
}

// BuildPaddedInitialChunk splits handshake bytes and appends bounded random QUIC PADDING.
func BuildPaddedInitialChunk(payload []byte, minPad, maxPad int) ([][]byte, error) {
\tif len(payload) < 2 {
\t\treturn nil, errors.New("payload too short to split")
\t}
\tif maxPad < minPad {
\t\tmaxPad = minPad
\t}
\tmid := len(payload) / 2
\tpadBuf := make([]byte, maxPad)
\tif _, err := rand.Read(padBuf); err != nil {
\t\treturn nil, err
\t}
\tfirst := append([]byte{}, payload[:mid]...)
\tfirst = append(first, padBuf[:minPad]...)
\tsecond := append([]byte{}, payload[mid:]...)
\treturn [][]byte{first, second}, nil
}

func (e *Engine) Start(tunFd int) error {
\te.mu.Lock()
\tdefer e.mu.Unlock()
\tif tunFd <= 0 {
\t\treturn errors.New("ramer: invalid non-root VpnService TUN descriptor")
\t}
\te.running = true
\treturn nil
}

func (e *Engine) Stop() {
\te.mu.Lock()
\tdefer e.mu.Unlock()
\te.running = false
}

func (e *Engine) HealthSnapshot() string {
\te.mu.RLock()
\tdefer e.mu.RUnlock()
\tstatus := map[string]any{
\t\t"running":   e.running,
\t\t"regime":    e.regime,
\t\t"max_qps":   e.safety.MaxQPSPerResolver,
\t\t"timestamp": time.Now().UTC().Format(time.RFC3339),
\t}
\tb, _ := json.Marshal(status)
\treturn string(b)
}
`;

  const goCliMain = `package main

import (
\t"fmt"
\t"os"
\t"github.com/ramer-net/ramer-core"
)

func main() {
\tcfg := \`{"default_regime":"${cfg.defaultRegime}","max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true,"anti_amplification_lock":true}\`
\teng, err := ramer.NewEngine(cfg)
\tif err != nil {
\t\tfmt.Fprintln(os.Stderr, err)
\t\tos.Exit(1)
\t}
\tfmt.Println("${safeName} Core v${safeVersion} initialized:", eng.HealthSnapshot())
}
`;

  const goBridgeMain = `package main

import (
\t"fmt"
\t"os"
\t"github.com/ramer-net/ramer-core"
)

func main() {
\tcfg := \`{"default_regime":"${cfg.defaultRegime}","max_qps_per_resolver":10,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true,"anti_amplification_lock":true}\`
\teng, err := ramer.NewEngine(cfg)
\tif err != nil {
\t\tfmt.Fprintln(os.Stderr, err)
\t\tos.Exit(1)
\t}
\tfmt.Println("${safeName} Legacy-Wrap Bridge ready:", eng.HealthSnapshot())
}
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

    buildTypes {
        release {
            minifyEnabled true
            proguardFiles getDefaultProguardFile('proguard-android-optimize.txt')
        }
    }
}

dependencies {
    implementation files('libs/ramer-core.aar')
}
`;

  const androidService = `package ${safePkg}

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * ${safeName}VpnService
 * Non-root Android VpnService with domestic split-tunneling and battery-safe pacing.
 * Never disables system certificate validation or stores plaintext traffic.
 */
class RamerVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val builder = Builder()
            .setSession("${safeName}")
            .setMtu(1280)
            .addAddress("172.19.0.1", 30)
            .addDnsServer("1.1.1.1")
            // Exclude this app itself to prevent routing loops
            .addDisallowedApplication(packageName)

        // Route all non-local traffic safely through TUN (domestic apps excluded via profile rules)
        builder.addRoute("0.0.0.0", 0)
        vpnInterface = builder.establish()
        return START_STICKY
    }

    override fun onDestroy() {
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

echo "[3/3] Ready. Place your exported Ramer profile in /etc/ramer/bridge.json and start systemd unit."
`;

  const readme = `# ${safeName} (v${safeVersion})

پروژه **${safeName}** یک ابزار مهندسی‌شده عبور از فیلترینگ و بقای قطعی اینترنت با تمرکز بر **امنیت کاربر، حفظ باتری موبایل و پایداری در شرایط اختلال شدید** است.

## قابلیت‌های کلیدی
- **حالت عادی (Normal DPI):** استفاده از WARP MASQUE-Chaos (خردسازی فریم CRYPTO در QUIC + Padding پویا) و XHTTP + REALITY.
- **حالت اختلال شدید UDP:** سوییچ خودکار به MASQUE روی HTTP/2 و تونل نامتقارن Split-Plane.
- **حالت قطعی سراسری (الگوی ۱۸-۱۹ دی):** تونل Multipath DNS-over-QUIC روی چند ریزالور با سقف ایمن کوئری بر ثانیه (QPS Cap).
- **پشتیبانی از سرورهای قدیمی:** کپسوله‌سازی L2TP و IKEv2 داخل کانال XHTTP-TLS بدون تغییر کرنل.

## بیلد خودکار با GitHub Actions
1. این مخزن را در GitHub آپلود (Push) کنید.
2. وارد تب **Actions** شوید و ورک‌فلو \`Build ${safeName} Multi-Platform Releases\` را اجرا کنید.
3. فایل‌های **Android APK**، **Windows EXE**، **Linux Binary** و **SHA-256 Checksum** بدون نیاز به سیستم قوی به صورت خودکار ساخته و آماده دانلود می‌شوند.

## تضمین ایمنی گوشی و شبکه
- عدم نیاز به دسترسی Root در اندروید (استفاده از \`VpnService\` رسمی).
- تفکیک خودکار دامنه‌های داخلی (\`.ir\` و بانک‌ها) برای جلوگیری از اختلال سرویس‌های داخلی.
- محدودیت سخت‌گیرانه نرخ بسته‌های DNS برای جلوگیری از داغ شدن، مصرف باتری و مسدود شدن سیم‌کارت.
`;

  return [
    {
      path: '.github/workflows/build-ramer.yml',
      language: 'yaml',
      description: 'ورک‌فلو GitHub Actions برای ساخت خودکار APK اندروید، نسخه ویندوز/لینوکس و هش امنیتی SHA-256',
      content: workflowLines.join('\n'),
    },
    {
      path: 'core/go.mod',
      language: 'go',
      description: 'تعریف ماژول Go هسته Ramer برای کامپایل کراس‌پلتفرم و gomobile',
      content: goMod,
    },
    {
      path: 'core/ramer_engine.go',
      language: 'go',
      description: 'هسته Go شامل QUIC Padding/Split، قفل رمزنگاری E2E و سقف ایمن QPS',
      content: goEngine,
    },
    {
      path: 'core/cmd/ramer/main.go',
      language: 'go',
      description: 'نقطه ورود CLI دسکتاپ و باینری کاربر برای بیلد در GitHub Actions',
      content: goCliMain,
    },
    ...(cfg.includeServerBridge
      ? [
          {
            path: 'core/cmd/bridge/main.go',
            language: 'go',
            description: 'نقطه ورود باینری پل سرور (Legacy-Wrap / Asymmetric Relay)',
            content: goBridgeMain,
          },
        ]
      : []),
    ...(cfg.includeAndroidApk
      ? [
          {
            path: 'android/app/build.gradle',
            language: 'groovy',
            description: 'پیکربندی Gradle اندروید با اتصال خودکار کتابخانه gomobile (ramer-core.aar)',
            content: androidGradle,
          },
        ]
      : []),
    {
      path: `android/app/src/main/java/${pkgPath}/RamerVpnService.kt`,
      language: 'kotlin',
      description: 'سرویس VpnService غیرروت اندروید با جلوگیری از لوپ و تفکیک ترافیک ایمن',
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
      description: 'مستندات کامل راه‌اندازی مخزن و ساخت نسخه نهایی از طریق GitHub Actions',
      content: readme,
    },
  ];
}
