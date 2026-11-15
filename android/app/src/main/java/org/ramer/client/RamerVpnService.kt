package org.ramer.client

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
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
 * main-thread-safe shutdown, and generous connection verification watchdog.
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
    private val nativeLifecycleLock = Any()
    private val stopExecutor = Executors.newSingleThreadExecutor()

    @Volatile
    private var sessionToken: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            shutdownTunnelAndService(null, "disconnected")
            return START_NOT_STICKY
        }

        val profileJson = intent?.getStringExtra(EXTRA_PROFILE_JSON)
            ?: """{"mode":"warp","regime":"normal","endpoint":"162.159.192.1:2408","connect_timeout_sec":60,"fragment_size":5,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true}"""

        var tunnelMode = "warp"
        var tunnelRegime = "normal"
        var modeLabel = "WARP رایگان"
        var timeoutSec = 60
        try {
            val obj = JSONObject(profileJson)
            timeoutSec = obj.optInt("connect_timeout_sec", 60).coerceIn(15, 120)
            tunnelMode = obj.optString("mode", "warp")
            tunnelRegime = obj.optString("regime", "normal")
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

        // Call startForeground immediately to comply with Android OS foreground service timing
        updateNotification("در حال برقراری اتصال ($modeLabel)...", "در حال آماده‌سازی تونل امن...")

        val tunMtu = if (tunnelMode == "warp" && tunnelRegime in listOf("mci", "severe", "blackout")) {
            1200
        } else {
            1280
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
        val tunFd = established?.detachFd() ?: -1

        if (tunFd <= 0) {
            shutdownTunnelAndService("ایجاد رابط VPN در سیستم ناموفق بود.", "failed")
            return START_NOT_STICKY
        }

        isServiceRunning = true
        currentConnectionState = "connecting"
        notifyStateChanged(connected = true, state = "connecting", errorMsg = null)

        Thread({
            try {
                val err = synchronized(nativeLifecycleLock) {
                    if (sessionToken != myToken) {
                        return@synchronized ""
                    }
                    stopActiveCoreLocked()
                    if (sessionToken != myToken) {
                        return@synchronized ""
                    }
                    RamerNative.startTunnel(tunFd, profileJson)
                }
                if (err.isNotEmpty() && sessionToken == myToken) {
                    shutdownTunnelAndService(err, "failed")
                }
            } catch (t: Throwable) {
                if (sessionToken == myToken) {
                    shutdownTunnelAndService(t.message ?: "خطای غیرمنتظره در هسته بومی", "failed")
                }
            }
        }, "ramvpn-core").start()

        // Watchdog thread: patient timeout with graceful error notification
        Thread({
            val deadlineMs = System.currentTimeMillis() + (timeoutSec + 4) * 1000L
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
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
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
        sessionToken = 0L
        isServiceRunning = false
        currentConnectionState = "disconnected"
        stopExecutor.execute {
            synchronized(nativeLifecycleLock) {
                stopActiveCoreLocked()
            }
        }
        stopExecutor.shutdown()
        super.onDestroy()
    }

    private fun shutdownTunnelAndService(errorMsg: String?, finalState: String) {
        sessionToken = 0L
        isServiceRunning = false
        currentConnectionState = finalState
        try {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        } catch (_: Throwable) {
        }
        notifyStateChanged(connected = false, state = finalState, errorMsg = errorMsg)

        // Never block the Android Main Thread calling native Go StopTunnel(); serialize cleanly off-thread
        try {
            stopExecutor.execute {
                synchronized(nativeLifecycleLock) {
                    stopActiveCoreLocked()
                }
                try {
                    stopSelf()
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
            try {
                stopSelf()
            } catch (_: Throwable) {
            }
        }
    }

    private fun stopActiveCoreLocked() {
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
        try {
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
        } catch (_: Throwable) {
        }
    }
}
