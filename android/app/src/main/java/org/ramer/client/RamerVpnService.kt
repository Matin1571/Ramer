package org.ramer.client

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
