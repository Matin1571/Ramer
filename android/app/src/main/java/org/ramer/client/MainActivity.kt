package org.ramer.client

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
                """{"mode":"tls-fragment","regime":"blackout","fragment_size":6,"max_qps_per_resolver":8,"domestic_suffixes":[".ir"],"enforce_e2e_encryption":true,"anti_amplification_lock":true,"local_socks_addr":"127.0.0.1:10808"}"""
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
