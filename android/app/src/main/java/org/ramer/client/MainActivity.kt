package org.ramer.client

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
import android.view.View
import android.view.WindowManager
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
import org.json.JSONObject
import java.util.Locale

class MainActivity : AppCompatActivity() {
    companion object {
        private const val PREFS_NAME = "ramer_android_prefs_v2"
        private const val KEY_ACTIVE_PROFILE = "active_profile_json"
        private const val KEY_REGIME = "active_regime"
    }

    private var isConnected = false
    private var activeTab = 0
    private var currentRegime = "severe"
    private var warpCreds: WarpCredentials? = null
    private var resolversList = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS.toMutableList()
    private var qpsPerResolver = 8
    private var maxConcurrentPaths = 4
    private var guardrails = SafetyGuardrailsState()
    private var currentNativeProfileJson = ""
    private var warpAdvancedVisible = false

    private val uiHandler = Handler(Looper.getMainLooper())

    // Top & Hero views
    private lateinit var headerBadgeText: TextView
    private lateinit var transportChipText: TextView
    private lateinit var heroCard: LinearLayout
    private lateinit var connectButton: LinearLayout
    private lateinit var connectIconText: TextView
    private lateinit var connectButtonLabel: TextView
    private lateinit var statusText: TextView
    private lateinit var statsSubText: TextView
    private lateinit var downTrafficText: TextView
    private lateinit var upTrafficText: TextView

    // Tab containers & bottom nav buttons
    private lateinit var tabWarp: LinearLayout
    private lateinit var tabHardener: LinearLayout
    private lateinit var tabBlackout: LinearLayout
    private lateinit var tabProfile: LinearLayout
    private lateinit var navWarp: Button
    private lateinit var navHardener: Button
    private lateinit var navBlackout: Button
    private lateinit var navProfile: Button

    // Tab 0: WARP
    private lateinit var activeStrategyText: TextView
    private lateinit var regimeNormalBtn: Button
    private lateinit var regimeSevereBtn: Button
    private lateinit var regimeBlackoutBtn: Button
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

    // Tab 1: Hardener & Legacy
    private lateinit var btnSubV2ray: Button
    private lateinit var btnSubLegacy: Button
    private lateinit var panelV2ray: LinearLayout
    private lateinit var panelLegacy: LinearLayout
    private lateinit var btnLoadSampleUri: Button
    private lateinit var proxyUriInput: EditText
    private lateinit var hardenerModeSpinner: Spinner
    private lateinit var customSniInput: EditText
    private lateinit var chkFragmentPackets: CheckBox
    private lateinit var chkRandomizePath: CheckBox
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

    // Tab 3: Profile
    private lateinit var coreVersionText: TextView
    private lateinit var profileInput: EditText
    private lateinit var btnSaveProfile: Button
    private lateinit var btnResetProfile: Button
    private lateinit var btnConnectFromProfile: Button

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val running = intent?.getBooleanExtra(RamerVpnService.EXTRA_CONNECTED, false) ?: false
            isConnected = running
            updateHeroConnectionUI(running, if (running) null else "قطع شد")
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
                    val transport = obj.optString("transport", "TUN فعال")
                    upTrafficText.text = String.format(Locale.US, "%.1f KB", upKb)
                    downTrafficText.text = String.format(Locale.US, "%.1f KB", downKb)
                    transportChipText.text = if (warpOk) "WARP تایید شد" else transport
                    transportChipText.setTextColor(Color.parseColor(if (warpOk) "#34D399" else "#FBBF24"))
                    statsSubText.text = transport
                    if (warpOk) {
                        statusText.text = "متصل و ایمن (WARP-Chaos)"
                        connectButton.setBackgroundResource(R.drawable.bg_power_connected)
                        heroCard.setBackgroundResource(R.drawable.bg_card_accent)
                    }
                } catch (_: Throwable) {
                }
                uiHandler.postDelayed(this, 1200)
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
        setupTabsAndNav()
        setupWarpTab()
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
        updateRegimeUI()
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
        regimeNormalBtn = findViewById(R.id.regimeNormalBtn)
        regimeSevereBtn = findViewById(R.id.regimeSevereBtn)
        regimeBlackoutBtn = findViewById(R.id.regimeBlackoutBtn)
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

        btnSubV2ray = findViewById(R.id.btnSubV2ray)
        btnSubLegacy = findViewById(R.id.btnSubLegacy)
        panelV2ray = findViewById(R.id.panelV2ray)
        panelLegacy = findViewById(R.id.panelLegacy)
        btnLoadSampleUri = findViewById(R.id.btnLoadSampleUri)
        proxyUriInput = findViewById(R.id.proxyUriInput)
        hardenerModeSpinner = findViewById(R.id.hardenerModeSpinner)
        customSniInput = findViewById(R.id.customSniInput)
        chkFragmentPackets = findViewById(R.id.chkFragmentPackets)
        chkRandomizePath = findViewById(R.id.chkRandomizePath)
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
        currentRegime = prefs.getString(KEY_REGIME, "blackout") ?: "blackout"
        val savedJson = prefs.getString(KEY_ACTIVE_PROFILE, null)
        currentNativeProfileJson = savedJson ?: RamerConfigEngine.buildNativeTunnelProfile(
            mode = "warp",
            regime = currentRegime,
            endpoint = "162.159.192.1:2408",
            sni = "",
            sharedSecret = "ramer-default-session-key",
            fragmentSize = 5,
            maxQps = 8,
            resolvers = resolversList,
            domesticSplit = true,
            enforceE2E = true,
            antiAmp = true
        )
        profileInput.setText(currentNativeProfileJson)
    }

    private fun saveActiveProfile(json: String) {
        currentNativeProfileJson = json
        profileInput.setText(json)
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ACTIVE_PROFILE, json)
            .putString(KEY_REGIME, currentRegime)
            .apply()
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
            "${it.ip}:${it.port} · ${it.label}"
        }
        warpEndpointSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, epLabels)
        warpEndpointSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                val chosen = RamerConfigEngine.CLEAN_WARP_ENDPOINTS[pos]
                warpIpInput.setText(chosen.ip)
                warpPortInput.setText(chosen.port.toString())
                scanResultsText.text = "نقطه پایانی فعال: ${chosen.ip}:${chosen.port} (${chosen.label})"
                refreshWarpJsonPreview()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        regimeNormalBtn.setOnClickListener {
            currentRegime = "normal"
            updateRegimeUI()
            refreshWarpJsonPreview()
        }
        regimeSevereBtn.setOnClickListener {
            currentRegime = "severe"
            updateRegimeUI()
            refreshWarpJsonPreview()
        }
        regimeBlackoutBtn.setOnClickListener {
            currentRegime = "blackout"
            updateRegimeUI()
            refreshWarpJsonPreview()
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
            btnGenerateWarp.text = "در حال ثبت‌نام..."
            Thread({
                val creds = RamerConfigEngine.registerWarpCredentials()
                runOnUiThread {
                    warpCreds = creds
                    btnGenerateWarp.isEnabled = true
                    btnGenerateWarp.text = "ساخت کلید WARP"
                    warpCredsInfoText.text =
                        "${creds.statusNote}\nIP تونل: ${creds.ipv4} · ClientID: ${creds.reserved}"
                    refreshWarpJsonPreview()
                    Toast.makeText(this, "کلید جدید WARP آماده شد.", Toast.LENGTH_SHORT).show()
                }
            }, "ramer-warp-reg").start()
        }

        btnScanIps.setOnClickListener {
            btnScanIps.isEnabled = false
            scanResultsText.text = "در حال تست سرعت IPهای کلودفلر روی اپراتور فعلی..."
            Thread({
                val results = RamerConfigEngine.scanCleanEndpoints()
                val summary = results.take(3).joinToString(" | ") { r ->
                    if (r.reachable) "${r.endpoint.ip}:${r.endpoint.port} (${r.latencyMs}ms)" else "${r.endpoint.ip} (بسته)"
                }
                val best = results.firstOrNull { it.reachable }
                runOnUiThread {
                    btnScanIps.isEnabled = true
                    if (best != null) {
                        warpIpInput.setText(best.endpoint.ip)
                        warpPortInput.setText(best.endpoint.port.toString())
                        scanResultsText.text = "بهترین انتخاب: ${best.endpoint.ip}:${best.endpoint.port} (${best.latencyMs}ms)\n$summary"
                        refreshWarpJsonPreview()
                        Toast.makeText(
                            this,
                            "تمیزترین IP انتخاب شد: ${best.endpoint.ip} (${best.latencyMs}ms)",
                            Toast.LENGTH_SHORT
                        ).show()
                    } else {
                        scanResultsText.text = "نتیجه تست: همه پورت‌ها محدودند (چرخش خودکار و TLS-Desync هنگام اتصال فعال می‌شود)"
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
            connectWithHero()
        }
    }

    private fun connectWithHero() {
        val existing = warpCreds
        if (existing != null) {
            applyWarpProfileAndConnect(existing)
            return
        }
        statusText.text = "در حال دریافت شناسه WARP کلودفلر..."
        connectButtonLabel.text = "در حال اتصال"
        connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
        transportChipText.text = "ثبت‌نام WARP"
        transportChipText.setTextColor(Color.parseColor("#FBBF24"))

        Thread({
            val creds = RamerConfigEngine.registerWarpCredentials()
            runOnUiThread {
                warpCreds = creds
                warpCredsInfoText.text =
                    "${creds.statusNote}\nIP تونل: ${creds.ipv4} · ClientID: ${creds.reserved}"
                applyWarpProfileAndConnect(creds)
            }
        }, "ramer-warp-hero").start()
    }

    private fun applyWarpProfileAndConnect(creds: WarpCredentials) {
        refreshWarpJsonPreview()
        val ip = warpIpInput.text.toString().trim().ifEmpty { "162.159.192.1" }
        val port = warpPortInput.text.toString().toIntOrNull() ?: 2408
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "warp",
            regime = currentRegime,
            endpoint = "$ip:$port",
            sni = "cloudflare-dns.com",
            sharedSecret = creds.privateKey,
            fragmentSize = if (chkH2Fallback.isChecked) 5 else 10,
            maxQps = qpsPerResolver,
            resolvers = resolversList,
            domesticSplit = chkWarpDomesticSplit.isChecked,
            enforceE2E = guardrails.enforceE2eEncryption,
            antiAmp = guardrails.antiAmplification,
            warpCreds = creds,
            warpJunkCount = if (chkCryptoSplit.isChecked) 6 else 2
        )
        applyAndConnect(nativeJson)
    }

    private fun updateRegimeUI() {
        headerBadgeText.text = "رژیم فعال: ${RamerConfigEngine.regimeTitle(currentRegime)}"
        activeStrategyText.text = RamerConfigEngine.regimeTitle(currentRegime)
        val map = listOf(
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
        if (connected) {
            connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
            heroCard.setBackgroundResource(R.drawable.bg_card_accent)
            connectIconText.setTextColor(Color.parseColor("#34D399"))
            connectButtonLabel.text = "قطع اتصال"
            statusText.text = overrideStatus ?: "در حال برقراری هندشیک WARP-Chaos..."
            statsSubText.text = "در حال تست پورت‌های امن کلودفلر..."
            transportChipText.text = "در حال اتصال"
            transportChipText.setTextColor(Color.parseColor("#FBBF24"))
        } else {
            connectButton.setBackgroundResource(R.drawable.bg_power_idle)
            heroCard.setBackgroundResource(R.drawable.bg_card)
            connectIconText.setTextColor(Color.parseColor("#CBD5E1"))
            connectButtonLabel.text = "اتصال امن"
            statusText.text = overrideStatus ?: "آماده اتصال با هسته WARP-Chaos"
            statsSubText.text = "برای شروع، دکمه بالا را لمس کنید"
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
            "asymmetric-split" to "تونل نامتقارن + TLS Fragment",
            "xhttp-reality" to "XHTTP / WebSocket + TLS Fragment",
            "cdn-ech" to "CDN + Chrome Fingerprint"
        )
        hardenerModeSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            hardenerModes.map { it.second }
        )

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
            v2rayOutputText.text = RamerConfigEngine.buildHardenedProxyJson(
                parsed = parsed,
                mode = modeKey,
                customSni = customSniInput.text.toString(),
                fragmentPackets = chkFragmentPackets.isChecked,
                randomizePath = chkRandomizePath.isChecked,
                domesticSplit = chkHardenerDomestic.isChecked
            )
        }

        btnCopyV2rayJson.setOnClickListener {
            copyToClipboard("Ramer V2Ray JSON", v2rayOutputText.text.toString())
        }

        btnApplyV2ray.setOnClickListener {
            val (parsed, err) = RamerConfigEngine.parseProxyUri(proxyUriInput.text.toString())
            if (err != null || parsed == null) {
                v2rayErrorText.text = err ?: "ابتدا لینک معتبر وارد کنید."
                v2rayErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            v2rayErrorText.visibility = View.GONE
            val sni = customSniInput.text.toString().trim().ifEmpty { parsed.sni }
            val outMode = if (parsed.scheme == "trojan") "trojan" else "vless"
            val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
                mode = outMode,
                regime = currentRegime,
                endpoint = "${parsed.host}:${parsed.port}",
                sni = sni,
                sharedSecret = parsed.idOrPassword,
                fragmentSize = if (chkFragmentPackets.isChecked) 5 else 16,
                maxQps = qpsPerResolver,
                resolvers = resolversList,
                domesticSplit = chkHardenerDomestic.isChecked,
                enforceE2E = guardrails.enforceE2eEncryption,
                antiAmp = guardrails.antiAmplification,
                proxyUuid = if (outMode == "vless") parsed.idOrPassword else "",
                proxyPassword = if (outMode == "trojan") parsed.idOrPassword else "",
                proxyNetwork = parsed.network,
                proxyPath = parsed.path,
                proxySecurity = parsed.security
            )
            applyAndConnect(nativeJson)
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
            val bridgePort = legacyBridgePortInput.text.toString().toIntOrNull() ?: 443
            if (bridgeHost.isEmpty()) {
                legacyErrorText.text = "ابتدا دامنه پل TLS را وارد کنید."
                legacyErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            legacyErrorText.visibility = View.GONE
            val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
                mode = "ramer-relay",
                regime = currentRegime,
                endpoint = "$bridgeHost:$bridgePort",
                sni = bridgeHost,
                sharedSecret = legacyPskInput.text.toString().ifEmpty { "ramer-legacy-psk" },
                fragmentSize = 5,
                maxQps = qpsPerResolver,
                resolvers = resolversList,
                domesticSplit = true,
                enforceE2E = guardrails.enforceE2eEncryption,
                antiAmp = guardrails.antiAmplification
            )
            applyAndConnect(nativeJson)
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
            val regex = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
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
            "safe" -> "وضعیت ایمنی: ایمن کامل (${audit.passedCount} از ${audit.totalChecks})"
            "caution" -> "وضعیت ایمنی: نیاز به بررسی (${audit.passedCount} از ${audit.totalChecks})"
            else -> "وضعیت ایمنی: ناامن (${audit.passedCount} از ${audit.totalChecks})"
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
        batteryImpactText.text = "باتری: ${audit.batteryImpactLabel}"

        safetyChecksContainer.removeAllViews()
        audit.checks.forEach { chk ->
            val tv = TextView(this).apply {
                val badge = when (chk.status) {
                    "pass" -> "✓"
                    "warn" -> "!"
                    else -> "✗"
                }
                text = "$badge ${chk.title}\n   ${chk.detail}"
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
            coreVersionText.text = "هسته بومی Go (JNI): v${RamerNative.version()} · arm64-v8a"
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
                endpoint = "162.159.192.1:2408",
                sni = "",
                sharedSecret = "ramer-default-session-key",
                fragmentSize = 5,
                maxQps = 8,
                resolvers = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS,
                domesticSplit = true,
                enforceE2E = true,
                antiAmp = true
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
