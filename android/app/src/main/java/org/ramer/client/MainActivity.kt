package org.ramer.client

import android.Manifest
import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.animation.ValueAnimator
import android.app.Activity
import android.app.AlertDialog
import android.app.Dialog
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.graphics.Color
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.Outline
import android.graphics.Typeface
import android.graphics.drawable.ClipDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.text.Editable
import android.text.InputType
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextPaint
import android.text.TextUtils
import android.text.TextWatcher
import android.text.method.LinkMovementMethod
import android.text.style.ClickableSpan
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewOutlineProvider
import android.view.animation.AccelerateDecelerateInterpolator
import android.view.animation.DecelerateInterpolator
import android.view.animation.LinearInterpolator
import android.view.animation.OvershootInterpolator
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import androidx.core.content.ContextCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.core.widget.CompoundButtonCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.util.Locale
import java.util.WeakHashMap
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.roundToInt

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
        private const val KEY_V2RAY_SUBSCRIPTIONS = "v2ray_subscriptions_json"
        private const val KEY_ACTIVE_V2RAY_SUB_ID = "active_v2ray_sub_id"
        private const val KEY_ACTIVE_FREE_REPO_ID = "active_v2ray_free_repo_id"
        private const val KEY_FREE_REPO_LAST_PREFIX = "free_v2ray_last_uri_"
        private const val KEY_FREE_REPO_POOL_PREFIX = "free_v2ray_pool_uris_"
        private const val KEY_FREE_V2RAY_WARNING_ACK = "free_v2ray_warning_ack_v1"
        private const val KEY_V2RAY_FRAG = "opt_v2ray_frag"
        private const val KEY_WARP_JUNK = "opt_warp_junk"
        private const val KEY_WARP_DEEP_SCAN = "opt_warp_deep_scan"
        private const val KEY_AETHER_SCAN_MODE = "aether_scan_mode"
        private const val KEY_WARP_MASQUE_DEEP_SNI = "opt_warp_masque_deep_sni"
        private const val KEY_WARP_SCAN_IP_MODE = "warp_scan_ip_mode"
        private const val KEY_AETHER_PROTO = "aether_proto"
        private const val KEY_AETHER_TRANSPORT = "aether_transport"
        private const val KEY_AETHER_H3_OPENER = "aether_h3_opener"
        private const val KEY_AETHER_NAT64_COUNTRY = "aether_nat64_country"
        private const val KEY_AETHER_HANDSHAKE_VIA = "aether_handshake_via"
        private const val KEY_DOMESTIC_SPLIT = "opt_domestic_split"
        private const val KEY_SPLIT_TUNNEL_MODE = "opt_split_tunnel_mode"
        private const val KEY_SPLIT_TUNNEL_PACKAGES = "opt_split_tunnel_packages"
        private const val KEY_KILL_SWITCH = "opt_kill_switch"
        private const val KEY_AD_BLOCKER = "opt_ad_blocker"
        private const val KEY_CUSTOM_DNS_ENABLED = "opt_custom_dns_enabled"
        private const val KEY_CUSTOM_DNS = "opt_custom_dns"
        private const val KEY_AI_UNLOCK_ENABLED = "opt_ai_unlock_enabled"
        private const val KEY_AI_UNLOCK_DNS = "opt_ai_unlock_dns"
        private const val KEY_GUARDRAILS_DEFAULT_ON_V119 = "opt_guardrails_default_on_v119"
        private const val KEY_LEGACY_HOST = "legacy_host"
        private const val KEY_LEGACY_PORT = "legacy_port"
        private const val KEY_LEGACY_USER = "legacy_user"
        private const val KEY_LEGACY_PSK = "legacy_psk"
        private const val KEY_IKEV2_SERVER_IDENTITY = "ikev2_server_identity"
        private const val KEY_IKEV2_SERVER_NAME = "ikev2_server_name"
        private const val KEY_IKEV2_AUTO_CA = "ikev2_auto_ca"
        private const val KEY_SAVED_IKEV2_LIST = "saved_ikev2_servers"
        private const val KEY_SELECTED_IKEV2_ID = "selected_ikev2_id"
        private const val LAUNCH_AD_ENABLED = false
        private const val LAUNCH_AD_DURATION_MS = 5000L
        private const val KEY_PSIPHON_MODE = "psiphon_mode"
        private const val KEY_PSIPHON_TURBO_PROTO = "psiphon_turbo_proto"
        private const val KEY_PSIPHON_DIRECT_PROTO = "psiphon_direct_proto"
        private const val KEY_PSIPHON_REGION = "psiphon_region"
        private const val KEY_PSIPHON_CDN_PROVIDER = "psiphon_cdn_provider"
        private const val KEY_PSIPHON_CDN_PROTO = "psiphon_cdn_proto"
        private const val KEY_PSIPHON_CDN_HOST = "psiphon_cdn_host"
        private const val KEY_PSIPHON_CDN_EDGE_IPS = "psiphon_cdn_edge_ips"
        private const val KEY_PSIPHON_BEAST_MODE = "psiphon_beast_mode"
        private const val KEY_PSIPHON_BEAST_WORKERS = "psiphon_beast_workers"
        private const val KEY_PSIPHON_DEEP_SCAN = "psiphon_deep_scan"
        private const val KEY_PSIPHON_VIA_AETHER = "psiphon_via_aether"
        private const val KEY_PSIPHON_PROXY_ENABLED = "psiphon_proxy_enabled"
        private const val KEY_PSIPHON_PROXY_MODE = "psiphon_proxy_mode"
        private const val KEY_PSIPHON_PROXY_HOST = "psiphon_proxy_host"
        private const val KEY_PSIPHON_PROXY_PORT = "psiphon_proxy_port"
        private const val KEY_PSIPHON_PROXY_AUTH = "psiphon_proxy_auth"
        private const val KEY_PSIPHON_PROXY_USER = "psiphon_proxy_user"
        private const val KEY_PSIPHON_PROXY_PASS = "psiphon_proxy_pass"
        private const val KEY_PSIPHON_PROXY_DOMAIN = "psiphon_proxy_domain"
        private const val KEY_PSIPHON_SSH_EP = "psiphon_ssh_ep"
        private const val KEY_PSIPHON_SSH_USER = "psiphon_ssh_user"
        private const val KEY_PSIPHON_SSH_PASS = "psiphon_ssh_pass"
        private const val KEY_TOR_VIA_AETHER = "tor_via_aether"
        private const val KEY_TOR_TUNNEL_TYPE = "tor_tunnel_type"
        private const val KEY_TOR_EXIT_COUNTRY = "tor_exit_country"
        private const val KEY_TOR_BRIDGES = "tor_bridges"
        private const val KEY_FIREFOX_ACCESS_TOKEN = "firefox_access_token"
        private const val KEY_FIREFOX_REFRESH_TOKEN = "firefox_refresh_token"
        private const val KEY_FIREFOX_PROXYPASS_JWT = "firefox_proxypass_jwt"
        private const val KEY_FIREFOX_REGION = "firefox_region"
        private const val KEY_FIREFOX_PROXY_HOST = "firefox_proxy_host"
        private const val KEY_FIREFOX_TRANSPORT = "firefox_transport"
        private const val KEY_FIREFOX_ACCOUNT_EMAIL = "firefox_account_email"
        private const val KEY_DNS_ENGINE = "dns_engine"
        private const val KEY_DNS_DOMAIN = "dns_domain"
        private const val KEY_DNS_PUBKEY = "dns_pubkey"
        private const val KEY_DNS_DOH_URL = "dns_doh_url"
        private const val KEY_DNS_PROFILE_NAME = "dns_profile_name"
        private const val KEY_DNS_TCP_MODE = "dns_tcp_mode"
        private const val KEY_DNS_TCP_MODE_STR = "dns_tcp_mode_str"
        private const val KEY_DNS_TRANSPORT = "dns_transport"
        private const val KEY_DNS_RECORD_TYPE = "dns_record_type"
        private const val KEY_DNS_COUNTRY = "dns_country"
        private const val KEY_DNS_RESOLVER_MODE = "dns_resolver_mode"
        private const val KEY_DNS_DISCOVERY_LIST = "dns_discovery_list"
        private const val KEY_DNS_MAX_QNAME = "dns_max_qname"
        private const val KEY_DNS_MAX_LABELS = "dns_max_labels"
        private const val KEY_DNS_CLIENT_ID_SIZE = "dns_client_id_size"
        private const val KEY_DNS_RPS = "dns_rps"
        private const val KEY_DNS_IDLE_TIMEOUT = "dns_idle_timeout"
        private const val KEY_DNS_KEEPALIVE = "dns_keepalive"
        private const val KEY_DNS_UDP_TIMEOUT = "dns_udp_timeout"
        private const val KEY_DNS_PAYLOAD_SIZE = "dns_payload_size"
        private const val KEY_DNS_MAX_ANSWER = "dns_max_answer"
        private const val KEY_DNS_SAFE_QNAME = "dns_safe_qname"
        private const val KEY_DNS_SOCKS_USER = "dns_socks_user"
        private const val KEY_DNS_SOCKS_PASS = "dns_socks_pass"
        private const val KEY_DNS_BUNDLED_IR = "dns_bundled_ir"
        private const val KEY_DNS_SSH_ENABLED = "dns_ssh_enabled"
        private const val KEY_DNS_SSH_HOST = "dns_ssh_host"
        private const val KEY_DNS_SSH_PORT = "dns_ssh_port"
        private const val KEY_DNS_SSH_USER = "dns_ssh_user"
        private const val KEY_DNS_SSH_PASS = "dns_ssh_pass"
        private const val KEY_DNS_SSH_PRIV_KEY = "dns_ssh_priv_key"
        private const val KEY_DNS_SSH_PASSPHRASE = "dns_ssh_passphrase"
        private const val KEY_DNS_RESOLVERS_LIST = "dns_resolvers_list"
        private const val KEY_DNS_ACTIVE_RESOLVERS_LIST = "dns_active_resolvers_list"
        private const val KEY_DNS_MAX_SELECTED_RESOLVERS = "dns_max_selected_resolvers"
        private const val KEY_DNS_QPS = "dns_qps_per_resolver"
        private const val KEY_SAVED_DNS_PROFILES = "saved_dns_profiles"
        private const val KEY_SELECTED_DNS_PROFILE_ID = "selected_dns_profile_id"
        private const val KEY_APP_THEME = "app_theme"
        private const val KEY_AETHER_CUSTOM_ENABLED = "aether_custom_enabled"
        private const val KEY_AETHER_FAST_CONNECT = "aether_fast_connect"
        private const val KEY_AETHER_CUSTOM_IP = "aether_custom_ip"
        private const val KEY_AETHER_CUSTOM_PORT = "aether_custom_port"
        private const val KEY_AETHER_MASQUE_SNI = "aether_masque_sni"
        private const val KEY_CONNECTION_MODE = "connection_mode"
        private const val KEY_PROXY_LISTEN_IP = "proxy_listen_ip"
        private const val KEY_PROXY_SOCKS_PORT = "proxy_socks_port"
        private const val KEY_PROXY_HTTP_PORT = "proxy_http_port"
        private const val KEY_PROXY_AUTH_USER = "proxy_auth_user"
        private const val KEY_PROXY_AUTH_PASS = "proxy_auth_pass"
        private const val KEY_WARP_PSIPHON_POLICY_ACCEPTED = "warp_psiphon_policy_accepted_v1"
        private const val KEY_WARP_PSIPHON_FIRST_PROMPT_SHOWN = "warp_psiphon_first_prompt_v1"
        private const val WARP_PRIVACY_POLICY_URL = "https://www.cloudflare.com/application/privacypolicy/"
        private const val PSIPHON_PRIVACY_POLICY_URL = "https://psiphon.ca/en/privacy.html"
        private const val SUB_AUTO_REFRESH_INTERVAL_MS = 60L * 60L * 1000L
        private const val TELEGRAM_CHANNEL_URL = "https://t.me/RamAINews"
        private const val X_CHANNEL_URL = "https://x.com/Ram_Newss"
    }

    private fun appPrefs(): SharedPreferences = RamerSecurePrefs.open(this)

    private fun isDeviceWarmOrSaver(): Boolean {
        return try {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
            val saver = pm.isPowerSaveMode
            val warm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                pm.currentThermalStatus >= PowerManager.THERMAL_STATUS_MODERATE
            } else {
                false
            }
            saver || warm
        } catch (_: Throwable) {
            false
        }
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
    private var currentLang: String = AppI18n.LANG_FA
    private var pendingNoticeText: String = ""
    private var pendingNoticeUntilMs: Long = 0L
    private var selectedWarpEndpointIdx = 0
    private var aetherProto = "auto"
    private var aetherTransport = "auto"
    private var aetherH3Opener = "auto"
    private var aetherNat64Country = "off"
    private var aetherHandshakeVia = "off"
    private var aetherAdvancedSectionOpen = false
    private var ikev2AddConfigSectionOpen = false
    private var torAdvancedSectionOpen = false
    private var torTunnelType = "auto"
    private var torExitCountry = "auto"
    private var firefoxRegion = "auto"
    private var firefoxTransport = "auto"
    private var firefoxAccountEmail = ""
    private var firefoxAccessToken = ""
    private var firefoxRefreshToken = ""
    private var firefoxProxyPassJwt = ""
    private var firefoxAdvancedSectionOpen = false
    private var psiphonProxySectionOpen = false
    private val firefoxPingCache = java.util.concurrent.ConcurrentHashMap<String, Int>()
    private val quickPickerCountryCache = java.util.concurrent.ConcurrentHashMap<String, String>()
    private val firefoxLiveLocationHosts = java.util.concurrent.ConcurrentHashMap<String, Pair<String, Int>>()
    @Volatile
    private var firefoxLiveHostsFetchedMs = 0L
    @Volatile
    private var torLiveExitCountry = ""
    @Volatile
    private var torLastCountryProbeMs = 0L
    @Volatile
    private var torCountryProbeInFlight = false
    @Volatile
    private var torPreferLiveCountryAfterNym = false
    private data class LiveIpInfo(
        val ip: String = "",
        val countryCode: String = "",
        val countryName: String = "",
        val city: String = "",
        val region: String = "",
        val lat: Double? = null,
        val lon: Double? = null,
        val org: String = "",
        val isp: String = "",
        val asn: String = "",
        val ipTypeLabel: String = "",
        val source: String = ""
    )
    @Volatile
    private var cachedLiveIpInfo: LiveIpInfo? = null
    @Volatile
    private var cachedLiveIpCountryKey = ""
    @Volatile
    private var cachedLiveIpFetchedAtMs = 0L
    @Volatile
    private var liveIpFetchInFlight = false
    @Volatile
    private var liveIpFetchGeneration = 0
    @Volatile
    private var liveIpAutoProbedForSinceMs = 0L
    @Volatile
    private var liveIpVerifiedForSinceMs = 0L
    @Volatile
    private var lastStatsBytesUp = 0L
    @Volatile
    private var lastStatsBytesDown = 0L
    private val liveIpWaiters = mutableListOf<(LiveIpInfo?) -> Unit>()
    private var lastAppliedFirefoxProxyHost = ""
    private var warpScanIpMode = "all" // "all" | "ipv4" | "ipv6"
    private var aetherScanMode = "balanced" // "turbo" | "balanced" | "thorough" | "verified" | "ironclad"
    private var connectionMode = "vpn" // "vpn" | "proxy"
    private var isSyncingProxyFields = false
    private var pendingFileImportTarget = "v2ray" // "v2ray_sub" | "v2ray" | "dns"
    private var pendingQrImportTarget = "v2ray" // "v2ray_sub" | "v2ray" | "dns"

    private var savedWarpEndpoint = ""
    private var warpCreds: WarpCredentials? = null
    private var savedV2rayUris = mutableListOf<String>()
    private var savedV2raySubscriptions = mutableListOf<V2raySubscriptionData>()
    private var activeV2raySubId = ""
    private var activeFreeRepoId = ""
    private var activeV2rayGroup = "manual" // "manual" | "free" | subscription id
    private var v2rayManualEditorOpen = false
    private var v2rayAdvancedFieldsOpen = false
    private var isSyncingV2rayFields = false
    @Volatile
    private var v2raySubFetchInFlight = false
    @Volatile
    private var subAutoRefreshInFlight = false
    private var lastSubAutoCheckElapsedMs = 0L
    @Volatile
    private var freeRepoResolvingInFlight = false
    private var warpPsiphonPolicyDialog: AlertDialog? = null
    private var ikev2UriImportDialog: AlertDialog? = null
    private var freeV2rayWarningDialog: AlertDialog? = null
    private var freeV2rayWarningTick: Runnable? = null
    @Volatile
    private var freeRepoPoolRefreshInFlight = false
    @Volatile
    private var homeLivePingInFlight = false
    private var lastConnectedPingAttemptId = -1L
    private var lastLivePingMs: Long = -1L
    private var lastLivePingError: Boolean = false
    private var activeFreeRepoServerUri = ""
    private var activeFreeRepoServers = mutableListOf<String>()
    private val freeRepoPingCache = mutableMapOf<String, String>()
    private val freeRepoCountryCache = java.util.concurrent.ConcurrentHashMap<String, String>()
    private var activeFreeServerSwitcherRefreshUi: (() -> Unit)? = null
    @Volatile
    private var v2rayDelayBatchId = 0L
    @Volatile
    private var freeRepoModalBatchId = 0L
    @Volatile
    private var ikev2DelayBatchId = 0L
    private val v2rayDelayCache = mutableMapOf<String, String>()
    private var savedIkev2Servers = mutableListOf<JSONObject>()
    private var selectedIkev2Id = ""
    private val ikev2DelayCache = mutableMapOf<String, String>()
    private val delayTestExecutor = Executors.newFixedThreadPool(3)
    private val statsExecutor = Executors.newSingleThreadExecutor()
    @Volatile
    private var cachedCoreVersion = "3.3.0"
    @Volatile
    private var coreVersionLoaded = false
    @Volatile
    private var connectAttemptId = 0L
    private var resolversList = RamerConfigEngine.EXTENDED_OFFLINE_RESOLVERS.toMutableList()
    private var activeResolversList = RamerConfigEngine.EXTENDED_OFFLINE_RESOLVERS.take(4).toMutableList()
    private var maxSelectedResolvers = 4
    private var qpsPerResolver = 4
    private var dnsEngine = "soar"
    private var dnsTransport = "udp"
    private var dnsRecordType = ""
    private var dnsTcpMode = "auto"
    private var dnsCountry = "IR"
    private var dnsResolverMode = "roundrobin"
    private var dnsDiscoveryList = "soar"
    private var dnsAdvancedSectionOpen = false
    private var dnsSshSectionOpen = false
    @Volatile
    private var dnsScanInFlight = false
    @Volatile
    private var dnsConfigPingInFlight = false
    private val resolverPingCache = mutableMapOf<String, String>()
    private val v2rayParsedCache = HashMap<String, ParsedProxy?>()
    private data class V2rayNodeRowHolder(val uri: String, val parsed: ParsedProxy?, val row: LinearLayout, val tv: TextView, val pingBtn: Button)
    private data class Ikev2RowHolder(val id: String, val name: String, val host: String, val port: Int, val user: String, val srvId: String, val row: LinearLayout, val tv: TextView, val pingBtn: Button)
    private data class FreeRepoRowHolder(val repoId: String, val title: String, val card: LinearLayout, val titleTv: TextView, val badgeTv: TextView)
    private val v2raySubNodeHolders = mutableListOf<V2rayNodeRowHolder>()
    private val v2rayManualNodeHolders = mutableListOf<V2rayNodeRowHolder>()
    private val ikev2RowHolders = mutableListOf<Ikev2RowHolder>()
    private val freeRepoRowHolders = mutableListOf<FreeRepoRowHolder>()
    private var savedDnsProfiles = mutableListOf<DnsTunnelProfile>()
    private var selectedDnsProfileId = ""
    private var editingDnsProfileId = ""
    private var isSyncingDnsFields = false
    private var dnsScanLimitPreset = 10000 // 500 | 10000 | 100000 | 1000000 | -1 (All) | -2 (Custom)
    private var dnsScanWorkers = 64
    private var dnsScanSource = "all" // "all" | "slipnet" | "ir" | "custom"
    private val dnsSearchResults = mutableListOf<JSONObject>()
    private val selectedSearchResolvers = LinkedHashSet<String>()
    private val dnsImportedPoolResolvers = mutableListOf<String>()
    private var currentNativeProfileJson = ""
    private var rawProfileVisible = false
    private var splitTunnelMode = "all" // "all" | "include" | "exclude"
    private var splitTunnelPackages = LinkedHashSet<String>()
    private var suppressSettingChangePrompt = false

    private var psiphonMode = "auto" // "auto" | "turbo-steady" | "direct" | "conduit" | "cdn-fronting"
    private var psiphonBeastWorkers = 50
    private var psiphonTurboProto = "auto"
    private var psiphonDirectProto = "auto"
    private var psiphonRegion = "auto"
    private var psiphonCdnProvider = "auto"
    private var psiphonCdnProto = "auto"

    @Volatile
    private var vpnConsentPending = false
    @Volatile
    private var warpRegistrationInFlight = false

    private val uiHandler = Handler(Looper.getMainLooper())

    private var activeOrbAnimator: Animator? = null
    private var splashAnimator: Animator? = null
    private var splashDismissed = false
    private var launchAdShownThisSession = false
    private var launchAdDismissed = false
    private var launchAdStartElapsedMs = 0L
    private var lastAnimatedState: String = ""
    private var lastMainTabIdx: Int = -1
    private val themeBgMap = WeakHashMap<View, String>()
    private val themeTextBaseColors = WeakHashMap<TextView, Int>()
    private val tileStyleCache = WeakHashMap<View, String>()
    private var v2raySubVisibleLimit = 60
    private var lastRenderedSubIdForLimit = ""
    private var dockBlurBitmap: Bitmap? = null
    private var dockBlurAttachedBitmap: Bitmap? = null
    private var dockBlurCanvas: Canvas? = null
    private var dockBlurPixels: IntArray? = null
    private var dockBlurWork: IntArray? = null
    private var dockBlurScheduled = false
    private var isUpdatingDockBlur = false
    private var lastDockBlurAtMs = 0L
    private var lastDockBlurScrollY = -1
    private var dockBlurTailRunnable: Runnable? = null

    // 5-Second Auto-Dismiss Launch Ad Overlay
    private lateinit var launchAdOverlay: FrameLayout
    private lateinit var launchAdBadgeText: TextView
    private lateinit var launchAdCountdownText: TextView
    private lateinit var launchAdCardContainer: FrameLayout
    private lateinit var launchAdWebView: WebView
    private lateinit var launchAdImageView: ImageView
    private lateinit var launchAdFallbackPanel: LinearLayout
    private lateinit var launchAdTitleText: TextView
    private lateinit var launchAdDescText: TextView
    private lateinit var launchAdCtaText: TextView
    private lateinit var launchAdProgressBar: ProgressBar

    // Launch Splash Overlay
    private lateinit var splashOverlay: FrameLayout
    private lateinit var launchSplashView: LaunchSplashView
    private lateinit var splashPulseRing: View
    private lateinit var splashHaloSpinner: View
    private lateinit var splashLogoImage: ImageView
    private lateinit var splashTitleText: TextView
    private lateinit var splashSubtitleText: TextView
    private lateinit var splashProgressBar: ProgressBar

    // Header & Containers
    private lateinit var rootContainer: LinearLayout
    private lateinit var workspaceFrame: FrameLayout
    private lateinit var mainWorkspaceScroll: ScrollView
    private lateinit var headerGlassBar: LinearLayout
    private lateinit var headerTitleText: TextView
    private lateinit var headerSubtitleText: TextView
    private lateinit var btnHeaderTelegram: ImageView
    private lateinit var btnHeaderDonate: ImageView
    private lateinit var transportChipText: TextView

    // Tabs & Bottom Navigation
    private lateinit var tabConnect: LinearLayout
    private lateinit var tabConfigs: LinearLayout
    private lateinit var tabSettings: LinearLayout
    private lateinit var bottomDockGlassShell: FrameLayout
    private lateinit var bottomDockBlurBackdrop: ImageView
    private lateinit var bottomNavDock: LinearLayout
    private lateinit var navConnect: Button
    private lateinit var navConfigs: Button
    private lateinit var navSettings: Button

    // Tab 0: Connect Hero & Pickers
    private lateinit var homeBackdropView: HomeBackdropView
    private lateinit var heroCard: LinearLayout
    private lateinit var orbCanvasView: ConnectOrbView
    private lateinit var orbPulseRingOuter: View
    private lateinit var orbPulseRingInner: View
    private lateinit var orbHaloSpinner: View
    private lateinit var connectButton: LinearLayout
    private lateinit var connectIconImage: ImageView
    private lateinit var connectButtonLabel: TextView
    private lateinit var statusText: TextView
    private lateinit var connectedCountryBadge: LinearLayout
    private lateinit var connectedFlagImage: ImageView
    private lateinit var connectedFlagText: TextView
    private lateinit var connectedCountryNameText: TextView
    private lateinit var connectedCountryInfoBtn: TextView
    private lateinit var connectionTimerText: TextView
    private lateinit var homeLivePingBadge: LinearLayout
    private lateinit var homeLivePingText: TextView
    private lateinit var btnHomeSwitchFreeServer: Button
    private lateinit var statsSubText: TextView
    private lateinit var homeErrorBanner: LinearLayout
    private lateinit var homeErrorText: TextView
    private lateinit var btnDismissError: Button
    private lateinit var downTrafficText: TextView
    private lateinit var upTrafficText: TextView

    private lateinit var protoWarpBtn: Button
    private lateinit var protoPsiphonBtn: Button
    private lateinit var protoV2rayBtn: Button
    private lateinit var protoTorBtn: Button
    private lateinit var protoLegacyBtn: Button
    private lateinit var protoDnsBtn: Button
    private lateinit var protoFirefoxBtn: Button
    private lateinit var btnHomeQuickSettings: ImageButton
    private lateinit var homeQuickFlagImage: ImageView
    private lateinit var homeProtocolSummaryText: TextView
    private lateinit var btnHomeQuickAction: Button

    private lateinit var homeRegimeHintText: TextView
    private lateinit var regimeDirectBtn: Button
    private lateinit var regimeAutoBtn: Button
    private lateinit var regimeFlowRotateBtn: Button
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
    private lateinit var subTabTor: Button
    private lateinit var subTabFirefox: Button
    private lateinit var subTabLegacy: Button
    private lateinit var subTabDns: Button
    private lateinit var panelConfigV2ray: LinearLayout
    private lateinit var panelConfigWarp: LinearLayout
    private lateinit var panelConfigPsiphon: LinearLayout
    private lateinit var panelConfigTor: LinearLayout
    private lateinit var panelConfigFirefox: LinearLayout
    private lateinit var panelConfigLegacy: LinearLayout
    private lateinit var panelConfigDns: LinearLayout
    private lateinit var switchTorViaAether: SwitchCompat
    private lateinit var torExitCountryPickerBtn: LinearLayout
    private lateinit var torExitCountryFlagImage: ImageView
    private lateinit var torExitCountryPickerText: TextView
    private lateinit var torTunnelTypePickerBtn: LinearLayout
    private lateinit var torTunnelTypePickerText: TextView
    private lateinit var btnToggleTorAdvanced: Button
    private lateinit var torAdvancedSection: LinearLayout
    private lateinit var torBridgesInput: EditText
    private lateinit var btnTorNewIdentity: Button
    private lateinit var btnTorGetBridges: Button
    private lateinit var btnTorCopyBridgesBot: Button
    private lateinit var torStatusHint: TextView
    private lateinit var btnApplyTor: Button
    private lateinit var firefoxSignedInRow: LinearLayout
    private lateinit var firefoxAccountEmailText: TextView
    private lateinit var firefoxPlanBadgeText: TextView
    private lateinit var btnFirefoxLogout: Button
    private lateinit var btnFirefoxOpenOAuth: Button
    private lateinit var btnFirefoxBrowserOAuth: Button
    private lateinit var btnFirefoxCopyOAuth: Button
    private lateinit var btnToggleFirefoxAdvanced: Button
    private lateinit var firefoxAdvancedContainer: LinearLayout
    private lateinit var firefoxLocationPickerBtn: LinearLayout
    private lateinit var firefoxLocationFlagImage: ImageView
    private lateinit var firefoxLocationPickerText: TextView
    private lateinit var firefoxTransportPickerBtn: LinearLayout
    private lateinit var firefoxTransportPickerText: TextView
    private lateinit var firefoxProxyHostInput: EditText
    private lateinit var firefoxStatusHint: TextView
    private lateinit var btnApplyFirefox: Button

    // Tab 0: V2Ray Subscription Card (Home)
    private lateinit var homeV2raySubCard: LinearLayout
    private lateinit var homeV2raySubTitleText: TextView
    private lateinit var homeV2raySubSubtitleText: TextView
    private lateinit var homeV2raySubStatusText: TextView
    private lateinit var homeV2raySubProgress: ProgressBar
    private lateinit var homeV2raySubVolumeText: TextView
    private lateinit var homeV2raySubRemainText: TextView
    private lateinit var homeV2raySubExpireText: TextView
    private lateinit var homeV2raySubNodesText: TextView
    private lateinit var btnHomeV2raySubRefresh: Button
    private lateinit var btnHomeV2raySubManage: Button

    // Tab 1A: V2Ray & Subscriptions
    private lateinit var v2raySubNameInput: EditText
    private lateinit var v2raySubUrlInput: EditText
    private lateinit var btnPasteV2raySub: Button
    private lateinit var btnAddV2raySub: Button
    private lateinit var btnImportV2raySubFile: Button
    private lateinit var btnImportV2raySubQr: Button
    private lateinit var v2raySubFeedbackText: TextView
    private lateinit var v2raySubChipsContainer: LinearLayout
    private lateinit var v2raySubSummaryCard: LinearLayout
    private lateinit var v2raySubConfigTitleText: TextView
    private lateinit var v2raySubConfigStatusText: TextView
    private lateinit var v2raySubConfigProgress: ProgressBar
    private lateinit var v2raySubConfigVolumeText: TextView
    private lateinit var v2raySubConfigRemainText: TextView
    private lateinit var v2raySubConfigExpireText: TextView
    private lateinit var v2raySubConfigUpdatedText: TextView
    private lateinit var btnRefreshActiveV2raySub: Button
    private lateinit var btnTestSubNodesDelay: Button
    private lateinit var btnSelectFastestSubV2ray: Button
    private lateinit var btnDeleteActiveV2raySub: Button
    private lateinit var v2raySubNodesLabel: TextView
    private lateinit var v2raySubNodesContainer: LinearLayout
    private lateinit var btnPasteV2rayUri: Button
    private lateinit var btnToggleV2rayManualEditor: Button
    private lateinit var btnImportV2rayFile: Button
    private lateinit var btnImportV2rayQr: Button
    private lateinit var btnShareActiveV2ray: Button
    private lateinit var v2rayManualEditorBox: LinearLayout
    private lateinit var v2rayManualListCard: LinearLayout
    private lateinit var v2rayFreeCard: LinearLayout
    private lateinit var v2rayFreeInfoText: TextView
    private lateinit var v2rayFreeReposContainer: LinearLayout
    private lateinit var btnLoadSampleUri: Button
    private lateinit var btnClearV2rayUri: Button
    private lateinit var proxyUriInput: EditText
    private lateinit var btnToggleV2rayAdvancedFields: Button
    private lateinit var v2rayAdvancedFieldsBox: LinearLayout
    private lateinit var v2rayAdvRemarksInput: EditText
    private lateinit var v2rayAdvAddressInput: EditText
    private lateinit var v2rayAdvPortInput: EditText
    private lateinit var v2rayAdvIdInput: EditText
    private lateinit var v2rayAdvEncryptionInput: EditText
    private lateinit var v2rayAdvFlowInput: EditText
    private lateinit var v2rayAdvNetworkInput: EditText
    private lateinit var v2rayAdvXhttpModeInput: EditText
    private lateinit var v2rayAdvHttpHostInput: EditText
    private lateinit var v2rayAdvXhttpPathInput: EditText
    private lateinit var v2rayAdvXhttpExtraInput: EditText
    private lateinit var v2rayAdvFinalMaskInput: EditText
    private lateinit var v2rayAdvDialModeInput: EditText
    private lateinit var v2rayAdvTargetStrategyInput: EditText
    private lateinit var chkV2rayBrowserDialer: CheckBox
    private lateinit var v2rayAdvSecurityInput: EditText
    private lateinit var v2rayAdvSniInput: EditText
    private lateinit var v2rayAdvAlpnInput: EditText
    private lateinit var v2rayAdvFpInput: EditText
    private lateinit var v2rayAdvPcsInput: EditText
    private lateinit var v2rayAdvVcnInput: EditText
    private lateinit var v2rayAdvEchInput: EditText
    private lateinit var v2rayAdvEchForceQueryInput: EditText
    private lateinit var v2rayAdvCurveInput: EditText
    private lateinit var v2rayAdvPbkInput: EditText
    private lateinit var v2rayAdvSidInput: EditText
    private lateinit var v2rayAdvSpxInput: EditText
    private lateinit var v2rayAdvPqvInput: EditText
    private lateinit var btnApplyAdvancedFieldsToUri: Button
    private lateinit var parsedSummaryText: TextView
    private lateinit var customSniInput: EditText
    private lateinit var btnSaveV2rayConfig: Button
    private lateinit var btnApplyV2ray: Button
    private lateinit var btnSelectFastestV2ray: Button
    private lateinit var btnTestAllV2rayDelay: Button
    private lateinit var btnV2rayManualMenu: Button
    private lateinit var btnV2rayFreeMenu: Button
    private lateinit var btnV2raySubMenu: Button
    private lateinit var savedConfigsContainer: LinearLayout

    // Tab 1B: Aether (MASQUE + WireGuard)
    private lateinit var savedWarpBox: LinearLayout
    private lateinit var savedWarpIpText: TextView
    private lateinit var btnClearSavedWarpIp: Button
    private lateinit var btnGenerateWarp: Button
    private lateinit var btnScanIps: Button
    private lateinit var btnScanModeBoth: Button
    private lateinit var btnScanModeIpv4: Button
    private lateinit var btnScanModeIpv6: Button
    private lateinit var aetherScanModePickerBtn: LinearLayout
    private lateinit var tvAetherScanModeTitle: TextView
    private lateinit var aetherScanModeDescText: TextView
    private lateinit var aetherScanModeValueText: TextView
    private lateinit var switchWarpMasqueDeepSni: SwitchCompat
    private lateinit var scanResultsText: TextView
    private lateinit var aetherProtoPickerBtn: LinearLayout
    private lateinit var aetherProtoValueText: TextView
    private lateinit var aetherTransportPickerBtn: LinearLayout
    private lateinit var aetherTransportValueText: TextView
    private lateinit var btnToggleAetherAdvanced: Button
    private lateinit var aetherAdvancedSection: LinearLayout
    private lateinit var aetherH3OpenerPickerBtn: LinearLayout
    private lateinit var aetherH3OpenerValueText: TextView
    private lateinit var aetherNat64PickerBtn: LinearLayout
    private lateinit var aetherNat64ValueText: TextView
    private lateinit var aetherHandshakeViaPickerBtn: LinearLayout
    private lateinit var aetherHandshakeViaValueText: TextView
    private lateinit var switchAetherFastConnect: SwitchCompat
    private lateinit var switchWarpCustomOverride: SwitchCompat
    private lateinit var warpCustomOverrideSection: LinearLayout
    private lateinit var warpIpInput: EditText
    private lateinit var warpPortInput: EditText
    private lateinit var aetherMasqueSniInput: EditText
    private lateinit var warpCredsInfoText: TextView
    private lateinit var btnApplyWarp: Button
    private lateinit var btnWarpConfigMenu: Button

    // Tab 1P: Psiphon
    private lateinit var psiphonModeAutoBtn: Button
    private lateinit var psiphonModeTurboBtn: Button
    private lateinit var psiphonModeDirectBtn: Button
    private lateinit var psiphonModeConduitBtn: Button
    private lateinit var psiphonModeCdnBtn: Button
    private lateinit var switchPsiphonViaAether: SwitchCompat
    private lateinit var tvPsiphonBeastModeTitle: TextView
    private lateinit var tvPsiphonBeastModeDesc: TextView
    private lateinit var switchPsiphonBeastMode: SwitchCompat
    private lateinit var panelPsiphonBeastWorkers: LinearLayout
    private lateinit var tvPsiphonBeastWorkersLabel: TextView
    private lateinit var tvPsiphonBeastWorkersValue: TextView
    private lateinit var seekPsiphonBeastWorkers: SeekBar
    private lateinit var tvPsiphonBeastWorkersWarn: TextView
    private lateinit var switchPsiphonDeepScan: SwitchCompat
    private lateinit var psiphonTurboSection: LinearLayout
    private lateinit var psiphonTurboProtoBtn: LinearLayout
    private lateinit var psiphonTurboProtoValueText: TextView
    private lateinit var psiphonDirectSection: LinearLayout
    private lateinit var psiphonDirectProtoBtn: LinearLayout
    private lateinit var psiphonDirectProtoValueText: TextView
    private lateinit var psiphonRegionPickerBtn: LinearLayout
    private lateinit var psiphonRegionFlagImage: ImageView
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
    private lateinit var btnTogglePsiphonProxy: Button
    private lateinit var psiphonProxyContentSection: LinearLayout
    private lateinit var chkPsiphonProxyEnabled: CheckBox
    private lateinit var radioGroupPsiphonProxyMode: RadioGroup
    private lateinit var radioPsiphonProxySystem: RadioButton
    private lateinit var radioPsiphonProxyCustom: RadioButton
    private lateinit var psiphonProxyCustomSection: LinearLayout
    private lateinit var psiphonProxyHostInput: EditText
    private lateinit var psiphonProxyPortInput: EditText
    private lateinit var chkPsiphonProxyAuth: CheckBox
    private lateinit var psiphonProxyAuthSection: LinearLayout
    private lateinit var psiphonProxyUserInput: EditText
    private lateinit var psiphonProxyPassInput: EditText
    private lateinit var psiphonProxyDomainInput: EditText
    private lateinit var psiphonSummaryText: TextView
    private lateinit var btnApplyPsiphon: Button
    private lateinit var btnPsiphonConfigMenu: Button

    // Tab 1C: IKEv2 EAP (Native Go strongSwan Engine + Multi-Server + Real Delay)
    private lateinit var btnImportIkev2Uri: Button
    private lateinit var btnLoadSampleLegacy: Button
    private lateinit var btnToggleIkev2AddConfig: Button
    private lateinit var ikev2AddConfigSection: LinearLayout
    private lateinit var switchIkev2AutoCa: SwitchCompat
    private lateinit var legacyPortInput: EditText
    private lateinit var ikev2ServerNameInput: EditText
    private lateinit var legacyHostInput: EditText
    private lateinit var ikev2ServerIdentityInput: EditText
    private lateinit var legacyUserInput: EditText
    private lateinit var legacyPskInput: EditText
    private lateinit var legacyErrorText: TextView
    private lateinit var btnSaveIkev2Server: Button
    private lateinit var btnClearIkev2Inputs: Button
    private lateinit var btnApplyLegacy: Button
    private lateinit var btnTestAllIkev2Delay: Button
    private lateinit var btnIkev2ListMenu: Button
    private lateinit var savedIkev2ServersContainer: LinearLayout

    // Tab 1D: Full-Device Blackout-Proof DNS VPN (Unbar/Soar + SlipNet/VayDNS/DNSTT/SayeDNS/DoH + SSH)
    private lateinit var safetyScoreText: TextView
    private lateinit var batteryImpactText: TextView
    private lateinit var btnNewDnsServer: Button
    private lateinit var dnsUriInput: EditText
    private lateinit var btnPasteDnsUri: Button
    private lateinit var btnImportDnsUri: Button
    private lateinit var btnClearDnsForm: Button
    private lateinit var btnImportDnsFile: Button
    private lateinit var btnImportDnsQr: Button
    private lateinit var btnShareCurrentDns: Button
    private lateinit var btnDnsServersListMenu: Button
    private lateinit var dnsUriStatusText: TextView
    private lateinit var dnsEmptyServersHint: TextView
    private lateinit var savedDnsProfilesContainer: LinearLayout
    private lateinit var dnsPoolCapacityBadge: TextView
    private lateinit var btnDnsSearchMenu: Button
    private lateinit var dnsSearchServerTargetText: TextView
    private lateinit var btnScanPreset500: Button
    private lateinit var btnScanPreset10k: Button
    private lateinit var btnScanPreset100k: Button
    private lateinit var btnScanPreset1m: Button
    private lateinit var btnScanPresetAll: Button
    private lateinit var btnScanPresetCustom: Button
    private lateinit var dnsScanCustomCountInput: EditText
    private lateinit var btnDnsScanSourcePicker: Button
    private lateinit var btnDnsScanWorkersPicker: Button
    private lateinit var btnStopDnsScan: Button
    private lateinit var btnExportDnsScanResults: Button
    private lateinit var dnsScanProgressBar: ProgressBar
    private lateinit var btnAddSelectedSearchToServer: Button
    private lateinit var dnsSearchResultsContainer: LinearLayout
    private lateinit var dnsServerSettingsOverlay: FrameLayout
    private lateinit var dnsServerSettingsDialogCard: LinearLayout
    private lateinit var dnsServerSettingsModalTitle: TextView
    private lateinit var dnsServerSettingsModalSubtitle: TextView
    private lateinit var btnCloseDnsServerSettings: Button
    private lateinit var btnSaveDnsServerSettings: Button
    private lateinit var btnShareDnsModalServer: Button
    private lateinit var btnDeleteDnsServerInModal: Button
    private lateinit var dnsEngineSoarBtn: Button
    private lateinit var dnsEngineVaydnsBtn: Button
    private lateinit var dnsEngineDnsttBtn: Button
    private lateinit var dnsEngineSayeBtn: Button
    private lateinit var dnsEngineDohBtn: Button
    private lateinit var btnDnsTransportPicker: Button
    private lateinit var btnDnsRecordTypePicker: Button
    private lateinit var btnDnsTcpModePicker: Button
    private lateinit var dnsProfileNameInput: EditText
    private lateinit var tunnelDomainInput: EditText
    private lateinit var dnsPubKeyInput: EditText
    private lateinit var dnsDohUrlInput: EditText
    private lateinit var switchDnsTcpMode: SwitchCompat
    private lateinit var switchDnsBundledIr: SwitchCompat
    private lateinit var btnToggleDnsAdvanced: Button
    private lateinit var dnsAdvancedBox: LinearLayout
    private lateinit var btnDnsCountryPicker: Button
    private lateinit var btnDnsResolverModePicker: Button
    private lateinit var btnDnsDiscoveryListPicker: Button
    private lateinit var dnsMaxQnameInput: EditText
    private lateinit var dnsMaxLabelsInput: EditText
    private lateinit var dnsClientIdSizeInput: EditText
    private lateinit var dnsRpsInput: EditText
    private lateinit var dnsIdleTimeoutInput: EditText
    private lateinit var dnsKeepaliveInput: EditText
    private lateinit var dnsUdpTimeoutInput: EditText
    private lateinit var dnsPayloadSizeInput: EditText
    private lateinit var dnsMaxAnswerInput: EditText
    private lateinit var dnsSafeQnameInput: EditText
    private lateinit var dnsSocksUserInput: EditText
    private lateinit var dnsSocksPassInput: EditText
    private lateinit var btnToggleDnsSsh: Button
    private lateinit var dnsSshBox: LinearLayout
    private lateinit var switchDnsSshEnabled: SwitchCompat
    private lateinit var dnsSshHostInput: EditText
    private lateinit var dnsSshPortInput: EditText
    private lateinit var dnsSshUserInput: EditText
    private lateinit var dnsSshPassInput: EditText
    private lateinit var dnsSshPrivKeyInput: EditText
    private lateinit var dnsSshPassphraseInput: EditText
    private lateinit var qpsLabelText: TextView
    private lateinit var qpsSeekBar: SeekBar
    private lateinit var btnScanDnsResolvers: Button
    private lateinit var btnImportDnsResolversFile: Button
    private lateinit var dnsScanStatusText: TextView
    private lateinit var dnsActiveResolversSummary: TextView
    private lateinit var newResolverInput: EditText
    private lateinit var btnAddResolver: Button
    private lateinit var resolverErrorText: TextView
    private lateinit var resolversContainer: LinearLayout
    private lateinit var btnPingDnsConfig: Button
    private lateinit var dnsConfigPingStatusText: TextView
    private lateinit var btnApplyDns: Button
    private lateinit var inAppBannerCard: LinearLayout
    private lateinit var inAppBannerText: TextView
    private var inAppBannerHideRunnable: Runnable? = null

    // Tab 2: Settings & About
    private lateinit var themeCardTitle: TextView
    private lateinit var themeCardDesc: TextView
    private lateinit var themeNightBtn: Button
    private lateinit var themeDayBtn: Button
    private lateinit var langCardTitle: TextView
    private lateinit var langCardDesc: TextView
    private lateinit var langFaBtn: Button
    private lateinit var langEnBtn: Button
    private lateinit var langRuBtn: Button
    private lateinit var langZhBtn: Button
    private lateinit var btnConnModeVpn: Button
    private lateinit var btnConnModeProxy: Button
    private lateinit var proxyConfigBox: LinearLayout
    private lateinit var proxyListenIpInput: EditText
    private lateinit var proxySocksPortInput: EditText
    private lateinit var proxyHttpPortInput: EditText
    private lateinit var proxyAuthUserInput: EditText
    private lateinit var proxyAuthPassInput: EditText
    private lateinit var proxyEndpointSummaryText: TextView
    private lateinit var btnCopyProxyEndpoints: Button
    private lateinit var timeout30Btn: Button
    private lateinit var timeout60Btn: Button
    private lateinit var timeout90Btn: Button
    private lateinit var timeout120Btn: Button
    private lateinit var timeout300Btn: Button
    private lateinit var iranBypassBadgeText: TextView
    private lateinit var splitModeAllBtn: Button
    private lateinit var splitModeIncludeBtn: Button
    private lateinit var splitModeExcludeBtn: Button
    private lateinit var splitAppsPickerRow: LinearLayout
    private lateinit var splitAppsSummaryText: TextView
    private lateinit var btnSelectSplitApps: Button
    private lateinit var chkV2rayFragment: CheckBox
    private lateinit var chkWarpJunk: CheckBox
    private lateinit var chkDomesticSplit: CheckBox
    private lateinit var switchNoDataWatchdog: SwitchCompat
    private lateinit var btnOpenFullDnsScanner: Button
    private var pendingDnsExportText: String = ""
    private lateinit var chkKillSwitch: CheckBox
    private lateinit var chkAdBlocker: CheckBox
    private lateinit var chkCustomDns: CheckBox
    private lateinit var customDnsBox: LinearLayout
    private lateinit var customDnsInput: EditText
    private lateinit var chkAiUnlock: CheckBox
    private lateinit var aiUnlockDnsBox: LinearLayout
    private lateinit var aiUnlockDnsInput: EditText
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
                val noticeMsg = intent?.getStringExtra(RamerVpnService.EXTRA_NOTICE)
                when (state) {
                    "connecting" -> {
                        connectionState = "connecting"
                        hideHomeError()
                        if (!noticeMsg.isNullOrEmpty()) {
                            pendingNoticeText = noticeMsg
                            pendingNoticeUntilMs = System.currentTimeMillis() + 5500L
                            renderHeroState()
                            statusText.setTextIfChanged(noticeMsg)
                            statsSubText.setTextIfChanged(noticeMsg)
                            showInAppBanner(noticeMsg, isError = false)
                        } else {
                            renderHeroState()
                        }
                        uiHandler.removeCallbacks(statsTicker)
                        uiHandler.post(statsTicker)
                    }
                    "connected" -> {
                        connectionState = "connected"
                        pendingNoticeText = ""
                        pendingNoticeUntilMs = 0L
                        val svcSince = RamerVpnService.getConnectedSinceEpochMs(this@MainActivity)
                        if (svcSince > 0L) {
                            connectedSinceMs = svcSince
                        } else if (connectedSinceMs == 0L) {
                            connectedSinceMs = System.currentTimeMillis()
                        }
                        hideHomeError()
                        renderHeroState()
                        uiHandler.removeCallbacks(statsTicker)
                        uiHandler.post(statsTicker)
                    }
                    "failed" -> {
                        vpnConsentPending = false
                        warpRegistrationInFlight = false
                        freeRepoResolvingInFlight = false
                        connectionState = "disconnected"
                        connectedSinceMs = 0L
                        uiHandler.removeCallbacks(statsTicker)
                        val msg = errMsg ?: "اتصال برقرار نشد."
                        showHomeError(msg)
                        renderHeroState()
                        showInAppBanner(msg, isError = true)
                    }
                    else -> {
                        vpnConsentPending = false
                        warpRegistrationInFlight = false
                        freeRepoResolvingInFlight = false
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

            if (!statsExecutor.isShutdown) {
                try {
                    statsExecutor.execute {
                        if (isFinishing || isDestroyed || connectionState == "disconnected") return@execute
                        val raw = try {
                            RamerNative.getStatsJson()
                        } catch (_: Throwable) {
                            return@execute
                        }
                        if (isFinishing || isDestroyed || connectionState == "disconnected") return@execute
                        runOnUiThread {
                            if (isFinishing || isDestroyed || connectionState == "disconnected") return@runOnUiThread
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

                                upTrafficText.setTextIfChanged(formatTrafficBytes(bytesUp))
                                downTrafficText.setTextIfChanged(formatTrafficBytes(bytesDown))
                                if (xrayVer.isNotEmpty()) {
                                    coreVersionText.setTextIfChanged("Go v$cachedCoreVersion · Xray v$xrayVer · Psiphon · arm64-v8a")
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
                                if (warpOk && activeEp.isNotEmpty() && !activeEp.contains("->") && activeEp != savedWarpEndpoint) {
                                    saveWorkingWarpEndpoint(activeEp)
                                }

                                if (cstate == "connected" && connectionState != "connected") {
                                    connectionState = "connected"
                                    val svcSince = RamerVpnService.getConnectedSinceEpochMs(this@MainActivity)
                                    if (svcSince > 0L) {
                                        connectedSinceMs = svcSince
                                    } else if (connectedSinceMs == 0L) {
                                        connectedSinceMs = System.currentTimeMillis()
                                    }
                                    liveIpAutoProbedForSinceMs = 0L
                                    liveIpVerifiedForSinceMs = 0L
                                    lastStatsBytesUp = bytesUp
                                    lastStatsBytesDown = bytesDown
                                    hideHomeError()
                                    renderHeroState()
                                    RamerVpnService.syncConnectedNotificationFromUi(countryCode, bytesUp, bytesDown)
                                } else if (cstate == "connected" && RamerVpnService.isServiceRunning && RamerVpnService.currentConnectionState != "connected") {
                                    RamerVpnService.syncConnectedNotificationFromUi(countryCode, bytesUp, bytesDown)
                                }
                                lastStatsBytesUp = bytesUp
                                lastStatsBytesDown = bytesDown

                                if (connectionState == "connecting") {
                                    // Never show countdown timer or stale "قطع" while core is starting!
                                    torLiveExitCountry = ""
                                    torLastCountryProbeMs = 0L
                                    torPreferLiveCountryAfterNym = false
                                    val showNotice = pendingNoticeText.isNotEmpty() && System.currentTimeMillis() < pendingNoticeUntilMs
                                    if (showNotice) {
                                        statusText.setTextIfChanged(pendingNoticeText)
                                        statsSubText.setTextIfChanged(pendingNoticeText)
                                    } else {
                                        val protoLabel = RamerConfigEngine.protocolTitle(selectedProtocol)
                                        val proxySuffix = if (connectionMode == "proxy") " · Proxy" else ""
                                        statusText.setTextIfChanged(AppI18n.statusConnecting(currentLang, protoLabel, proxySuffix))
                                        val effTransport = if (cstate == "idle" || transport.isEmpty() || transport == "قطع") {
                                            AppI18n.statusPreparingCore(currentLang)
                                        } else {
                                            transport
                                        }
                                        statsSubText.setTextIfChanged(effTransport)
                                    }
                                    if (connectionTimerText.visibility != View.GONE) {
                                        connectionTimerText.visibility = View.GONE
                                    }
                                    updateHeroCountryBadge("")
                                    transportChipText.setTextIfChanged(AppI18n.chipConnecting(currentLang))
                                    transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
                                } else if (connectionState == "connected") {
                                    if (connectedSinceMs == 0L) {
                                        connectedSinceMs = RamerVpnService.getConnectedSinceEpochMs(this@MainActivity)
                                            .takeIf { it > 0L } ?: System.currentTimeMillis()
                                    }
                                    val secTotal = ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L)
                                    val hh = secTotal / 3600
                                    val mm = (secTotal % 3600) / 60
                                    val ss = secTotal % 60
                                    if (connectionTimerText.visibility != View.VISIBLE) {
                                        connectionTimerText.visibility = View.VISIBLE
                                    }
                                    connectionTimerText.setTextIfChanged(String.format(Locale.US, "%02d:%02d:%02d", hh, mm, ss))
                                    var cleanCc = countryCode.trim().uppercase(Locale.US)
                                    if (selectedProtocol == "tor") {
                                        if (cleanCc.length == 2) {
                                            if (torLiveExitCountry.isEmpty()) {
                                                torLiveExitCountry = cleanCc
                                            }
                                        } else if (torLiveExitCountry.length == 2) {
                                            cleanCc = torLiveExitCountry
                                        } else if (!torExitCountry.equals("auto", ignoreCase = true) && torExitCountry.length == 2) {
                                            cleanCc = torExitCountry.uppercase(Locale.US)
                                        }
                                        val nowProbe = System.currentTimeMillis()
                                        if (cleanCc.length != 2 && !torCountryProbeInFlight && (nowProbe - torLastCountryProbeMs) > 2800L && TorProcessManager.isRunning()) {
                                            torCountryProbeInFlight = true
                                            torLastCountryProbeMs = nowProbe
                                            Thread({
                                                val found = TorProcessManager.detectExitCountryFromControl()
                                                if (found.length == 2) {
                                                    torLiveExitCountry = found
                                                    runOnUiThread {
                                                        if (!isFinishing && !isDestroyed && connectionState == "connected" && selectedProtocol == "tor") {
                                                            updateHeroCountryBadge(found)
                                                            RamerVpnService.syncConnectedNotificationFromUi(found, bytesUp, bytesDown)
                                                        }
                                                    }
                                                }
                                                torCountryProbeInFlight = false
                                            }, "ramer-tor-country").apply {
                                                isDaemon = true
                                                start()
                                            }
                                        }
                                    }
                                    if (cleanCc.length == 2 && selectedProtocol == "v2ray" && activeFreeRepoServerUri.isNotEmpty()) {
                                        freeRepoCountryCache[activeFreeRepoServerUri] = cleanCc
                                    }
                                    val verifiedInfo = cachedLiveIpInfo
                                    val hasVerifiedCcForSession = verifiedInfo != null &&
                                        liveIpVerifiedForSinceMs == connectedSinceMs &&
                                        verifiedInfo.countryCode.trim().length == 2
                                    val badgeCc = when {
                                        hasVerifiedCcForSession -> verifiedInfo!!.countryCode.trim().uppercase(Locale.US)
                                        selectedProtocol == "tor" && torLiveExitCountry.length == 2 && (torPreferLiveCountryAfterNym || countryCode.trim().length != 2) -> torLiveExitCountry
                                        else -> cleanCc
                                    }
                                    updateHeroCountryBadge(badgeCc)
                                    val isAetherSelected = selectedProtocol == "aether" || selectedProtocol == "warp"
                                    if (!isAetherSelected && connectedSinceMs > 0L && liveIpAutoProbedForSinceMs != connectedSinceMs) {
                                        liveIpAutoProbedForSinceMs = connectedSinceMs
                                        fetchLiveIpInfoAsync(cleanCc) {}
                                    }
                                    statsSubText.setTextIfChanged(sanitizeConnectedTransportLabel(transport))
                                    transportChipText.setTextIfChanged(AppI18n.chipConnected(currentLang, connectionMode == "proxy"))
                                    transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                                }
                            } catch (_: Throwable) {
                            }
                        }
                    }
                } catch (_: Throwable) {
                }
            }
            // Adaptive poll interval slows down automatically when battery-saver or device thermal status rises
            val tickIntervalMs = if (isDeviceWarmOrSaver()) 2400L else 1200L
            uiHandler.postDelayed(this, tickIntervalMs)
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
                showInAppBanner("اجازه ساخت VPN در اندروید داده نشد.", isError = true)
            }
        }

    private val openConfigFileLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            val target = pendingFileImportTarget
            try {
                val text = contentResolver.openInputStream(uri)?.use { stream ->
                    stream.bufferedReader(Charsets.UTF_8).readText()
                }?.trim().orEmpty()
                if (text.isEmpty()) {
                    showInAppBanner("فایل انتخابی خالی است.", isError = true)
                    return@registerForActivityResult
                }
                handleImportedConfigText(target, text, "فایل")
            } catch (t: Throwable) {
                showInAppBanner("خطا در خواندن فایل: ${t.message ?: "نامشخص"}", isError = true)
            }
        }

    private val openQrImageLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            val target = pendingQrImportTarget
            try {
                val bmp = contentResolver.openInputStream(uri)?.use { stream ->
                    BitmapFactory.decodeStream(stream)
                }
                if (bmp == null) {
                    showInAppBanner("خواندن تصویر انتخابی ناموفق بود.", isError = true)
                    return@registerForActivityResult
                }
                handleDecodedQrBitmap(target, bmp)
            } catch (t: Throwable) {
                showInAppBanner("خطا در باز کردن تصویر: ${t.message ?: "نامشخص"}", isError = true)
            }
        }

    private val captureQrPreviewLauncher =
        registerForActivityResult(ActivityResultContracts.TakePicturePreview()) { bmp ->
            if (bmp == null) return@registerForActivityResult
            handleDecodedQrBitmap(pendingQrImportTarget, bmp)
        }

    private val saveDnsExportFileLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
            if (uri == null) return@registerForActivityResult
            val payload = pendingDnsExportText
            if (payload.isEmpty()) {
                showInAppBanner(AppI18n.dnsScannerText(currentLang, "no_results"), isError = true)
                return@registerForActivityResult
            }
            try {
                contentResolver.openOutputStream(uri)?.use { stream ->
                    stream.write(payload.toByteArray(Charsets.UTF_8))
                    stream.flush()
                }
                showInAppBanner(AppI18n.dnsScannerText(currentLang, "saved_ok"))
            } catch (t: Throwable) {
                showInAppBanner("Error saving file: ${t.message ?: "unknown"}", isError = true)
            }
        }

    private fun sanitizeConnectedTransportLabel(raw: String): String {
        val cleaned = raw
            .replace(Regex("\\s*\\(\\s*\\d+\\s*ms\\s*\\)"), "")
            .replace(Regex("\\s{2,}"), " ")
            .trim()
        val base = cleaned.ifEmpty { RamerConfigEngine.regimeTitleForProtocol(selectedProtocol, currentRegime) }
        return AppI18n.localizeTransportStatus(currentLang, base)
    }

    private fun isAetherDeepScanMode(): Boolean =
        aetherScanMode == "thorough" || aetherScanMode == "verified" || aetherScanMode == "ironclad"

    private fun startSplashAnimation() {
        if (splashDismissed || !::splashOverlay.isInitialized) return
        splashOverlay.visibility = View.VISIBLE
        splashOverlay.alpha = 1f
        splashOverlay.scaleX = 1f
        splashOverlay.scaleY = 1f
        if (isDayTheme) {
            splashOverlay.setBackgroundColor(Color.parseColor("#EAF3FF"))
            splashTitleText.setTextColor(Color.parseColor("#0F172A"))
            splashSubtitleText.setTextColor(Color.parseColor("#0369A1"))
        } else {
            splashOverlay.setBackgroundColor(Color.parseColor("#020815"))
            splashTitleText.setTextColor(Color.parseColor("#F8FAFC"))
            splashSubtitleText.setTextColor(Color.parseColor("#7DD3FC"))
        }
        splashSubtitleText.text = AppI18n.splashSubtitle(currentLang)
        if (::launchSplashView.isInitialized) {
            launchSplashView.setDayTheme(isDayTheme)
            launchSplashView.playEntrance(1480L)
        }
        splashLogoImage.scaleX = 0.56f
        splashLogoImage.scaleY = 0.56f
        splashLogoImage.alpha = 0f
        splashLogoImage.animate()
            .scaleX(1f)
            .scaleY(1f)
            .alpha(1f)
            .setDuration(680L)
            .setStartDelay(120L)
            .setInterpolator(OvershootInterpolator(1.35f))
            .start()
        splashTitleText.alpha = 0f
        splashTitleText.translationY = 22f
        splashTitleText.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(520L)
            .setStartDelay(320L)
            .setInterpolator(AccelerateDecelerateInterpolator())
            .start()
        splashSubtitleText.alpha = 0f
        splashSubtitleText.translationY = 16f
        splashSubtitleText.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(480L)
            .setStartDelay(460L)
            .setInterpolator(AccelerateDecelerateInterpolator())
            .start()
    }

    private fun dismissSplashAnimated() {
        if (splashDismissed || !::splashOverlay.isInitialized) return
        splashDismissed = true
        try {
            splashOverlay.animate().cancel()
            splashOverlay.animate()
                .alpha(0f)
                .scaleX(1.06f)
                .scaleY(1.06f)
                .setDuration(420L)
                .setInterpolator(AccelerateDecelerateInterpolator())
                .setListener(object : AnimatorListenerAdapter() {
                    override fun onAnimationEnd(animation: Animator) {
                        try {
                            splashAnimator?.cancel()
                            if (::launchSplashView.isInitialized) launchSplashView.stopAnimations()
                        } catch (_: Throwable) {
                        }
                        splashAnimator = null
                        splashOverlay.visibility = View.GONE
                        scheduleBottomDockBlurUpdate()
                        uiHandler.postDelayed({ maybeShowFirstRunWarpPsiphonPrivacyPrompt() }, 160L)
                    }
                })
                .start()
        } catch (_: Throwable) {
            if (::launchSplashView.isInitialized) launchSplashView.stopAnimations()
            splashOverlay.visibility = View.GONE
            scheduleBottomDockBlurUpdate()
            uiHandler.postDelayed({ maybeShowFirstRunWarpPsiphonPrivacyPrompt() }, 160L)
        }
    }

    private val launchAdDismissRunnable = Runnable {
        dismissLaunchAdOverlay()
    }

    private val launchAdTicker = object : Runnable {
        override fun run() {
            if (isFinishing || isDestroyed || launchAdDismissed || !::launchAdOverlay.isInitialized) return
            val elapsed = (SystemClock.elapsedRealtime() - launchAdStartElapsedMs).coerceAtLeast(0L)
            val remainingMs = (LAUNCH_AD_DURATION_MS - elapsed).coerceAtLeast(0L)
            val remainingSec = ((remainingMs + 999L) / 1000L).toInt().coerceIn(0, 5)
            if (remainingMs <= 0L) {
                dismissLaunchAdOverlay()
                return
            }
            launchAdCountdownText.text = "ورود خودکار تا ${toPersianDigits(remainingSec)} ثانیه"
            launchAdProgressBar.progress = remainingMs.toInt()
            uiHandler.postDelayed(this, 80L)
        }
    }

    private fun startFiveSecondLaunchAd() {
        if (!LAUNCH_AD_ENABLED || launchAdShownThisSession || isFinishing || isDestroyed || !::launchAdOverlay.isInitialized) return
        launchAdShownThisSession = true
        launchAdDismissed = false
        launchAdStartElapsedMs = SystemClock.elapsedRealtime()

        // Theme the launch ad container cleanly for night/day mode
        if (isDayTheme) {
            launchAdOverlay.setBackgroundResource(R.drawable.bg_app_gradient_day)
            launchAdCardContainer.setBackgroundResource(R.drawable.bg_card_day)
            launchAdBadgeText.setBackgroundResource(R.drawable.bg_pill_badge_day)
            launchAdBadgeText.setTextColor(Color.parseColor("#0369A1"))
            launchAdCountdownText.setBackgroundResource(R.drawable.bg_pill_badge_day)
            launchAdCountdownText.setTextColor(Color.parseColor("#0F172A"))
            launchAdTitleText.setTextColor(Color.parseColor("#0F172A"))
            launchAdDescText.setTextColor(Color.parseColor("#475569"))
            launchAdCtaText.setBackgroundResource(R.drawable.bg_pill_badge_day)
            launchAdCtaText.setTextColor(Color.parseColor("#0369A1"))
            launchAdProgressBar.progressTintList = ColorStateList.valueOf(Color.parseColor("#0284C7"))
        } else {
            launchAdOverlay.setBackgroundResource(R.drawable.bg_app_gradient)
            launchAdCardContainer.setBackgroundResource(R.drawable.bg_card)
            launchAdBadgeText.setBackgroundResource(R.drawable.bg_pill_badge)
            launchAdBadgeText.setTextColor(Color.parseColor("#38BDF8"))
            launchAdCountdownText.setBackgroundResource(R.drawable.bg_pill_badge)
            launchAdCountdownText.setTextColor(Color.parseColor("#F8FAFC"))
            launchAdTitleText.setTextColor(Color.parseColor("#F8FAFC"))
            launchAdDescText.setTextColor(Color.parseColor("#94A3B8"))
            launchAdCtaText.setBackgroundResource(R.drawable.bg_pill_badge)
            launchAdCtaText.setTextColor(Color.parseColor("#38BDF8"))
            launchAdProgressBar.progressTintList = ColorStateList.valueOf(Color.parseColor("#38BDF8"))
        }

        launchAdOverlay.visibility = View.VISIBLE
        launchAdOverlay.alpha = 1f
        launchAdWebView.visibility = View.GONE
        launchAdImageView.visibility = View.GONE
        launchAdFallbackPanel.visibility = View.VISIBLE
        launchAdCtaText.visibility = View.GONE
        launchAdCountdownText.text = "ورود خودکار تا ۵ ثانیه"
        launchAdProgressBar.max = LAUNCH_AD_DURATION_MS.toInt()
        launchAdProgressBar.progress = LAUNCH_AD_DURATION_MS.toInt()

        // Hard 5.0-second auto-dismiss guarantee (even if ad fails to load, finishes in 3s, or offline)
        uiHandler.removeCallbacks(launchAdDismissRunnable)
        uiHandler.removeCallbacks(launchAdTicker)
        uiHandler.postDelayed(launchAdDismissRunnable, LAUNCH_AD_DURATION_MS)
        uiHandler.post(launchAdTicker)

        // Attempt optional remote sponsor/ad load within the 5s window
        if (RamerConfigEngine.LAUNCH_AD_CONFIG_URL.isNotBlank()) {
            Thread({
                val payload = RamerConfigEngine.fetchLaunchAdPayload() ?: return@Thread
                var loadedBmp: Bitmap? = null
                if (payload.imageUrl.startsWith("https://", ignoreCase = true) &&
                    RamerConfigEngine.validatePublicSubscriptionUrl(payload.imageUrl) == null
                ) {
                    var imgConn: javax.net.ssl.HttpsURLConnection? = null
                    try {
                        imgConn = (URL(payload.imageUrl).openConnection() as javax.net.ssl.HttpsURLConnection).apply {
                            connectTimeout = 1800
                            readTimeout = 1800
                            instanceFollowRedirects = false
                        }
                        if (imgConn.responseCode in 200..299) {
                            imgConn.inputStream.use { input ->
                                loadedBmp = BitmapFactory.decodeStream(input)
                            }
                        }
                    } catch (_: Throwable) {
                    } finally {
                        try {
                            imgConn?.disconnect()
                        } catch (_: Throwable) {
                        }
                    }
                }
                runOnUiThread {
                    if (launchAdDismissed || isFinishing || isDestroyed) return@runOnUiThread
                    launchAdBadgeText.text = payload.badge
                    if (payload.title.isNotEmpty()) launchAdTitleText.text = payload.title
                    if (payload.description.isNotEmpty()) launchAdDescText.text = payload.description
                    val clickUrl = payload.clickUrl
                    if (clickUrl.startsWith("https://", ignoreCase = true)) {
                        launchAdCtaText.text = payload.ctaText
                        launchAdCtaText.visibility = View.VISIBLE
                        launchAdCardContainer.setOnClickListener {
                            try {
                                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(clickUrl)))
                            } catch (_: Throwable) {
                            }
                        }
                    }

                    when {
                        payload.htmlContent.isNotEmpty() || payload.htmlUrl.startsWith("https://", ignoreCase = true) -> {
                            try {
                                launchAdWebView.settings.javaScriptEnabled = true
                                launchAdWebView.settings.domStorageEnabled = true
                                launchAdWebView.settings.allowFileAccess = false
                                launchAdWebView.settings.allowContentAccess = false
                                launchAdWebView.settings.cacheMode = WebSettings.LOAD_DEFAULT
                                launchAdWebView.setBackgroundColor(Color.TRANSPARENT)
                                launchAdWebView.webViewClient = object : WebViewClient() {
                                    override fun onPageFinished(view: WebView?, url: String?) {
                                        if (!launchAdDismissed && !isFinishing && !isDestroyed) {
                                            launchAdFallbackPanel.visibility = View.GONE
                                            launchAdImageView.visibility = View.GONE
                                            launchAdWebView.visibility = View.VISIBLE
                                        }
                                    }

                                    override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                        val target = request?.url ?: return false
                                        val s = target.toString()
                                        if (s.startsWith("https://", ignoreCase = true)) {
                                            try {
                                                startActivity(Intent(Intent.ACTION_VIEW, target))
                                            } catch (_: Throwable) {
                                            }
                                            return true
                                        }
                                        return true
                                    }
                                }
                                if (payload.htmlContent.isNotEmpty()) {
                                    launchAdWebView.loadDataWithBaseURL("https://ramer.org/", payload.htmlContent, "text/html", "UTF-8", null)
                                } else if (RamerConfigEngine.validatePublicSubscriptionUrl(payload.htmlUrl) == null) {
                                    launchAdWebView.loadUrl(payload.htmlUrl)
                                }
                            } catch (_: Throwable) {
                            }
                        }
                        loadedBmp != null -> {
                            launchAdImageView.setImageBitmap(loadedBmp)
                            launchAdFallbackPanel.visibility = View.GONE
                            launchAdWebView.visibility = View.GONE
                            launchAdImageView.visibility = View.VISIBLE
                        }
                    }
                }
            }, "ramvpn-launch-ad").start()
        }
    }

    private fun dismissLaunchAdOverlay() {
        if (launchAdDismissed || !::launchAdOverlay.isInitialized) return
        launchAdDismissed = true
        uiHandler.removeCallbacks(launchAdDismissRunnable)
        uiHandler.removeCallbacks(launchAdTicker)
        if (launchAdOverlay.visibility != View.VISIBLE) {
            launchAdOverlay.visibility = View.GONE
            scheduleBottomDockBlurUpdate()
            return
        }
        try {
            launchAdOverlay.animate().cancel()
            launchAdOverlay.animate()
                .alpha(0f)
                .setDuration(240L)
                .setInterpolator(AccelerateDecelerateInterpolator())
                .setListener(object : AnimatorListenerAdapter() {
                    override fun onAnimationEnd(animation: Animator) {
                        launchAdOverlay.visibility = View.GONE
                        try {
                            launchAdWebView.stopLoading()
                            launchAdWebView.loadUrl("about:blank")
                        } catch (_: Throwable) {
                        }
                        scheduleBottomDockBlurUpdate()
                    }
                })
                .start()
        } catch (_: Throwable) {
            launchAdOverlay.visibility = View.GONE
            scheduleBottomDockBlurUpdate()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            launchAdShownThisSession = true
            launchAdDismissed = true
        }
        val launchPrefs = appPrefs()
        isDayTheme = (launchPrefs.getString(KEY_APP_THEME, "dark") ?: "dark") == "light"
        window.statusBarColor = Color.parseColor(if (isDayTheme) "#EEF1FB" else "#050B18")
        window.navigationBarColor = Color.parseColor(if (isDayTheme) "#E6EBF9" else "#040812")
        setContentView(R.layout.activity_main)

        launchAdOverlay = findViewById(R.id.launchAdOverlay)
        launchAdBadgeText = findViewById(R.id.launchAdBadgeText)
        launchAdCountdownText = findViewById(R.id.launchAdCountdownText)
        launchAdCardContainer = findViewById(R.id.launchAdCardContainer)
        launchAdWebView = findViewById(R.id.launchAdWebView)
        launchAdImageView = findViewById(R.id.launchAdImageView)
        launchAdFallbackPanel = findViewById(R.id.launchAdFallbackPanel)
        launchAdTitleText = findViewById(R.id.launchAdTitleText)
        launchAdDescText = findViewById(R.id.launchAdDescText)
        launchAdCtaText = findViewById(R.id.launchAdCtaText)
        launchAdProgressBar = findViewById(R.id.launchAdProgressBar)

        currentLang = AppI18n.loadLang(this)
        splashOverlay = findViewById(R.id.splashOverlay)
        launchSplashView = findViewById(R.id.launchSplashView)
        splashPulseRing = findViewById(R.id.splashPulseRing)
        splashHaloSpinner = findViewById(R.id.splashHaloSpinner)
        splashLogoImage = findViewById(R.id.splashLogoImage)
        splashTitleText = findViewById(R.id.splashTitleText)
        splashSubtitleText = findViewById(R.id.splashSubtitleText)
        splashProgressBar = findViewById(R.id.splashProgressBar)
        startSplashAnimation()

        bindViews()
        val filter = IntentFilter(RamerVpnService.ACTION_STATE_CHANGED)
        ContextCompat.registerReceiver(this, stateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)

        // Defer heavy view-tree walking and tab rendering past first frame so the animated splash paints immediately
        window.decorView.post {
            if (isFinishing || isDestroyed) return@post
            val startedMs = android.os.SystemClock.elapsedRealtime()
            initThemeBaseline()
            restoreState()
            setupBottomNav()
            setupBottomDockLiquidGlass()
            setupConnectTab()
            setupConfigsTab()
            setupSettingsTab()
            requestNotificationPermissionIfNeeded()

            connectionState = if (RamerVpnService.isServiceRunning) {
                if (RamerVpnService.currentConnectionState == "connected") "connected" else "connecting"
            } else {
                "disconnected"
            }
            if (connectionState == "connected") {
                val svcSince = RamerVpnService.getConnectedSinceEpochMs(this)
                if (svcSince > 0L) connectedSinceMs = svcSince
            }

            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, currentRegime)
            updatePickerValueLabels()
            updateWarpScanIpModeUI()
            updateProxyModeUI()
            updateProtocolUI()
            updateRegimeUI()
            updateTimeoutUI()
            updateSplitTunnelUI()
            updateIranBypassBadgeUI()
            updatePsiphonUI()
            updateSavedWarpBanner()
            renderSavedV2rayList()
            renderV2raySubscriptionsUI()
            renderSavedIkev2List()
            refreshDnsConfigSection()
            applyAppTheme(isDayTheme, persist = false)
            applyAppLanguage(currentLang, persist = false, showToast = false)
            renderHeroState()
            switchMainTab(0)
            switchConfigSubTab(selectedProtocol)

            onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    if (::dnsServerSettingsOverlay.isInitialized && dnsServerSettingsOverlay.visibility == View.VISIBLE) {
                        closeDnsServerSettingsModal()
                        return
                    }
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            })

            if (connectionState != "disconnected") {
                uiHandler.post(statsTicker)
            }
            val elapsed = android.os.SystemClock.elapsedRealtime() - startedMs
            val remainingSplashMs = (1550L - elapsed).coerceAtLeast(320L)
            uiHandler.postDelayed({
                if (!isFinishing && !isDestroyed) {
                    if (LAUNCH_AD_ENABLED && !launchAdShownThisSession) {
                        startFiveSecondLaunchAd()
                    }
                    dismissSplashAnimated()
                }
            }, remainingSplashMs)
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
        if (!serviceActiveOrPending && !vpnConsentPending && !warpRegistrationInFlight && !freeRepoResolvingInFlight && connectionState != "disconnected") {
            connectionState = "disconnected"
            connectedSinceMs = 0L
            uiHandler.removeCallbacks(statsTicker)
            renderHeroState()
        } else if (serviceActiveOrPending) {
            connectionState = if (RamerVpnService.isServiceRunning && RamerVpnService.currentConnectionState == "connected") "connected" else "connecting"
            if (connectionState == "connected") {
                val svcSince = RamerVpnService.getConnectedSinceEpochMs(this)
                if (svcSince > 0L) {
                    connectedSinceMs = svcSince
                } else if (connectedSinceMs == 0L) {
                    connectedSinceMs = System.currentTimeMillis()
                }
            }
            renderHeroState()
            uiHandler.removeCallbacks(statsTicker)
            uiHandler.post(statsTicker)
        } else {
            renderHeroState()
        }
        if (::homeBackdropView.isInitialized) {
            homeBackdropView.resumeAnimation()
        }
        scheduleSubscriptionAutoRefresh(runNowIfDue = true)
    }

    override fun onPause() {
        super.onPause()
        // Stop polling UI stats & ambient orb animations while screen is backgrounded to avoid warming up the phone
        uiHandler.removeCallbacks(statsTicker)
        uiHandler.removeCallbacks(subAutoRefreshRunnable)
        cancelOrbAnimations()
        lastAnimatedState = ""
    }

    override fun onDestroy() {
        try {
            splashAnimator?.cancel()
        } catch (_: Throwable) {
        }
        splashAnimator = null
        uiHandler.removeCallbacks(launchAdDismissRunnable)
        uiHandler.removeCallbacks(launchAdTicker)
        uiHandler.removeCallbacks(subAutoRefreshRunnable)
        freeV2rayWarningTick?.let { uiHandler.removeCallbacks(it) }
        freeV2rayWarningTick = null
        try {
            warpPsiphonPolicyDialog?.dismiss()
            ikev2UriImportDialog?.dismiss()
            freeV2rayWarningDialog?.dismiss()
        } catch (_: Throwable) {
        }
        warpPsiphonPolicyDialog = null
        ikev2UriImportDialog = null
        freeV2rayWarningDialog = null
        try {
            launchAdWebView.stopLoading()
            launchAdWebView.destroy()
        } catch (_: Throwable) {
        }
        cancelOrbAnimations()
        uiHandler.removeCallbacks(statsTicker)
        activeFreeServerSwitcherRefreshUi = null
        try {
            dockBlurBitmap?.recycle()
        } catch (_: Throwable) {
        }
        dockBlurAttachedBitmap = null
        dockBlurBitmap = null
        dockBlurCanvas = null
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

    private fun TextView.setTextIfChanged(value: CharSequence) {
        if (text?.toString() != value.toString()) {
            text = value
        }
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
        workspaceFrame = findViewById(R.id.workspaceFrame)
        mainWorkspaceScroll = findViewById(R.id.mainWorkspaceScroll)
        headerGlassBar = findViewById(R.id.headerGlassBar)
        headerTitleText = findViewById(R.id.headerTitleText)
        headerSubtitleText = findViewById(R.id.headerSubtitleText)
        btnHeaderTelegram = findViewById(R.id.btnHeaderTelegram)
        btnHeaderDonate = findViewById(R.id.btnHeaderDonate)
        transportChipText = findViewById(R.id.transportChipText)

        tabConnect = findViewById(R.id.tabConnect)
        tabConfigs = findViewById(R.id.tabConfigs)
        tabSettings = findViewById(R.id.tabSettings)
        bottomDockGlassShell = findViewById(R.id.bottomDockGlassShell)
        bottomDockBlurBackdrop = findViewById(R.id.bottomDockBlurBackdrop)
        bottomNavDock = findViewById(R.id.bottomNavDock)
        navConnect = findViewById(R.id.navConnect)
        navConfigs = findViewById(R.id.navConfigs)
        navSettings = findViewById(R.id.navSettings)

        homeBackdropView = findViewById(R.id.homeBackdropView)
        heroCard = findViewById(R.id.heroCard)
        orbCanvasView = findViewById(R.id.orbCanvasView)
        orbPulseRingOuter = findViewById(R.id.orbPulseRingOuter)
        orbPulseRingInner = findViewById(R.id.orbPulseRingInner)
        orbHaloSpinner = findViewById(R.id.orbHaloSpinner)
        connectButton = findViewById(R.id.connectButton)
        connectIconImage = findViewById(R.id.connectIconImage)
        connectButtonLabel = findViewById(R.id.connectButtonLabel)
        statusText = findViewById(R.id.statusText)
        connectedCountryBadge = findViewById(R.id.connectedCountryBadge)
        connectedFlagImage = findViewById(R.id.connectedFlagImage)
        connectedFlagText = findViewById(R.id.connectedFlagText)
        connectedCountryNameText = findViewById(R.id.connectedCountryNameText)
        connectedCountryInfoBtn = findViewById(R.id.connectedCountryInfoBtn)
        connectedCountryBadge.setOnClickListener {
            if (connectionState == "connected" && selectedProtocol != "aether" && selectedProtocol != "warp") {
                showGlobeIpInfoDialog()
            }
        }
        connectionTimerText = findViewById(R.id.connectionTimerText)
        homeLivePingBadge = findViewById(R.id.homeLivePingBadge)
        homeLivePingText = findViewById(R.id.homeLivePingText)
        btnHomeSwitchFreeServer = findViewById(R.id.btnHomeSwitchFreeServer)
        statsSubText = findViewById(R.id.statsSubText)
        homeErrorBanner = findViewById(R.id.homeErrorBanner)
        homeErrorText = findViewById(R.id.homeErrorText)
        btnDismissError = findViewById(R.id.btnDismissError)
        downTrafficText = findViewById(R.id.downTrafficText)
        upTrafficText = findViewById(R.id.upTrafficText)

        protoWarpBtn = findViewById(R.id.protoWarpBtn)
        protoPsiphonBtn = findViewById(R.id.protoPsiphonBtn)
        protoV2rayBtn = findViewById(R.id.protoV2rayBtn)
        protoTorBtn = findViewById(R.id.protoTorBtn)
        protoLegacyBtn = findViewById(R.id.protoLegacyBtn)
        protoDnsBtn = findViewById(R.id.protoDnsBtn)
        protoFirefoxBtn = findViewById(R.id.protoFirefoxBtn)
        btnHomeQuickSettings = findViewById(R.id.btnHomeQuickSettings)
        homeQuickFlagImage = findViewById(R.id.homeQuickFlagImage)
        homeProtocolSummaryText = findViewById(R.id.homeProtocolSummaryText)
        btnHomeQuickAction = findViewById(R.id.btnHomeQuickAction)

        homeRegimeHintText = findViewById(R.id.homeRegimeHintText)
        regimeDirectBtn = findViewById(R.id.regimeDirectBtn)
        regimeAutoBtn = findViewById(R.id.regimeAutoBtn)
        regimeFlowRotateBtn = findViewById(R.id.regimeFlowRotateBtn)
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
        subTabTor = findViewById(R.id.subTabTor)
        subTabFirefox = findViewById(R.id.subTabFirefox)
        subTabLegacy = findViewById(R.id.subTabLegacy)
        subTabDns = findViewById(R.id.subTabDns)
        panelConfigV2ray = findViewById(R.id.panelConfigV2ray)
        panelConfigWarp = findViewById(R.id.panelConfigWarp)
        panelConfigPsiphon = findViewById(R.id.panelConfigPsiphon)
        panelConfigTor = findViewById(R.id.panelConfigTor)
        panelConfigFirefox = findViewById(R.id.panelConfigFirefox)
        panelConfigLegacy = findViewById(R.id.panelConfigLegacy)
        panelConfigDns = findViewById(R.id.panelConfigDns)
        switchTorViaAether = findViewById(R.id.switchTorViaAether)
        torExitCountryPickerBtn = findViewById(R.id.torExitCountryPickerBtn)
        torExitCountryFlagImage = findViewById(R.id.torExitCountryFlagImage)
        torExitCountryPickerText = findViewById(R.id.torExitCountryPickerText)
        torTunnelTypePickerBtn = findViewById(R.id.torTunnelTypePickerBtn)
        torTunnelTypePickerText = findViewById(R.id.torTunnelTypePickerText)
        btnToggleTorAdvanced = findViewById(R.id.btnToggleTorAdvanced)
        torAdvancedSection = findViewById(R.id.torAdvancedSection)
        torBridgesInput = findViewById(R.id.torBridgesInput)
        btnTorNewIdentity = findViewById(R.id.btnTorNewIdentity)
        btnTorGetBridges = findViewById(R.id.btnTorGetBridges)
        btnTorCopyBridgesBot = findViewById(R.id.btnTorCopyBridgesBot)
        torStatusHint = findViewById(R.id.torStatusHint)
        btnApplyTor = findViewById(R.id.btnApplyTor)
        firefoxSignedInRow = findViewById(R.id.firefoxSignedInRow)
        firefoxAccountEmailText = findViewById(R.id.firefoxAccountEmailText)
        firefoxPlanBadgeText = findViewById(R.id.firefoxPlanBadgeText)
        btnFirefoxLogout = findViewById(R.id.btnFirefoxLogout)
        btnFirefoxOpenOAuth = findViewById(R.id.btnFirefoxOpenOAuth)
        btnFirefoxBrowserOAuth = findViewById(R.id.btnFirefoxBrowserOAuth)
        btnFirefoxCopyOAuth = findViewById(R.id.btnFirefoxCopyOAuth)
        btnToggleFirefoxAdvanced = findViewById(R.id.btnToggleFirefoxAdvanced)
        firefoxAdvancedContainer = findViewById(R.id.firefoxAdvancedContainer)
        firefoxLocationPickerBtn = findViewById(R.id.firefoxLocationPickerBtn)
        firefoxLocationFlagImage = findViewById(R.id.firefoxLocationFlagImage)
        firefoxLocationPickerText = findViewById(R.id.firefoxLocationPickerText)
        firefoxTransportPickerBtn = findViewById(R.id.firefoxTransportPickerBtn)
        firefoxTransportPickerText = findViewById(R.id.firefoxTransportPickerText)
        firefoxProxyHostInput = findViewById(R.id.firefoxProxyHostInput)
        firefoxStatusHint = findViewById(R.id.firefoxStatusHint)
        btnApplyFirefox = findViewById(R.id.btnApplyFirefox)

        homeV2raySubCard = findViewById(R.id.homeV2raySubCard)
        homeV2raySubTitleText = findViewById(R.id.homeV2raySubTitleText)
        homeV2raySubSubtitleText = findViewById(R.id.homeV2raySubSubtitleText)
        homeV2raySubStatusText = findViewById(R.id.homeV2raySubStatusText)
        homeV2raySubProgress = findViewById(R.id.homeV2raySubProgress)
        homeV2raySubVolumeText = findViewById(R.id.homeV2raySubVolumeText)
        homeV2raySubRemainText = findViewById(R.id.homeV2raySubRemainText)
        homeV2raySubExpireText = findViewById(R.id.homeV2raySubExpireText)
        homeV2raySubNodesText = findViewById(R.id.homeV2raySubNodesText)
        btnHomeV2raySubRefresh = findViewById(R.id.btnHomeV2raySubRefresh)
        btnHomeV2raySubManage = findViewById(R.id.btnHomeV2raySubManage)

        v2raySubNameInput = findViewById(R.id.v2raySubNameInput)
        v2raySubUrlInput = findViewById(R.id.v2raySubUrlInput)
        btnPasteV2raySub = findViewById(R.id.btnPasteV2raySub)
        btnAddV2raySub = findViewById(R.id.btnAddV2raySub)
        btnImportV2raySubFile = findViewById(R.id.btnImportV2raySubFile)
        btnImportV2raySubQr = findViewById(R.id.btnImportV2raySubQr)
        v2raySubFeedbackText = findViewById(R.id.v2raySubFeedbackText)
        v2raySubChipsContainer = findViewById(R.id.v2raySubChipsContainer)
        v2raySubSummaryCard = findViewById(R.id.v2raySubSummaryCard)
        v2raySubConfigTitleText = findViewById(R.id.v2raySubConfigTitleText)
        v2raySubConfigStatusText = findViewById(R.id.v2raySubConfigStatusText)
        v2raySubConfigProgress = findViewById(R.id.v2raySubConfigProgress)
        v2raySubConfigVolumeText = findViewById(R.id.v2raySubConfigVolumeText)
        v2raySubConfigRemainText = findViewById(R.id.v2raySubConfigRemainText)
        v2raySubConfigExpireText = findViewById(R.id.v2raySubConfigExpireText)
        v2raySubConfigUpdatedText = findViewById(R.id.v2raySubConfigUpdatedText)
        btnRefreshActiveV2raySub = findViewById(R.id.btnRefreshActiveV2raySub)
        btnTestSubNodesDelay = findViewById(R.id.btnTestSubNodesDelay)
        btnSelectFastestSubV2ray = findViewById(R.id.btnSelectFastestSubV2ray)
        btnDeleteActiveV2raySub = findViewById(R.id.btnDeleteActiveV2raySub)
        v2raySubNodesLabel = findViewById(R.id.v2raySubNodesLabel)
        v2raySubNodesContainer = findViewById(R.id.v2raySubNodesContainer)

        btnPasteV2rayUri = findViewById(R.id.btnPasteV2rayUri)
        btnToggleV2rayManualEditor = findViewById(R.id.btnToggleV2rayManualEditor)
        btnImportV2rayFile = findViewById(R.id.btnImportV2rayFile)
        btnImportV2rayQr = findViewById(R.id.btnImportV2rayQr)
        btnShareActiveV2ray = findViewById(R.id.btnShareActiveV2ray)
        v2rayManualEditorBox = findViewById(R.id.v2rayManualEditorBox)
        v2rayManualListCard = findViewById(R.id.v2rayManualListCard)
        v2rayFreeCard = findViewById(R.id.v2rayFreeCard)
        v2rayFreeInfoText = findViewById(R.id.v2rayFreeInfoText)
        v2rayFreeReposContainer = findViewById(R.id.v2rayFreeReposContainer)
        btnLoadSampleUri = findViewById(R.id.btnLoadSampleUri)
        btnClearV2rayUri = findViewById(R.id.btnClearV2rayUri)
        proxyUriInput = findViewById(R.id.proxyUriInput)
        btnToggleV2rayAdvancedFields = findViewById(R.id.btnToggleV2rayAdvancedFields)
        v2rayAdvancedFieldsBox = findViewById(R.id.v2rayAdvancedFieldsBox)
        v2rayAdvRemarksInput = findViewById(R.id.v2rayAdvRemarksInput)
        v2rayAdvAddressInput = findViewById(R.id.v2rayAdvAddressInput)
        v2rayAdvPortInput = findViewById(R.id.v2rayAdvPortInput)
        v2rayAdvIdInput = findViewById(R.id.v2rayAdvIdInput)
        v2rayAdvEncryptionInput = findViewById(R.id.v2rayAdvEncryptionInput)
        v2rayAdvFlowInput = findViewById(R.id.v2rayAdvFlowInput)
        v2rayAdvNetworkInput = findViewById(R.id.v2rayAdvNetworkInput)
        v2rayAdvXhttpModeInput = findViewById(R.id.v2rayAdvXhttpModeInput)
        v2rayAdvHttpHostInput = findViewById(R.id.v2rayAdvHttpHostInput)
        v2rayAdvXhttpPathInput = findViewById(R.id.v2rayAdvXhttpPathInput)
        v2rayAdvXhttpExtraInput = findViewById(R.id.v2rayAdvXhttpExtraInput)
        v2rayAdvFinalMaskInput = findViewById(R.id.v2rayAdvFinalMaskInput)
        v2rayAdvDialModeInput = findViewById(R.id.v2rayAdvDialModeInput)
        v2rayAdvTargetStrategyInput = findViewById(R.id.v2rayAdvTargetStrategyInput)
        chkV2rayBrowserDialer = findViewById(R.id.chkV2rayBrowserDialer)
        v2rayAdvSecurityInput = findViewById(R.id.v2rayAdvSecurityInput)
        v2rayAdvSniInput = findViewById(R.id.v2rayAdvSniInput)
        v2rayAdvAlpnInput = findViewById(R.id.v2rayAdvAlpnInput)
        v2rayAdvFpInput = findViewById(R.id.v2rayAdvFpInput)
        v2rayAdvPcsInput = findViewById(R.id.v2rayAdvPcsInput)
        v2rayAdvVcnInput = findViewById(R.id.v2rayAdvVcnInput)
        v2rayAdvEchInput = findViewById(R.id.v2rayAdvEchInput)
        v2rayAdvEchForceQueryInput = findViewById(R.id.v2rayAdvEchForceQueryInput)
        v2rayAdvCurveInput = findViewById(R.id.v2rayAdvCurveInput)
        v2rayAdvPbkInput = findViewById(R.id.v2rayAdvPbkInput)
        v2rayAdvSidInput = findViewById(R.id.v2rayAdvSidInput)
        v2rayAdvSpxInput = findViewById(R.id.v2rayAdvSpxInput)
        v2rayAdvPqvInput = findViewById(R.id.v2rayAdvPqvInput)
        btnApplyAdvancedFieldsToUri = findViewById(R.id.btnApplyAdvancedFieldsToUri)
        parsedSummaryText = findViewById(R.id.parsedSummaryText)
        customSniInput = findViewById(R.id.customSniInput)
        btnSaveV2rayConfig = findViewById(R.id.btnSaveV2rayConfig)
        btnApplyV2ray = findViewById(R.id.btnApplyV2ray)
        btnSelectFastestV2ray = findViewById(R.id.btnSelectFastestV2ray)
        btnTestAllV2rayDelay = findViewById(R.id.btnTestAllV2rayDelay)
        btnV2rayManualMenu = findViewById(R.id.btnV2rayManualMenu)
        btnV2rayFreeMenu = findViewById(R.id.btnV2rayFreeMenu)
        btnV2raySubMenu = findViewById(R.id.btnV2raySubMenu)
        savedConfigsContainer = findViewById(R.id.savedConfigsContainer)

        savedWarpBox = findViewById(R.id.savedWarpBox)
        savedWarpIpText = findViewById(R.id.savedWarpIpText)
        btnClearSavedWarpIp = findViewById(R.id.btnClearSavedWarpIp)
        btnGenerateWarp = findViewById(R.id.btnGenerateWarp)
        btnScanIps = findViewById(R.id.btnScanIps)
        btnScanModeBoth = findViewById(R.id.btnScanModeBoth)
        btnScanModeIpv4 = findViewById(R.id.btnScanModeIpv4)
        btnScanModeIpv6 = findViewById(R.id.btnScanModeIpv6)
        aetherScanModePickerBtn = findViewById(R.id.aetherScanModePickerBtn)
        tvAetherScanModeTitle = findViewById(R.id.tvAetherScanModeTitle)
        aetherScanModeDescText = findViewById(R.id.aetherScanModeDescText)
        aetherScanModeValueText = findViewById(R.id.aetherScanModeValueText)
        switchWarpMasqueDeepSni = findViewById(R.id.switchWarpMasqueDeepSni)
        scanResultsText = findViewById(R.id.scanResultsText)
        aetherProtoPickerBtn = findViewById(R.id.aetherProtoPickerBtn)
        aetherProtoValueText = findViewById(R.id.aetherProtoValueText)
        aetherTransportPickerBtn = findViewById(R.id.aetherTransportPickerBtn)
        aetherTransportValueText = findViewById(R.id.aetherTransportValueText)
        btnToggleAetherAdvanced = findViewById(R.id.btnToggleAetherAdvanced)
        aetherAdvancedSection = findViewById(R.id.aetherAdvancedSection)
        aetherH3OpenerPickerBtn = findViewById(R.id.aetherH3OpenerPickerBtn)
        aetherH3OpenerValueText = findViewById(R.id.aetherH3OpenerValueText)
        aetherNat64PickerBtn = findViewById(R.id.aetherNat64PickerBtn)
        aetherNat64ValueText = findViewById(R.id.aetherNat64ValueText)
        aetherHandshakeViaPickerBtn = findViewById(R.id.aetherHandshakeViaPickerBtn)
        aetherHandshakeViaValueText = findViewById(R.id.aetherHandshakeViaValueText)
        switchAetherFastConnect = findViewById(R.id.switchAetherFastConnect)
        switchWarpCustomOverride = findViewById(R.id.switchWarpCustomOverride)
        warpCustomOverrideSection = findViewById(R.id.warpCustomOverrideSection)
        warpIpInput = findViewById(R.id.warpIpInput)
        warpPortInput = findViewById(R.id.warpPortInput)
        aetherMasqueSniInput = findViewById(R.id.aetherMasqueSniInput)
        warpCredsInfoText = findViewById(R.id.warpCredsInfoText)
        btnApplyWarp = findViewById(R.id.btnApplyWarp)
        btnWarpConfigMenu = findViewById(R.id.btnWarpConfigMenu)

        psiphonModeAutoBtn = findViewById(R.id.psiphonModeAutoBtn)
        psiphonModeTurboBtn = findViewById(R.id.psiphonModeTurboBtn)
        psiphonModeDirectBtn = findViewById(R.id.psiphonModeDirectBtn)
        psiphonModeConduitBtn = findViewById(R.id.psiphonModeConduitBtn)
        psiphonModeCdnBtn = findViewById(R.id.psiphonModeCdnBtn)
        switchPsiphonViaAether = findViewById(R.id.switchPsiphonViaAether)
        tvPsiphonBeastModeTitle = findViewById(R.id.tvPsiphonBeastModeTitle)
        tvPsiphonBeastModeDesc = findViewById(R.id.tvPsiphonBeastModeDesc)
        switchPsiphonBeastMode = findViewById(R.id.switchPsiphonBeastMode)
        panelPsiphonBeastWorkers = findViewById(R.id.panelPsiphonBeastWorkers)
        tvPsiphonBeastWorkersLabel = findViewById(R.id.tvPsiphonBeastWorkersLabel)
        tvPsiphonBeastWorkersValue = findViewById(R.id.tvPsiphonBeastWorkersValue)
        seekPsiphonBeastWorkers = findViewById(R.id.seekPsiphonBeastWorkers)
        tvPsiphonBeastWorkersWarn = findViewById(R.id.tvPsiphonBeastWorkersWarn)
        switchPsiphonDeepScan = findViewById(R.id.switchPsiphonDeepScan)
        psiphonTurboSection = findViewById(R.id.psiphonTurboSection)
        psiphonTurboProtoBtn = findViewById(R.id.psiphonTurboProtoBtn)
        psiphonTurboProtoValueText = findViewById(R.id.psiphonTurboProtoValueText)
        psiphonDirectSection = findViewById(R.id.psiphonDirectSection)
        psiphonDirectProtoBtn = findViewById(R.id.psiphonDirectProtoBtn)
        psiphonDirectProtoValueText = findViewById(R.id.psiphonDirectProtoValueText)
        psiphonRegionPickerBtn = findViewById(R.id.psiphonRegionPickerBtn)
        psiphonRegionFlagImage = findViewById(R.id.psiphonRegionFlagImage)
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
        btnTogglePsiphonProxy = findViewById(R.id.btnTogglePsiphonProxy)
        psiphonProxyContentSection = findViewById(R.id.psiphonProxyContentSection)
        chkPsiphonProxyEnabled = findViewById(R.id.chkPsiphonProxyEnabled)
        radioGroupPsiphonProxyMode = findViewById(R.id.radioGroupPsiphonProxyMode)
        radioPsiphonProxySystem = findViewById(R.id.radioPsiphonProxySystem)
        radioPsiphonProxyCustom = findViewById(R.id.radioPsiphonProxyCustom)
        psiphonProxyCustomSection = findViewById(R.id.psiphonProxyCustomSection)
        psiphonProxyHostInput = findViewById(R.id.psiphonProxyHostInput)
        psiphonProxyPortInput = findViewById(R.id.psiphonProxyPortInput)
        chkPsiphonProxyAuth = findViewById(R.id.chkPsiphonProxyAuth)
        psiphonProxyAuthSection = findViewById(R.id.psiphonProxyAuthSection)
        psiphonProxyUserInput = findViewById(R.id.psiphonProxyUserInput)
        psiphonProxyPassInput = findViewById(R.id.psiphonProxyPassInput)
        psiphonProxyDomainInput = findViewById(R.id.psiphonProxyDomainInput)
        psiphonSummaryText = findViewById(R.id.psiphonSummaryText)
        btnApplyPsiphon = findViewById(R.id.btnApplyPsiphon)
        btnPsiphonConfigMenu = findViewById(R.id.btnPsiphonConfigMenu)

        btnImportIkev2Uri = findViewById(R.id.btnImportIkev2Uri)
        btnLoadSampleLegacy = findViewById(R.id.btnLoadSampleLegacy)
        btnToggleIkev2AddConfig = findViewById(R.id.btnToggleIkev2AddConfig)
        ikev2AddConfigSection = findViewById(R.id.ikev2AddConfigSection)
        switchIkev2AutoCa = findViewById(R.id.switchIkev2AutoCa)
        legacyPortInput = findViewById(R.id.legacyPortInput)
        ikev2ServerNameInput = findViewById(R.id.ikev2ServerNameInput)
        legacyHostInput = findViewById(R.id.legacyHostInput)
        ikev2ServerIdentityInput = findViewById(R.id.ikev2ServerIdentityInput)
        legacyUserInput = findViewById(R.id.legacyUserInput)
        legacyPskInput = findViewById(R.id.legacyPskInput)
        legacyErrorText = findViewById(R.id.legacyErrorText)
        btnSaveIkev2Server = findViewById(R.id.btnSaveIkev2Server)
        btnClearIkev2Inputs = findViewById(R.id.btnClearIkev2Inputs)
        btnApplyLegacy = findViewById(R.id.btnApplyLegacy)
        btnTestAllIkev2Delay = findViewById(R.id.btnTestAllIkev2Delay)
        btnIkev2ListMenu = findViewById(R.id.btnIkev2ListMenu)
        savedIkev2ServersContainer = findViewById(R.id.savedIkev2ServersContainer)

        safetyScoreText = findViewById(R.id.safetyScoreText)
        batteryImpactText = findViewById(R.id.batteryImpactText)
        btnNewDnsServer = findViewById(R.id.btnNewDnsServer)
        dnsUriInput = findViewById(R.id.dnsUriInput)
        btnPasteDnsUri = findViewById(R.id.btnPasteDnsUri)
        btnImportDnsUri = findViewById(R.id.btnImportDnsUri)
        btnClearDnsForm = findViewById(R.id.btnClearDnsForm)
        btnImportDnsFile = findViewById(R.id.btnImportDnsFile)
        btnImportDnsQr = findViewById(R.id.btnImportDnsQr)
        btnShareCurrentDns = findViewById(R.id.btnShareCurrentDns)
        btnDnsServersListMenu = findViewById(R.id.btnDnsServersListMenu)
        dnsUriStatusText = findViewById(R.id.dnsUriStatusText)
        dnsEmptyServersHint = findViewById(R.id.dnsEmptyServersHint)
        savedDnsProfilesContainer = findViewById(R.id.savedDnsProfilesContainer)
        dnsPoolCapacityBadge = findViewById(R.id.dnsPoolCapacityBadge)
        btnDnsSearchMenu = findViewById(R.id.btnDnsSearchMenu)
        dnsSearchServerTargetText = findViewById(R.id.dnsSearchServerTargetText)
        btnScanPreset500 = findViewById(R.id.btnScanPreset500)
        btnScanPreset10k = findViewById(R.id.btnScanPreset10k)
        btnScanPreset100k = findViewById(R.id.btnScanPreset100k)
        btnScanPreset1m = findViewById(R.id.btnScanPreset1m)
        btnScanPresetAll = findViewById(R.id.btnScanPresetAll)
        btnScanPresetCustom = findViewById(R.id.btnScanPresetCustom)
        dnsScanCustomCountInput = findViewById(R.id.dnsScanCustomCountInput)
        btnDnsScanSourcePicker = findViewById(R.id.btnDnsScanSourcePicker)
        btnDnsScanWorkersPicker = findViewById(R.id.btnDnsScanWorkersPicker)
        btnStopDnsScan = findViewById(R.id.btnStopDnsScan)
        btnExportDnsScanResults = findViewById(R.id.btnExportDnsScanResults)
        dnsScanProgressBar = findViewById(R.id.dnsScanProgressBar)
        btnAddSelectedSearchToServer = findViewById(R.id.btnAddSelectedSearchToServer)
        dnsSearchResultsContainer = findViewById(R.id.dnsSearchResultsContainer)
        dnsServerSettingsOverlay = findViewById(R.id.dnsServerSettingsOverlay)
        dnsServerSettingsDialogCard = findViewById(R.id.dnsServerSettingsDialogCard)
        dnsServerSettingsModalTitle = findViewById(R.id.dnsServerSettingsModalTitle)
        dnsServerSettingsModalSubtitle = findViewById(R.id.dnsServerSettingsModalSubtitle)
        btnCloseDnsServerSettings = findViewById(R.id.btnCloseDnsServerSettings)
        btnSaveDnsServerSettings = findViewById(R.id.btnSaveDnsServerSettings)
        btnShareDnsModalServer = findViewById(R.id.btnShareDnsModalServer)
        btnDeleteDnsServerInModal = findViewById(R.id.btnDeleteDnsServerInModal)
        dnsEngineSoarBtn = findViewById(R.id.dnsEngineSoarBtn)
        dnsEngineVaydnsBtn = findViewById(R.id.dnsEngineVaydnsBtn)
        dnsEngineDnsttBtn = findViewById(R.id.dnsEngineDnsttBtn)
        dnsEngineSayeBtn = findViewById(R.id.dnsEngineSayeBtn)
        dnsEngineDohBtn = findViewById(R.id.dnsEngineDohBtn)
        btnDnsTransportPicker = findViewById(R.id.btnDnsTransportPicker)
        btnDnsRecordTypePicker = findViewById(R.id.btnDnsRecordTypePicker)
        btnDnsTcpModePicker = findViewById(R.id.btnDnsTcpModePicker)
        dnsProfileNameInput = findViewById(R.id.dnsProfileNameInput)
        tunnelDomainInput = findViewById(R.id.tunnelDomainInput)
        dnsPubKeyInput = findViewById(R.id.dnsPubKeyInput)
        dnsDohUrlInput = findViewById(R.id.dnsDohUrlInput)
        switchDnsTcpMode = findViewById(R.id.switchDnsTcpMode)
        switchDnsBundledIr = findViewById(R.id.switchDnsBundledIr)
        btnToggleDnsAdvanced = findViewById(R.id.btnToggleDnsAdvanced)
        dnsAdvancedBox = findViewById(R.id.dnsAdvancedBox)
        btnDnsCountryPicker = findViewById(R.id.btnDnsCountryPicker)
        btnDnsResolverModePicker = findViewById(R.id.btnDnsResolverModePicker)
        btnDnsDiscoveryListPicker = findViewById(R.id.btnDnsDiscoveryListPicker)
        dnsMaxQnameInput = findViewById(R.id.dnsMaxQnameInput)
        dnsMaxLabelsInput = findViewById(R.id.dnsMaxLabelsInput)
        dnsClientIdSizeInput = findViewById(R.id.dnsClientIdSizeInput)
        dnsRpsInput = findViewById(R.id.dnsRpsInput)
        dnsIdleTimeoutInput = findViewById(R.id.dnsIdleTimeoutInput)
        dnsKeepaliveInput = findViewById(R.id.dnsKeepaliveInput)
        dnsUdpTimeoutInput = findViewById(R.id.dnsUdpTimeoutInput)
        dnsPayloadSizeInput = findViewById(R.id.dnsPayloadSizeInput)
        dnsMaxAnswerInput = findViewById(R.id.dnsMaxAnswerInput)
        dnsSafeQnameInput = findViewById(R.id.dnsSafeQnameInput)
        dnsSocksUserInput = findViewById(R.id.dnsSocksUserInput)
        dnsSocksPassInput = findViewById(R.id.dnsSocksPassInput)
        btnToggleDnsSsh = findViewById(R.id.btnToggleDnsSsh)
        dnsSshBox = findViewById(R.id.dnsSshBox)
        switchDnsSshEnabled = findViewById(R.id.switchDnsSshEnabled)
        dnsSshHostInput = findViewById(R.id.dnsSshHostInput)
        dnsSshPortInput = findViewById(R.id.dnsSshPortInput)
        dnsSshUserInput = findViewById(R.id.dnsSshUserInput)
        dnsSshPassInput = findViewById(R.id.dnsSshPassInput)
        dnsSshPrivKeyInput = findViewById(R.id.dnsSshPrivKeyInput)
        dnsSshPassphraseInput = findViewById(R.id.dnsSshPassphraseInput)
        qpsLabelText = findViewById(R.id.qpsLabelText)
        qpsSeekBar = findViewById(R.id.qpsSeekBar)
        btnScanDnsResolvers = findViewById(R.id.btnScanDnsResolvers)
        btnOpenFullDnsScanner = findViewById(R.id.btnOpenFullDnsScanner)
        btnImportDnsResolversFile = findViewById(R.id.btnImportDnsResolversFile)
        dnsScanStatusText = findViewById(R.id.dnsScanStatusText)
        dnsActiveResolversSummary = findViewById(R.id.dnsActiveResolversSummary)
        newResolverInput = findViewById(R.id.newResolverInput)
        btnAddResolver = findViewById(R.id.btnAddResolver)
        resolverErrorText = findViewById(R.id.resolverErrorText)
        resolversContainer = findViewById(R.id.resolversContainer)
        btnPingDnsConfig = findViewById(R.id.btnPingDnsConfig)
        dnsConfigPingStatusText = findViewById(R.id.dnsConfigPingStatusText)
        btnApplyDns = findViewById(R.id.btnApplyDns)
        inAppBannerCard = findViewById(R.id.inAppBannerCard)
        inAppBannerText = findViewById(R.id.inAppBannerText)
        inAppBannerCard.setOnClickListener { hideInAppBanner() }

        themeCardTitle = findViewById(R.id.themeCardTitle)
        themeCardDesc = findViewById(R.id.themeCardDesc)
        themeNightBtn = findViewById(R.id.themeNightBtn)
        themeDayBtn = findViewById(R.id.themeDayBtn)
        langCardTitle = findViewById(R.id.langCardTitle)
        langCardDesc = findViewById(R.id.langCardDesc)
        langFaBtn = findViewById(R.id.langFaBtn)
        langEnBtn = findViewById(R.id.langEnBtn)
        langRuBtn = findViewById(R.id.langRuBtn)
        langZhBtn = findViewById(R.id.langZhBtn)
        btnConnModeVpn = findViewById(R.id.btnConnModeVpn)
        btnConnModeProxy = findViewById(R.id.btnConnModeProxy)
        proxyConfigBox = findViewById(R.id.proxyConfigBox)
        proxyListenIpInput = findViewById(R.id.proxyListenIpInput)
        proxySocksPortInput = findViewById(R.id.proxySocksPortInput)
        proxyHttpPortInput = findViewById(R.id.proxyHttpPortInput)
        proxyAuthUserInput = findViewById(R.id.proxyAuthUserInput)
        proxyAuthPassInput = findViewById(R.id.proxyAuthPassInput)
        proxyEndpointSummaryText = findViewById(R.id.proxyEndpointSummaryText)
        btnCopyProxyEndpoints = findViewById(R.id.btnCopyProxyEndpoints)
        timeout30Btn = findViewById(R.id.timeout30Btn)
        timeout60Btn = findViewById(R.id.timeout60Btn)
        timeout90Btn = findViewById(R.id.timeout90Btn)
        timeout120Btn = findViewById(R.id.timeout120Btn)
        timeout300Btn = findViewById(R.id.timeout300Btn)
        iranBypassBadgeText = findViewById(R.id.iranBypassBadgeText)
        splitModeAllBtn = findViewById(R.id.splitModeAllBtn)
        splitModeIncludeBtn = findViewById(R.id.splitModeIncludeBtn)
        splitModeExcludeBtn = findViewById(R.id.splitModeExcludeBtn)
        splitAppsPickerRow = findViewById(R.id.splitAppsPickerRow)
        splitAppsSummaryText = findViewById(R.id.splitAppsSummaryText)
        btnSelectSplitApps = findViewById(R.id.btnSelectSplitApps)
        chkV2rayFragment = findViewById(R.id.chkV2rayFragment)
        chkWarpJunk = findViewById(R.id.chkWarpJunk)
        chkDomesticSplit = findViewById(R.id.chkDomesticSplit)
        switchNoDataWatchdog = findViewById(R.id.switchNoDataWatchdog)
        chkKillSwitch = findViewById(R.id.chkKillSwitch)
        chkAdBlocker = findViewById(R.id.chkAdBlocker)
        chkCustomDns = findViewById(R.id.chkCustomDns)
        customDnsBox = findViewById(R.id.customDnsBox)
        customDnsInput = findViewById(R.id.customDnsInput)
        chkAiUnlock = findViewById(R.id.chkAiUnlock)
        aiUnlockDnsBox = findViewById(R.id.aiUnlockDnsBox)
        aiUnlockDnsInput = findViewById(R.id.aiUnlockDnsInput)
        coreVersionText = findViewById(R.id.coreVersionText)
        btnToggleRawProfile = findViewById(R.id.btnToggleRawProfile)
        rawProfileBox = findViewById(R.id.rawProfileBox)
        profileInput = findViewById(R.id.profileInput)
        btnCopyRawProfile = findViewById(R.id.btnCopyRawProfile)
    }

    private fun restoreState() {
        val prefs = appPrefs()
        isDayTheme = (prefs.getString(KEY_APP_THEME, "dark") ?: "dark") == "light"
        val rawProto = prefs.getString(KEY_PROTOCOL, "aether") ?: "aether"
        var restoredProto = if (rawProto == "warp" || rawProto.isEmpty()) "aether" else rawProto
        if (!prefs.getBoolean(KEY_WARP_PSIPHON_POLICY_ACCEPTED, false) &&
            prefs.getBoolean(KEY_WARP_PSIPHON_FIRST_PROMPT_SHOWN, false) &&
            (restoredProto == "aether" || restoredProto == "psiphon")
        ) {
            restoredProto = "v2ray"
        }
        selectedProtocol = restoredProto
        val rawRegime = prefs.getString(KEY_REGIME, "auto") ?: "auto"
        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, rawRegime)
        aetherProto = prefs.getString(KEY_AETHER_PROTO, "auto") ?: "auto"
        if (RamerConfigEngine.AETHER_PROTOCOLS.none { it.first == aetherProto }) aetherProto = "auto"
        aetherTransport = prefs.getString(KEY_AETHER_TRANSPORT, "auto") ?: "auto"
        if (RamerConfigEngine.AETHER_TRANSPORTS.none { it.first == aetherTransport }) aetherTransport = "auto"
        aetherH3Opener = prefs.getString(KEY_AETHER_H3_OPENER, "auto") ?: "auto"
        if (RamerConfigEngine.AETHER_H3_OPENERS.none { it.first == aetherH3Opener }) aetherH3Opener = "auto"
        aetherNat64Country = prefs.getString(KEY_AETHER_NAT64_COUNTRY, "off") ?: "off"
        if (RamerConfigEngine.AETHER_NAT64_COUNTRIES.none { it.first == aetherNat64Country }) aetherNat64Country = "off"
        aetherHandshakeVia = prefs.getString(KEY_AETHER_HANDSHAKE_VIA, "off") ?: "off"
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
        val savedScanMode = prefs.getString(KEY_AETHER_SCAN_MODE, null)?.trim()?.lowercase(Locale.US)
        aetherScanMode = when {
            savedScanMode in setOf("turbo", "balanced", "thorough", "verified", "ironclad") -> savedScanMode!!
            prefs.getBoolean(KEY_WARP_DEEP_SCAN, false) -> "thorough"
            else -> "balanced"
        }
        switchWarpMasqueDeepSni.isChecked = prefs.getBoolean(KEY_WARP_MASQUE_DEEP_SNI, false)
        val rawScanIpMode = (prefs.getString(KEY_WARP_SCAN_IP_MODE, "all") ?: "all").lowercase(Locale.US)
        warpScanIpMode = if (rawScanIpMode in listOf("all", "ipv4", "ipv6")) rawScanIpMode else "all"
        chkDomesticSplit.isChecked = prefs.getBoolean(KEY_DOMESTIC_SPLIT, true)
        switchNoDataWatchdog.isChecked = prefs.getBoolean(RamerVpnService.KEY_NO_DATA_WATCHDOG_ENABLED, true)
        val rawSplitMode = (prefs.getString(KEY_SPLIT_TUNNEL_MODE, "all") ?: "all").lowercase(Locale.US)
        splitTunnelMode = if (rawSplitMode in listOf("all", "include", "exclude")) rawSplitMode else "all"
        splitTunnelPackages.clear()
        try {
            val spArr = JSONArray(prefs.getString(KEY_SPLIT_TUNNEL_PACKAGES, "[]") ?: "[]")
            for (i in 0 until spArr.length()) {
                val p = spArr.optString(i, "").trim()
                if (p.isNotEmpty() && p != packageName) {
                    splitTunnelPackages.add(p)
                }
            }
        } catch (_: Throwable) {
        }
        if (!prefs.getBoolean(KEY_GUARDRAILS_DEFAULT_ON_V119, false)) {
            prefs.edit()
                .putBoolean(KEY_KILL_SWITCH, true)
                .putBoolean(KEY_GUARDRAILS_DEFAULT_ON_V119, true)
                .apply()
            chkKillSwitch.isChecked = true
            chkAdBlocker.isChecked = prefs.getBoolean(KEY_AD_BLOCKER, false)
        } else {
            chkKillSwitch.isChecked = prefs.getBoolean(KEY_KILL_SWITCH, true)
            chkAdBlocker.isChecked = prefs.getBoolean(KEY_AD_BLOCKER, false)
        }
        chkCustomDns.isChecked = prefs.getBoolean(KEY_CUSTOM_DNS_ENABLED, false)
        customDnsInput.setText(prefs.getString(KEY_CUSTOM_DNS, "") ?: "")
        customDnsBox.visibility = if (chkCustomDns.isChecked) View.VISIBLE else View.GONE
        chkAiUnlock.isChecked = prefs.getBoolean(KEY_AI_UNLOCK_ENABLED, false)
        aiUnlockDnsInput.setText(prefs.getString(KEY_AI_UNLOCK_DNS, "") ?: "")
        aiUnlockDnsBox.visibility = if (chkAiUnlock.isChecked) View.VISIBLE else View.GONE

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

        activeV2raySubId = prefs.getString(KEY_ACTIVE_V2RAY_SUB_ID, "") ?: ""
        val rawFreeId = prefs.getString(KEY_ACTIVE_FREE_REPO_ID, "") ?: ""
        activeFreeRepoId = if (RamerConfigEngine.FREE_V2RAY_REPOS.any { it.id == rawFreeId }) rawFreeId else ""
        try {
            val subArr = JSONArray(prefs.getString(KEY_V2RAY_SUBSCRIPTIONS, "[]") ?: "[]")
            savedV2raySubscriptions.clear()
            for (i in 0 until subArr.length()) {
                val obj = subArr.optJSONObject(i) ?: continue
                val sub = RamerConfigEngine.subscriptionFromJson(obj) ?: continue
                savedV2raySubscriptions.add(sub)
            }
            if (activeV2raySubId.isEmpty() || savedV2raySubscriptions.none { it.id == activeV2raySubId }) {
                activeV2raySubId = savedV2raySubscriptions.firstOrNull()?.id ?: ""
            }
            activeV2rayGroup = when {
                activeFreeRepoId.isNotEmpty() -> "free"
                savedV2rayUris.isNotEmpty() || activeV2raySubId.isEmpty() -> "manual"
                else -> activeV2raySubId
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
                    warpCredsInfoText.text = "حساب معتبر کلودفلر آماده · IP: ${warpCreds?.ipv4}"
                }
            } catch (_: Throwable) {
            }
        }

        if (savedWarpEndpoint.contains("->")) {
            savedWarpEndpoint = ""
            prefs.edit().remove(KEY_SAVED_WARP_EP).apply()
        }
        switchAetherFastConnect.isChecked = prefs.getBoolean(KEY_AETHER_FAST_CONNECT, false)
        val hasCustomAether = prefs.getBoolean(KEY_AETHER_CUSTOM_ENABLED, false)
        switchWarpCustomOverride.isChecked = hasCustomAether
        val customIpSaved = prefs.getString(KEY_AETHER_CUSTOM_IP, null)
        val customPortSaved = prefs.getString(KEY_AETHER_CUSTOM_PORT, null)
        if (customIpSaved != null || customPortSaved != null) {
            warpIpInput.setText(customIpSaved ?: "")
            warpPortInput.setText(customPortSaved ?: "")
        } else if (hasCustomAether && savedWarpEndpoint.isNotEmpty()) {
            val (hostStr, portNum) = RamerConfigEngine.splitHostPortSafe(savedWarpEndpoint)
            if (hostStr.isNotEmpty() && portNum != null && portNum !in listOf(443, 8443, 4443, 8095)) {
                warpIpInput.setText(hostStr)
                warpPortInput.setText(portNum.toString())
            }
        }

        val rawPsiMode = prefs.getString(KEY_PSIPHON_MODE, "auto") ?: "auto"
        psiphonMode = if (rawPsiMode in listOf("auto", "turbo-steady", "direct", "conduit", "cdn-fronting")) rawPsiMode else "auto"
        val rawDirectOrLegacyRaw = (prefs.getString(KEY_PSIPHON_DIRECT_PROTO, "auto") ?: "auto").trim().lowercase(Locale.US)
        val rawDirectOrLegacy = when (rawDirectOrLegacyRaw) {
            "tapdance", "conjure" -> "shadowsocks"
            "tapdance-conjure" -> "stealth-hybrid"
            else -> rawDirectOrLegacyRaw
        }
        val savedTurboRaw = prefs.getString(KEY_PSIPHON_TURBO_PROTO, null)?.trim()?.lowercase(Locale.US)
        val savedTurbo = when (savedTurboRaw) {
            "tapdance-conjure" -> "stealth-hybrid"
            "tapdance", "conjure" -> "stealth-hybrid"
            else -> savedTurboRaw
        }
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
        psiphonBeastWorkers = prefs.getInt(KEY_PSIPHON_BEAST_WORKERS, 50).coerceIn(20, 150)
        seekPsiphonBeastWorkers.progress = (psiphonBeastWorkers - 20).coerceIn(0, 130)
        updatePsiphonBeastWorkersUI()
        switchPsiphonDeepScan.isChecked = prefs.getBoolean(KEY_PSIPHON_DEEP_SCAN, false)
        switchTorViaAether.isChecked = prefs.getBoolean(KEY_TOR_VIA_AETHER, true)
        torTunnelType = prefs.getString(KEY_TOR_TUNNEL_TYPE, "auto") ?: "auto"
        if (RamerConfigEngine.TOR_TUNNEL_TYPES.none { it.first == torTunnelType }) torTunnelType = "auto"
        torExitCountry = prefs.getString(KEY_TOR_EXIT_COUNTRY, "auto") ?: "auto"
        if (RamerConfigEngine.TOR_EXIT_COUNTRIES.none { it.first == torExitCountry }) torExitCountry = "auto"
        torBridgesInput.setText(prefs.getString(KEY_TOR_BRIDGES, "") ?: "")
        updateTorUI()
        firefoxRegion = prefs.getString(KEY_FIREFOX_REGION, "auto") ?: "auto"
        if (RamerConfigEngine.FIREFOX_LOCATIONS.none { it.first == firefoxRegion }) firefoxRegion = "auto"
        firefoxTransport = prefs.getString(KEY_FIREFOX_TRANSPORT, "auto") ?: "auto"
        if (firefoxTransport != "auto" && firefoxTransport != "h1" && firefoxTransport != "h2" && firefoxTransport != "h3") firefoxTransport = "auto"
        firefoxAccountEmail = prefs.getString(KEY_FIREFOX_ACCOUNT_EMAIL, "") ?: ""
        firefoxAccessToken = prefs.getString(KEY_FIREFOX_ACCESS_TOKEN, "") ?: ""
        firefoxRefreshToken = prefs.getString(KEY_FIREFOX_REFRESH_TOKEN, "") ?: ""
        firefoxProxyPassJwt = prefs.getString(KEY_FIREFOX_PROXYPASS_JWT, "") ?: ""
        val savedFfProxyHost = (prefs.getString(KEY_FIREFOX_PROXY_HOST, "") ?: "").trim()
        val deadFfHosts = setOf(
            "api8.m1.fastly-masque.net",
            "proxy.m1.fastly-masque.net",
            "de.m1.fastly-masque.net",
            "gb.m1.fastly-masque.net",
            "nl.m1.fastly-masque.net"
        )
        val savedFfHostOnly = savedFfProxyHost
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .lowercase(Locale.US)
        if (savedFfHostOnly in deadFfHosts) {
            firefoxProxyHostInput.setText("")
            lastAppliedFirefoxProxyHost = ""
            prefs.edit().remove(KEY_FIREFOX_PROXY_HOST).apply()
        } else {
            firefoxProxyHostInput.setText(savedFfProxyHost)
            lastAppliedFirefoxProxyHost = savedFfProxyHost
        }
        firefoxAdvancedContainer.visibility = View.GONE
        btnToggleFirefoxAdvanced.text = "تنظیمات پیشرفته ▾"
        updateFirefoxUI()

        psiphonProxySectionOpen = false
        psiphonProxyContentSection.visibility = View.GONE
        btnTogglePsiphonProxy.text = AppI18n.psiphonProxyBtnLabel(currentLang, isOpen = false, proxyOn = false)
        chkPsiphonProxyEnabled.isChecked = prefs.getBoolean(KEY_PSIPHON_PROXY_ENABLED, false)
        val restoredProxyMode = prefs.getString(KEY_PSIPHON_PROXY_MODE, "custom") ?: "custom"
        if (restoredProxyMode.equals("system", ignoreCase = true)) {
            radioPsiphonProxySystem.isChecked = true
        } else {
            radioPsiphonProxyCustom.isChecked = true
        }
        psiphonProxyHostInput.setText(prefs.getString(KEY_PSIPHON_PROXY_HOST, "127.0.0.1") ?: "127.0.0.1")
        val restoredProxyPort = prefs.getInt(KEY_PSIPHON_PROXY_PORT, 10808).coerceIn(1, 65535)
        psiphonProxyPortInput.setText(restoredProxyPort.toString())
        chkPsiphonProxyAuth.isChecked = prefs.getBoolean(KEY_PSIPHON_PROXY_AUTH, false)
        psiphonProxyUserInput.setText(prefs.getString(KEY_PSIPHON_PROXY_USER, "") ?: "")
        psiphonProxyPassInput.setText(prefs.getString(KEY_PSIPHON_PROXY_PASS, "") ?: "")
        psiphonProxyDomainInput.setText(prefs.getString(KEY_PSIPHON_PROXY_DOMAIN, "") ?: "")

        ikev2ServerNameInput.setText(prefs.getString(KEY_IKEV2_SERVER_NAME, "") ?: "")
        legacyHostInput.setText(prefs.getString(KEY_LEGACY_HOST, "") ?: "")
        legacyPortInput.setText(prefs.getString(KEY_LEGACY_PORT, "4500") ?: "4500")
        ikev2ServerIdentityInput.setText(prefs.getString(KEY_IKEV2_SERVER_IDENTITY, "") ?: "")
        legacyUserInput.setText(prefs.getString(KEY_LEGACY_USER, "") ?: "")
        legacyPskInput.setText(prefs.getString(KEY_LEGACY_PSK, "") ?: "")
        switchIkev2AutoCa.isChecked = prefs.getBoolean(KEY_IKEV2_AUTO_CA, true)
        selectedIkev2Id = prefs.getString(KEY_SELECTED_IKEV2_ID, "") ?: ""
        try {
            val arr = JSONArray(prefs.getString(KEY_SAVED_IKEV2_LIST, "[]") ?: "[]")
            savedIkev2Servers.clear()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                if (item.optString("host", "").isNotEmpty() && item.optString("user", "").isNotEmpty()) {
                    savedIkev2Servers.add(item)
                }
            }
        } catch (_: Throwable) {
        }
        val legacyHost = legacyHostInput.text.toString().trim()
        val legacyUser = legacyUserInput.text.toString().trim()
        val legacyPass = legacyPskInput.text.toString()
        if (savedIkev2Servers.isEmpty() && legacyHost.isNotEmpty() && legacyUser.isNotEmpty() && legacyPass.isNotEmpty()) {
            val item = JSONObject().apply {
                put("id", "ikev2_${System.currentTimeMillis()}")
                put("name", ikev2ServerNameInput.text.toString().trim().ifEmpty { legacyHost })
                put("host", legacyHost)
                put("port", legacyPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 4500)
                put("server_identity", ikev2ServerIdentityInput.text.toString().trim())
                put("user", legacyUser)
                put("pass", legacyPass)
                put("auto_ca", switchIkev2AutoCa.isChecked)
            }
            savedIkev2Servers.add(item)
            selectedIkev2Id = item.optString("id", "")
        }

        // Restore Full-Device DNS Tunnel State & Saved Profiles
        isSyncingDnsFields = true
        try {
            dnsEngine = prefs.getString(KEY_DNS_ENGINE, "soar") ?: "soar"
            dnsTransport = prefs.getString(KEY_DNS_TRANSPORT, "udp") ?: "udp"
            dnsRecordType = prefs.getString(KEY_DNS_RECORD_TYPE, "") ?: ""
            dnsTcpMode = prefs.getString(KEY_DNS_TCP_MODE_STR, null)
                ?: if (prefs.getBoolean(KEY_DNS_TCP_MODE, true)) "auto" else "off"
            dnsCountry = prefs.getString(KEY_DNS_COUNTRY, "IR") ?: "IR"
            dnsResolverMode = prefs.getString(KEY_DNS_RESOLVER_MODE, "roundrobin") ?: "roundrobin"
            dnsDiscoveryList = prefs.getString(KEY_DNS_DISCOVERY_LIST, "soar") ?: "soar"
            dnsProfileNameInput.setText(prefs.getString(KEY_DNS_PROFILE_NAME, "") ?: "")
            val restoredDom = prefs.getString(KEY_DNS_DOMAIN, "") ?: ""
            if (restoredDom.isNotEmpty()) tunnelDomainInput.setText(restoredDom)
            dnsPubKeyInput.setText(prefs.getString(KEY_DNS_PUBKEY, "") ?: "")
            dnsDohUrlInput.setText(prefs.getString(KEY_DNS_DOH_URL, "https://1.1.1.1/dns-query") ?: "https://1.1.1.1/dns-query")
            switchDnsTcpMode.isChecked = dnsTcpMode != "off"
            switchDnsBundledIr.isChecked = prefs.getBoolean(KEY_DNS_BUNDLED_IR, true)
            fun restoreOptInt(k: String): String {
                val v = prefs.getInt(k, 0)
                return if (v > 0) v.toString() else ""
            }
            dnsMaxQnameInput.setText(restoreOptInt(KEY_DNS_MAX_QNAME))
            dnsMaxLabelsInput.setText(restoreOptInt(KEY_DNS_MAX_LABELS))
            dnsClientIdSizeInput.setText(restoreOptInt(KEY_DNS_CLIENT_ID_SIZE))
            dnsRpsInput.setText(restoreOptInt(KEY_DNS_RPS))
            dnsIdleTimeoutInput.setText(restoreOptInt(KEY_DNS_IDLE_TIMEOUT))
            dnsKeepaliveInput.setText(restoreOptInt(KEY_DNS_KEEPALIVE))
            dnsUdpTimeoutInput.setText(restoreOptInt(KEY_DNS_UDP_TIMEOUT))
            dnsPayloadSizeInput.setText(restoreOptInt(KEY_DNS_PAYLOAD_SIZE))
            dnsMaxAnswerInput.setText(restoreOptInt(KEY_DNS_MAX_ANSWER))
            dnsSafeQnameInput.setText(restoreOptInt(KEY_DNS_SAFE_QNAME))
            dnsSocksUserInput.setText(prefs.getString(KEY_DNS_SOCKS_USER, "") ?: "")
            dnsSocksPassInput.setText(prefs.getString(KEY_DNS_SOCKS_PASS, "") ?: "")
            switchDnsSshEnabled.isChecked = prefs.getBoolean(KEY_DNS_SSH_ENABLED, false)
            dnsSshHostInput.setText(prefs.getString(KEY_DNS_SSH_HOST, "127.0.0.1") ?: "127.0.0.1")
            dnsSshPortInput.setText(prefs.getInt(KEY_DNS_SSH_PORT, 22).toString())
            dnsSshUserInput.setText(prefs.getString(KEY_DNS_SSH_USER, "") ?: "")
            dnsSshPassInput.setText(prefs.getString(KEY_DNS_SSH_PASS, "") ?: "")
            dnsSshPrivKeyInput.setText(prefs.getString(KEY_DNS_SSH_PRIV_KEY, "") ?: "")
            dnsSshPassphraseInput.setText(prefs.getString(KEY_DNS_SSH_PASSPHRASE, "") ?: "")
            qpsPerResolver = prefs.getInt(KEY_DNS_QPS, 4).coerceIn(1, 10)
            qpsSeekBar.max = 9
            qpsSeekBar.progress = (qpsPerResolver - 1).coerceIn(0, 9)
            qpsLabelText.text = "نرخ درخواست روی هر ریزالور: $qpsPerResolver QPS"
            maxSelectedResolvers = prefs.getInt(KEY_DNS_MAX_SELECTED_RESOLVERS, 4).coerceIn(1, 12)
            val rArr = JSONArray(prefs.getString(KEY_DNS_RESOLVERS_LIST, "[]") ?: "[]")
            if (rArr.length() > 0) {
                val restoredRes = mutableListOf<String>()
                for (i in 0 until rArr.length()) {
                    val v = rArr.optString(i, "").trim()
                    if (v.isNotEmpty()) restoredRes.add(v)
                }
                if (restoredRes.isNotEmpty()) {
                    resolversList.clear()
                    resolversList.addAll(restoredRes.distinct())
                }
            }
            val actArr = JSONArray(prefs.getString(KEY_DNS_ACTIVE_RESOLVERS_LIST, "[]") ?: "[]")
            val restoredActive = mutableListOf<String>()
            for (i in 0 until actArr.length()) {
                val v = actArr.optString(i, "").trim()
                if (v.isNotEmpty() && v in resolversList && v !in restoredActive) restoredActive.add(v)
            }
            activeResolversList.clear()
            if (restoredActive.isNotEmpty()) {
                activeResolversList.addAll(restoredActive.take(maxSelectedResolvers))
            } else {
                activeResolversList.addAll(resolversList.take(maxSelectedResolvers))
            }
            selectedDnsProfileId = prefs.getString(KEY_SELECTED_DNS_PROFILE_ID, "") ?: ""
            val dnsArr = JSONArray(prefs.getString(KEY_SAVED_DNS_PROFILES, "[]") ?: "[]")
            savedDnsProfiles.clear()
            for (i in 0 until dnsArr.length()) {
                val obj = dnsArr.optJSONObject(i) ?: continue
                val p = RamerConfigEngine.dnsProfileFromJson(obj) ?: continue
                savedDnsProfiles.add(p)
            }
        } catch (_: Throwable) {
        } finally {
            isSyncingDnsFields = false
        }

        aetherMasqueSniInput.setText(prefs.getString(KEY_AETHER_MASQUE_SNI, "") ?: "")

        isSyncingProxyFields = true
        try {
            val rawConnMode = prefs.getString(KEY_CONNECTION_MODE, "vpn") ?: "vpn"
            connectionMode = if (rawConnMode.equals("proxy", ignoreCase = true)) "proxy" else "vpn"
            proxyListenIpInput.setText(prefs.getString(KEY_PROXY_LISTEN_IP, RamerConfigEngine.DEFAULT_PROXY_LISTEN_IP) ?: RamerConfigEngine.DEFAULT_PROXY_LISTEN_IP)
            proxySocksPortInput.setText(prefs.getInt(KEY_PROXY_SOCKS_PORT, RamerConfigEngine.DEFAULT_PROXY_SOCKS_PORT).toString())
            proxyHttpPortInput.setText(prefs.getInt(KEY_PROXY_HTTP_PORT, RamerConfigEngine.DEFAULT_PROXY_HTTP_PORT).toString())
            proxyAuthUserInput.setText(prefs.getString(KEY_PROXY_AUTH_USER, "") ?: "")
            proxyAuthPassInput.setText(prefs.getString(KEY_PROXY_AUTH_PASS, "") ?: "")
        } finally {
            isSyncingProxyFields = false
        }

        currentNativeProfileJson = prefs.getString(KEY_ACTIVE_PROFILE, "") ?: ""
        if (rawProfileVisible && currentNativeProfileJson.isNotEmpty()) {
            profileInput.setText(currentNativeProfileJson)
        }
    }

    private fun proxyListenIpValue(): String =
        if (::proxyListenIpInput.isInitialized) {
            proxyListenIpInput.text.toString().trim().ifEmpty { RamerConfigEngine.DEFAULT_PROXY_LISTEN_IP }
        } else {
            RamerConfigEngine.DEFAULT_PROXY_LISTEN_IP
        }

    private fun proxySocksPortValue(): Int =
        if (::proxySocksPortInput.isInitialized) {
            proxySocksPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1024, 65535)
                ?: RamerConfigEngine.DEFAULT_PROXY_SOCKS_PORT
        } else {
            RamerConfigEngine.DEFAULT_PROXY_SOCKS_PORT
        }

    private fun proxyHttpPortValue(): Int =
        if (::proxyHttpPortInput.isInitialized) {
            proxyHttpPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1024, 65535)
                ?: RamerConfigEngine.DEFAULT_PROXY_HTTP_PORT
        } else {
            RamerConfigEngine.DEFAULT_PROXY_HTTP_PORT
        }

    private fun proxyAuthUserValue(): String =
        if (::proxyAuthUserInput.isInitialized) proxyAuthUserInput.text.toString().trim() else ""

    private fun proxyAuthPassValue(): String =
        if (::proxyAuthPassInput.isInitialized) proxyAuthPassInput.text.toString() else ""

    private fun aetherMasqueSniValue(): String =
        if (::aetherMasqueSniInput.isInitialized && (!::switchWarpCustomOverride.isInitialized || switchWarpCustomOverride.isChecked)) {
            aetherMasqueSniInput.text.toString().trim()
        } else {
            ""
        }

    private fun psiphonProxyModeValue(): String =
        if (::radioPsiphonProxySystem.isInitialized && radioPsiphonProxySystem.isChecked) "system" else "custom"

    private fun saveSelectionPrefs() {
        val splitPkgJson = JSONArray().apply {
            splitTunnelPackages.forEach { put(it) }
        }.toString()
        appPrefs()
            .edit()
            .putString(KEY_PROTOCOL, selectedProtocol)
            .putString(KEY_REGIME, currentRegime)
            .putString(KEY_ACTIVE_FREE_REPO_ID, activeFreeRepoId)
            .putInt(KEY_TIMEOUT_SEC, connectTimeoutSec)
            .putString(KEY_AETHER_PROTO, aetherProto)
            .putString(KEY_AETHER_TRANSPORT, aetherTransport)
            .putString(KEY_AETHER_H3_OPENER, aetherH3Opener)
            .putString(KEY_AETHER_NAT64_COUNTRY, aetherNat64Country)
            .putString(KEY_AETHER_HANDSHAKE_VIA, aetherHandshakeVia)
            .putBoolean(KEY_AETHER_CUSTOM_ENABLED, if (::switchWarpCustomOverride.isInitialized) switchWarpCustomOverride.isChecked else false)
            .putBoolean(KEY_AETHER_FAST_CONNECT, if (::switchAetherFastConnect.isInitialized) switchAetherFastConnect.isChecked else false)
            .putString(KEY_AETHER_CUSTOM_IP, if (::warpIpInput.isInitialized) warpIpInput.text.toString().trim() else "")
            .putString(KEY_AETHER_CUSTOM_PORT, if (::warpPortInput.isInitialized) warpPortInput.text.toString().trim() else "")
            .putString(KEY_AETHER_MASQUE_SNI, if (::aetherMasqueSniInput.isInitialized) aetherMasqueSniInput.text.toString().trim() else "")
            .putString(KEY_CONNECTION_MODE, connectionMode)
            .putString(KEY_PROXY_LISTEN_IP, proxyListenIpValue())
            .putInt(KEY_PROXY_SOCKS_PORT, proxySocksPortValue())
            .putInt(KEY_PROXY_HTTP_PORT, proxyHttpPortValue())
            .putString(KEY_PROXY_AUTH_USER, proxyAuthUserValue())
            .putString(KEY_PROXY_AUTH_PASS, proxyAuthPassValue())
            .putBoolean(KEY_V2RAY_FRAG, chkV2rayFragment.isChecked)
            .putBoolean(KEY_WARP_JUNK, chkWarpJunk.isChecked)
            .putString(KEY_AETHER_SCAN_MODE, aetherScanMode)
            .putBoolean(KEY_WARP_DEEP_SCAN, isAetherDeepScanMode())
            .putBoolean(KEY_WARP_MASQUE_DEEP_SNI, switchWarpMasqueDeepSni.isChecked)
            .putString(KEY_WARP_SCAN_IP_MODE, warpScanIpMode)
            .putBoolean(KEY_DOMESTIC_SPLIT, chkDomesticSplit.isChecked)
            .putBoolean(RamerVpnService.KEY_NO_DATA_WATCHDOG_ENABLED, if (::switchNoDataWatchdog.isInitialized) switchNoDataWatchdog.isChecked else true)
            .putString(KEY_SPLIT_TUNNEL_MODE, splitTunnelMode)
            .putString(KEY_SPLIT_TUNNEL_PACKAGES, splitPkgJson)
            .putBoolean(KEY_KILL_SWITCH, chkKillSwitch.isChecked)
            .putBoolean(KEY_AD_BLOCKER, chkAdBlocker.isChecked)
            .putBoolean(KEY_CUSTOM_DNS_ENABLED, chkCustomDns.isChecked)
            .putString(KEY_CUSTOM_DNS, customDnsInput.text.toString().trim())
            .putBoolean(KEY_AI_UNLOCK_ENABLED, chkAiUnlock.isChecked)
            .putString(KEY_AI_UNLOCK_DNS, aiUnlockDnsInput.text.toString().trim())
            .apply()
    }

    private fun savePsiphonPrefs() {
        val rawPort = if (::psiphonProxyPortInput.isInitialized) {
            psiphonProxyPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 10808
        } else {
            10808
        }
        appPrefs()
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
            .putInt(KEY_PSIPHON_BEAST_WORKERS, psiphonBeastWorkers.coerceIn(20, 150))
            .putBoolean(KEY_PSIPHON_DEEP_SCAN, switchPsiphonDeepScan.isChecked)
            .putBoolean(KEY_PSIPHON_PROXY_ENABLED, chkPsiphonProxyEnabled.isChecked)
            .putString(KEY_PSIPHON_PROXY_MODE, psiphonProxyModeValue())
            .putString(KEY_PSIPHON_PROXY_HOST, psiphonProxyHostInput.text.toString().trim())
            .putInt(KEY_PSIPHON_PROXY_PORT, rawPort)
            .putBoolean(KEY_PSIPHON_PROXY_AUTH, chkPsiphonProxyAuth.isChecked)
            .putString(KEY_PSIPHON_PROXY_USER, psiphonProxyUserInput.text.toString().trim())
            .putString(KEY_PSIPHON_PROXY_PASS, psiphonProxyPassInput.text.toString())
            .putString(KEY_PSIPHON_PROXY_DOMAIN, psiphonProxyDomainInput.text.toString().trim())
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
        appPrefs()
            .edit()
            .putString(KEY_WARP_CREDS_JSON, obj.toString())
            .apply()
    }

    private fun saveWorkingWarpEndpoint(ep: String) {
        val cleanEp = ep.trim()
        if (cleanEp.isEmpty() || cleanEp.contains("->")) return
        savedWarpEndpoint = cleanEp
        appPrefs()
            .edit()
            .putString(KEY_SAVED_WARP_EP, cleanEp)
            .apply()
        updateSavedWarpBanner()
        updateProtocolUI()
    }

    private fun saveV2rayUrisToPrefs() {
        val arr = JSONArray()
        savedV2rayUris.forEach { arr.put(it) }
        appPrefs()
            .edit()
            .putString(KEY_SAVED_V2RAY_LIST, arr.toString())
            .putString(KEY_LAST_V2RAY_URI, proxyUriInput.text.toString().trim())
            .apply()
    }

    private fun saveV2raySubscriptionsToPrefs() {
        val arr = JSONArray()
        savedV2raySubscriptions.forEach { arr.put(RamerConfigEngine.subscriptionToJson(it)) }
        appPrefs()
            .edit()
            .putString(KEY_V2RAY_SUBSCRIPTIONS, arr.toString())
            .putString(KEY_ACTIVE_V2RAY_SUB_ID, activeV2raySubId)
            .apply()
    }

    private fun saveLegacyInputs() {
        appPrefs()
            .edit()
            .putString(KEY_IKEV2_SERVER_NAME, ikev2ServerNameInput.text.toString().trim())
            .putString(KEY_LEGACY_HOST, legacyHostInput.text.toString().trim())
            .putString(KEY_LEGACY_PORT, legacyPortInput.text.toString().trim())
            .putString(KEY_IKEV2_SERVER_IDENTITY, ikev2ServerIdentityInput.text.toString().trim())
            .putString(KEY_LEGACY_USER, legacyUserInput.text.toString().trim())
            .putString(KEY_LEGACY_PSK, legacyPskInput.text.toString().trim())
            .putBoolean(KEY_IKEV2_AUTO_CA, switchIkev2AutoCa.isChecked)
            .putString(KEY_SELECTED_IKEV2_ID, selectedIkev2Id)
            .apply()
    }

    private fun saveIkev2ServersToPrefs() {
        val arr = JSONArray()
        savedIkev2Servers.forEach { arr.put(it) }
        appPrefs()
            .edit()
            .putString(KEY_SAVED_IKEV2_LIST, arr.toString())
            .putString(KEY_SELECTED_IKEV2_ID, selectedIkev2Id)
            .apply()
    }

    private fun upsertCurrentIkev2Server(): JSONObject {
        val host = legacyHostInput.text.toString().trim()
        val port = legacyPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 4500
        val srvId = ikev2ServerIdentityInput.text.toString().trim()
        val user = legacyUserInput.text.toString().trim()
        val pass = legacyPskInput.text.toString()
        val label = ikev2ServerNameInput.text.toString().trim().ifEmpty { host }

        val existingIdx = savedIkev2Servers.indexOfFirst { item ->
            item.optString("host") == host &&
                item.optInt("port", 4500) == port &&
                item.optString("user") == user &&
                item.optString("server_identity") == srvId
        }
        if (existingIdx >= 0) {
            val existing = savedIkev2Servers[existingIdx]
            existing.put("name", label)
            existing.put("pass", pass)
            existing.put("auto_ca", switchIkev2AutoCa.isChecked)
            selectedIkev2Id = existing.optString("id", "")
            saveIkev2ServersToPrefs()
            saveLegacyInputs()
            renderSavedIkev2List()
            return existing
        }

        val id = "ikev2_${System.currentTimeMillis()}_${savedIkev2Servers.size}"
        val fresh = JSONObject().apply {
            put("id", id)
            put("name", label)
            put("host", host)
            put("port", port)
            put("server_identity", srvId)
            put("user", user)
            put("pass", pass)
            put("auto_ca", switchIkev2AutoCa.isChecked)
        }
        savedIkev2Servers.add(0, fresh)
        if (savedIkev2Servers.size > 20) savedIkev2Servers.removeAt(savedIkev2Servers.lastIndex)
        selectedIkev2Id = id
        saveIkev2ServersToPrefs()
        saveLegacyInputs()
        renderSavedIkev2List()
        return fresh
    }

    private fun setupBottomNav() {
        navConnect.setOnClickListener { switchMainTab(0) }
        navConfigs.setOnClickListener { switchMainTab(1) }
        navSettings.setOnClickListener { switchMainTab(2) }
    }

    private fun animateTabIn(target: View) {
        target.animate().cancel()
        target.scaleX = 1f
        target.scaleY = 1f
        if (isDeviceWarmOrSaver()) {
            target.alpha = 1f
            target.translationY = 0f
            return
        }
        target.alpha = 0f
        target.translationY = 14f
        target.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(220L)
            .setInterpolator(DecelerateInterpolator(1.8f))
            .start()
    }

    private fun animateContainerChildrenStagger(container: ViewGroup, maxAnimated: Int = 7) {
        if (isDeviceWarmOrSaver()) return
        val count = minOf(container.childCount, maxAnimated)
        for (i in 0 until count) {
            val child = container.getChildAt(i) ?: continue
            child.animate().cancel()
            child.alpha = 0f
            child.translationY = 14f
            child.scaleX = 1f
            child.scaleY = 1f
            child.animate()
                .alpha(1f)
                .translationY(0f)
                .setStartDelay(i * 28L)
                .setDuration(210L)
                .setInterpolator(DecelerateInterpolator(1.8f))
                .start()
        }
    }

    @Suppress("ClickableViewAccessibility")
    private fun attachSubtleButtonSpring(target: View) {
        target.setOnTouchListener { v, event ->
            if (isFinishing || isDestroyed || isDeviceWarmOrSaver()) return@setOnTouchListener false
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    v.animate().cancel()
                    v.animate()
                        .scaleX(0.955f)
                        .scaleY(0.955f)
                        .setDuration(85L)
                        .setInterpolator(AccelerateDecelerateInterpolator())
                        .start()
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.animate().cancel()
                    v.animate()
                        .scaleX(1f)
                        .scaleY(1f)
                        .setDuration(190L)
                        .setInterpolator(OvershootInterpolator(1.45f))
                        .start()
                }
            }
            false
        }
    }

    private fun animateDialogCardEntrance(card: View) {
        card.animate().cancel()
        if (isDeviceWarmOrSaver()) {
            card.alpha = 1f
            card.scaleX = 1f
            card.scaleY = 1f
            card.translationY = 0f
            return
        }
        card.alpha = 0f
        card.scaleX = 0.91f
        card.scaleY = 0.91f
        card.translationY = 22f
        card.animate()
            .alpha(1f)
            .scaleX(1f)
            .scaleY(1f)
            .translationY(0f)
            .setDuration(265L)
            .setInterpolator(OvershootInterpolator(1.14f))
            .withLayer()
            .start()
    }

    private val collapsibleAnimators = java.util.WeakHashMap<View, android.animation.ValueAnimator>()

    private fun animateCollapsibleSection(section: View, expand: Boolean) {
        section.animate().cancel()
        collapsibleAnimators.remove(section)?.cancel()
        val lp = section.layoutParams
        if (isDeviceWarmOrSaver() || lp == null) {
            section.visibility = if (expand) View.VISIBLE else View.GONE
            if (lp != null) {
                lp.height = ViewGroup.LayoutParams.WRAP_CONTENT
                section.layoutParams = lp
            }
            section.alpha = 1f
            section.scaleY = 1f
            section.translationY = 0f
            return
        }
        if (expand && section.visibility == View.VISIBLE && section.alpha >= 0.99f && lp.height == ViewGroup.LayoutParams.WRAP_CONTENT) {
            return
        }
        if (!expand && section.visibility == View.GONE) {
            return
        }
        val d = resources.displayMetrics.density
        var cancelled = false
        if (expand) {
            val parentWidth = (section.parent as? View)?.let { p ->
                (p.width - p.paddingLeft - p.paddingRight).coerceAtLeast(0)
            } ?: 0
            val widthSpec = if (parentWidth > 0) {
                View.MeasureSpec.makeMeasureSpec(parentWidth, View.MeasureSpec.EXACTLY)
            } else {
                View.MeasureSpec.makeMeasureSpec(resources.displayMetrics.widthPixels, View.MeasureSpec.AT_MOST)
            }
            section.measure(widthSpec, View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
            val targetHeight = section.measuredHeight.coerceAtLeast(1)
            val startHeight = if (section.visibility == View.VISIBLE && section.height > 0) section.height else 0

            section.pivotY = 0f
            lp.height = startHeight
            section.layoutParams = lp
            section.alpha = if (startHeight > 0) section.alpha else 0f
            section.scaleY = 1f
            section.translationY = if (startHeight > 0) section.translationY else -8f * d
            section.visibility = View.VISIBLE

            val anim = android.animation.ValueAnimator.ofInt(startHeight, targetHeight).apply {
                duration = 260L
                interpolator = DecelerateInterpolator(1.8f)
                addUpdateListener { va ->
                    val frac = va.animatedFraction
                    val curLp = section.layoutParams
                    curLp.height = va.animatedValue as Int
                    section.layoutParams = curLp
                    section.alpha = frac.coerceIn(0f, 1f)
                    section.translationY = (-8f * d) * (1f - frac)
                }
                addListener(object : android.animation.AnimatorListenerAdapter() {
                    override fun onAnimationCancel(animation: android.animation.Animator) {
                        cancelled = true
                    }
                    override fun onAnimationEnd(animation: android.animation.Animator) {
                        collapsibleAnimators.remove(section)
                        if (!cancelled) {
                            val endLp = section.layoutParams
                            endLp.height = ViewGroup.LayoutParams.WRAP_CONTENT
                            section.layoutParams = endLp
                            section.alpha = 1f
                            section.scaleY = 1f
                            section.translationY = 0f
                        }
                    }
                })
            }
            collapsibleAnimators[section] = anim
            anim.start()
        } else {
            val startHeight = section.height.takeIf { it > 0 } ?: run {
                section.visibility = View.GONE
                return
            }
            section.pivotY = 0f
            val anim = android.animation.ValueAnimator.ofInt(startHeight, 0).apply {
                duration = 210L
                interpolator = AccelerateDecelerateInterpolator()
                addUpdateListener { va ->
                    val frac = va.animatedFraction
                    val curLp = section.layoutParams
                    curLp.height = va.animatedValue as Int
                    section.layoutParams = curLp
                    section.alpha = (1f - frac).coerceIn(0f, 1f)
                    section.translationY = (-6f * d) * frac
                }
                addListener(object : android.animation.AnimatorListenerAdapter() {
                    override fun onAnimationCancel(animation: android.animation.Animator) {
                        cancelled = true
                    }
                    override fun onAnimationEnd(animation: android.animation.Animator) {
                        collapsibleAnimators.remove(section)
                        if (!cancelled) {
                            section.visibility = View.GONE
                            val endLp = section.layoutParams
                            endLp.height = ViewGroup.LayoutParams.WRAP_CONTENT
                            section.layoutParams = endLp
                            section.alpha = 1f
                            section.scaleY = 1f
                            section.translationY = 0f
                        }
                    }
                })
            }
            collapsibleAnimators[section] = anim
            anim.start()
        }
    }

    private fun switchMainTab(idx: Int) {
        val tabChanged = lastMainTabIdx != idx && lastMainTabIdx != -1
        lastMainTabIdx = idx

        tabConnect.visibility = if (idx == 0) View.VISIBLE else View.GONE
        tabConfigs.visibility = if (idx == 1) View.VISIBLE else View.GONE
        tabSettings.visibility = if (idx == 2) View.VISIBLE else View.GONE

        if (tabChanged) {
            if (::mainWorkspaceScroll.isInitialized) {
                mainWorkspaceScroll.scrollTo(0, 0)
            }
            val activeView = when (idx) {
                0 -> tabConnect
                1 -> tabConfigs
                else -> tabSettings
            }
            animateTabIn(activeView)
        }
        AppI18n.applyToViewTree(
            when (idx) {
                0 -> tabConnect
                1 -> tabConfigs
                else -> tabSettings
            },
            currentLang
        )

        val buttons = listOf(navConnect, navConfigs, navSettings)
        buttons.forEachIndexed { i, btn ->
            val active = i == idx
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) navActiveBgRes() else navIdleBgRes(),
                textColorHex = if (active) navActiveColorHex() else navIdleTextHex(),
                iconColorHex = if (active) navActiveColorHex() else navIdleTextHex()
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
        scheduleBottomDockBlurUpdate()
    }

    private fun switchConfigSubTab(proto: String) {
        val norm = when (proto) {
            "v2ray", "aether", "psiphon", "tor", "firefox", "relay", "dns" -> proto
            "warp" -> "aether"
            else -> "v2ray"
        }
        val activePanel = when (norm) {
            "v2ray" -> panelConfigV2ray
            "aether" -> panelConfigWarp
            "psiphon" -> panelConfigPsiphon
            "tor" -> panelConfigTor
            "firefox" -> panelConfigFirefox
            "relay" -> panelConfigLegacy
            else -> panelConfigDns
        }
        val wasVisible = activePanel.visibility == View.VISIBLE
        panelConfigV2ray.visibility = if (norm == "v2ray") View.VISIBLE else View.GONE
        panelConfigWarp.visibility = if (norm == "aether") View.VISIBLE else View.GONE
        panelConfigPsiphon.visibility = if (norm == "psiphon") View.VISIBLE else View.GONE
        panelConfigTor.visibility = if (norm == "tor") View.VISIBLE else View.GONE
        panelConfigFirefox.visibility = if (norm == "firefox") View.VISIBLE else View.GONE
        panelConfigLegacy.visibility = if (norm == "relay") View.VISIBLE else View.GONE
        panelConfigDns.visibility = if (norm == "dns") View.VISIBLE else View.GONE
        if (!wasVisible) {
            animateTabIn(activePanel)
        }

        val map = listOf(
            "v2ray" to subTabV2ray,
            "aether" to subTabWarp,
            "psiphon" to subTabPsiphon,
            "tor" to subTabTor,
            "firefox" to subTabFirefox,
            "relay" to subTabLegacy,
            "dns" to subTabDns
        )
        map.forEach { (key, btn) ->
            val active = norm == key
            val activeRes = when (key) {
                "aether" -> R.drawable.bg_btn_tile_active_sky
                "v2ray" -> R.drawable.bg_btn_tile_active_indigo
                "relay" -> R.drawable.bg_btn_tile_active_amber
                "psiphon" -> R.drawable.bg_btn_tile_active_pink
                "firefox" -> R.drawable.bg_btn_tile_active_orange
                "tor" -> R.drawable.bg_btn_tile_active_purple
                else -> R.drawable.bg_btn_tile_active_teal
            }
            val activeTextHex = if (key == "relay") "#0F172A" else "#FFFFFF"
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) activeRes else idleTileBgRes(),
                textColorHex = if (active) activeTextHex else idleTileTextHex()
            )
        }
        if (::tabConfigs.isInitialized) {
            AppI18n.applyToViewTree(tabConfigs, currentLang)
        }
        scheduleBottomDockBlurUpdate()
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
        homeLivePingBadge.setOnClickListener {
            if (connectionState == "connected") {
                runHomeLivePingTest(force = true)
            }
        }
        btnHomeSwitchFreeServer.setOnClickListener {
            if (connectionState == "connected" && selectedProtocol == "v2ray" && activeFreeRepoId.isNotEmpty()) {
                showFreeServerSwitcherDialog()
            }
        }

        val pickProto = { proto: String ->
            val applyPick = {
                val changed = selectedProtocol != proto
                if (!changed) {
                    currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(proto, currentRegime)
                    saveSelectionPrefs()
                    updateProtocolUI()
                    updateRegimeUI()
                } else {
                    confirmApplyWhileConnected(
                        detail = "برای تغییر پروتکل به ${RamerConfigEngine.protocolTitle(proto)}، اتصال فعال باید دوباره برقرار شود.",
                        onConfirmApply = {
                            selectedProtocol = proto
                            // Dynamically enforce valid threat regimes for the selected protocol!
                            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(proto, currentRegime)
                            saveSelectionPrefs()
                            updateProtocolUI()
                            updateRegimeUI()
                        }
                    )
                }
            }
            if (proto == "aether" || proto == "psiphon") {
                ensureWarpPsiphonPrivacyAccepted { applyPick() }
            } else {
                applyPick()
            }
        }

        protoWarpBtn.setOnClickListener { pickProto("aether") }
        protoPsiphonBtn.setOnClickListener { pickProto("psiphon") }
        protoV2rayBtn.setOnClickListener { pickProto("v2ray") }
        protoTorBtn.setOnClickListener { pickProto("tor") }
        protoLegacyBtn.setOnClickListener { pickProto("relay") }
        protoDnsBtn.setOnClickListener { pickProto("dns") }
        protoFirefoxBtn.setOnClickListener { pickProto("firefox") }
        listOf(
            protoWarpBtn, protoPsiphonBtn, protoV2rayBtn, protoTorBtn, protoLegacyBtn, protoDnsBtn, protoFirefoxBtn,
            btnHomeQuickAction, btnHomeQuickSettings, btnHomeV2raySubRefresh, btnHomeV2raySubManage
        ).forEach { attachSubtleButtonSpring(it) }

        btnHomeQuickSettings.setOnClickListener {
            switchMainTab(1)
            switchConfigSubTab(selectedProtocol)
        }

        btnHomeQuickAction.setOnClickListener {
            when (selectedProtocol) {
                "relay" -> showQuickIkev2ServerPickerDialog()
                "psiphon" -> showOptionPickerDialog(
                    title = "انتخاب کشور Psiphon",
                    options = RamerConfigEngine.PSIPHON_REGIONS,
                    selectedKey = psiphonRegion,
                    searchable = true,
                    withCountryFlags = true
                ) { _, key ->
                    if (key == psiphonRegion) return@showOptionPickerDialog
                    psiphonRegion = key
                    savePsiphonPrefs()
                    updatePsiphonUI()
                    updateProtocolUI()
                }
                "tor" -> showOptionPickerDialog(
                    title = "انتخاب کشور خروجی Tor",
                    options = RamerConfigEngine.TOR_EXIT_COUNTRIES,
                    selectedKey = torExitCountry,
                    searchable = true,
                    withCountryFlags = true
                ) { _, key ->
                    if (key == torExitCountry) return@showOptionPickerDialog
                    torExitCountry = key
                    saveTorPrefs()
                    updateTorUI()
                    updateProtocolUI()
                }
                "firefox" -> showFirefoxRegionPickerDialog()
                "v2ray" -> showQuickV2rayTabbedPickerDialog()
                else -> {
                    switchMainTab(1)
                    switchConfigSubTab(selectedProtocol)
                }
            }
        }

        btnHomeV2raySubRefresh.setOnClickListener {
            val activeSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
                ?: savedV2raySubscriptions.firstOrNull()
            if (activeSub != null && activeSub.url.isNotEmpty()) {
                addOrRefreshV2raySubscription(
                    rawUrl = activeSub.url,
                    fromHome = true,
                    customName = if (activeSub.customTitle) activeSub.title else "",
                    clearInputs = false
                )
            } else {
                switchMainTab(1)
                switchConfigSubTab("v2ray")
            }
        }

        btnHomeV2raySubManage.setOnClickListener {
            switchMainTab(1)
            switchConfigSubTab("v2ray")
        }

        val pickRegime = { key: String ->
            val allowed = RamerConfigEngine.allowedRegimesForProtocol(selectedProtocol)
            if (key in allowed) {
                val changed = currentRegime != key
                if (!changed) {
                    saveSelectionPrefs()
                    updateRegimeUI()
                } else {
                    confirmApplyWhileConnected(
                        detail = "برای تغییر حالت شبکه به «${RamerConfigEngine.regimeTitleForProtocol(selectedProtocol, key)}»، اتصال فعال باید دوباره برقرار شود.",
                        onConfirmApply = {
                            currentRegime = key
                            saveSelectionPrefs()
                            updateRegimeUI()
                        }
                    )
                }
            }
        }

        regimeDirectBtn.setOnClickListener { pickRegime("direct") }
        regimeAutoBtn.setOnClickListener { pickRegime("auto") }
        regimeFlowRotateBtn.setOnClickListener { pickRegime("flow-rotate") }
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
        btnHeaderTelegram.setOnClickListener { showTelegramChannelDialog() }
        btnHeaderDonate.setOnClickListener { showTronDonateDialog() }

        subTabV2ray.setOnClickListener { switchConfigSubTab("v2ray") }
        subTabWarp.setOnClickListener {
            ensureWarpPsiphonPrivacyAccepted { switchConfigSubTab("aether") }
        }
        subTabPsiphon.setOnClickListener {
            ensureWarpPsiphonPrivacyAccepted { switchConfigSubTab("psiphon") }
        }
        subTabTor.setOnClickListener { switchConfigSubTab("tor") }
        subTabFirefox.setOnClickListener { switchConfigSubTab("firefox") }
        subTabLegacy.setOnClickListener { switchConfigSubTab("relay") }
        subTabDns.setOnClickListener { switchConfigSubTab("dns") }

        // Tor Config Manager
        switchTorViaAether.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            if (isChecked && !isWarpPsiphonPrivacyAccepted()) {
                ensureWarpPsiphonPrivacyAccepted {
                    saveTorPrefs()
                    updateTorUI()
                    updateProtocolUI()
                }
                if (!isWarpPsiphonPrivacyAccepted()) {
                    suppressSettingChangePrompt = true
                    switchTorViaAether.isChecked = false
                    suppressSettingChangePrompt = false
                }
                return@setOnCheckedChangeListener
            }
            saveTorPrefs()
            updateTorUI()
            updateProtocolUI()
        }
        torExitCountryPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب کشور خروجی Tor",
                options = RamerConfigEngine.TOR_EXIT_COUNTRIES,
                selectedKey = torExitCountry,
                searchable = true,
                withCountryFlags = true
            ) { _, key ->
                if (key == torExitCountry) return@showOptionPickerDialog
                torExitCountry = key
                saveTorPrefs()
                updateTorUI()
                updateProtocolUI()
                if (key != "auto" && !TorProcessManager.hasGeoIpFiles(this)) {
                    showInAppBanner("کشور ذخیره شد؛ توجه: فایل GeoIP در این بیلد موجود نیست و Tor ممکن است خودکار متصل شود.", isError = false)
                }
            }
        }
        torTunnelTypePickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب نوع تونل Tor",
                options = RamerConfigEngine.TOR_TUNNEL_TYPES,
                selectedKey = torTunnelType,
                searchable = false
            ) { _, key ->
                if (key == torTunnelType) return@showOptionPickerDialog
                torTunnelType = key
                saveTorPrefs()
                updateTorUI()
                if (key in listOf("webtunnel", "obfs4", "direct") && !torAdvancedSectionOpen) {
                    torAdvancedSectionOpen = true
                    animateCollapsibleSection(torAdvancedSection, true)
                    btnToggleTorAdvanced.text = AppI18n.torAdvancedToggleLabel(currentLang, true)
                }
                if ((key == "webtunnel" || key == "obfs4") && !TorProcessManager.hasLyrebirdPlugin(this)) {
                    showInAppBanner(AppI18n.tr(currentLang, "توجه: افزونه liblyrebird.so در این بسته نصبی قرار ندارد؛ برای اتصال مطمئن حالت خودکار را انتخاب کنید."), isError = false)
                }
            }
        }
        btnToggleTorAdvanced.setOnClickListener {
            torAdvancedSectionOpen = !torAdvancedSectionOpen
            animateCollapsibleSection(torAdvancedSection, torAdvancedSectionOpen)
            btnToggleTorAdvanced.text = AppI18n.torAdvancedToggleLabel(currentLang, torAdvancedSectionOpen)
        }
        torBridgesInput.addTextChangedListener(simpleWatcher {
            if (!suppressSettingChangePrompt) saveTorPrefs()
        })
        btnTorNewIdentity.setOnClickListener {
            if (!TorProcessManager.isRunning()) {
                showInAppBanner(AppI18n.torNewIdentityNeedConnect(currentLang), isError = true)
                return@setOnClickListener
            }
            Thread({
                val ok = TorProcessManager.sendNewNym()
                runOnUiThread {
                    if (ok) {
                        torLiveExitCountry = ""
                        torLastCountryProbeMs = 0L
                        torPreferLiveCountryAfterNym = true
                        showInAppBanner(AppI18n.torNewIdentitySent(currentLang))
                        uiHandler.postDelayed({
                            if (isFinishing || isDestroyed || !TorProcessManager.isRunning()) return@postDelayed
                            Thread({
                                val found = TorProcessManager.detectExitCountryFromControl()
                                if (found.length == 2) {
                                    torLiveExitCountry = found
                                    runOnUiThread {
                                        if (!isFinishing && !isDestroyed && connectionState == "connected" && selectedProtocol == "tor") {
                                            updateHeroCountryBadge(found)
                                        }
                                    }
                                }
                            }, "ramer-tor-newnym-cc").apply {
                                isDaemon = true
                                start()
                            }
                        }, 2500L)
                    } else {
                        showInAppBanner(AppI18n.torNewIdentityFailed(currentLang), isError = true)
                    }
                }
            }, "ramer-tor-newnym").start()
        }
        btnTorGetBridges.setOnClickListener {
            try {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://t.me/GetBridgesBot")))
            } catch (_: Throwable) {
                copyToClipboard("GetBridgesBot", "@GetBridgesBot")
                showInAppBanner(AppI18n.torGetBridgesOpenFallback(currentLang), isError = false)
            }
        }
        btnTorCopyBridgesBot.setOnClickListener {
            copyToClipboard("GetBridgesBot", "@GetBridgesBot")
            showInAppBanner(AppI18n.torGetBridgesCopied(currentLang), isError = false)
        }
        btnApplyTor.setOnClickListener {
            saveTorPrefs()
            selectedProtocol = "tor"
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("tor", currentRegime)
            saveSelectionPrefs()
            updateProtocolUI()
            updateRegimeUI()
            switchMainTab(0)
            showInAppBanner(AppI18n.torAppliedBanner(currentLang))
        }
        listOf(btnToggleTorAdvanced, btnTorNewIdentity, btnTorGetBridges, btnTorCopyBridgesBot, btnApplyTor).forEach { attachSubtleButtonSpring(it) }

        // Firefox VPN (Mozilla IP Protection / Fastly Proxy) Manager
        btnFirefoxOpenOAuth.setOnClickListener {
            showFirefoxInAppLoginDialog()
        }
        btnFirefoxLogout.setOnClickListener {
            firefoxAccountEmail = ""
            firefoxAccessToken = ""
            firefoxRefreshToken = ""
            firefoxProxyPassJwt = ""
            saveFirefoxPrefs()
            updateFirefoxUI()
            updateProtocolUI()
            showInAppBanner("✓ از حساب Firefox خارج شدید.")
        }
        btnToggleFirefoxAdvanced.setOnClickListener {
            firefoxAdvancedSectionOpen = !firefoxAdvancedSectionOpen
            animateCollapsibleSection(firefoxAdvancedContainer, firefoxAdvancedSectionOpen)
            btnToggleFirefoxAdvanced.text = if (firefoxAdvancedSectionOpen) {
                "بستن تنظیمات پیشرفته ▴"
            } else {
                "تنظیمات پیشرفته ▾"
            }
        }
        btnFirefoxBrowserOAuth.setOnClickListener {
            startFirefoxExternalBrowserOAuth(prefillEmail = firefoxAccountEmail)
        }
        btnFirefoxCopyOAuth.setOnClickListener {
            val signupUrl = "https://accounts.firefox.com/signup"
            copyToClipboard("Firefox Accounts", signupUrl)
            showInAppBanner("✓ لینک ساخت حساب Firefox کپی شد.")
        }
        firefoxLocationPickerBtn.setOnClickListener {
            showFirefoxRegionPickerDialog()
        }
        firefoxTransportPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب پروتکل انتقال Firefox",
                options = RamerConfigEngine.FIREFOX_TRANSPORTS,
                selectedKey = firefoxTransport,
                searchable = false
            ) { _, key ->
                if (key == firefoxTransport) return@showOptionPickerDialog
                if (selectedProtocol == "firefox" && connectionState != "disconnected") {
                    confirmApplyWhileConnected(
                        detail = "پروتکل انتقال Firefox تغییر کرد.",
                        onConfirmApply = {
                            firefoxTransport = key
                            saveFirefoxPrefs()
                            updateFirefoxUI()
                            restartActiveVpnSession()
                        }
                    )
                } else {
                    firefoxTransport = key
                    saveFirefoxPrefs()
                    updateFirefoxUI()
                }
            }
        }
        firefoxProxyHostInput.addTextChangedListener(simpleWatcher {
            if (!suppressSettingChangePrompt) saveFirefoxPrefs()
        })
        val promptFirefoxProxyHostChangeIfNeeded = {
            if (!suppressSettingChangePrompt && selectedProtocol == "firefox" && connectionState != "disconnected") {
                val editedHost = firefoxProxyHostInput.text.toString().trim()
                if (editedHost != lastAppliedFirefoxProxyHost) {
                    confirmApplyWhileConnected(
                        detail = "آدرس پروکسی اختصاصی Firefox تغییر کرد.",
                        onConfirmApply = {
                            saveFirefoxPrefs()
                            lastAppliedFirefoxProxyHost = editedHost
                            restartActiveVpnSession()
                        },
                        onCancelRevert = {
                            suppressSettingChangePrompt = true
                            firefoxProxyHostInput.setText(lastAppliedFirefoxProxyHost)
                            suppressSettingChangePrompt = false
                            saveFirefoxPrefs()
                        }
                    )
                }
            }
        }
        firefoxProxyHostInput.setOnFocusChangeListener { _, hasFocus ->
            if (!hasFocus) promptFirefoxProxyHostChangeIfNeeded()
        }
        firefoxProxyHostInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == android.view.inputmethod.EditorInfo.IME_ACTION_DONE) {
                promptFirefoxProxyHostChangeIfNeeded()
            }
            false
        }
        btnApplyFirefox.setOnClickListener {
            val newHost = firefoxProxyHostInput.text.toString().trim()
            val needsRestart = connectionState != "disconnected" &&
                (selectedProtocol != "firefox" || newHost != lastAppliedFirefoxProxyHost)
            if (needsRestart) {
                confirmApplyWhileConnected(
                    detail = if (selectedProtocol != "firefox") {
                        "پروتکل فعال به Firefox تغییر کرد."
                    } else {
                        "تنظیمات Firefox تغییر کرد."
                    },
                    onConfirmApply = {
                        saveFirefoxPrefs()
                        selectedProtocol = "firefox"
                        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("firefox", currentRegime)
                        saveSelectionPrefs()
                        updateProtocolUI()
                        updateRegimeUI()
                        switchMainTab(0)
                        lastAppliedFirefoxProxyHost = newHost
                        restartActiveVpnSession()
                    }
                )
            } else {
                saveFirefoxPrefs()
                selectedProtocol = "firefox"
                currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("firefox", currentRegime)
                saveSelectionPrefs()
                updateProtocolUI()
                updateRegimeUI()
                switchMainTab(0)
                showInAppBanner("✓ Firefox رایگان برای اتصال انتخاب شد.")
            }
        }
        listOf(
            btnFirefoxOpenOAuth,
            btnFirefoxLogout,
            btnToggleFirefoxAdvanced,
            btnFirefoxBrowserOAuth,
            btnFirefoxCopyOAuth,
            btnApplyFirefox
        ).forEach { attachSubtleButtonSpring(it) }

        // V2Ray Config Manager
        proxyUriInput.addTextChangedListener(simpleWatcher {
            if (!isSyncingV2rayFields) {
                val raw = proxyUriInput.text.toString()
                updateV2rayParsedBanner(raw)
                updateProtocolUI()
            }
        })

        btnPasteV2rayUri.setOnClickListener { pasteV2rayFromClipboard(autoSelect = true) }
        btnImportV2rayFile.setOnClickListener { launchFileImportPicker("v2ray") }
        btnImportV2rayQr.setOnClickListener { launchQrImportOptions("v2ray") }
        btnShareActiveV2ray.setOnClickListener {
            val raw = proxyUriInput.text.toString().trim()
            if (raw.isEmpty()) {
                showInAppBanner("ابتدا یک کانفیگ وارد یا انتخاب کنید.", isError = true)
                return@setOnClickListener
            }
            val first = RamerConfigEngine.extractMultipleProxyUris(raw).firstOrNull() ?: raw
            val tag = cachedParseProxyUri(first)?.tag ?: "کانفیگ V2Ray / WireGuard"
            showConfigShareDialog(tag, first)
        }
        btnImportV2raySubFile.setOnClickListener { launchFileImportPicker("v2ray_sub") }
        btnImportV2raySubQr.setOnClickListener { launchQrImportOptions("v2ray_sub") }

        btnToggleV2rayManualEditor.setOnClickListener {
            showV2rayProtocolPickerDialog()
        }

        btnToggleV2rayAdvancedFields.setOnClickListener {
            v2rayAdvancedFieldsOpen = !v2rayAdvancedFieldsOpen
            animateCollapsibleSection(v2rayAdvancedFieldsBox, v2rayAdvancedFieldsOpen)
            btnToggleV2rayAdvancedFields.text = if (v2rayAdvancedFieldsOpen) {
                "بستن تنظیمات کامل V2Ray / Xray ▴"
            } else {
                "تنظیمات کامل V2Ray / Xray ▾"
            }
            if (v2rayAdvancedFieldsOpen) {
                populateV2rayAdvancedFields(cachedParseProxyUri(proxyUriInput.text.toString().trim()))
            }
        }

        // v2rayNG-style clickable pickers for V2Ray manual editor enum fields
        fun attachV2rayOptionPicker(
            field: EditText,
            title: String,
            options: List<Pair<String, String>>,
            allowCustom: Boolean = false
        ) {
            field.setOnClickListener {
                val cur = field.text.toString().trim()
                val fullOptions = if (allowCustom) {
                    options + ("__custom__" to "مقدار دلخواه (تایپ دستی...)")
                } else {
                    options
                }
                showOptionPickerDialog(
                    title = title,
                    options = fullOptions,
                    selectedKey = cur,
                    searchable = fullOptions.size > 6
                ) { _, key ->
                    if (allowCustom && key == "__custom__") {
                        val customInput = EditText(this).apply {
                            setText(cur)
                            setSingleLine(true)
                            hint = title
                        }
                        AlertDialog.Builder(this)
                            .setTitle(title)
                            .setView(customInput)
                            .setPositiveButton("تأیید") { _, _ ->
                                field.setText(customInput.text.toString().trim())
                            }
                            .setNegativeButton("انصراف", null)
                            .show()
                    } else {
                        field.setText(key)
                    }
                }
            }
        }
        attachV2rayOptionPicker(v2rayAdvFpInput, "انتخاب Fingerprint (uTLS)", RamerConfigEngine.V2RAY_FINGERPRINTS)
        attachV2rayOptionPicker(v2rayAdvNetworkInput, "انتخاب Network / Transport", RamerConfigEngine.V2RAY_NETWORKS)
        attachV2rayOptionPicker(v2rayAdvSecurityInput, "انتخاب Security", RamerConfigEngine.V2RAY_SECURITIES)
        attachV2rayOptionPicker(v2rayAdvEncryptionInput, "انتخاب Encryption (VLESS / VMess)", RamerConfigEngine.V2RAY_ENCRYPTIONS, allowCustom = true)
        attachV2rayOptionPicker(v2rayAdvFlowInput, "انتخاب Flow", RamerConfigEngine.V2RAY_FLOWS)
        attachV2rayOptionPicker(v2rayAdvXhttpModeInput, "انتخاب XHTTP Mode", RamerConfigEngine.V2RAY_XHTTP_MODES)
        attachV2rayOptionPicker(v2rayAdvAlpnInput, "انتخاب ALPN", RamerConfigEngine.V2RAY_ALPNS, allowCustom = true)
        attachV2rayOptionPicker(v2rayAdvTargetStrategyInput, "انتخاب Target Strategy", RamerConfigEngine.V2RAY_TARGET_STRATEGIES)
        attachV2rayOptionPicker(v2rayAdvEchForceQueryInput, "انتخاب ECH Force Query", RamerConfigEngine.V2RAY_ECH_FORCE_QUERIES)
        attachV2rayOptionPicker(v2rayAdvDialModeInput, "انتخاب Dial Mode", RamerConfigEngine.V2RAY_DIAL_MODES)
        attachV2rayOptionPicker(v2rayAdvCurveInput, "انتخاب Curve Preferences", RamerConfigEngine.V2RAY_CURVES, allowCustom = true)

        btnApplyAdvancedFieldsToUri.setOnClickListener {
            val baseRaw = proxyUriInput.text.toString().trim()
            val (existing, _) = RamerConfigEngine.parseProxyUri(baseRaw)
            val advHost = v2rayAdvAddressInput.text.toString().trim().ifEmpty { existing?.host.orEmpty() }
            val advPort = v2rayAdvPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535)
                ?: (existing?.port ?: 443)
            val advId = v2rayAdvIdInput.text.toString().trim().ifEmpty { existing?.idOrPassword.orEmpty() }
            if (advHost.isEmpty() || advId.isEmpty()) {
                showInAppBanner("آدرس سرور و شناسه (UUID یا پسورد) الزامی است.", isError = true)
                return@setOnClickListener
            }
            val netVal = v2rayAdvNetworkInput.text.toString().trim().ifEmpty { existing?.network ?: "tcp" }
            val pathOrSvc = v2rayAdvXhttpPathInput.text.toString().trim()
            val hostOrAuth = v2rayAdvHttpHostInput.text.toString().trim()
            val isGrpc = netVal.equals("grpc", ignoreCase = true)
            val fmVal = v2rayAdvFinalMaskInput.text.toString().trim()
            val cleanFm = if (fmVal.equals("default", ignoreCase = true)) "" else fmVal
            val updated = ParsedProxy(
                scheme = existing?.scheme ?: "vless",
                tag = v2rayAdvRemarksInput.text.toString().trim().ifEmpty { existing?.tag ?: "RAM-V2Ray" },
                host = advHost,
                port = advPort,
                idOrPassword = advId,
                sni = v2rayAdvSniInput.text.toString().trim(),
                network = netVal,
                security = v2rayAdvSecurityInput.text.toString().trim().ifEmpty { existing?.security ?: "none" },
                path = if (isGrpc) (existing?.path ?: "/") else pathOrSvc.ifEmpty { "/" },
                wsHost = if (isGrpc) (existing?.wsHost ?: "") else hostOrAuth,
                fp = v2rayAdvFpInput.text.toString().trim(),
                alpn = v2rayAdvAlpnInput.text.toString().trim(),
                flow = v2rayAdvFlowInput.text.toString().trim(),
                pbk = v2rayAdvPbkInput.text.toString().trim(),
                sid = v2rayAdvSidInput.text.toString().trim(),
                spx = v2rayAdvSpxInput.text.toString().trim(),
                serviceName = if (isGrpc) pathOrSvc else existing?.serviceName.orEmpty(),
                authority = if (isGrpc) hostOrAuth else existing?.authority.orEmpty(),
                extra = v2rayAdvXhttpExtraInput.text.toString().trim(),
                seed = existing?.seed.orEmpty(),
                ech = v2rayAdvEchInput.text.toString().trim(),
                mtu = existing?.mtu ?: 1280,
                reserved = existing?.reserved.orEmpty(),
                localIp = existing?.localIp.orEmpty(),
                mode = v2rayAdvXhttpModeInput.text.toString().trim(),
                headerType = existing?.headerType.orEmpty(),
                allowInsecure = false,
                aid = existing?.aid ?: 0,
                method = existing?.method,
                peerPublicKey = existing?.peerPublicKey.orEmpty(),
                rawXrayJson = existing?.rawXrayJson,
                encryption = v2rayAdvEncryptionInput.text.toString().trim().ifEmpty { "none" },
                finalMask = cleanFm,
                dialMode = v2rayAdvDialModeInput.text.toString().trim(),
                browserDialer = chkV2rayBrowserDialer.isChecked,
                targetStrategy = v2rayAdvTargetStrategyInput.text.toString().trim().ifEmpty { "AsIs" },
                pcs = v2rayAdvPcsInput.text.toString().trim(),
                vcn = v2rayAdvVcnInput.text.toString().trim(),
                curve = v2rayAdvCurveInput.text.toString().trim(),
                echForceQuery = v2rayAdvEchForceQueryInput.text.toString().trim(),
                pqv = v2rayAdvPqvInput.text.toString().trim()
            )
            val rebuilt = RamerConfigEngine.buildProxyUriFromParsed(updated)
            if (rebuilt.isNotEmpty()) {
                isSyncingV2rayFields = true
                proxyUriInput.setText(rebuilt)
                isSyncingV2rayFields = false
                updateV2rayParsedBanner(rebuilt)
                updateProtocolUI()
                showInAppBanner("تنظیمات کامل V2Ray روی کانفیگ اعمال شد.")
            }
        }

        btnLoadSampleUri.setOnClickListener {
            v2rayManualEditorOpen = true
            animateCollapsibleSection(v2rayManualEditorBox, true)
            btnToggleV2rayManualEditor.text = "+ اضافه کردن دستی"
            isSyncingV2rayFields = true
            proxyUriInput.setText(RamerConfigEngine.SAMPLE_VLESS_URI)
            isSyncingV2rayFields = false
            updateV2rayParsedBanner(RamerConfigEngine.SAMPLE_VLESS_URI)
            updateProtocolUI()
        }

        btnClearV2rayUri.setOnClickListener {
            isSyncingV2rayFields = true
            proxyUriInput.setText("")
            isSyncingV2rayFields = false
            updateV2rayParsedBanner("")
            saveV2rayUrisToPrefs()
            updateProtocolUI()
        }

        btnSaveV2rayConfig.setOnClickListener {
            val raw = proxyUriInput.text.toString().trim()
            val addedCount = importMultipleV2rayConfigs(raw, autoSelect = false)
            if (addedCount <= 0) {
                val (_, err) = RamerConfigEngine.parseProxyUri(raw)
                parsedSummaryText.text = err ?: "لینک یا JSON معتبر نیست"
                parsedSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
            }
        }

        btnApplyV2ray.setOnClickListener {
            confirmApplyWhileConnected(
                detail = "برای اعمال پیکربندی V2Ray، اتصال فعلی باید مجدداً برقرار شود.",
                onConfirmApply = {
                    activeFreeRepoId = ""
                    selectedProtocol = "v2ray"
                    currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                    saveSelectionPrefs()
                    renderFreeV2rayRepos()
                    updateProtocolUI()
                    updateRegimeUI()
                    switchMainTab(0)
                    if (connectionState == "disconnected") {
                        showInAppBanner("کانفیگ V2Ray انتخاب شد؛ برای شروع دکمه اتصال را بزنید.")
                    }
                }
            )
        }

        btnPasteV2raySub.setOnClickListener {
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
                showInAppBanner("کلیپ‌بورد خالی است.", isError = true)
                return@setOnClickListener
            }
            v2raySubUrlInput.setText(clipText)
            v2raySubFeedbackText.visibility = View.GONE
            if (clipText.startsWith("http://", ignoreCase = true) || clipText.startsWith("https://", ignoreCase = true)) {
                addOrRefreshV2raySubscription(
                    rawUrl = clipText,
                    customName = v2raySubNameInput.text.toString().trim(),
                    clearInputs = true
                )
            }
        }

        btnAddV2raySub.setOnClickListener {
            addOrRefreshV2raySubscription(
                rawUrl = v2raySubUrlInput.text.toString(),
                customName = v2raySubNameInput.text.toString().trim(),
                clearInputs = true
            )
        }

        btnRefreshActiveV2raySub.setOnClickListener {
            val activeSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
                ?: savedV2raySubscriptions.firstOrNull()
            if (activeSub == null || activeSub.url.isEmpty()) {
                showInAppBanner("این اشتراک آدرس بروزرسانی ندارد.", isError = true)
                return@setOnClickListener
            }
            addOrRefreshV2raySubscription(
                rawUrl = activeSub.url,
                customName = if (activeSub.customTitle) activeSub.title else "",
                clearInputs = false
            )
        }

        btnTestSubNodesDelay.setOnClickListener {
            val activeSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
                ?: savedV2raySubscriptions.firstOrNull()
            if (activeSub == null || activeSub.uris.isEmpty()) {
                showInAppBanner("نودی در اشتراک فعال وجود ندارد.", isError = true)
                return@setOnClickListener
            }
            pingV2rayUrisInBatchesOfThree(activeSub.uris)
            showInAppBanner("تست پینگ ${activeSub.uris.size} نود با صف هوشمند ۳تایی شروع شد.")
        }

        btnSelectFastestSubV2ray.setOnClickListener {
            selectFastestV2rayNode(subOnly = true)
        }

        btnDeleteActiveV2raySub.setOnClickListener {
            val activeSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
                ?: return@setOnClickListener
            savedV2raySubscriptions.removeAll { it.id == activeSub.id }
            activeV2raySubId = savedV2raySubscriptions.firstOrNull()?.id ?: ""
            activeV2rayGroup = if (activeV2raySubId.isNotEmpty()) activeV2raySubId else "manual"
            saveV2raySubscriptionsToPrefs()
            renderV2raySubscriptionsUI()
            showInAppBanner("اشتراک «${activeSub.title}» حذف شد.")
        }

        btnSelectFastestV2ray.setOnClickListener {
            selectFastestV2rayNode(manualOnly = true)
        }

        btnTestAllV2rayDelay.setOnClickListener {
            if (savedV2rayUris.isEmpty()) {
                showInAppBanner("لیست کانفیگ‌های دستی خالی است.", isError = true)
                return@setOnClickListener
            }
            pingV2rayUrisInBatchesOfThree(savedV2rayUris)
            showInAppBanner("تست پینگ ${savedV2rayUris.size} نود با صف هوشمند ۳تایی شروع شد.")
        }

        btnV2rayManualMenu.setOnClickListener {
            val opts = listOf(
                "sort-ping" to "⚡ مرتب‌سازی بر اساس بهترین پینگ",
                "remove-failed" to "🧹 حذف سرورهای ناموفق (خطا / Timeout)",
                "select-fastest" to "🏆 انتخاب خودکار سریع‌ترین سرور",
                "dedupe" to "✨ حذف سرورهای تکراری",
                "sort-name" to "🔤 مرتب‌سازی بر اساس نام",
                "copy-healthy" to "📋 کپی سرورهای سالم",
                "clear-all" to "🗑 پاک‌سازی کل لیست دستی"
            )
            showOptionPickerDialog(
                title = "شخصی‌سازی سرورهای دستی V2Ray",
                options = opts,
                selectedKey = "",
                searchable = false
            ) { _, key ->
                when (key) {
                    "sort-ping" -> {
                        if (savedV2rayUris.isEmpty()) {
                            showInAppBanner("لیست کانفیگ‌های دستی خالی است.", isError = true)
                            return@showOptionPickerDialog
                        }
                        savedV2rayUris.sortBy { u -> parseDelayMsValue(v2rayDelayCache[u]) ?: Long.MAX_VALUE }
                        saveV2rayUrisToPrefs()
                        renderSavedV2rayList()
                        showInAppBanner("✓ لیست دستی بر اساس بهترین پینگ مرتب شد.")
                    }
                    "remove-failed" -> {
                        val before = savedV2rayUris.size
                        val failedLabels = setOf("خطا", "نامعتبر", "ناقص")
                        savedV2rayUris.removeAll { u -> v2rayDelayCache[u] in failedLabels }
                        val removed = before - savedV2rayUris.size
                        saveV2rayUrisToPrefs()
                        renderV2raySubscriptionsUI()
                        renderSavedV2rayList()
                        updateProtocolUI()
                        if (removed > 0) {
                            showInAppBanner("✓ ${toPersianDigits(removed)} سرور ناموفق حذف شد.")
                        } else {
                            showInAppBanner("سرور ناموفقی یافت نشد (ابتدا «تست پینگ» را اجرا کنید).")
                        }
                    }
                    "select-fastest" -> selectFastestV2rayNode(manualOnly = true)
                    "dedupe" -> {
                        val before = savedV2rayUris.size
                        val unique = savedV2rayUris.distinct()
                        savedV2rayUris.clear()
                        savedV2rayUris.addAll(unique)
                        saveV2rayUrisToPrefs()
                        renderV2raySubscriptionsUI()
                        renderSavedV2rayList()
                        showInAppBanner("✓ ${toPersianDigits(before - savedV2rayUris.size)} مورد تکراری حذف شد.")
                    }
                    "sort-name" -> {
                        savedV2rayUris.sortBy { u -> (cachedParseProxyUri(u)?.tag ?: u).lowercase(Locale.US) }
                        saveV2rayUrisToPrefs()
                        renderSavedV2rayList()
                        showInAppBanner("✓ لیست دستی بر اساس نام مرتب شد.")
                    }
                    "copy-healthy" -> {
                        val healthy = savedV2rayUris.filter { u -> parseDelayMsValue(v2rayDelayCache[u]) != null }
                        val toCopy = healthy.ifEmpty { savedV2rayUris.toList() }
                        if (toCopy.isEmpty()) {
                            showInAppBanner("سروری برای کپی وجود ندارد.", isError = true)
                        } else {
                            copyToClipboard("V2Ray Healthy Servers", toCopy.joinToString("\n"))
                        }
                    }
                    "clear-all" -> {
                        savedV2rayUris.clear()
                        proxyUriInput.setText("")
                        updateV2rayParsedBanner("")
                        saveV2rayUrisToPrefs()
                        renderV2raySubscriptionsUI()
                        renderSavedV2rayList()
                        updateProtocolUI()
                        showInAppBanner("کل لیست دستی V2Ray پاک شد.")
                    }
                }
            }
        }

        btnV2rayFreeMenu.setOnClickListener {
            val opts = listOf(
                "pick-homayoun" to "★ انتخاب سریع مخزن همایون (تا ۲۵ سرور)",
                "pick-anonymous" to "★ انتخاب سریع مخزن انونیموس (تا ۲۵ سرور)",
                "pick-xsparvin" to "⚡ انتخاب سریع مخزن xsparvin (تا ۲۵ سرور)",
                "clear-active-cache" to "🔄 پاک‌سازی حافظه مخزن انتخاب‌شده",
                "clear-all-caches" to "🧹 تازه‌سازی استخر همه مخازن رایگان"
            )
            showOptionPickerDialog(
                title = "مدیریت مخازن رایگان (Free)",
                options = opts,
                selectedKey = "",
                searchable = false
            ) { _, key ->
                when (key) {
                    "pick-homayoun", "pick-anonymous", "pick-xsparvin" -> {
                        val targetId = key.removePrefix("pick-")
                        val repoTitle = RamerConfigEngine.FREE_V2RAY_REPOS.firstOrNull { it.id == targetId }?.title ?: targetId
                        confirmApplyWhileConnected(
                            detail = "برای تغییر مخزن فعال به «$repoTitle»، اتصال فعلی باید دوباره برقرار شود.",
                            onConfirmApply = {
                                activeFreeRepoId = targetId
                                selectedProtocol = "v2ray"
                                currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                                saveSelectionPrefs()
                                refreshFreeRepoSelectionHoldersOnly()
                                refreshV2raySelectionHoldersOnly()
                                updateProtocolUI()
                                updateRegimeUI()
                                showInAppBanner("✓ مخزن «$repoTitle» انتخاب شد.")
                            }
                        )
                    }
                    "clear-active-cache" -> {
                        if (activeFreeRepoId.isEmpty()) {
                            showInAppBanner("ابتدا یک مخزن رایگان را انتخاب کنید.", isError = true)
                            return@showOptionPickerDialog
                        }
                        clearFreeRepoLastUri(activeFreeRepoId)
                        saveFreeRepoServerPool(activeFreeRepoId, emptyList())
                        activeFreeRepoServers.clear()
                        renderFreeV2rayRepos()
                        updateProtocolUI()
                        showInAppBanner("✓ حافظه مخزن فعلی پاک شد؛ در اتصال بعدی اسکن ۲۵ سروری انجام می‌شود.")
                    }
                    "clear-all-caches" -> {
                        RamerConfigEngine.FREE_V2RAY_REPOS.forEach { r ->
                            clearFreeRepoLastUri(r.id)
                            saveFreeRepoServerPool(r.id, emptyList())
                        }
                        activeFreeRepoServers.clear()
                        renderFreeV2rayRepos()
                        updateProtocolUI()
                        showInAppBanner("✓ استخر و حافظه تمام مخازن رایگان بازنشانی شد.")
                    }
                }
            }
        }

        btnV2raySubMenu.setOnClickListener {
            val activeSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
                ?: savedV2raySubscriptions.firstOrNull()
            if (activeSub == null) {
                showInAppBanner("ابتدا یک اشتراک اضافه کنید.", isError = true)
                return@setOnClickListener
            }
            val opts = listOf(
                "sort-ping" to "⚡ مرتب‌سازی نودها بر اساس بهترین پینگ",
                "remove-failed" to "🧹 حذف نودهای ناموفق اشتراک",
                "select-fastest" to "🏆 انتخاب سریع‌ترین نود اشتراک",
                "dedupe" to "✨ حذف نودهای تکراری",
                "sort-name" to "🔤 مرتب‌سازی نودها بر اساس نام",
                "copy-healthy" to "📋 کپی نودهای سالم اشتراک"
            )
            showOptionPickerDialog(
                title = "شخصی‌سازی اشتراک «${activeSub.title}»",
                options = opts,
                selectedKey = "",
                searchable = false
            ) { _, key ->
                val idx = savedV2raySubscriptions.indexOfFirst { it.id == activeSub.id }
                if (idx < 0) return@showOptionPickerDialog
                val cur = savedV2raySubscriptions[idx]
                when (key) {
                    "sort-ping" -> {
                        val sorted = cur.uris.sortedBy { u -> parseDelayMsValue(v2rayDelayCache[u]) ?: Long.MAX_VALUE }
                        savedV2raySubscriptions[idx] = cur.copy(uris = sorted)
                        saveV2raySubscriptionsToPrefs()
                        renderV2raySubscriptionsUI()
                        showInAppBanner("✓ نودهای اشتراک بر اساس بهترین پینگ مرتب شدند.")
                    }
                    "remove-failed" -> {
                        val failedLabels = setOf("خطا", "نامعتبر", "ناقص")
                        val filtered = cur.uris.filterNot { u -> v2rayDelayCache[u] in failedLabels }
                        val removed = cur.uris.size - filtered.size
                        savedV2raySubscriptions[idx] = cur.copy(uris = filtered)
                        saveV2raySubscriptionsToPrefs()
                        renderV2raySubscriptionsUI()
                        if (removed > 0) {
                            showInAppBanner("✓ ${toPersianDigits(removed)} نود ناموفق از اشتراک حذف شد.")
                        } else {
                            showInAppBanner("نود ناموفقی یافت نشد (ابتدا «تست پینگ» را بزنید).")
                        }
                    }
                    "select-fastest" -> selectFastestV2rayNode(subOnly = true)
                    "dedupe" -> {
                        val unique = cur.uris.distinct()
                        val removed = cur.uris.size - unique.size
                        savedV2raySubscriptions[idx] = cur.copy(uris = unique)
                        saveV2raySubscriptionsToPrefs()
                        renderV2raySubscriptionsUI()
                        showInAppBanner("✓ ${toPersianDigits(removed)} نود تکراری حذف شد.")
                    }
                    "sort-name" -> {
                        val sorted = cur.uris.sortedBy { u -> (cachedParseProxyUri(u)?.tag ?: u).lowercase(Locale.US) }
                        savedV2raySubscriptions[idx] = cur.copy(uris = sorted)
                        saveV2raySubscriptionsToPrefs()
                        renderV2raySubscriptionsUI()
                        showInAppBanner("✓ نودهای اشتراک بر اساس نام مرتب شدند.")
                    }
                    "copy-healthy" -> {
                        val healthy = cur.uris.filter { u -> parseDelayMsValue(v2rayDelayCache[u]) != null }
                        val toCopy = healthy.ifEmpty { cur.uris }
                        if (toCopy.isEmpty()) {
                            showInAppBanner("نودی برای کپی وجود ندارد.", isError = true)
                        } else {
                            copyToClipboard("Subscription Healthy Nodes", toCopy.joinToString("\n"))
                        }
                    }
                }
            }
        }

        // Aether Config Manager (Custom Modal Picker replacing native Spinner)
        aetherProtoPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب پروتکل Aether (MASQUE / WireGuard)",
                options = RamerConfigEngine.AETHER_PROTOCOLS,
                selectedKey = aetherProto,
                searchable = false
            ) { _, key ->
                if (key == aetherProto) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر پروتکل داخلی Aether باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        aetherProto = key
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                        updateProtocolUI()
                    }
                )
            }
        }

        aetherTransportPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب بستر انتقال (Transport)",
                options = RamerConfigEngine.AETHER_TRANSPORTS,
                selectedKey = aetherTransport,
                searchable = false
            ) { _, key ->
                if (key == aetherTransport) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر بستر انتقال Aether باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        aetherTransport = key
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                        updateProtocolUI()
                    }
                )
            }
        }

        btnToggleAetherAdvanced.setOnClickListener {
            aetherAdvancedSectionOpen = !aetherAdvancedSectionOpen
            animateCollapsibleSection(aetherAdvancedSection, aetherAdvancedSectionOpen)
            btnToggleAetherAdvanced.text = if (aetherAdvancedSectionOpen) {
                "بستن تنظیمات پیشرفته ▴"
            } else {
                "تنظیمات پیشرفته ▾"
            }
        }

        aetherH3OpenerPickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب افتتاحگر H3 (رفع قطع UDP)",
                options = RamerConfigEngine.AETHER_H3_OPENERS,
                selectedKey = aetherH3Opener,
                searchable = false
            ) { _, key ->
                if (key == aetherH3Opener) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر افتتاحگر H3 در Aether باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        aetherH3Opener = key
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                    }
                )
            }
        }

        aetherNat64PickerBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "انتخاب کشور خروجی Gool (NAT64)",
                options = RamerConfigEngine.AETHER_NAT64_COUNTRIES,
                selectedKey = aetherNat64Country,
                searchable = false
            ) { _, key ->
                if (key == aetherNat64Country) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر کشور خروجی NAT64 در Aether باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        aetherNat64Country = key
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                    }
                )
            }
        }

        aetherHandshakeViaPickerBtn.setOnClickListener {
            val opts = RamerConfigEngine.AETHER_HANDSHAKE_VIA_OPTIONS +
                ("__custom__" to "پروکسی دلخواه SOCKS5 (host:port)...")
            val selKey = if (RamerConfigEngine.AETHER_HANDSHAKE_VIA_OPTIONS.any { it.first == aetherHandshakeVia }) {
                aetherHandshakeVia
            } else {
                "__custom__"
            }
            showOptionPickerDialog(
                title = "هندشیک H3 خارجی (handshake-via)",
                options = opts,
                selectedKey = selKey,
                searchable = false
            ) { _, key ->
                if (key == "__custom__") {
                    val customInput = EditText(this).apply {
                        setText(if (aetherHandshakeVia.contains(":")) aetherHandshakeVia else "")
                        setSingleLine(true)
                        hint = "مثال: 127.0.0.1:10808"
                    }
                    AlertDialog.Builder(this)
                        .setTitle("آدرس پروکسی SOCKS5 (host:port)")
                        .setView(customInput)
                        .setPositiveButton("ذخیره") { _, _ ->
                            val entered = customInput.text.toString().trim().ifEmpty { "off" }
                            aetherHandshakeVia = entered
                            saveSelectionPrefs()
                            updatePickerValueLabels()
                        }
                        .setNegativeButton("انصراف", null)
                        .show()
                } else {
                    if (key == aetherHandshakeVia) return@showOptionPickerDialog
                    confirmApplyWhileConnected(
                        detail = "برای تغییر مسیر هندشیک H3 باید اتصال دوباره برقرار شود.",
                        onConfirmApply = {
                            aetherHandshakeVia = key
                            saveSelectionPrefs()
                            updatePickerValueLabels()
                        }
                    )
                }
            }
        }

        switchAetherFastConnect.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            confirmApplyWhileConnected(
                detail = AppI18n.settingsConfirmRestartDetail(currentLang, "aether_fast"),
                onConfirmApply = {
                    saveSelectionPrefs()
                },
                onCancelRevert = {
                    suppressSettingChangePrompt = true
                    switchAetherFastConnect.isChecked = !isChecked
                    suppressSettingChangePrompt = false
                }
            )
        }

        switchWarpCustomOverride.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            confirmApplyWhileConnected(
                detail = AppI18n.settingsConfirmRestartDetail(currentLang, "aether_custom"),
                onConfirmApply = {
                    updateWarpCustomOverrideUI()
                    saveSelectionPrefs()
                    updatePickerValueLabels()
                    updateProtocolUI()
                },
                onCancelRevert = {
                    suppressSettingChangePrompt = true
                    switchWarpCustomOverride.isChecked = !isChecked
                    suppressSettingChangePrompt = false
                    updateWarpCustomOverrideUI()
                }
            )
        }

        // Suggested IP picker intentionally removed: Custom Setup keeps ONLY IP, Port, and MASQUE SNI inputs.

        btnClearSavedWarpIp.setOnClickListener {
            confirmApplyWhileConnected(
                detail = "برای بازگشت به رنج خودکار آی‌پی کلودفلر باید اتصال دوباره برقرار شود.",
                onConfirmApply = {
                    savedWarpEndpoint = ""
                    warpIpInput.setText("")
                    warpPortInput.setText("")
                    appPrefs().edit().remove(KEY_SAVED_WARP_EP).apply()
                    updatePickerValueLabels()
                    updateSavedWarpBanner()
                    updateProtocolUI()
                    showInAppBanner("IP ذخیره‌شده پاک شد؛ اتصال از رنج خودکار استفاده می‌کند.")
                }
            )
        }

        btnGenerateWarp.setOnClickListener {
            ensureWarpPsiphonPrivacyAccepted {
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
                            warpCredsInfoText.text = "ثبت کلید موفق · IP: ${creds.ipv4}"
                            showInAppBanner("کلید جدید Aether ثبت شد.")
                        } else {
                            warpCredsInfoText.text = creds.statusNote
                            showInAppBanner("دریافت آنلاین کلید ناموفق بود.", isError = true)
                        }
                    }
                }, "ramvpn-warp-reg").start()
            }
        }

        val selectScanIpMode = { mode: String ->
            if (warpScanIpMode != mode) {
                warpScanIpMode = mode
                updateWarpScanIpModeUI()
                saveSelectionPrefs()
            }
        }
        btnScanModeBoth.setOnClickListener { selectScanIpMode("all") }
        btnScanModeIpv4.setOnClickListener { selectScanIpMode("ipv4") }
        btnScanModeIpv6.setOnClickListener { selectScanIpMode("ipv6") }

        aetherScanModePickerBtn.setOnClickListener {
            val opts = RamerConfigEngine.AETHER_SCAN_MODES.map { (k, _) ->
                k to "${AppI18n.aetherScanModeLabel(currentLang, k)} — ${AppI18n.aetherScanModeDesc(currentLang, k)}"
            }
            showOptionPickerDialog(
                title = AppI18n.aetherScanModeTitle(currentLang),
                options = opts,
                selectedKey = aetherScanMode,
                searchable = false
            ) { _, key ->
                if (key == aetherScanMode) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = AppI18n.settingsConfirmRestartDetail(currentLang, "aether_scan"),
                    onConfirmApply = {
                        aetherScanMode = key
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                    }
                )
            }
        }

        switchWarpMasqueDeepSni.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            confirmApplyWhileConnected(
                detail = "برای تغییر اسکن عمیق MASQUE SNI باید اتصال دوباره برقرار شود.",
                onConfirmApply = { saveSelectionPrefs() },
                onCancelRevert = {
                    suppressSettingChangePrompt = true
                    switchWarpMasqueDeepSni.isChecked = !isChecked
                    suppressSettingChangePrompt = false
                }
            )
        }

        btnScanIps.setOnClickListener {
            ensureWarpPsiphonPrivacyAccepted {
                val scanModeSnap = aetherScanMode
                val isDeep = isAetherDeepScanMode()
                val scanIpMode = warpScanIpMode
                val modeDesc = when (scanIpMode) {
                    "ipv4" -> "IPv4"
                    "ipv6" -> "IPv6"
                    else -> "IPv4 + IPv6"
                }
                val scanModeLabel = AppI18n.aetherScanModeLabel(currentLang, scanModeSnap)
                btnScanIps.isEnabled = false
                scanResultsText.text = AppI18n.tr(
                    currentLang,
                    "در حال اجرای اسکن $scanModeLabel ($modeDesc) روی MASQUE H2/H3 و کلودفلر..."
                )
                val privKey = warpCreds?.privateKey ?: ""
                val peerPub = warpCreds?.peerPublicKey ?: ""
                Thread({
                    val results = RamerConfigEngine.scanCleanEndpoints(isDeep, privKey, peerPub, scanIpMode, scanModeSnap)
                    val top3 = results.take(3).joinToString(" | ") { r ->
                        val epFmt = RamerConfigEngine.formatEndpoint(r.endpoint.ip, r.endpoint.port)
                        if (r.reachable) "$epFmt [${r.endpoint.family}] (${r.latencyMs}ms)" else "$epFmt (بسته)"
                    }
                    val best = results.firstOrNull { it.reachable }
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        btnScanIps.isEnabled = true
                        if (best != null) {
                            val bestEp = RamerConfigEngine.formatEndpoint(best.endpoint.ip, best.endpoint.port)
                            saveWorkingWarpEndpoint(bestEp)
                            scanResultsText.text = "سریع‌ترین انتخاب و ذخیره شد ($modeDesc): $bestEp (${best.endpoint.family} · ${best.latencyMs}ms)\n$top3"
                        } else {
                            scanResultsText.text = "نتیجه تست ($modeDesc): پورت‌ها محدودند (چرخش موازی حین اتصال فعال است)"
                        }
                    }
                }, "ramvpn-warp-scan").start()
            }
        }

        warpIpInput.addTextChangedListener(simpleWatcher {
            if (!isSyncingProxyFields) {
                updatePickerValueLabels()
                saveSelectionPrefs()
            }
        })
        warpPortInput.addTextChangedListener(simpleWatcher {
            if (!isSyncingProxyFields) {
                updatePickerValueLabels()
                saveSelectionPrefs()
            }
        })
        aetherMasqueSniInput.addTextChangedListener(simpleWatcher {
            if (!isSyncingProxyFields) {
                saveSelectionPrefs()
            }
        })

        btnApplyWarp.setOnClickListener {
            ensureWarpPsiphonPrivacyAccepted {
                confirmApplyWhileConnected(
                    detail = "برای اعمال تنظیمات پروتکل Aether باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        selectedProtocol = "aether"
                    currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("aether", currentRegime)
                    saveSelectionPrefs()
                    updateProtocolUI()
                    updateRegimeUI()
                    switchMainTab(0)
                        if (connectionState == "disconnected") {
                            showInAppBanner("پروتکل Aether انتخاب شد؛ برای شروع دکمه اتصال را بزنید.")
                        }
                    }
                )
            }
        }

        btnWarpConfigMenu.setOnClickListener {
            val opts = listOf(
                "preset-antidpi" to "🛡 حداکثر استتار ضد DPI (MASQUE H2 + Deep Scan)",
                "preset-auto" to "⚡ حالت سرعت هوشمند (Auto Smart)",
                "clear-endpoint" to "🧹 پاک کردن IP و SNI سفارشی",
                "copy-json" to "📋 کپی پروفایل JSON تنظیمات Aether",
                "reset-defaults" to "🔄 بازگردانی تنظیمات پیش‌فرض Aether"
            )
            showOptionPickerDialog(
                title = "شخصی‌سازی و ابزارهای Aether",
                options = opts,
                selectedKey = "",
                searchable = false
            ) { _, key ->
                when (key) {
                    "preset-antidpi" -> {
                        aetherProto = "masque"
                        aetherTransport = "h2"
                        aetherScanMode = "ironclad"
                        suppressSettingChangePrompt = true
                        switchWarpMasqueDeepSni.isChecked = true
                        chkWarpJunk.isChecked = true
                        suppressSettingChangePrompt = false
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                        updateProtocolUI()
                        showInAppBanner("✓ حالت ضد DPI (MASQUE HTTP/2 + Ironclad + Deep SNI) اعمال شد.")
                    }
                    "preset-auto" -> {
                        aetherProto = "auto"
                        aetherTransport = "auto"
                        aetherScanMode = "balanced"
                        suppressSettingChangePrompt = true
                        switchWarpMasqueDeepSni.isChecked = false
                        suppressSettingChangePrompt = false
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                        updateProtocolUI()
                        showInAppBanner("✓ حالت خودکار هوشمند Aether فعال شد.")
                    }
                    "clear-endpoint" -> {
                        savedWarpEndpoint = ""
                        isSyncingProxyFields = true
                        try {
                            warpIpInput.setText("")
                            warpPortInput.setText("")
                            aetherMasqueSniInput.setText("")
                        } finally {
                            isSyncingProxyFields = false
                        }
                        appPrefs().edit().remove(KEY_SAVED_WARP_EP).apply()
                        saveSelectionPrefs()
                        updatePickerValueLabels()
                        updateSavedWarpBanner()
                        updateProtocolUI()
                        showInAppBanner("✓ IP، پورت و SNI سفارشی پاک شدند (رنج خودکار کلودفلر).")
                    }
                    "copy-json" -> {
                        val customOn = switchWarpCustomOverride.isChecked
                        val manualIp = if (customOn) warpIpInput.text.toString().trim() else ""
                        val manualPort = if (customOn) warpPortInput.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 } else null
                        val ep = if (customOn) RamerConfigEngine.formatAetherCustomEndpoint(manualIp, manualPort) else ""
                        val jsonStr = RamerConfigEngine.buildNativeTunnelProfile(
                            mode = "aether",
                            regime = currentRegime,
                            endpoint = ep,
                            sni = "www.cloudflare.com",
                            sharedSecret = warpCreds?.privateKey ?: "",
                            fragmentSize = 5,
                            maxQps = qpsPerResolver,
                            resolvers = effectiveActiveResolvers(),
                            domesticSplit = chkDomesticSplit.isChecked,
                            enforceE2E = true,
                            antiAmp = true,
                            connectTimeoutSec = connectTimeoutSec,
                            warpCreds = warpCreds,
                            savedWarpEndpoint = ep,
                            warpJunkCount = if (chkWarpJunk.isChecked) 6 else 0,
                            warpDeepScan = isAetherDeepScanMode(),
                            aetherScanMode = aetherScanMode,
                            aetherCustomEnabled = customOn,
                            aetherFastConnect = ::switchAetherFastConnect.isInitialized && switchAetherFastConnect.isChecked,
                            aetherProto = aetherProto,
                            aetherTransport = aetherTransport,
                            warpIpMode = warpScanIpMode,
                            killSwitch = chkKillSwitch.isChecked,
                            adBlocker = chkAdBlocker.isChecked,
                            splitTunnelMode = splitTunnelMode,
                            splitTunnelPackages = splitTunnelPackages.toList(),
                            connectionMode = connectionMode,
                            localListenIp = proxyListenIpValue(),
                            localSocksPort = proxySocksPortValue(),
                            localHttpPort = proxyHttpPortValue(),
                            proxyAuthUser = proxyAuthUserValue(),
                            proxyAuthPass = proxyAuthPassValue(),
                            masqueSni = if (customOn) aetherMasqueSniValue() else "",
                            masqueDeepSni = switchWarpMasqueDeepSni.isChecked
                        )
                        copyToClipboard("Aether Config JSON", jsonStr)
                    }
                    "reset-defaults" -> {
                        aetherProto = "auto"
                        aetherTransport = "auto"
                        warpScanIpMode = "all"
                        savedWarpEndpoint = ""
                        isSyncingProxyFields = true
                        try {
                            warpIpInput.setText("")
                            warpPortInput.setText("")
                            aetherMasqueSniInput.setText("")
                        } finally {
                            isSyncingProxyFields = false
                        }
                        aetherScanMode = "balanced"
                        suppressSettingChangePrompt = true
                        switchWarpCustomOverride.isChecked = false
                        switchWarpMasqueDeepSni.isChecked = false
                        suppressSettingChangePrompt = false
                        appPrefs().edit().remove(KEY_SAVED_WARP_EP).apply()
                        saveSelectionPrefs()
                        updateWarpCustomOverrideUI()
                        updatePickerValueLabels()
                        updateWarpScanIpModeUI()
                        updateSavedWarpBanner()
                        updateProtocolUI()
                        showInAppBanner("✓ تنظیمات Aether به حالت پیش‌فرض بازگردانی شد.")
                    }
                }
            }
        }

        // Psiphon Config Manager
        val pickPsiphonMode = { m: String ->
            if (psiphonMode != m) {
                confirmApplyWhileConnected(
                    detail = "برای تغییر حالت اتصال Psiphon باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        psiphonMode = m
                        savePsiphonPrefs()
                        updatePsiphonUI()
                        updateProtocolUI()
                    }
                )
            }
        }
        psiphonModeAutoBtn.setOnClickListener { pickPsiphonMode("auto") }
        psiphonModeTurboBtn.setOnClickListener { pickPsiphonMode("turbo-steady") }
        psiphonModeDirectBtn.setOnClickListener { pickPsiphonMode("direct") }
        psiphonModeConduitBtn.setOnClickListener { pickPsiphonMode("conduit") }
        psiphonModeCdnBtn.setOnClickListener { pickPsiphonMode("cdn-fronting") }
        switchPsiphonViaAether.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            val applyViaAetherToggle = {
                confirmApplyWhileConnected(
                    detail = "برای تغییر مسیر تونل Psiphon باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        savePsiphonPrefs()
                        updatePsiphonUI()
                        updateProtocolUI()
                    },
                    onCancelRevert = {
                        suppressSettingChangePrompt = true
                        switchPsiphonViaAether.isChecked = !isChecked
                        suppressSettingChangePrompt = false
                    }
                )
            }
            if (isChecked) {
                ensureWarpPsiphonPrivacyAccepted(
                    onDeclined = {
                        suppressSettingChangePrompt = true
                        switchPsiphonViaAether.isChecked = false
                        suppressSettingChangePrompt = false
                    }
                ) {
                    applyViaAetherToggle()
                }
            } else {
                applyViaAetherToggle()
            }
        }
        switchPsiphonBeastMode.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            confirmApplyWhileConnected(
                detail = "برای تغییر وضعیت حالت قدرتمند Psiphon باید اتصال دوباره برقرار شود.",
                onConfirmApply = {
                    updatePsiphonBeastWorkersUI()
                    savePsiphonPrefs()
                    updatePsiphonUI()
                    updateProtocolUI()
                },
                onCancelRevert = {
                    suppressSettingChangePrompt = true
                    switchPsiphonBeastMode.isChecked = !isChecked
                    suppressSettingChangePrompt = false
                    updatePsiphonBeastWorkersUI()
                }
            )
        }
        seekPsiphonBeastWorkers.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(seekBar: SeekBar?, progress: Int, fromUser: Boolean) {
                psiphonBeastWorkers = (progress + 20).coerceIn(20, 150)
                updatePsiphonBeastWorkersUI()
            }

            override fun onStartTrackingTouch(seekBar: SeekBar?) = Unit

            override fun onStopTrackingTouch(seekBar: SeekBar?) {
                savePsiphonPrefs()
                updatePsiphonUI()
            }
        })
        switchPsiphonDeepScan.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            confirmApplyWhileConnected(
                detail = "برای تغییر وضعیت Deep Scan در Psiphon باید اتصال دوباره برقرار شود.",
                onConfirmApply = {
                    savePsiphonPrefs()
                    updatePsiphonUI()
                    updateProtocolUI()
                },
                onCancelRevert = {
                    suppressSettingChangePrompt = true
                    switchPsiphonDeepScan.isChecked = !isChecked
                    suppressSettingChangePrompt = false
                }
            )
        }

        psiphonTurboProtoBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "موتور ضدافت سرعت (Turbo Steady)",
                options = RamerConfigEngine.PSIPHON_TURBO_PROFILES,
                selectedKey = psiphonTurboProto,
                searchable = false
            ) { _, key ->
                if (key == psiphonTurboProto) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر موتور ضدافت سرعت Psiphon باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        psiphonTurboProto = key
                        savePsiphonPrefs()
                        updatePickerValueLabels()
                        updatePsiphonUI()
                        updateProtocolUI()
                    }
                )
            }
        }

        psiphonDirectProtoBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "زیرپروتکل اتصال مستقیم (Direct)",
                options = RamerConfigEngine.PSIPHON_DIRECT_PROTOS,
                selectedKey = psiphonDirectProto,
                searchable = false
            ) { _, key ->
                if (key == psiphonDirectProto) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر زیرپروتکل Psiphon باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        psiphonDirectProto = key
                        savePsiphonPrefs()
                        updatePickerValueLabels()
                        updatePsiphonUI()
                        updateProtocolUI()
                    }
                )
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
                if (key == psiphonRegion) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر کشور سرور Psiphon باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        psiphonRegion = key
                        savePsiphonPrefs()
                        updatePickerValueLabels()
                        updatePsiphonUI()
                        updateProtocolUI()
                    }
                )
            }
        }

        psiphonCdnProviderBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "شبکه CDN Fronting (موتور شیر و خورشید)",
                options = RamerConfigEngine.PSIPHON_CDN_PROVIDERS,
                selectedKey = psiphonCdnProvider,
                searchable = false
            ) { _, key ->
                if (key == psiphonCdnProvider) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر شبکه CDN Fronting باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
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
                )
            }
        }

        psiphonCdnProtoBtn.setOnClickListener {
            showOptionPickerDialog(
                title = "پروتکل CDN Fronting",
                options = RamerConfigEngine.PSIPHON_CDN_PROTOS,
                selectedKey = psiphonCdnProto,
                searchable = false
            ) { _, key ->
                if (key == psiphonCdnProto) return@showOptionPickerDialog
                confirmApplyWhileConnected(
                    detail = "برای تغییر پروتکل CDN Fronting باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        psiphonCdnProto = key
                        savePsiphonPrefs()
                        updatePickerValueLabels()
                        updatePsiphonUI()
                        updateProtocolUI()
                    }
                )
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
                                    previewList.add("$ep ($prov · ${rtt}ms)")
                                }
                            }
                            if (topList.isNotEmpty()) {
                                psiphonCdnEdgeIpInput.setText(topList.joinToString(", "))
                                savePsiphonPrefs()
                                updatePsiphonUI()
                                psiphonScanStatusText.text = "✓ ${eps.length()} آیپی سالم پیدا شد: ${previewList.joinToString(" | ")}"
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

        attachSubtleButtonSpring(btnTogglePsiphonProxy)
        btnTogglePsiphonProxy.setOnClickListener {
            psiphonProxySectionOpen = !psiphonProxySectionOpen
            animateCollapsibleSection(psiphonProxyContentSection, psiphonProxySectionOpen)
            updatePsiphonProxyUI()
        }

        chkPsiphonProxyEnabled.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            confirmApplyWhileConnected(
                detail = "برای تغییر وضعیت پروکسی HTTP در Psiphon باید اتصال دوباره برقرار شود.",
                onConfirmApply = {
                    updatePsiphonProxyUI()
                    savePsiphonPrefs()
                    updatePsiphonUI()
                    updateProtocolUI()
                },
                onCancelRevert = {
                    suppressSettingChangePrompt = true
                    chkPsiphonProxyEnabled.isChecked = !isChecked
                    suppressSettingChangePrompt = false
                    updatePsiphonProxyUI()
                }
            )
        }
        radioGroupPsiphonProxyMode.setOnCheckedChangeListener { _, _ ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            updatePsiphonProxyUI()
            savePsiphonPrefs()
            updatePsiphonUI()
            updateProtocolUI()
        }
        chkPsiphonProxyAuth.setOnCheckedChangeListener { _, _ ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            updatePsiphonProxyUI()
            savePsiphonPrefs()
        }
        val psiphonProxyTextWatcher = simpleWatcher {
            if (!isSyncingProxyFields) {
                savePsiphonPrefs()
                updatePsiphonUI()
            }
        }
        psiphonProxyHostInput.addTextChangedListener(psiphonProxyTextWatcher)
        psiphonProxyPortInput.addTextChangedListener(psiphonProxyTextWatcher)
        psiphonProxyUserInput.addTextChangedListener(psiphonProxyTextWatcher)
        psiphonProxyPassInput.addTextChangedListener(psiphonProxyTextWatcher)
        psiphonProxyDomainInput.addTextChangedListener(psiphonProxyTextWatcher)

        btnApplyPsiphon.setOnClickListener {
            ensureWarpPsiphonPrivacyAccepted {
                confirmApplyWhileConnected(
                    detail = "برای اعمال تنظیمات پروتکل Psiphon باید اتصال دوباره برقرار شود.",
                    onConfirmApply = {
                        savePsiphonPrefs()
                        selectedProtocol = "psiphon"
                        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("psiphon", currentRegime)
                        saveSelectionPrefs()
                        updateProtocolUI()
                        updateRegimeUI()
                        switchMainTab(0)
                        if (connectionState == "disconnected") {
                            showInAppBanner("پروتکل Psiphon انتخاب شد؛ برای شروع دکمه اتصال را بزنید.")
                        }
                    }
                )
            }
        }

        btnPsiphonConfigMenu.setOnClickListener {
            val opts = listOf(
                "preset-auto" to "⚡ حالت هوشمند خودکار (Auto)",
                "preset-turbo" to "🚀 حالت توربو ضدافت (Turbo + Beast Mode)",
                "preset-shirkhorshid" to "☀️ حالت شیر و خورشید (Fastly + pypi.org)",
                "clear-edge" to "🧹 پاک کردن IP لبه و SNI سفارشی",
                "copy-json" to "📋 کپی پروفایل JSON تنظیمات Psiphon",
                "reset-defaults" to "🔄 بازگردانی پیش‌فرض‌های Psiphon"
            )
            showOptionPickerDialog(
                title = "شخصی‌سازی و ابزارهای Psiphon",
                options = opts,
                selectedKey = "",
                searchable = false
            ) { _, key ->
                when (key) {
                    "preset-auto" -> {
                        psiphonMode = "auto"
                        psiphonRegion = "auto"
                        suppressSettingChangePrompt = true
                        switchPsiphonViaAether.isChecked = false
                        suppressSettingChangePrompt = false
                        savePsiphonPrefs()
                        updatePsiphonUI()
                        updateProtocolUI()
                        showInAppBanner("✓ حالت خودکار هوشمند Psiphon فعال شد.")
                    }
                    "preset-turbo" -> {
                        psiphonMode = "turbo-steady"
                        suppressSettingChangePrompt = true
                        switchPsiphonBeastMode.isChecked = true
                        switchPsiphonDeepScan.isChecked = true
                        suppressSettingChangePrompt = false
                        savePsiphonPrefs()
                        updatePsiphonUI()
                        updateProtocolUI()
                        showInAppBanner("✓ حالت توربو ضدافت + Beast Mode فعال شد.")
                    }
                    "preset-shirkhorshid" -> {
                        psiphonMode = "cdn-fronting"
                        psiphonCdnProvider = "fastly"
                        psiphonCdnHostInput.setText("pypi.org")
                        suppressSettingChangePrompt = true
                        switchPsiphonDeepScan.isChecked = true
                        suppressSettingChangePrompt = false
                        savePsiphonPrefs()
                        updatePsiphonUI()
                        updateProtocolUI()
                        showInAppBanner("✓ پروفایل CDN شیر و خورشید (Fastly + pypi.org) اعمال شد.")
                    }
                    "clear-edge" -> {
                        psiphonCdnEdgeIpInput.setText("")
                        psiphonScanStatusText.text = ""
                        savePsiphonPrefs()
                        updatePsiphonUI()
                        showInAppBanner("✓ IP لبه سفارشی Psiphon پاک شد.")
                    }
                    "copy-json" -> {
                        val effProvider = psiphonCdnProvider.ifEmpty { "auto" }
                        val cdnHost = psiphonCdnHostInput.text.toString().trim().ifEmpty {
                            RamerConfigEngine.defaultSniForPsiphonProvider(effProvider)
                        }
                        val proxyPortVal = psiphonProxyPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 10808
                        val jsonStr = RamerConfigEngine.buildNativeTunnelProfile(
                            mode = "psiphon",
                            regime = currentRegime,
                            endpoint = "",
                            sni = cdnHost,
                            sharedSecret = "ramer-psiphon-session",
                            fragmentSize = if (currentRegime == "standard") 0 else 5,
                            maxQps = qpsPerResolver,
                            resolvers = effectiveActiveResolvers(),
                            domesticSplit = chkDomesticSplit.isChecked,
                            enforceE2E = true,
                            antiAmp = true,
                            connectTimeoutSec = connectTimeoutSec,
                            aetherCustomEnabled = switchWarpCustomOverride.isChecked,
                            aetherFastConnect = ::switchAetherFastConnect.isInitialized && switchAetherFastConnect.isChecked,
                            psiphonMode = psiphonMode,
                            psiphonDirectProto = if (psiphonMode == "turbo-steady") psiphonTurboProto else psiphonDirectProto,
                            psiphonCdnProto = psiphonCdnProto,
                            psiphonRegion = psiphonRegion,
                            psiphonCdnProvider = effProvider,
                            psiphonCdnHost = cdnHost,
                            psiphonCdnEdgeIps = psiphonCdnEdgeIpInput.text.toString().trim(),
                            psiphonBeastMode = switchPsiphonBeastMode.isChecked,
                            psiphonBeastWorkers = psiphonBeastWorkers.coerceIn(20, 150),
                            psiphonDeepScan = switchPsiphonDeepScan.isChecked,
                            psiphonViaAether = switchPsiphonViaAether.isChecked,
                            psiphonProxyEnabled = chkPsiphonProxyEnabled.isChecked,
                            psiphonProxyMode = psiphonProxyModeValue(),
                            psiphonProxyHost = psiphonProxyHostInput.text.toString().trim(),
                            psiphonProxyPort = proxyPortVal,
                            psiphonProxyAuth = chkPsiphonProxyAuth.isChecked,
                            psiphonProxyUser = psiphonProxyUserInput.text.toString().trim(),
                            psiphonProxyPass = psiphonProxyPassInput.text.toString(),
                            psiphonProxyDomain = psiphonProxyDomainInput.text.toString().trim(),
                            killSwitch = chkKillSwitch.isChecked,
                            adBlocker = chkAdBlocker.isChecked,
                            splitTunnelMode = splitTunnelMode,
                            splitTunnelPackages = splitTunnelPackages.toList(),
                            connectionMode = connectionMode,
                            localListenIp = proxyListenIpValue(),
                            localSocksPort = proxySocksPortValue(),
                            localHttpPort = proxyHttpPortValue(),
                            proxyAuthUser = proxyAuthUserValue(),
                            proxyAuthPass = proxyAuthPassValue(),
                            masqueSni = aetherMasqueSniValue()
                        )
                        copyToClipboard("Psiphon Config JSON", jsonStr)
                    }
                    "reset-defaults" -> {
                        psiphonMode = "auto"
                        psiphonRegion = "auto"
                        psiphonCdnProvider = "auto"
                        psiphonCdnHostInput.setText("")
                        psiphonCdnEdgeIpInput.setText("")
                        psiphonScanStatusText.text = ""
                        suppressSettingChangePrompt = true
                        switchPsiphonViaAether.isChecked = false
                        switchPsiphonBeastMode.isChecked = true
                        switchPsiphonDeepScan.isChecked = false
                        chkPsiphonProxyEnabled.isChecked = false
                        radioPsiphonProxyCustom.isChecked = true
                        chkPsiphonProxyAuth.isChecked = false
                        suppressSettingChangePrompt = false
                        isSyncingProxyFields = true
                        try {
                            psiphonProxyHostInput.setText("127.0.0.1")
                            psiphonProxyPortInput.setText("10808")
                            psiphonProxyUserInput.setText("")
                            psiphonProxyPassInput.setText("")
                            psiphonProxyDomainInput.setText("")
                        } finally {
                            isSyncingProxyFields = false
                        }
                        updatePsiphonProxyUI()
                        savePsiphonPrefs()
                        updatePsiphonUI()
                        updateProtocolUI()
                        showInAppBanner("✓ تنظیمات Psiphon به پیش‌فرض بازگردانی شد.")
                    }
                }
            }
        }

        // IKEv2 EAP-MSCHAPv2 Manager (strongSwan Go Engine + Multi-Server + Real Delay + Auto CA)
        switchIkev2AutoCa.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
            confirmApplyWhileConnected(
                detail = "برای تغییر تنظیم Auto CA در IKEv2 باید اتصال دوباره برقرار شود.",
                onConfirmApply = {
                    saveLegacyInputs()
                    updateProtocolUI()
                },
                onCancelRevert = {
                    suppressSettingChangePrompt = true
                    switchIkev2AutoCa.isChecked = !isChecked
                    suppressSettingChangePrompt = false
                }
            )
        }

        btnImportIkev2Uri.setOnClickListener {
            showIkev2UriImportDialog()
        }

        btnToggleIkev2AddConfig.setOnClickListener {
            ikev2AddConfigSectionOpen = !ikev2AddConfigSectionOpen
            animateCollapsibleSection(ikev2AddConfigSection, ikev2AddConfigSectionOpen)
            btnToggleIkev2AddConfig.text = if (ikev2AddConfigSectionOpen) {
                "بستن فرم کانفیگ ▴"
            } else {
                "+ اضافه کردن کانفیگ ▾"
            }
        }

        btnLoadSampleLegacy.setOnClickListener {
            if (!ikev2AddConfigSectionOpen) {
                ikev2AddConfigSectionOpen = true
                animateCollapsibleSection(ikev2AddConfigSection, true)
                btnToggleIkev2AddConfig.text = "بستن فرم کانفیگ ▴"
            }
            ikev2ServerNameInput.setText("Sample-IKEv2")
            legacyPortInput.setText("4500")
            legacyHostInput.setText("vpn.example.com")
            ikev2ServerIdentityInput.setText("vpn.example.com")
            legacyUserInput.setText("ramvpn_user")
            legacyPskInput.setText("EapPassword#2026")
            legacyErrorText.visibility = View.GONE
            saveLegacyInputs()
        }
        listOf(
            btnApplyV2ray, btnApplyWarp, btnApplyPsiphon, btnApplyLegacy,
            btnImportIkev2Uri, btnSaveIkev2Server, btnAddV2raySub, btnGenerateWarp,
            btnToggleAetherAdvanced, btnToggleIkev2AddConfig
        ).forEach { attachSubtleButtonSpring(it) }

        btnClearIkev2Inputs.setOnClickListener {
            ikev2ServerNameInput.setText("")
            legacyHostInput.setText("")
            legacyPortInput.setText("4500")
            ikev2ServerIdentityInput.setText("")
            legacyUserInput.setText("")
            legacyPskInput.setText("")
            switchIkev2AutoCa.isChecked = true
            legacyErrorText.visibility = View.GONE
            selectedIkev2Id = ""
            saveLegacyInputs()
            renderSavedIkev2List()
            updateProtocolUI()
        }

        btnSaveIkev2Server.setOnClickListener {
            val host = legacyHostInput.text.toString().trim()
            val portStr = legacyPortInput.text.toString().trim()
            val user = legacyUserInput.text.toString().trim()
            val pass = legacyPskInput.text.toString()
            val err = RamerConfigEngine.validateIkev2EapInput(host, user, pass, portStr)
            if (err != null) {
                legacyErrorText.text = err
                legacyErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            legacyErrorText.visibility = View.GONE
            val saved = upsertCurrentIkev2Server()
            updateProtocolUI()
            showInAppBanner("سرور IKEv2 «${saved.optString("name", host)}» ذخیره شد.")
        }

        btnTestAllIkev2Delay.setOnClickListener {
            if (savedIkev2Servers.isEmpty()) {
                showInAppBanner("لیست سرورهای IKEv2 خالی است؛ ابتدا سروری را ذخیره کنید.", isError = true)
                return@setOnClickListener
            }
            pingIkev2ServersInBatchesOfThree(savedIkev2Servers.toList())
            showInAppBanner("تست پینگ ${savedIkev2Servers.size} سرور IKEv2 شروع شد.")
        }

        btnApplyLegacy.setOnClickListener {
            val host = legacyHostInput.text.toString().trim()
            val portStr = legacyPortInput.text.toString().trim()
            val user = legacyUserInput.text.toString().trim()
            val pass = legacyPskInput.text.toString()
            val err = RamerConfigEngine.validateIkev2EapInput(host, user, pass, portStr)
            if (err != null) {
                legacyErrorText.text = err
                legacyErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            legacyErrorText.visibility = View.GONE
            confirmApplyWhileConnected(
                detail = "برای اعمال تنظیمات سرور IKEv2 باید اتصال دوباره برقرار شود.",
                onConfirmApply = {
                    upsertCurrentIkev2Server()
                    selectedProtocol = "relay"
                    currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("relay", currentRegime)
                    saveSelectionPrefs()
                    updateProtocolUI()
                    updateRegimeUI()
                    switchMainTab(0)
                    if (connectionState == "disconnected") {
                        showInAppBanner("سرور IKEv2 انتخاب شد؛ برای شروع دکمه اتصال را بزنید.")
                    }
                }
            )
        }

        btnIkev2ListMenu.setOnClickListener {
            val opts = listOf(
                "sort-ping" to "⚡ مرتب‌سازی سرورها بر اساس بهترین پینگ",
                "remove-failed" to "🧹 حذف سرورهای ناموفق (خطا / ناقص)",
                "select-fastest" to "🏆 انتخاب خودکار سریع‌ترین سرور IKEv2",
                "dedupe" to "✨ حذف سرورهای تکراری",
                "sort-name" to "🔤 مرتب‌سازی بر اساس نام",
                "clear-all" to "🗑 پاک‌سازی کل سرورهای IKEv2"
            )
            showOptionPickerDialog(
                title = "شخصی‌سازی لیست سرورهای IKEv2",
                options = opts,
                selectedKey = "",
                searchable = false
            ) { _, key ->
                when (key) {
                    "sort-ping" -> {
                        if (savedIkev2Servers.isEmpty()) {
                            showInAppBanner("لیست سرورهای IKEv2 خالی است.", isError = true)
                            return@showOptionPickerDialog
                        }
                        savedIkev2Servers.sortBy { item ->
                            val id = item.optString("id", item.optString("host"))
                            parseDelayMsValue(ikev2DelayCache[id]) ?: Long.MAX_VALUE
                        }
                        saveIkev2ServersToPrefs()
                        renderSavedIkev2List()
                        showInAppBanner("✓ سرورهای IKEv2 بر اساس بهترین پینگ مرتب شدند.")
                    }
                    "remove-failed" -> {
                        val before = savedIkev2Servers.size
                        val failedLabels = setOf("خطا", "نامعتبر", "ناقص")
                        savedIkev2Servers.removeAll { item ->
                            val id = item.optString("id", item.optString("host"))
                            ikev2DelayCache[id] in failedLabels
                        }
                        val removed = before - savedIkev2Servers.size
                        if (savedIkev2Servers.none { it.optString("id") == selectedIkev2Id }) {
                            selectedIkev2Id = savedIkev2Servers.firstOrNull()?.optString("id", "") ?: ""
                        }
                        saveIkev2ServersToPrefs()
                        renderSavedIkev2List()
                        updateProtocolUI()
                        if (removed > 0) {
                            showInAppBanner("✓ ${toPersianDigits(removed)} سرور ناموفق IKEv2 حذف شد.")
                        } else {
                            showInAppBanner("سرور ناموفقی یافت نشد (ابتدا «تست پینگ همه» را بزنید).")
                        }
                    }
                    "select-fastest" -> {
                        val best = savedIkev2Servers.mapNotNull { item ->
                            val id = item.optString("id", item.optString("host"))
                            parseDelayMsValue(ikev2DelayCache[id])?.let { ms -> item to ms }
                        }.minByOrNull { it.second }
                        if (best == null) {
                            showInAppBanner("ابتدا روی «تست پینگ همه» بزنید تا سرعت سرورها سنجیده شود.", isError = true)
                            return@showOptionPickerDialog
                        }
                        val item = best.first
                        val id = item.optString("id", item.optString("host"))
                        val name = item.optString("name", "").ifEmpty { item.optString("host") }
                        selectedIkev2Id = id
                        ikev2ServerNameInput.setText(name)
                        legacyHostInput.setText(item.optString("host", ""))
                        legacyPortInput.setText(item.optInt("port", 4500).toString())
                        ikev2ServerIdentityInput.setText(item.optString("server_identity", ""))
                        legacyUserInput.setText(item.optString("user", ""))
                        legacyPskInput.setText(item.optString("pass", ""))
                        suppressSettingChangePrompt = true
                        switchIkev2AutoCa.isChecked = item.optBoolean("auto_ca", true)
                        suppressSettingChangePrompt = false
                        saveLegacyInputs()
                        saveIkev2ServersToPrefs()
                        renderSavedIkev2List()
                        updateProtocolUI()
                        showInAppBanner("✓ سریع‌ترین سرور IKEv2 انتخاب شد ($name · ${best.second} ms).")
                    }
                    "dedupe" -> {
                        val seen = HashSet<String>()
                        val before = savedIkev2Servers.size
                        val unique = savedIkev2Servers.filter { item ->
                            val k = "${item.optString("host")}:${item.optInt("port", 4500)}:${item.optString("user")}"
                            seen.add(k)
                        }
                        savedIkev2Servers.clear()
                        savedIkev2Servers.addAll(unique)
                        saveIkev2ServersToPrefs()
                        renderSavedIkev2List()
                        showInAppBanner("✓ ${toPersianDigits(before - savedIkev2Servers.size)} سرور تکراری حذف شد.")
                    }
                    "sort-name" -> {
                        savedIkev2Servers.sortBy { item ->
                            item.optString("name", "").ifEmpty { item.optString("host", "") }.lowercase(Locale.US)
                        }
                        saveIkev2ServersToPrefs()
                        renderSavedIkev2List()
                        showInAppBanner("✓ سرورهای IKEv2 بر اساس نام مرتب شدند.")
                    }
                    "clear-all" -> {
                        savedIkev2Servers.clear()
                        ikev2DelayCache.clear()
                        selectedIkev2Id = ""
                        saveIkev2ServersToPrefs()
                        renderSavedIkev2List()
                        updateProtocolUI()
                        showInAppBanner("کل لیست سرورهای IKEv2 پاک شد.")
                    }
                }
            }
        }

        // Full-Device Blackout-Proof DNS VPN Section (Unbar/Soar + SlipNet/VayDNS/DNSTT/SayeDNS/DoH + SSH)
        fun optFieldInt(et: EditText): Int = et.text.toString().trim().toIntOrNull()?.coerceAtLeast(0) ?: 0

        fun buildCurrentFormProfile(profileId: String): DnsTunnelProfile {
            val resClean = resolversList.distinct().ifEmpty { RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS }
            val actClean = activeResolversList.filter { it in resClean }.take(maxSelectedResolvers)
                .ifEmpty { resClean.take(maxSelectedResolvers) }
            val fallbackName = tunnelDomainInput.text.toString().trim().ifEmpty { "سرور DNS" }
            return DnsTunnelProfile(
                id = profileId.ifEmpty { "dns_${System.currentTimeMillis()}" },
                name = dnsProfileNameInput.text.toString().trim().ifEmpty { fallbackName },
                engine = dnsEngine,
                domain = tunnelDomainInput.text.toString().trim(),
                pubKey = dnsPubKeyInput.text.toString().trim(),
                dohUrl = dnsDohUrlInput.text.toString().trim(),
                transport = dnsTransport,
                resolvers = resClean,
                activeResolvers = actClean,
                maxSelectedResolvers = maxSelectedResolvers.coerceIn(1, 12),
                qpsPerResolver = qpsPerResolver.coerceIn(1, 10),
                tcpMode = dnsTcpMode,
                discoveryEnabled = switchDnsBundledIr.isChecked,
                discoveryCountry = dnsCountry,
                discoveryList = dnsDiscoveryList,
                resolverMode = dnsResolverMode,
                recordType = dnsRecordType,
                dnsPayloadSize = optFieldInt(dnsPayloadSizeInput),
                maxQnameLen = optFieldInt(dnsMaxQnameInput),
                maxNumLabels = optFieldInt(dnsMaxLabelsInput),
                clientIdSize = optFieldInt(dnsClientIdSizeInput),
                rps = optFieldInt(dnsRpsInput),
                idleTimeoutSec = optFieldInt(dnsIdleTimeoutInput),
                keepaliveSec = optFieldInt(dnsKeepaliveInput),
                udpTimeoutMs = optFieldInt(dnsUdpTimeoutInput),
                maxAnswer = optFieldInt(dnsMaxAnswerInput),
                safeQname = optFieldInt(dnsSafeQnameInput),
                socksUser = dnsSocksUserInput.text.toString().trim(),
                socksPass = dnsSocksPassInput.text.toString(),
                sshEnabled = switchDnsSshEnabled.isChecked,
                sshHost = dnsSshHostInput.text.toString().trim(),
                sshPort = dnsSshPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 22,
                sshUser = dnsSshUserInput.text.toString().trim(),
                sshPass = dnsSshPassInput.text.toString(),
                sshAuthType = "password",
                sshPrivKey = dnsSshPrivKeyInput.text.toString().trim(),
                sshPassphrase = dnsSshPassphraseInput.text.toString()
            )
        }

        fun syncEditingOrSelectedProfileFromForm() {
            val targetId = editingDnsProfileId.ifEmpty { selectedDnsProfileId }
            if (targetId.isEmpty()) return
            val idx = savedDnsProfiles.indexOfFirst { it.id == targetId }
            if (idx >= 0) {
                val existing = savedDnsProfiles[idx]
                val updated = buildCurrentFormProfile(targetId).copy(
                    discoveryCustom = existing.discoveryCustom,
                    rrSpreadCount = existing.rrSpreadCount,
                    dnsttCompat = existing.dnsttCompat || dnsEngine.removeSuffix("_ssh") in listOf("dnstt", "sayedns")
                )
                savedDnsProfiles[idx] = updated
            }
        }

        fun saveDnsState() {
            if (isSyncingDnsFields) return
            syncEditingOrSelectedProfileFromForm()
            val arr = JSONArray().apply { resolversList.forEach { put(it) } }
            val activeArr = JSONArray().apply { activeResolversList.filter { it in resolversList }.take(maxSelectedResolvers).forEach { put(it) } }
            val profilesArr = JSONArray().apply {
                savedDnsProfiles.forEach { put(RamerConfigEngine.dnsProfileToJson(it)) }
            }
            appPrefs()
                .edit()
                .putString(KEY_DNS_ENGINE, dnsEngine)
                .putString(KEY_DNS_TRANSPORT, dnsTransport)
                .putString(KEY_DNS_RECORD_TYPE, dnsRecordType)
                .putString(KEY_DNS_TCP_MODE_STR, dnsTcpMode)
                .putString(KEY_DNS_COUNTRY, dnsCountry)
                .putString(KEY_DNS_RESOLVER_MODE, dnsResolverMode)
                .putString(KEY_DNS_DISCOVERY_LIST, dnsDiscoveryList)
                .putString(KEY_DNS_PROFILE_NAME, dnsProfileNameInput.text.toString().trim())
                .putString(KEY_DNS_DOMAIN, tunnelDomainInput.text.toString().trim())
                .putString(KEY_DNS_PUBKEY, dnsPubKeyInput.text.toString().trim())
                .putString(KEY_DNS_DOH_URL, dnsDohUrlInput.text.toString().trim())
                .putBoolean(KEY_DNS_TCP_MODE, dnsTcpMode != "off")
                .putBoolean(KEY_DNS_BUNDLED_IR, switchDnsBundledIr.isChecked)
                .putInt(KEY_DNS_MAX_QNAME, optFieldInt(dnsMaxQnameInput))
                .putInt(KEY_DNS_MAX_LABELS, optFieldInt(dnsMaxLabelsInput))
                .putInt(KEY_DNS_CLIENT_ID_SIZE, optFieldInt(dnsClientIdSizeInput))
                .putInt(KEY_DNS_RPS, optFieldInt(dnsRpsInput))
                .putInt(KEY_DNS_IDLE_TIMEOUT, optFieldInt(dnsIdleTimeoutInput))
                .putInt(KEY_DNS_KEEPALIVE, optFieldInt(dnsKeepaliveInput))
                .putInt(KEY_DNS_UDP_TIMEOUT, optFieldInt(dnsUdpTimeoutInput))
                .putInt(KEY_DNS_PAYLOAD_SIZE, optFieldInt(dnsPayloadSizeInput))
                .putInt(KEY_DNS_MAX_ANSWER, optFieldInt(dnsMaxAnswerInput))
                .putInt(KEY_DNS_SAFE_QNAME, optFieldInt(dnsSafeQnameInput))
                .putString(KEY_DNS_SOCKS_USER, dnsSocksUserInput.text.toString().trim())
                .putString(KEY_DNS_SOCKS_PASS, dnsSocksPassInput.text.toString())
                .putBoolean(KEY_DNS_SSH_ENABLED, switchDnsSshEnabled.isChecked)
                .putString(KEY_DNS_SSH_HOST, dnsSshHostInput.text.toString().trim())
                .putInt(KEY_DNS_SSH_PORT, dnsSshPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 22)
                .putString(KEY_DNS_SSH_USER, dnsSshUserInput.text.toString().trim())
                .putString(KEY_DNS_SSH_PASS, dnsSshPassInput.text.toString())
                .putString(KEY_DNS_SSH_PRIV_KEY, dnsSshPrivKeyInput.text.toString().trim())
                .putString(KEY_DNS_SSH_PASSPHRASE, dnsSshPassphraseInput.text.toString())
                .putString(KEY_DNS_RESOLVERS_LIST, arr.toString())
                .putString(KEY_DNS_ACTIVE_RESOLVERS_LIST, activeArr.toString())
                .putInt(KEY_DNS_MAX_SELECTED_RESOLVERS, maxSelectedResolvers)
                .putInt(KEY_DNS_QPS, qpsPerResolver)
                .putString(KEY_SAVED_DNS_PROFILES, profilesArr.toString())
                .putString(KEY_SELECTED_DNS_PROFILE_ID, selectedDnsProfileId)
                .apply()
        }

        val dnsFieldWatcher = simpleWatcher {
            if (!isSyncingDnsFields) {
                saveDnsState()
                updateProtocolUI()
            }
        }
        listOf(
            dnsProfileNameInput, tunnelDomainInput, dnsPubKeyInput, dnsDohUrlInput,
            dnsMaxQnameInput, dnsMaxLabelsInput, dnsClientIdSizeInput, dnsRpsInput,
            dnsIdleTimeoutInput, dnsKeepaliveInput, dnsUdpTimeoutInput, dnsPayloadSizeInput,
            dnsMaxAnswerInput, dnsSafeQnameInput, dnsSocksUserInput, dnsSocksPassInput,
            dnsSshHostInput, dnsSshPortInput, dnsSshUserInput, dnsSshPassInput,
            dnsSshPrivKeyInput, dnsSshPassphraseInput
        ).forEach { it.addTextChangedListener(dnsFieldWatcher) }

        fun pickDnsEngine(baseEngine: String) {
            dnsEngine = if (switchDnsSshEnabled.isChecked && baseEngine != "doh") "${baseEngine}_ssh" else baseEngine
            if (baseEngine == "doh") dnsTransport = "doh"
            saveDnsState()
            refreshDnsConfigSection()
            updateProtocolUI()
        }
        dnsEngineSoarBtn.setOnClickListener { pickDnsEngine("soar") }
        dnsEngineVaydnsBtn.setOnClickListener { pickDnsEngine("vaydns") }
        dnsEngineDnsttBtn.setOnClickListener { pickDnsEngine("dnstt") }
        dnsEngineSayeBtn.setOnClickListener { pickDnsEngine("sayedns") }
        dnsEngineDohBtn.setOnClickListener { pickDnsEngine("doh") }

        btnDnsTransportPicker.setOnClickListener {
            val opts = listOf(
                "udp" to "UDP (پورت ۵۳ استاندارد)",
                "dot" to "DoT (DNS-over-TLS پورت ۸۵۳)",
                "doh" to "DoH (DNS-over-HTTPS)"
            )
            showOptionPickerDialog(
                title = "انتخاب بستر انتقال DNS",
                options = opts,
                selectedKey = dnsTransport
            ) { _, chosen ->
                dnsTransport = chosen
                saveDnsState()
                refreshDnsConfigSection()
                updateProtocolUI()
            }
        }

        btnDnsRecordTypePicker.setOnClickListener {
            val opts = listOf("" to "خودکار (Auto)") +
                RamerConfigEngine.DNS_RECORD_TYPES.map { rr -> rr to "$rr Record" }
            showOptionPickerDialog(
                title = "نوع رکورد کوئری DNS",
                options = opts,
                selectedKey = dnsRecordType
            ) { _, chosen ->
                dnsRecordType = chosen
                saveDnsState()
                refreshDnsConfigSection()
                updateProtocolUI()
            }
        }

        btnDnsTcpModePicker.setOnClickListener {
            val opts = listOf(
                "auto" to "Auto (پیشنهادی · UDP + Fallback TCP)",
                "on" to "ON (UDP + TCP همزمان)",
                "only" to "TCP Only (فقط TCP روی پورت ۵۳)",
                "off" to "OFF (فقط UDP)"
            )
            showOptionPickerDialog(
                title = "حالت TCP-DNS پورت ۵۳",
                options = opts,
                selectedKey = dnsTcpMode
            ) { _, chosen ->
                dnsTcpMode = chosen
                isSyncingDnsFields = true
                switchDnsTcpMode.isChecked = chosen != "off"
                isSyncingDnsFields = false
                saveDnsState()
                refreshDnsConfigSection()
                updateProtocolUI()
            }
        }

        btnDnsCountryPicker.setOnClickListener {
            val opts = listOf(
                "IR" to "ایران (IR - استخر داخلی ضدقطعی)",
                "RU" to "روسیه (RU)",
                "CN" to "چین (CN)",
                "GLOBAL" to "جهانی (All Global Resolvers)"
            )
            showOptionPickerDialog(
                title = "کشور استخر کشف خودکار Soar / SlipNet",
                options = opts,
                selectedKey = dnsCountry
            ) { _, chosen ->
                dnsCountry = chosen
                saveDnsState()
                refreshDnsConfigSection()
            }
        }

        btnDnsResolverModePicker.setOnClickListener {
            val opts = listOf(
                "roundrobin" to "RoundRobin (چرخش متوازن)",
                "fanout" to "Fanout (ارسال موازی روی چند ریزالور)"
            )
            showOptionPickerDialog(
                title = "نحوه توزیع روی ریزالورها",
                options = opts,
                selectedKey = dnsResolverMode
            ) { _, chosen ->
                dnsResolverMode = chosen
                saveDnsState()
                refreshDnsConfigSection()
            }
        }

        btnDnsDiscoveryListPicker.setOnClickListener {
            val opts = listOf(
                "soar" to "Soar (استخر کامل ۶۰,۰۰۰+ داخلی)",
                "app" to "App (فقط لیست کشف اپلیکیشن)",
                "custom" to "Custom (فقط ریزالورهای انتخابی)"
            )
            showOptionPickerDialog(
                title = "منبع لیست کشف ریزالور",
                options = opts,
                selectedKey = dnsDiscoveryList
            ) { _, chosen ->
                dnsDiscoveryList = chosen
                saveDnsState()
                refreshDnsConfigSection()
            }
        }

        btnToggleDnsAdvanced.setOnClickListener {
            dnsAdvancedSectionOpen = !dnsAdvancedSectionOpen
            animateCollapsibleSection(dnsAdvancedBox, dnsAdvancedSectionOpen)
            btnToggleDnsAdvanced.text = if (dnsAdvancedSectionOpen) {
                "بستن تنظیمات پیشرفته SlipNet / Unbar ▴"
            } else {
                "تنظیمات پیشرفته SlipNet / Unbar (کد کشور، Fanout، QName، MTU) ▾"
            }
        }

        btnToggleDnsSsh.setOnClickListener {
            dnsSshSectionOpen = !dnsSshSectionOpen
            animateCollapsibleSection(dnsSshBox, dnsSshSectionOpen)
            btnToggleDnsSsh.text = if (dnsSshSectionOpen) "بستن تنظیمات SSH روی DNS ▴" else "تونل SSH روی DNS (اختیاری) ▾"
        }

        switchDnsTcpMode.setOnCheckedChangeListener { _, isChecked ->
            if (!isSyncingDnsFields) {
                dnsTcpMode = if (isChecked) {
                    if (dnsTcpMode == "off") "auto" else dnsTcpMode
                } else {
                    "off"
                }
                saveDnsState()
                refreshDnsConfigSection()
            }
        }
        switchDnsBundledIr.setOnCheckedChangeListener { _, _ -> saveDnsState() }
        switchDnsSshEnabled.setOnCheckedChangeListener { _, isChecked ->
            val base = dnsEngine.removeSuffix("_ssh")
            dnsEngine = if (isChecked && base != "doh") "${base}_ssh" else base
            saveDnsState()
            refreshDnsConfigSection()
            updateProtocolUI()
        }

        btnPasteDnsUri.setOnClickListener {
            try {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
                if (clip.isNotEmpty()) {
                    dnsUriInput.setText(clip)
                    btnImportDnsUri.performClick()
                } else {
                    showInAppBanner("متنی در حافظه (Clipboard) نیست.", isError = true)
                }
            } catch (_: Throwable) {
            }
        }

        btnClearDnsForm.setOnClickListener {
            isSyncingDnsFields = true
            dnsUriInput.setText("")
            dnsProfileNameInput.setText("")
            tunnelDomainInput.setText("")
            dnsPubKeyInput.setText("")
            dnsRecordType = ""
            dnsTransport = "udp"
            dnsTcpMode = "auto"
            dnsCountry = "IR"
            dnsResolverMode = "roundrobin"
            dnsDiscoveryList = "soar"
            dnsMaxQnameInput.setText("")
            dnsMaxLabelsInput.setText("")
            dnsClientIdSizeInput.setText("")
            dnsRpsInput.setText("")
            dnsIdleTimeoutInput.setText("")
            dnsKeepaliveInput.setText("")
            dnsUdpTimeoutInput.setText("")
            dnsPayloadSizeInput.setText("")
            dnsMaxAnswerInput.setText("")
            dnsSafeQnameInput.setText("")
            dnsSocksUserInput.setText("")
            dnsSocksPassInput.setText("")
            dnsSshUserInput.setText("")
            dnsSshPassInput.setText("")
            dnsSshPrivKeyInput.setText("")
            dnsSshPassphraseInput.setText("")
            selectedDnsProfileId = ""
            dnsUriStatusText.visibility = View.GONE
            dnsConfigPingStatusText.visibility = View.GONE
            isSyncingDnsFields = false
            saveDnsState()
            refreshDnsConfigSection()
            updateProtocolUI()
        }

        fun finishImportDnsProfile(parsed: DnsTunnelProfile) {
            applyDnsProfileToForm(parsed)
            savedDnsProfiles.removeAll { it.domain == parsed.domain && it.engine == parsed.engine && it.pubKey == parsed.pubKey }
            savedDnsProfiles.add(0, parsed)
            if (savedDnsProfiles.size > 20) savedDnsProfiles.removeAt(savedDnsProfiles.lastIndex)
            selectedDnsProfileId = parsed.id
            saveDnsState()
            refreshDnsConfigSection()
            updateProtocolUI()
            val rrNote = if (parsed.recordType.isNotEmpty()) " · ${parsed.recordType}" else ""
            dnsUriStatusText.text = "✓ پروفایل «${parsed.name}» با موتور ${parsed.engine.uppercase(Locale.US)}$rrNote ذخیره و انتخاب شد."
            dnsUriStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
            dnsUriStatusText.visibility = View.VISIBLE
            dnsUriInput.setText("")
        }

        btnImportDnsUri.setOnClickListener {
            importDnsUriTextWithDecrypt(dnsUriInput.text.toString().trim())
        }

        btnImportDnsFile.setOnClickListener { launchFileImportPicker("dns") }
        btnImportDnsQr.setOnClickListener { launchQrImportOptions("dns") }
        btnNewDnsServer.setOnClickListener {
            val newId = "dns_${System.currentTimeMillis()}"
            val defaultName = "سرور DNS ${toPersianDigits(savedDnsProfiles.size + 1)}"
            val newProf = DnsTunnelProfile(
                id = newId,
                name = defaultName,
                engine = "soar",
                domain = "",
                pubKey = "",
                dohUrl = "https://1.1.1.1/dns-query",
                transport = "udp",
                resolvers = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS,
                activeResolvers = RamerConfigEngine.DEFAULT_DOMESTIC_RESOLVERS.take(4),
                maxSelectedResolvers = 4,
                qpsPerResolver = 4,
                tcpMode = "auto",
                discoveryEnabled = true,
                discoveryCountry = "IR",
                discoveryList = "soar",
                resolverMode = "roundrobin"
            )
            savedDnsProfiles.add(0, newProf)
            if (savedDnsProfiles.size > 30) savedDnsProfiles.removeAt(savedDnsProfiles.lastIndex)
            selectedDnsProfileId = newId
            applyDnsProfileToForm(newProf)
            saveDnsState()
            refreshDnsConfigSection()
            updateProtocolUI()
            openDnsServerSettingsModal(newProf, isNew = true)
        }

        dnsServerSettingsOverlay.setOnClickListener { closeDnsServerSettingsModal() }
        dnsServerSettingsDialogCard.setOnClickListener { /* keep modal open when tapping inside */ }
        btnCloseDnsServerSettings.setOnClickListener { closeDnsServerSettingsModal() }

        btnSaveDnsServerSettings.setOnClickListener {
            val targetId = editingDnsProfileId.ifEmpty { selectedDnsProfileId }.ifEmpty { "dns_${System.currentTimeMillis()}" }
            val updated = buildCurrentFormProfile(targetId)
            val idx = savedDnsProfiles.indexOfFirst { it.id == targetId }
            if (idx >= 0) {
                val prev = savedDnsProfiles[idx]
                savedDnsProfiles[idx] = updated.copy(
                    discoveryCustom = prev.discoveryCustom,
                    rrSpreadCount = prev.rrSpreadCount,
                    dnsttCompat = prev.dnsttCompat || dnsEngine.removeSuffix("_ssh") in listOf("dnstt", "sayedns")
                )
            } else {
                savedDnsProfiles.add(0, updated)
            }
            selectedDnsProfileId = targetId
            saveDnsState()
            closeDnsServerSettingsModal()
            refreshDnsConfigSection()
            updateProtocolUI()
            showInAppBanner("✓ تنظیمات و ریزالورهای سرور «${updated.name}» ذخیره شد.")
        }

        btnShareDnsModalServer.setOnClickListener {
            val targetId = editingDnsProfileId.ifEmpty { selectedDnsProfileId }.ifEmpty { "dns_cur" }
            val curProf = buildCurrentFormProfile(targetId)
            val shareUri = RamerConfigEngine.buildDnsShareUri(curProf)
            showConfigShareDialog("پروفایل تونل DNS (${curProf.name})", shareUri)
        }

        btnDeleteDnsServerInModal.setOnClickListener {
            val targetId = editingDnsProfileId.ifEmpty { selectedDnsProfileId }
            if (targetId.isNotEmpty()) {
                val removedName = savedDnsProfiles.firstOrNull { it.id == targetId }?.name ?: "سرور"
                savedDnsProfiles.removeAll { it.id == targetId }
                if (selectedDnsProfileId == targetId) {
                    selectedDnsProfileId = ""
                }
                editingDnsProfileId = ""
                saveDnsState()
                closeDnsServerSettingsModal()
                refreshDnsConfigSection()
                updateProtocolUI()
                showInAppBanner("سرور «$removedName» حذف شد.")
            } else {
                closeDnsServerSettingsModal()
            }
        }

        btnShareCurrentDns.setOnClickListener {
            val activeSaved = savedDnsProfiles.firstOrNull { it.id == selectedDnsProfileId }
            val curProf = activeSaved ?: buildCurrentFormProfile("dns_cur")
            val shareUri = RamerConfigEngine.buildDnsShareUri(curProf)
            showConfigShareDialog("پروفایل تونل DNS (${curProf.name})", shareUri)
        }

        btnImportDnsResolversFile.setOnClickListener {
            launchFileImportPicker("dns_resolvers")
        }

        fun resolveScanLimitValue(): Int = when (dnsScanLimitPreset) {
            -2 -> {
                val raw = dnsScanCustomCountInput.text.toString().trim().toIntOrNull() ?: 10000
                raw.coerceIn(1, 5500000)
            }
            else -> dnsScanLimitPreset
        }

        updateBottomScanPresetUI()

        btnScanPreset500.setOnClickListener { dnsScanLimitPreset = 500; updateBottomScanPresetUI() }
        btnScanPreset10k.setOnClickListener { dnsScanLimitPreset = 10000; updateBottomScanPresetUI() }
        btnScanPreset100k.setOnClickListener { dnsScanLimitPreset = 100000; updateBottomScanPresetUI() }
        btnScanPreset1m.setOnClickListener { dnsScanLimitPreset = 1000000; updateBottomScanPresetUI() }
        btnScanPresetAll.setOnClickListener { dnsScanLimitPreset = -1; updateBottomScanPresetUI() }
        btnScanPresetCustom.setOnClickListener { dnsScanLimitPreset = -2; updateBottomScanPresetUI() }

        btnDnsScanSourcePicker.setOnClickListener {
            val opts = listOf(
                "all" to "استخر کامل چندمیلیونی (ایران + SlipNet + جهانی · ~۵.۳۸M)",
                "ir" to "فقط رنج‌های ایران و ضدتحریم (~۳.۹M IP)",
                "slipnet" to "استخر تاییدشده SlipNet + ایران (~۶۲K IP)",
                "custom" to "فقط لیست فایل ایمپورت‌شده / سفارشی"
            )
            showOptionPickerDialog(
                title = "منبع جستجوی ریزالور",
                options = opts,
                selectedKey = dnsScanSource
            ) { _, chosen ->
                dnsScanSource = chosen
                updateBottomScanPresetUI()
            }
        }

        btnDnsScanWorkersPicker.setOnClickListener {
            val opts = listOf(
                "32" to "۳۲ رشته همزمان (ملایم و کم‌مصرف)",
                "64" to "۶۴ رشته همزمان (متعادل · پیشنهادی)",
                "128" to "۱۲۸ رشته همزمان (پرسرعت)",
                "256" to "۲۵۶ رشته همزمان (توربو برای چندصد هزار تا میلیون IP)"
            )
            showOptionPickerDialog(
                title = "تعداد رشته‌های همزمان جستجو",
                options = opts,
                selectedKey = dnsScanWorkers.toString()
            ) { _, chosen ->
                dnsScanWorkers = chosen.toIntOrNull()?.coerceIn(8, 256) ?: 64
                updateBottomScanPresetUI()
            }
        }

        btnStopDnsScan.setOnClickListener {
            btnStopDnsScan.isEnabled = false
            btnStopDnsScan.text = "در حال توقف..."
            Thread({
                try {
                    RamerNative.stopDnsScan()
                } catch (_: Throwable) {
                }
            }, "ramvpn-dns-scan-stop").start()
        }

        btnExportDnsScanResults.setOnClickListener {
            val ips = dnsSearchResults.mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }.distinct()
            if (ips.isEmpty()) {
                showInAppBanner("هنوز ریزالوری برای کپی وجود ندارد؛ ابتدا جستجو را اجرا کنید.", isError = true)
                return@setOnClickListener
            }
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("DNS Resolvers", ips.joinToString("\n")))
            showInAppBanner("✓ ${toPersianDigits(ips.size)} ریزالور یافت‌شده در حافظه کپی شد.")
        }

        btnAddSelectedSearchToServer.setOnClickListener {
            val targetIdx = savedDnsProfiles.indexOfFirst { it.id == selectedDnsProfileId }
            if (targetIdx < 0) {
                showInAppBanner("هیچ سروری انتخاب نشده است؛ این بخش در حالت آزاد کار می‌کند.", isError = true)
                return@setOnClickListener
            }
            val allFound = dnsSearchResults.mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }
            val chosen = if (selectedSearchResolvers.isNotEmpty()) {
                selectedSearchResolvers.toList()
            } else {
                allFound.take(maxSelectedResolvers)
            }
            if (chosen.isEmpty()) {
                showInAppBanner("لطفاً ابتدا چند ریزالور را از نتایج جستجو انتخاب کنید.", isError = true)
                return@setOnClickListener
            }
            val targetProf = savedDnsProfiles[targetIdx]
            val mergedResolvers = (chosen + targetProf.resolvers).distinct().take(256)
            val mergedActive = (chosen + targetProf.activeResolvers).filter { it in mergedResolvers }.distinct().take(targetProf.maxSelectedResolvers.coerceIn(1, 12))
            val updatedProf = targetProf.copy(resolvers = mergedResolvers, activeResolvers = mergedActive)
            savedDnsProfiles[targetIdx] = updatedProf
            applyDnsProfileToForm(updatedProf)
            saveDnsState()
            selectedSearchResolvers.clear()
            refreshDnsConfigSection()
            updateProtocolUI()
            showInAppBanner("✓ ${toPersianDigits(chosen.size)} ریزالور به سرور «${updatedProf.name}» اضافه شد.")
        }

        btnOpenFullDnsScanner.setOnClickListener {
            showFullScreenDnsResolverScannerDialog()
        }

        btnScanDnsResolvers.setOnClickListener {
            if (dnsScanInFlight) return@setOnClickListener
            val scanLimit = resolveScanLimitValue()
            dnsScanInFlight = true
            selectedSearchResolvers.clear()
            dnsSearchResults.clear()
            renderDnsSearchResults()
            btnScanDnsResolvers.isEnabled = false
            btnScanDnsResolvers.text = "در حال جستجوی زنده..."
            btnStopDnsScan.visibility = View.VISIBLE
            btnStopDnsScan.isEnabled = true
            btnStopDnsScan.text = "■ توقف"
            dnsScanProgressBar.visibility = View.VISIBLE
            dnsScanProgressBar.progress = 0
            dnsScanStatusText.text = "در حال پیمایش استخر چندمیلیونی ریزالورها..."
            dnsScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
            dnsScanStatusText.visibility = View.VISIBLE

            val progressPoller = object : Runnable {
                override fun run() {
                    if (!dnsScanInFlight || isFinishing || isDestroyed) return
                    val progJson = try {
                        RamerNative.getDnsScanProgress()
                    } catch (_: Throwable) {
                        ""
                    }
                    if (progJson.isNotEmpty()) {
                        try {
                            val pObj = JSONObject(progJson)
                            val total = pObj.optInt("total", 0)
                            val tested = pObj.optInt("tested", 0)
                            val healthy = pObj.optInt("healthy", 0)
                            val verified = pObj.optInt("verified", 0)
                            val speed = pObj.optInt("speed_per_sec", 0)
                            val poolCap = pObj.optLong("pool_capacity", 0L)
                            val stage = pObj.optString("stage", "probing")
                            if (poolCap > 0L) {
                                dnsPoolCapacityBadge.text = "استخر ${toPersianDigits(String.format(Locale.US, "%,d", poolCap))} IP"
                            }
                            if (total > 0) {
                                val pct = ((tested.toLong() * 1000L) / total.toLong()).toInt().coerceIn(0, 1000)
                                dnsScanProgressBar.progress = pct
                                val pctInt = (pct / 10).coerceIn(0, 100)
                                val speedTag = if (speed > 0) " · ${toPersianDigits(speed)} IP/s" else ""
                                dnsScanStatusText.text = if (stage == "verifying") {
                                    "مرحله ۲/۲: تأیید دامنه روی ${toPersianDigits(healthy)} ریزالور سالم (${toPersianDigits(tested)} از ${toPersianDigits(total)}) · تأییدشده: ${toPersianDigits(verified)}"
                                } else {
                                    "${toPersianDigits(pctInt)}٪ · ${toPersianDigits(tested)} از ${toPersianDigits(total)}$speedTag · سالم: ${toPersianDigits(healthy)}${if (verified > 0) " · تأیید: ${toPersianDigits(verified)}" else ""}"
                                }
                            }
                            val liveTop = pObj.optJSONArray("top_results")
                            if (liveTop != null && liveTop.length() > 0) {
                                val snapshot = mutableListOf<JSONObject>()
                                for (i in 0 until liveTop.length()) {
                                    liveTop.optJSONObject(i)?.let { snapshot.add(it) }
                                }
                                if (snapshot.isNotEmpty()) {
                                    dnsSearchResults.clear()
                                    dnsSearchResults.addAll(snapshot)
                                    renderDnsSearchResults()
                                }
                            }
                        } catch (_: Throwable) {
                        }
                    }
                    uiHandler.postDelayed(this, 350L)
                }
            }
            uiHandler.postDelayed(progressPoller, 250L)

            val activeRes = effectiveActiveResolvers()
            val customSeedList = (dnsImportedPoolResolvers + resolversList).distinct().take(4000)
            val customJoin = customSeedList.joinToString("\n")
            val activeSaved = savedDnsProfiles.firstOrNull { it.id == selectedDnsProfileId }
            val effDomain = activeSaved?.domain?.ifEmpty { tunnelDomainInput.text.toString().trim() } ?: tunnelDomainInput.text.toString().trim()
            val scanProfile = RamerConfigEngine.buildNativeTunnelProfile(
                mode = "dns",
                regime = "direct",
                endpoint = activeRes.firstOrNull() ?: "178.22.122.100",
                sni = "cloudflare-dns.com",
                sharedSecret = effDomain,
                fragmentSize = 5,
                maxQps = qpsPerResolver,
                resolvers = customSeedList,
                domesticSplit = chkDomesticSplit.isChecked,
                enforceE2E = true,
                antiAmp = true,
                dnsEngine = activeSaved?.engine ?: dnsEngine,
                dnsDomain = effDomain,
                dnsPubKey = activeSaved?.pubKey ?: dnsPubKeyInput.text.toString().trim(),
                dnsTransport = activeSaved?.transport ?: dnsTransport,
                dnsTcpMode = activeSaved?.tcpMode ?: dnsTcpMode,
                dnsRecordType = activeSaved?.recordType ?: dnsRecordType,
                dnsCountry = activeSaved?.discoveryCountry ?: dnsCountry,
                dnsDiscoveryList = dnsDiscoveryList,
                dnsDiscoveryCustom = customJoin,
                dnsDiscovery = switchDnsBundledIr.isChecked,
                dnsScanLimit = scanLimit,
                dnsScanWorkers = dnsScanWorkers,
                dnsScanSource = dnsScanSource,
                connectionMode = connectionMode,
                localListenIp = proxyListenIpValue(),
                localSocksPort = proxySocksPortValue(),
                localHttpPort = proxyHttpPortValue(),
                proxyAuthUser = proxyAuthUserValue(),
                proxyAuthPass = proxyAuthPassValue()
            )
            Thread({
                val rawResp = try {
                    RamerNative.scanDnsResolvers(scanProfile)
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("error", t.message ?: "خطای بومی").toString()
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    dnsScanInFlight = false
                    uiHandler.removeCallbacks(progressPoller)
                    btnScanDnsResolvers.isEnabled = true
                    btnScanDnsResolvers.text = "🔍 شروع جست و جو"
                    btnStopDnsScan.visibility = View.GONE
                    btnStopDnsScan.isEnabled = true
                    btnStopDnsScan.text = "■ توقف"
                    try {
                        val obj = JSONObject(rawResp)
                        val arr = obj.optJSONArray("resolvers")
                        val poolCap = obj.optLong("pool_capacity", 0L)
                        if (poolCap > 0L) {
                            dnsPoolCapacityBadge.text = "استخر ${toPersianDigits(String.format(Locale.US, "%,d", poolCap))} IP"
                        }
                        if (obj.optBoolean("ok", false) && arr != null && arr.length() > 0) {
                            dnsSearchResults.clear()
                            val seen = HashSet<String>()
                            for (i in 0 until arr.length()) {
                                val item = arr.optJSONObject(i) ?: continue
                                val addr = item.optString("addr", "").trim().substringBefore(":")
                                if (addr.isNotEmpty() && seen.add(addr)) {
                                    dnsSearchResults.add(item)
                                    val rttMs = item.optLong("rtt_ms", 0L)
                                    val verified = item.optBoolean("verified", false)
                                    val tcpSupport = item.optBoolean("tcp_supported", false)
                                    val badge = buildString {
                                        if (verified) append("✓ ")
                                        append("${rttMs} ms")
                                        if (tcpSupport) append(" (TCP)")
                                    }
                                    resolverPingCache[addr] = badge
                                }
                            }
                            dnsScanProgressBar.progress = 1000
                            val tested = obj.optInt("total_tested", 0)
                            val okCnt = obj.optInt("stage1_ok", dnsSearchResults.size)
                            val verCnt = obj.optInt("verified_count", 0)
                            val stopped = obj.optBoolean("stopped", false)
                            val stopNote = if (stopped) " (متوقف‌شده توسط کاربر)" else ""
                            dnsScanStatusText.text = if (verCnt > 0) {
                                "✓ از ${toPersianDigits(tested)} IP$stopNote: ${toPersianDigits(okCnt)} ریزالور سالم · ${toPersianDigits(verCnt)} تأییدشده با دامنه"
                            } else {
                                "✓ از ${toPersianDigits(tested)} IP$stopNote: ${toPersianDigits(okCnt)} ریزالور سالم پیدا شد."
                            }
                            dnsScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                            renderDnsSearchResults()
                            showInAppBanner("جستجو تمام شد: ${toPersianDigits(okCnt)} ریزالور سالم آماده انتخاب یا کپی است.")
                        } else {
                            dnsScanProgressBar.visibility = View.GONE
                            dnsScanStatusText.text = obj.optString("error", "ریزالور پاسخگویی یافت نشد.")
                            dnsScanStatusText.setTextColor(Color.parseColor("#F87171"))
                            renderDnsSearchResults()
                        }
                    } catch (_: Throwable) {
                        dnsScanProgressBar.visibility = View.GONE
                        dnsScanStatusText.text = "پاسخ جستجوگر قابل خواندن نبود."
                        dnsScanStatusText.setTextColor(Color.parseColor("#F87171"))
                    }
                    dnsScanStatusText.visibility = View.VISIBLE
                }
            }, "ramvpn-dns-resolver-scan").start()
        }

        btnPingDnsConfig.setOnClickListener {
            if (dnsConfigPingInFlight) return@setOnClickListener
            val domain = tunnelDomainInput.text.toString().trim()
            val effBase = dnsEngine.removeSuffix("_ssh")
            if (effBase != "doh" && domain.isEmpty()) {
                dnsConfigPingStatusText.text = "ابتدا یک سرور DNS انتخاب کنید و دامنه NS را وارد نمایید."
                dnsConfigPingStatusText.setTextColor(Color.parseColor("#F87171"))
                dnsConfigPingStatusText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            dnsConfigPingInFlight = true
            btnPingDnsConfig.isEnabled = false
            btnPingDnsConfig.text = "در حال تست پینگ و دست‌دهی کانفیگ DNS..."
            dnsConfigPingStatusText.text = "در حال ارسال کوئری ${dnsRecordType.ifEmpty { "TXT" }} روی موتور ${dnsEngine.uppercase(Locale.US)}..."
            dnsConfigPingStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
            dnsConfigPingStatusText.visibility = View.VISIBLE

            val activeRes = effectiveActiveResolvers()
            val pingProfile = RamerConfigEngine.buildNativeTunnelProfile(
                mode = "dns",
                regime = "direct",
                endpoint = activeRes.firstOrNull() ?: "178.22.122.100",
                sni = "cloudflare-dns.com",
                sharedSecret = domain.ifEmpty { "ramer-dns-key" },
                fragmentSize = 5,
                maxQps = qpsPerResolver,
                resolvers = activeRes,
                domesticSplit = chkDomesticSplit.isChecked,
                enforceE2E = true,
                antiAmp = true,
                dnsEngine = dnsEngine,
                dnsDomain = domain,
                dnsPubKey = dnsPubKeyInput.text.toString().trim(),
                dnsDoHUrl = dnsDohUrlInput.text.toString().trim(),
                dnsTransport = if (effBase == "doh") "doh" else dnsTransport,
                dnsTcpMode = dnsTcpMode,
                dnsRecordType = dnsRecordType,
                dnsPayloadSize = optFieldInt(dnsPayloadSizeInput),
                dnsMaxQname = optFieldInt(dnsMaxQnameInput),
                dnsMaxLabels = optFieldInt(dnsMaxLabelsInput),
                dnsClientIdSize = optFieldInt(dnsClientIdSizeInput),
                dnsRps = optFieldInt(dnsRpsInput),
                dnsIdleTimeoutSec = optFieldInt(dnsIdleTimeoutInput),
                dnsKeepaliveSec = optFieldInt(dnsKeepaliveInput),
                dnsUdpTimeoutMs = optFieldInt(dnsUdpTimeoutInput),
                dnsMaxAnswer = optFieldInt(dnsMaxAnswerInput),
                dnsSafeQname = optFieldInt(dnsSafeQnameInput),
                dnsCountry = dnsCountry,
                dnsDiscoveryList = dnsDiscoveryList,
                dnsResolverMode = dnsResolverMode,
                dnsDnsttCompat = effBase == "dnstt" || effBase == "sayedns",
                dnsDiscovery = switchDnsBundledIr.isChecked,
                dnsSocksUser = dnsSocksUserInput.text.toString().trim(),
                dnsSocksPass = dnsSocksPassInput.text.toString(),
                dnsSshEnabled = switchDnsSshEnabled.isChecked && effBase != "doh",
                dnsSshHost = dnsSshHostInput.text.toString().trim(),
                dnsSshPort = dnsSshPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 22,
                dnsSshUser = dnsSshUserInput.text.toString().trim(),
                dnsSshPass = dnsSshPassInput.text.toString(),
                dnsSshPrivKey = dnsSshPrivKeyInput.text.toString().trim(),
                dnsSshPassphrase = dnsSshPassphraseInput.text.toString(),
                connectionMode = connectionMode,
                localListenIp = proxyListenIpValue(),
                localSocksPort = proxySocksPortValue(),
                localHttpPort = proxyHttpPortValue(),
                proxyAuthUser = proxyAuthUserValue(),
                proxyAuthPass = proxyAuthPassValue()
            )
            Thread({
                val rawResp = try {
                    RamerNative.pingDnsConfig(pingProfile)
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("error", t.message ?: "خطای بومی").toString()
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    dnsConfigPingInFlight = false
                    btnPingDnsConfig.isEnabled = true
                    btnPingDnsConfig.text = "📡 پینگ سرور فعال"
                    try {
                        val obj = JSONObject(rawResp)
                        if (obj.optBoolean("ok", false)) {
                            val rtt = obj.optLong("delay_ms", 0L)
                            val eng = obj.optString("engine", dnsEngine).uppercase(Locale.US)
                            val resIp = obj.optString("resolver", activeRes.firstOrNull() ?: "")
                            val verCnt = obj.optInt("verified_count", 1)
                            dnsConfigPingStatusText.text = "✓ پینگ کانفیگ DNS موفق: ${rtt} ms · هسته $eng · ریزالور $resIp ($verCnt تأیید)"
                            dnsConfigPingStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                            if (resIp.isNotEmpty() && rtt > 0L) {
                                resolverPingCache[resIp.substringBefore(":")] = "✓ ${rtt} ms"
                                refreshDnsConfigSection()
                            }
                        } else {
                            dnsConfigPingStatusText.text = "✕ تست پینگ کانفیگ ناموفق: ${obj.optString("error", "پاسخی دریافت نشد")}"
                            dnsConfigPingStatusText.setTextColor(Color.parseColor("#F87171"))
                        }
                    } catch (_: Throwable) {
                        dnsConfigPingStatusText.text = "پاسخ تست پینگ کانفیگ قابل خواندن نبود."
                        dnsConfigPingStatusText.setTextColor(Color.parseColor("#F87171"))
                    }
                    dnsConfigPingStatusText.visibility = View.VISIBLE
                }
            }, "ramvpn-dns-config-ping").start()
        }

        qpsSeekBar.max = 9
        qpsSeekBar.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                qpsPerResolver = (progress + 1).coerceIn(1, 10)
                qpsLabelText.text = "نرخ درخواست روی هر ریزالور: $qpsPerResolver QPS"
                val audit = RamerConfigEngine.evaluateSafetyGuardrails(
                    SafetyGuardrailsState(
                        domesticSplitTunnel = chkDomesticSplit.isChecked,
                        enforceE2eEncryption = true,
                        killSwitch = chkKillSwitch.isChecked,
                        adBlocker = chkAdBlocker.isChecked,
                        dnsLeakProtection = chkKillSwitch.isChecked
                    ),
                    qpsPerResolver,
                    effectiveActiveResolvers().size
                )
                safetyScoreText.text = "ایمنی: ${audit.passedCount} از ${audit.totalChecks}"
                batteryImpactText.text = "باتری: ${audit.batteryImpactLabel}"
            }

            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {
                saveDnsState()
            }
        })

        btnAddResolver.setOnClickListener {
            val rawRes = newResolverInput.text.toString().trim()
            val validIpOrCidr = Regex("""^(\d{1,3}\.){3}\d{1,3}(/\d{1,2}|:\d{1,5})?$""").matches(rawRes)
            if (!validIpOrCidr) {
                resolverErrorText.text = "لطفاً یک IPv4 یا رنج CIDR معتبر وارد کنید (مثلاً 178.22.122.100 یا 178.22.122.0/24)."
                resolverErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            if (resolversList.contains(rawRes)) {
                resolverErrorText.text = "این ریزالور قبلاً اضافه شده است."
                resolverErrorText.visibility = View.VISIBLE
                return@setOnClickListener
            }
            resolverErrorText.visibility = View.GONE
            resolversList.add(0, rawRes)
            if (activeResolversList.size < maxSelectedResolvers) {
                activeResolversList.add(rawRes)
            }
            newResolverInput.setText("")
            saveDnsState()
            refreshDnsConfigSection()
            updateProtocolUI()
            showInAppBanner("ریزالور $rawRes به این سرور اضافه شد.")
        }

        btnApplyDns.setOnClickListener {
            saveDnsState()
            confirmApplyWhileConnected(
                detail = "برای اعمال تونل کامل DNS باید اتصال دوباره برقرار شود.",
                onConfirmApply = {
                    selectedProtocol = "dns"
                    currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("dns", currentRegime)
                    saveSelectionPrefs()
                    updateProtocolUI()
                    updateRegimeUI()
                    switchMainTab(0)
                    if (connectionState == "disconnected") {
                        showInAppBanner("تونل کامل DNS انتخاب شد؛ برای شروع دکمه اتصال را بزنید.")
                    }
                }
            )
        }

        btnDnsServersListMenu.setOnClickListener {
            val opts = listOf(
                "sort-name" to "🔤 مرتب‌سازی سرورها بر اساس نام",
                "sort-resolvers" to "⚡ مرتب‌سازی بر اساس بیشترین ریزالور",
                "dedupe" to "✨ حذف سرورهای تکراری",
                "export-all" to "📋 کپی لینک تمام سرورهای DNS",
                "clear-all" to "🗑 پاک‌سازی کل لیست سرورهای DNS"
            )
            showOptionPickerDialog(
                title = "شخصی‌سازی سرورهای DNS ذخیره‌شده",
                options = opts,
                selectedKey = "",
                searchable = false
            ) { _, key ->
                when (key) {
                    "sort-name" -> {
                        if (savedDnsProfiles.isEmpty()) {
                            showInAppBanner("لیست سرورهای DNS خالی است.", isError = true)
                            return@showOptionPickerDialog
                        }
                        savedDnsProfiles.sortBy { it.name.lowercase(Locale.US) }
                        saveDnsState()
                        refreshDnsConfigSection()
                        showInAppBanner("✓ سرورهای DNS بر اساس نام مرتب شدند.")
                    }
                    "sort-resolvers" -> {
                        if (savedDnsProfiles.isEmpty()) {
                            showInAppBanner("لیست سرورهای DNS خالی است.", isError = true)
                            return@showOptionPickerDialog
                        }
                        savedDnsProfiles.sortWith(
                            compareByDescending<DnsTunnelProfile> { it.activeResolvers.size }
                                .thenByDescending { it.resolvers.size }
                        )
                        saveDnsState()
                        refreshDnsConfigSection()
                        showInAppBanner("✓ سرورهای DNS بر اساس بیشترین ریزالور مرتب شدند.")
                    }
                    "dedupe" -> {
                        val before = savedDnsProfiles.size
                        val seen = HashSet<String>()
                        val unique = savedDnsProfiles.filter { p ->
                            val k = "${p.domain.lowercase(Locale.US)}|${p.engine.lowercase(Locale.US)}|${p.pubKey}"
                            seen.add(k)
                        }
                        savedDnsProfiles.clear()
                        savedDnsProfiles.addAll(unique)
                        saveDnsState()
                        refreshDnsConfigSection()
                        showInAppBanner("✓ ${toPersianDigits(before - savedDnsProfiles.size)} سرور تکراری حذف شد.")
                    }
                    "export-all" -> {
                        if (savedDnsProfiles.isEmpty()) {
                            showInAppBanner("سروری برای خروجی گرفتن وجود ندارد.", isError = true)
                            return@showOptionPickerDialog
                        }
                        val uris = savedDnsProfiles.joinToString("\n") { p -> RamerConfigEngine.buildDnsShareUri(p) }
                        copyToClipboard("DNS Tunnel Profiles", uris)
                    }
                    "clear-all" -> {
                        savedDnsProfiles.clear()
                        selectedDnsProfileId = ""
                        saveDnsState()
                        refreshDnsConfigSection()
                        updateProtocolUI()
                        showInAppBanner("کل لیست سرورهای DNS پاک شد.")
                    }
                }
            }
        }

        btnDnsSearchMenu.setOnClickListener {
            openDnsSearchCustomizationDialog()
        }
    }

    private fun openDnsServerSettingsModal(prof: DnsTunnelProfile, isNew: Boolean = false) {
        editingDnsProfileId = prof.id
        selectedDnsProfileId = prof.id
        applyDnsProfileToForm(prof)
        dnsServerSettingsModalTitle.text = if (isNew) {
            "⚙️ ساخت سرور جدید DNS (${prof.name})"
        } else {
            "⚙️ تنظیمات سرور: ${prof.name}"
        }
        dnsServerSettingsModalSubtitle.text = "تغییر موتور، دامنه، پارامترهای SlipNet/SSH و مدیریت ریزالورهای این سرور"
        refreshDnsConfigSection()
        dnsServerSettingsOverlay.animate().cancel()
        dnsServerSettingsOverlay.visibility = View.VISIBLE
        dnsServerSettingsOverlay.alpha = 0f
        dnsServerSettingsOverlay.translationY = 28f
        dnsServerSettingsOverlay.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(240L)
            .setInterpolator(DecelerateInterpolator(1.6f))
            .withLayer()
            .start()
    }

    private fun closeDnsServerSettingsModal() {
        editingDnsProfileId = ""
        if (::dnsServerSettingsOverlay.isInitialized && dnsServerSettingsOverlay.visibility == View.VISIBLE) {
            dnsServerSettingsOverlay.animate().cancel()
            dnsServerSettingsOverlay.animate()
                .alpha(0f)
                .translationY(24f)
                .setDuration(180L)
                .withEndAction {
                    if (!isFinishing && !isDestroyed) {
                        dnsServerSettingsOverlay.visibility = View.GONE
                        dnsServerSettingsOverlay.alpha = 1f
                        dnsServerSettingsOverlay.translationY = 0f
                    }
                }
                .start()
        }
    }

    private fun applyDnsProfileToForm(p: DnsTunnelProfile) {
        isSyncingDnsFields = true
        try {
            dnsEngine = p.engine
            dnsTransport = p.transport.ifEmpty { "udp" }
            dnsRecordType = p.recordType
            dnsTcpMode = p.tcpMode.ifEmpty { "auto" }
            dnsCountry = p.discoveryCountry.ifEmpty { "IR" }
            dnsResolverMode = p.resolverMode.ifEmpty { "roundrobin" }
            dnsDiscoveryList = p.discoveryList.ifEmpty { "soar" }
            maxSelectedResolvers = p.maxSelectedResolvers.coerceIn(1, 12)
            qpsPerResolver = p.qpsPerResolver.coerceIn(1, 10)
            qpsSeekBar.progress = qpsPerResolver - 1
            qpsLabelText.text = "نرخ درخواست روی هر ریزالور: $qpsPerResolver QPS"
            dnsProfileNameInput.setText(p.name)
            tunnelDomainInput.setText(p.domain)
            dnsPubKeyInput.setText(p.pubKey)
            dnsDohUrlInput.setText(p.dohUrl.ifEmpty { "https://1.1.1.1/dns-query" })
            switchDnsTcpMode.isChecked = dnsTcpMode != "off"
            switchDnsBundledIr.isChecked = p.discoveryEnabled
            dnsMaxQnameInput.setText(if (p.maxQnameLen > 0) p.maxQnameLen.toString() else "")
            dnsMaxLabelsInput.setText(if (p.maxNumLabels > 0) p.maxNumLabels.toString() else "")
            dnsClientIdSizeInput.setText(if (p.clientIdSize > 0) p.clientIdSize.toString() else "")
            dnsRpsInput.setText(if (p.rps > 0) p.rps.toString() else "")
            dnsIdleTimeoutInput.setText(if (p.idleTimeoutSec > 0) p.idleTimeoutSec.toString() else "")
            dnsKeepaliveInput.setText(if (p.keepaliveSec > 0) p.keepaliveSec.toString() else "")
            dnsUdpTimeoutInput.setText(if (p.udpTimeoutMs > 0) p.udpTimeoutMs.toString() else "")
            dnsPayloadSizeInput.setText(if (p.dnsPayloadSize > 0) p.dnsPayloadSize.toString() else "")
            dnsMaxAnswerInput.setText(if (p.maxAnswer > 0) p.maxAnswer.toString() else "")
            dnsSafeQnameInput.setText(if (p.safeQname > 0) p.safeQname.toString() else "")
            dnsSocksUserInput.setText(p.socksUser)
            dnsSocksPassInput.setText(p.socksPass)
            switchDnsSshEnabled.isChecked = p.sshEnabled || p.engine.endsWith("_ssh")
            dnsSshHostInput.setText(p.sshHost.ifEmpty { "127.0.0.1" })
            dnsSshPortInput.setText((if (p.sshPort > 0) p.sshPort else 22).toString())
            dnsSshUserInput.setText(p.sshUser)
            dnsSshPassInput.setText(p.sshPass)
            dnsSshPrivKeyInput.setText(p.sshPrivKey)
            dnsSshPassphraseInput.setText(p.sshPassphrase)
            if (p.sshEnabled || p.engine.endsWith("_ssh")) {
                dnsSshSectionOpen = true
                animateCollapsibleSection(dnsSshBox, true)
                btnToggleDnsSsh.text = "بستن تنظیمات SSH روی DNS ▴"
            }
            if (p.resolvers.isNotEmpty()) {
                resolversList.clear()
                resolversList.addAll(p.resolvers.distinct())
            }
            activeResolversList.clear()
            val profAct = p.activeResolvers.filter { it in resolversList }.take(maxSelectedResolvers)
            if (profAct.isNotEmpty()) {
                activeResolversList.addAll(profAct)
            } else {
                activeResolversList.addAll(resolversList.take(maxSelectedResolvers))
            }
        } finally {
            isSyncingDnsFields = false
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
        langFaBtn.setOnClickListener { applyAppLanguage(AppI18n.LANG_FA, persist = true, showToast = true) }
        langEnBtn.setOnClickListener { applyAppLanguage(AppI18n.LANG_EN, persist = true, showToast = true) }
        langRuBtn.setOnClickListener { applyAppLanguage(AppI18n.LANG_RU, persist = true, showToast = true) }
        langZhBtn.setOnClickListener { applyAppLanguage(AppI18n.LANG_ZH, persist = true, showToast = true) }

        val setConnectionMode = { nextMode: String ->
            if (connectionMode != nextMode) {
                confirmApplyWhileConnected(
                    detail = AppI18n.settingsConfirmRestartDetail(currentLang, if (nextMode == "proxy") "mode_proxy" else "mode_vpn"),
                    onConfirmApply = {
                        connectionMode = nextMode
                        saveSelectionPrefs()
                        updateProxyModeUI()
                        updateProtocolUI()
                    }
                )
            }
        }
        btnConnModeVpn.setOnClickListener { setConnectionMode("vpn") }
        btnConnModeProxy.setOnClickListener { setConnectionMode("proxy") }

        val proxyFieldWatcher = simpleWatcher {
            if (!isSyncingProxyFields) {
                saveSelectionPrefs()
                updateProxyModeUI()
            }
        }
        listOf(
            proxyListenIpInput,
            proxySocksPortInput,
            proxyHttpPortInput,
            proxyAuthUserInput,
            proxyAuthPassInput
        ).forEach { it.addTextChangedListener(proxyFieldWatcher) }

        btnCopyProxyEndpoints.setOnClickListener {
            val ip = proxyListenIpValue()
            val sp = proxySocksPortValue()
            val hp = proxyHttpPortValue()
            val u = proxyAuthUserValue()
            val p = proxyAuthPassValue()
            val auth = if (u.isNotEmpty()) "${URLEncoder.encode(u, "UTF-8")}:${URLEncoder.encode(p, "UTF-8")}@" else ""
            copyToClipboard(
                "RAM Proxy Endpoints",
                "socks5://$auth$ip:$sp\nhttp://$auth$ip:$hp"
            )
        }

        val setTimeout = { sec: Int ->
            if (connectTimeoutSec != sec) {
                confirmApplyWhileConnected(
                    detail = AppI18n.settingsConfirmRestartDetail(currentLang, "timeout"),
                    onConfirmApply = {
                        connectTimeoutSec = sec
                        saveSelectionPrefs()
                        updateTimeoutUI()
                    }
                )
            }
        }
        timeout30Btn.setOnClickListener { setTimeout(30) }
        timeout60Btn.setOnClickListener { setTimeout(60) }
        timeout90Btn.setOnClickListener { setTimeout(90) }
        timeout120Btn.setOnClickListener { setTimeout(120) }
        timeout300Btn.setOnClickListener { setTimeout(300) }

        val pickSplitMode = { mode: String ->
            if ((mode == "include" || mode == "exclude") && splitTunnelPackages.isEmpty()) {
                showSplitTunnelAppsPickerDialog(targetModeOverride = mode)
            } else if (splitTunnelMode != mode) {
                confirmApplyWhileConnected(
                    detail = AppI18n.settingsConfirmRestartDetail(currentLang, "split"),
                    onConfirmApply = {
                        splitTunnelMode = mode
                        saveSelectionPrefs()
                        updateSplitTunnelUI()
                    }
                )
            }
        }
        splitModeAllBtn.setOnClickListener { pickSplitMode("all") }
        splitModeIncludeBtn.setOnClickListener { pickSplitMode("include") }
        splitModeExcludeBtn.setOnClickListener { pickSplitMode("exclude") }
        btnSelectSplitApps.setOnClickListener {
            showSplitTunnelAppsPickerDialog()
        }

        fun bindRestartableCheckBox(cb: CheckBox, detail: String, onCommitted: () -> Unit = {}) {
            cb.setOnCheckedChangeListener { _, isChecked ->
                if (suppressSettingChangePrompt) return@setOnCheckedChangeListener
                confirmApplyWhileConnected(
                    detail = detail,
                    onConfirmApply = {
                        saveSelectionPrefs()
                        onCommitted()
                    },
                    onCancelRevert = {
                        suppressSettingChangePrompt = true
                        cb.isChecked = !isChecked
                        suppressSettingChangePrompt = false
                    }
                )
            }
        }

        bindRestartableCheckBox(
            chkV2rayFragment,
            "برای تغییر تنظیم تقطیع TLS Hello در V2Ray باید اتصال دوباره برقرار شود."
        )
        bindRestartableCheckBox(
            chkWarpJunk,
            "برای تغییر تنظیم پکت گمراه‌کننده UDP در Aether باید اتصال دوباره برقرار شود."
        )
        bindRestartableCheckBox(
            chkDomesticSplit,
            "برای تغییر وضعیت دور زدن برنامه‌ها و سایت‌های ایرانی باید اتصال دوباره برقرار شود."
        ) {
            updateIranBypassBadgeUI()
            refreshDnsConfigSection()
        }
        switchNoDataWatchdog.setOnCheckedChangeListener { _, isChecked ->
            appPrefs().edit()
                .putBoolean(RamerVpnService.KEY_NO_DATA_WATCHDOG_ENABLED, isChecked)
                .apply()
        }
        bindRestartableCheckBox(
            chkKillSwitch,
            "برای تغییر وضعیت جلوگیری از نشت DNS و Kill Switch باید اتصال دوباره برقرار شود."
        ) {
            refreshDnsConfigSection()
        }
        bindRestartableCheckBox(
            chkAdBlocker,
            "برای تغییر وضعیت مسدودکننده تبلیغات باید اتصال دوباره برقرار شود."
        ) {
            refreshDnsConfigSection()
        }
        bindRestartableCheckBox(
            chkCustomDns,
            "برای تغییر وضعیت DNS دلخواه باید اتصال دوباره برقرار شود."
        ) {
            animateCollapsibleSection(customDnsBox, chkCustomDns.isChecked)
            refreshDnsConfigSection()
        }
        bindRestartableCheckBox(
            chkAiUnlock,
            "برای تغییر وضعیت فعال‌سازی هوش مصنوعی باید اتصال دوباره برقرار شود."
        ) {
            animateCollapsibleSection(aiUnlockDnsBox, chkAiUnlock.isChecked)
            refreshDnsConfigSection()
        }
        customDnsInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                appPrefs().edit().putString(KEY_CUSTOM_DNS, s?.toString()?.trim() ?: "").apply()
            }
        })
        aiUnlockDnsInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                appPrefs().edit().putString(KEY_AI_UNLOCK_DNS, s?.toString()?.trim() ?: "").apply()
            }
        })

        btnToggleRawProfile.setOnClickListener {
            rawProfileVisible = !rawProfileVisible
            if (rawProfileVisible && currentNativeProfileJson.isNotEmpty() && profileInput.text.toString() != currentNativeProfileJson) {
                profileInput.setText(currentNativeProfileJson)
            }
            animateCollapsibleSection(rawProfileBox, rawProfileVisible)
            btnToggleRawProfile.text = if (rawProfileVisible) {
                "بستن پروفایل JSON فعال ▴"
            } else {
                "مشاهده پروفایل JSON فعال (پیشرفته) ▾"
            }
        }

        btnCopyRawProfile.setOnClickListener {
            val txt = currentNativeProfileJson.ifEmpty { profileInput.text.toString() }
            copyToClipboard("RAM VPN JSON Profile", txt)
        }
    }

    private fun importMultipleV2rayConfigs(rawText: String, autoSelect: Boolean): Int {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return 0
        val extracted = RamerConfigEngine.extractMultipleProxyUris(trimmed)
        if (extracted.isEmpty()) {
            return 0
        }
        val firstCanonical = extracted.first()
        isSyncingV2rayFields = true
        try {
            proxyUriInput.setText(firstCanonical)
        } finally {
            isSyncingV2rayFields = false
        }
        updateV2rayParsedBanner(firstCanonical)
        extracted.asReversed().forEach { canonical ->
            savedV2rayUris.remove(canonical)
            savedV2rayUris.add(0, canonical)
        }
        while (savedV2rayUris.size > 100) {
            savedV2rayUris.removeAt(savedV2rayUris.lastIndex)
        }
        activeFreeRepoId = ""
        activeV2rayGroup = "manual"
        saveV2rayUrisToPrefs()
        if (autoSelect) {
            selectedProtocol = "v2ray"
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
            saveSelectionPrefs()
            updateRegimeUI()
        } else {
            saveSelectionPrefs()
        }
        renderV2raySubscriptionsUI()
        renderSavedV2rayList()
        renderFreeV2rayRepos()
        updateProtocolUI()
        val firstTag = RamerConfigEngine.parseProxyUri(firstCanonical).first?.tag ?: "V2Ray"
        val toastMsg = if (extracted.size > 1) {
            "${toPersianDigits(extracted.size)} کانفیگ به‌صورت مجزا به بخش دستی اضافه شد (اولین: «$firstTag»)."
        } else {
            "کانفیگ «$firstTag» به بخش دستی اضافه و انتخاب شد."
        }
        showInAppBanner(toastMsg)
        return extracted.size
    }

    private fun importDnsUriTextWithDecrypt(rawUri: String) {
        val clean = rawUri.trim()
        if (clean.isEmpty()) {
            dnsUriStatusText.text = "لطفاً ابتدا لینک یا فایل تنظیمات DNS را وارد کنید."
            dnsUriStatusText.setTextColor(Color.parseColor("#F87171"))
            dnsUriStatusText.visibility = View.VISIBLE
            return
        }
        fun finishImportProfile(parsed: DnsTunnelProfile) {
            applyDnsProfileToForm(parsed)
            savedDnsProfiles.removeAll { it.domain == parsed.domain && it.engine == parsed.engine && it.pubKey == parsed.pubKey }
            savedDnsProfiles.add(0, parsed)
            if (savedDnsProfiles.size > 20) savedDnsProfiles.removeAt(savedDnsProfiles.lastIndex)
            selectedDnsProfileId = parsed.id
            val pArr = JSONArray().apply { savedDnsProfiles.forEach { put(RamerConfigEngine.dnsProfileToJson(it)) } }
            val rArr = JSONArray().apply { resolversList.forEach { put(it) } }
            appPrefs().edit()
                .putString(KEY_DNS_ENGINE, dnsEngine)
                .putString(KEY_DNS_DOMAIN, tunnelDomainInput.text.toString().trim())
                .putString(KEY_DNS_PUBKEY, dnsPubKeyInput.text.toString().trim())
                .putString(KEY_DNS_RESOLVERS_LIST, rArr.toString())
                .putString(KEY_SAVED_DNS_PROFILES, pArr.toString())
                .putString(KEY_SELECTED_DNS_PROFILE_ID, selectedDnsProfileId)
                .apply()
            refreshDnsConfigSection()
            updateProtocolUI()
            val rrNote = if (parsed.recordType.isNotEmpty()) " · ${parsed.recordType}" else ""
            dnsUriStatusText.text = "✓ پروفایل «${parsed.name}» با موتور ${parsed.engine.uppercase(Locale.US)}$rrNote ذخیره و انتخاب شد."
            dnsUriStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
            dnsUriStatusText.visibility = View.VISIBLE
            dnsUriInput.setText("")
        }
        val encType = RamerConfigEngine.detectDnsEncryptedScheme(clean)
        if (encType != null) {
            val input = EditText(this).apply {
                hint = if (encType == "hex") "کلید ۶۴ کاراکتری Hex ناشر SlipNet" else "رمز عبور بسته slipnet-bundle-enc://"
                inputType = if (encType == "hex") {
                    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                } else {
                    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                }
                setPadding(24, 18, 24, 18)
            }
            AlertDialog.Builder(this)
                .setTitle(if (encType == "hex") "رمزگشایی لینک slipnet-enc://" else "باز کردن بسته slipnet-bundle-enc://")
                .setMessage(if (encType == "hex") "کلید ۶۴ کاراکتری Hex ناشر را وارد کنید:" else "رمز عبور بسته (PBKDF2-600K + AES-GCM) را وارد کنید:")
                .setView(input)
                .setPositiveButton("رمزگشایی و ورود") { _, _ ->
                    val secret = input.text.toString().trim()
                    val (parsed, err) = RamerConfigEngine.parseDnsConfigUri(clean, secret)
                    if (parsed == null || err != null) {
                        dnsUriStatusText.text = err ?: "رمزگشایی ناموفق بود."
                        dnsUriStatusText.setTextColor(Color.parseColor("#F87171"))
                        dnsUriStatusText.visibility = View.VISIBLE
                    } else {
                        finishImportProfile(parsed)
                    }
                }
                .setNegativeButton("لغو", null)
                .show()
            return
        }
        val (parsed, err) = RamerConfigEngine.parseDnsConfigUri(clean)
        if (parsed == null || err != null) {
            dnsUriStatusText.text = err ?: "لینک DNS معتبر نیست."
            dnsUriStatusText.setTextColor(Color.parseColor("#F87171"))
            dnsUriStatusText.visibility = View.VISIBLE
            return
        }
        finishImportProfile(parsed)
    }

    private fun launchFileImportPicker(target: String) {
        pendingFileImportTarget = target
        try {
            openConfigFileLauncher.launch(arrayOf("text/*", "application/json", "application/octet-stream", "*/*"))
        } catch (_: Throwable) {
            showInAppBanner("باز کردن انتخابگر فایل با خطا مواجه شد.", isError = true)
        }
    }

    private fun launchQrImportOptions(target: String) {
        pendingQrImportTarget = target
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }
        val titleTv = TextView(this).apply {
            text = "وارد کردن کد QR"
            textSize = 15f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
        }
        val subTv = TextView(this).apply {
            text = "می‌توانید تصویر QR را از گالری انتخاب کنید یا با دوربین گوشی اسکن کنید:"
            textSize = 12f
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(6)
                bottomMargin = dp(12)
            }
        }
        val dialog = AlertDialog.Builder(this).setView(card).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        val btnCamera = Button(this).apply {
            text = "📷 عکس گرفتن از QR با دوربین"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(42)).apply { bottomMargin = dp(8) }
            setOnClickListener {
                dialog.dismiss()
                try {
                    captureQrPreviewLauncher.launch(null)
                } catch (_: Throwable) {
                    showInAppBanner("باز کردن دوربین با خطا مواجه شد.", isError = true)
                }
            }
        }
        val btnGallery = Button(this).apply {
            text = "🖼️ انتخاب تصویر QR از گالری"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(42))
            setOnClickListener {
                dialog.dismiss()
                try {
                    openQrImageLauncher.launch(arrayOf("image/*"))
                } catch (_: Throwable) {
                    showInAppBanner("باز کردن گالری با خطا مواجه شد.", isError = true)
                }
            }
        }
        card.addView(titleTv)
        card.addView(subTv)
        card.addView(btnCamera)
        card.addView(btnGallery)
        dialog.show()
        dialog.window?.let { w ->
            w.setLayout((resources.displayMetrics.widthPixels * 0.88f).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    private fun handleDecodedQrBitmap(target: String, bitmap: Bitmap) {
        val text = decodeQrFromBitmap(bitmap)?.trim().orEmpty()
        if (text.isEmpty()) {
            showInAppBanner("کد QR معتبری در تصویر شناسایی نشد.", isError = true)
            return
        }
        handleImportedConfigText(target, text, "QR")
    }

    private fun handleImportedConfigText(target: String, rawText: String, sourceLabel: String) {
        val clean = rawText.trim().trimStart('\uFEFF')
        when (target) {
            "dns_resolvers" -> {
                val parsed = RamerConfigEngine.parseResolverImportText(clean, maxTotal = 4000)
                if (parsed.isEmpty()) {
                    showInAppBanner("ریزالور معتبری در $sourceLabel پیدا نشد.", isError = true)
                    return
                }
                var addedPool = 0
                parsed.asReversed().forEach { r ->
                    if (r !in dnsImportedPoolResolvers) {
                        dnsImportedPoolResolvers.add(0, r)
                        addedPool++
                    }
                }
                while (dnsImportedPoolResolvers.size > 4000) {
                    dnsImportedPoolResolvers.removeAt(dnsImportedPoolResolvers.lastIndex)
                }
                dnsSearchResults.clear()
                parsed.take(250).forEach { addr ->
                    dnsSearchResults.add(
                        JSONObject()
                            .put("addr", addr)
                            .put("rtt_ms", 0L)
                            .put("verified", false)
                            .put("tcp_supported", false)
                    )
                }
                dnsScanSource = "custom"
                btnDnsScanSourcePicker.text = "منبع: فایل / لیست سفارشی"
                val hasActiveSrv = selectedDnsProfileId.isNotEmpty() && savedDnsProfiles.any { it.id == selectedDnsProfileId }
                if (hasActiveSrv) {
                    val srvIdx = savedDnsProfiles.indexOfFirst { it.id == selectedDnsProfileId }
                    if (srvIdx >= 0) {
                        val srv = savedDnsProfiles[srvIdx]
                        val merged = (parsed.take(128) + srv.resolvers).distinct().take(256)
                        val mergedAct = srv.activeResolvers.ifEmpty { merged.take(srv.maxSelectedResolvers) }
                        savedDnsProfiles[srvIdx] = srv.copy(resolvers = merged, activeResolvers = mergedAct)
                        resolversList.clear()
                        resolversList.addAll(merged)
                        activeResolversList.clear()
                        activeResolversList.addAll(mergedAct)
                        appPrefs().edit()
                            .putString(KEY_DNS_RESOLVERS_LIST, JSONArray().apply { resolversList.forEach { put(it) } }.toString())
                            .putString(KEY_DNS_ACTIVE_RESOLVERS_LIST, JSONArray().apply { activeResolversList.forEach { put(it) } }.toString())
                            .putString(KEY_SAVED_DNS_PROFILES, JSONArray().apply { savedDnsProfiles.forEach { put(RamerConfigEngine.dnsProfileToJson(it)) } }.toString())
                            .apply()
                    }
                }
                refreshDnsConfigSection()
                updateProtocolUI()
                val summary = "✓ ${toPersianDigits(parsed.size)} ریزالور از $sourceLabel در لیست جستجو بارگذاری شد${if (hasActiveSrv) " و به سرور فعال پیوست." else " (حالت آزاد — می‌توانید اسکن یا کپی کنید)."}"
                dnsScanStatusText.text = summary
                dnsScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                dnsScanStatusText.visibility = View.VISIBLE
                showInAppBanner(summary)
            }
            "dns" -> {
                dnsUriInput.setText(clean)
                importDnsUriTextWithDecrypt(clean)
            }
            "v2ray_sub" -> {
                if (clean.startsWith("http://", ignoreCase = true) || clean.startsWith("https://", ignoreCase = true)) {
                    v2raySubUrlInput.setText(clean)
                    addOrRefreshV2raySubscription(
                        rawUrl = clean,
                        customName = v2raySubNameInput.text.toString().trim(),
                        clearInputs = true
                    )
                    return
                }
                val customTitle = v2raySubNameInput.text.toString().trim().ifEmpty { "اشتراک ($sourceLabel)" }
                val (parsedSub, err) = RamerConfigEngine.parseV2raySubscriptionBody(
                    url = "",
                    body = clean,
                    customTitle = customTitle
                )
                if (parsedSub != null && parsedSub.uris.isNotEmpty()) {
                    savedV2raySubscriptions.add(0, parsedSub)
                    if (savedV2raySubscriptions.size > 12) savedV2raySubscriptions.removeAt(savedV2raySubscriptions.lastIndex)
                    activeV2raySubId = parsedSub.id
                    activeV2rayGroup = parsedSub.id
                    saveV2raySubscriptionsToPrefs()
                    if (proxyUriInput.text.toString().trim().isEmpty()) {
                        isSyncingV2rayFields = true
                        proxyUriInput.setText(parsedSub.uris.first())
                        isSyncingV2rayFields = false
                        updateV2rayParsedBanner(parsedSub.uris.first())
                        saveV2rayUrisToPrefs()
                    }
                    v2raySubFeedbackText.text = "✓ اشتراک «${parsedSub.title}» با ${parsedSub.uris.size} نود از $sourceLabel اضافه شد."
                    v2raySubFeedbackText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                    v2raySubFeedbackText.visibility = View.VISIBLE
                    renderV2raySubscriptionsUI()
                    updateProtocolUI()
                    showInAppBanner("اشتراک با ${parsedSub.uris.size} نود از $sourceLabel اضافه شد.")
                } else {
                    val count = importMultipleV2rayConfigs(clean, autoSelect = true)
                    if (count <= 0) {
                        showInAppBanner(err ?: "محتوای $sourceLabel معتبر نیست.", isError = true)
                    }
                }
            }
            else -> {
                val count = importMultipleV2rayConfigs(clean, autoSelect = true)
                if (count <= 0) {
                    isSyncingV2rayFields = true
                    proxyUriInput.setText(clean)
                    isSyncingV2rayFields = false
                    updateV2rayParsedBanner(clean)
                    showInAppBanner("کانفیگ معتبر در $sourceLabel پیدا نشد.", isError = true)
                }
            }
        }
    }

    private fun generateQrBitmap(content: String, sizePx: Int = 640): Bitmap? {
        return try {
            val hints = mapOf(
                EncodeHintType.CHARACTER_SET to "UTF-8",
                EncodeHintType.MARGIN to 2
            )
            val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
            val w = matrix.width
            val h = matrix.height
            val pixels = IntArray(w * h)
            for (y in 0 until h) {
                val offset = y * w
                for (x in 0 until w) {
                    pixels[offset + x] = if (matrix.get(x, y)) Color.BLACK else Color.WHITE
                }
            }
            Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).apply {
                setPixels(pixels, 0, w, 0, 0, w, h)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun decodeQrFromBitmap(srcBitmap: Bitmap): String? {
        return try {
            val maxDim = 1280
            val bmp = if (srcBitmap.width > maxDim || srcBitmap.height > maxDim) {
                val ratio = minOf(maxDim.toFloat() / srcBitmap.width, maxDim.toFloat() / srcBitmap.height)
                Bitmap.createScaledBitmap(
                    srcBitmap,
                    (srcBitmap.width * ratio).toInt().coerceAtLeast(1),
                    (srcBitmap.height * ratio).toInt().coerceAtLeast(1),
                    true
                )
            } else {
                srcBitmap
            }
            val w = bmp.width
            val h = bmp.height
            val pixels = IntArray(w * h)
            bmp.getPixels(pixels, 0, w, 0, 0, w, h)
            val source = RGBLuminanceSource(w, h, pixels)
            val binaryBitmap = BinaryBitmap(HybridBinarizer(source))
            val hints = mapOf(
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.CHARACTER_SET to "UTF-8",
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)
            )
            MultiFormatReader().decode(binaryBitmap, hints)?.text
        } catch (_: Throwable) {
            null
        }
    }

    private fun showConfigShareDialog(title: String, linkText: String) {
        if (isFinishing || isDestroyed) return
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }
        val titleTv = TextView(this).apply {
            text = title
            textSize = 15f
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
        }
        val qrBmp = generateQrBitmap(linkText.take(2900), dp(220))
        val qrFrame = FrameLayout(this).apply {
            setBackgroundColor(Color.WHITE)
            setPadding(dp(10), dp(10), dp(10), dp(10))
            layoutParams = LinearLayout.LayoutParams(dp(220), dp(220)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = dp(12)
                bottomMargin = dp(12)
            }
        }
        if (qrBmp != null) {
            val qrImg = ImageView(this).apply {
                setImageBitmap(qrBmp)
                scaleType = ImageView.ScaleType.FIT_CENTER
                layoutParams = FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT)
            }
            qrFrame.addView(qrImg)
        } else {
            val errTv = TextView(this).apply {
                text = "حجم متن برای تولید QR زیاد است؛ از لینک استفاده کنید."
                textSize = 11.5f
                gravity = Gravity.CENTER
                setTextColor(Color.DKGRAY)
            }
            qrFrame.addView(errTv)
        }
        val linkBox = TextView(this).apply {
            text = linkText
            textSize = 11f
            maxLines = 5
            ellipsize = TextUtils.TruncateAt.END
            setTextColor(Color.parseColor(if (isDayTheme) "#1E293B" else "#CBD5E1"))
            setBackgroundResource(if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            setTextIsSelectable(true)
        }
        val dialog = AlertDialog.Builder(this).setView(card).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(12)
            }
        }
        val btnCopy = Button(this).apply {
            text = "کپی لینک کانفیگ"
            textSize = 12f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, dp(40), 1.3f).apply { marginEnd = dp(6) }
            setOnClickListener {
                copyToClipboard(title, linkText)
            }
        }
        val btnClose = Button(this).apply {
            text = "بستن"
            textSize = 12f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(idleTileTextHex()))
            layoutParams = LinearLayout.LayoutParams(0, dp(40), 0.7f)
            setOnClickListener { dialog.dismiss() }
        }
        btnRow.addView(btnCopy)
        btnRow.addView(btnClose)
        card.addView(titleTv)
        card.addView(qrFrame)
        card.addView(linkBox)
        card.addView(btnRow)
        dialog.show()
        dialog.window?.let { w ->
            w.setLayout((resources.displayMetrics.widthPixels * 0.90f).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    private fun showTelegramChannelDialog() {
        if (isFinishing || isDestroyed) return
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(20), dp(18), dp(20), dp(16))
        }
        val titleTv = TextView(this).apply {
            text = "کانال‌های رسمی RAM VPN"
            textSize = 16f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
        }
        val descTv = TextView(this).apply {
            text = "برای دریافت آخرین نسخه‌ها، اطلاعیه‌های اختلال اینترنت و کانفیگ‌ها ما را در تلگرام و ایکس (توییتر) دنبال کنید:"
            textSize = 12f
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(6)
                bottomMargin = dp(12)
            }
        }
        val dialog = AlertDialog.Builder(this).setView(card).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)

        fun buildChannelSection(label: String, url: String, openLabel: String, copyTitle: String, accentBg: Int, accentHex: String): LinearLayout {
            val sec = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundResource(if (isDayTheme) R.drawable.bg_section_glass_day else R.drawable.bg_section_glass)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = dp(10)
                }
            }
            val headTv = TextView(this).apply {
                text = label
                textSize = 13f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
            }
            val urlBox = TextView(this).apply {
                text = url
                textSize = 12f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(Color.parseColor(accentHex))
                setBackgroundResource(if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input)
                setPadding(dp(10), dp(8), dp(10), dp(8))
                setTextIsSelectable(true)
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = dp(6)
                    bottomMargin = dp(8)
                }
            }
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            }
            val btnOpen = Button(this).apply {
                text = openLabel
                textSize = 11.5f
                isAllCaps = false
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(accentBg)
                setTextColor(Color.WHITE)
                layoutParams = LinearLayout.LayoutParams(0, dp(38), 1.2f).apply { marginEnd = dp(6) }
                setOnClickListener {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                    } catch (_: Throwable) {
                        copyToClipboard(copyTitle, url)
                    }
                }
            }
            val btnCopy = Button(this).apply {
                text = "کپی"
                textSize = 11.5f
                isAllCaps = false
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(idleTileTextHex()))
                layoutParams = LinearLayout.LayoutParams(0, dp(38), 0.7f).apply { marginEnd = dp(6) }
                setOnClickListener { copyToClipboard(copyTitle, url) }
            }
            val btnQr = Button(this).apply {
                text = "QR"
                textSize = 11.5f
                isAllCaps = false
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (isDayTheme) "#4F46E5" else "#A5B4FC"))
                layoutParams = LinearLayout.LayoutParams(dp(48), dp(38))
                setOnClickListener { showConfigShareDialog(copyTitle, url) }
            }
            row.addView(btnOpen)
            row.addView(btnCopy)
            row.addView(btnQr)
            sec.addView(headTv)
            sec.addView(urlBox)
            sec.addView(row)
            return sec
        }

        val tgSec = buildChannelSection(
            label = "✈️ کانال تلگرام رسمی",
            url = TELEGRAM_CHANNEL_URL,
            openLabel = "باز کردن در تلگرام",
            copyTitle = "Telegram Channel",
            accentBg = R.drawable.bg_btn_tile_active_sky,
            accentHex = if (isDayTheme) "#0284C7" else "#38BDF8"
        )
        val xSec = buildChannelSection(
            label = "𝕏 چنل X (توییتر سابق)",
            url = X_CHANNEL_URL,
            openLabel = "باز کردن در X",
            copyTitle = "X (Twitter) Channel",
            accentBg = R.drawable.bg_btn_tile_active_indigo,
            accentHex = if (isDayTheme) "#4F46E5" else "#A5B4FC"
        )
        val btnClose = Button(this).apply {
            text = "بستن"
            textSize = 12f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(idleTileTextHex()))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(40))
            setOnClickListener { dialog.dismiss() }
        }
        card.addView(titleTv)
        card.addView(descTv)
        card.addView(tgSec)
        card.addView(xSec)
        card.addView(btnClose)
        dialog.show()
        dialog.window?.let { w ->
            w.setLayout((resources.displayMetrics.widthPixels * 0.92f).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    private fun showTronDonateDialog() {
        if (isFinishing || isDestroyed) return
        val addr = RamerConfigEngine.TRON_DONATE_ADDRESS
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(20), dp(18), dp(20), dp(16))
        }
        val titleTv = TextView(this).apply {
            text = "حمایت مالی از پروژه (شبکه ترون TRX / TRC20)"
            textSize = 15f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
        }
        val descTv = TextView(this).apply {
            text = "با حمایت مالی به توسعه و پایداری رایگان RAM VPN کمک می‌کنید:"
            textSize = 12f
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(6)
            }
        }
        val qrBmp = generateQrBitmap(addr, dp(200))
        val qrFrame = FrameLayout(this).apply {
            setBackgroundColor(Color.WHITE)
            setPadding(dp(10), dp(10), dp(10), dp(10))
            layoutParams = LinearLayout.LayoutParams(dp(200), dp(200)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = dp(10)
                bottomMargin = dp(10)
            }
        }
        if (qrBmp != null) {
            qrFrame.addView(ImageView(this).apply {
                setImageBitmap(qrBmp)
                scaleType = ImageView.ScaleType.FIT_CENTER
                layoutParams = FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT)
            })
        }
        val addrBox = TextView(this).apply {
            text = addr
            textSize = 12f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#047857" else "#34D399"))
            setBackgroundResource(if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setTextIsSelectable(true)
        }
        val dialog = AlertDialog.Builder(this).setView(card).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(12)
            }
        }
        val btnCopy = Button(this).apply {
            text = "کپی آدرس ولت ترون"
            textSize = 12f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1.3f).apply { marginEnd = dp(6) }
            setOnClickListener { copyToClipboard("TRON Wallet", addr) }
        }
        val btnClose = Button(this).apply {
            text = "بستن"
            textSize = 12f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(idleTileTextHex()))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 0.7f)
            setOnClickListener { dialog.dismiss() }
        }
        btnRow.addView(btnCopy)
        btnRow.addView(btnClose)
        card.addView(titleTv)
        card.addView(descTv)
        card.addView(qrFrame)
        card.addView(addrBox)
        card.addView(btnRow)
        dialog.show()
        dialog.window?.let { w ->
            w.setLayout((resources.displayMetrics.widthPixels * 0.90f).toInt(), ViewGroup.LayoutParams.WRAP_CONTENT)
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
            showInAppBanner("کلیپ‌بورد خالی است.", isError = true)
            return
        }
        val addedCount = importMultipleV2rayConfigs(clipText, autoSelect = autoSelect)
        if (addedCount <= 0) {
            proxyUriInput.setText(clipText)
            updateV2rayParsedBanner(clipText)
            val (_, err) = RamerConfigEngine.parseProxyUri(clipText)
            v2rayManualEditorOpen = true
            animateCollapsibleSection(v2rayManualEditorBox, true)
            btnToggleV2rayManualEditor.text = "+ اضافه کردن دستی"
            saveV2rayUrisToPrefs()
            showInAppBanner(err ?: "ساختار لینک یا JSON معتبر نیست.", isError = true)
            if (autoSelect) {
                activeFreeRepoId = ""
                selectedProtocol = "v2ray"
                currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                saveSelectionPrefs()
                updateRegimeUI()
            }
            updateProtocolUI()
        }
    }

    private fun populateV2rayAdvancedFields(p: ParsedProxy?) {
        if (isSyncingV2rayFields) return
        isSyncingV2rayFields = true
        try {
            v2rayAdvRemarksInput.setText(p?.tag ?: "")
            v2rayAdvAddressInput.setText(p?.host ?: "")
            v2rayAdvPortInput.setText(if (p != null && p.port > 0) p.port.toString() else "")
            v2rayAdvIdInput.setText(p?.idOrPassword ?: "")
            v2rayAdvEncryptionInput.setText(p?.encryption ?: "")
            v2rayAdvFlowInput.setText(p?.flow ?: "")
            v2rayAdvNetworkInput.setText(p?.network ?: "")
            v2rayAdvXhttpModeInput.setText(p?.mode ?: "")
            val isGrpc = p?.network?.equals("grpc", ignoreCase = true) == true
            v2rayAdvHttpHostInput.setText(if (isGrpc) p?.authority.orEmpty() else p?.wsHost.orEmpty())
            v2rayAdvXhttpPathInput.setText(if (isGrpc) p?.serviceName.orEmpty() else p?.path.orEmpty())
            v2rayAdvXhttpExtraInput.setText(p?.extra ?: "")
            v2rayAdvFinalMaskInput.setText(p?.finalMask ?: "")
            v2rayAdvDialModeInput.setText(p?.dialMode ?: "")
            v2rayAdvTargetStrategyInput.setText(p?.targetStrategy ?: "")
            chkV2rayBrowserDialer.isChecked = p?.browserDialer == true
            v2rayAdvSecurityInput.setText(p?.security ?: "")
            v2rayAdvSniInput.setText(p?.sni ?: "")
            v2rayAdvAlpnInput.setText(p?.alpn ?: "")
            v2rayAdvFpInput.setText(p?.fp ?: "")
            v2rayAdvPcsInput.setText(p?.pcs ?: "")
            v2rayAdvVcnInput.setText(p?.vcn ?: "")
            v2rayAdvEchInput.setText(p?.ech ?: "")
            v2rayAdvEchForceQueryInput.setText(p?.echForceQuery ?: "")
            v2rayAdvCurveInput.setText(p?.curve ?: "")
            v2rayAdvPbkInput.setText(p?.pbk ?: "")
            v2rayAdvSidInput.setText(p?.sid ?: "")
            v2rayAdvSpxInput.setText(p?.spx ?: "")
            v2rayAdvPqvInput.setText(p?.pqv ?: "")
        } finally {
            isSyncingV2rayFields = false
        }
    }

    private fun cachedParseProxyUri(uri: String): ParsedProxy? {
        val clean = uri.trim()
        if (clean.isEmpty()) return null
        if (v2rayParsedCache.size > 600) v2rayParsedCache.clear()
        return v2rayParsedCache.getOrPut(clean) {
            RamerConfigEngine.parseProxyUri(clean).first
        }
    }

    private fun styleV2rayPingButton(pingBtn: Button, delayStr: String?) {
        pingBtn.text = delayStr ?: "پینگ"
        val pingColor = when {
            delayStr == null || delayStr == "..." -> if (isDayTheme) "#0284C7" else "#38BDF8"
            delayStr.endsWith("ms") -> if (isDayTheme) "#059669" else "#34D399"
            else -> "#EF4444"
        }
        pingBtn.setTextColor(Color.parseColor(pingColor))
    }

    private fun updateV2raySinglePingBadge(uriStr: String, delayStr: String) {
        v2rayDelayCache[uriStr] = delayStr
        v2rayManualNodeHolders.forEach { h ->
            if (h.uri == uriStr) styleV2rayPingButton(h.pingBtn, delayStr)
        }
        v2raySubNodeHolders.forEach { h ->
            if (h.uri == uriStr) styleV2rayPingButton(h.pingBtn, delayStr)
        }
    }

    private fun refreshV2raySelectionHoldersOnly() {
        val rowBg = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
        val currentRawUri = proxyUriInput.text.toString().trim()
        fun applyList(holders: List<V2rayNodeRowHolder>) {
            holders.forEach { h ->
                val isSelected = activeFreeRepoId.isEmpty() && currentRawUri == h.uri
                h.row.setBackgroundResource(if (isSelected) rowBgSelected else rowBg)
                val p = h.parsed
                h.tv.text = if (p != null) {
                    val cleanTag = RamerConfigEngine.stripFlagEmojis(p.tag).ifEmpty { p.tag }
                    "${if (isSelected) "✓ " else ""}$cleanTag  (${p.scheme.uppercase(Locale.US)} · ${p.network}/${p.security})"
                } else {
                    "${if (isSelected) "✓ " else ""}${RamerConfigEngine.stripFlagEmojis(h.uri.take(40)).ifEmpty { h.uri.take(40) }}"
                }
            }
        }
        applyList(v2rayManualNodeHolders)
        applyList(v2raySubNodeHolders)
    }

    private fun refreshFreeRepoSelectionHoldersOnly() {
        val rowBg = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
        val okColor = if (isDayTheme) "#059669" else "#34D399"
        val infoColor = if (isDayTheme) "#0369A1" else "#38BDF8"
        val d = resources.displayMetrics.density
        freeRepoRowHolders.forEach { h ->
            val isSelected = selectedProtocol == "v2ray" && activeFreeRepoId == h.repoId
            val isRecommended = h.repoId == "homayoun" || h.repoId == "anonymous"
            h.card.setBackgroundResource(if (isSelected) rowBgSelected else rowBg)
            h.titleTv.text = "${if (isSelected) "✓ " else ""}${h.title}"
            if (isRecommended) {
                h.badgeTv.text = if (isSelected) {
                    "✓ انتخاب‌شده · ★ پیشنهادی"
                } else if (h.repoId == "homayoun") {
                    "★ پیشنهادی ویژه"
                } else {
                    "★ پیشنهادی"
                }
                h.badgeTv.textSize = 11.5f
                h.badgeTv.setBackgroundResource(if (isSelected) R.drawable.bg_btn_tile_active_indigo else R.drawable.bg_btn_tile_active_teal)
                h.badgeTv.setTextColor(Color.WHITE)
                h.badgeTv.setPadding((10 * d).toInt(), (4 * d).toInt(), (10 * d).toInt(), (4 * d).toInt())
            } else {
                h.badgeTv.background = null
                h.badgeTv.setPadding(0, 0, 0, 0)
                h.badgeTv.textSize = 10.5f
                h.badgeTv.text = if (isSelected) "انتخاب‌شده" else "انتخاب مخزن"
                h.badgeTv.setTextColor(Color.parseColor(if (isSelected) okColor else infoColor))
            }
        }
    }

    private fun updateV2rayParsedBanner(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            parsedSummaryText.text = "لینک کانفیگ را وارد کنید تا مشخصات خودکار بررسی شود."
            parsedSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            if (v2rayAdvancedFieldsOpen) populateV2rayAdvancedFields(null)
            return
        }
        val parsed = cachedParseProxyUri(trimmed)
        if (parsed == null) {
            val (_, err) = RamerConfigEngine.parseProxyUri(trimmed)
            parsedSummaryText.text = err ?: "ساختار لینک معتبر نیست"
            parsedSummaryText.setTextColor(Color.parseColor("#EF4444"))
            return
        }
        val proto = parsed.scheme.uppercase(Locale.US)
        val sec = parsed.security.uppercase(Locale.US)
        val net = parsed.network.uppercase(Locale.US)
        val cleanTag = RamerConfigEngine.stripFlagEmojis(parsed.tag).ifEmpty { parsed.tag }
        parsedSummaryText.text = "✓ $cleanTag | $proto · $net · $sec | ${parsed.host}:${parsed.port}"
        parsedSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
        if (v2rayAdvancedFieldsOpen) populateV2rayAdvancedFields(parsed)
    }

    private fun measureSingleV2rayDelayLabel(
        uriStr: String,
        customSni: String,
        enableFragment: Boolean,
        domesticSplit: Boolean,
        resolvers: List<String>,
        adBlocker: Boolean
    ): String {
        val parsed = cachedParseProxyUri(uriStr) ?: return "نامعتبر"
        val payload = if (parsed.scheme == "wireguard" || parsed.scheme == "amneziawg" || parsed.scheme == "anytls" || parsed.scheme == "snell") {
            RamerConfigEngine.buildNativeTunnelProfile(
                mode = parsed.scheme,
                regime = currentRegime,
                endpoint = "${parsed.host}:${parsed.port}",
                sni = parsed.sni,
                sharedSecret = parsed.idOrPassword,
                fragmentSize = 0,
                maxQps = qpsPerResolver,
                resolvers = resolvers,
                domesticSplit = domesticSplit,
                enforceE2E = true,
                antiAmp = true,
                parsedWireguard = parsed
            )
        } else {
            val xrayJson = RamerConfigEngine.buildXrayConfigJson(
                parsed = parsed,
                regime = currentRegime,
                customSni = customSni,
                enableFragment = enableFragment,
                domesticSplit = domesticSplit,
                resolvers = resolvers,
                adBlocker = adBlocker
            )
            JSONObject().put("xray_config_json", xrayJson).toString()
        }
        return try {
            val resRaw = RamerNative.testProxyDelay(payload)
            val obj = JSONObject(resRaw)
            val ok = obj.optBoolean("ok", false)
            val ms = obj.optLong("delay_ms", -1L)
            if (ok && ms > 0L) "$ms ms" else "خطا"
        } catch (_: Throwable) {
            "خطا"
        }
    }

    private fun testSingleV2rayDelay(uriStr: String) {
        if (cachedParseProxyUri(uriStr) == null) {
            updateV2raySinglePingBadge(uriStr, "نامعتبر")
            return
        }
        updateV2raySinglePingBadge(uriStr, "...")

        val snapSni = customSniInput.text.toString()
        val snapFrag = chkV2rayFragment.isChecked
        val snapSplit = chkDomesticSplit.isChecked
        val snapResolvers = effectiveActiveResolvers()
        val snapAdBlocker = chkAdBlocker.isChecked

        if (delayTestExecutor.isShutdown) return
        try {
            delayTestExecutor.execute {
                val label = measureSingleV2rayDelayLabel(uriStr, snapSni, snapFrag, snapSplit, snapResolvers, snapAdBlocker)
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        updateV2raySinglePingBadge(uriStr, label)
                    }
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun pingV2rayUrisInBatchesOfThree(uris: List<String>) {
        val queue = uris.distinct()
        if (queue.isEmpty()) return
        val batchId = ++v2rayDelayBatchId
        val snapSni = customSniInput.text.toString()
        val snapFrag = chkV2rayFragment.isChecked
        val snapSplit = chkDomesticSplit.isChecked
        val snapResolvers = effectiveActiveResolvers()
        val snapAdBlocker = chkAdBlocker.isChecked

        queue.forEach { updateV2raySinglePingBadge(it, "...") }

        Thread({
            val nextIdx = AtomicInteger(0)
            val workerCount = minOf(3, queue.size)
            val workers = (0 until workerCount).map {
                Thread({
                    while (batchId == v2rayDelayBatchId && !isFinishing && !isDestroyed) {
                        val idx = nextIdx.getAndIncrement()
                        if (idx >= queue.size) break
                        val uriStr = queue[idx]
                        val label = measureSingleV2rayDelayLabel(
                            uriStr,
                            snapSni,
                            snapFrag,
                            snapSplit,
                            snapResolvers,
                            snapAdBlocker
                        )
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed) {
                                updateV2raySinglePingBadge(uriStr, label)
                            }
                        }
                    }
                }, "ramvpn-v2ray-ping-w$it")
            }
            workers.forEach { it.start() }
            workers.forEach { try { it.join() } catch (_: Throwable) {} }
        }, "ramvpn-v2ray-stream-ping").start()
    }

    private fun parseDelayMsValue(label: String?): Long? {
        if (label == null || !label.endsWith("ms")) return null
        return label.removeSuffix("ms").trim().toLongOrNull()?.takeIf { it > 0L }
    }

    private fun selectFastestV2rayNode(manualOnly: Boolean = false, subOnly: Boolean = false) {
        val activeSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
            ?: savedV2raySubscriptions.firstOrNull()
        val pool = LinkedHashSet<String>().apply {
            when {
                manualOnly -> addAll(savedV2rayUris)
                subOnly -> activeSub?.uris?.let { addAll(it) }
                else -> {
                    activeSub?.uris?.let { addAll(it) }
                    addAll(savedV2rayUris)
                }
            }
        }.toList()
        if (pool.isEmpty()) {
            showInAppBanner("ابتدا کانفیگ یا لینک اشتراک اضافه کنید.", isError = true)
            return
        }
        val best = pool
            .mapNotNull { u -> parseDelayMsValue(v2rayDelayCache[u])?.let { ms -> u to ms } }
            .minByOrNull { it.second }
        if (best == null) {
            pingV2rayUrisInBatchesOfThree(pool)
            showInAppBanner("در حال تست پینگ سریع نودها؛ به محض اتمام دوباره بزنید یا نود سبز را لمس کنید.")
            return
        }
        val (bestUri, bestMs) = best
        val parsed = cachedParseProxyUri(bestUri)
        activeFreeRepoId = ""
        isSyncingV2rayFields = true
        proxyUriInput.setText(bestUri)
        isSyncingV2rayFields = false
        updateV2rayParsedBanner(bestUri)
        saveV2rayUrisToPrefs()
        selectedProtocol = "v2ray"
        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
        saveSelectionPrefs()
        updateProtocolUI()
        updateRegimeUI()
        refreshV2raySelectionHoldersOnly()
        refreshFreeRepoSelectionHoldersOnly()
        showInAppBanner("سریع‌ترین نود انتخاب شد (${parsed?.tag ?: "V2Ray"} · $bestMs ms) — از بخش اتصال متصل شوید.")
    }

    private fun addOrRefreshV2raySubscription(
        rawUrl: String,
        fromHome: Boolean = false,
        customName: String = "",
        clearInputs: Boolean = false
    ) {
        val cleanUrl = rawUrl.trim()
        if (cleanUrl.isEmpty()) {
            v2raySubFeedbackText.text = "لطفاً آدرس لینک اشتراک را وارد کنید."
            v2raySubFeedbackText.setTextColor(Color.parseColor("#F87171"))
            v2raySubFeedbackText.visibility = View.VISIBLE
            return
        }
        if (v2raySubFetchInFlight) return
        v2raySubFetchInFlight = true
        val existingSub = savedV2raySubscriptions.firstOrNull { it.url.equals(cleanUrl, ignoreCase = true) }
        val requestedCustomTitle = customName.trim().ifEmpty {
            if (existingSub != null && existingSub.customTitle) existingSub.title else ""
        }
        btnAddV2raySub.isEnabled = false
        btnRefreshActiveV2raySub.isEnabled = false
        btnHomeV2raySubRefresh.isEnabled = false
        btnAddV2raySub.text = "در حال دریافت..."
        btnHomeV2raySubRefresh.text = "در حال بروزرسانی..."
        if (!fromHome) {
            v2raySubFeedbackText.text = "در حال دریافت اطلاعات حجم، اعتبار و نودها..."
            v2raySubFeedbackText.setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
            v2raySubFeedbackText.visibility = View.VISIBLE
        }

        Thread({
            val (fetched, err) = RamerConfigEngine.fetchV2raySubscription(
                rawUrl = cleanUrl,
                customTitle = requestedCustomTitle.ifEmpty { null }
            )
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                v2raySubFetchInFlight = false
                btnAddV2raySub.isEnabled = true
                btnRefreshActiveV2raySub.isEnabled = true
                btnHomeV2raySubRefresh.isEnabled = true
                btnAddV2raySub.text = "دریافت و افزودن اشتراک"
                btnHomeV2raySubRefresh.text = "بروزرسانی اشتراک"

                if (err != null || fetched == null) {
                    val msg = err ?: "خطا در دریافت اشتراک."
                    v2raySubFeedbackText.text = msg
                    v2raySubFeedbackText.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
                    v2raySubFeedbackText.visibility = View.VISIBLE
                    showInAppBanner(msg, isError = true)
                    return@runOnUiThread
                }

                val existingIdx = savedV2raySubscriptions.indexOfFirst { it.url.equals(cleanUrl, ignoreCase = true) }
                val finalSub = if (existingIdx >= 0) {
                    val prev = savedV2raySubscriptions[existingIdx]
                    val merged = fetched.copy(
                        id = prev.id,
                        title = if (requestedCustomTitle.isNotEmpty()) requestedCustomTitle else fetched.title,
                        customTitle = requestedCustomTitle.isNotEmpty() || fetched.customTitle
                    )
                    savedV2raySubscriptions[existingIdx] = merged
                    merged
                } else {
                    savedV2raySubscriptions.add(0, fetched)
                    if (savedV2raySubscriptions.size > 12) {
                        savedV2raySubscriptions.removeAt(savedV2raySubscriptions.lastIndex)
                    }
                    fetched
                }
                activeV2raySubId = finalSub.id
                activeV2rayGroup = finalSub.id
                saveV2raySubscriptionsToPrefs()

                if (proxyUriInput.text.toString().trim().isEmpty() && finalSub.uris.isNotEmpty()) {
                    val firstUri = finalSub.uris.first()
                    proxyUriInput.setText(firstUri)
                    updateV2rayParsedBanner(firstUri)
                    saveV2rayUrisToPrefs()
                }

                if (clearInputs || (!fromHome && v2raySubUrlInput.text.toString().trim().equals(cleanUrl, ignoreCase = true))) {
                    v2raySubUrlInput.setText("")
                    v2raySubNameInput.setText("")
                }
                v2raySubFeedbackText.text = "✓ اشتراک «${finalSub.title}» با ${finalSub.uris.size} نود بروزرسانی شد."
                v2raySubFeedbackText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                v2raySubFeedbackText.visibility = View.VISIBLE
                renderV2raySubscriptionsUI()
                updateProtocolUI()
                showInAppBanner("اشتراک «${finalSub.title}» ذخیره شد (${finalSub.uris.size} نود).")
                scheduleSubscriptionAutoRefresh(runNowIfDue = false)
            }
        }, "ramvpn-v2ray-sub-fetch").start()
    }

    private val subAutoRefreshRunnable = Runnable {
        if (isFinishing || isDestroyed) return@Runnable
        runDueSubscriptionsAutoRefresh()
        scheduleSubscriptionAutoRefresh(runNowIfDue = false)
    }

    private fun scheduleSubscriptionAutoRefresh(runNowIfDue: Boolean) {
        if (isFinishing || isDestroyed) return
        uiHandler.removeCallbacks(subAutoRefreshRunnable)
        val urlSubs = savedV2raySubscriptions.filter { it.url.isNotEmpty() }
        if (urlSubs.isEmpty()) return

        val now = System.currentTimeMillis()
        var earliestDueMs = Long.MAX_VALUE
        var hasImmediateDue = false
        for (sub in urlSubs) {
            val nextAt = sub.updatedAtMs + SUB_AUTO_REFRESH_INTERVAL_MS
            if (nextAt <= now) {
                hasImmediateDue = true
                break
            } else {
                val rem = (nextAt - now).coerceAtLeast(15_000L)
                if (rem < earliestDueMs) earliestDueMs = rem
            }
        }
        if (hasImmediateDue && runNowIfDue) {
            val sinceLastCheck = SystemClock.elapsedRealtime() - lastSubAutoCheckElapsedMs
            if (sinceLastCheck >= 20_000L) {
                runDueSubscriptionsAutoRefresh()
            }
            uiHandler.postDelayed(subAutoRefreshRunnable, SUB_AUTO_REFRESH_INTERVAL_MS)
        } else {
            val delayMs = if (earliestDueMs == Long.MAX_VALUE || earliestDueMs > SUB_AUTO_REFRESH_INTERVAL_MS) {
                SUB_AUTO_REFRESH_INTERVAL_MS
            } else {
                earliestDueMs
            }
            uiHandler.postDelayed(subAutoRefreshRunnable, delayMs)
        }
    }

    private fun runDueSubscriptionsAutoRefresh() {
        if (subAutoRefreshInFlight || v2raySubFetchInFlight || isFinishing || isDestroyed) return
        val now = System.currentTimeMillis()
        val dueList = savedV2raySubscriptions.filter {
            it.url.isNotEmpty() && (now - it.updatedAtMs) >= SUB_AUTO_REFRESH_INTERVAL_MS
        }
        if (dueList.isEmpty()) return

        subAutoRefreshInFlight = true
        lastSubAutoCheckElapsedMs = SystemClock.elapsedRealtime()
        Thread({
            var updatedAny = false
            var lastTitle = ""
            try {
                for (sub in dueList) {
                    val (fetched, err) = RamerConfigEngine.fetchV2raySubscription(
                        rawUrl = sub.url,
                        customTitle = if (sub.customTitle) sub.title else null
                    )
                    if (err == null && fetched != null) {
                        val titleToUse = if (sub.customTitle) sub.title else fetched.title
                        val merged = fetched.copy(
                            id = sub.id,
                            title = titleToUse,
                            customTitle = sub.customTitle || fetched.customTitle
                        )
                        runOnUiThread {
                            if (isFinishing || isDestroyed) return@runOnUiThread
                            val idx = savedV2raySubscriptions.indexOfFirst { it.id == sub.id }
                            if (idx >= 0) {
                                savedV2raySubscriptions[idx] = merged
                                saveV2raySubscriptionsToPrefs()
                                renderV2raySubscriptionsUI()
                                updateProtocolUI()
                            }
                        }
                        updatedAny = true
                        lastTitle = titleToUse
                    }
                }
            } catch (_: Throwable) {
            } finally {
                subAutoRefreshInFlight = false
                if (updatedAny) {
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            showInAppBanner("🔄 اشتراک «$lastTitle» به صورت خودکار (ساعتی) بروزرسانی شد.")
                        }
                    }
                }
            }
        }, "ramvpn-sub-auto-refresh").start()
    }

    private fun styleSubscriptionProgressBar(bar: ProgressBar, percent: Int?, status: String) {
        val fillHex = when (status) {
            "expired", "depleted" -> if (isDayTheme) "#DC2626" else "#EF4444"
            "warning" -> if (isDayTheme) "#D97706" else "#F59E0B"
            "unlimited" -> if (isDayTheme) "#0284C7" else "#38BDF8"
            else -> if (isDayTheme) "#059669" else "#10B981"
        }
        val trackHex = if (isDayTheme) "#E2E8F0" else "#1E293B"
        val radius = 12f
        val bgDrawable = GradientDrawable().apply {
            cornerRadius = radius
            setColor(Color.parseColor(trackHex))
        }
        val fillDrawable = GradientDrawable().apply {
            cornerRadius = radius
            setColor(Color.parseColor(fillHex))
        }
        val clip = ClipDrawable(fillDrawable, Gravity.START, ClipDrawable.HORIZONTAL)
        val layer = LayerDrawable(arrayOf(bgDrawable, clip)).apply {
            setId(0, android.R.id.background)
            setId(1, android.R.id.progress)
        }
        bar.progressDrawable = layer
        bar.max = 100
        bar.progress = (percent ?: 100).coerceIn(0, 100)
    }

    private fun statusBadgeColors(status: String): String = when (status) {
        "expired", "depleted" -> if (isDayTheme) "#DC2626" else "#F87171"
        "warning" -> if (isDayTheme) "#D97706" else "#FBBF24"
        "unlimited" -> if (isDayTheme) "#0369A1" else "#38BDF8"
        else -> if (isDayTheme) "#059669" else "#34D399"
    }

    private fun renderV2raySubscriptionsUI() {
        if (!::homeV2raySubCard.isInitialized) return
        val activeSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
            ?: savedV2raySubscriptions.firstOrNull()

        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        // 1. Update Home Subscription Quota & Expiry Card (visible ONLY when selectedProtocol == "v2ray")
        val isV2raySelected = selectedProtocol == "v2ray"
        if (activeSub == null) {
            homeV2raySubCard.visibility = View.GONE
        } else {
            activeV2raySubId = activeSub.id
            val homeMetrics = RamerConfigEngine.computeSubscriptionMetrics(activeSub)
            val homeColorHex = statusBadgeColors(homeMetrics.status)
            homeV2raySubCard.visibility = if (isV2raySelected) View.VISIBLE else View.GONE
            homeV2raySubTitleText.text = activeSub.title
            homeV2raySubSubtitleText.text = if (activeSub.url.isNotEmpty()) {
                "لینک اشتراک فعال · بروزرسانی هوشمند"
            } else {
                "اشتراک ذخیره شده V2Ray"
            }
            homeV2raySubStatusText.text = homeMetrics.statusLabel
            homeV2raySubStatusText.setTextColor(Color.parseColor(homeColorHex))
            styleSubscriptionProgressBar(homeV2raySubProgress, homeMetrics.usagePercent, homeMetrics.status)
            homeV2raySubVolumeText.text = homeMetrics.volumeSummaryLabel
            homeV2raySubRemainText.text = if (homeMetrics.usagePercent != null) {
                "${homeMetrics.remainingVolumeLabel} (${100 - homeMetrics.usagePercent}%)"
            } else {
                homeMetrics.remainingVolumeLabel
            }
            homeV2raySubRemainText.setTextColor(Color.parseColor(homeColorHex))
            homeV2raySubExpireText.text = "اعتبار: ${homeMetrics.expiryLabel}"
            homeV2raySubExpireText.setTextColor(
                Color.parseColor(
                    when (homeMetrics.status) {
                        "expired" -> if (isDayTheme) "#DC2626" else "#F87171"
                        "warning" -> if (isDayTheme) "#D97706" else "#FBBF24"
                        else -> if (isDayTheme) "#1E293B" else "#CBD5E1"
                    }
                )
            )
            homeV2raySubNodesText.text = "${activeSub.uris.size} سرور"
            btnHomeV2raySubRefresh.visibility = if (activeSub.url.isNotEmpty()) View.VISIBLE else View.GONE
        }

        // Normalize active group tab ("manual", "free", or an existing subscription ID)
        val groupSub = savedV2raySubscriptions.firstOrNull { it.id == activeV2rayGroup }
        if (activeV2rayGroup != "manual" && activeV2rayGroup != "free" && groupSub == null) {
            activeV2rayGroup = "manual"
        }

        // 2. Render Group / Folder Tabs ("دستی (Manual)" -> "Free" -> each subscription by its title)
        v2raySubChipsContainer.removeAllViews()
        val isManualActive = activeV2rayGroup == "manual"
        val manualTabBtn = Button(this).apply {
            text = "دستی (Manual) (${savedV2rayUris.size})"
            textSize = 11f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setPadding(dp(12), dp(6), dp(12), dp(6))
            setBackgroundResource(if (isManualActive) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes())
            setTextColor(Color.parseColor(if (isManualActive) "#FFFFFF" else idleTileTextHex()))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                dp(34)
            ).apply { marginEnd = dp(6) }
            setOnClickListener {
                activeV2rayGroup = "manual"
                renderV2raySubscriptionsUI()
            }
        }
        v2raySubChipsContainer.addView(manualTabBtn)

        val isFreeActive = activeV2rayGroup == "free"
        val freeTabBtn = Button(this).apply {
            text = "Free (${RamerConfigEngine.FREE_V2RAY_REPOS.size})"
            textSize = 11f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setPadding(dp(12), dp(6), dp(12), dp(6))
            setBackgroundResource(if (isFreeActive) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes())
            setTextColor(Color.parseColor(if (isFreeActive) "#FFFFFF" else idleTileTextHex()))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                dp(34)
            ).apply { marginEnd = dp(6) }
            setOnClickListener {
                activeV2rayGroup = "free"
                renderV2raySubscriptionsUI()
            }
        }
        v2raySubChipsContainer.addView(freeTabBtn)

        savedV2raySubscriptions.forEach { item ->
            val isActive = activeV2rayGroup == item.id
            val chipBtn = Button(this).apply {
                text = "${item.title} (${item.uris.size})"
                textSize = 11f
                isAllCaps = false
                stateListAnimator = null
                backgroundTintList = null
                setPadding(dp(12), dp(6), dp(12), dp(6))
                setBackgroundResource(if (isActive) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes())
                setTextColor(Color.parseColor(if (isActive) "#FFFFFF" else idleTileTextHex()))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(34)
                ).apply { marginEnd = dp(6) }
                setOnClickListener {
                    activeV2rayGroup = item.id
                    activeV2raySubId = item.id
                    saveV2raySubscriptionsToPrefs()
                    renderV2raySubscriptionsUI()
                }
            }
            v2raySubChipsContainer.addView(chipBtn)
        }

        // 3. Switch visibility cleanly between Manual folder, Free folder, and active Subscription folder
        if (activeV2rayGroup == "free") {
            val wasVis = v2rayFreeCard.visibility == View.VISIBLE
            v2rayManualListCard.visibility = View.GONE
            v2rayFreeCard.visibility = View.VISIBLE
            v2raySubSummaryCard.visibility = View.GONE
            v2raySubNodesContainer.removeAllViews()
            renderFreeV2rayRepos()
            if (!wasVis) animateTabIn(v2rayFreeCard)
            return
        }

        if (activeV2rayGroup == "manual" || groupSub == null) {
            val wasVis = v2rayManualListCard.visibility == View.VISIBLE
            v2rayManualListCard.visibility = View.VISIBLE
            v2rayFreeCard.visibility = View.GONE
            v2raySubSummaryCard.visibility = View.GONE
            v2raySubNodesContainer.removeAllViews()
            renderSavedV2rayList()
            if (!wasVis) animateTabIn(v2rayManualListCard)
            return
        }

        val wasSubVis = v2raySubSummaryCard.visibility == View.VISIBLE
        v2rayManualListCard.visibility = View.GONE
        v2rayFreeCard.visibility = View.GONE
        v2raySubSummaryCard.visibility = View.VISIBLE
        if (!wasSubVis) animateTabIn(v2raySubSummaryCard)
        val metrics = RamerConfigEngine.computeSubscriptionMetrics(groupSub)
        val statusColorHex = statusBadgeColors(metrics.status)

        v2raySubConfigTitleText.text = groupSub.title
        v2raySubConfigStatusText.text = metrics.statusLabel
        v2raySubConfigStatusText.setTextColor(Color.parseColor(statusColorHex))
        styleSubscriptionProgressBar(v2raySubConfigProgress, metrics.usagePercent, metrics.status)
        v2raySubConfigVolumeText.text = metrics.volumeSummaryLabel
        v2raySubConfigRemainText.text = if (metrics.usagePercent != null) {
            "${metrics.remainingVolumeLabel} (${100 - metrics.usagePercent}%)"
        } else {
            metrics.remainingVolumeLabel
        }
        v2raySubConfigRemainText.setTextColor(Color.parseColor(statusColorHex))
        v2raySubConfigExpireText.text = "اعتبار: ${metrics.expiryLabel}"
        val agoMin = ((System.currentTimeMillis() - groupSub.updatedAtMs) / 60000L).coerceAtLeast(0L)
        v2raySubConfigUpdatedText.text = when {
            agoMin < 1L -> "بروزرسانی: همین الان"
            agoMin < 60L -> "بروزرسانی: $agoMin دقیقه پیش"
            else -> "بروزرسانی: ${agoMin / 60L} ساعت پیش"
        }
        btnRefreshActiveV2raySub.visibility = if (groupSub.url.isNotEmpty()) View.VISIBLE else View.GONE
        v2raySubNodesLabel.text = "سرورهای اشتراک «${groupSub.title}» (${groupSub.uris.size} نود · ضربه = انتخاب):"

        renderV2raySubNodesOnly(groupSub)
    }

    private fun getFreeRepoLastUri(repoId: String): String {
        if (repoId.isEmpty()) return ""
        return appPrefs()
            .getString("$KEY_FREE_REPO_LAST_PREFIX$repoId", "")
            ?.trim()
            .orEmpty()
    }

    private fun saveFreeRepoLastUri(repoId: String, uri: String) {
        if (repoId.isEmpty()) return
        appPrefs()
            .edit()
            .putString("$KEY_FREE_REPO_LAST_PREFIX$repoId", uri.trim())
            .apply()
    }

    private fun clearFreeRepoLastUri(repoId: String) {
        if (repoId.isEmpty()) return
        appPrefs()
            .edit()
            .remove("$KEY_FREE_REPO_LAST_PREFIX$repoId")
            .apply()
    }

    private fun freeRepoTargetPoolSize(@Suppress("UNUSED_PARAMETER") repoId: String): Int = 25

    private data class FreeDelayProbe(
        val ok: Boolean,
        val delayMs: Long,
        val delay1Ms: Long,
        val delay2Ms: Long,
        val jitterMs: Long,
        val stable: Boolean
    )

    private fun formatFreePingLabel(delayMs: Long, delay1Ms: Long, delay2Ms: Long, stable: Boolean): String {
        return when {
            delay1Ms > 0L && delay2Ms > 0L && stable -> "$delayMs ms ($delay1Ms/$delay2Ms · پایدار)"
            delay1Ms > 0L && delay2Ms > 0L -> "$delayMs ms ($delay1Ms/$delay2Ms · ناپایدار)"
            delay1Ms > 0L && !stable -> "$delayMs ms ($delay1Ms/× · ناپایدار)"
            !stable -> "$delayMs ms (ناپایدار)"
            else -> "$delayMs ms"
        }
    }

    private fun getFreeRepoServerPool(repoId: String): List<String> {
        if (repoId.isEmpty()) return emptyList()
        val maxPool = freeRepoTargetPoolSize(repoId)
        val raw = appPrefs()
            .getString("$KEY_FREE_REPO_POOL_PREFIX$repoId", "[]")
            ?: "[]"
        return try {
            val arr = JSONArray(raw)
            val out = mutableListOf<String>()
            for (i in 0 until arr.length()) {
                val u = arr.optString(i, "").trim()
                if (u.isNotEmpty() && u !in out) {
                    out.add(u)
                    if (out.size >= maxPool) break
                }
            }
            out
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun saveFreeRepoServerPool(repoId: String, uris: List<String>) {
        if (repoId.isEmpty()) return
        val maxPool = freeRepoTargetPoolSize(repoId)
        val distinct = uris.map { it.trim() }.filter { it.isNotEmpty() }.distinct().take(maxPool)
        val arr = JSONArray()
        distinct.forEach { arr.put(it) }
        appPrefs()
            .edit()
            .putString("$KEY_FREE_REPO_POOL_PREFIX$repoId", arr.toString())
            .apply()
    }

    private fun toPersianDigits(num: Int): String = toPersianDigits(num.toString())

    private fun toPersianDigits(num: Long): String = toPersianDigits(num.toString())

    private fun toPersianDigits(raw: String): String {
        val map = charArrayOf('۰', '۱', '۲', '۳', '۴', '۵', '۶', '۷', '۸', '۹')
        return raw.map { ch ->
            if (ch in '0'..'9') map[ch - '0'] else ch
        }.joinToString("")
    }

    private fun persianFreeServerLabel(indexZeroBased: Int): String =
        "سرور ${toPersianDigits(indexZeroBased + 1)}"

    private fun probeFreeUriMultiPing(uriStr: String, probeTimeoutMs: Long = 2200L): FreeDelayProbe {
        val parsed = cachedParseProxyUri(uriStr) ?: return FreeDelayProbe(false, -1L, -1L, -1L, 0L, false)
        val payload = if (parsed.scheme == "wireguard" || parsed.scheme == "amneziawg" || parsed.scheme == "anytls" || parsed.scheme == "snell") {
            val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
                mode = parsed.scheme,
                regime = currentRegime,
                endpoint = "${parsed.host}:${parsed.port}",
                sni = parsed.sni,
                sharedSecret = parsed.idOrPassword,
                fragmentSize = 0,
                maxQps = qpsPerResolver,
                resolvers = effectiveActiveResolvers(),
                domesticSplit = chkDomesticSplit.isChecked,
                enforceE2E = true,
                antiAmp = true,
                parsedWireguard = parsed
            )
            JSONObject(nativeJson)
                .put("speed_test", false)
                .put("stability_check", true)
                .put("probe_timeout_ms", probeTimeoutMs)
                .toString()
        } else {
            val xrayJson = RamerConfigEngine.buildXrayConfigJson(
                parsed = parsed,
                regime = currentRegime,
                customSni = "",
                enableFragment = chkV2rayFragment.isChecked,
                domesticSplit = chkDomesticSplit.isChecked,
                resolvers = effectiveActiveResolvers(),
                adBlocker = chkAdBlocker.isChecked
            )
            JSONObject()
                .put("xray_config_json", xrayJson)
                .put("speed_test", false)
                .put("stability_check", true)
                .put("probe_timeout_ms", probeTimeoutMs)
                .toString()
        }
        return try {
            val resRaw = RamerNative.testProxyDelay(payload)
            val obj = JSONObject(resRaw)
            val ok = obj.optBoolean("ok", false)
            val ms = obj.optLong("delay_ms", -1L)
            val d1 = obj.optLong("delay1_ms", ms)
            val d2 = obj.optLong("delay2_ms", ms)
            val jitter = obj.optLong("jitter_ms", 0L).coerceAtLeast(0L)
            val stable = obj.optBoolean("stable", false)
            FreeDelayProbe(ok && ms > 0L, ms, d1, d2, jitter, stable)
        } catch (_: Throwable) {
            FreeDelayProbe(false, -1L, -1L, -1L, 0L, false)
        }
    }

    private fun probeFreeUriDelayOnly(uriStr: String): Pair<Boolean, Long> {
        val res = probeFreeUriMultiPing(uriStr)
        return Pair(res.ok, res.delayMs)
    }

    private fun startFreeRepoPoolBackfillIfNeeded(repo: FreeV2rayRepo, seedUri: String) {
        if (freeRepoPoolRefreshInFlight) return
        val targetPoolSize = freeRepoTargetPoolSize(repo.id)
        val currentSize = activeFreeRepoServers.size
        if (currentSize >= targetPoolSize) return
        freeRepoPoolRefreshInFlight = true
        val snapshotRepo = repo
        val attemptSnapshot = connectAttemptId
        Thread({
            try {
                val (fetched, _) = RamerConfigEngine.fetchV2raySubscription(snapshotRepo.url)
                if (fetched != null && fetched.uris.isNotEmpty() && !isFinishing && !isDestroyed) {
                    val discovered = mutableListOf<Pair<String, FreeDelayProbe>>()
                    val existingSet = activeFreeRepoServers.toMutableSet()
                    if (seedUri.isNotEmpty()) existingSet.add(seedUri)
                    var stableAdded = 0
                    val remainingNeeded = (targetPoolSize - existingSet.size).coerceAtLeast(0)
                    if (remainingNeeded > 0) {
                        val scanLimit = 240
                        val candidates = fetched.uris
                            .filter { it !in existingSet }
                            .shuffled()
                            .take(scanLimit)
                        val backfillWorkers = if (isDeviceWarmOrSaver()) 8 else 16
                        val pool = Executors.newFixedThreadPool(backfillWorkers)
                        val ecs = ExecutorCompletionService<Pair<String, FreeDelayProbe>?>(pool)
                        val futures = mutableListOf<Future<Pair<String, FreeDelayProbe>?>>()
                        try {
                            for (uri in candidates) {
                                futures.add(ecs.submit(Callable {
                                    if (isFinishing || isDestroyed || activeFreeRepoId != snapshotRepo.id) {
                                        null
                                    } else {
                                        val res = probeFreeUriMultiPing(uri, probeTimeoutMs = 2200L)
                                        if (res.ok) uri to res else null
                                    }
                                }))
                            }
                            for (i in 0 until futures.size) {
                                if (isFinishing || isDestroyed || activeFreeRepoId != snapshotRepo.id) break
                                if (existingSet.size >= targetPoolSize && stableAdded >= remainingNeeded) break
                                val completedFut = try {
                                    ecs.poll(4200L, TimeUnit.MILLISECONDS)
                                } catch (_: Throwable) {
                                    null
                                } ?: break
                                val item = try {
                                    completedFut.get()
                                } catch (_: Throwable) {
                                    null
                                }
                                if (item != null && item.first !in existingSet) {
                                    existingSet.add(item.first)
                                    discovered.add(item)
                                    if (item.second.stable) stableAdded++
                                }
                            }
                        } finally {
                            futures.forEach { it.cancel(true) }
                            try {
                                pool.shutdownNow()
                            } catch (_: Throwable) {
                            }
                        }
                    }
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        if (activeFreeRepoId == snapshotRepo.id && attemptSnapshot == connectAttemptId) {
                            val merged = mutableListOf<String>()
                            if (seedUri.isNotEmpty()) merged.add(seedUri)
                            activeFreeRepoServers.forEach { u -> if (u !in merged && merged.size < targetPoolSize) merged.add(u) }
                            discovered
                                .sortedWith(
                                    compareByDescending<Pair<String, FreeDelayProbe>> { it.second.stable }
                                        .thenBy { it.second.delayMs + (it.second.jitterMs * 2L) }
                                )
                                .forEach { (u, probe) ->
                                    if (u !in merged && merged.size < targetPoolSize) merged.add(u)
                                    if (probe.delayMs > 0L) {
                                        freeRepoPingCache[u] = formatFreePingLabel(probe.delayMs, probe.delay1Ms, probe.delay2Ms, probe.stable)
                                    }
                                }
                            activeFreeRepoServers.clear()
                            activeFreeRepoServers.addAll(merged.take(targetPoolSize))
                            saveFreeRepoServerPool(snapshotRepo.id, activeFreeRepoServers)
                            activeFreeServerSwitcherRefreshUi?.invoke()
                        }
                    }
                }
            } catch (_: Throwable) {
            } finally {
                freeRepoPoolRefreshInFlight = false
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        activeFreeServerSwitcherRefreshUi?.invoke()
                    }
                }
            }
        }, "ramvpn-free-pool-backfill").start()
    }

    private fun renderFreeV2rayRepos() {
        if (!::v2rayFreeReposContainer.isInitialized) return
        v2rayFreeReposContainer.removeAllViews()
        freeRepoRowHolders.clear()
        val rowBg = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
        val titleColor = if (isDayTheme) "#0F172A" else "#F8FAFC"
        val subColor = if (isDayTheme) "#475569" else "#94A3B8"
        val okColor = if (isDayTheme) "#059669" else "#34D399"
        val infoColor = if (isDayTheme) "#0369A1" else "#38BDF8"
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        RamerConfigEngine.FREE_V2RAY_REPOS.forEach { repo ->
            val isSelected = selectedProtocol == "v2ray" && activeFreeRepoId == repo.id
            val hasRemembered = getFreeRepoLastUri(repo.id).isNotEmpty()
            val isRecommended = repo.id == "homayoun" || repo.id == "anonymous"
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                isClickable = true
                isFocusable = true
                minimumHeight = dp(52)
                setBackgroundResource(if (isSelected) rowBgSelected else rowBg)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(8) }
                attachCardTapFeedback(this)
                setOnClickListener {
                    val changingSelection = selectedProtocol != "v2ray" || activeFreeRepoId != repo.id
                    if (!changingSelection) {
                        if (connectionState == "disconnected") {
                            showInAppBanner("مخزن «${repo.title}» فعال است؛ در بخش «اتصال» دکمه اتصال را بزنید.")
                        }
                        return@setOnClickListener
                    }
                    confirmApplyWhileConnected(
                        detail = "برای تغییر مخزن فعال به «${repo.title}»، اتصال فعلی باید دوباره برقرار شود.",
                        onConfirmApply = {
                            activeFreeRepoId = repo.id
                            selectedProtocol = "v2ray"
                            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                            saveSelectionPrefs()
                            refreshFreeRepoSelectionHoldersOnly()
                            refreshV2raySelectionHoldersOnly()
                            updateProtocolUI()
                            updateRegimeUI()
                            if (connectionState == "disconnected") {
                                showInAppBanner("مخزن «${repo.title}» انتخاب شد — در بخش «اتصال» دکمه اتصال را بزنید.")
                            }
                        }
                    )
                }
            }

            val topRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = false
                isFocusable = false
            }
            val titleTv = TextView(this).apply {
                text = "${if (isSelected) "✓ " else ""}${repo.title}"
                textSize = 12.5f
                isClickable = false
                isFocusable = false
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(Color.parseColor(titleColor))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val badgeTv = TextView(this).apply {
                if (isRecommended) {
                    text = if (isSelected) {
                        "✓ انتخاب‌شده · ★ پیشنهادی"
                    } else if (repo.id == "homayoun") {
                        "★ پیشنهادی ویژه"
                    } else {
                        "★ پیشنهادی"
                    }
                    textSize = 11.5f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setBackgroundResource(if (isSelected) R.drawable.bg_btn_tile_active_indigo else R.drawable.bg_btn_tile_active_teal)
                    setTextColor(Color.WHITE)
                    setPadding(dp(10), dp(4), dp(10), dp(4))
                } else {
                    text = if (isSelected) "انتخاب‌شده" else "انتخاب مخزن"
                    textSize = 10.5f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setTextColor(Color.parseColor(if (isSelected) okColor else infoColor))
                }
            }
            topRow.addView(titleTv)
            topRow.addView(badgeTv)

            val subTv = TextView(this).apply {
                text = repo.subtitle
                textSize = 11f
                setTextColor(Color.parseColor(subColor))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(4) }
            }

            val bottomRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(6) }
            }
            val cacheTv = TextView(this).apply {
                text = if (hasRemembered) {
                    "✓ آخرین سرور سالم ذخیره شده (در اتصال بعدی ابتدا تست می‌شود)"
                } else {
                    "سرورها مخفی هستند · هنگام اتصال بهترین سرور انتخاب و ذخیره می‌شود"
                }
                textSize = 10.5f
                setTextColor(Color.parseColor(if (hasRemembered) okColor else subColor))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            bottomRow.addView(cacheTv)

            if (hasRemembered) {
                val resetBtn = Button(this).apply {
                    text = "تازه‌سازی"
                    textSize = 10f
                    isAllCaps = false
                    stateListAnimator = null
                    backgroundTintList = null
                    setPadding(dp(8), dp(2), dp(8), dp(2))
                    setBackgroundResource(idleTileBgRes())
                    setTextColor(Color.parseColor(infoColor))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        dp(28)
                    ).apply { marginStart = dp(8) }
                    setOnClickListener {
                        clearFreeRepoLastUri(repo.id)
                        renderFreeV2rayRepos()
                        updateProtocolUI()
                        showInAppBanner("حافظه مخزن «${repo.title}» پاک شد؛ در اتصال بعدی اسکن تازه انجام می‌شود.")
                    }
                }
                bottomRow.addView(resetBtn)
            }

            card.addView(topRow)
            card.addView(subTv)
            card.addView(bottomRow)
            v2rayFreeReposContainer.addView(card)
            freeRepoRowHolders.add(FreeRepoRowHolder(repo.id, repo.title, card, titleTv, badgeTv))
        }
        animateContainerChildrenStagger(v2rayFreeReposContainer)
    }

    private fun attachCardTapFeedback(target: View) {
        target.setOnTouchListener { v, event ->
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    v.animate().cancel()
                    v.animate().scaleX(0.985f).scaleY(0.985f).setDuration(70L).start()
                }
                MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                    v.animate().cancel()
                    v.animate().scaleX(1f).scaleY(1f).setDuration(110L).start()
                }
            }
            false
        }
    }

    private fun renderV2raySubNodesOnly(subOverride: V2raySubscriptionData? = null) {
        if (!::v2raySubNodesContainer.isInitialized) return
        val activeSub = subOverride
            ?: savedV2raySubscriptions.firstOrNull { it.id == activeV2raySubId }
            ?: savedV2raySubscriptions.firstOrNull()
        v2raySubNodesContainer.removeAllViews()
        v2raySubNodeHolders.clear()
        if (activeSub == null) return

        if (lastRenderedSubIdForLimit != activeSub.id) {
            lastRenderedSubIdForLimit = activeSub.id
            v2raySubVisibleLimit = 60
        }

        val rowBg = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
        val labelColor = if (isDayTheme) "#1E293B" else "#E2E8F0"
        val currentRawUri = proxyUriInput.text.toString().trim()
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()

        val initialSlice = activeSub.uris.take(v2raySubVisibleLimit)
        val displayUris = if (activeFreeRepoId.isEmpty() && currentRawUri.isNotEmpty() && currentRawUri in activeSub.uris && currentRawUri !in initialSlice) {
            listOf(currentRawUri) + initialSlice
        } else {
            initialSlice
        }

        displayUris.forEach { uriStr ->
            val parsed = cachedParseProxyUri(uriStr)
            val isSelected = activeFreeRepoId.isEmpty() && currentRawUri == uriStr
            val cleanTag = if (parsed != null) RamerConfigEngine.stripFlagEmojis(parsed.tag).ifEmpty { parsed.tag } else ""
            val label = if (parsed != null) {
                "${if (isSelected) "✓ " else ""}$cleanTag  (${parsed.scheme.uppercase(Locale.US)} · ${parsed.network}/${parsed.security})"
            } else {
                "${if (isSelected) "✓ " else ""}${RamerConfigEngine.stripFlagEmojis(uriStr.take(40)).ifEmpty { uriStr.take(40) }}"
            }
            val rowFlagCode = RamerConfigEngine.extractCountryCodeFromUriOrTag(
                rawUri = uriStr,
                tag = parsed?.tag.orEmpty(),
                host = parsed?.host.orEmpty()
            )
            val delayStr = v2rayDelayCache[uriStr]
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = true
                isFocusable = true
                minimumHeight = dp(48)
                setBackgroundResource(if (isSelected) rowBgSelected else rowBg)
                setPadding(dp(12), dp(10), dp(8), dp(10))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(6) }
                attachCardTapFeedback(this)
                setOnClickListener {
                    confirmApplyWhileConnected(
                        detail = "برای اتصال به کانفیگ «${parsed?.tag ?: "V2Ray"}» باید اتصال فعلی دوباره برقرار شود.",
                        onConfirmApply = {
                            activeFreeRepoId = ""
                            isSyncingV2rayFields = true
                            proxyUriInput.setText(uriStr)
                            isSyncingV2rayFields = false
                            updateV2rayParsedBanner(uriStr)
                            saveV2rayUrisToPrefs()
                            selectedProtocol = "v2ray"
                            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                            saveSelectionPrefs()
                            updateProtocolUI()
                            updateRegimeUI()
                            refreshV2raySelectionHoldersOnly()
                            refreshFreeRepoSelectionHoldersOnly()
                            if (connectionState == "disconnected") {
                                showInAppBanner("سرور «${parsed?.tag ?: "V2Ray"}» انتخاب شد؛ در بخش «اتصال» دکمه اتصال را بزنید.")
                            }
                        }
                    )
                }
            }
            val tv = TextView(this).apply {
                text = label
                textSize = 11.5f
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                isClickable = false
                isFocusable = false
                setTextColor(Color.parseColor(labelColor))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val qrBtn = Button(this).apply {
                text = "QR"
                textSize = 10f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (isDayTheme) "#4F46E5" else "#A5B4FC"))
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(dp(7), 0, dp(7), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(30)
                ).apply { marginEnd = dp(4) }
                setOnClickListener {
                    showConfigShareDialog(parsed?.tag ?: "کانفیگ V2Ray", uriStr)
                }
            }
            val moreBtn = Button(this).apply {
                text = "⋮"
                textSize = 14f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (isDayTheme) "#334155" else "#CBD5E1"))
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(0, 0, 0, 0)
                layoutParams = LinearLayout.LayoutParams(
                    dp(30),
                    dp(30)
                ).apply { marginEnd = dp(4) }
                setOnClickListener {
                    showV2rayServerMenuDialog(uriStr, parsed, isManual = false)
                }
            }
            val pingBtn = Button(this).apply {
                textSize = 10f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(dp(7), 0, dp(7), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(30)
                ).apply { marginEnd = dp(4) }
                styleV2rayPingButton(this, delayStr)
                setOnClickListener { testSingleV2rayDelay(uriStr) }
            }
            val rowFlagIv = ImageView(this).apply {
                scaleType = ImageView.ScaleType.FIT_CENTER
                layoutParams = LinearLayout.LayoutParams(dp(22), dp(22)).apply {
                    marginEnd = dp(8)
                }
            }
            bindFlagToViews(rowFlagCode, rowFlagIv, null)
            row.addView(rowFlagIv)
            row.addView(tv)
            row.addView(pingBtn)
            row.addView(moreBtn)
            v2raySubNodesContainer.addView(row)
            v2raySubNodeHolders.add(V2rayNodeRowHolder(uriStr, parsed, row, tv, pingBtn))
        }
        animateContainerChildrenStagger(v2raySubNodesContainer, maxAnimated = 6)

        if (activeSub.uris.size > v2raySubVisibleLimit) {
            val remaining = activeSub.uris.size - v2raySubVisibleLimit
            val loadMoreBtn = Button(this).apply {
                text = "نمایش ۶۰ سرور دیگر ($remaining باقی‌مانده)"
                textSize = 11.5f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    dp(40)
                ).apply { topMargin = dp(8) }
                setOnClickListener {
                    v2raySubVisibleLimit += 60
                    renderV2raySubNodesOnly(activeSub)
                }
            }
            v2raySubNodesContainer.addView(loadMoreBtn)
        }
    }

    private fun renderSavedV2rayList() {
        savedConfigsContainer.removeAllViews()
        v2rayManualNodeHolders.clear()
        if (savedV2rayUris.isEmpty()) {
            val tv = TextView(this).apply {
                text = "هنوز کانفیگ دستی ذخیره نشده است؛ دکمه «چسباندن لینک یا JSON» را بزنید."
                textSize = 11.5f
                setTextColor(Color.parseColor("#64748B"))
                setPadding(4, 6, 4, 6)
            }
            savedConfigsContainer.addView(tv)
            return
        }
        val rowBg = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
        val labelColor = if (isDayTheme) "#1E293B" else "#E2E8F0"
        val currentRawUri = proxyUriInput.text.toString().trim()
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        savedV2rayUris.forEach { uriStr ->
            val parsed = cachedParseProxyUri(uriStr)
            val isSelected = activeFreeRepoId.isEmpty() && currentRawUri == uriStr
            val cleanTag = if (parsed != null) RamerConfigEngine.stripFlagEmojis(parsed.tag).ifEmpty { parsed.tag } else ""
            val label = if (parsed != null) {
                "${if (isSelected) "✓ " else ""}$cleanTag  (${parsed.scheme.uppercase(Locale.US)} · ${parsed.network}/${parsed.security})"
            } else {
                "${if (isSelected) "✓ " else ""}${RamerConfigEngine.stripFlagEmojis(uriStr.take(40)).ifEmpty { uriStr.take(40) }}"
            }
            val rowFlagCode = RamerConfigEngine.extractCountryCodeFromUriOrTag(
                rawUri = uriStr,
                tag = parsed?.tag.orEmpty(),
                host = parsed?.host.orEmpty()
            )
            val delayStr = v2rayDelayCache[uriStr]
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = true
                isFocusable = true
                minimumHeight = dp(48)
                setBackgroundResource(if (isSelected) rowBgSelected else rowBg)
                setPadding(dp(12), dp(10), dp(8), dp(10))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(6) }
                attachCardTapFeedback(this)
                setOnClickListener {
                    confirmApplyWhileConnected(
                        detail = "برای تغییر کانفیگ V2Ray به «${parsed?.tag ?: "V2Ray"}» باید اتصال فعلی دوباره برقرار شود.",
                        onConfirmApply = {
                            activeFreeRepoId = ""
                            isSyncingV2rayFields = true
                            proxyUriInput.setText(uriStr)
                            isSyncingV2rayFields = false
                            updateV2rayParsedBanner(uriStr)
                            saveV2rayUrisToPrefs()
                            selectedProtocol = "v2ray"
                            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                            saveSelectionPrefs()
                            updateProtocolUI()
                            updateRegimeUI()
                            refreshV2raySelectionHoldersOnly()
                            refreshFreeRepoSelectionHoldersOnly()
                            if (connectionState == "disconnected") {
                                showInAppBanner("کانفیگ «${parsed?.tag ?: "V2Ray"}» انتخاب شد؛ در بخش «اتصال» دکمه اتصال را بزنید.")
                            }
                        }
                    )
                }
            }
            val tv = TextView(this).apply {
                text = label
                textSize = 11.5f
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                isClickable = false
                isFocusable = false
                setTextColor(Color.parseColor(labelColor))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val qrBtn = Button(this).apply {
                text = "QR"
                textSize = 10f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (isDayTheme) "#4F46E5" else "#A5B4FC"))
                minWidth = 0
                minimumWidth = 0
                setPadding((8 * d).toInt(), 0, (8 * d).toInt(), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    (32 * d).toInt()
                ).apply { marginEnd = (4 * d).toInt() }
                setOnClickListener {
                    showConfigShareDialog(parsed?.tag ?: "کانفیگ دستی", uriStr)
                }
            }
            val moreBtn = Button(this).apply {
                text = "⋮"
                textSize = 14f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (isDayTheme) "#334155" else "#CBD5E1"))
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(0, 0, 0, 0)
                layoutParams = LinearLayout.LayoutParams(
                    dp(32),
                    dp(32)
                ).apply { marginEnd = dp(4) }
                setOnClickListener {
                    showV2rayServerMenuDialog(uriStr, parsed, isManual = true)
                }
            }
            val pingBtn = Button(this).apply {
                textSize = 10f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(dp(7), 0, dp(7), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(30)
                ).apply { marginEnd = dp(4) }
                styleV2rayPingButton(this, delayStr)
                setOnClickListener { testSingleV2rayDelay(uriStr) }
            }
            val del = Button(this).apply {
                text = "✕"
                textSize = 11.5f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor("#EF4444"))
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(0, 0, 0, 0)
                layoutParams = LinearLayout.LayoutParams(dp(32), dp(32))
                setOnClickListener {
                    savedV2rayUris.remove(uriStr)
                    v2rayDelayCache.remove(uriStr)
                    saveV2rayUrisToPrefs()
                    renderV2raySubscriptionsUI()
                    renderSavedV2rayList()
                }
            }
            val rowFlagIv = ImageView(this).apply {
                scaleType = ImageView.ScaleType.FIT_CENTER
                layoutParams = LinearLayout.LayoutParams(dp(22), dp(22)).apply {
                    marginEnd = dp(8)
                }
            }
            bindFlagToViews(rowFlagCode, rowFlagIv, null)
            row.addView(rowFlagIv)
            row.addView(tv)
            row.addView(pingBtn)
            row.addView(moreBtn)
            row.addView(del)
            savedConfigsContainer.addView(row)
            v2rayManualNodeHolders.add(V2rayNodeRowHolder(uriStr, parsed, row, tv, pingBtn))
        }
        animateContainerChildrenStagger(savedConfigsContainer, maxAnimated = 6)
    }

    private fun buildIkev2DelayPayload(item: JSONObject): Pair<String, String?> {
        val id = item.optString("id", item.optString("host"))
        val host = item.optString("host", "").trim()
        val port = item.optInt("port", 4500).coerceIn(1, 65535)
        val srvId = item.optString("server_identity", "").trim()
        val user = item.optString("user", "").trim()
        val pass = item.optString("pass", "")
        if (host.isEmpty() || user.isEmpty() || pass.isEmpty()) {
            return id to null
        }

        val viaAether = false
        val autoCa = if (item.has("auto_ca")) item.optBoolean("auto_ca", true) else switchIkev2AutoCa.isChecked

        val payload = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "ikev2",
            regime = currentRegime,
            endpoint = "$host:$port",
            sni = srvId.ifEmpty { host },
            sharedSecret = pass,
            fragmentSize = 0,
            maxQps = qpsPerResolver,
            resolvers = effectiveActiveResolvers(),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = 20,
            warpCreds = null,
            savedWarpEndpoint = "",
            warpJunkCount = 0,
            warpDeepScan = isAetherDeepScanMode(),
            aetherScanMode = aetherScanMode,
            aetherProto = aetherProto,
            aetherTransport = aetherTransport,
            warpIpMode = warpScanIpMode,
            ikev2ServerIdentity = srvId,
            ikev2Host = host,
            ikev2Port = port,
            ikev2User = user,
            ikev2Pass = pass,
            ikev2ViaAether = viaAether,
            ikev2AutoCa = autoCa,
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue()
        )
        return id to payload
    }

    private fun styleIkev2PingButton(pingBtn: Button, delayStr: String?) {
        pingBtn.text = delayStr ?: "تست"
        val pingColor = when {
            delayStr == null || delayStr == "..." -> if (isDayTheme) "#0284C7" else "#38BDF8"
            delayStr.endsWith("ms") -> if (isDayTheme) "#059669" else "#34D399"
            else -> "#EF4444"
        }
        pingBtn.setTextColor(Color.parseColor(pingColor))
    }

    private fun updateIkev2SinglePingBadge(id: String, label: String) {
        ikev2DelayCache[id] = label
        ikev2RowHolders.forEach { h ->
            if (h.id == id) styleIkev2PingButton(h.pingBtn, label)
        }
    }

    private fun refreshIkev2SelectionHoldersOnly() {
        val rowBgNormal = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
            holdersLoop@ for (h in ikev2RowHolders) {
                val isSelected = selectedIkev2Id == h.id && selectedIkev2Id.isNotEmpty()
                h.row.setBackgroundResource(if (isSelected) rowBgSelected else rowBgNormal)
                val idTag = if (h.srvId.isNotEmpty() && h.srvId != h.host) " · ${h.srvId}" else ""
                val cleanName = RamerConfigEngine.stripFlagEmojis(h.name).ifEmpty { h.name }
                h.tv.text = "${if (isSelected) "✓ " else ""}$cleanName\n${h.host}:${h.port} (${h.user})$idTag"
            }
    }

    private fun testSingleIkev2Delay(item: JSONObject) {
        val (id, payload) = buildIkev2DelayPayload(item)
        if (payload == null) {
            updateIkev2SinglePingBadge(id, "ناقص")
            return
        }
        updateIkev2SinglePingBadge(id, "...")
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
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        updateIkev2SinglePingBadge(id, label)
                    }
                }
            }
        } catch (_: Throwable) {
        }
    }

    private fun pingIkev2ServersInBatchesOfThree(items: List<JSONObject>) {
        if (items.isEmpty()) return
        val prepared = items.map { buildIkev2DelayPayload(it) }
        val batchId = ++ikev2DelayBatchId
        val queue = mutableListOf<Pair<String, String>>()
        prepared.forEach { (id, payload) ->
            if (payload == null) {
                updateIkev2SinglePingBadge(id, "ناقص")
            } else {
                updateIkev2SinglePingBadge(id, "...")
                queue.add(id to payload)
            }
        }
        if (queue.isEmpty()) return

        Thread({
            val nextIdx = AtomicInteger(0)
            val workerCount = minOf(3, queue.size)
            val workers = (0 until workerCount).map {
                Thread({
                    while (batchId == ikev2DelayBatchId && !isFinishing && !isDestroyed) {
                        val idx = nextIdx.getAndIncrement()
                        if (idx >= queue.size) break
                        val (id, payload) = queue[idx]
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
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed) {
                                updateIkev2SinglePingBadge(id, label)
                            }
                        }
                    }
                }, "ramvpn-ikev2-ping-w$it")
            }
            workers.forEach { it.start() }
            workers.forEach { try { it.join() } catch (_: Throwable) {} }
        }, "ramvpn-ikev2-stream-ping").start()
    }

    private fun renderSavedIkev2List() {
        savedIkev2ServersContainer.removeAllViews()
        ikev2RowHolders.clear()
        if (savedIkev2Servers.isEmpty()) {
            val tv = TextView(this).apply {
                text = "هنوز سرور IKEv2 ذخیره نشده است؛ مشخصات را وارد کرده و «ذخیره در لیست سرورها» را بزنید."
                textSize = 11.5f
                setTextColor(Color.parseColor("#64748B"))
                setPadding(4, 6, 4, 6)
            }
            savedIkev2ServersContainer.addView(tv)
            return
        }
        val rowBgNormal = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
        val labelColor = if (isDayTheme) "#1E293B" else "#E2E8F0"
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        savedIkev2Servers.forEach { item ->
            val id = item.optString("id", item.optString("host"))
            val name = item.optString("name", "").ifEmpty { item.optString("host") }
            val host = item.optString("host", "")
            val port = item.optInt("port", 4500)
            val srvId = item.optString("server_identity", "")
            val user = item.optString("user", "")
            val pass = item.optString("pass", "")
            val autoCa = item.optBoolean("auto_ca", true)
            val isSelected = selectedIkev2Id == id && selectedIkev2Id.isNotEmpty()
            val delayStr = ikev2DelayCache[id]

            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = true
                isFocusable = true
                minimumHeight = (48 * d).toInt()
                setBackgroundResource(if (isSelected) rowBgSelected else rowBgNormal)
                setPadding((12 * d).toInt(), (10 * d).toInt(), (8 * d).toInt(), (10 * d).toInt())
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = (6 * d).toInt() }
                attachCardTapFeedback(this)
                setOnClickListener {
                    confirmApplyWhileConnected(
                        detail = "برای تغییر سرور IKEv2 به «$name» باید اتصال فعلی دوباره برقرار شود.",
                        onConfirmApply = {
                            selectedIkev2Id = id
                            ikev2ServerNameInput.setText(name)
                            legacyHostInput.setText(host)
                            legacyPortInput.setText(port.toString())
                            ikev2ServerIdentityInput.setText(srvId)
                            legacyUserInput.setText(user)
                            legacyPskInput.setText(pass)
                            suppressSettingChangePrompt = true
                            switchIkev2AutoCa.isChecked = autoCa
                            suppressSettingChangePrompt = false
                            legacyErrorText.visibility = View.GONE
                            saveLegacyInputs()
                            refreshIkev2SelectionHoldersOnly()

                            selectedProtocol = "relay"
                            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("relay", currentRegime)
                            saveSelectionPrefs()
                            updateProtocolUI()
                            updateRegimeUI()
                            if (connectionState == "disconnected") {
                                showInAppBanner("سرور «$name» انتخاب شد؛ در بخش «اتصال» دکمه اتصال را بزنید.")
                            }
                        }
                    )
                }
            }
            val tv = TextView(this).apply {
                val idTag = if (srvId.isNotEmpty() && srvId != host) " · $srvId" else ""
                val cleanName = RamerConfigEngine.stripFlagEmojis(name).ifEmpty { name }
                text = "${if (isSelected) "✓ " else ""}$cleanName\n$host:$port ($user)$idTag"
                textSize = 11.5f
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                isClickable = false
                isFocusable = false
                setTextColor(Color.parseColor(labelColor))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val qrBtn = Button(this).apply {
                text = "QR"
                textSize = 10f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (isDayTheme) "#4F46E5" else "#A5B4FC"))
                minWidth = 0
                minimumWidth = 0
                setPadding((8 * d).toInt(), 0, (8 * d).toInt(), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    (32 * d).toInt()
                ).apply { marginEnd = (4 * d).toInt() }
                setOnClickListener {
                    val encUser = URLEncoder.encode(user, "UTF-8")
                    val encPass = URLEncoder.encode(pass, "UTF-8")
                    val encName = URLEncoder.encode(name, "UTF-8")
                    val idQ = if (srvId.isNotEmpty()) "?identity=${URLEncoder.encode(srvId, "UTF-8")}&autoca=$autoCa" else "?autoca=$autoCa"
                    val ikeUri = "ikev2://$encUser:$encPass@$host:$port/$idQ#$encName"
                    showConfigShareDialog(name, ikeUri)
                }
            }
            val pingBtn = Button(this).apply {
                textSize = 10f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(dp(7), 0, dp(7), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(30)
                ).apply { marginEnd = dp(4) }
                styleIkev2PingButton(this, delayStr)
                setOnClickListener { testSingleIkev2Delay(item) }
            }
            val del = Button(this).apply {
                text = "✕"
                textSize = 11f
                setAllCaps(false)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor("#EF4444"))
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(0, 0, 0, 0)
                layoutParams = LinearLayout.LayoutParams(dp(30), dp(30))
                setOnClickListener {
                    savedIkev2Servers.removeAll { it.optString("id") == id }
                    ikev2DelayCache.remove(id)
                    if (selectedIkev2Id == id) selectedIkev2Id = ""
                    saveIkev2ServersToPrefs()
                    renderSavedIkev2List()
                }
            }
            val rowFlagCode = RamerConfigEngine.extractCountryCodeFromUriOrTag(
                rawUri = "",
                tag = name,
                host = host
            )
            val rowFlagIv = ImageView(this).apply {
                scaleType = ImageView.ScaleType.FIT_CENTER
                layoutParams = LinearLayout.LayoutParams(dp(22), dp(22)).apply {
                    marginEnd = dp(8)
                }
            }
            bindFlagToViews(rowFlagCode, rowFlagIv, null)
            row.addView(rowFlagIv)
            row.addView(tv)
            row.addView(qrBtn)
            row.addView(pingBtn)
            row.addView(del)
            savedIkev2ServersContainer.addView(row)
            ikev2RowHolders.add(Ikev2RowHolder(id, name, host, port, user, srvId, row, tv, pingBtn))
        }
        animateContainerChildrenStagger(savedIkev2ServersContainer, maxAnimated = 6)
    }

    private fun effectiveActiveResolvers(): List<String> {
        val cleaned = activeResolversList.filter { it in resolversList }.take(maxSelectedResolvers)
        if (cleaned.isNotEmpty()) return cleaned
        return resolversList.take(maxSelectedResolvers).ifEmpty { listOf("178.22.122.100") }
    }

    private fun refreshDnsConfigSection() {
        val baseEng = dnsEngine.removeSuffix("_ssh")
        val engButtons = listOf(
            "soar" to dnsEngineSoarBtn,
            "vaydns" to dnsEngineVaydnsBtn,
            "dnstt" to dnsEngineDnsttBtn,
            "sayedns" to dnsEngineSayeBtn,
            "doh" to dnsEngineDohBtn
        )
        engButtons.forEach { (key, btn) ->
            val active = baseEng == key
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }

        btnDnsTransportPicker.text = "بستر: ${dnsTransport.uppercase(Locale.US)}"
        btnDnsRecordTypePicker.text = "رکورد: ${dnsRecordType.ifEmpty { "خودکار" }}"
        btnDnsTcpModePicker.text = when (dnsTcpMode) {
            "only" -> "TCP: Only"
            "on" -> "TCP: ON"
            "off" -> "TCP: OFF"
            else -> "TCP: Auto"
        }
        btnDnsCountryPicker.text = "کشور: $dnsCountry"
        btnDnsResolverModePicker.text = if (dnsResolverMode == "fanout") "توزیع: Fanout" else "توزیع: RoundRobin"
        btnDnsDiscoveryListPicker.text = when (dnsDiscoveryList) {
            "app" -> "لیست: App"
            "custom" -> "لیست: Custom"
            else -> "لیست: Soar"
        }

        dnsEmptyServersHint.visibility = if (savedDnsProfiles.isEmpty()) View.VISIBLE else View.GONE
        savedDnsProfilesContainer.removeAllViews()
        val dDens = resources.displayMetrics.density
        savedDnsProfiles.forEach { prof ->
            val selected = prof.id == selectedDnsProfileId
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding((10 * dDens).toInt(), (8 * dDens).toInt(), (10 * dDens).toInt(), (8 * dDens).toInt())
                setBackgroundResource(if (selected) R.drawable.bg_card_accent else idleTileBgRes())
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = (8 * dDens).toInt() }
                setOnClickListener {
                    if (selectedDnsProfileId == prof.id) {
                        selectedDnsProfileId = ""
                    } else {
                        selectedDnsProfileId = prof.id
                        applyDnsProfileToForm(prof)
                    }
                    val pArr = JSONArray().apply { savedDnsProfiles.forEach { put(RamerConfigEngine.dnsProfileToJson(it)) } }
                    appPrefs().edit()
                        .putString(KEY_SELECTED_DNS_PROFILE_ID, selectedDnsProfileId)
                        .putString(KEY_SAVED_DNS_PROFILES, pArr.toString())
                        .apply()
                    refreshDnsConfigSection()
                    updateProtocolUI()
                }
            }
            val labelCol = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val rrTag = if (prof.recordType.isNotEmpty()) " · ${prof.recordType}" else ""
            val activeCntForRow = if (prof.activeResolvers.isNotEmpty()) prof.activeResolvers.size else minOf(prof.resolvers.size, prof.maxSelectedResolvers)
            val titleTv = TextView(this).apply {
                text = "${if (selected) "✓ " else ""}${prof.name} · ${prof.engine.uppercase(Locale.US)}$rrTag"
                textSize = 12f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                setTextColor(Color.parseColor(if (selected) "#6EE7B7" else idleTileTextHex()))
            }
            val subTv = TextView(this).apply {
                text = "${prof.domain.ifEmpty { prof.dohUrl.ifEmpty { "DoH / بدون دامنه" } }} · ${toPersianDigits(activeCntForRow)} فعال از ${toPersianDigits(prof.resolvers.size)} ریزالور"
                textSize = 10.5f
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                setTextColor(Color.parseColor(if (selected) "#A7F3D0" else (if (isDayTheme) "#475569" else "#94A3B8")))
            }
            labelCol.addView(titleTv)
            labelCol.addView(subTv)
            val menuBtn = Button(this).apply {
                text = "⋮"
                textSize = 16f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                isAllCaps = false
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (selected) "#FFFFFF" else idleTileTextHex()))
                minWidth = 0
                minimumWidth = 0
                setPadding((10 * dDens).toInt(), 0, (10 * dDens).toInt(), 0)
                layoutParams = LinearLayout.LayoutParams(
                    (36 * dDens).toInt(),
                    (34 * dDens).toInt()
                ).apply { marginStart = (6 * dDens).toInt() }
                setOnClickListener {
                    openDnsServerSettingsModal(prof)
                }
            }
            row.addView(labelCol)
            row.addView(menuBtn)
            savedDnsProfilesContainer.addView(row)
        }

        val activeTargetProf = savedDnsProfiles.firstOrNull { it.id == selectedDnsProfileId }
        dnsSearchServerTargetText.text = if (activeTargetProf != null) {
            "سرور انتخاب‌شده: «${activeTargetProf.name}» — ریزالورهای یافت‌شده را تیک بزنید تا به این سرور اضافه شوند."
        } else {
            "حالت آزاد: هیچ سروری انتخاب نشده — ریزالورها بدون نیاز به سرور جستجو، بررسی و کپی می‌شوند."
        }
        dnsSearchServerTargetText.setTextColor(Color.parseColor(if (activeTargetProf != null) (if (isDayTheme) "#047857" else "#6EE7B7") else (if (isDayTheme) "#475569" else "#94A3B8")))
        renderDnsSearchResults()

        if (activeResolversList.isEmpty() && resolversList.isNotEmpty()) {
            activeResolversList.addAll(resolversList.take(maxSelectedResolvers))
        }
        val activeSet = activeResolversList.filter { it in resolversList }.take(maxSelectedResolvers).toMutableSet()
        if (activeSet.isEmpty() && resolversList.isNotEmpty()) {
            activeSet.add(resolversList.first())
            activeResolversList.clear()
            activeResolversList.addAll(activeSet)
        }

        fun syncDnsActiveSummaryText() {
            val curActive = activeResolversList.count { it in resolversList }
            dnsActiveResolversSummary.text = "فعال: ${toPersianDigits(curActive)} از حداکثر ${toPersianDigits(maxSelectedResolvers)} ریزالور (کل مخزن: ${toPersianDigits(resolversList.size)}) · برای انتخاب ضربه بزنید"
        }
        syncDnsActiveSummaryText()

        resolversContainer.removeAllViews()
        val ipColor = if (isDayTheme) "#1E293B" else "#E2E8F0"
        val subColor = if (isDayTheme) "#475569" else "#94A3B8"
        val accentPingColor = if (isDayTheme) "#0369A1" else "#38BDF8"
        val rowBgNormal = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()

        val limitBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(6), dp(8), dp(6))
            setBackgroundResource(if (isDayTheme) R.drawable.bg_section_glass_day else R.drawable.bg_section_glass)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(6) }
        }
        val limitTitleTv = TextView(this).apply {
            text = "تعداد انتخابی مجاز: ${toPersianDigits(maxSelectedResolvers)}"
            textSize = 11.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(ipColor))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        fun persistActiveResolversPrefs() {
            val allArr = JSONArray().apply { resolversList.forEach { put(it) } }
            val actArr = JSONArray().apply { activeResolversList.filter { it in resolversList }.take(maxSelectedResolvers).forEach { put(it) } }
            val targetId = editingDnsProfileId.ifEmpty { selectedDnsProfileId }
            val idx = savedDnsProfiles.indexOfFirst { it.id == targetId }
            if (idx >= 0) {
                savedDnsProfiles[idx] = savedDnsProfiles[idx].copy(
                    resolvers = resolversList.toList(),
                    activeResolvers = activeResolversList.filter { it in resolversList }.take(maxSelectedResolvers),
                    maxSelectedResolvers = maxSelectedResolvers
                )
            }
            val pArr = JSONArray().apply { savedDnsProfiles.forEach { put(RamerConfigEngine.dnsProfileToJson(it)) } }
            appPrefs().edit()
                .putString(KEY_DNS_RESOLVERS_LIST, allArr.toString())
                .putString(KEY_DNS_ACTIVE_RESOLVERS_LIST, actArr.toString())
                .putInt(KEY_DNS_MAX_SELECTED_RESOLVERS, maxSelectedResolvers)
                .putString(KEY_SAVED_DNS_PROFILES, pArr.toString())
                .apply()
        }
        val btnDecLimit = Button(this).apply {
            text = "−"
            textSize = 13f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(ipColor))
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(30)).apply { marginEnd = dp(4) }
            setPadding(0, 0, 0, 0)
            setOnClickListener {
                if (maxSelectedResolvers > 1) {
                    maxSelectedResolvers--
                    while (activeResolversList.size > maxSelectedResolvers) {
                        activeResolversList.removeAt(activeResolversList.lastIndex)
                    }
                    persistActiveResolversPrefs()
                    refreshDnsConfigSection()
                    updateProtocolUI()
                }
            }
        }
        val btnIncLimit = Button(this).apply {
            text = "+"
            textSize = 13f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(ipColor))
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(30)).apply { marginEnd = dp(6) }
            setPadding(0, 0, 0, 0)
            setOnClickListener {
                if (maxSelectedResolvers < 12) {
                    maxSelectedResolvers++
                    while (activeResolversList.size < maxSelectedResolvers) {
                        val nextCandidate = resolversList.firstOrNull { it !in activeResolversList } ?: break
                        activeResolversList.add(nextCandidate)
                    }
                    persistActiveResolversPrefs()
                    refreshDnsConfigSection()
                    updateProtocolUI()
                }
            }
        }
        val btnAutoPickTop = Button(this).apply {
            text = "بهترین‌ها"
            textSize = 10.5f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
            setPadding(dp(8), 0, dp(8), 0)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(30))
            setOnClickListener {
                val sorted = resolversList.sortedWith(
                    compareBy<String> { ip ->
                        val badge = resolverPingCache[ip.substringBefore(":")] ?: resolverPingCache[ip]
                        when {
                            badge != null && badge.startsWith("✓") -> 0
                            badge != null && badge.contains("ms") -> 1
                            badge == "ناموفق" -> 3
                            else -> 2
                        }
                    }.thenBy { ip ->
                        val badge = resolverPingCache[ip.substringBefore(":")] ?: resolverPingCache[ip]
                        Regex("(\\d+)\\s*ms").find(badge ?: "")?.groupValues?.getOrNull(1)?.toLongOrNull() ?: 99999L
                    }
                )
                activeResolversList.clear()
                activeResolversList.addAll(sorted.take(maxSelectedResolvers))
                persistActiveResolversPrefs()
                refreshDnsConfigSection()
                updateProtocolUI()
                showInAppBanner("${toPersianDigits(activeResolversList.size)} ریزالور برتر فعال شدند.")
            }
        }
        limitBar.addView(limitTitleTv)
        limitBar.addView(btnDecLimit)
        limitBar.addView(btnIncLimit)
        limitBar.addView(btnAutoPickTop)
        resolversContainer.addView(limitBar)

        data class ResolverRowRef(val ip: String, val row: LinearLayout, val tv: TextView)
        val rowRefs = mutableListOf<ResolverRowRef>()
        fun updateResolverRowVisual(ref: ResolverRowRef) {
            val active = ref.ip in activeResolversList
            ref.row.setBackgroundResource(if (active) rowBgSelected else rowBgNormal)
            val displayAddr = if (ref.ip.contains(":") || ref.ip.contains("/")) ref.ip else "${ref.ip}:53"
            ref.tv.text = "${if (active) "✓ " else "○ "}$displayAddr"
            ref.tv.setTextColor(Color.parseColor(if (active) (if (isDayTheme) "#047857" else "#6EE7B7") else ipColor))
        }

        resolversList.take(120).forEach { ip ->
            val cleanIpKey = ip.substringBefore(":")
            val pingBadge = resolverPingCache[cleanIpKey] ?: resolverPingCache[ip]
            val active = ip in activeResolversList
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = true
                isFocusable = true
                minimumHeight = dp(46)
                setBackgroundResource(if (active) rowBgSelected else rowBgNormal)
                setPadding(dp(10), dp(8), dp(6), dp(8))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(4) }
                attachCardTapFeedback(this)
            }
            val displayAddr = if (ip.contains(":") || ip.contains("/")) ip else "$ip:53"
            val tv = TextView(this).apply {
                text = "${if (active) "✓ " else "○ "}$displayAddr"
                textSize = 11.5f
                isClickable = false
                isFocusable = false
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(Color.parseColor(if (active) (if (isDayTheme) "#047857" else "#6EE7B7") else ipColor))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val ref = ResolverRowRef(ip, row, tv)
            rowRefs.add(ref)
            row.setOnClickListener {
                if (ip in activeResolversList) {
                    if (activeResolversList.size <= 1) {
                        showInAppBanner("حداقل ۱ ریزالور باید فعال بماند.", isError = true)
                        return@setOnClickListener
                    }
                    activeResolversList.remove(ip)
                } else {
                    if (activeResolversList.size >= maxSelectedResolvers) {
                        showInAppBanner("حداکثر ${toPersianDigits(maxSelectedResolvers)} ریزالور فعال مجاز است؛ یکی را غیرفعال کنید یا سقف انتخاب را افزایش دهید.", isError = true)
                        return@setOnClickListener
                    }
                    activeResolversList.add(ip)
                }
                persistActiveResolversPrefs()
                updateResolverRowVisual(ref)
                syncDnsActiveSummaryText()
                val auditNow = RamerConfigEngine.evaluateSafetyGuardrails(
                    SafetyGuardrailsState(
                        domesticSplitTunnel = chkDomesticSplit.isChecked,
                        enforceE2eEncryption = true,
                        killSwitch = chkKillSwitch.isChecked,
                        adBlocker = chkAdBlocker.isChecked,
                        dnsLeakProtection = chkKillSwitch.isChecked
                    ),
                    qpsPerResolver,
                    effectiveActiveResolvers().size
                )
                safetyScoreText.text = "ایمنی: ${auditNow.passedCount} از ${auditNow.totalChecks}"
                batteryImpactText.text = "باتری: ${auditNow.batteryImpactLabel}"
                updateProtocolUI()
            }
            val pingBtn = Button(this).apply {
                text = pingBadge ?: "پینگ"
                textSize = 10.5f
                isAllCaps = false
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(
                    if (pingBadge != null && pingBadge.startsWith("✓")) "#10B981"
                    else if (pingBadge == "ناموفق") "#EF4444"
                    else accentPingColor
                ))
                minWidth = 0
                minimumWidth = 0
                setPadding(dp(8), 0, dp(8), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(30)
                ).apply { marginEnd = dp(4) }
                setOnClickListener {
                    resolverPingCache[cleanIpKey] = "..."
                    text = "..."
                    val singleProf = RamerConfigEngine.buildNativeTunnelProfile(
                        mode = "dns",
                        regime = "direct",
                        endpoint = ip,
                        sni = "cloudflare-dns.com",
                        sharedSecret = tunnelDomainInput.text.toString().trim(),
                        fragmentSize = 5,
                        maxQps = qpsPerResolver,
                        resolvers = listOf(ip),
                        domesticSplit = chkDomesticSplit.isChecked,
                        enforceE2E = true,
                        antiAmp = true,
                        dnsEngine = dnsEngine,
                        dnsDomain = tunnelDomainInput.text.toString().trim(),
                        dnsPubKey = dnsPubKeyInput.text.toString().trim(),
                        dnsTransport = dnsTransport,
                        dnsTcpMode = dnsTcpMode,
                        dnsRecordType = dnsRecordType,
                        dnsDiscoveryList = "single",
                        dnsDiscovery = false
                    )
                    Thread({
                        val rawResp = try {
                            RamerNative.scanDnsResolvers(singleProf)
                        } catch (_: Throwable) {
                            ""
                        }
                        var nextLabel = "ناموفق"
                        try {
                            val obj = JSONObject(rawResp)
                            val arr = obj.optJSONArray("resolvers")
                            if (obj.optBoolean("ok", false) && arr != null && arr.length() > 0) {
                                val first = arr.optJSONObject(0)
                                val rttMs = first?.optLong("rtt_ms", 0L) ?: 0L
                                val verified = first?.optBoolean("verified", false) ?: false
                                nextLabel = if (verified) "✓ ${rttMs} ms" else "${rttMs} ms"
                            }
                        } catch (_: Throwable) {
                        }
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed) {
                                resolverPingCache[cleanIpKey] = nextLabel
                                text = nextLabel
                                setTextColor(Color.parseColor(
                                    if (nextLabel.startsWith("✓")) "#10B981"
                                    else if (nextLabel == "ناموفق") "#EF4444"
                                    else accentPingColor
                                ))
                            }
                        }
                    }, "ramvpn-dns-single-ping").start()
                }
            }
            val del = Button(this).apply {
                text = "✕"
                textSize = 11f
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor("#EF4444"))
                minWidth = 0
                minimumWidth = 0
                setPadding(dp(8), 0, dp(8), 0)
                layoutParams = LinearLayout.LayoutParams(dp(34), dp(30))
                isEnabled = resolversList.size > 1
                setOnClickListener {
                    if (resolversList.size > 1) {
                        resolversList.remove(ip)
                        activeResolversList.remove(ip)
                        if (activeResolversList.isEmpty() && resolversList.isNotEmpty()) {
                            activeResolversList.add(resolversList.first())
                        }
                        persistActiveResolversPrefs()
                        refreshDnsConfigSection()
                    }
                }
            }
            row.addView(tv)
            row.addView(pingBtn)
            row.addView(del)
            resolversContainer.addView(row)
        }
        if (resolversList.size > 120) {
            val moreTv = TextView(this).apply {
                text = "+ ${toPersianDigits(resolversList.size - 120)} ریزالور دیگر در مخزن آماده است"
                textSize = 10.5f
                setTextColor(Color.parseColor(subColor))
                setPadding(dp(6), dp(6), dp(6), dp(2))
            }
            resolversContainer.addView(moreTv)
        }

        val audit = RamerConfigEngine.evaluateSafetyGuardrails(
            SafetyGuardrailsState(
                domesticSplitTunnel = chkDomesticSplit.isChecked,
                enforceE2eEncryption = true,
                killSwitch = chkKillSwitch.isChecked,
                adBlocker = chkAdBlocker.isChecked,
                dnsLeakProtection = chkKillSwitch.isChecked
            ),
            qpsPerResolver,
            effectiveActiveResolvers().size
        )
        safetyScoreText.text = "ایمنی: ${audit.passedCount} از ${audit.totalChecks}"
        batteryImpactText.text = "باتری: ${audit.batteryImpactLabel}"
    }

    private fun updateBottomScanPresetUI() {
        if (!::btnScanPreset500.isInitialized) return
        val presetButtons = listOf(
            500 to btnScanPreset500,
            10000 to btnScanPreset10k,
            100000 to btnScanPreset100k,
            1000000 to btnScanPreset1m,
            -1 to btnScanPresetAll,
            -2 to btnScanPresetCustom
        )
        presetButtons.forEach { (key, btn) ->
            val active = dnsScanLimitPreset == key
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else if (key == -1) (if (isDayTheme) "#0369A1" else "#38BDF8") else idleTileTextHex()
            )
        }
        dnsScanCustomCountInput.visibility = if (dnsScanLimitPreset == -2) View.VISIBLE else View.GONE
        btnDnsScanSourcePicker.text = when (dnsScanSource) {
            "slipnet" -> "منبع: SlipNet (~۶۰K)"
            "ir" -> "منبع: رنج‌های ایران (~۳.۹M)"
            "custom" -> "منبع: فایل / لیست سفارشی"
            else -> "منبع: استخر کامل (~۵.۳M)"
        }
        btnDnsScanWorkersPicker.text = "سرعت: ${toPersianDigits(dnsScanWorkers)} رشته"
    }

    private fun activeSearchTargetProfile(): DnsTunnelProfile {
        return savedDnsProfiles.firstOrNull { it.id == selectedDnsProfileId }
            ?: savedDnsProfiles.firstOrNull()
            ?: DnsTunnelProfile(
                id = "dns_active_tmp",
                name = tunnelDomainInput.text.toString().trim().ifEmpty { "سرور DNS" },
                engine = dnsEngine,
                domain = tunnelDomainInput.text.toString().trim(),
                pubKey = dnsPubKeyInput.text.toString().trim(),
                dohUrl = dnsDohUrlInput.text.toString().trim(),
                transport = dnsTransport,
                tcpMode = dnsTcpMode,
                recordType = dnsRecordType,
                discoveryEnabled = switchDnsBundledIr.isChecked,
                discoveryCountry = dnsCountry,
                discoveryList = dnsDiscoveryList,
                maxSelectedResolvers = maxSelectedResolvers.coerceIn(1, 12),
                qpsPerResolver = qpsPerResolver.coerceIn(1, 10)
            )
    }

    private fun persistSavedDnsProfilesOnly() {
        val pArr = JSONArray().apply { savedDnsProfiles.forEach { put(RamerConfigEngine.dnsProfileToJson(it)) } }
        val rArr = JSONArray().apply { resolversList.forEach { put(it) } }
        val actArr = JSONArray().apply { activeResolversList.forEach { put(it) } }
        appPrefs().edit()
            .putString(KEY_SELECTED_DNS_PROFILE_ID, selectedDnsProfileId)
            .putString(KEY_SAVED_DNS_PROFILES, pArr.toString())
            .putString(KEY_DNS_RESOLVERS_LIST, rArr.toString())
            .putString(KEY_DNS_ACTIVE_RESOLVERS_LIST, actArr.toString())
            .apply()
    }

    private fun addSearchResolversToTargetServer(chosenIps: List<String>) {
        val cleanChosen = chosenIps.map { it.trim().substringBefore(":") }.filter { it.isNotEmpty() }.distinct()
        if (cleanChosen.isEmpty()) {
            showInAppBanner("ریزالوری برای افزودن انتخاب نشده است.", isError = true)
            return
        }
        var targetIdx = savedDnsProfiles.indexOfFirst { it.id == selectedDnsProfileId }
        if (targetIdx < 0 && savedDnsProfiles.isNotEmpty()) {
            targetIdx = 0
            selectedDnsProfileId = savedDnsProfiles[0].id
        }
        if (targetIdx < 0) {
            showInAppBanner("ابتدا یک سرور DNS بسازید یا از لیست بسازید.", isError = true)
            return
        }
        val targetProf = savedDnsProfiles[targetIdx]
        val mergedResolvers = (cleanChosen + targetProf.resolvers).distinct().take(256)
        val mergedActive = (cleanChosen + targetProf.activeResolvers)
            .filter { it in mergedResolvers }
            .distinct()
            .take(targetProf.maxSelectedResolvers.coerceIn(1, 12))
        val updatedProf = targetProf.copy(resolvers = mergedResolvers, activeResolvers = mergedActive)
        savedDnsProfiles[targetIdx] = updatedProf
        selectedDnsProfileId = updatedProf.id
        applyDnsProfileToForm(updatedProf)
        persistSavedDnsProfilesOnly()
        refreshDnsConfigSection()
        updateProtocolUI()
        showInAppBanner("✓ ${toPersianDigits(cleanChosen.size)} ریزالور به سرور «${updatedProf.name}» اضافه شد.")
    }

    private fun buildServerPingProfileForIp(targetProf: DnsTunnelProfile, ip: String): String {
        val effBase = targetProf.engine.removeSuffix("_ssh")
        return RamerConfigEngine.buildNativeTunnelProfile(
            mode = "dns",
            regime = "direct",
            endpoint = ip,
            sni = "cloudflare-dns.com",
            sharedSecret = targetProf.domain,
            fragmentSize = 5,
            maxQps = targetProf.qpsPerResolver.coerceIn(1, 10),
            resolvers = listOf(ip),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            dnsEngine = targetProf.engine,
            dnsDomain = targetProf.domain,
            dnsPubKey = targetProf.pubKey,
            dnsDoHUrl = targetProf.dohUrl,
            dnsTransport = if (effBase == "doh") "doh" else targetProf.transport,
            dnsTcpMode = targetProf.tcpMode,
            dnsRecordType = targetProf.recordType,
            dnsPayloadSize = targetProf.dnsPayloadSize,
            dnsMaxQname = targetProf.maxQnameLen,
            dnsMaxLabels = targetProf.maxNumLabels,
            dnsClientIdSize = targetProf.clientIdSize,
            dnsRps = targetProf.rps,
            dnsIdleTimeoutSec = targetProf.idleTimeoutSec,
            dnsKeepaliveSec = targetProf.keepaliveSec,
            dnsUdpTimeoutMs = targetProf.udpTimeoutMs,
            dnsMaxAnswer = targetProf.maxAnswer,
            dnsSafeQname = targetProf.safeQname,
            dnsCountry = targetProf.discoveryCountry,
            dnsDiscoveryList = targetProf.discoveryList,
            dnsResolverMode = targetProf.resolverMode,
            dnsDnsttCompat = effBase == "dnstt" || effBase == "sayedns",
            dnsDiscovery = false,
            dnsSocksUser = targetProf.socksUser,
            dnsSocksPass = targetProf.socksPass,
            dnsSshEnabled = targetProf.sshEnabled && effBase != "doh",
            dnsSshHost = targetProf.sshHost,
            dnsSshPort = targetProf.sshPort,
            dnsSshUser = targetProf.sshUser,
            dnsSshPass = targetProf.sshPass,
            dnsSshPrivKey = targetProf.sshPrivKey,
            dnsSshPassphrase = targetProf.sshPassphrase,
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue()
        )
    }

    private fun testSingleSearchResolverOnServer(item: JSONObject) {
        val addr = item.optString("addr", "").trim().substringBefore(":")
        if (addr.isEmpty()) return
        val targetProf = activeSearchTargetProfile()
        val effBase = targetProf.engine.removeSuffix("_ssh")
        if (effBase != "doh" && targetProf.domain.trim().isEmpty()) {
            showInAppBanner("برای تست روی سرور ابتدا دامنه NS سرور را مشخص کنید.", isError = true)
            return
        }
        showInAppBanner("در حال تست $addr روی سرور «${targetProf.name}»...")
        val pingProfile = buildServerPingProfileForIp(targetProf, addr)
        Thread({
            val rawResp = try {
                RamerNative.pingDnsConfig(pingProfile)
            } catch (t: Throwable) {
                JSONObject().put("ok", false).put("error", t.message ?: "خطای بومی").toString()
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                try {
                    val obj = JSONObject(rawResp)
                    val ok = obj.optBoolean("ok", false)
                    val rtt = obj.optLong("delay_ms", 0L)
                    if (ok) {
                        item.put("verified", true)
                        item.put("server_failed", false)
                        if (rtt > 0L) item.put("rtt_ms", rtt)
                        resolverPingCache[addr] = "✓ ${if (rtt > 0L) rtt else item.optLong("rtt_ms", 1L)} ms"
                        showInAppBanner("✓ ریزالور $addr روی «${targetProf.name}» پاسخ داد (${rtt} ms).")
                    } else {
                        item.put("verified", false)
                        item.put("server_failed", true)
                        resolverPingCache[addr] = "ناموفق"
                        showInAppBanner("✕ $addr روی سرور «${targetProf.name}» ناموفق بود: ${obj.optString("error", "تایم‌اوت")}", isError = true)
                    }
                } catch (_: Throwable) {
                    item.put("server_failed", true)
                    showInAppBanner("پاسخ تست سرور قابل خواندن نبود.", isError = true)
                }
                renderDnsSearchResults()
            }
        }, "ramvpn-dns-search-item-server-test").start()
    }

    private fun testSingleSearchResolverDirectPing(item: JSONObject) {
        val addr = item.optString("addr", "").trim().substringBefore(":")
        if (addr.isEmpty()) return
        val targetProf = activeSearchTargetProfile()
        showInAppBanner("در حال تست پینگ مستقیم $addr ...")
        val singleProf = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "dns",
            regime = "direct",
            endpoint = addr,
            sni = "cloudflare-dns.com",
            sharedSecret = targetProf.domain,
            fragmentSize = 5,
            maxQps = qpsPerResolver,
            resolvers = listOf(addr),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            dnsEngine = targetProf.engine,
            dnsDomain = targetProf.domain,
            dnsPubKey = targetProf.pubKey,
            dnsTransport = targetProf.transport,
            dnsTcpMode = targetProf.tcpMode,
            dnsRecordType = targetProf.recordType,
            dnsDiscoveryList = "single",
            dnsDiscovery = false
        )
        Thread({
            val rawResp = try {
                RamerNative.scanDnsResolvers(singleProf)
            } catch (_: Throwable) {
                ""
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                try {
                    val obj = JSONObject(rawResp)
                    val arr = obj.optJSONArray("resolvers")
                    if (obj.optBoolean("ok", false) && arr != null && arr.length() > 0) {
                        val first = arr.optJSONObject(0)
                        val rttMs = first?.optLong("rtt_ms", 0L) ?: 0L
                        val verified = first?.optBoolean("verified", false) ?: false
                        val tcpSup = first?.optBoolean("tcp_supported", false) ?: false
                        if (rttMs > 0L) item.put("rtt_ms", rttMs)
                        item.put("verified", verified)
                        item.put("tcp_supported", tcpSup)
                        item.put("server_failed", false)
                        resolverPingCache[addr] = if (verified) "✓ ${rttMs} ms" else "${rttMs} ms"
                        showInAppBanner("✓ پینگ $addr: ${rttMs} ms${if (verified) " (تأیید دامنه)" else ""}")
                    } else {
                        item.put("verified", false)
                        item.put("server_failed", true)
                        resolverPingCache[addr] = "ناموفق"
                        showInAppBanner("✕ پینگ مستقیم $addr پاسخ نداد.", isError = true)
                    }
                } catch (_: Throwable) {
                    showInAppBanner("خطا در خواندن نتیجه پینگ.", isError = true)
                }
                renderDnsSearchResults()
            }
        }, "ramvpn-dns-search-direct-ping").start()
    }

    private fun showFullScreenDnsResolverScannerDialog() {
        val lang = currentLang
        val tr = { k: String -> AppI18n.dnsScannerText(lang, k) }
        val isRtl = AppI18n.isRtl(lang)
        val day = isDayTheme
        val bgHex = if (day) "#F8FAFC" else "#070B14"
        val cardHex = if (day) "#FFFFFF" else "#0F172A"
        val borderHex = if (day) "#CBD5E1" else "#1E293B"
        val textHex = if (day) "#0F172A" else "#F8FAFC"
        val subHex = if (day) "#475569" else "#94A3B8"
        val accentHex = if (day) "#0D9488" else "#2DD4BF"
        val okHex = if (day) "#059669" else "#34D399"
        val errHex = if (day) "#DC2626" else "#F87171"

        val dialog = Dialog(this, android.R.style.Theme_NoTitleBar_Fullscreen)
        var dialogScanning = false
        var scanStartMs = 0L
        var activeSource = dnsScanSource.ifEmpty { "all" }
        var activeLimit = 5000
        var activeWorkers = dnsScanWorkers.coerceIn(16, 256)
        val localResults = mutableListOf<JSONObject>()

        val dp = { v: Int -> (v * resources.displayMetrics.density).toInt() }
        val makeCardBg = { fill: String, stroke: String, r: Int ->
            GradientDrawable().apply {
                setColor(Color.parseColor(fill))
                setStroke(dp(1), Color.parseColor(stroke))
                cornerRadius = dp(r).toFloat()
            }
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = if (isRtl) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR
            setBackgroundColor(Color.parseColor(bgHex))
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }

        // Top Bar
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        titleWrap.addView(TextView(this).apply {
            text = tr("title")
            setTextColor(Color.parseColor(textHex))
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
        })
        titleWrap.addView(TextView(this).apply {
            text = tr("subtitle")
            setTextColor(Color.parseColor(subHex))
            textSize = 11.5f
        })
        header.addView(titleWrap)

        val closeBtn = Button(this).apply {
            text = tr("close")
            isAllCaps = false
            setTextColor(Color.parseColor(errHex))
            background = makeCardBg(cardHex, borderHex, 10)
            textSize = 12f
            setPadding(dp(12), dp(6), dp(12), dp(6))
        }
        header.addView(closeBtn)
        root.addView(header)

        // Controls Card
        val ctrlCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = makeCardBg(cardHex, borderHex, 14)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
        }
        val ctrlRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val srcBtn = Button(this).apply {
            isAllCaps = false
            textSize = 11f
            setTextColor(Color.parseColor(textHex))
            background = makeCardBg(bgHex, borderHex, 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(38), 1.15f).apply { marginEnd = dp(4) }
        }
        val limitBtn = Button(this).apply {
            isAllCaps = false
            textSize = 11f
            setTextColor(Color.parseColor(textHex))
            background = makeCardBg(bgHex, borderHex, 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(38), 0.9f).apply { marginEnd = dp(4) }
        }
        val workersBtn = Button(this).apply {
            isAllCaps = false
            textSize = 11f
            setTextColor(Color.parseColor(textHex))
            background = makeCardBg(bgHex, borderHex, 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(38), 0.9f)
        }
        ctrlRow.addView(srcBtn)
        ctrlRow.addView(limitBtn)
        ctrlRow.addView(workersBtn)
        ctrlCard.addView(ctrlRow)

        val cidrInput = EditText(this).apply {
            hint = tr("cidr_hint")
            setTextColor(Color.parseColor(textHex))
            setHintTextColor(Color.parseColor(subHex))
            textSize = 12f
            textDirection = View.TEXT_DIRECTION_LTR
            background = makeCardBg(bgHex, borderHex, 8)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            visibility = if (activeSource == "cidr") View.VISIBLE else View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        ctrlCard.addView(cidrInput)

        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        val startBtn = Button(this).apply {
            text = tr("start")
            isAllCaps = false
            setTextColor(Color.WHITE)
            background = makeCardBg(accentHex, accentHex, 10)
            textSize = 12.5f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1.4f).apply { marginEnd = dp(6) }
        }
        val stopBtn = Button(this).apply {
            text = tr("stop")
            isAllCaps = false
            setTextColor(Color.parseColor(errHex))
            background = makeCardBg(bgHex, errHex, 10)
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 0.7f)
        }
        actionRow.addView(startBtn)
        actionRow.addView(stopBtn)
        ctrlCard.addView(actionRow)
        root.addView(ctrlCard)

        // Progress + Stats Row
        val progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 1000
            progress = 0
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(7)
            ).apply { topMargin = dp(10) }
        }
        root.addView(progressBar)

        val statusTv = TextView(this).apply {
            text = tr("ready")
            setTextColor(Color.parseColor(subHex))
            textSize = 11.5f
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        }
        root.addView(statusTv)

        val statsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        fun makeStatBox(label: String): TextView {
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                background = makeCardBg(cardHex, borderHex, 10)
                setPadding(dp(6), dp(8), dp(6), dp(8))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(4)
                }
            }
            val valTv = TextView(this).apply {
                text = "0"
                setTextColor(Color.parseColor(textHex))
                textSize = 14f
                setTypeface(null, Typeface.BOLD)
            }
            box.addView(valTv)
            box.addView(TextView(this).apply {
                text = label
                setTextColor(Color.parseColor(subHex))
                textSize = 10f
            })
            statsRow.addView(box)
            return valTv
        }
        val statTested = makeStatBox(tr("stat_tested"))
        val statFound = makeStatBox(tr("stat_found"))
        val statSpeed = makeStatBox(tr("stat_speed"))
        val statElapsed = makeStatBox(tr("stat_elapsed"))
        root.addView(statsRow)

        // Results Export Row
        val exportRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        val addTopBtn = Button(this).apply {
            text = tr("add_top")
            isAllCaps = false
            textSize = 11f
            setTextColor(Color.WHITE)
            background = makeCardBg(accentHex, accentHex, 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(36), 1f).apply { marginEnd = dp(4) }
        }
        val copyAllBtn = Button(this).apply {
            text = tr("copy_all")
            isAllCaps = false
            textSize = 11f
            setTextColor(Color.parseColor(okHex))
            background = makeCardBg(cardHex, borderHex, 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(36), 1f).apply { marginEnd = dp(4) }
        }
        val saveFileBtn = Button(this).apply {
            text = tr("save_file")
            isAllCaps = false
            textSize = 11f
            setTextColor(Color.parseColor(accentHex))
            background = makeCardBg(cardHex, borderHex, 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(36), 1f)
        }
        exportRow.addView(addTopBtn)
        exportRow.addView(copyAllBtn)
        exportRow.addView(saveFileBtn)
        root.addView(exportRow)

        root.addView(TextView(this).apply {
            text = tr("tap_hint")
            setTextColor(Color.parseColor(subHex))
            textSize = 10.5f
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8); bottomMargin = dp(4) }
        })

        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        val listContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        scroll.addView(listContainer)
        root.addView(scroll)

        fun updateControlLabels() {
            val srcLbl = when (activeSource) {
                "ir" -> tr("src_ir")
                "custom" -> tr("src_custom")
                "cidr" -> tr("src_cidr")
                else -> tr("src_full")
            }
            srcBtn.text = "${tr("source")}: $srcLbl"
            limitBtn.text = "${tr("limit")}: $activeLimit"
            workersBtn.text = "${tr("workers")}: $activeWorkers"
            cidrInput.visibility = if (activeSource == "cidr") View.VISIBLE else View.GONE
        }
        updateControlLabels()

        fun addIpsToActiveDnsServer(ips: List<String>) {
            val clean = ips.map { it.trim().substringBefore(":") }.filter { it.isNotEmpty() }.distinct()
            if (clean.isEmpty()) return
            val targetIdx = savedDnsProfiles.indexOfFirst { it.id == selectedDnsProfileId }
            if (targetIdx < 0) {
                val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("dns_resolvers", clean.joinToString("\n")))
                showInAppBanner(tr("copied_ok"))
                return
            }
            val targetProf = savedDnsProfiles[targetIdx]
            val merged = (clean + targetProf.resolvers).distinct().take(256)
            val mergedActive = (clean + targetProf.activeResolvers).filter { it in merged }.distinct().take(targetProf.maxSelectedResolvers.coerceIn(1, 12))
            val updated = targetProf.copy(resolvers = merged, activeResolvers = mergedActive)
            savedDnsProfiles[targetIdx] = updated
            applyDnsProfileToForm(updated)
            persistSavedDnsProfilesOnly()
            refreshDnsConfigSection()
            updateProtocolUI()
            showInAppBanner("${tr("added_ok")} (${clean.size})")
        }

        fun renderResults() {
            listContainer.removeAllViews()
            val sorted = localResults.sortedBy { it.optLong("rtt_ms", 9999L).let { r -> if (r <= 0L) 9999L else r } }
            for (item in sorted.take(250)) {
                val addr = item.optString("addr", "").trim().substringBefore(":")
                if (addr.isEmpty()) continue
                val rtt = item.optLong("rtt_ms", 0L)
                val verified = item.optBoolean("verified", false)
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = makeCardBg(cardHex, borderHex, 10)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(6) }
                    isClickable = true
                    isFocusable = true
                    setOnClickListener { addIpsToActiveDnsServer(listOf(addr)) }
                }
                row.addView(TextView(this).apply {
                    text = if (verified) "✓ $addr" else addr
                    setTextColor(Color.parseColor(textHex))
                    textSize = 13f
                    textDirection = View.TEXT_DIRECTION_LTR
                    setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                })
                row.addView(TextView(this).apply {
                    text = if (rtt > 0L) "${rtt} ms" else "OK"
                    setTextColor(Color.parseColor(okHex))
                    textSize = 12f
                    setTypeface(null, Typeface.BOLD)
                })
                listContainer.addView(row)
            }
        }

        val poller = object : Runnable {
            override fun run() {
                if (!dialogScanning || !dialog.isShowing || isFinishing || isDestroyed) return
                val elapsedSec = ((System.currentTimeMillis() - scanStartMs) / 1000L).coerceAtLeast(0L)
                statElapsed.text = "${elapsedSec}s"
                val progRaw = try { RamerNative.getDnsScanProgress() } catch (_: Throwable) { "" }
                if (progRaw.isNotEmpty()) {
                    try {
                        val p = JSONObject(progRaw)
                        val total = p.optInt("total", activeLimit).coerceAtLeast(1)
                        val tested = p.optInt("tested", 0)
                        val healthy = p.optInt("healthy", 0)
                        val speed = p.optInt("speed_per_sec", 0)
                        val stage = p.optString("stage", "probing")
                        progressBar.progress = ((tested.toLong() * 1000L) / total.toLong()).toInt().coerceIn(0, 1000)
                        statTested.text = tested.toString()
                        statFound.text = healthy.toString()
                        statSpeed.text = "$speed/s"
                        statusTv.text = if (stage == "verifying") tr("verifying") else tr("scanning")
                        val top = p.optJSONArray("top_results")
                        if (top != null && top.length() > 0) {
                            localResults.clear()
                            for (i in 0 until top.length()) top.optJSONObject(i)?.let { localResults.add(it) }
                            renderResults()
                        }
                    } catch (_: Throwable) {
                    }
                }
                uiHandler.postDelayed(this, 350L)
            }
        }

        srcBtn.setOnClickListener {
            if (dialogScanning) return@setOnClickListener
            val opts = listOf(
                "all" to tr("src_full"),
                "ir" to tr("src_ir"),
                "custom" to tr("src_custom"),
                "cidr" to tr("src_cidr")
            )
            showOptionPickerDialog(tr("source"), opts, activeSource) { _, key ->
                activeSource = key
                updateControlLabels()
            }
        }
        limitBtn.setOnClickListener {
            if (dialogScanning) return@setOnClickListener
            val opts = listOf("500" to "500", "2000" to "2,000", "5000" to "5,000", "10000" to "10,000", "50000" to "50,000", "100000" to "100,000")
            showOptionPickerDialog(tr("limit"), opts, activeLimit.toString()) { _, key ->
                activeLimit = key.toIntOrNull() ?: 5000
                updateControlLabels()
            }
        }
        workersBtn.setOnClickListener {
            if (dialogScanning) return@setOnClickListener
            val opts = listOf("32" to "32", "64" to "64", "128" to "128", "256" to "256")
            showOptionPickerDialog(tr("workers"), opts, activeWorkers.toString()) { _, key ->
                activeWorkers = key.toIntOrNull() ?: 64
                updateControlLabels()
            }
        }

        addTopBtn.setOnClickListener {
            val topIps = localResults
                .sortedBy { it.optLong("rtt_ms", 9999L).let { r -> if (r <= 0L) 9999L else r } }
                .take(10)
                .mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }
            if (topIps.isEmpty()) showInAppBanner(tr("no_results"), isError = true) else addIpsToActiveDnsServer(topIps)
        }
        copyAllBtn.setOnClickListener {
            val allIps = localResults
                .sortedBy { it.optLong("rtt_ms", 9999L).let { r -> if (r <= 0L) 9999L else r } }
                .mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }
                .distinct()
            if (allIps.isEmpty()) {
                showInAppBanner(tr("no_results"), isError = true)
            } else {
                val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("dns_resolvers", allIps.joinToString("\n")))
                showInAppBanner("${tr("copied_ok")} (${allIps.size})")
            }
        }
        saveFileBtn.setOnClickListener {
            val allIps = localResults
                .sortedBy { it.optLong("rtt_ms", 9999L).let { r -> if (r <= 0L) 9999L else r } }
                .mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }
                .distinct()
            if (allIps.isEmpty()) {
                showInAppBanner(tr("no_results"), isError = true)
            } else {
                pendingDnsExportText = allIps.joinToString("\n")
                try {
                    saveDnsExportFileLauncher.launch("ramer-dns-resolvers-${allIps.size}.txt")
                } catch (_: Throwable) {
                    val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("dns_resolvers", pendingDnsExportText))
                    showInAppBanner(tr("copied_ok"))
                }
            }
        }

        stopBtn.setOnClickListener {
            try { RamerNative.stopDnsScan() } catch (_: Throwable) {}
            stopBtn.isEnabled = false
        }

        startBtn.setOnClickListener {
            if (dialogScanning) return@setOnClickListener
            dialogScanning = true
            scanStartMs = System.currentTimeMillis()
            localResults.clear()
            renderResults()
            progressBar.progress = 0
            statTested.text = "0"
            statFound.text = "0"
            statSpeed.text = "0/s"
            statElapsed.text = "0s"
            statusTv.text = tr("scanning")
            statusTv.setTextColor(Color.parseColor(accentHex))
            startBtn.isEnabled = false
            stopBtn.visibility = View.VISIBLE
            stopBtn.isEnabled = true

            val customSeed = if (activeSource == "cidr") {
                cidrInput.text.toString().trim()
            } else {
                (dnsImportedPoolResolvers + resolversList).distinct().take(4000).joinToString("\n")
            }
            val effScanSource = when (activeSource) {
                "ir" -> "iran"
                "cidr" -> "custom"
                else -> activeSource
            }
            val activeSaved = savedDnsProfiles.firstOrNull { it.id == selectedDnsProfileId }
            val effDomain = activeSaved?.domain?.ifEmpty { tunnelDomainInput.text.toString().trim() } ?: tunnelDomainInput.text.toString().trim()
            val scanProfile = RamerConfigEngine.buildNativeTunnelProfile(
                mode = "dns",
                regime = "direct",
                endpoint = effectiveActiveResolvers().firstOrNull() ?: "178.22.122.100",
                sni = "cloudflare-dns.com",
                sharedSecret = effDomain,
                fragmentSize = 5,
                maxQps = qpsPerResolver,
                resolvers = (dnsImportedPoolResolvers + resolversList).distinct().take(4000),
                domesticSplit = chkDomesticSplit.isChecked,
                enforceE2E = true,
                antiAmp = true,
                dnsEngine = activeSaved?.engine ?: dnsEngine,
                dnsDomain = effDomain,
                dnsPubKey = activeSaved?.pubKey ?: dnsPubKeyInput.text.toString().trim(),
                dnsTransport = activeSaved?.transport ?: dnsTransport,
                dnsTcpMode = activeSaved?.tcpMode ?: dnsTcpMode,
                dnsRecordType = activeSaved?.recordType ?: dnsRecordType,
                dnsCountry = activeSaved?.discoveryCountry ?: dnsCountry,
                dnsDiscoveryList = dnsDiscoveryList,
                dnsDiscoveryCustom = customSeed,
                dnsDiscovery = switchDnsBundledIr.isChecked,
                dnsScanLimit = activeLimit,
                dnsScanWorkers = activeWorkers,
                dnsScanSource = effScanSource,
                connectionMode = connectionMode,
                localListenIp = proxyListenIpValue(),
                localSocksPort = proxySocksPortValue(),
                localHttpPort = proxyHttpPortValue(),
                proxyAuthUser = proxyAuthUserValue(),
                proxyAuthPass = proxyAuthPassValue()
            )
            uiHandler.postDelayed(poller, 250L)
            Thread({
                val rawResp = try {
                    RamerNative.scanDnsResolvers(scanProfile)
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("error", t.message ?: "error").toString()
                }
                runOnUiThread {
                    dialogScanning = false
                    uiHandler.removeCallbacks(poller)
                    if (isFinishing || isDestroyed || !dialog.isShowing) return@runOnUiThread
                    startBtn.isEnabled = true
                    stopBtn.visibility = View.GONE
                    try {
                        val obj = JSONObject(rawResp)
                        val arr = obj.optJSONArray("resolvers")
                        if (obj.optBoolean("ok", false) && arr != null && arr.length() > 0) {
                            localResults.clear()
                            val seen = HashSet<String>()
                            for (i in 0 until arr.length()) {
                                val item = arr.optJSONObject(i) ?: continue
                                val addr = item.optString("addr", "").trim().substringBefore(":")
                                if (addr.isNotEmpty() && seen.add(addr)) localResults.add(item)
                            }
                            dnsSearchResults.clear()
                            dnsSearchResults.addAll(localResults)
                            renderDnsSearchResults()
                            progressBar.progress = 1000
                            statTested.text = obj.optInt("total_tested", 0).toString()
                            statFound.text = obj.optInt("stage1_ok", localResults.size).toString()
                            val stopped = obj.optBoolean("stopped", false)
                            statusTv.text = if (stopped) tr("stopped") else "${tr("done")} · ${localResults.size}"
                            statusTv.setTextColor(Color.parseColor(okHex))
                            renderResults()
                        } else {
                            statusTv.text = obj.optString("error", tr("empty"))
                            statusTv.setTextColor(Color.parseColor(errHex))
                        }
                    } catch (_: Throwable) {
                        statusTv.text = tr("empty")
                        statusTv.setTextColor(Color.parseColor(errHex))
                    }
                }
            }, "ramvpn-fullscreen-dns-scan").start()
        }

        closeBtn.setOnClickListener {
            if (dialogScanning) {
                try { RamerNative.stopDnsScan() } catch (_: Throwable) {}
                dialogScanning = false
            }
            uiHandler.removeCallbacks(poller)
            dialog.dismiss()
        }
        dialog.setOnDismissListener {
            if (dialogScanning) {
                try { RamerNative.stopDnsScan() } catch (_: Throwable) {}
                dialogScanning = false
            }
            uiHandler.removeCallbacks(poller)
        }
        dialog.setContentView(root)
        dialog.show()
    }

    private fun testAllSearchResolversOnServer() {
        if (dnsSearchResults.isEmpty()) {
            showInAppBanner("ابتدا جستجوی ریزالور را اجرا کنید.", isError = true)
            return
        }
        val targetProf = activeSearchTargetProfile()
        val effBase = targetProf.engine.removeSuffix("_ssh")
        if (effBase != "doh" && targetProf.domain.trim().isEmpty()) {
            showInAppBanner("برای تست روی سرور ابتدا دامنه NS سرور را وارد کنید.", isError = true)
            return
        }
        val slice = dnsSearchResults.take(24)
        dnsScanStatusText.text = "در حال تست ${toPersianDigits(slice.size)} ریزالور روی سرور «${targetProf.name}»..."
        dnsScanStatusText.setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
        dnsScanStatusText.visibility = View.VISIBLE
        showInAppBanner("شروع تست ${toPersianDigits(slice.size)} ریزالور روی سرور «${targetProf.name}»...")

        Thread({
            var okCnt = 0
            slice.forEach { item ->
                if (isFinishing || isDestroyed) return@Thread
                val addr = item.optString("addr", "").trim().substringBefore(":")
                if (addr.isEmpty()) return@forEach
                val pingProfile = buildServerPingProfileForIp(targetProf, addr)
                val rawResp = try {
                    RamerNative.pingDnsConfig(pingProfile)
                } catch (_: Throwable) {
                    ""
                }
                try {
                    val obj = JSONObject(rawResp)
                    val ok = obj.optBoolean("ok", false)
                    val rtt = obj.optLong("delay_ms", 0L)
                    if (ok) {
                        okCnt++
                        item.put("verified", true)
                        item.put("server_failed", false)
                        if (rtt > 0L) item.put("rtt_ms", rtt)
                        resolverPingCache[addr] = "✓ ${if (rtt > 0L) rtt else item.optLong("rtt_ms", 1L)} ms"
                    } else {
                        item.put("verified", false)
                        item.put("server_failed", true)
                        resolverPingCache[addr] = "ناموفق"
                    }
                } catch (_: Throwable) {
                    item.put("server_failed", true)
                }
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        renderDnsSearchResults()
                    }
                }
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                val msg = "✓ تست سرور «${targetProf.name}» پایان یافت: ${toPersianDigits(okCnt)} از ${toPersianDigits(slice.size)} ریزالور تأیید شدند."
                dnsScanStatusText.text = msg
                dnsScanStatusText.setTextColor(Color.parseColor(if (okCnt > 0) (if (isDayTheme) "#059669" else "#34D399") else "#F87171"))
                renderDnsSearchResults()
                showInAppBanner(msg, isError = okCnt == 0)
            }
        }, "ramvpn-dns-batch-server-test").start()
    }

    private fun openSingleSearchResolverMenu(item: JSONObject) {
        val addr = item.optString("addr", "").trim().substringBefore(":")
        if (addr.isEmpty()) return
        val targetProf = activeSearchTargetProfile()
        val opts = listOf(
            "test-server" to "📡 تست این ریزالور روی سرور (${targetProf.name})",
            "ping-direct" to "⚡ تست پینگ مستقیم DNS",
            "add-server" to "➕ افزودن به سرور فعال (${targetProf.name})",
            "new-server" to "🆕 ساخت سرور جدید DNS با این ریزالور",
            "copy" to "📋 کپی IP ریزالور ($addr)",
            "remove" to "🗑 حذف این ریزالور از نتایج"
        )
        showOptionPickerDialog(
            title = "تنظیمات و تست ریزالور $addr",
            options = opts,
            selectedKey = "",
            searchable = false
        ) { _, key ->
            when (key) {
                "test-server" -> testSingleSearchResolverOnServer(item)
                "ping-direct" -> testSingleSearchResolverDirectPing(item)
                "add-server" -> addSearchResolversToTargetServer(listOf(addr))
                "new-server" -> {
                    val created = DnsTunnelProfile(
                        id = "dns_${System.currentTimeMillis()}",
                        name = "سرور با $addr",
                        engine = targetProf.engine,
                        domain = targetProf.domain,
                        pubKey = targetProf.pubKey,
                        dohUrl = targetProf.dohUrl,
                        transport = targetProf.transport,
                        resolvers = listOf(addr),
                        activeResolvers = listOf(addr),
                        maxSelectedResolvers = maxSelectedResolvers.coerceIn(1, 12),
                        qpsPerResolver = qpsPerResolver.coerceIn(1, 10),
                        tcpMode = targetProf.tcpMode,
                        recordType = targetProf.recordType,
                        discoveryEnabled = targetProf.discoveryEnabled,
                        discoveryCountry = targetProf.discoveryCountry,
                        discoveryList = targetProf.discoveryList,
                        resolverMode = targetProf.resolverMode
                    )
                    savedDnsProfiles.add(0, created)
                    selectedDnsProfileId = created.id
                    applyDnsProfileToForm(created)
                    persistSavedDnsProfilesOnly()
                    refreshDnsConfigSection()
                    updateProtocolUI()
                    showInAppBanner("✓ سرور جدید «${created.name}» با ریزالور $addr ساخته و انتخاب شد.")
                }
                "copy" -> copyToClipboard("DNS Resolver", addr)
                "remove" -> {
                    dnsSearchResults.removeAll { it.optString("addr", "").trim().substringBefore(":") == addr }
                    selectedSearchResolvers.remove(addr)
                    renderDnsSearchResults()
                    showInAppBanner("ریزالور $addr از لیست نتایج حذف شد.")
                }
            }
        }
    }

    private fun openDnsSearchCustomizationDialog() {
        val targetProf = activeSearchTargetProfile()
        val opts = listOf(
            "test-on-server" to "📡 تست همه نتایج روی سرور (${targetProf.name})",
            "keep-verified" to "✅ فقط تأییدشده‌های سرور بمانند",
            "sort-rtt" to "⚡ مرتب‌سازی بر اساس کمترین پینگ (RTT)",
            "sort-verified-rtt" to "✓ اولویت ریزالورهای تأییدشده + کمترین پینگ",
            "remove-250" to "🧹 حذف ریزالورهای کند (> ۲۵۰ms)",
            "remove-slow" to "🧹 حذف ریزالورهای کند / ناموفق (> ۵۰۰ms)",
            "dedupe" to "✨ حذف IPهای تکراری",
            "select-top" to "🏆 انتخاب خودکار سریع‌ترین ریزالورها (تا سقف سرور)",
            "add-selected" to "➕ افزودن انتخاب‌شده‌ها به سرور (${targetProf.name})",
            "clear-selection" to "↺ لغو انتخاب چک‌باکس‌ها",
            "copy-all" to "📋 کپی تمام ریزالورهای سالم",
            "clear-results" to "🗑 پاک کردن لیست نتایج جستجو"
        )
        showOptionPickerDialog(
            title = "شخصی‌سازی نتایج جستجوی ریزالور",
            options = opts,
            selectedKey = "",
            searchable = false
        ) { _, key ->
            when (key) {
                "test-on-server" -> testAllSearchResolversOnServer()
                "keep-verified" -> {
                    if (dnsSearchResults.isEmpty()) {
                        showInAppBanner("نتیجه‌ای برای فیلتر وجود ندارد.", isError = true)
                        return@showOptionPickerDialog
                    }
                    val before = dnsSearchResults.size
                    dnsSearchResults.removeAll { !it.optBoolean("verified", false) || it.optBoolean("server_failed", false) }
                    val validSet = dnsSearchResults.map { it.optString("addr", "").trim().substringBefore(":") }.toSet()
                    selectedSearchResolvers.retainAll(validSet)
                    renderDnsSearchResults()
                    showInAppBanner("✓ ${toPersianDigits(before - dnsSearchResults.size)} ریزالور تأییدنشده حذف شد (${toPersianDigits(dnsSearchResults.size)} باقی ماند).")
                }
                "sort-rtt" -> {
                    if (dnsSearchResults.isEmpty()) {
                        showInAppBanner("ابتدا جستجوی ریزالور را اجرا کنید.", isError = true)
                        return@showOptionPickerDialog
                    }
                    dnsSearchResults.sortWith(
                        compareBy<JSONObject> { it.optBoolean("server_failed", false) }
                            .thenBy {
                                val rtt = it.optLong("rtt_ms", 0L)
                                if (rtt > 0L) rtt else Long.MAX_VALUE
                            }
                    )
                    renderDnsSearchResults()
                    showInAppBanner("✓ نتایج بر اساس کمترین پینگ مرتب شدند.")
                }
                "sort-verified-rtt" -> {
                    if (dnsSearchResults.isEmpty()) {
                        showInAppBanner("ابتدا جستجوی ریزالور را اجرا کنید.", isError = true)
                        return@showOptionPickerDialog
                    }
                    dnsSearchResults.sortWith(
                        compareByDescending<JSONObject> { it.optBoolean("verified", false) }
                            .thenBy { it.optBoolean("server_failed", false) }
                            .thenBy {
                                val rtt = it.optLong("rtt_ms", 0L)
                                if (rtt > 0L) rtt else Long.MAX_VALUE
                            }
                    )
                    renderDnsSearchResults()
                    showInAppBanner("✓ نتایج با اولویت تأیید دامنه و کمترین پینگ مرتب شدند.")
                }
                "remove-250" -> {
                    val before = dnsSearchResults.size
                    dnsSearchResults.removeAll { item ->
                        val rtt = item.optLong("rtt_ms", 0L)
                        item.optBoolean("server_failed", false) || rtt <= 0L || rtt > 250L
                    }
                    val validSet = dnsSearchResults.map { it.optString("addr", "").trim().substringBefore(":") }.toSet()
                    selectedSearchResolvers.retainAll(validSet)
                    renderDnsSearchResults()
                    showInAppBanner("✓ ${toPersianDigits(before - dnsSearchResults.size)} ریزالور کندتر از ۲۵۰ms حذف شد.")
                }
                "remove-slow" -> {
                    val before = dnsSearchResults.size
                    dnsSearchResults.removeAll { item ->
                        val rtt = item.optLong("rtt_ms", 0L)
                        item.optBoolean("server_failed", false) || rtt <= 0L || rtt > 500L
                    }
                    val validSet = dnsSearchResults.map { it.optString("addr", "").trim().substringBefore(":") }.toSet()
                    selectedSearchResolvers.retainAll(validSet)
                    val removed = before - dnsSearchResults.size
                    renderDnsSearchResults()
                    showInAppBanner("✓ ${toPersianDigits(removed)} ریزالور کند یا ناموفق حذف شد.")
                }
                "dedupe" -> {
                    val before = dnsSearchResults.size
                    val seen = HashSet<String>()
                    val unique = dnsSearchResults.filter { item ->
                        val addr = item.optString("addr", "").trim().substringBefore(":")
                        addr.isNotEmpty() && seen.add(addr)
                    }
                    dnsSearchResults.clear()
                    dnsSearchResults.addAll(unique)
                    renderDnsSearchResults()
                    showInAppBanner("✓ ${toPersianDigits(before - dnsSearchResults.size)} ریزالور تکراری حذف شد.")
                }
                "select-top" -> {
                    if (dnsSearchResults.isEmpty()) {
                        showInAppBanner("نتیجه‌ای برای انتخاب وجود ندارد.", isError = true)
                        return@showOptionPickerDialog
                    }
                    selectedSearchResolvers.clear()
                    val limit = maxSelectedResolvers.coerceIn(1, 12)
                    dnsSearchResults
                        .sortedWith(
                            compareByDescending<JSONObject> { it.optBoolean("verified", false) }
                                .thenBy { it.optBoolean("server_failed", false) }
                                .thenBy {
                                    val rtt = it.optLong("rtt_ms", 0L)
                                    if (rtt > 0L) rtt else Long.MAX_VALUE
                                }
                        )
                        .mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }
                        .distinct()
                        .take(limit)
                        .forEach { selectedSearchResolvers.add(it) }
                    renderDnsSearchResults()
                    showInAppBanner("✓ ${toPersianDigits(selectedSearchResolvers.size)} ریزالور سریع انتخاب شد.")
                }
                "add-selected" -> {
                    val chosen = if (selectedSearchResolvers.isNotEmpty()) {
                        selectedSearchResolvers.toList()
                    } else {
                        dnsSearchResults
                            .mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }
                            .take(maxSelectedResolvers.coerceIn(1, 12))
                    }
                    addSearchResolversToTargetServer(chosen)
                }
                "clear-selection" -> {
                    selectedSearchResolvers.clear()
                    renderDnsSearchResults()
                    showInAppBanner("انتخاب ریزالورها لغو شد.")
                }
                "copy-all" -> {
                    val ips = dnsSearchResults
                        .mapNotNull { it.optString("addr", "").trim().substringBefore(":").takeIf(String::isNotEmpty) }
                        .distinct()
                    if (ips.isEmpty()) {
                        showInAppBanner("ریزالوری برای کپی وجود ندارد.", isError = true)
                    } else {
                        copyToClipboard("DNS Resolvers", ips.joinToString("\n"))
                    }
                }
                "clear-results" -> {
                    dnsSearchResults.clear()
                    selectedSearchResolvers.clear()
                    dnsScanProgressBar.visibility = View.GONE
                    dnsScanStatusText.visibility = View.GONE
                    renderDnsSearchResults()
                    showInAppBanner("لیست نتایج جستجوی ریزالور پاک شد.")
                }
            }
        }
    }

    private fun renderDnsSearchResults() {
        if (!::dnsSearchResultsContainer.isInitialized) return
        dnsSearchResultsContainer.removeAllViews()
        val hasSelectedServer = selectedDnsProfileId.isNotEmpty() && savedDnsProfiles.any { it.id == selectedDnsProfileId }
        if (hasSelectedServer && dnsSearchResults.isNotEmpty()) {
            btnAddSelectedSearchToServer.visibility = View.VISIBLE
            val cnt = selectedSearchResolvers.size
            val targetName = savedDnsProfiles.firstOrNull { it.id == selectedDnsProfileId }?.name ?: "سرور فعال"
            btnAddSelectedSearchToServer.text = if (cnt > 0) {
                "➕ افزودن ${toPersianDigits(cnt)} ریزالور انتخاب‌شده به «$targetName»"
            } else {
                "➕ افزودن برترین‌ها به «$targetName» (یا چند مورد را تیک بزنید)"
            }
        } else {
            btnAddSelectedSearchToServer.visibility = View.GONE
        }

        if (dnsSearchResults.isEmpty()) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val ipColor = if (isDayTheme) "#0F172A" else "#E2E8F0"
        val subColor = if (isDayTheme) "#475569" else "#94A3B8"
        val rowBgNormal = if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSelected = if (isDayTheme) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active

        val verCount = dnsSearchResults.count { it.optBoolean("verified", false) }
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_section_glass_day else R.drawable.bg_section_glass)
            setPadding(dp(8), dp(6), dp(8), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(4)
                bottomMargin = dp(4)
            }
        }
        val headerTitleTv = TextView(this).apply {
            val verNote = if (verCount > 0) " · ${toPersianDigits(verCount)} تأییدشده" else ""
            text = "نتایج یافت‌شده (${toPersianDigits(dnsSearchResults.size)} ریزالور$verNote)"
            textSize = 11f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(ipColor))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnHeaderTestAll = Button(this).apply {
            text = "تست روی سرور"
            textSize = 10f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#047857" else "#34D399"))
            minWidth = 0
            minimumWidth = 0
            setPadding(dp(8), 0, dp(8), 0)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                dp(30)
            ).apply { marginEnd = dp(6) }
            setOnClickListener { testAllSearchResolversOnServer() }
        }
        val btnHeaderMenu = Button(this).apply {
            text = "⋮"
            textSize = 15f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(idleTileTextHex()))
            minWidth = 0
            minimumWidth = 0
            setPadding(dp(8), 0, dp(8), 0)
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(30))
            setOnClickListener { openDnsSearchCustomizationDialog() }
        }
        headerRow.addView(headerTitleTv)
        headerRow.addView(btnHeaderTestAll)
        headerRow.addView(btnHeaderMenu)
        dnsSearchResultsContainer.addView(headerRow)

        dnsSearchResults.take(120).forEach { item ->
            val addr = item.optString("addr", "").trim().substringBefore(":")
            if (addr.isEmpty()) return@forEach
            val rttMs = item.optLong("rtt_ms", 0L)
            val verified = item.optBoolean("verified", false)
            val serverFailed = item.optBoolean("server_failed", false)
            val tcpSupport = item.optBoolean("tcp_supported", false)
            val checked = addr in selectedSearchResolvers
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundResource(if (hasSelectedServer && checked) rowBgSelected else rowBgNormal)
                setPadding(dp(8), dp(6), dp(6), dp(6))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(4) }
            }
            val statusBadge = buildString {
                if (serverFailed) {
                    append("✕ ناموفق سرور")
                } else {
                    if (verified) append("✓ تأیید ")
                    if (rttMs > 0L) append("${rttMs} ms") else append("آماده")
                    if (tcpSupport) append(" · TCP")
                }
            }
            val tv = TextView(this).apply {
                val prefix = if (hasSelectedServer) (if (checked) "☑ " else "☐ ") else "• "
                text = "$prefix$addr:53  ·  $statusBadge"
                textSize = 11f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(Color.parseColor(
                    if (serverFailed) "#EF4444"
                    else if (hasSelectedServer && checked) (if (isDayTheme) "#047857" else "#6EE7B7")
                    else if (verified) (if (isDayTheme) "#059669" else "#34D399")
                    else ipColor
                ))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val actionBtn = Button(this).apply {
                text = if (hasSelectedServer) (if (checked) "انتخاب‌شده" else "انتخاب") else "کپی"
                textSize = 10f
                isAllCaps = false
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(if (hasSelectedServer && checked) "#10B981" else (if (isDayTheme) "#0369A1" else "#38BDF8")))
                minWidth = 0
                minimumWidth = 0
                setPadding(dp(8), 0, dp(8), 0)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    dp(28)
                ).apply { marginEnd = dp(4) }
            }
            val itemMenuBtn = Button(this).apply {
                text = "⋮"
                textSize = 15f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                isAllCaps = false
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(idleTileBgRes())
                setTextColor(Color.parseColor(idleTileTextHex()))
                minWidth = 0
                minimumWidth = 0
                setPadding(dp(6), 0, dp(6), 0)
                layoutParams = LinearLayout.LayoutParams(dp(30), dp(28))
                setOnClickListener { openSingleSearchResolverMenu(item) }
            }
            val onRowTap = View.OnClickListener {
                if (hasSelectedServer) {
                    if (addr in selectedSearchResolvers) selectedSearchResolvers.remove(addr) else selectedSearchResolvers.add(addr)
                    renderDnsSearchResults()
                } else {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText("DNS Resolver", addr))
                    showInAppBanner("ریزالور $addr کپی شد.")
                }
            }
            row.setOnClickListener(onRowTap)
            actionBtn.setOnClickListener(onRowTap)
            row.addView(tv)
            row.addView(actionBtn)
            row.addView(itemMenuBtn)
            dnsSearchResultsContainer.addView(row)
        }
        if (dnsSearchResults.size > 120) {
            val moreTv = TextView(this).apply {
                text = "+ ${toPersianDigits(dnsSearchResults.size - 120)} ریزالور سالم دیگر (برای همه روی «کپی کل» یا ⋮ بزنید)"
                textSize = 10.5f
                setTextColor(Color.parseColor(subColor))
                setPadding(dp(6), dp(6), dp(6), dp(2))
            }
            dnsSearchResultsContainer.addView(moreTv)
        }
    }

    // Strict protocol-isolated connection entry point
    private fun connectSelectedProtocol() {
        hideHomeError()
        if (splitTunnelMode == "include" && splitTunnelPackages.isEmpty()) {
            showHomeError("در حالت «فقط برنامه‌های انتخابی» باید حداقل یک برنامه را در تنظیمات انتخاب کنید.")
            switchMainTab(2)
            updateSplitTunnelUI()
            return
        }
        if (selectedProtocol == "aether" || selectedProtocol == "warp" || selectedProtocol == "psiphon") {
            ensureWarpPsiphonPrivacyAccepted {
                val attemptId = ++connectAttemptId
                currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, currentRegime)
                updateRegimeUI()
                when (selectedProtocol) {
                    "psiphon" -> startIsolatedPsiphonConnection()
                    else -> startIsolatedWarpConnection(attemptId)
                }
            }
            return
        }
        val attemptId = ++connectAttemptId
        currentRegime = RamerConfigEngine.normalizeRegimeForProtocol(selectedProtocol, currentRegime)
        updateRegimeUI()
        when (selectedProtocol) {
            "v2ray" -> startIsolatedV2rayConnection(attemptId)
            "tor" -> startIsolatedTorConnection()
            "firefox" -> startIsolatedFirefoxConnection()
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
                        warpCredsInfoText.text = "حساب معتبر کلودفلر آماده · IP: ${fresh.ipv4}"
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

    private data class ResolvedAetherCustomConfig(
        val enabled: Boolean,
        val endpoint: String,
        val masqueSni: String,
        val invalidPort: Boolean
    )

    private fun resolveAetherCustomConfig(): ResolvedAetherCustomConfig {
        val enabled = ::switchWarpCustomOverride.isInitialized && switchWarpCustomOverride.isChecked
        if (!enabled) return ResolvedAetherCustomConfig(false, "", "", false)
        val ip = if (::warpIpInput.isInitialized) warpIpInput.text.toString().trim() else ""
        val portRaw = if (::warpPortInput.isInitialized) warpPortInput.text.toString().trim() else ""
        var port: Int? = null
        if (portRaw.isNotEmpty()) {
            val parsed = portRaw.toIntOrNull()
            if (parsed == null || parsed !in 1..65535) {
                return ResolvedAetherCustomConfig(true, "", "", true)
            }
            port = parsed
        }
        val ep = RamerConfigEngine.formatAetherCustomEndpoint(ip, port)
        return ResolvedAetherCustomConfig(true, ep, aetherMasqueSniValue(), false)
    }

    private fun buildAetherJunkCount(): Int = when {
        !::chkWarpJunk.isInitialized || !chkWarpJunk.isChecked -> 0
        currentRegime == "auto" -> 6
        currentRegime == "normal" -> 2
        else -> 4
    }

    private fun launchIsolatedWarpTunnel(creds: WarpCredentials) {
        val customCfg = resolveAetherCustomConfig()
        if (customCfg.invalidPort) {
            connectionState = "disconnected"
            showHomeError("پورت واردشده در «تنظیم شخصی» Aether نامعتبر است (باید بین ۱ تا ۶۵۵۳۵ باشد).")
            renderHeroState()
            return
        }
        // Strict manual override: when 'تنظیم شخصی' is ON, only entered IP/Port/SNI are tested;
        // blank IP, Port, or SNI remains automatic. When OFF, all custom values are cleared.
        val primaryEp = customCfg.endpoint
        val effSavedEp = customCfg.endpoint
        val junkCount = buildAetherJunkCount()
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
            resolvers = effectiveActiveResolvers(),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            warpCreds = creds,
            savedWarpEndpoint = effSavedEp,
            warpJunkCount = junkCount,
            warpDeepScan = isAetherDeepScanMode(),
            aetherScanMode = aetherScanMode,
            aetherCustomEnabled = customCfg.enabled,
            aetherFastConnect = ::switchAetherFastConnect.isInitialized && switchAetherFastConnect.isChecked,
            aetherProto = aetherProto,
            aetherTransport = aetherTransport,
            warpIpMode = warpScanIpMode,
            psiphonDataDir = mciDataDir,
            killSwitch = chkKillSwitch.isChecked,
            adBlocker = chkAdBlocker.isChecked,
            splitTunnelMode = splitTunnelMode,
            splitTunnelPackages = splitTunnelPackages.toList(),
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue(),
            masqueSni = customCfg.masqueSni,
            masqueDeepSni = switchWarpMasqueDeepSni.isChecked,
            aetherH3Opener = aetherH3Opener,
            aetherNat64Country = aetherNat64Country,
            aetherHandshakeVia = aetherHandshakeVia,
            customDnsEnabled = chkCustomDns.isChecked,
            customDns = customDnsInput.text.toString().trim(),
            aiUnlockEnabled = chkAiUnlock.isChecked,
            aiUnlockDns = aiUnlockDnsInput.text.toString().trim()
        )
        startVpnWithProfile(nativeJson)
    }

    private fun startIsolatedPsiphonConnection() {
        savePsiphonPrefs()
        val proxyEnabled = chkPsiphonProxyEnabled.isChecked
        val proxyMode = psiphonProxyModeValue()
        val proxyHost = psiphonProxyHostInput.text.toString().trim()
        val proxyPortRaw = psiphonProxyPortInput.text.toString().trim()
        val proxyPort = proxyPortRaw.toIntOrNull()
        val proxyAuth = chkPsiphonProxyAuth.isChecked
        val proxyUser = psiphonProxyUserInput.text.toString().trim()
        val proxyPass = psiphonProxyPassInput.text.toString()
        val proxyDomain = psiphonProxyDomainInput.text.toString().trim()

        if (proxyEnabled && proxyMode == "custom") {
            if (proxyHost.isEmpty()) {
                connectionState = "disconnected"
                showHomeError("در تنظیمات پروکسی Psiphon، آدرس هاست (Host Address) را وارد کنید.")
                renderHeroState()
                return
            }
            if (proxyPort == null || proxyPort !in 1..65535) {
                connectionState = "disconnected"
                showHomeError("در تنظیمات پروکسی Psiphon، پورت نامعتبر است (باید بین ۱ تا ۶۵۵۳۵ باشد).")
                renderHeroState()
                return
            }
            if (proxyAuth && proxyUser.isEmpty()) {
                connectionState = "disconnected"
                showHomeError("در تنظیمات پروکسی Psiphon، با فعال بودن احراز هویت باید نام کاربری پروکسی را وارد کنید.")
                renderHeroState()
                return
            }
        }

        val effProvider = psiphonCdnProvider.ifEmpty { "auto" }
        val cdnHost = psiphonCdnHostInput.text.toString().trim().ifEmpty {
            RamerConfigEngine.defaultSniForPsiphonProvider(effProvider)
        }
        val cdnEdgeIps = psiphonCdnEdgeIpInput.text.toString().trim()
        val psiphonDataDir = File(filesDir, "psiphon").apply { mkdirs() }.absolutePath
        val effectiveSubProto = if (psiphonMode == "turbo-steady") psiphonTurboProto else psiphonDirectProto
        val viaAether = !proxyEnabled && switchPsiphonViaAether.isChecked
        val customCfg = if (viaAether) resolveAetherCustomConfig() else ResolvedAetherCustomConfig(false, "", "", false)
        if (viaAether && customCfg.invalidPort) {
            connectionState = "disconnected"
            showHomeError("پورت واردشده در «تنظیم شخصی» Aether نامعتبر است (باید بین ۱ تا ۶۵۵۳۵ باشد).")
            renderHeroState()
            return
        }
        val junkCount = buildAetherJunkCount()

        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "psiphon",
            regime = currentRegime,
            endpoint = if (viaAether) customCfg.endpoint else "",
            sni = cdnHost,
            sharedSecret = "ramer-psiphon-session",
            fragmentSize = if (currentRegime == "standard") 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = effectiveActiveResolvers(),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            warpCreds = if (viaAether) warpCreds else null,
            savedWarpEndpoint = if (viaAether) customCfg.endpoint else "",
            warpJunkCount = junkCount,
            warpDeepScan = isAetherDeepScanMode(),
            aetherScanMode = aetherScanMode,
            aetherCustomEnabled = customCfg.enabled,
            aetherFastConnect = ::switchAetherFastConnect.isInitialized && switchAetherFastConnect.isChecked,
            aetherProto = aetherProto,
            aetherTransport = aetherTransport,
            warpIpMode = warpScanIpMode,
            psiphonMode = psiphonMode,
            psiphonDirectProto = effectiveSubProto,
            psiphonCdnProto = psiphonCdnProto,
            psiphonRegion = psiphonRegion,
            psiphonCdnProvider = effProvider,
            psiphonCdnHost = cdnHost,
            psiphonCdnEdgeIps = cdnEdgeIps,
            psiphonBeastMode = switchPsiphonBeastMode.isChecked,
            psiphonBeastWorkers = psiphonBeastWorkers.coerceIn(20, 150),
            psiphonDeepScan = switchPsiphonDeepScan.isChecked,
            psiphonViaAether = viaAether,
            psiphonProxyEnabled = proxyEnabled,
            psiphonProxyMode = proxyMode,
            psiphonProxyHost = proxyHost,
            psiphonProxyPort = proxyPort ?: 10808,
            psiphonProxyAuth = proxyAuth,
            psiphonProxyUser = proxyUser,
            psiphonProxyPass = proxyPass,
            psiphonProxyDomain = proxyDomain,
            psiphonSshUser = "",
            psiphonSshPass = "",
            psiphonDataDir = psiphonDataDir,
            killSwitch = chkKillSwitch.isChecked,
            adBlocker = chkAdBlocker.isChecked,
            splitTunnelMode = splitTunnelMode,
            splitTunnelPackages = splitTunnelPackages.toList(),
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue(),
            masqueSni = customCfg.masqueSni,
            masqueDeepSni = switchWarpMasqueDeepSni.isChecked,
            aetherH3Opener = aetherH3Opener,
            aetherNat64Country = aetherNat64Country,
            aetherHandshakeVia = aetherHandshakeVia,
            customDnsEnabled = chkCustomDns.isChecked,
            customDns = customDnsInput.text.toString().trim(),
            aiUnlockEnabled = chkAiUnlock.isChecked,
            aiUnlockDns = aiUnlockDnsInput.text.toString().trim()
        )
        startVpnWithProfile(nativeJson)
    }

    private fun saveTorPrefs() {
        appPrefs().edit()
            .putBoolean(KEY_TOR_VIA_AETHER, switchTorViaAether.isChecked)
            .putString(KEY_TOR_TUNNEL_TYPE, torTunnelType)
            .putString(KEY_TOR_EXIT_COUNTRY, torExitCountry)
            .putString(KEY_TOR_BRIDGES, torBridgesInput.text.toString().trim())
            .apply()
    }

    private fun updateTorUI() {
        if (!::torExitCountryPickerText.isInitialized) return
        val label = RamerConfigEngine.TOR_EXIT_COUNTRIES.firstOrNull { it.first == torExitCountry }?.second
            ?: "خودکار (سریع‌ترین مسیر Tor)"
        torExitCountryPickerText.text = AppI18n.tr(currentLang, "کشور خروجی Tor: $label")
        if (::torExitCountryFlagImage.isInitialized) {
            bindFlagToViews(torExitCountry, torExitCountryFlagImage, null)
        }
        if (::torTunnelTypePickerText.isInitialized) {
            val tunnelLabel = RamerConfigEngine.TOR_TUNNEL_TYPES.firstOrNull { it.first == torTunnelType }?.second
                ?: "خودکار (پیش‌فرض هوشمند)"
            torTunnelTypePickerText.text = AppI18n.tr(currentLang, "نوع تونل Tor: $tunnelLabel")
        }
        torStatusHint.text = AppI18n.torStatusHintText(currentLang, switchTorViaAether.isChecked, torTunnelType)
    }

    private fun startIsolatedTorConnection() {
        val viaAether = switchTorViaAether.isChecked
        if (viaAether && !isWarpPsiphonPrivacyAccepted()) {
            ensureWarpPsiphonPrivacyAccepted { startIsolatedTorConnection() }
            return
        }
        if (!TorProcessManager.isTorBinaryPresent(this)) {
            showInAppBanner("هسته بومی Tor (libtor.so) در این نسخه نصبی موجود نیست.", isError = true)
            return
        }
        val customCfg = if (viaAether) resolveAetherCustomConfig() else ResolvedAetherCustomConfig(false, "", "", false)
        if (viaAether && customCfg.invalidPort) {
            showHomeError("پورت واردشده در «تنظیم شخصی» Aether نامعتبر است (باید بین ۱ تا ۶۵۵۳۵ باشد).")
            return
        }
        val junkCount = buildAetherJunkCount()
        val torCookiePath = TorProcessManager.getControlCookieFile(this).absolutePath

        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "tor",
            regime = if (viaAether) currentRegime else "auto",
            endpoint = if (viaAether) customCfg.endpoint else "",
            sni = "",
            sharedSecret = "ramer-tor-session",
            fragmentSize = 0,
            maxQps = qpsPerResolver,
            resolvers = effectiveActiveResolvers(),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = maxOf(connectTimeoutSec, 150),
            warpCreds = if (viaAether) warpCreds else null,
            savedWarpEndpoint = if (viaAether) customCfg.endpoint else "",
            warpJunkCount = junkCount,
            warpDeepScan = isAetherDeepScanMode(),
            aetherScanMode = aetherScanMode,
            aetherCustomEnabled = customCfg.enabled,
            aetherFastConnect = ::switchAetherFastConnect.isInitialized && switchAetherFastConnect.isChecked,
            aetherProto = aetherProto,
            aetherTransport = aetherTransport,
            warpIpMode = warpScanIpMode,
            killSwitch = chkKillSwitch.isChecked,
            adBlocker = chkAdBlocker.isChecked,
            splitTunnelMode = splitTunnelMode,
            splitTunnelPackages = splitTunnelPackages.toList(),
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue(),
            masqueSni = customCfg.masqueSni,
            masqueDeepSni = switchWarpMasqueDeepSni.isChecked,
            aetherH3Opener = aetherH3Opener,
            aetherNat64Country = aetherNat64Country,
            aetherHandshakeVia = aetherHandshakeVia,
            customDnsEnabled = chkCustomDns.isChecked,
            customDns = customDnsInput.text.toString().trim(),
            aiUnlockEnabled = chkAiUnlock.isChecked,
            aiUnlockDns = aiUnlockDnsInput.text.toString().trim(),
            torViaAether = viaAether,
            torTunnelType = torTunnelType,
            torExitCountry = torExitCountry,
            torBridges = torBridgesInput.text.toString().trim(),
            torSocksPort = 19050,
            torControlPort = 19051,
            torCookiePath = torCookiePath
        )
        startVpnWithProfile(nativeJson)
    }

    private fun saveFirefoxPrefs() {
        if (!::firefoxProxyHostInput.isInitialized) return
        appPrefs().edit()
            .putString(KEY_FIREFOX_ACCOUNT_EMAIL, firefoxAccountEmail.trim())
            .putString(KEY_FIREFOX_ACCESS_TOKEN, firefoxAccessToken.trim())
            .putString(KEY_FIREFOX_REFRESH_TOKEN, firefoxRefreshToken.trim())
            .putString(KEY_FIREFOX_PROXYPASS_JWT, firefoxProxyPassJwt.trim())
            .putString(KEY_FIREFOX_REGION, firefoxRegion)
            .putString(KEY_FIREFOX_PROXY_HOST, firefoxProxyHostInput.text.toString().trim())
            .putString(KEY_FIREFOX_TRANSPORT, firefoxTransport)
            .apply()
    }

    private fun updateFirefoxUI() {
        if (!::firefoxLocationPickerText.isInitialized) return
        val locLabel = RamerConfigEngine.FIREFOX_LOCATIONS.firstOrNull { it.first == firefoxRegion }?.second
            ?: "خودکار (نزدیک‌ترین لبه Fastly)"
        firefoxLocationPickerText.text = "لوکیشن Firefox: $locLabel"
        if (::firefoxLocationFlagImage.isInitialized) {
            bindFlagToViews(firefoxRegion, firefoxLocationFlagImage, null)
        }
        val tLabel = RamerConfigEngine.FIREFOX_TRANSPORTS.firstOrNull { it.first == firefoxTransport }?.second
            ?: "خودکار (انتخاب هوشمند بهترین بین H3، H2 و H1)"
        firefoxTransportPickerText.text = "پروتکل انتقال: $tLabel"
        val transportBadge = when (firefoxTransport) {
            "h1" -> "H1"
            "h2" -> "H2"
            "h3" -> "H3"
            else -> "AUTO · H3/H2/H1"
        }
        val hasCred = firefoxAccessToken.trim().isNotEmpty() ||
            firefoxRefreshToken.trim().isNotEmpty() ||
            firefoxProxyPassJwt.trim().isNotEmpty()
        val cleanEmail = firefoxAccountEmail.trim()
        if (hasCred && cleanEmail.isNotEmpty()) {
            firefoxSignedInRow.visibility = View.VISIBLE
            firefoxAccountEmailText.text = "ایمیل ثبت‌شده: $cleanEmail"
            firefoxPlanBadgeText.text = "نامحدود · دائمی"
            btnFirefoxOpenOAuth.text = "تغییر اکانت داخل اپ (ایمیل و کپچا)"
            firefoxStatusHint.text = "وضعیت: حساب ثبت‌شده و آماده اتصال مستقیم Fastly ($transportBadge)"
        } else if (hasCred) {
            firefoxSignedInRow.visibility = View.VISIBLE
            firefoxAccountEmailText.text = "حساب متصل با توکن مستقیم"
            firefoxPlanBadgeText.text = "نامحدود · دائمی"
            btnFirefoxOpenOAuth.text = "ورود داخل اپلیکیشن (ایمیل و کپچا)"
            firefoxStatusHint.text = "وضعیت: آماده اتصال مستقیم Fastly ($transportBadge)"
        } else {
            firefoxSignedInRow.visibility = View.GONE
            btnFirefoxOpenOAuth.text = "ورود داخل اپلیکیشن (ایمیل و کپچا)"
            firefoxStatusHint.text = "وضعیت: یکی از دو روش ورود (داخل اپلیکیشن یا مرورگر گوشی) را انتخاب کنید."
        }
    }

    private fun showFirefoxInAppLoginDialog() {
        if (isFinishing || isDestroyed) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val subColor = Color.parseColor(if (isLight) "#475569" else "#CBD5E1")
        val hintColor = Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
        val linkColor = Color.parseColor(if (isLight) "#C2410C" else "#FDBA74")
        val errColor = Color.parseColor(if (isLight) "#DC2626" else "#F87171")
        val inputBg = if (isLight) R.drawable.bg_input_day else R.drawable.bg_input

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(TextView(this).apply {
            text = "ورود به اکانت Firefox"
            textSize = 15.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        val closeBtn = TextView(this).apply {
            text = "✕"
            textSize = 16f
            setTextColor(hintColor)
            setPadding(dp(8), dp(2), dp(8), dp(2))
        }
        header.addView(closeBtn)
        root.addView(header)

        root.addView(TextView(this).apply {
            text = "ایمیل و رمز عبور حساب Mozilla / Firefox خود را داخل اپلیکیشن وارد کنید. در صورت نیاز به کپچا یا کد تایید، همان‌جا داخل اپ نمایش داده می‌شود. رمز عبور هیچ‌جا ذخیره نمی‌شود."
            textSize = 11.2f
            setTextColor(subColor)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        })

        val emailInput = EditText(this).apply {
            hint = "ایمیل فایرفاکس (example@gmail.com)"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
            setSingleLine(true)
            setBackgroundResource(inputBg)
            setTextColor(titleColor)
            setHintTextColor(hintColor)
            textSize = 12.8f
            setText(firefoxAccountEmail)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(46)
            ).apply { topMargin = dp(12) }
        }
        root.addView(emailInput)

        val passRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundResource(inputBg)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(46)
            ).apply { topMargin = dp(9) }
        }
        val passInput = EditText(this).apply {
            hint = "رمز عبور حساب فایرفاکس"
            setSingleLine(true)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
            background = null
            setTextColor(titleColor)
            setHintTextColor(hintColor)
            textSize = 12.8f
            setPadding(dp(12), dp(10), dp(8), dp(10))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f)
        }
        var passwordVisible = false
        val passToggleBtn = TextView(this).apply {
            text = "نمایش"
            textSize = 10.6f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(linkColor)
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(6), dp(12), dp(6))
            isClickable = true
            isFocusable = true
            setOnClickListener {
                passwordVisible = !passwordVisible
                val sel = passInput.selectionEnd.coerceAtLeast(0)
                if (passwordVisible) {
                    passInput.transformationMethod = android.text.method.HideReturnsTransformationMethod.getInstance()
                    text = "مخفی"
                } else {
                    passInput.transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
                    text = "نمایش"
                }
                val safeSel = sel.coerceAtMost(passInput.text?.length ?: 0)
                passInput.setSelection(safeSel)
            }
        }
        passRow.addView(passInput)
        passRow.addView(passToggleBtn)
        root.addView(passRow)

        val challengeInput = EditText(this).apply {
            hint = "کد تایید ایمیل / Unblock Code"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
            setBackgroundResource(inputBg)
            setTextColor(titleColor)
            setHintTextColor(hintColor)
            textSize = 12.8f
            setPadding(dp(12), dp(10), dp(12), dp(10))
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(46)
            ).apply { topMargin = dp(9) }
        }
        root.addView(challengeInput)

        val statusTv = TextView(this).apply {
            textSize = 11.2f
            setTextColor(errColor)
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        root.addView(statusTv)

        val submitBtn = Button(this).apply {
            text = "ورود و ثبت دائمی اکانت"
            isAllCaps = false
            setTextColor(Color.WHITE)
            textSize = 13f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setBackgroundResource(R.drawable.bg_btn_cta_orange)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(46)
            ).apply { topMargin = dp(12) }
        }
        root.addView(submitBtn)

        val externalBrowserBtn = TextView(this).apply {
            text = "ورود از طریق مرورگر گوشی"
            textSize = 11.8f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(linkColor)
            gravity = Gravity.CENTER
            background = GradientDrawable().apply {
                cornerRadius = dp(12).toFloat()
                setColor(Color.parseColor(if (isLight) "#FFF7ED" else "#231409"))
                setStroke(dp(1), Color.parseColor(if (isLight) "#FDBA74" else "#9A3412"))
            }
            setPadding(dp(12), dp(10), dp(12), dp(10))
            isClickable = true
            isFocusable = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(9) }
        }
        root.addView(externalBrowserBtn)

        val signupLink = TextView(this).apply {
            text = "اکانت فایرفاکس ندارید؟ کلیک کنید"
            textSize = 12f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(linkColor)
            gravity = Gravity.CENTER
            setPadding(dp(8), dp(10), dp(8), dp(4))
            isClickable = true
            isFocusable = true
            setOnClickListener {
                val signupUrl = "https://accounts.firefox.com/signup"
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(signupUrl)))
                } catch (_: Throwable) {
                    copyToClipboard("Firefox Signup", signupUrl)
                    showInAppBanner("مرورگر باز نشد؛ لینک ساخت اکانت Firefox کپی شد.")
                }
            }
        }
        root.addView(signupLink)

        val dialog = android.app.AlertDialog.Builder(this)
            .setView(root)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        closeBtn.setOnClickListener { dialog.dismiss() }

        externalBrowserBtn.setOnClickListener {
            val typedEmail = emailInput.text.toString().trim()
            dialog.dismiss()
            startFirefoxExternalBrowserOAuth(prefillEmail = typedEmail)
        }

        var pendingMode = "" // "" | "unblock" | "otp"
        var pendingSessionToken = ""
        var pendingVerifyMethod = ""

        fun performNativeLoginAttempt(
            email: String,
            password: String,
            codeVal: String,
            captchaId: String = "",
            captchaCode: String = ""
        ) {
            submitBtn.isEnabled = false
            submitBtn.text = "در حال ورود به Mozilla Accounts..."
            statusTv.visibility = View.GONE

            val reqJson = JSONObject().apply {
                put("email", email)
                if (pendingMode == "otp") {
                    put("otp_code", codeVal)
                    put("session_token", pendingSessionToken)
                    put("verification_method", pendingVerifyMethod)
                } else {
                    put("password", password)
                    if (pendingMode == "unblock") {
                        put("unblock_code", codeVal)
                    }
                    if (captchaId.isNotEmpty()) {
                        put("captcha_id", captchaId)
                    }
                    if (captchaCode.isNotEmpty()) {
                        put("captcha_code", captchaCode)
                    }
                }
            }.toString()

            fun absorbClearanceCookies(respObj: JSONObject) {
                val arr = respObj.optJSONArray("clearance_cookies") ?: return
                for (i in 0 until arr.length()) {
                    val pair = arr.optString(i, "").trim()
                    val eq = pair.indexOf('=')
                    if (eq > 0) {
                        val name = pair.substring(0, eq).trim()
                        val value = pair.substring(eq + 1).trim()
                        if (name.startsWith("_fs_ch_cp_") && value.isNotEmpty()) {
                            fxaSharedCookies[name] = value
                        }
                    }
                }
            }

            Thread({
                var obj = if (captchaId.startsWith("kt-")) {
                    loginFirefoxViaAndroidHttp(
                        email = email,
                        password = password,
                        unblockCode = if (pendingMode == "unblock") codeVal else "",
                        otpCode = if (pendingMode == "otp") codeVal else "",
                        captchaId = captchaId,
                        captchaCode = captchaCode,
                        sessionToken = if (pendingMode == "otp") pendingSessionToken else "",
                        verificationMethod = if (pendingMode == "otp") pendingVerifyMethod else ""
                    )
                } else {
                    var goRes = try {
                        JSONObject(RamerNative.firefoxLoginWithEmail(reqJson))
                    } catch (e: Throwable) {
                        JSONObject().put("ok", false).put("error", "خطای داخلی ورود: ${e.message}")
                    }
                    absorbClearanceCookies(goRes)
                    val goAlreadySolvedCaptcha = goRes.optBoolean("captcha_solved", false) ||
                        (captchaId.startsWith("go-") && captchaCode.isNotBlank() && !goRes.optBoolean("needs_captcha", false))
                    // Automatic native Android BoringSSL fallback when Go still receives HTTP 406.
                    // Never discard an already-solved _fs_ch_cp_* cookie or prompt a second CAPTCHA.
                    if (!goRes.optBoolean("ok", false) &&
                        !goRes.optBoolean("needs_captcha", false) &&
                        (goRes.optBoolean("needs_browser_oauth", false) || goRes.optInt("http_status", 0) == 406)
                    ) {
                        goRes = loginFirefoxViaAndroidHttp(
                            email = email,
                            password = password,
                            unblockCode = if (pendingMode == "unblock") codeVal else "",
                            otpCode = if (pendingMode == "otp") codeVal else "",
                            captchaId = "",
                            captchaCode = "",
                            sessionToken = if (pendingMode == "otp") pendingSessionToken else "",
                            verificationMethod = if (pendingMode == "otp") pendingVerifyMethod else "",
                            forceAllowSolve = !goAlreadySolvedCaptcha
                        )
                    }
                    goRes
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed || !dialog.isShowing) return@runOnUiThread
                    submitBtn.isEnabled = true
                    if (obj.optBoolean("ok", false)) {
                        val savedEmail = obj.optString("email", email).trim().lowercase(Locale.US)
                        val accTok = obj.optString("access_token", "").trim()
                        val refTok = obj.optString("refresh_token", "").trim()
                        firefoxAccountEmail = savedEmail
                        firefoxAccessToken = accTok
                        if (refTok.isNotEmpty()) firefoxRefreshToken = refTok
                        saveFirefoxPrefs()
                        updateFirefoxUI()
                        updateProtocolUI()
                        dialog.dismiss()
                        showInAppBanner("✓ اکانت $savedEmail با موفقیت ثبت شد (نامحدود).")
                    } else if (obj.optBoolean("needs_captcha", false)) {
                        submitBtn.text = "ورود و ثبت دائمی اکانت"
                        val cid = obj.optString("captcha_id", "")
                        val cImg = obj.optString("captcha_image", "")
                        val hintMsg = obj.optString("error", "حروف داخل تصویر را با دقت وارد کنید")
                        showFirefoxNativeCaptchaDialog(
                            hintMsg = hintMsg,
                            captchaId = cid,
                            captchaImage = cImg,
                            onSubmit = { enteredCaptcha ->
                                performNativeLoginAttempt(
                                    email = email,
                                    password = password,
                                    codeVal = codeVal,
                                    captchaId = cid,
                                    captchaCode = enteredCaptcha
                                )
                            },
                            onCancel = {
                                statusTv.setTextColor(subColor)
                                statusTv.text = "وارد کردن کد امنیتی لغو شد."
                                statusTv.visibility = View.VISIBLE
                            }
                        )
                    } else if (obj.optBoolean("needs_unblock", false)) {
                        pendingMode = "unblock"
                        challengeInput.hint = "کد ۸ حرفی Unblock Code ایمیل"
                        challengeInput.visibility = View.VISIBLE
                        challengeInput.requestFocus()
                        submitBtn.text = "تایید کد امنیتی و ورود"
                        statusTv.setTextColor(linkColor)
                        statusTv.text = obj.optString("error", "کد امنیتی به ایمیل شما ارسال شد.")
                        statusTv.visibility = View.VISIBLE
                    } else if (obj.optBoolean("needs_otp", false)) {
                        pendingMode = "otp"
                        pendingSessionToken = obj.optString("session_token", "")
                        pendingVerifyMethod = obj.optString("verification_method", "email-otp")
                        challengeInput.hint = if (pendingVerifyMethod == "totp-2fa") "کد ۶ رقمی اپلیکیشن 2FA" else "کد تایید ارسال‌شده به ایمیل"
                        challengeInput.setText("")
                        challengeInput.visibility = View.VISIBLE
                        challengeInput.requestFocus()
                        submitBtn.text = "تایید کد و تکمیل ورود"
                        statusTv.setTextColor(linkColor)
                        statusTv.text = obj.optString("error", "کد تایید را وارد کنید.")
                        statusTv.visibility = View.VISIBLE
                    } else if (obj.optBoolean("needs_browser_oauth", false) || obj.optInt("http_status", 0) == 406) {
                        submitBtn.text = "ورود و ثبت دائمی اکانت"
                        statusTv.setTextColor(linkColor)
                        statusTv.text = "سرور فایرفاکس موقتاً پاسخ HTTP 406 داد. چند لحظه صبر کنید و دوباره روی «ورود و ثبت دائمی اکانت» بزنید (یا IP/اینترنت را عوض کنید)."
                        statusTv.visibility = View.VISIBLE
                    } else {
                        submitBtn.text = "ورود و ثبت دائمی اکانت"
                        statusTv.setTextColor(errColor)
                        statusTv.text = obj.optString("error", "ورود ناموفق بود.")
                        statusTv.visibility = View.VISIBLE
                    }
                }
            }, "ramer-fxa-login").start()
        }

        submitBtn.setOnClickListener {
            val email = emailInput.text.toString().trim()
            val password = passInput.text.toString()
            val codeVal = challengeInput.text.toString().trim()
            if (email.isEmpty() || !email.contains("@")) {
                statusTv.setTextColor(errColor)
                statusTv.text = "لطفاً یک ایمیل معتبر فایرفاکس وارد کنید."
                statusTv.visibility = View.VISIBLE
                return@setOnClickListener
            }
            if (pendingMode != "otp" && password.isEmpty()) {
                statusTv.setTextColor(errColor)
                statusTv.text = "رمز عبور را وارد کنید."
                statusTv.visibility = View.VISIBLE
                return@setOnClickListener
            }
            if ((pendingMode == "otp" || pendingMode == "unblock") && codeVal.isEmpty()) {
                statusTv.setTextColor(errColor)
                statusTv.text = "کد تایید ارسال‌شده به ایمیل را وارد کنید."
                statusTv.visibility = View.VISIBLE
                return@setOnClickListener
            }
            performNativeLoginAttempt(email, password, codeVal)
        }

        dialog.show()
    }

    private fun hkdfSha256Expand(ikm: ByteArray, info: ByteArray, outLen: Int): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(ByteArray(32), "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        val out = ByteArray(outLen)
        var prev = ByteArray(0)
        var pos = 0
        var counter = 1
        while (pos < outLen) {
            val expandMac = javax.crypto.Mac.getInstance("HmacSHA256")
            expandMac.init(javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"))
            expandMac.update(prev)
            expandMac.update(info)
            expandMac.update(counter.toByte())
            prev = expandMac.doFinal()
            val copyLen = minOf(prev.size, outLen - pos)
            System.arraycopy(prev, 0, out, pos, copyLen)
            pos += copyLen
            counter++
        }
        return out
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        if (clean.isEmpty() || clean.length % 2 != 0) return ByteArray(0)
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return ByteArray(0)
            out[i] = ((hi shl 4) + lo).toByte()
        }
        return out
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append("0123456789abcdef"[v ushr 4])
            sb.append("0123456789abcdef"[v and 0x0F])
        }
        return sb.toString()
    }

    private fun buildFxAHawkHeaderKotlin(
        sessionTokenHex: String,
        method: String,
        rawUrl: String,
        contentType: String,
        bodyBytes: ByteArray
    ): String {
        val tokBytes = hexToBytes(sessionTokenHex)
        if (tokBytes.isEmpty()) return ""
        val derived = hkdfSha256Expand(tokBytes, "identity.mozilla.com/picl/v1/sessionToken".toByteArray(Charsets.UTF_8), 64)
        val tokenId = bytesToHex(derived.copyOfRange(0, 32))
        val hmacKey = derived.copyOfRange(32, 64)

        val u = java.net.URL(rawUrl)
        val host = u.host.lowercase(Locale.US)
        val port = if (u.port > 0) u.port else if (u.protocol.equals("https", true)) 443 else 80
        val reqUri = buildString {
            append(if (u.path.isNullOrEmpty()) "/" else u.path)
            if (!u.query.isNullOrEmpty()) {
                append('?')
                append(u.query)
            }
        }
        val nonceBytes = ByteArray(6).also { java.security.SecureRandom().nextBytes(it) }
        val nonce = bytesToHex(nonceBytes)
        val ts = (System.currentTimeMillis() / 1000L).toString()

        val ctNorm = contentType.substringBefore(";").trim().lowercase(Locale.US)
        val pHash = if (bodyBytes.isNotEmpty() || ctNorm.isNotEmpty()) {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            md.update("hawk.1.payload\n".toByteArray(Charsets.UTF_8))
            md.update((ctNorm + "\n").toByteArray(Charsets.UTF_8))
            md.update(bodyBytes)
            md.update("\n".toByteArray(Charsets.UTF_8))
            android.util.Base64.encodeToString(md.digest(), android.util.Base64.NO_WRAP)
        } else {
            ""
        }

        val normalized = "hawk.1.header\n$ts\n$nonce\n${method.uppercase(Locale.US)}\n$reqUri\n$host\n$port\n$pHash\n\n\n"
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(hmacKey, "HmacSHA256"))
        val macB64 = android.util.Base64.encodeToString(mac.doFinal(normalized.toByteArray(Charsets.UTF_8)), android.util.Base64.NO_WRAP)

        return if (pHash.isNotEmpty()) {
            "Hawk id=\"$tokenId\", ts=\"$ts\", nonce=\"$nonce\", hash=\"$pHash\", mac=\"$macB64\""
        } else {
            "Hawk id=\"$tokenId\", ts=\"$ts\", nonce=\"$nonce\", mac=\"$macB64\""
        }
    }

    private val fxaDesktopUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0"
    private val fxaSharedCookies = java.util.concurrent.ConcurrentHashMap<String, String>()
    private val fxaFastlyPendingStates = java.util.concurrent.ConcurrentHashMap<String, FxaFastlyPendingState>()

    private data class FxaFastlyPendingState(
        val base: String,
        val prefix: String,
        val token: String,
        val cookies: MutableMap<String, String>,
        val remainingTasks: MutableList<JSONObject>,
        val answered: MutableList<JSONObject>,
        val createdAtMs: Long = System.currentTimeMillis()
    )

    private fun fxaCookieHeader(map: Map<String, String>): String =
        map.entries.joinToString("; ") { "${it.key}=${it.value}" }

    private fun fxaCaptureSetCookies(conn: java.net.HttpURLConnection, target: MutableMap<String, String>) {
        val headerFields = conn.headerFields ?: return
        for ((k, vals) in headerFields) {
            if (k != null && k.equals("Set-Cookie", ignoreCase = true) && vals != null) {
                for (raw in vals) {
                    val nv = raw.substringBefore(";").trim()
                    val eq = nv.indexOf('=')
                    if (eq > 0) {
                        val name = nv.substring(0, eq).trim()
                        val value = nv.substring(eq + 1).trim()
                        if (name.isNotEmpty()) target[name] = value
                    }
                }
            }
        }
    }

    private fun fxaFastlySolvePow(base: String, targetHex: String): String? {
        val target = hexToBytes(targetHex)
        if (target.size != 32) return null
        val alph = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        val md = java.security.MessageDigest.getInstance("SHA-256")
        val baseBytes = base.toByteArray(Charsets.UTF_8)
        val buf = ByteArray(baseBytes.size + 2)
        System.arraycopy(baseBytes, 0, buf, 0, baseBytes.size)
        for (i in alph.indices) {
            buf[baseBytes.size] = alph[i].code.toByte()
            for (j in alph.indices) {
                buf[baseBytes.size + 1] = alph[j].code.toByte()
                md.reset()
                if (java.util.Arrays.equals(md.digest(buf), target)) {
                    return String(buf, baseBytes.size, 2, Charsets.US_ASCII)
                }
            }
        }
        return null
    }

    private fun fxaFastlyHttpText(
        method: String,
        urlStr: String,
        accept: String,
        cookies: MutableMap<String, String>,
        bodyBytes: ByteArray? = null,
        origin: String = ""
    ): Pair<Int, String> {
        val conn = (java.net.URL(urlStr).openConnection() as java.net.HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 15000
            readTimeout = 20000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", fxaDesktopUserAgent)
            setRequestProperty("Accept", accept)
            setRequestProperty("Accept-Encoding", "identity")
            if (origin.isNotEmpty()) setRequestProperty("Origin", origin)
            val ck = fxaCookieHeader(cookies)
            if (ck.isNotEmpty()) setRequestProperty("Cookie", ck)
            if (bodyBytes != null) {
                setRequestProperty("Content-Type", "application/json")
                doOutput = true
            }
        }
        return try {
            if (bodyBytes != null && bodyBytes.isNotEmpty()) {
                conn.outputStream.use { it.write(bodyBytes) }
            }
            fxaCaptureSetCookies(conn, cookies)
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            status to text
        } finally {
            conn.disconnect()
        }
    }

    private fun fxaParseFastlyInit(script: String, prefix: String): Pair<List<JSONObject>, String>? {
        val initRe = Regex("\\binit\\s*\\(\\s*\\[")
        val matches = initRe.findAll(script).toList()
        for (idx in matches.indices.reversed()) {
            val start = matches[idx].range.last
            if (start < 0 || start >= script.length) continue
            // Extract balanced JSON array [...]
            var depth = 0
            var inStr = false
            var esc = false
            var arrEnd = -1
            for (i in start until script.length) {
                val ch = script[i]
                if (inStr) {
                    if (esc) esc = false
                    else if (ch == '\\') esc = true
                    else if (ch == '"') inStr = false
                } else {
                    when (ch) {
                        '"' -> inStr = true
                        '[' -> depth++
                        ']' -> {
                            depth--
                            if (depth == 0) { arrEnd = i; break }
                        }
                    }
                }
            }
            if (arrEnd < 0) continue
            val arrStr = script.substring(start, arrEnd + 1)
            val rest = script.substring(arrEnd + 1).trimStart()
            if (!rest.startsWith(",")) continue
            val afterComma = rest.substring(1).trimStart()
            val tokMatch = Regex("^\"((?:\\\\.|[^\"])*)\"\\s*,\\s*\"((?:\\\\.|[^\"])*)\"").find(afterComma) ?: continue
            val token = tokMatch.groupValues[1]
            val scriptPrefix = tokMatch.groupValues[2]
            if (scriptPrefix != prefix || token.isEmpty()) continue
            val tasks = try {
                val ja = org.json.JSONArray(arrStr)
                List(ja.length()) { ja.getJSONObject(it) }
            } catch (_: Throwable) {
                continue
            }
            if (tasks.isNotEmpty() && tasks.all { it.optString("ty", "").isNotEmpty() }) {
                return tasks to token
            }
        }
        return null
    }

    private fun fxaRunFastlyRounds(
        base: String,
        prefix: String,
        startToken: String,
        cookies: MutableMap<String, String>,
        startTasks: MutableList<JSONObject>,
        startAnswered: MutableList<JSONObject>
    ): JSONObject {
        val prefixUrl = "$base$prefix"
        val pageUrl = "$base/"
        var token = startToken
        var tasks = startTasks
        var answered = startAnswered

        for (round in 0 until 8) {
            while (tasks.isNotEmpty()) {
                val ch = tasks.removeAt(0)
                when (ch.optString("ty", "")) {
                    "pow" -> {
                        val d = ch.optJSONObject("data") ?: return JSONObject().put("solved", false)
                        val ans = fxaFastlySolvePow(d.optString("base"), d.optString("hash"))
                            ?: return JSONObject().put("solved", false)
                        answered.add(JSONObject().apply {
                            put("ty", "pow")
                            put("base", d.optString("base"))
                            put("answer", ans)
                            put("hmac", d.optString("hmac"))
                            put("expires", d.optString("expires"))
                        })
                    }
                    "pat" -> {
                        val patUrl = "$prefixUrl/pat?token=${java.net.URLEncoder.encode(token, "UTF-8")}"
                        val (pst, pBody) = try {
                            fxaFastlyHttpText("POST", patUrl, "text/plain", cookies, ByteArray(0), base)
                        } catch (_: Throwable) {
                            return JSONObject().put("solved", false)
                        }
                        val authVal = if (pst == 200) {
                            try { JSONObject(pBody).optString("auth", "") } catch (_: Throwable) { "" }
                        } else if (pst == 400 || pst == 401) {
                            ""
                        } else {
                            return JSONObject().put("solved", false)
                        }
                        answered.add(JSONObject().put("ty", "pat").put("auth", authVal))
                    }
                    "clientmetrics" -> {
                        answered.add(JSONObject().apply {
                            put("ty", "clientmetrics")
                            put("webdriver", false)
                            put("bot_detection_result", JSONObject().put("bot_detected", false).put("bot_kind", JSONObject.NULL))
                            put("browser_metrics", JSONObject().put("client_data", "{}").put("error_trace", JSONObject.NULL))
                            put("detector_results", JSONObject())
                            put("v", 2)
                        })
                    }
                    "captcha" -> {
                        val img = ch.optJSONObject("data")?.optString("image_b64", "").orEmpty()
                        if (!img.startsWith("data:image/")) return JSONObject().put("solved", false)
                        val now = System.currentTimeMillis()
                        fxaFastlyPendingStates.entries.removeIf { now - it.value.createdAtMs > 300_000L }
                        val idBytes = ByteArray(8).also { java.security.SecureRandom().nextBytes(it) }
                        val capId = "kt-${bytesToHex(idBytes)}"
                        fxaFastlyPendingStates[capId] = FxaFastlyPendingState(
                            base = base,
                            prefix = prefix,
                            token = token,
                            cookies = cookies,
                            remainingTasks = tasks,
                            answered = answered,
                            createdAtMs = now
                        )
                        return JSONObject()
                            .put("solved", false)
                            .put("needs_captcha", true)
                            .put("captcha_id", capId)
                            .put("captcha_image", img)
                    }
                    else -> return JSONObject().put("solved", false)
                }
            }

            val pbPayload = JSONObject().apply {
                put("token", token)
                val arr = org.json.JSONArray()
                for (a in answered) arr.put(a)
                put("data", arr)
            }.toString().toByteArray(Charsets.UTF_8)

            val (pbSt, pbBody) = try {
                fxaFastlyHttpText("POST", "$prefixUrl/fst-post-back", "application/json", cookies, pbPayload, base)
            } catch (_: Throwable) {
                return JSONObject().put("solved", false)
            }
            if (pbSt != 200) return JSONObject().put("solved", false)
            val pbJson = try { JSONObject(pbBody) } catch (_: Throwable) { return JSONObject().put("solved", false) }
            if (pbJson.optString("status") == "success") {
                val clearance = cookies.filterKeys { it.startsWith("_fs_ch_cp_") }
                if (clearance.isNotEmpty()) {
                    fxaSharedCookies.putAll(clearance)
                    return JSONObject().put("solved", true)
                }
                val (chkSt, chkBody) = try {
                    fxaFastlyHttpText("GET", pageUrl, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", cookies)
                } catch (_: Throwable) {
                    return JSONObject().put("solved", false)
                }
                val stillChallenged = chkSt == 200 && chkBody.contains("/_fs-ch-") && chkBody.contains("Client Challenge")
                if (stillChallenged || cookies.isEmpty()) return JSONObject().put("solved", false)
                fxaSharedCookies.putAll(cookies)
                return JSONObject().put("solved", true)
            }
            val nextCh = pbJson.optJSONArray("ch")
            val nextTok = pbJson.optString("tok", "")
            if (nextCh == null || nextCh.length() == 0 || nextTok.isEmpty()) {
                return JSONObject().put("solved", false)
            }
            tasks = MutableList(nextCh.length()) { nextCh.getJSONObject(it) }
            token = nextTok
            answered = mutableListOf()
        }
        return JSONObject().put("solved", false)
    }

    private fun fxaStartFastlyChallengeKotlin(): JSONObject {
        val prefixRe = Regex("/_fs-ch-[A-Za-z0-9]+")
        for (base in listOf("https://api.accounts.firefox.com", "https://accounts.firefox.com")) {
            val jar = mutableMapOf<String, String>()
            val (st, page) = try {
                fxaFastlyHttpText("GET", "$base/", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", jar)
            } catch (_: Throwable) {
                continue
            }
            if (st != 200 || !page.contains("/_fs-ch-") || !page.contains("Client Challenge")) continue
            val prefix = prefixRe.find(page)?.value ?: continue
            val (sst, script) = try {
                fxaFastlyHttpText("GET", "$base$prefix/script.js?reload=true", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", jar)
            } catch (_: Throwable) {
                continue
            }
            if (sst != 200) continue
            val parsed = fxaParseFastlyInit(script, prefix) ?: continue
            return fxaRunFastlyRounds(base, prefix, parsed.second, jar, parsed.first.toMutableList(), mutableListOf())
        }
        return JSONObject().put("solved", false)
    }

    private fun fxaResumeFastlyCaptchaKotlin(captchaId: String, answer: String): JSONObject {
        val st = fxaFastlyPendingStates.remove(captchaId.trim()) ?: return fxaStartFastlyChallengeKotlin()
        st.answered.add(JSONObject().put("ty", "captcha").put("answer", answer.trim()))
        return fxaRunFastlyRounds(st.base, st.prefix, st.token, st.cookies, st.remainingTasks, st.answered)
    }

    private fun fxaAndroidHttpJson(
        method: String,
        fullUrl: String,
        hawkSessionHex: String,
        payload: JSONObject?
    ): Pair<Int, String> {
        val bodyBytes = payload?.toString()?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
        val ct = if (payload != null) "application/json" else ""
        val conn = (java.net.URL(fullUrl).openConnection() as java.net.HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 15000
            readTimeout = 20000
            setRequestProperty("Accept", "application/json, text/plain, */*")
            setRequestProperty("Accept-Language", "en-US,en;q=0.9")
            setRequestProperty("Accept-Encoding", "identity")
            setRequestProperty("Origin", "https://accounts.firefox.com")
            setRequestProperty("Referer", "https://accounts.firefox.com/")
            setRequestProperty("Sec-Fetch-Dest", "empty")
            setRequestProperty("Sec-Fetch-Mode", "cors")
            setRequestProperty("Sec-Fetch-Site", "same-site")
            setRequestProperty("Connection", "close")
            setRequestProperty("User-Agent", fxaDesktopUserAgent)
            val ck = fxaCookieHeader(fxaSharedCookies)
            if (ck.isNotEmpty()) setRequestProperty("Cookie", ck)
            if (ct.isNotEmpty()) {
                setRequestProperty("Content-Type", ct)
                doOutput = true
            }
            if (hawkSessionHex.isNotBlank()) {
                val hawk = buildFxAHawkHeaderKotlin(hawkSessionHex, method, fullUrl, ct, bodyBytes)
                if (hawk.isNotEmpty()) setRequestProperty("Authorization", hawk)
            }
        }
        return try {
            if (ct.isNotEmpty()) {
                conn.outputStream.use { it.write(bodyBytes) }
            }
            fxaCaptureSetCookies(conn, fxaSharedCookies)
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            status to text
        } finally {
            conn.disconnect()
        }
    }

    private fun fxaAndroidHttpJsonWithFreshRetries(
        method: String,
        fullUrl: String,
        hawkSessionHex: String,
        payload: JSONObject?,
        maxTries: Int
    ): Pair<Int, String> {
        var lastSt = 0
        var lastBody = ""
        val tries = if (maxTries < 1) 1 else maxTries
        for (i in 0 until tries) {
            if (i > 0) {
                try { Thread.sleep(140L + i * 60L) } catch (_: Throwable) {}
            }
            val (st, body) = fxaAndroidHttpJson(method, fullUrl, hawkSessionHex, payload)
            lastSt = st
            lastBody = body
            if (st != 406) return st to body
        }
        return lastSt to lastBody
    }

    private fun fxaAndroidHttpJsonWithChallenge(
        method: String,
        fullUrl: String,
        hawkSessionHex: String,
        payload: JSONObject?,
        allowSolve: Boolean = true
    ): Triple<Int, String, JSONObject?> {
        var lastSt = 0
        var lastBody = ""
        for (attempt in 0..2) {
            val hasClearance = fxaSharedCookies.keys.any { it.startsWith("_fs_ch_cp_") }
            val retries = if (hasClearance || !allowSolve) 6 else 4
            val (st, body) = fxaAndroidHttpJsonWithFreshRetries(method, fullUrl, hawkSessionHex, payload, retries)
            lastSt = st
            lastBody = body
            if (st != 406 || !allowSolve || hasClearance || attempt == 2) return Triple(st, body, null)
            val chal = fxaStartFastlyChallengeKotlin()
            if (chal.optBoolean("needs_captcha", false)) {
                return Triple(st, body, chal)
            }
            if (!chal.optBoolean("solved", false)) {
                return Triple(st, body, null)
            }
        }
        return Triple(lastSt, lastBody, null)
    }

    private fun extractFxACaptchaJson(bodyStr: String): Triple<String, String, Boolean> {
        val raw = try { JSONObject(bodyStr) } catch (_: Throwable) { return Triple("", "", false) }
        fun pickStr(obj: JSONObject, vararg keys: String): String {
            for (k in keys) {
                val v = obj.optString(k, "").trim()
                if (v.isNotEmpty()) return v
            }
            return ""
        }
        var cid = pickStr(raw, "captcha_id", "captchaId", "challenge_id", "challengeId")
        var img = pickStr(raw, "captcha_image", "captchaImage", "captcha_svg", "captcha_url", "captchaUrl", "image")
        if (img.isEmpty()) {
            val nested = raw.optJSONObject("captcha")
            if (nested != null) {
                if (cid.isEmpty()) cid = pickStr(nested, "id")
                img = pickStr(nested, "image", "data", "svg", "url")
            }
        }
        return Triple(cid, img, img.isNotEmpty())
    }

    private fun exchangeFxASessionViaAndroidHttp(email: String, sessionToken: String): JSONObject {
        val rng = java.security.SecureRandom()
        val vBytes = ByteArray(32).also { rng.nextBytes(it) }
        val verifier = android.util.Base64.encodeToString(vBytes, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        val challenge = android.util.Base64.encodeToString(digest, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        val sBytes = ByteArray(16).also { rng.nextBytes(it) }
        val state = android.util.Base64.encodeToString(sBytes, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)

        val authPayload = JSONObject().apply {
            put("client_id", RamerConfigEngine.FIREFOX_OAUTH_CLIENT_ID)
            put("scope", RamerConfigEngine.FIREFOX_OAUTH_SCOPE)
            put("access_type", "offline")
            put("response_type", "code")
            put("state", state)
            put("code_challenge", challenge)
            put("code_challenge_method", "S256")
        }
        val (st, body, capObj) = fxaAndroidHttpJsonWithChallenge("POST", "https://api.accounts.firefox.com/v1/oauth/authorization", sessionToken, authPayload)
        if (capObj != null && capObj.optBoolean("needs_captcha", false)) {
            return JSONObject().put("ok", false).put("http_status", st)
                .put("needs_captcha", true)
                .put("captcha_id", capObj.optString("captcha_id", ""))
                .put("captcha_image", capObj.optString("captcha_image", ""))
                .put("error", "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.")
        }
        if (st == 406) {
            return JSONObject().put("ok", false).put("needs_browser_oauth", true).put("http_status", st)
                .put("error", "سرور فایرفاکس ورود مستقیم API را محدود کرد (HTTP 406).")
        }
        if (st !in 200..299) {
            val errObj = try { JSONObject(body) } catch (_: Throwable) { JSONObject() }
            if (errObj.optInt("errno", 0) == 138) {
                return JSONObject().put("ok", false).put("needs_otp", true)
                    .put("session_token", sessionToken).put("verification_method", "email-2fa")
                    .put("error", "این حساب نیاز به تایید دارد؛ کد ارسال‌شده به ایمیل فایرفاکس را وارد کنید.")
            }
            val msg = errObj.optString("message", "").trim().ifEmpty { "HTTP $st" }
            return JSONObject().put("ok", false).put("http_status", st).put("error", "صدور مجوز OAuth ناموفق بود: $msg")
        }
        val authJson = try { JSONObject(body) } catch (_: Throwable) { JSONObject() }
        val code = authJson.optString("code", "").trim()
        val retState = authJson.optString("state", "").trim()
        if (code.isEmpty() || (retState.isNotEmpty() && retState != state)) {
            return JSONObject().put("ok", false).put("error", "کد OAuth از سرور فایرفاکس دریافت نشد.")
        }
        return exchangeFirefoxOAuthViaAndroidHttp(code, verifier, email, "")
    }

    private fun loginFirefoxViaAndroidHttp(
        email: String,
        password: String,
        unblockCode: String,
        otpCode: String,
        captchaId: String,
        captchaCode: String,
        sessionToken: String,
        verificationMethod: String,
        forceAllowSolve: Boolean = true
    ): JSONObject {
        return try {
            var normEmail = email.trim().lowercase(Locale.US)
            var justSolvedCap = false
            if (captchaId.startsWith("kt-") && captchaCode.isNotBlank()) {
                val res = fxaResumeFastlyCaptchaKotlin(captchaId, captchaCode)
                if (res.optBoolean("needs_captcha", false)) {
                    return JSONObject().put("ok", false).put("http_status", 406)
                        .put("needs_captcha", true)
                        .put("captcha_id", res.optString("captcha_id", ""))
                        .put("captcha_image", res.optString("captcha_image", ""))
                        .put("error", "حروف واردشده نادرست بود (به حروف کوچک و بزرگ دقت کنید)؛ تصویر جدید را وارد کنید.")
                }
                if (!res.optBoolean("solved", false)) {
                    return JSONObject().put("ok", false).put("needs_browser_oauth", true).put("http_status", 406)
                        .put("error", "بررسی امنیتی ناموفق بود؛ دوباره تلاش کنید.")
                }
                justSolvedCap = true
            }
            val effectiveAllowSolve = forceAllowSolve && !justSolvedCap && fxaSharedCookies.keys.none { it.startsWith("_fs_ch_cp_") }

            if (otpCode.isNotBlank() && sessionToken.isNotBlank()) {
                val vm = verificationMethod.trim().lowercase(Locale.US)
                val endpoint = if (vm == "totp-2fa" || vm == "totp") "/v1/session/verify/totp" else "/v1/session/verify_code"
                val (st, body, capObj) = fxaAndroidHttpJsonWithChallenge(
                    "POST",
                    "https://api.accounts.firefox.com$endpoint",
                    sessionToken,
                    JSONObject().put("code", otpCode.trim()),
                    allowSolve = effectiveAllowSolve
                )
                if (capObj != null && capObj.optBoolean("needs_captcha", false)) {
                    return JSONObject().put("ok", false).put("http_status", st)
                        .put("needs_captcha", true)
                        .put("captcha_id", capObj.optString("captcha_id", ""))
                        .put("captcha_image", capObj.optString("captcha_image", ""))
                        .put("error", "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را با رعایت حروف کوچک و بزرگ وارد کنید.")
                }
                if (st == 406) {
                    return JSONObject().put("ok", false).put("needs_browser_oauth", true).put("http_status", st)
                        .put("error", "سرور فایرفاکس درخواست مستقیم API را محدود کرد (HTTP 406).")
                }
                if (st !in 200..299) {
                    val msg = try { JSONObject(body).optString("message", "").trim() } catch (_: Throwable) { "" }
                    return JSONObject().put("ok", false).put("http_status", st)
                        .put("needs_otp", true).put("session_token", sessionToken).put("verification_method", vm)
                        .put("error", msg.ifEmpty { "کد تایید نادرست یا منقضی شده است." })
                }
                return exchangeFxASessionViaAndroidHttp(normEmail, sessionToken)
            }

            fun doLogin(loginEmail: String, origEmail: String, vMethod: String): Triple<Int, String, JSONObject?> {
                val pwReq = JSONObject().put("email", loginEmail).put("password", password).toString()
                val pwResp = JSONObject(RamerNative.firefoxDeriveAuthPW(pwReq))
                if (!pwResp.optBoolean("ok", false)) {
                    throw IllegalStateException(pwResp.optString("error", "خطا در آماده‌سازی ورود."))
                }
                val authPW = pwResp.optString("auth_pw", "")
                val payload = JSONObject().apply {
                    put("email", loginEmail)
                    put("authPW", authPW)
                    if (origEmail.isNotEmpty()) put("originalLoginEmail", origEmail)
                    if (vMethod.isNotEmpty()) put("verificationMethod", vMethod)
                    if (unblockCode.isNotBlank()) put("unblockCode", unblockCode.trim().uppercase(Locale.US))
                }
                return fxaAndroidHttpJsonWithChallenge("POST", "https://api.accounts.firefox.com/v1/account/login", "", payload, allowSolve = effectiveAllowSolve)
            }

            var (st, body, capObj) = doLogin(normEmail, "", "email-2fa")
            if (capObj != null && capObj.optBoolean("needs_captcha", false)) {
                return JSONObject().put("ok", false).put("http_status", st)
                    .put("needs_captcha", true)
                    .put("captcha_id", capObj.optString("captcha_id", ""))
                    .put("captcha_image", capObj.optString("captcha_image", ""))
                    .put("error", "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.")
            }
            if (st !in 200..299 && st != 406) {
                val checkObj = try { JSONObject(body) } catch (_: Throwable) { JSONObject() }
                val errno = checkObj.optInt("errno", 0)
                val canonical = checkObj.optString("email", "").trim()
                if (errno == 107) {
                    val r = doLogin(normEmail, "", "")
                    st = r.first; body = r.second; capObj = r.third
                } else if (errno == 120 && canonical.isNotEmpty() && canonical != normEmail) {
                    normEmail = canonical
                    val r = doLogin(normEmail, email.trim(), "email-2fa")
                    st = r.first; body = r.second; capObj = r.third
                }
                if (capObj != null && capObj.optBoolean("needs_captcha", false)) {
                    return JSONObject().put("ok", false).put("http_status", st)
                        .put("needs_captcha", true)
                        .put("captcha_id", capObj.optString("captcha_id", ""))
                        .put("captcha_image", capObj.optString("captcha_image", ""))
                        .put("error", "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.")
                }
            }
            if (st == 406) {
                return JSONObject().put("ok", false).put("needs_browser_oauth", true).put("http_status", st)
                    .put("error", "سرور فایرفاکس ورود مستقیم API را محدود کرد (HTTP 406).")
            }
            if (st !in 200..299) {
                val (cid, cImg, hasCap) = extractFxACaptchaJson(body)
                if (hasCap) {
                    return JSONObject().put("ok", false).put("http_status", st)
                        .put("needs_captcha", true).put("captcha_id", cid).put("captcha_image", cImg)
                        .put("error", "لطفاً حروف داخل تصویر امنیتی (CAPTCHA) را وارد کنید.")
                }
                val errObj = try { JSONObject(body) } catch (_: Throwable) { JSONObject() }
                return when (errObj.optInt("errno", 0)) {
                    102 -> JSONObject().put("ok", false).put("http_status", st).put("error", "حسابی با این ایمیل در فایرفاکس یافت نشد. ابتدا ثبت‌نام کنید.")
                    103 -> JSONObject().put("ok", false).put("http_status", st).put("error", "رمز عبور نادرست است.")
                    114 -> JSONObject().put("ok", false).put("http_status", st).put("error", "تعداد تلاش‌ها زیاد بوده است؛ چند دقیقه دیگر امتحان کنید.")
                    125 -> {
                        try {
                            fxaAndroidHttpJsonWithChallenge("POST", "https://api.accounts.firefox.com/v1/account/login/send_unblock_code", "", JSONObject().put("email", normEmail))
                        } catch (_: Throwable) {}
                        JSONObject().put("ok", false).put("http_status", st).put("needs_unblock", true)
                            .put("error", "فایرفاکس درخواست تایید امنیتی (Unblock Code) داد و کد را به ایمیل شما ارسال کرد. کد ۸ حرفی ایمیل را وارد کنید.")
                    }
                    127 -> JSONObject().put("ok", false).put("http_status", st).put("needs_unblock", true)
                        .put("error", "کد امنیتی (Unblock Code) نامعتبر است؛ کد جدید را از ایمیل وارد کنید.")
                    else -> {
                        val msg = errObj.optString("message", "").trim().ifEmpty { "HTTP $st" }
                        JSONObject().put("ok", false).put("http_status", st).put("error", "ورود ناموفق بود: $msg")
                    }
                }
            }
            val loginOut = JSONObject(body)
            val newSess = loginOut.optString("sessionToken", "").trim()
            if (newSess.isEmpty()) {
                return JSONObject().put("ok", false).put("error", "پاسخ ورود از فایرفاکس ناقص بود.")
            }
            if (!loginOut.optBoolean("verified", false)) {
                val vm = loginOut.optString("verificationMethod", "").trim().ifEmpty { "email-2fa" }
                val prompt = if (vm == "totp-2fa") "کد ۶ رقمی اپلیکیشن احراز هویت (2FA) را وارد کنید." else "کد تایید ارسال‌شده به ایمیل فایرفاکس را وارد کنید."
                return JSONObject().put("ok", false).put("needs_otp", true)
                    .put("session_token", newSess).put("verification_method", vm).put("error", prompt)
            }
            exchangeFxASessionViaAndroidHttp(normEmail.lowercase(Locale.US), newSess)
        } catch (e: Throwable) {
            JSONObject().put("ok", false).put("error", "خطا در ارتباط با Mozilla Accounts: ${e.message}")
        }
    }

    private fun decodeCaptchaBitmap(rawImage: String): Bitmap? {
        val clean = rawImage.trim()
        if (clean.isEmpty()) return null
        return try {
            if (clean.startsWith("https://", ignoreCase = true)) {
                val conn = (java.net.URL(clean).openConnection() as java.net.HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 10000
                    readTimeout = 10000
                }
                try {
                    if (conn.responseCode !in 200..299) return null
                    val bytes = conn.inputStream.use { input ->
                        val baos = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(4096)
                        var total = 0
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            total += n
                            if (total > 1024 * 1024) break
                            baos.write(buf, 0, n)
                        }
                        baos.toByteArray()
                    }
                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                } finally {
                    conn.disconnect()
                }
            } else {
                val b64 = if (clean.startsWith("data:", ignoreCase = true) && clean.contains(",")) {
                    clean.substringAfter(",")
                } else {
                    clean
                }
                val decoded = android.util.Base64.decode(b64, android.util.Base64.DEFAULT)
                BitmapFactory.decodeByteArray(decoded, 0, decoded.size)
            }
        } catch (_: Throwable) {
            null
        }
    }

    // 100% native Android CAPTCHA dialog (NO WebView, NO browser).
    private fun showFirefoxNativeCaptchaDialog(
        hintMsg: String,
        captchaId: String,
        captchaImage: String,
        onSubmit: (String) -> Unit,
        onCancel: () -> Unit
    ) {
        if (isFinishing || isDestroyed) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val subColor = Color.parseColor(if (isLight) "#475569" else "#CBD5E1")
        val hintColor = Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
        val errColor = Color.parseColor(if (isLight) "#DC2626" else "#F87171")
        val inputBg = if (isLight) R.drawable.bg_input_day else R.drawable.bg_input

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }

        root.addView(TextView(this).apply {
            text = "کد امنیتی (CAPTCHA)"
            textSize = 15.2f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
        })
        root.addView(TextView(this).apply {
            text = hintMsg.ifBlank { "حروف داخل تصویر را وارد کنید" }
            textSize = 11.4f
            setTextColor(subColor)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        })

        val imageBox = FrameLayout(this).apply {
            background = GradientDrawable().apply {
                cornerRadius = dp(12).toFloat()
                setColor(Color.WHITE)
                setStroke(dp(1), Color.parseColor(if (isLight) "#FDBA74" else "#9A3412"))
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(96)
            ).apply { topMargin = dp(12) }
        }
        val captchaIv = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = "تصویر کد امنیتی"
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            ).apply { setMargins(dp(8), dp(8), dp(8), dp(8)) }
        }
        val loadingTv = TextView(this).apply {
            text = "در حال دریافت تصویر امنیتی..."
            textSize = 11f
            setTextColor(hintColor)
            gravity = Gravity.CENTER
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }
        imageBox.addView(captchaIv)
        imageBox.addView(loadingTv)
        root.addView(imageBox)

        val codeInput = EditText(this).apply {
            hint = "حروف دقیق تصویر را وارد کنید"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
            gravity = Gravity.CENTER
            setBackgroundResource(inputBg)
            setTextColor(titleColor)
            setHintTextColor(hintColor)
            textSize = 14.5f
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(46)
            ).apply { topMargin = dp(12) }
        }
        root.addView(codeInput)

        root.addView(TextView(this).apply {
            text = "حساس به حروف کوچک و بزرگ (مثلاً a ≠ A)"
            textSize = 10.2f
            gravity = Gravity.CENTER
            setTextColor(hintColor)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
        })

        val errTv = TextView(this).apply {
            textSize = 11f
            setTextColor(errColor)
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        }
        root.addView(errTv)

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(12) }
        }
        val confirmBtn = Button(this).apply {
            text = "ادامه"
            isAllCaps = false
            setTextColor(Color.WHITE)
            textSize = 13f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setBackgroundResource(R.drawable.bg_btn_cta_orange)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(0, dp(44), 1f).apply { marginStart = dp(6) }
        }
        val cancelBtn = Button(this).apply {
            text = "انصراف"
            isAllCaps = false
            setTextColor(subColor)
            textSize = 12.6f
            setBackgroundResource(if (isLight) R.drawable.bg_btn_tile_idle_day else R.drawable.bg_btn_tile_idle)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(0, dp(44), 0.7f).apply { marginEnd = dp(6) }
        }
        btnRow.addView(confirmBtn)
        btnRow.addView(cancelBtn)
        root.addView(btnRow)

        val capDialog = android.app.AlertDialog.Builder(this)
            .setView(root)
            .setCancelable(true)
            .create()
        capDialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        var submitted = false
        capDialog.setOnDismissListener {
            if (!submitted) onCancel()
        }
        cancelBtn.setOnClickListener { capDialog.dismiss() }
        confirmBtn.setOnClickListener {
            val entered = codeInput.text.toString().trim()
            if (entered.isEmpty()) {
                errTv.text = "لطفاً حروف داخل تصویر را وارد کنید."
                errTv.visibility = View.VISIBLE
                return@setOnClickListener
            }
            submitted = true
            capDialog.dismiss()
            onSubmit(entered)
        }
        capDialog.show()

        if (captchaImage.isNotBlank()) {
            Thread({
                val bmp = decodeCaptchaBitmap(captchaImage)
                runOnUiThread {
                    if (isFinishing || isDestroyed || !capDialog.isShowing) return@runOnUiThread
                    if (bmp != null) {
                        captchaIv.setImageBitmap(bmp)
                        loadingTv.visibility = View.GONE
                    } else {
                        loadingTv.text = "بارگذاری تصویر کپچا ناموفق بود (id: ${captchaId.take(8)})"
                        loadingTv.setTextColor(errColor)
                    }
                }
            }, "ramer-fxa-captcha-img").start()
        } else {
            loadingTv.text = "تصویر امنیتی از سرور دریافت نشد."
            loadingTv.setTextColor(errColor)
        }
    }

    private fun exchangeFirefoxOAuthViaAndroidHttp(
        code: String,
        codeVerifier: String,
        fallbackEmail: String,
        redirectUri: String = ""
    ): JSONObject {
        val payload = JSONObject().apply {
            put("grant_type", "authorization_code")
            put("client_id", RamerConfigEngine.FIREFOX_OAUTH_CLIENT_ID)
            put("code", code.trim())
            put("code_verifier", codeVerifier.trim())
            if (redirectUri.trim().isNotEmpty()) put("redirect_uri", redirectUri.trim())
        }.toString().toByteArray(Charsets.UTF_8)

        var lastStatus = 0
        var lastError = ""
        for (endpoint in listOf("https://oauth.accounts.firefox.com/v1/token", "https://api.accounts.firefox.com/v1/oauth/token")) {
            for (tryIdx in 0 until 3) {
                if (tryIdx > 0) {
                    try { Thread.sleep(140L * tryIdx) } catch (_: Throwable) {}
                }
                val conn = (java.net.URL(endpoint).openConnection() as java.net.HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 15000
                    readTimeout = 18000
                    doOutput = true
                    setRequestProperty("User-Agent", fxaDesktopUserAgent)
                    setRequestProperty("Accept", "application/json;q=0.9,*/*;q=0.2")
                    setRequestProperty("Accept-Language", "en-US, en")
                    setRequestProperty("Accept-Encoding", "identity")
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    setRequestProperty("Cache-Control", "no-cache")
                    setRequestProperty("Pragma", "no-cache")
                    setRequestProperty("Sec-Fetch-Dest", "empty")
                    setRequestProperty("Sec-Fetch-Mode", "no-cors")
                    setRequestProperty("Sec-Fetch-Site", "none")
                    setRequestProperty("Priority", "u=4")
                    setRequestProperty("Connection", "close")
                    val ck = fxaCookieHeader(fxaSharedCookies)
                    if (ck.isNotEmpty()) setRequestProperty("Cookie", ck)
                }
                try {
                    conn.outputStream.use { it.write(payload) }
                    val status = conn.responseCode
                    lastStatus = status
                    val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                    val bodyStr = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                    if (status == 406) {
                        lastError = "تبدیل کد OAuth به توکن محدود شد (HTTP 406)."
                        continue
                    }
                    if (status !in 200..299) {
                        return JSONObject()
                            .put("ok", false)
                            .put("http_status", status)
                            .put("error", "تبدیل کد OAuth به توکن ناموفق بود (HTTP $status).")
                    }
                    val tokJson = JSONObject(bodyStr)
                    val accTok = tokJson.optString("access_token", "").trim()
                    val refTok = tokJson.optString("refresh_token", "").trim()
                    if (accTok.isEmpty()) {
                        return JSONObject().put("ok", false).put("error", "پاسخ توکن فایرفاکس نامعتبر بود.")
                    }
                    var finalEmail = fallbackEmail.trim().lowercase(Locale.US)
                    if (finalEmail.isEmpty()) {
                        finalEmail = try {
                            val profConn = (java.net.URL("https://profile.accounts.firefox.com/v1/profile").openConnection() as java.net.HttpURLConnection).apply {
                                requestMethod = "GET"
                                connectTimeout = 10000
                                readTimeout = 10000
                                setRequestProperty("Authorization", "Bearer $accTok")
                                setRequestProperty("Accept", "application/json")
                                setRequestProperty("Accept-Encoding", "identity")
                                setRequestProperty("Connection", "close")
                                setRequestProperty("User-Agent", fxaDesktopUserAgent)
                            }
                            try {
                                if (profConn.responseCode in 200..299) {
                                    val pStr = profConn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                                    JSONObject(pStr).optString("email", "").trim().lowercase(Locale.US)
                                } else ""
                            } finally {
                                profConn.disconnect()
                            }
                        } catch (_: Throwable) {
                            ""
                        }
                    }
                    return JSONObject()
                        .put("ok", true)
                        .put("email", finalEmail)
                        .put("access_token", accTok)
                        .put("refresh_token", refTok)
                } catch (e: Throwable) {
                    lastError = "خطا در دریافت توکن فایرفاکس: ${e.message}"
                    break
                } finally {
                    conn.disconnect()
                }
            }
        }
        return JSONObject()
            .put("ok", false)
            .put("http_status", lastStatus)
            .put("error", lastError.ifEmpty { "دریافت توکن از فایرفاکس ناموفق بود." })
    }

    private fun verifyMozillaVpnLoopbackCode(code: String, codeVerifier: String, fallbackEmail: String): JSONObject {
        val verifyUrl = java.net.URL("https://vpn.mozilla.org/api/v2/vpn/login/verify")
        val payload = JSONObject().apply {
            put("code", code.trim())
            put("code_verifier", codeVerifier.trim())
        }.toString().toByteArray(Charsets.UTF_8)
        val conn = (verifyUrl.openConnection() as java.net.HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15000
            readTimeout = 18000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Accept-Encoding", "identity")
            setRequestProperty("User-Agent", fxaDesktopUserAgent)
        }
        return try {
            conn.outputStream.use { it.write(payload) }
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val bodyStr = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            if (status !in 200..299) {
                return JSONObject().put("ok", false).put("http_status", status)
            }
            val parsed = JSONObject(bodyStr)
            val tok = parsed.optString("token", "").trim()
                .ifEmpty { parsed.optString("access_token", "").trim() }
            val refTok = parsed.optString("refresh_token", "").trim()
            val userEmail = parsed.optJSONObject("user")?.optString("email", "")?.trim().orEmpty()
                .ifEmpty { parsed.optString("email", "").trim() }
                .ifEmpty { fallbackEmail.trim() }
                .lowercase(Locale.US)
            if (tok.isEmpty()) {
                return JSONObject().put("ok", false).put("http_status", status)
            }
            JSONObject()
                .put("ok", true)
                .put("email", userEmail)
                .put("access_token", tok)
                .put("refresh_token", refTok)
        } catch (_: Throwable) {
            JSONObject().put("ok", false)
        } finally {
            conn.disconnect()
        }
    }

    // Real external phone browser OAuth flow via local 127.0.0.1 loopback callback.
    // Strictly NO in-app WebView.
    private fun startFirefoxExternalBrowserOAuth(prefillEmail: String = "") {
        if (isFinishing || isDestroyed) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val subColor = Color.parseColor(if (isLight) "#475569" else "#CBD5E1")
        val hintColor = Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
        val accentColor = Color.parseColor(if (isLight) "#C2410C" else "#FDBA74")
        val errColor = Color.parseColor(if (isLight) "#DC2626" else "#F87171")
        val inputBg = if (isLight) R.drawable.bg_input_day else R.drawable.bg_input

        val rng = java.security.SecureRandom()
        val vBytes = ByteArray(32).also { rng.nextBytes(it) }
        val codeVerifier = android.util.Base64.encodeToString(vBytes, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(codeVerifier.toByteArray(Charsets.US_ASCII))
        val codeChallenge = android.util.Base64.encodeToString(digest, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        val sBytes = ByteArray(16).also { rng.nextBytes(it) }
        val expectedState = android.util.Base64.encodeToString(sBytes, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        val cleanPrefill = prefillEmail.trim().lowercase(Locale.US)

        val serverSocket = try {
            java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).apply {
                soTimeout = 180_000
            }
        } catch (e: Throwable) {
            showInAppBanner("راه‌اندازی دریافت‌کننده محلی مرورگر ناموفق بود: ${e.message}", isError = true)
            return
        }
        val loopbackPort = serverSocket.localPort
        val redirectUri = "http://127.0.0.1:$loopbackPort/"
        val handled = AtomicBoolean(false)
        val cancelled = AtomicBoolean(false)
        // Free Firefox IP Protection (client 5882386c6d801776) only permits the WebChannel redirect URI
        // (`urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel`). Opening vpn.mozilla.org/api/v2/vpn/login/linux
        // uses paid Mozilla VPN (client e6eb0d1e856335fc) and redirects free accounts to the €4.99/mo pricing page.
        val accountsUrl = if (cleanPrefill.contains("@")) {
            "https://accounts.firefox.com/signin?email=${java.net.URLEncoder.encode(cleanPrefill, "UTF-8")}"
        } else {
            "https://accounts.firefox.com/settings"
        }
        val paidVpnLaunchUrl = "https://vpn.mozilla.org/api/v2/vpn/login/linux?port=$loopbackPort&code_challenge=${java.net.URLEncoder.encode(codeChallenge, "UTF-8")}&code_challenge_method=S256"
        var launchUrl = accountsUrl

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(TextView(this).apply {
            text = "مرورگر گوشی / ثبت دستی توکن"
            textSize = 15.2f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        val closeBtn = TextView(this).apply {
            text = "✕"
            textSize = 16f
            setTextColor(hintColor)
            setPadding(dp(8), dp(2), dp(8), dp(2))
        }
        header.addView(closeBtn)
        root.addView(header)

        val statusTv = TextView(this).apply {
            text = "توجه: موزیلا برای اکانت رایگان Firefox IP Protection اجازه بازگشت خودکار از مرورگر خارجی را نمی‌دهد (صفحه vpn.mozilla.org فقط برای اشتراک پولی ۴.۹۹ یورویی Mozilla VPN است). برای اکانت رایگان از ورود ایمیل، رمز و کپچای داخل برنامه استفاده کنید."
            textSize = 11.2f
            setTextColor(subColor)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        root.addView(statusTv)

        val progressBar = android.widget.ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(3)
            ).apply { topMargin = dp(10) }
        }
        root.addView(progressBar)

        val manualInput = EditText(this).apply {
            hint = "اختیاری: لینک بازگشت (127.0.0.1) یا کد / توکن"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
            setBackgroundResource(inputBg)
            setTextColor(titleColor)
            setHintTextColor(hintColor)
            textSize = 11.8f
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(44)
            ).apply { topMargin = dp(12) }
        }
        root.addView(manualInput)

        val submitManualBtn = Button(this).apply {
            text = "ثبت دستی کد / لینک بازگشت"
            isAllCaps = false
            setTextColor(Color.WHITE)
            textSize = 12.2f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setBackgroundResource(R.drawable.bg_btn_cta_orange)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(42)
            ).apply { topMargin = dp(8) }
        }
        root.addView(submitManualBtn)

        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        val reopenBtn = Button(this).apply {
            text = "باز کردن اکانت Mozilla"
            isAllCaps = false
            setTextColor(accentColor)
            textSize = 11.2f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setBackgroundResource(if (isLight) R.drawable.bg_btn_tile_idle_day else R.drawable.bg_btn_tile_idle)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(0, dp(38), 1f).apply { marginStart = dp(4) }
        }
        val copyBtn = Button(this).apply {
            text = "کپی لینک"
            isAllCaps = false
            setTextColor(subColor)
            textSize = 11.2f
            setBackgroundResource(if (isLight) R.drawable.bg_btn_tile_idle_day else R.drawable.bg_btn_tile_idle)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(38)).apply {
                marginEnd = dp(4)
            }
        }
        actionRow.addView(reopenBtn)
        actionRow.addView(copyBtn)
        root.addView(actionRow)

        val paidVpnBtn = TextView(this).apply {
            text = "ورود با اشتراک پولی Mozilla VPN (فقط اگر اشتراک فعال دارید)"
            textSize = 10.6f
            setTextColor(hintColor)
            gravity = Gravity.CENTER
            setPadding(dp(8), dp(10), dp(8), dp(2))
            isClickable = true
            isFocusable = true
        }
        root.addView(paidVpnBtn)

        val dialog = android.app.AlertDialog.Builder(this)
            .setView(root)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        closeBtn.setOnClickListener { dialog.dismiss() }
        dialog.setOnDismissListener {
            cancelled.set(true)
            try { serverSocket.close() } catch (_: Throwable) {}
        }

        fun openInExternalBrowser(url: String) {
            try {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                statusTv.setTextColor(subColor)
                statusTv.text = "مرورگر گوشی باز شد. پس از ورود، حساب به‌صورت خودکار ثبت می‌شود (یا لینک بازگشت را پایین بچسبانید)."
            } catch (_: Throwable) {
                copyToClipboard("Firefox Login URL", url)
                statusTv.setTextColor(accentColor)
                statusTv.text = "مرورگر به‌صورت خودکار باز نشد؛ لینک ورود کپی شد. آن را در مرورگر گوشی باز کنید."
            }
        }

        reopenBtn.setOnClickListener { openInExternalBrowser(accountsUrl) }
        paidVpnBtn.setOnClickListener {
            launchUrl = paidVpnLaunchUrl
            openInExternalBrowser(paidVpnLaunchUrl)
        }
        copyBtn.setOnClickListener {
            copyToClipboard("Firefox Login URL", launchUrl)
            showInAppBanner("✓ لینک حساب Mozilla کپی شد.")
        }

        fun finalizeTokenResult(accTok: String, refTok: String, email: String) {
            val savedEmail = email.trim().lowercase(Locale.US)
            firefoxAccountEmail = savedEmail
            firefoxAccessToken = accTok.trim()
            if (refTok.trim().isNotEmpty()) firefoxRefreshToken = refTok.trim()
            saveFirefoxPrefs()
            updateFirefoxUI()
            updateProtocolUI()
            dialog.dismiss()
            val label = if (savedEmail.isNotEmpty()) savedEmail else "Firefox"
            showInAppBanner("✓ اکانت $label با موفقیت ثبت شد (نامحدود).")
        }

        fun processCallbackOrManual(rawValue: String, checkState: Boolean) {
            val clean = rawValue.trim()
            if (clean.isEmpty()) return
            var code = ""
            var directToken = ""
            var returnedState = ""
            if (clean.startsWith("http://") || clean.startsWith("https://")) {
                val parsed = try { Uri.parse(clean) } catch (_: Throwable) { null }
                code = parsed?.getQueryParameter("code").orEmpty().trim()
                directToken = parsed?.getQueryParameter("token").orEmpty().trim()
                    .ifEmpty { parsed?.getQueryParameter("access_token").orEmpty().trim() }
                returnedState = parsed?.getQueryParameter("state").orEmpty().trim()
            } else if (clean.contains(".") && clean.length >= 40) {
                directToken = clean
            } else {
                code = clean
            }
            if (checkState && returnedState.isNotEmpty() && returnedState != expectedState) {
                runOnUiThread {
                    if (isFinishing || isDestroyed || !dialog.isShowing) return@runOnUiThread
                    statusTv.setTextColor(errColor)
                    statusTv.text = "خطای امنیتی OAuth (عدم تطابق state). دوباره تلاش کنید."
                }
                return
            }
            if (code.isEmpty() && directToken.isEmpty()) return
            if (!handled.compareAndSet(false, true)) return
            try { serverSocket.close() } catch (_: Throwable) {}

            runOnUiThread {
                if (isFinishing || isDestroyed || !dialog.isShowing) return@runOnUiThread
                progressBar.visibility = View.VISIBLE
                progressBar.isIndeterminate = true
                statusTv.setTextColor(subColor)
                statusTv.text = "در حال دریافت توکن و ثبت دائمی اکانت..."
            }

            Thread({
                val resultObj = if (directToken.isNotEmpty()) {
                    JSONObject().put("ok", true).put("access_token", directToken).put("email", cleanPrefill)
                } else {
                    var res = verifyMozillaVpnLoopbackCode(code, codeVerifier, cleanPrefill)
                    if (!res.optBoolean("ok", false)) {
                        val exReq = JSONObject().apply {
                            put("code", code)
                            put("code_verifier", codeVerifier)
                            put("redirect_uri", redirectUri)
                            if (cleanPrefill.contains("@")) put("email", cleanPrefill)
                        }.toString()
                        res = try {
                            JSONObject(RamerNative.firefoxExchangeOAuthCode(exReq))
                        } catch (_: Throwable) {
                            JSONObject().put("ok", false).put("http_status", 406)
                        }
                        if (!res.optBoolean("ok", false) && res.optInt("http_status", 0) == 406) {
                            res = exchangeFirefoxOAuthViaAndroidHttp(code, codeVerifier, cleanPrefill, redirectUri)
                        }
                    }
                    res
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed || !dialog.isShowing) return@runOnUiThread
                    if (resultObj.optBoolean("ok", false)) {
                        finalizeTokenResult(
                            accTok = resultObj.optString("access_token", ""),
                            refTok = resultObj.optString("refresh_token", ""),
                            email = resultObj.optString("email", cleanPrefill)
                        )
                    } else {
                        handled.set(false)
                        progressBar.visibility = View.GONE
                        statusTv.setTextColor(errColor)
                        statusTv.text = resultObj.optString("error", "ثبت کد/توکن ناموفق بود؛ دوباره تلاش کنید.")
                    }
                }
            }, "ramer-fxa-loopback-exchange").start()
        }

        submitManualBtn.setOnClickListener {
            val valStr = manualInput.text.toString().trim()
            if (valStr.isEmpty()) {
                statusTv.setTextColor(errColor)
                statusTv.text = "لینک بازگشت مرورگر، کد یا توکن را وارد کنید."
                return@setOnClickListener
            }
            processCallbackOrManual(valStr, checkState = false)
        }

        dialog.show()

        // Open accounts.firefox.com in the phone's external browser (never auto-redirect free
        // accounts to vpn.mozilla.org/api/v2/vpn/login/linux which opens the €4.99/mo pricing page).
        progressBar.visibility = View.GONE
        openInExternalBrowser(accountsUrl)

        // 2) Listen on 127.0.0.1:<loopbackPort> for the external phone browser redirect callback.
        Thread({
            while (!cancelled.get() && !handled.get() && !serverSocket.isClosed) {
                val sock = try {
                    serverSocket.accept()
                } catch (_: Throwable) {
                    break
                }
                try {
                    sock.soTimeout = 5000
                    val reader = sock.getInputStream().bufferedReader(Charsets.UTF_8)
                    val requestLine = reader.readLine().orEmpty()
                    // Drain HTTP request headers before responding so Chrome doesn't reset the socket.
                    while (true) {
                        val hdr = reader.readLine() ?: break
                        if (hdr.isEmpty()) break
                    }
                    val pathPart = requestLine.split(" ").getOrNull(1).orEmpty()
                    val fullCallback = "http://127.0.0.1:$loopbackPort$pathPart"
                    val isFavicon = pathPart.startsWith("/favicon")
                    val html = if (isFavicon) {
                        ""
                    } else {
                        "<!DOCTYPE html><html lang='fa' dir='rtl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>RAM VPN</title></head>" +
                            "<body style='font-family:sans-serif;background:#0f172a;color:#f8fafc;text-align:center;padding:48px 20px;'>" +
                            "<h2 style='color:#fb923c;'>ورود با موفقیت انجام شد</h2>" +
                            "<p>اطلاعات به اپلیکیشن RAM VPN ارسال شد. می‌توانید این صفحه را ببندید و به اپلیکیشن برگردید.</p></body></html>"
                    }
                    val respBytes = html.toByteArray(Charsets.UTF_8)
                    val statusLine = if (isFavicon) "HTTP/1.1 204 No Content\r\n" else "HTTP/1.1 200 OK\r\n"
                    val headers = statusLine +
                        "Content-Type: text/html; charset=utf-8\r\n" +
                        "Content-Length: ${respBytes.size}\r\n" +
                        "Connection: close\r\n\r\n"
                    sock.getOutputStream().apply {
                        write(headers.toByteArray(Charsets.UTF_8))
                        if (respBytes.isNotEmpty()) write(respBytes)
                        flush()
                    }
                    if (!isFavicon && (pathPart.contains("code=") || pathPart.contains("token="))) {
                        processCallbackOrManual(fullCallback, checkState = true)
                    }
                } catch (_: Throwable) {
                } finally {
                    try { sock.close() } catch (_: Throwable) {}
                }
            }
        }, "ramer-fxa-loopback-server").start()
    }

    private fun startIsolatedFirefoxConnection() {
        val accessTok = firefoxAccessToken.trim()
        val refreshTok = firefoxRefreshToken.trim()
        val jwtTok = firefoxProxyPassJwt.trim()
        if (accessTok.isEmpty() && refreshTok.isEmpty() && jwtTok.isEmpty()) {
            connectionState = "disconnected"
            showHomeError("برای اتصال به Firefox VPN، ابتدا وارد اکانت Firefox خود شوید.")
            switchMainTab(1)
            switchConfigSubTab("firefox")
            renderHeroState()
            return
        }
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "firefox",
            regime = "auto",
            endpoint = "",
            sni = "",
            sharedSecret = "ramer-firefox-session",
            fragmentSize = 0,
            maxQps = qpsPerResolver,
            resolvers = effectiveActiveResolvers(),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = maxOf(connectTimeoutSec, 90),
            killSwitch = chkKillSwitch.isChecked,
            adBlocker = chkAdBlocker.isChecked,
            splitTunnelMode = splitTunnelMode,
            splitTunnelPackages = splitTunnelPackages.toList(),
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue(),
            customDnsEnabled = chkCustomDns.isChecked,
            customDns = customDnsInput.text.toString().trim(),
            aiUnlockEnabled = chkAiUnlock.isChecked,
            aiUnlockDns = aiUnlockDnsInput.text.toString().trim(),
            firefoxAccessToken = accessTok,
            firefoxRefreshToken = refreshTok,
            firefoxProxyPassJwt = jwtTok,
            firefoxRegion = firefoxRegion,
            firefoxProxyHost = firefoxProxyHostInput.text.toString().trim(),
            firefoxTransport = firefoxTransport
        )
        lastAppliedFirefoxProxyHost = firefoxProxyHostInput.text.toString().trim()
        startVpnWithProfile(nativeJson)
    }

    private fun maskPickerHost(host: String): String {
        val h = host.trim()
        val parts = h.split('.')
        if (parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }) {
            return "${parts[0]}.${parts[1]}.***.***"
        }
        if (h.length > 26) {
            return h.take(18) + "***." + h.substringAfterLast('.', "")
        }
        return h
    }

    private fun showQuickIkev2ServerPickerDialog() {
        if (isFinishing || isDestroyed) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val subColor = Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
        val accentOk = Color.parseColor(if (isLight) "#059669" else "#34D399")
        val rowBg = if (isLight) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSel = if (isLight) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(16), dp(14), dp(16), dp(14))
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val headerPingBtn = TextView(this).apply {
            text = "تست پینگ"
            textSize = 11f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isLight) "#4F46E5" else "#38BDF8"))
            background = GradientDrawable().apply {
                cornerRadius = dp(14).toFloat()
                setColor(Color.parseColor(if (isLight) "#EEF2FF" else "#0F2942"))
                setStroke(dp(1), Color.parseColor(if (isLight) "#C7D2FE" else "#1D4ED8"))
            }
            setPadding(dp(10), dp(4), dp(10), dp(4))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(8) }
            isClickable = true
            isFocusable = true
        }
        val headerTitle = TextView(this).apply {
            text = "انتخاب سریع سرور IKEv2 (${savedIkev2Servers.size})"
            textSize = 14.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
            gravity = Gravity.CENTER_VERTICAL or Gravity.START
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val closeBtn = TextView(this).apply {
            text = "✕"
            textSize = 16f
            setTextColor(subColor)
            setPadding(dp(8), dp(2), dp(8), dp(2))
        }
        // RTL header order: ping button on physical RIGHT, title in middle, close on physical LEFT
        if (savedIkev2Servers.isNotEmpty()) header.addView(headerPingBtn)
        header.addView(headerTitle)
        header.addView(closeBtn)
        root.addView(header)

        val dialog = android.app.AlertDialog.Builder(this)
            .setView(root)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        closeBtn.setOnClickListener { dialog.dismiss() }

        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(360)
            ).apply { topMargin = dp(10) }
        }
        val listWrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val pingLabelsById = mutableMapOf<String, TextView>()
        val amberMs = Color.parseColor(if (isLight) "#D97706" else "#FBBF24")
        val errMs = Color.parseColor(if (isLight) "#DC2626" else "#F87171")

        fun applyPingChipStyle(tv: TextView, label: String?) {
            val txt = if (label.isNullOrEmpty()) "پینگ" else label
            tv.text = txt
            val msVal = parseDelayMsValue(label)
            val color = when {
                label == "..." -> subColor
                msVal != null && msVal < 500L -> accentOk
                msVal != null && msVal < 1200L -> amberMs
                msVal != null -> errMs
                label == "خطا" || label == "ناقص" -> errMs
                else -> Color.parseColor(if (isLight) "#4F46E5" else "#38BDF8")
            }
            tv.setTextColor(color)
        }

        fun pingOneIkev2InDialog(item: JSONObject) {
            val (id, payload) = buildIkev2DelayPayload(item)
            val chip = pingLabelsById[id]
            if (payload == null) {
                updateIkev2SinglePingBadge(id, "ناقص")
                if (chip != null) applyPingChipStyle(chip, "ناقص")
                return
            }
            updateIkev2SinglePingBadge(id, "...")
            if (chip != null) applyPingChipStyle(chip, "...")
            if (delayTestExecutor.isShutdown) return
            try {
                delayTestExecutor.execute {
                    val label = try {
                        val obj = JSONObject(RamerNative.testProxyDelay(payload))
                        val ok = obj.optBoolean("ok", false)
                        val ms = obj.optLong("delay_ms", -1L)
                        if (ok && ms > 0L) "$ms ms" else "خطا"
                    } catch (_: Throwable) {
                        "خطا"
                    }
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            updateIkev2SinglePingBadge(id, label)
                            pingLabelsById[id]?.let { applyPingChipStyle(it, label) }
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }

        headerPingBtn.setOnClickListener {
            if (savedIkev2Servers.isEmpty()) return@setOnClickListener
            val batchId = ++ikev2DelayBatchId
            val queue = mutableListOf<Pair<String, String>>()
            savedIkev2Servers.forEach { item ->
                val (id, payload) = buildIkev2DelayPayload(item)
                if (payload == null) {
                    updateIkev2SinglePingBadge(id, "ناقص")
                    pingLabelsById[id]?.let { applyPingChipStyle(it, "ناقص") }
                } else {
                    updateIkev2SinglePingBadge(id, "...")
                    pingLabelsById[id]?.let { applyPingChipStyle(it, "...") }
                    queue.add(id to payload)
                }
            }
            if (queue.isEmpty()) return@setOnClickListener
            headerPingBtn.text = "در حال تست..."
            Thread({
                val nextIdx = AtomicInteger(0)
                val workerCount = minOf(3, queue.size)
                val workers = (0 until workerCount).map {
                    Thread({
                        while (batchId == ikev2DelayBatchId && dialog.isShowing && !isFinishing && !isDestroyed) {
                            val idx = nextIdx.getAndIncrement()
                            if (idx >= queue.size) break
                            val (id, payload) = queue[idx]
                            val label = try {
                                val obj = JSONObject(RamerNative.testProxyDelay(payload))
                                val ok = obj.optBoolean("ok", false)
                                val ms = obj.optLong("delay_ms", -1L)
                                if (ok && ms > 0L) "$ms ms" else "خطا"
                            } catch (_: Throwable) {
                                "خطا"
                            }
                            runOnUiThread {
                                if (!isFinishing && !isDestroyed) {
                                    updateIkev2SinglePingBadge(id, label)
                                    pingLabelsById[id]?.let { applyPingChipStyle(it, label) }
                                }
                            }
                        }
                    }, "ramer-quick-ikev2-ping-w$it")
                }
                workers.forEach { it.start() }
                workers.forEach { try { it.join() } catch (_: Throwable) {} }
                runOnUiThread {
                    if (dialog.isShowing && !isFinishing && !isDestroyed) {
                        headerPingBtn.text = "تست پینگ"
                    }
                }
            }, "ramer-quick-ikev2-ping").start()
        }

        if (savedIkev2Servers.isEmpty()) {
            listWrap.addView(TextView(this).apply {
                text = "هنوز سرور IKEv2 ذخیره نشده است. روی آیکون چرخ‌دنده بزنید و سرور جدید اضافه کنید."
                textSize = 12f
                setTextColor(subColor)
                setPadding(dp(6), dp(18), dp(6), dp(18))
            })
        } else {
            val pendingGeoHosts = mutableListOf<String>()
            val flagViewsByHost = HashMap<String, MutableList<Pair<ImageView, TextView>>>()
            savedIkev2Servers.forEach { item ->
                val id = item.optString("id", item.optString("host"))
                val name = item.optString("name", "").ifEmpty { item.optString("host") }
                val host = item.optString("host", "")
                val port = item.optInt("port", 4500)
                val srvId = item.optString("server_identity", "")
                val user = item.optString("user", "")
                val pass = item.optString("pass", "")
                val autoCa = item.optBoolean("auto_ca", true)
                val isSelected = selectedIkev2Id == id && selectedIkev2Id.isNotEmpty()
                val delayStr = ikev2DelayCache[id]
                val hostKey = host.trim().lowercase(Locale.US)
                val flagInfo = buildQuickServerFlagSlot(
                    rawTitle = name,
                    rawUri = "",
                    host = host,
                    extraCachedCode = "",
                    dp = ::dp
                )
                if (flagInfo.detectedCode == "AUTO" && hostKey.isNotEmpty() && flagInfo.flagImage != null && flagInfo.flagFallbackText != null) {
                    flagViewsByHost.getOrPut(hostKey) { mutableListOf() }.add(flagInfo.flagImage to flagInfo.flagFallbackText)
                    pendingGeoHosts.add(host)
                }

                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setBackgroundResource(if (isSelected) rowBgSel else rowBg)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(7) }
                    isClickable = true
                    isFocusable = true
                    setOnClickListener {
                        dialog.dismiss()
                        confirmApplyWhileConnected(
                            detail = "برای تغییر سرور IKEv2 به «$name» باید اتصال فعلی دوباره برقرار شود.",
                            onConfirmApply = {
                                selectedIkev2Id = id
                                ikev2ServerNameInput.setText(name)
                                legacyHostInput.setText(host)
                                legacyPortInput.setText(port.toString())
                                ikev2ServerIdentityInput.setText(srvId)
                                legacyUserInput.setText(user)
                                legacyPskInput.setText(pass)
                                suppressSettingChangePrompt = true
                                switchIkev2AutoCa.isChecked = autoCa
                                suppressSettingChangePrompt = false
                                legacyErrorText.visibility = View.GONE
                                saveLegacyInputs()
                                renderSavedIkev2List()
                                updateProtocolUI()
                                showInAppBanner("✓ سرور IKEv2 «$name» انتخاب شد.")
                            }
                        )
                    }
                }
                // RTL row order: flag slot first => physical RIGHT side of server row
                row.addView(flagInfo.view)
                val infoCol = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                val top = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
                top.addView(TextView(this).apply {
                    text = (if (isSelected) "● " else "") + flagInfo.cleanTitle
                    textSize = 13f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setTextColor(if (isSelected) accentOk else titleColor)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                })
                val rowPingTv = TextView(this).apply {
                    textSize = 10.6f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    background = GradientDrawable().apply {
                        cornerRadius = dp(10).toFloat()
                        setColor(Color.parseColor(if (isLight) "#F1F5F9" else "#0F172A"))
                        setStroke(dp(1), Color.parseColor(if (isLight) "#CBD5E1" else "#334155"))
                    }
                    setPadding(dp(8), dp(2), dp(8), dp(2))
                    isClickable = true
                    isFocusable = true
                    setOnClickListener { pingOneIkev2InDialog(item) }
                }
                applyPingChipStyle(rowPingTv, delayStr)
                pingLabelsById[id] = rowPingTv
                top.addView(rowPingTv)
                infoCol.addView(top)
                infoCol.addView(TextView(this).apply {
                    text = "${maskPickerHost(host)}:$port · $user"
                    textSize = 11f
                    setTextColor(subColor)
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(3) }
                })
                row.addView(infoCol)
                listWrap.addView(row)
            }
            if (pendingGeoHosts.isNotEmpty()) {
                dialog.setOnShowListener {
                    probeQuickPickerMissingCountries(pendingGeoHosts.distinct(), dialog, flagViewsByHost)
                }
            }
        }
        scroll.addView(listWrap)
        root.addView(scroll)
        dialog.show()
    }

    private fun showQuickV2rayTabbedPickerDialog() {
        if (isFinishing || isDestroyed) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val subColor = Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
        val greenMs = Color.parseColor(if (isLight) "#059669" else "#34D399")
        val protoTagColor = Color.parseColor(if (isLight) "#D97706" else "#FBBF24")
        val rowBg = if (isLight) R.drawable.bg_input_day else R.drawable.bg_input
        val rowBgSel = if (isLight) R.drawable.bg_picker_item_active_day else R.drawable.bg_picker_item_active

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val headerPingBtn = TextView(this).apply {
            text = "تست پینگ"
            textSize = 11f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isLight) "#4F46E5" else "#38BDF8"))
            background = GradientDrawable().apply {
                cornerRadius = dp(14).toFloat()
                setColor(Color.parseColor(if (isLight) "#EEF2FF" else "#0F2942"))
                setStroke(dp(1), Color.parseColor(if (isLight) "#C7D2FE" else "#1D4ED8"))
            }
            setPadding(dp(10), dp(4), dp(10), dp(4))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(8) }
            isClickable = true
            isFocusable = true
        }
        val headerTitle = TextView(this).apply {
            text = "انتخاب سریع سرور V2Ray / Xray"
            textSize = 14.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
            gravity = Gravity.CENTER_VERTICAL or Gravity.START
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val closeBtn = TextView(this).apply {
            text = "✕"
            textSize = 16f
            setTextColor(subColor)
            setPadding(dp(8), dp(2), dp(8), dp(2))
        }
        // RTL header order: ping button on physical RIGHT, title in middle, close on physical LEFT
        header.addView(headerPingBtn)
        header.addView(headerTitle)
        header.addView(closeBtn)
        root.addView(header)

        // Horizontal scrollable pill bar with ALL groups + node counts (manual, free, and every subscription)
        data class PickerTab(val id: String, val label: String, val count: Int)
        val tabs = mutableListOf<PickerTab>()
        tabs.add(PickerTab("manual", "دستی", savedV2rayUris.size))
        tabs.add(PickerTab("free", "رایگان", RamerConfigEngine.FREE_V2RAY_REPOS.size))
        savedV2raySubscriptions.forEach { sub ->
            val shortName = sub.title.trim().ifEmpty { "اشتراک" }.take(18)
            tabs.add(PickerTab("sub:${sub.id}", shortName, sub.uris.size))
        }

        var currentTabId = when {
            activeFreeRepoId.isNotEmpty() -> "free"
            activeV2raySubId.isNotEmpty() && savedV2raySubscriptions.any { it.id == activeV2raySubId } -> "sub:$activeV2raySubId"
            savedV2rayUris.isNotEmpty() -> "manual"
            savedV2raySubscriptions.isNotEmpty() -> "sub:${savedV2raySubscriptions.first().id}"
            else -> "manual"
        }

        val tabScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
        }
        val tabStrip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(2), dp(2), dp(2), dp(2))
        }
        tabScroll.addView(tabStrip)
        root.addView(tabScroll)

        val listScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(380)
            ).apply { topMargin = dp(8) }
        }
        val listWrap = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        listScroll.addView(listWrap)
        root.addView(listScroll)

        val dialog = android.app.AlertDialog.Builder(this)
            .setView(root)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        closeBtn.setOnClickListener { dialog.dismiss() }

        val activeUriNow = proxyUriInput.text.toString().trim()

        lateinit var renderPickerContent: () -> Unit
        var pendingV2rayGeoBatch: Pair<List<String>, Map<String, MutableList<Pair<ImageView, TextView>>>>? = null
        dialog.setOnShowListener {
            val batch = pendingV2rayGeoBatch
            if (batch != null) {
                pendingV2rayGeoBatch = null
                probeQuickPickerMissingCountries(batch.first, dialog, batch.second)
            }
        }

        fun renderTabs() {
            tabStrip.removeAllViews()
            tabs.forEach { tab ->
                val active = tab.id == currentTabId
                val pill = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    isClickable = true
                    isFocusable = true
                    background = GradientDrawable().apply {
                        cornerRadius = dp(18).toFloat()
                        setColor(
                            when {
                                active && isLight -> Color.parseColor("#E0E7FF")
                                active -> Color.parseColor("#1E3A5F")
                                isLight -> Color.parseColor("#F1F5F9")
                                else -> Color.parseColor("#0F172A")
                            }
                        )
                        setStroke(
                            dp(1),
                            when {
                                active && isLight -> Color.parseColor("#6366F1")
                                active -> Color.parseColor("#38BDF8")
                                isLight -> Color.parseColor("#E2E8F0")
                                else -> Color.parseColor("#1E293B")
                            }
                        )
                    }
                    setPadding(dp(10), dp(6), dp(8), dp(6))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = dp(6) }
                    setOnClickListener {
                        currentTabId = tab.id
                        renderTabs()
                        renderPickerContent()
                    }
                }
                pill.addView(TextView(this).apply {
                    text = tab.label
                    textSize = 11.5f
                    setTypeface(typeface, if (active) android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL)
                    setTextColor(
                        when {
                            active && isLight -> Color.parseColor("#3730A3")
                            active -> Color.parseColor("#E0F2FE")
                            else -> subColor
                        }
                    )
                })
                pill.addView(TextView(this).apply {
                    text = tab.count.toString()
                    textSize = 10f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setTextColor(Color.WHITE)
                    background = GradientDrawable().apply {
                        cornerRadius = dp(10).toFloat()
                        setColor(
                            when {
                                active && isLight -> Color.parseColor("#4F46E5")
                                active -> Color.parseColor("#0284C7")
                                isLight -> Color.parseColor("#94A3B8")
                                else -> Color.parseColor("#334155")
                            }
                        )
                    }
                    setPadding(dp(6), dp(1), dp(6), dp(1))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginStart = dp(5) }
                })
                tabStrip.addView(pill)
            }
        }

        val v2rayPingLabels = mutableMapOf<String, TextView>()
        val amberMs = Color.parseColor(if (isLight) "#D97706" else "#FBBF24")
        val errMs = Color.parseColor(if (isLight) "#DC2626" else "#F87171")

        fun applyV2rayPingChip(tv: TextView, label: String?) {
            val txt = if (label.isNullOrEmpty()) "پینگ" else label
            tv.text = txt
            val msVal = parseDelayMsValue(label)
            val color = when {
                label == "..." -> subColor
                msVal != null && msVal < 500L -> greenMs
                msVal != null && msVal < 1200L -> amberMs
                msVal != null -> errMs
                label == "خطا" || label == "نامعتبر" -> errMs
                else -> Color.parseColor(if (isLight) "#4F46E5" else "#38BDF8")
            }
            tv.setTextColor(color)
        }

        fun getCurrentTabUris(): List<String> {
            return when {
                currentTabId == "free" -> emptyList()
                currentTabId.startsWith("sub:") -> {
                    val sid = currentTabId.removePrefix("sub:")
                    savedV2raySubscriptions.firstOrNull { it.id == sid }?.uris ?: emptyList()
                }
                else -> savedV2rayUris
            }
        }

        fun pingSingleV2rayInDialog(uriStr: String) {
            if (cachedParseProxyUri(uriStr) == null) {
                updateV2raySinglePingBadge(uriStr, "نامعتبر")
                v2rayPingLabels[uriStr]?.let { applyV2rayPingChip(it, "نامعتبر") }
                return
            }
            updateV2raySinglePingBadge(uriStr, "...")
            v2rayPingLabels[uriStr]?.let { applyV2rayPingChip(it, "...") }
            val snapSni = customSniInput.text.toString()
            val snapFrag = chkV2rayFragment.isChecked
            val snapSplit = chkDomesticSplit.isChecked
            val snapResolvers = effectiveActiveResolvers()
            val snapAdBlocker = chkAdBlocker.isChecked
            if (delayTestExecutor.isShutdown) return
            try {
                delayTestExecutor.execute {
                    val label = measureSingleV2rayDelayLabel(uriStr, snapSni, snapFrag, snapSplit, snapResolvers, snapAdBlocker)
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            updateV2raySinglePingBadge(uriStr, label)
                            v2rayPingLabels[uriStr]?.let { applyV2rayPingChip(it, label) }
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }

        headerPingBtn.setOnClickListener {
            val queue = getCurrentTabUris().distinct()
            if (queue.isEmpty()) return@setOnClickListener
            val batchId = ++v2rayDelayBatchId
            val snapSni = customSniInput.text.toString()
            val snapFrag = chkV2rayFragment.isChecked
            val snapSplit = chkDomesticSplit.isChecked
            val snapResolvers = effectiveActiveResolvers()
            val snapAdBlocker = chkAdBlocker.isChecked
            queue.forEach { u ->
                updateV2raySinglePingBadge(u, "...")
                v2rayPingLabels[u]?.let { applyV2rayPingChip(it, "...") }
            }
            headerPingBtn.text = "در حال تست..."
            Thread({
                val nextIdx = AtomicInteger(0)
                val workerCount = minOf(3, queue.size)
                val workers = (0 until workerCount).map {
                    Thread({
                        while (batchId == v2rayDelayBatchId && dialog.isShowing && !isFinishing && !isDestroyed) {
                            val idx = nextIdx.getAndIncrement()
                            if (idx >= queue.size) break
                            val uriStr = queue[idx]
                            val label = measureSingleV2rayDelayLabel(uriStr, snapSni, snapFrag, snapSplit, snapResolvers, snapAdBlocker)
                            runOnUiThread {
                                if (!isFinishing && !isDestroyed) {
                                    updateV2raySinglePingBadge(uriStr, label)
                                    v2rayPingLabels[uriStr]?.let { applyV2rayPingChip(it, label) }
                                }
                            }
                        }
                    }, "ramer-quick-v2ray-ping-w$it")
                }
                workers.forEach { it.start() }
                workers.forEach { try { it.join() } catch (_: Throwable) {} }
                runOnUiThread {
                    if (dialog.isShowing && !isFinishing && !isDestroyed) {
                        headerPingBtn.text = "تست پینگ"
                    }
                }
            }, "ramer-quick-v2ray-ping").start()
        }

        renderPickerContent = {
            listWrap.removeAllViews()
            v2rayPingLabels.clear()
            headerPingBtn.visibility = if (currentTabId == "free") View.GONE else View.VISIBLE
            if (currentTabId == "free") {
                RamerConfigEngine.FREE_V2RAY_REPOS.forEach { repo ->
                    val isSel = activeFreeRepoId == repo.id
                    val card = LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                        setBackgroundResource(if (isSel) rowBgSel else rowBg)
                        setPadding(dp(12), dp(10), dp(12), dp(10))
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = dp(6) }
                        isClickable = true
                        isFocusable = true
                        setOnClickListener {
                            dialog.dismiss()
                            confirmApplyWhileConnected(
                                detail = "برای تغییر به مخزن رایگان «${repo.title}» باید اتصال فعلی دوباره برقرار شود.",
                                onConfirmApply = {
                                    activeFreeRepoId = repo.id
                                    saveSelectionPrefs()
                                    updateProtocolUI()
                                    refreshFreeRepoSelectionHoldersOnly()
                                    showInAppBanner("✓ مخزن رایگان «${repo.title}» انتخاب شد.")
                                }
                            )
                        }
                    }
                    card.addView(TextView(this).apply {
                        text = (if (isSel) "● " else "") + repo.title
                        textSize = 13f
                        setTypeface(typeface, android.graphics.Typeface.BOLD)
                        setTextColor(if (isSel) greenMs else titleColor)
                    })
                    card.addView(TextView(this).apply {
                        text = repo.subtitle
                        textSize = 11f
                        setTextColor(subColor)
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = dp(2) }
                    })
                    listWrap.addView(card)
                }
            } else {
                val targetSub = if (currentTabId.startsWith("sub:")) {
                    val sid = currentTabId.removePrefix("sub:")
                    savedV2raySubscriptions.firstOrNull { it.id == sid }
                } else {
                    null
                }
                val uris = if (targetSub != null) targetSub.uris else savedV2rayUris
                if (uris.isEmpty()) {
                    listWrap.addView(TextView(this).apply {
                        text = "در این بخش هنوز سروری موجود نیست."
                        textSize = 12f
                        setTextColor(subColor)
                        setPadding(dp(8), dp(20), dp(8), dp(20))
                    })
                } else {
                    val pendingGeoHosts = mutableListOf<String>()
                    val flagViewsByHost = HashMap<String, MutableList<Pair<ImageView, TextView>>>()
                    uris.forEachIndexed { idx, uriStr ->
                        val parsed = cachedParseProxyUri(uriStr)
                        val isSel = activeFreeRepoId.isEmpty() && activeUriNow == uriStr.trim()
                        val delayStr = v2rayDelayCache[uriStr]
                        val titleTxt = parsed?.tag?.ifEmpty { parsed.host } ?: "سرور #${idx + 1}"
                        val hostStr = parsed?.host.orEmpty()
                        val hostKey = hostStr.trim().lowercase(Locale.US)
                        val subTxt = if (parsed != null) "${maskPickerHost(parsed.host)} : ${parsed.port}" else uriStr.take(40)
                        val protoTag = if (parsed != null) {
                            listOf(
                                parsed.scheme.uppercase(Locale.US),
                                parsed.network.ifEmpty { "tcp" },
                                parsed.security.ifEmpty { "none" }
                            ).joinToString(" / ")
                        } else "UNKNOWN"
                        val flagInfo = buildQuickServerFlagSlot(
                            rawTitle = titleTxt,
                            rawUri = uriStr,
                            host = hostStr,
                            extraCachedCode = freeRepoCountryCache[uriStr].orEmpty(),
                            dp = ::dp
                        )
                        if (flagInfo.detectedCode == "AUTO" && hostKey.isNotEmpty() && flagInfo.flagImage != null && flagInfo.flagFallbackText != null) {
                            flagViewsByHost.getOrPut(hostKey) { mutableListOf() }.add(flagInfo.flagImage to flagInfo.flagFallbackText)
                            pendingGeoHosts.add(hostStr)
                        }

                        val row = LinearLayout(this).apply {
                            orientation = LinearLayout.HORIZONTAL
                            gravity = Gravity.CENTER_VERTICAL
                            setBackgroundResource(if (isSel) rowBgSel else rowBg)
                            setPadding(dp(12), dp(9), dp(12), dp(9))
                            layoutParams = LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT,
                                LinearLayout.LayoutParams.WRAP_CONTENT
                            ).apply { topMargin = dp(6) }
                            isClickable = true
                            isFocusable = true
                            setOnClickListener {
                                dialog.dismiss()
                                confirmApplyWhileConnected(
                                    detail = "برای تغییر سرور V2Ray به «$titleTxt» باید اتصال فعلی دوباره برقرار شود.",
                                    onConfirmApply = {
                                        activeFreeRepoId = ""
                                        if (targetSub != null) {
                                            activeV2raySubId = targetSub.id
                                        }
                                        isSyncingV2rayFields = true
                                        proxyUriInput.setText(uriStr)
                                        isSyncingV2rayFields = false
                                        updateV2rayParsedBanner(uriStr)
                                        saveSelectionPrefs()
                                        saveV2raySubscriptionsToPrefs()
                                        updateProtocolUI()
                                        showInAppBanner("✓ سرور «$titleTxt» انتخاب شد.")
                                    }
                                )
                            }
                        }
                        // RTL row order: flag slot first => physical RIGHT side of server row
                        row.addView(flagInfo.view)
                        val infoCol = LinearLayout(this).apply {
                            orientation = LinearLayout.VERTICAL
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        }
                        infoCol.addView(TextView(this).apply {
                            text = "${idx + 1}. ${flagInfo.cleanTitle}"
                            textSize = 12.8f
                            setTypeface(typeface, android.graphics.Typeface.BOLD)
                            setTextColor(if (isSel) greenMs else titleColor)
                            maxLines = 1
                            ellipsize = TextUtils.TruncateAt.END
                        })
                        infoCol.addView(TextView(this).apply {
                            text = subTxt
                            textSize = 11f
                            setTextColor(subColor)
                            maxLines = 1
                            ellipsize = TextUtils.TruncateAt.END
                            layoutParams = LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT,
                                LinearLayout.LayoutParams.WRAP_CONTENT
                            ).apply { topMargin = dp(2) }
                        })
                        val bottomLine = LinearLayout(this).apply {
                            orientation = LinearLayout.HORIZONTAL
                            gravity = Gravity.CENTER_VERTICAL
                            layoutParams = LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.MATCH_PARENT,
                                LinearLayout.LayoutParams.WRAP_CONTENT
                            ).apply { topMargin = dp(3) }
                        }
                        bottomLine.addView(TextView(this).apply {
                            text = protoTag
                            textSize = 10.5f
                            setTextColor(protoTagColor)
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        })
                        val rowPingTv = TextView(this).apply {
                            textSize = 10.4f
                            setTypeface(typeface, android.graphics.Typeface.BOLD)
                            background = GradientDrawable().apply {
                                cornerRadius = dp(10).toFloat()
                                setColor(Color.parseColor(if (isLight) "#F1F5F9" else "#0F172A"))
                                setStroke(dp(1), Color.parseColor(if (isLight) "#CBD5E1" else "#334155"))
                            }
                            setPadding(dp(8), dp(2), dp(8), dp(2))
                            isClickable = true
                            isFocusable = true
                            setOnClickListener { pingSingleV2rayInDialog(uriStr) }
                        }
                        applyV2rayPingChip(rowPingTv, delayStr)
                        v2rayPingLabels[uriStr] = rowPingTv
                        bottomLine.addView(rowPingTv)
                        infoCol.addView(bottomLine)
                        row.addView(infoCol)
                        listWrap.addView(row)
                    }
                    if (pendingGeoHosts.isNotEmpty()) {
                        val batch = pendingGeoHosts.distinct() to flagViewsByHost
                        if (dialog.isShowing) {
                            pendingV2rayGeoBatch = null
                            probeQuickPickerMissingCountries(batch.first, dialog, batch.second)
                        } else {
                            pendingV2rayGeoBatch = batch
                        }
                    } else {
                        pendingV2rayGeoBatch = null
                    }
                }
            }
        }

        renderTabs()
        renderPickerContent()
        dialog.show()
    }

    private fun showV2rayProtocolPickerDialog() {
        if (isFinishing || isDestroyed) return
        val protocols = listOf(
            "vless" to "VLESS (Reality / TLS / WS / gRPC / XHTTP)",
            "vmess" to "VMess (TLS / WS / TCP)",
            "trojan" to "Trojan (TLS / Reality / WS / gRPC)",
            "ss" to "Shadowsocks (SS)",
            "anytls" to "AnyTLS (پشتیبانی بومی RAM)",
            "snell" to "Snell v1–v3 (پشتیبانی بومی RAM)",
            "wireguard" to "WireGuard / AmneziaWG",
            "socks" to "SOCKS5",
            "http" to "HTTP / HTTPS Proxy",
            "json" to "JSON سفارشی (Xray / V2Ray)"
        )
        showOptionPickerDialog(
            title = "اضافه کردن دستی کانفیگ",
            options = protocols,
            selectedKey = ""
        ) { _, key ->
            showV2rayManualFormDialog(scheme = key, existingUri = null)
        }
    }

    private fun showV2rayManualFormDialog(scheme: String, existingUri: String? = null) {
        if (isFinishing || isDestroyed) return
        val existing = existingUri?.let { cachedParseProxyUri(it) }
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val hintColor = Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
        val inputTextColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val inputBg = if (isLight) R.drawable.bg_input_day else R.drawable.bg_input

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }
        val header = TextView(this).apply {
            val act = if (existingUri != null) "ویرایش" else "افزودن"
            text = "$act کانفیگ ${scheme.uppercase(Locale.US)}"
            textSize = 15.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
        }
        root.addView(header)

        if (scheme == "snell") {
            val note = TextView(this).apply {
                text = "نکته: نسخه‌های ۱ تا ۳ پشتیبانی می‌شوند (نسخه‌های ۴ و ۵ اختصاصی Surge هستند)."
                textSize = 11f
                setTextColor(Color.parseColor(if (isLight) "#B45309" else "#FBBF24"))
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = dp(4)
                }
            }
            root.addView(note)
        }

        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
        }
        val form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        scroll.addView(form)
        root.addView(scroll)

        fun addField(label: String, initial: String, hint: String = "", ltr: Boolean = true, numeric: Boolean = false, multiLine: Boolean = false): EditText {
            val lbl = TextView(this).apply {
                text = label
                textSize = 11.5f
                setTextColor(hintColor)
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = dp(8)
                    bottomMargin = dp(3)
                }
            }
            val et = EditText(this).apply {
                setText(initial)
                this.hint = hint
                setHintTextColor(Color.parseColor("#64748B"))
                setTextColor(inputTextColor)
                textSize = 12.5f
                setBackgroundResource(inputBg)
                setPadding(dp(12), dp(9), dp(12), dp(9))
                textDirection = if (ltr) View.TEXT_DIRECTION_LTR else View.TEXT_DIRECTION_RTL
                inputType = when {
                    multiLine -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                    numeric -> InputType.TYPE_CLASS_NUMBER
                    else -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                }
                if (multiLine) {
                    minLines = 6
                    maxLines = 12
                    gravity = Gravity.TOP or Gravity.START
                    typeface = android.graphics.Typeface.MONOSPACE
                    textSize = 11f
                } else {
                    isSingleLine = true
                }
            }
            form.addView(lbl)
            form.addView(et)
            return et
        }

        fun addPickerField(
            label: String,
            initial: String,
            options: List<Pair<String, String>>,
            allowCustom: Boolean = false,
            hint: String = ""
        ): TextView {
            val lbl = TextView(this).apply {
                text = label
                textSize = 11.5f
                setTextColor(hintColor)
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = dp(8)
                    bottomMargin = dp(3)
                }
            }
            var selectedValue = initial
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundResource(inputBg)
                setPadding(dp(12), dp(9), dp(12), dp(9))
                isClickable = true
                isFocusable = true
            }
            val valueTv = TextView(this).apply {
                text = options.firstOrNull { it.first == initial }?.second ?: initial.ifEmpty { hint.ifEmpty { "انتخاب کنید..." } }
                setTextColor(if (initial.isEmpty() && hint.isNotEmpty() && options.none { it.first == initial }) Color.parseColor("#64748B") else inputTextColor)
                textSize = 12.5f
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
                textDirection = View.TEXT_DIRECTION_LTR
                tag = initial
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val chevron = TextView(this).apply {
                text = "▾"
                textSize = 13f
                setTextColor(hintColor)
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    marginStart = dp(8)
                }
            }
            fun updateSelected(next: String) {
                selectedValue = next
                valueTv.tag = next
                val labelText = options.firstOrNull { it.first == next }?.second ?: next.ifEmpty { hint.ifEmpty { "خالی" } }
                valueTv.text = labelText
                valueTv.setTextColor(if (next.isEmpty() && options.none { it.first == "" }) Color.parseColor("#64748B") else inputTextColor)
            }
            box.setOnClickListener {
                val fullOptions = if (allowCustom) {
                    options + ("__custom__" to "مقدار دلخواه (تایپ دستی...)")
                } else {
                    options
                }
                showOptionPickerDialog(
                    title = label,
                    options = fullOptions,
                    selectedKey = selectedValue,
                    searchable = fullOptions.size > 6
                ) { _, key ->
                    if (allowCustom && key == "__custom__") {
                        val customInput = EditText(this).apply {
                            setText(selectedValue)
                            setSingleLine(true)
                            this.hint = hint.ifEmpty { label }
                            setTextColor(inputTextColor)
                            setHintTextColor(Color.parseColor("#64748B"))
                            textDirection = View.TEXT_DIRECTION_LTR
                        }
                        AlertDialog.Builder(this)
                            .setTitle(label)
                            .setView(customInput)
                            .setPositiveButton("تأیید") { _, _ ->
                                updateSelected(customInput.text.toString().trim())
                            }
                            .setNegativeButton("انصراف", null)
                            .show()
                    } else {
                        updateSelected(key)
                    }
                }
            }
            box.addView(valueTv)
            box.addView(chevron)
            form.addView(lbl)
            form.addView(box)
            return valueTv
        }

        val jsonInput: EditText?
        val tagInput: EditText?
        val hostInput: EditText?
        val portInput: EditText?
        val authInput: EditText?
        val userInput: EditText?
        val netPicker: TextView?
        val headerTypePicker: TextView?
        val secPicker: TextView?
        val encPicker: TextView?
        val sniInput: EditText?
        val pathInput: EditText?
        val hostHdrInput: EditText?
        val pbkInput: EditText?
        val sidInput: EditText?
        val fpPicker: TextView?
        val flowPicker: TextView?
        val methodPicker: TextView?
        val alpnPicker: TextView?
        val snellVerPicker: TextView?
        val snellObfsPicker: TextView?
        val wgPeerPubInput: EditText?
        val wgAddrInput: EditText?
        val insecureCheck: CheckBox?

        if (scheme == "json") {
            val initJson = existingUri?.let {
                try {
                    val trimmed = it.trim().removePrefix("json://").trim()
                    if (trimmed.startsWith("{")) JSONObject(trimmed).toString(2) else it
                } catch (_: Throwable) { it }
            } ?: "{\n  \"remarks\": \"Custom-JSON\",\n  \"outbounds\": []\n}"
            jsonInput = addField("کد JSON کانفیگ Xray / V2Ray", initJson, "{...}", ltr = true, multiLine = true)
            tagInput = null; hostInput = null; portInput = null; authInput = null; userInput = null
            netPicker = null; headerTypePicker = null; secPicker = null; encPicker = null
            sniInput = null; pathInput = null; hostHdrInput = null
            pbkInput = null; sidInput = null; fpPicker = null; flowPicker = null; methodPicker = null
            alpnPicker = null; snellVerPicker = null; snellObfsPicker = null; wgPeerPubInput = null
            wgAddrInput = null; insecureCheck = null
        } else {
            jsonInput = null
            tagInput = addField("نام نمایشی (Remarks)", existing?.tag.orEmpty(), "مثلاً: سرور آلمان", ltr = false)
            hostInput = addField("آدرس سرور (Address / IP)", existing?.host.orEmpty(), "example.com یا IP")
            val defaultPort = when (scheme) {
                "socks" -> 1080
                "http" -> 8080
                "wireguard", "amneziawg" -> 51820
                "ss" -> 8388
                "snell" -> 6160
                else -> 443
            }
            portInput = addField("پورت (Port)", (existing?.port ?: defaultPort).toString(), defaultPort.toString(), numeric = true)

            authInput = when (scheme) {
                "vless", "vmess" -> addField("UUID", existing?.idOrPassword.orEmpty(), "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
                "trojan", "anytls", "ss" -> addField("رمز عبور (Password)", existing?.idOrPassword.orEmpty(), "password")
                "snell" -> addField("کلید PSK", existing?.idOrPassword.orEmpty(), "psk")
                "wireguard", "amneziawg" -> addField("کلید خصوصی (Private Key)", existing?.idOrPassword.orEmpty(), "base64 private key")
                else -> addField("رمز عبور (اختیاری)", existing?.idOrPassword.orEmpty(), "اختیاری")
            }

            userInput = if (scheme == "socks" || scheme == "http") {
                addField("نام کاربری (اختیاری)", existing?.method.orEmpty(), "اختیاری")
            } else null

            methodPicker = if (scheme == "ss") {
                addPickerField(
                    "روش رمزنگاری (Method)",
                    existing?.method?.ifEmpty { "aes-256-gcm" } ?: "aes-256-gcm",
                    RamerConfigEngine.V2RAY_SS_METHODS,
                    allowCustom = true,
                    hint = "aes-256-gcm"
                )
            } else null

            encPicker = if (scheme == "vless" || scheme == "vmess") {
                val defEnc = if (scheme == "vmess") "auto" else "none"
                addPickerField(
                    "رمزنگاری (Encryption / Security)",
                    existing?.encryption?.ifEmpty { defEnc } ?: defEnc,
                    RamerConfigEngine.V2RAY_ENCRYPTIONS,
                    allowCustom = true,
                    hint = defEnc
                )
            } else null

            netPicker = if (scheme in listOf("vless", "vmess", "trojan")) {
                addPickerField(
                    "نوع انتقال (Network / Transport)",
                    existing?.network?.ifEmpty { "tcp" } ?: "tcp",
                    RamerConfigEngine.V2RAY_NETWORKS,
                    hint = "tcp"
                )
            } else null

            headerTypePicker = if (scheme in listOf("vless", "vmess", "trojan")) {
                addPickerField(
                    "نوع هدر (Header Type)",
                    existing?.headerType?.ifEmpty { "none" } ?: "none",
                    RamerConfigEngine.V2RAY_HEADER_TYPES,
                    hint = "none"
                )
            } else null

            secPicker = if (scheme in listOf("vless", "vmess", "trojan", "http", "socks")) {
                val defSec = if (scheme == "trojan" || scheme == "vless") "tls" else "none"
                val secOpts = if (scheme == "http" || scheme == "socks") {
                    RamerConfigEngine.V2RAY_SECURITIES.filter { it.first != "reality" }
                } else {
                    RamerConfigEngine.V2RAY_SECURITIES
                }
                addPickerField(
                    "امنیت انتقال (TLS / Security)",
                    existing?.security?.ifEmpty { defSec } ?: defSec,
                    secOpts,
                    hint = defSec
                )
            } else null

            sniInput = if (scheme in listOf("vless", "vmess", "trojan", "anytls", "http", "socks")) {
                addField("SNI (اختیاری)", existing?.sni.orEmpty(), "domain.com")
            } else null

            pathInput = if (scheme in listOf("vless", "vmess", "trojan")) {
                addField("Path / ServiceName (اختیاری)", existing?.path ?: "/", "/")
            } else null

            hostHdrInput = if (scheme in listOf("vless", "vmess", "trojan", "snell")) {
                addField(if (scheme == "snell") "Obfs Host (اختیاری)" else "Host Header (اختیاری)", existing?.wsHost.orEmpty(), "cdn.example.com")
            } else null

            pbkInput = if (scheme == "vless" || scheme == "trojan") {
                addField("Reality PublicKey (pbk - اختیاری)", existing?.pbk.orEmpty(), "اختیاری")
            } else null

            sidInput = if (scheme == "vless" || scheme == "trojan") {
                addField("Reality ShortId (sid - اختیاری)", existing?.sid.orEmpty(), "اختیاری")
            } else null

            fpPicker = if (scheme in listOf("vless", "vmess", "trojan")) {
                addPickerField(
                    "Fingerprint (uTLS)",
                    existing?.fp.orEmpty(),
                    RamerConfigEngine.V2RAY_FINGERPRINTS,
                    hint = "chrome"
                )
            } else null

            flowPicker = if (scheme == "vless") {
                addPickerField(
                    "Flow (XTLS)",
                    existing?.flow.orEmpty(),
                    RamerConfigEngine.V2RAY_FLOWS,
                    hint = "خالی"
                )
            } else null

            alpnPicker = if (scheme == "anytls" || scheme == "vless" || scheme == "trojan") {
                addPickerField(
                    "ALPN",
                    existing?.alpn.orEmpty(),
                    RamerConfigEngine.V2RAY_ALPNS,
                    allowCustom = true,
                    hint = "h2,http/1.1"
                )
            } else null

            snellVerPicker = if (scheme == "snell") {
                addPickerField(
                    "نسخه Snell",
                    (existing?.snellVersion ?: 3).coerceIn(1, 3).toString(),
                    RamerConfigEngine.V2RAY_SNELL_VERSIONS,
                    hint = "3"
                )
            } else null

            snellObfsPicker = if (scheme == "snell") {
                addPickerField(
                    "Obfs",
                    existing?.snellObfs.orEmpty(),
                    RamerConfigEngine.V2RAY_SNELL_OBFS,
                    hint = "tls"
                )
            } else null

            wgPeerPubInput = if (scheme == "wireguard" || scheme == "amneziawg") {
                addField("کلید عمومی سرور (Peer PublicKey)", existing?.peerPublicKey.orEmpty(), "base64 public key")
            } else null

            wgAddrInput = if (scheme == "wireguard" || scheme == "amneziawg") {
                addField("آدرس داخلی (Address)", existing?.localIp?.ifEmpty { "172.16.0.2/32" } ?: "172.16.0.2/32", "172.16.0.2/32")
            } else null

            insecureCheck = if (scheme == "anytls" || scheme == "vless" || scheme == "trojan" || scheme == "vmess") {
                CheckBox(this).apply {
                    text = "Allow Insecure (نادیده گرفتن بررسی گواهی TLS)"
                    isChecked = existing?.allowInsecure ?: false
                    setTextColor(titleColor)
                    textSize = 11.5f
                    layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                        topMargin = dp(8)
                    }
                    form.addView(this)
                }
            } else null
        }

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(14)
            }
        }
        val dialog = AlertDialog.Builder(this).setView(root).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)

        val btnSave = Button(this).apply {
            text = "ذخیره کانفیگ"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1.3f).apply { marginEnd = dp(6) }
            setOnClickListener {
                val builtUri = if (scheme == "json") {
                    val raw = jsonInput?.text?.toString()?.trim().orEmpty()
                    val (chk, err) = RamerConfigEngine.parseProxyUri(raw)
                    if (chk == null) {
                        showInAppBanner(err ?: "ساختار JSON معتبر نیست.", isError = true)
                        return@setOnClickListener
                    }
                    chk.rawXrayJson ?: raw
                } else {
                    val host = hostInput?.text?.toString()?.trim().orEmpty()
                    val port = portInput?.text?.toString()?.trim()?.toIntOrNull() ?: 0
                    val auth = authInput?.text?.toString()?.trim().orEmpty()
                    if (host.isEmpty() || port !in 1..65535) {
                        showInAppBanner("لطفاً آدرس سرور و پورت معتبر (1 تا 65535) وارد کنید.", isError = true)
                        return@setOnClickListener
                    }
                    if (scheme !in listOf("socks", "http") && auth.isEmpty()) {
                        showInAppBanner("لطفاً UUID / رمز عبور / کلید را وارد کنید.", isError = true)
                        return@setOnClickListener
                    }
                    val snellVer = snellVerPicker?.tag?.toString()?.trim()?.toIntOrNull() ?: 3
                    if (scheme == "snell" && snellVer !in 1..3) {
                        showInAppBanner("فقط Snell نسخه 1 تا 3 پشتیبانی می‌شود.", isError = true)
                        return@setOnClickListener
                    }
                    val pickedEnc = encPicker?.tag?.toString()?.trim().orEmpty().ifEmpty { if (scheme == "vmess") "auto" else "none" }
                    val pickedHeaderType = headerTypePicker?.tag?.toString()?.trim()?.lowercase(Locale.US).orEmpty().ifEmpty { "none" }
                    val built = ParsedProxy(
                        scheme = scheme,
                        tag = tagInput?.text?.toString()?.trim().orEmpty().ifEmpty { "${scheme.uppercase(Locale.US)}-$host" },
                        host = host,
                        port = port,
                        idOrPassword = auth,
                        sni = sniInput?.text?.toString()?.trim().orEmpty().ifEmpty { host },
                        network = netPicker?.tag?.toString()?.trim()?.lowercase(Locale.US)?.ifEmpty { "tcp" } ?: "tcp",
                        security = secPicker?.tag?.toString()?.trim()?.lowercase(Locale.US)?.ifEmpty { if (scheme == "anytls" || scheme == "trojan") "tls" else "none" } ?: (if (scheme == "anytls") "tls" else "none"),
                        path = pathInput?.text?.toString()?.trim()?.ifEmpty { "/" } ?: "/",
                        wsHost = hostHdrInput?.text?.toString()?.trim().orEmpty(),
                        fp = fpPicker?.tag?.toString()?.trim().orEmpty(),
                        alpn = alpnPicker?.tag?.toString()?.trim().orEmpty(),
                        flow = flowPicker?.tag?.toString()?.trim().orEmpty(),
                        pbk = pbkInput?.text?.toString()?.trim().orEmpty(),
                        sid = sidInput?.text?.toString()?.trim().orEmpty(),
                        headerType = pickedHeaderType,
                        allowInsecure = insecureCheck?.isChecked ?: false,
                        method = if (scheme == "ss") methodPicker?.tag?.toString()?.trim()?.ifEmpty { "aes-256-gcm" } else userInput?.text?.toString()?.trim()?.ifEmpty { null },
                        peerPublicKey = wgPeerPubInput?.text?.toString()?.trim().orEmpty(),
                        localIp = wgAddrInput?.text?.toString()?.trim()?.ifEmpty { "172.16.0.2/32" } ?: "172.16.0.2/32",
                        encryption = pickedEnc,
                        snellVersion = snellVer,
                        snellObfs = snellObfsPicker?.tag?.toString()?.trim()?.lowercase(Locale.US).orEmpty(),
                        snellObfsHost = if (scheme == "snell") hostHdrInput?.text?.toString()?.trim().orEmpty() else ""
                    )
                    if (scheme == "ss") {
                        val enc = android.util.Base64.encodeToString(
                            "${built.method ?: "aes-256-gcm"}:${built.idOrPassword}".toByteArray(Charsets.UTF_8),
                            android.util.Base64.NO_WRAP or android.util.Base64.URL_SAFE
                        ).trimEnd('=')
                        "ss://$enc@${built.host}:${built.port}#${URLEncoder.encode(built.tag, "UTF-8")}"
                    } else {
                        RamerConfigEngine.buildProxyUriFromParsed(built)
                    }
                }

                if (existingUri != null) {
                    val idx = savedV2rayUris.indexOf(existingUri)
                    if (idx >= 0) savedV2rayUris[idx] = builtUri else savedV2rayUris.add(0, builtUri)
                    v2rayDelayCache.remove(existingUri)
                } else {
                    if (builtUri !in savedV2rayUris) savedV2rayUris.add(0, builtUri)
                }
                isSyncingV2rayFields = true
                proxyUriInput.setText(builtUri)
                isSyncingV2rayFields = false
                updateV2rayParsedBanner(builtUri)
                saveV2rayUrisToPrefs()
                renderSavedV2rayList()
                renderV2raySubscriptionsUI()
                selectedProtocol = "v2ray"
                currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
                saveSelectionPrefs()
                updateProtocolUI()
                updateRegimeUI()
                dialog.dismiss()
                showInAppBanner("کانفیگ «${cachedParseProxyUri(builtUri)?.tag ?: scheme.uppercase(Locale.US)}» ذخیره شد.")
            }
        }
        val btnCancel = Button(this).apply {
            text = "انصراف"
            textSize = 12.5f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(idleTileTextHex()))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 0.7f)
            setOnClickListener { dialog.dismiss() }
        }
        btnRow.addView(btnSave)
        btnRow.addView(btnCancel)
        root.addView(btnRow)
        dialog.show()
    }

    private fun showV2rayServerMenuDialog(uriStr: String, parsed: ParsedProxy?, isManual: Boolean) {
        if (isFinishing || isDestroyed) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val subColor = Color.parseColor(if (isLight) "#475569" else "#94A3B8")
        val valColor = Color.parseColor(if (isLight) "#0F172A" else "#E2E8F0")

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(16), dp(18), dp(16))
        }
        val titleTv = TextView(this).apply {
            text = parsed?.tag ?: "اطلاعات کانفیگ"
            textSize = 15.5f
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
        }
        card.addView(titleTv)

        val trimmed = uriStr.trim()
        val looksJson = trimmed.startsWith("{") || trimmed.startsWith("[") || trimmed.lowercase(Locale.US).startsWith("json://")
        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
        }
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(body)
        card.addView(scroll)

        fun addInfoRow(label: String, value: String) {
            if (value.isBlank()) return
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setBackgroundResource(if (isLight) R.drawable.bg_input_day else R.drawable.bg_input)
                setPadding(dp(10), dp(7), dp(10), dp(7))
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    topMargin = dp(5)
                }
            }
            val lTv = TextView(this).apply {
                text = label
                textSize = 11.5f
                setTextColor(subColor)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.42f)
            }
            val vTv = TextView(this).apply {
                text = value
                textSize = 11.5f
                setTextColor(valColor)
                textDirection = View.TEXT_DIRECTION_LTR
                setTextIsSelectable(true)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.58f)
            }
            row.addView(lTv)
            row.addView(vTv)
            body.addView(row)
        }

        val prettyJsonText = if (looksJson) {
            val clean = trimmed.removePrefix("json://").removePrefix("JSON://").trim()
            try {
                if (clean.startsWith("[")) JSONArray(clean).toString(2) else JSONObject(clean).toString(2)
            } catch (_: Throwable) {
                clean
            }
        } else null

        if (prettyJsonText != null) {
            val lbl = TextView(this).apply {
                text = "کد کامل کانفیگ (JSON):"
                textSize = 11.5f
                setTextColor(subColor)
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    bottomMargin = dp(4)
                }
            }
            val codeTv = TextView(this).apply {
                text = prettyJsonText
                textSize = 10.5f
                typeface = android.graphics.Typeface.MONOSPACE
                textDirection = View.TEXT_DIRECTION_LTR
                setTextIsSelectable(true)
                setTextColor(valColor)
                setBackgroundResource(if (isLight) R.drawable.bg_input_day else R.drawable.bg_input)
                setPadding(dp(10), dp(10), dp(10), dp(10))
            }
            body.addView(lbl)
            body.addView(codeTv)
        } else if (parsed != null) {
            addInfoRow("پروتکل", parsed.scheme.uppercase(Locale.US))
            addInfoRow("آدرس سرور", parsed.host)
            addInfoRow("پورت", parsed.port.toString())
            addInfoRow("انتقال (Network)", parsed.network)
            addInfoRow("امنیت", parsed.security)
            addInfoRow("SNI", parsed.sni)
            addInfoRow("Host", parsed.wsHost)
            addInfoRow("Path / Service", if (parsed.serviceName.isNotEmpty()) parsed.serviceName else parsed.path)
            addInfoRow("Flow", parsed.flow)
            addInfoRow("Fingerprint", parsed.fp)
            addInfoRow("ALPN", parsed.alpn)
            addInfoRow("Reality PBK", if (parsed.pbk.length > 14) parsed.pbk.take(12) + "…" else parsed.pbk)
            if (parsed.scheme == "snell") {
                addInfoRow("نسخه Snell", "v${parsed.snellVersion}")
                addInfoRow("Obfs", parsed.snellObfs)
            }
            if (parsed.idOrPassword.isNotEmpty()) {
                val masked = if (parsed.idOrPassword.length > 10) parsed.idOrPassword.take(8) + "…" + parsed.idOrPassword.takeLast(3) else "••••••"
                addInfoRow("کلید / UUID", masked)
            }
        } else {
            addInfoRow("لینک خام", uriStr)
        }

        val dialog = AlertDialog.Builder(this).setView(card).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)

        val actions1 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(12)
            }
        }
        fun actionBtn(text: String, bgRes: Int, txtColor: Int, weight: Float = 1f, marginEndDp: Int = 0, onClick: () -> Unit): Button =
            Button(this).apply {
                this.text = text
                textSize = 11.5f
                isAllCaps = false
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                stateListAnimator = null
                backgroundTintList = null
                setBackgroundResource(bgRes)
                setTextColor(txtColor)
                layoutParams = LinearLayout.LayoutParams(0, dp(38), weight).apply {
                    if (marginEndDp > 0) marginEnd = dp(marginEndDp)
                }
                setOnClickListener { onClick() }
            }

        actions1.addView(
            actionBtn(
                if (prettyJsonText != null) "کپی JSON" else "کپی لینک",
                R.drawable.bg_btn_tile_active_teal,
                Color.WHITE,
                1f,
                6
            ) {
                copyToClipboard(parsed?.tag ?: "کانفیگ", prettyJsonText ?: uriStr)
            }
        )
        actions1.addView(
            actionBtn("QR کد", idleTileBgRes(), Color.parseColor(if (isLight) "#4F46E5" else "#A5B4FC"), 0.85f, 6) {
                dialog.dismiss()
                showConfigShareDialog(parsed?.tag ?: "کانفیگ V2Ray", uriStr)
            }
        )
        actions1.addView(
            actionBtn("ویرایش", idleTileBgRes(), Color.parseColor(idleTileTextHex()), 0.85f, 0) {
                dialog.dismiss()
                val editScheme = if (looksJson) "json" else (parsed?.scheme ?: "vless")
                showV2rayManualFormDialog(scheme = editScheme, existingUri = if (isManual) uriStr else null)
            }
        )
        card.addView(actions1)

        val actions2 = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(6)
            }
        }
        if (isManual) {
            actions2.addView(
                actionBtn("حذف کانفیگ", idleTileBgRes(), Color.parseColor("#EF4444"), 1f, 6) {
                    dialog.dismiss()
                    savedV2rayUris.remove(uriStr)
                    v2rayDelayCache.remove(uriStr)
                    saveV2rayUrisToPrefs()
                    renderV2raySubscriptionsUI()
                    renderSavedV2rayList()
                }
            )
        }
        actions2.addView(
            actionBtn("بستن", idleTileBgRes(), Color.parseColor(idleTileTextHex()), 1f, 0) {
                dialog.dismiss()
            }
        )
        card.addView(actions2)
        dialog.show()
    }

    private fun showGlobeIpInfoDialog() {
        if (isFinishing || isDestroyed) return
        val d = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * d).toInt()
        val isLight = isDayTheme
        val titleColor = Color.parseColor(if (isLight) "#0F172A" else "#F8FAFC")
        val labelColor = Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
        val valColor = Color.parseColor(if (isLight) "#0F172A" else "#E2E8F0")

        val activeCc = lastCountryCode.trim().uppercase(Locale.US).ifEmpty { "DE" }
        val activeCountryName = RamerConfigEngine.countryLocalizedName(activeCc, currentLang).ifEmpty { activeCc }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = if (AppI18n.isRtl(currentLang)) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR
            setBackgroundResource(if (isLight) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(16), dp(14), dp(16), dp(14))
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleTv = TextView(this).apply {
            text = AppI18n.ipInfoTitle(currentLang)
            textSize = 15.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(titleColor)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val refreshTv = TextView(this).apply {
            text = "↻"
            textSize = 17f
            setTextColor(Color.parseColor("#10B981"))
            setPadding(dp(8), dp(2), dp(8), dp(2))
        }
        val closeTv = TextView(this).apply {
            text = "✕"
            textSize = 16f
            setTextColor(labelColor)
            setPadding(dp(8), dp(2), dp(8), dp(2))
        }
        header.addView(titleTv)
        header.addView(refreshTv)
        header.addView(closeTv)
        card.addView(header)

        // Interactive 3D-shaded globe with real country borders: Iran -> connected exit country
        val globe = GlobeRouteView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(250)
            ).apply { topMargin = dp(10) }
            setRoute(destinationCountryCode = activeCc, dayTheme = isLight)
        }
        card.addView(globe)

        // Connected destination country flag strip (no origin label)
        val routeStrip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setBackgroundResource(if (isLight) R.drawable.bg_input_day else R.drawable.bg_input)
            setPadding(dp(12), dp(8), dp(12), dp(8))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(8)
            }
        }
        val destFlag = ImageView(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(20), dp(20)).apply { marginEnd = dp(6) }
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        val destText = TextView(this).apply {
            text = activeCountryName
            textSize = 13f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor("#10B981"))
        }
        bindFlagToViews(activeCc, destFlag, null)
        routeStrip.addView(destFlag)
        routeStrip.addView(destText)
        card.addView(routeStrip)

        val rowsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                topMargin = dp(8)
            }
        }
        card.addView(rowsContainer)

        fun maskExitIp(rawIp: String): String {
            val clean = rawIp.trim()
            if (clean.contains(".") && !clean.contains(":")) {
                val parts = clean.split(".")
                if (parts.size == 4) {
                    return "${parts[0]}.*.*.${parts[3]}"
                }
            }
            if (clean.contains(":")) {
                val parts = clean.split(":").filter { it.isNotEmpty() }
                if (parts.size >= 3) {
                    return "${parts.first()}:*:*:${parts.last()}"
                }
            }
            return clean
        }

        fun renderInfo(info: LiveIpInfo?, loading: Boolean) {
            rowsContainer.removeAllViews()
            fun row(
                lbl: String,
                value: String,
                copyValue: String? = null,
                accentColor: Int? = null
            ) {
                val isCopyable = !copyValue.isNullOrEmpty() && !loading
                val r = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setBackgroundResource(if (isLight) R.drawable.bg_input_day else R.drawable.bg_input)
                    setPadding(dp(12), dp(8), dp(12), dp(8))
                    layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                        topMargin = dp(5)
                    }
                    if (isCopyable) {
                        isClickable = true
                        setOnClickListener { copyToClipboard(lbl, copyValue!!) }
                    }
                }
                val lTv = TextView(this).apply {
                    text = lbl
                    textSize = 11.5f
                    setTextColor(labelColor)
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.42f)
                }
                val vTv = TextView(this).apply {
                    text = if (isCopyable) "$value  ⧉" else value
                    textSize = 11.5f
                    setTypeface(typeface, if (isCopyable || accentColor != null) android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL)
                    setTextColor(accentColor ?: valColor)
                    textDirection = View.TEXT_DIRECTION_LTR
                    maxLines = 2
                    ellipsize = TextUtils.TruncateAt.END
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.58f)
                }
                r.addView(lTv)
                r.addView(vTv)
                rowsContainer.addView(r)
            }

            if (loading && info == null) {
                row(AppI18n.ipInfoStatus(currentLang), AppI18n.ipInfoLoading(currentLang))
                return
            }
            if (info != null && info.ip.isNotEmpty()) {
                val cc = info.countryCode.ifEmpty { activeCc }
                globe.setRoute(destinationCountryCode = cc, destinationLat = info.lat, destinationLon = info.lon, dayTheme = isLight)
                bindFlagToViews(cc, destFlag, null)
                destText.text = RamerConfigEngine.countryLocalizedName(cc, currentLang).ifEmpty { info.countryName.ifEmpty { cc } }
                row(AppI18n.ipInfoExitIp(currentLang), maskExitIp(info.ip), copyValue = info.ip)
                val locSep = if (AppI18n.isRtl(currentLang)) "، " else ", "
                val locParts = listOfNotNull(
                    info.city.takeIf { it.isNotBlank() },
                    info.region.takeIf { it.isNotBlank() },
                    RamerConfigEngine.countryLocalizedName(cc, currentLang).ifEmpty { info.countryName }.takeIf { it.isNotBlank() }
                ).joinToString(locSep)
                row(AppI18n.ipInfoLocation(currentLang), locParts)
                val rawType = info.ipTypeLabel.trim()
                val typeDisplay = AppI18n.localizeIpType(currentLang, rawType)
                val typeColor = when {
                    rawType.contains("Residential", ignoreCase = true) || rawType.contains("Mobile", ignoreCase = true) ->
                        Color.parseColor(if (isLight) "#059669" else "#34D399")
                    rawType.contains("Data Center", ignoreCase = true) || rawType.contains("Hosting", ignoreCase = true) ->
                        Color.parseColor(if (isLight) "#D97706" else "#FBBF24")
                    rawType.isEmpty() || rawType.equals("Unknown", ignoreCase = true) ->
                        Color.parseColor(if (isLight) "#64748B" else "#94A3B8")
                    else ->
                        Color.parseColor(if (isLight) "#0284C7" else "#38BDF8")
                }
                row(AppI18n.ipInfoType(currentLang), typeDisplay, accentColor = typeColor)
                if (info.org.isNotEmpty() && info.isp.isNotEmpty() && !info.org.equals(info.isp, ignoreCase = true)) {
                    row(AppI18n.ipInfoOrg(currentLang), info.org)
                    row(AppI18n.ipInfoIsp(currentLang), info.isp)
                } else {
                    val dcName = info.org.ifEmpty { info.isp }
                    if (dcName.isNotEmpty()) row(AppI18n.ipInfoOrgOrIsp(currentLang), dcName)
                }
                if (info.asn.isNotEmpty()) row("ASN", info.asn)
            } else {
                row(AppI18n.ipInfoExitIp(currentLang), AppI18n.ipInfoUnavailable(currentLang))
                row(AppI18n.ipInfoCountry(currentLang), activeCountryName)
            }
            val protoLabel = when (selectedProtocol) {
                "tor" -> "Tor (${if (switchTorViaAether.isChecked) "Aether ← Tor" else AppI18n.ipInfoDirect(currentLang)})"
                "psiphon" -> "Psiphon"
                "firefox" -> "Firefox VPN"
                "v2ray" -> "V2Ray / Xray"
                "dns" -> "DNS Tunnel"
                "relay" -> "IKEv2"
                else -> "Aether"
            }
            row(AppI18n.ipInfoActiveProto(currentLang), protoLabel)
            if (connectedSinceMs > 0L) {
                val sec = ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L)
                row(AppI18n.ipInfoDuration(currentLang), String.format(Locale.US, "%02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60))
            }
        }

        val dialog = AlertDialog.Builder(this).setView(card).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        closeTv.setOnClickListener { dialog.dismiss() }
        refreshTv.setOnClickListener {
            cachedLiveIpInfo = null
            cachedLiveIpFetchedAtMs = 0L
            liveIpVerifiedForSinceMs = 0L
            renderInfo(null, loading = true)
            fetchLiveIpInfoAsync(activeCc, forceRefresh = true) { info ->
                if (!isFinishing && !isDestroyed && dialog.isShowing) {
                    renderInfo(info, loading = false)
                }
            }
        }

        val cacheValid = cachedLiveIpInfo != null &&
            (liveIpVerifiedForSinceMs == connectedSinceMs || cachedLiveIpCountryKey == activeCc) &&
            (System.currentTimeMillis() - cachedLiveIpFetchedAtMs) < 90_000L

        if (cacheValid) {
            renderInfo(cachedLiveIpInfo, loading = false)
        } else {
            renderInfo(cachedLiveIpInfo?.takeIf { cachedLiveIpCountryKey == activeCc }, loading = true)
            fetchLiveIpInfoAsync(activeCc) { info ->
                if (!isFinishing && !isDestroyed && dialog.isShowing) {
                    renderInfo(info, loading = false)
                }
            }
        }
        dialog.show()
    }

    private fun fetchLiveIpInfoAsync(
        expectedCc: String,
        forceRefresh: Boolean = false,
        onDone: (LiveIpInfo?) -> Unit
    ) {
        synchronized(liveIpWaiters) {
            liveIpWaiters.add(onDone)
            if (liveIpFetchInFlight && !forceRefresh) return
            if (forceRefresh) {
                liveIpFetchGeneration++
            }
            liveIpFetchInFlight = true
        }
        val reqGen = liveIpFetchGeneration
        val reqSessionSince = connectedSinceMs
        Thread({
            var result: LiveIpInfo? = null
            try {
                // Strictly query exit IP/ISP/Datacenter metadata inside Go core over the active
                // tunnel SOCKS5 proxy with remote DNS (never direct URL.openConnection(), which leaks real IP
                // because RamerVpnService calls addDisallowedApplication(packageName)).
                val raw = RamerNative.fetchExitIpInfoJson()
                if (raw.isNotBlank()) {
                    val obj = JSONObject(raw)
                    if (obj.optBoolean("ok", false)) {
                        val ip = obj.optString("ip", "").trim()
                        if (ip.isNotEmpty()) {
                            val latVal = if (obj.has("lat") && !obj.isNull("lat")) obj.optDouble("lat", Double.NaN).takeIf { !it.isNaN() } else null
                            val lonVal = if (obj.has("lon") && !obj.isNull("lon")) obj.optDouble("lon", Double.NaN).takeIf { !it.isNaN() } else null
                            result = LiveIpInfo(
                                ip = ip,
                                countryCode = obj.optString("country_code", "").trim().uppercase(Locale.US),
                                countryName = obj.optString("country_name", "").trim(),
                                city = obj.optString("city", "").trim(),
                                region = obj.optString("region", "").trim(),
                                lat = latVal,
                                lon = lonVal,
                                org = obj.optString("org", "").trim(),
                                isp = obj.optString("isp", "").trim(),
                                asn = obj.optString("asn", "").trim(),
                                ipTypeLabel = obj.optString("ip_type_label", "").trim(),
                                source = obj.optString("source", "").trim()
                            )
                        }
                    }
                }
            } catch (_: Throwable) {
                result = null
            }

            val isCurrent = reqGen == liveIpFetchGeneration && connectionState == "connected" && reqSessionSince == connectedSinceMs
            val waitersCopy = synchronized(liveIpWaiters) {
                if (reqGen == liveIpFetchGeneration) {
                    liveIpFetchInFlight = false
                    val copy = liveIpWaiters.toList()
                    liveIpWaiters.clear()
                    copy
                } else {
                    emptyList()
                }
            }

            if (isCurrent && result != null) {
                cachedLiveIpInfo = result
                val verifiedKey = result!!.countryCode.ifEmpty { expectedCc }
                cachedLiveIpCountryKey = verifiedKey
                cachedLiveIpFetchedAtMs = System.currentTimeMillis()
                if (result!!.countryCode.length == 2 && reqSessionSince > 0L) {
                    liveIpVerifiedForSinceMs = reqSessionSince
                }
            }
            runOnUiThread {
                val verifiedCc = result?.countryCode?.trim()?.uppercase(Locale.US).orEmpty()
                if (isCurrent && !isFinishing && !isDestroyed && connectionState == "connected" && verifiedCc.length == 2) {
                    if (selectedProtocol == "tor") {
                        torLiveExitCountry = verifiedCc
                    }
                    updateHeroCountryBadge(verifiedCc)
                    RamerVpnService.syncConnectedNotificationFromUi(verifiedCc, lastStatsBytesUp, lastStatsBytesDown)
                }
                waitersCopy.forEach { cb ->
                    try {
                        cb(if (isCurrent) result else null)
                    } catch (_: Throwable) {
                    }
                }
            }
        }, "ramer-ip-info").apply {
            isDaemon = true
            start()
        }
    }

    private fun isWarpPsiphonPrivacyAccepted(): Boolean =
        appPrefs().getBoolean(KEY_WARP_PSIPHON_POLICY_ACCEPTED, false)

    private fun maybeShowFirstRunWarpPsiphonPrivacyPrompt() {
        if (isFinishing || isDestroyed) return
        val prefs = appPrefs()
        if (prefs.getBoolean(KEY_WARP_PSIPHON_POLICY_ACCEPTED, false)) return
        if (prefs.getBoolean(KEY_WARP_PSIPHON_FIRST_PROMPT_SHOWN, false)) return
        showWarpPsiphonPrivacyConsentDialog(isFirstLaunch = true)
    }

    private fun enforceWarpPsiphonDeclineLock() {
        suppressSettingChangePrompt = true
        try {
            if (::switchPsiphonViaAether.isInitialized && switchPsiphonViaAether.isChecked) {
                switchPsiphonViaAether.isChecked = false
            }
        } finally {
            suppressSettingChangePrompt = false
        }
        if (selectedProtocol == "aether" || selectedProtocol == "warp" || selectedProtocol == "psiphon") {
            selectedProtocol = "v2ray"
            currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("v2ray", currentRegime)
        }
        saveSelectionPrefs()
        savePsiphonPrefs()
        updateProtocolUI()
        updateRegimeUI()
        updatePsiphonUI()
        if (::panelConfigV2ray.isInitialized && ::panelConfigWarp.isInitialized && ::panelConfigPsiphon.isInitialized) {
            if (panelConfigWarp.visibility == View.VISIBLE || panelConfigPsiphon.visibility == View.VISIBLE) {
                switchConfigSubTab("v2ray")
            }
        }
    }

    private fun openExternalPolicyUrl(url: String, label: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Throwable) {
            copyToClipboard(label, url)
            showInAppBanner("لینک $label کپی شد.")
        }
    }

    private fun ensureWarpPsiphonPrivacyAccepted(
        onDeclined: (() -> Unit)? = null,
        onAccepted: () -> Unit
    ) {
        if (isWarpPsiphonPrivacyAccepted()) {
            onAccepted()
            return
        }
        showWarpPsiphonPrivacyConsentDialog(
            isFirstLaunch = false,
            onAccepted = onAccepted,
            onDeclined = onDeclined
        )
    }

    private fun showWarpPsiphonPrivacyConsentDialog(
        isFirstLaunch: Boolean,
        onAccepted: (() -> Unit)? = null,
        onDeclined: (() -> Unit)? = null
    ) {
        if (isFinishing || isDestroyed) return
        try {
            if (warpPsiphonPolicyDialog?.isShowing == true) return
        } catch (_: Throwable) {
        }

        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(20), dp(20), dp(20), dp(18))
        }
        val titleTv = TextView(this).apply {
            text = "حریم خصوصی و قوانین استفاده از WARP و Psiphon"
            textSize = 15f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
            setPadding(0, 0, 0, dp(10))
        }

        val linkColorHex = if (isDayTheme) "#0284C7" else "#38BDF8"
        val bodyPart1 = "برای استفاده از سرویس‌های Aether (مبتنی بر زیرساخت کلودفلر) و سایفون، لازم است با سیاست‌ها و حریم خصوصی رسمی "
        val warpLabel = "وارپ (WARP)"
        val bodyPart2 = " و "
        val psiphonLabel = "سایفون (Psiphon)"
        val bodyPart3 = " موافقت نمایید.\n\nروی هر کدام از نام‌های لینک‌شده بزنید تا صفحه رسمی سیاست حریم خصوصی آن در مرورگر باز شود.\n\nدر صورت مخالفت، امکان استفاده از پروتکل‌های Aether و Psiphon فعال نخواهد شد (سایر بخش‌ها مانند V2Ray، IKEv2 و DNS بدون محدودیت در دسترس هستند)."

        val ssb = SpannableStringBuilder().apply {
            append(bodyPart1)
            val wStart = length
            append(warpLabel)
            val wEnd = length
            setSpan(object : ClickableSpan() {
                override fun onClick(widget: View) {
                    openExternalPolicyUrl(WARP_PRIVACY_POLICY_URL, "سیاست حریم خصوصی WARP")
                }
                override fun updateDrawState(ds: TextPaint) {
                    super.updateDrawState(ds)
                    ds.color = Color.parseColor(linkColorHex)
                    ds.isUnderlineText = true
                    ds.isFakeBoldText = true
                }
            }, wStart, wEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            append(bodyPart2)
            val pStart = length
            append(psiphonLabel)
            val pEnd = length
            setSpan(object : ClickableSpan() {
                override fun onClick(widget: View) {
                    openExternalPolicyUrl(PSIPHON_PRIVACY_POLICY_URL, "سیاست حریم خصوصی Psiphon")
                }
                override fun updateDrawState(ds: TextPaint) {
                    super.updateDrawState(ds)
                    ds.color = Color.parseColor(linkColorHex)
                    ds.isUnderlineText = true
                    ds.isFakeBoldText = true
                }
            }, pStart, pEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            append(bodyPart3)
        }

        val msgTv = TextView(this).apply {
            text = ssb
            textSize = 12.5f
            setLineSpacing(0f, 1.42f)
            setTextColor(Color.parseColor(if (isDayTheme) "#1E293B" else "#E2E8F0"))
            movementMethod = LinkMovementMethod.getInstance()
            highlightColor = Color.TRANSPARENT
            setPadding(0, 0, 0, dp(16))
        }

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val declineBtn = Button(this).apply {
            text = "مخالفم"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(6) }
        }
        val acceptBtn = Button(this).apply {
            text = "موافقم و ادامه"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1.45f).apply { marginStart = dp(6) }
        }
        btnRow.addView(declineBtn)
        btnRow.addView(acceptBtn)
        container.addView(titleTv)
        container.addView(msgTv)
        container.addView(btnRow)

        val dialog = AlertDialog.Builder(this)
            .setView(container)
            .setCancelable(!isFirstLaunch)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        warpPsiphonPolicyDialog = dialog

        var handled = false
        acceptBtn.setOnClickListener {
            handled = true
            appPrefs().edit()
                .putBoolean(KEY_WARP_PSIPHON_POLICY_ACCEPTED, true)
                .putBoolean(KEY_WARP_PSIPHON_FIRST_PROMPT_SHOWN, true)
                .apply()
            dialog.dismiss()
            warpPsiphonPolicyDialog = null
            showInAppBanner("✓ موافقت با حریم خصوصی WARP و Psiphon ثبت شد.")
            onAccepted?.invoke()
        }
        declineBtn.setOnClickListener {
            handled = true
            appPrefs().edit()
                .putBoolean(KEY_WARP_PSIPHON_POLICY_ACCEPTED, false)
                .putBoolean(KEY_WARP_PSIPHON_FIRST_PROMPT_SHOWN, true)
                .apply()
            dialog.dismiss()
            warpPsiphonPolicyDialog = null
            enforceWarpPsiphonDeclineLock()
            showInAppBanner("بدون موافقت با حریم خصوصی WARP و Psiphon، دسترسی به این دو پروتکل غیرفعال است.", isError = true)
            onDeclined?.invoke()
        }
        dialog.setOnDismissListener {
            if (warpPsiphonPolicyDialog === dialog) warpPsiphonPolicyDialog = null
            if (!handled && !isWarpPsiphonPrivacyAccepted()) {
                appPrefs().edit().putBoolean(KEY_WARP_PSIPHON_FIRST_PROMPT_SHOWN, true).apply()
                enforceWarpPsiphonDeclineLock()
                onDeclined?.invoke()
            }
        }
        dialog.show()
        animateDialogCardEntrance(container)
    }

    private fun showIkev2UriImportDialog() {
        if (isFinishing || isDestroyed) return
        try {
            if (ikev2UriImportDialog?.isShowing == true) return
        } catch (_: Throwable) {
        }
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clipText = try {
            cm?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        } catch (_: Throwable) {
            ""
        }

        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(18), dp(18), dp(18), dp(16))
        }
        val titleTv = TextView(this).apply {
            text = "وارد کردن سرور از طریق لینک ikev2://"
            textSize = 14.5f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
            setPadding(0, 0, 0, dp(6))
        }
        val hintTv = TextView(this).apply {
            text = "فرمت استاندارد: ikev2://user:pass@host:4500/?identity=...&autoca=true#Name"
            textSize = 11f
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            setPadding(0, 0, 0, dp(10))
        }
        val uriInput = EditText(this).apply {
            setBackgroundResource(if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            hint = "ikev2://user:password@server.example.com:4500/#MyServer"
            textSize = 12f
            minLines = 2
            maxLines = 4
            textDirection = View.TEXT_DIRECTION_LTR
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
            setHintTextColor(Color.parseColor("#64748B"))
            if (clipText.startsWith("ikev2://", ignoreCase = true)) {
                setText(clipText)
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        val errTv = TextView(this).apply {
            textSize = 11f
            setTextColor(Color.parseColor("#F87171"))
            visibility = View.GONE
            setPadding(0, 0, 0, dp(8))
        }
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val pasteBtn = Button(this).apply {
            text = "چسباندن"
            textSize = 11.5f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(idleTileTextHex()))
            layoutParams = LinearLayout.LayoutParams(0, dp(40), 0.9f).apply { marginEnd = dp(6) }
        }
        val importBtn = Button(this).apply {
            text = "تایید و افزودن سرور"
            textSize = 12f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.WHITE)
            layoutParams = LinearLayout.LayoutParams(0, dp(40), 1.5f)
        }
        btnRow.addView(pasteBtn)
        btnRow.addView(importBtn)
        container.addView(titleTv)
        container.addView(hintTv)
        container.addView(uriInput)
        container.addView(errTv)
        container.addView(btnRow)

        val dialog = AlertDialog.Builder(this)
            .setView(container)
            .setCancelable(true)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        ikev2UriImportDialog = dialog

        pasteBtn.setOnClickListener {
            val latest = try {
                (getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager)
                    ?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
            } catch (_: Throwable) {
                ""
            }
            if (latest.isEmpty()) {
                errTv.text = "کلیپ‌بورد خالی است."
                errTv.visibility = View.VISIBLE
            } else {
                uriInput.setText(latest)
                errTv.visibility = View.GONE
            }
        }
        importBtn.setOnClickListener {
            val raw = uriInput.text.toString().trim()
            val (parsed, parseErr) = RamerConfigEngine.parseIkev2Uri(raw)
            if (parseErr != null || parsed == null) {
                errTv.text = parseErr ?: "لینک ikev2:// نامعتبر است."
                errTv.visibility = View.VISIBLE
                return@setOnClickListener
            }
            dialog.dismiss()
            ikev2UriImportDialog = null
            confirmApplyWhileConnected(
                detail = "برای افزودن و انتخاب سرور «${parsed.name}»، اتصال فعلی باید دوباره برقرار شود.",
                onConfirmApply = {
                    selectedIkev2Id = ""
                    ikev2ServerNameInput.setText(parsed.name)
                    legacyHostInput.setText(parsed.host)
                    legacyPortInput.setText(parsed.port.toString())
                    ikev2ServerIdentityInput.setText(parsed.serverIdentity)
                    legacyUserInput.setText(parsed.user)
                    legacyPskInput.setText(parsed.pass)
                    suppressSettingChangePrompt = true
                    switchIkev2AutoCa.isChecked = parsed.autoCa
                    suppressSettingChangePrompt = false
                    legacyErrorText.visibility = View.GONE
                    if (!ikev2AddConfigSectionOpen) {
                        ikev2AddConfigSectionOpen = true
                        animateCollapsibleSection(ikev2AddConfigSection, true)
                        btnToggleIkev2AddConfig.text = "بستن فرم کانفیگ ▴"
                    }
                    val saved = upsertCurrentIkev2Server()
                    selectedProtocol = "relay"
                    currentRegime = RamerConfigEngine.normalizeRegimeForProtocol("relay", currentRegime)
                    saveSelectionPrefs()
                    updateProtocolUI()
                    updateRegimeUI()
                    showInAppBanner("✓ سرور IKEv2 «${saved.optString("name", parsed.name)}» از لینک وارد و ذخیره شد.")
                }
            )
        }
        dialog.setOnDismissListener {
            if (ikev2UriImportDialog === dialog) ikev2UriImportDialog = null
        }
        dialog.show()
        animateDialogCardEntrance(container)
    }

    private fun showFreeV2rayWarningDialog(repoTitle: String, onProceed: () -> Unit) {
        if (isFinishing || isDestroyed) return
        try {
            if (freeV2rayWarningDialog?.isShowing == true) return
        } catch (_: Throwable) {
        }
        freeV2rayWarningTick?.let { uiHandler.removeCallbacks(it) }
        freeV2rayWarningTick = null

        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        val rootCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(20), dp(20), dp(20), dp(18))
        }
        val titleTv = TextView(this).apply {
            text = "هشدار امنیت مخزن رایگان ($repoTitle)"
            textSize = 15f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#B45309" else "#FBBF24"))
            setPadding(0, 0, 0, dp(10))
        }
        val bodyTv = TextView(this).apply {
            text = RamerConfigEngine.FREE_V2RAY_WARNING_TEXT
            textSize = 12.5f
            setLineSpacing(0f, 1.45f)
            setTextColor(Color.parseColor(if (isDayTheme) "#1E293B" else "#E2E8F0"))
            setPadding(0, 0, 0, dp(16))
        }
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val btnCancel = Button(this).apply {
            text = "لغو"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(6) }
        }
        var remainingSec = 10
        val btnProceed = Button(this).apply {
            text = "ادامه اتصال (${toPersianDigits(remainingSec)} ثانیه)"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#64748B" else "#94A3B8"))
            isEnabled = false
            alpha = 0.6f
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1.55f).apply { marginStart = dp(6) }
        }
        btnRow.addView(btnCancel)
        btnRow.addView(btnProceed)
        rootCard.addView(titleTv)
        rootCard.addView(bodyTv)
        rootCard.addView(btnRow)

        val dialog = AlertDialog.Builder(this)
            .setView(rootCard)
            .setCancelable(true)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        freeV2rayWarningDialog = dialog

        val countdownTask = object : Runnable {
            override fun run() {
                if (isFinishing || isDestroyed || !dialog.isShowing) return
                remainingSec--
                if (remainingSec > 0) {
                    btnProceed.text = "ادامه اتصال (${toPersianDigits(remainingSec)} ثانیه)"
                    uiHandler.postDelayed(this, 1000L)
                } else {
                    freeV2rayWarningTick = null
                    btnProceed.isEnabled = true
                    btnProceed.alpha = 1f
                    btnProceed.setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
                    btnProceed.setTextColor(Color.WHITE)
                    btnProceed.text = "ادامه اتصال ✓"
                }
            }
        }
        freeV2rayWarningTick = countdownTask

        btnCancel.setOnClickListener {
            uiHandler.removeCallbacks(countdownTask)
            freeV2rayWarningTick = null
            dialog.dismiss()
            if (freeV2rayWarningDialog === dialog) freeV2rayWarningDialog = null
        }
        btnProceed.setOnClickListener {
            if (!btnProceed.isEnabled) return@setOnClickListener
            uiHandler.removeCallbacks(countdownTask)
            freeV2rayWarningTick = null
            appPrefs().edit().putBoolean(KEY_FREE_V2RAY_WARNING_ACK, true).apply()
            dialog.dismiss()
            if (freeV2rayWarningDialog === dialog) freeV2rayWarningDialog = null
            onProceed()
        }
        dialog.setOnDismissListener {
            uiHandler.removeCallbacks(countdownTask)
            if (freeV2rayWarningTick === countdownTask) freeV2rayWarningTick = null
            if (freeV2rayWarningDialog === dialog) freeV2rayWarningDialog = null
        }
        dialog.show()
        animateDialogCardEntrance(rootCard)
        uiHandler.postDelayed(countdownTask, 1000L)
    }

    private fun startIsolatedV2rayConnection(attemptId: Long) {
        val freeRepo = if (activeFreeRepoId.isNotEmpty()) {
            RamerConfigEngine.FREE_V2RAY_REPOS.firstOrNull { it.id == activeFreeRepoId }
        } else {
            null
        }
        if (freeRepo != null) {
            if (appPrefs().getBoolean(KEY_FREE_V2RAY_WARNING_ACK, false)) {
                startIsolatedFreeV2rayConnection(attemptId, freeRepo)
            } else {
                showFreeV2rayWarningDialog(freeRepo.title) {
                    startIsolatedFreeV2rayConnection(attemptId, freeRepo)
                }
            }
            return
        }

        val rawUri = proxyUriInput.text.toString().trim()
        val (parsed, err) = RamerConfigEngine.parseProxyUri(rawUri)
        if (err != null || parsed == null) {
            showHomeError("ابتدا یک کانفیگ معتبر V2Ray یا یک مخزن Free انتخاب کنید.")
            switchMainTab(1)
            switchConfigSubTab("v2ray")
            return
        }
        val canonical = parsed.rawXrayJson ?: rawUri
        val inAnySub = savedV2raySubscriptions.any { it.uris.contains(canonical) || it.uris.contains(rawUri) }
        if (!inAnySub && !savedV2rayUris.contains(canonical)) {
            savedV2rayUris.add(0, canonical)
            if (savedV2rayUris.size > 100) savedV2rayUris.removeAt(savedV2rayUris.lastIndex)
            saveV2rayUrisToPrefs()
            renderV2raySubscriptionsUI()
            renderSavedV2rayList()
        }

        launchV2rayParsedProfile(parsed)
    }

    private fun launchV2rayParsedProfile(
        parsed: ParsedProxy,
        applyCustomSni: Boolean = true,
        isFreeRepoConnection: Boolean = false
    ) {
        val effectiveCustomSni = if (applyCustomSni) customSniInput.text.toString() else ""
        val xrayJson = if (parsed.scheme == "anytls" || parsed.scheme == "snell") "" else RamerConfigEngine.buildXrayConfigJson(
            parsed = parsed,
            regime = currentRegime,
            customSni = effectiveCustomSni,
            enableFragment = chkV2rayFragment.isChecked,
            domesticSplit = chkDomesticSplit.isChecked,
            resolvers = effectiveActiveResolvers(),
            adBlocker = chkAdBlocker.isChecked
        )
        val effTimeoutSec = connectTimeoutSec
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = parsed.scheme,
            regime = currentRegime,
            endpoint = "${parsed.host}:${parsed.port}",
            sni = effectiveCustomSni.trim().ifEmpty { parsed.sni },
            sharedSecret = parsed.idOrPassword,
            fragmentSize = if (currentRegime == "standard" || !chkV2rayFragment.isChecked) 0 else 5,
            maxQps = qpsPerResolver,
            resolvers = effectiveActiveResolvers(),
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = effTimeoutSec,
            warpCreds = null,
            aetherProto = aetherProto,
            aetherTransport = aetherTransport,
            warpIpMode = warpScanIpMode,
            xrayConfigJson = xrayJson,
            proxyUuid = parsed.idOrPassword,
            proxyPassword = parsed.idOrPassword,
            proxyNetwork = parsed.network,
            proxyPath = parsed.path,
            proxySecurity = parsed.security,
            killSwitch = chkKillSwitch.isChecked,
            adBlocker = chkAdBlocker.isChecked,
            splitTunnelMode = splitTunnelMode,
            splitTunnelPackages = splitTunnelPackages.toList(),
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue(),
            parsedWireguard = parsed,
            masqueSni = "",
            proxyViaWarpInWarp = false,
            warpLocationHint = "",
            customDnsEnabled = chkCustomDns.isChecked,
            customDns = customDnsInput.text.toString().trim(),
            aiUnlockEnabled = chkAiUnlock.isChecked,
            aiUnlockDns = aiUnlockDnsInput.text.toString().trim()
        )
        startVpnWithProfile(nativeJson)
    }

    private data class FreeRepoProbeResult(
        val uri: String,
        val parsed: ParsedProxy,
        val delayMs: Long,
        val delay1Ms: Long,
        val delay2Ms: Long,
        val jitterMs: Long,
        val speedKBps: Long,
        val stable: Boolean
    )

    private fun startIsolatedFreeV2rayConnection(attemptId: Long, repo: FreeV2rayRepo) {
        val targetPoolSize = freeRepoTargetPoolSize(repo.id)
        freeRepoResolvingInFlight = true
        connectionState = "connecting"
        connectedSinceMs = 0L
        renderHeroState()
        statusText.text = "در حال انتخاب سرور ${repo.title}..."
        statsSubText.text = "بررسی سرعت و پایداری آخرین سرور مخزن ${repo.title}..."

        Thread({
            fun probeFreeUri(uriStr: String, speedTest: Boolean, probeTimeoutMs: Long = 2200L): FreeRepoProbeResult? {
                val (parsed, err) = RamerConfigEngine.parseProxyUri(uriStr)
                if (err != null || parsed == null) return null
                val payload = if (parsed.scheme == "wireguard" || parsed.scheme == "amneziawg") {
                    RamerConfigEngine.buildNativeTunnelProfile(
                        mode = parsed.scheme,
                        regime = currentRegime,
                        endpoint = "${parsed.host}:${parsed.port}",
                        sni = parsed.sni,
                        sharedSecret = parsed.idOrPassword,
                        fragmentSize = 0,
                        maxQps = qpsPerResolver,
                        resolvers = effectiveActiveResolvers(),
                        domesticSplit = chkDomesticSplit.isChecked,
                        enforceE2E = true,
                        antiAmp = true,
                        parsedWireguard = parsed
                    )
                } else {
                    val xrayJson = RamerConfigEngine.buildXrayConfigJson(
                        parsed = parsed,
                        regime = currentRegime,
                        customSni = "",
                        enableFragment = chkV2rayFragment.isChecked,
                        domesticSplit = chkDomesticSplit.isChecked,
                        resolvers = effectiveActiveResolvers(),
                        adBlocker = chkAdBlocker.isChecked
                    )
                    JSONObject()
                        .put("xray_config_json", xrayJson)
                        .put("speed_test", speedTest)
                        .put("stability_check", true)
                        .put("probe_timeout_ms", probeTimeoutMs)
                        .toString()
                }
                return try {
                    val resRaw = RamerNative.testProxyDelay(payload)
                    val obj = JSONObject(resRaw)
                    val ok = obj.optBoolean("ok", false)
                    val ms = obj.optLong("delay_ms", -1L)
                    val d1 = obj.optLong("delay1_ms", ms)
                    val d2 = obj.optLong("delay2_ms", ms)
                    val jitter = obj.optLong("jitter_ms", 0L).coerceAtLeast(0L)
                    val speedKBps = obj.optLong("speed_kbps", 0L).coerceAtLeast(0L)
                    val stable = obj.optBoolean("stable", false)
                    if (ok && ms > 0L) {
                        FreeRepoProbeResult(uriStr, parsed, ms, d1, d2, jitter, speedKBps, stable)
                    } else {
                        null
                    }
                } catch (_: Throwable) {
                    null
                }
            }

            fun scoreFreeCandidate(r: FreeRepoProbeResult): Long {
                val stableBonus = if (r.stable) 100_000_000L else -50_000_000L
                val speedScore = if (r.speedKBps > 0L) 2_000_000L + (r.speedKBps * 12_000L) else 0L
                val latencyPenalty = r.delayMs.coerceAtLeast(0L) * 400L
                val jitterPenalty = r.jitterMs.coerceAtLeast(0L) * 1_500L
                return stableBonus + speedScore - latencyPenalty - jitterPenalty
            }

            try {
                // 1. Verify remembered server WITH high-speed + multi-ping stability benchmark
                val rememberedUri = getFreeRepoLastUri(repo.id)
                if (rememberedUri.isNotEmpty()) {
                    val remRes = probeFreeUri(rememberedUri, speedTest = true, probeTimeoutMs = 2400L)
                    if (attemptId != connectAttemptId) {
                        freeRepoResolvingInFlight = false
                        return@Thread
                    }
                    val remFastAndStable = remRes != null && remRes.stable &&
                        (remRes.speedKBps >= 350L || (remRes.speedKBps == 0L && remRes.delayMs <= 420L))
                    if (remFastAndStable && remRes != null) {
                        val existingPool = getFreeRepoServerPool(repo.id).toMutableList()
                        existingPool.remove(remRes.uri)
                        existingPool.add(0, remRes.uri)
                        val boundedPool = existingPool.distinct().take(targetPoolSize)
                        saveFreeRepoServerPool(repo.id, boundedPool)
                        runOnUiThread {
                            if (attemptId == connectAttemptId && !isFinishing && !isDestroyed) {
                                freeRepoResolvingInFlight = false
                                activeFreeRepoServerUri = remRes.uri
                                activeFreeRepoServers.clear()
                                activeFreeRepoServers.addAll(boundedPool)
                                freeRepoPingCache[remRes.uri] = formatFreePingLabel(remRes.delayMs, remRes.delay1Ms, remRes.delay2Ms, remRes.stable)
                                statsSubText.text = "سرور ذخیره‌شده پرسرعت و پایدار فعال است"
                                launchV2rayParsedProfile(remRes.parsed, applyCustomSni = false, isFreeRepoConnection = true)
                                if (boundedPool.size < targetPoolSize) {
                                    startFreeRepoPoolBackfillIfNeeded(repo, remRes.uri)
                                }
                            }
                        }
                        return@Thread
                    }
                    clearFreeRepoLastUri(repo.id)
                }

                // 2. Fetch repository and stream-discover responsive + multi-ping-stable candidates via 20-worker CompletionService
                runOnUiThread {
                    if (attemptId == connectAttemptId && !isFinishing && !isDestroyed) {
                        statsSubText.text = "دریافت مخزن ${repo.title} و پایش سریع سرورها..."
                    }
                }
                val (fetched, fetchErr) = RamerConfigEngine.fetchV2raySubscription(repo.url)
                if (attemptId != connectAttemptId) {
                    freeRepoResolvingInFlight = false
                    return@Thread
                }
                if (fetched == null || fetched.uris.isEmpty()) {
                    runOnUiThread {
                        if (attemptId == connectAttemptId && !isFinishing && !isDestroyed) {
                            freeRepoResolvingInFlight = false
                            connectionState = "disconnected"
                            showHomeError(fetchErr ?: "دریافت مخزن «${repo.title}» ناموفق بود.")
                            renderHeroState()
                        }
                    }
                    return@Thread
                }

                val candidateLimit = 200
                val candidates = fetched.uris
                    .filter { it != rememberedUri }
                    .shuffled()
                    .take(candidateLimit)

                val stage1Working = mutableListOf<FreeRepoProbeResult>()
                val probePoolWorkers = if (isDeviceWarmOrSaver()) 10 else 20
                val probePool = Executors.newFixedThreadPool(probePoolWorkers)
                val probeCompletion = ExecutorCompletionService<FreeRepoProbeResult?>(probePool)
                val probeFutures = mutableListOf<Future<FreeRepoProbeResult?>>()
                var winner: FreeRepoProbeResult? = null
                var rankedResults = emptyList<FreeRepoProbeResult>()
                try {
                    for (uri in candidates) {
                        probeFutures.add(probeCompletion.submit(Callable {
                            if (attemptId != connectAttemptId) {
                                null
                            } else {
                                probeFreeUri(uri, speedTest = false, probeTimeoutMs = 2200L)
                            }
                        }))
                    }
                    val stage1DeadlineMs = SystemClock.elapsedRealtime() + 14_000L
                    val hardStage1CapMs = SystemClock.elapsedRealtime() + 20_000L
                    var checkedCount = 0
                    var lastUiProgressMs = 0L
                    while (checkedCount < probeFutures.size) {
                        if (attemptId != connectAttemptId) break
                        val stableFoundNow = stage1Working.count { it.stable }
                        if (stableFoundNow >= targetPoolSize) break
                        val nowMs = SystemClock.elapsedRealtime()
                        if (nowMs >= stage1DeadlineMs && stableFoundNow >= 6) break
                        if (nowMs >= hardStage1CapMs && stage1Working.isNotEmpty()) break
                        val waitMs = if (nowMs >= hardStage1CapMs) 500L else (hardStage1CapMs - nowMs).coerceAtMost(2600L)
                        val fut = try {
                            probeCompletion.poll(waitMs, TimeUnit.MILLISECONDS)
                        } catch (_: Throwable) {
                            null
                        } ?: break
                        checkedCount++
                        val item = try {
                            fut.get()
                        } catch (_: Throwable) {
                            null
                        }
                        if (item != null) {
                            stage1Working.add(item)
                        }
                        val stableFound = stage1Working.count { it.stable }
                        val uiNow = SystemClock.elapsedRealtime()
                        if (checkedCount % 4 == 0 || uiNow - lastUiProgressMs >= 350L || stableFound >= targetPoolSize) {
                            lastUiProgressMs = uiNow
                            runOnUiThread {
                                if (attemptId == connectAttemptId && !isFinishing && !isDestroyed) {
                                    statsSubText.text = "پایش سریع (${checkedCount}/${candidates.size}) · ${minOf(stableFound, targetPoolSize)}/$targetPoolSize سرور پایدار"
                                }
                            }
                        }
                        if (stableFound >= targetPoolSize) {
                            break
                        }
                    }
                    probeFutures.forEach { it.cancel(true) }

                    // 3. Benchmark real 512KB multi-CDN download speed across top 8 lowest-latency finalists in parallel (4 speed workers)
                    if (attemptId == connectAttemptId && stage1Working.isNotEmpty()) {
                        val finalistLimit = minOf(8, stage1Working.size)
                        val finalists = stage1Working
                            .sortedBy { (if (it.stable) 0L else 50_000L) + it.delayMs + (it.jitterMs * 3L) }
                            .take(finalistLimit)
                        runOnUiThread {
                            if (attemptId == connectAttemptId && !isFinishing && !isDestroyed) {
                                statsSubText.text = "سنجش همزمان سرعت دانلود و پایداری ${finalists.size} سرور برتر..."
                            }
                        }
                        val speedPool = Executors.newFixedThreadPool(4)
                        val speedEcs = ExecutorCompletionService<FreeRepoProbeResult?>(speedPool)
                        val speedFutures = mutableListOf<Future<FreeRepoProbeResult?>>()
                        val benchmarked = mutableListOf<FreeRepoProbeResult>()
                        try {
                            for (cand in finalists) {
                                speedFutures.add(speedEcs.submit(Callable {
                                    if (attemptId != connectAttemptId) {
                                        null
                                    } else {
                                        probeFreeUri(cand.uri, speedTest = true, probeTimeoutMs = 2800L)
                                            ?: cand.copy(speedKBps = 0L, stable = false)
                                    }
                                }))
                            }
                            for (i in 0 until speedFutures.size) {
                                if (attemptId != connectAttemptId) break
                                val item = try {
                                    speedEcs.take().get()
                                } catch (_: Throwable) {
                                    null
                                }
                                if (item != null) benchmarked.add(item)
                            }
                        } finally {
                            speedFutures.forEach { it.cancel(true) }
                            try {
                                speedPool.shutdownNow()
                            } catch (_: Throwable) {
                            }
                        }
                        rankedResults = benchmarked.sortedByDescending { scoreFreeCandidate(it) }
                        winner = rankedResults.firstOrNull()
                            ?: finalists.firstOrNull()
                    }
                } finally {
                    probeFutures.forEach { it.cancel(true) }
                    try {
                        probePool.shutdownNow()
                    } catch (_: Throwable) {
                    }
                }

                if (attemptId != connectAttemptId) {
                    freeRepoResolvingInFlight = false
                    return@Thread
                }

                val chosen = winner
                val orderedTopPool = if (stage1Working.isNotEmpty()) {
                    val uris = mutableListOf<String>()
                    if (chosen != null) uris.add(chosen.uri)
                    rankedResults.forEach { item ->
                        if (item.uri !in uris && uris.size < targetPoolSize) uris.add(item.uri)
                    }
                    stage1Working.sortedByDescending { scoreFreeCandidate(it) }.forEach { item ->
                        if (item.uri !in uris && uris.size < targetPoolSize) uris.add(item.uri)
                    }
                    uris.take(targetPoolSize)
                } else {
                    emptyList()
                }
                runOnUiThread {
                    if (attemptId != connectAttemptId || isFinishing || isDestroyed) return@runOnUiThread
                    freeRepoResolvingInFlight = false
                    if (chosen != null) {
                        saveFreeRepoLastUri(repo.id, chosen.uri)
                        saveFreeRepoServerPool(repo.id, orderedTopPool)
                        activeFreeRepoServerUri = chosen.uri
                        activeFreeRepoServers.clear()
                        activeFreeRepoServers.addAll(orderedTopPool)
                        stage1Working.forEach { item ->
                            freeRepoPingCache[item.uri] = formatFreePingLabel(item.delayMs, item.delay1Ms, item.delay2Ms, item.stable)
                        }
                        rankedResults.forEach { item ->
                            freeRepoPingCache[item.uri] = formatFreePingLabel(item.delayMs, item.delay1Ms, item.delay2Ms, item.stable)
                        }
                        freeRepoPingCache[chosen.uri] = formatFreePingLabel(chosen.delayMs, chosen.delay1Ms, chosen.delay2Ms, chosen.stable)
                        if (activeV2rayGroup == "free") {
                            renderFreeV2rayRepos()
                        }
                        updateProtocolUI()
                        statsSubText.text = if (chosen.stable) "پایدارترین و پرسرعت‌ترین سرور مخزن انتخاب شد" else "بهترین سرور پاسخگو مخزن انتخاب شد"
                        launchV2rayParsedProfile(chosen.parsed, applyCustomSni = false, isFreeRepoConnection = true)
                    } else {
                        connectionState = "disconnected"
                        showHomeError("در مخزن «${repo.title}» سرور پاسخگو پیدا نشد؛ مخزن دیگری انتخاب کنید.")
                        renderHeroState()
                    }
                }
            } catch (t: Throwable) {
                freeRepoResolvingInFlight = false
                runOnUiThread {
                    if (attemptId == connectAttemptId && !isFinishing && !isDestroyed) {
                        connectionState = "disconnected"
                        showHomeError("خطا در اتصال مخزن رایگان: ${t.message ?: "خطای شبکه"}")
                        renderHeroState()
                    }
                }
            }
        }, "ramvpn-free-v2ray").start()
    }

    private fun startIsolatedRelayConnection() {
        val host = legacyHostInput.text.toString().trim()
        val portStr = legacyPortInput.text.toString().trim()
        val user = legacyUserInput.text.toString().trim()
        val pass = legacyPskInput.text.toString()
        val serverIdentity = ikev2ServerIdentityInput.text.toString().trim()
        val validationErr = RamerConfigEngine.validateIkev2EapInput(host, user, pass, portStr)
        if (validationErr != null) {
            showHomeError("ابتدا آدرس سرور، نام کاربری و رمز عبور IKEv2 EAP را در بخش «کانفیگ‌ها ← IKEv2» وارد کنید.")
            switchMainTab(1)
            switchConfigSubTab("relay")
            return
        }
        val port = portStr.toIntOrNull()?.coerceIn(1, 65535) ?: 4500
        upsertCurrentIkev2Server()

        val attempt = connectAttemptId
        connectionState = "connecting"
        connectedSinceMs = 0L
        renderHeroState()
        statusText.text = "در حال آماده‌سازی هسته IKEv2..."

        val snapRegime = currentRegime
        val snapQps = qpsPerResolver
        val snapResolvers = effectiveActiveResolvers()
        val snapDomestic = chkDomesticSplit.isChecked
        val snapTimeout = connectTimeoutSec
        val snapDeep = isAetherDeepScanMode()
        val snapScanMode = aetherScanMode
        val snapProto = aetherProto
        val snapTransport = aetherTransport
        val snapIpMode = warpScanIpMode
        val snapAutoCa = switchIkev2AutoCa.isChecked
        val snapKill = chkKillSwitch.isChecked
        val snapAdBlock = chkAdBlocker.isChecked
        val snapCustomDnsEnabled = chkCustomDns.isChecked
        val snapCustomDns = customDnsInput.text.toString().trim()
        val snapAiUnlockEnabled = chkAiUnlock.isChecked
        val snapAiUnlockDns = aiUnlockDnsInput.text.toString().trim()
        val snapSplitMode = splitTunnelMode
        val snapSplitPkgs = splitTunnelPackages.toList()
        val snapConnMode = connectionMode
        val snapListenIp = proxyListenIpValue()
        val snapSocksPort = proxySocksPortValue()
        val snapHttpPort = proxyHttpPortValue()
        val snapAuthUser = proxyAuthUserValue()
        val snapAuthPass = proxyAuthPassValue()

        Thread({
            val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
                mode = "ikev2",
                regime = snapRegime,
                endpoint = "$host:$port",
                sni = serverIdentity.ifEmpty { host },
                sharedSecret = pass,
                fragmentSize = 0,
                maxQps = snapQps,
                resolvers = snapResolvers,
                domesticSplit = snapDomestic,
                enforceE2E = true,
                antiAmp = true,
                connectTimeoutSec = snapTimeout,
                warpCreds = null,
                savedWarpEndpoint = "",
                warpJunkCount = 0,
                warpDeepScan = snapDeep,
                aetherScanMode = snapScanMode,
                aetherProto = snapProto,
                aetherTransport = snapTransport,
                warpIpMode = snapIpMode,
                ikev2ServerIdentity = serverIdentity,
                ikev2Host = host,
                ikev2Port = port,
                ikev2User = user,
                ikev2Pass = pass,
                ikev2ViaAether = false,
                ikev2AutoCa = snapAutoCa,
                killSwitch = snapKill,
                adBlocker = snapAdBlock,
                splitTunnelMode = snapSplitMode,
                splitTunnelPackages = snapSplitPkgs,
                connectionMode = snapConnMode,
                localListenIp = snapListenIp,
                localSocksPort = snapSocksPort,
                localHttpPort = snapHttpPort,
                proxyAuthUser = snapAuthUser,
                proxyAuthPass = snapAuthPass,
                customDnsEnabled = snapCustomDnsEnabled,
                customDns = snapCustomDns,
                aiUnlockEnabled = snapAiUnlockEnabled,
                aiUnlockDns = snapAiUnlockDns
            )
            runOnUiThread {
                if (attempt == connectAttemptId && !isFinishing && !isDestroyed && connectionState != "disconnected") {
                    startVpnWithProfile(nativeJson)
                }
            }
        }, "ramvpn-ikev2-prep").start()
    }

    private fun startIsolatedDnsConnection() {
        val domain = tunnelDomainInput.text.toString().trim()
        val pubKey = dnsPubKeyInput.text.toString().trim()
        val dohUrl = dnsDohUrlInput.text.toString().trim()
        val effBase = dnsEngine.removeSuffix("_ssh")
        val sshEnabled = switchDnsSshEnabled.isChecked && effBase != "doh"
        val effEngine = if (sshEnabled) "${effBase}_ssh" else effBase
        val activeSaved = savedDnsProfiles.firstOrNull { it.id == selectedDnsProfileId }

        if (effBase != "doh" && (domain.isEmpty() || pubKey.isEmpty())) {
            showHomeError("برای اتصال با موتور ${effEngine.uppercase(Locale.US)}، ابتدا در بخش کانفیگ‌ها یک لینک Unbar / SlipNet / DNSTT وارد کنید یا دامنه و کلید عمومی را تکمیل نمایید.")
            switchMainTab(1)
            switchConfigSubTab("dns")
            return
        }

        fun formInt(et: EditText): Int = et.text.toString().trim().toIntOrNull()?.coerceAtLeast(0) ?: 0

        val activeRes = effectiveActiveResolvers()
        val nativeJson = RamerConfigEngine.buildNativeTunnelProfile(
            mode = "dns",
            regime = "direct",
            endpoint = activeRes.firstOrNull() ?: "178.22.122.100",
            sni = "cloudflare-dns.com",
            sharedSecret = domain.ifEmpty { "ramer-dns-key" },
            fragmentSize = 5,
            maxQps = qpsPerResolver,
            resolvers = activeRes,
            domesticSplit = chkDomesticSplit.isChecked,
            enforceE2E = true,
            antiAmp = true,
            connectTimeoutSec = connectTimeoutSec,
            killSwitch = chkKillSwitch.isChecked,
            adBlocker = chkAdBlocker.isChecked,
            splitTunnelMode = splitTunnelMode,
            splitTunnelPackages = splitTunnelPackages.toList(),
            dnsEngine = effEngine,
            dnsDomain = domain,
            dnsPubKey = pubKey,
            dnsDoHUrl = dohUrl,
            dnsTransport = if (effBase == "doh") "doh" else dnsTransport,
            dnsTcpMode = dnsTcpMode,
            dnsRecordType = dnsRecordType,
            dnsPayloadSize = formInt(dnsPayloadSizeInput),
            dnsMaxQname = formInt(dnsMaxQnameInput),
            dnsMaxLabels = formInt(dnsMaxLabelsInput),
            dnsClientIdSize = formInt(dnsClientIdSizeInput),
            dnsRps = formInt(dnsRpsInput),
            dnsIdleTimeoutSec = formInt(dnsIdleTimeoutInput),
            dnsKeepaliveSec = formInt(dnsKeepaliveInput),
            dnsUdpTimeoutMs = formInt(dnsUdpTimeoutInput),
            dnsMaxAnswer = formInt(dnsMaxAnswerInput),
            dnsSafeQname = formInt(dnsSafeQnameInput),
            dnsCountry = dnsCountry,
            dnsDiscoveryList = dnsDiscoveryList,
            dnsDiscoveryCustom = activeSaved?.discoveryCustom ?: "",
            dnsResolverMode = dnsResolverMode,
            dnsRrSpread = activeSaved?.rrSpreadCount ?: 0,
            dnsDnsttCompat = (activeSaved?.dnsttCompat == true) || effBase == "dnstt" || effBase == "sayedns",
            dnsDiscovery = switchDnsBundledIr.isChecked,
            dnsSocksUser = dnsSocksUserInput.text.toString().trim(),
            dnsSocksPass = dnsSocksPassInput.text.toString(),
            dnsSshEnabled = sshEnabled,
            dnsSshHost = dnsSshHostInput.text.toString().trim().ifEmpty { "127.0.0.1" },
            dnsSshPort = dnsSshPortInput.text.toString().trim().toIntOrNull()?.coerceIn(1, 65535) ?: 22,
            dnsSshUser = dnsSshUserInput.text.toString().trim(),
            dnsSshPass = dnsSshPassInput.text.toString(),
            dnsSshPrivKey = dnsSshPrivKeyInput.text.toString().trim(),
            dnsSshPassphrase = dnsSshPassphraseInput.text.toString(),
            connectionMode = connectionMode,
            localListenIp = proxyListenIpValue(),
            localSocksPort = proxySocksPortValue(),
            localHttpPort = proxyHttpPortValue(),
            proxyAuthUser = proxyAuthUserValue(),
            proxyAuthPass = proxyAuthPassValue(),
            customDnsEnabled = chkCustomDns.isChecked,
            customDns = customDnsInput.text.toString().trim(),
            aiUnlockEnabled = chkAiUnlock.isChecked,
            aiUnlockDns = aiUnlockDnsInput.text.toString().trim()
        )
        startVpnWithProfile(nativeJson)
    }

    private fun startVpnWithProfile(nativeJson: String) {
        currentNativeProfileJson = nativeJson
        if (rawProfileVisible && ::profileInput.isInitialized) {
            profileInput.setText(nativeJson)
        }
        appPrefs()
            .edit()
            .putString(KEY_ACTIVE_PROFILE, nativeJson)
            .apply()

        if (connectionMode == "proxy") {
            vpnConsentPending = false
            launchVpnService()
            return
        }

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
            showHomeError("اجرای سرویس VPN با خطا مواجه شد: ${t.message ?: "خطای سیستمی"}")
            renderHeroState()
        }
    }

    private fun disconnectVpn(@Suppress("UNUSED_PARAMETER") showToast: Boolean = false) {
        if (isFinishing || isDestroyed) return
        try {
            connectAttemptId++
            vpnConsentPending = false
            warpRegistrationInFlight = false
            freeRepoResolvingInFlight = false
            connectionState = "disconnected"
            connectedSinceMs = 0L
            lastCountryCode = ""
            cachedLiveIpInfo = null
            cachedLiveIpCountryKey = ""
            cachedLiveIpFetchedAtMs = 0L
            liveIpFetchGeneration++
            liveIpAutoProbedForSinceMs = 0L
            liveIpVerifiedForSinceMs = 0L
            synchronized(liveIpWaiters) {
                liveIpFetchInFlight = false
                liveIpWaiters.clear()
            }
            uiHandler.removeCallbacks(statsTicker)
            try {
                RamerVpnService.requestDisconnectFromUi(this)
            } catch (_: Throwable) {
            }
            renderHeroState()
        } catch (_: Throwable) {
        }
    }

    private fun restartActiveVpnSession() {
        if (isFinishing || isDestroyed) return
        if (connectionState == "disconnected") return
        connectSelectedProtocol()
    }

    private fun confirmApplyWhileConnected(
        detail: String = "برای اعمال تغییرات جدید، اتصال فعلی باید مجدداً برقرار شود.",
        onConfirmApply: () -> Unit,
        onCancelRevert: () -> Unit = {}
    ) {
        if (connectionState == "disconnected") {
            onConfirmApply()
            return
        }
        if (isFinishing || isDestroyed) {
            onCancelRevert()
            return
        }
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        var resolved = false
        val rootCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundResource(if (isDayTheme) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
            setPadding(dp(20), dp(18), dp(20), dp(16))
        }
        val titleTv = TextView(this).apply {
            text = "نیاز به اتصال مجدد"
            textSize = 16f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
        }
        val bodyTv = TextView(this).apply {
            text = "$detail\nآیا مایلید فیلترشکن برای اعمال تنظیمات جدید ری‌استارت شود؟"
            textSize = 13f
            setTextColor(Color.parseColor(if (isDayTheme) "#334155" else "#CBD5E1"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8); bottomMargin = dp(16) }
        }
        val actionsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val btnCancel = Button(this).apply {
            text = "لغو"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#CBD5E1"))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(6) }
        }
        val btnConfirm = Button(this).apply {
            text = "تأیید و اتصال مجدد"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.parseColor("#FFFFFF"))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1.4f).apply { marginStart = dp(6) }
        }
        actionsRow.addView(btnCancel)
        actionsRow.addView(btnConfirm)
        rootCard.addView(titleTv)
        rootCard.addView(bodyTv)
        rootCard.addView(actionsRow)

        val dialog = AlertDialog.Builder(this).setView(rootCard).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        dialog.setCanceledOnTouchOutside(true)
        dialog.setOnCancelListener {
            if (!resolved) {
                resolved = true
                onCancelRevert()
            }
        }
        btnCancel.setOnClickListener {
            if (!resolved) {
                resolved = true
                onCancelRevert()
            }
            dialog.dismiss()
        }
        btnConfirm.setOnClickListener {
            if (!resolved) {
                resolved = true
                dialog.dismiss()
                onConfirmApply()
                restartActiveVpnSession()
            }
        }
        dialog.show()
        animateDialogCardEntrance(rootCard)
        dialog.window?.let { w ->
            val widthPx = (resources.displayMetrics.widthPixels * 0.90f).toInt()
            w.setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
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
        connectIconImage.alpha = 1f
        orbPulseRingOuter.scaleX = 1f
        orbPulseRingOuter.scaleY = 1f
        orbPulseRingOuter.alpha = 0f
        orbPulseRingInner.scaleX = 1f
        orbPulseRingInner.scaleY = 1f
        orbPulseRingInner.alpha = 0f
        orbHaloSpinner.scaleX = 1f
        orbHaloSpinner.scaleY = 1f
        orbHaloSpinner.rotation = 0f
        orbHaloSpinner.alpha = 0f
    }

    private fun startIdleOrbAnimation() {
        cancelOrbAnimations()
        resetOrbTransforms()
        val warmOrSaver = isDeviceWarmOrSaver()
        if (::orbCanvasView.isInitialized) {
            orbCanvasView.setDayTheme(isDayTheme)
            orbCanvasView.setProtocol(selectedProtocol)
            orbCanvasView.setStaticMode(warmOrSaver)
            orbCanvasView.setOrbState(ConnectOrbView.OrbState.IDLE)
        }
        if (warmOrSaver) return

        val orbBreath = ObjectAnimator.ofPropertyValuesHolder(
            connectButton,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 1f, 1.018f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 1f, 1.018f)
        ).apply {
            duration = 2800L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        activeOrbAnimator = AnimatorSet().apply {
            play(orbBreath)
            start()
        }
    }

    private fun startConnectingOrbAnimation() {
        cancelOrbAnimations()
        resetOrbTransforms()
        if (::orbCanvasView.isInitialized) {
            orbCanvasView.setDayTheme(isDayTheme)
            orbCanvasView.setProtocol(selectedProtocol)
            orbCanvasView.setStaticMode(false)
            orbCanvasView.setOrbState(ConnectOrbView.OrbState.CONNECTING)
        }

        val coreBeat = ObjectAnimator.ofPropertyValuesHolder(
            connectButton,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.975f, 1.038f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.975f, 1.038f)
        ).apply {
            duration = 720L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        val iconPulse = ObjectAnimator.ofPropertyValuesHolder(
            connectIconImage,
            PropertyValuesHolder.ofFloat(View.ALPHA, 0.72f, 1f)
        ).apply {
            duration = 720L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        activeOrbAnimator = AnimatorSet().apply {
            playTogether(coreBeat, iconPulse)
            start()
        }
    }

    private fun startConnectedOrbAnimation(withCelebrationPop: Boolean) {
        cancelOrbAnimations()
        resetOrbTransforms()
        val warmOrSaver = isDeviceWarmOrSaver()
        if (::orbCanvasView.isInitialized) {
            orbCanvasView.setDayTheme(isDayTheme)
            orbCanvasView.setProtocol(selectedProtocol)
            orbCanvasView.setStaticMode(warmOrSaver)
            orbCanvasView.setOrbState(ConnectOrbView.OrbState.CONNECTED)
            if (withCelebrationPop) {
                orbCanvasView.triggerConnectBurst()
            }
        }
        if (warmOrSaver) return

        val steadyOrbBreath = ObjectAnimator.ofPropertyValuesHolder(
            connectButton,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 1f, 1.022f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 1f, 1.022f)
        ).apply {
            duration = 2400L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            interpolator = AccelerateDecelerateInterpolator()
        }

        if (withCelebrationPop) {
            connectButton.scaleX = 0.86f
            connectButton.scaleY = 0.86f
            connectButton.animate()
                .scaleX(1f)
                .scaleY(1f)
                .setDuration(480L)
                .setInterpolator(OvershootInterpolator(2.35f))
                .start()
        }

        activeOrbAnimator = AnimatorSet().apply {
            play(steadyOrbBreath)
            start()
        }
    }

    private fun playDisconnectRecoilThenIdle() {
        cancelOrbAnimations()
        resetOrbTransforms()
        if (::orbCanvasView.isInitialized) {
            orbCanvasView.setDayTheme(isDayTheme)
            orbCanvasView.setProtocol(selectedProtocol)
            orbCanvasView.setOrbState(ConnectOrbView.OrbState.IDLE)
            orbCanvasView.triggerDisconnectRecoil()
        }
        if (isFinishing || isDestroyed || !::rootContainer.isInitialized || !rootContainer.isAttachedToWindow) return
        try {
            orbPulseRingInner.alpha = 0f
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
            cachedLiveIpInfo = null
            cachedLiveIpCountryKey = ""
            cachedLiveIpFetchedAtMs = 0L
            liveIpVerifiedForSinceMs = 0L
            if (connectedCountryBadge.visibility != View.GONE) {
                connectedCountryBadge.animate().cancel()
                connectedCountryBadge.visibility = View.GONE
            }
            return
        }
        val name = RamerConfigEngine.countryLocalizedName(code, currentLang)
        val hasAsset = resolveFlagDrawableRes(code) != 0
        if (name.isEmpty() || !hasAsset) {
            if (connectedCountryBadge.visibility != View.GONE) {
                connectedCountryBadge.animate().cancel()
                connectedCountryBadge.visibility = View.GONE
            }
            return
        }
        bindFlagToViews(code, connectedFlagImage, connectedFlagText)
        connectedCountryNameText.setTextIfChanged(name)
        val isAetherProto = selectedProtocol == "aether" || selectedProtocol == "warp"
        if (::connectedCountryInfoBtn.isInitialized) {
            connectedCountryInfoBtn.visibility = if (isAetherProto) View.GONE else View.VISIBLE
        }
        connectedCountryBadge.isClickable = !isAetherProto
        connectedCountryBadge.isFocusable = !isAetherProto
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()
        connectedCountryBadge.setPaddingRelative(dp(14), dp(5), if (isAetherProto) dp(14) else dp(10), dp(5))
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
        val styleKey = "$bgRes|$textColorHex|${iconColorHex.orEmpty()}"
        if (tileStyleCache[btn] == styleKey) {
            return
        }
        tileStyleCache[btn] = styleKey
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
        val idlePowerBg = if (isDayTheme) R.drawable.bg_power_idle_day else R.drawable.bg_power_idle

        val proxySuffix = if (connectionMode == "proxy") " · Proxy" else ""
        if (::orbCanvasView.isInitialized) {
            orbCanvasView.setDayTheme(isDayTheme)
            orbCanvasView.setProtocol(selectedProtocol)
            orbCanvasView.setOrbState(
                when (connectionState) {
                    "connected" -> ConnectOrbView.OrbState.CONNECTED
                    "connecting" -> ConnectOrbView.OrbState.CONNECTING
                    else -> ConnectOrbView.OrbState.IDLE
                }
            )
        }
        if (::homeBackdropView.isInitialized) {
            homeBackdropView.setDayTheme(isDayTheme)
            homeBackdropView.setProtocol(selectedProtocol)
            homeBackdropView.setBackdropState(
                when (connectionState) {
                    "connected" -> HomeBackdropView.BackdropState.CONNECTED
                    "connecting" -> HomeBackdropView.BackdropState.CONNECTING
                    else -> HomeBackdropView.BackdropState.IDLE
                }
            )
        }
        // Keep the orb floating directly on the full-bleed Aurora backdrop (no outer card box)
        heroCard.setBackgroundColor(Color.TRANSPARENT)
        when (connectionState) {
            "connected" -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_connected)
                connectIconImage.setColorFilter(Color.parseColor("#6EE7B7"))
                connectButtonLabel.setTextColor(Color.parseColor("#FFFFFF"))
                connectButtonLabel.text = AppI18n.btnDisconnect(currentLang)
                statusText.setTextColor(Color.parseColor(if (isDayTheme) "#065F46" else "#F8FAFC"))
                statusText.text = AppI18n.statusConnected(currentLang, protoTitle, proxySuffix)
                connectionTimerText.visibility = View.VISIBLE
                homeLivePingBadge.visibility = View.VISIBLE
                if (stateChanged || lastConnectedPingAttemptId != connectAttemptId) {
                    lastConnectedPingAttemptId = connectAttemptId
                    lastLivePingMs = -1L
                    lastLivePingError = false
                    runHomeLivePingTest(force = true)
                } else {
                    refreshHomeLivePingDisplay()
                }
                transportChipText.text = AppI18n.chipConnected(currentLang, connectionMode == "proxy")
                transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                if (stateChanged && canAnimate) {
                    startConnectedOrbAnimation(withCelebrationPop = prevState == "connecting")
                }
            }
            "connecting" -> {
                connectButton.setBackgroundResource(R.drawable.bg_power_connecting)
                connectIconImage.setColorFilter(Color.parseColor("#FDE68A"))
                connectButtonLabel.setTextColor(Color.parseColor("#FFFFFF"))
                connectButtonLabel.text = AppI18n.btnCancel(currentLang)
                statusText.setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                val hasActiveNotice = pendingNoticeText.isNotEmpty() && System.currentTimeMillis() < pendingNoticeUntilMs
                statusText.text = if (hasActiveNotice) pendingNoticeText else AppI18n.statusConnecting(currentLang, protoTitle, proxySuffix)
                updateHeroCountryBadge("")
                connectionTimerText.visibility = View.GONE
                homeLivePingInFlight = false
                homeLivePingBadge.visibility = View.GONE
                updateHomeFreeServerSwitchVisibility()
                if (hasActiveNotice) {
                    statsSubText.text = pendingNoticeText
                } else if (statsSubText.text.isNullOrEmpty() || statsSubText.text == "قطع") {
                    statsSubText.text = AppI18n.statusPreparingCore(currentLang)
                }
                transportChipText.text = AppI18n.chipConnecting(currentLang)
                transportChipText.setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
                if (stateChanged && canAnimate) {
                    startConnectingOrbAnimation()
                }
            }
            else -> {
                connectButton.setBackgroundResource(idlePowerBg)
                connectIconImage.setColorFilter(Color.parseColor(if (isDayTheme) "#0284C7" else "#7DD3FC"))
                connectButtonLabel.setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                connectButtonLabel.text = AppI18n.btnConnect(currentLang)
                statusText.setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                statusText.text = AppI18n.statusReady(currentLang, protoTitle, proxySuffix)
                updateHeroCountryBadge("")
                connectionTimerText.visibility = View.GONE
                homeLivePingInFlight = false
                lastConnectedPingAttemptId = -1L
                lastLivePingMs = -1L
                lastLivePingError = false
                homeLivePingBadge.visibility = View.GONE
                updateHomeFreeServerSwitchVisibility()
                statsSubText.text = AppI18n.localizeTransportStatus(
                    currentLang,
                    RamerConfigEngine.regimeTitleForProtocol(selectedProtocol, currentRegime)
                )
                transportChipText.text = AppI18n.chipReady(currentLang)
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
        updateHomeFreeServerSwitchVisibility()
    }

    private fun updateHomeFreeServerSwitchVisibility() {
        if (!::btnHomeSwitchFreeServer.isInitialized) return
        val show = connectionState == "connected" && selectedProtocol == "v2ray" && activeFreeRepoId.isNotEmpty()
        btnHomeSwitchFreeServer.visibility = if (show) View.VISIBLE else View.GONE
    }

    private fun switchActiveFreeRepoServer(repo: FreeV2rayRepo, targetUri: String) {
        val (parsed, err) = RamerConfigEngine.parseProxyUri(targetUri)
        if (err != null || parsed == null) {
            showInAppBanner("پیکربندی سرور انتخابی معتبر نیست.", isError = true)
            return
        }
        connectAttemptId++
        activeFreeRepoServerUri = targetUri
        lastCountryCode = ""
        cachedLiveIpInfo = null
        cachedLiveIpCountryKey = ""
        cachedLiveIpFetchedAtMs = 0L
        liveIpFetchGeneration++
        liveIpAutoProbedForSinceMs = 0L
        liveIpVerifiedForSinceMs = 0L
        synchronized(liveIpWaiters) {
            liveIpFetchInFlight = false
            liveIpWaiters.clear()
        }
        updateHeroCountryBadge("")
        saveFreeRepoLastUri(repo.id, targetUri)
        if (targetUri !in activeFreeRepoServers) {
            activeFreeRepoServers.add(targetUri)
        }
        statsSubText.text = "در حال تغییر اتصال به سرور انتخابی مخزن..."
        launchV2rayParsedProfile(parsed, applyCustomSni = false, isFreeRepoConnection = true)
    }

    private fun showFreeServerSwitcherDialog() {
        if (isFinishing || isDestroyed) return
        val repo = RamerConfigEngine.FREE_V2RAY_REPOS.firstOrNull { it.id == activeFreeRepoId } ?: return
        val targetPoolSize = freeRepoTargetPoolSize(repo.id)
        val targetPoolFa = toPersianDigits(targetPoolSize)

        if (activeFreeRepoServers.isEmpty()) {
            val pool = getFreeRepoServerPool(repo.id).toMutableList()
            val lastUri = getFreeRepoLastUri(repo.id)
            if (lastUri.isNotEmpty() && lastUri !in pool) {
                pool.add(0, lastUri)
            }
            activeFreeRepoServers.addAll(pool.distinct().take(targetPoolSize))
            if (activeFreeRepoServerUri.isEmpty()) {
                activeFreeRepoServerUri = activeFreeRepoServers.firstOrNull().orEmpty()
            }
        }
        if (activeFreeRepoServers.size < targetPoolSize) {
            startFreeRepoPoolBackfillIfNeeded(repo, activeFreeRepoServerUri.ifEmpty { getFreeRepoLastUri(repo.id) })
        }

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
            ).apply { bottomMargin = dp(4) }
        }
        val titleTv = TextView(this).apply {
            text = "تغییر سرور (${repo.title})"
            textSize = 15f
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
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36))
            setPadding(0, 0, 0, 0)
        }
        headerRow.addView(titleTv)
        headerRow.addView(closeBtn)
        rootCard.addView(headerRow)

        val subtitleTv = TextView(this).apply {
            text = "از بین $targetPoolFa سرور سالم و پایدار انتخاب کنید یا پینگ دومرحله‌ای بگیرید:"
            textSize = 11.5f
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        rootCard.addView(subtitleTv)

        val actionBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        val btnPingAll = Button(this).apply {
            text = "تست پینگ و پایداری همه (۳ تا ۳ تا) ↻"
            textSize = 11.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
            setPadding(dp(12), 0, dp(12), 0)
            layoutParams = LinearLayout.LayoutParams(0, dp(38), 1f)
        }
        actionBar.addView(btnPingAll)
        rootCard.addView(actionBar)

        val discoveryBannerTv = TextView(this).apply {
            text = "در حال جستجوی سایر سرورهای پایدار تا تکمیل $targetPoolFa سرور..."
            textSize = 11f
            setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        rootCard.addView(discoveryBannerTv)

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

        fun renderServerRows() {
            if (!dialog.isShowing && isFinishing) return
            val servers = activeFreeRepoServers.take(targetPoolSize)
            discoveryBannerTv.visibility = if (freeRepoPoolRefreshInFlight && servers.size < targetPoolSize) View.VISIBLE else View.GONE
            listContainer.removeAllViews()

            if (servers.isEmpty()) {
                val emptyTv = TextView(this).apply {
                    text = "هنوز سروری آماده نشده است..."
                    textSize = 12.5f
                    gravity = Gravity.CENTER
                    setTextColor(Color.parseColor("#64748B"))
                    setPadding(dp(12), dp(20), dp(12), dp(20))
                }
                listContainer.addView(emptyTv)
                return
            }

            servers.forEachIndexed { idx, uri ->
                val isCurrent = uri == activeFreeRepoServerUri
                val parsedFree = cachedParseProxyUri(uri)
                val cachedCc = freeRepoCountryCache[uri]
                val countryCode = if (!cachedCc.isNullOrEmpty() && cachedCc.length == 2) {
                    cachedCc
                } else {
                    RamerConfigEngine.extractCountryCodeFromUriOrTag(
                        uri,
                        parsedFree?.tag ?: "",
                        parsedFree?.host ?: ""
                    )
                }
                val itemBg = when {
                    isCurrent && isDayTheme -> R.drawable.bg_picker_item_active_day
                    isCurrent -> R.drawable.bg_picker_item_active
                    isDayTheme -> R.drawable.bg_picker_item_day
                    else -> R.drawable.bg_picker_item
                }
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    isClickable = true
                    isFocusable = true
                    setBackgroundResource(itemBg)
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(8) }
                    setOnClickListener {
                        dialog.dismiss()
                        switchActiveFreeRepoServer(repo, uri)
                    }
                }

                val leftCol = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                val titleFlagRow = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
                val flagIv = ImageView(this).apply {
                    scaleType = ImageView.ScaleType.FIT_CENTER
                    layoutParams = LinearLayout.LayoutParams(dp(24), dp(17)).apply { marginEnd = dp(8) }
                }
                val flagFallbackTv = TextView(this).apply {
                    textSize = 14f
                    layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                        marginEnd = dp(8)
                    }
                    visibility = View.GONE
                }
                bindFlagToViews(countryCode.ifEmpty { "AUTO" }, flagIv, flagFallbackTv)
                val nameTv = TextView(this).apply {
                    text = persianFreeServerLabel(idx) + if (isCurrent) " · متصل فعلی ✓" else ""
                    textSize = 13f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setTextColor(
                        Color.parseColor(
                            when {
                                isCurrent && isDayTheme -> "#047857"
                                isCurrent -> "#34D399"
                                isDayTheme -> "#0F172A"
                                else -> "#F8FAFC"
                            }
                        )
                    )
                }
                titleFlagRow.addView(flagIv)
                titleFlagRow.addView(flagFallbackTv)
                titleFlagRow.addView(nameTv)
                val pingVal = freeRepoPingCache[uri]
                val pingTv = TextView(this).apply {
                    text = pingVal ?: "پینگ: تست نشده"
                    textSize = 11f
                    setTextColor(
                        Color.parseColor(
                            when {
                                pingVal == null -> if (isDayTheme) "#64748B" else "#94A3B8"
                                pingVal.contains("تست") || pingVal.contains("ناپایدار") -> if (isDayTheme) "#D97706" else "#FBBF24"
                                pingVal.contains("ناموفق") -> if (isDayTheme) "#DC2626" else "#F87171"
                                else -> if (isDayTheme) "#047857" else "#34D399"
                            }
                        )
                    )
                }
                leftCol.addView(titleFlagRow)
                leftCol.addView(pingTv)
                row.addView(leftCol)

                val btnPingOne = Button(this).apply {
                    text = "پینگ"
                    textSize = 11f
                    isAllCaps = false
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    stateListAnimator = null
                    backgroundTintList = null
                    setBackgroundResource(idleTileBgRes())
                    setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
                    setPadding(dp(10), 0, dp(10), 0)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        dp(32)
                    ).apply { marginEnd = dp(6) }
                    setOnClickListener {
                        freeRepoPingCache[uri] = "در حال تست..."
                        pingTv.text = "در حال تست..."
                        pingTv.setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
                        if (!delayTestExecutor.isShutdown) {
                            delayTestExecutor.execute {
                                val probe = probeFreeUriMultiPing(uri)
                                runOnUiThread {
                                    if (!isFinishing && !isDestroyed) {
                                        val nextLabel = if (probe.ok) {
                                            formatFreePingLabel(probe.delayMs, probe.delay1Ms, probe.delay2Ms, probe.stable)
                                        } else {
                                            "ناموفق"
                                        }
                                        freeRepoPingCache[uri] = nextLabel
                                        activeFreeServerSwitcherRefreshUi?.invoke()
                                    }
                                }
                            }
                        }
                    }
                }
                val btnUse = Button(this).apply {
                    text = if (isCurrent) "فعال" else "اتصال"
                    textSize = 11f
                    isAllCaps = false
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    stateListAnimator = null
                    backgroundTintList = null
                    setBackgroundResource(
                        if (isCurrent) R.drawable.bg_btn_tile_active_teal else idleTileBgRes()
                    )
                    setTextColor(
                        Color.parseColor(
                            if (isCurrent) "#FFFFFF" else if (isDayTheme) "#047857" else "#34D399"
                        )
                    )
                    setPadding(dp(10), 0, dp(10), 0)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        dp(32)
                    )
                    setOnClickListener {
                        dialog.dismiss()
                        switchActiveFreeRepoServer(repo, uri)
                    }
                }
                row.addView(btnPingOne)
                row.addView(btnUse)
                listContainer.addView(row)
            }
        }

        btnPingAll.setOnClickListener {
            val targets = activeFreeRepoServers.take(targetPoolSize)
            if (targets.isEmpty()) return@setOnClickListener
            val batchId = ++freeRepoModalBatchId
            targets.forEach { uri -> freeRepoPingCache[uri] = "در حال تست..." }
            renderServerRows()
            Thread({
                val nextIdx = AtomicInteger(0)
                val workerCount = minOf(3, targets.size)
                val workers = (0 until workerCount).map {
                    Thread({
                        while (!isFinishing && !isDestroyed && batchId == freeRepoModalBatchId) {
                            val idx = nextIdx.getAndIncrement()
                            if (idx >= targets.size) break
                            val uri = targets[idx]
                            val probe = probeFreeUriMultiPing(uri)
                            val lbl = if (probe.ok) formatFreePingLabel(probe.delayMs, probe.delay1Ms, probe.delay2Ms, probe.stable) else "ناموفق"
                            runOnUiThread {
                                if (isFinishing || isDestroyed || batchId != freeRepoModalBatchId) return@runOnUiThread
                                freeRepoPingCache[uri] = lbl
                                activeFreeServerSwitcherRefreshUi?.invoke()
                            }
                        }
                    }, "ramvpn-free-ping-w$it")
                }
                workers.forEach { it.start() }
                workers.forEach { try { it.join() } catch (_: Throwable) {} }
            }, "ramvpn-free-modal-stream-ping").start()
        }

        activeFreeServerSwitcherRefreshUi = {
            if (!isFinishing && !isDestroyed && dialog.isShowing) {
                renderServerRows()
            }
        }
        // Resolve true GeoIP country codes for servers so fake #tag flags never disagree with actual exit IP
        val initialServers = activeFreeRepoServers.take(targetPoolSize)
        val countryLookupNeeded = initialServers.filter { u ->
            val cur = freeRepoCountryCache[u]
            cur.isNullOrEmpty()
        }
        if (countryLookupNeeded.isNotEmpty()) {
            val modalBatch = freeRepoModalBatchId
            Thread({
                try {
                    val ipToUris = mutableMapOf<String, MutableList<String>>()
                    for (u in countryLookupNeeded) {
                        if (isFinishing || isDestroyed || !dialog.isShowing) return@Thread
                        val host = cachedParseProxyUri(u)?.host?.trim().orEmpty()
                        if (host.isEmpty()) continue
                        val resolvedIp = try {
                            java.net.InetAddress.getByName(host).hostAddress?.trim().orEmpty()
                        } catch (_: Throwable) {
                            ""
                        }
                        if (resolvedIp.isNotEmpty() && RamerConfigEngine.isPublicRoutableIp(resolvedIp) && !RamerConfigEngine.isAnycastCdnIp(resolvedIp)) {
                            ipToUris.getOrPut(resolvedIp) { mutableListOf() }.add(u)
                        }
                    }
                    if (ipToUris.isNotEmpty() && !isFinishing && !isDestroyed) {
                        val ips = ipToUris.keys.take(15).toList()
                        var updated = false
                        for (ip in ips) {
                            if (isFinishing || isDestroyed || !dialog.isShowing || freeRepoModalBatchId != modalBatch) break
                            if (!RamerConfigEngine.isPublicRoutableIp(ip)) continue
                            var conn: javax.net.ssl.HttpsURLConnection? = null
                            try {
                                val encodedIp = java.net.URLEncoder.encode(ip, "UTF-8")
                                conn = (URL("https://api.country.is/$encodedIp").openConnection() as javax.net.ssl.HttpsURLConnection).apply {
                                    requestMethod = "GET"
                                    instanceFollowRedirects = false
                                    connectTimeout = 2500
                                    readTimeout = 2500
                                    setRequestProperty("Accept", "application/json")
                                }
                                if (conn.responseCode in 200..299) {
                                    val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                                    val obj = JSONObject(body)
                                    val cc = obj.optString("country", "").trim().uppercase(Locale.US)
                                    if (cc.length == 2 && cc != "XX" && cc != "T1") {
                                        ipToUris[ip]?.forEach { targetU ->
                                            if (freeRepoCountryCache[targetU] != cc) {
                                                freeRepoCountryCache[targetU] = cc
                                                updated = true
                                            }
                                        }
                                    }
                                }
                            } catch (_: Throwable) {
                            } finally {
                                try {
                                    conn?.disconnect()
                                } catch (_: Throwable) {
                                }
                            }
                        }
                        if (updated) {
                            runOnUiThread {
                                if (!isFinishing && !isDestroyed && dialog.isShowing && freeRepoModalBatchId >= modalBatch) {
                                    activeFreeServerSwitcherRefreshUi?.invoke()
                                }
                            }
                        }
                    }
                } catch (_: Throwable) {
                }
            }, "ramvpn-free-geoip-batch").start()
        }
        dialog.setOnDismissListener {
            freeRepoModalBatchId++
            activeFreeServerSwitcherRefreshUi = null
        }

        val maxListPx = minOf(dp(420), (resources.displayMetrics.heightPixels * 0.56f).toInt())
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                if (activeFreeRepoServers.size >= 5) maxListPx else LinearLayout.LayoutParams.WRAP_CONTENT
            )
            addView(listContainer)
        }
        rootCard.addView(scroll)
        renderServerRows()

        dialog.show()
        dialog.window?.let { w ->
            val widthPx = (resources.displayMetrics.widthPixels * 0.92f).toInt()
            w.setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    private fun refreshHomeLivePingDisplay() {
        if (!::homeLivePingBadge.isInitialized || connectionState != "connected") return
        homeLivePingBadge.visibility = View.VISIBLE
        when {
            homeLivePingInFlight -> {
                homeLivePingText.setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
                homeLivePingText.text = AppI18n.homeLivePingText(currentLang, "testing")
            }
            lastLivePingMs > 0L -> {
                val colorHex = when {
                    lastLivePingMs <= 350L -> if (isDayTheme) "#047857" else "#34D399"
                    lastLivePingMs <= 900L -> if (isDayTheme) "#B45309" else "#FBBF24"
                    else -> if (isDayTheme) "#DC2626" else "#F87171"
                }
                homeLivePingText.setTextColor(Color.parseColor(colorHex))
                homeLivePingText.text = AppI18n.homeLivePingText(currentLang, "ok", lastLivePingMs)
            }
            lastLivePingError -> {
                homeLivePingText.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
                homeLivePingText.text = AppI18n.homeLivePingText(currentLang, "error")
            }
            else -> {
                homeLivePingText.setTextColor(Color.parseColor(if (isDayTheme) "#0369A1" else "#38BDF8"))
                homeLivePingText.text = AppI18n.homeLivePingText(currentLang, "idle")
            }
        }
    }

    private fun runHomeLivePingTest(force: Boolean = false) {
        if (isFinishing || isDestroyed || connectionState != "connected") return
        if (homeLivePingInFlight && !force) return
        if (homeLivePingInFlight) return
        val attempt = connectAttemptId
        homeLivePingInFlight = true
        lastLivePingError = false
        refreshHomeLivePingDisplay()

        Thread({
            var ok = false
            var delayMs = -1L
            try {
                val resRaw = RamerNative.measureLivePing()
                val obj = JSONObject(resRaw)
                ok = obj.optBoolean("ok", false)
                delayMs = obj.optLong("delay_ms", -1L)
            } catch (_: Throwable) {
                ok = false
                delayMs = -1L
            }
            runOnUiThread {
                homeLivePingInFlight = false
                if (isFinishing || isDestroyed || connectionState != "connected" || attempt != connectAttemptId) {
                    return@runOnUiThread
                }
                if (ok && delayMs > 0L) {
                    lastLivePingMs = delayMs
                    lastLivePingError = false
                } else {
                    lastLivePingError = true
                }
                refreshHomeLivePingDisplay()
            }
        }, "ramvpn-home-live-ping").start()
    }

    private fun updateProtocolUI() {
        val normalizedProto = if (selectedProtocol == "warp") "aether" else selectedProtocol
        val list = listOf(
            "aether" to protoWarpBtn,
            "psiphon" to protoPsiphonBtn,
            "v2ray" to protoV2rayBtn,
            "tor" to protoTorBtn,
            "relay" to protoLegacyBtn,
            "dns" to protoDnsBtn,
            "firefox" to protoFirefoxBtn
        )
        list.forEach { (key, btn) ->
            val active = normalizedProto == key
            val activeBg = when (key) {
                "aether" -> R.drawable.bg_btn_tile_active_sky
                "v2ray" -> R.drawable.bg_btn_tile_active_indigo
                "relay" -> R.drawable.bg_btn_tile_active_amber
                "psiphon" -> R.drawable.bg_btn_tile_active_pink
                "firefox" -> R.drawable.bg_btn_tile_active_orange
                "tor" -> R.drawable.bg_btn_tile_active_purple
                else -> R.drawable.bg_btn_tile_active_teal
            }
            val activeTextHex = if (key == "relay") "#0F172A" else "#FFFFFF"
            val idleIconTint = when (key) {
                "aether" -> if (isDayTheme) "#0284C7" else "#38BDF8"
                "v2ray" -> if (isDayTheme) "#4338CA" else "#818CF8"
                "relay" -> if (isDayTheme) "#CA8A04" else "#FACC15"
                "psiphon" -> if (isDayTheme) "#DB2777" else "#EC4899"
                "firefox" -> if (isDayTheme) "#EA580C" else "#FB923C"
                "tor" -> if (isDayTheme) "#7C3AED" else "#C084FC"
                else -> if (isDayTheme) "#0D9488" else "#2DD4BF"
            }
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) activeBg else idleTileBgRes(),
                textColorHex = if (active) activeTextHex else idleTileTextHex(),
                iconColorHex = if (active) activeTextHex else idleIconTint
            )
        }

        headerSubtitleText.text = AppI18n.tr(
            currentLang,
            "Matin Zero · ${RamerConfigEngine.protocolTitle(selectedProtocol)}"
        )
        if (::homeBackdropView.isInitialized) {
            homeBackdropView.setDayTheme(isDayTheme)
            homeBackdropView.setProtocol(selectedProtocol)
        }
        if (::rootContainer.isInitialized) {
            AppI18n.applyToViewTree(rootContainer, currentLang)
        }
        if (::homeV2raySubCard.isInitialized) {
            homeV2raySubCard.visibility = if (normalizedProto == "v2ray" && savedV2raySubscriptions.isNotEmpty()) View.VISIBLE else View.GONE
        }

        val okColor = if (isDayTheme) "#059669" else "#34D399"
        val warnColor = if (isDayTheme) "#D97706" else "#FBBF24"
        val indigoAccentColor = if (isDayTheme) "#4338CA" else "#A5B4FC"
        val mintAccentColor = if (isDayTheme) "#047857" else "#6EE7B7"
        if (::homeQuickFlagImage.isInitialized) {
            when (selectedProtocol) {
                "psiphon" -> {
                    homeQuickFlagImage.visibility = View.VISIBLE
                    bindFlagToViews(psiphonRegion, homeQuickFlagImage, null)
                }
                "tor" -> {
                    homeQuickFlagImage.visibility = View.VISIBLE
                    bindFlagToViews(torExitCountry, homeQuickFlagImage, null)
                }
                "firefox" -> {
                    homeQuickFlagImage.visibility = View.VISIBLE
                    bindFlagToViews(firefoxRegion, homeQuickFlagImage, null)
                }
                "v2ray" -> {
                    val uri = proxyUriInput.text.toString().trim()
                    val parsed = if (activeFreeRepoId.isEmpty() && uri.isNotEmpty()) cachedParseProxyUri(uri) else null
                    val cc = if (parsed != null) {
                        RamerConfigEngine.extractCountryCodeFromUriOrTag(rawUri = uri, tag = parsed.tag, host = parsed.host)
                            .let { d -> if (d != "AUTO") d else quickPickerCountryCache[parsed.host.trim().lowercase(Locale.US)] ?: "AUTO" }
                    } else {
                        "AUTO"
                    }
                    if (cc != "AUTO") {
                        homeQuickFlagImage.visibility = View.VISIBLE
                        bindFlagToViews(cc, homeQuickFlagImage, null)
                    } else {
                        homeQuickFlagImage.visibility = View.GONE
                    }
                }
                "relay" -> {
                    val host = legacyHostInput.text.toString().trim()
                    val srvName = ikev2ServerNameInput.text.toString().trim().ifEmpty { host }
                    val cc = if (host.isNotEmpty()) {
                        RamerConfigEngine.extractCountryCodeFromUriOrTag(rawUri = "", tag = srvName, host = host)
                            .let { d -> if (d != "AUTO") d else quickPickerCountryCache[host.lowercase(Locale.US)] ?: "AUTO" }
                    } else {
                        "AUTO"
                    }
                    if (cc != "AUTO") {
                        homeQuickFlagImage.visibility = View.VISIBLE
                        bindFlagToViews(cc, homeQuickFlagImage, null)
                    } else {
                        homeQuickFlagImage.visibility = View.GONE
                    }
                }
                else -> homeQuickFlagImage.visibility = View.GONE
            }
        }
        when (selectedProtocol) {
            "v2ray" -> {
                val freeRepo = if (activeFreeRepoId.isNotEmpty()) {
                    RamerConfigEngine.FREE_V2RAY_REPOS.firstOrNull { it.id == activeFreeRepoId }
                } else {
                    null
                }
                if (freeRepo != null) {
                    val hasRemembered = getFreeRepoLastUri(freeRepo.id).isNotEmpty()
                    homeProtocolSummaryText.text = AppI18n.homeSummaryFreeRepo(currentLang, freeRepo.title, hasRemembered)
                    homeProtocolSummaryText.setTextColor(Color.parseColor(okColor))
                } else {
                    val uri = proxyUriInput.text.toString().trim()
                    val parsed = if (uri.isNotEmpty()) cachedParseProxyUri(uri) else null
                    if (parsed != null) {
                        val cleanTag = RamerConfigEngine.stripFlagEmojis(parsed.tag).ifEmpty { parsed.tag }
                        homeProtocolSummaryText.text = "$cleanTag (${parsed.scheme.uppercase(Locale.US)} · ${parsed.security})"
                        homeProtocolSummaryText.setTextColor(Color.parseColor(okColor))
                    } else {
                        homeProtocolSummaryText.text = AppI18n.homeSummaryNoV2ray(currentLang, savedV2rayUris.size, savedV2raySubscriptions.size)
                        homeProtocolSummaryText.setTextColor(Color.parseColor(warnColor))
                    }
                }
                btnHomeQuickAction.text = AppI18n.homeSummaryActionLabel(currentLang, "switch_server")
            }
            "psiphon" -> {
                val regionLabel = if (psiphonRegion == "auto") AppI18n.autoLabel(currentLang) else RamerConfigEngine.countryLocalizedName(psiphonRegion, currentLang).ifEmpty { psiphonRegion.uppercase(Locale.US) }
                val chainPrefix = if (switchPsiphonViaAether.isChecked && !chkPsiphonProxyEnabled.isChecked) "Aether ← Psiphon" else "Psiphon"
                homeProtocolSummaryText.text = "$chainPrefix · $regionLabel"
                homeProtocolSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#DB2777" else "#F472B6"))
                btnHomeQuickAction.text = AppI18n.homeSummaryActionLabel(currentLang, "switch_country")
            }
            "tor" -> {
                val ccText = if (torExitCountry == "auto") AppI18n.autoLabel(currentLang) else RamerConfigEngine.countryLocalizedName(torExitCountry, currentLang).ifEmpty { torExitCountry.uppercase(Locale.US) }
                val chainPrefix = if (switchTorViaAether.isChecked) "Aether ← Tor" else "Tor (${AppI18n.ipInfoDirect(currentLang)})"
                homeProtocolSummaryText.text = "$chainPrefix · $ccText"
                homeProtocolSummaryText.setTextColor(Color.parseColor(if (isDayTheme) "#6D28D9" else "#C4B5FD"))
                btnHomeQuickAction.text = AppI18n.homeSummaryActionLabel(currentLang, "switch_country")
            }
            "firefox" -> {
                val ccText = if (firefoxRegion == "auto") AppI18n.autoLabel(currentLang) else RamerConfigEngine.countryLocalizedName(firefoxRegion, currentLang).ifEmpty { firefoxRegion.uppercase(Locale.US) }
                val hasTok = firefoxAccessToken.trim().isNotEmpty() ||
                    firefoxRefreshToken.trim().isNotEmpty() ||
                    firefoxProxyPassJwt.trim().isNotEmpty()
                homeProtocolSummaryText.text = if (hasTok) "Firefox VPN · $ccText" else AppI18n.homeSummaryFirefoxNoToken(currentLang, ccText)
                homeProtocolSummaryText.setTextColor(Color.parseColor(if (hasTok) indigoAccentColor else warnColor))
                btnHomeQuickAction.text = AppI18n.homeSummaryActionLabel(currentLang, "switch_country")
            }
            "relay" -> {
                val host = legacyHostInput.text.toString().trim()
                val port = legacyPortInput.text.toString().trim().ifEmpty { "4500" }
                val user = legacyUserInput.text.toString().trim()
                val srvName = ikev2ServerNameInput.text.toString().trim().ifEmpty { host }
                if (host.isNotEmpty() && user.isNotEmpty()) {
                    val cleanName = RamerConfigEngine.stripFlagEmojis(srvName).ifEmpty { srvName }
                    homeProtocolSummaryText.text = "IKEv2: $cleanName ($host:$port)"
                    homeProtocolSummaryText.setTextColor(Color.parseColor(okColor))
                } else {
                    homeProtocolSummaryText.text = AppI18n.homeSummaryNoIkev2(currentLang, savedIkev2Servers.size)
                    homeProtocolSummaryText.setTextColor(Color.parseColor(warnColor))
                }
                btnHomeQuickAction.text = AppI18n.homeSummaryActionLabel(currentLang, "switch_server")
            }
            "dns" -> {
                val dom = tunnelDomainInput.text.toString().trim()
                val engLabel = dnsEngine.uppercase(Locale.US)
                homeProtocolSummaryText.text = AppI18n.homeSummaryDns(currentLang, engLabel, dom, resolversList.size)
                homeProtocolSummaryText.setTextColor(Color.parseColor(if (dom.isNotEmpty()) mintAccentColor else warnColor))
                btnHomeQuickAction.text = AppI18n.homeSummaryActionLabel(currentLang, "setup_dns")
            }
            else -> {
                val customOn = ::switchWarpCustomOverride.isInitialized && switchWarpCustomOverride.isChecked
                val customEp = if (customOn) {
                    RamerConfigEngine.formatAetherCustomEndpoint(
                        warpIpInput.text.toString().trim(),
                        warpPortInput.text.toString().trim().toIntOrNull()?.takeIf { it in 1..65535 }
                    )
                } else {
                    ""
                }
                val customSni = if (customOn) aetherMasqueSniValue() else ""
                val epLabel = if (customOn && (customEp.isNotEmpty() || customSni.isNotEmpty())) {
                    listOfNotNull(
                        customEp.takeIf { it.isNotEmpty() },
                        customSni.takeIf { it.isNotEmpty() }?.let { "SNI: $it" }
                    ).joinToString(" · ")
                } else {
                    ""
                }
                homeProtocolSummaryText.text = AppI18n.homeSummaryAether(currentLang, epLabel, savedWarpEndpoint)
                homeProtocolSummaryText.setTextColor(
                    Color.parseColor(if (epLabel.isNotEmpty() || savedWarpEndpoint.isNotEmpty()) okColor else idleTileTextHex())
                )
                btnHomeQuickAction.text = AppI18n.homeSummaryActionLabel(currentLang, "manage_aether")
            }
        }

        if (connectionState == "disconnected") {
            renderHeroState()
        } else {
            updateHomeFreeServerSwitchVisibility()
        }
    }

    private fun updateWarpCustomOverrideUI() {
        if (!::switchWarpCustomOverride.isInitialized) return
        val enabled = switchWarpCustomOverride.isChecked
        warpCustomOverrideSection.alpha = if (enabled) 1f else 0.45f
        warpIpInput.isEnabled = enabled
        warpIpInput.isFocusable = enabled
        warpIpInput.isFocusableInTouchMode = enabled
        warpPortInput.isEnabled = enabled
        warpPortInput.isFocusable = enabled
        warpPortInput.isFocusableInTouchMode = enabled
        aetherMasqueSniInput.isEnabled = enabled
        aetherMasqueSniInput.isFocusable = enabled
        aetherMasqueSniInput.isFocusableInTouchMode = enabled
    }

    private fun updatePsiphonProxyUI() {
        if (!::chkPsiphonProxyEnabled.isInitialized) return
        val proxyOn = chkPsiphonProxyEnabled.isChecked
        val customMode = proxyOn && radioPsiphonProxyCustom.isChecked
        val authOn = customMode && chkPsiphonProxyAuth.isChecked
        if (::btnTogglePsiphonProxy.isInitialized) {
            btnTogglePsiphonProxy.text = AppI18n.psiphonProxyBtnLabel(currentLang, psiphonProxySectionOpen, proxyOn)
        }

        radioPsiphonProxySystem.isEnabled = proxyOn
        radioPsiphonProxyCustom.isEnabled = proxyOn
        radioGroupPsiphonProxyMode.alpha = if (proxyOn) 1f else 0.45f

        psiphonProxyCustomSection.alpha = if (customMode) 1f else 0.45f
        psiphonProxyHostInput.isEnabled = customMode
        psiphonProxyHostInput.isFocusable = customMode
        psiphonProxyHostInput.isFocusableInTouchMode = customMode
        psiphonProxyPortInput.isEnabled = customMode
        psiphonProxyPortInput.isFocusable = customMode
        psiphonProxyPortInput.isFocusableInTouchMode = customMode
        chkPsiphonProxyAuth.isEnabled = customMode

        psiphonProxyAuthSection.alpha = if (authOn) 1f else 0.45f
        psiphonProxyUserInput.isEnabled = authOn
        psiphonProxyUserInput.isFocusable = authOn
        psiphonProxyUserInput.isFocusableInTouchMode = authOn
        psiphonProxyPassInput.isEnabled = authOn
        psiphonProxyPassInput.isFocusable = authOn
        psiphonProxyPassInput.isFocusableInTouchMode = authOn
        psiphonProxyDomainInput.isEnabled = authOn
        psiphonProxyDomainInput.isFocusable = authOn
        psiphonProxyDomainInput.isFocusableInTouchMode = authOn
    }

    private fun updatePsiphonUI() {
        updatePsiphonProxyUI()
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
                bgRes = if (active) R.drawable.bg_btn_tile_active_pink else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }
        psiphonTurboSection.visibility = if (psiphonMode == "turbo-steady") View.VISIBLE else View.GONE
        psiphonDirectSection.visibility = if (psiphonMode == "direct") View.VISIBLE else View.GONE
        psiphonCdnSection.visibility = if (psiphonMode == "cdn-fronting") View.VISIBLE else View.GONE
        updatePickerValueLabels()
        psiphonSummaryText.text = AppI18n.psiphonSummaryText(
            lang = currentLang,
            mode = psiphonMode,
            regionCode = psiphonRegion,
            regionName = RamerConfigEngine.countryLocalizedName(psiphonRegion, currentLang),
            proxyOn = chkPsiphonProxyEnabled.isChecked,
            proxyMode = psiphonProxyModeValue(),
            proxyHost = psiphonProxyHostInput.text.toString().trim(),
            proxyPort = psiphonProxyPortInput.text.toString().trim(),
            viaAether = switchPsiphonViaAether.isChecked,
            beastMode = switchPsiphonBeastMode.isChecked,
            deepScan = switchPsiphonDeepScan.isChecked,
            turboProto = psiphonTurboProto,
            directProto = psiphonDirectProto,
            cdnProvider = psiphonCdnProvider,
            cdnProto = psiphonCdnProto,
            beastWorkers = psiphonBeastWorkers
        )
        updatePsiphonBeastWorkersUI()
    }

    private fun updatePsiphonBeastWorkersUI() {
        if (!::panelPsiphonBeastWorkers.isInitialized) return
        val w = psiphonBeastWorkers.coerceIn(20, 150)
        panelPsiphonBeastWorkers.visibility = if (switchPsiphonBeastMode.isChecked) View.VISIBLE else View.GONE
        tvPsiphonBeastModeTitle.text = AppI18n.psiphonBeastModeTitle(currentLang)
        tvPsiphonBeastModeDesc.text = AppI18n.psiphonBeastModeDesc(currentLang, w)
        tvPsiphonBeastWorkersLabel.text = AppI18n.psiphonBeastWorkersLabel(currentLang)
        tvPsiphonBeastWorkersValue.text = w.toString()
        val isHot = w >= 100
        tvPsiphonBeastWorkersValue.setTextColor(
            Color.parseColor(if (isHot) (if (isDayTheme) "#DC2626" else "#F87171") else (if (isDayTheme) "#DB2777" else "#F472B6"))
        )
        tvPsiphonBeastWorkersWarn.text = AppI18n.psiphonBeastWorkersWarn(currentLang)
        tvPsiphonBeastWorkersWarn.visibility = if (isHot) View.VISIBLE else View.GONE
    }

    private fun updateRegimeUI() {
        val allowed = RamerConfigEngine.allowedRegimesForProtocol(selectedProtocol)
        regimeAutoBtn.text = when (selectedProtocol) {
            "v2ray", "relay" -> "خودکار (Auto)"
            "psiphon" -> "خودکار هوشمند (Auto)"
            else -> "خودکار مستقیم (Auto)"
        }
        val btns = listOf(
            "direct" to regimeDirectBtn,
            "auto" to regimeAutoBtn,
            "flow-rotate" to regimeFlowRotateBtn,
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
                val protoActiveBg = when (selectedProtocol) {
                    "aether", "warp" -> R.drawable.bg_btn_tile_active_sky
                    "v2ray" -> R.drawable.bg_btn_tile_active_indigo
                    "relay", "ikev2" -> R.drawable.bg_btn_tile_active_amber
                    "psiphon" -> R.drawable.bg_btn_tile_active_pink
                    "firefox" -> R.drawable.bg_btn_tile_active_orange
                    "tor" -> R.drawable.bg_btn_tile_active_purple
                    else -> R.drawable.bg_btn_tile_active_teal
                }
                val activeTextHex = if (selectedProtocol == "relay" || selectedProtocol == "ikev2") "#0F172A" else "#FFFFFF"
                applyLayeredTileStyle(
                    btn = btn,
                    bgRes = if (active) protoActiveBg else idleTileBgRes(),
                    textColorHex = if (active) activeTextHex else idleTileTextHex()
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
                else -> "Aether اختلال ۱۸ و ۱۹ دی: حداکثر استتار و تحمل اختلال با چندپورته شدن ترافیک و تعویض سریع مسیر."
            }
            "dns" -> "در پروتکل تونل DNS فقط حالت مستقیم (Direct) فعال است تا در زمان قطعی بدون وابستگی به شبکه‌های دیگر کار کند."
            "tor" -> if (switchTorViaAether.isChecked) {
                "Aether ← Tor: ابتدا تونل رمزنگاری‌شده Aether برقرار می‌شود، سپس شبکه Tor از داخل آن متصل می‌گردد (رایگان، بدون نیاز به کلید)."
            } else {
                "Tor مستقیم: اتصال بدون واسطه به شبکه Tor (در صورت اختلال اپراتور، گزینه «اتصال از طریق Aether» را روشن کنید)."
            }
            "psiphon" -> when (currentRegime) {
                "auto" -> "Psiphon خودکار هوشمند (Auto): رقابت همزمان پروتکل‌ها و سرورهای Psiphon در یک پاس سریع بدون معطلی کشوربه‌کشور."
                "hyper" -> "Psiphon هایپر پرسرعت (Hyper-Flow): تقطیع سبک ۱۲-۲۲ بایتی ضدتراتل + بافر ۶۴KB بدون افت سرعت."
                "normal" -> "Psiphon فیلترینگ عادی: DoH ضد مسموم‌سازی + تقطیع رکورد TLS."
                "severe" -> "Psiphon اختلال شدید: اسکن خودکار Fastly/Akamai/CloudFront + تقطیع پیشرفته رکورد TLS."
                else -> "Psiphon اختلال ۱۸ و ۱۹ دی: تقطیع هوشمند متعادل (8-16B و ارتقا به 4-9B در تلاش مجدد) + رقابت همزمان ۴ مسیر CDN."
            }
            "relay" -> when (currentRegime) {
                "auto" -> "خودکار IKEv2 (Auto): انتخاب هوشمند مسیر مستقیم یا Aether + بهینه‌سازی خودکار تقطیع SKF و پورت‌های ۴۵۰۰/۵۰۰ متناسب با کیفیت شبکه."
                "flow-rotate" -> "چرخشی ضدتراتل IKEv2: جلوگیری از افت سرعت ۲۰-۳۰ دقیقه‌ای اپراتور با تازه‌سازی بدون قطعی سشن (پورت مبدأ و کلیدهای جدید هر ۱۲ دقیقه) + بازیابی فوری هنگام افت سرعت یا جهش پینگ (چرخش ۴۵۰۰↔۵۰۰)."
                "standard" -> "عادی / مستقیم: اتصال استاندارد IKEv2 EAP با تنظیمات پایه بدون تقطیع اضافه."
                "normal" -> "DPI عادی: تست و تطبیق بسته‌های IKEv2 با تقطیع متعادل در صورت وجود اختلال."
                "severe" -> "اختلال شدید: تقطیع SKF قوی‌تر + چرخش پورت و مسیر Aether برای عبور از DPI سنگین."
                else -> "اختلال ۱۸ و ۱۹ دی: حداکثر تقطیع بسته‌های IKEv2 و چندمسیره‌سازی روی Aether."
            }
            else -> when (currentRegime) {
                "auto" -> "خودکار V2Ray (Auto): ابتدا مسیر اصلی بدون دستکاری بررسی و در صورت فیلترینگ، بهترین حالت Fragment یا عبور از DPI خودکار انتخاب می‌شود."
                "standard" -> "عادی / مستقیم: کانفیگ‌ها بدون دستکاری و بدون تقطیع اجرا می‌شوند."
                "normal" -> "DPI عادی: پکت گمراه‌کننده + تقطیع ملایم در صورت نیاز."
                "severe" -> "اختلال شدید: تست ترکیبی پورت‌ها و Fragment برای عبور از DPI سنگین."
                else -> "اختلال ۱۸ و ۱۹ دی: بیشترین تنوع پورت + تقطیع نرم ضدتوقف برای اتصال پایدار."
            }
        }
        if (connectionState == "disconnected") {
            statsSubText.text = AppI18n.localizeTransportStatus(
                currentLang,
                RamerConfigEngine.regimeTitleForProtocol(selectedProtocol, currentRegime)
            )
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

    private fun updateIranBypassBadgeUI() {
        if (!::iranBypassBadgeText.isInitialized) return
        val enabled = chkDomesticSplit.isChecked
        iranBypassBadgeText.text = AppI18n.iranBypassBadge(currentLang, enabled)
        iranBypassBadgeText.setTextColor(
            Color.parseColor(
                when {
                    enabled && isDayTheme -> "#047857"
                    enabled -> "#34D399"
                    isDayTheme -> "#D97706"
                    else -> "#FBBF24"
                }
            )
        )
    }

    private fun updateSplitTunnelUI() {
        if (!::splitModeAllBtn.isInitialized) return
        val modeBtns = listOf(
            "all" to splitModeAllBtn,
            "include" to splitModeIncludeBtn,
            "exclude" to splitModeExcludeBtn
        )
        modeBtns.forEach { (modeKey, btn) ->
            val active = splitTunnelMode == modeKey
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_btn_tile_active_teal else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }
        val count = splitTunnelPackages.size
        btnSelectSplitApps.visibility = if (splitTunnelMode == "include" || splitTunnelMode == "exclude") View.VISIBLE else View.GONE
        btnSelectSplitApps.text = AppI18n.splitTunnelSelectAppsBtn(currentLang)
        splitAppsSummaryText.text = AppI18n.splitTunnelSummary(
            lang = currentLang,
            mode = splitTunnelMode,
            count = count,
            domesticSplit = chkDomesticSplit.isChecked,
            countText = toPersianDigits(count)
        )
    }

    private data class InstalledAppEntry(
        val pkg: String,
        val label: String,
        val isSystem: Boolean,
        val icon: Drawable?
    )

    private fun showSplitTunnelAppsPickerDialog(targetModeOverride: String? = null) {
        if (isFinishing || isDestroyed) return
        val effectiveMode = targetModeOverride ?: if (splitTunnelMode == "all") "include" else splitTunnelMode
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val workingSelected = LinkedHashSet<String>(splitTunnelPackages)
        var showSystemApps = false
        var allApps: List<InstalledAppEntry> = emptyList()
        var loading = true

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
            ).apply { bottomMargin = dp(4) }
        }
        val titleTv = TextView(this).apply {
            text = if (effectiveMode == "exclude") {
                "برنامه‌هایی که از فیلترشکن عبور نکنند"
            } else {
                "برنامه‌هایی که فقط از فیلترشکن عبور کنند"
            }
            textSize = 14.5f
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
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36))
            setPadding(0, 0, 0, 0)
        }
        headerRow.addView(titleTv)
        headerRow.addView(closeBtn)
        rootCard.addView(headerRow)

        val countTv = TextView(this).apply {
            textSize = 11.5f
            setTextColor(Color.parseColor(if (isDayTheme) "#0284C7" else "#38BDF8"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        rootCard.addView(countTv)

        val searchEt = EditText(this).apply {
            hint = "جستجوی نام برنامه یا پکیج..."
            textSize = 12.5f
            isSingleLine = true
            setBackgroundResource(if (isDayTheme) R.drawable.bg_input_day else R.drawable.bg_input)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
            setHintTextColor(Color.parseColor("#64748B"))
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(42)
            ).apply { bottomMargin = dp(8) }
        }
        rootCard.addView(searchEt)

        val filterBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        val chkSystem = CheckBox(this).apply {
            text = "نمایش برنامه‌های سیستمی"
            textSize = 11.5f
            isChecked = false
            setTextColor(Color.parseColor(if (isDayTheme) "#334155" else "#CBD5E1"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnClearAll = Button(this).apply {
            text = "پاک کردن انتخاب‌ها"
            textSize = 11f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
            setPadding(dp(10), 0, dp(10), 0)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(32))
        }
        filterBar.addView(chkSystem)
        filterBar.addView(btnClearAll)
        rootCard.addView(filterBar)

        val listContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        val maxListPx = minOf(dp(340), (resources.displayMetrics.heightPixels * 0.48f).toInt())
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                maxListPx
            )
            addView(listContainer)
        }
        rootCard.addView(scroll)

        val footerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(12) }
        }
        val btnCancel = Button(this).apply {
            text = "انصراف"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#CBD5E1"))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(6) }
        }
        val btnConfirm = Button(this).apply {
            text = "تأیید و ذخیره"
            textSize = 12.5f
            isAllCaps = false
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_tile_active_teal)
            setTextColor(Color.parseColor("#FFFFFF"))
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1.35f).apply { marginStart = dp(6) }
        }
        footerRow.addView(btnCancel)
        footerRow.addView(btnConfirm)
        rootCard.addView(footerRow)

        val dialog = AlertDialog.Builder(this).setView(rootCard).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)

        fun updateCounter() {
            countTv.text = "تعداد انتخاب‌شده: ${toPersianDigits(workingSelected.size)} برنامه"
        }

        fun renderApps() {
            updateCounter()
            listContainer.removeAllViews()
            if (loading) {
                val loadTv = TextView(this).apply {
                    text = "در حال دریافت لیست برنامه‌های نصب‌شده..."
                    textSize = 12.5f
                    gravity = Gravity.CENTER
                    setTextColor(Color.parseColor("#64748B"))
                    setPadding(dp(12), dp(28), dp(12), dp(28))
                }
                listContainer.addView(loadTv)
                return
            }
            val q = searchEt.text.toString().trim().lowercase(Locale.US)
            val filtered = allApps.filter { app ->
                (showSystemApps || !app.isSystem || app.pkg in workingSelected) &&
                    (q.isEmpty() || app.label.lowercase(Locale.US).contains(q) || app.pkg.lowercase(Locale.US).contains(q))
            }
            if (filtered.isEmpty()) {
                val emptyTv = TextView(this).apply {
                    text = "برنامه‌ای با این مشخصات یافت نشد."
                    textSize = 12.5f
                    gravity = Gravity.CENTER
                    setTextColor(Color.parseColor("#64748B"))
                    setPadding(dp(12), dp(24), dp(12), dp(24))
                }
                listContainer.addView(emptyTv)
                return
            }
            filtered.forEach { app ->
                val isCheckedNow = app.pkg in workingSelected
                val itemRow = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    isClickable = true
                    isFocusable = true
                    setBackgroundResource(
                        when {
                            isCheckedNow && isDayTheme -> R.drawable.bg_picker_item_active_day
                            isCheckedNow -> R.drawable.bg_picker_item_active
                            isDayTheme -> R.drawable.bg_picker_item_day
                            else -> R.drawable.bg_picker_item
                        }
                    )
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(6) }
                }
                val iconIv = ImageView(this).apply {
                    if (app.icon != null) setImageDrawable(app.icon)
                    layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { marginEnd = dp(10) }
                }
                val textCol = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                val nameTv = TextView(this).apply {
                    text = app.label
                    textSize = 12.5f
                    setTypeface(typeface, if (isCheckedNow) android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL)
                    setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
                    maxLines = 1
                }
                val pkgTv = TextView(this).apply {
                    text = app.pkg
                    textSize = 10f
                    setTextColor(Color.parseColor("#64748B"))
                    maxLines = 1
                }
                textCol.addView(nameTv)
                textCol.addView(pkgTv)
                val checkTv = TextView(this).apply {
                    text = if (isCheckedNow) "✓" else ""
                    textSize = 14f
                    setTypeface(typeface, android.graphics.Typeface.BOLD)
                    setTextColor(Color.parseColor(if (isDayTheme) "#047857" else "#34D399"))
                    layoutParams = LinearLayout.LayoutParams(dp(24), LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                        marginStart = dp(8)
                    }
                    gravity = Gravity.CENTER
                }
                itemRow.addView(iconIv)
                itemRow.addView(textCol)
                itemRow.addView(checkTv)

                itemRow.setOnClickListener {
                    val nowSelected = if (app.pkg in workingSelected) {
                        workingSelected.remove(app.pkg)
                        false
                    } else {
                        workingSelected.add(app.pkg)
                        true
                    }
                    itemRow.setBackgroundResource(
                        when {
                            nowSelected && isDayTheme -> R.drawable.bg_picker_item_active_day
                            nowSelected -> R.drawable.bg_picker_item_active
                            isDayTheme -> R.drawable.bg_picker_item_day
                            else -> R.drawable.bg_picker_item
                        }
                    )
                    checkTv.text = if (nowSelected) "✓" else ""
                    nameTv.setTypeface(null, if (nowSelected) android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL)
                    updateCounter()
                }
                listContainer.addView(itemRow)
            }
        }

        searchEt.addTextChangedListener(simpleWatcher { renderApps() })
        chkSystem.setOnCheckedChangeListener { _, checked ->
            showSystemApps = checked
            renderApps()
        }
        btnClearAll.setOnClickListener {
            workingSelected.clear()
            renderApps()
        }
        closeBtn.setOnClickListener { dialog.dismiss() }
        btnCancel.setOnClickListener { dialog.dismiss() }
        btnConfirm.setOnClickListener {
            if (effectiveMode == "include" && workingSelected.isEmpty()) {
                showInAppBanner("در حالت «فقط انتخابی‌ها» حداقل یک برنامه را انتخاب کنید.", isError = true)
                return@setOnClickListener
            }
            val changed = splitTunnelMode != effectiveMode || splitTunnelPackages != workingSelected
            dialog.dismiss()
            if (!changed) {
                updateSplitTunnelUI()
                return@setOnClickListener
            }
            confirmApplyWhileConnected(
                detail = "برای اعمال لیست برنامه‌های تونل‌شده باید اتصال فعلی دوباره برقرار شود.",
                onConfirmApply = {
                    splitTunnelMode = effectiveMode
                    splitTunnelPackages.clear()
                    splitTunnelPackages.addAll(workingSelected)
                    saveSelectionPrefs()
                    updateSplitTunnelUI()
                }
            )
        }

        renderApps()
        dialog.show()
        dialog.window?.let { w ->
            val widthPx = (resources.displayMetrics.widthPixels * 0.94f).toInt()
            w.setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
        }

        Thread({
            val pm = packageManager
            val installed = try {
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
            } catch (_: Throwable) {
                emptyList()
            }
            val loaded = installed
                .filter { it.packageName != packageName }
                .mapNotNull { info ->
                    try {
                        val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                            (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                        val label = pm.getApplicationLabel(info)?.toString()?.trim().orEmpty().ifEmpty { info.packageName }
                        val icon = try {
                            pm.getApplicationIcon(info)
                        } catch (_: Throwable) {
                            null
                        }
                        InstalledAppEntry(
                            pkg = info.packageName,
                            label = label,
                            isSystem = isSys,
                            icon = icon
                        )
                    } catch (_: Throwable) {
                        null
                    }
                }
                .sortedWith(compareBy<InstalledAppEntry> { it.pkg !in workingSelected }.thenBy { it.label.lowercase(Locale.US) })
            runOnUiThread {
                if (!dialog.isShowing || isFinishing || isDestroyed) return@runOnUiThread
                allApps = loaded
                loading = false
                renderApps()
            }
        }, "ramvpn-load-apps").start()
    }

    private fun idleTileBgRes(): Int = if (isDayTheme) R.drawable.bg_btn_tile_idle_day else R.drawable.bg_btn_tile_idle

    private fun idleTileTextHex(): String = if (isDayTheme) "#1E293B" else "#CBD5E1"

    private fun navIdleBgRes(): Int = if (isDayTheme) R.drawable.bg_nav_idle_day else R.drawable.bg_nav_idle

    private fun navIdleTextHex(): String = if (isDayTheme) "#334155" else "#94A3B8"

    private fun navActiveBgRes(): Int = if (isDayTheme) R.drawable.bg_nav_active_day else R.drawable.bg_nav_active

    private fun navActiveColorHex(): String = if (isDayTheme) "#0284C7" else "#FFFFFF"

    private fun resolveFlagDrawableRes(rawCode: String): Int {
        val resName = RamerConfigEngine.flagDrawableName(rawCode)
        return resources.getIdentifier(resName, "drawable", packageName)
    }

    private fun bindFlagToViews(rawCode: String, imageView: ImageView?, fallbackTextView: TextView?) {
        val code = rawCode.trim().uppercase(Locale.US)
        val resId = resolveFlagDrawableRes(code)
        if (imageView != null) {
            imageView.setImageResource(if (resId != 0) resId else R.drawable.ic_flag_globe)
            imageView.visibility = View.VISIBLE
            fallbackTextView?.visibility = View.GONE
        } else if (fallbackTextView != null) {
            fallbackTextView.visibility = View.GONE
        }
    }

    private data class QuickServerFlagSlot(
        val view: View,
        val cleanTitle: String,
        val detectedCode: String,
        val flagImage: ImageView? = null,
        val flagFallbackText: TextView? = null
    )

    private fun buildQuickServerFlagSlot(
        rawTitle: String,
        rawUri: String,
        host: String,
        extraCachedCode: String,
        dp: (Int) -> Int
    ): QuickServerFlagSlot {
        val fragment = rawUri.substringAfter('#', "")
        val hasEmbeddedFlagEmoji = RamerConfigEngine.extractFlagEmojiFromText(rawTitle).isNotEmpty() ||
            RamerConfigEngine.extractFlagEmojiFromText(fragment).isNotEmpty()
        val cleanTitle = if (hasEmbeddedFlagEmoji) {
            RamerConfigEngine.stripFlagEmojis(rawTitle).ifEmpty { rawTitle }
        } else {
            rawTitle
        }

        val hostKey = host.trim().lowercase(Locale.US)
        val detected = RamerConfigEngine.extractCountryCodeFromUriOrTag(
            rawUri = rawUri,
            tag = rawTitle,
            host = host
        ).let { cc ->
            when {
                cc != "AUTO" -> cc
                extraCachedCode.length == 2 -> extraCachedCode.uppercase(Locale.US)
                hostKey.isNotEmpty() -> quickPickerCountryCache[hostKey] ?: "AUTO"
                else -> "AUTO"
            }
        }

        // Always render TossFace vector drawable (ic_flag_*.xml), never raw OS emoji glyphs.
        val flagSizeDp = if (hasEmbeddedFlagEmoji) 32 else 28
        val slotWrap = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply {
                marginEnd = dp(10)
            }
        }
        val flagIv = ImageView(this).apply {
            scaleType = ImageView.ScaleType.FIT_CENTER
            layoutParams = FrameLayout.LayoutParams(dp(flagSizeDp), dp(flagSizeDp), Gravity.CENTER)
        }
        val flagTv = TextView(this).apply {
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(0, 0)
        }
        slotWrap.addView(flagIv)
        slotWrap.addView(flagTv)
        bindFlagToViews(detected, flagIv, flagTv)
        return QuickServerFlagSlot(
            view = slotWrap,
            cleanTitle = cleanTitle,
            detectedCode = detected,
            flagImage = flagIv,
            flagFallbackText = flagTv
        )
    }

    private fun probeQuickPickerMissingCountries(
        hosts: List<String>,
        dialog: android.app.AlertDialog,
        flagViewsByHost: Map<String, MutableList<Pair<ImageView, TextView>>>
    ) {
        val candidates = hosts
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinctBy { it.lowercase(Locale.US) }
            .take(18)
        if (candidates.isEmpty()) return
        Thread({
            val ipToHostKeys = LinkedHashMap<String, MutableList<String>>()
            for (h in candidates) {
                if (isFinishing || isDestroyed || !dialog.isShowing) return@Thread
                val hk = h.lowercase(Locale.US)
                val cached = quickPickerCountryCache[hk]
                if (cached != null && cached.length == 2) {
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed && dialog.isShowing) {
                            flagViewsByHost[hk]?.forEach { (iv, tv) -> bindFlagToViews(cached, iv, tv) }
                        }
                    }
                    continue
                }
                val resolvedIp = try {
                    java.net.InetAddress.getByName(h).hostAddress?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                if (resolvedIp.isNotEmpty() &&
                    RamerConfigEngine.isPublicRoutableIp(resolvedIp) &&
                    !RamerConfigEngine.isAnycastCdnIp(resolvedIp)
                ) {
                    ipToHostKeys.getOrPut(resolvedIp) { mutableListOf() }.add(hk)
                }
            }
            for ((ip, hostKeys) in ipToHostKeys) {
                if (isFinishing || isDestroyed || !dialog.isShowing) break
                var conn: javax.net.ssl.HttpsURLConnection? = null
                try {
                    val encodedIp = java.net.URLEncoder.encode(ip, "UTF-8")
                    conn = (URL("https://api.country.is/$encodedIp").openConnection() as javax.net.ssl.HttpsURLConnection).apply {
                        requestMethod = "GET"
                        instanceFollowRedirects = false
                        connectTimeout = 2800
                        readTimeout = 2800
                        setRequestProperty("Accept", "application/json")
                    }
                    if (conn.responseCode in 200..299) {
                        val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                        val cc = JSONObject(body).optString("country", "").trim().uppercase(Locale.US)
                        if (cc.length == 2 && cc != "XX" && cc != "T1") {
                            hostKeys.forEach { hk -> quickPickerCountryCache[hk] = cc }
                            runOnUiThread {
                                if (!isFinishing && !isDestroyed && dialog.isShowing) {
                                    hostKeys.forEach { hk ->
                                        flagViewsByHost[hk]?.forEach { (iv, tv) -> bindFlagToViews(cc, iv, tv) }
                                    }
                                }
                            }
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    try {
                        conn?.disconnect()
                    } catch (_: Throwable) {
                    }
                }
            }
        }, "ramer-quick-picker-geo").start()
    }

    private fun setupBottomDockLiquidGlass() {
        val radiusPx = 33f * resources.displayMetrics.density
        val capsuleOutline = object : ViewOutlineProvider() {
            override fun getOutline(view: View, outline: Outline) {
                outline.setRoundRect(0, 0, view.width, view.height, radiusPx)
            }
        }
        bottomDockGlassShell.outlineProvider = capsuleOutline
        bottomDockGlassShell.clipToOutline = true
        bottomDockBlurBackdrop.outlineProvider = capsuleOutline
        bottomDockBlurBackdrop.clipToOutline = true

        // Subtle saturation lift so colors scrolling underneath (emerald/blue/purple/red cards)
        // glow unmistakably through the frosted Liquid Glass lens.
        val satMatrix = ColorMatrix().apply { setSaturation(1.42f) }
        bottomDockBlurBackdrop.colorFilter = ColorMatrixColorFilter(satMatrix)

        // Direct API 23+ scroll listener fires immediately on every scroll tick (including fling).
        mainWorkspaceScroll.setOnScrollChangeListener { _, _, scrollY, _, oldScrollY ->
            if (isUpdatingDockBlur) return@setOnScrollChangeListener
            if (scrollY != oldScrollY || scrollY != lastDockBlurScrollY) {
                lastDockBlurScrollY = scrollY
                scheduleBottomDockBlurUpdate()
            }
        }
        mainWorkspaceScroll.viewTreeObserver.addOnScrollChangedListener {
            if (isUpdatingDockBlur) return@addOnScrollChangedListener
            val curY = mainWorkspaceScroll.scrollY
            if (curY != lastDockBlurScrollY) {
                lastDockBlurScrollY = curY
                scheduleBottomDockBlurUpdate()
            }
        }
        mainWorkspaceScroll.getChildAt(0)?.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            scheduleBottomDockBlurUpdate()
        }
        mainWorkspaceScroll.addOnLayoutChangeListener { _, l, t, r, b, ol, ot, or, ob ->
            if ((r - l) != (or - ol) || (b - t) != (ob - ot)) {
                scheduleBottomDockBlurUpdate()
            }
        }
        bottomDockGlassShell.addOnLayoutChangeListener { _, l, t, r, b, ol, ot, or, ob ->
            if ((r - l) != (or - ol) || (b - t) != (ob - ot)) {
                scheduleBottomDockBlurUpdate()
            }
        }
        scheduleBottomDockBlurUpdate()
    }

    private fun scheduleBottomDockBlurUpdate() {
        if (isFinishing || isDestroyed || !::bottomDockGlassShell.isInitialized) return
        dockBlurTailRunnable?.let {
            uiHandler.removeCallbacks(it)
            dockBlurTailRunnable = null
        }
        if (dockBlurScheduled) return
        dockBlurScheduled = true
        // VSync-coalesced single update per frame (60fps smooth while scrolling/flinging).
        bottomDockGlassShell.postOnAnimation {
            dockBlurScheduled = false
            lastDockBlurAtMs = SystemClock.uptimeMillis()
            updateBottomDockLiquidBackdrop()
        }
    }

    private fun updateBottomDockLiquidBackdrop() {
        if (isUpdatingDockBlur || isFinishing || isDestroyed) return
        if (!::workspaceFrame.isInitialized || !::mainWorkspaceScroll.isInitialized || !::bottomDockGlassShell.isInitialized) return
        val dockW = bottomDockGlassShell.width
        val dockH = bottomDockGlassShell.height
        val content = mainWorkspaceScroll.getChildAt(0) ?: return
        if (dockW <= 0 || dockH <= 0 || mainWorkspaceScroll.width <= 0 || mainWorkspaceScroll.height <= 0) return

        // Downsampled backdrop computes in <0.5ms for silky 60fps real-time refraction.
        val scale = 0.16f
        val bmpW = (dockW * scale).toInt().coerceIn(36, 220)
        val bmpH = (dockH * scale).toInt().coerceIn(14, 56)

        var bmp = dockBlurBitmap
        if (bmp == null || bmp.isRecycled || bmp.width != bmpW || bmp.height != bmpH) {
            try {
                bmp?.recycle()
            } catch (_: Throwable) {
            }
            bmp = Bitmap.createBitmap(bmpW, bmpH, Bitmap.Config.ARGB_8888)
            dockBlurBitmap = bmp
            dockBlurAttachedBitmap = null
            dockBlurCanvas = Canvas(bmp)
        }
        val canvas = dockBlurCanvas ?: Canvas(bmp).also { dockBlurCanvas = it }

        isUpdatingDockBlur = true
        try {
            val sx = bmpW.toFloat() / dockW.toFloat()
            val sy = bmpH.toFloat() / dockH.toFloat()

            // 1. Paint the underlying window gradient so transparent gaps reflect the real app base tone.
            canvas.drawColor(Color.parseColor(if (isDayTheme) "#DCE6F4" else "#070E1E"))
            val bgSave = canvas.save()
            val rootView = findViewById<View>(R.id.rootContainer)
            val rootBg = rootView?.background
            if (rootBg != null && rootView.width > 0 && rootView.height > 0) {
                val rootLoc = IntArray(2)
                val dockLoc = IntArray(2)
                rootView.getLocationInWindow(rootLoc)
                bottomDockGlassShell.getLocationInWindow(dockLoc)
                canvas.scale(sx, sy)
                canvas.translate((rootLoc[0] - dockLoc[0]).toFloat(), (rootLoc[1] - dockLoc[1]).toFloat())
                rootBg.draw(canvas)
            }
            canvas.restoreToCount(bgSave)

            // 2. Draw the ScrollView's content child with exact (-scrollX, -scrollY) translation!
            //    Note: calling ScrollView.draw(canvas) directly skips mScrollY on Android, which kept
            //    the glass backdrop frozen at scrollY=0. Drawing content with explicit offset fixes it.
            val saveCount = canvas.save()
            val scrollX = mainWorkspaceScroll.scrollX
            val scrollY = mainWorkspaceScroll.scrollY
            val offsetX = (mainWorkspaceScroll.left - bottomDockGlassShell.left - scrollX + content.left).toFloat()
            val offsetY = (mainWorkspaceScroll.top - bottomDockGlassShell.top - scrollY + content.top).toFloat()
            canvas.scale(sx, sy)
            canvas.translate(offsetX, offsetY)
            content.draw(canvas)
            canvas.restoreToCount(saveCount)

            fastSeparableBlur(bmp, radius = 6)
            if (dockBlurAttachedBitmap !== bmp) {
                dockBlurAttachedBitmap = bmp
                bottomDockBlurBackdrop.setImageBitmap(bmp)
            } else {
                bottomDockBlurBackdrop.invalidate()
            }
        } catch (_: Throwable) {
        } finally {
            isUpdatingDockBlur = false
        }
    }

    private fun fastSeparableBlur(bmp: Bitmap, radius: Int) {
        val w = bmp.width
        val h = bmp.height
        if (w <= 2 || h <= 2 || radius <= 0) return
        val total = w * h
        var pixels = dockBlurPixels
        if (pixels == null || pixels.size != total) {
            pixels = IntArray(total)
            dockBlurPixels = pixels
        }
        var temp = dockBlurWork
        if (temp == null || temp.size != total) {
            temp = IntArray(total)
            dockBlurWork = temp
        }
        bmp.getPixels(pixels, 0, w, 0, 0, w, h)
        val r = radius.coerceAtMost(minOf(w, h))
        val window = r * 2 + 1

        // Horizontal + vertical separable box passes (2 iterations approximate silky Gaussian frost)
        for (pass in 0 until 2) {
            for (y in 0 until h) {
                val rowOff = y * w
                var sumR = 0
                var sumG = 0
                var sumB = 0
                for (kx in -r..r) {
                    val p = pixels[rowOff + kx.coerceIn(0, w - 1)]
                    sumR += (p ushr 16) and 0xFF
                    sumG += (p ushr 8) and 0xFF
                    sumB += p and 0xFF
                }
                for (x in 0 until w) {
                    temp[rowOff + x] = (0xFF shl 24) or ((sumR / window) shl 16) or ((sumG / window) shl 8) or (sumB / window)
                    val prev = pixels[rowOff + (x - r).coerceIn(0, w - 1)]
                    val next = pixels[rowOff + (x + r + 1).coerceIn(0, w - 1)]
                    sumR += ((next ushr 16) and 0xFF) - ((prev ushr 16) and 0xFF)
                    sumG += ((next ushr 8) and 0xFF) - ((prev ushr 8) and 0xFF)
                    sumB += (next and 0xFF) - (prev and 0xFF)
                }
            }
            for (x in 0 until w) {
                var sumR = 0
                var sumG = 0
                var sumB = 0
                for (ky in -r..r) {
                    val p = temp[ky.coerceIn(0, h - 1) * w + x]
                    sumR += (p ushr 16) and 0xFF
                    sumG += (p ushr 8) and 0xFF
                    sumB += p and 0xFF
                }
                for (y in 0 until h) {
                    pixels[y * w + x] = (0xFF shl 24) or ((sumR / window) shl 16) or ((sumG / window) shl 8) or (sumB / window)
                    val prev = temp[(y - r).coerceIn(0, h - 1) * w + x]
                    val next = temp[(y + r + 1).coerceIn(0, h - 1) * w + x]
                    sumR += ((next ushr 16) and 0xFF) - ((prev ushr 16) and 0xFF)
                    sumG += ((next ushr 8) and 0xFF) - ((prev ushr 8) and 0xFF)
                    sumB += (next and 0xFF) - (prev and 0xFF)
                }
            }
        }
        bmp.setPixels(pixels, 0, w, 0, 0, w, h)
    }

    private fun updatePickerValueLabels() {
        aetherProtoValueText.text = RamerConfigEngine.AETHER_PROTOCOLS.firstOrNull { it.first == aetherProto }?.second
            ?: RamerConfigEngine.AETHER_PROTOCOLS.first().second
        aetherTransportValueText.text = RamerConfigEngine.AETHER_TRANSPORTS.firstOrNull { it.first == aetherTransport }?.second
            ?: RamerConfigEngine.AETHER_TRANSPORTS.first().second
        if (::aetherScanModeValueText.isInitialized) {
            tvAetherScanModeTitle.text = AppI18n.aetherScanModeTitle(currentLang)
            aetherScanModeDescText.text = AppI18n.aetherScanModeDesc(currentLang, aetherScanMode)
            aetherScanModeValueText.text = "${AppI18n.aetherScanModeLabel(currentLang, aetherScanMode)} ▾"
        }
        val openerLbl = RamerConfigEngine.AETHER_H3_OPENERS.firstOrNull { it.first == aetherH3Opener }?.second
            ?: RamerConfigEngine.AETHER_H3_OPENERS.first().second
        aetherH3OpenerValueText.text = AppI18n.tr(currentLang, "افتتاحگر H3: $openerLbl")
        val nat64Lbl = RamerConfigEngine.AETHER_NAT64_COUNTRIES.firstOrNull { it.first == aetherNat64Country }?.second
            ?: RamerConfigEngine.AETHER_NAT64_COUNTRIES.first().second
        aetherNat64ValueText.text = AppI18n.tr(currentLang, "کشور خروجی Gool (NAT64): $nat64Lbl")
        val viaLbl = RamerConfigEngine.AETHER_HANDSHAKE_VIA_OPTIONS.firstOrNull { it.first == aetherHandshakeVia }?.second
            ?: "Proxy: $aetherHandshakeVia"
        aetherHandshakeViaValueText.text = AppI18n.tr(currentLang, "هندشیک H3 خارجی (handshake-via): $viaLbl")

        // Suggested IP picker removed; IP, Port, and MASQUE SNI inputs display directly.

        psiphonTurboProtoValueText.text = RamerConfigEngine.PSIPHON_TURBO_PROFILES.firstOrNull { it.first == psiphonTurboProto }?.second
            ?: RamerConfigEngine.PSIPHON_TURBO_PROFILES.first().second
        psiphonDirectProtoValueText.text = RamerConfigEngine.PSIPHON_DIRECT_PROTOS.firstOrNull { it.first == psiphonDirectProto }?.second
            ?: RamerConfigEngine.PSIPHON_DIRECT_PROTOS.first().second
        val regionLabel = RamerConfigEngine.PSIPHON_REGIONS.firstOrNull { it.first == psiphonRegion }?.second
            ?: RamerConfigEngine.PSIPHON_REGIONS.first().second
        bindFlagToViews(psiphonRegion, psiphonRegionFlagImage, null)
        psiphonRegionValueText.text = regionLabel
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
        if (::langFaBtn.isInitialized) {
            updateLanguageButtonsUI()
        }
    }

    private fun updateLanguageButtonsUI() {
        val entries = listOf(
            langFaBtn to AppI18n.LANG_FA,
            langEnBtn to AppI18n.LANG_EN,
            langRuBtn to AppI18n.LANG_RU,
            langZhBtn to AppI18n.LANG_ZH
        )
        entries.forEach { (btn, code) ->
            val active = currentLang == code
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }
    }

    @Suppress("DEPRECATION")
    private fun restartActivityCleanly() {
        if (isFinishing || isDestroyed) return
        val restartIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        startActivity(restartIntent)
        overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out)
        finish()
    }

    private fun applyAppLanguage(lang: String, persist: Boolean, showToast: Boolean) {
        val prevLang = currentLang
        val normalized = if (persist) AppI18n.saveLang(this, lang) else AppI18n.normalizeLang(lang)
        currentLang = normalized
        if (persist && normalized != prevLang && !isFinishing && !isDestroyed) {
            restartActivityCleanly()
            return
        }
        val dir = if (AppI18n.isRtl(normalized)) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR
        if (::rootContainer.isInitialized) {
            rootContainer.layoutDirection = dir
        }
        if (::headerSubtitleText.isInitialized) {
            headerSubtitleText.text = AppI18n.headerSubtitle(normalized)
        }
        if (::splashSubtitleText.isInitialized) {
            splashSubtitleText.text = AppI18n.splashSubtitle(normalized)
        }
        if (::navConnect.isInitialized) {
            navConnect.text = AppI18n.navConnect(normalized)
            navConfigs.text = AppI18n.navConfigs(normalized)
            navSettings.text = AppI18n.navSettings(normalized)
        }
        if (::themeCardTitle.isInitialized) {
            themeCardTitle.text = AppI18n.themeCardTitle(normalized)
            themeCardDesc.text = AppI18n.themeCardDesc(normalized)
            themeNightBtn.text = AppI18n.themeNightBtn(normalized)
            themeDayBtn.text = AppI18n.themeDayBtn(normalized)
        }
        if (::langCardTitle.isInitialized) {
            langCardTitle.text = AppI18n.langCardTitle(normalized)
            langCardDesc.text = AppI18n.langCardDesc(normalized)
            updateLanguageButtonsUI()
        }
        updateProxyModeUI()
        updateIranBypassBadgeUI()
        updateSplitTunnelUI()
        updateTorUI()
        updatePsiphonUI()
        updatePickerValueLabels()
        AppI18n.applyToViewTree(findViewById<View>(android.R.id.content), normalized)
        renderHeroState()
        if (showToast) {
            showInAppBanner(AppI18n.langChangedBanner(normalized), isError = false)
        }
    }

    private fun updateWarpScanIpModeUI() {
        if (!::btnScanModeBoth.isInitialized) return
        val items = listOf(
            btnScanModeBoth to "all",
            btnScanModeIpv4 to "ipv4",
            btnScanModeIpv6 to "ipv6"
        )
        items.forEach { (btn, modeKey) ->
            val active = warpScanIpMode == modeKey
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) R.drawable.bg_btn_tile_active_sky else idleTileBgRes(),
                textColorHex = if (active) "#FFFFFF" else idleTileTextHex()
            )
        }
    }

    private fun updateProxyModeUI() {
        if (!::btnConnModeVpn.isInitialized) return
        val isProxy = connectionMode == "proxy"
        applyLayeredTileStyle(
            btn = btnConnModeVpn,
            bgRes = if (!isProxy) R.drawable.bg_btn_tile_active_teal else idleTileBgRes(),
            textColorHex = if (!isProxy) "#FFFFFF" else idleTileTextHex()
        )
        applyLayeredTileStyle(
            btn = btnConnModeProxy,
            bgRes = if (isProxy) R.drawable.bg_btn_tile_active_indigo else idleTileBgRes(),
            textColorHex = if (isProxy) "#FFFFFF" else idleTileTextHex()
        )
        proxyConfigBox.visibility = if (isProxy) View.VISIBLE else View.GONE
        val ip = proxyListenIpValue()
        val sp = proxySocksPortValue()
        val hp = proxyHttpPortValue()
        val u = proxyAuthUserValue()
        proxyEndpointSummaryText.text = AppI18n.proxyEndpointsSummary(currentLang, u, ip, sp, hp)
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
            layoutDirection = if (AppI18n.isRtl(currentLang)) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR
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
            text = AppI18n.tr(currentLang, title)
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
                    text = when (currentLang) {
                        AppI18n.LANG_EN -> "No items found."
                        AppI18n.LANG_RU -> "Ничего не найдено."
                        AppI18n.LANG_ZH -> "未找到匹配项。"
                        else -> "موردی یافت نشد."
                    }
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
                    val flagIv = ImageView(this).apply {
                        scaleType = ImageView.ScaleType.FIT_CENTER
                        layoutParams = LinearLayout.LayoutParams(dp(22), dp(22)).apply {
                            marginEnd = dp(10)
                        }
                    }
                    val flagTv = TextView(this).apply {
                        textSize = 18f
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(10) }
                    }
                    bindFlagToViews(key, flagIv, flagTv)
                    itemRow.addView(flagIv)
                    itemRow.addView(flagTv)
                }
                val labelTv = TextView(this).apply {
                    text = AppI18n.tr(currentLang, label)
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
                        text = "✓ " + AppI18n.tr(currentLang, "فعال")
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
                hint = if (withCountryFlags) {
                    when (currentLang) {
                        AppI18n.LANG_EN -> "Search (country name or code, e.g. Germany or DE)..."
                        AppI18n.LANG_RU -> "Поиск (страна или код, напр. DE)..."
                        AppI18n.LANG_ZH -> "搜索（国家名称或代码，如 DE）..."
                        else -> "جستجو (نام کشور یا کد، مثلاً آلمان یا DE)..."
                    }
                } else {
                    AppI18n.tr(currentLang, "جستجو...")
                }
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
        AppI18n.applyToViewTree(rootCard, currentLang)

        dialog.show()
        animateDialogCardEntrance(rootCard)
        dialog.window?.let { w ->
            val widthPx = (resources.displayMetrics.widthPixels * 0.92f).toInt()
            w.setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    private fun refreshFirefoxRemoteSettingsHostsSync() {
        val now = System.currentTimeMillis()
        if (firefoxLiveLocationHosts.isNotEmpty() && now - firefoxLiveHostsFetchedMs < 6L * 60L * 60L * 1000L) {
            return
        }
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(RamerConfigEngine.FIREFOX_REMOTE_SETTINGS_URL).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 6000
                readTimeout = 6000
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0")
            }
            if (conn.responseCode !in 200..299) return
            val raw = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val root = JSONObject(raw)
            val data = root.optJSONArray("data") ?: return
            val parsed = HashMap<String, Pair<String, Int>>()
            for (i in 0 until data.length()) {
                val rec = data.optJSONObject(i) ?: continue
                var code = rec.optString("code", "").trim().lowercase(Locale.US)
                if (code == "rec") code = "auto"
                if (code != "auto" && code.length != 2) continue
                val nameLower = rec.optString("name", "").trim().lowercase(Locale.US)
                val cities = rec.optJSONArray("cities") ?: continue
                for (ci in 0 until cities.length()) {
                    val city = cities.optJSONObject(ci) ?: continue
                    val servers = city.optJSONArray("servers") ?: continue
                    for (si in 0 until servers.length()) {
                        val srv = servers.optJSONObject(si) ?: continue
                        if (srv.optBoolean("quarantined", false)) continue
                        val host = srv.optString("hostname", "").trim()
                        if (host.isEmpty()) continue
                        val port = srv.optInt("port", 2499).let { if (it in 1..65535) it else 2499 }
                        if (code == "us" && parsed.containsKey("us")) {
                            if (nameLower.contains("catchall") || host.lowercase(Locale.US).startsWith("p.")) {
                                continue
                            }
                        }
                        if (!parsed.containsKey(code) || (code == "us" && nameLower.contains("united states"))) {
                            parsed[code] = host to port
                        }
                        break
                    }
                }
            }
            if (parsed.isNotEmpty()) {
                firefoxLiveLocationHosts.clear()
                firefoxLiveLocationHosts.putAll(parsed)
                firefoxLiveHostsFetchedMs = now
            }
        } catch (_: Throwable) {
            // Fall back silently to built-in verified host map
        } finally {
            try { conn?.disconnect() } catch (_: Throwable) {}
        }
    }

    private fun resolveFirefoxPingEndpoint(regionCode: String): Pair<String, Int> {
        val code = regionCode.trim().lowercase(Locale.US).ifEmpty { "auto" }
        firefoxLiveLocationHosts[code]?.let { return it }
        val fallbackHost = RamerConfigEngine.FIREFOX_LOCATION_HOSTS[code]
            ?: RamerConfigEngine.FIREFOX_LOCATION_HOSTS["auto"]
            ?: "p.m1.fastly-masque.net"
        return fallbackHost to 2499
    }

    private fun probeFirefoxHostPingMs(host: String, port: Int = 2499, timeoutMs: Int = 3800): Int {
        val startMs = SystemClock.elapsedRealtime()
        var rawSock: Socket? = null
        var tlsSock: SSLSocket? = null
        return try {
            val s = Socket()
            rawSock = s
            s.connect(InetSocketAddress(host, port), timeoutMs)
            s.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ss = factory.createSocket(s, host, port, true) as SSLSocket
            tlsSock = ss
            ss.soTimeout = timeoutMs
            val params: SSLParameters = ss.sslParameters ?: SSLParameters()
            try {
                params.serverNames = listOf(SNIHostName(host))
            } catch (_: Throwable) {}
            ss.sslParameters = params
            ss.startHandshake()
            val elapsed = (SystemClock.elapsedRealtime() - startMs).toInt()
            elapsed.coerceAtLeast(1)
        } catch (_: Throwable) {
            -1
        } finally {
            try { tlsSock?.close() } catch (_: Throwable) {}
            try { rawSock?.close() } catch (_: Throwable) {}
        }
    }

    private fun showFirefoxRegionPickerDialog() {
        if (isFinishing || isDestroyed) return
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val options = RamerConfigEngine.FIREFOX_LOCATIONS
        val orangeAccent = if (isDayTheme) "#EA580C" else "#FF7139"
        val cancelled = AtomicBoolean(false)
        val pingingAll = AtomicBoolean(false)
        val pingDoneCount = AtomicInteger(0)
        val inFlightKeys = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        var pingExecutor: java.util.concurrent.ExecutorService? = null
        var sortByPing = firefoxPingCache.values.any { it > 0 }
        var currentQuery = ""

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
            ).apply { bottomMargin = dp(10) }
        }
        val titleTv = TextView(this).apply {
            text = "انتخاب لوکیشن Firefox VPN"
            textSize = 15f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(Color.parseColor(if (isDayTheme) "#0F172A" else "#F8FAFC"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val pingAllBtn = Button(this).apply {
            text = "تست پینگ"
            textSize = 11.5f
            isAllCaps = false
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(R.drawable.bg_btn_cta_orange)
            setTextColor(Color.WHITE)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setPadding(dp(12), 0, dp(12), 0)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                dp(36)
            ).apply { marginStart = dp(8) }
        }
        val closeBtn = Button(this).apply {
            text = "✕"
            textSize = 13f
            stateListAnimator = null
            backgroundTintList = null
            setBackgroundResource(idleTileBgRes())
            setTextColor(Color.parseColor(if (isDayTheme) "#475569" else "#94A3B8"))
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36)).apply { marginStart = dp(6) }
            setPadding(0, 0, 0, 0)
        }
        headerRow.addView(titleTv)
        headerRow.addView(pingAllBtn)
        headerRow.addView(closeBtn)
        rootCard.addView(headerRow)

        val statusTv = TextView(this).apply {
            text = "برای تست تأخیر واقعی TLS سرورها، روی «تست پینگ» بزنید."
            textSize = 11f
            setTextColor(Color.parseColor(if (isDayTheme) "#64748B" else "#94A3B8"))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        rootCard.addView(statusTv)

        val listContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        val dialog = AlertDialog.Builder(this).setView(rootCard).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        closeBtn.setOnClickListener { dialog.dismiss() }
        dialog.setOnDismissListener {
            cancelled.set(true)
            try { pingExecutor?.shutdownNow() } catch (_: Throwable) {}
            pingExecutor = null
        }

        fun makePingBadgeDrawable(borderHex: String, fillHex: String): GradientDrawable {
            return GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(8).toFloat()
                setColor(Color.parseColor(fillHex))
                setStroke(dp(1), Color.parseColor(borderHex))
            }
        }

        fun applyPingBadgeStyle(tv: TextView, key: String) {
            val ms = firefoxPingCache[key]
            val busy = inFlightKeys.contains(key)
            when {
                busy -> {
                    tv.text = "..."
                    tv.setTextColor(Color.parseColor(orangeAccent))
                    tv.background = makePingBadgeDrawable(
                        if (isDayTheme) "#FDBA74" else "#7C2D12",
                        if (isDayTheme) "#FFF7ED" else "#26160C"
                    )
                }
                ms == null -> {
                    tv.text = "-- ms"
                    tv.setTextColor(Color.parseColor(if (isDayTheme) "#64748B" else "#94A3B8"))
                    tv.background = makePingBadgeDrawable(
                        if (isDayTheme) "#CBD5E1" else "#334155",
                        if (isDayTheme) "#F1F5F9" else "#1E293B"
                    )
                }
                ms < 0 -> {
                    tv.text = "خطا"
                    tv.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
                    tv.background = makePingBadgeDrawable(
                        if (isDayTheme) "#FCA5A5" else "#7F1D1D",
                        if (isDayTheme) "#FEF2F2" else "#2A1215"
                    )
                }
                ms < 150 -> {
                    tv.text = "$ms ms"
                    tv.setTextColor(Color.parseColor(if (isDayTheme) "#059669" else "#34D399"))
                    tv.background = makePingBadgeDrawable(
                        if (isDayTheme) "#6EE7B7" else "#065F46",
                        if (isDayTheme) "#ECFDF5" else "#0D241E"
                    )
                }
                ms < 350 -> {
                    tv.text = "$ms ms"
                    tv.setTextColor(Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24"))
                    tv.background = makePingBadgeDrawable(
                        if (isDayTheme) "#FCD34D" else "#78350F",
                        if (isDayTheme) "#FFFBEB" else "#261C0A"
                    )
                }
                else -> {
                    tv.text = "$ms ms"
                    tv.setTextColor(Color.parseColor(if (isDayTheme) "#DC2626" else "#F87171"))
                    tv.background = makePingBadgeDrawable(
                        if (isDayTheme) "#FCA5A5" else "#7F1D1D",
                        if (isDayTheme) "#FEF2F2" else "#2A1215"
                    )
                }
            }
        }

        fun updateStatusSummary() {
            val total = options.size
            val done = pingDoneCount.get()
            if (pingingAll.get()) {
                statusTv.text = "در حال تست پینگ لوکیشن‌ها ($done از $total)..."
                statusTv.setTextColor(Color.parseColor(orangeAccent))
                pingAllBtn.text = "$done/$total"
                pingAllBtn.isEnabled = false
                pingAllBtn.alpha = 0.85f
            } else {
                pingAllBtn.text = if (firefoxPingCache.isEmpty()) "تست پینگ" else "تست مجدد"
                pingAllBtn.isEnabled = true
                pingAllBtn.alpha = 1f
                val okCount = options.count { (firefoxPingCache[it.first] ?: 0) > 0 }
                val failCount = options.count { firefoxPingCache[it.first] == -1 }
                statusTv.text = when {
                    okCount > 0 -> "مرتب‌شده بر اساس کمترین پینگ · $okCount در دسترس" +
                        if (failCount > 0) " · $failCount ناموفق" else ""
                    failCount > 0 -> "تست انجام شد · $failCount لوکیشن در دسترس نبود (روی هرکدام بزنید تا دوباره تست شود)."
                    else -> "برای تست تأخیر واقعی TLS سرورها، روی «تست پینگ» بزنید."
                }
                statusTv.setTextColor(
                    Color.parseColor(
                        if (okCount > 0) (if (isDayTheme) "#059669" else "#34D399")
                        else (if (isDayTheme) "#64748B" else "#94A3B8")
                    )
                )
            }
        }

        var renderItems: (String) -> Unit = {}
        val pingBadgeViews = HashMap<String, TextView>()

        fun pingSingleLocation(key: String) {
            if (cancelled.get() || !inFlightKeys.add(key)) return
            pingBadgeViews[key]?.let { applyPingBadgeStyle(it, key) }
            Thread {
                try {
                    refreshFirefoxRemoteSettingsHostsSync()
                    if (cancelled.get()) return@Thread
                    val (host, port) = resolveFirefoxPingEndpoint(key)
                    val ms = probeFirefoxHostPingMs(host, port)
                    firefoxPingCache[key] = ms
                } finally {
                    inFlightKeys.remove(key)
                    uiHandler.post {
                        if (cancelled.get() || !dialog.isShowing) return@post
                        pingBadgeViews[key]?.let { applyPingBadgeStyle(it, key) }
                        if (!pingingAll.get()) {
                            sortByPing = firefoxPingCache.values.any { it > 0 }
                            updateStatusSummary()
                        }
                    }
                }
            }.start()
        }

        renderItems = { query: String ->
            currentQuery = query
            listContainer.removeAllViews()
            pingBadgeViews.clear()
            val q = query.trim().lowercase(Locale.US)
            val baseFiltered = options.mapIndexedNotNull { index, pair ->
                if (q.isEmpty() || pair.first.lowercase(Locale.US).contains(q) || pair.second.lowercase(Locale.US).contains(q)) {
                    Triple(index, pair.first, pair.second)
                } else {
                    null
                }
            }
            val filtered = if (sortByPing) {
                baseFiltered.sortedWith(Comparator { a, b ->
                    val aAuto = a.second == "auto"
                    val bAuto = b.second == "auto"
                    if (aAuto != bAuto) {
                        if (aAuto) -1 else 1
                    } else {
                        val pa = firefoxPingCache[a.second]
                        val pb = firefoxPingCache[b.second]
                        val ra = when {
                            pa != null && pa > 0 -> pa
                            pa == null -> 1_000_000 + a.first
                            else -> 2_000_000 + a.first
                        }
                        val rb = when {
                            pb != null && pb > 0 -> pb
                            pb == null -> 1_000_000 + b.first
                            else -> 2_000_000 + b.first
                        }
                        ra.compareTo(rb)
                    }
                })
            } else {
                baseFiltered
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
            } else {
                filtered.forEach { (_, key, label) ->
                    val isSelected = key.equals(firefoxRegion, ignoreCase = true)
                    val itemRow = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        isClickable = true
                        isFocusable = true
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.RECTANGLE
                            cornerRadius = dp(12).toFloat()
                            if (isSelected) {
                                setColor(Color.parseColor(if (isDayTheme) "#FFF7ED" else "#26160C"))
                                setStroke(dp(1), Color.parseColor(orangeAccent))
                            } else {
                                setColor(Color.parseColor(if (isDayTheme) "#F8FAFC" else "#162033"))
                                setStroke(dp(1), Color.parseColor(if (isDayTheme) "#E2E8F0" else "#24324B"))
                            }
                        }
                        setPadding(dp(12), dp(11), dp(12), dp(11))
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { bottomMargin = dp(8) }
                        setOnClickListener {
                            dialog.dismiss()
                            if (key != firefoxRegion) {
                                if (selectedProtocol == "firefox" && connectionState != "disconnected") {
                                    confirmApplyWhileConnected(
                                        detail = "لوکیشن Firefox تغییر کرد.",
                                        onConfirmApply = {
                                            firefoxRegion = key
                                            saveFirefoxPrefs()
                                            updateFirefoxUI()
                                            updateProtocolUI()
                                            restartActiveVpnSession()
                                        }
                                    )
                                } else {
                                    firefoxRegion = key
                                    saveFirefoxPrefs()
                                    updateFirefoxUI()
                                    updateProtocolUI()
                                }
                            }
                        }
                    }
                    val flagIv = ImageView(this).apply {
                        scaleType = ImageView.ScaleType.FIT_CENTER
                        layoutParams = LinearLayout.LayoutParams(dp(22), dp(22)).apply {
                            marginEnd = dp(10)
                        }
                    }
                    val flagTv = TextView(this).apply {
                        textSize = 18f
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(10) }
                    }
                    bindFlagToViews(key, flagIv, flagTv)
                    itemRow.addView(flagIv)
                    itemRow.addView(flagTv)

                    val labelWrap = LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    }
                    val labelTv = TextView(this).apply {
                        text = label
                        textSize = 12.8f
                        if (isSelected) setTypeface(typeface, android.graphics.Typeface.BOLD)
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
                    }
                    labelWrap.addView(labelTv)
                    if (isSelected) {
                        val activeBadge = TextView(this).apply {
                            text = "✓ فعال"
                            textSize = 10.5f
                            setTypeface(typeface, android.graphics.Typeface.BOLD)
                            setTextColor(Color.parseColor(orangeAccent))
                            layoutParams = LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams.WRAP_CONTENT,
                                LinearLayout.LayoutParams.WRAP_CONTENT
                            ).apply { topMargin = dp(2) }
                        }
                        labelWrap.addView(activeBadge)
                    }
                    itemRow.addView(labelWrap)

                    val pingBadge = TextView(this).apply {
                        textSize = 10.5f
                        gravity = Gravity.CENTER
                        setTypeface(typeface, android.graphics.Typeface.BOLD)
                        setPadding(dp(8), dp(4), dp(8), dp(4))
                        minWidth = dp(58)
                        isClickable = true
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginStart = dp(8) }
                        setOnClickListener {
                            pingSingleLocation(key)
                        }
                    }
                    applyPingBadgeStyle(pingBadge, key)
                    pingBadgeViews[key] = pingBadge
                    itemRow.addView(pingBadge)
                    listContainer.addView(itemRow)
                }
            }
        }

        pingAllBtn.setOnClickListener {
            if (pingingAll.get()) return@setOnClickListener
            pingingAll.set(true)
            pingDoneCount.set(0)
            inFlightKeys.clear()
            options.forEach { inFlightKeys.add(it.first) }
            updateStatusSummary()
            renderItems(currentQuery)

            val prevExec = pingExecutor
            try { prevExec?.shutdownNow() } catch (_: Throwable) {}
            val exec = Executors.newFixedThreadPool(6)
            pingExecutor = exec

            Thread {
                refreshFirefoxRemoteSettingsHostsSync()
                if (cancelled.get()) return@Thread
                options.forEach { (code, _) ->
                    if (cancelled.get()) return@forEach
                    try {
                        exec.submit {
                            if (cancelled.get()) return@submit
                            try {
                                val (host, port) = resolveFirefoxPingEndpoint(code)
                                val ms = probeFirefoxHostPingMs(host, port)
                                firefoxPingCache[code] = ms
                            } finally {
                                inFlightKeys.remove(code)
                                val done = pingDoneCount.incrementAndGet()
                                uiHandler.post {
                                    if (cancelled.get() || !dialog.isShowing) return@post
                                    pingBadgeViews[code]?.let { applyPingBadgeStyle(it, code) }
                                    updateStatusSummary()
                                    if (done >= options.size) {
                                        pingingAll.set(false)
                                        sortByPing = firefoxPingCache.values.any { it > 0 }
                                        updateStatusSummary()
                                        renderItems(currentQuery)
                                        try { exec.shutdown() } catch (_: Throwable) {}
                                    }
                                }
                            }
                        }
                    } catch (_: Throwable) {
                        inFlightKeys.remove(code)
                        pingDoneCount.incrementAndGet()
                    }
                }
            }.start()
        }

        val searchEt = EditText(this).apply {
            hint = "جستجو (نام کشور یا کد، مثلاً آلمان یا DE)..."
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

        val maxListPx = minOf(dp(400), (resources.displayMetrics.heightPixels * 0.56f).toInt())
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                maxListPx
            )
            addView(listContainer)
        }
        rootCard.addView(scroll)
        updateStatusSummary()
        renderItems("")

        dialog.show()
        animateDialogCardEntrance(rootCard)
        dialog.window?.let { w ->
            val widthPx = (resources.displayMetrics.widthPixels * 0.92f).toInt()
            w.setLayout(widthPx, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
    }

    private fun initThemeBaseline() {
        val validBgKeys = setOf(
            "bg_card", "bg_card_indigo", "bg_card_purple", "bg_card_pink", "bg_card_orange", "bg_card_accent", "bg_section_glass",
            "bg_switch_card", "bg_input", "bg_btn_tile_idle", "bg_telemetry_down",
            "bg_telemetry_up", "bg_pill_badge", "bg_code_box", "bg_error_box",
            "bg_nav_idle", "bg_header_glass", "bg_bottom_dock", "bg_picker_dialog"
        )
        val stateToKey = HashMap<android.graphics.drawable.Drawable.ConstantState, String>()
        val mapped = listOf(
            R.drawable.bg_card to "bg_card",
            R.drawable.bg_card_indigo to "bg_card_indigo",
            R.drawable.bg_card_purple to "bg_card_purple",
            R.drawable.bg_card_pink to "bg_card_pink",
            R.drawable.bg_card_orange to "bg_card_orange",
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
            R.drawable.bg_bottom_dock to "bg_bottom_dock",
            R.drawable.bg_picker_dialog to "bg_picker_dialog"
        )
        mapped.forEach { (resId, key) ->
            ContextCompat.getDrawable(this, resId)?.constantState?.let { st ->
                stateToKey[st] = key
            }
        }
        fun walk(v: View) {
            val xmlTagKey = (v.tag as? String)?.takeIf { it in validBgKeys }
            if (xmlTagKey != null) {
                themeBgMap[v] = xmlTagKey
            } else {
                v.background?.constantState?.let { st ->
                    stateToKey[st]?.let { key -> themeBgMap[v] = key }
                }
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
        val prevDay = isDayTheme
        isDayTheme = isDay
        if (persist) {
            appPrefs()
                .edit()
                .putString(KEY_APP_THEME, if (isDay) "light" else "dark")
                .commit()
            if (isDay != prevDay && !isFinishing && !isDestroyed) {
                restartActivityCleanly()
                return
            }
        }

        window.statusBarColor = Color.parseColor(if (isDay) "#EEF1FB" else "#050B18")
        window.navigationBarColor = Color.parseColor(if (isDay) "#E6EBF9" else "#040812")
        try {
            WindowInsetsControllerCompat(window, window.decorView).apply {
                isAppearanceLightStatusBars = isDay
                isAppearanceLightNavigationBars = isDay
            }
        } catch (_: Throwable) {
        }

        rootContainer.setBackgroundResource(if (isDay) R.drawable.bg_app_gradient_day else R.drawable.bg_app_gradient)
        if (::homeBackdropView.isInitialized) {
            homeBackdropView.setDayTheme(isDay)
        }
        headerGlassBar.setBackgroundResource(if (isDay) R.drawable.bg_header_glass_day else R.drawable.bg_header_glass)
        bottomNavDock.setBackgroundResource(if (isDay) R.drawable.bg_bottom_dock_day else R.drawable.bg_bottom_dock)
        headerTitleText.setTextColor(Color.parseColor(if (isDay) "#0F172A" else "#F8FAFC"))
        headerSubtitleText.setTextColor(Color.parseColor(if (isDay) "#4F46E5" else "#38BDF8"))
        if (::btnHeaderTelegram.isInitialized) {
            btnHeaderTelegram.setBackgroundResource(idleTileBgRes())
            btnHeaderTelegram.setColorFilter(Color.parseColor(if (isDay) "#4F46E5" else "#38BDF8"))
        }
        if (::btnHeaderDonate.isInitialized) {
            btnHeaderDonate.setBackgroundResource(idleTileBgRes())
            btnHeaderDonate.setColorFilter(Color.parseColor(if (isDay) "#E11D48" else "#FB7185"))
        }
        if (::btnHomeQuickSettings.isInitialized) {
            btnHomeQuickSettings.setBackgroundResource(idleTileBgRes())
            btnHomeQuickSettings.setColorFilter(Color.parseColor(if (isDay) "#475569" else "#94A3B8"))
        }
        if (::inAppBannerCard.isInitialized) {
            inAppBannerCard.setBackgroundResource(if (isDay) R.drawable.bg_pill_badge_day else R.drawable.bg_pill_badge)
            inAppBannerText.setTextColor(Color.parseColor(if (isDay) "#0F172A" else "#F8FAFC"))
        }

        val bgResLookup = mapOf(
            "bg_card" to (if (isDay) R.drawable.bg_card_day else R.drawable.bg_card),
            "bg_card_indigo" to (if (isDay) R.drawable.bg_card_indigo_day else R.drawable.bg_card_indigo),
            "bg_card_purple" to (if (isDay) R.drawable.bg_card_indigo_day else R.drawable.bg_card_purple),
            "bg_card_pink" to (if (isDay) R.drawable.bg_card_pink_day else R.drawable.bg_card_pink),
            "bg_card_orange" to (if (isDay) R.drawable.bg_card_orange_day else R.drawable.bg_card_orange),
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
            "bg_bottom_dock" to (if (isDay) R.drawable.bg_bottom_dock_day else R.drawable.bg_bottom_dock),
            "bg_picker_dialog" to (if (isDay) R.drawable.bg_picker_dialog_day else R.drawable.bg_picker_dialog)
        )

        val nightToDayColor = mapOf(
            Color.parseColor("#F8FAFC") to Color.parseColor("#0F172A"),
            Color.parseColor("#E2E8F0") to Color.parseColor("#0F172A"),
            Color.parseColor("#CBD5E1") to Color.parseColor("#1E293B"),
            Color.parseColor("#94A3B8") to Color.parseColor("#475569"),
            Color.parseColor("#A5B4FC") to Color.parseColor("#3730A3"),
            Color.parseColor("#818CF8") to Color.parseColor("#4338CA"),
            Color.parseColor("#DDD6FE") to Color.parseColor("#5B21B6"),
            Color.parseColor("#A78BFA") to Color.parseColor("#6D28D9"),
            Color.parseColor("#F9A8D4") to Color.parseColor("#BE185D"),
            Color.parseColor("#F472B6") to Color.parseColor("#DB2777"),
            Color.parseColor("#FDBA74") to Color.parseColor("#C2410C"),
            Color.parseColor("#FB923C") to Color.parseColor("#EA580C"),
            Color.parseColor("#6EE7B7") to Color.parseColor("#047857"),
            Color.parseColor("#7DD3FC") to Color.parseColor("#0369A1"),
            Color.parseColor("#34D399") to Color.parseColor("#047857"),
            Color.parseColor("#38BDF8") to Color.parseColor("#0369A1"),
            Color.parseColor("#FECACA") to Color.parseColor("#991B1B"),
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
            if (v !== heroCard && v !== connectButton && v !== inAppBannerCard) {
                themeBgMap[v]?.let { key ->
                    bgResLookup[key]?.let { resId -> v.setBackgroundResource(resId) }
                }
            }
            when (v) {
                is CheckBox -> {
                    CompoundButtonCompat.setButtonTintList(v, checkboxTint)
                    v.setTextColor(Color.parseColor(if (isDay) "#0F172A" else "#CBD5E1"))
                }
                is RadioButton -> {
                    CompoundButtonCompat.setButtonTintList(v, checkboxTint)
                    v.setTextColor(Color.parseColor(if (isDay) "#0F172A" else "#CBD5E1"))
                }
                is SwitchCompat -> {
                    v.thumbTintList = switchThumbTint
                    v.trackTintList = switchTrackTint
                    v.setTextColor(Color.parseColor(if (isDay) "#0F172A" else "#E2E8F0"))
                }
                is SeekBar -> {
                    val accent = ColorStateList.valueOf(Color.parseColor(if (isDay) "#4F46E5" else "#38BDF8"))
                    v.progressTintList = accent
                    v.thumbTintList = accent
                }
                is TextView -> {
                    if (v !is Button && v !in protectedDarkContainerTexts && v !== inAppBannerText) {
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
            if (v is Button && v !is RadioButton && v !is CheckBox && v !is SwitchCompat) {
                val actionTileButtons = setOf<View>(
                    btnClearV2rayUri, btnLoadSampleUri, btnPasteV2rayUri, btnImportV2rayFile, btnImportV2rayQr, btnShareActiveV2ray,
                    btnToggleV2rayManualEditor, btnToggleV2rayAdvancedFields, btnApplyAdvancedFieldsToUri, btnSaveV2rayConfig, btnTestAllV2rayDelay,
                    btnSelectFastestV2ray, btnHomeV2raySubRefresh, btnHomeV2raySubManage, btnPasteV2raySub, btnImportV2raySubFile, btnImportV2raySubQr,
                    btnV2rayManualMenu, btnV2rayFreeMenu, btnV2raySubMenu, btnWarpConfigMenu, btnPsiphonConfigMenu, btnIkev2ListMenu, btnDnsServersListMenu, btnDnsSearchMenu,
                    btnRefreshActiveV2raySub, btnTestSubNodesDelay, btnSelectFastestSubV2ray, btnDeleteActiveV2raySub,
                    btnClearSavedWarpIp, btnScanIps, btnScanPsiphonCdn, btnTogglePsiphonProxy, btnImportIkev2Uri, btnLoadSampleLegacy, btnSaveIkev2Server,
                    btnToggleAetherAdvanced, btnToggleIkev2AddConfig, btnToggleTorAdvanced, btnTorNewIdentity, btnTorGetBridges, btnTorCopyBridgesBot,
                    btnClearIkev2Inputs, btnTestAllIkev2Delay, btnHomeQuickAction, btnHomeSwitchFreeServer, btnFirefoxLogout, btnToggleFirefoxAdvanced, btnFirefoxBrowserOAuth, btnFirefoxCopyOAuth,
                    btnPasteDnsUri, btnImportDnsUri, btnClearDnsForm, btnImportDnsFile, btnImportDnsQr, btnShareCurrentDns, btnToggleDnsSsh, btnScanDnsResolvers, btnImportDnsResolversFile,
                    btnStopDnsScan, btnExportDnsScanResults, btnDnsScanSourcePicker, btnDnsScanWorkersPicker,
                    btnCloseDnsServerSettings, btnShareDnsModalServer, btnDeleteDnsServerInModal,
                    btnDnsTransportPicker, btnDnsRecordTypePicker, btnDnsTcpModePicker, btnToggleDnsAdvanced,
                    btnDnsCountryPicker, btnDnsResolverModePicker, btnDnsDiscoveryListPicker, btnPingDnsConfig,
                    btnCopyProxyEndpoints, btnSelectSplitApps, btnToggleRawProfile, btnCopyRawProfile, btnDismissError
                )
                if (v in actionTileButtons) {
                    v.backgroundTintList = null
                    v.setBackgroundResource(idleTileBgRes())
                    when (v) {
                        btnClearV2rayUri, btnClearSavedWarpIp, btnClearIkev2Inputs, btnClearDnsForm, btnDismissError, btnDeleteActiveV2raySub, btnStopDnsScan, btnDeleteDnsServerInModal, btnFirefoxLogout -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#DC2626" else "#F87171"))
                        }
                        btnPasteV2rayUri, btnImportV2rayFile, btnImportV2raySubFile, btnImportDnsFile, btnImportDnsResolversFile, btnToggleV2rayManualEditor, btnToggleV2rayAdvancedFields, btnLoadSampleUri, btnSaveV2rayConfig, btnScanIps, btnLoadSampleLegacy, btnSaveIkev2Server, btnPasteDnsUri, btnToggleDnsSsh, btnToggleDnsAdvanced, btnDnsTransportPicker, btnDnsRecordTypePicker, btnDnsTcpModePicker, btnDnsCountryPicker, btnDnsResolverModePicker, btnDnsDiscoveryListPicker, btnDnsScanSourcePicker, btnDnsScanWorkersPicker, btnCloseDnsServerSettings, btnCopyRawProfile, btnCopyProxyEndpoints, btnHomeV2raySubManage, btnPasteV2raySub, btnV2rayManualMenu, btnV2rayFreeMenu, btnV2raySubMenu, btnWarpConfigMenu, btnPsiphonConfigMenu, btnIkev2ListMenu, btnDnsServersListMenu, btnDnsSearchMenu -> {
                            v.setTextColor(Color.parseColor(idleTileTextHex()))
                        }
                        btnImportV2rayQr, btnImportV2raySubQr, btnImportDnsQr, btnShareActiveV2ray, btnShareCurrentDns, btnShareDnsModalServer, btnToggleTorAdvanced, btnTorNewIdentity, btnTorGetBridges, btnTorCopyBridgesBot -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#6D28D9" else "#DDD6FE"))
                        }
                        btnTogglePsiphonProxy, btnScanPsiphonCdn -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#DB2777" else "#F472B6"))
                        }
                        btnToggleFirefoxAdvanced, btnFirefoxBrowserOAuth, btnFirefoxCopyOAuth -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#C2410C" else "#FDBA74"))
                        }
                        btnToggleRawProfile -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#334155" else "#94A3B8"))
                        }
                        btnSelectFastestV2ray, btnSelectFastestSubV2ray, btnTestSubNodesDelay, btnApplyAdvancedFieldsToUri, btnImportDnsUri, btnPingDnsConfig, btnExportDnsScanResults -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#047857" else "#34D399"))
                        }
                        btnTestAllV2rayDelay, btnTestAllIkev2Delay, btnScanDnsResolvers, btnImportIkev2Uri, btnToggleAetherAdvanced, btnToggleIkev2AddConfig, btnHomeQuickAction, btnHomeSwitchFreeServer, btnHomeV2raySubRefresh, btnRefreshActiveV2raySub, btnSelectSplitApps -> {
                            v.setTextColor(Color.parseColor(if (isDay) "#4F46E5" else "#38BDF8"))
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
        tileStyleCache.clear()

        val currentTab = if (lastMainTabIdx >= 0) lastMainTabIdx else 0
        val navButtons = listOf(navConnect, navConfigs, navSettings)
        navButtons.forEachIndexed { i, btn ->
            val active = i == currentTab
            applyLayeredTileStyle(
                btn = btn,
                bgRes = if (active) navActiveBgRes() else navIdleBgRes(),
                textColorHex = if (active) navActiveColorHex() else navIdleTextHex(),
                iconColorHex = if (active) navActiveColorHex() else navIdleTextHex()
            )
        }

        updateThemeButtonsUI()
        updateWarpScanIpModeUI()
        updateWarpCustomOverrideUI()
        updateProxyModeUI()
        switchConfigSubTab(selectedProtocol)
        updateProtocolUI()
        updateRegimeUI()
        updateTimeoutUI()
        updateIranBypassBadgeUI()
        updateSplitTunnelUI()
        updatePsiphonUI()
        updateV2rayParsedBanner(proxyUriInput.text.toString())
        renderSavedV2rayList()
        renderFreeV2rayRepos()
        renderV2raySubscriptionsUI()
        renderSavedIkev2List()
        refreshDnsConfigSection()
        updateBottomScanPresetUI()
        renderHeroState()
        scheduleBottomDockBlurUpdate()
    }

    private fun hideInAppBanner() {
        if (!::inAppBannerCard.isInitialized) return
        inAppBannerHideRunnable?.let { uiHandler.removeCallbacks(it) }
        inAppBannerCard.animate()
            .alpha(0f)
            .translationY(-18f)
            .setDuration(180L)
            .withEndAction {
                if (!isFinishing && !isDestroyed) {
                    inAppBannerCard.visibility = View.GONE
                }
            }
            .start()
    }

    private fun showInAppBanner(message: String, isError: Boolean = false) {
        if (isFinishing || isDestroyed) return
        if (Looper.myLooper() != Looper.getMainLooper()) {
            runOnUiThread { showInAppBanner(message, isError) }
            return
        }
        if (!::inAppBannerCard.isInitialized) return
        inAppBannerHideRunnable?.let { uiHandler.removeCallbacks(it) }
        inAppBannerCard.animate().cancel()
        inAppBannerCard.setBackgroundResource(
            when {
                isError && isDayTheme -> R.drawable.bg_error_box_day
                isError -> R.drawable.bg_error_box
                isDayTheme -> R.drawable.bg_pill_badge_day
                else -> R.drawable.bg_pill_badge
            }
        )
        inAppBannerText.text = AppI18n.tr(currentLang, message)
        inAppBannerText.setTextColor(
            Color.parseColor(
                when {
                    isError && isDayTheme -> "#991B1B"
                    isError -> "#FECACA"
                    isDayTheme -> "#0F172A"
                    else -> "#F8FAFC"
                }
            )
        )
        inAppBannerCard.visibility = View.VISIBLE
        inAppBannerCard.alpha = 0f
        inAppBannerCard.translationY = -20f
        inAppBannerCard.animate()
            .alpha(1f)
            .translationY(0f)
            .setDuration(220L)
            .setInterpolator(OvershootInterpolator(1.05f))
            .start()
        val r = Runnable { hideInAppBanner() }
        inAppBannerHideRunnable = r
        uiHandler.postDelayed(r, if (isError) 3600L else 2800L)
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
        if (homeErrorBanner.visibility != View.VISIBLE) {
            homeErrorBanner.visibility = View.VISIBLE
            homeErrorBanner.alpha = 0f
            homeErrorBanner.translationY = -12f
            homeErrorBanner.animate()
                .alpha(1f)
                .translationY(0f)
                .setDuration(220L)
                .setInterpolator(DecelerateInterpolator())
                .start()
        }
    }

    private fun hideHomeError() {
        if (homeErrorBanner.visibility == View.VISIBLE) {
            homeErrorBanner.animate().cancel()
            homeErrorBanner.animate()
                .alpha(0f)
                .setDuration(150L)
                .withEndAction {
                    if (!isFinishing && !isDestroyed) {
                        homeErrorBanner.visibility = View.GONE
                        homeErrorBanner.alpha = 1f
                    }
                }
                .start()
        } else {
            homeErrorBanner.visibility = View.GONE
        }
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
            showInAppBanner("در حافظه کپی شد.")
        } catch (_: Throwable) {
        }
    }
}
