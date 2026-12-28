package org.ramer.client

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import java.util.WeakHashMap

/**
 * Full 4-language runtime localization helper for RAM VPN.
 * Supports Persian (fa, RTL default), English (en), Russian (ru), and Chinese (zh).
 * Losslessly translates static UI text, hints, dynamic prefixes, and dialogs across all tabs.
 */
object AppI18n {
    const val PREF_KEY_LANG = "app_language_code"

    const val LANG_FA = "fa"
    const val LANG_EN = "en"
    const val LANG_RU = "ru"
    const val LANG_ZH = "zh"

    val supportedCodes = listOf(LANG_FA, LANG_EN, LANG_RU, LANG_ZH)

    private val origTexts = WeakHashMap<TextView, String>()
    private val origHints = WeakHashMap<TextView, String>()

    // Dynamic prefix mappings for status/summary labels rebuilt at runtime.
    private val prefixRules: List<Pair<String, Triple<String, String, String>>> = listOf(
        "پروتکل انتقال:" to Triple("Transport:", "Транспорт:", "传输协议："),
        "لوکیشن Firefox:" to Triple("Firefox Location:", "Локация Firefox:", "Firefox 节点："),
        "نوع تونل Tor:" to Triple("Tor Tunnel Type:", "Тип туннеля Tor:", "Tor 隧道类型："),
        "کشور خروجی Tor:" to Triple("Tor Exit Country:", "Страна выхода Tor:", "Tor 出口国家："),
        "کشور خروجی Gool (NAT64):" to Triple("Gool Exit Country (NAT64):", "Страна выхода Gool (NAT64):", "Gool 出口国家（NAT64）："),
        "هندشیک H3 خارجی (handshake-via):" to Triple("External H3 Handshake (handshake-via):", "Внешнее рукопожатие H3 (handshake-via):", "外部 H3 握手（handshake-via）："),
        "افتتاحگر H3:" to Triple("H3 Opener:", "H3 Opener:", "H3 启动方式："),
        "گواهی CA:" to Triple("CA Certificate:", "Сертификат CA:", "CA 证书："),
        "پروتکل:" to Triple("Protocol:", "Протокол:", "协议："),
        "ترنسپورت:" to Triple("Transport:", "Транспорт:", "传输协议："),
        "رکورد:" to Triple("Record:", "Запись:", "记录："),
        "سرعت:" to Triple("Speed:", "Скорость:", "速度："),
        "توزیع:" to Triple("Distribution:", "Распределение:", "策略："),
        "لیست:" to Triple("List:", "Список:", "列表："),
        "منبع:" to Triple("Source:", "Источник:", "来源："),
        "کشور:" to Triple("Country:", "Страна:", "国家："),
        "بستر:" to Triple("Transport:", "Транспорт:", "传输："),
        "وضعیت:" to Triple("Status:", "Статус:", "状态："),
        "حالت فعال:" to Triple("Active mode:", "Активный режим:", "当前模式："),
        "ایمیل ثبت‌شده:" to Triple("Registered email:", "Почта:", "已绑定邮箱："),
        "⚡ آخرین IP موفق:" to Triple("⚡ Last working IP:", "⚡ Последний успешный IP:", "⚡ 上次成功 IP："),
        "نرخ درخواست روی هر ریزالور:" to Triple("Rate per resolver:", "Лимит на резолвер:", "单解析器速率："),
        "فعال:" to Triple("Active:", "Активно:", "已启用："),
        "دستی:" to Triple("Manual:", "Вручную:", "手动："),
        "آدرس‌های فعال محلی" to Triple("Active local endpoints", "Активные локальные адреса", "当前本地地址"),
        "حساب فعال:" to Triple("Active account:", "Активный аккаунт:", "当前账户："),
        "متصل و ایمن" to Triple("Connected & Protected", "Подключено и защищено", "已安全连接"),
        "در حال اتصال به" to Triple("Connecting to", "Подключение к", "正在连接"),
        "آماده اتصال" to Triple("Ready to connect", "Готово к подключению", "准备就绪"),
        "تعداد انتخاب‌شده:" to Triple("Selected:", "Выбрано:", "已选择：")
    )

    private val valueFragments: List<Pair<String, Triple<String, String, String>>> = listOf(
        "انتخاب خودکار (Select automatically)" to Triple("Auto select", "Автовыбор", "自动选择"),
        "خودکار (پیش‌فرض هوشمند)" to Triple("Auto (smart default)", "Авто (по умолч.)", "自动（智能默认）"),
        "خودکار (سریع‌ترین مسیر)" to Triple("Auto (fastest route)", "Авто (быстрейший путь)", "自动（最快路径）"),
        "خودکار (نزدیک‌ترین لبه Fastly)" to Triple("Auto (nearest Fastly edge)", "Авто (ближайший узел Fastly)", "自动（最近 Fastly 边缘）"),
        "خودکار (انتخاب هوشمند بهترین بین H2 و H1)" to Triple("Auto (smart H3 → H2 → H1)", "Авто (умный H3 → H2 → H1)", "自动（智能 H3 → H2 → H1）"),
        "خودکار (انتخاب هوشمند بین H3 و H2 و H1)" to Triple("Auto (smart H3 → H2 → H1)", "Авто (умный H3 → H2 → H1)", "自动（智能 H3 → H2 → H1）"),
        "خودکار سریع (HTTP/2 TCP اولویت مستقیم)" to Triple("Fast Auto (HTTP/2 TCP priority)", "Авто (приоритет HTTP/2 TCP)", "智能高速（优先 HTTP/2 TCP）"),
        "خودکار مستقیم (MASQUE H2 + پشتیبان)" to Triple("Auto Direct (MASQUE H2 + fallback)", "Авто прямое (MASQUE H2 + резерв)", "自动直连（MASQUE H2 + 备用）"),
        "(بدون پسورد)" to Triple("(no password)", "(без пароля)", "（无密码）"),
        "(با احراز هویت" to Triple("(auth:", "(авторизация:", "（已认证："),
        "خاموش" to Triple("Off", "Выкл.", "关闭"),
        "روشن" to Triple("On", "Вкл.", "开启"),
        "خودکار" to Triple("Auto", "Авто", "自动"),
        "پیش‌فرض" to Triple("Default", "По умолч.", "默认")
    )

    private val translations: Map<String, Triple<String, String, String>> = mapOf(
        "+ اضافه کردن دستی" to Triple("+ Add Manually", "+ Добавить вручную", "+ 手动添加"),
        "+ اضافه کردن کانفیگ ▾" to Triple("+ Add Config ▾", "+ Добавить конфиг ▾", "+ 添加配置 ▾"),
        "+ ساخت سرور" to Triple("+ Create Server", "+ Создать сервер", "+ 创建服务器"),
        "1.1.1.1, 8.8.8.8 یا https://dns.quad9.net/dns-query" to Triple("1.1.1.1, 8.8.8.8 or https://dns.quad9.net/dns-query", "1.1.1.1, 8.8.8.8 или https://dns.quad9.net/dns-query", "1.1.1.1、8.8.8.8 或 https://dns.quad9.net/dns-query"),
        "Aether to Psiphon (اول Aether بعد Psiphon)" to Triple("Aether to Psiphon (Aether first, then Psiphon)", "Aether to Psiphon (сначала Aether, затем Psiphon)", "Aether 转 Psiphon（先 Aether 后 Psiphon）"),
        "Aether رایگان" to Triple("Free Aether", "Бесплатный Aether", "免费 Aether"),
        "Beast Mode (۵۰ Worker)" to Triple("Beast Mode (50 Workers)", "Beast Mode (50 воркеров)", "极速模式（50 线程）"),
        "Bridge IP:PORT FINGERPRINT (اختیاری)" to Triple("Bridge IP:PORT FINGERPRINT (optional)", "Bridge IP:PORT FINGERPRINT (необязательно)", "Bridge IP:PORT FINGERPRINT（可选）"),
        "DNS دلخواه (Custom DNS)" to Triple("Custom DNS", "Свой DNS", "自定义 DNS"),
        "DPI عادی" to Triple("Normal DPI", "Обычный DPI", "常规 DPI"),
        "Deep Scan (اسکن عمیق Aether)" to Triple("Deep Scan (Aether Deep Scan)", "Deep Scan (глубокое сканирование Aether)", "深度扫描（Aether 深度扫描）"),
        "Deep Scan (اسکن عمیق CDN)" to Triple("Deep Scan (CDN Deep Scan)", "Deep Scan (глубокое сканирование CDN)", "深度扫描（CDN 深度扫描）"),
        "Firefox رایگان (Fastly Proxy)" to Triple("Free Firefox (Fastly Proxy)", "Бесплатный Firefox (Fastly Proxy)", "免费 Firefox（Fastly 代理）"),
        "Firefox رایگان (Mozilla IP Protection)" to Triple("Free Firefox (Mozilla IP Protection)", "Бесплатный Firefox (Mozilla IP Protection)", "免费 Firefox（Mozilla IP 保护）"),
        "IP تمیز CDN (اختیاری، با کاما جدا کنید)" to Triple("Clean CDN IP (optional, comma-separated)", "Чистый IP CDN (необяз., через запятую)", "优选 CDN IP（可选，逗号分隔）"),
        "IP دلخواه Aether (خالی = خودکار)" to Triple("Custom Aether IP (blank = auto)", "Свой IP Aether (пусто = авто)", "自定义 Aether IP（留空 = 自动）"),
        "Matin Zero · Aether رایگان" to Triple("Matin Zero · Free Aether", "Matin Zero · Бесплатный Aether", "Matin Zero · 免费 Aether"),
        "Passphrase کلید خصوصی SSH (اختیاری)" to Triple("SSH private key passphrase (optional)", "Пароль приватного ключа SSH (необяз.)", "SSH 私钥口令（可选）"),
        "Psiphon رایگان" to Triple("Free Psiphon", "Бесплатный Psiphon", "免费 Psiphon"),
        "SNI / دامنه CDN Fronting (مثلاً pypi.org یا digikala.com)" to Triple("SNI / CDN Fronting domain (e.g. pypi.org)", "SNI / домен CDN Fronting (напр. pypi.org)", "SNI / CDN 前置域名（如 pypi.org）"),
        "SNI جایگزین (اختیاری - خالی = تنظیم اصلی کانفیگ)" to Triple("Override SNI (optional - blank = config default)", "Альтернативный SNI (необяз. - пусто = по умолч.)", "备用 SNI（可选，留空使用配置默认）"),
        "SOCKS5 User (اختیاری)" to Triple("SOCKS5 User (optional)", "Пользователь SOCKS5 (необяз.)", "SOCKS5 用户名（可选）"),
        "Server Identity (اختیاری - خالی = آدرس سرور)" to Triple("Server Identity (optional - blank = server address)", "Server Identity (необяз. - пусто = адрес сервера)", "服务器标识（可选，留空使用服务器地址）"),
        "Tor رایگان" to Triple("Free Tor", "Бесплатный Tor", "免费 Tor"),
        "finalMask raw JSON (اختیاری)" to Triple("finalMask raw JSON (optional)", "finalMask raw JSON (необязательно)", "finalMask 原始 JSON（可选）"),
        "vless:// · vmess:// · anytls:// · snell:// · wireguard:// · amneziawg:// · vpn:// · socks5:// یا JSON" to Triple("vless:// · vmess:// · anytls:// · snell:// · wireguard:// · amneziawg:// · vpn:// · socks5:// or JSON", "vless:// · vmess:// · anytls:// · snell:// · wireguard:// · amneziawg:// · vpn:// · socks5:// или JSON", "vless:// · vmess:// · anytls:// · snell:// · wireguard:// · amneziawg:// · vpn:// · socks5:// 或 JSON"),
        "آدرس DoH اختیاری (https://1.1.1.1/dns-query)" to Triple("Optional DoH URL (https://1.1.1.1/dns-query)", "URL DoH (необяз., https://1.1.1.1/dns-query)", "可选 DoH 地址（https://1.1.1.1/dns-query）"),
        "آدرس IP یا دامنه سرور IKEv2" to Triple("IKEv2 server IP or domain", "IP или домен сервера IKEv2", "IKEv2 服务器 IP 或域名"),
        "آدرس IPv4/IPv6 یا DoH (با کاما جدا کنید) تا اتصال از طریق DNS دلخواه شما انجام شود." to Triple("Enter IPv4/IPv6 or DoH addresses (comma-separated) to route DNS queries through your custom resolver.", "Укажите IPv4/IPv6 или DoH (через запятую) для подключения через ваш DNS.", "输入 IPv4/IPv6 或 DoH 地址（逗号分隔）以使用自定义 DNS。"),
        "آدرس سرور (address)" to Triple("Server address", "Адрес сервера", "服务器地址"),
        "آدرس هاست" to Triple("Host address", "Адрес хоста", "主机地址"),
        "آماده" to Triple("Ready", "Готово", "就绪"),
        "آماده اتصال" to Triple("Ready to connect", "Готово к подключению", "准备就绪"),
        "آماده اتصال به شبکه Aether (MASQUE / WireGuard)" to Triple("Ready to connect to Aether network (MASQUE / WireGuard)", "Готово к подключению к сети Aether (MASQUE / WireGuard)", "准备连接 Aether 网络（MASQUE / WireGuard）"),
        "آی‌پی گوش‌دادن (127.0.0.1 یا 0.0.0.0 برای اشتراک LAN)" to Triple("Listen IP (127.0.0.1 or 0.0.0.0 for LAN sharing)", "IP прослушивания (127.0.0.1 или 0.0.0.0 для LAN)", "监听 IP（127.0.0.1 或 0.0.0.0 用于局域网共享）"),
        "اتصال" to Triple("Connect", "Подключение", "连接"),
        "اتصال IKEv2 EAP (هسته اختصاصی strongSwan)" to Triple("IKEv2 EAP Connection (strongSwan core)", "Подключение IKEv2 EAP (ядро strongSwan)", "IKEv2 EAP 连接（strongSwan 内核）"),
        "اتصال از طریق پروکسی HTTP" to Triple("Connect via HTTP proxy", "Подключение через HTTP-прокси", "通过 HTTP 代理连接"),
        "اتصال برقرار نشد." to Triple("Connection failed.", "Не удалось подключиться.", "连接失败。"),
        "اتصال سریع و مستقیم از طریق زیرساخت Fastly و Mozilla Accounts با ۴۶ لوکیشن جهانی." to Triple("Fast direct connection over Fastly infrastructure & Mozilla Accounts with 46 global locations.", "Быстрое прямое подключение через Fastly и Mozilla Accounts (46 локаций).", "通过 Fastly 节点与 Mozilla 账户高速直连，覆盖全球 46 个地区。"),
        "اتصال مرحله‌ای از طریق تونل Aether به سایفون برای انتخاب کشور و لوکیشن دلخواه (پیش‌فرض روشن)" to Triple("Chain Psiphon through the Aether tunnel to pick your desired country & location (on by default).", "Маршрутизировать Psiphon через туннель Aether для выбора страны (вкл. по умолч.).", "先经 Aether 隧道再接入 Psiphon 以自由选择国家/地区（默认开启）。"),
        "احراز هویت پروکسی" to Triple("Proxy Authentication", "Аутентификация прокси", "代理身份验证"),
        "اختلال شدید" to Triple("Severe Disruption", "Сильные сбои", "严重干扰"),
        "اختلال ۱۸ و ۱۹ دی" to Triple("Jan 8–9 Disruption", "Сбои 18–19 дея", "18–19 日网络干扰"),
        "اختیاری: Smart DNS یا DoH مخصوص هوش مصنوعی (خالی = خودکار 1.1.1.1)" to Triple("Optional: AI Smart DNS or DoH (blank = auto 1.1.1.1)", "Необяз.: Smart DNS / DoH для ИИ (пусто = авто 1.1.1.1)", "可选：AI 专用 Smart DNS 或 DoH（留空默认 1.1.1.1）"),
        "ارسال" to Triple("Send", "Отправить", "发送"),
        "استخر ۵٬۳۸۰٬۰۰۰+ IP" to Triple("5,380,000+ IP Pool", "Пул 5 380 000+ IP", "538 万+ IP 地址池"),
        "استخر ۶۰,۰۰۰+ ریزالور آفلاین داخلی (SlipNet + Unbar + Soar)" to Triple("60,000+ built-in offline resolvers (SlipNet + Unbar + Soar)", "60 000+ встроенных офлайн-резолверов (SlipNet + Unbar + Soar)", "内置 60,000+ 离线解析器（SlipNet + Unbar + Soar）"),
        "استفاده از تنظیمات زیر:" to Triple("Use the settings below:", "Использовать настройки ниже:", "使用以下设置："),
        "استفاده از تنظیمات شبکه سیستم" to Triple("Use system network settings", "Использовать системные настройки сети", "使用系统网络设置"),
        "اسکن IP تمیز CDN" to Triple("Scan Clean CDN IP", "Сканировать чистые IP CDN", "扫描优选 CDN IP"),
        "اسکن عمیق MASQUE SNI (۲۰۰۰+ دامنه)" to Triple("Deep MASQUE SNI Scan (2,000+ domains)", "Глубокий скан MASQUE SNI (2000+ доменов)", "MASQUE SNI 深度扫描（2000+ 域名）"),
        "اسکن و ذخیره IP تمیز" to Triple("Scan & Save Clean IP", "Найти и сохранить чистый IP", "扫描并保存优选 IP"),
        "اسکن واقعی IPv4/IPv6 با تست همزمان MASQUE H2/H3 و Noise-IK روی اندپوینت‌های کلودفلر انجام می‌شود." to Triple("Real IPv4/IPv6 scan testing MASQUE H2/H3 and Noise-IK concurrently on Cloudflare endpoints.", "Реальное сканирование IPv4/IPv6 с проверкой MASQUE H2/H3 и Noise-IK на узлах Cloudflare.", "对 Cloudflare 节点执行真实 IPv4/IPv6 并发扫描（MASQUE H2/H3 与 Noise-IK）。"),
        "اشتراک V2Ray" to Triple("V2Ray Subscription", "Подписка V2Ray", "V2Ray 订阅"),
        "اشتراک فعال V2Ray" to Triple("Active V2Ray Subscription", "Активная подписка V2Ray", "当前 V2Ray 订阅"),
        "اعتبار: نامحدود" to Triple("Validity: Unlimited", "Срок: Безлимитно", "有效期：无限"),
        "اعتبارسنجی خودکار گواهی سرور با گواهی‌های سیستم و ارسال CERTREQ (پیش‌فرض روشن)" to Triple("Verify server certificates with system CAs and send CERTREQ (on by default).", "Проверять сертификаты сервера системными CA и отправлять CERTREQ (вкл. по умолч.).", "使用系统根证书自动验证服务器证书并发送 CERTREQ（默认开启）。"),
        "اعمال فیلدهای کامل به لینک کانفیگ" to Triple("Apply all fields to config link", "Применить все поля к ссылке конфига", "将所有字段应用到配置链接"),
        "افتتاحگر H3: خودکار (STUN تماس + QUIC v2 + Mimicry)" to Triple("H3 Opener: Auto (STUN Call + QUIC v2 + Mimicry)", "H3 Opener: Авто (STUN + QUIC v2 + Mimicry)", "H3 启动方式：自动（STUN + QUIC v2 + 伪装）"),
        "افزودن" to Triple("Add", "Добавить", "添加"),
        "افزودن IPv4 یا رنج CIDR به این سرور" to Triple("Add IPv4 or CIDR range to this server", "Добавить IPv4 или CIDR к этому серверу", "向此服务器添加 IPv4 或 CIDR 网段"),
        "افزودن به دستی" to Triple("Add to Manual", "В ручные", "添加到手动列表"),
        "افزودن به سرورها" to Triple("Add to Servers", "Добавить в серверы", "添加到服务器"),
        "افزودن یا ایمپورت سرور DNS" to Triple("Add or Import DNS Server", "Добавить / импортировать DNS-сервер", "添加或导入 DNS 服务器"),
        "انتخاب Aether برای اتصال" to Triple("Select Aether to Connect", "Выбрать Aether", "选择 Aether 连接"),
        "انتخاب Firefox رایگان برای اتصال" to Triple("Select Free Firefox to Connect", "Выбрать Firefox VPN", "选择免费 Firefox 连接"),
        "انتخاب IKEv2 برای اتصال" to Triple("Select IKEv2 to Connect", "Выбрать IKEv2", "选择 IKEv2 连接"),
        "انتخاب Psiphon برای اتصال" to Triple("Select Psiphon to Connect", "Выбрать Psiphon", "选择 Psiphon 连接"),
        "انتخاب Tor برای اتصال" to Triple("Select Tor to Connect", "Выбрать Tor", "选择 Tor 连接"),
        "انتخاب برای اتصال" to Triple("Select to Connect", "Выбрать для подключения", "选择并连接"),
        "انتخاب برای اتصال V2Ray" to Triple("Select V2Ray to Connect", "Выбрать V2Ray", "选择 V2Ray 连接"),
        "انتخاب برنامه‌ها" to Triple("Select Apps", "Выбрать приложения", "选择应用"),
        "انتخاب سرویس و پروتکل اتصال" to Triple("Select Service & Protocol", "Выбор сервиса и протокола", "选择服务与连接协议"),
        "انتخاب سریع‌ترین نود" to Triple("Select Fastest Node", "Выбрать быстрейший узел", "选择最快节点"),
        "انتخاب کنید فیلترشکن روی همه برنامه‌ها فعال باشد، فقط روی برنامه‌های انتخابی کار کند، یا برنامه‌های دلخواه را دور بزند." to Triple("Choose whether the VPN applies to all apps, only selected apps, or bypasses chosen apps.", "Выберите, работает ли VPN для всех приложений, только выбранных или с исключениями.", "选择 VPN 作用于全部应用、仅选中应用，或绕过指定应用。"),
        "اولین تست با آخرین اتصال موفق، تست تمام کشورها (آلمان، هلند، انگلیس، آمریکا، ژاپن و...) برای بالاترین سرعت، ترکیب توربو ضدافت و CDN Fronting با پایداری کامل" to Triple("Tries your last successful connection first, tests all countries (DE, NL, UK, US, JP...) for top speed, combining Turbo anti-drop and CDN Fronting.", "Сначала пробует последнее успешное подключение, тестирует все страны (DE, NL, UK, US, JP...) и сочетает Turbo с CDN Fronting.", "优先尝试上次成功节点，并发测试多国（德/荷/英/美/日等）以获得最高速度，融合 Turbo 防掉线与 CDN 前置。"),
        "ایمنی: ۶ از ۶" to Triple("Safety: 6/6", "Защита: 6/6", "安全性：6/6"),
        "ایمیل ثبت‌شده: -" to Triple("Registered email: -", "Почта: -", "已绑定邮箱：-"),
        "با روشن بودن این بخش، تمام سایت‌های ایرانی (.ir، درگاه‌های شاپرک، دیجی‌کالا، آپارات و...) و اپلیکیشن‌های ایرانی (بانک‌ها، اسنپ، تپسی، دیوار، ایتا، روبیکا، بله، بازار و...) بدون فیلترشکن و با اینترنت مستقیم باز می‌شوند." to Triple("When enabled, Iranian websites (.ir, payment gateways, Digikala, Aparat...) and domestic apps (banks, Snapp, Divar...) connect directly without the VPN.", "При включении местные сайты (.ir, банки, платежные шлюзы и сервисы) открываются напрямую в обход VPN.", "开启后，伊朗本地网站（.ir、支付网关等）与本地应用（银行、打车等）将直连绕过 VPN。"),
        "باتری: بهینه" to Triple("Battery: Optimal", "Батарея: Оптимально", "电量：优化"),
        "برای عبور چندمرحله‌ای از فیلترینگ ایران، زمان ۵ دقیقه (۳۰۰ ثانیه) به‌عنوان پیش‌فرض تنظیم شده تا اتصال با حوصله برقرار شود." to Triple("A 5-minute (300s) timeout is set by default so multi-stage censorship bypass can complete patiently.", "По умолчанию задан тайм-аут 5 мин (300 сек) для надёжного многоэтапного обхода блокировок.", "默认设置 5 分钟（300 秒）超时，确保多阶段抗封锁连接有充足时间完成。"),
        "بروزرسانی" to Triple("Refresh", "Обновить", "刷新"),
        "بروزرسانی اشتراک" to Triple("Update Subscription", "Обновить подписку", "更新订阅"),
        "بستر: UDP" to Triple("Transport: UDP", "Транспорт: UDP", "传输：UDP"),
        "تبلیغ اسپانسر" to Triple("Sponsor Ad", "Спонсор", "赞助商广告"),
        "ترنسپورت: خودکار سریع (HTTP/2 TCP اولویت مستقیم)" to Triple("Transport: Fast Auto (HTTP/2 TCP priority)", "Транспорт: Авто (приоритет HTTP/2 TCP)", "传输协议：智能高速（优先 HTTP/2 TCP）"),
        "تست واقعی مسیر Psiphon Meek روی لبه Fastly (pypi.org / پورت ۸۰) و Akamai" to Triple("Tests real Psiphon Meek routing over Fastly edge (pypi.org / port 80) and Akamai.", "Проверка реального маршрута Psiphon Meek через Fastly (pypi.org:80) и Akamai.", "在 Fastly 边缘（pypi.org:80）和 Akamai 上实测 Psiphon Meek 路径。"),
        "تست پینگ" to Triple("Ping Test", "Пинг-тест", "延迟测试"),
        "تعداد IP برای اسکن:" to Triple("IPs to scan:", "Кол-во IP для скана:", "扫描 IP 数量："),
        "تعداد دلخواه IP برای اسکن (مثلاً 25000 یا 500000)" to Triple("Custom IP scan count (e.g. 25000 or 500000)", "Своё число IP (напр. 25000 или 500000)", "自定义扫描数量（例如 25000 或 500000）"),
        "تغییر سرور (۱ تا ۱۰) ⇄" to Triple("Switch Server (1–10) ⇄", "Сменить сервер (1–10) ⇄", "切换服务器 (1–10) ⇄"),
        "تغییر هویت و IP جدید (New Circuit)" to Triple("New Identity & IP (New Circuit)", "Новая личность и IP (New Circuit)", "更换身份与新 IP（新建链路）"),
        "تقطیع TLS Hello برای V2Ray (فقط در حالت غیرعادی)" to Triple("TLS Hello Fragment for V2Ray (non-normal modes)", "Фрагментация TLS Hello для V2Ray (в особых режимах)", "V2Ray TLS Hello 分片（仅限异常网络模式）"),
        "تلاش همزمان با ۵۰ ورکر موازی برای اتصال سریع در فیلترینگ سنگین" to Triple("Concurrent 50-worker dialer for fast connection under heavy censorship.", "50 параллельных воркеров для быстрого подключения при жёсткой блокировке.", "50 线程并发连接，在强封锁环境下快速建立通道。"),
        "تمام دامنه‌های هوش مصنوعی را با DNS تمیز و ترجیح IPv4 داخل تونل نگه می‌دارد تا خطای لو رفتن DNS یا ناسازگاری منطقه رفع شود. توجه: اگر IP سرور فعلی مستقیماً مسدود باشد، تغییر سرور یا کشور همچنان لازم است." to Triple("Keeps AI domains inside the tunnel with clean DNS and IPv4 preference to avoid DNS leaks or region mismatch. Note: changing server/country is still required if the current IP is blocked.", "Удерживает домены ИИ внутри туннеля с чистым DNS и приоритетом IPv4. При блокировке IP сервера всё равно смените страну.", "使用纯净 DNS 并优先 IPv4 将 AI 域名保持在隧道内，防止 DNS 泄漏或地区不符；若服务器 IP 本身被封仍需切换节点。"),
        "تنظیم" to Triple("Apply", "Задать", "设置"),
        "تنظیم شخصی" to Triple("Custom Setup", "Свои настройки", "自定义设置"),
        "تنظیمات" to Triple("Settings", "Настройки", "设置"),
        "تنظیمات ضد فیلترینگ و مسیریابی" to Triple("Anti-Censorship & Routing", "Обход блокировок и маршрутизация", "抗封锁与分流设置"),
        "تنظیمات پروکسی ▾" to Triple("Proxy Settings ▾", "Настройки прокси ▾", "代理设置 ▾"),
        "تنظیمات پیشرفته SlipNet / Unbar (کد کشور، Fanout، QName، MTU) ▾" to Triple("Advanced SlipNet / Unbar Settings (Country, Fanout, QName, MTU) ▾", "Расширенные SlipNet / Unbar (страна, Fanout, QName, MTU) ▾", "SlipNet / Unbar 高级设置（国家、Fanout、QName、MTU）▾"),
        "تنظیمات پیشرفته ▾" to Triple("Advanced Settings ▾", "Расширенные настройки ▾", "高级设置 ▾"),
        "تور رایگان است و نیازی به دریافت کلید یا ساخت حساب ندارد. به‌صورت پیش‌فرض ابتدا از Aether عبور داده می‌شود تا روی اینترنت‌های محدود هم راحت متصل شود." to Triple("Tor is free and requires no key or account. By default it routes over Aether first for reliable connectivity on restricted networks.", "Tor бесплатен и не требует ключей или аккаунта. По умолчанию сначала идёт через Aether для стабильной работы.", "Tor 免费且无需密钥或账户，默认先经 Aether 转发以在受限网络下稳定连接。"),
        "توربو خودکار (۴ تونل + چرخش لبه + ضدافت هوشمند)" to Triple("Auto Turbo (4 tunnels + edge rotation + anti-drop)", "Авто Турбо (4 туннеля + ротация узлов + защита от обрывов)", "自动极速（4 隧道 + 边缘轮换 + 智能防掉线）"),
        "توربو ضدافت (Turbo)" to Triple("Turbo Anti-Drop", "Турбо (анти-обрыв)", "极速防掉线（Turbo）"),
        "توزیع: RoundRobin" to Triple("Distribution: RoundRobin", "Распределение: RoundRobin", "负载策略：RoundRobin"),
        "تونل SSH روی DNS (اختیاری) ▾" to Triple("SSH over DNS Tunnel (optional) ▾", "SSH поверх DNS-туннеля (необяз.) ▾", "DNS 隧道叠加 SSH（可选）▾"),
        "تونل کامل DNS" to Triple("Full DNS Tunnel", "Полный DNS-туннель", "全量 DNS 隧道"),
        "تونل کامل DNS (ضدقطعی سراسری · Unbar / SlipNet)" to Triple("Full DNS Tunnel (Resilient · Unbar / SlipNet)", "Полный DNS-туннель (Устойчивый · Unbar / SlipNet)", "全量 DNS 隧道（全局抗断流 · Unbar / SlipNet）"),
        "تونل کردن برنامه‌ها (Per-App VPN)" to Triple("Per-App VPN Routing", "VPN для выбранных приложений", "分应用代理（Per-App VPN）"),
        "جایگذاری" to Triple("Paste", "Вставить", "粘贴"),
        "جستجوی گسترده روی رنج‌های بیشتر IPv4/IPv6 و پورت‌های جایگزین" to Triple("Extended scan across broader IPv4/IPv6 ranges and alternate ports.", "Расширенный поиск по дополнительным диапазонам IPv4/IPv6 и портам.", "扩大扫描范围至更多 IPv4/IPv6 网段及备用端口。"),
        "جلوگیری از نشت DNS و Kill Switch" to Triple("DNS Leak Protection & Kill Switch", "Защита от утечек DNS и Kill Switch", "DNS 防泄漏与紧急断网开关"),
        "حالت آزاد: هیچ سروری انتخاب نشده — ریزالورهای سالم را اسکن، کپی یا خروجی بگیرید." to Triple("Free mode: no server selected — scan, copy, or export healthy resolvers.", "Свободный режим: сервер не выбран — сканируйте и экспортируйте резолверы.", "自由模式：未选中服务器，可直接扫描、复制或导出可用解析器。"),
        "حالت اتصال برنامه (VPN کامل / Proxy محلی)" to Triple("Connection Mode (Full VPN / Local Proxy)", "Режим работы (Полный VPN / Локальный прокси)", "连接模式（全局 VPN / 本地代理）"),
        "حالت تونل Psiphon:" to Triple("Psiphon Tunnel Mode:", "Режим туннеля Psiphon:", "Psiphon 隧道模式："),
        "حالت خودکار (Auto) · آماده اتصال با Beast Mode (۵۰ Worker) و تست همه کشورها" to Triple("Auto mode · Ready with Beast Mode (50 Workers) & multi-country probing", "Авторежим · Готово (Beast Mode, 50 воркеров, все страны)", "自动模式 · 已就绪（50 线程并发与多国探测）"),
        "حالت شب (تیره) به‌صورت پیش‌فرض فعال است؛ می‌توانید هر زمان به حالت روز (روشن) تغییر دهید." to Triple("Night mode is active by default. Switch to Day mode anytime.", "Ночной режим включён по умолчанию. Вы можете переключиться в любой момент.", "默认启用深色模式，可随时切换为浅色模式。"),
        "حالت شبکه متناسب با وضعیت فعلی اینترنت" to Triple("Network profile tuned for current conditions", "Сетевой профиль под текущее состояние связи", "适配当前网络状况的连接模式"),
        "حالت شبکه و دور زدن فیلترینگ" to Triple("Network Mode & Censorship Bypass", "Режим сети и обход блокировок", "网络模式与抗封锁策略"),
        "حالت فعال: تمام برنامه‌های گوشی از فیلترشکن عبور می‌کنند." to Triple("Active mode: all device apps route through the VPN.", "Активный режим: все приложения идут через VPN.", "当前模式：设备所有应用均经由 VPN 转发。"),
        "حجم نامحدود" to Triple("Unlimited Traffic", "Безлимитный трафик", "无限流量"),
        "حجم و اعتبار اشتراک" to Triple("Quota & Validity", "Трафик и срок действия", "流量与有效期"),
        "حداکثر زمان صبر برای اتصال (مناسب اینترنت ایران)" to Triple("Max connection timeout (optimized for unstable links)", "Макс. время ожидания подключения", "最大连接超时时间（适配弱网环境）"),
        "حذف" to Triple("Delete", "Удалить", "删除"),
        "حساب Aether هنگام اتصال خودکار ثبت و ذخیره می‌شود." to Triple("An Aether account is registered and saved automatically when connecting.", "Аккаунт Aether регистрируется и сохраняется автоматически при подключении.", "连接时将自动注册并保存 Aether 账户。"),
        "خاموش = انتخاب خودکار کامل برنامه · روشن = فقط IP/پورت/SNI واردشده تست می‌شود (فیلد خالی = خودکار)" to Triple("Off = full automatic selection · On = test only the specified IP/Port/SNI (blank = auto).", "Выкл. = автовыбор · Вкл. = проверять только указанные IP/порт/SNI.", "关闭 = 全自动优选；开启 = 仅测试指定 IP/端口/SNI（留空为自动）。"),
        "خاموش = ۲۳ دامنه سریع و منتخب · روشن = بررسی گسترده بیش از ۲۰۰۰ SNI ضد فیلتر" to Triple("Off = 23 fast curated domains · On = scan 2,000+ anti-censorship SNIs.", "Выкл. = 23 быстрых домена · Вкл. = глубокий поиск по 2000+ SNI.", "关闭 = 23 个高速精选域名；开启 = 扫描 2000+ 抗封锁 SNI。"),
        "خروج" to Triple("Sign Out", "Выйти", "退出登录"),
        "خودکار (Auto)" to Triple("Auto", "Авто", "自动"),
        "خودکار CDN (بهترین پروتکل Fronted Meek)" to Triple("Auto CDN (Best Fronted Meek protocol)", "Авто CDN (лучший протокол Fronted Meek)", "自动 CDN（最优 Fronted Meek 协议）"),
        "خودکار شیر و خورشید (Fastly pypi.org + No SNI + Akamai)" to Triple("Auto Fronting (Fastly pypi.org + No SNI + Akamai)", "Авто Fronting (Fastly pypi.org + No SNI + Akamai)", "自动前置（Fastly pypi.org + 无 SNI + Akamai）"),
        "خودکار مستقیم (Auto)" to Triple("Auto Direct", "Авто (прямое)", "自动直连"),
        "خودکار مستقیم (TLS-OSSH + OSSH + Meek + QUIC)" to Triple("Auto Direct (TLS-OSSH + OSSH + Meek + QUIC)", "Авто прямое (TLS-OSSH + OSSH + Meek + QUIC)", "自动直连（TLS-OSSH + OSSH + Meek + QUIC）"),
        "خودکار هوشمند (رقابت همزمان رنج‌های تمیز کلودفلر)" to Triple("Smart Auto (concurrent Cloudflare clean IP race)", "Умное авто (параллельный подбор чистых IP Cloudflare)", "智能自动（Cloudflare 优选网段并发竞速）"),
        "دامنه NS تونل (t.ramer-dns.org)" to Triple("Tunnel NS domain (t.ramer-dns.org)", "NS-домен туннеля (t.ramer-dns.org)", "隧道 NS 域名（t.ramer-dns.org）"),
        "دامنه پروکسی (اختیاری)" to Triple("Proxy domain (optional)", "Домен прокси (необяз.)", "代理域名（可选）"),
        "در حال آماده‌سازی هسته امن..." to Triple("Initializing secure Aurora core...", "Запуск защищённого ядра...", "正在启动安全极光核心..."),
        "در حال تست پینگ..." to Triple("Testing ping...", "Проверка пинга...", "正在测试延迟..."),
        "در حالت VPN تمام ترافیک دستگاه تونل می‌شود؛ در حالت Proxy بدون گرفتن مجوز VPN، سرور محلی SOCKS5 و HTTP با IP و پورت دلخواه راه‌اندازی می‌شود." to Triple("VPN mode tunnels all device traffic. Proxy mode runs a local SOCKS5/HTTP server without requiring VPN permission.", "В режиме VPN туннелируется весь трафик; в режиме Proxy запускается локальный SOCKS5/HTTP без VPN-разрешения.", "VPN 模式接管设备全部流量；代理模式无需 VPN 权限即可启动本地 SOCKS5/HTTP 服务。"),
        "دریافت" to Triple("Fetch", "Загрузить", "获取"),
        "دریافت و افزودن اشتراک" to Triple("Fetch & Add Subscription", "Загрузить подписку", "获取并添加订阅"),
        "دلخواه" to Triple("Custom", "Свой", "自定义"),
        "دور زدن برنامه‌ها و سایت‌های ایرانی" to Triple("Bypass Domestic Apps & Sites", "Обход для местных сайтов и приложений", "绕过本地应用与网站"),
        "ذخیره در لیست سرورها" to Triple("Save to Server List", "Сохранить в список", "保存到服务器列表"),
        "رمز SSH" to Triple("SSH Password", "Пароль SSH", "SSH 密码"),
        "رمز عبور (اختیاری)" to Triple("Password (optional)", "Пароль (необяз.)", "密码（可选）"),
        "رمز عبور EAP" to Triple("EAP Password", "Пароль EAP", "EAP 密码"),
        "رمز عبور پروکسی" to Triple("Proxy Password", "Пароль прокси", "代理密码"),
        "روشن (پیشنهادی): اول تونل Aether، سپس اتصال ایمن به شبکه Tor" to Triple("On (recommended): route via Aether first, then connect securely to Tor.", "Вкл. (рек.): сначала туннель Aether, затем защищённый Tor.", "开启（推荐）：先建立 Aether 隧道，再安全接入 Tor 网络。"),
        "روی هر سرور بزنید تا انتخاب شود و در بخش «اتصال» متصل شوید، یا پینگ واقعی (Real Delay) را تست کنید" to Triple("Tap any server to select it for connecting, or run a Real Delay ping test.", "Нажмите на сервер для выбора или проверьте реальную задержку (Real Delay).", "点击任意服务器即可选中连接，或执行真实延迟（Real Delay）测速。"),
        "رکورد: خودکار" to Triple("Record: Auto", "Запись: Авто", "记录类型：自动"),
        "ریزالورهای این سرور (افزودن / انتخاب / حذف)" to Triple("Server Resolvers (Add / Select / Remove)", "Резолверы сервера (добавить / выбрать / удалить)", "此服务器解析器（添加 / 选择 / 删除）"),
        "زبان برنامه" to Triple("App Language", "Язык приложения", "应用语言"),
        "زبان نمایش برنامه را بین فارسی، انگلیسی، روسی و چینی انتخاب کنید." to Triple("Choose your preferred display language. Changes apply instantly.", "Выберите удобный язык интерфейса. Изменения применяются сразу.", "选择您偏好的界面语言，更改将立即生效。"),
        "ساخت کلید جدید" to Triple("Generate New Key", "Создать новый ключ", "生成新密钥"),
        "سایفون هوشمند چندحالته (Psiphon)" to Triple("Smart Multi-Mode Psiphon", "Умный мульти-режим Psiphon", "智能多模式 Psiphon"),
        "سرعت: ۶۴ رشته" to Triple("Concurrency: 64 threads", "Скорость: 64 потока", "并发：64 线程"),
        "سرورهای DNS ذخیره‌شده" to Triple("Saved DNS Servers", "Сохранённые DNS-серверы", "已保存的 DNS 服务器"),
        "سرورهای اشتراک (ضربه = انتخاب):" to Triple("Subscription Servers (tap to select):", "Серверы подписки (нажмите для выбора):", "订阅节点（点击选择）："),
        "سرورهای ذخیره‌شده IKEv2" to Triple("Saved IKEv2 Servers", "Сохранённые серверы IKEv2", "已保存的 IKEv2 服务器"),
        "سریع‌ترین" to Triple("Fastest", "Быстрейший", "最快"),
        "سریع‌ترین کشور (Auto · تست همه کشورها)" to Triple("Fastest Country (Auto · test all countries)", "Самая быстрая страна (Авто · все страны)", "最快国家（自动测试全部地区）"),
        "شبکه CDN Fronting (موتور شیر و خورشید):" to Triple("CDN Fronting Network:", "Сеть CDN Fronting:", "CDN 前置网络："),
        "شبکه آزاد Tor (رایگان و ضد سانسور)" to Triple("Open Tor Network (Free & Anti-Censorship)", "Свободная сеть Tor (бесплатно и против цензуры)", "自由 Tor 网络（免费抗审查）"),
        "شناسه یا رمز عبور (id / password)" to Triple("ID or password", "ID или пароль", "ID 或密码"),
        "ظاهر و تم اپلیکیشن (شب / روز)" to Triple("Appearance (Night / Day)", "Оформление (Ночь / День)", "外观主题（深色 / 浅色）"),
        "عادی / مستقیم" to Triple("Normal / Direct", "Обычный / Прямой", "常规 / 直连"),
        "فضای تبلیغاتی رسمی RAM VPN" to Triple("Official RAM VPN Sponsor Slot", "Официальная реклама RAM VPN", "RAM VPN 官方推广位"),
        "فعال" to Triple("Active", "Активно", "已启用"),
        "فعال: ۴ از حداکثر ۴ ریزالور · برای انتخاب ضربه بزنید" to Triple("Active: 4 of max 4 resolvers · tap to select", "Активно: 4 из 4 резолверов · нажмите для выбора", "已启用：4 / 4 个解析器 · 点击选择"),
        "فعال‌سازی لایه SSH روی تونل DNS" to Triple("Enable SSH layer over DNS tunnel", "Включить слой SSH поверх DNS-туннеля", "在 DNS 隧道上启用 SSH 层"),
        "فعال‌سازی هوش مصنوعی (ChatGPT, Gemini, Claude و ...)" to Triple("Enable AI Unlock (ChatGPT, Gemini, Claude...)", "Доступ к ИИ (ChatGPT, Gemini, Claude...)", "启用 AI 解锁（ChatGPT、Gemini、Claude 等）"),
        "فقط IPv4" to Triple("IPv4 Only", "Только IPv4", "仅 IPv4"),
        "فقط IPv6" to Triple("IPv6 Only", "Только IPv6", "仅 IPv6"),
        "فقط انتخابی‌ها" to Triple("Selected Only", "Только выбранные", "仅选中应用"),
        "فیلترشکن روی برنامه‌ها و سایت‌های ایرانی کار نکند (پیشنهادی)" to Triple("Keep domestic apps & sites outside the VPN (recommended)", "Не использовать VPN для местных сайтов и приложений (рек.)", "本地应用与网站直连不走 VPN（推荐）"),
        "فیلترینگ شدید" to Triple("Heavy Censorship", "Жёсткая блокировка", "强封锁"),
        "لوکیشن Firefox: خودکار (نزدیک‌ترین لبه Fastly)" to Triple("Firefox Location: Auto (nearest Fastly edge)", "Локация Firefox: Авто (ближайший узел Fastly)", "Firefox 节点：自动（最近 Fastly 边缘）"),
        "لیست سرورها مخفی است؛ همه مخازن رایگان تا ۲۵ سرور سالم و پایدار کشف و ذخیره می‌کنند. مخزن دلخواه را انتخاب و در بخش «اتصال» متصل شوید." to Triple("Server list is hidden; each free pool discovers and stores up to 25 healthy nodes. Pick a pool and connect from the Connect tab.", "Список серверов скрыт; каждый бесплатный пул сохраняет до 25 рабочих узлов. Выберите пул и подключитесь.", "节点列表默认隐藏；每个免费池自动发现并缓存最多 25 个可用节点，选择后即可连接。"),
        "لیست: Soar" to Triple("List: Soar", "Список: Soar", "列表：Soar"),
        "لینک ikev2://" to Triple("ikev2:// link", "Ссылка ikev2://", "ikev2:// 链接"),
        "لینک کانفیگ یا JSON را بچسبانید تا خودکار بررسی و ذخیره شود." to Triple("Paste a config link or JSON to validate and save automatically.", "Вставьте ссылку конфига или JSON для автоматической проверки и сохранения.", "粘贴配置链接或 JSON，系统将自动校验并保存。"),
        "متصل شدن از طریق Aether (Aether ← Tor)" to Triple("Connect via Aether (Aether → Tor)", "Подключение через Aether (Aether → Tor)", "通过 Aether 连接（Aether → Tor）"),
        "متوجه شدم" to Triple("Got It", "Понятно", "知道了"),
        "مثلاً muc139.m1.fastly-masque.net:2499 (پیش‌فرض خودکار)" to Triple("e.g. muc139.m1.fastly-masque.net:2499 (default auto)", "напр. muc139.m1.fastly-masque.net:2499 (по умолч. авто)", "例如 muc139.m1.fastly-masque.net:2499（默认自动）"),
        "مخازن رایگان گیت‌هاب (Free) · انتخاب مخزن" to Triple("Free Pools · Choose Repository", "Бесплатные пулы · Выбор источника", "免费节点池 · 选择来源"),
        "مدیریت Aether کلودفلر و آی‌پی سریع" to Triple("Manage Cloudflare Aether & Fast IPs", "Управление Cloudflare Aether и быстрыми IP", "管理 Cloudflare Aether 与优选 IP"),
        "مدیریت چندسرور تونل DNS با هسته‌های Soar / Unbar، VayDNS، DNSTT، Noiz/SayeDNS و DoH؛ برای ویرایش تنظیمات و ریزالورهای هر سرور روی «⋮» بزنید." to Triple("Multi-server DNS tunnel manager (Soar/Unbar, VayDNS, DNSTT, Noiz/SayeDNS, DoH). Tap «⋮» on any server to edit settings & resolvers.", "Менеджер DNS-туннелей (Soar/Unbar, VayDNS, DNSTT, Noiz/SayeDNS, DoH). Нажмите «⋮» для настройки.", "多服务器 DNS 隧道管理（Soar/Unbar、VayDNS、DNSTT、Noiz/SayeDNS、DoH），点击「⋮」编辑。"),
        "مدیریت کانفیگ‌های V2Ray / Xray" to Triple("Manage V2Ray / Xray Configs", "Управление конфигами V2Ray / Xray", "管理 V2Ray / Xray 配置"),
        "مذاکره کامل IKEv2 + EAP-MSCHAPv2 + ترافیک رمزنگاری‌شده ESP با پشتیبانی از چند سرور و تست پینگ واقعی" to Triple("Full IKEv2 + EAP-MSCHAPv2 + encrypted ESP traffic with multi-server support & real ping testing.", "Полный IKEv2 + EAP-MSCHAPv2 + шифрованный ESP с мульти-серверами и реальным пингом.", "完整支持 IKEv2 + EAP-MSCHAPv2 + ESP 加密传输、多服务器管理与真实延迟测速。"),
        "مستقیم (Direct)" to Triple("Direct", "Прямое", "直连"),
        "مسدودکننده تبلیغات و ردیاب‌ها (AdBlocker)" to Triple("Ad & Tracker Blocker", "Блокировщик рекламы и трекеров", "广告与追踪器拦截"),
        "مشاهده بیشتر" to Triple("Show More", "Показать ещё", "查看更多"),
        "مشاهده پروفایل JSON فعال (پیشرفته) ▾" to Triple("View Active JSON Profile (Advanced) ▾", "Показать активный JSON-профиль (расш.) ▾", "查看当前 JSON 配置（高级）▾"),
        "منبع: استخر کامل" to Triple("Source: Full Pool", "Источник: Весь пул", "来源：完整地址池"),
        "منطقه سرور:" to Triple("Server Region:", "Регион сервера:", "服务器地区："),
        "موتور اتصال و اسکن Psiphon:" to Triple("Psiphon Dial & Scan Engine:", "Движок подключения Psiphon:", "Psiphon 连接与扫描引擎："),
        "موتور تونل DNS" to Triple("DNS Tunnel Engine", "Движок DNS-туннеля", "DNS 隧道引擎"),
        "موتور ضدافت سرعت (۴ تونل همزمان + چرخش لبه):" to Triple("Anti-Drop Turbo Engine (4 tunnels + edge rotation):", "Движок против обрывов (4 туннеля + ротация):", "防降速引擎（4 隧道并发 + 边缘轮换）："),
        "نام دلخواه اشتراک (اختیاری)" to Triple("Subscription name (optional)", "Название подписки (необяз.)", "订阅备注名称（可选）"),
        "نام سرور (مثلاً Unbar IR)" to Triple("Server name (e.g. Unbar IR)", "Имя сервера (напр. Unbar IR)", "服务器名称（例如 Unbar IR）"),
        "نام کاربری (اختیاری)" to Triple("Username (optional)", "Логин (необяз.)", "用户名（可选）"),
        "نام کاربری EAP" to Triple("EAP Username", "Логин EAP", "EAP 用户名"),
        "نام کاربری SSH" to Triple("SSH Username", "Логин SSH", "SSH 用户名"),
        "نام کاربری پروکسی" to Triple("Proxy Username", "Логин прокси", "代理用户名"),
        "نام کانفیگ (remarks)" to Triple("Config name (remarks)", "Название конфига (remarks)", "配置备注名（remarks）"),
        "نام یا برچسب سرور (اختیاری - مثلاً Germany-01)" to Triple("Server label (optional - e.g. Germany-01)", "Метка сервера (необяз., напр. Germany-01)", "服务器标签（可选，例如 Germany-01）"),
        "نامحدود" to Triple("Unlimited", "Безлимитно", "无限"),
        "نامحدود · دائمی" to Triple("Unlimited · Permanent", "Безлимитно · Навсегда", "无限 · 永久"),
        "نرخ درخواست روی هر ریزالور: 4 QPS" to Triple("Rate per resolver: 4 QPS", "Лимит на резолвер: 4 QPS", "单解析器速率：4 QPS"),
        "نمونه" to Triple("Sample", "Пример", "示例"),
        "نمونه VLESS" to Triple("Sample VLESS", "Пример VLESS", "VLESS 示例"),
        "نودها و مدیریت" to Triple("Nodes & Management", "Узлы и управление", "节点与管理"),
        "نوع تونل Tor: خودکار (پیش‌فرض هوشمند)" to Triple("Tor Tunnel Type: Auto (smart default)", "Тип туннеля Tor: Авто (по умолч.)", "Tor 隧道类型：自动（智能默认）"),
        "هاست SSH (127.0.0.1)" to Triple("SSH Host (127.0.0.1)", "Хост SSH (127.0.0.1)", "SSH 主机（127.0.0.1）"),
        "هاست سفارشی Fastly Proxy (اختیاری):" to Triple("Custom Fastly Proxy Host (optional):", "Свой хост Fastly Proxy (необяз.):", "自定义 Fastly 代理主机（可选）："),
        "هایپر پرسرعت (Hyper)" to Triple("Hyper Speed", "Гиперскорость (Hyper)", "超高速（Hyper）"),
        "هر دو (IPv4 + IPv6)" to Triple("Both (IPv4 + IPv6)", "Оба (IPv4 + IPv6)", "双栈（IPv4 + IPv6）"),
        "هسته بومی Go + Xray-core + Psiphon" to Triple("Native Go + Xray-core + Psiphon Core", "Нативное ядро Go + Xray-core + Psiphon", "原生 Go + Xray-core + Psiphon 内核"),
        "همه برنامه‌ها" to Triple("All Apps", "Все приложения", "全部应用"),
        "همه به جز انتخابی" to Triple("All Except Selected", "Все, кроме выбранных", "排除选中应用"),
        "هندشیک H3 خارجی (handshake-via): خاموش" to Triple("External H3 Handshake (handshake-via): Off", "Внешнее рукопожатие H3 (handshake-via): Выкл.", "外部 H3 握手（handshake-via）：关闭"),
        "هنوز سرور DNSی ذخیره نشده است؛ از بالا لینک وارد کنید یا «+ ساخت سرور» را بزنید. (بدون انتخاب سرور هم می‌توانید در پایین ریزالور جستجو کنید.)" to Triple("No DNS servers saved yet. Import a link above or tap «+ Create Server». (You can also scan resolvers below without selecting a server.)", "DNS-серверы пока не добавлены. Импортируйте ссылку или нажмите «+ Создать сервер».", "暂未保存 DNS 服务器，可在上方导入链接或点击「+ 创建服务器」（亦可直接在下方搜索解析器）。"),
        "ورود از طریق مرورگر گوشی" to Triple("Sign in via Phone Browser", "Войти через браузер телефона", "通过手机浏览器登录"),
        "ورود خودکار تا ۵ ثانیه" to Triple("Auto-entering in 5s", "Автоматический вход через 5 сек", "5 秒后自动进入"),
        "ورود داخل اپلیکیشن (ایمیل و کپچا)" to Triple("In-App Sign In (Email & Captcha)", "Вход в приложении (Email и капча)", "应用内登录（邮箱与验证码）"),
        "وضعیت: آماده اتصال رایگان Tor (بدون نیاز به کلید)" to Triple("Status: Ready for free Tor connection (no key required)", "Статус: Готово к бесплатному Tor (ключ не нужен)", "状态：免费 Tor 已就绪（无需密钥）"),
        "وضعیت: یکی از دو روش ورود (داخل اپلیکیشن یا مرورگر گوشی) را انتخاب کنید." to Triple("Status: Choose one sign-in method (in-app or phone browser).", "Статус: Выберите способ входа (в приложении или в браузере).", "状态：请选择一种登录方式（应用内或浏览器）。"),
        "پاک" to Triple("Clear", "Очистить", "清空"),
        "پاک کردن" to Triple("Clear", "Очистить", "清除"),
        "پاک کردن فرم" to Triple("Clear Form", "Очистить форму", "清空表单"),
        "پایش عمیق لبه Fastly، Akamai، CloudFront و Cloudflare" to Triple("Deep edge scan across Fastly, Akamai, CloudFront & Cloudflare", "Глубокая проверка узлов Fastly, Akamai, CloudFront и Cloudflare", "深度探测 Fastly、Akamai、CloudFront 与 Cloudflare 边缘节点"),
        "پروتکل CDN Fronting (الزامی):" to Triple("CDN Fronting Protocol (required):", "Протокол CDN Fronting (обяз.):", "CDN 前置协议（必选）："),
        "پروتکل اتصال مستقیم (بدون اسکن IP و بدون CDN):" to Triple("Direct Protocol (no IP scan, no CDN):", "Прямой протокол (без скана IP и CDN):", "直连协议（无需扫描 IP 与 CDN）："),
        "پروتکل انتقال: خودکار (انتخاب هوشمند بهترین بین H2 و H1)" to Triple("Transport: Auto (smart H3 → H2 → H1 selection)", "Транспорт: Авто (умный выбор H3 → H2 → H1)", "传输协议：自动（智能切换 H3 → H2 → H1）"),
        "پروتکل موردنظر را انتخاب کرده و دکمه بالا را لمس کنید" to Triple("Choose a protocol and tap the button above", "Выберите протокол и нажмите кнопку выше", "选择协议后点击上方按钮连接"),
        "پروتکل: خودکار مستقیم (MASQUE H2 + پشتیبان)" to Triple("Protocol: Auto Direct (MASQUE H2 + fallback)", "Протокол: Авто прямое (MASQUE H2 + резерв)", "协议：自动直连（MASQUE H2 + 备用）"),
        "پس از ۵ ثانیه به‌صورت خودکار وارد صفحه اصلی برنامه می‌شوید." to Triple("Entering the main screen automatically in 5 seconds.", "Переход на главный экран автоматически через 5 секунд.", "将在 5 秒后自动进入主界面。"),
        "پشتیبان خودکار TCP-DNS روی پورت ۵۳ (مقاوم در برابر فیلتر UDP)" to Triple("Automatic TCP-DNS fallback on port 53 (resilient against UDP filtering)", "Авто-резерв TCP-DNS на порту 53 (устойчив к блокировке UDP)", "自动启用 53 端口 TCP-DNS 回退（抗 UDP 干扰）"),
        "پشتیبانی کامل از VLESS، REALITY، VMess، Trojan، SS، WireGuard، SOCKS/HTTP، JSON و لینک اشتراک" to Triple("Full support for VLESS, REALITY, VMess, Trojan, SS, WireGuard, SOCKS/HTTP, JSON & subscriptions.", "Полная поддержка VLESS, REALITY, VMess, Trojan, SS, WireGuard, SOCKS/HTTP, JSON и подписок.", "完整支持 VLESS、REALITY、VMess、Trojan、SS、WireGuard、SOCKS/HTTP、JSON 及订阅链接。"),
        "پل‌های استاندارد (vanilla)، obfs4 و WebTunnel به‌صورت داخلی در نسخه نصبی پشتیبانی می‌شوند." to Triple("Standard (vanilla), obfs4, and WebTunnel bridges are built in.", "Стандартные (vanilla), obfs4 и WebTunnel мосты встроены в приложение.", "内置标准（vanilla）、obfs4 与 WebTunnel 网桥支持。"),
        "پل‌های سفارشی Tor (اختیاری - هر خط یک Bridge):" to Triple("Custom Tor Bridges (optional, one per line):", "Свои мосты Tor (необяз., по одному в строке):", "自定义 Tor 网桥（可选，每行一条）："),
        "پورت" to Triple("Port", "Порт", "端口"),
        "پورت (4500/500)" to Triple("Port (4500/500)", "Порт (4500/500)", "端口（4500/500）"),
        "پورت (خودکار)" to Triple("Port (auto)", "Порт (авто)", "端口（自动）"),
        "پورت HTTP (10809)" to Triple("HTTP Port (10809)", "HTTP-порт (10809)", "HTTP 端口（10809）"),
        "پورت SOCKS5 (10808)" to Triple("SOCKS5 Port (10808)", "SOCKS5-порт (10808)", "SOCKS5 端口（10808）"),
        "پکت گمراه‌کننده هوشمند UDP برای Aether در حالت اختلال" to Triple("Smart UDP decoy packets for Aether during disruptions", "Умные UDP-пакеты прикрытия для Aether при сбоях", "Aether 干扰模式智能 UDP 混淆包"),
        "پیش‌فرض روشن" to Triple("On by default", "Вкл. по умолч.", "默认开启"),
        "پیکربندی هسته، دامنه، پارامترهای SlipNet/SSH و مدیریت ریزالورهای این سرور" to Triple("Configure core, domain, SlipNet/SSH parameters & resolvers for this server.", "Настройка ядра, домена, параметров SlipNet/SSH и резолверов сервера.", "配置此服务器的内核、域名、SlipNet/SSH 参数与解析器。"),
        "چرخشی ضدتراتل" to Triple("Anti-Throttle Rotation", "Ротация против лимитов", "防限速轮换"),
        "چسباندن لینک ساب" to Triple("Paste Sub Link", "Вставить подписку", "粘贴订阅链接"),
        "چسباندن لینک یا JSON" to Triple("Paste Link or JSON", "Вставить ссылку / JSON", "粘贴链接或 JSON"),
        "چند SNI با کاما برای MASQUE (خالی = تست خودکار)" to Triple("Comma-separated SNIs for MASQUE (blank = auto)", "SNI для MASQUE через запятую (пусто = авто)", "MASQUE 多 SNI（逗号分隔，留空自动）"),
        "کاندویت (Conduit P2P)" to Triple("Conduit P2P", "Conduit P2P", "Conduit P2P 节点"),
        "کانفیگ V2Ray" to Triple("V2Ray Config", "Конфиг V2Ray", "V2Ray 配置"),
        "کانفیگ‌ها" to Triple("Configs", "Конфиги", "配置"),
        "کانفیگ‌های دستی (Manual) · ضربه = انتخاب" to Triple("Manual Configs · tap to select", "Ручные конфиги · нажмите для выбора", "手动配置 · 点击选择"),
        "کشور خروجی Gool (NAT64): خاموش" to Triple("Gool Exit Country (NAT64): Off", "Страна выхода Gool (NAT64): Выкл.", "Gool 出口国家（NAT64）：关闭"),
        "کشور خروجی Tor: خودکار (سریع‌ترین مسیر)" to Triple("Tor Exit Country: Auto (fastest route)", "Страна выхода Tor: Авто (быстрейший путь)", "Tor 出口国家：自动（最快路径）"),
        "کشور: IR" to Triple("Country: IR", "Страна: IR", "国家：IR"),
        "کل استخر (~۵.۳M)" to Triple("Full Pool (~5.3M)", "Весь пул (~5.3M)", "完整地址池（~530 万）"),
        "کلید خصوصی SSH (اختیاری - PEM OpenSSH)" to Triple("SSH Private Key (optional - OpenSSH PEM)", "Приватный ключ SSH (необяз. - OpenSSH PEM)", "SSH 私钥（可选，OpenSSH PEM 格式）"),
        "کلید عمومی سرور (64-hex یا Base64)" to Triple("Server Public Key (64-hex or Base64)", "Публичный ключ сервера (64-hex или Base64)", "服务器公钥（64 位十六进制或 Base64）"),
        "کپی JSON" to Triple("Copy JSON", "Копировать JSON", "复制 JSON"),
        "کپی آدرس" to Triple("Copy Address", "Копировать адрес", "复制地址"),
        "کپی لینک ساخت اکانت Firefox" to Triple("Copy Firefox Account Link", "Копировать ссылку аккаунта Firefox", "复制 Firefox 注册链接"),
        "گواهی CA: انتخاب خودکار (Select automatically)" to Triple("CA Certificate: Select automatically", "Сертификат CA: Автовыбор", "CA 证书：自动选择"),
        "۰ سرور" to Triple("0 servers", "0 серверов", "0 个服务器"),
        "۱ میلیون" to Triple("1 Million", "1 миллион", "100 万"),
        "۱. لینک اشتراک (Subscription)" to Triple("1. Subscription Link", "1. Ссылка подписки", "1. 订阅链接"),
        "۱۰ هزار" to Triple("10K", "10 тыс.", "1 万"),
        "۱۰۰ هزار" to Triple("100K", "100 тыс.", "10 万"),
        "۱۲۰ ثانیه" to Triple("120 sec", "120 сек", "120 秒"),
        "۲. افزودن سریع کانفیگ تکی یا JSON کدنویسی‌شده" to Triple("2. Quick Add Single Config or JSON", "2. Быстрое добавление конфига или JSON", "2. 快速添加单节点或 JSON"),
        "۳۰ ثانیه" to Triple("30 sec", "30 сек", "30 秒"),
        "۵ دقیقه (پیش‌فرض)" to Triple("5 min (default)", "5 мин (по умолч.)", "5 分钟（默认）"),
        "۵۰۰" to Triple("500", "500", "500"),
        "۶۰ ثانیه" to Triple("60 sec", "60 сек", "60 秒"),
        "۹۰ ثانیه" to Triple("90 sec", "90 сек", "90 秒"),
        "■ توقف" to Triple("■ Stop", "■ Стоп", "■ 停止"),
        "☀️ حالت روز" to Triple("☀️ Day Mode", "☀️ Дневной", "☀️ 浅色模式"),
        "⚙️ تنظیمات سرور DNS" to Triple("⚙️ DNS Server Settings", "⚙️ Настройки DNS-сервера", "⚙️ DNS 服务器设置"),
        "⚡ آخرین IP موفق: -" to Triple("⚡ Last working IP: -", "⚡ Последний успешный IP: -", "⚡ 上次成功 IP：-"),
        "✓ ذخیره تنظیمات سرور" to Triple("✓ Save Server Settings", "✓ Сохранить настройки", "✓ 保存服务器设置"),
        "➕ افزودن ریزالورهای انتخاب‌شده به سرور فعال" to Triple("➕ Add Selected Resolvers to Active Server", "➕ Добавить выбранные резолверы к серверу", "➕ 将所选解析器添加到当前服务器"),
        "🇮🇷 فارسی" to Triple("🇮🇷 فارسی", "🇮🇷 فارسی", "🇮🇷 فارسی"),
        "🌙 حالت شب (پیش‌فرض)" to Triple("🌙 Night (Default)", "🌙 Ночь (по умолч.)", "🌙 深色（默认）"),
        "📁 فایل" to Triple("📁 File", "📁 Файл", "📁 文件"),
        "📄 از فایل" to Triple("📄 From File", "📄 Из файла", "📄 从文件导入"),
        "📄 فایل" to Triple("📄 File", "📄 Файл", "📄 文件"),
        "📄 وارد کردن از فایل" to Triple("📄 Import from File", "📄 Импорт из файла", "📄 从文件导入"),
        "📋 کپی کل" to Triple("📋 Copy All", "📋 Копировать всё", "📋 复制全部"),
        "📡 پینگ سرور فعال" to Triple("📡 Ping Active Server", "📡 Пинг активного сервера", "📡 测试当前节点延迟"),
        "📷 اسکن / QR" to Triple("📷 Scan / QR", "📷 Скан / QR", "📷 扫码 / QR"),
        "📷 اسکن / عکس QR" to Triple("📷 Scan / QR Image", "📷 Скан / фото QR", "📷 扫码 / 导入二维码"),
        "🔌 حالت Proxy" to Triple("🔌 Proxy Mode", "🔌 Режим Proxy", "🔌 代理模式"),
        "🔍 جست و جو ریزالور" to Triple("🔍 Resolver Scanner", "🔍 Поиск резолверов", "🔍 搜索解析器"),
        "🔍 شروع جست و جو" to Triple("🔍 Start Scan", "🔍 Начать поиск", "🔍 开始扫描"),
        "🔗 اشتراک سرور فعال" to Triple("🔗 Share Active Server", "🔗 Поделиться сервером", "🔗 分享当前节点"),
        "🔗 لینک و QR" to Triple("🔗 Link & QR", "🔗 Ссылка и QR", "🔗 链接与二维码"),
        "🛡️ حالت VPN" to Triple("🛡️ VPN Mode", "🛡️ Режим VPN", "🛡️ VPN 模式"),
        "تنظیمات پروکسی ▴" to Triple("Proxy Settings ▴", "Настройки прокси ▴", "代理设置 ▴"),
        "تنظیمات پیشرفته ▴" to Triple("Advanced Settings ▴", "Расширенные настройки ▴", "高级设置 ▴"),
        "مشاهده پروفایل JSON فعال (پیشرفته) ▴" to Triple("View Active JSON Profile (Advanced) ▴", "Показать активный JSON-профиль (расш.) ▴", "查看当前 JSON 配置（高级）▴"),
        "تونل SSH روی DNS (اختیاری) ▴" to Triple("SSH over DNS Tunnel (optional) ▴", "SSH поверх DNS-туннеля (необяз.) ▴", "DNS 隧道叠加 SSH（可选）▴"),
        "تنظیمات پیشرفته SlipNet / Unbar (کد کشور، Fanout، QName، MTU) ▴" to Triple("Advanced SlipNet / Unbar Settings (Country, Fanout, QName, MTU) ▴", "Расширенные SlipNet / Unbar (страна, Fanout, QName, MTU) ▴", "SlipNet / Unbar 高级设置（国家、Fanout、QName、MTU）▴"),
        "بستن" to Triple("Close", "Закрыть", "关闭"),
        "ذخیره" to Triple("Save", "Сохранить", "保存"),
        "تأیید" to Triple("Confirm", "Подтвердить", "确认"),
        "انصراف" to Triple("Cancel", "Отмена", "取消"),
        "لغو" to Triple("Cancel", "Отмена", "取消"),
        "قطع اتصال" to Triple("Disconnect", "Отключить", "断开连接"),
        "متصل" to Triple("Connected", "Подключено", "已连接"),
        "متصل (Proxy)" to Triple("Connected (Proxy)", "Подключено (Proxy)", "已连接 (代理)"),
        "در حال اتصال" to Triple("Connecting", "Подключение", "连接中"),
        "در حال اتصال..." to Triple("Connecting...", "Подключение...", "正在连接..."),
        "غیرفعال" to Triple("Disabled", "Выключено", "已禁用"),
        "خاموش" to Triple("Off", "Выкл.", "关闭"),
        "روشن" to Triple("On", "Вкл.", "开启"),
        "ویرایش" to Triple("Edit", "Изменить", "编辑"),
        "کپی" to Triple("Copy", "Копировать", "复制"),
        "اشتراک‌گذاری" to Triple("Share", "Поделиться", "分享"),
        "تلاش مجدد" to Triple("Retry", "Повторить", "重试"),
        "در حال بررسی..." to Triple("Checking...", "Проверка...", "正在检查..."),
        "انتخاب لوکیشن" to Triple("Select Location", "Выбор локации", "选择地区"),
        "انتخاب پروتکل" to Triple("Select Protocol", "Выбор протокола", "选择协议"),
        "جستجو..." to Triple("Search...", "Поиск...", "搜索...")
    )

    private fun pick(triple: Triple<String, String, String>, lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> triple.first
        LANG_RU -> triple.second
        LANG_ZH -> triple.third
        else -> triple.first
    }

    fun normalizeLang(raw: String?): String {
        val code = raw?.trim()?.lowercase().orEmpty()
        return when {
            code.startsWith("en") -> LANG_EN
            code.startsWith("ru") -> LANG_RU
            code.startsWith("zh") -> LANG_ZH
            else -> LANG_FA
        }
    }

    fun isRtl(lang: String?): Boolean = normalizeLang(lang) == LANG_FA

    fun loadLang(context: Context): String {
        return try {
            normalizeLang(RamerSecurePrefs.open(context).getString(PREF_KEY_LANG, LANG_FA))
        } catch (_: Throwable) {
            LANG_FA
        }
    }

    fun saveLang(context: Context, lang: String): String {
        val normalized = normalizeLang(lang)
        try {
            RamerSecurePrefs.open(context)
                .edit()
                .putString(PREF_KEY_LANG, normalized)
                .apply()
        } catch (_: Throwable) {
        }
        return normalized
    }

    fun hasTranslation(text: String?): Boolean {
        if (text.isNullOrBlank()) return false
        val trimmed = text.trim()
        if (translations.containsKey(trimmed)) return true
        return prefixRules.any { trimmed.startsWith(it.first) }
    }

    fun tr(lang: String, faText: String): String {
        val norm = normalizeLang(lang)
        if (norm == LANG_FA || faText.isBlank()) return faText
        val trimmed = faText.trim()
        translations[trimmed]?.let { return pick(it, norm) }
        for ((prefix, repl) in prefixRules) {
            if (trimmed.startsWith(prefix)) {
                var rest = trimmed.removePrefix(prefix)
                for ((frag, fragRepl) in valueFragments) {
                    if (rest.contains(frag)) {
                        rest = rest.replace(frag, pick(fragRepl, norm))
                    }
                }
                return pick(repl, norm) + rest
            }
        }
        return faText
    }

    private fun matchesKnownVariant(current: String, originalFa: String): Boolean {
        if (current == originalFa) return true
        val triple = translations[originalFa.trim()]
        if (triple != null) {
            return current == triple.first || current == triple.second || current == triple.third
        }
        return current == tr(LANG_EN, originalFa) ||
            current == tr(LANG_RU, originalFa) ||
            current == tr(LANG_ZH, originalFa)
    }

    /**
     * Recursively translates all static TextView/Button/Switch/CheckBox texts and EditText hints
     * while preserving original Persian keys in WeakHashMaps for lossless multi-language switching.
     * Dynamic numbers/IPs/server names and user-typed EditText values are never overwritten.
     */
    fun applyToViewTree(root: View?, lang: String) {
        if (root == null) return
        val norm = normalizeLang(lang)
        try {
            if (root is TextView) {
                val hintCur = root.hint?.toString().orEmpty()
                if (hintCur.isNotEmpty()) {
                    val savedHint = origHints[root]
                    if (savedHint == null) {
                        if (hasTranslation(hintCur)) {
                            origHints[root] = hintCur
                            val mapped = tr(norm, hintCur)
                            if (mapped != hintCur) root.hint = mapped
                        }
                    } else if (hasTranslation(hintCur) && !matchesKnownVariant(hintCur, savedHint)) {
                        origHints[root] = hintCur
                        val mapped = tr(norm, hintCur)
                        if (mapped != hintCur) root.hint = mapped
                    } else if (matchesKnownVariant(hintCur, savedHint)) {
                        val mapped = tr(norm, savedHint)
                        if (mapped != hintCur) root.hint = mapped
                    }
                }

                // Never overwrite user-entered EditText content.
                if (root !is EditText) {
                    val textCur = root.text?.toString().orEmpty()
                    if (textCur.isNotEmpty()) {
                        val savedText = origTexts[root]
                        if (savedText == null) {
                            if (hasTranslation(textCur)) {
                                origTexts[root] = textCur
                                val mapped = tr(norm, textCur)
                                if (mapped != textCur) root.text = mapped
                            }
                        } else if (hasTranslation(textCur) && !matchesKnownVariant(textCur, savedText)) {
                            origTexts[root] = textCur
                            val mapped = tr(norm, textCur)
                            if (mapped != textCur) root.text = mapped
                        } else if (matchesKnownVariant(textCur, savedText)) {
                            val mapped = tr(norm, savedText)
                            if (mapped != textCur) root.text = mapped
                        }
                    }
                }
            }
            if (root is ViewGroup) {
                for (i in 0 until root.childCount) {
                    applyToViewTree(root.getChildAt(i), norm)
                }
            }
        } catch (_: Throwable) {
        }
    }

    fun headerSubtitle(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Matin Zero · Secure Shield"
        LANG_RU -> "Matin Zero · Надёжная защита"
        LANG_ZH -> "Matin Zero · 安全护盾"
        else -> "Matin Zero · سپر امن اتصال"
    }

    fun splashSubtitle(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Initializing secure Aurora core..."
        LANG_RU -> "Запуск защищённого ядра..."
        LANG_ZH -> "正在启动安全极光核心..."
        else -> "در حال آماده‌سازی هسته امن..."
    }

    fun navConnect(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connect"
        LANG_RU -> "Подкл."
        LANG_ZH -> "连接"
        else -> "اتصال"
    }

    fun navConfigs(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Configs"
        LANG_RU -> "Конфиги"
        LANG_ZH -> "配置"
        else -> "کانفیگ‌ها"
    }

    fun navSettings(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Settings"
        LANG_RU -> "Настр."
        LANG_ZH -> "设置"
        else -> "تنظیمات"
    }

    fun btnConnect(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connect"
        LANG_RU -> "Подключить"
        LANG_ZH -> "连接"
        else -> "اتصال"
    }

    fun btnCancel(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Cancel"
        LANG_RU -> "Отмена"
        LANG_ZH -> "取消"
        else -> "لغو"
    }

    fun btnDisconnect(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Disconnect"
        LANG_RU -> "Отключить"
        LANG_ZH -> "断开连接"
        else -> "قطع اتصال"
    }

    fun statusReady(lang: String, proto: String, proxySuffix: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Ready to connect ($proto$proxySuffix)"
        LANG_RU -> "Готово к подключению ($proto$proxySuffix)"
        LANG_ZH -> "准备就绪 ($proto$proxySuffix)"
        else -> "آماده اتصال ($proto$proxySuffix)"
    }

    fun statusConnecting(lang: String, proto: String, proxySuffix: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connecting to $proto$proxySuffix..."
        LANG_RU -> "Подключение к $proto$proxySuffix..."
        LANG_ZH -> "正在连接 $proto$proxySuffix..."
        else -> "در حال اتصال به $proto$proxySuffix..."
    }

    fun statusConnected(lang: String, proto: String, proxySuffix: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connected & Protected ($proto$proxySuffix)"
        LANG_RU -> "Подключено и защищено ($proto$proxySuffix)"
        LANG_ZH -> "已安全连接 ($proto$proxySuffix)"
        else -> "متصل و ایمن ($proto$proxySuffix)"
    }

    fun statusPreparingCore(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Preparing secure core..."
        LANG_RU -> "Подготовка защищённого ядра..."
        LANG_ZH -> "正在准备安全核心..."
        else -> "در حال آماده‌سازی هسته اتصال..."
    }

    fun chipReady(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Ready"
        LANG_RU -> "Готово"
        LANG_ZH -> "就绪"
        else -> "آماده"
    }

    fun chipConnecting(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connecting"
        LANG_RU -> "Подключение"
        LANG_ZH -> "连接中"
        else -> "در حال اتصال"
    }

    fun chipConnected(lang: String, isProxy: Boolean): String = when (normalizeLang(lang)) {
        LANG_EN -> if (isProxy) "Connected (Proxy)" else "Connected"
        LANG_RU -> if (isProxy) "Подключено (Proxy)" else "Подключено"
        LANG_ZH -> if (isProxy) "已连接 (代理)" else "已连接"
        else -> if (isProxy) "متصل (Proxy)" else "متصل"
    }

    fun themeCardTitle(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Appearance (Night / Day)"
        LANG_RU -> "Оформление (Ночь / День)"
        LANG_ZH -> "外观主题（深色 / 浅色）"
        else -> "ظاهر و تم اپلیکیشن (شب / روز)"
    }

    fun themeCardDesc(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Night mode is active by default. Switch to Day mode anytime."
        LANG_RU -> "Ночной режим включён по умолчанию. Вы можете переключиться в любой момент."
        LANG_ZH -> "默认启用深色模式，可随时切换为浅色模式。"
        else -> "حالت شب (تیره) به‌صورت پیش‌فرض فعال است؛ می‌توانید هر زمان به حالت روز (روشن) تغییر دهید."
    }

    fun themeNightBtn(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "🌙 Night (Default)"
        LANG_RU -> "🌙 Ночь (по умолч.)"
        LANG_ZH -> "🌙 深色（默认）"
        else -> "🌙 حالت شب (پیش‌فرض)"
    }

    fun themeDayBtn(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "☀️ Day Mode"
        LANG_RU -> "☀️ Дневной"
        LANG_ZH -> "☀️ 浅色模式"
        else -> "☀️ حالت روز"
    }

    fun langCardTitle(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "App Language"
        LANG_RU -> "Язык приложения"
        LANG_ZH -> "应用语言"
        else -> "زبان برنامه"
    }

    fun langCardDesc(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Choose your preferred display language. Changes apply instantly."
        LANG_RU -> "Выберите удобный язык интерфейса. Изменения применяются сразу."
        LANG_ZH -> "选择您偏好的界面语言，更改将立即生效。"
        else -> "زبان نمایش برنامه را بین فارسی، انگلیسی، روسی و چینی انتخاب کنید."
    }

    fun langChangedBanner(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "✓ Language switched to English"
        LANG_RU -> "✓ Язык изменён на русский"
        LANG_ZH -> "✓ 语言已切换为中文"
        else -> "✓ زبان برنامه به فارسی تغییر کرد"
    }

    fun notifConnecting(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connecting..."
        LANG_RU -> "Подключение..."
        LANG_ZH -> "正在连接..."
        else -> "در حال اتصال..."
    }

    fun notifConnectedTitle(lang: String, modeLabel: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connected ✅ · $modeLabel"
        LANG_RU -> "Подключено ✅ · $modeLabel"
        LANG_ZH -> "已连接 ✅ · $modeLabel"
        else -> "وصل شد ✅ · $modeLabel"
    }

    fun notifConnectedSubtitle(lang: String, serverName: String, downStr: String, upStr: String): String =
        when (normalizeLang(lang)) {
            LANG_EN -> "Connected ($serverName) · ↓ $downStr · ↑ $upStr"
            LANG_RU -> "Подкл. ($serverName) · ↓ $downStr · ↑ $upStr"
            LANG_ZH -> "已连接 ($serverName) · ↓ $downStr · ↑ $upStr"
            else -> "متصل ($serverName) · ↓ $downStr · ↑ $upStr"
        }

    fun notifActionLabel(lang: String, isConnected: Boolean): String = when (normalizeLang(lang)) {
        LANG_EN -> if (isConnected) "Disconnect" else "Cancel"
        LANG_RU -> if (isConnected) "Отключить" else "Отмена"
        LANG_ZH -> if (isConnected) "断开" else "取消"
        else -> if (isConnected) "قطع اتصال" else "لغو"
    }

    fun noDataRestartTitle(lang: String, modeLabel: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Auto-restarting · $modeLabel"
        LANG_RU -> "Автоперезапуск · $modeLabel"
        LANG_ZH -> "自动重连中 · $modeLabel"
        else -> "راه‌اندازی مجدد خودکار · $modeLabel"
    }

    fun noDataRestartBody(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "No data received for 15 seconds — restarting connection..."
        LANG_RU -> "Нет данных 15 сек — перезапуск подключения..."
        LANG_ZH -> "15 秒未收到数据，正在重启连接..."
        else -> "دیتا دریافت نشد (۱۵ ثانیه) — در حال راه‌اندازی مجدد اتصال..."
    }
}
