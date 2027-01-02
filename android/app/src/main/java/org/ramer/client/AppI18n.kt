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
        "Beast Mode (۵۰ Worker)" to Triple("Beast Mode (Workers)", "Beast Mode (воркеры)", "极速模式（并发线程）"),
        "Beast Mode (ورکر موازی)" to Triple("Beast Mode (Parallel Workers)", "Beast Mode (Параллельные воркеры)", "极速模式（并发线程）"),
        "Bridge IP:PORT FINGERPRINT (اختیاری)" to Triple("Bridge IP:PORT FINGERPRINT (optional)", "Bridge IP:PORT FINGERPRINT (необязательно)", "Bridge IP:PORT FINGERPRINT（可选）"),
        "DNS دلخواه (Custom DNS)" to Triple("Custom DNS", "Свой DNS", "自定义 DNS"),
        "DPI عادی" to Triple("Normal DPI", "Обычный DPI", "常规 DPI"),
        "Deep Scan (اسکن عمیق Aether)" to Triple("Deep Scan (Aether Deep Scan)", "Deep Scan (глубокое сканирование Aether)", "深度扫描（Aether 深度扫描）"),
        "Deep Scan (اسکن عمیق CDN)" to Triple("Deep Scan (CDN Deep Scan)", "Deep Scan (глубокое сканирование CDN)", "深度扫描（CDN 深度扫描）"),
        "Scan mode (حالت اسکن)" to Triple("Scan mode", "Режим сканирования", "扫描模式"),
        "متعادل بین سرعت کشف IP و دقت بررسی" to Triple("Balanced speed and endpoint verification", "Баланс скорости поиска и точности проверки", "兼顾 IP 发现速度与验证准确度"),
        "تعداد ورکر Beast Mode" to Triple("Beast Mode Workers", "Воркеры Beast Mode", "Beast Mode 并发线程数"),
        "تلاش همزمان با ۲۰ تا ۱۵۰ ورکر موازی برای اتصال سریع در فیلترینگ سنگین" to Triple("Concurrent 20–150 worker dialer for fast connection under heavy censorship.", "20–150 параллельных воркеров для быстрого подключения при жёсткой блокировке.", "20–150 线程并发连接，在强封锁环境下快速建立通道。"),
        "⚠️ بالای ۱۰۰ ورکر ممکن است باعث داغ شدن گوشی، مصرف باتری بالا و فشار پردازنده شود." to Triple("⚠️ 100+ workers may overheat your phone, drain battery, and raise CPU load.", "⚠️ 100+ воркеров могут вызывать нагрев, расход батареи и нагрузку на CPU.", "⚠️ 100+ 线程可能导致手机发热、耗电加快并增加 CPU 负载。"),
        "حالت خودکار (Auto) · آماده اتصال با Beast Mode و تست همه کشورها" to Triple("Auto mode · Ready with Beast Mode & multi-country probing", "Авторежим · Готово (Beast Mode, все страны)", "自动模式 · 已就绪（Beast Mode 与多国探测）"),
        "ورود و ثبت دائمی اکانت" to Triple("Sign In & Save Account", "Войти и сохранить аккаунт", "登录并保存账户"),
        "نمایش" to Triple("Show", "Показать", "显示"),
        "مخفی" to Triple("Hide", "Скрыть", "隐藏"),
        "مدیریت مخازن رایگان (Free)" to Triple("Manage Free Repositories", "Управление бесплатными базами", "管理免费节点库"),
        "هندشیک H3 خارجی (handshake-via)" to Triple("External H3 Handshake (handshake-via)", "Внешнее рукопожатие H3 (handshake-via)", "外部 H3 握手（handshake-via）"),
        "موتور ضدافت سرعت (Turbo Steady)" to Triple("Anti-Drop Engine (Turbo Steady)", "Движок стабильности (Turbo Steady)", "防掉线引擎（Turbo Steady）"),
        "زیرپروتکل اتصال مستقیم (Direct)" to Triple("Direct Sub-protocol", "Прямой подпротокол", "直连子协议"),
        "نوع رکورد کوئری DNS" to Triple("DNS Query Record Type", "Тип записи DNS-запроса", "DNS 查询记录类型"),
        "حالت TCP-DNS پورت ۵۳" to Triple("TCP-DNS Port 53 Mode", "Режим TCP-DNS порт 53", "TCP-DNS 53 端口模式"),
        "کشور استخر کشف خودکار Soar / SlipNet" to Triple("Auto-Discovery Pool Country (Soar / SlipNet)", "Страна пула автопоиска (Soar / SlipNet)", "自动发现池国家（Soar / SlipNet）"),
        "نحوه توزیع روی ریزالورها" to Triple("Resolver Distribution Strategy", "Распределение по резолверам", "解析器负载策略"),
        "منبع لیست کشف ریزالور" to Triple("Resolver Discovery Source", "Источник списка резолверов", "解析器发现来源"),
        "منبع جستجوی ریزالور" to Triple("Resolver Search Source", "Источник поиска резолверов", "解析器搜索来源"),
        "تعداد رشته‌های همزمان جستجو" to Triple("Concurrent Search Threads", "Потоки параллельного поиска", "并发搜索线程数"),
        "پاسخ جستجوگر قابل خواندن نبود." to Triple("Could not parse scanner response.", "Не удалось прочитать ответ сканера.", "无法解析扫描结果。"),
        "ابتدا یک سرور DNS انتخاب کنید و دامنه NS را وارد نمایید." to Triple("Select a DNS server and enter an NS domain first.", "Сначала выберите DNS-сервер и введите домен NS.", "请先选择 DNS 服务器并输入 NS 域名。"),
        "پاسخ تست پینگ کانفیگ قابل خواندن نبود." to Triple("Could not read config ping response.", "Не удалось прочитать ответ пинга.", "无法读取配置延迟结果。"),
        "لطفاً یک IPv4 یا رنج CIDR معتبر وارد کنید (مثلاً 178.22.122.100 یا 178.22.122.0/24)." to Triple("Enter a valid IPv4 or CIDR range (e.g. 178.22.122.100 or 178.22.122.0/24).", "Введите корректный IPv4 или CIDR (напр. 178.22.122.100 или 178.22.122.0/24).", "请输入有效的 IPv4 或 CIDR 网段（如 178.22.122.100 或 178.22.122.0/24）。"),
        "این ریزالور قبلاً اضافه شده است." to Triple("This resolver is already added.", "Этот резолвер уже добавлен.", "该解析器已添加。"),
        "تغییر موتور، دامنه، پارامترهای SlipNet/SSH و مدیریت ریزالورهای این سرور" to Triple("Edit engine, domain, SlipNet/SSH params, and resolvers for this server", "Изменить движок, домен, SlipNet/SSH и резолверы", "修改此服务器的引擎、域名、SlipNet/SSH 参数与解析器"),
        "لطفاً ابتدا لینک یا فایل تنظیمات DNS را وارد کنید." to Triple("Enter a DNS link or config file first.", "Сначала введите ссылку или файл DNS.", "请先输入 DNS 链接或配置文件。"),
        "وارد کردن کد QR" to Triple("Import QR Code", "Импорт QR-кода", "导入二维码"),
        "می‌توانید تصویر QR را از گالری انتخاب کنید یا با دوربین گوشی اسکن کنید:" to Triple("Pick a QR image from your gallery or scan with the camera:", "Выберите QR из галереи или отсканируйте камерой:", "从相册选择二维码图片或使用相机扫描："),
        "📷 عکس گرفتن از QR با دوربین" to Triple("📷 Scan QR with Camera", "📷 Сканировать камерой", "📷 使用相机扫描二维码"),
        "🖼️ انتخاب تصویر QR از گالری" to Triple("🖼️ Pick QR from Gallery", "🖼️ Выбрать QR из галереи", "🖼️ 从相册选择二维码"),
        "منبع: فایل / لیست سفارشی" to Triple("Source: File / Custom List", "Источник: файл / свой список", "来源：文件 / 自定义列表"),
        "حجم متن برای تولید QR زیاد است؛ از لینک استفاده کنید." to Triple("Config text is too large for a QR code; share the link instead.", "Текст слишком большой для QR; поделитесь ссылкой.", "配置内容过大无法生成二维码，请改用链接分享。"),
        "کپی لینک کانفیگ" to Triple("Copy Config Link", "Копировать ссылку", "复制配置链接"),
        "کانال‌های رسمی RAM VPN" to Triple("Official RAM VPN Channels", "Официальные каналы RAM VPN", "RAM VPN 官方频道"),
        "حمایت مالی از پروژه (شبکه ترون TRX / TRC20)" to Triple("Support the Project (TRON TRX / TRC20)", "Поддержать проект (TRON TRX / TRC20)", "支持项目（TRON TRX / TRC20）"),
        "با حمایت مالی به توسعه و پایداری رایگان RAM VPN کمک می‌کنید:" to Triple("Your support helps keep RAM VPN free and reliable:", "Ваша поддержка помогает развивать бесплатный RAM VPN:", "您的支持有助于保持 RAM VPN 免费与稳定："),
        "کپی آدرس ولت ترون" to Triple("Copy TRON Wallet Address", "Копировать адрес TRON", "复制 TRON 钱包地址"),
        "لینک کانفیگ را وارد کنید تا مشخصات خودکار بررسی شود." to Triple("Paste a config link to inspect it automatically.", "Вставьте ссылку конфига для автоматической проверки.", "粘贴配置链接以自动解析详情。"),
        "لطفاً آدرس لینک اشتراک را وارد کنید." to Triple("Enter a subscription URL first.", "Введите URL подписки.", "请先输入订阅链接。"),
        "تازه‌سازی" to Triple("Refresh", "Обновить", "刷新"),
        "هنوز کانفیگ دستی ذخیره نشده است؛ دکمه «چسباندن لینک یا JSON» را بزنید." to Triple("No manual configs saved yet. Tap \"Paste Link or JSON\".", "Ручных конфигов пока нет. Нажмите «Вставить ссылку или JSON».", "暂无手动配置，请点击“粘贴链接或 JSON”。"),
        "هنوز سرور IKEv2 ذخیره نشده است؛ مشخصات را وارد کرده و «ذخیره در لیست سرورها» را بزنید." to Triple("No IKEv2 servers saved yet. Fill in the details and tap \"Save to Server List\".", "Серверов IKEv2 пока нет. Заполните поля и сохраните.", "暂无 IKEv2 服务器，请填写信息并点击“保存到服务器列表”。"),
        "بهترین‌ها" to Triple("Best", "Лучшие", "最佳"),
        "تست روی سرور" to Triple("Test on Server", "Тест на сервере", "在服务器上测试"),
        "ارتباط با کلودفلر برای دریافت کلید MASQUE / WireGuard" to Triple("Contacting Cloudflare to fetch MASQUE / WireGuard keys", "Связь с Cloudflare для получения ключей MASQUE / WireGuard", "正在联系 Cloudflare 获取 MASQUE / WireGuard 密钥"),
        "ورود به اکانت Firefox" to Triple("Sign in to Firefox Account", "Вход в аккаунт Firefox", "登录 Firefox 账户"),
        "اکانت فایرفاکس ندارید؟ کلیک کنید" to Triple("Don't have a Firefox account? Sign up", "Нет аккаунта Firefox? Создать", "没有 Firefox 账户？点击注册"),
        "وارد کردن کد امنیتی لغو شد." to Triple("Security captcha cancelled.", "Ввод капчи отменён.", "已取消验证码输入。"),
        "لطفاً یک ایمیل معتبر فایرفاکس وارد کنید." to Triple("Enter a valid Firefox email address.", "Введите корректный email Firefox.", "请输入有效的 Firefox 邮箱。"),
        "کد تایید ارسال‌شده به ایمیل را وارد کنید." to Triple("Enter the verification code sent to your email.", "Введите код подтверждения из письма.", "请输入发送到邮箱的验证码。"),
        "کد امنیتی (CAPTCHA)" to Triple("Security Code (CAPTCHA)", "Код безопасности (CAPTCHA)", "安全验证码（CAPTCHA）"),
        "در حال دریافت تصویر امنیتی..." to Triple("Loading captcha image...", "Загрузка капчи...", "正在加载验证码..."),
        "حساس به حروف کوچک و بزرگ (مثلاً a ≠ A)" to Triple("Case-sensitive (e.g. a ≠ A)", "Учитывается регистр (напр. a ≠ A)", "区分大小写（例如 a ≠ A）"),
        "ادامه" to Triple("Continue", "Продолжить", "继续"),
        "لطفاً حروف داخل تصویر را وارد کنید." to Triple("Enter the characters shown in the image.", "Введите символы с изображения.", "请输入图片中的字符。"),
        "تصویر امنیتی از سرور دریافت نشد." to Triple("Could not load captcha from server.", "Не удалось получить капчу от сервера.", "无法从服务器获取验证码。"),
        "مرورگر گوشی / ثبت دستی توکن" to Triple("Browser / Manual Token", "Браузер / токен вручную", "浏览器 / 手动输入令牌"),
        "ثبت دستی کد / لینک بازگشت" to Triple("Paste Code / Redirect URL", "Вставить код / ссылку", "手动粘贴授权码 / 回调链接"),
        "باز کردن اکانت Mozilla" to Triple("Open Mozilla Account", "Открыть аккаунт Mozilla", "打开 Mozilla 账户"),
        "کپی لینک" to Triple("Copy Link", "Копировать ссылку", "复制链接"),
        "ورود با اشتراک پولی Mozilla VPN (فقط اگر اشتراک فعال دارید)" to Triple("Sign in with paid Mozilla VPN subscription (if you have one)", "Вход с платной подпиской Mozilla VPN", "使用付费 Mozilla VPN 订阅登录（如已有）"),
        "مرورگر به‌صورت خودکار باز نشد؛ لینک ورود کپی شد. آن را در مرورگر گوشی باز کنید." to Triple("Browser did not open automatically; sign-in link copied.", "Браузер не открылся; ссылка входа скопирована.", "无法自动打开浏览器，登录链接已复制。"),
        "لینک بازگشت مرورگر، کد یا توکن را وارد کنید." to Triple("Paste the browser redirect URL, code, or token.", "Вставьте ссылку возврата, код или токен.", "请输入浏览器回调链接、授权码或令牌。"),
        "هنوز سرور IKEv2 ذخیره نشده است. روی آیکون چرخ‌دنده بزنید و سرور جدید اضافه کنید." to Triple("No IKEv2 servers saved yet. Open Settings to add one.", "Серверов IKEv2 пока нет. Откройте настройки, чтобы добавить.", "暂无 IKEv2 服务器，请点击设置添加新服务器。"),
        "انتخاب سریع سرور V2Ray / Xray" to Triple("Quick V2Ray / Xray Server Picker", "Быстрый выбор V2Ray / Xray", "快速选择 V2Ray / Xray 服务器"),
        "در این بخش هنوز سروری موجود نیست." to Triple("No servers in this group yet.", "В этом разделе пока нет серверов.", "此分组暂无服务器。"),
        "اضافه کردن دستی کانفیگ" to Triple("Add Config Manually", "Добавить конфиг вручную", "手动添加配置"),
        "نکته: نسخه‌های ۱ تا ۵ (مطابق با استاندارد sing-box و Surge) پشتیبانی می‌شوند." to Triple("Note: Snell v1–v5 (sing-box & Surge compatible) are supported.", "Примечание: поддерживаются Snell v1–v5 (совместимо с sing-box и Surge).", "注意：支持 Snell v1–v5（兼容 sing-box 与 Surge）。"),
        "Snell v1–v5 (پشتیبانی بومی RAM)" to Triple("Snell v1–v5 (Native RAM Support)", "Snell v1–v5 (нативная поддержка RAM)", "Snell v1–v5（RAM 原生支持）"),
        "Allow Insecure (نادیده گرفتن بررسی گواهی TLS)" to Triple("Allow Insecure (skip TLS certificate check)", "Allow Insecure (пропускать проверку TLS)", "允许不安全连接（跳过 TLS 证书校验）"),
        "ذخیره کانفیگ" to Triple("Save Config", "Сохранить конфиг", "保存配置"),
        "کد کامل کانفیگ (JSON):" to Triple("Full Config JSON:", "Полный JSON конфига:", "完整配置（JSON）："),
        "حریم خصوصی و قوانین استفاده از WARP و Psiphon" to Triple("Privacy & Terms for WARP and Psiphon", "Конфиденциальность и правила WARP/Psiphon", "WARP 与 Psiphon 隐私及使用条款"),
        "مخالفم" to Triple("Decline", "Отклонить", "不同意"),
        "موافقم و ادامه" to Triple("Agree & Continue", "Принять и продолжить", "同意并继续"),
        "وارد کردن سرور از طریق لینک ikev2://" to Triple("Import Server via ikev2:// Link", "Импорт сервера по ссылке ikev2://", "通过 ikev2:// 链接导入服务器"),
        "فرمت استاندارد: ikev2://user:pass@host:4500/?identity=...&autoca=true#Name" to Triple("Format: ikev2://user:pass@host:4500/?identity=...&autoca=true#Name", "Формат: ikev2://user:pass@host:4500/?identity=...&autoca=true#Name", "格式：ikev2://user:pass@host:4500/?identity=...&autoca=true#Name"),
        "چسباندن" to Triple("Paste", "Вставить", "粘贴"),
        "تایید و افزودن سرور" to Triple("Confirm & Add Server", "Добавить сервер", "确认并添加服务器"),
        "سرور ذخیره‌شده پرسرعت و پایدار فعال است" to Triple("Saved fast & stable server is active", "Сохранённый быстрый сервер активен", "已启用的高速稳定节点生效中"),
        "نیاز به اتصال مجدد" to Triple("Reconnect Required", "Требуется переподключение", "需要重新连接"),
        "تأیید و اتصال مجدد" to Triple("Confirm & Reconnect", "Переподключить", "确认并重连"),
        "تست پینگ و پایداری همه (۳ تا ۳ تا) ↻" to Triple("Ping & Stability Test All (5×) ↻", "Тест пинга и стабильности (5×) ↻", "全部延迟与稳定性测试（5 并发）↻"),
        "تست پینگ و پایداری همه (۵ تا ۵ تا) ↻" to Triple("Ping & Stability Test All (5×) ↻", "Тест пинга и стабильности (5×) ↻", "全部延迟与稳定性测试（5 并发）↻"),
        "هنوز سروری آماده نشده است..." to Triple("No servers ready yet...", "Серверы пока не готовы...", "暂无可用服务器..."),
        "نمایش برنامه‌های سیستمی" to Triple("Show System Apps", "Показать системные приложения", "显示系统应用"),
        "پاک کردن انتخاب‌ها" to Triple("Clear Selection", "Сбросить выбор", "清除选择"),
        "تأیید و ذخیره" to Triple("Confirm & Save", "Сохранить", "确认并保存"),
        "در حال دریافت لیست برنامه‌های نصب‌شده..." to Triple("Loading installed apps...", "Загрузка списка приложений...", "正在读取已安装应用..."),
        "برنامه‌ای با این مشخصات یافت نشد." to Triple("No matching apps found.", "Приложения не найдены.", "未找到匹配的应用。"),
        "انتخاب لوکیشن Firefox VPN" to Triple("Select Firefox VPN Location", "Выбор локации Firefox VPN", "选择 Firefox VPN 地区"),
        "برای تست تأخیر واقعی TLS سرورها، روی «تست پینگ» بزنید." to Triple("Tap \"Ping Test\" to measure real TLS latency.", "Нажмите «Пинг-тест» для проверки задержки TLS.", "点击“延迟测试”以测量真实 TLS 延迟。"),
        "موردی یافت نشد." to Triple("No items found.", "Ничего не найдено.", "未找到相关项。"),
        "✓ فعال" to Triple("✓ Active", "✓ Активно", "✓ 已启用"),
        "ویرایش" to Triple("Edit", "Изменить", "编辑"),
        "ویرایش سرور IKEv2" to Triple("Edit IKEv2 Server", "Изменить сервер IKEv2", "编辑 IKEv2 服务器"),
        "حذف کانفیگ" to Triple("Delete Config", "Удалить конфиг", "删除配置"),
        "حذف سرور" to Triple("Delete Server", "Удалить сервер", "删除服务器"),
        "کپی لینک (URI)" to Triple("Copy Link (URI)", "Копировать ссылку (URI)", "复制链接（URI）"),
        "کپی JSON" to Triple("Copy JSON", "Копировать JSON", "复制 JSON"),
        "QR کد" to Triple("QR Code", "QR-код", "二维码"),
        "بستن" to Triple("Close", "Закрыть", "关闭"),
        "انصراف" to Triple("Cancel", "Отмена", "取消"),
        "پینگ" to Triple("Ping", "Пинг", "延迟"),
        "نامعتبر" to Triple("Invalid", "Неверно", "无效"),
        "ناقص" to Triple("Incomplete", "Неполно", "不完整"),
        "خطا" to Triple("Error", "Ошибка", "错误"),
        "ناموفق" to Triple("Failed", "Ошибка", "失败"),
        "در حال تست..." to Triple("Testing...", "Тест...", "测试中..."),
        "انتخاب" to Triple("Use", "Выбрать", "使用"),
        "دستی" to Triple("Manual", "Вручную", "手动"),
        "رایگان" to Triple("Free", "Бесплатно", "免费"),
        "اشتراک" to Triple("Subscription", "Подписка", "订阅"),
        "اشتراک ذخیره شده V2Ray" to Triple("Saved V2Ray Subscription", "Сохранённая подписка V2Ray", "已保存的 V2Ray 订阅"),
        "لینک اشتراک فعال · بروزرسانی هوشمند" to Triple("Active subscription link · smart refresh", "Активная подписка · умное обновление", "有效订阅链接 · 智能更新"),
        "نامحدود" to Triple("Unlimited", "Безлимит", "无限"),
        "منقضی" to Triple("Expired", "Истекла", "已过期"),
        "دستی (Manual)" to Triple("Manual", "Вручную", "手动"),
        "توربو خودکار (۵ تونل + چرخش لبه + ضدافت هوشمند)" to Triple("Auto Turbo (5 tunnels + edge rotation + anti-drop)", "Авто Турбо (5 туннелей + ротация узлов + защита от обрывов)", "自动极速（5 隧道 + 边缘轮换 + 智能防掉线）"),
        "هیبرید کامل (TLS + CDN + Shadowsocks + QUIC)" to Triple("Full Hybrid (TLS + CDN + Shadowsocks + QUIC)", "Полный гибрид (TLS + CDN + Shadowsocks + QUIC)", "全协议混合（TLS + CDN + Shadowsocks + QUIC）"),
        "چند-CDN همزمان (Fastly + Akamai + Cloudflare)" to Triple("Multi-CDN (Fastly + Akamai + Cloudflare)", "Мульти-CDN (Fastly + Akamai + Cloudflare)", "多 CDN 并发（Fastly + Akamai + Cloudflare）"),
        "ترکیب پرسرعت TLS-OSSH + QUIC + Shadowsocks" to Triple("Fast Combo (TLS-OSSH + QUIC + Shadowsocks)", "Быстрый набор (TLS-OSSH + QUIC + Shadowsocks)", "高速组合（TLS-OSSH + QUIC + Shadowsocks）"),
        "Shadowsocks + TLS + Meek (ضدسانسور پایدار)" to Triple("Shadowsocks + TLS + Meek (Stable Stealth)", "Shadowsocks + TLS + Meek (Стабильный обход)", "Shadowsocks + TLS + Meek（稳定抗审查）"),
        "Meek چندلبه ضدتراتل اپراتور" to Triple("Multi-Edge Meek (Anti-Throttle)", "Meek (несколько узлов, анти-троттлинг)", "多边缘 Meek（防运营商限速）"),
        "خودکار مستقیم (TLS-OSSH + Shadowsocks + Meek)" to Triple("Auto Direct (TLS-OSSH + Shadowsocks + Meek)", "Авто прямое (TLS-OSSH + Shadowsocks + Meek)", "自动直连（TLS-OSSH + Shadowsocks + Meek）"),
        "TLS-OSSH مستقیم (استتار HTTPS بدون CDN)" to Triple("Direct TLS-OSSH (HTTPS stealth, no CDN)", "Прямой TLS-OSSH (маскировка HTTPS без CDN)", "直连 TLS-OSSH（HTTPS 伪装，无 CDN）"),
        "OSSH مستقیم (کم‌تاخیر و سبک)" to Triple("Direct OSSH (Low latency & lightweight)", "Прямой OSSH (низкая задержка и лёгкий)", "直连 OSSH（低延迟轻量）"),
        "Meek Session-Ticket (استتار TLS مدرن)" to Triple("Meek Session-Ticket (Modern TLS stealth)", "Meek Session-Ticket (современный TLS)", "Meek Session-Ticket（现代 TLS 伪装）"),
        "Shadowsocks-OSSH (رمزنگاری سبک)" to Triple("Shadowsocks-OSSH (Lightweight encryption)", "Shadowsocks-OSSH (лёгкое шифрование)", "Shadowsocks-OSSH（轻量加密）"),
        "Unfronted Meek (HTTP مستقیم)" to Triple("Unfronted Meek (Direct HTTP)", "Unfronted Meek (прямой HTTP)", "Unfronted Meek（直连 HTTP）"),
        "QUIC-OSSH مستقیم (UDP ضدفیلتر)" to Triple("Direct QUIC-OSSH (Anti-filter UDP)", "Прямой QUIC-OSSH (UDP обход)", "直连 QUIC-OSSH（UDP 抗封锁）"),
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
        "تلاش همزمان با ۵۰ ورکر موازی برای اتصال سریع در فیلترینگ سنگین" to Triple("Concurrent worker dialer for fast connection under heavy censorship.", "Параллельные воркеры для быстрого подключения при жёсткой блокировке.", "多线程并发连接，在强封锁环境下快速建立通道。"),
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
        "حالت خودکار (Auto) · آماده اتصال با Beast Mode (۵۰ Worker) و تست همه کشورها" to Triple("Auto mode · Ready with Beast Mode & multi-country probing", "Авторежим · Готово (Beast Mode, все страны)", "自动模式 · 已就绪（Beast Mode 与多国探测）"),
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
        "جستجو..." to Triple("Search...", "Поиск...", "搜索..."),
        "انتخاب پروتکل انتقال Firefox" to Triple("Select Firefox Transport", "Выбор транспорта Firefox", "选择 Firefox 传输协议"),
        "انتخاب کشور Psiphon" to Triple("Select Psiphon Country", "Выбор страны Psiphon", "选择 Psiphon 地区"),
        "انتخاب کشور و سرور Psiphon" to Triple("Select Psiphon Country & Server", "Выбор страны и сервера Psiphon", "选择 Psiphon 地区与节点"),
        "انتخاب کشور خروجی Tor" to Triple("Select Tor Exit Country", "Выбор страны выхода Tor", "选择 Tor 出口国家"),
        "انتخاب نوع تونل Tor" to Triple("Select Tor Tunnel Type", "Выбор типа туннеля Tor", "选择 Tor 隧道类型"),
        "انتخاب کشور خروجی Gool (NAT64)" to Triple("Select Gool Exit Country (NAT64)", "Выбор страны выхода Gool (NAT64)", "选择 Gool 出口国家（NAT64）"),
        "انتخاب پروتکل Aether (MASQUE / WireGuard)" to Triple("Select Aether Protocol (MASQUE / WireGuard)", "Выбор протокола Aether", "选择 Aether 协议（MASQUE / WireGuard）"),
        "انتخاب بستر انتقال (Transport)" to Triple("Select Transport", "Выбор транспорта", "选择传输协议"),
        "انتخاب بستر انتقال DNS" to Triple("Select DNS Transport", "Выбор транспорта DNS", "选择 DNS 传输协议"),
        "انتخاب افتتاحگر H3 (رفع قطع UDP)" to Triple("Select H3 Opener (UDP Fix)", "Выбор H3 Opener (фикс UDP)", "选择 H3 启动方式（UDP 修复）"),
        "انتخاب آی‌پی تمیز کلودفلر IPv4/IPv6 (Aether / MASQUE)" to Triple("Select Clean Cloudflare IPv4/IPv6 (Aether / MASQUE)", "Выбор чистого IP Cloudflare", "选择优选 Cloudflare IPv4/IPv6"),
        "انتخاب مخزن" to Triple("Select Pool", "Выбор пула", "选择节点池"),
        "انتخاب برنامه‌ها ▾" to Triple("Select Apps ▾", "Выбор приложений ▾", "选择应用 ▾"),
        "پروتکل CDN Fronting" to Triple("CDN Fronting Protocol", "Протокол CDN Fronting", "CDN 前置协议"),
        "شبکه CDN Fronting (موتور شیر و خورشید)" to Triple("CDN Fronting Network", "Сеть CDN Fronting", "CDN 前置网络"),
        "تنظیم DNS" to Triple("DNS Settings", "Настройки DNS", "DNS 设置"),
        "تغییر سرور" to Triple("Switch Server", "Сменить сервер", "切换服务器"),
        "تغییر کشور" to Triple("Switch Country", "Сменить страну", "切换国家"),
        "انتخاب‌شده" to Triple("Selected", "Выбрано", "已选择"),
        "تست" to Triple("Test", "Тест", "测试"),
        "تست مجدد" to Triple("Retest", "Повторить тест", "重测"),
        "تست پینگ ↻" to Triple("Ping Test ↻", "Пинг-тест ↻", "测速 ↻"),
        "خطای پینگ · تلاش مجدد ↻" to Triple("Ping error · Retry ↻", "Ошибка пинга · Повтор ↻", "测速失败 · 重试 ↻"),
        "خطا" to Triple("Error", "Ошибка", "错误"),
        "تایم‌اوت" to Triple("Timeout", "Тайм-аут", "超时"),
        "پاسخی دریافت نشد" to Triple("No response received", "Ответ не получен", "无响应"),
        "پینگ" to Triple("Ping", "Пинг", "延迟"),
        "قطع" to Triple("Disconnected", "Отключено", "已断开"),
        "در حال توقف..." to Triple("Stopping...", "Остановка...", "正在停止..."),
        "در حال بروزرسانی..." to Triple("Updating...", "Обновление...", "正在更新..."),
        "در حال دریافت..." to Triple("Fetching...", "Загрузка...", "正在获取..."),
        "در حال تست..." to Triple("Testing...", "Тестирование...", "正在测试..."),
        "در حال جستجوی زنده..." to Triple("Scanning live...", "Живое сканирование...", "正在实时扫描..."),
        "در حال ثبت حساب Aether..." to Triple("Registering Aether account...", "Регистрация аккаунта Aether...", "正在注册 Aether 账户..."),
        "در حال ورود به Mozilla Accounts..." to Triple("Signing into Mozilla Accounts...", "Вход в Mozilla Accounts...", "正在登录 Mozilla 账户..."),
        "در حال آماده‌سازی هسته IKEv2..." to Triple("Preparing IKEv2 core...", "Подготовка ядра IKEv2...", "正在准备 IKEv2 内核..."),
        "در حال دریافت توکن و ثبت دائمی اکانت..." to Triple("Fetching token & saving account...", "Получение токена и сохранение...", "正在获取令牌并保存账户..."),
        "در حال پیمایش استخر چندمیلیونی ریزالورها..." to Triple("Scanning multi-million resolver pool...", "Сканирование пула резолверов...", "正在扫描百万级解析器池..."),
        "در حال تغییر اتصال به سرور انتخابی مخزن..." to Triple("Switching to selected server...", "Переключение на выбранный сервер...", "正在切换到所选节点..."),
        "در حال تست پینگ و دست‌دهی کانفیگ DNS..." to Triple("Testing DNS config ping & handshake...", "Тест пинга и рукопожатия DNS...", "正在测试 DNS 延迟与握手..."),
        "در حال دریافت اطلاعات حجم، اعتبار و نودها..." to Triple("Fetching quota, validity & nodes...", "Загрузка квоты, срока и узлов...", "正在获取流量、有效期和节点信息..."),
        "HTTP/1.1 TLS CONNECT (سازگار با شبکه‌های محدود)" to Triple("HTTP/1.1 TLS CONNECT (best for restricted networks)", "HTTP/1.1 TLS CONNECT (для строгих сетей)", "HTTP/1.1 TLS CONNECT（适配受限网络）"),
        "HTTP/2 CONNECT (سریع و پایدار)" to Triple("HTTP/2 CONNECT (fast & stable)", "HTTP/2 CONNECT (быстрый и стабильный)", "HTTP/2 CONNECT（快速稳定）"),
        "HTTP/3 QUIC CONNECT (بسیار سریع، مبتنی بر UDP)" to Triple("HTTP/3 QUIC CONNECT (ultra-fast UDP)", "HTTP/3 QUIC CONNECT (сверхбыстрый UDP)", "HTTP/3 QUIC CONNECT（超快 UDP）"),
        "خودکار (انتخاب هوشمند بهترین بین H3، H2 و H1)" to Triple("Auto (smart H3 → H2 → H1)", "Авто (умный H3 → H2 → H1)", "自动（智能 H3 → H2 → H1）"),
        "خودکار (STUN تماس + QUIC v2 + Mimicry)" to Triple("Auto (STUN Call + QUIC v2 + Mimicry)", "Авто (STUN + QUIC v2 + Mimicry)", "自动（STUN + QUIC v2 + 伪装）"),
        "فقط STUN (رفع قطع UDP بعد از ۱۵ پکت)" to Triple("STUN Only (fixes UDP drop after 15 packets)", "Только STUN (фикс обрыва UDP)", "仅 STUN（修复 UDP 断流）"),
        "فقط QUIC v2 Bait" to Triple("QUIC v2 Bait Only", "Только QUIC v2 Bait", "仅 QUIC v2 伪装包"),
        "خاموش (بدون بسته پیش‌افتتاح)" to Triple("Off (no opener packets)", "Выкл. (без пре-пакетов)", "关闭（无预启动包）"),
        "خاموش (مسیر پیش‌فرض بدون NAT64)" to Triple("Off (default route without NAT64)", "Выкл. (без NAT64)", "关闭（默认路由，无 NAT64）"),
        "خاموش (هندشیک مستقیم H3)" to Triple("Off (direct H3 handshake)", "Выкл. (прямое рукопожатие H3)", "关闭（直接 H3 握手）"),
        "خودکار (انتخاب هوشمند کشور NAT64)" to Triple("Auto (smart NAT64 country)", "Авто (умный выбор NAT64)", "自动（智能选择 NAT64 国家）"),
        "خودکار (سریع‌ترین مسیر Tor)" to Triple("Auto (fastest Tor route)", "Авто (быстрейший маршрут Tor)", "自动（最快 Tor 路径）"),
        "خودکار CDN (انتخاب خودکار بهترین پروتکل CDN)" to Triple("Auto CDN (best CDN protocol)", "Авто CDN (лучший протокол)", "自动 CDN（最优 CDN 协议）"),
        "خودکار سریع (HTTP/2 TCP + UDP/QUIC همزمان)" to Triple("Fast Auto (HTTP/2 TCP + UDP/QUIC)", "Быстрое авто (HTTP/2 TCP + UDP/QUIC)", "智能高速（HTTP/2 TCP + UDP/QUIC）"),
        "خودکار هوشمند (MASQUE H2 + WireGuard)" to Triple("Smart Auto (MASQUE H2 + WireGuard)", "Умное авто (MASQUE H2 + WireGuard)", "智能自动（MASQUE H2 + WireGuard）"),
        "چند-CDN همزمان (Fastly + Akamai + Cloudflare)" to Triple("Multi-CDN (Fastly + Akamai + Cloudflare)", "Мульти-CDN (Fastly + Akamai + Cloudflare)", "多 CDN 并发（Fastly + Akamai + Cloudflare）"),
        "WARP-in-WARP (Gool تو در تو)" to Triple("WARP-in-WARP (Nested Gool)", "WARP-in-WARP (вложенный Gool)", "WARP-in-WARP（多层嵌套）"),
        "WebTunnel (HTTPS · داخلی)" to Triple("WebTunnel (HTTPS · built-in)", "WebTunnel (HTTPS · встроенный)", "WebTunnel（HTTPS · 内置）"),
        "obfs4 Bridges (داخلی)" to Triple("obfs4 Bridges (built-in)", "obfs4 мосты (встроенные)", "obfs4 网桥（内置）"),
        "UDP (پورت ۵۳ استاندارد)" to Triple("UDP (standard port 53)", "UDP (стандартный порт 53)", "UDP（标准 53 端口）"),
        "TCP Only (فقط TCP روی پورت ۵۳)" to Triple("TCP Only (port 53)", "Только TCP (порт 53)", "仅 TCP（53 端口）"),
        "DoT (DNS-over-TLS پورت ۸۵۳)" to Triple("DoT (DNS-over-TLS port 853)", "DoT (DNS-over-TLS порт 853)", "DoT（853 端口加密 DNS）"),
        "Auto (پیشنهادی · UDP + Fallback TCP)" to Triple("Auto (recommended · UDP + TCP fallback)", "Авто (рек. · UDP + резерв TCP)", "自动（推荐 · UDP + TCP 回退）"),
        "RoundRobin (چرخش متوازن)" to Triple("RoundRobin (balanced rotation)", "RoundRobin (равномерная ротация)", "RoundRobin（均衡轮询）"),
        "Fanout (ارسال موازی روی چند ریزالور)" to Triple("Fanout (parallel multi-resolver)", "Fanout (параллельно по резолверам)", "Fanout（多解析器并发）"),
        "توزیع: Fanout" to Triple("Distribution: Fanout", "Распределение: Fanout", "负载策略：Fanout"),
        "ON (UDP + TCP همزمان)" to Triple("ON (UDP + TCP)", "ВКЛ. (UDP + TCP)", "开启（UDP + TCP 同时）"),
        "OFF (فقط UDP)" to Triple("OFF (UDP only)", "ВЫКЛ. (только UDP)", "关闭（仅 UDP）"),
        "auto (پیشنهادی)" to Triple("auto (recommended)", "auto (рек.)", "auto（推荐）"),
        "chrome (پیشنهادی)" to Triple("chrome (recommended)", "chrome (рек.)", "chrome（推荐）"),
        "aes-256-gcm (پیشنهادی)" to Triple("aes-256-gcm (recommended)", "aes-256-gcm (рек.)", "aes-256-gcm（推荐）"),
        "none (بدون Header)" to Triple("none (no header)", "none (без заголовка)", "none（无请求头）"),
        "none (بدون TLS)" to Triple("none (no TLS)", "none (без TLS)", "none（无 TLS）"),
        "خالی (پیش‌فرض)" to Triple("Blank (default)", "Пусто (по умолч.)", "留空（默认）"),
        "خالی (بدون Flow)" to Triple("Blank (no Flow)", "Пусто (без Flow)", "留空（无 Flow）"),
        "خالی (پیش‌فرض Go/Xray)" to Triple("Blank (Go/Xray default)", "Пусто (по умолч. Go/Xray)", "留空（内核默认）"),
        "بدون Obfs (خالی)" to Triple("No Obfs (blank)", "Без Obfs (пусто)", "无混淆（留空）"),
        "ادامه اتصال ✓" to Triple("Keep Connecting ✓", "Продолжить ✓", "继续连接 ✓"),
        "در حافظه کپی شد." to Triple("Copied to clipboard.", "Скопировано в буфер обмена.", "已复制到剪贴板。"),
        "کلیپ‌بورد خالی است." to Triple("Clipboard is empty.", "Буфер обмена пуст.", "剪贴板为空。"),
        "آدرس پروکسی اختصاصی Firefox تغییر کرد." to Triple("Custom Firefox proxy address updated.", "Адрес прокси Firefox обновлён.", "自定义 Firefox 代理地址已更新。"),
        "پروتکل انتقال Firefox تغییر کرد." to Triple("Firefox transport protocol updated.", "Протокол Firefox обновлён.", "Firefox 传输协议已更新。"),
        "پروتکل Aether انتخاب شد؛ برای شروع دکمه اتصال را بزنید." to Triple("Aether selected — tap Connect to start.", "Выбран Aether — нажмите Подключить.", "已选择 Aether，点击连接开始。"),
        "پروتکل Psiphon انتخاب شد؛ برای شروع دکمه اتصال را بزنید." to Triple("Psiphon selected — tap Connect to start.", "Выбран Psiphon — нажмите Подключить.", "已选择 Psiphon，点击连接开始。"),
        "کانفیگ V2Ray انتخاب شد؛ برای شروع دکمه اتصال را بزنید." to Triple("V2Ray config selected — tap Connect to start.", "Выбран конфиг V2Ray — нажмите Подключить.", "已选择 V2Ray 配置，点击连接开始。"),
        "سرور IKEv2 انتخاب شد؛ برای شروع دکمه اتصال را بزنید." to Triple("IKEv2 server selected — tap Connect to start.", "Выбран IKEv2 — нажмите Подключить.", "已选择 IKEv2 节点，点击连接开始。"),
        "تونل کامل DNS انتخاب شد؛ برای شروع دکمه اتصال را بزنید." to Triple("Full DNS tunnel selected — tap Connect to start.", "Выбран DNS-туннель — нажмите Подключить.", "已选择 DNS 隧道，点击连接开始。"),
        "✓ Firefox رایگان برای اتصال انتخاب شد." to Triple("✓ Free Firefox selected for connection.", "✓ Выбран бесплатный Firefox VPN.", "✓ 已选择免费 Firefox 连接。"),
        "✓ Tor برای اتصال انتخاب شد (رایگان و بدون نیاز به کلید)." to Triple("✓ Free Tor selected (no key needed).", "✓ Выбран бесплатный Tor (без ключа).", "✓ 已选择免费 Tor（无需密钥）。"),
        "✓ از حساب Firefox خارج شدید." to Triple("✓ Signed out of Firefox account.", "✓ Вы вышли из аккаунта Firefox.", "✓ 已退出 Firefox 账户。"),
        "✓ لینک ساخت حساب Firefox کپی شد." to Triple("✓ Firefox account link copied.", "✓ Ссылка создания аккаунта Firefox скопирована.", "✓ 已复制 Firefox 注册链接。"),
        "✓ لینک حساب Mozilla کپی شد." to Triple("✓ Mozilla account link copied.", "✓ Ссылка аккаунта Mozilla скопирована.", "✓ 已复制 Mozilla 账户链接。"),
        "✓ کلید جدید Aether ثبت شد." to Triple("✓ New Aether key generated.", "✓ Создан новый ключ Aether.", "✓ 已生成新的 Aether 密钥。"),
        "✓ درخواست مدار و IP جدید Tor ارسال شد." to Triple("✓ Tor New Circuit requested.", "✓ Запрошена новая цепочка Tor.", "✓ 已请求新的 Tor 链路与 IP。"),
        "✓ تنظیمات Aether به حالت پیش‌فرض بازگردانی شد." to Triple("✓ Aether settings reset to defaults.", "✓ Настройки Aether сброшены.", "✓ Aether 设置已恢复默认。"),
        "✓ تنظیمات Psiphon به حالت پیش‌فرض بازگردانی شد." to Triple("✓ Psiphon settings reset to defaults.", "✓ Настройки Psiphon сброшены.", "✓ Psiphon 设置已恢复默认。"),
        "✓ حالت خودکار هوشمند Aether فعال شد." to Triple("✓ Smart Auto Aether enabled.", "✓ Включён умный авторежим Aether.", "✓ 已启用 Aether 智能自动模式。"),
        "✓ حالت خودکار هوشمند Psiphon فعال شد." to Triple("✓ Smart Auto Psiphon enabled.", "✓ Включён умный авторежим Psiphon.", "✓ 已启用 Psiphon 智能自动模式。"),
        "✓ حالت توربو ضدافت + Beast Mode فعال شد." to Triple("✓ Turbo Anti-Drop + Beast Mode enabled.", "✓ Включены Turbo и Beast Mode.", "✓ 已启用极速防掉线与 50 线程模式。"),
        "✓ IP، پورت و SNI سفارشی پاک شدند (رنج خودکار کلودفلر)." to Triple("✓ Custom IP, port & SNI cleared (auto Cloudflare).", "✓ Свой IP, порт и SNI очищены.", "✓ 已清除自定义 IP、端口与 SNI。"),
        "✓ IP لبه سفارشی Psiphon پاک شد." to Triple("✓ Custom Psiphon edge IP cleared.", "✓ Свой IP Psiphon очищен.", "✓ 已清除自定义 Psiphon 边缘 IP。"),
        "✓ استخر و حافظه تمام مخازن رایگان بازنشانی شد." to Triple("✓ All free pool caches reset.", "✓ Кэш всех бесплатных пулов сброшен.", "✓ 已重置所有免费节点池缓存。"),
        "✓ موافقت با حریم خصوصی WARP و Psiphon ثبت شد." to Triple("✓ Privacy consent saved.", "✓ Согласие с политикой сохранено.", "✓ 已记录隐私同意。"),
        "IP ذخیره‌شده پاک شد؛ اتصال از رنج خودکار استفاده می‌کند." to Triple("Saved IP cleared; auto range will be used.", "Сохранённый IP очищен; будет автоподбор.", "已清除保存的 IP，将使用自动优选。"),
        "بستن فرم کانفیگ ▴" to Triple("Close Config Form ▴", "Закрыть форму ▴", "收起表单 ▴"),
        "بستن تنظیمات SSH روی DNS ▴" to Triple("Close SSH-over-DNS ▴", "Закрыть SSH поверх DNS ▴", "收起 DNS 上的 SSH 设置 ▴"),
        "ساختار JSON معتبر نیست." to Triple("Invalid JSON format.", "Некорректный JSON.", "JSON 格式无效。"),
        "ساختار لینک معتبر نیست" to Triple("Invalid link format", "Некорректная ссылка", "链接格式无效"),
        "ساختار لینک یا JSON معتبر نیست." to Triple("Invalid link or JSON format.", "Некорректная ссылка или JSON.", "链接或 JSON 格式无效。"),
        "اجازه ساخت VPN در اندروید داده نشد." to Triple("Android VPN permission denied.", "Нет разрешения Android VPN.", "未授予 Android VPN 权限。"),
        "در حالت «فقط انتخابی‌ها» حداقل یک برنامه را انتخاب کنید." to Triple("Select at least one app in Selected-Only mode.", "Выберите хотя бы одно приложение.", "「仅选中应用」模式下请至少选择一个应用。"),
        "ابتدا یک کانفیگ وارد یا انتخاب کنید." to Triple("Import or select a config first.", "Сначала импортируйте или выберите конфиг.", "请先导入或选择一个配置。"),
        "ابتدا کانفیگ یا لینک اشتراک اضافه کنید." to Triple("Add a config or subscription link first.", "Сначала добавьте конфиг или подписку.", "请先添加配置或订阅链接。"),
        "ابتدا یک اشتراک اضافه کنید." to Triple("Add a subscription first.", "Сначала добавьте подписку.", "请先添加订阅。"),
        "ابتدا به Tor متصل شوید تا بتوانید هویت و IP جدید بگیرید." to Triple("Connect to Tor first to get a new identity & IP.", "Сначала подключитесь к Tor.", "请先连接 Tor 以更换身份与 IP。"),
        "✈️ کانال تلگرام رسمی" to Triple("✈️ Official Telegram Channel", "✈️ Официальный Telegram", "✈️ 官方 Telegram 频道"),
        "𝕏 چنل X (توییتر سابق)" to Triple("𝕏 Official X Channel", "𝕏 Официальный канал X", "𝕏 官方 X 频道"),
        "حساب متصل با توکن مستقیم" to Triple("Connected via direct token", "Подключено по прямому токену", "已通过直连令牌登录"),
        "تغییر اکانت داخل اپ (ایمیل و کپچا)" to Triple("Switch Account (Email & Captcha)", "Сменить аккаунт (Email и капча)", "应用内切换账户（邮箱与验证码）"),
        "ارسال کد امنیتی به ایمیل" to Triple("Send verification code to email", "Отправить код на Email", "发送验证码到邮箱"),
        "تایید کد امنیتی و ورود" to Triple("Verify code & Sign in", "Подтвердить код и войти", "验证并登录"),
        "تایید کد و تکمیل ورود" to Triple("Confirm code & Complete sign-in", "Подтвердить и завершить вход", "确认验证码并完成登录"),
        "کد تایید ارسال‌شده به ایمیل" to Triple("Email verification code", "Код подтверждения из Email", "邮箱验证码"),
        "کد ۶ رقمی اپلیکیشن 2FA" to Triple("6-digit 2FA app code", "6-значный код 2FA", "6 位 2FA 动态码"),
        "کد ۸ حرفی Unblock Code ایمیل" to Triple("8-character email Unblock Code", "8-символьный Unblock-код", "8 位邮箱解锁码"),
        "رمز عبور را وارد کنید." to Triple("Please enter your password.", "Введите пароль.", "请输入密码。"),
        "کد تایید را وارد کنید." to Triple("Please enter the verification code.", "Введите код подтверждения.", "请输入验证码。"),
        "خطای امنیتی OAuth (عدم تطابق state). دوباره تلاش کنید." to Triple("OAuth state mismatch. Please retry.", "Ошибка безопасности OAuth. Повторите.", "OAuth 状态校验失败，请重试。"),
        "اسکن ناموفق بود؛ می‌توانید IP را دستی وارد کنید." to Triple("Scan failed; you can enter an IP manually.", "Сканирование не удалось; введите IP вручную.", "扫描失败，可手动输入 IP。"),
        "کد QR معتبری در تصویر شناسایی نشد." to Triple("No valid QR code found in image.", "QR-код не найден на изображении.", "图片中未识别到有效二维码。"),
        "باز کردن دوربین با خطا مواجه شد." to Triple("Failed to open camera.", "Не удалось открыть камеру.", "打开相机失败。"),
        "باز کردن گالری با خطا مواجه شد." to Triple("Failed to open gallery.", "Не удалось открыть галерею.", "打开相册失败。"),
        "فایل انتخابی خالی است." to Triple("Selected file is empty.", "Выбранный файл пуст.", "所选文件为空。"),
        "اتصال به سرور Fastly Proxy ناموفق بود" to Triple("Failed to connect to Fastly Proxy", "Ошибка подключения к Fastly Proxy", "连接 Fastly 代理失败"),
        "دریافت مجوز اتصال از Mozilla Guardian ناموفق بود." to Triple("Failed to obtain Mozilla Guardian token.", "Не удалось получить токен Mozilla Guardian.", "获取 Mozilla Guardian 令牌失败。"),
        "شخصی‌سازی و ابزارهای Aether" to Triple("Aether Customization & Tools", "Настройки и инструменты Aether", "Aether 个性化与工具"),
        "شخصی‌سازی و ابزارهای Psiphon" to Triple("Psiphon Customization & Tools", "Настройки и инструменты Psiphon", "Psiphon 个性化与工具"),
        "شخصی‌سازی سرورهای دستی V2Ray" to Triple("Manage Manual V2Ray Servers", "Управление ручными V2Ray", "管理手动 V2Ray 节点"),
        "شخصی‌سازی لیست سرورهای IKEv2" to Triple("Manage IKEv2 Server List", "Управление серверами IKEv2", "管理 IKEv2 节点列表"),
        "شخصی‌سازی سرورهای DNS ذخیره‌شده" to Triple("Manage Saved DNS Servers", "Управление DNS-серверами", "管理已保存 DNS 节点"),
        "شخصی‌سازی نتایج جستجوی ریزالور" to Triple("Manage Resolver Scan Results", "Управление результатами скана", "管理解析器扫描结果"),
        "حذف IPهای تکراری" to Triple("Remove Duplicate IPs", "Удалить дубликаты IP", "删除重复 IP"),
        "حذف سرورهای تکراری" to Triple("Remove Duplicate Servers", "Удалить дубликаты серверов", "删除重复服务器"),
        "حذف نودهای تکراری" to Triple("Remove Duplicate Nodes", "Удалить дубликаты узлов", "删除重复节点"),
        "مرتب‌سازی بر اساس بهترین پینگ" to Triple("Sort by Best Ping", "Сортировать по пингу", "按最低延迟排序"),
        "مرتب‌سازی بر اساس نام" to Triple("Sort by Name", "Сортировать по имени", "按名称排序"),
        "مرتب‌سازی سرورها بر اساس بهترین پینگ" to Triple("Sort Servers by Best Ping", "Сортировать серверы по пингу", "按最低延迟排序服务器"),
        "مرتب‌سازی نودها بر اساس بهترین پینگ" to Triple("Sort Nodes by Best Ping", "Сортировать узлы по пингу", "按最低延迟排序节点"),
        "مرتب‌سازی سرورها بر اساس نام" to Triple("Sort Servers by Name", "Сортировать серверы по имени", "按名称排序服务器"),
        "مرتب‌سازی نودها بر اساس نام" to Triple("Sort Nodes by Name", "Сортировать узлы по имени", "按名称排序节点"),
        "پاک کردن IP و SNI سفارشی" to Triple("Clear Custom IP & SNI", "Очистить свой IP и SNI", "清除自定义 IP 和 SNI"),
        "پاک کردن IP لبه و SNI سفارشی" to Triple("Clear Custom Edge IP & SNI", "Очистить свой Edge IP и SNI", "清除自定义边缘 IP 和 SNI"),
        "بازگردانی تنظیمات پیش‌فرض Aether" to Triple("Reset Aether Defaults", "Сбросить Aether", "恢复 Aether 默认设置"),
        "بازگردانی پیش‌فرض‌های Psiphon" to Triple("Reset Psiphon Defaults", "Сбросить Psiphon", "恢复 Psiphon 默认设置"),
        "پاک‌سازی کل لیست دستی" to Triple("Clear All Manual Configs", "Очистить ручной список", "清空手动配置列表"),
        "پاک‌سازی کل سرورهای IKEv2" to Triple("Clear All IKEv2 Servers", "Очистить все IKEv2", "清空所有 IKEv2 服务器"),
        "پاک‌سازی کل لیست سرورهای DNS" to Triple("Clear All DNS Servers", "Очистить все DNS-серверы", "清空所有 DNS 服务器"),
        "تازه‌سازی استخر همه مخازن رایگان" to Triple("Refresh All Free Pools", "Обновить все бесплатные пулы", "刷新全部免费节点池"),
        "حذف سرورهای ناموفق (خطا / Timeout)" to Triple("Remove Failed Servers", "Удалить неработающие серверы", "移除失败服务器"),
        "حذف نودهای ناموفق اشتراک" to Triple("Remove Failed Nodes", "Удалить неработающие узлы", "移除失败节点"),
        "حذف ریزالورهای کند (> ۲۵۰ms)" to Triple("Remove Slow Resolvers (>250ms)", "Удалить медленные (>250мс)", "移除慢速解析器（>250ms）"),
        "حذف ریزالورهای کند / ناموفق (> ۵۰۰ms)" to Triple("Remove Slow/Failed Resolvers (>500ms)", "Удалить медленные/ошибочные (>500мс)", "移除慢速或失败解析器（>500ms）"),
        "آلمان" to Triple("Germany", "Германия", "德国"),
        "آمریکا" to Triple("United States", "США", "美国"),
        "امریکا" to Triple("United States", "США", "美国"),
        "المان" to Triple("Germany", "Германия", "德国"),
        "انگلیس" to Triple("United Kingdom", "Великобритания", "英国"),
        "انگلستان" to Triple("United Kingdom", "Великобритания", "英国"),
        "فرانسه" to Triple("France", "Франция", "法国"),
        "هلند" to Triple("Netherlands", "Нидерланды", "荷兰"),
        "کانادا" to Triple("Canada", "Канада", "加拿大"),
        "ژاپن" to Triple("Japan", "Япония", "日本"),
        "سنگاپور" to Triple("Singapore", "Сингапур", "新加坡"),
        "سوئیس" to Triple("Switzerland", "Швейцария", "瑞士"),
        "سوئد" to Triple("Sweden", "Швеция", "瑞典"),
        "نروژ" to Triple("Norway", "Норвегия", "挪威"),
        "فنلاند" to Triple("Finland", "Финляндия", "芬兰"),
        "دانمارک" to Triple("Denmark", "Дания", "丹麦"),
        "ایتالیا" to Triple("Italy", "Италия", "意大利"),
        "اسپانیا" to Triple("Spain", "Испания", "西班牙"),
        "پرتغال" to Triple("Portugal", "Португалия", "葡萄牙"),
        "اتریش" to Triple("Austria", "Австрия", "奥地利"),
        "بلژیک" to Triple("Belgium", "Бельгия", "比利时"),
        "ایرلند" to Triple("Ireland", "Ирландия", "爱尔兰"),
        "لهستان" to Triple("Poland", "Польша", "波兰"),
        "ترکیه" to Triple("Turkey", "Турция", "土耳其"),
        "روسیه" to Triple("Russia", "Россия", "俄罗斯"),
        "امارات" to Triple("UAE", "ОАЭ", "阿联酋"),
        "دبی" to Triple("Dubai", "Дубай", "迪拜"),
        "ایران" to Triple("Iran", "Иран", "伊朗"),
        "استرالیا" to Triple("Australia", "Австралия", "澳大利亚"),
        "برزیل" to Triple("Brazil", "Бразилия", "巴西"),
        "آرژانتین" to Triple("Argentina", "Аргентина", "阿根廷"),
        "شیلی" to Triple("Chile", "Чили", "智利"),
        "کلمبیا" to Triple("Colombia", "Колумбия", "哥伦比亚"),
        "پرو" to Triple("Peru", "Перу", "秘鲁"),
        "مکزیک" to Triple("Mexico", "Мексика", "墨西哥"),
        "غنا" to Triple("Ghana", "Гана", "加纳"),
        "تایلند" to Triple("Thailand", "Таиланд", "泰国"),
        "تایوان" to Triple("Taiwan", "Тайвань", "台湾"),
        "فیلیپین" to Triple("Philippines", "Филиппины", "菲律宾"),
        "اندونزی" to Triple("Indonesia", "Индонезия", "印度尼西亚"),
        "کره" to Triple("South Korea", "Южная Корея", "韩国"),
        "کره جنوبی" to Triple("South Korea", "Южная Корея", "韩国"),
        "بلغارستان" to Triple("Bulgaria", "Болгария", "保加利亚"),
        "رومانی" to Triple("Romania", "Румыния", "罗马尼亚"),
        "یونان" to Triple("Greece", "Греция", "希腊"),
        "اوکراین" to Triple("Ukraine", "Украина", "乌克兰"),
        "آفریقای جنوبی" to Triple("South Africa", "ЮАР", "南非"),
        "اتصال سریع" to Triple("Fast Connect", "Быстрое подключение", "快速连接"),
        "خاموش = بررسی تبادل واقعی دیتا پیش از اتصال · روشن = اتصال بدون بررسی تبادل دیتا" to Triple(
            "Off = verify real data exchange before connecting · On = connect without data verification",
            "Выкл. = проверять реальный обмен данными · Вкл. = подключаться без проверки данных",
            "关闭 = 连接前验证真实数据通信 · 开启 = 跳过数据验证直接连接"
        ),
        "دریافت پل" to Triple("Get Bridges", "Получить мосты", "获取网桥"),
        "برای دریافت پل جدید Tor از ربات تلگرام @GetBridgesBot استفاده کنید و خط دریافتی را در بخش پل‌های سفارشی قرار دهید." to Triple(
            "Use the Telegram bot @GetBridgesBot to obtain fresh Tor bridges and paste the line into the custom bridges field.",
            "Используйте Telegram-бот @GetBridgesBot для получения новых мостов Tor и вставьте строку в поле пользовательских мостов.",
            "通过 Telegram 机器人 @GetBridgesBot 获取新的 Tor 网桥，并将获取到的内容粘贴到自定义网桥栏。"
        ),
        "باز کردن @GetBridgesBot" to Triple("Open @GetBridgesBot", "Открыть @GetBridgesBot", "打开 @GetBridgesBot"),
        "کپی آیدی" to Triple("Copy ID", "Копировать ID", "复制 ID"),
        "MASQUE SNI (خالی = انتخاب خودکار بهترین SNI)" to Triple(
            "MASQUE SNI (blank = auto-select best SNI)",
            "MASQUE SNI (пусто = автовыбор лучшего SNI)",
            "MASQUE SNI（留空 = 自动选择最佳 SNI）"
        ),
        "اسکن ریزالور (صفحه کامل + ذخیره فایل)" to Triple(
            "Resolver Scanner (Full Screen + Save File)",
            "Сканер резолверов (полный экран + файл)",
            "解析器扫描（全屏 + 导出文件）"
        ),
        "راه‌اندازی مجدد خودکار هنگام قطع دیتا (۱۵ ثانیه)" to Triple(
            "Auto-restart when data stalls (15s)",
            "Автоперезапуск при отсутствии данных (15 с)",
            "无响应自动重连（15 秒）"
        ),
        "اگر درخواست بفرستید و ۱۵ ثانیه هیچ پاسخی دریافت نشود، تونل خودکار ری‌استارت می‌شود (در حالت بیکار ری‌استارت نمی‌شود)." to Triple(
            "If you send traffic and get no reply for 15s, the tunnel restarts automatically (never restarts while idle).",
            "Если запросы отправлены и ответа нет 15 секунд, туннель перезапустится (в простое не перезапускается).",
            "发送请求后 15 秒无任何响应时自动重启隧道（空闲状态不会重启）。"
        ),
        "لینک ساب" to Triple("Subscription Link", "Ссылка подписки", "订阅链接"),
        "کپی لینک" to Triple("Copy Link", "Копировать ссылку", "复制链接"),
        "بستن" to Triple("Close", "Закрыть", "关闭"),
        "لینک اشتراک (Subscription URL)" to Triple("Subscription URL", "URL подписки", "订阅链接地址"),
        "این اشتراک لینک آنلاین ندارد (دستی وارد شده است)." to Triple(
            "This subscription has no online URL (imported manually).",
            "У этой подписки нет онлайн-ссылки (импортирована вручную).",
            "该订阅没有在线链接（手动导入）。"
        ),
        "از طریق فیلترشکن فعال" to Triple("via active VPN", "через активный VPN", "通过当前 VPN"),
        "مستقیم" to Triple("direct", "напрямую", "直连"),
        "توقف تست" to Triple("Stop Test", "Остановить тест", "停止测试")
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
        if (trimmed.startsWith("Matin Zero · ")) return true
        if ((trimmed.startsWith("برای تغییر ") || trimmed.startsWith("برای اعمال ")) && trimmed.contains("دوباره برقرار شود")) return true
        if (countryPattern.matches(trimmed)) return true
        for (sym in listOf("✓ ", "⚡ ", "🧹 ", "📋 ", "🔄 ", "🗑 ", "🏆 ", "★ ", "✨ ", "🆕 ", "☀\uFE0F ", "🛡 ", "🚀 ", "↺ ")) {
            if (trimmed.startsWith(sym) && translations.containsKey(trimmed.removePrefix(sym))) return true
        }
        return prefixRules.any { trimmed.startsWith(it.first) } || containsPersian(trimmed)
    }

    private val persianCharRegex = Regex("[\\u0600-\\u06FF]")
    private val countryPattern = Regex("^.+?\\(([A-Z]{2})\\s*·\\s*([^)]+)\\)(.*)$")

    fun containsPersian(text: String?): Boolean = !text.isNullOrEmpty() && persianCharRegex.containsMatchIn(text)

    fun tr(lang: String, faText: String): String {
        val norm = normalizeLang(lang)
        if (norm == LANG_FA || faText.isBlank()) return faText
        val trimmed = faText.trim()
        translations[trimmed]?.let { return pick(it, norm) }

        // Handle leading decorative symbol/emoji prefixes recursively (e.g. "✓ ...", "⚡ ...")
        for (sym in listOf("✓ ", "⚡ ", "🧹 ", "📋 ", "🔄 ", "🗑 ", "🏆 ", "★ ", "✨ ", "🆕 ", "☀\uFE0F ", "🛡 ", "🚀 ", "↺ ")) {
            if (trimmed.startsWith(sym)) {
                val inner = trimmed.removePrefix(sym)
                translations[inner]?.let { return sym + pick(it, norm) }
            }
        }

        // Handle "Matin Zero · <protocol title>"
        if (trimmed.startsWith("Matin Zero · ")) {
            val rest = trimmed.removePrefix("Matin Zero · ")
            return "Matin Zero · " + tr(norm, rest)
        }

        // Handle reconnect/restart prompts cleanly in all 4 languages
        if ((trimmed.startsWith("برای تغییر ") || trimmed.startsWith("برای اعمال ")) && trimmed.contains("دوباره برقرار شود")) {
            return when (norm) {
                LANG_EN -> "Reconnect required to apply this setting."
                LANG_RU -> "Для применения настройки требуется переподключение."
                LANG_ZH -> "更改此设置后需要重新连接。"
                else -> faText
            }
        }

        // Handle country picker rows formatted as "فارسی (DE · Germany)"
        countryPattern.matchEntire(trimmed)?.let { m ->
            val code = m.groupValues[1]
            val engName = m.groupValues[2].trim()
            val tail = m.groupValues[3]
                .replace("— نیازمند پروکسی UDP", when (norm) {
                    LANG_EN -> "— requires UDP proxy"
                    LANG_RU -> "— требуется UDP-прокси"
                    LANG_ZH -> "— 需要 UDP 代理"
                    else -> "— نیازمند پروکسی UDP"
                })
            return "$engName ($code)$tail"
        }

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
        // Smart dynamic fallback so small Persian fragments never leak in en/ru/zh UI
        return translateDynamicPersianFallback(faText, norm)
    }

    private fun translateDynamicPersianFallback(raw: String, norm: String): String {
        if (norm == LANG_FA || !containsPersian(raw)) return raw
        val isEn = norm == LANG_EN
        val isRu = norm == LANG_RU
        fun p(en: String, ru: String, zh: String) = when {
            isEn -> en
            isRu -> ru
            else -> zh
        }
        var out = raw
        // Dynamic common sentence patterns
        out = out.replace(Regex("تست پینگ\\s+(\\d+)\\s+نود با صف هوشمند\\s+[۳۵35]تایی شروع شد\\.?")) { m ->
            val n = m.groupValues[1]
            p("Ping test started for $n nodes (5× batch).", "Запущен пинг-тест для $n узлов (пакетами по 5).", "已开始测试 $n 个节点的延迟（5 并发）。")
        }
        out = out.replace(Regex("سرورهای اشتراک «([^»]+)» \\((\\d+) نود · ضربه = انتخاب\\):?")) { m ->
            p("Subscription «${m.groupValues[1]}» (${m.groupValues[2]} nodes · tap to select):", "Подписка «${m.groupValues[1]}» (${m.groupValues[2]} узл. · нажмите для выбора):", "订阅「${m.groupValues[1]}」（${m.groupValues[2]} 节点 · 点击选择）：")
        }
        out = out.replace(Regex("در حال انتخاب سرور (.+?)\\.{0,3}")) { m ->
            p("Selecting server ${m.groupValues[1]}...", "Выбор сервера ${m.groupValues[1]}...", "正在选择服务器 ${m.groupValues[1]}...")
        }
        out = out.replace(Regex("اعتبار:\\s*(.+)")) { m ->
            p("Validity: ${m.groupValues[1]}", "Срок: ${m.groupValues[1]}", "有效期：${m.groupValues[1]}")
        }
        val tokenMap: List<Pair<String, Triple<String, String, String>>> = listOf(
            "۳ تا ۳ تا" to Triple("5×", "5×", "5 并发"),
            "۵ تا ۵ تا" to Triple("5×", "5×", "5 并发"),
            "۳تایی" to Triple("5×", "5×", "5 并发"),
            "۵تایی" to Triple("5×", "5×", "5 并发"),
            "پیشنهادی" to Triple("Recommended", "Рек.", "推荐"),
            "ناپایدار" to Triple("unstable", "нестаб.", "不稳定"),
            "پایدار" to Triple("stable", "стаб.", "稳定"),
            "نامحدود" to Triple("Unlimited", "Безлимит", "无限"),
            "نامشخص" to Triple("Unknown", "Неизв.", "未知"),
            "نامعتبر" to Triple("Invalid", "Неверно", "无效"),
            "ناموفق" to Triple("Failed", "Ошибка", "失败"),
            "منقضی‌شده" to Triple("Expired", "Истекла", "已过期"),
            "منقضی" to Triple("Expired", "Истекла", "已过期"),
            "در حال تست..." to Triple("Testing...", "Тест...", "测试中..."),
            "در حال اتصال..." to Triple("Connecting...", "Подключение...", "连接中..."),
            "در حال اتصال" to Triple("Connecting", "Подключение", "连接中"),
            "انتخاب شد" to Triple("selected", "выбран", "已选择"),
            "ذخیره شد" to Triple("saved", "сохранено", "已保存"),
            "حذف شد" to Triple("deleted", "удалено", "已删除"),
            "کپی شد" to Triple("copied", "скопировано", "已复制"),
            "غیرفعال" to Triple("Disabled", "Выкл.", "已禁用"),
            "اختیاری" to Triple("optional", "необяз.", "可选"),
            "تازه‌سازی" to Triple("Refresh", "Обновить", "刷新"),
            "بروزرسانی" to Triple("Update", "Обновить", "更新"),
            "روز باقی‌مانده" to Triple("days left", "дн. осталось", "天剩余"),
            "ساعت" to Triple("h", "ч", "小时"),
            "دقیقه" to Triple("min", "мин", "分钟"),
            "ثانیه" to Triple("s", "с", "秒"),
            "روز" to Triple("days", "дн.", "天"),
            "سرور" to Triple("servers", "серв.", "节点"),
            "نود" to Triple("nodes", "узл.", "节点"),
            "اشتراک" to Triple("Sub", "Подп.", "订阅"),
            "رایگان" to Triple("Free", "Беспл.", "免费"),
            "دستی" to Triple("Manual", "Вручную", "手动"),
            "فعال" to Triple("Active", "Активно", "启用"),
            "مستقیم" to Triple("Direct", "Прямое", "直连"),
            "بهینه" to Triple("Optimal", "Оптим.", "最优"),
            "خودکار" to Triple("Auto", "Авто", "自动"),
            "وصل شد" to Triple("Connected", "Подключено", "已连接"),
            "متصل" to Triple("Connected", "Подкл.", "已连接"),
            "خطا" to Triple("Error", "Ошибка", "错误"),
            "ناقص" to Triple("Incomplete", "Неполно", "不完整"),
            "پینگ" to Triple("Ping", "Пинг", "延迟"),
            "خالی" to Triple("empty", "пусто", "空"),
            "موفق" to Triple("OK", "OK", "成功")
        )
        for ((fa, trp) in tokenMap) {
            if (out.contains(fa)) {
                out = out.replace(fa, pick(trp, norm))
            }
        }
        // Normalize Persian/Arabic-Indic digits inside UI strings for non-fa locales
        if (norm != LANG_FA) {
            val faDigits = "۰۱۲۳۴۵۶۷۸۹"
            val sb = StringBuilder(out.length)
            for (ch in out) {
                val idx = faDigits.indexOf(ch)
                sb.append(if (idx >= 0) ('0' + idx) else ch)
            }
            out = sb.toString()
        }
        return out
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

    fun notifConnectingTitle(lang: String, modeLabel: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connecting... · $modeLabel"
        LANG_RU -> "Подключение... · $modeLabel"
        LANG_ZH -> "正在连接... · $modeLabel"
        else -> "در حال اتصال... · $modeLabel"
    }

    fun notifDisconnecting(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Disconnecting..."
        LANG_RU -> "Отключение..."
        LANG_ZH -> "正在断开..."
        else -> "در حال قطع اتصال..."
    }

    fun notifOptimalServer(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Optimal"
        LANG_RU -> "Оптимальный"
        LANG_ZH -> "最优"
        else -> "بهینه"
    }

    fun notifConnectedSubText(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connected"
        LANG_RU -> "Подключено"
        LANG_ZH -> "已连接"
        else -> "متصل"
    }

    fun notifBigText(lang: String, serverName: String, downStr: String, upStr: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Status: Connected ✅\nServer: $serverName · Encryption active\n↓ $downStr · ↑ $upStr"
        LANG_RU -> "Статус: Подключено ✅\nСервер: $serverName · Шифрование активно\n↓ $downStr · ↑ $upStr"
        LANG_ZH -> "状态：已连接 ✅\n节点：$serverName · 加密已启用\n↓ $downStr · ↑ $upStr"
        else -> "وضعیت: وصل شد ✅\nسرور: $serverName · رمزنگاری فعال\n↓ $downStr · ↑ $upStr"
    }

    fun notifTorBootstrap(lang: String, pct: Int): String = when (normalizeLang(lang)) {
        LANG_EN -> "Bootstrapping Tor network: $pct%"
        LANG_RU -> "Запуск сети Tor: $pct%"
        LANG_ZH -> "正在启动 Tor 网络：$pct%"
        else -> "راه‌اندازی شبکه Tor: $pct%"
    }

    fun vpnModeLabel(
        lang: String,
        tunnelMode: String,
        tunnelRegime: String,
        psiphonViaAether: Boolean,
        torViaAether: Boolean,
        ikev2ViaAether: Boolean
    ): String {
        val norm = normalizeLang(lang)
        return when (tunnelMode) {
            "xray", "vless", "vmess", "trojan", "ss", "anytls", "snell", "wireguard", "amneziawg", "socks", "http" -> "V2Ray / Xray"
            "psiphon" -> if (psiphonViaAether) "Aether ← Psiphon" else when (norm) {
                LANG_EN -> "Free Psiphon"; LANG_RU -> "Бесплатный Psiphon"; LANG_ZH -> "免费 Psiphon"; else -> "Psiphon رایگان"
            }
            "tor", "onion", "tor-aether" -> if (torViaAether) "Aether ← Tor" else when (norm) {
                LANG_EN -> "Free Tor"; LANG_RU -> "Бесплатный Tor"; LANG_ZH -> "免费 Tor"; else -> "Tor رایگان"
            }
            "firefox", "ff", "fpn", "firefox-vpn" -> when (norm) {
                LANG_EN -> "Free Firefox"; LANG_RU -> "Бесплатный Firefox"; LANG_ZH -> "免费 Firefox"; else -> "Firefox رایگان"
            }
            "ikev2", "relay", "ikev2-eap" -> if (ikev2ViaAether) "Aether ← IKEv2" else "IKEv2 EAP"
            "blackout-dns", "dns", "soar", "soar_ssh", "dnstt", "dnstt_ssh", "vaydns", "vaydns_ssh", "sayedns", "sayedns_ssh", "noizdns", "noizdns_ssh", "doh" -> when (norm) {
                LANG_EN -> "Full DNS Tunnel"; LANG_RU -> "Полный DNS-туннель"; LANG_ZH -> "全量 DNS 隧道"; else -> "تونل کامل DNS (ضدقطعی)"
            }
            else -> if (tunnelRegime == "auto") {
                when (norm) { LANG_EN -> "Aether Direct"; LANG_RU -> "Aether прямой"; LANG_ZH -> "Aether 直连"; else -> "Aether مستقیم" }
            } else {
                when (norm) { LANG_EN -> "Free Aether"; LANG_RU -> "Бесплатный Aether"; LANG_ZH -> "免费 Aether"; else -> "Aether رایگان" }
            }
        }
    }

    fun vpnErrText(lang: String, key: String, detail: String = ""): String = when (normalizeLang(lang)) {
        LANG_EN -> when (key) {
            "tun_fail_detail" -> "Failed to create system VPN interface ($detail)."
            "tun_fail" -> "Failed to create system VPN interface; disconnect any other VPN or Always-on VPN first."
            "core_unexpected" -> "Unexpected native core error."
            "core_launch_fail" -> "Failed to start native core."
            "tor_start_fail" -> "Failed to start Tor core."
            "tor_stopped" -> "Tor core stopped unexpectedly."
            "core_timeout" -> "Core startup took too long; please try again."
            "connect_failed" -> "Connection failed; check your server or settings."
            "connect_timeout" -> "Connection timed out. Try switching network mode or protocol."
            else -> "Connection error."
        }
        LANG_RU -> when (key) {
            "tun_fail_detail" -> "Не удалось создать VPN-интерфейс ($detail)."
            "tun_fail" -> "Не удалось создать VPN-интерфейс; отключите другой VPN или Always-on VPN."
            "core_unexpected" -> "Непредвиденная ошибка нативного ядра."
            "core_launch_fail" -> "Не удалось запустить нативное ядро."
            "tor_start_fail" -> "Не удалось запустить ядро Tor."
            "tor_stopped" -> "Ядро Tor неожиданно остановилось."
            "core_timeout" -> "Запуск ядра занял слишком много времени; повторите попытку."
            "connect_failed" -> "Не удалось подключиться; проверьте настройки или сервер."
            "connect_timeout" -> "Время подключения истекло. Попробуйте другой режим или протокол."
            else -> "Ошибка подключения."
        }
        LANG_ZH -> when (key) {
            "tun_fail_detail" -> "创建系统 VPN 接口失败（$detail）。"
            "tun_fail" -> "创建系统 VPN 接口失败；请先断开其他 VPN 或关闭始终开启的 VPN。"
            "core_unexpected" -> "原生核心发生意外错误。"
            "core_launch_fail" -> "启动原生核心失败。"
            "tor_start_fail" -> "启动 Tor 核心失败。"
            "tor_stopped" -> "Tor 核心意外停止。"
            "core_timeout" -> "核心启动超时，请重试。"
            "connect_failed" -> "连接失败，请检查服务器或设置。"
            "connect_timeout" -> "连接超时，请切换网络模式或协议重试。"
            else -> "连接错误。"
        }
        else -> when (key) {
            "tun_fail_detail" -> "ایجاد رابط VPN در سیستم ناموفق بود ($detail)."
            "tun_fail" -> "ایجاد رابط VPN در سیستم ناموفق بود؛ اگر VPN دیگری یا گزینه Always-on VPN در تنظیمات گوشی روشن است ابتدا آن را قطع کنید."
            "core_unexpected" -> "خطای غیرمنتظره در هسته بومی"
            "core_launch_fail" -> "اجرای هسته بومی با خطا مواجه شد."
            "tor_start_fail" -> "اجرای هسته Tor ناموفق بود."
            "tor_stopped" -> "هسته Tor به‌طور غیرمنتظره متوقف شد."
            "core_timeout" -> "آماده‌سازی هسته اتصال بیش از حد طول کشید؛ لطفاً دوباره تلاش کنید."
            "connect_failed" -> "اتصال برقرار نشد؛ لطفاً تنظیمات یا سرور را بررسی کنید."
            "connect_timeout" -> "اتصال در زمان مجاز برقرار نشد. لطفاً حالت شبکه را تغییر دهید یا از پروتکل دیگری استفاده کنید."
            else -> "خطای اتصال"
        }
    }

    fun subCardValidity(lang: String, expiryLabel: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Validity: ${tr(LANG_EN, expiryLabel)}"
        LANG_RU -> "Срок: ${tr(LANG_RU, expiryLabel)}"
        LANG_ZH -> "有效期：${tr(LANG_ZH, expiryLabel)}"
        else -> "اعتبار: $expiryLabel"
    }

    fun subCardNodes(lang: String, count: Int): String = when (normalizeLang(lang)) {
        LANG_EN -> "$count servers"
        LANG_RU -> "$count серв."
        LANG_ZH -> "$count 个节点"
        else -> "$count سرور"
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

    fun autoLabel(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Auto"
        LANG_RU -> "Авто"
        LANG_ZH -> "自动"
        else -> "خودکار (Auto)"
    }

    fun ipInfoTitle(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Country & IP Information"
        LANG_RU -> "Информация о стране и IP"
        LANG_ZH -> "国家与 IP 信息"
        else -> "اطلاعات کشور و IP"
    }

    fun ipInfoStatus(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Status"
        LANG_RU -> "Статус"
        LANG_ZH -> "状态"
        else -> "وضعیت"
    }

    fun ipInfoLoading(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Fetching IP details through the tunnel…"
        LANG_RU -> "Получение данных об IP через туннель…"
        LANG_ZH -> "正在通过隧道获取 IP 信息…"
        else -> "در حال دریافت اطلاعات از طریق تونل…"
    }

    fun ipInfoExitIp(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Exit IP"
        LANG_RU -> "Выходной IP"
        LANG_ZH -> "出口 IP"
        else -> "آی‌پی خروجی"
    }

    fun ipInfoLocation(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Location"
        LANG_RU -> "Местоположение"
        LANG_ZH -> "位置"
        else -> "موقعیت"
    }

    fun ipInfoType(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "IP Type"
        LANG_RU -> "Тип IP"
        LANG_ZH -> "IP 类型"
        else -> "نوع آی‌پی"
    }

    fun ipInfoOrg(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Data Center / Org"
        LANG_RU -> "Дата-центр / Орг."
        LANG_ZH -> "数据中心 / 机构"
        else -> "دیتاسنتر / سازمان"
    }

    fun ipInfoIsp(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Provider (ISP)"
        LANG_RU -> "Провайдер (ISP)"
        LANG_ZH -> "运营商 (ISP)"
        else -> "ارائه‌دهنده (ISP)"
    }

    fun ipInfoOrgOrIsp(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Data Center / ISP"
        LANG_RU -> "Дата-центр / ISP"
        LANG_ZH -> "数据中心 / ISP"
        else -> "دیتاسنتر / ISP"
    }

    fun ipInfoCountry(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Country"
        LANG_RU -> "Страна"
        LANG_ZH -> "国家"
        else -> "کشور"
    }

    fun ipInfoUnavailable(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Unavailable (tap ↻ to retry)"
        LANG_RU -> "Недоступно (нажмите ↻)"
        LANG_ZH -> "暂不可用（点击 ↻ 重试）"
        else -> "در دسترس نیست (دکمه ↻ را بزنید)"
    }

    fun ipInfoActiveProto(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Active Protocol"
        LANG_RU -> "Активный протокол"
        LANG_ZH -> "当前协议"
        else -> "پروتکل فعال"
    }

    fun ipInfoDuration(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Duration"
        LANG_RU -> "Длительность"
        LANG_ZH -> "连接时长"
        else -> "مدت اتصال"
    }

    fun ipInfoDirect(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Direct"
        LANG_RU -> "Прямой"
        LANG_ZH -> "直连"
        else -> "مستقیم"
    }

    fun localizeIpType(lang: String, rawType: String): String {
        val norm = normalizeLang(lang)
        val tokens = rawType.trim().split(" · ").map { it.trim() }.filter { it.isNotEmpty() }
        val unknownStr = when (norm) {
            LANG_EN -> "Unknown"
            LANG_RU -> "Неизвестно"
            LANG_ZH -> "未知"
            else -> "نامشخص"
        }
        if (tokens.isEmpty()) return unknownStr
        return tokens.joinToString(" · ") { token ->
            when (token) {
                "Data Center / Hosting", "دیتاسنتر / هاستینگ" -> when (norm) {
                    LANG_EN -> "Data Center / Hosting"
                    LANG_RU -> "Дата-центр / Хостинг"
                    LANG_ZH -> "数据中心 / 托管"
                    else -> "دیتاسنتر / هاستینگ"
                }
                "Residential / ISP", "خانگی / ISP" -> when (norm) {
                    LANG_EN -> "Residential / ISP"
                    LANG_RU -> "Домашний / ISP"
                    LANG_ZH -> "住宅 / ISP"
                    else -> "خانگی / ISP"
                }
                "Mobile", "موبایل / همراه" -> when (norm) {
                    LANG_EN -> "Mobile"
                    LANG_RU -> "Мобильный"
                    LANG_ZH -> "移动网络"
                    else -> "موبایل / همراه"
                }
                "Business", "سازمانی (Business)" -> when (norm) {
                    LANG_EN -> "Business"
                    LANG_RU -> "Корпоративный"
                    LANG_ZH -> "商业网络"
                    else -> "سازمانی (Business)"
                }
                "Education", "Business / Education", "آموزشی / دانشگاهی" -> when (norm) {
                    LANG_EN -> "Education"
                    LANG_RU -> "Образовательный"
                    LANG_ZH -> "教育网络"
                    else -> "آموزشی / دانشگاهی"
                }
                "Government", "Business / Government", "دولتی" -> when (norm) {
                    LANG_EN -> "Government"
                    LANG_RU -> "Государственный"
                    LANG_ZH -> "政府网络"
                    else -> "دولتی"
                }
                "Unknown", "نامشخص" -> unknownStr
                else -> token
            }
        }
    }

    fun psiphonProxyBtnLabel(lang: String, isOpen: Boolean, proxyOn: Boolean): String = when (normalizeLang(lang)) {
        LANG_EN -> when {
            isOpen -> "Hide Proxy Settings ▴"
            proxyOn -> "Proxy Settings (Active) ▾"
            else -> "Proxy Settings ▾"
        }
        LANG_RU -> when {
            isOpen -> "Скрыть прокси ▴"
            proxyOn -> "Настройки прокси (вкл.) ▾"
            else -> "Настройки прокси ▾"
        }
        LANG_ZH -> when {
            isOpen -> "收起代理设置 ▴"
            proxyOn -> "代理设置（已启用）▾"
            else -> "代理设置 ▾"
        }
        else -> when {
            isOpen -> "بستن تنظیمات پروکسی ▴"
            proxyOn -> "تنظیمات پروکسی (فعال) ▾"
            else -> "تنظیمات پروکسی ▾"
        }
    }

    fun proxyEndpointsSummary(lang: String, user: String, ip: String, socksPort: Int, httpPort: Int): String {
        val norm = normalizeLang(lang)
        val header = when (norm) {
            LANG_EN -> if (user.isNotEmpty()) "Active local endpoints (auth: $user):" else "Active local endpoints (no password):"
            LANG_RU -> if (user.isNotEmpty()) "Активные локальные адреса (авторизация: $user):" else "Активные локальные адреса (без пароля):"
            LANG_ZH -> if (user.isNotEmpty()) "当前本地地址（已认证：$user）：" else "当前本地地址（无密码）："
            else -> if (user.isNotEmpty()) "آدرس‌های فعال محلی (با احراز هویت $user):" else "آدرس‌های فعال محلی (بدون پسورد):"
        }
        return "$header\nSOCKS5: $ip:$socksPort  |  HTTP/HTTPS: $ip:$httpPort"
    }

    fun iranBypassBadge(lang: String, enabled: Boolean): String = when (normalizeLang(lang)) {
        LANG_EN -> if (enabled) "Active · On by default" else "Disabled"
        LANG_RU -> if (enabled) "Активно · Вкл. по умолч." else "Выключено"
        LANG_ZH -> if (enabled) "已启用 · 默认开启" else "已关闭"
        else -> if (enabled) "فعال · پیش‌فرض روشن" else "غیرفعال"
    }

    fun splitTunnelSelectAppsBtn(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Select Apps ▾"
        LANG_RU -> "Выбрать приложения ▾"
        LANG_ZH -> "选择应用 ▾"
        else -> "انتخاب برنامه‌ها ▾"
    }

    fun splitTunnelSummary(lang: String, mode: String, count: Int, domesticSplit: Boolean, countText: String): String =
        when (normalizeLang(lang)) {
            LANG_EN -> when (mode) {
                "include" -> if (count == 0) "No apps selected yet; tap to choose apps." else "Only $count selected app(s) route through the VPN."
                "exclude" -> if (count == 0) "No apps excluded (all route through VPN)." else "$count selected app(s) bypass the VPN."
                else -> if (domesticSplit) "All apps use the VPN (except domestic sites & apps)." else "Active mode: all device apps route through the VPN."
            }
            LANG_RU -> when (mode) {
                "include" -> if (count == 0) "Приложения не выбраны; нажмите для выбора." else "Только $count выбранных прил. идут через VPN."
                "exclude" -> if (count == 0) "Исключений нет (все идут через VPN)." else "$count выбранных прил. работают в обход VPN."
                else -> if (domesticSplit) "Все приложения через VPN (кроме местных сайтов и прил.)." else "Активный режим: все приложения идут через VPN."
            }
            LANG_ZH -> when (mode) {
                "include" -> if (count == 0) "尚未选择应用，点击以选择。" else "仅 $count 个已选应用走 VPN。"
                "exclude" -> if (count == 0) "未排除任何应用（全部走 VPN）。" else "$count 个已选应用绕过 VPN。"
                else -> if (domesticSplit) "全部应用走 VPN（本地网站与应用直连）。" else "当前模式：设备全部应用均走 VPN。"
            }
            else -> when (mode) {
                "include" -> if (count == 0) "هنوز برنامه‌ای انتخاب نشده است؛ برای انتخاب کلیک کنید." else "فقط $countText برنامه انتخابی از فیلترشکن عبور می‌کنند."
                "exclude" -> if (count == 0) "برنامه‌ای برای دور زدن انتخاب نشده (همه از VPN عبور می‌کنند)." else "$countText برنامه انتخابی بدون فیلترشکن باز می‌شوند."
                else -> if (domesticSplit) "تمام برنامه‌ها از VPN عبور می‌کنند (به‌جز برنامه‌ها و سایت‌های ایرانی)." else "حالت فعال: تمام برنامه‌های گوشی از فیلترشکن عبور می‌کنند."
            }
        }

    fun torGetBridgesCopied(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "✓ @GetBridgesBot copied to clipboard"
        LANG_RU -> "✓ @GetBridgesBot скопирован"
        LANG_ZH -> "✓ 已复制 @GetBridgesBot"
        else -> "✓ آیدی @GetBridgesBot کپی شد."
    }

    fun torGetBridgesOpenFallback(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Could not open Telegram; @GetBridgesBot copied."
        LANG_RU -> "Не удалось открыть Telegram; @GetBridgesBot скопирован."
        LANG_ZH -> "无法打开 Telegram，已复制 @GetBridgesBot。"
        else -> "تلگرام باز نشد؛ آیدی @GetBridgesBot کپی شد."
    }

    fun torAdvancedToggleLabel(lang: String, isOpen: Boolean): String = when (normalizeLang(lang)) {
        LANG_EN -> if (isOpen) "Advanced Settings ▴" else "Advanced Settings ▾"
        LANG_RU -> if (isOpen) "Расширенные настройки ▴" else "Расширенные настройки ▾"
        LANG_ZH -> if (isOpen) "高级设置 ▴" else "高级设置 ▾"
        else -> if (isOpen) "تنظیمات پیشرفته ▴" else "تنظیمات پیشرفته ▾"
    }

    fun torNewIdentityNeedConnect(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Connect to Tor first to request a new identity and IP."
        LANG_RU -> "Сначала подключитесь к Tor для смены личности и IP."
        LANG_ZH -> "请先连接 Tor 后再更换身份与 IP。"
        else -> "ابتدا به Tor متصل شوید تا بتوانید هویت و IP جدید بگیرید."
    }

    fun torNewIdentitySent(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "✓ New Tor circuit and IP requested."
        LANG_RU -> "✓ Запрос нового узла и IP Tor отправлен."
        LANG_ZH -> "✓ 已请求新的 Tor 链路与 IP。"
        else -> "✓ درخواست مدار و IP جدید Tor ارسال شد."
    }

    fun torNewIdentityFailed(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Failed to request a new Tor identity; try again in a few seconds."
        LANG_RU -> "Не удалось сменить личность Tor; попробуйте через несколько секунд."
        LANG_ZH -> "请求新身份失败，请几秒后重试。"
        else -> "ارسال درخواست هویت جدید ناموفق بود؛ چند ثانیه دیگر تلاش کنید."
    }

    fun torAppliedBanner(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "✓ Tor selected for connection (free, no key required)."
        LANG_RU -> "✓ Tor выбран для подключения (бесплатно, без ключа)."
        LANG_ZH -> "✓ 已选择 Tor 连接（免费，无需密钥）。"
        else -> "✓ Tor برای اتصال انتخاب شد (رایگان و بدون نیاز به کلید)."
    }

    fun torStatusHintText(lang: String, viaAether: Boolean, tunnelType: String): String {
        val norm = normalizeLang(lang)
        val tunnelShort = when (tunnelType) {
            "direct" -> ipInfoDirect(norm)
            "webtunnel" -> "WebTunnel"
            "obfs4" -> "obfs4"
            else -> autoLabel(norm)
        }
        return when (norm) {
            LANG_EN -> "Mode: ${if (viaAether) "Aether ← Tor (recommended)" else "Tor Direct"} · Tunnel: $tunnelShort · Free, no key required"
            LANG_RU -> "Режим: ${if (viaAether) "Aether ← Tor (рек.)" else "Tor прямой"} · Туннель: $tunnelShort · Бесплатно, без ключа"
            LANG_ZH -> "模式：${if (viaAether) "Aether ← Tor（推荐）" else "Tor 直连"} · 隧道：$tunnelShort · 免费无需密钥"
            else -> "حالت فعلی: ${if (viaAether) "Aether ← Tor (پیشنهادی)" else "Tor مستقیم"} · تونل: $tunnelShort · رایگان و بدون نیاز به کلید"
        }
    }

    fun homeSummaryActionLabel(lang: String, key: String): String = when (normalizeLang(lang)) {
        LANG_EN -> when (key) {
            "switch_server" -> "Switch Server"
            "switch_country" -> "Change Country"
            "setup_dns" -> "Configure DNS"
            else -> "Manage Aether"
        }
        LANG_RU -> when (key) {
            "switch_server" -> "Сменить сервер"
            "switch_country" -> "Сменить страну"
            "setup_dns" -> "Настроить DNS"
            else -> "Управление Aether"
        }
        LANG_ZH -> when (key) {
            "switch_server" -> "切换服务器"
            "switch_country" -> "切换国家"
            "setup_dns" -> "配置 DNS"
            else -> "管理 Aether"
        }
        else -> when (key) {
            "switch_server" -> "تغییر سرور"
            "switch_country" -> "تغییر کشور"
            "setup_dns" -> "تنظیم DNS"
            else -> "مدیریت Aether"
        }
    }

    fun homeSummaryFreeRepo(lang: String, title: String, hasRemembered: Boolean): String = when (normalizeLang(lang)) {
        LANG_EN -> if (hasRemembered) "Free Pool: $title" else "Free Pool: $title (Auto select)"
        LANG_RU -> if (hasRemembered) "Бесплатный пул: $title" else "Бесплатный пул: $title (Автовыбор)"
        LANG_ZH -> if (hasRemembered) "免费节点池：$title" else "免费节点池：$title（自动选择）"
        else -> if (hasRemembered) "مخزن رایگان: $title" else "مخزن رایگان: $title (انتخاب خودکار)"
    }

    fun homeSummaryNoV2ray(lang: String, manualCount: Int, subCount: Int): String = when (normalizeLang(lang)) {
        LANG_EN -> "No V2Ray server selected ($manualCount manual · $subCount sub)"
        LANG_RU -> "Сервер V2Ray не выбран ($manualCount вручную · $subCount подп.)"
        LANG_ZH -> "尚未选择 V2Ray 服务器（手动 $manualCount · 订阅 $subCount）"
        else -> "هنوز سروری انتخاب نشده است ($manualCount دستی · $subCount اشتراک)"
    }

    fun homeSummaryFirefoxNoToken(lang: String, ccText: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Firefox VPN · $ccText (Token required)"
        LANG_RU -> "Firefox VPN · $ccText (Нужен токен)"
        LANG_ZH -> "Firefox VPN · $ccText（需要令牌）"
        else -> "Firefox VPN · $ccText (نیاز به توکن)"
    }

    fun homeSummaryNoIkev2(lang: String, count: Int): String = when (normalizeLang(lang)) {
        LANG_EN -> "No IKEv2 server selected ($count saved)"
        LANG_RU -> "Сервер IKEv2 не выбран ($count сохр.)"
        LANG_ZH -> "未选择 IKEv2 服务器（已保存 $count 个）"
        else -> "سرور IKEv2 انتخاب نشده ($count سرور ذخیره)"
    }

    fun homeSummaryDns(lang: String, engLabel: String, dom: String, resolverCount: Int): String = when (normalizeLang(lang)) {
        LANG_EN -> if (dom.isNotEmpty()) "Full DNS Tunnel ($engLabel · $dom · $resolverCount resolvers + 2,300+ built-in)" else "Full DNS Tunnel ($engLabel · ready for Unbar / SlipNet / DNSTT link)"
        LANG_RU -> if (dom.isNotEmpty()) "Полный DNS-туннель ($engLabel · $dom · $resolverCount резолв. + 2300+ встр.)" else "Полный DNS-туннель ($engLabel · готово к импорту ссылки)"
        LANG_ZH -> if (dom.isNotEmpty()) "全量 DNS 隧道（$engLabel · $dom · $resolverCount 个解析器 + 2300+ 内置）" else "全量 DNS 隧道（$engLabel · 等待导入链接）"
        else -> if (dom.isNotEmpty()) "تونل کامل DNS ($engLabel · $dom · $resolverCount ریزالور + ۲۳۰۰+ داخلی)" else "تونل کامل DNS ($engLabel · آماده وارد کردن لینک Unbar / SlipNet / DNSTT)"
    }

    fun homeSummaryAether(lang: String, customEpLabel: String, savedEp: String): String = when (normalizeLang(lang)) {
        LANG_EN -> when {
            customEpLabel.isNotEmpty() -> "🎯 Aether Custom Setup active: $customEpLabel"
            savedEp.isNotEmpty() -> "⚡ Saved Aether IP ready: $savedEp"
            else -> "Aether direct · concurrent MASQUE H2/H3 & WireGuard racing"
        }
        LANG_RU -> when {
            customEpLabel.isNotEmpty() -> "🎯 Свои настройки Aether: $customEpLabel"
            savedEp.isNotEmpty() -> "⚡ Сохранённый IP Aether: $savedEp"
            else -> "Прямой Aether · параллельный подбор MASQUE H2/H3 и WireGuard"
        }
        LANG_ZH -> when {
            customEpLabel.isNotEmpty() -> "🎯 已启用 Aether 自定义设置：$customEpLabel"
            savedEp.isNotEmpty() -> "⚡ 已保存 Aether IP 就绪：$savedEp"
            else -> "Aether 直连 · MASQUE H2/H3 与 WireGuard 并发竞速"
        }
        else -> when {
            customEpLabel.isNotEmpty() -> "🎯 تنظیم شخصی Aether فعال: $customEpLabel (تست انحصاری)"
            savedEp.isNotEmpty() -> "⚡ IP ذخیره‌شده Aether آماده: $savedEp (تست سریع اول)"
            else -> "Aether مستقیم · رقابت همزمان MASQUE H2/H3 و WireGuard"
        }
    }

    fun psiphonSummaryText(
        lang: String,
        mode: String,
        regionCode: String,
        regionName: String,
        proxyOn: Boolean,
        proxyMode: String,
        proxyHost: String,
        proxyPort: String,
        viaAether: Boolean,
        beastMode: Boolean,
        deepScan: Boolean,
        turboProto: String,
        directProto: String,
        cdnProvider: String,
        cdnProto: String,
        beastWorkers: Int = 50
    ): String {
        val norm = normalizeLang(lang)
        val clampedWorkers = beastWorkers.coerceIn(20, 150)
        val regionBadge = when (norm) {
            LANG_EN -> if (regionCode == "auto") "Country: Auto (fastest)" else "Country: $regionName (${regionCode.uppercase()})"
            LANG_RU -> if (regionCode == "auto") "Страна: Авто (быстрейшая)" else "Страна: $regionName (${regionCode.uppercase()})"
            LANG_ZH -> if (regionCode == "auto") "国家：自动（最快）" else "国家：$regionName (${regionCode.uppercase()})"
            else -> if (regionCode == "auto") "کشور: خودکار (تست همه کشورها برای بالاترین سرعت)" else "کشور انتخابی: $regionName (${regionCode.uppercase()})"
        }
        val proxyBadge = if (!proxyOn) "" else when (norm) {
            LANG_EN -> if (proxyMode == "system") " · HTTP Proxy: System" else " · HTTP Proxy: $proxyHost:$proxyPort"
            LANG_RU -> if (proxyMode == "system") " · HTTP-прокси: Система" else " · HTTP-прокси: $proxyHost:$proxyPort"
            LANG_ZH -> if (proxyMode == "system") " · HTTP 代理：系统" else " · HTTP 代理：$proxyHost:$proxyPort"
            else -> if (proxyMode == "system") " · پروکسی HTTP: تنظیمات سیستم" else " · پروکسی HTTP: $proxyHost:$proxyPort"
        }
        val chain = if (viaAether && !proxyOn) "Aether ← Psiphon · " else ""
        val beast = when (norm) {
            LANG_EN -> if (beastMode) "Beast Mode ($clampedWorkers Workers)" else "Normal (16 Workers)"
            LANG_RU -> if (beastMode) "Beast Mode ($clampedWorkers воркеров)" else "Обычный (16 воркеров)"
            LANG_ZH -> if (beastMode) "极速模式（$clampedWorkers 线程）" else "常规模式（16 线程）"
            else -> if (beastMode) "Beast Mode فعال ($clampedWorkers Worker)" else "حالت عادی (۱۶ Worker)"
        }
        val deep = if (!deepScan) "" else when (norm) {
            LANG_EN -> " · Deep Scan On"
            LANG_RU -> " · Deep Scan вкл."
            LANG_ZH -> " · 深度扫描已开启"
            else -> " · Deep Scan روشن"
        }
        return when (mode) {
            "turbo-steady" -> "$chain${tr(norm, "توربو ضدافت (Turbo)")} · $beast$deep · ${turboProto.uppercase()} · $regionBadge$proxyBadge"
            "direct" -> "$chain${ipInfoDirect(norm)} · $beast · ${directProto.uppercase()} · $regionBadge$proxyBadge"
            "conduit" -> "${chain}Conduit · $beast · $regionBadge$proxyBadge"
            "cdn-fronting" -> "${chain}CDN Fronting · ${cdnProvider.uppercase()} · ${cdnProto.uppercase()}$deep · $regionBadge$proxyBadge"
            else -> "$chain${autoLabel(norm)} · $beast$deep · $regionBadge$proxyBadge"
        }
    }

    fun homeLivePingText(lang: String, state: String, ms: Long = 0L): String = when (normalizeLang(lang)) {
        LANG_EN -> when (state) {
            "testing" -> "Testing ping..."
            "ok" -> "Ping: $ms ms · Retest ↻"
            "error" -> "Ping error · Retry ↻"
            else -> "Test Ping ↻"
        }
        LANG_RU -> when (state) {
            "testing" -> "Проверка пинга..."
            "ok" -> "Пинг: $ms мс · Повторить ↻"
            "error" -> "Ошибка пинга · Повторить ↻"
            else -> "Тест пинга ↻"
        }
        LANG_ZH -> when (state) {
            "testing" -> "正在测试延迟..."
            "ok" -> "延迟：$ms ms · 重测 ↻"
            "error" -> "延迟测速失败 · 重试 ↻"
            else -> "测试延迟 ↻"
        }
        else -> when (state) {
            "testing" -> "در حال تست پینگ..."
            "ok" -> "پینگ: $ms ms · تست مجدد ↻"
            "error" -> "خطای پینگ · تلاش مجدد ↻"
            else -> "تست پینگ ↻"
        }
    }

    fun aetherScanModeTitle(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Scan mode"
        LANG_RU -> "Режим сканирования"
        LANG_ZH -> "扫描模式"
        else -> "Scan mode (حالت اسکن)"
    }

    fun aetherScanModeLabel(lang: String, mode: String): String {
        val m = mode.trim().lowercase()
        return when (normalizeLang(lang)) {
            LANG_EN, LANG_RU, LANG_ZH -> when (m) {
                "turbo" -> "Turbo"
                "thorough" -> "Thorough"
                "verified" -> "Verified"
                "ironclad" -> "Ironclad"
                else -> "Balanced"
            }
            else -> when (m) {
                "turbo" -> "Turbo (فوق‌سریع)"
                "thorough" -> "Thorough (عمیق)"
                "verified" -> "Verified (تأییدشده)"
                "ironclad" -> "Ironclad (ضدخطا)"
                else -> "Balanced (متعادل)"
            }
        }
    }

    fun aetherScanModeDesc(lang: String, mode: String): String {
        val m = mode.trim().lowercase()
        return when (normalizeLang(lang)) {
            LANG_EN -> when (m) {
                "turbo" -> "Fastest discovery (high concurrency, stops early)"
                "thorough" -> "Deeper subnet & port pool scan including H3"
                "verified" -> "Double-checks winning endpoints for stability"
                "ironclad" -> "Deepest pool + H3 + double stability verification"
                else -> "Balanced speed and endpoint verification"
            }
            LANG_RU -> when (m) {
                "turbo" -> "Максимальная скорость поиска (ранняя остановка)"
                "thorough" -> "Глубокий скан подсетей и портов, включая H3"
                "verified" -> "Двойная проверка лучших адресов на стабильность"
                "ironclad" -> "Максимальная глубина + H3 + двойная проверка"
                else -> "Баланс скорости поиска и точности проверки"
            }
            LANG_ZH -> when (m) {
                "turbo" -> "极速发现可用 IP（高并发，命中即停）"
                "thorough" -> "深度扫描更多网段与端口（含 H3）"
                "verified" -> "对候选节点执行双重稳定性验证"
                "ironclad" -> "最深地址池 + H3 + 双重稳定性验证"
                else -> "兼顾 IP 发现速度与验证准确度"
            }
            else -> when (m) {
                "turbo" -> "فوق‌سریع — پیدا کردن فوری IP با توقف زودهنگام"
                "thorough" -> "بررسی عمیق رنج‌ها و پورت‌های بیشتر (شامل H3)"
                "verified" -> "تأیید دومرحله‌ای پایداری IPهای برتر"
                "ironclad" -> "عمیق‌ترین اسکن + H3 + تأیید دومرحله‌ای کامل"
                else -> "متعادل بین سرعت کشف IP و دقت بررسی"
            }
        }
    }

    fun psiphonBeastModeTitle(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Beast Mode (Parallel Workers)"
        LANG_RU -> "Beast Mode (Параллельные воркеры)"
        LANG_ZH -> "极速模式（并发线程）"
        else -> "Beast Mode (ورکر موازی)"
    }

    fun psiphonBeastModeDesc(lang: String, workers: Int): String {
        val w = workers.coerceIn(20, 150)
        return when (normalizeLang(lang)) {
            LANG_EN -> "Concurrent dialer with $w parallel workers (20–150 range)."
            LANG_RU -> "Параллельное подключение: $w воркеров (диапазон 20–150)."
            LANG_ZH -> "使用 $w 个并发线程快速连接（范围 20–150）。"
            else -> "تلاش همزمان با $w ورکر موازی (بازه ۲۰ تا ۱۵۰) برای اتصال سریع در فیلترینگ سنگین"
        }
    }

    fun psiphonBeastWorkersLabel(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "Beast Mode Workers"
        LANG_RU -> "Воркеры Beast Mode"
        LANG_ZH -> "Beast Mode 并发线程数"
        else -> "تعداد ورکر Beast Mode"
    }

    fun psiphonBeastWorkersWarn(lang: String): String = when (normalizeLang(lang)) {
        LANG_EN -> "⚠️ 100+ workers may overheat your phone, drain battery, and raise CPU load."
        LANG_RU -> "⚠️ 100+ воркеров могут вызывать нагрев, расход батареи и нагрузку на CPU."
        LANG_ZH -> "⚠️ 100+ 线程可能导致手机发热、耗电加快并增加 CPU 负载。"
        else -> "⚠️ بالای ۱۰۰ ورکر ممکن است باعث داغ شدن گوشی، مصرف باتری بالا و فشار پردازنده شود."
    }

    fun localizeTransportStatus(lang: String, raw: String): String {
        val norm = normalizeLang(lang)
        if (norm == LANG_FA || raw.isBlank()) return raw
        val isEn = norm == LANG_EN
        val isRu = norm == LANG_RU
        val rules: List<Pair<String, Triple<String, String, String>>> = listOf(
            "مرحله ۲/۲ (Aether ← Tor): Aether متصل شد · در حال راه‌اندازی هسته Tor..." to Triple("Step 2/2 (Aether → Tor): Aether connected · starting Tor...", "Шаг 2/2 (Aether → Tor): Aether подключён · запуск Tor...", "第 2/2 步（Aether → Tor）：Aether 已连接 · 正在启动 Tor..."),
            "مرحله ۲/۲: Aether متصل شد · در حال اتصال Psiphon از طریق Aether..." to Triple("Step 2/2: Aether connected · connecting Psiphon...", "Шаг 2/2: Aether подключён · подключение Psiphon...", "第 2/2 步：Aether 已连接 · 正在连接 Psiphon..."),
            "مرحله ۲/۲: Aether متصل شد · در حال برقراری تونل IKEv2..." to Triple("Step 2/2: Aether connected · starting IKEv2...", "Шаг 2/2: Aether подключён · запуск IKEv2...", "第 2/2 步：Aether 已连接 · 正在建立 IKEv2..."),
            "چرخشی ضدتراتل متصل" to Triple("anti-throttle rotating connected", "анти-троттлинг подключён", "抗限速轮换已连接"),
            "تانل DoH رمزنگاری‌شده متصل (مسیر مستقیم)" to Triple("Encrypted DoH Tunnel connected (Direct)", "Шифрованный DoH-туннель подключён", "加密 DoH 隧道已连接（直连）"),
            "تونل DNS (UDP 53) متصل (فقط تلگرام)" to Triple("DNS Tunnel (UDP 53) connected (Telegram)", "DNS-туннель (UDP 53) подключён", "DNS 隧道（UDP 53）已连接（Telegram）"),
            "تونل DNS متصل (فقط تلگرام)" to Triple("DNS Tunnel connected (Telegram)", "DNS-туннель подключён", "DNS 隧道已连接（Telegram）"),
            "تانل کامل DNS (Soar + SSH) متصل شد" to Triple("Full DNS Tunnel (Soar + SSH) connected", "Полный DNS-туннель (Soar + SSH) подключён", "全量 DNS 隧道（Soar + SSH）已连接"),
            "تانل کامل DNS (Soar / Unbar) متصل شد" to Triple("Full DNS Tunnel (Soar / Unbar) connected", "Полный DNS-туннель (Soar / Unbar) подключён", "全量 DNS 隧道（Soar / Unbar）已连接"),
            "تانل کامل" to Triple("Full tunnel", "Полный туннель", "全量隧道"),
            "خودکار/مستقیم متصل" to Triple("Auto/Direct connected", "Авто/прямое подключено", "自动/直连已连接"),
            "خودکار متصل" to Triple("Auto connected", "Авто подключено", "自动已连接"),
            "مستقیم متصل شد" to Triple("Direct connected", "Прямое подключено", "直连已连接"),
            "تازه‌سازی #" to Triple("refresh #", "обновление #", "刷新 #"),
            "رایگان · ضد سانسور" to Triple("Free · Anti-censorship", "Бесплатно · обход блокировок", "免费 · 抗审查"),
            "رایگان" to Triple("Free", "Бесплатно", "免费"),
            "پروکسی HTTP" to Triple("HTTP Proxy", "HTTP-прокси", "HTTP 代理"),
            "فقط تلگرام" to Triple("Telegram only", "Только Telegram", "仅 Telegram"),
            "چندمسیره" to Triple("Multipath", "Мультипуть", "多路径"),
            "کانال" to Triple("ch", "кан.", "通道"),
            "خروجی:" to Triple("Exit:", "Выход:", "出口："),
            "در حال آماده‌سازی هسته اتصال..." to Triple("Preparing core...", "Подготовка ядра...", "正在准备核心..."),
            "در حال آماده‌سازی هسته Aether..." to Triple("Preparing Aether core...", "Подготовка Aether...", "正在准备 Aether 核心..."),
            "در حال تازه‌سازی توکن ProxyPass از Mozilla Guardian..." to Triple("Refreshing ProxyPass token...", "Обновление токена ProxyPass...", "正在刷新 ProxyPass 令牌..."),
            "متصل شد" to Triple("connected", "подключено", "已连接"),
            "متصل" to Triple("connected", "подключено", "已连接"),
            "اتصال" to Triple("connecting", "подключение", "连接中"),
            "قطع" to Triple("Disconnected", "Отключено", "已断开")
        )
        var out = raw
        for ((fa, trp) in rules) {
            if (out.contains(fa)) {
                val rep = when {
                    isEn -> trp.first
                    isRu -> trp.second
                    else -> trp.third
                }
                out = out.replace(fa, rep)
            }
        }
        return out
    }

    fun settingsConfirmRestartDetail(lang: String, kind: String): String = when (normalizeLang(lang)) {
        LANG_EN -> when (kind) {
            "aether_fast" -> "Reconnect required to apply the Aether Fast Connect setting."
            "aether_scan" -> "Reconnect required to apply the Aether Scan mode."
            "aether_custom" -> "Reconnect required to apply the Aether Custom Setup setting."
            "mode_proxy" -> "Reconnect required to switch to Local Proxy mode (SOCKS5 / HTTP)."
            "mode_vpn" -> "Reconnect required to switch to System VPN mode."
            "timeout" -> "Reconnect required to apply the new connection timeout."
            "split" -> "Reconnect required to change Per-App VPN routing mode."
            else -> "Reconnect required to apply this setting."
        }
        LANG_RU -> when (kind) {
            "aether_fast" -> "Для изменения быстрого подключения Aether требуется переподключение."
            "aether_scan" -> "Для изменения режима сканирования Aether требуется переподключение."
            "aether_custom" -> "Для изменения своих настроек Aether требуется переподключение."
            "mode_proxy" -> "Для переключения в режим локального прокси требуется переподключение."
            "mode_vpn" -> "Для переключения в режим системного VPN требуется переподключение."
            "timeout" -> "Для применения нового тайм-аута требуется переподключение."
            "split" -> "Для изменения режима маршрутизации приложений требуется переподключение."
            else -> "Для применения настройки требуется переподключение."
        }
        LANG_ZH -> when (kind) {
            "aether_fast" -> "更改 Aether 快速连接设置后需要重新连接。"
            "aether_scan" -> "更改 Aether 扫描模式后需要重新连接。"
            "aether_custom" -> "更改 Aether 自定义设置后需要重新连接。"
            "mode_proxy" -> "切换至本地代理模式（SOCKS5 / HTTP）需要重新连接。"
            "mode_vpn" -> "切换至系统 VPN 模式需要重新连接。"
            "timeout" -> "应用新的连接超时时间需要重新连接。"
            "split" -> "更改分应用代理模式需要重新连接。"
            else -> "更改此设置后需要重新连接。"
        }
        else -> when (kind) {
            "aether_fast" -> "برای تغییر وضعیت «اتصال سریع» Aether باید اتصال دوباره برقرار شود."
            "aether_scan" -> "برای تغییر حالت اسکن (Scan mode) در Aether باید اتصال دوباره برقرار شود."
            "aether_custom" -> "برای تغییر وضعیت «تنظیم شخصی» Aether باید اتصال دوباره برقرار شود."
            "mode_proxy" -> "برای جابجایی به حالت Proxy محلی (SOCKS5 / HTTP) باید اتصال فعلی مجدداً راه‌اندازی شود."
            "mode_vpn" -> "برای جابجایی به حالت VPN سیستمی باید اتصال فعلی مجدداً راه‌اندازی شود."
            "timeout" -> "برای اعمال حداکثر زمان تلاش اتصال جدید باید اتصال دوباره برقرار شود."
            "split" -> "برای تغییر حالت تونل کردن برنامه‌ها باید اتصال دوباره برقرار شود."
            else -> "برای اعمال این تغییر باید اتصال دوباره برقرار شود."
        }
    }

    fun dnsScannerText(lang: String, key: String): String = when (normalizeLang(lang)) {
        LANG_EN -> when (key) {
            "title" -> "DNS Resolver Scanner"
            "subtitle" -> "Full-screen high-speed scanner · sorted by RTT"
            "close" -> "Close"
            "source" -> "Source"
            "limit" -> "Limit"
            "workers" -> "Workers"
            "start" -> "Start Scan"
            "stop" -> "Stop"
            "ready" -> "Ready to scan. Choose source, limit, and worker count."
            "scanning" -> "Scanning resolvers..."
            "verifying" -> "Verifying domain on healthy resolvers..."
            "done" -> "Scan finished"
            "stopped" -> "Stopped by user"
            "empty" -> "No working resolvers found."
            "stat_tested" -> "Tested"
            "stat_found" -> "Working"
            "stat_speed" -> "Speed"
            "stat_elapsed" -> "Time"
            "copy_all" -> "Copy All"
            "save_file" -> "Save File"
            "add_top" -> "Add Top 10"
            "tap_hint" -> "Tap any IP to add it to the active DNS server"
            "saved_ok" -> "Working resolvers saved to file."
            "copied_ok" -> "Working resolvers copied to clipboard."
            "added_ok" -> "Added to active DNS server."
            "no_results" -> "No working resolvers to export yet."
            "src_full" -> "Full Pool"
            "src_ir" -> "Iran Pool"
            "src_custom" -> "Imported / Active"
            "src_cidr" -> "Custom CIDR"
            "cidr_hint" -> "Enter CIDR or IP ranges (e.g. 178.22.122.0/24)"
            else -> key
        }
        LANG_RU -> when (key) {
            "title" -> "Сканер DNS-резолверов"
            "subtitle" -> "Полноэкранный быстрый сканер · сортировка по RTT"
            "close" -> "Закрыть"
            "source" -> "Источник"
            "limit" -> "Лимит"
            "workers" -> "Потоки"
            "start" -> "Начать скан"
            "stop" -> "Стоп"
            "ready" -> "Готово к сканированию. Выберите источник, лимит и потоки."
            "scanning" -> "Сканирование резолверов..."
            "verifying" -> "Проверка домена на рабочих резолверах..."
            "done" -> "Сканирование завершено"
            "stopped" -> "Остановлено пользователем"
            "empty" -> "Рабочие резолверы не найдены."
            "stat_tested" -> "Проверено"
            "stat_found" -> "Рабочих"
            "stat_speed" -> "Скорость"
            "stat_elapsed" -> "Время"
            "copy_all" -> "Копировать все"
            "save_file" -> "Сохранить файл"
            "add_top" -> "Добавить топ-10"
            "tap_hint" -> "Нажмите на IP, чтобы добавить его в активный DNS-сервер"
            "saved_ok" -> "Рабочие резолверы сохранены в файл."
            "copied_ok" -> "Рабочие резолверы скопированы в буфер."
            "added_ok" -> "Добавлено в активный DNS-сервер."
            "no_results" -> "Нет рабочих резолверов для экспорта."
            "src_full" -> "Полный пул"
            "src_ir" -> "Пул Иран"
            "src_custom" -> "Импорт / активные"
            "src_cidr" -> "Свой CIDR"
            "cidr_hint" -> "Введите CIDR или IP (напр. 178.22.122.0/24)"
            else -> key
        }
        LANG_ZH -> when (key) {
            "title" -> "DNS 解析器扫描器"
            "subtitle" -> "全屏高速扫描 · 按延迟排序"
            "close" -> "关闭"
            "source" -> "来源"
            "limit" -> "数量"
            "workers" -> "并发"
            "start" -> "开始扫描"
            "stop" -> "停止"
            "ready" -> "已就绪，请选择扫描来源、数量和并发线程。"
            "scanning" -> "正在扫描解析器..."
            "verifying" -> "正在验证可用解析器的域名响应..."
            "done" -> "扫描完成"
            "stopped" -> "已由用户停止"
            "empty" -> "未找到可用的解析器。"
            "stat_tested" -> "已测试"
            "stat_found" -> "可用"
            "stat_speed" -> "速度"
            "stat_elapsed" -> "耗时"
            "copy_all" -> "复制全部"
            "save_file" -> "导出文件"
            "add_top" -> "添加前 10 个"
            "tap_hint" -> "点击任意 IP 即可添加到当前 DNS 服务器"
            "saved_ok" -> "已将可用解析器保存到文件。"
            "copied_ok" -> "已复制全部可用解析器。"
            "added_ok" -> "已添加到当前 DNS 服务器。"
            "no_results" -> "暂无可导出的解析器。"
            "src_full" -> "完整地址池"
            "src_ir" -> "伊朗地址池"
            "src_custom" -> "已导入 / 当前"
            "src_cidr" -> "自定义 CIDR"
            "cidr_hint" -> "输入 CIDR 或 IP（如 178.22.122.0/24）"
            else -> key
        }
        else -> when (key) {
            "title" -> "اسکن ریزالور DNS"
            "subtitle" -> "اسکنر تمام‌صفحه و پرسرعت · مرتب‌شده بر اساس پینگ"
            "close" -> "بستن"
            "source" -> "منبع"
            "limit" -> "تعداد"
            "workers" -> "رشته‌ها"
            "start" -> "شروع اسکن"
            "stop" -> "توقف"
            "ready" -> "آماده اسکن؛ منبع، تعداد و سرعت اسکن را انتخاب کنید."
            "scanning" -> "در حال اسکن ریزالورها..."
            "verifying" -> "در حال تأیید دامنه روی ریزالورهای سالم..."
            "done" -> "اسکن پایان یافت"
            "stopped" -> "متوقف‌شده توسط کاربر"
            "empty" -> "ریزالور سالمی پیدا نشد."
            "stat_tested" -> "تست‌شده"
            "stat_found" -> "سالم"
            "stat_speed" -> "سرعت"
            "stat_elapsed" -> "زمان"
            "copy_all" -> "کپی همه"
            "save_file" -> "ذخیره فایل"
            "add_top" -> "افزودن ۱۰ برتر"
            "tap_hint" -> "برای افزودن به سرور فعال DNS روی هر IP بزنید"
            "saved_ok" -> "لیست ریزالورهای سالم در فایل ذخیره شد."
            "copied_ok" -> "همه ریزالورهای سالم کپی شدند."
            "added_ok" -> "به سرور فعال DNS اضافه شد."
            "no_results" -> "هنوز ریزالور سالمی برای خروجی گرفتن وجود ندارد."
            "src_full" -> "استخر کامل"
            "src_ir" -> "استخر ایران"
            "src_custom" -> "فایل / فعال"
            "src_cidr" -> "رنج CIDR دلخواه"
            "cidr_hint" -> "رنج CIDR یا IP وارد کنید (مثلاً 178.22.122.0/24)"
            else -> key
        }
    }
}
