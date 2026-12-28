package org.ramer.client

import android.content.Context

/**
 * Lightweight 4-language runtime localization helper for RAM VPN.
 * Supports Persian (fa, RTL default), English (en), Russian (ru), and Chinese (zh).
 */
object AppI18n {
    const val PREF_KEY_LANG = "app_language_code"

    const val LANG_FA = "fa"
    const val LANG_EN = "en"
    const val LANG_RU = "ru"
    const val LANG_ZH = "zh"

    val supportedCodes = listOf(LANG_FA, LANG_EN, LANG_RU, LANG_ZH)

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
