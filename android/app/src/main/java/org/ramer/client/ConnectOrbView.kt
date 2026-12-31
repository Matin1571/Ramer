package org.ramer.client

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.util.AttributeSet
import android.view.Choreographer
import android.view.View
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin

/**
 * Hardware-accelerated Canvas choreography view rendered behind the hero connect button.
 * Drives idle precision bezel orbits, connecting radar sweep & sonar waves, connect-success
 * shockwave & particle burst, connected harmonic shield arcs, and disconnect recoil with
 * full Day/Night and per-protocol palette support. Zero GC allocations inside onDraw.
 */
class ConnectOrbView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    enum class OrbState { IDLE, CONNECTING, CONNECTED }

    private var state: OrbState = OrbState.IDLE
    private var isDayTheme: Boolean = false
    private var protocolKey: String = "aether"
    private var staticMode: Boolean = false

    // Resolved RGB palette components for current protocol + theme
    private var primaryColor: Int = Color.parseColor("#38BDF8")
    private var secondaryColor: Int = Color.parseColor("#14B8A6")
    private var connectedColor: Int = Color.parseColor("#10B981")
    private var connectingColor: Int = Color.parseColor("#F59E0B")

    // Continuous time accumulators (seconds) driven by Choreographer (immune to animator_duration_scale == 0)
    private var timeSec: Float = 0f
    private var lastFrameNs: Long = 0L
    private var lastDrawNs: Long = 0L
    private var isFrameLoopActive: Boolean = false

    // One-shot burst & recoil timers (0..1 progress, -1 = inactive)
    private var burstProgress: Float = -1f
    private var recoilProgress: Float = -1f

    // Preallocated paints & geometry
    private val auraPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val arcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val tickPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val radarPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val sparkPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }

    private val rectOuter = RectF()
    private val rectMid = RectF()
    private val rectInner = RectF()
    private val rectRadar = RectF()
    private val sweepMatrix = Matrix()
    private var dashEffect: DashPathEffect? = null
    private var dashDensity: Float = -1f

    private var cachedWidth = 0
    private var cachedHeight = 0
    private var cachedAuraColor = 0
    private var cachedRadarColor = 0
    private var radarShader: SweepGradient? = null
    private var auraShaderIdle: RadialGradient? = null
    private var auraShaderConnected: RadialGradient? = null
    private var auraShaderConnecting: RadialGradient? = null

    // Fixed radial spark particle pool for connect-success burst (zero GC)
    private val sparkAngles = FloatArray(SPARK_COUNT)
    private val sparkSpeeds = FloatArray(SPARK_COUNT)
    private val sparkLengths = FloatArray(SPARK_COUNT)
    private val sparkSizes = FloatArray(SPARK_COUNT)
    private val sparkTints = FloatArray(SPARK_COUNT) // 0 = white/core, 0.5 = primary, 1 = connected

    // Subtle floating idle/connecting dust nodes
    private val nodeAngles = FloatArray(NODE_COUNT)
    private val nodeSpeeds = FloatArray(NODE_COUNT)
    private val nodeRadii = FloatArray(NODE_COUNT)
    private val nodePhases = FloatArray(NODE_COUNT)

    init {
        // Deterministic organic-feeling spark & node seed (no Random allocation per frame)
        for (i in 0 until SPARK_COUNT) {
            val baseAngle = (i.toFloat() / SPARK_COUNT.toFloat()) * (2f * PI.toFloat())
            val jitter = (((i * 37) % 13) - 6) * 0.025f
            sparkAngles[i] = baseAngle + jitter
            sparkSpeeds[i] = 0.72f + ((i * 53) % 11) * 0.048f
            sparkLengths[i] = 10f + ((i * 29) % 9) * 1.9f
            sparkSizes[i] = 1.6f + ((i * 17) % 5) * 0.42f
            sparkTints[i] = when (i % 3) {
                0 -> 0f
                1 -> 0.5f
                else -> 1f
            }
        }
        for (i in 0 until NODE_COUNT) {
            nodeAngles[i] = (i.toFloat() / NODE_COUNT.toFloat()) * (2f * PI.toFloat())
            nodeSpeeds[i] = if (i % 2 == 0) (0.28f + (i % 4) * 0.08f) else -(0.22f + (i % 3) * 0.09f)
            nodeRadii[i] = 0.67f + (i % 4) * 0.068f
            nodePhases[i] = i * 0.91f
        }
        applyPalette()
    }

    fun setOrbState(newState: OrbState) {
        if (state == newState) return
        state = newState
        invalidate()
        syncAnimatorState()
    }

    fun setDayTheme(day: Boolean) {
        if (isDayTheme == day) return
        isDayTheme = day
        applyPalette()
        invalidateShaders()
        invalidate()
    }

    fun setProtocol(protocol: String) {
        val norm = protocol.trim().lowercase()
        if (protocolKey == norm) return
        protocolKey = norm
        applyPalette()
        invalidateShaders()
        invalidate()
    }

    fun setStaticMode(enabled: Boolean) {
        if (staticMode == enabled) return
        staticMode = enabled
        syncAnimatorState()
        invalidate()
    }

    fun triggerConnectBurst() {
        burstProgress = 0f
        recoilProgress = -1f
        invalidate()
        syncAnimatorState()
    }

    fun triggerDisconnectRecoil() {
        recoilProgress = 0f
        burstProgress = -1f
        invalidate()
        syncAnimatorState()
    }

    fun resumeAnimationIfVisible() {
        syncAnimatorState()
        invalidate()
    }

    private fun applyPalette() {
        when (protocolKey) {
            "firefox", "ff", "fpn", "firefox-vpn" -> {
                primaryColor = Color.parseColor(if (isDayTheme) "#EA580C" else "#FB923C")
                secondaryColor = Color.parseColor(if (isDayTheme) "#C2410C" else "#F97316")
                connectingColor = Color.parseColor(if (isDayTheme) "#D97706" else "#FDBA74")
            }
            "psiphon" -> {
                primaryColor = Color.parseColor(if (isDayTheme) "#DB2777" else "#EC4899")
                secondaryColor = Color.parseColor(if (isDayTheme) "#BE185D" else "#F472B6")
                connectingColor = Color.parseColor(if (isDayTheme) "#DB2777" else "#F9A8D4")
            }
            "tor", "onion", "tor-aether" -> {
                primaryColor = Color.parseColor(if (isDayTheme) "#7C3AED" else "#A855F7")
                secondaryColor = Color.parseColor(if (isDayTheme) "#9333EA" else "#C084FC")
                connectingColor = Color.parseColor(if (isDayTheme) "#7C3AED" else "#D8B4FE")
            }
            "v2ray", "xray", "vless", "vmess", "trojan", "ss" -> {
                primaryColor = Color.parseColor(if (isDayTheme) "#4338CA" else "#6366F1")
                secondaryColor = Color.parseColor(if (isDayTheme) "#4F46E5" else "#818CF8")
                connectingColor = Color.parseColor(if (isDayTheme) "#4F46E5" else "#A5B4FC")
            }
            "ikev2", "relay", "ikev2-eap" -> {
                primaryColor = Color.parseColor(if (isDayTheme) "#CA8A04" else "#FACC15")
                secondaryColor = Color.parseColor(if (isDayTheme) "#EAB308" else "#FDE047")
                connectingColor = Color.parseColor(if (isDayTheme) "#CA8A04" else "#FEF08A")
            }
            "dns", "dnstt" -> {
                primaryColor = Color.parseColor(if (isDayTheme) "#0D9488" else "#2DD4BF")
                secondaryColor = Color.parseColor(if (isDayTheme) "#0F766E" else "#14B8A6")
                connectingColor = Color.parseColor(if (isDayTheme) "#0D9488" else "#5EEAD4")
            }
            else -> {
                // Aether / Warp — Electric Sky / Cyan
                primaryColor = Color.parseColor(if (isDayTheme) "#0284C7" else "#38BDF8")
                secondaryColor = Color.parseColor(if (isDayTheme) "#0EA5E9" else "#22D3EE")
                connectingColor = Color.parseColor(if (isDayTheme) "#D97706" else "#FBBF24")
            }
        }
        connectedColor = Color.parseColor(if (isDayTheme) "#059669" else "#10B981")
    }

    private fun invalidateShaders() {
        cachedAuraColor = 0
        cachedRadarColor = 0
        radarShader = null
        auraShaderIdle = null
        auraShaderConnected = null
        auraShaderConnecting = null
    }

    private fun ensureShaders(cx: Float, cy: Float, maxR: Float) {
        val w = width
        val h = height
        if (w <= 0 || h <= 0 || maxR <= 1f) return
        if (w == cachedWidth && h == cachedHeight && cachedAuraColor == primaryColor && auraShaderIdle != null) {
            return
        }
        cachedWidth = w
        cachedHeight = h
        cachedAuraColor = primaryColor

        val pr = Color.red(primaryColor)
        val pg = Color.green(primaryColor)
        val pb = Color.blue(primaryColor)
        val cr = Color.red(connectedColor)
        val cg = Color.green(connectedColor)
        val cb = Color.blue(connectedColor)
        val wr = Color.red(connectingColor)
        val wg = Color.green(connectingColor)
        val wb = Color.blue(connectingColor)

        auraShaderIdle = RadialGradient(
            cx, cy, maxR * 0.98f,
            intArrayOf(
                Color.argb(if (isDayTheme) 56 else 74, pr, pg, pb),
                Color.argb(if (isDayTheme) 24 else 32, pr, pg, pb),
                Color.argb(0, pr, pg, pb)
            ),
            floatArrayOf(0.45f, 0.72f, 1f),
            Shader.TileMode.CLAMP
        )

        auraShaderConnecting = RadialGradient(
            cx, cy, maxR * 0.98f,
            intArrayOf(
                Color.argb(if (isDayTheme) 72 else 98, wr, wg, wb),
                Color.argb(if (isDayTheme) 34 else 48, pr, pg, pb),
                Color.argb(0, wr, wg, wb)
            ),
            floatArrayOf(0.40f, 0.70f, 1f),
            Shader.TileMode.CLAMP
        )

        auraShaderConnected = RadialGradient(
            cx, cy, maxR * 0.98f,
            intArrayOf(
                Color.argb(if (isDayTheme) 72 else 112, cr, cg, cb),
                Color.argb(if (isDayTheme) 30 else 48, pr, pg, pb),
                Color.argb(0, cr, cg, cb)
            ),
            floatArrayOf(0.44f, 0.72f, 1f),
            Shader.TileMode.CLAMP
        )

        cachedRadarColor = connectingColor
        radarShader = SweepGradient(
            cx, cy,
            intArrayOf(
                Color.argb(0, wr, wg, wb),
                Color.argb(0, wr, wg, wb),
                Color.argb(if (isDayTheme) 58 else 82, wr, wg, wb),
                Color.argb(if (isDayTheme) 120 else 155, pr, pg, pb),
                Color.argb(0, pr, pg, pb)
            ),
            floatArrayOf(0f, 0.56f, 0.80f, 0.94f, 1f)
        )
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        lastFrameNs = System.nanoTime()
        syncAnimatorState()
    }

    override fun onDetachedFromWindow() {
        stopAnimator()
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        syncAnimatorState()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        syncAnimatorState()
    }

    private val frameCallback = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!isFrameLoopActive) return
            if (!isAttachedToWindow || !isShown || windowVisibility != View.VISIBLE) {
                stopAnimator()
                return
            }
            val throttledMode = staticMode &&
                state != OrbState.CONNECTING &&
                burstProgress < 0f &&
                recoilProgress < 0f
            if (throttledMode && lastDrawNs != 0L && (frameTimeNanos - lastDrawNs) < THROTTLED_FRAME_INTERVAL_NS) {
                Choreographer.getInstance().postFrameCallback(this)
                return
            }
            val dt = if (lastFrameNs == 0L) {
                0.016f
            } else {
                ((frameTimeNanos - lastFrameNs).coerceIn(1_000_000L, 64_000_000L)) / 1_000_000_000f
            }
            lastFrameNs = frameTimeNanos
            lastDrawNs = frameTimeNanos
            timeSec += dt
            if (burstProgress >= 0f) {
                burstProgress += dt / 0.95f
                if (burstProgress >= 1f) burstProgress = -1f
            }
            if (recoilProgress >= 0f) {
                recoilProgress += dt / 0.48f
                if (recoilProgress >= 1f) recoilProgress = -1f
            }
            invalidate()
            Choreographer.getInstance().postFrameCallback(this)
        }
    }

    private fun syncAnimatorState() {
        val shouldRun = isAttachedToWindow &&
            isShown &&
            windowVisibility == View.VISIBLE
        if (shouldRun) {
            if (!isFrameLoopActive) {
                isFrameLoopActive = true
                lastFrameNs = 0L
                lastDrawNs = 0L
                Choreographer.getInstance().removeFrameCallback(frameCallback)
                Choreographer.getInstance().postFrameCallback(frameCallback)
            }
        } else {
            stopAnimator()
        }
    }

    private fun stopAnimator() {
        if (isFrameLoopActive) {
            isFrameLoopActive = false
            Choreographer.getInstance().removeFrameCallback(frameCallback)
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 12f || h <= 12f) return

        val d = resources.displayMetrics.density
        if (dashDensity != d) {
            dashDensity = d
            dashEffect = DashPathEffect(floatArrayOf(2.4f * d, 5.8f * d), 0f)
        }

        val cx = w * 0.5f
        val cy = h * 0.5f
        val maxR = min(w, h) * 0.49f
        // Orb core button is ~60% of container diameter (radius = 0.60 * maxR)
        val coreR = maxR * 0.60f

        ensureShaders(cx, cy, maxR)

        val breath = (sin(timeSec * 1.9f) + 1f) * 0.5f

        when (state) {
            OrbState.IDLE -> drawIdle(canvas, cx, cy, maxR, coreR, d, breath)
            OrbState.CONNECTING -> drawConnecting(canvas, cx, cy, maxR, coreR, d)
            OrbState.CONNECTED -> drawConnected(canvas, cx, cy, maxR, coreR, d, breath)
        }

        // Transient disconnect recoil contraction ring
        if (recoilProgress in 0f..1f) {
            val ease = 1f - (1f - recoilProgress).pow(2f)
            val rad = coreR * (1.28f - ease * 0.34f)
            val alpha = ((1f - ease) * (if (isDayTheme) 150f else 190f)).toInt().coerceIn(0, 255)
            ringPaint.strokeWidth = (2.6f - ease * 1.4f) * d
            ringPaint.color = withAlpha(primaryColor, alpha)
            canvas.drawCircle(cx, cy, rad, ringPaint)
        }

        // Transient connect-success dual shockwave + radial sparks
        if (burstProgress in 0f..1f) {
            drawConnectBurst(canvas, cx, cy, maxR, coreR, d, burstProgress)
        }
    }

    private fun drawIdle(canvas: Canvas, cx: Float, cy: Float, maxR: Float, coreR: Float, d: Float, breath: Float) {
        // 1) Calm breathing ambient aura
        auraPaint.shader = auraShaderIdle
        auraPaint.alpha = (155 + breath * 80).toInt().coerceIn(0, 255)
        canvas.drawCircle(cx, cy, maxR * (0.90f + breath * 0.05f), auraPaint)
        auraPaint.alpha = 255

        // 2) Precision compass/horology ticks rotating smoothly
        val tickOuter = maxR * 0.89f
        val tickInner = maxR * 0.835f
        val tickInnerCardinal = maxR * 0.79f
        val slowAngle = timeSec * 0.22f
        for (i in 0 until 48) {
            val isMajor = i % 12 == 0
            val isMid = i % 6 == 0
            val ang = slowAngle + (i * (2f * PI.toFloat() / 48f))
            val ca = cos(ang)
            val sa = sin(ang)
            val inner = if (isMajor) tickInnerCardinal else if (isMid) (tickInner - 2f * d) else tickInner
            val alpha = when {
                isMajor -> if (isDayTheme) 145 else 155
                isMid -> if (isDayTheme) 90 else 95
                else -> if (isDayTheme) 48 else 52
            }
            tickPaint.strokeWidth = (if (isMajor) 1.7f else 0.9f) * d
            tickPaint.color = withAlpha(primaryColor, alpha)
            canvas.drawLine(cx + ca * inner, cy + sa * inner, cx + ca * tickOuter, cy + sa * tickOuter, tickPaint)
        }

        // 3) Subtle dotted outer orbit track
        ringPaint.strokeWidth = 0.95f * d
        ringPaint.pathEffect = dashEffect
        ringPaint.color = withAlpha(primaryColor, if (isDayTheme) 85 else 72)
        canvas.drawCircle(cx, cy, maxR * 0.935f, ringPaint)
        ringPaint.pathEffect = null

        // 4) Counter-drifting twin hairline arcs hugging the button
        val midR = coreR * 1.18f
        rectMid.set(cx - midR, cy - midR, cx + midR, cy + midR)
        val rotDeg = (timeSec * 36f) % 360f
        arcPaint.strokeWidth = 1.9f * d
        arcPaint.color = withAlpha(primaryColor, if (isDayTheme) 165 else 175)
        canvas.drawArc(rectMid, rotDeg, 78f, false, arcPaint)
        arcPaint.color = withAlpha(secondaryColor, if (isDayTheme) 130 else 145)
        canvas.drawArc(rectMid, rotDeg + 180f, 62f, false, arcPaint)

        // 5) Soft inner silhouette halo
        ringPaint.strokeWidth = 1.0f * d
        ringPaint.color = withAlpha(primaryColor, (if (isDayTheme) 56 else 64) + (breath * 38).toInt())
        canvas.drawCircle(cx, cy, coreR * 1.08f, ringPaint)

        // 6) Quiet orbiting pearl marker on outer track
        val orbA = timeSec * 0.70f
        val ox = cx + cos(orbA) * (maxR * 0.935f)
        val oy = cy + sin(orbA) * (maxR * 0.935f)
        dotPaint.color = withAlpha(primaryColor, if (isDayTheme) 90 else 115)
        canvas.drawCircle(ox, oy, 5.2f * d, dotPaint)
        dotPaint.color = if (isDayTheme) primaryColor else Color.WHITE
        canvas.drawCircle(ox, oy, 2.2f * d, dotPaint)
    }

    private fun drawConnecting(canvas: Canvas, cx: Float, cy: Float, maxR: Float, coreR: Float, d: Float) {
        // 1) Warm charging radial aura
        val pulse = (sin(timeSec * 5.2f) + 1f) * 0.5f
        auraPaint.shader = auraShaderConnecting
        auraPaint.alpha = (180 + pulse * 75).toInt().coerceIn(0, 255)
        canvas.drawCircle(cx, cy, maxR * (0.94f + pulse * 0.04f), auraPaint)
        auraPaint.alpha = 255

        // 2) Rotating radar sweep wedge illuminating the track
        val radarR = maxR * 0.94f
        val sweepDeg = (timeSec * 235f) % 360f
        radarShader?.let { shader ->
            sweepMatrix.setRotate(sweepDeg, cx, cy)
            shader.setLocalMatrix(sweepMatrix)
            radarPaint.shader = shader
            rectRadar.set(cx - radarR, cy - radarR, cx + radarR, cy + radarR)
            canvas.drawCircle(cx, cy, radarR, radarPaint)
        }

        // 3) 3 staggered sonar pulse rings
        for (i in 0 until 3) {
            val phase = ((timeSec * 0.85f) + i * 0.333f) % 1f
            val ease = 1f - (1f - phase).pow(2.2f)
            val rad = coreR * 0.98f + ease * (maxR * 0.97f - coreR * 0.98f)
            val alpha = ((1f - phase).pow(1.4f) * (if (isDayTheme) 150f else 185f)).toInt().coerceIn(0, 255)
            ringPaint.strokeWidth = (2.1f - ease * 1.1f) * d
            ringPaint.color = withAlpha(if (i == 1) primaryColor else connectingColor, alpha)
            canvas.drawCircle(cx, cy, rad, ringPaint)
        }

        // 4) Illuminated telemetry ticks (brightened near radar sweep angle)
        val tickOuter = maxR * 0.91f
        val tickInner = maxR * 0.85f
        val sweepRad = Math.toRadians(sweepDeg.toDouble()).toFloat()
        for (i in 0 until 48) {
            val ang = i * (2f * PI.toFloat() / 48f)
            var diff = (sweepRad - ang) % (2f * PI.toFloat())
            if (diff < 0f) diff += 2f * PI.toFloat()
            val wake = if (diff < 1.3f) (1f - diff / 1.3f) else 0f
            val isMajor = i % 6 == 0
            val alpha = (48 + wake * 195 + if (isMajor) 30 else 0).toInt().coerceIn(0, 255)
            tickPaint.strokeWidth = (if (isMajor) 1.7f else 1.0f) * d
            tickPaint.color = withAlpha(if (wake > 0.4f) connectingColor else primaryColor, alpha)
            val ca = cos(ang)
            val sa = sin(ang)
            canvas.drawLine(cx + ca * tickInner, cy + sa * tickInner, cx + ca * tickOuter, cy + sa * tickOuter, tickPaint)
        }

        // 5) Counter-rotating kinetic segmented arcs
        val rOut = maxR * 0.78f
        val rIn = coreR * 1.13f
        rectOuter.set(cx - rOut, cy - rOut, cx + rOut, cy + rOut)
        rectInner.set(cx - rIn, cy - rIn, cx + rIn, cy + rIn)

        val fastCw = (timeSec * 195f) % 360f
        val medCcw = (-timeSec * 140f) % 360f

        arcPaint.strokeWidth = 2.8f * d
        arcPaint.color = withAlpha(connectingColor, if (isDayTheme) 220 else 235)
        for (k in 0 until 3) {
            canvas.drawArc(rectOuter, fastCw + k * 120f, 52f, false, arcPaint)
        }

        arcPaint.strokeWidth = 2.2f * d
        arcPaint.color = withAlpha(primaryColor, if (isDayTheme) 205 else 225)
        for (k in 0 until 2) {
            canvas.drawArc(rectInner, medCcw + k * 180f, 96f, false, arcPaint)
        }

        // 6) Orbiting energy nodes spiraling gently
        for (i in 0 until NODE_COUNT) {
            val a = nodeAngles[i] + timeSec * nodeSpeeds[i] * 3.8f
            val rN = maxR * (0.71f + ((sin(timeSec * 2.8f + nodePhases[i]) + 1f) * 0.10f))
            val nx = cx + cos(a) * rN
            val ny = cy + sin(a) * rN
            dotPaint.color = withAlpha(connectingColor, 110)
            canvas.drawCircle(nx, ny, 4.4f * d, dotPaint)
            dotPaint.color = Color.WHITE
            canvas.drawCircle(nx, ny, 1.8f * d, dotPaint)
        }
    }

    private fun drawConnected(canvas: Canvas, cx: Float, cy: Float, maxR: Float, coreR: Float, d: Float, breath: Float) {
        // 1) Serene luminous shield aura
        auraPaint.shader = auraShaderConnected
        auraPaint.alpha = (185 + breath * 65).toInt().coerceIn(0, 255)
        canvas.drawCircle(cx, cy, maxR * (0.94f + breath * 0.045f), auraPaint)
        auraPaint.alpha = 255

        // 2) Crisp radial crown ticks pulsing softly
        val tickOuter = maxR * 0.90f
        val tickInnerBase = maxR * 0.845f
        for (i in 0 until 60) {
            val ang = i * (2f * PI.toFloat() / 60f)
            val isMajor = i % 5 == 0
            val wave = (sin(ang * 3f - timeSec * 2.6f) + 1f) * 0.5f
            val alpha = ((if (isMajor) 105 else 48) + wave * (if (isMajor) 115 else 55)).toInt().coerceIn(0, 255)
            tickPaint.strokeWidth = (if (isMajor) 1.65f else 0.85f) * d
            tickPaint.color = withAlpha(if (isMajor) connectedColor else primaryColor, alpha)
            val inner = if (isMajor) (tickInnerBase - (1.8f + wave * 2.1f) * d) else tickInnerBase
            val ca = cos(ang)
            val sa = sin(ang)
            canvas.drawLine(cx + ca * inner, cy + sa * inner, cx + ca * tickOuter, cy + sa * tickOuter, tickPaint)
        }

        // 3) Quiet breathing shield halo rings
        ringPaint.strokeWidth = 1.25f * d
        ringPaint.color = withAlpha(connectedColor, (if (isDayTheme) 80 else 95) + (breath * 65).toInt())
        canvas.drawCircle(cx, cy, coreR * (1.10f + breath * 0.05f), ringPaint)

        ringPaint.strokeWidth = 0.85f * d
        ringPaint.color = withAlpha(primaryColor, if (isDayTheme) 56 else 64)
        canvas.drawCircle(cx, cy, maxR * 0.94f, ringPaint)

        // 4) Harmonic dual flowing energy arcs
        val rOut = maxR * 0.81f
        val rIn = coreR * 1.17f
        rectOuter.set(cx - rOut, cy - rOut, cx + rOut, cy + rOut)
        rectInner.set(cx - rIn, cy - rIn, cx + rIn, cy + rIn)

        val slowOrbit = (timeSec * 46f) % 360f
        val counterOrbit = (-timeSec * 30f) % 360f

        arcPaint.strokeWidth = 2.6f * d
        arcPaint.color = withAlpha(connectedColor, if (isDayTheme) 215 else 235)
        canvas.drawArc(rectOuter, slowOrbit, 118f, false, arcPaint)
        arcPaint.color = withAlpha(primaryColor, if (isDayTheme) 155 else 175)
        canvas.drawArc(rectOuter, slowOrbit + 180f, 94f, false, arcPaint)

        arcPaint.strokeWidth = 1.8f * d
        arcPaint.color = withAlpha(secondaryColor, if (isDayTheme) 165 else 185)
        canvas.drawArc(rectInner, counterOrbit, 132f, false, arcPaint)
        canvas.drawArc(rectInner, counterOrbit + 180f, 132f, false, arcPaint)

        // 5) 3 tranquil orbiting shield pearls with soft glow
        for (i in 0 until 3) {
            val a = Math.toRadians((slowOrbit + i * 120f).toDouble()).toFloat()
            val px = cx + cos(a) * rOut
            val py = cy + sin(a) * rOut
            dotPaint.color = withAlpha(connectedColor, 105)
            canvas.drawCircle(px, py, 6.0f * d, dotPaint)
            dotPaint.color = if (isDayTheme) connectedColor else Color.WHITE
            canvas.drawCircle(px, py, 2.3f * d, dotPaint)
        }
    }

    private fun drawConnectBurst(canvas: Canvas, cx: Float, cy: Float, maxR: Float, coreR: Float, d: Float, p: Float) {
        val easeOut = 1f - (1f - p).pow(3f)
        val fade = (1f - p).pow(1.45f)

        // Inner flash halo lock
        if (p < 0.45f) {
            val f = (1f - p / 0.45f)
            ringPaint.strokeWidth = (8f * f + 2f) * d
            ringPaint.color = withAlpha(if (isDayTheme) connectedColor else Color.WHITE, (f * 155f).toInt().coerceIn(0, 255))
            canvas.drawCircle(cx, cy, coreR * (1.0f + (1f - f) * 0.24f), ringPaint)
        }

        // Primary crisp shockwave ring
        val rWave1 = coreR * 0.96f + easeOut * (maxR * 1.06f - coreR * 0.96f)
        ringPaint.strokeWidth = (3.6f * (1f - p) + 0.6f) * d
        ringPaint.color = withAlpha(connectedColor, (fade * 240f).toInt().coerceIn(0, 255))
        canvas.drawCircle(cx, cy, rWave1, ringPaint)

        // Secondary lagging wider halo ring
        if (p > 0.12f) {
            val p2 = ((p - 0.12f) / 0.88f).coerceIn(0f, 1f)
            val ease2 = 1f - (1f - p2).pow(2.5f)
            val rWave2 = coreR * 0.98f + ease2 * (maxR * 1.08f - coreR * 0.98f)
            ringPaint.strokeWidth = (2.2f * (1f - p2) + 0.4f) * d
            ringPaint.color = withAlpha(primaryColor, ((1f - p2).pow(1.6f) * 185f).toInt().coerceIn(0, 255))
            canvas.drawCircle(cx, cy, rWave2, ringPaint)
        }

        // Radial tapered luminous sparks
        for (i in 0 until SPARK_COUNT) {
            val ang = sparkAngles[i]
            val dist = coreR * 0.96f + easeOut * sparkSpeeds[i] * (maxR * 0.44f)
            val tailLen = sparkLengths[i] * d * (1f - p * 0.72f)
            val ca = cos(ang)
            val sa = sin(ang)
            val x1 = cx + ca * (dist - tailLen).coerceAtLeast(coreR * 0.85f)
            val y1 = cy + sa * (dist - tailLen).coerceAtLeast(coreR * 0.85f)
            val x2 = cx + ca * dist
            val y2 = cy + sa * dist
            val tint = when {
                sparkTints[i] < 0.25f -> if (isDayTheme) connectedColor else Color.WHITE
                sparkTints[i] < 0.75f -> primaryColor
                else -> connectedColor
            }
            sparkPaint.strokeWidth = sparkSizes[i] * d * (1f - p * 0.5f)
            sparkPaint.color = withAlpha(tint, (fade * 235f).toInt().coerceIn(0, 255))
            canvas.drawLine(x1, y1, x2, y2, sparkPaint)
        }
    }

    private fun withAlpha(color: Int, alpha: Int): Int {
        return Color.argb(alpha.coerceIn(0, 255), Color.red(color), Color.green(color), Color.blue(color))
    }

    companion object {
        private const val SPARK_COUNT = 22
        private const val NODE_COUNT = 6
        private const val THROTTLED_FRAME_INTERVAL_NS = 48_000_000L
    }
}
