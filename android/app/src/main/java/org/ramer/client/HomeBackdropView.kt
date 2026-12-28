package org.ramer.client

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

/**
 * Full-bleed living Aurora Borealis home screen backdrop ported from the web preview.
 * Uses feathered elliptical radial plumes (zero blur filters, zero banding) locked
 * to the ConnectOrbView position and reacts smoothly to theme, protocol, and state.
 */
class HomeBackdropView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    enum class BackdropState { IDLE, CONNECTING, CONNECTED }

    private var state: BackdropState = BackdropState.IDLE
    private var isDayTheme: Boolean = false
    private var protocolKey: String = "aether"
    private var animTime: Float = 0f
    private var lastFrameNs: Long = 0L
    private var orbCenterXNorm: Float = 0.5f
    private var orbCenterYNorm: Float = 0.25f

    private var curPrimary = intArrayOf(56, 189, 248)
    private var curSecondary = intArrayOf(129, 140, 248)
    private var curAura = intArrayOf(16, 185, 129)
    private var tgtPrimary = intArrayOf(56, 189, 248)
    private var tgtSecondary = intArrayOf(129, 140, 248)
    private var tgtAura = intArrayOf(16, 185, 129)

    private var curEnergy: Float = 0.42f
    private var tgtEnergy: Float = 0.42f
    private var connectedBlend: Float = 0f
    private var tgtConnectedBlend: Float = 0f

    private var animator: ValueAnimator? = null
    private var lastW: Int = -1
    private var lastH: Int = -1
    private var baseGradShader: LinearGradient? = null

    private val basePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val plumePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val horizonPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val horizonStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val horizonPath = Path()

    private class Star(val x: Float, val y: Float, val r: Float, val baseA: Float, val phase: Float, val speed: Float)
    private class Plume(
        val xFrac: Float,
        val yFrac: Float,
        val rxFrac: Float,
        val ryFrac: Float,
        val tiltDeg: Float,
        val phase: Float,
        val speed: Float,
        val driftX: Float,
        val driftY: Float,
        val weight: Float,
        val kind: Int // 0 = primary, 1 = aura, 2 = secondary
    )

    private val stars: List<Star> = List(74) { idx ->
        val seed = (idx + 1) * 197.31
        val rx = frac(sin(seed * 12.9898) * 43758.5453)
        val ry = frac(sin((seed + 11.7) * 78.233) * 24634.6345) * 0.72
        val rr = frac(sin((seed + 23.4) * 37.719) * 19384.22)
        Star(
            x = rx.toFloat(),
            y = ry.toFloat(),
            r = (0.55f + rr.toFloat() * 1.35f),
            baseA = (0.16f + rr.toFloat() * 0.56f),
            phase = (rx * 6.28318).toFloat(),
            speed = (0.5f + rr.toFloat() * 1.4f)
        )
    }

    private val plumes: List<Plume> = listOf(
        // Upper sweeping ribbons
        Plume(0.18f, 0.14f, 0.62f, 0.24f, -18f, 0.1f, 0.34f, 0.06f, 0.025f, 0.52f, 0),
        Plume(0.52f, 0.10f, 0.68f, 0.22f, 11f, 1.4f, 0.27f, 0.07f, 0.020f, 0.44f, 1),
        Plume(0.84f, 0.16f, 0.56f, 0.22f, -14f, 2.7f, 0.31f, 0.05f, 0.022f, 0.42f, 2),
        // Mid aurora veil framing the orb
        Plume(0.12f, 0.33f, 0.50f, 0.24f, -22f, 3.3f, 0.29f, 0.05f, 0.030f, 0.48f, 1),
        Plume(0.88f, 0.31f, 0.52f, 0.24f, 20f, 4.1f, 0.33f, 0.05f, 0.028f, 0.42f, 0),
        Plume(0.50f, 0.28f, 0.58f, 0.22f, -6f, 5.2f, 0.24f, 0.04f, 0.018f, 0.36f, 2),
        // Lower atmospheric curtains descending toward the limb
        Plume(0.28f, 0.50f, 0.48f, 0.20f, 16f, 2.0f, 0.28f, 0.05f, 0.022f, 0.30f, 0),
        Plume(0.72f, 0.49f, 0.50f, 0.20f, -15f, 3.8f, 0.26f, 0.05f, 0.020f, 0.32f, 1),
        Plume(0.50f, 0.62f, 0.66f, 0.19f, 4f, 0.7f, 0.22f, 0.04f, 0.016f, 0.26f, 0)
    )

    init {
        isClickable = false
        isFocusable = false
        setLayerType(LAYER_TYPE_HARDWARE, null)
        recomputePaletteTargets()
        curPrimary = tgtPrimary.copyOf()
        curSecondary = tgtSecondary.copyOf()
        curAura = tgtAura.copyOf()
        curEnergy = tgtEnergy
        connectedBlend = tgtConnectedBlend
    }

    fun setBackdropState(next: BackdropState) {
        if (state == next) return
        state = next
        recomputePaletteTargets()
        postInvalidateOnAnimation()
    }

    fun setDayTheme(day: Boolean) {
        if (isDayTheme == day) return
        isDayTheme = day
        baseGradShader = null
        recomputePaletteTargets()
        invalidate()
    }

    fun setProtocol(proto: String) {
        val norm = proto.trim().lowercase()
        if (protocolKey == norm) return
        protocolKey = norm
        recomputePaletteTargets()
        postInvalidateOnAnimation()
    }

    fun setOrbAnchorNormalized(xNorm: Float, yNorm: Float) {
        val nx = xNorm.coerceIn(0.1f, 0.9f)
        val ny = yNorm.coerceIn(0.08f, 0.65f)
        if (kotlin.math.abs(nx - orbCenterXNorm) > 0.004f || kotlin.math.abs(ny - orbCenterYNorm) > 0.004f) {
            orbCenterXNorm = nx
            orbCenterYNorm = ny
            invalidate()
        }
    }

    private fun recomputePaletteTargets() {
        val protoAccent = when (protocolKey) {
            "firefox", "ff", "fpn", "firefox-vpn" ->
                if (isDayTheme) intArrayOf(234, 88, 12) else intArrayOf(251, 146, 60)
            "psiphon" ->
                if (isDayTheme) intArrayOf(219, 39, 119) else intArrayOf(236, 72, 153)
            "tor", "onion", "tor-aether" ->
                if (isDayTheme) intArrayOf(124, 58, 237) else intArrayOf(168, 85, 247)
            "v2ray", "xray", "vless", "vmess", "trojan", "ss" ->
                if (isDayTheme) intArrayOf(67, 56, 202) else intArrayOf(99, 102, 241)
            "ikev2", "relay", "ikev2-eap" ->
                if (isDayTheme) intArrayOf(202, 138, 4) else intArrayOf(250, 204, 21)
            "dns", "dnstt" ->
                if (isDayTheme) intArrayOf(13, 148, 136) else intArrayOf(45, 212, 191)
            else ->
                if (isDayTheme) intArrayOf(2, 132, 199) else intArrayOf(56, 189, 248)
        }
        val protoSecondary = when (protocolKey) {
            "firefox", "ff", "fpn", "firefox-vpn" ->
                if (isDayTheme) intArrayOf(194, 65, 12) else intArrayOf(249, 115, 22)
            "psiphon" ->
                if (isDayTheme) intArrayOf(190, 24, 93) else intArrayOf(244, 114, 182)
            "tor", "onion", "tor-aether" ->
                if (isDayTheme) intArrayOf(147, 51, 234) else intArrayOf(192, 132, 252)
            "v2ray", "xray", "vless", "vmess", "trojan", "ss" ->
                if (isDayTheme) intArrayOf(79, 70, 229) else intArrayOf(129, 140, 248)
            "ikev2", "relay", "ikev2-eap" ->
                if (isDayTheme) intArrayOf(234, 179, 8) else intArrayOf(253, 224, 71)
            "dns", "dnstt" ->
                if (isDayTheme) intArrayOf(15, 118, 110) else intArrayOf(20, 184, 166)
            else ->
                if (isDayTheme) intArrayOf(14, 165, 233) else intArrayOf(34, 211, 238)
        }
        when (state) {
            BackdropState.CONNECTED -> {
                // Keep bottom/mid rich emerald green while top ~25% (tgtSecondary) preserves the active protocol hue
                tgtPrimary = if (isDayTheme) intArrayOf(5, 150, 105) else intArrayOf(16, 185, 129)
                tgtSecondary = protoAccent
                tgtAura = if (isDayTheme) intArrayOf(16, 185, 129) else intArrayOf(52, 211, 153)
                tgtEnergy = 1.0f
                tgtConnectedBlend = 1f
            }
            BackdropState.CONNECTING -> {
                tgtPrimary = if (isDayTheme) intArrayOf(217, 119, 6) else intArrayOf(245, 158, 11)
                tgtSecondary = protoAccent
                tgtAura = if (isDayTheme) intArrayOf(251, 191, 36) else intArrayOf(253, 224, 71)
                tgtEnergy = 0.78f
                tgtConnectedBlend = 0f
            }
            BackdropState.IDLE -> {
                tgtPrimary = protoAccent
                tgtSecondary = protoSecondary
                tgtAura = protoSecondary
                tgtEnergy = if (isDayTheme) 0.44f else 0.62f
                tgtConnectedBlend = 0f
            }
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startAnimatorIfVisible()
    }

    override fun onDetachedFromWindow() {
        stopAnimator()
        super.onDetachedFromWindow()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility == VISIBLE) {
            startAnimatorIfVisible()
        } else {
            stopAnimator()
        }
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (visibility == VISIBLE && isShown) {
            startAnimatorIfVisible()
        } else if (!isShown) {
            stopAnimator()
        }
    }

    private fun startAnimatorIfVisible() {
        if (!isAttachedToWindow || !isShown) return
        if (animator?.isRunning == true) return
        lastFrameNs = System.nanoTime()
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 16000L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener {
                if (!isShown || windowVisibility != VISIBLE) {
                    post { stopAnimator() }
                    return@addUpdateListener
                }
                val now = System.nanoTime()
                val dt = ((now - lastFrameNs) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
                lastFrameNs = now
                val speedMul = when (state) {
                    BackdropState.CONNECTED -> 1.18f
                    BackdropState.CONNECTING -> 1.55f
                    BackdropState.IDLE -> 0.85f
                }
                animTime += dt * speedMul
                // Gentle mist-like exponential crossfade (~3.5s settle) instead of abrupt snaps
                val colorLerp = (1f - kotlin.math.exp(-dt * 1.15)).toFloat().coerceIn(0f, 1f)
                val mistLerp = (1f - kotlin.math.exp(-dt * 0.90)).toFloat().coerceIn(0f, 1f)
                for (i in 0..2) {
                    curPrimary[i] = lerpInt(curPrimary[i], tgtPrimary[i], colorLerp)
                    curSecondary[i] = lerpInt(curSecondary[i], tgtSecondary[i], colorLerp)
                    curAura[i] = lerpInt(curAura[i], tgtAura[i], colorLerp)
                }
                curEnergy += (tgtEnergy - curEnergy) * mistLerp
                connectedBlend += (tgtConnectedBlend - connectedBlend) * mistLerp
                invalidate()
            }
            start()
        }
    }

    private fun stopAnimator() {
        try {
            animator?.cancel()
        } catch (_: Throwable) {
        }
        animator = null
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 8f || h <= 8f) return

        // 1. Deep night / airy day sky base gradient
        if (baseGradShader == null || width != lastW || height != lastH) {
            lastW = width
            lastH = height
            baseGradShader = if (isDayTheme) {
                LinearGradient(
                    0f, 0f, 0f, h,
                    intArrayOf(
                        Color.parseColor("#E8F2FF"),
                        Color.parseColor("#F1F6FD"),
                        Color.parseColor("#E4EEFA"),
                        Color.parseColor("#D8E6F7")
                    ),
                    floatArrayOf(0f, 0.34f, 0.72f, 1f),
                    Shader.TileMode.CLAMP
                )
            } else {
                LinearGradient(
                    0f, 0f, 0f, h,
                    intArrayOf(
                        Color.parseColor("#020814"),
                        Color.parseColor("#040E21"),
                        Color.parseColor("#051128"),
                        Color.parseColor("#02060F")
                    ),
                    floatArrayOf(0f, 0.32f, 0.70f, 1f),
                    Shader.TileMode.CLAMP
                )
            }
        }
        basePaint.shader = baseGradShader
        canvas.drawRect(0f, 0f, w, h, basePaint)

        // 2. Subtle high-altitude starfield (night only)
        if (!isDayTheme) {
            val starBoost = 0.78f + curEnergy * 0.25f
            for (s in stars) {
                val tw = 0.45f + 0.55f * (0.5f + 0.5f * sin(animTime * s.speed + s.phase))
                val alpha = (s.baseA * tw * starBoost * 255f).toInt().coerceIn(0, 210)
                starPaint.color = Color.argb(alpha, 224, 242, 254)
                canvas.drawCircle(s.x * w, s.y * h, s.r * resources.displayMetrics.density * 0.7f, starPaint)
            }
        }

        // 2.5 Upper-quarter protocol crown wash (fades smoothly like mist via connectedBlend)
        val idleCrown = if (isDayTheme) 0.18f else 0.24f
        val connCrown = if (isDayTheme) 0.30f else 0.38f
        val topCrownA = idleCrown + (connCrown - idleCrown) * connectedBlend
        plumePaint.shader = LinearGradient(
            0f, 0f, 0f, h * 0.42f,
            intArrayOf(
                Color.argb((topCrownA * 255f).toInt().coerceIn(0, 255), curSecondary[0], curSecondary[1], curSecondary[2]),
                Color.argb((topCrownA * 0.42f * 255f).toInt().coerceIn(0, 255), curSecondary[0], curSecondary[1], curSecondary[2]),
                Color.argb(0, curSecondary[0], curSecondary[1], curSecondary[2])
            ),
            floatArrayOf(0f, 0.54f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawRect(0f, 0f, w, h * 0.42f, plumePaint)

        // 3. Feathered elliptical Aurora Borealis plumes
        // Smoothly crossfades like drifting mist so top ~25% carries protocol tint into emerald below.
        val basePlumeAlpha = if (isDayTheme) 0.22f + curEnergy * 0.14f else 0.24f + curEnergy * 0.20f
        for (p in plumes) {
            val idleRgb = when (p.kind) {
                1 -> curAura
                2 -> curSecondary
                else -> curPrimary
            }
            val connRgb = when {
                p.yFrac <= 0.18f -> curSecondary // Upper quarter: active protocol color
                p.yFrac <= 0.32f -> curAura      // Transition zone: soft emerald/mint halo
                else -> curPrimary               // Lower aurora: rich emerald green
            }
            val rgb = intArrayOf(
                lerpInt(idleRgb[0], connRgb[0], connectedBlend),
                lerpInt(idleRgb[1], connRgb[1], connectedBlend),
                lerpInt(idleRgb[2], connRgb[2], connectedBlend)
            )
            val wave = animTime * p.speed + p.phase
            val cx = (p.xFrac + sin(wave) * p.driftX) * w
            val cy = (p.yFrac + cos(wave * 0.83f) * p.driftY) * h
            val rx = max(60f, p.rxFrac * w * (0.94f + 0.08f * sin(wave * 0.7f)))
            val ry = max(40f, p.ryFrac * h * (0.92f + 0.10f * cos(wave * 0.65f)))
            val aPeak = (basePlumeAlpha * p.weight * 2.15f).coerceIn(0.05f, if (isDayTheme) 0.36f else 0.48f)
            val c0 = Color.argb((aPeak * 255f).toInt().coerceIn(0, 255), rgb[0], rgb[1], rgb[2])
            val c1 = Color.argb((aPeak * 0.46f * 255f).toInt().coerceIn(0, 255), rgb[0], rgb[1], rgb[2])
            val c2 = Color.argb(0, rgb[0], rgb[1], rgb[2])

            canvas.save()
            canvas.translate(cx, cy)
            canvas.rotate(p.tiltDeg + sin(wave * 0.45f) * 3.5f)
            canvas.scale(1f, ry / rx)
            plumePaint.shader = RadialGradient(
                0f, 0f, rx,
                intArrayOf(c0, c1, c2),
                floatArrayOf(0f, 0.46f, 1f),
                Shader.TileMode.CLAMP
            )
            canvas.drawCircle(0f, 0f, rx, plumePaint)
            canvas.restore()
        }

        // 4. Focused radial spotlight behind ConnectOrbView so the orb floats effortlessly
        val ox = w * orbCenterXNorm
        val oy = h * orbCenterYNorm
        val orbGlowR = min(w, h) * (0.48f + curEnergy * 0.14f)
        val spotA = (if (isDayTheme) 0.24f + curEnergy * 0.12f else 0.28f + curEnergy * 0.20f)
        plumePaint.shader = RadialGradient(
            ox, oy, max(40f, orbGlowR),
            intArrayOf(
                Color.argb((spotA * 255f).toInt().coerceIn(0, 255), curPrimary[0], curPrimary[1], curPrimary[2]),
                Color.argb((spotA * 0.38f * 255f).toInt().coerceIn(0, 255), curAura[0], curAura[1], curAura[2]),
                Color.argb(0, curSecondary[0], curSecondary[1], curSecondary[2])
            ),
            floatArrayOf(0f, 0.50f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(ox, oy, max(40f, orbGlowR), plumePaint)

        // 5. Distant glowing planetary limb arc at the lower horizon
        val limbRadius = w * 1.45f
        val limbCx = w * 0.5f
        val limbCy = h * 0.90f + limbRadius - min(h * 0.085f, 74f * resources.displayMetrics.density)
        val limbAlpha = if (isDayTheme) 0.16f + curEnergy * 0.12f else 0.24f + curEnergy * 0.22f
        horizonPath.reset()
        horizonPath.addCircle(limbCx, limbCy, limbRadius, Path.Direction.CW)

        horizonPaint.shader = RadialGradient(
            w * 0.5f, h * 0.87f, w * 0.72f,
            intArrayOf(
                Color.argb((limbAlpha * 0.55f * 255f).toInt().coerceIn(0, 255), curPrimary[0], curPrimary[1], curPrimary[2]),
                Color.argb((limbAlpha * 0.18f * 255f).toInt().coerceIn(0, 255), curAura[0], curAura[1], curAura[2]),
                Color.argb(0, curPrimary[0], curPrimary[1], curPrimary[2])
            ),
            floatArrayOf(0f, 0.52f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(w * 0.5f, h * 0.87f, w * 0.72f, horizonPaint)

        horizonStrokePaint.strokeWidth = 1.6f * resources.displayMetrics.density
        horizonStrokePaint.color = Color.argb(
            ((if (isDayTheme) 0.22f else 0.36f) + curEnergy * 0.20f).times(255f).toInt().coerceIn(0, 220),
            curPrimary[0], curPrimary[1], curPrimary[2]
        )
        canvas.drawPath(horizonPath, horizonStrokePaint)
    }

    private fun frac(v: Double): Double = v - kotlin.math.floor(v)

    private fun lerpInt(a: Int, b: Int, t: Float): Int =
        (a + (b - a) * t).toInt().coerceIn(0, 255)
}
