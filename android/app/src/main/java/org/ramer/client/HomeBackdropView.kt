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

    private var curPrimary = floatArrayOf(56f, 189f, 248f)
    private var curSecondary = floatArrayOf(129f, 140f, 248f)
    private var curAura = floatArrayOf(16f, 185f, 129f)
    private var tgtPrimary = floatArrayOf(56f, 189f, 248f)
    private var tgtSecondary = floatArrayOf(129f, 140f, 248f)
    private var tgtAura = floatArrayOf(16f, 185f, 129f)

    private var curEnergy: Float = 0.42f
    private var tgtEnergy: Float = 0.42f
    private var connectedBlend: Float = 0f
    private var tgtConnectedBlend: Float = 0f

    private var animator: ValueAnimator? = null
    private var restartQueued: Boolean = false
    private val stopAnimatorRunnable = Runnable {
        if (!isAttachedToWindow || !isShown || windowVisibility != VISIBLE) {
            stopAnimator()
        }
    }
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
        if (state == next) {
            startAnimatorIfVisible()
            return
        }
        state = next
        recomputePaletteTargets()
        startAnimatorIfVisible()
        postInvalidateOnAnimation()
    }

    fun setDayTheme(day: Boolean) {
        if (isDayTheme == day) return
        isDayTheme = day
        baseGradShader = null
        recomputePaletteTargets()
        startAnimatorIfVisible()
        invalidate()
    }

    fun setProtocol(proto: String) {
        val norm = proto.trim().lowercase()
        if (protocolKey == norm) {
            startAnimatorIfVisible()
            return
        }
        protocolKey = norm
        recomputePaletteTargets()
        startAnimatorIfVisible()
        postInvalidateOnAnimation()
    }

    fun resumeAnimation() {
        removeCallbacks(stopAnimatorRunnable)
        restartQueued = false
        recomputePaletteTargets()
        startAnimatorIfVisible()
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
                if (isDayTheme) floatArrayOf(234f, 88f, 12f) else floatArrayOf(251f, 146f, 60f)
            "psiphon" ->
                if (isDayTheme) floatArrayOf(219f, 39f, 119f) else floatArrayOf(236f, 72f, 153f)
            "tor", "onion", "tor-aether" ->
                if (isDayTheme) floatArrayOf(124f, 58f, 237f) else floatArrayOf(168f, 85f, 247f)
            "v2ray", "xray", "vless", "vmess", "trojan", "ss" ->
                if (isDayTheme) floatArrayOf(67f, 56f, 202f) else floatArrayOf(99f, 102f, 241f)
            "ikev2", "relay", "ikev2-eap" ->
                if (isDayTheme) floatArrayOf(202f, 138f, 4f) else floatArrayOf(250f, 204f, 21f)
            "dns", "dnstt" ->
                if (isDayTheme) floatArrayOf(13f, 148f, 136f) else floatArrayOf(45f, 212f, 191f)
            else ->
                if (isDayTheme) floatArrayOf(2f, 132f, 199f) else floatArrayOf(56f, 189f, 248f)
        }
        val protoSecondary = when (protocolKey) {
            "firefox", "ff", "fpn", "firefox-vpn" ->
                if (isDayTheme) floatArrayOf(194f, 65f, 12f) else floatArrayOf(249f, 115f, 22f)
            "psiphon" ->
                if (isDayTheme) floatArrayOf(190f, 24f, 93f) else floatArrayOf(244f, 114f, 182f)
            "tor", "onion", "tor-aether" ->
                if (isDayTheme) floatArrayOf(147f, 51f, 234f) else floatArrayOf(192f, 132f, 252f)
            "v2ray", "xray", "vless", "vmess", "trojan", "ss" ->
                if (isDayTheme) floatArrayOf(79f, 70f, 229f) else floatArrayOf(129f, 140f, 248f)
            "ikev2", "relay", "ikev2-eap" ->
                if (isDayTheme) floatArrayOf(234f, 179f, 8f) else floatArrayOf(253f, 224f, 71f)
            "dns", "dnstt" ->
                if (isDayTheme) floatArrayOf(15f, 118f, 110f) else floatArrayOf(20f, 184f, 166f)
            else ->
                if (isDayTheme) floatArrayOf(14f, 165f, 233f) else floatArrayOf(34f, 211f, 238f)
        }
        when (state) {
            BackdropState.CONNECTED -> {
                // Bottom/mid ~75% unmistakable vibrant emerald green; top ~25% (tgtSecondary) keeps protocol hue
                tgtPrimary = if (isDayTheme) floatArrayOf(5f, 150f, 105f) else floatArrayOf(16f, 200f, 132f)
                tgtSecondary = protoAccent
                tgtAura = if (isDayTheme) floatArrayOf(16f, 185f, 129f) else floatArrayOf(52f, 211f, 153f)
                tgtEnergy = 1.0f
                tgtConnectedBlend = 1f
            }
            BackdropState.CONNECTING -> {
                tgtPrimary = if (isDayTheme) floatArrayOf(217f, 119f, 6f) else floatArrayOf(245f, 158f, 11f)
                tgtSecondary = protoAccent
                tgtAura = if (isDayTheme) floatArrayOf(251f, 191f, 36f) else floatArrayOf(253f, 224f, 71f)
                tgtEnergy = 0.80f
                tgtConnectedBlend = 0f
            }
            BackdropState.IDLE -> {
                tgtPrimary = protoAccent
                tgtSecondary = protoSecondary
                tgtAura = protoSecondary
                tgtEnergy = if (isDayTheme) 0.46f else 0.66f
                tgtConnectedBlend = 0f
            }
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        removeCallbacks(stopAnimatorRunnable)
        restartQueued = false
        startAnimatorIfVisible()
    }

    override fun onDetachedFromWindow() {
        removeCallbacks(stopAnimatorRunnable)
        restartQueued = false
        stopAnimator()
        super.onDetachedFromWindow()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility == VISIBLE) {
            removeCallbacks(stopAnimatorRunnable)
            startAnimatorIfVisible()
        } else {
            stopAnimator()
        }
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (visibility == VISIBLE && isShown && windowVisibility == VISIBLE) {
            removeCallbacks(stopAnimatorRunnable)
            startAnimatorIfVisible()
        } else if (!isShown || windowVisibility != VISIBLE) {
            stopAnimator()
        }
    }

    private fun startAnimatorIfVisible() {
        removeCallbacks(stopAnimatorRunnable)
        if (!isAttachedToWindow || !isShown || windowVisibility != VISIBLE) return
        if (animator?.isRunning == true) return
        restartQueued = false
        lastFrameNs = System.nanoTime()
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 16000L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener {
                if (!isAttachedToWindow || !isShown || windowVisibility != VISIBLE) {
                    removeCallbacks(stopAnimatorRunnable)
                    post(stopAnimatorRunnable)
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
                // Exact float-precision mist crossfade (~2.4s settle) — never stalls on integer truncation
                val colorLerp = (1f - kotlin.math.exp(-dt * 1.45)).toFloat().coerceIn(0f, 1f)
                val mistLerp = (1f - kotlin.math.exp(-dt * 1.25)).toFloat().coerceIn(0f, 1f)
                for (i in 0..2) {
                    curPrimary[i] += (tgtPrimary[i] - curPrimary[i]) * colorLerp
                    curSecondary[i] += (tgtSecondary[i] - curSecondary[i]) * colorLerp
                    curAura[i] += (tgtAura[i] - curAura[i]) * colorLerp
                }
                curEnergy += (tgtEnergy - curEnergy) * mistLerp
                connectedBlend += (tgtConnectedBlend - connectedBlend) * mistLerp
                invalidate()
            }
            start()
        }
    }

    private fun stopAnimator() {
        removeCallbacks(stopAnimatorRunnable)
        restartQueued = false
        try {
            animator?.cancel()
        } catch (_: Throwable) {
        }
        animator = null
    }

    private fun hasPendingTargetDelta(): Boolean {
        if (kotlin.math.abs(tgtConnectedBlend - connectedBlend) > 0.005f) return true
        if (kotlin.math.abs(tgtEnergy - curEnergy) > 0.005f) return true
        for (i in 0..2) {
            if (kotlin.math.abs(tgtPrimary[i] - curPrimary[i]) > 1f) return true
            if (kotlin.math.abs(tgtSecondary[i] - curSecondary[i]) > 1f) return true
            if (kotlin.math.abs(tgtAura[i] - curAura[i]) > 1f) return true
        }
        return false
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
        val sR = ch(curSecondary[0])
        val sG = ch(curSecondary[1])
        val sB = ch(curSecondary[2])
        plumePaint.shader = LinearGradient(
            0f, 0f, 0f, h * 0.42f,
            intArrayOf(
                Color.argb((topCrownA * 255f).toInt().coerceIn(0, 255), sR, sG, sB),
                Color.argb((topCrownA * 0.42f * 255f).toInt().coerceIn(0, 255), sR, sG, sB),
                Color.argb(0, sR, sG, sB)
            ),
            floatArrayOf(0f, 0.54f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawRect(0f, 0f, w, h * 0.42f, plumePaint)

        // 3. Feathered elliptical Aurora Borealis plumes
        // Smoothly crossfades like drifting mist so top ~25% carries protocol tint into vibrant emerald below.
        val basePlumeAlpha = if (isDayTheme) 0.24f + curEnergy * 0.16f else 0.28f + curEnergy * 0.24f
        for (p in plumes) {
            val idleRgb = when (p.kind) {
                1 -> curAura
                2 -> curSecondary
                else -> curPrimary
            }
            val connRgb = when {
                p.yFrac <= 0.18f -> curSecondary // Upper quarter: active protocol color
                p.yFrac <= 0.30f -> curAura      // Transition zone: glowing mint halo
                else -> curPrimary               // Lower 70%: unmistakable emerald green
            }
            val rgb = intArrayOf(
                lerpFloatToInt(idleRgb[0], connRgb[0], connectedBlend),
                lerpFloatToInt(idleRgb[1], connRgb[1], connectedBlend),
                lerpFloatToInt(idleRgb[2], connRgb[2], connectedBlend)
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
        val pR = ch(curPrimary[0])
        val pG = ch(curPrimary[1])
        val pB = ch(curPrimary[2])
        val aR = ch(curAura[0])
        val aG = ch(curAura[1])
        val aB = ch(curAura[2])
        plumePaint.shader = RadialGradient(
            ox, oy, max(40f, orbGlowR),
            intArrayOf(
                Color.argb((spotA * 255f).toInt().coerceIn(0, 255), pR, pG, pB),
                Color.argb((spotA * 0.38f * 255f).toInt().coerceIn(0, 255), aR, aG, aB),
                Color.argb(0, sR, sG, sB)
            ),
            floatArrayOf(0f, 0.50f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(ox, oy, max(40f, orbGlowR), plumePaint)

        // 5. Distant glowing planetary limb arc at the lower horizon
        val limbRadius = w * 1.45f
        val limbCx = w * 0.5f
        val limbCy = h * 0.90f + limbRadius - min(h * 0.085f, 74f * resources.displayMetrics.density)
        val limbAlpha = if (isDayTheme) 0.20f + curEnergy * 0.14f else 0.28f + curEnergy * 0.26f
        horizonPath.reset()
        horizonPath.addCircle(limbCx, limbCy, limbRadius, Path.Direction.CW)

        horizonPaint.shader = RadialGradient(
            w * 0.5f, h * 0.87f, w * 0.72f,
            intArrayOf(
                Color.argb((limbAlpha * 0.65f * 255f).toInt().coerceIn(0, 255), pR, pG, pB),
                Color.argb((limbAlpha * 0.24f * 255f).toInt().coerceIn(0, 255), aR, aG, aB),
                Color.argb(0, pR, pG, pB)
            ),
            floatArrayOf(0f, 0.52f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(w * 0.5f, h * 0.87f, w * 0.72f, horizonPaint)

        horizonStrokePaint.strokeWidth = 1.6f * resources.displayMetrics.density
        horizonStrokePaint.color = Color.argb(
            ((if (isDayTheme) 0.24f else 0.40f) + curEnergy * 0.22f).times(255f).toInt().coerceIn(0, 230),
            pR, pG, pB
        )
        canvas.drawPath(horizonPath, horizonStrokePaint)

        // Safety net: if a transition is still pending while the animator stopped, restart it cleanly.
        if (hasPendingTargetDelta() && animator?.isRunning != true && !restartQueued && isAttachedToWindow && isShown && windowVisibility == VISIBLE) {
            restartQueued = true
            post {
                restartQueued = false
                startAnimatorIfVisible()
            }
        }
    }

    private fun frac(v: Double): Double = v - kotlin.math.floor(v)

    private fun ch(v: Float): Int = kotlin.math.round(v).toInt().coerceIn(0, 255)

    private fun lerpFloatToInt(a: Float, b: Float, t: Float): Int =
        kotlin.math.round(a + (b - a) * t).toInt().coerceIn(0, 255)
}
