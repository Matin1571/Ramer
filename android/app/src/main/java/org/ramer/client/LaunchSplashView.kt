package org.ramer.client

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.util.AttributeSet
import android.view.View
import android.view.animation.DecelerateInterpolator
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin

/**
 * Bespoke animated launch splash canvas for RAM VPN:
 * - Unfolding aurora cosmos ribbons
 * - Dual precision horology rings sweeping & locking
 * - Expanding crystalline shockwave & diagonal light rays
 * - Glowing central shield crest forming behind the brand logo
 */
class LaunchSplashView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var progress: Float = 0f
    private var ambientTime: Float = 0f
    private var isDayTheme: Boolean = false
    private var entryAnimator: ValueAnimator? = null
    private var ambientAnimator: ValueAnimator? = null
    private var lastFrameNs: Long = 0L

    private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val plumePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val tickPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val rayPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val shieldPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val shieldStroke = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
    }
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val arcRect = RectF()
    private val shieldPath = Path()

    private class Spark(val angle: Float, val distFrac: Float, val r: Float, val phase: Float)

    private val sparks = List(36) { i ->
        val seed = (i + 1) * 91.7
        val a = (i.toFloat() / 36f) * (2f * PI.toFloat()) + (sin(seed) * 0.14).toFloat()
        val d = 0.24f + ((sin(seed * 3.17) * 0.5 + 0.5).toFloat()) * 0.42f
        val r = 1.2f + ((cos(seed * 5.13) * 0.5 + 0.5).toFloat()) * 2.2f
        Spark(a, d, r, (seed % 6.28).toFloat())
    }

    init {
        isClickable = false
        isFocusable = false
        setLayerType(LAYER_TYPE_HARDWARE, null)
    }

    fun setDayTheme(day: Boolean) {
        if (isDayTheme == day) return
        isDayTheme = day
        invalidate()
    }

    fun playEntrance(durationMs: Long = 1480L) {
        stopAnimations()
        progress = 0f
        ambientTime = 0f
        lastFrameNs = System.nanoTime()

        entryAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = durationMs
            interpolator = DecelerateInterpolator(1.25f)
            addUpdateListener { va ->
                progress = va.animatedValue as Float
                invalidate()
            }
            start()
        }
        ambientAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 6000L
            repeatCount = ValueAnimator.INFINITE
            addUpdateListener {
                if (!isShown || windowVisibility != VISIBLE) {
                    post { stopAnimations() }
                    return@addUpdateListener
                }
                val now = System.nanoTime()
                val dt = ((now - lastFrameNs) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
                lastFrameNs = now
                ambientTime += dt
                invalidate()
            }
            start()
        }
    }

    fun stopAnimations() {
        try {
            entryAnimator?.cancel()
        } catch (_: Throwable) {
        }
        try {
            ambientAnimator?.cancel()
        } catch (_: Throwable) {
        }
        entryAnimator = null
        ambientAnimator = null
    }

    override fun onDetachedFromWindow() {
        stopAnimations()
        super.onDetachedFromWindow()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility != VISIBLE) {
            stopAnimations()
        }
    }

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 8f || h <= 8f) return
        val density = resources.displayMetrics.density
        val cx = w * 0.5f
        val cy = h * 0.44f
        val minDim = min(w, h)
        val p = progress.coerceIn(0f, 1f)
        val easeOut = 1f - (1f - p).pow(3f)

        // 1. Deep unfolding sky background
        bgPaint.shader = LinearGradient(
            0f, 0f, 0f, h,
            if (isDayTheme) {
                intArrayOf(
                    Color.parseColor("#EAF3FF"),
                    Color.parseColor("#F5F9FF"),
                    Color.parseColor("#DFECFA")
                )
            } else {
                intArrayOf(
                    Color.parseColor("#020815"),
                    Color.parseColor("#051128"),
                    Color.parseColor("#030A18")
                )
            },
            floatArrayOf(0f, 0.50f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawRect(0f, 0f, w, h, bgPaint)

        // 2. Unfolding Aurora plumes blooming behind the emblem
        val bloom = (0.35f + 0.65f * easeOut)
        val auroraPlumes = arrayOf(
            Triple(0.22f, 0.24f, Color.rgb(16, 185, 129)),
            Triple(0.78f, 0.26f, Color.rgb(56, 189, 248)),
            Triple(0.50f, 0.42f, Color.rgb(99, 102, 241)),
            Triple(0.32f, 0.62f, Color.rgb(45, 212, 191))
        )
        for ((idx, item) in auroraPlumes.withIndex()) {
            val driftX = sin(ambientTime * 0.7f + idx * 1.4f) * w * 0.05f
            val driftY = cos(ambientTime * 0.55f + idx * 1.9f) * h * 0.025f
            val px = w * item.first + driftX
            val py = h * item.second + driftY
            val rad = minDim * (0.48f + idx * 0.07f) * (0.65f + 0.35f * bloom)
            val c = item.third
            val peakA = ((if (isDayTheme) 0.24f else 0.32f) * bloom * 255f).toInt().coerceIn(0, 200)
            canvas.save()
            canvas.translate(px, py)
            canvas.scale(1.35f, 0.72f)
            plumePaint.shader = RadialGradient(
                0f, 0f, max(30f, rad),
                intArrayOf(
                    Color.argb(peakA, Color.red(c), Color.green(c), Color.blue(c)),
                    Color.argb((peakA * 0.36f).toInt(), Color.red(c), Color.green(c), Color.blue(c)),
                    Color.argb(0, Color.red(c), Color.green(c), Color.blue(c))
                ),
                floatArrayOf(0f, 0.48f, 1f),
                Shader.TileMode.CLAMP
            )
            canvas.drawCircle(0f, 0f, max(30f, rad), plumePaint)
            canvas.restore()
        }

        // 3. Expanding crystalline shockwave ring
        val waveP = ((p - 0.12f) / 0.72f).coerceIn(0f, 1f)
        if (waveP > 0f && waveP < 1f) {
            val waveR = minDim * (0.12f + waveP * 0.56f)
            val waveAlpha = ((1f - waveP).pow(1.6f) * (if (isDayTheme) 150f else 210f)).toInt().coerceIn(0, 255)
            ringPaint.shader = null
            ringPaint.strokeWidth = (2.6f - waveP * 1.8f).coerceAtLeast(0.7f) * density
            ringPaint.color = Color.argb(waveAlpha, 56, 189, 248)
            canvas.drawCircle(cx, cy, waveR, ringPaint)
        }

        // 4. Subtle radiating light rays around crest
        val rayAlpha = (easeOut * (if (isDayTheme) 56f else 90f)).toInt().coerceIn(0, 140)
        rayPaint.strokeWidth = 1.2f * density
        val rayCount = 12
        for (i in 0 until rayCount) {
            val ang = (i.toFloat() / rayCount) * (2f * PI.toFloat()) + ambientTime * 0.22f
            val rIn = minDim * 0.19f
            val rOut = minDim * (0.29f + 0.06f * sin(ambientTime * 2f + i))
            rayPaint.color = if (i % 2 == 0) {
                Color.argb(rayAlpha, 52, 211, 153)
            } else {
                Color.argb((rayAlpha * 0.7f).toInt(), 56, 189, 248)
            }
            canvas.drawLine(
                cx + cos(ang) * rIn,
                cy + sin(ang) * rIn,
                cx + cos(ang) * rOut,
                cy + sin(ang) * rOut,
                rayPaint
            )
        }

        // 5. Outward crystalline sparks
        for (s in sparks) {
            val burst = ((p - 0.08f) / 0.85f).coerceIn(0f, 1f)
            val bEase = 1f - (1f - burst).pow(2.2f)
            val dist = minDim * (0.09f + s.distFrac * bEase)
            val sx = cx + cos(s.angle + ambientTime * 0.12f) * dist
            val sy = cy + sin(s.angle + ambientTime * 0.12f) * dist
            val tw = 0.45f + 0.55f * sin(ambientTime * 3.1f + s.phase)
            val a = (easeOut * tw * (if (isDayTheme) 125f else 190f)).toInt().coerceIn(0, 220)
            starPaint.color = Color.argb(a, 186, 230, 253)
            canvas.drawCircle(sx, sy, s.r * density * 0.55f, starPaint)
        }

        // 6. Dual precision horology rings sweeping & locking
        val outerR = minDim * 0.255f
        val innerR = minDim * 0.202f
        val tickCount = 36
        tickPaint.strokeWidth = 1.1f * density
        val tickFade = easeOut
        for (i in 0 until tickCount) {
            val frac = i.toFloat() / tickCount
            val ang = frac * (2f * PI.toFloat()) - (PI.toFloat() / 2f)
            val len = if (i % 3 == 0) 8f * density else 4.2f * density
            val alpha = ((if (i % 3 == 0) 150f else 68f) * tickFade).toInt().coerceIn(0, 200)
            tickPaint.color = Color.argb(
                alpha,
                if (isDayTheme) 3 else 125,
                if (isDayTheme) 105 else 211,
                if (isDayTheme) 161 else 252
            )
            canvas.drawLine(
                cx + cos(ang) * (outerR - len * 0.5f),
                cy + sin(ang) * (outerR - len * 0.5f),
                cx + cos(ang) * (outerR + len * 0.5f),
                cy + sin(ang) * (outerR + len * 0.5f),
                tickPaint
            )
        }

        // Outer sweep ring
        arcRect.set(cx - outerR, cy - outerR, cx + outerR, cy + outerR)
        val sweepOuter = 360f * easeOut
        canvas.save()
        canvas.rotate(ambientTime * 28f - 90f, cx, cy)
        ringPaint.strokeWidth = 2.4f * density
        ringPaint.shader = SweepGradient(
            cx, cy,
            intArrayOf(
                Color.argb(20, 56, 189, 248),
                Color.argb(215, 56, 189, 248),
                Color.argb(245, 16, 185, 129),
                Color.argb(40, 129, 140, 248)
            ),
            floatArrayOf(0f, 0.36f, 0.72f, 1f)
        )
        canvas.drawArc(arcRect, 0f, sweepOuter, false, ringPaint)
        canvas.restore()

        // Inner counter-rotating arc
        arcRect.set(cx - innerR, cy - innerR, cx + innerR, cy + innerR)
        canvas.save()
        canvas.rotate(-ambientTime * 36f + 60f, cx, cy)
        ringPaint.strokeWidth = 1.6f * density
        ringPaint.shader = null
        ringPaint.color = Color.argb(
            (easeOut * (if (isDayTheme) 165f else 195f)).toInt().coerceIn(0, 220),
            52, 211, 153
        )
        canvas.drawArc(arcRect, 0f, 220f * easeOut, false, ringPaint)
        canvas.drawArc(arcRect, 248f, 68f * easeOut, false, ringPaint)
        canvas.restore()

        // 7. Glowing central shield crest backing the brand emblem
        val shieldScale = 0.72f + 0.28f * easeOut
        val shR = minDim * 0.145f * shieldScale
        shieldPath.reset()
        shieldPath.moveTo(cx, cy - shR * 1.15f)
        shieldPath.cubicTo(cx + shR * 0.58f, cy - shR * 0.96f, cx + shR * 1.02f, cy - shR * 0.80f, cx + shR * 0.98f, cy - shR * 0.20f)
        shieldPath.cubicTo(cx + shR * 0.92f, cy + shR * 0.54f, cx + shR * 0.44f, cy + shR * 0.96f, cx, cy + shR * 1.18f)
        shieldPath.cubicTo(cx - shR * 0.44f, cy + shR * 0.96f, cx - shR * 0.92f, cy + shR * 0.54f, cx - shR * 0.98f, cy - shR * 0.20f)
        shieldPath.cubicTo(cx - shR * 1.02f, cy - shR * 0.80f, cx - shR * 0.58f, cy - shR * 0.96f, cx, cy - shR * 1.15f)
        shieldPath.close()

        shieldPaint.shader = RadialGradient(
            cx, cy - shR * 0.25f, max(24f, shR * 1.45f),
            intArrayOf(
                Color.argb((easeOut * 96f).toInt(), 52, 211, 153),
                Color.argb((easeOut * 58f).toInt(), 56, 189, 248),
                Color.argb((easeOut * 18f).toInt(), 99, 102, 241)
            ),
            floatArrayOf(0f, 0.52f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawPath(shieldPath, shieldPaint)

        shieldStroke.strokeWidth = 1.8f * density
        shieldStroke.color = Color.argb((easeOut * (if (isDayTheme) 190f else 225f)).toInt(), 125, 211, 252)
        canvas.drawPath(shieldPath, shieldStroke)
    }
}
