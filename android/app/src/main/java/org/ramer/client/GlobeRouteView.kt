package org.ramer.client

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.util.AttributeSet
import android.view.MotionEvent
import android.view.View
import android.view.animation.LinearInterpolator
import org.json.JSONArray
import java.util.Locale
import kotlin.math.PI
import kotlin.math.acos
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Interactive 60fps 3D-shaded Canvas globe rendering real Natural Earth 110m country borders
 * (177 countries loaded from assets/world_borders.json) with a true spherical great-circle
 * SLERP route arc from Iran to the active exit country, Fresnel atmosphere glow, country
 * highlighting, twinkling starfield, and touch-drag rotation.
 */
class GlobeRouteView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var originLat = 32.4279
    private var originLon = 53.6880
    private var destLat = 51.1657
    private var destLon = 10.4515
    private var destCode = "DE"
    private var isDay = false

    private var animPhase = 0f
    private var animator: ValueAnimator? = null

    // Touch-drag yaw/pitch offsets (radians)
    private var dragYawOffset = 0.0
    private var dragPitchOffset = 0.0
    private var lastTouchX = 0f
    private var lastTouchY = 0f
    private var isDragging = false

    private var countries: List<CountryShape> = emptyList()

    private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val spherePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val specPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val landPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }
    private val originFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val originBorderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
    }
    private val destFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val destBorderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
    }
    private val arcBasePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val pinPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val pulsePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }
    private val badgeBgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val badgeStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val metaTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        isFakeBoldText = false
    }

    private val reusablePath = Path()
    private val borderPath = Path()
    private val clipPath = Path()
    private val arcPath = Path()
    private val tempRect = RectF()
    private val slerpPts = FloatArray(ARC_STEPS * 3 + 3) // x, y, frontFlag per step

    private val stars = listOf(
        floatArrayOf(0.06f, 0.12f, 1.3f, 0.0f),
        floatArrayOf(0.14f, 0.24f, 0.9f, 1.1f),
        floatArrayOf(0.09f, 0.44f, 1.1f, 2.3f),
        floatArrayOf(0.16f, 0.68f, 1.4f, 0.7f),
        floatArrayOf(0.22f, 0.86f, 1.0f, 3.1f),
        floatArrayOf(0.04f, 0.78f, 0.9f, 4.2f),
        floatArrayOf(0.28f, 0.09f, 1.1f, 1.9f),
        floatArrayOf(0.72f, 0.08f, 1.2f, 0.4f),
        floatArrayOf(0.84f, 0.15f, 1.5f, 2.6f),
        floatArrayOf(0.92f, 0.26f, 1.0f, 1.3f),
        floatArrayOf(0.88f, 0.48f, 1.1f, 3.7f),
        floatArrayOf(0.95f, 0.64f, 1.3f, 0.9f),
        floatArrayOf(0.85f, 0.78f, 1.4f, 2.0f),
        floatArrayOf(0.76f, 0.90f, 0.9f, 4.8f),
        floatArrayOf(0.38f, 0.93f, 0.8f, 1.5f),
        floatArrayOf(0.60f, 0.92f, 0.9f, 3.2f),
        floatArrayOf(0.47f, 0.05f, 0.9f, 2.9f),
        floatArrayOf(0.94f, 0.88f, 1.0f, 0.2f),
        floatArrayOf(0.19f, 0.50f, 0.7f, 4.0f),
        floatArrayOf(0.80f, 0.36f, 0.8f, 5.1f)
    )

    init {
        countries = loadWorldBorders(context)
    }

    fun setRoute(
        destinationCountryCode: String,
        destinationLat: Double? = null,
        destinationLon: Double? = null,
        dayTheme: Boolean = false
    ) {
        val code = destinationCountryCode.trim().uppercase(Locale.US)
        destCode = if (code.length == 2) code else "DE"
        val fallback = COUNTRY_COORDS[destCode] ?: (51.1657 to 10.4515)
        destLat = destinationLat ?: fallback.first
        destLon = destinationLon ?: fallback.second
        isDay = dayTheme
        invalidate()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startAnim()
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        animator = null
        super.onDetachedFromWindow()
    }

    private fun startAnim() {
        if (animator != null) return
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 3800L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener {
                animPhase = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                isDragging = true
                lastTouchX = event.x
                lastTouchY = event.y
                parent?.requestDisallowInterceptTouchEvent(true)
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                val dx = event.x - lastTouchX
                val dy = event.y - lastTouchY
                lastTouchX = event.x
                lastTouchY = event.y
                val scale = (2.6 / min(width, height).coerceAtLeast(120)).coerceIn(0.003, 0.012)
                dragYawOffset -= dx * scale
                dragPitchOffset = (dragPitchOffset + dy * scale).coerceIn(-1.05, 1.05)
                invalidate()
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                isDragging = false
                parent?.requestDisallowInterceptTouchEvent(false)
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 10f || h <= 10f) return

        val d = resources.displayMetrics.density
        val cx = w * 0.5f
        val cy = h * 0.5f + 2f * d
        val r = min(w, h) * 0.41f

        // 1) Deep aerospace card backdrop
        bgPaint.shader = LinearGradient(
            0f, 0f, w, h,
            if (isDay) intArrayOf(Color.parseColor("#DBEAFE"), Color.parseColor("#E0F2FE"), Color.parseColor("#ECFDF5"))
            else intArrayOf(Color.parseColor("#020612"), Color.parseColor("#071429"), Color.parseColor("#0B1F3A")),
            floatArrayOf(0f, 0.55f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawRoundRect(0f, 0f, w, h, 20f * d, 20f * d, bgPaint)

        // Subtle inner corner border on card
        rimPaint.strokeWidth = 0.9f * d
        rimPaint.color = if (isDay) Color.argb(120, 14, 165, 233) else Color.argb(70, 56, 189, 248)
        canvas.drawRoundRect(0.6f * d, 0.6f * d, w - 0.6f * d, h - 0.6f * d, 20f * d, 20f * d, rimPaint)

        // 2) Twinkling starfield (dark theme)
        if (!isDay) {
            for (st in stars) {
                val tw = 0.30f + 0.70f * ((sin(animPhase * 2.0 * PI + st[3]).toFloat() + 1f) * 0.5f)
                starPaint.color = Color.argb((tw * 215).toInt().coerceIn(30, 225), 226, 238, 255)
                canvas.drawCircle(st[0] * w, st[1] * h, st[2] * d, starPaint)
            }
        }

        // 3) Outer multi-layer Fresnel atmospheric halo
        haloPaint.shader = RadialGradient(
            cx, cy, r * 1.38f,
            if (isDay) intArrayOf(
                Color.argb(110, 56, 189, 248),
                Color.argb(42, 16, 185, 129),
                Color.argb(0, 56, 189, 248)
            ) else intArrayOf(
                Color.argb(135, 14, 165, 233),
                Color.argb(72, 16, 185, 129),
                Color.argb(24, 56, 189, 248),
                Color.argb(0, 2, 6, 18)
            ),
            if (isDay) floatArrayOf(0.54f, 0.78f, 1f) else floatArrayOf(0.48f, 0.68f, 0.85f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r * 1.38f, haloPaint)

        // Compute view center between Iran and exit country (+ gentle drift + interactive drag)
        val idleSway = if (isDragging) 0.0 else sin(animPhase * 2.0 * PI) * 0.025
        val centerLonRad = midpointLonRad(originLon, destLon) + idleSway + dragYawOffset
        val baseLatRad = (((originLat + destLat) * 0.5).coerceIn(-30.0, 50.0)) * PI / 180.0
        val centerLatRad = (baseLatRad + dragPitchOffset).coerceIn(-1.25, 1.25)

        // 4) Volumetric ocean sphere
        spherePaint.shader = RadialGradient(
            cx - r * 0.34f, cy - r * 0.34f, r * 1.38f,
            if (isDay) intArrayOf(Color.parseColor("#38BDF8"), Color.parseColor("#0284C7"), Color.parseColor("#0C4A6E"))
            else intArrayOf(Color.parseColor("#173B66"), Color.parseColor("#0A1D38"), Color.parseColor("#030916")),
            floatArrayOf(0f, 0.58f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, spherePaint)

        // Clip inside sphere for graticule, real countries, crisp borders, and terminator shading
        canvas.save()
        clipPath.reset()
        clipPath.addCircle(cx, cy, r - 0.6f * d, Path.Direction.CW)
        canvas.clipPath(clipPath)

        // 5) Cartographic graticule
        gridPaint.strokeWidth = 0.65f * d
        gridPaint.color = if (isDay) Color.argb(48, 255, 255, 255) else Color.argb(34, 125, 211, 252)
        for (lat in -60..60 step 30) {
            if (lat == 0) {
                gridPaint.pathEffect = DashPathEffect(floatArrayOf(4f * d, 3f * d), 0f)
                gridPaint.color = if (isDay) Color.argb(72, 255, 255, 255) else Color.argb(54, 56, 189, 248)
            } else {
                gridPaint.pathEffect = null
                gridPaint.color = if (isDay) Color.argb(40, 255, 255, 255) else Color.argb(28, 125, 211, 252)
            }
            drawLatLine(canvas, lat.toDouble(), cx, cy, r, centerLatRad, centerLonRad)
        }
        gridPaint.pathEffect = null
        gridPaint.color = if (isDay) Color.argb(40, 255, 255, 255) else Color.argb(28, 125, 211, 252)
        for (lon in -180..150 step 30) {
            drawLonLine(canvas, lon.toDouble(), cx, cy, r, centerLatRad, centerLonRad)
        }

        // 6) Real 177-country polygons + crisp country border lines!
        landPaint.color = if (isDay) Color.argb(228, 226, 245, 238) else Color.argb(222, 18, 46, 66)
        borderPaint.strokeWidth = 0.72f * d
        borderPaint.color = if (isDay) Color.argb(185, 13, 148, 136) else Color.argb(150, 56, 189, 248)

        originFillPaint.color = if (isDay) Color.argb(235, 253, 224, 71) else Color.argb(200, 245, 158, 11)
        originBorderPaint.strokeWidth = 1.35f * d
        originBorderPaint.color = if (isDay) Color.parseColor("#B45309") else Color.parseColor("#FCD34D")

        destFillPaint.color = if (isDay) Color.argb(235, 52, 211, 153) else Color.argb(205, 16, 185, 129)
        destBorderPaint.strokeWidth = 1.4f * d
        destBorderPaint.color = if (isDay) Color.parseColor("#047857") else Color.parseColor("#6EE7B7")

        val highlightedOrigin = ArrayList<CountryShape>(2)
        val highlightedDest = ArrayList<CountryShape>(2)

        for (country in countries) {
            when (country.code) {
                "IR" -> highlightedOrigin.add(country)
                destCode -> highlightedDest.add(country)
                else -> drawCountryShape(canvas, country, cx, cy, r, centerLatRad, centerLonRad, landPaint, borderPaint)
            }
        }
        // Draw highlighted Iran & destination country on top so their borders glow cleanly
        for (c in highlightedOrigin) {
            drawCountryShape(canvas, c, cx, cy, r, centerLatRad, centerLonRad, originFillPaint, originBorderPaint)
        }
        for (c in highlightedDest) {
            drawCountryShape(canvas, c, cx, cy, r, centerLatRad, centerLonRad, destFillPaint, destBorderPaint)
        }

        // 7) Subtle glass specular sunlight sheen + shadow terminator on the far limb
        specPaint.shader = RadialGradient(
            cx - r * 0.36f, cy - r * 0.38f, r * 0.92f,
            if (isDay) intArrayOf(Color.argb(82, 255, 255, 255), Color.argb(0, 255, 255, 255))
            else intArrayOf(Color.argb(46, 125, 211, 252), Color.argb(0, 125, 211, 252)),
            floatArrayOf(0f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, specPaint)

        specPaint.shader = RadialGradient(
            cx + r * 0.42f, cy + r * 0.44f, r * 1.15f,
            if (isDay) intArrayOf(Color.argb(0, 12, 74, 110), Color.argb(65, 12, 74, 110))
            else intArrayOf(Color.argb(0, 2, 6, 18), Color.argb(130, 2, 6, 18)),
            floatArrayOf(0.38f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, specPaint)

        canvas.restore()

        // 8) Crisp atmospheric limb rim highlight
        rimPaint.strokeWidth = 1.6f * d
        rimPaint.shader = LinearGradient(
            cx - r, cy - r, cx + r, cy + r,
            if (isDay) intArrayOf(Color.argb(215, 255, 255, 255), Color.argb(175, 14, 165, 233), Color.argb(130, 16, 185, 129))
            else intArrayOf(Color.argb(195, 125, 211, 252), Color.argb(130, 16, 185, 129), Color.argb(75, 14, 116, 144)),
            floatArrayOf(0f, 0.5f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, rimPaint)
        rimPaint.shader = null

        // 9) True 3D spherical great-circle (SLERP) elevated arc from Iran -> exit country
        val v1 = latLonToVec(originLat, originLon)
        val v2 = latLonToVec(destLat, destLon)
        val dot = (v1[0] * v2[0] + v1[1] * v2[1] + v1[2] * v2[2]).coerceIn(-1.0, 1.0)
        val omega = acos(dot).coerceAtLeast(0.02)
        val sinOmega = sin(omega).coerceAtLeast(0.0001)
        val maxAlt = (omega / PI * 0.62).coerceIn(0.14, 0.42)

        arcPath.reset()
        var arcStarted = false
        for (i in 0..ARC_STEPS) {
            val t = i.toDouble() / ARC_STEPS
            val w1 = sin((1.0 - t) * omega) / sinOmega
            val w2 = sin(t * omega) / sinOmega
            val vx = v1[0] * w1 + v2[0] * w2
            val vy = v1[1] * w1 + v2[1] * w2
            val vz = v1[2] * w1 + v2[2] * w2
            val norm = sqrt(vx * vx + vy * vy + vz * vz).coerceAtLeast(1e-6)
            val alt = 1.0 + maxAlt * sin(PI * t)
            val px3 = (vx / norm) * alt
            val py3 = (vy / norm) * alt
            val pz3 = (vz / norm) * alt
            val proj = projectVec3d(px3, py3, pz3, cx, cy, r, centerLatRad, centerLonRad)
            slerpPts[i * 3] = proj.first
            slerpPts[i * 3 + 1] = proj.second
            slerpPts[i * 3 + 2] = if (proj.third >= -0.05) 1f else 0f
            if (!arcStarted) {
                arcPath.moveTo(proj.first, proj.second)
                arcStarted = true
            } else {
                arcPath.lineTo(proj.first, proj.second)
            }
        }

        // Faint dashed full geodesic base
        arcBasePaint.strokeWidth = 1.6f * d
        arcBasePaint.color = if (isDay) Color.argb(115, 13, 148, 136) else Color.argb(105, 110, 231, 183)
        arcBasePaint.pathEffect = DashPathEffect(floatArrayOf(4.5f * d, 4f * d), -animPhase * 34f * d)
        canvas.drawPath(arcPath, arcBasePaint)
        arcBasePaint.pathEffect = null

        // Multi-pass animated neon comet trail
        val headIdx = ((animPhase * 1.12f).coerceIn(0f, 1f) * ARC_STEPS).toInt().coerceIn(1, ARC_STEPS)
        val tailLenSteps = (ARC_STEPS * 0.42f).toInt().coerceAtLeast(6)
        val tailStart = max(0, headIdx - tailLenSteps)
        val span = (headIdx - tailStart).coerceAtLeast(1)

        // Outer soft bloom path
        reusablePath.reset()
        for (i in tailStart..headIdx) {
            val sx = slerpPts[i * 3]
            val sy = slerpPts[i * 3 + 1]
            if (i == tailStart) reusablePath.moveTo(sx, sy) else reusablePath.lineTo(sx, sy)
        }
        arcGlowPaint.strokeWidth = 6.2f * d
        arcGlowPaint.color = Color.argb(62, 52, 211, 153)
        canvas.drawPath(reusablePath, arcGlowPaint)

        // Graded comet segments (amber tail -> emerald mid -> cyan-white head)
        for (i in tailStart until headIdx) {
            val frac = (i - tailStart).toFloat() / span.toFloat()
            val alpha = (40 + frac * 215).toInt().coerceIn(40, 255)
            val cr = (245 + (56 - 245) * frac).toInt().coerceIn(0, 255)
            val cg = (158 + (248 - 158) * frac).toInt().coerceIn(0, 255)
            val cb = (11 + (214 - 11) * frac).toInt().coerceIn(0, 255)
            arcGlowPaint.strokeWidth = (1.6f + frac * 1.7f) * d
            arcGlowPaint.color = Color.argb(alpha, cr, cg, cb)
            canvas.drawLine(
                slerpPts[i * 3], slerpPts[i * 3 + 1],
                slerpPts[(i + 1) * 3], slerpPts[(i + 1) * 3 + 1],
                arcGlowPaint
            )
        }

        // Sparkling packet orb
        val hx = slerpPts[headIdx * 3]
        val hy = slerpPts[headIdx * 3 + 1]
        pinPaint.color = Color.argb(95, 56, 189, 248)
        canvas.drawCircle(hx, hy, 7.2f * d, pinPaint)
        pinPaint.color = Color.argb(180, 110, 231, 183)
        canvas.drawCircle(hx, hy, 4.4f * d, pinPaint)
        pinPaint.color = Color.WHITE
        canvas.drawCircle(hx, hy, 2.3f * d, pinPaint)

        // 10) Origin (Iran) & Destination pins with double pulsing rings & sleek pill badges
        val pOrig = projectFront(originLat, originLon, cx, cy, r, centerLatRad, centerLonRad)
        val pDest = projectFront(destLat, destLon, cx, cy, r, centerLatRad, centerLonRad)
        val origVisible = project3d(originLat, originLon, cx, cy, r, centerLatRad, centerLonRad).third >= -0.05
        val destVisible = project3d(destLat, destLon, cx, cy, r, centerLatRad, centerLonRad).third >= -0.05

        drawPin(canvas, pOrig.first, pOrig.second, "IR", Color.parseColor("#F59E0B"), animPhase, d, origVisible)
        drawPin(canvas, pDest.first, pDest.second, destCode, Color.parseColor("#10B981"), (animPhase + 0.5f) % 1f, d, destVisible)

        // 11) Subtle great-circle distance badge & drag hint in corners
        val distKm = haversineKm(originLat, originLon, destLat, destLon).toInt()
        if (distKm > 10) {
            val distText = String.format(Locale.US, "%,d km", distKm)
            metaTextPaint.textSize = 9.5f * d
            metaTextPaint.textAlign = Paint.Align.LEFT
            val tw = metaTextPaint.measureText(distText)
            tempRect.set(10f * d, h - 25f * d, 10f * d + tw + 14f * d, h - 8f * d)
            badgeBgPaint.color = if (isDay) Color.argb(185, 255, 255, 255) else Color.argb(150, 7, 20, 41)
            canvas.drawRoundRect(tempRect, 8f * d, 8f * d, badgeBgPaint)
            badgeStrokePaint.strokeWidth = 0.7f * d
            badgeStrokePaint.color = if (isDay) Color.argb(120, 14, 165, 233) else Color.argb(95, 56, 189, 248)
            canvas.drawRoundRect(tempRect, 8f * d, 8f * d, badgeStrokePaint)
            metaTextPaint.color = if (isDay) Color.parseColor("#0F172A") else Color.parseColor("#BAE6FD")
            canvas.drawText(distText, 17f * d, h - 13.5f * d, metaTextPaint)
        }

        metaTextPaint.textSize = 8.8f * d
        metaTextPaint.textAlign = Paint.Align.RIGHT
        metaTextPaint.color = if (isDay) Color.argb(155, 30, 64, 100) else Color.argb(135, 148, 163, 184)
        canvas.drawText("چرخش لمسی ⟳", w - 12f * d, h - 13f * d, metaTextPaint)
    }

    private fun drawCountryShape(
        canvas: Canvas,
        country: CountryShape,
        cx: Float,
        cy: Float,
        r: Float,
        cLat: Double,
        cLon: Double,
        fillPaint: Paint,
        strokePaint: Paint
    ) {
        for (ring in country.rings) {
            val n = ring.size / 2
            if (n < 3) continue
            var anyFront = false
            reusablePath.reset()
            borderPath.reset()
            var borderStarted = false
            var prevFront = false
            var prevX = 0f
            var prevY = 0f

            for (i in 0 until n) {
                val lat = ring[i * 2].toDouble()
                val lon = ring[i * 2 + 1].toDouble()
                val p = project3d(lat, lon, cx, cy, r, cLat, cLon)
                val isFront = p.third >= -0.02

                val fx: Float
                val fy: Float
                if (isFront) {
                    anyFront = true
                    fx = p.first
                    fy = p.second
                } else {
                    val vx = p.first - cx
                    val vy = p.second - cy
                    val len = sqrt(vx * vx + vy * vy).coerceAtLeast(0.001f)
                    fx = cx + vx / len * r * 1.005f
                    fy = cy + vy / len * r * 1.005f
                }

                if (i == 0) {
                    reusablePath.moveTo(fx, fy)
                } else {
                    reusablePath.lineTo(fx, fy)
                }

                // Crisp border strokes ONLY for visible front-hemisphere edges (no ugly rim smears!)
                if (isFront) {
                    if (!borderStarted || !prevFront) {
                        borderPath.moveTo(fx, fy)
                        borderStarted = true
                    } else {
                        val dx = fx - prevX
                        val dy = fy - prevY
                        if (dx * dx + dy * dy < (r * 0.7f) * (r * 0.7f)) {
                            borderPath.lineTo(fx, fy)
                        } else {
                            borderPath.moveTo(fx, fy)
                        }
                    }
                    prevX = fx
                    prevY = fy
                }
                prevFront = isFront
            }
            if (anyFront) {
                reusablePath.close()
                canvas.drawPath(reusablePath, fillPaint)
                canvas.drawPath(borderPath, strokePaint)
            }
        }
    }

    private fun drawPin(
        canvas: Canvas,
        x: Float,
        y: Float,
        code: String,
        color: Int,
        phase: Float,
        d: Float,
        visibleFront: Boolean
    ) {
        val alphaScale = if (visibleFront) 1f else 0.45f
        val cr = Color.red(color)
        val cg = Color.green(color)
        val cb = Color.blue(color)

        // Double expanding radar pulse rings
        pulsePaint.strokeWidth = 1.4f * d
        val r1 = (5f + phase * 16f) * d
        pulsePaint.color = Color.argb(((1f - phase) * 185 * alphaScale).toInt().coerceIn(0, 255), cr, cg, cb)
        canvas.drawCircle(x, y, r1, pulsePaint)

        val p2 = (phase + 0.5f) % 1f
        val r2 = (5f + p2 * 16f) * d
        pulsePaint.color = Color.argb(((1f - p2) * 115 * alphaScale).toInt().coerceIn(0, 255), cr, cg, cb)
        canvas.drawCircle(x, y, r2, pulsePaint)

        // Layered marker dot
        pinPaint.color = Color.argb((95 * alphaScale).toInt(), cr, cg, cb)
        canvas.drawCircle(x, y, 7.2f * d, pinPaint)
        pinPaint.color = Color.argb((255 * alphaScale).toInt(), cr, cg, cb)
        canvas.drawCircle(x, y, 4.3f * d, pinPaint)
        pinPaint.color = Color.argb((255 * alphaScale).toInt(), 255, 255, 255)
        canvas.drawCircle(x, y, 1.9f * d, pinPaint)

        // Sleek bordered badge label above pin
        labelPaint.textSize = 9.2f * d
        val tw = labelPaint.measureText(code)
        val bx = tw * 0.5f + 5.5f * d
        val by = y - 10.5f * d
        tempRect.set(x - bx, by - 12f * d, x + bx, by + 3f * d)
        badgeBgPaint.color = if (isDay) Color.argb((235 * alphaScale).toInt(), 255, 255, 255) else Color.argb((225 * alphaScale).toInt(), 7, 16, 33)
        canvas.drawRoundRect(tempRect, 6.5f * d, 6.5f * d, badgeBgPaint)
        badgeStrokePaint.strokeWidth = 0.9f * d
        badgeStrokePaint.color = Color.argb((190 * alphaScale).toInt(), cr, cg, cb)
        canvas.drawRoundRect(tempRect, 6.5f * d, 6.5f * d, badgeStrokePaint)
        labelPaint.color = Color.argb((255 * alphaScale).toInt(), cr, cg, cb)
        canvas.drawText(code, x, by - 1.5f * d, labelPaint)
    }

    private fun drawLatLine(canvas: Canvas, latDeg: Double, cx: Float, cy: Float, r: Float, cLat: Double, cLon: Double) {
        var started = false
        reusablePath.reset()
        for (lon in -180..180 step 6) {
            val pt = project3d(latDeg, lon.toDouble(), cx, cy, r, cLat, cLon)
            if (pt.third >= 0.0) {
                if (!started) {
                    reusablePath.moveTo(pt.first, pt.second)
                    started = true
                } else {
                    reusablePath.lineTo(pt.first, pt.second)
                }
            } else {
                started = false
            }
        }
        canvas.drawPath(reusablePath, gridPaint)
    }

    private fun drawLonLine(canvas: Canvas, lonDeg: Double, cx: Float, cy: Float, r: Float, cLat: Double, cLon: Double) {
        var started = false
        reusablePath.reset()
        for (lat in -84..84 step 6) {
            val pt = project3d(lat.toDouble(), lonDeg, cx, cy, r, cLat, cLon)
            if (pt.third >= 0.0) {
                if (!started) {
                    reusablePath.moveTo(pt.first, pt.second)
                    started = true
                } else {
                    reusablePath.lineTo(pt.first, pt.second)
                }
            } else {
                started = false
            }
        }
        canvas.drawPath(reusablePath, gridPaint)
    }

    private fun latLonToVec(latDeg: Double, lonDeg: Double): DoubleArray {
        val lat = latDeg * PI / 180.0
        val lon = lonDeg * PI / 180.0
        return doubleArrayOf(cos(lat) * cos(lon), cos(lat) * sin(lon), sin(lat))
    }

    private fun projectVec3d(vx: Double, vy: Double, vz: Double, cx: Float, cy: Float, r: Float, cLat: Double, cLon: Double): Triple<Float, Float, Double> {
        // Convert ECEF vector back into lat/lon rotated by centerLonRad and centerLatRad
        val cosLon = cos(cLon)
        val sinLon = sin(cLon)
        // Rotate around Z by -cLon
        val rx = vx * cosLon + vy * sinLon
        val ry = -vx * sinLon + vy * cosLon
        val rz = vz
        // Project onto camera axes (x = right, y = up, z = toward viewer)
        val x = ry
        val y = cos(cLat) * rz - sin(cLat) * rx
        val z = sin(cLat) * rz + cos(cLat) * rx
        return Triple(cx + (x * r).toFloat(), cy - (y * r).toFloat(), z)
    }

    private fun project3d(latDeg: Double, lonDeg: Double, cx: Float, cy: Float, r: Float, cLat: Double, cLon: Double): Triple<Float, Float, Double> {
        val lat = latDeg * PI / 180.0
        val lon = lonDeg * PI / 180.0
        val dLon = lon - cLon
        val x = cos(lat) * sin(dLon)
        val y = cos(cLat) * sin(lat) - sin(cLat) * cos(lat) * cos(dLon)
        val z = sin(cLat) * sin(lat) + cos(cLat) * cos(lat) * cos(dLon)
        return Triple(cx + (x * r).toFloat(), cy - (y * r).toFloat(), z)
    }

    private fun projectFront(latDeg: Double, lonDeg: Double, cx: Float, cy: Float, r: Float, cLat: Double, cLon: Double): Pair<Float, Float> {
        val p = project3d(latDeg, lonDeg, cx, cy, r, cLat, cLon)
        if (p.third >= 0.0) return p.first to p.second
        val vx = p.first - cx
        val vy = p.second - cy
        val len = sqrt(vx * vx + vy * vy).coerceAtLeast(0.001f)
        return (cx + vx / len * r * 0.96f) to (cy + vy / len * r * 0.96f)
    }

    private fun midpointLonRad(lon1Deg: Double, lon2Deg: Double): Double {
        val a = lon1Deg * PI / 180.0
        val b = lon2Deg * PI / 180.0
        var diff = b - a
        while (diff > PI) diff -= 2 * PI
        while (diff < -PI) diff += 2 * PI
        return a + diff * 0.5
    }

    private fun haversineKm(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
        val rEarth = 6371.0
        val dLat = (lat2 - lat1) * PI / 180.0
        val dLon = (lon2 - lon1) * PI / 180.0
        val a = sin(dLat / 2) * sin(dLat / 2) +
            cos(lat1 * PI / 180.0) * cos(lat2 * PI / 180.0) *
            sin(dLon / 2) * sin(dLon / 2)
        return rEarth * 2.0 * atan2(sqrt(a), sqrt((1.0 - a).coerceAtLeast(0.0)))
    }

    private class CountryShape(val code: String, val rings: List<FloatArray>)

    companion object {
        private const val ARC_STEPS = 44

        @Volatile
        private var cachedCountries: List<CountryShape>? = null

        private fun loadWorldBorders(context: Context): List<CountryShape> {
            cachedCountries?.let { return it }
            synchronized(this) {
                cachedCountries?.let { return it }
                val parsed = mutableListOf<CountryShape>()
                try {
                    val jsonText = context.assets.open("world_borders.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
                    val arr = JSONArray(jsonText)
                    for (i in 0 until arr.length()) {
                        val obj = arr.optJSONObject(i) ?: continue
                        val code = obj.optString("c", "").trim().uppercase(Locale.US)
                        val polys = obj.optJSONArray("p") ?: continue
                        val rings = mutableListOf<FloatArray>()
                        for (j in 0 until polys.length()) {
                            val ringArr = polys.optJSONArray(j) ?: continue
                            if (ringArr.length() < 6) continue
                            val pts = FloatArray(ringArr.length())
                            for (k in 0 until ringArr.length()) {
                                pts[k] = ringArr.optDouble(k, 0.0).toFloat()
                            }
                            rings.add(pts)
                        }
                        if (rings.isNotEmpty()) {
                            parsed.add(CountryShape(code, rings))
                        }
                    }
                } catch (_: Throwable) {
                    // Gracefully keep empty list if asset missing in headless preview
                }
                cachedCountries = parsed
                return parsed
            }
        }

        // Approximate geographic centroids for all 50 Tor exit countries + major global destinations.
        val COUNTRY_COORDS: Map<String, Pair<Double, Double>> = mapOf(
            "IR" to (32.43 to 53.69),
            "US" to (39.83 to -98.58),
            "CA" to (56.13 to -106.35),
            "MX" to (23.63 to -102.55),
            "CR" to (9.75 to -83.75),
            "VG" to (18.42 to -64.64),
            "BR" to (-14.24 to -51.93),
            "AR" to (-38.42 to -63.62),
            "CL" to (-35.68 to -71.54),
            "PE" to (-9.19 to -75.02),
            "CO" to (4.57 to -74.30),
            "GB" to (55.38 to -3.44),
            "IE" to (53.41 to -8.24),
            "FR" to (46.23 to 2.21),
            "DE" to (51.17 to 10.45),
            "NL" to (52.13 to 5.29),
            "BE" to (50.50 to 4.47),
            "LU" to (49.82 to 6.13),
            "CH" to (46.82 to 8.23),
            "AT" to (47.52 to 14.55),
            "ES" to (40.46 to -3.75),
            "PT" to (39.40 to -8.22),
            "IT" to (41.87 to 12.57),
            "DK" to (56.26 to 9.50),
            "NO" to (60.47 to 8.47),
            "SE" to (60.13 to 18.64),
            "FI" to (61.92 to 25.75),
            "IS" to (64.96 to -19.02),
            "PL" to (51.92 to 19.15),
            "CZ" to (49.82 to 15.47),
            "SK" to (48.67 to 19.70),
            "HU" to (47.16 to 19.50),
            "RO" to (45.94 to 24.97),
            "BG" to (42.73 to 25.49),
            "HR" to (45.10 to 15.20),
            "SI" to (46.15 to 14.99),
            "RS" to (44.02 to 21.01),
            "BA" to (43.92 to 17.68),
            "UA" to (48.38 to 31.17),
            "MD" to (47.41 to 28.37),
            "LT" to (55.17 to 23.88),
            "LV" to (56.88 to 24.60),
            "EE" to (58.60 to 25.01),
            "GR" to (39.07 to 21.82),
            "TR" to (38.96 to 35.24),
            "IL" to (31.05 to 34.85),
            "AZ" to (40.14 to 47.58),
            "AE" to (23.42 to 53.85),
            "SA" to (23.89 to 45.08),
            "QA" to (25.35 to 51.18),
            "IN" to (20.59 to 78.96),
            "PK" to (30.38 to 69.35),
            "SG" to (1.35 to 103.82),
            "MY" to (4.21 to 101.98),
            "ID" to (-0.79 to 113.92),
            "VN" to (14.06 to 108.28),
            "TH" to (15.87 to 100.99),
            "HK" to (22.32 to 114.17),
            "TW" to (23.70 to 120.96),
            "JP" to (36.20 to 138.25),
            "KR" to (35.91 to 127.77),
            "CN" to (35.86 to 104.20),
            "RU" to (61.52 to 105.32),
            "AU" to (-25.27 to 133.78),
            "NZ" to (-40.90 to 174.89),
            "ZA" to (-30.56 to 22.94),
            "EG" to (26.82 to 30.80),
            "SC" to (-4.68 to 55.49)
        )
    }
}
