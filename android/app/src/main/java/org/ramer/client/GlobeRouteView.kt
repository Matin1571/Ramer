package org.ramer.client

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PathMeasure
import android.graphics.RadialGradient
import android.graphics.Shader
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Lightweight 60fps Canvas globe visualizing the encrypted route
 * from Iran (origin visual anchor) to the active exit country.
 * Zero external dependencies and works fully offline.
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

    private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val spherePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
    }
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
    }
    private val landPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }
    private val landStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
    }
    private val arcTrailPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val pinPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }
    private val pulsePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
    }
    private val labelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER
        isFakeBoldText = true
    }
    private val labelBgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
    }

    private val reusablePath = Path()
    private val clipPath = Path()
    private val pathMeasure = PathMeasure()
    private val posBuf = FloatArray(2)

    private val stars = listOf(
        Triple(0.08f, 0.14f, 1.4f),
        Triple(0.18f, 0.28f, 1.1f),
        Triple(0.12f, 0.62f, 1.5f),
        Triple(0.24f, 0.80f, 1.0f),
        Triple(0.86f, 0.16f, 1.6f),
        Triple(0.92f, 0.34f, 1.1f),
        Triple(0.80f, 0.22f, 0.9f),
        Triple(0.88f, 0.72f, 1.4f),
        Triple(0.76f, 0.84f, 1.1f),
        Triple(0.06f, 0.42f, 1.0f),
        Triple(0.94f, 0.54f, 1.2f),
        Triple(0.32f, 0.10f, 1.0f),
        Triple(0.68f, 0.12f, 1.2f)
    )

    // Simplified continent polygons (lat, lon) for fast stylized rendering
    private val continents: List<FloatArray> = listOf(
        // Europe
        floatArrayOf(
            36f, -9f, 43f, -9f, 48f, -4f, 51f, 2f, 54f, 8f, 58f, 10f, 64f, 10f,
            70f, 20f, 70f, 30f, 66f, 40f, 60f, 42f, 52f, 40f, 46f, 38f, 44f, 28f,
            40f, 26f, 38f, 20f, 42f, 16f, 45f, 13f, 40f, 18f, 38f, 13f, 43f, 6f,
            39f, 0f, 36f, -5f
        ),
        // UK / Ireland
        floatArrayOf(50f, -5f, 54f, -3f, 58f, -4f, 58f, -1f, 53f, 1f, 51f, 1f),
        // Asia + Middle East + Iran region
        floatArrayOf(
            41f, 27f, 42f, 41f, 47f, 40f, 55f, 40f, 66f, 42f, 72f, 70f, 74f, 105f,
            70f, 140f, 66f, 170f, 58f, 160f, 50f, 140f, 42f, 132f, 36f, 128f, 32f, 122f,
            22f, 114f, 18f, 106f, 10f, 105f, 14f, 100f, 2f, 102f, 12f, 96f, 22f, 90f,
            16f, 80f, 8f, 77f, 22f, 68f, 25f, 60f, 27f, 52f, 25f, 56f, 21f, 59f,
            13f, 45f, 22f, 39f, 30f, 35f, 36f, 36f, 36f, 27f
        ),
        // Japan
        floatArrayOf(31f, 130f, 35f, 136f, 40f, 141f, 44f, 145f, 42f, 141f, 36f, 139f, 32f, 132f),
        // Africa
        floatArrayOf(
            35f, -6f, 37f, 10f, 32f, 15f, 31f, 32f, 22f, 37f, 12f, 44f, 10f, 51f,
            2f, 46f, -10f, 40f, -25f, 35f, -34f, 24f, -33f, 18f, -18f, 12f, -4f, 9f,
            5f, 10f, 5f, -2f, 8f, -13f, 16f, -17f, 26f, -14f
        ),
        // North America
        floatArrayOf(
            70f, -162f, 70f, -125f, 66f, -95f, 58f, -78f, 52f, -56f, 44f, -66f,
            35f, -75f, 25f, -80f, 30f, -88f, 26f, -97f, 18f, -95f, 10f, -84f,
            16f, -94f, 24f, -108f, 32f, -117f, 46f, -124f, 58f, -136f, 60f, -160f
        ),
        // Greenland
        floatArrayOf(60f, -44f, 72f, -56f, 81f, -40f, 76f, -18f, 66f, -32f),
        // South America
        floatArrayOf(
            10f, -76f, 10f, -62f, 2f, -50f, -6f, -35f, -22f, -41f, -36f, -54f,
            -54f, -68f, -52f, -74f, -30f, -72f, -14f, -76f, -4f, -81f
        ),
        // Australia
        floatArrayOf(
            -12f, 132f, -14f, 142f, -26f, 153f, -37f, 149f, -34f, 136f, -34f, 115f, -20f, 119f
        )
    )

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
            duration = 3200L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
            addUpdateListener {
                animPhase = it.animatedValue as Float
                invalidate()
            }
            start()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 10f || h <= 10f) return

        val d = resources.displayMetrics.density
        val cx = w / 2f
        val cy = h / 2f + 2f * d
        val r = min(w, h) * 0.42f

        // Background card wash
        bgPaint.shader = LinearGradient(
            0f, 0f, w, h,
            if (isDay) intArrayOf(Color.parseColor("#E0F2FE"), Color.parseColor("#EEF2FF"))
            else intArrayOf(Color.parseColor("#040814"), Color.parseColor("#0B162C")),
            null, Shader.TileMode.CLAMP
        )
        canvas.drawRoundRect(0f, 0f, w, h, 18f * d, 18f * d, bgPaint)

        // Subtle ambient stars in dark theme
        if (!isDay) {
            for ((sx, sy, sr) in stars) {
                val twinkle = 0.35f + 0.45f * sin((animPhase * 2f * PI + sx * 13f)).toFloat().let { (it + 1f) * 0.5f }
                starPaint.color = Color.argb((twinkle * 210).toInt().coerceIn(30, 220), 226, 232, 240)
                canvas.drawCircle(sx * w, sy * h, sr * d, starPaint)
            }
        }

        // Outer atmospheric glow
        haloPaint.shader = RadialGradient(
            cx, cy, r * 1.28f,
            if (isDay) intArrayOf(Color.argb(95, 56, 189, 248), Color.argb(0, 56, 189, 248))
            else intArrayOf(Color.argb(120, 16, 185, 129), Color.argb(40, 14, 165, 233), Color.argb(0, 14, 165, 233)),
            if (isDay) floatArrayOf(0.55f, 1f) else floatArrayOf(0.52f, 0.78f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r * 1.28f, haloPaint)

        // Compute globe center view angle halfway between Iran and destination (with slight gentle breathing yaw)
        val centerLonRad = midpointLonRad(originLon, destLon) + sin(animPhase * 2.0 * PI) * 0.035
        val centerLatDeg = ((originLat + destLat) * 0.5).coerceIn(-35.0, 52.0)
        val centerLatRad = centerLatDeg * PI / 180.0

        // Shaded sphere body
        spherePaint.shader = RadialGradient(
            cx - r * 0.32f, cy - r * 0.32f, r * 1.32f,
            if (isDay) intArrayOf(Color.parseColor("#38BDF8"), Color.parseColor("#0284C7"), Color.parseColor("#0C4A6E"))
            else intArrayOf(Color.parseColor("#1E3A5F"), Color.parseColor("#0B1B34"), Color.parseColor("#030712")),
            floatArrayOf(0f, 0.58f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, spherePaint)

        // Clip inside sphere for graticule & continents
        canvas.save()
        clipPath.reset()
        clipPath.addCircle(cx, cy, r - 0.5f * d, Path.Direction.CW)
        canvas.clipPath(clipPath)

        // Graticule (parallels & meridians)
        gridPaint.strokeWidth = 0.8f * d
        gridPaint.color = if (isDay) Color.argb(46, 255, 255, 255) else Color.argb(36, 148, 163, 184)
        for (lat in -60..60 step 30) {
            drawLatLine(canvas, lat.toDouble(), cx, cy, r, centerLatRad, centerLonRad)
        }
        for (lon in -180..150 step 30) {
            drawLonLine(canvas, lon.toDouble(), cx, cy, r, centerLatRad, centerLonRad)
        }

        // Continents
        landPaint.color = if (isDay) Color.argb(215, 209, 250, 229) else Color.argb(210, 30, 64, 78)
        landStrokePaint.strokeWidth = 0.9f * d
        landStrokePaint.color = if (isDay) Color.argb(200, 16, 185, 129) else Color.argb(140, 52, 211, 153)
        for (poly in continents) {
            drawPolygon(canvas, poly, cx, cy, r, centerLatRad, centerLonRad)
        }

        canvas.restore()

        // Rim highlight
        rimPaint.strokeWidth = 1.4f * d
        rimPaint.color = if (isDay) Color.argb(165, 14, 165, 233) else Color.argb(140, 56, 189, 248)
        canvas.drawCircle(cx, cy, r, rimPaint)

        // Project origin & destination pins (clamped onto visible front edge if near far limb)
        val pOrig = projectFront(originLat, originLon, cx, cy, r, centerLatRad, centerLonRad)
        val pDest = projectFront(destLat, destLon, cx, cy, r, centerLatRad, centerLonRad)

        // Curved route arc lifted above the globe surface
        val dx = pDest.first - pOrig.first
        val dy = pDest.second - pOrig.second
        val dist = sqrt(dx * dx + dy * dy).coerceAtLeast(18f * d)
        val midX = (pOrig.first + pDest.first) * 0.5f
        val midY = (pOrig.second + pDest.second) * 0.5f
        val lift = (dist * 0.42f).coerceIn(22f * d, r * 0.72f)
        val ctrlX = midX
        val ctrlY = midY - lift

        reusablePath.reset()
        reusablePath.moveTo(pOrig.first, pOrig.second)
        reusablePath.quadTo(ctrlX, ctrlY, pDest.first, pDest.second)

        // Faint dashed full route base
        arcTrailPaint.strokeWidth = 1.8f * d
        arcTrailPaint.color = if (isDay) Color.argb(110, 15, 118, 110) else Color.argb(95, 110, 231, 183)
        arcTrailPaint.pathEffect = DashPathEffect(floatArrayOf(5f * d, 4f * d), -animPhase * 36f * d)
        canvas.drawPath(reusablePath, arcTrailPaint)
        arcTrailPaint.pathEffect = null

        // Bright glowing active arc segment
        pathMeasure.setPath(reusablePath, false)
        val totalLen = pathMeasure.length
        val headT = (animPhase * 1.15f).coerceIn(0f, 1f)
        val headLen = headT * totalLen
        val tailLen = max(0f, headLen - totalLen * 0.48f)
        val segPath = Path()
        if (headLen > tailLen) {
            pathMeasure.getSegment(tailLen, headLen, segPath, true)
            arcGlowPaint.strokeWidth = 5.5f * d
            arcGlowPaint.color = Color.argb(72, 52, 211, 153)
            canvas.drawPath(segPath, arcGlowPaint)

            arcGlowPaint.strokeWidth = 2.6f * d
            arcGlowPaint.color = Color.parseColor("#34D399")
            canvas.drawPath(segPath, arcGlowPaint)
        }

        // Moving packet dot
        pathMeasure.getPosTan(headLen, posBuf, null)
        pinPaint.color = Color.argb(90, 56, 189, 248)
        canvas.drawCircle(posBuf[0], posBuf[1], 7f * d, pinPaint)
        pinPaint.color = Color.WHITE
        canvas.drawCircle(posBuf[0], posBuf[1], 3.1f * d, pinPaint)

        // Pulsing origin & destination rings
        drawPin(canvas, pOrig.first, pOrig.second, "IR", Color.parseColor("#F59E0B"), animPhase, d)
        drawPin(canvas, pDest.first, pDest.second, destCode, Color.parseColor("#10B981"), (animPhase + 0.5f) % 1f, d)
    }

    private fun drawPin(
        canvas: Canvas,
        x: Float,
        y: Float,
        code: String,
        color: Int,
        phase: Float,
        d: Float
    ) {
        val pulseR = (5f + phase * 14f) * d
        pulsePaint.strokeWidth = 1.6f * d
        pulsePaint.color = Color.argb(((1f - phase) * 190).toInt().coerceIn(0, 255), Color.red(color), Color.green(color), Color.blue(color))
        canvas.drawCircle(x, y, pulseR, pulsePaint)

        pinPaint.color = Color.argb(95, Color.red(color), Color.green(color), Color.blue(color))
        canvas.drawCircle(x, y, 7.5f * d, pinPaint)
        pinPaint.color = color
        canvas.drawCircle(x, y, 4.4f * d, pinPaint)
        pinPaint.color = Color.WHITE
        canvas.drawCircle(x, y, 1.9f * d, pinPaint)

        // Compact badge label above pin
        labelPaint.textSize = 9.5f * d
        val tw = labelPaint.measureText(code)
        val bx = tw * 0.5f + 5f * d
        val by = y - 10f * d
        labelBgPaint.color = if (isDay) Color.argb(230, 255, 255, 255) else Color.argb(220, 15, 23, 42)
        canvas.drawRoundRect(x - bx, by - 12f * d, x + bx, by + 3f * d, 6f * d, 6f * d, labelBgPaint)
        labelPaint.color = color
        canvas.drawText(code, x, by - 1.5f * d, labelPaint)
    }

    private fun drawLatLine(
        canvas: Canvas,
        latDeg: Double,
        cx: Float,
        cy: Float,
        r: Float,
        cLat: Double,
        cLon: Double
    ) {
        var started = false
        reusablePath.reset()
        for (lon in -180..180 step 8) {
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

    private fun drawLonLine(
        canvas: Canvas,
        lonDeg: Double,
        cx: Float,
        cy: Float,
        r: Float,
        cLat: Double,
        cLon: Double
    ) {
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

    private fun drawPolygon(
        canvas: Canvas,
        latLon: FloatArray,
        cx: Float,
        cy: Float,
        r: Float,
        cLat: Double,
        cLon: Double
    ) {
        var visibleCount = 0
        reusablePath.reset()
        var i = 0
        while (i + 1 < latLon.size) {
            val lat = latLon[i].toDouble()
            val lon = latLon[i + 1].toDouble()
            val pt = projectFront(lat, lon, cx, cy, r, cLat, cLon)
            val raw = project3d(lat, lon, cx, cy, r, cLat, cLon)
            if (raw.third > -0.15) visibleCount++
            if (i == 0) reusablePath.moveTo(pt.first, pt.second) else reusablePath.lineTo(pt.first, pt.second)
            i += 2
        }
        reusablePath.close()
        if (visibleCount >= 2) {
            canvas.drawPath(reusablePath, landPaint)
            canvas.drawPath(reusablePath, landStrokePaint)
        }
    }

    private fun project3d(
        latDeg: Double,
        lonDeg: Double,
        cx: Float,
        cy: Float,
        r: Float,
        cLat: Double,
        cLon: Double
    ): Triple<Float, Float, Double> {
        val lat = latDeg * PI / 180.0
        val lon = lonDeg * PI / 180.0
        val dLon = lon - cLon
        val x = cos(lat) * sin(dLon)
        val y = cos(cLat) * sin(lat) - sin(cLat) * cos(lat) * cos(dLon)
        val z = sin(cLat) * sin(lat) + cos(cLat) * cos(lat) * cos(dLon)
        return Triple(cx + (x * r).toFloat(), cy - (y * r).toFloat(), z)
    }

    private fun projectFront(
        latDeg: Double,
        lonDeg: Double,
        cx: Float,
        cy: Float,
        r: Float,
        cLat: Double,
        cLon: Double
    ): Pair<Float, Float> {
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

    companion object {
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
