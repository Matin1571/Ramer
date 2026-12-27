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
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.animation.LinearInterpolator
import org.json.JSONArray
import java.util.Locale
import kotlin.math.PI
import kotlin.math.abs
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

    // Touch-drag yaw/pitch offsets (radians), inertia velocity & zoom
    private var dragYawOffset = 0.0
    private var dragPitchOffset = 0.0
    private var velYaw = 0.0
    private var velPitch = 0.0
    private var zoomScale = 1.0
    private var targetZoomSnap: Double? = null
    private var activePointerId = MotionEvent.INVALID_POINTER_ID
    private var lastTouchX = 0f
    private var lastTouchY = 0f
    private var lastMoveTimeMs = 0L
    private var isDragging = false
    private var wasPinching = false

    private val scaleDetector = ScaleGestureDetector(context, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
            wasPinching = true
            targetZoomSnap = null
            velYaw = 0.0
            velPitch = 0.0
            parent?.requestDisallowInterceptTouchEvent(true)
            return true
        }

        override fun onScale(detector: ScaleGestureDetector): Boolean {
            val factor = detector.scaleFactor
            if (!factor.isFinite() || factor <= 0f) return false
            // Allow elastic pinch-out down to 0.92 so users feel two-finger return cleanly
            zoomScale = (zoomScale * factor.toDouble()).coerceIn(0.92, 3.2)
            targetZoomSnap = null
            invalidate()
            return true
        }

        override fun onScaleEnd(detector: ScaleGestureDetector) {
            // Smoothly snap back to 1.0x when pinching out close to full globe
            if (zoomScale < 1.06) {
                targetZoomSnap = 1.0
                invalidate()
            }
        }
    }).apply {
        isQuickScaleEnabled = false
    }

    private val gestureDetector = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
        override fun onDoubleTap(e: MotionEvent): Boolean {
            dragYawOffset = 0.0
            dragPitchOffset = 0.0
            velYaw = 0.0
            velPitch = 0.0
            zoomScale = 1.0
            targetZoomSnap = null
            invalidate()
            return true
        }
    })

    private var countries: List<CountryShape> = emptyList()

    private val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val innerAtmospherePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val orbitRingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val spherePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val specPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val landPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val borderCasingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }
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

    private val countriesByCode: MutableList<CountryShape> = mutableListOf()
    private val lakeShapes: MutableList<CountryShape> = mutableListOf()

    private val oceanPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val lakeStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }

    private val reusablePath = Path()
    private val borderPath = Path()
    private val clipPath = Path()
    private val arcPath = Path()
    private val tempRect = RectF()
    private val orbitRect = RectF()
    private val slerpPts = FloatArray(ARC_STEPS * 3 + 3) // x, y, frontFlag per step

    // Reusable buffers for zero-GC 3D horizon clipping per ring
    private var clipX = FloatArray(2048)
    private var clipY = FloatArray(2048)
    private var clipZ = FloatArray(2048)
    private var polyX = FloatArray(4096)
    private var polyY = FloatArray(4096)
    private var polyOnHorizon = BooleanArray(4096)
    private var polyCount = 0

    // Star tuples: xFrac, yFrac, radiusDp, phase, tint (0=cool blue, 1=white, 2=warm amber)
    private val stars = listOf(
        floatArrayOf(0.05f, 0.11f, 1.35f, 0.0f, 0f),
        floatArrayOf(0.13f, 0.24f, 0.85f, 1.1f, 1f),
        floatArrayOf(0.08f, 0.44f, 1.05f, 2.3f, 2f),
        floatArrayOf(0.15f, 0.68f, 1.45f, 0.7f, 0f),
        floatArrayOf(0.21f, 0.86f, 0.95f, 3.1f, 1f),
        floatArrayOf(0.04f, 0.78f, 0.80f, 4.2f, 0f),
        floatArrayOf(0.28f, 0.09f, 1.15f, 1.9f, 1f),
        floatArrayOf(0.72f, 0.08f, 1.25f, 0.4f, 2f),
        floatArrayOf(0.84f, 0.15f, 1.55f, 2.6f, 0f),
        floatArrayOf(0.92f, 0.26f, 0.95f, 1.3f, 1f),
        floatArrayOf(0.88f, 0.48f, 1.10f, 3.7f, 0f),
        floatArrayOf(0.95f, 0.64f, 1.30f, 0.9f, 2f),
        floatArrayOf(0.85f, 0.78f, 1.40f, 2.0f, 0f),
        floatArrayOf(0.76f, 0.90f, 0.85f, 4.8f, 1f),
        floatArrayOf(0.38f, 0.93f, 0.75f, 1.5f, 0f),
        floatArrayOf(0.60f, 0.92f, 0.90f, 3.2f, 2f),
        floatArrayOf(0.47f, 0.05f, 0.85f, 2.9f, 1f),
        floatArrayOf(0.94f, 0.88f, 1.00f, 0.2f, 0f),
        floatArrayOf(0.19f, 0.50f, 0.70f, 4.0f, 1f),
        floatArrayOf(0.80f, 0.36f, 0.80f, 5.1f, 0f),
        floatArrayOf(0.03f, 0.31f, 0.75f, 1.7f, 1f),
        floatArrayOf(0.97f, 0.41f, 0.85f, 2.2f, 1f),
        floatArrayOf(0.33f, 0.95f, 0.70f, 3.9f, 2f),
        floatArrayOf(0.66f, 0.04f, 0.95f, 0.6f, 0f),
        floatArrayOf(0.24f, 0.16f, 0.65f, 4.5f, 1f),
        floatArrayOf(0.78f, 0.72f, 0.72f, 1.2f, 1f),
        floatArrayOf(0.11f, 0.91f, 1.15f, 2.8f, 0f),
        floatArrayOf(0.90f, 0.07f, 1.10f, 5.5f, 1f)
    )

    init {
        countries = loadWorldBorders(context)
        for (c in countries) {
            if (c.code == "__LAKE__") {
                lakeShapes.add(c)
            } else {
                countriesByCode.add(c)
            }
        }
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
        scaleDetector.onTouchEvent(event)
        gestureDetector.onTouchEvent(event)
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                isDragging = true
                wasPinching = false
                activePointerId = event.getPointerId(0)
                velYaw = 0.0
                velPitch = 0.0
                lastTouchX = event.getX(0)
                lastTouchY = event.getY(0)
                lastMoveTimeMs = event.eventTime
                parent?.requestDisallowInterceptTouchEvent(true)
                return true
            }
            MotionEvent.ACTION_POINTER_DOWN -> {
                // Multi-touch pinch started — keep parent from stealing gesture and stop spin
                wasPinching = true
                velYaw = 0.0
                velPitch = 0.0
                targetZoomSnap = null
                parent?.requestDisallowInterceptTouchEvent(true)
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                if (event.pointerCount >= 2 || scaleDetector.isInProgress) {
                    velYaw = 0.0
                    velPitch = 0.0
                    lastMoveTimeMs = event.eventTime
                    parent?.requestDisallowInterceptTouchEvent(true)
                    invalidate()
                    return true
                }
                val ptrIndex = event.findPointerIndex(activePointerId)
                if (ptrIndex < 0) return true
                val curX = event.getX(ptrIndex)
                val curY = event.getY(ptrIndex)
                if (wasPinching) {
                    // Wait until remaining finger re-anchors cleanly after pinch lift
                    wasPinching = false
                    lastTouchX = curX
                    lastTouchY = curY
                    lastMoveTimeMs = event.eventTime
                    return true
                }
                val dx = curX - lastTouchX
                val dy = curY - lastTouchY
                val dt = (event.eventTime - lastMoveTimeMs).coerceAtLeast(8L).toDouble() / 16.0
                val safeZoom = zoomScale.coerceAtLeast(0.92)
                val scale = ((2.6 / min(width, height).coerceAtLeast(120)) / safeZoom).coerceIn(0.0018, 0.012)
                val dyaw = -dx * scale
                val dpitch = dy * scale
                dragYawOffset += dyaw
                dragPitchOffset = (dragPitchOffset + dpitch).coerceIn(-1.20, 1.20)
                velYaw = (dyaw / dt).coerceIn(-0.08, 0.08)
                velPitch = (dpitch / dt).coerceIn(-0.06, 0.06)
                lastTouchX = curX
                lastTouchY = curY
                lastMoveTimeMs = event.eventTime
                invalidate()
                return true
            }
            MotionEvent.ACTION_POINTER_UP -> {
                val upIndex = event.actionIndex
                val upId = event.getPointerId(upIndex)
                if (upId == activePointerId) {
                    val newIndex = if (upIndex == 0) 1 else 0
                    if (newIndex < event.pointerCount) {
                        activePointerId = event.getPointerId(newIndex)
                        lastTouchX = event.getX(newIndex)
                        lastTouchY = event.getY(newIndex)
                        lastMoveTimeMs = event.eventTime
                    }
                }
                // Prevent spin jump when releasing one finger after a pinch
                velYaw = 0.0
                velPitch = 0.0
                if (event.pointerCount <= 2) {
                    wasPinching = true
                }
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                isDragging = false
                wasPinching = false
                activePointerId = MotionEvent.INVALID_POINTER_ID
                if (zoomScale < 1.06) {
                    targetZoomSnap = 1.0
                    invalidate()
                }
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

        var needsFollowUpFrame = false

        // Smooth elastic zoom-out snap back to 1.0x
        targetZoomSnap?.let { snap ->
            if (!scaleDetector.isInProgress) {
                val diff = snap - zoomScale
                if (abs(diff) < 0.004) {
                    zoomScale = snap
                    targetZoomSnap = null
                } else {
                    zoomScale += diff * 0.24
                    needsFollowUpFrame = true
                }
            }
        }

        // Apply smooth inertia decay after drag release
        if (!isDragging && (abs(velYaw) > 0.0002 || abs(velPitch) > 0.0002)) {
            dragYawOffset += velYaw
            dragPitchOffset = (dragPitchOffset + velPitch).coerceIn(-1.20, 1.20)
            velYaw *= 0.92
            velPitch *= 0.92
            needsFollowUpFrame = true
        }

        val d = resources.displayMetrics.density
        val cx = w * 0.5f
        val cy = h * 0.5f + 2f * d
        val r = (min(w, h) * 0.405f * zoomScale.coerceIn(0.92, 3.2).toFloat())

        // 1) Deep aerospace card backdrop
        bgPaint.shader = LinearGradient(
            0f, 0f, w, h,
            if (isDay) intArrayOf(Color.parseColor("#E0F2FE"), Color.parseColor("#DBEAFE"), Color.parseColor("#ECFDF5"))
            else intArrayOf(Color.parseColor("#02050E"), Color.parseColor("#061327"), Color.parseColor("#0A1D36")),
            floatArrayOf(0f, 0.52f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawRoundRect(0f, 0f, w, h, 20f * d, 20f * d, bgPaint)

        // Subtle inner corner border on card
        rimPaint.strokeWidth = 0.9f * d
        rimPaint.color = if (isDay) Color.argb(120, 14, 165, 233) else Color.argb(68, 56, 189, 248)
        canvas.drawRoundRect(0.6f * d, 0.6f * d, w - 0.6f * d, h - 0.6f * d, 20f * d, 20f * d, rimPaint)

        // 2) Twinkling multi-tint starfield (dark theme)
        if (!isDay) {
            for (st in stars) {
                val tw = 0.30f + 0.70f * ((sin(animPhase * 2.0 * PI + st[3]).toFloat() + 1f) * 0.5f)
                val alpha = (tw * 218).toInt().coerceIn(30, 230)
                starPaint.color = when {
                    st[4] < 0.5f -> Color.argb(alpha, 186, 230, 253) // cool ice-blue
                    st[4] < 1.5f -> Color.argb(alpha, 241, 245, 249) // crisp white
                    else -> Color.argb(alpha, 254, 243, 199)         // soft warm gold
                }
                canvas.drawCircle(st[0] * w, st[1] * h, st[2] * d, starPaint)
            }
        }

        // 3) Outer multi-layer Rayleigh Fresnel atmospheric halo
        haloPaint.shader = RadialGradient(
            cx, cy, r * 1.44f,
            if (isDay) intArrayOf(
                Color.argb(125, 56, 189, 248),
                Color.argb(46, 16, 185, 129),
                Color.argb(0, 56, 189, 248)
            ) else intArrayOf(
                Color.argb(165, 14, 165, 233),
                Color.argb(82, 16, 185, 129),
                Color.argb(30, 56, 189, 248),
                Color.argb(0, 2, 5, 14)
            ),
            if (isDay) floatArrayOf(0.54f, 0.78f, 1f) else floatArrayOf(0.49f, 0.67f, 0.84f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r * 1.44f, haloPaint)

        // Subtle tilted back-half orbital satellite ring
        canvas.save()
        canvas.rotate(-18f, cx, cy)
        orbitRect.set(cx - r * 1.24f, cy - r * 0.34f, cx + r * 1.24f, cy + r * 0.34f)
        orbitRingPaint.strokeWidth = 0.8f * d
        orbitRingPaint.color = if (isDay) Color.argb(56, 14, 165, 233) else Color.argb(52, 125, 211, 252)
        canvas.drawArc(orbitRect, 180f, 180f, false, orbitRingPaint)
        canvas.restore()

        // Center globe on the spherical midpoint between Iran (IR) and connected exit country (+ gentle drift + interactive drag)
        val oVec = latLonToVec(originLat, originLon)
        val dVec = latLonToVec(destLat, destLon)
        val midX = oVec[0] + dVec[0]
        val midY = oVec[1] + dVec[1]
        val midZ = oVec[2] + dVec[2]
        val midLen = sqrt(midX * midX + midY * midY + midZ * midZ)
        val rawMidLon = if (midLen > 1e-4) atan2(midY, midX) else midpointLonRad(originLon, destLon)
        val rawMidLat = if (midLen > 1e-4) atan2(midZ, sqrt(midX * midX + midY * midY)) else ((originLat + destLat) * 0.5) * PI / 180.0
        val idleSway = if (isDragging || abs(velYaw) > 0.001) 0.0 else sin(animPhase * 2.0 * PI) * 0.022
        val centerLonRad = rawMidLon + idleSway + dragYawOffset
        val baseLatRad = rawMidLat.coerceIn(-0.65, 0.92)
        val centerLatRad = (baseLatRad + dragPitchOffset).coerceIn(-1.25, 1.25)

        // 4) Volumetric ocean sphere (deep bathymetric gradient)
        val oceanShader = RadialGradient(
            cx - r * 0.34f, cy - r * 0.36f, r * 1.42f,
            if (isDay) intArrayOf(Color.parseColor("#38BDF8"), Color.parseColor("#0284C7"), Color.parseColor("#0B3B5E"))
            else intArrayOf(Color.parseColor("#102C52"), Color.parseColor("#051428"), Color.parseColor("#01050E")),
            floatArrayOf(0f, 0.56f, 1f),
            Shader.TileMode.CLAMP
        )
        spherePaint.shader = oceanShader
        oceanPaint.shader = oceanShader
        canvas.drawCircle(cx, cy, r, spherePaint)

        // Clip inside sphere for graticule, real countries, crisp double-pass borders, and terminator shading
        canvas.save()
        clipPath.reset()
        clipPath.addCircle(cx, cy, r - 0.6f * d, Path.Direction.CW)
        canvas.clipPath(clipPath)

        // 5) Cartographic graticule (fine nautical hairlines)
        gridPaint.strokeWidth = 0.6f * d
        for (lat in -60..60 step 30) {
            if (lat == 0) {
                gridPaint.pathEffect = DashPathEffect(floatArrayOf(4.5f * d, 3.5f * d), 0f)
                gridPaint.color = if (isDay) Color.argb(82, 255, 255, 255) else Color.argb(58, 56, 189, 248)
            } else {
                gridPaint.pathEffect = null
                gridPaint.color = if (isDay) Color.argb(38, 255, 255, 255) else Color.argb(26, 125, 211, 252)
            }
            drawLatLine(canvas, lat.toDouble(), cx, cy, r, centerLatRad, centerLonRad)
        }
        gridPaint.pathEffect = null
        gridPaint.color = if (isDay) Color.argb(38, 255, 255, 255) else Color.argb(26, 125, 211, 252)
        for (lon in -180..150 step 30) {
            drawLonLine(canvas, lon.toDouble(), cx, cy, r, centerLatRad, centerLonRad)
        }

        // 6) Real Natural Earth country polygons with exact 3D spherical horizon clipping + double-pass razor-sharp borders
        val cosLon = cos(centerLonRad)
        val sinLon = sin(centerLonRad)
        val cosLat = cos(centerLatRad)
        val sinLat = sin(centerLatRad)

        val borderScale = (1f / max(1.0, zoomScale).toFloat().pow05()).coerceIn(0.60f, 1.0f)

        landPaint.shader = LinearGradient(
            cx - r, cy - r, cx + r, cy + r,
            if (isDay) intArrayOf(Color.rgb(236, 248, 242), Color.rgb(209, 236, 229))
            else intArrayOf(Color.rgb(39, 87, 120), Color.rgb(22, 54, 79)),
            floatArrayOf(0f, 1f),
            Shader.TileMode.CLAMP
        )
        // Dark/subtle casing beneath crisp hairline border creates genuine atlas separation
        borderCasingPaint.strokeWidth = 1.65f * d * borderScale
        borderCasingPaint.color = if (isDay) Color.argb(95, 15, 76, 92) else Color.argb(175, 1, 8, 18)

        borderPaint.strokeWidth = 0.76f * d * borderScale
        borderPaint.color = if (isDay) Color.argb(225, 13, 148, 136) else Color.argb(222, 125, 211, 252)

        lakeStrokePaint.strokeWidth = 0.62f * d * borderScale
        lakeStrokePaint.color = if (isDay) Color.argb(185, 13, 148, 136) else Color.argb(165, 56, 189, 248)

        originFillPaint.color = if (isDay) Color.argb(242, 253, 224, 71) else Color.argb(218, 245, 158, 11)
        originBorderPaint.strokeWidth = 1.55f * d * borderScale
        originBorderPaint.color = if (isDay) Color.parseColor("#B45309") else Color.parseColor("#FDE68A")

        destFillPaint.color = if (isDay) Color.argb(242, 52, 211, 153) else Color.argb(220, 16, 185, 129)
        destBorderPaint.strokeWidth = 1.6f * d * borderScale
        destBorderPaint.color = if (isDay) Color.parseColor("#047857") else Color.parseColor("#A7F3D0")

        val highlightedOrigin = ArrayList<CountryShape>(2)
        val highlightedDest = ArrayList<CountryShape>(2)

        // Pass A: Landfills + subtle casing strokes
        for (country in countriesByCode) {
            when (country.code) {
                "IR" -> highlightedOrigin.add(country)
                destCode -> highlightedDest.add(country)
                else -> drawCountryShape(canvas, country, cx, cy, r, cosLon, sinLon, cosLat, sinLat, landPaint, borderCasingPaint)
            }
        }
        // Pass B: Crisp fine top border hairlines
        for (country in countriesByCode) {
            if (country.code != "IR" && country.code != destCode) {
                drawCountryShape(canvas, country, cx, cy, r, cosLon, sinLon, cosLat, sinLat, null, borderPaint)
            }
        }
        // Draw major inland seas & lakes cleanly in bathymetric ocean shader before highlighted borders
        for (lake in lakeShapes) {
            drawCountryShape(canvas, lake, cx, cy, r, cosLon, sinLon, cosLat, sinLat, oceanPaint, lakeStrokePaint)
        }
        // Highlight origin (Iran) and connected destination country cleanly on top
        for (c in highlightedOrigin) {
            drawCountryShape(canvas, c, cx, cy, r, cosLon, sinLon, cosLat, sinLat, originFillPaint, originBorderPaint)
        }
        for (c in highlightedDest) {
            drawCountryShape(canvas, c, cx, cy, r, cosLon, sinLon, cosLat, sinLat, destFillPaint, destBorderPaint)
        }

        // 7) Subtle glass specular sunlight sheen + inner limb atmospheric scatter + shadow terminator
        specPaint.shader = RadialGradient(
            cx - r * 0.36f, cy - r * 0.38f, r * 0.92f,
            if (isDay) intArrayOf(Color.argb(88, 255, 255, 255), Color.argb(0, 255, 255, 255))
            else intArrayOf(Color.argb(56, 125, 211, 252), Color.argb(0, 125, 211, 252)),
            floatArrayOf(0f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, specPaint)

        specPaint.shader = RadialGradient(
            cx + r * 0.42f, cy + r * 0.44f, r * 1.15f,
            if (isDay) intArrayOf(Color.argb(0, 12, 74, 110), Color.argb(68, 12, 74, 110))
            else intArrayOf(Color.argb(0, 2, 6, 18), Color.argb(145, 2, 6, 18)),
            floatArrayOf(0.36f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, specPaint)

        // Inner Fresnel limb scatter band
        innerAtmospherePaint.strokeWidth = 6.5f * d
        innerAtmospherePaint.color = if (isDay) Color.argb(62, 186, 230, 253) else Color.argb(54, 56, 189, 248)
        canvas.drawCircle(cx, cy, r - 2.4f * d, innerAtmospherePaint)

        canvas.restore()

        // 8) Crisp atmospheric limb rim highlight
        rimPaint.strokeWidth = 1.65f * d
        rimPaint.shader = LinearGradient(
            cx - r, cy - r, cx + r, cy + r,
            if (isDay) intArrayOf(Color.argb(225, 255, 255, 255), Color.argb(185, 14, 165, 233), Color.argb(140, 16, 185, 129))
            else intArrayOf(Color.argb(215, 125, 211, 252), Color.argb(150, 16, 185, 129), Color.argb(85, 14, 116, 144)),
            floatArrayOf(0f, 0.5f, 1f),
            Shader.TileMode.CLAMP
        )
        canvas.drawCircle(cx, cy, r, rimPaint)
        rimPaint.shader = null

        // Front half of tilted orbital ring + quiet orbiting satellite node
        canvas.save()
        canvas.rotate(-18f, cx, cy)
        orbitRect.set(cx - r * 1.24f, cy - r * 0.34f, cx + r * 1.24f, cy + r * 0.34f)
        orbitRingPaint.strokeWidth = 0.85f * d
        orbitRingPaint.color = if (isDay) Color.argb(72, 14, 165, 233) else Color.argb(76, 125, 211, 252)
        canvas.drawArc(orbitRect, 0f, 180f, false, orbitRingPaint)
        val satAng = animPhase * 2.0 * PI
        if (sin(satAng) >= 0.0) {
            val sx = cx + (cos(satAng) * r * 1.24f).toFloat()
            val sy = cy + (sin(satAng) * r * 0.34f).toFloat()
            pinPaint.color = if (isDay) Color.argb(95, 14, 165, 233) else Color.argb(120, 56, 189, 248)
            canvas.drawCircle(sx, sy, 4.4f * d, pinPaint)
            pinPaint.color = if (isDay) Color.parseColor("#0284C7") else Color.WHITE
            canvas.drawCircle(sx, sy, 1.8f * d, pinPaint)
        }
        canvas.restore()

        // 9) Animated elevated 3D great-circle SLERP route arc from Iran (IR) to destination
        if (destCode != "IR") {
            val dot = (oVec[0] * dVec[0] + oVec[1] * dVec[1] + oVec[2] * dVec[2]).coerceIn(-1.0, 1.0)
            val omega = acos(dot)
            val sinOmega = sin(omega)
            val maxLift = (0.06 + (omega / PI) * 0.24).coerceIn(0.06, 0.30)

            for (i in 0..ARC_STEPS) {
                val t = i.toDouble() / ARC_STEPS.toDouble()
                val vx: Double
                val vy: Double
                val vz: Double
                if (sinOmega < 1e-4) {
                    vx = oVec[0] * (1.0 - t) + dVec[0] * t
                    vy = oVec[1] * (1.0 - t) + dVec[1] * t
                    vz = oVec[2] * (1.0 - t) + dVec[2] * t
                } else {
                    val a = sin((1.0 - t) * omega) / sinOmega
                    val b = sin(t * omega) / sinOmega
                    vx = a * oVec[0] + b * dVec[0]
                    vy = a * oVec[1] + b * dVec[1]
                    vz = a * oVec[2] + b * dVec[2]
                }
                val lift = 1.0 + sin(t * PI) * maxLift
                val p = projectVec3d(vx * lift, vy * lift, vz * lift, cx, cy, r, centerLatRad, centerLonRad)
                val baseIdx = i * 3
                slerpPts[baseIdx] = p.first
                slerpPts[baseIdx + 1] = p.second
                slerpPts[baseIdx + 2] = if (p.third >= -0.08) 1f else 0f
            }

            // Full subtle route baseline
            arcPath.reset()
            var started = false
            for (i in 0..ARC_STEPS) {
                val bi = i * 3
                val px = slerpPts[bi]
                val py = slerpPts[bi + 1]
                val front = slerpPts[bi + 2] > 0.5f
                if (front) {
                    if (!started) {
                        arcPath.moveTo(px, py)
                        started = true
                    } else {
                        arcPath.lineTo(px, py)
                    }
                } else {
                    started = false
                }
            }
            arcBasePaint.strokeWidth = 3.2f * d
            arcBasePaint.pathEffect = null
            arcBasePaint.color = if (isDay) Color.argb(55, 79, 70, 229) else Color.argb(72, 56, 189, 248)
            canvas.drawPath(arcPath, arcBasePaint)

            arcBasePaint.strokeWidth = 1.5f * d
            arcBasePaint.pathEffect = DashPathEffect(floatArrayOf(5f * d, 4f * d), -animPhase * 36f * d)
            arcBasePaint.color = if (isDay) Color.argb(175, 245, 158, 11) else Color.argb(190, 252, 211, 77)
            canvas.drawPath(arcPath, arcBasePaint)
            arcBasePaint.pathEffect = null

            // Animated glowing comet traveling IR -> destination
            val cometIdx = animPhase * ARC_STEPS.toFloat()
            val tailLen = 14f
            arcGlowPaint.pathEffect = null
            for (i in 0 until ARC_STEPS) {
                val bi1 = i * 3
                val bi2 = (i + 1) * 3
                if (slerpPts[bi1 + 2] < 0.5f || slerpPts[bi2 + 2] < 0.5f) continue
                var distBehind = cometIdx - i.toFloat()
                if (distBehind < 0f) distBehind += ARC_STEPS.toFloat()
                if (distBehind in 0f..tailLen) {
                    val strength = (1f - distBehind / tailLen).coerceIn(0f, 1f)
                    arcGlowPaint.strokeWidth = (1.6f + strength * 2.8f) * d
                    arcGlowPaint.color = if (isDay) {
                        Color.argb((strength * 235).toInt(), 16, 185, 129)
                    } else {
                        Color.argb((strength * 245).toInt(), 110, 231, 183)
                    }
                    canvas.drawLine(slerpPts[bi1], slerpPts[bi1 + 1], slerpPts[bi2], slerpPts[bi2 + 1], arcGlowPaint)
                }
            }
            val headStep = cometIdx.toInt().coerceIn(0, ARC_STEPS)
            val hIdx = headStep * 3
            if (slerpPts[hIdx + 2] > 0.5f) {
                pinPaint.color = Color.argb(145, 110, 231, 183)
                canvas.drawCircle(slerpPts[hIdx], slerpPts[hIdx + 1], 5.6f * d, pinPaint)
                pinPaint.color = Color.WHITE
                canvas.drawCircle(slerpPts[hIdx], slerpPts[hIdx + 1], 2.5f * d, pinPaint)
            }
        }

        // 10) Origin (IR) amber pin and connected destination emerald radar pin
        val pOrigin = projectFront(originLat, originLon, cx, cy, r, centerLatRad, centerLonRad)
        val originVisible = project3d(originLat, originLon, cx, cy, r, centerLatRad, centerLonRad).third >= -0.05
        val pDest = projectFront(destLat, destLon, cx, cy, r, centerLatRad, centerLonRad)
        val destVisible = project3d(destLat, destLon, cx, cy, r, centerLatRad, centerLonRad).third >= -0.05
        if (destCode != "IR") {
            drawPin(canvas, pOrigin.first, pOrigin.second, "IR", Color.parseColor("#F59E0B"), (animPhase + 0.35f) % 1f, d, originVisible)
        }
        drawPin(canvas, pDest.first, pDest.second, destCode, Color.parseColor("#10B981"), animPhase, d, destVisible)

        // 11) Subtle drag & zoom hint in corner
        metaTextPaint.textSize = 8.6f * d
        metaTextPaint.textAlign = Paint.Align.RIGHT
        metaTextPaint.color = if (isDay) Color.argb(155, 30, 64, 100) else Color.argb(135, 148, 163, 184)
        canvas.drawText("دو انگشت زوم و برگشت · دو ضربه بازنشانی ⟳", w - 12f * d, h - 13f * d, metaTextPaint)

        if (needsFollowUpFrame && animator == null) {
            postInvalidateOnAnimation()
        }
    }

    private fun ensureClipCap(n: Int) {
        if (clipX.size < n) {
            val next = max(n, clipX.size * 2)
            clipX = FloatArray(next)
            clipY = FloatArray(next)
            clipZ = FloatArray(next)
        }
    }

    private fun ensurePolyCap(n: Int) {
        if (polyX.size < n) {
            val next = max(n, polyX.size * 2)
            polyX = polyX.copyOf(next)
            polyY = polyY.copyOf(next)
            polyOnHorizon = polyOnHorizon.copyOf(next)
        }
    }

    private fun emitPolyVertex(sx: Float, sy: Float, onHorizon: Boolean) {
        ensurePolyCap(polyCount + 1)
        polyX[polyCount] = sx
        polyY[polyCount] = sy
        polyOnHorizon[polyCount] = onHorizon
        polyCount++
    }

    private fun emitHorizonArc(x1: Float, y1: Float, x2: Float, y2: Float, cx: Float, cy: Float, r: Float) {
        val a1 = atan2((y1 - cy).toDouble(), (x1 - cx).toDouble())
        val a2 = atan2((y2 - cy).toDouble(), (x2 - cx).toDouble())
        var delta = a2 - a1
        while (delta > PI) delta -= 2.0 * PI
        while (delta < -PI) delta += 2.0 * PI
        val steps = (kotlin.math.abs(delta) / 0.14).toInt().coerceIn(0, 24)
        for (s in 1..steps) {
            val a = a1 + delta * (s.toDouble() / (steps + 1).toDouble())
            emitPolyVertex(cx + (cos(a) * r).toFloat(), cy + (sin(a) * r).toFloat(), true)
        }
    }

    private fun Float.pow05(): Float = sqrt(this.toDouble()).toFloat()

    private fun drawCountryShape(
        canvas: Canvas,
        country: CountryShape,
        cx: Float,
        cy: Float,
        r: Float,
        cosLon: Double,
        sinLon: Double,
        cosLat: Double,
        sinLat: Double,
        fillPaint: Paint?,
        strokePaint: Paint
    ) {
        val cLonF = cosLon.toFloat()
        val sLonF = sinLon.toFloat()
        val cLatF = cosLat.toFloat()
        val sLatF = sinLat.toFloat()

        for (ring in country.ringsVec) {
            val n = ring.size / 3
            if (n < 3) continue
            ensureClipCap(n)

            var anyFront = false
            var anyBack = false
            for (i in 0 until n) {
                val base = i * 3
                val vx = ring[base]
                val vy = ring[base + 1]
                val vz = ring[base + 2]
                // Rotate unit-sphere vector into camera space (x=right, y=up, z=toward viewer)
                val rx = vx * cLonF + vy * sLonF
                val ry = -vx * sLonF + vy * cLonF
                val x = ry
                val y = cLatF * vz - sLatF * rx
                val z = sLatF * vz + cLatF * rx
                clipX[i] = x
                clipY[i] = y
                clipZ[i] = z
                if (z >= 0f) anyFront = true else anyBack = true
            }
            if (!anyFront) continue

            // Fast path: entire polygon is strictly on the visible front hemisphere!
            if (!anyBack) {
                reusablePath.reset()
                for (i in 0 until n) {
                    val sx = cx + clipX[i] * r
                    val sy = cy - clipY[i] * r
                    if (i == 0) reusablePath.moveTo(sx, sy) else reusablePath.lineTo(sx, sy)
                }
                reusablePath.close()
                if (fillPaint != null) canvas.drawPath(reusablePath, fillPaint)
                canvas.drawPath(reusablePath, strokePaint)
                continue
            }

            // Exact Sutherland–Hodgman clipping against camera horizon plane z >= 0.0
            polyCount = 0
            borderPath.reset()
            var borderStarted = false
            var lastExitX = 0f
            var lastExitY = 0f
            var hasExit = false
            var firstEnterX = 0f
            var firstEnterY = 0f
            var firstWasOutside = clipZ[0] < 0f

            for (i in 0 until n) {
                val j = (i + 1) % n
                val ax = clipX[i]
                val ay = clipY[i]
                val az = clipZ[i]
                val bx = clipX[j]
                val by = clipY[j]
                val bz = clipZ[j]
                val aIn = az >= 0f
                val bIn = bz >= 0f

                if (aIn && bIn) {
                    val sx1 = cx + ax * r
                    val sy1 = cy - ay * r
                    val sx2 = cx + bx * r
                    val sy2 = cy - by * r
                    if (i == 0) emitPolyVertex(sx1, sy1, false)
                    emitPolyVertex(sx2, sy2, false)
                    if (!borderStarted) {
                        borderPath.moveTo(sx1, sy1)
                        borderStarted = true
                    }
                    borderPath.lineTo(sx2, sy2)
                } else if (aIn && !bIn) {
                    val t = az / (az - bz)
                    var ix = ax + t * (bx - ax)
                    var iy = ay + t * (by - ay)
                    val len = sqrt((ix * ix + iy * iy).toDouble()).toFloat().coerceAtLeast(0.0001f)
                    ix /= len
                    iy /= len
                    val sx1 = cx + ax * r
                    val sy1 = cy - ay * r
                    val ex = cx + ix * r
                    val ey = cy - iy * r
                    if (i == 0) emitPolyVertex(sx1, sy1, false)
                    emitPolyVertex(ex, ey, true)
                    lastExitX = ex
                    lastExitY = ey
                    hasExit = true
                    if (!borderStarted) {
                        borderPath.moveTo(sx1, sy1)
                    }
                    borderPath.lineTo(ex, ey)
                    borderStarted = false
                } else if (!aIn && bIn) {
                    val t = az / (az - bz)
                    var ix = ax + t * (bx - ax)
                    var iy = ay + t * (by - ay)
                    val len = sqrt((ix * ix + iy * iy).toDouble()).toFloat().coerceAtLeast(0.0001f)
                    ix /= len
                    iy /= len
                    val ex = cx + ix * r
                    val ey = cy - iy * r
                    val sx2 = cx + bx * r
                    val sy2 = cy - by * r
                    if (hasExit) {
                        emitHorizonArc(lastExitX, lastExitY, ex, ey, cx, cy, r)
                        hasExit = false
                    } else if (firstWasOutside && polyCount == 0) {
                        firstEnterX = ex
                        firstEnterY = ey
                    }
                    emitPolyVertex(ex, ey, true)
                    emitPolyVertex(sx2, sy2, false)
                    borderPath.moveTo(ex, ey)
                    borderPath.lineTo(sx2, sy2)
                    borderStarted = true
                }
            }
            if (hasExit && firstWasOutside) {
                emitHorizonArc(lastExitX, lastExitY, firstEnterX, firstEnterY, cx, cy, r)
            }
            if (polyCount >= 3) {
                reusablePath.reset()
                reusablePath.moveTo(polyX[0], polyY[0])
                for (k in 1 until polyCount) {
                    reusablePath.lineTo(polyX[k], polyY[k])
                }
                reusablePath.close()
                if (fillPaint != null) canvas.drawPath(reusablePath, fillPaint)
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

    private class CountryShape(val code: String, val ringsVec: List<FloatArray>)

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
                        val ringsVec = mutableListOf<FloatArray>()
                        for (j in 0 until polys.length()) {
                            val ringArr = polys.optJSONArray(j) ?: continue
                            val vertCount = ringArr.length() / 2
                            if (vertCount < 3) continue
                            val vecs = FloatArray(vertCount * 3)
                            for (k in 0 until vertCount) {
                                val latRad = ringArr.optDouble(k * 2, 0.0) * PI / 180.0
                                val lonRad = ringArr.optDouble(k * 2 + 1, 0.0) * PI / 180.0
                                val cosLa = cos(latRad)
                                val base = k * 3
                                vecs[base] = (cosLa * cos(lonRad)).toFloat()
                                vecs[base + 1] = (cosLa * sin(lonRad)).toFloat()
                                vecs[base + 2] = sin(latRad).toFloat()
                            }
                            ringsVec.add(vecs)
                        }
                        if (ringsVec.isNotEmpty()) {
                            parsed.add(CountryShape(code, ringsVec))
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
