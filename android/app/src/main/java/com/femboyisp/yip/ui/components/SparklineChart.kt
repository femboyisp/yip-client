package com.femboyisp.yip.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.femboyisp.yip.ui.theme.CardBorder
import com.femboyisp.yip.ui.theme.ConnectedGreen
import com.femboyisp.yip.ui.theme.NeonOrange
import com.femboyisp.yip.ui.theme.OledBlack

@Composable
fun SparklineChart(
    dataPoints: List<Float>,
    lineColor: Color,
    modifier: Modifier = Modifier,
    gradientFillColors: List<Color> = listOf(lineColor.copy(alpha = 0.35f), Color.Transparent),
    strokeWidth: Dp = 2.dp,
    minValue: Float? = null,
    maxValue: Float? = null,
    showGrid: Boolean = true,
    gridLines: Int = 3,
    gridColor: Color = CardBorder
) {
    Canvas(
        modifier = modifier.background(OledBlack)
    ) {
        if (dataPoints.isEmpty()) return@Canvas

        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas

        // Draw horizontal grid lines
        if (showGrid && gridLines > 0) {
            for (i in 1..gridLines) {
                val y = h * (i.toFloat() / (gridLines + 1))
                drawLine(
                    color = gridColor,
                    start = Offset(0f, y),
                    end = Offset(w, y),
                    strokeWidth = 1f
                )
            }
        }

        val rawMin = minValue ?: (dataPoints.minOrNull() ?: 0f)
        val rawMax = maxValue ?: (dataPoints.maxOrNull() ?: 1f)
        val min = rawMin.coerceAtMost(rawMax)
        val max = rawMax.coerceAtLeast(min + 0.001f)
        val range = (max - min).coerceAtLeast(0.001f)
        val effMin = min - range * 0.08f
        val effMax = max + range * 0.08f
        val effRange = effMax - effMin

        val points = dataPoints.mapIndexed { index, value ->
            val x = if (dataPoints.size > 1) {
                index.toFloat() / (dataPoints.size - 1) * w
            } else {
                w / 2f
            }
            val normY = (value - effMin) / effRange
            val y = h - (normY.coerceIn(0f, 1f) * h)
            Offset(x, y)
        }

        val (linePath, fillPath) = buildSmoothPaths(points, h, w)

        // Gradient fill
        drawPath(
            path = fillPath,
            brush = Brush.verticalGradient(
                colors = gradientFillColors,
                startY = 0f,
                endY = h
            )
        )

        // Stroke line
        drawPath(
            path = linePath,
            color = lineColor,
            style = Stroke(
                width = strokeWidth.toPx(),
                cap = StrokeCap.Round,
                join = StrokeJoin.Round
            )
        )
    }
}

@Composable
fun DualSparklineChart(
    series1: List<Float>,
    series2: List<Float>,
    color1: Color = ConnectedGreen,
    color2: Color = NeonOrange,
    modifier: Modifier = Modifier,
    gradientAlpha: Float = 0.25f,
    strokeWidth: Dp = 2.dp,
    showGrid: Boolean = true,
    gridLines: Int = 3,
    gridColor: Color = CardBorder
) {
    Canvas(
        modifier = modifier.background(OledBlack)
    ) {
        if (series1.isEmpty() && series2.isEmpty()) return@Canvas

        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f) return@Canvas

        // Draw horizontal grid lines
        if (showGrid && gridLines > 0) {
            for (i in 1..gridLines) {
                val y = h * (i.toFloat() / (gridLines + 1))
                drawLine(
                    color = gridColor,
                    start = Offset(0f, y),
                    end = Offset(w, y),
                    strokeWidth = 1f
                )
            }
        }

        val allPoints = series1 + series2
        val rawMin = allPoints.minOrNull() ?: 0f
        val rawMax = allPoints.maxOrNull() ?: 1f
        val min = rawMin.coerceAtMost(rawMax)
        val max = rawMax.coerceAtLeast(min + 0.001f)
        val range = (max - min).coerceAtLeast(0.001f)
        val effMin = (min - range * 0.08f).coerceAtLeast(0f)
        val effMax = max + range * 0.08f
        val effRange = (effMax - effMin).coerceAtLeast(0.001f)

        fun mapOffsets(series: List<Float>): List<Offset> {
            return series.mapIndexed { index, value ->
                val x = if (series.size > 1) {
                    index.toFloat() / (series.size - 1) * w
                } else {
                    w / 2f
                }
                val normY = (value - effMin) / effRange
                val y = h - (normY.coerceIn(0f, 1f) * h)
                Offset(x, y)
            }
        }

        // Draw Series 1
        if (series1.isNotEmpty()) {
            val points1 = mapOffsets(series1)
            val (line1, fill1) = buildSmoothPaths(points1, h, w)
            drawPath(
                path = fill1,
                brush = Brush.verticalGradient(
                    colors = listOf(color1.copy(alpha = gradientAlpha), Color.Transparent),
                    startY = 0f,
                    endY = h
                )
            )
            drawPath(
                path = line1,
                color = color1,
                style = Stroke(
                    width = strokeWidth.toPx(),
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round
                )
            )
        }

        // Draw Series 2
        if (series2.isNotEmpty()) {
            val points2 = mapOffsets(series2)
            val (line2, fill2) = buildSmoothPaths(points2, h, w)
            drawPath(
                path = fill2,
                brush = Brush.verticalGradient(
                    colors = listOf(color2.copy(alpha = gradientAlpha), Color.Transparent),
                    startY = 0f,
                    endY = h
                )
            )
            drawPath(
                path = line2,
                color = color2,
                style = Stroke(
                    width = strokeWidth.toPx(),
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round
                )
            )
        }
    }
}

private fun buildSmoothPaths(
    points: List<Offset>,
    canvasHeight: Float,
    canvasWidth: Float
): Pair<Path, Path> {
    val linePath = Path()
    val fillPath = Path()

    if (points.isEmpty()) {
        return Pair(linePath, fillPath)
    }

    if (points.size == 1) {
        val y = points[0].y
        linePath.moveTo(0f, y)
        linePath.lineTo(canvasWidth, y)

        fillPath.moveTo(0f, canvasHeight)
        fillPath.lineTo(0f, y)
        fillPath.lineTo(canvasWidth, y)
        fillPath.lineTo(canvasWidth, canvasHeight)
        fillPath.close()
        return Pair(linePath, fillPath)
    }

    linePath.moveTo(points[0].x, points[0].y)
    fillPath.moveTo(points[0].x, canvasHeight)
    fillPath.lineTo(points[0].x, points[0].y)

    if (points.size == 2) {
        linePath.lineTo(points[1].x, points[1].y)
        fillPath.lineTo(points[1].x, points[1].y)
    } else {
        for (i in 0 until points.size - 1) {
            val current = points[i]
            val next = points[i + 1]
            val midX = (current.x + next.x) / 2f
            val midY = (current.y + next.y) / 2f

            if (i == 0) {
                linePath.lineTo(midX, midY)
                fillPath.lineTo(midX, midY)
            } else {
                linePath.quadraticTo(current.x, current.y, midX, midY)
                fillPath.quadraticTo(current.x, current.y, midX, midY)
            }
        }
        val last = points.last()
        linePath.lineTo(last.x, last.y)
        fillPath.lineTo(last.x, last.y)
    }

    fillPath.lineTo(points.last().x, canvasHeight)
    fillPath.close()

    return Pair(linePath, fillPath)
}
