package com.femboyisp.yip.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LatencyStatsTest {

    @Test
    fun noMeasuredReadingsMeansNoFigures() {
        // Readings of 0 are "not measured yet": no 0.0 ms, no made-up jitter.
        val stats = latencyStats(listOf(0f, 0f, 0f))
        assertNull(stats.min)
        assertNull(stats.avg)
        assertNull(stats.max)
        assertNull(stats.jitter)
    }

    @Test
    fun onlyMeasuredReadingsCount() {
        val stats = latencyStats(listOf(0f, 10f, 0f, 20f))
        assertEquals(10f, stats.min!!, 0.001f)
        assertEquals(15f, stats.avg!!, 0.001f)
        assertEquals(20f, stats.max!!, 0.001f)
        assertEquals(10f, stats.jitter!!, 0.001f)
        // One reading: no jitter.
        assertNull(latencyStats(listOf(12f)).jitter)
    }
}
