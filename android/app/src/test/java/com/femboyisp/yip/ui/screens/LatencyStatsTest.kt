package com.femboyisp.yip.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LatencyStatsTest {

    @Test
    fun noReadingsMeansNoFigures() {
        // Nothing measured: no 0.0 ms figures.
        val stats = latencyStats(emptyList())
        assertNull(stats.min)
        assertNull(stats.avg)
        assertNull(stats.max)
    }

    @Test
    fun aReadingBelowOneMillisecondCounts() {
        // The history holds measured readings only; 0 is one below 1 ms.
        val stats = latencyStats(listOf(0f, 10f, 20f))
        assertEquals(0f, stats.min!!, 0.001f)
        assertEquals(10f, stats.avg!!, 0.001f)
        assertEquals(20f, stats.max!!, 0.001f)
    }
}
