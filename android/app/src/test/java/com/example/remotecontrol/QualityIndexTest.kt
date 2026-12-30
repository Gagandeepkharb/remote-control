package com.example.remotecontrol

import org.junit.Assert.assertEquals
import org.junit.Test

class QualityIndexTest {
    @Test
    fun storedIndexWithinRangeIsKept() {
        assertEquals(0, PairingStore.sanitizeQualityIndex(0, 3))
        assertEquals(1, PairingStore.sanitizeQualityIndex(1, 3))
        assertEquals(2, PairingStore.sanitizeQualityIndex(2, 3))
    }

    @Test
    fun storedIndexOutOfRangeIsClamped() {
        assertEquals(0, PairingStore.sanitizeQualityIndex(-1, 3))
        assertEquals(2, PairingStore.sanitizeQualityIndex(99, 3))
    }
}
