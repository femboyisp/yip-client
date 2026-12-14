package com.femboyisp.yip.security

import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeystoreStatusTest {
    @Test
    fun securityLevelMapsToEnclave() {
        assertEquals(SecurityEnclaveType.STRONGBOX, classifyKeySecurity(KeyProperties.SECURITY_LEVEL_STRONGBOX, null))
        assertEquals(SecurityEnclaveType.TEE, classifyKeySecurity(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, null))
        assertEquals(SecurityEnclaveType.SOFTWARE, classifyKeySecurity(KeyProperties.SECURITY_LEVEL_SOFTWARE, null))
        assertEquals(SecurityEnclaveType.UNKNOWN, classifyKeySecurity(KeyProperties.SECURITY_LEVEL_UNKNOWN, null))
        assertEquals(
            SecurityEnclaveType.TEE_UNKNOWN_LEVEL,
            classifyKeySecurity(KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE, null)
        )
        assertEquals(
            "Secure hardware (level unknown)",
            keystoreStatusFor(SecurityEnclaveType.TEE_UNKNOWN_LEVEL, "k").securityLevel
        )
        assertTrue(keystoreStatusFor(SecurityEnclaveType.TEE_UNKNOWN_LEVEL, "k").isHardwareBacked)
    }

    @Test
    fun olderApisUseInsideSecureHardware() {
        assertEquals(SecurityEnclaveType.TEE, classifyKeySecurity(null, true))
        assertEquals(SecurityEnclaveType.SOFTWARE, classifyKeySecurity(null, false))
        assertEquals(SecurityEnclaveType.UNKNOWN, classifyKeySecurity(null, null))
    }

    @Test
    fun onlySecureHardwareIsReportedAsHardwareBacked() {
        assertTrue(keystoreStatusFor(SecurityEnclaveType.STRONGBOX, "k").isHardwareBacked)
        assertTrue(keystoreStatusFor(SecurityEnclaveType.TEE, "k").isHardwareBacked)
        assertFalse(keystoreStatusFor(SecurityEnclaveType.SOFTWARE, "k").isHardwareBacked)
        assertFalse(keystoreStatusFor(SecurityEnclaveType.UNKNOWN, "k").isHardwareBacked)
        assertEquals("AES-256-GCM", keystoreStatusFor(SecurityEnclaveType.TEE, "k").algorithm)
    }
}
