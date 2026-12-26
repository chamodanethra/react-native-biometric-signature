package com.biometricsignature

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ErrorMapperTest {
    private fun map(code: Int, button: NegativeButton) =
        ErrorMapper.mapToBiometricError(PromptException(button.text, code, button))

    @Test
    fun `back still cancels while a fallback is offered`() {
        assertEquals(BiometricError.USER_CANCELED, map(10, NegativeButton(null, "Other", false)))
    }

    @Test
    fun `default and custom Cancel buttons cancel`() {
        val default = NegativeButton(null, null, false)

        assertEquals("Cancel", default.text)
        assertEquals(BiometricError.USER_CANCELED, map(13, default))
        assertEquals(BiometricError.USER_CANCELED, map(13, NegativeButton("Other", null, false)))
    }

    @Test
    fun `the fallback depends on the option used, even when the labels match`() {
        val button = NegativeButton("Cancel", "Cancel", false)

        assertTrue(button.isFallback)
        assertEquals(BiometricError.USER_FALLBACK, map(13, button))
        assertEquals("Fallback button pressed", ErrorMapper.safeErrorMessage(PromptException("", 13, button)))
        assertEquals("Other", NegativeButton("Close", "Other", false).text)
    }

    @Test
    fun `a blank or ignored fallback keeps the Cancel button`() {
        for (button in listOf(NegativeButton("Close", " ", false), NegativeButton("Close", "Other", true))) {
            assertFalse(button.isFallback)
            assertEquals("Close", button.text)
            assertEquals(BiometricError.USER_CANCELED, map(13, button))
        }
    }

    @Test
    fun `a blank Cancel label uses the default`() {
        for (label in listOf("", "  ")) {
            val button = NegativeButton(label, null, false)

            assertEquals("Cancel", button.text)
            assertEquals(BiometricError.USER_CANCELED, map(13, button))
        }
    }

    @Test
    fun `system cancellation is distinct from insufficient storage`() {
        val button = NegativeButton(null, "Other", false)

        assertEquals(BiometricError.SYSTEM_CANCELED, map(5, button))
        assertEquals(BiometricError.UNKNOWN, map(4, button))
    }

    // The same condition the check before the prompt reports as
    // BIOMETRIC_ERROR_HW_UNAVAILABLE.
    @Test
    fun `a sensor that fails while the prompt is open is not available`() {
        val error = PromptException("Hardware not available", 1, NegativeButton(null, null, false))

        assertEquals(BiometricError.NOT_AVAILABLE, ErrorMapper.mapToBiometricError(error))
        assertEquals("Biometric authentication is not available", ErrorMapper.safeErrorMessage(error))
    }

    @Test
    fun `a blank prompt message uses the default`() {
        for (message in listOf(null, "", " \n")) {
            assertEquals("Authenticate", promptTitle(message))
            assertEquals("Create a key", promptTitle(message, default = "Create a key"))
        }
        assertEquals("Approve", promptTitle("Approve", default = "Create a key"))
    }
}
