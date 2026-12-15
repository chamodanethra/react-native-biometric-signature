package com.biometricsignature

import com.google.gson.JsonParser
import java.io.File
import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class KeyDescriptionTest {
    private val api23 = 23
    private val api27 = 27
    private val api28 = 28
    private val api30 = 30
    private val api31 = 31

    private fun level(
        sdkInt: Int,
        platformLevel: Int? = null,
        insideSecureHardware: Boolean = true,
        deviceHasStrongBox: Boolean = false
    ) = keySecurityLevelFor(sdkInt, platformLevel, insideSecureHardware, deviceHasStrongBox)

    @Test
    fun `API 31+ reports the keystore's own security level`() {
        assertEquals(KeySecurityLevel.STRONG_BOX, level(api31, KeyProperties.SECURITY_LEVEL_STRONGBOX))
        assertEquals(
            KeySecurityLevel.TRUSTED_ENVIRONMENT,
            level(api31, KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, deviceHasStrongBox = true)
        )
        assertEquals(KeySecurityLevel.SOFTWARE, level(api31, KeyProperties.SECURITY_LEVEL_SOFTWARE))
        assertEquals(KeySecurityLevel.SECURE_HARDWARE, level(api31, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE))
    }

    @Test
    fun `API 31+ reports null for an unknown or missing level`() {
        assertNull(level(api31, KeyProperties.SECURITY_LEVEL_UNKNOWN))
        assertNull(level(api31, null))
    }

    @Test
    fun `before API 31 a key outside secure hardware is software`() {
        assertEquals(KeySecurityLevel.SOFTWARE, level(api30, insideSecureHardware = false, deviceHasStrongBox = true))
        assertEquals(KeySecurityLevel.SOFTWARE, level(api23, insideSecureHardware = false))
    }

    @Test
    fun `API 28 to 30 can't tell StrongBox from the TEE on StrongBox devices`() {
        assertEquals(KeySecurityLevel.SECURE_HARDWARE, level(api28, deviceHasStrongBox = true))
        assertEquals(KeySecurityLevel.SECURE_HARDWARE, level(api30, deviceHasStrongBox = true))
    }

    @Test
    fun `secure hardware without StrongBox is the TEE`() {
        assertEquals(KeySecurityLevel.TRUSTED_ENVIRONMENT, level(api30))
        assertEquals(KeySecurityLevel.TRUSTED_ENVIRONMENT, level(api23))
        // StrongBox needs API 28, so the feature flag can't matter before it.
        assertEquals(KeySecurityLevel.TRUSTED_ENVIRONMENT, level(api27, deviceHasStrongBox = true))
    }

    @Test
    fun `a key without user authentication has no enrollment or credential policy`() {
        val description = keyPolicyFor(
            KeySecurityLevel.TRUSTED_ENVIRONMENT,
            userAuthenticationRequired = false,
            invalidatedByBiometricEnrollment = true,
            userAuthenticationType = KeyProperties.AUTH_DEVICE_CREDENTIAL
        )
        assertEquals(KeyDescription(KeySecurityLevel.TRUSTED_ENVIRONMENT, false, null, null), description)
    }

    @Test
    fun `the auth type decides whether device credentials unlock the key`() {
        val biometricOnly = keyPolicyFor(
            null, true, false, KeyProperties.AUTH_BIOMETRIC_STRONG
        )
        assertEquals(KeyDescription(null, true, false, false), biometricOnly)

        val withCredential = keyPolicyFor(
            null, true, true,
            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
        )
        assertEquals(KeyDescription(null, true, false, true), withCredential)
    }

    @Test
    fun `before API 30 device credentials never unlock the key`() {
        assertEquals(false, keyPolicyFor(null, true, true, null).allowsDeviceCredentials)
    }

    @Test
    fun `API 23 auth-bound keys are always invalidated by enrollment`() {
        assertEquals(true, keyPolicyFor(null, true, null, null).invalidatedByBiometricEnrollment)
    }

    @Test
    fun `aliases list the default key first and skip keys the plugin doesn't sign with`() {
        val aliases = userAliasesFrom(
            listOf(
                "biometric_key_payment",
                "biometric_master_key_payment",
                "biometric_master_key",
                "some_other_library_key",
                "biometric_key",
                "biometric_key_auth"
            )
        )
        assertEquals(listOf(null, "auth", "payment"), aliases)
    }

    @Test
    fun `aliases without a default key contain no null`() {
        assertEquals(listOf("a"), userAliasesFrom(listOf("biometric_key_a")))
        assertEquals(emptyList<String?>(), userAliasesFrom(emptyList()))
    }

    @Test
    fun `Flutter upgrade fixtures select the same Android Keystore entries`() {
        val cases = JsonParser.parseString(File("../fixtures/upgrade.json").readText()).asJsonArray
        assertEquals(true, cases.size() > 0)
        for (entry in cases) {
            val fields = entry.asJsonObject
            val alias = fields["alias"].takeUnless { it.isJsonNull }?.asString
            assertEquals(fields["android"].asString, Constants.biometricKeyAlias(alias))
        }
    }

    @Test
    fun `new aliases are checked in UTF-8 bytes and null stays distinct from empty`() {
        assertEquals(true, validNewAlias(null))
        assertEquals(false, validNewAlias(""))
        assertEquals(false, validNewAlias("key\u0000suffix"))
        assertEquals(true, validNewAlias("é".repeat(64)))
        assertEquals(false, validNewAlias("é".repeat(64) + "a"))
        assertEquals("biometric_key", Constants.biometricKeyAlias(null))
        assertEquals("biometric_key_", Constants.biometricKeyAlias(""))
        assertEquals("biometric_key_biometric_key_alice", Constants.biometricKeyAlias("biometric_key_alice"))
    }

    @Test
    fun `RN 2 decryption companions are distinguished by both name and key purpose`() {
        val decrypt = KeyProperties.PURPOSE_DECRYPT
        val sign = KeyProperties.PURPOSE_SIGN
        val rsa = "biometric_key_auth.decrypt"
        val ec = "biometric_key_auth.hybrid_ec.wrap"
        assertEquals(true, isCompanion(rsa, "RSA", decrypt or KeyProperties.PURPOSE_ENCRYPT))
        assertEquals(true, isCompanion(ec, "AES", 0))
        assertEquals(false, isCompanion(rsa, "RSA", sign))
        assertEquals(false, isCompanion(rsa, "RSA", sign or decrypt))
        assertEquals(false, isCompanion(ec, "EC", sign))
        assertEquals(false, isCompanion("biometric_key_auth", "RSA", decrypt))
    }
}
