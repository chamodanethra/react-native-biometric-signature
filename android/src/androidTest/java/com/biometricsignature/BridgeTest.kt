@file:Suppress("DEPRECATION")

package com.biometricsignature

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.facebook.react.bridge.BridgeReactContext
import com.facebook.react.bridge.JavaOnlyArray
import com.facebook.react.bridge.JavaOnlyMap
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.PromiseImpl
import com.facebook.react.bridge.ReadableArray
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.soloader.OpenSourceMergedSoMapping
import com.facebook.soloader.SoLoader
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises the generated spec with RN's real native result maps, arrays and promises. */
@RunWith(AndroidJUnit4::class)
class BridgeTest {
    private fun request(invoke: (Promise) -> Unit): Any? {
        val reply = ArrayBlockingQueue<Result<Any?>>(1)
        invoke(PromiseImpl(
            { args -> reply.add(Result.success(args.single())) },
            { args -> reply.add(Result.failure(AssertionError(args.contentToString()))) }
        ))
        return checkNotNull(reply.poll(30, TimeUnit.SECONDS)) { "Promise did not settle" }.getOrThrow()
    }

    private fun bytes(result: ReadableMap, field: String): ByteArray {
        val values = checkNotNull(result.getArray(field))
        return ByteArray(values.size()) { index ->
            val value = values.getInt(index)
            assertTrue(value in 0..255)
            value.toByte()
        }
    }

    @Test
    fun createsListsSignsAndDeletesThroughCodegen() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        SoLoader.init(context, OpenSourceMergedSoMapping)
        // This context lets the test attach a real activity without a JS runtime.
        val react = BridgeReactContext(context)
        val module: NativeBiometricSignatureSpec = BiometricSignatureModule(react)
        val alias = "bridge-🔐-" + UUID.randomUUID()
        ActivityScenario.launch(BiometricTestActivity::class.java).use { scenario ->
            scenario.onActivity { react.onHostResume(it) }
            try {
                val config = JavaOnlyMap.of(
                    "keyTypes", JavaOnlyArray.of("ecdsaP256"),
                    "requireAuthentication", false,
                    "failIfExists", true
                )
                val created = request { module.createKeys(alias, config, "base64", null, it) } as ReadableMap
                assertEquals("success", created.getString("code"))
                assertEquals("ecdsaP256", created.getString("keyType"))
                val aliases = request(module::listKeyAliases) as ReadableArray
                assertTrue(aliases.toArrayList().contains(alias))
                val info = request { module.getKeyInfo(alias, true, "base64", it) } as ReadableMap
                assertTrue(info.getBoolean("isValid"))
                assertFalse(info.getBoolean("requiresAuthentication"))
                val signed = request {
                    module.createSignatureFromBytes(
                        JavaOnlyArray.of(255, 0, 128), alias, null, "raw", "base64", null, it
                    )
                } as ReadableMap
                assertEquals("success", signed.getString("code"))
                val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(bytes(created, "publicKeyBytes")))
                assertTrue(Signature.getInstance("SHA256withECDSA").run {
                    initVerify(key)
                    update(byteArrayOf(-1, 0, -128))
                    verify(bytes(signed, "signatureBytes"))
                })
            } finally {
                try {
                    assertEquals(true, request { module.deleteKeys(alias, it) })
                } finally {
                    module.invalidate()
                    scenario.onActivity { react.onHostDestroy() }
                }
            }
        }
    }
}
