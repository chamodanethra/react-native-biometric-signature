package com.biometricsignature

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.fragment.app.FragmentActivity
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

class BiometricTestActivity : FragmentActivity()

@RunWith(AndroidJUnit4::class)
class BiometricEngineTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val alias = "test-" + UUID.randomUUID()
    private val payload = byteArrayOf(0, -1, 1, -128, 0, 42)
    private lateinit var scenario: ActivityScenario<BiometricTestActivity>
    @Volatile private var host: FragmentActivity? = null
    private val engine = BiometricEngine(context) { host }
    private val headless = BiometricEngine(context) { null }

    @Before
    fun start() {
        scenario = ActivityScenario.launch(BiometricTestActivity::class.java)
        scenario.onActivity { host = it }
    }

    @After
    fun stop() {
        try {
            assertTrue(await<Boolean> { engine.deleteKeys(alias, it) })
        } finally {
            engine.invalidate()
            headless.invalidate()
            scenario.close()
        }
    }

    private fun <T> await(call: ((Result<T>) -> Unit) -> Unit): T {
        val result = ArrayBlockingQueue<Result<T>>(1)
        call { result.add(it) }
        return checkNotNull(result.poll(30, TimeUnit.SECONDS)) { "Operation timed out" }.getOrThrow()
    }

    private fun create(config: CreateKeysConfig, name: String = alias) = await<KeyCreationResult> {
        engine.createKeys(name, config, KeyFormat.BASE64, null, it)
    }

    private fun metadata() = await<KeyInfo> { headless.getKeyInfo(alias, true, KeyFormat.BASE64, it) }

    @Test
    fun binarySigningAndRsaDecryptionWithoutActivity() {
        val config = CreateKeysConfig(
            requireAuthentication = false,
            enforceBiometric = true,
            decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL)
        )
        val created = create(config)
        assertEquals(created.error, BiometricError.SUCCESS, created.code)
        assertEquals(KeyType.RSA2048, created.keyType)
        assertEquals(false, metadata().requiresAuthentication)
        val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(created.publicKeyBytes!!))
        val signature = await<SignatureResult> {
            headless.createSignatureFromBytes(payload, alias, null, SignatureFormat.RAW, KeyFormat.BASE64, null, it)
        }
        assertTrue(Signature.getInstance("SHA256withRSA").run {
            initVerify(publicKey)
            update(payload)
            verify(signature.signatureBytes!!)
        })
        val ciphertext = Cipher.getInstance(Constants.RSA_OAEP_TRANSFORMATION).run {
            init(Cipher.ENCRYPT_MODE, publicKey, Constants.RSA_OAEP_SHA256_MGF1_SHA1)
            doFinal(payload)
        }
        val opened = await<DecryptResult> { headless.decryptBytes(ciphertext, alias, null, null, it) }
        assertArrayEquals(payload, opened.decryptedBytes)
        assertNull(opened.decryptedData)
        assertEquals(BiometricError.KEY_ALREADY_EXISTS, create(config.copy(failIfExists = true)).code)
        assertEquals(BiometricError.INVALID_INPUT, create(config.copy(attestationChallenge = ByteArray(0))).code)
        assertEquals(BiometricError.NOT_AVAILABLE, create(config.copy(
            keyTypes = listOf(KeyType.RSA3072), useStrongBox = true
        )).code)
        assertEquals(created.publicKey, metadata().publicKey)
    }

    @Test
    fun companionKeysAreHiddenAndProtectedButSuffixesRemainLegal() {
        val store = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        val rsa = "$alias.decrypt"
        val aes = "$alias.hybrid_ec.wrap"
        val names = listOf(rsa, aes)
        val config = CreateKeysConfig(keyTypes = listOf(KeyType.ECDSA_P256), requireAuthentication = false)
        try {
            KeyPairGenerator.getInstance("RSA", Constants.KEYSTORE_PROVIDER).apply {
                initialize(KeyGenParameterSpec.Builder(Constants.biometricKeyAlias(rsa), KeyProperties.PURPOSE_DECRYPT)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                    .build())
                generateKeyPair()
            }
            KeyGenerator.getInstance("AES", Constants.KEYSTORE_PROVIDER).apply {
                init(KeyGenParameterSpec.Builder(Constants.biometricKeyAlias(aes), KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build())
                generateKey()
            }
            for (name in names) {
                assertFalse(await<List<String?>>(engine::listKeyAliases).contains(name))
                assertEquals(BiometricError.NOT_AVAILABLE, create(config, name).code)
                assertFalse(await<Boolean> { engine.deleteKeys(name, it) })
                assertTrue(store.containsAlias(Constants.biometricKeyAlias(name)))
                store.deleteEntry(Constants.biometricKeyAlias(name))
                assertEquals(BiometricError.SUCCESS, create(config, name).code)
                assertTrue(await<List<String?>>(engine::listKeyAliases).contains(name))
                assertTrue(await<Boolean> { engine.deleteKeys(name, it) })
            }
        } finally {
            names.forEach { store.deleteIfPresent(Constants.biometricKeyAlias(it)) }
        }
    }

    @Test
    fun hpkeInteroperabilityAndDamagedRecordFailClosed() {
        val enabled = InstrumentationRegistry.getArguments().getString("xwing").toBoolean()
        val supported = await<List<DecryptionAlgorithm>> { engine.supportedDecryptionAlgorithms(null, it) }
        assertEquals(enabled, DecryptionAlgorithm.X_WING in supported)
        val created = create(CreateKeysConfig(
            keyTypes = listOf(KeyType.ECDSA_P256),
            requireAuthentication = false,
            decryptionAlgorithms = listOf(DecryptionAlgorithm.X_WING)
        ))
        if (!enabled) {
            assertEquals(BiometricError.NOT_SUPPORTED, created.code)
            return
        }
        assertEquals(created.error, BiometricError.SUCCESS, created.code)
        val recipient = PublicKeyFactory.createKey(Base64.decode(created.decryptingPublicKey!!, Base64.DEFAULT))
        val info = "test/background".toByteArray()
        val sender = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
            .setupBaseS(recipient, info)
        val encrypted = sender.encapsulation + sender.seal(ByteArray(0), payload)
        fun open(binding: ByteArray) = await<DecryptResult> {
            headless.decryptBytes(encrypted, alias, DecryptConfig(info = binding), null, it)
        }
        assertArrayEquals(payload, open(info).decryptedBytes)
        assertEquals(BiometricError.INVALID_INPUT, open(byteArrayOf(1)).code)
        assertTrue(context.noBackupFilesDir.resolve(xWingRecordFilename(alias)).delete())
        val broken = metadata()
        assertEquals(true, broken.exists)
        assertEquals(false, broken.isValid)
        assertEquals(DecryptionAlgorithm.X_WING, broken.decryptionAlgorithm)
        assertNull(broken.publicKey)
        assertNull(broken.decryptingPublicKey)
        assertEquals(BiometricError.KEY_INVALIDATED, open(info).code)
    }
}
