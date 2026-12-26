package com.biometricsignature

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo as KeystoreKeyInfo
import android.security.keystore.KeyProperties
import android.os.Build
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.fragment.app.FragmentActivity
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.junit.After
import org.junit.Assert.*
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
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
    fun replacingAHybridKeyLeavesOnlyTheNewPairUsable() {
        val first = create(unattendedHybrid)
        val sealedToFirst = eciesSeal(payload, decryptionKeyOf(first))

        val second = create(unattendedHybrid)

        assertEquals(second.error, BiometricError.SUCCESS, second.code)
        assertEquals(AuthenticationType.UNKNOWN, second.authenticationType)
        assertEquals(true, second.isHybridMode)
        assertNotEquals(first.decryptingPublicKey, second.decryptingPublicKey)
        assertArrayEquals(payload, open(eciesSeal(payload, decryptionKeyOf(second))).decryptedBytes)
        assertNotEquals(BiometricError.SUCCESS, open(sealedToFirst).code)
    }

    @Test
    fun theKeyThatSealsAHybridDecryptionKeyCanOnlyDecrypt() {
        assertEquals(BiometricError.SUCCESS, create(unattendedHybrid).code)

        val store = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        val wrapKey = store.getKey(Constants.masterKeyAlias(alias), null) as SecretKey
        val policy = SecretKeyFactory.getInstance(wrapKey.algorithm, Constants.KEYSTORE_PROVIDER)
            .getKeySpec(wrapKey, KeystoreKeyInfo::class.java) as KeystoreKeyInfo

        assertNull(wrapKey.encoded)
        assertEquals(256, policy.keySize)
        assertEquals(KeyProperties.PURPOSE_DECRYPT, policy.purposes)
        assertFalse(policy.isUserAuthenticationRequired)
    }

    @Test
    fun strictStrongBoxNeverStoresTheWrapKeyElsewhere() {
        assumeTrue("StrongBox needs API 28", Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        val keyManager = KeyManager(context, FileIOHelper(context))
        assumeFalse("This device has a StrongBox", keyManager.deviceHasStrongBox())
        val store = KeyStore.getInstance(Constants.KEYSTORE_PROVIDER).apply { load(null) }
        fun import(strictStrongBox: Boolean) = keyManager.importMasterKey(
            alias, ByteArray(Constants.MASTER_KEY_SIZE) { 1 },
            useDeviceCredentials = false, invalidateOnEnrollment = false,
            requireAuthentication = false, strictStrongBox = strictStrongBox
        )

        assertThrows(Exception::class.java) { import(strictStrongBox = true) }
        assertFalse(store.containsAlias(Constants.masterKeyAlias(alias)))

        import(strictStrongBox = false)
        assertTrue(store.containsAlias(Constants.masterKeyAlias(alias)))
    }

    @Test
    fun aHybridKeySurvivesAReplacementThatCannotPrompt() {
        assumeTrue(
            "A biometric is enrolled: the replacement would prompt",
            BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
                BiometricManager.BIOMETRIC_SUCCESS
        )
        val existing = create(unattendedHybrid)
        assertEquals(existing.error, BiometricError.SUCCESS, existing.code)

        val refused = create(unattendedHybrid.copy(requireAuthentication = null))

        assertNotEquals(BiometricError.SUCCESS, refused.code)
        assertEquals(existing.publicKey, metadata().publicKey)
        assertEquals(existing.decryptingPublicKey, metadata().decryptingPublicKey)
        assertArrayEquals(payload, open(eciesSeal(payload, decryptionKeyOf(existing))).decryptedBytes)
    }

    /** Up to 3.0.0 the Keystore generated the AES key that is now imported under the same names. */
    @Test
    fun aDecryptionKeySealedByAnEarlierVersionStillDecrypts() {
        assertEquals(BiometricError.SUCCESS, create(unattendedHybrid).code)
        val wrapKey = KeyGenerator.getInstance("AES", Constants.KEYSTORE_PROVIDER).run {
            init(KeyGenParameterSpec.Builder(
                Constants.masterKeyAlias(alias), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build())
            generateKey()
        }
        val decryptionKey = newP256KeyPair()
        val sealed = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, wrapKey)
            iv + doFinal(decryptionKey.private.encoded)
        }
        context.filesDir.resolve(Constants.ecWrappedFilename(alias)).writeBytes(sealed)
        context.filesDir.resolve(Constants.ecPubFilename(alias)).writeBytes(decryptionKey.public.encoded)

        val opened = open(eciesSeal(payload, decryptionKey.public))

        assertEquals(opened.error, BiometricError.SUCCESS, opened.code)
        assertArrayEquals(payload, opened.decryptedBytes)
    }

    private val unattendedHybrid = CreateKeysConfig(
        keyTypes = listOf(KeyType.ECDSA_P256),
        requireAuthentication = false,
        decryptionAlgorithms = listOf(DecryptionAlgorithm.CLASSICAL)
    )

    private fun open(ciphertext: ByteArray) =
        await<DecryptResult> { headless.decryptBytes(ciphertext, alias, null, null, it) }

    private fun decryptionKeyOf(created: KeyCreationResult): PublicKey = KeyFactory.getInstance("EC")
        .generatePublic(X509EncodedKeySpec(Base64.decode(created.decryptingPublicKey, Base64.DEFAULT)))

    private fun newP256KeyPair() = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    /** Seals [plaintext] to [recipient] as a server does. */
    private fun eciesSeal(plaintext: ByteArray, recipient: PublicKey): ByteArray {
        val ephemeral = newP256KeyPair()
        val secret = KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(recipient, true)
            generateSecret()
        }
        // X9.63 KDF: one SHA-256 block covers the 16-byte key and 12-byte IV.
        val derived = MessageDigest.getInstance("SHA-256").digest(secret + byteArrayOf(0, 0, 0, 1))
        val ciphertext = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(derived, 0, 16, "AES"), GCMParameterSpec(128, derived, 16, 12))
            doFinal(plaintext)
        }
        // The encoded key ends with the uncompressed point.
        return ephemeral.public.encoded.takeLast(Constants.EC_PUBKEY_SIZE).toByteArray() + ciphertext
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
