package com.biometricsignature

import android.app.KeyguardManager
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.res.Resources
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.WritableMap
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class BiometricSignatureModule(reactContext: ReactApplicationContext) :
  NativeBiometricSignatureSpec(reactContext) {

  private val appContext: Context = reactContext.applicationContext
  private val keyStore: KeyStore
    get() = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
  private val managedKeys: SharedPreferences
    get() = appContext.getSharedPreferences(MANAGED_KEYS_PREFS, Context.MODE_PRIVATE)
  private val moduleScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

  override fun invalidate() {
    moduleScope.cancel()
    super.invalidate()
  }

  @ReactMethod
  override fun biometricAuthAvailable(promise: Promise) {
    val manager = BiometricManager.from(appContext)
    val result = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    val map = Arguments.createMap()
    val available = result == BiometricManager.BIOMETRIC_SUCCESS

    map.putBoolean("canAuthenticate", available)
    map.putBoolean("hasEnrolledBiometrics", available)
    map.putArray("availableBiometrics", Arguments.fromList(resolveBiometricTypes()))

    when (result) {
      BiometricManager.BIOMETRIC_SUCCESS -> Unit
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> map.putString(
        "reason",
        "No biometric credentials are enrolled."
      )
      BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> map.putString(
        "reason",
        "Biometric hardware is currently unavailable."
      )
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> map.putString(
        "reason",
        "No biometric hardware is available."
      )
      BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> map.putString(
        "reason",
        "A security update is required before biometrics can be used."
      )
      BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED -> map.putString(
        "reason",
        "The requested biometric strength is not supported."
      )
      BiometricManager.BIOMETRIC_STATUS_UNKNOWN -> map.putString(
        "reason",
        "Biometric availability is unknown."
      )
      else -> map.putString("reason", "Biometric authentication is unavailable.")
    }

    promise.resolve(map)
  }

  @ReactMethod
  override fun createKeys(
    keyAlias: String?,
    config: ReadableMap?,
    keyFormat: String,
    promptMessage: String?,
    promise: Promise
  ) {
    val alias = normalizeAlias(keyAlias)
    val failIfExists = config.boolean("failIfExists", false)
    val signatureType = config.string("signatureType", DEFAULT_SIGNATURE_TYPE) ?: DEFAULT_SIGNATURE_TYPE
    val useDeviceCredentials = config.boolean("useDeviceCredentials", false)
    val invalidatedByEnrollment = config.boolean(
      "setInvalidatedByBiometricEnrollment",
      true
    )
    val enableDecryption = config.boolean("enableDecryption", false)
    val enforceBiometric = config.boolean("enforceBiometric", false)
    val useStrongBox = config.boolean("useStrongBox", false)
    val mode = keyMode(signatureType, enableDecryption)
    val createKeysOperation = {
      moduleScope.launch {
        try {
          val result = withContext(Dispatchers.IO) {
            performCreateKeys(
              alias,
              failIfExists,
              mode,
              useDeviceCredentials,
              invalidatedByEnrollment,
              useStrongBox,
              keyFormat
            )
          }
          promise.resolve(result)
        } catch (error: CancellationException) {
          throw error
        } catch (error: Throwable) {
          promise.resolve(errorMap(normalizeThrowable(error), error.message ?: "Failed to create keys."))
        }
      }
    }

    if (enforceBiometric) {
      val promptInfo = promptInfo(
        promptMessage ?: "Authenticate to create biometric keys",
        config.string("promptSubtitle", null),
        config.string("promptDescription", null),
        config.string("cancelButtonText", "Cancel"),
        BiometricManager.Authenticators.BIOMETRIC_STRONG,
        false
      )
      showPrompt(promptInfo, null, promise) {
        createKeysOperation()
      }
      return
    }

    createKeysOperation()
  }

  private fun performCreateKeys(
    alias: String,
    failIfExists: Boolean,
    mode: KeyMode,
    useDeviceCredentials: Boolean,
    invalidatedByEnrollment: Boolean,
    useStrongBox: Boolean,
    keyFormat: String
  ): WritableMap {
    val existing = keyStore.containsAlias(alias)
    if (existing && failIfExists) {
      return errorMap("keyAlreadyExists", "A biometric key already exists for '$alias'.")
    }
    val needsSigningKey = !existing || keyAlgorithmMismatch(alias, mode.signatureType)

    when (mode) {
      KeyMode.RSA -> {
        if (needsSigningKey) {
          if (existing) {
            keyStore.deleteEntry(alias)
          }
          generateSigningKey(alias, "rsa", useDeviceCredentials, invalidatedByEnrollment, useStrongBox)
        }
        deleteHybridEcMaterial(alias)
      }
      KeyMode.RSA_WITH_DECRYPTION -> {
        if (needsSigningKey) {
          if (existing) {
            keyStore.deleteEntry(alias)
          }
          generateSigningKey(alias, "rsa", useDeviceCredentials, invalidatedByEnrollment, useStrongBox)
        }
        if (!keyStore.containsAlias(decryptAlias(alias))) {
          generateDecryptingKey(decryptAlias(alias), useDeviceCredentials, invalidatedByEnrollment, useStrongBox)
        }
        deleteHybridEcMaterial(alias)
      }
      KeyMode.EC_SIGN_ONLY -> {
        if (needsSigningKey) {
          if (existing) {
            keyStore.deleteEntry(alias)
          }
          generateSigningKey(alias, "ecdsa", useDeviceCredentials, invalidatedByEnrollment, useStrongBox)
        }
        if (keyStore.containsAlias(decryptAlias(alias))) {
          keyStore.deleteEntry(decryptAlias(alias))
        }
        deleteHybridEcMaterial(alias)
      }
      KeyMode.HYBRID_EC -> {
        if (needsSigningKey) {
          if (existing) {
            keyStore.deleteEntry(alias)
          }
          generateSigningKey(alias, "ecdsa", useDeviceCredentials, invalidatedByEnrollment, useStrongBox)
        }
        if (keyStore.containsAlias(decryptAlias(alias))) {
          keyStore.deleteEntry(decryptAlias(alias))
        }
        if (!hasHybridEcMaterial(alias)) {
          generateHybridEcMaterial(alias, useDeviceCredentials, invalidatedByEnrollment, useStrongBox)
        }
      }
    }

    rememberAlias(alias)

    val result = Arguments.createMap()
    val publicKey = publicKeyFor(alias)
    putPublicKey(result, publicKey, keyFormat, "publicKey", "publicKeyBytes")
    result.putString("algorithm", signatureAlgorithm(mode.signatureType))
    result.putInt("keySize", if (mode.signatureType == "rsa") RSA_KEY_SIZE else EC_KEY_SIZE)
    result.putBoolean("isHybridMode", mode == KeyMode.HYBRID_EC || mode == KeyMode.RSA_WITH_DECRYPTION)
    result.putString("authenticationType", "unknown")

    if (mode == KeyMode.RSA_WITH_DECRYPTION) {
      val decryptingPublicKey = publicKeyFor(decryptAlias(alias))
      putPublicKey(
        result,
        decryptingPublicKey,
        keyFormat,
        "decryptingPublicKey",
        "decryptingPublicKeyBytes"
      )
      result.putString("decryptingAlgorithm", RSA_DECRYPT_ALGORITHM)
      result.putInt("decryptingKeySize", RSA_KEY_SIZE)
    } else if (mode == KeyMode.HYBRID_EC) {
      val decryptingPublicKey = hybridEcPublicKey(alias)
      putPublicKey(
        result,
        decryptingPublicKey,
        keyFormat,
        "decryptingPublicKey",
        "decryptingPublicKeyBytes"
      )
      result.putString("decryptingAlgorithm", ECIES_DECRYPT_ALGORITHM)
      result.putInt("decryptingKeySize", EC_KEY_SIZE)
    }

    return result
  }

  @ReactMethod
  override fun createSignature(
    payload: String,
    keyAlias: String?,
    config: ReadableMap?,
    signatureFormat: String,
    keyFormat: String,
    promptMessage: String?,
    promise: Promise
  ) {
    val alias = normalizeAlias(keyAlias)

    moduleScope.launch {
      try {
        val privateKey = withContext(Dispatchers.IO) {
          privateKeyFor(alias)
        }
        if (privateKey == null) {
          promise.resolve(errorMap("keyNotFound", "No biometric key exists for '$alias'."))
          return@launch
        }

        val publicKey = withContext(Dispatchers.IO) {
          publicKeyFor(alias)
        }
        val signature = withContext(Dispatchers.IO) {
          Signature.getInstance(signatureAlgorithmForKey(privateKey)).apply {
            initSign(privateKey)
          }
        }
        val allowDeviceCredentials = config.boolean("allowDeviceCredentials", false)
        val promptInfo = promptInfo(
          promptMessage ?: "Authenticate to create a signature",
          config.string("promptSubtitle", null),
          config.string("promptDescription", null),
          config.string("cancelButtonText", "Cancel"),
          BiometricManager.Authenticators.BIOMETRIC_STRONG or
            if (allowDeviceCredentials) BiometricManager.Authenticators.DEVICE_CREDENTIAL else 0,
          allowDeviceCredentials
        )

        showPrompt(
          promptInfo,
          BiometricPrompt.CryptoObject(signature),
          promise,
          onSuccess = { result ->
            val authedSignature = result.cryptoObject?.signature
            if (authedSignature == null) {
              promise.resolve(errorMap("promptError", "Biometric signature object was unavailable."))
              return@showPrompt
            }

            moduleScope.launch {
              try {
                val map = withContext(Dispatchers.IO) {
                  authedSignature.update(payload.toByteArray(StandardCharsets.UTF_8))
                  val signatureBytes = authedSignature.sign()
                  Arguments.createMap().also {
                    putEncodedBytes(it, signatureBytes, signatureFormat, "signature", "signatureBytes")
                    putPublicKey(it, publicKey, keyFormat, "publicKey", "publicKeyBytes")
                    it.putString("algorithm", signatureAlgorithmForKey(privateKey))
                    it.putInt("keySize", if (privateKey.algorithm == "RSA") RSA_KEY_SIZE else EC_KEY_SIZE)
                    it.putString("authenticationType", authenticationType(result))
                  }
                }
                promise.resolve(map)
              } catch (error: CancellationException) {
                throw error
              } catch (error: Throwable) {
                promise.resolve(errorMap(normalizeThrowable(error), error.message ?: "Failed to sign payload."))
              }
            }
          }
        )
      } catch (error: CancellationException) {
        throw error
      } catch (error: KeyPermanentlyInvalidatedException) {
        promise.resolve(errorMap("keyInvalidated", "The biometric key has been invalidated."))
      } catch (error: Throwable) {
        promise.resolve(errorMap(normalizeThrowable(error), error.message ?: "Failed to sign payload."))
      }
    }
  }

  @ReactMethod
  override fun decrypt(
    payload: String,
    keyAlias: String?,
    payloadFormat: String,
    config: ReadableMap?,
    promptMessage: String?,
    promise: Promise
  ) {
    val baseAlias = normalizeAlias(keyAlias)

    val allowDeviceCredentials = config.boolean("allowDeviceCredentials", false)
    val decryptAuthenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
      if (allowDeviceCredentials) BiometricManager.Authenticators.DEVICE_CREDENTIAL else 0

    moduleScope.launch {
      try {
        if (withContext(Dispatchers.IO) { hasHybridEcMaterial(baseAlias) }) {
          val cipher = withContext(Dispatchers.IO) {
            unwrapCipherForHybridEc(baseAlias)
          }
          val promptInfo = promptInfo(
            promptMessage ?: "Authenticate to decrypt",
            config.string("promptSubtitle", null),
            config.string("promptDescription", null),
            config.string("cancelButtonText", "Cancel"),
            decryptAuthenticators,
            allowDeviceCredentials
          )

          showPrompt(
            promptInfo,
            BiometricPrompt.CryptoObject(cipher),
            promise,
            onSuccess = { result ->
              val authedCipher = result.cryptoObject?.cipher
              if (authedCipher == null) {
                promise.resolve(errorMap("promptError", "Biometric cipher object was unavailable."))
                return@showPrompt
              }

              moduleScope.launch {
                try {
                  val map = withContext(Dispatchers.IO) {
                    val privateKey = unwrapHybridEcPrivateKey(baseAlias, authedCipher)
                    val decrypted = decryptHybridEcPayload(privateKey, decodePayload(payload, payloadFormat))
                    Arguments.createMap().also {
                      it.putString("decryptedData", String(decrypted, StandardCharsets.UTF_8))
                      it.putString("authenticationType", authenticationType(result))
                    }
                  }
                  promise.resolve(map)
                } catch (error: CancellationException) {
                  throw error
                } catch (error: Throwable) {
                  promise.resolve(errorMap(normalizeThrowable(error), error.message ?: "Failed to decrypt payload."))
                }
              }
            }
          )
          return@launch
        }

        val alias = decryptAlias(baseAlias)
        val privateKey = withContext(Dispatchers.IO) {
          privateKeyFor(alias)
        }
        if (privateKey == null) {
          promise.resolve(errorMap("keyNotFound", "No decrypting key exists for '$alias'."))
          return@launch
        }

        val cipher = withContext(Dispatchers.IO) {
          Cipher.getInstance(RSA_DECRYPT_ALGORITHM).apply {
            init(Cipher.DECRYPT_MODE, privateKey)
          }
        }
        val promptInfo = promptInfo(
          promptMessage ?: "Authenticate to decrypt",
          config.string("promptSubtitle", null),
          config.string("promptDescription", null),
          config.string("cancelButtonText", "Cancel"),
          decryptAuthenticators,
          allowDeviceCredentials
        )

        showPrompt(
          promptInfo,
          BiometricPrompt.CryptoObject(cipher),
          promise,
          onSuccess = { result ->
            val authedCipher = result.cryptoObject?.cipher
            if (authedCipher == null) {
              promise.resolve(errorMap("promptError", "Biometric cipher object was unavailable."))
              return@showPrompt
            }

            moduleScope.launch {
              try {
                val map = withContext(Dispatchers.IO) {
                  val encryptedBytes = decodePayload(payload, payloadFormat)
                  val decrypted = authedCipher.doFinal(encryptedBytes)
                  Arguments.createMap().also {
                    it.putString("decryptedData", String(decrypted, StandardCharsets.UTF_8))
                    it.putString("authenticationType", authenticationType(result))
                  }
                }
                promise.resolve(map)
              } catch (error: CancellationException) {
                throw error
              } catch (error: Throwable) {
                promise.resolve(errorMap(normalizeThrowable(error), error.message ?: "Failed to decrypt payload."))
              }
            }
          }
        )
      } catch (error: CancellationException) {
        throw error
      } catch (error: KeyPermanentlyInvalidatedException) {
        promise.resolve(errorMap("keyInvalidated", "The decrypting key has been invalidated."))
      } catch (error: Throwable) {
        promise.resolve(errorMap(normalizeThrowable(error), error.message ?: "Failed to decrypt payload."))
      }
    }
  }

  @ReactMethod
  override fun deleteKeys(keyAlias: String?, promise: Promise) {
    val alias = normalizeAlias(keyAlias)

    moduleScope.launch {
      try {
        val deleted = withContext(Dispatchers.IO) {
          val store = keyStore
          val removedSigningKey = if (store.containsAlias(alias)) {
            store.deleteEntry(alias)
            true
          } else {
            false
          }
          val decryptingAlias = decryptAlias(alias)
          val removedDecryptingKey = if (store.containsAlias(decryptingAlias)) {
            store.deleteEntry(decryptingAlias)
            true
          } else {
            false
          }
          val removedHybridEcMaterial = deleteHybridEcMaterial(alias)
          forgetAlias(alias)
          removedSigningKey || removedDecryptingKey || removedHybridEcMaterial
        }
        promise.resolve(deleted)
      } catch (error: CancellationException) {
        throw error
      } catch (_: Throwable) {
        promise.resolve(false)
      }
    }
  }

  @ReactMethod
  override fun deleteAllKeys(promise: Promise) {
    moduleScope.launch {
      try {
        withContext(Dispatchers.IO) {
          val store = keyStore
          val aliases = managedAliases().toMutableSet()
          store.aliases().iterator().forEach { alias ->
            // Match both Flutter-compatible aliases ("biometric_key",
            // "biometric_key_<user>") and any legacy entries still hanging
            // around under the old DEFAULT_ALIAS_PREFIX from an older
            // install of this RN plugin.
            val isManaged = alias == DEFAULT_KEY_ALIAS ||
              alias.startsWith(USER_ALIAS_PREFIX) ||
              alias.startsWith(DEFAULT_ALIAS_PREFIX)
            if (isManaged) {
              val base = alias
                .removeSuffix(DECRYPT_ALIAS_SUFFIX)
                .removeSuffix(HYBRID_EC_WRAP_SUFFIX)
              aliases.add(base)
            }
          }

          aliases.forEach { alias ->
            if (store.containsAlias(alias)) {
              store.deleteEntry(alias)
            }
            val decryptingAlias = decryptAlias(alias)
            if (store.containsAlias(decryptingAlias)) {
              store.deleteEntry(decryptingAlias)
            }
            deleteHybridEcMaterial(alias)
          }

          managedKeys.edit().clear().apply()
        }
        promise.resolve(true)
      } catch (error: CancellationException) {
        throw error
      } catch (_: Throwable) {
        promise.resolve(false)
      }
    }
  }

  @ReactMethod
  override fun getKeyInfo(
    keyAlias: String?,
    checkValidity: Boolean,
    keyFormat: String,
    promise: Promise
  ) {
    val alias = normalizeAlias(keyAlias)

    moduleScope.launch {
      try {
        val result = withContext(Dispatchers.IO) {
          buildKeyInfo(alias, checkValidity, keyFormat)
        }
        promise.resolve(result)
      } catch (error: CancellationException) {
        throw error
      } catch (_: Throwable) {
        val map = Arguments.createMap()
        map.putBoolean("exists", false)
        map.putBoolean("isValid", false)
        promise.resolve(map)
      }
    }
  }

  private fun buildKeyInfo(alias: String, checkValidity: Boolean, keyFormat: String): WritableMap {
    val store = keyStore
    val exists = store.containsAlias(alias)
    val map = Arguments.createMap()
    map.putBoolean("exists", exists)

    if (!exists) {
      map.putBoolean("isValid", false)
      return map
    }

    val privateKey = privateKeyFor(alias)
    val publicKey = publicKeyFor(alias)
    map.putString("algorithm", signatureAlgorithmForKey(privateKey))
    map.putInt("keySize", if (privateKey?.algorithm == "RSA") RSA_KEY_SIZE else EC_KEY_SIZE)
    putPublicKey(map, publicKey, keyFormat, "publicKey", "publicKeyBytes")

    val decryptingAlias = decryptAlias(alias)
    val hasDecryptingKey = store.containsAlias(decryptingAlias)
    val hasHybridEc = hasHybridEcMaterial(alias)
    map.putBoolean("isHybridMode", hasDecryptingKey || hasHybridEc)
    if (hasDecryptingKey) {
      putPublicKey(
        map,
        publicKeyFor(decryptingAlias),
        keyFormat,
        "decryptingPublicKey",
        "decryptingPublicKeyBytes"
      )
      map.putString("decryptingAlgorithm", RSA_DECRYPT_ALGORITHM)
      map.putInt("decryptingKeySize", RSA_KEY_SIZE)
    } else if (hasHybridEc) {
      putPublicKey(
        map,
        hybridEcPublicKey(alias),
        keyFormat,
        "decryptingPublicKey",
        "decryptingPublicKeyBytes"
      )
      map.putString("decryptingAlgorithm", ECIES_DECRYPT_ALGORITHM)
      map.putInt("decryptingKeySize", EC_KEY_SIZE)
    }

    if (checkValidity) {
      try {
        Signature.getInstance(signatureAlgorithmForKey(privateKey)).initSign(privateKey)
        map.putBoolean("isValid", true)
      } catch (_: KeyPermanentlyInvalidatedException) {
        map.putBoolean("isValid", false)
      } catch (_: Throwable) {
        map.putBoolean("isValid", false)
      }
    }

    return map
  }

  @ReactMethod
  override fun simplePrompt(promptMessage: String, config: ReadableMap?, promise: Promise) {
    val allowDeviceCredentials = config.boolean("allowDeviceCredentials", false)
    val biometricStrength = config.string("biometricStrength", "strong")
    val authenticators = when (biometricStrength) {
      "weak" -> BiometricManager.Authenticators.BIOMETRIC_WEAK
      else -> BiometricManager.Authenticators.BIOMETRIC_STRONG
    } or if (allowDeviceCredentials) {
      BiometricManager.Authenticators.DEVICE_CREDENTIAL
    } else {
      0
    }

    val promptInfo = promptInfo(
      promptMessage,
      config.string("subtitle", null),
      config.string("description", null),
      config.string("cancelButtonText", "Cancel"),
      authenticators,
      allowDeviceCredentials
    )

    showPrompt(
      promptInfo,
      null,
      promise,
      onSuccess = { result ->
        val map = Arguments.createMap()
        map.putBoolean("success", true)
        map.putString("code", "success")
        map.putString("authenticationType", authenticationType(result))
        promise.resolve(map)
      }
    )
  }

  @ReactMethod
  override fun isDeviceLockSet(promise: Promise) {
    val keyguardManager = appContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
    promise.resolve(keyguardManager.isDeviceSecure)
  }

  private fun generateSigningKey(
    alias: String,
    signatureType: String,
    useDeviceCredentials: Boolean,
    invalidatedByEnrollment: Boolean,
    useStrongBox: Boolean
  ) {
    val keyPairGenerator = KeyPairGenerator.getInstance(
      if (signatureType == "rsa") KeyProperties.KEY_ALGORITHM_RSA else KeyProperties.KEY_ALGORITHM_EC,
      ANDROID_KEYSTORE
    )
    val purposes = KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
    val builder = KeyGenParameterSpec.Builder(alias, purposes)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(invalidatedByEnrollment)

    if (signatureType == "rsa") {
      builder
        .setKeySize(RSA_KEY_SIZE)
        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
        .setDigests(KeyProperties.DIGEST_SHA256)
    } else {
      builder
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
    }

    configureAuthentication(builder, useDeviceCredentials)
    configureStrongBox(builder, useStrongBox)
    keyPairGenerator.initialize(builder.build())
    keyPairGenerator.generateKeyPair()
  }

  private fun generateDecryptingKey(
    alias: String,
    useDeviceCredentials: Boolean,
    invalidatedByEnrollment: Boolean,
    useStrongBox: Boolean
  ) {
    val keyPairGenerator = KeyPairGenerator.getInstance(
      KeyProperties.KEY_ALGORITHM_RSA,
      ANDROID_KEYSTORE
    )
    val builder = KeyGenParameterSpec.Builder(
      alias,
      KeyProperties.PURPOSE_DECRYPT or KeyProperties.PURPOSE_ENCRYPT
    )
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(invalidatedByEnrollment)
      .setKeySize(RSA_KEY_SIZE)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
      .setDigests(KeyProperties.DIGEST_SHA256)

    configureAuthentication(builder, useDeviceCredentials)
    configureStrongBox(builder, useStrongBox)
    keyPairGenerator.initialize(builder.build())
    keyPairGenerator.generateKeyPair()
  }

  private fun configureAuthentication(
    builder: KeyGenParameterSpec.Builder,
    useDeviceCredentials: Boolean
  ) {
    val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
      if (useDeviceCredentials) BiometricManager.Authenticators.DEVICE_CREDENTIAL else 0

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      builder.setUserAuthenticationParameters(0, authenticators)
    } else {
      @Suppress("DEPRECATION")
      builder.setUserAuthenticationValidityDurationSeconds(-1)
    }
  }

  private fun configureStrongBox(builder: KeyGenParameterSpec.Builder, useStrongBox: Boolean) {
    if (!useStrongBox) {
      return
    }

    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
      throw IllegalStateException("StrongBox requires Android 9.0 (API 28) or newer.")
    }

    builder.setIsStrongBoxBacked(true)
  }

  private fun keyMode(signatureType: String, enableDecryption: Boolean): KeyMode {
    return when (signatureType) {
      "rsa" -> if (enableDecryption) KeyMode.RSA_WITH_DECRYPTION else KeyMode.RSA
      else -> if (enableDecryption) KeyMode.HYBRID_EC else KeyMode.EC_SIGN_ONLY
    }
  }

  private fun keyAlgorithmMismatch(alias: String, signatureType: String): Boolean {
    val privateKey = privateKeyFor(alias) ?: return true
    return when (signatureType) {
      "rsa" -> privateKey.algorithm != "RSA"
      else -> privateKey.algorithm == "RSA"
    }
  }

  private fun generateHybridEcMaterial(
    alias: String,
    useDeviceCredentials: Boolean,
    invalidatedByEnrollment: Boolean,
    useStrongBox: Boolean
  ) {
    val keyPairGenerator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC)
    keyPairGenerator.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val wrapKey = hybridEcWrapKey(alias, useDeviceCredentials, invalidatedByEnrollment, useStrongBox)
    val cipher = Cipher.getInstance(AES_GCM_ALGORITHM)
    cipher.init(Cipher.ENCRYPT_MODE, wrapKey)
    val wrappedPrivateKey = cipher.doFinal(keyPair.private.encoded)

    managedKeys.edit()
      .putString(hybridEcPublicKeyPref(alias), keyPair.public.encoded.toBase64())
      .putString(hybridEcWrappedPrivateKeyPref(alias), wrappedPrivateKey.toBase64())
      .putString(hybridEcIvPref(alias), cipher.iv.toBase64())
      .apply()
  }

  private fun hybridEcWrapKey(
    alias: String,
    useDeviceCredentials: Boolean,
    invalidatedByEnrollment: Boolean,
    useStrongBox: Boolean
  ): SecretKey {
    val wrapAlias = hybridEcWrapAlias(alias)
    (keyStore.getKey(wrapAlias, null) as? SecretKey)?.let { return it }

    val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    val builder = KeyGenParameterSpec.Builder(
      wrapAlias,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(AES_KEY_SIZE)

    // Hybrid EC wraps software decrypting key material with a non-exportable
    // Android Keystore/StrongBox AES key. Public decrypt calls still require a
    // biometric prompt before unwrapping; keeping this wrapping key available
    // for encryption avoids requiring a second CryptoObject prompt during
    // createKeys.
    configureStrongBox(builder, useStrongBox)

    keyGenerator.init(builder.build())
    return keyGenerator.generateKey()
  }

  private fun hasHybridEcMaterial(alias: String): Boolean {
    return !managedKeys.getString(hybridEcPublicKeyPref(alias), null).isNullOrBlank() &&
      !managedKeys.getString(hybridEcWrappedPrivateKeyPref(alias), null).isNullOrBlank() &&
      !managedKeys.getString(hybridEcIvPref(alias), null).isNullOrBlank() &&
      keyStore.containsAlias(hybridEcWrapAlias(alias))
  }

  private fun deleteHybridEcMaterial(alias: String): Boolean {
    val existed = hasHybridEcMaterial(alias)
    managedKeys.edit()
      .remove(hybridEcPublicKeyPref(alias))
      .remove(hybridEcWrappedPrivateKeyPref(alias))
      .remove(hybridEcIvPref(alias))
      .apply()
    if (keyStore.containsAlias(hybridEcWrapAlias(alias))) {
      keyStore.deleteEntry(hybridEcWrapAlias(alias))
    }
    return existed
  }

  private fun hybridEcPublicKey(alias: String): PublicKey? {
    val encoded = managedKeys.getString(hybridEcPublicKeyPref(alias), null)?.fromBase64()
      ?: return null
    return KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC)
      .generatePublic(X509EncodedKeySpec(encoded))
  }

  private fun unwrapCipherForHybridEc(alias: String): Cipher {
    val iv = managedKeys.getString(hybridEcIvPref(alias), null)?.fromBase64()
      ?: throw IllegalArgumentException("Hybrid EC key material is missing an IV.")
    val cipher = Cipher.getInstance(AES_GCM_ALGORITHM)
    cipher.init(Cipher.DECRYPT_MODE, hybridEcWrapKey(alias, false, false, false), GCMParameterSpec(GCM_TAG_BITS, iv))
    return cipher
  }

  private fun unwrapHybridEcPrivateKey(alias: String, cipher: Cipher): PrivateKey {
    val wrappedPrivateKey = managedKeys.getString(hybridEcWrappedPrivateKeyPref(alias), null)?.fromBase64()
      ?: throw IllegalArgumentException("Hybrid EC private key material is missing.")
    val privateKeyBytes = cipher.doFinal(wrappedPrivateKey)
    return KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC)
      .generatePrivate(PKCS8EncodedKeySpec(privateKeyBytes))
  }

  private fun decryptHybridEcPayload(privateKey: PrivateKey, payload: ByteArray): ByteArray {
    val ephemeralPublicKeyLength = if (payload.firstOrNull() == 0x04.toByte()) {
      RAW_P256_PUBLIC_KEY_SIZE
    } else {
      X509_P256_PUBLIC_KEY_SIZE
    }
    require(payload.size >= ephemeralPublicKeyLength + GCM_IV_SIZE + GCM_TAG_SIZE) {
      "Hybrid EC payload is too short."
    }

    val ephemeralPublicKeyBytes = payload.copyOfRange(0, ephemeralPublicKeyLength)
    val iv = payload.copyOfRange(ephemeralPublicKeyLength, ephemeralPublicKeyLength + GCM_IV_SIZE)
    val ciphertext = payload.copyOfRange(ephemeralPublicKeyLength + GCM_IV_SIZE, payload.size)
    val publicKeyBytes = if (ephemeralPublicKeyBytes.first() == 0x04.toByte()) {
      wrapEcP256PublicKey(ephemeralPublicKeyBytes)
    } else {
      ephemeralPublicKeyBytes
    }
    val ephemeralPublicKey = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC)
      .generatePublic(X509EncodedKeySpec(publicKeyBytes))
    val agreement = KeyAgreement.getInstance(ECDH_ALGORITHM)
    agreement.init(privateKey)
    agreement.doPhase(ephemeralPublicKey, true)
    val secret = agreement.generateSecret()
    val aesKey = x963Kdf(secret, ByteArray(0), AES_KEY_SIZE_BYTES)
    val cipher = Cipher.getInstance(AES_GCM_ALGORITHM)
    cipher.init(Cipher.DECRYPT_MODE, javax.crypto.spec.SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
    return cipher.doFinal(ciphertext)
  }

  private fun x963Kdf(secret: ByteArray, sharedInfo: ByteArray, length: Int): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    var counter = 1
    val output = mutableListOf<Byte>()

    while (output.size < length) {
      digest.reset()
      digest.update(secret)
      digest.update(byteArrayOf(
        (counter ushr 24).toByte(),
        (counter ushr 16).toByte(),
        (counter ushr 8).toByte(),
        counter.toByte()
      ))
      digest.update(sharedInfo)
      output.addAll(digest.digest().toList())
      counter += 1
    }

    return output.take(length).toByteArray()
  }

  private fun wrapEcP256PublicKey(rawKey: ByteArray): ByteArray {
    return byteArrayOf(
      0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86.toByte(),
      0x48, 0xce.toByte(), 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
      0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07, 0x03,
      0x42, 0x00
    ) + rawKey
  }

  private fun showPrompt(
    promptInfo: BiometricPrompt.PromptInfo,
    cryptoObject: BiometricPrompt.CryptoObject?,
    promise: Promise,
    onSuccess: (BiometricPrompt.AuthenticationResult) -> Unit
  ) {
    val activity = currentActivity as? FragmentActivity
    if (activity == null) {
      promise.resolve(errorMap("notSupported", "The current Activity must extend FragmentActivity."))
      return
    }

    val executor = ContextCompat.getMainExecutor(activity)
    val prompt = BiometricPrompt(
      activity,
      executor,
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          promise.resolve(errorMap(normalizePromptError(errorCode), errString.toString()))
        }

        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          try {
            onSuccess(result)
          } catch (error: Throwable) {
            promise.resolve(errorMap(normalizeThrowable(error), error.message ?: "Authentication failed."))
          }
        }

        override fun onAuthenticationFailed() {
          promise.resolve(errorMap("promptError", "Biometric authentication failed."))
        }
      }
    )

    activity.runOnUiThread {
      if (cryptoObject == null) {
        prompt.authenticate(promptInfo)
      } else {
        prompt.authenticate(promptInfo, cryptoObject)
      }
    }
  }

  private fun promptInfo(
    title: String,
    subtitle: String?,
    description: String?,
    cancelButtonText: String?,
    authenticators: Int,
    allowDeviceCredentials: Boolean
  ): BiometricPrompt.PromptInfo {
    val builder = BiometricPrompt.PromptInfo.Builder()
      .setTitle(title)
      .setAllowedAuthenticators(authenticators)

    if (!subtitle.isNullOrBlank()) {
      builder.setSubtitle(subtitle)
    }
    if (!description.isNullOrBlank()) {
      builder.setDescription(description)
    }
    if (!allowDeviceCredentials) {
      builder.setNegativeButtonText(cancelButtonText ?: "Cancel")
    }

    return builder.build()
  }

  private fun privateKeyFor(alias: String): PrivateKey? {
    return keyStore.getKey(alias, null) as? PrivateKey
  }

  private fun publicKeyFor(alias: String): PublicKey? {
    return keyStore.getCertificate(alias)?.publicKey
  }

  private fun signatureAlgorithmForKey(privateKey: PrivateKey?): String {
    return if (privateKey?.algorithm == "RSA") {
      RSA_SIGNATURE_ALGORITHM
    } else {
      ECDSA_SIGNATURE_ALGORITHM
    }
  }

  private fun signatureAlgorithm(signatureType: String): String {
    return if (signatureType == "rsa") RSA_SIGNATURE_ALGORITHM else ECDSA_SIGNATURE_ALGORITHM
  }

  private fun putPublicKey(
    map: WritableMap,
    publicKey: PublicKey?,
    format: String,
    stringKey: String,
    bytesKey: String
  ) {
    if (publicKey == null) {
      return
    }

    putEncodedBytes(map, publicKey.encoded, format, stringKey, bytesKey, true)
  }

  private fun putEncodedBytes(
    map: WritableMap,
    bytes: ByteArray,
    format: String,
    stringKey: String,
    bytesKey: String,
    publicKeyPem: Boolean = false
  ) {
    when (format) {
      "raw" -> map.putArray(bytesKey, bytes.toWritableArray())
      "hex" -> map.putString(stringKey, bytes.toHex())
      "pem" -> map.putString(stringKey, if (publicKeyPem) bytes.toPem() else bytes.toBase64())
      else -> map.putString(stringKey, bytes.toBase64())
    }
  }

  private fun decodePayload(payload: String, format: String): ByteArray {
    return when (format) {
      "raw" -> payload.toByteArray(StandardCharsets.UTF_8)
      "hex" -> {
        require(payload.length % 2 == 0) { "Hex payload must have an even length." }
        payload.chunked(2)
          .map { it.toInt(16).toByte() }
          .toByteArray()
      }
      else -> Base64.decode(payload, Base64.DEFAULT)
    }
  }

  private fun resolveBiometricTypes(): List<String> {
      val pm = appContext.packageManager
      val biometricManager = BiometricManager.from(appContext)
      val canAuth = biometricManager.canAuthenticate(
          BiometricManager.Authenticators.BIOMETRIC_STRONG
      ) == BiometricManager.BIOMETRIC_SUCCESS

      if (!canAuth) return emptyList()

      val hasFace = pm.hasSystemFeature(PackageManager.FEATURE_FACE)
      val hasFingerprint = pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
      val hasIris = pm.hasSystemFeature(PackageManager.FEATURE_IRIS)
      val featureBackedTypes = mutableListOf<String>()
      if (hasFace) featureBackedTypes.add("face")
      if (hasFingerprint) featureBackedTypes.add("fingerprint")
      if (hasIris) featureBackedTypes.add("iris")

      var buttonLabel: String? = null
      try {
          val getStringsMethod = BiometricManager::class.java.getMethod(
              "getStrings", Int::class.javaPrimitiveType
          )
          val strings = getStringsMethod.invoke(
              biometricManager, BiometricManager.Authenticators.BIOMETRIC_STRONG
          )
          if (strings != null) {
              val getButtonLabel = strings.javaClass.getMethod("getButtonLabel")
              val getPromptMessage = try {
                  strings.javaClass.getMethod("getPromptMessage")
              } catch (_: Exception) {
                  null
              }

              buttonLabel = listOfNotNull(
                  (getButtonLabel.invoke(strings) as? CharSequence)?.toString(),
                  (getPromptMessage?.invoke(strings) as? CharSequence)?.toString()
              ).joinToString(" ")
          }
      } catch (_: Exception) {}

      val systemRes = Resources.getSystem()

      val faceTerms = listOfNotNull(
          getFrameworkString(systemRes, "face_icon_content_description"),
          getFrameworkString(systemRes, "biometric_face_icon_description"),
          getFrameworkString(systemRes, "face_sensor_privacy_title"),
          getFrameworkString(systemRes, "face_error_not_recognized"),
          getFrameworkString(systemRes, "face_error_lockout"),
          getFrameworkString(systemRes, "face_error_lockout_permanent"),
          getFrameworkString(systemRes, "face_acquired_too_bright"),
          getFrameworkString(systemRes, "face_authenticated"),
          getFrameworkString(systemRes, "biometric_dialog_use_face"),
          getFrameworkString(systemRes, "face_unlock_recognizing")
      )

      val fingerprintTerms = listOfNotNull(
          getFrameworkString(systemRes, "fingerprint_icon_content_description"),
          getFrameworkString(systemRes, "biometric_fingerprint_icon_description"),
          getFrameworkString(systemRes, "fingerprint_setup_notification_title"),
          getFrameworkString(systemRes, "fingerprint_error_not_match"),
          getFrameworkString(systemRes, "fingerprint_error_lockout"),
          getFrameworkString(systemRes, "fingerprint_error_lockout_permanent"),
          getFrameworkString(systemRes, "fingerprint_authenticated"),
          getFrameworkString(systemRes, "biometric_dialog_use_fingerprint")
      )

      val irisTerms = listOfNotNull(
          getFrameworkString(systemRes, "iris_icon_content_description"),
          getFrameworkString(systemRes, "biometric_iris_icon_description"),
          getFrameworkString(systemRes, "iris_error_not_recognized"),
          getFrameworkString(systemRes, "iris_error_lockout")
      )

      if (buttonLabel.isNullOrBlank()) return featureBackedTypes

      val labelMatchedTypes = mutableListOf<String>()
      if (hasFace && matchesLabel(buttonLabel, faceTerms)) {
          labelMatchedTypes.add("face")
      }

      if (hasFingerprint && matchesLabel(buttonLabel, fingerprintTerms)) {
          labelMatchedTypes.add("fingerprint")
      }

      if (hasIris && matchesLabel(buttonLabel, irisTerms)) {
          labelMatchedTypes.add("iris")
      }

      return if (labelMatchedTypes.isNotEmpty()) labelMatchedTypes else featureBackedTypes
  }

  private fun getFrameworkString(res: Resources, name: String): String? {
      return try {
          val id = res.getIdentifier(name, "string", "android")
          if (id != 0) res.getString(id) else null
      } catch (_: Exception) {
          null
      }
  }

  private fun matchesLabel(buttonLabel: String?, terms: List<String>): Boolean {
      if (buttonLabel.isNullOrBlank() || terms.isEmpty()) return false
      return terms.any { term ->
          if (buttonLabel.contains(term, ignoreCase = true)) return@any true

          val hasCJK = term.any { Character.isIdeographic(it.code) }
          if (hasCJK) {
              (0 until term.length - 1).any { i ->
                  val bigram = term.substring(i, i + 2)
                  bigram.any { Character.isIdeographic(it.code) } &&
                          buttonLabel.contains(bigram)
              }
          } else {
              term.split("\\s+".toRegex())
                  .filter { it.length >= 3 }
                  .any { word -> buttonLabel.contains(word, ignoreCase = true) }
          }
      }
  }

  private fun authenticationType(result: BiometricPrompt.AuthenticationResult): String {
    return when (result.authenticationType) {
      BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC -> "biometric"
      BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL -> "credential"
      else -> "unknown"
    }
  }

  private fun normalizePromptError(errorCode: Int): String {
    return when (errorCode) {
      BiometricPrompt.ERROR_NEGATIVE_BUTTON,
      BiometricPrompt.ERROR_USER_CANCELED -> "userCanceled"
      BiometricPrompt.ERROR_CANCELED -> "systemCanceled"
      BiometricPrompt.ERROR_LOCKOUT -> "lockedOut"
      BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "lockedOutPermanent"
      BiometricPrompt.ERROR_HW_UNAVAILABLE,
      BiometricPrompt.ERROR_HW_NOT_PRESENT -> "notAvailable"
      BiometricPrompt.ERROR_NO_BIOMETRICS -> "notEnrolled"
      BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL -> "passcodeNotSet"
      BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED -> "securityUpdateRequired"
      BIOMETRIC_PROMPT_ERROR_UNSUPPORTED -> "notSupported"
      else -> "promptError"
    }
  }

  private fun normalizeThrowable(error: Throwable): String {
    return when (error) {
      is KeyPermanentlyInvalidatedException -> "keyInvalidated"
      is IllegalArgumentException -> "invalidInput"
      else -> if (
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
        error is StrongBoxUnavailableException
      ) {
        "notAvailable"
      } else {
        "unknown"
      }
    }
  }

  private fun errorMap(code: String, message: String): WritableMap {
    val map = Arguments.createMap()
    map.putString("code", code)
    map.putString("error", message)
    return map
  }

  private fun normalizeAlias(keyAlias: String?): String {
    val trimmed = keyAlias?.takeIf { it.isNotBlank() } ?: return DEFAULT_KEY_ALIAS
    // Mirror Flutter `biometricKeyAlias`: user-supplied "foo" maps to
    // "biometric_key_foo" in the AndroidKeyStore. Caller-supplied aliases
    // that already carry the Flutter prefix are passed through verbatim so
    // we don't double-prefix on a re-call from a Flutter-aware client.
    return if (trimmed == DEFAULT_KEY_ALIAS || trimmed.startsWith(USER_ALIAS_PREFIX)) {
      trimmed
    } else {
      "$USER_ALIAS_PREFIX$trimmed"
    }
  }

  private fun decryptAlias(alias: String): String {
    return "$alias$DECRYPT_ALIAS_SUFFIX"
  }

  private fun hybridEcWrapAlias(alias: String): String {
    return "$alias$HYBRID_EC_WRAP_SUFFIX"
  }

  private fun hybridEcPublicKeyPref(alias: String): String {
    return "$alias$HYBRID_EC_PUBLIC_KEY_SUFFIX"
  }

  private fun hybridEcWrappedPrivateKeyPref(alias: String): String {
    return "$alias$HYBRID_EC_WRAPPED_PRIVATE_KEY_SUFFIX"
  }

  private fun hybridEcIvPref(alias: String): String {
    return "$alias$HYBRID_EC_IV_SUFFIX"
  }

  private fun rememberAlias(alias: String) {
    val aliases = managedAliases().toMutableSet()
    aliases.add(alias)
    managedKeys.edit().putStringSet(MANAGED_KEYS_SET, aliases).apply()
  }

  private fun forgetAlias(alias: String) {
    val aliases = managedAliases().toMutableSet()
    aliases.remove(alias)
    managedKeys.edit().putStringSet(MANAGED_KEYS_SET, aliases).apply()
  }

  private fun managedAliases(): Set<String> {
    return managedKeys.getStringSet(MANAGED_KEYS_SET, emptySet()) ?: emptySet()
  }

  private fun ReadableMap?.boolean(key: String, defaultValue: Boolean): Boolean {
    return if (this != null && hasKey(key) && !isNull(key)) getBoolean(key) else defaultValue
  }

  private fun ReadableMap?.string(key: String, defaultValue: String?): String? {
    return if (this != null && hasKey(key) && !isNull(key)) getString(key) else defaultValue
  }

  private fun ByteArray.toBase64(): String {
    return Base64.encodeToString(this, Base64.NO_WRAP)
  }

  private fun String.fromBase64(): ByteArray {
    return Base64.decode(this, Base64.DEFAULT)
  }

  private fun ByteArray.toHex(): String {
    return joinToString("") { "%02x".format(it.toInt() and 0xff) }
  }

  private fun ByteArray.toPem(): String {
    val body = toBase64().chunked(64).joinToString("\n")
    return "-----BEGIN PUBLIC KEY-----\n$body\n-----END PUBLIC KEY-----"
  }

  private fun ByteArray.toWritableArray() = Arguments.createArray().also { array ->
    forEach { byte -> array.pushInt(byte.toInt() and 0xff) }
  }

  private enum class KeyMode(val signatureType: String) {
    RSA("rsa"),
    RSA_WITH_DECRYPTION("rsa"),
    EC_SIGN_ONLY("ecdsa"),
    HYBRID_EC("ecdsa")
  }

  companion object {
    const val NAME = NativeBiometricSignatureSpec.NAME
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    // Default KeyStore alias and user-alias prefix chosen for byte-compatibility
    // with the Flutter `biometric_signature` plugin (Constants.kt:6-13).
    // Both plugins must agree so that two apps sharing the same applicationID
    // and signing certificate can read each other's key material.
    private const val DEFAULT_KEY_ALIAS = "biometric_key"
    private const val USER_ALIAS_PREFIX = "biometric_key_"
    private const val DEFAULT_ALIAS_PREFIX = "com.visionflutter.biometric_signature"
    private const val DEFAULT_SIGNATURE_TYPE = "ecdsa"
    private const val DECRYPT_ALIAS_SUFFIX = ".decrypt"
    private const val HYBRID_EC_WRAP_SUFFIX = ".hybrid_ec.wrap"
    private const val HYBRID_EC_PUBLIC_KEY_SUFFIX = ".hybrid_ec.public_key"
    private const val HYBRID_EC_WRAPPED_PRIVATE_KEY_SUFFIX = ".hybrid_ec.wrapped_private_key"
    private const val HYBRID_EC_IV_SUFFIX = ".hybrid_ec.iv"
    private const val MANAGED_KEYS_PREFS = "react_native_biometric_signature"
    private const val MANAGED_KEYS_SET = "managed_key_aliases"
    private const val EC_KEY_SIZE = 256
    private const val RSA_KEY_SIZE = 2048
    private const val AES_KEY_SIZE = 256
    private const val AES_KEY_SIZE_BYTES = 32
    private const val GCM_IV_SIZE = 12
    private const val GCM_TAG_SIZE = 16
    private const val GCM_TAG_BITS = 128
    private const val RAW_P256_PUBLIC_KEY_SIZE = 65
    private const val X509_P256_PUBLIC_KEY_SIZE = 91
    private const val ECDH_ALGORITHM = "ECDH"
    private const val ECDSA_SIGNATURE_ALGORITHM = "SHA256withECDSA"
    private const val RSA_SIGNATURE_ALGORITHM = "SHA256withRSA"
    private const val RSA_DECRYPT_ALGORITHM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    private const val ECIES_DECRYPT_ALGORITHM = "ECIES-X963-SHA256-AESGCM"
    private const val AES_GCM_ALGORITHM = "AES/GCM/NoPadding"
    private const val BIOMETRIC_PROMPT_ERROR_UNSUPPORTED = 16
  }
}
