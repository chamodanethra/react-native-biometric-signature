package com.biometricsignature

import androidx.fragment.app.FragmentActivity
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableArray
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.bridge.ReadableType
import com.facebook.react.bridge.WritableArray
import com.facebook.react.bridge.WritableMap

/** The JS boundary. The engine holds no React Native objects or activity references. */
class BiometricSignatureModule(reactContext: ReactApplicationContext) :
    NativeBiometricSignatureSpec(reactContext) {

    private val engine = BiometricEngine(reactContext.applicationContext) {
        reactContext.currentActivity as? FragmentActivity
    }

    override fun invalidate() {
        engine.invalidate()
        super.invalidate()
    }

    @ReactMethod
    override fun biometricAuthAvailable(biometricStrength: String, promise: Promise) =
        promise.call<BiometricAvailability> {
            engine.biometricAuthAvailable(choice<BiometricStrength>(biometricStrength), it)
        }

    @ReactMethod
    override fun createKeys(
        keyAlias: String?, config: ReadableMap?, keyFormat: String, promptMessage: String?, promise: Promise
    ) = promise.call<KeyCreationResult> {
        engine.createKeys(keyAlias, config?.keysConfig(), choice(keyFormat), promptMessage, it)
    }

    @ReactMethod
    override fun createSignature(
        payload: String, keyAlias: String?, config: ReadableMap?, signatureFormat: String,
        keyFormat: String, promptMessage: String?, promise: Promise
    ) = promise.call<SignatureResult> {
        engine.createSignature(
            payload, keyAlias, config?.signatureConfig(), choice(signatureFormat), choice(keyFormat), promptMessage, it
        )
    }

    @ReactMethod
    override fun createSignatureFromBytes(
        payload: ReadableArray, keyAlias: String?, config: ReadableMap?, signatureFormat: String,
        keyFormat: String, promptMessage: String?, promise: Promise
    ) = promise.call<SignatureResult> {
        engine.createSignatureFromBytes(
            payload.bytes(), keyAlias, config?.signatureConfig(), choice(signatureFormat), choice(keyFormat), promptMessage, it
        )
    }

    @ReactMethod
    override fun decrypt(
        payload: String, keyAlias: String?, payloadFormat: String, config: ReadableMap?,
        promptMessage: String?, promise: Promise
    ) = promise.call<DecryptResult> {
        engine.decrypt(payload, keyAlias, choice(payloadFormat), config?.decryptConfig(), promptMessage, it)
    }

    @ReactMethod
    override fun decryptBytes(
        payload: ReadableArray, keyAlias: String?, config: ReadableMap?, promptMessage: String?, promise: Promise
    ) = promise.call<DecryptResult> {
        engine.decryptBytes(payload.bytes(), keyAlias, config?.decryptConfig(), promptMessage, it)
    }

    @ReactMethod
    override fun deleteKeys(keyAlias: String?, promise: Promise) =
        promise.call<Boolean> { engine.deleteKeys(keyAlias, it) }

    @ReactMethod
    override fun deleteAllKeys(promise: Promise) = promise.call<Boolean>(engine::deleteAllKeys)

    @ReactMethod
    override fun listKeyAliases(promise: Promise) = promise.call<List<String?>>(engine::listKeyAliases)

    @ReactMethod
    override fun getKeyInfo(keyAlias: String?, checkValidity: Boolean, keyFormat: String, promise: Promise) =
        promise.call<KeyInfo> { engine.getKeyInfo(keyAlias, checkValidity, choice(keyFormat), it) }

    @ReactMethod
    override fun simplePrompt(promptMessage: String, config: ReadableMap?, promise: Promise) =
        promise.call<SimplePromptResult> { engine.simplePrompt(promptMessage, config?.promptConfig(), it) }

    @ReactMethod
    override fun isDeviceLockSet(promise: Promise) = promise.call<Boolean>(engine::isDeviceLockSet)

    @ReactMethod
    override fun supportedKeyTypes(typesToCheck: ReadableArray?, promise: Promise) =
        promise.call<List<KeyType>> { engine.supportedKeyTypes(typesToCheck?.choices<KeyType>(), it) }

    @ReactMethod
    override fun supportedDecryptionAlgorithms(algorithmsToCheck: ReadableArray?, promise: Promise) =
        promise.call<List<DecryptionAlgorithm>> {
            engine.supportedDecryptionAlgorithms(algorithmsToCheck?.choices<DecryptionAlgorithm>(), it)
        }

    companion object {
        const val NAME = NativeBiometricSignatureSpec.NAME
    }
}

// Read config before launching the coroutine. In particular do not silently turn an
// unrecognized key type into a default key or a malformed policy into a weaker one.
private inline fun <reified T> choice(value: String?): T where T : Enum<T>, T : WireValue =
    enumValues<T>().firstOrNull { it.wire == value } ?: throw IllegalArgumentException("Invalid option")

private inline fun <reified T> ReadableArray.choices(): List<T> where T : Enum<T>, T : WireValue =
    List(size()) { choice<T>(getString(it)) }

private fun ReadableArray.bytes() = ByteArray(size()) { index ->
    require(getType(index) == ReadableType.Number)
    val value = getDouble(index)
    require(value in 0.0..255.0 && value == value.toInt().toDouble())
    value.toInt().toByte()
}

private fun ReadableMap.present(key: String) = hasKey(key) && !isNull(key)
private fun ReadableMap.string(key: String) = if (present(key)) getString(key) else null
private fun ReadableMap.flag(key: String) = if (present(key)) getBoolean(key) else null
private fun ReadableMap.array(key: String) = if (present(key)) getArray(key) else null

private fun ReadableMap.keysConfig(): CreateKeysConfig {
    require(!hasKey("signatureType") && !hasKey("enableDecryption"))
    val mode = string("attestationMode")?.let { choice<AttestationMode>(it) }
    return CreateKeysConfig(
        keyTypes = array("keyTypes")?.choices<KeyType>(),
        enforceBiometric = flag("enforceBiometric"),
        setInvalidatedByBiometricEnrollment = flag("setInvalidatedByBiometricEnrollment"),
        useStrongBox = flag("useStrongBox"),
        useDeviceCredentials = flag("useDeviceCredentials"),
        decryptionAlgorithms = array("decryptionAlgorithms")?.choices<DecryptionAlgorithm>(),
        promptSubtitle = string("promptSubtitle"),
        promptDescription = string("promptDescription"),
        cancelButtonText = string("cancelButtonText"),
        fallbackButtonText = string("fallbackButtonText"),
        failIfExists = flag("failIfExists"),
        requireAuthentication = flag("requireAuthentication"),
        attestationChallenge = if (mode == AttestationMode.DISABLED) null else array("attestationChallenge")?.bytes(),
        attestationMode = mode
    )
}

private fun ReadableMap.signatureConfig() = CreateSignatureConfig(
    promptSubtitle = string("promptSubtitle"),
    promptDescription = string("promptDescription"),
    cancelButtonText = string("cancelButtonText"),
    fallbackButtonText = string("fallbackButtonText"),
    allowDeviceCredentials = flag("allowDeviceCredentials")
)

private fun ReadableMap.decryptConfig() = DecryptConfig(
    promptSubtitle = string("promptSubtitle"),
    promptDescription = string("promptDescription"),
    cancelButtonText = string("cancelButtonText"),
    fallbackButtonText = string("fallbackButtonText"),
    allowDeviceCredentials = flag("allowDeviceCredentials"),
    info = array("info")?.bytes()
)

private fun ReadableMap.promptConfig() = SimplePromptConfig(
    subtitle = string("subtitle"),
    description = string("description"),
    cancelButtonText = string("cancelButtonText"),
    fallbackButtonText = string("fallbackButtonText"),
    allowDeviceCredentials = flag("allowDeviceCredentials"),
    biometricStrength = string("biometricStrength")?.let { choice<BiometricStrength>(it) }
)

private inline fun <T> Promise.call(operation: ((Result<T>) -> Unit) -> Unit) {
    try {
        operation { result ->
            result.fold(
                onSuccess = { resolve(encode(it)) },
                onFailure = { reject(ErrorMapper.mapToBiometricError(it).wire, it.message) }
            )
        }
    } catch (_: RuntimeException) {
        reject("invalidInput", "Invalid biometric request")
    }
}

private fun ByteArray.toWire(): WritableArray = Arguments.createArray().also { target ->
    for (byte in this) target.pushInt(byte.toInt() and 0xff)
}

private fun List<*>.toWire(): WritableArray = Arguments.createArray().also { target ->
    for (value in this) when (value) {
        null -> target.pushNull() // The default alias.
        is String -> target.pushString(value)
        is WireValue -> target.pushString(value.wire)
        is ByteArray -> target.pushArray(value.toWire())
        else -> error("Invalid biometric array result")
    }
}

private fun fields(vararg entries: Pair<String, Any?>): WritableMap = Arguments.createMap().also { target ->
    for ((key, value) in entries) when (value) {
        null -> continue
        is Boolean -> target.putBoolean(key, value)
        is String -> target.putString(key, value)
        is WireValue -> target.putString(key, value.wire)
        is ByteArray -> target.putArray(key, value.toWire())
        is List<*> -> target.putArray(key, value.toWire())
        else -> error("Invalid biometric result field")
    }
}

private fun encode(value: Any?): Any = when (value) {
    is Boolean -> value
    is List<*> -> value.toWire()
    is BiometricAvailability -> fields(
        "canAuthenticate" to value.canAuthenticate, "hasEnrolledBiometrics" to value.hasEnrolledBiometrics,
        "availableBiometrics" to value.availableBiometrics, "reason" to value.reason,
        "biometricHardware" to value.biometricHardware
    )
    is KeyCreationResult -> fields(
        "code" to value.code, "error" to value.error, "authenticationType" to value.authenticationType,
        "keyType" to value.keyType, "publicKey" to value.publicKey, "publicKeyBytes" to value.publicKeyBytes,
        "decryptionAlgorithm" to value.decryptionAlgorithm, "decryptingPublicKey" to value.decryptingPublicKey,
        "isHybridMode" to value.isHybridMode, "securityLevel" to value.securityLevel,
        "attestationCertificateChain" to value.attestationCertificateChain,
        "attestationErrorCode" to value.attestationErrorCode, "attestationError" to value.attestationError
    )
    is KeyInfo -> fields(
        "exists" to value.exists, "isValid" to value.isValid, "keyType" to value.keyType,
        "publicKey" to value.publicKey, "isHybridMode" to value.isHybridMode,
        "decryptionAlgorithm" to value.decryptionAlgorithm, "decryptingPublicKey" to value.decryptingPublicKey,
        "attestationCertificateChain" to value.attestationCertificateChain, "securityLevel" to value.securityLevel,
        "requiresAuthentication" to value.requiresAuthentication,
        "invalidatedByBiometricEnrollment" to value.invalidatedByBiometricEnrollment,
        "allowsDeviceCredentials" to value.allowsDeviceCredentials
    )
    is SignatureResult -> fields(
        "code" to value.code, "error" to value.error, "authenticationType" to value.authenticationType,
        "keyType" to value.keyType, "publicKey" to value.publicKey,
        "signature" to value.signature, "signatureBytes" to value.signatureBytes
    )
    is DecryptResult -> try {
        fields(
            "code" to value.code, "error" to value.error, "authenticationType" to value.authenticationType,
            "decryptedData" to value.decryptedData, "decryptedBytes" to value.decryptedBytes
        )
    } finally {
        value.decryptedBytes?.fill(0)
    }
    is SimplePromptResult -> fields(
        "code" to value.code, "error" to value.error,
        "success" to value.success, "authenticationType" to value.authenticationType
    )
    else -> error("Invalid biometric result")
}
