package com.biometricsignature

// Explicit values keep the module's wire format independent of R8 and Kotlin enum names.
internal interface WireValue { val wire: String }

internal class StoreUnavailable(message: String) : Exception(message)

internal enum class AuthenticationType(override val wire: String) : WireValue {
    CREDENTIAL("credential"),
    BIOMETRIC("biometric"),
    UNKNOWN("unknown")
}

internal enum class BiometricType(override val wire: String) : WireValue {
    FACE("face"),
    FINGERPRINT("fingerprint"),
    IRIS("iris"),
    MULTIPLE("multiple"),
    UNAVAILABLE("unavailable")
}

internal enum class BiometricStrength(override val wire: String) : WireValue {
    STRONG("strong"),
    WEAK("weak")
}

internal enum class BiometricError(override val wire: String) : WireValue {
    SUCCESS("success"),
    USER_CANCELED("userCanceled"),
    NOT_AVAILABLE("notAvailable"),
    NOT_ENROLLED("notEnrolled"),
    LOCKED_OUT("lockedOut"),
    LOCKED_OUT_PERMANENT("lockedOutPermanent"),
    KEY_NOT_FOUND("keyNotFound"),
    KEY_INVALIDATED("keyInvalidated"),
    UNKNOWN("unknown"),
    INVALID_INPUT("invalidInput"),
    SECURITY_UPDATE_REQUIRED("securityUpdateRequired"),
    NOT_SUPPORTED("notSupported"),
    SYSTEM_CANCELED("systemCanceled"),
    PROMPT_ERROR("promptError"),
    KEY_ALREADY_EXISTS("keyAlreadyExists"),
    PASSCODE_NOT_SET("passcodeNotSet"),
    AUTHENTICATION_FAILED("authenticationFailed"),
    NOT_INTERACTIVE("notInteractive"),
    USER_FALLBACK("userFallback")
}

internal enum class KeySecurityLevel(override val wire: String) : WireValue {
    STRONG_BOX("strongBox"),
    TRUSTED_ENVIRONMENT("trustedEnvironment"),
    SECURE_ENCLAVE("secureEnclave"),
    SECURE_HARDWARE("secureHardware"),
    SOFTWARE("software")
}

internal enum class KeyType(override val wire: String) : WireValue {
    RSA2048("rsa2048"),
    ECDSA_P256("ecdsaP256"),
    RSA3072("rsa3072"),
    ECDSA_P384("ecdsaP384"),
    ML_DSA65("mlDsa65"),
    ML_DSA87("mlDsa87")
}

internal enum class AttestationMode(override val wire: String) : WireValue {
    ENFORCE_ON_CHALLENGE("enforceOnChallenge"),
    ENFORCE_ON_CHALLENGE_IF_SUPPORTED("enforceOnChallengeIfSupported"),
    PREFERRED("preferred"),
    DISABLED("disabled")
}

internal enum class DecryptionAlgorithm(override val wire: String) : WireValue {
    CLASSICAL("classical"),
    X_WING("xWing")
}

internal enum class KeyFormat(override val wire: String) : WireValue {
    BASE64("base64"),
    PEM("pem"),
    HEX("hex"),
    RAW("raw")
}

internal enum class SignatureFormat(override val wire: String) : WireValue {
    BASE64("base64"),
    HEX("hex"),
    RAW("raw")
}

internal enum class PayloadFormat(override val wire: String) : WireValue {
    BASE64("base64"),
    HEX("hex"),
    RAW("raw")
}

internal data class BiometricAvailability(
    val canAuthenticate: Boolean? = null,
    val hasEnrolledBiometrics: Boolean? = null,
    val availableBiometrics: List<BiometricType?>? = null,
    val reason: String? = null,
    val biometricHardware: List<BiometricType>? = null
)

internal data class KeyCreationResult(
    val publicKey: String? = null,
    val publicKeyBytes: ByteArray? = null,
    val error: String? = null,
    val code: BiometricError? = null,
    val keyType: KeyType? = null,
    val decryptingPublicKey: String? = null,
    val decryptionAlgorithm: DecryptionAlgorithm? = null,
    val isHybridMode: Boolean? = null,
    val authenticationType: AuthenticationType? = null,
    val attestationCertificateChain: List<ByteArray>? = null,
    val attestationErrorCode: BiometricError? = null,
    val attestationError: String? = null,
    val securityLevel: KeySecurityLevel? = null
)

internal data class SignatureResult(
    val signature: String? = null,
    val signatureBytes: ByteArray? = null,
    val publicKey: String? = null,
    val error: String? = null,
    val code: BiometricError? = null,
    val keyType: KeyType? = null,
    val authenticationType: AuthenticationType? = null
)

internal data class DecryptResult(
    val decryptedData: String? = null,
    val error: String? = null,
    val code: BiometricError? = null,
    val authenticationType: AuthenticationType? = null,
    val decryptedBytes: ByteArray? = null
)

internal data class KeyInfo(
    val exists: Boolean? = null,
    val isValid: Boolean? = null,
    val keyType: KeyType? = null,
    val isHybridMode: Boolean? = null,
    val publicKey: String? = null,
    val decryptingPublicKey: String? = null,
    val decryptionAlgorithm: DecryptionAlgorithm? = null,
    val attestationCertificateChain: List<ByteArray>? = null,
    val securityLevel: KeySecurityLevel? = null,
    val requiresAuthentication: Boolean? = null,
    val invalidatedByBiometricEnrollment: Boolean? = null,
    val allowsDeviceCredentials: Boolean? = null
)

internal data class CreateKeysConfig(
    val keyTypes: List<KeyType>? = null,
    val enforceBiometric: Boolean? = null,
    val setInvalidatedByBiometricEnrollment: Boolean? = null,
    val useStrongBox: Boolean? = null,
    val useDeviceCredentials: Boolean? = null,
    val decryptionAlgorithms: List<DecryptionAlgorithm>? = null,
    val promptSubtitle: String? = null,
    val promptDescription: String? = null,
    val cancelButtonText: String? = null,
    val fallbackButtonText: String? = null,
    val failIfExists: Boolean? = null,
    val requireAuthentication: Boolean? = null,
    val attestationChallenge: ByteArray? = null,
    val attestationMode: AttestationMode? = null
)

internal data class CreateSignatureConfig(
    val promptSubtitle: String? = null,
    val promptDescription: String? = null,
    val cancelButtonText: String? = null,
    val fallbackButtonText: String? = null,
    val allowDeviceCredentials: Boolean? = null
)

internal data class DecryptConfig(
    val promptSubtitle: String? = null,
    val promptDescription: String? = null,
    val cancelButtonText: String? = null,
    val fallbackButtonText: String? = null,
    val allowDeviceCredentials: Boolean? = null,
    val info: ByteArray? = null
)

internal data class SimplePromptConfig(
    val subtitle: String? = null,
    val description: String? = null,
    val cancelButtonText: String? = null,
    val fallbackButtonText: String? = null,
    val allowDeviceCredentials: Boolean? = null,
    val biometricStrength: BiometricStrength? = null
)

internal data class SimplePromptResult(
    val success: Boolean? = null,
    val error: String? = null,
    val code: BiometricError? = null,
    val authenticationType: AuthenticationType? = null
)
