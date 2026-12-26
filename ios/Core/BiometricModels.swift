import Foundation

// Swift values stay independent of React Native. Enum raw values are the
// case-sensitive names exposed by the TypeScript API.
enum AuthenticationType: String { case credential, biometric, unknown }
enum BiometricType: String { case face, fingerprint }
enum BiometricStrength: String { case strong, weak }

enum BiometricError: String {
    case success, userCanceled, notAvailable, notEnrolled, lockedOut, lockedOutPermanent
    case keyNotFound, keyInvalidated, unknown, invalidInput, notSupported, systemCanceled
    case promptError, keyAlreadyExists, passcodeNotSet, authenticationFailed, notInteractive
    case userFallback
}

enum KeySecurityLevel: String { case secureEnclave, software }

enum KeyType: String, CaseIterable {
    case rsa2048, ecdsaP256, rsa3072, ecdsaP384, mlDsa65, mlDsa87
}

enum AttestationMode: String {
    case enforceOnChallenge, enforceOnChallengeIfSupported, preferred, disabled
}

enum DecryptionAlgorithm: String, CaseIterable { case classical, xWing }
enum KeyFormat: String { case base64, pem, hex, raw }
enum SignatureFormat: String { case base64, hex, raw }
enum PayloadFormat: String { case base64, hex, raw }

/// Inventory and inspection errors must not look like missing keys.
struct KeyStoreUnavailable: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

struct BiometricAvailability {
    let canAuthenticate: Bool
    let hasEnrolledBiometrics: Bool
    let availableBiometrics: [BiometricType]
    let reason: String?
}

struct CreateKeysConfig {
    var keyTypes: [KeyType]?
    var enforceBiometric: Bool?
    var setInvalidatedByBiometricEnrollment: Bool?
    var useDeviceCredentials: Bool?
    var decryptionAlgorithms: [DecryptionAlgorithm]?
    var cancelButtonText: String?
    var fallbackButtonText: String?
    var failIfExists: Bool?
    var requireAuthentication: Bool?
    var attestationChallenge: Data?
    var attestationMode: AttestationMode?
}

struct CreateSignatureConfig {
    var cancelButtonText: String?
    var fallbackButtonText: String?
    var allowDeviceCredentials: Bool?
}

struct DecryptConfig {
    var cancelButtonText: String?
    var fallbackButtonText: String?
    var allowDeviceCredentials: Bool?
    var info: Data?
}

struct SimplePromptConfig {
    var cancelButtonText: String?
    var fallbackButtonText: String?
    var allowDeviceCredentials: Bool?
}

struct KeyCreationResult {
    var publicKey: String?
    var publicKeyBytes: Data?
    var error: String?
    var code: BiometricError
    var keyType: KeyType?
    var decryptingPublicKey: String?
    var decryptionAlgorithm: DecryptionAlgorithm?
    var isHybridMode: Bool?
    var authenticationType: AuthenticationType?
    var attestationErrorCode: BiometricError?
    var attestationError: String?
    var securityLevel: KeySecurityLevel?
}

struct SignatureResult {
    var signature: String?
    var signatureBytes: Data?
    var publicKey: String?
    var error: String?
    var code: BiometricError
    var keyType: KeyType?
    var authenticationType: AuthenticationType?
}

struct DecryptResult {
    var decryptedData: String?
    var error: String?
    var code: BiometricError
    var authenticationType: AuthenticationType?
    var decryptedBytes: Data?
}

struct KeyInfo {
    var exists: Bool
    var isValid: Bool?
    var keyType: KeyType?
    var isHybridMode: Bool?
    var publicKey: String?
    var decryptingPublicKey: String?
    var decryptionAlgorithm: DecryptionAlgorithm?
    var securityLevel: KeySecurityLevel?
    var requiresAuthentication: Bool?
    var invalidatedByBiometricEnrollment: Bool?
    var allowsDeviceCredentials: Bool?
}

struct SimplePromptResult {
    var success: Bool
    var error: String?
    var code: BiometricError
    var authenticationType: AuthenticationType?
}
