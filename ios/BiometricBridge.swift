import Foundation

/// React Native carries bytes as arrays of numbers. Reject out-of-range
/// values instead of silently truncating payloads or attestation challenges.
enum BiometricBridge {
    struct InvalidInput: LocalizedError {
        let field: String
        var errorDescription: String? { "Invalid \(field)" }
    }

    static func bytes(_ value: Any, field: String = "payload") throws -> Data {
        guard let array = value as? [NSNumber] else { throw InvalidInput(field: field) }
        var data = Data(capacity: array.count)
        for number in array {
            guard CFGetTypeID(number) != CFBooleanGetTypeID(),
                  let byte = UInt8(exactly: number.doubleValue) else {
                throw InvalidInput(field: field)
            }
            data.append(byte)
        }
        return data
    }

    static func choice<T: RawRepresentable>(_ value: Any, _ field: String) throws -> T where T.RawValue == String {
        guard let name = value as? String, let choice = T(rawValue: name) else {
            throw InvalidInput(field: field)
        }
        return choice
    }

    static func choices<T: RawRepresentable>(_ value: Any?, _ field: String) throws -> [T]? where T.RawValue == String {
        guard let value else { return nil }
        guard let names = value as? [String] else { throw InvalidInput(field: field) }
        return try names.map { try choice($0, field) }
    }

    private static func field(_ config: NSDictionary?, _ name: String) -> Any? {
        let value = config?[name]
        return value is NSNull ? nil : value
    }

    static func flag(_ config: NSDictionary?, _ name: String) throws -> Bool? {
        guard let value = field(config, name) else { return nil }
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else {
            throw InvalidInput(field: name)
        }
        return number.boolValue
    }

    static func creation(_ config: NSDictionary?) throws -> CreateKeysConfig {
        // A stale JS bundle may still pass the 2.x options. Silently
        // ignoring them could replace a key with the wrong algorithm.
        if config?["signatureType"] != nil || config?["enableDecryption"] != nil {
            throw InvalidInput(field: "legacy key options. Use keyTypes and decryptionAlgorithms")
        }
        let mode: AttestationMode? = try field(config, "attestationMode").map { try choice($0, "attestationMode") }
        let challenge = mode == .disabled ? nil : field(config, "attestationChallenge")
        return try CreateKeysConfig(
            keyTypes: choices(field(config, "keyTypes"), "keyTypes"),
            enforceBiometric: flag(config, "enforceBiometric"),
            setInvalidatedByBiometricEnrollment: flag(config, "setInvalidatedByBiometricEnrollment"),
            useDeviceCredentials: flag(config, "useDeviceCredentials"),
            decryptionAlgorithms: choices(field(config, "decryptionAlgorithms"), "decryptionAlgorithms"),
            cancelButtonText: config?["cancelButtonText"] as? String,
            fallbackButtonText: config?["fallbackButtonText"] as? String,
            failIfExists: flag(config, "failIfExists"),
            requireAuthentication: flag(config, "requireAuthentication"),
            attestationChallenge: challenge.map { try bytes($0, field: "attestationChallenge") },
            attestationMode: mode)
    }

    static func signing(_ config: NSDictionary?) throws -> CreateSignatureConfig {
        try CreateSignatureConfig(
            cancelButtonText: config?["cancelButtonText"] as? String,
            fallbackButtonText: config?["fallbackButtonText"] as? String,
            allowDeviceCredentials: flag(config, "allowDeviceCredentials"))
    }

    static func decryption(_ config: NSDictionary?) throws -> DecryptConfig {
        try DecryptConfig(
            cancelButtonText: config?["cancelButtonText"] as? String,
            fallbackButtonText: config?["fallbackButtonText"] as? String,
            allowDeviceCredentials: flag(config, "allowDeviceCredentials"),
            info: field(config, "info").map { try bytes($0, field: "info") })
    }

    static func simplePrompt(_ config: NSDictionary?) throws -> SimplePromptConfig {
        try SimplePromptConfig(
            cancelButtonText: config?["cancelButtonText"] as? String,
            fallbackButtonText: config?["fallbackButtonText"] as? String,
            allowDeviceCredentials: flag(config, "allowDeviceCredentials"))
    }

    static func aliases(_ values: [String?]) -> [Any] {
        values.map { ($0 as Any?) ?? NSNull() }
    }

    // Explicit dictionaries keep Data, optional values and Swift enums out
    // of the JS bridge. In particular, a null alias must survive a round trip.
    static func result(_ value: BiometricAvailability) -> [String: Any] {
        var result: [String: Any] = [
            "canAuthenticate": value.canAuthenticate,
            "hasEnrolledBiometrics": value.hasEnrolledBiometrics,
            "availableBiometrics": value.availableBiometrics.map(\.rawValue),
            "biometricHardware": NSNull()
        ]
        result["reason"] = value.reason
        return result
    }

    static func result(_ value: KeyCreationResult) -> [String: Any] {
        var result: [String: Any] = ["code": value.code.rawValue]
        result["error"] = value.error
        result["publicKey"] = value.publicKey
        result["publicKeyBytes"] = value.publicKeyBytes.map { Array($0) }
        result["keyType"] = value.keyType?.rawValue
        result["decryptingPublicKey"] = value.decryptingPublicKey
        result["decryptionAlgorithm"] = value.decryptionAlgorithm?.rawValue
        result["isHybridMode"] = value.isHybridMode
        result["authenticationType"] = value.authenticationType?.rawValue
        result["attestationErrorCode"] = value.attestationErrorCode?.rawValue
        result["attestationError"] = value.attestationError
        result["securityLevel"] = value.securityLevel?.rawValue
        return result
    }

    static func result(_ value: SignatureResult) -> [String: Any] {
        var result: [String: Any] = ["code": value.code.rawValue]
        result["error"] = value.error
        result["signature"] = value.signature
        result["signatureBytes"] = value.signatureBytes.map { Array($0) }
        result["publicKey"] = value.publicKey
        result["keyType"] = value.keyType?.rawValue
        result["authenticationType"] = value.authenticationType?.rawValue
        return result
    }

    static func result(_ value: DecryptResult) -> [String: Any] {
        var result: [String: Any] = ["code": value.code.rawValue]
        result["error"] = value.error
        result["decryptedData"] = value.decryptedData
        result["decryptedBytes"] = value.decryptedBytes.map { Array($0) }
        result["authenticationType"] = value.authenticationType?.rawValue
        return result
    }

    static func result(_ value: KeyInfo) -> [String: Any] {
        var result: [String: Any] = ["exists": value.exists]
        result["isValid"] = value.isValid
        result["keyType"] = value.keyType?.rawValue
        result["isHybridMode"] = value.isHybridMode
        result["publicKey"] = value.publicKey
        result["decryptingPublicKey"] = value.decryptingPublicKey
        result["decryptionAlgorithm"] = value.decryptionAlgorithm?.rawValue
        result["securityLevel"] = value.securityLevel?.rawValue
        if value.exists {
            result["requiresAuthentication"] = (value.requiresAuthentication as Any?) ?? NSNull()
            result["invalidatedByBiometricEnrollment"] = (value.invalidatedByBiometricEnrollment as Any?) ?? NSNull()
            result["allowsDeviceCredentials"] = (value.allowsDeviceCredentials as Any?) ?? NSNull()
        }
        return result
    }

    static func result(_ value: SimplePromptResult) -> [String: Any] {
        var result: [String: Any] = ["success": value.success, "code": value.code.rawValue]
        result["error"] = value.error
        result["authenticationType"] = value.authenticationType?.rawValue
        return result
    }
}
