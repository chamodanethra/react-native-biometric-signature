import Foundation

/// Objective-C compatible promise callbacks. The Swift engine and its tests
/// can run independently of a React Native host.
@objc(BiometricSignatureImpl)
public final class BiometricSignatureImpl: NSObject {
    public typealias Resolve = (Any?) -> Void
    public typealias Reject = (String, String, NSError?) -> Void

    private let engine = BiometricSignatureEngine()

    private func promise<T, U>(
        _ resolve: @escaping Resolve, _ reject: @escaping Reject, _ encode: @escaping (T) -> U
    ) -> (Result<T, Error>) -> Void {
        { result in
            switch result {
            case .success(let value): resolve(encode(value))
            case .failure(let error):
                let code: BiometricError = error is KeyStoreUnavailable ? .notAvailable : .unknown
                reject(code.rawValue, error.localizedDescription, error as NSError)
            }
        }
    }

    private func invalid(_ error: Error, _ resolve: Resolve) {
        resolve(["code": BiometricError.invalidInput.rawValue, "error": error.localizedDescription])
    }

    @objc(biometricAuthAvailable:resolve:reject:)
    public func biometricAuthAvailable(
        _ strength: String, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        engine.biometricAuthAvailable(biometricStrength: BiometricStrength(rawValue: strength),
            completion: promise(resolve, reject, BiometricBridge.result))
    }

    @objc(createKeys:config:keyFormat:promptMessage:resolve:reject:)
    public func createKeys(
        _ alias: String?, config: NSDictionary?, keyFormat: String, promptMessage: String?,
        resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.createKeys(keyAlias: alias, config: BiometricBridge.creation(config),
                keyFormat: BiometricBridge.choice(keyFormat, "keyFormat"), promptMessage: promptMessage,
                completion: promise(resolve, reject, BiometricBridge.result))
        } catch { invalid(error, resolve) }
    }

    @objc(createSignature:keyAlias:config:signatureFormat:keyFormat:promptMessage:resolve:reject:)
    public func createSignature(
        _ payload: String, keyAlias: String?, config: NSDictionary?, signatureFormat: String,
        keyFormat: String, promptMessage: String?, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.createSignature(payload: payload, keyAlias: keyAlias,
                config: CreateSignatureConfig(cancelButtonText: config?["cancelButtonText"] as? String),
                signatureFormat: BiometricBridge.choice(signatureFormat, "signatureFormat"),
                keyFormat: BiometricBridge.choice(keyFormat, "keyFormat"), promptMessage: promptMessage,
                completion: promise(resolve, reject, BiometricBridge.result))
        } catch { invalid(error, resolve) }
    }

    @objc(createSignatureFromBytes:keyAlias:config:signatureFormat:keyFormat:promptMessage:resolve:reject:)
    public func createSignatureFromBytes(
        _ payload: NSArray, keyAlias: String?, config: NSDictionary?, signatureFormat: String,
        keyFormat: String, promptMessage: String?, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.createSignatureFromBytes(payload: BiometricBridge.bytes(payload), keyAlias: keyAlias,
                config: CreateSignatureConfig(cancelButtonText: config?["cancelButtonText"] as? String),
                signatureFormat: BiometricBridge.choice(signatureFormat, "signatureFormat"),
                keyFormat: BiometricBridge.choice(keyFormat, "keyFormat"), promptMessage: promptMessage,
                completion: promise(resolve, reject, BiometricBridge.result))
        } catch { invalid(error, resolve) }
    }

    @objc(decrypt:keyAlias:payloadFormat:config:promptMessage:resolve:reject:)
    public func decrypt(
        _ payload: String, keyAlias: String?, payloadFormat: String, config: NSDictionary?,
        promptMessage: String?, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.decrypt(payload: payload, keyAlias: keyAlias,
                payloadFormat: BiometricBridge.choice(payloadFormat, "payloadFormat"),
                config: BiometricBridge.decryption(config), promptMessage: promptMessage,
                completion: promise(resolve, reject, BiometricBridge.result))
        } catch { invalid(error, resolve) }
    }

    @objc(decryptBytes:keyAlias:config:promptMessage:resolve:reject:)
    public func decryptBytes(
        _ payload: NSArray, keyAlias: String?, config: NSDictionary?, promptMessage: String?,
        resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.decryptBytes(payload: BiometricBridge.bytes(payload), keyAlias: keyAlias,
                config: BiometricBridge.decryption(config), promptMessage: promptMessage,
                completion: promise(resolve, reject, BiometricBridge.result))
        } catch { invalid(error, resolve) }
    }

    @objc(supportedKeyTypes:resolve:reject:)
    public func supportedKeyTypes(
        _ types: NSArray?, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.supportedKeyTypes(typesToCheck: BiometricBridge.choices(types, "typesToCheck"),
                completion: promise(resolve, reject) { $0.map(\.rawValue) })
        } catch { reject("invalidInput", error.localizedDescription, nil) }
    }

    @objc(supportedDecryptionAlgorithms:resolve:reject:)
    public func supportedDecryptionAlgorithms(
        _ algorithms: NSArray?, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.supportedDecryptionAlgorithms(
                algorithmsToCheck: BiometricBridge.choices(algorithms, "algorithmsToCheck"),
                completion: promise(resolve, reject) { $0.map(\.rawValue) })
        } catch { reject("invalidInput", error.localizedDescription, nil) }
    }

    @objc(deleteKeys:resolve:reject:)
    public func deleteKeys(
        _ alias: String?, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        engine.deleteKeys(keyAlias: alias, completion: promise(resolve, reject) { $0 })
    }

    @objc(deleteAllKeys:reject:)
    public func deleteAllKeys(_ resolve: @escaping Resolve, reject: @escaping Reject) {
        engine.deleteAllKeys(completion: promise(resolve, reject) { $0 })
    }

    @objc(listKeyAliases:reject:)
    public func listKeyAliases(_ resolve: @escaping Resolve, reject: @escaping Reject) {
        engine.listKeyAliases(completion: promise(resolve, reject, BiometricBridge.aliases))
    }

    @objc(getKeyInfo:checkValidity:keyFormat:resolve:reject:)
    public func getKeyInfo(
        _ alias: String?, checkValidity: Bool, keyFormat: String,
        resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            try engine.getKeyInfo(keyAlias: alias, checkValidity: checkValidity,
                keyFormat: BiometricBridge.choice(keyFormat, "keyFormat"),
                completion: promise(resolve, reject, BiometricBridge.result))
        } catch { reject("invalidInput", error.localizedDescription, nil) }
    }

    @objc(simplePrompt:config:resolve:reject:)
    public func simplePrompt(
        _ prompt: String, config: NSDictionary?, resolve: @escaping Resolve, reject: @escaping Reject
    ) {
        do {
            let options = try SimplePromptConfig(
                cancelButtonText: config?["cancelButtonText"] as? String,
                allowDeviceCredentials: BiometricBridge.flag(config, "allowDeviceCredentials"))
            engine.simplePrompt(promptMessage: prompt, config: options,
                completion: promise(resolve, reject, BiometricBridge.result))
        } catch { invalid(error, resolve) }
    }

    @objc(isDeviceLockSet:reject:)
    public func isDeviceLockSet(_ resolve: @escaping Resolve, reject: @escaping Reject) {
        engine.isDeviceLockSet(completion: promise(resolve, reject) { $0 })
    }
}
