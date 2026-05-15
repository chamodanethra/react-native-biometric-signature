import Foundation
import LocalAuthentication
import React
import Security

@objc(BiometricSignatureImpl)
final class BiometricSignatureImpl: NSObject {
  private let defaultKeyAlias = "com.visionflutter.biometric_signature.default_key"
  private let defaultAliasPrefix = "com.visionflutter.biometric_signature"
  private let decryptAliasSuffix = ".decrypt"
  private let rsaWrapAliasSuffix = ".rsa_wrap"
  private let wrappedRsaPrivateKeySuffix = ".wrapped_rsa_private_key"
  private let defaults = UserDefaults.standard
  private let managedAliasesKey = "react_native_biometric_signature.managed_aliases"
  private let metadataPrefix = "react_native_biometric_signature.metadata"

  @objc(biometricAuthAvailable:rejecter:)
  func biometricAuthAvailable(
    _ resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    let context = LAContext()
    var error: NSError?
    let canAuthenticate = context.canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics,
      error: &error
    )

    var result: [String: Any] = [
      "canAuthenticate": canAuthenticate,
      "hasEnrolledBiometrics": canAuthenticate,
      "availableBiometrics": canAuthenticate ? [biometricType(context)] : ["unavailable"],
    ]

    if let error, !canAuthenticate {
      result["reason"] = error.localizedDescription
    }

    resolve(result)
  }

  @objc(createKeys:config:keyFormat:promptMessage:resolver:rejecter:)
  func createKeys(
    _ keyAlias: String?,
    config: NSDictionary?,
    keyFormat: String,
    promptMessage: String?,
    resolver resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    let alias = normalizeAlias(keyAlias)
    let signatureType = config?.string("signatureType") ?? "ecdsa"
    let failIfExists = config?.bool("failIfExists") ?? false
    let invalidatedByEnrollment =
      config?.bool("setInvalidatedByBiometricEnrollment") ?? true
    let useDeviceCredentials = config?.bool("useDeviceCredentials") ?? false
    let enableDecryption = config?.bool("enableDecryption") ?? false

    do {
      if keyExists(alias), failIfExists {
        resolve(errorMap("keyAlreadyExists", "A biometric key already exists for '\(alias)'."))
        return
      }

      let requestedMode = signatureType == "rsa" ? "hybridRsa" : "ec"
      let signingMetadata: KeyMetadata
      if
        let metadata = loadMetadata(alias),
        metadata.mode == requestedMode,
        keyMaterialExists(alias: alias, metadata: metadata)
      {
        signingMetadata = metadata
      } else {
        if signatureType == "rsa" {
          signingMetadata = try createHybridRsaKey(
            alias: alias,
            useDeviceCredentials: useDeviceCredentials,
            invalidatedByEnrollment: invalidatedByEnrollment,
            enableDecryption: enableDecryption
          )
        } else {
          let privateKey = try createEcSigningKey(
            alias: alias,
            useDeviceCredentials: useDeviceCredentials,
            invalidatedByEnrollment: invalidatedByEnrollment
          )
          let publicData = try publicKeyData(for: privateKey, signatureType: signatureType)
          signingMetadata = KeyMetadata(
            publicKeyData: publicData,
            algorithm: ecdsaSignatureAlgorithm,
            keySize: 256,
            isHybridMode: false,
            decryptingPublicKeyData: enableDecryption ? publicData : nil,
            decryptingAlgorithm: enableDecryption ? eciesDecryptAlgorithm : nil,
            decryptingKeySize: enableDecryption ? 256 : nil,
            mode: "ec"
          )
          saveMetadata(signingMetadata, alias: alias)
        }
      }

      var metadata = signingMetadata
      if enableDecryption, metadata.decryptingPublicKeyData == nil {
        metadata.decryptingPublicKeyData = metadata.publicKeyData
        metadata.decryptingAlgorithm = signatureType == "rsa" ? rsaDecryptAlgorithm : eciesDecryptAlgorithm
        metadata.decryptingKeySize = metadata.keySize
        saveMetadata(metadata, alias: alias)
      }

      rememberAlias(alias)

      var result: [String: Any] = [
        "algorithm": metadata.algorithm,
        "keySize": metadata.keySize,
        "isHybridMode": metadata.isHybridMode,
        "authenticationType": "unknown",
      ]
      putPublicKey(metadata.publicKeyData, into: &result, format: keyFormat, stringKey: "publicKey", bytesKey: "publicKeyBytes")

      if let decryptingPublicKeyData = metadata.decryptingPublicKeyData {
        putPublicKey(
          decryptingPublicKeyData,
          into: &result,
          format: keyFormat,
          stringKey: "decryptingPublicKey",
          bytesKey: "decryptingPublicKeyBytes"
        )
        result["decryptingAlgorithm"] = metadata.decryptingAlgorithm
        result["decryptingKeySize"] = metadata.decryptingKeySize
      }

      resolve(result)
    } catch {
      resolve(errorMap(normalizeSecurityError(error), error.localizedDescription))
    }
  }

  @objc(createSignature:keyAlias:config:signatureFormat:keyFormat:promptMessage:resolver:rejecter:)
  func createSignature(
    _ payload: String,
    keyAlias: String?,
    config: NSDictionary?,
    signatureFormat: String,
    keyFormat: String,
    promptMessage: String?,
    resolver resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    let alias = normalizeAlias(keyAlias)
    let reason = promptMessage ?? "Authenticate to create a signature"

    do {
      let metadata = loadMetadata(alias)
      let privateKey = try privateKeyForSigning(alias: alias, metadata: metadata, prompt: reason)
      guard let privateKey else {
        resolve(errorMap("keyNotFound", "No biometric key exists for '\(alias)'."))
        return
      }

      let algorithm = signatureAlgorithm(for: privateKey)
      guard SecKeyIsAlgorithmSupported(privateKey, .sign, algorithm.secKeyAlgorithm) else {
        resolve(errorMap("notSupported", "The key does not support \(algorithm.name)."))
        return
      }

      var error: Unmanaged<CFError>?
      guard
        let signature = SecKeyCreateSignature(
          privateKey,
          algorithm.secKeyAlgorithm,
          Data(payload.utf8) as CFData,
          &error
        ) as Data?
      else {
        throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
      }

      var result: [String: Any] = [
        "algorithm": algorithm.name,
        "keySize": algorithm.name == rsaSignatureAlgorithm ? 2048 : 256,
        "authenticationType": "biometric",
      ]
      putEncodedBytes(signature, into: &result, format: signatureFormat, stringKey: "signature", bytesKey: "signatureBytes")
      if let metadata {
        putPublicKey(metadata.publicKeyData, into: &result, format: keyFormat, stringKey: "publicKey", bytesKey: "publicKeyBytes")
      }
      resolve(result)
    } catch {
      resolve(errorMap(normalizeSecurityError(error), error.localizedDescription))
    }
  }

  @objc(decrypt:keyAlias:payloadFormat:config:promptMessage:resolver:rejecter:)
  func decrypt(
    _ payload: String,
    keyAlias: String?,
    payloadFormat: String,
    config: NSDictionary?,
    promptMessage: String?,
    resolver resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    let alias = normalizeAlias(keyAlias)
    let reason = promptMessage ?? "Authenticate to decrypt"

    do {
      let metadata = loadMetadata(alias)
      let privateKey = try privateKeyForDecryption(alias: alias, metadata: metadata, prompt: reason)
      guard let privateKey else {
        resolve(errorMap("keyNotFound", "No decrypting key exists for '\(alias)'."))
        return
      }

      let encryptedData = try decodePayload(payload, format: payloadFormat)
      let algorithm: SecKeyAlgorithm
      if metadata?.mode == "ec" {
        algorithm = .eciesEncryptionStandardX963SHA256AESGCM
      } else {
        algorithm = .rsaEncryptionOAEPSHA256
      }
      guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, algorithm) else {
        resolve(errorMap("notSupported", "The key does not support this decryption algorithm."))
        return
      }

      var error: Unmanaged<CFError>?
      guard
        let decrypted = SecKeyCreateDecryptedData(
          privateKey,
          algorithm,
          encryptedData as CFData,
          &error
        ) as Data?,
        let text = String(data: decrypted, encoding: .utf8)
      else {
        throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
      }

      resolve([
        "decryptedData": text,
        "authenticationType": "biometric",
      ])
    } catch {
      resolve(errorMap(normalizeSecurityError(error), error.localizedDescription))
    }
  }

  @objc(deleteKeys:resolver:rejecter:)
  func deleteKeys(
    _ keyAlias: String?,
    resolver resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    let alias = normalizeAlias(keyAlias)
    let removedSigningKey = deleteKey(alias)
    let removedWrappingKey = deleteKey(rsaWrapAlias(alias))
    let removedDecryptingKey = deleteKey(decryptAlias(alias))
    let removedWrappedRsaKey = deleteGenericData(wrappedRsaPrivateKeyAlias(alias))
    removeMetadata(alias)
    removeMetadata(decryptAlias(alias))
    forgetAlias(alias)
    resolve(removedSigningKey || removedWrappingKey || removedDecryptingKey || removedWrappedRsaKey)
  }

  @objc(deleteAllKeys:rejecter:)
  func deleteAllKeys(
    _ resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    managedAliases().forEach { alias in
      _ = deleteKey(alias)
      _ = deleteKey(rsaWrapAlias(alias))
      _ = deleteKey(decryptAlias(alias))
      _ = deleteGenericData(wrappedRsaPrivateKeyAlias(alias))
      removeMetadata(alias)
      removeMetadata(decryptAlias(alias))
    }
    managedAliases().filter { $0.hasPrefix(defaultAliasPrefix) }.forEach { alias in
      _ = deleteKey(alias)
      removeMetadata(alias)
    }
    defaults.removeObject(forKey: managedAliasesKey)
    resolve(true)
  }

  @objc(getKeyInfo:checkValidity:keyFormat:resolver:rejecter:)
  func getKeyInfo(
    _ keyAlias: String?,
    checkValidity: Bool,
    keyFormat: String,
    resolver resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    let alias = normalizeAlias(keyAlias)
    let metadata = loadMetadata(alias)
    let exists = keyMaterialExists(alias: alias, metadata: metadata)
    var result: [String: Any] = ["exists": exists]

    guard exists else {
      result["isValid"] = false
      resolve(result)
      return
    }

    if let metadata {
      result["algorithm"] = metadata.algorithm
      result["keySize"] = metadata.keySize
      result["isHybridMode"] = metadata.isHybridMode
      putPublicKey(metadata.publicKeyData, into: &result, format: keyFormat, stringKey: "publicKey", bytesKey: "publicKeyBytes")

      if let decryptingPublicKeyData = metadata.decryptingPublicKeyData {
        putPublicKey(
          decryptingPublicKeyData,
          into: &result,
          format: keyFormat,
          stringKey: "decryptingPublicKey",
          bytesKey: "decryptingPublicKeyBytes"
        )
        result["decryptingAlgorithm"] = metadata.decryptingAlgorithm
        result["decryptingKeySize"] = metadata.decryptingKeySize
      }
    }

    if checkValidity {
      do {
        if metadata?.mode == "hybridRsa" {
          _ = try copyPrivateKey(alias: rsaWrapAlias(alias), prompt: nil, allowUI: false)
        } else {
          _ = try copyPrivateKey(alias: alias, prompt: nil, allowUI: false)
        }
        result["isValid"] = true
      } catch let error as NSError where error.code == Int(errSecInteractionNotAllowed) {
        result["isValid"] = true
      } catch {
        result["isValid"] = false
      }
    }

    resolve(result)
  }

  @objc(simplePrompt:config:resolver:rejecter:)
  func simplePrompt(
    _ promptMessage: String,
    config: NSDictionary?,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    let context = LAContext()
    context.localizedCancelTitle = config?.string("cancelButtonText")
    let allowDeviceCredentials = config?.bool("allowDeviceCredentials") ?? false
    let policy: LAPolicy = allowDeviceCredentials
      ? .deviceOwnerAuthentication
      : .deviceOwnerAuthenticationWithBiometrics

    context.evaluatePolicy(policy, localizedReason: promptMessage) { success, error in
      if success {
        resolve([
          "success": true,
          "code": "success",
          "authenticationType": "biometric",
        ])
        return
      }

      resolve(self.errorMap(
        self.normalizeSecurityError(error ?? BiometricSignatureError.operationFailed),
        error?.localizedDescription ?? "Authentication failed."
      ))
    }
  }

  @objc(isDeviceLockSet:rejecter:)
  func isDeviceLockSet(
    _ resolve: RCTPromiseResolveBlock,
    rejecter reject: RCTPromiseRejectBlock
  ) {
    let context = LAContext()
    var error: NSError?
    resolve(context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error))
  }

  private func createEcSigningKey(
    alias: String,
    useDeviceCredentials: Bool,
    invalidatedByEnrollment: Bool
  ) throws -> SecKey {
    deleteKey(alias)
    return try createKey(
      alias: alias,
      keyType: kSecAttrKeyTypeECSECPrimeRandom,
      keySize: 256,
      useSecureEnclave: true,
      useDeviceCredentials: useDeviceCredentials,
      invalidatedByEnrollment: invalidatedByEnrollment
    )
  }

  private func createHybridRsaKey(
    alias: String,
    useDeviceCredentials: Bool,
    invalidatedByEnrollment: Bool,
    enableDecryption: Bool
  ) throws -> KeyMetadata {
    deleteKey(alias)
    deleteKey(rsaWrapAlias(alias))
    _ = deleteGenericData(wrappedRsaPrivateKeyAlias(alias))

    let wrappingKey = try createKey(
      alias: rsaWrapAlias(alias),
      keyType: kSecAttrKeyTypeECSECPrimeRandom,
      keySize: 256,
      useSecureEnclave: true,
      useDeviceCredentials: useDeviceCredentials,
      invalidatedByEnrollment: invalidatedByEnrollment
    )
    let rsaPrivateKey = try createSoftwareRsaKey()
    let rsaPrivateKeyData = try externalRepresentation(rsaPrivateKey)
    let rsaPublicKeyData = try publicKeyData(for: rsaPrivateKey, signatureType: "rsa")

    guard let wrappingPublicKey = SecKeyCopyPublicKey(wrappingKey) else {
      throw BiometricSignatureError.operationFailed
    }
    var error: Unmanaged<CFError>?
    guard
      let wrappedPrivateKey = SecKeyCreateEncryptedData(
        wrappingPublicKey,
        .eciesEncryptionStandardX963SHA256AESGCM,
        rsaPrivateKeyData as CFData,
        &error
      ) as Data?
    else {
      throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }

    try saveGenericData(wrappedPrivateKey, alias: wrappedRsaPrivateKeyAlias(alias))

    let metadata = KeyMetadata(
      publicKeyData: rsaPublicKeyData,
      algorithm: rsaSignatureAlgorithm,
      keySize: 2048,
      isHybridMode: true,
      decryptingPublicKeyData: enableDecryption ? rsaPublicKeyData : nil,
      decryptingAlgorithm: enableDecryption ? rsaDecryptAlgorithm : nil,
      decryptingKeySize: enableDecryption ? 2048 : nil,
      mode: "hybridRsa"
    )
    saveMetadata(metadata, alias: alias)
    return metadata
  }

  private func createSoftwareRsaKey() throws -> SecKey {
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
      kSecAttrKeySizeInBits as String: 2048,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: false,
      ],
    ]

    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }

    return key
  }

  private func createKey(
    alias: String,
    keyType: CFString,
    keySize: Int,
    useSecureEnclave: Bool,
    useDeviceCredentials: Bool,
    invalidatedByEnrollment: Bool
  ) throws -> SecKey {
    var accessError: Unmanaged<CFError>?
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    if useDeviceCredentials {
      flags.insert(.userPresence)
    } else if invalidatedByEnrollment {
      flags.insert(.biometryCurrentSet)
    } else {
      flags.insert(.biometryAny)
    }

    guard
      let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        flags,
        &accessError
      )
    else {
      throw accessError?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }

    let privateKeyAttributes: [String: Any] = [
      kSecAttrIsPermanent as String: true,
      kSecAttrApplicationTag as String: tagData(alias),
      kSecAttrAccessControl as String: access,
    ]

    var attributes: [String: Any] = [
      kSecAttrKeyType as String: keyType,
      kSecAttrKeySizeInBits as String: keySize,
      kSecPrivateKeyAttrs as String: privateKeyAttributes,
    ]

    if useSecureEnclave {
      attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
    }

    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }

    return key
  }

  private func copyPrivateKey(
    alias: String,
    prompt: String?,
    allowUI: Bool
  ) throws -> SecKey? {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tagData(alias),
      kSecReturnRef as String: true,
    ]

    if allowUI {
      query[kSecUseOperationPrompt as String] = prompt ?? "Authenticate"
    } else {
      query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
    }

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      return nil
    }
    if status != errSecSuccess {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }

    // CFTypeRef -> SecKey is a bridged cast that always compile-succeeds, so
    // verify the actual CF type at runtime before unwrapping. Guards against
    // corrupted Keychain entries that yield a non-SecKey object.
    guard let cfItem = item, CFGetTypeID(cfItem) == SecKeyGetTypeID() else {
      throw NSError(
        domain: NSOSStatusErrorDomain,
        code: Int(errSecInvalidItemRef),
        userInfo: [NSLocalizedDescriptionKey: "Keychain returned non-SecKey item for alias \(alias)"]
      )
    }
    return (cfItem as! SecKey)
  }

  private func privateKeyForSigning(
    alias: String,
    metadata: KeyMetadata?,
    prompt: String
  ) throws -> SecKey? {
    if metadata?.mode == "hybridRsa" {
      return try unwrapHybridRsaPrivateKey(alias: alias, prompt: prompt)
    }

    return try copyPrivateKey(alias: alias, prompt: prompt, allowUI: true)
  }

  private func privateKeyForDecryption(
    alias: String,
    metadata: KeyMetadata?,
    prompt: String
  ) throws -> SecKey? {
    if metadata?.mode == "hybridRsa" {
      return try unwrapHybridRsaPrivateKey(alias: alias, prompt: prompt)
    }

    guard metadata?.decryptingPublicKeyData != nil else {
      return nil
    }
    return try copyPrivateKey(alias: alias, prompt: prompt, allowUI: true)
  }

  private func unwrapHybridRsaPrivateKey(alias: String, prompt: String) throws -> SecKey? {
    guard let wrappedPrivateKey = loadGenericData(alias: wrappedRsaPrivateKeyAlias(alias)) else {
      return nil
    }
    guard let wrappingKey = try copyPrivateKey(alias: rsaWrapAlias(alias), prompt: prompt, allowUI: true) else {
      return nil
    }

    var error: Unmanaged<CFError>?
    guard
      let privateKeyData = SecKeyCreateDecryptedData(
        wrappingKey,
        .eciesEncryptionStandardX963SHA256AESGCM,
        wrappedPrivateKey as CFData,
        &error
      ) as Data?
    else {
      throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }

    return try importRsaPrivateKey(privateKeyData)
  }

  private func importRsaPrivateKey(_ data: Data) throws -> SecKey {
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
      kSecAttrKeySizeInBits as String: 2048,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(data as CFData, attributes as CFDictionary, &error) else {
      throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }
    return key
  }

  private func externalRepresentation(_ key: SecKey) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
      throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }
    return data
  }

  private func keyMaterialExists(alias: String, metadata: KeyMetadata?) -> Bool {
    guard let metadata else {
      return keyExists(alias)
    }

    if metadata.mode == "hybridRsa" {
      return keyExists(rsaWrapAlias(alias)) &&
        loadGenericData(alias: wrappedRsaPrivateKeyAlias(alias)) != nil
    }

    return keyExists(alias)
  }

  private func keyExists(_ alias: String) -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tagData(alias),
      kSecReturnAttributes as String: true,
      kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  @discardableResult
  private func deleteKey(_ alias: String) -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tagData(alias),
    ]
    let status = SecItemDelete(query as CFDictionary)
    return status == errSecSuccess
  }

  private func saveGenericData(_ data: Data, alias: String) throws {
    _ = deleteGenericData(alias)
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: metadataPrefix,
      kSecAttrAccount as String: alias,
      kSecValueData as String: data,
      kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    ]
    let status = SecItemAdd(query as CFDictionary, nil)
    if status != errSecSuccess {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
  }

  private func loadGenericData(alias: String) -> Data? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: metadataPrefix,
      kSecAttrAccount as String: alias,
      kSecReturnData as String: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess else {
      return nil
    }
    return item as? Data
  }

  @discardableResult
  private func deleteGenericData(_ alias: String) -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: metadataPrefix,
      kSecAttrAccount as String: alias,
    ]
    return SecItemDelete(query as CFDictionary) == errSecSuccess
  }

  private func publicKeyData(for privateKey: SecKey, signatureType: String) throws -> Data {
    guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
      throw BiometricSignatureError.operationFailed
    }

    var error: Unmanaged<CFError>?
    guard let external = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
      throw error?.takeRetainedValue() as Error? ?? BiometricSignatureError.operationFailed
    }

    return signatureType == "rsa" ? wrapRsaPublicKey(external) : wrapEcP256PublicKey(external)
  }

  private func signatureAlgorithm(_ signatureType: String) -> String {
    signatureType == "rsa" ? rsaSignatureAlgorithm : ecdsaSignatureAlgorithm
  }

  private func signatureAlgorithm(for key: SecKey) -> SignatureAlgorithm {
    let attributes = SecKeyCopyAttributes(key) as? [CFString: Any]
    let keyType = attributes?[kSecAttrKeyType] as? String
    if keyType == (kSecAttrKeyTypeRSA as String) {
      return SignatureAlgorithm(
        name: rsaSignatureAlgorithm,
        secKeyAlgorithm: .rsaSignatureMessagePKCS1v15SHA256
      )
    }

    return SignatureAlgorithm(
      name: ecdsaSignatureAlgorithm,
      secKeyAlgorithm: .ecdsaSignatureMessageX962SHA256
    )
  }

  private func biometricType(_ context: LAContext) -> String {
    switch context.biometryType {
    case .faceID:
      return "face"
    case .opticID:
      return "face"
    case .touchID:
      return "fingerprint"
    case .none:
      return "unavailable"
    @unknown default:
      return "unavailable"
    }
  }

  private func normalizeSecurityError(_ error: Error) -> String {
    let nsError = error as NSError

    if nsError.domain == LAError.errorDomain, let laError = LAError.Code(rawValue: nsError.code) {
      switch laError {
      case .userCancel, .userFallback, .appCancel:
        return "userCanceled"
      case .systemCancel:
        return "systemCanceled"
      case .biometryLockout:
        return isBiometryPermanentlyLockedOut() ? "lockedOutPermanent" : "lockedOut"
      case .biometryNotAvailable:
        return "notAvailable"
      case .biometryNotEnrolled:
        return "notEnrolled"
      case .passcodeNotSet:
        return "passcodeNotSet"
      case .authenticationFailed:
        return "promptError"
      default:
        return "unknown"
      }
    }

    if nsError.domain == NSOSStatusErrorDomain {
      switch OSStatus(nsError.code) {
      case errSecItemNotFound:
        return "keyNotFound"
      case errSecAuthFailed:
        return "promptError"
      case errSecInteractionNotAllowed:
        return "promptError"
      case errSecParam:
        return "invalidInput"
      default:
        return "unknown"
      }
    }

    return "unknown"
  }

  /// Apple's LAError surfaces a single `biometryLockout` code; the lockout is
  /// "permanent" (in the sense that it requires the user to re-authenticate
  /// with the device passcode) when a follow-up policy evaluation still reports
  /// the same lockout. This is the closest iOS equivalent to Android's
  /// `BiometricPrompt.ERROR_LOCKOUT_PERMANENT`.
  private func isBiometryPermanentlyLockedOut() -> Bool {
    let context = LAContext()
    var canEvaluateError: NSError?
    let canEvaluate = context.canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics,
      error: &canEvaluateError
    )

    if canEvaluate {
      return false
    }

    guard
      let nsError = canEvaluateError,
      nsError.domain == LAError.errorDomain,
      let laError = LAError.Code(rawValue: nsError.code)
    else {
      return false
    }

    return laError == .biometryLockout
  }

  private func errorMap(_ code: String, _ message: String) -> [String: Any] {
    ["code": code, "error": message]
  }

  private func putPublicKey(
    _ data: Data,
    into result: inout [String: Any],
    format: String,
    stringKey: String,
    bytesKey: String
  ) {
    putEncodedBytes(data, into: &result, format: format, stringKey: stringKey, bytesKey: bytesKey, publicKey: true)
  }

  private func putEncodedBytes(
    _ data: Data,
    into result: inout [String: Any],
    format: String,
    stringKey: String,
    bytesKey: String,
    publicKey: Bool = false
  ) {
    switch format {
    case "raw":
      result[bytesKey] = Array(data)
    case "hex":
      result[stringKey] = data.map { String(format: "%02x", $0) }.joined()
    case "pem":
      result[stringKey] = publicKey ? pem(data) : data.base64EncodedString()
    default:
      result[stringKey] = data.base64EncodedString()
    }
  }

  private func decodePayload(_ payload: String, format: String) throws -> Data {
    switch format {
    case "raw":
      return Data(payload.utf8)
    case "hex":
      var data = Data()
      var index = payload.startIndex
      while index < payload.endIndex {
        let nextIndex = payload.index(index, offsetBy: 2, limitedBy: payload.endIndex) ?? payload.endIndex
        guard nextIndex <= payload.endIndex else {
          throw BiometricSignatureError.invalidInput
        }
        let byteString = payload[index..<nextIndex]
        guard let byte = UInt8(byteString, radix: 16) else {
          throw BiometricSignatureError.invalidInput
        }
        data.append(byte)
        index = nextIndex
      }
      return data
    default:
      guard let data = Data(base64Encoded: payload) else {
        throw BiometricSignatureError.invalidInput
      }
      return data
    }
  }

  private func pem(_ data: Data) -> String {
    let body = data
      .base64EncodedString()
      .chunked(into: 64)
      .joined(separator: "\n")
    return "-----BEGIN PUBLIC KEY-----\n\(body)\n-----END PUBLIC KEY-----"
  }

  private func wrapEcP256PublicKey(_ rawKey: Data) -> Data {
    Data([
      0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
      0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
      0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
      0x42, 0x00,
    ]) + rawKey
  }

  private func wrapRsaPublicKey(_ pkcs1: Data) -> Data {
    let algorithmIdentifier = Data([
      0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48,
      0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ])
    let bitString = Data([0x03]) + derLength(pkcs1.count + 1) + Data([0x00]) + pkcs1
    let sequence = algorithmIdentifier + bitString
    return Data([0x30]) + derLength(sequence.count) + sequence
  }

  private func derLength(_ length: Int) -> Data {
    if length < 0x80 {
      return Data([UInt8(length)])
    }

    var value = length
    var bytes: [UInt8] = []
    while value > 0 {
      bytes.insert(UInt8(value & 0xff), at: 0)
      value >>= 8
    }
    return Data([0x80 | UInt8(bytes.count)] + bytes)
  }

  private func normalizeAlias(_ keyAlias: String?) -> String {
    guard let keyAlias, !keyAlias.isEmpty else {
      return defaultKeyAlias
    }

    return keyAlias
  }

  private func decryptAlias(_ alias: String) -> String {
    "\(alias)\(decryptAliasSuffix)"
  }

  private func rsaWrapAlias(_ alias: String) -> String {
    "\(alias)\(rsaWrapAliasSuffix)"
  }

  private func wrappedRsaPrivateKeyAlias(_ alias: String) -> String {
    "\(alias)\(wrappedRsaPrivateKeySuffix)"
  }

  private func tagData(_ alias: String) -> Data {
    Data(alias.utf8)
  }

  private func rememberAlias(_ alias: String) {
    var aliases = Set(managedAliases())
    aliases.insert(alias)
    defaults.set(Array(aliases), forKey: managedAliasesKey)
  }

  private func forgetAlias(_ alias: String) {
    var aliases = Set(managedAliases())
    aliases.remove(alias)
    defaults.set(Array(aliases), forKey: managedAliasesKey)
  }

  private func managedAliases() -> [String] {
    defaults.stringArray(forKey: managedAliasesKey) ?? []
  }

  private func saveMetadata(_ metadata: KeyMetadata, alias: String) {
    defaults.set(metadata.dictionary, forKey: metadataKey(alias))
  }

  private func loadMetadata(_ alias: String) -> KeyMetadata? {
    guard let dictionary = defaults.dictionary(forKey: metadataKey(alias)) else {
      return nil
    }

    return KeyMetadata(dictionary: dictionary)
  }

  private func removeMetadata(_ alias: String) {
    defaults.removeObject(forKey: metadataKey(alias))
  }

  private func metadataKey(_ alias: String) -> String {
    "\(metadataPrefix).\(alias)"
  }

  private let ecdsaSignatureAlgorithm = "SHA256withECDSA"
  private let rsaSignatureAlgorithm = "SHA256withRSA"
  private let rsaDecryptAlgorithm = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
  private let eciesDecryptAlgorithm = "ECIES-X963-SHA256-AESGCM"
}

private struct SignatureAlgorithm {
  let name: String
  let secKeyAlgorithm: SecKeyAlgorithm
}

private struct KeyMetadata {
  var publicKeyData: Data
  var algorithm: String
  var keySize: Int
  var isHybridMode: Bool
  var decryptingPublicKeyData: Data?
  var decryptingAlgorithm: String?
  var decryptingKeySize: Int?
  var mode: String

  init(
    publicKeyData: Data,
    algorithm: String,
    keySize: Int,
    isHybridMode: Bool,
    decryptingPublicKeyData: Data?,
    decryptingAlgorithm: String?,
    decryptingKeySize: Int?,
    mode: String
  ) {
    self.publicKeyData = publicKeyData
    self.algorithm = algorithm
    self.keySize = keySize
    self.isHybridMode = isHybridMode
    self.decryptingPublicKeyData = decryptingPublicKeyData
    self.decryptingAlgorithm = decryptingAlgorithm
    self.decryptingKeySize = decryptingKeySize
    self.mode = mode
  }

  init?(dictionary: [String: Any]) {
    guard
      let publicKeyBase64 = dictionary["publicKeyData"] as? String,
      let publicKeyData = Data(base64Encoded: publicKeyBase64),
      let algorithm = dictionary["algorithm"] as? String,
      let keySize = dictionary["keySize"] as? Int
    else {
      return nil
    }

    self.publicKeyData = publicKeyData
    self.algorithm = algorithm
    self.keySize = keySize
    self.isHybridMode = dictionary["isHybridMode"] as? Bool ?? false
    self.decryptingAlgorithm = dictionary["decryptingAlgorithm"] as? String
    self.decryptingKeySize = dictionary["decryptingKeySize"] as? Int
    self.mode = dictionary["mode"] as? String ?? "ec"

    if
      let decryptingPublicKeyBase64 = dictionary["decryptingPublicKeyData"] as? String,
      let decryptingPublicKeyData = Data(base64Encoded: decryptingPublicKeyBase64)
    {
      self.decryptingPublicKeyData = decryptingPublicKeyData
    }
  }

  var dictionary: [String: Any] {
    var result: [String: Any] = [
      "publicKeyData": publicKeyData.base64EncodedString(),
      "algorithm": algorithm,
      "keySize": keySize,
      "isHybridMode": isHybridMode,
      "mode": mode,
    ]

    if let decryptingPublicKeyData {
      result["decryptingPublicKeyData"] = decryptingPublicKeyData.base64EncodedString()
    }
    if let decryptingAlgorithm {
      result["decryptingAlgorithm"] = decryptingAlgorithm
    }
    if let decryptingKeySize {
      result["decryptingKeySize"] = decryptingKeySize
    }

    return result
  }
}

private enum BiometricSignatureError: LocalizedError {
  case invalidInput
  case operationFailed

  var errorDescription: String? {
    switch self {
    case .invalidInput:
      return "Invalid biometric signature input."
    case .operationFailed:
      return "The biometric signature operation failed."
    }
  }
}

private extension NSDictionary {
  func bool(_ key: String) -> Bool? {
    object(forKey: key) as? Bool
  }

  func string(_ key: String) -> String? {
    object(forKey: key) as? String
  }
}

private extension String {
  func chunked(into size: Int) -> [String] {
    stride(from: 0, to: count, by: size).map {
      let start = index(startIndex, offsetBy: $0)
      let end = index(start, offsetBy: size, limitedBy: endIndex) ?? endIndex
      return String(self[start..<end])
    }
  }
}
