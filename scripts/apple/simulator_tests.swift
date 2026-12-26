// Compiled only by check-simulator.sh, in a new, disposable iPhone simulator.
#if !targetEnvironment(simulator)
#error("Keychain integration checks need an isolated simulator")
#endif

import CryptoKit
import Foundation
import Security

@main
struct SimulatorTests {
    typealias Impl = BiometricSignatureImpl
    typealias Record = [String: Any]
    static let bridge = Impl()
    static let bytes = Data([0, 0xff, 0x80, 0x31])

    private static func call<T>(_ run: (@escaping Impl.Resolve, @escaping Impl.Reject) -> Void) async -> T {
        await withCheckedContinuation { continuation in
            run({ continuation.resume(returning: $0 as! T) }, { code, message, _ in
                fatalError("\(code) \(message)")
            })
        }
    }

    private static func create(_ alias: String?, _ type: String, options: Record = [:]) async -> Record {
        var config: Record = ["keyTypes": [type], "requireAuthentication": false]
        config.merge(options) { _, value in value }
        return await call { bridge.createKeys(alias, config: config as NSDictionary, keyFormat: "base64",
            promptMessage: nil, resolve: $0, reject: $1) }
    }

    private static func signature(_ alias: String?) async -> Record {
        await call { bridge.createSignatureFromBytes(Array(bytes) as NSArray, keyAlias: alias, config: nil,
            signatureFormat: "raw", keyFormat: "base64", promptMessage: nil, resolve: $0, reject: $1) }
    }

    private static func decrypt(_ payload: Data, alias: String?, info: [UInt8] = []) async -> Record {
        await call { bridge.decryptBytes(Array(payload) as NSArray, keyAlias: alias, config: ["info": info],
            promptMessage: nil, resolve: $0, reject: $1) }
    }

    private static func classical(_ alias: String?, rsa: Bool) async {
        let type = rsa ? "rsa3072" : "ecdsaP256"
        let created = await create(alias, type)
        precondition(created["code"] as? String == "success", "Creation failed: \(String(describing: created["error"]))")
        let occupied = await create(alias, type, options: ["failIfExists": true])
        precondition(occupied["code"] as? String == "keyAlreadyExists")
        let unsupported = await create(alias, "ecdsaP384")
        precondition(unsupported["code"] as? String == "notSupported")
        let strict = await create(alias, type, options: ["attestationChallenge": [1, 2]])
        precondition(strict["code"] as? String == "notSupported")
        precondition(strict["attestationErrorCode"] as? String == "notSupported")
        precondition(strict["attestationError"] as? String == strict["error"] as? String)
        let stale = await create(alias, type, options: ["enableDecryption": false])
        precondition(stale["code"] as? String == "invalidInput")

        let info: Record = await call { bridge.getKeyInfo(alias, checkValidity: true, keyFormat: "base64",
            resolve: $0, reject: $1) }
        precondition(info["requiresAuthentication"] as? Bool == false)
        precondition(info["publicKey"] as? String == created["publicKey"] as? String)
        precondition(info["keyType"] as? String == type && info["decryptionAlgorithm"] as? String == "classical")
        let raw = Data(created["publicKeyBytes"] as! [UInt8])
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: rsa ? kSecAttrKeyTypeRSA : kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        let key = SecKeyCreateWithData(raw as CFData, attributes as CFDictionary, nil)!
        let signed = await signature(alias)
        precondition(signed["authenticationType"] as? String == "unknown")
        let sig = Data(signed["signatureBytes"] as! [UInt8])
        precondition(SecKeyVerifySignature(key, rsa ? .rsaSignatureMessagePKCS1v15SHA256 : .ecdsaSignatureMessageX962SHA256,
            bytes as CFData, sig as CFData, nil))
        let encrypted = SecKeyCreateEncryptedData(key, rsa ? .rsaEncryptionOAEPSHA256 : .eciesEncryptionStandardX963SHA256AESGCM,
            bytes as CFData, nil)! as Data
        let opened = await decrypt(encrypted, alias: alias)
        precondition(opened["decryptedBytes"] as? [UInt8] == Array(bytes))
        let wrong = await decrypt(encrypted, alias: alias, info: [1])
        precondition(wrong["code"] as? String == "invalidInput")
        let replaced = await create(alias, type)
        precondition(replaced["code"] as? String == "success" && replaced["publicKey"] as? String != created["publicKey"] as? String)
        print("\(type) signing, decryption and alias preservation passed")
    }

    /// The simulator never protects an item, so listing beside one that needs
    /// the user can only be checked on an iPhone.
    private static func bulkDeletion() async {
        let password = AppleKeychain.password(service: "another-library", account: "password")
        let item = password.merging([kSecValueData as String: bytes]) { _, new in new }
        precondition(SecItemAdd(item as CFDictionary, nil) == errSecSuccess)
        let seed = Data(repeating: 7, count: XWingFormat.seedLength)
        for alias in ["orphan-1", "orphan-2"] {
            let status = XWingSeedStore.save(
                seed, keyAlias: alias, protection: .accessible(kSecAttrAccessibleWhenUnlockedThisDeviceOnly))
            precondition(status == errSecSuccess)
        }
        precondition(XWingSeedStore.deleteAll())
        precondition((try? XWingSeedStore.aliases())?.isEmpty == true)

        let cleared: Bool = await call { bridge.deleteAllKeys($0, reject: $1) }
        let empty: [Any] = await call { bridge.listKeyAliases($0, reject: $1) }
        precondition(cleared && empty.isEmpty)
        precondition((try? AppleKeychain.data(password)) == bytes, "Changed an item of another library")
        precondition(AppleKeychain.remove(password))
        print("Bulk deletion passed")
    }

    static func main() async throws {
        let aliases: [Any] = await call { bridge.listKeyAliases($0, reject: $1) }
        precondition(aliases.isEmpty)
        await classical(nil, rsa: true)
        await classical("default", rsa: false)
        let now: [Any] = await call { bridge.listKeyAliases($0, reject: $1) }
        precondition(now.count == 2 && now[0] is NSNull && now[1] as? String == "default")
        let types: [String] = await call { bridge.supportedKeyTypes(nil, resolve: $0, reject: $1) }
        for type in types where type.hasPrefix("mlDsa") {
            let key = await create(type, type)
            precondition(key["securityLevel"] as? String == "secureEnclave")
            let signed = await signature(type)
            precondition(signed["keyType"] as? String == type && signed["code"] as? String == "success")
            let raw = Data(key["publicKeyBytes"] as! [UInt8])
            let sig = Data(signed["signatureBytes"] as! [UInt8])
            let verified = try type == "mlDsa65"
                ? MLDSA65.PublicKey(rawRepresentation: raw).isValidSignature(sig, for: bytes)
                : MLDSA87.PublicKey(rawRepresentation: raw).isValidSignature(sig, for: bytes)
            precondition(verified)
            print("\(type) signing passed")
        }
        let pair = await create("pair", "ecdsaP256", options: [
            "decryptionAlgorithms": ["xWing"], "attestationMode": "preferred", "attestationChallenge": [1]
        ])
        precondition(pair["attestationErrorCode"] as? String == "notSupported")
        let spki = Data(base64Encoded: pair["decryptingPublicKey"] as! String)!
        let raw = Data(spki.suffix(XWingFormat.publicKeyLength))
        precondition(spki == XWingFormat.subjectPublicKeyInfo(rawPublicKey: raw))
        var sender = try HPKE.Sender(recipientKey: XWingMLKEM768X25519.PublicKey(rawRepresentation: raw),
            ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: Data([1]))
        let encrypted = try sender.encapsulatedKey + sender.seal(bytes)
        let opened = await decrypt(encrypted, alias: "pair", info: [1])
        precondition(opened["decryptedBytes"] as? [UInt8] == Array(bytes))
        let wrong = await decrypt(encrypted, alias: "pair", info: [2])
        precondition(wrong["code"] as? String == "invalidInput")
        print("X-Wing HPKE round trip and info binding passed")
        let deleted: Bool = await call { bridge.deleteKeys("pair", resolve: $0, reject: $1) }
        precondition(deleted)
        await bulkDeletion()
        print("Simulator Keychain checks passed")
    }
}
