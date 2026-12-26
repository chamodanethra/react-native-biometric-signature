// Run with the Swift sources for the pod. All requests fail validation
// before Keychain access or use filters that cannot trigger a hardware probe.
import Foundation

@main
struct AppleBridgeTests {
    typealias Bridge = BiometricBridge

    static func main() throws {
        let options = try Bridge.creation([
            "keyTypes": ["mlDsa65", "ecdsaP256"],
            "decryptionAlgorithms": ["xWing", "classical"],
            "requireAuthentication": false,
            "failIfExists": true,
            "enforceBiometric": NSNull(),
            "attestationMode": "preferred",
            "attestationChallenge": [0, 128, 255]
        ])
        precondition(options.keyTypes == [.mlDsa65, .ecdsaP256])
        precondition(options.decryptionAlgorithms == [.xWing, .classical])
        precondition(options.requireAuthentication == false && options.failIfExists == true)
        precondition(options.enforceBiometric == nil)
        precondition(options.attestationMode == .preferred && options.attestationChallenge == Data([0, 128, 255]))
        let disabled = try Bridge.creation(["attestationMode": "disabled", "attestationChallenge": "ignored"])
        precondition(disabled.attestationChallenge == nil)
        precondition((try? Bridge.creation(["keyTypes": ["invalid"]])) == nil)
        precondition((try? Bridge.creation(["signatureType": "ecdsa"])) == nil)
        precondition((try? Bridge.creation(["enableDecryption": false])) == nil)
        precondition((try? Bridge.creation(["requireAuthentication": 0])) == nil)
        precondition((try? Bridge.decryption(["info": [256]])) == nil)

        // Every prompt takes the same button options.
        let prompt: NSDictionary = ["cancelButtonText": "Close", "fallbackButtonText": "Use password"]
        let prompting = NSMutableDictionary(dictionary: prompt)
        prompting["allowDeviceCredentials"] = true
        let created = try Bridge.creation(prompt)
        precondition(created.cancelButtonText == "Close" && created.fallbackButtonText == "Use password")
        let signing = try Bridge.signing(prompting)
        precondition(signing.cancelButtonText == "Close" && signing.fallbackButtonText == "Use password")
        precondition(signing.allowDeviceCredentials == true)
        let decrypting = try Bridge.decryption(prompting)
        precondition(decrypting.cancelButtonText == "Close" && decrypting.fallbackButtonText == "Use password")
        precondition(decrypting.allowDeviceCredentials == true && decrypting.info == nil)
        let simple = try Bridge.simplePrompt(prompting)
        precondition(simple.cancelButtonText == "Close" && simple.fallbackButtonText == "Use password")
        precondition(simple.allowDeviceCredentials == true)
        for config: NSDictionary? in [nil, [:], ["fallbackButtonText": NSNull(), "allowDeviceCredentials": NSNull()]] {
            let empty = try Bridge.signing(config)
            precondition(empty.fallbackButtonText == nil && empty.allowDeviceCredentials == nil)
        }
        precondition((try? Bridge.signing(["allowDeviceCredentials": 1])) == nil)
        precondition(Bridge.result(SignatureResult(code: .userFallback))["code"] as? String == "userFallback")
        for bad: NSArray in [[true], [1.5], [-1], [256], [NSNull()], ["1"]] {
            precondition((try? Bridge.bytes(bad)) == nil)
        }
        let bytes = Data([0, 1, 127, 128, 255])
        let decrypted = Bridge.result(DecryptResult(code: .success, decryptedBytes: bytes))
        precondition(decrypted["decryptedData"] == nil && decrypted["decryptedBytes"] as? [UInt8] == Array(bytes))
        let pending = Bridge.result(KeyInfo(exists: true, isValid: false, isHybridMode: true, decryptionAlgorithm: .xWing))
        precondition(pending["isValid"] as? Bool == false && pending["decryptionAlgorithm"] as? String == "xWing")
        precondition(pending["requiresAuthentication"] is NSNull && pending["publicKey"] == nil)
        let aliases = Bridge.aliases([nil, "", "default", "biometric_key"])
        precondition(aliases[0] is NSNull && aliases[1] as? String == "" && aliases[2] as? String == "default")
        let creation = Bridge.result(KeyCreationResult(publicKeyBytes: bytes, code: .success,
            keyType: .rsa3072, attestationErrorCode: .notSupported, securityLevel: .software))
        precondition(creation["securityLevel"] as? String == "software")
        precondition(creation["attestationErrorCode"] as? String == "notSupported")
        let encoded = try JSONSerialization.data(withJSONObject: [decrypted, pending, aliases, creation])
        precondition(String(decoding: encoded, as: UTF8.self).contains("[0,1,127,128,255]"))

        let impl = BiometricSignatureImpl()
        let reject: BiometricSignatureImpl.Reject = { code, message, _ in fatalError("\(code) \(message)") }
        var invalidCalls = 0
        let invalid: BiometricSignatureImpl.Resolve = { value in
            let result = value as! [String: Any]
            precondition(result["code"] as? String == "invalidInput")
            invalidCalls += 1
        }
        impl.createKeys(nil, config: ["keyTypes": ["unknown"]], keyFormat: "pem", promptMessage: nil,
            resolve: invalid, reject: reject)
        impl.createSignatureFromBytes([1, 256], keyAlias: nil, config: nil, signatureFormat: "raw",
            keyFormat: "base64", promptMessage: nil, resolve: invalid, reject: reject)
        impl.decryptBytes([], keyAlias: nil, config: nil, promptMessage: nil, resolve: invalid, reject: reject)
        precondition(invalidCalls == 3)

        let supported: BiometricSignatureImpl.Resolve = { value in
            precondition((value as? [String])?.isEmpty == true)
            print("React Native Apple bridge checks passed")
            exit(0)
        }
        impl.supportedKeyTypes(["ecdsaP384"], resolve: { value in
            precondition((value as? [String])?.isEmpty == true)
            impl.supportedDecryptionAlgorithms([], resolve: supported, reject: reject)
        }, reject: reject)
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(10)) { fatalError("Bridge test timed out") }
        dispatchMain()
    }
}
