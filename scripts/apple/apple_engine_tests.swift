// The injected capability checks make these independent of device hardware.
// Do not touch the login Keychain or present a biometric prompt in this suite.
import Foundation

@main
struct AppleEngineTests {
    typealias Engine = BiometricSignatureEngine

    private static func selection(
        _ types: [KeyType], _ algorithms: [DecryptionAlgorithm], xWing: Bool = false
    ) -> Engine.KeySelection? {
        Engine.selectKey(
            keyTypes: types, decryptionAlgorithms: algorithms,
            isKeyTypeSupported: { $0 != .ecdsaP384 }, isXWingSupported: { xWing })
    }

    static func main() {
        precondition(selection([], []) == nil)
        precondition(selection([.ecdsaP384], [.xWing], xWing: true) == nil)
        precondition(selection([.mlDsa87], [.classical]) == nil)
        precondition(selection([.rsa2048], [.xWing]) == nil)
        precondition(selection([.ecdsaP384, .rsa3072], []) ==
            Engine.KeySelection(keyType: .rsa3072, decryptionAlgorithm: nil))

        let preferred: [KeyType] = [.mlDsa65, .ecdsaP256, .rsa2048]
        precondition(selection(preferred, [.xWing, .classical]) ==
            Engine.KeySelection(keyType: .ecdsaP256, decryptionAlgorithm: .classical))
        precondition(selection(preferred, [.classical, .xWing], xWing: true) ==
            Engine.KeySelection(keyType: .mlDsa65, decryptionAlgorithm: .xWing))
        precondition(selection([.rsa3072], [.classical, .xWing], xWing: true) ==
            Engine.KeySelection(keyType: .rsa3072, decryptionAlgorithm: .classical))

        let invalidUTF8 = Data([0, 0xff, 0x80])
        let binary = Engine.decryptedResult(invalidUTF8, asText: false, authenticationType: .unknown)
        precondition(binary?.decryptedBytes == invalidUTF8 && binary?.decryptedData == nil)
        precondition(Engine.decryptedResult(invalidUTF8, asText: true, authenticationType: .unknown) == nil)
        let text = Engine.decryptedResult(Data("🔐".utf8), asText: true, authenticationType: .biometric)
        precondition(text?.decryptedData == "🔐" && text?.decryptedBytes == nil)

        let engine = Engine()
        var checks = 0
        engine.createSignatureFromBytes(payload: Data(), keyAlias: nil, config: nil,
            signatureFormat: .raw, keyFormat: .raw, promptMessage: nil) { result in
            precondition((try? result.get())?.code == .invalidInput)
            checks += 1
        }
        for malformed in ["A!Q==", " ", "%%%"] {
            engine.decrypt(payload: malformed, keyAlias: nil, payloadFormat: .base64,
                config: nil, promptMessage: nil) { result in
                precondition((try? result.get())?.code == .invalidInput)
                checks += 1
            }
        }
        precondition(checks == 4)
        print("Apple key selection, byte and input checks passed")
    }
}
