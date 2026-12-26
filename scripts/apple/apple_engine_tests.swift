// The injected capability checks make these independent of device hardware.
// Do not touch the login Keychain or present a biometric prompt in this suite.
import Foundation
import LocalAuthentication
import Security

@main
struct AppleEngineTests {
    typealias Engine = BiometricSignatureEngine
    typealias Buttons = Engine.PromptButtons

    private static func selection(
        _ types: [KeyType], _ algorithms: [DecryptionAlgorithm], xWing: Bool = false
    ) -> Engine.KeySelection? {
        Engine.selectKey(
            keyTypes: types, decryptionAlgorithms: algorithms,
            isKeyTypeSupported: { $0 != .ecdsaP384 }, isXWingSupported: { xWing })
    }

    private static func laError(_ code: Int32) -> NSError {
        NSError(domain: LAErrorDomain, code: Int(code))
    }

    private static func checkPromptText() {
        // evaluatePolicy raises an exception that Swift can't catch for an
        // empty reason.
        for blank: String? in [nil, "", " \n"] {
            precondition(Engine.promptReason(blank) == "Authenticate")
            precondition(Engine.promptReason(blank, default: "Create a key") == "Create a key")
            let context = LAContext()
            Buttons(cancel: blank, fallback: blank, allowDeviceCredentials: false).apply(to: context)
            precondition(context.localizedCancelTitle == nil && context.localizedFallbackTitle == nil)
        }
        precondition(Engine.promptReason("Approve", default: "Create a key") == "Approve")

        func titles(_ fallback: String?, credentials: Bool) -> (cancel: String?, fallback: String?) {
            let buttons = Buttons(cancel: "Close", fallback: fallback, allowDeviceCredentials: credentials)
            let context = Engine.promptContext(buttons: buttons, allowDeviceCredentials: credentials)
            return (context.localizedCancelTitle, context.localizedFallbackTitle)
        }
        // A nil title keeps the system's own button, which opens the passcode screen.
        precondition(titles(nil, credentials: true) == ("Close", nil))
        precondition(titles("Other", credentials: true) == ("Close", nil))
        precondition(titles(nil, credentials: false) == ("Close", ""))
        precondition(titles("Other", credentials: false) == ("Close", "Other"))
    }

    private static func checkFallbackButton() {
        let offered = Buttons(cancel: "Close", fallback: "Other", allowDeviceCredentials: false)
        precondition(offered.offersFallback && offered.outcome(.userFallback) == .userFallback)
        precondition(offered.forKey(usesDeviceCredentials: false).offersFallback)

        // Without a label of the app's own, the system's button is a cancellation.
        for ignored in [
            Buttons(cancel: "Close", fallback: nil, allowDeviceCredentials: false),
            Buttons(cancel: "Close", fallback: "  ", allowDeviceCredentials: false),
            Buttons(cancel: "Close", fallback: "Other", allowDeviceCredentials: true),
            // The key's stored policy decides, not the options of the call.
            offered.forKey(usesDeviceCredentials: true),
            offered.forKey(usesDeviceCredentials: nil)
        ] {
            precondition(!ignored.offersFallback && ignored.cancel == "Close")
            precondition(ignored.outcome(.userFallback) == .userCanceled)
            precondition(ignored.outcome(.lockedOut) == .lockedOut)
        }
    }

    private static func checkErrorCodes(_ engine: Engine) {
        for (code, expected) in [
            (kLAErrorUserCancel, BiometricError.userCanceled), (kLAErrorUserFallback, .userFallback),
            (kLAErrorBiometryLockout, .lockedOut), (kLAErrorBiometryNotEnrolled, .notEnrolled),
            (kLAErrorPasscodeNotSet, .passcodeNotSet), (kLAErrorBiometryNotAvailable, .notAvailable),
            // Biometry from an accessory that is not paired or connected.
            (kLAErrorBiometryNotPaired, .notAvailable), (kLAErrorBiometryDisconnected, .notAvailable)
        ] {
            precondition(engine.mapLAError(laError(code)) == expected, "\(code) is not \(expected)")
        }

        func wrapped(_ domain: String, _ code: Int, _ underlying: NSError?) -> NSError {
            NSError(domain: domain, code: code, userInfo: underlying.map { [NSUnderlyingErrorKey: $0] } ?? [:])
        }
        let canceled = Int(errSecUserCanceled)
        // Security can wrap the button press in a generic cancellation.
        precondition(engine.classifyKeyError(
            wrapped(NSOSStatusErrorDomain, canceled, laError(kLAErrorUserFallback))) == .userFallback)
        precondition(engine.classifyKeyError(
            wrapped("CryptoTokenKit", -4, laError(kLAErrorBiometryLockout))) == .lockedOut)
        // Otherwise the outermost layer that is recognised decides.
        precondition(engine.classifyKeyError(
            wrapped(NSOSStatusErrorDomain, canceled, laError(kLAErrorBiometryLockout))) == .userCanceled)
        precondition(engine.classifyKeyError(wrapped("CryptoTokenKit", -4, nil)) == .unknown)
        precondition(engine.classifyKeyError(nil) == .unknown)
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

        checkPromptText()
        checkFallbackButton()
        checkErrorCodes(engine)
        print("Apple key selection, byte, input and prompt checks passed")
    }
}
