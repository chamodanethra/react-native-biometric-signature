# Portable X-Wing provider

These native sources come from [biometric_signature 565a834](https://github.com/chamodanethra/biometric_signature/tree/565a834/ios/biometric_signature/Sources/biometric_signature_xwing)
under the project MIT license. See [mlkem-native](xwing/mlkem_native/VENDORED.md)
for the upstream revision, manifest and license and [TweetNaCl](xwing/tweetnacl/README.md)
for the X25519 attribution. Keep the vendored source tree intact. Compile only
the single C translation unit (through JNI on Android).

Run `python3 scripts/check-xwing.py` from the repository root to verify
the vendored files, provider self-test, public keys and decapsulation vectors.
