# Cross-plugin test data

Copied from [biometric_signature at 565a834](https://github.com/chamodanethra/biometric_signature/tree/565a834/example/packages/examples_shared/test/fixtures)
under the project MIT license. The historical comparison points are Flutter
12.0.1 (55a85a0) and React Native 2.0.1 (bfb1f66). All private keys here are
throwaway test keys. These fixtures are excluded from the npm package.

- `vectors` contains Android JCA and Apple Security encryption vectors and OpenSSL signatures.
- `ml_dsa` contains Secure Enclave signatures for both supported parameter sets.
- `xwing` includes Go, CryptoKit and Bouncy Castle HPKE sender outputs and draft HPKE-PQ reference vectors from Go's crypto/hpke testdata. Each JSON file records its generator or source.
- `upgrade.json` gives the same-application storage names for testing the upgrade. The public alias is passed to React Native unchanged. Never pass a storage name as the public alias.

Use Node 24 to run `node scripts/check-vectors.cjs`. Run native checks against these same fixtures when changing serialization, key selection or providers.
