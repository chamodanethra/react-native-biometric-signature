# Contributing

Contributions are welcome. Please keep pull requests focused and include tests or documentation updates when behavior changes.

## Development Workflow

The npm workspace contains two projects.

- the library package in the root directory
- an Expo development-build example app in `example/`

Use the Node version in `.nvmrc` and install the locked dependencies.

```sh
npm ci
```

Run the library checks from the repository root. The sender tests require Go 1.26 or newer.

```sh
npm run typecheck
npm run lint
npm test -- --runInBand
npm run build
node scripts/check-vectors.cjs
python3 scripts/check-xwing.py
node scripts/check-expo.cjs
(cd example/sender && go test main.go main_test.go)
node scripts/check-package.cjs
```

Use the Expo development build to exercise the public API.

```sh
npm run example
npm run example:ios
npm run example:android
```

JavaScript and TypeScript changes are picked up by Metro. Native iOS or Android changes require rebuilding the example app.

For iOS native work, open `example/ios/BiometricSignatureExample.xcworkspace` after running prebuild/pods. For Android native work, open `example/android` in Android Studio.

## Native checks

- Run `(cd example && npx expo prebuild --no-install --platform android)`, then `bash scripts/check-android.sh` with JDK 17 and the Android SDK. This checks the JVM suite and release archives with and without portable X-Wing. Append a disposable emulator serial such as `emulator-5554` for the Keystore and bridge tests. These tests create and delete test records.
- Run `bash scripts/check-legacy-android.sh` after building the library to install the npm archive into a temporary React Native 0.76.9 project and assemble it with the legacy architecture.
- With Xcode 26+ on macOS 26+, run `bash scripts/apple/check.sh` and `bash scripts/apple/check-simulator.sh`. The second script uses a temporary simulator. Pass the path to the built `BiometricSignatureExample.app` as its argument to check startup too. The [CI workflow](./.github/workflows/ci.yml) builds the full Expo iOS host with both provider settings.
- For a legacy iOS smoke test, install the archive in a React Native 0.76.9 app and run `RCT_NEW_ARCH_ENABLED=0 USE_HERMES=0 BIOMETRIC_SIGNATURE_XWING=true pod install` in its iOS directory. The Objective-C template needs a Swift file in the app target to link the Swift runtime. With Xcode 27.2, if the template's `fmt` 11.0.2 pod fails on `consteval`, set the C++ language dialect to C++17 for the `fmt` pod target only.
- When testing on iOS 27 with the iOS 27 SDK, use a host that adopts the scene lifecycle and has a valid Keychain application identifier. The [example's scene plugin](./example/plugins/withExplorerScene.js) connects the Expo SDK 55 window to its scene. The published library leaves the host's lifecycle unchanged.
- Before release, follow the [physical-device checklist](./MIGRATION.md#check-the-release-on-devices). Fixtures contain disposable test keys and must stay outside the npm archive.

## Pull Requests

- Keep changes small and intentional.
- Preserve the mirrored Flutter-style API names.
- Do not add private key export APIs or JS key storage.
- Run typecheck, lint, tests, and build before opening a pull request.
- Update README and CHANGELOG for public behavior changes.

Please also follow the [code of conduct](./CODE_OF_CONDUCT.md).
