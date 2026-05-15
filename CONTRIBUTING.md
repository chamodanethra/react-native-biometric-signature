# Contributing

Contributions are welcome. Please keep pull requests focused and include tests or documentation updates when behavior changes.

## Development Workflow

This repository is managed with npm workspaces and contains:

- the library package in the root directory
- an Expo development-build example app in `example/`

Use the Node version in `.nvmrc`, then install dependencies:

```sh
npm install
```

Useful commands:

```sh
npm run typecheck
npm run lint
npm test
npm run build
npm run example
npm run example:ios
npm run example:android
```

JavaScript and TypeScript changes are picked up by Metro. Native iOS or Android changes require rebuilding the example app.

For iOS native work, open `example/ios/BiometricSignatureExample.xcworkspace` after running prebuild/pods. For Android native work, open `example/android` in Android Studio.

## Pull Requests

- Keep changes small and intentional.
- Preserve the mirrored Flutter-style API names.
- Do not add private key export APIs or JS key storage.
- Run typecheck, lint, tests, and build before opening a pull request.
- Update README and CHANGELOG for public behavior changes.

Please also follow the [code of conduct](./CODE_OF_CONDUCT.md).
