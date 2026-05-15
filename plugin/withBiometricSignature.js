const fs = require('fs');
const path = require('path');
const {
  AndroidConfig,
  createRunOncePlugin,
  withAndroidManifest,
  withDangerousMod,
  withInfoPlist,
} = require('@expo/config-plugins');
const pkg = require('../package.json');

const ANDROID_BIOMETRIC_PERMISSIONS = [
  'android.permission.USE_BIOMETRIC',
  'android.permission.USE_FINGERPRINT',
];

const DEFAULT_FACE_ID_USAGE_DESCRIPTION =
  'Allow $(PRODUCT_NAME) to use Face ID for biometric signatures.';

const HERMES_JSI_HELPER_NAME =
  'react_native_biometric_signature_add_hermes_jsi_header_paths';

const HERMES_JSI_PODFILE_HELPER = `
def ${HERMES_JSI_HELPER_NAME}(installer)
  header_paths = [
    '"$(PODS_ROOT)/Headers/Public/React-jsi"',
    '"$(PODS_ROOT)/Headers/Private/React-jsi"',
  ]

  installer.pods_project.targets.each do |target|
    next unless ['hermes-engine', 'BiometricSignature'].include?(target.name)

    target.build_configurations.each do |config|
      current = config.build_settings['HEADER_SEARCH_PATHS']
      current = ['$(inherited)'] if current.nil?

      if current.is_a?(String)
        header_paths.each do |header_path|
          current = "#{current} #{header_path}" unless current.include?(header_path)
        end
      else
        header_paths.each do |header_path|
          current << header_path unless current.include?(header_path)
        end
      end

      config.build_settings['HEADER_SEARCH_PATHS'] = current
    end
  end
end
`;

function patchPodfileForHermesJsiHeaders(contents) {
  let patched = contents;

  if (!patched.includes(`def ${HERMES_JSI_HELPER_NAME}`)) {
    const envMarker = "\nENV['";
    patched = patched.includes(envMarker)
      ? patched.replace(envMarker, `${HERMES_JSI_PODFILE_HELPER}${envMarker}`)
      : `${HERMES_JSI_PODFILE_HELPER}\n${patched}`;
  }

  const helperCall = `${HERMES_JSI_HELPER_NAME}(installer)`;
  if (!patched.includes(helperCall)) {
    const postInstallCallPattern =
      /(\n\s*react_native_post_install\([\s\S]*?\n\s*\)\n)/m;
    patched = patched.replace(
      postInstallCallPattern,
      `$1\n    ${helperCall}\n`
    );
  }

  return patched;
}

function withHermesJsiHeaderPaths(config) {
  return withDangerousMod(config, [
    'ios',
    async (configWithDangerousMod) => {
      const podfilePath = path.join(
        configWithDangerousMod.modRequest.platformProjectRoot,
        'Podfile'
      );

      if (!fs.existsSync(podfilePath)) {
        return configWithDangerousMod;
      }

      const podfile = fs.readFileSync(podfilePath, 'utf8');
      const patched = patchPodfileForHermesJsiHeaders(podfile);

      if (patched !== podfile) {
        fs.writeFileSync(podfilePath, patched);
      }

      return configWithDangerousMod;
    },
  ]);
}

function withBiometricSignatureAndroid(config) {
  return withAndroidManifest(config, (nextConfig) => {
    ANDROID_BIOMETRIC_PERMISSIONS.forEach((permission) => {
      AndroidConfig.Permissions.addPermission(
        nextConfig.modResults,
        permission
      );
    });
    return nextConfig;
  });
}

function withBiometricSignature(config, props = {}) {
  const faceIDUsageDescription =
    props.faceIDUsageDescription ??
    props.faceIDPermission ??
    DEFAULT_FACE_ID_USAGE_DESCRIPTION;

  const configWithInfoPlist = withInfoPlist(config, (nextConfig) => {
    nextConfig.modResults.NSFaceIDUsageDescription = faceIDUsageDescription;
    return nextConfig;
  });

  const configWithAndroid = withBiometricSignatureAndroid(configWithInfoPlist);

  return withHermesJsiHeaderPaths(configWithAndroid);
}

const plugin = createRunOncePlugin(
  withBiometricSignature,
  pkg.name,
  pkg.version
);

plugin.patchPodfileForHermesJsiHeaders = patchPodfileForHermesJsiHeaders;

module.exports = plugin;
