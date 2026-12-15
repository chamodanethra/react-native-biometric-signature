const assert = require('node:assert/strict');
const { AndroidConfig } = require('@expo/config-plugins');
const plugin = require('../app.plugin');
const { parsePropertiesFile, propertiesListToString } =
  AndroidConfig.Properties;

const podfile =
  "require 'json'\npost_install do |installer|\n  react_native_post_install(\n    installer\n  )\nend\n";
const patched = plugin.patchPodfileForHermesJsiHeaders(podfile);
assert(
  patched.includes(
    'react_native_biometric_signature_add_hermes_jsi_header_paths(installer)'
  )
);
assert.equal(plugin.patchPodfileForHermesJsiHeaders(patched), patched);
const gradle = 'newArchEnabled=true\n';
function update(text, flag) {
  return propertiesListToString(
    plugin.patchXWingProperties(parsePropertiesFile(text), flag)
  );
}
const manual = 'biometricSignature.xwing=true';
assert.equal(update(manual, undefined), manual);
assert.throws(
  () => plugin({ name: 'test', slug: 'test' }, { xwing: 'false' }),
  /boolean/
);
let properties = gradle;
let pods = patched;
for (const flag of [true, true, false, true]) {
  properties = update(properties, flag);
  pods = plugin.patchXWingPodfile(pods, flag);
  assert(properties.includes('biometricSignature.xwing=' + flag));
  assert.equal(properties.match(/biometricSignature.xwing=/g).length, 1);
  assert.equal(update(properties, flag), properties);
  assert(pods.startsWith("ENV['BIOMETRIC_SIGNATURE_XWING'] = '" + flag + "'"));
  assert.equal(plugin.patchXWingPodfile(pods, flag), pods);
}
assert.equal(update(properties, undefined), gradle);
assert.equal(plugin.patchXWingPodfile(pods, undefined), patched);
console.log('Expo X-Wing flags round-trip cleanly on Android and iOS.');
