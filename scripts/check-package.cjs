// Check the archive npm will ship after building, including sources that a
// consumer needs only when the optional native provider is enabled.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const pkg = require('../package.json');

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'bsig-pack-'));
function run(command, args, cwd) {
  return execFileSync(command, args, { cwd, encoding: 'utf8' });
}
try {
  const [archive] = JSON.parse(
    run('npm', [
      'pack',
      '--ignore-scripts',
      '--json',
      '--pack-destination',
      work,
    ])
  );
  const names = new Set(archive.files.map((file) => file.path));
  for (const name of names) {
    assert(
      !/(^|\/)(androidTest|test|fixtures|build|generated|example|__tests__|scripts|\.cxx|\.gradle)\//.test(
        name
      ),
      name
    );
    assert(!/\.(apk|aar|so|keystore|tgz|log)$/.test(name), name);
  }
  const sources = run('git', [
    'ls-files',
    'native',
    'android/src/main',
    'ios',
    'src',
    'plugin',
  ])
    .trim()
    .split('\n');
  for (const name of [
    ...sources,
    'android/build.gradle',
    'android/proguard-rules.pro',
    'BiometricSignature.podspec',
    'app.plugin.js',
    'react-native.config.js',
    'MIGRATION.md',
    'LICENSE',
  ]) {
    assert(names.has(name), 'Missing ' + name);
  }
  for (const entry of [
    pkg.main,
    pkg.module,
    pkg.types,
    pkg.exports['.'].import.types,
    pkg.source,
  ]) {
    assert(
      names.has(entry.replace(/^\.\//, '')),
      'Missing entry point ' + entry
    );
  }
  fs.writeFileSync(
    path.join(work, 'package.json'),
    JSON.stringify({ private: true })
  );
  run(
    'npm',
    [
      'install',
      '--ignore-scripts',
      '--legacy-peer-deps',
      '--no-fund',
      '--no-audit',
      '--offline',
      './' + archive.filename,
    ],
    work
  );
  const installed = path.join(work, 'node_modules', pkg.name);
  for (const name of sources) {
    assert(
      fs.readFileSync(name).equals(fs.readFileSync(path.join(installed, name))),
      name
    );
  }
  assert.equal(
    require(path.join(installed, 'package.json')).version,
    pkg.version
  );

  // Each sample is a standalone consumer of the installed public types.
  // Do not use the repository tsconfig, which redirects imports to src.
  const samples = [];
  for (const doc of ['README.md', 'MIGRATION.md']) {
    const contents = fs.readFileSync(path.join(installed, doc), 'utf8');
    const blocks = [...contents.matchAll(/^```ts\r?\n([\s\S]*?)^```$/gm)];
    assert(blocks.length, 'Missing TypeScript examples in ' + doc);
    for (const [index, block] of blocks.entries()) {
      const filename = doc + '-' + (index + 1) + '.ts';
      fs.writeFileSync(path.join(work, filename), block[1]);
      samples.push(filename);
    }
  }
  execFileSync(
    process.execPath,
    [
      require.resolve('typescript/bin/tsc'),
      '--strict',
      '--noEmit',
      '--skipLibCheck',
      '--target',
      'es2022',
      '--module',
      'esnext',
      '--moduleResolution',
      'bundler',
      ...samples,
    ],
    { cwd: work, stdio: 'inherit' }
  );
  console.log(
    'Type-checked',
    samples.length,
    'published documentation examples.'
  );
  console.log(
    'Installed',
    archive.filename,
    'with',
    names.size,
    'files. All native and JS sources match.'
  );
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
