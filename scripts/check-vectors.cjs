// Independent checks of recorded Flutter payloads. Never load these test keys into the app.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Buffer } = require('node:buffer');
const openssl = require('../fixtures/vectors/openssl_vectors.json');
const secureEnclave = require('../fixtures/ml_dsa/secure_enclave_vectors.json');
const { verifyProof } = require('../example/server/verify.cjs');

const bytes = (value) => Buffer.from(value, 'base64');
function checkSignature(spki, hash, message, signature, keyType) {
  const key = crypto.createPublicKey({
    key: spki,
    format: 'der',
    type: 'spki',
  });
  assert(crypto.verify(hash, bytes(message), key, bytes(signature)));
  const changed = bytes(message);
  changed[0] = (changed[0] + 1) % 256;
  assert(!crypto.verify(hash, changed, key, bytes(signature)));
  const registration = { publicKey: spki.toString('base64'), keyType };
  assert(verifyProof(registration, bytes(message), signature));
  assert(!verifyProof(registration, changed, signature));
  assert(!verifyProof(registration, bytes(message), signature + '\n'));
  assert(
    !verifyProof({ keyType, publicKey: 'AAAA' }, bytes(message), signature)
  );
  assert(
    !verifyProof(
      {
        publicKey: registration.publicKey,
        keyType: keyType === 'rsa2048' ? 'rsa3072' : 'rsa2048',
      },
      bytes(message),
      signature
    )
  );
}

for (const [key, hash, signature] of [
  ['rsa2048', 'sha256', 'rsa_sha256'],
  ['p256', 'sha256', 'p256_sha256_highS'],
  ['p256', 'sha256', 'p256_sha256_lowS'],
  ['p384', 'sha384', 'p384_sha384'],
]) {
  checkSignature(
    bytes(openssl.keys[key].spki),
    hash,
    openssl.message,
    openssl.signatures[signature],
    { rsa2048: 'rsa2048', p256: 'ecdsaP256', p384: 'ecdsaP384' }[key]
  );
}
for (const [type, prefix] of [
  ['ML-DSA-65', '308207b2300b0609608648016503040312038207a100'],
  ['ML-DSA-87', '30820a32300b060960864801650304031303820a2100'],
]) {
  const { publicKey, signature } = secureEnclave.keys[type];
  const spki = Buffer.concat([Buffer.from(prefix, 'hex'), bytes(publicKey)]);
  checkSignature(
    spki,
    null,
    secureEnclave.message,
    signature,
    type === 'ML-DSA-65' ? 'mlDsa65' : 'mlDsa87'
  );
}

const rsa3072 = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
checkSignature(
  rsa3072.publicKey.export({ type: 'spki', format: 'der' }),
  'sha256',
  openssl.message,
  crypto
    .sign('sha256', bytes(openssl.message), rsa3072.privateKey)
    .toString('base64'),
  'rsa3072'
);

const apple = require('../fixtures/vectors/apple_vectors.json');
const android = require('../fixtures/vectors/android_vectors.json');
for (const { ecies } of [android, apple]) {
  const payload = bytes(ecies.payload);
  const ephemeral = payload.subarray(0, 65);
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(
    Buffer.from(
      ecies.privateScalarHex || ecies.privateKeyX963.slice(-64),
      'hex'
    )
  );
  const digest = crypto
    .createHash('sha256')
    .update(ecdh.computeSecret(ephemeral))
    .update(Buffer.from([0, 0, 0, 1]));
  if (ecies === apple.ecies) digest.update(ephemeral);
  const material = digest.digest();
  const iv =
    ecies === apple.ecies ? Buffer.alloc(16) : material.subarray(16, 28);
  const aes = crypto.createDecipheriv(
    'aes-128-gcm',
    material.subarray(0, 16),
    iv
  );
  aes.setAuthTag(payload.subarray(-16));
  const text = Buffer.concat([
    aes.update(payload.subarray(65, -16)),
    aes.final(),
  ]);
  assert.equal(text.toString(), ecies.plaintext);
}
const { privateKeyPkcs1, payload, plaintext } = apple.rsaOaep;
const key = crypto.createPrivateKey({
  key: bytes(privateKeyPkcs1),
  type: 'pkcs1',
  format: 'der',
});
assert.equal(
  crypto.privateDecrypt({ key, oaepHash: 'sha256' }, bytes(payload)).toString(),
  plaintext
);
console.log('Verified RSA, ECDSA, ML-DSA, Apple OAEP and both ECIES formats.');
