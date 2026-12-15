// Node 24 with ML-DSA support. Verify the proof only. The caller owns
// registration, challenge expiry, account/action binding and replay protection.
const { Buffer } = require('node:buffer');
const { createPublicKey, verify } = require('node:crypto');

function decode(value) {
  // 8192 characters covers even an ML-DSA-87 signature.
  if (typeof value !== 'string' || !value.length || value.length > 8192) {
    throw new Error('Missing or oversized value');
  }
  const data = Buffer.from(value, 'base64');
  if (data.toString('base64') !== value) {
    throw new Error('Expected canonical Base64');
  }
  return data;
}

// registration and expectedBytes must come from trusted server state.
// Only signature comes from the authentication response.
function verifyProof(registration, expectedBytes, signature) {
  try {
    if (!(expectedBytes instanceof Uint8Array) || !expectedBytes.length) {
      return false;
    }
    const spki = decode(registration.publicKey);
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (!key.export({ format: 'der', type: 'spki' }).equals(spki)) return false;
    const type = key.asymmetricKeyType;
    const details = key.asymmetricKeyDetails;
    const sig = decode(signature);
    switch (registration.keyType) {
      case 'rsa2048':
      case 'rsa3072':
        return (
          type === 'rsa' &&
          details.modulusLength ===
            (registration.keyType === 'rsa2048' ? 2048 : 3072) &&
          verify('sha256', expectedBytes, key, sig)
        );
      case 'ecdsaP256':
        return (
          type === 'ec' &&
          details.namedCurve === 'prime256v1' &&
          verify('sha256', expectedBytes, key, sig)
        );
      case 'ecdsaP384':
        return (
          type === 'ec' &&
          details.namedCurve === 'secp384r1' &&
          verify('sha384', expectedBytes, key, sig)
        );
      case 'mlDsa65':
      case 'mlDsa87':
        return (
          type ===
            (registration.keyType === 'mlDsa65' ? 'ml-dsa-65' : 'ml-dsa-87') &&
          verify(null, expectedBytes, key, sig)
        );
      default:
        return false;
    }
  } catch {
    return false;
  }
}

module.exports = { verifyProof };
