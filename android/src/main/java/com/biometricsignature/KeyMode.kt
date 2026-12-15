package com.biometricsignature

internal enum class KeyMode {
    RSA,
    EC_SIGN_ONLY,
    HYBRID_EC,

    /** An ML-DSA signing key. It can only sign. */
    ML_DSA
}
