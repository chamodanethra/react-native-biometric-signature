# react-native-biometric-signature consumer ProGuard rules.
#
# These rules are bundled into consumer apps via `consumerProguardFiles`
# in android/build.gradle so release builds don't break this library's
# biometric type detection or surface unreadable stack traces.

# Keep this library's class names (not members) for readable stack traces.
-keepnames class com.biometricsignature.**

# Keep reflection targets in androidx.biometric.
#
# BiometricPromptHelper#detectBiometricTypes reflectively calls
#   - BiometricManager#getStrings(int)
#   - BiometricManager$Strings#getButtonLabel()
#   - BiometricManager$Strings#getPromptMessage()
# to disambiguate face/fingerprint/iris on devices that advertise more than
# one BIOMETRIC_STRONG modality. Without these keep rules, R8 strips or
# renames the methods in release builds and the label-matching path
# silently falls back to feature-flag-only detection.
-keep class androidx.biometric.BiometricManager {
    *** getStrings(...);
}
-keep class androidx.biometric.BiometricManager$Strings {
    *** getButtonLabel(...);
    *** getPromptMessage(...);
    *** getSettingButtonLabel(...);
}

# JNI entry points in the optional portable engine are resolved by name.
-keep class com.biometricsignature.XWingNative {
    native <methods>;
}
