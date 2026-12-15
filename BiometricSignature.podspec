require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))

Pod::Spec.new do |s|
  s.name         = "BiometricSignature"
  s.version      = package["version"]
  s.summary      = package["description"]
  s.homepage     = package["homepage"]
  s.license      = package["license"]
  s.authors      = package["author"]

  s.platforms    = { :ios => min_ios_version_supported }
  s.source       = { :git => "https://github.com/chamodanethra/react-native-biometric-signature.git", :tag => "v#{s.version}" }
  s.swift_version = "5.9"

  sources = ["ios/*.{h,mm,swift}", "ios/Core/*.swift"]
  s.private_header_files = "ios/*.h"
  settings = { "DEFINES_MODULE" => "YES" }

  # CryptoKit on iOS 26+ works without the portable provider. When opted
  # in, compile the single C translation unit shared with Android. The
  # vendored sources it includes must not also be compiled individually.
  if ENV["BIOMETRIC_SIGNATURE_XWING"] == "true"
    core = "native/xwing"
    sources += ["#{core}/bsig_xwing.c", "#{core}/include/bsig_xwing.h"]
    s.public_header_files = "#{core}/include/bsig_xwing.h"
    s.preserve_paths = ["#{core}/mlkem_native/**/*", "#{core}/tweetnacl/**/*"]
    settings["SWIFT_ACTIVE_COMPILATION_CONDITIONS"] = "$(inherited) BSIG_XWING_PORTABLE"
    settings["HEADER_SEARCH_PATHS"] = %($(inherited) "${PODS_TARGET_SRCROOT}/#{core}/mlkem_native")
  end
  s.source_files = sources
  s.pod_target_xcconfig = settings

  install_modules_dependencies(s)
end
