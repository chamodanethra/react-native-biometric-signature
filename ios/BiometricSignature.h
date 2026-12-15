#import <React/RCTBridgeModule.h>

#ifdef RCT_NEW_ARCH_ENABLED
#import <BiometricSignatureSpec/BiometricSignatureSpec.h>
@interface BiometricSignature : NSObject <NativeBiometricSignatureSpec>
#else
@interface BiometricSignature : NSObject <RCTBridgeModule>
#endif

@end
