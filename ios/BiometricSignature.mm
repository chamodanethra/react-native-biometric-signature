#import "BiometricSignature.h"

#if __has_include("BiometricSignature-Swift.h")
#import "BiometricSignature-Swift.h"
#else
#import <BiometricSignature/BiometricSignature-Swift.h>
#endif

@implementation BiometricSignature {
  BiometricSignatureImpl *_impl;
}

RCT_EXPORT_MODULE(BiometricSignature)

- (instancetype)init
{
  self = [super init];
  if (self) {
    _impl = [BiometricSignatureImpl new];
  }
  return self;
}

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

// RCT_EXPORT_METHOD registers each selector on the legacy bridge. The same
// methods implement the code-generated TurboModule protocol.
RCT_EXPORT_METHOD(biometricAuthAvailable:(NSString *)biometricStrength
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl biometricAuthAvailable:biometricStrength resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(createKeys:(NSString * _Nullable)keyAlias
                  config:(NSDictionary * _Nullable)config
                  keyFormat:(NSString *)keyFormat
                  promptMessage:(NSString * _Nullable)promptMessage
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl createKeys:keyAlias config:config keyFormat:keyFormat promptMessage:promptMessage
            resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(createSignature:(NSString *)payload
                  keyAlias:(NSString * _Nullable)keyAlias
                  config:(NSDictionary * _Nullable)config
                  signatureFormat:(NSString *)signatureFormat
                  keyFormat:(NSString *)keyFormat
                  promptMessage:(NSString * _Nullable)promptMessage
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl createSignature:payload keyAlias:keyAlias config:config signatureFormat:signatureFormat
               keyFormat:keyFormat promptMessage:promptMessage resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(createSignatureFromBytes:(NSArray *)payload
                  keyAlias:(NSString * _Nullable)keyAlias
                  config:(NSDictionary * _Nullable)config
                  signatureFormat:(NSString *)signatureFormat
                  keyFormat:(NSString *)keyFormat
                  promptMessage:(NSString * _Nullable)promptMessage
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl createSignatureFromBytes:payload keyAlias:keyAlias config:config signatureFormat:signatureFormat
                        keyFormat:keyFormat promptMessage:promptMessage resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(decrypt:(NSString *)payload
                  keyAlias:(NSString * _Nullable)keyAlias
                  payloadFormat:(NSString *)payloadFormat
                  config:(NSDictionary * _Nullable)config
                  promptMessage:(NSString * _Nullable)promptMessage
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl decrypt:payload keyAlias:keyAlias payloadFormat:payloadFormat config:config
   promptMessage:promptMessage resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(decryptBytes:(NSArray *)payload
                  keyAlias:(NSString * _Nullable)keyAlias
                  config:(NSDictionary * _Nullable)config
                  promptMessage:(NSString * _Nullable)promptMessage
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl decryptBytes:payload keyAlias:keyAlias config:config promptMessage:promptMessage
              resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(supportedDecryptionAlgorithms:(NSArray * _Nullable)algorithmsToCheck
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl supportedDecryptionAlgorithms:algorithmsToCheck resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(deleteKeys:(NSString * _Nullable)keyAlias
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl deleteKeys:keyAlias resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(deleteAllKeys:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject)
{
  [_impl deleteAllKeys:resolve reject:reject];
}

RCT_EXPORT_METHOD(listKeyAliases:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject)
{
  [_impl listKeyAliases:resolve reject:reject];
}

RCT_EXPORT_METHOD(getKeyInfo:(NSString * _Nullable)keyAlias
                  checkValidity:(BOOL)checkValidity
                  keyFormat:(NSString *)keyFormat
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl getKeyInfo:keyAlias checkValidity:checkValidity keyFormat:keyFormat resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(simplePrompt:(NSString *)promptMessage
                  config:(NSDictionary * _Nullable)config
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl simplePrompt:promptMessage config:config resolve:resolve reject:reject];
}

RCT_EXPORT_METHOD(isDeviceLockSet:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject)
{
  [_impl isDeviceLockSet:resolve reject:reject];
}

RCT_EXPORT_METHOD(supportedKeyTypes:(NSArray * _Nullable)typesToCheck
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)
{
  [_impl supportedKeyTypes:typesToCheck resolve:resolve reject:reject];
}

#ifdef RCT_NEW_ARCH_ENABLED
- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::NativeBiometricSignatureSpecJSI>(params);
}
#endif

@end
