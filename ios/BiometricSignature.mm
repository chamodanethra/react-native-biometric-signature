#import "BiometricSignature.h"

@protocol BiometricSignatureImplProtocol <NSObject>

- (void)biometricAuthAvailable:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject;
- (void)createKeys:(NSString * _Nullable)keyAlias
            config:(NSDictionary * _Nullable)config
         keyFormat:(NSString *)keyFormat
     promptMessage:(NSString * _Nullable)promptMessage
          resolver:(RCTPromiseResolveBlock)resolve
          rejecter:(RCTPromiseRejectBlock)reject;
- (void)createSignature:(NSString *)payload
               keyAlias:(NSString * _Nullable)keyAlias
                 config:(NSDictionary * _Nullable)config
        signatureFormat:(NSString *)signatureFormat
              keyFormat:(NSString *)keyFormat
          promptMessage:(NSString * _Nullable)promptMessage
               resolver:(RCTPromiseResolveBlock)resolve
               rejecter:(RCTPromiseRejectBlock)reject;
- (void)decrypt:(NSString *)payload
       keyAlias:(NSString * _Nullable)keyAlias
  payloadFormat:(NSString *)payloadFormat
         config:(NSDictionary * _Nullable)config
  promptMessage:(NSString * _Nullable)promptMessage
       resolver:(RCTPromiseResolveBlock)resolve
       rejecter:(RCTPromiseRejectBlock)reject;
- (void)deleteKeys:(NSString * _Nullable)keyAlias
          resolver:(RCTPromiseResolveBlock)resolve
          rejecter:(RCTPromiseRejectBlock)reject;
- (void)deleteAllKeys:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject;
- (void)getKeyInfo:(NSString * _Nullable)keyAlias
     checkValidity:(BOOL)checkValidity
         keyFormat:(NSString *)keyFormat
          resolver:(RCTPromiseResolveBlock)resolve
          rejecter:(RCTPromiseRejectBlock)reject;
- (void)simplePrompt:(NSString *)promptMessage
              config:(NSDictionary * _Nullable)config
            resolver:(RCTPromiseResolveBlock)resolve
            rejecter:(RCTPromiseRejectBlock)reject;
- (void)isDeviceLockSet:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject;

@end

@implementation BiometricSignature {
  id<BiometricSignatureImplProtocol> _impl;
}

RCT_EXPORT_MODULE(BiometricSignature)

- (instancetype)init
{
  self = [super init];
  if (self) {
    Class implClass = NSClassFromString(@"BiometricSignatureImpl");
    if (implClass == nil) {
      implClass = NSClassFromString(@"BiometricSignature.BiometricSignatureImpl");
    }
    _impl = (id<BiometricSignatureImplProtocol>)[implClass new];
  }
  return self;
}

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

- (BOOL)rejectIfMissingImplementation:(RCTPromiseRejectBlock)reject
{
  if (_impl != nil) {
    return NO;
  }

  reject(
    @"ERR_BIOMETRIC_SIGNATURE_INIT",
    @"BiometricSignatureImpl could not be initialized. Ensure Swift sources are included in the iOS target.",
    nil
  );
  return YES;
}

- (void)biometricAuthAvailable:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl biometricAuthAvailable:resolve rejecter:reject];
}

- (void)createKeys:(NSString * _Nullable)keyAlias
            config:(NSDictionary * _Nullable)config
         keyFormat:(NSString *)keyFormat
     promptMessage:(NSString * _Nullable)promptMessage
           resolve:(RCTPromiseResolveBlock)resolve
           reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl createKeys:keyAlias config:config keyFormat:keyFormat promptMessage:promptMessage resolver:resolve rejecter:reject];
}

- (void)createSignature:(NSString *)payload
               keyAlias:(NSString * _Nullable)keyAlias
                 config:(NSDictionary * _Nullable)config
        signatureFormat:(NSString *)signatureFormat
              keyFormat:(NSString *)keyFormat
          promptMessage:(NSString * _Nullable)promptMessage
                resolve:(RCTPromiseResolveBlock)resolve
                 reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl createSignature:payload keyAlias:keyAlias config:config signatureFormat:signatureFormat keyFormat:keyFormat promptMessage:promptMessage resolver:resolve rejecter:reject];
}

- (void)decrypt:(NSString *)payload
       keyAlias:(NSString * _Nullable)keyAlias
  payloadFormat:(NSString *)payloadFormat
         config:(NSDictionary * _Nullable)config
  promptMessage:(NSString * _Nullable)promptMessage
        resolve:(RCTPromiseResolveBlock)resolve
         reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl decrypt:payload keyAlias:keyAlias payloadFormat:payloadFormat config:config promptMessage:promptMessage resolver:resolve rejecter:reject];
}

- (void)deleteKeys:(NSString * _Nullable)keyAlias
           resolve:(RCTPromiseResolveBlock)resolve
            reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl deleteKeys:keyAlias resolver:resolve rejecter:reject];
}

- (void)deleteAllKeys:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl deleteAllKeys:resolve rejecter:reject];
}

- (void)getKeyInfo:(NSString * _Nullable)keyAlias
     checkValidity:(BOOL)checkValidity
         keyFormat:(NSString *)keyFormat
           resolve:(RCTPromiseResolveBlock)resolve
            reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl getKeyInfo:keyAlias checkValidity:checkValidity keyFormat:keyFormat resolver:resolve rejecter:reject];
}

- (void)simplePrompt:(NSString *)promptMessage
              config:(NSDictionary * _Nullable)config
             resolve:(RCTPromiseResolveBlock)resolve
              reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl simplePrompt:promptMessage config:config resolver:resolve rejecter:reject];
}

- (void)isDeviceLockSet:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  if ([self rejectIfMissingImplementation:reject]) {
    return;
  }
  [_impl isDeviceLockSet:resolve rejecter:reject];
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::NativeBiometricSignatureSpecJSI>(params);
}

@end
