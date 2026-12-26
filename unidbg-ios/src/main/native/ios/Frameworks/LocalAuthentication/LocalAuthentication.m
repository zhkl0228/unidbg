#import "LocalAuthentication.h"

// A device with Touch ID, whose user agrees to everything

#define LAErrorNotInteractive -1004

NSString *const LAErrorDomain = @"com.apple.LocalAuthentication";
const NSTimeInterval LATouchIDAuthenticationMaximumAllowableReuseDuration = 300;

@implementation LAContext {
  NSMutableDictionary *_credentials;
}

- (instancetype) init {
  if ((self = [super init])) {
    _credentials = [NSMutableDictionary new];
  }
  return self;
}

- (void) dealloc {
  [_credentials release];
  [_localizedFallbackTitle release];
  [_localizedCancelTitle release];
  [_localizedReason release];
  [_maxBiometryFailures release];
  [super dealloc];
}

- (BOOL) canEvaluatePolicy:(LAPolicy) policy
                     error:(NSError * *) error {
  return TRUE;
}

- (LABiometryType) biometryType {
  return 1; // LABiometryTypeTouchID
}

/** Is another one when the fingers are. */
- (NSData *) evaluatedPolicyDomainState {
  return [NSMutableData dataWithLength:32];
}

- (void) answer:(void (^)(BOOL success, NSError *error)) reply {
  NSError *error = self.interactionNotAllowed ? [NSError errorWithDomain:LAErrorDomain code:LAErrorNotInteractive userInfo:nil] : nil;
  dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
    reply(!error, error);
  });
}

- (void) evaluatePolicy:(LAPolicy) policy
        localizedReason:(NSString *) reason
                  reply:(void (^)(BOOL success, NSError *error)) reply {
  [self answer:reply];
}

- (void) evaluateAccessControl:(SecAccessControlRef) accessControl
                     operation:(LAAccessControlOperation) operation
               localizedReason:(NSString *) reason
                         reply:(void (^)(BOOL success, NSError *error)) reply {
  [self answer:reply];
}

- (void) invalidate {
}

- (BOOL) setCredential:(NSData *) credential
                  type:(LACredentialType) type {
  if (credential) {
    _credentials[@(type)] = credential;
  } else {
    [_credentials removeObjectForKey:@(type)];
  }
  return TRUE;
}

- (BOOL) isCredentialSet:(LACredentialType) type {
  return _credentials[@(type)] != nil;
}

/**
 * Lets it be in a query for the keychain, which Security encodes by the types of Core Foundation. It arrives there as a boolean,
 * which tells whether the user may be asked.
 */
- (CFTypeID) _cfTypeID {
  return CFBooleanGetTypeID();
}

- (BOOL) boolValue {
  return !self.interactionNotAllowed;
}

@end
