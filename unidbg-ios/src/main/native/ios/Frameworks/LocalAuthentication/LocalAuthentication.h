#import <Foundation/Foundation.h>
#import <Security/Security.h>

typedef NSInteger LAPolicy;
typedef NSInteger LACredentialType;
typedef NSInteger LAAccessControlOperation;
typedef NSInteger LABiometryType;

@interface LAContext : NSObject

@property (nonatomic, copy) NSString *localizedFallbackTitle, *localizedCancelTitle, *localizedReason;
@property (nonatomic, retain) NSNumber *maxBiometryFailures;
@property (nonatomic) NSTimeInterval touchIDAuthenticationAllowableReuseDuration;
@property (nonatomic) BOOL interactionNotAllowed;
@property (nonatomic, readonly) LABiometryType biometryType;
@property (nonatomic, readonly) NSData *evaluatedPolicyDomainState;

- (BOOL) canEvaluatePolicy:(LAPolicy) policy
                     error:(NSError * *) error;
- (void) evaluatePolicy:(LAPolicy) policy
        localizedReason:(NSString *) reason
                  reply:(void (^)(BOOL success, NSError *error)) reply;
- (void) evaluateAccessControl:(SecAccessControlRef) accessControl
                     operation:(LAAccessControlOperation) operation
               localizedReason:(NSString *) reason
                         reply:(void (^)(BOOL success, NSError *error)) reply;
- (void) invalidate;
- (BOOL) setCredential:(NSData *) credential
                  type:(LACredentialType) type;
- (BOOL) isCredentialSet:(LACredentialType) type;

@end
