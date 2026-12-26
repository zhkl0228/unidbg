#import "LocalAuthentication.h"

@implementation LAContext
- (BOOL) canEvaluatePolicy:(LAPolicy) policy
                     error:(NSError * *) error {
  return TRUE;
}
@end
