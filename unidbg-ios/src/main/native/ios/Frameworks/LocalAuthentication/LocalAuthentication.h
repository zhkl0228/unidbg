
#import <Foundation/Foundation.h>

typedef NSInteger LAPolicy;

@interface LAContext : NSObject
- (BOOL) canEvaluatePolicy:(LAPolicy) policy
                     error:(NSError * *) error;
@end
