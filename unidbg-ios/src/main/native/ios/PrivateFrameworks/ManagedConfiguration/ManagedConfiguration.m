#import <Foundation/Foundation.h>
#import "ManagedConfiguration.h"

// The restrictions that the user or a profile sets, of which there are none

NSString *const MCFeatureAirDropAllowed = @"allowAirDrop";
NSString *const MCFeatureCameraAllowed = @"allowCamera";
NSString *const MCFeatureExplicitContentAllowed = @"allowExplicitContent";

@interface MCProfileConnection : NSObject
@end

@implementation MCProfileConnection
+ (instancetype)sharedConnection {
  static dispatch_once_t once;
  static MCProfileConnection *connection;
  dispatch_once(&once, ^{
    connection = [[self alloc] init];
  });
  return connection;
}
/** 1 for yes and 2 for no. */
- (int)effectiveBoolValueForSetting:(NSString *)setting {
  return 1;
}
/** Nothing changes, so that an observer is never told. */
- (void)addObserver:(id)observer {
}
- (void)removeObserver:(id)observer {
}
@end
