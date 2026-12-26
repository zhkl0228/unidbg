#include <CoreFoundation/CoreFoundation.h>
#import "../frameworks.h"
#import "../cf.h"
#import <objc/NSObject.h>

typedef CFStringRef CAMediaTimingFunctionName;

CAMediaTimingFunctionName kCAMediaTimingFunctionEaseInEaseOut = CFSTR("kCAMediaTimingFunctionEaseInEaseOut");

@interface CALayer : NSObject
@end
