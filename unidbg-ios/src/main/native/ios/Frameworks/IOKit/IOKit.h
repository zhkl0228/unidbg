#import <CoreFoundation/CoreFoundation.h>
#import <IOKit/IOKitLib.h>

// Private on iOS

typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

CFTypeRef IOPSCopyPowerSourcesInfo(void);
CFArrayRef IOPSCopyPowerSourcesList(CFTypeRef info);
CFDictionaryRef IOPSGetPowerSourceDescription(CFTypeRef info, CFTypeRef source);
CFStringRef IOPSGetProvidingPowerSourceType(CFTypeRef info);
CFTimeInterval IOPSGetTimeRemainingEstimate(void);
