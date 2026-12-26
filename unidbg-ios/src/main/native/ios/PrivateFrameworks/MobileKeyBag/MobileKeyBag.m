#import <CoreFoundation/CoreFoundation.h>
#import "MobileKeyBag.h"

/** There is a passcode and the device is unlocked. It gives 1 for a locked one, 2 while it locks and 3 without a passcode. */
int MKBGetDeviceLockState(CFDictionaryRef options) {
  return 0;
}
