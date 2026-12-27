#include <CoreFoundation/CoreFoundation.h>
#include <CoreServices/CoreServices.h>

/** The class of the tags that are models, such as "iPhone10,6". */
extern const CFStringRef _UTTagClassDeviceModelCode;
/** The class of the tags of Bluetooth accessories. */
extern const CFStringRef _UTTagClassBluetoothProduct;

Boolean _UTTypeIsWildcard(CFStringRef identifier);
