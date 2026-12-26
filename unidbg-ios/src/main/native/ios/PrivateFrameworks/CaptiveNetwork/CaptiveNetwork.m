#import <CoreFoundation/CoreFoundation.h>
#import <SystemConfiguration/CaptiveNetwork.h>

// The WiFi network that the device is in. SystemConfiguration loads this framework, and has its functions CNCopy* call these.

__attribute__((visibility("default"))) CFArrayRef __CNCopySupportedInterfaces(void) {
  const void *name = CFSTR("en0");
  return CFArrayCreate(NULL, &name, 1, &kCFTypeArrayCallBacks);
}

__attribute__((visibility("default"))) CFDictionaryRef __CNCopyCurrentNetworkInfo(CFStringRef interfaceName) {
  if (!CFEqual(interfaceName, CFSTR("en0"))) {
    return NULL;
  }
  CFStringRef name = CFSTR("SSID");
  CFDataRef data = CFStringCreateExternalRepresentation(NULL, name, kCFStringEncodingUTF8, 0);
  const void *keys[] = {kCNNetworkInfoKeySSID, kCNNetworkInfoKeySSIDData, kCNNetworkInfoKeyBSSID};
  const void *values[] = {name, data, CFSTR("00:00:00:00:00:01")};
  CFDictionaryRef info = CFDictionaryCreate(NULL, keys, values, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFRelease(data);
  return info;
}
