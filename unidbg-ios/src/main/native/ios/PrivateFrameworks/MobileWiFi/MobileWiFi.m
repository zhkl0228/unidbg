#import "../../Frameworks/cf_object.h"

// What MobileGestalt asks of wifid, the process that is responsible for WiFi. SystemConfiguration tells of the network.

static DEFINE_TYPE(getManagerType, "WiFiManagerClient")

static DEFINE_TYPE(getDeviceType, "WiFiDeviceClient")

Boolean MobileWiFiContainsRadio() {
  return TRUE;
}

CFTypeRef WiFiManagerClientCreate(CFAllocatorRef allocator, int type) {
  return createObject(allocator, getManagerType(), sizeof(CFRuntimeBase));
}

CFArrayRef WiFiManagerClientCopyDevices(CFTypeRef manager) {
  const void *device = createObject(NULL, getDeviceType(), sizeof(CFRuntimeBase));
  CFArrayRef devices = CFArrayCreate(NULL, &device, 1, &kCFTypeArrayCallBacks);
  CFRelease(device);
  return devices;
}

/** The only property that is asked for, WAPIEnabled, is one of devices for China. */
CFPropertyListRef WiFiDeviceClientCopyProperty(CFTypeRef device, CFStringRef property) {
  return NULL;
}

/** The device is always there, so that the callback is never called. */
void WiFiManagerClientRegisterDeviceAttachmentCallback(CFTypeRef manager, void *callback, void *context) {
}

void WiFiManagerClientScheduleWithRunLoop(CFTypeRef manager, CFRunLoopRef runLoop, CFStringRef mode) {
}
