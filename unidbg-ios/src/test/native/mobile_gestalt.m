#import <CommonCrypto/CommonDigest.h>
#import <CoreTelephony/CTCarrier.h>
#import <CoreTelephony/CTTelephonyNetworkInfo.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <objc/message.h>
#import <xpc/xpc.h>
#import "io_test.h"

// What MobileGestalt answers, and how that depends on the entitlements of the process. What identifies the device is compared with
// the property lists next to the stand-in of IOKit.

typedef mach_port_t io_registry_entry_t;
extern io_registry_entry_t IORegistryEntryFromPath(mach_port_t port, const char *path);
extern CFTypeRef IORegistryEntryCreateCFProperty(io_registry_entry_t entry, CFStringRef key, CFAllocatorRef allocator, uint32_t options);
extern int csops(pid_t pid, unsigned int op, void *addr, size_t size);
extern int csops_audittoken(pid_t pid, unsigned int op, void *addr, size_t size, audit_token_t *token);
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
extern int __mac_syscall(const char *policy, int call, void *args);
extern xpc_object_t xpc_copy_entitlement_for_self(const char *name);

#define ALLOWED_KEYS "com.apple.private.MobileGestalt.AllowedProtectedKeys"
#define NO_ACCESS 9
#define NO_QUESTION 5

static int error_of_answer;

static id ask(NSString *question) {
  static CFTypeRef (*copy)(CFStringRef, CFDictionaryRef, int *);
  if (!copy) {
    copy = dlsym(dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_NOW), "MGCopyAnswerWithError");
  }
  error_of_answer = -1;
  return CFBridgingRelease(copy((__bridge CFStringRef) question, NULL, &error_of_answer));
}

static BOOL answers(NSString *question, id expected) {
  id answer = ask(question);
  return error_of_answer == 0 && (answer == expected || [answer isEqual:expected]);
}

static BOOL refuses(NSString *question) {
  return !ask(question) && error_of_answer == NO_ACCESS;
}

static id property(const char *path, NSString *key) {
  io_registry_entry_t entry = IORegistryEntryFromPath(MACH_PORT_NULL, path);
  id value = CFBridgingRelease(IORegistryEntryCreateCFProperty(entry, (__bridge CFStringRef) key, NULL, 0));
  mach_port_deallocate(mach_task_self(), entry);
  return value;
}

static NSString *serial_number() {
  return property("IODeviceTree:/", @"IOPlatformSerialNumber");
}

static NSNumber *chip_id() {
  return @(*(const uint64_t *) [property("IODeviceTree:/chosen", @"unique-chip-id") bytes]);
}

static NSString *text_of(NSData *address) {
  const uint8_t *b = address.bytes;
  return [NSString stringWithFormat:@"%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]];
}

static NSData *wifi_address() {
  return property("IODeviceTree:/chosen", @"mac-address-wifi0");
}

static NSData *bluetooth_address() {
  return property("IODeviceTree:/chosen", @"mac-address-bluetooth0");
}

static NSData *udid_data() {
  NSString *seed = [NSString stringWithFormat:@"%@%@%@%@", serial_number(), chip_id(), text_of(wifi_address()), text_of(bluetooth_address())];
  NSData *data = [seed dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t digest[CC_SHA1_DIGEST_LENGTH];
  CC_SHA1(data.bytes, (CC_LONG) data.length, digest);
  return [NSData dataWithBytes:digest length:sizeof(digest)];
}

static NSString *udid() {
  NSMutableString *text = [NSMutableString string];
  NSData *data = udid_data();
  for (NSUInteger i = 0; i < data.length; i++) {
    [text appendFormat:@"%02x", ((const uint8_t *) data.bytes)[i]];
  }
  return text;
}

API int gestalt_open() {
  @autoreleasepool {
    CHECK(answers(@"ProductType", @"iPhone6,2") && answers(@"h9jDsbgj7xIVeIQ8S3/X3Q", @"iPhone6,2")); // the hash of it
    CHECK(answers(@"ProductVersion", @"7.1.2") && answers(@"DeviceClass", @"iPhone") && answers(@"HWModelStr", @"N53AP"));
    CHECK(answers(@"UserAssignedDeviceName", @"iPhone5S"));
    CHECK(answers(@"PasswordConfigured", @YES) && answers(@"PasswordProtected", @NO));
    CHECK(answers(@"wifi", @YES) && answers(@"SupportedKeyboards", nil));
    CHECK(!ask(@"NoSuchQuestion") && error_of_answer == NO_QUESTION);
  }
  return 0;
}

API int gestalt_screen() {
  @autoreleasepool {
    CHECK(answers(@"main-screen-width", @640) && answers(@"main-screen-height", @1136) && answers(@"main-screen-scale", @2));
    CHECK(answers(@"main-screen-pitch", @326) && answers(@"main-screen-class", @5) && answers(@"main-screen-orientation", @0));
  }
  return 0;
}

API int gestalt_phone() {
  @autoreleasepool {
    CHECK(answers(@"apn", @YES) && answers(@"lte-device", @YES) && answers(@"c2k-device", @NO));
    CHECK(answers(@"BasebandFirmwareVersion", @"2.18.02") && answers(@"SIMTrayStatus", @"kCTSIMSupportSIMTrayInsertedWithSIM"));
    CHECK(answers(@"MobileSubscriberCountryCode", @"460") && answers(@"MobileSubscriberNetworkCode", @"01"));
    CHECK(answers(@"CarrierBundleInfoArray", nil));
    CTTelephonyNetworkInfo *info = [[CTTelephonyNetworkInfo alloc] init];
    CTCarrier *carrier = info.subscriberCellularProvider;
    CHECK([carrier.mobileCountryCode isEqual:@"460"] && [carrier.mobileNetworkCode isEqual:@"01"] && [carrier.isoCountryCode isEqual:@"cn"]);
    CHECK(carrier.carrierName.length > 0 && carrier.allowsVOIP);
    CHECK([info.currentRadioAccessTechnology isEqual:CTRadioAccessTechnologyLTE]);
    NSString *service = @"0000000100000001";
    CHECK(info.serviceSubscriberCellularProviders.count == 1 && info.serviceSubscriberCellularProviders[service] == carrier);
    CHECK([info.serviceCurrentRadioAccessTechnology isEqual:@{service: CTRadioAccessTechnologyLTE}]);
    ((void (*)(id, SEL, id)) objc_msgSend)(carrier, NSSelectorFromString(@"setMobileNetworkCode:"), @"00"); // which a harness can do
    CHECK([[[CTTelephonyNetworkInfo alloc] init].subscriberCellularProvider.mobileNetworkCode isEqual:@"00"]);
  }
  return 0;
}

// Without the entitlement
API int gestalt_refused() {
  @autoreleasepool {
    for (NSString *question in @[@"UniqueDeviceID", @"UniqueDeviceIDData", @"SerialNumber", @"WifiAddress", @"WifiAddressData", @"BluetoothAddress",
        @"BluetoothAddressData", @"UniqueChipID", @"InternationalMobileEquipmentIdentity", @"MobileEquipmentIdentifier", @"IntegratedCircuitCardIdentifier"]) {
      CHECK(refuses(question));
    }
  }
  return 0;
}

// With the entitlement for all of them, or outside of a sandbox
API int gestalt_allowed() {
  @autoreleasepool {
    CHECK(serial_number().length == 12 && answers(@"SerialNumber", serial_number()) && answers(@"UniqueChipID", chip_id()));
    CHECK(answers(@"WifiAddress", text_of(wifi_address())) && answers(@"WifiAddressData", wifi_address()));
    CHECK(answers(@"BluetoothAddress", text_of(bluetooth_address())) && answers(@"BluetoothAddressData", bluetooth_address()));
    CHECK(answers(@"InternationalMobileEquipmentIdentity", @"888888888888888"));
    CHECK(answers(@"IntegratedCircuitCardIdentifier", @"88888888888888888888") && answers(@"MobileEquipmentIdentifier", nil));
    CHECK(answers(@"UniqueDeviceIDData", udid_data()) && answers(@"UniqueDeviceID", udid()));
  }
  return 0;
}

// With the entitlement for the UniqueDeviceID, for which MobileGestalt has to know others
API int gestalt_one() {
  @autoreleasepool {
    CHECK(refuses(@"SerialNumber") && refuses(@"WifiAddress"));
    CHECK(answers(@"UniqueDeviceID", udid()) && answers(@"re6Zb+zwFKJNlkQTUeT+/w", udid()));
    CHECK(refuses(@"SerialNumber") && refuses(@"WifiAddress") && refuses(@"UniqueDeviceIDData"));
    CHECK(answers(@"UniqueDeviceID", udid()) && answers(@"ProductType", @"iPhone6,2"));
    xpc_object_t allowed = xpc_copy_entitlement_for_self(ALLOWED_KEYS);
    CHECK(allowed && xpc_get_type(allowed) == XPC_TYPE_ARRAY && xpc_array_get_count(allowed) == 1);
    CHECK(strcmp(xpc_array_get_string(allowed, 0), "UniqueDeviceID") == 0);
    CHECK(!xpc_copy_entitlement_for_self("com.example.none"));
  }
  return 0;
}

static long entitlements_of(void *addr, size_t size) {
  return CALL(csops(getpid(), 7, addr, size));
}

API int entitlements_none() {
  uint32_t blob[4] = {-1, -1, -1, -1};
  CHECK(entitlements_of(blob, 4) == -ERANGE && blob[0] == -1);
  CHECK(entitlements_of(blob, sizeof(blob)) == 0 && blob[0] == 0 && blob[1] == 0 && blob[2] == -1);
  CHECK(!xpc_copy_entitlement_for_self(ALLOWED_KEYS));
  EXPECT(-EINVAL, csops(getpid(), 99, blob, sizeof(blob)));
  return 0;
}

API int entitlements_some() {
  uint32_t blob[1024] = {-1, -1, -1};
  CHECK(entitlements_of(blob, 4) == -ERANGE && blob[0] == -1);
  CHECK(entitlements_of(blob, 12) == -ERANGE && blob[0] == 0 && blob[2] == -1);
  uint32_t size = ntohl(blob[1]);
  CHECK(size > 8 && size < sizeof(blob) && entitlements_of(blob, size - 1) == -ERANGE);
  for (int i = 0; i < 2; i++) {
    audit_token_t token = {.val = {[5] = getpid()}};
    memset(blob, 0, sizeof(blob));
    CHECK(i == 0 ? entitlements_of(blob, size) == 0 : CALL(csops_audittoken(getpid(), 7, blob, sizeof(blob), &token)) == 0);
    CHECK(ntohl(blob[0]) == 0xfade7171 && ntohl(blob[1]) == size);
    CFDataRef data = CFDataCreate(NULL, (UInt8 *) &blob[2], size - 8);
    CFDictionaryRef entitlements = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
    CHECK(entitlements && CFDictionaryContainsKey(entitlements, CFSTR(ALLOWED_KEYS)));
  }
  return 0;
}

API int sandboxed() {
  return sandbox_check(getpid(), NULL, 0);
}

// There is no container outside of a sandbox. A system without sandbox_container_path_for_pid is asked as that of iOS 9 does it
API int container_path() {
  @autoreleasepool {
    char path[1024];
    memset(path, 'x', sizeof(path));
    struct {
      long pid;
      char *buffer;
      size_t size;
    } args = {getpid(), path, sizeof(path)};
    int (*for_pid)(pid_t pid, char *buffer, size_t size) = dlsym(RTLD_DEFAULT, "sandbox_container_path_for_pid");
    CHECK((for_pid ? for_pid(getpid(), path, sizeof(path)) : __mac_syscall("Sandbox", 4, &args)) == 0);
    CHECK([@(path) isEqual:sandboxed() ? NSHomeDirectory() : @""]);

    NSString *file = [NSTemporaryDirectory() stringByAppendingPathComponent:@"unidbg_container"];
    CHECK([@"text" writeToFile:file atomically:YES encoding:NSUTF8StringEncoding error:NULL] && unlink(file.fileSystemRepresentation) == 0);
    CHECK(access([NSHomeDirectory() stringByAppendingPathComponent:@"tmp"].fileSystemRepresentation, W_OK) == 0);
  }
  return 0;
}

// A program that is signed with the entitlement for the UniqueDeviceID
int main() {
  int line = entitlements_some();
  return line ? line : gestalt_one();
}
