#import <CommonCrypto/CommonDigest.h>
#import <CoreTelephony/CTCarrier.h>
#import <CoreTelephony/CTTelephonyNetworkInfo.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <objc/message.h>
#import <xpc/xpc.h>
#import "io_test.h"

// What MobileGestalt answers, and how that depends on the entitlements of the process. The values are those of the property lists
// next to the stand-in of IOKit.

extern int csops(pid_t pid, unsigned int op, void *addr, size_t size);
extern int csops_audittoken(pid_t pid, unsigned int op, void *addr, size_t size, audit_token_t *token);
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
extern xpc_object_t xpc_copy_entitlement_for_self(const char *name);

#define ALLOWED_KEYS "com.apple.private.MobileGestalt.AllowedProtectedKeys"
#define NO_ACCESS 9
#define NO_QUESTION 5
#define UDID @"c3e1f826f98afe8ab9b87f66a895d27f3ea5f2f8"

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

static NSData *data_of(const char *bytes) {
  return [NSData dataWithBytes:bytes length:6];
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
    CHECK(answers(@"SerialNumber", @"888888888888") && answers(@"UniqueChipID", @0x8888888888));
    CHECK(answers(@"WifiAddress", @"88:88:88:88:88:88") && answers(@"WifiAddressData", data_of("\x88\x88\x88\x88\x88\x88")));
    CHECK(answers(@"BluetoothAddress", @"88:88:88:88:88:89") && answers(@"BluetoothAddressData", data_of("\x88\x88\x88\x88\x88\x89")));
    CHECK(answers(@"InternationalMobileEquipmentIdentity", @"888888888888888"));
    CHECK(answers(@"IntegratedCircuitCardIdentifier", @"88888888888888888888") && answers(@"MobileEquipmentIdentifier", nil));

    uint8_t digest[CC_SHA1_DIGEST_LENGTH];
    NSData *seed = [[NSString stringWithFormat:@"%@%@%@%@", ask(@"SerialNumber"), ask(@"UniqueChipID"), ask(@"WifiAddress"), ask(@"BluetoothAddress")] dataUsingEncoding:NSUTF8StringEncoding];
    CC_SHA1(seed.bytes, (CC_LONG) seed.length, digest);
    CHECK(answers(@"UniqueDeviceIDData", [NSData dataWithBytes:digest length:sizeof(digest)]) && answers(@"UniqueDeviceID", UDID));
  }
  return 0;
}

// With the entitlement for the UniqueDeviceID, for which MobileGestalt has to know others
API int gestalt_one() {
  @autoreleasepool {
    CHECK(refuses(@"SerialNumber") && refuses(@"WifiAddress"));
    CHECK(answers(@"UniqueDeviceID", UDID) && answers(@"re6Zb+zwFKJNlkQTUeT+/w", UDID));
    CHECK(refuses(@"SerialNumber") && refuses(@"WifiAddress") && refuses(@"UniqueDeviceIDData"));
    CHECK(answers(@"UniqueDeviceID", UDID) && answers(@"ProductType", @"iPhone6,2"));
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

// A program that is signed with the entitlement for the UniqueDeviceID
int main() {
  int line = entitlements_some();
  return line ? line : gestalt_one();
}
