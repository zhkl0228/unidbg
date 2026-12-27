#import <AdSupport/AdSupport.h>
#import <CoreLocation/CoreLocation.h>
#import <CoreTelephony/CTCarrier.h>
#import <CoreTelephony/CTCellularData.h>
#import <CoreTelephony/CTTelephonyNetworkInfo.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <SystemConfiguration/CaptiveNetwork.h>
#import <UIKit/UIKit.h>

#include "io_test.h"

// What the frameworks of a firmware ask the daemons for, for FirmwareTest, which sets what is not the default.
// A function returns 0, or the line of what was wrong.

#define IS(expected, ...) CHECK([(__VA_ARGS__) isEqual:(expected)])

API int system_version(const char *expected, const char *build) {
  IS(@(expected), UIDevice.currentDevice.systemVersion);
  NSOperatingSystemVersion version = NSProcessInfo.processInfo.operatingSystemVersion;
  NSString *numbers = [NSString stringWithFormat:@"%ld.%ld.%ld", (long) version.majorVersion, (long) version.minorVersion, (long) version.patchVersion];
  IS(@(expected), numbers);
  NSString *text = [NSString stringWithFormat:@"Version %s (Build %s)", expected, build];
  IS(text, NSProcessInfo.processInfo.operatingSystemVersionString);
  return 0;
}

API int device() {
  UIDevice *device = UIDevice.currentDevice;
  IS(@"iPhone", device.model);
  IS(@"iOS", device.systemName);
  CHECK(device.name.length > 0 && device.userInterfaceIdiom == UIUserInterfaceIdiomPhone);
  device.batteryMonitoringEnabled = YES;
  CHECK(device.batteryLevel > 0 && device.batteryLevel <= 1 && device.batteryState != UIDeviceBatteryStateUnknown);
  UIScreen *screen = UIScreen.mainScreen;
  CHECK(CGRectEqualToRect(screen.bounds, CGRectMake(0, 0, 320, 568)) && screen.scale == 2 && screen.nativeScale == 2);
  CHECK(CGRectEqualToRect(screen.nativeBounds, CGRectMake(0, 0, 640, 1136)));
  return 0;
}

API int identifiers() {
  IS(@"01234567-89AB-CDEF-0123-456789ABCDEF", UIDevice.currentDevice.identifierForVendor.UUIDString);
  IS(@"FEDCBA98-7654-3210-FEDC-BA9876543210", ASIdentifierManager.sharedManager.advertisingIdentifier.UUIDString);
  return 0;
}

API int telephony() {
  CTTelephonyNetworkInfo *info = [CTTelephonyNetworkInfo new];
  CTCarrier *carrier = info.subscriberCellularProvider;
  IS(@"unidbg", carrier.carrierName);
  IS(@"001", carrier.mobileCountryCode);
  IS(@"01", carrier.mobileNetworkCode);
  IS(@"xx", carrier.isoCountryCode);
  IS(CTRadioAccessTechnologyLTE, info.currentRadioAccessTechnology);
  if (@available(iOS 12, *)) {
    CHECK(info.serviceSubscriberCellularProviders.count == 1);
  }
  return 0;
}

API int cellular_data() {
  CTCellularData *data = [CTCellularData new];
  __block CTCellularDataRestrictedState state = kCTCellularDataRestrictedStateUnknown;
  dispatch_semaphore_t told = dispatch_semaphore_create(0);
  data.cellularDataRestrictionDidUpdateNotifier = ^(CTCellularDataRestrictedState now) {
    state = now;
    dispatch_semaphore_signal(told);
  };
  CHECK(dispatch_semaphore_wait(told, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0);
  CHECK(state == kCTCellularDataNotRestricted);
  return 0;
}

API int location() {
  CHECK(CLLocationManager.locationServicesEnabled);
  CHECK(CLLocationManager.authorizationStatus == kCLAuthorizationStatusNotDetermined);
  return 0;
}

// The finger is always the right one
API int touch() {
  LAContext *context = [LAContext new];
  NSError *error = nil;
  CHECK([context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error] && error == nil);
  CHECK(context.evaluatedPolicyDomainState.length == 32);
  if (@available(iOS 11, *)) {
    CHECK(context.biometryType == LABiometryTypeTouchID);
  }
  dispatch_semaphore_t told = dispatch_semaphore_create(0);
  __block BOOL agreed = NO;
  [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics localizedReason:@"a test" reply:^(BOOL success, NSError *failure) {
    agreed = success && failure == nil;
    dispatch_semaphore_signal(told);
  }];
  CHECK(dispatch_semaphore_wait(told, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0 && agreed);
  return 0;
}

// Only an app with the entitlement learns the name of the network
API int wifi(int entitled) {
  NSArray *names = CFBridgingRelease(CNCopySupportedInterfaces());
  IS(@[@"en0"], names);
  NSDictionary *network = CFBridgingRelease(CNCopyCurrentNetworkInfo(CFSTR("en0")));
  if (!entitled) {
    CHECK(network == nil);
    return 0;
  }
  CHECK([network[(__bridge id) kCNNetworkInfoKeySSID] length] > 0 && [network[(__bridge id) kCNNetworkInfoKeyBSSID] length] > 0);
  return 0;
}
