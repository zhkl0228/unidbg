#import <AdSupport/AdSupport.h>
#import <CoreLocation/CoreLocation.h>
#import <CoreTelephony/CTCarrier.h>
#import <CoreTelephony/CTCellularData.h>
#import <CoreTelephony/CTTelephonyNetworkInfo.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <SystemConfiguration/CaptiveNetwork.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <UIKit/UIKit.h>

#include "io_test.h"
#include <arpa/inet.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <net/if.h>
#include <sys/socket.h>

// What the frameworks of a firmware ask the daemons for, for FirmwareTest, which sets what is not the default.
// A function returns 0, or the line of what was wrong.

#define IS(expected, ...) CHECK([(__VA_ARGS__) isEqual:(expected)])

API int system_version(const char *expected, const char *build) {
  IS(@(expected), UIDevice.currentDevice.systemVersion);
  if (@available(iOS 8, *)) {
    NSOperatingSystemVersion version = NSProcessInfo.processInfo.operatingSystemVersion;
    NSString *numbers = [NSString stringWithFormat:@"%ld.%ld", (long) version.majorVersion, (long) version.minorVersion];
    if (version.patchVersion) {
      numbers = [numbers stringByAppendingFormat:@".%ld", (long) version.patchVersion];
    }
    IS(@(expected), numbers);
  }
  NSString *text = [NSString stringWithFormat:@"Version %s (Build %s)", expected, build];
  IS(text, NSProcessInfo.processInfo.operatingSystemVersionString);
  extern Boolean _CFExecutableLinkedOnOrAfter(long);
  CHECK(_CFExecutableLinkedOnOrAfter(1010)); // iOS 5, as CFNetwork asks before it takes TLS 1.2
  return 0;
}

API int device() {
  UIDevice *device = UIDevice.currentDevice;
  IS(@"iPhone", device.model);
  if (@available(iOS 10, *)) {
    IS(@"iOS", device.systemName);
  } else {
    IS(@"iPhone OS", device.systemName);
  }
  CHECK(device.name.length > 0 && device.userInterfaceIdiom == UIUserInterfaceIdiomPhone);
  device.batteryMonitoringEnabled = YES;
  CHECK(device.batteryLevel > 0 && device.batteryLevel <= 1 && device.batteryState != UIDeviceBatteryStateUnknown);
  UIScreen *screen = UIScreen.mainScreen;
  CHECK(CGRectEqualToRect(screen.bounds, CGRectMake(0, 0, 320, 568)) && screen.scale == 2);
  if (@available(iOS 8, *)) {
    CHECK(CGRectEqualToRect(screen.nativeBounds, CGRectMake(0, 0, 640, 1136)) && screen.nativeScale == 2);
  }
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
  if (@available(iOS 9, *)) {
    CTCellularData *data = [CTCellularData new];
    __block CTCellularDataRestrictedState state = kCTCellularDataRestrictedStateUnknown;
    dispatch_semaphore_t told = dispatch_semaphore_create(0);
    data.cellularDataRestrictionDidUpdateNotifier = ^(CTCellularDataRestrictedState now) {
      state = now;
      dispatch_semaphore_signal(told);
    };
    CHECK(dispatch_semaphore_wait(told, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0);
    CHECK(state == kCTCellularDataNotRestricted);
  }
  return 0;
}

API int location() {
  CHECK(CLLocationManager.locationServicesEnabled);
  CHECK(CLLocationManager.authorizationStatus == kCLAuthorizationStatusNotDetermined);
  return 0;
}

// The finger is always the right one
API int touch() {
  if (@available(iOS 8, *)) {
    LAContext *context = [LAContext new];
    NSError *error = nil;
    CHECK([context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error] && error == nil);
    if (@available(iOS 9, *)) {
      CHECK(context.evaluatedPolicyDomainState.length == 32);
    }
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
  }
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

#pragma pack(4)
#define POINTER(type, name) union { type *name; uint64_t name##_value; }
typedef struct { // dns_resolver_t of dnsinfo.h
  POINTER(char, domain);
  int32_t n_nameserver;
  POINTER(struct sockaddr *, nameserver);
  uint16_t port;
  int32_t n_search;
  POINTER(char *, search);
  int32_t n_sortaddr;
  POINTER(void, sortaddr);
  POINTER(char, options);
  uint32_t timeout, search_order, if_index, flags, reach_flags, service_identifier;
  POINTER(char, cid); // since iOS 9
  POINTER(char, if_name); // since iOS 11
} resolver_t;
typedef struct { // dns_config_t
  int32_t n_resolver;
  POINTER(resolver_t *, resolver);
  int32_t n_scoped_resolver;
  POINTER(resolver_t *, scoped_resolver);
  uint64_t generation;
  int32_t n_service_specific_resolver;
  POINTER(void, service_specific_resolver);
} config_t;
#pragma pack()
extern config_t *dns_configuration_copy(void) __attribute__((weak_import));
extern void dns_configuration_free(config_t *) __attribute__((weak_import));
extern id nw_path_create_default_evaluator(void) __attribute__((weak_import, ns_returns_retained)); // these are there since iOS 10
extern id nw_path_create_evaluator_for_endpoint(id endpoint, id parameters) __attribute__((weak_import, ns_returns_retained));
extern id nw_path_evaluator_copy_path(id evaluator) __attribute__((weak_import, ns_returns_retained));
extern id nw_endpoint_create_host(const char *name, const char *port) __attribute__((weak_import, ns_returns_retained));
extern bool nw_path_has_dns(id path) __attribute__((weak_import));
@interface NSObject (NWPath)
- (id)initWithPath:(id)path;
- (NSArray *)dnsServersAsStrings;
@end

// The path to a name knows of the servers that it is asked for, which are not those of .local
static int path_servers(NSString *server) {
  id path = nw_path_evaluator_copy_path(nw_path_create_default_evaluator());
  CHECK(path && nw_path_has_dns(path));
  CHECK(dlopen("/System/Library/PrivateFrameworks/Network.framework/Network", RTLD_LAZY) || dlopen("/System/Library/Frameworks/Network.framework/Network", RTLD_LAZY));
  IS(@[server], [[[NSClassFromString(@"NWPath") alloc] initWithPath:path] dnsServersAsStrings]);
  path = nw_path_evaluator_copy_path(nw_path_create_evaluator_for_endpoint(nw_endpoint_create_host("www.example.com", "443"), nil));
  CHECK(path && nw_path_has_dns(path));
  path = nw_path_evaluator_copy_path(nw_path_create_evaluator_for_endpoint(nw_endpoint_create_host("printer.local", "631"), nil));
  CHECK(path && !nw_path_has_dns(path));
  return 0;
}

// Each question about a name goes to the router of the network, and those for .local to all
API int name_servers(int version) {
  @autoreleasepool {
    config_t *config = dns_configuration_copy();
    CHECK(config && config->n_resolver == 7 && config->n_scoped_resolver == 1 && !config->n_service_specific_resolver);
    resolver_t *first = config->resolver[0], *local = config->resolver[1], *scoped = config->scoped_resolver[0];
    CHECK(!first->domain && first->n_nameserver == 1 && first->nameserver[0]->sa_family == AF_INET && first->flags == 2 && first->reach_flags == 0x20002);
    CHECK(first->if_index == if_nametoindex("en0") && !first->options && !first->timeout && !first->search_order);
    CHECK(!strcmp(local->domain, "local") && !strcmp(local->options, "mdns") && local->timeout == 5 && local->search_order == 300000 && !local->n_nameserver);
    CHECK(!strcmp(config->resolver[6]->domain, "b.e.f.ip6.arpa") && config->resolver[6]->search_order == 301000);
    CHECK(scoped->n_nameserver == 1 && scoped->flags == (version < 10 ? 3 : 0x1002) && scoped->if_index == first->if_index);
    CHECK(version < 9 || (!strcmp(first->cid, "Default: 0") && !strcmp(local->cid, "Multicast DNS: 0") && !strncmp(scoped->cid, "Scoped: ", 8)));
    CHECK(version < 11 || !strcmp(scoped->if_name, "en0"));
    if (version >= 10) {
      int line = path_servers(@(inet_ntoa(((struct sockaddr_in *) first->nameserver[0])->sin_addr)));
      if (line) {
        return line;
      }
    }
    dns_configuration_free(config);

    SCNetworkReachabilityRef name = SCNetworkReachabilityCreateWithName(NULL, "localhost");
    SCNetworkReachabilityFlags flags = 0;
    CHECK(SCNetworkReachabilityGetFlags(name, &flags)); // since iOS 8 it is direct as well, and that of iOS 9 marks only addresses as local
    CHECK((flags & ~kSCNetworkReachabilityFlagsIsDirect) == (kSCNetworkReachabilityFlagsReachable | (version == 9 ? 0 : kSCNetworkReachabilityFlagsIsLocalAddress)));
    CFRelease(name);
  }
  return 0;
}

// Calls that came later than iOS 7, each when the system has it. The rights go with the process
API int kernel_calls() {
  kern_return_t (*create_token)(task_t, mach_port_t *) = dlsym(RTLD_DEFAULT, "task_create_identity_token");
  if (create_token) {
    mach_port_t token = MACH_PORT_NULL, other = MACH_PORT_NULL;
    mach_port_type_t type = 0;
    CHECK(create_token(mach_task_self(), &token) == KERN_SUCCESS && create_token(mach_task_self(), &other) == KERN_SUCCESS);
    CHECK(token != other && mach_port_type(mach_task_self(), token, &type) == KERN_SUCCESS && type == MACH_PORT_TYPE_SEND);
  }
  kern_return_t (*arm)(mach_port_t, uint64_t flags, uint64_t time, uint64_t leeway) = dlsym(RTLD_DEFAULT, "mk_timer_arm_leeway");
  if (arm) {
    extern mach_port_t mk_timer_create(void);
    mach_port_t timer = mk_timer_create();
    struct {
      mach_msg_header_t header;
      char rest[256];
    } message;
    CHECK(arm(timer, 0, mach_absolute_time() + 1000, 1000) == KERN_SUCCESS);
    CHECK(mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), timer, 5000, MACH_PORT_NULL) == KERN_SUCCESS);
    CHECK(arm(mach_task_self(), 0, 0, 0) != KERN_SUCCESS);
  }
  return 0;
}

API int uncaught_exception() {
  @throw [NSException exceptionWithName:@"TestException" reason:@"nobody catches it" userInfo:nil];
}

// libdispatch does not wait for itself since iOS 10, but traps
API int wait_for_own_queue() {
  dispatch_queue_t queue = dispatch_queue_create("own", NULL);
  dispatch_sync(queue, ^{
    dispatch_sync(queue, ^{});
  });
  return 0;
}
