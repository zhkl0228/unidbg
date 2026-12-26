#import <Foundation/Foundation.h>
#import <Network/Network.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <SystemConfiguration/CaptiveNetwork.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <net/if_dl.h>
#import "io_test.h"

// Whether the network is there, for a device that is in a WiFi network. The functions run the same on a Mac that is in one.

#define REACHABLE kSCNetworkReachabilityFlagsReachable
#define DIRECT (REACHABLE | kSCNetworkReachabilityFlagsIsDirect)
#define OWN (REACHABLE | kSCNetworkReachabilityFlagsIsLocalAddress) // newer systems and macOS add that it is direct

static struct sockaddr_in ipv4(const char *text) {
  struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET};
  inet_pton(AF_INET, text, &address.sin_addr);
  return address;
}

static SCNetworkReachabilityRef with_address(const char *text) {
  struct sockaddr_in address = ipv4(text);
  return SCNetworkReachabilityCreateWithAddress(NULL, (struct sockaddr *) &address);
}

static SCNetworkReachabilityRef with_ipv6(const char *text) {
  struct sockaddr_in6 address = {.sin6_len = sizeof(address), .sin6_family = AF_INET6};
  inet_pton(AF_INET6, text, &address.sin6_addr);
  return SCNetworkReachabilityCreateWithAddress(NULL, (struct sockaddr *) &address);
}

static SCNetworkReachabilityRef with_name(const char *name) {
  return SCNetworkReachabilityCreateWithName(NULL, name);
}

static int flags_of(SCNetworkReachabilityRef target) {
  SCNetworkReachabilityFlags flags = -1;
  Boolean known = SCNetworkReachabilityGetFlags(target, &flags);
  CFRelease(target);
  return known ? (int) flags : -1;
}

API int reach_flags() {
  @autoreleasepool {
    CHECK(flags_of(with_address("0.0.0.0")) == OWN && flags_of(with_address("17.253.144.10")) == REACHABLE); // newer systems tell of any address that it is not an own one
    CHECK(flags_of(with_address("127.0.0.1")) == OWN && flags_of(with_address("127.0.0.2")) == OWN);
    CHECK(flags_of(with_address("169.254.0.0")) == DIRECT);
    int any = flags_of(with_ipv6("::"));
    CHECK((any == 0 || any == REACHABLE) && flags_of(with_ipv6("::1")) == OWN); // it depends on the network whether there is IPv6
    CHECK(flags_of(with_name("www.apple.com")) == REACHABLE && flags_of(with_name("17.253.144.10")) == REACHABLE);
    CHECK(flags_of(with_name("localhost")) == OWN && flags_of(with_name("127.0.0.1")) == OWN);

    struct ifaddrs *list;
    int count = 0;
    CHECK(getifaddrs(&list) == 0);
    for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
      if (entry->ifa_addr && entry->ifa_addr->sa_family == AF_INET && (entry->ifa_flags & IFF_BROADCAST)) {
        CHECK(flags_of(SCNetworkReachabilityCreateWithAddress(NULL, entry->ifa_addr)) == OWN);
        struct sockaddr_in *own = (struct sockaddr_in *) entry->ifa_addr, *mask = (struct sockaddr_in *) entry->ifa_netmask, first = *own;
        first.sin_addr.s_addr = (own->sin_addr.s_addr & mask->sin_addr.s_addr) | htonl(1);
        CHECK(first.sin_addr.s_addr == own->sin_addr.s_addr || flags_of(SCNetworkReachabilityCreateWithAddress(NULL, (struct sockaddr *) &first)) == DIRECT);
        struct sockaddr_in other = ipv4("17.253.144.10");
        CHECK(flags_of(SCNetworkReachabilityCreateWithAddressPair(NULL, entry->ifa_addr, (struct sockaddr *) &other)) == REACHABLE);
        CHECK(flags_of(SCNetworkReachabilityCreateWithAddressPair(NULL, entry->ifa_addr, NULL)) == OWN);
        CHECK(flags_of(SCNetworkReachabilityCreateWithAddressPair(NULL, (struct sockaddr *) &other, (struct sockaddr *) &other)) == 0);
        count++;
      }
    }
    freeifaddrs(list);
    CHECK(count > 0);
  }
  return 0;
}

// The interfaces, from which SystemConfiguration knows the own addresses and networks
API int reach_interfaces() {
  struct ifaddrs *list;
  int count = 0;
  CHECK(getifaddrs(&list) == 0);
  for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
    if (entry->ifa_addr && entry->ifa_addr->sa_family == AF_INET && (entry->ifa_flags & IFF_BROADCAST)) {
      in_addr_t own = ntohl(((struct sockaddr_in *) entry->ifa_addr)->sin_addr.s_addr), mask = ntohl(((struct sockaddr_in *) entry->ifa_netmask)->sin_addr.s_addr);
      CHECK((entry->ifa_flags & (IFF_UP | IFF_RUNNING | IFF_LOOPBACK | IFF_POINTOPOINT)) == (IFF_UP | IFF_RUNNING));
      CHECK(entry->ifa_addr->sa_len == sizeof(struct sockaddr_in) && mask != 0 && (~mask & (~mask + 1)) == 0 && mask != own);
      CHECK(!entry->ifa_dstaddr || ntohl(((struct sockaddr_in *) entry->ifa_dstaddr)->sin_addr.s_addr) == (own | ~mask));

      unsigned index = if_nametoindex(entry->ifa_name);
      char name[IF_NAMESIZE];
      CHECK(index > 0 && if_indextoname(index, name) == name && strcmp(name, entry->ifa_name) == 0);
      int links = 0;
      for (struct ifaddrs *other = list; other; other = other->ifa_next) {
        if (other->ifa_addr && other->ifa_addr->sa_family == AF_LINK && strcmp(other->ifa_name, entry->ifa_name) == 0) {
          struct sockaddr_dl *link = (struct sockaddr_dl *) other->ifa_addr;
          CHECK(link->sdl_index == index && link->sdl_nlen == strlen(name) && memcmp(link->sdl_data, name, link->sdl_nlen) == 0);
          CHECK(link->sdl_alen == 6 && link->sdl_len >= 8 + link->sdl_nlen + link->sdl_alen);
          links++;
        }
      }
      CHECK(links == 1);
      count++;
    }
  }
  freeifaddrs(list);
  CHECK(count > 0);
  return 0;
}

API int reach_errors() {
  @autoreleasepool {
    struct sockaddr_in address = ipv4("0.0.0.0");
    CHECK(SCError() == kSCStatusOK && strcmp(SCErrorString(kSCStatusOK), "Success!") == 0);
    CHECK(!with_name("") && SCError() == kSCStatusInvalidArgument && !with_name(NULL));
    const struct sockaddr *none = NULL;
    CHECK(!SCNetworkReachabilityCreateWithAddress(NULL, none) && !SCNetworkReachabilityCreateWithAddressPair(NULL, NULL, NULL));
    address.sin_len = 4;
    CHECK(!SCNetworkReachabilityCreateWithAddress(NULL, (struct sockaddr *) &address));
    address.sin_len = sizeof(address);
    address.sin_family = AF_UNIX;
    CHECK(!SCNetworkReachabilityCreateWithAddress(NULL, (struct sockaddr *) &address));
    NSError *error = CFBridgingRelease(SCCopyLastError());
    CHECK([error.domain isEqual:@"com.apple.SystemConfiguration"] && error.code == kSCStatusInvalidArgument);
    CHECK([error.userInfo[@"NSDescription"] isEqual:@"Invalid argument"] && SCError() == kSCStatusInvalidArgument);
    CHECK(strcmp(SCErrorString(ENOENT), "No such file or directory") == 0 && strcmp(SCErrorString(900), "unknown error code") == 0);
  }
  return 0;
}

API int reach_objects() {
  @autoreleasepool {
    SCNetworkReachabilityRef target = with_address("0.0.0.0"), name = with_name("www.apple.com");
    CHECK(CFGetTypeID(target) == SCNetworkReachabilityGetTypeID() && CFGetTypeID(name) == CFGetTypeID(target));
    CHECK(CFRetain(target) == target && CFGetRetainCount(target) == 2 && !CFEqual(target, name));
    CFRelease(target);
    CHECK(CFGetRetainCount(target) == 1);
    NSArray *list = @[(__bridge id) target, (__bridge id) name]; // an object for Objective-C too
    CHECK([list indexOfObject:(__bridge id) name] == 1 && [[list[1] description] hasSuffix:@"{name = www.apple.com}"]);
    CHECK([[list[0] description] hasPrefix:@"<SCNetworkReachability 0x"]);
    CFRelease(target);
    CFRelease(name);
  }
  return 0;
}

static int calls, retained, released;
static SCNetworkReachabilityFlags last_flags;
static void *last_info;

static const void *retain_info(const void *info) {
  retained++;
  return info;
}

static void release_info(const void *info) {
  released++;
}

static void changed(SCNetworkReachabilityRef target, SCNetworkReachabilityFlags flags, void *info) {
  last_flags = flags;
  last_info = info;
  calls++;
}

static void run_loop(double seconds) {
  CFAbsoluteTime end = CFAbsoluteTimeGetCurrent() + seconds;
  while (CFAbsoluteTimeGetCurrent() < end) {
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.02, false);
  }
}

#define SCHEDULE(target) SCNetworkReachabilityScheduleWithRunLoop(target, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode)
#define UNSCHEDULE(target) SCNetworkReachabilityUnscheduleFromRunLoop(target, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode)

// Nothing changes, so the callback is only called for a name, when it was found
API int reach_run_loop() {
  @autoreleasepool {
    SCNetworkReachabilityContext context = {0, &calls, retain_info, release_info, NULL};
    SCNetworkReachabilityRef target = with_address("0.0.0.0"), name = with_name("www.apple.com");
    calls = retained = released = 0;
    CHECK(SCNetworkReachabilitySetCallback(target, changed, &context) && retained == 1 && calls == 0);
    CHECK(SCHEDULE(target) && calls == 0);
    run_loop(0.1);
    CHECK(calls == 0 && SCHEDULE(target));
    CHECK(!SCNetworkReachabilitySetDispatchQueue(target, dispatch_get_main_queue()) && SCError() == kSCStatusInvalidArgument);
    CHECK(SCNetworkReachabilitySetCallback(target, changed, &context) && retained == 2 && released == 1);
    CHECK(SCNetworkReachabilitySetCallback(target, NULL, NULL) && retained == 2 && released == 2);
    CHECK(UNSCHEDULE(target) && UNSCHEDULE(target) && !UNSCHEDULE(target));
    CFRelease(target);

    CHECK(SCNetworkReachabilitySetCallback(name, changed, &context) && SCHEDULE(name) && calls == 0);
    run_loop(1);
    CHECK(calls == 1 && last_flags == REACHABLE && last_info == &calls);
    CHECK(UNSCHEDULE(name) && retained > released); // a query for the name may have it for longer
    CFRelease(name);
  }
  return 0;
}

API int reach_queue() {
  @autoreleasepool {
    SCNetworkReachabilityContext context = {0, &calls, NULL, NULL, NULL};
    SCNetworkReachabilityRef target = with_address("0.0.0.0"), name = with_name("www.apple.com");
    dispatch_queue_t queue = dispatch_queue_create("reachability", NULL);
    calls = 0;
    CHECK(SCNetworkReachabilitySetCallback(target, changed, &context) && SCNetworkReachabilitySetDispatchQueue(target, queue));
    dispatch_sync(queue, ^{});
    CHECK(calls == 0 && SCNetworkReachabilitySetDispatchQueue(target, NULL) && !SCNetworkReachabilitySetDispatchQueue(target, NULL));
    CHECK(SCNetworkReachabilitySetCallback(name, changed, &context) && SCNetworkReachabilitySetDispatchQueue(name, queue));
    for (int i = 0; i < 100 && calls == 0; i++) {
      usleep(10000);
    }
    CHECK(calls == 1 && last_flags == REACHABLE && last_info == &calls);
    CHECK(!SCHEDULE(name) && SCError() == kSCStatusInvalidArgument && !SCNetworkReachabilitySetDispatchQueue(name, dispatch_get_main_queue()));
    CHECK(SCNetworkReachabilitySetDispatchQueue(name, NULL));
    CFRelease(target);
    CFRelease(name);
  }
  return 0;
}

API int reach_paths() {
  @autoreleasepool {
    dispatch_queue_t queue = dispatch_queue_create("paths", NULL);
    dispatch_semaphore_t told = dispatch_semaphore_create(0);
    __block int updates = 0, wrong = 0, interfaces = 0;
    nw_path_monitor_t monitor = nw_path_monitor_create();
    nw_path_monitor_set_queue(monitor, queue);
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
      updates++;
      wrong += nw_path_get_status(path) != nw_path_status_satisfied || !nw_path_uses_interface_type(path, nw_interface_type_wifi);
      wrong += nw_path_uses_interface_type(path, nw_interface_type_cellular) || nw_path_uses_interface_type(path, nw_interface_type_loopback);
      wrong += nw_path_is_expensive(path) || nw_path_is_constrained(path) || !nw_path_has_ipv4(path) || !nw_path_has_dns(path);
      wrong += !nw_path_is_equal(path, path) || ![[path description] hasPrefix:@"satisfied (Path is satisfied), interface: en0"];
      nw_path_enumerate_interfaces(path, ^bool(nw_interface_t interface) {
        interfaces++;
        wrong += nw_interface_get_type(interface) != nw_interface_type_wifi || strcmp(nw_interface_get_name(interface), "en0") != 0;
        return true;
      });
      dispatch_semaphore_signal(told);
    });
    nw_path_monitor_set_cancel_handler(monitor, ^{
      dispatch_semaphore_signal(told);
    });
    CHECK(updates == 0);
    nw_path_monitor_start(monitor);
    CHECK(dispatch_semaphore_wait(told, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) == 0);
    CHECK(updates == 1 && wrong == 0 && interfaces > 0);
    nw_path_monitor_cancel(monitor);
    CHECK(dispatch_semaphore_wait(told, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) == 0 && updates == 1);

    nw_path_monitor_t cellular = nw_path_monitor_create_with_type(nw_interface_type_cellular);
    nw_path_monitor_set_queue(cellular, queue);
    nw_path_monitor_set_update_handler(cellular, ^(nw_path_t path) {
      wrong += nw_path_get_status(path) != nw_path_status_unsatisfied || nw_path_uses_interface_type(path, nw_interface_type_cellular);
      dispatch_semaphore_signal(told);
    });
    nw_path_monitor_start(cellular);
    CHECK(dispatch_semaphore_wait(told, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC)) == 0 && wrong == 0);
    nw_path_monitor_cancel(cellular);
  }
  return 0;
}

// The store of configd is not public on iOS, but Foundation uses it there
API int reach_store() {
  @autoreleasepool {
    CFTypeRef (*create)(CFAllocatorRef, CFStringRef, void *, void *) = dlsym(RTLD_DEFAULT, "SCDynamicStoreCreate");
    CFRunLoopSourceRef (*create_source)(CFAllocatorRef, CFTypeRef, CFIndex) = dlsym(RTLD_DEFAULT, "SCDynamicStoreCreateRunLoopSource");
    Boolean (*set_keys)(CFTypeRef, CFArrayRef, CFArrayRef) = dlsym(RTLD_DEFAULT, "SCDynamicStoreSetNotificationKeys");
    CFStringRef (*key_of_proxies)(CFAllocatorRef) = dlsym(RTLD_DEFAULT, "SCDynamicStoreKeyCreateProxies");
    CFDictionaryRef (*copy_proxies)(CFTypeRef) = dlsym(RTLD_DEFAULT, "SCDynamicStoreCopyProxies");
    CFStringRef *passive = dlsym(RTLD_DEFAULT, "kSCPropNetProxiesFTPPassive");
    CFTypeRef store = create(NULL, CFSTR("test"), NULL, NULL);
    NSString *key = CFBridgingRelease(key_of_proxies(NULL));
    CHECK(store && [key isEqual:@"State:/Network/Global/Proxies"]);
    CHECK(set_keys(store, (__bridge CFArrayRef) @[key], NULL));
    CFRunLoopSourceRef source = create_source(NULL, store, 0);
    CHECK(source && CFGetTypeID(source) == CFRunLoopSourceGetTypeID() && CFRunLoopSourceIsValid(source));
    CHECK(!create_source(NULL, NULL, 0) && SCError() == 2001);
    NSDictionary *proxies = CFBridgingRelease(copy_proxies(store));
    CHECK([(__bridge NSString *) *passive isEqual:@"FTPPassive"] && [proxies[@"FTPPassive"] intValue] == 1);
    CHECK([proxies[@"ExceptionsList"] isKindOfClass:[NSArray class]]);
    CFRelease(source);
    CFRelease(store);
  }
  return 0;
}

// The settings of the system are not public on iOS either. MobileGestalt reads there how the user calls the device
API int reach_settings() {
  @autoreleasepool {
    CFTypeRef (*create)(CFAllocatorRef, CFStringRef, CFStringRef) = dlsym(RTLD_DEFAULT, "SCPreferencesCreate");
    CFPropertyListRef (*get)(CFTypeRef, CFStringRef) = dlsym(RTLD_DEFAULT, "SCPreferencesGetValue");
    Boolean (*set)(CFTypeRef, CFStringRef, CFPropertyListRef) = dlsym(RTLD_DEFAULT, "SCPreferencesSetValue");
    Boolean (*lock)(CFTypeRef, Boolean) = dlsym(RTLD_DEFAULT, "SCPreferencesLock");
    Boolean (*unlock)(CFTypeRef) = dlsym(RTLD_DEFAULT, "SCPreferencesUnlock");
    Boolean (*commit)(CFTypeRef) = dlsym(RTLD_DEFAULT, "SCPreferencesCommitChanges");

    CFTypeRef none = create(NULL, CFSTR("test"), CFSTR("com.example.none.plist"));
    CHECK(none && SCError() == 3003 && strcmp(SCErrorString(3003), "Configuration file not found") == 0);
    CHECK(!get(none, CFSTR("Name")) && SCError() == kSCStatusNoKey);
    CHECK(set(none, CFSTR("Name"), CFSTR("mine")) && CFEqual(get(none, CFSTR("Name")), CFSTR("mine")));
    BOOL allowed = getuid() == 0;
    if (!allowed) {
      CHECK(!lock(none, true) && SCError() == kSCStatusAccessError);
      CHECK(!commit(none) && SCError() == kSCStatusAccessError);
    }
    CHECK(!unlock(none) && SCError() == kSCStatusNeedLock);
    NSString *text = CFBridgingRelease(CFCopyDescription(none));
    CHECK([text hasSuffix:@"{name = test, id = com.example.none.plist, path = /Library/Preferences/SystemConfiguration/com.example.none.plist, accessed, changed}"]);
    CFRelease(none);
    CFTypeRef system = create(NULL, CFSTR("test"), NULL);
    text = CFBridgingRelease(CFCopyDescription(system));
    CHECK([text hasSuffix:@"{name = test, id = (null), path = /Library/Preferences/SystemConfiguration/preferences.plist}"]);
    CFRelease(system);

    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"settings.plist"];
    CHECK([@{@"Name": @"value"} writeToFile:path atomically:YES]);
    CFTypeRef some = create(NULL, CFSTR("test"), (__bridge CFStringRef) path);
    CHECK(some && SCError() == kSCStatusOK && CFEqual(get(some, CFSTR("Name")), CFSTR("value")));
    CHECK(lock(some, true) == allowed && set(some, CFSTR("Name"), CFSTR("new")) && commit(some) == allowed && unlock(some) == allowed);
    CHECK([[NSDictionary dictionaryWithContentsOfFile:path][@"Name"] isEqual:allowed ? @"new" : @"value"]);
    CFRelease(some);
    CHECK([@[@"Name"] writeToFile:path atomically:YES]);
    some = create(NULL, CFSTR("test"), (__bridge CFStringRef) path);
    CHECK(some && SCError() == kSCStatusOK && !get(some, CFSTR("Name")));
    CFRelease(some);
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];

    CHECK(!get(NULL, CFSTR("Name")) && SCError() == 3001 && strcmp(SCErrorString(3001), "Preference session not active") == 0);
    CHECK(!lock(NULL, true) && SCError() == 3001 && !commit(NULL) && SCError() == 3001);

    CFStringRef (*copy_name)(CFTypeRef, CFStringEncoding *) = dlsym(RTLD_DEFAULT, "SCDynamicStoreCopyComputerName");
    CFStringEncoding encoding = 1;
    NSString *name = CFBridgingRelease(copy_name(NULL, &encoding));
    CHECK(name.length > 0 && encoding != 1);
  }
  return 0;
}

// What a Mac does not tell
API int reach_wifi() {
#if TARGET_OS_IPHONE
  @autoreleasepool {
    NSArray *names = CFBridgingRelease(CNCopySupportedInterfaces());
    CHECK([names isEqual:@[@"en0"]]);
    NSDictionary *info = CFBridgingRelease(CNCopyCurrentNetworkInfo((__bridge CFStringRef) names[0]));
    CHECK([info[[@"SS" stringByAppendingString:@"ID"]] length] > 0 && [info[@"BSSID"] componentsSeparatedByString:@":"].count == 6);
    CHECK([info[(__bridge NSString *) kCNNetworkInfoKeySSIDData] isEqual:[info[(__bridge NSString *) kCNNetworkInfoKeySSID] dataUsingEncoding:NSUTF8StringEncoding]]);
    CHECK(!CNCopyCurrentNetworkInfo(CFSTR("en7")));
  }
#endif
  return 0;
}
