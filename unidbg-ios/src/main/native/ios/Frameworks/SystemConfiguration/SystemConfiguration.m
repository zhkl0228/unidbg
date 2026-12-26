#import <SystemConfiguration/SystemConfiguration.h>
#import <SystemConfiguration/CaptiveNetwork.h>
#import <arpa/inet.h>
#import <ifaddrs.h>
#import <netinet/in.h>
#import <pthread.h>
#import "../cf_object.h"

// The device is in a WiFi network, over which it reaches every host. That never changes, so a callback is only called for a name,
// once it is found. What a device answers was sampled with macOS.

#pragma mark - Errors

const CFStringRef kCFErrorDomainSystemConfiguration = CFSTR("com.apple.SystemConfiguration");

static pthread_key_t errorKey;

static void createErrorKey() {
  pthread_key_create(&errorKey, NULL);
}

static pthread_key_t getErrorKey() {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, createErrorKey);
  return errorKey;
}

/** The error stays until the next one. */
static Boolean fail(int error) {
  pthread_setspecific(getErrorKey(), (void *) (intptr_t) error);
  return FALSE;
}

int SCError() {
  return (int) (intptr_t) pthread_getspecific(getErrorKey());
}

const char *SCErrorString(int status) {
  switch (status) {
    case kSCStatusOK: return "Success!";
    case kSCStatusFailed: return "Failed!";
    case kSCStatusInvalidArgument: return "Invalid argument";
    case kSCStatusAccessError: return "Permission denied";
    case kSCStatusNoKey: return "No such key";
    case kSCStatusKeyExists: return "Key already defined";
    case kSCStatusLocked: return "Lock already held";
    case kSCStatusNeedLock: return "Lock required for this operation";
    case kSCStatusNoStoreSession: return "Configuration daemon session not active";
    case kSCStatusNoStoreServer: return "Configuration daemon not (no longer) available";
    case kSCStatusNotifierActive: return "Notifier is currently active";
    case kSCStatusNoPrefsSession: return "Preference session not active";
    case kSCStatusPrefsBusy: return "Preferences update currently in progress";
    case kSCStatusNoConfigFile: return "Configuration file not found";
    case kSCStatusReachabilityUnknown: return "Network reachability cannot be determined";
    default: return status > 0 && status < sys_nerr ? strerror(status) : "unknown error code";
  }
}

CFErrorRef SCCopyLastError() {
  const void *key = kCFErrorDescriptionKey;
  CFStringRef text = CFStringCreateWithCString(NULL, SCErrorString(SCError()), kCFStringEncodingUTF8);
  CFErrorRef error = CFErrorCreateWithUserInfoKeysAndValues(NULL, kCFErrorDomainSystemConfiguration, SCError(), &key, (const void **) &text, 1);
  CFRelease(text);
  return error;
}

#pragma mark - Reachability

struct __SCNetworkReachability {
  CFRuntimeBase base;
  char *name; // or the addresses
  struct sockaddr_storage local;
  struct sockaddr_storage remote;
  SCNetworkReachabilityCallBack callback;
  SCNetworkReachabilityContext context;
  CFMutableArrayRef schedules; // of arrays with a run loop and a mode
  CFRunLoopSourceRef source; // while there are any
  bool found; // a name, which the callback has yet to be told
  dispatch_queue_t queue;
};

typedef struct __SCNetworkReachability Reachability;

static void finalizeReachability(CFTypeRef object) {
  Reachability *target = (Reachability *) object;
  free(target->name);
  if (target->context.release) {
    target->context.release(target->context.info);
  }
  CFRelease(target->schedules);
}

static CFStringRef describeReachability(CFTypeRef object) {
  Reachability *target = (Reachability *) object;
  CFMutableStringRef text = CFStringCreateMutable(NULL, 0);
  CFStringAppendFormat(text, NULL, CFSTR("<SCNetworkReachability %p [%p]> {"), object, CFGetAllocator(object));
  const struct sockaddr_storage *address = target->remote.ss_len ? &target->remote : &target->local;
  if (target->name) {
    CFStringAppendFormat(text, NULL, CFSTR("name = %s"), target->name);
  } else if (address->ss_family == AF_INET && ((struct sockaddr_in *) address)->sin_addr.s_addr == INADDR_ANY) {
    CFStringAppend(text, CFSTR("default path"));
  } else {
    char host[INET6_ADDRSTRLEN];
    const void *number = address->ss_family == AF_INET ? (void *) &((struct sockaddr_in *) address)->sin_addr : &((struct sockaddr_in6 *) address)->sin6_addr;
    CFStringAppendFormat(text, NULL, CFSTR("address = %s"), inet_ntop(address->ss_family, number, host, sizeof(host)));
  }
  CFStringAppend(text, CFSTR("}"));
  return text;
}

DEFINE_TYPE(SCNetworkReachabilityGetTypeID, "SCNetworkReachability", .finalize = finalizeReachability, .copyDebugDescription = describeReachability)

static Reachability *createReachability(CFAllocatorRef allocator) {
  Reachability *target = createObject(allocator, SCNetworkReachabilityGetTypeID(), sizeof(Reachability));
  target->schedules = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
  return target;
}

static bool isAddress(const struct sockaddr *address) {
  return address->sa_family == AF_INET && address->sa_len == sizeof(struct sockaddr_in) || address->sa_family == AF_INET6 && address->sa_len == sizeof(struct sockaddr_in6);
}

SCNetworkReachabilityRef SCNetworkReachabilityCreateWithAddressPair(CFAllocatorRef allocator, const struct sockaddr *local, const struct sockaddr *remote) {
  TRACE("allocator=%p, local=%p, remote=%p", allocator, local, remote);
  if (!local && !remote || local && !isAddress(local) || remote && !isAddress(remote)) {
    fail(kSCStatusInvalidArgument);
    return NULL;
  }
  Reachability *target = createReachability(allocator);
  if (local) {
    memcpy(&target->local, local, local->sa_len);
  }
  if (remote) {
    memcpy(&target->remote, remote, remote->sa_len);
  }
  return target;
}

SCNetworkReachabilityRef SCNetworkReachabilityCreateWithAddress(CFAllocatorRef allocator, const struct sockaddr *address) {
  TRACE("allocator=%p, address=%p", allocator, address);
  return SCNetworkReachabilityCreateWithAddressPair(allocator, NULL, address);
}

SCNetworkReachabilityRef SCNetworkReachabilityCreateWithName(CFAllocatorRef allocator, const char *name) {
  TRACE("allocator=%p, name=%s", allocator, name);
  if (!name || !*name) {
    fail(kSCStatusInvalidArgument);
    return NULL;
  }
  Reachability *target = createReachability(allocator);
  target->name = strdup(name);
  return target;
}

enum {
  reachable = kSCNetworkReachabilityFlagsReachable,
  direct = reachable | kSCNetworkReachabilityFlagsIsDirect, // without a gateway
  own = direct | kSCNetworkReachabilityFlagsIsLocalAddress
};

static SCNetworkReachabilityFlags flagsOfIPv4(struct in_addr address) {
  uint32_t host = ntohl(address.s_addr);
  if (IN_LOOPBACK(host)) {
    return own;
  }
  SCNetworkReachabilityFlags flags = IN_LINKLOCAL(host) ? direct : reachable;
  struct ifaddrs *list;
  getifaddrs(&list);
  for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
    if (entry->ifa_addr && entry->ifa_addr->sa_family == AF_INET) {
      uint32_t mine = ntohl(((struct sockaddr_in *) entry->ifa_addr)->sin_addr.s_addr), mask = ntohl(((struct sockaddr_in *) entry->ifa_netmask)->sin_addr.s_addr);
      if (host == mine) {
        flags = own;
      } else if ((host & mask) == (mine & mask)) {
        flags |= direct;
      }
    }
  }
  freeifaddrs(list);
  return flags;
}

static SCNetworkReachabilityFlags flagsOfIPv6(const struct in6_addr *address) {
  return IN6_IS_ADDR_LOOPBACK(address) ? own : IN6_IS_ADDR_LINKLOCAL(address) ? 0 : reachable;
}

static SCNetworkReachabilityFlags flagsOfAddress(const struct sockaddr_storage *address) {
  return address->ss_family == AF_INET ? flagsOfIPv4(((struct sockaddr_in *) address)->sin_addr) : flagsOfIPv6(&((struct sockaddr_in6 *) address)->sin6_addr);
}

static SCNetworkReachabilityFlags flagsOfName(const char *name) {
  struct in_addr address;
  struct in6_addr address6;
  if (inet_pton(AF_INET, name, &address) == 1) {
    return flagsOfIPv4(address);
  }
  if (inet_pton(AF_INET6, name, &address6) == 1) {
    return flagsOfIPv6(&address6);
  }
  return strcmp(name, "localhost") == 0 ? own : reachable; // without a look whether there is such a host
}

static SCNetworkReachabilityFlags flagsOf(const Reachability *target) {
  if (target->name) {
    return flagsOfName(target->name);
  }
  if (target->local.ss_len && (flagsOfAddress(&target->local) & kSCNetworkReachabilityFlagsIsLocalAddress) == 0) {
    return 0;
  }
  return target->remote.ss_len ? flagsOfAddress(&target->remote) : reachable;
}

Boolean SCNetworkReachabilityGetFlags(SCNetworkReachabilityRef target, SCNetworkReachabilityFlags *flags) {
  *flags = flagsOf(target);
  TRACE("target=%p, flags=0x%x", target, *flags);
  return TRUE;
}

Boolean SCNetworkReachabilitySetCallback(SCNetworkReachabilityRef ref, SCNetworkReachabilityCallBack callback, SCNetworkReachabilityContext *context) {
  TRACE("target=%p, callback=%p, context=%p", ref, callback, context);
  Reachability *target = (Reachability *) ref;
  SCNetworkReachabilityContext before = target->context;
  if (context) {
    target->context = *context;
    if (context->retain) {
      target->context.info = (void *) context->retain(context->info);
    }
  } else {
    memset(&target->context, 0, sizeof(target->context));
  }
  if (before.release) {
    before.release(before.info);
  }
  target->callback = callback;
  return TRUE;
}

static void tell(Reachability *target) {
  if (target->callback) {
    target->callback(target, flagsOf(target), target->context.info);
  }
}

static void perform(void *info) {
  Reachability *target = info;
  if (target->found) {
    target->found = false;
    tell(target);
  }
}

Boolean SCNetworkReachabilityScheduleWithRunLoop(SCNetworkReachabilityRef ref, CFRunLoopRef runLoop, CFStringRef mode) {
  TRACE("target=%p, runLoop=%p", ref, runLoop);
  Reachability *target = (Reachability *) ref;
  if (!runLoop || !mode || target->queue) {
    return fail(kSCStatusInvalidArgument);
  }
  bool first = !target->source;
  if (first) {
    CFRunLoopSourceContext context = {0, target, CFRetain, CFRelease, NULL, NULL, NULL, NULL, NULL, perform};
    target->source = CFRunLoopSourceCreate(NULL, 0, &context);
  }
  const void *values[] = {runLoop, mode};
  CFArrayRef schedule = CFArrayCreate(NULL, values, 2, &kCFTypeArrayCallBacks);
  CFArrayAppendValue(target->schedules, schedule);
  CFRelease(schedule);
  CFRunLoopAddSource(runLoop, target->source, mode);
  if (first && target->name) {
    target->found = true;
    CFRunLoopSourceSignal(target->source);
    CFRunLoopWakeUp(runLoop);
  }
  return TRUE;
}

Boolean SCNetworkReachabilityUnscheduleFromRunLoop(SCNetworkReachabilityRef ref, CFRunLoopRef runLoop, CFStringRef mode) {
  TRACE("target=%p, runLoop=%p", ref, runLoop);
  Reachability *target = (Reachability *) ref;
  if (!runLoop || !mode) {
    return fail(kSCStatusInvalidArgument);
  }
  const void *values[] = {runLoop, mode};
  CFArrayRef schedule = CFArrayCreate(NULL, values, 2, &kCFTypeArrayCallBacks);
  CFIndex index = CFArrayGetFirstIndexOfValue(target->schedules, CFRangeMake(0, CFArrayGetCount(target->schedules)), schedule);
  if (index != kCFNotFound) {
    CFArrayRemoveValueAtIndex(target->schedules, index);
    if (!CFArrayContainsValue(target->schedules, CFRangeMake(0, CFArrayGetCount(target->schedules)), schedule)) {
      CFRunLoopRemoveSource(runLoop, target->source, mode);
    }
  }
  CFRelease(schedule);
  if (index == kCFNotFound) {
    return fail(kSCStatusInvalidArgument);
  }
  if (CFArrayGetCount(target->schedules) == 0) {
    CFRunLoopSourceRef source = target->source;
    target->source = NULL;
    CFRunLoopSourceInvalidate(source); // which releases the target
    CFRelease(source);
  }
  return TRUE;
}

Boolean SCNetworkReachabilitySetDispatchQueue(SCNetworkReachabilityRef ref, dispatch_queue_t queue) {
  TRACE("target=%p, queue=%p", ref, queue);
  Reachability *target = (Reachability *) ref;
  if (queue ? target->queue || target->source : !target->queue) {
    return fail(kSCStatusInvalidArgument);
  }
  if (!queue) {
    dispatch_release(target->queue);
    target->queue = NULL;
    CFRelease(target);
    return TRUE;
  }
  dispatch_retain(queue);
  target->queue = queue;
  CFRetain(target);
  if (target->name) {
    CFRetain(target);
    dispatch_async(queue, ^{
      if (target->queue == queue) {
        tell(target);
      }
      CFRelease(target);
    });
  }
  return TRUE;
}

#pragma mark - WiFi

const CFStringRef kCNNetworkInfoKeySSID = CFSTR("SSID");
const CFStringRef kCNNetworkInfoKeyBSSID = CFSTR("BSSID");
const CFStringRef kCNNetworkInfoKeySSIDData = CFSTR("SSIDDATA");

CFArrayRef CNCopySupportedInterfaces() {
  TRACE("");
  const void *name = CFSTR("en0");
  return CFArrayCreate(NULL, &name, 1, &kCFTypeArrayCallBacks);
}

CFDictionaryRef CNCopyCurrentNetworkInfo(CFStringRef interfaceName) {
  TRACE("interface=%p", interfaceName);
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

#pragma mark - The store of configd, as far as Foundation uses it, which looks up the proxies there

const CFStringRef kSCPropNetProxiesFTPPassive = CFSTR("FTPPassive");

static DEFINE_TYPE(getStoreType, "SCDynamicStore")

/** Nothing in the store ever changes, so that the callback is never called. */
SCDynamicStoreRef SCDynamicStoreCreate(CFAllocatorRef allocator, CFStringRef name, SCDynamicStoreCallBack callback, SCDynamicStoreContext *context) {
  TRACE("name=%p, callback=%p", name, callback);
  return createObject(allocator, getStoreType(), sizeof(CFRuntimeBase));
}

static void performNothing(void *info) {
}

CFRunLoopSourceRef SCDynamicStoreCreateRunLoopSource(CFAllocatorRef allocator, SCDynamicStoreRef store, CFIndex order) {
  TRACE("store=%p", store);
  if (!store) {
    fail(kSCStatusNoStoreSession);
    return NULL;
  }
  CFRunLoopSourceContext context = {0, (void *) store, CFRetain, CFRelease, NULL, NULL, NULL, NULL, NULL, performNothing};
  return CFRunLoopSourceCreate(allocator, order, &context);
}

Boolean SCDynamicStoreSetNotificationKeys(SCDynamicStoreRef store, CFArrayRef keys, CFArrayRef patterns) {
  TRACE("store=%p", store);
  return TRUE;
}

CFStringRef SCDynamicStoreKeyCreateProxies(CFAllocatorRef allocator) {
  return CFStringCreateCopy(allocator, CFSTR("State:/Network/Global/Proxies"));
}

/** What a device without a proxy has, as CFNetworkCopySystemProxySettings. */
CFDictionaryRef SCDynamicStoreCopyProxies(SCDynamicStoreRef store) {
  TRACE("store=%p", store);
  const void *hosts[] = {CFSTR("*.local"), CFSTR("169.254/16")};
  CFArrayRef exceptions = CFArrayCreate(NULL, hosts, 2, &kCFTypeArrayCallBacks);
  int one = 1;
  CFNumberRef passive = CFNumberCreate(NULL, kCFNumberIntType, &one);
  const void *keys[] = {CFSTR("ExceptionsList"), CFSTR("FTPPassive")};
  const void *values[] = {exceptions, passive};
  CFDictionaryRef proxies = CFDictionaryCreate(NULL, keys, values, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFRelease(exceptions);
  CFRelease(passive);
  return proxies;
}

#pragma mark - The settings of the system, which an app can read but not write

typedef struct {
  CFRuntimeBase base;
  CFStringRef name;
  CFStringRef id; // or NULL
  CFStringRef path;
  CFMutableDictionaryRef values;
  bool accessed;
  bool changed;
} Preferences;

static void finalizePreferences(CFTypeRef object) {
  const Preferences *preferences = object;
  CFRelease(preferences->name);
  if (preferences->id) {
    CFRelease(preferences->id);
  }
  CFRelease(preferences->path);
  CFRelease(preferences->values);
}

static CFStringRef describePreferences(CFTypeRef object) {
  const Preferences *preferences = object;
  return CFStringCreateWithFormat(NULL, NULL, CFSTR("<SCPreferences %p [%p]> {name = %@, id = %@, path = %@%s%s}"),
      object, CFGetAllocator(object), preferences->name, preferences->id ? preferences->id : CFSTR("[default]"), preferences->path,
      preferences->accessed ? ", accessed" : "", preferences->changed ? ", changed" : "");
}

DEFINE_TYPE(SCPreferencesGetTypeID, "SCPreferences", .finalize = finalizePreferences, .copyDebugDescription = describePreferences)

/** Gives an empty dictionary for a file that is none of settings, and tells whether there is a file. */
static CFMutableDictionaryRef copyValues(CFStringRef path, bool *exists) {
  CFURLRef url = CFURLCreateWithFileSystemPath(NULL, path, kCFURLPOSIXPathStyle, FALSE);
  CFReadStreamRef stream = CFReadStreamCreateWithFile(NULL, url);
  CFRelease(url);
  *exists = CFReadStreamOpen(stream);
  CFPropertyListRef values = *exists ? CFPropertyListCreateWithStream(NULL, stream, 0, kCFPropertyListImmutable, NULL, NULL) : NULL;
  CFRelease(stream);
  CFMutableDictionaryRef copy;
  if (values && CFGetTypeID(values) == CFDictionaryGetTypeID()) {
    copy = CFDictionaryCreateMutableCopy(NULL, 0, values);
  } else {
    copy = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  }
  if (values) {
    CFRelease(values);
  }
  return copy;
}

SCPreferencesRef SCPreferencesCreate(CFAllocatorRef allocator, CFStringRef name, CFStringRef prefsID) {
  TRACE("prefsID=%p", prefsID);
  Preferences *preferences = createObject(allocator, SCPreferencesGetTypeID(), sizeof(Preferences));
  preferences->name = CFStringCreateCopy(NULL, name);
  preferences->id = prefsID ? CFStringCreateCopy(NULL, prefsID) : NULL;
  if (prefsID && CFStringHasPrefix(prefsID, CFSTR("/"))) {
    preferences->path = CFStringCreateCopy(NULL, prefsID);
  } else {
    preferences->path = CFStringCreateWithFormat(NULL, NULL, CFSTR("/Library/Preferences/SystemConfiguration/%@"), prefsID ? prefsID : CFSTR("preferences.plist"));
  }
  bool exists;
  preferences->values = copyValues(preferences->path, &exists);
  fail(exists ? kSCStatusOK : kSCStatusNoConfigFile);
  return (SCPreferencesRef) preferences;
}

CFPropertyListRef SCPreferencesGetValue(SCPreferencesRef ref, CFStringRef key) {
  Preferences *preferences = (Preferences *) ref;
  if (!preferences) {
    fail(kSCStatusNoPrefsSession);
    return NULL;
  }
  preferences->accessed = true;
  CFPropertyListRef value = CFDictionaryGetValue(preferences->values, key);
  if (!value) {
    fail(kSCStatusNoKey);
  }
  return value;
}

/** Only this object has the new value, as long as it is not written. */
Boolean SCPreferencesSetValue(SCPreferencesRef ref, CFStringRef key, CFPropertyListRef value) {
  Preferences *preferences = (Preferences *) ref;
  if (!preferences) {
    return fail(kSCStatusNoPrefsSession);
  }
  preferences->accessed = true;
  preferences->changed = true;
  CFDictionarySetValue(preferences->values, key, value);
  return TRUE;
}

Boolean SCPreferencesLock(SCPreferencesRef preferences, Boolean wait) {
  return fail(preferences ? kSCStatusAccessError : kSCStatusNoPrefsSession);
}

Boolean SCPreferencesUnlock(SCPreferencesRef preferences) {
  return fail(preferences ? kSCStatusNeedLock : kSCStatusNoPrefsSession);
}

Boolean SCPreferencesCommitChanges(SCPreferencesRef preferences) {
  return fail(preferences ? kSCStatusAccessError : kSCStatusNoPrefsSession);
}

Boolean SCPreferencesApplyChanges(SCPreferencesRef preferences) {
  return fail(preferences ? kSCStatusAccessError : kSCStatusNoPrefsSession);
}

/** The files do not change, so the callback is never called. */
Boolean SCPreferencesSetCallback(SCPreferencesRef preferences, SCPreferencesCallBack callback, SCPreferencesContext *context) {
  TRACE("callback=%p", callback);
  return preferences ? TRUE : fail(kSCStatusNoPrefsSession);
}

Boolean SCPreferencesSetDispatchQueue(SCPreferencesRef preferences, dispatch_queue_t queue) {
  TRACE("queue=%p", queue);
  return preferences ? TRUE : fail(kSCStatusNoPrefsSession);
}

/** The name that the user gave the device. */
CFStringRef SCDynamicStoreCopyComputerName(SCDynamicStoreRef store, CFStringEncoding *encoding) {
  TRACE("store=%p", store);
  bool exists;
  CFMutableDictionaryRef settings = copyValues(CFSTR("/Library/Preferences/SystemConfiguration/preferences.plist"), &exists);
  CFDictionaryRef system = CFDictionaryGetValue(settings, CFSTR("System"));
  CFStringRef name = CFRetain(CFDictionaryGetValue(CFDictionaryGetValue(system, CFSTR("System")), CFSTR("ComputerName")));
  if (encoding) {
    *encoding = kCFStringEncodingUTF8;
  }
  CFRelease(settings);
  return name;
}
