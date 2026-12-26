#import <Foundation/Foundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <notify.h>
#include "io_test.h"

// What configd and notifyd answer, the servers of the dynamic store and of notifications: values of our own that sessions
// share, and what they are told of changes. Everything here is so on an iPhone 5s with iOS 7.1.2, for root.

typedef const void *Store;
typedef void (*callback_t)(Store store, CFArrayRef keys, void *info);

typedef struct {
  CFIndex version;
  void *info;
  const void *(*retain)(const void *info);
  void (*release)(const void *info);
  CFStringRef (*describe)(const void *info);
} StoreContext;

#define KEY(name) CFSTR("unidbg:" name)

// SCDynamicStoreCreate and so on, which the SDK does not allow for iOS
#define FUNCTION(type, name, ...) static type (*name)(__VA_ARGS__)
FUNCTION(Store, StoreCreate, CFAllocatorRef, CFStringRef, callback_t, StoreContext *);
FUNCTION(Store, StoreCreateWithOptions, CFAllocatorRef, CFStringRef, CFDictionaryRef, callback_t, StoreContext *);
FUNCTION(CFArrayRef, StoreCopyKeyList, Store, CFStringRef);
FUNCTION(CFPropertyListRef, StoreCopyValue, Store, CFStringRef);
FUNCTION(CFDictionaryRef, StoreCopyMultiple, Store, CFArrayRef, CFArrayRef);
FUNCTION(Boolean, StoreAddValue, Store, CFStringRef, CFPropertyListRef);
FUNCTION(Boolean, StoreAddTemporaryValue, Store, CFStringRef, CFPropertyListRef);
FUNCTION(Boolean, StoreSetValue, Store, CFStringRef, CFPropertyListRef);
FUNCTION(Boolean, StoreSetMultiple, Store, CFDictionaryRef, CFArrayRef, CFArrayRef);
FUNCTION(Boolean, StoreRemoveValue, Store, CFStringRef);
FUNCTION(Boolean, StoreNotifyValue, Store, CFStringRef);
FUNCTION(Boolean, StoreSetNotificationKeys, Store, CFArrayRef, CFArrayRef);
FUNCTION(CFArrayRef, StoreCopyNotifiedKeys, Store);
FUNCTION(CFRunLoopSourceRef, StoreCreateRunLoopSource, CFAllocatorRef, Store, CFIndex);
FUNCTION(Boolean, StoreSetDispatchQueue, Store, dispatch_queue_t);

#define FIND(name) CHECK((name = (typeof(name)) dlsym(RTLD_DEFAULT, "SCDynamic" #name)))

static int find_functions() {
  FIND(StoreCreate);
  FIND(StoreCreateWithOptions);
  FIND(StoreCopyKeyList);
  FIND(StoreCopyValue);
  FIND(StoreCopyMultiple);
  FIND(StoreAddValue);
  FIND(StoreAddTemporaryValue);
  FIND(StoreSetValue);
  FIND(StoreSetMultiple);
  FIND(StoreRemoveValue);
  FIND(StoreNotifyValue);
  FIND(StoreSetNotificationKeys);
  FIND(StoreCopyNotifiedKeys);
  FIND(StoreCreateRunLoopSource);
  FIND(StoreSetDispatchQueue);
  return 0;
}

static NSString *joined(CFArrayRef keys) {
  return [[(__bridge_transfer NSArray *) keys sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","];
}

static NSString *keys(Store store, NSString *pattern) {
  return joined(StoreCopyKeyList(store, (__bridge CFStringRef) pattern));
}

static id value(Store store, CFStringRef key) {
  return (__bridge_transfer id) StoreCopyValue(store, key);
}

#define SET(store, key, value) StoreSetValue(store, KEY(key), (__bridge CFPropertyListRef) (value))
// What a run that failed has left
static void clean(Store store) {
  for (NSString *key in [keys(store, @"unidbg:.*") componentsSeparatedByString:@","]) {
    StoreRemoveValue(store, (__bridge CFStringRef) key);
  }
}

#define REFUSED(call, error) CHECK(!(call) && SCError() == (error))
#define EQUAL(text, call) CHECK([(call) isEqualToString:@text])

API int configuration_values() {
  CHECK(find_functions() == 0);
  Store one = StoreCreate(NULL, CFSTR("unidbg"), NULL, NULL), other = StoreCreate(NULL, CFSTR("unidbg other"), NULL, NULL);
  CHECK(one && other);
  clean(one);
  REFUSED(StoreCopyValue(one, KEY("a")), kSCStatusNoKey);
  CHECK(StoreAddValue(one, KEY("a"), CFSTR("first")));
  REFUSED(StoreAddValue(one, KEY("a"), CFSTR("second")), kSCStatusKeyExists);
  EQUAL("first", value(other, KEY("a")));
  NSDictionary *tree = @{@"x" : @[ @1, @"two", @3.5, @YES, [NSData dataWithBytes:"ab" length:2] ]};
  CHECK(SET(one, "a", tree) && [value(other, KEY("a")) isEqual:tree]);
  CHECK(SET(one, "b", @"new"));
  REFUSED(StoreRemoveValue(one, KEY("none")), kSCStatusNoKey);
  CHECK(StoreNotifyValue(one, KEY("none")));
  CHECK(StoreAddTemporaryValue(other, KEY("t"), CFSTR("temporary")));

  EQUAL("unidbg:a,unidbg:b,unidbg:t", keys(one, @"unidbg:.*"));
  EQUAL("unidbg:a", keys(one, @".*:a"));
  EQUAL("unidbg:a,unidbg:t", keys(one, @"unidbg:(a|t)"));
  EQUAL("", keys(one, @"unidbg:")); // a pattern has to match the whole key
  REFUSED(StoreCopyKeyList(one, CFSTR("unidbg:[ab")), kSCStatusFailed);
  NSDictionary *several = (__bridge_transfer id) StoreCopyMultiple(one, (__bridge CFArrayRef) @[ @"unidbg:a", @"unidbg:none" ], (__bridge CFArrayRef) @[ @"unidbg:[bt]" ]);
  CHECK(several.count == 3 && [several[@"unidbg:t"] isEqual:@"temporary"]);

  // a temporary value goes with its session, and all of a session that asks for it
  CFRelease(other);
  usleep(200000);
  EQUAL("unidbg:a,unidbg:b", keys(one, @"unidbg:.*"));
  other = StoreCreateWithOptions(NULL, CFSTR("unidbg keys"), (__bridge CFDictionaryRef) @{@"UseSessionKeys" : @YES}, NULL, NULL);
  CHECK(SET(other, "session", @1));
  EQUAL("unidbg:a,unidbg:b,unidbg:session", keys(one, @"unidbg:.*"));
  CFRelease(other);
  usleep(200000);
  CHECK(StoreRemoveValue(one, KEY("a")) && StoreRemoveValue(one, KEY("b")));
  EQUAL("", keys(one, @"unidbg:.*"));
  CFRelease(one);
  return 0;
}

static NSString *changed;

static void on_change(Store store, CFArrayRef list, void *info) {
  changed = [joined(CFArrayCreateCopy(NULL, list)) stringByAppendingFormat:@" %ld", (long) info];
}

API int configuration_changes() {
  CHECK(find_functions() == 0);
  StoreContext context = {0, (void *) 7};
  Store one = StoreCreate(NULL, CFSTR("unidbg"), on_change, &context), other = StoreCreate(NULL, CFSTR("unidbg other"), NULL, NULL);
  CHECK(StoreSetNotificationKeys(one, (__bridge CFArrayRef) @[ @"unidbg:a" ], (__bridge CFArrayRef) @[ @"unidbg:[xyz]" ]));
  REFUSED(StoreSetNotificationKeys(one, NULL, (__bridge CFArrayRef) @[ @"unidbg:[xyz" ]), kSCStatusInvalidArgument);
  CHECK(StoreSetNotificationKeys(one, (__bridge CFArrayRef) @[ @"unidbg:a" ], (__bridge CFArrayRef) @[ @"unidbg:[xyz]" ]));
  EQUAL("", joined(StoreCopyNotifiedKeys(one)));
  CHECK(SET(other, "a", @5) && SET(other, "a", @5) && SET(other, "x", @5) && SET(other, "b", @6));
  EQUAL("unidbg:a,unidbg:x", joined(StoreCopyNotifiedKeys(one)));
  EQUAL("", joined(StoreCopyNotifiedKeys(one)));
  CHECK(SET(one, "a", @8)); // also what the session does itself
  EQUAL("unidbg:a", joined(StoreCopyNotifiedKeys(one)));
  CHECK(StoreNotifyValue(other, KEY("y")) && StoreRemoveValue(other, KEY("x")));
  EQUAL("unidbg:x,unidbg:y", joined(StoreCopyNotifiedKeys(one)));
  CHECK(StoreSetMultiple(other, (__bridge CFDictionaryRef) @{@"unidbg:x" : @1, @"unidbg:b" : @2}, (__bridge CFArrayRef) @[ @"unidbg:a", @"unidbg:none" ], (__bridge CFArrayRef) @[ @"unidbg:z" ]));
  EQUAL("unidbg:a,unidbg:x,unidbg:z", joined(StoreCopyNotifiedKeys(one)));

  CFRunLoopSourceRef source = StoreCreateRunLoopSource(NULL, one, 0);
  CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopDefaultMode);
  CHECK(SET(other, "a", @9) && SET(other, "z", @9));
  CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.3, false);
  EQUAL("unidbg:a,unidbg:z 7", changed);
  REFUSED(StoreSetDispatchQueue(one, dispatch_get_global_queue(0, 0)), kSCStatusInvalidArgument); // it has the source
  CFRunLoopSourceInvalidate(source);
  CFRelease(source);
  CHECK(StoreSetDispatchQueue(one, dispatch_get_global_queue(0, 0)));
  changed = nil;
  CHECK(StoreNotifyValue(other, KEY("a")));
  for (int i = 0; i < 100 && !changed; i++) {
    usleep(10000);
  }
  EQUAL("unidbg:a 7", changed);
  CHECK(StoreSetDispatchQueue(one, NULL));
  clean(one);
  EQUAL("", keys(one, @"unidbg:.*"));
  CFRelease(one);
  CFRelease(other);
  return 0;
}

#define NAME "unidbg.test.notification"

static int seen;

static void on_notification(CFNotificationCenterRef center, void *observer, CFStringRef name, const void *object, CFDictionaryRef info) {
  seen += observer == &seen && CFEqual(name, CFSTR(NAME));
}

API int configuration_notifications() {
  int token, other, changes = -1;
  uint64_t state = 1;
  CHECK(notify_register_check(NAME, &token) == NOTIFY_STATUS_OK);
  CHECK(notify_check(token, &changes) == NOTIFY_STATUS_OK && changes == 1); // the first time always
  CHECK(notify_check(token, &changes) == NOTIFY_STATUS_OK && changes == 0);
  CHECK(notify_post(NAME) == NOTIFY_STATUS_OK && notify_post(NAME) == NOTIFY_STATUS_OK);
  usleep(100000); // a post does not wait for the server
  CHECK(notify_check(token, &changes) == NOTIFY_STATUS_OK && changes == 1);
  CHECK(notify_check(token, &changes) == NOTIFY_STATUS_OK && changes == 0);

  // a name has one number for everyone
  CHECK(notify_get_state(token, &state) == NOTIFY_STATUS_OK && state == 0);
  CHECK(notify_register_check(NAME, &other) == NOTIFY_STATUS_OK && other != token);
  CHECK(notify_set_state(token, 0x123456789abcdefULL) == NOTIFY_STATUS_OK);
  CHECK(notify_get_state(other, &state) == NOTIFY_STATUS_OK && state == 0x123456789abcdefULL);
  CHECK(notify_set_state(token, 0) == NOTIFY_STATUS_OK);
  CHECK(notify_cancel(other) == NOTIFY_STATUS_OK && notify_cancel(token) == NOTIFY_STATUS_OK);
  CHECK(notify_check(token, &changes) == NOTIFY_STATUS_INVALID_TOKEN && notify_cancel(token) == NOTIFY_STATUS_INVALID_TOKEN);

  // a message to a port, with the token as its id
  mach_port_t port = MACH_PORT_NULL;
  struct {
    mach_msg_header_t head;
    char more[64];
  } message;
  CHECK(notify_register_mach_port(NAME, &port, 0, &token) == NOTIFY_STATUS_OK && port != MACH_PORT_NULL);
  CHECK(mach_msg(&message.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), port, 50, MACH_PORT_NULL) == MACH_RCV_TIMED_OUT);
  CHECK(notify_post(NAME) == NOTIFY_STATUS_OK);
  CHECK(mach_msg(&message.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), port, 1000, MACH_PORT_NULL) == MACH_MSG_SUCCESS && message.head.msgh_id == token);
  CHECK(notify_cancel(token) == NOTIFY_STATUS_OK);

  __block int calls = 0, called = 0;
  dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
  CHECK(notify_register_dispatch(NAME, &token, dispatch_get_global_queue(0, 0), ^(int which) {
    calls++;
    called = which;
    dispatch_semaphore_signal(semaphore);
  }) == NOTIFY_STATUS_OK);
  CHECK(notify_post(NAME) == NOTIFY_STATUS_OK);
  CHECK(!dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)) && calls == 1 && called == token);
  CHECK(notify_suspend(token) == NOTIFY_STATUS_OK && notify_post(NAME) == NOTIFY_STATUS_OK && notify_post(NAME) == NOTIFY_STATUS_OK);
  CHECK(dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC)));
  CHECK(notify_resume(token) == NOTIFY_STATUS_OK); // tells of all that was missed at once
  CHECK(!dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)));
  CHECK(dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC)) && calls == 2);
  CHECK(notify_cancel(token) == NOTIFY_STATUS_OK);

  // the same by way of CoreFoundation
  CFNotificationCenterRef center = CFNotificationCenterGetDarwinNotifyCenter();
  CFNotificationCenterAddObserver(center, &seen, on_notification, CFSTR(NAME), NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
  CHECK(notify_post(NAME) == NOTIFY_STATUS_OK);
  CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.3, true);
  CHECK(seen == 1);
  CFNotificationCenterRemoveEveryObserver(center, &seen);
  return 0;
}
