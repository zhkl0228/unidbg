#import <Foundation/Foundation.h>
#import <objc/runtime.h>

// What newer systems added to NSURLSession, which is a part of Foundation for a program.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

const float NSURLSessionTaskPriorityDefault = 0.5f;
const float NSURLSessionTaskPriorityLow = 0.25f;
const float NSURLSessionTaskPriorityHigh = 0.75f;

@interface NSURLSessionConfiguration (Old)
+ (NSURLSessionConfiguration *)backgroundSessionConfiguration:(NSString *)identifier;
@end

/** The old system does nothing with these, but tells what was set. */
#define STORED(type, name, setter, unset, value, get) \
- (type)name { \
  id stored = objc_getAssociatedObject(self, @selector(name)); \
  return stored ? get : unset; \
} \
- (void)setter:(type)name { \
  objc_setAssociatedObject(self, @selector(name), value, OBJC_ASSOCIATION_COPY_NONATOMIC); \
}
#define STORED_BOOL(name, setter, unset) STORED(BOOL, name, setter, unset, @(name), [stored boolValue])

@implementation NSURLSessionConfiguration (Newer)
+ (NSURLSessionConfiguration *)backgroundSessionConfigurationWithIdentifier:(NSString *)identifier {
  return [self backgroundSessionConfiguration:identifier];
}
@end

@interface UniDbgSessionConfiguration : NSObject
@end

@implementation UniDbgSessionConfiguration
STORED(NSString *, sharedContainerIdentifier, setSharedContainerIdentifier, nil, sharedContainerIdentifier, stored)
STORED_BOOL(shouldUseExtendedBackgroundIdleMode, setShouldUseExtendedBackgroundIdleMode, NO)
STORED_BOOL(waitsForConnectivity, setWaitsForConnectivity, NO)
STORED_BOOL(allowsExpensiveNetworkAccess, setAllowsExpensiveNetworkAccess, YES)
STORED_BOOL(allowsConstrainedNetworkAccess, setAllowsConstrainedNetworkAccess, YES)
STORED(NSURLSessionMultipathServiceType, multipathServiceType, setMultipathServiceType, NSURLSessionMultipathServiceTypeNone, @(multipathServiceType), [stored integerValue])
@end

@interface UniDbgSessionTask : NSObject
@end

@implementation UniDbgSessionTask
STORED(float, priority, setPriority, NSURLSessionTaskPriorityDefault, @(priority), [stored floatValue])
@end

@interface UniDbgSession : NSObject
@end

@implementation UniDbgSession
- (void)getAllTasksWithCompletionHandler:(void (^)(NSArray *tasks))completionHandler {
  [(NSURLSession *) self getTasksWithCompletionHandler:^(NSArray *data, NSArray *uploads, NSArray *downloads) {
    completionHandler([[data arrayByAddingObjectsFromArray:uploads] arrayByAddingObjectsFromArray:downloads]);
  }];
}
@end

static void addMethods(Class from, NSString *to) {
  unsigned count;
  Method *methods = class_copyMethodList(from, &count);
  for (unsigned i = 0; i < count; i++) {
    class_addMethod(NSClassFromString(to), method_getName(methods[i]), method_getImplementation(methods[i]), method_getTypeEncoding(methods[i]));
  }
  free(methods);
}

/** The objects are of private classes, which do not descend from the public ones. */
__attribute__((constructor)) static void addToSessions() {
  addMethods([UniDbgSessionConfiguration class], @"__NSCFURLSessionConfiguration");
  addMethods([UniDbgSessionTask class], @"__NSCFURLSessionTask");
  addMethods([UniDbgSession class], @"__NSCFURLSession");
}
