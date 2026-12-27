#import <Foundation/Foundation.h>
#import <Security/SecureTransport.h>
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

/** As above, but in the way that a copy of a request has it as well. */
#define KEPT_BOOL(name, setter, unset) \
@implementation NSURLRequest (name) \
- (BOOL)name { \
  id kept = [NSURLProtocol propertyForKey:@#name inRequest:self]; \
  return kept ? [kept boolValue] : unset; \
} \
@end \
@implementation NSMutableURLRequest (name) \
- (void)setter:(BOOL)name { \
  [NSURLProtocol setProperty:@(name) forKey:@#name inRequest:self]; \
} \
@end
KEPT_BOOL(allowsExpensiveNetworkAccess, setAllowsExpensiveNetworkAccess, YES)
KEPT_BOOL(allowsConstrainedNetworkAccess, setAllowsConstrainedNetworkAccess, YES)
KEPT_BOOL(assumesHTTP3Capable, setAssumesHTTP3Capable, NO)
KEPT_BOOL(requiresDNSSECValidation, setRequiresDNSSECValidation, NO)

KEPT_BOOL(allowsPersistentDNS, setAllowsPersistentDNS, NO)
KEPT_BOOL(allowsUltraConstrainedNetworkAccess, setAllowsUltraConstrainedNetworkAccess, NO)

@implementation NSURLRequest (Attribution)
- (NSURLRequestAttribution)attribution {
  return [[NSURLProtocol propertyForKey:@"attribution" inRequest:self] unsignedIntegerValue];
}
- (NSString *)cookiePartitionIdentifier {
  return [NSURLProtocol propertyForKey:@"cookiePartitionIdentifier" inRequest:self];
}
@end

@implementation NSMutableURLRequest (Attribution)
- (void)setAttribution:(NSURLRequestAttribution)attribution {
  [NSURLProtocol setProperty:@(attribution) forKey:@"attribution" inRequest:self];
}
- (void)setCookiePartitionIdentifier:(NSString *)identifier {
  if (identifier) {
    [NSURLProtocol setProperty:identifier forKey:@"cookiePartitionIdentifier" inRequest:self];
  } else {
    [NSURLProtocol removePropertyForKey:@"cookiePartitionIdentifier" inRequest:self];
  }
}
@end

@implementation NSHTTPURLResponse (Newer)
- (NSString *)valueForHTTPHeaderField:(NSString *)field {
  NSDictionary *fields = self.allHeaderFields;
  for (NSString *name in fields) {
    if ([name caseInsensitiveCompare:field] == NSOrderedSame) {
      return fields[name];
    }
  }
  return nil;
}
@end

@implementation NSURLProtocol (Newer)
+ (BOOL)canInitWithTask:(NSURLSessionTask *)task {
  return [self canInitWithRequest:task.currentRequest];
}
- (instancetype)initWithTask:(NSURLSessionTask *)task cachedResponse:(NSCachedURLResponse *)response client:(id<NSURLProtocolClient>)client {
  if ((self = [self initWithRequest:task.currentRequest cachedResponse:response client:client])) {
    objc_setAssociatedObject(self, @selector(task), task, OBJC_ASSOCIATION_RETAIN);
  }
  return self;
}
- (NSURLSessionTask *)task {
  return objc_getAssociatedObject(self, _cmd);
}
@end

@implementation NSHTTPCookie (Newer)
+ (void)load {
  method_exchangeImplementations(class_getInstanceMethod(self, @selector(initWithProperties:)), class_getInstanceMethod(self, @selector(unidbg_initWithProperties:)));
}
/** The properties of iOS 7.1 do not keep what it does not know. */
- (instancetype)unidbg_initWithProperties:(NSDictionary *)properties {
  NSHTTPCookie *cookie = [self unidbg_initWithProperties:properties];
  if (cookie) {
    objc_setAssociatedObject(cookie, @selector(sameSitePolicy), properties[NSHTTPCookieSameSitePolicy], OBJC_ASSOCIATION_COPY);
  }
  return cookie;
}
- (NSHTTPCookieStringPolicy)sameSitePolicy {
  return objc_getAssociatedObject(self, _cmd);
}
@end

@implementation NSHTTPCookieStorage (Newer)
- (void)getCookiesForTask:(NSURLSessionTask *)task completionHandler:(void (^)(NSArray<NSHTTPCookie *> *cookies))completionHandler {
  completionHandler([self cookiesForURL:task.currentRequest.URL]);
}
- (void)storeCookies:(NSArray<NSHTTPCookie *> *)cookies forTask:(NSURLSessionTask *)task {
  [self setCookies:cookies forURL:task.currentRequest.URL mainDocumentURL:task.currentRequest.mainDocumentURL];
}
@end

@implementation NSURLCredentialStorage (Newer)
- (void)getCredentialsForProtectionSpace:(NSURLProtectionSpace *)space task:(NSURLSessionTask *)task
                       completionHandler:(void (^)(NSDictionary<NSString *, NSURLCredential *> *credentials))completionHandler {
  completionHandler([self credentialsForProtectionSpace:space]);
}
- (void)getDefaultCredentialForProtectionSpace:(NSURLProtectionSpace *)space task:(NSURLSessionTask *)task
                             completionHandler:(void (^)(NSURLCredential *credential))completionHandler {
  completionHandler([self defaultCredentialForProtectionSpace:space]);
}
- (void)setCredential:(NSURLCredential *)credential forProtectionSpace:(NSURLProtectionSpace *)space task:(NSURLSessionTask *)task {
  [self setCredential:credential forProtectionSpace:space];
}
- (void)setDefaultCredential:(NSURLCredential *)credential forProtectionSpace:(NSURLProtectionSpace *)space task:(NSURLSessionTask *)task {
  [self setDefaultCredential:credential forProtectionSpace:space];
}
- (void)removeCredential:(NSURLCredential *)credential forProtectionSpace:(NSURLProtectionSpace *)space options:(NSDictionary *)options
                    task:(NSURLSessionTask *)task {
  [self removeCredential:credential forProtectionSpace:space options:options];
}
@end

@implementation NSURLCache (Newer)
- (instancetype)initWithMemoryCapacity:(NSUInteger)memoryCapacity diskCapacity:(NSUInteger)diskCapacity directoryURL:(NSURL *)directory {
  return [self initWithMemoryCapacity:memoryCapacity diskCapacity:diskCapacity diskPath:directory.path];
}
- (void)storeCachedResponse:(NSCachedURLResponse *)response forDataTask:(NSURLSessionDataTask *)task {
  [self storeCachedResponse:response forRequest:task.currentRequest];
}
- (void)getCachedResponseForDataTask:(NSURLSessionDataTask *)task completionHandler:(void (^)(NSCachedURLResponse *response))completionHandler {
  completionHandler([self cachedResponseForRequest:task.currentRequest]);
}
- (void)removeCachedResponseForDataTask:(NSURLSessionDataTask *)task {
  [self removeCachedResponseForRequest:task.currentRequest];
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
STORED_BOOL(allowsUltraConstrainedNetworkAccess, setAllowsUltraConstrainedNetworkAccess, NO)
STORED_BOOL(requiresDNSSECValidation, setRequiresDNSSECValidation, NO)
STORED_BOOL(enablesEarlyData, setEnablesEarlyData, NO)
STORED_BOOL(usesClassicLoadingMode, setUsesClassicLoadingMode, YES)
STORED(NSURLSessionMultipathServiceType, multipathServiceType, setMultipathServiceType, NSURLSessionMultipathServiceTypeNone, @(multipathServiceType), [stored integerValue])
/** The old property takes what SecureTransport knows, which ends at TLS 1.2. */
static SSLProtocol oldVersion(tls_protocol_version_t version) {
  return version == tls_protocol_version_TLSv10 ? kTLSProtocol1 : version == tls_protocol_version_TLSv11 ? kTLSProtocol11 : kTLSProtocol12;
}
- (tls_protocol_version_t)TLSMinimumSupportedProtocolVersion {
  NSNumber *version = objc_getAssociatedObject(self, _cmd);
  return version ? version.unsignedShortValue : tls_protocol_version_TLSv12;
}
- (void)setTLSMinimumSupportedProtocolVersion:(tls_protocol_version_t)version {
  objc_setAssociatedObject(self, @selector(TLSMinimumSupportedProtocolVersion), @(version), OBJC_ASSOCIATION_RETAIN);
  ((NSURLSessionConfiguration *) self).TLSMinimumSupportedProtocol = oldVersion(version);
}
- (tls_protocol_version_t)TLSMaximumSupportedProtocolVersion {
  NSNumber *version = objc_getAssociatedObject(self, _cmd);
  return version ? version.unsignedShortValue : tls_protocol_version_TLSv13;
}
- (void)setTLSMaximumSupportedProtocolVersion:(tls_protocol_version_t)version {
  objc_setAssociatedObject(self, @selector(TLSMaximumSupportedProtocolVersion), @(version), OBJC_ASSOCIATION_RETAIN);
  ((NSURLSessionConfiguration *) self).TLSMaximumSupportedProtocol = oldVersion(version);
}
@end

/** Goes on with the progress of a task: 5 percent of it are for what is sent, as newer systems have it. */
@interface UniDbgTaskObserver : NSObject
@end

@implementation UniDbgTaskObserver
- (void)observeValueForKeyPath:(NSString *)keyPath ofObject:(id)object change:(NSDictionary *)change context:(void *)context {
  NSURLSessionTask *task = object;
  NSProgress *progress = objc_getAssociatedObject(task, @selector(progress));
  if (task.state == NSURLSessionTaskStateCompleted) {
    progress.completedUnitCount = progress.totalUnitCount;
    [task removeObserver:self forKeyPath:@"state"];
    [task removeObserver:self forKeyPath:@"countOfBytesReceived"];
  } else if (task.countOfBytesExpectedToReceive > 0) {
    progress.completedUnitCount = 5 + 95 * task.countOfBytesReceived / task.countOfBytesExpectedToReceive;
  }
}
@end

@interface UniDbgSessionTask : NSObject
@end

@implementation UniDbgSessionTask
STORED(float, priority, setPriority, NSURLSessionTaskPriorityDefault, @(priority), [stored floatValue])
STORED(int64_t, countOfBytesClientExpectsToReceive, setCountOfBytesClientExpectsToReceive, NSURLSessionTransferSizeUnknown, @(countOfBytesClientExpectsToReceive), [stored longLongValue])
STORED(int64_t, countOfBytesClientExpectsToSend, setCountOfBytesClientExpectsToSend, NSURLSessionTransferSizeUnknown, @(countOfBytesClientExpectsToSend), [stored longLongValue])
STORED(NSDate *, earliestBeginDate, setEarliestBeginDate, nil, earliestBeginDate, stored)
STORED_BOOL(prefersIncrementalDelivery, setPrefersIncrementalDelivery, YES)
- (NSProgress *)progress {
  static UniDbgTaskObserver *observer;
  @synchronized (self) {
    NSProgress *progress = objc_getAssociatedObject(self, _cmd);
    if (!progress) {
      progress = [NSProgress discreteProgressWithTotalUnitCount:100];
      objc_setAssociatedObject(self, _cmd, progress, OBJC_ASSOCIATION_RETAIN);
      if (((NSURLSessionTask *) self).state == NSURLSessionTaskStateCompleted) {
        progress.completedUnitCount = 100;
        return progress;
      }
      if (!observer) {
        observer = [UniDbgTaskObserver new];
      }
      [self addObserver:observer forKeyPath:@"state" options:0 context:NULL];
      [self addObserver:observer forKeyPath:@"countOfBytesReceived" options:0 context:NULL];
    }
    return progress;
  }
}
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

typedef void (^DataHandler)(NSData *data, NSURLResponse *response, NSError *error);

/** A task that failed has no data. The old system gives an empty one instead of nil. */
static DataHandler without_data_of_failure(DataHandler handler) {
  return handler ? [[^(NSData *data, NSURLResponse *response, NSError *error) { handler(error ? nil : data, response, error); } copy] autorelease] : nil;
}

/** What makes the tasks that have a handler. */
@interface UniDbgSessionBridge : NSObject
@end

@implementation UniDbgSessionBridge
- (id)unidbg_dataTaskForRequest:(NSURLRequest *)request completion:(DataHandler)handler {
  return [self unidbg_dataTaskForRequest:request completion:without_data_of_failure(handler)];
}
- (id)unidbg_uploadTaskForRequest:(NSURLRequest *)request uploadFile:(NSURL *)file bodyData:(NSData *)body completion:(DataHandler)handler {
  return [self unidbg_uploadTaskForRequest:request uploadFile:file bodyData:body completion:without_data_of_failure(handler)];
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
  addMethods([UniDbgSessionBridge class], @"__NSCFLocalSessionBridge");
  Class bridge = NSClassFromString(@"__NSCFLocalSessionBridge");
  for (NSString *name in @[@"dataTaskForRequest:completion:", @"uploadTaskForRequest:uploadFile:bodyData:completion:"]) {
    method_exchangeImplementations(class_getInstanceMethod(bridge, NSSelectorFromString(name)),
                                   class_getInstanceMethod(bridge, NSSelectorFromString([@"unidbg_" stringByAppendingString:name])));
  }
}
