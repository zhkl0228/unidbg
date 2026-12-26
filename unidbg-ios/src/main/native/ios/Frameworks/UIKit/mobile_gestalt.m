#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#import <xpc/xpc.h>

// MobileGestaltHelper, which MobileGestalt asks for what the sandbox keeps from a program, such as the serial number. It has the
// answers that the entitlement com.apple.private.MobileGestalt.AllowedProtectedKeys of the program lists.

extern xpc_object_t xpc_copy_entitlement_for_token(const char *name, audit_token_t *token);
extern CFTypeRef _CFXPCCreateCFObjectFromXPCObject(xpc_object_t object);

// Where the MobileGestalt of iOS 7.1 has what is not exported
#define SET_SERVER 0x5c30 // _MGSetServer()
#define IS_SERVER 0x3dc41 // the byte that it sets, for good
#define IS_CACHED 0x3d7c0 // a byte for each question
#define QUESTIONS 0xf8

/** Both ends of the connection, as the helper runs in the process. */
@interface UniDbgGestaltHelper : NSObject
@property(nonatomic, copy) void (^invalidationHandler)(void);
@end

@implementation UniDbgGestaltHelper
- (void)setRemoteObjectInterface:(NSXPCInterface *)interface {
}
- (void)resume {
}
- (void)invalidate { // which is how MobileGestalt ends its wait for the answer
  self.invalidationHandler();
}
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler {
  return self;
}
- (id)valueForEntitlement:(NSString *)name {
  audit_token_t token = {.val = {[5] = getpid(), [7] = -1}}; // no version of the pid: only that counts
  xpc_object_t value = xpc_copy_entitlement_for_token(name.UTF8String, &token);
  if (!value) {
    return nil;
  }
  CFTypeRef object = _CFXPCCreateCFObjectFromXPCObject(value);
  xpc_release(value);
  return [(id) object autorelease];
}
- (pid_t)processIdentifier {
  return getpid();
}
- (void)getServerAnswerForQuestion:(NSString *)question reply:(void (^)(NSDictionary *answer))reply {
  void (*setServer)(void) = dlsym(RTLD_DEFAULT, "_MGSetServer");
  CFTypeRef (*copyAnswer)(id connection, NSString *question, int *error, CFStringRef *log) = dlsym(RTLD_DEFAULT, "_MGServerCopyAnswerWithError");
  uint8_t *image = (uint8_t *) setServer - SET_SERVER, *server = image + IS_SERVER;
  int error = 0;
  CFStringRef log = NULL;
  CFTypeRef answer;
  @synchronized ([UniDbgGestaltHelper class]) {
    uint8_t cached[QUESTIONS];
    memcpy(cached, image + IS_CACHED, QUESTIONS);
    NSAssert(!*server, @"MobileGestalt is a server already");
    setServer();
    NSAssert(*server == 1, @"This is not the MobileGestalt of iOS 7.1");
    answer = copyAnswer(self, question, &error, &log);
    *server = 0;
    memcpy(image + IS_CACHED, cached, QUESTIONS); // the process does not get to know what the helper has asked itself
  }
  NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObject:@(error) forKey:@"error"];
  if (answer) {
    result[@"answer"] = [(id) answer autorelease];
  }
  if (log) {
    result[@"logString"] = [(id) log autorelease];
  }
  reply(result);
}
- (void)dealloc {
  [_invalidationHandler release];
  [super dealloc];
}
@end

static id (*connect)(NSXPCConnection *self, SEL selector, NSString *name, NSXPCConnectionOptions options);

static id connectToService(NSXPCConnection *self, SEL selector, NSString *name, NSXPCConnectionOptions options) {
  if (![name isEqualToString:@"com.apple.mobilegestalt.xpc"]) {
    return connect(self, selector, name, options);
  }
  [self release];
  return (id) [[UniDbgGestaltHelper alloc] init];
}

@implementation NSXPCConnection (UniDbgGestalt)
+ (void)load {
  Method method = class_getInstanceMethod(self, @selector(initWithMachServiceName:options:));
  connect = (void *) method_setImplementation(method, (IMP) connectToService);
}
@end
