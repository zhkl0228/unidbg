#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include "../product_version.h"

// What errors, data and identifiers say about themselves, which programs write into their logs and send to their servers.

static void exchange(Class class, SEL one, SEL other) {
  method_exchangeImplementations(class_getInstanceMethod(class, one), class_getInstanceMethod(class, other));
}

// CoreFoundation of iOS 7.1 can already ask a function for what the information of an error does not have, one for each domain

typedef CFTypeRef (*ErrorCallBack)(CFErrorRef error, CFStringRef key); // gives an object that the caller releases
extern void CFErrorSetCallBackForDomain(CFStringRef domain, ErrorCallBack callBack);
extern ErrorCallBack CFErrorGetCallBackForDomain(CFStringRef domain);

typedef id (^Provider)(NSError *error, NSErrorUserInfoKey key);

static NSString *const NSDescriptionKey = @"NSDescription"; // what is not localized

@interface NSError (Private)
- (CFTypeRef)_retainedUserInfoCallBackForKey:(NSErrorUserInfoKey)key;
@end

/** The texts of FoundationErrors.strings, which iOS 7.1 has as well, but does not use. */
static CFTypeRef cocoa_text(CFErrorRef error, CFStringRef key) {
  return [(__bridge NSError *) error _retainedUserInfoCallBackForKey:(__bridge NSString *) key];
}

static NSMutableDictionary<NSErrorDomain, Provider> *providers(void) {
  static NSMutableDictionary *all;
  static dispatch_once_t once;
  dispatch_once(&once, ^{ all = [NSMutableDictionary dictionary]; });
  return all;
}
static Provider provider_of(NSErrorDomain domain) {
  NSMutableDictionary *all = providers();
  @synchronized (all) {
    return all[domain];
  }
}
static CFTypeRef provided_value(CFErrorRef error, CFStringRef key) {
  NSError *provided = (__bridge NSError *) error;
  Provider provider = provider_of(provided.domain);
  return provider ? CFBridgingRetain(provider(provided, (__bridge NSString *) key)) : NULL;
}

/** What the information of the error has, or else what there is for the domain. */
static id value_of(NSError *error, NSErrorUserInfoKey key) {
  id value = error.userInfo[key];
  if (!value) {
    ErrorCallBack callBack = CFErrorGetCallBackForDomain((__bridge CFStringRef) error.domain);
    value = callBack ? CFBridgingRelease(callBack((__bridge CFErrorRef) error, (__bridge CFStringRef) key)) : nil;
  }
  return value;
}

static NSString *information_of(NSDictionary *information) {
  NSMutableArray *all = [NSMutableArray array];
  [information enumerateKeysAndObjectsUsingBlock:^(id key, id value, BOOL *stop) {
    [all addObject:[value isKindOfClass:NSError.class] ? [NSString stringWithFormat:@"%@=%p {%@}", key, value, value] : [NSString stringWithFormat:@"%@=%@", key, value]];
  }];
  return [all componentsJoinedByString:@", "];
}

@implementation NSError (Newer)
+ (void)load {
  NSInteger version = productVersion().integerValue;
  if (version >= 8) {
    CFErrorSetCallBackForDomain((__bridge CFStringRef) NSCocoaErrorDomain, cocoa_text);
  }
  if (version >= 9) {
    exchange(self, @selector(description), @selector(unidbg_description));
    exchange(self, @selector(localizedRecoveryOptions), @selector(unidbg_localizedRecoveryOptions));
    exchange(self, @selector(recoveryAttempter), @selector(unidbg_recoveryAttempter));
    exchange(self, @selector(helpAnchor), @selector(unidbg_helpAnchor));
  }
  if (version >= 11) {
    exchange(self, @selector(localizedDescription), @selector(unidbg_localizedDescription));
  }
}

+ (id (^)(NSError *, NSErrorUserInfoKey))userInfoValueProviderForDomain:(NSErrorDomain)errorDomain {
  Provider provider = provider_of(errorDomain);
  ErrorCallBack callBack = provider ? NULL : CFErrorGetCallBackForDomain((__bridge CFStringRef) errorDomain);
  return callBack ? ^id(NSError *error, NSErrorUserInfoKey key) {
    return CFBridgingRelease(callBack((__bridge CFErrorRef) error, (__bridge CFStringRef) key));
  } : provider;
}
+ (void)setUserInfoValueProviderForDomain:(NSErrorDomain)errorDomain provider:(id (^)(NSError *, NSErrorUserInfoKey))provider {
  if ([errorDomain isEqualToString:NSCocoaErrorDomain]) {
    [NSException raise:NSInvalidArgumentException format:@"*** +[%@ %@]: Cannot replace provider for %@", self, NSStringFromSelector(_cmd), errorDomain];
  }
  NSMutableDictionary *all = providers();
  @synchronized (all) {
    all[errorDomain] = provider;
  }
  CFErrorSetCallBackForDomain((__bridge CFStringRef) errorDomain, provider ? provided_value : NULL);
}

/** An error may tell what failed apart from why it did. */
- (NSString *)unidbg_localizedDescription {
  NSString *text = self.userInfo[NSLocalizedDescriptionKey];
  NSString *failure = text ? nil : self.userInfo[NSLocalizedFailureErrorKey];
  if (!text && !failure) {
    text = value_of(self, NSLocalizedDescriptionKey);
    failure = text ? nil : value_of(self, NSLocalizedFailureErrorKey);
  }
  if (!failure) {
    return text ?: [self unidbg_localizedDescription];
  }
  NSString *reason = self.localizedFailureReason;
  return reason ? [NSString stringWithFormat:@"%@ %@", failure, reason] : failure;
}
- (NSArray *)unidbg_localizedRecoveryOptions {
  return value_of(self, NSLocalizedRecoveryOptionsErrorKey);
}
- (id)unidbg_recoveryAttempter {
  return value_of(self, NSRecoveryAttempterErrorKey);
}
- (NSString *)unidbg_helpAnchor {
  return value_of(self, NSHelpAnchorErrorKey);
}

- (NSString *)unidbg_description {
  NSString *debug = value_of(self, NSDebugDescriptionErrorKey), *text = value_of(self, NSDescriptionKey);
  NSMutableString *all = [NSMutableString stringWithFormat:@"Error Domain=%@ Code=%ld ", self.domain, (long) self.code];
  if (text && debug) {
    [all appendFormat:@"\"%@\" (%@)", text, debug];
  } else {
    [all appendFormat:@"\"%@\"", text ?: debug ?: value_of(self, NSLocalizedDescriptionKey) ?: value_of(self, NSLocalizedFailureReasonErrorKey)];
  }
  if (self.userInfo.count) {
    [all appendFormat:@" UserInfo={%@}", information_of(self.userInfo)];
  }
  return all;
}

- (NSArray<NSError *> *)underlyingErrors {
  NSError *one = self.userInfo[NSUnderlyingErrorKey];
  NSArray *all = self.userInfo[NSMultipleUnderlyingErrorsKey] ?: @[];
  return one ? [@[one] arrayByAddingObjectsFromArray:all] : all;
}
@end

extern uint32_t dyld_get_program_sdk_version(void);

@implementation NSData (NewerDescription)
+ (void)load {
  if (productVersion().integerValue >= 13) {
    exchange(self, @selector(description), @selector(unidbg_description));
    class_replaceMethod(self, @selector(debugDescription), class_getMethodImplementation(self, @selector(unidbg_description)), "@@:"); // as it was
  }
}
/** Only the start and the end, if the program is made for iOS 13. An older one may read all bytes from it. */
- (NSString *)unidbg_description {
  if (dyld_get_program_sdk_version() < 13 << 16) {
    return [self unidbg_description];
  }
  NSUInteger length = self.length;
  const uint8_t *bytes = self.bytes;
  NSMutableString *text = [NSMutableString stringWithFormat:@"{length = %lu, bytes = 0x", (unsigned long) length];
  BOOL all = length <= 24;
  for (NSUInteger i = 0; i < length; i++) {
    if (!all && i == 16) {
      [text appendString:@"... "];
      i = length - 8;
    }
    [text appendFormat:@"%02x", bytes[i]];
    if (!all && (i < 16 ? i % 4 == 3 : (length - i) % 4 == 1)) {
      [text appendString:@" "];
    }
  }
  [text appendString:@"}"];
  return text;
}
@end

@implementation NSUUID (NewerDescription)
/** Only what identifies, without the class. */
+ (void)load {
  if (productVersion().integerValue >= 13) {
    Class class = NSClassFromString(@"__NSConcreteUUID");
    class_replaceMethod(class, @selector(debugDescription), class_getMethodImplementation(class, @selector(description)), "@@:");
    class_replaceMethod(class, @selector(description), class_getMethodImplementation(class, @selector(UUIDString)), "@@:");
  }
}
@end
