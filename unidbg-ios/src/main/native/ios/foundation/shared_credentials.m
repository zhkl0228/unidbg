#import "security.h"

// The passwords that an app shares with Safari, as on a device where Safari has none, and whose user does not agree to keep
// one.

typedef struct __SecTask *SecTaskRef;
SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);

#define ENTITLEMENT @"com.apple.developer.associated-domains"

/** @return the domains that the app is entitled to, of entries such as webcredentials:example.com?mode=developer */
static NSArray *entitled_domains() {
  SecTaskRef task = SecTaskCreateFromSelf(NULL);
  NSArray *entries = CFBridgingRelease(SecTaskCopyValueForEntitlement(task, (CFStringRef) ENTITLEMENT, NULL));
  CFRelease(task);
  NSMutableArray *domains = [NSMutableArray array];
  for (NSString *entry in entries) {
    if ([entry hasPrefix:@"webcredentials:"]) {
      [domains addObject:[[entry substringFromIndex:@"webcredentials:".length] componentsSeparatedByString:@"?"][0]];
    }
  }
  return domains;
}

/** @param domain may have a port */
static BOOL check_domain(NSString *domain, CFErrorRef *error) {
  NSString *host = [NSURL URLWithString:[@"https://" stringByAppendingString:domain]].host;
  if ([entitled_domains() containsObject:host]) {
    return YES;
  }
  security_fail(error, errSecMissingEntitlement, @"%@ not found in %@ entitlement", host, ENTITLEMENT);
  return NO;
}

void SecAddSharedWebCredential(CFStringRef fqdn, CFStringRef account, CFStringRef password,
    void (^completionHandler)(CFErrorRef error)) {
  CFErrorRef error = NULL;
  if (!((NSString *) fqdn).length || !((NSString *) account).length) {
    security_fail(&error, errSecParam, @"fqdn or account was not of type CFString, or not provided");
  } else if (check_domain((NSString *) fqdn, &error) && password) {
    security_fail(&error, errSecUserCanceled, @"User canceled the operation.");
  }
  dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
    completionHandler(error);
    if (error) {
      CFRelease(error);
    }
  });
}

void SecRequestSharedWebCredential(CFStringRef fqdn, CFStringRef account,
    void (^completionHandler)(CFArrayRef credentials, CFErrorRef error)) {
  NSString *domain = fqdn ? (NSString *) fqdn : entitled_domains().firstObject;
  CFErrorRef error = NULL;
  if (!domain) {
    security_fail(&error, errSecParam, @"fqdn was NULL, and no associated domains found");
  } else if (!domain.length) {
    security_fail(&error, errSecParam, @"fqdn was empty or not a CFString");
  } else if (account && !((NSString *) account).length) {
    security_fail(&error, errSecParam, @"account was empty or not a CFString");
  } else if (check_domain(domain, &error)) {
    security_fail(&error, errSecItemNotFound, @"no matching items found");
  }
  dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
    completionHandler((CFArrayRef) @[], error);
    CFRelease(error);
  });
}

/** @return four groups of three characters, with one of each set at least */
CFStringRef SecCreateSharedWebCredentialPassword() {
  static const char characters[] = "abcdefghkmnopqrstuvwxyABCDEFGHJKLMNPQRSTUVWXYZ3456789";
  char password[] = "xxx-xxx-xxx-xxx";
  int lower, upper, digits;
  do {
    lower = upper = digits = 0;
    for (int i = 0; i < sizeof password - 1; i++) {
      if (i % 4 != 3) {
        char character = characters[arc4random_uniform(sizeof characters - 1)];
        password[i] = character;
        lower += character >= 'a';
        upper += character >= 'A' && character <= 'Z';
        digits += character <= '9';
      }
    }
  } while (!lower || !upper || !digits);
  return CFStringCreateWithCString(NULL, password, kCFStringEncodingASCII);
}
