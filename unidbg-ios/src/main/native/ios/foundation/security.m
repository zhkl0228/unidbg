#import <Foundation/Foundation.h>
#import <Security/Security.h>

// What newer systems added to Security, which that of iOS 7.1 does not have.

const CFStringRef kSecAttrKeyTypeECSECPrimeRandom = CFSTR("73"); // as kSecAttrKeyTypeEC

SecKeyRef SecKeyCreateFromAttributeDictionary(CFDictionaryRef attributes); // makes the keys that come out of the keychain

/** Whether it has the size of a point of P-192, P-256, P-384 or P-521: the old system crashes with another odd one. */
static BOOL isPoint(NSData *data) {
  return data.length == 49 || data.length == 65 || data.length == 97 || data.length == 133;
}

SecKeyRef SecKeyCreateWithData(CFDataRef keyData, CFDictionaryRef attributes, CFErrorRef *error) {
  NSMutableDictionary *all = [NSMutableDictionary dictionaryWithDictionary:(__bridge NSDictionary *) attributes];
  all[(__bridge id) kSecValueData] = (__bridge NSData *) keyData;
  BOOL isPublicPoint = [all[(__bridge id) kSecAttrKeyType] isEqual:(__bridge id) kSecAttrKeyTypeEC] && [all[(__bridge id) kSecAttrKeyClass] isEqual:(__bridge id) kSecAttrKeyClassPublic];
  SecKeyRef key = isPublicPoint && !isPoint((__bridge NSData *) keyData) ? NULL : SecKeyCreateFromAttributeDictionary((__bridge CFDictionaryRef) all);
  if (!key && error) {
    *error = CFErrorCreate(NULL, kCFErrorDomainOSStatus, errSecParam, NULL);
  }
  return key;
}
