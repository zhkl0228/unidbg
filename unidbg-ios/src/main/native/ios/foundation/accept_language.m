#import <Foundation/Foundation.h>
#import "../product_version.h"

// The header Accept-Language that requests get. For a program in Chinese it is "zh-cn" up to iOS 14 and "zh-CN,zh-Hans;q=0.9" since iOS 15.

static const struct {
  __unsafe_unretained NSString *header, *languages;
} HEADERS[] = {
#include "accept_language.inc"
};

static NSString *headerOf(NSString *language) {
  while (language) {
    NSString *key = [NSString stringWithFormat:@" %@ ", language];
    for (size_t i = 0; i < sizeof(HEADERS) / sizeof(*HEADERS); i++) {
      if ([HEADERS[i].languages containsString:key]) {
        return [HEADERS[i].header stringByReplacingOccurrencesOfString:@"%@" withString:language];
      }
    }
    NSRange last = [language rangeOfString:@"-" options:NSBackwardsSearch];
    language = last.length ? [language substringToIndex:last.location] : nil;
  }
  return @"en-US,en;q=0.9";
}

/** In place of _CFNetworkCopyPreferredLanguageCode(), which keeps the language as well. */
static CFStringRef copyPreferredLanguageCode() {
  static NSString *header;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    NSString *language = [[NSUserDefaults standardUserDefaults] stringArrayForKey:@"AppleLanguages"].firstObject;
    header = headerOf([language stringByReplacingOccurrencesOfString:@"_" withString:@"-"]);
  });
  return CFBridgingRetain(header);
}

extern CFStringRef _CFNetworkCopyPreferredLanguageCode();

__attribute__((constructor)) static void replaceLanguageCode() {
  if (productVersion().integerValue >= 15) {
    // See ../repairs/CFNetwork.s
    *(CFStringRef (**)()) ((char *) _CFNetworkCopyPreferredLanguageCode - 0xa2e94 + 0x1d6800) = copyPreferredLanguageCode;
  }
}
