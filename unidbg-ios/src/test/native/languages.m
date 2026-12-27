#import <Foundation/Foundation.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>

// What a program is told about the language, the region and the version of the system, line by line. LanguagesTest loads it as an app with
// texts in English and in simplified Chinese, and as a library.

__attribute__((visibility("default"))) const char *system_report() {
  @autoreleasepool {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSLocale *locale = NSLocale.currentLocale;
    char build[32];
    size_t size = sizeof(build);
    sysctlbyname("kern.osversion", build, &size, NULL, 0);
    struct utsname name;
    uname(&name);
    NSArray *lines = @[
      [NSLocale.preferredLanguages componentsJoinedByString:@" "],
      [[defaults objectForKey:@"AppleLanguages"] componentsJoinedByString:@" "],
      [NSString stringWithFormat:@"%@ %@ %@", locale.localeIdentifier, [locale objectForKey:NSLocaleLanguageCode], [locale objectForKey:NSLocaleCountryCode]],
      [NSBundle.mainBundle.preferredLocalizations componentsJoinedByString:@" "],
      NSLocalizedString(@"hello", nil),
      [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil].localizedDescription,
      [NSString stringWithFormat:@"%@ %s %s", NSProcessInfo.processInfo.operatingSystemVersionString, build, name.release],
    ];
    return strdup([lines componentsJoinedByString:@"\n"].UTF8String);
  }
}

#ifdef PROGRAM
int main() {
  puts(system_report());
  return 0;
}
#endif
