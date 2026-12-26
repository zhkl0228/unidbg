#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <sys/sysctl.h>
#import "io_test.h"

// Methods that Foundation got after iOS 7. They run the same on a Mac.

static int close_to(NSDate *date, NSTimeInterval seconds) {
  return fabs([date timeIntervalSinceNow] - seconds) < 5;
}

API int foundation_timers() {
  @autoreleasepool {
    NSRunLoop *loop = NSRunLoop.currentRunLoop;
    __block int once = 0, often = 0, later = 0;
    __block NSTimer *seen = nil;
    NSTimer *timer = [NSTimer timerWithTimeInterval:0.01 repeats:NO block:^(NSTimer *t) { once++; seen = t; }];
    CHECK(timer.valid && once == 0);
    [loop addTimer:timer forMode:NSDefaultRunLoopMode];
    NSTimer *repeating = [NSTimer scheduledTimerWithTimeInterval:0.01 repeats:YES block:^(NSTimer *t) {
      if (++often == 3) {
        [t invalidate];
      }
    }];
    NSTimer *dated = [[NSTimer alloc] initWithFireDate:[NSDate dateWithTimeIntervalSinceNow:0.02] interval:0 repeats:NO
                                                 block:^(NSTimer *t) { later++; }];
    [loop addTimer:dated forMode:NSDefaultRunLoopMode];
    [loop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    CHECK(once == 1 && seen == timer && !timer.valid);
    CHECK(often == 3 && !repeating.valid);
    CHECK(later == 1);
  }
  return 0;
}

API int foundation_blocks() {
  @autoreleasepool {
    __block int inThread = 0, inLoop = 0;
    __block NSThread *seen = nil;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    NSThread *thread = [[NSThread alloc] initWithBlock:^{ inThread++; seen = NSThread.currentThread; dispatch_semaphore_signal(done); }];
    thread.name = @"with a block";
    [thread start];
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
    CHECK(inThread == 1 && seen == thread);
    [NSThread detachNewThreadWithBlock:^{ inThread++; dispatch_semaphore_signal(done); }];
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
    CHECK(inThread == 2);

    NSRunLoop *loop = NSRunLoop.currentRunLoop;
    [loop performBlock:^{ inLoop++; }];
    [loop performInModes:@[@"a mode of its own"] block:^{ inLoop += 10; }];
    CHECK(inLoop == 0);
    [loop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    CHECK(inLoop == 1);
  }
  return 0;
}

@interface Plain : NSObject <NSCoding>
@end
@implementation Plain
- (instancetype)initWithCoder:(NSCoder *)coder {
  return [super init];
}
- (void)encodeWithCoder:(NSCoder *)coder {
}
@end

API int foundation_archives() {
  @autoreleasepool {
    NSDictionary *object = @{@"text": @"value", @"list": @[@1, @2.5, [NSDate dateWithTimeIntervalSince1970:5]]};
    NSError *error = nil;
    NSData *data = [NSKeyedArchiver archivedDataWithRootObject:object requiringSecureCoding:YES error:&error];
    CHECK(data != nil && error == nil);
    CHECK([[NSKeyedUnarchiver unarchiveObjectWithData:data] isEqual:object]);
    NSSet *classes = [NSSet setWithObjects:NSDictionary.class, NSString.class, NSArray.class, NSNumber.class, NSDate.class, nil];
    CHECK([[NSKeyedUnarchiver unarchivedObjectOfClasses:classes fromData:data error:&error] isEqual:object] && error == nil);

    data = [NSKeyedArchiver archivedDataWithRootObject:@"text" requiringSecureCoding:NO error:&error];
    CHECK([[NSKeyedUnarchiver unarchivedObjectOfClass:NSString.class fromData:data error:&error] isEqual:@"text"] && error == nil);
    data = [NSKeyedArchiver archivedDataWithRootObject:[NSUUID UUID] requiringSecureCoding:YES error:&error];
    CHECK([NSKeyedUnarchiver unarchivedObjectOfClass:NSURL.class fromData:data error:&error] == nil); // another class
    CHECK([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSCoderReadCorruptError);
    error = nil;
    CHECK([NSKeyedUnarchiver unarchivedObjectOfClass:NSString.class fromData:[@"no archive" dataUsingEncoding:NSUTF8StringEncoding] error:&error] == nil);
    CHECK([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSCoderReadCorruptError);

    // A class that does not say that it is safe to decode
    error = nil;
    CHECK([NSKeyedArchiver archivedDataWithRootObject:[Plain new] requiringSecureCoding:NO error:&error] != nil && error == nil);
    CHECK([NSKeyedArchiver archivedDataWithRootObject:[Plain new] requiringSecureCoding:YES error:&error] == nil);
    CHECK([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSCoderInvalidValueError);

    NSKeyedArchiver *archiver = [[NSKeyedArchiver alloc] initRequiringSecureCoding:YES];
    CHECK(archiver.requiresSecureCoding);
    [archiver encodeObject:@"one" forKey:@"first"];
    [archiver encodeInt:2 forKey:@"second"];
    data = archiver.encodedData; // ends the encoding
    CHECK(data.length > 0 && [archiver.encodedData isEqual:data]);
    NSKeyedUnarchiver *unarchiver = [[NSKeyedUnarchiver alloc] initForReadingFromData:data error:&error];
    CHECK(unarchiver != nil && unarchiver.requiresSecureCoding);
    CHECK([[unarchiver decodeObjectOfClass:NSString.class forKey:@"first"] isEqual:@"one"]);
    CHECK([unarchiver decodeIntForKey:@"second"] == 2);
    [unarchiver finishDecoding];
    CHECK(![[[NSKeyedArchiver alloc] initRequiringSecureCoding:NO] requiresSecureCoding]);
  }
  return 0;
}

API int foundation_dates() {
  @autoreleasepool {
    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US"];
    [formatter setLocalizedDateFormatFromTemplate:@"yMMMd"];
    CHECK([formatter.dateFormat isEqual:@"MMM d, y"]);
    formatter.locale = [NSLocale localeWithLocaleIdentifier:@"de_DE"];
    [formatter setLocalizedDateFormatFromTemplate:@"yMMMd"];
    CHECK([formatter.dateFormat isEqual:@"d. MMM y"]);

    NSCalendar *calendar = [NSCalendar calendarWithIdentifier:NSCalendarIdentifierGregorian];
    calendar.timeZone = [NSTimeZone timeZoneWithName:@"Europe/Berlin"];
    NSDate *date = [NSDate dateWithTimeIntervalSince1970:1700000000]; // 2023-11-14 23:13:20 in Berlin, a Tuesday
    CHECK([calendar component:NSCalendarUnitYear fromDate:date] == 2023);
    CHECK([calendar component:NSCalendarUnitDay fromDate:date] == 14);
    CHECK([calendar component:NSCalendarUnitWeekday fromDate:date] == 3);
    CHECK([[calendar startOfDayForDate:date] timeIntervalSince1970] == 1699916400);
    CHECK([[calendar dateByAddingUnit:NSCalendarUnitMonth value:1 toDate:date options:0] timeIntervalSince1970] == 1702592000);
    CHECK([[calendar dateByAddingUnit:NSCalendarUnitDay value:-1 toDate:date options:0] timeIntervalSince1970] == 1699913600);
    CHECK([[calendar dateBySettingHour:1 minute:2 second:3 ofDate:date options:0] timeIntervalSince1970] == 1699920123);
    NSDate *nextDay = [NSDate dateWithTimeIntervalSince1970:1700003600], *earlier = [NSDate dateWithTimeIntervalSince1970:1699920000];
    CHECK([calendar isDate:date inSameDayAsDate:earlier] && ![calendar isDate:date inSameDayAsDate:nextDay]);
    CHECK([calendar compareDate:date toDate:earlier toUnitGranularity:NSCalendarUnitDay] == NSOrderedSame);
    CHECK([calendar compareDate:date toDate:earlier toUnitGranularity:NSCalendarUnitHour] == NSOrderedDescending);
    CHECK([calendar compareDate:date toDate:nextDay toUnitGranularity:NSCalendarUnitDay] == NSOrderedAscending);
    CHECK([calendar isDate:date equalToDate:nextDay toUnitGranularity:NSCalendarUnitMonth]);
    CHECK([calendar isDateInToday:[NSDate date]] && ![calendar isDateInToday:date]);
    CHECK([calendar isDateInYesterday:[calendar dateByAddingUnit:NSCalendarUnitDay value:-1 toDate:[NSDate date] options:0]]);
    CHECK([calendar isDateInTomorrow:[calendar dateByAddingUnit:NSCalendarUnitDay value:1 toDate:[NSDate date] options:0]]);
    CHECK(close_to(NSDate.now, 0));

    NSDateComponents *components = [NSDateComponents new];
    CHECK([components valueForComponent:NSCalendarUnitMonth] == NSDateComponentUndefined);
    [components setValue:2 forComponent:NSCalendarUnitMonth];
    [components setValue:28 forComponent:NSCalendarUnitDay];
    components.year = 2023;
    CHECK(components.month == 2 && [components valueForComponent:NSCalendarUnitDay] == 28);
    CHECK([components isValidDateInCalendar:calendar] && !components.validDate); // without a calendar
    components.calendar = calendar;
    CHECK(components.validDate);
    components.day = 30;
    CHECK(!components.validDate && ![components isValidDateInCalendar:calendar]);
    components.day = 28;
    components.hour = 24;
    CHECK(!components.validDate);
    components.hour = components.minute = 23;
    components.weekday = 3; // a Tuesday
    CHECK(components.validDate);
    components.weekday = 4;
    CHECK(!components.validDate);
  }
  return 0;
}

API int foundation_urls() {
  @autoreleasepool {
    NSURLComponents *components = [NSURLComponents componentsWithString:@"https://example.com/p?a=1&b=x%20y&c&d=&e=1=2"];
    NSArray<NSURLQueryItem *> *items = components.queryItems;
    CHECK(items.count == 5);
    CHECK([items[0].name isEqual:@"a"] && [items[0].value isEqual:@"1"]);
    CHECK([items[1].value isEqual:@"x y"]);
    CHECK([items[2].name isEqual:@"c"] && items[2].value == nil);
    CHECK([items[3].value isEqual:@""]);
    CHECK([items[4].name isEqual:@"e"] && [items[4].value isEqual:@"1=2"]);
    CHECK([components.string isEqual:@"https://example.com/p?a=1&b=x%20y&c&d=&e=1=2"]);
    CHECK([items[0] isEqual:[NSURLQueryItem queryItemWithName:@"a" value:@"1"]]);
    CHECK(![items[0] isEqual:[NSURLQueryItem queryItemWithName:@"a" value:nil]]);
    CHECK([[items[0] copy] isEqual:items[0]] && [items[0] hash] == [[NSURLQueryItem queryItemWithName:@"a" value:@"1"] hash]);

    NSMutableArray *more = [NSMutableArray array];
    [more addObject:[NSURLQueryItem queryItemWithName:@"k&=" value:@"v&=+;/?:@ \u00e9#%"]];
    [more addObject:[[NSURLQueryItem alloc] initWithName:@"none" value:nil]];
    [more addObject:[NSURLQueryItem queryItemWithName:@"empty" value:@""]];
    components.queryItems = more;
    CHECK([components.percentEncodedQuery isEqual:@"k%26%3D=v%26%3D+;/?:@%20%C3%A9%23%25&none&empty="]);
    CHECK([components.queryItems isEqual:more]);
    CHECK([components.percentEncodedQueryItems[0].name isEqual:@"k%26%3D"]);
    components.queryItems = @[];
    CHECK([components.string isEqual:@"https://example.com/p?"] && components.queryItems.count == 0 && components.queryItems != nil);
    components.queryItems = nil;
    CHECK([components.string isEqual:@"https://example.com/p"] && components.queryItems == nil);
  }
  return 0;
}

API int foundation_texts() {
  @autoreleasepool {
    CHECK([@"Hello World" containsString:@"World"] && ![@"Hello World" containsString:@"world"]);
    CHECK([@"Hello World" localizedCaseInsensitiveContainsString:@"world"]);
    CHECK([@"Caf\u00e9" localizedStandardContainsString:@"cafe"] && ![@"Caf\u00e9" localizedCaseInsensitiveContainsString:@"cafe"]);
    CHECK([@"a Caf\u00e9" localizedStandardRangeOfString:@"CAFE"].location == 2);
    CHECK([@"abc" localizedStandardRangeOfString:@"x"].location == NSNotFound);
    CHECK([[@"abC" localizedUppercaseString] isEqual:@"ABC"] && [[@"abC" localizedLowercaseString] isEqual:@"abc"]);
    CHECK([[@"abC d" localizedCapitalizedString] isEqual:@"Abc D"]);

    NSLocale *locale = [NSLocale localeWithLocaleIdentifier:@"sr_Latn_RS"];
    CHECK([locale.languageCode isEqual:@"sr"] && [locale.scriptCode isEqual:@"Latn"] && [locale.countryCode isEqual:@"RS"]);
    CHECK([locale.currencyCode isEqual:@"RSD"] && locale.usesMetricSystem);
    locale = [NSLocale localeWithLocaleIdentifier:@"en_US"];
    CHECK([locale.decimalSeparator isEqual:@"."] && [locale.groupingSeparator isEqual:@","] && [locale.currencySymbol isEqual:@"$"]);
    CHECK(!locale.usesMetricSystem && locale.scriptCode == nil);
    CHECK([[locale localizedStringForCountryCode:@"DE"] isEqual:@"Germany"]);
    CHECK([[locale localizedStringForLanguageCode:@"de"] isEqual:@"German"]);

    NSURL *temporary = NSFileManager.defaultManager.temporaryDirectory;
    CHECK(temporary.fileURL && [temporary isEqual:[NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES]]);
  }
  return 0;
}

// Nothing new, but it needs to know the volume, on which the file is made that takes the place of the old one
API int foundation_files() {
  @autoreleasepool {
    NSFileManager *files = [NSFileManager defaultManager];
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"foundation_files"], *path = [folder stringByAppendingPathComponent:@"file"];
    [files removeItemAtPath:folder error:NULL];
    CHECK([files createDirectoryAtPath:folder withIntermediateDirectories:NO attributes:nil error:NULL]);
    NSError *error = nil;
    CHECK([[@"one" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:path options:NSDataWritingAtomic error:&error] && !error);
    CHECK([@"two" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&error] && !error);
    CHECK([[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL] isEqual:@"two"]);
    CHECK([@{@"key": @3} writeToFile:path atomically:YES] && [[NSDictionary dictionaryWithContentsOfFile:path] isEqual:@{@"key": @3}]);
    CHECK([[files contentsOfDirectoryAtPath:folder error:NULL] isEqual:@[@"file"]]); // and nothing is left over
    NSDictionary *volume = [files attributesOfFileSystemForPath:folder error:&error];
    CHECK([volume[NSFileSystemFreeSize] longLongValue] > 0 && [volume[NSFileSystemSize] longLongValue] > [volume[NSFileSystemFreeSize] longLongValue]);
    CHECK([volume[NSFileSystemNumber] isEqual:[files attributesOfItemAtPath:path error:NULL][NSFileSystemNumber]]);
    CHECK([files removeItemAtPath:folder error:NULL]);
  }
  return 0;
}

API int foundation_sessions() {
  @autoreleasepool {
    CHECK([[NSURLSessionConfiguration backgroundSessionConfigurationWithIdentifier:@"unidbg"].identifier isEqualToString:@"unidbg"]);
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    CHECK(!configuration.waitsForConnectivity && configuration.allowsExpensiveNetworkAccess && configuration.allowsConstrainedNetworkAccess);
    CHECK(!configuration.sharedContainerIdentifier && !configuration.shouldUseExtendedBackgroundIdleMode);
    configuration.waitsForConnectivity = YES;
    configuration.allowsExpensiveNetworkAccess = NO;
    configuration.sharedContainerIdentifier = @"container";
    CHECK(configuration.waitsForConnectivity && !configuration.allowsExpensiveNetworkAccess && [configuration.sharedContainerIdentifier isEqualToString:@"container"]);

    int server = socket(AF_INET, SOCK_STREAM, 0); // which never answers
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(address);
    CHECK(!bind(server, (struct sockaddr *) &address, size) && !listen(server, 5) && !getsockname(server, (struct sockaddr *) &address, &size));
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration];
    NSURLSessionTask *task = [session dataTaskWithURL:[NSURL URLWithString:[NSString stringWithFormat:@"http://127.0.0.1:%d/", ntohs(address.sin_port)]]];
    CHECK(task.priority == NSURLSessionTaskPriorityDefault);
    task.priority = NSURLSessionTaskPriorityHigh;
    CHECK(task.priority == 0.75f);
    [task resume]; // the session tells only of those that run
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    __block NSArray *all = nil;
    [session getAllTasksWithCompletionHandler:^(NSArray *tasks) {
      all = tasks;
      dispatch_semaphore_signal(semaphore);
    }];
    CHECK(!dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) && all.count == 1 && all[0] == task);
    [session invalidateAndCancel];
    close(server);
    return 0;
  }
}

#if TARGET_OS_IPHONE
// A key of the curve P-256: the point, and the number that makes it a private one
static const unsigned char key[] = {
  0x04, 0x47, 0x1c, 0x3e, 0x75, 0x8c, 0x49, 0x04, 0x28, 0x5b, 0xba, 0x7e, 0x53, 0x11, 0x8e, 0xd0,
  0xf5, 0x24, 0xad, 0xeb, 0x07, 0x57, 0xd2, 0x5b, 0xd2, 0xf8, 0xe7, 0xb0, 0xd7, 0x6d, 0xfa, 0x71,
  0x4c, 0xdd, 0x52, 0x0f, 0x7a, 0xca, 0x8a, 0x8b, 0x91, 0x7a, 0xcc, 0x37, 0xf5, 0x1d, 0xe8, 0xf0,
  0xc9, 0xbb, 0xe3, 0xad, 0x85, 0x83, 0x82, 0xe7, 0x02, 0xdc, 0x25, 0xa1, 0x2d, 0x09, 0xf7, 0xa8,
  0x58, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd,
  0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd,
  0xef
};

static SecKeyRef create_key(CFTypeRef class, long size, CFErrorRef *error) {
  NSDictionary *attributes = @{(id) kSecAttrKeyType: (id) kSecAttrKeyTypeECSECPrimeRandom, (id) kSecAttrKeyClass: (__bridge id) class};
  return SecKeyCreateWithData((__bridge CFDataRef) [NSData dataWithBytes:key length:size], (__bridge CFDictionaryRef) attributes, error);
}

API int foundation_keys() {
  @autoreleasepool {
    CFErrorRef error = NULL;
    SecKeyRef public = create_key(kSecAttrKeyClassPublic, 65, &error), private = create_key(kSecAttrKeyClassPrivate, sizeof(key), &error);
    CHECK(public && private && !error);
    unsigned char digest[20] = {1, 2, 3}, signature[80];
    size_t size = sizeof(signature);
    CHECK(SecKeyRawSign(private, kSecPaddingPKCS1, digest, sizeof(digest), signature, &size) == errSecSuccess);
    CHECK(SecKeyRawVerify(public, kSecPaddingPKCS1, digest, sizeof(digest), signature, size) == errSecSuccess);
    digest[0]++;
    CHECK(SecKeyRawVerify(public, kSecPaddingPKCS1, digest, sizeof(digest), signature, size) != errSecSuccess);
    CHECK(!create_key(kSecAttrKeyClassPublic, 5, &error) && error);
    return 0;
  }
}
#endif

API int foundation_version() {
  @autoreleasepool {
    NSProcessInfo *info = NSProcessInfo.processInfo;
    NSOperatingSystemVersion version = info.operatingSystemVersion;
    CHECK(version.majorVersion > 0 && [info isOperatingSystemAtLeastVersion:version]);
    NSOperatingSystemVersion other = version;
    other.patchVersion++;
    CHECK(![info isOperatingSystemAtLeastVersion:other]);
    other = version;
    other.minorVersion++;
    other.patchVersion = 0;
    CHECK(![info isOperatingSystemAtLeastVersion:other]);
    other = version;
    other.majorVersion--;
    other.minorVersion = 99;
    CHECK([info isOperatingSystemAtLeastVersion:other]);
    other.majorVersion = 99;
    CHECK(![info isOperatingSystemAtLeastVersion:other]);
    CHECK(info.thermalState >= NSProcessInfoThermalStateNominal && info.thermalState <= NSProcessInfoThermalStateCritical);
    CHECK(!info.macCatalystApp && !info.iOSAppOnMac);
  }
  return 0;
}

typedef struct {
  uint32_t platform, version;
} build_version;

#if TARGET_OS_OSX
#define PLATFORM 1
#else
#define PLATFORM 2
#endif
#define PACKED(version) ((uint32_t) ((version).majorVersion << 16 | (version).minorVersion << 8 | (version).patchVersion))
#define AVAILABLE(...) check(sizeof((build_version[]) {__VA_ARGS__}) / sizeof(build_version), (build_version[]) {__VA_ARGS__})

// What the system tells of its version is the same everywhere, also behind @available, which is a call of _availability_version_check
API int foundation_available() {
  @autoreleasepool {
    NSOperatingSystemVersion version = NSProcessInfo.processInfo.operatingSystemVersion;
    char text[32];
    size_t length = sizeof(text);
    CHECK(sysctlbyname("kern.osproductversion", text, &length, NULL, 0) == 0 && length == strlen(text) + 1);
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
    CHECK([plist[@"ProductVersion"] isEqual:@(text)]);
    char build[32];
    length = sizeof(build);
    CHECK(sysctlbyname("kern.osversion", build, &length, NULL, 0) == 0 && [plist[@"ProductBuildVersion"] isEqual:@(build)]);
    NSArray *numbers = [[@(text) stringByAppendingString:@".0.0"] componentsSeparatedByString:@"."];
    CHECK([numbers[0] intValue] == version.majorVersion && [numbers[1] intValue] == version.minorVersion && [numbers[2] intValue] == version.patchVersion);
    Class device = NSClassFromString(@"UIDevice");
    CHECK(!device || [[[device valueForKey:@"currentDevice"] valueForKey:@"systemVersion"] isEqual:@(text)]);

    bool (*check)(uint32_t, build_version *) = dlsym(RTLD_DEFAULT, "_availability_version_check");
    uint32_t own = PACKED(version), future = 99 << 16, old = 1 << 16;
    CHECK(AVAILABLE({PLATFORM, own}) && !AVAILABLE({PLATFORM, own + 1}) && AVAILABLE({PLATFORM, old}) && !AVAILABLE({PLATFORM, future}));
    CHECK(AVAILABLE({77, future}) && !AVAILABLE({77, old}, {PLATFORM, future}) && AVAILABLE({77, future}, {PLATFORM, old}));
    CHECK(!AVAILABLE({PLATFORM, future}, {PLATFORM, old}) && AVAILABLE({PLATFORM, old}, {PLATFORM, future}) && check(0, NULL));

    bool has18 = false, has26 = false, has99 = false;
    if (@available(iOS 18.0, macOS 18.0, *)) {
      has18 = true;
    }
    if (@available(iOS 26.1, macOS 26.1, *)) {
      has26 = true;
    }
    if (@available(iOS 99.0, macOS 99.0, *)) {
      has99 = true;
    }
    CHECK(has18 == (own >= (18 << 16)) && has26 == (own >= (26 << 16 | 1 << 8)) && !has99);
  }
  return 0;
}

// For the version that the harness sets
API int foundation_version_of_18_2() {
  @autoreleasepool {
    NSOperatingSystemVersion version = NSProcessInfo.processInfo.operatingSystemVersion;
    CHECK(version.majorVersion == 18 && version.minorVersion == 2 && version.patchVersion == 0);
    bool has = false, more = false;
    if (@available(iOS 18.2, *)) {
      has = true;
    }
    if (@available(iOS 18.2.1, *)) {
      more = true;
    }
    CHECK(has && !more);
  }
  return 0;
}

// What a program refers to in the library that has it on a device
API int foundation_symbols() {
  @autoreleasepool {
    CHECK([NSProcessInfoThermalStateDidChangeNotification isEqual:@"NSProcessInfoThermalStateDidChangeNotification"]);
    CHECK([NSProcessInfoPowerStateDidChangeNotification isEqual:@"NSProcessInfoPowerStateDidChangeNotification"]);
    CHECK([NSURLVolumeAvailableCapacityForImportantUsageKey isEqual:@"NSURLVolumeAvailableCapacityForImportantUsageKey"]);
    CHECK([[LAContext new] isKindOfClass:[LAContext class]] && [[NSURLQueryItem alloc] initWithName:@"a" value:@"b"] != nil);
    CHECK([[CALayer new] isMemberOfClass:[CALayer class]]);
    CHECK([NSURLSession sessionWithConfiguration:[NSURLSessionConfiguration defaultSessionConfiguration]] != nil);
  }
  return 0;
}

// The lists that the compiler makes, for which it refers to __NSArray0__struct and the classes NSConstantArray and NSConstantDictionary
API int foundation_lists() {
  @autoreleasepool {
    NSArray *none = @[], *list = @[@1, @"two", @[], @{}, @YES, @[@3.5]];
    NSDictionary *nothing = @{}, *values = @{@"a": @1, @"b": @[], @"c": @{@"d": @NO}};
    CHECK(none != nil && none.count == 0 && none.firstObject == nil && [none isEqual:[NSArray array]] && [[none copy] isEqual:none]);
    CHECK(nothing != nil && nothing.count == 0 && nothing[@"a"] == nil && [nothing isEqual:[NSDictionary dictionary]]);
    CHECK([none arrayByAddingObject:@1].count == 1 && [[none mutableCopy] count] == 0 && [[nothing mutableCopy] count] == 0);
    CHECK([[none componentsJoinedByString:@"-"] isEqual:@""] && nothing.allKeys.count == 0);
    CHECK(list.count == 6 && [list[2] count] == 0 && [list[4] boolValue] && [[list[5] lastObject] doubleValue] == 3.5);
    CHECK([list indexOfObject:@"two"] == 1 && [list containsObject:@YES] && ![list containsObject:@"three"]);
    CHECK(values.count == 3 && [values[@"a"] intValue] == 1 && [values[@"b"] isEqual:@[]] && values[@"x"] == nil);
    CHECK([[values.allKeys sortedArrayUsingSelector:@selector(compare:)] isEqual:@[@"a", @"b", @"c"]]);
    int seen = 0;
    for (id object in list) {
      seen += object != nil;
    }
    for (NSString *key in values) {
      seen += values[key] != nil;
    }
    CHECK(seen == 9);
    CHECK([[list mutableCopy] isEqual:list] && [[values mutableCopy] isEqual:values] && [[NSArray arrayWithArray:list] isEqual:list]);
    CHECK([[NSDictionary dictionaryWithDictionary:values] isEqual:values]);
    CHECK(CFArrayGetCount((__bridge CFArrayRef) list) == 6 && CFDictionaryGetCount((__bridge CFDictionaryRef) values) == 3);
    CHECK([NSJSONSerialization dataWithJSONObject:values options:0 error:NULL].length == 30);
  }
  return 0;
}

// Numbers that the compiler makes, which are of the classes NSConstantIntegerNumber, NSConstantFloatNumber and NSConstantDoubleNumber
API int foundation_literals() {
  @autoreleasepool {
    CHECK([@2 boolValue] && ![@0 boolValue] && [@-1 boolValue] && [@0.5 boolValue]);
    CHECK([@2 doubleValue] == 2 && [@2 floatValue] == 2 && [@-7 doubleValue] == -7);
    CHECK([@300 charValue] == 44 && [@300 unsignedCharValue] == 44 && [@-1 unsignedIntValue] == 0xffffffff);
    CHECK([@1.75 doubleValue] == 1.75 && [@1.75 intValue] == 1 && [@1.75f floatValue] == 1.75f && [@-2.5 longLongValue] == -2);
    CHECK([@18446744073709551615ULL unsignedLongLongValue] == 18446744073709551615ULL);
    CHECK(strcmp([@1.5 objCType], "d") == 0 && strcmp([@1.5f objCType], "f") == 0 && strcmp([@2 objCType], "i") == 0);
    NSNumber *made = [NSNumber numberWithInt:atoi("2000")], *half = [NSNumber numberWithDouble:atof("1.5")];
    CHECK([@2000 isEqual:made] && [made isEqual:@2000] && [@2000 isEqualToNumber:made] && [@2000 hash] == [made hash]);
    CHECK([@1.5 isEqual:half] && [half isEqual:@1.5] && [@1.5 hash] == [half hash] && [@1.5f isEqual:half]);
    CHECK(![@2000 isEqual:half] && ![@2000 isEqual:@"2000"]);
    CHECK([@2000 compare:half] == NSOrderedDescending && [half compare:@2000] == NSOrderedAscending && [@1.5 compare:half] == NSOrderedSame);
    CHECK([[@2000 description] isEqual:@"2000"] && [[@2000 stringValue] isEqual:@"2000"] && [[@1.5 description] isEqual:@"1.5"]);
    CHECK([[NSString stringWithFormat:@"%@ %@", @-3, @0.25f] isEqual:@"-3 0.25"]);
    int number = 0;
    double fraction = 0;
    [@2000 getValue:&number];
    [@1.5 getValue:&fraction];
    CHECK(number == 2000 && fraction == 1.5);

    // What takes them for a CFNumber
    CHECK(CFGetTypeID((__bridge CFTypeRef) @2000) == CFNumberGetTypeID() && CFGetTypeID((__bridge CFTypeRef) @1.5) == CFNumberGetTypeID());
    CHECK(CFNumberGetValue((__bridge CFNumberRef) @2000, kCFNumberIntType, &number) && number == 2000);
    CHECK(CFNumberGetValue((__bridge CFNumberRef) @1.5, kCFNumberDoubleType, &fraction) && fraction == 1.5);
    CHECK(CFNumberIsFloatType((__bridge CFNumberRef) @1.5) && !CFNumberIsFloatType((__bridge CFNumberRef) @2000));
    CHECK(CFEqual((__bridge CFTypeRef) @2000, (__bridge CFTypeRef) made));
    NSArray *list = @[@2000, @1.5, @"text"];
    NSData *json = [NSJSONSerialization dataWithJSONObject:list options:0 error:NULL];
    CHECK([[[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] isEqual:@"[2000,1.5,\"text\"]"]);
    NSData *plist = [NSPropertyListSerialization dataWithPropertyList:list format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
    CHECK([[NSPropertyListSerialization propertyListWithData:plist options:0 format:NULL error:NULL] isEqual:list]);
    CHECK([@{@2000: @"by number"}[made] isEqual:@"by number"] && [[@2000 copy] isEqual:made]);
    CHECK([[NSDecimalNumber decimalNumberWithDecimal:[@2000 decimalValue]] isEqual:made]);
  }
  return 0;
}
