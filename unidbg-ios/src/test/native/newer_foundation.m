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

/** It tells the coder of an error of its own. */
@interface Failing : NSObject <NSSecureCoding>
@end
@implementation Failing
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  [coder failWithError:[NSError errorWithDomain:@"failing" code:7 userInfo:nil]];
  return nil;
}
- (void)encodeWithCoder:(NSCoder *)coder {
}
@end

static int number_after_error;

@interface ReadsWrong : NSObject <NSSecureCoding>
@end
@implementation ReadsWrong
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  [coder decodeIntForKey:@"text"];
  number_after_error = [coder decodeIntForKey:@"number"];
  return self;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeObject:@"text" forKey:@"text"];
  [coder encodeInt:3 forKey:@"number"];
}
@end

static int is_corrupt(NSError *error) {
  return [error.domain isEqual:NSCocoaErrorDomain] && error.code == NSCoderReadCorruptError;
}

API int foundation_coder_errors() {
  @autoreleasepool {
    NSKeyedArchiver *archiver = [[NSKeyedArchiver alloc] initRequiringSecureCoding:YES];
    [archiver encodeObject:@"text" forKey:@"text"];
    [archiver encodeInt:3 forKey:@"number"];
    [archiver encodeInt64:1LL << 40 forKey:@"large"];
    [archiver encodeBytes:(const uint8_t *) "four" length:4 forKey:@"bytes"];
    [archiver encodeObject:[Failing new] forKey:@"failing"];
    NSData *data = archiver.encodedData;

    // What is of another type sets the error, and from then on nothing is decoded
    NSError *error = nil;
    NSKeyedUnarchiver *unarchiver = [[NSKeyedUnarchiver alloc] initForReadingFromData:data error:&error];
    CHECK(unarchiver && !error && unarchiver.decodingFailurePolicy == NSDecodingFailurePolicySetErrorAndReturn);
    CHECK(![unarchiver decodeObjectOfClass:NSString.class forKey:@"missing"] && [unarchiver decodeIntForKey:@"missing"] == 0 && !unarchiver.error);
    CHECK([unarchiver decodeIntForKey:@"number"] == 3 && [[unarchiver decodeObjectOfClass:NSString.class forKey:@"text"] isEqual:@"text"]);
    CHECK([unarchiver decodeIntForKey:@"text"] == 0 && is_corrupt(unarchiver.error));
    error = unarchiver.error;
    CHECK([unarchiver decodeIntForKey:@"number"] == 0 && ![unarchiver decodeObjectOfClass:NSString.class forKey:@"text"] && unarchiver.error == error);

    NSArray *wrong = @[
      ^(NSKeyedUnarchiver *u) { [u decodeObjectOfClass:NSNumber.class forKey:@"failing"]; }, ^(NSKeyedUnarchiver *u) { [u decodeInt32ForKey:@"large"]; },
      ^(NSKeyedUnarchiver *u) { [u decodeDoubleForKey:@"text"]; }, ^(NSKeyedUnarchiver *u) { [u decodeFloatForKey:@"text"]; },
      ^(NSKeyedUnarchiver *u) { [u decodeBoolForKey:@"text"]; }, ^(NSKeyedUnarchiver *u) { [u decodeInt64ForKey:@"text"]; },
      ^(NSKeyedUnarchiver *u) { NSUInteger length; [u decodeBytesForKey:@"text" returnedLength:&length]; },
      ^(NSKeyedUnarchiver *u) { [u decodeBytesForKey:@"bytes" minimumLength:5]; },
      ^(NSKeyedUnarchiver *u) { [u decodeArrayOfObjectsOfClass:NSString.class forKey:@"text"]; },
      ^(NSKeyedUnarchiver *u) { [u decodeArrayOfObjectsOfClass:NSArray.class forKey:@"text"]; },
    ];
    for (void (^decode)(NSKeyedUnarchiver *) in wrong) {
      unarchiver = [[NSKeyedUnarchiver alloc] initForReadingFromData:data error:NULL];
      decode(unarchiver);
      CHECK(is_corrupt(unarchiver.error));
      unarchiver = [[NSKeyedUnarchiver alloc] initForReadingFromData:data error:NULL];
      unarchiver.decodingFailurePolicy = NSDecodingFailurePolicyRaiseException;
      NSString *raised = nil;
      @try {
        decode(unarchiver);
      } @catch (NSException *e) {
        raised = e.name;
      }
      CHECK([raised isEqual:NSInvalidUnarchiveOperationException] || [raised isEqual:NSRangeException]);
    }

    // The error of a class arrives as it is
    unarchiver = [[NSKeyedUnarchiver alloc] initForReadingFromData:data error:NULL];
    CHECK(![unarchiver decodeObjectOfClass:Failing.class forKey:@"failing"] && [unarchiver.error.domain isEqual:@"failing"] && unarchiver.error.code == 7);
    data = [NSKeyedArchiver archivedDataWithRootObject:[Failing new] requiringSecureCoding:YES error:NULL];
    CHECK(![NSKeyedUnarchiver unarchivedObjectOfClass:Failing.class fromData:data error:&error] && [error.domain isEqual:@"failing"] && error.code == 7);
    CHECK(![NSKeyedUnarchiver unarchivedObjectOfClass:Failing.class fromData:data error:NULL]);

    // A class goes on after a wrong key, without what comes after it, and there is no object in the end
    number_after_error = -1;
    data = [NSKeyedArchiver archivedDataWithRootObject:[ReadsWrong new] requiringSecureCoding:YES error:NULL];
    CHECK(![NSKeyedUnarchiver unarchivedObjectOfClass:ReadsWrong.class fromData:data error:&error] && is_corrupt(error) && number_after_error == 0);

    error = nil;
    CHECK(![[NSKeyedUnarchiver alloc] initForReadingFromData:[NSData data] error:&error] && is_corrupt(error));
    error = nil;
    CHECK(![[NSKeyedUnarchiver alloc] initForReadingFromData:[@"no archive" dataUsingEncoding:NSUTF8StringEncoding] error:&error] && is_corrupt(error));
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

// A name of an exception that a block raises
static NSString *raised(void (^block)(void)) {
  @try {
    block();
    return nil;
  } @catch (NSException *e) {
    return e.name;
  }
}

API int foundation_intervals() {
  @autoreleasepool {
    NSDate *start = [NSDate dateWithTimeIntervalSince1970:0], *end = [NSDate dateWithTimeIntervalSince1970:3600.25];
    NSDateInterval *interval = [[NSDateInterval alloc] initWithStartDate:start endDate:end];
    CHECK(interval.duration == 3600.25 && [interval.startDate isEqual:start] && [interval.endDate isEqual:end]);
    CHECK([interval isEqual:[[NSDateInterval alloc] initWithStartDate:start duration:3600.25]] && [[interval copy] isEqual:interval]);
    CHECK([interval containsDate:start] && [interval containsDate:end] && ![interval containsDate:[NSDate date]]);
    CHECK([interval.description hasSuffix:@"(Start Date) 1970-01-01 00:00:00 +0000 + (Duration) 3600.250000 seconds = (End Date) 1970-01-01 01:00:00 +0000"]);
    NSDateInterval *later = [[NSDateInterval alloc] initWithStartDate:[start dateByAddingTimeInterval:3000] duration:3600];
    NSDateInterval *both = [interval intersectionWithDateInterval:later];
    CHECK([interval intersectsDateInterval:later] && both.duration == 600.25 && [both.startDate isEqual:later.startDate]);
    CHECK([interval compare:later] == NSOrderedAscending && [interval compare:both] == NSOrderedAscending && [interval compare:interval] == NSOrderedSame);
    NSDateInterval *now = [NSDateInterval new];
    CHECK(now.duration == 0 && close_to(now.startDate, 0) && ![now intersectsDateInterval:later] && ![now intersectionWithDateInterval:later]);
    NSData *data = [NSKeyedArchiver archivedDataWithRootObject:interval requiringSecureCoding:YES error:NULL];
    CHECK([[NSKeyedUnarchiver unarchivedObjectOfClass:NSDateInterval.class fromData:data error:NULL] isEqual:interval]);
    CHECK([raised(^{ (void) [[NSDateInterval alloc] initWithStartDate:end endDate:start]; }) isEqual:NSGenericException]);
    CHECK([raised(^{ (void) [[NSDateInterval alloc] initWithStartDate:end duration:-1]; }) isEqual:NSInvalidArgumentException]);
  }
  return 0;
}

// The options of a format, and what they make of the same time in GMT, eight hours before and three and a half behind it
static const struct { NSISO8601DateFormatOptions options; const char *texts[3]; } formats[] = {
  { 0x773, { "2026-12-27T02:12:11Z", "2026-12-27T10:12:11+08:00", "2026-12-26T22:42:11-03:30" } },
  { 0xf73, { "2026-12-27T02:12:11.750Z", "2026-12-27T10:12:11.750+08:00", "2026-12-26T22:42:11.750-03:30" } },
  { 0x7f3, { "2026-12-27 02:12:11Z", "2026-12-27 10:12:11+08:00", "2026-12-26 22:42:11-03:30" } },
  { 0x373, { "2026-12-27T02:12:11Z", "2026-12-27T10:12:11+0800", "2026-12-26T22:42:11-0330" } },
  { 0x73, { "20261227T021211Z", "20261227T101211+0800", "20261226T224211-0330" } },
  { 0x113, { "2026-12-27", "2026-12-27", "2026-12-26" } },
  { 0x115, { "2026-W52-07", "2026-W52-07", "2026-W52-06" } },
  { 0x117, { "2026-12-W52-07", "2026-12-W52-07", "2026-12-W52-06" } },
  { 0x111, { "2026-361", "2026-361", "2026-360" } },
  { 0x151, { "2026-361Z", "2026-361+0800", "2026-360-0330" } },
  { 0x24, { "W52T021211", "W52T101211", "W52T224211" } },
  { 0x3, { "202612", "202612", "202612" } },
  { 0x12, { "1227", "1227", "1226" } },
  { 0x820, { "021211.750", "101211.750", "224211.750" } },
  { 0x440, { "Z", "+08:00", "-03:30" } },
  { 0x220, { "02:12:11", "10:12:11", "22:42:11" } },
  { 0x1, { "", "", "" } },
  { 0x10, { "", "", "" } },
  { 0x20, { "", "", "" } },
};

API int foundation_iso8601() {
  @autoreleasepool {
    NSDate *date = [NSDate dateWithTimeIntervalSince1970:1798337531.75];
    for (int i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
      for (int zone = 0; zone < 3; zone++) {
        NSString *text = [NSISO8601DateFormatter stringFromDate:date timeZone:[NSTimeZone timeZoneForSecondsFromGMT:(int[]) {0, 28800, -12600}[zone]]
                                                  formatOptions:formats[i].options];
        if (![text isEqual:@(formats[i].texts[zone])]) {
          printf("%lx: %s instead of %s\n", (long) formats[i].options, text.UTF8String, formats[i].texts[zone]);
          fflush(stdout);
          return __LINE__;
        }
      }
    }
    NSISO8601DateFormatter *formatter = [NSISO8601DateFormatter new];
    CHECK(formatter.formatOptions == NSISO8601DateFormatWithInternetDateTime && [formatter.timeZone.name isEqual:@"GMT"]);
    CHECK([[formatter dateFromString:@"2026-12-27T02:12:11Z"] timeIntervalSince1970] == 1798337531);
    CHECK([[formatter dateFromString:@"2026-12-27T02:12:11+08:00"] timeIntervalSince1970] == 1798308731);
    CHECK([[formatter dateFromString:@"2026-12-27T02:12:11-00:00"] timeIntervalSince1970] == 1798337531);
    for (NSString *wrong in @[@"", @"2026-12-27", @"2026-12-27T02:12:11", @"2026-12-27 02:12:11Z", @"2026-12-27T02:12:11.5Z", @"2026-13-27T02:12:11Z",
                              @"2026-12-27T25:12:11Z", @"2026-12-27T02:12Z", @"20261227T021211Z"]) {
      CHECK([formatter dateFromString:wrong] == nil);
    }
    CHECK([[[formatter copy] dateFromString:@"2026-12-27T02:12:11Z"] timeIntervalSince1970] == 1798337531); // that of Apple is no copy, but the same one
    formatter.formatOptions |= NSISO8601DateFormatWithFractionalSeconds;
    CHECK([[formatter dateFromString:@"2026-12-27T02:12:11.5Z"] timeIntervalSince1970] == 1798337531.5);
    CHECK([formatter dateFromString:@"2026-12-27T02:12:11Z"] == nil);
    formatter.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:3600];
    CHECK([[formatter stringFromDate:date] isEqual:@"2026-12-27T03:12:11.750+01:00"] && [[formatter stringForObjectValue:date] isEqual:[formatter stringFromDate:date]]);
    formatter.timeZone = nil;
    CHECK([formatter.timeZone.name isEqual:@"GMT"]);
  }
  return 0;
}

API int foundation_calendars() {
  @autoreleasepool {
    NSCalendar *calendar = [NSCalendar calendarWithIdentifier:NSCalendarIdentifierGregorian];
    calendar.locale = [NSLocale localeWithLocaleIdentifier:@"de_DE"];
    calendar.timeZone = [NSTimeZone timeZoneWithName:@"Europe/Berlin"];
    NSDate *date = [NSDate dateWithTimeIntervalSince1970:1700000000]; // 2023-11-14 23:13:20 in Berlin, a Tuesday
    NSDateComponents *components = [calendar componentsInTimeZone:[NSTimeZone timeZoneWithName:@"Asia/Tokyo"] fromDate:date];
    CHECK(components.day == 15 && components.hour == 7 && components.weekday == 4 && [components.timeZone.name isEqual:@"Asia/Tokyo"]);
    NSDateComponents *to = [NSDateComponents new], *from = [NSDateComponents new];
    from.year = 2023, from.month = 1, from.day = 31, to.year = 2024, to.month = 3, to.day = 1;
    components = [calendar components:NSCalendarUnitMonth | NSCalendarUnitDay fromDateComponents:from toDateComponents:to options:0];
    CHECK(components.month == 13 && components.day == 1);
    components = [NSDateComponents new];
    components.hour = 23;
    CHECK([calendar date:date matchesComponents:components]);
    components.weekday = 2;
    CHECK(![calendar date:date matchesComponents:components]);

    NSDate *saturday = [NSDate dateWithTimeIntervalSince1970:1700262000], *start = nil; // 2023-11-18 00:00:00 in Berlin
    NSTimeInterval interval = 0;
    CHECK(![calendar isDateInWeekend:date] && [calendar isDateInWeekend:saturday] && ![calendar isDateInWeekend:[saturday dateByAddingTimeInterval:-1]]);
    CHECK([calendar isDateInWeekend:[saturday dateByAddingTimeInterval:172799]] && ![calendar isDateInWeekend:[saturday dateByAddingTimeInterval:172800]]);
    CHECK([calendar rangeOfWeekendStartDate:&start interval:&interval containingDate:[saturday dateByAddingTimeInterval:100000]]);
    CHECK([start isEqual:saturday] && interval == 172800 && ![calendar rangeOfWeekendStartDate:&start interval:&interval containingDate:date]);
    CHECK([calendar nextWeekendStartDate:&start interval:&interval options:0 afterDate:date] && [start isEqual:saturday] && interval == 172800);
    CHECK([calendar nextWeekendStartDate:&start interval:NULL options:0 afterDate:saturday] && [start timeIntervalSinceDate:saturday] == 7 * 86400);
    CHECK([calendar nextWeekendStartDate:&start interval:NULL options:NSCalendarSearchBackwards afterDate:date] && [start timeIntervalSinceDate:saturday] == -7 * 86400);
    calendar.locale = [NSLocale localeWithLocaleIdentifier:@"ar_EG"]; // where it is Friday and Saturday
    CHECK([calendar isDateInWeekend:[saturday dateByAddingTimeInterval:-1]] && ![calendar isDateInWeekend:[saturday dateByAddingTimeInterval:100000]]);
    CHECK([NSCalendarIdentifierIslamicUmmAlQura isEqual:@"islamic-umalqura"] && [NSCalendarIdentifierIslamicTabular isEqual:@"islamic-tbla"]);
  }
  return 0;
}

static int is_error(NSError *error, NSInteger code) {
  NSError *underlying = error.userInfo[NSUnderlyingErrorKey];
  return [error.domain isEqual:NSCocoaErrorDomain] && error.code == code && [underlying.domain isEqual:NSPOSIXErrorDomain] && underlying.code == EBADF;
}

API int foundation_handles() {
  @autoreleasepool {
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"foundation_handles"];
    CHECK([[NSFileManager defaultManager] createFileAtPath:path contents:[@"0123456789" dataUsingEncoding:NSUTF8StringEncoding] attributes:nil]);
    NSFileHandle *file = [NSFileHandle fileHandleForUpdatingAtPath:path];
    NSError *error = nil;
    unsigned long long offset = 0;
    CHECK([[file readDataUpToLength:4 error:&error] isEqual:[@"0123" dataUsingEncoding:NSUTF8StringEncoding]] && [file getOffset:&offset error:&error] && offset == 4);
    CHECK([[file readDataToEndOfFileAndReturnError:&error] isEqual:[@"456789" dataUsingEncoding:NSUTF8StringEncoding]] && [file readDataUpToLength:4 error:&error].length == 0);
    CHECK([file seekToOffset:2 error:&error] && [file writeData:[@"xy" dataUsingEncoding:NSUTF8StringEncoding] error:&error]);
    CHECK([file seekToEndReturningOffset:&offset error:&error] && offset == 10 && [file truncateAtOffset:5 error:&error] && [file getOffset:&offset error:&error] && offset == 5);
    CHECK([file synchronizeAndReturnError:&error] && [file closeAndReturnError:&error] && !error);
    CHECK([[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL] isEqual:@"01xy4"]);

    file = [NSFileHandle fileHandleForReadingAtPath:path];
    CHECK(![file writeData:[@"xy" dataUsingEncoding:NSUTF8StringEncoding] error:&error] && is_error(error, NSFileWriteUnknownError));
    close(file.fileDescriptor);
    CHECK(![file readDataUpToLength:4 error:&error] && is_error(error, NSFileReadUnknownError));
    CHECK(![file readDataToEndOfFileAndReturnError:&error] && is_error(error, NSFileReadUnknownError));
    CHECK(![file seekToOffset:4 error:&error] && is_error(error, NSFileReadUnknownError));
    CHECK(![file synchronizeAndReturnError:&error] && is_error(error, NSFileWriteUnknownError));
    CHECK([[NSFileManager defaultManager] removeItemAtPath:path error:NULL]);
  }
  return 0;
}

static int range_is(NSURLComponents *components, NSRange range, NSString *text) {
  return text ? [[components.string substringWithRange:range] isEqual:text] : range.location == NSNotFound;
}

API int foundation_more_urls() {
  @autoreleasepool {
    NSError *error;
    NSURL *base = [NSURL fileURLWithPath:@"/usr/lib" isDirectory:YES];
    NSURL *url = [NSURL fileURLWithPath:@"a/b" isDirectory:YES relativeToURL:base];
    CHECK([url.absoluteString isEqual:@"file:///usr/lib/a/b/"] && [url.relativeString isEqual:@"a/b/"] && [url.baseURL isEqual:base] && url.hasDirectoryPath);
    url = [NSURL fileURLWithPath:@"nothing" relativeToURL:base];
    CHECK([url.path isEqual:@"/usr/lib/nothing"] && !url.hasDirectoryPath && [NSURL fileURLWithPath:@"lib/" relativeToURL:[NSURL fileURLWithPath:@"/usr/"]].hasDirectoryPath);
    error = nil;
    url = [NSFileManager.defaultManager URLForDirectory:NSDocumentDirectory inDomain:NSUserDomainMask appropriateForURL:nil create:NO error:&error];
    CHECK([url.path isEqual:[NSHomeDirectory() stringByAppendingPathComponent:@"Documents"]] && url.hasDirectoryPath && !error);
    CHECK(![NSFileManager.defaultManager URLForDirectory:NSDocumentDirectory inDomain:NSLocalDomainMask appropriateForURL:nil create:NO error:&error]);
    CHECK([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSFileReadUnknownError);
    CHECK(![[NSURL URLWithString:@"https://a.b"] hasDirectoryPath] && [[NSURL URLWithString:@"https://a.b/"] hasDirectoryPath]);
    NSData *data = [@"c?d" dataUsingEncoding:NSUTF8StringEncoding];
    url = [NSURL URLWithDataRepresentation:data relativeToURL:[NSURL URLWithString:@"https://a.b/x"]];
    CHECK([url.dataRepresentation isEqual:data] && [url.absoluteString isEqual:@"https://a.b/c?d"]);
    url = [NSURL absoluteURLWithDataRepresentation:data relativeToURL:[NSURL URLWithString:@"https://a.b/x"]];
    CHECK([url.relativeString isEqual:@"https://a.b/c?d"] && url.baseURL == nil);

    NSURLComponents *components = [NSURLComponents componentsWithString:@"https://me:secret@example.com:81/a%20b?c=d#e"];
    CHECK(range_is(components, components.rangeOfScheme, @"https") && range_is(components, components.rangeOfUser, @"me") &&
          range_is(components, components.rangeOfPassword, @"secret") && range_is(components, components.rangeOfHost, @"example.com") &&
          range_is(components, components.rangeOfPort, @"81") && range_is(components, components.rangeOfPath, @"/a%20b") &&
          range_is(components, components.rangeOfQuery, @"c=d") && range_is(components, components.rangeOfFragment, @"e"));
    components = [NSURLComponents componentsWithString:@"https://example.com?c#"];
    CHECK(range_is(components, components.rangeOfUser, nil) && range_is(components, components.rangeOfPassword, nil) &&
          range_is(components, components.rangeOfHost, @"example.com") && range_is(components, components.rangeOfPort, nil) &&
          range_is(components, components.rangeOfPath, @"") && range_is(components, components.rangeOfQuery, @"c") && range_is(components, components.rangeOfFragment, @""));
    components = [NSURLComponents componentsWithString:@"mailto:a@b.c"];
    CHECK(range_is(components, components.rangeOfHost, nil) && range_is(components, components.rangeOfPath, @"a@b.c"));

    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    CHECK(request.allowsExpensiveNetworkAccess && request.allowsConstrainedNetworkAccess && !request.assumesHTTP3Capable);
    CHECK(request.attribution == NSURLRequestAttributionDeveloper);
    request.allowsExpensiveNetworkAccess = NO;
    request.assumesHTTP3Capable = YES;
    request.attribution = NSURLRequestAttributionUser;
    NSURLRequest *copy = [request copy];
    CHECK(!copy.allowsExpensiveNetworkAccess && copy.allowsConstrainedNetworkAccess && copy.assumesHTTP3Capable && copy.attribution == NSURLRequestAttributionUser);
  }
  return 0;
}

API int foundation_dictionaries() {
  @autoreleasepool {
    NSMutableDictionary *dictionary = [NSMutableDictionary dictionaryWithObject:@1 forKey:@"a"];
    dictionary[@"b"] = @2;
    dictionary[@"a"] = nil;
    dictionary[@"none"] = nil;
    CHECK([dictionary isEqual:@{@"b": @2}]);
    NSThread.currentThread.threadDictionary[@"b"] = nil;
    CHECK(!NSThread.currentThread.threadDictionary[@"b"]);
    return 0;
  }
}

API int foundation_more() {
  @autoreleasepool {
    CHECK([[@"\u5317\u4eac" stringByApplyingTransform:NSStringTransformToLatin reverse:NO] isEqual:@"b\u011bi j\u012bng"]);
    CHECK([[@"Caf\u00e9" stringByApplyingTransform:NSStringTransformStripDiacritics reverse:NO] isEqual:@"Cafe"]);
    CHECK([[@"\u30ab" stringByApplyingTransform:NSStringTransformHiraganaToKatakana reverse:YES] isEqual:@"\u304b"]);
    NSMutableString *text = [@"\u00e9-\u00e9" mutableCopy];
    NSRange updated;
    CHECK([text applyTransform:NSStringTransformToXMLHex reverse:NO range:NSMakeRange(0, 1) updatedRange:&updated] && [text isEqual:@"&#xE9;-\u00e9"] && updated.length == 6);

    double number = 0;
    [@2.5 getValue:&number size:sizeof(number)];
    CHECK(number == 2.5 && [raised(^{ float small; [@2.5 getValue:&small size:sizeof(small)]; }) isEqual:NSInvalidArgumentException]);

    NSUndoManager *undo = [NSUndoManager new];
    __block id seen = nil;
    NSObject *target = [NSObject new];
    [undo registerUndoWithTarget:target handler:^(id object) { seen = object; }];
    CHECK(undo.canUndo);
    [undo undo];
    CHECK(seen == target && !undo.canUndo);

    NSProgress *progress = [NSProgress discreteProgressWithTotalUnitCount:4];
    progress.completedUnitCount = 1;
    progress.fileTotalCount = @7;
    progress.throughput = @1000;
    CHECK(progress.fractionCompleted == 0.25 && [progress.fileTotalCount isEqual:@7] && [progress.userInfo[NSProgressFileTotalCountKey] isEqual:@7]);
    CHECK([progress.throughput isEqual:@1000] && !progress.estimatedTimeRemaining);

    NSError *error = nil;
    NSSet *text_only = [NSSet setWithObject:NSString.class], *classes = [NSSet setWithObjects:NSString.class, NSNumber.class, nil];
    NSData *data = [NSKeyedArchiver archivedDataWithRootObject:@{@"k": @"a", @"l": @1} requiringSecureCoding:YES error:&error];
    NSDictionary *read = [NSKeyedUnarchiver unarchivedDictionaryWithKeysOfClasses:text_only objectsOfClasses:classes fromData:data error:&error];
    CHECK([read isEqual:@{@"k": @"a", @"l": @1}] && !error);
    CHECK(![NSKeyedUnarchiver unarchivedArrayOfObjectsOfClasses:classes fromData:data error:&error] && error.code == NSCoderReadCorruptError); // no array
    classes = [classes setByAddingObject:NSArray.class], error = nil;
    CHECK(![NSKeyedUnarchiver unarchivedDictionaryWithKeysOfClasses:text_only objectsOfClasses:classes fromData:data error:&error] && error.code == NSCoderReadCorruptError);
    error = nil;
    data = [NSKeyedArchiver archivedDataWithRootObject:@[@"a", @"b"] requiringSecureCoding:YES error:&error];
    CHECK([[NSKeyedUnarchiver unarchivedArrayOfObjectsOfClass:NSString.class fromData:data error:&error] isEqual:(@[@"a", @"b"])] && !error);
    CHECK([[NSKeyedUnarchiver unarchiveTopLevelObjectWithData:data error:&error] isEqual:(@[@"a", @"b"])] && !error);
    CHECK(![NSKeyedUnarchiver unarchiveTopLevelObjectWithData:[@"no archive" dataUsingEncoding:NSUTF8StringEncoding] error:&error] && !error);
    NSKeyedArchiver *archiver = [[NSKeyedArchiver alloc] initRequiringSecureCoding:NO];
    [archiver setClassName:@"Unknown" forClass:Plain.class];
    [archiver encodeObject:[Plain new] forKey:NSKeyedArchiveRootObjectKey];
    CHECK(![NSKeyedUnarchiver unarchiveTopLevelObjectWithData:archiver.encodedData error:&error]);
    CHECK([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSCoderReadCorruptError);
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

static NSString *json_of(id object, NSJSONWritingOptions options) {
  return [[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:object options:options error:NULL] encoding:NSUTF8StringEncoding];
}

static NSString *problem_of(id object, NSJSONWritingOptions options) {
  @try {
    [NSJSONSerialization dataWithJSONObject:object options:options error:NULL];
  } @catch (NSException *e) {
    return [e.name isEqual:NSInvalidArgumentException] ? e.reason : nil;
  }
  return nil;
}

API int foundation_json() {
  @autoreleasepool {
    NSDictionary *values = @{@"b/": @"/\\\"\n\x01\u00e9", @"B": @YES, @"a10": @[], @"a2": @[@1, @{}], @"_": [NSNull null]};
    CHECK([json_of(values, NSJSONWritingSortedKeys) isEqual:@"{\"_\":null,\"a2\":[1,{}],\"a10\":[],\"B\":true,\"b\\/\":\"\\/\\\\\\\"\\n\\u0001\u00e9\"}"]);
    CHECK([json_of(@{@"b": @"/", @"a": @{@"y": @[], @"x": @-1.5}}, NSJSONWritingSortedKeys | NSJSONWritingPrettyPrinted | NSJSONWritingWithoutEscapingSlashes)
        isEqual:@"{\n  \"a\" : {\n    \"x\" : -1.5,\n    \"y\" : [\n\n    ]\n  },\n  \"b\" : \"/\"\n}"]);
    CHECK([json_of(@"a/b", NSJSONWritingFragmentsAllowed) isEqual:@"\"a\\/b\""] && [json_of(@NO, NSJSONWritingFragmentsAllowed) isEqual:@"false"]);
    BOOL all = NSProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 12; // digits of a number
    CHECK([json_of(@[@(atof("0.1")), @(5.0), @(1e17), @ULLONG_MAX], 0) isEqual:all ? @"[0.10000000000000001,5,1e+17,18446744073709551615]" : @"[0.1,5,1e+17,18446744073709551615]"]);
    CHECK([json_of(@[[NSDecimalNumber decimalNumberWithString:@"0.1"]], 0) isEqual:@"[0.1]"]);

    CHECK([problem_of(@"a", 0) isEqual:@"*** +[NSJSONSerialization dataWithJSONObject:options:error:]: Invalid top-level type in JSON write"]);
    CHECK([problem_of(@[@(NAN)], 0) isEqual:@"Invalid number value (NaN) in JSON write"] && [problem_of(@{@1: @2}, 0) isEqual:@"Invalid (non-string) key in JSON dictionary"]);
    CHECK([problem_of(@[[NSSet set]], 0) hasPrefix:@"Invalid type in JSON write ("]);
    unichar half = 0xd800;
    NSError *error = nil;
    CHECK(![NSJSONSerialization dataWithJSONObject:@[[NSString stringWithCharacters:&half length:1]] options:0 error:&error] && error.code == NSPropertyListWriteInvalidError);

    NSOutputStream *stream = [NSOutputStream outputStreamToMemory];
    [stream open];
    CHECK([NSJSONSerialization writeJSONObject:@[@1, @2] toStream:stream options:0 error:&error] == 5);
    CHECK([[stream propertyForKey:NSStreamDataWrittenToMemoryStreamKey] isEqual:[@"[1,2]" dataUsingEncoding:NSUTF8StringEncoding]]);
    uint8_t small[4];
    stream = [NSOutputStream outputStreamToBuffer:small capacity:sizeof(small)];
    [stream open];
    CHECK([NSJSONSerialization writeJSONObject:@[@1, @2] toStream:stream options:0 error:&error] == -1 && [error.domain isEqual:NSCocoaErrorDomain]);
  }
  return 0;
}

/** What a text is read as, written again with its types, or the text and the place of the error. */
static NSString *read_json(NSString *text, NSJSONReadingOptions options) {
  NSError *error = nil;
  id value = [NSJSONSerialization JSONObjectWithData:[text dataUsingEncoding:NSUTF8StringEncoding] options:options error:&error];
  if (!value) {
    BOOL right = [error.domain isEqual:NSCocoaErrorDomain] && error.code == NSPropertyListReadCorruptError;
    return right ? [NSString stringWithFormat:@"%@ %@", error.userInfo[@"NSDebugDescription"], error.userInfo[@"NSJSONSerializationErrorIndex"]] : error.description;
  }
  NSMutableString *all = [NSMutableString string];
  for (id item in [value isKindOfClass:NSDictionary.class] ? [[value allKeys] sortedArrayUsingSelector:@selector(compare:)] : value) {
    id one = [value isKindOfClass:NSDictionary.class] ? value[item] : item;
    NSString *kind = [one isKindOfClass:NSDecimalNumber.class] ? @"D" : [one isKindOfClass:NSNumber.class] ? @([one objCType]) : @"";
    [all appendFormat:@"%@%@%@%@", all.length ? @" " : @"", one == item ? @"" : [item stringByAppendingString:@"="], kind, one];
  }
  return all;
}

// NSJSONSerialization reads as the one of a newer system does
API int foundation_json_reading() {
  @autoreleasepool {
    BOOL newer = NSProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 12;
    NSJSONReadingOptions json5 = NSJSONReadingJSON5Allowed;
    if (newer) {
      CHECK([read_json(@"[1, -9223372036854775808, 18446744073709551615, 18446744073709551616, 1.5, 1e2, -0.0]", 0)
          isEqual:@"q1 q-9223372036854775808 Q18446744073709551615 D18446744073709551616 d1.5 d100 d-0"]);
      CHECK([read_json(@"[0.12345678901234567, 0.123456789012345678]", 0) hasSuffix:@" D0.123456789012345678"]);
      CHECK([read_json(@"{\"b\": 1, \"a\": \"\\u00e9\\ud83d\\ude00\\n\", \"b\": 2,}", 0) isEqual:@"a=\u00e9\U0001f600\n b=q1"]);
      CHECK([read_json(@"", 0) isEqual:@"Unable to parse empty data. (null)"]);
      CHECK([read_json(@" ", 0) isEqual:@"JSON text did not have any content around line 1, column 1. 1"]);
      CHECK([read_json(@"1", 0) isEqual:@"JSON text did not start with array or object and option to allow fragments not set. around line 1, column 0. 0"]);
      CHECK([read_json(@"[1,\n 2 3]", 0) isEqual:@"Badly formed array around line 2, column 3. 7"]);
      CHECK([read_json(@"[1]]", 0) isEqual:@"Garbage at end around line 1, column 3. 3"]);
      CHECK([read_json(@"[01]", 0) isEqual:@"Number with leading zero around line 1, column 2. 2"]);
      CHECK([read_json(@"[nul]", 0) isEqual:@"Something looked like a 'null' but wasn't around line 1, column 1. 1"]);
      CHECK([read_json(@"[\"a", 0) isEqual:@"Unterminated string around line 1, column 1. 1"]);
      CHECK([read_json(@"[\"\\ud83d\"]", 0) hasPrefix:@"Unexpected end of file during string parse (expected low-surrogate"]);
      CHECK([read_json(@"{'a': 1}", 0) isEqual:@"No string key for value in object around line 1, column 1. 1"]);
      NSString *deep = [@"" stringByPaddingToLength:514 withString:@"[" startingAtIndex:0];
      CHECK([read_json(deep, 0) isEqual:@"Too many nested arrays or dictionaries around line 1, column 513. 513"]);
      CHECK([[NSJSONSerialization JSONObjectWithData:[@"\"a\"" dataUsingEncoding:NSUTF8StringEncoding] options:NSJSONReadingFragmentsAllowed error:nil] isEqual:@"a"]);
    }
    CHECK([read_json(@"// of a person\n{name: 'O\\'Neil', $age_: 0x2A, \"c d\": [], é: +.5, /* what follows */ last: -Infinity,}", json5)
        isEqual:@"$age_=q42 c d=(\n) é=d0.5 last=d-inf name=O'Neil"]);
    CHECK([read_json(@"['\\x41', 5., NaN]", json5) isEqual:@"A q5 dnan"]);
#if TARGET_OS_IPHONE // macOS 27.2 leaves the line break, does not know \v, and takes the two signs
    CHECK([read_json(@"['a\\\nb', '\\v']", json5) isEqual:@"ab \v"]);
    CHECK([read_json(@"[+-1]", json5) isEqual:@"Malformed number around line 1, column 2. 2"]);
#endif
    CHECK([read_json(@"{1a: 1}", json5) isEqual:@"Disallowed first character in JSON5 object key around line 1, column 1. 1"]);
    CHECK([read_json(@"[1 /*]", json5) isEqual:@"Unterminated block comment around line 1, column 6. 6"]);
    CHECK([read_json(@"[0x]", json5) isEqual:@"Hex number without next digit around line 1, column 3. 3"]);
    CHECK([read_json(@"\"a\": 1, \"b\": true", NSJSONReadingTopLevelDictionaryAssumed) isEqual:@"a=q1 b=c1"]);
    CHECK([read_json(@"a: 1", NSJSONReadingTopLevelDictionaryAssumed | json5) isEqual:@"a=q1"]);

    NSData *data = [@"{\"a\": [1]}" dataUsingEncoding:NSUTF16LittleEndianStringEncoding];
    CHECK([[NSJSONSerialization JSONObjectWithData:data options:json5 error:nil] isEqual:@{@"a": @[@1]}]);
    NSInputStream *stream = [NSInputStream inputStreamWithData:data];
    [stream open];
    NSMutableDictionary *mutable = [NSJSONSerialization JSONObjectWithStream:stream options:json5 | NSJSONReadingMutableContainers error:nil];
    [mutable[@"a"] addObject:@2];
    mutable[@"b"] = @3;
    CHECK([mutable isEqual:@{@"a": @[@1, @2], @"b": @3}]);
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
    // those that are made while it runs have the type of what they are made of, also the small ones, of which there is only one each
    CHECK(strcmp([@(atoll("5")) objCType], "q") == 0 && strcmp([@(atoi("5")) objCType], "i") == 0 && strcmp([@(atoll("5")) objCType], "q") == 0);
    CHECK(strcmp([@((short) atoi("5")) objCType], "s") == 0 && strcmp([@((char) atoi("-1")) objCType], "c") == 0 && [@(atoll("5")) isEqual:@(atoi("5"))]);
    CHECK([@(atoll("-1")) longLongValue] == -1 && [@((char) atoi("12")) charValue] == 12 && [@(atoll("0")) hash] == [@(atoi("0")) hash]);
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
