#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <objc/runtime.h>
#import "io_test.h"

// More methods that Foundation got after iOS 7, in the order of the files that have them here. They run the same on a Mac.

static NSCalendar *new_york() {
  NSCalendar *calendar = [NSCalendar calendarWithIdentifier:NSCalendarIdentifierGregorian];
  calendar.timeZone = [NSTimeZone timeZoneWithName:@"America/New_York"];
  calendar.locale = [NSLocale localeWithLocaleIdentifier:@"en_US"];
  return calendar;
}

static NSDateFormatter *formatter() {
  NSDateFormatter *formatter = [NSDateFormatter new];
  formatter.calendar = new_york();
  formatter.timeZone = formatter.calendar.timeZone;
  formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
  formatter.dateFormat = @"yyyy-MM-dd HH:mm:ss zzz";
  return formatter;
}

/** Year, month, day, weekday, hour and minute, -1 for what is not wanted. */
static NSDateComponents *wanted(int year, int month, int day, int weekday, int hour, int minute) {
  NSDateComponents *components = [NSDateComponents new];
  int values[] = { year, month, day, weekday, hour, minute };
  NSCalendarUnit units[] = { NSCalendarUnitYear, NSCalendarUnitMonth, NSCalendarUnitDay, NSCalendarUnitWeekday, NSCalendarUnitHour, NSCalendarUnitMinute };
  for (int i = 0; i < 6; i++) {
    if (values[i] != -1) {
      [components setValue:values[i] forComponent:units[i]];
    }
  }
  return components;
}

/** The first dates that are found from 2024-02-29 13:14:15 on, without 00:00:00. One that does not have what is wanted ends with a !. */
static NSString *found(NSDateComponents *components, NSCalendarOptions options, NSUInteger count) {
  NSDateFormatter *format = formatter();
  NSMutableArray *dates = [NSMutableArray new];
  [new_york() enumerateDatesStartingAfterDate:[format dateFromString:@"2024-02-29 13:14:15 EST"] matchingComponents:components options:options
                                   usingBlock:^(NSDate *date, BOOL exact, BOOL *stop) {
    NSString *text = [[format stringFromDate:date] stringByReplacingOccurrencesOfString:@" 00:00:00" withString:@""];
    [dates addObject:exact ? text : [text stringByAppendingString:@"!"]];
    *stop = dates.count == count;
  }];
  return [dates componentsJoinedByString:@", "];
}
#define FOUND(components, options, count, expected) \
  { \
    NSString *dates = found(components, options, count); \
    printf("%s\n", dates.UTF8String); \
    CHECK([dates isEqualToString:expected]); \
  }

API int foundation_calendar_search() {
  @autoreleasepool {
    const NSCalendarOptions next = NSCalendarMatchNextTime, nextKeeping = NSCalendarMatchNextTimePreservingSmallerUnits,
        previous = NSCalendarMatchPreviousTimePreservingSmallerUnits, strict = NSCalendarMatchStrictly, back = NSCalendarSearchBackwards;
    FOUND(wanted(-1, -1, -1, -1, 10, 0), next, 2, @"2024-03-01 10:00:00 EST, 2024-03-02 10:00:00 EST");
    FOUND(wanted(-1, -1, -1, -1, 10, 0), next | back, 2, @"2024-02-29 10:00:00 EST, 2024-02-28 10:00:00 EST");
    FOUND(wanted(-1, -1, -1, -1, 14, 0), strict, 1, @"2024-02-29 14:00:00 EST");
    FOUND(wanted(-1, -1, -1, -1, -1, 30), next, 2, @"2024-02-29 13:30:00 EST, 2024-02-29 14:30:00 EST");
    FOUND(wanted(-1, -1, -1, 2, 9, -1), next, 2, @"2024-03-04 09:00:00 EST, 2024-03-11 09:00:00 EDT");
    FOUND(wanted(-1, -1, 13, 6, -1, -1), next, 3, @"2024-09-13 EDT, 2024-12-13 EST, 2025-06-13 EDT");
    FOUND(wanted(-1, 12, -1, -1, -1, -1), next, 2, @"2024-12-01 EST, 2025-12-01 EST");
    FOUND(wanted(2023, 1, 1, -1, -1, -1), next, 2, @"");
    FOUND(wanted(2023, 1, 1, -1, -1, -1), next | back, 2, @"2023-01-01 EST");
    FOUND(wanted(-1, -1, -1, -1, 25, -1), next, 2, @"");
    // A day that the month does not have
    FOUND(wanted(-1, -1, 31, -1, 12, 0), next, 3, @"2024-03-01 EST!, 2024-03-31 12:00:00 EDT, 2024-05-01 EDT!");
    FOUND(wanted(-1, -1, 31, -1, 12, 0), nextKeeping, 3, @"2024-03-01 12:00:15 EST!, 2024-03-31 12:00:00 EDT, 2024-05-01 12:00:15 EDT!");
    FOUND(wanted(-1, -1, 31, -1, 12, 0), previous, 2, @"2024-03-31 12:00:00 EDT, 2024-04-30 12:00:15 EDT!");
    FOUND(wanted(-1, -1, 31, -1, 12, 0), strict, 3, @"2024-03-31 12:00:00 EDT, 2024-05-31 12:00:00 EDT, 2024-07-31 12:00:00 EDT");
    FOUND(wanted(-1, -1, 31, -1, 12, 0), previous | back, 3, @"2024-01-31 12:00:00 EST, 2023-12-31 12:00:00 EST, 2023-11-30 12:00:15 EST!");
    FOUND(wanted(-1, 2, 29, -1, -1, -1), strict, 2, @"2028-02-29 EST, 2032-02-29 EST");
    FOUND(wanted(-1, 2, 30, -1, -1, -1), strict, 2, @"");
    // An hour that the day does not have, and one that it has twice
    FOUND(wanted(-1, 3, 10, -1, 2, 30), next, 2, @"2024-03-10 03:00:00 EDT!, 2025-03-10 02:30:00 EDT");
    FOUND(wanted(-1, 3, 10, -1, 2, 30), nextKeeping, 1, @"2024-03-10 03:30:00 EDT!");
    FOUND(wanted(-1, 3, 10, -1, 2, 30), previous, 1, @"2024-03-10 01:30:00 EST!");
    FOUND(wanted(-1, 3, 10, -1, 2, 30), strict, 1, @"2025-03-10 02:30:00 EDT");
    FOUND(wanted(-1, 11, 3, -1, 1, 30), next, 2, @"2024-11-03 01:30:00 EDT, 2025-11-03 01:30:00 EST");
    FOUND(wanted(-1, 11, 3, -1, 1, 30), next | NSCalendarMatchLast, 1, @"2024-11-03 01:30:00 EST");

    NSCalendar *calendar = new_york();
    NSDateFormatter *format = formatter();
    NSDate *date = [format dateFromString:@"2024-02-29 13:14:15 EST"];
#define IS(date, text) CHECK([[format stringFromDate:date] isEqualToString:text])
    IS([calendar nextDateAfterDate:date matchingUnit:NSCalendarUnitHour value:5 options:next], @"2024-03-01 05:00:00 EST");
    IS([calendar nextDateAfterDate:date matchingHour:23 minute:30 second:1 options:next | back], @"2024-02-28 23:30:01 EST");
    CHECK([calendar nextDateAfterDate:date matchingUnit:NSCalendarUnitMinute value:61 options:next] == nil);
    CHECK([[calendar dateBySettingUnit:NSCalendarUnitHour value:13 ofDate:date options:0] isEqual:date]);
    IS([calendar dateBySettingUnit:NSCalendarUnitMinute value:5 ofDate:date options:0], @"2024-02-29 14:05:00 EST");
    IS([calendar dateBySettingUnit:NSCalendarUnitMonth value:5 ofDate:date options:0], @"2024-05-01 00:00:00 EDT");
    IS([calendar dateWithEra:1 year:2023 month:14 day:31 hour:25 minute:61 second:61 nanosecond:0], @"2024-03-03 02:02:01 EST");
    IS([calendar dateWithEra:1 yearForWeekOfYear:2023 weekOfYear:10 weekday:3 hour:1 minute:2 second:3 nanosecond:0], @"2023-03-07 01:02:03 EST");
    NSInteger a, b, c, d;
    [calendar getEra:&a year:&b month:&c day:&d fromDate:date];
    CHECK(a == 1 && b == 2024 && c == 2 && d == 29);
    [calendar getEra:NULL yearForWeekOfYear:&b weekOfYear:&c weekday:&d fromDate:date];
    CHECK(b == 2024 && c == 9 && d == 5);
    [calendar getHour:&a minute:&b second:&c nanosecond:&d fromDate:date];
    CHECK(a == 13 && b == 14 && c == 15 && d == 0);
  }
  return 0;
}

API int foundation_locales() {
  @autoreleasepool {
    NSLocale *german = [NSLocale localeWithLocaleIdentifier:@"de_DE"], *serbian = [NSLocale localeWithLocaleIdentifier:@"sr_Latn_RS"];
    CHECK([german.quotationBeginDelimiter isEqual:@"„"] && [german.quotationEndDelimiter isEqual:@"“"]);
    CHECK([german.alternateQuotationBeginDelimiter isEqual:@"‚"] && [german.alternateQuotationEndDelimiter isEqual:@"‘"]);
    CHECK([german.calendarIdentifier isEqual:NSCalendarIdentifierGregorian] && [german.collationIdentifier isEqual:@"standard"]);
    CHECK([german.exemplarCharacterSet characterIsMember:0xdf] && ![german.exemplarCharacterSet characterIsMember:0x4e00]);
    CHECK([[NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"].variantCode isEqual:@"POSIX"] && german.variantCode == nil);
    if (@available(iOS 17, macOS 14, *)) {
      CHECK([german.regionCode isEqual:@"DE"] && [german.languageIdentifier isEqual:@"de-DE"] && [serbian.languageIdentifier isEqual:@"sr-Latn-RS"]);
    }
    CHECK([[german localizedStringForLocaleIdentifier:@"de_AT"] isEqual:@"Deutsch (Österreich)"]);
    CHECK([[german localizedStringForCalendarIdentifier:NSCalendarIdentifierBuddhist] isEqual:@"Buddhistischer Kalender"]);
    CHECK([[german localizedStringForCollationIdentifier:@"phonebook"] isEqual:@"Telefonbuch-Sortierung"]);
    CHECK([[german localizedStringForCurrencyCode:@"EUR"] isEqual:@"Euro"] && [[german localizedStringForScriptCode:@"Cyrl"] isEqual:@"Kyrillisch"]);
  }
  return 0;
}

static NSString *changes(NSOrderedCollectionDifference *difference) {
  NSMutableString *text = [NSMutableString new];
  for (NSOrderedCollectionChange *change in difference) {
    [text appendFormat:@"%@%lu%@", change.changeType == NSCollectionChangeInsert ? @"+" : @"-", (unsigned long) change.index, change.object ?: @"?"];
    if (change.associatedIndex != NSNotFound) {
      [text appendFormat:@"(%lu)", (unsigned long) change.associatedIndex];
    }
  }
  return text;
}

API int foundation_collections() {
  @autoreleasepool {
    NSArray *old = @[@"a", @"b", @"c", @"d", @"e"], *new = @[@"e", @"a", @"c", @"x", @"d", @"y"];
    NSOrderedCollectionDifference *difference = [new differenceFromArray:old];
    CHECK([changes(difference) isEqual:@"-4e-1b+0e+3x+5y"] && difference.hasChanges && difference.insertions.count == 3 && difference.removals.count == 2);
    CHECK([changes([new differenceFromArray:old withOptions:NSOrderedCollectionDifferenceCalculationInferMoves]) isEqual:@"-4e(0)-1b+0e(4)+3x+5y"]);
    CHECK([changes([new differenceFromArray:old withOptions:NSOrderedCollectionDifferenceCalculationOmitInsertedObjects]) isEqual:@"-4e-1b+0?+3?+5?"]);
    CHECK([changes(difference.inverseDifference) isEqual:@"-5y-3x-0e+1b+4e"] && ![old differenceFromArray:old].hasChanges);
    CHECK([[old arrayByApplyingDifference:difference] isEqual:new] && [[new arrayByApplyingDifference:difference.inverseDifference] isEqual:old]);
    CHECK([@[@"a"] arrayByApplyingDifference:difference] == nil && [difference isEqual:[new differenceFromArray:old]]);
    NSMutableArray *array = [old mutableCopy];
    [array applyDifference:difference];
    CHECK([array isEqual:new]);
    CHECK([changes([[NSOrderedSet orderedSetWithArray:new] differenceFromOrderedSet:[NSOrderedSet orderedSetWithArray:old]]) isEqual:changes(difference)]);
    NSOrderedCollectionDifference *upper = [difference differenceByTransformingChangesWithBlock:^(NSOrderedCollectionChange *change) {
      return [NSOrderedCollectionChange changeWithObject:[change.object uppercaseString] type:change.changeType index:change.index];
    }];
    CHECK([changes(upper) isEqual:@"-4E-1B+0E+3X+5Y"]);
    NSMutableArray *numbers = [NSMutableArray new], *others = [NSMutableArray new];
    for (int i = 0; i < 200; i++) {
      [numbers addObject:@(i * 7 % 23)];
      [others addObject:@(i * 5 % 19)];
    }
    CHECK([[numbers arrayByApplyingDifference:[others differenceFromArray:numbers]] isEqual:others]);

    NSURL *file = [[NSURL fileURLWithPath:NSTemporaryDirectory()] URLByAppendingPathComponent:@"unidbg_collections.plist"];
    NSError *error = nil;
    CHECK([old writeToURL:file error:&error] && [[NSArray arrayWithContentsOfURL:file error:&error] isEqual:old] && error == nil);
    CHECK([NSDictionary dictionaryWithContentsOfURL:file error:&error] == nil && error.code == NSFileReadCorruptFileError);
    error = nil;
    CHECK([@{@"a": @1} writeToURL:file error:&error] && [[[NSDictionary alloc] initWithContentsOfURL:file error:&error] isEqual:@{@"a": @1}]);
    CHECK(![@[[NSObject new]] writeToURL:file error:&error] && error.code == NSPropertyListWriteStreamError);
    [NSFileManager.defaultManager removeItemAtURL:file error:NULL];
    CHECK([NSArray arrayWithContentsOfURL:file error:&error] == nil && error.code == NSFileReadNoSuchFileError);
  }
  return 0;
}

static NSStringEncoding encoding_of(NSString *text, NSStringEncoding encoding) {
  NSString *back = nil;
  BOOL lossy = YES;
  NSStringEncoding found = [NSString stringEncodingForData:[text dataUsingEncoding:encoding] encodingOptions:nil convertedString:&back usedLossyConversion:&lossy];
  return !lossy && [back isEqual:text] ? found : NSNotFound;
}

API int foundation_data() {
  @autoreleasepool {
    NSData *data = [[@"" stringByPaddingToLength:100000 withString:@"unidbg " startingAtIndex:0] dataUsingEncoding:NSUTF8StringEncoding];
    NSError *error = nil;
    for (NSDataCompressionAlgorithm i = NSDataCompressionAlgorithmLZFSE; i <= NSDataCompressionAlgorithmZlib; i++) {
      NSData *compressed = [data compressedDataUsingAlgorithm:i error:&error];
      CHECK(compressed.length && compressed.length < 2000 && [[compressed decompressedDataUsingAlgorithm:i error:&error] isEqual:data] && error == nil);
      CHECK([[data subdataWithRange:NSMakeRange(0, 30)] decompressedDataUsingAlgorithm:i error:&error] == nil && error.code == NSDecompressionFailedError);
      error = nil;
    }
    NSMutableData *changed = [data mutableCopy];
    CHECK([changed compressUsingAlgorithm:NSDataCompressionAlgorithmZlib error:&error] && changed.length < data.length);
    CHECK([changed decompressUsingAlgorithm:NSDataCompressionAlgorithmZlib error:&error] && [changed isEqual:data]);

    CHECK(encoding_of(@"plain", NSASCIIStringEncoding) == NSASCIIStringEncoding && encoding_of(@"häuser 中文", NSUTF8StringEncoding) == NSUTF8StringEncoding);
    CHECK(encoding_of(@"plain words", NSUTF16StringEncoding) == NSUTF16StringEncoding);
    CHECK(encoding_of(@"日本語のテキストです。これは長い文章です。", NSShiftJISStringEncoding) == NSShiftJISStringEncoding);
    NSStringEncoding gb18030 = CFStringConvertEncodingToNSStringEncoding(kCFStringEncodingGB_18030_2000);
    CHECK(encoding_of(@"这是一个中文的句子，用来测试编码。", gb18030) == gb18030);
    NSDictionary *only = @{NSStringEncodingDetectionSuggestedEncodingsKey: @[@(NSISOLatin1StringEncoding)], NSStringEncodingDetectionUseOnlySuggestedEncodingsKey: @YES};
    CHECK([NSString stringEncodingForData:[@"ä" dataUsingEncoding:NSUTF8StringEncoding] encodingOptions:only convertedString:NULL usedLossyConversion:NULL] == NSISOLatin1StringEncoding);

    if (@available(iOS 16, macOS 13, *)) {
      NSString *format = @"%@ has %d", *kinds = @"%@ %d";
      CHECK([[NSString stringWithValidatedFormat:format validFormatSpecifiers:kinds error:&error, @"it", 5] isEqual:@"it has 5"] && error == nil);
      CHECK([[NSString stringWithValidatedFormat:@"%2$d of %1$@" validFormatSpecifiers:kinds error:&error, @"it", 5] isEqual:@"5 of it"]);
      CHECK([NSString stringWithValidatedFormat:@"%s" validFormatSpecifiers:kinds error:&error, @"it", 5] == nil && error.code == NSFormattingError);
    }

    NSKeyedArchiver *archiver = [[NSKeyedArchiver alloc] initRequiringSecureCoding:YES];
    [archiver encodeBytes:(const uint8_t *) "abcd" length:4 forKey:@"bytes"];
    [archiver encodeObject:@"text" forKey:@"text"];
    [archiver encodeObject:[NSDate date] forKey:@"date"];
    error = nil;
    NSKeyedUnarchiver *unarchiver = [[NSKeyedUnarchiver alloc] initForReadingFromData:archiver.encodedData error:&error];
    CHECK(unarchiver.decodingFailurePolicy == NSDecodingFailurePolicySetErrorAndReturn && unarchiver.error == nil);
    if (@available(iOS 18.4, macOS 15.4, *)) {
      CHECK(memcmp([unarchiver decodeBytesForKey:@"bytes" minimumLength:4], "abcd", 4) == 0);
    }
    CHECK([unarchiver decodeObjectOfClass:[NSNumber class] forKey:@"date"] == nil && unarchiver.error.code == NSCoderReadCorruptError);
    CHECK([unarchiver decodeObjectOfClass:[NSString class] forKey:@"text"] == nil);
  }
  return 0;
}

API int foundation_operations() {
  @autoreleasepool {
    NSOperationQueue *queue = [NSOperationQueue new];
    CHECK(queue.qualityOfService == NSQualityOfServiceDefault && queue.underlyingQueue == nil && queue.progress.completedUnitCount == 0);
    CHECK(NSOperationQueue.mainQueue.underlyingQueue == dispatch_get_main_queue());
    queue.qualityOfService = NSQualityOfServiceUtility;
    CHECK(queue.qualityOfService == NSQualityOfServiceUtility);
    queue.progress.totalUnitCount = 5;
    queue.maxConcurrentOperationCount = 4;
    NSMutableArray *order = [NSMutableArray new];
    void (^add)(id) = ^(id object) { @synchronized (order) { [order addObject:object]; } };
    for (int i = 0; i < 3; i++) {
      [queue addOperationWithBlock:^{ usleep(20000 * (3 - i)); add(@"before"); }];
    }
    [queue addBarrierBlock:^{ usleep(10000); add(@"barrier"); }];
    NSBlockOperation *last = [NSBlockOperation blockOperationWithBlock:^{ add(@"after"); }];
    CHECK(last.name == nil && last.qualityOfService == NSQualityOfServiceDefault);
    last.name = @"last";
    CHECK([last.name isEqual:@"last"]);
    [queue addOperations:@[last, [NSBlockOperation blockOperationWithBlock:^{ add(@"after"); }]] waitUntilFinished:YES];
    CHECK([[order componentsJoinedByString:@" "] isEqual:@"before before before barrier after after"]);
    [queue waitUntilAllOperationsAreFinished];
    CHECK(queue.progress.completedUnitCount == 5 && queue.progress.finished);

    dispatch_queue_t own = dispatch_queue_create("a queue of its own", DISPATCH_QUEUE_SERIAL);
    __block int right = 0, running = 0, most = 0;
    queue = [NSOperationQueue new];
    queue.underlyingQueue = own;
    CHECK(queue.underlyingQueue == own);
    for (int i = 0; i < 4; i++) {
      [queue addOperationWithBlock:^{
        most = MAX(most, ++running);
        usleep(1000);
        right += strcmp(dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL), "a queue of its own") == 0;
        running--;
      }];
    }
    [queue waitUntilAllOperationsAreFinished];
    CHECK(right == 4 && most == 1);

    NSUndoManager *undo = [NSUndoManager new];
    undo.groupsByEvent = NO;
    if (@available(iOS 17, macOS 14, *)) {
      for (NSUInteger i = 0; i < 2; i++) {
        CHECK(undo.undoCount == i && undo.redoCount == 0);
        [undo beginUndoGrouping];
        [undo registerUndoWithTarget:queue handler:^(id target) {}];
        [undo setActionUserInfoValue:@(i) forKey:@"number"];
        [undo endUndoGrouping];
      }
      CHECK(undo.undoCount == 2 && [[undo undoActionUserInfoValueForKey:@"number"] isEqual:@1]);
    }
  }
  return 0;
}

API int foundation_progress() {
  @autoreleasepool {
    NSProgress *parent = [NSProgress progressWithTotalUnitCount:10], *child = [NSProgress progressWithTotalUnitCount:4];
    [parent addChild:child withPendingUnitCount:5];
    child.completedUnitCount = 2;
    CHECK(parent.fractionCompleted == 0.25 && parent.completedUnitCount == 0);
    child.completedUnitCount = 4;
    CHECK(parent.fractionCompleted == 0.5 && parent.completedUnitCount == 5);
    child = [NSProgress progressWithTotalUnitCount:2 parent:parent pendingUnitCount:3];
    child.completedUnitCount = 2;
    CHECK(parent.completedUnitCount == 8);
    __block BOOL current = NO;
    [parent performAsCurrentWithPendingUnitCount:2 usingBlock:^{
      current = NSProgress.currentProgress == parent;
      [NSProgress progressWithTotalUnitCount:1].completedUnitCount = 1;
    }];
    CHECK(current && NSProgress.currentProgress == nil && parent.completedUnitCount == 10 && parent.finished);

    parent = [NSProgress progressWithTotalUnitCount:2];
    child = [NSProgress progressWithTotalUnitCount:2 parent:parent pendingUnitCount:1];
    dispatch_semaphore_t resumed = dispatch_semaphore_create(0);
    parent.resumingHandler = child.resumingHandler = ^{ dispatch_semaphore_signal(resumed); };
    [parent pause];
    CHECK(parent.paused);
    for (int i = 0; i < 1000 && !child.paused; i++) {
      usleep(1000);
    }
    CHECK(child.paused);
    [parent resume];
    CHECK(dispatch_semaphore_wait(resumed, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
    CHECK(dispatch_semaphore_wait(resumed, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
    CHECK(!parent.paused && !child.paused);
    parent.fileURL = [NSURL fileURLWithPath:@"/a b"];
    parent.fileOperationKind = NSProgressFileOperationKindDownloading;
    CHECK([parent.userInfo[NSProgressFileURLKey] isEqual:parent.fileURL] && [parent.fileOperationKind isEqual:NSProgressFileOperationKindDownloading]);
  }
  return 0;
}

API int foundation_requests() {
  @autoreleasepool {
    if (@available(iOS 17, macOS 14, *)) {
      CHECK([[NSURL URLWithString:@"http://a.b/c d?e=f g#h i" encodingInvalidCharacters:YES].absoluteString isEqual:@"http://a.b/c%20d?e=f%20g#h%20i"]);
      CHECK([[NSURL URLWithString:@"http://user:pa ss@bücher.de:80/ü" encodingInvalidCharacters:YES].absoluteString isEqual:@"http://user:pa%20ss@xn--bcher-kva.de:80/%C3%BC"]);
      CHECK([NSURL URLWithString:@"a b" encodingInvalidCharacters:NO] == nil && [NSURL URLWithString:@"http://a b/c" encodingInvalidCharacters:YES] == nil);
      CHECK([[NSURLComponents componentsWithString:@"http://a.b/%20x y" encodingInvalidCharacters:YES].string isEqual:@"http://a.b/%2520x%20y"]);
    }
    if (@available(iOS 16, macOS 13, *)) {
      NSURLComponents *components = [NSURLComponents componentsWithString:@"http://www.example.com/a"];
      CHECK([components.encodedHost isEqual:@"www.example.com"]);
      components.host = @"bücher.de";
      CHECK([components.encodedHost isEqual:@"xn--bcher-kva.de"]);
      components.encodedHost = @"example.org";
      CHECK([components.string isEqual:@"http://example.org/a"]);
    }
    NSURL *url = [NSURL URLWithString:@"http://127.0.0.1:1/"];
    NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type": @"text/plain"}];
    CHECK([[response valueForHTTPHeaderField:@"content-TYPE"] isEqual:@"text/plain"] && [response valueForHTTPHeaderField:@"none"] == nil);
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    CHECK(configuration.TLSMaximumSupportedProtocolVersion == tls_protocol_version_TLSv13);
    configuration.TLSMinimumSupportedProtocolVersion = tls_protocol_version_TLSv12;
    CHECK(configuration.TLSMinimumSupportedProtocolVersion == tls_protocol_version_TLSv12 && configuration.TLSMinimumSupportedProtocol == kTLSProtocol12);
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    NSURLSessionTask *task = [[NSURLSession sessionWithConfiguration:configuration] dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *r, NSError *error) {
      dispatch_semaphore_signal(done);
    }];
    CHECK(task.countOfBytesClientExpectsToSend == NSURLSessionTransferSizeUnknown && task.earliestBeginDate == nil);
    CHECK(task.progress.totalUnitCount == 100 && task.progress.completedUnitCount == 0);
    [task resume];
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC)) == 0);

    NSDictionary *properties = @{NSHTTPCookieName: @"a", NSHTTPCookieValue: @"b", NSHTTPCookieDomain: @"c.d", NSHTTPCookiePath: @"/", NSHTTPCookieSameSitePolicy: NSHTTPCookieSameSiteLax};
    CHECK([[NSHTTPCookie cookieWithProperties:properties].sameSitePolicy isEqual:NSHTTPCookieSameSiteLax]);
    NSInputStream *input;
    NSOutputStream *output;
    [NSStream getBoundStreamsWithBufferSize:16 inputStream:&input outputStream:&output];
    [input open];
    [output open];
    uint8_t bytes[8];
    CHECK([output write:(const uint8_t *) "abc" maxLength:3] == 3 && [input read:bytes maxLength:8] == 3 && memcmp(bytes, "abc", 3) == 0);
    [output close];
    [input close];
  }
  return 0;
}

API int foundation_single_methods() {
  @autoreleasepool {
    NSError *error = nil;
    NSString *pattern = @"(?<year>\\d+)-(?:0)?(?<month>\\d+)?(x)?(?<=[5(])";
    NSRegularExpression *expression = [NSRegularExpression regularExpressionWithPattern:pattern options:0 error:&error];
    NSTextCheckingResult *match = [expression firstMatchInString:@"in 2024-05" options:0 range:NSMakeRange(0, 10)];
    CHECK([expression.pattern isEqual:pattern] && expression.numberOfCaptureGroups == 3);
    CHECK(NSEqualRanges([match rangeWithName:@"year"], NSMakeRange(3, 4)) && NSEqualRanges([match rangeWithName:@"month"], NSMakeRange(9, 1)));
    CHECK([match rangeWithName:@"day"].location == NSNotFound);
    NSString *turned = [expression stringByReplacingMatchesInString:@"in 2024-05" options:0 range:NSMakeRange(0, 10) withTemplate:@"$2/$1"];
    CHECK([turned isEqual:@"in 5/2024"]);
    expression = [NSRegularExpression regularExpressionWithPattern:@"(?<c>.)\\k<c>" options:0 error:&error];
    CHECK(NSEqualRanges([expression rangeOfFirstMatchInString:@"abccd" options:0 range:NSMakeRange(0, 5)], NSMakeRange(2, 2)));

    NSUUID *low = [[NSUUID alloc] initWithUUIDString:@"00000000-0000-0000-0000-000000000001"], *high = [[NSUUID alloc] initWithUUIDString:@"F0000000-0000-0000-0000-000000000000"];
    if (@available(iOS 17, macOS 14, *)) {
      CHECK([low compare:high] == NSOrderedAscending && [high compare:low] == NSOrderedDescending && [low compare:low] == NSOrderedSame);
      CHECK([NSUndoManager instancesRespondToSelector:@selector(undoCount)]);
    }
    NSError *inner = [NSError errorWithDomain:@"inner" code:1 userInfo:nil];
    CHECK(inner.underlyingErrors.count == 0 && [NSError errorWithDomain:@"outer" code:2 userInfo:@{NSUnderlyingErrorKey: inner}].underlyingErrors.firstObject == inner);
    NSNumberFormatter *number = [NSNumberFormatter new];
    number.locale = [NSLocale localeWithLocaleIdentifier:@"en_US"];
    number.numberStyle = NSNumberFormatterDecimalStyle;
    if (@available(iOS 18, macOS 15, *)) {
      number.minimumGroupingDigits = 2;
      CHECK([[number stringFromNumber:@1234] isEqual:@"1234"] && [[number stringFromNumber:@12345] isEqual:@"12,345"]);
    }
    NSOrthography *orthography = [NSOrthography defaultOrthographyForLanguage:@"de"];
    CHECK([orthography.dominantScript isEqual:@"Latn"] && [orthography.dominantLanguage isEqual:@"de"]);
    NSExpression *condition = [NSExpression expressionForConditional:[NSPredicate predicateWithFormat:@"SELF > 1"]
                                                      trueExpression:[NSExpression expressionForConstantValue:@"big"]
                                                     falseExpression:[NSExpression expressionForConstantValue:@"small"]];
    CHECK([[condition expressionValueWithObject:@5 context:nil] isEqual:@"big"] && [[condition expressionValueWithObject:@0 context:nil] isEqual:@"small"]);
    __block int freed = 0;
    char *text = strdup("bytes");
    NSString *string = [[NSString alloc] initWithBytesNoCopy:text length:5 encoding:NSUTF8StringEncoding deallocator:^(void *bytes, NSUInteger length) {
      freed = bytes == text && length == 5;
      free(bytes);
    }];
    CHECK([string isEqual:@"bytes"]);
    string = nil;
    CHECK(freed == 1);
#if TARGET_OS_IPHONE
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [NSProcessInfo.processInfo performExpiringActivityWithReason:@"test" usingBlock:^(BOOL expired) {
      if (!expired) {
        dispatch_semaphore_signal(done);
      }
    }];
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
#endif

    NSFileManager *manager = NSFileManager.defaultManager;
    NSURL *outer = [NSURL fileURLWithPath:NSTemporaryDirectory()], *own = [outer URLByAppendingPathComponent:@"unidbg_relationship"];
    CHECK([manager createDirectoryAtURL:own withIntermediateDirectories:YES attributes:nil error:&error]);
    NSURLRelationship relationship;
    CHECK([manager getRelationship:&relationship ofDirectoryAtURL:outer toItemAtURL:own error:&error] && relationship == NSURLRelationshipContains);
    CHECK([manager getRelationship:&relationship ofDirectoryAtURL:own toItemAtURL:own error:&error] && relationship == NSURLRelationshipSame);
    CHECK([manager getRelationship:&relationship ofDirectoryAtURL:own toItemAtURL:outer error:&error] && relationship == NSURLRelationshipOther);
    NSURL *file = [own URLByAppendingPathComponent:@"file"];
    CHECK([[NSData data] writeToURL:file options:0 error:&error]);
    CHECK([manager getRelationship:&relationship ofDirectoryAtURL:own toItemAtURL:file error:&error] && relationship == NSURLRelationshipContains);
    CHECK([manager getRelationship:&relationship ofDirectoryAtURL:file toItemAtURL:file error:&error] && relationship == NSURLRelationshipOther);
    [manager removeItemAtURL:own error:NULL];
    // A new URL, since one keeps the values that it has read
    own = [NSURL fileURLWithPath:own.path isDirectory:YES];
    CHECK(![manager getRelationship:&relationship ofDirectoryAtURL:own toItemAtURL:outer error:&error] && error.code == NSFileReadNoSuchFileError);

    if (@available(iOS 15, macOS 12, *)) {
      NSAttributedString *format = [[NSAttributedString alloc] initWithString:@"a %@ b %d%%" attributes:@{@"k": @"v"}];
      NSAttributedString *argument = [[NSAttributedString alloc] initWithString:@"X" attributes:@{@"z": @"y"}];
      NSAttributedString *result = [[NSAttributedString alloc] initWithFormat:format options:0 locale:nil, argument, 7];
      CHECK([result.string isEqual:@"a X b 7%"] && [[result attributesAtIndex:2 effectiveRange:NULL] isEqual:(@{@"k": @"v", @"z": @"y"})]);
      CHECK([[result attributesAtIndex:6 effectiveRange:NULL] isEqual:@{@"k": @"v"}]);
    }
  }
  return 0;
}

static NSError *cocoa(NSInteger code, NSDictionary *information) {
  return [NSError errorWithDomain:NSCocoaErrorDomain code:code userInfo:information];
}

/** Needs iOS 11 and the English texts. */
API int foundation_errors() {
  @autoreleasepool {
    NSError *missing = cocoa(NSFileReadNoSuchFileError, @{NSFilePathErrorKey: @"/a/b.txt"});
    CHECK([missing.localizedDescription isEqual:@"The file “b.txt” couldn’t be opened because there is no such file."]);
    CHECK([missing.localizedFailureReason isEqual:@"The file doesn’t exist."]);
    CHECK([cocoa(NSCoderReadCorruptError, nil).localizedDescription isEqual:@"The data couldn’t be read because it isn’t in the correct format."]);
    CHECK([cocoa(NSCoderValueNotFoundError, nil).localizedFailureReason isEqual:@"The data is missing."]);
    CHECK([missing.description isEqual:@"Error Domain=NSCocoaErrorDomain Code=260 \"The file “b.txt” couldn’t be opened because there is no such file.\" UserInfo={NSFilePath=/a/b.txt}"]);
    CHECK([[NSError errorWithDomain:@"own" code:5 userInfo:nil].description isEqual:@"Error Domain=own Code=5 \"(null)\""]);
    CHECK([[NSError errorWithDomain:NSPOSIXErrorDomain code:2 userInfo:nil].localizedDescription isEqual:@"The operation couldn’t be completed. No such file or directory"]);

    CHECK([cocoa(NSFileReadNoSuchFileError, @{NSLocalizedFailureErrorKey: @"Failed."}).localizedDescription isEqual:@"Failed. The file doesn’t exist."]);
    CHECK([cocoa(NSFileReadNoSuchFileError, @{NSLocalizedFailureErrorKey: @"Failed.", NSLocalizedDescriptionKey: @"Text"}).localizedDescription isEqual:@"Text"]);
    CHECK([[NSError errorWithDomain:@"own" code:5 userInfo:@{NSLocalizedFailureErrorKey: @"Failed."}].localizedDescription isEqual:@"Failed."]);

    NSMutableDictionary *values = [@{NSLocalizedDescriptionKey: @"Description", NSLocalizedFailureErrorKey: @"Failure.", NSLocalizedFailureReasonErrorKey: @"Reason.", NSHelpAnchorErrorKey: @"anchor",
                                     NSLocalizedRecoveryOptionsErrorKey: @[@"Yes", @"No"], NSLocalizedRecoverySuggestionErrorKey: @"Suggestion"} mutableCopy];
    [NSError setUserInfoValueProviderForDomain:@"unidbg.errors" provider:^id(NSError *error, NSErrorUserInfoKey key) {
      return error.code == 1 ? values[key] : nil;
    }];
    CHECK([NSError userInfoValueProviderForDomain:@"unidbg.errors"] != nil);
    NSError *provided = [NSError errorWithDomain:@"unidbg.errors" code:1 userInfo:nil];
    CHECK([provided.localizedDescription isEqual:@"Description"] && [provided.localizedFailureReason isEqual:@"Reason."] && [provided.helpAnchor isEqual:@"anchor"]);
    CHECK([provided.localizedRecoveryOptions isEqual:(@[@"Yes", @"No"])] && [provided.localizedRecoverySuggestion isEqual:@"Suggestion"] && provided.userInfo.count == 0);
    CHECK([[NSError errorWithDomain:@"unidbg.errors" code:1 userInfo:@{NSLocalizedFailureErrorKey: @"Own."}].localizedDescription isEqual:@"Own. Reason."]);
    [values removeObjectForKey:NSLocalizedDescriptionKey];
    CHECK([provided.localizedDescription isEqual:@"Failure. Reason."]);
    CHECK([[NSError errorWithDomain:@"unidbg.errors" code:2 userInfo:nil].localizedDescription isEqual:@"The operation couldn’t be completed. (unidbg.errors error 2.)"]);
    [NSError setUserInfoValueProviderForDomain:@"unidbg.errors" provider:nil];
    CHECK([NSError userInfoValueProviderForDomain:@"unidbg.errors"] == nil && [provided.localizedDescription isEqual:@"The operation couldn’t be completed. (unidbg.errors error 1.)"]);

    NSError *error;
    CHECK(![NSData dataWithContentsOfFile:@"/nothing/x" options:0 error:&error] && error.code == NSFileReadNoSuchFileError);
    CHECK([error.localizedDescription isEqual:@"The file “x” couldn’t be opened because there is no such file."]);
  }
  return 0;
}

/** Those of a program for iOS 13 that runs there. */
API int foundation_descriptions() {
  @autoreleasepool {
    uint8_t bytes[40];
    for (int i = 0; i < sizeof(bytes); i++) {
      bytes[i] = i * 3;
    }
    CHECK([[NSData data].description isEqual:@"{length = 0, bytes = 0x}"]);
    CHECK([[NSData dataWithBytes:bytes length:5].description isEqual:@"{length = 5, bytes = 0x000306090c}"]);
    CHECK([[NSData dataWithBytes:bytes length:24].description isEqual:@"{length = 24, bytes = 0x000306090c0f1215181b1e2124272a2d303336393c3f4245}"]);
    CHECK([[NSData dataWithBytes:bytes length:25].description isEqual:@"{length = 25, bytes = 0x00030609 0c0f1215 181b1e21 24272a2d ... 3336393c 3f424548 }"]);
    NSData *long_one = [NSMutableData dataWithBytes:bytes length:40];
    CHECK([long_one.description isEqual:@"{length = 40, bytes = 0x00030609 0c0f1215 181b1e21 24272a2d ... 60636669 6c6f7275 }"]);
    CHECK([[NSData dataWithBytes:bytes length:5].debugDescription isEqual:@"<00030609 0c>"]);
    CHECK([[NSString stringWithFormat:@"%@", @[[NSData dataWithBytes:bytes length:2]]] isEqual:@"(\n    {length = 2, bytes = 0x0003}\n)"]);
    NSString *identifier = @"E621E1F8-C36C-495A-93FC-0C247A3E6E5F";
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:identifier];
    CHECK([uuid.description isEqual:identifier] && [uuid.debugDescription hasPrefix:@"<__NSConcreteUUID 0x"] && [uuid.debugDescription hasSuffix:identifier]);
  }
  return 0;
}

@interface OfThisLibrary : NSObject
@end
@implementation OfThisLibrary
@end

/** The bundle of a library that is in none is its folder. */
API int foundation_bundles() {
  @autoreleasepool {
    NSString *path = @(class_getImageName(OfThisLibrary.class)), *folder = path.stringByDeletingLastPathComponent;
    NSBundle *bundle = [NSBundle bundleForClass:OfThisLibrary.class];
    CHECK([bundle.bundlePath isEqual:folder] && bundle.loaded && bundle != NSBundle.mainBundle);
    CHECK(!bundle.bundleIdentifier && !bundle.executablePath && bundle.infoDictionary.count == 0);
    CHECK([NSBundle bundleForClass:OfThisLibrary.class] == bundle && [NSBundle bundleWithPath:folder] == bundle);
    CHECK([[bundle pathForResource:path.lastPathComponent ofType:nil] isEqual:path] && ![bundle pathForResource:@"none" ofType:@"txt"]);
    CHECK([[bundle localizedStringForKey:@"key" value:@"value" table:nil] isEqual:@"value"]);
    CHECK([[NSBundle bundleForClass:NSString.class].bundleIdentifier isEqual:@"com.apple.Foundation"]);
    Class made = objc_allocateClassPair(NSObject.class, "MadeAtRunTime", 0);
    objc_registerClassPair(made);
    CHECK([NSBundle bundleForClass:made] == NSBundle.mainBundle);

    // A program can read the library that it runs, as on a device
    NSData *data = [NSData dataWithContentsOfFile:path];
    CHECK(data.length > sizeof(struct mach_header_64) && ((const struct mach_header_64 *) data.bytes)->magic == MH_MAGIC_64);
    CHECK([[NSFileManager.defaultManager contentsOfDirectoryAtPath:folder error:NULL] containsObject:path.lastPathComponent]);
  }
  return 0;
}
