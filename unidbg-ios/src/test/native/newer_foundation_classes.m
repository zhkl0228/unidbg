#import <Foundation/Foundation.h>
#import "io_test.h"

// Classes that Foundation got after iOS 7. They run the same on a Mac.

static BOOL near(double value, double expected) {
  return fabs(value - expected) < 1e-6 * fmax(1, fabs(expected));
}

/** The systems do not agree about narrow spaces, spaces that do not break a line and dashes. */
static NSString *plain(NSString *text) {
  NSArray *spaces = @[@"\u202f", @"\u00a0", @"\u2009"];
  for (NSString *space in spaces) {
    text = [text stringByReplacingOccurrencesOfString:space withString:@" "];
  }
  return [text stringByReplacingOccurrencesOfString:@"\u2013" withString:@"-"];
}
#define TEXT(text, expected) \
  { \
    NSString *value = plain(text); \
    printf("%s\n", value.UTF8String); \
    CHECK([value isEqualToString:expected]); \
  }

static NSLocale *english() {
  return [NSLocale localeWithLocaleIdentifier:@"en_US"];
}

static NSMeasurement *measured(double value, NSUnit *unit) {
  return [[NSMeasurement alloc] initWithDoubleValue:value unit:unit];
}

static id archived(id object, Class class) {
  NSData *data = [NSKeyedArchiver archivedDataWithRootObject:object requiringSecureCoding:YES error:NULL];
  return [NSKeyedUnarchiver unarchivedObjectOfClass:class fromData:data error:NULL];
}

API int foundation_units() {
  @autoreleasepool {
    CHECK(near([measured(5, NSUnitLength.kilometers) measurementByConvertingToUnit:NSUnitLength.miles].doubleValue, 3.10685596));
    CHECK(near([measured(212, NSUnitTemperature.fahrenheit) measurementByConvertingToUnit:NSUnitTemperature.celsius].doubleValue, 100));
    CHECK(near([measured(25, NSUnitFuelEfficiency.milesPerGallon) measurementByConvertingToUnit:NSUnitFuelEfficiency.litersPer100Kilometers].doubleValue, 9.40860));
    CHECK(near([measured(1, NSUnitInformationStorage.gibibytes) measurementByConvertingToUnit:NSUnitInformationStorage.bytes].doubleValue, 1073741824));
    CHECK(near([measured(1, NSUnitDuration.hours) measurementByConvertingToUnit:NSUnitDuration.seconds].doubleValue, 3600));
    NSMeasurement *sum = [measured(1, NSUnitLength.kilometers) measurementByAddingMeasurement:measured(500, NSUnitLength.meters)];
    CHECK(near(sum.doubleValue, 1500));
    CHECK([sum.unit isEqual:NSUnitLength.meters]);
    NSMeasurement *less = [measured(3, NSUnitMass.kilograms) measurementBySubtractingMeasurement:measured(1, NSUnitMass.kilograms)];
    CHECK(near(less.doubleValue, 2) && [less.unit.symbol isEqualToString:@"kg"]);
    CHECK([measured(1, NSUnitLength.meters) canBeConvertedToUnit:NSUnitLength.inches]);
    CHECK(![measured(1, NSUnitLength.meters) canBeConvertedToUnit:NSUnitMass.grams]);
    BOOL thrown = NO;
    @try {
      [measured(1, NSUnitLength.meters) measurementByConvertingToUnit:NSUnitMass.grams];
    } @catch (NSException *e) {
      thrown = [e.name isEqualToString:NSInvalidArgumentException];
    }
    CHECK(thrown);

    CHECK(NSUnitLength.meters == NSUnitLength.baseUnit);
    CHECK([NSUnitSpeed.baseUnit.symbol isEqualToString:@"m/s"]);
    NSUnitLength *smoot = [[NSUnitLength alloc] initWithSymbol:@"smoot" converter:[[NSUnitConverterLinear alloc] initWithCoefficient:1.7018]];
    CHECK(near([measured(364.4, smoot) measurementByConvertingToUnit:NSUnitLength.meters].doubleValue, 620.13592));
    NSUnitConverterLinear *converter = [[NSUnitConverterLinear alloc] initWithCoefficient:2 constant:3];
    CHECK([converter baseUnitValueFromValue:4] == 11);
    CHECK([converter valueFromBaseUnitValue:11] == 4);

    NSMeasurement *kept = archived(measured(2.5, NSUnitVolume.liters), NSMeasurement.class);
    CHECK(kept.doubleValue == 2.5 && [kept.unit isEqual:NSUnitVolume.liters]);
    CHECK([archived(smoot, NSUnitLength.class) isEqual:smoot]);
    return 0;
  }
}

API int foundation_measurement_formats() {
  @autoreleasepool {
    NSMeasurementFormatter *formatter = [NSMeasurementFormatter new];
    formatter.locale = english();
    formatter.unitOptions = NSMeasurementFormatterUnitOptionsProvidedUnit;
    TEXT([formatter stringFromMeasurement:measured(5, NSUnitLength.kilometers)], @"5 km");
    formatter.unitStyle = NSFormattingUnitStyleLong;
    TEXT([formatter stringFromMeasurement:measured(5, NSUnitLength.kilometers)], @"5 kilometers");
    TEXT([formatter stringFromMeasurement:measured(1, NSUnitLength.meters)], @"1 meter");
    TEXT([formatter stringFromMeasurement:measured(20.5, NSUnitTemperature.celsius)], @"20.5 degrees Celsius");
    TEXT([formatter stringFromUnit:NSUnitMass.grams], @"grams");
    formatter.unitStyle = NSFormattingUnitStyleMedium;
    formatter.unitOptions = 0;
    TEXT([formatter stringFromMeasurement:measured(100, NSUnitTemperature.celsius)], @"212\u00b0F");
    formatter.unitOptions = NSMeasurementFormatterUnitOptionsNaturalScale;
    formatter.locale = [NSLocale localeWithLocaleIdentifier:@"zh_CN"];
    TEXT([formatter stringFromMeasurement:measured(1500, NSUnitLength.meters)], @"1.5\u516c\u91cc");

    NSMassFormatter *mass = [NSMassFormatter new];
    mass.numberFormatter.locale = english();
    TEXT([mass stringFromValue:3 unit:NSMassFormatterUnitKilogram], @"3 kg");
    TEXT([mass stringFromKilograms:1], @"2.205 lb");
    NSMassFormatterUnit used;
    TEXT([mass unitStringFromKilograms:0.01 usedUnit:&used], @"oz");
    CHECK(used == NSMassFormatterUnitOunce);
    NSLengthFormatter *length = [NSLengthFormatter new];
    length.unitStyle = NSFormattingUnitStyleLong;
    length.numberFormatter.locale = english();
    TEXT([length stringFromValue:2 unit:NSLengthFormatterUnitMile], @"2 miles");
    TEXT([length stringFromMeters:1609.344 * 3], @"3 miles");
    length.forPersonHeightUse = YES;
    TEXT([length stringFromMeters:1.83], @"6 feet, 0.047 inches");
    NSEnergyFormatter *energy = [NSEnergyFormatter new];
    energy.numberFormatter.locale = english();
    TEXT([energy stringFromJoules:4184], @"1,000 cal");
    TEXT([energy stringFromValue:2 unit:NSEnergyFormatterUnitKilojoule], @"2 kJ");
    return 0;
  }
}

API int foundation_lists_and_durations() {
  @autoreleasepool {
    NSListFormatter *list = [NSListFormatter new];
    list.locale = english();
    TEXT([list stringFromItems:@[@"a"]], @"a");
    TEXT(([list stringFromItems:@[@"a", @"b"]]), @"a and b");
    TEXT(([list stringFromItems:@[@"a", @"b", @"c", @4]]), @"a, b, c, and 4");
    list.itemFormatter = [NSNumberFormatter new];
    ((NSNumberFormatter *) list.itemFormatter).minimumFractionDigits = 2;
    ((NSNumberFormatter *) list.itemFormatter).locale = english();
    TEXT(([list stringFromItems:@[@1, @2.5]]), @"1.00 and 2.50");

    NSDateComponentsFormatter *duration = [NSDateComponentsFormatter new];
    duration.calendar = [NSCalendar calendarWithIdentifier:NSCalendarIdentifierGregorian];
    duration.calendar.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
    duration.calendar.locale = english();
    TEXT([duration stringFromTimeInterval:3725], @"1:02:05");
    TEXT([duration stringFromTimeInterval:65], @"1:05");
    duration.zeroFormattingBehavior = NSDateComponentsFormatterZeroFormattingBehaviorPad;
    duration.allowedUnits = NSCalendarUnitHour | NSCalendarUnitMinute | NSCalendarUnitSecond;
    TEXT([duration stringFromTimeInterval:65], @"00:01:05");
    duration.zeroFormattingBehavior = NSDateComponentsFormatterZeroFormattingBehaviorDefault;
    duration.unitsStyle = NSDateComponentsFormatterUnitsStyleAbbreviated;
    TEXT([duration stringFromTimeInterval:3725], @"1h 2m 5s");
    duration.unitsStyle = NSDateComponentsFormatterUnitsStyleShort;
    TEXT([duration stringFromTimeInterval:3725], @"1 hr, 2 min, 5 sec");
    duration.unitsStyle = NSDateComponentsFormatterUnitsStyleFull;
    TEXT([duration stringFromTimeInterval:3725], @"1 hour, 2 minutes, 5 seconds");
    duration.maximumUnitCount = 1;
    TEXT([duration stringFromTimeInterval:3725], @"1 hour");
    duration.maximumUnitCount = 0;
    duration.unitsStyle = NSDateComponentsFormatterUnitsStyleSpellOut;
    TEXT([duration stringFromTimeInterval:62], @"one minute, two seconds");
    NSDateComponents *components = [NSDateComponents new];
    components.day = 2;
    components.hour = 3;
    duration.unitsStyle = NSDateComponentsFormatterUnitsStyleFull;
    duration.allowedUnits = NSCalendarUnitDay | NSCalendarUnitHour;
    TEXT([duration stringFromDateComponents:components], @"2 days, 3 hours");
    duration.includesTimeRemainingPhrase = YES;
    TEXT([duration stringFromDateComponents:components], @"2 days, 3 hours remaining");

    NSRelativeDateTimeFormatter *relative = [NSRelativeDateTimeFormatter new];
    relative.locale = english();
    TEXT([relative localizedStringFromTimeInterval:-7200], @"2 hours ago");
    TEXT([relative localizedStringFromTimeInterval:60], @"in 1 minute");
    relative.dateTimeStyle = NSRelativeDateTimeFormatterStyleNamed;
    components = [NSDateComponents new];
    components.day = -1;
    TEXT([relative localizedStringFromDateComponents:components], @"yesterday");
    relative.formattingContext = NSFormattingContextBeginningOfSentence;
    components.day = 1;
    TEXT([relative localizedStringFromDateComponents:components], @"Tomorrow");
    components.day = 3;
    relative.unitsStyle = NSRelativeDateTimeFormatterUnitsStyleSpellOut;
    TEXT([relative localizedStringFromDateComponents:components], @"In three days");

    NSDateIntervalFormatter *interval = [NSDateIntervalFormatter new];
    interval.locale = english();
    interval.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
    interval.dateStyle = NSDateIntervalFormatterMediumStyle;
    interval.timeStyle = NSDateIntervalFormatterNoStyle;
    NSDate *from = [NSDate dateWithTimeIntervalSince1970:1700000000];
    TEXT([interval stringFromDate:from toDate:[from dateByAddingTimeInterval:3 * 86400]], @"Nov 14 - 17, 2023");
    TEXT([interval stringFromDate:from toDate:from], @"Nov 14, 2023");
    interval.dateTemplate = @"MMMdHm";
    TEXT([interval stringFromDate:from toDate:[from dateByAddingTimeInterval:3600]], @"Nov 14, 22:13 - 23:13");
    return 0;
  }
}

API int foundation_person_names() {
  @autoreleasepool {
    NSPersonNameComponents *name = [NSPersonNameComponents new];
    name.namePrefix = @"Dr.";
    name.givenName = @"Johnathan";
    name.middleName = @"Maple";
    name.familyName = @"Appleseed";
    name.nameSuffix = @"Esq.";
    name.nickname = @"Johnny";
    NSPersonNameComponentsFormatter *formatter = [NSPersonNameComponentsFormatter new];
    formatter.locale = english();
    TEXT([formatter stringFromPersonNameComponents:name], @"Johnathan Appleseed");
    formatter.style = NSPersonNameComponentsFormatterStyleLong;
    TEXT([formatter stringFromPersonNameComponents:name], @"Dr. Johnathan Maple Appleseed Esq.");
    formatter.style = NSPersonNameComponentsFormatterStyleAbbreviated;
    TEXT([formatter stringFromPersonNameComponents:name], @"JA");
    NSPersonNameComponents *parsed = [formatter personNameComponentsFromString:@"Dr. Johnathan Appleseed Jr."];
    CHECK([parsed.namePrefix isEqualToString:@"Dr."] && [parsed.givenName isEqualToString:@"Johnathan"]);
    CHECK([parsed.familyName isEqualToString:@"Appleseed"] && [parsed.nameSuffix isEqualToString:@"Jr."] && !parsed.middleName);

    NSPersonNameComponents *chinese = [NSPersonNameComponents new];
    chinese.familyName = @"\u738b";
    chinese.givenName = @"\u5c0f\u660e";
    formatter.style = NSPersonNameComponentsFormatterStyleDefault;
    TEXT([formatter stringFromPersonNameComponents:chinese], @"\u738b\u5c0f\u660e");
    CHECK([archived(name, NSPersonNameComponents.class) isEqual:name]);
    CHECK([[name copy] isEqual:name] && ![name isEqual:chinese]);
    return 0;
  }
}

/** Lets the main thread work meanwhile, since it is there that a newer system asks an item provider for its data. */
static BOOL signaled(dispatch_semaphore_t done) {
  NSDate *end = [NSDate dateWithTimeIntervalSinceNow:20];
  while (dispatch_semaphore_wait(done, DISPATCH_TIME_NOW)) {
    if (end.timeIntervalSinceNow < 0) {
      return NO;
    }
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
  }
  return YES;
}

API int foundation_item_providers() {
  @autoreleasepool {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    NSItemProvider *provider = [NSItemProvider new];
    provider.suggestedName = @"name";
    [provider registerDataRepresentationForTypeIdentifier:@"public.json" visibility:NSItemProviderRepresentationVisibilityAll
                                              loadHandler:^NSProgress *(void (^completion)(NSData *, NSError *)) {
      completion([@"{}" dataUsingEncoding:NSUTF8StringEncoding], nil);
      return nil;
    }];
    [provider registerObject:@"some text" visibility:NSItemProviderRepresentationVisibilityAll];
    CHECK(([provider.registeredTypeIdentifiers isEqualToArray:@[@"public.json", @"public.utf8-plain-text"]]));
    CHECK([provider hasItemConformingToTypeIdentifier:@"public.text"]);
    CHECK(![provider hasItemConformingToTypeIdentifier:@"public.image"]);
    CHECK([provider canLoadObjectOfClass:NSString.class] && ![provider canLoadObjectOfClass:NSURL.class]);

    __block NSString *text = nil, *file = nil;
    __block NSError *failure = nil;
    [provider loadDataRepresentationForTypeIdentifier:@"public.json" completionHandler:^(NSData *data, NSError *error) {
      text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
      dispatch_semaphore_signal(done);
    }];
    CHECK(signaled(done) && [text isEqualToString:@"{}"]);
    [provider loadObjectOfClass:NSString.class completionHandler:^(id object, NSError *error) {
      text = object;
      dispatch_semaphore_signal(done);
    }];
    CHECK(signaled(done) && [text isEqualToString:@"some text"]);
    [provider loadFileRepresentationForTypeIdentifier:@"public.json" completionHandler:^(NSURL *url, NSError *error) {
      file = url.path;
      text = [NSString stringWithContentsOfURL:url encoding:NSUTF8StringEncoding error:NULL];
      dispatch_semaphore_signal(done);
    }];
    CHECK(signaled(done) && [text isEqualToString:@"{}"] && [file.lastPathComponent isEqualToString:@"name.json"]);
    [provider loadDataRepresentationForTypeIdentifier:@"public.image" completionHandler:^(NSData *data, NSError *error) {
      failure = error;
      dispatch_semaphore_signal(done);
    }];
    CHECK(signaled(done) && [failure.domain isEqualToString:NSItemProviderErrorDomain] && failure.code == NSItemProviderItemUnavailableError);

    NSItemProvider *item = [[NSItemProvider alloc] initWithItem:@{ @"key": @1 } typeIdentifier:@"public.property-list"];
    __block NSDictionary *loaded = nil;
    [item loadItemForTypeIdentifier:@"public.property-list" options:nil completionHandler:^(NSDictionary *value, NSError *error) {
      loaded = value;
      dispatch_semaphore_signal(done);
    }];
    CHECK(signaled(done) && [loaded isEqual:@{ @"key": @1 }]);
    NSItemProvider *address = [[NSItemProvider alloc] initWithObject:[NSURL URLWithString:@"https://example.com/a"]];
    CHECK([address.registeredTypeIdentifiers isEqualToArray:@[@"public.url"]]);
    __block NSURL *url = nil;
    [address loadObjectOfClass:NSURL.class completionHandler:^(id object, NSError *error) {
      url = object;
      dispatch_semaphore_signal(done);
    }];
    CHECK(signaled(done) && [url.absoluteString isEqualToString:@"https://example.com/a"]);
    return 0;
  }
}

API int foundation_activities() {
  @autoreleasepool {
    NSUserActivity *activity = [[NSUserActivity alloc] initWithActivityType:@"com.unidbg.reading"];
    activity.title = @"Reading";
    activity.userInfo = @{ @"page": @1 };
    [activity addUserInfoEntriesFromDictionary:@{ @"book": @"a" }];
    CHECK(([activity.userInfo isEqual:@{ @"page": @1, @"book": @"a" }]) && [activity.activityType isEqualToString:@"com.unidbg.reading"]);
    CHECK(activity.eligibleForHandoff && !activity.eligibleForSearch && !activity.eligibleForPublicIndexing);
    activity.webpageURL = [NSURL URLWithString:@"https://example.com/"];
    BOOL thrown = NO;
    @try {
      activity.webpageURL = [NSURL URLWithString:@"file:///a"];
    } @catch (NSException *e) {
      thrown = [e.name isEqualToString:NSInvalidArgumentException];
    }
    CHECK(thrown && [activity.webpageURL.host isEqualToString:@"example.com"]);

    NSExtensionItem *item = [NSExtensionItem new];
    item.attributedTitle = [[NSAttributedString alloc] initWithString:@"title"];
    item.attachments = @[[[NSItemProvider alloc] initWithObject:@"a"]];
    CHECK([item.attributedTitle.string isEqualToString:@"title"] && item.attachments.count == 1);
    CHECK([item.userInfo[NSExtensionItemAttachmentsKey] count] == 1);

    // Several files at once
    NSURL *directory = [[NSURL fileURLWithPath:NSTemporaryDirectory()] URLByAppendingPathComponent:@"unidbg_intents"];
    [NSFileManager.defaultManager createDirectoryAtURL:directory withIntermediateDirectories:YES attributes:nil error:NULL];
    NSURL *first = [directory URLByAppendingPathComponent:@"first"], *second = [directory URLByAppendingPathComponent:@"second"];
    CHECK([@"text" writeToURL:first atomically:YES encoding:NSUTF8StringEncoding error:NULL]);
    NSFileAccessIntent *reading = [NSFileAccessIntent readingIntentWithURL:first options:0];
    NSFileAccessIntent *writing = [NSFileAccessIntent writingIntentWithURL:second options:NSFileCoordinatorWritingForReplacing];
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSError *failed = nil;
    [[NSFileCoordinator new] coordinateAccessWithIntents:@[reading, writing] queue:[NSOperationQueue new] byAccessor:^(NSError *error) {
      failed = error;
      [[NSData dataWithContentsOfURL:reading.URL] writeToURL:writing.URL atomically:NO];
      dispatch_semaphore_signal(done);
    }];
    CHECK(signaled(done) && !failed);
    CHECK([[NSString stringWithContentsOfURL:second encoding:NSUTF8StringEncoding error:NULL] isEqualToString:@"text"]);
    [NSFileManager.defaultManager removeItemAtURL:directory error:NULL];

    NSValueTransformer *transformer = [NSValueTransformer valueTransformerForName:NSSecureUnarchiveFromDataTransformerName];
    NSData *data = [NSKeyedArchiver archivedDataWithRootObject:@[@1, @"b"] requiringSecureCoding:YES error:NULL];
    CHECK(([[transformer transformedValue:data] isEqual:@[@1, @"b"]]));
    CHECK([[transformer reverseTransformedValue:@[@1]] isKindOfClass:NSData.class]);

    // They can be archived in the secure way since iOS 9
    NSMutableAttributedString *text = [[NSMutableAttributedString alloc] initWithString:@"plain" attributes:@{ @"a": @1 }];
    [text appendAttributedString:[[NSAttributedString alloc] initWithString:@"linked" attributes:@{ @"link": [NSURL URLWithString:@"https://a.b/"] }]];
    CHECK([archived(text, NSAttributedString.class) isEqual:text]);
    CHECK([archived([[NSAttributedString alloc] initWithString:@"x"], NSAttributedString.class) length] == 1);
    return 0;
  }
}

/** A server for five requests: /moved sends to /text. */
static int serve() {
  int server = new_listener();
  [NSThread detachNewThreadWithBlock:^{
    for (int i = 0; i < 5; i++) {
      int client = accept(server, NULL, NULL);
      char request[4096] = {};
      read(client, request, sizeof(request) - 1);
      const char *response = strncmp(request, "GET /moved ", 11) == 0
          ? "HTTP/1.1 302 Found\r\nLocation: /text\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
          : "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
      write(client, response, strlen(response));
      close(client);
    }
    close(server);
  }];
  return ntohs(listener_address.sin_port);
}

@interface MetricsDelegate : NSObject <NSURLSessionDataDelegate, NSURLSessionDownloadDelegate>
@property NSMutableArray<NSString *> *events;
@property NSURLSessionTaskMetrics *metrics;
@property dispatch_semaphore_t done;
@end

@implementation MetricsDelegate
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didFinishCollectingMetrics:(NSURLSessionTaskMetrics *)metrics {
  [self.events addObject:@"metrics"];
  self.metrics = metrics;
  if ([task.originalRequest.URL.path isEqualToString:@"/handler"]) {
    dispatch_semaphore_signal(self.done);
  }
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
  [self.events addObject:@"data"];
}
- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)task didFinishDownloadingToURL:(NSURL *)location {
  [self.events addObject:@"downloaded"];
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
  [self.events addObject:error ? @"failed" : @"complete"];
  dispatch_semaphore_signal(self.done);
}
/** Waits for the task and gives what the delegate heard. */
- (NSString *)eventsOf:(NSURLSessionTask *)task {
  self.events = [NSMutableArray array];
  self.metrics = nil;
  [task resume];
  return signaled(self.done) ? [self.events componentsJoinedByString:@" "] : @"timeout";
}
@end

API int foundation_task_metrics() {
  @autoreleasepool {
    MetricsDelegate *delegate = [MetricsDelegate new];
    delegate.done = dispatch_semaphore_create(0);
    NSURLSession *session = [NSURLSession sessionWithConfiguration:NSURLSessionConfiguration.ephemeralSessionConfiguration delegate:delegate delegateQueue:nil];
    NSURL *base = [NSURL URLWithString:[NSString stringWithFormat:@"http://127.0.0.1:%d/", serve()]];

    TEXT([delegate eventsOf:[session dataTaskWithURL:[base URLByAppendingPathComponent:@"text"]]], @"data metrics complete");
    CHECK(delegate.metrics.transactionMetrics.count == 1 && delegate.metrics.redirectCount == 0 && delegate.metrics.taskInterval.duration > 0);
    NSURLSessionTaskTransactionMetrics *metrics = delegate.metrics.transactionMetrics[0];
    // Of CFNetwork for a program that is made for iOS 12, of Foundation for a newer one
    CHECK([delegate.metrics isKindOfClass:NSURLSessionTaskMetrics.class] && [metrics isKindOfClass:NSURLSessionTaskTransactionMetrics.class]);
    CHECK([metrics.request.URL.path isEqualToString:@"/text"] && ((NSHTTPURLResponse *) metrics.response).statusCode == 200);
    CHECK([metrics.fetchStartDate compare:metrics.responseStartDate] != NSOrderedDescending);
    CHECK([metrics.responseStartDate compare:metrics.responseEndDate] != NSOrderedDescending);
    CHECK([metrics.networkProtocolName isEqualToString:@"http/1.1"] && metrics.resourceFetchType == NSURLSessionTaskMetricsResourceFetchTypeNetworkLoad);
    CHECK(metrics.countOfResponseBodyBytesReceived == 5 && metrics.countOfResponseBodyBytesAfterDecoding == 5);
    CHECK(metrics.countOfResponseHeaderBytesReceived == 57);
    CHECK([metrics.remoteAddress isEqualToString:@"127.0.0.1"] && [metrics.remotePort isEqual:base.port]);

    TEXT([delegate eventsOf:[session dataTaskWithURL:[base URLByAppendingPathComponent:@"moved"]]], @"data metrics complete");
    CHECK(delegate.metrics.redirectCount == 1);
    CHECK(((NSHTTPURLResponse *) delegate.metrics.transactionMetrics[0].response).statusCode == 302);
    CHECK([delegate.metrics.transactionMetrics.lastObject.request.URL.path isEqualToString:@"/text"]);

    TEXT([delegate eventsOf:[session downloadTaskWithURL:[base URLByAppendingPathComponent:@"text"]]], @"metrics downloaded complete");
    CHECK(delegate.metrics.redirectCount == 0 && delegate.metrics.transactionMetrics.count > 0);

    __block NSData *received = nil;
    dispatch_semaphore_t handled = dispatch_semaphore_create(0);
    NSURLSessionTask *task = [session dataTaskWithURL:[base URLByAppendingPathComponent:@"handler"] completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
      received = data;
      dispatch_semaphore_signal(handled);
    }];
    TEXT([delegate eventsOf:task], @"metrics");
    CHECK(signaled(handled) && received.length == 5 && delegate.metrics.transactionMetrics.count == 1);

    TEXT([delegate eventsOf:[session dataTaskWithURL:[NSURL URLWithString:@"http://127.0.0.1:1/"]]], @"metrics failed");
    CHECK(delegate.metrics.transactionMetrics.count == 1 && !delegate.metrics.transactionMetrics[0].response);
    task = [session dataTaskWithURL:base];
    [task cancel];
    TEXT([delegate eventsOf:task], @"metrics failed");
    CHECK(delegate.metrics.transactionMetrics.count == 0);
    [session invalidateAndCancel];
    return 0;
  }
}
