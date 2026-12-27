#import "../product_version.h"
#import <objc/runtime.h>
#include <crt_externs.h>

// What newer systems added to Foundation, which that of iOS 7.1 does not have.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
#pragma clang diagnostic ignored "-Wunguarded-availability"

const NSNotificationName NSProcessInfoThermalStateDidChangeNotification = @"NSProcessInfoThermalStateDidChangeNotification";
const NSNotificationName NSProcessInfoPowerStateDidChangeNotification = @"NSProcessInfoPowerStateDidChangeNotification";
NSString *const NSURLErrorBackgroundTaskCancelledReasonKey = @"NSURLErrorBackgroundTaskCancelledReasonKey";
NSString *const NSURLErrorNetworkUnavailableReasonKey = @"NSURLErrorNetworkUnavailableReasonKey";
const NSAttributedStringKey NSInflectionRuleAttributeName = @"NSInflect";
const NSAttributedStringKey NSMorphologyAttributeName = @"NSMorphology";
const NSAttributedStringKey NSInlinePresentationIntentAttributeName = @"NSInlinePresentationIntent";
const NSAttributedStringKey NSPresentationIntentAttributeName = @"NSPresentationIntent";
const NSAttributedStringKey NSMarkdownSourcePositionAttributeName = @"NSMarkdownSourcePosition";
const NSAttributedStringKey NSAlternateDescriptionAttributeName = @"NSAlternateDescription";
const NSAttributedStringKey NSImageURLAttributeName = @"NSImageURL";
NSString *const NSExtensionHostDidEnterBackgroundNotification = @"NSExtensionHostDidEnterBackgroundNotification";
NSString *const NSExtensionHostDidBecomeActiveNotification = @"NSExtensionHostDidBecomeActiveNotification";

@implementation NSProcessInfo (Newer)
- (NSOperatingSystemVersion)operatingSystemVersion {
  NSArray *numbers = [[productVersion() stringByAppendingString:@".0.0"] componentsSeparatedByString:@"."];
  return (NSOperatingSystemVersion) { [numbers[0] integerValue], [numbers[1] integerValue], [numbers[2] integerValue] };
}
- (BOOL)isOperatingSystemAtLeastVersion:(NSOperatingSystemVersion)version {
  NSOperatingSystemVersion own = [self operatingSystemVersion];
  if (own.majorVersion != version.majorVersion) {
    return own.majorVersion > version.majorVersion;
  }
  if (own.minorVersion != version.minorVersion) {
    return own.minorVersion > version.minorVersion;
  }
  return own.patchVersion >= version.patchVersion;
}
/** That of iOS 7.1 keeps those from when CoreFoundation was initialized, but a harness gives a program its arguments only when it calls main. */
- (NSArray<NSString *> *)arguments {
  NSMutableArray *strings = [NSMutableArray array];
  for (char **argument = *_NSGetArgv(); *argument; argument++) {
    [strings addObject:@(*argument)];
  }
  return strings;
}
- (NSProcessInfoThermalState)thermalState {
  return NSProcessInfoThermalStateNominal;
}
- (BOOL)isLowPowerModeEnabled {
  return NO;
}
- (BOOL)isMacCatalystApp {
  return NO;
}
- (BOOL)isiOSAppOnMac {
  return NO;
}
@end

/** Has a block called where iOS 7.1 only takes a target and a selector, which keeps the target. */
@interface UniDbgBlockTarget : NSObject {
  void (^_block)(id argument);
}
@end

@implementation UniDbgBlockTarget
+ (UniDbgBlockTarget *)targetWithBlock:(id)block {
  UniDbgBlockTarget *target = [[UniDbgBlockTarget new] autorelease];
  target->_block = [block copy];
  return target;
}
- (void)call:(id)argument {
  _block(argument);
}
- (void)dealloc {
  [_block release];
  [super dealloc];
}
@end

@implementation NSTimer (Newer)
+ (NSTimer *)timerWithTimeInterval:(NSTimeInterval)interval repeats:(BOOL)repeats block:(void (^)(NSTimer *timer))block {
  return [self timerWithTimeInterval:interval target:[UniDbgBlockTarget targetWithBlock:block] selector:@selector(call:)
                            userInfo:nil repeats:repeats];
}
+ (NSTimer *)scheduledTimerWithTimeInterval:(NSTimeInterval)interval repeats:(BOOL)repeats block:(void (^)(NSTimer *timer))block {
  return [self scheduledTimerWithTimeInterval:interval target:[UniDbgBlockTarget targetWithBlock:block] selector:@selector(call:)
                                     userInfo:nil repeats:repeats];
}
- (instancetype)initWithFireDate:(NSDate *)date interval:(NSTimeInterval)interval repeats:(BOOL)repeats
                           block:(void (^)(NSTimer *timer))block {
  return [self initWithFireDate:date interval:interval target:[UniDbgBlockTarget targetWithBlock:block] selector:@selector(call:)
                       userInfo:nil repeats:repeats];
}
@end

@implementation NSThread (Newer)
+ (void)detachNewThreadWithBlock:(void (^)(void))block {
  [self detachNewThreadSelector:@selector(call:) toTarget:[UniDbgBlockTarget targetWithBlock:block] withObject:nil];
}
- (instancetype)initWithBlock:(void (^)(void))block {
  return [self initWithTarget:[UniDbgBlockTarget targetWithBlock:block] selector:@selector(call:) object:nil];
}
@end

@implementation NSRunLoop (Newer)
- (void)performInModes:(NSArray<NSRunLoopMode> *)modes block:(void (^)(void))block {
  CFRunLoopPerformBlock([self getCFRunLoop], modes, block);
}
- (void)performBlock:(void (^)(void))block {
  [self performInModes:@[NSDefaultRunLoopMode] block:block];
}
@end

#define CODER_ERROR @"__NSCoderError" // in an exception of failWithError:, as in newer systems

static NSError *coderError(NSInteger code, NSException *exception) {
  return exception.userInfo[CODER_ERROR] ?: [NSError errorWithDomain:NSCocoaErrorDomain code:code userInfo:@{@"NSDebugDescription": exception.reason}];
}

@implementation NSKeyedArchiver (Newer)
static char encodedData;

- (instancetype)initRequiringSecureCoding:(BOOL)requiresSecureCoding {
  NSMutableData *data = [NSMutableData data];
  if (self = [self initForWritingWithMutableData:data]) {
    objc_setAssociatedObject(self, &encodedData, data, OBJC_ASSOCIATION_RETAIN);
    self.requiresSecureCoding = requiresSecureCoding;
  }
  return self;
}
- (instancetype)init {
  return [self initRequiringSecureCoding:NO];
}
- (NSData *)encodedData {
  [self finishEncoding];
  return objc_getAssociatedObject(self, &encodedData);
}
+ (NSData *)archivedDataWithRootObject:(id)object requiringSecureCoding:(BOOL)requiresSecureCoding error:(NSError **)error {
  NSKeyedArchiver *archiver = [[[self alloc] initRequiringSecureCoding:requiresSecureCoding] autorelease];
  @try {
    [archiver encodeObject:object forKey:NSKeyedArchiveRootObjectKey];
    return archiver.encodedData;
  } @catch (NSException *e) {
    if (error) {
      *error = coderError(NSCoderInvalidValueError, e);
    }
    return nil;
  }
}
@end

/** Since iOS 9 it can be archived in the secure way, for which the old method does not say what the attributes can be. */
@interface NSAttributedString (Newer) <NSSecureCoding>
@end
@implementation NSAttributedString (Newer)
static NSUInteger next_number(const uint8_t **bytes) {
  NSUInteger number = 0;
  int shift = 0;
  do {
    number |= (NSUInteger) (**bytes & 0x7f) << shift;
    shift += 7;
  } while (*(*bytes)++ & 0x80);
  return number;
}
static id decode_securely(NSAttributedString *empty, NSCoder *coder) {
  NSMutableSet *classes = [NSMutableSet set];
  for (NSString *name in @[@"NSString", @"NSNumber", @"NSValue", @"NSNull", @"NSData", @"NSDate", @"NSURL", @"NSUUID", @"NSArray", @"NSSet", @"NSDictionary",
                           @"NSParagraphStyle", @"NSShadow", @"NSTextAttachment", @"UIFont", @"UIColor", @"UIImage"]) {
    Class class = NSClassFromString(name);
    if (class) {
      [classes addObject:class];
    }
  }
  NSString *string = [coder decodeObjectOfClass:NSString.class forKey:@"NSString"];
  id attributes = [coder decodeObjectOfClasses:classes forKey:@"NSAttributes"];
  // For several runs: pairs of a length and the index of the attributes
  NSData *info = [coder decodeObjectOfClass:NSData.class forKey:@"NSAttributeInfo"];
  if (!info) {
    return [empty initWithString:string attributes:attributes];
  }
  NSMutableAttributedString *all = [[[NSMutableAttributedString alloc] initWithString:string] autorelease];
  const uint8_t *bytes = info.bytes, *end = bytes + info.length;
  for (NSUInteger location = 0; bytes < end; ) {
    NSUInteger length = next_number(&bytes);
    [all setAttributes:attributes[next_number(&bytes)] range:NSMakeRange(location, length)];
    location += length;
  }
  return [empty initWithAttributedString:all];
}
+ (void)load {
  for (Class class in @[NSAttributedString.class, NSClassFromString(@"NSConcreteMutableAttributedString")]) {
    Method method = class_getInstanceMethod(class, @selector(initWithCoder:));
    id (*old)(id, SEL, NSCoder *) = (void *) method_getImplementation(method);
    method_setImplementation(method, imp_implementationWithBlock(^id(id empty, NSCoder *coder) {
      return coder.requiresSecureCoding ? decode_securely(empty, coder) : old(empty, @selector(initWithCoder:), coder);
    }));
  }
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
@end

@implementation NSKeyedUnarchiver (Newer)
/** A method with a key and maybe another argument. What comes last is done first in any case. */
#define DECODE(type, method, ...) do { \
  SEL selector = @selector(method); \
  Method decoder = class_getInstanceMethod(self, selector); \
  type (*old)(id, SEL, void *, void *) = (void *) method_getImplementation(decoder); \
  method_setImplementation(decoder, imp_implementationWithBlock(^type(NSKeyedUnarchiver *unarchiver, void *first, void *second) { \
    __block type value = 0; \
    __VA_ARGS__; \
    [unarchiver decode:^{ value = old(unarchiver, selector, first, second); }]; \
    return value; \
  })); \
} while (0)
+ (void)load {
  DECODE(id, decodeObjectForKey:);
  DECODE(id, decodeObjectOfClass:forKey:);
  DECODE(id, decodeObjectOfClasses:forKey:);
  DECODE(BOOL, decodeBoolForKey:);
  DECODE(int, decodeIntForKey:);
  DECODE(int32_t, decodeInt32ForKey:);
  DECODE(int64_t, decodeInt64ForKey:);
  DECODE(float, decodeFloatForKey:);
  DECODE(double, decodeDoubleForKey:);
  DECODE(const uint8_t *, decodeBytesForKey:returnedLength:, if (second) *(NSUInteger *) second = 0);
}
- (NSDecodingFailurePolicy)decodingFailurePolicy {
  return [objc_getAssociatedObject(self, @selector(decodingFailurePolicy)) integerValue];
}
- (void)setDecodingFailurePolicy:(NSDecodingFailurePolicy)policy {
  objc_setAssociatedObject(self, @selector(decodingFailurePolicy), @(policy), OBJC_ASSOCIATION_RETAIN);
}
/** Whether an exception is one of a decoder. What a class raises for another reason goes on to who began to decode. */
static BOOL is_failure(NSException *exception) {
  return [@[NSInvalidUnarchiveOperationException, NSRangeException, NSInvalidArgumentException] containsObject:exception.name];
}
/** With the other policy an exception becomes the error, after which nothing is decoded any more. */
- (void)decode:(void (^)(void))decode {
  if (self.decodingFailurePolicy == NSDecodingFailurePolicyRaiseException) {
    decode();
  } else if (!self.error) {
    @try {
      decode();
    } @catch (NSException *e) {
      if (!is_failure(e)) {
        @throw;
      }
      [self failWithError:coderError(NSCoderReadCorruptError, e)];
    }
  }
}
- (instancetype)initForReadingFromData:(NSData *)data error:(NSError **)error {
  @try {
    if (!data.length) {
      [NSException raise:NSInvalidArgumentException format:@"data is empty; did you forget to send -finishEncoding to the NSKeyedArchiver?"];
    }
    if (self = [self initForReadingWithData:data]) {
      self.requiresSecureCoding = YES;
      self.decodingFailurePolicy = NSDecodingFailurePolicySetErrorAndReturn;
    }
    return self;
  } @catch (NSException *e) {
    if (error) {
      *error = coderError(NSCoderReadCorruptError, e);
    }
    return nil;
  }
}
/** What a block decodes of the archive, or nil and the error. */
+ (id)unarchive:(id (^)(NSKeyedUnarchiver *unarchiver))decode fromData:(NSData *)data error:(NSError **)error {
  NSKeyedUnarchiver *unarchiver = [[[self alloc] initForReadingFromData:data error:error] autorelease];
  id object = decode(unarchiver);
  [unarchiver finishDecoding];
  if (!unarchiver.error) {
    return object;
  }
  if (error) {
    *error = unarchiver.error;
  }
  return nil;
}
+ (id)unarchivedObjectOfClasses:(NSSet<Class> *)classes fromData:(NSData *)data error:(NSError **)error {
  return [self unarchive:^(NSKeyedUnarchiver *unarchiver) {
    return [unarchiver decodeObjectOfClasses:classes forKey:NSKeyedArchiveRootObjectKey];
  } fromData:data error:error];
}
+ (id)unarchivedObjectOfClass:(Class)cls fromData:(NSData *)data error:(NSError **)error {
  return [self unarchivedObjectOfClasses:[NSSet setWithObject:cls] fromData:data error:error];
}
+ (NSArray *)unarchivedArrayOfObjectsOfClasses:(NSSet<Class> *)classes fromData:(NSData *)data error:(NSError **)error {
  return [self unarchive:^(NSKeyedUnarchiver *unarchiver) {
    return [unarchiver decodeArrayOfObjectsOfClasses:classes forKey:NSKeyedArchiveRootObjectKey];
  } fromData:data error:error];
}
+ (NSArray *)unarchivedArrayOfObjectsOfClass:(Class)cls fromData:(NSData *)data error:(NSError **)error {
  return [self unarchivedArrayOfObjectsOfClasses:[NSSet setWithObject:cls] fromData:data error:error];
}
+ (NSDictionary *)unarchivedDictionaryWithKeysOfClasses:(NSSet<Class> *)keys objectsOfClasses:(NSSet<Class> *)objects
                                               fromData:(NSData *)data error:(NSError **)error {
  return [self unarchive:^(NSKeyedUnarchiver *unarchiver) {
    return [unarchiver decodeDictionaryWithKeysOfClasses:keys objectsOfClasses:objects forKey:NSKeyedArchiveRootObjectKey];
  } fromData:data error:error];
}
+ (NSDictionary *)unarchivedDictionaryWithKeysOfClass:(Class)key objectsOfClass:(Class)object fromData:(NSData *)data
                                                error:(NSError **)error {
  return [self unarchivedDictionaryWithKeysOfClasses:[NSSet setWithObject:key] objectsOfClasses:[NSSet setWithObject:object]
                                            fromData:data error:error];
}
+ (id)unarchiveTopLevelObjectWithData:(NSData *)data error:(NSError **)error {
  @try {
    return [self unarchiveObjectWithData:data];
  } @catch (NSException *e) {
    if (!is_failure(e)) {
      @throw;
    }
    if (error && ![e.name isEqual:NSInvalidArgumentException]) { // which is that of no archive at all
      *error = coderError(NSCoderReadCorruptError, e);
    }
    return nil;
  }
}
@end

@implementation NSCoder (Newer)
/** Whatever the policy is, the error is that of this call only. */
- (id)decodeTopLevel:(id (^)(void))decode error:(NSError **)error {
  id object = nil;
  NSError *failure;
  @try {
    object = decode();
    failure = self.error;
  } @catch (NSException *e) {
    if (!is_failure(e)) {
      @throw;
    }
    failure = coderError(NSCoderReadCorruptError, e);
  }
  objc_setAssociatedObject(self, @selector(error), nil, OBJC_ASSOCIATION_RETAIN);
  if (!failure) {
    return object;
  }
  if (error) {
    *error = failure;
  }
  return nil;
}
- (id)decodeTopLevelObjectAndReturnError:(NSError **)error {
  return [self decodeTopLevel:^{ return [self decodeObject]; } error:error];
}
/** @param key without which there is nothing to decode */
- (void)checkKey:(NSString *)key {
  if (![self containsValueForKey:key]) {
    NSString *description = [NSString stringWithFormat:@"requested key: '%@'", key];
    [self failWithError:[NSError errorWithDomain:NSCocoaErrorDomain code:NSCoderValueNotFoundError userInfo:@{@"NSDebugDescription": description}]];
  }
}
- (id)decodeTopLevelObjectForKey:(NSString *)key error:(NSError **)error {
  return [self decodeTopLevel:^{
    [self checkKey:key];
    return [self decodeObjectForKey:key];
  } error:error];
}
- (id)decodeTopLevelObjectOfClasses:(NSSet<Class> *)classes forKey:(NSString *)key error:(NSError **)error {
  return [self decodeTopLevel:^{
    [self checkKey:key];
    return [self decodeObjectOfClasses:classes forKey:key];
  } error:error];
}
- (id)decodeTopLevelObjectOfClass:(Class)cls forKey:(NSString *)key error:(NSError **)error {
  return [self decodeTopLevelObjectOfClasses:[NSSet setWithObject:cls] forKey:key error:error];
}
- (id)decodeCollection:(Class)collection ofObjectsOfClasses:(NSSet<Class> *)classes forKey:(NSString *)key {
  for (Class cls in classes) {
    for (Class other in @[[NSArray class], [NSDictionary class], [NSSet class], [NSOrderedSet class], [NSHashTable class], [NSMapTable class]]) {
      if ([cls isSubclassOfClass:other]) {
        [self failWithDescription:[NSString stringWithFormat:@"only non-nested collections can be decoded for key '%@', not %@", key, cls]];
        return nil;
      }
    }
  }
  id object = [self decodeObjectOfClasses:[classes setByAddingObject:collection] forKey:key];
  if (object && ![object isKindOfClass:collection]) {
    [self failWithDescription:[NSString stringWithFormat:@"value for key '%@' was not an %@ (got %@)", key, collection, [object classForCoder]]];
    return nil;
  }
  return object;
}
- (NSArray *)decodeArrayOfObjectsOfClasses:(NSSet<Class> *)classes forKey:(NSString *)key {
  return [self decodeCollection:[NSArray class] ofObjectsOfClasses:classes forKey:key];
}
- (NSArray *)decodeArrayOfObjectsOfClass:(Class)cls forKey:(NSString *)key {
  return [self decodeArrayOfObjectsOfClasses:[NSSet setWithObject:cls] forKey:key];
}
- (NSDictionary *)decodeDictionaryWithKeysOfClasses:(NSSet<Class> *)keys objectsOfClasses:(NSSet<Class> *)objects forKey:(NSString *)key {
  return [self decodeCollection:[NSDictionary class] ofObjectsOfClasses:[keys setByAddingObjectsFromSet:objects] forKey:key];
}
- (NSDictionary *)decodeDictionaryWithKeysOfClass:(Class)keyClass objectsOfClass:(Class)objectClass forKey:(NSString *)key {
  return [self decodeDictionaryWithKeysOfClasses:[NSSet setWithObject:keyClass] objectsOfClasses:[NSSet setWithObject:objectClass] forKey:key];
}
- (NSDecodingFailurePolicy)decodingFailurePolicy {
  return NSDecodingFailurePolicyRaiseException;
}
- (NSError *)error {
  return objc_getAssociatedObject(self, @selector(error));
}
/** The first error is the one that counts. */
- (void)failWithError:(NSError *)error {
  if (self.decodingFailurePolicy == NSDecodingFailurePolicyRaiseException) {
    NSString *reason = error.userInfo[@"NSDebugDescription"] ?: error.localizedDescription;
    [[NSException exceptionWithName:NSInvalidUnarchiveOperationException reason:reason userInfo:@{CODER_ERROR: error}] raise];
  }
  if (!self.error) {
    objc_setAssociatedObject(self, @selector(error), error, OBJC_ASSOCIATION_RETAIN);
  }
}
- (void)failWithDescription:(NSString *)description {
  [self failWithError:[NSError errorWithDomain:NSCocoaErrorDomain code:NSCoderReadCorruptError userInfo:@{@"NSDebugDescription": description}]];
}
- (void *)decodeBytesForKey:(NSString *)key minimumLength:(NSUInteger)minimum {
  NSUInteger length = 0;
  const uint8_t *bytes = [self decodeBytesForKey:key returnedLength:&length];
  if (bytes && length < minimum) {
    [self failWithDescription:[NSString stringWithFormat:@"decoded bytes for key %@ were not of required length", key]];
    return NULL;
  }
  return (void *) bytes;
}
- (void *)decodeBytesWithMinimumLength:(NSUInteger)minimum {
  NSUInteger length = 0;
  void *bytes = [self decodeBytesWithReturnedLength:&length];
  if (length < minimum) {
    [self failWithDescription:@"decoded bytes were not of required length"];
    return NULL;
  }
  return bytes;
}
- (void)decodeValueOfObjCType:(const char *)type at:(void *)data size:(NSUInteger)size {
  NSUInteger needed;
  NSGetSizeAndAlignment(type, &needed, NULL);
  if (needed > size) {
    [NSException raise:NSInvalidArgumentException format:@"A value of type %s takes %lu bytes and not %lu", type, (unsigned long) needed, (unsigned long) size];
  }
  [self decodeValueOfObjCType:type at:data];
}
@end

@implementation NSDateFormatter (Newer)
- (void)setLocalizedDateFormatFromTemplate:(NSString *)dateFormatTemplate {
  self.dateFormat = [NSDateFormatter dateFormatFromTemplate:dateFormatTemplate options:0 locale:self.locale];
}
@end

@implementation NSDate (Newer)
+ (NSDate *)now {
  return [NSDate date];
}
@end

/** The property for a unit. The methods that take a unit or tell of a valid date are there in iOS 7.1, but do nothing. */
static NSString *componentOf(NSCalendarUnit unit) {
  switch (unit) {
    case NSCalendarUnitEra: return @"era";
    case NSCalendarUnitYear: return @"year";
    case NSCalendarUnitMonth: return @"month";
    case NSCalendarUnitDay: return @"day";
    case NSCalendarUnitHour: return @"hour";
    case NSCalendarUnitMinute: return @"minute";
    case NSCalendarUnitSecond: return @"second";
    case NSCalendarUnitNanosecond: return @"nanosecond";
    case NSCalendarUnitWeekday: return @"weekday";
    case NSCalendarUnitWeekdayOrdinal: return @"weekdayOrdinal";
    case NSCalendarUnitQuarter: return @"quarter";
    case NSCalendarUnitWeekOfMonth: return @"weekOfMonth";
    case NSCalendarUnitWeekOfYear: return @"weekOfYear";
    case NSCalendarUnitYearForWeekOfYear: return @"yearForWeekOfYear";
    default:
      [NSException raise:NSInvalidArgumentException format:@"no single calendar unit: 0x%lx", (unsigned long) unit];
      return nil;
  }
}

@implementation NSDateComponents (Newer)
- (NSInteger)valueForComponent:(NSCalendarUnit)unit {
  return [[self valueForKey:componentOf(unit)] integerValue];
}
- (void)setValue:(NSInteger)value forComponent:(NSCalendarUnit)unit {
  [self setValue:@(value) forKey:componentOf(unit)];
}
- (BOOL)isValidDate {
  return self.calendar != nil && [self isValidDateInCalendar:self.calendar];
}
- (BOOL)isValidDateInCalendar:(NSCalendar *)calendar {
  NSDate *date = [calendar dateFromComponents:self];
  for (NSCalendarUnit unit = NSCalendarUnitEra; unit <= NSCalendarUnitNanosecond; unit <<= 1) {
    if (unit == 1 << 8) { // the week of former times
      continue;
    }
    NSInteger value = [self valueForComponent:unit];
    if (value != NSDateComponentUndefined && value != [calendar component:unit fromDate:date]) {
      return NO;
    }
  }
  return date != nil;
}
@end

@implementation NSCalendar (Newer)
+ (NSCalendar *)calendarWithIdentifier:(NSCalendarIdentifier)identifier {
  return [[[NSCalendar alloc] initWithCalendarIdentifier:identifier] autorelease];
}
- (NSInteger)component:(NSCalendarUnit)unit fromDate:(NSDate *)date {
  if (unit == NSCalendarUnitDayOfYear) {
    return (NSInteger) [self ordinalityOfUnit:NSCalendarUnitDay inUnit:NSCalendarUnitYear forDate:date];
  }
  return [[self components:unit fromDate:date] valueForComponent:unit];
}
- (NSDate *)startOfDayForDate:(NSDate *)date {
  return [self startOf:NSCalendarUnitDay forDate:date];
}
- (NSDate *)startOf:(NSCalendarUnit)unit forDate:(NSDate *)date {
  NSDate *start = nil;
  [self rangeOfUnit:unit startDate:&start interval:NULL forDate:date];
  return start;
}
- (NSDate *)dateByAddingUnit:(NSCalendarUnit)unit value:(NSInteger)value toDate:(NSDate *)date options:(NSCalendarOptions)options {
  NSDateComponents *components = [[NSDateComponents new] autorelease];
  [components setValue:value forComponent:unit];
  return [self dateByAddingComponents:components toDate:date options:options];
}
- (NSDate *)dateBySettingHour:(NSInteger)hour minute:(NSInteger)minute second:(NSInteger)second ofDate:(NSDate *)date
                      options:(NSCalendarOptions)options {
  NSDateComponents *components = [self components:NSCalendarUnitEra | NSCalendarUnitYear | NSCalendarUnitMonth | NSCalendarUnitDay
                                         fromDate:date];
  components.hour = hour;
  components.minute = minute;
  components.second = second;
  return [self dateFromComponents:components];
}
- (NSComparisonResult)compareDate:(NSDate *)date toDate:(NSDate *)other toUnitGranularity:(NSCalendarUnit)unit {
  return [[self startOf:unit forDate:date] compare:[self startOf:unit forDate:other]];
}
- (BOOL)isDate:(NSDate *)date equalToDate:(NSDate *)other toUnitGranularity:(NSCalendarUnit)unit {
  return [self compareDate:date toDate:other toUnitGranularity:unit] == NSOrderedSame;
}
- (BOOL)isDate:(NSDate *)date inSameDayAsDate:(NSDate *)other {
  return [self isDate:date equalToDate:other toUnitGranularity:NSCalendarUnitDay];
}
- (BOOL)isDate:(NSDate *)date daysFromToday:(NSInteger)days {
  return [self isDate:date inSameDayAsDate:[self dateByAddingUnit:NSCalendarUnitDay value:days toDate:[NSDate date] options:0]];
}
- (BOOL)isDateInToday:(NSDate *)date {
  return [self isDate:date daysFromToday:0];
}
- (BOOL)isDateInYesterday:(NSDate *)date {
  return [self isDate:date daysFromToday:-1];
}
- (BOOL)isDateInTomorrow:(NSDate *)date {
  return [self isDate:date daysFromToday:1];
}
@end

@implementation NSLocale (Newer)
- (NSString *)languageCode {
  return [self objectForKey:NSLocaleLanguageCode] ?: @"";
}
- (NSString *)scriptCode {
  return [self objectForKey:NSLocaleScriptCode];
}
- (NSString *)countryCode {
  return [self objectForKey:NSLocaleCountryCode];
}
- (NSString *)currencyCode {
  return [self objectForKey:NSLocaleCurrencyCode];
}
- (NSString *)currencySymbol {
  return [self objectForKey:NSLocaleCurrencySymbol];
}
- (NSString *)decimalSeparator {
  return [self objectForKey:NSLocaleDecimalSeparator];
}
- (NSString *)groupingSeparator {
  return [self objectForKey:NSLocaleGroupingSeparator];
}
- (BOOL)usesMetricSystem {
  return [[self objectForKey:NSLocaleUsesMetricSystem] boolValue];
}
- (NSString *)regionCode {
  return self.countryCode;
}
- (NSString *)variantCode {
  return [self objectForKey:NSLocaleVariantCode];
}
- (NSCalendarIdentifier)calendarIdentifier {
  return [[self objectForKey:NSLocaleCalendar] calendarIdentifier];
}
- (NSString *)collationIdentifier {
  return [self objectForKey:NSLocaleCollationIdentifier] ?: @"standard";
}
- (NSString *)collatorIdentifier {
  return [self objectForKey:NSLocaleCollatorIdentifier];
}
- (NSString *)quotationBeginDelimiter {
  return [self objectForKey:NSLocaleQuotationBeginDelimiterKey];
}
- (NSString *)quotationEndDelimiter {
  return [self objectForKey:NSLocaleQuotationEndDelimiterKey];
}
- (NSString *)alternateQuotationBeginDelimiter {
  return [self objectForKey:NSLocaleAlternateQuotationBeginDelimiterKey];
}
- (NSString *)alternateQuotationEndDelimiter {
  return [self objectForKey:NSLocaleAlternateQuotationEndDelimiterKey];
}
- (NSCharacterSet *)exemplarCharacterSet {
  return [self objectForKey:NSLocaleExemplarCharacterSet];
}
- (NSString *)languageIdentifier {
  NSString *language = self.languageCode;
  NSMutableArray *parts = [NSMutableArray arrayWithObject:language.length ? language : @"und"];
  if (self.scriptCode) {
    [parts addObject:self.scriptCode];
  }
  if (self.regionCode) {
    [parts addObject:self.regionCode];
  }
  return [parts componentsJoinedByString:@"-"];
}
- (NSString *)localizedStringForLocaleIdentifier:(NSString *)identifier {
  return [self displayNameForKey:NSLocaleIdentifier value:identifier];
}
- (NSString *)localizedStringForScriptCode:(NSString *)code {
  return [self displayNameForKey:NSLocaleScriptCode value:code];
}
- (NSString *)localizedStringForVariantCode:(NSString *)code {
  return [self displayNameForKey:NSLocaleVariantCode value:code];
}
- (NSString *)localizedStringForCalendarIdentifier:(NSString *)identifier {
  return [(NSString *) CFLocaleCopyDisplayNameForPropertyValue((CFLocaleRef) self, kCFLocaleCalendarIdentifier, (CFStringRef) identifier) autorelease];
}
- (NSString *)localizedStringForCollationIdentifier:(NSString *)identifier {
  return [self displayNameForKey:NSLocaleCollationIdentifier value:identifier];
}
- (NSString *)localizedStringForCollatorIdentifier:(NSString *)identifier {
  return [self displayNameForKey:NSLocaleCollatorIdentifier value:identifier];
}
- (NSString *)localizedStringForCurrencyCode:(NSString *)code {
  return [self displayNameForKey:NSLocaleCurrencyCode value:code];
}
- (NSString *)localizedStringForCountryCode:(NSString *)code {
  return [self displayNameForKey:NSLocaleCountryCode value:code];
}
- (NSString *)localizedStringForLanguageCode:(NSString *)code {
  return [self displayNameForKey:NSLocaleLanguageCode value:code];
}
@end

@implementation NSString (Newer)
- (BOOL)containsString:(NSString *)string {
  return [self rangeOfString:string].location != NSNotFound;
}
- (BOOL)localizedCaseInsensitiveContainsString:(NSString *)string {
  return [self localizedRangeOfString:string options:NSCaseInsensitiveSearch].location != NSNotFound;
}
- (NSRange)localizedStandardRangeOfString:(NSString *)string {
  return [self localizedRangeOfString:string options:NSCaseInsensitiveSearch | NSDiacriticInsensitiveSearch];
}
- (BOOL)localizedStandardContainsString:(NSString *)string {
  return [self localizedStandardRangeOfString:string].location != NSNotFound;
}
- (NSRange)localizedRangeOfString:(NSString *)string options:(NSStringCompareOptions)options {
  return [self rangeOfString:string options:options range:NSMakeRange(0, self.length) locale:[NSLocale currentLocale]];
}
- (NSString *)localizedUppercaseString {
  return [self uppercaseStringWithLocale:[NSLocale currentLocale]];
}
- (NSString *)localizedLowercaseString {
  return [self lowercaseStringWithLocale:[NSLocale currentLocale]];
}
- (NSString *)localizedCapitalizedString {
  return [self capitalizedStringWithLocale:[NSLocale currentLocale]];
}
- (unsigned int)unsignedIntValue {
  return (unsigned int) [self intValue];
}
- (NSString *)stringByApplyingTransform:(NSStringTransform)transform reverse:(BOOL)reverse {
  NSMutableString *string = [[self mutableCopy] autorelease];
  return [string applyTransform:transform reverse:reverse range:NSMakeRange(0, string.length) updatedRange:NULL] ? string : nil;
}
@end

@implementation NSMutableString (Newer)
- (BOOL)applyTransform:(NSStringTransform)transform reverse:(BOOL)reverse range:(NSRange)range updatedRange:(NSRangePointer)result {
  CFRange updated = CFRangeMake((CFIndex) range.location, (CFIndex) range.length);
  if (!CFStringTransform((CFMutableStringRef) self, &updated, (CFStringRef) transform, reverse)) {
    return NO;
  }
  if (result) {
    *result = NSMakeRange((NSUInteger) updated.location, (NSUInteger) updated.length);
  }
  return YES;
}
@end

@implementation NSValue (Newer)
- (void)getValue:(void *)value size:(NSUInteger)size {
  NSUInteger own;
  NSGetSizeAndAlignment(self.objCType, &own, NULL);
  if (size != own) {
    [NSException raise:NSInvalidArgumentException format:@"Cannot get value with size %lu. The type encoded as %s is expected to be %lu bytes",
                                                         (unsigned long) size, self.objCType, (unsigned long) own];
  }
  [self getValue:value];
}
@end

@implementation NSUndoManager (Newer)
- (void)registerUndoWithTarget:(id)target handler:(void (^)(id target))handler {
  UniDbgBlockTarget *caller = [UniDbgBlockTarget targetWithBlock:handler];
  objc_setAssociatedObject(target, caller, caller, OBJC_ASSOCIATION_RETAIN); // for as long as the target lives, which is not kept
  [self registerUndoWithTarget:caller selector:@selector(call:) object:target];
}
@end

@implementation NSFileManager (Newer)
- (NSURL *)temporaryDirectory {
  return [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
}
@end

@interface NSURLQueryItem ()
@property (readwrite, copy) NSString *name;
@property (readwrite, copy) NSString *value;
@end

@implementation NSURLQueryItem
+ (instancetype)queryItemWithName:(NSString *)name value:(NSString *)value {
  return [[[self alloc] initWithName:name value:value] autorelease];
}
- (instancetype)initWithName:(NSString *)name value:(NSString *)value {
  if (self = [super init]) {
    self.name = name;
    self.value = value;
  }
  return self;
}
- (void)dealloc {
  [_name release];
  [_value release];
  [super dealloc];
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  return [self initWithName:[coder decodeObjectOfClass:[NSString class] forKey:@"NS.name"]
                      value:[coder decodeObjectOfClass:[NSString class] forKey:@"NS.value"]];
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeObject:self.name forKey:@"NS.name"];
  [coder encodeObject:self.value forKey:@"NS.value"];
}
- (id)copyWithZone:(NSZone *)zone {
  return [self retain];
}
- (BOOL)isEqual:(id)object {
  if (![object isKindOfClass:[NSURLQueryItem class]]) {
    return NO;
  }
  NSURLQueryItem *other = object;
  return [self.name isEqualToString:other.name] && (self.value == other.value || [self.value isEqualToString:other.value]);
}
- (NSUInteger)hash {
  return self.name.hash ^ self.value.hash;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@ %p> {name = %@, value = %@}", self.class, self, self.name, self.value];
}
@end

/** That of iOS 7.1 gives nil for an empty text. */
static NSString *withoutPercentEncoding(NSString *text) {
  return text.length == 0 ? text : [text stringByRemovingPercentEncoding];
}

@implementation NSURLComponents (Newer)
- (NSArray<NSURLQueryItem *> *)percentEncodedQueryItems {
  NSString *query = self.percentEncodedQuery;
  if (!query) {
    return nil;
  }
  NSMutableArray *items = [NSMutableArray array];
  if (query.length > 0) {
    for (NSString *item in [query componentsSeparatedByString:@"&"]) {
      NSUInteger equals = [item rangeOfString:@"="].location;
      [items addObject:equals == NSNotFound ? [NSURLQueryItem queryItemWithName:item value:nil]
                                            : [NSURLQueryItem queryItemWithName:[item substringToIndex:equals]
                                                                          value:[item substringFromIndex:equals + 1]]];
    }
  }
  return items;
}
- (void)setPercentEncodedQueryItems:(NSArray<NSURLQueryItem *> *)items {
  NSMutableArray *texts = [NSMutableArray array];
  for (NSURLQueryItem *item in items) {
    [texts addObject:item.value ? [NSString stringWithFormat:@"%@=%@", item.name, item.value] : item.name];
  }
  self.percentEncodedQuery = items ? [texts componentsJoinedByString:@"&"] : nil;
}
- (NSArray<NSURLQueryItem *> *)queryItems {
  NSArray *encoded = self.percentEncodedQueryItems;
  if (!encoded) {
    return nil;
  }
  NSMutableArray *items = [NSMutableArray array];
  for (NSURLQueryItem *item in encoded) {
    [items addObject:[NSURLQueryItem queryItemWithName:withoutPercentEncoding(item.name)
                                                 value:withoutPercentEncoding(item.value)]];
  }
  return items;
}
- (void)setQueryItems:(NSArray<NSURLQueryItem *> *)items {
  NSMutableCharacterSet *allowed = [[[NSCharacterSet URLQueryAllowedCharacterSet] mutableCopy] autorelease];
  [allowed removeCharactersInString:@"&="];
  NSMutableArray *encoded = [NSMutableArray array];
  for (NSURLQueryItem *item in items) {
    [encoded addObject:[NSURLQueryItem queryItemWithName:[item.name stringByAddingPercentEncodingWithAllowedCharacters:allowed]
                                                   value:[item.value stringByAddingPercentEncodingWithAllowedCharacters:allowed]]];
  }
  self.percentEncodedQueryItems = items ? encoded : nil;
}
@end

// What the compiler makes of the literal @1, with -fobjc-constant-literals

#define NUMBER_VALUES \
- (BOOL)boolValue { return _value != 0; } \
- (char)charValue { return (char) (long long) _value; } \
- (unsigned char)unsignedCharValue { return (unsigned char) (long long) _value; } \
- (short)shortValue { return (short) (long long) _value; } \
- (unsigned short)unsignedShortValue { return (unsigned short) (long long) _value; } \
- (int)intValue { return (int) (long long) _value; } \
- (unsigned int)unsignedIntValue { return (unsigned int) (long long) _value; } \
- (long)longValue { return (long) (long long) _value; } \
- (unsigned long)unsignedLongValue { return self.unsignedLongLongValue; } \
- (NSInteger)integerValue { return (NSInteger) (long long) _value; } \
- (NSUInteger)unsignedIntegerValue { return self.unsignedLongLongValue; } \
- (long long)longLongValue { return (long long) _value; }

/** It goes by way of 128 bits, like that of CoreFoundation. */
static unsigned long long unsignedValue(double value) {
  if (fabs(value) >= 0x1p127) {
    return value < 0 ? 0 : ULLONG_MAX;
  }
  return (unsigned long long) (__int128) value;
}

#define REAL_VALUES \
- (unsigned long long)unsignedLongLongValue { return unsignedValue(_value); } \
- (float)floatValue { return (float) _value; } \
- (double)doubleValue { return (double) _value; }

/** This type of CoreFoundation is not public. */
#define kCFNumberSInt128Type ((CFNumberType) 17)

@interface NSNumber (Core)
- (CFNumberType)_cfNumberType;
- (Boolean)_getValue:(void *)value forType:(CFNumberType)type;
@end

@interface NSConstantIntegerNumber : NSNumber {
  const char *_encoding;
  long long _value;
}
@end

@implementation NSConstantIntegerNumber
- (const char *)objCType {
  return _encoding;
}
- (void)getValue:(void *)value {
  NSUInteger size;
  NSGetSizeAndAlignment(_encoding, &size, NULL);
  memcpy(value, &_value, size);
}
NUMBER_VALUES
- (unsigned long long)unsignedLongLongValue {
  return _value;
}
/** Only an unsigned number of 64 bits can be from 2^63 on. */
- (BOOL)isLarge {
  return _value < 0 && *_encoding == *@encode(unsigned long long);
}
- (float)floatValue {
  return self.isLarge ? (float) (unsigned long long) _value : (float) _value;
}
- (double)doubleValue {
  return self.isLarge ? (double) (unsigned long long) _value : (double) _value;
}
// What CoreFoundation asks of a number of another class. That of NSNumber says that each number of 64 bits is a signed one.
- (CFNumberType)_cfNumberType {
  return self.isLarge ? kCFNumberSInt128Type : [super _cfNumberType];
}
- (Boolean)_getValue:(void *)value forType:(CFNumberType)type {
  if (type != kCFNumberSInt128Type) {
    return [super _getValue:value forType:type];
  }
  struct { long long high; unsigned long long low; } *number = value;
  number->high = self.isLarge ? 0 : _value >> 63;
  number->low = _value;
  return YES;
}
@end

@interface NSConstantFloatNumber : NSNumber {
  float _value;
}
@end

@implementation NSConstantFloatNumber
- (const char *)objCType {
  return @encode(float);
}
- (void)getValue:(void *)value {
  *(float *) value = _value;
}
NUMBER_VALUES
REAL_VALUES
@end

@interface NSConstantDoubleNumber : NSNumber {
  double _value;
}
@end

@implementation NSConstantDoubleNumber
- (const char *)objCType {
  return @encode(double);
}
- (void)getValue:(void *)value {
  *(double *) value = _value;
}
NUMBER_VALUES
REAL_VALUES
@end
