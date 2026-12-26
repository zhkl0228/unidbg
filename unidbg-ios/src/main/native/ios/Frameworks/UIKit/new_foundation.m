#import "new_foundation.h"
#import <objc/runtime.h>
#import <sys/sysctl.h>

// What newer systems added to Foundation, which that of iOS 7.1 does not have.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
#pragma clang diagnostic ignored "-Wunguarded-availability"

NSString *productVersion() {
  char version[32];
  size_t length = sizeof(version);
  sysctlbyname("kern.osproductversion", version, &length, NULL, 0);
  return [NSString stringWithUTF8String:version];
}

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

static NSError *coderError(NSInteger code, NSException *exception) {
  return [NSError errorWithDomain:NSCocoaErrorDomain code:code userInfo:@{@"NSDebugDescription": exception.reason}];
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

@implementation NSKeyedUnarchiver (Newer)
- (instancetype)initForReadingFromData:(NSData *)data error:(NSError **)error {
  @try {
    if (self = [self initForReadingWithData:data]) {
      self.requiresSecureCoding = YES;
    }
    return self;
  } @catch (NSException *e) {
    if (error) {
      *error = coderError(NSCoderReadCorruptError, e);
    }
    return nil;
  }
}
+ (id)unarchivedObjectOfClasses:(NSSet<Class> *)classes fromData:(NSData *)data error:(NSError **)error {
  NSKeyedUnarchiver *unarchiver = [[[self alloc] initForReadingFromData:data error:error] autorelease];
  @try {
    id object = [unarchiver decodeObjectOfClasses:classes forKey:NSKeyedArchiveRootObjectKey];
    [unarchiver finishDecoding];
    return object;
  } @catch (NSException *e) {
    if (error) {
      *error = coderError(NSCoderReadCorruptError, e);
    }
    return nil;
  }
}
+ (id)unarchivedObjectOfClass:(Class)cls fromData:(NSData *)data error:(NSError **)error {
  return [self unarchivedObjectOfClasses:[NSSet setWithObject:cls] fromData:data error:error];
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
  return [self objectForKey:NSLocaleLanguageCode];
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
- (NSString *)string {
  return self.URL.relativeString;
}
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

@implementation NSError (Newer)
+ (id (^)(NSError *, NSErrorUserInfoKey))userInfoValueProviderForDomain:(NSErrorDomain)errorDomain {
  return nil;
}
+ (void)setUserInfoValueProviderForDomain:(NSErrorDomain)errorDomain
                                 provider:(id (^)(NSError *err, NSErrorUserInfoKey userInfoKey))provider {
}
@end

@implementation NSOperationQueue (Newer)
- (void)setQualityOfService:(NSQualityOfService)qualityOfService {
}
- (void)setUnderlyingQueue:(dispatch_queue_t)queue {
}
@end

@implementation NSOperation (Newer)
- (void)setQualityOfService:(NSQualityOfService)qualityOfService {
}
@end

// What the compiler makes of the literals @[...], @{...} and @1 of constants, with -fobjc-constant-literals. The layout of an array
// (__objc_arrayobj):
//   isa | count | id *objs
struct __NSConstantArray {
    Class isa;
    unsigned long count;
    const id *objs;
};

// The layout of a dictionary (__objc_dictobj):
//   isa | options | count | id *keys | id *objs
// keys[] is immediately followed by objs[], both sized `count`.
struct __NSConstantDictionary {
    Class isa;
    unsigned long options;
    unsigned long count;
    const id *keys;
    const id *objs;
};

@interface NSConstantArray : NSArray
@end

@interface NSConstantDictionary : NSDictionary
@end

@implementation NSConstantArray
- (NSUInteger)count {
    return ((struct __NSConstantArray *)self)->count;
}
- (id)objectAtIndex:(NSUInteger)index {
    struct __NSConstantArray *a = (struct __NSConstantArray *)self;
    if (index >= a->count) {
        [NSException raise:NSRangeException format:@"index %lu beyond bounds [0 .. %lu]", (unsigned long)index, a->count ? a->count - 1 : 0];
    }
    return (id)a->objs[index];
}
@end

@implementation NSConstantDictionary
- (NSUInteger)count {
    return (NSUInteger)((struct __NSConstantDictionary *)self)->count;
}
- (id)objectForKey:(id)aKey {
    struct __NSConstantDictionary *d = (struct __NSConstantDictionary *)self;
    for (unsigned long i = 0; i < d->count; i++) {
        id key = (id)d->keys[i];
        if (key == aKey || [key isEqual:aKey]) {
            return (id)d->objs[i];
        }
    }
    return nil;
}
- (NSEnumerator *)keyEnumerator {
    struct __NSConstantDictionary *d = (struct __NSConstantDictionary *)self;
    NSMutableArray *keys = [NSMutableArray arrayWithCapacity:(NSUInteger)d->count];
    for (unsigned long i = 0; i < d->count; i++) {
        [keys addObject:(id)d->keys[i]];
    }
    return [keys objectEnumerator];
}
@end

// What the compiler makes of @[] and @{}: the address of the object for iOS 14 and later, a pointer to it before
extern struct objc_class OBJC_CLASS_$_NSConstantArray, OBJC_CLASS_$_NSConstantDictionary;
const struct __NSConstantArray __NSArray0__struct = { (Class) &OBJC_CLASS_$_NSConstantArray, 0, NULL };
const struct __NSConstantDictionary __NSDictionary0__struct = { (Class) &OBJC_CLASS_$_NSConstantDictionary, 1, 0, NULL, NULL };
const void *const __NSArray0__ = &__NSArray0__struct;
const void *const __NSDictionary0__ = &__NSDictionary0__struct;

#define NUMBER_VALUES \
- (BOOL)boolValue { return _value != 0; } \
- (char)charValue { return (char) (long long) _value; } \
- (unsigned char)unsignedCharValue { return (unsigned char) (long long) _value; } \
- (short)shortValue { return (short) (long long) _value; } \
- (unsigned short)unsignedShortValue { return (unsigned short) (long long) _value; } \
- (int)intValue { return (int) (long long) _value; } \
- (unsigned int)unsignedIntValue { return (unsigned int) (long long) _value; } \
- (long)longValue { return (long) (long long) _value; } \
- (unsigned long)unsignedLongValue { return (unsigned long) (long long) _value; } \
- (NSInteger)integerValue { return (NSInteger) (long long) _value; } \
- (NSUInteger)unsignedIntegerValue { return (NSUInteger) (long long) _value; } \
- (long long)longLongValue { return (long long) _value; } \
- (unsigned long long)unsignedLongLongValue { return (unsigned long long) (long long) _value; } \
- (float)floatValue { return (float) _value; } \
- (double)doubleValue { return (double) _value; }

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
@end
