#import <Foundation/Foundation.h>
#include <unicode/utypes.h>

// What newer systems added to Foundation for dates, besides what is in foundation.m.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
#pragma clang diagnostic ignored "-Wunguarded-availability"

// The SDK has no header for these
extern void *ucal_open(const UChar *zone, int32_t length, const char *locale, int type, UErrorCode *status);
extern UBool ucal_isWeekend(const void *calendar, UDate date, UErrorCode *status);
extern void ucal_close(void *calendar);

@interface NSDateInterval ()
@property (readwrite, copy) NSDate *startDate;
@property (readwrite) NSTimeInterval duration;
@end

@implementation NSDateInterval
- (instancetype)init {
  return [self initWithStartDate:[NSDate date] duration:0];
}
- (instancetype)initWithStartDate:(NSDate *)startDate duration:(NSTimeInterval)duration {
  if (duration < 0) {
    [self release];
    [NSException raise:NSInvalidArgumentException format:@"Duration is less than 0!"];
  }
  if (self = [super init]) {
    self.startDate = startDate;
    self.duration = duration;
  }
  return self;
}
- (instancetype)initWithStartDate:(NSDate *)startDate endDate:(NSDate *)endDate {
  if ([startDate compare:endDate] == NSOrderedDescending) {
    [self release];
    [NSException raise:NSGenericException format:@"Start date cannot be later in time than end date!"];
  }
  return [self initWithStartDate:startDate duration:[endDate timeIntervalSinceDate:startDate]];
}
- (void)dealloc {
  [_startDate release];
  [super dealloc];
}
- (NSDate *)endDate {
  return [self.startDate dateByAddingTimeInterval:self.duration];
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  return [self initWithStartDate:[coder decodeObjectOfClass:[NSDate class] forKey:@"NS.startDate"]
                        duration:[coder decodeDoubleForKey:@"NS.duration"]];
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeObject:self.startDate forKey:@"NS.startDate"];
  [coder encodeObject:self.endDate forKey:@"NS.endDate"];
  [coder encodeDouble:self.duration forKey:@"NS.duration"];
}
- (id)copyWithZone:(NSZone *)zone {
  return [self retain];
}
- (NSComparisonResult)compare:(NSDateInterval *)other {
  NSComparisonResult result = [self.startDate compare:other.startDate];
  return result == NSOrderedSame ? [@(self.duration) compare:@(other.duration)] : result;
}
- (BOOL)isEqualToDateInterval:(NSDateInterval *)other {
  return [self.startDate isEqualToDate:other.startDate] && self.duration == other.duration;
}
- (BOOL)isEqual:(id)object {
  return [object isKindOfClass:[NSDateInterval class]] && [self isEqualToDateInterval:object];
}
- (NSUInteger)hash {
  return self.startDate.hash ^ (NSUInteger) self.duration;
}
- (BOOL)intersectsDateInterval:(NSDateInterval *)other {
  return [self containsDate:other.startDate] || [other containsDate:self.startDate];
}
- (NSDateInterval *)intersectionWithDateInterval:(NSDateInterval *)other {
  if (![self intersectsDateInterval:other]) {
    return nil;
  }
  return [[[NSDateInterval alloc] initWithStartDate:[self.startDate laterDate:other.startDate]
                                            endDate:[self.endDate earlierDate:other.endDate]] autorelease];
}
- (BOOL)containsDate:(NSDate *)date {
  return [self.startDate compare:date] != NSOrderedDescending && [date compare:self.endDate] != NSOrderedDescending;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@: %p> (Start Date) %@ + (Duration) %f seconds = (End Date) %@", self.class, self,
                                    self.startDate, self.duration, self.endDate];
}
@end

/** The text between two parts of a date, which is not there before the first one. */
static void append(NSMutableString *pattern, NSString *separator, NSString *part) {
  if (pattern.length > 0) {
    [pattern appendString:separator];
  }
  [pattern appendString:part];
}

static NSString *patternOf(NSISO8601DateFormatOptions options) {
  if ((options & (options - 1)) == 0) { // a single part alone gives nothing
    return @"";
  }
  BOOL week = (options & NSISO8601DateFormatWithWeekOfYear) != 0;
  NSString *dash = options & NSISO8601DateFormatWithDashSeparatorInDate ? @"-" : @"";
  NSMutableString *pattern = [NSMutableString string];
  if (options & NSISO8601DateFormatWithYear) {
    [pattern appendString:week ? @"YYYY" : @"yyyy"];
  }
  if (options & NSISO8601DateFormatWithMonth) {
    append(pattern, dash, @"MM");
  }
  if (week) {
    append(pattern, dash, @"'W'ww");
  }
  if (options & NSISO8601DateFormatWithDay) {
    append(pattern, dash, week ? @"ee" : options & NSISO8601DateFormatWithMonth ? @"dd" : @"DDD");
  }
  if (options & NSISO8601DateFormatWithTime) {
    append(pattern, options & NSISO8601DateFormatWithSpaceBetweenDateAndTime ? @" " : @"'T'",
           options & NSISO8601DateFormatWithColonSeparatorInTime ? @"HH:mm:ss" : @"HHmmss");
    if (options & NSISO8601DateFormatWithFractionalSeconds) {
      [pattern appendString:@".SSS"];
    }
  }
  if (options & NSISO8601DateFormatWithTimeZone) {
    [pattern appendString:options & NSISO8601DateFormatWithColonSeparatorInTimeZone ? @"XXXXX" : @"XXXX"];
  }
  return pattern;
}

@interface NSISO8601DateFormatter ()
@property (retain) NSDateFormatter *inner;
@end

@implementation NSISO8601DateFormatter
+ (NSString *)stringFromDate:(NSDate *)date timeZone:(NSTimeZone *)timeZone
               formatOptions:(NSISO8601DateFormatOptions)formatOptions {
  NSISO8601DateFormatter *formatter = [[self new] autorelease];
  formatter.timeZone = timeZone;
  formatter.formatOptions = formatOptions;
  return [formatter stringFromDate:date];
}
- (instancetype)init {
  if (self = [super init]) {
    self.inner = [[NSDateFormatter new] autorelease];
    // Where a week is that of the standard. The formatter takes that from its locale, not from its calendar.
    self.inner.locale = [[[NSLocale alloc] initWithLocaleIdentifier:@"en_GB"] autorelease];
    self.timeZone = nil;
    self.formatOptions = NSISO8601DateFormatWithInternetDateTime;
  }
  return self;
}
- (void)dealloc {
  [_inner release];
  [super dealloc];
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  if (self = [self init]) {
    self.timeZone = [coder decodeObjectOfClass:[NSTimeZone class] forKey:@"NS.timeZone"];
    self.formatOptions = [coder decodeIntegerForKey:@"NS.formatOptions"];
  }
  return self;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeObject:self.timeZone forKey:@"NS.timeZone"];
  [coder encodeInteger:self.formatOptions forKey:@"NS.formatOptions"];
}
- (id)copyWithZone:(NSZone *)zone {
  NSISO8601DateFormatter *copy = [[self.class allocWithZone:zone] init];
  copy.timeZone = self.timeZone;
  copy.formatOptions = self.formatOptions;
  return copy;
}
- (NSTimeZone *)timeZone {
  return self.inner.timeZone;
}
- (void)setTimeZone:(NSTimeZone *)timeZone {
  self.inner.timeZone = timeZone ?: [NSTimeZone timeZoneWithName:@"GMT"];
}
- (NSISO8601DateFormatOptions)formatOptions {
  return _formatOptions;
}
- (void)setFormatOptions:(NSISO8601DateFormatOptions)formatOptions {
  _formatOptions = formatOptions;
  self.inner.dateFormat = patternOf(formatOptions);
}
- (NSString *)stringFromDate:(NSDate *)date {
  return [self.inner stringFromDate:date];
}
- (NSDate *)dateFromString:(NSString *)string {
  return [self.inner dateFromString:string];
}
- (NSString *)stringForObjectValue:(id)object {
  return [object isKindOfClass:[NSDate class]] ? [self stringFromDate:object] : nil;
}
- (BOOL)getObjectValue:(id *)object forString:(NSString *)string errorDescription:(NSString **)error {
  *object = [self dateFromString:string];
  return *object != nil;
}
@end

static const NSCalendarUnit ALL_UNITS = NSCalendarUnitEra | NSCalendarUnitYear | NSCalendarUnitMonth | NSCalendarUnitDay |
    NSCalendarUnitHour | NSCalendarUnitMinute | NSCalendarUnitSecond | NSCalendarUnitNanosecond | NSCalendarUnitWeekday |
    NSCalendarUnitWeekdayOrdinal | NSCalendarUnitQuarter | NSCalendarUnitWeekOfMonth | NSCalendarUnitWeekOfYear |
    NSCalendarUnitYearForWeekOfYear | NSCalendarUnitCalendar | NSCalendarUnitTimeZone;

@implementation NSCalendar (NewerDates)
- (NSDateComponents *)componentsInTimeZone:(NSTimeZone *)timeZone fromDate:(NSDate *)date {
  NSCalendar *calendar = [[self copy] autorelease];
  calendar.timeZone = timeZone;
  return [calendar components:ALL_UNITS fromDate:date];
}
- (NSDateComponents *)components:(NSCalendarUnit)units fromDateComponents:(NSDateComponents *)from
                toDateComponents:(NSDateComponents *)to options:(NSCalendarOptions)options {
  return [self components:units fromDate:[from.calendar ?: self dateFromComponents:from]
                   toDate:[to.calendar ?: self dateFromComponents:to] options:options];
}
- (BOOL)date:(NSDate *)date matchesComponents:(NSDateComponents *)components {
  for (NSCalendarUnit unit = NSCalendarUnitEra; unit <= NSCalendarUnitNanosecond; unit <<= 1) {
    if (unit == 1 << 8) { // the week of former times
      continue;
    }
    NSInteger value = [components valueForComponent:unit];
    if (value != NSDateComponentUndefined && value != [self component:unit fromDate:date]) {
      return NO;
    }
  }
  return YES;
}
/** What the weekend is depends on the region. */
- (BOOL)isDateInWeekend:(NSDate *)date {
  NSString *zone = self.timeZone.name;
  UChar name[zone.length];
  [zone getCharacters:name range:NSMakeRange(0, zone.length)];
  UErrorCode status = U_ZERO_ERROR;
  void *calendar = ucal_open(name, (int32_t) zone.length, self.locale.localeIdentifier.UTF8String, 0, &status);
  UBool weekend = ucal_isWeekend(calendar, date.timeIntervalSince1970 * 1000, &status);
  ucal_close(calendar);
  return weekend;
}
- (NSDate *)startOfDay:(NSInteger)days from:(NSDate *)date {
  return [self startOfDayForDate:[self dateByAddingUnit:NSCalendarUnitDay value:days toDate:[self startOfDayForDate:date] options:0]];
}
- (BOOL)rangeOfWeekendStartDate:(NSDate **)start interval:(NSTimeInterval *)interval containingDate:(NSDate *)date {
  if (![self isDateInWeekend:date]) {
    return NO;
  }
  NSDate *first = [self startOfDayForDate:date], *next = [self startOfDay:1 from:date];
  for (NSDate *day; [self isDateInWeekend:day = [self startOfDay:-1 from:first]];) {
    first = day;
  }
  while ([self isDateInWeekend:next]) {
    next = [self startOfDay:1 from:next];
  }
  if (start) {
    *start = first;
  }
  if (interval) {
    *interval = [next timeIntervalSinceDate:first];
  }
  return YES;
}
- (BOOL)nextWeekendStartDate:(NSDate **)start interval:(NSTimeInterval *)interval options:(NSCalendarOptions)options
                   afterDate:(NSDate *)date {
  NSInteger step = options & NSCalendarSearchBackwards ? -1 : 1;
  NSDate *day = date;
  while ([self isDateInWeekend:day]) { // that one is not the next one
    day = [self startOfDay:step from:day];
  }
  while (![self isDateInWeekend:day]) {
    day = [self startOfDay:step from:day];
  }
  return [self rangeOfWeekendStartDate:start interval:interval containingDate:day];
}
@end
