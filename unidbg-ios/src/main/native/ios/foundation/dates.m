#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <unicode/utypes.h>

// What newer systems added to Foundation for dates, besides what is in foundation.m.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
#pragma clang diagnostic ignored "-Wunguarded-availability-new"
#pragma clang diagnostic ignored "-Wunguarded-availability"

/** The day in the year, which the calendars of iOS 7.1 do not know. */
#define DAY_OF_YEAR (1UL << 16)
#define UNDEFINED NSDateComponentUndefined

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

@implementation NSISO8601DateFormatter {
  CFDateFormatterRef _inner;
}
+ (NSString *)stringFromDate:(NSDate *)date timeZone:(NSTimeZone *)timeZone
               formatOptions:(NSISO8601DateFormatOptions)formatOptions {
  NSISO8601DateFormatter *formatter = [[self new] autorelease];
  formatter.timeZone = timeZone;
  formatter.formatOptions = formatOptions;
  return [formatter stringFromDate:date];
}
- (instancetype)init {
  if (self = [super init]) {
    self.formatOptions = NSISO8601DateFormatWithInternetDateTime;
  }
  return self;
}
- (void)dealloc {
  CFRelease(_inner);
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
  return [(NSTimeZone *) CFDateFormatterCopyProperty(_inner, kCFDateFormatterTimeZone) autorelease];
}
- (void)setTimeZone:(NSTimeZone *)timeZone {
  CFDateFormatterSetProperty(_inner, kCFDateFormatterTimeZone, timeZone ?: [NSTimeZone timeZoneWithName:@"GMT"]);
}
- (NSISO8601DateFormatOptions)formatOptions {
  return _formatOptions;
}
- (void)setFormatOptions:(NSISO8601DateFormatOptions)formatOptions {
  _formatOptions = formatOptions;
  NSTimeZone *timeZone = _inner ? self.timeZone : nil;
  if (_inner) {
    CFRelease(_inner);
  }
  _inner = CFDateFormatterCreateISO8601Formatter(NULL, (CFISO8601DateFormatOptions) formatOptions);
  self.timeZone = timeZone;
}
- (NSString *)stringFromDate:(NSDate *)date {
  return date ? [(NSString *) CFDateFormatterCreateStringWithDate(NULL, _inner, (CFDateRef) date) autorelease] : nil;
}
- (NSDate *)dateFromString:(NSString *)string {
  return string ? [(NSDate *) CFDateFormatterCreateDateFromString(NULL, _inner, (CFStringRef) string, NULL) autorelease] : nil;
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

/** What is looked for in the dates of a calendar. The days that fit are gone through in the direction of the search. */
@interface UniDbgDateSearch : NSObject {
@public
  NSCalendar *_calendar;
  NSDateComponents *_wanted;
  NSCalendarOptions _options;
  NSDate *_start;
  BOOL _backwards;
  NSCalendarUnit _dayUnit; // the smallest that is wanted of the units from the day on, or 0
}
@end

static const NSCalendarUnit kDayUnits[] = { NSCalendarUnitEra, NSCalendarUnitYear, NSCalendarUnitYearForWeekOfYear, NSCalendarUnitQuarter, NSCalendarUnitMonth,
    NSCalendarUnitWeekOfYear, NSCalendarUnitWeekOfMonth, DAY_OF_YEAR, NSCalendarUnitDay, NSCalendarUnitWeekday, NSCalendarUnitWeekdayOrdinal };
#define DAY_UNITS (sizeof(kDayUnits) / sizeof(*kDayUnits))
/** After so many years without a date there is none: a February 29 on a certain day of the week can take 40 years. */
#define YEARS_WITHOUT 41

@implementation UniDbgDateSearch
- (NSInteger)wanted:(NSCalendarUnit)unit {
  return unit == DAY_OF_YEAR ? _wanted.dayOfYear : [_wanted valueForComponent:unit];
}
- (NSDate *)date:(NSDate *)date plus:(NSInteger)value of:(NSCalendarUnit)unit {
  return [_calendar dateByAddingUnit:unit value:value toDate:date options:0];
}
- (NSDate *)startOf:(NSCalendarUnit)unit at:(NSDate *)date {
  NSDate *start = nil;
  [_calendar rangeOfUnit:unit startDate:&start interval:NULL forDate:date];
  return start;
}
/** The first day of the next unit, or the last one of the unit before. */
- (NSDate *)dayBeyond:(NSCalendarUnit)unit at:(NSDate *)day {
  NSDate *start = [self startOf:unit at:day];
  return [_calendar startOfDayForDate:_backwards ? [self date:start plus:-1 of:NSCalendarUnitDay] : [self date:start plus:1 of:unit]];
}
/** No date can have what is out of the range of its unit. */
- (BOOL)isPossible {
  static const NSCalendarUnit units[] = { NSCalendarUnitQuarter, NSCalendarUnitMonth, NSCalendarUnitWeekOfYear, NSCalendarUnitWeekOfMonth, NSCalendarUnitDay,
      NSCalendarUnitWeekday, NSCalendarUnitHour, NSCalendarUnitMinute, NSCalendarUnitSecond };
  BOOL any = NO;
  for (size_t i = 0; i < DAY_UNITS; i++) {
    any |= [self wanted:kDayUnits[i]] != UNDEFINED;
  }
  for (size_t i = 0; i < sizeof(units) / sizeof(*units); i++) {
    NSInteger value = [self wanted:units[i]];
    any |= value != UNDEFINED;
    if (value != UNDEFINED && units[i] != NSCalendarUnitQuarter && !NSLocationInRange((NSUInteger) value, [_calendar maximumRangeOfUnit:units[i]])) {
      return NO;
    }
  }
  return any || _wanted.nanosecond != UNDEFINED;
}
/** The next day from this one on that fits. missing is the month, by one of its days, when it has not as many days as wanted, and
    something is to be found instead. */
- (NSDate *)fittingDay:(NSDate *)day missing:(NSDate **)missing {
  NSDate *end = [self date:day plus:_backwards ? -YEARS_WITHOUT : YEARS_WITHOUT of:NSCalendarUnitYear];
  BOOL instead = !(_options & NSCalendarMatchStrictly) && _wanted.day != UNDEFINED && _wanted.weekday == UNDEFINED
      && _wanted.weekOfMonth == UNDEFINED && _wanted.weekOfYear == UNDEFINED;
  while (_backwards ? [day compare:end] > 0 : [day compare:end] < 0) {
    size_t i = 0;
    NSInteger wanted = UNDEFINED, value = 0;
    for (; i < DAY_UNITS; i++) {
      wanted = [self wanted:kDayUnits[i]];
      if (wanted != UNDEFINED && wanted != (value = [_calendar component:kDayUnits[i] fromDate:day])) {
        break;
      }
      if (kDayUnits[i] == NSCalendarUnitMonth && instead
          && _wanted.day > (NSInteger) [_calendar rangeOfUnit:NSCalendarUnitDay inUnit:NSCalendarUnitMonth forDate:day].length) {
        *missing = day;
        return nil;
      }
    }
    if (i == DAY_UNITS) {
      return day;
    }
    BOOL ahead = _backwards ? wanted < value : wanted > value;
    NSInteger distance = wanted - value;
    switch (kDayUnits[i]) {
      case NSCalendarUnitEra:
        return nil;
      case NSCalendarUnitYear:
      case NSCalendarUnitYearForWeekOfYear:
        if (!ahead) {
          return nil;
        }
        end = [self date:end plus:distance of:NSCalendarUnitYear];
        day = [self dayBeyond:kDayUnits[i] at:[self date:day plus:_backwards ? distance + 1 : distance - 1 of:NSCalendarUnitYear]];
        break;
      case NSCalendarUnitQuarter:
      case NSCalendarUnitMonth:
        day = [self dayBeyond:NSCalendarUnitMonth at:day];
        break;
      case NSCalendarUnitWeekOfYear:
      case NSCalendarUnitWeekOfMonth:
        day = [self dayBeyond:NSCalendarUnitWeekOfYear at:day];
        break;
      case NSCalendarUnitDay:
        day = ahead ? [_calendar startOfDayForDate:[self date:day plus:distance of:NSCalendarUnitDay]] : [self dayBeyond:NSCalendarUnitMonth at:day];
        break;
      default:
        day = [self dayBeyond:NSCalendarUnitDay at:day];
        break;
    }
  }
  return nil;
}
/** Seconds since midnight. What is not wanted is 0, or that of the start of the search. */
- (NSTimeInterval)time:(BOOL)likeStart {
  NSDateComponents *start = [_calendar components:NSCalendarUnitHour | NSCalendarUnitMinute | NSCalendarUnitSecond fromDate:_start];
  NSInteger hour = _wanted.hour != UNDEFINED ? _wanted.hour : likeStart ? start.hour : 0;
  NSInteger minute = _wanted.minute != UNDEFINED ? _wanted.minute : likeStart ? start.minute : 0;
  NSInteger second = _wanted.second != UNDEFINED ? _wanted.second : likeStart ? start.second : 0;
  return hour * 3600 + minute * 60 + second + (_wanted.nanosecond != UNDEFINED ? _wanted.nanosecond / 1e9 : 0);
}
- (NSDate *)day:(NSDate *)day at:(NSTimeInterval)time {
  NSInteger seconds = (NSInteger) time;
  return [[_calendar dateBySettingHour:seconds / 3600 minute:seconds / 60 % 60 second:seconds % 60 ofDate:day options:0]
      dateByAddingTimeInterval:time - seconds];
}
/** The wanted time on a day. exact is NO when the clocks are put forward over it, and nil the result when nothing is to be there instead. */
- (NSDate *)timeOn:(NSDate *)day exact:(BOOL *)exact {
  NSTimeInterval time = [self time:NO];
  NSDate *date = [self day:day at:time];
  NSTimeZone *zone = _calendar.timeZone;
  *exact = [_calendar component:NSCalendarUnitHour fromDate:date] == _wanted.hour;
  if (*exact) {
    NSDate *change = [zone nextDaylightSavingTimeTransitionAfterDate:[date dateByAddingTimeInterval:-1]];
    NSTimeInterval back = [zone secondsFromGMTForDate:date] - [zone secondsFromGMTForDate:change];
    NSDate *again = [date dateByAddingTimeInterval:back];
    if (_options & NSCalendarMatchLast && back > 0 && [change compare:again] != NSOrderedDescending
        && [_calendar component:NSCalendarUnitHour fromDate:again] == _wanted.hour) {
      return again;
    }
    return date;
  }
  if (_options & NSCalendarMatchStrictly) {
    return nil;
  }
  NSDate *change = [zone nextDaylightSavingTimeTransitionAfterDate:day];
  NSTimeInterval forward = [zone secondsFromGMTForDate:change] - [zone secondsFromGMTForDate:day];
  if (_options & NSCalendarMatchNextTimePreservingSmallerUnits) {
    return [day dateByAddingTimeInterval:time];
  }
  return _options & NSCalendarMatchPreviousTimePreservingSmallerUnits ? [day dateByAddingTimeInterval:time - forward] : change;
}
/** What to take when a month has not enough days. A day after its end is not before the start of the search in the same month. */
- (NSDate *)insteadIn:(NSDate *)month {
  if (_backwards && [[self startOf:NSCalendarUnitMonth at:month] isEqual:[self startOf:NSCalendarUnitMonth at:_start]]) {
    return nil;
  }
  NSDate *next = [self date:[self startOf:NSCalendarUnitMonth at:month] plus:1 of:NSCalendarUnitMonth];
  if (_options & NSCalendarMatchPreviousTimePreservingSmallerUnits) {
    return [self day:[self date:next plus:-1 of:NSCalendarUnitDay] at:[self time:YES]];
  }
  return _options & NSCalendarMatchNextTimePreservingSmallerUnits ? [self day:next at:[self time:YES]] : next;
}
/** The dates of one day when no hour is wanted: once an hour, a minute or a second. Returns whether the search is to end. */
- (BOOL)timesOn:(NSDate *)day usingBlock:(BOOL (^)(NSDate *date, BOOL exact))block {
  NSCalendarUnit unit = _wanted.minute != UNDEFINED ? NSCalendarUnitHour : _wanted.second != UNDEFINED ? NSCalendarUnitMinute : NSCalendarUnitSecond;
  NSTimeInterval step = unit == NSCalendarUnitHour ? 3600 : unit == NSCalendarUnitMinute ? 60 : 1;
  NSDate *end = [self startOfNext:day], *base = day;
  if ([_start compare:day] > 0 && [_start compare:end] < 0) {
    base = [self startOf:unit at:_start];
  } else if (_backwards) {
    base = [end dateByAddingTimeInterval:-step];
  }
  NSTimeInterval time = [self time:NO];
  for (; [base compare:day] >= 0 && [base compare:end] < 0; base = [base dateByAddingTimeInterval:_backwards ? -step : step]) {
    if (block([base dateByAddingTimeInterval:time], YES)) {
      return YES;
    }
  }
  return NO;
}
- (NSDate *)startOfNext:(NSDate *)day {
  return [_calendar startOfDayForDate:[self date:day plus:1 of:NSCalendarUnitDay]];
}
- (void)run:(void (^)(NSDate *date, BOOL exactMatch, BOOL *stop))found {
  if (![self isPossible]) {
    return;
  }
  __block NSDate *last = _start;
  BOOL (^candidate)(NSDate *, BOOL) = ^BOOL(NSDate *date, BOOL exact) {
    if (!date || [date compare:last] != (_backwards ? NSOrderedAscending : NSOrderedDescending)) {
      return NO;
    }
    [last autorelease];
    last = [date retain];
    BOOL stop = NO;
    found(date, exact, &stop);
    return stop;
  };
  [last retain];
  BOOL inDay = _wanted.minute != UNDEFINED || _wanted.second != UNDEFINED || _wanted.nanosecond != UNDEFINED;
  for (NSDate *day = [[_calendar startOfDayForDate:_start] retain]; ;) {
    NSAutoreleasePool *pool = [NSAutoreleasePool new];
    NSDate *missing = nil, *fitting = [self fittingDay:day missing:&missing], *next = nil;
    BOOL stop = !fitting && !missing;
    if (missing) {
      stop = candidate([self insteadIn:missing], NO);
      next = [self dayBeyond:NSCalendarUnitMonth at:missing];
    } else if (fitting) {
      NSCalendarUnit unit = _dayUnit == 0 || _dayUnit & (NSCalendarUnitWeekday | NSCalendarUnitWeekdayOrdinal | DAY_OF_YEAR) ? NSCalendarUnitDay : _dayUnit;
      if (_backwards && unit != NSCalendarUnitDay) { // it comes from the end
        fitting = [_calendar startOfDayForDate:[self startOf:unit at:fitting]];
      }
      if (_wanted.hour != UNDEFINED) {
        BOOL exact;
        NSDate *date = [self timeOn:fitting exact:&exact];
        stop = candidate(date, exact);
      } else {
        stop = inDay ? [self timesOn:fitting usingBlock:candidate] : candidate(fitting, YES);
      }
      next = [self dayBeyond:unit at:fitting];
    }
    [next retain];
    [day autorelease];
    [pool drain];
    if (stop) {
      [next release];
      break;
    }
    day = next;
  }
  [last release];
}
@end

@implementation NSCalendar (NewerSearch)
- (void)enumerateDatesStartingAfterDate:(NSDate *)start matchingComponents:(NSDateComponents *)components options:(NSCalendarOptions)options
                             usingBlock:(void (^)(NSDate *date, BOOL exactMatch, BOOL *stop))block {
  UniDbgDateSearch *search = [[UniDbgDateSearch new] autorelease];
  search->_calendar = self;
  search->_wanted = components;
  search->_options = options;
  search->_start = start;
  search->_backwards = (options & NSCalendarSearchBackwards) != 0;
  for (size_t i = 0; i < DAY_UNITS; i++) {
    if ([search wanted:kDayUnits[i]] != UNDEFINED) {
      search->_dayUnit = kDayUnits[i];
    }
  }
  [search run:block];
}
- (NSDate *)nextDateAfterDate:(NSDate *)date matchingComponents:(NSDateComponents *)components options:(NSCalendarOptions)options {
  __block NSDate *next = nil;
  [self enumerateDatesStartingAfterDate:date matchingComponents:components options:options usingBlock:^(NSDate *found, BOOL exact, BOOL *stop) {
    next = [found retain];
    *stop = YES;
  }];
  return [next autorelease];
}
- (NSDate *)nextDateAfterDate:(NSDate *)date matchingUnit:(NSCalendarUnit)unit value:(NSInteger)value options:(NSCalendarOptions)options {
  NSDateComponents *components = [[NSDateComponents new] autorelease];
  [components setValue:value forComponent:unit];
  return [self nextDateAfterDate:date matchingComponents:components options:options];
}
- (NSDate *)nextDateAfterDate:(NSDate *)date matchingHour:(NSInteger)hour minute:(NSInteger)minute second:(NSInteger)second
                      options:(NSCalendarOptions)options {
  NSDateComponents *components = [[NSDateComponents new] autorelease];
  components.hour = hour;
  components.minute = minute;
  components.second = second;
  return [self nextDateAfterDate:date matchingComponents:components options:options];
}
- (NSDate *)dateBySettingUnit:(NSCalendarUnit)unit value:(NSInteger)value ofDate:(NSDate *)date options:(NSCalendarOptions)options {
  return [self component:unit fromDate:date] == value ? date : [self nextDateAfterDate:date matchingUnit:unit value:value options:options];
}
- (NSDate *)dateWithEra:(NSInteger)era year:(NSInteger)year month:(NSInteger)month day:(NSInteger)day hour:(NSInteger)hour minute:(NSInteger)minute
                 second:(NSInteger)second nanosecond:(NSInteger)nanosecond {
  NSDateComponents *components = [[NSDateComponents new] autorelease];
  components.era = era;
  components.year = year;
  components.month = month;
  components.day = day;
  return [self date:components hour:hour minute:minute second:second nanosecond:nanosecond];
}
- (NSDate *)dateWithEra:(NSInteger)era yearForWeekOfYear:(NSInteger)year weekOfYear:(NSInteger)week weekday:(NSInteger)weekday hour:(NSInteger)hour
                 minute:(NSInteger)minute second:(NSInteger)second nanosecond:(NSInteger)nanosecond {
  NSDateComponents *components = [[NSDateComponents new] autorelease];
  components.era = era;
  components.yearForWeekOfYear = year;
  components.weekOfYear = week;
  components.weekday = weekday;
  return [self date:components hour:hour minute:minute second:second nanosecond:nanosecond];
}
- (NSDate *)date:(NSDateComponents *)day hour:(NSInteger)hour minute:(NSInteger)minute second:(NSInteger)second nanosecond:(NSInteger)nanosecond {
  day.hour = hour;
  day.minute = minute;
  day.second = second;
  day.nanosecond = nanosecond;
  return [self dateFromComponents:day];
}
#define GET(pointer, value) if (pointer) { *(pointer) = (value); }
- (void)getEra:(NSInteger *)era year:(NSInteger *)year month:(NSInteger *)month day:(NSInteger *)day fromDate:(NSDate *)date {
  NSDateComponents *components = [self components:NSCalendarUnitEra | NSCalendarUnitYear | NSCalendarUnitMonth | NSCalendarUnitDay fromDate:date];
  GET(era, components.era)
  GET(year, components.year)
  GET(month, components.month)
  GET(day, components.day)
}
- (void)getEra:(NSInteger *)era yearForWeekOfYear:(NSInteger *)year weekOfYear:(NSInteger *)week weekday:(NSInteger *)weekday fromDate:(NSDate *)date {
  NSDateComponents *components = [self components:NSCalendarUnitEra | NSCalendarUnitYearForWeekOfYear | NSCalendarUnitWeekOfYear | NSCalendarUnitWeekday
                                         fromDate:date];
  GET(era, components.era)
  GET(year, components.yearForWeekOfYear)
  GET(week, components.weekOfYear)
  GET(weekday, components.weekday)
}
- (void)getHour:(NSInteger *)hour minute:(NSInteger *)minute second:(NSInteger *)second nanosecond:(NSInteger *)nanosecond fromDate:(NSDate *)date {
  NSDateComponents *components = [self components:NSCalendarUnitHour | NSCalendarUnitMinute | NSCalendarUnitSecond | NSCalendarUnitNanosecond
                                         fromDate:date];
  GET(hour, components.hour)
  GET(minute, components.minute)
  GET(second, components.second)
  GET(nanosecond, components.nanosecond)
}
@end

@implementation NSDateComponents (NewerComponents)
- (NSInteger)dayOfYear {
  NSNumber *day = objc_getAssociatedObject(self, @selector(dayOfYear));
  return day ? day.integerValue : UNDEFINED;
}
- (void)setDayOfYear:(NSInteger)day {
  objc_setAssociatedObject(self, @selector(dayOfYear), @(day), OBJC_ASSOCIATION_RETAIN);
}
- (BOOL)isRepeatedDay {
  return [objc_getAssociatedObject(self, @selector(isRepeatedDay)) boolValue];
}
- (void)setRepeatedDay:(BOOL)repeated {
  objc_setAssociatedObject(self, @selector(isRepeatedDay), @(repeated), OBJC_ASSOCIATION_RETAIN);
}
@end
