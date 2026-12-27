#import "formatters.h"
#import <dlfcn.h>

// NSListFormatter, NSDateComponentsFormatter, NSRelativeDateTimeFormatter, NSDateIntervalFormatter and NSPersonNameComponents(Formatter).
// The texts come from the data of ICU 51, whose functions are not in the SDK; what it does not have is in texts.inc.

typedef struct UResourceBundle UResourceBundle;
typedef int UErrorCode;
static void *icu(const char *name) {
  return dlsym(RTLD_DEFAULT, name);
}
#define ICU(result, name, ...) ((result (*)(__VA_ARGS__)) icu(#name))

static const char *icu_locale(NSLocale *locale) {
  return [locale.localeIdentifier stringByReplacingOccurrencesOfString:@"-" withString:@"_"].UTF8String;
}
/** The bundles that a locale is looked up in, such as "zh_Hant_TW", "zh_Hant" and "root". */
static NSArray *bundles(NSLocale *locale) {
  UErrorCode status = 0;
  UResourceBundle *bundle = ICU(UResourceBundle *, ures_open, const char *, const char *, UErrorCode *)(NULL, icu_locale(locale), &status);
  NSString *name = @(ICU(const char *, ures_getLocaleInternal, UResourceBundle *, UErrorCode *)(bundle, &status));
  ICU(void, ures_close, UResourceBundle *)(bundle);
  NSMutableArray *names = [NSMutableArray new];
  while (![name isEqualToString:@"root"]) {
    [names addObject:name];
    NSRange last = [name rangeOfString:@"_" options:NSBackwardsSearch];
    name = last.length && ![name isEqualToString:@"zh_Hant"] ? [name substringToIndex:last.location] : @"root";
  }
  [names addObject:name];
  return names;
}
/** A text of the locale, such as "units/day/other". The function of ICU with a fallback takes a number that is not a key for an index. */
static NSString *icu_text(NSLocale *locale, NSString *path) {
  for (NSString *name in bundles(locale)) {
    UErrorCode status = 0;
    UResourceBundle *bundle = ICU(UResourceBundle *, ures_openDirect, const char *, const char *, UErrorCode *)(NULL, name.UTF8String, &status);
    for (NSString *key in [path componentsSeparatedByString:@"/"]) {
      bundle = ICU(UResourceBundle *, ures_getByKey, UResourceBundle *, const char *, UResourceBundle *, UErrorCode *)(bundle, key.UTF8String, bundle, &status);
    }
    int length = 0;
    const unichar *text = ICU(const unichar *, ures_getString, UResourceBundle *, int *, UErrorCode *)(bundle, &length, &status);
    NSString *result = status > 0 ? nil : [NSString stringWithCharacters:text length:length];
    ICU(void, ures_close, UResourceBundle *)(bundle);
    if (result) {
      return result;
    }
  }
  return nil;
}
/** Which of the forms a number takes, as "one", "few" or "other". */
static NSString *plural(NSLocale *locale, double number) {
  UErrorCode status = 0;
  void *rules = ICU(void *, uplrules_open, const char *, UErrorCode *)(icu_locale(locale), &status);
  unichar word[16];
  int length = ICU(int, uplrules_select, void *, double, unichar *, int, UErrorCode *)(rules, number, word, 16, &status);
  ICU(void, uplrules_close, void *)(rules);
  return [NSString stringWithCharacters:word length:length];
}
/** Puts the values into the places of a pattern such as "{0}, {1}". */
static NSString *fill(NSString *pattern, NSArray *values) {
  NSMutableString *text = [NSMutableString new];
  NSArray *parts = [pattern componentsSeparatedByString:@"{"];
  [text appendString:parts[0]];
  for (NSUInteger i = 1; i < parts.count; i++) {
    [text appendString:values[[parts[i] integerValue]]];
    [text appendString:[parts[i] substringFromIndex:2]];
  }
  return text;
}
static NSString *join(NSLocale *locale, NSArray *texts) {
  NSUInteger count = texts.count;
  if (count < 2) {
    return count ? texts[0] : @"";
  }
  NSString *text = texts[0];
  for (NSUInteger i = 1; i < count; i++) {
    NSString *place = count == 2 ? @"2" : i == count - 1 ? @"end" : i == 1 ? @"start" : @"middle";
    text = fill(icu_text(locale, [@"listPattern/standard/" stringByAppendingString:place]), @[text, texts[i]]);
  }
  return text;
}
static NSString *language(NSLocale *locale) {
  NSString *language = [locale objectForKey:NSLocaleLanguageCode];
  NSString *country = [locale objectForKey:NSLocaleCountryCode];
  BOOL traditional = [[locale objectForKey:NSLocaleScriptCode] isEqualToString:@"Hant"] || [@[@"TW", @"HK", @"MO"] containsObject:country ?: @""];
  return [language isEqualToString:@"zh"] && traditional ? @"zh_Hant" : language;
}
static BOOL one_of(NSString *word, NSString *words) {
  return [[words componentsSeparatedByString:@" "] containsObject:word];
}

@implementation NSListFormatter {
  NSLocale *own;
}
- (NSLocale *)locale {
  return own ?: NSLocale.autoupdatingCurrentLocale;
}
- (void)setLocale:(NSLocale *)locale {
  own = [locale copy];
}
+ (NSString *)localizedStringByJoiningStrings:(NSArray<NSString *> *)strings {
  return join(NSLocale.currentLocale, strings);
}
- (NSString *)stringFromItems:(NSArray *)items {
  NSMutableArray *texts = [NSMutableArray new];
  for (id item in items) {
    NSString *text = self.itemFormatter ? [self.itemFormatter stringForObjectValue:item]
        : [item respondsToSelector:@selector(descriptionWithLocale:)] ? [item descriptionWithLocale:self.locale] : [item description];
    if (!text) {
      return nil;
    }
    [texts addObject:text];
  }
  return join(self.locale, texts);
}
- (NSString *)stringForObjectValue:(id)object {
  return [object isKindOfClass:NSArray.class] ? [self stringFromItems:object] : nil;
}
SETTINGS(@"locale", @"itemFormatter")
@end

enum { YEAR, MONTH, WEEK, DAY, HOUR, MINUTE, SECOND, KINDS };
static const NSCalendarUnit kinds[] = {
    NSCalendarUnitYear, NSCalendarUnitMonth, NSCalendarUnitWeekOfMonth, NSCalendarUnitDay, NSCalendarUnitHour, NSCalendarUnitMinute, NSCalendarUnitSecond
};
static NSString *const names[] = { @"year", @"month", @"week", @"day", @"hour", @"minute", @"second" };
static const NSCalendarUnit all_kinds = NSCalendarUnitYear | NSCalendarUnitMonth | NSCalendarUnitWeekOfMonth | NSCalendarUnitDay
    | NSCalendarUnitHour | NSCalendarUnitMinute | NSCalendarUnitSecond;

/** The date after the first values, up to the one of this kind. */
static NSDate *after(NSCalendar *calendar, NSDate *from, const NSInteger values[KINDS], int last) {
  NSDateComponents *parts = [NSDateComponents new];
  parts.year = values[YEAR];
  parts.month = last >= MONTH ? values[MONTH] : 0;
  parts.day = (last >= WEEK ? values[WEEK] * 7 : 0) + (last >= DAY ? values[DAY] : 0);
  parts.hour = last >= HOUR ? values[HOUR] : 0;
  parts.minute = last >= MINUTE ? values[MINUTE] : 0;
  parts.second = last >= SECOND ? values[SECOND] : 0;
  return [calendar dateByAddingComponents:parts toDate:from options:0];
}
/** The time between two dates in these units. Weeks are made from days, since the old calendar cannot count them. */
static void difference(NSCalendar *calendar, NSCalendarUnit units, NSDate *from, NSDate *to, NSInteger values[KINDS]) {
  memset(values, 0, KINDS * sizeof *values);
  if (units & NSCalendarUnitWeekOfMonth) {
    NSCalendarUnit larger = units & (NSCalendarUnitYear | NSCalendarUnitMonth);
    NSDateComponents *parts = [calendar components:larger | NSCalendarUnitDay fromDate:from toDate:to options:0];
    values[YEAR] = larger & NSCalendarUnitYear ? parts.year : 0;
    values[MONTH] = larger & NSCalendarUnitMonth ? parts.month : 0;
    values[WEEK] = parts.day / 7;
    from = after(calendar, from, values, WEEK);
    units &= NSCalendarUnitDay | NSCalendarUnitHour | NSCalendarUnitMinute | NSCalendarUnitSecond;
  }
  NSDateComponents *parts = [calendar components:units fromDate:from toDate:to options:0];
  const NSInteger found[KINDS] = { parts.year, parts.month, 0, parts.day, parts.hour, parts.minute, parts.second };
  for (int i = 0; i < KINDS; i++) {
    values[i] = units & kinds[i] ? found[i] : values[i];
  }
}

#define NOW(language, word) @language: @word,
#define UNITS(...)
static NSString *word_for_now(NSLocale *locale) {
  NSDictionary *words = @{
#include "texts.inc"
  };
  return words[language(locale)] ?: @"now";
}
#undef NOW
#undef UNITS
#define NOW(language, word)
#define UNITS(language, ...) @language: @[STRINGS(__VA_ARGS__)],
#define STRINGS(a, b, c, d, e, f, g) @a, @b, @c, @d, @e, @f, @g
/** The narrow and the short names of units, NULL for a language that has none here. */
static NSArray *short_units(NSLocale *locale) {
  NSDictionary *units = @{
#include "texts.inc"
  };
  return units[language(locale)];
}

static NSNumberFormatter *number_formatter(NSLocale *locale, NSNumberFormatterStyle style) {
  NSNumberFormatter *formatter = [NSNumberFormatter new];
  formatter.locale = locale;
  formatter.numberStyle = style;
  return formatter;
}

@implementation NSDateComponentsFormatter {
  NSCalendar *own;
}
- (instancetype)init {
  self = [super init];
  _zeroFormattingBehavior = NSDateComponentsFormatterZeroFormattingBehaviorDefault;
  return self;
}
- (NSCalendar *)calendar {
  return own ?: NSCalendar.autoupdatingCurrentCalendar;
}
- (void)setCalendar:(NSCalendar *)calendar {
  own = [calendar copy];
}
- (NSLocale *)locale {
  return self.calendar.locale ?: NSLocale.currentLocale;
}

/** A number with its unit in the style. The number is negative or has a sign only for the first one. */
- (NSString *)text:(NSInteger)value kind:(int)kind style:(NSDateComponentsFormatterUnitsStyle)style negative:(BOOL)negative {
  NSLocale *locale = [self locale];
  NSNumberFormatter *formatter = number_formatter(locale, style == NSDateComponentsFormatterUnitsStyleSpellOut ? NSNumberFormatterSpellOutStyle : NSNumberFormatterDecimalStyle);
  NSString *number = [formatter stringFromNumber:@(negative ? -value : value)];
  if (negative && value == 0) {
    number = [@"-" stringByAppendingString:number];
  }
  NSString *form = plural(locale, value);
  BOOL full = style == NSDateComponentsFormatterUnitsStyleFull || style == NSDateComponentsFormatterUnitsStyleSpellOut;
  NSArray *table = full ? nil : short_units(locale);
  if (!table) {
    NSString *group = full ? @"units" : @"unitsShort";
    NSString *pattern = icu_text(locale, [NSString stringWithFormat:@"%@/%@/%@", group, names[kind], form]) ?: icu_text(locale, [NSString stringWithFormat:@"%@/%@/other", group, names[kind]]);
    return fill(pattern, @[number]);
  }
  int index = [form isEqualToString:plural(locale, 1)] ? 0 : [form isEqualToString:plural(locale, 2)] ? 1 : 2;
  NSArray *patterns = [table[kind] componentsSeparatedByString:@"|"];
  NSString *narrow = patterns[index], *pattern = patterns[3 + index];
  if (style == NSDateComponentsFormatterUnitsStyleAbbreviated || style == NSDateComponentsFormatterUnitsStylePositional) {
    pattern = narrow;
  } else if (style == NSDateComponentsFormatterUnitsStyleBrief && [narrow rangeOfString:@" "].location == NSNotFound && ![language(locale) isEqualToString:@"fr"]) {
    pattern = [pattern stringByReplacingOccurrencesOfString:@" " withString:@""];
  }
  return [pattern stringByReplacingOccurrencesOfString:@"%" withString:number];
}
- (NSString *)joined:(NSArray *)texts {
  NSString *code = [[self locale] objectForKey:NSLocaleLanguageCode];
  BOOL full = _unitsStyle == NSDateComponentsFormatterUnitsStyleFull || _unitsStyle == NSDateComponentsFormatterUnitsStyleSpellOut;
  BOOL narrow = !full && _unitsStyle != NSDateComponentsFormatterUnitsStyleShort;
  if ([code isEqualToString:@"zh"] || ([code isEqualToString:@"ja"] && narrow)) {
    return [texts componentsJoinedByString:@""];
  } else if (narrow || one_of(code, @"ja ko") || ([code isEqualToString:@"ru"] && texts.count == 2)) {
    return [texts componentsJoinedByString:@" "];
  } else if (one_of(code, @"en ru") || (!full && ([code isEqualToString:@"de"] ? texts.count == 2 : [code isEqualToString:@"es"] ? texts.count > 2 : !one_of(code, @"de es fr it pt")))) {
    return [texts componentsJoinedByString:@", "];
  }
  return join([self locale], texts);
}

/** The time of the day as with a clock, the rest in front of it with narrow names. */
- (NSString *)positional:(const NSInteger *)values shown:(const BOOL *)shown negative:(BOOL)negative {
  int first = -1, last = -1, count = 0;
  for (int i = HOUR; i < KINDS; i++) {
    if (shown[i]) {
      first = first == -1 ? i : first;
      last = i;
      count++;
    }
  }
  BOOL clock = count > 1 && last - first == count - 1, pad = (_zeroFormattingBehavior & NSDateComponentsFormatterZeroFormattingBehaviorPad) != 0;
  BOOL alone = count == 1 && !_includesApproximationPhrase && !_includesTimeRemainingPhrase;
  NSMutableArray *texts = [NSMutableArray new];
  for (int i = 0; i < KINDS; i++) {
    if (i < HOUR && shown[i]) {
      [texts addObject:[self text:values[i] kind:i style:NSDateComponentsFormatterUnitsStylePositional negative:negative && texts.count == 0]];
      alone = NO;
    } else if (shown[i] && !clock && !alone) {
      [texts addObject:[self text:values[i] kind:i style:NSDateComponentsFormatterUnitsStylePositional negative:negative && texts.count == 0]];
    }
  }
  if (clock || alone) {
    NSNumberFormatter *formatter = number_formatter([self locale], NSNumberFormatterDecimalStyle);
    NSMutableArray *digits = [NSMutableArray new];
    for (int i = first; i <= last; i++) {
      formatter.minimumIntegerDigits = i > first || pad ? 2 : 1;
      [digits addObject:[formatter stringFromNumber:@(values[i])]];
    }
    NSString *time = [digits componentsJoinedByString:@":"];
    [texts addObject:negative && texts.count == 0 ? [@"-" stringByAppendingString:time] : time];
  }
  return [texts componentsJoinedByString:@" "];
}

- (NSString *)stringFromDate:(NSDate *)startDate toDate:(NSDate *)endDate {
  NSCalendarUnit units = _allowedUnits ?: all_kinds;
  if (units & ~all_kinds) {
    return nil;
  }
  BOOL positional = _unitsStyle == NSDateComponentsFormatterUnitsStylePositional;
  int first = 0, last = SECOND;
  while (!(units & kinds[first])) {
    first++;
  }
  while (!(units & kinds[last])) {
    last--;
  }
  for (int i = first; positional && i <= last; i++) {
    if (!(units & kinds[i])) {
      [NSException raise:NSInvalidArgumentException format:@"Specifying positional units with gaps is ambiguous, and therefore unsupported"];
    }
  }
  NSCalendar *calendar = self.calendar;
  NSInteger values[KINDS];
  difference(calendar, units, startDate, endDate, values);

  // One day, hour or minute and hardly more is told in the next smaller unit.
  for (int i = DAY; _collapsesLargestUnit && i < SECOND; i++) {
    static const double seconds[KINDS] = { [DAY] = 86400, [HOUR] = 3600, [MINUTE] = 60 };
    double passed = fabs([endDate timeIntervalSinceDate:startDate]);
    if (labs(values[i]) == 1 && units & kinds[i + 1] && passed >= seconds[i] && passed < seconds[i] * 1.1) {
      units &= ~kinds[i];
      difference(calendar, units, startDate, endDate, values);
      break;
    }
  }

  // Units that are too many are rounded into the last one that stays, which can go on into the ones above it.
  int end = last, kept = -1;
  NSInteger count = 0;
  for (int i = first; _maximumUnitCount > 0 && i <= last; i++) {
    if (values[i] == 0) {
      continue;
    } else if (count++ < _maximumUnitCount) {
      kept = i;
      continue;
    }
    end = i - 1;
    NSInteger next[KINDS];
    memcpy(next, values, sizeof next);
    next[kept] += values[kept] < 0 ? -1 : 1;
    NSDate *exact = after(calendar, startDate, values, SECOND), *below = after(calendar, startDate, values, kept), *above = after(calendar, startDate, next, kept);
    BOOL up = fabs([exact timeIntervalSinceDate:below]) * 2 >= fabs([above timeIntervalSinceDate:below]);
    difference(calendar, units, startDate, up ? above : below, values);
    break;
  }

  NSDateComponentsFormatterZeroFormattingBehavior zero = _zeroFormattingBehavior;
  if (zero == NSDateComponentsFormatterZeroFormattingBehaviorDefault) {
    zero = positional ? NSDateComponentsFormatterZeroFormattingBehaviorDropLeading : NSDateComponentsFormatterZeroFormattingBehaviorDropAll;
  }
  BOOL shown[KINDS] = {0}, negative = NO, any = NO;
  int largest = -1, smallest = -1;
  for (int i = first; i <= end; i++) {
    shown[i] = (units & kinds[i]) != 0;
    if (values[i] != 0) {
      largest = largest == -1 ? i : largest;
      smallest = i;
      negative |= values[i] < 0;
      values[i] = labs(values[i]);
    }
  }
  for (int i = first; i <= end; i++) {
    BOOL middle = zero & NSDateComponentsFormatterZeroFormattingBehaviorDropMiddle && i != end;
    if (values[i] == 0 && (middle || (zero & NSDateComponentsFormatterZeroFormattingBehaviorDropLeading && (i < largest || largest == -1))
        || (zero & NSDateComponentsFormatterZeroFormattingBehaviorDropTrailing && i > smallest))) {
      shown[i] = NO;
    }
    any |= shown[i];
  }
  shown[end] |= !any;

  NSString *text;
  if (positional) {
    text = [self positional:values shown:shown negative:negative];
  } else {
    NSMutableArray *texts = [NSMutableArray new];
    for (int i = first; i <= end; i++) {
      if (shown[i]) {
        [texts addObject:[self text:values[i] kind:i style:_unitsStyle negative:negative && texts.count == 0]];
      }
    }
    text = [self joined:texts];
  }
  text = _includesTimeRemainingPhrase ? [text stringByAppendingString:@" remaining"] : text;
  return _includesApproximationPhrase ? [@"About " stringByAppendingString:text] : text;
}
- (NSString *)stringFromTimeInterval:(NSTimeInterval)ti {
  NSDate *reference = _referenceDate ?: [NSDate date];
  // Without the part below a second, which would be lost or added by the sum of the two
  reference = [NSDate dateWithTimeIntervalSinceReferenceDate:floor(reference.timeIntervalSinceReferenceDate)];
  return [self stringFromDate:reference toDate:[reference dateByAddingTimeInterval:trunc(ti)]];
}
- (NSString *)stringFromDateComponents:(NSDateComponents *)components {
  NSDate *reference = _referenceDate ?: [NSDate date];
  reference = [NSDate dateWithTimeIntervalSinceReferenceDate:floor(reference.timeIntervalSinceReferenceDate)];
  const NSInteger given[KINDS] = { components.year, components.month, components.weekOfMonth, components.day, components.hour, components.minute, components.second };
  NSInteger values[KINDS];
  for (int i = 0; i < KINDS; i++) {
    values[i] = given[i] == NSDateComponentUndefined ? 0 : given[i];
  }
  return [self stringFromDate:reference toDate:after(self.calendar, reference, values, SECOND)];
}
+ (NSString *)localizedStringFromDateComponents:(NSDateComponents *)components unitsStyle:(NSDateComponentsFormatterUnitsStyle)unitsStyle {
  NSDateComponentsFormatter *formatter = [self new];
  formatter.unitsStyle = unitsStyle;
  const NSInteger given[KINDS] = { components.year, components.month, components.weekOfMonth, components.day, components.hour, components.minute, components.second };
  for (int i = 0; i < KINDS; i++) {
    formatter.allowedUnits |= given[i] == NSDateComponentUndefined ? 0 : kinds[i];
  }
  return [formatter stringFromDateComponents:components];
}
- (NSString *)stringForObjectValue:(id)object {
  return [object isKindOfClass:NSDateComponents.class] ? [self stringFromDateComponents:object] : nil;
}
- (BOOL)getObjectValue:(out id *)object forString:(NSString *)string errorDescription:(out NSString **)error {
  return NO;
}
SETTINGS(@"unitsStyle", @"allowedUnits", @"zeroFormattingBehavior", @"calendar", @"referenceDate", @"allowsFractionalUnits", @"maximumUnitCount",
         @"collapsesLargestUnit", @"includesApproximationPhrase", @"includesTimeRemainingPhrase", @"formattingContext")
@end

@implementation NSRelativeDateTimeFormatter {
  NSCalendar *ownCalendar;
  NSLocale *ownLocale;
}
- (NSCalendar *)calendar {
  return ownCalendar ?: NSCalendar.autoupdatingCurrentCalendar;
}
- (void)setCalendar:(NSCalendar *)calendar {
  ownCalendar = [calendar copy];
}
- (NSLocale *)locale {
  return ownLocale ?: NSLocale.autoupdatingCurrentLocale;
}
- (void)setLocale:(NSLocale *)locale {
  ownLocale = [locale copy];
}
/** The data has texts that begin a sentence. */
- (NSString *)cased:(NSString *)text {
  NSString *first = [text substringToIndex:1];
  first = _formattingContext == NSFormattingContextBeginningOfSentence ? [first uppercaseStringWithLocale:self.locale] : [first lowercaseStringWithLocale:self.locale];
  return [first stringByAppendingString:[text substringFromIndex:1]];
}
- (NSString *)text:(NSInteger)value kind:(int)kind {
  NSLocale *locale = self.locale;
  if (_dateTimeStyle == NSRelativeDateTimeFormatterStyleNamed) {
    NSString *name = kind == SECOND && value == 0 ? word_for_now(locale)
        : icu_text(locale, [NSString stringWithFormat:@"fields/%@/relative/%ld", names[kind], (long) value]);
    if (name) {
      return [self cased:name];
    }
  }
  NSNumberFormatterStyle style = _unitsStyle == NSRelativeDateTimeFormatterUnitsStyleSpellOut ? NSNumberFormatterSpellOutStyle : NSNumberFormatterDecimalStyle;
  NSString *number = [number_formatter(locale, style) stringFromNumber:@(labs(value))];
  BOOL abbreviated = _unitsStyle == NSRelativeDateTimeFormatterUnitsStyleAbbreviated;
  if ([language(locale) isEqualToString:@"en"] && (abbreviated || (_unitsStyle == NSRelativeDateTimeFormatterUnitsStyleShort && kind != DAY))) {
    NSString *unit = [(abbreviated ? @"y mo w d h m s" : @" yr.| mo.| wk.|| hr.| min.| sec.") componentsSeparatedByString:abbreviated ? @" " : @"|"][kind];
    return [self cased:[NSString stringWithFormat:value < 0 ? @"%@%@ ago" : @"in %@%@", number, unit]];
  }
  if (kind == SECOND && [language(locale) isEqualToString:@"zh"] && (abbreviated || _unitsStyle == NSRelativeDateTimeFormatterUnitsStyleShort)) {
    return [number stringByAppendingString:value < 0 ? @"秒前" : @"秒后"];
  }
  NSString *group = [NSString stringWithFormat:@"units/%@-%@", names[kind], value < 0 ? @"past" : @"future"];
  NSString *pattern = icu_text(locale, [NSString stringWithFormat:@"%@/%@", group, plural(locale, labs(value))]) ?: icu_text(locale, [group stringByAppendingString:@"/other"]);
  return [self cased:fill(pattern, @[number])];
}
- (NSString *)localizedStringFromDateComponents:(NSDateComponents *)dateComponents {
  const NSInteger given[KINDS] = { dateComponents.year, dateComponents.month, dateComponents.weekOfMonth, dateComponents.day, dateComponents.hour, dateComponents.minute, dateComponents.second };
  int set = -1;
  for (int i = 0; i < KINDS; i++) {
    if (given[i] != NSDateComponentUndefined) {
      if (given[i] != 0) {
        return [self text:given[i] kind:i];
      }
      set = i;
    }
  }
  return set == -1 ? nil : [self text:0 kind:set];
}
- (NSString *)localizedStringForDate:(NSDate *)date relativeToDate:(NSDate *)reference {
  NSInteger values[KINDS];
  difference(self.calendar, all_kinds, reference, date, values);
  int kind = 0;
  while (kind < SECOND && values[kind] == 0) {
    kind++;
  }
  return [self text:values[kind] kind:kind];
}
- (NSString *)localizedStringFromTimeInterval:(NSTimeInterval)timeInterval {
  NSDate *now = [NSDate dateWithTimeIntervalSinceReferenceDate:floor(NSDate.timeIntervalSinceReferenceDate)];
  return [self localizedStringForDate:[now dateByAddingTimeInterval:trunc(timeInterval)] relativeToDate:now];
}
- (NSString *)stringForObjectValue:(id)object {
  return [object isKindOfClass:NSDate.class] ? [self localizedStringForDate:object relativeToDate:[NSDate date]] : nil;
}
SETTINGS(@"dateTimeStyle", @"unitsStyle", @"formattingContext", @"calendar", @"locale")
@end

@implementation NSDateIntervalFormatter {
  NSLocale *ownLocale;
  NSCalendar *ownCalendar;
  NSTimeZone *ownZone;
  NSString *ownTemplate;
}
- (instancetype)init {
  self = [super init];
  _dateStyle = NSDateIntervalFormatterShortStyle;
  _timeStyle = NSDateIntervalFormatterShortStyle;
  return self;
}
- (NSLocale *)locale {
  return ownLocale ?: NSLocale.autoupdatingCurrentLocale;
}
- (void)setLocale:(NSLocale *)locale {
  ownLocale = [locale copy];
}
- (NSCalendar *)calendar {
  return ownCalendar ?: NSCalendar.autoupdatingCurrentCalendar;
}
- (void)setCalendar:(NSCalendar *)calendar {
  ownCalendar = [calendar copy];
}
- (NSTimeZone *)timeZone {
  return ownZone ?: NSTimeZone.defaultTimeZone;
}
- (void)setTimeZone:(NSTimeZone *)timeZone {
  ownZone = [timeZone copy];
}
/** A style takes the place of a template that was set before. */
- (void)setDateStyle:(NSDateIntervalFormatterStyle)dateStyle {
  _dateStyle = dateStyle;
  ownTemplate = nil;
}
- (void)setTimeStyle:(NSDateIntervalFormatterStyle)timeStyle {
  _timeStyle = timeStyle;
  ownTemplate = nil;
}
- (NSDateFormatter *)formatterWithDateStyle:(NSDateIntervalFormatterStyle)dateStyle timeStyle:(NSDateIntervalFormatterStyle)timeStyle {
  NSDateFormatter *formatter = [NSDateFormatter new];
  formatter.locale = self.locale;
  formatter.calendar = self.calendar;
  formatter.timeZone = self.timeZone;
  formatter.dateStyle = (NSDateFormatterStyle) dateStyle;
  formatter.timeStyle = (NSDateFormatterStyle) timeStyle;
  return formatter;
}
- (NSString *)dateTemplate {
  return ownTemplate ?: [self formatterWithDateStyle:_dateStyle timeStyle:_timeStyle].dateFormat;
}
- (void)setDateTemplate:(NSString *)dateTemplate {
  ownTemplate = [dateTemplate copy];
}
- (NSString *)format:(NSString *)skeleton from:(NSDate *)from to:(NSDate *)to {
  // The letter for the usual hours of the locale is not known to the old function.
  BOOL half = [[NSDateFormatter dateFormatFromTemplate:@"j" options:0 locale:self.locale] rangeOfString:@"a"].location != NSNotFound;
  skeleton = [skeleton stringByReplacingOccurrencesOfString:@"j" withString:half ? @"h" : @"H"];
  NSMutableDictionary *parts = [[NSLocale componentsFromLocaleIdentifier:self.locale.localeIdentifier] mutableCopy];
  if (![self.calendar.calendarIdentifier isEqualToString:NSCalendarIdentifierGregorian]) {
    parts[@"calendar"] = self.calendar.calendarIdentifier;
  }
  NSString *zone = self.timeZone.name;
  unichar pattern[skeleton.length], name[zone.length], text[512];
  [skeleton getCharacters:pattern range:NSMakeRange(0, skeleton.length)];
  [zone getCharacters:name range:NSMakeRange(0, zone.length)];
  UErrorCode status = 0;
  void *formatter = ICU(void *, udtitvfmt_open, const char *, const unichar *, int, const unichar *, int, UErrorCode *)(
      [NSLocale localeIdentifierFromComponents:parts].UTF8String, pattern, (int) skeleton.length, name, (int) zone.length, &status);
  int length = ICU(int, udtitvfmt_format, void *, double, double, unichar *, int, void *, UErrorCode *)(
      formatter, from.timeIntervalSince1970 * 1000, to.timeIntervalSince1970 * 1000, text, 512, NULL, &status);
  ICU(void, udtitvfmt_close, void *)(formatter);
  return status > 0 ? nil : [NSString stringWithCharacters:text length:length];
}
- (NSString *)stringFromDate:(NSDate *)fromDate toDate:(NSDate *)toDate {
  if (ownTemplate) {
    return [self format:ownTemplate from:fromDate to:toDate];
  }
  NSString *const dates[] = { @"", @"yMd", @"yMMMd", @"yMMMMd", @"yMMMMEEEEd" }, *const times[] = { @"", @"jm", @"jms", @"jmsz", @"jmszzzz" };
  if (!_dateStyle || (!_timeStyle && _dateStyle != NSDateIntervalFormatterShortStyle)) {
    return _dateStyle || _timeStyle ? [self format:[dates[_dateStyle] stringByAppendingString:times[_timeStyle]] from:fromDate to:toDate] : @"";
  }
  // The templates have neither a short date, often with a year of two digits, nor a day with two times that have seconds.
  NSDateFormatter *formatter = [self formatterWithDateStyle:_dateStyle timeStyle:_timeStyle], *day = [self formatterWithDateStyle:_dateStyle timeStyle:NSDateIntervalFormatterNoStyle];
  NSString *from = [formatter stringFromDate:fromDate], *to = [formatter stringFromDate:toDate];
  if ([from isEqualToString:to]) {
    return from;
  } else if ([[day stringFromDate:fromDate] isEqualToString:[day stringFromDate:toDate]]) {
    NSString *time = [[self formatterWithDateStyle:NSDateIntervalFormatterNoStyle timeStyle:_timeStyle] stringFromDate:fromDate];
    return [from stringByReplacingOccurrencesOfString:time withString:[self format:times[_timeStyle] from:fromDate to:toDate]];
  }
  return fill(icu_text(self.locale, @"calendar/gregorian/intervalFormats/fallback"), @[from, to]);
}
- (NSString *)stringFromDateInterval:(NSDateInterval *)dateInterval {
  return [self stringFromDate:dateInterval.startDate toDate:dateInterval.endDate];
}
- (NSString *)stringForObjectValue:(id)object {
  return [object isKindOfClass:NSDateInterval.class] ? [self stringFromDateInterval:object] : nil;
}
SETTINGS(@"locale", @"calendar", @"timeZone", @"dateTemplate", @"dateStyle", @"timeStyle")
@end

/** What an archive has a name in. */
@interface _NSPersonNameComponentsData : NSObject <NSSecureCoding> {
@public
  NSMutableDictionary *parts;
}
@end
#define NAME_PARTS @[@"namePrefix", @"givenName", @"middleName", @"familyName", @"nameSuffix", @"nickname", @"phoneticRepresentation"]
@implementation _NSPersonNameComponentsData
- (instancetype)init {
  self = [super init];
  parts = [NSMutableDictionary new];
  return self;
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  for (NSString *name in NAME_PARTS) {
    [coder encodeObject:parts[name] forKey:[@"NS." stringByAppendingString:name]];
  }
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  self = [self init];
  for (NSString *name in NAME_PARTS) {
    Class class = [name isEqualToString:@"phoneticRepresentation"] ? NSPersonNameComponents.class : NSString.class;
    [parts setValue:[coder decodeObjectOfClass:class forKey:[@"NS." stringByAppendingString:name]] forKey:name];
  }
  return self;
}
@end

#define PART(name, setter, Type) \
- (Type)name { \
  return data->parts[@#name]; \
} \
- (void)setter:(Type)value { \
  [data->parts setValue:[value copy] forKey:@#name]; \
}
@implementation NSPersonNameComponents {
  _NSPersonNameComponentsData *data;
}
- (instancetype)init {
  self = [super init];
  data = [_NSPersonNameComponentsData new];
  return self;
}
PART(namePrefix, setNamePrefix, NSString *)
PART(givenName, setGivenName, NSString *)
PART(middleName, setMiddleName, NSString *)
PART(familyName, setFamilyName, NSString *)
PART(nameSuffix, setNameSuffix, NSString *)
PART(nickname, setNickname, NSString *)
PART(phoneticRepresentation, setPhoneticRepresentation, NSPersonNameComponents *)
- (id)copyWithZone:(NSZone *)zone {
  NSPersonNameComponents *copy = [[self class] new];
  [copy->data->parts setDictionary:data->parts];
  return copy;
}
- (BOOL)isEqual:(id)object {
  return [object isKindOfClass:NSPersonNameComponents.class] && [((NSPersonNameComponents *) object)->data->parts isEqual:data->parts];
}
- (NSUInteger)hash {
  return self.givenName.hash ^ self.familyName.hash;
}
- (NSString *)description {
  return [NSString stringWithFormat:@"<%@: %p> {givenName = %@, familyName = %@, middleName = %@, namePrefix = %@, nameSuffix = %@, nickname = %@ phoneticRepresentation = %@ }",
          self.class, self, self.givenName, self.familyName, self.middleName, self.namePrefix, self.nameSuffix, self.nickname, self.phoneticRepresentation];
}
+ (BOOL)supportsSecureCoding {
  return YES;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeObject:data forKey:@"NS.nameComponentsPrivate"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  self = [super init];
  data = [coder decodeObjectOfClass:_NSPersonNameComponentsData.class forKey:@"NS.nameComponentsPrivate"];
  return self;
}
@end

static BOOL in_ranges(NSString *text, const unichar *ranges) {
  for (NSUInteger i = 0; i < text.length; i++) {
    unichar c = [text characterAtIndex:i];
    const unichar *range = ranges;
    while (*range && !(c >= range[0] && c <= range[1])) {
      range += 2;
    }
    if (!*range) {
      return NO;
    }
  }
  return text.length > 0;
}
static BOOL hangul(NSString *text) {
  return in_ranges(text, (const unichar[]) { 0x1100, 0x11ff, 0xac00, 0xd7a3, 0 });
}
static BOOL han(NSString *text) {
  return in_ranges(text, (const unichar[]) { 0x3400, 0x4dbf, 0x4e00, 0x9fff, 0xf900, 0xfaff, 0x3005, 0x3005, 0 });
}
/** Names of these are written without a space, the family first. */
static BOOL east_asian(NSString *text) {
  return in_ranges(text, (const unichar[]) { 0x1100, 0x11ff, 0xac00, 0xd7a3, 0x3400, 0x4dbf, 0x4e00, 0x9fff, 0xf900, 0xfaff, 0x3005, 0x3005, 0x3040, 0x30ff, 0 });
}

@implementation NSPersonNameComponentsFormatter {
  NSLocale *own;
}
- (NSLocale *)locale {
  return own ?: NSLocale.autoupdatingCurrentLocale;
}
- (void)setLocale:(NSLocale *)locale {
  own = [locale copy];
}
+ (NSString *)localizedStringFromPersonNameComponents:(NSPersonNameComponents *)components style:(NSPersonNameComponentsFormatterStyle)nameFormatStyle options:(NSPersonNameComponentsFormatterOptions)nameOptions {
  NSPersonNameComponentsFormatter *formatter = [self new];
  formatter.style = nameFormatStyle;
  formatter.phonetic = (nameOptions & NSPersonNameComponentsFormatterPhonetic) != 0;
  return [formatter stringFromPersonNameComponents:components];
}
/** Pairs of the kind of a part and its text, in the order in which they are shown. */
- (NSArray *)partsOf:(NSPersonNameComponents *)name delimiter:(NSString **)delimiter {
  NSString *given = name.givenName, *family = name.familyName;
  NSString *both = [given ?: @"" stringByAppendingString:family ?: @""];
  BOOL asian = east_asian(both), familyFirst = asian || one_of([self.locale objectForKey:NSLocaleLanguageCode], @"hu ja ko vi yue zh");
  *delimiter = asian && !_phonetic ? @"" : @" ";
  NSMutableArray *parts = [NSMutableArray new];
  void (^add)(NSString *, NSString *) = ^(NSString *kind, NSString *text) {
    if (text.length) {
      [parts addObject:@[kind, text]];
    }
  };
  if (both.length == 0 && _style != NSPersonNameComponentsFormatterStyleMedium && _style != NSPersonNameComponentsFormatterStyleDefault) {
    add(NSPersonNameComponentNickname, name.nickname);
  } else if (_style == NSPersonNameComponentsFormatterStyleShort && name.nickname) {
    add(NSPersonNameComponentNickname, name.nickname);
  } else if (_style == NSPersonNameComponentsFormatterStyleShort && !asian) {
    add(given ? NSPersonNameComponentGivenName : NSPersonNameComponentFamilyName, given ?: family);
  } else if (_style == NSPersonNameComponentsFormatterStyleAbbreviated && asian) {
    BOOL useGiven = !family || (given && hangul(both));
    add(useGiven ? NSPersonNameComponentGivenName : NSPersonNameComponentFamilyName, useGiven ? given : family);
  } else {
    // Of a name in two scripts, such as "三 Smith", nothing is shortened.
    BOOL mixed = given && family && east_asian(given) != east_asian(family);
    BOOL initials = _style == NSPersonNameComponentsFormatterStyleAbbreviated && !mixed, everything = _style == NSPersonNameComponentsFormatterStyleLong;
    if (initials) {
      *delimiter = @"";
      NSString *(^initial)(NSString *) = ^(NSString *text) {
        return text.length ? [[text substringWithRange:[text rangeOfComposedCharacterSequenceAtIndex:0]] uppercaseStringWithLocale:self.locale] : nil;
      };
      given = initial(given);
      family = initial(family);
    }
    add(NSPersonNameComponentPrefix, everything ? name.namePrefix : nil);
    if (familyFirst) {
      add(NSPersonNameComponentFamilyName, family);
    }
    add(NSPersonNameComponentGivenName, given);
    add(NSPersonNameComponentMiddleName, everything ? name.middleName : nil);
    if (!familyFirst) {
      add(NSPersonNameComponentFamilyName, family);
    }
    add(NSPersonNameComponentSuffix, everything ? name.nameSuffix : nil);
  }
  return parts;
}
- (NSAttributedString *)annotatedStringFromPersonNameComponents:(NSPersonNameComponents *)components {
  NSString *delimiter;
  NSArray *parts = [self partsOf:_phonetic ? components.phoneticRepresentation : components delimiter:&delimiter];
  NSMutableAttributedString *text = [NSMutableAttributedString new];
  for (NSArray *part in parts) {
    if (text.length && delimiter.length) {
      [text appendAttributedString:[[NSAttributedString alloc] initWithString:delimiter attributes:@{ NSPersonNameComponentKey: NSPersonNameComponentDelimiter }]];
    }
    [text appendAttributedString:[[NSAttributedString alloc] initWithString:part[1] attributes:@{ NSPersonNameComponentKey: part[0] }]];
  }
  return text;
}
- (NSString *)stringFromPersonNameComponents:(NSPersonNameComponents *)components {
  return [self annotatedStringFromPersonNameComponents:components].string;
}
- (NSString *)stringForObjectValue:(id)object {
  return [object isKindOfClass:NSPersonNameComponents.class] ? [self stringFromPersonNameComponents:object] : nil;
}

static BOOL is_title(NSString *word, NSString *titles) {
  return one_of([[word stringByReplacingOccurrencesOfString:@"." withString:@""] lowercaseString], titles);
}
/** A name of one word in characters: the family is the first one, or two if there is a family of two characters. */
static void split_characters(NSString *word, NSPersonNameComponents *name) {
  BOOL two = word.length > 2 && one_of([word substringToIndex:2], @"欧阳 歐陽 司马 司馬 上官 诸葛 諸葛 东方 東方 皇甫 尉迟 尉遲 公孙 公孫 慕容 令狐 司徒 夏侯 端木 独孤 獨孤 南宫 南宮 西门 西門 百里 申屠 宇文 长孙 長孫 남궁 황보 제갈 선우 독고 사공");
  // A longer one is most often Japanese, where nothing tells how long the family is.
  if (word.length < 2 || (word.length > 3 && !two)) {
    name.givenName = word;
    return;
  }
  name.familyName = [word substringToIndex:two ? 2 : 1];
  name.givenName = [word substringFromIndex:two ? 2 : 1];
}
- (NSPersonNameComponents *)personNameComponentsFromString:(NSString *)string {
  if ([string rangeOfCharacterFromSet:NSCharacterSet.letterCharacterSet].location == NSNotFound) {
    return nil;
  }
  NSPersonNameComponents *name = [NSPersonNameComponents new];
  for (NSString *marks in @[@"()", @"\"\"", @"“”", @"（）"]) {
    NSRange open = [string rangeOfString:[marks substringToIndex:1]];
    NSRange close = [string rangeOfString:[marks substringFromIndex:1] options:NSBackwardsSearch];
    if (open.length && close.length && close.location > open.location + 1) {
      name.nickname = [string substringWithRange:NSMakeRange(open.location + 1, close.location - open.location - 1)];
      string = [string stringByReplacingCharactersInRange:NSUnionRange(open, close) withString:@" "];
    }
  }
  NSString *const prefixes = @"dr mr mrs ms miss mx prof sir madam rev hon fr herr frau sr sra mme mlle";
  NSString *const suffixes = @"jr sr ii iii iv phd md dds esq mba jd dvm cpa rn";
  NSMutableArray *halves = [NSMutableArray new];
  for (NSString *half in [string componentsSeparatedByString:@","]) {
    NSArray *all = [half componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    [halves addObject:[[all filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"length > 0"]] mutableCopy]];
  }
  NSMutableArray *words = halves[0], *before = [NSMutableArray new], *behind = [NSMutableArray new];
  for (NSUInteger i = 1; i < halves.count; i++) {
    NSArray *half = halves[i];
    if (half.count == 1 && is_title(half[0], suffixes)) {
      [behind addObjectsFromArray:half];
    } else if (half.count) {
      // "Lovelace, Ada": the family stands in front
      name.familyName = [words componentsJoinedByString:@" "];
      words = [half mutableCopy];
    }
  }
  while (words.count > 1 && is_title(words[0], prefixes)) {
    [before addObject:words[0]];
    [words removeObjectAtIndex:0];
  }
  while (words.count > 1 && is_title(words.lastObject, suffixes)) {
    [behind insertObject:words.lastObject atIndex:0];
    [words removeLastObject];
  }
  name.namePrefix = before.count ? [before componentsJoinedByString:@" "] : nil;
  name.nameSuffix = behind.count ? [behind componentsJoinedByString:@" "] : nil;
  if (words.count == 0) {
    return name;
  }
  NSString *first = words[0];
  if (words.count == 1 && !name.familyName) {
    if (han(first) || hangul(first)) {
      split_characters(first, name);
    } else if (before.count) {
      name.familyName = first;
    } else {
      name.givenName = first;
    }
    return name;
  } else if (words.count == 2 && east_asian([words componentsJoinedByString:@""])) {
    name.familyName = first;
    name.givenName = words[1];
    return name;
  }
  name.givenName = first;
  NSUInteger end = words.count;
  if (!name.familyName) {
    // Small words such as "van" and "de la" belong to the family.
    NSUInteger start = end - 1;
    while (start > 1 && one_of([words[start - 1] lowercaseString], @"van von der den de del della di da dos das du la le los las bin ibn al el ter ten zu af av")) {
      start--;
    }
    name.familyName = [[words subarrayWithRange:NSMakeRange(start, end - start)] componentsJoinedByString:@" "];
    end = start;
  }
  if (end > 1) {
    name.middleName = [[words subarrayWithRange:NSMakeRange(1, end - 1)] componentsJoinedByString:@" "];
  }
  return name;
}
- (BOOL)getObjectValue:(out id *)object forString:(NSString *)string errorDescription:(out NSString **)error {
  NSPersonNameComponents *name = [self personNameComponentsFromString:string];
  if (object) {
    *object = name;
  }
  if (!name && error) {
    *error = @"Person's name could not be detected";
  }
  return name != nil;
}
SETTINGS(@"style", @"phonetic", @"locale")
@end
