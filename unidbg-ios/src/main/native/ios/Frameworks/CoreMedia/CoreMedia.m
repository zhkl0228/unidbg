#import "CoreMedia.h"

// CMTime and CMTimeRange, which answer as those of macOS 26 do. Where that rounds twice, so do these.

const CMTime kCMTimeInvalid = {0, 0, 0, 0};
const CMTime kCMTimeIndefinite = {0, 0, kCMTimeFlags_Valid | kCMTimeFlags_Indefinite, 0};
const CMTime kCMTimePositiveInfinity = {0, 0, kCMTimeFlags_Valid | kCMTimeFlags_PositiveInfinity, 0};
const CMTime kCMTimeNegativeInfinity = {0, 0, kCMTimeFlags_Valid | kCMTimeFlags_NegativeInfinity, 0};
const CMTime kCMTimeZero = {0, 1, kCMTimeFlags_Valid, 0};
const CMTimeRange kCMTimeRangeZero = {{0, 1, kCMTimeFlags_Valid, 0}, {0, 1, kCMTimeFlags_Valid, 0}};
const CMTimeRange kCMTimeRangeInvalid = {{0, 0, 0, 0}, {0, 0, 0, 0}};

const CFStringRef kCMTimeValueKey = CFSTR("value");
const CFStringRef kCMTimeScaleKey = CFSTR("timescale");
const CFStringRef kCMTimeEpochKey = CFSTR("epoch");
const CFStringRef kCMTimeFlagsKey = CFSTR("flags");
const CFStringRef kCMTimeRangeStartKey = CFSTR("start");
const CFStringRef kCMTimeRangeDurationKey = CFSTR("duration");

/** The timescale of a result whose own would be too large. */
#define FINE_TIMESCALE 1000000000

// The products of a value and a timescale need more than 64 bits
#if __LP64__
typedef __int128 wide_t;
#else
typedef int64_t wide_t;
#endif

static Boolean is_valid(CMTime time) {
  return (time.flags & kCMTimeFlags_Valid) != 0;
}

static Boolean is_numeric(CMTime time) {
  return (time.flags & (kCMTimeFlags_Valid | kCMTimeFlags_ImpliedValueFlagsMask)) == kCMTimeFlags_Valid;
}

static CMTime infinity(Boolean negative) {
  return negative ? kCMTimeNegativeInfinity : kCMTimePositiveInfinity;
}

static Boolean fits(wide_t value) {
  return value == (int64_t) value;
}

/** What to add to a quotient that was cut off, for the sign and the size of its remainder. */
static int rounding(wide_t remainder, wide_t divisor, CMTimeRoundingMethod method, Boolean finer) {
  if (remainder == 0) {
    return 0;
  }
  Boolean negative = (remainder < 0) != (divisor < 0);
  int away = negative ? -1 : 1;
  switch (method) {
    case kCMTimeRoundingMethod_RoundHalfAwayFromZero: {
      wide_t twice = remainder * 2;
      return (twice < 0 ? -twice : twice) >= (divisor < 0 ? -divisor : divisor) ? away : 0;
    }
    case kCMTimeRoundingMethod_RoundAwayFromZero:
      return away;
    case kCMTimeRoundingMethod_QuickTime:
      return finer ? away : 0;
    case kCMTimeRoundingMethod_RoundTowardPositiveInfinity:
      return negative ? 0 : 1;
    case kCMTimeRoundingMethod_RoundTowardNegativeInfinity:
      return negative ? -1 : 0;
    default:
      return 0;
  }
}

static wide_t scaled(CMTime time, int32_t timescale, CMTimeRoundingMethod method, CMTimeFlags *flags) {
  wide_t product = (wide_t) time.value * timescale;
  wide_t value = product / time.timescale, remainder = product % time.timescale;
  *flags |= time.flags;
  if (remainder != 0) {
    *flags |= kCMTimeFlags_HasBeenRounded;
    value += rounding(remainder, time.timescale, method, timescale > time.timescale);
    if (value == 0 && product < 0 && method == kCMTimeRoundingMethod_QuickTime) {
      value = -1;
    }
  }
  return value;
}

static wide_t common_divisor(wide_t a, wide_t b) {
  while (b != 0) {
    wide_t remainder = a % b;
    a = b;
    b = remainder;
  }
  return a < 0 ? -a : a;
}

CMTime CMTimeMakeWithEpoch(CMTimeValue value, CMTimeScale timescale, CMTimeEpoch epoch) {
  return timescale > 0 ? (CMTime) {value, timescale, kCMTimeFlags_Valid, epoch} : kCMTimeInvalid;
}

CMTime CMTimeMake(CMTimeValue value, CMTimeScale timescale) {
  return CMTimeMakeWithEpoch(value, timescale, 0);
}

Float64 CMTimeGetSeconds(CMTime time) {
  if (is_numeric(time)) {
    return time.value / (Float64) time.timescale;
  }
  if (!is_valid(time) || (time.flags & kCMTimeFlags_Indefinite)) {
    return __builtin_nan("");
  }
  return (time.flags & kCMTimeFlags_PositiveInfinity) ? __builtin_inf() : -__builtin_inf();
}

CMTime CMTimeMakeWithSeconds(Float64 seconds, int32_t preferredTimescale) {
  if (preferredTimescale <= 0) {
    return kCMTimeInvalid;
  }
  for (int32_t timescale = preferredTimescale; timescale > 0; timescale /= 2) {
    Float64 value = seconds * timescale;
    if (!(__builtin_fabs(value) >= 0x1p63)) {
      CMTime time = CMTimeMake(value == value ? (int64_t) value : 0, timescale);
      if (CMTimeGetSeconds(time) != seconds) {
        time.flags |= kCMTimeFlags_HasBeenRounded;
      }
      return time;
    }
  }
  return infinity(seconds < 0);
}

CMTime CMTimeConvertScale(CMTime time, int32_t newTimescale, CMTimeRoundingMethod method) {
  if (!is_numeric(time)) {
    return time;
  }
  if (newTimescale <= 0) {
    return kCMTimeInvalid;
  }
  CMTimeFlags flags = 0;
  wide_t value = scaled(time, newTimescale, method, &flags);
  return fits(value) ? (CMTime) {(int64_t) value, newTimescale, flags, time.epoch} : infinity(value < 0);
}

/** The place of a time in the order: the infinite past, numbers, unknown, the infinite future, invalid. */
static int rank(CMTime time) {
  if (!is_valid(time)) {
    return 4;
  }
  if (time.flags & kCMTimeFlags_PositiveInfinity) {
    return 3;
  }
  if (time.flags & kCMTimeFlags_NegativeInfinity) {
    return 0;
  }
  return (time.flags & kCMTimeFlags_Indefinite) ? 2 : 1;
}

int32_t CMTimeCompare(CMTime time1, CMTime time2) {
  int first = rank(time1), second = rank(time2);
  if (first != second || first != 1) {
    return (first > second) - (first < second);
  }
  if (time1.epoch != time2.epoch) {
    return time1.epoch < time2.epoch ? -1 : 1;
  }
  wide_t left = (wide_t) time1.value * time2.timescale, right = (wide_t) time2.value * time1.timescale;
  return (left > right) - (left < right);
}

/** The timescale that both times can have without a loss, or the finest one. */
static int32_t common_timescale(CMTime time1, CMTime time2) {
  int64_t common = time1.timescale / (int64_t) common_divisor(time1.timescale, time2.timescale) * time2.timescale;
  return common > INT32_MAX ? FINE_TIMESCALE : (int32_t) common;
}

/** The sum of a time and another one or, with a sign of -1, the difference. */
static CMTime add(CMTime lhs, CMTime rhs, int sign) {
  if (!is_valid(lhs) || !is_valid(rhs)) {
    return kCMTimeInvalid;
  }
  if (!is_numeric(lhs) || !is_numeric(rhs)) {
    CMTimeFlags both = kCMTimeFlags_PositiveInfinity | kCMTimeFlags_NegativeInfinity;
    Boolean first = (lhs.flags & both) != 0, second = (rhs.flags & both) != 0;
    Boolean first_negative = (lhs.flags & kCMTimeFlags_NegativeInfinity) != 0;
    Boolean second_negative = ((rhs.flags & kCMTimeFlags_NegativeInfinity) != 0) != (sign < 0);
    if (first && second) {
      return first_negative == second_negative ? infinity(first_negative) : kCMTimeInvalid;
    }
    return first || second ? infinity(first ? first_negative : second_negative) : kCMTimeIndefinite;
  }
  if (lhs.epoch != rhs.epoch && lhs.epoch != 0 && rhs.epoch != 0) {
    return kCMTimeInvalid;
  }
  CMTimeEpoch epoch = lhs.epoch == rhs.epoch ? 0 : lhs.epoch + rhs.epoch;
  if (rhs.value == 0 && (lhs.value != 0 || sign < 0)) { // whose timescale does not matter
    rhs.timescale = lhs.timescale;
  } else if (lhs.value == 0) {
    lhs.timescale = rhs.timescale;
  }
  wide_t sum = 0;
  for (int32_t timescale = common_timescale(lhs, rhs); timescale > 0; timescale /= 2) {
    CMTimeFlags flags = 0;
    wide_t first = scaled(lhs, timescale, kCMTimeRoundingMethod_RoundHalfAwayFromZero, &flags);
    wide_t second = scaled(rhs, timescale, kCMTimeRoundingMethod_RoundHalfAwayFromZero, &flags);
    sum = first + sign * second;
    if (fits(first) && fits(second) && fits(sum)) {
      return (CMTime) {(int64_t) sum, timescale, flags, epoch};
    }
  }
  return infinity(sum < 0);
}

CMTime CMTimeAdd(CMTime lhs, CMTime rhs) {
  return add(lhs, rhs, 1);
}

CMTime CMTimeSubtract(CMTime lhs, CMTime rhs) {
  return add(lhs, rhs, -1);
}

/** The product with a time that is no number. */
static CMTime signed_time(CMTime time, Boolean negative) {
  if (!is_valid(time)) {
    return kCMTimeInvalid;
  }
  return (time.flags & kCMTimeFlags_Indefinite) ? kCMTimeIndefinite : infinity(((time.flags & kCMTimeFlags_NegativeInfinity) != 0) != negative);
}

static CMTime multiply(CMTime time, int64_t multiplier) {
  wide_t product = 0;
  for (int32_t timescale = time.timescale; timescale > 0; timescale /= 2) {
    CMTimeFlags flags = 0;
    wide_t value = scaled(time, timescale, kCMTimeRoundingMethod_RoundHalfAwayFromZero, &flags);
    product = value * multiplier;
    if (fits(product)) {
      return (CMTime) {(int64_t) product, timescale, flags, time.epoch};
    }
  }
  return infinity(product < 0);
}

CMTime CMTimeMultiply(CMTime time, int32_t multiplier) {
  return is_numeric(time) ? multiply(time, multiplier) : signed_time(time, multiplier < 0);
}

CMTime CMTimeMultiplyByFloat64(CMTime time, Float64 multiplier) {
  if (!is_numeric(time)) {
    return signed_time(time, !(multiplier >= 0));
  }
  if (multiplier != multiplier) {
    return kCMTimeInvalid;
  }
  int32_t wanted = time.timescale < FINE_TIMESCALE && multiplier != __builtin_trunc(multiplier) ? FINE_TIMESCALE : time.timescale;
  Float64 product = 0;
  for (int32_t timescale = wanted; timescale > 0; timescale /= 2) {
    CMTimeFlags flags = 0;
    wide_t value = scaled(time, timescale, kCMTimeRoundingMethod_RoundHalfAwayFromZero, &flags);
    product = value * multiplier;
    if (fits(value) && __builtin_fabs(product) < 0x1p63) {
      if (timescale != wanted || __builtin_fabs(product) > 0x1p51) { // with so large a product a Float64 has hardly any digits left
        flags |= kCMTimeFlags_HasBeenRounded;
      }
      return (CMTime) {(int64_t) (product + __builtin_copysign(0.5, product)), timescale, flags, time.epoch};
    }
  }
  return infinity(product < 0);
}

CMTime CMTimeMultiplyByRatio(CMTime time, int32_t multiplier, int32_t divisor) {
  if (!is_numeric(time)) {
    Boolean unknown = !is_valid(time) || (time.flags & kCMTimeFlags_Indefinite);
    return multiplier == 0 && !unknown ? kCMTimeInvalid : signed_time(time, (multiplier < 0) != (divisor < 0));
  }
  if (divisor == 0) {
    return multiplier == 0 || time.value == 0 ? kCMTimeInvalid : infinity((multiplier < 0) != (CMTimeCompare(time, kCMTimeZero) < 0));
  }
  if (multiplier == 0 || time.value == 0) {
    time.value = 0;
    return time;
  }
  int64_t common = (int64_t) common_divisor(multiplier, divisor) * (divisor < 0 ? -1 : 1);
  int64_t factors[] = {time.value, multiplier / common}, divisors[] = {time.timescale, divisor / common};
  static const int cancelled[][2] = {{0, 1}, {1, 0}, {0, 0}}; // one after the other, as far as it takes
  for (int i = 0; i < 3 && (divisors[0] * divisors[1] > INT32_MAX || !fits((wide_t) factors[0] * factors[1])); i++) {
    int64_t *factor = &factors[cancelled[i][0]], *by = &divisors[cancelled[i][1]];
    common = (int64_t) common_divisor(*factor, *by);
    *factor /= common;
    *by /= common;
  }
  wide_t value = (wide_t) factors[0] * factors[1], result = 0;
  int64_t wanted = divisors[0] * divisors[1];
  for (int32_t timescale = wanted > INT32_MAX || !fits(value) ? FINE_TIMESCALE : (int32_t) wanted; timescale > 0; timescale /= 2) {
    CMTimeFlags flags = time.flags;
    wide_t product = value * timescale, remainder = product % wanted;
    result = product / wanted + rounding(remainder, wanted, kCMTimeRoundingMethod_RoundHalfAwayFromZero, false);
    if (remainder != 0) {
      flags |= kCMTimeFlags_HasBeenRounded;
    }
    if (fits(result)) {
      return (CMTime) {(int64_t) result, timescale, flags, time.epoch};
    }
  }
  return infinity(result < 0);
}

CMTime CMTimeMinimum(CMTime time1, CMTime time2) {
  return CMTimeCompare(time1, time2) < 0 ? time1 : time2;
}

CMTime CMTimeMaximum(CMTime time1, CMTime time2) {
  return CMTimeCompare(time1, time2) >= 0 ? time1 : time2;
}

CMTime CMTimeAbsoluteValue(CMTime time) {
  if (is_numeric(time)) {
    time.value = time.value < 0 ? -(uint64_t) time.value : time.value;
    return time;
  }
  return (time.flags & kCMTimeFlags_NegativeInfinity) ? kCMTimePositiveInfinity : time;
}

static CFDictionaryRef copy_dictionary(CFAllocatorRef allocator, const CFStringRef *keys, CFTypeRef *values, CFIndex count) {
  CFDictionaryRef dictionary = CFDictionaryCreate(allocator, (const void **) keys, values, count, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  for (CFIndex i = 0; i < count; i++) {
    CFRelease(values[i]);
  }
  return dictionary;
}

CFDictionaryRef CMTimeCopyAsDictionary(CMTime time, CFAllocatorRef allocator) {
  CFStringRef keys[] = {kCMTimeValueKey, kCMTimeScaleKey, kCMTimeEpochKey, kCMTimeFlagsKey};
  CFTypeRef values[] = {
    CFNumberCreate(allocator, kCFNumberSInt64Type, &time.value), CFNumberCreate(allocator, kCFNumberSInt32Type, &time.timescale),
    CFNumberCreate(allocator, kCFNumberSInt64Type, &time.epoch), CFNumberCreate(allocator, kCFNumberSInt32Type, &time.flags)
  };
  return copy_dictionary(allocator, keys, values, 4);
}

static Boolean get_number(CFDictionaryRef dictionary, CFStringRef key, CFNumberType type, void *value) {
  CFTypeRef number = CFDictionaryGetValue(dictionary, key);
  return number && CFGetTypeID(number) == CFNumberGetTypeID() && CFNumberGetValue(number, type, value);
}

CMTime CMTimeMakeFromDictionary(CFDictionaryRef dictionary) {
  CMTime time;
  return dictionary && get_number(dictionary, kCMTimeValueKey, kCFNumberSInt64Type, &time.value) &&
      get_number(dictionary, kCMTimeScaleKey, kCFNumberSInt32Type, &time.timescale) &&
      get_number(dictionary, kCMTimeEpochKey, kCFNumberSInt64Type, &time.epoch) &&
      get_number(dictionary, kCMTimeFlagsKey, kCFNumberSInt32Type, &time.flags) ? time : kCMTimeInvalid;
}

CFStringRef CMTimeCopyDescription(CFAllocatorRef allocator, CMTime time) {
  switch (rank(time)) {
    case 0:
      return CFStringCreateCopy(allocator, CFSTR("{-INFINITY}"));
    case 2:
      return CFStringCreateCopy(allocator, CFSTR("{INDEFINITE}"));
    case 3:
      return CFStringCreateCopy(allocator, CFSTR("{+INFINITY}"));
    case 4:
      return CFStringCreateCopy(allocator, CFSTR("{INVALID}"));
  }
  CFMutableStringRef description = CFStringCreateMutable(allocator, 0);
  CFStringAppendFormat(description, NULL, CFSTR("{%lld/%d = %.3f"), time.value, time.timescale, CMTimeGetSeconds(time));
  if (time.epoch != 0) {
    CFStringAppendFormat(description, NULL, CFSTR(", epoch=%lld"), time.epoch);
  }
  CFStringAppend(description, (time.flags & kCMTimeFlags_HasBeenRounded) ? CFSTR(", rounded}") : CFSTR("}"));
  return description;
}

static void show(CFStringRef description) {
  CFShow(description);
  CFRelease(description);
}

void CMTimeShow(CMTime time) {
  show(CMTimeCopyDescription(NULL, time));
}

CMTimeRange CMTimeRangeMake(CMTime start, CMTime duration) {
  return duration.epoch == 0 ? (CMTimeRange) {start, duration} : kCMTimeRangeInvalid;
}

CMTime CMTimeRangeGetEnd(CMTimeRange range) {
  return CMTimeAdd(range.start, range.duration);
}

CMTimeRange CMTimeRangeFromTimeToTime(CMTime start, CMTime end) {
  return CMTimeCompare(end, start) < 0 ? kCMTimeRangeInvalid : CMTimeRangeMake(start, CMTimeSubtract(end, start));
}

Boolean CMTimeRangeEqual(CMTimeRange range1, CMTimeRange range2) {
  return CMTimeCompare(range1.start, range2.start) == 0 && CMTimeCompare(range1.duration, range2.duration) == 0;
}

Boolean CMTimeRangeContainsTime(CMTimeRange range, CMTime time) {
  return CMTimeCompare(time, range.start) >= 0 && CMTimeCompare(time, CMTimeRangeGetEnd(range)) < 0;
}

static Boolean is_between(CMTime time, CMTime start, CMTime end) {
  return CMTimeCompare(time, start) >= 0 && CMTimeCompare(time, end) <= 0;
}

Boolean CMTimeRangeContainsTimeRange(CMTimeRange range, CMTimeRange otherRange) {
  CMTime end = CMTimeRangeGetEnd(range);
  return range.start.epoch == otherRange.start.epoch && CMTimeCompare(range.start, end) < 0 && CMTimeRangeContainsTime(range, otherRange.start) && is_between(CMTimeRangeGetEnd(otherRange), range.start, end);
}

CMTimeRange CMTimeRangeGetUnion(CMTimeRange range, CMTimeRange otherRange) {
  if (range.start.epoch != otherRange.start.epoch) {
    return kCMTimeRangeInvalid;
  }
  CMTime start = CMTimeMinimum(range.start, otherRange.start);
  return CMTimeRangeMake(start, CMTimeSubtract(CMTimeMaximum(CMTimeRangeGetEnd(range), CMTimeRangeGetEnd(otherRange)), start));
}

CMTimeRange CMTimeRangeGetIntersection(CMTimeRange range, CMTimeRange otherRange) {
  if (range.start.epoch != otherRange.start.epoch) {
    return kCMTimeRangeInvalid;
  }
  CMTime start = CMTimeMaximum(range.start, otherRange.start);
  CMTime end = CMTimeMinimum(CMTimeRangeGetEnd(range), CMTimeRangeGetEnd(otherRange));
  return CMTimeCompare(start, end) < 0 ? CMTimeRangeMake(start, CMTimeSubtract(end, start)) : kCMTimeRangeZero;
}

CMTime CMTimeClampToRange(CMTime time, CMTimeRange range) {
  CMTime end = CMTimeRangeGetEnd(range);
  if (!is_valid(time) || !is_numeric(range.start) || !is_valid(end) || CMTimeCompare(range.duration, kCMTimeZero) <= 0) {
    return kCMTimeInvalid;
  }
  if (time.flags & kCMTimeFlags_Indefinite) {
    return time;
  }
  return CMTimeCompare(time, range.start) <= 0 ? range.start : CMTimeMinimum(time, end);
}

/** The factor from the duration of a range to that of another one, or NAN if there is none. */
static Float64 ratio(CMTimeRange from, CMTimeRange to) {
  if (!is_numeric(from.start) || !is_numeric(to.start) || CMTimeCompare(from.duration, kCMTimeZero) <= 0 || CMTimeCompare(to.duration, kCMTimeZero) <= 0) {
    return __builtin_nan("");
  }
  if (is_valid(from.duration) && CMTimeCompare(from.duration, to.duration) == 0) {
    return 1;
  }
  return is_numeric(from.duration) && is_numeric(to.duration) ? CMTimeGetSeconds(to.duration) / CMTimeGetSeconds(from.duration) : __builtin_nan("");
}

CMTime CMTimeMapDurationFromRangeToRange(CMTime duration, CMTimeRange fromRange, CMTimeRange toRange) {
  Float64 factor = ratio(fromRange, toRange);
  if (factor != factor || duration.epoch != 0) {
    return kCMTimeInvalid;
  }
  return factor == 1 ? duration : CMTimeMultiplyByFloat64(duration, factor);
}

CMTime CMTimeMapTimeFromRangeToRange(CMTime time, CMTimeRange fromRange, CMTimeRange toRange) {
  Float64 factor = ratio(fromRange, toRange);
  if (factor != factor || (is_numeric(time) && time.epoch != fromRange.start.epoch)) {
    return kCMTimeInvalid;
  }
  if (CMTimeRangeEqual(fromRange, toRange)) {
    return time;
  }
  CMTime offset = CMTimeSubtract(time, fromRange.start);
  return CMTimeAdd(factor == 1 ? offset : CMTimeMultiplyByFloat64(offset, factor), toRange.start);
}

CMTime CMTimeFoldIntoRange(CMTime time, CMTimeRange foldRange) {
  CMTime offset = CMTimeSubtract(time, foldRange.start), duration = foldRange.duration;
  if (!is_numeric(offset) || !is_numeric(duration) || duration.value == 0) {
    return kCMTimeInvalid;
  }
  for (int32_t timescale = common_timescale(offset, duration); timescale > 0; timescale /= 2) {
    CMTimeFlags flags = 0;
    wide_t value = scaled(offset, timescale, kCMTimeRoundingMethod_RoundHalfAwayFromZero, &flags);
    wide_t length = scaled(duration, timescale, kCMTimeRoundingMethod_RoundHalfAwayFromZero, &flags);
    if (fits(value) && fits(length) && length != 0) {
      CMTime rest = {(int64_t) (value % length), timescale, flags, offset.epoch};
      if (CMTimeCompare(rest, kCMTimeZero) < 0 && duration.value > 0) {
        rest = CMTimeAdd(rest, duration);
      }
      return CMTimeAdd(rest, foldRange.start);
    }
  }
  return kCMTimeInvalid;
}

CFDictionaryRef CMTimeRangeCopyAsDictionary(CMTimeRange range, CFAllocatorRef allocator) {
  CFStringRef keys[] = {kCMTimeRangeStartKey, kCMTimeRangeDurationKey};
  CFTypeRef values[] = {CMTimeCopyAsDictionary(range.start, allocator), CMTimeCopyAsDictionary(range.duration, allocator)};
  return copy_dictionary(allocator, keys, values, 2);
}

CMTimeRange CMTimeRangeMakeFromDictionary(CFDictionaryRef dictionary) {
  if (!dictionary) {
    return kCMTimeRangeInvalid;
  }
  return CMTimeRangeMake(CMTimeMakeFromDictionary(CFDictionaryGetValue(dictionary, kCMTimeRangeStartKey)), CMTimeMakeFromDictionary(CFDictionaryGetValue(dictionary, kCMTimeRangeDurationKey)));
}

CFStringRef CMTimeRangeCopyDescription(CFAllocatorRef allocator, CMTimeRange range) {
  CFStringRef start = CMTimeCopyDescription(allocator, range.start), duration = CMTimeCopyDescription(allocator, range.duration);
  CFStringRef description = CFStringCreateWithFormat(allocator, NULL, CFSTR("{%@, %@}"), start, duration);
  CFRelease(start);
  CFRelease(duration);
  return description;
}

void CMTimeRangeShow(CMTimeRange range) {
  show(CMTimeRangeCopyDescription(NULL, range));
}
