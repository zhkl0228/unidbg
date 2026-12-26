#include <CoreMedia/CoreMedia.h>
#include <string.h>
#include "io_test.h"

// CMTime and CMTimeRange. A Mac gives the same answers.

#define ROUNDED (kCMTimeFlags_Valid | kCMTimeFlags_HasBeenRounded)

static Boolean is(CMTime time, int64_t value, int32_t timescale, CMTimeFlags flags) {
  return time.value == value && time.timescale == timescale && time.flags == flags && time.epoch == 0;
}

static Boolean same(CMTime time, CMTime other) {
  return time.value == other.value && time.timescale == other.timescale && time.flags == other.flags && time.epoch == other.epoch;
}

static Boolean described(CFStringRef description, const char *expected) {
  char text[128];
  CFStringGetCString(description, text, sizeof(text), kCFStringEncodingUTF8);
  CFRelease(description);
  return strcmp(text, expected) == 0;
}

API int time_made() {
  CHECK(is(CMTimeMake(3, 2), 3, 2, 1) && same(CMTimeMake(3, 0), kCMTimeInvalid) && same(CMTimeMake(3, -2), kCMTimeInvalid));
  CHECK(CMTimeMakeWithEpoch(3, 2, 5).epoch == 5 && is(kCMTimeZero, 0, 1, 1));
  CHECK(is(CMTimeMakeWithSeconds(1.5, 600), 900, 600, 1) && is(CMTimeMakeWithSeconds(0.0025, 600), 1, 600, ROUNDED));
  CHECK(is(CMTimeMakeWithSeconds(1e10, 1000000000), 5000000000000000000, 500000000, 1));
  CHECK(same(CMTimeMakeWithSeconds(1e19, 600), kCMTimePositiveInfinity) && same(CMTimeMakeWithSeconds(-1e19, 600), kCMTimeNegativeInfinity));
  CHECK(CMTimeGetSeconds(CMTimeMake(3, 2)) == 1.5 && CMTimeGetSeconds(CMTimeMake(1001, 30000)) == 1001 / 30000.0);
  CHECK(CMTimeGetSeconds(kCMTimePositiveInfinity) == __builtin_inf() && CMTimeGetSeconds(kCMTimeNegativeInfinity) == -__builtin_inf());
  CHECK(__builtin_isnan(CMTimeGetSeconds(kCMTimeInvalid)) && __builtin_isnan(CMTimeGetSeconds(kCMTimeIndefinite)));
  return 0;
}

API int time_converted() {
  static const int64_t third[][2] = {{0, 0}, {1, -1}, {0, 0}, {1, -1}, {0, -1}, {1, 0}, {0, -1}}; // of a second in halves
  for (int method = 1; method <= 6; method++) {
    CHECK(is(CMTimeConvertScale(CMTimeMake(1, 3), 2, method), third[method][0], 2, ROUNDED));
    CHECK(is(CMTimeConvertScale(CMTimeMake(-1, 3), 2, method), third[method][1], 2, ROUNDED));
    CHECK(is(CMTimeConvertScale(CMTimeMake(1, 3), 600, method), 200, 600, 1));
  }
  CHECK(is(CMTimeConvertScale(CMTimeMake(1, 7), 600, kCMTimeRoundingMethod_QuickTime), 86, 600, ROUNDED)); // away from zero, as it gets finer
  CHECK(same(CMTimeConvertScale(CMTimeMake(INT64_MAX, 1), 600, kCMTimeRoundingMethod_RoundTowardZero), kCMTimePositiveInfinity));
  CHECK(same(CMTimeConvertScale(CMTimeMake(1, 3), 0, 1), kCMTimeInvalid) && same(CMTimeConvertScale(kCMTimeIndefinite, 600, 1), kCMTimeIndefinite));
  return 0;
}

API int time_added() {
  CHECK(is(CMTimeAdd(CMTimeMake(1, 2), CMTimeMake(1, 3)), 5, 6, 1) && is(CMTimeSubtract(CMTimeMake(1, 3), CMTimeMake(1, 2)), -1, 6, 1));
  CHECK(is(CMTimeAdd(CMTimeMake(1, 2), CMTimeMake(1, 2)), 2, 2, 1) && is(CMTimeAdd(CMTimeMake(1, 2), kCMTimeZero), 1, 2, 1));
  CHECK(is(CMTimeAdd(CMTimeMake(1, 3), CMTimeMake(7, INT32_MAX)), 333333336, 1000000000, ROUNDED));
  CHECK(is(CMTimeAdd(CMTimeMake(INT64_MAX, 600), CMTimeMake(1, 3)), 4611686018427388004, 300, ROUNDED));
  CHECK(same(CMTimeAdd(CMTimeMake(INT64_MAX, 1), CMTimeMake(1, 1)), kCMTimePositiveInfinity));
  CMTime one = CMTimeMakeWithEpoch(1, 2, 1), two = CMTimeMakeWithEpoch(1, 2, 2);
  CHECK(is(CMTimeSubtract(one, one), 0, 2, 1) && CMTimeAdd(one, CMTimeMake(1, 2)).epoch == 1 && same(CMTimeAdd(one, two), kCMTimeInvalid));
  CHECK(same(CMTimeAdd(kCMTimePositiveInfinity, kCMTimeNegativeInfinity), kCMTimeInvalid) && same(CMTimeAdd(one, kCMTimeIndefinite), kCMTimeIndefinite));
  CHECK(same(CMTimeSubtract(one, kCMTimePositiveInfinity), kCMTimeNegativeInfinity) && same(CMTimeAdd(one, kCMTimeInvalid), kCMTimeInvalid));
  return 0;
}

API int time_multiplied() {
  CHECK(is(CMTimeMultiply(CMTimeMake(1001, 30000), 3), 3003, 30000, 1) && is(CMTimeMultiply(CMTimeMake(INT64_MAX, 600), 3), 6917529027641081856, 150, ROUNDED));
  CHECK(is(CMTimeMultiplyByFloat64(CMTimeMake(1, 2), 0.3), 150000000, 1000000000, 1) && is(CMTimeMultiplyByFloat64(CMTimeMake(1, 2), 3), 3, 2, 1));
  CHECK(is(CMTimeMultiplyByFloat64(CMTimeMake(1, 600), -0.5), -833334, 1000000000, ROUNDED));
  CHECK(is(CMTimeMultiplyByRatio(CMTimeMake(1, 3), 2, 3), 2, 9, 1) && is(CMTimeMultiplyByRatio(CMTimeMake(5, 7), 2, -4), -5, 14, 1));
  CHECK(is(CMTimeMultiplyByRatio(CMTimeMake(7, 2000000000), 2, 3), 2, 1000000000, ROUNDED));
  CHECK(same(CMTimeMultiplyByRatio(CMTimeMake(-1, 2), 1, 0), kCMTimeNegativeInfinity) && same(CMTimeMultiplyByRatio(kCMTimeZero, 1, 0), kCMTimeInvalid));
  CHECK(same(CMTimeMultiply(kCMTimePositiveInfinity, -2), kCMTimeNegativeInfinity) && same(CMTimeMultiplyByFloat64(kCMTimeIndefinite, -2), kCMTimeIndefinite));
  return 0;
}

API int time_compared() {
  CMTime order[] = {kCMTimeNegativeInfinity, CMTimeMake(-1, 2), kCMTimeZero, CMTimeMake(1, 3), CMTimeMake(1, 2), CMTimeMakeWithEpoch(1, 3, 1), kCMTimeIndefinite, kCMTimePositiveInfinity, kCMTimeInvalid};
  for (int i = 0; i < 9; i++) {
    for (int j = 0; j < 9; j++) {
      CHECK(CMTimeCompare(order[i], order[j]) == (i > j) - (i < j));
      CHECK(same(CMTimeMinimum(order[i], order[j]), order[i < j ? i : j]) && same(CMTimeMaximum(order[i], order[j]), order[i > j ? i : j]));
    }
  }
  CHECK(CMTimeCompare(CMTimeMake(1, 2), CMTimeMake(300, 600)) == 0 && CMTimeCompare(CMTimeMake(INT64_MAX, 1), CMTimeMake(INT64_MAX, INT32_MAX)) == 1);
  CHECK(is(CMTimeAbsoluteValue(CMTimeMake(-1, 2)), 1, 2, 1) && same(CMTimeAbsoluteValue(kCMTimeNegativeInfinity), kCMTimePositiveInfinity));
  return 0;
}

API int time_ranges() {
  CMTimeRange a = CMTimeRangeMake(CMTimeMake(1, 2), CMTimeMake(3, 2)), b = CMTimeRangeMake(CMTimeMake(1, 1), CMTimeMake(5, 1)); // 0.5 to 2 and 1 to 6
  CMTimeRange both = CMTimeRangeGetUnion(a, b), shared = CMTimeRangeGetIntersection(a, b);
  CHECK(is(CMTimeRangeGetEnd(a), 4, 2, 1) && is(both.start, 1, 2, 1) && is(both.duration, 11, 2, 1) && is(shared.start, 1, 1, 1) && is(shared.duration, 2, 2, 1));
  CMTimeRange late = CMTimeRangeMake(CMTimeMake(9, 1), CMTimeMake(1, 1));
  CHECK(CMTimeRangeEqual(CMTimeRangeGetIntersection(a, late), kCMTimeRangeZero) && !CMTimeRangeEqual(a, b));
  CHECK(CMTimeRangeContainsTime(a, a.start) && !CMTimeRangeContainsTime(a, CMTimeRangeGetEnd(a)) && !CMTimeRangeContainsTime(a, kCMTimeZero));
  CHECK(CMTimeRangeContainsTimeRange(a, a) && CMTimeRangeContainsTimeRange(both, b) && !CMTimeRangeContainsTimeRange(a, b));
  CMTimeRange backwards = CMTimeRangeFromTimeToTime(CMTimeMake(2, 1), CMTimeMake(1, 1));
  CHECK(same(backwards.start, kCMTimeInvalid) && same(backwards.duration, kCMTimeInvalid) && CMTIMERANGE_IS_INVALID(kCMTimeRangeInvalid));
  CHECK(same(CMTimeClampToRange(kCMTimeZero, a), a.start) && is(CMTimeClampToRange(CMTimeMake(9, 1), a), 4, 2, 1) && is(CMTimeClampToRange(CMTimeMake(1, 1), a), 1, 1, 1));
  CHECK(is(CMTimeFoldIntoRange(CMTimeMake(1, 3), a), 11, 6, 1) && is(CMTimeFoldIntoRange(CMTimeMake(9, 1), b), 4, 1, 1));
  CHECK(is(CMTimeMapDurationFromRangeToRange(CMTimeMake(1, 2), late, b), 5, 2, 1) && is(CMTimeMapTimeFromRangeToRange(CMTimeMake(19, 2), late, b), 7, 2, 1));
  CHECK(same(CMTimeMapTimeFromRangeToRange(CMTimeMake(1, 1), kCMTimeRangeZero, b), kCMTimeInvalid));
  return 0;
}

API int time_described() {
  CMTime time = CMTimeMakeWithEpoch(333, 1000, 4);
  time.flags = ROUNDED;
  CHECK(described(CMTimeCopyDescription(NULL, time), "{333/1000 = 0.333, epoch=4, rounded}") && described(CMTimeCopyDescription(NULL, kCMTimeInvalid), "{INVALID}"));
  CHECK(described(CMTimeCopyDescription(NULL, kCMTimeNegativeInfinity), "{-INFINITY}") && described(CMTimeCopyDescription(NULL, kCMTimeIndefinite), "{INDEFINITE}"));
  CMTimeRange range = CMTimeRangeMake(CMTimeMake(-1, 2), kCMTimePositiveInfinity);
  CHECK(described(CMTimeRangeCopyDescription(NULL, range), "{{-1/2 = -0.500}, {+INFINITY}}"));
  CFDictionaryRef dictionary = CMTimeCopyAsDictionary(time, NULL);
  int flags = 0;
  CHECK(CFDictionaryGetCount(dictionary) == 4 && CFNumberGetValue(CFDictionaryGetValue(dictionary, CFSTR("flags")), kCFNumberIntType, &flags) && flags == ROUNDED);
  CHECK(same(CMTimeMakeFromDictionary(dictionary), time));
  CFMutableDictionaryRef less = CFDictionaryCreateMutableCopy(NULL, 0, dictionary);
  CFDictionaryRemoveValue(less, CFSTR("epoch"));
  CHECK(same(CMTimeMakeFromDictionary(less), kCMTimeInvalid));
  CFDictionaryRef two = CMTimeRangeCopyAsDictionary(range, NULL);
  CHECK(CFDictionaryGetCount(two) == 2 && CMTimeRangeEqual(CMTimeRangeMakeFromDictionary(two), range));
  CFRelease(dictionary);
  CFRelease(less);
  CFRelease(two);
  return 0;
}
