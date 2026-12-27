#import <Foundation/Foundation.h>
#import "io_test.h"

// Numbers that iOS 7 has wrong, and macOS some of them as well: %u with a locale takes the sign of its argument for the upper half on a Mac, and a
// literal of 2^63 or more has a negative doubleValue. The literals are objects of Foundation for iOS 17, and made at run time for iOS 12.

static NSLocale *locale(NSString *identifier) {
  return [NSLocale localeWithLocaleIdentifier:identifier];
}

#define IS(expected, format, ...) \
  CHECK([[[NSString alloc] initWithFormat:@format locale:locale(@"en_US"), __VA_ARGS__] isEqual:@expected])

API int foundation_unsigned_numbers() {
  @autoreleasepool {
    IS("4,294,967,295", "%u", UINT_MAX);
    IS("60,000 200 5", "%hu %hhu %u", (unsigned short) 60000, (unsigned char) 200, 5);
    IS("18,446,744,073,709,551,615", "%llu", ULLONG_MAX);
    IS("9,223,372,036,854,775,808", "%lu", 1UL << 63);
    IS("9,223,372,036,854,775,807", "%zu", SIZE_MAX / 2);
    IS("  4,000,000,000|4,000,000,000  |", "%15u|%-15u|", 4000000000u, 4000000000u);
    IS("-1 -2,147,483,648 -9,223,372,036,854,775,808", "%d %d %lld", -1, INT_MIN, LLONG_MIN);
    CHECK([[[NSString alloc] initWithFormat:@"%llu %u" locale:locale(@"de_DE"), ULLONG_MAX, UINT_MAX] isEqual:@"18.446.744.073.709.551.615 4.294.967.295"]);

    NSNumber *made = [NSNumber numberWithUnsignedLongLong:ULLONG_MAX];
    for (NSNumber *number in @[@ULLONG_MAX, made]) {
      CHECK([[number descriptionWithLocale:locale(@"en_US")] isEqual:@"18,446,744,073,709,551,615"]);
      CHECK([number.stringValue isEqual:@"18446744073709551615"]);
      CHECK([[NSNumberFormatter localizedStringFromNumber:number numberStyle:NSNumberFormatterNoStyle] isEqual:number.stringValue]);
      CFNumberFormatterRef formatter = CFNumberFormatterCreate(NULL, (__bridge CFLocaleRef) locale(@"en_US"), kCFNumberFormatterDecimalStyle);
      NSString *text = CFBridgingRelease(CFNumberFormatterCreateStringWithNumber(NULL, formatter, (__bridge CFNumberRef) number));
      CFRelease(formatter);
      CHECK([text isEqual:@"18,446,744,073,709,551,615"]);
      CHECK(number.unsignedLongLongValue == ULLONG_MAX && number.longLongValue == -1 && number.doubleValue == 0x1p64 && number.floatValue == 0x1p64f);
      CHECK(CFNumberGetType((__bridge CFNumberRef) number) == kCFNumberSInt64Type);

      NSData *data = [NSPropertyListSerialization dataWithPropertyList:@[number] format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
      CHECK([[NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL] isEqual:@[made]]);
      data = [NSKeyedArchiver archivedDataWithRootObject:number requiringSecureCoding:YES error:NULL];
      CHECK([[NSKeyedUnarchiver unarchivedObjectOfClass:NSNumber.class fromData:data error:NULL] isEqual:made]);
    }
    CHECK([@ULLONG_MAX isEqual:made] && [made isEqual:@ULLONG_MAX] && made.hash == @ULLONG_MAX.hash && [@ULLONG_MAX compare:@LLONG_MAX] == NSOrderedDescending);
    CHECK(![@ULLONG_MAX isEqual:@-1] && [@ULLONG_MAX isEqual:[NSDecimalNumber decimalNumberWithString:@"18446744073709551615"]]);
  }
  return 0;
}

API int foundation_zeros() {
  @autoreleasepool {
    IS("0 -0 0 0.5 1,234.5", "%g %g %.15g %g %g", 0.0, -0.0, 0.0, 0.5, 1234.5);
    CHECK([[@0.0 descriptionWithLocale:locale(@"en_US")] isEqual:@"0"] && [[@-0.0 descriptionWithLocale:locale(@"en_US")] isEqual:@"-0"]);
    NSNumberFormatter *formatter = [NSNumberFormatter new];
    formatter.locale = locale(@"en_US");
    formatter.usesSignificantDigits = YES;
    CHECK([[formatter stringFromNumber:@0] isEqual:@"0"]);
    formatter.minimumSignificantDigits = 3;
    CHECK([[formatter stringFromNumber:@0] isEqual:@"0.00"] && [[formatter stringFromNumber:@0.5] isEqual:@"0.500"]);

    formatter = [NSNumberFormatter new];
    formatter.locale = locale(@"en_US");
    formatter.numberStyle = NSNumberFormatterSpellOutStyle;
    CHECK([[formatter stringFromNumber:@1e17] isEqual:@"one hundred quadrillion"] && [[formatter stringFromNumber:@-1e17] isEqual:@"minus one hundred quadrillion"]);
    CHECK([[formatter stringFromNumber:@1e18] isEqual:@"1,000,000,000,000,000,000"] && [[formatter stringFromNumber:@1e19] isEqual:@"10,000,000,000,000,000,000"]);
    CHECK([[formatter stringFromNumber:@42.5] isEqual:@"forty-two point five"]);
  }
  return 0;
}

extern __int128 __fixdfti(double), __fixsfti(float);
extern unsigned __int128 __fixunsdfti(double);

API int foundation_conversions() {
  @autoreleasepool {
    CHECK([NSNumber numberWithLongLong:1LL << 32].boolValue && [NSNumber numberWithUnsignedLongLong:1ULL << 63].boolValue && ![NSNumber numberWithInt:0].boolValue);
    CHECK([NSNumber numberWithDouble:0.1].boolValue);
    for (NSNumber *number in @[@-70000.0, [NSNumber numberWithDouble:-70000], [NSNumber numberWithFloat:-70000]]) {
      CHECK(number.unsignedLongLongValue == -70000ULL && number.unsignedIntegerValue == -70000UL && number.longLongValue == -70000);
      NSNumber *integer = [NSNumber numberWithInt:-70000], *next = [NSNumber numberWithInt:-69999];
      CHECK(CFNumberCompare((__bridge CFNumberRef) number, (__bridge CFNumberRef) integer, NULL) == kCFCompareEqualTo);
      CHECK(CFNumberCompare((__bridge CFNumberRef) number, (__bridge CFNumberRef) next, NULL) == kCFCompareLessThan);
      CHECK(CFNumberCompare((__bridge CFNumberRef) next, (__bridge CFNumberRef) number, NULL) == kCFCompareGreaterThan);
    }
    NSNumber *fraction = [NSNumber numberWithDouble:-1.5];
    CHECK(CFNumberCompare((__bridge CFNumberRef) fraction, (__bridge CFNumberRef) [NSNumber numberWithInt:-1], NULL) == kCFCompareLessThan);
    CHECK(CFNumberCompare((__bridge CFNumberRef) fraction, (__bridge CFNumberRef) [NSNumber numberWithInt:-2], NULL) == kCFCompareGreaterThan);
    for (NSNumber *number in @[@1e19, [NSNumber numberWithDouble:1e19]]) {
      CHECK(number.unsignedLongLongValue == 10000000000000000000ULL && number.longLongValue == LLONG_MAX);
      CHECK([number isEqual:[NSNumber numberWithUnsignedLongLong:10000000000000000000ULL]]);
    }

    CHECK(__fixdfti(0x1p126) == (__int128) 1 << 126 && __fixdfti(-0x1p127) == (__int128) 1 << 127 && __fixdfti(0x1.8p115) == (__int128) 3 << 114);
    CHECK(__fixsfti(0x1p100f) == (__int128) 1 << 100 && __fixsfti(-0x1p100f) == -((__int128) 1 << 100) && __fixsfti(-3.5f) == -3);
    CHECK(__fixunsdfti(0x1p127) == (unsigned __int128) 1 << 127 && __fixunsdfti(0x1.8p64) == (unsigned __int128) 3 << 63 && __fixunsdfti(3.5) == 3);
  }
  return 0;
}
