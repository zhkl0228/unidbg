#import "../product_version.h"
#include <math.h>
#include <xlocale.h>

// How newer systems write JSON: with the options that iOS 7.1 does not have, all digits of a number since iOS 12 at the latest, an
// error for a string that is no valid UTF-16, and one for a stream that takes nothing any more, which iOS 7.1 writes to forever.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
#pragma clang diagnostic ignored "-Wunguarded-availability-new"

/** What is written, and how. */
@interface UniDbgJSONWriter : NSObject {
@public
  NSMutableData *_data;
  NSJSONWritingOptions _options;
  BOOL _allDigits;
  NSError *_error;
}
@end

@implementation UniDbgJSONWriter
- (instancetype)initWithOptions:(NSJSONWritingOptions)options {
  if ((self = [super init])) {
    _data = [NSMutableData new];
    _options = options;
    _allDigits = productVersion().integerValue >= 12;
  }
  return self;
}
- (void)dealloc {
  [_data release];
  [super dealloc];
}
- (void)writeText:(const char *)text {
  [_data appendBytes:text length:strlen(text)];
}
- (void)writeString:(NSString *)string {
  NSUInteger length = string.length, used = 0;
  NSMutableData *utf8 = [NSMutableData dataWithLength:length * 3];
  NSRange rest = NSMakeRange(0, length);
  [string getBytes:utf8.mutableBytes maxLength:utf8.length usedLength:&used encoding:NSUTF8StringEncoding options:0 range:rest remainingRange:&rest];
  if (rest.length) {
    NSString *description = [NSString stringWithFormat:@"The string %p failed to convert to UTF8", string];
    _error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSPropertyListWriteInvalidError userInfo:@{@"NSDebugDescription": description}];
    return;
  }
  const char *bytes = utf8.bytes;
  [self writeText:"\""];
  NSUInteger start = 0;
  for (NSUInteger i = 0; i < used; i++) {
    unsigned char c = (unsigned char) bytes[i];
    char escaped[8] = {'\\', (char) c};
    switch (c) {
      case '\b':
        escaped[1] = 'b';
        break;
      case '\t':
        escaped[1] = 't';
        break;
      case '\n':
        escaped[1] = 'n';
        break;
      case '\f':
        escaped[1] = 'f';
        break;
      case '\r':
        escaped[1] = 'r';
        break;
      case '"':
      case '\\':
        break;
      case '/':
        if (_options & NSJSONWritingWithoutEscapingSlashes) {
          continue;
        }
        break;
      default:
        if (c >= ' ') {
          continue;
        }
        snprintf(escaped, sizeof(escaped), "\\u%04x", c);
        break;
    }
    [_data appendBytes:bytes + start length:i - start];
    [self writeText:escaped];
    start = i + 1;
  }
  [_data appendBytes:bytes + start length:used - start];
  [self writeText:"\""];
}
- (void)writeNumber:(NSNumber *)number {
  if (number == (id) kCFBooleanTrue || number == (id) kCFBooleanFalse) {
    [self writeText:number.boolValue ? "true" : "false"];
    return;
  }
  double value = number.doubleValue;
  BOOL decimal = [number isKindOfClass:[NSDecimalNumber class]];
  if (isnan(value)) {
    [NSException raise:NSInvalidArgumentException format:decimal ? @"NaN number in JSON write" : @"Invalid number value (NaN) in JSON write"];
  }
  if (isinf(value)) {
    [NSException raise:NSInvalidArgumentException format:@"Invalid number value (infinite) in JSON write"];
  }
  if (_allDigits && !decimal && CFNumberIsFloatType((CFNumberRef) number)) {
    char text[32];
    snprintf_l(text, sizeof(text), NULL, "%.17g", value);
    [self writeText:text];
  } else {
    [self writeText:number.stringValue.UTF8String];
  }
}
/** Goes on in a new line, for what is depth levels inside. */
- (void)breakLine:(NSUInteger)depth {
  if (_options & NSJSONWritingPrettyPrinted) {
    [self writeText:"\n"];
    for (NSUInteger i = 0; i < depth; i++) {
      [self writeText:"  "];
    }
  }
}
/** Writes an array or a dictionary: member writes the one at an index. */
- (void)writeCount:(NSUInteger)count depth:(NSUInteger)depth open:(const char *)open close:(const char *)close member:(void (^)(NSUInteger index))member {
  [self writeText:open];
  if (count == 0) {
    [self breakLine:0];
  }
  for (NSUInteger i = 0; i < count && !_error; i++) {
    if (i) {
      [self writeText:","];
    }
    [self breakLine:depth + 1];
    member(i);
  }
  [self breakLine:depth];
  [self writeText:close];
}
- (void)writeValue:(id)value depth:(NSUInteger)depth {
  if ([value isKindOfClass:[NSString class]]) {
    [self writeString:value];
  } else if ([value isKindOfClass:[NSNumber class]]) {
    [self writeNumber:value];
  } else if ([value isKindOfClass:[NSNull class]]) {
    [self writeText:"null"];
  } else if ([value isKindOfClass:[NSArray class]]) {
    [self writeCount:[value count] depth:depth open:"[" close:"]" member:^(NSUInteger index) {
      [self writeValue:value[index] depth:depth + 1];
    }];
  } else if ([value isKindOfClass:[NSDictionary class]]) {
    NSArray *keys = [value allKeys];
    for (id key in keys) {
      if (![key isKindOfClass:[NSString class]]) {
        [NSException raise:NSInvalidArgumentException format:@"Invalid (non-string) key in JSON dictionary"];
      }
    }
    if (_options & NSJSONWritingSortedKeys) {
      keys = [keys sortedArrayUsingComparator:^NSComparisonResult(NSString *one, NSString *other) {
        return [one compare:other options:NSCaseInsensitiveSearch | NSNumericSearch | NSForcedOrderingSearch range:NSMakeRange(0, one.length) locale:[NSLocale systemLocale]];
      }];
    }
    const char *colon = _options & NSJSONWritingPrettyPrinted ? " : " : ":";
    [self writeCount:keys.count depth:depth open:"{" close:"}" member:^(NSUInteger index) {
      [self writeString:keys[index]];
      [self writeText:colon];
      [self writeValue:value[keys[index]] depth:depth + 1];
    }];
  } else {
    [NSException raise:NSInvalidArgumentException format:@"Invalid type in JSON write (%@)", [value class]];
  }
}
@end

@implementation NSJSONSerialization (Newer)
/** Returns the JSON for the method selector, nil with an error. */
+ (NSData *)unidbg_dataWithJSONObject:(id)object options:(NSJSONWritingOptions)options error:(NSError **)error for:(SEL)selector {
  NSString *problem = nil;
  if (!object) {
    problem = @"value parameter is nil";
  } else if (!(options & NSJSONWritingFragmentsAllowed) && ![object isKindOfClass:[NSArray class]] && ![object isKindOfClass:[NSDictionary class]]) {
    problem = @"Invalid top-level type in JSON write";
  }
  if (problem) {
    [NSException raise:NSInvalidArgumentException format:@"*** +[%@ %@]: %@", self, NSStringFromSelector(selector), problem];
  }
  UniDbgJSONWriter *writer = [[[UniDbgJSONWriter alloc] initWithOptions:options] autorelease];
  [writer writeValue:object depth:0];
  if (writer->_error) {
    if (error) {
      *error = writer->_error;
    }
    return nil;
  }
  return [[writer->_data retain] autorelease];
}
+ (NSData *)dataWithJSONObject:(id)object options:(NSJSONWritingOptions)options error:(NSError **)error {
  return [self unidbg_dataWithJSONObject:object options:options error:error for:_cmd];
}
+ (NSInteger)writeJSONObject:(id)object toStream:(NSOutputStream *)stream options:(NSJSONWritingOptions)options error:(NSError **)error {
  if (object && stream.streamStatus == NSStreamStatusNotOpen) {
    [NSException raise:NSInvalidArgumentException format:@"*** +[%@ %@]: stream is not open for writing", self, NSStringFromSelector(_cmd)];
  }
  NSData *data = [self unidbg_dataWithJSONObject:object options:options error:error for:_cmd];
  if (!data) {
    return 0;
  }
  NSUInteger written = 0;
  while (written < data.length) {
    NSInteger count = [stream write:(const uint8_t *) data.bytes + written maxLength:data.length - written];
    if (count <= 0) {
      if (error) {
        *error = [NSError errorWithDomain:NSCocoaErrorDomain code:count ? NSFileWriteUnknownError : NSFileWriteOutOfSpaceError userInfo:nil];
      }
      return -1;
    }
    written += (NSUInteger) count;
  }
  return (NSInteger) written;
}
@end
