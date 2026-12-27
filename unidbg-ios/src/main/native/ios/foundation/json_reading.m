#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <xlocale.h>
#include "../product_version.h"

// How newer systems read JSON: also JSON5, integers of 64 bits, decimal numbers for what a double cannot keep, and the line and the column of an error. The
// values and the texts are those of iOS 27.2, but for what is a mistake there: -1e999 is no number, and neither is +-1, "\xe9", "\v" and a string that goes on in
// the next line are what JSON5 says, and white space of any kind ends the name of a member.

extern signed char u_isalpha(int32_t c);

/** Where the reader is. Each function that reads something starts at its first character and gives nil after it has set the error. */
typedef struct {
  const uint8_t *bytes;
  NSUInteger at, length;
  NSUInteger depth;
  BOOL json5, mutable, braceless;
  __strong NSError *error;
} Reader;

static id fail(Reader *reader, NSUInteger index, NSString *text) {
  NSUInteger line = 1, start = 0;
  for (NSUInteger i = 0; i < index; i++) {
    uint8_t c = reader->bytes[i];
    if (c == '\n' || (c == '\r' && !(i + 1 < reader->length && reader->bytes[i + 1] == '\n'))) {
      line++;
      start = i + 1;
    }
  }
  reader->error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSPropertyListReadCorruptError userInfo:@{
    NSDebugDescriptionErrorKey: [NSString stringWithFormat:@"%@ around line %lu, column %lu.", text, line, index - start],
    @"NSJSONSerializationErrorIndex": @(index),
  }];
  return nil;
}

static BOOL ended(Reader *reader) {
  return reader->at == reader->length;
}
/** The byte at a distance, 0 behind the end. */
static uint8_t peek(Reader *reader, NSUInteger distance) {
  return reader->at + distance < reader->length ? reader->bytes[reader->at + distance] : 0;
}
static BOOL is_digit(uint8_t c) {
  return c >= '0' && c <= '9';
}
static BOOL is_space(Reader *reader, uint8_t c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || (reader->json5 && (c == '\v' || c == '\f'));
}
static BOOL at_comment(Reader *reader) {
  return reader->json5 && peek(reader, 0) == '/' && (peek(reader, 1) == '/' || peek(reader, 1) == '*');
}

/** Goes to what follows the white space and the comments. NO for a comment without an end. */
static BOOL skip(Reader *reader) {
  while (!ended(reader)) {
    if (is_space(reader, peek(reader, 0))) {
      reader->at++;
    } else if (at_comment(reader)) {
      BOOL block = peek(reader, 1) == '*';
      reader->at += 2;
      while (!ended(reader) && (block ? peek(reader, 0) != '*' || peek(reader, 1) != '/' : peek(reader, 0) != '\n' && peek(reader, 0) != '\r')) {
        reader->at++;
      }
      if (block && ended(reader)) {
        fail(reader, reader->at, @"Unterminated block comment");
        return NO;
      }
      reader->at += block ? 2 : 0;
    } else {
      break;
    }
  }
  return YES;
}
/** The same, where something has to follow. */
static BOOL skip_to_more(Reader *reader) {
  if (skip(reader) && ended(reader)) {
    fail(reader, reader->at, @"Unexpected end of file");
  }
  return !reader->error;
}
/** The same behind one of [{:, that the reader is at. */
static BOOL skip_mark(Reader *reader) {
  if (reader->at + 1 == reader->length) {
    fail(reader, reader->at, @"Unexpected end of file during JSON parse.");
    return NO;
  }
  reader->at++;
  return skip_to_more(reader);
}

static id read_literal(Reader *reader, const char *text, id value) {
  size_t length = strlen(text);
  if (reader->length - reader->at < length) {
    return fail(reader, reader->at, @"Unexpected end of file during JSON parse.");
  }
  if (memcmp(reader->bytes + reader->at, text, length)) {
    return fail(reader, reader->at, [NSString stringWithFormat:@"Something looked like a '%s' but wasn't", text]);
  }
  reader->at += length;
  return value;
}

static int digit_of(uint8_t c) {
  return is_digit(c) ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}
/** Reads 2 or 4 digits of a string from start on, that ends with one. -1 with an error. */
static int read_escape(Reader *reader, int digits, NSUInteger start, uint8_t end) {
  int value = 0;
  for (int i = 0; i < digits; i++) {
    uint8_t c = peek(reader, 0);
    if (ended(reader) || c == end) {
      fail(reader, start, @"Unterminated string");
      return -1;
    }
    if (digit_of(c) == -1) {
      if (digits == 2) {
        fail(reader, reader->at - i - 2, @"Unable to convert hex ('x') escape sequence character");
      } else {
        fail(reader, reader->at, @"Invalid hex digit in unicode escape sequence");
      }
      return -1;
    }
    value = value << 4 | digit_of(c);
    reader->at++;
  }
  return value;
}
/** Reads what \u stands for, from the first digit on. -1 with an error. */
static int read_character(Reader *reader, NSUInteger start, uint8_t end) {
  NSUInteger escape = reader->at - 2;
  int high = read_escape(reader, 4, start, end);
  if (high >> 10 == 0xdc00 >> 10) {
    fail(reader, escape, @"Unable to convert hex escape sequence (no high character) to UTF8-encoded character.");
    return -1;
  }
  if (high >> 10 != 0xd800 >> 10) {
    return high;
  }
  if (ended(reader) || (peek(reader, 0) == '\\' && reader->at + 1 == reader->length)) {
    fail(reader, start, @"Unterminated string");
    return -1;
  }
  if (peek(reader, 0) != '\\' || peek(reader, 1) != 'u') {
    fail(reader, escape, @"Unexpected end of file during string parse (expected low-surrogate code point but did not find one).");
    return -1;
  }
  reader->at += 2;
  int low = read_escape(reader, 4, start, end);
  if (low == -1) {
    return -1;
  }
  if (low >> 10 != 0xdc00 >> 10) {
    fail(reader, escape, @"Invalid surrogate pair in unicode escape sequence");
    return -1;
  }
  return 0x10000 + ((high & 0x3ff) << 10 | (low & 0x3ff));
}
static void append_character(NSMutableData *text, uint32_t c) {
  uint8_t utf8[] = { 0xf0 | c >> 18, 0x80 | (c >> 12 & 0x3f), 0x80 | (c >> 6 & 0x3f), 0x80 | (c & 0x3f) };
  if (c < 0x80) {
    utf8[3] = c;
    [text appendBytes:utf8 + 3 length:1];
  } else if (c < 0x800) {
    utf8[2] = 0xc0 | c >> 6;
    [text appendBytes:utf8 + 2 length:2];
  } else if (c < 0x10000) {
    utf8[1] = 0xe0 | c >> 12;
    [text appendBytes:utf8 + 1 length:3];
  } else {
    [text appendBytes:utf8 length:4];
  }
}
/** Reads what follows a backslash. NO with an error. */
static BOOL read_escaped(Reader *reader, NSMutableData *text, NSUInteger start, uint8_t end) {
  static const char names[] = "bfnrt\"\\/", values[] = "\b\f\n\r\t\"\\/";
  NSUInteger escape = reader->at++;
  uint8_t c = peek(reader, 0);
  if (ended(reader) || (end == ':' && c == end)) {
    fail(reader, start, @"Unterminated string");
    return NO;
  }
  reader->at++;
  const char *found = c ? strchr(names, c) : NULL;
  if (found) {
    [text appendBytes:values + (found - names) length:1];
  } else if (c == 'u') {
    int character = read_character(reader, start, end);
    if (character == -1) {
      return NO;
    }
    if (!character && reader->json5) {
      fail(reader, start, @"Unsupported escaped (unicode) null");
      return NO;
    }
    append_character(text, character);
  } else if (reader->json5 && c == 'x') {
    int character = read_escape(reader, 2, start, end);
    if (character <= 0) {
      if (!character) {
        fail(reader, escape, @"Unsupported escaped (hex) null");
      }
      return NO;
    }
    append_character(text, character);
  } else if (reader->json5 && (c == '\'' || c == 'v')) {
    append_character(text, c == 'v' ? '\v' : c);
  } else if (reader->json5 && (c == '\n' || c == '\r')) { // the string goes on in the next line
    reader->at += c == '\r' && peek(reader, 0) == '\n';
  } else {
    fail(reader, escape, reader->json5 && c == '0' ? @"Unsupported escaped null" : @"Invalid escape sequence");
    return NO;
  }
  return YES;
}

/** Reads a string in quotes, or a name without any that ends before a colon. */
static NSString *read_string(Reader *reader, BOOL quoted) {
  NSUInteger start = reader->at;
  uint8_t end = quoted ? peek(reader, 0) : ':';
  reader->at += quoted;
  if (ended(reader)) {
    return fail(reader, start, @"Unexpected end of file during string parse");
  }
  NSMutableData *text = nil; // with something that was escaped
  NSUInteger part = reader->at;
  while (YES) {
    uint8_t c = peek(reader, 0);
    if (ended(reader)) {
      return fail(reader, start, @"Unterminated string");
    }
    if (c == end || (!quoted && (is_space(reader, c) || at_comment(reader)))) {
      break;
    }
    if (c == '\\') {
      text = text ?: [NSMutableData data];
      [text appendBytes:reader->bytes + part length:reader->at - part];
      if (!read_escaped(reader, text, start, end)) {
        return nil;
      }
      part = reader->at;
    } else if (c < ' ') {
      return fail(reader, reader->at, @"Unescaped control character");
    } else {
      reader->at++;
    }
  }
  [text appendBytes:reader->bytes + part length:reader->at - part];
  reader->at += quoted;
  NSString *string = text ? [[NSString alloc] initWithData:text encoding:NSUTF8StringEncoding]
                          : [[NSString alloc] initWithBytes:reader->bytes + part length:reader->at - quoted - part encoding:NSUTF8StringEncoding];
  return string ?: fail(reader, start, @"Unable to convert data to string");
}

static NSNumber *read_hexadecimal(Reader *reader, BOOL negative) {
  reader->at += 2;
  if (ended(reader)) {
    return fail(reader, reader->at - 1, @"Hex number without next digit (EoF)");
  }
  if (digit_of(peek(reader, 0)) == -1) {
    return fail(reader, reader->at, @"Hex number without next digit");
  }
  uint64_t value = 0;
  BOOL overflow = NO;
  for (int digit; (digit = digit_of(peek(reader, 0))) != -1; reader->at++) {
    overflow |= value >> 60 != 0;
    value = value << 4 | (unsigned) digit;
  }
  if (overflow) {
    return fail(reader, reader->at, @"Hex number with underflow or overflow");
  }
  if (negative && value > (uint64_t) INT64_MAX + 1) {
    return fail(reader, reader->at, @"Hex number with underflow");
  }
  return negative ? @((int64_t) (0 - value)) : value > INT64_MAX ? @(value) : @((int64_t) value);
}
/** Infinity and NaN of JSON5. */
static NSNumber *read_name(Reader *reader, NSString *name, NSString *text, double value) {
  size_t length = name.length;
  if (reader->length - reader->at < length) {
    return fail(reader, reader->at, [@"Partial " stringByAppendingString:text]);
  }
  if (memcmp(reader->bytes + reader->at, name.UTF8String, length)) {
    return fail(reader, reader->at, [@"Invalid " stringByAppendingString:text]);
  }
  reader->at += length;
  return @(value);
}

static NSNumber *read_number(Reader *reader) {
  NSUInteger start = reader->at;
  uint8_t sign = peek(reader, 0);
  BOOL negative = sign == '-';
  if (negative || sign == '+') {
    reader->at++;
    uint8_t c = peek(reader, 0);
    if (!is_digit(c) && !(reader->json5 && c && strchr(".IN", c))) {
      return fail(reader, ended(reader) ? start : reader->at, negative ? @"Number with minus sign but no digits" : @"Malformed number");
    }
  }
  if (peek(reader, 0) == 'I') {
    return read_name(reader, @"Infinity", @"infinity", negative ? -INFINITY : INFINITY);
  }
  if (peek(reader, 0) == 'N') {
    return read_name(reader, @"NaN", @"NaN", NAN);
  }
  if (reader->json5 && peek(reader, 0) == '0' && (peek(reader, 1) | 0x20) == 'x') {
    return read_hexadecimal(reader, negative);
  }

  NSUInteger number = reader->at, digits = 0;
  if (peek(reader, 0) == '0') {
    reader->at++;
    if (is_digit(peek(reader, 0))) {
      return fail(reader, reader->at, @"Number with leading zero");
    }
  } else {
    for (; is_digit(peek(reader, 0)); reader->at++) {
      digits++;
    }
  }
  NSUInteger end_of_integer = reader->at;
  BOOL integer = YES;
  if (peek(reader, 0) == '.') {
    BOOL first = reader->at == number;
    NSUInteger point = reader->at++;
    integer = !is_digit(peek(reader, 0));
    if (integer && first) {
      return fail(reader, point, ended(reader) ? @"Decimal point before EoF" : @"Decimal point with no digits");
    }
    if (integer && !reader->json5) {
      return fail(reader, ended(reader) ? point : reader->at, @"Number with decimal point but no additional digits");
    }
    for (; is_digit(peek(reader, 0)); reader->at++) {
      digits++;
    }
  }
  if ((peek(reader, 0) | 0x20) == 'e') {
    integer = NO;
    reader->at++;
    if (ended(reader)) {
      return fail(reader, reader->at - 1, @"Number with exponent followed by EoF");
    }
    BOOL has_sign = peek(reader, 0) == '+' || peek(reader, 0) == '-';
    reader->at += has_sign;
    if (!is_digit(peek(reader, 0))) {
      return fail(reader, ended(reader) ? reader->at - 1 : reader->at,
                  has_sign ? @"Number with '+' or '-' but no additional digits" : @"Number with 'e' but no additional digits");
    }
    for (; is_digit(peek(reader, 0)); reader->at++) {
    }
  }

  NSUInteger end = integer ? end_of_integer : reader->at;
  if (integer) {
    uint64_t value = 0;
    BOOL overflow = NO;
    for (NSUInteger i = number; i < end; i++) {
      overflow |= __builtin_mul_overflow(value, 10, &value) | __builtin_add_overflow(value, (uint64_t) (reader->bytes[i] - '0'), &value);
    }
    if (!overflow && value <= (uint64_t) INT64_MAX + negative) {
      return @((int64_t) (negative ? 0 - value : value));
    }
    if (!overflow && !negative) {
      return @(value);
    }
  }
  NSString *text = [[NSString alloc] initWithBytes:reader->bytes + number length:end - number encoding:NSASCIIStringEncoding];
  text = negative ? [@"-" stringByAppendingString:text] : text;
  if (integer || digits > 17) { // more than a double keeps
    NSDecimalNumber *decimal = [NSDecimalNumber decimalNumberWithString:text];
    return [decimal isEqual:NSDecimalNumber.notANumber] ? fail(reader, start, @"Number wound up as NaN") : decimal;
  }
  double value = strtod_l(text.UTF8String, NULL, NULL);
  return isinf(value) ? fail(reader, start, @"Number wound up as NaN") : @(value);
}

static id read_value(Reader *reader);

static BOOL enter(Reader *reader) {
  if (reader->depth++ > 512) {
    fail(reader, reader->at, @"Too many nested arrays or dictionaries");
  }
  return !reader->error;
}

static NSArray *read_array(Reader *reader) {
  if (!enter(reader)) {
    return nil;
  }
  NSMutableArray *array = [[NSMutableArray alloc] init];
  while (YES) {
    if (!skip_mark(reader)) {
      return nil;
    }
    if (peek(reader, 0) == ']') { // also behind a comma
      break;
    }
    id value = read_value(reader);
    if (!value || !skip_to_more(reader)) {
      return nil;
    }
    [array addObject:value];
    if (peek(reader, 0) == ']') {
      break;
    }
    if (peek(reader, 0) != ',') {
      return fail(reader, reader->at, @"Badly formed array");
    }
  }
  reader->at++;
  reader->depth--;
  return reader->mutable ? array : [array copy];
}

/** Reads the name of a member and what follows it, up to the value. */
static NSString *read_key(Reader *reader) {
  uint8_t c = peek(reader, 0);
  BOOL quoted = c == '"' || (reader->json5 && c == '\'');
  if (!quoted) {
    if (!reader->json5) {
      return fail(reader, reader->at, @"No string key for value in object");
    }
    int32_t first = c;
    if (c >= 0xc0) {
      int more = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
      first = c & (0x3f >> more);
      for (int i = 1; i <= more; i++) {
        first = first << 6 | (peek(reader, i) & 0x3f);
      }
    }
    if (c != '_' && c != '$' && c != '\\' && !u_isalpha(first)) {
      return fail(reader, reader->at, @"Disallowed first character in JSON5 object key");
    }
  }
  NSString *key = read_string(reader, quoted);
  if (!key || !skip_to_more(reader)) {
    return nil;
  }
  if (peek(reader, 0) != ':') {
    return fail(reader, reader->at, @"No value for key in object");
  }
  return skip_mark(reader) ? key : nil;
}

/** Reads an object from its brace on, or the members of one without braces up to the end. */
static NSDictionary *read_object(Reader *reader) {
  BOOL braceless = reader->braceless;
  reader->braceless = NO;
  if (!enter(reader)) {
    return nil;
  }
  NSMutableDictionary *object = [[NSMutableDictionary alloc] init];
  if (!braceless && !skip_mark(reader)) {
    return nil;
  }
  while (braceless ? !ended(reader) : peek(reader, 0) != '}') {
    NSString *key = read_key(reader);
    id value = key ? read_value(reader) : nil;
    if (!value || !(braceless ? skip(reader) : skip_to_more(reader))) {
      return nil;
    }
    if (!object[key]) { // the first one counts
      object[key] = value;
    }
    if (braceless ? ended(reader) : peek(reader, 0) == '}') {
      break;
    }
    if (peek(reader, 0) != ',') {
      return fail(reader, reader->at, @"Badly formed object");
    }
    if (braceless) {
      reader->at++;
      if (!skip(reader)) {
        return nil;
      }
    } else if (!skip_mark(reader)) {
      return nil;
    }
  }
  reader->at += !braceless;
  reader->depth--;
  return reader->mutable ? object : [object copy];
}

static id read_value(Reader *reader) {
  uint8_t c = peek(reader, 0);
  switch (c) {
    case '{':
      return read_object(reader);
    case '[':
      return read_array(reader);
    case '"':
      return read_string(reader, YES);
    case 't':
      return read_literal(reader, "true", @YES);
    case 'f':
      return read_literal(reader, "false", @NO);
    case 'n':
      return read_literal(reader, "null", NSNull.null);
    default:
      if (is_digit(c) || c == '-' || (reader->json5 && c && strchr("+.IN", c))) {
        return read_number(reader);
      }
      return reader->json5 && c == '\'' ? read_string(reader, YES) : fail(reader, reader->at, @"Invalid value");
  }
}

static id read_document(Reader *reader, NSJSONReadingOptions options) {
  if (!skip(reader)) {
    return nil;
  }
  if (options & NSJSONReadingTopLevelDictionaryAssumed) {
    reader->braceless = peek(reader, 0) != '{';
  } else if (ended(reader)) {
    return fail(reader, reader->at, @"JSON text did not have any content");
  } else if (!(options & NSJSONReadingFragmentsAllowed) && peek(reader, 0) != '[' && peek(reader, 0) != '{') {
    return fail(reader, reader->at, @"JSON text did not start with array or object and option to allow fragments not set.");
  }
  id value = reader->braceless ? read_object(reader) : read_value(reader);
  if (!value || !skip(reader)) {
    return nil;
  }
  return ended(reader) ? value : fail(reader, reader->at, @"Garbage at end");
}

/** The text in UTF-8 without a mark of its byte order. What it is in tells the mark, or where the first two characters, which are of ASCII, have zeros. */
static NSData *utf8_of(NSData *data) {
  const uint8_t *b = data.bytes;
  NSUInteger length = data.length;
  if (length >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf) {
    return [data subdataWithRange:NSMakeRange(3, length - 3)];
  }
  NSStringEncoding encoding = NSUTF8StringEncoding;
  NSUInteger mark = 0;
  if (length >= 4 && b[0] == 0xff && b[1] == 0xfe && !b[2] && !b[3]) {
    encoding = NSUTF32LittleEndianStringEncoding;
    mark = 4;
  } else if (length >= 4 && !b[0] && !b[1] && b[2] == 0xfe && b[3] == 0xff) {
    encoding = NSUTF32BigEndianStringEncoding;
    mark = 4;
  } else if (length >= 2 && ((b[0] == 0xff && b[1] == 0xfe) || (b[0] == 0xfe && b[1] == 0xff))) {
    encoding = b[0] == 0xff ? NSUTF16LittleEndianStringEncoding : NSUTF16BigEndianStringEncoding;
    mark = 2;
  } else if (length >= 4) {
    int zeros = !b[0] << 3 | !b[1] << 2 | !b[2] << 1 | !b[3];
    encoding = zeros == 0xe ? NSUTF32BigEndianStringEncoding : zeros == 0x7 ? NSUTF32LittleEndianStringEncoding
        : zeros == 0xa ? NSUTF16BigEndianStringEncoding : zeros == 0x5 ? NSUTF16LittleEndianStringEncoding : NSUTF8StringEncoding;
  }
  if (encoding == NSUTF8StringEncoding) {
    return data;
  }
  return [[[NSString alloc] initWithData:[data subdataWithRange:NSMakeRange(mark, length - mark)] encoding:encoding] dataUsingEncoding:NSUTF8StringEncoding];
}

static id read_json(NSData *data, NSJSONReadingOptions options, NSError **error) {
  if ((options & NSJSONReadingTopLevelDictionaryAssumed) && (options & NSJSONReadingFragmentsAllowed)) {
    [NSException raise:NSInvalidArgumentException
                format:@"NSJSONReadingAssumeTopLevelDictionary and NSJSONReadingAllowFragments cannot be set at the same time"];
  }
  id value = nil;
  NSError *failure = nil;
  NSData *text = utf8_of(data);
  if (!text || (!data.length && !(options & NSJSONReadingTopLevelDictionaryAssumed))) {
    NSString *reason = text ? @"Unable to parse empty data." : @"Unable to convert data to string";
    failure = [NSError errorWithDomain:NSCocoaErrorDomain code:NSPropertyListReadCorruptError userInfo:@{ NSDebugDescriptionErrorKey: reason }];
  } else {
    Reader reader = { .bytes = text.bytes, .length = text.length, .json5 = options & NSJSONReadingJSON5Allowed ? YES : NO,
                      .mutable = options & NSJSONReadingMutableContainers ? YES : NO };
    value = read_document(&reader, options);
    failure = value ? nil : reader.error;
  }
  if (failure && error) {
    *error = failure;
  }
  return value;
}

@implementation NSJSONSerialization (NewerReading)
+ (void)load {
  for (NSString *name in @[@"JSONObjectWithData:options:error:", @"JSONObjectWithStream:options:error:"]) {
    method_exchangeImplementations(class_getClassMethod(self, NSSelectorFromString(name)),
                                   class_getClassMethod(self, NSSelectorFromString([@"unidbg_" stringByAppendingString:name])));
  }
}
/** Since when they read like that is not known. Those of iOS 7.1 do what they do there. */
static BOOL reads_like_newer(NSJSONReadingOptions options) {
  return productVersion().integerValue >= 12 || options & (NSJSONReadingJSON5Allowed | NSJSONReadingTopLevelDictionaryAssumed);
}
+ (id)unidbg_JSONObjectWithData:(NSData *)data options:(NSJSONReadingOptions)options error:(NSError **)error {
  if (!data || !reads_like_newer(options)) { // the old method raises the exception for nil
    return [self unidbg_JSONObjectWithData:data options:options error:error];
  }
  return read_json(data, options, error);
}
+ (id)unidbg_JSONObjectWithStream:(NSInputStream *)stream options:(NSJSONReadingOptions)options error:(NSError **)error {
  if (!reads_like_newer(options)) {
    return [self unidbg_JSONObjectWithStream:stream options:options error:error];
  }
  if (!stream || stream.streamStatus == NSStreamStatusNotOpen) {
    [NSException raise:NSInvalidArgumentException format:@"*** +[%@ JSONObjectWithStream:options:error:]: %@", self,
                       stream ? @"stream is not open for reading" : @"stream parameter is nil"];
  }
  NSMutableData *data = [NSMutableData data];
  uint8_t part[4096];
  NSInteger count;
  while ((count = [stream read:part maxLength:sizeof(part)]) > 0) {
    [data appendBytes:part length:count];
  }
  if (count < 0) {
    if (error) {
      *error = stream.streamError;
    }
    return nil;
  }
  return read_json(data, options, error);
}
@end
