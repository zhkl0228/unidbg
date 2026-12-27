#import <Foundation/Foundation.h>
#include <compression.h>
#include <dlfcn.h>
#include <unicode/utypes.h>

// Compressed data, and what an unknown text is.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

// The SDK has no header for these
typedef struct UCharsetDetector UCharsetDetector;
typedef struct UCharsetMatch UCharsetMatch;
extern UCharsetDetector *ucsdet_open(UErrorCode *status);
extern void ucsdet_close(UCharsetDetector *detector);
extern void ucsdet_setText(UCharsetDetector *detector, const char *text, int32_t length, UErrorCode *status);
extern const UCharsetMatch **ucsdet_detectAll(UCharsetDetector *detector, int32_t *count, UErrorCode *status);
extern const char *ucsdet_getName(const UCharsetMatch *match, UErrorCode *status);

static NSData *compressed(NSData *data, NSDataCompressionAlgorithm algorithm, compression_stream_operation operation, NSError **error) {
  static const compression_algorithm algorithms[] = {
    [NSDataCompressionAlgorithmLZFSE] = COMPRESSION_LZFSE, [NSDataCompressionAlgorithmLZ4] = COMPRESSION_LZ4,
    [NSDataCompressionAlgorithmLZMA] = COMPRESSION_LZMA, [NSDataCompressionAlgorithmZlib] = COMPRESSION_ZLIB, COMPRESSION_BROTLI,
  };
  static typeof(&compression_stream_init) init;
  static typeof(&compression_stream_process) process;
  static typeof(&compression_stream_destroy) destroy;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    void *library = dlopen("/usr/lib/libcompression.dylib", RTLD_LAZY);
    init = dlsym(library, "compression_stream_init");
    process = dlsym(library, "compression_stream_process");
    destroy = dlsym(library, "compression_stream_destroy");
  });
  compression_stream stream;
  compression_status status = init(&stream, operation, algorithms[algorithm]);
  NSMutableData *output = [NSMutableData data];
  if (status == COMPRESSION_STATUS_OK) {
    uint8_t buffer[0x4000];
    stream.src_ptr = data.bytes;
    stream.src_size = data.length;
    size_t written, left;
    do {
      stream.dst_ptr = buffer;
      stream.dst_size = sizeof(buffer);
      left = stream.src_size;
      status = process(&stream, COMPRESSION_STREAM_FINALIZE);
      written = sizeof(buffer) - stream.dst_size;
      [output appendBytes:buffer length:written];
    } while (status == COMPRESSION_STATUS_OK && (written || stream.src_size < left)); // nothing happens when the end is missing
    destroy(&stream);
  }
  if (status == COMPRESSION_STATUS_END && !(operation == COMPRESSION_STREAM_DECODE && data.length == 0)) {
    return output;
  }
  if (error) {
    NSInteger code = operation == COMPRESSION_STREAM_ENCODE ? NSCompressionFailedError : NSDecompressionFailedError;
    *error = [NSError errorWithDomain:NSCocoaErrorDomain code:code userInfo:nil];
  }
  return nil;
}

@implementation NSData (NewerData)
- (instancetype)compressedDataUsingAlgorithm:(NSDataCompressionAlgorithm)algorithm error:(NSError **)error {
  return (id) compressed(self, algorithm, COMPRESSION_STREAM_ENCODE, error);
}
- (instancetype)decompressedDataUsingAlgorithm:(NSDataCompressionAlgorithm)algorithm error:(NSError **)error {
  return (id) compressed(self, algorithm, COMPRESSION_STREAM_DECODE, error);
}
@end

@implementation NSMutableData (NewerData)
- (BOOL)unidbg_replaceBy:(NSData *)data {
  if (data) {
    [self setData:data];
  }
  return data != nil;
}
- (BOOL)compressUsingAlgorithm:(NSDataCompressionAlgorithm)algorithm error:(NSError **)error {
  return [self unidbg_replaceBy:[self compressedDataUsingAlgorithm:algorithm error:error]];
}
- (BOOL)decompressUsingAlgorithm:(NSDataCompressionAlgorithm)algorithm error:(NSError **)error {
  return [self unidbg_replaceBy:[self decompressedDataUsingAlgorithm:algorithm error:error]];
}
@end

/** What ICU takes the data for, the most likely first. */
static NSArray *detectedEncodings(NSData *data) {
  NSMutableArray *encodings = [NSMutableArray array];
  UErrorCode status = U_ZERO_ERROR;
  UCharsetDetector *detector = ucsdet_open(&status);
  ucsdet_setText(detector, data.bytes, (int32_t) data.length, &status);
  int32_t count = 0;
  const UCharsetMatch **matches = ucsdet_detectAll(detector, &count, &status);
  for (int32_t i = 0; i < count && U_SUCCESS(status); i++) {
    CFStringRef name = CFStringCreateWithCString(NULL, ucsdet_getName(matches[i], &status), kCFStringEncodingASCII);
    CFStringEncoding encoding = CFStringConvertIANACharSetNameToEncoding(name);
    if (encoding == kCFStringEncodingShiftJIS) {
      [encodings addObject:@(NSShiftJISStringEncoding)]; // which iOS 7.1 has for another one only
    } else if (encoding != kCFStringEncodingInvalidId) {
      [encodings addObject:@(CFStringConvertEncodingToNSStringEncoding(encoding))];
    }
    CFRelease(name);
  }
  ucsdet_close(detector);
  return encodings;
}

@implementation NSString (NewerEncodings)
+ (NSStringEncoding)stringEncodingForData:(NSData *)data encodingOptions:(NSDictionary<NSStringEncodingDetectionOptionsKey, id> *)options
                          convertedString:(NSString **)string usedLossyConversion:(BOOL *)usedLossyConversion {
  NSArray *suggested = options[NSStringEncodingDetectionSuggestedEncodingsKey] ?: @[];
  NSArray *disallowed = options[NSStringEncodingDetectionDisallowedEncodingsKey] ?: @[];
  NSMutableArray *candidates = [NSMutableArray array];
  if (![options[NSStringEncodingDetectionUseOnlySuggestedEncodingsKey] boolValue]) {
    const uint8_t *bytes = data.bytes;
    if (data.length >= 2 && ((bytes[0] == 0xfe && bytes[1] == 0xff) || (bytes[0] == 0xff && bytes[1] == 0xfe))) {
      [candidates addObject:@(NSUnicodeStringEncoding)];
    }
    BOOL ascii = data.length != 0, wide = NO; // iOS 7.1 takes any byte for ASCII
    NSUInteger zeros[2] = { 0 }; // at the even places and at the odd ones
    for (NSUInteger i = 0; i < data.length; i++) {
      ascii &= bytes[i] < 0x80;
      wide |= bytes[i] == 0;
      zeros[i % 2] += bytes[i] == 0;
    }
    if (wide && data.length % 2 == 0 && MIN(zeros[0], zeros[1]) == 0) {
      [candidates addObject:@(zeros[0] ? NSUTF16BigEndianStringEncoding : NSUTF16LittleEndianStringEncoding)];
    }
    if (ascii && !wide) {
      [candidates addObject:@(NSASCIIStringEncoding)];
    }
    if (!wide) {
      [candidates addObject:@(NSUTF8StringEncoding)];
    }
    [candidates addObjectsFromArray:suggested];
    [candidates addObjectsFromArray:detectedEncodings(data)];
  } else {
    [candidates addObjectsFromArray:suggested];
  }
  NSString *text = nil;
  NSStringEncoding encoding = 0;
  for (NSNumber *candidate in candidates) {
    if (![disallowed containsObject:candidate] && (text = [[[NSString alloc] initWithData:data encoding:candidate.unsignedIntegerValue] autorelease])) {
      encoding = candidate.unsignedIntegerValue;
      break;
    }
  }
  if (string) {
    *string = text;
  }
  if (usedLossyConversion) {
    *usedLossyConversion = NO;
  }
  return encoding;
}

/** The arguments that a format takes, each as its length and conversion, by their position. */
static NSArray *argumentsOf(NSString *format) {
  NSMutableArray *arguments = [NSMutableArray array];
  NSCharacterSet *flags = [NSCharacterSet characterSetWithCharactersInString:@"-+ #0'.123456789"], *lengths = [NSCharacterSet characterSetWithCharactersInString:@"hlqLztj"];
  for (NSUInteger i = 0, length = format.length; i < length; i++) {
    if ([format characterAtIndex:i] != '%') {
      continue;
    }
    NSUInteger position = 0, start = ++i;
    for (; i < length && [[NSCharacterSet decimalDigitCharacterSet] characterIsMember:[format characterAtIndex:i]]; i++) {
      position = position * 10 + [format characterAtIndex:i] - '0';
    }
    if (i < length && [format characterAtIndex:i] == '$') {
      i++;
    } else {
      position = 0;
      i = start;
    }
    NSMutableString *kind = [NSMutableString string];
    for (; i < length; i++) {
      unichar c = [format characterAtIndex:i];
      if (c == '*') {
        [arguments addObject:@"d"];
      } else if ([lengths characterIsMember:c]) {
        [kind appendFormat:@"%C", c];
      } else if (![flags characterIsMember:c]) {
        [kind appendFormat:@"%C", (unichar) (c == 'i' ? 'd' : c)];
        break;
      }
    }
    if ([kind isEqualToString:@"%"]) {
      continue;
    }
    if (position == 0) {
      [arguments addObject:kind];
      continue;
    }
    while (arguments.count < position) {
      [arguments addObject:@""];
    }
    arguments[position - 1] = kind;
  }
  return arguments;
}

/** A format can take less than there is, but nothing else. */
static BOOL isValid(NSString *format, NSString *valid, NSError **error) {
  NSArray *wanted = argumentsOf(format), *given = argumentsOf(valid);
  BOOL matches = wanted.count <= given.count;
  for (NSUInteger i = 0; matches && i < wanted.count; i++) {
    matches = [wanted[i] length] == 0 || [wanted[i] isEqual:given[i]];
  }
  if (!matches && error) {
    NSString *text = [NSString stringWithFormat:@"Format '%@' does not match expected '%@'", format, valid];
    *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFormattingError userInfo:@{@"NSDebugDescription": text}];
  }
  return matches;
}

- (instancetype)initWithValidatedFormat:(NSString *)format validFormatSpecifiers:(NSString *)valid locale:(id)locale arguments:(va_list)arguments
                                  error:(NSError **)error {
  if (isValid(format, valid, error)) {
    return [self initWithFormat:format locale:locale arguments:arguments];
  }
  [self release];
  return nil;
}
- (instancetype)initWithValidatedFormat:(NSString *)format validFormatSpecifiers:(NSString *)valid arguments:(va_list)arguments error:(NSError **)error {
  return [self initWithValidatedFormat:format validFormatSpecifiers:valid locale:nil arguments:arguments error:error];
}
#define WITH_ARGUMENTS(call) \
  va_list arguments; \
  va_start(arguments, error); \
  id string = call; \
  va_end(arguments); \
  return string;
- (instancetype)initWithValidatedFormat:(NSString *)format validFormatSpecifiers:(NSString *)valid error:(NSError **)error, ... {
  WITH_ARGUMENTS([self initWithValidatedFormat:format validFormatSpecifiers:valid locale:nil arguments:arguments error:error])
}
- (instancetype)initWithValidatedFormat:(NSString *)format validFormatSpecifiers:(NSString *)valid locale:(id)locale error:(NSError **)error, ... {
  WITH_ARGUMENTS([self initWithValidatedFormat:format validFormatSpecifiers:valid locale:locale arguments:arguments error:error])
}
+ (instancetype)stringWithValidatedFormat:(NSString *)format validFormatSpecifiers:(NSString *)valid error:(NSError **)error, ... {
  WITH_ARGUMENTS([[[self alloc] initWithValidatedFormat:format validFormatSpecifiers:valid locale:nil arguments:arguments error:error] autorelease])
}
+ (instancetype)localizedStringWithValidatedFormat:(NSString *)format validFormatSpecifiers:(NSString *)valid error:(NSError **)error, ... {
  WITH_ARGUMENTS([[[self alloc] initWithValidatedFormat:format validFormatSpecifiers:valid locale:[NSLocale currentLocale] arguments:arguments
                                                  error:error] autorelease])
}
@end
