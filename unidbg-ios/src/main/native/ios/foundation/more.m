#import <Foundation/Foundation.h>
#import <objc/runtime.h>

// Single methods that newer systems added to many classes.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

/** What was set stays with the object. A copy of it does not have it. */
#define STORED(type, name, setter, unset, value, get) \
- (type)name { \
  id stored = objc_getAssociatedObject(self, @selector(name)); \
  return stored ? get : unset; \
} \
- (void)setter:(type)name { \
  objc_setAssociatedObject(self, @selector(name), value, OBJC_ASSOCIATION_COPY); \
}
#define STORED_INTEGER(type, name, setter, unset) STORED(type, name, setter, unset, @(name), (type) [stored integerValue])

@implementation NSUUID (Newer)
- (NSComparisonResult)compare:(NSUUID *)other {
  uuid_t own, others;
  [self getUUIDBytes:own];
  [other getUUIDBytes:others];
  int order = memcmp(own, others, sizeof(own));
  return order < 0 ? NSOrderedAscending : order ? NSOrderedDescending : NSOrderedSame;
}
@end

@implementation NSProcessInfo (NewerActivities)
- (BOOL)isiOSAppOnVision {
  return NO;
}
/** The process is not suspended, so that the activity never expires. */
- (void)performExpiringActivityWithReason:(NSString *)reason usingBlock:(void (^)(BOOL expired))block {
  dispatch_async(dispatch_get_global_queue(0, 0), ^{ block(NO); });
}
@end

@implementation NSNumberFormatter (Newer)
STORED_INTEGER(NSFormattingContext, formattingContext, setFormattingContext, NSFormattingContextUnknown)
STORED_INTEGER(NSInteger, minimumGroupingDigits, setMinimumGroupingDigits, 1)
+ (void)load {
  method_exchangeImplementations(class_getInstanceMethod(self, @selector(stringFromNumber:)),
                                 class_getInstanceMethod(self, @selector(unidbg_stringFromNumber:)));
}
/** So many digits have to be before the first separator for any to be there. */
- (NSString *)unidbg_stringFromNumber:(NSNumber *)number {
  NSInteger digits = self.minimumGroupingDigits;
  if (digits <= 1 || !self.usesGroupingSeparator || fabs(number.doubleValue) >= pow(10, self.groupingSize + digits - 1)) {
    return [self unidbg_stringFromNumber:number];
  }
  self.usesGroupingSeparator = NO;
  NSString *string = [self unidbg_stringFromNumber:number];
  self.usesGroupingSeparator = YES;
  return string;
}
@end

@implementation NSDateFormatter (NewerContext)
STORED_INTEGER(NSFormattingContext, formattingContext, setFormattingContext, NSFormattingContextUnknown)
@end

@implementation NSByteCountFormatter (Newer)
STORED_INTEGER(NSFormattingContext, formattingContext, setFormattingContext, NSFormattingContextUnknown)
@end

@implementation NSXMLParser (Newer)
STORED_INTEGER(NSXMLParserExternalEntityResolvingPolicy, externalEntityResolvingPolicy, setExternalEntityResolvingPolicy, NSXMLParserResolveExternalEntitiesNever)
STORED(NSSet<NSURL *> *, allowedExternalEntityURLs, setAllowedExternalEntityURLs, nil, allowedExternalEntityURLs, stored)
@end

@implementation NSBundle (Newer)
- (double)preservationPriorityForTag:(NSString *)tag {
  return 0;
}
- (void)setPreservationPriority:(double)priority forTags:(NSSet<NSString *> *)tags {
}
- (NSString *)localizedStringForKey:(NSString *)key value:(NSString *)value table:(NSString *)table localizations:(NSArray<NSString *> *)localizations {
  NSString *missing = @"\uffff";
  for (NSString *localization in [NSBundle preferredLocalizationsFromArray:self.localizations forPreferences:localizations]) {
    NSString *path = [self pathForResource:table ?: @"Localizable" ofType:@"strings" inDirectory:nil forLocalization:localization];
    NSString *string = [NSDictionary dictionaryWithContentsOfFile:path][key] ?: missing;
    if (string != missing) {
      return string;
    }
  }
  return value.length ? value : key;
}
@end

@implementation NSOrthography (Newer)
+ (instancetype)defaultOrthographyForLanguage:(NSString *)language {
  // With what it most likely is, such as de-Latn-DE
  NSString *full = [NSLocale canonicalLanguageIdentifierFromString:language];
  extern int32_t uloc_addLikelySubtags(const char *locale, char *full, int32_t capacity, int *status);
  extern int32_t uloc_getScript(const char *locale, char *script, int32_t capacity, int *status);
  char likely[128], script[16];
  int status = 0;
  uloc_addLikelySubtags(full.UTF8String, likely, sizeof(likely), &status);
  uloc_getScript(likely, script, sizeof(script), &status);
  NSString *name = @(script);
  return (id) [NSOrthography orthographyWithDominantScript:name languageMap:@{name: @[language]}];
}
@end

@implementation NSLinguisticTagger (Newer)
+ (NSString *)dominantLanguageForString:(NSString *)string {
  return [(NSString *) CFStringTokenizerCopyBestStringLanguage((CFStringRef) string, CFRangeMake(0, (CFIndex) string.length)) autorelease];
}
- (NSString *)dominantLanguage {
  return [NSLinguisticTagger dominantLanguageForString:self.string];
}
@end

@interface NSExpression (Old)
+ (NSExpression *)expressionForTernaryWithPredicate:(NSPredicate *)predicate trueExpression:(NSExpression *)yes falseExpression:(NSExpression *)no;
@end

@implementation NSExpression (Newer)
+ (NSExpression *)expressionForConditional:(NSPredicate *)predicate trueExpression:(NSExpression *)yes falseExpression:(NSExpression *)no {
  return [self expressionForTernaryWithPredicate:predicate trueExpression:yes falseExpression:no];
}
@end

@implementation NSString (NewerMore)
- (instancetype)initWithBytesNoCopy:(void *)bytes length:(NSUInteger)length encoding:(NSStringEncoding)encoding
                        deallocator:(void (^)(void *bytes, NSUInteger length))deallocator {
  NSString *string = [self initWithBytes:bytes length:length encoding:encoding];
  if (string && deallocator) {
    deallocator(bytes, length);
  }
  return string;
}
- (instancetype)initWithCharactersNoCopy:(unichar *)characters length:(NSUInteger)length
                             deallocator:(void (^)(unichar *characters, NSUInteger length))deallocator {
  NSString *string = [self initWithCharacters:characters length:length];
  if (deallocator) {
    deallocator(characters, length);
  }
  return string;
}
- (NSString *)variantFittingPresentationWidth:(NSInteger)width {
  return [[self copy] autorelease];
}
@end

@implementation NSStream (Newer)
+ (void)getStreamsToHostWithName:(NSString *)host port:(NSInteger)port inputStream:(NSInputStream **)input outputStream:(NSOutputStream **)output {
  CFStreamCreatePairWithSocketToHost(NULL, (CFStringRef) host, (UInt32) port, (CFReadStreamRef *) input, (CFWriteStreamRef *) output);
  [self unidbg_autorelease:input and:output];
}
+ (void)getBoundStreamsWithBufferSize:(NSUInteger)size inputStream:(NSInputStream **)input outputStream:(NSOutputStream **)output {
  CFStreamCreateBoundPair(NULL, (CFReadStreamRef *) input, (CFWriteStreamRef *) output, (CFIndex) size);
  [self unidbg_autorelease:input and:output];
}
+ (void)unidbg_autorelease:(NSInputStream **)input and:(NSOutputStream **)output {
  if (input) {
    [*input autorelease];
  }
  if (output) {
    [*output autorelease];
  }
}
@end

@implementation NSXPCConnection (Newer)
- (void)activate {
  [self resume];
}
@end

@implementation NSXPCListener (Newer)
- (void)activate {
  [self resume];
}
@end

@implementation NSAttributedString (NewerFormats)
/** Replaces every conversion of a format by its argument, with the attributes that the conversion has. An argument is one word. */
- (instancetype)initWithFormat:(NSAttributedString *)format options:(NSAttributedStringFormattingOptions)options locale:(NSLocale *)locale
                     arguments:(va_list)arguments {
  NSMutableAttributedString *result = [[format mutableCopy] autorelease];
  uintptr_t *next = (uintptr_t *) arguments, *first = next;
  for (NSUInteger i = 0; i < result.length; i++) {
    NSString *text = result.string;
    if ([text characterAtIndex:i] != '%') {
      continue;
    }
    NSUInteger end = i + 1, stars = 0, position = 0;
    for (; [@"-+ #0'.123456789hlqLztj*$" rangeOfString:[text substringWithRange:NSMakeRange(end, 1)]].location != NSNotFound; end++) {
      stars += [text characterAtIndex:end] == '*';
      if ([text characterAtIndex:end] == '$') {
        position = (NSUInteger) [text substringWithRange:NSMakeRange(i + 1, end - i - 1)].integerValue;
      }
    }
    NSRange range = NSMakeRange(i, end + 1 - i);
    NSString *conversion = [text substringWithRange:range];
    unichar kind = [text characterAtIndex:end];
    uintptr_t *from = position ? first + position - 1 : next;
    if (position) {
      conversion = [@"%" stringByAppendingString:[conversion substringFromIndex:[conversion rangeOfString:@"$"].location + 1]];
    } else if (kind != '%') {
      next += stars + 1;
    }
    NSDictionary *attributes = [result attributesAtIndex:i effectiveRange:NULL];
    NSMutableAttributedString *part;
    id object = kind == '@' ? (id) from[stars] : nil;
    if ([object isKindOfClass:[NSAttributedString class]]) {
      part = [[[NSMutableAttributedString alloc] initWithString:[object string] attributes:attributes] autorelease];
      [object enumerateAttributesInRange:NSMakeRange(0, [object length]) options:0 usingBlock:^(NSDictionary *own, NSRange at, BOOL *stop) {
        if (options & NSAttributedStringFormattingInsertArgumentAttributesWithoutMerging) {
          [part setAttributes:own range:at];
        } else {
          [part addAttributes:own range:at];
        }
      }];
    } else {
      NSString *string = [[[NSString alloc] initWithFormat:conversion locale:locale arguments:(va_list) from] autorelease];
      part = [[[NSMutableAttributedString alloc] initWithString:string attributes:attributes] autorelease];
    }
    [result replaceCharactersInRange:range withAttributedString:part];
    i += part.length - 1;
  }
  return [self initWithAttributedString:result];
}
#define WITH_ARGUMENTS(last, call) \
  va_list arguments; \
  va_start(arguments, last); \
  id string = call; \
  va_end(arguments); \
  return string;
- (instancetype)initWithFormat:(NSAttributedString *)format options:(NSAttributedStringFormattingOptions)options locale:(NSLocale *)locale, ... {
  WITH_ARGUMENTS(locale, [self initWithFormat:format options:options locale:locale arguments:arguments])
}
+ (instancetype)localizedAttributedStringWithFormat:(NSAttributedString *)format, ... {
  WITH_ARGUMENTS(format, [[[self alloc] initWithFormat:format options:0 locale:[NSLocale currentLocale] arguments:arguments] autorelease])
}
+ (instancetype)localizedAttributedStringWithFormat:(NSAttributedString *)format options:(NSAttributedStringFormattingOptions)options, ... {
  WITH_ARGUMENTS(options, [[[self alloc] initWithFormat:format options:options locale:[NSLocale currentLocale] arguments:arguments] autorelease])
}
@end

@implementation NSMutableAttributedString (NewerFormats)
- (void)appendLocalizedFormat:(NSAttributedString *)format, ... {
  va_list arguments;
  va_start(arguments, format);
  [self appendAttributedString:[[[NSAttributedString alloc] initWithFormat:format options:0 locale:[NSLocale currentLocale] arguments:arguments] autorelease]];
  va_end(arguments);
}
@end
