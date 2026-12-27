#import <Foundation/Foundation.h>
#include <unicode/uidna.h>

// URLs of texts that have what a URL cannot have.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

/** The host as the name service knows it, or nil. */
static NSString *encodedHostOf(NSString *host) {
  NSUInteger length = host.length;
  UChar name[length], encoded[256];
  [host getCharacters:name range:NSMakeRange(0, length)];
  UErrorCode status = U_ZERO_ERROR;
  int32_t size = uidna_IDNToASCII(name, (int32_t) length, encoded, 256, UIDNA_ALLOW_UNASSIGNED, NULL, &status);
  return U_SUCCESS(status) ? [NSString stringWithCharacters:encoded length:(NSUInteger) size] : nil;
}

/** The part of a text up to the first of the characters, which is taken off it. */
static NSString *takeUntil(NSMutableString *text, NSString *characters) {
  NSRange end = [text rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:characters]];
  NSRange range = NSMakeRange(0, end.location == NSNotFound ? text.length : end.location);
  NSString *part = [text substringWithRange:range];
  [text deleteCharactersInRange:range];
  return part;
}

/** Encodes what a URL cannot have. A character that is encoded already stays as it is, unless again is set and something is to be encoded. */
static NSString *encoded(NSString *string, BOOL again) {
  NSMutableString *rest = [NSMutableString stringWithString:string], *url = [NSMutableString string];
  NSMutableCharacterSet *allowed = [NSMutableCharacterSet characterSetWithCharactersInString:@"!$&'()*+,;=:@/?-._~"];
  [allowed addCharactersInRange:NSMakeRange('a', 26)];
  [allowed addCharactersInRange:NSMakeRange('A', 26)];
  [allowed addCharactersInRange:NSMakeRange('0', 10)];
  NSString *(^encode)(NSString *) = ^(NSString *part) {
    NSMutableString *result = [NSMutableString string];
    BOOL valid = [part stringByRemovingPercentEncoding] != nil && !again;
    for (NSUInteger i = 0; i < part.length;) {
      NSRange range = [part rangeOfComposedCharacterSequenceAtIndex:i];
      NSString *character = [part substringWithRange:range];
      BOOL keep = valid && [character isEqualToString:@"%"];
      [result appendString:keep ? character : [character stringByAddingPercentEncodingWithAllowedCharacters:allowed]];
      i = NSMaxRange(range);
    }
    return result;
  };
  NSUInteger colon = [rest rangeOfString:@":"].location;
  if (colon != NSNotFound && [rest rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"/?#"]].location > colon) {
    [url appendFormat:@"%@:", [rest substringToIndex:colon]];
    [rest deleteCharactersInRange:NSMakeRange(0, colon + 1)];
  }
  if ([rest hasPrefix:@"//"]) {
    [rest deleteCharactersInRange:NSMakeRange(0, 2)];
    NSMutableString *authority = [NSMutableString stringWithString:takeUntil(rest, @"/?#")];
    [url appendString:@"//"];
    NSUInteger at = [authority rangeOfString:@"@" options:NSBackwardsSearch].location;
    if (at != NSNotFound) {
      [url appendFormat:@"%@@", encode([authority substringToIndex:at])];
      [authority deleteCharactersInRange:NSMakeRange(0, at + 1)];
    }
    NSString *host = [authority hasPrefix:@"["] ? authority : encodedHostOf(takeUntil(authority, @":"));
    if (!host) {
      return nil;
    }
    [url appendString:host];
    if (host != authority) {
      [url appendString:authority];
    }
  }
  [url appendString:encode(takeUntil(rest, @"?#"))];
  if ([rest hasPrefix:@"?"]) {
    [url appendString:encode(takeUntil(rest, @"#"))];
  }
  if (rest.length) {
    [url appendFormat:@"#%@", encode([rest substringFromIndex:1])];
  }
  return url;
}

@implementation NSURL (NewerStrings)
- (instancetype)initWithString:(NSString *)string encodingInvalidCharacters:(BOOL)encodingInvalidCharacters {
  NSURL *url = [NSURL URLWithString:string];
  NSString *text = url || !encodingInvalidCharacters ? string : encoded(string, NO);
  if (text) {
    return [self initWithString:text];
  }
  [self release];
  return nil;
}
+ (instancetype)URLWithString:(NSString *)string encodingInvalidCharacters:(BOOL)encodingInvalidCharacters {
  return [[[self alloc] initWithString:string encodingInvalidCharacters:encodingInvalidCharacters] autorelease];
}
- (BOOL)getPromisedItemResourceValue:(id *)value forKey:(NSURLResourceKey)key error:(NSError **)error {
  return [self getResourceValue:value forKey:key error:error];
}
/** Only macOS has files that are an alias. */
+ (instancetype)URLByResolvingAliasFileAtURL:(NSURL *)url options:(NSURLBookmarkResolutionOptions)options error:(NSError **)error {
  return (id) ([url checkResourceIsReachableAndReturnError:error] ? url : nil);
}
@end

@implementation NSURLComponents (NewerStrings)
- (instancetype)initWithString:(NSString *)string encodingInvalidCharacters:(BOOL)encodingInvalidCharacters {
  BOOL valid = [NSURLComponents componentsWithString:string] != nil;
  NSString *text = valid || !encodingInvalidCharacters ? string : encoded(string, YES);
  if (text) {
    return [self initWithString:text];
  }
  [self release];
  return nil;
}
+ (instancetype)componentsWithString:(NSString *)string encodingInvalidCharacters:(BOOL)encodingInvalidCharacters {
  return [[[self alloc] initWithString:string encodingInvalidCharacters:encodingInvalidCharacters] autorelease];
}
- (NSString *)encodedHost {
  return [self.host canBeConvertedToEncoding:NSASCIIStringEncoding] ? self.percentEncodedHost : encodedHostOf(self.host);
}
- (void)setEncodedHost:(NSString *)host {
  self.percentEncodedHost = host;
}
@end
