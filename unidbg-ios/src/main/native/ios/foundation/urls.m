#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <unicode/uidna.h>
#include "../product_version.h"

// URLs of texts that have what a URL cannot have, such as "https://a.b/c d". Since iOS 17 that is encoded, before there is no URL.

#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"

typedef struct {
  const char *start, *end;
} Part; // start is NULL if the URL does not have it

typedef struct {
  Part scheme, user, password, host, port, path, query, fragment;
} Parts;

typedef enum { URL, NO_SCHEME, NO_URL } Kind;

// How a text is read. The rules are those of URLParser.swift of https://github.com/swiftlang/swift-foundation, and of CoreFoundation of iOS 27.
enum {
  ENCODE = 1, // what a URL cannot have, instead of refusing the text
  LOOSE = 2, // a URL, not its components: the scheme may be empty, and there may be a colon without a port
  KEEP = 4, // iOS 27: what is encoded already stays as it is, and the host goes by the scheme
  NO_COLON = 8, // in a password
};

#define UNRESERVED "-._~"
#define NAME UNRESERVED "!$&'()*+,;="
#define PATH NAME ":@/"
#define QUERY PATH "?"

static bool letter(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static bool digit(char c) {
  return c >= '0' && c <= '9';
}
/** Whether it is a letter, a digit or one of the others. */
static bool among(char c, const char *others) {
  return letter(c) || digit(c) || (c && strchr(others, c));
}
static bool encodedAt(const char *text, const char *end) {
  return end - text > 2 && *text == '%' && isxdigit(text[1]) && isxdigit(text[2]);
}
static Part partOf(NSData *data) {
  return (Part) {data.bytes, data.bytes + data.length};
}
static Part bytesOf(NSString *string) {
  return partOf([string dataUsingEncoding:NSUTF8StringEncoding]);
}
static NSString *stringOf(NSData *data) {
  return data ? [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease] : nil;
}
static const char *find(Part part, const char *characters) {
  const char *c = part.start;
  while (c < part.end && !(*c && strchr(characters, *c))) {
    c++;
  }
  return c;
}
static bool valid(Part part, const char *others, bool percent) {
  for (const char *c = part.start; c < part.end; c++) {
    if (percent && encodedAt(c, part.end)) {
      c += 2;
    } else if (!among(*c, others)) {
      return false;
    }
  }
  return true;
}
/** An address in brackets, with the percent sign in front of its zone encoded, or a name. */
static bool isLiteral(Part host) {
  return host.end - host.start > 1 && *host.start == '[' && host.end[-1] == ']';
}
static bool validHost(Part host) {
  if (!isLiteral(host)) {
    return valid(host, NAME, true);
  }
  const char *zone = find(host, "%");
  Part address = {host.start + 1, zone < host.end ? zone : host.end - 1};
  return valid(address, NAME ":", false) && (zone == host.end || (!strncmp(zone, "%25", 3) && valid((Part) {zone + 3, host.end - 1}, UNRESERVED, true)));
}

static bool readAuthority(Part authority, Parts *parts, bool loose) {
  const char *at = authority.end;
  while (at > authority.start && at[-1] != '@') {
    at--;
  }
  if (at > authority.start) {
    parts->user = (Part) {authority.start, at - 1};
    const char *colon = find(parts->user, ":");
    if (colon < parts->user.end) {
      parts->password = (Part) {colon + 1, parts->user.end};
      parts->user.end = colon;
    }
    authority.start = at;
  }
  const char *end = authority.start < authority.end && *authority.start == '[' ? find(authority, "]") : authority.end;
  end = end < authority.end ? end + 1 : find(authority, ":");
  parts->host = (Part) {authority.start, end};
  if (end < authority.end) {
    if (*end != ':') {
      return false;
    }
    if (loose || end + 1 < authority.end) {
      parts->port = (Part) {end + 1, authority.end};
    }
  }
  return true;
}

/** Takes a text apart, all of it, or what comes after a scheme. */
static Kind readParts(Part text, bool loose, bool scheme, Parts *parts) {
  if (scheme) {
    const char *colon = find(text, ":/?#[]@");
    if (colon < text.end && *colon == ':' && (loose || colon > text.start)) {
      parts->scheme = (Part) {text.start, colon};
      if (colon > text.start && !(letter(*text.start) && valid(parts->scheme, "+-.", false))) {
        return NO_SCHEME;
      }
      text.start = colon + 1;
    }
  }
  if (text.end - text.start > 1 && !strncmp(text.start, "//", 2)) {
    Part authority = {text.start + 2, text.end};
    text.start = authority.end = find(authority, "/?#");
    if (!readAuthority(authority, parts, loose)) {
      return NO_URL;
    }
    for (const char *c = parts->port.start; scheme && c < parts->port.end; c++) {
      if (!digit(*c)) {
        return NO_URL;
      }
    }
  }
  const char *query = find(text, "?#");
  parts->path = (Part) {text.start, query};
  if (query < text.end && *query == '?') {
    parts->query = (Part) {query + 1, text.end};
    parts->query.end = query = find(parts->query, "#");
  }
  if (query < text.end) {
    parts->fragment = (Part) {query + 1, text.end};
  }
  return URL;
}

static void append(NSMutableData *url, Part part) {
  [url appendBytes:part.start length:part.end - part.start];
}
static void encode(NSMutableData *url, Part part, const char *others, bool keep) {
  for (const char *c = part.start; c < part.end; c++) {
    if (among(*c, others)) {
      [url appendBytes:c length:1];
    } else if (keep && encodedAt(c, part.end)) {
      [url appendBytes:c length:3];
      c += 2;
    } else {
      char code[4];
      snprintf(code, sizeof(code), "%%%02X", (unsigned char) *c);
      [url appendBytes:code length:3];
    }
  }
}
static void encodeIfWrong(NSMutableData *url, const char *before, Part part, const char *others, bool keep) {
  if (part.start) {
    [url appendBytes:before length:strlen(before)];
    encode(url, part, others, keep || valid(part, others, true));
  }
}

typedef int32_t (*Transcoder)(const UIDNA *, const char *, int32_t, char *, int32_t, UIDNAInfo *, UErrorCode *);

/** The name in the other form, or nil if it is not one. */
static NSData *transcoded(Part name, Transcoder transcoder, uint32_t allowedErrors) {
  static UIDNA *idna;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    UErrorCode status = U_ZERO_ERROR;
    idna = uidna_openUTS46(UIDNA_CHECK_BIDI | UIDNA_CHECK_CONTEXTJ | UIDNA_NONTRANSITIONAL_TO_ASCII | UIDNA_NONTRANSITIONAL_TO_UNICODE, &status);
  });
  char other[2048];
  UIDNAInfo info = UIDNA_INFO_INITIALIZER;
  UErrorCode status = U_ZERO_ERROR;
  int32_t size = transcoder(idna, name.start, (int32_t) (name.end - name.start), other, sizeof(other), &info, &status);
  return U_SUCCESS(status) && !(info.errors & ~allowedErrors) && size > 0 ? [NSData dataWithBytes:other length:(NSUInteger) size] : nil;
}
/** The name as the name service knows it, such as "xn--fiq228c.com". */
static NSData *asciiOf(Part name) {
  return transcoded(name, uidna_nameToASCII_UTF8, 0);
}
/** The name as it is written. */
static NSData *unicodeOf(Part name) {
  return transcoded(name, uidna_nameToUnicodeUTF8, UIDNA_ERROR_EMPTY_LABEL | UIDNA_ERROR_LABEL_TOO_LONG | UIDNA_ERROR_DOMAIN_NAME_TOO_LONG |
    UIDNA_ERROR_LEADING_HYPHEN | UIDNA_ERROR_TRAILING_HYPHEN | UIDNA_ERROR_HYPHEN_3_4);
}

static bool isOneOf(Part scheme, const char *schemes) { // each with a space on both sides
  char name[32];
  int size = snprintf(name, sizeof(name), " %.*s ", (int) (scheme.end - scheme.start), scheme.start ?: "");
  return size < sizeof(name) && strcasestr(schemes, name);
}

// The schemes with hosts that are not known to the name service, up to iOS 26
#define TO_PERCENT " tel telemergencycall telprompt callto facetime facetime-prompt facetime-audio facetime-audio-prompt imap pop " \
  "addressbook contact phasset http+unix https+unix ws+unix wss+unix "
// and those with hosts that are, since iOS 27
#define TO_ASCII " http https ws wss ftp file "

/** The host of a URL that has what it cannot have, or false if there is no way to write it. */
static bool encodeHost(NSMutableData *url, Part scheme, Part host, bool keep) {
  if (isLiteral(host)) {
    const char *zone = find(host, "%");
    NSMutableData *address = [NSMutableData dataWithBytes:host.start length:zone - host.start];
    if (zone < host.end) {
      encode(address, (Part) {zone, host.end - 1}, UNRESERVED, false);
      [address appendBytes:"]" length:1];
    }
    [url appendData:address];
    return validHost(partOf(address));
  }
  if (keep ? !isOneOf(scheme, TO_ASCII) : isOneOf(scheme, TO_PERCENT)) {
    encode(url, host, NAME, keep);
    return !keep || *host.start != '[';
  }
  NSData *name = asciiOf(host);
  [url appendData:name ?: [NSData data]];
  return name && validHost(partOf(name));
}

/** The text of a URL, or nil if there is none. */
static NSString *urlOf(NSString *string, int rules) {
  Part text = bytesOf(string);
  bool keep = rules & KEEP, mayEncode = rules & ENCODE;
  Parts parts = {};
  Kind kind = readParts(text, rules & LOOSE, true, &parts);
  if (kind == NO_SCHEME && keep && mayEncode) { // iOS 27 takes "1a:b" for a path
    parts = (Parts) {};
    kind = readParts(text, true, false, &parts);
    if (!valid(parts.user, NAME, true) || !valid(parts.password, NAME ":", true) || !validHost(parts.host) || !valid(parts.path, PATH, true)) {
      return nil;
    }
  }
  if (kind != URL) {
    return nil;
  }
  const char *password = rules & NO_COLON ? NAME : NAME ":";
  bool hostIsValid = validHost(parts.host);
  if (hostIsValid && valid(parts.user, NAME, true) && valid(parts.password, password, true) && valid(parts.path, PATH, true) &&
      valid(parts.query, QUERY, true) && valid(parts.fragment, QUERY, true)) {
    return string;
  }
  if (!mayEncode) {
    return nil;
  }
  NSMutableData *url = [NSMutableData dataWithCapacity:(NSUInteger) (text.end - text.start) * 2];
  if (parts.scheme.start) {
    append(url, (Part) {parts.scheme.start, parts.scheme.end + 1});
  }
  if (parts.host.start) {
    [url appendBytes:"//" length:2];
    if (parts.user.start) {
      encodeIfWrong(url, "", parts.user, NAME, keep);
      encodeIfWrong(url, ":", parts.password, password, keep);
      [url appendBytes:"@" length:1];
    }
    if (hostIsValid) {
      append(url, parts.host);
    } else if (!encodeHost(url, parts.scheme, parts.host, keep)) {
      return nil;
    }
    if (parts.port.start && (keep || parts.port.start < parts.port.end)) {
      while (!keep && parts.port.end - parts.port.start > 1 && *parts.port.start == '0') {
        parts.port.start++;
      }
      [url appendBytes:":" length:1];
      append(url, parts.port);
    }
  }
  if (keep || valid(parts.path, PATH, true)) {
    encodeIfWrong(url, "", parts.path, PATH, keep);
  } else { // a colon would be taken for the end of a scheme
    const char *slash = find(parts.path, "/");
    encode(url, (Part) {parts.path.start, slash}, NAME "@", false);
    encode(url, (Part) {slash, parts.path.end}, PATH, false);
  }
  encodeIfWrong(url, "?", parts.query, QUERY, keep);
  encodeIfWrong(url, "#", parts.fragment, QUERY, keep);
  return stringOf(url);
}

extern uint32_t dyld_get_program_sdk_version(void);

static bool isSystem(int version) {
  static NSInteger system;
  system = system ?: productVersion().integerValue;
  return system >= version;
}
static bool isProgramOf(uint32_t sdk) {
  return dyld_get_program_sdk_version() >= sdk << 16;
}

// Those of iOS 7.1
static id (*initURL)(NSURL *, SEL, NSString *, NSURL *);
static id (*initComponents)(NSURLComponents *, SEL, NSString *);
static NSString *(*hostOf)(NSURLComponents *, SEL);
static NSString *(*encodedHostOf)(NSURLComponents *, SEL);
static void (*setEncodedHostOf)(NSURLComponents *, SEL, NSString *);

/** NSURLComponents itself is only the abstract class. */
static IMP replaceInComponents(SEL selector, SEL replacement) {
  Method method = class_getInstanceMethod(objc_getClass("__NSConcreteURLComponents"), selector);
  return method_setImplementation(method, [NSURLComponents instanceMethodForSelector:replacement]);
}

@implementation NSURL (NewerStrings)
+ (void)load {
  Method initializer = class_getInstanceMethod(self, @selector(initWithString:relativeToURL:));
  initURL = (id (*)(NSURL *, SEL, NSString *, NSURL *)) method_getImplementation(initializer);
  if (isSystem(27) || (isSystem(17) && isProgramOf(17))) {
    method_setImplementation(initializer, [self instanceMethodForSelector:@selector(unidbg_initWithString:relativeToURL:)]);
  }
}
- (instancetype)unidbg_initWithURL:(NSString *)url ofString:(NSString *)string relativeToURL:(NSURL *)base {
  if (url || !string) {
    return initURL(self, @selector(initWithString:relativeToURL:), url, base);
  }
  [self release];
  return nil;
}
- (instancetype)unidbg_initWithString:(NSString *)string relativeToURL:(NSURL *)base {
  return [self unidbg_initWithURL:urlOf(string, ENCODE | LOOSE | (isSystem(27) ? KEEP : 0)) ofString:string relativeToURL:base];
}
/** A program for an older SDK gets what iOS 7.1 takes for a URL, before iOS 27 even if it asks to encode the others. */
- (instancetype)initWithString:(NSString *)string encodingInvalidCharacters:(BOOL)encodingInvalidCharacters {
  if (encodingInvalidCharacters && (isProgramOf(17) || isSystem(27))) {
    return [self unidbg_initWithString:string relativeToURL:nil];
  }
  NSString *url = isProgramOf(17) ? urlOf(string, LOOSE | (isSystem(27) ? KEEP | NO_COLON : 0)) : string;
  return [self unidbg_initWithURL:url ofString:string relativeToURL:nil];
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
+ (void)load {
  Method initializer = class_getInstanceMethod(objc_getClass("__NSConcreteURLComponents"), @selector(initWithString:));
  initComponents = (id (*)(NSURLComponents *, SEL, NSString *)) method_getImplementation(initializer);
  if (isSystem(17)) {
    replaceInComponents(@selector(initWithString:), @selector(unidbg_initWithString:));
  }
  // They have the host as it is in the URL. What iOS 7.1 calls percentEncodedHost is that, and is encodedHost since iOS 16.
  if (isSystem(16)) {
    hostOf = (NSString *(*)(NSURLComponents *, SEL)) replaceInComponents(@selector(host), @selector(unidbg_host));
    encodedHostOf = (NSString *(*)(NSURLComponents *, SEL)) replaceInComponents(@selector(percentEncodedHost), @selector(unidbg_percentEncodedHost));
    replaceInComponents(@selector(setHost:), @selector(unidbg_setHost:));
    setEncodedHostOf = (void (*)(NSURLComponents *, SEL, NSString *)) replaceInComponents(@selector(setPercentEncodedHost:), @selector(unidbg_setPercentEncodedHost:));
  }
}
- (instancetype)unidbg_initWithString:(NSString *)string {
  return [self initWithString:string encodingInvalidCharacters:YES];
}
- (instancetype)initWithString:(NSString *)string encodingInvalidCharacters:(BOOL)encodingInvalidCharacters {
  NSString *url = urlOf(string, (encodingInvalidCharacters ? ENCODE : 0) | (isSystem(27) ? NO_COLON : 0));
  if (url || !string) {
    // That of iOS 7.1 does not take a colon in a password.
    return initComponents(self, @selector(initWithString:), urlOf(url, ENCODE | KEEP | NO_COLON));
  }
  [self release];
  return nil;
}
+ (instancetype)componentsWithString:(NSString *)string encodingInvalidCharacters:(BOOL)encodingInvalidCharacters {
  return [[[self alloc] initWithString:string encodingInvalidCharacters:encodingInvalidCharacters] autorelease];
}
- (NSString *)unidbg_string { // from its parts
  NSString *user = self.percentEncodedUser, *password = self.percentEncodedPassword, *host = self.unidbg_hostOfURL;
  NSString *path = self.percentEncodedPath, *query = self.percentEncodedQuery, *fragment = self.percentEncodedFragment;
  NSNumber *port = self.port;
  BOOL authority = user || password || host || port;
  if (authority ? path.length && ![path hasPrefix:@"/"] : [path hasPrefix:@"//"]) {
    return nil;
  }
  NSMutableString *string = [NSMutableString string];
  if (self.scheme) {
    [string appendFormat:@"%@:", self.scheme];
  }
  if (authority) {
    [string appendString:@"//"];
  }
  [string appendString:user ?: @""];
  if (password) {
    [string appendFormat:@":%@", password];
  }
  if (user || password) {
    [string appendString:@"@"];
  }
  [string appendString:host ?: @""];
  if (port) {
    [string appendFormat:@":%@", port];
  }
  [string appendString:path ?: @""];
  if (query) {
    [string appendFormat:@"?%@", query];
  }
  if (fragment) {
    [string appendFormat:@"#%@", fragment];
  }
  return string;
}
/** The text that was read as long as no part of it is another one, even if it is not what the parts give, such as the "http://a.b:080". */
- (NSString *)string {
  NSString *read = object_getIvar(self, class_getInstanceVariable(object_getClass(self), "_urlString"));
  NSString *string = [self unidbg_string];
  NSString *before = read ? [NSURLComponents componentsWithString:read].unidbg_string : nil;
  return before && [before isEqualToString:string] ? read : string;
}
- (NSString *)unidbg_hostOfURL {
  return isSystem(16) ? encodedHostOf(self, @selector(percentEncodedHost)) : self.percentEncodedHost;
}
/** Below iOS 16, where only a program asks for it that is for a newer system, a URL has "b%C3%BCcher.de" for this "xn--bcher-kva.de". */
- (NSString *)encodedHost {
  NSString *host = self.unidbg_hostOfURL;
  bool other = !isSystem(16) && [host rangeOfString:@"%"].length;
  return (other ? stringOf(asciiOf(bytesOf(self.host))) : nil) ?: host;
}
- (void)setEncodedHost:(NSString *)host {
  if (isSystem(16)) {
    setEncodedHostOf(self, @selector(setPercentEncodedHost:), host);
  } else {
    self.percentEncodedHost = host;
  }
}
- (NSString *)unidbg_host {
  NSString *host = self.unidbg_hostOfURL;
  if (!host.length) {
    return host;
  }
  if ([host rangeOfString:@"%"].length) {
    return hostOf(self, @selector(host));
  }
  NSString *written = stringOf(unicodeOf(bytesOf(host)));
  return written && [written caseInsensitiveCompare:host] == NSOrderedSame ? host : written;
}
- (NSString *)unidbg_percentEncodedHost {
  NSString *host = self.unidbg_hostOfURL;
  if ([host rangeOfString:@"%"].length || [host hasPrefix:@"["]) {
    return host;
  }
  return [self.host stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLHostAllowedCharacterSet]];
}
- (void)unidbg_setHost:(NSString *)host {
  Part name = bytesOf(host);
  if (host && !validHost(name)) {
    NSMutableData *encoded = [NSMutableData data];
    if (!encodeHost(encoded, bytesOf(self.scheme), name, false)) {
      encoded.length = 0;
      encode(encoded, name, NAME, false);
    }
    host = stringOf(encoded);
  }
  self.encodedHost = host;
}
- (void)unidbg_setPercentEncodedHost:(NSString *)host {
  self.encodedHost = host;
  if ([host rangeOfString:@"%"].length && !isOneOf(bytesOf(self.scheme), TO_PERCENT) && ![host hasPrefix:@"["]) {
    self.host = [host stringByRemovingPercentEncoding];
  }
}
@end
