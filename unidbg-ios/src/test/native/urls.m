#import <Foundation/Foundation.h>
#import "io_test.h"

// How a text is read as a URL, which iOS 17 and 27 changed. Built with a new SDK, and with an old one, which NSURL keeps to.

extern uint32_t dyld_get_program_sdk_version(void);

typedef struct {
  const char *text, *encoded, *encodedBy27; // which is NULL if it is the same
  BOOL before; // whether it was one as it is
} Text;

#define NONE "none"

static const Text TEXTS[] = {
  {"https://a.b/c%20d;e?f=g&h#i", "https://a.b/c%20d;e?f=g&h#i"},
  {"https://a.b/c d?e f#g h", "https://a.b/c%20d?e%20f#g%20h"},
  {"https://a.b/中?文#字", "https://a.b/%E4%B8%AD?%E6%96%87#%E5%AD%97"},
  {"https://a.b/?q={\"a\":[1]}|^`\\", "https://a.b/?q=%7B%22a%22:%5B1%5D%7D%7C%5E%60%5C"},
  {"https://a.b/%zz%4", "https://a.b/%25zz%254"},
  {"https://a.b/c%20d e?%41", "https://a.b/c%2520d%20e?%41", "https://a.b/c%20d%20e?%41"},
  {"https://a.b/#c#d", "https://a.b/#c%23d"},
  {"https://u v:p w@a.b:81/", "https://u%20v:p%20w@a.b:81/"},
  {"https://a.b:080/c d", "https://a.b:80/c%20d", "https://a.b:080/c%20d"},
  {"https://中文.com/", "https://xn--fiq228c.com/"},
  {"https://BÜCHER.example/", "https://xn--bcher-kva.example/"},
  {"myapp://中文.com/", "myapp://xn--fiq228c.com/", "myapp://%E4%B8%AD%E6%96%87.com/"},
  {"tel://中文.com/", "tel://%E4%B8%AD%E6%96%87.com/"},
  {"https://[fe80::1%en0]/", "https://[fe80::1%25en0]/"},
  {"a b", "a%20b"},
  {"mailto:a b@c.d", "mailto:a%20b@c.d"},
  {"https://a b/", NONE},
  {"https://a.b:x/", NONE, NULL, YES},
  {"https://[::1/", NONE, NULL, YES},
  {"a_b:c d", NONE},
};

static int version() {
  return (int) NSProcessInfo.processInfo.operatingSystemVersion.majorVersion;
}
static NSString *encoded(const Text *text) {
  const char *url = version() >= 27 && text->encodedBy27 ? text->encodedBy27 : text->encoded;
  return strcmp(url, NONE) ? @(url) : nil;
}
/** Whether both are the same text or nil. */
static BOOL same(NSString *a, NSString *b) {
  if (a == b || [a isEqualToString:b]) {
    return YES;
  }
  fprintf(stderr, "%s is not %s\n", a.UTF8String, b.UTF8String);
  return NO;
}

API int url_encoding() {
  @autoreleasepool {
    NSURL *base = [NSURL URLWithString:@"http://x.y/z/w"];
    BOOL encodes = version() >= 27 || (version() >= 17 && dyld_get_program_sdk_version() >= 17 << 16);
    for (int i = 0; i < sizeof(TEXTS) / sizeof(*TEXTS); i++) {
      // Without the encoding there is a URL for the first one, and for some that are none now.
      NSString *text = @(TEXTS[i].text), *url = encodes ? encoded(&TEXTS[i]) : i == 0 || TEXTS[i].before ? text : nil;
      CHECK(same([NSURL URLWithString:text].absoluteString, url));
      CHECK(same([[NSURL alloc] initWithString:text].absoluteString, url));
      CHECK(same([NSURL URLWithString:text relativeToURL:base].relativeString, url));
    }
    if (encodes) {
      CHECK(same([NSURL URLWithString:@"a b" relativeToURL:base].absoluteString, @"http://x.y/z/a%20b"));
      CHECK(same([NSURL URLWithString:@"https://a.b/c d?e"].path, @"/c d") && same([NSURL URLWithString:@"https://a.b/?中"].query, @"%E4%B8%AD"));
    }
  }
  return 0;
}

/** For a program with a new SDK, on any system. */
API int url_encoding_by_request() {
  @autoreleasepool {
    if (@available(iOS 17, macOS 14, *)) {
      for (int i = 0; i < sizeof(TEXTS) / sizeof(*TEXTS); i++) {
        NSString *text = @(TEXTS[i].text), *url = encoded(&TEXTS[i]);
        CHECK(same([NSURL URLWithString:text encodingInvalidCharacters:YES].absoluteString, url));
        CHECK(same([NSURL URLWithString:text encodingInvalidCharacters:NO].absoluteString, i ? nil : text));
      }
      // Its components have an encoding of their own: what is encoded stays that way only if all of the component is.
      CHECK(same([NSURLComponents componentsWithString:@"https://a.b/%20c d" encodingInvalidCharacters:YES].string, @"https://a.b/%2520c%20d"));
      CHECK(same([NSURLComponents componentsWithString:@"myapp://中文.com/" encodingInvalidCharacters:YES].string, @"myapp://xn--fiq228c.com/"));
      CHECK([NSURLComponents componentsWithString:@"https://a.b/c d" encodingInvalidCharacters:NO] == nil);
    }
  }
  return 0;
}

API int url_components() {
  @autoreleasepool {
    CHECK(same([NSURLComponents componentsWithString:@"https://a.b/c d?中"].string, version() >= 17 ? @"https://a.b/c%20d?%E4%B8%AD" : nil));
    // The text stays as it is until a component changes.
    NSURLComponents *components = [NSURLComponents componentsWithString:@"https://a.b:080/c?d#e"];
    CHECK(same(components.string, @"https://a.b:080/c?d#e") && components.port.intValue == 80);
    CHECK(same([[components copy] string], @"https://a.b:080/c?d#e"));
    components.fragment = @"中";
    CHECK(same(components.string, @"https://a.b:80/c?d#%E4%B8%AD"));
    CHECK(same([NSURLComponents componentsWithString:@"about:blank#a"].string, @"about:blank#a"));

    components = [[NSURLComponents alloc] init];
    CHECK(same(components.string, @""));
    components.path = @"a b/c";
    CHECK(same(components.string, @"a%20b/c"));
    components.host = @"a.b";
    CHECK(components.string == nil); // the path has to start with a slash then
    components.path = @"/c;d";
    components.scheme = @"https";
    components.user = @"u@";
    components.password = @"p@";
    components.port = @81;
    components.queryItems = @[[NSURLQueryItem queryItemWithName:@"e" value:@"f g"]];
    CHECK(same(components.string, components.URL.absoluteString) && [components.string hasPrefix:@"https://u%40:p%40@a.b:81/c"] && [components.string hasSuffix:@"?e=f%20g"]);
    components = [[NSURLComponents alloc] init];
    components.path = @"//a";
    CHECK(components.string == nil); // that would be a host

    if (version() >= 16) {
      if (@available(iOS 16, macOS 13, *)) {
        components = [NSURLComponents componentsWithString:@"https://xn--fiq228c.com/a"];
        CHECK(same(components.host, @"中文.com") && same(components.percentEncodedHost, @"%E4%B8%AD%E6%96%87.com") && same(components.encodedHost, @"xn--fiq228c.com"));
        CHECK(same(components.URL.host, @"xn--fiq228c.com") && same([components.URL absoluteString], @"https://xn--fiq228c.com/a"));
        components.host = @"bücher.de";
        CHECK(same(components.string, @"https://xn--bcher-kva.de/a") && same(components.host, @"bücher.de"));
        components.percentEncodedHost = @"fa%C3%9F.de";
        CHECK(same(components.encodedHost, @"xn--fa-hia.de") && same(components.host, @"faß.de"));
        components.encodedHost = @"%E4%B8%AD.com";
        CHECK(same(components.string, @"https://%E4%B8%AD.com/a") && same(components.host, @"中.com") && same(components.percentEncodedHost, @"%E4%B8%AD.com"));
        components.host = @"[::1]";
        CHECK(same(components.string, @"https://[::1]/a") && same(components.host, @"[::1]"));
        components.host = @"Example.COM";
        CHECK(same(components.string, @"https://Example.COM/a") && same(components.host, @"Example.COM"));
        components.host = nil;
        CHECK(same(components.string, @"https:/a") && components.host == nil);
        components.scheme = @"tel";
        components.host = @"中文";
        CHECK(same(components.string, @"tel://%E4%B8%AD%E6%96%87/a") && same(components.host, @"中文"));
      }
    }
  }
  return 0;
}

/** Since iOS 13 what comes after a semicolon belongs to the path. */
API int url_parameters() {
  @autoreleasepool {
    BOOL path = version() >= 13;
    NSURL *url = [NSURL URLWithString:@"https://a.b/c/d.e;f=g.h?i#j"];
    CHECK(same(url.path, path ? @"/c/d.e;f=g.h" : @"/c/d.e") && same(url.parameterString, path ? nil : @"f=g.h"));
    CHECK(same(url.lastPathComponent, path ? @"d.e;f=g.h" : @"d.e") && same(url.pathExtension, path ? @"h" : @"e"));
    CHECK(same(url.query, @"i") && same(url.fragment, @"j") && same(url.absoluteString, @"https://a.b/c/d.e;f=g.h?i#j"));
    CHECK(same(url.URLByDeletingLastPathComponent.absoluteString, path ? @"https://a.b/c/?i#j" : @"https://a.b/c/;f=g.h?i#j"));
    url = [NSURL URLWithString:@"https://a.b/%E4%B8%AD;x"]; // a text of 16 bits
    CHECK(same(url.path, path ? @"/中;x" : @"/中"));
    url = [NSURL URLWithString:@"d;e" relativeToURL:[NSURL URLWithString:@"https://a.b/c/x;y"]];
    CHECK(same(url.absoluteString, @"https://a.b/c/d;e") && same(url.path, path ? @"/c/d;e" : @"/c/d"));
    CHECK(same([NSURL fileURLWithPath:@"/a;b c"].path, @"/a;b c") && same([NSURL fileURLWithPath:@"/a;b c"].lastPathComponent, @"a;b c"));
  }
  return 0;
}
