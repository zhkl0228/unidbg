#import <Foundation/Foundation.h>
#import "types.h"

// The types of files. What the system declares is in types.txt, that types.py made of iOS 26.5 and that the linker puts into a section.
// What the target declares is in the Info.plist of the main bundle. How they are looked up, which one is preferred and how the names of
// dynamic types are made is as in iOS 26.5.

extern const char TYPES[] __asm("section$start$__TEXT$__types");
extern const char TYPES_END[] __asm("section$end$__TEXT$__types");

enum { IDENTIFIER, CONFORMS_TO, DESCRIPTION, WILDCARD, EXTENSIONS, MIME_TYPES, MODEL_CODES, BLUETOOTH_PRODUCTS, REFERENCE_URL, COLUMNS };

typedef struct {
  const char *start;
  size_t length;
} Text;

static const struct {
  const void *class;
  int column;
  char separator;
} TAG_CLASSES[] = {
  {&kUTTagClassFilenameExtension, EXTENSIONS, ' '},
  {&kUTTagClassMIMEType, MIME_TYPES, ' '},
  {&_UTTagClassDeviceModelCode, MODEL_CODES, '|'},
  {&_UTTagClassBluetoothProduct, BLUETOOTH_PRODUCTS, ' '},
};
#define TAG_CLASS_COUNT (sizeof(TAG_CLASSES) / sizeof(*TAG_CLASSES))
#define TAG_CLASS(i) ((__bridge NSString *) *(const CFStringRef *) TAG_CLASSES[i].class)

#pragma mark - What the system declares

/** Gives the columns of the next line. */
static BOOL next_line(const char **position, Text *columns) {
  if (*position == TYPES_END) {
    return NO;
  }
  const char *end = memchr(*position, '\n', (size_t) (TYPES_END - *position));
  const char *start = *position;
  for (int i = 0; i < COLUMNS; i++) {
    const char *stop = i == COLUMNS - 1 ? end : memchr(start, '\t', (size_t) (end - start));
    columns[i] = (Text) {start, (size_t) (stop - start)};
    start = stop + 1;
  }
  *position = end + 1;
  return YES;
}

static NSString *string(Text text) {
  return [[NSString alloc] initWithBytes:text.start length:text.length encoding:NSUTF8StringEncoding];
}

static NSArray *list(Text text, char separator) {
  return [string(text) componentsSeparatedByString:separator == ' ' ? @" " : @"|"];
}

static BOOL contains(Text text, char separator, const char *value, size_t length) {
  const char *end = text.start + text.length;
  for (const char *start = text.start; start < end;) {
    const char *stop = memchr(start, separator, (size_t) (end - start)) ?: end;
    if ((size_t) (stop - start) == length && !memcmp(start, value, length)) {
      return YES;
    }
    start = stop + 1;
  }
  return NO;
}

static NSDictionary *declaration_in(const Text *columns) {
  NSMutableDictionary *declaration = [NSMutableDictionary dictionary];
  declaration[(__bridge NSString *) kUTTypeIdentifierKey] = string(columns[IDENTIFIER]);
  if (columns[CONFORMS_TO].length) {
    declaration[(__bridge NSString *) kUTTypeConformsToKey] = list(columns[CONFORMS_TO], ' ');
  }
  if (columns[DESCRIPTION].length) {
    declaration[(__bridge NSString *) kUTTypeDescriptionKey] = string(columns[DESCRIPTION]);
  }
  if (columns[WILDCARD].length) {
    declaration[@"UTTypeIsWildcard"] = @YES;
  }
  if (columns[REFERENCE_URL].length) {
    declaration[(__bridge NSString *) kUTTypeReferenceURLKey] = string(columns[REFERENCE_URL]);
  }
  NSMutableDictionary *tags = [NSMutableDictionary dictionary];
  for (int i = 0; i < TAG_CLASS_COUNT; i++) {
    Text text = columns[TAG_CLASSES[i].column];
    if (text.length) {
      tags[TAG_CLASS(i)] = list(text, TAG_CLASSES[i].separator);
    }
  }
  declaration[(__bridge NSString *) kUTTypeTagSpecificationKey] = tags;
  return declaration;
}

static NSDictionary *declaration_of_system(NSString *identifier) {
  const char *name = identifier.UTF8String;
  size_t length = strlen(name);
  for (const char *line = TYPES; line < TYPES_END; line = (const char *) memchr(line, '\n', (size_t) (TYPES_END - line)) + 1) {
    if (!strncmp(line, name, length) && line[length] == '\t') {
      Text columns[COLUMNS];
      next_line(&line, columns);
      return declaration_in(columns);
    }
  }
  return nil;
}

static NSArray *types_of_system(NSString *class, NSString *tag) {
  NSMutableArray *types = [NSMutableArray array];
  const char *value = tag.UTF8String;
  size_t length = strlen(value);
  for (int i = 0; i < TAG_CLASS_COUNT; i++) {
    if ([class isEqualToString:TAG_CLASS(i)]) {
      Text columns[COLUMNS];
      for (const char *position = TYPES; next_line(&position, columns);) {
        if (contains(columns[TAG_CLASSES[i].column], TAG_CLASSES[i].separator, value, length)) {
          [types addObject:string(columns[IDENTIFIER])];
        }
      }
    }
  }
  return types;
}

#pragma mark - What the target declares

static NSArray *values(id value) {
  return [value isKindOfClass:[NSString class]] ? @[value] : value;
}

/** File name extensions and MIME types are the same in upper and lower case. */
static NSString *normalized(NSString *tag, NSString *class) {
  BOOL lower = [class isEqualToString:(__bridge NSString *) kUTTagClassFilenameExtension] ||
      [class isEqualToString:(__bridge NSString *) kUTTagClassMIMEType];
  return lower ? tag.lowercaseString : tag;
}

static NSDictionary *own_declaration(NSDictionary *given, NSString *identifier) {
  NSMutableDictionary *declaration = [NSMutableDictionary dictionary];
  declaration[(__bridge NSString *) kUTTypeIdentifierKey] = identifier;
  NSArray *parents = values(given[(__bridge NSString *) kUTTypeConformsToKey]);
  if (parents) {
    declaration[(__bridge NSString *) kUTTypeConformsToKey] = [parents valueForKey:@"lowercaseString"];
  }
  NSString *description = given[(__bridge NSString *) kUTTypeDescriptionKey];
  if (description) {
    declaration[(__bridge NSString *) kUTTypeDescriptionKey] =
        [[NSBundle mainBundle] localizedStringForKey:description value:description table:@"InfoPlist"];
  }
  for (NSString *key in @[(__bridge NSString *) kUTTypeReferenceURLKey, (__bridge NSString *) kUTTypeVersionKey]) {
    if (given[key]) {
      declaration[key] = given[key];
    }
  }
  NSMutableDictionary *tags = [NSMutableDictionary dictionary];
  [given[(__bridge NSString *) kUTTypeTagSpecificationKey] enumerateKeysAndObjectsUsingBlock:^(NSString *class, id tag, BOOL *stop) {
    NSMutableArray *all = [NSMutableArray array];
    for (NSString *value in values(tag)) {
      [all addObject:normalized(value, class)];
    }
    tags[class] = all;
  }];
  declaration[(__bridge NSString *) kUTTypeTagSpecificationKey] = tags;
  return declaration;
}

/** The declarations of the main bundle that count: the first one of a type does, and none of a type of the system. */
static NSArray *own_declarations(void) {
  static NSArray *declarations;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    NSMutableArray *all = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    for (NSString *key in @[(__bridge NSString *) kUTExportedTypeDeclarationsKey, (__bridge NSString *) kUTImportedTypeDeclarationsKey]) {
      for (NSDictionary *given in [NSBundle mainBundle].infoDictionary[key]) {
        NSString *identifier = [given[(__bridge NSString *) kUTTypeIdentifierKey] lowercaseString];
        if (![seen containsObject:identifier] && !declaration_of_system(identifier)) {
          [seen addObject:identifier];
          [all addObject:own_declaration(given, identifier)];
        }
      }
    }
    declarations = all;
  });
  return declarations;
}

static NSDictionary *own_declaration_of(NSString *identifier) {
  for (NSDictionary *declaration in own_declarations()) {
    if ([declaration[(__bridge NSString *) kUTTypeIdentifierKey] isEqualToString:identifier]) {
      return declaration;
    }
  }
  return nil;
}

#pragma mark - Dynamic types

// The name of a dynamic type has what is known of it: "?0=6:1=xyz" is a type that conforms to public.data and has the extension xyz. The
// names that are often used have a number, which is their place in the list below.

static NSString *const PREFIX = @"dyn.a";
static const char DIGITS[] = "abcdefghkmnpqrstuvwxyz0123456789";
static NSString *const NAMES[] = {
  @"UTTypeConformsTo", @"public.filename-extension", @"com.apple.ostype", @"public.mime-type", @"com.apple.nspboard-type",
  @"public.url-scheme", @"public.data", @"public.text", @"public.plain-text", @"public.utf16-plain-text",
  @"com.apple.traditional-mac-plain-text", @"public.image", @"public.video", @"public.audio", @"public.directory", @"public.folder",
  @"com.apple.package", @"public.url", @"public.utf16-external-plain-text", @"public.content", @"com.apple.device-model-code",
  @"public.bluetooth-vendor-product-id"
};
#define NAME_COUNT (sizeof(NAMES) / sizeof(*NAMES))

static void append(NSMutableString *text, NSString *value) {
  for (NSUInteger i = 0; i < value.length; i++) {
    unichar c = [value characterAtIndex:i];
    if (c < 0x80 && strchr(":=,\\", c)) {
      [text appendString:@"\\"];
    }
    [text appendFormat:@"%C", c];
  }
}

static void append_name(NSMutableString *text, NSString *name) {
  for (int i = 1; i < NAME_COUNT; i++) {
    if ([name isEqualToString:NAMES[i]]) {
      [text appendFormat:@"%X", i];
      return;
    }
  }
  append(text, name);
}

static NSString *dynamic_type(NSString *class, NSString *tag, NSString *parent) {
  NSMutableString *text = [NSMutableString string];
  if (parent) {
    [text appendString:@"?0="];
    append_name(text, parent.lowercaseString);
    [text appendString:@":"];
  }
  append_name(text, class);
  [text appendString:@"="];
  append(text, normalized(tag, class));
  NSMutableString *identifier = [PREFIX mutableCopy];
  unsigned value = 0;
  int bits = 0;
  for (const char *c = text.UTF8String; *c; c++) {
    value = value << 8 | (unsigned char) *c;
    for (bits += 8; bits >= 5; bits -= 5) {
      [identifier appendFormat:@"%c", DIGITS[value >> (bits - 5) & 31]];
    }
  }
  if (bits) {
    [identifier appendFormat:@"%c", DIGITS[value << (5 - bits) & 31]];
  }
  return identifier;
}

static NSString *name_of(NSString *text) {
  char *end;
  const char *digits = text.UTF8String;
  unsigned long i = strtoul(digits, &end, 16);
  return end != digits && !*end && i < NAME_COUNT ? NAMES[i] : text;
}

/** What the name of a dynamic type says of it, in the form of a declaration. */
static NSDictionary *facts_of_dynamic(NSString *identifier) {
  NSMutableData *data = [NSMutableData data];
  unsigned value = 0;
  int bits = 0;
  if ([identifier hasPrefix:PREFIX]) {
    for (const char *c = identifier.UTF8String + PREFIX.length; *c; c++) {
      const char *digit = strchr(DIGITS, *c);
      if (!digit) {
        return @{};
      }
      value = value << 5 | (unsigned) (digit - DIGITS);
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        unsigned char byte = (unsigned char) (value >> bits);
        [data appendBytes:&byte length:1];
      }
    }
  }
  NSMutableDictionary *tags = [NSMutableDictionary dictionary];
  NSMutableArray *parents = [NSMutableArray array];
  NSString *class = nil;
  NSMutableString *word = [NSMutableString string];
  NSString *text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] stringByAppendingString:@":"];
  for (NSUInteger i = 0; i < text.length; i++) {
    unichar c = [text characterAtIndex:i];
    if (c == '\\' && i + 1 < text.length) {
      [word appendFormat:@"%C", [text characterAtIndex:++i]];
    } else if (c == '=' && !class) {
      class = name_of([word hasPrefix:@"?"] ? [word substringFromIndex:1] : [word copy]);
      [word setString:@""];
    } else if ((c == ',' || c == ':') && class) {
      if ([class isEqualToString:NAMES[0]]) {
        [parents addObject:name_of([word copy])];
      } else {
        tags[class] = [tags[class] ?: @[] arrayByAddingObject:[word copy]];
      }
      [word setString:@""];
      class = c == ',' ? class : nil;
    } else {
      [word appendFormat:@"%C", c];
    }
  }
  return @{(__bridge NSString *) kUTTypeConformsToKey: parents, (__bridge NSString *) kUTTypeTagSpecificationKey: tags};
}

#pragma mark - Both

/** Gives a value of a cache, and makes it when it is not there: nil is a value too. */
static id cached(NSMutableDictionary *cache, id key, id (^make)(void)) {
  @synchronized (cache) {
    id value = cache[key];
    if (!value) {
      value = make() ?: [NSNull null];
      cache[key] = value;
    }
    return value == [NSNull null] ? nil : value;
  }
}

static NSMutableDictionary *caches(int i) {
  static NSMutableDictionary *all[2];
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    all[0] = [NSMutableDictionary dictionary];
    all[1] = [NSMutableDictionary dictionary];
  });
  return all[i];
}

static NSDictionary *declaration_of(NSString *identifier) {
  NSString *key = identifier.lowercaseString;
  return cached(caches(0), key, ^{
    return declaration_of_system(key) ?: own_declaration_of(key);
  });
}

static BOOL is_dynamic(NSString *identifier) {
  return identifier.length > 4 && [identifier.lowercaseString hasPrefix:@"dyn."];
}

static NSDictionary *facts_of(NSString *identifier) {
  return is_dynamic(identifier) ? facts_of_dynamic(identifier) : declaration_of(identifier);
}

/** All types with a tag, the preferred one first. */
static NSArray *declared_types(NSString *class, NSString *given) {
  NSString *tag = normalized(given, class);
  return cached(caches(1), @[class, tag], ^{
    NSMutableArray *types = [types_of_system(class, tag) mutableCopy];
    for (NSDictionary *declaration in own_declarations()) {
      if ([declaration[(__bridge NSString *) kUTTypeTagSpecificationKey][class] containsObject:tag]) {
        [types addObject:declaration[(__bridge NSString *) kUTTypeIdentifierKey]];
      }
    }
    return types;
  });
}

static void add_supertypes(NSString *identifier, NSMutableOrderedSet *types) {
  for (NSString *parent in facts_of(identifier)[(__bridge NSString *) kUTTypeConformsToKey]) {
    if (declaration_of(parent) && ![types containsObject:parent]) {
      [types addObject:parent];
      add_supertypes(parent, types);
    }
  }
}

/** The declared types that a type conforms to, without itself. */
static NSOrderedSet *supertypes(NSString *identifier) {
  NSMutableOrderedSet *types = [NSMutableOrderedSet orderedSet];
  add_supertypes(identifier, types);
  return types;
}

static NSString *description_of(NSString *identifier) {
  NSString *key = (__bridge NSString *) kUTTypeDescriptionKey;
  if (!declaration_of(identifier)) {
    return nil;
  }
  NSString *description = declaration_of(identifier)[key];
  for (NSString *type in supertypes(identifier)) {
    description = description ?: declaration_of(type)[key];
  }
  return description;
}

static BOOL conforms(NSString *identifier, NSString *to) {
  return UTTypeEqual((__bridge CFStringRef) identifier, (__bridge CFStringRef) to) || [supertypes(identifier) containsObject:to.lowercaseString];
}

static NSArray *types_for(NSString *class, NSString *tag, NSString *parent) {
  NSMutableArray *types = [NSMutableArray array];
  for (NSString *type in declared_types(class, tag)) {
    if (!parent || conforms(type, parent)) {
      [types addObject:type];
    }
  }
  return types.count ? types : @[dynamic_type(class, tag, parent)];
}

static NSArray *tags_of(CFStringRef identifier, CFStringRef class) {
  if (!identifier || !class) {
    return nil;
  }
  return facts_of((__bridge NSString *) identifier)[(__bridge NSString *) kUTTypeTagSpecificationKey][(__bridge NSString *) class];
}

#pragma mark - Functions

Boolean UTTypeEqual(CFStringRef a, CFStringRef b) {
  return a && b && CFStringCompare(a, b, kCFCompareCaseInsensitive) == kCFCompareEqualTo;
}

Boolean UTTypeConformsTo(CFStringRef identifier, CFStringRef to) {
  return identifier && to && conforms((__bridge NSString *) identifier, (__bridge NSString *) to);
}

Boolean UTTypeIsDeclared(CFStringRef identifier) {
  return identifier && declaration_of((__bridge NSString *) identifier) != nil;
}

Boolean UTTypeIsDynamic(CFStringRef identifier) {
  return identifier && is_dynamic((__bridge NSString *) identifier);
}

Boolean _UTTypeIsWildcard(CFStringRef identifier) {
  return identifier && [declaration_of((__bridge NSString *) identifier)[@"UTTypeIsWildcard"] boolValue];
}

CFStringRef UTTypeCopyDescription(CFStringRef identifier) {
  return identifier ? CFBridgingRetain(description_of((__bridge NSString *) identifier)) : NULL;
}

CFStringRef UTTypeCopyPreferredTagWithClass(CFStringRef identifier, CFStringRef class) {
  return CFBridgingRetain(tags_of(identifier, class).firstObject);
}

CFArrayRef UTTypeCopyAllTagsWithClass(CFStringRef identifier, CFStringRef class) {
  return CFBridgingRetain(tags_of(identifier, class));
}

CFStringRef UTTypeCreatePreferredIdentifierForTag(CFStringRef class, CFStringRef tag, CFStringRef parent) {
  if (!class || !tag) {
    return NULL;
  }
  return CFBridgingRetain(types_for((__bridge NSString *) class, (__bridge NSString *) tag, (__bridge NSString *) parent)[0]);
}

CFArrayRef UTTypeCreateAllIdentifiersForTag(CFStringRef class, CFStringRef tag, CFStringRef parent) {
  if (!class || !tag || (parent && !UTTypeIsDeclared(parent))) {
    return NULL;
  }
  return CFBridgingRetain(types_for((__bridge NSString *) class, (__bridge NSString *) tag, (__bridge NSString *) parent));
}

CFArrayRef UTTypeCopyParentIdentifiers(CFStringRef identifier) {
  NSDictionary *facts = identifier ? facts_of((__bridge NSString *) identifier) : nil;
  return CFBridgingRetain(facts ? facts[(__bridge NSString *) kUTTypeConformsToKey] ?: @[] : nil);
}

/** The type and all that it conforms to. */
CFSetRef _UTTypeCopyPedigreeSet(CFStringRef identifier) {
  NSOrderedSet *types = identifier ? supertypes((__bridge NSString *) identifier) : nil;
  if (!types.count && !UTTypeIsDeclared(identifier)) {
    return NULL;
  }
  NSString *own = UTTypeIsDynamic(identifier) ? (__bridge NSString *) identifier : ((__bridge NSString *) identifier).lowercaseString;
  return CFBridgingRetain([types.set setByAddingObject:own]);
}

/** The tags of a type by their class, for UniformTypeIdentifiers. */
CFDictionaryRef _unidbg_UTTypeCopyTags(CFStringRef identifier) {
  return CFBridgingRetain(facts_of((__bridge NSString *) identifier)[(__bridge NSString *) kUTTypeTagSpecificationKey]);
}

CFDictionaryRef UTTypeCopyDeclaration(CFStringRef identifier) {
  NSMutableDictionary *declaration = identifier ? [declaration_of((__bridge NSString *) identifier) mutableCopy] : nil;
  NSString *description = declaration ? description_of((__bridge NSString *) identifier) : nil;
  if (description) {
    declaration[(__bridge NSString *) kUTTypeDescriptionKey] = description;
  }
  return CFBridgingRetain(declaration);
}

CFURLRef UTTypeCopyDeclaringBundleURL(CFStringRef identifier) {
  if (!UTTypeIsDeclared(identifier)) {
    return NULL;
  }
  if (own_declaration_of(((__bridge NSString *) identifier).lowercaseString)) {
    return CFBridgingRetain([NSBundle mainBundle].bundleURL);
  }
  return CFBridgingRetain([NSURL fileURLWithPath:@"/System/Library/CoreServices/MobileCoreTypes.bundle" isDirectory:YES]);
}
