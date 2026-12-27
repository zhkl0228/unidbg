#import "UniformTypeIdentifiers.h"
#import <CoreServices/CoreServices.h>

// The types of files as objects. What is known of them is in MobileCoreServices, and how they behave is as in iOS 26.5.
//
// There is one object for a type and it stays for good, so that the constants are the same objects that the methods give. Built without
// ARC, which does not let a class do that.

#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#pragma clang diagnostic ignored "-Wunguarded-availability-new"

extern CFSetRef _UTTypeCopyPedigreeSet(CFStringRef identifier);
extern CFDictionaryRef _unidbg_UTTypeCopyTags(CFStringRef identifier);
extern Boolean _UTTypeIsWildcard(CFStringRef identifier);

NSString *const UTTagClassFilenameExtension = @"public.filename-extension";
NSString *const UTTagClassMIMEType = @"public.mime-type";
NSString *const _UTTagClassDeviceModelCode = @"com.apple.device-model-code";

#pragma mark - The constants

/** Laid out as an object of UTType. */
typedef struct {
  const void *isa;
  const void *identifier;
} Constant;

extern const char CORE_TYPE __asm("_OBJC_CLASS_$__UTCoreType");

#define TYPE(name, identifier) static Constant name##_object = {&CORE_TYPE, CFSTR(identifier)}; UTType *const name = (UTType *) &name##_object;
#include "types.inc"
#undef TYPE

static UTType *const CONSTANTS[] = {
#define TYPE(name, identifier) (UTType *) &name##_object,
#include "types.inc"
#undef TYPE
};
#define CONSTANT_COUNT (sizeof(CONSTANTS) / sizeof(*CONSTANTS))

#pragma mark - The types

@interface UTType ()
@property(readonly) NSInteger _constantIndex;
- (instancetype)initWithIdentifier:(NSString *)identifier;
@end

/** The object for an identifier. */
static UTType *type(NSString *identifier, Class class) {
  static NSMutableDictionary *types;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    types = [NSMutableDictionary new];
    for (int i = 0; i < CONSTANT_COUNT; i++) {
      types[CONSTANTS[i].identifier] = CONSTANTS[i];
    }
  });
  @synchronized (types) {
    UTType *known = types[identifier];
    if (!known) {
      known = [[class alloc] initWithIdentifier:identifier];
      types[identifier] = known;
    }
    return known;
  }
}

static BOOL is_valid(NSString *tag, NSString *tagClass) {
  if ([tagClass isEqualToString:UTTagClassFilenameExtension]) {
    return tag.length && [tag rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@" ./"]].location == NSNotFound;
  }
  return ![tagClass isEqualToString:UTTagClassMIMEType] || [tag rangeOfString:@"/"].location != NSNotFound;
}

@implementation UTType
+ (BOOL)supportsSecureCoding {
  return YES;
}
+ (instancetype)typeWithIdentifier:(NSString *)identifier {
  NSParameterAssert(identifier != nil);
  if (UTTypeIsDeclared((CFStringRef) identifier)) {
    return type(identifier.lowercaseString, _UTTaggedType.class);
  }
  return UTTypeIsDynamic((CFStringRef) identifier) ? type(identifier, _UTTaggedType.class) : nil;
}
+ (instancetype)typeWithIdentifier:(NSString *)identifier allowUndeclared:(BOOL)allowUndeclared {
  return [self typeWithIdentifier:identifier] ?: allowUndeclared ? type(identifier, _UTRuntimeConstantType.class) : nil;
}
+ (instancetype)typeWithFilenameExtension:(NSString *)extension {
  return [self typeWithTag:extension tagClass:UTTagClassFilenameExtension conformingToType:UTTypeData];
}
+ (instancetype)typeWithFilenameExtension:(NSString *)extension conformingToType:(UTType *)supertype {
  return [self typeWithTag:extension tagClass:UTTagClassFilenameExtension conformingToType:supertype];
}
+ (instancetype)typeWithMIMEType:(NSString *)MIMEType {
  return [self typeWithTag:MIMEType tagClass:UTTagClassMIMEType conformingToType:UTTypeData];
}
+ (instancetype)typeWithMIMEType:(NSString *)MIMEType conformingToType:(UTType *)supertype {
  return [self typeWithTag:MIMEType tagClass:UTTagClassMIMEType conformingToType:supertype];
}
+ (instancetype)typeWithTag:(NSString *)tag tagClass:(NSString *)tagClass conformingToType:(UTType *)supertype {
  return [self typesWithTag:tag tagClass:tagClass conformingToType:supertype].firstObject;
}
+ (NSArray *)typesWithTag:(NSString *)tag tagClass:(NSString *)tagClass conformingToType:(UTType *)supertype {
  NSParameterAssert(tag != nil);
  NSParameterAssert(tagClass != nil);
  NSMutableArray *types = [NSMutableArray array];
  if (is_valid(tag, tagClass)) {
    NSArray *identifiers = (NSArray *) UTTypeCreateAllIdentifiersForTag((CFStringRef) tagClass, (CFStringRef) tag,
        (CFStringRef) supertype.identifier);
    for (NSString *identifier in [identifiers autorelease]) {
      [types addObject:type(identifier, _UTTaggedType.class)];
    }
  }
  return types;
}
+ (UTType *)exportedTypeWithIdentifier:(NSString *)identifier {
  return [self typeWithIdentifier:identifier allowUndeclared:YES];
}
+ (UTType *)exportedTypeWithIdentifier:(NSString *)identifier conformingToType:(UTType *)parentType {
  return [self typeWithIdentifier:identifier allowUndeclared:YES];
}
+ (UTType *)importedTypeWithIdentifier:(NSString *)identifier {
  return [self typeWithIdentifier:identifier allowUndeclared:YES];
}
+ (UTType *)importedTypeWithIdentifier:(NSString *)identifier conformingToType:(UTType *)parentType {
  return [self typeWithIdentifier:identifier allowUndeclared:YES];
}

- (instancetype)initWithIdentifier:(NSString *)identifier {
  if (self = [super init]) {
    _identifier = [identifier copy];
  }
  return self;
}
- (instancetype)retain {
  return self;
}
- (oneway void)release {
}
- (instancetype)autorelease {
  return self;
}
- (NSUInteger)retainCount {
  return NSUIntegerMax;
}
- (id)copyWithZone:(NSZone *)zone {
  return self;
}
- (Class)classForCoder {
  return UTType.class;
}
- (void)encodeWithCoder:(NSCoder *)coder {
  [coder encodeObject:_identifier forKey:@"identifier"];
  [coder encodeObject:@(self.declared) forKey:@"declared"];
  [coder encodeObject:@(self.dynamic) forKey:@"dynamic"];
  [coder encodeInteger:self._constantIndex forKey:@"constantIndex"];
}
- (instancetype)initWithCoder:(NSCoder *)coder {
  NSString *identifier = [coder decodeObjectOfClass:NSString.class forKey:@"identifier"];
  return identifier ? [UTType typeWithIdentifier:identifier allowUndeclared:YES] : nil;
}

/** For the library of Swift, which encodes it. */
- (NSInteger)_constantIndex {
  for (NSInteger i = 0; i < CONSTANT_COUNT; i++) {
    if (CONSTANTS[i] == self) {
      return i;
    }
  }
  return -1;
}
/** Also for the library of Swift, when it decodes one: the identifier decides. */
+ (instancetype)_typeWithIdentifier:(NSString *)identifier constantIndex:(NSInteger)index error:(NSError **)error {
  UTType *type = [self typeWithIdentifier:identifier];
  if (!type && error) {
    NSDictionary *info = @{@"NSDebugDescription": @"Unrecognized type identifier.", @"UTIdentifier": identifier};
    *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSCoderReadCorruptError userInfo:info];
  }
  return type;
}

- (NSString *)identifier {
  return _identifier;
}
- (NSUInteger)hash {
  return _identifier.lowercaseString.hash;
}
- (BOOL)isEqual:(id)object {
  return object == self ||
      ([object isKindOfClass:UTType.class] && UTTypeEqual((CFStringRef) _identifier, (CFStringRef) [object identifier]));
}
- (NSString *)description {
  return _identifier;
}
- (NSString *)debugDescription {
  return [NSString stringWithFormat:@"<%@ %p> %@ (%@, %@)", self.class, self, _identifier, self.dynamic ? @"dynamic" : @"not dynamic",
      self.declared ? @"declared" : @"not declared"];
}

- (id)declared:(CFStringRef)key {
  NSDictionary *declaration = (NSDictionary *) UTTypeCopyDeclaration((CFStringRef) _identifier);
  return [declaration autorelease][(NSString *) key];
}
/** One that every file could be has none, though the functions of MobileCoreServices give the one of public.data. */
- (NSDictionary *)tags {
  NSDictionary *tags = (NSDictionary *) _unidbg_UTTypeCopyTags((CFStringRef) _identifier);
  [tags autorelease];
  return !tags || _UTTypeIsWildcard((CFStringRef) _identifier) ? @{} : tags;
}
- (NSString *)preferredFilenameExtension {
  return [self.tags[UTTagClassFilenameExtension] firstObject];
}
- (NSString *)preferredMIMEType {
  return [self.tags[UTTagClassMIMEType] firstObject];
}
- (NSString *)localizedDescription {
  return [(NSString *) UTTypeCopyDescription((CFStringRef) _identifier) autorelease];
}
- (NSNumber *)version {
  return [self declared:kUTTypeVersionKey];
}
- (NSURL *)referenceURL {
  NSString *url = [self declared:kUTTypeReferenceURLKey];
  return url ? [NSURL URLWithString:url] : nil;
}
- (BOOL)isDynamic {
  return UTTypeIsDynamic((CFStringRef) _identifier);
}
- (BOOL)isDeclared {
  return !self.dynamic;
}
- (BOOL)isPublicType {
  return [_identifier.lowercaseString hasPrefix:@"public."];
}

- (NSSet *)supertypes {
  NSMutableSet *types = [NSMutableSet set];
  NSSet *identifiers = (NSSet *) _UTTypeCopyPedigreeSet((CFStringRef) _identifier);
  for (NSString *identifier in [identifiers autorelease]) {
    if (!UTTypeEqual((CFStringRef) identifier, (CFStringRef) _identifier)) {
      [types addObject:type(identifier, _UTTaggedType.class)];
    }
  }
  return types;
}
- (BOOL)conformsToType:(UTType *)type {
  NSParameterAssert(type != nil);
  return UTTypeConformsTo((CFStringRef) _identifier, (CFStringRef) type.identifier);
}
- (BOOL)isSupertypeOfType:(UTType *)type {
  NSParameterAssert(type != nil);
  return ![self isEqual:type] && [type conformsToType:self];
}
- (BOOL)isSubtypeOfType:(UTType *)type {
  NSParameterAssert(type != nil);
  return ![self isEqual:type] && [self conformsToType:type];
}
@end

@implementation _UTCoreType
@end

@implementation _UTTaggedType
@end

@implementation _UTRuntimeConstantType
@end

#pragma mark - Names of files

@implementation NSString (UTAdditions)
- (NSString *)stringByAppendingPathExtensionForType:(UTType *)contentType {
  NSParameterAssert(contentType != nil);
  NSString *extension = contentType.preferredFilenameExtension;
  if (!self.length || !extension ||
      [contentType.tags[UTTagClassFilenameExtension] containsObject:self.pathExtension.lowercaseString]) {
    return self;
  }
  return [self stringByAppendingPathExtension:extension];
}
- (NSString *)stringByAppendingPathComponent:(NSString *)partialName conformingToType:(UTType *)contentType {
  return [self stringByAppendingPathComponent:[partialName stringByAppendingPathExtensionForType:contentType]];
}
@end

@implementation NSURL (UTAdditions)
- (NSURL *)URLByAppendingPathComponent:(NSString *)partialName conformingToType:(UTType *)contentType {
  NSString *name = [partialName stringByAppendingPathExtensionForType:contentType];
  if ([name hasSuffix:@"/"]) {
    name = [name substringToIndex:name.length - 1];
  }
  return [self URLByAppendingPathComponent:name isDirectory:[contentType conformsToType:UTTypeDirectory]];
}
- (NSURL *)URLByAppendingPathExtensionForType:(UTType *)contentType {
  return [self.URLByDeletingLastPathComponent URLByAppendingPathComponent:self.lastPathComponent conformingToType:contentType];
}
@end

#pragma mark - What the library of Swift calls besides

BOOL _UTIdentifiersAreEqual(NSString *a, NSString *b) {
  return UTTypeEqual((CFStringRef) a, (CFStringRef) b);
}

NSUInteger _UTIdentifierGetHashCode(NSString *identifier) {
  return identifier.lowercaseString.hash;
}

NSString *_UTIdentifierGetCanonicalRepresentation(NSString *identifier) {
  return identifier.lowercaseString;
}

_UTHardwareColor _UTHardwareColorMakeWithIndex(int32_t index) {
  return (_UTHardwareColor) {.indexed = 1, .index = index};
}

_UTHardwareColor _UTHardwareColorMakeWithRGBComponents(uint8_t red, uint8_t green, uint8_t blue) {
  return (_UTHardwareColor) {.indexed = 0, .rgb = {red, green, blue}};
}

BOOL _UTHardwareColorsAreEqual(_UTHardwareColor a, _UTHardwareColor b) {
  return a.indexed == b.indexed && (a.indexed ? a.index == b.index : !memcmp(a.rgb, b.rgb, sizeof(a.rgb)));
}

/** No device tells it. */
BOOL _UTHardwareColorGetCurrentEnclosureColor(_UTHardwareColor *color) {
  return NO;
}
