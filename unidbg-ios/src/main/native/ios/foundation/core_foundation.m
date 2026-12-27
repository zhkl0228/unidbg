#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>

// What newer systems added to CoreFoundation, which that of iOS 7.1 does not have.

#define RESOURCE_KEY(name) const NSURLResourceKey name = @#name
RESOURCE_KEY(NSURLAddedToDirectoryDateKey);
RESOURCE_KEY(NSURLCanonicalPathKey);
RESOURCE_KEY(NSURLDocumentIdentifierKey);
RESOURCE_KEY(NSURLFileContentIdentifierKey);
RESOURCE_KEY(NSURLFileProtectionKey);
RESOURCE_KEY(NSURLGenerationIdentifierKey);
RESOURCE_KEY(NSURLIsPurgeableKey);
RESOURCE_KEY(NSURLIsSparseKey);
RESOURCE_KEY(NSURLMayHaveExtendedAttributesKey);
RESOURCE_KEY(NSURLMayShareFileContentKey);
RESOURCE_KEY(NSURLThumbnailDictionaryKey);
RESOURCE_KEY(NSURLUbiquitousItemContainerDisplayNameKey);
RESOURCE_KEY(NSURLUbiquitousItemDownloadRequestedKey);
RESOURCE_KEY(NSURLUbiquitousItemIsExcludedFromSyncKey);
RESOURCE_KEY(NSURLUbiquitousItemIsSharedKey);
RESOURCE_KEY(NSURLUbiquitousSharedItemCurrentUserPermissionsKey);
RESOURCE_KEY(NSURLUbiquitousSharedItemCurrentUserRoleKey);
RESOURCE_KEY(NSURLUbiquitousSharedItemMostRecentEditorNameComponentsKey);
RESOURCE_KEY(NSURLUbiquitousSharedItemOwnerNameComponentsKey);
RESOURCE_KEY(NSURLVolumeAvailableCapacityForImportantUsageKey);
RESOURCE_KEY(NSURLVolumeAvailableCapacityForOpportunisticUsageKey);
RESOURCE_KEY(NSURLVolumeIsEncryptedKey);
RESOURCE_KEY(NSURLVolumeIsRootFileSystemKey);
RESOURCE_KEY(NSURLVolumeSupportsAccessPermissionsKey);
RESOURCE_KEY(NSURLVolumeSupportsCompressionKey);
RESOURCE_KEY(NSURLVolumeSupportsExclusiveRenamingKey);
RESOURCE_KEY(NSURLVolumeSupportsFileCloningKey);
RESOURCE_KEY(NSURLVolumeSupportsImmutableFilesKey);
RESOURCE_KEY(NSURLVolumeSupportsSwapRenamingKey);
const NSURLResourceKey NSURLIsApplicationKey = @"_NSURLIsApplicationKey";

const NSCalendarIdentifier NSCalendarIdentifierIslamicTabular = @"islamic-tbla";
const NSCalendarIdentifier NSCalendarIdentifierIslamicUmmAlQura = @"islamic-umalqura";
NSString *const NSLocaleTemperatureUnitCelsius = @"Celsius";
NSString *const NSLocaleTemperatureUnitFahrenheit = @"Fahrenheit";

/** The value is that of the constant with the name of CoreFoundation. */
#define TRANSFORM(name, cf_name) const NSStringTransform NSStringTransform##name = @")kCFStringTransform" #cf_name
TRANSFORM(FullwidthToHalfwidth, FullwidthHalfwidth);
TRANSFORM(HiraganaToKatakana, HiraganaKatakana);
TRANSFORM(LatinToArabic, LatinArabic);
TRANSFORM(LatinToCyrillic, LatinCyrillic);
TRANSFORM(LatinToGreek, LatinGreek);
TRANSFORM(LatinToHangul, LatinHangul);
TRANSFORM(LatinToHebrew, LatinHebrew);
TRANSFORM(LatinToHiragana, LatinHiragana);
TRANSFORM(LatinToKatakana, LatinKatakana);
TRANSFORM(LatinToThai, LatinThai);
TRANSFORM(MandarinToLatin, MandarinLatin);
TRANSFORM(StripCombiningMarks, StripCombiningMarks);
TRANSFORM(StripDiacritics, StripDiacritics);
TRANSFORM(ToLatin, ToLatin);
TRANSFORM(ToUnicodeName, ToUnicodeName);
TRANSFORM(ToXMLHex, ToXMLHex);

/** The library of Swift asks CoreFoundation for the sets of NSCharacterSet, which is a class of Foundation. */
#define ALLOWED_CHARACTERS(part) \
CFCharacterSetRef _CFURLComponentsGetURL##part##AllowedCharacterSet(void) { \
  return (CFCharacterSetRef) [(Class) objc_getClass("NSCharacterSet") URL##part##AllowedCharacterSet]; \
}
ALLOWED_CHARACTERS(User)
ALLOWED_CHARACTERS(Password)
ALLOWED_CHARACTERS(Host)
ALLOWED_CHARACTERS(Path)
ALLOWED_CHARACTERS(Query)
ALLOWED_CHARACTERS(Fragment)

/** The text between two parts of a date, which is not there before the first one. */
static void append(CFMutableStringRef pattern, CFStringRef separator, CFStringRef part) {
  if (CFStringGetLength(pattern) > 0) {
    CFStringAppend(pattern, separator);
  }
  CFStringAppend(pattern, part);
}

static CFStringRef copy_iso8601_pattern(CFISO8601DateFormatOptions options) {
  CFMutableStringRef pattern = CFStringCreateMutable(NULL, 0);
  if ((options & (options - 1)) == 0) { // a single part alone gives nothing
    return pattern;
  }
  BOOL week = (options & kCFISO8601DateFormatWithWeekOfYear) != 0;
  CFStringRef dash = options & kCFISO8601DateFormatWithDashSeparatorInDate ? CFSTR("-") : CFSTR("");
  if (options & kCFISO8601DateFormatWithYear) {
    CFStringAppend(pattern, week ? CFSTR("YYYY") : CFSTR("yyyy"));
  }
  if (options & kCFISO8601DateFormatWithMonth) {
    append(pattern, dash, CFSTR("MM"));
  }
  if (week) {
    append(pattern, dash, CFSTR("'W'ww"));
  }
  if (options & kCFISO8601DateFormatWithDay) {
    append(pattern, dash, week ? CFSTR("ee") : options & kCFISO8601DateFormatWithMonth ? CFSTR("dd") : CFSTR("DDD"));
  }
  if (options & kCFISO8601DateFormatWithTime) {
    append(pattern, options & kCFISO8601DateFormatWithSpaceBetweenDateAndTime ? CFSTR(" ") : CFSTR("'T'"),
           options & kCFISO8601DateFormatWithColonSeparatorInTime ? CFSTR("HH:mm:ss") : CFSTR("HHmmss"));
    if (options & kCFISO8601DateFormatWithFractionalSeconds) {
      CFStringAppend(pattern, CFSTR(".SSS"));
    }
  }
  if (options & kCFISO8601DateFormatWithTimeZone) {
    CFStringAppend(pattern, options & kCFISO8601DateFormatWithColonSeparatorInTimeZone ? CFSTR("XXXXX") : CFSTR("XXXX"));
  }
  return pattern;
}

CFDateFormatterRef CFDateFormatterCreateISO8601Formatter(CFAllocatorRef allocator, CFISO8601DateFormatOptions options) {
  CFLocaleRef locale = CFLocaleCreate(allocator, CFSTR("en_GB")); // where a week is that of the standard
  CFDateFormatterRef formatter = CFDateFormatterCreate(allocator, locale, kCFDateFormatterNoStyle, kCFDateFormatterNoStyle);
  CFStringRef pattern = copy_iso8601_pattern(options);
  CFDateFormatterSetFormat(formatter, pattern);
  CFRelease(pattern);
  CFRelease(locale);
  return formatter;
}

// The type of an allocation is only a hint, which the compiler gives for iOS 18

void *CFAllocatorAllocateBytes(CFAllocatorRef allocator, CFIndex size, CFOptionFlags hint) {
  return CFAllocatorAllocate(allocator, size, hint);
}

void *CFAllocatorAllocateTyped(CFAllocatorRef allocator, CFIndex size, CFAllocatorTypeID type, CFOptionFlags hint) {
  return CFAllocatorAllocate(allocator, size, hint);
}

void *CFAllocatorReallocateBytes(CFAllocatorRef allocator, void *memory, CFIndex size, CFOptionFlags hint) {
  return CFAllocatorReallocate(allocator, memory, size, hint);
}

void *CFAllocatorReallocateTyped(CFAllocatorRef allocator, void *memory, CFIndex size, CFAllocatorTypeID type, CFOptionFlags hint) {
  return CFAllocatorReallocate(allocator, memory, size, hint);
}

Boolean CFURLStartAccessingSecurityScopedResource(CFURLRef url) {
  return false; // no URL here has a security scope
}

void CFURLStopAccessingSecurityScopedResource(CFURLRef url) {
}

// Private ones, which some libraries of Swift call

void _CFLogvEx3(void) {
}

void _CFNotificationCenterRegisterDependentNotificationList(void) {
}

__attribute__((constructor)) static void leaveParametersInPaths() {
  char version[32];
  size_t length = sizeof(version);
  sysctlbyname("kern.osproductversion", version, &length, NULL, 0);
  if (atoi(version) >= 13) { // see ../repairs/CoreFoundation.s
    *((char *) CFURLCreateWithString - 0x3df68 + 0x1db800) = 1;
  }
}

@implementation NSMutableDictionary (NewerDictionary)
+ (void)load {
  method_exchangeImplementations(class_getInstanceMethod(self, @selector(setObject:forKeyedSubscript:)),
                                 class_getInstanceMethod(self, @selector(unidbg_setObject:forKeyedSubscript:)));
}
/** That of iOS 7.1 throws without an object. Newer ones remove the key: this is dictionary[key] = nil in Swift. */
- (void)unidbg_setObject:(id)object forKeyedSubscript:(id<NSCopying>)key {
  if (object) {
    [self unidbg_setObject:object forKeyedSubscript:key];
  } else {
    [self removeObjectForKey:key];
  }
}
@end

// What the compiler makes of the literals @[...], @{...} of constants, with -fobjc-constant-literals. The layout of an array
// (__objc_arrayobj):
//   isa | count | id *objs
struct __NSConstantArray {
    Class isa;
    unsigned long count;
    const id *objs;
};

// The layout of a dictionary (__objc_dictobj):
//   isa | options | count | id *keys | id *objs
// keys[] is immediately followed by objs[], both sized `count`.
struct __NSConstantDictionary {
    Class isa;
    unsigned long options;
    unsigned long count;
    const id *keys;
    const id *objs;
};

@interface NSConstantArray : NSArray
@end

@interface NSConstantDictionary : NSDictionary
@end

@implementation NSConstantArray
- (NSUInteger)count {
    return ((struct __NSConstantArray *)self)->count;
}
- (id)objectAtIndex:(NSUInteger)index {
    struct __NSConstantArray *a = (struct __NSConstantArray *)self;
    if (index >= a->count) {
        [NSException raise:NSRangeException format:@"index %lu beyond bounds [0 .. %lu]", (unsigned long)index, a->count ? a->count - 1 : 0];
    }
    return (id)a->objs[index];
}
@end

@implementation NSConstantDictionary
- (NSUInteger)count {
    return (NSUInteger)((struct __NSConstantDictionary *)self)->count;
}
- (id)objectForKey:(id)aKey {
    struct __NSConstantDictionary *d = (struct __NSConstantDictionary *)self;
    for (unsigned long i = 0; i < d->count; i++) {
        id key = (id)d->keys[i];
        if (key == aKey || [key isEqual:aKey]) {
            return (id)d->objs[i];
        }
    }
    return nil;
}
- (NSEnumerator *)keyEnumerator {
    struct __NSConstantDictionary *d = (struct __NSConstantDictionary *)self;
    NSMutableArray *keys = [NSMutableArray arrayWithCapacity:(NSUInteger)d->count];
    for (unsigned long i = 0; i < d->count; i++) {
        [keys addObject:(id)d->keys[i]];
    }
    return [keys objectEnumerator];
}
@end

// What the compiler makes of @[] and @{}: the address of the object for iOS 14 and later, a pointer to it before
extern struct objc_class OBJC_CLASS_$_NSConstantArray, OBJC_CLASS_$_NSConstantDictionary;
const struct __NSConstantArray __NSArray0__struct = { (Class) &OBJC_CLASS_$_NSConstantArray, 0, NULL };
const struct __NSConstantDictionary __NSDictionary0__struct = { (Class) &OBJC_CLASS_$_NSConstantDictionary, 1, 0, NULL, NULL };
const void *const __NSArray0__ = &__NSArray0__struct;
const void *const __NSDictionary0__ = &__NSDictionary0__struct;
