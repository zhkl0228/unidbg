#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <sys/stat.h>
#import "properties.h"
#import "types.h"

// The properties of files that Launch Services knows and CoreServicesInternal asks it for: what type a file has, and its name and type in
// words. The values are those of iOS 26.5, with the names of the types that macOS has.

#pragma clang diagnostic ignored "-Wunguarded-availability-new"

typedef struct __FileCache *FileCache;

typedef struct {
  Boolean (*copyValues)(CFURLRef, FileCache, const CFStringRef *keys, CFTypeRef *values, const void **contexts, CFIndex, const void *info);
  Boolean (*prepareValues)(CFURLRef, FileCache, const CFStringRef *keys, const void **contexts, CFIndex, const void *info, CFErrorRef *);
  Boolean (*copyAndCacheValues)(CFURLRef, FileCache, const CFStringRef *keys, CFTypeRef *values, const void **contexts, CFIndex,
      const void *info);
  Boolean (*setValues)(CFURLRef, FileCache, const CFStringRef *keys, const CFTypeRef *values, const void **contexts, CFIndex,
      const void *info, CFErrorRef *);
} Provider;

static Boolean (*get_value)(FileCache, CFStringRef, CFTypeRef *);
static void (*set_value)(FileCache, CFStringRef, CFTypeRef);

static const CFStringRef kURLContentTypeKey = CFSTR("NSURLContentTypeKey");
static const CFStringRef kURLIsApplicationKey = CFSTR("_NSURLIsApplicationKey");
static const CFStringRef kURLDistinctLocalizedNameKey = CFSTR("_NSURLDistinctLocalizedNameKey");
static const CFStringRef kURLCanSetHiddenExtensionKey = CFSTR("_NSURLCanSetHiddenExtensionKey");

BOOL property(CFURLRef url, CFStringRef key, id __strong *value, CFErrorRef *error) {
  CFTypeRef found = NULL;
  if (!CFURLCopyResourcePropertyForKey(url, key, &found, error)) {
    return NO;
  }
  *value = CFBridgingRelease(found);
  return YES;
}

/** The extension that tells the type of a file, or nil: a name that only starts with a dot has none. */
static NSString *extension_of(NSString *name) {
  NSUInteger dot = [name rangeOfString:@"." options:NSBackwardsSearch].location;
  if (dot == NSNotFound || dot == 0 || dot == name.length - 1) {
    return nil;
  }
  NSString *extension = [name substringFromIndex:dot + 1];
  return [extension rangeOfString:@" "].location == NSNotFound ? extension : nil;
}

static NSString *preferred_type(NSString *extension, CFStringRef parent) {
  return extension ? CFBridgingRelease(UTTypeCreatePreferredIdentifierForTag(kUTTagClassFilenameExtension,
      (__bridge CFStringRef) extension, parent)) : nil;
}

static BOOL conforms(NSString *type, CFStringRef to) {
  return UTTypeConformsTo((__bridge CFStringRef) type, to);
}

/** The types of what is neither a file nor a folder. */
static NSString *special_type(NSString *kind) {
  return @{
    (__bridge NSString *) kCFURLFileResourceTypeSymbolicLink: @"public.symlink",
    (__bridge NSString *) kCFURLFileResourceTypeNamedPipe: @"public.named-pipe",
    (__bridge NSString *) kCFURLFileResourceTypeCharacterSpecial: @"public.character-special",
    (__bridge NSString *) kCFURLFileResourceTypeBlockSpecial: @"public.block-special",
    (__bridge NSString *) kCFURLFileResourceTypeSocket: @"public.socket",
  }[kind];
}

static BOOL is_executable(CFURLRef url) {
  char path[PATH_MAX];
  struct stat status;
  return CFURLGetFileSystemRepresentation(url, true, (UInt8 *) path, sizeof(path)) && lstat(path, &status) == 0 &&
      (status.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH));
}

static NSString *type_of(CFURLRef url, CFErrorRef *error) {
  NSString *kind, *name;
  NSNumber *volume;
  if (!property(url, kCFURLFileResourceTypeKey, &kind, error) || !property(url, kCFURLNameKey, &name, error) ||
      !property(url, kCFURLIsVolumeKey, &volume, error)) {
    return nil;
  }
  if (volume.boolValue) {
    return @"public.volume";
  }
  NSString *extension = extension_of(name);
  if ([kind isEqualToString:(__bridge NSString *) kCFURLFileResourceTypeDirectory]) {
    NSString *type = preferred_type(extension, kUTTypeDirectory);
    return type && !UTTypeIsDynamic((__bridge CFStringRef) type) ? type : @"public.folder";
  }
  if ([kind isEqualToString:(__bridge NSString *) kCFURLFileResourceTypeRegular]) {
    return preferred_type(extension, kUTTypeData) ?: is_executable(url) ? @"public.unix-executable" : @"public.data";
  }
  return special_type(kind);
}

static BOOL is_directory(CFURLRef url) {
  id directory = nil;
  property(url, kCFURLIsDirectoryKey, &directory, NULL);
  return [directory boolValue];
}

/** A file is none, whatever its extension says. */
static BOOL is_package(CFURLRef url, NSString *type) {
  return is_directory(url) && conforms(type, kUTTypePackage);
}

/** The words for a type are those of the type but for a few. */
static NSString *type_in_words(CFURLRef url, NSString *type) {
  if ([type isEqualToString:@"public.volume"]) {
    return @"Volume";
  }
  if ([type isEqualToString:@"public.symlink"]) {
    return @"Alias";
  }
  if (conforms(type, kUTTypeApplication)) {
    return @"Application";
  }
  if (is_directory(url) && !conforms(type, kUTTypePackage)) {
    return @"Folder";
  }
  if (conforms(type, CFSTR("public.unix-executable"))) {
    return @"Unix Executable File";
  }
  if ([type isEqualToString:@"public.data"] || !UTTypeIsDeclared((__bridge CFStringRef) type)) {
    return @"Document";
  }
  return CFBridgingRelease(UTTypeCopyDescription((__bridge CFStringRef) type));
}

/** The name to show, or nil when it is the one of the file: a volume has a name, and the extension of an application is not shown. */
static BOOL distinct_name(CFURLRef url, NSString *type, NSString *name, id __strong *distinct, CFErrorRef *error) {
  *distinct = nil;
  if ([type isEqualToString:@"public.volume"]) {
    return property(url, kCFURLVolumeNameKey, distinct, error);
  }
  if (conforms(type, kUTTypeApplication)) {
    *distinct = name.stringByDeletingPathExtension;
  } else if ([name rangeOfString:@":"].location != NSNotFound) {
    *distinct = [name stringByReplacingOccurrencesOfString:@":" withString:@"/"];
  }
  return YES;
}

static BOOL make_value(CFURLRef url, NSString *key, id __strong *value, CFErrorRef *error) {
  *value = nil;
  if ([newer_properties() containsObject:key]) {
    return make_newer_value(url, key, value, error);
  }
  if ([key isEqualToString:(__bridge NSString *) kCFURLVolumeLocalizedNameKey]) {
    NSURL *volume;
    return property(url, kCFURLVolumeURLKey, &volume, error) &&
        (!volume || property((__bridge CFURLRef) volume, kCFURLLocalizedNameKey, value, error));
  }
  NSString *type = type_of(url, error);
  if (!type) {
    return NO;
  }
  if ([key isEqualToString:(__bridge NSString *) kCFURLTypeIdentifierKey]) {
    *value = type;
  } else if ([key isEqualToString:(__bridge NSString *) kURLContentTypeKey]) {
    Class class = NSClassFromString(@"UTType");
    *value = ((id (*)(id, SEL, id)) objc_msgSend)(class, NSSelectorFromString(@"typeWithIdentifier:"), type);
  } else if ([key isEqualToString:(__bridge NSString *) kCFURLLocalizedTypeDescriptionKey]) {
    *value = type_in_words(url, type);
  } else if ([key isEqualToString:(__bridge NSString *) kCFURLIsPackageKey]) {
    *value = is_package(url, type) ? @YES : @NO;
  } else if ([key isEqualToString:(__bridge NSString *) kURLIsApplicationKey]) {
    *value = conforms(type, kUTTypeApplication) ? @YES : @NO;
  } else if ([key isEqualToString:(__bridge NSString *) kURLCanSetHiddenExtensionKey]) {
    *value = @NO;
  } else {
    NSString *name, *distinct;
    if (!property(url, kCFURLNameKey, &name, error) || !distinct_name(url, type, name, &distinct, error)) {
      return NO;
    }
    *value = [key isEqualToString:(__bridge NSString *) kURLDistinctLocalizedNameKey] ? distinct : distinct ?: name;
  }
  return YES;
}

static Boolean prepare_values(CFURLRef url, FileCache cache, const CFStringRef *keys, const void **contexts, CFIndex count,
    const void *info, CFErrorRef *error) {
  @autoreleasepool {
    for (CFIndex i = 0; i < count; i++) {
      CFTypeRef cached;
      id value;
      if (get_value(cache, keys[i], &cached)) {
        continue;
      }
      if (!make_value(url, (__bridge NSString *) keys[i], &value, error)) {
        return false;
      }
      set_value(cache, keys[i], (__bridge CFTypeRef) value);
    }
    return true;
  }
}

static Boolean copy_values(CFURLRef url, FileCache cache, const CFStringRef *keys, CFTypeRef *values, const void **contexts,
    CFIndex count, const void *info) {
  for (CFIndex i = 0; i < count; i++) {
    if (!get_value(cache, keys[i], &values[i])) {
      return false;
    }
    if (values[i]) {
      CFRetain(values[i]);
    }
  }
  return true;
}

/** The library removes them out of the cache itself. The type and the name in words cannot be changed. */
static Boolean set_values(CFURLRef url, FileCache cache, const CFStringRef *keys, const CFTypeRef *values, const void **contexts,
    CFIndex count, const void *info, CFErrorRef *error) {
  for (CFIndex i = 0; i < count; i++) {
    if (!set_newer_value(url, (__bridge NSString *) keys[i], (__bridge id) values[i], error)) {
      return false;
    }
  }
  return true;
}

/** CoreServicesInternal calls it when it is used for the first time. */
void _LSRegisterFilePropertyProvider(void) {
  static const Provider provider = {copy_values, prepare_values, copy_values, set_values};
  CFIndex (*add_provider)(const Provider *, const void *info, const CFStringRef *keys, CFIndex) =
      dlsym(RTLD_DEFAULT, "_RegisterFilePropertyProvider");
  void (*add_property)(CFStringRef, CFOptionFlags, const CFStringRef *dependencies, CFIndex, const void *context) =
      dlsym(RTLD_DEFAULT, "_RegisterFilePropertyWithOptions");
  get_value = dlsym(RTLD_DEFAULT, "_FileCacheGetPropertyValueForKey");
  set_value = dlsym(RTLD_DEFAULT, "_FileCacheSetPropertyValueForKey");
  NSArray *own = @[
    (__bridge NSString *) kURLCanSetHiddenExtensionKey, (__bridge NSString *) kURLDistinctLocalizedNameKey,
    (__bridge NSString *) kCFURLLocalizedNameKey, (__bridge NSString *) kCFURLIsPackageKey, (__bridge NSString *) kURLIsApplicationKey,
    (__bridge NSString *) kCFURLTypeIdentifierKey, (__bridge NSString *) kCFURLLocalizedTypeDescriptionKey,
    (__bridge NSString *) kURLContentTypeKey, (__bridge NSString *) kCFURLVolumeLocalizedNameKey
  ];
  NSArray *all = [own arrayByAddingObjectsFromArray:newer_properties()];
  CFIndex count = (CFIndex) all.count;
  CFStringRef keys[count];
  CFArrayGetValues((__bridge CFArrayRef) all, CFRangeMake(0, count), (const void **) keys);
  add_provider(&provider, NULL, keys, count);
  const CFStringRef dependencies[] = {kCFURLNameKey, kCFURLVolumeURLKey};
  for (CFIndex i = 0; i < count; i++) {
    add_property(keys[i], 0, dependencies, 2, NULL);
  }
}
