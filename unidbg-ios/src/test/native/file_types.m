#import <CoreServices/CoreServices.h>
#import <Foundation/Foundation.h>
#if __IPHONE_OS_VERSION_MIN_REQUIRED >= 140000 // else it is for FirmwareTest, on a system before UTType
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#endif
#include <TargetConditionals.h>
#include <sys/stat.h>
#include <unistd.h>

#include "io_test.h"

// The types of files: the functions of CoreServices, the class UTType, and what NSURL says of the type of a file. Each returns 0,
// or the line that does not have the value. macOS gives the same ones, but for those of an app.

#define IS(expected, ...) CHECK([(__VA_ARGS__) isEqual:(expected)])
#define COPY(...) CFBridgingRelease(__VA_ARGS__)

static CFStringRef const EXTENSION = CFSTR("public.filename-extension");
static CFStringRef const MIME = CFSTR("public.mime-type");

static NSString *type_for(CFStringRef class, NSString *tag, NSString *parent) {
  return COPY(UTTypeCreatePreferredIdentifierForTag(class, (__bridge CFStringRef) tag, (__bridge CFStringRef) parent));
}

int type_functions(void) {
  IS(@"public.jpeg", type_for(EXTENSION, @"jpg", nil));
  IS(@"public.jpeg", type_for(EXTENSION, @"JPEG", nil));
  IS(@"public.png", type_for(MIME, @"image/png", nil));
  IS(@"com.adobe.pdf", type_for(EXTENSION, @"pdf", @"public.data"));
  IS(@"com.apple.package", type_for(EXTENSION, @"pkg", @"public.directory") ? @"com.apple.package" : @"");
  IS(@"public.plain-text", type_for(MIME, @"text/plain", nil));
  IS(@"jpeg", COPY(UTTypeCopyPreferredTagWithClass(CFSTR("public.jpeg"), EXTENSION)));
  IS(@"image/jpeg", COPY(UTTypeCopyPreferredTagWithClass(CFSTR("public.jpeg"), MIME)));
  if (@available(iOS 8, macOS 10.10, *)) {
    IS((@[@"jpeg", @"jpg", @"jpe"]), COPY(UTTypeCopyAllTagsWithClass(CFSTR("public.jpeg"), EXTENSION)));
  }
  CHECK(UTTypeConformsTo(CFSTR("public.jpeg"), CFSTR("public.image")));
  CHECK(UTTypeConformsTo(CFSTR("public.jpeg"), CFSTR("public.data")));
  CHECK(!UTTypeConformsTo(CFSTR("public.jpeg"), CFSTR("public.text")));
  CHECK(UTTypeEqual(CFSTR("public.JPEG"), CFSTR("public.jpeg")));
  IS(@"JPEG image", COPY(UTTypeCopyDescription(CFSTR("public.jpeg"))));
  NSDictionary *declaration = COPY(UTTypeCopyDeclaration(CFSTR("public.png")));
  IS(@"public.png", declaration[@"UTTypeIdentifier"]);
  IS(@"public.image", [declaration[@"UTTypeConformsTo"] isKindOfClass:[NSArray class]] ? declaration[@"UTTypeConformsTo"][0] : declaration[@"UTTypeConformsTo"]);
  CHECK(UTTypeCopyDeclaration(CFSTR("unidbg.nothing")) == NULL);
  IS(@"com.adobe.pdf", (__bridge NSString *) kUTTypePDF);
  IS(@"public.image", (__bridge NSString *) kUTTypeImage);
  return 0;
}

int dynamic_types(void) {
  NSString *type = type_for(EXTENSION, @"unidbg", nil);
  IS(@"dyn.age81n5xmqvvgs", type);
  IS(@"unidbg", COPY(UTTypeCopyPreferredTagWithClass((__bridge CFStringRef) type, EXTENSION)));
  CHECK(!UTTypeConformsTo((__bridge CFStringRef) type, CFSTR("public.data")));
  NSString *file = type_for(EXTENSION, @"unidbg", @"public.data");
  IS(@"dyn.ah62d4rv4ge81n5xmqvvgs", file);
  CHECK(UTTypeConformsTo((__bridge CFStringRef) file, CFSTR("public.data")));
  if (@available(iOS 8, macOS 10.10, *)) {
    CHECK(UTTypeIsDynamic((__bridge CFStringRef) type));
    CHECK(!UTTypeIsDeclared((__bridge CFStringRef) type));
    CHECK(!UTTypeIsDynamic(CFSTR("public.data")));
    CHECK(UTTypeIsDeclared(CFSTR("public.data")));
  }
  return 0;
}

#if __IPHONE_OS_VERSION_MIN_REQUIRED >= 140000
int type_objects(void) {
  IS(@"public.jpeg", UTTypeJPEG.identifier);
  IS(UTTypeJPEG, [UTType typeWithFilenameExtension:@"jpg"]);
  IS(UTTypeJPEG, [UTType typeWithIdentifier:@"public.jpeg"]);
  IS(UTTypeJSON, [UTType typeWithMIMEType:@"application/json"]);
  IS(@"jpeg", UTTypeJPEG.preferredFilenameExtension);
  IS(@"image/jpeg", UTTypeJPEG.preferredMIMEType);
  IS(@"JPEG image", UTTypeJPEG.localizedDescription);
  CHECK([UTTypeJPEG conformsToType:UTTypeImage]);
  CHECK(![UTTypeJPEG conformsToType:UTTypeText]);
  CHECK([UTTypeText isSupertypeOfType:UTTypeHTML]);
  CHECK([UTTypeHTML isSubtypeOfType:UTTypeText]);
  CHECK(![UTTypeText isSupertypeOfType:UTTypeText]);
  CHECK([UTTypePNG.supertypes containsObject:UTTypeData]);
  CHECK(![UTTypePNG.supertypes containsObject:UTTypePNG]);
  IS((@[@"png"]), UTTypePNG.tags[UTTagClassFilenameExtension]);
  CHECK(UTTypePNG.declared && !UTTypePNG.dynamic && UTTypePNG.publicType);
  CHECK([UTType typeWithIdentifier:@"unidbg.nothing"] == nil);
  UTType *dynamic = [UTType typeWithFilenameExtension:@"unidbg"];
  CHECK(dynamic.dynamic && !dynamic.declared);
  IS(@"dyn.ah62d4rv4ge81n5xmqvvgs", dynamic.identifier);
  CHECK([dynamic conformsToType:UTTypeData]);
  IS((@[UTTypeJPEG]), [UTType typesWithTag:@"jpg" tagClass:UTTagClassFilenameExtension conformingToType:UTTypeImage]);
  UTType *exported = [UTType exportedTypeWithIdentifier:@"unidbg.exported" conformingToType:UTTypeText];
  IS(@"unidbg.exported", exported.identifier);
  NSData *data = [NSKeyedArchiver archivedDataWithRootObject:UTTypePDF requiringSecureCoding:YES error:NULL];
  IS(UTTypePDF, [NSKeyedUnarchiver unarchivedObjectOfClass:[UTType class] fromData:data error:NULL]);
  IS(@"file.png", [@"file" stringByAppendingPathExtensionForType:UTTypePNG]);
  IS(@"file.png", [[NSURL fileURLWithPath:@"/tmp/file"] URLByAppendingPathExtensionForType:UTTypePNG].lastPathComponent);
  return 0;
}
#endif

static NSString *folder;

static NSURL *file(NSString *name, mode_t mode) {
  NSString *path = [folder stringByAppendingPathComponent:name];
  [@"x" writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:NULL];
  chmod(path.fileSystemRepresentation, mode);
  return [NSURL fileURLWithPath:path];
}

static NSURL *directory(NSString *name) {
  NSString *path = [folder stringByAppendingPathComponent:name];
  [[NSFileManager defaultManager] createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:NULL];
  return [NSURL fileURLWithPath:path];
}

static id value(NSURL *url, NSURLResourceKey key) {
  id value = nil;
  return [url getResourceValue:&value forKey:key error:NULL] ? value : nil;
}

static int check_files(void) {
  IS(@"public.plain-text", value(file(@"a.txt", 0644), NSURLTypeIdentifierKey));
#if __IPHONE_OS_VERSION_MIN_REQUIRED >= 140000
  IS(UTTypePlainText, value(file(@"a.txt", 0644), NSURLContentTypeKey));
#endif
  IS(@"public.data", value(file(@"plain", 0644), NSURLTypeIdentifierKey));
  IS(@"Document", value(file(@"plain", 0644), NSURLLocalizedTypeDescriptionKey));
  IS(@"dyn.ah62d4rv4ge81n5xmqvvgs", value(file(@"a.unidbg", 0644), NSURLTypeIdentifierKey));
  IS(@"JPEG image", value(file(@"a.jpg", 0644), NSURLLocalizedTypeDescriptionKey));
  IS(@NO, value(file(@"a.app", 0644), NSURLIsPackageKey));
  IS(@"public.folder", value(directory(@"dir"), NSURLTypeIdentifierKey));
  IS(@"Folder", [value(directory(@"dir"), NSURLLocalizedTypeDescriptionKey) capitalizedString]); // "folder" before iOS 10
  IS(@"public.folder", value(directory(@"dir.unidbg"), NSURLTypeIdentifierKey));
  IS(@NO, value(directory(@"dir"), NSURLIsPackageKey));
  NSURL *app = directory(@"Some.app");
  IS(@"com.apple.application-bundle", value(app, NSURLTypeIdentifierKey));
  IS(@YES, value(app, NSURLIsPackageKey));
  if (@available(iOS 9, macOS 10.11, *)) {
    IS(@YES, value(app, NSURLIsApplicationKey));
  }
  IS(@YES, value(directory(@"a.bundle"), NSURLIsPackageKey));
  CHECK([value(directory(@"dir.framework"), NSURLTypeIdentifierKey) isEqual:@"com.apple.framework"]);
  IS(@"a.txt", value(file(@"a.txt", 0644), NSURLLocalizedNameKey));
  IS(@"a/b", value(file(@"a:b", 0644), NSURLLocalizedNameKey));
  IS(@"dir", [[NSFileManager defaultManager] displayNameAtPath:directory(@"dir").path]);
  return 0;
}

#if __IPHONE_OS_VERSION_MIN_REQUIRED >= 140000
static int check_newer_values(void) {
  NSURL *text = file(@"b.txt", 0644);
  struct stat status;
  CHECK(stat(text.path.fileSystemRepresentation, &status) == 0);
  id number = nil;
  CHECK([text getResourceValue:&number forKey:NSURLFileIdentifierKey error:NULL]);
  CHECK([number unsignedLongLongValue] == status.st_ino);
  CHECK([value(text, NSURLCanonicalPathKey) hasSuffix:@"/unidbg_types/b.txt"]);
  NSURL *dir = directory(@"counted");
  file(@"counted/1", 0644);
  file(@"counted/2", 0644);
  IS(@2, value(dir, NSURLDirectoryEntryCountKey));
  CHECK([value(text, NSURLVolumeAvailableCapacityForImportantUsageKey) longLongValue] > 0);
  CHECK([value(text, NSURLVolumeTypeNameKey) length] > 0);
  IS(@YES, value(text, NSURLVolumeSupportsImmutableFilesKey));
  NSError *error = nil;
  NSURL *nothing = [NSURL fileURLWithPath:[folder stringByAppendingPathComponent:@"nothing"]];
  CHECK(![nothing getResourceValue:&number forKey:NSURLTypeIdentifierKey error:&error]);
  CHECK(error.code == NSFileReadNoSuchFileError);
  CHECK(![nothing getResourceValue:&number forKey:NSURLFileIdentifierKey error:&error]);
  return 0;
}
#endif

static int with_folder(int (*function)(void)) {
  folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"unidbg_types"];
  directory(@"");
  int result = function();
  [[NSFileManager defaultManager] removeItemAtPath:folder error:NULL];
  return result;
}

int types_of_files(void) {
  return with_folder(check_files);
}

#if __IPHONE_OS_VERSION_MIN_REQUIRED >= 140000
int newer_values(void) {
  return with_folder(check_newer_values);
}
#endif

/** Of a file that only its owner may run, which has no extension. */
static int check_mode(void) {
  IS(@"public.unix-executable", value(file(@"run", 0755), NSURLTypeIdentifierKey));
  CHECK([[value(file(@"run", 0755), NSURLLocalizedTypeDescriptionKey) lowercaseString] hasPrefix:@"unix executable"]); // "file" since iOS 10
  NSURL *link = [NSURL fileURLWithPath:[folder stringByAppendingPathComponent:@"link.txt"]];
  CHECK(symlink("a.txt", link.path.fileSystemRepresentation) == 0);
  IS(@"public.symlink", value(link, NSURLTypeIdentifierKey));
  return 0;
}

int types_by_mode(void) {
  return with_folder(check_mode);
}

/** Those that the target declares itself. */
int own_types(void) {
  IS(@"unidbg.mine", type_for(EXTENSION, @"mine", nil));
  IS((@[@"unidbg.mine", @"unidbg.imported"]), COPY(UTTypeCreateAllIdentifiersForTag(EXTENSION, CFSTR("mine"), NULL)));
  IS(@"public.plain-text", type_for(EXTENSION, @"txt", nil));
  IS(@"unidbg.mine", type_for(MIME, @"application/x-mine", nil));
  CHECK(UTTypeConformsTo(CFSTR("unidbg.mine"), CFSTR("public.data")));
  CHECK(UTTypeConformsTo(CFSTR("unidbg.mine"), CFSTR("public.content"))); // by unidbg.base
  IS(@"My type", COPY(UTTypeCopyDescription(CFSTR("unidbg.mine"))));
#if __IPHONE_OS_VERSION_MIN_REQUIRED >= 140000
  UTType *mine = [UTType typeWithFilenameExtension:@"mine"];
  IS(@"unidbg.mine", mine.identifier);
  IS(@3, mine.version);
  CHECK([mine conformsToType:UTTypeContent] && mine.declared && !mine.publicType);
  IS(mine, [UTType exportedTypeWithIdentifier:@"unidbg.mine"]);
  IS(@"PNG image", [UTType typeWithIdentifier:@"public.png"].localizedDescription); // it cannot declare it again
#endif
  return 0;
}
