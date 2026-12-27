#import <Foundation/Foundation.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#import "properties.h"

// The properties of files and volumes that came after iOS 7.1, as macOS has them for a disk with HFS+, which is what the emulator has.
// Those that such a disk does not know, like whether a file is sparse, have no value there either, so they are not here.

#ifndef F_GETPROTECTIONCLASS
#define F_GETPROTECTIONCLASS 63
#define F_SETPROTECTIONCLASS 64
#endif
#ifndef MNT_CPROTECT
#define MNT_CPROTECT 0x00000080
#endif

/** The names of the protection classes, from the first one on. */
static NSString *const PROTECTIONS[] = {
  @"NSURLFileProtectionComplete", @"NSURLFileProtectionCompleteUnlessOpen", @"NSURLFileProtectionCompleteUntilFirstUserAuthentication",
  @"NSURLFileProtectionNone"
};
#define PROTECTION_COUNT (sizeof(PROTECTIONS) / sizeof(*PROTECTIONS))

typedef struct {
  CFURLRef url;
  char path[PATH_MAX];
  struct statfs volume;
} File;

static id boolean(BOOL value) {
  return value ? @YES : @NO;
}

static id free_space(const File *file) {
  id available = nil;
  property(file->url, kCFURLVolumeAvailableCapacityKey, &available, NULL);
  return available ?: @0;
}

static id has_flag(const File *file, uint32_t flag) {
  return boolean((file->volume.f_flags & flag) != 0);
}

static BOOL is_disk(const File *file) {
  return strcmp(file->volume.f_fstypename, "devfs") != 0;
}

/** The device without its folder. */
static id mount_source(const File *file) {
  const char *name = file->volume.f_mntfromname;
  return @(strncmp(name, "/dev/", 5) ? name : name + 5);
}

static id full_path(const File *file) {
  struct {
    uint32_t length;
    attrreference_t path;
    char text[PATH_MAX];
  } __attribute__((packed)) result;
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FULLPATH};
  int error = getattrlist(file->path, &list, &result, sizeof(result), FSOPT_NOFOLLOW);
  return error ? nil : @((const char *) &result.path + result.path.attr_dataoffset);
}

static id entry_count(const File *file) {
  struct {
    uint32_t length;
    uint32_t count;
  } result = {0, 0};
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .dirattr = ATTR_DIR_ENTRYCOUNT};
  int error = getattrlist(file->path, &list, &result, sizeof(result), FSOPT_NOFOLLOW);
  return error || result.length != sizeof(result) || !is_disk(file) ? nil : @((long long) result.count);
}

static id file_number(const File *file) {
  struct stat status;
  return lstat(file->path, &status) ? nil : @((long long) status.st_ino);
}

static id protection(const File *file) {
  int fd = open(file->path, O_RDONLY | O_SYMLINK | O_NONBLOCK);
  int class = fcntl(fd, F_GETPROTECTIONCLASS);
  close(fd);
  return class < 1 || class > PROTECTION_COUNT ? nil : PROTECTIONS[class - 1];
}

typedef id (^Getter)(const File *);

static NSDictionary *getters(void) {
  static NSDictionary *all;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    Getter space = ^(const File *file) { return free_space(file); };
    Getter yes = ^(const File *file) { return @YES; };
    Getter no = ^(const File *file) { return @NO; };
    Getter disk = ^(const File *file) { return boolean(is_disk(file)); };
    all = @{
      @"NSURLCanonicalPathKey": ^(const File *file) { return full_path(file); },
      @"NSURLDirectoryEntryCountKey": ^(const File *file) { return entry_count(file); },
      @"NSURLFileIdentifierKey": ^(const File *file) { return file_number(file); },
      @"NSURLFileProtectionKey": ^(const File *file) { return protection(file); },
      @"NSURLVolumeAvailableCapacityForImportantUsageKey": space,
      @"NSURLVolumeAvailableCapacityForOpportunisticUsageKey": space,
      @"NSURLVolumeIsEncryptedKey": no,
      @"NSURLVolumeIsRootFileSystemKey": ^(const File *file) { return has_flag(file, MNT_ROOTFS); },
      @"NSURLVolumeMountFromLocationKey": ^(const File *file) { return mount_source(file); },
      @"NSURLVolumeSubtypeKey": ^(const File *file) { return @((long long) file->volume.f_fssubtype); },
      @"NSURLVolumeSupportsAccessPermissionsKey": yes,
      @"NSURLVolumeSupportsCompressionKey": disk,
      @"NSURLVolumeSupportsExclusiveRenamingKey": disk, // renamex_np of the emulator does it
      @"NSURLVolumeSupportsFileCloningKey": no,
      @"NSURLVolumeSupportsFileProtectionKey": ^(const File *file) { return has_flag(file, MNT_CPROTECT); },
      @"NSURLVolumeSupportsImmutableFilesKey": yes,
      @"NSURLVolumeSupportsSwapRenamingKey": disk,
      @"NSURLVolumeTypeNameKey": ^(const File *file) { return @(file->volume.f_fstypename); },
    };
  });
  return all;
}

NSArray *newer_properties(void) {
  return getters().allKeys;
}

BOOL make_newer_value(CFURLRef url, NSString *key, id __strong *value, CFErrorRef *error) {
  File file = {.url = url};
  NSURL *volume;
  if (!property(url, kCFURLVolumeURLKey, &volume, error)) { // of a link itself, not of where it leads
    return NO;
  }
  CFURLGetFileSystemRepresentation(url, true, (UInt8 *) file.path, sizeof(file.path));
  statfs(volume.fileSystemRepresentation, &file.volume);
  Getter getter = getters()[key];
  *value = getter(&file);
  return YES;
}

BOOL set_newer_value(CFURLRef url, NSString *key, id value, CFErrorRef *error) {
  char path[PATH_MAX];
  if (![key isEqualToString:@"NSURLFileProtectionKey"] || !CFURLGetFileSystemRepresentation(url, true, (UInt8 *) path, sizeof(path))) {
    return YES; // the others cannot be changed, which is no error
  }
  for (int i = 0; i < PROTECTION_COUNT; i++) {
    if ([PROTECTIONS[i] isEqual:value]) {
      int fd = open(path, O_RDONLY | O_SYMLINK | O_NONBLOCK);
      int result = fcntl(fd, F_SETPROTECTIONCLASS, i + 1);
      int code = errno;
      close(fd);
      if (result == -1 && error) {
        *error = CFErrorCreate(NULL, kCFErrorDomainPOSIX, code, NULL);
      }
      return result != -1;
    }
  }
  return YES;
}
