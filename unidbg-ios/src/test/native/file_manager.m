#import <Foundation/Foundation.h>
#include <TargetConditionals.h>
#include <sys/attr.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <fcntl.h>
#include <limits.h>

#include "io_test.h"

// What NSFileManager and NSURL tell of files, and the system calls behind them, which few others make. Each returns 0, or the
// line that does not have the value. macOS gives the same ones, but for those of the file system that are marked.

#define IS(expected, ...) CHECK([(__VA_ARGS__) isEqual:(expected)])

static NSFileManager *manager;
static NSURL *base; // where a function works, without links

static NSURL *at(NSString *name) {
  return [base URLByAppendingPathComponent:name];
}

static NSURL *put(NSString *name, NSString *content) {
  NSURL *url = at(name);
  [content writeToURL:url atomically:NO encoding:NSUTF8StringEncoding error:NULL];
  return url;
}

static NSString *content(NSString *name) {
  return [NSString stringWithContentsOfURL:at(name) encoding:NSUTF8StringEncoding error:NULL];
}

// Without what a URL remembers of the last time.
static id value(NSURL *url, NSURLResourceKey key) {
  id value = nil;
  return [[NSURL fileURLWithPath:url.path] getResourceValue:&value forKey:key error:NULL] ? value : nil;
}

static BOOL set(NSURL *url, NSURLResourceKey key, id value) {
  return [[NSURL fileURLWithPath:url.path] setResourceValue:value forKey:key error:NULL];
}

static int in_directory(int (*test)(void)) {
  @autoreleasepool {
    manager = NSFileManager.defaultManager;
    char path[PATH_MAX];
    mkdir("/tmp/unidbg_file_manager", 0755);
    realpath("/tmp/unidbg_file_manager", path);
    base = [NSURL fileURLWithPath:@(path) isDirectory:YES];
    int line = test();
    if (![manager removeItemAtURL:base error:NULL] && line == 0) {
      line = __LINE__;
    }
    return line;
  }
}

static NSArray *listed(NSDirectoryEnumerationOptions options) {
  NSMutableArray *names = [NSMutableArray array];
  for (NSURL *url in [manager enumeratorAtURL:base includingPropertiesForKeys:nil options:options errorHandler:nil]) {
    [names addObject:[url.path substringFromIndex:base.path.length + 1]];
  }
  return [names sortedArrayUsingSelector:@selector(compare:)];
}

static NSArray *names_of(NSArray<NSURL *> *urls) {
  return [[urls valueForKey:@"lastPathComponent"] sortedArrayUsingSelector:@selector(compare:)];
}

static int list_files(void) {
  [manager createDirectoryAtURL:at(@"dir/sub") withIntermediateDirectories:YES attributes:nil error:NULL];
  put(@"file", @"");
  put(@".hidden", @"");
  put(@"dir/inner", @"");
  put(@"dir/sub/last", @"");
  IS((@[@".hidden", @"dir", @"dir/inner", @"dir/sub", @"dir/sub/last", @"file"]), listed(0));
  IS((@[@"dir", @"dir/inner", @"dir/sub", @"dir/sub/last", @"file"]), listed(NSDirectoryEnumerationSkipsHiddenFiles));
  IS((@[@".hidden", @"dir", @"file"]), listed(NSDirectoryEnumerationSkipsSubdirectoryDescendants));
  NSArray *keys = @[NSURLNameKey, NSURLIsDirectoryKey, NSURLFileSizeKey, NSURLContentModificationDateKey];
  IS((@[@"dir", @"file"]), names_of([manager contentsOfDirectoryAtURL:base includingPropertiesForKeys:keys options:NSDirectoryEnumerationSkipsHiddenFiles error:NULL]));
  IS((@[@".hidden", @"dir", @"file"]), names_of([manager contentsOfDirectoryAtURL:base includingPropertiesForKeys:nil options:0 error:NULL]));
  IS((@[@"inner", @"sub", @"sub/last"]), [[manager subpathsOfDirectoryAtPath:at(@"dir").path error:NULL] sortedArrayUsingSelector:@selector(compare:)]);
  // more than the library asks the kernel for at once
  [manager createDirectoryAtURL:at(@"many") withIntermediateDirectories:NO attributes:nil error:NULL];
  for (int i = 0; i < 100; i++) {
    put([NSString stringWithFormat:@"many/%d", i], @"");
  }
  CHECK([manager contentsOfDirectoryAtURL:at(@"many") includingPropertiesForKeys:nil options:NSDirectoryEnumerationSkipsHiddenFiles error:NULL].count == 100);
  NSError *error = nil;
  CHECK(![manager contentsOfDirectoryAtURL:at(@"none") includingPropertiesForKeys:nil options:0 error:&error]);
  CHECK(error.code == NSFileReadNoSuchFileError);
  return 0;
}

API int file_manager_lists(void) {
  return in_directory(list_files);
}

static int link_files(void) {
  put(@"file", @"content");
  CHECK([manager createSymbolicLinkAtPath:at(@"link").path withDestinationPath:@"file" error:NULL]);
  CHECK([manager linkItemAtURL:at(@"file") toURL:at(@"hard") error:NULL]);
  IS(@"file", [manager destinationOfSymbolicLinkAtPath:at(@"link").path error:NULL]);
  IS(@"content", content(@"link"));
  NSDictionary *attributes = [manager attributesOfItemAtPath:at(@"link").path error:NULL];
  IS(NSFileTypeSymbolicLink, attributes.fileType);
  attributes = [manager attributesOfItemAtPath:at(@"hard").path error:NULL];
  IS(NSFileTypeRegular, attributes.fileType);
  IS(@2, attributes[NSFileReferenceCount]);
  IS(@2, value(at(@"file"), NSURLLinkCountKey));
  IS(@YES, value(at(@"link"), NSURLIsSymbolicLinkKey));
  IS(@NO, value(at(@"file"), NSURLIsSymbolicLinkKey));
  IS(NSURLFileResourceTypeSymbolicLink, value(at(@"link"), NSURLFileResourceTypeKey));
  CHECK([manager contentsEqualAtPath:at(@"file").path andPath:at(@"hard").path]);
  return 0;
}

API int file_manager_links(void) {
  return in_directory(link_files);
}

static int replace_file(void) {
  put(@"file", @"old");
  put(@"other", @"new");
  chmod(at(@"file").path.fileSystemRepresentation, 0600);
  NSURL *result = nil;
  CHECK([manager replaceItemAtURL:at(@"file") withItemAtURL:at(@"other") backupItemName:nil options:0 resultingItemURL:&result error:NULL]);
  IS(at(@"file").path, result.path);
  IS(@"new", content(@"file"));
  IS(@0600, [manager attributesOfItemAtPath:result.path error:NULL][NSFilePosixPermissions]); // that of the old one
  IS(@[@"file"], [manager contentsOfDirectoryAtPath:base.path error:NULL]);
  return 0;
}

API int file_manager_replaces(void) {
  return in_directory(replace_file);
}

static int read_values(void) {
  NSURL *file = put(@"file", @"0123456789");
  NSURL *dir = at(@"dir");
  [manager createDirectoryAtURL:dir withIntermediateDirectories:NO attributes:nil error:NULL];
  put(@"dir/inner", @"");
  IS(@"file", value(file, NSURLNameKey));
  IS(@YES, value(file, NSURLIsRegularFileKey));
  IS(@NO, value(file, NSURLIsDirectoryKey));
  IS(@YES, value(dir, NSURLIsDirectoryKey));
  IS(NSURLFileResourceTypeDirectory, value(dir, NSURLFileResourceTypeKey));
  IS(@10, value(file, NSURLFileSizeKey));
  IS(@10, value(file, NSURLTotalFileSizeKey));
  IS(@4096, value(file, NSURLFileAllocatedSizeKey));
  IS(@YES, value(file, NSURLIsReadableKey));
  IS(@YES, value(file, NSURLIsWritableKey));
  IS(@NO, value(file, NSURLIsVolumeKey));
  IS(base.path, [value(file, NSURLParentDirectoryURLKey) path]);
  IS(dir.path, [value(at(@"dir/inner"), NSURLParentDirectoryURLKey) path]);
  CHECK(value(file, NSURLFileSecurityKey));
  NSURL *reference = file.fileReferenceURL;
  CHECK(reference.isFileReferenceURL);
  IS(file.path, reference.path);
  IS(file.path, reference.filePathURL.path);
  CHECK([manager moveItemAtURL:file toURL:at(@"dir/moved") error:NULL]);
  IS(at(@"dir/moved").path, reference.path); // the file, whatever its name is
  NSDate *date = [NSDate dateWithTimeIntervalSince1970:1000000000];
  CHECK(set(at(@"dir/moved"), NSURLContentModificationDateKey, date));
  IS(date, value(at(@"dir/moved"), NSURLContentModificationDateKey));
  IS(date, [manager attributesOfItemAtPath:at(@"dir/moved").path error:NULL].fileModificationDate);
  CHECK(!value(file, NSURLNameKey)); // that is gone
  return 0;
}

API int url_values(void) {
  return in_directory(read_values);
}

static unsigned flags_of(NSURL *url) {
  struct stat st;
  return stat(url.fileSystemRepresentation, &st) ? -1 : st.st_flags;
}

static int hide_file(void) {
  NSURL *file = put(@"file", @"");
  IS(@NO, value(file, NSURLIsHiddenKey));
  IS(@YES, value(put(@".dot", @""), NSURLIsHiddenKey));
  CHECK(set(file, NSURLIsHiddenKey, @YES));
  IS(@YES, value(file, NSURLIsHiddenKey));
  CHECK(flags_of(file) == UF_HIDDEN);
  IS(@[], listed(NSDirectoryEnumerationSkipsHiddenFiles));
  CHECK(set(file, NSURLIsHiddenKey, @NO));
  IS(@NO, value(file, NSURLIsHiddenKey));
  CHECK(flags_of(file) == 0);
  // the same by the information that the Finder keeps
  const char *path = file.fileSystemRepresentation;
  char info[32] = {0};
  info[8] = 0x40; // kIsInvisible
  EXPECT(0, setxattr(path, XATTR_FINDERINFO_NAME, info, sizeof(info), 0, 0));
  CHECK(flags_of(file) == UF_HIDDEN);
  info[8] = 0;
  EXPECT(0, setxattr(path, XATTR_FINDERINFO_NAME, info, sizeof(info), 0, 0));
  CHECK(flags_of(file) == 0);
  EXPECT(-ENOATTR, getxattr(path, XATTR_FINDERINFO_NAME, info, sizeof(info), 0, 0)); // zeros are none
  EXPECT(-ERANGE, setxattr(path, XATTR_FINDERINFO_NAME, info, 31, 0, 0));
  return 0;
}

API int url_hidden(void) {
  return in_directory(hide_file);
}

API int url_volumes(void) {
  @autoreleasepool {
    NSURL *root = [NSURL fileURLWithPath:@"/"];
    IS(@YES, value(root, NSURLIsVolumeKey));
    IS(@"/", [value(root, NSURLVolumeURLKey) path]);
    CHECK([value(root, NSURLVolumeTotalCapacityKey) longLongValue] > 0);
    CHECK([value(root, NSURLVolumeAvailableCapacityKey) longLongValue] > 0);
    CHECK([value(root, NSURLVolumeNameKey) length] > 0);
    CHECK([value(root, NSURLVolumeUUIDStringKey) length] == 36);
    IS(@YES, value(root, NSURLVolumeSupportsSymbolicLinksKey));
    IS(@YES, value(root, NSURLVolumeSupportsHardLinksKey));
    IS(@YES, value(root, NSURLVolumeSupportsCasePreservedNamesKey));
    IS(@YES, value(root, NSURLVolumeIsLocalKey));
    IS(@YES, value(root, NSURLVolumeIsInternalKey));
    IS(@NO, value(root, NSURLVolumeIsEjectableKey));
    CHECK(value([NSURL fileURLWithPath:@"/tmp"], NSURLVolumeIdentifierKey));
#if !TARGET_OS_OSX
    IS(@"Sochi11D257.N53OS", value(root, NSURLVolumeNameKey));
    IS(@YES, value(root, NSURLVolumeSupportsCaseSensitiveNamesKey));
    IS(@"Data", value([NSURL fileURLWithPath:@"/private/var"], NSURLVolumeNameKey));
#endif
    return 0;
  }
}

typedef struct {
  uint32_t length;
  uint64_t values[2];
} __attribute__((packed)) number_pair_t;

static int check_numbers(void) {
  chdir(base.fileSystemRepresentation);
  put(@"file", @"");
  mkdir("dir", 0755);
  symlink("file", "link");
  struct stat dir, file, link, inside;
  stat(".", &inside);
  stat("dir", &dir);
  stat("file", &file);
  lstat("link", &link);
  struct attrlist list = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_FILEID | ATTR_CMN_PARENTID};
  number_pair_t pair;
  EXPECT(0, getattrlist("file", &list, &pair, sizeof(pair), 0));
  CHECK(pair.length == 20 && pair.values[0] == file.st_ino && pair.values[1] == inside.st_ino);
  EXPECT(0, getattrlist("link", &list, &pair, sizeof(pair), FSOPT_NOFOLLOW));
  CHECK(pair.values[0] == link.st_ino && pair.values[1] == inside.st_ino);
  EXPECT(0, getattrlist("/", &list, &pair, sizeof(pair), 0));
  CHECK(pair.values[0] == 2); // of the root directory of a volume

  struct statfs fs;
  char path[PATH_MAX], expected[PATH_MAX];
  EXPECT(0, statfs(".", &fs));
  int length = snprintf(expected, sizeof(expected), "%s/dir", base.path.UTF8String) + 1;
  EXPECT(length, fsgetpath(path, sizeof(path), &fs.f_fsid, dir.st_ino));
  CHECK(!strcmp(path, expected));
  EXPECT(length, fsgetpath(path, length, &fs.f_fsid, dir.st_ino));
  EXPECT(-ENOSPC, fsgetpath(path, length - 1, &fs.f_fsid, dir.st_ino));
  rename("dir", "moved");
  EXPECT(length + 2, fsgetpath(path, sizeof(path), &fs.f_fsid, dir.st_ino));
  EXPECT(0, rmdir("moved"));
  EXPECT(-ENOENT, fsgetpath(path, sizeof(path), &fs.f_fsid, dir.st_ino));
  fsid_t none = {{0x7777, 0x77}};
  EXPECT(-ENOTSUP, fsgetpath(path, sizeof(path), &none, file.st_ino));

  // no file has an access control list
  struct attrlist security = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_EXTENDED_SECURITY};
  uint32_t answer[3] = {0};
  EXPECT(0, getattrlist("file", &security, answer, sizeof(answer), 0));
  CHECK(answer[0] == 12 && answer[1] == 8 && answer[2] == 0);
  return 0;
}

API int file_numbers(void) {
  return in_directory(check_numbers);
}

static int check_access(void) {
  chdir(base.fileSystemRepresentation);
  put(@"file", @"");
  chmod("file", 0644);
  struct {
    struct accessx_descriptor entries[4];
    char names[16];
  } request = {{{sizeof(request.entries), R_OK}, {0, X_OK}, {sizeof(request.entries) + 5, F_OK}, {0, W_OK}}, "file\0none"};
  int results[4] = {-1, -1, -1, -1};
  EXPECT(0, accessx_np(request.entries, sizeof(request), results, -1));
  CHECK(results[0] == 0 && results[1] == EACCES && results[2] == ENOENT && results[3] == ENOENT);
  request.entries[0].ad_name_offset = 0; // the first one has to have one
  EXPECT(-EINVAL, accessx_np(request.entries, sizeof(request), results, -1));
  request.entries[0].ad_name_offset = sizeof(request);
  EXPECT(-EINVAL, accessx_np(request.entries, sizeof(request), results, -1));
  return 0;
}

API int file_access(void) {
  return in_directory(check_access);
}

static int check_limits(void) {
  chdir(base.fileSystemRepresentation);
  put(@"file", @"");
  symlink("none", "link");
  EXPECT(255, pathconf(".", _PC_NAME_MAX));
  EXPECT(1024, pathconf("file", _PC_PATH_MAX));
  EXPECT(1, pathconf("file", _PC_CASE_PRESERVING));
  EXPECT(-ENOENT, pathconf("link", _PC_NAME_MAX));
  EXPECT(-EINVAL, pathconf("file", _PC_MAX_CANON));
  EXPECT(1024, pathconf("/dev/null", _PC_MAX_CANON));
  EXPECT(-EINVAL, pathconf("file", 0));
  EXPECT(-EINVAL, pathconf("file", 1000));
  int fds[2];
  pipe(fds);
  EXPECT(512, fpathconf(fds[0], _PC_PIPE_BUF));
  EXPECT(-EINVAL, fpathconf(fds[0], _PC_NAME_MAX));
  close(fds[0]);
  EXPECT(-EBADF, fpathconf(fds[0], _PC_PIPE_BUF));
  close(fds[1]);
#if !TARGET_OS_OSX
  EXPECT(1, pathconf("file", _PC_CASE_SENSITIVE));
  EXPECT(64, pathconf("file", _PC_FILESIZEBITS));
#endif
  return 0;
}

API int file_limits(void) {
  return in_directory(check_limits);
}

typedef struct {
  uint32_t length;
  attribute_set_t given;
  attrreference_t name;
  uint32_t type;
  union {
    uint32_t entries;
    off_t size;
  };
} __attribute__((packed)) bulk_entry_t;

static const char *name_of(const bulk_entry_t *entry) {
  return (const char *) &entry->name + entry->name.attr_dataoffset;
}

static int check_bulk(void) {
  chdir(base.fileSystemRepresentation);
  put(@"file", @"12345");
  mkdir("dir", 0755);
  put(@"dir/inner", @"");
  int fd = open(".", O_RDONLY);
  struct attrlist list = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE, 0, ATTR_DIR_ENTRYCOUNT, ATTR_FILE_TOTALSIZE};
  char entries[1024];
  EXPECT(2, getattrlistbulk(fd, &list, entries, sizeof(entries), 0));
  const bulk_entry_t *dir = (bulk_entry_t *) entries, *file = (bulk_entry_t *) (entries + dir->length);
  CHECK(dir->length % 8 == 0 && file->length % 8 == 0);
  if (dir->type != 2) { // in the order that the file system has them
    const bulk_entry_t *first = dir;
    dir = file;
    file = first;
  }
  CHECK(!strcmp(name_of(dir), "dir") && dir->type == 2 && dir->entries == 1);
  CHECK(dir->given.dirattr == ATTR_DIR_ENTRYCOUNT && dir->given.fileattr == 0);
  CHECK(!strcmp(name_of(file), "file") && file->type == 1 && file->size == 5);
  CHECK(file->given.dirattr == 0 && file->given.fileattr == ATTR_FILE_TOTALSIZE);
  EXPECT(0, getattrlistbulk(fd, &list, entries, sizeof(entries), 0)); // those were all
  lseek(fd, 0, SEEK_SET);
  EXPECT(-ERANGE, getattrlistbulk(fd, &list, entries, 20, 0));
  EXPECT(1, getattrlistbulk(fd, &list, entries, 60, 0));
  EXPECT(1, getattrlistbulk(fd, &list, entries, 60, 0));
  EXPECT(0, getattrlistbulk(fd, &list, entries, 60, 0));
  for (int option = 0; option <= FSOPT_PACK_INVAL_ATTRS; option += FSOPT_PACK_INVAL_ATTRS) { // with the errors there are
    struct attrlist errors = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_ERROR};
    lseek(fd, 0, SEEK_SET);
    EXPECT(2, getattrlistbulk(fd, &errors, entries, sizeof(entries), option));
    CHECK(((bulk_entry_t *) entries)->given.commonattr == (option ? errors.commonattr : errors.commonattr & ~ATTR_CMN_ERROR));
    CHECK(!option || *(uint32_t *) (entries + offsetof(bulk_entry_t, name)) == 0); // where the error is
  }
  list.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_OBJTYPE;
  EXPECT(-EINVAL, getattrlistbulk(fd, &list, entries, sizeof(entries), 0));
  list.commonattr |= ATTR_CMN_NAME;
  close(fd);
  EXPECT(-EBADF, getattrlistbulk(fd, &list, entries, sizeof(entries), 0));
  fd = open("file", O_RDONLY);
  EXPECT(-ENOTDIR, getattrlistbulk(fd, &list, entries, sizeof(entries), 0));
  close(fd);
  return 0;
}

API int directory_bulk(void) {
  return in_directory(check_bulk);
}

#if !TARGET_OS_OSX // where APFS has it no more

typedef struct {
  uint32_t length;
  attrreference_t name;
  uint32_t type;
  char names[64];
} __attribute__((packed)) entry_t;

static int check_entries(void) {
  chdir(base.fileSystemRepresentation);
  put(@"a", @"");
  mkdir("b", 0755);
  put(@".c", @"");
  int fd = open(".", O_RDONLY);
  struct attrlist list = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_NAME | ATTR_CMN_OBJTYPE};
  char entries[1024];
  unsigned count = 2, offset = 77, state = 0, last;
  EXPECT(0, syscall(SYS_getdirentriesattr, fd, &list, entries, sizeof(entries), &count, &offset, &state, 0)); // there is one more
  CHECK(count == 2 && offset == 0);
  entry_t *first = (entry_t *) entries;
  entry_t *second = (entry_t *) (entries + first->length);
  CHECK(!strcmp((char *) &first->name + first->name.attr_dataoffset, ".c") && first->type == 1);
  CHECK(!strcmp((char *) &second->name + second->name.attr_dataoffset, "a") && second->name.attr_length == 2);
  count = 40;
  EXPECT(1, syscall(SYS_getdirentriesattr, fd, &list, entries, sizeof(entries), &count, &offset, &last, 0)); // that was the last one
  CHECK(count == 1 && offset != 0 && last == state && first->type == 2);
  unlink("a");
  lseek(fd, 0, SEEK_SET);
  count = 40;
  EXPECT(1, syscall(SYS_getdirentriesattr, fd, &list, entries, sizeof(entries), &count, &offset, &last, 0));
  CHECK(count == 2 && last != state);
  close(fd);
  EXPECT(-EBADF, syscall(SYS_getdirentriesattr, fd, &list, entries, sizeof(entries), &count, &offset, &last, 0));
  fd = open(".c", O_RDONLY);
  EXPECT(-EINVAL, syscall(SYS_getdirentriesattr, fd, &list, entries, sizeof(entries), &count, &offset, &last, 0));
  close(fd);
  return 0;
}

API int directory_attributes(void) {
  return in_directory(check_entries);
}

#endif

// The directory /given, whose files only the harness has.
API int given_files(void) {
  @autoreleasepool {
    manager = NSFileManager.defaultManager;
    base = [NSURL fileURLWithPath:@"/given" isDirectory:YES];
    IS((@[@".hidden", @"dir", @"dir/inner", @"file"]), listed(0));
    IS((@[@"dir", @"dir/inner", @"file"]), listed(NSDirectoryEnumerationSkipsHiddenFiles));
    IS((@[@"dir", @"file"]), names_of([manager contentsOfDirectoryAtURL:base includingPropertiesForKeys:@[NSURLFileSizeKey] options:NSDirectoryEnumerationSkipsHiddenFiles error:NULL]));
    IS(@"content", content(@"file"));
    IS(@7, value(at(@"file"), NSURLFileSizeKey));
    IS(@YES, value(at(@"dir"), NSURLIsDirectoryKey));
    IS(@"/given/dir", [value(at(@"dir/inner"), NSURLParentDirectoryURLKey) path]);
    return 0;
  }
}

#if !TARGET_OS_OSX

#ifndef F_GETPROTECTIONCLASS
#define F_GETPROTECTIONCLASS 63
#define F_SETPROTECTIONCLASS 64
#endif

int open_dprotected_np(const char *path, int flags, int class, int dpflags, ...);

/** The class of a file, or the negative errno. */
static long class_of(NSString *name) {
  int fd = open(at(name).path.fileSystemRepresentation, O_RDONLY);
  long class = CALL(fcntl(fd, F_GETPROTECTIONCLASS));
  close(fd);
  return class;
}

static long set_class(NSString *name, int class) {
  int fd = open(at(name).path.fileSystemRepresentation, O_RDONLY);
  long result = CALL(fcntl(fd, F_SETPROTECTIONCLASS, class));
  close(fd);
  return result;
}

static long class_of_new(int class) {
  const char *path = at(@"new").path.fileSystemRepresentation;
  int fd = open_dprotected_np(path, O_CREAT | O_RDWR, class, 0, 0644);
  long result = CALL(fcntl(fd, F_GETPROTECTIONCLASS));
  close(fd);
  unlink(path);
  return result;
}

static id protection_of(NSString *name) {
  return [manager attributesOfItemAtPath:at(name).path error:NULL][NSFileProtectionKey];
}

static int check_protection(void) {
  put(@"file", @"x");
  CHECK(class_of(@"file") == 4);
  IS(NSFileProtectionNone, protection_of(@"file"));
  NSArray *protections = @[NSFileProtectionComplete, NSFileProtectionCompleteUnlessOpen, NSFileProtectionCompleteUntilFirstUserAuthentication, NSFileProtectionNone];
  for (int i = 0; i < protections.count; i++) {
    CHECK([manager setAttributes:@{NSFileProtectionKey: protections[i]} ofItemAtPath:at(@"file").path error:NULL]);
    CHECK(class_of(@"file") == i + 1);
    IS(protections[i], protection_of(@"file"));
  }
  CHECK(set_class(@"file", 0) == -EINVAL && set_class(@"file", 6) == -EINVAL && class_of(@"file") == 4);
  CHECK([[NSData data] writeToURL:at(@"written") options:NSDataWritingFileProtectionComplete error:NULL]);
  CHECK(class_of(@"written") == 1);

  mkdir(at(@"dir").path.fileSystemRepresentation, 0755);
  CHECK(set_class(@"dir", 5) == -EINVAL && set_class(@"dir", 1) == 0);
  put(@"dir/in", @"x"); // it has the class of the directory
  CHECK(class_of(@"dir/in") == 1);
  CHECK(rename(at(@"file").path.fileSystemRepresentation, at(@"dir/moved").path.fileSystemRepresentation) == 0);
  CHECK(class_of(@"dir/moved") == 4); // and keeps its own when it comes later
  CHECK(set_class(@"dir", 0) == 0);
  put(@"dir/later", @"x");
  CHECK(class_of(@"dir/later") == 4);

  CHECK(class_of_new(1) == 1 && class_of_new(3) == 3 && class_of_new(-1) == 4);
  CHECK(open_dprotected_np(at(@"written").path.fileSystemRepresentation, O_CREAT | O_RDWR, 2, 0, 0644) >= 0);
  CHECK(class_of(@"written") == 1); // which is only for a new one

  int pair[2];
  pipe(pair);
  EXPECT(-EBADF, fcntl(pair[0], F_GETPROTECTIONCLASS));
  int device = open("/dev/null", O_RDWR), root = open("/", O_RDONLY);
  EXPECT(-EBADF, fcntl(device, F_GETPROTECTIONCLASS));
  EXPECT(-ENOTSUP, fcntl(root, F_GETPROTECTIONCLASS));
  return 0;
}

API int file_protection(void) {
  return in_directory(check_protection);
}

#endif

// From sys/vnode.h, which iOS does not have
#define TYPE_CHARACTER_DEVICE 4
#define TAG_DEVFS 18

/** The devices are a volume of their own. */
API int device_volume(void) {
  @autoreleasepool {
    struct statfs root, devices, device;
    EXPECT(0, statfs("/", &root));
    EXPECT(0, statfs("/dev", &devices));
    EXPECT(0, statfs("/dev/null", &device));
    CHECK(!strcmp(devices.f_fstypename, "devfs") && !strcmp(devices.f_mntonname, "/dev") && !strcmp(device.f_mntonname, "/dev"));
    CHECK(strcmp(root.f_fstypename, "devfs"));
    int count = getfsstat(NULL, 0, MNT_NOWAIT);
    CHECK(count >= 3);
    struct {
      uint32_t length;
      fsobj_type_t type;
      fsobj_tag_t tag;
    } object;
    struct attrlist list = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_OBJTYPE | ATTR_CMN_OBJTAG};
    EXPECT(0, getattrlist("/dev/null", &list, &object, sizeof(object), 0));
    CHECK(object.length == sizeof(object) && object.type == TYPE_CHARACTER_DEVICE && object.tag == TAG_DEVFS);
    NSURL *null = [NSURL fileURLWithPath:@"/dev/null"];
    IS(NSURLFileResourceTypeCharacterSpecial, value(null, NSURLFileResourceTypeKey));
    IS(@"/dev", [value(null, NSURLVolumeURLKey) path]);
    IS(@YES, value([NSURL fileURLWithPath:@"/dev"], NSURLIsVolumeKey));
    CHECK(value(null, NSURLVolumeUUIDStringKey) == nil && value(null, NSURLCreationDateKey) == nil);
    return 0;
  }
}
