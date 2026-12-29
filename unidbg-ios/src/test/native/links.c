#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <removefile.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "io_test.h"

// The working directory, symbolic links, hard links and the attributes that a file has besides. Each returns 0, or the line
// that does not have the value. macOS gives the same ones.

#define FAILS(expected, call) CHECK((errno = 0, (call) == -1 && errno == (expected)))

static char base[MAXPATHLEN]; // where a function works, without links

static void put(const char *path, const char *content) {
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
  write(fd, content, strlen(content));
  close(fd);
}

static bool has(const char *path, const char *content) {
  char buffer[64];
  int fd = open(path, O_RDONLY);
  ssize_t length = read(fd, buffer, sizeof(buffer));
  close(fd);
  return length == (ssize_t) strlen(content) && !memcmp(buffer, content, length);
}

static bool leads(const char *path, const char *target) {
  char buffer[MAXPATHLEN];
  ssize_t length = readlink(path, buffer, sizeof(buffer));
  return length == (ssize_t) strlen(target) && !memcmp(buffer, target, length);
}

// Whether it is this path in the directory of the function.
static bool is_path(const char *path, const char *name) {
  size_t length = strlen(base);
  return !strncmp(path, base, length) && !strcmp(path + length, name);
}

static bool in(const char *name) {
  char buffer[MAXPATHLEN];
  return getcwd(buffer, sizeof(buffer)) == buffer && is_path(buffer, name);
}

static bool is_open_as(int fd, const char *name) {
  char buffer[MAXPATHLEN];
  return fcntl(fd, F_GETPATH, buffer) == 0 && is_path(buffer, name);
}

// Does not leave the file open, as Windows does not rename a directory that has an open one
static bool opens(const char *path, const char *name) {
  int fd = open(path, O_RDONLY);
  bool same = is_open_as(fd, name);
  close(fd);
  return same;
}

static int mode_of(const char *path) {
  struct stat st;
  return stat(path, &st) ? -1 : st.st_mode;
}

static int link_mode_of(const char *path) {
  struct stat st;
  return lstat(path, &st) ? -1 : st.st_mode;
}

static int links_of(const char *path) {
  struct stat st;
  return lstat(path, &st) ? -1 : st.st_nlink;
}

static ino_t number_of(const char *path) {
  struct stat st;
  return lstat(path, &st) ? 0 : st.st_ino;
}

// A new directory with some files, which becomes the working one.
static void enter(const char *name) {
  char path[64];
  umask(022);
  mkdir("/tmp/links", 0755);
  snprintf(path, sizeof(path), "/tmp/links/%s", name);
  removefile(path, NULL, REMOVEFILE_RECURSIVE);
  mkdir(path, 0755);
  chdir(path);
  getcwd(base, sizeof(base));
  put("file", "content");
  mkdir("dir", 0755);
  mkdir("dir/sub", 0755);
  put("dir/sub/inner", "inner");
}

static void make_links() {
  char path[MAXPATHLEN];
  snprintf(path, sizeof(path), "%s/file", base);
  symlink("file", "relative");
  symlink(path, "absolute");
  symlink("dir/sub", "directory");
  symlink("nowhere", "dangling");
}

API int working_directory() {
  enter("cwd");
  CHECK(in(""));
  CHECK(!chdir("dir/sub/") && in("/dir/sub") && has("inner", "inner") && has("./../sub//inner", "inner"));
  CHECK(!chdir("../..") && in(""));
  char buffer[MAXPATHLEN];
  CHECK(!chdir("/") && getcwd(buffer, sizeof(buffer)) && !strcmp(buffer, "/"));
  CHECK(!chdir(base));
  FAILS(ENOENT, chdir("missing"));
  FAILS(ENOENT, chdir(""));
  FAILS(ENOTDIR, chdir("file"));
  FAILS(EFAULT, chdir(NULL));
  int dir = open("dir", O_RDONLY), file = open("file", O_RDONLY);
  CHECK(!fchdir(dir) && in("/dir") && has("sub/inner", "inner"));
  FAILS(EBADF, fchdir(1000));
  FAILS(ENOTDIR, fchdir(file));
  CHECK(in("/dir"));
  CHECK(!getcwd(buffer, 4) && errno == ERANGE);
  char *path = getcwd(NULL, 0);
  CHECK(path && is_path(path, "/dir"));
  free(path);
  CHECK(!mkdir("made", 0700));
  put("made/new", "new");
  CHECK(mode_of("../dir/made") == (S_IFDIR | 0700));
  CHECK(!rename("made/new", "../moved") && has("../moved", "new") && !rmdir("made"));
  CHECK(opens("../dir/./sub/../sub/inner", "/dir/sub/inner"));
  CHECK(opens("..", ""));
  CHECK(realpath("sub/../../moved", buffer) && is_path(buffer, "/moved"));
  // the directory gets another name, and then none
  CHECK(!rename("../dir", "../other") && in("/other"));
  mkdir("gone", 0755);
  CHECK(!chdir("gone") && !rmdir("../gone"));
  CHECK(!getcwd(buffer, sizeof(buffer)) && errno == ENOENT);
  return chdir("/");
}

API int symbolic_links() {
  enter("symbolic");
  make_links();
  FAILS(EEXIST, symlink("x", "relative"));
  FAILS(EEXIST, symlink("x", "file"));
  FAILS(EEXIST, symlink("x", "dir"));
  FAILS(EEXIST, symlink("x", "dangling"));
  FAILS(ENOTDIR, symlink("x", "file/link"));
  FAILS(ENOENT, symlink("x", "slash/"));
  FAILS(ENOENT, symlink("x", ""));
  FAILS(EFAULT, symlink(NULL, "null"));
  char buffer[MAXPATHLEN] = "########";
  CHECK(leads("relative", "file") && leads("dangling", "nowhere"));
  CHECK(readlink("dangling", buffer, 3) == 3 && !memcmp(buffer, "now#", 4));
  CHECK(readlink("dangling", buffer, 0) == 0);
  FAILS(EINVAL, readlink("file", buffer, 8));
  FAILS(EINVAL, readlink("dir", buffer, 8));
  FAILS(ENOENT, readlink("missing", buffer, 8));
  struct stat st;
  CHECK(!lstat("dangling", &st) && st.st_mode == (S_IFLNK | 0755) && st.st_size == 7 && st.st_nlink == 1);
  FAILS(ENOENT, stat("dangling", &st));

  CHECK(has("relative", "content") && has("absolute", "content") && has("directory/inner", "inner"));
  FAILS(ENOENT, open("dangling", O_RDONLY));
  // the parent of what the link leads to, not of the link
  CHECK(has("directory/../sub/inner", "inner") && has("directory/../../file", "content"));
  FAILS(ENOENT, open("directory/../file", O_RDONLY));
  CHECK(realpath("directory/inner", buffer) && is_path(buffer, "/dir/sub/inner"));
  CHECK(opens("absolute", "/file") && opens("directory/inner", "/dir/sub/inner"));
  CHECK(!chdir("directory") && in("/dir/sub") && !chdir("../..") && in(""));
  CHECK(mode_of("directory") == (S_IFDIR | 0755) && link_mode_of("directory") == (S_IFLNK | 0755) && link_mode_of("directory/") == (S_IFDIR | 0755));
  FAILS(ENOTDIR, lstat("relative/", &st));
  FAILS(ENOTDIR, lstat("file/", &st));
  put("dangling", "made");
  CHECK(has("nowhere", "made") && leads("dangling", "nowhere"));

  symlink("second", "first");
  symlink("first", "second");
  FAILS(ELOOP, open("first", O_RDONLY));
  FAILS(ELOOP, open("first/x", O_RDONLY));
  FAILS(ELOOP, open("first", O_RDWR | O_CREAT, 0644));
  FAILS(ELOOP, chdir("first"));
  FAILS(ELOOP, access("first", F_OK));
  FAILS(ELOOP, stat("first", &st));
  CHECK(!lstat("first", &st));

  int types = 0;
  DIR *dir = opendir(".");
  for (struct dirent *entry; (entry = readdir(dir));) {
    types += !strcmp(entry->d_name, "relative") && entry->d_type == DT_LNK && entry->d_ino == number_of("relative");
    types += !strcmp(entry->d_name, "file") && entry->d_type == DT_REG;
  }
  closedir(dir);
  CHECK(types == 2);
  return 0;
}

API int open_links() {
  enter("open");
  make_links();
  FAILS(ELOOP, open("relative", O_RDONLY | O_NOFOLLOW));
  FAILS(ELOOP, open("directory", O_RDONLY | O_NOFOLLOW));
  FAILS(ELOOP, open("dangling", O_RDWR | O_CREAT | O_NOFOLLOW, 0644));
  FAILS(ENOTDIR, open("directory", O_RDONLY | O_NOFOLLOW | O_DIRECTORY));
  FAILS(ENOTDIR, open("relative", O_RDONLY | O_DIRECTORY));
  FAILS(EEXIST, open("dangling", O_RDWR | O_CREAT | O_EXCL, 0644));
  FAILS(EISDIR, open("directory", O_RDWR));
  FAILS(ENOENT, open("missing/", O_RDWR | O_CREAT, 0644));
  FAILS(ENOTDIR, open("file/", O_RDWR | O_CREAT, 0644));
  CHECK(open("dir/", O_RDONLY | O_CREAT, 0644) != -1);
  CHECK(open("file", O_RDONLY | O_NOFOLLOW) != -1 && open("directory/inner", O_RDONLY | O_NOFOLLOW) != -1);

  int link = open("relative", O_RDONLY | O_SYMLINK);
  struct stat st;
  char buffer[8];
  CHECK(!fstat(link, &st) && st.st_mode == (S_IFLNK | 0755) && st.st_size == 4 && st.st_ino == number_of("relative"));
  CHECK(is_open_as(link, "/relative"));
  FAILS(EPERM, read(link, buffer, 1));
  FAILS(ENOTDIR, fchdir(link));
  CHECK(lseek(link, 0, SEEK_END) == 4);
  CHECK(!fchmod(link, 0700) && link_mode_of("relative") == (S_IFLNK | 0700) && mode_of("relative") == (S_IFREG | 0644));
  CHECK(open("dangling", O_RDONLY | O_SYMLINK) != -1);
  CHECK(!fstat(open("file", O_RDONLY | O_SYMLINK), &st) && st.st_mode == (S_IFREG | 0644));
  return 0;
}

// The calls for a name do not follow the link that it is.
API int rename_links() {
  enter("names");
  make_links();
  FAILS(EEXIST, mkdir("relative", 0755));
  FAILS(EEXIST, mkdir("dangling", 0755));
  FAILS(ENOTDIR, rmdir("directory"));
  FAILS(ENOTEMPTY, rmdir("directory/"));
  CHECK(!unlink("directory") && has("dir/sub/inner", "inner"));
  CHECK(!rename("relative", "renamed") && leads("renamed", "file"));
  CHECK(!rename("renamed", "absolute") && leads("absolute", "file"));
  put("other", "other");
  CHECK(!rename("other", "absolute") && has("absolute", "other") && has("file", "content"));
  char buffer[8];
  FAILS(EINVAL, readlink("absolute", buffer, sizeof(buffer)));
  FAILS(EISDIR, rename("dangling", "dir"));
  FAILS(ENOTDIR, rename("dir", "dangling"));
  symlink("dir", "link");
  CHECK(!rename("link/sub", "link/sub2") && has("dir/sub2/inner", "inner"));
  FAILS(EPERM, unlink("dir/sub2"));
  FAILS(ENOTEMPTY, rmdir("link/sub2"));
  CHECK(!unlink("link/sub2/inner") && !rmdir("link/sub2"));
  FAILS(ENOENT, access("dir/sub2", F_OK));
  return 0;
}

API int link_status() {
  enter("status");
  make_links();
  uid_t uid = getuid();
  gid_t gid = getgid();
  CHECK(!lchown("relative", uid, gid) && !lchown("dangling", uid, gid));
  FAILS(ENOENT, chown("dangling", uid, gid));
  FAILS(ENOENT, lchown("missing", uid, gid));
  CHECK(!lchmod("relative", 0711) && link_mode_of("relative") == (S_IFLNK | 0711) && mode_of("relative") == (S_IFREG | 0644));
  CHECK(!chmod("relative", 0600) && link_mode_of("relative") == (S_IFLNK | 0711) && mode_of("file") == (S_IFREG | 0600));
  FAILS(ENOENT, chmod("dangling", 0600));
  struct stat st;
  CHECK(!lchflags("relative", UF_HIDDEN) && !lstat("relative", &st) && st.st_flags == UF_HIDDEN && !stat("relative", &st) && st.st_flags == 0);
  struct timeval times[2] = {{1000000000, 5}, {1100000000, 7}};
  CHECK(!lutimes("relative", times) && !lstat("relative", &st) && st.st_mtimespec.tv_sec == 1100000000 && st.st_mtimespec.tv_nsec == 7000 && st.st_atimespec.tv_sec == 1000000000);
  CHECK(!stat("relative", &st) && st.st_mtimespec.tv_sec != 1100000000);
  CHECK(!utimes("relative", times) && !lstat("file", &st) && st.st_mtimespec.tv_sec == 1100000000);
  FAILS(ENOENT, utimes("dangling", times));

  char buffer[8];
  CHECK(!setxattr("relative", "unidbg", "target", 6, 0, 0) && !setxattr("relative", "unidbg", "link", 4, 0, XATTR_NOFOLLOW));
  CHECK(getxattr("file", "unidbg", buffer, sizeof(buffer), 0, 0) == 6 && !memcmp(buffer, "target", 6));
  CHECK(getxattr("relative", "unidbg", buffer, sizeof(buffer), 0, XATTR_NOFOLLOW) == 4 && !memcmp(buffer, "link", 4));
  CHECK(listxattr("relative", buffer, sizeof(buffer), XATTR_NOFOLLOW) == 7 && !strcmp(buffer, "unidbg"));
  CHECK(!removexattr("relative", "unidbg", XATTR_NOFOLLOW));
  FAILS(ENOATTR, getxattr("relative", "unidbg", buffer, sizeof(buffer), 0, XATTR_NOFOLLOW));
  CHECK(getxattr("relative", "unidbg", buffer, sizeof(buffer), 0, 0) == 6);
  FAILS(ENOENT, getxattr("dangling", "unidbg", buffer, sizeof(buffer), 0, 0));
  return 0;
}

API int hard_links() {
  enter("hard");
  make_links();
  CHECK(!link("file", "second") && number_of("file") == number_of("second") && links_of("file") == 2 && links_of("second") == 2);
  put("second", "changed");
  CHECK(has("file", "changed") && !chmod("second", 0600) && mode_of("file") == (S_IFREG | 0600));
  char buffer[8];
  CHECK(!setxattr("second", "unidbg", "value", 5, 0, 0) && getxattr("file", "unidbg", buffer, sizeof(buffer), 0, 0) == 5);
  FAILS(EEXIST, link("file", "second"));
  FAILS(ENOENT, link("missing", "third"));
  FAILS(EPERM, link("dir", "third"));
  FAILS(ENOENT, link("", "third"));
  FAILS(ENOENT, link("file", ""));
  FAILS(ENOENT, link("dangling", "third"));
  // two names of one file: it does nothing
  CHECK(!rename("file", "second") && has("file", "changed") && links_of("second") == 2);
  int fd = open("file", O_RDONLY);
  struct stat st;
  CHECK(!link("second", "dir/third") && !fstat(fd, &st) && st.st_nlink == 3);
  CHECK(!unlink("file") && !fstat(fd, &st) && st.st_nlink == 2 && has("dir/third", "changed"));
  CHECK(!unlink("second"));
  CHECK(!unlink("dir/third") && !fstat(fd, &st) && st.st_nlink == 0 && st.st_mode == (S_IFREG | 0600));

  // one of the names gets another file
  put("first", "first");
  link("first", "again");
  put("other", "other");
  CHECK(!rename("other", "first") && has("first", "other") && has("again", "first"));
  CHECK(links_of("first") == 1 && links_of("again") == 1 && number_of("first") != number_of("again"));
  // link has the file that the link leads to, unlike that of Linux
  put("file", "content");
  CHECK(!link("relative", "followed") && links_of("file") == 2 && has("followed", "content"));
  return 0;
}

// The calls with the descriptor of a directory.
API int directory_calls() {
  enter("at");
  make_links();
  int dir = open("dir", O_RDONLY), file = open("file", O_RDONLY);
  char buffer[32];
  struct stat st;
  CHECK(openat(dir, "sub/inner", O_RDONLY) != -1 && openat(dir, "..", O_RDONLY) != -1 && openat(AT_FDCWD, "file", O_RDONLY) != -1);
  FAILS(EBADF, openat(1000, "file", O_RDONLY));
  FAILS(ENOTDIR, openat(file, "file", O_RDONLY));
  FAILS(ENOENT, openat(dir, "", O_RDONLY));
  FAILS(EFAULT, openat(dir, NULL, O_RDONLY));
  CHECK(openat(1000, "/tmp/links/at/file", O_RDONLY) != -1);

  CHECK(!symlinkat("sub/inner", dir, "link") && leads("dir/link", "sub/inner") && has("dir/link", "inner"));
  FAILS(EBADF, symlinkat("x", 1000, "link2"));
  CHECK(readlinkat(dir, "link", buffer, sizeof(buffer)) == 9 && !memcmp(buffer, "sub/inner", 9));
  FAILS(EINVAL, readlinkat(dir, "sub", buffer, sizeof(buffer)));
  CHECK(!fstatat(dir, "link", &st, 0) && st.st_mode == (S_IFREG | 0644) && !fstatat(dir, "link", &st, AT_SYMLINK_NOFOLLOW) && st.st_mode == (S_IFLNK | 0755));
  FAILS(EINVAL, fstatat(dir, "link", &st, 0x10000));
  symlinkat("missing", dir, "dangling");
  FAILS(ENOENT, faccessat(dir, "dangling", F_OK, 0));
  CHECK(!faccessat(dir, "dangling", F_OK, AT_SYMLINK_NOFOLLOW) && !faccessat(dir, "link", R_OK, AT_EACCESS));
  FAILS(EINVAL, faccessat(dir, "link", R_OK, 0x10000));
  CHECK(!fchmodat(dir, "link", 0640, 0) && mode_of("dir/sub/inner") == (S_IFREG | 0640) && !fchmodat(dir, "link", 0711, AT_SYMLINK_NOFOLLOW) && link_mode_of("dir/link") == (S_IFLNK | 0711));
  FAILS(EINVAL, fchmodat(dir, "link", 0640, 0x10000));
  CHECK(!fchownat(dir, "dangling", getuid(), getgid(), AT_SYMLINK_NOFOLLOW));
  FAILS(ENOENT, fchownat(dir, "dangling", getuid(), getgid(), 0));

  CHECK(!linkat(dir, "sub/inner", AT_FDCWD, "hard", 0) && links_of("hard") == 2 && has("hard", "inner"));
  // without the flag it is the link that gets another name
  CHECK(!linkat(dir, "link", dir, "link2", 0) && leads("dir/link2", "sub/inner"));
  CHECK(!linkat(dir, "link", dir, "inner2", AT_SYMLINK_FOLLOW) && links_of("dir/inner2") == 3 && has("dir/inner2", "inner"));
  FAILS(EINVAL, linkat(dir, "link", dir, "link3", 0x10000));
  FAILS(EBADF, linkat(1000, "link", dir, "link3", 0));
  FAILS(EBADF, linkat(dir, "link", 1000, "link3", 0));

  CHECK(!mkdirat(dir, "made", 0711) && mode_of("dir/made") == (S_IFDIR | 0711));
  FAILS(EEXIST, mkdirat(dir, "made", 0711));
  FAILS(EPERM, unlinkat(dir, "made", 0));
  FAILS(ENOTDIR, unlinkat(dir, "inner2", AT_REMOVEDIR));
  FAILS(EINVAL, unlinkat(dir, "inner2", 0x10000));
  CHECK(!unlinkat(dir, "made", AT_REMOVEDIR) && !unlinkat(dir, "inner2", 0));
  CHECK(!renameat(dir, "link", AT_FDCWD, "moved") && leads("moved", "sub/inner"));
  FAILS(EBADF, renameat(dir, "link2", 1000, "moved"));
  struct timespec times[2] = {{1000000000, 5000}, {1100000000, 7000}};
  CHECK(!utimensat(dir, "sub/inner", times, 0) && !stat("dir/sub/inner", &st) && st.st_mtimespec.tv_sec == 1100000000 && st.st_mtimespec.tv_nsec == 7000);
  CHECK(!utimensat(dir, "dangling", times, AT_SYMLINK_NOFOLLOW) && !lstat("dir/dangling", &st) && st.st_atimespec.tv_sec == 1000000000);
  CHECK(!utimensat(dir, "sub/inner", times, 0x10000));
  return 0;
}

static int attributes_of(const char *path, attrgroup_t common, attrgroup_t directory, attrgroup_t file, void *buffer, size_t size, unsigned options) {
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = common, .dirattr = directory, .fileattr = file};
  return getattrlist(path, &list, buffer, size, options);
}

API int get_attributes() {
  enter("attributes");
  make_links();
  chmod("file", 0640);
  struct stat st;
  stat("file", &st);
  struct __attribute__((packed, aligned(4))) {
    uint32_t length;
    attribute_set_t returned;
    attrreference_t name;
    fsobj_type_t type;
    struct timespec modified;
    uint32_t mode;
    uint64_t number;
    uint32_t links;
    off_t size;
    char names[64];
  } all;
  memset(&all, 0xee, sizeof(all));
  CHECK(!attributes_of("relative", ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_ACCESSMASK | ATTR_CMN_FILEID, ATTR_DIR_ENTRYCOUNT, ATTR_FILE_LINKCOUNT | ATTR_FILE_DATALENGTH, &all, sizeof(all), 0));
  CHECK(all.length == offsetof(typeof(all), names) + 8);
  CHECK(all.returned.commonattr == (ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_ACCESSMASK | ATTR_CMN_FILEID));
  CHECK(all.returned.dirattr == 0 && all.returned.fileattr == (ATTR_FILE_LINKCOUNT | ATTR_FILE_DATALENGTH) && all.returned.volattr == 0);
  CHECK(all.name.attr_length == 5 && !strcmp((char *) &all.name + all.name.attr_dataoffset, "file"));
  CHECK(all.type == 1 && all.mode == (S_IFREG | 0640) && all.number == st.st_ino && all.links == 1 && all.size == 7); // VREG
  CHECK(all.modified.tv_sec == st.st_mtimespec.tv_sec && all.modified.tv_nsec == st.st_mtimespec.tv_nsec);

  uint32_t values[4] = {0, 0, 0x88888888, 0x88888888};
  CHECK(!attributes_of("relative", ATTR_CMN_OBJTYPE, 0, 0, values, sizeof(values), FSOPT_NOFOLLOW) && values[0] == 8 && values[1] == 5); // VLNK
  CHECK(!attributes_of("dir", ATTR_CMN_OBJTYPE, ATTR_DIR_ENTRYCOUNT, ATTR_FILE_LINKCOUNT, values, sizeof(values), 0) && values[0] == 12 && values[1] == 2 && values[2] == 1); // VDIR
  // the length is that of all of it, also when the buffer is too short
  values[1] = values[2] = 0x88888888;
  CHECK(!attributes_of("dir", ATTR_CMN_OBJTYPE, ATTR_DIR_ENTRYCOUNT, 0, values, 8, 0) && values[0] == 12 && values[1] == 2 && values[2] == 0x88888888);
  FAILS(ERANGE, attributes_of("dir", ATTR_CMN_OBJTYPE, 0, 0, values, 2, 0));
  FAILS(ENOENT, attributes_of("dangling", ATTR_CMN_OBJTYPE, 0, 0, values, sizeof(values), 0));
  FAILS(EINVAL, attributes_of("file", 0x100000, 0, 0, values, sizeof(values), 0));

  struct { uint32_t length; attrreference_t path; char text[MAXPATHLEN]; } full;
  CHECK(!attributes_of("directory", ATTR_CMN_FULLPATH, 0, 0, &full, sizeof(full), 0) && is_path((char *) &full.path + full.path.attr_dataoffset, "/dir/sub"));
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_OBJTYPE};
  CHECK(!fgetattrlist(open("dir", O_RDONLY), &list, values, sizeof(values), 0) && values[1] == 2);
  CHECK(!getattrlistat(open("dir", O_RDONLY), "sub/inner", &list, values, sizeof(values), 0) && values[1] == 1);
  return 0;
}

static int set_attributes_of(const char *path, attrgroup_t common, void *buffer, size_t size, unsigned options) {
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = common};
  return setattrlist(path, &list, buffer, size, options);
}

API int set_attributes() {
  enter("set");
  make_links();
  struct __attribute__((packed, aligned(4))) {
    struct timespec created, modified, accessed;
    uint32_t mode, flags;
  } all = {{900000000, 0}, {1100000000, 7000}, {1000000000, 5000}, 0600, UF_HIDDEN};
  CHECK(!set_attributes_of("relative", ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME | ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS, &all, sizeof(all), 0));
  struct stat st;
  CHECK(!stat("file", &st) && st.st_mode == (S_IFREG | 0600) && st.st_flags == UF_HIDDEN);
  CHECK(st.st_birthtimespec.tv_sec == 900000000 && st.st_mtimespec.tv_sec == 1100000000 && st.st_mtimespec.tv_nsec == 7000 && st.st_atimespec.tv_sec == 1000000000);
  uint32_t mode = 0711;
  CHECK(!set_attributes_of("relative", ATTR_CMN_ACCESSMASK, &mode, sizeof(mode), FSOPT_NOFOLLOW) && link_mode_of("relative") == (S_IFLNK | 0711) && mode_of("relative") == (S_IFREG | 0600));
  FAILS(EINVAL, set_attributes_of("file", ATTR_CMN_ACCESSMASK, &mode, 2, 0));
  FAILS(EINVAL, set_attributes_of("file", ATTR_CMN_OBJTYPE, &mode, sizeof(mode), 0));
  FAILS(ENOENT, set_attributes_of("dangling", ATTR_CMN_ACCESSMASK, &mode, sizeof(mode), 0));
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_ACCESSMASK};
  CHECK(!fsetattrlist(open("file", O_RDONLY), &list, &mode, sizeof(mode), 0) && mode_of("file") == (S_IFREG | 0711));
  mode = 0755;
  CHECK(!setattrlistat(open("dir", O_RDONLY), "sub/inner", &list, &mode, sizeof(mode), 0) && mode_of("dir/sub/inner") == (S_IFREG | 0755));
  return 0;
}

// syscall has the number as an argument.
API int indirect_calls() {
  enter("indirect");
  make_links();
  CHECK(syscall(SYS_getpid) == getpid());
  int fd = syscall(SYS_open, "file", O_RDWR | O_CREAT, 0644);
  char buffer[16];
  CHECK(fd != -1 && syscall(SYS_read, fd, buffer, sizeof(buffer)) == 7 && !memcmp(buffer, "content", 7));
  CHECK(syscall(SYS_lseek, fd, 0L, SEEK_SET) == 0 && syscall(SYS_write, fd, "C", 1L) == 1 && has("file", "Content"));
  FAILS(ENOENT, syscall(SYS_open, "missing", O_RDONLY));
  FAILS(EBADF, syscall(SYS_close, 1000));
  CHECK(syscall(SYS_mkdirat, open("dir", O_RDONLY), "made", 0700) == 0 && mode_of("dir/made") == (S_IFDIR | 0700));
  CHECK(syscall(SYS_linkat, AT_FDCWD, "file", AT_FDCWD, "hard", 0) == 0 && links_of("file") == 2);
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_OBJTYPE};
  uint32_t values[2];
  CHECK(syscall(SYS_getattrlistat, AT_FDCWD, "relative", &list, values, sizeof(values), (unsigned long) FSOPT_NOFOLLOW) == 0 && values[1] == 5);
  CHECK(syscall(SYS_close, fd) == 0);
  return 0;
}

// The kernel gives the number of an error with the carry flag, from which the C library makes errno and -1.
static long direct(long number, long a, long b, long c, bool *failed) {
  register long x0 __asm("x0") = a, x1 __asm("x1") = b, x2 __asm("x2") = c, x16 __asm("x16") = number;
  long carry;
  __asm volatile("svc #0x80\n\tcset %1, cs" : "+r"(x0), "=r"(carry), "+r"(x1) : "r"(x2), "r"(x16) : "cc", "memory");
  *failed = carry;
  return x0;
}

API int direct_calls() {
  enter("direct");
  make_links();
  bool failed;
  CHECK(direct(SYS_getpid, 0, 0, 0, &failed) == getpid() && !failed);
  CHECK(direct(SYS_open, (long) "missing", O_RDONLY, 0, &failed) == ENOENT && failed);
  CHECK(direct(SYS_open, (long) "relative", O_RDONLY | O_NOFOLLOW, 0, &failed) == ELOOP && failed);
  CHECK(direct(SYS_close, 1000, 0, 0, &failed) == EBADF && failed);
  CHECK(direct(SYS_unlink, (long) "dir", 0, 0, &failed) == EPERM && failed);
  CHECK(direct(SYS_rmdir, (long) "dir", 0, 0, &failed) == ENOTEMPTY && failed);
  CHECK(direct(SYS_mkdir, (long) "dir", 0755, 0, &failed) == EEXIST && failed);
  CHECK(direct(SYS_access, (long) "missing", F_OK, 0, &failed) == ENOENT && failed);
  CHECK(direct(SYS_rename, (long) "missing", (long) "x", 0, &failed) == ENOENT && failed);
  CHECK(direct(SYS_chdir, (long) "file", 0, 0, &failed) == ENOTDIR && failed);
  CHECK(direct(SYS_link, (long) "missing", (long) "x", 0, &failed) == ENOENT && failed);
  CHECK(direct(SYS_symlink, (long) "x", (long) "file", 0, &failed) == EEXIST && failed);
  long fd = direct(SYS_open, (long) "file", O_RDONLY, 0, &failed);
  CHECK(fd > 0 && !failed);
  char buffer[8];
  CHECK(direct(SYS_read, fd, (long) buffer, sizeof(buffer), &failed) == 7 && !failed);
  CHECK(direct(SYS_close, fd, 0, 0, &failed) == 0 && !failed);
  return 0;
}
