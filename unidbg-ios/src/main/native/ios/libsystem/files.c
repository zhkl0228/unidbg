#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// The calls with a path that is relative to an open directory, made with those of iOS 7.1 for a whole path

typedef char path_buffer[2 * PATH_MAX];

static const char *resolve(int directory, const char *path, char *buffer) {
  if (directory == AT_FDCWD || path[0] == '/') {
    return path;
  }
  if (fcntl(directory, F_GETPATH, buffer) == -1) {
    return NULL;
  }
  strlcat(buffer, "/", sizeof(path_buffer));
  strlcat(buffer, path, sizeof(path_buffer));
  return buffer;
}

#define RESOLVE(directory, path) \
  path_buffer buffer; \
  const char *resolved = resolve(directory, path, buffer); \
  if (!resolved) { \
    return -1; \
  }

int openat(int directory, const char *path, int flags, ...) {
  RESOLVE(directory, path)
  va_list args;
  va_start(args, flags);
  int mode = flags & O_CREAT ? va_arg(args, int) : 0;
  va_end(args);
  return open(resolved, flags, mode);
}

int faccessat(int directory, const char *path, int mode, int flags) {
  RESOLVE(directory, path)
  return access(resolved, mode);
}

int fchmodat(int directory, const char *path, mode_t mode, int flags) {
  RESOLVE(directory, path)
  return flags & AT_SYMLINK_NOFOLLOW ? lchmod(resolved, mode) : chmod(resolved, mode);
}

int fchownat(int directory, const char *path, uid_t owner, gid_t group, int flags) {
  RESOLVE(directory, path)
  return flags & AT_SYMLINK_NOFOLLOW ? lchown(resolved, owner, group) : chown(resolved, owner, group);
}

int fstatat(int directory, const char *path, struct stat *status, int flags) {
  RESOLVE(directory, path)
  return flags & AT_SYMLINK_NOFOLLOW ? lstat(resolved, status) : stat(resolved, status);
}

int mkdirat(int directory, const char *path, mode_t mode) {
  RESOLVE(directory, path)
  return mkdir(resolved, mode);
}

ssize_t readlinkat(int directory, const char *path, char *target, size_t size) {
  RESOLVE(directory, path)
  return readlink(resolved, target, size);
}

int symlinkat(const char *target, int directory, const char *path) {
  RESOLVE(directory, path)
  return symlink(target, resolved);
}

int unlinkat(int directory, const char *path, int flags) {
  RESOLVE(directory, path)
  return flags & AT_REMOVEDIR ? rmdir(resolved) : unlink(resolved);
}

int linkat(int directory, const char *path, int new_directory, const char *new_path, int flags) {
  RESOLVE(directory, path)
  path_buffer new_buffer;
  const char *new_resolved = resolve(new_directory, new_path, new_buffer);
  return new_resolved ? link(resolved, new_resolved) : -1;
}

int renameat(int directory, const char *path, int new_directory, const char *new_path) {
  RESOLVE(directory, path)
  path_buffer new_buffer;
  const char *new_resolved = resolve(new_directory, new_path, new_buffer);
  return new_resolved ? rename(resolved, new_resolved) : -1;
}

// The times to set as attributes, those that stay as they are left out. utimes() has no nanoseconds
static struct attrlist to_attributes(const struct timespec *times, struct timespec *values) {
  static const struct timespec now[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
  static const attrgroup_t attributes[2] = {ATTR_CMN_ACCTIME, ATTR_CMN_MODTIME};
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT};
  if (!times) {
    times = now;
  }
  for (int i = 1; i >= 0; i--) { // that of the last access comes last
    if (times[i].tv_nsec == UTIME_OMIT) {
      continue;
    }
    if (times[i].tv_nsec == UTIME_NOW) {
      clock_gettime(CLOCK_REALTIME, values++);
    } else {
      *values++ = times[i];
    }
    list.commonattr |= attributes[i];
  }
  return list;
}

int utimensat(int directory, const char *path, const struct timespec times[2], int flags) {
  RESOLVE(directory, path)
  struct timespec values[2];
  struct attrlist list = to_attributes(times, values);
  return setattrlist(resolved, &list, values, sizeof(values), flags & AT_SYMLINK_NOFOLLOW ? FSOPT_NOFOLLOW : 0);
}

int futimens(int fd, const struct timespec times[2]) {
  struct timespec values[2];
  struct attrlist list = to_attributes(times, values);
  return fsetattrlist(fd, &list, values, sizeof(values), 0);
}

DIR *fdopendir(int fd) {
  path_buffer path;
  if (fcntl(fd, F_GETPATH, path) == -1) {
    return NULL;
  }
  DIR *directory = opendir(path);
  if (directory) {
    close(dirfd(directory));
    *(int *) directory = fd; // __dd_fd, the first field
    fcntl(fd, F_SETFD, FD_CLOEXEC);
  }
  return directory;
}

static int with_flags(int fd, int flags) {
  if (fd != -1) {
    if (flags & O_CLOEXEC) {
      fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
    fcntl(fd, F_SETFL, flags & (O_APPEND | O_ASYNC));
  }
  return fd;
}

int mkostemps(char *template, int suffix, int flags) {
  return with_flags(mkstemps(template, suffix), flags);
}

int mkostemp(char *template, int flags) {
  return mkostemps(template, 0, flags);
}

// The volume has HFSX, which cannot share the content of files

static int fail_to_clone(void) {
  errno = ENOTSUP;
  return -1;
}

int clonefile(const char *path, const char *copy, uint32_t flags) {
  return fail_to_clone();
}

int clonefileat(int directory, const char *path, int copy_directory, const char *copy, uint32_t flags) {
  return fail_to_clone();
}

int fclonefileat(int fd, int copy_directory, const char *copy, uint32_t flags) {
  return fail_to_clone();
}
