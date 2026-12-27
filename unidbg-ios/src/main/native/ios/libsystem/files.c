#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <removefile.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/fsgetpath.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/stdio.h>
#include <sys/uio.h>
#include <time.h>
#include <sysdir.h>
#include <unistd.h>
#include "kernel.h"

// The calls with a path that is relative to an open directory

int openat(int directory, const char *path, int flags, ...) {
  va_list args;
  va_start(args, flags);
  int mode = flags & O_CREAT ? va_arg(args, int) : 0;
  va_end(args);
  return (int) set_error(call_kernel(OPENAT, directory, (uint64_t) path, flags, mode));
}

int faccessat(int directory, const char *path, int mode, int flags) {
  return (int) set_error(call_kernel(FACCESSAT, directory, (uint64_t) path, mode, flags));
}

int fchmodat(int directory, const char *path, mode_t mode, int flags) {
  return (int) set_error(call_kernel(FCHMODAT, directory, (uint64_t) path, mode, flags));
}

int fchownat(int directory, const char *path, uid_t owner, gid_t group, int flags) {
  return (int) set_error(call_kernel6(FCHOWNAT, directory, (uint64_t) path, owner, group, flags, 0));
}

int fstatat(int directory, const char *path, struct stat *status, int flags) {
  return (int) set_error(call_kernel(FSTATAT64, directory, (uint64_t) path, (uint64_t) status, flags));
}

int mkdirat(int directory, const char *path, mode_t mode) {
  return (int) set_error(call_kernel(MKDIRAT, directory, (uint64_t) path, mode, 0));
}

ssize_t readlinkat(int directory, const char *path, char *target, size_t size) {
  return set_error(call_kernel(READLINKAT, directory, (uint64_t) path, (uint64_t) target, size));
}

int symlinkat(const char *target, int directory, const char *path) {
  return (int) set_error(call_kernel(SYMLINKAT, (uint64_t) target, directory, (uint64_t) path, 0));
}

int unlinkat(int directory, const char *path, int flags) {
  return (int) set_error(call_kernel(UNLINKAT, directory, (uint64_t) path, flags, 0));
}

int linkat(int directory, const char *path, int new_directory, const char *new_path, int flags) {
  return (int) set_error(call_kernel6(LINKAT, directory, (uint64_t) path, new_directory, (uint64_t) new_path, flags, 0));
}

int renameat(int directory, const char *path, int new_directory, const char *new_path) {
  return (int) set_error(call_kernel(RENAMEAT, directory, (uint64_t) path, new_directory, (uint64_t) new_path));
}

int getattrlistat(int directory, const char *path, void *list, void *values, size_t size, unsigned long options) {
  return (int) set_error(call_kernel6(GETATTRLISTAT, directory, (uint64_t) path, (uint64_t) list, (uint64_t) values, size, options));
}

int setattrlistat(int directory, const char *path, void *list, void *values, size_t size, uint32_t options) {
  return (int) set_error(call_kernel6(SETATTRLISTAT, directory, (uint64_t) path, (uint64_t) list, (uint64_t) values, size, options));
}

int getattrlistbulk(int directory, void *list, void *entries, size_t size, uint64_t options) {
  return (int) set_error(call_kernel6(GETATTRLISTBULK, directory, (uint64_t) list, (uint64_t) entries, size, options, 0));
}

ssize_t fsgetpath(char *path, size_t size, fsid_t *file_system, uint64_t number) {
  return set_error(call_kernel(FSGETPATH, (uint64_t) path, size, (uint64_t) file_system, number));
}

// Those that take more than one call for a whole path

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

int mkfifoat(int directory, const char *path, mode_t mode) {
  RESOLVE(directory, path)
  return mkfifo(resolved, mode);
}

int mknodat(int directory, const char *path, mode_t mode, dev_t device) {
  RESOLVE(directory, path)
  return S_ISFIFO(mode) ? mkfifo(resolved, mode & ~S_IFMT) : mknod(resolved, mode, device);
}

int mkpathat_np(int directory, const char *path, mode_t mode) {
  path_buffer buffer;
  const char *resolved = resolve(directory, path, buffer);
  return resolved ? mkpath_np(resolved, mode) : errno;
}

int removefileat(int directory, const char *path, removefile_state_t state, removefile_flags_t flags) {
  RESOLVE(directory, path)
  return removefile(resolved, state, flags);
}

ssize_t freadlink(int fd, char *target, size_t size) {
  path_buffer path;
  return fcntl(fd, F_GETPATH, path) == -1 ? -1 : readlink(path, target, size);
}

// Renames with a condition: that there is nothing by the new name yet, or both names change places

int renamex_np(const char *path, const char *new_path, unsigned int flags) {
  if (flags == 0) {
    return rename(path, new_path);
  }
  struct stat status, new_status;
  if (flags != RENAME_EXCL && flags != RENAME_SWAP) {
    errno = EINVAL;
    return -1;
  }
  if (lstat(path, &status) == -1) {
    return -1;
  }
  bool exists = lstat(new_path, &new_status) == 0;
  if (exists && status.st_dev == new_status.st_dev && status.st_ino == new_status.st_ino) {
    return 0;
  }
  if (flags == RENAME_EXCL) {
    if (exists) {
      errno = EEXIST;
      return -1;
    }
    return rename(path, new_path);
  }
  if (!exists) {
    return -1;
  }
  path_buffer other;
  snprintf(other, sizeof(other), "%s.%08x", path, arc4random());
  if (rename(path, other) == -1) {
    return -1;
  }
  if (rename(new_path, path) == -1) {
    int error = errno;
    rename(other, path);
    errno = error;
    return -1;
  }
  return rename(other, new_path);
}

int renameatx_np(int directory, const char *path, int new_directory, const char *new_path, unsigned int flags) {
  RESOLVE(directory, path)
  path_buffer new_buffer;
  const char *new_resolved = resolve(new_directory, new_path, new_buffer);
  return new_resolved ? renamex_np(resolved, new_resolved, flags) : -1;
}

// Several parts of a file at an offset

typedef ssize_t (*transfer_function)(int, void *, size_t, off_t);

static ssize_t transfer(int fd, const struct iovec *parts, int count, off_t offset, transfer_function function) {
  if (count <= 0 || count > IOV_MAX) {
    errno = EINVAL;
    return -1;
  }
  ssize_t total = 0;
  for (int i = 0; i < count; i++) {
    ssize_t length = function(fd, parts[i].iov_base, parts[i].iov_len, offset + total);
    if (length == -1) {
      return total ? total : -1;
    }
    total += length;
    if ((size_t) length < parts[i].iov_len) {
      break;
    }
  }
  return total;
}

ssize_t preadv(int fd, const struct iovec *parts, int count, off_t offset) {
  return transfer(fd, parts, count, offset, pread);
}

ssize_t pwritev(int fd, const struct iovec *parts, int count, off_t offset) {
  return transfer(fd, parts, count, offset, (transfer_function) pwrite);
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
  struct timespec values[2];
  struct attrlist list = to_attributes(times, values);
  return setattrlistat(directory, path, &list, values, sizeof(values), flags & AT_SYMLINK_NOFOLLOW ? FSOPT_NOFOLLOW : 0); // other flags do not matter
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
  if (flags & ~(O_APPEND | O_ASYNC | O_CLOEXEC)) {
    errno = EINVAL;
    return -1;
  }
  return with_flags(mkstemps(template, suffix), flags);
}

int mkostemp(char *template, int flags) {
  return mkostemps(template, 0, flags);
}

// The name that the template gets is of the same length as before, and at the end of the whole path

static void copy_name(char *template, const char *resolved) {
  strcpy(template, resolved + strlen(resolved) - strlen(template));
}

#define RESOLVE_COPY(directory, path) \
  path_buffer buffer; \
  const char *found = resolve(directory, path, buffer); \
  if (found && found != buffer) { \
    strlcpy(buffer, path, sizeof(buffer)); \
  }

int mkostempsat_np(int directory, char *template, int suffix, int flags) {
  RESOLVE_COPY(directory, template)
  int fd = found ? mkostemps(buffer, suffix, flags) : -1;
  if (fd != -1) {
    copy_name(template, buffer);
  }
  return fd;
}

int mkstempsat_np(int directory, char *template, int suffix) {
  return mkostempsat_np(directory, template, suffix, 0);
}

char *mkdtempat_np(int directory, char *template) {
  RESOLVE_COPY(directory, template)
  if (!found || !mkdtemp(buffer)) {
    return NULL;
  }
  copy_name(template, buffer);
  return template;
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

// The folders for a purpose: iOS 7.1 has the same functions by the names that they had before

unsigned int NSStartSearchPathEnumeration(unsigned int directory, unsigned int domains);
unsigned int NSGetNextSearchPathEnumeration(unsigned int state, char *path);

sysdir_search_path_enumeration_state sysdir_start_search_path_enumeration(sysdir_search_path_directory_t directory, sysdir_search_path_domain_mask_t domains) {
  return NSStartSearchPathEnumeration(directory, domains);
}

sysdir_search_path_enumeration_state sysdir_get_next_search_path_enumeration(sysdir_search_path_enumeration_state state, char *path) {
  return NSGetNextSearchPathEnumeration(state, path);
}
