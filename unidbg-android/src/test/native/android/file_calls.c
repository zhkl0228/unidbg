// Calls for files that programs make themselves, or that only newer C libraries have a function for. Every function gives a number
// whose digits tell what happened; FileCallsTest expects what Linux gives, for which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>

#ifndef __NR_epoll_pwait2
#define __NR_epoll_pwait2 441
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif

// An offset takes two registers in 32-bit code, the first of which has an even number.
#ifdef __arm__
#define OFFSET(offset) (unsigned long) (offset), (unsigned long) ((uint64_t) (offset) >> 32)
#define SEND_FILE __NR_sendfile64
#define ALLOCATE(fd, offset, length) syscall(__NR_fallocate, fd, 0, OFFSET(offset), OFFSET(length))
#define ADVISE(fd, offset, length, advice) syscall(__NR_arm_fadvise64_64, fd, advice, OFFSET(offset), OFFSET(length))
#define READ_AHEAD(fd, offset, count) syscall(__NR_readahead, fd, 0, OFFSET(offset), count)
#define SYNC_RANGE(fd, offset, length) syscall(__NR_arm_sync_file_range, fd, 0, OFFSET(offset), OFFSET(length))
#else
#define OFFSET(offset) (offset), 0UL
#define SEND_FILE __NR_sendfile
#define ALLOCATE(fd, offset, length) syscall(__NR_fallocate, fd, 0, offset, length)
#define ADVISE(fd, offset, length, advice) syscall(__NR_fadvise64, fd, offset, length, advice)
#define READ_AHEAD(fd, offset, count) syscall(__NR_readahead, fd, offset, count)
#define SYNC_RANGE(fd, offset, length) syscall(__NR_sync_file_range, fd, offset, length, 0)
#endif

#define DIR_PATH "/data/local/tmp/"
#define NO_FD 999

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

// A new file with a content, open to read and to write at its beginning.
static int make_file(const char *path, const char *text) {
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
  write(fd, text, strlen(text));
  lseek(fd, 0, SEEK_SET);
  return fd;
}

static int has_text(int fd, const char *text) {
  char buffer[100];
  long size = pread(fd, buffer, sizeof(buffer), 0);
  return size == (long) strlen(text) && memcmp(buffer, text, size) == 0;
}

int send_file() {
  int in = make_file(DIR_PATH "send_in", "0123456789"), out = make_file(DIR_PATH "send_out", ""), pipes[2];
  char buffer[20];
  int result = syscall(SEND_FILE, out, in, NULL, 4UL) == 4 && lseek(in, 0, SEEK_CUR) == 4 && lseek(out, 0, SEEK_CUR) == 4 && has_text(out, "0123");
  int64_t offset = 7;
  // with an offset the position of the file stays, and there is only as much as the file has
  result = result * 10 + (syscall(SEND_FILE, out, in, &offset, 100UL) == 3 && offset == 10 && lseek(in, 0, SEEK_CUR) == 4 && has_text(out, "0123789"));
  result = result * 10 + (syscall(SEND_FILE, out, in, &offset, 100UL) == 0 && offset == 10);
  pipe(pipes);
  offset = 1;
  result = result * 10 + (syscall(SEND_FILE, pipes[1], in, &offset, 5UL) == 5 && read(pipes[0], buffer, sizeof(buffer)) == 5 && memcmp(buffer, "12345", 5) == 0);
  result = result * 10 + (failed(syscall(SEND_FILE, out, pipes[0], NULL, 5UL), EINVAL) && failed(syscall(SEND_FILE, NO_FD, in, NULL, 5UL), EBADF) && failed(syscall(SEND_FILE, out, NO_FD, NULL, 5UL), EBADF));
#ifdef __arm__
  long offset32 = 8;
  result = result * 10 + (syscall(__NR_sendfile, out, in, &offset32, 100UL) == 2 && offset32 == 10);
#else
  offset = 8;
  result = result * 10 + (syscall(__NR_sendfile, out, in, &offset, 100UL) == 2 && offset == 10);
#endif
  int append = open(DIR_PATH "send_out", O_WRONLY | O_APPEND);
  return result * 10 + (has_text(out, "012378989") && failed(syscall(SEND_FILE, append, in, NULL, 5UL), EINVAL) && failed(syscall(SEND_FILE, open(DIR_PATH "send_out", O_RDONLY), in, NULL, 5UL), EBADF));
}

int copy_range() {
  int in = make_file(DIR_PATH "copy_in", "0123456789"), out = make_file(DIR_PATH "copy_out", ""), pipes[2];
  int result = syscall(__NR_copy_file_range, in, NULL, out, NULL, 4UL, 0) == 4 && lseek(in, 0, SEEK_CUR) == 4 && lseek(out, 0, SEEK_CUR) == 4 && has_text(out, "0123");
  int64_t from = 8, to = 1;
  result = result * 10 + (syscall(__NR_copy_file_range, in, &from, out, &to, 10UL, 0) == 2 && from == 10 && to == 3 && lseek(in, 0, SEEK_CUR) == 4 && lseek(out, 0, SEEK_CUR) == 4 && has_text(out, "0893"));
  from = 0;
  to = 4;
  result = result * 10 + (syscall(__NR_copy_file_range, in, &from, in, &to, 3UL, 0) == 3 && has_text(in, "0123012789"));
  from = 0;
  to = 1;
  result = result * 10 + (failed(syscall(__NR_copy_file_range, in, &from, in, &to, 3UL, 0), EINVAL) && failed(syscall(__NR_copy_file_range, in, NULL, out, NULL, 3UL, 1), EINVAL));
  pipe(pipes);
  int dir = open(DIR_PATH, O_RDONLY | O_DIRECTORY);
  return result * 10 + (failed(syscall(__NR_copy_file_range, in, NULL, pipes[1], NULL, 3UL, 0), EINVAL) && failed(syscall(__NR_copy_file_range, dir, NULL, out, NULL, 3UL, 0), EISDIR) && failed(syscall(__NR_copy_file_range, NO_FD, NULL, out, NULL, 3UL, 0), EBADF));
}

int vectors() {
  int fd = make_file(DIR_PATH "vectors", "0123456789"), pipes[2];
  char first[4] = "", second[10] = "";
  struct iovec in[2] = {{first, 3}, {second, 5}}, out[2] = {{"ab", 2}, {"cde", 3}};
  int result = syscall(__NR_preadv, fd, in, 2, OFFSET(1L)) == 8 && memcmp(first, "123", 3) == 0 && memcmp(second, "45678", 5) == 0 && lseek(fd, 0, SEEK_CUR) == 0;
  result = result * 10 + (syscall(__NR_preadv, fd, in, 2, OFFSET(6L)) == 4 && memcmp(first, "678", 3) == 0 && memcmp(second, "95678", 5) == 0);
  result = result * 10 + (syscall(__NR_pwritev, fd, out, 2, OFFSET(3L)) == 5 && has_text(fd, "012abcde89") && lseek(fd, 0, SEEK_CUR) == 0);
  pipe(pipes);
  return result * 10 + (failed(syscall(__NR_preadv, pipes[0], in, 2, OFFSET(0L)), ESPIPE) && failed(syscall(__NR_pwritev, pipes[1], out, 2, OFFSET(0L)), ESPIPE) && failed(syscall(__NR_preadv, NO_FD, in, 2, OFFSET(0L)), EBADF));
}

#ifndef __NR_preadv2
#ifdef __arm__
#define __NR_preadv2 392
#define __NR_pwritev2 393
#else
#define __NR_preadv2 286
#define __NR_pwritev2 287
#endif
#endif

int vectors_with_flags() {
  int fd = make_file(DIR_PATH "vectors", "0123456789");
  char first[4] = "", second[10] = "";
  struct iovec in[2] = {{first, 3}, {second, 5}}, out[2] = {{"ab", 2}, {"cde", 3}};
  int result = syscall(__NR_preadv2, fd, in, 2, OFFSET(1L), 0) == 8 && memcmp(first, "123", 3) == 0 && lseek(fd, 0, SEEK_CUR) == 0;
  // at the position of the file with -1
  result = result * 10 + (syscall(__NR_preadv2, fd, in, 2, OFFSET(-1L), 0) == 8 && memcmp(first, "012", 3) == 0 && lseek(fd, 0, SEEK_CUR) == 8);
  result = result * 10 + (syscall(__NR_pwritev2, fd, out, 2, OFFSET(-1L), 2) == 5 && has_text(fd, "01234567abcde") && syscall(__NR_pwritev2, fd, out, 1, OFFSET(0L), 0) == 2 && has_text(fd, "ab234567abcde"));
  return result * 10 + (failed(syscall(__NR_preadv2, fd, in, 2, OFFSET(0L), 0x10000), EOPNOTSUPP));
}

int file_advice() {
  int fd = make_file(DIR_PATH "advice", "0123456789"), pipes[2];
  pipe(pipes);
  int result = ADVISE(fd, 0L, 10L, 2) == 0 && ADVISE(fd, 0L, 0L, 5) == 0;
  result = result * 10 + (failed(ADVISE(fd, 0L, 10L, 20), EINVAL) && failed(ADVISE(pipes[0], 0L, 10L, 2), ESPIPE) && failed(ADVISE(NO_FD, 0L, 10L, 2), EBADF));
  result = result * 10 + (READ_AHEAD(fd, 0L, 10UL) == 0 && failed(READ_AHEAD(pipes[0], 0L, 10UL), EINVAL) && failed(READ_AHEAD(NO_FD, 0L, 10UL), EBADF));
  result = result * 10 + (SYNC_RANGE(fd, 0L, 10L) == 0 && failed(SYNC_RANGE(pipes[0], 0L, 10L), ESPIPE) && failed(SYNC_RANGE(NO_FD, 0L, 10L), EBADF));
  return result * 10 + (syscall(__NR_syncfs, fd) == 0 && failed(syscall(__NR_syncfs, NO_FD), EBADF));
}

struct status_time { int64_t seconds; uint32_t nanos; int32_t reserved; };
struct status {
  uint32_t mask, block_size;
  uint64_t attributes;
  uint32_t links, uid, gid;
  uint16_t mode, spare;
  uint64_t inode, size, blocks, attributes_mask;
  struct status_time accessed, born, changed, modified;
  uint32_t device[2], file_system[2];
  uint64_t rest[14];
};

int extended_status() {
  int fd = make_file(DIR_PATH "status", "0123456789");
  struct status status;
  struct stat stat;
  memset(&status, 0xff, sizeof(status));
  fstat(fd, &stat);
  int result = syscall(__NR_statx, AT_FDCWD, DIR_PATH "status", 0, 0x7ff, &status) == 0 && (status.mask & 0x7ff) == 0x7ff && status.size == 10 && status.mode == (S_IFREG | 0644) && status.links == 1;
  result = result * 10 + (status.inode == stat.st_ino && status.uid == stat.st_uid && status.gid == stat.st_gid && status.block_size == (uint32_t) stat.st_blksize && status.blocks == (uint64_t) stat.st_blocks);
  result = result * 10 + (status.modified.seconds == stat.st_mtime && status.changed.seconds == stat.st_ctime && status.accessed.seconds == stat.st_atime && status.modified.nanos < 1000000000);
  result = result * 10 + (status.device[0] == 0 && status.device[1] == 0 && status.file_system[1] == (uint32_t) minor(stat.st_dev) && status.rest[13] == 0);
  memset(&status, 0, sizeof(status));
  result = result * 10 + (syscall(__NR_statx, fd, "", 0x1000, 0x7ff, &status) == 0 && status.size == 10); // AT_EMPTY_PATH
  unlink(DIR_PATH "status_link");
  symlink("status", DIR_PATH "status_link");
  result = result * 10 + (syscall(__NR_statx, AT_FDCWD, DIR_PATH "status_link", AT_SYMLINK_NOFOLLOW, 0x7ff, &status) == 0 && (status.mode & S_IFMT) == S_IFLNK && status.size == 6
      && syscall(__NR_statx, AT_FDCWD, DIR_PATH "status_link", 0, 0x7ff, &status) == 0 && (status.mode & S_IFMT) == S_IFREG);
  return result * 10 + (failed(syscall(__NR_statx, AT_FDCWD, DIR_PATH "no_file", 0, 0x7ff, &status), ENOENT) && failed(syscall(__NR_statx, AT_FDCWD, DIR_PATH "status", 0x10000, 0x7ff, &status), EINVAL)
      && failed(syscall(__NR_statx, NO_FD, "", 0x1000, 0x7ff, &status), EBADF));
}

int access_with_flags() {
  int fd = make_file(DIR_PATH "access", "x");
  unlink(DIR_PATH "access_link");
  symlink("no_file", DIR_PATH "access_link");
  int result = syscall(__NR_faccessat2, AT_FDCWD, DIR_PATH "access", R_OK | W_OK, 0) == 0 && failed(syscall(__NR_faccessat2, AT_FDCWD, DIR_PATH "no_file", F_OK, 0), ENOENT);
  result = result * 10 + (syscall(__NR_faccessat2, fd, "", F_OK, 0x1000) == 0 && failed(syscall(__NR_faccessat2, NO_FD, "", F_OK, 0x1000), EBADF));
  result = result * 10 + (syscall(__NR_faccessat2, AT_FDCWD, DIR_PATH "access_link", F_OK, AT_SYMLINK_NOFOLLOW) == 0 && failed(syscall(__NR_faccessat2, AT_FDCWD, DIR_PATH "access_link", F_OK, 0), ENOENT));
  return result * 10 + failed(syscall(__NR_faccessat2, AT_FDCWD, DIR_PATH "access", F_OK, 1), EINVAL);
}

int close_many() {
  int first = open("/dev/null", O_RDONLY), second = dup(first), third = dup(first), last = dup(first);
  int result = first >= 0 && second > first && third > second && last > third && syscall(__NR_close_range, second, third, 0) == 0;
  result = result * 10 + (failed(fcntl(second, F_GETFD), EBADF) && failed(fcntl(third, F_GETFD), EBADF) && fcntl(first, F_GETFD) == 0 && fcntl(last, F_GETFD) == 0);
  result = result * 10 + (failed(syscall(__NR_close_range, third, second, 0), EINVAL) && failed(syscall(__NR_close_range, first, last, 0x100), EINVAL));
  result = result * 10 + (syscall(__NR_close_range, last, ~0U, 4) == 0 && fcntl(last, F_GETFD) == FD_CLOEXEC); // CLOSE_RANGE_CLOEXEC
  return result * 10 + (syscall(__NR_close_range, last, ~0U, 0) == 0 && failed(fcntl(last, F_GETFD), EBADF) && fcntl(first, F_GETFD) == 0);
}

static int closes_on_exec(int fd) {
  return fcntl(fd, F_GETFD) == FD_CLOEXEC;
}

// Each descriptor has a flag of its own, also when it is for the same file.
int descriptor_flags() {
  int fd = open("/dev/null", O_RDONLY | O_CLOEXEC), copy = dup(fd), plain = open(DIR_PATH "flags", O_RDWR | O_CREAT, 0644);
  int result = closes_on_exec(fd) && fcntl(copy, F_GETFD) == 0 && fcntl(plain, F_GETFD) == 0 && (fcntl(fd, F_GETFL) & O_CLOEXEC) == 0;
  int with = fcntl(plain, F_DUPFD_CLOEXEC, 50), without = fcntl(fd, F_DUPFD, 60);
  result = result * 10 + (with == 50 && closes_on_exec(with) && fcntl(plain, F_GETFD) == 0 && without == 60 && fcntl(without, F_GETFD) == 0);
  result = result * 10 + (fcntl(copy, F_SETFD, FD_CLOEXEC) == 0 && closes_on_exec(copy) && fcntl(fd, F_SETFD, 0) == 0 && fcntl(fd, F_GETFD) == 0 && closes_on_exec(copy));
  result = result * 10 + (syscall(__NR_dup3, plain, 70, O_CLOEXEC) == 70 && closes_on_exec(70) && syscall(__NR_dup3, plain, 70, 0) == 70 && fcntl(70, F_GETFD) == 0
      && failed(syscall(__NR_dup3, plain, plain, 0), EINVAL) && failed(syscall(__NR_dup3, plain, 70, 1), EINVAL));
  int pipes[2], pair[2], inet = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  result = result * 10 + (syscall(__NR_pipe2, pipes, O_CLOEXEC) == 0 && closes_on_exec(pipes[0]) && closes_on_exec(pipes[1]) && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0
      && closes_on_exec(pair[0]) && closes_on_exec(pair[1]) && closes_on_exec(inet));
  close(pipes[0]);
  int again = open("/dev/null", O_RDONLY); // the number is not used with the flag any more
  return result * 10 + (again == pipes[0] && fcntl(again, F_GETFD) == 0);
}

// 32-bit code has another number for the one that the C library calls.
int call_fcntl() {
  int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
  int result = syscall(__NR_fcntl, fd, F_GETFD) == FD_CLOEXEC;
  result = result * 10 + (syscall(__NR_fcntl, fd, F_SETFD, 0) == 0 && fcntl(fd, F_GETFD) == 0);
  close(fd);
  result = result * 10 + (syscall(__NR_fcntl, fd, F_GETFD) == -1 && errno == EBADF);
  return result;
}

// What a file does not have gives an error, and nothing else happens.
int wrong_files() {
  int epoll = epoll_create(1), pipes[2], file = make_file(DIR_PATH "wrong", "x"), dir = open(DIR_PATH, O_RDONLY | O_DIRECTORY);
  char buffer[10];
  pipe(pipes);
  int result = failed(read(epoll, buffer, 10), EINVAL) && failed(write(epoll, buffer, 10), EINVAL) && failed(read(pipes[1], buffer, 10), EBADF) && failed(write(pipes[0], buffer, 10), EBADF);
  result = result * 10 + (failed(ftruncate(pipes[1], 0), EINVAL) && failed(ftruncate(epoll, 0), EINVAL) && failed(ftruncate(dir, 0), EINVAL));
  result = result * 10 + (failed(pread(dir, buffer, 10, 0), EISDIR) && failed(write(dir, buffer, 10), EBADF) && failed(pread(pipes[0], buffer, 10, 0), ESPIPE));
  result = result * 10 + (failed(fcntl(file, 9999, 0), EINVAL) && failed(ioctl(file, 0x5413, buffer), ENOTTY) && failed(ioctl(pipes[0], 0x1234, buffer), ENOTTY));
  return result * 10 + (failed(close(-1), EBADF) && failed(dup(-1), EBADF) && failed(fcntl(-1, F_SETFD, FD_CLOEXEC), EBADF));
}

int memory_file() {
  char path[50], target[100] = "", text[20] = "";
  struct stat stat;
  int fd = syscall(__NR_memfd_create, "unidbg", 1U); // MFD_CLOEXEC
  int result = fd >= 0 && write(fd, "0123456789", 10) == 10 && has_text(fd, "0123456789");
  result = result * 10 + (fstat(fd, &stat) == 0 && stat.st_mode == (S_IFREG | 0777) && stat.st_nlink == 0 && stat.st_size == 10);
  sprintf(path, "/proc/self/fd/%d", fd);
  result = result * 10 + (readlink(path, target, sizeof(target)) == 23 && strcmp(target, "/memfd:unidbg (deleted)") == 0);
  // opened once more it has a position of its own
  int again = open(path, O_RDONLY);
  result = result * 10 + (again >= 0 && read(again, text, 4) == 4 && memcmp(text, "0123", 4) == 0 && lseek(fd, 0, SEEK_CUR) == 10 && failed(write(again, "x", 1), EBADF));
  char *memory = mmap(NULL, 10, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  memory[0] = 'x';
  close(fd);
  result = result * 10 + (memory != MAP_FAILED && has_text(again, "x123456789") && ftruncate(again, 1) == -1);
  close(again);
  result = result * 10 + (memory[0] == 'x' && memory[9] == '9' && munmap(memory, 10) == 0);
  char name[300];
  memset(name, 'a', sizeof(name));
  name[249] = 0;
  fd = syscall(__NR_memfd_create, name, 0U);
  name[249] = 'a';
  name[250] = 0;
  return result * 10 + (fd >= 0 && close(fd) == 0 && failed(syscall(__NR_memfd_create, name, 0U), EINVAL) && failed(syscall(__NR_memfd_create, "a", 0x1000U), EINVAL));
}

#define ADD_SEALS 1033
#define GET_SEALS 1034

int seals() {
  int fd = syscall(__NR_memfd_create, "sealed", 2U), other = syscall(__NR_memfd_create, "other", 0U); // MFD_ALLOW_SEALING
  int result = fcntl(fd, GET_SEALS) == 0 && fcntl(other, GET_SEALS) == 1 && failed(fcntl(other, ADD_SEALS, 2), EPERM);
  write(fd, "0123456789", 10);
  result = result * 10 + (fcntl(fd, ADD_SEALS, 2) == 0 && failed(ftruncate(fd, 5), EPERM) && ftruncate(fd, 12) == 0); // F_SEAL_SHRINK
  result = result * 10 + (fcntl(fd, ADD_SEALS, 4) == 0 && fcntl(fd, GET_SEALS) == 6 && failed(ftruncate(fd, 20), EPERM) && write(fd, "ab", 2) == 2 && failed(write(fd, "c", 1), EPERM)); // F_SEAL_GROW
  lseek(fd, 0, SEEK_SET);
  result = result * 10 + (fcntl(fd, ADD_SEALS, 8 | 1) == 0 && failed(write(fd, "x", 1), EPERM) && has_text(fd, "0123456789ab")); // F_SEAL_WRITE and F_SEAL_SEAL
  return result * 10 + (failed(fcntl(fd, ADD_SEALS, 2), EPERM) && failed(fcntl(make_file(DIR_PATH "seals", ""), GET_SEALS), EINVAL));
}

// Mappings that can write to it keep the seal away, and it keeps those away
int sealed_mappings() {
  int fd = syscall(__NR_memfd_create, "mapped", 2U);
  ftruncate(fd, 4096);
  char *memory = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  int result = failed(fcntl(fd, ADD_SEALS, 4 | 8), EBUSY) && fcntl(fd, GET_SEALS) == 0;
  munmap(memory, 4096);
  result = result * 10 + (fcntl(fd, ADD_SEALS, 4 | 8) == 0 && failed(ALLOCATE(fd, 0L, 8192L), EPERM));
  result = result * 10 + (mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EPERM);
  memory = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  result = result * 10 + (memory != MAP_FAILED && munmap(memory, 4096) == 0);
  close(fd);
  close(make_file(DIR_PATH "seals", "text"));
  int file = open(DIR_PATH "seals", O_RDONLY);
  result = result * 10 + (mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0) == MAP_FAILED && errno == EACCES);
  result = result * 10 + (mmap(NULL, 4096, PROT_READ, MAP_SHARED, NO_FD, 0) == MAP_FAILED && errno == EBADF && mmap(NULL, 0, PROT_READ, MAP_SHARED, file, 0) == MAP_FAILED && errno == EINVAL);
  close(file);
  return result;
}

int descriptors() {
  int fd = open("/dev/null", O_RDONLY), found = 0;
  int result = failed(fcntl(fd, F_DUPFD, -5), EINVAL) && failed(fcntl(NO_FD, F_DUPFD, -5), EBADF) && failed(syscall(__NR_dup3, fd, -1, 0), EBADF);
  DIR *directory = opendir("/proc/self/fd/");
  char name[12];
  sprintf(name, "%d", fd);
  for (struct dirent *entry; (entry = readdir(directory));) {
    found += strcmp(entry->d_name, name) == 0;
  }
  closedir(directory);
  close(fd);
  return result * 10 + (found == 1);
}

int long_names() {
  char path[300] = DIR_PATH;
  size_t length = strlen(path);
  memset(path + length, 'a', 256);
  struct stat stat;
  int result = failed(open(path, O_RDONLY), ENAMETOOLONG) && failed(open(path, O_RDWR | O_CREAT, 0600), ENAMETOOLONG) && failed(lstat(path, &stat), ENAMETOOLONG)
      && failed(mkdir(path, 0700), ENAMETOOLONG) && failed(unlink(path), ENAMETOOLONG) && failed(access(path, F_OK), ENAMETOOLONG);
  path[length + 255] = 0;
  return result * 10 + failed(lstat(path, &stat), ENOENT);
}

static void *write_later(void *arg) {
  usleep(20000);
  write(*(int *) arg, "text", 4);
  return NULL;
}

// The call finds out only when there is something to read
int bad_pointer_after_wait() {
  int pipes[2];
  pipe(pipes);
  pthread_t thread;
  pthread_create(&thread, NULL, write_later, &pipes[1]);
  int result = failed(syscall(__NR_read, pipes[0], (void *) 8, 4), EFAULT);
  pthread_join(thread, NULL);
  close(pipes[0]), close(pipes[1]);
  return result * 10 + failed(lseek(NO_FD, 0, SEEK_CUR), EBADF);
}

int make_node() {
  struct stat stat;
  unlink(DIR_PATH "node");
  int result = syscall(__NR_mknodat, AT_FDCWD, DIR_PATH "node", S_IFREG | 0600, 0) == 0 && lstat(DIR_PATH "node", &stat) == 0 && stat.st_mode == (S_IFREG | 0600) && stat.st_size == 0;
  return result * 10 + (failed(syscall(__NR_mknodat, AT_FDCWD, DIR_PATH "node", S_IFREG | 0600, 0), EEXIST));
}

int attributes() {
  char value[10] = "", names[40];
  int fd = make_file(DIR_PATH "attributes", "x");
  unlink(DIR_PATH "attributes_link");
  symlink("attributes", DIR_PATH "attributes_link");
  int result = failed(syscall(__NR_getxattr, DIR_PATH "attributes", "user.one", value, 10UL), ENODATA) && syscall(__NR_flistxattr, fd, NULL, 0UL) == 0;
  result = result * 10 + (syscall(__NR_setxattr, DIR_PATH "attributes", "user.one", "first", 5UL, 0) == 0 && syscall(__NR_fgetxattr, fd, "user.one", NULL, 0UL) == 5
      && syscall(__NR_getxattr, DIR_PATH "attributes_link", "user.one", value, 10UL) == 5 && memcmp(value, "first", 5) == 0);
  result = result * 10 + (syscall(__NR_fsetxattr, fd, "user.two", NULL, 0UL, 1) == 0 && syscall(__NR_getxattr, DIR_PATH "attributes", "user.two", value, 10UL) == 0);
  // XATTR_CREATE and XATTR_REPLACE
  result = result * 10 + (failed(syscall(__NR_fsetxattr, fd, "user.two", "x", 1UL, 1), EEXIST) && failed(syscall(__NR_fsetxattr, fd, "user.three", "x", 1UL, 2), ENODATA) && syscall(__NR_fsetxattr, fd, "user.two", "x", 1UL, 2) == 0);
  result = result * 10 + (syscall(__NR_listxattr, DIR_PATH "attributes", names, sizeof(names)) == 18 && memmem(names, 18, "user.one", 9) != NULL && memmem(names, 18, "user.two", 9) != NULL
      && failed(syscall(__NR_listxattr, DIR_PATH "attributes", names, 5UL), ERANGE) && failed(syscall(__NR_getxattr, DIR_PATH "attributes", "user.one", value, 2UL), ERANGE));
  result = result * 10 + (syscall(__NR_removexattr, DIR_PATH "attributes", "user.one") == 0 && failed(syscall(__NR_fremovexattr, fd, "user.one"), ENODATA) && syscall(__NR_flistxattr, fd, NULL, 0UL) == 9);
  result = result * 10 + (failed(syscall(__NR_lsetxattr, DIR_PATH "attributes_link", "user.one", "x", 1UL, 0), EPERM) && syscall(__NR_llistxattr, DIR_PATH "attributes_link", NULL, 0UL) == 0);
  return result * 10 + (failed(syscall(__NR_getxattr, DIR_PATH "attributes", "name", value, 10UL), EOPNOTSUPP) && failed(syscall(__NR_getxattr, DIR_PATH "no_file", "user.one", value, 10UL), ENOENT)
      && failed(syscall(__NR_fgetxattr, NO_FD, "user.one", value, 10UL), EBADF));
}

struct capability_header { uint32_t version; int pid; };

int capabilities() {
  struct capability_header header = {0, 0};
  uint32_t sets[6] = {0}, none[6] = {0};
  int result = syscall(__NR_capget, &header, NULL) == 0 && header.version == 0x20080522;
  result = result * 10 + (syscall(__NR_capget, &header, sets) == 0 && sets[0] == sets[1] && (sets[0] & 1) == 1); // CAP_CHOWN
  header.pid = 999999;
  result = result * 10 + (failed(syscall(__NR_capget, &header, sets), ESRCH) && failed(syscall(__NR_capset, &header, sets), EPERM));
  header.pid = 0;
  uint32_t effective = sets[0];
  sets[0] = 0;
  sets[3] = 0;
  result = result * 10 + (syscall(__NR_capset, &header, sets) == 0 && syscall(__NR_capget, &header, sets) == 0 && sets[0] == 0 && sets[1] == effective);
  result = result * 10 + (syscall(__NR_capset, &header, none) == 0 && failed(syscall(__NR_capset, &header, sets), EPERM));
  return result * 10 + (failed(syscall(__NR_chroot, "/"), EPERM) && failed(syscall(__NR_sethostname, "a", 1), EPERM));
}

static volatile int received, received_value, received_code, receiver;

static void on_signal(int signum, siginfo_t *info, void *context) {
  received++;
  received_value = info->si_value.sival_int;
  received_code = info->si_code;
  receiver = syscall(__NR_gettid);
}

static volatile int waiting, leave;

static void *wait_for_signal(void *arg) {
  waiting = syscall(__NR_gettid);
  while (!leave) usleep(1000);
  return NULL;
}

int thread_signals() {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = on_signal;
  action.sa_flags = SA_SIGINFO;
  sigaction(SIGUSR1, &action, NULL);
  received = waiting = leave = 0;
  int pid = getpid(), self = syscall(__NR_gettid);
  int result = syscall(__NR_tkill, self, SIGUSR1) == 0 && received == 1 && received_code == SI_TKILL && receiver == self;
  siginfo_t info;
  memset(&info, 0, sizeof(info));
  info.si_code = SI_QUEUE;
  info.si_value.sival_int = 1234;
  result = result * 10 + (syscall(__NR_rt_tgsigqueueinfo, pid, self, SIGUSR1, &info) == 0 && received == 2 && received_code == SI_QUEUE && received_value == 1234);
  pthread_t thread;
  pthread_create(&thread, NULL, wait_for_signal, NULL);
  while (!waiting) usleep(1000);
  info.si_value.sival_int = 5678;
  result = result * 10 + (syscall(__NR_rt_tgsigqueueinfo, pid, waiting, SIGUSR1, &info) == 0);
  for (int i = 0; i < 1000 && received < 3; i++) usleep(1000);
  leave = 1;
  pthread_join(thread, NULL);
  result = result * 10 + (received == 3 && received_value == 5678 && receiver == waiting && receiver != self);
  return result * 10 + (failed(syscall(__NR_tkill, 999999, SIGUSR1), ESRCH) && failed(syscall(__NR_tkill, self, 100), EINVAL) && failed(syscall(__NR_rt_tgsigqueueinfo, pid, 999999, SIGUSR1, &info), ESRCH) && syscall(__NR_tkill, self, 0) == 0);
}

int disk_priority() {
  int best = 2 << 13, idle = 3 << 13; // IOPRIO_CLASS_BE and IOPRIO_CLASS_IDLE, 1 is IOPRIO_WHO_PROCESS
  int result = syscall(__NR_ioprio_set, 1, 0, best | 3) == 0 && syscall(__NR_ioprio_get, 1, 0) == (best | 3) && syscall(__NR_ioprio_get, 1, getpid()) == (best | 3);
  result = result * 10 + (syscall(__NR_ioprio_set, 1, 0, idle) == 0 && syscall(__NR_ioprio_get, 1, 0) == idle);
  return result * 10 + (failed(syscall(__NR_ioprio_set, 1, 0, 4 << 13), EINVAL) && failed(syscall(__NR_ioprio_set, 1, 999999, best), ESRCH) && failed(syscall(__NR_ioprio_get, 9, 0), EINVAL));
}

struct schedule { uint32_t size, policy; uint64_t flags; int32_t nice; uint32_t priority; uint64_t rest[3]; };

int schedule_attributes() {
  struct schedule schedule;
  memset(&schedule, 0xff, sizeof(schedule));
  setpriority(PRIO_PROCESS, 0, 3);
  int result = syscall(__NR_sched_getattr, 0, &schedule, sizeof(schedule), 0) == 0 && schedule.size == 48 && schedule.policy == 0 && schedule.flags == 0 && schedule.nice == 3 && schedule.priority == 0;
  struct schedule batch = {.size = 48, .policy = 3, .nice = 5};
  result = result * 10 + (syscall(__NR_sched_setattr, 0, &batch, 0) == 0 && sched_getscheduler(0) == 3 && getpriority(PRIO_PROCESS, 0) == 5);
  return result * 10 + (failed(syscall(__NR_sched_getattr, 0, &schedule, 10, 0), EINVAL) && failed(syscall(__NR_sched_getattr, 999999, &schedule, 48, 0), ESRCH) && failed(syscall(__NR_sched_setattr, 0, &batch, 1), EINVAL));
}

int precise_wait() {
  int epoll = epoll_create(1), pipes[2];
  struct epoll_event event = {.events = EPOLLIN, .data.u64 = 77}, ready = {0};
  int64_t timeout[2] = {0, 20000000};
  pipe(pipes);
  epoll_ctl(epoll, EPOLL_CTL_ADD, pipes[0], &event);
  int result = syscall(__NR_epoll_pwait2, epoll, &ready, 1, timeout, NULL, 8) == 0;
  write(pipes[1], "x", 1);
  return result * 10 + (syscall(__NR_epoll_pwait2, epoll, &ready, 1, NULL, NULL, 8) == 1 && ready.events == EPOLLIN && ready.data.u64 == 77);
}

#ifdef MAIN
#include <sys/wait.h>
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(send_file); RUN(copy_range); RUN(vectors); RUN(vectors_with_flags); RUN(file_advice); RUN(extended_status); RUN(access_with_flags); RUN(close_many); RUN(descriptor_flags); RUN(wrong_files); RUN(memory_file); RUN(seals);
  RUN(sealed_mappings); RUN(descriptors); RUN(long_names); RUN(bad_pointer_after_wait);
  RUN(make_node); RUN(attributes); RUN(thread_signals); RUN(disk_priority); RUN(schedule_attributes); RUN(precise_wait); RUN(capabilities);
  return 0;
}
#endif
