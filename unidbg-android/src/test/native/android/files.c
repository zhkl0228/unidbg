// Memory mappings and file descriptors. Every function gives a number whose digits tell what happened; FilesTest expects
// what Linux gives, for which this file is compiled with -DMAIN and run.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/random.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/uio.h>

#ifndef TMP
#define TMP "/data/local/tmp/"
#endif
#define PAGE 4096
#define ANONYMOUS (MAP_PRIVATE | MAP_ANONYMOUS)

// A file of three pages, of a, b and c.
static int create(const char *path) {
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  char page[PAGE];
  for (int i = 0; i < 3; i++) {
    memset(page, 'a' + i, sizeof(page));
    write(fd, page, sizeof(page));
  }
  return fd;
}

static char *map(int pages) {
  char *p = mmap(NULL, pages * PAGE, PROT_READ | PROT_WRITE, ANONYMOUS, -1, 0);
  for (int i = 0; i < pages; i++) {
    p[i * PAGE] = '0' + i;
  }
  return p;
}

// The second and third page of a file in the middle of an anonymous mapping.
int map_file_fixed() {
  int fd = create(TMP "map_file_fixed");
  char *p = map(4);
  char *q = mmap(p + PAGE, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, PAGE);
  int result = q == p + PAGE;
  result = result * 10 + (p[0] == '0');
  result = result * 10 + (p[PAGE] == 'b' && p[2 * PAGE - 1] == 'b');
  result = result * 10 + (p[2 * PAGE] == 'c');
  return result * 10 + (p[3 * PAGE] == '3');
}

int map_file_unaligned() {
  int fd = create(TMP "map_file_unaligned");
  char *p = map(2);
  char *q = mmap(p + 1, PAGE, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
  return (q == MAP_FAILED) * 1000 + errno;
}

// An address without MAP_FIXED is used when it is free, and nothing is mapped over when it is not.
int map_file_hint() {
  int fd = create(TMP "map_file_hint");
  char *p = map(3);
  char *q = mmap(p, PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
  int result = q != MAP_FAILED && q != p && q[0] == 'a' && p[0] == '0';
  munmap(p + PAGE, PAGE);
  q = mmap(p + PAGE, PAGE, PROT_READ, MAP_PRIVATE, fd, PAGE);
  return result * 10 + (q == p + PAGE && q[0] == 'b' && p[2 * PAGE] == '2');
}

int unmap_parts() {
  char *p = map(6);
  int result = munmap(p + PAGE, PAGE) == 0;
  result = result * 10 + (munmap(p + 3 * PAGE, PAGE) == 0);
  result = result * 10 + (p[0] == '0' && p[2 * PAGE] == '2' && p[4 * PAGE] == '4');
  result = result * 10 + (munmap(p, 6 * PAGE) == 0); // with the holes
  return result * 10 + (munmap(p, PAGE) == 0); // nothing there
}

// mprotect splits a mapping, unmapping takes parts of the pieces.
int unmap_protected() {
  char *p = map(6);
  mprotect(p + 2 * PAGE, 2 * PAGE, PROT_READ);
  int result = munmap(p + PAGE, 2 * PAGE) == 0;
  result = result * 10 + (p[0] == '0' && p[3 * PAGE] == '3' && p[5 * PAGE] == '5');
  char *q = mmap(p + PAGE, 2 * PAGE, PROT_READ | PROT_WRITE, ANONYMOUS | MAP_FIXED, -1, 0);
  return result * 10 + (q == p + PAGE && q[0] == 0 && q[PAGE] == 0);
}

// A malloc reserves more addresses than there is memory, and maps some of them later.
int reserve_addresses() {
  size_t size = sizeof(void *) == 8 ? (size_t) 0x200000000ULL : 0x40000000;
  char *p = mmap(NULL, size, PROT_NONE, ANONYMOUS | MAP_NORESERVE, -1, 0);
  int result = p != MAP_FAILED;
  char *middle = p + size / 2, *end = p + size;
  result = result * 10 + (mprotect(middle, 2 * PAGE, PROT_READ | PROT_WRITE) == 0 && middle[0] == 0 && middle[2 * PAGE - 1] == 0);
  middle[0] = 1;
  middle[PAGE] = 2;
  char *q = mmap(middle + PAGE, 2 * PAGE, PROT_READ | PROT_WRITE, ANONYMOUS | MAP_FIXED, -1, 0);
  result = result * 10 + (q == middle + PAGE && middle[0] == 1 && q[0] == 0 && q[PAGE] == 0);
  q[0] = 3;
  mprotect(middle, 3 * PAGE, PROT_NONE);
  result = result * 10 + (mprotect(middle, 3 * PAGE, PROT_READ) == 0 && middle[0] == 1 && q[0] == 3); // it keeps what it had
  q = mmap(end - PAGE, PAGE, PROT_READ | PROT_WRITE, ANONYMOUS | MAP_FIXED, -1, 0);
  result = result * 10 + (q == end - PAGE && q[0] == 0);
  char *other = map(2);
  result = result * 10 + ((other + 2 * PAGE <= p || other >= end) && munmap(p, size) == 0);
  p = mmap(NULL, size, PROT_NONE, ANONYMOUS | MAP_NORESERVE, -1, 0);
  return result * 10 + (p != MAP_FAILED && munmap(p, size) == 0 && other[PAGE] == '1');
}

// More than there are addresses.
int map_too_much() {
  size_t size = sizeof(void *) == 8 ? (size_t) (1ULL << 60) : 0xf0000000;
  int result = mmap(NULL, size, PROT_READ | PROT_WRITE, ANONYMOUS | MAP_NORESERVE, -1, 0) == MAP_FAILED && errno == ENOMEM;
  result = result * 10 + (mmap(NULL, size, PROT_NONE, ANONYMOUS | MAP_NORESERVE, -1, 0) == MAP_FAILED && errno == ENOMEM);
  return result * 10 + (map(2)[PAGE] == '1');
}

// Descriptors of dup share the position, the file stays open until the last one is closed.
int dup_file() {
  int fd = create(TMP "dup_file"), fd2 = dup(fd);
  char c = 0;
  lseek(fd, PAGE, SEEK_SET);
  int result = read(fd2, &c, 1) == 1 && c == 'b';
  result = result * 10 + (lseek(fd, 0, SEEK_CUR) == PAGE + 1);
  close(fd);
  result = result * 10 + (read(fd2, &c, 1) == 1 && c == 'b');
  result = result * 10 + (close(fd2) == 0);
  return result * 10 + (read(fd2, &c, 1) == -1 && errno == EBADF);
}

int dup_pipe() {
  int fds[2], other = create(TMP "dup_pipe");
  char buf[8];
  pipe(fds);
  int writer = dup(fds[1]);
  int result = dup2(fds[1], other) == other;
  close(fds[1]);
  write(writer, "ab", 2);
  close(writer);
  write(other, "cd", 2);
  result = result * 10 + (read(fds[0], buf, sizeof(buf)) == 4 && !memcmp(buf, "abcd", 4));
  close(other);
  return result * 10 + (read(fds[0], buf, sizeof(buf)) == 0); // no writer left
}

int truncate_file() {
  int fd = create(TMP "truncate_file");
  char c = 1;
  int result = ftruncate(fd, 100) == 0 && lseek(fd, 0, SEEK_END) == 100;
  result = result * 10 + (ftruncate(fd, 9000) == 0 && lseek(fd, 0, SEEK_CUR) == 100);
  result = result * 10 + (read(fd, &c, 1) == 1 && c == 0);
  return result * 10 + (lseek(fd, 0, SEEK_END) == 9000);
}

int get_lock() {
  int fd = create(TMP "get_lock");
  struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
  int result = fcntl(fd, F_GETLK, &lock) == 0;
  return result * 10 + (lock.l_type == F_UNLCK);
}

int netlink_raw() {
  int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  return fd >= 0 && close(fd) == 0;
}

int cpu_time() {
  struct timespec start, end;
  int result = clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &start) == 0;
  for (volatile int i = 0; i < 100000; i++) {
  }
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &end);
  return result * 10 + (end.tv_sec > start.tv_sec || end.tv_nsec > start.tv_nsec);
}

// The position of a file is not before its start.
int seek_file() {
  int fd = create(TMP "seek_file");
  char c = 0;
  int result = lseek(fd, -1, SEEK_END) == 3 * PAGE - 1 && read(fd, &c, 1) == 1 && c == 'c';
  result = result * 10 + (lseek64(fd, -PAGE - 1, SEEK_END) == 2 * PAGE - 1 && read(fd, &c, 1) == 1 && c == 'b');
  result = result * 10 + (lseek64(fd, -PAGE - 1, SEEK_CUR) == PAGE - 1 && read(fd, &c, 1) == 1 && c == 'a');
  result = result * 10 + (lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL);
  result = result * 10 + (lseek64(fd, -4 * PAGE, SEEK_END) == -1 && errno == EINVAL);
  return result * 10 + (lseek(fd, 0, SEEK_CUR) == PAGE);
}

// The test gives the file with an array, there is none on the disk.
int write_memory() {
  int fd = open(TMP "memory", O_RDWR);
  char buf[16];
  int result = read(fd, buf, sizeof(buf)) == 5 && !memcmp(buf, "bytes", 5);
  result = result * 10 + (write(fd, "+more", 5) == 5 && lseek(fd, 0, SEEK_CUR) == 10);
  result = result * 10 + (lseek64(fd, -7, SEEK_END) == 3 && write(fd, "TE", 2) == 2);
  result = result * 10 + (lseek(fd, 0, SEEK_SET) == 0 && read(fd, buf, sizeof(buf)) == 10 && !memcmp(buf, "bytTE+more", 10));
  result = result * 10 + (ftruncate(fd, 4) == 0 && lseek(fd, 0, SEEK_END) == 4);
  fcntl(fd, F_SETFL, O_APPEND);
  lseek(fd, 0, SEEK_SET);
  return result * 10 + (write(fd, "a", 1) == 1 && lseek(fd, 0, SEEK_CUR) == 5);
}

int read_only_memory() {
  int fd = open(TMP "memory", O_RDONLY);
  int result = write(fd, "a", 1) == -1 && errno == EBADF;
  char *p = mmap(NULL, 2 * PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
  result = result * 10 + (p != MAP_FAILED && !memcmp(p, "bytes\0", 7) && p[PAGE - 1] == 0);
  return result * 10 + (ftruncate(fd, 1) == -1 && errno == EINVAL);
}

// Calls for a socket or a terminal, on a file.
int only_file() {
  int fd = create(TMP "only_file");
  char buf[8];
  int result = recv(fd, buf, sizeof(buf), 0) == -1 && errno == ENOTSOCK;
  result = result * 10 + (send(fd, buf, sizeof(buf), 0) == -1 && errno == ENOTSOCK);
  result = result * 10 + (shutdown(fd, SHUT_RDWR) == -1 && errno == ENOTSOCK);
  result = result * 10 + (listen(fd, 1) == -1 && errno == ENOTSOCK);
  result = result * 10 + (!isatty(fd) && errno == ENOTTY);
  return result * 10 + (ioctl(fd, 0x1234, buf) == -1 && errno == ENOTTY);
}

int empty_path() {
  int result = open("", O_RDONLY) == -1 && errno == ENOENT;
  return result * 10 + (access("", F_OK) == -1 && errno == ENOENT);
}

static int count(DIR *dir) {
  int entries = 0;
  while (readdir(dir)) {
    entries++;
  }
  return entries;
}

int read_directory() {
  mkdir(TMP "read_directory", 0700);
  close(create(TMP "read_directory/a"));
  DIR *dir = opendir(TMP "read_directory");
  close(create(TMP "read_directory/b")); // it is not read before the first readdir
  char buf[8];
  int result = count(dir) == 4 && count(dir) == 0;
  unlink(TMP "read_directory/b");
  rewinddir(dir);
  result = result * 10 + (count(dir) == 3);
  result = result * 10 + (read(dirfd(dir), buf, sizeof(buf)) == -1 && errno == EISDIR);
  return result * 10 + (closedir(dir) == 0);
}

// Reads and writes that leave the position of the file alone, and into several buffers.
int read_at() {
  int fd = create(TMP "read_at");
  char c = 0, a[2], b[3];
  struct iovec iov[] = {{a, sizeof(a)}, {b, sizeof(b)}};
  int result = pread(fd, &c, 1, PAGE) == 1 && c == 'b';
  result = result * 10 + (pwrite(fd, "x", 1, PAGE + 1) == 1 && pread64(fd, &c, 1, PAGE + 1) == 1 && c == 'x');
  result = result * 10 + (lseek(fd, 0, SEEK_CUR) == 3 * PAGE && pread(fd, &c, 1, 3 * PAGE) == 0);
  lseek(fd, PAGE - 1, SEEK_SET);
  result = result * 10 + (readv(fd, iov, 2) == 5 && !memcmp(a, "ab", 2) && !memcmp(b, "xbb", 3));
  lseek(fd, -3, SEEK_END);
  result = result * 10 + (readv(fd, iov, 2) == 3 && !memcmp(a, "cc", 2) && b[0] == 'c');
  return result * 10 + (fsync(fd) == 0 && fdatasync(fd) == 0);
}

// What has no position, and devices, whose position means nothing.
int seek_nowhere() {
  int fds[2], result = 1;
  char c;
  pipe(fds);
  result = result * 10 + (lseek(fds[0], 0, SEEK_CUR) == -1 && errno == ESPIPE);
  result = result * 10 + (lseek(fds[1], 0, SEEK_CUR) == -1 && errno == ESPIPE);
  result = result * 10 + (pwrite(fds[1], "x", 1, 0) == -1 && errno == ESPIPE);
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  result = result * 10 + (lseek(fds[0], 0, SEEK_SET) == -1 && errno == ESPIPE);
  return result * 10 + (lseek(open("/dev/zero", O_RDONLY), 5, SEEK_SET) == 0 && lseek(open("/dev/null", O_RDWR), 0, SEEK_END) == 0);
}

// A file is on the file system of its directory.
int file_system() {
  struct statfs of_directory, of_file, of_fd;
  int fd = create(TMP "file_system");
  int result = statfs(TMP, &of_directory) == 0 && statfs(TMP "file_system", &of_file) == 0 && fstatfs(fd, &of_fd) == 0;
  result = result * 10 + (of_file.f_bsize > 0 && of_file.f_blocks > 0 && of_file.f_namelen == 255);
  result = result * 10 + (of_file.f_blocks == of_directory.f_blocks && of_fd.f_blocks == of_directory.f_blocks);
  return result * 10 + (fstatfs(-1, &of_fd) == -1 && errno == EBADF);
}

int rename_file() {
  int result = mkdir(TMP "rename_file", 0700) == 0;
  close(create(TMP "rename_file/a"));
  result = result * 10 + (rename(TMP "rename_file/a", TMP "rename_file/b") == 0);
  result = result * 10 + (access(TMP "rename_file/a", F_OK) == -1 && errno == ENOENT);
  result = result * 10 + (access(TMP "rename_file/b", F_OK) == 0);
  result = result * 10 + (unlink(TMP "rename_file/b") == 0 && access(TMP "rename_file/b", F_OK) == -1);
  return result * 10 + (rmdir(TMP "rename_file") == 0 && access(TMP "rename_file", F_OK) == -1);
}

// What is stored to the memory of a shared mapping is in the file, not behind its end, and what is written to the file is
// in the memory. A private mapping keeps its stores.
int share_file() {
  int fd = create(TMP "share_file");
  char *p = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  char *q = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  char buffer[4];
  p[1] = 'x';
  p[2 * PAGE + 2] = 'y';
  q[3] = 'z';
  int result = pread(fd, buffer, 4, 0) == 4 && memcmp(buffer, "axaa", 4) == 0;
  lseek(fd, 2 * PAGE, SEEK_SET);
  result = result * 10 + (read(fd, buffer, 4) == 4 && memcmp(buffer, "ccyc", 4) == 0);
  p[0] = 'p';
  pwrite(fd, "w", 1, 2);
  result = result * 10 + (memcmp(p, "pxwa", 4) == 0);
  char *r = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, 0);
  result = result * 10 + (memcmp(r, "pxwa", 4) == 0);
  result = result * 10 + (msync(p, PAGE, MS_SYNC) == 0);
  close(fd);
  p[PAGE] = 'u';
  p[PAGE + 1] = 'v';
  munmap(p + PAGE, PAGE);
  p[2 * PAGE] = 't';
  fd = open(TMP "share_file", O_RDONLY);
  result = result * 10 + (pread(fd, buffer, 4, PAGE) == 4 && memcmp(buffer, "uvbb", 4) == 0);
  result = result * 10 + (pread(fd, buffer, 4, 2 * PAGE) == 4 && memcmp(buffer, "tcyc", 4) == 0);
  struct stat st;
  return result * 10 + (fstat(fd, &st) == 0 && st.st_size == 3 * PAGE);
}

// The mappings of one file have what is stored to one of them, and nothing behind the end that the file gets.
int share_between_mappings() {
  int fd = open(TMP "shared_mappings", O_RDWR | O_CREAT | O_TRUNC, 0600), reader = open(TMP "shared_mappings", O_RDONLY);
  write(fd, "0123456789", 10);
  char *p = mmap(NULL, 100, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0), *q = mmap(NULL, 100, PROT_READ, MAP_SHARED, reader, 0);
  char buffer[20];
  p[0] = 'a';
  int result = pread(reader, buffer, 20, 0) == 10 && memcmp(buffer, "a123456789", 10) == 0 && q[0] == 'a';
  p[50] = 'x';
  result = result * 10 + (ftruncate(fd, 60) == 0 && p[50] == 0 && p[9] == '9');
  p[7] = 'y';
  result = result * 10 + (ftruncate(fd, 5) == 0 && p[7] == 0 && q[7] == 0 && pread(fd, buffer, 20, 0) == 5);
  result = result * 10 + (ftruncate(fd, 10) == 0 && p[7] == 0 && p[4] == '4');
  p[5] = 'e';
  struct iovec parts[2] = {{buffer, 1}, {buffer + 1, 1}};
  result = result * 10 + (lseek(reader, 4, SEEK_SET) == 4 && readv(reader, parts, 2) == 2 && memcmp(buffer, "4e", 2) == 0);
  result = result * 10 + (mprotect(q, 100, PROT_READ | PROT_WRITE) == -1 && errno == EACCES && mprotect(q, 100, PROT_READ) == 0);
  p[1] = 'b';
  result = result * 10 + (msync(p + 1, 1, MS_SYNC) == -1 && errno == EINVAL && msync(p, 100, MS_SYNC | MS_ASYNC) == -1 && errno == EINVAL && msync(p, 100, MS_ASYNC) == 0 && q[1] == 'b');
  munmap(p, 100);
  munmap(q, 100);
  close(fd);
  close(reader);
  unlink(TMP "shared_mappings");
  return result * 10 + (msync(p, 100, MS_SYNC) == -1 && errno == ENOMEM);
}

static int error_of_mapping(int protection, int flags, int fd) {
  char *p = mmap(NULL, 10, protection, flags, fd, 0);
  return p == MAP_FAILED ? errno : munmap(p, 10);
}

// What has no content to map, and descriptors that do not allow it
int map_no_file() {
  int fd = create(TMP "map_no_file"), reader = open(TMP "map_no_file", O_RDONLY), writer = open(TMP "map_no_file", O_WRONLY), pipes[2], pair[2];
  pipe(pipes);
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  int directory = open(TMP, O_RDONLY), random = open("/dev/urandom", O_RDONLY), null = open("/dev/null", O_RDONLY), maps = open("/proc/self/maps", O_RDONLY);
  int result = error_of_mapping(PROT_READ, MAP_PRIVATE, pipes[0]) == ENODEV && error_of_mapping(PROT_READ, MAP_PRIVATE, pipes[1]) == EACCES;
  result = result * 10 + (error_of_mapping(PROT_READ, MAP_SHARED, pair[0]) == ENODEV && error_of_mapping(PROT_READ, MAP_PRIVATE, directory) == ENODEV);
  result = result * 10 + (error_of_mapping(PROT_READ, MAP_PRIVATE, random) == ENODEV && error_of_mapping(PROT_READ, MAP_PRIVATE, null) == ENODEV);
  result = result * 10 + (error_of_mapping(PROT_READ, MAP_PRIVATE, maps) == ENODEV);
  result = result * 10 + (error_of_mapping(PROT_READ, MAP_PRIVATE, writer) == EACCES && error_of_mapping(PROT_READ | PROT_WRITE, MAP_SHARED, writer) == EACCES);
  result = result * 10 + (error_of_mapping(PROT_READ | PROT_WRITE, MAP_SHARED, reader) == EACCES && error_of_mapping(PROT_READ | PROT_WRITE, MAP_PRIVATE, reader) == 0);
  result = result * 10 + (error_of_mapping(PROT_READ, 0, fd) == EINVAL && error_of_mapping(PROT_READ, MAP_ANONYMOUS, -1) == EINVAL);
  int all[] = {fd, reader, writer, pipes[0], pipes[1], pair[0], pair[1], directory, random, null, maps};
  for (int i = 0; i < 11; i++) {
    close(all[i]);
  }
  unlink(TMP "map_no_file");
  return result;
}

// A shared mapping that mremap moves and makes longer is one of the file still.
int move_shared_file() {
  int fd = create(TMP "move_shared_file");
  char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  p[0] = 'x';
  char *q = mremap(p, PAGE, 3 * PAGE, MREMAP_MAYMOVE);
  int result = q != MAP_FAILED && q[0] == 'x' && q[PAGE] == 'b' && q[2 * PAGE] == 'c';
  q[1] = 'y';
  q[2 * PAGE + 1] = 'z';
  char buffer[4];
  result = result * 10 + (pread(fd, buffer, 4, 0) == 4 && memcmp(buffer, "xyaa", 4) == 0);
  return result * 10 + (pread(fd, buffer, 4, 2 * PAGE) == 4 && memcmp(buffer, "czcc", 4) == 0);
}

// A file keeps its mapping when it is renamed or unlinked, and does not come back.
int unlink_shared_file() {
  int fd = create(TMP "unlink_shared_file");
  char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  p[0] = 'x';
  int result = rename(TMP "unlink_shared_file", TMP "renamed_shared_file") == 0;
  p[1] = 'y';
  msync(p, PAGE, MS_SYNC);
  result = result * 10 + (access(TMP "unlink_shared_file", F_OK) == -1);
  char buffer[4];
  int renamed = open(TMP "renamed_shared_file", O_RDONLY);
  result = result * 10 + (read(renamed, buffer, 4) == 4 && memcmp(buffer, "xyaa", 4) == 0);
  close(renamed);
  result = result * 10 + (unlink(TMP "renamed_shared_file") == 0);
  p[2] = 'z';
  munmap(p, PAGE);
  result = result * 10 + (access(TMP "renamed_shared_file", F_OK) == -1);
  return result * 10 + (pread(fd, buffer, 4, 0) == 4 && memcmp(buffer, "xyza", 4) == 0);
}

// An open file is the same one when it is renamed, replaced or deleted.
int rename_open_file() {
  int fd = create(TMP "open_file");
  int replaced = create(TMP "replaced_file");
  pwrite(replaced, "old", 3, 0);
  char buffer[4];
  int result = pread(fd, buffer, 1, 0) == 1 && rename(TMP "open_file", TMP "replaced_file") == 0;
  result = result * 10 + (access(TMP "open_file", F_OK) == -1);
  result = result * 10 + (pread(replaced, buffer, 4, 0) == 4 && memcmp(buffer, "olda", 4) == 0);
  close(replaced);
  struct stat st;
  result = result * 10 + (ftruncate(fd, 5) == 0 && fstat(fd, &st) == 0 && st.st_size == 5);
  result = result * 10 + (lseek(fd, 3, SEEK_SET) == 3 && ftruncate(fd, 6) == 0 && read(fd, buffer, 4) == 3 && memcmp(buffer, "aa", 3) == 0);
  result = result * 10 + (stat(TMP "replaced_file", &st) == 0 && st.st_size == 6);
  return result * 10 + (unlink(TMP "replaced_file") == 0 && access(TMP "replaced_file", F_OK) == -1);
}

int delete_open_file() {
  int fd = create(TMP "deleted_file");
  char buffer[4];
  int result = pread(fd, buffer, 1, 0) == 1 && unlink(TMP "deleted_file") == 0;
  int next = open(TMP "deleted_file", O_RDWR | O_CREAT | O_EXCL, 0600);
  result = result * 10 + (next != -1 && write(next, "next", 4) == 4);
  result = result * 10 + (pwrite(fd, "b", 1, 1) == 1 && pread(fd, buffer, 4, 0) == 4 && memcmp(buffer, "abaa", 4) == 0);
  struct stat st;
  result = result * 10 + (fstat(fd, &st) == 0 && st.st_size == 3 * PAGE);
  result = result * 10 + (pread(next, buffer, 4, 0) == 4 && memcmp(buffer, "next", 4) == 0);
  close(fd);
  close(next);
  return result * 10 + (unlink(TMP "deleted_file") == 0 && access(TMP "deleted_file", F_OK) == -1);
}

int change_umask() {
  umask(022);
  return (umask(077) == 022) * 10 + (umask(022) == 077);
}

#ifdef __LP64__
int map_file_offset() {
  int fd = create(TMP "map_file_offset");
  int result = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, -PAGE) == MAP_FAILED && errno == EOVERFLOW;
  char *p = mmap(NULL, 2 * PAGE, PROT_READ, MAP_PRIVATE, fd, 2 * PAGE);
  return result * 10 + (p != MAP_FAILED && p[0] == 'c');
}
#endif

int random_numbers() {
  int fd = open("/dev/urandom", O_RDONLY);
  int count = 0;
  int result = ioctl(fd, RNDGETENTCNT, &count) == 0 && count > 0;
  close(fd);
  return result * 10 + (arc4random() != arc4random()); // which asks for the count in Android 6.0
}

// What follows the position, of a file on disk, of one in memory and of one in /proc, which has no size.
int bytes_to_read() {
  int fd = create(TMP "bytes_to_read");
  int count = 0;
  int result = ioctl(fd, FIONREAD, &count) == 0 && count == 0;
  lseek(fd, PAGE, SEEK_SET);
  result = result * 10 + (ioctl(fd, FIONREAD, &count) == 0 && count == 2 * PAGE);
  lseek(fd, 4 * PAGE, SEEK_SET);
  result = result * 10 + (ioctl(fd, FIONREAD, &count) == 0 && count == -PAGE);
  close(fd);
  fd = open(TMP "memory", O_RDONLY);
  char buffer[2];
  read(fd, buffer, sizeof(buffer));
  result = result * 10 + (ioctl(fd, FIONREAD, &count) == 0 && count == 3);
  close(fd);
  fd = open("/proc/self/maps", O_RDONLY);
  read(fd, buffer, sizeof(buffer));
  result = result * 10 + (ioctl(fd, FIONREAD, &count) == 0 && count == -2);
  close(fd);
  return result;
}

// Of a file in memory, of one in /proc and of a device
int unknown_requests() {
  const char *paths[] = {TMP "memory", "/proc/self/maps", "/dev/null"};
  int result = 0;
  for (int i = 0; i < 3; i++) {
    int fd = open(paths[i], O_RDONLY);
    char buffer[128] = {0};
    result = result * 10 + (ioctl(fd, 0x1234, buffer) == -1 && errno == ENOTTY);
    errno = 0;
    result = result * 10 + (!isatty(fd) && errno == ENOTTY);
    close(fd);
  }
  return result;
}

// The kernel here is older than Linux 6.11, whose PROCMAP_QUERY tells of the first mapping without this
int query_mapping() {
  uint64_t query[13] = {sizeof(query), 0x10, 0x1000};
  int fd = open("/proc/self/maps", O_RDONLY);
  int result = ioctl(fd, 0xc0686611, query);
  int error = errno;
  close(fd);
  return result == -1 && error == ENOTTY ? 1 : result == 0 && query[4] > query[3] ? 2 : 0;
}

#ifdef MAIN
#define RUN(name) printf("%s %d\n", #name, name())
static void create_memory() {
  int fd = open(TMP "memory", O_RDWR | O_CREAT | O_TRUNC, 0600);
  write(fd, "bytes", 5);
  close(fd);
}

int main() {
  RUN(map_file_fixed);
  RUN(map_file_unaligned);
  RUN(map_file_hint);
  RUN(unmap_parts);
  RUN(unmap_protected);
  RUN(reserve_addresses);
  RUN(map_too_much);
  RUN(dup_file);
  RUN(dup_pipe);
  RUN(truncate_file);
  RUN(get_lock);
  RUN(netlink_raw);
  RUN(cpu_time);
  RUN(seek_file);
  create_memory();
  RUN(write_memory);
  create_memory();
  RUN(read_only_memory);
  RUN(only_file);
  RUN(empty_path);
  RUN(read_directory);
  RUN(read_at);
  RUN(seek_nowhere);
  RUN(file_system);
  RUN(rename_file);
  RUN(share_file);
  RUN(share_between_mappings);
  RUN(map_no_file);
  RUN(move_shared_file);
  RUN(unlink_shared_file);
  RUN(rename_open_file);
  RUN(delete_open_file);
  RUN(change_umask);
  RUN(map_file_offset);
  RUN(random_numbers);
  create_memory();
  RUN(bytes_to_read);
  RUN(unknown_requests);
  RUN(query_mapping);
  return 0;
}
#endif
