// What a file has besides its content, and the calls that take a path. Every function gives a number whose digits tell
// what happened; FileSystemTest expects what Linux gives, for which this file is compiled with -DMAIN and run as root.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/time.h>

#ifndef TMP
#define TMP "/data/local/tmp/"
#endif
#define PAGE 4096

static int create(const char *path, const char *content, int mode) {
  unlink(path);
  int fd = open(path, O_RDWR | O_CREAT | O_EXCL, mode);
  write(fd, content, strlen(content));
  return fd;
}

// Whether a call failed with this errno.
static int failed(int result, int expected) {
  return result == -1 && errno == expected;
}

static int mode_of(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 ? st.st_mode : -1;
}

int file_mode() {
  umask(022);
  int fd = create(TMP "file_mode", "", 0666);
  struct stat st;
  int result = fstat(fd, &st) == 0 && st.st_mode == (S_IFREG | 0644) && mode_of(TMP "file_mode") == st.st_mode;
  result = result * 10 + (fchmod(fd, 0600) == 0 && mode_of(TMP "file_mode") == (S_IFREG | 0600));
  result = result * 10 + (chmod(TMP "file_mode", 04711) == 0 && fstat(fd, &st) == 0 && st.st_mode == (S_IFREG | 04711));
  close(fd);
  close(open(TMP "file_mode", O_RDWR | O_CREAT | O_TRUNC, 0600)); // it is there already
  result = result * 10 + (mode_of(TMP "file_mode") == (S_IFREG | 04711));
  umask(077);
  close(create(TMP "file_mode", "", 0777));
  umask(022);
  result = result * 10 + (mode_of(TMP "file_mode") == (S_IFREG | 0700));
  rmdir(TMP "directory_mode");
  result = result * 10 + (mkdir(TMP "directory_mode", 0777) == 0 && mode_of(TMP "directory_mode") == (S_IFDIR | 0755));
  result = result * 10 + (chmod(TMP "directory_mode", 01770) == 0 && mode_of(TMP "directory_mode") == (S_IFDIR | 01770));
  return result * 10 + (failed(chmod(TMP "missing", 0600), ENOENT) && failed(fchmod(1000, 0600), EBADF));
}

int file_owner() {
  int fd = create(TMP "file_owner", "", 0600);
  struct stat st;
  int result = fstat(fd, &st) == 0 && st.st_uid == getuid() && st.st_gid == getgid();
  result = result * 10 + (fchown(fd, 10001, 10002) == 0 && stat(TMP "file_owner", &st) == 0 && st.st_uid == 10001 && st.st_gid == 10002);
  result = result * 10 + (chown(TMP "file_owner", -1, 1007) == 0 && fstat(fd, &st) == 0 && st.st_uid == 10001 && st.st_gid == 1007);
  result = result * 10 + (lchown(TMP "file_owner", 0, -1) == 0 && fstat(fd, &st) == 0 && st.st_uid == 0 && st.st_gid == 1007);
  return result * 10 + (failed(chown(TMP "missing", 0, 0), ENOENT) && failed(fchown(1000, 0, 0), EBADF));
}

static long long ino_of(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 ? (long long) st.st_ino : -1;
}

// A file keeps its number when it is renamed, and another one that gets its name has another number.
int file_number() {
  int fd = create(TMP "file_number", "", 0640);
  struct stat st, other;
  int result = fstat(fd, &st) == 0 && st.st_ino != 0 && st.st_nlink == 1 && ino_of(TMP "file_number") == (long long) st.st_ino;
  result = result * 10 + (rename(TMP "file_number", TMP "renamed_number") == 0 && ino_of(TMP "renamed_number") == (long long) st.st_ino && mode_of(TMP "renamed_number") == (S_IFREG | 0640));
  close(create(TMP "file_number", "", 0600));
  result = result * 10 + (stat(TMP "file_number", &other) == 0 && other.st_ino != st.st_ino && other.st_dev == st.st_dev);
  result = result * 10 + (rename(TMP "file_number", TMP "renamed_number") == 0 && ino_of(TMP "renamed_number") == (long long) other.st_ino);
  result = result * 10 + (fstat(fd, &st) == 0 && st.st_ino != other.st_ino && st.st_nlink == 0 && st.st_mode == (S_IFREG | 0640));
  DIR *dir = opendir(TMP);
  int found = 0;
  for (struct dirent *entry; (entry = readdir(dir)) != NULL;) {
    if (strcmp(entry->d_name, "renamed_number") == 0) {
      found += entry->d_ino == other.st_ino;
    } else if (strcmp(entry->d_name, ".") == 0) {
      found += (long long) entry->d_ino == ino_of(TMP);
    }
  }
  closedir(dir);
  return result * 10 + (found == 2);
}

// The files in a directory stay the same when it is renamed.
int directory_number() {
  unlink(TMP "renamed_directory/file");
  rmdir(TMP "renamed_directory");
  mkdir(TMP "numbered_directory", 0700);
  close(create(TMP "numbered_directory/file", "", 0640));
  struct stat dir, file, st;
  int result = stat(TMP "numbered_directory", &dir) == 0 && dir.st_mode == (S_IFDIR | 0700);
  stat(TMP "numbered_directory/file", &file);
  result = result * 10 + (rename(TMP "numbered_directory", TMP "renamed_directory") == 0);
  result = result * 10 + (stat(TMP "renamed_directory", &st) == 0 && st.st_ino == dir.st_ino && st.st_mode == dir.st_mode);
  result = result * 10 + (stat(TMP "renamed_directory/file", &st) == 0 && st.st_ino == file.st_ino && st.st_mode == file.st_mode);
  return result * 10 + failed(stat(TMP "numbered_directory/file", &st), ENOENT);
}

int file_blocks() {
  int fd = create(TMP "file_blocks", "", 0600);
  struct stat st;
  int result = fstat(fd, &st) == 0 && st.st_size == 0 && st.st_blocks == 0 && st.st_blksize == PAGE;
  char data[5000];
  memset(data, 'x', sizeof(data));
  write(fd, data, sizeof(data));
  fsync(fd);
  result = result * 10 + (fstat(fd, &st) == 0 && st.st_size == sizeof(data) && st.st_blocks == 16);
  return result * 10 + (stat(TMP "file_blocks", &st) == 0 && st.st_size == sizeof(data) && st.st_blocks == 16);
}

static int has_times(const char *path, long access, long access_nanos, long modify, long modify_nanos) {
  struct stat st;
  return stat(path, &st) == 0 && st.st_atim.tv_sec == access && st.st_atim.tv_nsec == access_nanos
      && st.st_mtim.tv_sec == modify && st.st_mtim.tv_nsec == modify_nanos;
}

int file_times() {
  const char *path = TMP "file_times";
  int fd = create(path, "x", 0600);
  time_t now = time(NULL);
  struct stat st;
  int result = fstat(fd, &st) == 0 && st.st_mtim.tv_sec >= now - 2 && st.st_mtim.tv_sec <= now + 2;
  struct timespec times[2] = {{1000000001, 123456789}, {1500000002, 987654321}};
  result = result * 10 + (utimensat(AT_FDCWD, path, times, 0) == 0 && has_times(path, 1000000001, 123456789, 1500000002, 987654321));
  result = result * 10 + (stat(path, &st) == 0 && st.st_ctim.tv_sec >= now - 2);
  struct timespec only_modify[2] = {{0, UTIME_OMIT}, {1500000003, 1000}};
  result = result * 10 + (futimens(fd, only_modify) == 0 && has_times(path, 1000000001, 123456789, 1500000003, 1000));
  struct timespec only_access[2] = {{0, UTIME_NOW}, {0, UTIME_OMIT}};
  result = result * 10 + (futimens(fd, only_access) == 0 && stat(path, &st) == 0 && st.st_atim.tv_sec >= now - 2 && st.st_mtim.tv_sec == 1500000003);
  struct timeval micros[2] = {{1000000004, 5}, {1500000006, 7}};
  result = result * 10 + (utimes(path, micros) == 0 && has_times(path, 1000000004, 5000, 1500000006, 7000));
  struct timespec wrong[2] = {{0, 1000000000}, {0, 0}};
  result = result * 10 + (failed(futimens(fd, wrong), EINVAL) && failed(utimensat(AT_FDCWD, TMP "missing", times, 0), ENOENT));
  return result * 10 + (utimes(path, NULL) == 0 && stat(path, &st) == 0 && st.st_mtim.tv_sec >= now - 2);
}

int delete_errors() {
  unlink(TMP "delete_errors/file");
  rmdir(TMP "delete_errors");
  mkdir(TMP "delete_errors", 0700);
  close(create(TMP "delete_errors/file", "", 0600));
  int result = failed(unlink(TMP "missing"), ENOENT) && failed(unlink(TMP "missing/file"), ENOENT) && failed(unlink(""), ENOENT);
  result = result * 10 + failed(unlink(TMP "delete_errors"), EISDIR);
  result = result * 10 + (failed(rmdir(TMP "missing"), ENOENT) && failed(rmdir(TMP "delete_errors/file"), ENOTDIR));
  result = result * 10 + (failed(rmdir(TMP "delete_errors"), ENOTEMPTY) && access(TMP "delete_errors/file", F_OK) == 0);
  result = result * 10 + (unlink(TMP "delete_errors/file") == 0 && rmdir(TMP "delete_errors") == 0);
  return result * 10 + failed(access(TMP "delete_errors", F_OK), ENOENT);
}

int create_errors() {
  close(create(TMP "file", "", 0600));
  mkdir(TMP "create_errors", 0700);
  int result = failed(mkdir(TMP "create_errors", 0700), EEXIST) && failed(mkdir(TMP "file", 0700), EEXIST) && failed(mkdir(TMP "create_errors/", 0700), EEXIST);
  result = result * 10 + (failed(mkdir(TMP "file/directory", 0700), ENOTDIR) && failed(mkdir("", 0700), ENOENT));
  result = result * 10 + (failed(open(TMP "create_errors", O_WRONLY), EISDIR) && failed(open(TMP "create_errors", O_RDWR | O_CREAT, 0600), EISDIR));
  result = result * 10 + (failed(open(TMP "file/file", O_RDWR | O_CREAT, 0600), ENOTDIR) && failed(open(TMP "file", O_RDONLY | O_DIRECTORY), ENOTDIR));
  int fd = open(TMP "create_errors", O_RDONLY);
  result = result * 10 + (fd != -1);
  close(fd);
  return result;
}

int rename_errors() {
  close(create(TMP "renamed", "", 0600));
  unlink(TMP "full_directory/file");
  rmdir(TMP "full_directory/inner");
  mkdir(TMP "full_directory", 0700);
  close(create(TMP "full_directory/file", "", 0600));
  rmdir(TMP "empty_directory");
  mkdir(TMP "empty_directory", 0700);
  int result = failed(rename(TMP "missing", TMP "file"), ENOENT) && failed(access(TMP "missing", F_OK), ENOENT);
  result = result * 10 + failed(rename(TMP "empty_directory", TMP "renamed"), ENOTDIR);
  result = result * 10 + failed(rename(TMP "renamed", TMP "empty_directory"), EISDIR);
  result = result * 10 + failed(rename(TMP "empty_directory", TMP "full_directory"), ENOTEMPTY);
  result = result * 10 + failed(rename(TMP "full_directory", TMP "full_directory/inner"), EINVAL);
  result = result * 10 + (rename(TMP "renamed", TMP "renamed") == 0 && access(TMP "renamed", F_OK) == 0);
  result = result * 10 + (rename(TMP "full_directory", TMP "empty_directory") == 0 && access(TMP "empty_directory/file", F_OK) == 0);
  unlink(TMP "empty_directory/file");
  return result * 10 + failed(access(TMP "full_directory", F_OK), ENOENT);
}

// The calls with the descriptor of a directory before the path.
int directory_calls() {
  unlink(TMP "at/inner/other");
  rmdir(TMP "at/inner");
  mkdir(TMP "at", 0700);
  int dir = open(TMP "at", O_RDONLY | O_DIRECTORY);
  int result = mkdirat(dir, "inner", 0700) == 0 && mode_of(TMP "at/inner") == (S_IFDIR | 0700);
  int fd = openat(dir, "./inner/file", O_RDWR | O_CREAT, 0600);
  result = result * 10 + (write(fd, "12345", 5) == 5 && access(TMP "at/inner/file", F_OK) == 0);
  struct stat st;
  result = result * 10 + (fstatat(dir, "inner/../inner/file", &st, 0) == 0 && st.st_size == 5);
  result = result * 10 + (fchmodat(dir, "inner/file", 0640, 0) == 0 && fchownat(dir, "inner/file", 5, 6, 0) == 0
      && fstat(fd, &st) == 0 && st.st_mode == (S_IFREG | 0640) && st.st_uid == 5 && st.st_gid == 6);
  result = result * 10 + (renameat(dir, "inner/file", dir, "inner/other") == 0 && failed(faccessat(dir, "inner/file", F_OK, 0), ENOENT)
      && faccessat(dir, "inner/other", F_OK, 0) == 0);
  result = result * 10 + (failed(unlinkat(dir, "inner", 0), EISDIR) && failed(unlinkat(dir, "inner", AT_REMOVEDIR), ENOTEMPTY));
  result = result * 10 + (failed(openat(fd, "file", O_RDONLY), ENOTDIR) && failed(mkdirat(1000, "file", 0700), EBADF));
  result = result * 10 + (unlinkat(dir, "inner/other", 0) == 0 && unlinkat(dir, "inner", AT_REMOVEDIR) == 0 && faccessat(1000, TMP "at", F_OK, 0) == 0);
  return result * 10 + failed(fstatat(dir, "", &st, 0), ENOENT);
}

int access_mode() {
  int fd = create(TMP "access_mode", "text", 0600);
  close(fd);
  char buffer[4];
  fd = open(TMP "access_mode", O_RDONLY);
  int result = failed(write(fd, "x", 1), EBADF) && failed(ftruncate(fd, 0), EINVAL) && read(fd, buffer, 4) == 4;
  close(fd);
  fd = open(TMP "access_mode", O_WRONLY);
  result = result * 10 + (failed(read(fd, buffer, 1), EBADF) && write(fd, "T", 1) == 1);
  close(fd);
  result = result * 10 + (access(TMP "access_mode", R_OK | W_OK) == 0 && failed(access(TMP "access_mode", X_OK), EACCES));
  return result * 10 + (chmod(TMP "access_mode", 0755) == 0 && access(TMP "access_mode", X_OK) == 0);
}

// For a process that is not root
int refused_by_mode() {
  const char *path = TMP "refused_by_mode";
  char buffer[4];
  struct stat st;
  unlink(path);
  int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0400); // the mode is for the next one that opens it
  int result = write(fd, "text", 4) == 4;
  close(fd);
  result = result * 10 + (access(path, R_OK) == 0 && failed(access(path, W_OK), EACCES) && failed(access(path, R_OK | W_OK), EACCES));
  fd = open(path, O_RDONLY);
  result = result * 10 + (read(fd, buffer, 4) == 4 && failed(open(path, O_WRONLY), EACCES) && failed(open(path, O_RDWR), EACCES)
      && failed(open(path, O_RDONLY | O_TRUNC), EACCES) && failed(open(path, O_WRONLY | O_CREAT, 0600), EACCES));
  close(fd);
  result = result * 10 + failed(open(path, O_RDWR | O_CREAT | O_EXCL, 0600), EEXIST);
  chmod(path, 0200);
  fd = open(path, O_WRONLY);
  result = result * 10 + (fd != -1 && failed(open(path, O_RDONLY), EACCES) && failed(access(path, R_OK), EACCES) && stat(path, &st) == 0 && st.st_size == 4);
  close(fd);
  chmod(path, 0077); // that the others may does not help the owner
  result = result * 10 + (failed(access(path, R_OK), EACCES) && chmod(path, 0600) == 0 && access(path, R_OK | W_OK) == 0);
  return result;
}

int status_flags() {
  int fd = open(TMP "status_flags", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  int result = (fcntl(fd, F_GETFL) & (O_ACCMODE | O_CREAT | O_TRUNC | O_CLOEXEC)) == O_WRONLY;
  result = result * 10 + (fcntl(fd, F_SETFL, O_RDWR | O_APPEND | O_NONBLOCK) == 0 && (fcntl(fd, F_GETFL) & (O_ACCMODE | O_APPEND | O_NONBLOCK)) == (O_WRONLY | O_APPEND | O_NONBLOCK));
  result = result * 10 + (fcntl(fd, F_SETFL, 0) == 0 && (fcntl(fd, F_GETFL) & (O_ACCMODE | O_APPEND | O_NONBLOCK)) == O_WRONLY);
  result = result * 10 + (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
  return result * 10 + (fcntl(fd, F_SETFD, 0) == 0 && fcntl(fd, F_GETFD) == 0);
}

int empty_file() {
  close(create(TMP "empty_file", "content", 0600));
  int fd = open(TMP "empty_file", O_RDWR | O_TRUNC);
  struct stat st;
  int result = fstat(fd, &st) == 0 && st.st_size == 0;
  result = result * 10 + (write(fd, "new", 3) == 3 && stat(TMP "empty_file", &st) == 0 && st.st_size == 3);
  FILE *file = fopen(TMP "empty_file", "w");
  fputs("ab", file);
  fclose(file);
  result = result * 10 + (fstat(fd, &st) == 0 && st.st_size == 2);
  result = result * 10 + (truncate(TMP "empty_file", 5) == 0 && fstat(fd, &st) == 0 && st.st_size == 5);
  return result * 10 + (failed(truncate(TMP "missing", 5), ENOENT) && failed(ftruncate(fd, -1), EINVAL) && failed(ftruncate(1000, 0), EBADF));
}

// It was not read or written yet when it is deleted, or when another one gets its name.
int delete_new_file() {
  int fd = create(TMP "new_file", "", 0600);
  int result = unlink(TMP "new_file") == 0;
  char buffer[4];
  result = result * 10 + (write(fd, "text", 4) == 4 && pread(fd, buffer, 4, 0) == 4 && memcmp(buffer, "text", 4) == 0);
  result = result * 10 + failed(access(TMP "new_file", F_OK), ENOENT);
  ftruncate(fd, PAGE);
  char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  p[0] = 'T';
  result = result * 10 + (pread(fd, buffer, 4, 0) == 4 && memcmp(buffer, "Text", 4) == 0 && failed(access(TMP "new_file", F_OK), ENOENT));
  close(fd);
  munmap(p, PAGE);

  close(create(TMP "new_file", "old", 0600));
  fd = open(TMP "new_file", O_RDONLY);
  close(create(TMP "other_file", "other", 0600));
  rename(TMP "other_file", TMP "new_file");
  return result * 10 + (read(fd, buffer, 4) == 3 && memcmp(buffer, "old", 3) == 0);
}

// A mapping does not move the position of the file, and is found by another name.
int map_and_rename() {
  int fd = create(TMP "map_and_rename", "content", 0600);
  lseek(fd, 3, SEEK_SET);
  char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  char buffer[4];
  int result = p[0] == 'c' && read(fd, buffer, 2) == 2 && memcmp(buffer, "te", 2) == 0;
  p[0] = 'C';
  rename(TMP "map_and_rename", TMP "mapped_and_renamed");
  int renamed = open(TMP "mapped_and_renamed", O_RDWR);
  result = result * 10 + (read(renamed, buffer, 3) == 3 && memcmp(buffer, "Con", 3) == 0);
  result = result * 10 + (write(renamed, "T", 1) == 1 && p[3] == 'T');
  return result * 10 + (read(fd, buffer, 4) == 2 && memcmp(buffer, "nt", 2) == 0);
}

static int allocate(int fd, int mode, long long offset, long long length) {
#ifdef __LP64__
  return syscall(__NR_fallocate, fd, mode, offset, length);
#else
  return syscall(__NR_fallocate, fd, mode, (int) offset, (int) (offset >> 32), (int) length, (int) (length >> 32));
#endif
}

int allocate_file() {
  int fd = create(TMP "allocate_file", "text", 0600);
  struct stat st;
  int result = allocate(fd, 0, 0, 2) == 0 && fstat(fd, &st) == 0 && st.st_size == 4;
  result = result * 10 + (allocate(fd, 0, PAGE, 10) == 0 && fstat(fd, &st) == 0 && st.st_size == PAGE + 10);
  result = result * 10 + (allocate(fd, 1, 2 * PAGE, 10) == 0 && fstat(fd, &st) == 0 && st.st_size == PAGE + 10); // FALLOC_FL_KEEP_SIZE
  result = result * 10 + (failed(allocate(fd, 0, 0, 0), EINVAL) && failed(allocate(fd, 0, -1, 1), EINVAL) && failed(allocate(1000, 0, 0, 1), EBADF));
  close(fd);
  fd = open(TMP "allocate_file", O_RDONLY);
  result = result * 10 + failed(allocate(fd, 0, 0, 1), EBADF);
  int fds[2];
  pipe(fds);
  return result * 10 + failed(allocate(fds[1], 0, 0, 1), ESPIPE);
}

static char *map_at(int fd, long long offset) {
#ifdef __LP64__
  return mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, offset);
#else
  return (char *) syscall(__NR_mmap2, NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (int) (offset / PAGE));
#endif
}

int large_file() {
  const long long size = 5LL << 30;
  int fd = create(TMP "large_file", "text", 0600);
  int result = ftruncate64(fd, size) == 0 && lseek64(fd, 0, SEEK_END) == size;
  struct stat64 st;
  result = result * 10 + (fstat64(fd, &st) == 0 && st.st_size == size);
  result = result * 10 + (lseek64(fd, size - 2, SEEK_SET) == size - 2 && write(fd, "end", 3) == 3 && lseek64(fd, -2, SEEK_CUR) == size - 1);
  char buffer[4];
  result = result * 10 + (read(fd, buffer, 4) == 2 && memcmp(buffer, "nd", 2) == 0);
  result = result * 10 + (pwrite64(fd, "pos", 3, 3LL << 30) == 3 && pread64(fd, buffer, 3, 3LL << 30) == 3 && memcmp(buffer, "pos", 3) == 0);
  char *p = map_at(fd, 3LL << 30);
  result = result * 10 + (p != MAP_FAILED && memcmp(p, "pos", 4) == 0);
  p[0] = 'P';
  result = result * 10 + (pread64(fd, buffer, 3, 3LL << 30) == 3 && memcmp(buffer, "Pos", 3) == 0);
  munmap(p, PAGE);
#ifdef __LP64__
  result = result * 10 + (lseek(fd, 0, SEEK_END) == size + 1);
#else
  result = result * 10 + failed(lseek(fd, 0, SEEK_END), EOVERFLOW);
#endif
  close(fd);
  return result * 10 + (truncate(TMP "large_file", 1) == 0 && stat64(TMP "large_file", &st) == 0 && st.st_size == 1 && unlink(TMP "large_file") == 0);
}

// The link is there already and leads to the file "target" next to it, as symlink is not implemented.
int read_link() {
  struct stat target, st;
  unlink(TMP "target");
  int result = lstat(TMP "link", &st) == 0 && st.st_mode == (S_IFLNK | 0777) && st.st_size == 6 && failed(stat(TMP "link", &st), ENOENT);
  close(create(TMP "target", "target", 0640));
  char buffer[32];
  memset(buffer, 'x', sizeof(buffer));
  result = result * 10 + (readlink(TMP "link", buffer, sizeof(buffer)) == 6 && memcmp(buffer, "targetx", 7) == 0);
  memset(buffer, 'x', sizeof(buffer));
  result = result * 10 + (readlink(TMP "link", buffer, 3) == 3 && memcmp(buffer, "tarx", 4) == 0);
  result = result * 10 + (failed(readlink(TMP "target", buffer, sizeof(buffer)), EINVAL) && failed(readlink(TMP "missing", buffer, sizeof(buffer)), ENOENT));
  stat(TMP "target", &target);
  result = result * 10 + (lstat(TMP "link", &st) == 0 && st.st_mode == (S_IFLNK | 0777) && st.st_size == 6 && st.st_ino != target.st_ino);
  result = result * 10 + (stat(TMP "link", &st) == 0 && st.st_mode == (S_IFREG | 0640) && st.st_ino == target.st_ino);
  int fd = open(TMP "link", O_RDONLY);
  result = result * 10 + (fstat(fd, &st) == 0 && st.st_ino == target.st_ino && lstat(TMP "target", &st) == 0 && st.st_ino == target.st_ino);
  int dir = open(TMP, O_RDONLY | O_DIRECTORY);
  result = result * 10 + (syscall(__NR_readlinkat, dir, "link", buffer, sizeof(buffer)) == 6 && memcmp(buffer, "target", 6) == 0);
  int listed = 0;
  lstat(TMP "link", &st);
  DIR *entries = opendir(TMP);
  for (struct dirent *entry; (entry = readdir(entries)) != NULL;) {
    listed += strcmp(entry->d_name, "link") == 0 && entry->d_type == DT_LNK && entry->d_ino == st.st_ino;
    listed += strcmp(entry->d_name, "target") == 0 && entry->d_type == DT_REG && entry->d_ino == target.st_ino;
  }
  closedir(entries);
  return result * 10 + (listed == 2);
}

static int link_of(int fd, const char *expected) {
  char path[32], buffer[128];
  snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
  int length = readlink(path, buffer, sizeof(buffer));
  return length == (int) strlen(expected) && memcmp(buffer, expected, length) == 0;
}

// Where the links of the process in /proc lead to.
int process_links() {
  int fd = create(TMP "process_links", "", 0600);
  int result = link_of(fd, TMP "process_links");
  int fds[2];
  pipe(fds);
  struct stat st;
  char expected[64];
  fstat(fds[0], &st);
  snprintf(expected, sizeof(expected), "pipe:[%lld]", (long long) st.st_ino);
  result = result * 10 + (st.st_mode == (S_IFIFO | 0600) && link_of(fds[0], expected) && link_of(fds[1], expected));
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  fstat(sock, &st);
  snprintf(expected, sizeof(expected), "socket:[%lld]", (long long) st.st_ino);
  result = result * 10 + (st.st_mode == (S_IFSOCK | 0777) && link_of(sock, expected));
  result = result * 10 + link_of(epoll_create(1), "anon_inode:[eventpoll]");
  result = result * 10 + link_of(open("/dev/zero", O_RDONLY), "/dev/zero");
  char buffer[8];
  result = result * 10 + (readlink("/proc/self/root", buffer, sizeof(buffer)) == 1 && buffer[0] == '/');
  return result * 10 + failed(readlink("/proc/self/fd/1000", buffer, sizeof(buffer)), ENOENT);
}

static int has_text(const char *path, const char *text) {
  char buffer[100];
  int fd = open(path, O_RDONLY);
  int count = read(fd, buffer, sizeof(buffer));
  close(fd);
  return count == (int) strlen(text) && memcmp(buffer, text, count) == 0;
}

static sem_t started, renamed;
static pid_t thread_id;

static void *named_thread(void *arg) {
  thread_id = syscall(SYS_gettid);
  sem_post(&started);
  sem_wait(&renamed);
  char name[16];
  return prctl(PR_GET_NAME, name) == 0 && strcmp(name, "worker") == 0 ? arg : NULL;
}

int thread_names() {
  char name[16], path[64];
  int result = prctl(PR_SET_NAME, "a name that is too long") == 0 && prctl(PR_GET_NAME, name) == 0 && strcmp(name, "a name that is ") == 0;
  result = result * 10 + has_text("/proc/self/comm", "a name that is \n");
  sem_init(&started, 0, 0);
  sem_init(&renamed, 0, 0);
  pthread_t thread;
  pthread_create(&thread, NULL, named_thread, &thread);
  sem_wait(&started);
  snprintf(path, sizeof(path), "/proc/self/task/%d/comm", thread_id);
  result = result * 10 + has_text(path, "a name that is \n"); // that of the thread which started it
  result = result * 10 + (pthread_setname_np(thread, "worker") == 0 && has_text(path, "worker\n"));
  sem_post(&renamed);
  void *seen = NULL;
  pthread_join(thread, &seen);
  result = result * 10 + (seen == &thread && has_text("/proc/self/comm", "a name that is \n"));
  return result * 10 + failed(open("/proc/self/task/1000000/comm", O_RDONLY), ENOENT);
}

int process_stat() {
  prctl(PR_SET_NAME, "a (name) R");
  char buffer[1000];
  int fd = open("/proc/self/stat", O_RDONLY);
  int count = read(fd, buffer, sizeof(buffer) - 1);
  close(fd);
  buffer[count] = 0;
  char *end = strrchr(buffer, ')');
  int result = atoi(buffer) == getpid() && strstr(buffer, " (a (name) R) ") + 13 == end + 1;
  char state;
  int parent, threads, fields = 3;
  unsigned long stack;
  result = result * 10 + (sscanf(end + 1, " %c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %d %*d %*u %*u %*d %*u %*u %*u %lu",
      &state, &parent, &threads, &stack) == 4 && state == 'R' && parent == getppid() && threads >= 1);
  result = result * 10 + (stack > (uintptr_t) &state && stack - (uintptr_t) &state < 8 << 20); // where it starts
  for (char *c = end + 3; *c != 0; c++) {
    fields += *c == ' ';
  }
  struct utsname name;
  uname(&name);
  return result * 10 + (fields == (strncmp(name.release, "3.4.", 4) == 0 ? 47 : 52) && buffer[count - 1] == '\n');
}

int cpu_affinity() {
  cpu_set_t all, one, set;
  int result = sched_getaffinity(0, sizeof(all), &all) == 0 && CPU_COUNT(&all) >= 1;
  CPU_ZERO(&one);
  for (int cpu = 0; CPU_COUNT(&one) == 0; cpu++) {
    if (CPU_ISSET(cpu, &all)) {
      CPU_SET(cpu, &one);
    }
  }
  result = result * 10 + (sched_setaffinity(0, sizeof(one), &one) == 0 && sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_EQUAL(&set, &one));
  CPU_ZERO(&set);
  result = result * 10 + failed(sched_setaffinity(0, sizeof(set), &set), EINVAL);
  return result * 10 + (sched_setaffinity(0, sizeof(all), &all) == 0 && sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_EQUAL(&set, &all));
}

#ifndef SYS_renameat2
#define SYS_renameat2 __NR_renameat2
#endif
#define NOREPLACE 1

int rename_no_replace() {
  close(create(TMP "no_replace", "1", 0600));
  close(create(TMP "replaced", "2", 0600));
  int result = failed(syscall(SYS_renameat2, AT_FDCWD, TMP "no_replace", AT_FDCWD, TMP "replaced", NOREPLACE), EEXIST) && has_text(TMP "replaced", "2");
  result = result * 10 + (syscall(SYS_renameat2, AT_FDCWD, TMP "no_replace", AT_FDCWD, TMP "replaced", 0) == 0 && has_text(TMP "replaced", "1"));
  unlink(TMP "no_replace");
  return result * 10 + (syscall(SYS_renameat2, AT_FDCWD, TMP "replaced", AT_FDCWD, TMP "no_replace", NOREPLACE) == 0 && has_text(TMP "no_replace", "1"));
}

int device_file() {
  struct stat st;
  int result = stat("/dev/null", &st) == 0 && st.st_mode == (S_IFCHR | 0666);
  return result * 10 + (access("/dev/urandom", R_OK) == 0 && failed(access("/dev/missing", F_OK), ENOENT));
}

#ifdef MAIN
#define RUN(name) printf("%s %d\n", #name, name())

int main() {
  RUN(file_mode);
  RUN(file_owner);
  RUN(file_number);
  RUN(directory_number);
  RUN(file_blocks);
  RUN(file_times);
  RUN(delete_errors);
  RUN(create_errors);
  RUN(rename_errors);
  RUN(directory_calls);
  RUN(access_mode);
  RUN(status_flags);
  RUN(empty_file);
  RUN(delete_new_file);
  RUN(map_and_rename);
  RUN(allocate_file);
  RUN(large_file);
  symlink("target", TMP "link");
  RUN(read_link);
  RUN(process_links);
  RUN(thread_names);
  RUN(process_stat);
  RUN(cpu_affinity);
  RUN(rename_no_replace);
  RUN(device_file);
  RUN(refused_by_mode);
  return 0;
}
#endif
