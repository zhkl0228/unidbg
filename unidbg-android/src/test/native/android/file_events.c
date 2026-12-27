// What inotify tells about files. Every function gives a number whose digits tell what happened; FileEventsTest expects what Linux
// gives, for which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/xattr.h>

#ifndef IN_MASK_CREATE
#define IN_MASK_CREATE 0x10000000
#endif

#define DIR_PATH "/data/local/tmp/events/"
#define EVERYTHING IN_ALL_EVENTS

// The oldest C library has no functions for these.
static int make_inotify(int flags) {
  return syscall(__NR_inotify_init1, flags);
}

static int allocate(int fd, int length) {
#ifdef __arm__
  return syscall(__NR_fallocate, fd, 0, 0, 0, length, 0); // two registers for each number of 64 bits
#else
  return syscall(__NR_fallocate, fd, 0, 0L, (long) length);
#endif
}

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static const struct { uint32_t mask; const char *name; } NAMES[] = {
  {IN_ACCESS, "access"}, {IN_MODIFY, "modify"}, {IN_ATTRIB, "attrib"}, {IN_CLOSE_WRITE, "close_write"}, {IN_CLOSE_NOWRITE, "close"},
  {IN_OPEN, "open"}, {IN_MOVED_FROM, "from"}, {IN_MOVED_TO, "to"}, {IN_CREATE, "create"}, {IN_DELETE, "delete"},
  {IN_DELETE_SELF, "delete_self"}, {IN_MOVE_SELF, "move_self"}, {IN_IGNORED, "ignored"}, {IN_ISDIR, "dir"},
};

static uint32_t cookies[2]; // of the last IN_MOVED_FROM and IN_MOVED_TO

// All events that wait, each as watch:event:name, the directories with "+dir".
static char *describe(int fd) {
  static char text[1000];
  char buffer[2000] __attribute__((aligned(8)));
  char *end = text;
  *end = 0;
  long size = read(fd, buffer, sizeof(buffer));
  for (char *p = buffer; size > 0 && p < buffer + size;) {
    struct inotify_event *event = (struct inotify_event *) p;
    if (end != text) *end++ = ' ';
    end += sprintf(end, "%d", event->wd);
    for (unsigned i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++) {
      if (event->mask & NAMES[i].mask) end += sprintf(end, "%c%s", NAMES[i].mask == IN_ISDIR ? '+' : ':', NAMES[i].name);
    }
    if (event->len > 0) end += sprintf(end, ":%s", event->name);
    if (event->mask & IN_MOVED_FROM) cookies[0] = event->cookie;
    if (event->mask & IN_MOVED_TO) cookies[1] = event->cookie;
    p += sizeof(struct inotify_event) + event->len;
  }
  return text;
}

static int has_events(int fd, const char *expected) {
  char *text = describe(fd);
  int same = strcmp(text, expected) == 0;
  if (!same) printf("expected \"%s\"\n but was \"%s\"\n", expected, text);
  return same;
}

static void clean() {
  static const char *names[] = {"file", "other", "moved", "link", "deep/file", "deep/moved"};
  for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    char path[100];
    sprintf(path, DIR_PATH "%s", names[i]);
    unlink(path);
  }
  rmdir(DIR_PATH "deep");
  rmdir(DIR_PATH "deeper");
  rmdir(DIR_PATH "deeper");
  mkdir(DIR_PATH, 0755);
}

static void make_file(const char *path) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  write(fd, "0123456789", 10);
  close(fd);
}

int one_file() {
  clean();
  make_file(DIR_PATH "file");
  int fd = make_inotify(IN_NONBLOCK | IN_CLOEXEC);
  int watch = inotify_add_watch(fd, DIR_PATH "file", EVERYTHING);
  char buffer[20];
  int result = fd >= 0 && watch == 1 && fcntl(fd, F_GETFD) == FD_CLOEXEC && failed(read(fd, buffer, sizeof(buffer)), EAGAIN);
  int file = open(DIR_PATH "file", O_RDWR);
  read(file, buffer, 4);
  read(file, buffer, 4); // the same once more is told once
  write(file, "x", 1);
  pread(file, buffer, 1, 0);
  pwrite(file, "y", 1, 0);
  read(file, buffer, 10);
  read(file, buffer, 10); // nothing left
  close(file);
  result = result * 10 + has_events(fd, "1:open 1:access 1:modify 1:access 1:modify 1:access 1:close_write");
  file = open(DIR_PATH "file", O_RDONLY);
  int copy = dup(file);
  close(file);
  result = result * 10 + has_events(fd, "1:open");
  close(copy);
  result = result * 10 + has_events(fd, "1:close");
  truncate(DIR_PATH "file", 3);
  result = result * 10 + has_events(fd, "1:modify");
  chmod(DIR_PATH "file", 0600);
  chown(DIR_PATH "file", getuid(), getgid());
  result = result * 10 + has_events(fd, "1:attrib");
  file = open(DIR_PATH "file", O_RDWR);
  ftruncate(file, 5);
  describe(fd);
  struct timespec both[2] = {{1000, 0}, {1000, 0}}, modified[2] = {{0, UTIME_OMIT}, {1000, 0}}, accessed[2] = {{1000, 0}, {0, UTIME_OMIT}};
  futimens(file, both);
  futimens(file, modified);
  futimens(file, accessed);
  result = result * 10 + has_events(fd, "1:attrib 1:modify 1:access");
  close(file);
  close(fd);
  return result;
}

int directory() {
  clean();
  int fd = make_inotify(IN_NONBLOCK);
  int watch = inotify_add_watch(fd, DIR_PATH, EVERYTHING);
  int file = open(DIR_PATH "file", O_WRONLY | O_CREAT, 0644);
  write(file, "0123456789", 10);
  close(file);
  int result = watch == 1 && has_events(fd, "1:create:file 1:open:file 1:modify:file 1:close_write:file");
  mkdir(DIR_PATH "deep", 0755);
  symlink("file", DIR_PATH "link");
  link(DIR_PATH "file", DIR_PATH "other");
  // a new name changes the file, of which the directory is not told
  result = result * 10 + has_events(fd, "1:create+dir:deep 1:create:link 1:create:other");
  chmod(DIR_PATH "file", 0600);
  chmod(DIR_PATH "deep", 0700);
  result = result * 10 + has_events(fd, "1:attrib:file 1:attrib+dir:deep");
  rename(DIR_PATH "file", DIR_PATH "moved");
  result = result * 10 + (has_events(fd, "1:from:file 1:to:moved") && cookies[0] != 0 && cookies[0] == cookies[1]);
  rename(DIR_PATH "moved", DIR_PATH "deep/moved");
  uint32_t before = cookies[0];
  result = result * 10 + (has_events(fd, "1:from:moved") && cookies[0] != before);
  rename(DIR_PATH "deep/moved", DIR_PATH "file");
  result = result * 10 + has_events(fd, "1:to:file");
  unlink(DIR_PATH "link");
  unlink(DIR_PATH "file");
  rmdir(DIR_PATH "deep");
  result = result * 10 + has_events(fd, "1:delete:link 1:delete:file 1:delete+dir:deep");
  DIR *dir = opendir(DIR_PATH);
  while (readdir(dir) != NULL);
  closedir(dir);
  result = result * 10 + has_events(fd, "1:open+dir 1:access+dir 1:close+dir");
  close(fd);
  return result;
}

int both() {
  clean();
  make_file(DIR_PATH "file");
  int fd = make_inotify(IN_NONBLOCK);
  int first = inotify_add_watch(fd, DIR_PATH, IN_OPEN | IN_CLOSE | IN_ATTRIB | IN_DELETE), second = inotify_add_watch(fd, DIR_PATH "file", EVERYTHING);
  close(open(DIR_PATH "file", O_RDONLY));
  int result = first == 1 && second == 2 && has_events(fd, "1:open:file 2:open 1:close:file 2:close");
  chmod(DIR_PATH "file", 0600);
  result = result * 10 + has_events(fd, "1:attrib:file 2:attrib");
  link(DIR_PATH "file", DIR_PATH "other");
  unlink(DIR_PATH "file");
  result = result * 10 + has_events(fd, "2:attrib 1:delete:file");
  unlink(DIR_PATH "other");
  result = result * 10 + has_events(fd, "2:attrib 2:delete_self 2:ignored 1:delete:other");
  result = result * 10 + failed(inotify_rm_watch(fd, second), EINVAL);
  close(fd);
  return result;
}

int deleted_later() {
  clean();
  make_file(DIR_PATH "file");
  int fd = make_inotify(IN_NONBLOCK);
  int file = open(DIR_PATH "file", O_RDONLY);
  inotify_add_watch(fd, DIR_PATH "file", EVERYTHING);
  unlink(DIR_PATH "file");
  int result = has_events(fd, "1:attrib");
  close(file); // only now it is gone
  result = result * 10 + has_events(fd, "1:close 1:delete_self 1:ignored");
  // its directory is told what happens to it without a name, unless it asks not to be
  make_file(DIR_PATH "file");
  inotify_add_watch(fd, DIR_PATH, EVERYTHING);
  file = open(DIR_PATH "file", O_RDWR);
  unlink(DIR_PATH "file");
  write(file, "x", 1);
  result = result * 10 + has_events(fd, "2:open:file 2:delete:file 2:modify:file");
  inotify_add_watch(fd, DIR_PATH, EVERYTHING | IN_EXCL_UNLINK);
  close(file);
  result = result * 10 + has_events(fd, "");
  close(fd);
  return result;
}

int renamed() {
  clean();
  make_file(DIR_PATH "file");
  make_file(DIR_PATH "other");
  mkdir(DIR_PATH "deep", 0755);
  int fd = make_inotify(IN_NONBLOCK);
  inotify_add_watch(fd, DIR_PATH, EVERYTHING);
  inotify_add_watch(fd, DIR_PATH "file", EVERYTHING);
  inotify_add_watch(fd, DIR_PATH "other", EVERYTHING);
  rename(DIR_PATH "file", DIR_PATH "other");
  int result = has_events(fd, "1:from:file 1:to:other 3:attrib 2:move_self 3:delete_self 3:ignored");
  close(open(DIR_PATH "other", O_RDONLY)); // the watch went along
  result = result * 10 + has_events(fd, "1:open:other 2:open 1:close:other 2:close");
  int deep = inotify_add_watch(fd, DIR_PATH "deep", EVERYTHING);
  rename(DIR_PATH "deep", DIR_PATH "deeper");
  result = result * 10 + (deep == 4 && has_events(fd, "1:from+dir:deep 1:to+dir:deeper 4:move_self"));
  make_file(DIR_PATH "deeper/file");
  result = result * 10 + has_events(fd, "4:create:file 4:open:file 4:modify:file 4:close_write:file");
  unlink(DIR_PATH "deeper/file");
  rmdir(DIR_PATH "deeper");
  result = result * 10 + has_events(fd, "4:delete:file 4:delete_self 4:ignored 1:delete+dir:deeper");
  close(fd);
  return result;
}

// Calls that do not name the file, and those that change more than its content.
int other_calls() {
  clean();
  make_file(DIR_PATH "file");
  make_file(DIR_PATH "other");
  int fd = make_inotify(IN_NONBLOCK);
  inotify_add_watch(fd, DIR_PATH "file", EVERYTHING);
  int file = open(DIR_PATH "file", O_WRONLY | O_TRUNC), other = open(DIR_PATH "other", O_RDWR);
  // newer kernels tell of the opening first
  char *text = describe(fd);
  int result = strcmp(text, "1:modify 1:open") == 0 || strcmp(text, "1:open 1:modify") == 0;
  allocate(file, 100);
  result = result * 10 + has_events(fd, "1:modify");
  fsetxattr(file, "user.unidbg", "x", 1, 0);
  result = result * 10 + has_events(fd, "1:attrib");
  struct stat stat;
  fstat(file, &stat);
  close(open(DIR_PATH "file", O_PATH));
  access(DIR_PATH "file", R_OK);
  result = result * 10 + has_events(fd, "");
  struct iovec vector = {"ab", 2};
  writev(file, &vector, 1);
  sendfile(file, other, NULL, 5);
  close(other);
  result = result * 10 + has_events(fd, "1:modify");
  close(file);
  close(fd);
  return result;
}

int options() {
  clean();
  make_file(DIR_PATH "file");
  symlink("file", DIR_PATH "link");
  int fd = make_inotify(IN_NONBLOCK);
  int first = inotify_add_watch(fd, DIR_PATH "file", IN_OPEN), again = inotify_add_watch(fd, DIR_PATH "link", IN_CLOSE | IN_MASK_ADD);
  close(open(DIR_PATH "file", O_RDONLY));
  int result = first == 1 && again == 1 && has_events(fd, "1:open 1:close");
  result = result * 10 + (inotify_add_watch(fd, DIR_PATH "file", IN_ACCESS) == 1 && close(open(DIR_PATH "file", O_RDONLY)) == 0 && has_events(fd, ""));
  int link = inotify_add_watch(fd, DIR_PATH "link", IN_ATTRIB | IN_DELETE_SELF | IN_DONT_FOLLOW);
  unlink(DIR_PATH "link");
  result = result * 10 + (link == 2 && has_events(fd, "2:attrib 2:delete_self 2:ignored"));
  int once = inotify_add_watch(fd, DIR_PATH "file", IN_OPEN | IN_ONESHOT);
  close(open(DIR_PATH "file", O_RDONLY));
  close(open(DIR_PATH "file", O_RDONLY));
  result = result * 10 + (once == 1 && has_events(fd, "1:open 1:ignored"));
  int third = inotify_add_watch(fd, DIR_PATH "file", IN_OPEN); // numbers are not given again
  result = result * 10 + (third == 3 && inotify_rm_watch(fd, third) == 0 && has_events(fd, "3:ignored") && failed(inotify_rm_watch(fd, third), EINVAL));
  result = result * 10 + (failed(inotify_add_watch(fd, DIR_PATH "file", IN_OPEN | IN_ONLYDIR), ENOTDIR) && failed(inotify_add_watch(fd, DIR_PATH "no_file", IN_OPEN), ENOENT)
      && failed(inotify_add_watch(fd, DIR_PATH "file", 0), EINVAL) && failed(inotify_add_watch(0, DIR_PATH "file", IN_OPEN), EINVAL) && failed(inotify_add_watch(999, DIR_PATH "file", IN_OPEN), EBADF)
      && failed(make_inotify(1), EINVAL) && failed(inotify_rm_watch(999, 1), EBADF));
  close(fd);
  return result;
}

int reading() {
  clean();
  make_file(DIR_PATH "file");
  int fd = make_inotify(IN_NONBLOCK), available = -1;
  char buffer[100] __attribute__((aligned(8)));
  struct inotify_event *event = (struct inotify_event *) buffer;
  inotify_add_watch(fd, DIR_PATH, IN_OPEN | IN_CLOSE);
  struct pollfd poller = {fd, POLLIN, 0};
  int result = poll(&poller, 1, 0) == 0 && ioctl(fd, FIONREAD, &available) == 0 && available == 0;
  close(open(DIR_PATH "file", O_RDONLY));
  // a name has zeros after it up to a multiple of 16 bytes
  result = result * 10 + (poll(&poller, 1, 0) == 1 && poller.revents == POLLIN && ioctl(fd, FIONREAD, &available) == 0 && available == 64);
  result = result * 10 + (failed(read(fd, buffer, 31), EINVAL) && read(fd, buffer, 63) == 32 && event->len == 16 && event->cookie == 0 && event->mask == IN_OPEN && event->wd == 1);
  result = result * 10 + (read(fd, buffer, 32) == 32 && event->mask == IN_CLOSE_NOWRITE && failed(read(fd, buffer, 100), EAGAIN) && failed(write(fd, "x", 1), EBADF));
  close(fd);
  return result;
}

static void *change_later(void *arg) {
  usleep(20000);
  close(open(DIR_PATH "file", O_RDONLY));
  return NULL;
}

int waiting() {
  clean();
  make_file(DIR_PATH "file");
  int fd = inotify_init();
  char buffer[100] __attribute__((aligned(8)));
  struct inotify_event *event = (struct inotify_event *) buffer;
  inotify_add_watch(fd, DIR_PATH "file", IN_OPEN);
  pthread_t thread;
  pthread_create(&thread, NULL, change_later, NULL);
  int result = read(fd, buffer, sizeof(buffer)) == 16 && event->mask == IN_OPEN && event->len == 0;
  pthread_join(thread, NULL);
  close(fd);
  return result;
}

// What libraries that protect themselves do: they watch files of their own process.
int own_process() {
  int fd = make_inotify(IN_NONBLOCK);
  char buffer[100];
  int watch = inotify_add_watch(fd, "/proc/self/maps", IN_OPEN | IN_ACCESS | IN_CLOSE);
  int file = open("/proc/self/maps", O_RDONLY);
  int result = watch == 1 && read(file, buffer, sizeof(buffer)) > 0;
  close(file);
  result = result * 10 + has_events(fd, "1:open 1:access 1:close");
  close(fd);
  return result;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(one_file); RUN(directory); RUN(both); RUN(deleted_later); RUN(renamed); RUN(other_calls); RUN(options); RUN(reading); RUN(waiting); RUN(own_process);
  return 0;
}
#endif
