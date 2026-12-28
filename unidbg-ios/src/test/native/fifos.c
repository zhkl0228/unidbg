// Named pipes. Each function returns 0, or the line that does not have the value. On macOS those that main calls give 0 as well.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>

#include "io_test.h"

#define VFIFO 7 // from sys/vnode.h
#define DIR_PATH "/tmp/"
#define PATH DIR_PATH "unidbg_fifo"
#define OTHER_PATH DIR_PATH "unidbg_other_fifo"
#define FAILS(expected, call) CHECK((errno = 0, (call) == -1 && errno == (expected)))

static int make(void) {
  unlink(PATH);
  unlink(OTHER_PATH);
  return mkfifo(PATH, 0640);
}

static int entry_type(const char *name) {
  DIR *directory = opendir(DIR_PATH);
  int type = -1;
  for (struct dirent *entry; (entry = readdir(directory)) != NULL; ) {
    if (strcmp(entry->d_name, name) == 0) {
      type = entry->d_type;
    }
  }
  closedir(directory);
  return type;
}

API int file_of_fifo(void) {
  struct stat status, opened;
  umask(022);
  CHECK(make() == 0);
  FAILS(EEXIST, mkfifo(PATH, 0600));
  FAILS(EEXIST, mkdir(PATH, 0700));
  FAILS(EEXIST, open(PATH, O_CREAT | O_EXCL | O_RDWR, 0600));
  CHECK(lstat(PATH, &status) == 0 && status.st_mode == (S_IFIFO | 0640) && status.st_size == 0 && status.st_nlink == 1);
  CHECK(entry_type("unidbg_fifo") == DT_FIFO);
  CHECK(access(PATH, F_OK) == 0 && chmod(PATH, 0600) == 0);
  CHECK(mknod(OTHER_PATH, S_IFIFO | 0666, 0) == 0);
  CHECK(stat(OTHER_PATH, &status) == 0 && status.st_mode == (S_IFIFO | 0644) && unlink(OTHER_PATH) == 0);
  int fd = open(PATH, O_RDWR);
  CHECK(fd >= 0 && fstat(fd, &opened) == 0 && opened.st_mode == (S_IFIFO | 0600));
  CHECK(stat(PATH, &status) == 0 && status.st_ino == opened.st_ino && status.st_dev == opened.st_dev);
  CHECK(write(fd, "hello", 5) == 5 && fstat(fd, &opened) == 0 && opened.st_size == 0);
  FAILS(ESPIPE, lseek(fd, 0, SEEK_CUR));
  FAILS(ESPIPE, pread(fd, &status, 1, 0));
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_OBJTYPE};
  struct { unsigned length, type; } attributes;
  char path[1024];
  CHECK(getattrlist(PATH, &list, &attributes, sizeof(attributes), 0) == 0 && attributes.type == VFIFO);
  CHECK(fcntl(fd, F_GETPATH, path) == 0 && strcmp(path + strlen(path) - strlen(PATH), PATH) == 0);
  FAILS(EINVAL, truncate(PATH, 0));
  FAILS(ENOTDIR, open(PATH "/x", O_RDONLY));
  CHECK(link(PATH, OTHER_PATH) == 0 && stat(OTHER_PATH, &status) == 0 && status.st_nlink == 2 && status.st_ino == opened.st_ino);
  CHECK(unlink(PATH) == 0 && close(fd) == 0 && unlink(OTHER_PATH) == 0);
  FAILS(ENOENT, stat(OTHER_PATH, &status));
  return 0;
}

API int without_waiting(void) {
  char buffer[16];
  CHECK(make() == 0);
  signal(SIGPIPE, SIG_IGN);
  FAILS(ENXIO, open(PATH, O_WRONLY | O_NONBLOCK));
  int in = open(PATH, O_RDONLY | O_NONBLOCK);
  CHECK(in >= 0 && read(in, buffer, 16) == 0); // nobody writes
  struct pollfd ready = {.fd = in, .events = POLLIN};
  CHECK(poll(&ready, 1, 0) == 0);              // but it is not the end, as nobody did yet
  int out = open(PATH, O_WRONLY | O_NONBLOCK);
  CHECK(out >= 0);
  FAILS(EAGAIN, read(in, buffer, 16));
  CHECK(poll(&ready, 1, 0) == 0);
  CHECK(write(out, "hello", 5) == 5 && poll(&ready, 1, 0) == 1 && ready.revents == POLLIN);
  int available = 0;
  CHECK(ioctl(in, FIONREAD, &available) == 0 && available == 5);
  CHECK(read(in, buffer, 2) == 2 && memcmp(buffer, "he", 2) == 0);
  CHECK(close(out) == 0 && poll(&ready, 1, 0) == 1 && (ready.revents & POLLIN));
  CHECK(read(in, buffer, 16) == 3 && memcmp(buffer, "llo", 3) == 0 && read(in, buffer, 16) == 0);
  CHECK((out = open(PATH, O_WRONLY)) >= 0 && poll(&ready, 1, 0) == 0); // another writer, so it goes on
  FAILS(EAGAIN, read(in, buffer, 16));
  CHECK(write(out, "x", 1) == 1 && close(in) == 0);
  struct pollfd space = {.fd = out, .events = POLLOUT};
  CHECK(poll(&space, 1, 0) == 1);
  FAILS(EPIPE, write(out, "y", 1));
  CHECK((in = open(PATH, O_RDONLY)) >= 0 && read(in, buffer, 16) == 1 && buffer[0] == 'x'); // the writer has kept it
  CHECK(write(out, "z", 1) == 1 && close(in) == 0 && close(out) == 0);
  CHECK((in = open(PATH, O_RDONLY | O_NONBLOCK)) >= 0 && read(in, buffer, 16) == 0); // gone with the last one
  CHECK(close(in) == 0);
  signal(SIGPIPE, SIG_DFL);
  return 0;
}

API int several_ends(void) {
  char buffer[16];
  CHECK(make() == 0);
  int both = open(PATH, O_RDWR | O_NONBLOCK);
  CHECK(both >= 0 && write(both, "abcdef", 6) == 6 && read(both, buffer, 2) == 2);
  struct pollfd ready = {.fd = both, .events = POLLIN | POLLOUT};
  CHECK(poll(&ready, 1, 0) == 1 && ready.revents == (POLLIN | POLLOUT));
  int first = open(PATH, O_RDONLY | O_NONBLOCK), second = open(PATH, O_RDONLY), copy = dup(first);
  CHECK(read(first, buffer, 1) == 1 && buffer[0] == 'c' && read(second, buffer, 1) == 1 && buffer[0] == 'd');
  CHECK(close(both) == 0 && close(first) == 0 && read(copy, buffer, 16) == 2 && read(copy, buffer, 16) == 0);
  int out = open(PATH, O_WRONLY), other = open(PATH, O_WRONLY | O_APPEND);
  FAILS(EBADF, write(copy, "x", 1));
  FAILS(EBADF, read(out, buffer, 1));
  CHECK(close(out) == 0 && read(copy, buffer, 1) == -1 && errno == EAGAIN);
  CHECK(write(other, "12", 2) == 2 && close(other) == 0 && read(second, buffer, 16) == 2 && read(second, buffer, 16) == 0);
  CHECK(unlink(PATH) == 0 && mkfifo(PATH, 0600) == 0); // another one of the same name
  FAILS(ENXIO, open(PATH, O_WRONLY | O_NONBLOCK));
  CHECK((other = open(PATH, O_RDONLY | O_NONBLOCK)) >= 0 && (out = open(PATH, O_WRONLY)) >= 0 && write(out, "n", 1) == 1);
  CHECK(read(copy, buffer, 1) == 0 && rename(PATH, OTHER_PATH) == 0);
  both = open(OTHER_PATH, O_RDWR);
  CHECK(read(both, buffer, 16) == 1 && buffer[0] == 'n');
  CHECK(close(both) == 0 && close(out) == 0 && close(other) == 0 && close(copy) == 0 && close(second) == 0);
  return 0;
}

static void *write_later(void *arg) {
  usleep(30000);
  int fd = open(PATH, O_WRONLY);
  usleep(30000);
  long written = write(fd, "from thread", 11);
  usleep(30000);
  close(fd);
  return (void *) (fd < 0 ? -1L : written);
}

static void *read_later(void *arg) {
  char buffer[32];
  long count = 0, length;
  usleep(30000);
  int fd = open(PATH, O_RDONLY);
  while ((length = read(fd, buffer, sizeof(buffer))) > 0) {
    count += length;
  }
  close(fd);
  return (void *) (fd < 0 || length != 0 ? -1L : count);
}

static void *open_and_close(void *arg) {
  usleep(30000);
  int fd = open(PATH, O_RDONLY | O_NONBLOCK); // does not wait for the writer, which waits for it
  close(fd);
  return (void *) (long) (fd >= 0);
}

API int with_threads(void) {
  char buffer[32];
  pthread_t thread;
  void *result;
  CHECK(make() == 0);
  CHECK(pthread_create(&thread, NULL, write_later, NULL) == 0);
  int fd = open(PATH, O_RDONLY);
  CHECK(fd >= 0 && read(fd, buffer, 32) == 11 && memcmp(buffer, "from thread", 11) == 0 && read(fd, buffer, 32) == 0);
  CHECK(close(fd) == 0 && pthread_join(thread, &result) == 0 && result == (void *) 11);
  CHECK(pthread_create(&thread, NULL, read_later, NULL) == 0 && (fd = open(PATH, O_WRONLY)) >= 0);
  CHECK(write(fd, data, 200000) == 200000 && close(fd) == 0); // more than fits
  CHECK(pthread_join(thread, &result) == 0 && result == (void *) 200000);
  CHECK(pthread_create(&thread, NULL, open_and_close, NULL) == 0 && (fd = open(PATH, O_WRONLY)) >= 0);
  CHECK(pthread_join(thread, &result) == 0 && result == (void *) 1 && close(fd) == 0);
  return 0;
}

API int interrupted(void) {
  struct sigaction action = {.sa_handler = handle};
  struct itimerval timer = {.it_value = {.tv_usec = 50000}, .it_interval = {.tv_sec = 1}}, none = {}; // again if it comes before the call
  CHECK(make() == 0);
  handled = 0;
  sigaction(SIGALRM, &action, NULL);
  setitimer(ITIMER_REAL, &timer, NULL);
  FAILS(EINTR, open(PATH, O_RDONLY));
  CHECK(handled % 100 == SIGALRM);
  FAILS(ENXIO, open(PATH, O_WRONLY | O_NONBLOCK)); // that reader is gone
  handled = 0;
  setitimer(ITIMER_REAL, &timer, NULL);
  FAILS(EINTR, open(PATH, O_WRONLY));
  setitimer(ITIMER_REAL, &none, NULL);
  int fd = open(PATH, O_RDONLY | O_NONBLOCK);
  char byte;
  CHECK(handled % 100 == SIGALRM && fd >= 0 && read(fd, &byte, 1) == 0 && close(fd) == 0);
  signal(SIGALRM, SIG_DFL);
  return 0;
}

API int events(void) {
  struct kevent event;
  struct timespec now = {0};
  char buffer[4];
  CHECK(make() == 0);
  int in = open(PATH, O_RDONLY | O_NONBLOCK), out = open(PATH, O_WRONLY), queue = kqueue();
  EV_SET(&event, in, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
  CHECK(kevent(queue, &event, 1, NULL, 0, NULL) == 0 && kevent(queue, NULL, 0, &event, 1, &now) == 0);
  CHECK(write(out, "abc", 3) == 3 && kevent(queue, NULL, 0, &event, 1, &now) == 1 && event.data == 3 && event.flags == (EV_ADD | EV_CLEAR));
  CHECK(kevent(queue, NULL, 0, &event, 1, &now) == 0);
  CHECK(read(in, buffer, 1) == 1 && kevent(queue, NULL, 0, &event, 1, &now) == 1 && event.data == 2);
  CHECK(close(queue) == 0 && (queue = kqueue()) >= 0);
  EV_SET(&event, out, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
  CHECK(kevent(queue, &event, 1, NULL, 0, NULL) == 0 && kevent(queue, NULL, 0, &event, 1, &now) == 1 && event.data == 8190);
  CHECK(close(out) == 0 && close(in) == 0 && close(queue) == 0);
  return 0;
}

API int sizes(void) {
  CHECK(make() == 0);
  int in = open(PATH, O_RDONLY | O_NONBLOCK), out = open(PATH, O_WRONLY | O_NONBLOCK), available = 0;
  CHECK(write(out, data, 512) == 512 && write(out, data, 20000) == 7680);
  FAILS(EAGAIN, write(out, data, 1));
  CHECK(ioctl(in, FIONREAD, &available) == 0 && available == 8192 && ioctl(out, FIONREAD, &available) == 0 && available == 0);
  CHECK(read(in, buffer, 400) == 400 && write(out, data, 300) == 300);
  FAILS(EAGAIN, write(out, data, 300)); // a small one is not split
  CHECK(read(in, buffer, 20000) == 8092 && write(out, data, 5000) == 5000 && write(out, data, 5000) == 3192);
  CHECK(close(in) == 0 && close(out) == 0);
  CHECK(pathconf(PATH, _PC_PIPE_BUF) == 512 && pathconf(PATH, _PC_LINK_MAX) == 32767);
  return 0;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(file_of_fifo); RUN(without_waiting); RUN(several_ends); RUN(with_threads); RUN(interrupted); RUN(events); RUN(sizes);
  unlink(PATH);
  unlink(OTHER_PATH);
  return 0;
}
#endif
