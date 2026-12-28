// Named pipes. Each function returns 0, or the line that does not have the value. FifosTest runs them; on Linux, for which this
// file is compiled with -DMAIN, they give 0 as well.
#define _GNU_SOURCE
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
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>

#ifndef DIR_PATH
#define DIR_PATH "/data/local/tmp/"
#endif
#define PATH DIR_PATH "fifo"
#define OTHER_PATH DIR_PATH "other_fifo"

#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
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

int file_of_fifo(void) {
  struct stat status, opened;
  umask(022);
  CHECK(make() == 0);
  FAILS(EEXIST, mkfifo(PATH, 0600));
  FAILS(EEXIST, mkdir(PATH, 0700));
  FAILS(EEXIST, open(PATH, O_CREAT | O_EXCL | O_RDWR, 0600));
  CHECK(lstat(PATH, &status) == 0 && status.st_mode == (S_IFIFO | 0640) && status.st_size == 0 && status.st_nlink == 1);
  CHECK(entry_type("fifo") == DT_FIFO);
  CHECK(access(PATH, F_OK) == 0 && chmod(PATH, 0600) == 0);
  CHECK(syscall(__NR_mknodat, AT_FDCWD, OTHER_PATH, S_IFIFO | 0666, 0) == 0);
  CHECK(stat(OTHER_PATH, &status) == 0 && status.st_mode == (S_IFIFO | 0644) && unlink(OTHER_PATH) == 0);
  int fd = open(PATH, O_RDWR);
  CHECK(fd >= 0 && fstat(fd, &opened) == 0 && opened.st_mode == (S_IFIFO | 0600));
  CHECK(stat(PATH, &status) == 0 && status.st_ino == opened.st_ino && status.st_dev == opened.st_dev);
  CHECK(write(fd, "hello", 5) == 5 && fstat(fd, &opened) == 0 && opened.st_size == 0);
  FAILS(ESPIPE, lseek(fd, 0, SEEK_CUR));
  FAILS(EINVAL, ftruncate(fd, 0));
  FAILS(EINVAL, truncate(PATH, 0));
  FAILS(ENOTDIR, open(PATH "/x", O_RDONLY));
  CHECK(link(PATH, OTHER_PATH) == 0 && stat(OTHER_PATH, &status) == 0 && status.st_nlink == 2 && status.st_ino == opened.st_ino);
  CHECK(unlink(PATH) == 0 && close(fd) == 0 && unlink(OTHER_PATH) == 0);
  FAILS(ENOENT, stat(OTHER_PATH, &status));
  return 0;
}

int without_waiting(void) {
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
  CHECK(close(out) == 0 && poll(&ready, 1, 0) == 1 && ready.revents == (POLLIN | POLLHUP));
  CHECK(read(in, buffer, 16) == 3 && memcmp(buffer, "llo", 3) == 0 && read(in, buffer, 16) == 0);
  CHECK(poll(&ready, 1, 0) == 1 && ready.revents == POLLHUP);
  CHECK((out = open(PATH, O_WRONLY)) >= 0 && poll(&ready, 1, 0) == 0); // another writer, so it goes on
  FAILS(EAGAIN, read(in, buffer, 16));
  CHECK(write(out, "x", 1) == 1 && close(in) == 0);
  struct pollfd space = {.fd = out, .events = POLLOUT};
  CHECK(poll(&space, 1, 0) == 1 && space.revents == (POLLOUT | POLLERR));
  FAILS(EPIPE, write(out, "y", 1));
  CHECK((in = open(PATH, O_RDONLY)) >= 0 && read(in, buffer, 16) == 1 && buffer[0] == 'x'); // the writer has kept it
  CHECK(write(out, "z", 1) == 1 && close(in) == 0 && close(out) == 0);
  CHECK((in = open(PATH, O_RDONLY | O_NONBLOCK)) >= 0 && read(in, buffer, 16) == 0); // gone with the last one
  CHECK(close(in) == 0);
  signal(SIGPIPE, SIG_DFL);
  return 0;
}

int several_ends(void) {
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

int with_threads(void) {
  char buffer[32];
  pthread_t thread;
  void *result;
  static char data[200000];
  CHECK(make() == 0);
  CHECK(pthread_create(&thread, NULL, write_later, NULL) == 0);
  int fd = open(PATH, O_RDONLY);
  CHECK(fd >= 0 && read(fd, buffer, 32) == 11 && memcmp(buffer, "from thread", 11) == 0 && read(fd, buffer, 32) == 0);
  CHECK(close(fd) == 0 && pthread_join(thread, &result) == 0 && result == (void *) 11);
  CHECK(pthread_create(&thread, NULL, read_later, NULL) == 0 && (fd = open(PATH, O_WRONLY)) >= 0);
  CHECK(write(fd, data, sizeof(data)) == sizeof(data) && close(fd) == 0); // more than fits
  CHECK(pthread_join(thread, &result) == 0 && result == (void *) sizeof(data));
  CHECK(pthread_create(&thread, NULL, open_and_close, NULL) == 0 && (fd = open(PATH, O_WRONLY)) >= 0);
  CHECK(pthread_join(thread, &result) == 0 && result == (void *) 1 && close(fd) == 0);
  return 0;
}

static volatile int handled;

static void handle(int number) {
  handled++;
}

int interrupted(void) {
  struct sigaction action = {.sa_handler = handle};
  struct itimerval timer = {.it_value = {.tv_usec = 50000}, .it_interval = {.tv_sec = 1}}, none = {}; // again if it comes before the call
  CHECK(make() == 0);
  handled = 0;
  sigaction(SIGALRM, &action, NULL);
  setitimer(ITIMER_REAL, &timer, NULL);
  FAILS(EINTR, open(PATH, O_RDONLY));
  CHECK(handled > 0);
  FAILS(ENXIO, open(PATH, O_WRONLY | O_NONBLOCK)); // that reader is gone
  handled = 0;
  setitimer(ITIMER_REAL, &timer, NULL);
  FAILS(EINTR, open(PATH, O_WRONLY));
  setitimer(ITIMER_REAL, &none, NULL);
  int fd = open(PATH, O_RDONLY | O_NONBLOCK);
  char byte;
  CHECK(handled > 0 && fd >= 0 && read(fd, &byte, 1) == 0 && close(fd) == 0);
  signal(SIGALRM, SIG_DFL);
  return 0;
}

int events(void) {
  struct epoll_event event = {.events = EPOLLIN | EPOLLET, .data = {.fd = 7}}, ready;
  char buffer[4];
  CHECK(make() == 0);
  int in = open(PATH, O_RDONLY | O_NONBLOCK), out = open(PATH, O_WRONLY), queue = epoll_create(1);
  CHECK(epoll_ctl(queue, EPOLL_CTL_ADD, in, &event) == 0 && epoll_wait(queue, &ready, 1, 0) == 0);
  CHECK(write(out, "ab", 2) == 2 && epoll_wait(queue, &ready, 1, 0) == 1 && ready.events == EPOLLIN && ready.data.fd == 7);
  CHECK(read(in, buffer, 1) == 1 && epoll_wait(queue, &ready, 1, 0) == 0);
  CHECK(close(out) == 0 && epoll_wait(queue, &ready, 1, 0) == 1 && ready.events == (EPOLLIN | EPOLLHUP));
  CHECK(read(in, buffer, 1) == 1 && epoll_wait(queue, &ready, 1, 0) == 0);
  CHECK((out = open(PATH, O_WRONLY)) >= 0 && write(out, "c", 1) == 1);
  CHECK(epoll_wait(queue, &ready, 1, 0) == 1 && ready.events == EPOLLIN);
  CHECK(close(out) == 0 && close(in) == 0 && close(queue) == 0);
  return 0;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(file_of_fifo); RUN(without_waiting); RUN(several_ends); RUN(with_threads); RUN(interrupted); RUN(events);
  return 0;
}
#endif
