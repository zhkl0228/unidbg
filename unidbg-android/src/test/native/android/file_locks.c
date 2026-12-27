// The locks of files, for FileLocksTest. A function returns 0, or the line of what was wrong. What is expected follows from
// fs/locks.c and fs/fcntl.c of Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef F_OFD_GETLK
#define F_OFD_GETLK 36
#define F_OFD_SETLK 37
#define F_OFD_SETLKW 38
#endif

// 32-bit code has two kinds of each command, which are the same in 64-bit code
#ifdef __arm__
#define CALL_FCNTL __NR_fcntl64
#define GET_LOCK 12
#define SET_LOCK 13
#define WAIT_LOCK 14
typedef struct flock64 lock_t;
#else
#define CALL_FCNTL __NR_fcntl
#define GET_LOCK F_GETLK
#define SET_LOCK F_SETLK
#define WAIT_LOCK F_SETLKW
typedef struct flock lock_t;
#endif

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define CALL(call) (errno = 0, result_of(call)) // the result, or the negative errno
#define EXPECT(expected, call) CHECK(CALL(call) == (expected))

#define PATH "/data/local/tmp/unidbg_file_locks"
#define LARGE 0x100000000LL

static long result_of(long ret) {
  return ret == -1 ? -errno : ret;
}

static int open_file(int flags) {
  return open(PATH, flags | O_CREAT, 0644);
}

// Without what a test that failed has left
static int open_new_file() {
  unlink(PATH);
  return open_file(O_RDWR);
}

static long set_lock(int fd, int cmd, int type, int whence, long long start, long long length) {
  lock_t lock;
  memset(&lock, 0, sizeof(lock));
  lock.l_type = type;
  lock.l_whence = whence;
  lock.l_start = start;
  lock.l_len = length;
  return CALL(syscall(CALL_FCNTL, fd, cmd, &lock));
}

static lock_t found;

// Whether there is a lock of somebody else in the way of one from the start
static int find_lock(int fd, int cmd, int type, long long start, long long length) {
  memset(&found, 0, sizeof(found));
  found.l_type = type;
  found.l_start = start;
  found.l_len = length;
  return syscall(CALL_FCNTL, fd, cmd, &found) == 0 && found.l_type != F_UNLCK;
}

static int is_found(int type, long long start, long long length, int pid) {
  return found.l_type == type && found.l_whence == SEEK_SET && found.l_start == start && found.l_len == length && found.l_pid == pid;
}

API int locks_of_files() {
  int a = open_new_file(), b = open_file(O_RDONLY), copy = dup(a), path = open(PATH, O_PATH), pair[2];
  EXPECT(-EBADF, flock(99, LOCK_SH));
  EXPECT(-EBADF, flock(path, LOCK_SH));
  EXPECT(-EINVAL, flock(a, 0));
  EXPECT(-EINVAL, flock(a, LOCK_SH | LOCK_EX));
  pipe(pair);
  EXPECT(0, flock(pair[0], LOCK_SH));
  close(pair[0]);
  close(pair[1]);

  EXPECT(0, flock(a, LOCK_SH));
  EXPECT(0, flock(b, LOCK_SH | LOCK_NB));
  EXPECT(-EAGAIN, flock(b, LOCK_EX | LOCK_NB)); // which gives up its own
  EXPECT(0, flock(copy, LOCK_EX | LOCK_NB)); // it is that of the file that both descriptors have
  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB));
  EXPECT(0, set_lock(a, SET_LOCK, F_WRLCK, SEEK_SET, 0, 0)); // those of fcntl are others
  EXPECT(0, set_lock(a, SET_LOCK, F_UNLCK, SEEK_SET, 0, 0));
  close(a);
  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB));
  close(copy);
  EXPECT(0, flock(b, LOCK_EX | LOCK_NB));
  EXPECT(0, flock(b, LOCK_UN));
  close(b);
  close(path);
  unlink(PATH);
  return 0;
}

API int locks_of_ranges() {
  int a = open_new_file(), b = open_file(O_RDWR), reader = open_file(O_RDONLY), writer = open_file(O_WRONLY), pair[2];
  write(a, "0123456789", 10);
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, 2, 3));
  CHECK(!find_lock(a, F_OFD_GETLK, F_WRLCK, 0, 0));
  CHECK(!find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 2) && !find_lock(b, F_OFD_GETLK, F_WRLCK, 5, 0));
  CHECK(find_lock(b, F_OFD_GETLK, F_RDLCK, 4, 0) && is_found(F_WRLCK, 2, 3, -1));
  EXPECT(-EAGAIN, set_lock(b, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 0));
  EXPECT(0, set_lock(b, F_OFD_SETLK, F_RDLCK, SEEK_SET, 5, 0));
  CHECK(find_lock(a, F_OFD_GETLK, F_WRLCK, 100, 1) && is_found(F_RDLCK, 5, 0, -1));
  EXPECT(0, set_lock(b, F_OFD_SETLK, F_UNLCK, SEEK_SET, 0, 0));

  EXPECT(0, set_lock(a, F_OFD_SETLK, F_UNLCK, SEEK_SET, 3, 1)); // the one before stays, and the one behind
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 3) && is_found(F_WRLCK, 2, 1, -1));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 3, 0) && is_found(F_WRLCK, 4, 1, -1));
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, 3, 1));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 4, 0) && is_found(F_WRLCK, 2, 3, -1)); // all are one again
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_UNLCK, SEEK_SET, 0, 0));

  lseek(a, 4, SEEK_SET);
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_CUR, 1, 1));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 0) && is_found(F_WRLCK, 5, 1, -1));
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_END, -1, -3)); // the three before the last byte
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 6, 0) && is_found(F_WRLCK, 5, 4, -1) && lseek(a, 0, SEEK_CUR) == 4);
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, LARGE, LARGE));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, LARGE, 0) && is_found(F_WRLCK, LARGE, LARGE, -1));

  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, -1, 1));
  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, 1, -2));
  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, F_WRLCK, 3, 0, 1));
  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, 7, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(reader, F_OFD_SETLK, F_WRLCK, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(writer, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(99, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 1));
  EXPECT(-EFAULT, syscall(CALL_FCNTL, a, F_OFD_SETLK, NULL));
  lock_t lock = {.l_type = F_WRLCK, .l_pid = 1};
  EXPECT(-EINVAL, syscall(CALL_FCNTL, a, F_OFD_SETLK, &lock));
  pipe(pair);
  EXPECT(0, set_lock(pair[0], SET_LOCK, F_RDLCK, SEEK_SET, 0, 0));
  CHECK(!find_lock(pair[1], GET_LOCK, F_WRLCK, 0, 0) && found.l_type == F_UNLCK);
  close(pair[0]);
  close(pair[1]);

  close(a);
  EXPECT(0, set_lock(b, F_OFD_SETLK, F_WRLCK, SEEK_SET, 0, 0));
  close(b);
  close(reader);
  close(writer);
  unlink(PATH);
  return 0;
}

API int locks_of_process() {
  int a = open_new_file(), b = open_file(O_RDWR);
  EXPECT(0, set_lock(a, SET_LOCK, F_WRLCK, SEEK_SET, 0, 10));
  EXPECT(0, set_lock(b, SET_LOCK, F_WRLCK, SEEK_SET, 5, 10)); // it is of the same process
  CHECK(!find_lock(a, GET_LOCK, F_WRLCK, 0, 0));
  CHECK(find_lock(a, F_OFD_GETLK, F_WRLCK, 3, 0) && is_found(F_WRLCK, 0, 15, getpid()));
  EXPECT(-EAGAIN, set_lock(a, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 1));
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_RDLCK, SEEK_SET, 20, 1));
  CHECK(find_lock(a, GET_LOCK, F_WRLCK, 0, 0) && is_found(F_RDLCK, 20, 1, -1)); // even that of the same descriptor
  EXPECT(-EINVAL, set_lock(a, GET_LOCK, F_UNLCK, SEEK_SET, 0, 0));

  struct flock small = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 19, .l_len = 5}; // of the C library
  CHECK(fcntl(a, F_GETLK, &small) == 0 && small.l_type == F_RDLCK && small.l_start == 20 && small.l_len == 1 && small.l_pid == -1);
  small = (struct flock) {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 30, .l_len = 5};
  EXPECT(0, fcntl(a, F_SETLK, &small));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 25, 0) && is_found(F_WRLCK, 30, 5, getpid()));

  close(open_file(O_RDONLY)); // with any descriptor of the file it loses all of its locks, but not those of the other kind
  CHECK(!find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 20) && find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 0) && is_found(F_RDLCK, 20, 1, -1));
  close(a);
  close(b);
  unlink(PATH);
  return 0;
}

static volatile int handled;

static void handle(int signum) {
  handled = signum;
}

static long millis() {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

struct action {
  pthread_t caller, thread;
  int fd, signum;
};

// Closes the file or sends the signal once the other thread waits
static void *act(void *arg) {
  struct action *action = arg;
  usleep(20000);
  if (action->signum) {
    pthread_kill(action->caller, action->signum);
  } else {
    close(action->fd);
  }
  return NULL;
}

static void later(struct action *action, int fd, int signum) {
  action->caller = pthread_self();
  action->fd = fd;
  action->signum = signum;
  pthread_create(&action->thread, NULL, act, action);
}

API int locks_waited_for() {
  struct sigaction handler;
  memset(&handler, 0, sizeof(handler));
  handler.sa_handler = handle;
  sigaction(SIGUSR1, &handler, NULL);
  struct action action;
  int a = open_new_file(), b = open_file(O_RDWR);
  EXPECT(0, flock(a, LOCK_EX));
  long begin = millis();
  later(&action, a, 0);
  EXPECT(0, flock(b, LOCK_EX));
  pthread_join(action.thread, NULL);
  CHECK(millis() - begin >= 15);

  a = open_file(O_RDWR);
  later(&action, 0, SIGUSR1);
  EXPECT(-EINTR, flock(a, LOCK_SH));
  pthread_join(action.thread, NULL);
  CHECK(handled == SIGUSR1);

  EXPECT(0, set_lock(b, F_OFD_SETLK, F_WRLCK, SEEK_SET, 0, 10));
  EXPECT(0, set_lock(a, WAIT_LOCK, F_WRLCK, SEEK_SET, 10, 10));
  later(&action, b, 0);
  EXPECT(0, set_lock(a, WAIT_LOCK, F_WRLCK, SEEK_SET, 5, 10));
  pthread_join(action.thread, NULL);
  b = open_file(O_RDWR);
  later(&action, a, 0);
  EXPECT(0, set_lock(b, F_OFD_SETLKW, F_RDLCK, SEEK_SET, 0, 0));
  pthread_join(action.thread, NULL);
  close(b);
  unlink(PATH);
  return 0;
}

// A child has the open files of its parent with their locks, but not the locks of the process
API int locks_of_parent() {
  int a = open_new_file(), b = open_file(O_RDWR), status = -1;
  EXPECT(0, flock(a, LOCK_EX));
  EXPECT(0, set_lock(a, SET_LOCK, F_WRLCK, SEEK_SET, 0, 10));
  pid_t child = vfork();
  if (child == 0) {
    close(open_file(O_RDONLY));
    set_lock(open_file(O_RDWR), F_OFD_SETLK, F_WRLCK, SEEK_SET, 50, 10); // which goes with the child
    close(a);
    _exit(0);
  }
  CHECK(child > 0 && waitpid(child, &status, 0) == child && status == 0);
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 0) && is_found(F_WRLCK, 0, 10, getpid()) && !find_lock(b, F_OFD_GETLK, F_WRLCK, 10, 0));
  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB));
  close(a);
  EXPECT(0, flock(b, LOCK_SH | LOCK_NB));
  close(b);
  unlink(PATH);
  return 0;
}
