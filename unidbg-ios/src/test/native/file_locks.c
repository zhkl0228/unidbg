#include <fcntl.h>
#include <sys/file.h>
#include "io_test.h"

// The locks of files, for FileLocksTest. A function returns 0, or the line of what was wrong. What is expected follows from
// bsd/kern/kern_lockf.c and kern_descrip.c of xnu-4903. Locks with F_OFD_SETLK came after iOS 7.1.

// From the private part of sys/fcntl.h
#undef F_SETLKWTIMEOUT
#define F_SETLKWTIMEOUT 10
#ifndef F_OFD_SETLK
#define F_OFD_SETLK 90
#define F_OFD_SETLKW 91
#define F_OFD_GETLK 92
#endif
#define F_OFD_WAIT_WITH_TIMEOUT 93

struct timed_lock {
  struct flock lock;
  struct timespec timeout;
};

#define PATH "/tmp/unidbg_file_locks"

static int open_file(int flags) {
  return open(PATH, flags | O_CREAT, 0644);
}

// Without what a test that failed has left
static int open_new_file() {
  unlink(PATH);
  return open_file(O_RDWR);
}

static long set_lock(int fd, int cmd, int type, int whence, off_t start, off_t length) {
  struct flock lock = {.l_type = type, .l_whence = whence, .l_start = start, .l_len = length};
  return CALL(fcntl(fd, cmd, &lock));
}

static struct flock found;

// Whether there is a lock of somebody else in the way of one from the start
static int find_lock(int fd, int cmd, int type, off_t start, off_t length) {
  found = (struct flock) {.l_type = type, .l_whence = SEEK_SET, .l_start = start, .l_len = length, .l_pid = 77};
  return fcntl(fd, cmd, &found) == 0 && found.l_type != F_UNLCK;
}

static int is_found(int type, off_t start, off_t length, pid_t pid) {
  return found.l_type == type && found.l_whence == SEEK_SET && found.l_start == start && found.l_len == length && found.l_pid == pid;
}

API int locks_of_files() {
  int a = open_new_file(), b = open_file(O_RDONLY), copy = dup(a), pair[2];
  EXPECT(-EBADF, flock(99, LOCK_SH));
  EXPECT(-EBADF, flock(a, 0));
  pipe(pair);
  EXPECT(-ENOTSUP, flock(pair[0], LOCK_SH));
  close_both(pair);

  EXPECT(0, flock(a, LOCK_SH));
  EXPECT(0, flock(b, LOCK_SH | LOCK_NB));
  EXPECT(-EAGAIN, flock(a, LOCK_EX | LOCK_NB));
  EXPECT(-EAGAIN, flock(b, LOCK_EX | LOCK_NB)); // each still has its own
  EXPECT(0, flock(b, LOCK_UN));
  EXPECT(0, flock(copy, LOCK_EX | LOCK_NB)); // it is that of the file that both descriptors have
  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB));
  close(a);
  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB));
  close(copy);
  EXPECT(0, flock(b, LOCK_EX | LOCK_NB));
  EXPECT(0, flock(b, LOCK_UN));

  CHECK((a = open_file(O_RDWR | O_EXLOCK)) >= 0);
  EXPECT(2, write(a, "ab", 2));
  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB));
  EXPECT(-EAGAIN, open_file(O_RDWR | O_SHLOCK | O_NONBLOCK | O_TRUNC));
  CHECK(lseek(b, 0, SEEK_END) == 2); // it was not truncated without the lock
  close(a);
  CHECK((a = open_file(O_RDWR | O_SHLOCK | O_NONBLOCK | O_TRUNC)) >= 0 && lseek(b, 0, SEEK_END) == 0);
  EXPECT(0, flock(b, LOCK_SH | LOCK_NB));
  close(a);
  close(b);
  unlink(PATH);
  return 0;
}

API int locks_of_ranges() {
  int a = open_new_file(), b = open_file(O_RDWR), reader = open_file(O_RDONLY), writer = open_file(O_WRONLY);
  write(a, "0123456789", 10);
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, 2, 3));
  CHECK(!find_lock(a, F_OFD_GETLK, F_WRLCK, 0, 0) && found.l_pid == 77);
  CHECK(!find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 2) && !find_lock(b, F_OFD_GETLK, F_WRLCK, 5, 0));
  CHECK(find_lock(b, F_OFD_GETLK, F_RDLCK, 4, 0) && is_found(F_WRLCK, 2, 3, -1));
  EXPECT(-EAGAIN, set_lock(b, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 0));
  EXPECT(0, set_lock(b, F_OFD_SETLK, F_RDLCK, SEEK_SET, 5, 0));
  CHECK(find_lock(a, F_OFD_GETLK, F_WRLCK, 100, 1) && is_found(F_RDLCK, 5, 0, -1));

  EXPECT(0, set_lock(a, F_OFD_SETLK, F_UNLCK, SEEK_SET, 3, 1)); // the one before stays, and the one behind
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 0) && is_found(F_WRLCK, 2, 1, -1));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 3, 0) && is_found(F_WRLCK, 4, 1, -1));
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, 3, 1));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 4, 0) && is_found(F_WRLCK, 2, 3, -1)); // all are one again
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_RDLCK, SEEK_SET, 4, 1));
  CHECK(!find_lock(b, F_OFD_GETLK, F_RDLCK, 4, 1) && find_lock(b, F_OFD_GETLK, F_WRLCK, 4, 1) && is_found(F_RDLCK, 4, 1, -1));
  EXPECT(0, set_lock(b, F_OFD_SETLK, F_UNLCK, SEEK_SET, 0, 0));
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_UNLCK, SEEK_SET, 0, 0));

  lseek(a, 4, SEEK_SET);
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_CUR, 1, 1));
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 0) && is_found(F_WRLCK, 5, 1, -1));
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_END, -1, -3)); // the three before the last byte
  CHECK(find_lock(b, F_OFD_GETLK, F_WRLCK, 6, 0) && is_found(F_WRLCK, 5, 4, -1) && lseek(a, 0, SEEK_CUR) == 4);
  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, -1, 1));
  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, 1, -2));
  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, F_WRLCK, 3, 0, 1));
  EXPECT(-EINVAL, set_lock(a, F_OFD_SETLK, 7, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(reader, F_OFD_SETLK, F_WRLCK, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(writer, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(99, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 1));

  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB)); // they keep each other out
  close(a);
  EXPECT(0, flock(b, LOCK_EX | LOCK_NB));
  CHECK(find_lock(reader, F_OFD_GETLK, F_RDLCK, 3, 1) && is_found(F_WRLCK, 0, 0, -1));
  close(b);
  close(reader);
  close(writer);
  unlink(PATH);
  return 0;
}

API int locks_of_process() {
  int a = open_new_file(), b = open_file(O_RDWR);
  EXPECT(0, set_lock(a, F_SETLK, F_WRLCK, SEEK_SET, 0, 10));
  EXPECT(0, set_lock(b, F_SETLK, F_WRLCK, SEEK_SET, 5, 10)); // it is of the same process
  CHECK(!find_lock(a, F_GETLK, F_WRLCK, 0, 0));
  CHECK(find_lock(a, F_OFD_GETLK, F_WRLCK, 3, 0) && is_found(F_WRLCK, 0, 15, getpid()));
  EXPECT(-EAGAIN, set_lock(a, F_OFD_SETLK, F_RDLCK, SEEK_SET, 0, 1));
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_RDLCK, SEEK_SET, 20, 1));
  CHECK(find_lock(a, F_GETLK, F_WRLCK, 0, 0) && is_found(F_RDLCK, 20, 1, -1)); // even that of the same descriptor
  close(open_file(O_RDONLY)); // with any descriptor of the file it loses all of its locks, but not those of the other kind
  CHECK(!find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 20) && find_lock(b, F_OFD_GETLK, F_WRLCK, 0, 0) && is_found(F_RDLCK, 20, 1, -1));
  close(a);
  close(b);
  unlink(PATH);
  return 0;
}

// Those of flock and those of the process keep each other out, also when the file is the same
API int locks_of_both_kinds() {
  int a = open_new_file(), b = open_file(O_RDWR), reader = open_file(O_RDONLY), pair[2];
  EXPECT(0, set_lock(a, F_SETLK, F_WRLCK, SEEK_SET, 5, 5));
  EXPECT(0, set_lock(b, F_SETLK, F_WRLCK, SEEK_SET, 7, 5));
  EXPECT(-EAGAIN, flock(a, LOCK_SH | LOCK_NB));
  EXPECT(0, set_lock(a, F_SETLK, F_RDLCK, SEEK_SET, 5, 7));
  EXPECT(0, flock(a, LOCK_SH | LOCK_NB));
  EXPECT(-EAGAIN, flock(b, LOCK_EX | LOCK_NB));
  CHECK(!find_lock(a, F_GETLK, F_RDLCK, 0, 0) && found.l_pid == 77);
  CHECK(find_lock(a, F_GETLK, F_WRLCK, 3, 1) && is_found(F_RDLCK, 0, 0, -1));
  EXPECT(-EAGAIN, set_lock(b, F_SETLK, F_WRLCK, SEEK_SET, 5, 1));
  close(open_file(O_RDONLY)); // with any descriptor of the file the process loses its locks, but not those of flock
  EXPECT(0, flock(b, LOCK_SH | LOCK_NB));
  EXPECT(0, flock(b, LOCK_UN));
  EXPECT(0, flock(a, LOCK_EX | LOCK_NB));
  EXPECT(0, flock(a, LOCK_UN));

  EXPECT(-EINVAL, set_lock(a, F_SETLK, F_WRLCK, SEEK_SET, -1, 1));
  EXPECT(-EINVAL, set_lock(a, F_SETLK, F_WRLCK, SEEK_SET, 1, -2));
  EXPECT(-EINVAL, set_lock(a, F_SETLK, F_WRLCK, 3, 0, 1));
  EXPECT(-EINVAL, set_lock(a, F_SETLK, 7, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(reader, F_SETLK, F_WRLCK, SEEK_SET, 0, 1));
  EXPECT(-EBADF, set_lock(99, F_SETLK, F_RDLCK, SEEK_SET, 0, 1));
  pipe(pair);
  EXPECT(-EBADF, set_lock(pair[0], F_SETLK, F_RDLCK, SEEK_SET, 0, 1));
  close_both(pair);
  close(a);
  close(b);
  close(reader);
  unlink(PATH);
  return 0;
}

static void do_unlock(struct action *action) {
  action->result = CALL(flock(action->fd, LOCK_UN));
}

static long wait_until_timeout(int fd, int cmd, long nanos) {
  struct timed_lock request = {.lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET}, .timeout.tv_nsec = nanos};
  return CALL(fcntl(fd, cmd, &request));
}

API int locks_waited_for() {
  start();
  struct action action;
  int a = open_new_file(), b = open_file(O_RDWR), c;
  EXPECT(0, flock(a, LOCK_EX));
  long begin = millis();
  later(&action, do_unlock, a, 0);
  EXPECT(0, flock(b, LOCK_EX));
  CHECK(finish(&action) == 0 && millis() - begin >= 15);
  EXPECT(-EAGAIN, flock(a, LOCK_SH | LOCK_NB));

  later(&action, do_close, b, 0);
  EXPECT(0, set_lock(a, F_SETLKW, F_WRLCK, SEEK_SET, 0, 0));
  finish(&action);
  EXPECT(0, set_lock(a, F_SETLK, F_UNLCK, SEEK_SET, 0, 0));
  EXPECT(0, flock(a, LOCK_EX));

  b = open_file(O_RDWR);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, flock(b, LOCK_EX));
  CHECK(finish(&action) == 0 && take_handled() == SIGUSR1);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, open_file(O_RDWR | O_EXLOCK));
  CHECK(finish(&action) == 0 && take_handled() == SIGUSR1);

  begin = millis();
  EXPECT(-ETIMEDOUT, wait_until_timeout(b, F_SETLKWTIMEOUT, 30000000));
  CHECK(millis() - begin >= 25);
  later(&action, do_close, a, 0);
  CHECK((c = open_file(O_RDWR | O_EXLOCK)) >= 0);
  finish(&action);
  EXPECT(-EAGAIN, flock(b, LOCK_SH | LOCK_NB));
  close(b);
  close(c);
  unlink(PATH);
  return 0;
}

API int locks_of_ranges_waited_for() {
  start();
  struct action action;
  int a = open_new_file(), b = open_file(O_RDWR);
  EXPECT(0, set_lock(a, F_OFD_SETLK, F_WRLCK, SEEK_SET, 5, 5));
  EXPECT(0, set_lock(b, F_OFD_SETLKW, F_WRLCK, SEEK_SET, 0, 5));
  long begin = millis();
  EXPECT(-ETIMEDOUT, wait_until_timeout(b, F_OFD_WAIT_WITH_TIMEOUT, 30000000));
  CHECK(millis() - begin >= 25);
  later(&action, do_close, a, 0);
  EXPECT(0, set_lock(b, F_OFD_SETLKW, F_WRLCK, SEEK_SET, 9, 5));
  finish(&action);
  close(b);
  unlink(PATH);
  return 0;
}
