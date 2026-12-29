#include <TargetConditionals.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/xattr.h>

#include "event_test.h"

// What a kqueue tells of files, directories and processes, and reads and writes at an offset, for FileEventTest. A function
// returns 0, or the line of what was wrong. The expected values are those of macOS, where "clang -dynamiclib" builds this too.
// What iOS 7 does in another way is only checked there.

#define DIRECTORY "/tmp/file_events"
#define FILE_A DIRECTORY "/a"
#define FILE_B DIRECTORY "/b"
#define SUB DIRECTORY "/sub"
#define OTHER_SUB DIRECTORY "/sub2"
#define SUB_FILE SUB "/c"

#define ALL_NOTES (NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK | NOTE_RENAME | NOTE_REVOKE)

static void clean() {
  unlink(FILE_A);
  unlink(FILE_B);
  unlink(SUB_FILE);
  rmdir(SUB);
  rmdir(OTHER_SUB);
  rmdir(DIRECTORY);
}

static int fresh() {
  start();
  clean();
  return mkdir(DIRECTORY, 0755) == 0;
}

static int create(const char *path) {
  return open(path, O_RDWR | O_CREAT | O_EXCL, 0644);
}

// A kqueue for all that happens to the file
static int watch_changes(int fd) {
  int kq = kqueue();
  return change(kq, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, ALL_NOTES, 0) == 0 ? kq : -1;
}

// What has happened since the last time
static long notes_of(int kq) {
  struct kevent events[2];
  long count = get_events(kq, events, 2, 0);
  if (count == 0) {
    return 0;
  }
  return count == 1 && events[0].filter == EVFILT_VNODE && events[0].flags == (EV_ADD | EV_CLEAR) && events[0].data == 0 ? events[0].fflags : -1;
}

// Whether the last call made this, and nothing else
#define TOLD(kq, notes) CHECK(notes_of(kq) == (notes))

API int file_input() {
  CHECK(fresh());
  int fd = create(FILE_A), other = open(FILE_A, O_RDWR), kq = kqueue();
  EXPECT(0, watch(kq, fd, EVFILT_READ, EV_ADD));
  CHECK(none(kq));
  EXPECT(10, write(other, "0123456789", 10));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD, 0, 10));
  EXPECT(4, read(fd, buffer, 4));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD, 0, 6));
  EXPECT(10, lseek(fd, 0, SEEK_END));
  CHECK(none(kq));
  EXPECT(15, lseek(fd, 15, SEEK_SET));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD, 0, -5)); // behind the end
  EXPECT(3, lseek(fd, 3, SEEK_SET));
  EXPECT(0, ftruncate(other, 8));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD, 0, 5));
  EXPECT(2, pread(fd, buffer, 2, 0));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD, 0, 5));
  EXPECT(0, change(kq, fd, EVFILT_READ, EV_ADD, NOTE_LOWAT, 100)); // is ignored
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD, 0, 5));
  CHECK((events_of(fd) & POLLIN) != 0);
  EXPECT(5, read(fd, buffer, 10));
  CHECK(none(kq));
  CHECK((events_of(fd) & POLLIN) != 0); // for poll there always is something
  EXPECT(0, watch(kq, fd, EVFILT_READ, EV_DELETE));

  EXPECT(0, watch(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR));
  CHECK(none(kq));
  EXPECT(0, ftruncate(other, 0));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, -8));
  EXPECT(0, lseek(fd, 0, SEEK_SET));
  CHECK(none(kq));
  EXPECT(3, pwrite(other, "abc", 3, 0));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 3) && none(kq));
  EXPECT(1, read(fd, buffer, 1));
  CHECK(none(kq)); // unlike for a pipe
  EXPECT(1, lseek(fd, 0, SEEK_CUR));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 2) && none(kq));
  EXPECT(0, fchmod(other, 0600)); // whatever happens to it
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 2) && none(kq));
  EXPECT(0, rename(FILE_A, FILE_B));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 2) && none(kq));
  EXPECT(0, watch(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR));
  CHECK(only(kq, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 2) && none(kq));
  EXPECT(0, close(fd));
  EXPECT(1, write(other, "x", 1));
  CHECK(none(kq));
  close(other);
  close(kq);
  clean();
  return 0;
}

API int file_output() {
  CHECK(fresh());
  int fd = create(FILE_A), kq = kqueue();
  EXPECT(0, watch(kq, fd, EVFILT_WRITE, EV_ADD));
  CHECK(only(kq, fd, EVFILT_WRITE, EV_ADD, 0, 1));
  EXPECT(0, watch(kq, fd, EVFILT_WRITE, EV_DELETE));
  EXPECT(0, watch(kq, fd, EVFILT_WRITE, EV_ADD | EV_CLEAR));
  CHECK(only(kq, fd, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 1) && none(kq));
  EXPECT(1, write(fd, "x", 1));
  CHECK(only(kq, fd, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 1) && none(kq));
  close(fd);
  int only_read = open(FILE_A, O_RDONLY);
  EXPECT(0, watch(kq, only_read, EVFILT_WRITE, EV_ADD));
  CHECK(only(kq, only_read, EVFILT_WRITE, EV_ADD, 0, 1)); // it does not ask for what the file is open
  close(only_read);

  int directory = open(DIRECTORY, O_RDONLY), null = open("/dev/null", O_RDWR), sockets[2], pipes[2];
  EXPECT(-EINVAL, watch(kq, directory, EVFILT_READ, EV_ADD));
  EXPECT(-EINVAL, watch(kq, directory, EVFILT_WRITE, EV_ADD));
  EXPECT(-EINVAL, watch(kq, null, EVFILT_READ, EV_ADD));
  socketpair(AF_UNIX, SOCK_STREAM, 0, sockets);
  pipe(pipes);
  EXPECT(-EINVAL, change(kq, sockets[0], EVFILT_VNODE, EV_ADD, ALL_NOTES, 0));
  EXPECT(-EINVAL, change(kq, pipes[0], EVFILT_VNODE, EV_ADD, ALL_NOTES, 0));
  EXPECT(-EBADF, change(kq, 999, EVFILT_VNODE, EV_ADD, ALL_NOTES, 0));
  EXPECT(0, change(kq, null, EVFILT_VNODE, EV_ADD, ALL_NOTES, 0));
  CHECK(none(kq));
  close_both(sockets);
  close_both(pipes);
  close(directory);
  close(null);
  close(kq);
  clean();
  return 0;
}

API int file_changes() {
  CHECK(fresh());
  int fd = create(FILE_A), other = open(FILE_A, O_RDWR), kq = watch_changes(fd);
  TOLD(kq, 0);
  EXPECT(5, write(other, "hello", 5));
  TOLD(kq, NOTE_WRITE | NOTE_EXTEND);
  TOLD(kq, 0);
  EXPECT(2, pwrite(other, "xy", 2, 3));
  TOLD(kq, NOTE_WRITE);
  EXPECT(3, pwrite(other, "xyz", 3, 3));
  TOLD(kq, NOTE_WRITE | NOTE_EXTEND);
  EXPECT(0, write(other, "", 0));
  TOLD(kq, NOTE_WRITE);
  EXPECT(3, pread(other, buffer, 3, 0));
  EXPECT(0, lseek(other, 0, SEEK_SET));
  TOLD(kq, 0);
  EXPECT(0, ftruncate(other, 6));
  TOLD(kq, NOTE_ATTRIB);
  EXPECT(0, ftruncate(fd, 50));
  TOLD(kq, NOTE_ATTRIB | NOTE_EXTEND);
  EXPECT(0, truncate(FILE_A, 7));
  TOLD(kq, NOTE_ATTRIB);
  close(open(FILE_A, O_RDWR | O_CREAT, 0600));
  TOLD(kq, 0);
  close(open(FILE_A, O_RDWR | O_TRUNC));
  TOLD(kq, NOTE_ATTRIB);

  EXPECT(0, chmod(FILE_A, 0600));
  TOLD(kq, NOTE_ATTRIB);
  EXPECT(0, fchmod(other, 0644));
  TOLD(kq, NOTE_ATTRIB);
  EXPECT(0, chown(FILE_A, -1, -1));
  TOLD(kq, NOTE_ATTRIB);
  EXPECT(0, chflags(FILE_A, UF_NODUMP));
  TOLD(kq, NOTE_ATTRIB);
  EXPECT(0, utimes(FILE_A, NULL));
  TOLD(kq, NOTE_ATTRIB);
  EXPECT(0, setxattr(FILE_A, "user.x", "v", 1, 0, 0));
  TOLD(kq, NOTE_ATTRIB);
  EXPECT(1, getxattr(FILE_A, "user.x", buffer, 10, 0, 0));
  struct stat status;
  EXPECT(0, stat(FILE_A, &status));
  TOLD(kq, 0);
  EXPECT(0, removexattr(FILE_A, "user.x", 0));
  TOLD(kq, NOTE_ATTRIB);

  EXPECT(0, rename(FILE_A, FILE_B));
  TOLD(kq, NOTE_RENAME);
  EXPECT(0, rename(FILE_B, FILE_B));
  TOLD(kq, 0);
  EXPECT(1, write(other, "x", 1)); // several of them at once
  EXPECT(0, chmod(FILE_B, 0600));
  EXPECT(0, rename(FILE_B, FILE_A));
  TOLD(kq, NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_RENAME);
  close(create(FILE_B));
  EXPECT(0, rename(FILE_B, FILE_A)); // which another file has the name of now
  TOLD(kq, NOTE_DELETE);
  EXPECT(0, chmod(FILE_A, 0600));
  EXPECT(0, unlink(FILE_A));
  TOLD(kq, 0);
  EXPECT(4, write(other, "gone", 4));
  TOLD(kq, NOTE_WRITE | NOTE_EXTEND);
  close(other);
  close(fd);
  TOLD(kq, 0);

  fd = create(FILE_A);
  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, ALL_NOTES, 0));
  EXPECT(0, unlink(FILE_A));
  TOLD(kq, NOTE_DELETE | NOTE_LINK);
  EXPECT(1, write(fd, "x", 1));
  TOLD(kq, NOTE_WRITE | NOTE_EXTEND);
  close(create(FILE_A)); // another file
  TOLD(kq, 0);
  close(fd);
  close(kq);
  clean();
  return 0;
}

API int directory_changes() {
  CHECK(fresh());
  EXPECT(0, mkdir(SUB, 0755));
  int directory = open(DIRECTORY, O_RDONLY), sub = open(SUB, O_RDONLY);
  int changes = watch_changes(directory), sub_changes = watch_changes(sub);
  int fd = create(FILE_A);
  TOLD(changes, NOTE_WRITE);
  EXPECT(1, write(fd, "x", 1));
  EXPECT(0, fchmod(fd, 0600));
  TOLD(changes, 0); // of the file itself
  EXPECT(0, rename(FILE_A, FILE_B));
  TOLD(changes, NOTE_WRITE);
  TOLD(sub_changes, 0);
  EXPECT(0, rename(FILE_B, SUB_FILE));
  TOLD(changes, NOTE_WRITE);
  TOLD(sub_changes, NOTE_WRITE);
  close(create(FILE_A));
  EXPECT(0, rename(FILE_A, SUB_FILE));
  TOLD(changes, NOTE_WRITE);
  TOLD(sub_changes, NOTE_WRITE);
  EXPECT(0, unlink(SUB_FILE));
  TOLD(changes, 0);
  TOLD(sub_changes, NOTE_WRITE);

  EXPECT(0, mkdir(OTHER_SUB, 0755));
  TOLD(changes, NOTE_WRITE | NOTE_LINK);
  EXPECT(0, mkdir(SUB "/c", 0755));
  TOLD(changes, 0);
  TOLD(sub_changes, NOTE_WRITE | NOTE_LINK);
  EXPECT(0, rename(SUB "/c", OTHER_SUB)); // which replaces that: one directory less in the first only
  TOLD(changes, NOTE_WRITE);
  TOLD(sub_changes, NOTE_WRITE);
  EXPECT(0, rename(OTHER_SUB, SUB "/c"));
  TOLD(changes, NOTE_WRITE | NOTE_LINK);
  TOLD(sub_changes, NOTE_WRITE | NOTE_LINK);
  EXPECT(0, rmdir(SUB "/c"));
  TOLD(sub_changes, NOTE_WRITE | NOTE_LINK);
  EXPECT(0, chmod(SUB, 0700));
  TOLD(changes, 0);
  TOLD(sub_changes, NOTE_ATTRIB);
  EXPECT(0, mkdir(OTHER_SUB, 0755));
  TOLD(changes, NOTE_WRITE | NOTE_LINK);
  EXPECT(0, rename(SUB, OTHER_SUB));
  TOLD(changes, NOTE_WRITE | NOTE_LINK);
  TOLD(sub_changes, NOTE_RENAME);
  EXPECT(0, rmdir(OTHER_SUB));
  TOLD(changes, NOTE_WRITE | NOTE_LINK);
  TOLD(sub_changes, NOTE_DELETE | NOTE_LINK);
  close(fd);
  close(sub);
  close(directory);
  close(changes);
  close(sub_changes);
  clean();
  return 0;
}

API int change_flags() {
  CHECK(fresh());
  int fd = create(FILE_A), kq = kqueue();
  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD, NOTE_WRITE | NOTE_ATTRIB, 0));
  CHECK(none(kq));
  EXPECT(1, write(fd, "x", 1));
  CHECK(only(kq, fd, EVFILT_VNODE, EV_ADD, NOTE_WRITE, 0));
  CHECK(only(kq, fd, EVFILT_VNODE, EV_ADD, NOTE_WRITE, 0)); // it stays
  EXPECT(0, fchmod(fd, 0600));
  CHECK(only(kq, fd, EVFILT_VNODE, EV_ADD, NOTE_WRITE | NOTE_ATTRIB, 0));
  EXPECT(0, watch(kq, fd, EVFILT_VNODE, EV_DELETE));
  EXPECT(-ENOENT, watch(kq, fd, EVFILT_VNODE, EV_DELETE));

  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_DELETE, 0));
  EXPECT(1, write(fd, "x", 1));
  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD, NOTE_WRITE, 0)); // from now on
  CHECK(none(kq));
  EXPECT(1, write(fd, "x", 1));
  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD, 0, 0));
  CHECK(only(kq, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 0));
  EXPECT(1, write(fd, "x", 1));
  CHECK(none(kq));
  EXPECT(0, watch(kq, fd, EVFILT_VNODE, EV_DELETE));

  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD | EV_DISPATCH, NOTE_WRITE | NOTE_ATTRIB, 0));
  EXPECT(1, write(fd, "x", 1));
  CHECK(only(kq, fd, EVFILT_VNODE, EV_ADD | EV_DISPATCH, NOTE_WRITE, 0));
  EXPECT(0, fchmod(fd, 0600));
  CHECK(none(kq));
  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ENABLE, NOTE_WRITE | NOTE_ATTRIB, 0));
  CHECK(only(kq, fd, EVFILT_VNODE, EV_ADD | EV_DISPATCH, NOTE_WRITE | NOTE_ATTRIB, 0));
  EXPECT(0, watch(kq, fd, EVFILT_VNODE, EV_DELETE));

  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD | EV_ONESHOT, NOTE_WRITE | NOTE_ATTRIB, 0));
  EXPECT(1, write(fd, "x", 1));
  EXPECT(0, fchmod(fd, 0600));
  CHECK(only(kq, fd, EVFILT_VNODE, EV_ADD | EV_ONESHOT, NOTE_WRITE | NOTE_ATTRIB, 0));
  EXPECT(-ENOENT, watch(kq, fd, EVFILT_VNODE, EV_DELETE));

  struct action action;
  EXPECT(0, change(kq, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 0));
  later(&action, do_write, fd, 0);
  EXPECT(1, get_events(kq, &event, 1, 5000));
  CHECK(event.fflags == NOTE_WRITE);
  finish(&action);
  close(fd);
  close(kq);
  clean();
  return 0;
}

API int file_positions() {
  CHECK(fresh());
  int fd = create(FILE_A), fds[2];
  EXPECT(3, pwrite(fd, "abc", 3, 5));
  EXPECT(0, lseek(fd, 0, SEEK_CUR));
  EXPECT(8, lseek(fd, 0, SEEK_END));
  EXPECT(2, pread(fd, buffer, 10, 6));
  CHECK(memcmp(buffer, "bc", 2) == 0);
  EXPECT(0, pread(fd, buffer, 10, 8));
  EXPECT(0, pread(fd, buffer, 10, 100));
  EXPECT(8, lseek(fd, 0, SEEK_CUR));
  EXPECT(-EINVAL, pread(fd, buffer, 1, -1));
  EXPECT(-EINVAL, pwrite(fd, buffer, 1, -1));
  EXPECT(-EINVAL, lseek(fd, -1, SEEK_SET));
  EXPECT(-EINVAL, lseek(fd, -9, SEEK_CUR));
  EXPECT(-EINVAL, lseek(fd, 0, 77));
  EXPECT(8, lseek(fd, 0, SEEK_CUR));
  EXPECT(0, ftruncate(fd, 3));
  EXPECT(8, lseek(fd, 0, SEEK_CUR));
  EXPECT(0, truncate(FILE_A, 4));
  EXPECT(4, pread(fd, buffer, 10, 0));
  CHECK(memcmp(buffer, "\0\0\0\0", 4) == 0);

  EXPECT(-EINVAL, ftruncate(fd, -1));
  EXPECT(-EINVAL, truncate(FILE_A, -1));
  EXPECT(-EBADF, ftruncate(999, 1));
  EXPECT(-ENOENT, truncate(FILE_B, 1));
  EXPECT(-EISDIR, truncate(DIRECTORY, 1));
  EXPECT(-EBADF, pread(999, buffer, 1, 0));
  EXPECT(-EBADF, pwrite(999, buffer, 1, 0));
  int only_read = open(FILE_A, O_RDONLY), only_write = open(FILE_A, O_WRONLY);
  EXPECT(-EBADF, write(only_read, "x", 1));
  EXPECT(-EBADF, pwrite(only_read, "x", 1, 0));
  EXPECT(-EINVAL, ftruncate(only_read, 0));
  EXPECT(-EBADF, read(only_write, buffer, 1));
  EXPECT(-EBADF, pread(only_write, buffer, 1, 0));
  EXPECT(1, write(only_write, "x", 1));
  close(only_read);
  close(only_write);
  pipe(fds);
  EXPECT(-ESPIPE, pread(fds[0], buffer, 1, 0));
  EXPECT(-ESPIPE, pwrite(fds[1], buffer, 1, 0));
  EXPECT(-EINVAL, ftruncate(fds[1], 0));
  close_both(fds);
  close(fd);
  clean();
  return 0;
}

API int process_events() {
  int kq = kqueue(), pid = getpid();
  start();
  signal(SIGUSR1, SIG_IGN);
  CHECK(getppid() != pid);
  EXPECT(0, change(kq, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0));
  CHECK(none(kq));
  EXPECT(0, kill(pid, SIGUSR1));
  CHECK(none(kq));
  EXPECT(0, change(kq, pid, EVFILT_PROC, EV_ADD, NOTE_FORK | NOTE_EXEC | NOTE_SIGNAL, 0));
  CHECK(none(kq));
  EXPECT(0, kill(pid, SIGUSR1));
  EXPECT(0, kill(pid, SIGUSR1));
  CHECK(only(kq, pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_SIGNAL, 0) && none(kq));
  EXPECT(0, change(kq, pid, EVFILT_PROC, EV_DISABLE, NOTE_SIGNAL, 0));
  EXPECT(0, kill(pid, SIGUSR1));
  CHECK(none(kq));
  EXPECT(0, change(kq, pid, EVFILT_PROC, EV_ENABLE, NOTE_SIGNAL, 0));
  CHECK(only(kq, pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_SIGNAL, 0));
  EXPECT(0, watch(kq, pid, EVFILT_PROC, EV_DELETE));

  EXPECT(0, change(kq, 1, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0));
  EXPECT(-ESRCH, change(kq, 99998, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0));
  EXPECT(-ENOENT, watch(kq, 99998, EVFILT_PROC, EV_DELETE));
  EXPECT(-ENOTSUP, change(kq, pid, EVFILT_PROC, EV_ADD, NOTE_TRACK, 0));
  EXPECT(0, watch(kq, 0, EVFILT_FS, EV_ADD));
  CHECK(none(kq));
#if TARGET_OS_IPHONE
  EXPECT(-EACCES, change(kq, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT | NOTE_EXITSTATUS, 0)); // macOS allows it
  EXPECT(-ENOTSUP, watch(kq, 0, EVFILT_AIO, EV_ADD)); // macOS has EPERM
#endif
  close(kq);
  return 0;
}

#if TARGET_OS_IPHONE
// With "line\n" as the input
API int standard_input() {
  int kq = kqueue();
  EXPECT(0, watch(kq, 0, EVFILT_READ, EV_ADD));
  CHECK(only(kq, 0, EVFILT_READ, EV_ADD, 0, 5));
  EXPECT(2, read(0, buffer, 2));
  CHECK(only(kq, 0, EVFILT_READ, EV_ADD, 0, 3));
  EXPECT(3, read(0, buffer, 10));
  CHECK(none(kq));
  EXPECT(0, read(0, buffer, 10)); // the end
  EXPECT(0, watch(kq, 0, EVFILT_READ, EV_DELETE));
  EXPECT(0, watch(kq, 1, EVFILT_WRITE, EV_ADD));
  CHECK(only(kq, 1, EVFILT_WRITE, EV_ADD, 0, 1));
  EXPECT(-ESPIPE, lseek(0, 0, SEEK_CUR));
  EXPECT(-ESPIPE, lseek(1, 0, SEEK_CUR)); // they are terminals
  close(kq);
  return 0;
}
#endif
