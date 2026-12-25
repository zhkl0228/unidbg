#include <TargetConditionals.h>
#include <fcntl.h>
#include <sys/event.h>
#include <sys/un.h>

#include "io_test.h"

// Descriptors that are sent over a socket, and the flags of a receive. The values are those of macOS, where the functions
// run too. Each of them returns 0, or the line that does not have the value.
// macOS panics when it receives a control message whose size is no multiple of 4: only send_files() sends any.

#define FILE_NAME "/tmp/socket_message"
#define MAX_FILES 4
#define CONTROL_SIZE(count) (12 + 4 * (count))

static int file; // of 10 bytes
static int received[MAX_FILES], received_count;
static struct msghdr message;

static void fresh() {
  start();
  received_count = 0;
  unlink(FILE_NAME);
  file = open(FILE_NAME, O_CREAT | O_RDWR, 0644);
  write(file, "0123456789", 10);
}

static void end() {
  close(file);
  unlink(FILE_NAME);
}

static long send_files(int fd, const char *text, const int *files, int count) {
  char control[CMSG_SPACE(4 * MAX_FILES)];
  memset(control, 0, sizeof(control));
  struct cmsghdr *header = (struct cmsghdr *) control;
  header->cmsg_len = CMSG_LEN(4 * count);
  header->cmsg_level = SOL_SOCKET;
  header->cmsg_type = SCM_RIGHTS;
  memcpy(CMSG_DATA(header), files, 4 * count);
  struct iovec vector = {(void *) text, strlen(text)};
  struct msghdr msg = {.msg_iov = &vector, .msg_iovlen = 1, .msg_control = control, .msg_controllen = CMSG_SPACE(4 * count)};
  if (msg.msg_controllen != CONTROL_SIZE(count) || header->cmsg_len != CONTROL_SIZE(count)) {
    return -1000;
  }
  return CALL(sendmsg(fd, &msg, 0));
}

static long send_file(int fd, const char *text) {
  return send_files(fd, text, &file, 1);
}

// Takes the descriptors too, which go into received
static long receive(int fd, int size, int flags) {
  static char control[256];
  struct iovec vector = {buffer, size};
  memset(buffer, 0, 16);
  message = (struct msghdr) {.msg_iov = &vector, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control), .msg_flags = 0x777};
  long result = CALL(recvmsg(fd, &message, flags));
  received_count = 0;
  struct cmsghdr *header = (struct cmsghdr *) control;
  if (result >= 0 && message.msg_controllen > 0 && header->cmsg_len == message.msg_controllen && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
    received_count = (int) (header->cmsg_len - CMSG_LEN(0)) / 4;
    memcpy(received, CMSG_DATA(header), 4 * received_count);
  }
  return result;
}

// Whether the last receive gave this data and as many open descriptors, which this closes
static int is_received(const char *text, int count) {
  int result = strcmp(buffer, text) == 0 && received_count == count && message.msg_controllen == (count ? CONTROL_SIZE(count) : 0);
  for (int i = 0; i < received_count; i++) {
    result &= close(received[i]) == 0;
  }
  return result;
}

static int next_descriptor() {
  int fd = dup(0);
  close(fd);
  return fd;
}

static long event_data(int fd) {
  int queue = kqueue();
  struct kevent change, event;
  struct timespec now = {0, 0};
  EV_SET(&change, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
  int count = kevent(queue, &change, 1, &event, 1, &now);
  close(queue);
  return count == 1 ? event.data : -1;
}

static int next_size(int fd) {
  return option_of(fd, SOL_SOCKET, SO_NREAD);
}

API int files_on_stream() {
  fresh();
  int fds[2];
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  EXPECT(3, send_file(fds[0], "abc"));
  CHECK(available(fds[1]) == 3 + CONTROL_SIZE(1) && next_size(fds[1]) == 3 && event_data(fds[1]) == 3);
  CHECK(events_of(fds[1]) == (POLLIN | POLLOUT));
  int next = next_descriptor();
  EXPECT(3, receive(fds[1], 10, 0));
  CHECK(message.msg_flags == 0 && received_count == 1 && received[0] == next && available(fds[1]) == 0);
  // it is the same open file
  EXPECT(9, lseek(file, 9, SEEK_SET));
  EXPECT(9, lseek(received[0], 0, SEEK_CUR));
  CHECK(is_received("abc", 1));
  EXPECT(1, read(file, buffer, 5));
  int files[] = {file, fds[0], file};
  EXPECT(3, send_files(fds[0], "abc", files, 3));
  EXPECT(3, receive(fds[1], 10, 0));
  CHECK(is_received("abc", 3));

  // a receive ends where data starts that was sent with a file, and data behind that belongs to it
  EXPECT(2, write(fds[0], "ab", 2));
  EXPECT(2, send_file(fds[0], "cd"));
  EXPECT(2, write(fds[0], "ef", 2));
  EXPECT(2, send_file(fds[0], "gh"));
  CHECK(available(fds[1]) == 8 + 2 * CONTROL_SIZE(1) && next_size(fds[1]) == 8 && event_data(fds[1]) == 8);
  EXPECT(2, receive(fds[1], 10, 0));
  CHECK(is_received("ab", 0));
  EXPECT(4, receive(fds[1], 10, 0));
  CHECK(is_received("cdef", 1));
  EXPECT(2, receive(fds[1], 10, 0));
  CHECK(is_received("gh", 1));
  EXPECT(4, send_file(fds[0], "abcd"));
  EXPECT(2, receive(fds[1], 2, 0));
  CHECK(is_received("ab", 1) && available(fds[1]) == 2);
  EXPECT(2, receive(fds[1], 10, 0));
  CHECK(is_received("cd", 0));

  // without data
  EXPECT(0, send_file(fds[0], ""));
  CHECK(available(fds[1]) == CONTROL_SIZE(1) && next_size(fds[1]) == 0 && event_data(fds[1]) == 0);
  CHECK(events_of(fds[1]) == (POLLIN | POLLOUT));
  EXPECT(0, receive(fds[1], 10, 0));
  CHECK(is_received("", 1));
  EXPECT(0, send_file(fds[0], ""));
  EXPECT(2, write(fds[0], "xy", 2));
  EXPECT(2, receive(fds[1], 10, 0));
  CHECK(is_received("xy", 1));
  EXPECT(-EAGAIN, receive(fds[1], 10, MSG_DONTWAIT));
  CHECK(message.msg_flags == 0x777 && message.msg_controllen == 256);

  // a receive that does not ask for them opens the descriptors as well
  EXPECT(4, send_file(fds[0], "abcd"));
  EXPECT(4, read(fds[1], buffer, 10));
  EXPECT(0, close(next));
  EXPECT(4, send_file(fds[0], "abcd"));
  struct iovec vector = {buffer, 10};
  message = (struct msghdr) {.msg_iov = &vector, .msg_iovlen = 1};
  EXPECT(4, recvmsg(fds[1], &message, 0));
  CHECK(message.msg_flags == 0 && message.msg_controllen == 0);
  EXPECT(0, close(next));
  EXPECT(0, send_file(fds[0], ""));
  EXPECT(0, recv(fds[1], buffer, 10, 0));
  EXPECT(0, close(next));
  EXPECT(-EBADF, close(next));

  set_nonblock(fds[0]);
  int count = 0;
  while (send_file(fds[0], "a") == 1) {
    count++;
  }
  CHECK(count == 64 && errno == EAGAIN && events_of(fds[0]) == 0);
  CHECK(available(fds[1]) == 64 * (1 + CONTROL_SIZE(1)));
  close_both(fds);
  end();
  return 0;
}

API int files_with_datagrams() {
  fresh();
  int fds[2];
  EXPECT(0, socketpair(AF_UNIX, SOCK_DGRAM, 0, fds));
  EXPECT(3, send_file(fds[0], "abc"));
  CHECK(available(fds[1]) == 16 + 3 + CONTROL_SIZE(1) && next_size(fds[1]) == 3 && event_data(fds[1]) == 3);
  EXPECT(3, receive(fds[1], 10, 0));
  CHECK(message.msg_flags == 0 && is_received("abc", 1));
  EXPECT(2, write(fds[0], "ab", 2));
  EXPECT(2, send_file(fds[0], "cd"));
  EXPECT(0, send_file(fds[0], ""));
  EXPECT(2, write(fds[0], "ef", 2));
  EXPECT(2, receive(fds[1], 10, 0));
  CHECK(is_received("ab", 0));
  EXPECT(1, receive(fds[1], 1, 0));
  CHECK(message.msg_flags == MSG_TRUNC && is_received("c", 1));
  EXPECT(0, receive(fds[1], 10, 0));
  CHECK(is_received("", 1));
  EXPECT(2, receive(fds[1], 10, 0));
  CHECK(is_received("ef", 0));
  int next = next_descriptor();
  EXPECT(4, send_file(fds[0], "abcd"));
  EXPECT(4, recv(fds[1], buffer, 10, 0));
  EXPECT(0, close(next));

  int count = 0;
  while (send_file(fds[0], "a") == 1) {
    count++;
  }
  CHECK(count == 22 && errno == ENOBUFS);
  close_both(fds);
  end();
  return 0;
}

// A file that was sent stays open until it is received, or until nobody can do that any more
API int files_on_their_way() {
  fresh();
  int fds[2], pipes[2], pair[2];
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  EXPECT(0, pipe(pipes));
  EXPECT(2, send_files(fds[0], "ab", &pipes[1], 1));
  EXPECT(0, close(pipes[1]));
  EXPECT(0, close(fds[0]));
  CHECK(poll_for(pipes[0], POLLIN, 0) == 0);
  EXPECT(2, receive(fds[1], 10, 0));
  CHECK(received_count == 1);
  EXPECT(4, write(received[0], "pipe", 4));
  EXPECT(4, read(pipes[0], buffer, 10));
  CHECK(poll_for(pipes[0], POLLIN, 0) == 0);
  EXPECT(0, close(received[0]));
  EXPECT(0, read(pipes[0], buffer, 10));
  EXPECT(0, receive(fds[1], 10, 0));
  CHECK(received_count == 0);
  EXPECT(0, close(fds[1]));
  EXPECT(0, close(pipes[0]));

  for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
    for (int shut = 0; shut <= 1; shut++) {
      EXPECT(0, socketpair(AF_UNIX, type, 0, fds));
      EXPECT(0, pipe(pipes));
      EXPECT(2, send_files(fds[0], "ab", &pipes[1], 1));
      EXPECT(2, send_files(fds[0], "cd", &pipes[1], 1));
      EXPECT(0, close(pipes[1]));
      EXPECT(2, recv(fds[1], buffer, 2, 0));
      EXPECT(0, close(pipes[1])); // which was free when that opened one
      CHECK(poll_for(pipes[0], POLLIN, 0) == 0);
      EXPECT(0, shut ? shutdown(fds[1], SHUT_RD) : close(fds[1]));
      EXPECT(POLLIN | POLLHUP, wait_for(pipes[0], POLLIN));
      EXPECT(0, read(pipes[0], buffer, 10));
      close(fds[0]);
      close(pipes[0]);
      if (shut) {
        close(fds[1]);
      }
    }
  }

  // a socket goes on where it was
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  EXPECT(5, write(pair[0], "first", 5));
  EXPECT(1, send_files(fds[0], "a", &pair[1], 1));
  EXPECT(0, close(pair[1]));
  EXPECT(6, write(pair[0], "second", 6));
  EXPECT(1, receive(fds[1], 1, 0));
  CHECK(received_count == 1);
  EXPECT(11, read(received[0], buffer, 20));
  CHECK(memcmp(buffer, "firstsecond", 11) == 0);
  EXPECT(1, write(received[0], "b", 1));
  EXPECT(1, read(pair[0], buffer, 1));
  EXPECT(0, close(received[0]));
  EXPECT(0, read(pair[0], buffer, 1));
  close(pair[0]);
  close_both(fds);
  end();
  return 0;
}

API int files_refused() {
  fresh();
  int fds[2], queue = kqueue();
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  int files[] = {file, 1000};
  EXPECT(-EBADF, send_files(fds[0], "a", files, 2));
  EXPECT(-EINVAL, send_files(fds[0], "a", &queue, 1));
  EXPECT(0, available(fds[1]));
  EXPECT(0, shutdown(fds[0], SHUT_WR));
  EXPECT(-EPIPE, send_file(fds[0], "a"));
  CHECK(take_handled() == SIGPIPE);
  close_both(fds);
  EXPECT(0, socketpair(AF_UNIX, SOCK_DGRAM, 0, fds));
  EXPECT(-EBADF, send_files(fds[0], "a", files, 2));
  EXPECT(-EINVAL, send_files(fds[0], "a", &queue, 1));
  EXPECT(0, available(fds[1]));
  close_both(fds);
  close(queue);
  fds[0] = socket(AF_UNIX, SOCK_STREAM, 0);
  EXPECT(-ENOTCONN, send_file(fds[0], "a"));
  close(fds[0]);
  end();
  return 0;
}

static void do_write_with_file(struct action *action) {
  send_file(action->fd, "later");
}

// Waits for a file while there is no data
API int files_waits() {
  fresh();
  struct action action;
  for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
    int fds[2];
    EXPECT(0, socketpair(AF_UNIX, type, 0, fds));
    later(&action, do_write_with_file, fds[0], 0);
    EXPECT(5, receive(fds[1], 10, 0));
    finish(&action);
    CHECK(is_received("later", 1));
    close_both(fds);
  }
  // a message of this size does not fit until the other end reads, and has its file only once
  int fds[2];
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  data[8300] = 0;
  data[251 * 0] = 1; // no zero before
  for (int i = 0; i < 8300; i++) {
    data[i] = (char) (i % 250 + 1);
  }
  set_time(fds[0], SO_SNDTIMEO, 50);
  EXPECT(8192 - CONTROL_SIZE(1), send_file(fds[0], data));
  set_time(fds[0], SO_SNDTIMEO, 0);
  EXPECT(8192 - CONTROL_SIZE(1), receive(fds[1], MAX_SIZE, 0));
  CHECK(received_count == 1 && close(received[0]) == 0);
  EXPECT(0, available(fds[1]));
  close_both(fds);
  end();
  return 0;
}

static long timed;

static long receive_all(int fd, int size, int flags) {
  long begin = millis();
  long result = CALL(recv(fd, buffer, size, MSG_WAITALL | flags));
  timed = millis() - begin;
  return result;
}

static void do_write_twice(struct action *action) {
  write(action->fd, "la", 2);
  usleep(20000);
  write(action->fd, "ter", 3);
}

// On a connection whose other end is the first one, and which takes this many bytes
static int wait_for_all(int *fds, int size) {
  struct action action;
  set_time(fds[1], SO_RCVTIMEO, 100);
  EXPECT(6, write(fds[0], "abcdef", 6));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  EXPECT(4, receive_all(fds[1], 4, 0));
  EXPECT(-EAGAIN, receive_all(fds[1], 4, 0));
  CHECK(timed >= 90 && available(fds[1]) == 2);
  later(&action, do_write_twice, fds[0], 0);
  EXPECT(7, receive_all(fds[1], 7, MSG_PEEK));
  finish(&action);
  CHECK(memcmp(buffer, "eflater", 7) == 0 && available(fds[1]) == 7);
  EXPECT(7, receive_all(fds[1], 7, 0));
  CHECK(memcmp(buffer, "eflater", 7) == 0 && available(fds[1]) == 0);

  // a signal leaves the data where it is
  EXPECT(2, write(fds[0], "ab", 2));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  later(&action, do_kill_and_write, fds[0], SIGUSR1);
  EXPECT(-EINTR, receive_all(fds[1], 7, 0));
  finish(&action);
  CHECK(take_handled() == SIGUSR1);
  EXPECT(7, receive_all(fds[1], 7, 0));
  EXPECT(2, write(fds[0], "ab", 2));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  later(&action, do_kill_and_write, fds[0], SIGUSR2);
  EXPECT(7, receive_all(fds[1], 7, 0));
  finish(&action);
  CHECK(take_handled() == SIGUSR2);

  // takes what there is, and waits for the rest
  EXPECT(-EAGAIN, receive_all(fds[1], 4, MSG_DONTWAIT));
  CHECK(timed < 90);
  EXPECT(2, write(fds[0], "ab", 2));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  EXPECT(2, receive_all(fds[1], 4, MSG_DONTWAIT));
  CHECK(timed >= 90 && available(fds[1]) == 0);
  EXPECT(2, write(fds[0], "ab", 2));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  later(&action, do_kill, 0, SIGUSR2);
  EXPECT(2, receive_all(fds[1], size + 1, 0));
  finish(&action);
  CHECK(take_handled() == SIGUSR2 && timed < 90);

  int flags = fcntl(fds[1], F_GETFL);
  fcntl(fds[1], F_SETFL, flags | O_NONBLOCK);
  EXPECT(-EAGAIN, receive_all(fds[1], 4, 0));
  EXPECT(2, write(fds[0], "ab", 2));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  EXPECT(-EAGAIN, receive_all(fds[1], 4, 0));
  CHECK(timed < 90 && available(fds[1]) == 2);
  EXPECT(2, receive_all(fds[1], size + 1, 0));
  CHECK(timed >= 90);
  fcntl(fds[1], F_SETFL, flags);

  struct iovec vectors[] = {{buffer, 3}, {buffer + 100, 4}};
  message = (struct msghdr) {.msg_iov = vectors, .msg_iovlen = 2};
  EXPECT(2, write(fds[0], "ab", 2));
  later(&action, do_write, fds[0], 0);
  EXPECT(7, recvmsg(fds[1], &message, MSG_WAITALL));
  finish(&action);
  CHECK(message.msg_flags == MSG_WAITALL && memcmp(buffer, "abl", 3) == 0 && memcmp(buffer + 100, "ater", 4) == 0);

  EXPECT(2, write(fds[0], "ab", 2));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  later(&action, do_close, fds[0], 0);
  EXPECT(2, receive_all(fds[1], 4, 0));
  finish(&action);
  EXPECT(0, receive_all(fds[1], 4, 0));
  close(fds[1]);
  return 0;
}

static void do_write_much(struct action *action) {
  for (int written = 0; written < action->signum; written += 10000) {
    action->result += write(action->fd, data + written, 10000);
  }
}

// More than fits into the buffer of the socket
static int wait_for_much(int *fds, int size) {
  struct action action;
  later(&action, do_write_much, fds[0], size);
  EXPECT(size, receive_all(fds[1], size, 0));
  CHECK(finish(&action) == size && memcmp(buffer, data, size) == 0 && available(fds[1]) == 0);
  close_both(fds);
  return 0;
}

API int stream_waits_for_all() {
  start();
  int fds[2];
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  int line = wait_for_all(fds, 8192);
  if (line) {
    return line;
  }
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  return wait_for_much(fds, 50000);
}

API int tcp_waits_for_all() {
  start();
  int fds[2];
  CHECK(new_connection(fds));
  int line = wait_for_all(fds, option_of(fds[1], SOL_SOCKET, SO_RCVBUF));
  if (line) {
    return line;
  }
  CHECK(new_connection(fds));
  return wait_for_much(fds, 1000000);
}

// Without another thread nothing comes while this waits
API int tcp_waits_for_nothing() {
  start();
  int fds[2];
  CHECK(new_connection(fds));
  set_time(fds[1], SO_RCVTIMEO, 100);
  EXPECT(-EAGAIN, receive_all(fds[1], 4, 0));
  CHECK(timed >= 90);
  EXPECT(6, write(fds[0], "abcdef", 6));
  EXPECT(4, receive_all(fds[1], 4, 0));
  EXPECT(-EAGAIN, receive_all(fds[1], 4, 0));
  CHECK(timed >= 90 && available(fds[1]) == 2);
  EXPECT(2, receive_all(fds[1], 4, MSG_DONTWAIT));
  CHECK(timed >= 90 && memcmp(buffer, "ef", 2) == 0);
  EXPECT(-EAGAIN, receive_all(fds[1], 4, MSG_DONTWAIT));
  CHECK(timed < 90);
  int size = option_of(fds[1], SOL_SOCKET, SO_RCVBUF) + 1;
  EXPECT(2, write(fds[0], "gh", 2));
  EXPECT(2, receive_all(fds[1], size, 0));
  CHECK(timed >= 90 && memcmp(buffer, "gh", 2) == 0);
  EXPECT(2, write(fds[0], "ij", 2));
  EXPECT(0, close(fds[0]));
  EXPECT(2, receive_all(fds[1], 4, 0));
  EXPECT(0, receive_all(fds[1], 4, 0));
  close(fds[1]);
  return 0;
}

// What is in front of the data counts, and data with a file of its own ends the wait
API int waits_for_all_with_files() {
  fresh();
  struct action action;
  int fds[2];
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  set_time(fds[1], SO_RCVTIMEO, 100);
  EXPECT(2, write(fds[0], "ab", 2));
  later(&action, do_write_with_file, fds[0], 0);
  EXPECT(2, receive(fds[1], 4, MSG_WAITALL));
  finish(&action);
  CHECK(is_received("ab", 0) && timed < 90);
  EXPECT(5, receive(fds[1], 5, MSG_WAITALL));
  CHECK(is_received("later", 1));
  EXPECT(2, send_file(fds[0], "ab"));
  later(&action, do_write_with_file, fds[0], 0);
  EXPECT(2, receive(fds[1], 4, MSG_WAITALL));
  finish(&action);
  CHECK(is_received("ab", 1));
  EXPECT(5, receive(fds[1], 5, 0));
  CHECK(is_received("later", 1));
  EXPECT(2, send_file(fds[0], "ab"));
  later(&action, do_write, fds[0], 0);
  EXPECT(7, receive(fds[1], 7, MSG_WAITALL));
  finish(&action);
  CHECK(is_received("ablater", 1) && message.msg_flags == MSG_WAITALL);
  EXPECT(2, send_file(fds[0], "ab"));
  EXPECT(2, receive(fds[1], 4, MSG_WAITALL)); // when the time is up
  CHECK(is_received("ab", 1) && available(fds[1]) == 0);
  close_both(fds);
  end();
  return 0;
}

// A message comes as it is, and only TCP has urgent data
API int flags_of_messages() {
  start();
  int fds[2];
  EXPECT(0, socketpair(AF_UNIX, SOCK_DGRAM, 0, fds));
  EXPECT(2, write(fds[0], "ab", 2));
  EXPECT(2, write(fds[0], "cd", 2));
  EXPECT(2, receive_all(fds[1], 4, MSG_PEEK));
  EXPECT(2, receive_all(fds[1], 4, 0));
  EXPECT(2, receive_all(fds[1], 4, MSG_DONTWAIT));
  EXPECT(-EAGAIN, receive_all(fds[1], 4, MSG_DONTWAIT));
  EXPECT(-EOPNOTSUPP, send(fds[0], "a", 1, MSG_OOB));
  EXPECT(-EOPNOTSUPP, recv(fds[1], buffer, 1, MSG_OOB));
  close_both(fds);

  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  EXPECT(-EOPNOTSUPP, send(fds[0], "a", 1, MSG_OOB));
  EXPECT(-EOPNOTSUPP, recv(fds[1], buffer, 1, MSG_OOB));
  EXPECT(1, write(fds[0], "a", 1));
  EXPECT(-EOPNOTSUPP, recv(fds[1], buffer, 1, MSG_OOB));
  EXPECT(1, available(fds[1]));
  close_both(fds);

  struct sockaddr_in address;
  fds[0] = socket(AF_INET, SOCK_DGRAM, 0);
  fds[1] = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(bind_free(fds[1], &address));
  EXPECT(0, connect(fds[0], (struct sockaddr *) &address, sizeof(address)));
  EXPECT(2, write(fds[0], "ab", 2));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  EXPECT(2, receive_all(fds[1], 4, 0));
  EXPECT(-EOPNOTSUPP, send(fds[0], "a", 1, MSG_OOB));
  EXPECT(-EOPNOTSUPP, recv(fds[1], buffer, 1, MSG_OOB));
  close_both(fds);
  return 0;
}

#if TARGET_OS_IPHONE
// What the source of the kernel of iOS 7 tells, where macOS differs or was not asked
API int files_without_room() {
  fresh();
  int fds[2], files[] = {file, file, file}, next = next_descriptor();
  int control[7] = {0};
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  int first = next_descriptor();
  EXPECT(2, send_files(fds[0], "ab", files, 3));
  EXPECT(2, receive(fds[1], 10, MSG_PEEK));
  CHECK(received_count == 3 && (received[0] | received[1] | received[2]) == 0 && next_descriptor() == first);
  struct iovec vector = {buffer, 10};
  message = (struct msghdr) {.msg_iov = &vector, .msg_iovlen = 1, .msg_control = control, .msg_controllen = 18};
  EXPECT(2, recvmsg(fds[1], &message, 0));
  CHECK(message.msg_controllen == 18 && message.msg_flags == MSG_CTRUNC);
  CHECK(control[0] == CONTROL_SIZE(3) && control[1] == SOL_SOCKET && control[2] == SCM_RIGHTS && control[3] == first && control[5] == 0);
  CHECK(next_descriptor() == first + 3);
  for (int i = 0; i < 3; i++) {
    EXPECT(0, close(first + i));
  }
  message = (struct msghdr) {.msg_iov = &vector, .msg_iovlen = 1, .msg_control = control, .msg_controllen = 11};
  EXPECT(-EINVAL, sendmsg(fds[0], &message, 0));
  control[0] = CONTROL_SIZE(1);
  control[2] = SCM_RIGHTS + 1;
  message.msg_controllen = CONTROL_SIZE(1);
  EXPECT(-EINVAL, sendmsg(fds[0], &message, 0));
  control[0] = CONTROL_SIZE(2);
  control[2] = SCM_RIGHTS;
  EXPECT(-EINVAL, sendmsg(fds[0], &message, 0));
  EXPECT(0, available(fds[1]));
  close_both(fds);
  CHECK(next_descriptor() == next);

  CHECK(new_connection(fds)); // which on macOS sends the data alone
  EXPECT(-EINVAL, send_file(fds[0], "a"));
  CHECK(poll_for(fds[1], POLLIN, 10) == 0);
  close_both(fds);
  end();
  return 0;
}
#endif
