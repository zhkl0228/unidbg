#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

// Sockets, pipes and poll for SocketIoTest. A function returns 0, or the line of what was wrong. The expected values are
// those of macOS, where "clang -dynamiclib" builds this too.

#define API __attribute__((visibility("default")))
#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define CALL(call) (errno = 0, result_of(call)) // the result, or the negative errno
#define EXPECT(expected, call) CHECK(CALL(call) == (expected))

#define MAX_SIZE (1 << 20)
#define ALL_INPUT (POLLIN | POLLRDNORM | POLLPRI | POLLRDBAND)

static char data[MAX_SIZE], buffer[MAX_SIZE];

static long result_of(long ret) {
  return ret == -1 ? -errno : ret;
}

static volatile int handled;

static void handle(int signum) {
  handled = handled * 100 + signum;
}

static void set_handler(int signum, void (*handler)(int), int flags) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = handler;
  action.sa_flags = flags;
  sigaction(signum, &action, NULL);
}

// The signals that were handled since the last call
static int take_handled() {
  int signals = handled;
  handled = 0;
  return signals;
}

static void start() {
  set_handler(SIGPIPE, handle, 0);
  set_handler(SIGUSR1, handle, 0);
  set_handler(SIGUSR2, handle, SA_RESTART);
  handled = 0;
  for (int i = 0; i < MAX_SIZE; i++) {
    data[i] = (char) (i % 251);
  }
}

static int poll_for(int fd, int events, int timeout) {
  struct pollfd ready = {.fd = fd, .events = (short) events};
  int count = poll(&ready, 1, timeout);
  return count == -1 ? -errno : count == 0 ? 0 : ready.revents;
}

static int events_of(int fd) {
  return poll_for(fd, POLLIN | POLLOUT, 0);
}

static int wait_for(int fd, int events) {
  return poll_for(fd, events, 5000);
}

static void set_nonblock(int fd) {
  int nonblock = 1;
  ioctl(fd, FIONBIO, &nonblock);
}

static int available(int fd) {
  int count = -1;
  return ioctl(fd, FIONREAD, &count) == -1 ? -errno : count;
}

// The option, or the negative errno
static int option_of(int fd, int level, int option) {
  int value = -1;
  socklen_t size = sizeof(value);
  return getsockopt(fd, level, option, &value, &size) == -1 ? -errno : value;
}

static int error_of(int fd) {
  return option_of(fd, SOL_SOCKET, SO_ERROR);
}

static int set_option(int fd, int level, int option, int value) {
  return setsockopt(fd, level, option, &value, sizeof(value));
}

static void set_time(int fd, int option, int millis) {
  struct timeval time = {.tv_sec = millis / 1000, .tv_usec = millis % 1000 * 1000};
  setsockopt(fd, SOL_SOCKET, option, &time, sizeof(time));
}

static void close_both(const int *fds) {
  close(fds[0]);
  close(fds[1]);
}

// What another thread does once this one waits
struct action {
  void (*run)(struct action *);
  int fd;
  int signum;
  pthread_t caller;
  pthread_t thread;
  long result;
};

static void *run_later(void *arg) {
  struct action *action = arg;
  usleep(20000);
  action->run(action);
  return NULL;
}

static void later(struct action *action, void (*run)(struct action *), int fd, int signum) {
  action->run = run;
  action->fd = fd;
  action->signum = signum;
  action->caller = pthread_self();
  action->result = 0;
  pthread_create(&action->thread, NULL, run_later, action);
}

static long finish(struct action *action) {
  pthread_join(action->thread, NULL);
  return action->result;
}

static void do_write(struct action *action) {
  write(action->fd, "later", 5);
}

static void do_close(struct action *action) {
  close(action->fd);
}

static void do_shutdown(struct action *action) {
  shutdown(action->fd, SHUT_RDWR);
}

static void do_kill(struct action *action) {
  pthread_kill(action->caller, action->signum);
}

static void do_kill_and_write(struct action *action) {
  do_kill(action);
  usleep(20000);
  do_write(action);
}

// Reads up to the end, and checks what comes
static void do_drain(struct action *action) {
  static char part[5000];
  ssize_t count;
  while ((count = read(action->fd, part, sizeof(part))) > 0) {
    for (int i = 0; i < count; i++) {
      if (part[i] != (char) ((action->result + i) % 251)) {
        action->result = -1;
        return;
      }
    }
    action->result += count;
  }
}

// Writes until there is no space
static long fill(int fd, int size) {
  long total = 0, written;
  while ((written = CALL(write(fd, data, size))) > 0) {
    total += written;
  }
  return written == -EAGAIN ? total : written;
}

API int pipes() {
  int fds[2];
  struct stat stat;
  start();
  CHECK(pipe(fds) == 0 && fds[0] >= 3 && fds[1] > fds[0]);
  CHECK(poll_for(fds[0], POLLIN, 0) == 0 && poll_for(fds[1], POLLOUT, 0) == POLLOUT);
  EXPECT(3, write(fds[1], "abc", 3));
  CHECK(poll_for(fds[0], POLLIN, 0) == POLLIN && available(fds[0]) == 3);
  CHECK(fstat(fds[0], &stat) == 0 && stat.st_mode == (S_IFIFO | 0660) && stat.st_size == 3 && stat.st_blksize == 16384);
  EXPECT(3, read(fds[0], buffer, 10));
  CHECK(memcmp(buffer, "abc", 3) == 0);
  EXPECT(0, read(fds[0], buffer, 0));
  EXPECT(0, write(fds[1], buffer, 0));
  EXPECT(-ESPIPE, lseek(fds[0], 0, SEEK_CUR));
  EXPECT(-EBADF, read(fds[1], buffer, 1));
  EXPECT(-EBADF, write(fds[0], buffer, 1));
  EXPECT(-EBADF, fcntl(fds[0], F_GETPATH, buffer));
  EXPECT(-ENOTSOCK, recv(fds[0], buffer, 1, 0));
  EXPECT(-ENOTSOCK, listen(fds[0], 1));
  EXPECT(-ENOTSOCK, accept(fds[0], NULL, NULL));

  set_nonblock(fds[0]);
  CHECK(fcntl(fds[0], F_GETFL) == O_NONBLOCK);
  EXPECT(-EAGAIN, read(fds[0], buffer, 1));
  EXPECT(0, fcntl(fds[0], F_SETFL, 0));
  CHECK(fcntl(fds[0], F_GETFL) == 0);
  close_both(fds);
  return 0;
}

API int pipe_space() {
  const int sizes[][2] = {{1, 65536}, {100, 65500}, {511, 65408}, {512, 65536}, {1000, 65536}, {10000, 65536}, {70000, 65536}};
  int fds[2];
  for (int i = 0; i < 7; i++) {
    pipe(fds);
    set_nonblock(fds[1]);
    CHECK(fill(fds[1], sizes[i][0]) == sizes[i][1]);
    CHECK(poll_for(fds[1], POLLOUT, 0) == 0);
    EXPECT(sizes[i][1], read(fds[0], buffer, MAX_SIZE));
    close_both(fds);
  }
  pipe(fds);
  set_nonblock(fds[1]);
  EXPECT(65536, write(fds[1], data, 70000));
  EXPECT(511, read(fds[0], buffer, 511));
  EXPECT(-EAGAIN, write(fds[1], data, 512)); // up to PIPE_BUF at once or not at all
  CHECK(poll_for(fds[1], POLLOUT, 0) == 0);
  EXPECT(1, read(fds[0], buffer, 1));
  CHECK(poll_for(fds[1], POLLOUT, 0) == POLLOUT);
  EXPECT(512, write(fds[1], data, 600));
  close_both(fds);
  return 0;
}

API int pipe_ends() {
  int fds[2], copy;
  start();
  pipe(fds);
  EXPECT(2, write(fds[1], "ab", 2));
  copy = dup(fds[1]);
  CHECK(copy > 0);
  close(fds[1]);
  CHECK(poll_for(fds[0], POLLIN, 0) == POLLIN);
  EXPECT(1, write(copy, "c", 1));
  close(copy);
  CHECK(poll_for(fds[0], POLLIN, 0) == (POLLIN | POLLHUP));
  EXPECT(3, read(fds[0], buffer, 10));
  EXPECT(0, read(fds[0], buffer, 10));
  CHECK(poll_for(fds[0], POLLIN, 0) == (POLLIN | POLLHUP) && poll_for(fds[0], POLLOUT, 0) == POLLHUP);
  close(fds[0]);

  pipe(fds);
  close(fds[0]);
  CHECK(poll_for(fds[1], POLLOUT, 0) == POLLHUP && poll_for(fds[1], 0, 0) == 0);
  EXPECT(-EPIPE, write(fds[1], data, 1));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(-EPIPE, write(fds[1], data, 0));
  CHECK(take_handled() == SIGPIPE);
  set_handler(SIGPIPE, SIG_IGN, 0);
  EXPECT(-EPIPE, write(fds[1], data, 1));
  CHECK(take_handled() == 0);
  close(fds[1]);
  return 0;
}

API int pipe_waits() {
  int fds[2];
  struct action action;
  start();
  pipe(fds);
  later(&action, do_write, fds[1], 0);
  EXPECT(5, read(fds[0], buffer, 10));
  finish(&action);
  later(&action, do_write, fds[1], 0);
  CHECK(wait_for(fds[0], POLLIN) == POLLIN);
  finish(&action);
  EXPECT(5, read(fds[0], buffer, 10));
  later(&action, do_close, fds[1], 0);
  EXPECT(0, read(fds[0], buffer, 10));
  finish(&action);
  close(fds[0]);

  pipe(fds);
  later(&action, do_drain, fds[0], 0);
  EXPECT(MAX_SIZE, write(fds[1], data, MAX_SIZE));
  close(fds[1]);
  CHECK(finish(&action) == MAX_SIZE);
  close(fds[0]);

  // Not the number of bytes that were written before
  pipe(fds);
  later(&action, do_close, fds[0], 0);
  EXPECT(-EPIPE, write(fds[1], data, 70000));
  finish(&action);
  CHECK(take_handled() == SIGPIPE);
  close(fds[1]);
  return 0;
}

API int poll_masks() {
  int fds[2], pair[2];
  struct pollfd files[3];
  pipe(fds);
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  write(fds[1], "a", 1);
  write(pair[1], "a", 1);
  CHECK(poll_for(fds[0], ALL_INPUT, 0) == ALL_INPUT);
  CHECK(poll_for(pair[0], ALL_INPUT, 0) == (POLLIN | POLLRDNORM));
  CHECK(poll_for(pair[0], POLLPRI, 0) == 0);
  CHECK(poll_for(pair[0], POLLOUT | POLLWRBAND, 0) == (POLLOUT | POLLWRBAND));
  CHECK(poll_for(fds[1], POLLOUT | POLLWRBAND, 0) == (POLLOUT | POLLWRBAND));
  CHECK(poll_for(fds[0], POLLHUP, 0) == 0);

  files[0] = (struct pollfd) {.fd = fds[0], .events = POLLIN};
  files[1] = (struct pollfd) {.fd = -1, .events = POLLIN, .revents = 7};
  files[2] = (struct pollfd) {.fd = 99, .events = POLLIN};
  EXPECT(2, poll(files, 3, 1000));
  CHECK(files[0].revents == POLLIN && files[1].revents == 0 && files[2].revents == POLLNVAL);
  CHECK(poll_for(99, 0, 0) == 0);

  close(fds[1]);
  close(pair[1]);
  CHECK(poll_for(fds[0], ALL_INPUT, 0) == (ALL_INPUT | POLLHUP));
  CHECK(poll_for(pair[0], ALL_INPUT, 0) == (ALL_INPUT | POLLHUP));
  CHECK(poll_for(pair[0], POLLHUP, 0) == POLLHUP);
  close(fds[0]);
  close(pair[0]);
  return 0;
}

static long millis() {
  struct timeval now;
  gettimeofday(&now, NULL);
  return now.tv_sec * 1000 + now.tv_usec / 1000;
}

API int time_limits() {
  int fds[2];
  long before = millis();
  struct timeval time = {.tv_usec = 30000};
  EXPECT(0, poll(NULL, 0, 30));
  CHECK(millis() - before >= 28);
  before = millis();
  EXPECT(0, select(0, NULL, NULL, NULL, &time));
  CHECK(millis() - before >= 28);
  pipe(fds);
  before = millis();
  CHECK(poll_for(fds[0], POLLIN, 30) == 0);
  CHECK(millis() - before >= 28);
  close_both(fds);
  return 0;
}

API int selects() {
  int fds[2], high[2];
  fd_set input, output, except;
  struct timeval none = {0}, negative = {.tv_sec = -1};
  struct action action;
  pipe(fds);
  CHECK(dup2(fds[0], 100) == 100 && dup2(fds[1], 101) == 101);
  high[0] = 100;
  high[1] = 101;
  close_both(fds);
  FD_ZERO(&input);
  FD_ZERO(&output);
  FD_ZERO(&except);
  FD_SET(high[0], &input);
  FD_SET(high[0], &except);
  EXPECT(0, select(102, &input, NULL, &except, &none));
  CHECK(!FD_ISSET(high[0], &input) && !FD_ISSET(high[0], &except));
  FD_SET(high[0], &input);
  FD_SET(high[1], &output);
  EXPECT(1, select(102, &input, &output, NULL, NULL));
  CHECK(!FD_ISSET(high[0], &input) && FD_ISSET(high[1], &output));
  write(high[1], "a", 1);
  FD_SET(high[0], &input);
  EXPECT(2, select(102, &input, &output, NULL, NULL));
  CHECK(FD_ISSET(high[0], &input) && FD_ISSET(high[1], &output));
  read(high[0], buffer, 1);
  later(&action, do_write, high[1], 0);
  EXPECT(1, select(101, &input, NULL, NULL, NULL));
  finish(&action);
  EXPECT(-EINVAL, select(-1, NULL, NULL, NULL, &none));
  EXPECT(-EINVAL, select(0, NULL, NULL, NULL, &negative));
  close_both(high);
  FD_SET(high[0], &input);
  EXPECT(-EBADF, select(101, &input, NULL, NULL, &none));
  return 0;
}

API int stream_pair() {
  int fds[2];
  struct sockaddr_un name;
  struct stat stat;
  struct iovec parts[] = {{.iov_base = "ab", .iov_len = 2}, {.iov_base = NULL, .iov_len = 0}, {.iov_base = "cde", .iov_len = 3}};
  socklen_t size = sizeof(name);
  start();
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  EXPECT(5, writev(fds[0], parts, 3));
  CHECK(events_of(fds[0]) == POLLOUT && events_of(fds[1]) == (POLLIN | POLLOUT));
  CHECK(available(fds[1]) == 5 && option_of(fds[1], SOL_SOCKET, SO_NREAD) == 5 && option_of(fds[1], SOL_SOCKET, SO_TYPE) == SOCK_STREAM);
  CHECK(fstat(fds[1], &stat) == 0 && S_ISSOCK(stat.st_mode) && stat.st_size == 5 && stat.st_blksize == 8192);
  EXPECT(2, recv(fds[1], buffer, 2, MSG_PEEK));
  EXPECT(5, recvfrom(fds[1], buffer, 10, 0, (struct sockaddr *) &name, &size));
  CHECK(memcmp(buffer, "abcde", 5) == 0 && size == 0);
  EXPECT(0, write(fds[0], "", 0));
  EXPECT(-EAGAIN, recv(fds[1], buffer, 1, MSG_DONTWAIT));
  EXPECT(-ESPIPE, lseek(fds[0], 0, SEEK_CUR));

  size = sizeof(name);
  CHECK(getsockname(fds[0], (struct sockaddr *) &name, &size) == 0 && size == 16 && name.sun_len == 16 && name.sun_family == AF_UNIX);
  size = 1;
  CHECK(getpeername(fds[0], (struct sockaddr *) &name, &size) == 0 && size == 16);
  EXPECT(-EISCONN, connect(fds[0], (struct sockaddr *) &name, 16));
  EXPECT(-EINVAL, listen(fds[0], 1));
  EXPECT(-EINVAL, accept(fds[0], NULL, NULL));

  EXPECT(-EINVAL, shutdown(fds[0], 7));
  EXPECT(0, shutdown(fds[1], SHUT_WR));
  EXPECT(-ENOTCONN, shutdown(fds[1], SHUT_WR));
  EXPECT(-EPIPE, write(fds[1], data, 1));
  CHECK(take_handled() == SIGPIPE);
  CHECK(poll_for(fds[0], POLLIN, 0) == (POLLIN | POLLHUP));
  EXPECT(0, read(fds[0], buffer, 1));
  EXPECT(0, shutdown(fds[1], SHUT_RD));
  EXPECT(1, write(fds[0], data, 1)); // and nobody gets it
  CHECK(poll_for(fds[0], POLLOUT, 0) == 0);

  close(fds[1]);
  CHECK(events_of(fds[0]) == (POLLIN | POLLHUP) && error_of(fds[0]) == 0);
  EXPECT(-EPIPE, send(fds[0], data, 1, MSG_NOSIGNAL));
  CHECK(take_handled() == 0);
  EXPECT(-EPIPE, send(fds[0], data, 1, 0));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(-EINVAL, set_option(fds[0], SOL_SOCKET, SO_NOSIGPIPE, 1)); // too late
  EXPECT(-EINVAL, getpeername(fds[0], (struct sockaddr *) &name, &size));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_WR));
  close(fds[0]);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  EXPECT(0, set_option(fds[0], SOL_SOCKET, SO_NOSIGPIPE, 1));
  close(fds[1]);
  EXPECT(-EPIPE, write(fds[0], data, 1));
  CHECK(take_handled() == 0 && option_of(fds[0], SOL_SOCKET, SO_NOSIGPIPE) == 1);
  close(fds[0]);

  EXPECT(-EOPNOTSUPP, socketpair(AF_INET, SOCK_STREAM, 0, fds));
  EXPECT(-EPROTONOSUPPORT, socketpair(AF_UNIX, SOCK_RAW, 0, fds));
  EXPECT(-EPROTONOSUPPORT, socketpair(AF_UNIX, SOCK_STREAM, 7, fds));
  return 0;
}

API int stream_pair_waits() {
  const int sizes[][2] = {{1, 8192}, {100, 8100}, {1000, 8000}, {2047, 8188}, {2049, 6147}, {3000, 8192}, {10000, 8192}};
  int fds[2];
  struct action action;
  start();
  for (int i = 0; i < 7; i++) {
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    set_nonblock(fds[0]);
    CHECK(fill(fds[0], sizes[i][0]) == sizes[i][1] && available(fds[1]) == sizes[i][1]);
    close_both(fds);
  }

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  EXPECT(8192, write(fds[0], data, 8192));
  EXPECT(2047, read(fds[1], buffer, 2047));
  CHECK(poll_for(fds[0], POLLOUT, 0) == 0);
  EXPECT(1, read(fds[1], buffer, 1));
  CHECK(poll_for(fds[0], POLLOUT, 0) == POLLOUT);
  close_both(fds);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  later(&action, do_drain, fds[1], 0);
  EXPECT(MAX_SIZE, write(fds[0], data, MAX_SIZE));
  close(fds[0]);
  CHECK(finish(&action) == MAX_SIZE);
  close(fds[1]);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  later(&action, do_write, fds[1], 0);
  EXPECT(5, read(fds[0], buffer, 10));
  finish(&action);
  set_time(fds[0], SO_RCVTIMEO, 30);
  EXPECT(-EAGAIN, read(fds[0], buffer, 10));
  later(&action, do_close, fds[1], 0);
  set_time(fds[0], SO_RCVTIMEO, 0);
  EXPECT(0, read(fds[0], buffer, 10));
  finish(&action);
  close(fds[0]);
  return 0;
}

API int datagram_pair() {
  int fds[2], count = 0;
  struct sockaddr_un name;
  socklen_t size = sizeof(name);
  start();
  EXPECT(0, socketpair(AF_UNIX, SOCK_DGRAM, 0, fds));
  EXPECT(6, send(fds[0], "abcdef", 6, 0));
  EXPECT(2, send(fds[0], "gh", 2, 0));
  EXPECT(0, send(fds[0], "", 0, 0));
  CHECK(available(fds[1]) == 56 && option_of(fds[1], SOL_SOCKET, SO_NREAD) == 6 && option_of(fds[1], SOL_SOCKET, SO_TYPE) == SOCK_DGRAM);
  EXPECT(3, recvfrom(fds[1], buffer, 3, 0, (struct sockaddr *) &name, &size)); // the rest of it is lost
  CHECK(memcmp(buffer, "abc", 3) == 0 && size == 16 && name.sun_family == AF_UNIX);
  EXPECT(2, recv(fds[1], buffer, 30, MSG_PEEK));
  EXPECT(2, read(fds[1], buffer, 30));
  CHECK(poll_for(fds[1], POLLIN, 0) == POLLIN);
  EXPECT(0, read(fds[1], buffer, 30));
  EXPECT(-EAGAIN, recv(fds[1], buffer, 1, MSG_DONTWAIT));
  EXPECT(-EMSGSIZE, send(fds[0], data, 2049, 0));
  while (CALL(send(fds[0], data, 100, 0)) == 100) {
    count++;
  }
  CHECK(errno == ENOBUFS && count == 32); // it does not wait
  close_both(fds);

  socketpair(AF_UNIX, SOCK_DGRAM, 0, fds);
  EXPECT(0, shutdown(fds[1], SHUT_WR));
  CHECK(poll_for(fds[0], POLLIN, 0) == 0);
  EXPECT(-EPIPE, send(fds[1], data, 1, 0));
  CHECK(take_handled() == SIGPIPE);
  close(fds[1]);
  CHECK(events_of(fds[0]) == (POLLIN | POLLOUT));
  EXPECT(-ECONNRESET, send(fds[0], data, 1, 0));
  EXPECT(-EDESTADDRREQ, send(fds[0], data, 1, 0));
  EXPECT(-EAGAIN, recv(fds[0], buffer, 1, MSG_DONTWAIT));
  close(fds[0]);
  return 0;
}

static struct sockaddr_in listener_address;

static struct sockaddr *address_of(struct sockaddr_in *address, int port) {
  memset(address, 0, sizeof(*address));
  address->sin_len = sizeof(*address);
  address->sin_family = AF_INET;
  address->sin_port = htons(port);
  address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return (struct sockaddr *) address;
}

// Binds to a port that is free, and gives the address
static int bind_free(int fd, struct sockaddr_in *address) {
  socklen_t size = sizeof(*address);
  return bind(fd, address_of(address, 0), size) == 0 && getsockname(fd, (struct sockaddr *) address, &size) == 0 && size == sizeof(*address);
}

static int new_listener() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  return bind_free(fd, &listener_address) && listen(fd, 5) == 0 ? fd : -1;
}

static long connect_to(int fd) {
  return CALL(connect(fd, (struct sockaddr *) &listener_address, sizeof(listener_address)));
}

// Both ends of a connection
static int new_connection(int *fds) {
  int listener = new_listener();
  fds[0] = socket(AF_INET, SOCK_STREAM, 0);
  long result = connect_to(fds[0]);
  fds[1] = accept(listener, NULL, NULL);
  close(listener);
  return result == 0 && fds[1] > 0;
}

API int tcp_unconnected() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in address;
  socklen_t size = sizeof(address);
  start();
  CHECK(getsockname(fd, (struct sockaddr *) &address, &size) == 0 && size == 16);
  CHECK(address.sin_len == 16 && address.sin_family == AF_INET && address.sin_port == 0 && address.sin_addr.s_addr == 0);
  EXPECT(-ENOTCONN, getpeername(fd, (struct sockaddr *) &address, &size));
  EXPECT(-EINVAL, accept(fd, NULL, NULL));
  CHECK(events_of(fd) == 0);
  EXPECT(-ENOTCONN, read(fd, buffer, 1));
  EXPECT(-ENOTCONN, write(fd, data, 1));
  CHECK(take_handled() == 0);
  EXPECT(-ENOTCONN, shutdown(fd, SHUT_WR));
  EXPECT(-EINVAL, bind(fd, address_of(&address, 0), 8));
  EXPECT(0, bind(fd, address_of(&address, 0), 16));
  EXPECT(-EINVAL, bind(fd, address_of(&address, 0), 16));
  close(fd);
  EXPECT(-EBADF, getsockname(fd, (struct sockaddr *) &address, &size));
  EXPECT(-EBADF, shutdown(fd, SHUT_WR));
  return 0;
}

API int tcp_connect() {
  int listener = new_listener(), fd = socket(AF_INET, SOCK_STREAM, 0), other = socket(AF_INET, SOCK_STREAM, 0), accepted;
  struct sockaddr_in address, name;
  socklen_t size = sizeof(address), name_size = sizeof(name);
  CHECK(listener > 0);
  EXPECT(-EADDRINUSE, bind(other, (struct sockaddr *) &listener_address, sizeof(listener_address)));
  close(other);
  set_nonblock(listener);
  EXPECT(-EAGAIN, accept(listener, NULL, NULL));
  CHECK(events_of(listener) == 0);
  EXPECT(-ENOTCONN, read(listener, buffer, 1));
  CHECK(connect_to(listener) == -EOPNOTSUPP);

  EXPECT(0, set_option(listener, SOL_SOCKET, SO_KEEPALIVE, 1));
  set_nonblock(fd);
  CHECK(connect_to(fd) == -EINPROGRESS);
  CHECK(wait_for(fd, POLLOUT) == POLLOUT && error_of(fd) == 0);
  CHECK(connect_to(fd) == -EISCONN);
  CHECK(wait_for(listener, POLLIN) == POLLIN);
  accepted = accept(listener, (struct sockaddr *) &address, &size);
  CHECK(accepted > 0 && size == 16);
  CHECK(getsockname(fd, (struct sockaddr *) &name, &name_size) == 0 && memcmp(&name, &address, 8) == 0);
  CHECK(getpeername(fd, (struct sockaddr *) &name, &name_size) == 0 && memcmp(&name, &listener_address, 8) == 0);
  CHECK(fcntl(accepted, F_GETFL) == (O_RDWR | O_NONBLOCK) && option_of(accepted, SOL_SOCKET, SO_KEEPALIVE) == SO_KEEPALIVE);
  EXPECT(-EINVAL, listen(fd, 5));

  EXPECT(3, send(accepted, "xyz", 3, 0));
  CHECK(wait_for(fd, POLLIN) == POLLIN && available(fd) == 3);
  size = sizeof(address);
  EXPECT(3, recvfrom(fd, buffer, 10, 0, (struct sockaddr *) &address, &size));
  CHECK(memcmp(buffer, "xyz", 3) == 0 && size == 0);
  EXPECT(-EAGAIN, read(fd, buffer, 1));
  EXPECT(1, sendto(fd, "q", 1, 0, (struct sockaddr *) &listener_address, 16));
  close(fd);
  close(accepted);
  close(listener);
  return 0;
}

API int tcp_refused() {
  int listener = new_listener(), fd = socket(AF_INET, SOCK_STREAM, 0);
  close(listener);
  CHECK(connect_to(fd) == -ECONNREFUSED);
  CHECK(connect_to(fd) == -EISCONN); // it is of no use any more
  close(fd);

  fd = socket(AF_INET, SOCK_STREAM, 0);
  set_nonblock(fd);
  long result = connect_to(fd);
  CHECK(result == -EINPROGRESS || result == -ECONNREFUSED);
  CHECK(wait_for(fd, POLLOUT) == POLLHUP);
  CHECK(error_of(fd) == (result == -EINPROGRESS ? ECONNREFUSED : 0) && error_of(fd) == 0);
  close(fd);
  return 0;
}

API int tcp_shutdown() {
  int fds[2];
  struct sockaddr_in address;
  socklen_t size = sizeof(address);
  start();
  CHECK(new_connection(fds));
  EXPECT(-EINVAL, shutdown(fds[0], 3));
  EXPECT(0, shutdown(fds[0], SHUT_WR));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_WR));
  EXPECT(-EPIPE, write(fds[0], data, 1));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(0, read(fds[1], buffer, 1));
  CHECK(poll_for(fds[1], POLLIN, 0) == (POLLIN | POLLHUP) && poll_for(fds[1], POLLOUT, 0) == POLLOUT);
  EXPECT(2, write(fds[1], "ab", 2)); // the other way goes on
  EXPECT(2, read(fds[0], buffer, 10));
  EXPECT(0, getpeername(fds[0], (struct sockaddr *) &address, &size));
  EXPECT(0, shutdown(fds[1], SHUT_WR));
  EXPECT(0, read(fds[0], buffer, 10));
  EXPECT(-EINVAL, getpeername(fds[0], (struct sockaddr *) &address, &size));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_RDWR));
  CHECK(events_of(fds[0]) == (POLLIN | POLLHUP));
  close_both(fds);

  CHECK(new_connection(fds));
  EXPECT(0, shutdown(fds[0], SHUT_RD));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_RD));
  EXPECT(0, read(fds[0], buffer, 1));
  EXPECT(1, write(fds[0], "c", 1));
  EXPECT(1, read(fds[1], buffer, 10));
  close_both(fds);
  return 0;
}

API int tcp_reset() {
  int fds[2];
  struct linger linger = {.l_onoff = 1, .l_linger = 0};
  start();
  for (int i = 0; i < 2; i++) {
    CHECK(new_connection(fds));
    EXPECT(0, setsockopt(fds[1], SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    close(fds[1]);
    CHECK(wait_for(fds[0], POLLIN) == (POLLIN | POLLHUP));
    if (i == 0) {
      EXPECT(-ECONNRESET, read(fds[0], buffer, 1));
    } else {
      EXPECT(-EPIPE, write(fds[0], data, 1));
      CHECK(take_handled() == SIGPIPE && error_of(fds[0]) == ECONNRESET && error_of(fds[0]) == 0);
    }
    EXPECT(0, read(fds[0], buffer, 1));
    EXPECT(-EPIPE, write(fds[0], data, 1));
    CHECK(take_handled() == SIGPIPE && connect_to(fds[0]) == -EISCONN);
    close(fds[0]);
  }
  return 0;
}

static void do_connect(struct action *action) {
  action->result = connect_to(action->fd);
}

API int tcp_waits() {
  int listener = new_listener(), fd = socket(AF_INET, SOCK_STREAM, 0), accepted, fds[2];
  struct action action;
  start();
  later(&action, do_connect, fd, 0);
  accepted = accept(listener, NULL, NULL);
  CHECK(accepted > 0 && finish(&action) == 0);
  close(listener);

  later(&action, do_write, fd, 0);
  EXPECT(5, read(accepted, buffer, 10));
  finish(&action);
  later(&action, do_write, fd, 0);
  CHECK(wait_for(accepted, POLLIN) == POLLIN);
  finish(&action);
  EXPECT(5, recv(accepted, buffer, 10, 0));
  set_time(accepted, SO_RCVTIMEO, 30);
  EXPECT(-EAGAIN, read(accepted, buffer, 10));
  set_time(accepted, SO_RCVTIMEO, 0);
  later(&action, do_shutdown, fd, 0);
  EXPECT(0, read(accepted, buffer, 10));
  finish(&action);
  close(fd);
  close(accepted);

  CHECK(new_connection(fds));
  later(&action, do_drain, fds[1], 0);
  EXPECT(MAX_SIZE, write(fds[0], data, MAX_SIZE));
  close(fds[0]);
  CHECK(finish(&action) == MAX_SIZE);
  close(fds[1]);

  CHECK(new_connection(fds));
  set_nonblock(fds[0]);
  while (write(fds[0], data, MAX_SIZE) > 0 || poll_for(fds[0], POLLOUT, 20) == POLLOUT) {
  }
  EXPECT(-EAGAIN, write(fds[0], data, 1));
  close_both(fds);
  return 0;
}

static volatile int info_signum;

static void handle_info(int signum, siginfo_t *info, void *context) {
  info_signum = info->si_signo;
}

API int actions() {
  struct sigaction action, old;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = handle_info;
  action.sa_flags = SA_SIGINFO | SA_RESTART;
  sigemptyset(&action.sa_mask);
  sigaddset(&action.sa_mask, SIGUSR2);
  EXPECT(0, sigaction(SIGUSR1, &action, NULL));
  memset(&old, 0x55, sizeof(old));
  EXPECT(0, sigaction(SIGUSR1, NULL, &old));
  CHECK(old.sa_sigaction == handle_info && old.sa_flags == action.sa_flags && old.sa_mask == action.sa_mask);
  EXPECT(0, pthread_kill(pthread_self(), SIGUSR1));
  CHECK(info_signum == SIGUSR1);
  start();
  EXPECT(0, sigaction(SIGPIPE, NULL, &old));
  CHECK(old.sa_handler == handle && old.sa_flags == 0 && old.sa_mask == 0);
  return 0;
}

API int signals() {
  int listener = new_listener(), fds[2];
  fd_set input;
  struct action action;
  start();
  pipe(fds);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, read(fds[0], buffer, 1));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, accept(listener, NULL, NULL));
  finish(&action);
  CHECK(take_handled() == SIGUSR1 * 100 + SIGUSR1);

  // With SA_RESTART a read goes on, but poll and select never do
  later(&action, do_kill_and_write, fds[1], SIGUSR2);
  EXPECT(5, read(fds[0], buffer, 10));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR2);
  CHECK(poll_for(fds[0], POLLIN, 1000) == -EINTR);
  finish(&action);
  later(&action, do_kill, 0, SIGUSR2);
  FD_ZERO(&input);
  FD_SET(fds[0], &input);
  EXPECT(-EINTR, select(fds[0] + 1, &input, NULL, NULL, NULL));
  finish(&action);
  CHECK(take_handled() == (SIGUSR2 * 100 + SIGUSR2) * 100 + SIGUSR2);
  close_both(fds);

  // It also goes on with a time limit
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  set_time(fds[0], SO_RCVTIMEO, 60);
  later(&action, do_kill, 0, SIGUSR2);
  EXPECT(-EAGAIN, read(fds[0], buffer, 1));
  finish(&action);
  CHECK(take_handled() == SIGUSR2);
  close_both(fds);
  close(listener);
  return 0;
}

API int options() {
  const int flags[] = {SO_REUSEADDR, SO_REUSEPORT, SO_KEEPALIVE, SO_BROADCAST, SO_DONTROUTE};
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct linger linger = {.l_onoff = 1, .l_linger = 7};
  struct timeval time = {.tv_sec = 3, .tv_usec = 250000};
  socklen_t size = sizeof(linger);
  for (int i = 0; i < 5; i++) {
    CHECK(option_of(fd, SOL_SOCKET, flags[i]) == 0);
    EXPECT(0, set_option(fd, SOL_SOCKET, flags[i], 1));
    CHECK(option_of(fd, SOL_SOCKET, flags[i]) == flags[i]);
  }
  CHECK(option_of(fd, SOL_SOCKET, SO_TYPE) == SOCK_STREAM);
  CHECK(option_of(fd, SOL_SOCKET, SO_SNDBUF) == 131072 && option_of(fd, SOL_SOCKET, SO_RCVBUF) == 131072);
  EXPECT(0, set_option(fd, SOL_SOCKET, SO_SNDBUF, 5000));
  CHECK(option_of(fd, SOL_SOCKET, SO_SNDBUF) == 5000);
  CHECK(option_of(fd, IPPROTO_TCP, TCP_NODELAY) == 0);
  EXPECT(0, set_option(fd, IPPROTO_TCP, TCP_NODELAY, 1));
  CHECK(option_of(fd, IPPROTO_TCP, TCP_NODELAY) == 4);
  CHECK(option_of(fd, IPPROTO_TCP, TCP_KEEPALIVE) == 7200);

  EXPECT(0, setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
  memset(&linger, 0, sizeof(linger));
  CHECK(getsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, &size) == 0 && size == 8 && linger.l_onoff == 1 && linger.l_linger == 7);
  EXPECT(0, setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &time, sizeof(time)));
  memset(&time, 0, sizeof(time));
  size = sizeof(time);
  CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &time, &size) == 0 && size == 16 && time.tv_sec == 3 && time.tv_usec == 250000);

  EXPECT(0, fcntl(fd, F_SETFL, O_NONBLOCK | O_APPEND));
  CHECK(fcntl(fd, F_GETFL) == (O_RDWR | O_NONBLOCK | O_APPEND));
  EXPECT(0, fcntl(fd, F_SETFL, 0));
  CHECK(fcntl(fd, F_GETFL) == O_RDWR);
  close(fd);
  return 0;
}

API int descriptors() {
  int fds[2], copy;
  pipe(fds);
  copy = fcntl(fds[1], F_DUPFD, 50);
  CHECK(copy == 50 && fcntl(fds[1], F_DUPFD_CLOEXEC, 50) == 51);
  EXPECT(1, write(copy, "a", 1));
  EXPECT(1, read(fds[0], buffer, 10));
  EXPECT(-EBADF, dup(77));
  EXPECT(-EBADF, dup2(77, 5));
  EXPECT(-EBADF, write(77, data, 1));
  EXPECT(-EBADF, read(77, buffer, 1));
  EXPECT(-EBADF, lseek(77, 0, SEEK_SET));
  close(50);
  close(51);
  close_both(fds);
  return 0;
}

API int udp() {
  int fd = socket(AF_INET, SOCK_DGRAM, 0), other = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in address, from;
  socklen_t size = sizeof(from);
  struct action action;
  start();
  CHECK(bind_free(fd, &address));
  EXPECT(-EDESTADDRREQ, send(other, data, 1, 0));
  EXPECT(-ENOTCONN, shutdown(fd, SHUT_WR));
  EXPECT(-EOPNOTSUPP, listen(fd, 1));
  EXPECT(-EOPNOTSUPP, accept(fd, NULL, NULL));
  CHECK(events_of(fd) == POLLOUT && available(fd) == 0);
  EXPECT(-EAGAIN, recv(fd, buffer, 1, MSG_DONTWAIT));
  EXPECT(5, sendto(other, "hello", 5, 0, (struct sockaddr *) &address, sizeof(address)));
  CHECK(wait_for(fd, POLLIN) == POLLIN && available(fd) == 21 && option_of(fd, SOL_SOCKET, SO_NREAD) == 5);
  EXPECT(5, recv(fd, buffer, 10, MSG_PEEK));
  EXPECT(3, recvfrom(fd, buffer, 3, 0, (struct sockaddr *) &from, &size));
  CHECK(memcmp(buffer, "hel", 3) == 0 && size == 16 && from.sin_len == 16 && from.sin_family == AF_INET && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  EXPECT(-EMSGSIZE, sendto(other, data, 9217, 0, (struct sockaddr *) &address, sizeof(address)));
  EXPECT(0, connect(other, (struct sockaddr *) &address, sizeof(address)));
  EXPECT(-EISCONN, sendto(other, data, 1, 0, (struct sockaddr *) &address, sizeof(address)));

  later(&action, do_write, other, 0);
  EXPECT(5, read(fd, buffer, 10));
  finish(&action);
  set_time(fd, SO_RCVTIMEO, 30);
  EXPECT(-EAGAIN, read(fd, buffer, 10));

  close(fd);
  EXPECT(1, write(other, data, 1));
  EXPECT(-ECONNREFUSED, read(other, buffer, 1));
  EXPECT(0, shutdown(other, SHUT_WR));
  EXPECT(-EPIPE, write(other, data, 1));
  CHECK(take_handled() == SIGPIPE && poll_for(other, POLLOUT, 0) == POLLHUP);
  EXPECT(-ENOTCONN, shutdown(other, SHUT_WR));
  EXPECT(0, shutdown(other, SHUT_RD));
  EXPECT(0, read(other, buffer, 1));
  close(other);
  return 0;
}

API int ipv6() {
  int listener = socket(AF_INET6, SOCK_STREAM, 0), fd = socket(AF_INET6, SOCK_STREAM, 0), accepted;
  struct sockaddr_in6 address = {.sin6_len = sizeof(address), .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT}, name;
  struct sockaddr_in address4;
  socklen_t size = sizeof(address);
  EXPECT(0, bind(listener, (struct sockaddr *) &address, sizeof(address)));
  CHECK(getsockname(listener, (struct sockaddr *) &address, &size) == 0 && size == 28 && address.sin6_port != 0);
  EXPECT(0, listen(listener, 1));
  EXPECT(-EAFNOSUPPORT, connect(fd, address_of(&address4, 1), sizeof(address4)));
  EXPECT(0, connect(fd, (struct sockaddr *) &address, sizeof(address)));
  accepted = accept(listener, (struct sockaddr *) &name, &size);
  CHECK(accepted > 0 && size == 28 && name.sin6_len == 28 && name.sin6_family == AF_INET6);
  CHECK(memcmp(&name.sin6_addr, &in6addr_loopback, 16) == 0);
  EXPECT(2, write(fd, "ab", 2));
  EXPECT(2, read(accepted, buffer, 10));
  close(fd);
  close(accepted);
  close(listener);
  fd = socket(AF_INET, SOCK_STREAM, 0);
  EXPECT(-EAFNOSUPPORT, connect(fd, (struct sockaddr *) &address, sizeof(address)));
  close(fd);
  return 0;
}
