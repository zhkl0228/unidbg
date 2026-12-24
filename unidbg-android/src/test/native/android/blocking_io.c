// Threads that wait for each other through file descriptors: see BlockingIoTest
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define API __attribute__((visibility("default")))

static void *run(void *(*routine)(void *), void *arg, pthread_t *id) {
  pthread_create(id, NULL, routine, arg);
  usleep(2000); // the thread waits by now
  return NULL;
}

static long join(pthread_t id) {
  void *value = NULL;
  pthread_join(id, &value);
  return (long) value;
}

static void *receives(void *arg) {
  char buf[16];
  return (void *) (long) recv((int) (long) arg, buf, sizeof(buf), 0);
}

static void *reads(void *arg) {
  char buf[16];
  return (void *) (long) read((int) (long) arg, buf, sizeof(buf));
}

API long pair_recv(void) {
  int fds[2];
  pthread_t id;
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  run(receives, (void *) (long) fds[0], &id);
  send(fds[1], "hello", 5, 0);
  long ret = join(id);
  close(fds[0]);
  close(fds[1]);
  return ret;
}

API long pair_read(void) {
  int fds[2];
  pthread_t id;
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  run(reads, (void *) (long) fds[0], &id);
  write(fds[1], "hello!", 6);
  long ret = join(id);
  close(fds[0]);
  close(fds[1]);
  return ret;
}

static void *polls(void *arg) {
  struct pollfd pfd = {.fd = (int) (long) arg, .events = POLLIN};
  char buf[16];
  long none = poll(&pfd, 1, 0);
  long timeout = poll(&pfd, 1, 5);
  long ready = poll(&pfd, 1, 2000);
  return (void *) (none * 10000 + timeout * 1000 + ready * 100 + pfd.revents * 10 + recv(pfd.fd, buf, sizeof(buf), 0));
}

// Nothing at once, nothing within 5 ms, then one with POLLIN and 3 bytes
API long pair_poll(void) {
  int fds[2];
  pthread_t id;
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  run(polls, (void *) (long) fds[0], &id);
  usleep(20000);
  send(fds[1], "abc", 3, 0);
  long ret = join(id);
  close(fds[0]);
  close(fds[1]);
  return ret;
}

// An idle one can be written, one with data can be read as well
API long pair_poll_both(void) {
  int fds[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  struct pollfd pfd = {.fd = fds[0], .events = POLLIN | POLLOUT};
  long idle = poll(&pfd, 1, 1000) * 10 + pfd.revents;
  send(fds[1], "abc", 3, 0);
  long data = poll(&pfd, 1, 1000) * 10 + pfd.revents;
  close(fds[0]);
  close(fds[1]);
  return idle * 100 + data;
}

static void *echoes(void *arg) {
  int fd = (int) (long) arg;
  uint32_t value;
  long count = 0;
  while (recv(fd, &value, sizeof(value), 0) == sizeof(value) && value != 0) {
    value = value * 2 + 1;
    send(fd, &value, sizeof(value), 0);
    count++;
  }
  return (void *) count;
}

API long ping_pong(void) {
  int fds[2];
  pthread_t id;
  uint32_t value, sum = 0;
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  run(echoes, (void *) (long) fds[0], &id);
  for (uint32_t i = 1; i <= 50; i++) {
    send(fds[1], &i, sizeof(i), 0);
    recv(fds[1], &value, sizeof(value), 0);
    sum += value;
  }
  value = 0;
  send(fds[1], &value, sizeof(value), 0);
  long ret = join(id) * 10000 + sum;
  close(fds[0]);
  close(fds[1]);
  return ret;
}

static void *drains(void *arg) {
  char buf[1000];
  long total = 0;
  ssize_t count;
  while ((count = read((int) (long) arg, buf, sizeof(buf))) > 0) {
    total += count;
  }
  return (void *) (count == 0 ? total : -1);
}

// Up to the end, which is there once the other side is closed
API long pipe_until_closed(void) {
  int fds[2];
  pthread_t id;
  pipe(fds);
  run(drains, (void *) (long) fds[0], &id);
  for (int i = 0; i < 3; i++) {
    write(fds[1], "abcd", 4);
    usleep(1000);
  }
  close(fds[1]);
  long ret = join(id);
  close(fds[0]);
  return ret;
}

API long pair_until_closed(void) {
  int fds[2];
  pthread_t id;
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  run(drains, (void *) (long) fds[0], &id);
  write(fds[1], "abcd", 4);
  usleep(1000);
  close(fds[1]);
  long ret = join(id);
  close(fds[0]);
  return ret;
}

// More than fits without a reader: a pipe of Linux takes 65536 bytes
static long large(int read_fd, int write_fd, int size) {
  pthread_t id;
  char *data = calloc(1, size);
  run(drains, (void *) (long) read_fd, &id);
  long written = 0;
  while (written < size) {
    ssize_t count = write(write_fd, data + written, size - written);
    if (count <= 0) {
      return -1;
    }
    written += count;
  }
  free(data);
  close(write_fd);
  long ret = join(id);
  close(read_fd);
  return ret;
}

API long pipe_large(void) {
  int fds[2];
  pipe(fds);
  return large(fds[0], fds[1], 300000);
}

API long pair_large(void) {
  int fds[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  return large(fds[0], fds[1], 300000);
}

// Written before anybody reads
API long pipe_buffered(void) {
  int fds[2];
  char buf[8000];
  memset(buf, 1, sizeof(buf));
  pipe(fds);
  long ret = write(fds[1], buf, sizeof(buf));
  close(fds[1]);
  ret = ret * 10000 + (long) drains((void *) (long) fds[0]);
  close(fds[0]);
  return ret;
}

static void *waits_for_event(void *arg) {
  uint64_t value = 0;
  long ret = read((int) (long) arg, &value, sizeof(value));
  return (void *) (long) (ret * 100 + (long) value);
}

API long event(void) {
  pthread_t id;
  uint64_t value = 5;
  int fd = eventfd(0, 0);
  run(waits_for_event, (void *) (long) fd, &id);
  write(fd, &value, sizeof(value));
  long ret = join(id);
  close(fd);
  return ret;
}

static void *selects(void *arg) {
  int fd = (int) (long) arg;
  char buf[16];
  fd_set set;
  struct timeval none = {0, 5000}, time = {2, 0};
  FD_ZERO(&set);
  FD_SET(fd, &set);
  long timeout = select(fd + 1, &set, NULL, NULL, &none) * 10 + (FD_ISSET(fd, &set) != 0);
  FD_ZERO(&set);
  FD_SET(fd, &set);
  long ready = select(fd + 1, &set, NULL, NULL, &time) * 10 + (FD_ISSET(fd, &set) != 0);
  return (void *) (long) (timeout * 1000 + ready * 10 + read(fd, buf, sizeof(buf)));
}

API long pipe_select(void) {
  int fds[2];
  pthread_t id;
  pipe(fds);
  run(selects, (void *) (long) fds[0], &id);
  usleep(20000);
  write(fds[1], "abcd", 4);
  long ret = join(id);
  close(fds[0]);
  close(fds[1]);
  return ret;
}

// The negative errno
API long pipe_nonblocking(void) {
  int fds[2];
  char buf[16];
  pipe(fds);
  fcntl(fds[0], F_SETFL, O_NONBLOCK);
  long ret = read(fds[0], buf, sizeof(buf)) == -1 ? -errno : 0;
  close(fds[0]);
  close(fds[1]);
  return ret;
}

API long pair_nonblocking(void) {
  int fds[2];
  char buf[16];
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  fcntl(fds[0], F_SETFL, O_NONBLOCK);
  long ret = recv(fds[0], buf, sizeof(buf), 0) == -1 ? -errno : 0;
  close(fds[0]);
  close(fds[1]);
  return ret;
}

// The flag given to socket and socketpair
API long socket_flags(void) {
  int fds[2];
  char buf[4];
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  long ret = (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0;
  close(fd);
  socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds);
  ret = ret * 100 + (recv(fds[0], buf, sizeof(buf), 0) == -1 ? errno : 0);
  send(fds[1], "abc", 3, 0);
  ret = ret * 100 + recv(fds[0], buf, sizeof(buf), 0);
  close(fds[0]);
  close(fds[1]);
  return ret;
}

static volatile int handled;

static void handler(int signo) {
  handled++;
}

static void *polls_without_limit(void *arg) {
  struct pollfd pfd = {.fd = (int) (long) arg, .events = POLLIN};
  return (void *) (long) (poll(&pfd, 1, -1) == -1 ? -errno : 0);
}

// How often the handler ran, and the negative errno
API long poll_signal(void) {
  int fds[2];
  pthread_t id;
  handled = 0;
  signal(SIGUSR1, handler);
  pipe(fds);
  run(polls_without_limit, (void *) (long) fds[0], &id);
  pthread_kill(id, SIGUSR1);
  long ret = join(id) - handled * 1000;
  close(fds[0]);
  close(fds[1]);
  return ret;
}

static void *selects_without_limit(void *arg) {
  int fd = (int) (long) arg;
  fd_set set;
  FD_ZERO(&set);
  FD_SET(fd, &set);
  long ret = select(fd + 1, &set, NULL, NULL, NULL) == -1 ? -errno : 0;
  return (void *) (ret * 10 + (FD_ISSET(fd, &set) ? 1 : 0));
}

// The set stays as it was, so that the same call can be made again
API long select_signal(void) {
  int fds[2];
  pthread_t id;
  handled = 0;
  signal(SIGUSR1, handler);
  pipe(fds);
  run(selects_without_limit, (void *) (long) fds[0], &id);
  pthread_kill(id, SIGUSR1);
  long ret = join(id) - handled * 1000;
  close(fds[0]);
  close(fds[1]);
  return ret;
}

// Both sets, one file ready of two, then none until the time is up
API long select_sets(void) {
  int one[2], two[2];
  pipe(one);
  pipe(two);
  write(two[1], "x", 1);
  int max = one[0];
  if (one[1] > max) max = one[1];
  if (two[0] > max) max = two[0];
  fd_set in, out;
  FD_ZERO(&in);
  FD_ZERO(&out);
  FD_SET(one[0], &in);
  FD_SET(two[0], &in);
  FD_SET(one[1], &out);
  struct timeval limit = {.tv_usec = 20000};
  long ret = select(max + 1, &in, &out, NULL, &limit);
  ret = ret * 10 + (FD_ISSET(one[0], &in) ? 1 : 0);
  ret = ret * 10 + (FD_ISSET(two[0], &in) ? 1 : 0);
  ret = ret * 10 + (FD_ISSET(one[1], &out) ? 1 : 0);
  FD_ZERO(&in);
  FD_SET(one[0], &in);
  ret = ret * 10 + select(one[0] + 1, &in, NULL, NULL, &limit);
  ret = ret * 10 + (FD_ISSET(one[0], &in) ? 1 : 0);
  ret = ret * 10 + select(0, NULL, NULL, NULL, &limit);
  close(one[0]);
  close(one[1]);
  close(two[0]);
  close(two[1]);
  return ret;
}

static void handle(int flags, void (*function)(int)) {
  struct sigaction action = {.sa_handler = function, .sa_flags = flags};
  handled = 0;
  sigaction(SIGUSR1, &action, NULL);
}

static void *reads_or_fails(void *arg) {
  char buf[16];
  long ret = read((int) (long) arg, buf, sizeof(buf));
  return (void *) (ret == -1 ? -errno : ret);
}

// The handler runs while the read waits, which goes on afterwards with SA_RESTART only
static long read_with_signal(int flags) {
  int fds[2];
  pthread_t id;
  handle(flags, handler);
  pipe(fds);
  run(reads_or_fails, (void *) (long) fds[0], &id);
  pthread_kill(id, SIGUSR1);
  usleep(20000);
  long before = handled;
  write(fds[1], "abc", 3);
  long ret = before * 1000 + join(id);
  close(fds[0]);
  close(fds[1]);
  return ret;
}

API long read_signal(void) {
  return read_with_signal(SA_RESTART) * 10000 + read_with_signal(0);
}

static void slow_handler(int signo) {
  usleep(20000);
  handled++;
}

static void *reads_after_handler(void *arg) {
  char buf[16];
  long ret = read((int) (long) arg, buf, sizeof(buf));
  return (void *) (handled * 100 + ret);
}

// There is something to read while the handler still sleeps: the read returns after it
API long read_slow_handler(void) {
  int fds[2];
  pthread_t id;
  handle(SA_RESTART, slow_handler);
  pipe(fds);
  run(reads_after_handler, (void *) (long) fds[0], &id);
  pthread_kill(id, SIGUSR1);
  usleep(5000);
  write(fds[1], "abcd", 4);
  long ret = join(id);
  close(fds[0]);
  close(fds[1]);
  return ret;
}

static int word;

static void *waits_on_futex(void *arg) {
  long ret = syscall(__NR_futex, &word, FUTEX_WAIT, 0, arg, NULL, 0);
  return (void *) (ret == -1 ? -errno : ret);
}

static long futex_with_signal(int flags, struct timespec *limit) {
  pthread_t id;
  word = 0;
  handle(flags, handler);
  run(waits_on_futex, limit, &id);
  pthread_kill(id, SIGUSR1);
  usleep(20000);
  long before = handled;
  word = 1;
  syscall(__NR_futex, &word, FUTEX_WAKE, 1, NULL, NULL, 0);
  return before * 10 - join(id);
}

// Without a limit it goes on with SA_RESTART, with one it always ends
API long futex_signal(void) {
  struct timespec limit = {.tv_sec = 5};
  return futex_with_signal(SA_RESTART, NULL) * 10000 + futex_with_signal(0, NULL) * 100 + futex_with_signal(SA_RESTART, &limit);
}

static void *serves(void *arg) {
  int client = accept((int) (long) arg, NULL, NULL);
  char buf[64];
  long total = 0;
  ssize_t count;
  while ((count = recv(client, buf, sizeof(buf), 0)) > 0) {
    send(client, buf, count, 0);
    total += count;
  }
  close(client);
  return (void *) (count == 0 ? total : -1);
}

// The server waits for the client, then each for the other, and the server for the end
API long tcp(void) {
  struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t len = sizeof(addr);
  pthread_t id;
  char buf[64];
  int server = socket(AF_INET, SOCK_STREAM, 0);
  if (bind(server, (struct sockaddr *) &addr, sizeof(addr)) || listen(server, 5) || getsockname(server, (struct sockaddr *) &addr, &len)) {
    return -errno;
  }
  run(serves, (void *) (long) server, &id);
  int client = socket(AF_INET, SOCK_STREAM, 0);
  if (connect(client, (struct sockaddr *) &addr, sizeof(addr))) {
    return -1000 - errno;
  }
  long total = 0;
  for (int i = 0; i < 3; i++) {
    send(client, "request", 7, 0);
    total += recv(client, buf, sizeof(buf), 0);
  }
  close(client);
  long ret = total * 1000 + join(id);
  close(server);
  return ret;
}

// 127.0.0.last
static struct sockaddr_in local(int last, int port) {
  struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr = {htonl(0x7f000000 + last)}};
  return addr;
}

// A port nobody listens on
API long refused(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = local(1, 1);
  errno = 0;
  long ret = connect(fd, (struct sockaddr *) &addr, sizeof(addr));
  ret = ret * 1000 - errno;
  close(fd);
  return ret;
}

API long bad_fd(void) {
  char buf[4];
  long ret = read(1000, buf, sizeof(buf)) == -1 ? errno : 0;
  errno = 0;
  ret = ret * 100 + (close(1000) == -1 ? errno : 0);
  errno = 0;
  return ret * 100 + (fcntl(1000, F_GETFL) == -1 ? errno : 0);
}

API long udp_peer(void) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in addr = local(2, 9);
  long ret = connect(fd, (struct sockaddr *) &addr, sizeof(addr));
  struct sockaddr_in peer;
  socklen_t len = sizeof(peer);
  ret = ret * 1000 + getpeername(fd, (struct sockaddr *) &peer, &len);
  ret = ret * 1000 + (ntohl(peer.sin_addr.s_addr) & 0xff);
  close(fd);
  return ret;
}

// The addresses of both ends of a connection
API long tcp_addresses(void) {
  int server = socket(AF_INET, SOCK_STREAM, 0);
  int client = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in listening = local(1, 0), addr[4];
  bind(server, (struct sockaddr *) &listening, sizeof(listening));
  listen(server, 1);
  socklen_t len[5] = {sizeof(listening), sizeof(addr[0]), sizeof(addr[0]), sizeof(addr[0]), 4};
  getsockname(server, (struct sockaddr *) &listening, &len[0]);
  long ret = connect(client, (struct sockaddr *) &listening, sizeof(listening));
  int accepted = accept(server, (struct sockaddr *) &addr[0], &len[1]);
  getsockname(client, (struct sockaddr *) &addr[1], &len[2]);
  getpeername(client, (struct sockaddr *) &addr[2], &len[3]);
  memset(&addr[3], 0, sizeof(addr[3]));
  getpeername(accepted, (struct sockaddr *) &addr[3], &len[4]); // not more than the port
  int ok = ret == 0 && listening.sin_port != 0;
  ok = ok * 2 + (addr[0].sin_port == addr[1].sin_port);
  ok = ok * 2 + (addr[2].sin_port == listening.sin_port);
  ok = ok * 2 + (addr[3].sin_port == addr[1].sin_port && addr[3].sin_addr.s_addr == 0);
  ok = ok * 2 + (addr[0].sin_family == AF_INET && addr[3].sin_family == AF_INET);
  ok = ok * 2 + (addr[0].sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  ok = ok * 2 + (listening.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  ret = ok * 10000 + len[1] * 100 + len[4];
  close(accepted);
  close(client);
  close(server);
  return ret;
}

API long broken_pipe(void) {
  int fds[2];
  signal(SIGPIPE, SIG_IGN);
  pipe(fds);
  close(fds[0]);
  long ret = write(fds[1], "x", 1) == -1 ? errno : 0;
  close(fds[1]);
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  close(fds[0]);
  ret = ret * 100 + (write(fds[1], "x", 1) == -1 ? errno : 0);
  close(fds[1]);
  return ret;
}
