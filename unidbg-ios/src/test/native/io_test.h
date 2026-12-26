#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// What the tests of files, sockets and events share

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define CALL(call) (errno = 0, result_of(call)) // the result, or the negative errno
#define EXPECT(expected, call) CHECK(CALL(call) == (expected))

// From the private part of sys/socket.h: whether the kernel may take the socket away, and whether it did
#define SO_DEFUNCTOK 0x1100
#define SO_ISDEFUNCT 0x1101

#define MAX_SIZE (1 << 20)
#define ALL_INPUT (POLLIN | POLLRDNORM | POLLPRI | POLLRDBAND)

static char data[MAX_SIZE], buffer[MAX_SIZE];

static long result_of(long ret) {
  if (ret < -1 && errno == 0) {
    return ret - 10000; // the kernel gave the negative errno itself, which no function returns
  }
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

static long millis() {
  struct timeval now;
  gettimeofday(&now, NULL);
  return now.tv_sec * 1000 + now.tv_usec / 1000;
}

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

static struct sockaddr_in listener_address;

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
