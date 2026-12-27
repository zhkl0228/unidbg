// What the calls give when no other thread of the guest runs, which is how unidbg is without its thread dispatcher. Every function
// gives a number whose digits tell what happened; WithoutThreadsTest expects what Linux gives, for which this file is compiled
// with -DMAIN and run.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static long now() {
  struct timespec time;
  clock_gettime(CLOCK_MONOTONIC, &time);
  return time.tv_sec * 1000 + time.tv_nsec / 1000000;
}

static void set_timeout(int fd) {
  struct timeval timeout = {0, 50000};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
}

static int is_late(long start) {
  long millis = now() - start;
  return millis >= 49 && millis < 2000;
}

int timeouts() {
  int pair[2];
  char data[10];
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  set_timeout(pair[0]);
  long start = now();
  int result = failed(read(pair[0], data, 1), EAGAIN) && is_late(start);
  write(pair[1], "abc", 3);
  start = now();
  result = result * 10 + (recv(pair[0], data, 10, MSG_WAITALL) == 3 && is_late(start));
  close(pair[0]), close(pair[1]);
  socketpair(AF_UNIX, SOCK_DGRAM, 0, pair);
  set_timeout(pair[0]);
  start = now();
  result = result * 10 + (failed(recv(pair[0], data, 10, 0), EAGAIN) && is_late(start));
  close(pair[0]), close(pair[1]);
  int server = socket(AF_UNIX, SOCK_STREAM, 0), netlink = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  struct sockaddr_un name = {AF_UNIX, "\0unidbg alone"};
  bind(server, (struct sockaddr *) &name, offsetof(struct sockaddr_un, sun_path) + 13), listen(server, 5);
  set_timeout(server), set_timeout(netlink);
  start = now();
  result = result * 10 + (failed(accept(server, NULL, NULL), EAGAIN) && is_late(start));
  start = now();
  result = result * 10 + (failed(recv(netlink, data, 10, 0), EAGAIN) && is_late(start));
  close(server), close(netlink);
  return result;
}

static void *wait_long(void *arg) {
  sleep(1);
  return NULL;
}

// It never runs, but it is there
int created_thread() {
  pthread_t thread;
  int result = pthread_create(&thread, NULL, wait_long, NULL) == 0;
  struct sched_param parameter = {0};
  result = result * 10 + (pthread_setschedparam(thread, SCHED_OTHER, &parameter) == 0);
  int policy = -1;
  return result * 10 + (pthread_getschedparam(thread, &policy, &parameter) == 0 && policy == SCHED_OTHER && failed(getpriority(PRIO_PROCESS, 32000), ESRCH));
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(timeouts); RUN(created_thread);
}
#endif
