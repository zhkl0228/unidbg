#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/semaphore.h>
#include <mach/task.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <time.h>

#include "event_test.h"

// kqueues, semaphores and the sources of libdispatch for KQueueIoTest. A function returns 0, or the line of what was wrong. The
// expected values are those of macOS, where "clang -dynamiclib" builds this too. What a kqueue tells of files is in file_events.c.

API int pipe_events() {
  int fds[2], kq = kqueue();
  struct kevent events[2];
  start();
  CHECK(kq >= 3 && pipe(fds) == 0);
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD));
  CHECK(none(kq));
  write(fds[1], "hello", 5);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 5) && event.udata == (void *) (fds[0] * 10L));
  read(fds[0], buffer, 2);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 3)); // as long as there is some
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_DISABLE));
  CHECK(none(kq));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ENABLE));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 3));

  EXPECT(0, watch(kq, fds[1], EVFILT_WRITE, EV_ADD));
  EXPECT(2, get_events(kq, events, 2, 0));
  EXPECT(1, get_events(kq, &events[0], 1, 0));
  EXPECT(1, get_events(kq, &events[1], 1, 0));
  CHECK(events[0].filter != events[1].filter); // each has its turn
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_DELETE));
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 16381));
  set_nonblock(fds[1]);
  CHECK(fill(fds[1], 1000) == 65533 - 65533 % 1000 + 533);
  CHECK(none(kq));
  read(fds[0], buffer, 100);
  CHECK(none(kq));
  read(fds[0], buffer, 412);
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 512));
  read(fds[0], buffer, 60000);
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 60512)); // the buffer has grown

  EXPECT(-ENOENT, watch(kq, fds[0], EVFILT_READ, EV_DELETE));
  EXPECT(-ENOENT, watch(kq, fds[0], EVFILT_READ, EV_ENABLE));
  EXPECT(-ENOENT, watch(kq, fds[0], EVFILT_READ, EV_ADD | EV_DELETE));
  EXPECT(-EBADF, watch(kq, 999, EVFILT_READ, EV_ADD));
  EXPECT(-EINVAL, watch(kq, fds[0], 5, EV_ADD));
  EXPECT(-EINVAL, watch(kq, fds[0], -99, EV_ADD));
  EXPECT(-EBADF, watch(fds[0], fds[0], EVFILT_READ, EV_ADD));
  EXPECT(-EBADF, watch(999, fds[0], EVFILT_READ, EV_ADD));
  EXPECT(0, kevent(kq, NULL, 0, events, 0, NULL));
  struct timespec time = {.tv_sec = -1};
  EXPECT(-EINVAL, kevent(kq, NULL, 0, events, 1, &time));
  close_both(fds);
  EXPECT(0, close(kq));
  return 0;
}

API int pipe_end_events() {
  int fds[2], kq = kqueue();
  start();
  pipe(fds);
  watch(kq, fds[0], EVFILT_READ, EV_ADD);
  EXPECT(0, watch(kq, fds[1], EVFILT_READ, EV_ADD)); // there never is any
  write(fds[1], "abc", 3);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 3));
  close(fds[1]);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_EOF, 0, 3));
  read(fds[0], buffer, 3);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_EOF, 0, 0));
  int copy = dup(fds[0]);
  close(fds[0]);
  CHECK(none(kq)); // it is the descriptor that is watched
  long result = watch(kq, fds[0], EVFILT_READ, EV_DELETE);
  CHECK(result == -EBADF || result == -ENOENT); // iOS 7 gives the first one, macOS the other
  close(copy);

  pipe(fds);
  CHECK(none(kq)); // the descriptors are used again
  watch(kq, fds[1], EVFILT_WRITE, EV_ADD);
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 16384));
  close(fds[0]);
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD | EV_EOF, 0, 0));
  close(fds[1]);
  CHECK(none(kq));
  close(kq);
  return 0;
}

API int event_flags() {
  int fds[2], kq = kqueue();
  start();
  pipe(fds);
  write(fds[1], "abc", 3);
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD | EV_ONESHOT));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_ONESHOT, 0, 3) && none(kq));
  EXPECT(-ENOENT, watch(kq, fds[0], EVFILT_READ, EV_DELETE));

  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD | EV_CLEAR));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 3) && none(kq));
  write(fds[1], "d", 1);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 4) && none(kq));
  read(fds[0], buffer, 1);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 3) && none(kq));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 3) && none(kq)); // the flags stay
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_DELETE));

  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD | EV_DISPATCH));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_DISPATCH, 0, 3) && none(kq));
  write(fds[1], "e", 1);
  CHECK(none(kq));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ENABLE | EV_DISPATCH));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_DISPATCH, 0, 4) && none(kq));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_DELETE));

  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD | EV_DISABLE));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD));
  CHECK(none(kq));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ENABLE));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_DISABLE, 0, 4));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_DELETE));

  struct kevent changes[3], events[3];
  EV_SET(&changes[0], fds[0], EVFILT_READ, EV_ADD | EV_RECEIPT, 0, 0, (void *) 7);
  EV_SET(&changes[1], 999, EVFILT_READ, EV_ADD, 0, 0, (void *) 8);
  EV_SET(&changes[2], fds[1], EVFILT_WRITE, EV_ADD, 0, 0, (void *) 9);
  EXPECT(2, kevent(kq, changes, 3, events, 3, NULL)); // no events with them
  CHECK((events[0].flags & EV_ERROR) != 0 && events[0].data == 0 && events[0].udata == (void *) 7);
  CHECK((events[1].flags & EV_ERROR) != 0 && events[1].data == EBADF && events[1].udata == (void *) 8);
  EXPECT(2, get_events(kq, events, 3, 0));
  EXPECT(1, kevent(kq, changes, 1, changes, 1, NULL)); // libdispatch has the same list for both
  CHECK((changes[0].flags & EV_ERROR) != 0 && changes[0].data == 0);
  close_both(fds);
  close(kq);
  return 0;
}

static long watch_mark(int kq, int fd, int filter, long mark) {
  return change(kq, fd, filter, EV_ADD, NOTE_LOWAT, mark);
}

API int pipe_low_water() {
  int fds[2], kq = kqueue();
  start();
  pipe(fds);
  EXPECT(0, watch_mark(kq, fds[0], EVFILT_READ, 5));
  write(fds[1], "abcd", 4);
  CHECK(none(kq));
  write(fds[1], "e", 1);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 5));
  read(fds[0], buffer, 1);
  CHECK(none(kq));
  EXPECT(0, watch_mark(kq, fds[0], EVFILT_READ, 0));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 4));
  EXPECT(0, watch_mark(kq, fds[0], EVFILT_READ, -1));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 4));
  EXPECT(0, watch_mark(kq, fds[0], EVFILT_READ, 100000)); // more than a pipe holds
  set_nonblock(fds[1]);
  EXPECT(65532, write(fds[1], data, 65532));
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 65536));
  read(fds[0], buffer, 1);
  CHECK(none(kq));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD)); // without a mark again
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 65535));
  EXPECT(0, watch_mark(kq, fds[0], EVFILT_READ, 100000));
  close(fds[1]);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_EOF, 0, 65535));
  close(fds[0]);

  pipe(fds);
  set_nonblock(fds[1]);
  EXPECT(0, watch_mark(kq, fds[1], EVFILT_WRITE, 20000));
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 16384));
  write(fds[1], data, 1);
  CHECK(none(kq));
  EXPECT(0, watch_mark(kq, fds[1], EVFILT_WRITE, 100)); // less than a pipe asks for itself
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 16383));
  write(fds[1], data, 15871);
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 512));
  write(fds[1], data, 1);
  CHECK(none(kq)); // although the buffer grows with the next write
  EXPECT(0, watch_mark(kq, fds[1], EVFILT_WRITE, 60000));
  long total = 15873 + fill(fds[1], 1000);
  CHECK(none(kq));
  read(fds[0], buffer, 60000);
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 65536 - total + 60000));
  close_both(fds);
  close(kq);
  return 0;
}

API int socket_low_water() {
  int fds[2], kq = kqueue();
  start();
  CHECK(new_connection(fds));
  EXPECT(0, watch_mark(kq, fds[0], EVFILT_READ, 1000));
  EXPECT(0, watch_mark(kq, fds[1], EVFILT_WRITE, 1000));
  CHECK(has(kq, fds[1], EVFILT_WRITE, EV_ADD, 0) && event.data >= 1000);
  EXPECT(0, watch(kq, fds[1], EVFILT_WRITE, EV_DELETE));
  write(fds[1], data, 999);
  CHECK(wait_for(fds[0], POLLIN) == POLLIN);
  usleep(20000);
  CHECK(none(kq));
  write(fds[1], data, 1);
  CHECK(has(kq, fds[0], EVFILT_READ, EV_ADD, 0) && event.data == 1000);
  read(fds[0], buffer, 1);
  CHECK(none(kq));
  close(fds[1]);
  CHECK(has(kq, fds[0], EVFILT_READ, EV_ADD | EV_EOF, 0) && event.data == 999);
  close(fds[0]);

  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  EXPECT(0, watch_mark(kq, fds[0], EVFILT_READ, 5));
  write(fds[1], "abcd", 4);
  CHECK(none(kq));
  write(fds[1], "e", 1);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 5));
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_DELETE));
  EXPECT(0, watch_mark(kq, fds[1], EVFILT_WRITE, 100000));
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 8187));
  close_both(fds);
  close(kq);
  return 0;
}

API int tcp_events() {
  struct sockaddr_in address;
  int kq = kqueue(), listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
  start();
  EXPECT(0, watch(kq, client, EVFILT_READ, EV_ADD));
  EXPECT(0, watch(kq, client, EVFILT_WRITE, EV_ADD));
  EXPECT(0, watch(kq, listener, EVFILT_READ, EV_ADD));
  CHECK(none(kq));
  CHECK(bind_free(listener, &address));
  listen(listener, 5);
  CHECK(none(kq));
  EXPECT(0, connect(client, (struct sockaddr *) &address, sizeof(address)));
  CHECK(has(kq, listener, EVFILT_READ, EV_ADD, 0) && event.data == 1);
  int server = accept(listener, NULL, NULL);
  CHECK(has(kq, client, EVFILT_WRITE, EV_ADD, 0) && event.data > 2048);
  EXPECT(0, watch(kq, client, EVFILT_WRITE, EV_DELETE));
  CHECK(none(kq));
  send(server, "hello", 5, 0);
  CHECK(has(kq, client, EVFILT_READ, EV_ADD, 0) && event.data == 5);
  recv(client, buffer, 5, 0);
  CHECK(none(kq));
  shutdown(server, SHUT_WR);
  CHECK(has(kq, client, EVFILT_READ, EV_ADD | EV_EOF, 0) && event.data == 0);
  close(client);
  close(server);

  client = socket(AF_INET, SOCK_STREAM, 0);
  EXPECT(0, connect(client, (struct sockaddr *) &address, sizeof(address)));
  server = accept(listener, NULL, NULL);
  EXPECT(0, watch(kq, client, EVFILT_READ, EV_ADD));
  send(client, "abc", 3, 0);
  wait_for(server, POLLIN);
  close(server); // with input left: a reset
  CHECK(has(kq, client, EVFILT_READ, EV_ADD | EV_EOF, ECONNRESET));
  CHECK(has(kq, client, EVFILT_READ, EV_ADD | EV_EOF, ECONNRESET)); // it stays
  CHECK(error_of(client) == ECONNRESET);
  CHECK(has(kq, client, EVFILT_READ, EV_ADD | EV_EOF, 0));
  close(client);
  close(listener);
  CHECK(none(kq));

  client = socket(AF_INET, SOCK_STREAM, 0);
  set_nonblock(client);
  watch(kq, client, EVFILT_WRITE, EV_ADD);
  connect(client, (struct sockaddr *) &address, sizeof(address)); // nobody listens there now
  CHECK(has(kq, client, EVFILT_WRITE, EV_ADD | EV_EOF, ECONNREFUSED));
  close(client);
  close(kq);
  return 0;
}

API int tcp_space_events() {
  int fds[2], kq = kqueue();
  start();
  CHECK(new_connection(fds));
  set_nonblock(fds[0]);
  EXPECT(0, watch(kq, fds[0], EVFILT_WRITE, EV_ADD | EV_CLEAR));
  CHECK(has(kq, fds[0], EVFILT_WRITE, EV_ADD | EV_CLEAR, 0) && none(kq));
  long total = 0;
  while (wait_for(fds[0], POLLOUT) == POLLOUT && total < 100000000) {
    long written = CALL(write(fds[0], data + total % 251, MAX_SIZE - 251)); // goes on with what do_drain expects
    if (written > 0) {
      total += written;
    }
    if (poll_for(fds[0], POLLOUT, 100) == 0) {
      break;
    }
  }
  while (get_events(kq, &event, 1, 0) == 1) {
  }
  struct action action;
  later(&action, do_drain, fds[1], 0);
  CHECK(has(kq, fds[0], EVFILT_WRITE, EV_ADD | EV_CLEAR, 0)); // there is space again
  EXPECT(0, watch(kq, fds[0], EVFILT_READ, EV_ADD));
  shutdown(fds[0], SHUT_WR);
  CHECK(has(kq, fds[0], EVFILT_WRITE, EV_ADD | EV_CLEAR | EV_EOF, 0));
  CHECK(finish(&action) == total);
  shutdown(fds[0], SHUT_RD);
  CHECK(has(kq, fds[0], EVFILT_READ, EV_ADD | EV_EOF, 0));
  close_both(fds);
  close(kq);
  return 0;
}

API int message_events() {
  struct sockaddr_in address;
  int fds[2], kq = kqueue(), receiver = socket(AF_INET, SOCK_DGRAM, 0), sender = socket(AF_INET, SOCK_DGRAM, 0);
  start();
  CHECK(bind_free(receiver, &address));
  watch(kq, receiver, EVFILT_READ, EV_ADD);
  CHECK(none(kq));
  sendto(sender, "abc", 3, 0, (struct sockaddr *) &address, sizeof(address));
  CHECK(has(kq, receiver, EVFILT_READ, EV_ADD, 0) && event.data == 3);
  recv(receiver, buffer, 10, 0);
  CHECK(none(kq));
  sendto(sender, "", 0, 0, (struct sockaddr *) &address, sizeof(address));
  CHECK(has(kq, receiver, EVFILT_READ, EV_ADD, 0) && event.data == 0); // one without data
  watch(kq, sender, EVFILT_WRITE, EV_ADD);
  CHECK(has(kq, sender, EVFILT_WRITE, EV_ADD, 0) && event.data == 9216);
  close(receiver);
  close(sender);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  watch(kq, fds[0], EVFILT_READ, EV_ADD);
  watch(kq, fds[1], EVFILT_WRITE, EV_ADD);
  CHECK(only(kq, fds[1], EVFILT_WRITE, EV_ADD, 0, 8192));
  write(fds[1], "abc", 3);
  CHECK(has(kq, fds[0], EVFILT_READ, EV_ADD, 0) && event.data == 3);
  CHECK(has(kq, fds[1], EVFILT_WRITE, EV_ADD, 0) && event.data == 8189);
  close(fds[1]);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD | EV_EOF, 0, 3));
  close(fds[0]);

  socketpair(AF_UNIX, SOCK_DGRAM, 0, fds);
  watch(kq, fds[0], EVFILT_READ, EV_ADD);
  watch(kq, fds[0], EVFILT_WRITE, EV_ADD | EV_ONESHOT);
  CHECK(only(kq, fds[0], EVFILT_WRITE, EV_ADD | EV_ONESHOT, 0, 2048));
  write(fds[1], "abc", 3);
  write(fds[1], "defgh", 5);
  CHECK(only(kq, fds[0], EVFILT_READ, EV_ADD, 0, 8));
  close_both(fds);
  close(kq);
  return 0;
}

API int user_events() {
  int kq = kqueue();
  start();
  EXPECT(0, watch(kq, 1, EVFILT_USER, EV_ADD));
  CHECK(none(kq));
  EXPECT(0, change(kq, 1, EVFILT_USER, 0, NOTE_TRIGGER | NOTE_FFCOPY | 0x12, 77));
  CHECK(only(kq, 1, EVFILT_USER, EV_ADD, 0x12, 77));
  CHECK(only(kq, 1, EVFILT_USER, EV_ADD, 0x12, 77)); // it stays
  EXPECT(0, watch(kq, 1, EVFILT_USER, EV_DELETE));
  EXPECT(-ENOENT, change(kq, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0));

  EXPECT(0, change(kq, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0x3, 5));
  EXPECT(0, change(kq, 1, EVFILT_USER, 0, NOTE_TRIGGER | NOTE_FFOR | 0x4, 6));
  EXPECT(0, change(kq, 1, EVFILT_USER, 0, NOTE_TRIGGER, 7));
  CHECK(only(kq, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0x7, 7) && none(kq)); // both at once
  EXPECT(0, change(kq, 1, EVFILT_USER, 0, NOTE_TRIGGER | NOTE_FFAND | 0x5, 8));
  CHECK(only(kq, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0x5, 8) && none(kq));
  EXPECT(0, change(kq, 2, EVFILT_USER, EV_ADD | EV_ONESHOT, NOTE_TRIGGER, 0));
  CHECK(only(kq, 2, EVFILT_USER, EV_ADD | EV_ONESHOT, NOTE_TRIGGER, 0) && none(kq));
  close(kq);
  return 0;
}

API int timer_events() {
  int kq = kqueue();
  start();
  EXPECT(0, change(kq, 1, EVFILT_TIMER, EV_ADD, 0, 50));
  CHECK(none(kq));
  long begin = millis();
  EXPECT(1, get_events(kq, &event, 1, 5000));
  CHECK(event.ident == 1 && event.filter == EVFILT_TIMER && event.flags == (EV_ADD | EV_CLEAR) && event.fflags == 0 && event.data >= 1);
  CHECK(millis() - begin >= 40 && millis() - begin < 2000);
  usleep(120000);
  CHECK(get_events(kq, &event, 1, 0) == 1 && event.data >= 2); // how often it ran out
  EXPECT(0, watch(kq, 1, EVFILT_TIMER, EV_DELETE));
  usleep(60000);
  CHECK(none(kq));

  EXPECT(0, change(kq, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_USECONDS, 10000));
  EXPECT(1, get_events(kq, &event, 1, 5000));
  CHECK(event.flags == (EV_ADD | EV_ONESHOT | EV_CLEAR) && event.data == 1);
  EXPECT(0, get_events(kq, &event, 1, 30));
  EXPECT(-ENOENT, watch(kq, 1, EVFILT_TIMER, EV_DELETE));
  EXPECT(-EINVAL, change(kq, 1, EVFILT_TIMER, EV_ADD, NOTE_SECONDS | NOTE_USECONDS, 1));
  EXPECT(0, change(kq, 1, EVFILT_TIMER, EV_ADD, 0, 0));
  CHECK(only(kq, 1, EVFILT_TIMER, EV_ADD | EV_CLEAR, 0, 1) && none(kq));
  EXPECT(0, watch(kq, 1, EVFILT_TIMER, EV_DELETE));

  struct timeval now;
  gettimeofday(&now, NULL);
  EXPECT(0, change(kq, 1, EVFILT_TIMER, EV_ADD, NOTE_ABSOLUTE | NOTE_SECONDS, now.tv_sec - 5));
  CHECK(only(kq, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT | EV_CLEAR, 0, 1) && none(kq));
  now.tv_usec += 50000;
  EXPECT(0, change(kq, 1, EVFILT_TIMER, EV_ADD, NOTE_ABSOLUTE | NOTE_USECONDS, now.tv_sec * 1000000L + now.tv_usec));
  CHECK(none(kq));
  EXPECT(1, get_events(kq, &event, 1, 5000));
  // The time is unsigned: that of a timer that is not to run out, as libdispatch of iOS 10 sets it
  EXPECT(0, change(kq, 1, EVFILT_TIMER, EV_ADD, NOTE_ABSOLUTE | NOTE_NSECONDS, (intptr_t) (now.tv_sec * 1000000000UL + INT64_MAX)));
  CHECK(none(kq));
  close(kq);
  return 0;
}

API int signal_events() {
  int kq = kqueue();
  start();
  EXPECT(0, watch(kq, SIGUSR1, EVFILT_SIGNAL, EV_ADD));
  CHECK(none(kq));
  kill(getpid(), SIGUSR1);
  CHECK(only(kq, SIGUSR1, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 1) && none(kq) && take_handled() == SIGUSR1);
  signal(SIGUSR1, SIG_IGN);
  kill(getpid(), SIGUSR1);
  kill(getpid(), SIGUSR1);
  kill(getpid(), SIGUSR2);
  CHECK(only(kq, SIGUSR1, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 2) && take_handled() == SIGUSR2);
  pthread_kill(pthread_self(), SIGUSR1);
  CHECK(none(kq)); // it is for the thread, not for the process
  close(kq);
  return 0;
}

static void do_trigger(struct action *action) {
  change(action->fd, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0);
}

static void do_watch(struct action *action) {
  watch(action->fd, action->signum, EVFILT_READ, EV_ADD);
}

API int event_waits() {
  int fds[2], kq = kqueue();
  struct action action;
  start();
  pipe(fds);
  watch(kq, fds[0], EVFILT_READ, EV_ADD);
  later(&action, do_write, fds[1], 0);
  EXPECT(1, kevent(kq, NULL, 0, &event, 1, NULL));
  finish(&action);
  CHECK(event.ident == fds[0] && event.data == 5);
  read(fds[0], buffer, 5);

  long begin = millis();
  EXPECT(0, get_events(kq, &event, 1, 50));
  CHECK(millis() - begin >= 45);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, kevent(kq, NULL, 0, &event, 1, NULL));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR2);
  EXPECT(-EINTR, kevent(kq, NULL, 0, &event, 1, NULL)); // also with SA_RESTART
  finish(&action);
  CHECK(take_handled() == SIGUSR1 * 100 + SIGUSR2);

  struct kevent user;
  EV_SET(&user, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  later(&action, do_trigger, kq, 0);
  EXPECT(1, kevent(kq, &user, 1, &event, 1, NULL)); // registers and waits
  finish(&action);
  CHECK(event.filter == EVFILT_USER);

  int others[2];
  pipe(others);
  write(others[1], "abc", 3);
  later(&action, do_watch, kq, others[0]);
  EXPECT(1, kevent(kq, NULL, 0, &event, 1, NULL)); // which another thread registers meanwhile
  finish(&action);
  CHECK(event.ident == others[0] && event.data == 3);
  close_both(others);
  later(&action, do_close, fds[1], 0);
  EXPECT(1, kevent(kq, NULL, 0, &event, 1, NULL));
  finish(&action);
  CHECK(event.flags == (EV_ADD | EV_EOF) && event.data == 0);
  watch(kq, fds[0], EVFILT_READ, EV_DELETE);
  later(&action, do_close, fds[0], 0);
  EXPECT(0, get_events(kq, &event, 1, 50));
  finish(&action);
  later(&action, do_close, kq, 0);
  EXPECT(-EBADF, kevent(kq, NULL, 0, &event, 1, NULL));
  finish(&action);
  return 0;
}

API int nested_kqueues() {
  int fds[2], inner = kqueue(), kq = kqueue();
  start();
  pipe(fds);
  EXPECT(0, watch(kq, inner, EVFILT_READ, EV_ADD));
  watch(inner, fds[0], EVFILT_READ, EV_ADD);
  CHECK(none(kq) && poll_for(inner, POLLIN, 0) == 0);
  write(fds[1], "abc", 3);
  CHECK(only(kq, inner, EVFILT_READ, EV_ADD, 0, 1) && poll_for(inner, POLLIN, 0) == POLLIN);
  fd_set files;
  FD_ZERO(&files);
  FD_SET(kq, &files);
  struct timeval time = {0};
  EXPECT(1, select(kq + 1, &files, NULL, NULL, &time));
  EXPECT(0, fcntl(kq, F_SETFD, FD_CLOEXEC));
  int driver = open("/dev/null", O_RDWR);
  EXPECT(-EINVAL, watch(kq, driver, EVFILT_READ, EV_ADD));
  close(driver);
  close_both(fds);
  close(inner);
  CHECK(none(kq));
  close(kq);
  return 0;
}

API int extended_events() {
  int fds[2], kq = kqueue();
  struct kevent64_s change, events[3];
  struct timespec time = {0};
  start();
  pipe(fds);
  EV_SET64(&change, fds[0], EVFILT_READ, EV_ADD | EV_RECEIPT, 0, 0, 0x123456789abcL, 0, 0);
  EXPECT(1, kevent64(kq, &change, 1, events, 2, 0, NULL));
  CHECK((events[0].flags & EV_ERROR) != 0 && events[0].data == 0 && events[0].udata == 0x123456789abcL);
  write(fds[1], "abc", 3);
  EV_SET64(&change, fds[1], EVFILT_WRITE, EV_ADD, 0, 0, 5, 0, 0);
  EXPECT(2, kevent64(kq, &change, 1, events, 2, 0, NULL));
  int input = events[0].filter == EVFILT_READ ? 0 : 1;
  CHECK(events[input].ident == fds[0] && events[input].data == 3 && events[input].udata == 0x123456789abcL);
  CHECK(events[1 - input].ident == fds[1] && events[1 - input].data == 16381 && events[1 - input].udata == 5);
  EV_SET64(&change, 7, EVFILT_USER, EV_ADD | EV_ONESHOT, NOTE_TRIGGER, 0, 6, 11, 12);
  EXPECT(3, kevent64(kq, &change, 1, events, 3, 0, NULL));
  EXPECT(-EINVAL, kevent(kq, NULL, 0, &event, 1, &time)); // it is for the other call now
  struct kevent64_s user = events[2].filter == EVFILT_USER ? events[2] : events[1].filter == EVFILT_USER ? events[1] : events[0];
  CHECK(user.ident == 7 && user.udata == 6 && user.ext[0] == 11 && user.ext[1] == 12);
  close_both(fds);
  close(kq);
  return 0;
}

// What the handlers of a dispatch source leave
struct source_test {
  int fd, count, cancelled;
  long total;
  dispatch_source_t source;
  dispatch_semaphore_t done;
};

static void on_input(void *context) {
  struct source_test *test = context;
  unsigned long size = dispatch_source_get_data(test->source);
  ssize_t count = read(test->fd, buffer + test->total, size < MAX_SIZE ? size : MAX_SIZE);
  if (count > 0) {
    test->total += count;
  } else {
    dispatch_source_cancel(test->source);
  }
  test->count++;
}

static void on_connection(void *context) {
  struct source_test *test = context;
  int fd = accept(test->fd, NULL, NULL);
  write(fd, "welcome", 7);
  close(fd);
  test->count++;
  dispatch_source_cancel(test->source);
}

static void on_space(void *context) {
  struct source_test *test = context;
  long left = MAX_SIZE - test->total;
  ssize_t count = write(test->fd, data + test->total, left);
  if (count > 0) {
    test->total += count;
  }
  test->count++;
  if (test->total == MAX_SIZE) {
    dispatch_source_cancel(test->source);
  }
}

static void on_event(void *context) {
  struct source_test *test = context;
  test->total += dispatch_source_get_data(test->source);
  if (++test->count == 3) {
    dispatch_source_cancel(test->source);
  }
}

static void on_cancel(void *context) {
  struct source_test *test = context;
  test->cancelled++;
  dispatch_semaphore_signal(test->done);
}

static void start_masked_source(struct source_test *test, dispatch_source_type_t type, int fd, unsigned long mask, dispatch_function_t handler) {
  memset(test, 0, sizeof(*test));
  test->fd = fd;
  test->done = dispatch_semaphore_create(0);
  test->source = dispatch_source_create(type, fd, mask, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0));
  dispatch_set_context(test->source, test);
  dispatch_source_set_event_handler_f(test->source, handler);
  dispatch_source_set_cancel_handler_f(test->source, on_cancel);
  if (type == DISPATCH_SOURCE_TYPE_TIMER) {
    dispatch_source_set_timer(test->source, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC), 20 * NSEC_PER_MSEC, 0);
  }
  dispatch_resume(test->source);
}

static void start_source(struct source_test *test, dispatch_source_type_t type, int fd, dispatch_function_t handler) {
  start_masked_source(test, type, fd, 0, handler);
}

static int finish_source(struct source_test *test) {
  long result = dispatch_semaphore_wait(test->done, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
  dispatch_release(test->source);
  dispatch_release(test->done);
  return result == 0 && test->cancelled == 1;
}

API int read_sources() {
  int fds[2];
  struct source_test test;
  start();
  pipe(fds);
  start_source(&test, DISPATCH_SOURCE_TYPE_READ, fds[0], on_input);
  for (int i = 0; i < 3; i++) {
    EXPECT(1000, write(fds[1], data + i * 1000, 1000));
    usleep(20000);
  }
  close(fds[1]);
  CHECK(finish_source(&test));
  CHECK(test.total == 3000 && test.count >= 2 && memcmp(buffer, data, 3000) == 0);
  close(fds[0]);

  struct sockaddr_in address;
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(bind_free(listener, &address));
  listen(listener, 5);
  struct source_test server, client;
  start_source(&server, DISPATCH_SOURCE_TYPE_READ, listener, on_connection);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  EXPECT(0, connect(fd, (struct sockaddr *) &address, sizeof(address)));
  start_source(&client, DISPATCH_SOURCE_TYPE_READ, fd, on_input);
  CHECK(finish_source(&server) && server.count == 1);
  CHECK(finish_source(&client) && client.total == 7 && memcmp(buffer, "welcome", 7) == 0);
  close(fd);
  close(listener);
  return 0;
}

API int write_sources() {
  int fds[2];
  struct source_test test;
  struct action action;
  start();
  CHECK(new_connection(fds));
  set_nonblock(fds[0]);
  later(&action, do_drain, fds[1], 0);
  start_source(&test, DISPATCH_SOURCE_TYPE_WRITE, fds[0], on_space);
  CHECK(finish_source(&test) && test.total == MAX_SIZE);
  close(fds[0]);
  CHECK(finish(&action) == MAX_SIZE);
  close(fds[1]);
  return 0;
}

API int other_sources() {
  struct source_test test;
  start();
  start_source(&test, DISPATCH_SOURCE_TYPE_TIMER, 0, on_event);
  CHECK(finish_source(&test) && test.total >= 3);

  signal(SIGUSR1, SIG_IGN);
  start_source(&test, DISPATCH_SOURCE_TYPE_SIGNAL, SIGUSR1, on_event);
  for (int i = 0; i < 100 && test.cancelled == 0; i++) {
    usleep(20000);
    kill(getpid(), SIGUSR1);
  }
  CHECK(finish_source(&test) && test.total >= 3);

  start_masked_source(&test, DISPATCH_SOURCE_TYPE_PROC, getpid(), DISPATCH_PROC_SIGNAL, on_event);
  for (int i = 0; i < 100 && test.cancelled == 0; i++) {
    usleep(20000);
    kill(getpid(), SIGUSR1);
  }
  CHECK(finish_source(&test) && test.total == 3L * DISPATCH_PROC_SIGNAL);
  return 0;
}

#define FILE_A "/tmp/kqueue_io"

API int file_sources() {
  struct source_test test;
  start();
  unlink(FILE_A);
  int fd = open(FILE_A, O_RDWR | O_CREAT, 0644), other = open(FILE_A, O_RDWR);
  EXPECT(3000, write(other, data, 3000));
  start_source(&test, DISPATCH_SOURCE_TYPE_READ, fd, on_input);
  for (int i = 0; i < 500 && test.total < 3000; i++) {
    usleep(10000);
  }
  CHECK(test.total == 3000 && memcmp(buffer, data, 3000) == 0);
  dispatch_source_cancel(test.source); // at the end of a file there are no events
  CHECK(finish_source(&test));

  start_masked_source(&test, DISPATCH_SOURCE_TYPE_VNODE, fd, DISPATCH_VNODE_WRITE | DISPATCH_VNODE_DELETE, on_event);
  for (int i = 0; i < 2; i++) {
    usleep(20000);
    EXPECT(1, write(other, "x", 1));
    for (int j = 0; j < 500 && test.count == i; j++) {
      usleep(10000);
    }
    CHECK(test.count == i + 1 && test.total == (i + 1) * DISPATCH_VNODE_WRITE);
  }
  EXPECT(0, chmod(FILE_A, 0600)); // which it did not ask for
  EXPECT(0, unlink(FILE_A));
  CHECK(finish_source(&test) && test.count == 3 && test.total == 2 * DISPATCH_VNODE_WRITE + DISPATCH_VNODE_DELETE);
  close(fd);
  close(other);
  return 0;
}

static void *take_semaphore(void *semaphore) {
  return (void *) dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
}

static void signal_twice(struct action *action) {
  semaphore_signal(action->signum);
  semaphore_signal(action->signum);
}

API int semaphores() {
  semaphore_t port;
  mach_timespec_t time = {0, 50000000};
  start();
  EXPECT(KERN_SUCCESS, semaphore_create(mach_task_self(), &port, SYNC_POLICY_FIFO, 2));
  EXPECT(KERN_SUCCESS, semaphore_wait(port));
  EXPECT(KERN_SUCCESS, semaphore_timedwait(port, time));
  long begin = millis();
  EXPECT(KERN_OPERATION_TIMED_OUT, semaphore_timedwait(port, time));
  CHECK(millis() - begin >= 45);
  semaphore_signal(port);
  semaphore_signal(port);
  EXPECT(KERN_SUCCESS, semaphore_wait(port)); // each of them counts
  EXPECT(KERN_SUCCESS, semaphore_wait(port));

  dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
  begin = millis();
  CHECK(dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC)) != 0);
  CHECK(millis() - begin >= 45);
  CHECK(dispatch_semaphore_wait(semaphore, DISPATCH_TIME_NOW) != 0);
  dispatch_semaphore_signal(semaphore);
  CHECK(dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC)) == 0);
  dispatch_release(semaphore);
  EXPECT(KERN_SUCCESS, semaphore_destroy(mach_task_self(), port));
  return 0;
}

API int semaphore_waits() {
  semaphore_t port;
  mach_timespec_t time = {5, 0};
  struct action action;
  start();
  semaphore_create(mach_task_self(), &port, SYNC_POLICY_FIFO, 0);
  later(&action, signal_twice, 0, port);
  EXPECT(KERN_SUCCESS, semaphore_wait(port));
  EXPECT(KERN_SUCCESS, semaphore_timedwait(port, time));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(KERN_ABORTED, semaphore_wait(port));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR2);
  EXPECT(KERN_ABORTED, semaphore_timedwait(port, time));
  finish(&action);
  struct timespec duration = {.tv_sec = 5}, left = {0};
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, nanosleep(&duration, &left));
  finish(&action);
  CHECK(left.tv_sec == 4);
  CHECK(take_handled() == (SIGUSR1 * 100 + SIGUSR2) * 100 + SIGUSR1);
  semaphore_destroy(mach_task_self(), port);

  dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
  pthread_t threads[2];
  void *results[2];
  pthread_create(&threads[0], NULL, take_semaphore, semaphore);
  pthread_create(&threads[1], NULL, take_semaphore, semaphore);
  usleep(20000);
  dispatch_semaphore_signal(semaphore);
  dispatch_semaphore_signal(semaphore); // both of them wake up
  pthread_join(threads[0], &results[0]);
  pthread_join(threads[1], &results[1]);
  CHECK(results[0] == NULL && results[1] == NULL);
  dispatch_release(semaphore);
  return 0;
}

static dispatch_semaphore_t io_done;
static size_t io_size;
static int io_error;

static int wait_for_io() {
  return dispatch_semaphore_wait(io_done, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0 && io_error == 0;
}

API int dispatch_channels() {
  int fds[2];
  dispatch_queue_t queue = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
  start();
  io_done = dispatch_semaphore_create(0);
  CHECK(new_connection(fds));
  dispatch_data_t bytes = dispatch_data_create(data, 300000, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
  dispatch_write(fds[0], bytes, queue, ^(dispatch_data_t left, int error) {
    io_size = left == NULL ? 0 : dispatch_data_get_size(left);
    io_error = error;
    dispatch_semaphore_signal(io_done);
  });
  long total = 0;
  while (total < 300000) {
    long count = CALL(read(fds[1], buffer + total, 300000 - total));
    CHECK(count > 0);
    total += count;
  }
  CHECK(wait_for_io() && io_size == 0 && memcmp(buffer, data, 300000) == 0);
  dispatch_release(bytes);

  memset(buffer, 0, 1000);
  dispatch_read(fds[0], 1000, queue, ^(dispatch_data_t input, int error) {
    dispatch_data_apply(input, ^bool(dispatch_data_t region, size_t offset, const void *part, size_t size) {
      memcpy(buffer + offset, part, size);
      return true;
    });
    io_size = dispatch_data_get_size(input);
    io_error = error;
    dispatch_semaphore_signal(io_done);
  });
  usleep(20000);
  EXPECT(1000, write(fds[1], data, 1000)); // at once: it takes what there is, and is done
  CHECK(wait_for_io() && io_size == 1000 && memcmp(buffer, data, 1000) == 0);
  close_both(fds);
  return 0;
}

// The next one reads from a file and writes to it, also at an offset
API int file_channels() {
  dispatch_queue_t queue = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
  start();
  io_done = dispatch_semaphore_create(0);
  unlink(FILE_A);
  int fd = open(FILE_A, O_RDWR | O_CREAT, 0644);
  dispatch_data_t bytes = dispatch_data_create(data, 300000, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
  dispatch_write(fd, bytes, queue, ^(dispatch_data_t left, int error) {
    io_size = left == NULL ? 0 : dispatch_data_get_size(left);
    io_error = error;
    dispatch_semaphore_signal(io_done);
  });
  CHECK(wait_for_io() && io_size == 0);
  EXPECT(300000, lseek(fd, 0, SEEK_END));
  EXPECT(0, lseek(fd, 0, SEEK_SET));
  dispatch_read(fd, 1000, queue, ^(dispatch_data_t input, int error) {
    dispatch_data_apply(input, ^bool(dispatch_data_t region, size_t offset, const void *part, size_t size) {
      memcpy(buffer + offset, part, size);
      return true;
    });
    io_size = dispatch_data_get_size(input);
    io_error = error;
    dispatch_semaphore_signal(io_done);
  });
  CHECK(wait_for_io() && io_size == 1000 && memcmp(buffer, data, 1000) == 0);

  EXPECT(0, lseek(fd, 0, SEEK_SET)); // which the offsets of the channel are relative to
  dispatch_io_t channel = dispatch_io_create(DISPATCH_IO_RANDOM, fd, queue, ^(int error) {
    dispatch_semaphore_signal(io_done);
  });
  io_size = 0;
  dispatch_io_read(channel, 100000, 200000, queue, ^(bool done, dispatch_data_t input, int error) {
    if (input != NULL) {
      dispatch_data_apply(input, ^bool(dispatch_data_t region, size_t offset, const void *part, size_t size) {
        memcpy(buffer + io_size, part, size);
        io_size += size;
        return true;
      });
    }
    if (done) {
      io_error = error;
      dispatch_semaphore_signal(io_done);
    }
  });
  CHECK(wait_for_io() && io_size == 200000 && memcmp(buffer, data + 100000, 200000) == 0);
  dispatch_io_write(channel, 300000, bytes, queue, ^(bool done, dispatch_data_t left, int error) {
    if (done) {
      io_error = error;
      dispatch_semaphore_signal(io_done);
    }
  });
  CHECK(wait_for_io());
  dispatch_io_close(channel, 0);
  dispatch_release(channel);
  CHECK(wait_for_io());
  EXPECT(300000, pread(fd, buffer, MAX_SIZE, 300000));
  CHECK(memcmp(buffer, data, 300000) == 0);
  dispatch_release(bytes);
  close(fd);
  unlink(FILE_A);
  return 0;
}
