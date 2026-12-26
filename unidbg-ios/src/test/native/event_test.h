#include <sys/event.h>

#include "io_test.h"

// What the tests of kqueues share

static struct kevent event; // the one that next got

static long change(int kq, uintptr_t ident, int filter, int flags, unsigned int fflags, long value) {
  struct kevent change;
  EV_SET(&change, ident, filter, flags, fflags, value, (void *) (ident * 10));
  return CALL(kevent(kq, &change, 1, NULL, 0, NULL));
}

static long watch(int kq, uintptr_t ident, int filter, int flags) {
  return change(kq, ident, filter, flags, 0, 0);
}

static long get_events(int kq, struct kevent *events, int size, int timeout) {
  struct timespec time = {.tv_sec = timeout / 1000, .tv_nsec = timeout % 1000 * 1000000};
  return CALL(kevent(kq, NULL, 0, events, size, &time));
}

// Whether there is this event and no other
static int only(int kq, uintptr_t ident, int filter, int flags, unsigned int fflags, long value) {
  struct kevent events[4];
  if (get_events(kq, events, 4, 0) != 1) {
    return 0;
  }
  event = events[0];
  return event.ident == ident && event.filter == filter && event.flags == flags && event.fflags == fflags && event.data == value;
}

static int none(int kq) {
  return get_events(kq, &event, 1, 0) == 0;
}

// Waits for the event, of which there may be others too
static int has(int kq, uintptr_t ident, int filter, int flags, unsigned int fflags) {
  struct kevent events[8];
  uint64_t end = millis() + 5000;
  do {
    long count = get_events(kq, events, 8, 10);
    for (int i = 0; i < count; i++) {
      event = events[i];
      if (event.ident == ident && event.filter == filter && event.flags == flags && event.fflags == fflags) {
        return 1;
      }
    }
  } while (millis() < end);
  return 0;
}
