#include <os/lock.h>
#include "io_test.h"

// Locks of threads that take turns. libobjc and the Swift libraries have those with options, which no header tells of

typedef struct {
  os_unfair_lock lock;
  uint32_t count;
} recursive_lock;

extern void os_unfair_lock_lock_with_options(os_unfair_lock_t lock, uint32_t options);
extern void os_unfair_recursive_lock_lock_with_options(recursive_lock *lock, uint32_t options);
extern bool os_unfair_recursive_lock_trylock(recursive_lock *lock);
extern void os_unfair_recursive_lock_unlock(recursive_lock *lock);
extern bool os_unfair_recursive_lock_tryunlock4objc(recursive_lock *lock);

static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
static recursive_lock again;
static volatile int inside, together;
static volatile long count;

static void enter() {
  if (inside++) {
    together++;
  }
}

static void leave() {
  inside--;
}

static void spin(int millis_to_spin) {
  long end = millis() + millis_to_spin;
  while (millis() < end) {
  }
}

static void *adds(void *arg) {
  for (int i = 0; i < 200; i++) {
    switch (i % 3) {
      case 0:
        os_unfair_lock_lock(&lock);
        break;
      case 1:
        os_unfair_lock_lock_with_options(&lock, 0x10000); // OS_UNFAIR_LOCK_DATA_SYNCHRONIZATION
        break;
      default:
        os_unfair_lock_lock_with_flags(&lock, OS_UNFAIR_LOCK_FLAG_ADAPTIVE_SPIN); // of iOS 18
    }
    enter();
    long before = count;
    if (i % 20 == 0) {
      usleep(100); // others run, and want the lock
    }
    count = before + 1;
    leave();
    os_unfair_lock_unlock(&lock);
  }
  return NULL;
}

API int unfair_lock_excludes() {
  pthread_t threads[4];
  count = inside = together = 0;
  for (int i = 0; i < 4; i++) {
    pthread_create(&threads[i], NULL, adds, NULL);
  }
  for (int i = 0; i < 4; i++) {
    pthread_join(threads[i], NULL);
  }
  CHECK(together == 0);
  CHECK(count == 800);
  CHECK(os_unfair_lock_trylock(&lock));
  os_unfair_lock_unlock(&lock);
  return 0;
}

// For longer than a thread has its turn
static void *stays(void *arg) {
  os_unfair_lock_lock(&lock);
  inside = 5;
  spin(250);
  inside = 0;
  os_unfair_lock_unlock(&lock);
  return NULL;
}

API int unfair_lock_waits() {
  pthread_t thread;
  inside = 0;
  pthread_create(&thread, NULL, stays, NULL);
  while (inside != 5) {
    usleep(1000);
  }
  CHECK(!os_unfair_lock_trylock(&lock));
  os_unfair_lock_lock(&lock);
  CHECK(inside == 0);
  os_unfair_lock_unlock(&lock);
  pthread_join(thread, NULL);
  return 0;
}

static void *try_it(void *arg) {
  return (void *) (long) os_unfair_lock_trylock(&lock);
}

API int unfair_lock_try() {
  pthread_t thread;
  void *result;
  CHECK(os_unfair_lock_trylock(&lock));
  os_unfair_lock_assert_owner(&lock);
  CHECK(!os_unfair_lock_trylock(&lock));
  pthread_create(&thread, NULL, try_it, NULL);
  pthread_join(thread, &result);
  CHECK(!result);
  os_unfair_lock_unlock(&lock);
  os_unfair_lock_assert_not_owner(&lock);
  CHECK(os_unfair_lock_trylock(&lock));
  os_unfair_lock_unlock(&lock);
  return 0;
}

static void *waits(void *arg) {
  inside = 1;
  os_unfair_lock_lock(&lock);
  long seen = inside;
  os_unfair_lock_unlock(&lock);
  return (void *) seen;
}

// The handler runs, then the thread waits on
API int unfair_lock_signal() {
  pthread_t thread;
  void *result;
  start();
  inside = 0;
  os_unfair_lock_lock(&lock);
  pthread_create(&thread, NULL, waits, NULL);
  while (!inside) {
    usleep(1000);
  }
  usleep(20000);
  CHECK(pthread_kill(thread, SIGUSR1) == 0);
  usleep(20000);
  int signals = take_handled();
  inside = 7;
  os_unfair_lock_unlock(&lock);
  pthread_join(thread, &result);
  CHECK(signals == SIGUSR1);
  CHECK((long) result == 7);
  return 0;
}

static void *use_again(void *arg) {
  if (os_unfair_recursive_lock_trylock(&again) || os_unfair_recursive_lock_tryunlock4objc(&again)) {
    inside = 1;
    return (void *) 1;
  }
  inside = 1;
  os_unfair_recursive_lock_lock_with_options(&again, 0);
  long seen = inside;
  os_unfair_recursive_lock_unlock(&again);
  return (void *) seen;
}

API int recursive_lock_counts() {
  pthread_t thread;
  void *result;
  inside = 0;
  os_unfair_recursive_lock_lock_with_options(&again, 0);
  CHECK(os_unfair_recursive_lock_trylock(&again));
  os_unfair_recursive_lock_lock_with_options(&again, 0);
  CHECK(again.count == 2);
  pthread_create(&thread, NULL, use_again, NULL);
  while (!inside) {
    usleep(1000);
  }
  os_unfair_recursive_lock_unlock(&again);
  CHECK(os_unfair_recursive_lock_tryunlock4objc(&again));
  CHECK(again.count == 0);
  usleep(20000);
  inside = 7; // the thread still waits
  CHECK(os_unfair_recursive_lock_tryunlock4objc(&again));
  pthread_join(thread, &result);
  CHECK((long) result == 7);
  CHECK(!os_unfair_recursive_lock_tryunlock4objc(&again));
  return 0;
}
