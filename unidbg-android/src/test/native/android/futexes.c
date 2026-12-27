// The operations of futex. Every function gives a number whose digits tell what happened; FutexTest expects what Linux gives, for
// which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>

enum { WAIT = 0, WAKE = 1, REQUEUE = 3, CMP_REQUEUE = 4, WAKE_OP = 5, LOCK_PI = 6, UNLOCK_PI = 7, TRYLOCK_PI = 8, WAIT_BITSET = 9, WAKE_BITSET = 10, PRIVATE = 0x80, REALTIME = 0x100 };

#define WAITERS 0x80000000

static long futex(volatile int *address, int op, int value, const void *timeout, volatile int *other, int value3) {
  return syscall(__NR_futex, address, op, value, timeout, other, value3);
}

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static int get_tid() {
  return (int) syscall(__NR_gettid);
}

struct waiter {
  pthread_t thread;
  volatile int *address;
  int op, value, bits;
  volatile int tid, done;
  volatile long result;
};

static void *run_waiter(void *arg) {
  struct waiter *waiter = arg;
  waiter->tid = get_tid();
  waiter->result = futex(waiter->address, waiter->op, waiter->value, NULL, NULL, waiter->bits);
  waiter->done = 1;
  return NULL;
}

static void start(struct waiter *waiter, volatile int *address, int op, int value, int bits) {
  waiter->address = address;
  waiter->op = op;
  waiter->value = value;
  waiter->bits = bits;
  waiter->tid = waiter->done = 0;
  waiter->result = -1;
  pthread_create(&waiter->thread, NULL, run_waiter, waiter);
  while (!waiter->tid) usleep(100);
  usleep(10000); // until it waits
}

static int count_done(struct waiter *waiters, int count) {
  usleep(10000);
  int done = 0;
  for (int i = 0; i < count; i++) done += waiters[i].done && waiters[i].result == 0;
  return done;
}

static void join(struct waiter *waiters, int count) {
  for (int i = 0; i < count; i++) pthread_join(waiters[i].thread, NULL);
}

int waking() {
  volatile int word = 5;
  struct waiter waiters[3];
  int result = futex(&word, WAKE | PRIVATE, 1, NULL, NULL, 0) == 0 && failed(futex(&word, WAIT | PRIVATE, 4, NULL, NULL, 0), EAGAIN);
  for (int i = 0; i < 3; i++) start(&waiters[i], &word, WAIT | PRIVATE, 5, 0);
  result = result * 10 + (futex(&word, WAKE | PRIVATE, 2, NULL, NULL, 0) == 2 && count_done(waiters, 3) == 2);
  result = result * 10 + (futex(&word, WAKE | PRIVATE, 10, NULL, NULL, 0) == 1 && count_done(waiters, 3) == 3);
  join(waiters, 3);
  struct timespec relative = {0, 10000000}, absolute, before, after;
  clock_gettime(CLOCK_MONOTONIC, &before);
  int timed_out = failed(futex(&word, WAIT | PRIVATE, 5, &relative, NULL, 0), ETIMEDOUT);
  clock_gettime(CLOCK_MONOTONIC, &after);
  result = result * 10 + (timed_out && (after.tv_sec - before.tv_sec) * 1000000000L + after.tv_nsec - before.tv_nsec >= 10000000);
  clock_gettime(CLOCK_REALTIME, &absolute);
  absolute.tv_sec--;
  return result * 10 + (failed(futex(&word, WAIT_BITSET | PRIVATE | REALTIME, 5, &absolute, NULL, -1), ETIMEDOUT) && failed(futex(&word, WAIT_BITSET | PRIVATE, 5, NULL, NULL, 0), EINVAL)
      && failed(futex(&word, 99, 5, NULL, NULL, 0), ENOSYS));
}

int bits() {
  volatile int word = 5;
  struct waiter waiters[3];
  start(&waiters[0], &word, WAIT_BITSET | PRIVATE, 5, 1);
  start(&waiters[1], &word, WAIT_BITSET | PRIVATE, 5, 2);
  start(&waiters[2], &word, WAIT_BITSET | PRIVATE, 5, 6);
  int result = futex(&word, WAKE_BITSET | PRIVATE, 10, NULL, NULL, 8) == 0 && failed(futex(&word, WAKE_BITSET | PRIVATE, 10, NULL, NULL, 0), EINVAL);
  result = result * 10 + (futex(&word, WAKE_BITSET | PRIVATE, 10, NULL, NULL, 2) == 2 && count_done(waiters, 3) == 2 && !waiters[0].done);
  result = result * 10 + (futex(&word, WAKE | PRIVATE, 10, NULL, NULL, 0) == 1); // whatever the bits are
  join(waiters, 3);
  return result;
}

int requeue() {
  volatile int word = 5, other = 7;
  struct waiter waiters[3];
  for (int i = 0; i < 3; i++) start(&waiters[i], &word, WAIT | PRIVATE, 5, 0);
  int result = failed(futex(&word, CMP_REQUEUE | PRIVATE, 1, (void *) 10L, &other, 6), EAGAIN) && count_done(waiters, 3) == 0;
  word = 6;
  result = result * 10 + (futex(&word, CMP_REQUEUE | PRIVATE, 1, (void *) 10L, &other, 6) == 3 && count_done(waiters, 3) == 1);
  result = result * 10 + (futex(&word, WAKE | PRIVATE, 10, NULL, NULL, 0) == 0 && futex(&other, WAKE | PRIVATE, 1, NULL, NULL, 0) == 1 && count_done(waiters, 3) == 2);
  result = result * 10 + (futex(&other, REQUEUE | PRIVATE, 0, (void *) 1L, &word, 0) == 1 && futex(&other, WAKE | PRIVATE, 10, NULL, NULL, 0) == 0 && futex(&word, WAKE | PRIVATE, 10, NULL, NULL, 0) == 1);
  join(waiters, 3);
  return result;
}

int wake_with_operation() {
  volatile int word = 5, other = 7;
  struct waiter waiters[2];
  start(&waiters[0], &word, WAIT | PRIVATE, 5, 0);
  start(&waiters[1], &other, WAIT | PRIVATE, 7, 0);
  // adds 3 to the other, and wakes who waits for that too when it was 7
  int result = futex(&word, WAKE_OP | PRIVATE, 1, (void *) 1L, &other, 1 << 28 | 0 << 24 | 3 << 12 | 7) == 2 && other == 10 && word == 5;
  result = result * 10 + (count_done(waiters, 2) == 2);
  join(waiters, 2);
  other = 7;
  start(&waiters[0], &other, WAIT | PRIVATE, 7, 0);
  // clears the bits 1 << 1 of it, and only wakes when it was greater than 7
  result = result * 10 + (futex(&word, WAKE_OP | PRIVATE, 1, (void *) 1L, &other, (3 | 8) << 28 | 4 << 24 | 1 << 12 | 7) == 0 && other == 5);
  futex(&other, WAKE | PRIVATE, 1, NULL, NULL, 0); // in unidbg it has gone on already, as the word changed
  join(waiters, 1);
  return result;
}

static volatile int lock;
static volatile int stage;

static void *use_lock(void *arg) {
  long *results = arg;
  int tid = get_tid();
  results[0] = failed(futex(&lock, TRYLOCK_PI | PRIVATE, 0, NULL, NULL, 0), EAGAIN) && failed(futex(&lock, UNLOCK_PI | PRIVATE, 0, NULL, NULL, 0), EPERM);
  struct timespec absolute;
  clock_gettime(CLOCK_REALTIME, &absolute);
  absolute.tv_nsec += 10000000;
  if (absolute.tv_nsec >= 1000000000) {
    absolute.tv_nsec -= 1000000000;
    absolute.tv_sec++;
  }
  results[1] = failed(futex(&lock, LOCK_PI | PRIVATE, 0, &absolute, NULL, 0), ETIMEDOUT);
  stage = 1;
  results[2] = futex(&lock, LOCK_PI | PRIVATE, 0, NULL, NULL, 0) == 0 && stage == 2 && (lock & ~WAITERS) == tid;
  results[3] = futex(&lock, UNLOCK_PI | PRIVATE, 0, NULL, NULL, 0) == 0 && lock == 0;
  return NULL;
}

int with_owner() {
  int tid = get_tid();
  long results[4] = {0};
  lock = stage = 0;
  int result = futex(&lock, LOCK_PI | PRIVATE, 0, NULL, NULL, 0) == 0 && lock == tid && failed(futex(&lock, LOCK_PI | PRIVATE, 0, NULL, NULL, 0), EDEADLK) && failed(futex(&lock, TRYLOCK_PI | PRIVATE, 0, NULL, NULL, 0), EDEADLK);
  pthread_t thread;
  pthread_create(&thread, NULL, use_lock, results);
  while (stage != 1) usleep(1000);
  usleep(20000);
  result = result * 10 + (lock == (int) (tid | WAITERS));
  stage = 2;
  result = result * 10 + (futex(&lock, UNLOCK_PI | PRIVATE, 0, NULL, NULL, 0) == 0);
  pthread_join(thread, NULL);
  for (int i = 0; i < 4; i++) result = result * 10 + results[i];
  result = result * 10 + (futex(&lock, TRYLOCK_PI | PRIVATE, 0, NULL, NULL, 0) == 0 && lock == tid && futex(&lock, UNLOCK_PI | PRIVATE, 0, NULL, NULL, 0) == 0 && lock == 0);
  lock = 999999; // no such thread
  return result * 10 + (failed(futex(&lock, LOCK_PI | PRIVATE, 0, NULL, NULL, 0), ESRCH));
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(waking); RUN(bits); RUN(requeue); RUN(wake_with_operation); RUN(with_owner);
  return 0;
}
#endif
