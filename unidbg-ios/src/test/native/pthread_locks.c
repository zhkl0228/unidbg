#include <libkern/OSAtomic.h>
#include "io_test.h"

// Mutexes, condition variables and read-write locks of threads that take turns

#define THREADS 4
#define ROUNDS 200
#define FIRST_FIT 2 // _PTHREAD_MUTEX_POLICY_FIRSTFIT of iOS 7

extern int pthread_mutexattr_setpolicy_np(pthread_mutexattr_t *attr, int policy);

static pthread_mutex_t mutex;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER, other_cond = PTHREAD_COND_INITIALIZER;
static pthread_rwlock_t rwlock = PTHREAD_RWLOCK_INITIALIZER;
static volatile int inside, together, turn;
static volatile long count;

static void new_mutex(int type, int policy) {
  pthread_mutexattr_t attr;
  pthread_mutexattr_init(&attr);
  pthread_mutexattr_settype(&attr, type);
  if (policy) {
    pthread_mutexattr_setpolicy_np(&attr, policy);
  }
  pthread_mutex_init(&mutex, &attr);
  pthread_mutexattr_destroy(&attr);
  count = inside = together = turn = 0;
}

static void run_threads(int number, void *(*run)(void *)) {
  pthread_t threads[16];
  for (long i = 0; i < number; i++) {
    pthread_create(&threads[i], NULL, run, (void *) i);
  }
  for (int i = 0; i < number; i++) {
    pthread_join(threads[i], NULL);
  }
}

static void add_one(int round) {
  if (inside++) {
    together++;
  }
  long before = count;
  if (round % 20 == 0) {
    usleep(100); // others run, and want the lock
  }
  count = before + 1;
  inside--;
}

static void *adds(void *arg) {
  for (int i = 0; i < ROUNDS; i++) {
    pthread_mutex_lock(&mutex);
    add_one(i);
    pthread_mutex_unlock(&mutex);
  }
  return NULL;
}

static int excludes(int type, int policy) {
  new_mutex(type, policy);
  run_threads(THREADS, adds);
  CHECK(together == 0);
  CHECK(count == THREADS * ROUNDS);
  CHECK(pthread_mutex_trylock(&mutex) == 0);
  CHECK(pthread_mutex_unlock(&mutex) == 0);
  CHECK(pthread_mutex_destroy(&mutex) == 0);
  return 0;
}

API int mutex_excludes() {
  int line = excludes(PTHREAD_MUTEX_NORMAL, 0);
  return line ? line : excludes(PTHREAD_MUTEX_ERRORCHECK, 0);
}

API int mutex_excludes_recursive() {
  return excludes(PTHREAD_MUTEX_RECURSIVE, 0);
}

API int mutex_excludes_first_fit() {
  return excludes(PTHREAD_MUTEX_NORMAL, FIRST_FIT);
}

static void *try_it(void *arg) {
  int result = pthread_mutex_trylock(&mutex);
  return (void *) (long) (result ? result : -1);
}

static long try_in_thread() {
  pthread_t thread;
  void *result;
  pthread_create(&thread, NULL, try_it, NULL);
  pthread_join(thread, &result);
  return (long) result;
}

API int mutex_results() {
  new_mutex(PTHREAD_MUTEX_ERRORCHECK, 0);
  CHECK(pthread_mutex_unlock(&mutex) == EPERM);
  CHECK(pthread_mutex_lock(&mutex) == 0);
  CHECK(pthread_mutex_lock(&mutex) == EDEADLK);
  int again = pthread_mutex_trylock(&mutex);
  CHECK(again == EBUSY || again == EDEADLK); // the latter up to iOS 7
  CHECK(try_in_thread() == EBUSY);
  CHECK(pthread_mutex_unlock(&mutex) == 0);

  new_mutex(PTHREAD_MUTEX_RECURSIVE, 0);
  CHECK(pthread_mutex_lock(&mutex) == 0);
  CHECK(pthread_mutex_lock(&mutex) == 0);
  CHECK(pthread_mutex_trylock(&mutex) == 0);
  CHECK(pthread_mutex_unlock(&mutex) == 0);
  CHECK(pthread_mutex_unlock(&mutex) == 0);
  CHECK(try_in_thread() == EBUSY);
  CHECK(pthread_mutex_unlock(&mutex) == 0);
  CHECK(pthread_mutex_unlock(&mutex) == EPERM);
  CHECK(pthread_mutex_lock(&mutex) == 0);
  CHECK(pthread_mutex_unlock(&mutex) == 0);
  return 0;
}

// For longer than a thread has its turn
static void *stays(void *arg) {
  pthread_mutex_lock(&mutex);
  inside = 5;
  for (long end = millis() + 250; millis() < end;) {
  }
  inside = 0;
  pthread_mutex_unlock(&mutex);
  return NULL;
}

API int mutex_waits() {
  pthread_t thread;
  new_mutex(PTHREAD_MUTEX_NORMAL, 0);
  pthread_create(&thread, NULL, stays, NULL);
  while (inside != 5) {
    usleep(1000);
  }
  CHECK(pthread_mutex_trylock(&mutex) == EBUSY);
  CHECK(pthread_mutex_lock(&mutex) == 0);
  CHECK(inside == 0);
  CHECK(pthread_mutex_unlock(&mutex) == 0);
  pthread_join(thread, NULL);
  return 0;
}

static void *waits(void *arg) {
  inside = 1;
  pthread_mutex_lock(&mutex);
  long seen = inside;
  pthread_mutex_unlock(&mutex);
  return (void *) seen;
}

// The handler runs, then the thread waits on
API int mutex_signal() {
  pthread_t thread;
  void *result;
  start();
  new_mutex(PTHREAD_MUTEX_NORMAL, 0);
  pthread_mutex_lock(&mutex);
  pthread_create(&thread, NULL, waits, NULL);
  while (!inside) {
    usleep(1000);
  }
  usleep(20000);
  CHECK(pthread_kill(thread, SIGUSR1) == 0);
  usleep(20000);
  int signals = take_handled();
  inside = 7;
  pthread_mutex_unlock(&mutex);
  pthread_join(thread, &result);
  CHECK(signals == SIGUSR1);
  CHECK((long) result == 7);
  return 0;
}

static struct timespec time_in(int millis_from_now) {
  struct timeval now;
  gettimeofday(&now, NULL);
  long nanos = now.tv_usec * 1000L + millis_from_now * 1000000L;
  struct timespec time = {.tv_sec = now.tv_sec + nanos / 1000000000, .tv_nsec = nanos % 1000000000};
  return time;
}

API int cond_times_out() {
  new_mutex(PTHREAD_MUTEX_ERRORCHECK, 0);
  pthread_mutex_lock(&mutex);
  long begin = millis();
  struct timespec time = time_in(50);
  CHECK(pthread_cond_timedwait(&cond, &mutex, &time) == ETIMEDOUT);
  long waited = millis() - begin;
  CHECK(waited >= 49 && waited < 2000);
  CHECK(pthread_mutex_lock(&mutex) == EDEADLK); // it has the mutex again

  begin = millis();
  struct timespec relative = {.tv_nsec = 50000000};
  CHECK(pthread_cond_timedwait_relative_np(&cond, &mutex, &relative) == ETIMEDOUT);
  waited = millis() - begin;
  CHECK(waited >= 49 && waited < 2000);
  CHECK(pthread_mutex_unlock(&mutex) == 0);

  time = time_in(0);
  time.tv_sec--;
  pthread_mutex_lock(&mutex);
  CHECK(pthread_cond_timedwait(&cond, &mutex, &time) == ETIMEDOUT);
  CHECK(pthread_mutex_unlock(&mutex) == 0);
  return 0;
}

static void *waits_for_turn(void *arg) {
  pthread_mutex_lock(&mutex);
  inside++;
  while (!turn) {
    pthread_cond_wait(&cond, &mutex);
  }
  turn--;
  count++;
  pthread_mutex_unlock(&mutex);
  return NULL;
}

static void wait_until_inside(int number) {
  for (int all = 0; !all;) {
    usleep(1000);
    pthread_mutex_lock(&mutex);
    all = inside == number;
    pthread_mutex_unlock(&mutex);
  }
}

// A signal wakes one of those that wait, and a broadcast all
API int cond_wakes() {
  pthread_t threads[THREADS];
  new_mutex(PTHREAD_MUTEX_NORMAL, 0);
  for (int i = 0; i < THREADS; i++) {
    pthread_create(&threads[i], NULL, waits_for_turn, NULL);
  }
  wait_until_inside(THREADS);
  CHECK(count == 0);

  pthread_mutex_lock(&mutex);
  turn = 1;
  CHECK(pthread_cond_signal(&cond) == 0);
  pthread_mutex_unlock(&mutex);
  usleep(50000);
  CHECK(count == 1);
  CHECK(turn == 0);

  turn = THREADS; // no thread looks as none is woken
  usleep(50000);
  CHECK(count == 1);
  CHECK(pthread_cond_broadcast(&cond) == 0);
  for (int i = 0; i < THREADS; i++) {
    pthread_join(threads[i], NULL);
  }
  CHECK(count == THREADS);
  CHECK(turn == 1);

  // Nobody waits: that is lost
  CHECK(pthread_cond_signal(&cond) == 0);
  CHECK(pthread_cond_broadcast(&cond) == 0);
  pthread_mutex_lock(&mutex);
  struct timespec relative = {.tv_nsec = 20000000};
  CHECK(pthread_cond_timedwait_relative_np(&cond, &mutex, &relative) == ETIMEDOUT);
  pthread_mutex_unlock(&mutex);
  return 0;
}

static void *waits_for_own_turn(void *arg) {
  pthread_mutex_lock(&mutex);
  inside++;
  pthread_cond_wait(&cond, &mutex);
  count = count * 10 + (long) arg;
  pthread_mutex_unlock(&mutex);
  return NULL;
}

API int cond_signals_thread() {
  pthread_t threads[3];
  new_mutex(PTHREAD_MUTEX_NORMAL, 0);
  for (long i = 0; i < 3; i++) {
    pthread_create(&threads[i], NULL, waits_for_own_turn, (void *) (i + 1));
  }
  wait_until_inside(3);
  int order[] = {1, 2, 0};
  for (int i = 0; i < 3; i++) {
    CHECK(pthread_cond_signal_thread_np(&cond, threads[order[i]]) == 0);
    pthread_join(threads[order[i]], NULL);
  }
  CHECK(count == 231);
  return 0;
}

static void *takes_turns(void *arg) {
  int me = (int) (long) arg;
  for (int i = 0; i < ROUNDS; i++) {
    pthread_mutex_lock(&mutex);
    while (turn != me) {
      pthread_cond_wait(me ? &cond : &other_cond, &mutex);
    }
    count++;
    turn = !me;
    pthread_cond_signal(me ? &other_cond : &cond);
    pthread_mutex_unlock(&mutex);
  }
  return NULL;
}

API int cond_passes_turns() {
  new_mutex(PTHREAD_MUTEX_NORMAL, 0);
  run_threads(2, takes_turns);
  CHECK(count == 2 * ROUNDS);
  return 0;
}

// Even ones put into a queue of 3 places what the odd ones take
static int queue[3], queued;

static void *passes_items(void *arg) {
  for (int i = 0; i < ROUNDS; i++) {
    pthread_mutex_lock(&mutex);
    if ((long) arg % 2 == 0) {
      while (queued == 3) {
        pthread_cond_wait(&other_cond, &mutex);
      }
      queue[queued++] = i;
      pthread_cond_broadcast(&cond);
    } else {
      while (queued == 0) {
        struct timespec relative = {.tv_sec = 10};
        if (pthread_cond_timedwait_relative_np(&cond, &mutex, &relative)) {
          together++;
        }
      }
      count += queue[--queued];
      pthread_cond_broadcast(&other_cond);
    }
    pthread_mutex_unlock(&mutex);
  }
  return NULL;
}

API int cond_queue() {
  new_mutex(PTHREAD_MUTEX_NORMAL, 0);
  queued = 0;
  run_threads(THREADS, passes_items);
  CHECK(together == 0);
  CHECK(queued == 0);
  CHECK(count == THREADS / 2 * (ROUNDS * (ROUNDS - 1) / 2));
  return 0;
}

static int32_t readers;
static volatile int most_readers;

// Every fourth round is one of a writer
static void *reads_and_writes(void *arg) {
  for (int i = (int) (long) arg; i < ROUNDS + (int) (long) arg; i++) {
    if (i % 4 == 0) {
      pthread_rwlock_wrlock(&rwlock);
      if (readers) {
        together++;
      }
      add_one(i);
    } else {
      pthread_rwlock_rdlock(&rwlock);
      int now = OSAtomicIncrement32Barrier(&readers);
      if (inside) {
        together++;
      }
      if (now > most_readers) {
        most_readers = now;
      }
      if (i % 10 == 1) {
        usleep(100);
      }
      OSAtomicDecrement32Barrier(&readers);
    }
    pthread_rwlock_unlock(&rwlock);
  }
  return NULL;
}

API int rwlock_excludes() {
  count = inside = together = readers = most_readers = 0;
  run_threads(8, reads_and_writes);
  CHECK(together == 0);
  CHECK(count == 8 * ROUNDS / 4);
  CHECK(most_readers > 1);
  CHECK(pthread_rwlock_trywrlock(&rwlock) == 0);
  CHECK(pthread_rwlock_unlock(&rwlock) == 0);
  return 0;
}

static void *tries_rwlock(void *arg) {
  long results = 0;
  int result = pthread_rwlock_tryrdlock(&rwlock);
  if (result == 0) {
    pthread_rwlock_unlock(&rwlock);
  }
  results = result * 1000;
  result = pthread_rwlock_trywrlock(&rwlock);
  if (result == 0) {
    pthread_rwlock_unlock(&rwlock);
  }
  return (void *) (results + result);
}

static long try_rwlock_in_thread() {
  pthread_t thread;
  void *result;
  pthread_create(&thread, NULL, tries_rwlock, NULL);
  pthread_join(thread, &result);
  return (long) result;
}

static void *writes(void *arg) {
  inside = 1;
  pthread_rwlock_wrlock(&rwlock);
  inside = 2;
  usleep(20000);
  inside = 3;
  pthread_rwlock_unlock(&rwlock);
  return NULL;
}

static void *reads(void *arg) {
  pthread_rwlock_rdlock(&rwlock);
  int seen = inside;
  OSAtomicIncrement32Barrier(&readers);
  for (long end = millis() + 5000; readers < 3 && millis() < end;) { // all three have the lock at a time
    usleep(1000);
  }
  pthread_rwlock_unlock(&rwlock);
  return (void *) (long) seen;
}

API int rwlock_results() {
  pthread_t writer, reader[3];
  void *seen;
  CHECK(pthread_rwlock_rdlock(&rwlock) == 0);
  CHECK(pthread_rwlock_rdlock(&rwlock) == 0);
  CHECK(try_rwlock_in_thread() == EBUSY);
  CHECK(pthread_rwlock_unlock(&rwlock) == 0);
  CHECK(try_rwlock_in_thread() == EBUSY);

  // Waits for the reader
  inside = readers = 0;
  pthread_create(&writer, NULL, writes, NULL);
  usleep(50000);
  CHECK(inside == 1);
  CHECK(pthread_rwlock_unlock(&rwlock) == 0);
  while (inside != 2) {
    usleep(1000);
  }
  CHECK(try_rwlock_in_thread() == EBUSY * 1000 + EBUSY);

  // And these for the writer
  for (int i = 0; i < 3; i++) {
    pthread_create(&reader[i], NULL, reads, NULL);
  }
  pthread_join(writer, NULL);
  for (int i = 0; i < 3; i++) {
    pthread_join(reader[i], &seen);
    CHECK((long) seen == 3);
  }
  CHECK(readers == 3);
  CHECK(try_rwlock_in_thread() == 0);
  CHECK(pthread_rwlock_wrlock(&rwlock) == 0);
  CHECK(pthread_rwlock_wrlock(&rwlock) == EDEADLK);
  CHECK(pthread_rwlock_unlock(&rwlock) == 0);
  return 0;
}
