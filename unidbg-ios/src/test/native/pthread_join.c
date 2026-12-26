#include <errno.h>
#include <fcntl.h>
#include <libkern/OSAtomic.h>
#include <mach/mach.h>
#include <mach/thread_switch.h>
#include <pthread.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#define API __attribute__((visibility("default")))

static volatile int finished;

static void *returns(void *arg) {
  finished++;
  return (void *) ((long) arg + 0x100000000L);
}

static void *sleeps(void *arg) {
  for (int i = 0; i < 5; i++) {
    usleep(1000);
  }
  finished++;
  return (void *) ((long) arg * 2);
}

static void *exits(void *arg) {
  finished++;
  pthread_exit((void *) ((long) arg * 3));
}

static void *joins(void *arg) {
  pthread_t id;
  void *value = NULL;
  pthread_create(&id, NULL, sleeps, arg);
  pthread_join(id, &value);
  return (void *) ((long) value + 1);
}

static void *(*const routines[])(void *) = {returns, sleeps, exits, joins};

// The value of the thread, or the negative error
API long join(int routine, long arg) {
  pthread_t id;
  void *value = NULL;
  int ret = pthread_create(&id, NULL, routines[routine], (void *) arg);
  if (ret == 0) {
    ret = pthread_join(id, &value);
  }
  return ret ? -ret : (long) value;
}

// The thread is over by the time it is joined
API long join_finished(long arg) {
  pthread_t id;
  void *value = NULL;
  finished = 0;
  pthread_create(&id, NULL, returns, (void *) arg);
  while (!finished) {
    usleep(1000);
  }
  usleep(5000);
  int ret = pthread_join(id, &value);
  return ret ? -ret : (long) value;
}

// This thread, which makes no system call until the other is over
API long join_spinning(long arg) {
  pthread_t id;
  void *value = NULL;
  finished = 0;
  pthread_create(&id, NULL, sleeps, (void *) arg);
  while (!finished) {
  }
  int ret = pthread_join(id, &value);
  return ret ? -ret : (long) value;
}

API long join_many(void) {
  pthread_t ids[8];
  long sum = 0;
  for (long i = 0; i < 8; i++) {
    pthread_create(&ids[i], NULL, i % 2 ? sleeps : exits, (void *) i);
  }
  for (int i = 0; i < 8; i++) {
    void *value = NULL;
    int ret = pthread_join(ids[i], &value);
    if (ret) {
      return -ret;
    }
    sum += (long) value;
  }
  return sum;
}

static void *fails(void *arg) {
  close(-1);
  return (void *) (long) errno;
}

// Of this thread, and above it of another, which is gone by the time this one fails
API long errno_of_each(void) {
  pthread_t id;
  void *other = NULL;
  pthread_create(&id, NULL, fails, NULL);
  pthread_join(id, &other);
  errno = 0;
  open("/missing", O_RDONLY);
  return (long) other * 100 + errno;
}

extern int _pthread_setspecific_static(unsigned long key, const void *value);

#define FREE_KEY 110 // of the garbage collector that no system has any more

static void **thread_data(void) {
  void **data;
  __asm__("mrs %0, TPIDRRO_EL0" : "=r"(data));
  return data;
}

static void *sets_data(void *arg) {
  void *before = thread_data()[FREE_KEY];
  int ret = _pthread_setspecific_static(FREE_KEY, arg);
  return before || ret ? NULL : thread_data()[FREE_KEY];
}

// The number of the first check that is wrong, or 0
API int thread_data_of_each(void) {
  pthread_t id;
  void *other = NULL;
  if (_pthread_setspecific_static(FREE_KEY, "this") || strcmp(thread_data()[FREE_KEY], "this")) {
    return 1;
  }
  pthread_create(&id, NULL, sets_data, "other");
  pthread_join(id, &other);
  if (!other || strcmp(other, "other")) {
    return 2;
  }
  if (strcmp(thread_data()[FREE_KEY], "this")) {
    return 3;
  }
  if (_pthread_setspecific_static(256, "this") != EINVAL || _pthread_setspecific_static(-1L, "this") != EINVAL) {
    return 4;
  }
  return _pthread_setspecific_static(FREE_KEY, NULL) || thread_data()[FREE_KEY] ? 5 : 0;
}

static long millis(void) {
  struct timeval now;
  gettimeofday(&now, NULL);
  return now.tv_sec * 1000 + now.tv_usec / 1000;
}

#define TURNS 50

static volatile int turn;
static int switch_option;

static void take_turns(int mine) {
  for (int i = 0; i < TURNS; i++) {
    while (turn != mine) {
      thread_switch(MACH_PORT_NULL, switch_option, 1);
    }
    turn = !mine;
  }
}

static void *takes_turns(void *arg) {
  take_turns(1);
  return NULL;
}

// The milliseconds that two threads need, of which one always waits for the other. One that does not let the other run
// spins until its time slice is over.
API long turns(int option) {
  pthread_t id;
  long begin = millis();
  turn = 0;
  switch_option = option;
  pthread_create(&id, NULL, takes_turns, NULL);
  take_turns(0);
  pthread_join(id, NULL);
  return millis() - begin;
}

API int switch_to_nobody(int option, int time) {
  return thread_switch(MACH_PORT_NULL, option, time);
}

static OSSpinLock spin_lock = OS_SPINLOCK_INIT;
static int locked;

static void *locks(void *arg) {
  for (int i = 0; i < TURNS; i++) {
    OSSpinLockLock(&spin_lock);
    int before = locked;
    usleep(1000);
    locked = before + 1;
    OSSpinLockUnlock(&spin_lock);
  }
  return NULL;
}

// The milliseconds of two threads that want the lock while the other one sleeps with it, or -1 when both had it
API long spin_locks(void) {
  pthread_t id;
  long begin = millis();
  locked = 0;
  pthread_create(&id, NULL, locks, NULL);
  locks(NULL);
  pthread_join(id, NULL);
  return locked == 2 * TURNS ? millis() - begin : -1;
}
