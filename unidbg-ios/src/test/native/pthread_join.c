#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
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
