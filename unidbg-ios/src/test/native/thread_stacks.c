#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "io_test.h"

// Threads with attributes. Each function returns 0, or the line that does not have the value. On macOS they give 0 as well.

#define COUNT 60
#define LARGE (8 << 20)

static __attribute__((noinline)) int use_stack(int kilobytes) {
  volatile char bytes[1024];
  memset((char *) bytes, kilobytes, sizeof(bytes));
  int below = kilobytes == 0 ? 0 : use_stack(kilobytes - 1);
  return below + (bytes[kilobytes % 1024] == (char) kilobytes);
}

// Gives whether the thread knows its stack, and can use as much of it
static void *check_own_stack(void *arg) {
  int kilobytes = (int) (intptr_t) arg;
  char *top = pthread_get_stackaddr_np(pthread_self());
  size_t size = pthread_get_stacksize_np(pthread_self());
  if ((char *) &top >= top || (char *) &top < top - size || size < (size_t) kilobytes << 10) {
    return NULL;
  }
  return (void *) (intptr_t) (use_stack(kilobytes) == kilobytes + 1);
}

static intptr_t run(pthread_attr_t *attributes, void *(*function)(void *), intptr_t argument) {
  pthread_t thread;
  void *result = NULL;
  if (pthread_create(&thread, attributes, function, (void *) argument) != 0) {
    return -1;
  }
  return pthread_join(thread, &result) == 0 ? (intptr_t) result : -2;
}

API int own_stack(void) {
  pthread_attr_t attributes;
  CHECK(run(NULL, check_own_stack, 400) == 1);
  CHECK(pthread_attr_init(&attributes) == 0 && pthread_attr_setstacksize(&attributes, LARGE) == 0);
  CHECK(run(&attributes, check_own_stack, 7000) == 1);
  char *memory = mmap(NULL, LARGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  CHECK(pthread_attr_setstack(&attributes, memory, LARGE) == 0);
  for (int i = 0; i < 3; i++) {
    memset(memory, 0, LARGE);
    CHECK(run(&attributes, check_own_stack, 7000) == 1);
    int used = 0;
    for (int j = 0; j < LARGE; j += 4096) {
      used += memory[j] != 0;
    }
    CHECK(used > 1000); // it is still there, and was in use
  }
  CHECK(munmap(memory, LARGE) == 0 && pthread_attr_destroy(&attributes) == 0);
  return 0;
}

struct frame {
  struct frame *next;
  void *return_address;
};

// Gives whether the frames up to the first one are all on the stack of the thread
static void *check_frames(void *arg) {
  char *top = pthread_get_stackaddr_np(pthread_self());
  char *below = (char *) &top;
  for (struct frame *frame = __builtin_frame_address(0); frame != NULL; frame = frame->next) {
    if ((char *) frame < below || (char *) frame >= top) {
      return NULL;
    }
    below = (char *) frame;
  }
  return arg;
}

API int frames(void) {
  for (int i = 1; i <= 3; i++) {
    CHECK(run(NULL, check_frames, i) == i);
  }
  return 0;
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static int waiting, ended;

// Goes on when all of them run
static void *meet(void *arg) {
  pthread_mutex_lock(&mutex);
  waiting++;
  pthread_cond_broadcast(&condition);
  while (waiting < COUNT) {
    pthread_cond_wait(&condition, &mutex);
  }
  ended++;
  pthread_cond_broadcast(&condition);
  pthread_mutex_unlock(&mutex);
  return (void *) ((intptr_t) arg + 1);
}

API int many(void) {
  pthread_t threads[COUNT];
  waiting = ended = 0;
  for (intptr_t i = 0; i < COUNT; i++) {
    CHECK(pthread_create(&threads[i], NULL, meet, (void *) i) == 0);
  }
  for (intptr_t i = 0; i < COUNT; i++) {
    void *result;
    CHECK(pthread_join(threads[i], &result) == 0 && (intptr_t) result == i + 1);
  }
  return 0;
}

static void *add_one(void *arg) {
  return (void *) ((intptr_t) arg + 1);
}

API int one_after_another(void) {
  for (intptr_t i = 0; i < 300; i++) {
    CHECK(run(NULL, add_one, i) == i + 1);
  }
  return 0;
}

API int detached(void) {
  pthread_attr_t attributes;
  pthread_t thread;
  CHECK(pthread_attr_init(&attributes) == 0 && pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED) == 0);
  waiting = ended = 0;
  for (int i = 1; i < COUNT; i++) {
    CHECK(pthread_create(&thread, &attributes, meet, NULL) == 0);
  }
  CHECK(pthread_join(thread, NULL) == EINVAL && pthread_detach(thread) == EINVAL); // it still runs
  CHECK(pthread_create(&thread, &attributes, meet, NULL) == 0);
  pthread_mutex_lock(&mutex);
  while (ended < COUNT) {
    pthread_cond_wait(&condition, &mutex);
  }
  pthread_mutex_unlock(&mutex);
  return 0;
}

static void *get_priority(void *arg) {
  struct sched_param parameter = {0};
  int policy = 0;
  pthread_getschedparam(pthread_self(), &policy, &parameter);
  return (void *) (intptr_t) (policy * 1000 + parameter.sched_priority);
}

API int priority(void) {
  pthread_attr_t attributes;
  struct sched_param parameter = {.sched_priority = 20};
  intptr_t usual = run(NULL, get_priority, 0);
  CHECK(usual == SCHED_OTHER * 1000 + 31);
  CHECK(sched_get_priority_min(SCHED_OTHER) == 15 && sched_get_priority_max(SCHED_OTHER) == 47);
  CHECK(pthread_attr_init(&attributes) == 0 && pthread_attr_setinheritsched(&attributes, PTHREAD_EXPLICIT_SCHED) == 0);
  CHECK(pthread_attr_setschedpolicy(&attributes, SCHED_RR) == 0 && pthread_attr_setschedparam(&attributes, &parameter) == 0);
  CHECK(run(&attributes, get_priority, 0) == SCHED_RR * 1000 + 20);
  return 0;
}

#ifdef MAIN
#define SHOW(function) printf("%s %d\n", #function, function())

int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  SHOW(own_stack);
  SHOW(many);
  SHOW(one_after_another);
  SHOW(detached);
  SHOW(priority);
  return 0;
}
#endif
