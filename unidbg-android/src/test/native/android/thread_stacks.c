// The stacks of threads. Every function gives a number whose digits tell what happened; ThreadStacksTest expects what Linux gives, for
// which this file is compiled with -DMAIN and run.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#define COUNT 60
#define LARGE (8 << 20)

static int is_inside(void *address, void *start, size_t size) {
  return (char *) address >= (char *) start && (char *) address < (char *) start + size;
}

static __attribute__((noinline)) int use_stack(int kilobytes) {
  volatile char data[1024];
  memset((char *) data, kilobytes, sizeof(data));
  int below = kilobytes == 0 ? 0 : use_stack(kilobytes - 1);
  return below + (data[kilobytes % 1024] == (char) kilobytes);
}

static void *check_own_stack(void *arg) {
  pthread_attr_t attributes;
  void *start;
  size_t size;
  pthread_getattr_np(pthread_self(), &attributes);
  pthread_attr_getstack(&attributes, &start, &size);
  pthread_attr_destroy(&attributes);
  int kilobytes = (int) (intptr_t) arg;
  int result = is_inside(&result, start, size) && size >= (size_t) kilobytes << 10;
  return (void *) (intptr_t) (result * 10 + (use_stack(kilobytes) == kilobytes + 1));
}

static int run(pthread_attr_t *attributes, void *(*function)(void *), int argument) {
  pthread_t thread;
  void *result = NULL;
  if (pthread_create(&thread, attributes, function, (void *) (intptr_t) argument) != 0) {
    return -1;
  }
  pthread_join(thread, &result);
  return (int) (intptr_t) result;
}

int own_stack() {
  pthread_attr_t attributes;
  int result = run(NULL, check_own_stack, 600);
  pthread_attr_init(&attributes);
  pthread_attr_setstacksize(&attributes, LARGE);
  result = result * 100 + run(&attributes, check_own_stack, 7000);
  void *memory = mmap(NULL, LARGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  pthread_attr_setstack(&attributes, memory, LARGE);
  result = result * 100 + run(&attributes, check_own_stack, 7000);
  int used = 0;
  for (int i = 0; i < LARGE; i += 4096) {
    used += *((char *) memory + i) != 0;
  }
  munmap(memory, LARGE);
  pthread_attr_destroy(&attributes);
  return result * 10 + (used > 1000);
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static int waiting, ended;

// Goes on when all of them run
static void *meet(void *arg) {
  int number = (int) (intptr_t) arg, before = number;
  pthread_mutex_lock(&mutex);
  waiting++;
  pthread_cond_broadcast(&condition);
  while (waiting < COUNT) {
    pthread_cond_wait(&condition, &mutex);
  }
  ended++;
  pthread_cond_broadcast(&condition);
  pthread_mutex_unlock(&mutex);
  return (void *) (intptr_t) (before == number ? number + 1 : 0);
}

int many() {
  pthread_t threads[COUNT];
  waiting = ended = 0;
  for (int i = 0; i < COUNT; i++) {
    pthread_create(&threads[i], NULL, meet, (void *) (intptr_t) i);
  }
  int right = 0;
  for (int i = 0; i < COUNT; i++) {
    void *result;
    pthread_join(threads[i], &result);
    right += (intptr_t) result == i + 1;
  }
  return right;
}

int detached() {
  pthread_attr_t attributes;
  pthread_t thread;
  pthread_attr_init(&attributes);
  pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
  int created = 0;
  waiting = ended = 0;
  for (int i = 0; i < COUNT; i++) {
    created += pthread_create(&thread, &attributes, meet, NULL) == 0;
  }
  pthread_mutex_lock(&mutex);
  while (ended < COUNT) {
    pthread_cond_wait(&condition, &mutex);
  }
  pthread_mutex_unlock(&mutex);
  pthread_attr_destroy(&attributes);
  return created;
}

static void *add_one(void *arg) {
  return (void *) ((intptr_t) arg + 1);
}

int one_after_another() {
  int number = 0;
  for (int i = 0; i < 300; i++) {
    number = run(NULL, add_one, number);
  }
  return number;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(own_stack);
  RUN(many);
  RUN(detached);
  RUN(one_after_another);
}
#endif
