// The stacks of threads. Every function gives a number whose digits tell what happened; ThreadStacksTest expects what Linux gives, for
// which this file is compiled with -DMAIN and run.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>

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

// Without CLONE_SETTLS it has the thread local variables of its creator, and without CLONE_CHILD_CLEARTID nothing tells its end
static int run_clone(void *arg) {
  int *numbers = arg;
  numbers[1] = syscall(__NR_gettid);
  __sync_synchronize();
  numbers[0] = 1;
  return 0;
}

int cloned() {
  static volatile int numbers[2], parent_tid, child_tid = -1;
  size_t size = 256 << 10;
  char *stack = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
  int tid = clone(run_clone, stack + size, flags, (void *) numbers);
  while (numbers[0] == 0) {
    usleep(1000);
  }
  int result = tid > 0 && numbers[1] == tid && tid != getpid();
  numbers[0] = 0;
  usleep(20000); // until it has left its stack
  tid = clone(run_clone, stack + size, flags | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID, (void *) numbers, &parent_tid, NULL, &child_tid);
  while (numbers[0] == 0 || child_tid != 0) {
    usleep(1000);
  }
  usleep(20000);
  return result * 10 + (tid > 0 && numbers[1] == tid && parent_tid == tid && munmap(stack, size) == 0);
}

// The same without the C library: the thread goes on behind the call
int raw_clone(int flags, void *stack, volatile int *parent_tid, void *tls, volatile int *child_tid, void (*function)(int *), volatile int *numbers);
#ifdef __aarch64__
__asm__(".text\n.balign 4\n.globl raw_clone\nraw_clone: mov x8, #220\nsvc #0\ncbnz x0, 1f\nmov x0, x6\nblr x5\nmov x8, #93\nsvc #0\n1: ret\n");
#else
__asm__(".syntax unified\n.text\n.balign 4\n.arm\n.globl raw_clone\n.type raw_clone, %function\nraw_clone: push {r4-r7}\nldr r4, [sp, #16]\nldr r5, [sp, #20]\nldr r6, [sp, #24]\n"
    "mov r7, #120\nsvc #0\ncmp r0, #0\npopne {r4-r7}\nbxne lr\nmov r0, r6\nblx r5\nmov r7, #1\nsvc #0\n");
#endif

static void look_around(int *numbers) { // it has nothing that the C library needs
  uintptr_t tls;
#ifdef __aarch64__
  __asm__("mrs %0, tpidr_el0" : "=r"(tls));
#else
  __asm__("mrc p15, 0, %0, c13, c0, 3" : "=r"(tls));
#endif
  numbers[1] = (int) tls;
  numbers[2] = (int) (uintptr_t) &tls;
  numbers[0] = 1;
}

int raw_cloned() {
  static volatile int numbers[3], child_tid = -1;
  size_t size = 256 << 10;
  char *stack = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int tid = raw_clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_CHILD_CLEARTID, stack + size, NULL, stack, &child_tid, look_around, numbers);
  while (child_tid != 0) {
    usleep(1000);
  }
  unsigned int used = (unsigned int) (uintptr_t) (stack + size) - (unsigned int) numbers[2];
  int result = tid > 0 && numbers[0] == 1 && numbers[1] == (int) (uintptr_t) stack && used > 0 && used < 4096;
  return result * 10 + (munmap(stack, size) == 0 && syscall(__NR_gettid) == getpid());
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(own_stack);
  RUN(many);
  RUN(detached);
  RUN(one_after_another);
  RUN(cloned);
  RUN(raw_cloned);
}
#endif
