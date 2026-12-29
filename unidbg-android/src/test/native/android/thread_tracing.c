// What a child does with ptrace to a thread of its parent. Every function gives a number whose digits tell what worked, the same as on
// Linux: gcc -DMAIN -O1 thread_tracing.c -lpthread. The registers are those of 64-bit code.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif
#define ALL_CHILDREN 0x40000000 // __WALL
#define GENERAL_REGISTERS ((void *) 1) // NT_PRSTATUS
#define GETREGS 12 // which 64-bit ARM does not have
#define SVC 0xd4000001

struct registers {
  uint64_t x[31], sp, pc, pstate;
};

struct shared {
  volatile int tid, reads, redirected;
  volatile int step; // of the tracer
  volatile int result;
};

static struct shared *shared;
static int input[2];

static long trace(int request, int tid, void *address, void *data) {
  return syscall(__NR_ptrace, request, tid, address, data);
}

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static int wait_for(volatile int *variable, int value) {
  for (int i = 0; i < 2000 && *variable != value; i++) {
    usleep(1000);
  }
  return *variable == value;
}

// The one system call of the thread, whose instruction and arguments a tracer sees
long read_byte(int fd, char *byte, long size);
__asm__(".text\n.global read_byte\n.hidden read_byte\n.type read_byte, %function\nread_byte:\n\tmov x8, #63\n\tsvc #0\n\tret\n");

__attribute__((noinline)) static long redirected() {
  shared->redirected = 1;
  return 0;
}

static void *read_bytes(void *arg) {
  char byte;
  shared->tid = syscall(__NR_gettid);
  while (read_byte(input[0], &byte, 1) == 1 && byte != 'q') {
    shared->reads++;
  }
  return arg;
}

static int tracer_in_status(int tid) {
  char path[64], line[256];
  int tracer = -1;
  sprintf(path, "/proc/self/task/%d/status", tid);
  FILE *file = fopen(path, "r");
  while (fgets(line, sizeof(line), file) != NULL) {
    sscanf(line, "TracerPid: %d", &tracer);
  }
  fclose(file);
  return tracer;
}

static pthread_t start_reader() {
  pthread_t thread;
  shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  pipe(input);
  pthread_create(&thread, NULL, read_bytes, NULL);
  while (shared->tid == 0) {
    usleep(1000);
  }
  usleep(20000); // it waits for a byte now
  return thread;
}

static int attach(int tid) {
  int status = 0;
  return trace(PTRACE_ATTACH, tid, NULL, NULL) == 0 && waitpid(tid, &status, ALL_CHILDREN) == tid && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP;
}

static pid_t start_tracer(void (*function)(int tid)) {
  prctl(PR_SET_PTRACER, -1L); // any process, where only a parent may do so
  pid_t child = fork();
  if (child == 0) {
    function(shared->tid);
    _exit(0);
  }
  return child;
}

static void end(pthread_t thread, pid_t tracer) {
  waitpid(tracer, NULL, 0);
  write(input[1], "q", 1);
  pthread_join(thread, NULL);
}

static void stop(int tid) {
  int result = attach(tid);
  shared->step = 1;
  wait_for(&shared->step, 2);
  struct registers registers;
  struct iovec vector = {&registers, sizeof(registers) + 160};
  result = result * 10 + (trace(PTRACE_GETREGSET, tid, GENERAL_REGISTERS, &vector) == 0 && vector.iov_len == 272);
  result = result * 10 + (registers.x[8] == 63 && registers.x[0] == (uint64_t) input[0] && registers.x[2] == 1 && *(uint32_t *) registers.pc == SVC);
  result = result * 10 + (trace(PTRACE_SETREGSET, tid, GENERAL_REGISTERS, &vector) == 0 && trace(PTRACE_DETACH, tid, NULL, NULL) == 0);
  shared->result = result;
  shared->step = 3;
}

// A thread that waits is stopped, stays so when what it waits for comes, and goes on once it is left alone.
int stop_thread() {
  pthread_t thread = start_reader();
  int before = tracer_in_status(shared->tid) == 0;
  pid_t tracer = start_tracer(stop);
  int result = wait_for(&shared->step, 1) && before && tracer_in_status(shared->tid) == tracer;
  write(input[1], "a", 1);
  usleep(50000);
  result = result * 10 + (shared->reads == 0);
  shared->step = 2;
  wait_for(&shared->step, 3);
  result = result * 10 + wait_for(&shared->reads, 1);
  end(thread, tracer);
  return result * 10000 + shared->result;
}

static void redirect(int tid) {
  int result = attach(tid);
  struct registers registers;
  struct iovec vector = {&registers, sizeof(registers)};
  trace(PTRACE_GETREGSET, tid, GENERAL_REGISTERS, &vector);
  registers.pc = (uint64_t) redirected;
  registers.x[0] = 0;
  result = result * 10 + (trace(PTRACE_SETREGSET, tid, GENERAL_REGISTERS, &vector) == 0);
  registers.pc = 0;
  result = result * 10 + (trace(PTRACE_GETREGSET, tid, GENERAL_REGISTERS, &vector) == 0 && registers.pc == (uint64_t) redirected);
  shared->result = result * 10 + (trace(PTRACE_DETACH, tid, NULL, NULL) == 0);
}

// The thread leaves its system call for another function, which returns to where that was called.
int redirect_thread() {
  pthread_t thread = start_reader();
  pid_t tracer = start_tracer(redirect);
  waitpid(tracer, NULL, 0);
  int result = wait_for(&shared->redirected, 1);
  pthread_join(thread, NULL); // as the function has returned 0
  return result * 10000 + shared->result;
}

static void fail(int tid) {
  struct registers registers;
  struct iovec vector = {&registers, sizeof(registers)};
  int result = failed(trace(PTRACE_GETREGSET, tid, GENERAL_REGISTERS, &vector), ESRCH) && failed(trace(PTRACE_DETACH, tid, NULL, NULL), ESRCH);
  result = result * 10 + (failed(trace(PTRACE_ATTACH, 0x7ffffff0, NULL, NULL), ESRCH) && failed(trace(PTRACE_ATTACH, syscall(__NR_gettid), NULL, NULL), EPERM));
  attach(tid);
  result = result * 10 + (failed(trace(PTRACE_ATTACH, tid, NULL, NULL), EPERM) && failed(trace(GETREGS, tid, NULL, &registers), EIO));
  shared->result = result; // and ends without a detach
}

// The end of the tracer has the thread go on.
int fail_to_trace() {
  pthread_t thread = start_reader();
  pid_t tracer = start_tracer(fail);
  waitpid(tracer, NULL, 0);
  write(input[1], "a", 1);
  int result = wait_for(&shared->reads, 1) && tracer_in_status(shared->tid) == 0;
  end(thread, tracer);
  return result * 1000 + shared->result;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  RUN(stop_thread); RUN(redirect_thread); RUN(fail_to_trace);
  return 0;
}
#endif
