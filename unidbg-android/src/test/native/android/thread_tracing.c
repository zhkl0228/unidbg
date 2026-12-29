// What a child does with ptrace to a thread of its parent. Every function gives a number whose digits tell what worked, the same as on
// Linux: gcc -DMAIN -O1 thread_tracing.c -lpthread. The registers are those of 64-bit code.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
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
#include <ucontext.h>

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

#define HARDWARE_BREAKPOINTS 0x402 // NT_ARM_HW_BREAK
#define WATCHPOINTS 0x403 // NT_ARM_HW_WATCH
#define ENABLED 5 // for EL0
#define LOADS 8
#define STORES 0x10

struct debug_registers {
  uint32_t info, pad;
  struct {
    uint64_t address;
    uint32_t control, pad;
  } registers[16];
};

struct transfer {
  int tid, request;
  long type;
  struct debug_registers state;
  struct iovec vector;
  int error;
};

static int transfer_registers(void *arg) {
  struct transfer *transfer = arg;
  if (!attach(transfer->tid)) {
    transfer->error = -1;
    return 0;
  }
  transfer->error = trace(transfer->request, transfer->tid, (void *) transfer->type, &transfer->vector) == 0 ? 0 : errno;
  trace(PTRACE_DETACH, transfer->tid, NULL, NULL);
  return 0;
}

// As a thread cannot trace itself, a process that shares its memory does so, which is what Frida has.
static int transfer(struct transfer *transfer, int request, long type, size_t size) {
  static char stack[65536] __attribute__((aligned(16)));
  transfer->tid = syscall(__NR_gettid);
  transfer->request = request;
  transfer->type = type;
  transfer->vector = (struct iovec) {&transfer->state, size};
  waitpid(clone(transfer_registers, stack + sizeof(stack), CLONE_VM | CLONE_FS | CLONE_FILES, transfer), NULL, ALL_CHILDREN);
  return transfer->error;
}

static int set_register(long type, int index, uint64_t address, uint32_t control) {
  struct transfer request;
  int error = transfer(&request, PTRACE_GETREGSET, type, sizeof(request.state));
  request.state.registers[index].address = address;
  request.state.registers[index].control = control;
  return error != 0 ? error : transfer(&request, PTRACE_SETREGSET, type, 8 + (request.state.info & 0xff) * 16);
}

static struct {
  volatile int hits, wrong;
  int last; // hit, which clears the register
  long type;
  uint64_t address; // 0 for the pc
  uint64_t x0; // when it is an instruction that changes it
  volatile uint64_t *data; // that is not to change
} expected;

static void on_trap(int number, siginfo_t *info, void *context) {
  mcontext_t *registers = &((ucontext_t *) context)->uc_mcontext;
  uint64_t address = expected.address == 0 ? registers->pc : expected.address;
  if (number != SIGTRAP || info->si_code != 4 || info->si_errno != 0 || (uint64_t) info->si_addr != address || registers->fault_address != 0) {
    expected.wrong |= 1;
  }
  if (expected.x0 != 0 && registers->regs[0] != expected.x0) {
    expected.wrong |= 2;
  }
  if (expected.data != NULL && *expected.data != 0x11) {
    expected.wrong |= 4;
  }
  if (++expected.hits == expected.last && set_register(expected.type, 0, 0, 0) != 0) {
    expected.wrong |= 8;
  }
}

static void expect(long type, uint64_t address, uint64_t x0, volatile uint64_t *data) {
  struct sigaction action = {0};
  action.sa_sigaction = on_trap;
  action.sa_flags = SA_SIGINFO;
  sigaction(SIGTRAP, &action, NULL);
  expected.hits = expected.wrong = 0;
  expected.last = 2;
  expected.type = type;
  expected.address = address;
  expected.x0 = x0;
  expected.data = data;
}

static int was_hit(int hits) {
  return expected.hits == hits && expected.wrong == 0;
}

__attribute__((noinline)) static int next(int value) {
  __asm__ volatile("nop");
  return value + 1;
}

static void *call_next(void *arg) {
  return (void *) (long) next((int) (long) arg);
}

// It stops the thread before the instruction, as often as it is there, but no other thread.
int hardware_breakpoint() {
  prctl(PR_SET_PTRACER, -1L);
  struct transfer state;
  memset(&state.state, 0x88, sizeof(state.state));
  int result = transfer(&state, PTRACE_GETREGSET, HARDWARE_BREAKPOINTS, sizeof(state.state)) == 0 && state.vector.iov_len == 264 &&
      (state.state.info & 0xff) >= 2 && state.state.registers[0].control == 0 && state.state.registers[15].address == 0;
  expect(HARDWARE_BREAKPOINTS, 0, 0, NULL);
  result = result * 10 + (set_register(HARDWARE_BREAKPOINTS, 0, (uint64_t) next, 0xf << 5 | ENABLED) == 0);
  result = result * 10 + (transfer(&state, PTRACE_GETREGSET, HARDWARE_BREAKPOINTS, sizeof(state.state)) == 0 && state.state.registers[0].address == (uint64_t) next &&
      state.state.registers[0].control == 0x1e5 && state.state.registers[1].control == 0x1e4);
  pthread_t thread;
  void *value;
  pthread_create(&thread, NULL, call_next, (void *) 5L);
  pthread_join(thread, &value);
  result = result * 10 + ((long) value == 6 && was_hit(0));
  result = result * 10 + (next(1) == 2 && was_hit(2));
  result = result * 10 + (next(2) == 3 && was_hit(2));
  result = result * 10 + (set_register(HARDWARE_BREAKPOINTS, 0, 0xffff800000000000, 0xf << 5 | ENABLED) == EINVAL);
  set_register(HARDWARE_BREAKPOINTS, 0, 0, 0);
  return result;
}

static int watch(volatile uint64_t *data, uint32_t control, uint64_t address, uint64_t x0) {
  expect(WATCHPOINTS, address, x0, control & LOADS ? NULL : data); // whose handler would stop there again
  return set_register(WATCHPOINTS, 0, (uint64_t) data, control | ENABLED);
}

// It stops the thread before the access, of which nothing is done yet.
int watchpoint() {
  static volatile uint64_t data[8] __attribute__((aligned(64)));
  prctl(PR_SET_PTRACER, -1L);
  struct transfer state;
  int result = transfer(&state, PTRACE_GETREGSET, WATCHPOINTS, sizeof(state.state)) == 0 && (state.state.info & 0xff) >= 2;

  data[1] = 0x11;
  result = result * 10 + (watch(&data[1], 0xff << 5 | STORES, (uint64_t) &data[1], (uint64_t) &data[1]) == 0);
  register volatile uint64_t *x0 __asm__("x0") = &data[1];
  __asm__ volatile("str %1, [%0], #8" : "+r"(x0) : "r"(0x22L) : "memory");
  volatile uint64_t *end = x0;
  result = result * 10 + (end == &data[2] && data[1] == 0x22 && was_hit(2));

  data[1] = 0x11;
  watch(&data[1], 0x10 << 5 | STORES, (uint64_t) &data[1], 0); // one byte, in the middle of what is stored
  __asm__ volatile("str %1, [%0, #8]\n\tstr %1, [%0, #16]\n\tstrb wzr, [%0, #7]" : : "r"(data), "r"(0x33L) : "memory");
  result = result * 10 + (data[1] == 0x33 && was_hit(2));

  watch(&data[1], 0xff << 5 | LOADS, (uint64_t) &data[1], (uint64_t) &data[1]);
  x0 = &data[1];
  __asm__ volatile("str %1, [%0]\n\tldr %0, [%0]" : "+r"(x0) : "r"(0x22L) : "memory");
  uint64_t loaded = (uint64_t) x0;
  result = result * 10 + (loaded == 0x22 && was_hit(2));

  data[1] = 0x11;
  watch(&data[1], 0xff << 5 | STORES | LOADS, (uint64_t) &data[1], 0);
  expected.last = 4;
  __asm__ volatile("ldr x1, [%0, #8]\n\tstr xzr, [%0, #8]" : : "r"(data) : "x1", "memory"); // the load again and again
  result = result * 10 + (data[1] == 0 && was_hit(4));
  return result;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  RUN(stop_thread); RUN(redirect_thread); RUN(fail_to_trace); RUN(hardware_breakpoint); RUN(watchpoint);
  return 0;
}
#endif
