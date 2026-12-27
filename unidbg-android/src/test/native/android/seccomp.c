// Filters of system calls. Every function gives a number whose digits tell what happened; SeccompTest expects what Linux gives, for
// which this file is compiled with -DMAIN and run. A filter stays with its thread, so each test runs in one of its own.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC 1
#endif

#ifdef __aarch64__
#define ARCH AUDIT_ARCH_AARCH64
#define RESULT(context) (context)->uc_mcontext.regs[0]
#define PROGRAM_COUNTER(context) (context)->uc_mcontext.pc
#else
#define ARCH AUDIT_ARCH_ARM
#define RESULT(context) (context)->uc_mcontext.arm_r0
#define PROGRAM_COUNTER(context) (context)->uc_mcontext.arm_pc
#endif

// The calls that the filters are about, which nothing else in the process makes
#define FIRST __NR_sched_yield
#define SECOND __NR_getpgid
#define ADDRESS __NR_personality

#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define RETURN(value) BPF_STMT(BPF_RET | BPF_K, value)
#define SKIP_UNLESS(value, count) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, 0, count)
#define SIZE(filter) (sizeof(filter) / sizeof((filter)[0]))

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static int install_program(struct sock_filter *filter, size_t size) {
  struct sock_fprog program = {(unsigned short) size, filter};
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}

#define INSTALL(...) ({ struct sock_filter filter[] = {__VA_ARGS__}; install_program(filter, SIZE(filter)); })

static int run_in_thread(void *(*function)(void *)) {
  pthread_t thread;
  void *result;
  pthread_create(&thread, NULL, function, NULL);
  pthread_join(thread, &result);
  return (int) (intptr_t) result;
}

static void *check_errors(void *arg) {
  int result = prctl(PR_GET_SECCOMP) == 0 && failed(INSTALL(RETURN(SECCOMP_RET_ALLOW)), EACCES); // it may gain privileges
  result = result * 10 + (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && failed(INSTALL(BPF_STMT(BPF_LD | BPF_IMM, 1)), EINVAL) && prctl(PR_GET_SECCOMP) == 0);
  static struct sock_filter large[BPF_MAXINSNS + 1];
  for (size_t i = 0; i < SIZE(large); i++) {
    large[i] = (struct sock_filter) RETURN(SECCOMP_RET_ALLOW);
  }
  result = result * 10 + (failed(install_program(large, 0), EINVAL) && failed(install_program(large, SIZE(large)), EINVAL) && failed(install_program(NULL, 1), EINVAL) && failed(install_program((struct sock_filter *) 16, 1), EFAULT) &&
      failed(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, NULL), EFAULT) && failed(prctl(PR_SET_SECCOMP, 3, NULL), EINVAL));
  struct sock_filter wrong[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 2), BPF_STMT(BPF_LD | BPF_W | BPF_ABS, sizeof(struct seccomp_data)), BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0),
      BPF_STMT(BPF_LD | BPF_W | BPF_IND, 0), BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, 3), BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 0),
      BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 32), BPF_STMT(BPF_LD | BPF_MEM, 1), BPF_STMT(BPF_ST, BPF_MEMWORDS), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 1, 0),
      BPF_JUMP(BPF_JMP | BPF_JA, 1, 0, 0), BPF_STMT(0xffff, 0),
  };
  int refused = 0;
  for (size_t i = 0; i < SIZE(wrong); i++) {
    refused += failed(INSTALL(wrong[i], RETURN(SECCOMP_RET_ALLOW)), EINVAL);
  }
  result = result * 10 + (refused == SIZE(wrong) && prctl(PR_GET_SECCOMP) == 0);
  struct sock_filter allow = RETURN(SECCOMP_RET_ALLOW);
  struct sock_fprog program = {1, &allow};
  result = result * 10 + (failed(syscall(__NR_seccomp, 99, 0, NULL), EINVAL) && failed(syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0x8000, &program), EINVAL) &&
      failed(syscall(__NR_seccomp, SECCOMP_SET_MODE_STRICT, 1, NULL), EINVAL) && syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0);
  result = result * 10 + (prctl(PR_GET_SECCOMP) == 2 && failed(prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT), EINVAL));
  return (void *) (intptr_t) result;
}

int errors() {
#ifndef MAIN
  setuid(1000);
#endif
  return run_in_thread(check_errors);
}

static void *check_errno(void *arg) {
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  INSTALL(LOAD(arch), SKIP_UNLESS(ARCH, 5), LOAD(nr), SKIP_UNLESS(FIRST, 1), RETURN(SECCOMP_RET_ERRNO | 42), SKIP_UNLESS(SECOND, 1), RETURN(SECCOMP_RET_ERRNO), RETURN(SECCOMP_RET_ALLOW));
  int result = failed(syscall(FIRST), 42) && syscall(SECOND, 0) == 0 && syscall(__NR_getpid) == getpid();
  // All filters run, and the strictest action wins. Of equal ones it is that of the last filter.
  INSTALL(LOAD(nr), SKIP_UNLESS(FIRST, 1), RETURN(SECCOMP_RET_ERRNO | 43), SKIP_UNLESS(SECOND, 1), RETURN(SECCOMP_RET_TRACE), RETURN(SECCOMP_RET_ALLOW));
  result = result * 10 + (failed(syscall(FIRST), 43) && syscall(SECOND, 0) == 0);
  INSTALL(LOAD(nr), SKIP_UNLESS(ADDRESS, 1), RETURN(SECCOMP_RET_TRACE | 1), RETURN(SECCOMP_RET_ALLOW));
  result = result * 10 + failed(syscall(ADDRESS, 0xffffffff), ENOSYS); // nobody traces it
  INSTALL(LOAD(nr), SKIP_UNLESS(FIRST, 1), RETURN(SECCOMP_RET_ERRNO | 0xffff), RETURN(SECCOMP_RET_ALLOW));
  result = result * 10 + failed(syscall(FIRST), 4095);
  return (void *) (intptr_t) result;
}

int errno_of_filter() {
  return run_in_thread(check_errno);
}

#define ALU(operation, value) BPF_STMT(BPF_ALU | (operation) | BPF_K, value)
#define ALU_X(operation) BPF_STMT(BPF_ALU | (operation) | BPF_X, 0)
#define TO_X BPF_STMT(BPF_MISC | BPF_TAX, 0)
#define TO_A BPF_STMT(BPF_MISC | BPF_TXA, 0)

// What a program computes from the arguments is the errno that the call fails with.
struct program {
  int expected;
  int size;
  struct sock_filter code[10];
};

static struct sock_filter *current;
static int current_size;

static void *check_program(void *arg) {
  struct sock_filter filter[20] = {LOAD(nr), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FIRST, 1, 0), RETURN(SECCOMP_RET_ALLOW)};
  memcpy(filter + 3, current, sizeof(struct sock_filter) * current_size);
  filter[3 + current_size] = (struct sock_filter) ALU(BPF_OR, SECCOMP_RET_ERRNO);
  filter[4 + current_size] = (struct sock_filter) BPF_STMT(BPF_RET | BPF_A, 0);
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  if (install_program(filter, 5 + current_size) != 0) {
    return (void *) -1L;
  }
  long result = syscall(FIRST, 0x12345678, 7, 0xfedc, 3, 0x80000000, 0);
  return (void *) (intptr_t) (result == -1 ? errno : 0);
}

#define CODE(expected, ...) {expected, SIZE(((struct sock_filter[]) {__VA_ARGS__})), {__VA_ARGS__}}

int arithmetic() {
  struct program programs[] = {
      CODE(0x678, LOAD(args[0]), ALU(BPF_AND, 0xfff)),
      CODE(0x123, LOAD(args[0]), ALU(BPF_RSH, 20)),
      CODE(8, LOAD(args[1]), ALU(BPF_ADD, 1)),
      CODE(4, LOAD(args[3]), TO_X, LOAD(args[1]), ALU_X(BPF_SUB)),
      CODE(21, LOAD(args[3]), TO_X, LOAD(args[1]), ALU_X(BPF_MUL)),
      CODE(2, LOAD(args[3]), TO_X, LOAD(args[1]), ALU_X(BPF_DIV)),
      CODE(0x7ff, BPF_STMT(BPF_LD | BPF_IMM, 0xffffffff), ALU(BPF_DIV, 0x200000)), // without a sign
      CODE(56, LOAD(args[3]), TO_X, LOAD(args[1]), ALU_X(BPF_LSH)),
      CODE(4, LOAD(args[3]), TO_X, LOAD(args[1]), ALU_X(BPF_XOR)),
      CODE(9, BPF_STMT(BPF_LDX | BPF_IMM, 33), LOAD(args[1]), ALU_X(BPF_LSH), ALU(BPF_SUB, 5)), // by 1
      CODE(3, LOAD(args[1]), ALU(BPF_NEG, 0), ALU(BPF_ADD, 10)),
      CODE(10, LOAD(args[1]), BPF_STMT(BPF_ST, 15), LOAD(args[3]), TO_X, BPF_STMT(BPF_LD | BPF_MEM, 15), ALU_X(BPF_ADD)),
      CODE(14, LOAD(args[1]), TO_X, BPF_STMT(BPF_STX, 0), BPF_STMT(BPF_LDX | BPF_MEM, 0), TO_A, ALU_X(BPF_ADD)),
      CODE(64, BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0)),
      CODE(64, BPF_STMT(BPF_LDX | BPF_W | BPF_LEN, 0), TO_A),
      CODE(1, LOAD(args[4]), BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 0x7fffffff, 1, 0), BPF_STMT(BPF_LD | BPF_IMM, 2), ALU(BPF_AND, 3), ALU(BPF_OR, 1)), // unsigned
      CODE(5, LOAD(args[1]), BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 7, 1, 0), RETURN(0), BPF_STMT(BPF_LD | BPF_IMM, 5)),
      CODE(6, LOAD(args[2]), BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x20, 0, 1), RETURN(0), BPF_STMT(BPF_LD | BPF_IMM, 6)),
      CODE(7, LOAD(args[1]), TO_X, BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_X, 0, 0, 2), BPF_JUMP(BPF_JMP | BPF_JA, 1, 0, 0), RETURN(0)),
  };
  int right = 0;
  for (size_t i = 0; i < SIZE(programs); i++) {
    current = programs[i].code;
    current_size = programs[i].size;
    int result = run_in_thread(check_program);
    if (result == programs[i].expected) {
      right++;
    } else {
      printf("program %d gives %d\n", (int) i, result);
    }
  }
  return right;
}

static volatile int traps; // syscall() is declared not to change what is here
static volatile siginfo_t trapped;
static volatile int behind; // whether the program counter is behind the call

static void on_trap(int number, siginfo_t *info, void *data) {
  ucontext_t *context = data;
  traps++;
  trapped = *info;
  uintptr_t address = (uintptr_t) info->si_call_addr;
#ifdef __aarch64__
  int is_call = *(uint32_t *) (address - 4) == 0xd4000001; // svc #0
#else
  int is_call = context->uc_mcontext.arm_cpsr & 0x20 ? *(uint16_t *) (address - 2) == 0xdf00 : *(uint32_t *) (address - 4) == 0xef000000;
#endif
  behind = PROGRAM_COUNTER(context) == address && is_call;
  if (info->si_syscall == FIRST) {
    RESULT(context) = 1000 + RESULT(context); // that of the call, which is still its first argument
  } else {
    RESULT(context) = syscall(info->si_syscall, info->si_errno); // which the filter lets through
  }
}

static void *check_trap(void *arg) {
  struct sigaction action = {.sa_sigaction = on_trap, .sa_flags = SA_SIGINFO}, old;
  sigaction(SIGSYS, &action, &old);
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  INSTALL(LOAD(nr), SKIP_UNLESS(FIRST, 1), RETURN(SECCOMP_RET_TRAP | 77), SKIP_UNLESS(SECOND, 3), LOAD(args[0]), SKIP_UNLESS(99, 1), RETURN(SECCOMP_RET_TRAP), RETURN(SECCOMP_RET_ALLOW));
  int result = syscall(FIRST, 234) == 1234 && traps == 1;
  result = result * 10 + (trapped.si_signo == SIGSYS && trapped.si_code == 1 && trapped.si_errno == 77);
  result = result * 10 + (trapped.si_syscall == FIRST && trapped.si_arch == ARCH && behind);
  result = result * 10 + (syscall(SECOND, 99) == getpgid(0) && traps == 2 && trapped.si_errno == 0);
  for (int i = 0; i < 50; i++) {
    traps -= syscall(FIRST, i) == 1000 + i;
  }
  result = result * 10 + (traps == 2);
  sigaction(SIGSYS, &old, NULL);
  return (void *) (intptr_t) result;
}

int trap() {
  traps = 0;
  return run_in_thread(check_trap);
}

static int step;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;

static void set_step(int value) {
  pthread_mutex_lock(&mutex);
  step = value;
  pthread_cond_broadcast(&condition);
  pthread_mutex_unlock(&mutex);
}

static void wait_for_step(int value) {
  pthread_mutex_lock(&mutex);
  while (step < value) {
    pthread_cond_wait(&condition, &mutex);
  }
  pthread_mutex_unlock(&mutex);
}

static void *call_first(void *arg) {
  return (void *) (intptr_t) failed(syscall(FIRST), 42);
}

static void *call_twice(void *arg) {
  int result = syscall(FIRST) == 0;
  set_step(1);
  wait_for_step(2);
  result = result * 10 + (syscall(FIRST) == 0); // which another thread does not change
  set_step(3);
  wait_for_step(4);
  result = result * 10 + (failed(syscall(FIRST), 44) && prctl(PR_GET_SECCOMP) == 2 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1); // unless that asks for it
  return (void *) (intptr_t) result;
}

static void *check_threads(void *arg) {
  pthread_t older;
  void *result;
  pthread_create(&older, NULL, call_twice, NULL);
  wait_for_step(1);
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  INSTALL(LOAD(nr), SKIP_UNLESS(FIRST, 1), RETURN(SECCOMP_RET_ERRNO | 42), RETURN(SECCOMP_RET_ALLOW));
  set_step(2);
  wait_for_step(3);
  int inherited = run_in_thread(call_first);
  struct sock_filter filter[] = {LOAD(nr), SKIP_UNLESS(FIRST, 1), RETURN(SECCOMP_RET_ERRNO | 44), RETURN(SECCOMP_RET_ALLOW)};
  struct sock_fprog program = {SIZE(filter), filter};
  int synchronized = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program) == 0;
  set_step(4);
  pthread_join(older, &result);
  return (void *) (intptr_t) ((int) (intptr_t) result * 100 + inherited * 10 + synchronized);
}

int threads() {
  step = 0;
  return run_in_thread(check_threads);
}

static int pipes[2];

static void *write_strictly(void *arg) {
  int result = prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  char text = (char) ('0' + (result == 0));
  write(pipes[1], &text, 1);
  syscall(__NR_exit, 0);
  return NULL;
}

int strict() {
  char text = 0;
  pthread_t thread;
  pipe(pipes);
  pthread_create(&thread, NULL, write_strictly, NULL); // which ends without the library, that makes other calls
  read(pipes[0], &text, 1);
  close(pipes[0]);
  close(pipes[1]);
  return text - '0';
}

int actions() { // since Linux 4.14
  unsigned int known[] = {SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_TRAP, SECCOMP_RET_ERRNO, SECCOMP_RET_TRACE, SECCOMP_RET_LOG, SECCOMP_RET_ALLOW}, unknown = 0x12340000;
  int result = 0;
  for (size_t i = 0; i < SIZE(known); i++) {
    result += syscall(__NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &known[i]) == 0;
  }
  return result * 10 + failed(syscall(__NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &unknown), EOPNOTSUPP);
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(errors);
  RUN(errno_of_filter);
  RUN(arithmetic);
  RUN(trap);
  RUN(strict);
  RUN(actions);
  RUN(threads); // which gives the main thread a filter as well
}
#endif
