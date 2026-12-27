// Runs instructions that fault, for DarwinFaultsTest: each function returns 0, or the line of what is not as on macOS.
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

// Each instruction that faults is the first of its function, and the one behind it returns.
__asm__(".text\n.p2align 2\n"
    ".globl _fault_read\n_fault_read: ldr x0, [x0]\nret\n"
    ".globl _fault_write\n_fault_write: str x1, [x0]\nret\n"
    ".globl _fault_load\n_fault_load: ldxr x0, [x0]\nret\n"
    ".globl _fault_break\n_fault_break: brk #5\nret\n"
    ".globl _fault_undefined\n_fault_undefined: .long 0\nret\n");
long fault_read(uintptr_t address);
long fault_write(uintptr_t address, long value);
long fault_load(uintptr_t address);
long fault_break(uintptr_t address);
long fault_undefined(uintptr_t address);

typedef long (*function)(uintptr_t address);

#define REG(context, n) ((context)->uc_mcontext->__ss.__x[n])
#define PC(context) ((context)->uc_mcontext->__ss.__pc)
#define LR(context) ((context)->uc_mcontext->__ss.__lr)

static volatile int count, last_signo, last_code;
static volatile uintptr_t last_address, last_pc, last_fault_address, last_sp;
static volatile uint32_t last_syndrome;

// The code goes on behind the instruction, or where the call of what is no code came from.
static void skip(ucontext_t *context, int fetch) {
  PC(context) = fetch ? LR(context) : PC(context) + 4;
  REG(context, 0) = 77;
}

static void info_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  int here;
  count++;
  last_signo = signo;
  last_code = info->si_code;
  last_address = (uintptr_t) info->si_addr;
  last_pc = PC(context);
  last_fault_address = context->uc_mcontext->__es.__far;
  last_syndrome = context->uc_mcontext->__es.__esr;
  last_sp = (uintptr_t) &here;
  skip(context, last_pc == last_address && (signo == SIGSEGV || signo == SIGBUS));
}

static void handle(int signo, void (*handler)(int, siginfo_t *, void *), int flags) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = handler;
  action.sa_flags = SA_SIGINFO | flags;
  sigaction(signo, &action, NULL);
  count = 0;
}

static long page_size(void) {
  return sysconf(_SC_PAGESIZE);
}

static char *map(int protection) {
  return mmap(NULL, page_size(), protection, MAP_PRIVATE | MAP_ANON, -1, 0);
}

static int reported(int signo, int code, uintptr_t address, uintptr_t pc) {
  return count == 1 && last_signo == signo && last_code == code && last_address == address && last_pc == pc;
}

// The syndrome without the kind of the fault, which has the level of the page table.
static int access_faults(int signo, int si_code, function code, uintptr_t address, uint32_t syndrome) {
  handle(signo, info_handler, 0);
  CHECK(code(address) == 77);
  CHECK(reported(signo, si_code, address, code == (function) address ? address : (uintptr_t) code));
  CHECK(last_fault_address == address);
  CHECK((last_syndrome & ~0x3fU) == syndrome);
  return 0;
}

#define READ 0x92000000U
#define WRITE 0x92000040U
#define FETCH 0x82000000U

int unmapped(void) {
  char *gone = map(PROT_READ);
  munmap(gone, page_size());
  uintptr_t address = (uintptr_t) gone + 16;
  CHECK(access_faults(SIGSEGV, SEGV_ACCERR, fault_read, address, READ) == 0);
  CHECK(access_faults(SIGSEGV, SEGV_ACCERR, fault_read, 8, READ) == 0);
  CHECK(access_faults(SIGSEGV, SEGV_ACCERR, (function) fault_write, address, WRITE) == 0);
  CHECK(access_faults(SIGSEGV, SEGV_ACCERR, (function) fault_write, 0, WRITE) == 0);
  CHECK(access_faults(SIGSEGV, SEGV_ACCERR, (function) address, address, FETCH) == 0);
  return 0;
}

int denied(void) {
  char *none = map(PROT_NONE), *read_only = map(PROT_READ), *data = map(PROT_READ | PROT_WRITE);
  CHECK(access_faults(SIGBUS, BUS_ADRALN, fault_read, (uintptr_t) none + 16, READ) == 0);
  CHECK(access_faults(SIGBUS, BUS_ADRALN, (function) fault_write, (uintptr_t) read_only + 16, WRITE) == 0);
  CHECK(access_faults(SIGBUS, BUS_ADRALN, (function) (data + 16), (uintptr_t) data + 16, FETCH) == 0);
  munmap(none, page_size());
  munmap(read_only, page_size());
  munmap(data, page_size());
  return 0;
}

// An exclusive access of the bytes at both sides of a 16-byte boundary, which each CPU wants to be aligned.
int unaligned(void) {
  char *page = map(PROT_READ | PROT_WRITE);
  CHECK(access_faults(SIGBUS, BUS_ADRALN, fault_load, (uintptr_t) page + 14, READ) == 0);
  munmap(page, page_size());
  return 0;
}

int instructions(void) {
  handle(SIGTRAP, info_handler, 0);
  CHECK(fault_break(0) == 77);
  CHECK(reported(SIGTRAP, 0, (uintptr_t) fault_break, (uintptr_t) fault_break));
  CHECK(last_syndrome == 0xf2000005);
  handle(SIGILL, info_handler, 0);
  CHECK(fault_undefined(0) == 77);
  CHECK(reported(SIGILL, ILL_ILLTRP, (uintptr_t) fault_undefined, (uintptr_t) fault_undefined));
  CHECK(last_syndrome == 0x02000000);
  return 0;
}

static char *lazy_page;

static void unlock_handler(int signo, siginfo_t *info, void *ptr) {
  count++;
  mprotect(lazy_page, page_size(), PROT_READ | PROT_WRITE);
}

// The handler makes the access possible, and the instruction runs again.
int run_again(void) {
  lazy_page = map(PROT_NONE);
  handle(SIGBUS, unlock_handler, 0);
  CHECK(fault_read((uintptr_t) lazy_page) == 0 && count == 1);
  mprotect(lazy_page, page_size(), PROT_READ);
  fault_write((uintptr_t) lazy_page, 1234);
  CHECK(*(long *) lazy_page == 1234 && count == 2);
  munmap(lazy_page, page_size());
  return 0;
}

static sigjmp_buf target;

static void jump_handler(int signo, siginfo_t *info, void *ptr) {
  count++;
  siglongjmp(target, signo);
}

static int is_blocked(int signo) {
  sigset_t set;
  sigprocmask(SIG_BLOCK, NULL, &set);
  return sigismember(&set, signo);
}

int jump_out(void) {
  handle(SIGSEGV, jump_handler, 0);
  volatile int jumps = 0;
  for (int i = 0; i < 100; i++) {
    if (sigsetjmp(target, 1) == 0) {
      fault_read(8);
      return __LINE__;
    }
    jumps += !is_blocked(SIGSEGV);
  }
  CHECK(count == 100 && jumps == 100);
  return 0;
}

static volatile int mask_was_right;

static void mask_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  mask_was_right = is_blocked(signo) && context->uc_sigmask == 0;
  context->uc_sigmask |= sigmask(SIGUSR1);
  skip(context, 0);
}

// The thread blocks afterwards what the context says.
int mask_of_context(void) {
  sigset_t none;
  sigemptyset(&none);
  sigprocmask(SIG_SETMASK, &none, NULL);
  handle(SIGSEGV, mask_handler, 0);
  fault_read(8);
  CHECK(mask_was_right);
  CHECK(is_blocked(SIGUSR1) && !is_blocked(SIGSEGV));
  sigprocmask(SIG_SETMASK, &none, NULL);
  return 0;
}

static double seen;

static void registers_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  count += REG(context, 2) == 1002 && REG(context, 5) == 1005;
  double *d8 = (double *) &context->uc_mcontext->__ns.__v[8], *d9 = (double *) &context->uc_mcontext->__ns.__v[9];
  seen = *d9;
  *d8 = 2.5;
  REG(context, 4) = 5004;
  skip(context, 0);
}

// The code has its registers behind the instruction, but for those that the handler changed.
int registers(void) {
  handle(SIGSEGV, registers_handler, 0);
  long r2, r4, r5;
  double d8, d9;
  __asm__ volatile("mov x0, #8\nmov x2, #1002\nmov x4, #1004\nmov x5, #1005\nfmov d8, #1.0\nfmov d9, #3.0\ncmp x0, #8\n"
      "ldr x0, [x0]\n"
      "mov %0, x2\nmov %1, x4\ncsel %2, x5, xzr, eq\nfmov %d3, d8\nfmov %d4, d9\n"
      : "=&r"(r2), "=&r"(r4), "=&r"(r5), "=&w"(d8), "=&w"(d9) : : "x0", "x2", "x4", "x5", "d8", "d9", "cc", "memory");
  CHECK(count == 1);
  CHECK(r2 == 1002 && r4 == 5004 && r5 == 1005);
  CHECK(d8 == 2.5 && d9 == 3.0 && seen == 3.0);
  return 0;
}

static char alternate[65536] __attribute__((aligned(16)));

static int is_on_alternate(uintptr_t sp) {
  return sp >= (uintptr_t) alternate && sp < (uintptr_t) alternate + sizeof(alternate);
}

static int failed(int result, int error) {
  return result == -1 && errno == error;
}

static int stack_change(size_t size, int flags) {
  stack_t stack = {.ss_sp = alternate, .ss_size = size, .ss_flags = flags};
  return sigaltstack(&stack, NULL);
}

static int stack_is(void *address, size_t size, int flags) {
  stack_t stack;
  memset(&stack, 0x55, sizeof(stack));
  return sigaltstack(NULL, &stack) == 0 && stack.ss_sp == address && stack.ss_size == size && stack.ss_flags == flags;
}

static volatile int stack_line;

static int check_stack(void) {
  CHECK(stack_is(alternate, sizeof(alternate), SS_ONSTACK));
  CHECK(failed(stack_change(32768, 0), EPERM));
  CHECK(failed(stack_change(sizeof(alternate), SS_DISABLE), EINVAL));
  return 0;
}

// The stack of the context is the one of the handler, from the siginfo on, which the context is behind.
static int check_context(siginfo_t *info, ucontext_t *context, int was_on, int is_on) {
  CHECK(context->uc_onstack == was_on && context->uc_stack.ss_flags == (was_on ? SS_ONSTACK : 0));
  CHECK(context->uc_stack.ss_sp == info && context->uc_stack.ss_size == (is_on && !was_on ? sizeof(alternate) : 0));
  CHECK((void *) context == info + 1 && (void *) context->uc_mcontext == context + 1);
  CHECK(is_on_alternate((uintptr_t) info) == is_on && context->uc_link == NULL && context->uc_mcsize == sizeof(*context->uc_mcontext));
  return 0;
}

static void stack_handler(int signo, siginfo_t *info, void *ptr) {
  int here;
  count++;
  last_sp = (uintptr_t) &here;
  stack_line = check_stack();
  if (stack_line == 0) {
    stack_line = check_context(info, ptr, 0, 1);
  }
  skip(ptr, 0);
}

int alternate_stack(void) {
  CHECK(failed(stack_change(1024, 0), ENOMEM));
  CHECK(failed(stack_change(sizeof(alternate), 8), EINVAL));
  CHECK(failed(stack_change(sizeof(alternate), SS_ONSTACK), EINVAL));
  stack_t old, stack = {.ss_sp = alternate, .ss_size = sizeof(alternate)};
  CHECK(sigaltstack(&stack, &old) == 0);
  CHECK(stack_is(alternate, sizeof(alternate), 0));
  handle(SIGSEGV, stack_handler, SA_ONSTACK);
  CHECK(fault_read(8) == 77 && is_on_alternate(last_sp));
  CHECK(stack_line == 0);
  CHECK(stack_is(alternate, sizeof(alternate), 0));
  handle(SIGSEGV, info_handler, 0); // without SA_ONSTACK it stays on the one of the thread
  CHECK(fault_read(8) == 77 && !is_on_alternate(last_sp));
  CHECK(failed(stack_change(0, SS_DISABLE), ENOMEM)); // the C library wants a size here too
  CHECK(stack_change(sizeof(alternate), SS_DISABLE) == 0);
  return 0;
}

static volatile uintptr_t outer_sp, inner_sp;

static void inner_handler(int signo, siginfo_t *info, void *ptr) {
  int here;
  inner_sp = (uintptr_t) &here;
  stack_line = check_context(info, ptr, is_on_alternate(outer_sp), is_on_alternate(inner_sp));
  count = count * 10 + (PC((ucontext_t *) ptr) == (uintptr_t) fault_break);
  skip(ptr, 0);
}

static void outer_handler(int signo, siginfo_t *info, void *ptr) {
  int here;
  outer_sp = (uintptr_t) &here;
  count = 1;
  int broke = fault_break(0) == 77;
  count = count * 10 + broke;
  skip(ptr, 0);
}

// A handler runs an instruction that faults itself.
int in_handler(void) {
  stack_change(sizeof(alternate), 0);
  handle(SIGTRAP, inner_handler, SA_ONSTACK);
  handle(SIGSEGV, outer_handler, SA_ONSTACK);
  CHECK(fault_read(8) == 77 && count == 111);
  CHECK(is_on_alternate(outer_sp) && is_on_alternate(inner_sp) && inner_sp < outer_sp && stack_line == 0);
  handle(SIGTRAP, inner_handler, 0);
  CHECK(fault_read(8) == 77 && is_on_alternate(inner_sp) && stack_line == 0);
  handle(SIGSEGV, outer_handler, 0);
  CHECK(fault_read(8) == 77 && !is_on_alternate(inner_sp) && stack_line == 0);
  int here;
  uintptr_t sp = (uintptr_t) &here; // the handlers run below the code that they interrupt
  CHECK(outer_sp < sp && sp - outer_sp < 0x4000 && inner_sp < outer_sp && outer_sp - inner_sp < 0x4000);
  stack_change(sizeof(alternate), SS_DISABLE);
  return 0;
}

static void jump_inner_handler(int signo, siginfo_t *info, void *ptr) {
  count = count * 10 + 2;
  siglongjmp(target, 1);
}

static void jump_outer_handler(int signo, siginfo_t *info, void *ptr) {
  count = 1;
  if (sigsetjmp(target, 1) == 0) {
    fault_break(0);
  }
  count = count * 10 + 3;
  skip(ptr, 0);
}

// The inner handler jumps back to the outer one.
int jump_to_handler(void) {
  handle(SIGTRAP, jump_inner_handler, 0);
  handle(SIGSEGV, jump_outer_handler, 0);
  CHECK(fault_read(8) == 77 && count == 123);
  return 0;
}

static volatile pthread_t handler_thread;

static void thread_handler(int signo, siginfo_t *info, void *ptr) {
  handler_thread = pthread_self();
  skip(ptr, 0);
}

static void *run_thread(void *arg) {
  return (void *) (long) (fault_read(8) == 77 && handler_thread == pthread_self());
}

int in_thread(void) {
  handle(SIGSEGV, thread_handler, 0);
  pthread_t thread;
  void *result;
  pthread_create(&thread, NULL, run_thread, NULL);
  pthread_join(thread, &result);
  CHECK(result != NULL);
  CHECK(fault_read(8) == 77 && handler_thread == pthread_self());
  return 0;
}

// These end the process on a device.
int without_handler(void) {
  signal(SIGSEGV, SIG_DFL);
  return (int) fault_read(8);
}

int handled_once(void) {
  handle(SIGSEGV, info_handler, SA_RESETHAND);
  fault_read(8);
  return (int) fault_read(24);
}

int faults_handled(void) {
  return count;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main(void) {
  RUN(unmapped); RUN(denied); RUN(unaligned); RUN(instructions); RUN(run_again); RUN(jump_out); RUN(mask_of_context);
  RUN(registers); RUN(alternate_stack); RUN(in_handler); RUN(jump_to_handler); RUN(in_thread);
  return 0;
}
#endif
