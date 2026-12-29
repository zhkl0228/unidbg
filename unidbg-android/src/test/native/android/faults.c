// Runs instructions that fault, for FaultsTest: each function returns what Linux gives.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

// Each instruction that faults is the first of its function, and the one behind it returns.
#ifdef __aarch64__
__asm__(".text\n.balign 4\n"
    ".globl fault_read\nfault_read: ldr x0, [x0]\nret\n"
    ".globl fault_write\nfault_write: str x1, [x0]\nret\n"
    ".globl fault_load\nfault_load: ldxr x0, [x0]\nret\n"
    ".globl fault_swap\nfault_swap: .inst 0xf8218000\nret\n" // swp x1, x0, [x0]
    ".globl fault_break\nfault_break: brk #5\nret\n"
    ".globl fault_undefined\nfault_undefined: .inst 0\nret\n");
#define REG(context, n) ((context)->uc_mcontext.regs[n])
#define PC(context) ((context)->uc_mcontext.pc)
#define LR(context) ((context)->uc_mcontext.regs[30])
#define SIZE 4
#else
__asm__(".syntax unified\n.text\n.balign 4\n.arm\n"
    ".globl fault_read\n.type fault_read, %function\nfault_read: ldr r0, [r0]\nbx lr\n"
    ".globl fault_write\n.type fault_write, %function\nfault_write: str r1, [r0]\nbx lr\n"
    ".globl fault_load\n.type fault_load, %function\nfault_load: ldrex r0, [r0]\nbx lr\n"
    ".globl fault_break\n.type fault_break, %function\nfault_break: bkpt #5\nbx lr\n"
    ".globl fault_undefined\n.type fault_undefined, %function\nfault_undefined: .inst 0xe7f000f0\nbx lr\n"
    ".thumb\n"
    ".globl thumb_read\n.thumb_func\n.type thumb_read, %function\nthumb_read: ldr r0, [r0]\nbx lr\n"
    ".globl thumb_load\n.thumb_func\n.type thumb_load, %function\nthumb_load: ldrex r0, [r0, #8]\nbx lr\n"
    ".globl thumb_break\n.thumb_func\n.type thumb_break, %function\nthumb_break: bkpt #5\nbx lr\n"
    ".globl thumb_undefined\n.thumb_func\n.type thumb_undefined, %function\nthumb_undefined: .inst.n 0xde00\nbx lr\n"
    // r0 is not 0: the load faults in the block, the last two instructions still have its conditions
    ".balign 4\n.globl thumb_block\n.thumb_func\n.type thumb_block, %function\nthumb_block: cmp r1, #0\nittte ne\nldrne r0, [r0]\naddne r0, #1\naddne r0, #2\nmoveq r0, #9\nbx lr\n");
long thumb_read(uintptr_t address);
long thumb_load(uintptr_t address);
long thumb_break(uintptr_t address);
long thumb_undefined(uintptr_t address);
long thumb_block(uintptr_t address, long ne);
#define REG(context, n) ((&(context)->uc_mcontext.arm_r0)[n])
#define PC(context) ((context)->uc_mcontext.arm_pc)
#define LR(context) ((context)->uc_mcontext.arm_lr)
#define SIZE 4
#endif
long fault_read(uintptr_t address);
long fault_write(uintptr_t address, long value);
long fault_load(uintptr_t address);
long fault_swap(uintptr_t address);
long fault_break(uintptr_t address);
long fault_undefined(uintptr_t address);

typedef long (*function)(uintptr_t address);

static volatile int count, last_signo, last_code;
static volatile uintptr_t last_address, last_pc, last_fault_address, last_sp;
static volatile unsigned long last_syndrome;
static volatile int instruction_size;

// The code goes on behind the instruction, or where the call of what is no code came from.
static void skip(ucontext_t *context, int fetch) {
  if (fetch) {
    PC(context) = LR(context) & ~(uintptr_t) 1;
#ifndef __aarch64__
    context->uc_mcontext.arm_cpsr = (context->uc_mcontext.arm_cpsr & ~0x20UL) | (LR(context) & 1) << 5;
#endif
  } else {
    PC(context) += instruction_size;
  }
  REG(context, 0) = 77;
}

static unsigned long get_syndrome(ucontext_t *context) {
#ifdef __aarch64__
  uint32_t *record = (uint32_t *) context->uc_mcontext.__reserved;
  while (record[0] != 0) {
    if (record[0] == 0x45535201) { // esr_context
      return (unsigned long) *(uint64_t *) &record[2];
    }
    record += record[1] / 4;
  }
  return 0;
#else
  return context->uc_mcontext.error_code;
#endif
}

static void info_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  int here;
  count++;
  last_signo = signo;
  last_code = info->si_code;
  last_address = (uintptr_t) info->si_addr;
  last_pc = PC(context);
  last_fault_address = context->uc_mcontext.fault_address;
  last_syndrome = get_syndrome(context);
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
  instruction_size = SIZE;
}

static long page_size() {
  return sysconf(_SC_PAGESIZE);
}

static char *map(int protection) {
  return mmap(NULL, page_size(), protection, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static int reported(int signo, int code, uintptr_t address, uintptr_t pc) {
  return count == 1 && last_signo == signo && last_code == code && last_address == address && last_pc == pc;
}

// An access that is reported with its address, and the kind of the access.
static int access_faults(int signo, function code, uintptr_t address, int si_code, int write) {
  handle(signo, info_handler, 0);
  if (code(address) != 77) {
    return 0;
  }
#ifdef __aarch64__
  unsigned long kind = last_syndrome & ~0x3fUL; // without the state of the page
  if (kind != (code == (function) address ? 0x82000000UL : write ? 0x92000040UL : 0x92000000UL)) {
    return 0;
  }
#else
  if (last_syndrome != (write ? 0x800UL : 0UL)) {
    return 0;
  }
#endif
  return reported(signo, si_code, address, code == (function) address ? address : (uintptr_t) code) && last_fault_address == address;
}

static int access_reported(function code, uintptr_t address, int si_code, int write) {
  return access_faults(SIGSEGV, code, address, si_code, write);
}

int unmapped() {
  char *gone = map(PROT_READ);
  munmap(gone, page_size());
  uintptr_t address = (uintptr_t) gone + 16;
  int result = access_reported(fault_read, address, SEGV_MAPERR, 0) && access_reported(fault_read, 8, SEGV_MAPERR, 0);
  result = result * 10 + (access_reported((function) fault_write, address, SEGV_MAPERR, 1) && access_reported((function) fault_write, 0, SEGV_MAPERR, 1));
  return result * 10 + (access_reported((function) address, address, SEGV_MAPERR, 0));
}

int denied() {
  char *none = map(PROT_NONE), *read_only = map(PROT_READ), *data = map(PROT_READ | PROT_WRITE);
  int result = access_reported(fault_read, (uintptr_t) none + 16, SEGV_ACCERR, 0);
  result = result * 10 + (access_reported((function) fault_write, (uintptr_t) read_only + 16, SEGV_ACCERR, 1));
  result = result * 10 + (access_reported((function) (data + 16), (uintptr_t) data + 16, SEGV_ACCERR, 0));
  munmap(none, page_size());
  munmap(read_only, page_size());
  munmap(data, page_size());
  return result;
}

#ifdef __aarch64__
// A CPU of ARMv8.0, like a Cortex-A72, has none.
static int has_swap(uintptr_t address) {
  handle(SIGILL, info_handler, 0);
  fault_swap(address);
  return count == 0;
}
#endif

// Exclusive accesses of the bytes at both sides of a 16-byte boundary, which each CPU wants to be aligned.
int unaligned() {
  char *page = map(PROT_READ | PROT_WRITE);
  uintptr_t address = (uintptr_t) page + 14;
  int result = access_faults(SIGBUS, fault_load, address, BUS_ADRALN, 0);
#ifdef __aarch64__
  result = result * 10 + (!has_swap((uintptr_t) page) || access_faults(SIGBUS, fault_swap, address, BUS_ADRALN, 0));
#else
  handle(SIGBUS, info_handler, 0);
  result = result * 10 + (thumb_load(address - 8) == 77 && last_address == address);
#endif
  munmap(page, page_size());
  return result;
}

static int stops(function code, int signo, int si_code, int size) {
  handle(signo, info_handler, 0);
  instruction_size = size;
  uintptr_t pc = (uintptr_t) code & ~(uintptr_t) 1;
  return code(0) == 77 && reported(signo, si_code, pc, pc);
}

int instructions() {
  int result = stops(fault_break, SIGTRAP, TRAP_BRKPT, SIZE);
  return result * 10 + (stops(fault_undefined, SIGILL, ILL_ILLOPC, SIZE));
}

#ifndef __aarch64__
int thumb_instructions() {
  int result = stops(thumb_break, SIGTRAP, TRAP_BRKPT, 2) && stops(thumb_undefined, SIGILL, ILL_ILLOPC, 2);
  handle(SIGSEGV, info_handler, 0);
  instruction_size = 2;
  return result * 10 + (thumb_read(16) == 77 && last_pc == ((uintptr_t) thumb_read & ~(uintptr_t) 1));
}

// The rest of an IT block runs with the conditions that the handler leaves: it goes on in the block.
static void block_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  unsigned long cpsr = context->uc_mcontext.arm_cpsr;
  int it = (cpsr >> 8 & 0xfc) | (cpsr >> 25 & 3);
  it = (it & 7) == 0 ? 0 : (it & 0xe0) | (it << 1 & 0x1f);
  context->uc_mcontext.arm_cpsr = (cpsr & ~0x0600fc00UL) | (it & 0xfcUL) << 8 | (it & 3UL) << 25;
  count++;
  skip(context, 0);
}

int in_it_block() {
  char *page = map(PROT_READ | PROT_WRITE);
  *(int *) page = 4;
  int result = thumb_block((uintptr_t) page, 1) == 7 && thumb_block((uintptr_t) page, 0) == 9;
  munmap(page, page_size());
  handle(SIGSEGV, block_handler, 0);
  instruction_size = 2;
  return result * 10 + (thumb_block((uintptr_t) page, 1) == 80 && count == 1);
}
#endif

static char *lazy_page;

static void unlock_handler(int signo, siginfo_t *info, void *ptr) {
  count++;
  mprotect(lazy_page, page_size(), PROT_READ | PROT_WRITE);
}

// The handler makes the access possible, and the instruction runs again.
int run_again() {
  lazy_page = map(PROT_NONE);
  handle(SIGSEGV, unlock_handler, 0);
  long value = fault_read((uintptr_t) lazy_page);
  int result = value == 0 && count == 1;
  mprotect(lazy_page, page_size(), PROT_READ);
  fault_write((uintptr_t) lazy_page, 1234);
  result = result * 10 + (*(long *) lazy_page == 1234 && count == 2);
  munmap(lazy_page, page_size());
  return result;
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

int jump_out() {
  handle(SIGSEGV, jump_handler, 0);
  volatile int jumps = 0;
  for (int i = 0; i < 100; i++) {
    if (sigsetjmp(target, 1) == 0) {
      fault_read(8);
      return -1;
    }
    jumps += !is_blocked(SIGSEGV);
  }
  return count * 1000 + jumps;
}

static volatile int blocked_in_handler;

static void mask_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  uint64_t *mask = (uint64_t *) &context->uc_sigmask; // the one of the kernel
  blocked_in_handler = is_blocked(signo) * 10 + ((*mask & 0x7fffffff) == 0); // the C library blocks some of its own
  *mask |= 1ULL << (SIGUSR1 - 1);
  skip(context, 0);
}

// The thread blocks afterwards what the context says.
int mask_of_context() {
  sigset_t none;
  sigemptyset(&none);
  sigprocmask(SIG_SETMASK, &none, NULL);
  handle(SIGSEGV, mask_handler, 0);
  fault_read(8);
  int result = blocked_in_handler * 100 + is_blocked(SIGUSR1) * 10 + !is_blocked(SIGSEGV);
  sigprocmask(SIG_SETMASK, &none, NULL);
  return result;
}

static double *double_register(ucontext_t *context, int number) {
#ifdef __aarch64__
  return (double *) (context->uc_mcontext.__reserved + 16 + number * 16); // of struct fpsimd_context, the first
#else
  return (double *) ((char *) context->uc_regspace + 8 + number * 8); // of struct vfp_sigframe
#endif
}

static double seen;

static void registers_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  count += REG(context, 2) == 1002 && REG(context, 5) == 1005;
  seen = *double_register(context, 9);
  *double_register(context, 8) = 2.5;
  REG(context, 4) = 5004;
  skip(context, 0);
}

// The code has its registers behind the instruction, but for those that the handler changed.
int registers() {
  handle(SIGSEGV, registers_handler, 0);
  long r2, r4, r5;
  double d8, d9;
#ifdef __aarch64__
  __asm__ volatile("mov x0, #8\nmov x2, #1002\nmov x4, #1004\nmov x5, #1005\nfmov d8, #1.0\nfmov d9, #3.0\ncmp x0, #8\n"
      "ldr x0, [x0]\n"
      "mov %0, x2\nmov %1, x4\ncsel %2, x5, xzr, eq\nfmov %d3, d8\nfmov %d4, d9\n"
      : "=&r"(r2), "=&r"(r4), "=&r"(r5), "=&w"(d8), "=&w"(d9) : : "x0", "x2", "x4", "x5", "d8", "d9", "cc", "memory");
#else
  __asm__ volatile("mov r0, #8\nmovw r2, #1002\nmovw r4, #1004\nmovw r5, #1005\nvmov.f64 d8, #1.0\nvmov.f64 d9, #3.0\ncmp r0, #8\n"
      "ldr.w r0, [r0]\n"
      "it ne\nmovne r5, #0\nmov %0, r2\nmov %1, r4\nmov %2, r5\nvmov.f64 %P3, d8\nvmov.f64 %P4, d9\n"
      : "=&r"(r2), "=&r"(r4), "=&r"(r5), "=&w"(d8), "=&w"(d9) : : "r0", "r2", "r4", "r5", "d8", "d9", "cc", "memory");
#endif
  return (count == 1) * 100000 + (r2 == 1002) * 10000 + (r4 == 5004) * 1000 + (r5 == 1005) * 100 + (d8 == 2.5) * 10 + (d9 == 3.0 && seen == 3.0);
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

static volatile int stack_checks;

static void stack_handler(int signo, siginfo_t *info, void *ptr) {
  ucontext_t *context = ptr;
  int here;
  count++;
  last_sp = (uintptr_t) &here;
  stack_checks = stack_is(alternate, sizeof(alternate), SS_ONSTACK);
  stack_checks = stack_checks * 10 + failed(stack_change(32768, 0), EPERM);
  stack_checks = stack_checks * 10 + (context->uc_stack.ss_sp == alternate && context->uc_stack.ss_size == sizeof(alternate) && context->uc_stack.ss_flags == 0);
  skip(context, 0);
}

int alternate_stack() {
  stack_change(0, SS_DISABLE);
  int result = stack_is(NULL, 0, SS_DISABLE);
  result = result * 10 + (failed(stack_change(1024, 0), ENOMEM) && failed(stack_change(sizeof(alternate), 8), EINVAL) && stack_is(NULL, 0, SS_DISABLE));
  stack_t old, stack = {.ss_sp = alternate, .ss_size = sizeof(alternate)};
  result = result * 10 + (sigaltstack(&stack, &old) == 0 && old.ss_flags == SS_DISABLE && stack_is(alternate, sizeof(alternate), 0));
  handle(SIGSEGV, stack_handler, SA_ONSTACK);
  result = result * 10 + (fault_read(8) == 77 && is_on_alternate(last_sp));
  result = result * 1000 + stack_checks;
  handle(SIGSEGV, info_handler, 0); // without SA_ONSTACK it stays on the one of the thread
  result = result * 10 + (fault_read(8) == 77 && !is_on_alternate(last_sp));
  stack_change(0, SS_DISABLE);
  return result;
}

static volatile uintptr_t outer_sp, inner_sp;

static void inner_handler(int signo, siginfo_t *info, void *ptr) {
  int here;
  inner_sp = (uintptr_t) &here;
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

// A handler without the alternate stack runs on that of the code that it interrupts, below it.
int stack_of_thread() {
  int here;
  uintptr_t sp = (uintptr_t) &here;
  handle(SIGSEGV, info_handler, 0);
  int result = fault_read(8) == 77 && last_sp < sp && sp - last_sp < 0x4000;
  handle(SIGTRAP, inner_handler, 0);
  handle(SIGSEGV, outer_handler, 0);
  result = result * 10 + (fault_read(8) == 77 && count == 111);
  result = result * 10 + (outer_sp < sp && inner_sp < outer_sp && outer_sp - inner_sp < 0x4000);
  handle(SIGTRAP, jump_inner_handler, 0);
  handle(SIGSEGV, jump_outer_handler, 0);
  return result * 10 + (fault_read(8) == 77 && count == 123);
}

static void change_stack_handler(int signo, siginfo_t *info, void *ptr) {
  count = stack_change(32768, 0) == 0 && stack_is(alternate, 32768, 0);
  skip(ptr, 0);
}

// The thread has afterwards the stack of before.
int stack_after_handler() {
  stack_change(sizeof(alternate), 0);
  handle(SIGSEGV, change_stack_handler, 0);
  fault_read(8);
  int result = count * 10 + stack_is(alternate, sizeof(alternate), 0);
  stack_change(0, SS_DISABLE);
  return result;
}

// A handler runs an instruction that faults itself.
int in_handler() {
  stack_change(sizeof(alternate), 0);
  handle(SIGTRAP, inner_handler, SA_ONSTACK);
  handle(SIGSEGV, outer_handler, SA_ONSTACK);
  int result = fault_read(8) == 77 && count == 111;
  result = result * 10 + (is_on_alternate(outer_sp) && is_on_alternate(inner_sp) && inner_sp < outer_sp);
  stack_change(0, SS_DISABLE);
  return result;
}

// The inner handler jumps back to the outer one, on the same stack.
int jump_to_handler() {
  stack_change(sizeof(alternate), 0);
  handle(SIGTRAP, jump_inner_handler, SA_ONSTACK);
  handle(SIGSEGV, jump_outer_handler, SA_ONSTACK);
  int result = (fault_read(8) == 77) * 1000 + count;
  stack_change(0, SS_DISABLE);
  return result;
}

static volatile int handler_tid;

static void thread_handler(int signo, siginfo_t *info, void *ptr) {
  handler_tid = (int) syscall(__NR_gettid);
  skip(ptr, 0);
}

static void *run_thread(void *arg) {
  int tid = (int) syscall(__NR_gettid);
  return (void *) (long) ((fault_read(8) == 77) * 10 + (handler_tid == tid));
}

int in_thread() {
  handle(SIGSEGV, thread_handler, 0);
  pthread_t thread;
  void *result;
  pthread_create(&thread, NULL, run_thread, NULL);
  pthread_join(thread, &result);
  int tid = (int) syscall(__NR_gettid);
  return (int) (long) result * 100 + (fault_read(8) == 77) * 10 + (handler_tid == tid);
}

// These end the process on a device.
int without_handler() {
  signal(SIGSEGV, SIG_DFL);
  return fault_read(8);
}

static void failing_handler(int signo, siginfo_t *info, void *ptr) {
  fault_read(40);
}

int handler_fails() { // the signal is blocked by then
  handle(SIGSEGV, failing_handler, 0);
  return fault_read(8);
}

int while_blocked() {
  handle(SIGSEGV, info_handler, 0);
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGSEGV);
  sigprocmask(SIG_BLOCK, &set, NULL);
  return fault_read(8);
}

static void ignore_handler(int signo, siginfo_t *info, void *ptr) {
}

static __attribute__((noinline)) int recurse(volatile char *last) {
  volatile char buffer[4096];
  buffer[0] = last[0];
  return recurse(buffer) + buffer[0];
}

int no_space() { // the handler has the same stack
  handle(SIGSEGV, ignore_handler, 0);
  char last = 0;
  return recurse(&last);
}

int handled_once() {
  handle(SIGSEGV, info_handler, SA_RESETHAND);
  fault_read(8);
  return fault_read(24);
}

int faults_handled() {
  return count;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  RUN(unmapped); RUN(denied); RUN(unaligned); RUN(instructions); RUN(run_again); RUN(jump_out); RUN(mask_of_context); RUN(registers);
  RUN(alternate_stack); RUN(stack_of_thread); RUN(stack_after_handler); RUN(in_handler); RUN(jump_to_handler); RUN(in_thread);
  return 0;
}
#endif
