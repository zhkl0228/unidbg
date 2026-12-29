// Threads and signal handlers that run although the code of another spins without a system call, for PreemptionTest: each
// function returns what Linux gives.
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SIGEV_THREAD_ID
#define SIGEV_THREAD_ID 4
#endif
#ifndef sigev_notify_thread_id
#define sigev_notify_thread_id _sigev_un._tid
#endif

// How much a loop does that is interrupted: less for a test that hooks it
int rounds = 20000;

static volatile int flag;
static volatile int handled;
static volatile int handler_thread;

static int thread_id() {
  return syscall(__NR_gettid);
}

static pthread_t start(void *(*code)(void *), void *arg) {
  pthread_t thread;
  pthread_create(&thread, NULL, code, arg);
  return thread;
}

static void *join(pthread_t thread) {
  void *result;
  pthread_join(thread, &result);
  return result;
}

static void handle(int signo, void (*handler)(int)) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = handler;
  sigaction(signo, &action, NULL);
  handled = 0;
  handler_thread = 0;
}

static void set_timer(int which, int millis, int interval) {
  struct itimerval timer = {{0, interval * 1000}, {0, millis * 1000}};
  setitimer(which, &timer, NULL);
}

static void *set_flag(void *arg) {
  flag = 1;
  return NULL;
}

int spin_for_thread() {
  flag = 0;
  pthread_t thread = start(set_flag, NULL);
  while(!flag) {
  }
  join(thread);
  return flag;
}

static volatile int turn;

static void *take_turns(void *arg) {
  int own = (int) (intptr_t) arg;
  int turns;
  for(turns = 0; turns < 20; turns++) {
    while(turn % 3 != own) {
    }
    turn++;
  }
  return NULL;
}

int turns() {
  turn = 0;
  pthread_t first = start(take_turns, (void *) 1);
  pthread_t second = start(take_turns, (void *) 2);
  take_turns(0);
  join(first);
  join(second);
  return turn;
}

static void *spin_for_flag(void *arg) {
  while(!flag) {
  }
  return (void *) 1;
}

int waiting_thread_spins() { // while this one sleeps
  flag = 0;
  pthread_t thread = start(spin_for_flag, NULL);
  usleep(20000);
  flag = 1;
  return (int) (intptr_t) join(thread);
}

static void count(int signo) {
  handled++;
  handler_thread = thread_id();
}

int alarm_while_spinning() {
  handle(SIGALRM, count);
  set_timer(ITIMER_REAL, 10, 0);
  while(!handled) {
  }
  return handled * 10 + (handler_thread == thread_id());
}

int interval_while_spinning() {
  handle(SIGALRM, count);
  set_timer(ITIMER_REAL, 5, 5);
  while(handled < 5) {
  }
  set_timer(ITIMER_REAL, 0, 0);
  return handled >= 5;
}

int processor_timers() {
  handle(SIGVTALRM, count);
  set_timer(ITIMER_VIRTUAL, 10, 0);
  while(!handled) {
  }
  int result = handled;
  handle(SIGPROF, count);
  set_timer(ITIMER_PROF, 10, 0);
  while(!handled) {
  }
  return result * 10 + handled;
}

static volatile int spinning_thread;

static void *spin_for_handler(void *arg) {
  spinning_thread = thread_id();
  while(!handled) {
  }
  return (void *) (intptr_t) (handler_thread == spinning_thread);
}

int event_of_spinning_thread() {
  handle(SIGUSR1, count);
  spinning_thread = 0;
  pthread_t thread = start(spin_for_handler, NULL);
  while(!spinning_thread) {
  }
  struct sigevent event;
  memset(&event, 0, sizeof(event));
  event.sigev_notify = SIGEV_THREAD_ID;
  event.sigev_signo = SIGUSR1;
  event.sigev_notify_thread_id = spinning_thread;
  int id = -1; // the timer_t of the kernel
  syscall(__NR_timer_create, CLOCK_MONOTONIC, &event, &id);
  struct itimerspec time;
  memset(&time, 0, sizeof(time));
  time.it_value.tv_nsec = 10000000;
  syscall(__NR_timer_settime, id, 0, &time, NULL);
  while(!handled) {
  }
  int result = (int) (intptr_t) join(thread);
  syscall(__NR_timer_delete, id);
  return result * 10 + handled;
}

int kill_spinning_thread() {
  handle(SIGUSR1, count);
  spinning_thread = 0;
  pthread_t thread = start(spin_for_handler, NULL);
  while(!spinning_thread) {
  }
  pthread_kill(thread, SIGUSR1);
  while(!handled) {
  }
  return (int) (intptr_t) join(thread) * 10 + handled;
}

int masked_alarm() {
  handle(SIGALRM, count);
  sigset_t set, waiting;
  sigemptyset(&set);
  sigaddset(&set, SIGALRM);
  sigprocmask(SIG_BLOCK, &set, NULL);
  set_timer(ITIMER_REAL, 5, 0);
  do {
    sigpending(&waiting);
  } while(!sigismember(&waiting, SIGALRM));
  int result = handled;
  sigprocmask(SIG_UNBLOCK, &set, NULL);
  return result * 10 + handled;
}

static volatile int entered;

static void spin_in_handler(int signo) {
  entered = 1;
  while(!flag) {
  }
  handled++;
}

static void *set_flag_later(void *arg) {
  while(!entered) {
  }
  volatile int i;
  for(i = 0; i < rounds * 10; i++) {
  }
  flag = 1;
  return NULL;
}

int handler_spins() {
  handle(SIGALRM, spin_in_handler);
  flag = 0;
  entered = 0;
  pthread_t thread = start(set_flag_later, NULL); // before the handler, which waits for it
  set_timer(ITIMER_REAL, 5, 0);
  while(!handled) {
  }
  join(thread);
  return handled * 10 + flag;
}

static sigjmp_buf jump;

static void jump_away(int signo) {
  handled++;
  siglongjmp(jump, 1);
}

int spin_after_jump() {
  handle(SIGALRM, jump_away);
  flag = 0;
  volatile int jumped = 0;
  pthread_t thread;
  if(sigsetjmp(jump, 1) == 0) {
    set_timer(ITIMER_REAL, 5, 5);
    while(1) {
    }
  }
  jumped++;
  if(jumped < 3) {
    while(1) { // for the next signal
    }
  }
  set_timer(ITIMER_REAL, 0, 0);
  thread = start(set_flag, NULL);
  while(!flag) {
  }
  join(thread);
  return handled * 10 + jumped;
}

int child_spins() {
  flag = 0;
  pthread_t thread = start(set_flag, NULL);
  volatile int i;
  int pid = vfork();
  if(pid == 0) {
    for(i = 0; i < rounds * 10; i++) {
    }
    _exit(i == rounds * 10 ? 7 : 8);
  }
  int status = 0;
  waitpid(pid, &status, 0);
  while(!flag) {
  }
  join(thread);
  return WEXITSTATUS(status) * 10 + flag;
}

// Adds one to a counter as often as asked, each time with a load-exclusive and, some way behind, its store-exclusive, and
// returns how often it had to try
long count_exclusive(long times, long *counter, long delay);

#ifdef __aarch64__
__asm__(
"    .text\n"
"    .p2align 2\n"
"    .globl count_exclusive\n"
"    .type count_exclusive, %function\n"
"count_exclusive:\n"
"    mov x5, #0\n"
"1:  ldxr x6, [x1]\n"
"    add x6, x6, #1\n"
"    mov x3, x2\n"
"2:  sub x3, x3, #1\n"
"    cbnz x3, 2b\n"
"    add x5, x5, #1\n"
"    stxr w4, x6, [x1]\n"
"    cbnz w4, 1b\n"
"    sub x0, x0, #1\n"
"    cbnz x0, 1b\n"
"    mov x0, x5\n"
"    ret\n"
);
#else
__asm__(
"    .text\n"
"    .syntax unified\n"
"    .thumb\n"
"    .p2align 2\n"
"    .globl count_exclusive\n"
"    .type count_exclusive, %function\n"
"    .thumb_func\n"
"count_exclusive:\n"
"    push {r4, r5, r6}\n"
"    movs r5, #0\n"
"1:  ldrex r6, [r1]\n"
"    adds r6, #1\n"
"    mov r3, r2\n"
"2:  subs r3, #1\n"
"    bne 2b\n"
"    adds r5, #1\n"
"    strex r4, r6, [r1]\n"
"    cmp r4, #0\n"
"    bne 1b\n"
"    subs r0, #1\n"
"    bne 1b\n"
"    mov r0, r5\n"
"    pop {r4, r5, r6}\n"
"    bx lr\n"
);
#endif

long counter;
int delay = 40; // the loops between the exclusive load and store

static void *count_in_thread(void *arg) {
  count_exclusive(rounds, &counter, delay);
  return NULL;
}

int exclusive_counter() {
  counter = 0;
  pthread_t first = start(count_in_thread, NULL);
  pthread_t second = start(count_in_thread, NULL);
  count_in_thread(NULL);
  join(first);
  join(second);
  return counter == 3L * rounds;
}

// Loads the registers of the code, but for the first two, runs a loop, and stores them after the ones loaded
#ifdef __aarch64__
struct registers {
  uint64_t x[31];
  uint64_t nzcv, fpcr, fpsr;
  uint64_t q[32][2];
};
__asm__(
"    .text\n"
"    .p2align 2\n"
"    .type keep_registers, %function\n"
"keep_registers:\n"
"    stp x29, x30, [sp, #-176]!\n"
"    stp x19, x20, [sp, #16]\n"
"    stp x21, x22, [sp, #32]\n"
"    stp x23, x24, [sp, #48]\n"
"    stp x25, x26, [sp, #64]\n"
"    stp x27, x28, [sp, #80]\n"
"    stp d8, d9, [sp, #96]\n"
"    stp d10, d11, [sp, #112]\n"
"    stp d12, d13, [sp, #128]\n"
"    stp d14, d15, [sp, #144]\n"
"    mrs x2, fpcr\n"
"    str x2, [sp, #160]\n"
"    add x2, x0, #272\n"
"    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31\n"
"    ldr q\\n, [x2, #\\n * 16]\n"
"    .endr\n"
"    ldr x2, [x0, #248]\n"
"    msr nzcv, x2\n"
"    ldr x2, [x0, #256]\n"
"    msr fpcr, x2\n"
"    ldr x2, [x0, #264]\n"
"    msr fpsr, x2\n"
"    .irp n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30\n"
"    ldr x\\n, [x0, #\\n * 8]\n"
"    .endr\n"
"1:  sub x1, x1, #1\n"
"    cbnz x1, 1b\n"
"    add x0, x0, #784\n"
"    .irp n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30\n"
"    str x\\n, [x0, #\\n * 8]\n"
"    .endr\n"
"    mrs x2, nzcv\n"
"    str x2, [x0, #248]\n"
"    mrs x2, fpcr\n"
"    str x2, [x0, #256]\n"
"    mrs x2, fpsr\n"
"    str x2, [x0, #264]\n"
"    add x2, x0, #272\n"
"    .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31\n"
"    str q\\n, [x2, #\\n * 16]\n"
"    .endr\n"
"    ldr x2, [sp, #160]\n"
"    msr fpcr, x2\n"
"    ldp x19, x20, [sp, #16]\n"
"    ldp x21, x22, [sp, #32]\n"
"    ldp x23, x24, [sp, #48]\n"
"    ldp x25, x26, [sp, #64]\n"
"    ldp x27, x28, [sp, #80]\n"
"    ldp d8, d9, [sp, #96]\n"
"    ldp d10, d11, [sp, #112]\n"
"    ldp d12, d13, [sp, #128]\n"
"    ldp d14, d15, [sp, #144]\n"
"    ldp x29, x30, [sp], #176\n"
"    ret\n"
);

static void set_status(struct registers *registers, uint32_t seed) {
  registers->nzcv = seed & 0xf0000000;
  registers->fpcr = (seed >> 6) & 0xc00000; // RMode
  registers->fpsr = (seed >> 8) & 0x1f; // the exceptions so far
}

static void clear_unknown(struct registers *registers) {
}
#else
struct registers {
  uint32_t r[15];
  uint32_t apsr, fpscr, unused;
  uint64_t d[32];
};
__asm__(
"    .text\n"
"    .syntax unified\n"
"    .fpu neon\n"
"    .thumb\n"
"    .p2align 2\n"
"    .type keep_registers, %function\n"
"    .thumb_func\n"
"keep_registers:\n"
"    push {r4-r12, lr}\n"
"    vpush {d8-d15}\n"
"    vmrs r2, fpscr\n"
"    push {r2, r3}\n"
"    add r2, r0, #72\n"
"    vldmia r2!, {d0-d15}\n"
"    vldmia r2, {d16-d31}\n"
"    ldr r2, [r0, #64]\n"
"    vmsr fpscr, r2\n"
"    ldr r2, [r0, #60]\n"
"    msr APSR_nzcvqg, r2\n"
"    .irp n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12\n"
"    ldr r\\n, [r0, #\\n * 4]\n"
"    .endr\n"
"    ldr lr, [r0, #56]\n"
"1:  sub.w r1, r1, #1\n"
"    cbz r1, 2f\n"
"    b 1b\n"
"2:  add.w r0, r0, #328\n"
"    .irp n, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12\n"
"    str r\\n, [r0, #\\n * 4]\n"
"    .endr\n"
"    str lr, [r0, #56]\n"
"    mrs r2, APSR\n"
"    str r2, [r0, #60]\n"
"    vmrs r2, fpscr\n"
"    str r2, [r0, #64]\n"
"    add r2, r0, #72\n"
"    vstmia r2!, {d0-d15}\n"
"    vstmia r2, {d16-d31}\n"
"    pop {r2, r3}\n"
"    vmsr fpscr, r2\n"
"    vpop {d8-d15}\n"
"    pop {r4-r12, pc}\n"
);

static void set_status(struct registers *registers, uint32_t seed) {
  registers->apsr = seed & 0xf80f0000; // NZCVQ and GE
  registers->fpscr = (seed & 0xf0000000) | ((seed >> 6) & 0xc00000) | ((seed >> 8) & 0x1f);
}

static void clear_unknown(struct registers *registers) {
  registers->apsr &= 0xf80f0000;
}
#endif

void keep_registers(struct registers registers[2], long loops) __asm__("keep_registers");

static void *check_registers(void *arg) {
  uint32_t seed = (uint32_t) (uintptr_t) arg;
  struct registers registers[2] __attribute__((aligned(16)));
  int pass;
  for(pass = 0; pass < 8; pass++) {
    memset(registers, 0, sizeof(registers));
    uint32_t *words = (uint32_t *) registers;
    size_t i;
    for(i = 0; i < sizeof(struct registers) / 4; i++) {
      seed = seed * 1664525 + 1013904223;
      words[i] = seed;
    }
    set_status(registers, seed);
#ifdef __aarch64__
    registers->x[0] = registers->x[1] = registers->x[18] = 0; // not of those loaded
#else
    registers->r[0] = registers->r[1] = registers->r[13] = registers->unused = 0;
#endif
    keep_registers(registers, rounds * 50L);
    clear_unknown(registers + 1);
    if(memcmp(registers, registers + 1, sizeof(struct registers)) != 0) {
      for(i = 0; i < sizeof(struct registers) / 4; i++) {
        if(words[i] != words[i + sizeof(struct registers) / 4]) {
          printf("pass %d, word %d: 0x%x became 0x%x\n", pass, (int) i, words[i], words[i + sizeof(struct registers) / 4]);
        }
      }
      return NULL;
    }
  }
  return (void *) 1;
}

int registers_of_threads() {
  pthread_t thread = start(check_registers, (void *) 0x12345678);
  intptr_t result = (intptr_t) check_registers((void *) 0x23456789);
  return (int) (result * 10 + (intptr_t) join(thread));
}

static volatile double value = 1.5;

static void compute(int signo) {
  double x = value;
  int i;
  for(i = 0; i < 100; i++) {
    x = x * 1.25 / 1.5 + i;
  }
  value = x;
  handled++;
}

int registers_of_handler() {
  handle(SIGALRM, compute);
  set_timer(ITIMER_REAL, 2, 2);
  intptr_t result = 1;
  while(handled < 5) {
    result &= (intptr_t) check_registers((void *) 0x3456789a);
  }
  set_timer(ITIMER_REAL, 0, 0);
  return (int) result;
}

#ifdef __arm__
// Runs IT blocks whose conditions alternate, returns how many instructions of them it has seen run
int run_it_blocks(int times);
__asm__(
"    .text\n"
"    .syntax unified\n"
"    .thumb\n"
"    .p2align 2\n"
"    .type run_it_blocks, %function\n"
"    .thumb_func\n"
"run_it_blocks:\n"
"    movs r1, #0\n"
"1:  tst r0, #1\n"
"    itttt ne\n"
"    addne r1, #1\n"
"    addne r1, #1\n"
"    addne.w r1, r1, #1\n"
"    addne r1, #1\n"
"    itete eq\n"
"    addeq r1, #16\n"
"    addne r1, #32\n"
"    addeq.w r1, r1, #16\n"
"    addne r1, #32\n"
"    itttt eq\n"
"    addeq r1, #2\n"
"    addeq r1, #2\n"
"    addeq r1, #2\n"
"    addeq r1, #2\n"
"    subs r0, #1\n"
"    bne 1b\n"
"    mov r0, r1\n"
"    bx lr\n"
);

static void *check_it_blocks(void *arg) {
  int times = rounds * 5;
  return (void *) (intptr_t) (run_it_blocks(times) == times / 2 * (4 + 32 + 64 + 8));
}

int it_blocks() {
  pthread_t thread = start(check_it_blocks, NULL);
  intptr_t result = (intptr_t) check_it_blocks(NULL);
  return (int) (result * 10 + (intptr_t) join(thread));
}
#endif

// Adds one to the word as often as asked: for hooks to count the instructions and the accesses
void add_to_word(long times, int *word);
#ifdef __aarch64__
__asm__(
"    .text\n"
"    .p2align 2\n"
"    .globl add_to_word\n"
"    .type add_to_word, %function\n"
"add_to_word:\n"
"1:  ldr w2, [x1]\n"
"    add w2, w2, #1\n"
"    str w2, [x1]\n"
"    sub x0, x0, #1\n"
"    cbnz x0, 1b\n"
"    ret\n"
);
#else
__asm__(
"    .text\n"
"    .syntax unified\n"
"    .thumb\n"
"    .p2align 2\n"
"    .globl add_to_word\n"
"    .type add_to_word, %function\n"
"    .thumb_func\n"
"add_to_word:\n"
"1:  ldr r2, [r1]\n"
"    adds r2, #1\n"
"    str r2, [r1]\n"
"    subs r0, #1\n"
"    bne 1b\n"
"    bx lr\n"
);
#endif

int hooked_words[2];

static void *add_in_thread(void *arg) {
  flag = 1;
  add_to_word(rounds, (int *) arg);
  return NULL;
}

int hooked_threads() {
  hooked_words[0] = hooked_words[1] = 0;
  flag = 0;
  pthread_t thread = start(add_in_thread, &hooked_words[1]);
  while(!flag) { // a thread can take as long to start as the other takes to add
  }
  add_to_word(rounds, &hooked_words[0]);
  join(thread);
  return (hooked_words[0] == rounds) * 10 + (hooked_words[1] == rounds);
}

// For a function of Java that calls the guest
int call(int (*function)()) {
  return function() + 1;
}

// A thread that runs between calls of Java, none of which takes long or waits
static pthread_t counting;
static volatile int counts;

static void *count_between_calls(void *arg) {
  while (!flag) {
    counts++;
  }
  return arg;
}

int start_counting() {
  flag = 0;
  counts = 0;
  counting = start(count_between_calls, &counting);
  return 1;
}

int add_slowly(int a, int b) {
  for (volatile int i = 0; i < 1000; i++) {
  }
  return a + b;
}

int has_counted() {
  return counts > 0;
}

int stop_counting() {
  flag = 1;
  return join(counting) == &counting;
}

// The same with a child
static volatile int *shared;
static pid_t child;

int start_child() {
  shared = (int *) mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  child = fork();
  if (child == 0) {
    while (!shared[1]) {
      shared[0]++;
    }
    _exit(5);
  }
  return child > 0;
}

int child_has_counted() {
  return shared[0] > 0;
}

int stop_child() {
  int status;
  shared[1] = 1;
  return waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// A thread that ends the process between two of the calls
static void *exit_in_thread(void *arg) {
  for (volatile int i = 0; i < rounds; i++) {
  }
  _exit(9);
  return arg;
}

int start_exiting() {
  start(exit_in_thread, NULL);
  return 1;
}

#ifdef MAIN
#define RUN(function) printf("%s %d\n", #function, function())
int main() {
  RUN(spin_for_thread);
  RUN(turns);
  RUN(waiting_thread_spins);
  RUN(alarm_while_spinning);
  RUN(interval_while_spinning);
  RUN(processor_timers);
  RUN(event_of_spinning_thread);
  RUN(kill_spinning_thread);
  RUN(masked_alarm);
  RUN(handler_spins);
  RUN(spin_after_jump);
  RUN(child_spins);
  RUN(exclusive_counter);
  RUN(registers_of_threads);
  RUN(registers_of_handler);
#ifdef __arm__
  RUN(it_blocks);
#endif
  RUN(hooked_threads);
  RUN(start_counting);
  while (!has_counted()) {
    add_slowly(1, 2);
  }
  RUN(stop_counting);
  RUN(start_child);
  while (!child_has_counted()) {
    add_slowly(1, 2);
  }
  RUN(stop_child);
  RUN(start_exiting);
  while (add_slowly(1, 2) == 3) { // the program ends with 9
  }
  return 0;
}
#endif
