#include <dispatch/dispatch.h>
#include <setjmp.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/syscall.h>

#include "io_test.h"

// Signals and their masks for DarwinSignalsTest. A function returns 0, or the line of what was wrong. The expected values are
// those of macOS, where "clang -dynamiclib" builds this too.

static pthread_t main_thread;

// The signals that were handled, each with whether the main thread did
static int records[16], count;

static void record(int signum) {
  records[count++] = signum * 10 + (pthread_self() == main_thread ? 1 : 0);
}

static int recorded(int number, int one, int two) {
  int same = count == number && (number < 1 || records[0] == one) && (number < 2 || records[1] == two);
  count = 0;
  return same;
}

#define NOTHING recorded(0, 0, 0)
#define MAIN(signum) ((signum) * 10 + 1)
#define OTHER(signum) ((signum) * 10)

static void set_action(int signum, void (*handler)(int), int flags, sigset_t mask) {
  struct sigaction action = {.sa_handler = handler, .sa_flags = flags, .sa_mask = mask};
  sigaction(signum, &action, NULL);
}

static sigset_t mask_of_thread() {
  sigset_t mask = 0x55;
  pthread_sigmask(SIG_BLOCK, NULL, &mask);
  return mask;
}

static sigset_t pending() {
  sigset_t set = 0x55;
  sigpending(&set);
  return set;
}

static void block(sigset_t set) {
  pthread_sigmask(SIG_BLOCK, &set, NULL);
}

static void unblock(sigset_t set) {
  pthread_sigmask(SIG_UNBLOCK, &set, NULL);
}

#define ONE sigmask(SIGUSR1)
#define TWO sigmask(SIGUSR2)

static void begin() {
  sigset_t none = 0;
  main_thread = pthread_self();
  pthread_sigmask(SIG_SETMASK, &none, NULL);
  set_action(SIGUSR1, record, 0, 0);
  set_action(SIGUSR2, record, 0, 0);
  set_action(SIGPIPE, record, 0, 0);
  count = 0;
}

API int blocked_signals() {
  sigset_t set = ONE | TWO, old = 0x55;
  begin();
  CHECK(mask_of_thread() == 0 && pending() == 0);
  EXPECT(0, pthread_sigmask(SIG_BLOCK, &set, &old));
  CHECK(old == 0 && mask_of_thread() == (ONE | TWO));
  raise(SIGUSR1);
  raise(SIGUSR2);
  raise(SIGUSR1);
  CHECK(pending() == (ONE | TWO) && NOTHING);
  set = ONE;
  EXPECT(0, pthread_sigmask(SIG_SETMASK, &set, &old)); // the other signal goes on waiting
  CHECK(old == (ONE | TWO) && recorded(1, MAIN(SIGUSR2), 0) && pending() == ONE);
  unblock(ONE);
  CHECK(recorded(1, MAIN(SIGUSR1), 0) && pending() == 0 && mask_of_thread() == 0);

  // The handler of the second interrupts that of the first, unless that one blocks it
  block(ONE | TWO);
  raise(SIGUSR1);
  raise(SIGUSR2);
  unblock(ONE | TWO);
  CHECK(recorded(2, MAIN(SIGUSR2), MAIN(SIGUSR1)));
  set_action(SIGUSR1, record, 0, TWO);
  block(ONE | TWO);
  raise(SIGUSR1);
  raise(SIGUSR2);
  unblock(ONE | TWO);
  CHECK(recorded(2, MAIN(SIGUSR1), MAIN(SIGUSR2)) && mask_of_thread() == 0);

  set = -1;
  EXPECT(0, pthread_sigmask(SIG_SETMASK, &set, NULL));
  CHECK(mask_of_thread() == ~(sigmask(SIGKILL) | sigmask(SIGSTOP)));
  EXPECT(EINVAL, pthread_sigmask(77, &set, NULL));
  EXPECT(0, pthread_sigmask(77, NULL, &old));
  EXPECT(-EINVAL, sigprocmask(77, &set, NULL));
  set = 0;
  EXPECT(0, sigprocmask(SIG_SETMASK, &set, &old));
  CHECK(old == ~(sigmask(SIGKILL) | sigmask(SIGSTOP)) && mask_of_thread() == 0);
  return 0;
}

API int ignored_signals() {
  sigset_t common = sigmask(SIGCHLD) | sigmask(SIGWINCH) | sigmask(SIGURG) | sigmask(SIGIO) | sigmask(SIGINFO);
  begin();
  block(ONE | common | sigmask(SIGCONT));
  raise(SIGCHLD);
  raise(SIGWINCH);
  raise(SIGURG);
  raise(SIGIO);
  raise(SIGINFO);
  CHECK(pending() == 0);
  raise(SIGCONT);
  raise(SIGUSR1);
  CHECK(pending() == (ONE | sigmask(SIGCONT)));
  signal(SIGUSR1, SIG_IGN); // which takes it away
  CHECK(pending() == sigmask(SIGCONT));
  raise(SIGUSR1);
  CHECK(pending() == sigmask(SIGCONT));
  set_action(SIGUSR1, record, 0, 0);
  set_action(SIGCHLD, record, 0, 0);
  raise(SIGCHLD);
  CHECK(pending() == (sigmask(SIGCHLD) | sigmask(SIGCONT)));
  signal(SIGCHLD, SIG_DFL);
  CHECK(pending() == sigmask(SIGCONT));
  unblock(-1);
  CHECK(pending() == 0 && NOTHING);
  raise(SIGCHLD);
  raise(SIGCONT);
  CHECK(NOTHING);
  return 0;
}

static siginfo_t handled_info;
static sigset_t mask_in_handler;

static void record_info(int signum, siginfo_t *info, void *context) {
  handled_info = *info;
  mask_in_handler = mask_of_thread();
  record(signum);
}

API int handler_masks() {
  struct sigaction action = {.sa_sigaction = record_info, .sa_flags = SA_SIGINFO, .sa_mask = TWO}, old;
  begin();
  sigaction(SIGUSR1, &action, NULL);
  block(sigmask(SIGTERM));
  EXPECT(0, kill(getpid(), SIGUSR1));
  CHECK(recorded(1, MAIN(SIGUSR1), 0) && mask_in_handler == (ONE | TWO | sigmask(SIGTERM)) && mask_of_thread() == sigmask(SIGTERM));
  CHECK(handled_info.si_signo == SIGUSR1 && handled_info.si_errno == 0 && handled_info.si_code == 0);
  CHECK(handled_info.si_pid == getpid() && handled_info.si_uid == getuid() && handled_info.si_status == SIGUSR1);

  action.sa_flags = SA_SIGINFO | SA_NODEFER | SA_RESETHAND;
  sigaction(SIGUSR1, &action, NULL);
  raise(SIGUSR1);
  CHECK(recorded(1, MAIN(SIGUSR1), 0) && mask_in_handler == (TWO | sigmask(SIGTERM)));
  EXPECT(0, sigaction(SIGUSR1, NULL, &old));
  CHECK(old.sa_handler == SIG_DFL && old.sa_flags == 0 && old.sa_mask == TWO);
  return 0;
}

static void *kill_process(void *signum) {
  unblock(-1);
  kill(getpid(), (int) (long) signum);
  usleep(20000);
  return NULL;
}

static void *write_closed(void *arg) {
  int fds[2];
  unblock(-1);
  pipe(fds);
  close(fds[0]);
  *(long *) arg = CALL(write(fds[1], "x", 1));
  usleep(20000);
  close(fds[1]);
  return NULL;
}

static void *get_mask(void *mask) {
  usleep(20000);
  *(sigset_t *) mask = mask_of_thread();
  return NULL;
}

static void *do_nothing(void *arg) {
  return arg;
}

// Which thread takes a signal of the process
API int threads_of_signals() {
  pthread_t thread;
  sigset_t set, mask;
  long result = 0;
  begin();
  pthread_create(&thread, NULL, kill_process, (void *) SIGUSR1);
  pthread_join(thread, NULL);
  CHECK(recorded(1, MAIN(SIGUSR1), 0));
  pthread_create(&thread, NULL, write_closed, &result);
  pthread_join(thread, NULL);
  CHECK(result == -EPIPE && recorded(1, MAIN(SIGPIPE), 0));
  block(ONE);
  pthread_create(&thread, NULL, kill_process, (void *) SIGUSR1);
  pthread_join(thread, NULL);
  CHECK(recorded(1, OTHER(SIGUSR1), 0) && pending() == 0);
  EXPECT(0, kill(getpid(), SIGUSR1));
  CHECK(NOTHING && pending() == ONE);
  unblock(ONE);
  CHECK(recorded(1, MAIN(SIGUSR1), 0));

  // A thread starts with the mask of the one that creates it. sigprocmask changes that of all, pthread_sigmask only its own
  block(ONE);
  pthread_create(&thread, NULL, get_mask, &mask);
  set = TWO;
  sigprocmask(SIG_BLOCK, &set, NULL);
  pthread_join(thread, NULL);
  CHECK(mask == (ONE | TWO));
  pthread_create(&thread, NULL, get_mask, &mask);
  unblock(ONE | TWO);
  pthread_join(thread, NULL);
  CHECK(mask == (ONE | TWO) && mask_of_thread() == 0);

  pthread_create(&thread, NULL, do_nothing, NULL);
  EXPECT(0, pthread_kill(main_thread, 0));
  EXPECT(EINVAL, pthread_kill(main_thread, 32));
  usleep(20000);
  EXPECT(ESRCH, pthread_kill(thread, SIGUSR1));
  pthread_join(thread, NULL);
  EXPECT(0, kill(getpid(), 0));
  EXPECT(-EINVAL, kill(getpid(), 32));
  CHECK(NOTHING);
  return 0;
}

static void wait_for_release(void *arg) {
  dispatch_semaphore_t *semaphores = arg;
  dispatch_semaphore_signal(semaphores[0]);
  dispatch_semaphore_wait(semaphores[1], DISPATCH_TIME_FOREVER);
}

// The threads of queues take none
API int workers_take_no_signals() {
  dispatch_semaphore_t semaphores[] = {dispatch_semaphore_create(0), dispatch_semaphore_create(0)};
  dispatch_queue_t queue = dispatch_queue_create("signals", NULL);
  begin();
  dispatch_async_f(queue, semaphores, wait_for_release);
  dispatch_semaphore_wait(semaphores[0], DISPATCH_TIME_FOREVER);
  block(ONE);
  EXPECT(0, kill(getpid(), SIGUSR1));
  dispatch_semaphore_signal(semaphores[1]);
  dispatch_sync_f(queue, NULL, (dispatch_function_t) do_nothing);
  CHECK(NOTHING && pending() == ONE);
  unblock(ONE);
  CHECK(recorded(1, MAIN(SIGUSR1), 0));
  return 0;
}

static volatile int waited; // what a sigwait gave

static void *wait_for_one(void *arg) {
  sigset_t set = ONE;
  int signum = 0;
  int result = sigwait(&set, &signum);
  waited = result == 0 ? signum : -result;
  return arg;
}

API int waits_for_signals() {
  pthread_t thread;
  sigset_t set = 0;
  struct action action;
  int signum = 0;
  begin();
  EXPECT(EINVAL, sigwait(&set, &signum));
  block(ONE | TWO);
  raise(SIGUSR2);
  raise(SIGUSR1);
  set = ONE | TWO;
  CHECK(sigwait(&set, &signum) == 0 && signum == SIGUSR1 && pending() == TWO);
  CHECK(sigwait(&set, &signum) == 0 && signum == SIGUSR2 && pending() == 0);

  // Another thread takes one of the process that the main thread blocks, or has taken but not handled
  unblock(TWO);
  pthread_create(&thread, NULL, wait_for_one, NULL);
  usleep(20000);
  EXPECT(0, kill(getpid(), SIGUSR1));
  pthread_join(thread, NULL);
  CHECK(waited == SIGUSR1 && pending() == 0);
  raise(SIGUSR1);
  pthread_create(&thread, NULL, wait_for_one, NULL);
  pthread_join(thread, NULL);
  CHECK(waited == SIGUSR1 && pending() == 0 && NOTHING);

  // The handler of another signal runs after the wait
  pthread_create(&thread, NULL, wait_for_one, NULL);
  usleep(20000);
  pthread_kill(thread, SIGUSR2);
  usleep(20000);
  CHECK(NOTHING);
  pthread_kill(thread, SIGUSR1);
  pthread_join(thread, NULL);
  CHECK(waited == SIGUSR1 && recorded(1, OTHER(SIGUSR2), 0));

  // Also a signal that is not blocked is not handled
  unblock(ONE);
  set = ONE;
  later(&action, do_kill, 0, SIGUSR1);
  CHECK(sigwait(&set, &signum) == 0 && signum == SIGUSR1 && NOTHING && mask_of_thread() == 0);
  finish(&action);
  return 0;
}

API int suspends() {
  sigset_t set = 0;
  struct action action;
  begin();
  set_action(SIGUSR1, record, SA_RESTART, 0);
  block(ONE);
  raise(SIGUSR1);
  EXPECT(-EINTR, sigsuspend(&set)); // at once
  CHECK(recorded(1, MAIN(SIGUSR1), 0) && mask_of_thread() == ONE);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, sigsuspend(&set));
  CHECK(recorded(1, MAIN(SIGUSR1), 0) && mask_of_thread() == ONE);
  finish(&action);
  unblock(ONE);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, pause());
  CHECK(recorded(1, MAIN(SIGUSR1), 0));
  finish(&action);
  return 0;
}

API int masked_selects() {
  int fds[2];
  fd_set input;
  sigset_t none = 0, both = ONE | TWO;
  struct timespec now = {0}, time = {.tv_nsec = 50000000};
  struct action action;
  long result;
  begin();
  pipe(fds);
  FD_ZERO(&input);
  FD_SET(fds[0], &input);
  EXPECT(0, pselect(fds[0] + 1, &input, NULL, NULL, &now, NULL));
  FD_SET(fds[0], &input);
  long start = millis();
  EXPECT(0, pselect(fds[0] + 1, &input, NULL, NULL, &time, NULL));
  CHECK(millis() - start >= 45);

  // A signal that only the call lets through ends it
  block(ONE);
  FD_SET(fds[0], &input);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, pselect(fds[0] + 1, &input, NULL, NULL, NULL, &none));
  CHECK(recorded(1, MAIN(SIGUSR1), 0) && mask_of_thread() == ONE);
  finish(&action);

  // The library of iOS 7 changes the mask before it waits, so one that waits already is handled too early to end the call
  raise(SIGUSR1);
  FD_SET(fds[0], &input);
  result = CALL(pselect(fds[0] + 1, &input, NULL, NULL, &time, &none));
  CHECK(result == -EINTR || result == 0);
  CHECK(recorded(1, MAIN(SIGUSR1), 0) && mask_of_thread() == ONE && pending() == 0);

  // One that only the call blocks comes after it
  unblock(ONE);
  FD_SET(fds[0], &input);
  later(&action, do_kill_and_write, fds[1], SIGUSR2);
  EXPECT(1, pselect(fds[0] + 1, &input, NULL, NULL, NULL, &both));
  CHECK(FD_ISSET(fds[0], &input) && recorded(1, MAIN(SIGUSR2), 0) && mask_of_thread() == 0);
  finish(&action);
  close_both(fds);
  return 0;
}

static sigjmp_buf before_abort;

static void leave_abort(int signum) {
  record(signum);
  siglongjmp(before_abort, 1);
}

// abort calls the handler, which is the way to survive it
API int handled_abort() {
  begin();
  set_action(SIGABRT, leave_abort, 0, 0);
  if (sigsetjmp(before_abort, 1) == 0) {
    abort();
  }
  CHECK(recorded(1, MAIN(SIGABRT), 0));
  CHECK((mask_of_thread() & sigmask(SIGABRT)) == 0);
  set_action(SIGABRT, SIG_DFL, 0, 0);
  return 0;
}

// The same by a library that tells why, as libobjc does it since iOS 10. The function for it came later than the call
API int abort_with_reason_of_library() {
  uint32_t payload = 0x04030201;
  return syscall(SYS_abort_with_payload, 8, 0x5ull, &payload, sizeof(payload), "a reason", 0ull);
}

API int handled_reason() {
  begin();
  set_action(SIGABRT, leave_abort, 0, 0);
  if (sigsetjmp(before_abort, 1) == 0) {
    return abort_with_reason_of_library();
  }
  CHECK(recorded(1, MAIN(SIGABRT), 0));
  set_action(SIGABRT, SIG_DFL, 0, 0);
  EXPECT(-ESRCH, syscall(SYS_terminate_with_payload, 1, 8, 0ull, NULL, 0, NULL, 0ull)); // another process
  return 0;
}

API int terminate_with_reason() {
  return syscall(SYS_terminate_with_payload, getpid(), 8, 0x5ull, NULL, 0, NULL, 0ull);
}

// Where a library of Apple leaves the reason for the report of a crash
__attribute__((section("__DATA,__crash_info"))) static struct {
  uint64_t version;
  const char *message, *signature;
  uint64_t backtrace;
  const char *message2;
  uint64_t thread, dialog_mode, abort_cause;
} volatile crash_info = {5};

API int abort_with_message() {
  crash_info.message = "a first message\n";
  crash_info.message2 = "and a second";
  abort();
}
