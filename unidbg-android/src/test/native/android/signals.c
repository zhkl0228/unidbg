// Sends signals to the process itself, for SignalsTest: each function returns what Linux gives.
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define NO_PROCESS 999999

static volatile int handled;
static siginfo_t received;

static void handler(int signo) {
  handled += signo;
}

static void info_handler(int signo, siginfo_t *info, void *context) {
  handled += signo;
  received = *info;
}

static void handle(int signo, void (*function)(int)) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = function;
  sigaction(signo, &action, NULL);
  handled = 0;
}

static void handle_info(int signo) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = info_handler;
  action.sa_flags = SA_SIGINFO;
  sigaction(signo, &action, NULL);
  handled = 0;
  memset(&received, 0, sizeof(received));
}

static void mask(int how, int signo) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, signo);
  sigprocmask(how, &set, NULL);
}

static int pending(int signo) {
  sigset_t set;
  sigemptyset(&set);
  sigpending(&set);
  return sigismember(&set, signo);
}

static int error(int result) {
  return result == -1 ? errno : result;
}

// These two are not in the libc of API 19.
static int queue(int signo, int value) {
  siginfo_t info;
  memset(&info, 0, sizeof(info));
  info.si_code = SI_QUEUE;
  info.si_pid = getpid();
  info.si_value.sival_int = value;
  return syscall(__NR_rt_sigqueueinfo, getpid(), signo, &info);
}

static int wait_for(int signo, siginfo_t *info, int millis) {
  uint64_t set = 1ULL << (signo - 1);
  struct timespec timeout = {millis / 1000, millis % 1000 * 1000000L};
  return syscall(__NR_rt_sigtimedwait, &set, info, millis < 0 ? NULL : &timeout, sizeof(set));
}

// Asking for the action does not change it.
long query_action() {
  handle(SIGUSR1, handler);
  struct sigaction old;
  memset(&old, 0, sizeof(old));
  int result = sigaction(SIGUSR1, NULL, &old);
  kill(getpid(), SIGUSR1);
  return handled * 100 + (old.sa_handler == handler) * 10 + result;
}

long old_action() {
  struct sigaction action, old;
  memset(&action, 0, sizeof(action));
  action.sa_handler = handler;
  action.sa_flags = SA_RESTART;
  sigaddset(&action.sa_mask, SIGTERM);
  sigaction(SIGUSR2, &action, NULL);
  action.sa_handler = SIG_IGN;
  action.sa_flags = 0;
  sigemptyset(&action.sa_mask);
  sigaction(SIGUSR2, &action, &old);
  long result = (old.sa_handler == handler) * 100 + ((old.sa_flags & SA_RESTART) != 0) * 10 + sigismember(&old.sa_mask, SIGTERM);
  sigaction(SIGUSR2, NULL, &old);
  return result * 10 + (old.sa_handler == SIG_IGN);
}

long ignored() {
  handle(SIGUSR1, SIG_IGN);
  int sent = kill(getpid(), SIGUSR1);
  int raised = raise(SIGUSR1);
  return 1000 + sent * 10 + raised;
}

// SIGCHLD does nothing by default.
long back_to_default() {
  handle(SIGCHLD, handler);
  handle(SIGCHLD, SIG_DFL);
  int sent = kill(getpid(), SIGCHLD);
  int raised = raise(SIGCHLD);
  return 1000 + sent * 10 + raised;
}

long no_process() {
  long sent = error(kill(NO_PROCESS, SIGUSR1));
  long probed = error(kill(NO_PROCESS, 0));
  long group = error(kill(-NO_PROCESS, SIGUSR1));
  return sent * 10000 + probed * 100 + group;
}

long process_group() {
  handle(SIGUSR1, handler);
  int own = kill(getpid(), 0);
  int sent = kill(getpid(), SIGUSR1);
  return handled * 100 + own * 10 + sent;
}

long bad_signals() {
  struct sigaction action, old;
  memset(&action, 0, sizeof(action));
  action.sa_handler = handler;
  long sent = error(kill(getpid(), 65));
  long kill_action = error(sigaction(SIGKILL, &action, NULL));
  memset(&old, 0xff, sizeof(old));
  long kill_query = error(sigaction(SIGKILL, NULL, &old));
  return sent * 100000 + kill_action * 1000 + kill_query * 10 + (old.sa_handler == SIG_DFL);
}

// Sent twice while blocked, handled once afterwards.
long blocked() {
  handle(SIGUSR1, handler);
  mask(SIG_BLOCK, SIGUSR1);
  kill(getpid(), SIGUSR1);
  kill(getpid(), SIGUSR1);
  int before = handled;
  int waiting = pending(SIGUSR1);
  mask(SIG_UNBLOCK, SIGUSR1);
  return handled * 1000 + before * 100 + waiting * 10 + pending(SIGUSR1);
}

long blocked_raise() {
  handle(SIGUSR1, handler);
  mask(SIG_BLOCK, SIGUSR1);
  raise(SIGUSR1);
  int before = handled;
  int waiting = pending(SIGUSR1);
  mask(SIG_UNBLOCK, SIGUSR1);
  return handled * 1000 + before * 100 + waiting * 10 + pending(SIGUSR1);
}

// A new mask leaves what is pending.
long blocked_with_another() {
  handle(SIGUSR1, handler);
  mask(SIG_BLOCK, SIGUSR1);
  kill(getpid(), SIGUSR1);
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  sigaddset(&set, SIGUSR2);
  sigprocmask(SIG_SETMASK, &set, NULL);
  int waiting = pending(SIGUSR1);
  sigemptyset(&set);
  sigprocmask(SIG_SETMASK, &set, NULL);
  return handled * 10 + waiting;
}

// A blocked signal waits without a handler too, for sigwait to take it.
long blocked_without_handler() {
  handle(SIGUSR2, SIG_DFL);
  mask(SIG_BLOCK, SIGUSR2);
  kill(getpid(), SIGUSR2);
  int waiting = pending(SIGUSR2);
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR2);
  int signo = 0;
  int result = waiting ? sigwait(&set, &signo) : 0;
  int after = pending(SIGUSR2);
  mask(SIG_UNBLOCK, SIGUSR2);
  return signo * 1000 + result * 100 + waiting * 10 + after;
}

long kill_info() {
  handle_info(SIGUSR1);
  kill(getpid(), SIGUSR1);
  return received.si_signo * 1000 + (received.si_code == SI_USER) * 100 + (received.si_pid == getpid()) * 10 + (received.si_uid == getuid());
}

long raise_info() {
  handle_info(SIGUSR1);
  raise(SIGUSR1);
  return received.si_signo * 1000 + (received.si_code == SI_TKILL) * 100 + (received.si_pid == getpid()) * 10 + (received.si_uid == getuid());
}

// The handler does not interrupt itself.
static volatile int depth, deepest, runs;

static void nested_handler(int signo) {
  depth++;
  if (depth > deepest) {
    deepest = depth;
  }
  if (runs++ == 0) {
    raise(signo);
  }
  depth--;
}

long nested() {
  handle(SIGUSR1, nested_handler);
  depth = deepest = runs = 0;
  raise(SIGUSR1);
  return runs * 10 + deepest;
}

long reset_handler() {
  struct sigaction action, old;
  memset(&action, 0, sizeof(action));
  action.sa_handler = handler;
  action.sa_flags = SA_RESETHAND;
  sigaction(SIGCHLD, &action, NULL);
  handled = 0;
  raise(SIGCHLD);
  raise(SIGCHLD);
  sigaction(SIGCHLD, NULL, &old);
  return handled * 10 + (old.sa_handler == SIG_DFL);
}

// The mask is back after the handler.
long mask_after_handler() {
  handle(SIGUSR1, handler);
  raise(SIGUSR1);
  sigset_t set;
  sigfillset(&set);
  sigprocmask(SIG_BLOCK, NULL, &set);
  return handled * 100 + sigismember(&set, SIGUSR1) * 10 + sigismember(&set, SIGUSR2);
}

// Another handler runs on top of the first.
static volatile long order;

static void second_handler(int signo) {
  order = order * 10 + 2;
}

static void first_handler(int signo) {
  order = order * 10 + 1;
  raise(SIGUSR2);
  order = order * 10 + 3;
}

long handler_in_handler() {
  handle(SIGUSR1, first_handler);
  handle(SIGUSR2, second_handler);
  order = 0;
  raise(SIGUSR1);
  return order;
}

long queued_value() {
  handle_info(SIGUSR1);
  mask(SIG_BLOCK, SIGUSR1);
  queue(SIGUSR1, 57);
  mask(SIG_UNBLOCK, SIGUSR1);
  return received.si_signo * 1000 + (received.si_code == SI_QUEUE) * 100 + received.si_value.sival_int;
}

// Of a real-time signal each one is kept.
long real_time() {
  siginfo_t info;
  uint64_t set = 1ULL << 39;
  syscall(__NR_rt_sigprocmask, SIG_BLOCK, &set, NULL, sizeof(set));
  queue(40, 4);
  queue(40, 5);
  long result = wait_for(40, &info, 0) == 40 ? info.si_value.sival_int : 0;
  result = result * 10 + (wait_for(40, &info, 0) == 40 ? info.si_value.sival_int : 0);
  return result * 100 + error(wait_for(40, &info, 0));
}

long wait_times_out() {
  mask(SIG_BLOCK, SIGUSR2);
  long at_once = error(wait_for(SIGUSR2, NULL, 0));
  long later = error(wait_for(SIGUSR2, NULL, 20));
  return at_once * 100 + later;
}

static void *waits(void *arg) {
  siginfo_t info;
  memset(&info, 0, sizeof(info));
  long signo = wait_for(SIGUSR2, &info, -1);
  return (void *) (signo * 100 + info.si_value.sival_int);
}

// The usual way: all threads block the signal, which the new one inherits, and one waits for it.
long wait_in_thread() {
  mask(SIG_BLOCK, SIGUSR2);
  pthread_t id;
  pthread_create(&id, NULL, waits, NULL);
  usleep(20000);
  queue(SIGUSR2, 21);
  void *result;
  pthread_join(id, &result);
  return (long) result * 10 + pending(SIGUSR2);
}

// It waits for the process until a thread takes it.
long wait_in_later_thread() {
  mask(SIG_BLOCK, SIGUSR2);
  queue(SIGUSR2, 22);
  int before = pending(SIGUSR2);
  pthread_t id;
  pthread_create(&id, NULL, waits, NULL);
  void *result;
  pthread_join(id, &result);
  return (long) result * 100 + before * 10 + pending(SIGUSR2);
}

static pthread_t main_thread;

static void *interrupts(void *arg) {
  usleep(20000);
  pthread_kill(main_thread, SIGUSR1);
  return NULL;
}

long wait_interrupted() {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = handler;
  action.sa_flags = SA_RESTART;
  sigaction(SIGUSR1, &action, NULL);
  handled = 0;
  mask(SIG_BLOCK, SIGUSR2);
  main_thread = pthread_self();
  pthread_t id;
  pthread_create(&id, NULL, interrupts, NULL);
  long result = error(wait_for(SIGUSR2, NULL, -1));
  pthread_join(id, NULL);
  return result * 100 + handled;
}
