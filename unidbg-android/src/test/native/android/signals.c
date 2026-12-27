// Sends signals to the process itself, for SignalsTest: each function returns what Linux gives.
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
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

// What the kernel takes, which the C library fills in for sigaction. 32-bit code has an older call for that as well.
struct kernel_action {
  void *handler;
  unsigned long flags;
  void *restorer;
  unsigned long mask[8 / sizeof(long)];
};

static uint64_t get_mask(const struct kernel_action *action) {
  uint64_t set;
  memcpy(&set, action->mask, sizeof(set));
  return set;
}

long real_time_action() {
  const int signo = 40;
  const uint64_t set = 1ULL << (50 - 1) | 1ULL << (SIGUSR1 - 1);
  struct kernel_action action, old;
  memset(&action, 0, sizeof(action));
  action.handler = info_handler;
  action.flags = SA_SIGINFO | SA_RESTART;
  memcpy(action.mask, &set, sizeof(set));
  long result = syscall(__NR_rt_sigaction, signo, &action, NULL, 8) == 0;
  memset(&old, 0xff, sizeof(old));
  result = result * 10 + (syscall(__NR_rt_sigaction, signo, NULL, &old, 8) == 0 && old.handler == info_handler && old.flags == action.flags && get_mask(&old) == set);
  handled = 0;
  result = result * 10 + (queue(signo, 7) == 0 && handled == signo && received.si_value.sival_int == 7);
  action.handler = SIG_DFL;
  action.flags = 0;
  memset(action.mask, 0, sizeof(action.mask));
  syscall(__NR_rt_sigaction, signo, &action, &old, 8);
  result = result * 10 + (old.handler == info_handler && syscall(__NR_rt_sigaction, signo, NULL, &old, 8) == 0 && old.handler == SIG_DFL && old.flags == 0 && get_mask(&old) == 0);
  result = result * 10 + (error(syscall(__NR_rt_sigaction, signo, &action, NULL, 4)) == EINVAL);
  result = result * 10 + (error(syscall(__NR_rt_sigaction, 65, &action, NULL, 8)) == EINVAL && error(syscall(__NR_rt_sigaction, 0, NULL, &old, 8)) == EINVAL);
  return result * 10 + (error(syscall(__NR_rt_sigaction, SIGKILL, &action, NULL, 8)) == EINVAL && syscall(__NR_rt_sigaction, SIGKILL, NULL, &old, 8) == 0);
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

// A signal that waits is gone once it is ignored, also when it has a handler again.
long ignored_while_blocked() {
  handle(SIGUSR1, handler);
  mask(SIG_BLOCK, SIGUSR1);
  kill(getpid(), SIGUSR1);
  raise(SIGUSR1);
  int waiting = pending(SIGUSR1);
  handle(SIGUSR1, SIG_IGN);
  int after = pending(SIGUSR1);
  handle(SIGUSR1, handler);
  mask(SIG_UNBLOCK, SIGUSR1);
  return 1000 + waiting * 100 + after * 10 + handled;
}

static volatile long order;

static void in_order(int signo) {
  order = order * 100 + signo;
}

// The handler of the second signal interrupts that of the first, unless that one blocks it.
long unblocked_together() {
  struct sigaction action;
  sigset_t both;
  long result = 0;
  sigemptyset(&both);
  sigaddset(&both, SIGUSR1);
  sigaddset(&both, SIGUSR2);
  handle(SIGUSR2, in_order);
  for (int blocks = 0; blocks < 2; blocks++) {
    memset(&action, 0, sizeof(action));
    action.sa_handler = in_order;
    if (blocks) {
      sigaddset(&action.sa_mask, SIGUSR2);
    }
    sigaction(SIGUSR1, &action, NULL);
    order = 0;
    sigprocmask(SIG_BLOCK, &both, NULL);
    kill(getpid(), SIGUSR1);
    kill(getpid(), SIGUSR2);
    sigprocmask(SIG_UNBLOCK, &both, NULL);
    result = result * 10000 + order;
  }
  return result;
}

static volatile int ended_thread;

static void *ends(void *arg) {
  ended_thread = syscall(__NR_gettid);
  return NULL;
}

long kill_ended_thread() {
  pthread_t id;
  pthread_create(&id, NULL, ends, NULL);
  pthread_join(id, NULL);
  usleep(1000);
  long sent = error(syscall(__NR_tgkill, getpid(), ended_thread, SIGUSR1));
  return sent * 10 + error(syscall(__NR_tgkill, getpid(), ended_thread, 0));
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

static volatile int handler_thread;

static void thread_handler(int signo) {
  handled++;
  handler_thread = syscall(__NR_gettid);
}

static void *kills(void *arg) {
  kill(getpid(), SIGUSR1);
  return NULL;
}

// The main thread handles what is for the process, also when another one sends it.
long kill_from_thread() {
  handle(SIGUSR1, thread_handler);
  pthread_t id;
  pthread_create(&id, NULL, kills, NULL);
  for (int i = 0; i < 1000 && !handled; i++) {
    usleep(1000);
  }
  pthread_join(id, NULL);
  return handled * 10 + (handler_thread == getpid());
}

static uint64_t all_but(int signo) {
  return ~(1ULL << (signo - 1));
}

static int waits_with_mask(int call, int fd, uint64_t set, int millis) {
  struct timespec timeout = {millis / 1000, millis % 1000 * 1000000L};
  if (call == 0) {
    struct pollfd file = {fd, POLLIN, 0};
    return syscall(__NR_ppoll, &file, 1, &timeout, &set, sizeof(set));
  }
  if (call == 1) {
    fd_set files;
    FD_ZERO(&files);
    FD_SET(fd, &files);
    struct {
      uint64_t *set;
      size_t size;
    } mask = {&set, sizeof(set)};
    return syscall(__NR_pselect6, fd + 1, &files, NULL, NULL, &timeout, &mask);
  }
  int epoll = epoll_create(1);
  struct epoll_event event = {EPOLLIN}, ready;
  epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event);
  int result = syscall(__NR_epoll_pwait, epoll, &ready, 1, millis, &set, sizeof(set));
  int code = errno;
  close(epoll);
  errno = code;
  return result;
}

// The signal is blocked but for the wait, which it ends at once, or not at all when a file is ready.
static long wait_unblocks(int call) {
  handle(SIGUSR1, handler);
  mask(SIG_BLOCK, SIGUSR1);
  int fds[2];
  pipe(fds);
  kill(getpid(), SIGUSR1);
  write(fds[1], "a", 1);
  int ready = waits_with_mask(call, fds[0], all_but(SIGUSR1), 5000);
  int before = handled;
  char data;
  read(fds[0], &data, 1);
  int interrupted = waits_with_mask(call, fds[0], all_but(SIGUSR1), 5000) == -1 && errno == EINTR;
  int once = handled == SIGUSR1;
  kill(getpid(), SIGUSR1);
  int blocked = handled == SIGUSR1 && pending(SIGUSR1);
  mask(SIG_UNBLOCK, SIGUSR1);
  close(fds[0]);
  close(fds[1]);
  return ready * 100000 + before * 10000 + interrupted * 1000 + once * 100 + blocked * 10 + (handled == 2 * SIGUSR1);
}

long poll_unblocks() {
  return wait_unblocks(0);
}

long select_unblocks() {
  return wait_unblocks(1);
}

long epoll_unblocks() {
  return wait_unblocks(2);
}

// The signal is blocked during the wait only, and comes after it.
static long wait_blocks(int call) {
  handle(SIGUSR1, handler);
  int fds[2];
  pipe(fds);
  main_thread = pthread_self();
  pthread_t id;
  pthread_create(&id, NULL, interrupts, NULL);
  int result = waits_with_mask(call, fds[0], 1ULL << (SIGUSR1 - 1), 100);
  int after = handled == SIGUSR1;
  pthread_join(id, NULL);
  int waiting = pending(SIGUSR1);
  close(fds[0]);
  close(fds[1]);
  return 1000 + result * 100 + after * 10 + waiting;
}

long poll_blocks() {
  return wait_blocks(0);
}

long select_blocks() {
  return wait_blocks(1);
}

long epoll_blocks() {
  return wait_blocks(2);
}

static sigjmp_buf jump;

static void jump_handler(int signo) {
  handled++;
  siglongjmp(jump, handled);
}

// The handler does not return, what follows is no longer part of it.
long jump_from_handler() {
  handle(SIGUSR1, jump_handler);
  volatile int before = 0, after = 0;
  int jumped = sigsetjmp(jump, 1);
  if (jumped < 3) {
    before++;
    kill(getpid(), SIGUSR1);
    after++;
  }
  sigset_t set;
  sigprocmask(SIG_BLOCK, NULL, &set);
  return jumped * 1000 + before * 100 + after * 10 + sigismember(&set, SIGUSR1);
}

static void *jumps(void *arg) {
  int jumped = sigsetjmp(jump, 1);
  if (jumped == 0) {
    pthread_kill(pthread_self(), SIGUSR1);
    return NULL;
  }
  usleep(10000);
  return (void *) (long) jumped;
}

long jump_in_thread() {
  handle(SIGUSR1, jump_handler);
  pthread_t id;
  pthread_create(&id, NULL, jumps, NULL);
  void *result = NULL;
  pthread_join(id, &result);
  return (long) result * 10 + handled;
}

static void jumping_back(int signo) {
  siglongjmp(jump, 1);
}

static void jumped_to(int signo) {
  handled++;
  if (sigsetjmp(jump, 1) == 0) {
    raise(SIGUSR2);
    handled += 100;
  }
}

// It returns as any other handler then.
long jump_to_handler() {
  handle(SIGUSR2, jumping_back);
  handle(SIGUSR1, jumped_to);
  raise(SIGUSR1);
  raise(SIGUSR1);
  sigset_t set;
  sigprocmask(SIG_BLOCK, NULL, &set);
  return handled * 100 + sigismember(&set, SIGUSR1) * 10 + sigismember(&set, SIGUSR2);
}
