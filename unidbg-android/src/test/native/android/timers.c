// Timers that send signals, for TimersTest: each function returns what Linux gives.
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef SIGEV_THREAD_ID
#define SIGEV_THREAD_ID 4
#endif
#ifndef sigev_notify_thread_id
#define sigev_notify_thread_id _sigev_un._tid
#endif

#define MILLIS 1000000LL

static volatile int handled;
static volatile int handler_thread;
static siginfo_t received;

static int thread_id() {
  return syscall(__NR_gettid);
}

static void handler(int signo, siginfo_t *info, void *context) {
  handled++;
  handler_thread = thread_id();
  received = *info;
}

static void handle(int signo, int flags) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = handler;
  action.sa_flags = SA_SIGINFO | flags;
  sigaction(signo, &action, NULL);
  handled = 0;
  handler_thread = 0;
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

static long error(long result) {
  return result == -1 ? errno : result;
}

static struct timespec to_timespec(long long nanos) {
  struct timespec time = {nanos / 1000000000, nanos % 1000000000};
  return time;
}

static long long to_nanos(struct timespec time) {
  return time.tv_sec * 1000000000LL + time.tv_nsec;
}

static long long now(clockid_t clock) {
  struct timespec time;
  clock_gettime(clock, &time);
  return to_nanos(time);
}

// Sleeps that long whatever signals come.
static void sleep_nanos(long long nanos) {
  struct timespec time = to_timespec(nanos);
  while (nanosleep(&time, &time) == -1) {
  }
}

// Sleeps until the handler ran that often, for 10 s at most.
static int wait_handled(int count) {
  long long end = now(CLOCK_MONOTONIC) + 10000 * MILLIS;
  while (handled < count && now(CLOCK_MONOTONIC) < end) {
    struct timespec time = to_timespec(1000 * MILLIS);
    nanosleep(&time, NULL);
  }
  return handled >= count;
}

static long set_interval_timer(int which, int millis, int interval, struct itimerval *old) {
  struct itimerval value = {{interval / 1000, interval % 1000 * 1000}, {millis / 1000, millis % 1000 * 1000}};
  return setitimer(which, &value, old);
}

static long to_micros(struct timeval time) {
  return time.tv_sec * 1000000L + time.tv_usec;
}

// The number of a timer of the kernel, which the timer_t of a libc need not be.
static int create(clockid_t clock, int notify, int signo, int value) {
  struct sigevent event;
  memset(&event, 0, sizeof(event));
  event.sigev_notify = notify;
  event.sigev_signo = signo;
  event.sigev_value.sival_int = value;
  event.sigev_notify_thread_id = thread_id();
  int id = -1;
  return syscall(__NR_timer_create, clock, &event, &id) == -1 ? -errno : id;
}

static long set_time(int timer, int flags, long long nanos, long long interval, struct itimerspec *old) {
  struct itimerspec time = {to_timespec(interval), to_timespec(nanos)};
  return syscall(__NR_timer_settime, timer, flags, &time, old);
}

static long long remaining(int timer) {
  struct itimerspec time;
  return syscall(__NR_timer_gettime, timer, &time) == -1 ? -errno : to_nanos(time.it_value);
}

static long delete(int timer) {
  return syscall(__NR_timer_delete, timer);
}

static int wait_for(int signo, siginfo_t *info, int millis) {
  uint64_t set = 1ULL << (signo - 1);
  struct timespec timeout = to_timespec(millis * MILLIS);
  return syscall(__NR_rt_sigtimedwait, &set, info, millis < 0 ? NULL : &timeout, sizeof(set));
}

long real_timer() {
  handle(SIGALRM, 0);
  long long start = now(CLOCK_MONOTONIC);
  long set = set_interval_timer(ITIMER_REAL, 30, 0, NULL);
  struct timespec time = to_timespec(5000 * MILLIS), rest = {0, 0};
  int interrupted = nanosleep(&time, &rest) == -1 && errno == EINTR;
  long long elapsed = now(CLOCK_MONOTONIC) - start;
  long long left = to_nanos(rest);
  struct itimerval value;
  long get = getitimer(ITIMER_REAL, &value);
  int stopped = to_micros(value.it_value) == 0 && to_micros(value.it_interval) == 0;
  return handled * 1000000 + interrupted * 100000 + (elapsed >= 30 * MILLIS && elapsed < 2000 * MILLIS) * 10000 +
      (left > 3000 * MILLIS && left < 5000 * MILLIS) * 1000 + stopped * 100 + (set + get) * 10 + (handler_thread == thread_id());
}

// The kernel sends it, not a process.
long real_timer_info() {
  handle(SIGALRM, 0);
  set_interval_timer(ITIMER_REAL, 5, 0, NULL);
  int came = wait_handled(1);
  return came * 100000 + (received.si_signo == SIGALRM) * 10000 + received.si_code * 10 + (received.si_errno == 0 && received.si_pid == 0 && received.si_uid == 0);
}

long real_interval() {
  handle(SIGALRM, 0);
  long long start = now(CLOCK_MONOTONIC);
  set_interval_timer(ITIMER_REAL, 10, 20, NULL);
  int came = wait_handled(4);
  int in_time = now(CLOCK_MONOTONIC) - start >= 70 * MILLIS;
  struct itimerval value, old;
  getitimer(ITIMER_REAL, &value);
  int running = to_micros(value.it_value) > 0 && to_micros(value.it_value) <= 20000;
  set_interval_timer(ITIMER_REAL, 0, 0, &old);
  int same = to_micros(value.it_interval) == 20000 && to_micros(old.it_interval) == 20000 && to_micros(old.it_value) > 0;
  handled = 0;
  sleep_nanos(60 * MILLIS);
  return came * 10000 + in_time * 1000 + running * 100 + same * 10 + handled;
}

long alarms() {
  handle(SIGALRM, 0);
  long first = alarm(100);
  long second = alarm(50);
  long third = alarm(0);
  long fourth = alarm(0);
  return first + second * 10000 + third * 10 + fourth;
}

long bad_interval_timers() {
  struct itimerval value = {{0, 0}, {0, 1000000}};
  long too_long = error(setitimer(ITIMER_REAL, &value, NULL));
  value.it_value.tv_usec = 0;
  value.it_interval.tv_usec = -1;
  long negative = error(setitimer(ITIMER_REAL, &value, NULL));
  value.it_interval.tv_usec = 0;
  long which = error(setitimer(3, &value, NULL));
  long get = error(getitimer(-1, &value));
  return too_long * 1000000 + negative * 10000 + which * 100 + get;
}

// Without a new time it stops.
long stop_with_null() {
  handle(SIGALRM, 0);
  set_interval_timer(ITIMER_REAL, 10000, 0, NULL);
  struct itimerval old;
  long set = error(syscall(__NR_setitimer, ITIMER_REAL, NULL, &old));
  int had = to_micros(old.it_value) > 9000000;
  getitimer(ITIMER_REAL, &old);
  return had * 100 + set * 10 + (to_micros(old.it_value) == 0);
}

static volatile unsigned sum;
static volatile int thread_ready;

// Has the processor compute until the handler ran, for 10 s at most.
static int compute_until_handled(int count) {
  long long end = now(CLOCK_MONOTONIC) + 10000 * MILLIS;
  while (handled < count && now(CLOCK_MONOTONIC) < end) {
    for (int i = 0; i < 1000; i++) {
      sum += i * i;
    }
  }
  return handled >= count;
}

// That of the processor time does not go on while the process sleeps.
static long processor_timer(int which, int signo) {
  handle(signo, 0);
  set_interval_timer(which, 100, 50, NULL);
  sleep_nanos(200 * MILLIS);
  int slept = handled;
  int came = compute_until_handled(2);
  int info = received.si_signo == signo && received.si_code == SI_KERNEL;
  struct itimerval old;
  set_interval_timer(which, 0, 0, &old);
  return came * 1000 + slept * 100 + info * 10 + (to_micros(old.it_interval) / 1000 == 50);
}

long virtual_timer() {
  return processor_timer(ITIMER_VIRTUAL, SIGVTALRM);
}

long profile_timer() {
  return processor_timer(ITIMER_PROF, SIGPROF);
}

long processor_clocks() {
  long long process = now(CLOCK_PROCESS_CPUTIME_ID), thread = now(CLOCK_THREAD_CPUTIME_ID);
  sleep_nanos(300 * MILLIS);
  int stood = now(CLOCK_PROCESS_CPUTIME_ID) - process < 200 * MILLIS && now(CLOCK_THREAD_CPUTIME_ID) - thread < 200 * MILLIS;
  process = now(CLOCK_PROCESS_CPUTIME_ID);
  thread = now(CLOCK_THREAD_CPUTIME_ID);
  long long end = now(CLOCK_MONOTONIC) + 10000 * MILLIS;
  while (now(CLOCK_THREAD_CPUTIME_ID) - thread < 20 * MILLIS && now(CLOCK_MONOTONIC) < end) {
    sum++;
  }
  int went = now(CLOCK_PROCESS_CPUTIME_ID) - process >= 20 * MILLIS && now(CLOCK_THREAD_CPUTIME_ID) - thread >= 20 * MILLIS;
  int whole = now(CLOCK_THREAD_CPUTIME_ID) <= now(CLOCK_PROCESS_CPUTIME_ID);
  return stood * 100 + went * 10 + whole;
}

static volatile int clock_done;

static void *compute(void *clock) {
  long long end = now(CLOCK_MONOTONIC) + 10000 * MILLIS;
  while (now(CLOCK_THREAD_CPUTIME_ID) < 20 * MILLIS && now(CLOCK_MONOTONIC) < end) {
    sum++;
  }
  *(long long *) clock = now((~thread_id() << 3) | 6);
  thread_ready = thread_id();
  while (!clock_done) {
    sleep_nanos(1 * MILLIS);
  }
  return NULL;
}

// The clocks of pthread_getcpuclockid and clock_getcpuclockid have the id of the thread or the process in them.
long thread_clocks() {
  thread_ready = clock_done = 0;
  long long own = 0;
  pthread_t thread;
  pthread_create(&thread, NULL, compute, &own);
  while (!thread_ready) {
    sleep_nanos(1 * MILLIS);
  }
  clockid_t other = (~thread_ready << 3) | 6;
  long long time = now(other);
  int same = own >= 20 * MILLIS && time >= own && time < own + 200 * MILLIS;
  int whole = now((~getpid() << 3) | 2) >= time && now((~0 << 3) | 2) >= time;
  int of_main = now((~getpid() << 3) | 6) <= now(CLOCK_THREAD_CPUTIME_ID);
  clock_done = 1;
  pthread_join(thread, NULL);
  struct timespec value;
  int nobody = clock_gettime((~999999 << 3) | 6, &value) == -1 && errno == EINVAL;
  long clocks = 0;
  for (int clock = 4; clock <= 6; clock++) {
    clocks += create(clock, SIGEV_SIGNAL, SIGUSR1, 0) == -EOPNOTSUPP;
  }
  return same * 10000 + whole * 1000 + of_main * 100 + nobody * 10 + (clocks == 3);
}

// Of the time that the thread runs.
long processor_event() {
  handle(SIGUSR1, 0);
  int timer = create(CLOCK_THREAD_CPUTIME_ID, SIGEV_SIGNAL, SIGUSR1, 0);
  set_time(timer, 0, 100 * MILLIS, 0, NULL);
  sleep_nanos(200 * MILLIS);
  int slept = handled;
  long long left = remaining(timer);
  int came = compute_until_handled(1);
  return came * 1000 + (left > 0 && left <= 100 * MILLIS) * 100 + slept * 10 + (delete(timer) == 0);
}

// Without a sigevent it sends SIGALRM, with the number of the timer.
long default_event() {
  handle(SIGALRM, 0);
  int id = -1;
  long result = syscall(__NR_timer_create, CLOCK_MONOTONIC, NULL, &id);
  result += set_time(id, 0, 5 * MILLIS, 0, NULL);
  int came = wait_handled(1);
  int info = received.si_code == SI_TIMER && received.si_value.sival_int == id;
  result += delete(id);
  return came * 100 + info * 10 + result;
}

long signal_event() {
  handle(SIGUSR1, 0);
  int first = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 7);
  int second = create(CLOCK_REALTIME, SIGEV_SIGNAL, SIGUSR1, 8);
  set_time(second, 0, 5 * MILLIS, 0, NULL);
  int came = wait_handled(1);
  int *fields = (int *) &received.si_pid; // si_timerid and si_overrun
  int info = received.si_signo == SIGUSR1 && received.si_code == SI_TIMER && fields[0] == second && fields[1] == 0;
  int value = received.si_value.sival_int;
  long long left = remaining(second);
  int distinct = second != first;
  long result = delete(first) + delete(second);
  return came * 10000 + info * 1000 + value * 100 + distinct * 10 + (left == 0 && result == 0);
}

// While its signal is blocked the timer counts the times it would have sent it.
long overrun() {
  handle(SIGUSR1, 0);
  mask(SIG_BLOCK, SIGUSR1);
  int timer = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 0);
  set_time(timer, 0, 20 * MILLIS, 20 * MILLIS, NULL);
  sleep_nanos(130 * MILLIS);
  int waiting = pending(SIGUSR1), before = handled;
  mask(SIG_UNBLOCK, SIGUSR1);
  mask(SIG_BLOCK, SIGUSR1);
  int once = handled == 1;
  int missed = ((int *) &received.si_pid)[1];
  int same = syscall(__NR_timer_getoverrun, timer) == missed;
  long long left = remaining(timer);
  delete(timer);
  return waiting * 100000 + before * 10000 + once * 1000 + (missed >= 5) * 100 + same * 10 + (left > 0 && left <= 20 * MILLIS);
}

// Each timer has a signal of its own, though both send the same.
long two_timers() {
  handle(SIGUSR1, 0);
  mask(SIG_BLOCK, SIGUSR1);
  int first = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 1);
  int second = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 2);
  set_time(first, 0, 2 * MILLIS, 0, NULL);
  set_time(second, 0, 4 * MILLIS, 0, NULL);
  sleep_nanos(30 * MILLIS);
  int waiting = pending(SIGUSR1);
  siginfo_t info;
  int value = wait_for(SIGUSR1, &info, 0) == SIGUSR1 ? info.si_value.sival_int : 0;
  int still = pending(SIGUSR1);
  value += wait_for(SIGUSR1, &info, 0) == SIGUSR1 ? info.si_value.sival_int * 10 : 0;
  int none = wait_for(SIGUSR1, &info, 0) == -1;
  delete(first);
  delete(second);
  return waiting * 1000 + (value == 21) * 200 + still * 10 + none;
}

// It only runs.
long no_event() {
  int timer = create(CLOCK_MONOTONIC, SIGEV_NONE, 0, 0);
  long long fresh = remaining(timer);
  set_time(timer, 0, 60 * MILLIS, 0, NULL);
  long long first = remaining(timer);
  sleep_nanos(20 * MILLIS);
  long long second = remaining(timer);
  sleep_nanos(60 * MILLIS);
  long long third = remaining(timer);
  set_time(timer, 0, 10 * MILLIS, 50 * MILLIS, NULL);
  sleep_nanos(30 * MILLIS);
  long long repeated = remaining(timer);
  delete(timer);
  return (fresh == 0) * 10000 + (first > 30 * MILLIS && first <= 60 * MILLIS) * 1000 + (second > 0 && second <= 40 * MILLIS) * 100 +
      (third == 0) * 10 + (repeated > 0 && repeated <= 50 * MILLIS);
}

long absolute_time() {
  handle(SIGUSR1, 0);
  int timer = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 0);
  set_time(timer, TIMER_ABSTIME, 1, 0, NULL); // which is past
  int past = wait_handled(1);
  delete(timer);
  timer = create(CLOCK_REALTIME, SIGEV_SIGNAL, SIGUSR1, 0);
  handled = 0;
  long long start = now(CLOCK_REALTIME);
  set_time(timer, TIMER_ABSTIME, start + 50 * MILLIS, 0, NULL);
  long long left = remaining(timer);
  int future = wait_handled(1);
  long long elapsed = now(CLOCK_REALTIME) - start;
  delete(timer);
  return past * 1000 + (left > 0 && left <= 50 * MILLIS) * 100 + future * 10 + (elapsed >= 50 * MILLIS && elapsed < 2000 * MILLIS);
}

long old_time() {
  int timer = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 0);
  struct itimerspec old;
  memset(&old, 0xff, sizeof(old));
  long result = set_time(timer, 0, 20000 * MILLIS, 3000 * MILLIS, &old);
  int zero = to_nanos(old.it_value) == 0 && to_nanos(old.it_interval) == 0;
  result += set_time(timer, 0, 0, 5000 * MILLIS, &old);
  int had = to_nanos(old.it_value) > 19000 * MILLIS && to_nanos(old.it_value) <= 20000 * MILLIS && to_nanos(old.it_interval) == 3000 * MILLIS;
  int stopped = remaining(timer) == 0;
  delete(timer);
  return zero * 1000 + had * 100 + stopped * 10 + result;
}

long bad_timers() {
  long clock = -create(77, SIGEV_SIGNAL, SIGUSR1, 0);
  long notify = -create(CLOCK_MONOTONIC, 3, SIGUSR1, 0);
  long signo = -create(CLOCK_MONOTONIC, SIGEV_SIGNAL, 65, 0);
  int timer = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 0);
  long nanos = error(set_time(timer, 0, -1, 0, NULL));
  long deleted = delete(timer);
  long again = error(delete(timer));
  long set = error(set_time(timer, 0, 0, 0, NULL));
  long get = -remaining(timer);
  long missed = error(syscall(__NR_timer_getoverrun, timer));
  return (clock == EINVAL) * 1000000 + (notify == EINVAL) * 100000 + (signo == EINVAL) * 10000 + (nanos == EINVAL) * 1000 +
      (again == EINVAL) * 100 + (set == EINVAL && get == EINVAL && missed == EINVAL) * 10 + deleted;
}

// The signal goes on to be ignored, and comes once there is a handler.
long ignored_event() {
  signal(SIGUSR1, SIG_IGN);
  int timer = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 0);
  set_time(timer, 0, 5 * MILLIS, 10 * MILLIS, NULL);
  sleep_nanos(30 * MILLIS);
  long long left = remaining(timer);
  handle(SIGUSR1, 0);
  int came = wait_handled(2);
  delete(timer);
  return came * 10 + (left > 0 && left <= 10 * MILLIS);
}

// That of alarm and setitimer stops for good when its signal is ignored.
long ignored_alarm() {
  signal(SIGALRM, SIG_IGN);
  set_interval_timer(ITIMER_REAL, 5, 10, NULL);
  sleep_nanos(30 * MILLIS);
  struct itimerval value;
  getitimer(ITIMER_REAL, &value);
  handle(SIGALRM, 0);
  sleep_nanos(50 * MILLIS);
  int count = handled;
  set_interval_timer(ITIMER_REAL, 0, 0, NULL);
  return 100 + (to_micros(value.it_value) == 0) * 10 + (count > 0);
}

static volatile int thread_result;

static void *take_signals(void *timer) {
  thread_ready = thread_id();
  siginfo_t info;
  for (int i = 0; i < 3; i++) {
    memset(&info, 0, sizeof(info));
    if (wait_for(SIGUSR2, &info, -1) != SIGUSR2 || info.si_code != SI_TIMER || info.si_value.sival_int != 5) {
      return NULL;
    }
    thread_result++;
  }
  return NULL;
}

// The signals of a timer for one thread.
long thread_event() {
  mask(SIG_BLOCK, SIGUSR2);
  thread_ready = thread_result = 0;
  pthread_t thread;
  pthread_create(&thread, NULL, take_signals, NULL);
  while (!thread_ready) {
    sleep_nanos(1 * MILLIS);
  }
  struct sigevent event;
  memset(&event, 0, sizeof(event));
  event.sigev_notify = SIGEV_THREAD_ID;
  event.sigev_signo = SIGUSR2;
  event.sigev_value.sival_int = 5;
  event.sigev_notify_thread_id = thread_ready;
  int timer = -1;
  long result = syscall(__NR_timer_create, CLOCK_MONOTONIC, &event, &timer);
  result += set_time(timer, 0, 5 * MILLIS, 5 * MILLIS, NULL);
  pthread_join(thread, NULL);
  result += delete(timer);
  event.sigev_notify_thread_id = 999999;
  long nobody = error(syscall(__NR_timer_create, CLOCK_MONOTONIC, &event, &timer));
  return thread_result * 1000 + result * 100 + nobody;
}

static volatile int called;
static volatile int call_value;
static volatile int call_thread;

static void callback(union sigval value) {
  called++;
  call_value = value.sival_int;
  call_thread = thread_id();
}

// The libc calls a function in a thread for this one.
long call_event() {
  struct sigevent event;
  memset(&event, 0, sizeof(event));
  event.sigev_notify = SIGEV_THREAD;
  event.sigev_notify_function = callback;
  event.sigev_value.sival_int = 9;
  timer_t timer;
  called = 0;
  long result = timer_create(CLOCK_MONOTONIC, &event, &timer);
  struct itimerspec time = {to_timespec(5 * MILLIS), to_timespec(5 * MILLIS)};
  result += timer_settime(timer, 0, &time, NULL);
  long long end = now(CLOCK_MONOTONIC) + 10000 * MILLIS;
  while (called < 3 && now(CLOCK_MONOTONIC) < end) {
    sleep_nanos(1 * MILLIS);
  }
  int count = called;
  result += timer_delete(timer);
  sleep_nanos(20 * MILLIS);
  int last = called;
  sleep_nanos(40 * MILLIS);
  return (count >= 3) * 1000 + call_value * 100 + (call_thread != thread_id()) * 10 + (called == last && result == 0);
}

// The main thread handles the signals of the process.
static void *start_timer(void *unused) {
  set_interval_timer(ITIMER_REAL, 5, 0, NULL);
  for (int i = 0; i < 1000 && !handled; i++) {
    sleep_nanos(1 * MILLIS);
  }
  return NULL;
}

long from_a_thread() {
  handle(SIGALRM, 0);
  pthread_t thread;
  pthread_create(&thread, NULL, start_timer, NULL);
  pthread_join(thread, NULL);
  return handled * 10 + (handler_thread == getpid());
}

// For a call that would wait forever if the signal came before it, which it does when the host is that slow: there is another one.
static void interrupt_after(int millis) {
  set_interval_timer(ITIMER_REAL, millis, 1000, NULL);
}

static long read_pipe(int flags) {
  int fds[2];
  char data[4] = {0};
  pipe(fds);
  handle(SIGALRM, flags);
  interrupt_after(20);
  long result = error(read(fds[0], data, 4));
  set_interval_timer(ITIMER_REAL, 0, 0, NULL);
  close(fds[0]);
  close(fds[1]);
  return (handled > 0) * 100 + result;
}

long interrupted_read() {
  return read_pipe(0);
}

static int write_end;

static void write_handler(int signo) {
  handled++;
  if (handled == 2) {
    write(write_end, "ab", 2);
  }
}

// With SA_RESTART it goes on.
long restarted_read() {
  int fds[2];
  char data[4] = {0};
  pipe(fds);
  write_end = fds[1];
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = write_handler;
  action.sa_flags = SA_RESTART;
  sigaction(SIGALRM, &action, NULL);
  handled = 0;
  set_interval_timer(ITIMER_REAL, 10, 10, NULL);
  long result = error(read(fds[0], data, 4));
  set_interval_timer(ITIMER_REAL, 0, 0, NULL);
  close(fds[0]);
  close(fds[1]);
  return handled * 100 + result;
}

long pauses() {
  handle(SIGALRM, SA_RESTART);
  interrupt_after(10);
  int result = pause();
  int interrupted = errno == EINTR;
  set_interval_timer(ITIMER_REAL, 0, 0, NULL);
  return (handled > 0) * 100 + (result == -1) * 10 + interrupted;
}

// The signal waits for the mask of the call.
long suspends() {
  handle(SIGALRM, 0);
  mask(SIG_BLOCK, SIGALRM);
  mask(SIG_BLOCK, SIGUSR1);
  set_interval_timer(ITIMER_REAL, 10, 0, NULL);
  sleep_nanos(20 * MILLIS);
  int before = handled;
  sigset_t set;
  sigprocmask(SIG_BLOCK, NULL, &set);
  sigdelset(&set, SIGALRM);
  int result = sigsuspend(&set);
  int failed = result == -1 && errno == EINTR;
  sigprocmask(SIG_BLOCK, NULL, &set);
  int restored = sigismember(&set, SIGALRM) == 1 && sigismember(&set, SIGUSR1) == 1;
  mask(SIG_UNBLOCK, SIGALRM);
  mask(SIG_UNBLOCK, SIGUSR1);
  return handled * 1000 + before * 100 + failed * 10 + restored;
}

long file_info() {
  handle(SIGUSR1, 0);
  mask(SIG_BLOCK, SIGUSR1);
  mask(SIG_BLOCK, SIGALRM);
  uint64_t set = 1ULL << (SIGUSR1 - 1) | 1ULL << (SIGALRM - 1);
  int fd = syscall(__NR_signalfd4, -1, &set, sizeof(set), 0);
  int timer = create(CLOCK_MONOTONIC, SIGEV_SIGNAL, SIGUSR1, 6);
  set_time(timer, 0, 10 * MILLIS, 10 * MILLIS, NULL);
  sleep_nanos(55 * MILLIS);
  struct signalfd_siginfo info;
  memset(&info, 0xff, sizeof(info));
  long size = read(fd, &info, sizeof(info));
  int of_timer = info.ssi_signo == SIGUSR1 && info.ssi_code == SI_TIMER && info.ssi_tid == timer && info.ssi_overrun >= 4 &&
      info.ssi_int == 6 && info.ssi_pid == 0;
  delete(timer);
  read(fd, &info, pending(SIGUSR1) ? sizeof(info) : 0);
  set_interval_timer(ITIMER_REAL, 5, 0, NULL);
  memset(&info, 0xff, sizeof(info));
  size += read(fd, &info, sizeof(info));
  int of_alarm = info.ssi_signo == SIGALRM && info.ssi_code == SI_KERNEL && info.ssi_pid == 0 && info.ssi_uid == 0;
  close(fd);
  return size * 100 + of_timer * 10 + of_alarm;
}

long clock_sleeps() {
  handle(SIGALRM, 0);
  long long start = now(CLOCK_MONOTONIC);
  struct timespec time = to_timespec(20 * MILLIS), rest;
  long relative = syscall(__NR_clock_nanosleep, CLOCK_MONOTONIC, 0, &time, NULL);
  int first = now(CLOCK_MONOTONIC) - start >= 20 * MILLIS;
  start = now(CLOCK_REALTIME);
  time = to_timespec(start + 20 * MILLIS);
  long absolute = syscall(__NR_clock_nanosleep, CLOCK_REALTIME, TIMER_ABSTIME, &time, NULL);
  int second = now(CLOCK_REALTIME) - start >= 20 * MILLIS;
  long past = syscall(__NR_clock_nanosleep, CLOCK_REALTIME, TIMER_ABSTIME, &time, NULL);
  set_interval_timer(ITIMER_REAL, 10, 0, NULL);
  time = to_timespec(5000 * MILLIS);
  long interrupted = error(syscall(__NR_clock_nanosleep, CLOCK_MONOTONIC, 0, &time, &rest));
  int left = to_nanos(rest) > 3000 * MILLIS && to_nanos(rest) < 5000 * MILLIS;
  long clock = error(syscall(__NR_clock_nanosleep, 77, 0, &time, NULL));
  return (relative + absolute + past) * 100000 + first * 10000 + second * 1000 + interrupted * 100 + left * 10 + (clock == EINVAL);
}

// Less than a millisecond, or nothing.
long short_sleeps() {
  struct timespec time = {0, 0}, bad = {0, 1000000000};
  long none = nanosleep(&time, NULL);
  time.tv_nsec = 1000;
  long some = nanosleep(&time, NULL);
  return none * 100 + some * 10 + (nanosleep(&bad, NULL) == -1 && errno == EINVAL);
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;

// The handler does not end the wait for a condition.
long wait_for_condition() {
  handle(SIGALRM, 0);
  set_interval_timer(ITIMER_REAL, 5, 10, NULL);
  struct timespec end = to_timespec(now(CLOCK_REALTIME) + 100 * MILLIS);
  pthread_mutex_lock(&mutex);
  int result;
  while ((result = pthread_cond_timedwait(&condition, &mutex, &end)) == 0) { // on Android a signal ends it early
  }
  pthread_mutex_unlock(&mutex);
  set_interval_timer(ITIMER_REAL, 0, 0, NULL);
  return (handled >= 3) * 1000 + result;
}

static sigjmp_buf jump;

static void jump_handler(int signo) {
  siglongjmp(jump, 1);
}

// The old way to give a call a time limit, which has to work again and again.
long jump_from_alarm() {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = jump_handler;
  sigaction(SIGALRM, &action, NULL);
  int fds[2];
  pipe(fds);
  char data;
  volatile int started = 0, jumped = 0, went_on = 0;
  for (int i = 0; i < 3; i++) {
    if (sigsetjmp(jump, 1) == 0) {
      started++;
      set_interval_timer(ITIMER_REAL, 10, 0, NULL);
      read(fds[0], &data, 1);
      went_on++;
    } else {
      jumped++;
    }
  }
  close(fds[0]);
  close(fds[1]);
  return started * 1000 + jumped * 100 + 10 + went_on;
}

static void slow_function(int signo) {
  handled++;
  long long end = now(CLOCK_MONOTONIC) + 5 * MILLIS;
  while (now(CLOCK_MONOTONIC) < end) {
  }
}

// What the signals interrupt goes on, though their handler takes most of the time.
long slow_handler() {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = slow_function;
  sigaction(SIGALRM, &action, NULL);
  handled = 0;
  set_interval_timer(ITIMER_REAL, 6, 6, NULL);
  int count = 0;
  while (count < 2000) {
    count += getppid() > 0;
  }
  set_interval_timer(ITIMER_REAL, 0, 0, NULL);
  return (count == 2000) * 10 + 1;
}

// For TimersTest.betweenCalls.
void set_alarm(int millis) {
  handle(SIGALRM, 0);
  set_interval_timer(ITIMER_REAL, millis, 0, NULL);
}

int count_handled() {
  return handled;
}

int count_handled_after_call() {
  now(CLOCK_MONOTONIC);
  return handled;
}
