#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

// Timers, signals and counters that are read as files, for EventFilesTest. A function returns 0, or the line of what was
// wrong. The expected values are those of Linux, where "gcc -shared" builds this too.

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define FAILS(call, error) CHECK((errno = 0, call) == -1 && errno == (error))

#define MILLIS 1000000L
#define SECOND (1000 * (int64_t) MILLIS)

static int64_t now(clockid_t clock) {
    struct timespec time;
    clock_gettime(clock, &time);
    return time.tv_sec * SECOND + time.tv_nsec;
}

static struct timespec to_time(int64_t nanos) {
    struct timespec time = {.tv_sec = nanos / SECOND, .tv_nsec = nanos % SECOND};
    return time;
}

static int64_t to_nanos(struct timespec time) {
    return time.tv_sec * SECOND + time.tv_nsec;
}

static int set_timer(int fd, int flags, int64_t value, int64_t interval) {
    struct itimerspec timer = {.it_value = to_time(value), .it_interval = to_time(interval)};
    return timerfd_settime(fd, flags, &timer, NULL);
}

static int events_of(int fd, int timeout) {
    struct pollfd ready = {.fd = fd, .events = POLLIN | POLLOUT};
    return poll(&ready, 1, timeout) * 100 + ready.revents;
}

int timer_once() {
    uint64_t count[2] = {0, 5};
    struct itimerspec timer;
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    CHECK(fd != -1);
    CHECK(timerfd_gettime(fd, &timer) == 0 && to_nanos(timer.it_value) == 0 && to_nanos(timer.it_interval) == 0);
    CHECK(events_of(fd, 0) == 0); // it cannot be written either

    int64_t start = now(CLOCK_MONOTONIC);
    CHECK(set_timer(fd, 0, 30 * MILLIS, 0) == 0);
    CHECK(timerfd_gettime(fd, &timer) == 0 && to_nanos(timer.it_value) > 0 && to_nanos(timer.it_value) <= 30 * MILLIS);
    CHECK(read(fd, count, sizeof(count)) == sizeof(uint64_t) && count[0] == 1 && count[1] == 5);
    CHECK(now(CLOCK_MONOTONIC) - start >= 30 * MILLIS);
    CHECK(timerfd_gettime(fd, &timer) == 0 && to_nanos(timer.it_value) == 0);

    CHECK(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    FAILS(read(fd, count, sizeof(count)), EAGAIN); // it expires once
    CHECK(set_timer(fd, 0, 1, 0) == 0);
    usleep(2000);
    CHECK(events_of(fd, 0) == 100 + POLLIN);
    FAILS(read(fd, count, 4), EINVAL);
    CHECK(set_timer(fd, 0, 0, 0) == 0); // which also forgets that it expired
    FAILS(read(fd, count, sizeof(count)), EAGAIN);
    close(fd);
    return 0;
}

int timer_interval() {
    uint64_t count;
    struct itimerspec timer = {.it_value = to_time(20 * MILLIS), .it_interval = to_time(10 * MILLIS)}, old;
    int fd = timerfd_create(CLOCK_BOOTTIME, 0);
    int64_t start = now(CLOCK_BOOTTIME);
    CHECK(timerfd_settime(fd, 0, &timer, &old) == 0);
    CHECK(to_nanos(old.it_value) == 0 && to_nanos(old.it_interval) == 0);
    usleep(55000);
    CHECK(read(fd, &count, sizeof(count)) == sizeof(count));
    uint64_t total = count;
    CHECK(count >= 4 && count <= 1 + (now(CLOCK_BOOTTIME) - start - 20 * MILLIS) / (10 * MILLIS));
    CHECK(read(fd, &count, sizeof(count)) == sizeof(count) && count >= 1);
    total += count;
    CHECK(now(CLOCK_BOOTTIME) - start >= (20 + ((int64_t) total - 1) * 10) * MILLIS); // it does not drift

    usleep(25000);
    CHECK(timerfd_gettime(fd, &timer) == 0 && to_nanos(timer.it_interval) == 10 * MILLIS);
    CHECK(to_nanos(timer.it_value) > 0 && to_nanos(timer.it_value) <= 10 * MILLIS); // until the next time
    CHECK(read(fd, &count, sizeof(count)) == sizeof(count) && count >= 2); // and the ones before are not lost

    CHECK(set_timer(fd, 0, 100 * SECOND, 3 * SECOND) == 0);
    memset(&timer, 0, sizeof(timer));
    timer.it_interval = to_time(7 * MILLIS);
    CHECK(timerfd_settime(fd, 0, &timer, &old) == 0); // off
    CHECK(to_nanos(old.it_interval) == 3 * SECOND);
    CHECK(to_nanos(old.it_value) > 90 * SECOND && to_nanos(old.it_value) <= 100 * SECOND);
    CHECK(timerfd_gettime(fd, &timer) == 0 && to_nanos(timer.it_value) == 0 && to_nanos(timer.it_interval) == 7 * MILLIS);
    close(fd);
    return 0;
}

int timer_absolute() {
    uint64_t count;
    clockid_t clocks[] = {CLOCK_REALTIME, CLOCK_MONOTONIC};
    for (int i = 0; i < 2; i++) {
        int fd = timerfd_create(clocks[i], TFD_NONBLOCK);
        int64_t start = now(clocks[i]);
        CHECK(set_timer(fd, TFD_TIMER_ABSTIME | (i == 0 ? TFD_TIMER_CANCEL_ON_SET : 0), start + 30 * MILLIS, 0) == 0);
        FAILS(read(fd, &count, sizeof(count)), EAGAIN);
        CHECK(events_of(fd, -1) == 100 + POLLIN);
        CHECK(now(clocks[i]) - start >= 29 * MILLIS); // the time of day has only milliseconds here
        CHECK(read(fd, &count, sizeof(count)) == sizeof(count) && count == 1);

        CHECK(set_timer(fd, TFD_TIMER_ABSTIME, now(clocks[i]) - 25 * MILLIS, 10 * MILLIS) == 0); // it has passed
        CHECK(events_of(fd, -1) == 100 + POLLIN);
        CHECK(read(fd, &count, sizeof(count)) == sizeof(count) && count >= 3);
        close(fd);
    }
    return 0;
}

int timer_errors() {
    uint64_t count;
    FAILS(timerfd_create(CLOCK_PROCESS_CPUTIME_ID, 0), EINVAL);
    FAILS(timerfd_create(CLOCK_MONOTONIC, 1), EINVAL);
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), event = eventfd(0, 0);
    struct itimerspec timer = {.it_value = {.tv_sec = 0, .tv_nsec = SECOND}};
    FAILS(timerfd_settime(fd, 0, &timer, NULL), EINVAL);
    timer.it_value.tv_nsec = -1;
    FAILS(timerfd_settime(fd, 0, &timer, NULL), EINVAL);
    timer.it_value = to_time(1);
    timer.it_interval.tv_sec = -1;
    FAILS(timerfd_settime(fd, 0, &timer, NULL), EINVAL);
    FAILS(set_timer(fd, 4, 1, 0), EINVAL);
    FAILS(read(fd, &count, sizeof(count)), EAGAIN); // so it was not set
    FAILS(set_timer(event, 0, 1, 0), EINVAL);
    FAILS(timerfd_gettime(event, &timer), EINVAL);
    close(event);
    FAILS(set_timer(event, 0, 1, 0), EBADF);
    FAILS(timerfd_gettime(event, &timer), EBADF);
    timer.it_interval.tv_sec = 0;
    timer.it_value.tv_sec = sizeof(time_t) == 8 ? INT64_MAX : INT32_MAX; // never
    CHECK(timerfd_settime(fd, 0, &timer, NULL) == 0);
    FAILS(read(fd, &count, sizeof(count)), EAGAIN);
    CHECK(timerfd_gettime(fd, &timer) == 0 && timer.it_value.tv_sec > 2000000000);
    close(fd);
    return 0;
}

static int next_event(int epoll, int timeout) {
    struct epoll_event event;
    return epoll_wait(epoll, &event, 1, timeout) == 1 ? event.data.fd * 100 + event.events : -1;
}

static int watch(int epoll, int fd, uint32_t events) {
    struct epoll_event event = {.events = events, .data.fd = fd};
    return epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event);
}

int timer_epoll() {
    uint64_t count;
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), epoll = epoll_create(1);
    CHECK(watch(epoll, fd, EPOLLIN) == 0);
    CHECK(next_event(epoll, 5) == -1);
    CHECK(set_timer(fd, 0, 5 * MILLIS, 0) == 0);
    CHECK(next_event(epoll, -1) == fd * 100 + EPOLLIN);
    CHECK(next_event(epoll, 0) == fd * 100 + EPOLLIN);
    CHECK(read(fd, &count, sizeof(count)) == sizeof(count) && next_event(epoll, 0) == -1);
    CHECK(epoll_ctl(epoll, EPOLL_CTL_DEL, fd, NULL) == 0);

    CHECK(watch(epoll, fd, EPOLLIN | EPOLLET) == 0);
    CHECK(set_timer(fd, 0, 5 * MILLIS, 5 * MILLIS) == 0);
    CHECK(next_event(epoll, -1) == fd * 100 + EPOLLIN);
    CHECK(next_event(epoll, 30) == -1); // it waits to be read
    CHECK(read(fd, &count, sizeof(count)) == sizeof(count) && count >= 6);
    CHECK(next_event(epoll, -1) == fd * 100 + EPOLLIN);
    CHECK(set_timer(fd, 0, 5 * MILLIS, 0) == 0); // or to be set again
    CHECK(next_event(epoll, -1) == fd * 100 + EPOLLIN);
    close(epoll);
    close(fd);
    return 0;
}

static void *read_count(void *arg) {
    uint64_t count = 0;
    ssize_t size = read((int) (long) arg, &count, sizeof(count));
    return (void *) (long) (size == sizeof(count) ? (long) count : -errno);
}

static void do_nothing(int signo) {
}

static void handle(int signo, int flags) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = do_nothing;
    action.sa_flags = flags;
    sigaction(signo, &action, NULL);
}

// One that is set while a thread waits for it
int timer_thread() {
    pthread_t thread;
    void *result;
    int fd = timerfd_create(CLOCK_MONOTONIC, 0);
    pthread_create(&thread, NULL, read_count, (void *) (long) fd);
    usleep(5000);
    int64_t start = now(CLOCK_MONOTONIC);
    CHECK(set_timer(fd, 0, 20 * MILLIS, 0) == 0);
    CHECK(pthread_join(thread, &result) == 0 && (long) result == 1 && now(CLOCK_MONOTONIC) - start >= 20 * MILLIS);

    handle(SIGUSR1, SA_RESTART);
    handle(SIGUSR2, 0);
    pthread_create(&thread, NULL, read_count, (void *) (long) fd);
    usleep(5000);
    pthread_kill(thread, SIGUSR1); // after which it goes on
    usleep(5000);
    pthread_kill(thread, SIGUSR2);
    CHECK(pthread_join(thread, &result) == 0 && (long) result == -EINTR);
    close(fd);
    return 0;
}

// The buffer may be larger than the counter
int counter() {
    uint64_t count[2] = {0, 5};
    int fd = eventfd(0xfffffff0u, 0);
    CHECK(events_of(fd, 0) == 100 + (POLLIN | POLLOUT));
    FAILS(read(fd, count, 4), EINVAL);
    CHECK(read(fd, count, sizeof(count)) == 8 && count[0] == 0xfffffff0u && count[1] == 5);
    CHECK(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    FAILS(read(fd, count, sizeof(count)), EAGAIN);
    count[0] = 3;
    FAILS(write(fd, count, 4), EINVAL);
    CHECK(write(fd, count, 8) == 8); // whether it takes more depends on the version of Linux
    CHECK(read(fd, count, sizeof(count)) == 8 && count[0] == 3);
    close(fd);
    return 0;
}

static sigset_t block(int one, int two, int three) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, one);
    sigaddset(&set, two);
    sigaddset(&set, three);
    sigprocmask(SIG_BLOCK, &set, NULL);
    return set;
}

static int is_pending(int signo) {
    sigset_t set;
    sigpending(&set);
    return sigismember(&set, signo);
}

static int send_value(int signo, int value) {
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    info.si_code = SI_QUEUE;
    info.si_pid = getpid();
    info.si_uid = getuid();
    info.si_value.sival_int = value;
    return syscall(__NR_rt_sigqueueinfo, getpid(), signo, &info);
}

int signal_info() {
    struct signalfd_siginfo info[3];
    sigset_t set = block(SIGUSR1, SIGUSR2, SIGCHLD);
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(fd != -1);
    CHECK(events_of(fd, 0) == 0);
    FAILS(read(fd, info, sizeof(info)), EAGAIN);

    memset(info, 0xff, sizeof(info));
    CHECK(kill(getpid(), SIGUSR1) == 0);
    CHECK(is_pending(SIGUSR1) == 1 && events_of(fd, 0) == 100 + POLLIN);
    FAILS(read(fd, info, sizeof(info[0]) - 1), EINVAL);
    CHECK(read(fd, info, sizeof(info)) == sizeof(info[0]));
    CHECK(info[0].ssi_signo == SIGUSR1 && info[0].ssi_errno == 0 && info[0].ssi_code == SI_USER);
    CHECK(info[0].ssi_pid == getpid() && info[0].ssi_uid == getuid());
    CHECK(info[0].ssi_fd == 0 && info[0].ssi_status == 0 && info[0].ssi_int == 0 && info[0].ssi_ptr == 0 && info[0].ssi_addr == 0);
    CHECK(info[1].ssi_signo == 0xffffffff);
    CHECK(is_pending(SIGUSR1) == 0 && events_of(fd, 0) == 0);

    CHECK(raise(SIGCHLD) == 0); // of this kind, so there is no child
    CHECK(read(fd, info, sizeof(info)) == sizeof(info[0]));
    CHECK(info[0].ssi_signo == SIGCHLD && info[0].ssi_code == SI_TKILL && info[0].ssi_pid == getpid() && info[0].ssi_status == 0);
    CHECK(send_value(SIGUSR2, -7) == 0);
    CHECK(read(fd, info, sizeof(info)) == sizeof(info[0]));
    CHECK(info[0].ssi_signo == SIGUSR2 && info[0].ssi_code == SI_QUEUE && info[0].ssi_int == -7);
    CHECK((uint32_t) info[0].ssi_ptr == (uint32_t) -7 && info[0].ssi_ptr >> 32 == 0);
    close(fd);
    return 0;
}

// Those of the thread come before those of the process, and a real-time signal as often as it was sent
int signal_order() {
    struct signalfd_siginfo info[4];
    int first = SIGRTMIN + 5;
    uint64_t mask = 1ULL << (SIGUSR1 - 1) | 1ULL << (SIGUSR2 - 1) | 1ULL << (first - 1); // a sigset_t may have only 32 bits
    CHECK(syscall(__NR_rt_sigprocmask, SIG_BLOCK, &mask, NULL, sizeof(mask)) == 0);
    int fd = syscall(__NR_signalfd4, -1, &mask, sizeof(mask), SFD_NONBLOCK);
    CHECK(send_value(first, 1) == 0 && send_value(first, 2) == 0);
    CHECK(kill(getpid(), SIGUSR1) == 0 && kill(getpid(), SIGUSR1) == 0 && raise(SIGUSR2) == 0);
    CHECK(read(fd, info, sizeof(info[0]) * 2 + 1) == sizeof(info[0]) * 2);
    CHECK(info[0].ssi_signo == SIGUSR2 && info[1].ssi_signo == SIGUSR1);
    CHECK(read(fd, info, sizeof(info)) == sizeof(info[0]) * 2);
    CHECK(info[0].ssi_signo == first && info[0].ssi_int == 1 && info[1].ssi_signo == first && info[1].ssi_int == 2);
    FAILS(read(fd, info, sizeof(info)), EAGAIN);
    close(fd);
    return 0;
}

int signal_set() {
    struct signalfd_siginfo info;
    sigset_t set = block(SIGUSR1, SIGUSR1, SIGUSR1), other = block(SIGUSR2, SIGUSR2, SIGUSR2);
    uint64_t mask = 1 << (SIGUSR1 - 1);
    int fd = signalfd(-1, &set, SFD_NONBLOCK), event = eventfd(0, 0);
    CHECK(kill(getpid(), SIGUSR2) == 0);
    FAILS(read(fd, &info, sizeof(info)), EAGAIN);
    CHECK(signalfd(fd, &other, 0) == fd); // from now on the other one
    CHECK(kill(getpid(), SIGUSR1) == 0);
    CHECK(read(fd, &info, sizeof(info)) == sizeof(info) && info.ssi_signo == SIGUSR2);
    FAILS(read(fd, &info, sizeof(info)), EAGAIN);
    CHECK(syscall(__NR_signalfd4, fd, &mask, sizeof(mask), 0) == fd);
    CHECK(read(fd, &info, sizeof(info)) == sizeof(info) && info.ssi_signo == SIGUSR1);

    FAILS(signalfd(event, &set, 0), EINVAL);
    FAILS(signalfd(-1, &set, 1), EINVAL);
    FAILS(syscall(__NR_signalfd4, -1, &mask, 4, 0), EINVAL);
    close(event);
    FAILS(signalfd(event, &set, 0), EBADF);
    close(fd);
    return 0;
}

int signal_epoll() {
    struct signalfd_siginfo info;
    sigset_t set = block(SIGUSR1, SIGUSR2, SIGUSR2);
    int fd = signalfd(-1, &set, SFD_NONBLOCK), epoll = epoll_create(1);
    CHECK(watch(epoll, fd, EPOLLIN | EPOLLET) == 0);
    CHECK(next_event(epoll, 5) == -1);
    CHECK(kill(getpid(), SIGUSR1) == 0);
    CHECK(next_event(epoll, -1) == fd * 100 + EPOLLIN);
    CHECK(next_event(epoll, 5) == -1);
    CHECK(kill(getpid(), SIGUSR2) == 0);
    CHECK(next_event(epoll, -1) == fd * 100 + EPOLLIN);
    CHECK(read(fd, &info, sizeof(info)) == sizeof(info) && read(fd, &info, sizeof(info)) == sizeof(info));
    CHECK(next_event(epoll, 0) == -1);
    close(epoll);
    close(fd);
    return 0;
}

static void *read_signal(void *arg) {
    struct signalfd_siginfo info;
    ssize_t size = read((int) (long) arg, &info, sizeof(info));
    return (void *) (long) (size == sizeof(info) ? (int) info.ssi_signo : -errno);
}

static void *poll_signal(void *arg) {
    int events = events_of((int) (long) arg, 2000);
    return (void *) (long) (events == 100 + POLLIN ? (long) read_signal(arg) : -1000 - events);
}

// A signal for a thread is there for that thread only, one for the process is for each
int signal_thread() {
    pthread_t thread;
    void *result;
    sigset_t set = block(SIGUSR1, SIGUSR2, SIGUSR2);
    int fd = signalfd(-1, &set, 0);
    pthread_create(&thread, NULL, read_signal, (void *) (long) fd);
    usleep(5000);
    CHECK(kill(getpid(), SIGUSR1) == 0);
    CHECK(pthread_join(thread, &result) == 0 && (long) result == SIGUSR1 && events_of(fd, 0) == 0);

    void *(*readers[])(void *) = {read_signal, poll_signal};
    for (int i = 0; i < 2; i++) {
        CHECK(raise(SIGUSR1) == 0); // which the thread does not get
        pthread_create(&thread, NULL, readers[i], (void *) (long) fd);
        usleep(5000);
        CHECK(pthread_kill(thread, SIGUSR2) == 0);
        CHECK(pthread_join(thread, &result) == 0 && (long) result == SIGUSR2);
        CHECK((long) read_signal((void *) (long) fd) == SIGUSR1);
        CHECK(events_of(fd, 0) == 0);
    }

    // The handler of another signal ends the wait
    handle(SIGHUP, 0);
    CHECK(raise(SIGUSR1) == 0);
    pthread_create(&thread, NULL, read_signal, (void *) (long) fd);
    usleep(5000);
    CHECK(pthread_kill(thread, SIGHUP) == 0);
    CHECK(pthread_join(thread, &result) == 0 && (long) result == -EINTR);
    CHECK((long) read_signal((void *) (long) fd) == SIGUSR1);
    close(fd);
    return 0;
}
