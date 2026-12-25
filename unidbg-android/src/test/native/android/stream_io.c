#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

// Pipes and connections that are full, closed or not there yet, for StreamIoTest. A function returns 0, or the line of what
// was wrong. The expected values are those of Linux, where "gcc -shared -D_GNU_SOURCE" builds this too.

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define CALL(call) (errno = 0, result_of(call)) // the result, or the negative errno
#define EXPECT(expected, call) CHECK(CALL(call) == (expected))

#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#define F_GETPIPE_SZ 1032
#endif
#ifndef POLLRDHUP
#define POLLRDHUP 0x2000
#endif
#ifndef MSG_WAITFORONE
#define MSG_WAITFORONE 0x10000
#endif

#define MAX_SIZE (1 << 20)

static char data[MAX_SIZE], buffer[MAX_SIZE];

static long result_of(long ret) {
    return ret == -1 ? -errno : ret;
}

static volatile int handled;

static void handle(int signum) {
    handled = handled * 100 + signum;
}

static void set_handler(int signum, void (*handler)(int), int flags) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    action.sa_flags = flags;
    sigaction(signum, &action, NULL);
}

// The signals that were handled since the last call
static int take_handled() {
    int signals = handled;
    handled = 0;
    return signals;
}

static void start() {
    set_handler(SIGPIPE, handle, 0);
    set_handler(SIGUSR1, handle, 0);
    set_handler(SIGUSR2, handle, SA_RESTART);
    handled = 0;
}

static int events_of(int fd) {
    struct pollfd ready = {.fd = fd, .events = POLLIN | POLLOUT | POLLRDHUP};
    return poll(&ready, 1, 0) == 0 ? 0 : ready.revents;
}

static int wait_for(int fd, short events) {
    struct pollfd ready = {.fd = fd, .events = events};
    return poll(&ready, 1, 5000) == 1 ? ready.revents : -1;
}

static void set_blocking(int fd, int blocking) {
    int nonblock = !blocking;
    ioctl(fd, FIONBIO, &nonblock);
}

static void set_nonblock(int fd) {
    set_blocking(fd, 0);
}

static int available(int fd) {
    int count = -1;
    return ioctl(fd, FIONREAD, &count) == -1 ? -errno : count;
}

static int error_of(int fd) {
    int error = -1;
    socklen_t size = sizeof(error);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size);
    return error;
}

static void set_time(int fd, int option, int millis) {
    struct timeval time = {.tv_sec = millis / 1000, .tv_usec = millis % 1000 * 1000};
    setsockopt(fd, SOL_SOCKET, option, &time, sizeof(time));
}

static void close_both(const int *fds) {
    close(fds[0]);
    close(fds[1]);
}

// What another thread does once this one waits
struct action {
    void *(*run)(struct action *);
    int fd;
    int signum;
    pthread_t caller;
    pthread_t thread;
    long result;
};

static void *run_later(void *arg) {
    struct action *action = arg;
    usleep(20000);
    return action->run(action);
}

static void later(struct action *action, void *(*run)(struct action *), int fd, int signum) {
    action->run = run;
    action->fd = fd;
    action->signum = signum;
    action->caller = pthread_self();
    action->result = 0;
    pthread_create(&action->thread, NULL, run_later, action);
}

static long finish(struct action *action) {
    pthread_join(action->thread, NULL);
    return action->result;
}

static void *do_close(struct action *action) {
    close(action->fd);
    return NULL;
}

static void *do_shutdown(struct action *action) {
    shutdown(action->fd, SHUT_RDWR);
    return NULL;
}

static void *do_kill(struct action *action) {
    pthread_kill(action->caller, action->signum);
    return NULL;
}

// Reads up to the end, and checks what comes
static void *do_drain(struct action *action) {
    static char part[5000];
    ssize_t count;
    while ((count = read(action->fd, part, sizeof(part))) > 0) {
        for (int i = 0; i < count; i++) {
            if (part[i] != (char) ((action->result + i) % 251)) {
                action->result = -1;
                return NULL;
            }
        }
        action->result += count;
    }
    return NULL;
}

static void *do_kill_and_drain(struct action *action) {
    do_kill(action);
    usleep(20000);
    return do_drain(action);
}

static void fill_data() {
    for (int i = 0; i < MAX_SIZE; i++) {
        data[i] = (char) (i % 251);
    }
}

// Writes until there is no space
static int fill(int fd, int size) {
    long total = 0, written;
    while ((written = CALL(write(fd, data, size))) > 0) {
        total += written;
    }
    return written == -EAGAIN ? total : written;
}

// Writes until there is no space for a while: a host may make some by itself, as the data of a connection moves on
static void fill_up(int fd, int size) {
    for (int i = 0; i < 5; i++) {
        while (write(fd, data, size) > 0 || write(fd, data, 1) > 0) {
            i = 0;
        }
        usleep(5000);
    }
}

static int fill_pipe(int size, int *fds) {
    pipe(fds);
    set_nonblock(fds[1]);
    return fill(fds[1], size);
}

int pipe_fill() {
    // 16 pages, and a write starts another when it does not fit into the last
    const int sizes[][2] = {{100, 64000}, {3000, 48000}, {4096, 65536}, {5000, 54096}, {65536, 65536}, {100000, 65536}};
    int fds[2];
    for (int i = 0; i < 6; i++) {
        CHECK(fill_pipe(sizes[i][0], fds) == sizes[i][1]);
        CHECK(events_of(fds[1]) == 0 && events_of(fds[0]) == POLLIN);
        CHECK(available(fds[0]) == sizes[i][1] && available(fds[1]) == sizes[i][1]);
        close_both(fds);
    }

    CHECK(fill_pipe(3000, fds) == 48000);
    EXPECT(1000, write(fds[1], data, 1000)); // there is space in the last page
    EXPECT(1, read(fds[0], buffer, 1));
    CHECK(events_of(fds[1]) == 0); // a page is free once all of it was read
    EXPECT(-EAGAIN, write(fds[1], data, 97));
    EXPECT(2999, read(fds[0], buffer, 2999));
    CHECK(events_of(fds[1]) == POLLOUT);
    EXPECT(4096, write(fds[1], data, 4096));
    EXPECT(-EAGAIN, write(fds[1], data, 4097));
    EXPECT(3000, read(fds[0], buffer, 3000));
    EXPECT(4096, write(fds[1], data, 9000)); // more than PIPE_BUF may be written in part
    close_both(fds);
    return 0;
}

int other_files() {
    int fds[2];
    struct sockaddr_storage address;
    socklen_t size = sizeof(address);
    struct msghdr msg;
    fd_set input, except;
    struct timeval none = {0};
    memset(&msg, 0, sizeof(msg));
    pipe(fds);
    EXPECT(-ENOTSOCK, recv(fds[0], buffer, 1, 0)); // does not wait
    EXPECT(-ENOTSOCK, recvmsg(fds[0], &msg, 0));
    EXPECT(-ENOTSOCK, accept(fds[0], NULL, NULL));
    EXPECT(-ENOTSOCK, send(fds[1], data, 1, 0));
    EXPECT(-ENOTSOCK, getsockname(fds[0], (struct sockaddr *) &address, &size));
    EXPECT(-ENOTSOCK, shutdown(fds[0], SHUT_RDWR));
    EXPECT(-EBADF, accept(99, NULL, NULL));

    EXPECT(50, fcntl(fds[1], F_DUPFD, 50));
    EXPECT(51, fcntl(fds[1], F_DUPFD_CLOEXEC, 50));
    EXPECT(-EBADF, fcntl(99, F_DUPFD, 0));
    EXPECT(52, dup2(51, 52));
    EXPECT(-EBADF, dup2(99, 53));
    close(50);
    close(51);
    EXPECT(1, write(52, data, 1));
    EXPECT(1, read(fds[0], buffer, 10));
    close(52);

    EXPECT(1, write(fds[1], data, 1));
    FD_ZERO(&input);
    FD_ZERO(&except);
    FD_SET(fds[0], &input);
    FD_SET(fds[0], &except);
    EXPECT(1, select(fds[1] + 1, &input, NULL, &except, &none));
    CHECK(FD_ISSET(fds[0], &input) && !FD_ISSET(fds[0], &except));
    FD_ZERO(&input);
    FD_SET(fds[0], &except);
    EXPECT(0, select(fds[1] + 1, &input, NULL, &except, &none));
    close_both(fds);
    return 0;
}

int nonblock() {
    int fds[2];
    for (int i = 0; i < 2; i++) {
        if (i == 0) {
            pipe(fds);
        } else {
            socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
        }
        EXPECT(0, read(fds[0], buffer, 0)); // does not wait
        set_nonblock(fds[0]);
        set_nonblock(fds[1]);
        EXPECT(-EAGAIN, read(fds[0], buffer, 1));
        CHECK(fill(fds[1], 4096) == (i == 0 ? 65536 : 180224));
        EXPECT(i == 0 ? 65536 : 180224, read(fds[0], buffer, MAX_SIZE));
        EXPECT(-EAGAIN, read(fds[0], buffer, 1));
        EXPECT(1, write(fds[1], data, 1));
        close(fds[1]);
        EXPECT(1, read(fds[0], buffer, 10));
        EXPECT(0, read(fds[0], buffer, 10));
        close(fds[0]);
    }
    return 0;
}

int pipe_size() {
    int fds[2];
    pipe(fds);
    EXPECT(65536, fcntl(fds[0], F_GETPIPE_SZ));
    EXPECT(8192, fcntl(fds[0], F_SETPIPE_SZ, 5000));
    EXPECT(8192, fcntl(fds[1], F_GETPIPE_SZ));
    EXPECT(4096, fcntl(fds[0], F_SETPIPE_SZ, 1));
    EXPECT(4096, fcntl(fds[0], F_SETPIPE_SZ, 0));
    EXPECT(524288, fcntl(fds[0], F_SETPIPE_SZ, 300000));
    EXPECT(200000, write(fds[1], data, 200000));
    EXPECT(-EBUSY, fcntl(fds[0], F_SETPIPE_SZ, 65536));
    EXPECT(-EPERM, fcntl(fds[0], F_SETPIPE_SZ, 1u << 31));
    close_both(fds);
    return 0;
}

int pipe_broken() {
    int fds[2];
    sigset_t pipe_set, set;
    struct iovec iov = {.iov_base = data, .iov_len = 3};
    start();
    pipe(fds);
    EXPECT(-EBADF, write(fds[0], data, 1));
    EXPECT(-EBADF, read(fds[1], buffer, 1));
    close(fds[0]);
    EXPECT(-EPIPE, write(fds[1], data, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(-EPIPE, writev(fds[1], &iov, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(0, write(fds[1], data, 0));
    CHECK(take_handled() == 0);

    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    sigprocmask(SIG_BLOCK, &pipe_set, NULL);
    EXPECT(-EPIPE, write(fds[1], data, 1));
    CHECK(take_handled() == 0 && sigpending(&set) == 0 && sigismember(&set, SIGPIPE));
    sigprocmask(SIG_UNBLOCK, &pipe_set, NULL);
    CHECK(take_handled() == SIGPIPE);

    set_handler(SIGPIPE, SIG_IGN, 0);
    EXPECT(-EPIPE, write(fds[1], data, 1));
    set_handler(SIGPIPE, SIG_DFL, 0);
    close(fds[1]);
    return 0;
}

int pipe_waits() {
    int fds[2];
    struct action action;
    start();
    fill_data();
    pipe(fds);
    later(&action, do_drain, fds[0], 0);
    EXPECT(MAX_SIZE, write(fds[1], data, MAX_SIZE));
    close(fds[1]);
    CHECK(finish(&action) == MAX_SIZE);
    close(fds[0]);

    // A signal ends it, with what was written until then
    pipe(fds);
    later(&action, do_kill, 0, SIGUSR1);
    EXPECT(65536, write(fds[1], data, 100000));
    finish(&action);
    CHECK(take_handled() == SIGUSR1);
    later(&action, do_kill, 0, SIGUSR1);
    EXPECT(-EINTR, write(fds[1], data, 1));
    finish(&action);
    CHECK(take_handled() == SIGUSR1);
    close_both(fds);

    // With SA_RESTART it goes on when nothing was written
    pipe(fds);
    EXPECT(65536, write(fds[1], data, 65536));
    later(&action, do_kill_and_drain, fds[0], SIGUSR2);
    EXPECT(300, write(fds[1], data + 65536 % 251, 300));
    CHECK(take_handled() == SIGUSR2);
    close(fds[1]);
    CHECK(finish(&action) == 65836);
    close(fds[0]);
    return 0;
}

int pipe_waits_broken() {
    int fds[2];
    struct action action;
    start();
    pipe(fds);
    close(fds[0]);
    CHECK(events_of(fds[1]) == (POLLOUT | POLLERR));
    close(fds[1]);

    pipe(fds);
    later(&action, do_close, fds[0], 0);
    EXPECT(65536, write(fds[1], data, 100000));
    finish(&action);
    CHECK(take_handled() == SIGPIPE);
    close(fds[1]);

    pipe(fds);
    EXPECT(65536, write(fds[1], data, 65536));
    later(&action, do_close, fds[0], 0);
    EXPECT(-EPIPE, write(fds[1], data, 1));
    finish(&action);
    CHECK(take_handled() == SIGPIPE);
    close(fds[1]);
    return 0;
}

static int fill_pair(int type, int size, int *fds) {
    socketpair(AF_UNIX, type | SOCK_NONBLOCK, 0, fds);
    return fill(fds[1], size);
}

// The kernel counts the memory that it takes for a write, and reports space when three quarters are free
int pair_fill() {
    const int sizes[][3] = {{1, 278, 209}, {1000, 93000, 70000}, {4096, 180224, 139264}, {50000, 236544, 200000},
                            {200000, 236544, 200000}, {MAX_SIZE, 219264, 200000}};
    int fds[2];
    for (int i = 0; i < 6; i++) {
        int size = sizes[i][0], read_size = size < 50000 ? size : 50000, count = 0;
        CHECK(fill_pair(SOCK_STREAM, size, fds) == sizes[i][1]);
        CHECK(events_of(fds[1]) == 0 && events_of(fds[0]) == (POLLIN | POLLOUT));
        CHECK(available(fds[0]) == sizes[i][1] && available(fds[1]) == 0);
        while (events_of(fds[1]) == 0) {
            long received = CALL(read(fds[0], buffer, read_size));
            CHECK(received > 0);
            count += received;
        }
        CHECK(count == sizes[i][2]);
        close_both(fds);
    }

    int size = 10000;
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    EXPECT(19872, send(fds[1], data, 100000, MSG_DONTWAIT));
    EXPECT(-EAGAIN, send(fds[1], data, 1, MSG_DONTWAIT));
    close_both(fds);
    return 0;
}

int pair_broken() {
    int fds[2];
    start();
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    EXPECT(-EISCONN, sendto(fds[0], data, 1, 0, (struct sockaddr *) data, 2));
    close(fds[1]);
    EXPECT(-EPIPE, write(fds[0], data, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(-EPIPE, write(fds[0], data, 0));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(-EPIPE, send(fds[0], data, 1, MSG_NOSIGNAL));
    CHECK(take_handled() == 0);
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    EXPECT(0, read(fds[0], buffer, 1));
    close(fds[0]);

    // Closed with something left to read
    for (int i = 0; i < 2; i++) {
        socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
        EXPECT(5, write(fds[0], data, 5));
        close(fds[1]);
        CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP));
        if (i == 0) {
            CHECK(error_of(fds[0]) == ECONNRESET && error_of(fds[0]) == 0);
        } else {
            EXPECT(-ECONNRESET, read(fds[0], buffer, 1));
        }
        EXPECT(0, read(fds[0], buffer, 1));
        close(fds[0]);
    }
    return 0;
}

int pair_shutdown() {
    int fds[2];
    start();
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    EXPECT(-EINVAL, shutdown(fds[0], 3));
    EXPECT(0, shutdown(fds[0], SHUT_WR));
    EXPECT(-EPIPE, write(fds[0], data, 1));
    CHECK(take_handled() == SIGPIPE);
    CHECK(events_of(fds[0]) == POLLOUT && events_of(fds[1]) == (POLLIN | POLLOUT | POLLRDHUP));
    EXPECT(3, write(fds[1], data, 3));
    EXPECT(0, shutdown(fds[0], SHUT_RD));
    EXPECT(-EPIPE, write(fds[1], data, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(3, read(fds[0], buffer, 10));
    EXPECT(0, read(fds[0], buffer, 10));
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    CHECK(events_of(fds[1]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    close_both(fds);
    return 0;
}

int pair_waits() {
    int fds[2];
    struct action action;
    start();
    fill_data();
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    later(&action, do_drain, fds[0], 0);
    EXPECT(MAX_SIZE, send(fds[1], data, MAX_SIZE, 0));
    close(fds[1]);
    CHECK(finish(&action) == MAX_SIZE);
    close(fds[0]);

    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    set_time(fds[1], SO_SNDTIMEO, 20);
    set_time(fds[1], SO_RCVTIMEO, 2000);
    EXPECT(219264, write(fds[1], data, MAX_SIZE));
    EXPECT(-EAGAIN, write(fds[1], data, 1));
    set_time(fds[1], SO_SNDTIMEO, 2000);
    later(&action, do_kill, 0, SIGUSR2);
    EXPECT(-EINTR, write(fds[1], data, 1)); // no SA_RESTART with a time limit
    finish(&action);
    later(&action, do_kill, 0, SIGUSR2);
    EXPECT(-EINTR, read(fds[1], buffer, 1));
    finish(&action);
    CHECK(take_handled() == SIGUSR2 * 100 + SIGUSR2);
    close_both(fds);

    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    later(&action, do_close, fds[0], 0);
    EXPECT(219264, write(fds[1], data, MAX_SIZE));
    finish(&action);
    CHECK(take_handled() == 0);
    EXPECT(-EPIPE, write(fds[1], data, 1));
    CHECK(take_handled() == SIGPIPE);
    close(fds[1]);
    return 0;
}

int packets() {
    int fds[2];
    struct iovec iov = {.iov_base = buffer, .iov_len = 4};
    struct msghdr msg;
    start();
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds);
    EXPECT(10, write(fds[0], "0123456789", 10));
    EXPECT(0, send(fds[0], data, 0, 0)); // an empty one arrives too
    EXPECT(3, sendto(fds[0], "abc", 3, MSG_EOR, (struct sockaddr *) data, 2));
    EXPECT(7, write(fds[0], "defghij", 7));
    CHECK(available(fds[1]) == 20);
    EXPECT(2, recv(fds[1], buffer, 2, MSG_PEEK));
    EXPECT(10, recv(fds[1], buffer, 4, MSG_PEEK | MSG_TRUNC));
    EXPECT(4, read(fds[1], buffer, 4)); // the rest of it is lost
    CHECK(memcmp(buffer, "0123", 4) == 0 && events_of(fds[1]) == (POLLIN | POLLOUT));
    EXPECT(0, read(fds[1], buffer, 10));
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    EXPECT(3, recvmsg(fds[1], &msg, 0));
    CHECK(msg.msg_flags == 0 || msg.msg_flags == MSG_EOR);
    EXPECT(4, recvmsg(fds[1], &msg, 0));
    CHECK(msg.msg_flags == MSG_TRUNC && memcmp(buffer, "defg", 4) == 0);
    EXPECT(-EAGAIN, recv(fds[1], buffer, 1, MSG_DONTWAIT));
    EXPECT(-EMSGSIZE, write(fds[0], data, 212992 - 31));
    EXPECT(212992 - 32, write(fds[0], data, 212992 - 32));
    EXPECT(5, write(fds[1], data, 5));
    close(fds[1]);
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP));
    EXPECT(-ECONNRESET, write(fds[0], data, 1)); // something was left to read
    EXPECT(-EPIPE, write(fds[0], data, 1));
    CHECK(take_handled() == 0);
    EXPECT(5, read(fds[0], buffer, 10));
    EXPECT(0, read(fds[0], buffer, 10));
    close(fds[0]);

    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds);
    EXPECT(3, write(fds[0], data, 3));
    EXPECT(5, write(fds[1], data, 5));
    close(fds[1]);
    EXPECT(-ECONNRESET, read(fds[0], buffer, 10)); // before what can be read
    EXPECT(5, read(fds[0], buffer, 10));
    close(fds[0]);

    CHECK(fill_pair(SOCK_SEQPACKET, 4096, fds) == 26 * 4096);
    close_both(fds);
    CHECK(fill_pair(SOCK_SEQPACKET, 50000, fds) == 200000);
    close_both(fds);
    return 0;
}

struct message {
    struct msghdr msg;
    unsigned int size;
};

static void set_message(struct message *message, struct iovec *iov, size_t size) {
    memset(message, 0, sizeof(*message));
    iov->iov_base = data;
    iov->iov_len = size;
    message->msg.msg_iov = iov;
    message->msg.msg_iovlen = 1;
}

int messages_wait() {
    int fds[2];
    struct action action;
    struct message messages[3];
    struct iovec iov[3];
    start();
    fill_data();
    for (int i = 0; i < 3; i++) {
        set_message(messages + i, iov + i, 251 * 1000); // each starts with the first of the data
    }
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    later(&action, do_drain, fds[0], 0);
    EXPECT(3, syscall(__NR_sendmmsg, fds[1], messages, 3, 0));
    CHECK(messages[0].size == 251000 && messages[1].size == 251000 && messages[2].size == 251000);
    close(fds[1]);
    CHECK(finish(&action) == 753000);
    close(fds[0]);

    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    for (int i = 0; i < 3; i++) {
        set_message(messages + i, iov + i, 150000);
    }
    EXPECT(2, syscall(__NR_sendmmsg, fds[1], messages, 3, MSG_DONTWAIT));
    CHECK(messages[0].size == 150000 && messages[1].size == 73088);
    EXPECT(-EAGAIN, syscall(__NR_sendmmsg, fds[1], messages, 3, MSG_DONTWAIT));
    close(fds[0]);
    EXPECT(-EPIPE, syscall(__NR_sendmmsg, fds[1], messages, 3, 0));
    CHECK(take_handled() == SIGPIPE);
    close(fds[1]);
    return 0;
}

static struct sockaddr_in loopback(int port) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}

static int tcp() {
    return socket(AF_INET, SOCK_STREAM, 0);
}

static int tcp_nonblock() {
    return socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
}

static int listener(struct sockaddr_in *address) {
    int fd = tcp();
    socklen_t size = sizeof(*address);
    *address = loopback(0);
    bind(fd, (struct sockaddr *) address, size);
    listen(fd, 5);
    getsockname(fd, (struct sockaddr *) address, &size);
    return fd;
}

static int connect_to(int fd, const struct sockaddr_in *address) {
    return connect(fd, (const struct sockaddr *) address, sizeof(*address));
}

// A port at which nobody listens
static struct sockaddr_in unused_port() {
    struct sockaddr_in address;
    close(listener(&address));
    return address;
}

static void tcp_pair(int *fds) {
    struct sockaddr_in address;
    int fd = listener(&address);
    fds[0] = tcp();
    connect_to(fds[0], &address);
    fds[1] = accept(fd, NULL, NULL);
    close(fd);
}

static int peer_of(int fd) {
    struct sockaddr_in address;
    socklen_t size = sizeof(address);
    return getpeername(fd, (struct sockaddr *) &address, &size);
}

static void reset(int fd) {
    struct linger linger = {.l_onoff = 1, .l_linger = 0};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
    close(fd);
    usleep(20000);
}

int tcp_unconnected() {
    struct sockaddr_in none = unused_port(), address;
    start();
    int fd = tcp();
    CHECK(events_of(fd) == (POLLOUT | POLLHUP));
    EXPECT(-ENOTCONN, read(fd, buffer, 1));
    EXPECT(-EPIPE, write(fd, data, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(-EPIPE, send(fd, data, 1, MSG_NOSIGNAL));
    CHECK(take_handled() == 0);
    EXPECT(-ENOTCONN, peer_of(fd));
    EXPECT(-EINVAL, accept(fd, NULL, NULL));
    CHECK(error_of(fd) == 0 && available(fd) == 0);

    // One that failed to connect may try again
    EXPECT(-ECONNREFUSED, connect_to(fd, &none));
    CHECK(events_of(fd) == (POLLOUT | POLLHUP) && error_of(fd) == 0);
    EXPECT(-ENOTCONN, read(fd, buffer, 1));
    int server = listener(&address);
    EXPECT(0, connect_to(fd, &address));
    CHECK(events_of(fd) == POLLOUT);
    EXPECT(-EISCONN, connect_to(fd, &address));
    EXPECT(-EINVAL, accept(fd, NULL, NULL));
    EXPECT(-EINVAL, listen(fd, 1));
    EXPECT(0, peer_of(fd));
    close(fd);
    close(server);
    return 0;
}

int tcp_listener() {
    struct sockaddr_in address;
    struct action action;
    int on = 1, value = 0;
    socklen_t size = sizeof(value);
    start();
    int server = listener(&address);
    setsockopt(server, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    CHECK(events_of(server) == 0);
    int fd = tcp();
    EXPECT(0, connect_to(fd, &address));
    CHECK(wait_for(server, POLLIN) == POLLIN);
    int client = accept(server, NULL, NULL);
    CHECK(getsockopt(client, IPPROTO_TCP, TCP_NODELAY, &value, &size) == 0 && value != 0);
    EXPECT(-ENOTCONN, read(server, buffer, 1));
    EXPECT(-EPIPE, write(server, data, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(-EISCONN, connect_to(server, &address));
    EXPECT(-EINVAL, bind(server, (struct sockaddr *) &address, sizeof(address)));
    EXPECT(-EINVAL, available(server));
    EXPECT(0, listen(server, 3));

    // Ends the accept of another thread
    later(&action, do_shutdown, server, 0);
    EXPECT(-EINVAL, accept(server, NULL, NULL));
    finish(&action);
    CHECK(events_of(server) == (POLLOUT | POLLHUP));
    EXPECT(-EINVAL, accept(server, NULL, NULL));
    close(server);

    server = listener(&address);
    set_nonblock(server);
    EXPECT(-EAGAIN, accept(server, NULL, NULL));
    close(server);
    close(client);
    close(fd);
    return 0;
}

int tcp_connect() {
    struct sockaddr_in address;
    fd_set writable;
    struct timeval time = {.tv_sec = 5, .tv_usec = 0};
    start();
    int server = listener(&address);
    int fd = tcp_nonblock();
    EXPECT(-EINPROGRESS, connect_to(fd, &address));
    CHECK(wait_for(fd, POLLOUT) == POLLOUT && events_of(fd) == POLLOUT && error_of(fd) == 0);
    EXPECT(0, connect_to(fd, &address)); // tells that it is there
    EXPECT(-EISCONN, connect_to(fd, &address));
    EXPECT(-EAGAIN, read(fd, buffer, 1));
    close(fd);

    fd = tcp_nonblock();
    EXPECT(-EINPROGRESS, connect_to(fd, &address));
    FD_ZERO(&writable);
    FD_SET(fd, &writable);
    EXPECT(1, select(fd + 1, NULL, &writable, NULL, &time));
    CHECK(FD_ISSET(fd, &writable));
    EXPECT(3, write(fd, data, 3));
    close(accept(server, NULL, NULL));
    int client = accept(server, NULL, NULL);
    EXPECT(3, read(client, buffer, 10));
    close(client);
    close(fd);
    EXPECT(-EBADF, select(fd + 1, NULL, &writable, NULL, &time));
    close(server);
    return 0;
}

int tcp_refused() {
    struct sockaddr_in none = unused_port(), address;
    start();
    int fd = tcp_nonblock();
    EXPECT(-EINPROGRESS, connect_to(fd, &none));
    CHECK(wait_for(fd, POLLOUT) == (POLLOUT | POLLERR | POLLHUP));
    CHECK(events_of(fd) == (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP));
    CHECK(error_of(fd) == ECONNREFUSED && error_of(fd) == 0);
    CHECK(events_of(fd) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    EXPECT(0, read(fd, buffer, 1));
    EXPECT(-EPIPE, write(fd, data, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(-ECONNABORTED, connect_to(fd, &none));
    EXPECT(-EINPROGRESS, connect_to(fd, &none));
    CHECK(wait_for(fd, POLLOUT) != -1);
    EXPECT(-ECONNREFUSED, connect_to(fd, &none));
    EXPECT(-EPIPE, write(fd, data, 1));
    EXPECT(-ENOTCONN, read(fd, buffer, 1));
    EXPECT(-EINPROGRESS, connect_to(fd, &none));
    CHECK(wait_for(fd, POLLOUT) != -1);
    EXPECT(-ECONNREFUSED, read(fd, buffer, 1));

    int server = listener(&address);
    EXPECT(-ECONNABORTED, connect_to(fd, &address));
    EXPECT(-EINPROGRESS, connect_to(fd, &address));
    CHECK(wait_for(fd, POLLOUT) == POLLOUT);
    EXPECT(1, write(fd, data, 1));
    close(fd);
    close(server);
    return 0;
}

// On Linux a connection waits that the listener has no room for
int tcp_pending() {
    struct sockaddr_in address = loopback(0);
    struct action action;
    socklen_t size = sizeof(address);
    int fds[32], count = 0, fd;
    start();
    int server = tcp();
    bind(server, (struct sockaddr *) &address, size);
    listen(server, 0);
    getsockname(server, (struct sockaddr *) &address, &size);
    do {
        CHECK(count < 32);
        fd = fds[count++] = tcp_nonblock();
        EXPECT(-EINPROGRESS, connect_to(fd, &address));
        usleep(10000);
    } while (events_of(fd) == POLLOUT);
    CHECK(events_of(fd) == 0 && error_of(fd) == 0);
    EXPECT(-EALREADY, connect_to(fd, &address));
    EXPECT(-EAGAIN, read(fd, buffer, 1));
    EXPECT(-EAGAIN, write(fd, data, 1));
    EXPECT(-ENOTCONN, peer_of(fd));
    EXPECT(0, shutdown(fd, SHUT_WR));
    CHECK(events_of(fd) == (POLLOUT | POLLERR | POLLHUP));
    close(fd);

    fd = tcp();
    set_time(fd, SO_SNDTIMEO, 30);
    EXPECT(-EINPROGRESS, connect_to(fd, &address));
    EXPECT(-EALREADY, connect_to(fd, &address));
    EXPECT(-EAGAIN, write(fd, data, 1));
    CHECK(events_of(fd) == 0);
    close(fd);

    fd = tcp();
    later(&action, do_kill, 0, SIGUSR1);
    EXPECT(-EINTR, connect_to(fd, &address));
    finish(&action);
    CHECK(take_handled() == SIGUSR1 && events_of(fd) == 0); // it goes on
    set_nonblock(fd);
    EXPECT(-EALREADY, connect_to(fd, &address));
    close(fd);
    while (count > 1) {
        close(fds[--count - 1]);
    }
    close(server);
    return 0;
}

int tcp_ended() {
    int fds[2];
    start();
    tcp_pair(fds);
    EXPECT(5, write(fds[1], data, 5));
    CHECK(wait_for(fds[0], POLLIN) == POLLIN && available(fds[0]) == 5);
    close(fds[1]);
    usleep(20000);
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLRDHUP));
    EXPECT(3, read(fds[0], buffer, 3));
    EXPECT(2, read(fds[0], buffer, 3));
    EXPECT(0, read(fds[0], buffer, 3));
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLRDHUP));
    EXPECT(1, write(fds[0], data, 1)); // which the other side answers with a reset
    usleep(20000);
    EXPECT(-EPIPE, write(fds[0], data, 1));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(0, read(fds[0], buffer, 1));
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP) && error_of(fds[0]) == 0);
    close(fds[0]);
    return 0;
}

int tcp_reset() {
    int fds[2];
    start();
    tcp_pair(fds);
    reset(fds[1]);
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP));
    EXPECT(-ECONNRESET, read(fds[0], buffer, 3)); // the next call gives the error, whichever it is
    EXPECT(0, read(fds[0], buffer, 3));
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    EXPECT(-EPIPE, write(fds[0], data, 3));
    CHECK(take_handled() == SIGPIPE);
    EXPECT(-ENOTCONN, peer_of(fds[0]));
    EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_WR));
    close(fds[0]);

    tcp_pair(fds);
    reset(fds[1]);
    CHECK(error_of(fds[0]) == ECONNRESET && error_of(fds[0]) == 0);
    EXPECT(0, read(fds[0], buffer, 3));
    close(fds[0]);

    tcp_pair(fds);
    reset(fds[1]);
    EXPECT(-ECONNRESET, write(fds[0], data, 3));
    EXPECT(-EPIPE, write(fds[0], data, 3));
    CHECK(take_handled() == SIGPIPE);
    close(fds[0]);

    // One that is closed with something left to read is reset too
    tcp_pair(fds);
    EXPECT(3, write(fds[0], data, 3));
    CHECK(wait_for(fds[1], POLLIN) == POLLIN);
    close(fds[1]);
    usleep(20000);
    EXPECT(-ECONNRESET, read(fds[0], buffer, 3));
    close(fds[0]);
    return 0;
}

int tcp_shutdown() {
    int fds[2];
    start();
    tcp_pair(fds);
    EXPECT(0, shutdown(fds[0], SHUT_RD));
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLRDHUP));
    EXPECT(0, read(fds[0], buffer, 3));
    EXPECT(5, write(fds[1], data, 5));
    usleep(20000);
    EXPECT(3, read(fds[0], buffer, 3)); // what still comes can be read
    EXPECT(3, write(fds[0], data, 3));
    EXPECT(-EINVAL, shutdown(fds[0], 3));
    EXPECT(0, shutdown(fds[0], SHUT_RDWR));
    EXPECT(2, read(fds[0], buffer, 3));
    EXPECT(0, read(fds[0], buffer, 3));
    EXPECT(-EPIPE, write(fds[0], data, 3));
    CHECK(take_handled() == SIGPIPE);
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    usleep(20000);
    CHECK(events_of(fds[1]) == (POLLIN | POLLOUT | POLLRDHUP));
    close_both(fds);

    tcp_pair(fds);
    EXPECT(0, shutdown(fds[0], SHUT_WR));
    usleep(20000);
    CHECK(events_of(fds[0]) == POLLOUT && events_of(fds[1]) == (POLLIN | POLLOUT | POLLRDHUP));
    EXPECT(3, write(fds[1], data, 3));
    CHECK(wait_for(fds[0], POLLIN) == POLLIN && events_of(fds[0]) == (POLLIN | POLLOUT));
    EXPECT(0, shutdown(fds[1], SHUT_WR));
    usleep(20000);
    CHECK(events_of(fds[0]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    CHECK(events_of(fds[1]) == (POLLIN | POLLOUT | POLLHUP | POLLRDHUP));
    EXPECT(3, read(fds[0], buffer, 10));
    EXPECT(0, read(fds[0], buffer, 10));
    close_both(fds);
    return 0;
}

int tcp_waits() {
    int fds[2];
    struct action action;
    start();
    fill_data();
    tcp_pair(fds);
    later(&action, do_drain, fds[1], 0);
    for (int i = 0; i < 8; i++) {
        EXPECT(251 * 4000, write(fds[0], data, 251 * 4000));
    }
    close(fds[0]);
    CHECK(finish(&action) == 8 * 251 * 4000);
    close(fds[1]);

    tcp_pair(fds);
    set_time(fds[0], SO_SNDTIMEO, 50);
    long written;
    while ((written = CALL(write(fds[0], data, MAX_SIZE))) > 0) {
    }
    CHECK(written == -EAGAIN);
    set_nonblock(fds[0]);
    fill_up(fds[0], MAX_SIZE);
    set_blocking(fds[0], 1);
    CHECK(events_of(fds[0]) == 0);
    EXPECT(-EAGAIN, send(fds[0], data, 1, MSG_DONTWAIT));
    EXPECT(-EAGAIN, write(fds[0], data, 1));
    set_time(fds[0], SO_SNDTIMEO, 5000);
    later(&action, do_kill, 0, SIGUSR1);
    EXPECT(-EINTR, write(fds[0], data, 1));
    finish(&action);
    CHECK(take_handled() == SIGUSR1);
    later(&action, do_close, fds[1], 0);
    EXPECT(-ECONNRESET, write(fds[0], data, 1));
    finish(&action);
    CHECK(take_handled() == 0);
    EXPECT(-EPIPE, write(fds[0], data, 1));
    CHECK(take_handled() == SIGPIPE);
    close(fds[0]);
    return 0;
}

int datagrams() {
    struct sockaddr_in address = loopback(0);
    socklen_t size = sizeof(address);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    bind(fd, (struct sockaddr *) &address, size);
    getsockname(fd, (struct sockaddr *) &address, &size);
    int peer = socket(AF_INET, SOCK_DGRAM, 0);
    connect(peer, (struct sockaddr *) &address, size);
    EXPECT(5, write(peer, data, 5));
    EXPECT(3, write(peer, data, 3));
    CHECK(wait_for(fd, POLLIN) == POLLIN && available(fd) == 5); // the first one
    EXPECT(0, read(fd, buffer, 0));
    EXPECT(5, read(fd, buffer, 10));
    CHECK(wait_for(fd, POLLIN) == POLLIN && available(fd) == 3);
    close(fd);
    EXPECT(1, write(peer, data, 1)); // nobody is at the port any more
    CHECK(wait_for(peer, POLLIN) == POLLERR);
    CHECK(error_of(peer) == ECONNREFUSED && error_of(peer) == 0 && events_of(peer) == POLLOUT);
    close(peer);
    return 0;
}

static int epoll_events(int epoll, int timeout) {
    struct epoll_event event;
    int count = epoll_wait(epoll, &event, 1, timeout);
    return count == 1 ? (int) event.events : count;
}

// With EPOLLET an event comes again only when there is space once more after there was none
static int edge_of(int fd, int peer, int fill_size) {
    struct epoll_event event = {.events = EPOLLOUT | EPOLLET};
    int epoll = epoll_create(1);
    set_nonblock(fd);
    set_nonblock(peer);
    CHECK(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == 0);
    CHECK(epoll_events(epoll, 0) == EPOLLOUT);
    CHECK(epoll_events(epoll, 0) == 0);
    fill_up(fd, fill_size);
    CHECK(epoll_events(epoll, 0) == 0);
    int ready = 0;
    for (int i = 0; i < 500 && ready == 0; i++) {
        while (read(peer, buffer, MAX_SIZE) > 0) {
        }
        ready = epoll_events(epoll, 10);
    }
    CHECK(ready == EPOLLOUT);
    CHECK(epoll_events(epoll, 0) == 0);
    EXPECT(1, write(fd, data, 1));
    close(epoll);
    return 0;
}

int edges() {
    int fds[2], line;
    pipe(fds);
    CHECK((line = edge_of(fds[1], fds[0], 4096)) == 0);
    close_both(fds);
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    CHECK((line = edge_of(fds[1], fds[0], 4096)) == 0);
    close_both(fds);
    tcp_pair(fds);
    CHECK((line = edge_of(fds[1], fds[0], MAX_SIZE)) == 0);
    close_both(fds);
    return 0;
}
