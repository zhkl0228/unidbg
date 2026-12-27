#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

// Sends and receives datagrams, for UdpTest. A function returns 0, or the line of what was wrong. The expected values
// are those of Linux, where "gcc -shared" builds this too.

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define FAILS(call, error) CHECK((errno = 0, call) == -1 && errno == (error))

typedef struct sockaddr Address;

static struct sockaddr_in loopback(int port) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}

// A socket at a free port of the loopback address, which it tells.
static int open_bound(struct sockaddr_in *address) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    socklen_t length = sizeof(*address);
    *address = loopback(0);
    if (bind(fd, (Address *) address, sizeof(*address)) || getsockname(fd, (Address *) address, &length)) {
        return -1;
    }
    return fd;
}

static int is_same(struct sockaddr_in *one, struct sockaddr_in *other) {
    return one->sin_family == other->sin_family && one->sin_port == other->sin_port && one->sin_addr.s_addr == other->sin_addr.s_addr;
}

static long millis() {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

int addresses() {
    struct sockaddr_in address, name;
    socklen_t length = sizeof(name);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(getsockname(fd, (Address *) &name, &length) == 0);
    CHECK(length == sizeof(name) && name.sin_family == AF_INET && name.sin_port == 0 && name.sin_addr.s_addr == 0);
    FAILS(getpeername(fd, (Address *) &name, &length), ENOTCONN);
    FAILS(write(fd, "a", 1), EDESTADDRREQ);

    int bound = open_bound(&address);
    CHECK(bound != -1 && ntohs(address.sin_port) != 0 && address.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    struct sockaddr_in any = loopback(0);
    FAILS(bind(bound, (Address *) &any, sizeof(any)), EINVAL); // it has one
    int second_user = socket(AF_INET, SOCK_DGRAM, 0);
    FAILS(bind(second_user, (Address *) &address, sizeof(address)), EADDRINUSE);
    close(second_user);
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(tcp, (Address *) &any, sizeof(any)) == 0);
    FAILS(bind(tcp, (Address *) &any, sizeof(any)), EINVAL);
    FAILS(getpeername(tcp, (Address *) &name, &length), ENOTCONN);
    close(tcp);

    CHECK(connect(fd, (Address *) &address, sizeof(address)) == 0);
    CHECK(getpeername(fd, (Address *) &name, &length) == 0 && is_same(&name, &address));
    CHECK(getsockname(fd, (Address *) &name, &length) == 0 && name.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && name.sin_port != 0);
    struct sockaddr_in second;
    int other = open_bound(&second);
    CHECK(connect(fd, (Address *) &second, sizeof(second)) == 0); // again, to another peer
    CHECK(getpeername(fd, (Address *) &name, &length) == 0 && is_same(&name, &second));
    close(other);
    close(bound);
    close(fd);
    return 0;
}

int send_and_receive() {
    char buf[16];
    struct sockaddr_in server_address, client_address, from;
    socklen_t length = sizeof(from);
    int server = open_bound(&server_address), client = open_bound(&client_address);

    CHECK(sendto(client, "one", 3, 0, (Address *) &server_address, sizeof(server_address)) == 3);
    CHECK(sendto(client, "", 0, MSG_NOSIGNAL, (Address *) &server_address, sizeof(server_address)) == 0);
    CHECK(sendto(client, "three", 5, MSG_DONTWAIT, (Address *) &server_address, sizeof(server_address)) == 5);

    CHECK(recvfrom(server, buf, sizeof(buf), MSG_PEEK, NULL, NULL) == 3); // which stays
    memset(&from, 0, sizeof(from));
    CHECK(recvfrom(server, buf, sizeof(buf), 0, (Address *) &from, &length) == 3 && memcmp(buf, "one", 3) == 0);
    CHECK(length == sizeof(from) && is_same(&from, &client_address));
    CHECK(recv(server, buf, sizeof(buf), 0) == 0); // an empty datagram is one too
    CHECK(recv(server, NULL, 0, MSG_PEEK | MSG_TRUNC) == 5); // how long the next is
    CHECK(recv(server, buf, 2, 0) == 2 && memcmp(buf, "th", 2) == 0);
    FAILS(recv(server, buf, sizeof(buf), MSG_DONTWAIT), EAGAIN); // the rest is lost

    CHECK(connect(server, (Address *) &from, sizeof(from)) == 0);
    CHECK(write(server, "reply", 5) == 5 && send(server, "end", 3, 0) == 3);
    CHECK(read(client, buf, sizeof(buf)) == 5 && memcmp(buf, "reply", 5) == 0);
    CHECK(read(client, buf, sizeof(buf)) == 3 && memcmp(buf, "end", 3) == 0);
    close(server);
    close(client);
    return 0;
}

int errors() {
    static char large[65508];
    char buf[4];
    struct sockaddr_in address;
    int closed = open_bound(&address);
    close(closed);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    FAILS(sendto(fd, large, sizeof(large), 0, (Address *) &address, sizeof(address)), EMSGSIZE);
    struct sockaddr_in broadcast = loopback(9);
    broadcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    FAILS(sendto(fd, "a", 1, 0, (Address *) &broadcast, sizeof(broadcast)), EACCES);

    CHECK(sendto(fd, "a", 1, 0, (Address *) &address, sizeof(address)) == 1); // nobody is there, which is not told
    struct pollfd ready = {.events = POLLIN};
    int attempts = 0;
    do { // again when by chance another process has the port meanwhile, or this socket itself
        close(fd);
        close(open_bound(&address));
        fd = socket(AF_INET, SOCK_DGRAM, 0); // macOS may tell the former one late, after it is connected
        CHECK(connect(fd, (Address *) &address, sizeof(address)) == 0);
        CHECK(write(fd, "a", 1) == 1);
        ready.fd = fd;
    } while ((poll(&ready, 1, 1000) != 1 || ready.revents != POLLERR) && ++attempts < 3);
    CHECK(ready.revents == POLLERR); // but to a connected socket it is
    FAILS(read(fd, buf, sizeof(buf)), ECONNREFUSED);
    FAILS(recv(fd, buf, sizeof(buf), MSG_DONTWAIT), EAGAIN);
    close(fd);
    return 0;
}

int waiting() {
    char buf[8];
    struct sockaddr_in address;
    int fd = open_bound(&address);
    struct timeval timeout = {.tv_sec = 0, .tv_usec = 50000};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    long start = millis();
    FAILS(recv(fd, buf, sizeof(buf), 0), EAGAIN);
    CHECK(millis() - start >= 49 && millis() - start < 5000);

    struct pollfd ready = {.fd = fd, .events = POLLIN | POLLOUT};
    CHECK(poll(&ready, 1, 0) == 1 && ready.revents == POLLOUT);
    ready.events = POLLIN;
    CHECK(poll(&ready, 1, 20) == 0);
    int epoll = epoll_create(1);
    struct epoll_event event = {.events = EPOLLIN | EPOLLET, .data.fd = fd}, happened;
    CHECK(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == 0);
    CHECK(epoll_wait(epoll, &happened, 1, 0) == 0);

    CHECK(sendto(fd, "self", 4, 0, (Address *) &address, sizeof(address)) == 4);
    CHECK(poll(&ready, 1, 5000) == 1 && ready.revents == POLLIN);
    CHECK(epoll_wait(epoll, &happened, 1, 5000) == 1 && happened.events == EPOLLIN && happened.data.fd == fd);
    CHECK(epoll_wait(epoll, &happened, 1, 0) == 0); // it was told
    CHECK(recv(fd, buf, sizeof(buf), 0) == 4);

    CHECK(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    FAILS(recv(fd, buf, sizeof(buf), 0), EAGAIN);
    close(epoll);
    close(fd);
    return 0;
}

static void *close_later(void *arg) {
    usleep(20000);
    close((int) (long) arg);
    return NULL;
}

// The kernel keeps the socket until the call returns
int closing() {
    char buf[8];
    struct sockaddr_in address;
    struct timeval timeout = {.tv_sec = 0, .tv_usec = 60000};
    for (int i = 0; i < 2; i++) {
        int fd = open_bound(&address);
        CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
        pthread_t thread;
        CHECK(pthread_create(&thread, NULL, close_later, (void *) (long) fd) == 0);
        long start = millis();
        FAILS(i == 0 ? recv(fd, buf, sizeof(buf), 0) : read(fd, buf, sizeof(buf)), EAGAIN);
        CHECK(millis() - start >= 59);
        CHECK(pthread_join(thread, NULL) == 0);
        FAILS(recv(fd, buf, sizeof(buf), 0), EBADF);
    }
    return 0;
}

static void *upper_case(void *arg) {
    int fd = (int) (long) arg;
    char buf[64];
    ssize_t size;
    struct sockaddr_in from;
    socklen_t length = sizeof(from);
    while ((size = recvfrom(fd, buf, sizeof(buf), 0, (Address *) &from, &length)) > 0) {
        for (int i = 0; i < size; i++) {
            buf[i] -= 'a' - 'A';
        }
        sendto(fd, buf, size, 0, (Address *) &from, length);
    }
    return (void *) (long) size;
}

// Each side waits for the other
int threads() {
    char buf[64];
    void *ret;
    pthread_t thread;
    struct sockaddr_in address;
    int server = open_bound(&address), client = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(pthread_create(&thread, NULL, upper_case, (void *) (long) server) == 0);
    for (int i = 1; i <= 26; i++) {
        CHECK(sendto(client, "abcdefghijklmnopqrstuvwxyz", i, 0, (Address *) &address, sizeof(address)) == i);
        CHECK(recv(client, buf, sizeof(buf), 0) == i && memcmp(buf, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", i) == 0);
    }
    CHECK(sendto(client, buf, 0, 0, (Address *) &address, sizeof(address)) == 0);
    CHECK(pthread_join(thread, &ret) == 0 && ret == NULL);
    close(server);
    close(client);
    return 0;
}

int messages() {
    char one[4], two[4], control[64];
    struct sockaddr_in address, from;
    int server = open_bound(&address), client = socket(AF_INET, SOCK_DGRAM, 0);
    struct iovec out[3] = {{"abc", 3}, {NULL, 0}, {"defg", 4}}, in[2] = {{one, 4}, {two, 4}};

    struct msghdr message = {.msg_name = &address, .msg_namelen = sizeof(address), .msg_iov = out, .msg_iovlen = 3};
    CHECK(sendmsg(client, &message, MSG_NOSIGNAL) == 7);
    struct msghdr received = {.msg_name = &from, .msg_namelen = sizeof(from), .msg_iov = in, .msg_iovlen = 2,
                              .msg_control = control, .msg_controllen = sizeof(control), .msg_flags = -1};
    CHECK(recvmsg(server, &received, 0) == 7);
    CHECK(memcmp(one, "abcd", 4) == 0 && memcmp(two, "efg", 3) == 0);
    CHECK(received.msg_namelen == sizeof(from) && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && from.sin_port != 0);
    CHECK(received.msg_controllen == 0 && received.msg_flags == 0);

    CHECK(connect(client, (Address *) &address, sizeof(address)) == 0);
    CHECK(writev(client, out, 3) == 7 && writev(client, out, 3) == 7); // two datagrams
    in[1].iov_len = 2;
    CHECK(recvmsg(server, &received, 0) == 6 && received.msg_flags == MSG_TRUNC && memcmp(two, "ef", 2) == 0);
    memset(two, 0, sizeof(two));
    in[1].iov_len = 4;
    CHECK(readv(server, in, 2) == 7 && memcmp(one, "abcd", 4) == 0 && memcmp(two, "efg", 4) == 0);
    FAILS(recvmsg(server, &received, MSG_DONTWAIT), EAGAIN);
    close(server);
    close(client);
    return 0;
}

struct message { // a struct mmsghdr, which Android has since version 5.0, as the two calls for them
    struct msghdr header;
    unsigned int length;
};

static void set_message(struct message *message, struct iovec *buffer, void *data, size_t size, struct sockaddr_in *address) {
    memset(message, 0, sizeof(*message));
    buffer->iov_base = data;
    buffer->iov_len = size;
    message->header.msg_iov = buffer;
    message->header.msg_iovlen = 1;
    message->header.msg_name = address;
    message->header.msg_namelen = address ? sizeof(*address) : 0;
    message->length = 99;
}

static int send_messages(int fd, struct message *messages, unsigned int count, int flags) {
    return syscall(__NR_sendmmsg, fd, messages, count, flags);
}

static int receive_messages(int fd, struct message *messages, unsigned int count, int flags, struct timespec *timeout) {
    return syscall(__NR_recvmmsg, fd, messages, count, flags, timeout);
}

#define WAIT_FOR_ONE 0x10000 // MSG_WAITFORONE

int many_messages() {
    static char large[65508];
    char data[5][8];
    struct message messages[5];
    struct iovec buffers[5];
    struct sockaddr_in server_address, client_address, from[5];
    int server = open_bound(&server_address), client = open_bound(&client_address), fds[2];

    set_message(&messages[0], &buffers[0], "one", 3, &server_address);
    set_message(&messages[1], &buffers[1], "", 0, &server_address);
    set_message(&messages[2], &buffers[2], "three", 5, &server_address);
    CHECK(send_messages(client, messages, 0, 0) == 0);
    CHECK(send_messages(client, messages, 3, MSG_NOSIGNAL) == 3);
    CHECK(messages[0].length == 3 && messages[1].length == 0 && messages[2].length == 5);
    memset(from, 0, sizeof(from));
    for (int i = 0; i < 5; i++) {
        set_message(&messages[i], &buffers[i], data[i], 4, &from[i]);
    }
    CHECK(receive_messages(server, messages, 0, 0, NULL) == 0);
    int count = 0;
    for (int i = 0; count < 3 && i < 1000; i++) { // the loopback may deliver a message after the call that sent it, 12 ms at times
        int received = receive_messages(server, messages + count, 5 - count, MSG_DONTWAIT, NULL);
        CHECK(received > 0 || errno == EAGAIN);
        if (received > 0) {
            count += received;
        } else {
            usleep(1000);
        }
    }
    CHECK(count == 3);
    CHECK(messages[0].length == 3 && memcmp(data[0], "one", 3) == 0 && is_same(&from[0], &client_address));
    CHECK(messages[1].length == 0 && is_same(&from[1], &client_address));
    CHECK(messages[2].length == 4 && memcmp(data[2], "thre", 4) == 0 && messages[2].header.msg_flags == MSG_TRUNC);
    CHECK(messages[0].header.msg_flags == 0 && messages[2].header.msg_namelen == sizeof(from[2]) && messages[3].length == 99);
    FAILS(receive_messages(server, messages, 5, MSG_DONTWAIT, NULL), EAGAIN);

    // It stops at the first that fails, whose error is lost when there are others before it
    set_message(&messages[0], &buffers[0], "one", 3, &server_address);
    set_message(&messages[1], &buffers[1], large, sizeof(large), &server_address);
    set_message(&messages[2], &buffers[2], "three", 5, &server_address);
    CHECK(send_messages(client, messages, 3, 0) == 1 && messages[0].length == 3 && messages[1].length == 99);
    FAILS(send_messages(client, messages + 1, 2, 0), EMSGSIZE);
    CHECK(recv(server, data[0], 8, 0) == 3);
    FAILS(recv(server, data[0], 8, MSG_DONTWAIT), EAGAIN);

    CHECK(pipe(fds) == 0 && write(fds[1], "a", 1) == 1);
    FAILS(send_messages(fds[1], messages, 1, 0), ENOTSOCK);
    FAILS(receive_messages(fds[0], messages, 1, MSG_DONTWAIT, NULL), ENOTSOCK);
    close(fds[0]);
    close(fds[1]);
    close(client);
    close(server);
    FAILS(send_messages(client, messages, 1, 0), EBADF);
    FAILS(receive_messages(server, messages, 1, 0, NULL), EBADF);
    return 0;
}

#define FIRST 40 // ms until the first message, and from there to the others
#define NEXT 80

struct sender {
    struct sockaddr_in address;
    pthread_t receiver;
    int signo;
};

// Sends one, and two more later, or a signal to the thread that receives, and then the two.
static void *send_later(void *arg) {
    struct sender *sender = arg;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    for (int i = 0; i < 3; i++) {
        if (i < 2) {
            usleep((i == 0 ? FIRST : NEXT) * 1000);
        }
        if (i == 1 && sender->signo) {
            pthread_kill(sender->receiver, sender->signo);
            usleep(20000);
        }
        sendto(fd, "data", i + 1, 0, (Address *) &sender->address, sizeof(sender->address));
    }
    close(fd);
    return NULL;
}

static void do_nothing(int signo) {
}

int wait_for_messages() {
    char data[4][8];
    struct message messages[4];
    struct iovec buffers[4];
    struct sender sender = {.receiver = pthread_self(), .signo = 0};
    pthread_t thread;
    int server = open_bound(&sender.address);
    for (int i = 0; i < 4; i++) {
        set_message(&messages[i], &buffers[i], data[i], 8, NULL);
    }

    long start = millis();
    pthread_create(&thread, NULL, send_later, &sender);
    CHECK(receive_messages(server, messages, 3, 0, NULL) == 3); // all of them
    CHECK(messages[0].length == 1 && messages[1].length == 2 && messages[2].length == 3 && millis() - start >= FIRST + NEXT);
    pthread_join(thread, NULL);

    pthread_create(&thread, NULL, send_later, &sender);
    CHECK(receive_messages(server, messages, 3, WAIT_FOR_ONE, NULL) == 1 && messages[0].length == 1);
    CHECK(receive_messages(server, messages, 2, 0, NULL) == 2 && messages[0].length == 2);
    pthread_join(thread, NULL);

    // The time is looked at when a message has come
    struct timespec timeout = {.tv_sec = 0, .tv_nsec = (FIRST + NEXT / 2) * 1000000};
    pthread_create(&thread, NULL, send_later, &sender);
    CHECK(receive_messages(server, messages, 4, 0, &timeout) == 2 && timeout.tv_sec == 0 && timeout.tv_nsec == 0);
    timeout.tv_sec = 5;
    CHECK(receive_messages(server, messages, 1, 0, &timeout) == 1 && messages[0].length == 3);
    CHECK(timeout.tv_sec == 4 && timeout.tv_nsec > 0);
    pthread_join(thread, NULL);
    timeout.tv_nsec = -1;
    FAILS(receive_messages(server, messages, 1, 0, &timeout), EINVAL);

    // A socket has a limit for the wait of each message
    int wait = FIRST + NEXT - 10;
    struct timeval limit = {.tv_sec = 0, .tv_usec = wait * 1000};
    CHECK(setsockopt(server, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0);
    start = millis();
    pthread_create(&thread, NULL, send_later, &sender);
    CHECK(receive_messages(server, messages, 4, 0, NULL) == 3 && millis() - start >= FIRST + NEXT + wait - 1);
    FAILS(receive_messages(server, messages, 4, 0, NULL), EAGAIN);
    pthread_join(thread, NULL);
    limit.tv_usec = 0;
    CHECK(setsockopt(server, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0);

    // A signal ends the wait, whatever came before is told
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = do_nothing;
    action.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &action, NULL);
    sender.signo = SIGUSR1;
    pthread_create(&thread, NULL, send_later, &sender);
    CHECK(receive_messages(server, messages, 3, 0, NULL) == 1);
    int error;
    socklen_t length = sizeof(error);
    CHECK(getsockopt(server, SOL_SOCKET, SO_ERROR, &error, &length) == 0); // Linux leaves one there, 512
    CHECK(receive_messages(server, messages, 2, 0, NULL) == 2);
    pthread_join(thread, NULL);
    close(server);
    return 0;
}

// The same limit where only one thread runs
int wait_for_messages_alone() {
    char data[3][8];
    struct message messages[3];
    struct iovec buffers[3];
    struct sockaddr_in address;
    int server = open_bound(&address);
    for (int i = 0; i < 3; i++) {
        set_message(&messages[i], &buffers[i], data[i], 8, NULL);
    }
    struct timeval limit = {.tv_sec = 0, .tv_usec = 30000};
    CHECK(setsockopt(server, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0);
    long start = millis();
    FAILS(receive_messages(server, messages, 3, 0, NULL), EAGAIN);
    CHECK(sendto(server, "one", 3, 0, (Address *) &address, sizeof(address)) == 3);
    CHECK(sendto(server, "two!", 4, 0, (Address *) &address, sizeof(address)) == 4);
    CHECK(receive_messages(server, messages, 3, 0, NULL) == 2 && messages[1].length == 4 && millis() - start >= 59);
    CHECK(sendto(server, "one", 3, 0, (Address *) &address, sizeof(address)) == 3);
    CHECK(receive_messages(server, messages, 3, WAIT_FOR_ONE, NULL) == 1);
    close(server);
    return 0;
}

int ipv6() {
    static int attempts;
    char buf[8];
    struct sockaddr_in address, from;
    struct sockaddr_in6 name, mapped;
    socklen_t length = sizeof(name), from_length = sizeof(from);
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd == -1) {
        return errno == EAFNOSUPPORT ? 0 : __LINE__;
    }
    CHECK(getsockname(fd, (Address *) &name, &length) == 0);
    CHECK(length == sizeof(name) && name.sin6_family == AF_INET6 && name.sin6_port == 0 && IN6_IS_ADDR_UNSPECIFIED(&name.sin6_addr));

    // An IPv4 address is a mapped one to such a socket
    int other = open_bound(&address);
    memset(&mapped, 0, sizeof(mapped));
    mapped.sin6_family = AF_INET6;
    mapped.sin6_port = address.sin_port;
    CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &mapped.sin6_addr) == 1);
    CHECK(sendto(fd, "six", 3, 0, (Address *) &mapped, sizeof(mapped)) == 3);
    CHECK(recvfrom(other, buf, sizeof(buf), 0, (Address *) &from, &from_length) == 3);
    CHECK(from_length == sizeof(from) && from.sin_family == AF_INET && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    CHECK(sendto(other, "four", 4, 0, (Address *) &from, sizeof(from)) == 4);
    struct pollfd answer = {.fd = fd, .events = POLLIN};
    if (poll(&answer, 1, 1000) == 0 && ++attempts < 3) {
        close(other); // macOS may give the first socket a port that an IPv4 one has already, of any process, which gets the answer
        close(fd);
        return ipv6();
    }
    length = sizeof(name);
    CHECK(recvfrom(fd, buf, sizeof(buf), 0, (Address *) &name, &length) == 4);
    CHECK(length == sizeof(name) && name.sin6_family == AF_INET6 && name.sin6_port == address.sin_port);
    CHECK(memcmp(&name.sin6_addr, &mapped.sin6_addr, sizeof(mapped.sin6_addr)) == 0);
    close(other);
    close(fd);
    return 0;
}

// The same limit for a connection, which nobody sends anything to
int tcp_timeout() {
    char buf[8];
    struct sockaddr_in address = loopback(0), from;
    socklen_t length = sizeof(address);
    int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(server, (Address *) &address, sizeof(address)) == 0 && listen(server, 1) == 0);
    CHECK(getsockname(server, (Address *) &address, &length) == 0);
    struct timeval timeout = {.tv_sec = 0, .tv_usec = 50000};
    CHECK(setsockopt(server, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    long start = millis();
    FAILS(accept(server, NULL, NULL), EAGAIN);
    CHECK(connect(client, (Address *) &address, sizeof(address)) == 0);
    int accepted = accept(server, NULL, NULL);
    CHECK(accepted != -1);
    CHECK(setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    FAILS(recv(client, buf, sizeof(buf), 0), EAGAIN);
    CHECK(millis() - start >= 98 && millis() - start < 5000);
    FAILS(recv(accepted, buf, sizeof(buf), MSG_DONTWAIT), EAGAIN);

    CHECK(send(accepted, "data", 4, MSG_DONTWAIT) == 4);
    length = sizeof(from);
    CHECK(recvfrom(client, buf, sizeof(buf), 0, (Address *) &from, &length) == 4 && length == 0);
    close(accepted);
    close(client);
    close(server);
    return 0;
}

// A connected socket sends anywhere, and receives from its peer only
int elsewhere() {
    char buf[16];
    struct sockaddr_in address, peer_address, other_address, name, from;
    socklen_t length = sizeof(name);
    int peer = open_bound(&peer_address), other = open_bound(&other_address), fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(connect(fd, (Address *) &peer_address, sizeof(peer_address)) == 0);
    CHECK(getsockname(fd, (Address *) &address, &length) == 0);
    CHECK(sendto(peer, "one", 3, 0, (Address *) &address, sizeof(address)) == 3);
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    CHECK(poll(&ready, 1, 5000) == 1);

    CHECK(sendto(fd, "ask", 3, 0, (Address *) &other_address, sizeof(other_address)) == 3);
    CHECK(recvfrom(other, buf, sizeof(buf), 0, (Address *) &from, &length) == 3 && memcmp(buf, "ask", 3) == 0 && is_same(&from, &address));
    CHECK(getpeername(fd, (Address *) &name, &length) == 0 && is_same(&name, &peer_address));
    CHECK(getsockname(fd, (Address *) &name, &length) == 0 && is_same(&name, &address));

    CHECK(sendto(other, "answer", 6, 0, (Address *) &address, sizeof(address)) == 6); // which nobody gets
    CHECK(sendto(peer, "three", 5, 0, (Address *) &address, sizeof(address)) == 5);
    CHECK(read(fd, buf, sizeof(buf)) == 3 && memcmp(buf, "one", 3) == 0);
    CHECK(read(fd, buf, sizeof(buf)) == 5 && memcmp(buf, "three", 5) == 0);
    FAILS(recv(fd, buf, sizeof(buf), MSG_DONTWAIT), EAGAIN);
    CHECK(write(fd, "four", 4) == 4 && recv(peer, buf, sizeof(buf), 0) == 4);
    close(fd);
    close(peer);
    close(other);
    return 0;
}

// What came before the socket was connected stays, wherever it is from
int connect_later() {
    char buf[16];
    struct sockaddr_in address, peer_address, other_address;
    int fd = open_bound(&address), peer = open_bound(&peer_address), other = open_bound(&other_address);
    CHECK(sendto(other, "one", 3, 0, (Address *) &address, sizeof(address)) == 3);
    CHECK(sendto(peer, "seven", 5, 0, (Address *) &address, sizeof(address)) == 5);
    usleep(20000);
    CHECK(connect(fd, (Address *) &peer_address, sizeof(peer_address)) == 0);
    CHECK(recv(fd, buf, sizeof(buf), 0) == 3 && recv(fd, buf, sizeof(buf), 0) == 5);
    close(fd);
    close(peer);
    close(other);
    return 0;
}

static struct ip_mreq group_of(const char *group, unsigned int local) {
    struct ip_mreq request;
    request.imr_multiaddr.s_addr = inet_addr(group);
    request.imr_interface.s_addr = htonl(local);
    return request;
}

struct group { // a struct group_req
    uint32_t interface;
    struct sockaddr_storage address;
};

#define JOIN_GROUP 42 // MCAST_JOIN_GROUP
#define LEAVE_GROUP 45

static int receives(int fd, const char *text) {
    char buf[16];
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    return poll(&ready, 1, 5000) == 1 && recv(fd, buf, sizeof(buf), 0) == (ssize_t) strlen(text) && memcmp(buf, text, strlen(text)) == 0;
}

static int is_silent(int fd) {
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    return poll(&ready, 1, 50) == 0;
}

// Through the loopback interface, so nothing gets to the network of the host
int groups() {
    struct sockaddr_in address = loopback(0), to;
    socklen_t length = sizeof(address);
    int receiver = socket(AF_INET, SOCK_DGRAM, 0), sender = socket(AF_INET, SOCK_DGRAM, 0);
    address.sin_addr.s_addr = 0;
    CHECK(bind(receiver, (Address *) &address, sizeof(address)) == 0 && getsockname(receiver, (Address *) &address, &length) == 0);
    to = address;
    to.sin_addr.s_addr = inet_addr("239.9.8.7");

    struct in_addr local = {htonl(INADDR_LOOPBACK)}, found = {1};
    length = sizeof(found);
    CHECK(getsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, &found, &length) == 0 && length == 4 && found.s_addr == 0);
    CHECK(setsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, &local, sizeof(local)) == 0);
    CHECK(getsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, &found, &length) == 0 && found.s_addr == local.s_addr);
    local.s_addr = inet_addr("192.0.2.1");
    FAILS(setsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, &local, sizeof(local)), EADDRNOTAVAIL);
    FAILS(setsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, &local, 2), EINVAL);
    int hops = 256;
    FAILS(setsockopt(sender, IPPROTO_IP, IP_MULTICAST_TTL, &hops, sizeof(hops)), EINVAL);
    hops = 0;
    CHECK(setsockopt(sender, IPPROTO_IP, IP_MULTICAST_TTL, &hops, sizeof(hops)) == 0);

    struct ip_mreq request = group_of("239.9.8.7", INADDR_LOOPBACK), other = group_of("10.0.0.1", INADDR_LOOPBACK);
    CHECK(sendto(sender, "none", 4, 0, (Address *) &to, sizeof(to)) == 4 && is_silent(receiver));
    CHECK(setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &request, sizeof(request)) == 0);
    FAILS(setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &request, sizeof(request)), EADDRINUSE);
    FAILS(setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &other, sizeof(other)), EINVAL);
    FAILS(setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &request, 4), EINVAL);
    other = group_of("239.9.8.7", 0xc0000201);
    FAILS(setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &other, sizeof(other)), ENODEV);
    FAILS(setsockopt(receiver, IPPROTO_IP, IP_DROP_MEMBERSHIP, &other, sizeof(other)), EADDRNOTAVAIL);
    CHECK(sendto(sender, "first", 5, 0, (Address *) &to, sizeof(to)) == 5 && receives(receiver, "first"));

    int loop = 0; // which this interface does nevertheless
    CHECK(setsockopt(sender, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) == 0);
    loop = 7;
    CHECK(setsockopt(sender, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) == 0);
    length = sizeof(loop);
    CHECK(getsockopt(sender, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, &length) == 0 && loop == 1);
    CHECK(sendto(sender, "second", 6, 0, (Address *) &to, sizeof(to)) == 6 && receives(receiver, "second"));

    CHECK(setsockopt(receiver, IPPROTO_IP, IP_DROP_MEMBERSHIP, &request, sizeof(request)) == 0);
    FAILS(setsockopt(receiver, IPPROTO_IP, IP_DROP_MEMBERSHIP, &request, sizeof(request)), EADDRNOTAVAIL);
    CHECK(sendto(sender, "none", 4, 0, (Address *) &to, sizeof(to)) == 4 && is_silent(receiver));

    struct group group;
    memset(&group, 0, sizeof(group));
    group.interface = 1; // lo
    memcpy(&group.address, &to, sizeof(to));
    CHECK(setsockopt(receiver, IPPROTO_IP, JOIN_GROUP, &group, sizeof(group)) == 0);
    CHECK(sendto(sender, "third", 5, 0, (Address *) &to, sizeof(to)) == 5 && receives(receiver, "third"));
    CHECK(setsockopt(receiver, IPPROTO_IP, LEAVE_GROUP, &group, sizeof(group)) == 0);
    group.interface = 9999;
    FAILS(setsockopt(receiver, IPPROTO_IP, JOIN_GROUP, &group, sizeof(group)), ENODEV);
    FAILS(setsockopt(receiver, IPPROTO_IPV6, IPV6_JOIN_GROUP, &request, sizeof(request)), ENOPROTOOPT);
    close(receiver);
    close(sender);
    return 0;
}
