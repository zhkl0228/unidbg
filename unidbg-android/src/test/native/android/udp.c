#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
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
    close(fd);
    fd = socket(AF_INET, SOCK_DGRAM, 0); // macOS may tell the former one late, after it is connected
    CHECK(connect(fd, (Address *) &address, sizeof(address)) == 0);
    CHECK(write(fd, "a", 1) == 1);
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    CHECK(poll(&ready, 1, 5000) == 1 && ready.revents == POLLERR); // but to a connected socket it is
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

int ipv6() {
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
