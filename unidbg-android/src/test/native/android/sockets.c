// The options of sockets, pairs of them, and what socket refuses. Every function gives a number whose digits tell what happened;
// SocketsTest expects what Linux gives, for which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

#ifndef POLLRDHUP
#define POLLRDHUP 0x2000
#endif

#define SO_PROTOCOL_NUMBER 38 // SO_PROTOCOL and SO_DOMAIN, which the headers of API 19 do not have
#define SO_DOMAIN_NUMBER 39

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static int get(int fd, int level, int option) {
  int value = -1;
  socklen_t size = sizeof(value);
  return getsockopt(fd, level, option, &value, &size) == 0 && size == sizeof(value) ? value : -errno;
}

static int set(int fd, int level, int option, int value) {
  return setsockopt(fd, level, option, &value, sizeof(value)) == 0 ? get(fd, level, option) : -errno;
}

int kinds() {
  int tcp = socket(AF_INET, SOCK_STREAM, 0), udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), local = socket(AF_UNIX, SOCK_STREAM, 0), netlink = socket(AF_NETLINK, SOCK_RAW, 0);
  int result = get(tcp, SOL_SOCKET, SO_TYPE) == SOCK_STREAM && get(tcp, SOL_SOCKET, SO_PROTOCOL_NUMBER) == IPPROTO_TCP && get(tcp, SOL_SOCKET, SO_DOMAIN_NUMBER) == AF_INET;
  result = result * 10 + (get(udp, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM && get(udp, SOL_SOCKET, SO_PROTOCOL_NUMBER) == IPPROTO_UDP && get(udp, SOL_SOCKET, SO_DOMAIN_NUMBER) == AF_INET);
  result = result * 10 + (get(local, SOL_SOCKET, SO_TYPE) == SOCK_STREAM && get(local, SOL_SOCKET, SO_PROTOCOL_NUMBER) == 0 && get(local, SOL_SOCKET, SO_DOMAIN_NUMBER) == AF_UNIX);
  result = result * 10 + (get(netlink, SOL_SOCKET, SO_TYPE) == SOCK_RAW && get(netlink, SOL_SOCKET, SO_DOMAIN_NUMBER) == AF_NETLINK);
  struct sockaddr_in address = {0};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  result = result * 10 + (get(tcp, SOL_SOCKET, SO_ACCEPTCONN) == 0 && bind(tcp, (struct sockaddr *) &address, sizeof(address)) == 0 && listen(tcp, 1) == 0 && get(tcp, SOL_SOCKET, SO_ACCEPTCONN) == 1);
  close(tcp), close(udp), close(local), close(netlink);
  return result;
}

int options() {
  int tcp = socket(AF_INET, SOCK_STREAM, 0), udp = socket(AF_INET, SOCK_DGRAM, 0), local = socket(AF_UNIX, SOCK_STREAM, 0);
  int result = 1;
  int fds[] = {tcp, udp, local};
  for (int i = 0; i < 3; i++) {
    // a flag is 0 or 1, and of the size of a buffer it is the double
    result &= get(fds[i], SOL_SOCKET, SO_KEEPALIVE) == 0 && set(fds[i], SOL_SOCKET, SO_KEEPALIVE, 5) == 1 && set(fds[i], SOL_SOCKET, SO_KEEPALIVE, 0) == 0;
    result &= set(fds[i], SOL_SOCKET, SO_REUSEADDR, 5) == 1 && set(fds[i], SOL_SOCKET, SO_BROADCAST, 5) == 1;
    result &= set(fds[i], SOL_SOCKET, SO_SNDBUF, 20000) == 40000 && set(fds[i], SOL_SOCKET, SO_RCVBUF, 20000) == 40000 && set(fds[i], SOL_SOCKET, SO_SNDBUF, 100) == 4608 && set(fds[i], SOL_SOCKET, SO_RCVBUF, 100) == 2304;
  }
  result = result * 10 + (get(tcp, IPPROTO_TCP, TCP_NODELAY) == 0 && set(tcp, IPPROTO_TCP, TCP_NODELAY, 5) == 1 && get(tcp, IPPROTO_TCP, TCP_KEEPIDLE) == 7200 && set(tcp, IPPROTO_TCP, TCP_KEEPIDLE, 60) == 60 && set(tcp, IPPROTO_TCP, TCP_KEEPINTVL, 7) == 7 && set(tcp, IPPROTO_TCP, TCP_KEEPCNT, 4) == 4 && get(tcp, IPPROTO_TCP, TCP_MAXSEG) == 536);
  unsigned char byte = 9;
  result = result * 10 + (get(tcp, IPPROTO_IP, IP_TTL) == 64 && set(udp, IPPROTO_IP, IP_TTL, 33) == 33 && set(tcp, IPPROTO_IP, IP_TOS, 8) == 8 && setsockopt(udp, IPPROTO_IP, IP_MULTICAST_TTL, &byte, 1) == 0 && get(udp, IPPROTO_IP, IP_MULTICAST_TTL) == 9);
  struct linger linger = {1, 5}, got_linger = {0};
  struct timeval timeout = {3, 500000}, got_timeout = {0}, wrong = {3, 1000000};
  socklen_t size = sizeof(got_linger);
  int structs = setsockopt(tcp, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0 && getsockopt(tcp, SOL_SOCKET, SO_LINGER, &got_linger, &size) == 0 && size == sizeof(got_linger) && got_linger.l_onoff == 1 && got_linger.l_linger == 5;
  size = sizeof(got_timeout);
  structs &= setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 && getsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &got_timeout, &size) == 0 && size == sizeof(got_timeout) && got_timeout.tv_sec == 3 && got_timeout.tv_usec == 500000;
  result = result * 10 + (structs && failed(setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &wrong, sizeof(wrong)), EDOM) && failed(setsockopt(tcp, SOL_SOCKET, SO_LINGER, &linger, 4), EINVAL));
  close(tcp), close(udp), close(local);
  return result;
}

int wrong_options() {
  int tcp = socket(AF_INET, SOCK_STREAM, 0), udp = socket(AF_INET, SOCK_DGRAM, 0), local = socket(AF_UNIX, SOCK_STREAM, 0);
  int value = 1;
  short shorter = -1;
  socklen_t size = sizeof(shorter);
  int result = failed(setsockopt(tcp, SOL_SOCKET, SO_KEEPALIVE, &value, 2), EINVAL) && getsockopt(tcp, SOL_SOCKET, SO_KEEPALIVE, &shorter, &size) == 0 && size == 2 && shorter == 0;
  result = result * 10 + (set(tcp, SOL_SOCKET, SO_TYPE, 1) == -ENOPROTOOPT && set(tcp, SOL_SOCKET, SO_ERROR, 1) == -ENOPROTOOPT && set(tcp, SOL_SOCKET, SO_ACCEPTCONN, 1) == -ENOPROTOOPT);
  result = result * 10 + (get(tcp, SOL_SOCKET, 1000) == -ENOPROTOOPT && get(tcp, IPPROTO_TCP, 1000) == -ENOPROTOOPT && get(tcp, IPPROTO_IP, 1000) == -ENOPROTOOPT);
  result = result * 10 + (get(udp, IPPROTO_TCP, TCP_NODELAY) == -EOPNOTSUPP && set(udp, IPPROTO_TCP, TCP_NODELAY, 1) == -ENOPROTOOPT && get(udp, 99, 1) == -EOPNOTSUPP);
  result = result * 10 + (get(local, IPPROTO_TCP, TCP_NODELAY) == -EOPNOTSUPP && set(local, IPPROTO_TCP, TCP_NODELAY, 1) == -EOPNOTSUPP && set(local, IPPROTO_IP, IP_TTL, 1) == -EOPNOTSUPP);
  close(tcp), close(udp), close(local);
  return result;
}

int refused_kinds() {
  int fds[2];
  int result = failed(socket(AF_INET, SOCK_RDM, 0), ESOCKTNOSUPPORT) && failed(socket(AF_INET, 9, 0), ESOCKTNOSUPPORT) && failed(socket(AF_UNIX, 9, 0), ESOCKTNOSUPPORT) && failed(socket(AF_NETLINK, SOCK_STREAM, 0), ESOCKTNOSUPPORT);
  result = result * 10 + (failed(socket(AF_UNSPEC, SOCK_STREAM, 0), EAFNOSUPPORT) && failed(socket(60, SOCK_STREAM, 0), EAFNOSUPPORT));
  result = result * 10 + (failed(socket(AF_INET, SOCK_STREAM, IPPROTO_ICMP), EPROTONOSUPPORT) && failed(socket(AF_INET, SOCK_DGRAM, IPPROTO_TCP), EPROTONOSUPPORT) && failed(socket(AF_UNIX, SOCK_STREAM, IPPROTO_TCP), EPROTONOSUPPORT));
  result = result * 10 + (failed(socketpair(AF_INET, SOCK_STREAM, 0, fds), EOPNOTSUPP) && failed(socketpair(AF_UNIX, 9, 0, fds), ESOCKTNOSUPPORT) && failed(socketpair(AF_UNIX, SOCK_STREAM, IPPROTO_TCP, fds), EPROTONOSUPPORT));
  return result * 10 + (socketpair(AF_UNIX, SOCK_STREAM, AF_UNIX, fds) == 0 && close(fds[0]) == 0 && close(fds[1]) == 0);
}

static int events_of(int fd) {
  struct pollfd poll_fd = {fd, POLLIN | POLLOUT | POLLRDHUP, 0};
  poll(&poll_fd, 1, 0);
  return poll_fd.revents;
}

// One of a pair of datagram sockets does not learn that the other one is gone before it writes to it.
int datagram_pair() {
  char data[16];
  int fds[2];
  socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, fds);
  int result = failed(read(fds[0], data, 9), EAGAIN) && write(fds[1], "abcdef", 6) == 6 && send(fds[1], "", 0, 0) == 0 && write(fds[1], "gh", 2) == 2 && events_of(fds[0]) == (POLLIN | POLLOUT);
  result = result * 10 + (read(fds[0], data, 3) == 3 && memcmp(data, "abc", 3) == 0 && read(fds[0], data, 9) == 0 && read(fds[0], data, 9) == 2 && memcmp(data, "gh", 2) == 0 && failed(read(fds[0], data, 9), EAGAIN));
  write(fds[0], "xyz", 3);
  write(fds[1], "left", 4);
  close(fds[1]);
  result = result * 10 + (events_of(fds[0]) == (POLLIN | POLLOUT) && get(fds[0], SOL_SOCKET, SO_ERROR) == 0 && read(fds[0], data, 9) == 4 && failed(read(fds[0], data, 9), EAGAIN) && events_of(fds[0]) == POLLOUT);
  result = result * 10 + (failed(write(fds[0], "q", 1), ECONNREFUSED) && failed(write(fds[0], "q", 1), ENOTCONN));
  close(fds[0]);
  signal(SIGPIPE, SIG_IGN);
  socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, fds);
  result = result * 10 + (shutdown(fds[1], SHUT_WR) == 0 && events_of(fds[0]) == POLLOUT && failed(read(fds[0], data, 9), EAGAIN) && write(fds[0], "q", 1) == 1 && failed(write(fds[1], "q", 1), EPIPE) && read(fds[1], data, 9) == 1);
  close(fds[0]), close(fds[1]);
  socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, fds);
  result = result * 10 + (shutdown(fds[1], SHUT_RD) == 0 && events_of(fds[1]) == (POLLIN | POLLOUT | POLLRDHUP) && failed(write(fds[0], "q", 1), EPIPE) && write(fds[1], "q", 1) == 1);
  struct sockaddr_un name = {0};
  socklen_t size = sizeof(name);
  result = result * 10 + (get(fds[0], SOL_SOCKET, SO_TYPE) == SOCK_DGRAM && getsockname(fds[0], (struct sockaddr *) &name, &size) == 0 && size == 2 && name.sun_family == AF_UNIX);
  close(fds[0]), close(fds[1]);
  return result;
}

int peer_credentials() {
  int fds[2], values[3] = {0};
  socklen_t size = sizeof(values);
  int local = socket(AF_UNIX, SOCK_STREAM, 0);
  int result = getsockopt(local, SOL_SOCKET, SO_PEERCRED, values, &size) == 0 && size == sizeof(values) && values[0] == 0 && values[1] == -1 && values[2] == -1;
  close(local);
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  result = result * 10 + (getsockopt(fds[1], SOL_SOCKET, SO_PEERCRED, values, &size) == 0 && values[0] == getpid() && values[1] == (int) getuid() && values[2] == (int) getgid());
  close(fds[0]), close(fds[1]);
  return result;
}

// A socket that is accepted has the options of the listening one.
int accepted_options() {
  int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in address = {0};
  socklen_t size = sizeof(address);
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  struct timeval timeout = {3, 0};
  struct linger linger = {1, 5};
  set(server, IPPROTO_TCP, TCP_NODELAY, 1), set(server, SOL_SOCKET, SO_KEEPALIVE, 1), set(server, IPPROTO_TCP, TCP_KEEPIDLE, 100), set(server, SOL_SOCKET, SO_PRIORITY, 3);
  setsockopt(server, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), setsockopt(server, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
  bind(server, (struct sockaddr *) &address, sizeof(address)), listen(server, 1), getsockname(server, (struct sockaddr *) &address, &size);
  int result = connect(client, (struct sockaddr *) &address, size) == 0;
  int fd = accept(server, NULL, NULL);
  timeout.tv_sec = linger.l_linger = 0;
  result = result * 10 + (get(fd, IPPROTO_TCP, TCP_NODELAY) == 1 && get(fd, SOL_SOCKET, SO_KEEPALIVE) == 1 && get(fd, IPPROTO_TCP, TCP_KEEPIDLE) == 100 && get(fd, SOL_SOCKET, SO_PRIORITY) == 0);
  size = sizeof(timeout);
  result = result * 10 + (getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, &size) == 0 && timeout.tv_sec == 3);
  size = sizeof(linger);
  result = result * 10 + (getsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, &size) == 0 && linger.l_linger == 5 && get(client, IPPROTO_TCP, TCP_NODELAY) == 0);
  close(fd), close(client), close(server);
  return result;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(kinds); RUN(options); RUN(wrong_options); RUN(refused_kinds); RUN(datagram_pair); RUN(peer_credentials); RUN(accepted_options);
  return 0;
}
#endif
