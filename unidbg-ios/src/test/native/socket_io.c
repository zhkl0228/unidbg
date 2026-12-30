#include <fcntl.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>

#include "io_test.h"

// Sockets, pipes and poll for SocketIoTest. A function returns 0, or the line of what was wrong. The expected values are
// those of macOS, where "clang -dynamiclib" builds this too.

API int pipes() {
  int fds[2];
  struct stat stat;
  start();
  CHECK(pipe(fds) == 0 && fds[0] >= 3 && fds[1] > fds[0]);
  CHECK(poll_for(fds[0], POLLIN, 0) == 0 && poll_for(fds[1], POLLOUT, 0) == POLLOUT);
  EXPECT(3, write(fds[1], "abc", 3));
  CHECK(poll_for(fds[0], POLLIN, 0) == POLLIN && available(fds[0]) == 3);
  CHECK(fstat(fds[0], &stat) == 0 && stat.st_mode == (S_IFIFO | 0660) && stat.st_size == 3 && stat.st_blksize == 16384);
  EXPECT(3, read(fds[0], buffer, 10));
  CHECK(memcmp(buffer, "abc", 3) == 0);
  EXPECT(0, read(fds[0], buffer, 0));
  EXPECT(0, write(fds[1], buffer, 0));
  EXPECT(-ESPIPE, lseek(fds[0], 0, SEEK_CUR));
  EXPECT(-EBADF, read(fds[1], buffer, 1));
  EXPECT(-EBADF, write(fds[0], buffer, 1));
  EXPECT(-EBADF, fcntl(fds[0], F_GETPATH, buffer));
  EXPECT(-ENOTSOCK, recv(fds[0], buffer, 1, 0));
  EXPECT(-ENOTSOCK, listen(fds[0], 1));
  EXPECT(-ENOTSOCK, accept(fds[0], NULL, NULL));

  set_nonblock(fds[0]);
  CHECK(fcntl(fds[0], F_GETFL) == O_NONBLOCK);
  EXPECT(-EAGAIN, read(fds[0], buffer, 1));
  EXPECT(0, fcntl(fds[0], F_SETFL, 0));
  CHECK(fcntl(fds[0], F_GETFL) == 0);
  close_both(fds);
  return 0;
}

API int pipe_space() {
  const int sizes[][2] = {{1, 65536}, {100, 65500}, {511, 65408}, {512, 65536}, {1000, 65536}, {10000, 65536}, {70000, 65536}};
  int fds[2];
  for (int i = 0; i < 7; i++) {
    pipe(fds);
    set_nonblock(fds[1]);
    CHECK(fill(fds[1], sizes[i][0]) == sizes[i][1]);
    CHECK(poll_for(fds[1], POLLOUT, 0) == 0);
    EXPECT(sizes[i][1], read(fds[0], buffer, MAX_SIZE));
    close_both(fds);
  }
  pipe(fds);
  set_nonblock(fds[1]);
  EXPECT(65536, write(fds[1], data, 70000));
  EXPECT(511, read(fds[0], buffer, 511));
  EXPECT(-EAGAIN, write(fds[1], data, 512)); // up to PIPE_BUF at once or not at all
  CHECK(poll_for(fds[1], POLLOUT, 0) == 0);
  EXPECT(1, read(fds[0], buffer, 1));
  CHECK(poll_for(fds[1], POLLOUT, 0) == POLLOUT);
  EXPECT(512, write(fds[1], data, 600));
  close_both(fds);
  return 0;
}

API int pipe_ends() {
  int fds[2], copy;
  start();
  pipe(fds);
  EXPECT(2, write(fds[1], "ab", 2));
  copy = dup(fds[1]);
  CHECK(copy > 0);
  close(fds[1]);
  CHECK(poll_for(fds[0], POLLIN, 0) == POLLIN);
  EXPECT(1, write(copy, "c", 1));
  close(copy);
  CHECK(poll_for(fds[0], POLLIN, 0) == (POLLIN | POLLHUP));
  EXPECT(3, read(fds[0], buffer, 10));
  EXPECT(0, read(fds[0], buffer, 10));
  CHECK(poll_for(fds[0], POLLIN, 0) == (POLLIN | POLLHUP) && poll_for(fds[0], POLLOUT, 0) == POLLHUP);
  close(fds[0]);

  pipe(fds);
  close(fds[0]);
  CHECK(poll_for(fds[1], POLLOUT, 0) == POLLHUP && poll_for(fds[1], 0, 0) == 0);
  EXPECT(-EPIPE, write(fds[1], data, 1));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(-EPIPE, write(fds[1], data, 0));
  CHECK(take_handled() == SIGPIPE);
  set_handler(SIGPIPE, SIG_IGN, 0);
  EXPECT(-EPIPE, write(fds[1], data, 1));
  CHECK(take_handled() == 0);
  close(fds[1]);
  return 0;
}

API int pipe_waits() {
  int fds[2];
  struct action action;
  start();
  pipe(fds);
  later(&action, do_write, fds[1], 0);
  EXPECT(5, read(fds[0], buffer, 10));
  finish(&action);
  later(&action, do_write, fds[1], 0);
  CHECK(wait_for(fds[0], POLLIN) == POLLIN);
  finish(&action);
  EXPECT(5, read(fds[0], buffer, 10));
  later(&action, do_close, fds[1], 0);
  EXPECT(0, read(fds[0], buffer, 10));
  finish(&action);
  close(fds[0]);

  pipe(fds);
  later(&action, do_drain, fds[0], 0);
  EXPECT(MAX_SIZE, write(fds[1], data, MAX_SIZE));
  close(fds[1]);
  CHECK(finish(&action) == MAX_SIZE);
  close(fds[0]);

  // Not the number of bytes that were written before
  pipe(fds);
  later(&action, do_close, fds[0], 0);
  EXPECT(-EPIPE, write(fds[1], data, 70000));
  finish(&action);
  CHECK(take_handled() == SIGPIPE);
  close(fds[1]);
  return 0;
}

API int poll_masks() {
  int fds[2], pair[2];
  struct pollfd files[3];
  pipe(fds);
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  write(fds[1], "a", 1);
  write(pair[1], "a", 1);
  CHECK(poll_for(fds[0], ALL_INPUT, 0) == ALL_INPUT);
  CHECK(poll_for(pair[0], ALL_INPUT, 0) == (POLLIN | POLLRDNORM));
  CHECK(poll_for(pair[0], POLLPRI, 0) == 0);
  CHECK(poll_for(pair[0], POLLOUT | POLLWRBAND, 0) == (POLLOUT | POLLWRBAND));
  CHECK(poll_for(fds[1], POLLOUT | POLLWRBAND, 0) == (POLLOUT | POLLWRBAND));
  CHECK(poll_for(fds[0], POLLHUP, 0) == 0);

  files[0] = (struct pollfd) {.fd = fds[0], .events = POLLIN};
  files[1] = (struct pollfd) {.fd = -1, .events = POLLIN, .revents = 7};
  files[2] = (struct pollfd) {.fd = 99, .events = POLLIN};
  EXPECT(2, poll(files, 3, 1000));
  CHECK(files[0].revents == POLLIN && files[1].revents == 0 && files[2].revents == POLLNVAL);
  CHECK(poll_for(99, 0, 0) == 0);

  close(fds[1]);
  close(pair[1]);
  CHECK(poll_for(fds[0], ALL_INPUT, 0) == (ALL_INPUT | POLLHUP));
  CHECK(poll_for(pair[0], ALL_INPUT, 0) == (ALL_INPUT | POLLHUP));
  CHECK(poll_for(pair[0], POLLHUP, 0) == POLLHUP);
  close(fds[0]);
  close(pair[0]);
  return 0;
}

API int time_limits() {
  int fds[2];
  long before = millis();
  struct timeval time = {.tv_usec = 30000};
  EXPECT(0, poll(NULL, 0, 30));
  CHECK(millis() - before >= 28);
  before = millis();
  EXPECT(0, select(0, NULL, NULL, NULL, &time));
  CHECK(millis() - before >= 28);
  pipe(fds);
  before = millis();
  CHECK(poll_for(fds[0], POLLIN, 30) == 0);
  CHECK(millis() - before >= 28);
  close_both(fds);
  return 0;
}

API int selects() {
  int fds[2], high[2];
  fd_set input, output, except;
  struct timeval none = {0}, negative = {.tv_sec = -1};
  struct action action;
  pipe(fds);
  CHECK(dup2(fds[0], 100) == 100 && dup2(fds[1], 101) == 101);
  high[0] = 100;
  high[1] = 101;
  close_both(fds);
  FD_ZERO(&input);
  FD_ZERO(&output);
  FD_ZERO(&except);
  FD_SET(high[0], &input);
  FD_SET(high[0], &except);
  EXPECT(0, select(102, &input, NULL, &except, &none));
  CHECK(!FD_ISSET(high[0], &input) && !FD_ISSET(high[0], &except));
  FD_SET(high[0], &input);
  FD_SET(high[1], &output);
  EXPECT(1, select(102, &input, &output, NULL, NULL));
  CHECK(!FD_ISSET(high[0], &input) && FD_ISSET(high[1], &output));
  write(high[1], "a", 1);
  FD_SET(high[0], &input);
  EXPECT(2, select(102, &input, &output, NULL, NULL));
  CHECK(FD_ISSET(high[0], &input) && FD_ISSET(high[1], &output));
  read(high[0], buffer, 1);
  later(&action, do_write, high[1], 0);
  EXPECT(1, select(101, &input, NULL, NULL, NULL));
  finish(&action);
  EXPECT(-EINVAL, select(-1, NULL, NULL, NULL, &none));
  EXPECT(-EINVAL, select(0, NULL, NULL, NULL, &negative));
  close_both(high);
  FD_SET(high[0], &input);
  EXPECT(-EBADF, select(101, &input, NULL, NULL, &none));
  return 0;
}

API int stream_pair() {
  int fds[2];
  struct sockaddr_un name;
  struct stat stat;
  struct iovec parts[] = {{.iov_base = "ab", .iov_len = 2}, {.iov_base = NULL, .iov_len = 0}, {.iov_base = "cde", .iov_len = 3}};
  socklen_t size = sizeof(name);
  start();
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  EXPECT(5, writev(fds[0], parts, 3));
  CHECK(events_of(fds[0]) == POLLOUT && events_of(fds[1]) == (POLLIN | POLLOUT));
  CHECK(available(fds[1]) == 5 && option_of(fds[1], SOL_SOCKET, SO_NREAD) == 5 && option_of(fds[1], SOL_SOCKET, SO_TYPE) == SOCK_STREAM);
  CHECK(fstat(fds[1], &stat) == 0 && S_ISSOCK(stat.st_mode) && stat.st_size == 5 && stat.st_blksize == 8192);
  EXPECT(2, recv(fds[1], buffer, 2, MSG_PEEK));
  EXPECT(5, recvfrom(fds[1], buffer, 10, 0, (struct sockaddr *) &name, &size));
  CHECK(memcmp(buffer, "abcde", 5) == 0 && size == 0);
  EXPECT(0, write(fds[0], "", 0));
  EXPECT(-EAGAIN, recv(fds[1], buffer, 1, MSG_DONTWAIT));
  EXPECT(-ESPIPE, lseek(fds[0], 0, SEEK_CUR));

  size = sizeof(name);
  CHECK(getsockname(fds[0], (struct sockaddr *) &name, &size) == 0 && size == 16 && name.sun_len == 16 && name.sun_family == AF_UNIX);
  size = 1;
  CHECK(getpeername(fds[0], (struct sockaddr *) &name, &size) == 0 && size == 16);
  EXPECT(-EISCONN, connect(fds[0], (struct sockaddr *) &name, 16));
  EXPECT(-EINVAL, listen(fds[0], 1));
  EXPECT(-EINVAL, accept(fds[0], NULL, NULL));

  EXPECT(-EINVAL, shutdown(fds[0], 7));
  EXPECT(0, shutdown(fds[1], SHUT_WR));
  EXPECT(-ENOTCONN, shutdown(fds[1], SHUT_WR));
  EXPECT(-EPIPE, write(fds[1], data, 1));
  CHECK(take_handled() == SIGPIPE);
  CHECK(poll_for(fds[0], POLLIN, 0) == (POLLIN | POLLHUP));
  EXPECT(0, read(fds[0], buffer, 1));
  EXPECT(0, shutdown(fds[1], SHUT_RD));
  EXPECT(1, write(fds[0], data, 1)); // and nobody gets it
  CHECK(poll_for(fds[0], POLLOUT, 0) == 0);

  close(fds[1]);
  CHECK(events_of(fds[0]) == (POLLIN | POLLHUP) && error_of(fds[0]) == 0);
  EXPECT(-EPIPE, send(fds[0], data, 1, MSG_NOSIGNAL));
  CHECK(take_handled() == 0);
  EXPECT(-EPIPE, send(fds[0], data, 1, 0));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(-EINVAL, set_option(fds[0], SOL_SOCKET, SO_NOSIGPIPE, 1)); // too late
  EXPECT(-EINVAL, getpeername(fds[0], (struct sockaddr *) &name, &size));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_WR));
  close(fds[0]);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  EXPECT(0, set_option(fds[0], SOL_SOCKET, SO_NOSIGPIPE, 1));
  close(fds[1]);
  EXPECT(-EPIPE, write(fds[0], data, 1));
  CHECK(take_handled() == 0 && option_of(fds[0], SOL_SOCKET, SO_NOSIGPIPE) == 1);
  close(fds[0]);

  EXPECT(-EOPNOTSUPP, socketpair(AF_INET, SOCK_STREAM, 0, fds));
  EXPECT(-EPROTONOSUPPORT, socketpair(AF_UNIX, SOCK_RAW, 0, fds));
  EXPECT(-EPROTONOSUPPORT, socketpair(AF_UNIX, SOCK_STREAM, 7, fds));
  return 0;
}

API int stream_pair_waits() {
  const int sizes[][2] = {{1, 8192}, {100, 8100}, {1000, 8000}, {2047, 8188}, {2049, 6147}, {3000, 8192}, {10000, 8192}};
  int fds[2];
  struct action action;
  start();
  for (int i = 0; i < 7; i++) {
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    set_nonblock(fds[0]);
    CHECK(fill(fds[0], sizes[i][0]) == sizes[i][1] && available(fds[1]) == sizes[i][1]);
    close_both(fds);
  }

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  EXPECT(8192, write(fds[0], data, 8192));
  EXPECT(2047, read(fds[1], buffer, 2047));
  CHECK(poll_for(fds[0], POLLOUT, 0) == 0);
  EXPECT(1, read(fds[1], buffer, 1));
  CHECK(poll_for(fds[0], POLLOUT, 0) == POLLOUT);
  close_both(fds);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  later(&action, do_drain, fds[1], 0);
  EXPECT(MAX_SIZE, write(fds[0], data, MAX_SIZE));
  close(fds[0]);
  CHECK(finish(&action) == MAX_SIZE);
  close(fds[1]);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  later(&action, do_write, fds[1], 0);
  EXPECT(5, read(fds[0], buffer, 10));
  finish(&action);
  set_time(fds[0], SO_RCVTIMEO, 30);
  EXPECT(-EAGAIN, read(fds[0], buffer, 10));
  later(&action, do_close, fds[1], 0);
  set_time(fds[0], SO_RCVTIMEO, 0);
  EXPECT(0, read(fds[0], buffer, 10));
  finish(&action);
  close(fds[0]);
  return 0;
}

API int datagram_pair() {
  int fds[2], count = 0;
  struct sockaddr_un name;
  socklen_t size = sizeof(name);
  start();
  EXPECT(0, socketpair(AF_UNIX, SOCK_DGRAM, 0, fds));
  EXPECT(6, send(fds[0], "abcdef", 6, 0));
  EXPECT(2, send(fds[0], "gh", 2, 0));
  EXPECT(0, send(fds[0], "", 0, 0));
  CHECK(available(fds[1]) == 56 && option_of(fds[1], SOL_SOCKET, SO_NREAD) == 6 && option_of(fds[1], SOL_SOCKET, SO_TYPE) == SOCK_DGRAM);
  EXPECT(3, recvfrom(fds[1], buffer, 3, 0, (struct sockaddr *) &name, &size)); // the rest of it is lost
  CHECK(memcmp(buffer, "abc", 3) == 0 && size == 16 && name.sun_family == AF_UNIX);
  EXPECT(2, recv(fds[1], buffer, 30, MSG_PEEK));
  EXPECT(2, read(fds[1], buffer, 30));
  CHECK(poll_for(fds[1], POLLIN, 0) == POLLIN);
  EXPECT(0, read(fds[1], buffer, 30));
  EXPECT(-EAGAIN, recv(fds[1], buffer, 1, MSG_DONTWAIT));
  EXPECT(-EMSGSIZE, send(fds[0], data, 2049, 0));
  while (CALL(send(fds[0], data, 100, 0)) == 100) {
    count++;
  }
  CHECK(errno == ENOBUFS && count == 32); // it does not wait
  close_both(fds);

  socketpair(AF_UNIX, SOCK_DGRAM, 0, fds);
  EXPECT(0, shutdown(fds[1], SHUT_WR));
  CHECK(poll_for(fds[0], POLLIN, 0) == 0);
  EXPECT(-EPIPE, send(fds[1], data, 1, 0));
  CHECK(take_handled() == SIGPIPE);
  close(fds[1]);
  CHECK(events_of(fds[0]) == (POLLIN | POLLOUT));
  EXPECT(-ECONNRESET, send(fds[0], data, 1, 0));
  EXPECT(-EDESTADDRREQ, send(fds[0], data, 1, 0));
  EXPECT(-EAGAIN, recv(fds[0], buffer, 1, MSG_DONTWAIT));
  close(fds[0]);
  return 0;
}

API int tcp_unconnected() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in address;
  socklen_t size = sizeof(address);
  start();
  CHECK(getsockname(fd, (struct sockaddr *) &address, &size) == 0 && size == 16);
  CHECK(address.sin_len == 16 && address.sin_family == AF_INET && address.sin_port == 0 && address.sin_addr.s_addr == 0);
  EXPECT(-ENOTCONN, getpeername(fd, (struct sockaddr *) &address, &size));
  EXPECT(-EINVAL, accept(fd, NULL, NULL));
  CHECK(events_of(fd) == 0);
  EXPECT(-ENOTCONN, read(fd, buffer, 1));
  EXPECT(-ENOTCONN, write(fd, data, 1));
  CHECK(take_handled() == 0);
  EXPECT(-ENOTCONN, shutdown(fd, SHUT_WR));
  EXPECT(-EINVAL, bind(fd, address_of(&address, 0), 8));
  EXPECT(0, bind(fd, address_of(&address, 0), 16));
  EXPECT(-EINVAL, bind(fd, address_of(&address, 0), 16));
  close(fd);
  EXPECT(-EBADF, getsockname(fd, (struct sockaddr *) &address, &size));
  EXPECT(-EBADF, shutdown(fd, SHUT_WR));
  return 0;
}

API int tcp_connect() {
  int listener = new_listener(), fd = socket(AF_INET, SOCK_STREAM, 0), other = socket(AF_INET, SOCK_STREAM, 0), accepted;
  struct sockaddr_in address, name;
  socklen_t size = sizeof(address), name_size = sizeof(name);
  CHECK(listener > 0);
  EXPECT(-EADDRINUSE, bind(other, (struct sockaddr *) &listener_address, sizeof(listener_address)));
  close(other);
  set_nonblock(listener);
  EXPECT(-EAGAIN, accept(listener, NULL, NULL));
  CHECK(events_of(listener) == 0);
  EXPECT(-ENOTCONN, read(listener, buffer, 1));
  CHECK(connect_to(listener) == -EOPNOTSUPP);

  EXPECT(0, set_option(listener, SOL_SOCKET, SO_KEEPALIVE, 1));
  set_nonblock(fd);
  CHECK(connect_to(fd) == -EINPROGRESS);
  CHECK(wait_for(fd, POLLOUT) == POLLOUT && error_of(fd) == 0);
  CHECK(connect_to(fd) == -EISCONN);
  CHECK(wait_for(listener, POLLIN) == POLLIN);
  accepted = accept(listener, (struct sockaddr *) &address, &size);
  CHECK(accepted > 0 && size == 16);
  CHECK(getsockname(fd, (struct sockaddr *) &name, &name_size) == 0 && memcmp(&name, &address, 8) == 0);
  CHECK(getpeername(fd, (struct sockaddr *) &name, &name_size) == 0 && memcmp(&name, &listener_address, 8) == 0);
  CHECK(fcntl(accepted, F_GETFL) == (O_RDWR | O_NONBLOCK) && option_of(accepted, SOL_SOCKET, SO_KEEPALIVE) == SO_KEEPALIVE);
  EXPECT(-EINVAL, listen(fd, 5));

  EXPECT(3, send(accepted, "xyz", 3, 0));
  CHECK(wait_for(fd, POLLIN) == POLLIN && available(fd) == 3);
  size = sizeof(address);
  EXPECT(3, recvfrom(fd, buffer, 10, 0, (struct sockaddr *) &address, &size));
  CHECK(memcmp(buffer, "xyz", 3) == 0 && size == 0);
  EXPECT(-EAGAIN, read(fd, buffer, 1));
  EXPECT(1, sendto(fd, "q", 1, 0, (struct sockaddr *) &listener_address, 16));
  close(fd);
  close(accepted);
  close(listener);
  return 0;
}

#define TCP_INFO 0x200 // not in the SDK

// The start of a struct tcp_info, with the parts of it that are looked at
typedef struct {
  uint8_t state, options, send_scale, receive_scale;
  uint32_t flags, retransmission, send_segment, receive_segment, others[8], sent_number, received_number;
  int32_t interface;
  uint32_t to_send;
  uint32_t packets_sent[2], bytes_sent[2], sent_again[2], not_acknowledged[2], packets_received[2], bytes_received[2];
  uint32_t rest[128];
} tcp_statistics_t;

static tcp_statistics_t statistics_of(int fd) {
  tcp_statistics_t statistics;
  socklen_t size = sizeof(statistics);
  memset(&statistics, 0xff, sizeof(statistics));
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &statistics, &size) != 0 || size < 208 || size >= sizeof(statistics)) {
    statistics.state = 99;
  }
  return statistics;
}

API int tcp_statistics() {
  int fds[2], fd = socket(AF_INET, SOCK_STREAM, 0), listener;
  tcp_statistics_t statistics = statistics_of(fd);
  CHECK(statistics.state == 0 && statistics.interface == 0);
  close(fd);
  listener = new_listener();
  statistics = statistics_of(listener);
  CHECK(statistics.state == 1);
  close(listener);

  CHECK(new_connection(fds));
  EXPECT(1000, write(fds[0], data, 1000));
  EXPECT(1000, read(fds[1], buffer, 1000));
  statistics = statistics_of(fds[0]);
  CHECK(statistics.state == 4 && (statistics.options & 7) == 7 && statistics.send_segment > 1000 && statistics.interface == 1);
  CHECK(statistics.bytes_sent[0] == 1000 && statistics.bytes_sent[1] == 0 && statistics.packets_sent[0] > 0 && statistics.bytes_received[0] == 0);
  uint32_t number = statistics.sent_number;
  EXPECT(300, write(fds[0], data, 300));
  EXPECT(300, read(fds[1], buffer, 1000));
  statistics = statistics_of(fds[0]);
  CHECK(statistics.sent_number == number + 300 && statistics.bytes_sent[0] == 1300);
  statistics = statistics_of(fds[1]);
  CHECK(statistics.received_number == number + 300 && statistics.bytes_received[0] == 1300 && statistics.bytes_sent[0] == 0);

  EXPECT(0, shutdown(fds[0], SHUT_WR));
  EXPECT(0, read(fds[1], buffer, 1));
  CHECK(statistics_of(fds[0]).state == 9 && statistics_of(fds[1]).state == 5);
  EXPECT(0, shutdown(fds[1], SHUT_WR));
  EXPECT(0, read(fds[0], buffer, 1));
  CHECK(statistics_of(fds[1]).state == 0);
  close_both(fds);
  return 0;
}

// Since iOS 9
API int tcp_connection_info() {
  int fds[2], fd = socket(AF_INET, SOCK_STREAM, 0);
  struct tcp_connection_info info;
  socklen_t size = sizeof(info);
  memset(&info, 0xff, sizeof(info));
  EXPECT(0, getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &size));
  CHECK(size == 112 && info.tcpi_state == 0 && info.tcpi_options == TCPCI_OPT_SACK && info.tcpi_maxseg == 512 && info.tcpi_rttvar == 250);
  close(fd);

  CHECK(new_connection(fds));
  EXPECT(1000, write(fds[0], data, 1000));
  EXPECT(1000, read(fds[1], buffer, 1000));
  EXPECT(0, getsockopt(fds[0], IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &size));
  CHECK(size == 112 && info.tcpi_state == 4 && info.tcpi_snd_wscale > 0 && (info.tcpi_options & 7) == 7 && info.tcpi_maxseg > 1000);
  CHECK(info.tcpi_snd_wnd > 0 && info.tcpi_rcv_wnd > 0 && info.tcpi_txpackets == 1 && info.tcpi_txbytes == 1000 && info.tcpi_rxbytes == 0);
  EXPECT(0, getsockopt(fds[1], IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &size));
  CHECK(info.tcpi_rxpackets == 1 && info.tcpi_rxbytes == 1000 && info.tcpi_txbytes == 0 && info.tcpi_rxoutoforderbytes == 0);
  close_both(fds);
  return 0;
}

API int tcp_refused() {
  int listener = new_listener(), fd = socket(AF_INET, SOCK_STREAM, 0);
  close(listener);
  CHECK(connect_to(fd) == -ECONNREFUSED);
  CHECK(connect_to(fd) == -EISCONN); // it is of no use any more
  close(fd);

  fd = socket(AF_INET, SOCK_STREAM, 0);
  set_nonblock(fd);
  long result = connect_to(fd);
  CHECK(result == -EINPROGRESS || result == -ECONNREFUSED);
  CHECK(wait_for(fd, POLLOUT) == POLLHUP);
  CHECK(error_of(fd) == (result == -EINPROGRESS ? ECONNREFUSED : 0) && error_of(fd) == 0);
  close(fd);
  return 0;
}

API int tcp_shutdown() {
  int fds[2];
  struct sockaddr_in address;
  socklen_t size = sizeof(address);
  start();
  CHECK(new_connection(fds));
  EXPECT(-EINVAL, shutdown(fds[0], 3));
  EXPECT(0, shutdown(fds[0], SHUT_WR));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_WR));
  EXPECT(-EPIPE, write(fds[0], data, 1));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(0, read(fds[1], buffer, 1));
  CHECK(poll_for(fds[1], POLLIN, 0) == (POLLIN | POLLHUP) && poll_for(fds[1], POLLOUT, 0) == POLLOUT);
  EXPECT(2, write(fds[1], "ab", 2)); // the other way goes on
  EXPECT(2, read(fds[0], buffer, 10));
  EXPECT(0, getpeername(fds[0], (struct sockaddr *) &address, &size));
  EXPECT(0, shutdown(fds[1], SHUT_WR));
  EXPECT(0, read(fds[0], buffer, 10));
  EXPECT(-EINVAL, getpeername(fds[0], (struct sockaddr *) &address, &size));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_RDWR));
  CHECK(events_of(fds[0]) == (POLLIN | POLLHUP));
  close_both(fds);

  CHECK(new_connection(fds));
  EXPECT(0, shutdown(fds[0], SHUT_RD));
  EXPECT(-ENOTCONN, shutdown(fds[0], SHUT_RD));
  EXPECT(0, read(fds[0], buffer, 1));
  EXPECT(1, write(fds[0], "c", 1));
  EXPECT(1, read(fds[1], buffer, 10));
  close_both(fds);
  return 0;
}

API int tcp_reset() {
  int fds[2];
  struct linger linger = {.l_onoff = 1, .l_linger = 0};
  start();
  for (int i = 0; i < 2; i++) {
    CHECK(new_connection(fds));
    EXPECT(0, setsockopt(fds[1], SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
    close(fds[1]);
    CHECK(wait_for(fds[0], POLLIN) == (POLLIN | POLLHUP));
    if (i == 0) {
      EXPECT(-ECONNRESET, read(fds[0], buffer, 1));
    } else {
      EXPECT(-EPIPE, write(fds[0], data, 1));
      CHECK(take_handled() == SIGPIPE && error_of(fds[0]) == ECONNRESET && error_of(fds[0]) == 0);
    }
    EXPECT(0, read(fds[0], buffer, 1));
    EXPECT(-EPIPE, write(fds[0], data, 1));
    CHECK(take_handled() == SIGPIPE && connect_to(fds[0]) == -EISCONN);
    close(fds[0]);
  }
  return 0;
}

static void do_connect(struct action *action) {
  action->result = connect_to(action->fd);
}

API int tcp_waits() {
  int listener = new_listener(), fd = socket(AF_INET, SOCK_STREAM, 0), accepted, fds[2];
  struct action action;
  start();
  later(&action, do_connect, fd, 0);
  accepted = accept(listener, NULL, NULL);
  CHECK(accepted > 0 && finish(&action) == 0);
  later(&action, do_close, listener, 0);
  EXPECT(-ECONNABORTED, accept(listener, NULL, NULL));
  finish(&action);

  later(&action, do_write, fd, 0);
  EXPECT(5, read(accepted, buffer, 10));
  finish(&action);
  later(&action, do_write, fd, 0);
  CHECK(wait_for(accepted, POLLIN) == POLLIN);
  finish(&action);
  EXPECT(5, recv(accepted, buffer, 10, 0));
  set_time(accepted, SO_RCVTIMEO, 30);
  EXPECT(-EAGAIN, read(accepted, buffer, 10));
  set_time(accepted, SO_RCVTIMEO, 0);
  later(&action, do_shutdown, fd, 0);
  EXPECT(0, read(accepted, buffer, 10));
  finish(&action);
  close(fd);
  close(accepted);

  CHECK(new_connection(fds));
  later(&action, do_drain, fds[1], 0);
  EXPECT(MAX_SIZE, write(fds[0], data, MAX_SIZE));
  close(fds[0]);
  CHECK(finish(&action) == MAX_SIZE);
  close(fds[1]);

  CHECK(new_connection(fds));
  set_nonblock(fds[0]);
  // The kernel may move some of it to the other end late: too little for POLLOUT, but room for a byte
  int last;
  while (write(fds[0], data, MAX_SIZE) > 0 || poll_for(fds[0], POLLOUT, 20) == POLLOUT || (last = CALL(write(fds[0], data, 1))) > 0) {
  }
  CHECK(last == -EAGAIN);
  close_both(fds);
  return 0;
}

static volatile int info_signum;

static void handle_info(int signum, siginfo_t *info, void *context) {
  info_signum = info->si_signo;
}

API int actions() {
  struct sigaction action, old;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = handle_info;
  action.sa_flags = SA_SIGINFO | SA_RESTART;
  sigemptyset(&action.sa_mask);
  sigaddset(&action.sa_mask, SIGUSR2);
  EXPECT(0, sigaction(SIGUSR1, &action, NULL));
  memset(&old, 0x55, sizeof(old));
  EXPECT(0, sigaction(SIGUSR1, NULL, &old));
  CHECK(old.sa_sigaction == handle_info && old.sa_flags == action.sa_flags && old.sa_mask == action.sa_mask);
  EXPECT(0, pthread_kill(pthread_self(), SIGUSR1));
  CHECK(info_signum == SIGUSR1);
  start();
  EXPECT(0, sigaction(SIGPIPE, NULL, &old));
  CHECK(old.sa_handler == handle && old.sa_flags == 0 && old.sa_mask == 0);
  return 0;
}

API int signals() {
  int listener = new_listener(), fds[2];
  fd_set input;
  struct action action;
  start();
  pipe(fds);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, read(fds[0], buffer, 1));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR1);
  EXPECT(-EINTR, accept(listener, NULL, NULL));
  finish(&action);
  CHECK(take_handled() == SIGUSR1 * 100 + SIGUSR1);

  // With SA_RESTART a read goes on, but poll and select never do
  later(&action, do_kill_and_write, fds[1], SIGUSR2);
  EXPECT(5, read(fds[0], buffer, 10));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR2);
  CHECK(poll_for(fds[0], POLLIN, 1000) == -EINTR);
  finish(&action);
  later(&action, do_kill, 0, SIGUSR2);
  FD_ZERO(&input);
  FD_SET(fds[0], &input);
  EXPECT(-EINTR, select(fds[0] + 1, &input, NULL, NULL, NULL));
  finish(&action);
  CHECK(take_handled() == (SIGUSR2 * 100 + SIGUSR2) * 100 + SIGUSR2);
  close_both(fds);

  // It also goes on with a time limit
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  set_time(fds[0], SO_RCVTIMEO, 60);
  later(&action, do_kill, 0, SIGUSR2);
  EXPECT(-EAGAIN, read(fds[0], buffer, 1));
  finish(&action);
  CHECK(take_handled() == SIGUSR2);
  close_both(fds);
  close(listener);
  return 0;
}

API int options() {
  const int flags[] = {SO_REUSEADDR, SO_REUSEPORT, SO_KEEPALIVE, SO_BROADCAST, SO_DONTROUTE};
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct linger linger = {.l_onoff = 1, .l_linger = 7};
  struct timeval time = {.tv_sec = 3, .tv_usec = 250000};
  socklen_t size = sizeof(linger);
  for (int i = 0; i < 5; i++) {
    CHECK(option_of(fd, SOL_SOCKET, flags[i]) == 0);
    EXPECT(0, set_option(fd, SOL_SOCKET, flags[i], 1));
    CHECK(option_of(fd, SOL_SOCKET, flags[i]) == flags[i]);
  }
  CHECK(option_of(fd, SOL_SOCKET, SO_TYPE) == SOCK_STREAM);
  CHECK(option_of(fd, SOL_SOCKET, SO_DEFUNCTOK) == 1 && option_of(fd, SOL_SOCKET, SO_ISDEFUNCT) == 0);
  CHECK(option_of(fd, SOL_SOCKET, SO_SNDBUF) == 131072 && option_of(fd, SOL_SOCKET, SO_RCVBUF) == 131072);
  EXPECT(0, set_option(fd, SOL_SOCKET, SO_SNDBUF, 5000));
  CHECK(option_of(fd, SOL_SOCKET, SO_SNDBUF) == 5000);
  CHECK(option_of(fd, IPPROTO_TCP, TCP_NODELAY) == 0);
  EXPECT(0, set_option(fd, IPPROTO_TCP, TCP_NODELAY, 1));
  CHECK(option_of(fd, IPPROTO_TCP, TCP_NODELAY) == 4);
  CHECK(option_of(fd, IPPROTO_TCP, TCP_KEEPALIVE) == 7200);

  EXPECT(0, setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)));
  memset(&linger, 0, sizeof(linger));
  CHECK(getsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, &size) == 0 && size == 8 && linger.l_onoff == 1 && linger.l_linger == 7);
  EXPECT(0, setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &time, sizeof(time)));
  memset(&time, 0, sizeof(time));
  size = sizeof(time);
  CHECK(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &time, &size) == 0 && size == 16 && time.tv_sec == 3 && time.tv_usec == 250000);

  EXPECT(0, fcntl(fd, F_SETFL, O_NONBLOCK | O_APPEND));
  CHECK(fcntl(fd, F_GETFL) == (O_RDWR | O_NONBLOCK | O_APPEND));
  EXPECT(0, fcntl(fd, F_SETFL, 0));
  CHECK(fcntl(fd, F_GETFL) == O_RDWR);
  close(fd);
  return 0;
}

API int descriptors() {
  int fds[2], copy;
  pipe(fds);
  copy = fcntl(fds[1], F_DUPFD, 50);
  CHECK(copy == 50 && fcntl(fds[1], F_DUPFD_CLOEXEC, 50) == 51);
  EXPECT(1, write(copy, "a", 1));
  EXPECT(1, read(fds[0], buffer, 10));
  EXPECT(-EBADF, dup(77));
  EXPECT(-EBADF, dup2(77, 5));
  EXPECT(-EBADF, write(77, data, 1));
  EXPECT(-EBADF, read(77, buffer, 1));
  EXPECT(-EBADF, lseek(77, 0, SEEK_SET));
  close(50);
  close(51);
  close_both(fds);
  return 0;
}

API int udp() {
  int fd = socket(AF_INET, SOCK_DGRAM, 0), other = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in address, from;
  socklen_t size = sizeof(from);
  struct action action;
  start();
  CHECK(bind_free(fd, &address));
  EXPECT(-EDESTADDRREQ, send(other, data, 1, 0));
  EXPECT(-ENOTCONN, shutdown(fd, SHUT_WR));
  EXPECT(-EOPNOTSUPP, listen(fd, 1));
  EXPECT(-EOPNOTSUPP, accept(fd, NULL, NULL));
  CHECK(events_of(fd) == POLLOUT && available(fd) == 0);
  EXPECT(-EAGAIN, recv(fd, buffer, 1, MSG_DONTWAIT));
  EXPECT(5, sendto(other, "hello", 5, 0, (struct sockaddr *) &address, sizeof(address)));
  CHECK(wait_for(fd, POLLIN) == POLLIN && available(fd) == 21 && option_of(fd, SOL_SOCKET, SO_NREAD) == 5);
  EXPECT(5, recv(fd, buffer, 10, MSG_PEEK));
  EXPECT(3, recvfrom(fd, buffer, 3, 0, (struct sockaddr *) &from, &size));
  CHECK(memcmp(buffer, "hel", 3) == 0 && size == 16 && from.sin_len == 16 && from.sin_family == AF_INET && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  EXPECT(-EMSGSIZE, sendto(other, data, 9217, 0, (struct sockaddr *) &address, sizeof(address)));
  EXPECT(0, connect(other, (struct sockaddr *) &address, sizeof(address)));
  EXPECT(-EISCONN, sendto(other, data, 1, 0, (struct sockaddr *) &address, sizeof(address)));

  later(&action, do_write, other, 0);
  EXPECT(5, read(fd, buffer, 10));
  finish(&action);
  set_time(fd, SO_RCVTIMEO, 30);
  EXPECT(-EAGAIN, read(fd, buffer, 10));

  close(fd);
  EXPECT(1, write(other, data, 1));
  EXPECT(-ECONNREFUSED, read(other, buffer, 1));
  EXPECT(0, shutdown(other, SHUT_WR));
  EXPECT(-EPIPE, write(other, data, 1));
  CHECK(take_handled() == SIGPIPE && poll_for(other, POLLOUT, 0) == POLLHUP);
  EXPECT(-ENOTCONN, shutdown(other, SHUT_WR));
  EXPECT(0, shutdown(other, SHUT_RD));
  EXPECT(0, read(other, buffer, 1));
  close(other);
  return 0;
}

// What setsockopt gives, and then the value of the option.
static long change_option(int fd, int level, int option, int value) {
  long result = CALL(setsockopt(fd, level, option, &value, sizeof(value)));
  return result == 0 ? option_of(fd, level, option) : result;
}

API int internet_options() {
  int fd = socket(AF_INET, SOCK_DGRAM, 0), stream = socket(AF_INET, SOCK_STREAM, 0), fd6 = socket(AF_INET6, SOCK_DGRAM, 0), value = 1;
  socklen_t size = sizeof(value);
  start();
  CHECK(option_of(fd, IPPROTO_IP, IP_TTL) == 64 && option_of(stream, IPPROTO_IP, IP_TTL) == 64 && option_of(fd, IPPROTO_IP, IP_TOS) == 0);
  CHECK(change_option(fd, IPPROTO_IP, IP_TTL, 33) == 33 && change_option(stream, IPPROTO_IP, IP_TOS, 8) == 8 && change_option(fd, IPPROTO_IP, IP_RECVTTL, 5) == 1);
  CHECK(option_of(fd6, IPPROTO_IPV6, IPV6_UNICAST_HOPS) == -1 && option_of(fd6, IPPROTO_IPV6, IPV6_V6ONLY) == 0);
  CHECK(change_option(fd6, IPPROTO_IPV6, IPV6_V6ONLY, 1) == 1 && change_option(fd6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 33) == 33);
  EXPECT(-EINVAL, getsockopt(fd6, IPPROTO_IP, IP_TTL, &value, &size));
  EXPECT(-EINVAL, setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &value, size));
  EXPECT(-EOPNOTSUPP, setsockopt(stream, IPPROTO_IP, IP_MULTICAST_TTL, &value, size));
  EXPECT(-EOPNOTSUPP, getsockopt(stream, IPPROTO_IP, IP_MULTICAST_LOOP, &value, &size));

  CHECK(option_of(fd, IPPROTO_IP, IP_MULTICAST_TTL) == 1 && option_of(fd, IPPROTO_IP, IP_MULTICAST_LOOP) == 1 && option_of(fd, IPPROTO_IP, IP_MULTICAST_IF) == 0);
  CHECK(change_option(fd, IPPROTO_IP, IP_MULTICAST_TTL, 256) == -EINVAL && change_option(fd, IPPROTO_IP, IP_MULTICAST_TTL, 0) == 0);
  CHECK(change_option(fd, IPPROTO_IP, IP_MULTICAST_LOOP, 0) == 0 && change_option(fd, IPPROTO_IP, IP_MULTICAST_LOOP, 7) == 1);
  unsigned char byte = 9;
  EXPECT(0, setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &byte, 1));
  CHECK(option_of(fd, IPPROTO_IP, IP_MULTICAST_TTL) == 9);
  CHECK(option_of(fd6, IPPROTO_IPV6, IPV6_MULTICAST_HOPS) == 1 && option_of(fd6, IPPROTO_IPV6, IPV6_MULTICAST_LOOP) == 1 && option_of(fd6, IPPROTO_IPV6, IPV6_MULTICAST_IF) == 0);
  close(fd);
  close(stream);
  close(fd6);
  return 0;
}

#define LOOPBACK 1 // the index of lo0

// Through the loopback interface, so nothing gets to the network of the host
API int groups() {
  int receiver = socket(AF_INET, SOCK_DGRAM, 0), sender = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET};
  socklen_t size = sizeof(address);
  struct in_addr local = {htonl(INADDR_LOOPBACK)}, unknown = {htonl(0xc0000201)}, group = {htonl(0xef090807)};
  start();
  CHECK(bind(receiver, (struct sockaddr *) &address, size) == 0 && getsockname(receiver, (struct sockaddr *) &address, &size) == 0);
  address.sin_addr = group;
  EXPECT(0, setsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, &local, sizeof(local)));
  CHECK(option_of(sender, IPPROTO_IP, IP_MULTICAST_IF) == (int) local.s_addr);
  EXPECT(-EADDRNOTAVAIL, setsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, &unknown, sizeof(unknown)));
  CHECK(change_option(sender, IPPROTO_IP, IP_MULTICAST_TTL, 0) == 0);

  struct ip_mreq request = {group, local}, other = {local, local}, elsewhere = {group, unknown};
  EXPECT(4, sendto(sender, "none", 4, 0, (struct sockaddr *) &address, size));
  CHECK(poll_for(receiver, POLLIN, 50) == 0);
  EXPECT(0, setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &request, sizeof(request)));
  EXPECT(-EADDRINUSE, setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &request, sizeof(request)));
  EXPECT(-EINVAL, setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &other, sizeof(other)));
  EXPECT(-EADDRNOTAVAIL, setsockopt(receiver, IPPROTO_IP, IP_ADD_MEMBERSHIP, &elsewhere, sizeof(elsewhere)));
  EXPECT(5, sendto(sender, "first", 5, 0, (struct sockaddr *) &address, size));
  CHECK(wait_for(receiver, POLLIN) == POLLIN);
  EXPECT(5, recv(receiver, buffer, 10, 0));
  EXPECT(0, setsockopt(receiver, IPPROTO_IP, IP_DROP_MEMBERSHIP, &elsewhere, sizeof(elsewhere))); // the one of any interface
  EXPECT(-EADDRNOTAVAIL, setsockopt(receiver, IPPROTO_IP, IP_DROP_MEMBERSHIP, &request, sizeof(request)));
  EXPECT(4, sendto(sender, "none", 4, 0, (struct sockaddr *) &address, size));
  CHECK(poll_for(receiver, POLLIN, 50) == 0);

  struct group_req by_index = {.gr_interface = LOOPBACK};
  memcpy(&by_index.gr_group, &address, size);
  EXPECT(0, setsockopt(receiver, IPPROTO_IP, MCAST_JOIN_GROUP, &by_index, sizeof(by_index)));
  EXPECT(6, sendto(sender, "second", 6, 0, (struct sockaddr *) &address, size));
  CHECK(wait_for(receiver, POLLIN) == POLLIN);
  EXPECT(6, recv(receiver, buffer, 10, 0));
  EXPECT(0, setsockopt(receiver, IPPROTO_IP, MCAST_LEAVE_GROUP, &by_index, sizeof(by_index)));
  by_index.gr_interface = 0;
  EXPECT(-EADDRNOTAVAIL, setsockopt(receiver, IPPROTO_IP, MCAST_JOIN_GROUP, &by_index, sizeof(by_index)));
  struct ip_mreqn sender_interface = {.imr_ifindex = LOOPBACK};
  int another = socket(AF_INET, SOCK_DGRAM, 0);
  EXPECT(0, setsockopt(another, IPPROTO_IP, IP_MULTICAST_IF, &sender_interface, sizeof(sender_interface)));
  CHECK(option_of(another, IPPROTO_IP, IP_MULTICAST_IF) == (int) local.s_addr);
  close(another);
  close(receiver);
  close(sender);
  return 0;
}

API int ipv6() {
  int listener = socket(AF_INET6, SOCK_STREAM, 0), fd = socket(AF_INET6, SOCK_STREAM, 0), accepted;
  struct sockaddr_in6 address = {.sin6_len = sizeof(address), .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT}, name;
  struct sockaddr_in address4;
  socklen_t size = sizeof(address);
  EXPECT(0, bind(listener, (struct sockaddr *) &address, sizeof(address)));
  CHECK(getsockname(listener, (struct sockaddr *) &address, &size) == 0 && size == 28 && address.sin6_port != 0);
  EXPECT(0, listen(listener, 1));
  EXPECT(-EAFNOSUPPORT, connect(fd, address_of(&address4, 1), sizeof(address4)));
  EXPECT(0, connect(fd, (struct sockaddr *) &address, sizeof(address)));
  accepted = accept(listener, (struct sockaddr *) &name, &size);
  CHECK(accepted > 0 && size == 28 && name.sin6_len == 28 && name.sin6_family == AF_INET6);
  CHECK(memcmp(&name.sin6_addr, &in6addr_loopback, 16) == 0);
  EXPECT(2, write(fd, "ab", 2));
  EXPECT(2, read(accepted, buffer, 10));
  close(fd);
  close(accepted);
  close(listener);
  fd = socket(AF_INET, SOCK_STREAM, 0);
  EXPECT(-EAFNOSUPPORT, connect(fd, (struct sockaddr *) &address, sizeof(address)));
  close(fd);
  return 0;
}

// Two buffers for 3 and 4 bytes, in the struct msghdr of a call
static char first[4], second[5];
static struct iovec vectors[3];
static struct msghdr message;
static struct sockaddr_storage message_name;
static char control[64];

static struct msghdr *new_message() {
  memset(first, 0, sizeof(first));
  memset(second, 0, sizeof(second));
  memset(&message_name, 0, sizeof(message_name));
  vectors[0] = (struct iovec) {.iov_base = first, .iov_len = 3};
  vectors[1] = (struct iovec) {.iov_base = NULL, .iov_len = 0};
  vectors[2] = (struct iovec) {.iov_base = second, .iov_len = 4};
  message = (struct msghdr) {.msg_name = &message_name, .msg_namelen = sizeof(message_name), .msg_iov = vectors, .msg_iovlen = 3,
    .msg_control = control, .msg_controllen = sizeof(control), .msg_flags = 0x777};
  return &message;
}

static long read_vectors(int fd) {
  new_message();
  return CALL(readv(fd, vectors, 3));
}

static long receive_message(int fd, int flags) {
  return CALL(recvmsg(fd, new_message(), flags));
}

static int is_message(const char *text, int name_size, int family, int flags) {
  char all[9];
  strcat(strcpy(all, first), second);
  return strcmp(all, text) == 0 && message.msg_namelen == name_size && message_name.ss_family == family && message.msg_controllen == 0 && message.msg_flags == flags;
}

// What a call that fails leaves as it was
static int is_untouched() {
  return first[0] == 0 && message.msg_namelen == sizeof(message_name) && message.msg_controllen == sizeof(control) && message.msg_flags == 0x777;
}

static struct msghdr *message_of(const char *one, const char *two) {
  vectors[0] = (struct iovec) {.iov_base = (char *) one, .iov_len = strlen(one)};
  vectors[1] = (struct iovec) {.iov_base = NULL, .iov_len = 0};
  vectors[2] = (struct iovec) {.iov_base = (char *) two, .iov_len = strlen(two)};
  message = (struct msghdr) {.msg_iov = vectors, .msg_iovlen = 3};
  return &message;
}

API int vector_reads() {
  const char *path = "/tmp/unidbg_vectors";
  int fds[2], fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  struct action action;
  start();
  message_of("0123", "456789");
  EXPECT(10, writev(fd, vectors, 3));
  EXPECT(1, lseek(fd, 1, SEEK_SET));
  CHECK(read_vectors(fd) == 7 && strcmp(first, "123") == 0 && strcmp(second, "4567") == 0 && lseek(fd, 0, SEEK_CUR) == 8);
  CHECK(read_vectors(fd) == 2 && strcmp(first, "89") == 0 && second[0] == 0);
  CHECK(read_vectors(fd) == 0);
  close(fd);
  unlink(path);

  pipe(fds);
  message_of("hello", " world");
  EXPECT(11, writev(fds[1], vectors, 3));
  CHECK(read_vectors(fds[0]) == 7 && strcmp(first, "hel") == 0 && strcmp(second, "lo w") == 0);
  CHECK(read_vectors(fds[0]) == 4 && strcmp(first, "orl") == 0 && strcmp(second, "d") == 0);
  CHECK(read_vectors(fds[1]) == -EBADF && read_vectors(99) == -EBADF);
  EXPECT(-EINVAL, readv(fds[0], vectors, 0));
  EXPECT(-EINVAL, readv(fds[0], vectors, -1));
  EXPECT(-EINVAL, readv(fds[0], vectors, 1025));
  EXPECT(-EINVAL, writev(fds[1], vectors, 0));
  EXPECT(-EINVAL, writev(fds[1], vectors, 1025));
  EXPECT(0, readv(fds[0], vectors + 1, 1));
  set_nonblock(fds[0]);
  CHECK(read_vectors(fds[0]) == -EAGAIN);
  close_both(fds);

  pipe(fds);
  later(&action, do_write, fds[1], 0);
  CHECK(read_vectors(fds[0]) == 5 && strcmp(first, "lat") == 0 && strcmp(second, "er") == 0);
  finish(&action);
  close(fds[1]);
  CHECK(read_vectors(fds[0]) == 0);
  close(fds[0]);
  return 0;
}

API int stream_messages() {
  int fds[2];
  struct action action;
  struct sockaddr_in address;
  start();
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  EXPECT(11, sendmsg(fds[0], message_of("hello", " world"), 0));
  CHECK(receive_message(fds[1], MSG_PEEK) == 7 && is_message("hello w", 0, 0, MSG_PEEK));
  CHECK(receive_message(fds[1], 0) == 7 && is_message("hello w", 0, 0, 0));
  CHECK(receive_message(fds[1], MSG_DONTWAIT) == 4 && is_message("orld", 0, 0, MSG_DONTWAIT));
  CHECK(receive_message(fds[1], MSG_DONTWAIT) == -EAGAIN && is_untouched());
  later(&action, do_write, fds[0], 0);
  CHECK(receive_message(fds[1], 0) == 5 && is_message("later", 0, 0, 0));
  finish(&action);
  later(&action, do_kill, 0, SIGUSR1);
  CHECK(receive_message(fds[1], 0) == -EINTR && is_untouched() && take_handled() == SIGUSR1);
  finish(&action);

  new_message()->msg_iovlen = 0;
  EXPECT(-EMSGSIZE, recvmsg(fds[1], &message, 0));
  EXPECT(-EMSGSIZE, sendmsg(fds[1], &message, 0));
  message.msg_iovlen = 1025;
  EXPECT(-EMSGSIZE, recvmsg(fds[1], &message, 0));
  message_of("a", "b")->msg_control = control;
  EXPECT(-EINVAL, sendmsg(fds[0], &message, 0)); // no space for a cmsghdr
  close(fds[0]);
  CHECK(receive_message(fds[1], 0) == 0 && is_message("", 0, 0, 0));
  EXPECT(-EPIPE, sendmsg(fds[1], message_of("a", "b"), 0));
  CHECK(take_handled() == SIGPIPE);
  close(fds[1]);
  CHECK(receive_message(fds[1], 0) == -EBADF);
  EXPECT(-EBADF, sendmsg(fds[1], message_of("a", "b"), 0));
  pipe(fds);
  CHECK(receive_message(fds[0], 0) == -ENOTSOCK);
  EXPECT(-ENOTSOCK, sendmsg(fds[1], message_of("a", "b"), 0));
  close_both(fds);

  fds[0] = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(receive_message(fds[0], 0) == -ENOTCONN && is_untouched());
  close(fds[0]);
  CHECK(new_connection(fds));
  EXPECT(8, sendmsg(fds[0], message_of("tcp", " data"), 0));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN);
  CHECK(receive_message(fds[1], 0) == 7 && is_message("tcp dat", 0, 0, 0));
  CHECK(read_vectors(fds[1]) == 1 && strcmp(first, "a") == 0);
  message_of("abc", "")->msg_name = address_of(&address, 1);
  message.msg_namelen = sizeof(address);
  EXPECT(3, sendmsg(fds[0], &message, 0)); // it goes to the other end
  CHECK(receive_message(fds[1], 0) == 3 && is_message("abc", 0, 0, 0));
  close(fds[0]);
  CHECK(receive_message(fds[1], 0) == 0 && is_message("", 0, 0, 0));
  close(fds[1]);
  return 0;
}

API int datagram_messages() {
  int fds[2];
  struct sockaddr_in address;
  struct action action;
  start();
  socketpair(AF_UNIX, SOCK_DGRAM, 0, fds);
  EXPECT(5, sendmsg(fds[0], message_of("he", "llo"), 0)); // one message of both buffers
  EXPECT(11, sendmsg(fds[0], message_of("hello", " world"), 0));
  EXPECT(11, sendmsg(fds[0], message_of("hello", " again"), 0));
  EXPECT(11, sendmsg(fds[0], message_of("fourth", " time"), 0));
  CHECK(receive_message(fds[1], 0) == 5 && is_message("hello", 16, AF_UNIX, 0));
  CHECK(receive_message(fds[1], MSG_PEEK) == 7 && is_message("hello w", 16, AF_UNIX, MSG_PEEK | MSG_TRUNC));
  CHECK(receive_message(fds[1], 0) == 7 && is_message("hello w", 16, AF_UNIX, MSG_TRUNC));
  CHECK(receive_message(fds[1], MSG_TRUNC) == 7 && is_message("hello a", 16, AF_UNIX, MSG_TRUNC)); // not the 11 of Linux
  CHECK(read_vectors(fds[1]) == 7 && strcmp(first, "fou") == 0 && strcmp(second, "rth ") == 0);
  CHECK(receive_message(fds[1], MSG_DONTWAIT) == -EAGAIN && is_untouched());
  close_both(fds);

  fds[0] = socket(AF_INET, SOCK_DGRAM, 0);
  fds[1] = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(bind_free(fds[1], &address));
  EXPECT(-EDESTADDRREQ, sendmsg(fds[0], message_of("a", "b"), 0));
  message_of("hello", " udp")->msg_name = &address;
  message.msg_namelen = sizeof(address);
  EXPECT(9, sendmsg(fds[0], &message, 0));
  EXPECT(9, sendmsg(fds[0], &message, 0));
  CHECK(wait_for(fds[1], POLLIN) == POLLIN && receive_message(fds[1], 0) == 7 && is_message("hello u", 16, AF_INET, MSG_TRUNC));
  CHECK(((struct sockaddr_in *) &message_name)->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  new_message()->msg_namelen = 4; // of which the call tells the full size
  message.msg_iovlen = 1;
  EXPECT(3, recvmsg(fds[1], &message, 0));
  CHECK(is_message("hel", 16, AF_INET, MSG_TRUNC) && ((struct sockaddr_in *) &message_name)->sin_addr.s_addr == 0);
  EXPECT(0, connect(fds[0], (struct sockaddr *) &address, sizeof(address)));
  later(&action, do_write, fds[0], 0);
  new_message()->msg_name = NULL;
  EXPECT(5, recvmsg(fds[1], &message, 0));
  CHECK(is_message("later", sizeof(message_name), 0, 0));
  finish(&action);
  close_both(fds);
  return 0;
}

// What a call gives when another thread closes its descriptor while it waits
#define CLOSED(expected, descriptor, call) do { \
  int closed = (descriptor); \
  struct action action; \
  later(&action, do_close, closed, 0); \
  EXPECT(expected, call); \
  finish(&action); \
} while (0)

static int select_on(int fd) {
  struct timeval time = {.tv_sec = 5};
  fd_set fds;
  FD_ZERO(&fds);
  FD_SET(fd, &fds);
  return select(fd + 1, &fds, NULL, NULL, &time);
}

API int closed_pipes() {
  int fds[2];
  struct iovec vector = {.iov_base = buffer, .iov_len = 10};
  start();
  pipe(fds);
  CLOSED(0, fds[0], read(fds[0], buffer, 10));
  EXPECT(-EPIPE, write(fds[1], data, 1));
  CHECK(take_handled() == SIGPIPE);
  close(fds[1]);

  pipe(fds);
  CLOSED(0, fds[0], readv(fds[0], &vector, 1));
  close(fds[1]);

  pipe(fds);
  CLOSED(-EPIPE, fds[1], write(fds[1], data, MAX_SIZE));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(65536, read(fds[0], buffer, MAX_SIZE));
  EXPECT(0, read(fds[0], buffer, MAX_SIZE));
  close(fds[0]);
  return 0;
}

API int closed_sockets() {
  int fds[2];
  struct iovec vector = {.iov_base = buffer, .iov_len = 10};
  struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1};
  start();
  for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
    socketpair(AF_UNIX, type, 0, fds);
    CLOSED(-EBADF, fds[0], read(fds[0], buffer, 10));
    close(fds[1]);
    socketpair(AF_UNIX, type, 0, fds);
    CLOSED(-EBADF, fds[0], recv(fds[0], buffer, 10, 0));
    close(fds[1]);
    socketpair(AF_UNIX, type, 0, fds);
    CLOSED(-EBADF, fds[0], recvmsg(fds[0], &message, 0));
    close(fds[1]);
  }

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  set_time(fds[0], SO_RCVTIMEO, 5000);
  CLOSED(-EBADF, fds[0], read(fds[0], buffer, 10));
  EXPECT(0, read(fds[1], buffer, 10));
  close(fds[1]);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  write(fds[1], "ab", 2);
  CLOSED(-EBADF, fds[0], recv(fds[0], buffer, 10, MSG_WAITALL));
  close(fds[1]);
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  write(fds[1], "ab", 2);
  CLOSED(2, fds[0], recv(fds[0], buffer, 100000, MSG_WAITALL)); // which has taken a part
  close(fds[1]);

  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  CLOSED(-EBADF, fds[0], write(fds[0], data, MAX_SIZE));
  EXPECT(8192, read(fds[1], buffer, MAX_SIZE));
  EXPECT(0, read(fds[1], buffer, MAX_SIZE));
  close(fds[1]);

  CHECK(new_connection(fds));
  CLOSED(-EBADF, fds[0], recv(fds[0], buffer, 10, 0));
  EXPECT(0, read(fds[1], buffer, 10));
  close(fds[1]);
  CHECK(new_connection(fds));
  int flags = fcntl(fds[0], F_GETFL);
  set_nonblock(fds[0]);
  while (fill(fds[0], MAX_SIZE) > 0) {
    usleep(1000);
  }
  fcntl(fds[0], F_SETFL, flags);
  CLOSED(-EBADF, fds[0], write(fds[0], data, MAX_SIZE));
  close(fds[1]);

  struct sockaddr_in address;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(bind_free(fd, &address));
  CLOSED(-EBADF, fd, recv(fd, buffer, 10, 0));
  CHECK(take_handled() == 0);
  return 0;
}

API int closed_selections() {
  int fds[2];
  pipe(fds);
  CLOSED(-EBADF, fds[0], select_on(fds[0]));
  close(fds[1]);
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  CLOSED(-EBADF, fds[0], select_on(fds[0]));
  close(fds[1]);

  long before = millis();
  pipe(fds);
  struct pollfd ready[] = {{.fd = fds[0], .events = POLLIN}, {.fd = fds[1], .events = POLLIN}};
  CLOSED(0, fds[0], poll(ready, 1, 60)); // it waits on
  CHECK(ready[0].revents == 0 && millis() - before >= 59);
  EXPECT(1, poll(ready, 1, 60));
  CHECK(ready[0].revents == POLLNVAL);
  close(fds[1]);
  pipe(fds);
  ready[0].fd = fds[0];
  ready[1].fd = fds[1];
  CLOSED(1, fds[0], poll(ready, 2, 5000));
  CHECK(ready[0].revents == 0 && ready[1].revents == (POLLIN | POLLHUP));
  close(fds[1]);
  return 0;
}
