// What sockets do besides sending and receiving, and what the kernel tells about the network. Every function gives a number whose
// digits tell what happened; NetworkTest expects what Linux gives, for which this file is compiled with -DMAIN and run.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stddef.h>
#include <time.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>

#ifndef POLLRDHUP
#define POLLRDHUP 0x2000
#endif
#ifndef MSG_MORE
#define MSG_MORE 0x8000
#endif
#ifndef MSG_CONFIRM
#define MSG_CONFIRM 0x800
#endif
#ifndef UDP_CORK
#define UDP_CORK 1
#endif

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static int events(int fd) {
  struct pollfd file = {fd, POLLIN | POLLOUT | POLLRDHUP, 0};
  poll(&file, 1, 0);
  return file.revents;
}

static void set_timeout(int fd, int millis) {
  struct timeval timeout = {0, millis * 1000};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
}

static struct sockaddr_in bind_any(int fd) {
  struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t size = sizeof(address);
  bind(fd, (struct sockaddr *) &address, size);
  getsockname(fd, (struct sockaddr *) &address, &size);
  return address;
}

static void connect_datagrams(int pair[2]) {
  for (int i = 0; i < 2; i++) {
    pair[i] = socket(AF_INET, SOCK_DGRAM, 0);
  }
  struct sockaddr_in first = bind_any(pair[0]), second = bind_any(pair[1]);
  connect(pair[0], (struct sockaddr *) &second, sizeof(second));
  connect(pair[1], (struct sockaddr *) &first, sizeof(first));
}

static void connect_streams(int pair[2]) {
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in address = bind_any(listener);
  listen(listener, 1);
  pair[0] = socket(AF_INET, SOCK_STREAM, 0);
  connect(pair[0], (struct sockaddr *) &address, sizeof(address));
  pair[1] = accept(listener, NULL, NULL);
  close(listener);
}

static void *write_slowly(void *arg) {
  int fd = (int) (long) arg;
  for (const char *part = "abcdef"; *part; part += 2) {
    write(fd, part, 2);
    usleep(10000);
  }
  return NULL;
}

// A receive with MSG_WAITALL takes the data as it comes, until it has what it asked for or nothing more can come. From a local
// socket a peek does not wait for more, which the second digit tells.
static int wait_for_all(int pair[2]) {
  char data[16] = {0}, one[2], two[4];
  pthread_t thread;
  pthread_create(&thread, NULL, write_slowly, (void *) (long) pair[1]);
  int result = recv(pair[0], data, 5, MSG_WAITALL) == 5 && memcmp(data, "abcde", 5) == 0;
  pthread_join(thread, NULL);
  read(pair[0], data, 1);

  pthread_create(&thread, NULL, write_slowly, (void *) (long) pair[1]);
  result = result * 10 + (recv(pair[0], data, 4, MSG_WAITALL | MSG_PEEK) == 4 && memcmp(data, "abcd", 4) == 0);
  struct iovec parts[2] = {{one, 2}, {two, 4}};
  struct msghdr message = {.msg_iov = parts, .msg_iovlen = 2, .msg_flags = -1};
  result = result * 10 + (recvmsg(pair[0], &message, MSG_WAITALL) == 6 && memcmp(one, "ab", 2) == 0 && memcmp(two, "cdef", 4) == 0 && message.msg_flags == 0);
  pthread_join(thread, NULL);

  set_timeout(pair[0], 60);
  write(pair[1], "xy", 2);
  result = result * 10 + (recv(pair[0], data, 5, MSG_WAITALL) == 2 && failed(recv(pair[0], data, 5, MSG_WAITALL), EAGAIN));
  write(pair[1], "xy", 2);
  usleep(1000);
  result = result * 10 + (recv(pair[0], data, 5, MSG_WAITALL | MSG_DONTWAIT) == 2 && failed(recv(pair[0], data, 5, MSG_WAITALL | MSG_DONTWAIT), EAGAIN));
  set_timeout(pair[0], 0);
  write(pair[1], "end", 3);
  close(pair[1]);
  result = result * 10 + (recv(pair[0], data, 5, MSG_WAITALL) == 3 && recv(pair[0], data, 5, MSG_WAITALL) == 0);
  close(pair[0]);
  return result;
}

int wait_for_all_of_tcp() {
  int pair[2];
  connect_streams(pair);
  return wait_for_all(pair);
}

int wait_for_all_of_local() {
  int pair[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  return wait_for_all(pair);
}

int flags() {
  int pair[2], zero = open("/dev/zero", O_RDONLY);
  char data[16] = {0};
  connect_streams(pair);
  int result = send(pair[0], "ab", 2, MSG_MORE | MSG_CONFIRM | MSG_DONTROUTE) == 2 && send(pair[0], "cd", 2, 0) == 2;
  result = result * 10 + (recv(pair[1], data, 4, MSG_WAITALL) == 4 && memcmp(data, "abcd", 4) == 0);
  result = result * 10 + (failed(recv(pair[1], data, 4, MSG_OOB), EINVAL) && failed(recv(pair[1], data, 4, MSG_ERRQUEUE), EAGAIN));
  write(pair[0], "efgh", 4);
  usleep(1000);
  result = result * 10 + (recv(pair[1], data, 2, MSG_TRUNC) == 2 && memcmp(data, "abcd", 4) == 0 && read(pair[1], data, 4) == 2 && memcmp(data, "gh", 2) == 0);
  close(pair[0]);
  close(pair[1]);

  connect_datagrams(pair);
  result = result * 10 + (failed(send(pair[0], "x", 1, MSG_OOB), EOPNOTSUPP) && failed(recv(pair[1], data, 4, MSG_ERRQUEUE), EAGAIN));
  result = result * 10 + (write(pair[0], "x", 1) == 1 && recv(pair[1], data, 4, MSG_OOB | MSG_WAITALL) == 1); // which is like any other
  result = result * 10 + (failed(accept(pair[0], NULL, NULL), EOPNOTSUPP) && failed(sendmsg(zero, &(struct msghdr) {0}, 0), ENOTSOCK));
  close(zero);
  close(pair[0]);
  close(pair[1]);
  return result;
}

// Data that waits for the rest of its datagram.
int corked() {
  int pair[2], on = 1, off = 0;
  char data[16] = {0};
  static char large[40000];
  connect_datagrams(pair);
  set_timeout(pair[1], 1000);
  int result = send(pair[0], "ab", 2, MSG_MORE) == 2 && failed(recv(pair[1], data, 16, MSG_DONTWAIT), EAGAIN);
  result = result * 10 + (send(pair[0], "cde", 3, 0) == 3 && recv(pair[1], data, 16, 0) == 5 && memcmp(data, "abcde", 5) == 0);
  setsockopt(pair[0], IPPROTO_UDP, UDP_CORK, &on, sizeof(on));
  result = result * 10 + (write(pair[0], "1", 1) == 1 && write(pair[0], "23", 2) == 2 && failed(recv(pair[1], data, 16, MSG_DONTWAIT), EAGAIN));
  setsockopt(pair[0], IPPROTO_UDP, UDP_CORK, &off, sizeof(off));
  result = result * 10 + (recv(pair[1], data, 16, 0) == 3 && memcmp(data, "123", 3) == 0);
  result = result * 10 + (send(pair[0], large, sizeof(large), MSG_MORE) == sizeof(large) && failed(send(pair[0], large, sizeof(large), 0), EMSGSIZE));
  result = result * 10 + (write(pair[0], "last", 4) == 4 && recv(pair[1], data, 16, 0) == 4 && memcmp(data, "last", 4) == 0);
  close(pair[0]);
  close(pair[1]);
  return result;
}

int shut_down_datagrams() {
  int pair[2];
  char data[4];
  int alone = socket(AF_INET, SOCK_DGRAM, 0);
  int result = failed(shutdown(alone, SHUT_RD), ENOTCONN) && events(alone) == (POLLIN | POLLOUT | POLLRDHUP) && read(alone, data, 4) == 0;
  result = result * 10 + (failed(shutdown(alone, 3), EINVAL) && failed(shutdown(alone, SHUT_WR), ENOTCONN) && (events(alone) & POLLHUP) != 0);
  close(alone);

  connect_datagrams(pair);
  signal(SIGPIPE, SIG_DFL); // which does not come
  result = result * 10 + (shutdown(pair[0], SHUT_WR) == 0 && events(pair[0]) == POLLOUT && failed(write(pair[0], "a", 1), EPIPE));
  write(pair[1], "bc", 2);
  usleep(1000);
  result = result * 10 + (shutdown(pair[0], SHUT_RD) == 0 && recv(pair[0], data, 4, 0) == 2 && recv(pair[0], data, 4, 0) == 0 && failed(recv(pair[0], data, 4, MSG_DONTWAIT), EAGAIN));
  fcntl(pair[0], F_SETFL, O_NONBLOCK);
  result = result * 10 + (failed(read(pair[0], data, 4), EAGAIN) && events(pair[1]) == POLLOUT);
  close(pair[0]);
  close(pair[1]);
  return result;
}

static int get_state(int fd) {
  struct tcp_info info;
  socklen_t size = sizeof(info);
  memset(&info, -1, sizeof(info));
  int result = getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size);
  return result == 0 && size >= 104 && info.tcpi_snd_cwnd == 10 && info.tcpi_retransmits == 0 ? info.tcpi_state : -1;
}

int states() {
  int pair[2];
  int fresh = socket(AF_INET, SOCK_STREAM, 0);
  int result = get_state(fresh) == TCP_CLOSE;
  bind_any(fresh);
  listen(fresh, 1);
  result = result * 10 + (get_state(fresh) == TCP_LISTEN);
  close(fresh);
  connect_streams(pair);
  result = result * 10 + (get_state(pair[0]) == TCP_ESTABLISHED && get_state(pair[1]) == TCP_ESTABLISHED);
  shutdown(pair[0], SHUT_WR);
  usleep(60000); // until the other end has acknowledged it
  result = result * 10 + (get_state(pair[0]) == TCP_FIN_WAIT2 && get_state(pair[1]) == TCP_CLOSE_WAIT);
  close(pair[0]);
  close(pair[1]);
  return result;
}

static void set_name(struct ifreq *request, const char *name) {
  memset(request, 0xff, sizeof(*request));
  strcpy(request->ifr_name, name);
}

int interfaces() {
  struct ifreq request;
  int internet = socket(AF_INET, SOCK_STREAM, 0), local = socket(AF_UNIX, SOCK_DGRAM, 0);
  set_name(&request, "lo");
  int result = ioctl(internet, SIOCGIFNETMASK, &request) == 0 && request.ifr_addr.sa_family == AF_INET &&
      ((struct sockaddr_in *) &request.ifr_addr)->sin_addr.s_addr == htonl(0xff000000);
  set_name(&request, "lo");
  result = result * 10 + (ioctl(local, SIOCGIFMTU, &request) == 0 && request.ifr_mtu >= 16384);
  set_name(&request, "lo");
  result = result * 10 + (ioctl(local, SIOCGIFINDEX, &request) == 0 && request.ifr_ifindex == 1);
  set_name(&request, "lo");
  result = result * 10 + (ioctl(local, SIOCGIFFLAGS, &request) == 0 && (request.ifr_flags & (IFF_UP | IFF_LOOPBACK)) == (IFF_UP | IFF_LOOPBACK));
  set_name(&request, "none");
  result = result * 10 + (failed(ioctl(local, SIOCGIFMTU, &request), ENODEV) && failed(ioctl(local, SIOCGIFADDR, &request), ENOTTY));
  close(internet);
  close(local);
  return result;
}

struct request {
  struct nlmsghdr header;
  union {
    struct ifinfomsg link;
    struct ifaddrmsg address;
  };
};

static int ask(int fd, int type, int flags, int index) {
  struct request request = {.header = {sizeof(request), type, flags, 1234, 0}};
  if (type == RTM_GETLINK) {
    request.link.ifi_index = index;
  }
  return write(fd, &request, sizeof(request)) == sizeof(request);
}

static int get_error(int fd) {
  char answer[256] __attribute__((aligned(4)));
  struct nlmsghdr *header = (struct nlmsghdr *) answer;
  ssize_t size = recv(fd, answer, sizeof(answer), MSG_DONTWAIT);
  if (size < 36 || header->nlmsg_type != NLMSG_ERROR || header->nlmsg_len != size || header->nlmsg_seq != 1234) {
    return -1;
  }
  return -((struct nlmsgerr *) NLMSG_DATA(header))->error;
}

// As many messages of a dump as fit come together, and the end in one of its own.
static int is_dump(int fd, int type, int (*check)(struct nlmsghdr *header)) {
  static char answer[65536] __attribute__((aligned(4)));
  for (int found = 0;;) {
    struct sockaddr_nl from = {0};
    socklen_t size = sizeof(from);
    int length = recvfrom(fd, answer, sizeof(answer), 0, (struct sockaddr *) &from, &size);
    if (size != 12 || from.nl_family != AF_NETLINK || from.nl_pid != 0) {
      return 0;
    }
    struct nlmsghdr *header = (struct nlmsghdr *) answer;
    if (header->nlmsg_type == NLMSG_DONE) {
      return length == 20 && *(int *) NLMSG_DATA(header) == 0 && found == 1;
    }
    for (; NLMSG_OK(header, length); header = NLMSG_NEXT(header, length)) {
      if (header->nlmsg_type != type || header->nlmsg_flags != NLM_F_MULTI || header->nlmsg_seq != 1234 || header->nlmsg_pid != getpid()) {
        return 0;
      }
      found += check(header);
    }
  }
}

static struct rtattr *find(struct rtattr *attribute, int length, int type) {
  for (; RTA_OK(attribute, length); attribute = RTA_NEXT(attribute, length)) {
    if (attribute->rta_type == type) {
      return attribute;
    }
  }
  return NULL;
}

static int is_loopback_link(struct nlmsghdr *header) {
  struct ifinfomsg *link = NLMSG_DATA(header);
  struct rtattr *name = find(IFLA_RTA(link), IFLA_PAYLOAD(header), IFLA_IFNAME), *mtu = find(IFLA_RTA(link), IFLA_PAYLOAD(header), IFLA_MTU);
  return link->ifi_index == 1 && link->ifi_type == ARPHRD_LOOPBACK && (link->ifi_flags & (IFF_UP | IFF_LOOPBACK)) == (IFF_UP | IFF_LOOPBACK) &&
      strcmp(RTA_DATA(name), "lo") == 0 && *(int *) RTA_DATA(mtu) >= 16384;
}

static int is_loopback_address(struct nlmsghdr *header) {
  struct ifaddrmsg *address = NLMSG_DATA(header);
  if (address->ifa_family != AF_INET || address->ifa_index != 1) {
    return 0;
  }
  struct rtattr *label = find(IFA_RTA(address), IFA_PAYLOAD(header), IFA_LABEL), *local = find(IFA_RTA(address), IFA_PAYLOAD(header), IFA_LOCAL);
  return address->ifa_prefixlen == 8 && address->ifa_scope == RT_SCOPE_HOST && strcmp(RTA_DATA(label), "lo") == 0 &&
      *(in_addr_t *) RTA_DATA(local) == htonl(INADDR_LOOPBACK) && find(IFA_RTA(address), IFA_PAYLOAD(header), IFA_CACHEINFO) != NULL;
}

int routes() {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  int result = ask(fd, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 0) && is_dump(fd, RTM_NEWLINK, is_loopback_link);
  result = result * 10 + (ask(fd, RTM_GETADDR, NLM_F_REQUEST | NLM_F_MATCH, 0) && is_dump(fd, RTM_NEWADDR, is_loopback_address));
  char answer[4096] __attribute__((aligned(4)));
  result = result * 10 + (ask(fd, RTM_GETLINK, NLM_F_REQUEST, 1) && recv(fd, answer, sizeof(answer), MSG_DONTWAIT) > 100 && is_loopback_link((struct nlmsghdr *) answer));
  result = result * 10 + (ask(fd, RTM_GETLINK, NLM_F_REQUEST, 0) && get_error(fd) == EINVAL && ask(fd, RTM_GETLINK, NLM_F_REQUEST, 9999) && get_error(fd) == ENODEV);
  result = result * 10 + (ask(fd, RTM_NEWADDR, NLM_F_REQUEST, 0) && get_error(fd) == EPERM && ask(fd, 1000, NLM_F_REQUEST, 0) && get_error(fd) == EOPNOTSUPP);
  result = result * 10 + (ask(fd, NLMSG_NOOP, NLM_F_REQUEST | NLM_F_ACK, 0) && get_error(fd) == 0);
  result = result * 10 + (ask(fd, RTM_GETLINK, NLM_F_REQUEST, 1) && recv(fd, answer, 10, MSG_PEEK | MSG_TRUNC) > 100 && recv(fd, answer, 10, 0) == 10 && events(fd) == POLLOUT);
  close(fd);
  return result;
}

int long_requests() {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  char request[2000] __attribute__((aligned(4))) = {0}, answer[4096] __attribute__((aligned(4)));
  struct nlmsghdr *header = (struct nlmsghdr *) request, *answered = (struct nlmsghdr *) answer;
  struct nlmsgerr *error = NLMSG_DATA(answered);
  *header = (struct nlmsghdr) {sizeof(request), 1000, NLM_F_REQUEST, 1234, 0};
  int result = write(fd, request, sizeof(request)) == sizeof(request) && recv(fd, answer, sizeof(answer), MSG_DONTWAIT) == 2020 && error->error == -EOPNOTSUPP && error->msg.nlmsg_len == 2000;
  *header = (struct nlmsghdr) {60, NLMSG_NOOP, NLM_F_REQUEST | NLM_F_ACK, 1234, 0};
  result = result * 10 + (write(fd, request, 60) == 60 && recv(fd, answer, sizeof(answer), MSG_DONTWAIT) == 36 && error->error == 0 && error->msg.nlmsg_len == 60); // only its header
  struct ifinfomsg *link = NLMSG_DATA(header);
  struct rtattr *name = IFLA_RTA(link);
  *header = (struct nlmsghdr) {NLMSG_LENGTH(sizeof(*link)) + 8, RTM_GETLINK, NLM_F_REQUEST, 1234, 0};
  *name = (struct rtattr) {RTA_LENGTH(3), IFLA_IFNAME};
  strcpy(RTA_DATA(name), "lo");
  result = result * 10 + (write(fd, request, header->nlmsg_len) == 40 && recv(fd, answer, sizeof(answer), MSG_DONTWAIT) > 100 && is_loopback_link(answered));
  strcpy(RTA_DATA(name), "zz");
  result = result * 10 + (write(fd, request, header->nlmsg_len) == 40 && get_error(fd) == ENODEV);
  close(fd);
  return result;
}

// MSG_TRUNC drops what a connection has
int dropped() {
  int pair[2];
  connect_streams(pair);
  write(pair[0], "abcdefgh", 8);
  char data[10] = "........";
  struct iovec vector = {data, 3};
  struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1};
  int result = recvmsg(pair[1], &message, MSG_TRUNC) == 3 && data[0] == '.' && message.msg_flags == 0;
  vector.iov_base = NULL;
  result = result * 10 + (recvmsg(pair[1], &message, MSG_TRUNC) == 3 && read(pair[1], data, 8) == 2 && memcmp(data, "gh", 2) == 0);
  write(pair[0], "abc", 3);
  result = result * 10 + failed(recvmsg(pair[1], &message, 0), EFAULT);
  close(pair[0]), close(pair[1]);
  return result;
}

int timeouts() {
  int pair[2];
  connect_datagrams(pair);
  char data[4];
  struct timeval timeout = {-5, 0};
  int result = setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 && failed(read(pair[0], data, 4), EAGAIN); // no time at all
  timeout = (struct timeval) {-5, -1};
  result = result * 10 + failed(setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), EDOM);
  timeout = (struct timeval) {0, 1000000};
  result = result * 10 + failed(setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), EDOM);
  struct sockaddr_in address = {.sin_family = AF_INET};
  result = result * 10 + failed(sendto(pair[0], "x", 1, 0, (struct sockaddr *) &address, 0), EINVAL);
  close(pair[0]), close(pair[1]);
  return result;
}

int names_of_netlink() {
  struct sockaddr_nl name = {.nl_family = AF_NETLINK, .nl_pid = -1};
  socklen_t size = sizeof(name);
  int first = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), second = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE);
  int result = getsockname(first, (struct sockaddr *) &name, &size) == 0 && size == 12 && name.nl_family == AF_NETLINK && name.nl_pid == 0;
  result = result * 10 + (bind(first, (struct sockaddr *) &name, size) == 0 && getsockname(first, (struct sockaddr *) &name, &size) == 0 && name.nl_pid == getpid());
  result = result * 10 + failed(bind(second, (struct sockaddr *) &name, size), EADDRINUSE);
  name.nl_pid = 0;
  result = result * 10 + (bind(second, (struct sockaddr *) &name, size) == 0 && getsockname(second, (struct sockaddr *) &name, &size) == 0 && (int) name.nl_pid < 0);
  result = result * 10 + (getpeername(second, (struct sockaddr *) &name, &size) == 0 && name.nl_pid == 0);
  close(first);
  result = result * 10 + (failed(recv(second, &name, sizeof(name), MSG_DONTWAIT), EAGAIN) && failed(listen(second, 1), EOPNOTSUPP) && failed(shutdown(second, SHUT_RD), EOPNOTSUPP));
  close(second);
  int next = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  ask(next, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 0);
  result = result * 10 + (getsockname(next, (struct sockaddr *) &name, &size) == 0 && name.nl_pid == getpid()); // the first one is closed
  close(next);
  return result;
}

struct interface {
  struct interface *next;
  char *name;
  unsigned int flags;
  struct sockaddr *address, *netmask, *broadcast;
  void *data; // which Android leaves null
};

// The function of the C library, which Android has since 7.0.
int list_of_library() {
  int (*list)(struct interface **) = (int (*)(struct interface **)) dlsym(RTLD_DEFAULT, "getifaddrs");
  struct interface *first = NULL;
  int result = list(&first) == 0, links = 0, addresses = 0;
  for (struct interface *one = first; one; one = one->next) {
    if (strcmp(one->name, "lo") != 0 || !one->address) {
      continue;
    }
    links += one->address->sa_family == AF_PACKET;
    addresses += one->address->sa_family == AF_INET && ((struct sockaddr_in *) one->address)->sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        ((struct sockaddr_in *) one->netmask)->sin_addr.s_addr == htonl(0xff000000) && (one->flags & (IFF_UP | IFF_LOOPBACK)) == (IFF_UP | IFF_LOOPBACK);
  }
  return result * 100 + links * 10 + addresses;
}

static long now() {
  struct timespec time;
  clock_gettime(CLOCK_MONOTONIC, &time);
  return time.tv_sec * 1000 + time.tv_nsec / 1000000;
}

static int is_late(long start) {
  long millis = now() - start;
  return millis >= 49 && millis < 2000;
}

// The calls that wait for as long as SO_RCVTIMEO lets them, while there is nobody who could end that.
int waits_in_vain() {
  int pair[2];
  char data[10];
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  set_timeout(pair[0], 50);
  long start = now();
  int result = failed(read(pair[0], data, 1), EAGAIN) && is_late(start);
  write(pair[1], "abc", 3);
  start = now();
  result = result * 10 + (recv(pair[0], data, 10, MSG_WAITALL) == 3 && is_late(start));
  close(pair[0]), close(pair[1]);
  socketpair(AF_UNIX, SOCK_DGRAM, 0, pair);
  set_timeout(pair[0], 50);
  start = now();
  result = result * 10 + (failed(recv(pair[0], data, 10, 0), EAGAIN) && is_late(start));
  close(pair[0]), close(pair[1]);
  int server = socket(AF_UNIX, SOCK_STREAM, 0), netlink = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  struct sockaddr_un name = {AF_UNIX, "\0unidbg alone"};
  bind(server, (struct sockaddr *) &name, offsetof(struct sockaddr_un, sun_path) + 13), listen(server, 5);
  set_timeout(server, 50), set_timeout(netlink, 50);
  start = now();
  result = result * 10 + (failed(accept(server, NULL, NULL), EAGAIN) && is_late(start));
  start = now();
  result = result * 10 + (failed(recv(netlink, data, 10, 0), EAGAIN) && is_late(start));
  close(server), close(netlink);
  return result;
}

#ifdef MAIN
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
#define RUN(function) printf("%s %d\n", #function, function())
  RUN(wait_for_all_of_tcp);
  RUN(wait_for_all_of_local);
  RUN(flags);
  RUN(corked);
  RUN(shut_down_datagrams);
  RUN(states);
  RUN(interfaces);
  RUN(routes);
  RUN(long_requests);
  RUN(dropped);
  RUN(timeouts);
  RUN(names_of_netlink);
  RUN(list_of_library);
  RUN(waits_in_vain);
}
#endif
