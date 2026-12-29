#include <ifaddrs.h>
#include <mach/mach.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <stdint.h>
#include <sys/event.h>
#include <dlfcn.h>
#include <fcntl.h>
#include "io_test.h"

// What CFNetwork and SystemConfiguration ask the kernel, beyond what a program does itself. Everything here is so on an
// iPhone 5s with iOS 7.1.2.

typedef uint64_t guard_t;
extern int guarded_open_np(const char *path, const guard_t *guard, u_int guard_flags, int flags, ...);
extern int guarded_close_np(int fd, const guard_t *guard);
extern int guarded_kqueue_np(const guard_t *guard, u_int guard_flags);
extern int change_fdguard_np(int fd, const guard_t *guard, u_int guard_flags, const guard_t *new_guard, u_int new_guard_flags, int *fd_flags);

#define GUARD_CLOSE 1
#define GUARD_DUP 2 // has to be there
#define BOTH (GUARD_CLOSE | GUARD_DUP)

API int network_guards() {
  start();
  guard_t own = 0x1234, other = 0x9999, zero = 0;
  char path[] = "/tmp/unidbg_guards";
  int fd, flags = -1;
  EXPECT(-EINVAL, guarded_open_np(path, &own, 0, O_CREAT | O_RDWR | O_CLOEXEC, 0644));
  EXPECT(-EINVAL, guarded_open_np(path, &own, GUARD_CLOSE, O_CREAT | O_RDWR | O_CLOEXEC, 0644));
  EXPECT(-EINVAL, guarded_open_np(path, &own, BOTH, O_CREAT | O_RDWR, 0644)); // without O_CLOEXEC
  EXPECT(-EINVAL, guarded_open_np(path, &own, BOTH | 0x10, O_CREAT | O_RDWR | O_CLOEXEC, 0644));
  EXPECT(-EINVAL, guarded_open_np(path, &zero, BOTH, O_CREAT | O_RDWR | O_CLOEXEC, 0644));
  EXPECT(-ENOENT, guarded_open_np("/tmp/unidbg_none/file", &own, BOTH, O_RDWR | O_CLOEXEC));
  CHECK((fd = guarded_open_np(path, &own, BOTH, O_CREAT | O_RDWR | O_CLOEXEC, 0644)) >= 0);
  CHECK(write(fd, "x", 1) == 1 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
  EXPECT(-EPERM, guarded_close_np(fd, &other));
  EXPECT(0, guarded_close_np(fd, &own));
  EXPECT(-EBADF, guarded_close_np(fd, &own));

  CHECK((fd = open(path, O_RDWR)) >= 0);
  EXPECT(-EINVAL, guarded_close_np(fd, &own)); // it has none
  EXPECT(-EINVAL, change_fdguard_np(fd, &own, BOTH, &other, BOTH, &flags));
  EXPECT(-EINVAL, change_fdguard_np(fd, NULL, 0, NULL, 0, &flags));
  EXPECT(0, change_fdguard_np(fd, NULL, 0, &own, BOTH, &flags));
  CHECK(flags == 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
  EXPECT(-EINVAL, change_fdguard_np(fd, NULL, 0, &other, BOTH, &flags));
  EXPECT(-EPERM, change_fdguard_np(fd, &other, BOTH, &own, BOTH, &flags));
  EXPECT(-EPERM, change_fdguard_np(fd, &own, BOTH | 4, &other, BOTH, &flags));
  EXPECT(0, change_fdguard_np(fd, &own, BOTH, &other, BOTH | 4, &flags));
  CHECK(flags == 3);
  EXPECT(0, change_fdguard_np(fd, &other, BOTH | 4, NULL, 0, NULL));
  EXPECT(0, close(fd));
  unlink(path);

  CHECK((fd = guarded_kqueue_np(&own, BOTH)) >= 0);
  EXPECT(0, guarded_close_np(fd, &own));
  EXPECT(-EINVAL, guarded_kqueue_np(&own, 0));
  EXPECT(-EINVAL, guarded_kqueue_np(&zero, BOTH));
  return 0;
}

static int listener(struct sockaddr_in *address) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  socklen_t size = sizeof(*address);
  *address = (struct sockaddr_in) {.sin_len = size, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  bind(fd, (struct sockaddr *) address, size);
  getsockname(fd, (struct sockaddr *) address, &size);
  listen(fd, 5);
  return fd;
}

// From the private part of sys/event.h
#define SOCKET_FILTER (-13)
#define NOTE_CONNRESET 0x1
#define NOTE_READCLOSED 0x2
#define NOTE_WRITECLOSED 0x4
#define NOTE_RESUME 0x80
#define NOTE_CONNECTED 0x800
#define NOTE_DISCONNECTED 0x1000
#define NOTE_CONNINFO_UPDATED 0x2000

static int queue;

static int watch(int fd, unsigned notes) {
  struct kevent change;
  EV_SET(&change, fd, SOCKET_FILTER, EV_ADD | EV_ENABLE | EV_CLEAR, notes, 0, 0);
  return kevent(queue, &change, 1, NULL, 0, NULL);
}

// What happens to the socket until then, 0 for nothing: the notes and the state
static long wait_for_event(int seconds, long nanoseconds) {
  struct kevent event;
  struct timespec time = {seconds, nanoseconds};
  return kevent(queue, NULL, 0, &event, 1, &time) == 1 && event.filter == SOCKET_FILTER ? (long) event.fflags << 8 | event.data : 0;
}

static long happened() {
  return wait_for_event(0, 100000000);
}

// Windows takes 2 seconds to tell that nobody listens
#define HAPPENED(notes, state) CHECK(wait_for_event(10, 0) == ((long) (notes) << 8 | (state)))

API int network_events() {
  start();
  queue = kqueue();
  struct sockaddr_in address;
  int server = listener(&address), client = socket(AF_INET, SOCK_STREAM, 0), peer, error;
  EXPECT(0, watch(client, 0x3fff));
  HAPPENED(NOTE_RESUME, 0);
  EXPECT(0, connect(client, (struct sockaddr *) &address, sizeof(address)));
  HAPPENED(NOTE_CONNINFO_UPDATED | NOTE_CONNECTED | NOTE_RESUME, 1);
  CHECK(happened() == 0);
  peer = accept(server, NULL, NULL);
  CHECK(write(peer, "abc", 3) == 3 && happened() == 0);
  shutdown(peer, SHUT_WR);
  HAPPENED(NOTE_RESUME | NOTE_READCLOSED, 1);
  shutdown(client, SHUT_WR);
  long event = happened();
  if (event == ((NOTE_RESUME | NOTE_WRITECLOSED | NOTE_READCLOSED) << 8 | 1)) {
    event = happened(); // the peer has yet to acknowledge the end
  }
  CHECK(event == ((NOTE_CONNINFO_UPDATED | NOTE_DISCONNECTED | NOTE_RESUME | NOTE_WRITECLOSED | NOTE_READCLOSED) << 8 | 2));
  close(peer);
  close(client);

  client = socket(AF_INET, SOCK_STREAM, 0);
  connect(client, (struct sockaddr *) &address, sizeof(address));
  peer = accept(server, NULL, NULL);
  EXPECT(0, watch(client, 0x3fff));
  HAPPENED(NOTE_RESUME, 1);
  struct linger reset = {1, 0};
  setsockopt(peer, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset));
  close(peer);
  HAPPENED(NOTE_CONNINFO_UPDATED | NOTE_DISCONNECTED | NOTE_RESUME | NOTE_WRITECLOSED | NOTE_READCLOSED | NOTE_CONNRESET, ECONNRESET);
  close(client);
  close(server);

  client = socket(AF_INET, SOCK_STREAM, 0); // nobody listens any more
  fcntl(client, F_SETFL, O_NONBLOCK);
  EXPECT(0, watch(client, NOTE_CONNECTED | NOTE_DISCONNECTED | NOTE_CONNRESET));
  EXPECT(-EINPROGRESS, connect(client, (struct sockaddr *) &address, sizeof(address)));
  HAPPENED(NOTE_DISCONNECTED | NOTE_CONNRESET, ECONNREFUSED);
  socklen_t size = sizeof(error);
  CHECK(getsockopt(client, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == ECONNREFUSED && happened() == 0);
  EXPECT(-EPERM, watch(queue, 0x3fff)); // is not a socket
  close(client);
  EXPECT(-EBADF, watch(99, 0x3fff));
  close(queue);
  return 0;
}

typedef int (*connectx_t)(int fd, struct sockaddr *source, socklen_t source_size, struct sockaddr *destination, socklen_t destination_size,
                          uint32_t scope, uint32_t association, uint32_t *connection); // of iOS 7, newer systems have another one
#define TRAFFIC_CLASS 0x1086
#define SIOCGCONNINFO 0xc0407398

struct connection_info {
  uint32_t id, flags, index;
  int32_t error;
  uint64_t source;
  uint32_t source_size;
  uint64_t destination;
  uint32_t destination_size, kind;
  uint64_t more;
  uint32_t more_size;
};

API int network_connections() {
  start();
  connectx_t connect_to = (connectx_t) dlsym(RTLD_DEFAULT, "connectx");
  struct sockaddr_in address, source, destination;
  struct sockaddr *to = (struct sockaddr *) &address;
  int server = listener(&address), client = socket(AF_INET, SOCK_STREAM, 0), class = 77;
  socklen_t size = sizeof(class);
  CHECK(getsockopt(client, SOL_SOCKET, TRAFFIC_CLASS, &class, &size) == 0 && class == 0);
  for (int value = 0; value <= 900; value += 100) {
    CHECK(setsockopt(client, SOL_SOCKET, TRAFFIC_CLASS, &value, sizeof(value)) == 0 && getsockopt(client, SOL_SOCKET, TRAFFIC_CLASS, &class, &size) == 0 && class == value);
  }
  class = 1000;
  EXPECT(-EINVAL, setsockopt(client, SOL_SOCKET, TRAFFIC_CLASS, &class, sizeof(class)));

  uint32_t id = 77;
  EXPECT(-EINVAL, connect_to(client, NULL, 0, NULL, 0, 0, 0, &id));
  EXPECT(-EINVAL, connect_to(client, NULL, 0, to, 8, 0, 0, &id));
  EXPECT(0, connect_to(client, NULL, 0, to, sizeof(address), 0, 0, &id));
  CHECK(id == 1);
  EXPECT(-EISCONN, connect_to(client, NULL, 0, to, sizeof(address), 0, 0, &id));
  CHECK(id == 0);
  int peer = accept(server, NULL, NULL);
  struct connection_info info = {.id = 1, .source = (uint64_t) &source, .source_size = sizeof(source), .destination = (uint64_t) &destination, .destination_size = sizeof(destination)};
  EXPECT(0, ioctl(client, SIOCGCONNINFO, &info));
  CHECK(info.flags == 0x82 && info.index == 1 && info.error == 0 && info.source_size == 16 && info.destination_size == 16 && info.kind == 1 && info.more_size == 212);
  CHECK(destination.sin_port == address.sin_port && destination.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && source.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && source.sin_port != 0);
  info = (struct connection_info) {0};
  EXPECT(0, ioctl(peer, SIOCGCONNINFO, &info));
  CHECK(info.flags == 0xe2 && info.index == 1);
  close(peer);
  close(client);

  client = socket(AF_INET, SOCK_STREAM, 0);
  info = (struct connection_info) {0};
  EXPECT(0, ioctl(client, SIOCGCONNINFO, &info));
  CHECK(info.flags == 0x60 && info.index == 0);
  fcntl(client, F_SETFL, O_NONBLOCK);
  id = 77;
  EXPECT(-EINPROGRESS, connect_to(client, NULL, 0, to, sizeof(address), 0, 0, &id));
  CHECK(id == 1);
  close(client);
  close(server);
  return 0;
}

struct route_message {
  uint16_t size;
  uint8_t version, type;
  uint16_t index;
  int flags, addresses, pid, sequence, error, use;
  uint32_t inits, metrics[14];
};

#define RTM_VERSION 5
#define RTM_GET 4
#define RTM_GET_SILENT 0x11
#define RTA_DESTINATION 1
#define RTA_INTERFACE 0x10
#define RTA_SOURCE 0x20
#define FLAG_UP 1
#define FLAG_GATEWAY 2
#define FLAG_LOCAL 0x200000

static union {
  struct route_message head;
  unsigned char bytes[1024];
} message;
static struct sockaddr_dl *route_interface;
static struct sockaddr_in *route_source;

static int find_route(in_addr_t destination) {
  static int sequence;
  memset(&message, 0, sizeof(message));
  struct sockaddr_in *to = (struct sockaddr_in *) (message.bytes + sizeof(message.head));
  struct sockaddr_dl *link = (struct sockaddr_dl *) (to + 1);
  *to = (struct sockaddr_in) {.sin_len = sizeof(*to), .sin_family = AF_INET, .sin_addr.s_addr = destination};
  link->sdl_len = sizeof(*link);
  link->sdl_family = AF_LINK;
  message.head = (struct route_message) {.size = sizeof(message.head) + sizeof(*to) + sizeof(*link), .version = RTM_VERSION, .type = RTM_GET_SILENT,
    .flags = 0x807, .addresses = RTA_DESTINATION | RTA_INTERFACE, .pid = getpid(), .sequence = ++sequence};
  int fd = socket(PF_ROUTE, SOCK_RAW, PF_ROUTE), on = 1;
  CHECK(fd >= 0 && ioctl(fd, FIONBIO, &on) == 0 && write(fd, &message, message.head.size) == message.head.size);
  long size = read(fd, &message, sizeof(message));
  CHECK(size == message.head.size && message.head.type == RTM_GET && message.head.version == RTM_VERSION && message.head.error == 0);
  CHECK(message.head.pid == getpid() && message.head.sequence == sequence && (message.head.flags & FLAG_UP));
  route_interface = NULL;
  route_source = NULL;
  long offset = sizeof(message.head);
  for (int bit = 1; offset < size; bit <<= 1) {
    if (message.head.addresses & bit) {
      struct sockaddr *address = (struct sockaddr *) (message.bytes + offset);
      if (bit == RTA_INTERFACE) {
        route_interface = (struct sockaddr_dl *) address;
      } else if (bit == RTA_SOURCE) {
        route_source = (struct sockaddr_in *) address;
      }
      offset += address->sa_len ? (address->sa_len + 3) & ~3 : 4;
    }
  }
  CHECK(offset == size && route_interface && route_source && route_interface->sdl_index == message.head.index);
  EXPECT(-EAGAIN, read(fd, &message, sizeof(message)));
  close(fd);
  return 0;
}

API int network_interfaces() {
  start();
  struct ifreq request;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  strcpy(request.ifr_name, "lo0");
  CHECK(if_nametoindex("lo0") == 1 && ioctl(fd, SIOCGIFFLAGS, &request) == 0 && (request.ifr_flags & (IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_BROADCAST)) == (IFF_UP | IFF_LOOPBACK | IFF_RUNNING));
  strcpy(request.ifr_name, "en0");
  CHECK(if_nametoindex("en0") > 1 && ioctl(fd, SIOCGIFFLAGS, &request) == 0 && (request.ifr_flags & (IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_BROADCAST)) == (IFF_UP | IFF_BROADCAST | IFF_RUNNING));
  strcpy(request.ifr_name, "zz0");
  EXPECT(-ENXIO, ioctl(fd, SIOCGIFFLAGS, &request));
  close(fd);

  struct ifaddrs *list;
  in_addr_t own = 0;
  CHECK(getifaddrs(&list) == 0);
  for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
    if (strcmp(entry->ifa_name, "en0") == 0 && entry->ifa_addr->sa_family == AF_INET) {
      own = ((struct sockaddr_in *) entry->ifa_addr)->sin_addr.s_addr;
    }
  }
  freeifaddrs(list);
  CHECK(find_route(htonl(INADDR_LOOPBACK)) == 0 && message.head.index == 1 && (message.head.flags & FLAG_LOCAL) && route_interface->sdl_nlen == 3 && !memcmp(route_interface->sdl_data, "lo0", 3));
  CHECK(find_route(htonl(0x08080808)) == 0 && message.head.index == if_nametoindex("en0") && (message.head.flags & FLAG_GATEWAY) && route_source->sin_addr.s_addr == own);
  CHECK(find_route(own) == 0 && message.head.index == 1 && route_source->sin_addr.s_addr == own); // what goes to itself does not leave it
  return 0;
}

API int network_threads() {
  integer_t base = 33;
  CHECK(thread_policy(mach_thread_self(), POLICY_TIMESHARE, &base, 1, TRUE) == KERN_SUCCESS);
  return 0;
}
