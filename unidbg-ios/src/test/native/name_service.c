#include <dns_sd.h>
#include <ifaddrs.h>
#include <mach/mach.h>
#include <net/if.h>
#include <netdb.h>
#include <stdlib.h>

#include "io_test.h"

// How the names of hosts are resolved, which the libraries ask mDNSResponder for, and how the addresses are put in order,
// which they ask the kernel for. The values are those of macOS, where the functions run too, without any name that would
// have to come from the internet. Each of them returns 0, or the line that does not have the value.

// Too long for a part of a name, so that no server is asked
#define NO_NAME "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example"

static const struct in6_addr loopback6 = IN6ADDR_LOOPBACK_INIT;

static struct sockaddr_in *address4(uint32_t ip) {
  static struct sockaddr_in address;
  address_of(&address, 0);
  address.sin_addr.s_addr = htonl(ip);
  return &address;
}

static struct sockaddr_in6 *address6(const char *ip) {
  static struct sockaddr_in6 address;
  memset(&address, 0, sizeof(address));
  address.sin6_len = sizeof(address);
  address.sin6_family = AF_INET6;
  inet_pton(AF_INET6, ip, &address.sin6_addr);
  return &address;
}

static int is_loopback(const struct sockaddr *address, int port) {
  if (address->sa_family == AF_INET) {
    const struct sockaddr_in *in = (const struct sockaddr_in *) address;
    return in->sin_len == sizeof(*in) && in->sin_port == htons(port) && in->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
  }
  const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) address;
  return address->sa_family == AF_INET6 && in6->sin6_len == sizeof(*in6) && in6->sin6_port == htons(port) &&
         memcmp(&in6->sin6_addr, &loopback6, sizeof(loopback6)) == 0;
}

// The number of results, all of which are of this family and the loopback address, or the negative error
static int resolve(const char *name, const char *service, int family, int type, int flags) {
  struct addrinfo hints = {.ai_family = family, .ai_socktype = type, .ai_flags = flags}, *results = NULL;
  int count = 0, error = getaddrinfo(name, service, &hints, &results);
  if (error) {
    return -error;
  }
  for (struct addrinfo *result = results; result; result = result->ai_next) {
    if ((family && result->ai_family != family) || (type && result->ai_socktype != type) || result->ai_family != result->ai_addr->sa_family ||
        result->ai_addrlen != result->ai_addr->sa_len || !is_loopback(result->ai_addr, service ? atoi(service) : 0)) {
      return -100;
    }
    count++;
  }
  freeaddrinfo(results);
  return count;
}

API int name_numbers() {
  CHECK(resolve("127.0.0.1", "80", AF_UNSPEC, 0, 0) == 2); // for UDP and TCP
  CHECK(resolve("127.0.0.1", "443", AF_INET, SOCK_STREAM, AI_NUMERICHOST) == 1);
  CHECK(resolve("::1", "80", AF_UNSPEC, SOCK_STREAM, 0) == 1);
  return 0;
}

API int name_local() {
  CHECK(resolve("localhost", "80", AF_INET, SOCK_STREAM, 0) == 1);
  CHECK(resolve("localhost", NULL, AF_INET, 0, 0) == 2);
  CHECK(resolve("localhost", "80", AF_UNSPEC, SOCK_STREAM, 0) >= 1);
  CHECK(resolve("localhost", "80", AF_UNSPEC, SOCK_STREAM, AI_ADDRCONFIG) >= 1);

  struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM, .ai_flags = AI_CANONNAME}, *result = NULL;
  CHECK(getaddrinfo("localhost", NULL, &hints, &result) == 0);
  CHECK(strcmp(result->ai_canonname, "localhost") == 0);
  freeaddrinfo(result);

  struct hostent *host = gethostbyname("localhost");
  CHECK(host && strcmp(host->h_name, "localhost") == 0);
  CHECK(host->h_addrtype == AF_INET && host->h_length == 4);
  CHECK(*(uint32_t *) host->h_addr_list[0] == htonl(INADDR_LOOPBACK) && host->h_addr_list[1] == NULL);
  return 0;
}

API int name_unknown() {
  CHECK(resolve(NO_NAME, "80", AF_UNSPEC, 0, 0) == -EAI_NONAME);
  CHECK(resolve(NO_NAME, "80", AF_INET, SOCK_STREAM, 0) == -EAI_NONAME);
  h_errno = 0;
  CHECK(gethostbyname(NO_NAME) == NULL);
  CHECK(h_errno == HOST_NOT_FOUND);
  return 0;
}

API int name_of_address() {
  char host[NI_MAXHOST], service[NI_MAXSERV];
  struct sockaddr_in *in = address4(INADDR_LOOPBACK);
  in->sin_port = htons(12345);
  CHECK(getnameinfo((struct sockaddr *) in, in->sin_len, host, sizeof(host), service, sizeof(service), NI_NAMEREQD | NI_NUMERICSERV) == 0);
  CHECK(strcmp(host, "localhost") == 0 && strcmp(service, "12345") == 0);
  CHECK(getnameinfo((struct sockaddr *) in, in->sin_len, host, sizeof(host), NULL, 0, NI_NUMERICHOST) == 0);
  CHECK(strcmp(host, "127.0.0.1") == 0);
  struct sockaddr_in6 *in6 = address6("::1");
  CHECK(getnameinfo((struct sockaddr *) in6, in6->sin6_len, host, sizeof(host), NULL, 0, NI_NAMEREQD) == 0);
  CHECK(strcmp(host, "localhost") == 0);
  struct hostent *entry = gethostbyaddr(&in->sin_addr, 4, AF_INET);
  CHECK(entry && strcmp(entry->h_name, "localhost") == 0);
  return 0;
}

struct answer {
  int count;
  int error;
  char name[kDNSServiceMaxDomainName];
  int type, class, size;
  unsigned char data[256];
  struct sockaddr_storage address;
};

static void on_record(DNSServiceRef ref, DNSServiceFlags flags, uint32_t interface, DNSServiceErrorType error, const char *name,
                      uint16_t type, uint16_t class, uint16_t size, const void *record, uint32_t ttl, void *context) {
  struct answer *answer = context;
  answer->count += (flags & kDNSServiceFlagsAdd) != 0;
  answer->error = error;
  strcpy(answer->name, name);
  answer->type = type;
  answer->class = class;
  answer->size = size;
  memcpy(answer->data, record, size);
}

static void on_address(DNSServiceRef ref, DNSServiceFlags flags, uint32_t interface, DNSServiceErrorType error, const char *name,
                       const struct sockaddr *address, uint32_t ttl, void *context) {
  struct answer *answer = context;
  answer->count += (flags & kDNSServiceFlagsAdd) != 0;
  answer->error = error;
  strcpy(answer->name, name);
  memcpy(&answer->address, address, address->sa_len);
}

// Whether the callback was made
static int next_answer(DNSServiceRef ref, struct answer *answer) {
  int count = answer->count;
  while (answer->count == count) {
    if (wait_for(DNSServiceRefSockFD(ref), POLLIN) != POLLIN || DNSServiceProcessResult(ref) != kDNSServiceErr_NoError) {
      return 0;
    }
  }
  return 1;
}

static int query(const char *name, int type, struct answer *answer) {
  DNSServiceRef ref = NULL;
  memset(answer, 0, sizeof(*answer));
  int error = DNSServiceQueryRecord(&ref, kDNSServiceFlagsTimeout | kDNSServiceFlagsReturnIntermediates, 0, name, type,
                                    kDNSServiceClass_IN, on_record, answer);
  if (error) {
    return error;
  }
  int answered = next_answer(ref, answer);
  DNSServiceRefDeallocate(ref);
  return answered ? 0 : -1;
}

API int name_queries() {
  struct answer answer;
  CHECK(query("localhost", kDNSServiceType_A, &answer) == 0);
  CHECK(answer.error == 0 && strcmp(answer.name, "localhost.") == 0);
  CHECK(answer.type == kDNSServiceType_A && answer.class == kDNSServiceClass_IN && answer.size == 4);
  CHECK(memcmp(answer.data, "\x7f\0\0\x01", 4) == 0);
  CHECK(query("localhost.", kDNSServiceType_A, &answer) == 0);
  CHECK(answer.error == 0 && strcmp(answer.name, "localhost.") == 0);

  static const char localhost[] = "\x09localhost";
  CHECK(query("1.0.0.127.in-addr.arpa", kDNSServiceType_PTR, &answer) == 0);
  CHECK(answer.error == 0 && strcmp(answer.name, "1.0.0.127.in-addr.arpa.") == 0);
  CHECK(answer.type == kDNSServiceType_PTR && answer.size == sizeof(localhost) && memcmp(answer.data, localhost, sizeof(localhost)) == 0);
  CHECK(query("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", kDNSServiceType_PTR, &answer) == 0);
  CHECK(answer.error == 0 && answer.size == sizeof(localhost) && memcmp(answer.data, localhost, sizeof(localhost)) == 0);

  DNSServiceRef ref = NULL;
  memset(&answer, 0, sizeof(answer));
  CHECK(DNSServiceGetAddrInfo(&ref, kDNSServiceFlagsTimeout, 0, kDNSServiceProtocol_IPv4, "localhost", on_address, &answer) == 0);
  CHECK(next_answer(ref, &answer));
  CHECK(answer.error == 0 && strcmp(answer.name, "localhost.") == 0 && is_loopback((struct sockaddr *) &answer.address, 0));
  DNSServiceRefDeallocate(ref);
  return 0;
}

static uint32_t find_primary_interface() {
  uint32_t index = 0;
  struct ifaddrs *addresses = NULL;
  getifaddrs(&addresses);
  for (struct ifaddrs *each = addresses; each && !index; each = each->ifa_next) {
    if (each->ifa_addr->sa_family == AF_INET && strncmp(each->ifa_name, "en", 2) == 0) {
      index = if_nametoindex(each->ifa_name);
    }
  }
  freeifaddrs(addresses);
  return index;
}

// As iOS 9 looks for an address of ipv4only.arpa behind the interface that it sends with
API int name_with_interface() {
  struct answer answer = {0};
  uint32_t interface = find_primary_interface();
  DNSServiceRef ref = NULL;
  DNSServiceFlags flags = kDNSServiceFlagsTimeout | kDNSServiceFlagsReturnIntermediates;
  CHECK(interface != 0);
  CHECK(DNSServiceGetAddrInfo(&ref, flags, interface, kDNSServiceProtocol_IPv4, "localhost", on_address, &answer) == 0);
  CHECK(next_answer(ref, &answer));
  CHECK(answer.error == 0 && strcmp(answer.name, "localhost.") == 0 && is_loopback((struct sockaddr *) &answer.address, 0));
  DNSServiceRefDeallocate(ref);
  return 0;
}

// Two questions over one connection, for which the library makes a socket for the result of each
API int name_shared_connection() {
  struct answer answer = {0}, reverse = {0};
  DNSServiceRef connection = NULL, first, second;
  CHECK(DNSServiceCreateConnection(&connection) == 0);
  first = connection;
  second = connection;
  DNSServiceFlags flags = kDNSServiceFlagsShareConnection | kDNSServiceFlagsTimeout;
  CHECK(DNSServiceQueryRecord(&first, flags, 0, "localhost", kDNSServiceType_A, kDNSServiceClass_IN, on_record, &answer) == 0);
  CHECK(DNSServiceQueryRecord(&second, flags, 0, "1.0.0.127.in-addr.arpa", kDNSServiceType_PTR, kDNSServiceClass_IN, on_record, &reverse) == 0);
  CHECK(answer.count || next_answer(connection, &answer));
  CHECK(reverse.count || next_answer(connection, &reverse));
  CHECK(answer.error == 0 && answer.type == kDNSServiceType_A && reverse.error == 0 && reverse.type == kDNSServiceType_PTR);
  DNSServiceRefDeallocate(first);

  DNSServiceRef third = connection;
  memset(&answer, 0, sizeof(answer));
  CHECK(DNSServiceGetAddrInfo(&third, flags, 0, kDNSServiceProtocol_IPv4, "localhost", on_address, &answer) == 0);
  CHECK(next_answer(connection, &answer));
  CHECK(answer.error == 0 && is_loopback((struct sockaddr *) &answer.address, 0));
  DNSServiceRefDeallocate(third);
  DNSServiceRefDeallocate(second);
  DNSServiceRefDeallocate(connection);
  return 0;
}

static void *resolve_often(void *arg) {
  for (int i = 0; i < 5; i++) {
    if (resolve("localhost", "80", AF_INET, SOCK_STREAM, 0) != 1 || resolve(NO_NAME, "80", AF_INET, SOCK_STREAM, 0) != -EAI_NONAME) {
      return (void *) 1;
    }
  }
  return NULL;
}

API int name_threads() {
  pthread_t threads[4];
  void *result;
  for (int i = 0; i < 4; i++) {
    pthread_create(&threads[i], NULL, resolve_often, NULL);
  }
  for (int i = 0; i < 4; i++) {
    CHECK(pthread_join(threads[i], &result) == 0 && result == NULL);
  }
  return 0;
}

// From sys/kern_control.h, sys/sys_domain.h and net/netsrc.h, which are not for iOS
#define SYSPROTO_CONTROL 2
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)
#define NETSRC "com.apple.netsrc"

struct ctl_info {
  uint32_t id;
  char name[96];
};

struct sockaddr_ctl {
  unsigned char length, family;
  uint16_t system;
  uint32_t id, unit;
  uint32_t reserved[5];
};

union address {
  struct sockaddr any;
  struct sockaddr_in in;
  struct sockaddr_in6 in6;
};

struct source_request {
  uint32_t version, interface;
  union address address;
};

struct source_reply {
  union address address;
  uint16_t flags;
  uint16_t label, precedence;
  uint16_t destination_label, destination_precedence;
};

static long id_of(int fd, const char *name) {
  struct ctl_info info = {0};
  strcpy(info.name, name);
  long result = CALL(ioctl(fd, CTLIOCGINFO, &info));
  return result ? result : info.id;
}

static long control_connect(int fd, int id, socklen_t size) {
  struct sockaddr_ctl address = {.length = sizeof(address), .family = AF_SYSTEM, .system = 2, .id = id};
  return CALL(connect(fd, (struct sockaddr *) &address, size));
}

static struct source_reply reply;

// The size of the reply, or the negative errno
static long source_of(int fd, const void *address) {
  const struct sockaddr *destination = address;
  struct source_request request = {.version = 1};
  memcpy(&request.address, destination, destination->sa_len);
  long sent = CALL(send(fd, &request, sizeof(request), 0));
  if (sent != sizeof(request)) {
    return sent;
  }
  if (events_of(fd) != (POLLIN | POLLOUT) || available(fd) != sizeof(reply)) {
    return -1000;
  }
  memset(&reply, 0x55, sizeof(reply));
  return CALL(recv(fd, &reply, sizeof(reply), 0));
}

API int control_socket() {
  int fd = socket(AF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  CHECK(fd > 0);
  CHECK(option_of(fd, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM);
  CHECK(set_option(fd, SOL_SOCKET, SO_NOSIGPIPE, 1) == 0);
  CHECK(events_of(fd) == POLLIN);
  EXPECT(-ENOTCONN, send(fd, data, 36, 0));
  EXPECT(-ENOTCONN, recv(fd, buffer, 40, 0));
  socklen_t size = 100;
  EXPECT(-ENOTCONN, getpeername(fd, (struct sockaddr *) buffer, &size));
  EXPECT(-EOPNOTSUPP, getsockname(fd, (struct sockaddr *) buffer, &size));
  CHECK(id_of(fd, "com.apple.no.such.control") == -ENOENT);
  long id = id_of(fd, NETSRC);
  CHECK(id > 0);
  CHECK(control_connect(fd, 9999, sizeof(struct sockaddr_ctl)) == -ENOENT);
  CHECK(control_connect(fd, id, 16) == -EINVAL);
  CHECK(control_connect(fd, id, sizeof(struct sockaddr_ctl)) == 0);
  CHECK(control_connect(fd, id, sizeof(struct sockaddr_ctl)) == -EISCONN);
  struct sockaddr_ctl *peer = (struct sockaddr_ctl *) buffer;
  EXPECT(0, getpeername(fd, (struct sockaddr *) peer, &size));
  CHECK(size == sizeof(*peer) && peer->length == size && peer->family == AF_SYSTEM && peer->system == 2 && peer->id == id && peer->unit > 0);
  CHECK(set_option(fd, SOL_SOCKET, SO_RCVBUF, 0x20000) == 0);
  CHECK(events_of(fd) == POLLOUT);
  set_nonblock(fd);
  EXPECT(-EAGAIN, recv(fd, buffer, 40, 0));
  EXPECT(-EOPNOTSUPP, getsockname(fd, (struct sockaddr *) buffer, &size));
  EXPECT(-EOPNOTSUPP, shutdown(fd, SHUT_WR));
  EXPECT(0, shutdown(fd, SHUT_RD));
  EXPECT(0, recv(fd, buffer, 40, 0));
  close(fd);
  return 0;
}

API int control_sources() {
  int fd = socket(AF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  CHECK(control_connect(fd, id_of(fd, NETSRC), sizeof(struct sockaddr_ctl)) == 0);
  struct source_request request = {.version = 1};
  EXPECT(-EINVAL, send(fd, &request, 10, 0));
  EXPECT(-EINVAL, send(fd, &request, sizeof(request), 0)); // no family
  memcpy(&request.address, address4(INADDR_LOOPBACK), sizeof(struct sockaddr_in));
  request.version = 0;
  EXPECT(-EINVAL, send(fd, &request, sizeof(request), 0));

  CHECK(source_of(fd, address4(INADDR_LOOPBACK)) == sizeof(reply));
  CHECK(is_loopback(&reply.address.any, 0) && reply.flags == 0);
  int label = reply.label, precedence = reply.precedence;
  CHECK(precedence > 0 && reply.destination_label == label && reply.destination_precedence == precedence);
  CHECK(source_of(fd, address4(INADDR_ANY)) == -EINVAL);
  CHECK(source_of(fd, address6("::")) == -EINVAL);
  CHECK(source_of(fd, address6("::ffff:127.0.0.1")) == -EHOSTUNREACH);
  long result = source_of(fd, address6("::1"));
  if (result != -EHOSTUNREACH) { // unless the host has no IPv6
    CHECK(result == sizeof(reply));
    CHECK(is_loopback(&reply.address.any, 0) && reply.flags == 0);
    CHECK(reply.label == 0 && reply.precedence > precedence);
    CHECK(reply.destination_label == 0 && reply.destination_precedence == reply.precedence);
  }
  close(fd);
  return 0;
}

// Of netdb_async.h, which is not in the SDK
typedef void (*getaddrinfo_async_callback)(int32_t status, struct addrinfo *results, void *context);
typedef void (*getnameinfo_async_callback)(int32_t status, char *host, char *service, void *context);
int32_t getaddrinfo_async_start(mach_port_t *port, const char *name, const char *service, const struct addrinfo *hints, getaddrinfo_async_callback callback, void *context);
int32_t getaddrinfo_async_handle_reply(void *message);
void getaddrinfo_async_cancel(mach_port_t port);
int32_t getnameinfo_async_start(mach_port_t *port, const struct sockaddr *address, size_t size, int flags, getnameinfo_async_callback callback, void *context);
int32_t getnameinfo_async_handle_reply(void *message);

struct async_answer {
  int count, status, results;
  char name[NI_MAXHOST];
};

static void on_addresses(int32_t status, struct addrinfo *results, void *context) {
  struct async_answer *answer = context;
  answer->count++;
  answer->status = status;
  for (struct addrinfo *result = results; result; result = result->ai_next) {
    answer->results += is_loopback(result->ai_addr, 80) ? 1 : 100;
  }
  if (results) {
    freeaddrinfo(results);
  }
}

static void on_name(int32_t status, char *host, char *service, void *context) {
  struct async_answer *answer = context;
  answer->count++;
  answer->status = status;
  strcpy(answer->name, host ? host : "");
  free(host);
  free(service);
}

// Another thread resolves the name, and sends a message to a port once it has done so
API int name_async() {
  struct {
    mach_msg_header_t header;
    char space[256];
  } message;
  struct async_answer first = {0}, second = {0}, name = {0}, cancelled = {0};
  struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM};
  mach_port_t ports[4] = {0};
  CHECK(getaddrinfo_async_start(&ports[0], "localhost", "80", &hints, on_addresses, &first) == 0 && MACH_PORT_VALID(ports[0]));
  CHECK(getaddrinfo_async_start(&ports[1], NO_NAME, "80", &hints, on_addresses, &second) == 0 && MACH_PORT_VALID(ports[1]) && ports[1] != ports[0]);
  CHECK(first.count == 0 && second.count == 0);
  for (int i = 1; i >= 0; i--) { // each has a port of its own
    CHECK(mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), ports[i], 5000, MACH_PORT_NULL) == 0 && message.header.msgh_local_port == ports[i]);
    CHECK(getaddrinfo_async_handle_reply(&message) == 0);
  }
  CHECK(first.count == 1 && first.status == 0 && first.results == 1);
  CHECK(second.count == 1 && second.status == EAI_NONAME && second.results == 0);
  mach_port_type_t type;
  CHECK(mach_port_type(mach_task_self(), ports[0], &type) == KERN_INVALID_NAME); // it is given up with the reply

  struct sockaddr_in *in = address4(INADDR_LOOPBACK);
  CHECK(getnameinfo_async_start(&ports[2], (struct sockaddr *) in, in->sin_len, NI_NAMEREQD, on_name, &name) == 0);
  CHECK(mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), ports[2], 5000, MACH_PORT_NULL) == 0);
  CHECK(getnameinfo_async_handle_reply(&message) == 0 && name.count == 1 && name.status == 0 && strcmp(name.name, "localhost") == 0);

  CHECK(getaddrinfo_async_start(&ports[3], "localhost", "80", &hints, on_addresses, &cancelled) == 0);
  getaddrinfo_async_cancel(ports[3]);
  for (int i = 0; i < 1000 && mach_port_type(mach_task_self(), ports[3], &type) == KERN_SUCCESS; i++) {
    usleep(1000);
  }
  CHECK(mach_port_type(mach_task_self(), ports[3], &type) == KERN_INVALID_NAME && cancelled.count == 0); // without a word
  return 0;
}
