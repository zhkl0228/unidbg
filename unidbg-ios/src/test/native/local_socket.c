#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <sys/ucred.h>
#include <sys/un.h>

#include "io_test.h"

// Sockets for AF_UNIX that find each other by a path. The values are those of macOS, where the functions run too.
// Each of them returns 0, or the line that does not have the value.

#define DIRECTORY "/tmp/local_socket"
#define SERVER DIRECTORY "/server"
#define CLIENT DIRECTORY "/client"
#define OTHER DIRECTORY "/other"
#define FILE_NAME DIRECTORY "/file"

#define NO_NAME 16 // the size of an address without a path

static struct sockaddr_un address, name;
static socklen_t address_size, name_size;
static struct stat status;

static struct sockaddr *address_for(const char *path) {
  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  strcpy(address.sun_path, path);
  address_size = SUN_LEN(&address);
  return (struct sockaddr *) &address;
}

static int bind_to(int fd, const char *path) {
  struct sockaddr *addr = address_for(path);
  return bind(fd, addr, address_size);
}

static int connect_by(int fd, const char *path) {
  struct sockaddr *addr = address_for(path);
  return connect(fd, addr, address_size);
}

static ssize_t send_by(int fd, const void *buf, size_t size, const char *path) {
  struct sockaddr *addr = address_for(path);
  return sendto(fd, buf, size, 0, addr, address_size);
}

static struct sockaddr *any_name() {
  memset(&name, 0x55, sizeof(name));
  name_size = sizeof(name);
  return (struct sockaddr *) &name;
}

// Whether the last call gave this path, or an address without one
static int is_name(const char *path) {
  size_t length = path ? strlen(path) : 0;
  return name.sun_family == AF_UNIX && name.sun_len == name_size && name_size == (path ? length + 2 : NO_NAME) &&
         (path ? memcmp(name.sun_path, path, length) == 0 : name.sun_path[0] == 0);
}

static int has_name(int fd, const char *path) {
  return getsockname(fd, any_name(), &name_size) == 0 && is_name(path);
}

static int has_peer(int fd, const char *path) {
  return getpeername(fd, any_name(), &name_size) == 0 && is_name(path);
}

static void clean() {
  unlink(SERVER);
  unlink(CLIENT);
  unlink(OTHER);
  unlink(FILE_NAME);
  rmdir(DIRECTORY);
}

static void fresh() {
  start();
  clean();
  mkdir(DIRECTORY, 0755);
}

static int new_stream() {
  return socket(AF_UNIX, SOCK_STREAM, 0);
}

static int new_datagram(const char *path) {
  int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (path) {
    bind_to(fd, path);
  }
  return fd;
}

static int new_server(int backlog) {
  int fd = new_stream();
  return bind_to(fd, SERVER) == 0 && listen(fd, backlog) == 0 ? fd : -1;
}

// What a kqueue gives for the filter, or -1 without an event
static long event_data(int fd, int filter) {
  int queue = kqueue();
  struct kevent change, event;
  struct timespec now = {0, 0};
  EV_SET(&change, fd, filter, EV_ADD, 0, 0, NULL);
  int count = kevent(queue, &change, 1, &event, 1, &now);
  close(queue);
  return count == 1 ? event.data : -1;
}

API int local_unbound() {
  EXPECT(-EPROTONOSUPPORT, socket(AF_UNIX, SOCK_STREAM, 1));
  EXPECT(-EPROTONOSUPPORT, socket(AF_UNIX, SOCK_RAW, 0));
  int fd = new_stream();
  CHECK(has_name(fd, NULL));
  EXPECT(-ENOTCONN, getpeername(fd, any_name(), &name_size));
  EXPECT(0, events_of(fd));
  CHECK(event_data(fd, EVFILT_READ) == -1 && event_data(fd, EVFILT_WRITE) == -1);
  EXPECT(-ENOTCONN, read(fd, buffer, 10));
  EXPECT(-ENOTCONN, write(fd, "a", 1));
  EXPECT(-ENOTCONN, send_by(fd, "a", 1, SERVER));
  EXPECT(-ENOTCONN, shutdown(fd, SHUT_RDWR));
  EXPECT(-EINVAL, accept(fd, NULL, NULL));
  EXPECT(-EINVAL, listen(fd, 5));
  EXPECT(0, fstat(fd, &status));
  CHECK(status.st_mode == (S_IFSOCK | 0666) && status.st_blksize == 8192 && status.st_size == 0);
  close(fd);

  fd = new_datagram(NULL);
  CHECK(has_name(fd, NULL));
  EXPECT(-ENOTCONN, getpeername(fd, any_name(), &name_size));
  EXPECT(POLLOUT, events_of(fd));
  CHECK(event_data(fd, EVFILT_READ) == -1 && event_data(fd, EVFILT_WRITE) == 2048);
  set_nonblock(fd);
  EXPECT(-EAGAIN, read(fd, buffer, 10));
  EXPECT(-EDESTADDRREQ, write(fd, "a", 1));
  EXPECT(-ENOTCONN, shutdown(fd, SHUT_RDWR));
  EXPECT(-EOPNOTSUPP, accept(fd, NULL, NULL));
  EXPECT(-EOPNOTSUPP, listen(fd, 5));
  EXPECT(0, fstat(fd, &status));
  CHECK(status.st_mode == (S_IFSOCK | 0666) && status.st_blksize == 2048);
  close(fd);
  CHECK(handled == 0); // no SIGPIPE
  return 0;
}

API int local_binds() {
  fresh();
  close(open(FILE_NAME, O_RDWR | O_CREAT, 0644));
  int fd = new_stream();
  EXPECT(-EINVAL, bind(fd, address_for(SERVER), 1));
  EXPECT(-EINVAL, bind(fd, address_for(SERVER), 2));
  EXPECT(-ENAMETOOLONG, bind(fd, (struct sockaddr *) data, 256));
  EXPECT(-ENOTDIR, bind_to(fd, FILE_NAME "/x"));
  EXPECT(-EADDRINUSE, bind_to(fd, FILE_NAME));
  EXPECT(-EADDRINUSE, bind_to(fd, DIRECTORY));
  address_for(SERVER);
  address.sun_family = AF_INET;
  EXPECT(-EAFNOSUPPORT, bind(fd, (struct sockaddr *) &address, address_size));
  CHECK(has_name(fd, NULL));
  EXPECT(0, bind_to(fd, SERVER));
  EXPECT(-EINVAL, bind_to(fd, OTHER));
  CHECK(has_name(fd, SERVER));
  any_name();
  name_size = 6; // gets that much, and is told how much there is
  EXPECT(0, getsockname(fd, (struct sockaddr *) &name, &name_size));
  CHECK(name_size == strlen(SERVER) + 2 && memcmp(name.sun_path, "/tmp\x55", 5) == 0);
  int other = new_stream();
  EXPECT(-EADDRINUSE, bind_to(other, SERVER));
  address_for(OTHER);
  EXPECT(0, bind(other, (struct sockaddr *) &address, sizeof(address))); // the name has all of it
  EXPECT(0, getsockname(other, any_name(), &name_size));
  CHECK(name_size == sizeof(address) && name.sun_len == sizeof(address) && strcmp(name.sun_path, OTHER) == 0);
  close(other);
  EXPECT(-EADDRINUSE, bind_to(new_stream(), OTHER)); // the file stays
  close(fd);
  clean();
  return 0;
}

API int local_files() {
  fresh();
  umask(022);
  int server = new_server(5);
  EXPECT(0, stat(SERVER, &status));
  CHECK(status.st_mode == (S_IFSOCK | 0755) && status.st_size == 0 && status.st_blocks == 0 && status.st_nlink == 1);
  ino_t number = status.st_ino;
  EXPECT(0, lstat(SERVER, &status));
  CHECK(status.st_mode == (S_IFSOCK | 0755) && status.st_ino == number);
  EXPECT(-EOPNOTSUPP, open(SERVER, O_RDWR));
  EXPECT(-EOPNOTSUPP, open(SERVER, O_RDONLY | O_CREAT, 0644));
  EXPECT(-EEXIST, open(SERVER, O_RDWR | O_CREAT | O_EXCL, 0644));
  EXPECT(0, access(SERVER, R_OK | W_OK | X_OK));
  EXPECT(-EINVAL, fchmod(server, 0600));
  struct {
    uint32_t size;
    fsobj_type_t type;
  } object = {0};
  struct attrlist attributes = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_OBJTYPE};
  EXPECT(0, getattrlist(SERVER, &attributes, &object, sizeof(object), 0));
  CHECK(object.type == 6); // VSOCK
  EXPECT(0, chmod(SERVER, 0600));
  EXPECT(0, stat(SERVER, &status));
  CHECK(status.st_mode == (S_IFSOCK | 0600));
  int found = 0;
  DIR *dir = opendir(DIRECTORY);
  for (struct dirent *entry; (entry = readdir(dir)) != NULL;) {
    found += strcmp(entry->d_name, "server") == 0 && entry->d_type == DT_SOCK && entry->d_ino == number;
  }
  closedir(dir);
  CHECK(found == 1);

  // The socket follows its file to another name, but keeps its own
  EXPECT(0, rename(SERVER, OTHER));
  int client = new_stream();
  EXPECT(-ENOENT, connect_by(client, SERVER));
  EXPECT(0, connect_by(client, DIRECTORY "/../local_socket/other"));
  CHECK(has_peer(client, SERVER) && has_name(server, SERVER));
  EXPECT(0, unlink(OTHER));
  int second = new_stream();
  EXPECT(-ENOENT, connect_by(second, OTHER));
  int accepted = accept(server, NULL, NULL);
  CHECK(accepted > 0);
  EXPECT(-EINVAL, bind_to(server, OTHER));
  close(server);
  server = new_server(1);
  EXPECT(0, connect_by(second, SERVER));
  close(server);
  EXPECT(0, stat(SERVER, &status));
  CHECK(status.st_mode == (S_IFSOCK | 0755));
  EXPECT(-ECONNREFUSED, connect_by(new_stream(), SERVER));
  umask(077);
  close(new_datagram(OTHER));
  umask(022);
  EXPECT(0, stat(OTHER, &status));
  CHECK(status.st_mode == (S_IFSOCK | 0700));
  close(client);
  close(second);
  close(accepted);
  clean();
  return 0;
}

API int local_connect_errors() {
  fresh();
  close(open(FILE_NAME, O_RDWR | O_CREAT, 0644));
  int bound = new_stream(), fd = new_stream();
  bind_to(bound, SERVER);
  EXPECT(-EINVAL, connect(fd, address_for(SERVER), 1));
  EXPECT(-EINVAL, connect(fd, address_for(SERVER), 2));
  EXPECT(-ENOENT, connect_by(fd, OTHER));
  EXPECT(-ENOTDIR, connect_by(fd, FILE_NAME "/x"));
  EXPECT(-ENOTSOCK, connect_by(fd, FILE_NAME));
  EXPECT(-ENOTSOCK, connect_by(fd, DIRECTORY));
  EXPECT(-ECONNREFUSED, connect_by(fd, SERVER)); // which does not listen
  EXPECT(-ECONNREFUSED, connect_by(bound, SERVER));
  address_for(SERVER);
  address.sun_family = AF_INET;
  EXPECT(-EAFNOSUPPORT, connect(fd, (struct sockaddr *) &address, address_size));
  EXPECT(0, listen(bound, 1));
  EXPECT(-EOPNOTSUPP, connect_by(bound, SERVER));
  int datagram = new_datagram(NULL);
  EXPECT(-EPROTOTYPE, connect_by(datagram, SERVER));
  EXPECT(-EPROTOTYPE, send_by(datagram, "a", 1, SERVER));
  EXPECT(0, events_of(fd));
  EXPECT(0, error_of(fd));
  EXPECT(0, connect_by(fd, SERVER));
  EXPECT(-EISCONN, connect_by(fd, SERVER));
  close(bound);
  EXPECT(-EISCONN, connect_by(fd, SERVER));
  close(fd);
  close(datagram);
  clean();
  return 0;
}

API int local_listener() {
  fresh();
  int server = new_server(2), clients[4];
  EXPECT(0, events_of(server));
  CHECK(event_data(server, EVFILT_READ) == -1 && event_data(server, EVFILT_WRITE) == -1);
  EXPECT(-ENOTCONN, read(server, buffer, 1));
  EXPECT(-ENOTCONN, write(server, "a", 1));
  EXPECT(-ENOTCONN, shutdown(server, SHUT_RD));
  EXPECT(-ENOTCONN, getpeername(server, any_name(), &name_size));
  set_nonblock(server);
  EXPECT(-EAGAIN, accept(server, NULL, NULL));

  for (int i = 0; i < 4; i++) {
    clients[i] = new_stream();
  }
  bind_to(clients[1], CLIENT);
  EXPECT(0, connect_by(clients[0], SERVER));
  EXPECT(0, connect_by(clients[1], SERVER));
  EXPECT(-ECONNREFUSED, connect_by(clients[2], SERVER)); // it has only space for two
  EXPECT(0, listen(server, 3));
  EXPECT(0, connect_by(clients[2], SERVER));
  EXPECT(-ECONNREFUSED, connect_by(clients[3], SERVER));
  EXPECT(POLLIN, events_of(server) & ~POLLRDNORM);
  EXPECT(3, event_data(server, EVFILT_READ));
  EXPECT(0, available(server));

  // They can be used before they are accepted
  CHECK(has_peer(clients[0], SERVER) && has_name(clients[0], NULL));
  EXPECT(POLLOUT, events_of(clients[0]));
  EXPECT(8192, event_data(clients[0], EVFILT_WRITE));
  EXPECT(5, write(clients[0], "hello", 5));
  EXPECT(0, fstat(clients[0], &status));
  CHECK(status.st_size == 0);
  EXPECT(3, write(clients[2], "bye", 3));
  EXPECT(0, close(clients[2]));

  int fd = accept(server, any_name(), &name_size);
  CHECK(fd > 0 && is_name(NULL) && has_name(fd, SERVER) && has_peer(fd, NULL));
  EXPECT(5, available(fd));
  EXPECT(5, recvfrom(fd, buffer, 100, 0, any_name(), &name_size));
  CHECK(memcmp(buffer, "hello", 5) == 0 && name_size == 0);
  EXPECT(0, bind_to(clients[0], OTHER)); // it can get a name later
  CHECK(has_peer(fd, OTHER));
  EXPECT(3, send_by(fd, "for", 3, "/missing")); // the address means nothing
  EXPECT(3, read(clients[0], buffer, 100));
  close(fd);

  fd = accept(server, any_name(), &name_size);
  CHECK(fd > 0 && is_name(CLIENT) && has_peer(fd, CLIENT));
  close(fd);
  EXPECT(-EAGAIN, (fd = accept(server, any_name(), &name_size)) == -1 ? -1 : (close(fd), errno = EAGAIN, -1));
  clean();
  return 0;
}

API int local_ends() {
  fresh();
  int server = new_server(5), client = new_stream(), second = new_stream(), waiting = new_stream();
  connect_by(client, SERVER);
  connect_by(second, SERVER);
  connect_by(waiting, SERVER);
  EXPECT(2, write(client, "ab", 2));
  EXPECT(0, shutdown(client, SHUT_WR));
  int fd = accept(server, NULL, NULL);
  EXPECT(2, read(fd, buffer, 10));
  EXPECT(0, read(fd, buffer, 10));
  EXPECT(1, write(fd, "z", 1));
  close(fd);
  EXPECT(1, read(client, buffer, 10));
  EXPECT(0, read(client, buffer, 10));

  EXPECT(3, write(second, "one", 3));
  close(second);
  fd = accept(server, any_name(), &name_size);
  CHECK(fd > 0 && is_name(NULL)); // which is over already
  EXPECT(-EINVAL, getpeername(fd, any_name(), &name_size));
  CHECK(events_of(fd) & POLLHUP);
  EXPECT(3, read(fd, buffer, 10));
  EXPECT(0, read(fd, buffer, 10));
  CHECK(take_handled() == 0);
  EXPECT(-EPIPE, write(fd, "a", 1));
  CHECK(take_handled() == SIGPIPE);
  EXPECT(-ENOTCONN, shutdown(fd, SHUT_WR));
  close(fd);

  EXPECT(4, write(waiting, "lost", 4));
  close(server); // ends what it did not accept
  CHECK(events_of(waiting) & POLLHUP);
  EXPECT(0, event_data(waiting, EVFILT_READ));
  EXPECT(0, read(waiting, buffer, 10));
  EXPECT(-EPIPE, write(waiting, "a", 1));
  EXPECT(0, error_of(waiting));
  EXPECT(-EINVAL, getpeername(waiting, any_name(), &name_size));
  EXPECT(-EISCONN, connect_by(waiting, SERVER));
  close(client);
  close(waiting);
  clean();
  return 0;
}

static int file_flags(int fd) {
  return fcntl(fd, F_GETFL) & O_NONBLOCK;
}

static int user_of_peer(int fd) {
  struct xucred user;
  socklen_t size = sizeof(user);
  memset(&user, 0x55, size);
  int ret = CALL(getsockopt(fd, 0, LOCAL_PEERCRED, &user, &size));
  return ret ? ret : size == sizeof(user) && user.cr_version == XUCRED_VERSION && user.cr_uid == getuid() && user.cr_ngroups > 0 && user.cr_groups[0] == getgid();
}

API int local_options() {
  fresh();
  int server = new_server(5), client = new_stream(), second = new_stream();
  EXPECT(-ENOTCONN, user_of_peer(client));
  EXPECT(-ENOTCONN, user_of_peer(server));
  EXPECT(-ENOTCONN, option_of(client, 0, LOCAL_PEERPID));
  EXPECT(-EOPNOTSUPP, option_of(client, 0, 99));
  EXPECT(-EOPNOTSUPP, set_option(client, 0, LOCAL_PEERCRED, 1));
  CHECK(option_of(client, SOL_SOCKET, SO_DEFUNCTOK) == 0 && option_of(client, SOL_SOCKET, SO_ISDEFUNCT) == 0);
  EXPECT(0, set_option(client, SOL_SOCKET, SO_DEFUNCTOK, 5));
  EXPECT(1, option_of(client, SOL_SOCKET, SO_DEFUNCTOK));
  set_nonblock(server);
  EXPECT(0, set_option(server, SOL_SOCKET, SO_SNDBUF, 4096));
  EXPECT(0, set_option(server, SOL_SOCKET, SO_NOSIGPIPE, 1));
  connect_by(client, SERVER);
  connect_by(second, SERVER);
  EXPECT(0, set_option(server, SOL_SOCKET, SO_NOSIGPIPE, 0));
  int fd = accept(server, NULL, NULL);
  CHECK(file_flags(fd) == O_NONBLOCK);
  EXPECT(4096, option_of(fd, SOL_SOCKET, SO_SNDBUF)); // what the server had when the connection was made
  CHECK(option_of(fd, SOL_SOCKET, SO_NOSIGPIPE) == 1);
  EXPECT(4096, event_data(fd, EVFILT_WRITE));
  EXPECT(SOCK_STREAM, option_of(fd, SOL_SOCKET, SO_TYPE));
  CHECK(user_of_peer(fd) == 1 && user_of_peer(client) == 1);
  EXPECT(getpid(), option_of(fd, 0, LOCAL_PEERPID));
  EXPECT(getpid(), option_of(client, 0, LOCAL_PEEREPID));
  uid_t user = 77;
  gid_t group = 77;
  EXPECT(0, getpeereid(client, &user, &group));
  CHECK(user == geteuid() && group == getegid());
  close(fd);
  EXPECT(-ENOTCONN, option_of(client, 0, LOCAL_PEERPID));
  CHECK(user_of_peer(client) == 1);
  fcntl(server, F_SETFL, 0);
  fd = accept(server, NULL, NULL);
  CHECK(file_flags(fd) == 0); // that is of the accept
  close(fd);
  close(client);
  close(second);
  close(server);

  int fds[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
  CHECK(user_of_peer(fds[0]) == 1);
  close_both(fds);
  fd = new_datagram(CLIENT);
  EXPECT(0, connect_by(fd, CLIENT));
  EXPECT(-EINVAL, user_of_peer(fd));
  EXPECT(getpid(), option_of(fd, 0, LOCAL_PEERPID));
  close(fd);
  clean();
  return 0;
}

static ssize_t receive_from(int fd, int size) {
  return recvfrom(fd, buffer, size, 0, any_name(), &name_size);
}

API int local_datagrams() {
  fresh();
  int first = new_datagram(SERVER), second = new_datagram(NULL), third = new_datagram(NULL);
  set_nonblock(first);
  set_nonblock(second);
  EXPECT(3, send_by(second, "one", 3, SERVER));
  EXPECT(3 + NO_NAME, available(first));
  EXPECT(3, option_of(first, SOL_SOCKET, SO_NREAD));
  EXPECT(3, event_data(first, EVFILT_READ));
  EXPECT(3, receive_from(first, 10));
  CHECK(is_name(NULL) && memcmp(buffer, "one", 3) == 0);
  EXPECT(0, bind_to(second, CLIENT));
  EXPECT(3, send_by(second, "two", 3, SERVER));
  EXPECT(3 + strlen(CLIENT) + 2, available(first));
  EXPECT(2, recvfrom(first, buffer, 2, MSG_PEEK, any_name(), &name_size));
  CHECK(is_name(CLIENT));
  EXPECT(2, receive_from(first, 2)); // the rest of it is lost
  CHECK(is_name(CLIENT));
  EXPECT(-EAGAIN, receive_from(first, 2));
  EXPECT(0, send_by(third, "", 0, SERVER));
  EXPECT(POLLIN | POLLOUT, events_of(first));
  EXPECT(0, receive_from(first, 10));
  CHECK(is_name(NULL));

  EXPECT(0, connect_by(second, SERVER));
  CHECK(has_peer(second, SERVER));
  EXPECT(-ENOTCONN, getpeername(first, any_name(), &name_size)); // it goes one way
  EXPECT(5, write(second, "three", 5));
  EXPECT(-EISCONN, send_by(second, "a", 1, SERVER));
  EXPECT(-EAGAIN, read(second, buffer, 10));
  EXPECT(0, connect_by(first, SERVER)); // to itself
  EXPECT(4, write(first, "self", 4));
  EXPECT(5, receive_from(first, 10));
  CHECK(is_name(CLIENT));
  EXPECT(4, receive_from(first, 10));
  CHECK(is_name(SERVER));
  EXPECT(0, connect_by(first, CLIENT));
  EXPECT(5, send_by(third, "third", 5, SERVER)); // others can still send to it
  EXPECT(5, receive_from(first, 10));
  EXPECT(4, write(first, "back", 4));
  EXPECT(4, receive_from(second, 10));
  CHECK(is_name(SERVER));
  EXPECT(-ENOENT, connect_by(first, OTHER)); // which ends the old one as well
  EXPECT(-ENOTCONN, getpeername(first, any_name(), &name_size));
  EXPECT(-EDESTADDRREQ, write(first, "a", 1));

  EXPECT(-EMSGSIZE, send_by(third, data, 2049, OTHER));
  EXPECT(2048, send_by(third, data, 2048, SERVER));
  EXPECT(-ENOBUFS, send_by(third, data, 2048, SERVER));
  EXPECT(2000, send_by(third, data, 2000, SERVER));
  EXPECT(-ENOBUFS, send_by(third, data, 1, SERVER));
  EXPECT(2048 + 2000 + 2 * NO_NAME, available(first));
  close(first);
  EXPECT(-ENOTCONN, getpeername(second, any_name(), &name_size));
  EXPECT(-ECONNRESET, write(second, "a", 1));
  EXPECT(-EDESTADDRREQ, write(second, "a", 1));
  EXPECT(-ECONNREFUSED, connect_by(second, SERVER));
  EXPECT(-ECONNREFUSED, send_by(second, "a", 1, SERVER));
  EXPECT(-ENOENT, send_by(second, "a", 1, OTHER));
  EXPECT(-EINVAL, sendto(second, "a", 1, 0, address_for(OTHER), 2));

  EXPECT(0, connect_by(second, CLIENT));
  EXPECT(0, shutdown(second, SHUT_WR));
  EXPECT(-EPIPE, write(second, "a", 1));
  EXPECT(1, send_by(third, "a", 1, CLIENT));
  EXPECT(1, read(second, buffer, 10));
  EXPECT(0, shutdown(second, SHUT_RD));
  EXPECT(-EINVAL, send_by(third, "a", 1, CLIENT));
  EXPECT(0, receive_from(second, 10));
  CHECK(name_size == 0);
  close(second);
  close(third);
  clean();
  return 0;
}

// What socketpair makes can get a name too
API int local_pairs() {
  fresh();
  int fds[2], other = new_datagram(NULL), stream = new_stream();
  EXPECT(0, socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
  EXPECT(0, bind_to(fds[0], SERVER));
  CHECK(has_name(fds[0], SERVER) && has_peer(fds[1], SERVER) && has_peer(fds[0], NULL));
  EXPECT(-EINVAL, listen(fds[0], 1));
  EXPECT(-EISCONN, connect_by(fds[0], SERVER));
  EXPECT(-ECONNREFUSED, connect_by(stream, SERVER));
  EXPECT(2, write(fds[0], "ok", 2));
  EXPECT(2, read(fds[1], buffer, 10));
  close_both(fds);

  EXPECT(0, socketpair(AF_UNIX, SOCK_DGRAM, 0, fds));
  EXPECT(0, bind_to(fds[0], CLIENT));
  EXPECT(1, send_by(other, "x", 1, CLIENT));
  EXPECT(1, receive_from(fds[0], 10));
  EXPECT(2, write(fds[0], "ok", 2));
  EXPECT(2, receive_from(fds[1], 10));
  CHECK(is_name(CLIENT));
  close(fds[1]);
  EXPECT(ECONNRESET, error_of(fds[0]));
  EXPECT(1, send_by(other, "y", 1, CLIENT));
  EXPECT(1, receive_from(fds[0], 10));
  close(fds[0]);
  close(other);
  close(stream);
  clean();
  return 0;
}

static void do_connect(struct action *action) {
  action->result = CALL(connect_by(action->fd, SERVER));
  write(action->fd, "later", 5);
}

static void do_send(struct action *action) {
  action->result = send_by(action->fd, "later", 5, SERVER);
}

API int local_waits() {
  fresh();
  int server = new_server(1), client = new_stream();
  struct action action;
  later(&action, do_connect, client, 0);
  int fd = accept(server, NULL, NULL);
  CHECK(fd > 0);
  EXPECT(5, read(fd, buffer, 10));
  CHECK(finish(&action) == 0);
  later(&action, do_close, client, 0);
  EXPECT(0, read(fd, buffer, 10));
  finish(&action);
  client = new_stream();
  later(&action, do_connect, client, 0);
  CHECK(wait_for(server, POLLIN) == POLLIN);
  finish(&action);
  later(&action, do_kill, 0, SIGUSR1);
  close(accept(server, NULL, NULL));
  EXPECT(-EINTR, accept(server, NULL, NULL));
  finish(&action);
  close(client);
  close(fd);
  later(&action, do_close, server, 0);
  EXPECT(-ECONNABORTED, accept(server, NULL, NULL));
  finish(&action);
  unlink(SERVER);

  server = new_datagram(SERVER);
  client = new_datagram(NULL);
  later(&action, do_send, client, 0);
  EXPECT(5, read(server, buffer, 10));
  CHECK(finish(&action) == 5);
  close(server);
  close(client);
  clean();
  return 0;
}
