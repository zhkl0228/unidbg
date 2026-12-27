// Local sockets with a name, and what they carry besides data: descriptors and credentials. Every function gives a number whose
// digits tell what happened; LocalSocketsTest expects what Linux gives, for which this file is compiled with -DMAIN and run as
// a user that is not root.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#ifndef POLLRDHUP
#define POLLRDHUP 0x2000
#endif
#ifndef SCM_CREDENTIALS
#define SCM_CREDENTIALS 2
#endif
#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif

#ifndef DIR_PATH
#define DIR_PATH "/data/local/tmp/"
#endif
#define SOCKET_PATH DIR_PATH "socket"
#define NAME_OFFSET offsetof(struct sockaddr_un, sun_path)

struct credentials {
  int pid, uid, gid;
};

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

// @ stands for the zero in front of an abstract name.
static socklen_t make_name(struct sockaddr_un *name, const char *text) {
  memset(name, 0, sizeof(*name));
  name->sun_family = AF_UNIX;
  strcpy(name->sun_path, text);
  if (text[0] == '@') {
    name->sun_path[0] = 0;
    return NAME_OFFSET + strlen(text);
  }
  return sizeof(*name);
}

static int bind_to(int fd, const char *text) {
  struct sockaddr_un name;
  socklen_t size = make_name(&name, text);
  return bind(fd, (struct sockaddr *) &name, size);
}

static int connect_to(int fd, const char *text) {
  struct sockaddr_un name;
  socklen_t size = make_name(&name, text);
  return connect(fd, (struct sockaddr *) &name, size);
}

static int listen_at(int type, const char *text, int backlog) {
  int fd = socket(AF_UNIX, type, 0);
  bind_to(fd, text);
  listen(fd, backlog);
  return fd;
}

static int connected(int type, const char *text) {
  int fd = socket(AF_UNIX, type, 0);
  if (connect_to(fd, text) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int is_name(const struct sockaddr_un *name, socklen_t size, const char *text) {
  if (text[0] == '@') {
    return name->sun_family == AF_UNIX && size == NAME_OFFSET + strlen(text) && name->sun_path[0] == 0 && memcmp(name->sun_path + 1, text + 1, strlen(text) - 1) == 0;
  }
  return name->sun_family == AF_UNIX && size == NAME_OFFSET + (text[0] == 0 ? 0 : strlen(text) + 1) && (text[0] == 0 || strcmp(name->sun_path, text) == 0);
}

static int own_name_is(int fd, const char *text) {
  struct sockaddr_un name;
  socklen_t size = sizeof(name);
  return getsockname(fd, (struct sockaddr *) &name, &size) == 0 && is_name(&name, size, text);
}

static int peer_name_is(int fd, const char *text) {
  struct sockaddr_un name;
  socklen_t size = sizeof(name);
  return getpeername(fd, (struct sockaddr *) &name, &size) == 0 && is_name(&name, size, text);
}

static int events_of(int fd) {
  struct pollfd poll_fd = {fd, POLLIN | POLLOUT | POLLRDHUP, 0};
  poll(&poll_fd, 1, 0);
  return poll_fd.revents;
}

static int gives(int fd, const char *text) {
  char data[100];
  long size = read(fd, data, sizeof(data));
  return size == (long) strlen(text) && memcmp(data, text, size) == 0;
}

static int says(int fd, const char *text) {
  return write(fd, text, strlen(text)) == (long) strlen(text);
}

static int type_of_entry(const char *path) {
  DIR *dir = opendir(DIR_PATH);
  int type = -1;
  for (struct dirent *entry; (entry = readdir(dir)); ) {
    if (strcmp(entry->d_name, strrchr(path, '/') + 1) == 0) {
      type = entry->d_type;
    }
  }
  closedir(dir);
  return type;
}

int by_path() {
  unlink(SOCKET_PATH);
  mode_t mask = umask(027);
  int server = socket(AF_UNIX, SOCK_STREAM, 0);
  struct stat status;
  int result = bind_to(server, SOCKET_PATH) == 0 && stat(SOCKET_PATH, &status) == 0 && status.st_mode == (S_IFSOCK | 0750);
  umask(mask);
  int client = socket(AF_UNIX, SOCK_STREAM, 0), other = socket(AF_UNIX, SOCK_STREAM, 0);
  result = result * 10 + (failed(connect_to(client, SOCKET_PATH), ECONNREFUSED) && listen(server, 5) == 0 && connect_to(client, SOCKET_PATH) == 0 && says(client, "early"));
  struct sockaddr_un name;
  socklen_t size = sizeof(name);
  int accepted = accept(server, (struct sockaddr *) &name, &size);
  result = result * 10 + (accepted >= 0 && is_name(&name, size, "") && gives(accepted, "early") && says(accepted, "answer") && gives(client, "answer"));
  result = result * 10 + (own_name_is(server, SOCKET_PATH) && own_name_is(accepted, SOCKET_PATH) && own_name_is(client, "") && peer_name_is(client, SOCKET_PATH) && peer_name_is(accepted, "") && failed(peer_name_is(server, "") - 1, ENOTCONN));
  result = result * 10 + (failed(bind_to(other, SOCKET_PATH), EADDRINUSE) && failed(open(SOCKET_PATH, O_RDONLY), ENXIO) && type_of_entry(SOCKET_PATH) == DT_SOCK);
  close(server);
  result = result * 10 + (failed(connect_to(other, SOCKET_PATH), ECONNREFUSED) && unlink(SOCKET_PATH) == 0 && failed(connect_to(other, SOCKET_PATH), ENOENT) && says(client, "still") && gives(accepted, "still"));
  close(open(DIR_PATH "no_socket", O_WRONLY | O_CREAT, 0644));
  result = result * 10 + (failed(connect_to(other, DIR_PATH "no_socket"), ECONNREFUSED) && close(accepted) == 0 && read(client, &name, 1) == 0);
  close(client), close(other);
  return result;
}

int abstract_names() {
  int server = listen_at(SOCK_STREAM, "@unidbg test", 5), other = socket(AF_UNIX, SOCK_STREAM, 0), datagrams = socket(AF_UNIX, SOCK_DGRAM, 0);
  int client = connected(SOCK_STREAM, "@unidbg test");
  int result = client >= 0 && peer_name_is(client, "@unidbg test") && own_name_is(server, "@unidbg test");
  result = result * 10 + (failed(connect_to(other, "@unidbg tes"), ECONNREFUSED) && failed(connect_to(other, "@unidbg test2"), ECONNREFUSED) && failed(bind_to(other, "@unidbg test"), EADDRINUSE));
  result = result * 10 + (failed(connect_to(datagrams, "@unidbg test"), ECONNREFUSED) && bind_to(datagrams, "@unidbg test") == 0); // each type has names of its own
  close(server);
  result = result * 10 + (failed(connect_to(other, "@unidbg test"), ECONNREFUSED) && close(client) == 0 && bind_to(other, "@unidbg test") == 0);
  struct sockaddr_un name = {.sun_family = AF_UNIX};
  socklen_t size = sizeof(name);
  int automatic = socket(AF_UNIX, SOCK_STREAM, 0);
  result = result * 10 + (bind(automatic, (struct sockaddr *) &name, NAME_OFFSET) == 0 && getsockname(automatic, (struct sockaddr *) &name, &size) == 0 && size == NAME_OFFSET + 6 && name.sun_path[0] == 0 && strspn(name.sun_path + 1, "0123456789abcdef") >= 5);
  close(automatic), close(other), close(datagrams);
  return result;
}

int errors() {
  int stream = socket(AF_UNIX, SOCK_STREAM, 0), datagrams = socket(AF_UNIX, SOCK_DGRAM, 0), server = listen_at(SOCK_STREAM, "@unidbg errors", 5);
  struct sockaddr_un name = {.sun_family = AF_INET, .sun_path = "x"};
  signal(SIGPIPE, SIG_IGN);
  int result = failed(listen(stream, 5), EINVAL) && failed(listen(datagrams, 5), EOPNOTSUPP) && failed(accept(stream, NULL, NULL), EINVAL) && failed(accept(datagrams, NULL, NULL), EOPNOTSUPP);
  result = result * 10 + (failed(write(stream, "a", 1), ENOTCONN) && failed(read(stream, &name, 1), EINVAL) && failed(write(datagrams, "a", 1), ENOTCONN) && events_of(datagrams) == POLLOUT);
  result = result * 10 + (failed(bind(datagrams, (struct sockaddr *) &name, sizeof(name)), EINVAL) && failed(connect(datagrams, (struct sockaddr *) &name, sizeof(name)), EINVAL));
  name.sun_family = AF_UNIX;
  result = result * 10 + (failed(bind(datagrams, (struct sockaddr *) &name, sizeof(name) + 1), EINVAL) && failed(connect(datagrams, (struct sockaddr *) &name, NAME_OFFSET), EINVAL) && bind_to(datagrams, "@unidbg first") == 0 && failed(bind_to(datagrams, "@unidbg second"), EINVAL));
  int client = connected(SOCK_STREAM, "@unidbg errors");
  socklen_t size = make_name(&name, "@unidbg errors");
  result = result * 10 + (failed(connect_to(client, "@unidbg errors"), EISCONN) && failed(sendto(client, "a", 1, 0, (struct sockaddr *) &name, size), EISCONN) && failed(connect_to(server, "@unidbg errors"), EINVAL));
  int unconnected = socket(AF_UNIX, SOCK_STREAM, 0);
  result = result * 10 + (failed(sendto(unconnected, "a", 1, 0, (struct sockaddr *) &name, size), EOPNOTSUPP) && events_of(unconnected) == (POLLOUT | POLLHUP) && failed(listen(client, 5), EINVAL));
  unlink(SOCKET_PATH);
  int stream_file = listen_at(SOCK_STREAM, SOCKET_PATH, 5);
  result = result * 10 + (failed(connect_to(datagrams, SOCKET_PATH), EPROTOTYPE) && events_of(server) == POLLIN && events_of(stream_file) == 0);
  unlink(SOCKET_PATH);
  close(stream), close(datagrams), close(server), close(client), close(unconnected), close(stream_file);
  return result;
}

int backlog() {
  int server = listen_at(SOCK_STREAM | SOCK_NONBLOCK, "@unidbg backlog", 1);
  int result = failed(accept(server, NULL, NULL), EAGAIN) && events_of(server) == 0;
  int first = connected(SOCK_STREAM | SOCK_NONBLOCK, "@unidbg backlog"), second = connected(SOCK_STREAM | SOCK_NONBLOCK, "@unidbg backlog"), third = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
  result = result * 10 + (first >= 0 && second >= 0 && failed(connect_to(third, "@unidbg backlog"), EAGAIN) && events_of(server) == POLLIN); // one more than asked for
  says(first, "1"), says(second, "2");
  int accepted = accept(server, NULL, NULL);
  result = result * 10 + (gives(accepted, "1") && (fcntl(accepted, F_GETFL) & O_NONBLOCK) == 0 && connect_to(third, "@unidbg backlog") == 0);
  close(server); // ends those that nobody accepted
  char byte;
  result = result * 10 + (failed(read(second, &byte, 1), ECONNRESET) && read(second, &byte, 1) == 0 && failed(read(third, &byte, 1), ECONNRESET) && events_of(third) == (POLLIN | POLLOUT | POLLRDHUP | POLLHUP) && says(first, "3") && gives(accepted, "3"));
  close(accepted), close(first), close(second), close(third);
  return result;
}

static int receive_from(int fd, const char *text, const char *sender) {
  struct sockaddr_un name = {0};
  socklen_t size = sizeof(name);
  char data[100];
  long length = recvfrom(fd, data, sizeof(data), 0, (struct sockaddr *) &name, &size);
  return length == (long) strlen(text) && memcmp(data, text, length) == 0 && (sender == NULL ? size == 0 : is_name(&name, size, sender));
}

static int send_to(int fd, const char *text, const char *receiver) {
  struct sockaddr_un name;
  socklen_t size = make_name(&name, receiver);
  return sendto(fd, text, strlen(text), 0, (struct sockaddr *) &name, size);
}

int datagrams() {
  int server = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0), named = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0), unnamed = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
  bind_to(server, "@unidbg server"), bind_to(named, "@unidbg named");
  int result = send_to(named, "one", "@unidbg server") == 3 && send_to(unnamed, "two", "@unidbg server") == 3 && receive_from(server, "one", "@unidbg named") && receive_from(server, "two", NULL) && failed(recv(server, &result, 4, 0), EAGAIN);
  result = result * 10 + (connect_to(unnamed, "@unidbg server") == 0 && peer_name_is(unnamed, "@unidbg server") && says(unnamed, "three") && receive_from(server, "three", NULL) && send_to(unnamed, "four", "@unidbg named") == 4 && receive_from(named, "four", NULL));
  result = result * 10 + (connect_to(server, "@unidbg named") == 0 && failed(write(unnamed, "x", 1), EPERM) && failed(send_to(unnamed, "x", "@unidbg server"), EPERM) && failed(connect_to(unnamed, "@unidbg server"), EPERM) && send_to(named, "five", "@unidbg server") == 4);
  struct sockaddr_un none = {.sun_family = AF_UNSPEC};
  result = result * 10 + (connect(server, (struct sockaddr *) &none, sizeof(none)) == 0 && failed(getpeername(server, (struct sockaddr *) &none, &(socklen_t) {sizeof(none)}), ENOTCONN) && failed(write(server, "x", 1), ENOTCONN) && failed(recv(server, &result, 4, 0), EAGAIN)); // it forgets what it got
  int count = 0;
  while (count < 10000 && send_to(named, "x", "@unidbg server") == 1) {
    count++;
  }
  result = result * 10 + (count >= 10 && count < 10000 && errno == EAGAIN && receive_from(server, "x", "@unidbg named") && send_to(named, "x", "@unidbg server") == 1);
  close(server);
  result = result * 10 + (failed(send_to(named, "x", "@unidbg server"), ECONNREFUSED));
  close(named), close(unnamed);
  return result;
}

// What was connected to somebody else when it was closed is gone, as any other
int closed_receiver() {
  int receiver = socket(AF_UNIX, SOCK_DGRAM, 0), other = socket(AF_UNIX, SOCK_DGRAM, 0), sender = socket(AF_UNIX, SOCK_DGRAM, 0);
  bind_to(receiver, "@unidbg receiver"), bind_to(other, "@unidbg other");
  int result = connect_to(sender, "@unidbg receiver") == 0 && connect_to(receiver, "@unidbg other") == 0 && failed(write(sender, "x", 1), EPERM);
  close(receiver);
  result = result * 10 + (failed(write(sender, "x", 1), ECONNREFUSED) && failed(write(sender, "x", 1), ENOTCONN));
  close(other), close(sender);
  return result;
}

static int names_of_connection(int type, const char *name, const char *client_name) {
  int server = listen_at(type, name, 5), client = socket(AF_UNIX, type, 0), on = 1, passes = 0;
  setsockopt(server, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
  bind_to(client, client_name), connect_to(client, name);
  int accepted = accept(server, NULL, NULL);
  int result = says(client, "one") && receive_from(accepted, "one", client_name) && says(accepted, "two") && receive_from(client, "two", name);
  result = result && getsockopt(accepted, SOL_SOCKET, SO_PASSCRED, &passes, &(socklen_t) {sizeof(passes)}) == 0 && passes == 1; // it has that of the server
  close(accepted);
  result = result && receive_from(client, "", NULL);
  close(server), close(client);
  int pair[2];
  socketpair(AF_UNIX, type, 0, pair);
  result = result && says(pair[0], "one") && receive_from(pair[1], "one", NULL);
  close(pair[0]), close(pair[1]);
  return result;
}

int names_of_connections() {
  return names_of_connection(SOCK_STREAM, "@unidbg stream", "@unidbg stream client") * 10 + names_of_connection(SOCK_SEQPACKET, "@unidbg packet", "@unidbg packet client");
}

// An entry without any end of its tag
int log_entry() {
  int fd = connected(SOCK_DGRAM, "/dev/socket/logdw");
  char entry[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 't', 'a', 'g'}; // LOG_ID_MAIN, the thread, the time, ANDROID_LOG_INFO
  int result = write(fd, entry, sizeof(entry)) == sizeof(entry);
  close(fd);
  return result;
}

int packets() {
  int server = listen_at(SOCK_SEQPACKET, "@unidbg packets", 5), client = connected(SOCK_SEQPACKET, "@unidbg packets"), accepted = accept(server, NULL, NULL);
  char data[10];
  int result = says(client, "first") && says(client, "second") && read(accepted, data, 3) == 3 && memcmp(data, "fir", 3) == 0 && gives(accepted, "second");
  result = result * 10 + (recv(accepted, data, 0, MSG_DONTWAIT) == -1 && errno == EAGAIN && close(client) == 0 && read(accepted, data, 1) == 0);
  close(server), close(accepted);
  return result;
}

// What carries descriptors

struct message {
  struct msghdr header;
  struct iovec vector;
  char data[100];
  union {
    char control[1100];
    struct cmsghdr align;
  };
};

static void prepare(struct message *message, const char *text, size_t control) {
  memset(message, 0, sizeof(*message));
  message->vector.iov_base = message->data;
  message->vector.iov_len = text == NULL ? sizeof(message->data) : strlen(text);
  if (text != NULL) {
    strcpy(message->data, text);
  }
  message->header.msg_iov = &message->vector;
  message->header.msg_iovlen = 1;
  if (control != 0) {
    message->header.msg_control = message->control;
    message->header.msg_controllen = control;
  }
}

// For a socket that Java answers, with what came: LocalSocketsTest has it
int service() {
  int fd = connected(SOCK_STREAM, "/dev/socket/unidbg"), on = 1;
  struct credentials peer = {0}, got = {0};
  int result = getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &(socklen_t) {sizeof(peer)}) == 0 && peer.pid == 1 && peer.uid == 0 && peer.gid == 0;
  setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
  says(fd, "x");
  struct message message;
  prepare(&message, NULL, CMSG_SPACE(sizeof(got)));
  result = result * 10 + (recvmsg(fd, &message.header, 0) == 1 && message.data[0] == 'x' && message.align.cmsg_type == SCM_CREDENTIALS);
  memcpy(&got, CMSG_DATA(&message.align), sizeof(got));
  result = result * 10 + (memcmp(&peer, &got, sizeof(got)) == 0 && says(fd, "y") && receive_from(fd, "y", "/dev/socket/unidbg"));
  close(fd);
  return result;
}

static void set_control(struct message *message, int level, int type, const void *data, size_t size) {
  struct cmsghdr *control = &message->align;
  control->cmsg_level = level;
  control->cmsg_type = type;
  control->cmsg_len = CMSG_LEN(size);
  memcpy(CMSG_DATA(control), data, size);
}

static long send_files(int fd, const char *text, const int *files, int count) {
  struct message message;
  prepare(&message, text, CMSG_SPACE(count * sizeof(int)));
  set_control(&message, SOL_SOCKET, SCM_RIGHTS, files, count * sizeof(int));
  return sendmsg(fd, &message.header, 0);
}

// Gives the number of files, or -1 when the data is something else.
static int receive_files(int fd, const char *text, int *files, int capacity, int flags, int *got_flags) {
  struct message message;
  prepare(&message, NULL, capacity == 0 ? 0 : CMSG_SPACE(capacity * sizeof(int)));
  long size = recvmsg(fd, &message.header, flags);
  *got_flags = message.header.msg_flags;
  if (size != (long) strlen(text) || memcmp(message.data, text, size) != 0) {
    return -1;
  }
  if (message.header.msg_controllen == 0) {
    return 0;
  }
  if (message.align.cmsg_level != SOL_SOCKET || message.align.cmsg_type != SCM_RIGHTS) {
    return -1;
  }
  int count = (message.align.cmsg_len - CMSG_LEN(0)) / sizeof(int);
  memcpy(files, CMSG_DATA(&message.align), count * sizeof(int));
  return message.header.msg_controllen >= CMSG_LEN(count * sizeof(int)) ? count : -1;
}

int pass_files() {
  int pair[2], pipes[2], files[4] = {0}, flags;
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  pipe(pipes);
  int result = send_files(pair[0], "file", pipes, 1) == 4;
  close(pipes[0]);
  result = result * 10 + (says(pipes[1], "through") && receive_files(pair[1], "file", files, 1, 0, &flags) == 1 && flags == 0 && gives(files[0], "through") && (fcntl(files[0], F_GETFD) & FD_CLOEXEC) == 0);
  int two[] = {pipes[1], files[0]};
  result = result * 10 + (send_files(pair[0], "two", two, 2) == 3 && receive_files(pair[1], "two", files, 4, MSG_CMSG_CLOEXEC, &flags) == 2 && flags == MSG_CMSG_CLOEXEC && fcntl(files[0], F_GETFD) == FD_CLOEXEC && says(files[0], "copy") && gives(files[1], "copy"));
  close(files[0]), close(files[1]), close(two[1]);
  result = result * 10 + failed(write(pipes[1], "x", 1), EPIPE); // all copies are closed
  close(pipes[1]);
  // A read ends with the data that has files, and takes what is in front of it
  pipe(pipes);
  says(pair[0], "a"), send_files(pair[0], "b", pipes, 1), says(pair[0], "c"), send_files(pair[0], "d", pipes, 2);
  result = result * 10 + (receive_files(pair[1], "ab", files, 4, 0, &flags) == 1 && receive_files(pair[1], "cd", files + 1, 2, 0, &flags) == 2 && flags == 0);
  close(files[0]), close(files[1]), close(files[2]), close(pipes[0]), close(pipes[1]);
  close(pair[0]), close(pair[1]);
  return result;
}

static int is_open(int fd) {
  return fcntl(fd, F_GETFD) != -1;
}

int lost_files() {
  int pair[2], pipes[2], files[4], flags;
  signal(SIGPIPE, SIG_IGN);
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  pipe(pipes);
  send_files(pair[0], "x", pipes, 1), close(pipes[0]);
  int result = says(pipes[1], "still") && receive_files(pair[1], "x", files, 0, 0, &flags) == 0 && flags == MSG_CTRUNC && failed(write(pipes[1], "x", 1), EPIPE); // without space for it
  close(pipes[1]);
  pipe(pipes);
  send_files(pair[0], "x", pipes, 1), close(pipes[0]);
  result = result * 10 + (gives(pair[1], "x") && failed(write(pipes[1], "x", 1), EPIPE)); // nor does a read ask for it
  close(pipes[1]);
  pipe(pipes);
  int four[] = {pipes[1], pipes[1], pipes[0], pipes[0]};
  send_files(pair[0], "x", four, 4), close(pipes[0]);
  result = result * 10 + (receive_files(pair[1], "x", files, 2, 0, &flags) == 2 && flags == MSG_CTRUNC && is_open(files[1]) && failed(write(pipes[1], "x", 1), EPIPE)); // the last two are closed
  close(files[0]), close(files[1]), close(pipes[1]);
  pipe(pipes);
  send_files(pair[0], "x", pipes, 1), close(pipes[0]);
  result = result * 10 + (says(pipes[1], "still") && close(pair[1]) == 0 && failed(write(pipes[1], "x", 1), EPIPE)); // on their way when the socket is closed
  close(pair[0]), close(pipes[1]);
  socketpair(AF_UNIX, SOCK_DGRAM, 0, pair);
  pipe(pipes);
  result = result * 10 + (send_files(pair[0], "", pipes, 2) == 0 && receive_files(pair[1], "", files, 4, MSG_PEEK, &flags) == 2 && close(files[0]) == 0 && close(files[1]) == 0 && receive_files(pair[1], "", files, 4, 0, &flags) == 2);
  close(files[0]), close(files[1]), close(pipes[0]), close(pipes[1]), close(pair[0]), close(pair[1]);
  return result;
}

int wrong_control() {
  int pair[2], files[254], number = 1;
  struct message message;
  for (int i = 0; i < 254; i++) {
    files[i] = 1;
  }
  socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair);
  int udp = socket(AF_INET, SOCK_DGRAM, 0), wrong = 999;
  int result = failed(send_files(pair[0], "x", &wrong, 1), EBADF) && failed(send_files(pair[0], "x", files, 254), EINVAL) && send_files(pair[0], "y", files, 0) == 1;
  prepare(&message, "x", CMSG_SPACE(4));
  set_control(&message, SOL_SOCKET, 99, &number, 4);
  result = result * 10 + failed(sendmsg(pair[0], &message.header, 0), EINVAL);
  message.align.cmsg_len = CMSG_LEN(100);
  result = result * 10 + failed(sendmsg(pair[0], &message.header, 0), EINVAL);
  set_control(&message, IPPROTO_IP, 99, &number, 4);
  result = result * 10 + (sendmsg(pair[0], &message.header, 0) == 1); // which is about another kind of socket
  struct sockaddr_in address = {0};
  address.sin_family = AF_INET;
  address.sin_port = htons(9);
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  set_control(&message, SOL_SOCKET, SCM_RIGHTS, files, 4);
  message.header.msg_name = &address;
  message.header.msg_namelen = sizeof(address);
  result = result * 10 + (sendmsg(udp, &message.header, 0) == 1 && gives(pair[1], "yx"));
  close(udp), close(pair[0]), close(pair[1]);
  return result;
}

static int receive_credentials(int fd, struct credentials *credentials) {
  struct message message;
  prepare(&message, NULL, CMSG_SPACE(sizeof(*credentials)));
  if (recvmsg(fd, &message.header, 0) != 1 || message.header.msg_controllen == 0) {
    return 0;
  }
  memcpy(credentials, CMSG_DATA(&message.align), sizeof(*credentials));
  return message.align.cmsg_level == SOL_SOCKET && message.align.cmsg_type == SCM_CREDENTIALS && message.align.cmsg_len == CMSG_LEN(sizeof(*credentials));
}

int credentials() {
  setuid(1000); // root may tell another process than its own
  int pair[2], on = 1;
  struct credentials own = {getpid(), getuid(), getgid()}, got = {0}, wrong = {getpid() + 1, getuid(), getgid()};
  socketpair(AF_UNIX, SOCK_DGRAM, 0, pair);
  says(pair[0], "x");
  int result = !receive_credentials(pair[1], &got) && setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0;
  says(pair[0], "x");
  result = result * 10 + (receive_credentials(pair[1], &got) && memcmp(&own, &got, sizeof(got)) == 0);
  struct message message;
  prepare(&message, "x", CMSG_SPACE(sizeof(own)));
  set_control(&message, SOL_SOCKET, SCM_CREDENTIALS, &own, sizeof(own));
  memset(&got, 0, sizeof(got));
  result = result * 10 + (sendmsg(pair[0], &message.header, 0) == 1 && receive_credentials(pair[1], &got) && memcmp(&own, &got, sizeof(got)) == 0);
  set_control(&message, SOL_SOCKET, SCM_CREDENTIALS, &wrong, sizeof(wrong));
  result = result * 10 + failed(sendmsg(pair[0], &message.header, 0), EPERM);
  close(pair[0]), close(pair[1]);
  int server = listen_at(SOCK_STREAM, "@unidbg credentials", 5), client = connected(SOCK_STREAM, "@unidbg credentials"), accepted = accept(server, NULL, NULL);
  socklen_t size = sizeof(got);
  memset(&got, 0, sizeof(got));
  int of_client = getsockopt(client, SOL_SOCKET, SO_PEERCRED, &got, &size) == 0 && memcmp(&own, &got, sizeof(got)) == 0;
  memset(&got, 0, sizeof(got));
  result = result * 10 + (of_client && getsockopt(accepted, SOL_SOCKET, SO_PEERCRED, &got, &size) == 0 && memcmp(&own, &got, sizeof(got)) == 0);
  close(server), close(client), close(accepted);
  return result;
}

// Calls that wait for another thread

static void *serve(void *arg) {
  int server = (int) (intptr_t) arg;
  for (int i = 0; i < 3; i++) {
    int fd = accept(server, NULL, NULL);
    char byte;
    read(fd, &byte, 1);
    byte++;
    write(fd, &byte, 1);
    usleep(10000);
    write(fd, "second", 6);
    close(fd);
  }
  return NULL;
}

int with_threads() {
  int server = listen_at(SOCK_STREAM, "@unidbg thread", 0), result = 0;
  pthread_t thread;
  pthread_create(&thread, NULL, serve, (void *) (intptr_t) server);
  for (int i = 0; i < 3; i++) {
    int fd = connected(SOCK_STREAM, "@unidbg thread");
    char data[7];
    says(fd, "a");
    result = result * 10 + (recv(fd, data, 7, MSG_WAITALL) == 7 && memcmp(data, "bsecond", 7) == 0 && recv(fd, data, 7, MSG_WAITALL) == 0);
    close(fd);
  }
  pthread_join(thread, NULL);
  close(server);
  return result;
}

static void *accept_two(void *arg) {
  int server = (int) (intptr_t) arg;
  usleep(20000);
  int first = accept(server, NULL, NULL), second = accept(server, NULL, NULL);
  int result = gives(first, "1") * 10 + gives(second, "2");
  close(first), close(second);
  return (void *) (intptr_t) result;
}

// A connect waits as long as the backlog is full, and a send on a queue of datagrams.
int full_backlog() {
  int server = listen_at(SOCK_STREAM, "@unidbg full", 0);
  int first = connected(SOCK_STREAM, "@unidbg full");
  pthread_t thread;
  void *accepted;
  says(first, "1");
  pthread_create(&thread, NULL, accept_two, (void *) (intptr_t) server);
  int second = connected(SOCK_STREAM, "@unidbg full");
  says(second, "2");
  pthread_join(thread, &accepted);
  int result = second >= 0 && (intptr_t) accepted == 11;
  close(first), close(second);
  struct timeval timeout = {0, 20000};
  int waiting = connected(SOCK_STREAM, "@unidbg full"), late = socket(AF_UNIX, SOCK_STREAM, 0);
  setsockopt(late, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
  result = result * 10 + failed(connect_to(late, "@unidbg full"), EAGAIN);
  close(waiting), close(late), close(server);
  return result;
}

int ended() {
  int pair[2], available;
  char data[10];
  signal(SIGPIPE, SIG_IGN);
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  says(pair[0], "abc"), says(pair[0], "def");
  int result = ioctl(pair[1], FIONREAD, &available) == 0 && available == 6 && recv(pair[1], data, 4, MSG_PEEK) == 4 && memcmp(data, "abcd", 4) == 0;
  says(pair[1], "unread");
  close(pair[1]);
  result = result * 10 + (events_of(pair[0]) == (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDHUP) && failed(write(pair[0], "x", 1), EPIPE));
  result = result * 10 + (gives(pair[0], "unread") && failed(read(pair[0], data, 1), ECONNRESET) && read(pair[0], data, 1) == 0);
  close(pair[0]);
  int server = listen_at(SOCK_STREAM, "@unidbg ended", 5), client = connected(SOCK_STREAM, "@unidbg ended");
  result = result * 10 + (shutdown(server, SHUT_RDWR) == 0 && accept(server, NULL, NULL) >= 0 && failed(accept(server, NULL, NULL), EINVAL) && connected(SOCK_STREAM, "@unidbg ended") == -1 && errno == ECONNREFUSED);
  close(server), close(client);
  return result;
}

static void *close_slowly(void *arg) {
  usleep(20000);
  close((int) (intptr_t) arg);
  return NULL;
}

static volatile int signals;

static void count_signal(int number) {
  (void) number;
  signals++;
}

// A send that waits for space when the other end is closed gets no signal, unlike the next one. When some of the data was
// sent the call returns that.
int closed_meanwhile() {
  int result = 0;
  static char data[1 << 20];
  signal(SIGPIPE, count_signal);
  for (int unread = 0; unread < 3; unread++) {
    int pair[2];
    pthread_t thread;
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    if (unread < 2) {
      fcntl(pair[0], F_SETFL, O_NONBLOCK);
      while (write(pair[0], data, 1000) > 0) {
      }
      fcntl(pair[0], F_SETFL, 0);
    }
    if (unread == 0) {
      shutdown(pair[1], SHUT_RD); // which refuses the data of a write that comes later at once
    }
    signals = 0;
    pthread_create(&thread, NULL, close_slowly, (void *) (intptr_t) pair[1]);
    ssize_t written = write(pair[0], data, sizeof(data));
    int error = errno;
    pthread_join(thread, NULL);
    if (unread == 0) {
      result = written == -1 && error == EPIPE && signals == 1;
    } else if (unread == 1) {
      result = result * 10 + (written == -1 && error == ECONNRESET && signals == 0);
      result = result * 10 + (failed(write(pair[0], data, 1), EPIPE) && signals == 1);
    } else {
      result = result * 10 + (written > 0 && written < (ssize_t) sizeof(data) && signals == 0);
      result = result * 10 + (failed(write(pair[0], data, 1), EPIPE) && signals == 1); // the error is gone
    }
    close(pair[0]);
  }
  signal(SIGPIPE, SIG_DFL);
  return result;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(by_path); RUN(abstract_names); RUN(errors); RUN(backlog); RUN(datagrams); RUN(closed_receiver); RUN(names_of_connections); RUN(packets); RUN(pass_files); RUN(lost_files); RUN(wrong_control); RUN(credentials); RUN(with_threads); RUN(full_backlog); RUN(ended); RUN(closed_meanwhile);
  return 0;
}
#endif
