#include <fcntl.h>
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include "io_test.h"

// Children that go on running, with memory, files, ports and signals of their own. Each function returns 0, or the line of what
// was wrong: for one in a child 10000 and the lower bits of it. The expected values are those of macOS, on which those that main
// calls give 0 as well.

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#define PATH "/tmp/unidbg_processes.txt"
#define IS_CHILD(pid) ((pid = fork()) == 0)

typedef unsigned long long guard_t;
extern int guarded_open_np(const char *path, const guard_t *guard, u_int guard_flags, int flags, ...);
#define GUARD_CLOSE 1
#define GUARD_DUP 2

// Of servers/bootstrap.h, which the SDK of iOS does not have
extern kern_return_t bootstrap_look_up(mach_port_t bootstrap, const char *name, mach_port_t *service);

// The exit status, or the negative number of the signal
static int end_of(pid_t pid) {
  int status = 0;
  if (waitpid(pid, &status, 0) != pid) {
    return 1000 + errno;
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : WIFSIGNALED(status) ? -WTERMSIG(status) : 2000;
}

// A child ends with this for what main or the test is to get
static int leave(int line) {
  _exit(line == 0 ? 0 : (line & 0xff) == 0 ? 1 : line & 0xff);
}

#define LEAVES_WELL(pid) do { int end = end_of(pid); if (end) return 10000 + end; } while (0)

static volatile int global = 1;
static volatile int *heap;

static int check_own_memory(pid_t parent, volatile int *local) {
  CHECK(global == 1 && *local == 2 && heap[1024] == 3);
  CHECK(getppid() == parent && getpid() != parent);
  global = 11;
  *local = 12;
  heap[1024] = 13;
  int *more = malloc(2 * 1024 * 1024);
  more[7] = 14;
  CHECK(global + *local + heap[1024] + more[7] == 50);
  free(more);
  return 0;
}

// Each has what it writes for itself.
int own_memory() {
  global = 1;
  volatile int local = 2;
  heap = malloc(1024 * 1024);
  heap[1024] = 3;
  pid_t parent = getpid(), pid;
  if (IS_CHILD(pid)) {
    leave(check_own_memory(parent, &local));
  }
  CHECK(pid > 0 && getpid() == parent);
  global = 21;
  heap[1024] = 23;
  LEAVES_WELL(pid);
  CHECK(global == 21 && local == 2 && heap[1024] == 23);
  free((void *) heap);
  return 0;
}

// Both go on in turn, and each has kept what it had.
int talks() {
  int to[2], from[2], sum = 0, value;
  pid_t pid;
  pipe(to);
  pipe(from);
  if (IS_CHILD(pid)) {
    close(to[1]);
    close(from[0]);
    while (read(to[0], &value, sizeof(value)) == sizeof(value)) {
      sum += value;
      write(from[1], &sum, sizeof(sum));
    }
    _exit(sum);
  }
  close(to[0]);
  close(from[1]);
  for (int i = 1; i <= 10; i++) {
    write(to[1], &i, sizeof(i));
    CHECK(read(from[0], &value, sizeof(value)) == sizeof(value) && value == i * (i + 1) / 2);
  }
  CHECK(sum == 0);
  close(to[1]); // the child reads the end
  CHECK(read(from[0], &value, sizeof(value)) == 0);
  close(from[0]);
  CHECK(end_of(pid) == 55);
  return 0;
}

static void wait_forever() {
  for (;;) {
    pause();
  }
}

// What ends a child, which its parent goes on after.
int crashes() {
  pid_t pid;
  if (IS_CHILD(pid)) {
    abort();
  }
  CHECK(end_of(pid) == -SIGABRT);
  if (IS_CHILD(pid)) {
    *(volatile int *) 16 = 1;
    _exit(1);
  }
  CHECK(end_of(pid) == -SIGSEGV);
  return 0;
}

int ends_by_signal() {
  int status;
  pid_t pid;
  if (IS_CHILD(pid)) {
    raise(SIGTERM);
    _exit(1);
  }
  CHECK(end_of(pid) == -SIGTERM);
  if (IS_CHILD(pid)) {
    wait_forever();
  }
  CHECK(waitpid(pid, &status, WNOHANG) == 0 && kill(pid, 0) == 0);
  CHECK(kill(pid, SIGKILL) == 0);
  CHECK(end_of(pid) == -SIGKILL);
  EXPECT(-ESRCH, kill(pid, 0));
  EXPECT(-ECHILD, waitpid(pid, &status, 0));
  EXPECT(-ECHILD, waitpid(-1, &status, WNOHANG));
  return 0;
}

static volatile siginfo_t received; // si_signo is 0 for none

static void on_signal(int sig, siginfo_t *info, void *context) {
  memcpy((void *) &received, info, sizeof(received));
}

static void record(int sig, struct sigaction *old) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = on_signal;
  action.sa_flags = SA_SIGINFO;
  sigaction(sig, &action, old);
}

// The signal that comes next, while the mask lets it
static int next_signal(const sigset_t *mask) {
  received.si_signo = 0;
  while (received.si_signo == 0) {
    sigsuspend(mask);
  }
  return received.si_signo;
}

// Signals to the parent and to the child.
int signals() {
  struct sigaction old, old_child;
  sigset_t set = sigmask(SIGUSR1) | sigmask(SIGCHLD), mask;
  record(SIGUSR1, &old);
  record(SIGCHLD, &old_child);
  sigprocmask(SIG_BLOCK, &set, &mask);
  pid_t parent = getpid(), pid;
  if (IS_CHILD(pid)) { // which has the handlers and the mask
    kill(parent, SIGUSR1);
    _exit(next_signal(&mask) == SIGUSR1 && received.si_pid == parent ? 5 : 6);
  }
  CHECK(next_signal(&mask) == SIGUSR1 && received.si_pid == pid);
  CHECK(kill(pid, SIGUSR1) == 0);
  CHECK(next_signal(&mask) == SIGCHLD && received.si_pid == pid && received.si_code == CLD_EXITED && received.si_status == 5);
  CHECK(end_of(pid) == 5);
  if (IS_CHILD(pid)) {
    signal(SIGUSR1, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    wait_forever();
  }
  kill(pid, SIGKILL);
  CHECK(next_signal(&mask) == SIGCHLD && received.si_pid == pid && received.si_code == CLD_KILLED && received.si_status == SIGKILL);
  CHECK(end_of(pid) == -SIGKILL);
  sigprocmask(SIG_SETMASK, &mask, NULL);
  sigaction(SIGUSR1, &old, NULL);
  sigaction(SIGCHLD, &old_child, NULL);
  return 0;
}

// A parent that ignores SIGCHLD has no child to wait for.
int ignored_children() {
  struct sigaction old, action;
  int status;
  pid_t pid;
  memset(&action, 0, sizeof(action));
  action.sa_handler = SIG_IGN;
  sigaction(SIGCHLD, &action, &old);
  if (IS_CHILD(pid)) {
    _exit(3);
  }
  EXPECT(-ECHILD, waitpid(pid, &status, 0)); // it still waits until the child has ended
  EXPECT(-ESRCH, kill(pid, 0));
  action.sa_handler = SIG_DFL;
  action.sa_flags = SA_NOCLDWAIT;
  sigaction(SIGCHLD, &action, NULL);
  if (IS_CHILD(pid)) {
    _exit(3);
  }
  EXPECT(-ECHILD, waitpid(pid, &status, 0));
  sigaction(SIGCHLD, &old, NULL);
  return 0;
}

// What waitid tells of a child, which stays when it is only asked about.
int asks_for_children() {
  siginfo_t info;
  pid_t pid;
  if (IS_CHILD(pid)) {
    _exit(7);
  }
  memset(&info, 0x55, sizeof(info));
  CHECK(waitid(P_PID, pid, &info, WEXITED | WNOWAIT) == 0);
  CHECK(info.si_signo == SIGCHLD && info.si_code == CLD_EXITED && info.si_pid == pid && info.si_status == 7);
  CHECK(waitid(P_ALL, 0, &info, WEXITED) == 0 && info.si_pid == pid);
  EXPECT(-ECHILD, waitid(P_ALL, 0, &info, WEXITED));
  if (IS_CHILD(pid)) {
    wait_forever();
  }
  memset(&info, 0x55, sizeof(info));
  CHECK(waitid(P_PID, pid, &info, WEXITED | WNOHANG) == 0 && info.si_signo == 0x55555555); // which it leaves as it is
  kill(pid, SIGKILL);
  CHECK(waitid(P_PID, pid, &info, WEXITED) == 0);
  CHECK(info.si_signo == SIGCHLD && info.si_code == CLD_KILLED && info.si_pid == pid && info.si_status == SIGKILL);
  EXPECT(-EINVAL, waitid(P_PID, pid, &info, 0));
  return 0;
}

static int check_shared_memory(int *go, int *done, volatile int *shared, volatile int *own, volatile int *file, int fd) {
  char c = 0;
  shared[2] = own[2] = file[2] = 6;
  write(done[1], &c, 1);
  read(go[0], &c, 1);
  CHECK(shared[1] == 7 && own[1] == 5 && file[1] == 7);
  int *mapped = mmap(NULL, getpagesize(), PROT_READ, MAP_SHARED, fd, 0); // once more, at another address
  CHECK(mapped[1] == 7 && mapped[2] == 6);
  return 0;
}

// Memory that both have, one that is a copy, and a file.
int shared_memory() {
  int page = getpagesize();
  volatile int *shared = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  volatile int *own = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600), go[2], done[2];
  ftruncate(fd, page);
  volatile int *file = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  shared[1] = own[1] = file[1] = 5;
  pipe(go);
  pipe(done);
  pid_t pid;
  char c = 0;
  if (IS_CHILD(pid)) {
    leave(check_shared_memory(go, done, shared, own, file, fd));
  }
  read(done[0], &c, 1);
  CHECK(shared[2] == 6 && own[2] == 0 && file[2] == 6);
  shared[1] = own[1] = file[1] = 7;
  int value = 0;
  CHECK(pread(fd, &value, sizeof(value), 8) == sizeof(value) && value == 6);
  write(go[1], &c, 1);
  LEAVES_WELL(pid);
  munmap((void *) shared, page);
  munmap((void *) own, page);
  munmap((void *) file, page);
  close(fd);
  unlink(PATH);
  close_both(go);
  close_both(done);
  return 0;
}

struct locks {
  pthread_mutex_t mutex;
  pthread_cond_t cond;
  int turn, count;
};

static void take_turns(struct locks *locks, int own, int next) {
  for (int i = 0; i < 20; i++) {
    pthread_mutex_lock(&locks->mutex);
    while (locks->turn != own) {
      pthread_cond_wait(&locks->cond, &locks->mutex);
    }
    locks->count++;
    locks->turn = next;
    pthread_cond_signal(&locks->cond);
    pthread_mutex_unlock(&locks->mutex);
  }
}

// The words that threads of both wait at.
int shared_locks() {
  struct locks *locks = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  pthread_mutexattr_t mutex;
  pthread_mutexattr_init(&mutex);
  pthread_mutexattr_setpshared(&mutex, PTHREAD_PROCESS_SHARED);
  pthread_mutex_init(&locks->mutex, &mutex);
  pthread_condattr_t cond;
  pthread_condattr_init(&cond);
  pthread_condattr_setpshared(&cond, PTHREAD_PROCESS_SHARED);
  pthread_cond_init(&locks->cond, &cond);
  pid_t pid;
  if (IS_CHILD(pid)) {
    take_turns(locks, 0, 1);
    _exit(0);
  }
  take_turns(locks, 1, 0);
  LEAVES_WELL(pid);
  CHECK(locks->count == 40);
  // One that is killed while it waits for the mutex does not get it
  pthread_mutex_lock(&locks->mutex);
  if (IS_CHILD(pid)) {
    pthread_mutex_lock(&locks->mutex);
    _exit(0);
  }
  usleep(100000);
  kill(pid, SIGKILL);
  CHECK(end_of(pid) == -SIGKILL);
  munmap(locks, getpagesize());
  return 0;
}

static int check_grandchild(int *fds, int *go) {
  global = 2;
  pid_t parent = getpid(), child;
  if (IS_CHILD(child)) {
    global += 5;
    _exit(getppid() == parent ? global : 0);
  }
  global += 10;
  CHECK(end_of(child) == 7 && global == 12);
  if (IS_CHILD(child)) {
    char c;
    close(go[1]);
    read(go[0], &c, 1);
    int message[] = {getpid(), getppid()};
    write(fds[1], message, sizeof(message));
    _exit(0);
  }
  return 0;
}

// A child of a child, and one whose parent has ended.
int grandchildren() {
  int fds[2], go[2], status, message[2] = {0, 0};
  pid_t pid;
  global = 1;
  pipe(fds);
  pipe(go);
  if (IS_CHILD(pid)) {
    leave(check_grandchild(fds, go));
  }
  LEAVES_WELL(pid);
  close(fds[1]);
  close(go[0]);
  write(go[1], "", 1);
  CHECK(read(fds[0], message, sizeof(message)) == sizeof(message) && message[0] != pid && message[1] == 1);
  CHECK(read(fds[0], message, 1) == 0);
  EXPECT(-ECHILD, waitpid(message[0], &status, 0));
  close(fds[0]);
  close(go[1]);
  CHECK(global == 1);
  return 0;
}

static int check_files(int fd, int end, int queue, int guarded) {
  char text[8];
  CHECK(read(fd, text, 4) == 4 && !memcmp(text, "0123", 4));
  EXPECT(-EBADF, fcntl(queue, F_GETFD)); // a child has no kqueue of its parent
  EXPECT(-EBADF, fcntl(guarded, F_GETFD));
  close(fd);
  int own = open("/", O_RDONLY);
  CHECK(own == fd && fcntl(own, F_SETFD, FD_CLOEXEC) == 0);
  write(end, "done", 4);
  CHECK(read(end, text, 2) == 2 && !memcmp(text, "go", 2));
  CHECK(chdir("/") == 0);
  umask(0);
  return 0;
}

// Both have the place in a file that was open, and descriptors of their own.
int shared_files() {
  char text[8], directory[1024], now[1024];
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600), pair[2], queue = kqueue();
  guard_t guard = 77;
  int guarded = guarded_open_np(PATH, &guard, GUARD_CLOSE | GUARD_DUP, O_RDONLY | O_CLOEXEC);
  CHECK(queue > 0 && guarded > 0);
  write(fd, "0123456789", 10);
  lseek(fd, 0, SEEK_SET);
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  pid_t pid;
  if (IS_CHILD(pid)) {
    close(pair[0]);
    leave(check_files(fd, pair[1], queue, guarded));
  }
  close(pair[1]);
  mode_t mask = umask(022);
  getcwd(directory, sizeof(directory));
  CHECK(read(pair[0], text, 8) == 4 && !memcmp(text, "done", 4));
  CHECK(read(fd, text, 4) == 4 && !memcmp(text, "4567", 4) && fcntl(fd, F_GETFD) == 0);
  write(pair[0], "go", 2);
  LEAVES_WELL(pid);
  CHECK(read(pair[0], text, 1) == 0); // the child has had the last one of the other end
  CHECK(!strcmp(getcwd(now, sizeof(now)), directory) && umask(mask) == 022);
  CHECK(fcntl(queue, F_GETFD) != -1 && fcntl(guarded, F_GETFD) != -1);
  close(pair[0]);
  close(fd);
  close(queue);
  unlink(PATH);
  return 0;
}

static volatile int counter, stopped;

static void *count(void *arg) {
  while (!stopped) {
    counter++;
    sched_yield();
  }
  return NULL;
}

static __thread int local_of_thread = 1;

static void *add(void *arg) {
  local_of_thread += 1; // of the new thread
  *(int *) arg += local_of_thread;
  return arg;
}

static int check_single_thread(pthread_t self) {
  int before = counter, value = 1;
  for (int i = 0; i < 100; i++) {
    sched_yield();
  }
  CHECK(before == counter && pthread_equal(self, pthread_self()) && local_of_thread == 30);
  thread_act_array_t threads;
  mach_msg_type_number_t number = 0;
  CHECK(task_threads(mach_task_self(), &threads, &number) == KERN_SUCCESS && number == 1 && threads[0] == mach_thread_self());
  pthread_t thread;
  void *ret = NULL;
  CHECK(pthread_create(&thread, NULL, add, &value) == 0);
  CHECK(pthread_join(thread, &ret) == 0 && ret == &value && value == 3);
  return 0;
}

static void *fork_in_thread(void *arg) {
  local_of_thread = 30;
  pthread_t self = pthread_self();
  pid_t pid;
  if (IS_CHILD(pid)) { // with this thread only, which can make others
    leave(check_single_thread(self));
  }
  *(int *) arg = end_of(pid);
  return NULL;
}

// The other threads stay with the parent.
int threads() {
  counter = stopped = 0;
  pthread_t counting, forking;
  pthread_create(&counting, NULL, count, NULL);
  while (counter == 0) {
    sched_yield();
  }
  int end = -1;
  pthread_create(&forking, NULL, fork_in_thread, &end);
  pthread_join(forking, NULL);
  int before = counter;
  while (counter == before) {
    sched_yield();
  }
  stopped = 1;
  CHECK(pthread_join(counting, NULL) == 0);
  return end == 0 ? 0 : 10000 + end;
}

static int check_mappings(char *memory, int page, int *go, int *done) {
  char c = 0;
  munmap(memory + page, page);
  mprotect(memory, page, PROT_READ);
  char *other = mmap(NULL, 8 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  memset(other, 2, 8 * page);
  write(done[1], &c, 1);
  read(go[0], &c, 1);
  CHECK(memory[0] == 1 && memory[2 * page] == 1 && other[0] == 2 && other[7 * page] == 2);
  char *again = mmap(memory + page, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
  CHECK(again == memory + page && again[0] == 0);
  return 0;
}

// What one maps, unmaps and protects the other one does not see.
int mappings() {
  int page = getpagesize(), go[2], done[2];
  char *memory = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  memset(memory, 1, 3 * page);
  pipe(go);
  pipe(done);
  char c = 0;
  pid_t pid;
  if (IS_CHILD(pid)) {
    leave(check_mappings(memory, page, go, done));
  }
  read(done[0], &c, 1);
  CHECK(memory[page] == 1);
  memset(memory, 3, 2 * page);
  munmap(memory + 2 * page, page);
  write(go[1], &c, 1);
  LEAVES_WELL(pid);
  CHECK(memory[0] == 3 && memory[page] == 3);
  munmap(memory, 2 * page);
  close_both(go);
  close_both(done);
  return 0;
}

static int check_session(pid_t session, pid_t group) {
  CHECK(getsid(0) == session && getpgrp() == group && setsid() == getpid());
  CHECK(getsid(0) == getpid() && getpgrp() == getpid());
  EXPECT(-EPERM, setsid());
  return 0;
}

// Groups of processes, and a session of a child.
int groups() {
  int status;
  pid_t group = getpgrp(), first, second, pid;
  if (IS_CHILD(first)) {
    wait_forever();
  }
  if (IS_CHILD(second)) {
    wait_forever();
  }
  CHECK(getpgid(first) == group && setpgid(first, first) == 0 && getpgid(first) == first);
  CHECK(setpgid(second, first) == 0 && getpgid(second) == first && getpgrp() == group);
  CHECK(waitpid(-first, &status, WNOHANG) == 0 && kill(-first, SIGTERM) == 0);
  pid_t one = waitpid(-first, &status, 0), other = waitpid(-first, &status, 0);
  CHECK((one == first && other == second) || (one == second && other == first));
  CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
  EXPECT(-ESRCH, kill(-first, 0));
  pid_t session = getsid(0);
  if (IS_CHILD(pid)) {
    leave(check_session(session, group));
  }
  LEAVES_WELL(pid);
  CHECK(getsid(0) == session);
  return 0;
}

static int order;

static void prepare() {
  order = order * 10 + 1;
}

static void in_parent() {
  order = order * 10 + 2;
}

static void in_child() {
  order = order * 10 + 3;
}

int at_fork() {
  static int registered;
  if (!registered) {
    pthread_atfork(prepare, in_parent, in_child);
    registered = 1;
  }
  order = 0;
  pid_t pid;
  if (IS_CHILD(pid)) {
    _exit(order);
  }
  CHECK(end_of(pid) == 13 && order == 12);
  return 0;
}

static void on_exit_of_child() {
  write(200, "exit", 4);
}

// A child ends with exit, as it leaves the function that has called fork without _exit, and has no timer of its parent.
int leaves_with_exit() {
  int fds[2];
  char text[8];
  pid_t pid;
  pipe(fds);
  alarm(100);
  if (IS_CHILD(pid)) {
    dup2(fds[1], 200);
    atexit(on_exit_of_child);
    exit(alarm(0) == 0 ? 11 : 12);
  }
  close(fds[1]);
  CHECK(end_of(pid) == 11);
  CHECK(read(fds[0], text, sizeof(text)) == 4 && !memcmp(text, "exit", 4));
  CHECK(alarm(0) > 90);
  close(fds[0]);
  return 0;
}

// The parent goes on once a child of vfork has ended.
int child_of_vfork() {
  int fds[2];
  char c = 0;
  pipe(fds);
  fcntl(fds[0], F_SETFL, O_NONBLOCK);
  pid_t pid = vfork();
  if (pid == 0) {
    write(fds[1], &c, 1);
    _exit(3);
  }
  CHECK(end_of(pid) == 3 && read(fds[0], &c, 1) == 1);
  close_both(fds);
  return 0;
}

static int check_ports(mach_port_t port) {
  mach_port_type_t type = 0;
  CHECK(mach_port_type(mach_task_self(), port, &type) == KERN_INVALID_NAME);
  mach_port_t own = MACH_PORT_NULL, service = MACH_PORT_NULL;
  CHECK(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &own) == KERN_SUCCESS && own != MACH_PORT_NULL);
  CHECK(mach_port_type(mach_task_self(), own, &type) == KERN_SUCCESS && type == MACH_PORT_TYPE_RECEIVE);
  CHECK(bootstrap_look_up(bootstrap_port, "com.apple.system.notification_center", &service) == KERN_SUCCESS && service != MACH_PORT_NULL);
  int pid = 0;
  CHECK(pid_for_task(mach_task_self(), &pid) == KERN_SUCCESS && pid == getpid());
  return 0;
}

// A child has none of the ports of its parent, but talks to the kernel and to launchd.
int own_ports() {
  mach_port_t port = MACH_PORT_NULL;
  for (int i = 0; i < 100; i++) { // the last name is none that a child has got already
    CHECK(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) == KERN_SUCCESS);
  }
  pid_t pid;
  if (IS_CHILD(pid)) {
    leave(check_ports(port));
  }
  LEAVES_WELL(pid);
  mach_port_type_t type = 0;
  CHECK(mach_port_type(mach_task_self(), port, &type) == KERN_SUCCESS && type == MACH_PORT_TYPE_RECEIVE);
  return 0;
}

// What a kqueue tells of a child.
int events_of_child() {
  int queue = kqueue(), go[2];
  struct kevent change, event;
  struct timespec now = {0, 0}, soon = {5, 0};
  pid_t pid;
  char c = 0;
  EV_SET(&change, getpid(), EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_FORK, 0, (void *) 1);
  CHECK(kevent(queue, &change, 1, NULL, 0, NULL) == 0);
  pipe(go);
  if (IS_CHILD(pid)) {
    read(go[0], &c, 1);
    _exit(9);
  }
  CHECK(kevent(queue, NULL, 0, &event, 1, &now) == 1 && event.ident == getpid() && event.fflags == NOTE_FORK && event.udata == (void *) 1);
  EV_SET(&change, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT | NOTE_EXITSTATUS, 0, (void *) 2);
  CHECK(kevent(queue, &change, 1, &event, 1, &now) == 0);
  write(go[1], &c, 1);
  CHECK(kevent(queue, NULL, 0, &event, 1, &soon) == 1);
  CHECK(event.ident == pid && event.filter == EVFILT_PROC && event.udata == (void *) 2);
  CHECK(event.fflags == (NOTE_EXIT | NOTE_EXITSTATUS) && event.data == 9 << 8);
  CHECK(event.flags == (EV_ADD | EV_EOF | EV_ONESHOT | EV_CLEAR));
  CHECK(kevent(queue, NULL, 0, &event, 1, &now) == 0);
  CHECK(end_of(pid) == 9);
  EV_SET(&change, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
  EXPECT(-ESRCH, kevent(queue, &change, 1, NULL, 0, NULL));
  close(queue);
  close_both(go);
  return 0;
}

// The process with an id, whose size is 0 when there is none
static size_t describe(pid_t pid, struct kinfo_proc *process) {
  int name[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
  size_t size = sizeof(*process);
  memset(process, 0, size);
  return sysctl(name, 4, process, &size, NULL, 0) == 0 ? size : -1;
}

static int check_parent(pid_t parent) {
  struct kinfo_proc process;
  CHECK(describe(getpid(), &process) == sizeof(process) && process.kp_proc.p_pid == getpid() && process.kp_eproc.e_ppid == parent);
  CHECK(describe(parent, &process) == sizeof(process) && process.kp_proc.p_pid == parent);
  return 0;
}

// What the system tells of a child, and a child of its parent.
int descriptions() {
  struct kinfo_proc own, process;
  pid_t parent = getpid(), pid;
  if (IS_CHILD(pid)) {
    leave(check_parent(parent));
  }
  LEAVES_WELL(pid);
  CHECK(describe(pid, &process) == 0);
  if (IS_CHILD(pid)) {
    wait_forever();
  }
  CHECK(describe(parent, &own) == sizeof(own) && describe(pid, &process) == sizeof(process));
  CHECK(process.kp_proc.p_pid == pid && process.kp_eproc.e_ppid == parent && process.kp_eproc.e_pgid == getpgrp());
  CHECK(!strcmp(process.kp_proc.p_comm, own.kp_proc.p_comm));
  kill(pid, SIGKILL);
  siginfo_t info;
  CHECK(waitid(P_PID, pid, &info, WEXITED | WNOWAIT) == 0);
  CHECK(describe(pid, &process) == sizeof(process) && process.kp_proc.p_stat == SZOMB && process.kp_proc.p_pid == pid);
  CHECK(kill(pid, 0) == 0 && end_of(pid) == -SIGKILL);
  return 0;
}

static int try_lock(int fd, int type) {
  struct flock lock;
  memset(&lock, 0, sizeof(lock));
  lock.l_type = type;
  lock.l_len = 10;
  return fcntl(fd, F_SETLK, &lock);
}

static int check_lock(int fd, pid_t parent) {
  struct flock lock;
  memset(&lock, 0, sizeof(lock));
  lock.l_type = F_WRLCK;
  EXPECT(-EAGAIN, try_lock(fd, F_WRLCK));
  CHECK(fcntl(fd, F_GETLK, &lock) == 0 && lock.l_type == F_WRLCK && lock.l_pid == parent && lock.l_len == 10);
  close(fd); // which drops locks of this process only
  return 0;
}

// The locks of a file belong to a process. As the manual of fcntl says: main does not call this one.
int record_locks() {
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
  pid_t parent = getpid(), pid;
  CHECK(try_lock(fd, F_WRLCK) == 0);
  if (IS_CHILD(pid)) {
    leave(check_lock(fd, parent));
  }
  LEAVES_WELL(pid);
  int fds[2];
  char c;
  pipe(fds);
  if (IS_CHILD(pid)) {
    struct flock lock;
    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    write(fds[1], "", 1);
    _exit(fcntl(fd, F_SETLKW, &lock) == 0 ? 7 : 8); // once the parent has given up its lock
  }
  read(fds[0], &c, 1);
  CHECK(try_lock(fd, F_UNLCK) == 0 && end_of(pid) == 7);
  CHECK(try_lock(fd, F_WRLCK) == 0); // that of the child is gone with it
  close_both(fds);
  close(fd);
  unlink(PATH);
  return 0;
}

#ifdef MAIN
#define SHOW(function) printf("%s %d\n", #function, function())

int main() {
  setvbuf(stdout, NULL, _IONBF, 0);
  SHOW(own_memory);
  SHOW(talks);
  SHOW(ends_by_signal);
  SHOW(signals);
  SHOW(ignored_children);
  SHOW(asks_for_children);
  SHOW(shared_memory);
  SHOW(shared_locks);
  SHOW(grandchildren);
  SHOW(shared_files);
  SHOW(threads);
  SHOW(mappings);
  SHOW(groups);
  SHOW(at_fork);
  SHOW(leaves_with_exit);
  SHOW(child_of_vfork);
  SHOW(own_ports);
  SHOW(events_of_child);
  SHOW(descriptions);
  return 0;
}
#endif
