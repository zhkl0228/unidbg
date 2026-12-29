// Children that go on running, with memory, files and signals of their own. Every function gives a number whose digits tell
// what happened; ProcessesTest expects what Linux gives, for which this file is compiled with -DMAIN and run.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifndef DIRECTORY
#define DIRECTORY "/data/local/tmp"
#endif

static int exited_with(pid_t pid, int code) {
  int status = 0;
  return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == code;
}

static int killed_by(pid_t pid, int signal) {
  int status = 0;
  return waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == signal;
}

static volatile int global = 1;

// Each has what it writes for itself.
int own_memory() {
  global = 1;
  int local = 2;
  int *heap = malloc(1024 * 1024);
  heap[1024] = 3;
  volatile int *other = &local;
  pid_t parent = getpid(), pid = fork();
  if (pid == 0) {
    int same = global == 1 && *other == 2 && heap[1024] == 3 && getppid() == parent && getpid() != parent && syscall(__NR_gettid) == getpid();
    global = 11;
    *other = 12;
    heap[1024] = 13;
    int *more = malloc(2 * 1024 * 1024);
    more[7] = 14;
    _exit(same * 100 + global + *other + heap[1024] - more[7]);
  }
  int result = pid > 0 && getpid() == parent;
  global = 21;
  heap[1024] = 23;
  result = result * 10 + exited_with(pid, 122);
  result = result * 10 + (global == 21 && *other == 2 && heap[1024] == 23);
  free(heap);
  return result;
}

// Both go on in turn, and each has kept what it had.
int talk() {
  int to[2], from[2];
  pipe(to);
  pipe(from);
  int sum = 0, value;
  pid_t pid = fork();
  if (pid == 0) {
    close(to[1]);
    close(from[0]);
    while (read(to[0], &value, sizeof(value)) == sizeof(value)) {
      sum += value;
      value = sum;
      write(from[1], &value, sizeof(value));
    }
    _exit(sum);
  }
  close(to[0]);
  close(from[1]);
  int ok = 0;
  for (int i = 1; i <= 10; i++) {
    value = i;
    write(to[1], &value, sizeof(value));
    ok += read(from[0], &value, sizeof(value)) == sizeof(value) && value == i * (i + 1) / 2;
    sum -= i;
  }
  close(to[1]); // the child reads the end
  int result = ok == 10 && sum == -55;
  result = result * 10 + (read(from[0], &value, sizeof(value)) == 0);
  close(from[0]);
  return result * 10 + exited_with(pid, 55);
}

static void wait_forever() {
  for (;;) {
    pause();
  }
}

// What ends a child, which its parent goes on after.
int ends() {
  pid_t pid = fork();
  if (pid == 0) {
    abort();
  }
  int result = killed_by(pid, SIGABRT);
  pid = fork();
  if (pid == 0) {
    *(volatile int *) 16 = 1;
    _exit(1);
  }
  result = result * 10 + killed_by(pid, SIGSEGV);
  pid = fork();
  if (pid == 0) {
    raise(SIGTERM);
    _exit(1);
  }
  result = result * 10 + killed_by(pid, SIGTERM);
  pid = fork();
  if (pid == 0) {
    wait_forever();
  }
  int status;
  result = result * 10 + (waitpid(pid, &status, WNOHANG) == 0 && kill(pid, 0) == 0);
  kill(pid, SIGKILL);
  result = result * 10 + killed_by(pid, SIGKILL);
  return result * 10 + (kill(pid, 0) == -1 && errno == ESRCH && waitpid(pid, &status, 0) == -1 && errno == ECHILD);
}

static volatile sig_atomic_t received;
static volatile pid_t sender;
static volatile int code, value_of_signal;

static void on_signal(int sig, siginfo_t *info, void *context) {
  sender = info->si_pid;
  code = info->si_code;
  value_of_signal = info->si_status;
  received = sig;
}

static void handle(int sig, struct sigaction *old) {
  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = on_signal;
  action.sa_flags = SA_SIGINFO;
  sigaction(sig, &action, old);
}

// Signals to the parent and to the child.
int signals() {
  struct sigaction old, old_child;
  sigset_t set, mask;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  sigaddset(&set, SIGCHLD);
  handle(SIGUSR1, &old);
  handle(SIGCHLD, &old_child);
  sigprocmask(SIG_BLOCK, &set, &mask);
  received = 0;
  pid_t parent = getpid(), pid = fork();
  if (pid == 0) { // which has the handlers and the mask
    kill(parent, SIGUSR1);
    while (received == 0) {
      sigsuspend(&mask);
    }
    _exit(received == SIGUSR1 && sender == parent ? 5 : 6);
  }
  while (received == 0) {
    sigsuspend(&mask);
  }
  int result = received == SIGUSR1 && sender == pid && code == SI_USER;
  received = 0;
  kill(pid, SIGUSR1);
  while (received == 0) {
    sigsuspend(&mask);
  }
  result = result * 10 + (received == SIGCHLD && sender == pid && code == CLD_EXITED && value_of_signal == 5);
  result = result * 10 + exited_with(pid, 5);
  received = 0;
  pid = fork();
  if (pid == 0) {
    signal(SIGUSR1, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    wait_forever();
  }
  kill(pid, SIGKILL);
  while (received == 0) {
    sigsuspend(&mask);
  }
  result = result * 10 + (received == SIGCHLD && sender == pid && code == CLD_KILLED && value_of_signal == SIGKILL);
  result = result * 10 + killed_by(pid, SIGKILL);
  sigprocmask(SIG_SETMASK, &mask, NULL);
  sigaction(SIGUSR1, &old, NULL);
  sigaction(SIGCHLD, &old_child, NULL);
  return result;
}

// A parent that ignores SIGCHLD has no child to wait for.
int ignored_children() {
  struct sigaction old, action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = SIG_IGN;
  sigaction(SIGCHLD, &action, &old);
  pid_t pid = fork();
  if (pid == 0) {
    _exit(3);
  }
  int status;
  int result = waitpid(pid, &status, 0) == -1 && errno == ECHILD; // it still waits until the child has ended
  result = result * 10 + (kill(pid, 0) == -1 && errno == ESRCH);
  action.sa_handler = SIG_DFL;
  action.sa_flags = SA_NOCLDWAIT;
  sigaction(SIGCHLD, &action, NULL);
  pid = fork();
  if (pid == 0) {
    _exit(3);
  }
  result = result * 10 + (waitpid(pid, &status, 0) == -1 && errno == ECHILD);
  sigaction(SIGCHLD, &old, NULL);
  return result;
}

// Memory that both have, one that is a copy, and a file.
int shared_memory() {
  long page = sysconf(_SC_PAGESIZE);
  volatile int *shared = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  volatile int *own = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int fd = open(DIRECTORY "/processes", O_RDWR | O_CREAT | O_TRUNC, 0600);
  ftruncate(fd, page);
  volatile int *file = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  shared[1] = own[1] = file[1] = 5;
  int go[2], done[2];
  pipe(go);
  pipe(done);
  pid_t pid = fork();
  char c = 0;
  if (pid == 0) {
    shared[2] = own[2] = file[2] = 6;
    write(done[1], &c, 1);
    read(go[0], &c, 1);
    int seen = (shared[1] == 7) + (own[1] == 5) * 10 + (file[1] == 7) * 100;
    int *mapped = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, 0); // once more, at another address
    _exit(seen + (mapped[1] == 7 && mapped[2] == 6 ? 100 : 0)); // 211
  }
  read(done[0], &c, 1);
  int result = shared[2] == 6 && own[2] == 0 && file[2] == 6;
  shared[1] = own[1] = file[1] = 7;
  int value = 0;
  result = result * 10 + (pread(fd, &value, sizeof(value), 8) == sizeof(value) && value == 6);
  write(go[1], &c, 1);
  result = result * 10 + exited_with(pid, 211);
  munmap((void *) shared, page);
  munmap((void *) own, page);
  munmap((void *) file, page);
  close(fd);
  unlink(DIRECTORY "/processes");
  close(go[0]);
  close(go[1]);
  close(done[0]);
  close(done[1]);
  return result;
}

struct locks {
  sem_t ping, pong;
  pthread_mutex_t mutex;
  pthread_cond_t cond;
  int count;
};

// The words that threads of both wait at.
int shared_locks() {
  struct locks *locks = mmap(NULL, sizeof(struct locks), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  sem_init(&locks->ping, 1, 0);
  sem_init(&locks->pong, 1, 0);
  pthread_mutexattr_t mutex;
  pthread_mutexattr_init(&mutex);
  pthread_mutexattr_setpshared(&mutex, PTHREAD_PROCESS_SHARED);
  pthread_mutex_init(&locks->mutex, &mutex);
  pthread_condattr_t cond;
  pthread_condattr_init(&cond);
  pthread_condattr_setpshared(&cond, PTHREAD_PROCESS_SHARED);
  pthread_cond_init(&locks->cond, &cond);
  pid_t pid = fork();
  if (pid == 0) {
    for (int i = 0; i < 5; i++) {
      sem_wait(&locks->ping);
      locks->count++;
      sem_post(&locks->pong);
    }
    sem_wait(&locks->ping);
    pthread_mutex_lock(&locks->mutex);
    locks->count = 100;
    pthread_cond_signal(&locks->cond);
    while (locks->count != 200) {
      pthread_cond_wait(&locks->cond, &locks->mutex);
    }
    pthread_mutex_unlock(&locks->mutex);
    _exit(4);
  }
  int ok = 0;
  for (int i = 0; i < 5; i++) {
    sem_post(&locks->ping);
    sem_wait(&locks->pong);
    ok += locks->count == i + 1;
  }
  int result = ok == 5;
  sem_post(&locks->ping);
  pthread_mutex_lock(&locks->mutex);
  while (locks->count != 100) {
    pthread_cond_wait(&locks->cond, &locks->mutex);
  }
  locks->count = 200;
  pthread_cond_signal(&locks->cond);
  pthread_mutex_unlock(&locks->mutex);
  result = result * 10 + exited_with(pid, 4);
  munmap(locks, sizeof(struct locks));
  return result;
}

// A child of a child, and one whose parent has ended.
int grandchildren() {
  global = 1;
  int fds[2], go[2];
  pipe(fds);
  pipe(go);
  pid_t pid = fork();
  if (pid == 0) {
    global = 2;
    pid_t parent = getpid(), child = fork();
    if (child == 0) {
      global += 5;
      _exit(getppid() == parent ? global : 0);
    }
    global += 10;
    int ok = exited_with(child, 7) && global == 12;
    child = fork();
    if (child == 0) {
      char c;
      close(go[1]);
      read(go[0], &c, 1);
      int message[] = {getpid(), getppid() != parent};
      write(fds[1], message, sizeof(message));
      _exit(0);
    }
    _exit(ok ? 8 : 9);
  }
  int result = exited_with(pid, 8);
  close(fds[1]);
  close(go[0]);
  write(go[1], "", 1);
  int message[2] = {0, 0};
  result = result * 10 + (read(fds[0], message, sizeof(message)) == sizeof(message) && message[0] != pid && message[1] == 1);
  int status;
  result = result * 10 + (read(fds[0], message, 1) == 0 && waitpid(message[0], &status, 0) == -1 && errno == ECHILD);
  close(fds[0]);
  close(go[1]);
  return result * 10 + (global == 1);
}

// Both have the place in a file that was open, and descriptors of their own.
int shared_files() {
  char buffer[8];
  int fd = open(DIRECTORY "/processes", O_RDWR | O_CREAT | O_TRUNC, 0600), pair[2];
  write(fd, "0123456789", 10);
  lseek(fd, 0, SEEK_SET);
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  pid_t pid = fork();
  if (pid == 0) {
    close(pair[0]);
    int ok = read(fd, buffer, 4) == 4 && memcmp(buffer, "0123", 4) == 0;
    close(fd);
    int own = open(DIRECTORY, O_RDONLY | O_DIRECTORY);
    ok = ok && own == fd && fcntl(own, F_SETFD, FD_CLOEXEC) == 0;
    write(pair[1], "done", 4);
    read(pair[1], buffer, 2);
    chdir("/");
    umask(0);
    _exit(ok && memcmp(buffer, "go", 2) == 0 ? 1 : 2);
  }
  close(pair[1]);
  mode_t mask = umask(022);
  char directory[256], now[256];
  getcwd(directory, sizeof(directory));
  int result = read(pair[0], buffer, 8) == 4 && memcmp(buffer, "done", 4) == 0;
  result = result * 10 + (read(fd, buffer, 4) == 4 && memcmp(buffer, "4567", 4) == 0 && fcntl(fd, F_GETFD) == 0);
  write(pair[0], "go", 2);
  result = result * 10 + exited_with(pid, 1);
  result = result * 10 + (read(pair[0], buffer, 1) == 0); // the child has had the last one of the other end
  result = result * 10 + (strcmp(getcwd(now, sizeof(now)), directory) == 0 && umask(mask) == 022);
  close(pair[0]);
  close(fd);
  unlink(DIRECTORY "/processes");
  return result;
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

static void *fork_in_thread(void *arg) {
  local_of_thread = 30;
  pthread_t self = pthread_self();
  pid_t pid = fork();
  if (pid == 0) { // with this thread only, which can make others
    int before = counter;
    for (int i = 0; i < 100; i++) {
      sched_yield();
    }
    int value = before == counter && pthread_equal(self, pthread_self()) && syscall(__NR_gettid) == getpid();
    pthread_t thread;
    void *ret = NULL;
    pthread_create(&thread, NULL, add, &value);
    pthread_join(thread, &ret);
    _exit(ret == &value ? value + local_of_thread : 0);
  }
  *(int *) arg = exited_with(pid, 33);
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
  int result = 0;
  pthread_create(&forking, NULL, fork_in_thread, &result);
  pthread_join(forking, NULL);
  int before = counter;
  while (counter == before) {
    sched_yield();
  }
  stopped = 1;
  return result * 10 + (pthread_join(counting, NULL) == 0);
}

// What one maps, unmaps and protects the other one does not see.
int mappings() {
  long page = sysconf(_SC_PAGESIZE);
  char *memory = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  memset(memory, 1, 3 * page);
  int go[2], done[2];
  pipe(go);
  pipe(done);
  char c = 0;
  pid_t pid = fork();
  if (pid == 0) {
    munmap(memory + page, page);
    mprotect(memory, page, PROT_READ);
    char *other = mmap(NULL, 8 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(other, 2, 8 * page);
    write(done[1], &c, 1);
    read(go[0], &c, 1);
    int ok = memory[0] == 1 && memory[2 * page] == 1 && other[0] == 2 && other[7 * page] == 2;
    char *again = mmap(memory + page, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    _exit(ok && again == memory + page && again[0] == 0 ? 6 : 7);
  }
  read(done[0], &c, 1);
  int result = memory[page] == 1;
  memset(memory, 3, 2 * page);
  munmap(memory + 2 * page, page);
  write(go[1], &c, 1);
  result = result * 10 + exited_with(pid, 6);
  result = result * 10 + (memory[0] == 3 && memory[page] == 3);
  munmap(memory, 2 * page);
  close(go[0]);
  close(go[1]);
  close(done[0]);
  close(done[1]);
  return result;
}

static void write_code(void *code, int value) {
#ifdef __aarch64__
  unsigned int instructions[] = {0x52800000 | value << 5, 0xd65f03c0}; // mov w0, #value; ret
#else
  unsigned int instructions[] = {0xe3a00000 | value, 0xe12fff1e}; // mov r0, #value; bx lr
#endif
  memcpy(code, instructions, sizeof(instructions));
  __builtin___clear_cache(code, (char *) code + sizeof(instructions));
}

// Code at one address that is another one in the child.
int own_code() {
  long page = sysconf(_SC_PAGESIZE);
  void *code = mmap(NULL, page, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int (*function)() = (int (*)()) code;
  write_code(code, 1);
  int ok = function() == 1, to[2], from[2], value = 0;
  pipe(to);
  pipe(from);
  pid_t pid = fork();
  if (pid == 0) {
    close(to[1]);
    write_code(code, 2);
    while (read(to[0], &value, sizeof(value)) == sizeof(value)) {
      value = function();
      write(from[1], &value, sizeof(value));
    }
    _exit(function());
  }
  close(to[0]);
  int count = 0;
  for (int i = 0; i < 5; i++) {
    count += function();
    write(to[1], &value, sizeof(value));
    read(from[0], &value, sizeof(value));
    count += value * 10;
  }
  close(to[1]);
  int result = ok && count == 105;
  result = result * 10 + exited_with(pid, 2);
  munmap(code, page);
  close(from[0]);
  close(from[1]);
  return result;
}

// Groups of processes, and a session of a child.
int groups() {
  int status, group = getpgrp();
  pid_t first = fork();
  if (first == 0) {
    wait_forever();
  }
  pid_t second = fork();
  if (second == 0) {
    wait_forever();
  }
  int result = getpgid(first) == group && setpgid(first, first) == 0 && getpgid(first) == first;
  result = result * 10 + (setpgid(second, first) == 0 && getpgid(second) == first && getpgrp() == group);
  result = result * 10 + (waitpid(-first, &status, WNOHANG) == 0 && kill(-first, SIGTERM) == 0);
  pid_t one = waitpid(-first, &status, 0), other = waitpid(-first, &status, 0);
  result = result * 10 + ((one == first && other == second || one == second && other == first) && WTERMSIG(status) == SIGTERM);
  result = result * 10 + (kill(-first, 0) == -1 && errno == ESRCH);
  int session = getsid(0);
  pid_t pid = fork();
  if (pid == 0) {
    int ok = getsid(0) == session && getpgrp() == group && setsid() == getpid();
    ok = ok && getsid(0) == getpid() && getpgrp() == getpid();
    _exit(ok && setsid() == -1 && errno == EPERM ? 3 : 4);
  }
  return result * 10 + (exited_with(pid, 3) && getsid(0) == session);
}

static int read_text(const char *path, char *text, int size) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  int length = 0, count;
  while (fd != -1 && length < size - 1 && (count = read(fd, text + length, size - 1 - length)) > 0) {
    length += count;
  }
  text[length] = 0;
  close(fd);
  return length;
}

// What each tells about the other one in /proc.
int process_files() {
  int go[2], done[2];
  pipe(go);
  pipe(done);
  char path[64], text[4096], line[64], target[256];
  pid_t parent = getpid(), pid = fork();
  if (pid == 0) {
    int fd = dup2(open("/dev/null", O_RDONLY), 200);
    chdir("/");
    write(done[1], "", 1);
    read(go[0], text, 1);
    snprintf(path, sizeof(path), "/proc/%d/status", parent);
    read_text(path, text, sizeof(text));
    snprintf(line, sizeof(line), "\nPid:\t%d\n", parent);
    int ok = strstr(text, line) != NULL && fd == 200;
    snprintf(path, sizeof(path), "/proc/%d/fd/200", parent);
    _exit(ok && access(path, F_OK) == -1 ? 9 : 10);
  }
  read(done[0], text, 1);
  snprintf(path, sizeof(path), "/proc/%d/status", pid);
  read_text(path, text, sizeof(text));
  snprintf(line, sizeof(line), "\nPid:\t%d\n", pid);
  int result = strstr(text, line) != NULL;
  snprintf(line, sizeof(line), "\nPPid:\t%d\n", parent);
  result = result * 10 + (strstr(text, line) != NULL);
  snprintf(path, sizeof(path), "/proc/%d/fd/200", pid);
  ssize_t length = readlink(path, target, sizeof(target));
  result = result * 10 + (length == 9 && memcmp(target, "/dev/null", 9) == 0 && access("/proc/self/fd/200", F_OK) == -1);
  char own[4096], other[4096];
  snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
  int size = read_text(path, other, sizeof(other));
  result = result * 10 + (size > 0 && read_text("/proc/self/cmdline", own, sizeof(own)) == size && memcmp(own, other, size) == 0);
  write(go[1], "", 1);
  result = result * 10 + exited_with(pid, 9);
  close(go[0]);
  close(go[1]);
  close(done[0]);
  close(done[1]);
  return result * 10 + (access(path, F_OK) == -1 && errno == ENOENT);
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
  pid_t pid = fork();
  if (pid == 0) {
    _exit(order);
  }
  int result = exited_with(pid, 13);
  return result * 10 + (order == 12);
}

static void on_exit_of_child() {
  write(200, "exit", 4);
}

// A child ends with exit, as it leaves the function that has called fork without _exit, and has no timer of its parent.
int leave_with_exit() {
  int fds[2];
  pipe(fds);
  alarm(100);
  pid_t pid = fork();
  if (pid == 0) {
    dup2(fds[1], 200);
    atexit(on_exit_of_child);
    exit(alarm(0) == 0 ? 11 : 12);
  }
  close(fds[1]);
  int result = exited_with(pid, 11);
  char buffer[8];
  result = result * 10 + (read(fds[0], buffer, sizeof(buffer)) == 4 && memcmp(buffer, "exit", 4) == 0);
  result = result * 10 + (alarm(0) > 90);
  close(fds[0]);
  return result;
}

// What programs do that should call _exit after vfork, as BusyBox does.
int exit_after_vfork() {
  pid_t pid = vfork();
  if (pid == 0) {
    exit(3);
  }
  int result = exited_with(pid, 3);
  pid = fork();
  if (pid == 0) {
    exit(4);
  }
  return result * 10 + exited_with(pid, 4);
}

static int run_clone(void *arg) {
  global = *(int *) arg;
  return getpid() == syscall(__NR_gettid) ? global + 1 : 0;
}

// One that starts with a function, on another stack and with another signal for its end.
int clone_function() {
  global = 1;
  int value = 40;
  char *stack = malloc(0x10000);
  struct sigaction old;
  handle(SIGUSR2, &old);
  received = 0;
  int pid = clone(run_clone, stack + 0x10000, SIGCHLD, &value);
  int result = exited_with(pid, 41) && global == 1;
  pid = clone(run_clone, stack + 0x10000, CLONE_VM | CLONE_VFORK | SIGCHLD, &value);
  result = result * 10 + (global == 40);
  result = result * 10 + exited_with(pid, 41);
  sigaction(SIGUSR2, &old, NULL);
  free(stack);
  return result;
}

static int try_lock(int fd, int type) {
  struct flock lock;
  memset(&lock, 0, sizeof(lock));
  lock.l_type = type;
  lock.l_len = 10;
  return fcntl(fd, F_SETLK, &lock);
}

// The locks of a file belong to a process.
int record_locks() {
  int fd = open(DIRECTORY "/processes", O_RDWR | O_CREAT | O_TRUNC, 0600);
  int result = try_lock(fd, F_WRLCK) == 0;
  pid_t parent = getpid(), pid = fork();
  if (pid == 0) {
    struct flock lock;
    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    int ok = try_lock(fd, F_WRLCK) == -1 && (errno == EAGAIN || errno == EACCES);
    ok = ok && fcntl(fd, F_GETLK, &lock) == 0 && lock.l_type == F_WRLCK && lock.l_pid == parent && lock.l_len == 10;
    close(fd); // which drops locks of this process only
    _exit(ok ? 5 : 6);
  }
  result = result * 10 + exited_with(pid, 5);
  int fds[2];
  pipe(fds);
  pid = fork();
  if (pid == 0) {
    struct flock lock;
    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    write(fds[1], "", 1);
    _exit(fcntl(fd, F_SETLKW, &lock) == 0 ? 7 : 8); // once the parent has given up its lock
  }
  char c;
  read(fds[0], &c, 1);
  result = result * 10 + (try_lock(fd, F_UNLCK) == 0 && exited_with(pid, 7));
  result = result * 10 + (try_lock(fd, F_WRLCK) == 0); // that of the child is gone with it
  close(fds[0]);
  close(fds[1]);
  close(fd);
  unlink(DIRECTORY "/processes");
  return result;
}

#ifdef MAIN
#define RUN(name) printf("%s %d\n", #name, name())

int main() {
  setbuf(stdout, NULL);
  RUN(own_memory);
  RUN(talk);
  RUN(ends);
  RUN(signals);
  RUN(ignored_children);
  RUN(shared_memory);
  RUN(shared_locks);
  RUN(grandchildren);
  RUN(shared_files);
  RUN(threads);
  RUN(mappings);
  RUN(own_code);
  RUN(groups);
  RUN(process_files);
  RUN(at_fork);
  RUN(leave_with_exit);
  RUN(clone_function);
  RUN(exit_after_vfork);
  return 0;
}
#endif
