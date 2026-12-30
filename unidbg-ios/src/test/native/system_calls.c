#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <mach/clock.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/semaphore.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "io_test.h"

// System calls that few programs make. Each function returns 0, or the line that does not have the value. The values come from
// iOS 7.1.2 and macOS, on which those that main calls give 0 as well.

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#define FAILS(expected, call) CHECK((errno = 0, (call) == -1 && errno == (expected)))
#define RUN(call) do { int line = (call); if (line) return line; } while (0)
#define UNKNOWN_PID 999999
#define PATH "/tmp/unidbg_system_calls.txt"

int ptrace(int request, pid_t pid, caddr_t address, int data);
int fileport_makeport(int fd, mach_port_t *port);
int fileport_makefd(mach_port_t port);
boolean_t swtch(void);
kern_return_t clock_sleep(clock_serv_t clock, sleep_type_t type, mach_timespec_t time, mach_timespec_t *wake_time);
kern_return_t mach_port_type(ipc_space_t task, mach_port_name_t name, mach_port_type_t *type);

// The process has a group and a session of its own, as every one that launchd starts.
int process_ids(void) {
  CHECK(getppid() == 1);
  CHECK(getpgrp() == getpid() && getpgid(0) == getpid() && getsid(0) == getpid());
  CHECK(getpgid(1) == 1 && getsid(1) == 1);
  FAILS(ESRCH, getpgid(UNKNOWN_PID));
  FAILS(ESRCH, getsid(UNKNOWN_PID));
  FAILS(EPERM, setsid());
  FAILS(EPERM, setpgid(0, 0));
  FAILS(EINVAL, setpgid(0, -1));
  FAILS(ESRCH, setpgid(UNKNOWN_PID, 0));
  return 0;
}

static bool has_ids(uid_t real, uid_t effective) {
  return getuid() == real && geteuid() == effective;
}

// Root may become anybody, and go back as long as it is still the saved id.
int users(void) {
  CHECK(has_ids(0, 0) && !issetugid());
  CHECK(seteuid(501) == 0 && has_ids(0, 501));
  FAILS(EPERM, seteuid(502));
  CHECK(setuid(0) == 0 && has_ids(0, 0));
  CHECK(setreuid(501, -1) == 0 && has_ids(501, 0));
  CHECK(setreuid(0, 501) == 0 && has_ids(0, 501));
  CHECK(setreuid(501, 0) == 0 && has_ids(501, 0));
  CHECK(setuid(501) == 0 && has_ids(501, 501));
  FAILS(EPERM, setuid(0));
  FAILS(EPERM, seteuid(0));
  FAILS(EPERM, setreuid(0, -1));
  CHECK(setreuid(-1, 501) == 0);
  FAILS(EPERM, setlogin("mobile"));
  FAILS(EPERM, setgroups(0, NULL));
  FAILS(EPERM, chroot("/"));
  FAILS(EPERM, settimeofday(NULL, NULL));
  FAILS(EACCES, setpriority(PRIO_PROCESS, 0, -1));
  struct rlimit limit = {0, 1};
  CHECK(setrlimit(RLIMIT_CORE, &limit) == 0);
  limit.rlim_max = 2;
  FAILS(EPERM, setrlimit(RLIMIT_CORE, &limit));
  return 0;
}

int groups(void) {
  gid_t list[NGROUPS_MAX + 1] = {5, 6, 7};
  CHECK(setgroups(3, list) == 0 && getegid() == 5 && getgid() == 0);
  memset(list, 0, sizeof(list));
  CHECK(getgroups(0, NULL) == 3);
  FAILS(EINVAL, getgroups(2, list));
  FAILS(EINVAL, getgroups(-1, list));
  CHECK(getgroups(3, list) == 3 && list[0] == 5 && list[1] == 6 && list[2] == 7);
  FAILS(EINVAL, setgroups(NGROUPS_MAX + 1, list));
  CHECK(setegid(8) == 0 && getgroups(3, list) == 3 && list[0] == 8);
  CHECK(setregid(20, 30) == 0 && getgid() == 20 && getegid() == 30);
  CHECK(setgid(50) == 0 && getgid() == 50 && getegid() == 50);

  char name[8] = "xxxxxxx";
  CHECK(syscall(SYS_getlogin, name, 3) == 0 && !memcmp(name, "rooxxxx", 8));
  CHECK(setlogin("mobile") == 0 && syscall(SYS_getlogin, name, sizeof(name)) == 0 && !strcmp(name, "mobile"));
  uid_t uid;
  gid_t gid;
  CHECK(syscall(SYS_gettid, &uid, &gid) == -1 && errno == ESRCH);
  return 0;
}

int priorities(void) {
  errno = 0;
  CHECK(getpriority(PRIO_PROCESS, 0) == 0 && errno == 0);
  CHECK(setpriority(PRIO_PROCESS, 0, 5) == 0 && getpriority(PRIO_PROCESS, getpid()) == 5);
  CHECK(getpriority(PRIO_PGRP, 0) <= 5 && getpriority(PRIO_USER, 0) <= 5); // the least of all of its processes
  CHECK(setpriority(PRIO_PROCESS, 0, 100) == 0 && getpriority(PRIO_PROCESS, 0) == PRIO_MAX);
  FAILS(ESRCH, getpriority(PRIO_PROCESS, UNKNOWN_PID));
  FAILS(EINVAL, getpriority(99, 0));

  CHECK(getpriority(PRIO_DARWIN_THREAD, 0) == 0 && setpriority(PRIO_DARWIN_THREAD, 0, PRIO_DARWIN_BG) == 0);
  CHECK(getpriority(PRIO_DARWIN_THREAD, 0) == 1 && getpriority(PRIO_DARWIN_PROCESS, 0) == 0);
  CHECK(setpriority(PRIO_DARWIN_THREAD, 0, 0) == 0 && getpriority(PRIO_DARWIN_THREAD, 0) == 0);
  FAILS(EINVAL, setpriority(PRIO_DARWIN_THREAD, 1, 0));

  CHECK(setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_THROTTLE) == 0);
  CHECK(getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD) == IOPOL_THROTTLE);
  CHECK(setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_PASSIVE) == 0);
  CHECK(getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS) == IOPOL_PASSIVE);
  FAILS(EINVAL, setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, 9));
  FAILS(EINVAL, getiopolicy_np(IOPOL_TYPE_DISK, 3));
  return 0;
}

// Negative ones are not errors.
int root_priorities(void) {
  errno = 0;
  CHECK(setpriority(PRIO_PROCESS, 0, -5) == 0 && getpriority(PRIO_PROCESS, 0) == -5);
  CHECK(setpriority(PRIO_PROCESS, 0, -1) == 0 && getpriority(PRIO_PROCESS, 0) == -1 && errno == 0);
  return 0;
}

static bool has_limits(int resource, rlim_t current, rlim_t maximum) {
  struct rlimit limit;
  return getrlimit(resource, &limit) == 0 && limit.rlim_cur == current && limit.rlim_max == maximum;
}

int limits(void) {
  CHECK(has_limits(RLIMIT_CPU, RLIM_INFINITY, RLIM_INFINITY) && has_limits(RLIMIT_CORE, 0, RLIM_INFINITY));
  CHECK(has_limits(RLIMIT_NPROC, 100, 200) && has_limits(RLIMIT_NOFILE, 256, RLIM_INFINITY));
  CHECK(getdtablesize() == 256 && sysconf(_SC_OPEN_MAX) == 256);
  struct rlimit limit = {1024, RLIM_INFINITY};
  CHECK(setrlimit(RLIMIT_NOFILE, &limit) == 0 && getdtablesize() == 1024);
  limit = (struct rlimit) {2, 1};
  FAILS(EINVAL, setrlimit(RLIMIT_CORE, &limit));
  FAILS(EINVAL, getrlimit(9, &limit));
  FAILS(EINVAL, setrlimit(9, &limit));
  return 0;
}

int memory_calls(void) {
  long size = getpagesize();
  char *memory = mmap(NULL, 4 * size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  char *end = memory + 3 * size;
  memory[0] = memory[size] = memory[2 * size] = 1;
  CHECK(munmap(end, size) == 0);
  char pages[5] = {9, 9, 9, 9, 9};
  CHECK(mincore(memory, 4 * size, pages) == 0);
  CHECK((pages[0] & 1) && (pages[1] & 1) && (pages[2] & 1) && !(pages[3] & 1) && pages[4] == 9);
  CHECK(mlock(memory + 1, 1) == 0 && munlock(memory, size) == 0);
  FAILS(ENOMEM, mlock(end, size));
  FAILS(ENOMEM, munlock(end, size));
  FAILS(ENOSYS, mlockall(MCL_CURRENT));
  FAILS(ENOSYS, munlockall());
  CHECK(minherit(memory, size, VM_INHERIT_COPY) == 0);
  FAILS(EINVAL, minherit(memory, size, 9));
  CHECK(madvise(memory, size, MADV_FREE) == 0);
  FAILS(EINVAL, madvise(memory, size, 99));
  FAILS(EINVAL, madvise(end, size, MADV_NORMAL));
  CHECK(msync(memory, size, MS_SYNC) == 0 && msync(memory, size, 0) == 0);
  FAILS(ENOMEM, msync(end, size, MS_SYNC));
  FAILS(EINVAL, msync(memory + 1, size, MS_SYNC));
  FAILS(EINVAL, msync(memory, size, MS_SYNC | MS_ASYNC));
  // A length of 0 is of no page, and an address has to be that of one, but for vm_protect
  char *used = memory + size;
  FAILS(EINVAL, munmap(used, 0));
  FAILS(EINVAL, munmap(used + 1, size));
  CHECK(mprotect(used, 0, PROT_NONE) == 0 && used[0] == 1);
  FAILS(EINVAL, mprotect(used + 1, size, PROT_NONE));
  CHECK(vm_protect(mach_task_self(), (vm_address_t) used + 1, 0, 0, VM_PROT_NONE) == KERN_SUCCESS && used[0] == 1);
  CHECK(mincore(used, 0, pages) == 0);
  return munmap(memory, 3 * size);
}

// Memory that the kernel may take away, and does not here.
int purgable_memory(void) {
  vm_address_t address;
  CHECK(vm_allocate(mach_task_self(), &address, vm_page_size, VM_FLAGS_ANYWHERE | VM_FLAGS_PURGABLE) == KERN_SUCCESS);
  int state = VM_PURGABLE_VOLATILE;
  CHECK(vm_purgable_control(mach_task_self(), address, VM_PURGABLE_SET_STATE, &state) == KERN_SUCCESS && state == VM_PURGABLE_NONVOLATILE);
  CHECK(vm_purgable_control(mach_task_self(), address, VM_PURGABLE_GET_STATE, &state) == KERN_SUCCESS && state == VM_PURGABLE_VOLATILE);
  state = VM_PURGABLE_NONVOLATILE;
  CHECK(vm_purgable_control(mach_task_self(), address, VM_PURGABLE_SET_STATE, &state) == KERN_SUCCESS && state == VM_PURGABLE_VOLATILE);
  CHECK(vm_purgable_control(mach_task_self(), address, VM_PURGABLE_GET_STATE, &state) == KERN_SUCCESS && state == VM_PURGABLE_NONVOLATILE);
  CHECK(vm_purgable_control(mach_task_self(), address, 9, &state) == KERN_INVALID_ARGUMENT);
  return vm_deallocate(mach_task_self(), address, vm_page_size);
}

// There is no other process, and an app cannot make one.
int no_processes(void) {
  int status;
  siginfo_t info;
  FAILS(ECHILD, wait(&status));
  FAILS(ECHILD, waitpid(UNKNOWN_PID, &status, WNOHANG));
  FAILS(ECHILD, waitid(P_ALL, 0, &info, WEXITED));
  FAILS(EINVAL, waitid(P_ALL, 0, &info, 0));
  return 0;
}

int other_programs(void) {
  FAILS(EPERM, fork());
  pid_t pid;
  char *arguments[] = {"true", NULL};
  CHECK(posix_spawn(&pid, "/no/such/program", NULL, NULL, arguments, NULL) == ENOENT);
  FAILS(ENOENT, execve("/no/such/program", arguments, NULL));
  FAILS(EACCES, execve("/", arguments, NULL));

  CHECK(ptrace(31, 0, 0, 0) == 0); // PT_DENY_ATTACH
  FAILS(EPERM, ptrace(7, getpid(), (caddr_t) 1, 0));
  FAILS(EPERM, ptrace(10, 1, 0, 0));
  FAILS(ESRCH, ptrace(10, UNKNOWN_PID, 0, 0));
  CHECK(kill(getpid(), 0) == 0 && kill(0, 0) == 0 && kill(-getpid(), 0) == 0);
  FAILS(EPERM, kill(1, 0));
  FAILS(ESRCH, kill(UNKNOWN_PID, 0));
  return 0;
}

static volatile int alarms;

static void on_alarm(int signum) {
  alarms += signum == SIGALRM;
}

static double seconds(void) {
  struct timeval now;
  gettimeofday(&now, NULL);
  return now.tv_sec + now.tv_usec / 1e6;
}

int interval_timer(void) {
  alarms = 0;
  struct sigaction action = {.sa_handler = on_alarm}, last;
  CHECK(sigaction(SIGALRM, &action, &last) == 0);
  struct itimerval timer = {{0, 20000}, {0, 50000}}, left;
  CHECK(setitimer(ITIMER_REAL, &timer, &left) == 0 && !left.it_value.tv_sec && !left.it_value.tv_usec);
  CHECK(getitimer(ITIMER_REAL, &left) == 0 && left.it_value.tv_usec > 0 && left.it_value.tv_usec <= 50000 && left.it_interval.tv_usec == 20000);
  double start = seconds();
  while (alarms < 3 && seconds() < start + 5); // without a call that waits
  CHECK(alarms >= 3 && seconds() >= start + 0.08);

  timer = (struct itimerval) {{0, 0}, {0, 50000}};
  CHECK(setitimer(ITIMER_REAL, &timer, &left) == 0 && left.it_interval.tv_usec == 20000);
  alarms = 0;
  start = seconds();
  FAILS(EINTR, usleep(2000000));
  CHECK(alarms == 1 && seconds() < start + 1);
  CHECK(getitimer(ITIMER_REAL, &left) == 0 && !left.it_value.tv_usec);

  CHECK(alarm(100) == 0);
  unsigned int rest = alarm(0);
  CHECK(rest == 100 || rest == 99);
  FAILS(EINVAL, getitimer(5, &left));
  timer.it_value.tv_usec = 1000000;
  FAILS(EINVAL, setitimer(ITIMER_REAL, &timer, NULL));
  CHECK(alarm(100) == 0 && setitimer(ITIMER_REAL, NULL, &left) == 0 && left.it_value.tv_sec >= 99); // which only asks
  CHECK(getitimer(ITIMER_REAL, &left) == 0 && left.it_value.tv_sec >= 99 && alarm(0) >= 99);
  return sigaction(SIGALRM, &last, NULL);
}

static sem_t *semaphore;

static void *post(void *unused) {
  usleep(20000);
  sem_post(semaphore);
  return NULL;
}

int named_semaphores(void) {
  const char *name = "/unidbg.semaphore";
  sem_unlink(name);
  errno = 0;
  CHECK(sem_open(name, 0) == SEM_FAILED && errno == ENOENT);
  CHECK((semaphore = sem_open(name, O_CREAT, 0600, 1)) != SEM_FAILED);
  CHECK(sem_open(name, O_CREAT | O_EXCL, 0600, 1) == SEM_FAILED && errno == EEXIST);
  sem_t *other = sem_open(name, 0);
  CHECK(other != SEM_FAILED);
  CHECK(sem_trywait(semaphore) == 0);
  FAILS(EAGAIN, sem_trywait(other));
  CHECK(sem_post(other) == 0 && sem_wait(semaphore) == 0);

  pthread_t thread;
  CHECK(pthread_create(&thread, NULL, post, NULL) == 0);
  CHECK(sem_wait(semaphore) == 0 && pthread_join(thread, NULL) == 0);
  FAILS(EAGAIN, sem_trywait(semaphore));

  CHECK(sem_unlink(name) == 0);
  FAILS(ENOENT, sem_unlink(name));
  CHECK(sem_post(semaphore) == 0 && sem_close(semaphore) == 0 && sem_close(other) == 0); // without a name too
  errno = 0;
  CHECK(sem_open("/a.name.that.is.longer.than.thirty.one.characters", O_CREAT, 0600, 0) == SEM_FAILED && errno == ENAMETOOLONG);
  CHECK(sem_open(name, O_CREAT, 0600, 40000) == SEM_FAILED && errno == EINVAL);
  sem_t local;
  int value;
  FAILS(ENOSYS, sem_init(&local, 0, 1));
  FAILS(ENOSYS, sem_getvalue(&local, &value));
  return 0;
}

static int event_count;

static void on_event(int signum) {
  event_count++;
}

int asynchronous_files(void) {
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
  struct aiocb writing = {.aio_fildes = fd, .aio_buf = "hello", .aio_nbytes = 5, .aio_offset = 2};
  const struct aiocb *list[] = {&writing};
  CHECK(aio_write(&writing) == 0 && aio_suspend(list, 1, NULL) == 0);
  CHECK(aio_error(&writing) == 0 && aio_return(&writing) == 5);
  FAILS(EINVAL, aio_return(&writing));
  FAILS(EINVAL, aio_error(&writing));

  char buffer[16] = "";
  signal(SIGUSR1, on_event);
  struct aiocb reading = {.aio_fildes = fd, .aio_buf = buffer, .aio_nbytes = sizeof(buffer)};
  reading.aio_sigevent.sigev_notify = SIGEV_SIGNAL;
  reading.aio_sigevent.sigev_signo = SIGUSR1;
  list[0] = &reading;
  CHECK(aio_read(&reading) == 0 && (aio_suspend(list, 1, NULL) == 0 || errno == EINTR));
  for (int i = 0; i < 100 && !event_count; i++) {
    usleep(1000);
  }
  CHECK(event_count == 1 && aio_return(&reading) == 7 && !buffer[1] && !strcmp(buffer + 2, "hello"));
  reading.aio_sigevent.sigev_notify = SIGEV_NONE;

  CHECK(aio_cancel(fd, NULL) == AIO_ALLDONE);
  FAILS(EBADF, aio_cancel(99, NULL));
  FAILS(EINVAL, aio_suspend(list, 0, NULL));
  struct aiocb wrong = {.aio_fildes = 99, .aio_buf = buffer, .aio_nbytes = 1};
  FAILS(EBADF, aio_read(&wrong));
  wrong.aio_fildes = fd;
  wrong.aio_offset = -1;
  FAILS(EINVAL, aio_read(&wrong));
  int ends[2];
  CHECK(pipe(ends) == 0);
  wrong.aio_offset = 0;
  wrong.aio_fildes = ends[0];
  FAILS(ESPIPE, aio_read(&wrong));

  reading.aio_lio_opcode = LIO_READ;
  writing.aio_lio_opcode = LIO_WRITE;
  struct aiocb *both[] = {&writing, NULL, &reading};
  CHECK(lio_listio(LIO_WAIT, both, 3, NULL) == 0 && aio_return(&writing) == 5 && aio_return(&reading) == 7);
  FAILS(EINVAL, lio_listio(LIO_WAIT, both, 0, NULL));
  CHECK(aio_fsync(O_SYNC, &writing) == 0);
  list[0] = &writing;
  CHECK(aio_suspend(list, 1, NULL) == 0 && aio_return(&writing) == 0);
  close(ends[0]);
  close(ends[1]);
  close(fd);
  return unlink(PATH);
}

int file_calls(void) {
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600), ends[2], sockets[2];
  CHECK(pipe(ends) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  CHECK(fsync(fd) == 0 && syscall(SYS_fdatasync, fd) == 0);
  FAILS(EBADF, fsync(99));
  FAILS(EINVAL, fsync(ends[0]));
  sync();

  CHECK(write(fd, "0123456789", 10) == 10);
  char buffer[32] = "";
  off_t length = 4;
  CHECK(sendfile(fd, sockets[0], 3, &length, NULL, 0) == 0 && length == 4);
  CHECK(read(sockets[1], buffer, sizeof(buffer)) == 4 && !strcmp(buffer, "3456"));
  struct iovec head = {"<", 1}, tail = {">!", 2};
  struct sf_hdtr around = {&head, 1, &tail, 1};
  length = 0;
  CHECK(sendfile(fd, sockets[0], 8, &length, &around, 0) == 0 && length == 5);
  memset(buffer, 0, sizeof(buffer));
  CHECK(read(sockets[1], buffer, sizeof(buffer)) == 5 && !strcmp(buffer, "<89>!"));
  FAILS(EBADF, sendfile(99, sockets[0], 0, &length, NULL, 0));
  FAILS(ENOTSOCK, sendfile(fd, fd, 0, &length, NULL, 0));

  FAILS(EEXIST, mkfifo(PATH, 0600));
  mach_port_t port = MACH_PORT_NULL;
  CHECK(fileport_makeport(fd, &port) == 0 && port != MACH_PORT_NULL);
  CHECK(lseek(fd, 5, SEEK_SET) == 5 && close(fd) == 0);
  int copy = fileport_makefd(port);
  CHECK(copy >= 0 && lseek(copy, 0, SEEK_CUR) == 5 && fcntl(copy, F_GETFD) == FD_CLOEXEC);
  CHECK(mach_port_deallocate(mach_task_self(), port) == KERN_SUCCESS && read(copy, buffer, 1) == 1 && *buffer == '5');
  FAILS(EINVAL, fileport_makefd(mach_task_self()));
  FAILS(EBADF, fileport_makeport(99, &port));
  close(copy);
  close(ends[0]);
  close(ends[1]);
  close(sockets[0]);
  close(sockets[1]);
  return unlink(PATH);
}

// Those that iOS 7 does not have, without the functions of a newer C library.
int newer_file_calls(void) {
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
  struct iovec parts[] = {{"abc", 3}, {"de", 2}};
  CHECK(syscall(541, fd, parts, 2, 1L) == 5); // pwritev
  char first[3] = "", second[8] = "";
  parts[0] = (struct iovec) {first, 2};
  parts[1] = (struct iovec) {second, 7};
  CHECK(syscall(540, fd, parts, 2, 1L) == 5 && !strcmp(first, "ab") && !strcmp(second, "cde")); // preadv
  FAILS(EINVAL, syscall(540, fd, parts, 0, 1L));
  FAILS(EINVAL, syscall(540, fd, parts, 2, -1L));
  FAILS(EBADF, syscall(540, 99, parts, 2, 1L));
  close(fd);

  char random[256] = "";
  CHECK(syscall(500, random, sizeof(random)) == 0); // getentropy
  int used = 0;
  for (int i = 0; i < 256; i++) {
    used += random[i] != 0;
  }
  CHECK(used > 200);
  FAILS(EINVAL, syscall(500, random, 257));

  const char *other = PATH ".other";
  CHECK(syscall(488, AT_FDCWD, PATH, AT_FDCWD, other, RENAME_EXCL) == 0); // renameatx_np
  close(open(PATH, O_CREAT | O_RDWR, 0600));
  FAILS(EEXIST, syscall(488, AT_FDCWD, PATH, AT_FDCWD, other, RENAME_EXCL));
  FAILS(EINVAL, syscall(488, AT_FDCWD, PATH, AT_FDCWD, other, RENAME_EXCL | RENAME_SWAP));
  CHECK(unlink(PATH) == 0 && unlink(other) == 0);

  int pages = 0;
  size_t size = sizeof(pages);
  CHECK(syscall(274, "hw.ncpu", 7L, &pages, &size, NULL, 0L) == 0 && pages > 0 && size == sizeof(pages)); // sysctlbyname
  return 0;
}

static uint64_t to_ticks(uint64_t millis) {
  mach_timebase_info_data_t base;
  mach_timebase_info(&base);
  return millis * 1000000 * base.denom / base.numer;
}

static semaphore_t ready, all;
static int woken;

static void *wait_for_all(void *unused) {
  semaphore_signal(ready);
  if (semaphore_wait(all) == KERN_SUCCESS) {
    __sync_fetch_and_add(&woken, 1);
  }
  return NULL;
}

int mach_traps(void) {
  mach_port_t self = mach_task_self();
  uint64_t start = mach_absolute_time();
  CHECK(mach_wait_until(start + to_ticks(20)) == KERN_SUCCESS && mach_absolute_time() - start >= to_ticks(20));
  CHECK(mach_wait_until(5) == KERN_SUCCESS);
  swtch();
  clock_serv_t clock;
  CHECK(host_get_clock_service(mach_host_self(), SYSTEM_CLOCK, &clock) == KERN_SUCCESS);
  mach_timespec_t time = {0, 10000000}, wake_time = {0, 0}, short_time = {0, 1000000};
  start = mach_absolute_time();
  CHECK(clock_sleep(clock, TIME_RELATIVE, time, &wake_time) == KERN_SUCCESS && wake_time.tv_sec > 0 && mach_absolute_time() - start >= to_ticks(10));

  semaphore_t empty, full;
  semaphore_create(self, &empty, SYNC_POLICY_FIFO, 0);
  semaphore_create(self, &full, SYNC_POLICY_FIFO, 1);
  CHECK(semaphore_signal_all(empty) == KERN_SUCCESS && semaphore_timedwait(empty, short_time) == KERN_OPERATION_TIMED_OUT);
  CHECK(semaphore_wait_signal(full, empty) == KERN_SUCCESS && semaphore_timedwait(empty, short_time) == KERN_SUCCESS);
  CHECK(semaphore_timedwait_signal(empty, full, short_time) == KERN_OPERATION_TIMED_OUT && semaphore_timedwait(full, short_time) == KERN_SUCCESS);
  CHECK(semaphore_signal_all(12345) == KERN_INVALID_NAME);

  semaphore_create(self, &ready, SYNC_POLICY_FIFO, 0);
  semaphore_create(self, &all, SYNC_POLICY_FIFO, 0);
  woken = 0;
  pthread_t threads[3];
  for (int i = 0; i < 3; i++) {
    CHECK(pthread_create(&threads[i], NULL, wait_for_all, NULL) == 0);
  }
  for (int i = 0; i < 3; i++) {
    semaphore_wait(ready);
  }
  usleep(20000); // until the last one waits
  CHECK(semaphore_signal_all(all) == KERN_SUCCESS);
  for (int i = 0; i < 3; i++) {
    CHECK(pthread_join(threads[i], NULL) == 0);
  }
  CHECK(woken == 3 && semaphore_timedwait(all, short_time) == KERN_OPERATION_TIMED_OUT);

  int pid = 0;
  mach_port_t task = 1;
  CHECK(pid_for_task(self, &pid) == KERN_SUCCESS && pid == getpid());
  CHECK(pid_for_task(12345, &pid) == KERN_FAILURE && pid == -1);
  CHECK(task_for_pid(self, UNKNOWN_PID, &task) == KERN_FAILURE && task == MACH_PORT_NULL);
  CHECK(task_name_for_pid(self, getpid(), &task) == KERN_SUCCESS && task != MACH_PORT_NULL && task != self);
  CHECK(pid_for_task(task, &pid) == KERN_SUCCESS && pid == getpid());
  mach_port_type_t type = 0;
  CHECK(mach_port_type(self, empty, &type) == KERN_SUCCESS && (type & MACH_PORT_TYPE_SEND));
  CHECK(mach_port_type(self, 12345, &type) == KERN_INVALID_NAME);
  return 0;
}

int own_task(void) {
  mach_port_t task = MACH_PORT_NULL;
  CHECK(task_for_pid(mach_task_self(), getpid(), &task) == KERN_SUCCESS && task == mach_task_self());
  return 0;
}

// None of them ends before its time, which a wait in milliseconds would do that rounds down
int short_waits(void) {
  pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
  struct timespec time = {0, 1500000};
  mach_timespec_t mach_time = {0, 1500000};
  semaphore_t empty;
  semaphore_create(mach_task_self(), &empty, SYNC_POLICY_FIFO, 0);
  int queue = kqueue();
  struct kevent event;
  pthread_mutex_lock(&mutex);
  for (int i = 0; i < 5; i++) {
    uint64_t start = mach_absolute_time();
    CHECK(semaphore_timedwait(empty, mach_time) == KERN_OPERATION_TIMED_OUT && mach_absolute_time() - start >= to_ticks(3) / 2);
    start = mach_absolute_time();
    CHECK(nanosleep(&time, NULL) == 0 && mach_absolute_time() - start >= to_ticks(3) / 2);
    start = mach_absolute_time();
    CHECK(pthread_cond_timedwait_relative_np(&condition, &mutex, &time) == ETIMEDOUT && mach_absolute_time() - start >= to_ticks(3) / 2);
    start = mach_absolute_time();
    CHECK(kevent(queue, NULL, 0, &event, 1, &time) == 0 && mach_absolute_time() - start >= to_ticks(3) / 2);
    start = mach_absolute_time();
    struct timeval duration = {0, 1500};
    CHECK(select(0, NULL, NULL, NULL, &duration) == 0 && mach_absolute_time() - start >= to_ticks(3) / 2);
  }
  pthread_mutex_unlock(&mutex);
  semaphore_destroy(mach_task_self(), empty);
  return close(queue);
}

// The calls for files, on what is none
static int no_file(int fd) {
  char path[PATH_MAX];
  struct statfs file_system;
  struct attrlist attributes = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_OBJTYPE};
  int32_t values[4];
  FAILS(EBADF, fcntl(fd, F_GETPATH, path));
  FAILS(EBADF, fcntl(fd, F_FULLFSYNC));
  FAILS(EBADF, fcntl(fd, F_NOCACHE, 1));
  FAILS(EINVAL, fstatfs(fd, &file_system));
  FAILS(EINVAL, fchmod(fd, 0600));
  FAILS(EINVAL, ftruncate(fd, 0));
  FAILS(EINVAL, fsync(fd));
  FAILS(EINVAL, futimes(fd, NULL));
  FAILS(EINVAL, fgetattrlist(fd, &attributes, values, sizeof(values), 0));
  FAILS(EINVAL, fsetattrlist(fd, &attributes, values, 4, 0));
  FAILS(ESPIPE, lseek(fd, 0, SEEK_CUR));
  CHECK(mmap(NULL, 10, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == EINVAL);
  return 0;
}

int descriptors_without_files(void) {
  int queue = kqueue(), pipes[2], pair[2];
  CHECK(pipe(pipes) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  RUN(no_file(queue));
  RUN(no_file(pipes[0]));
  RUN(no_file(pair[0]));
  struct stat status;
  char data[1] = {0};
  CHECK(fstat(queue, &status) == 0 && status.st_mode == S_IFIFO && status.st_nlink == 0 && status.st_ino == 0 && status.st_dev == 0 && status.st_uid == 0 && status.st_size == 0);
  CHECK(fcntl(queue, F_GETFL) == O_RDWR);
  FAILS(ENOTTY, fcntl(queue, F_SETFL, O_NONBLOCK));
  FAILS(ENXIO, read(queue, data, 1));
  FAILS(ENXIO, write(queue, data, 1));
  struct kevent event;
  EV_SET(&event, pipes[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
  CHECK(kevent(queue, &event, 1, NULL, 0, NULL) == 0 && write(pipes[1], data, 1) == 1);
  CHECK(fstat(queue, &status) == 0 && status.st_size == 1 && status.st_blksize == sizeof(event));

  sem_unlink("/unidbg.semaphore");
  int fd = (int) syscall(SYS_sem_open, "/unidbg.semaphore", O_CREAT, 0600, 1);
  CHECK(fd > 0);
  RUN(no_file(fd));
  FAILS(EBADF, fstat(fd, &status));
  FAILS(ENOTTY, fcntl(fd, F_SETFL, O_NONBLOCK));
  FAILS(ENXIO, read(fd, data, 1));
  FAILS(EBADF, write(fd, data, 1));
  CHECK(sem_unlink("/unidbg.semaphore") == 0);
  return close(fd) | close(queue) | close(pipes[0]) | close(pipes[1]) | close(pair[0]) | close(pair[1]);
}

static int system_signals;

static void on_system_signal(int signum) {
  system_signals++;
}

// A number that no call has, and pointers to no memory.
int wrong_calls(void) {
  system_signals = 0;
  signal(SIGSYS, on_system_signal);
  FAILS(ENOSYS, syscall(9999));
  CHECK(system_signals == 1);
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
  CHECK(write(fd, "x", 1) == 1 && lseek(fd, 0, SEEK_SET) == 0);
  struct stat *nowhere = (struct stat *) 0x1000;
  FAILS(EFAULT, fstat(fd, nowhere));
  FAILS(EFAULT, stat((const char *) nowhere, nowhere));
  FAILS(EFAULT, read(fd, nowhere, 1));
  FAILS(EFAULT, write(fd, nowhere, 1));
  int value = 0;
  socklen_t size = sizeof(value);
  int sockets[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  FAILS(ENOPROTOOPT, getsockopt(sockets[0], SOL_SOCKET, 0x7777, &value, &size));
  close(sockets[0]);
  close(sockets[1]);
  close(fd);
  return unlink(PATH);
}

static int ends[2], cleanups;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static bool enabled;

static void clean_up(void *held) {
  cleanups++;
  if (held) {
    pthread_mutex_unlock(held);
  }
}

static void *wait_to_read(void *unused) {
  char c;
  pthread_cleanup_push(clean_up, NULL);
  read(ends[0], &c, 1);
  pthread_cleanup_pop(0);
  return NULL;
}

static void *wait_for_condition(void *unused) {
  pthread_mutex_lock(&mutex);
  pthread_cleanup_push(clean_up, &mutex);
  pthread_cond_wait(&condition, &mutex);
  pthread_cleanup_pop(0);
  pthread_mutex_unlock(&mutex);
  return NULL;
}

static void *wait_to_sleep(void *unused) {
  pthread_cleanup_push(clean_up, NULL);
  sleep(100);
  pthread_cleanup_pop(0);
  return NULL;
}

static void *wait_for_semaphore(void *unused) {
  pthread_cleanup_push(clean_up, NULL);
  sem_wait(semaphore);
  pthread_cleanup_pop(0);
  return NULL;
}

// Not while that is disabled. After that only this ends the thread, here as on macOS: no call that waits does.
static void *wait_until_enabled(void *unused) {
  int state;
  char c;
  pthread_cleanup_push(clean_up, NULL);
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state);
  read(ends[0], &c, 1);
  enabled = c == 'x' && state == PTHREAD_CANCEL_ENABLE;
  pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
  pthread_testcancel();
  pthread_cleanup_pop(0);
  return NULL;
}

static int cancel(void *(*function)(void *), bool goes_on) {
  int count = cleanups;
  pthread_t thread;
  void *result = NULL;
  CHECK(pthread_create(&thread, NULL, function, NULL) == 0);
  usleep(20000);
  CHECK(pthread_cancel(thread) == 0);
  if (goes_on) {
    usleep(20000);
    CHECK(cleanups == count && write(ends[1], "x", 1) == 1);
  }
  CHECK(pthread_join(thread, &result) == 0 && result == PTHREAD_CANCELED && cleanups == count + 1);
  return 0;
}

int cancelled_threads(void) {
  CHECK(pipe(ends) == 0);
  RUN(cancel(wait_to_read, false));
  RUN(cancel(wait_for_condition, false));
  CHECK(pthread_mutex_trylock(&mutex) == 0 && pthread_mutex_unlock(&mutex) == 0);
  RUN(cancel(wait_to_sleep, false));
  CHECK((semaphore = sem_open("/unidbg.cancel", O_CREAT, 0600, 0)) != SEM_FAILED && sem_unlink("/unidbg.cancel") == 0);
  RUN(cancel(wait_for_semaphore, false));
  RUN(cancel(wait_until_enabled, true));
  CHECK(enabled && sem_close(semaphore) == 0);
  close(ends[0]);
  close(ends[1]);
  return 0;
}

#define LARGE 100000

static void *read_slowly(void *socket) {
  long count = 0, got;
  while (count < LARGE && (got = read(*(int *) socket, buffer + count, 1000)) > 0) {
    count += got;
  }
  return (void *) count;
}

// A socket takes what it has room for. The call waits for more of it unless it must not.
int sent_files(void) {
  int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600), sockets[2], unread = 0;
  for (int i = 0; i < LARGE; i++) {
    data[i] = i % 251;
  }
  CHECK(write(fd, data, LARGE) == LARGE && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  pthread_t thread;
  void *count;
  CHECK(pthread_create(&thread, NULL, read_slowly, &sockets[1]) == 0);
  off_t length = 0;
  CHECK(sendfile(fd, sockets[0], 0, &length, NULL, 0) == 0 && length == LARGE);
  CHECK(pthread_join(thread, &count) == 0 && (long) count == LARGE && !memcmp(data, buffer, LARGE));
  CHECK(fcntl(sockets[0], F_SETFL, O_NONBLOCK) == 0);
  length = 0;
  FAILS(EAGAIN, sendfile(fd, sockets[0], 0, &length, NULL, 0));
  CHECK(length > 0 && length < LARGE && ioctl(sockets[1], FIONREAD, &unread) == 0 && unread == length);
  close(sockets[0]);
  close(sockets[1]);
  close(fd);
  return unlink(PATH);
}

#ifdef MAIN
#define SHOW(function) printf("%s %d\n", #function, function())

int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  SHOW(priorities);
  SHOW(memory_calls);
  SHOW(purgable_memory);
  SHOW(no_processes);
  SHOW(interval_timer);
  SHOW(named_semaphores);
  SHOW(asynchronous_files);
  SHOW(file_calls);
  SHOW(newer_file_calls);
  SHOW(mach_traps);
  SHOW(short_waits);
  SHOW(descriptors_without_files);
  SHOW(cancelled_threads);
  SHOW(sent_files);
  return 0;
}
#endif
