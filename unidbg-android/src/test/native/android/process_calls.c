// What a process asks the kernel about itself, and what it may do with its memory. Every function gives a number whose digits
// tell what happened; ProcessCallsTest expects what Linux gives root, for which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>

// 32-bit code has calls for ids of 16 bits by the same names
#ifdef __arm__
#define CALL(name) __NR_##name##32
#else
#define CALL(name) __NR_##name
#endif

#define NOBODY 999999 // the id of no process

// Whether a call failed with this errno.
static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

static int has_uids(unsigned int real, unsigned int effective, unsigned int saved) {
  unsigned int ids[3];
  return syscall(CALL(getresuid), &ids[0], &ids[1], &ids[2]) == 0 && ids[0] == real && ids[1] == effective && ids[2] == saved
      && syscall(CALL(getuid)) == real && syscall(CALL(geteuid)) == effective;
}

static int has_gids(unsigned int real, unsigned int effective, unsigned int saved) {
  unsigned int ids[3];
  return syscall(CALL(getresgid), &ids[0], &ids[1], &ids[2]) == 0 && ids[0] == real && ids[1] == effective && ids[2] == saved
      && syscall(CALL(getgid)) == real && syscall(CALL(getegid)) == effective;
}

// Root may be anybody, and somebody else only who it was.
int user_ids() {
  int result = has_uids(0, 0, 0);
  result = result * 10 + (syscall(CALL(setresuid), -1, 1000, -1) == 0 && has_uids(0, 1000, 0) && failed(syscall(CALL(setresuid), -1, 5, -1), EPERM));
  result = result * 10 + (syscall(CALL(setresuid), -1, 0, -1) == 0 && has_uids(0, 0, 0));
  result = result * 10 + (syscall(CALL(setreuid), 1000, -1) == 0 && has_uids(1000, 0, 0) && syscall(CALL(setreuid), 0, -1) == 0 && has_uids(0, 0, 0));
  // the id for files goes with the effective one, and the call gives the former one, whether it changed or not
  return result * 10 + (syscall(CALL(setfsuid), 7) == 0 && syscall(CALL(setfsuid), -1) == 7 && syscall(CALL(setresuid), -1, 0, -1) == 0 && syscall(CALL(setfsuid), -1) == 0);
}

int group_ids() {
  int result = has_gids(0, 0, 0);
  result = result * 10 + (syscall(CALL(setregid), -1, 20) == 0 && has_gids(0, 20, 20) && syscall(CALL(setresgid), 30, 40, 50) == 0 && has_gids(30, 40, 50));
  result = result * 10 + (syscall(CALL(setfsgid), 9) == 40 && syscall(CALL(setfsgid), 40) == 9 && syscall(CALL(setgid), 0) == 0 && has_gids(0, 0, 0));
  unsigned int groups[4] = {3003, 9997, 20042, 0};
  result = result * 10 + (syscall(CALL(setgroups), 3, groups) == 0 && syscall(CALL(getgroups), 0, NULL) == 3 && failed(syscall(CALL(getgroups), 2, groups), EINVAL));
  memset(groups, 0, sizeof(groups));
  result = result * 10 + (syscall(CALL(getgroups), 4, groups) == 3 && groups[0] == 3003 && groups[1] == 9997 && groups[2] == 20042 && groups[3] == 0);
  return result * 10 + (syscall(CALL(setgroups), 0, NULL) == 0 && syscall(CALL(getgroups), 4, groups) == 0);
}

// The kernel keeps the ids for each thread, the C library makes them those of the process.
static void *leave_root(void *arg) {
  int *result = arg;
  *result = syscall(CALL(setgid), 1000) == 0 && has_gids(1000, 1000, 1000) && syscall(CALL(setuid), 1000) == 0 && has_uids(1000, 1000, 1000);
  unsigned int group = 1;
  *result = *result * 10 + (failed(syscall(CALL(setuid), 0), EPERM) && failed(syscall(CALL(setgid), 0), EPERM) && failed(syscall(CALL(setgroups), 1, &group), EPERM));
  *result = *result * 10 + (failed(syscall(CALL(setreuid), 0, 0), EPERM) && failed(syscall(CALL(setregid), -1, 0), EPERM) && failed(syscall(CALL(setresgid), 0, -1, -1), EPERM)
      && syscall(CALL(setfsuid), 0) == 1000 && syscall(CALL(setfsuid), 0) == 1000);
  *result = *result * 10 + (syscall(CALL(setuid), 1000) == 0 && syscall(CALL(setreuid), 1000, 1000) == 0 && has_uids(1000, 1000, 1000));
  return NULL;
}

int stop_being_root() {
  pthread_t thread;
  int result = 0;
  pthread_create(&thread, NULL, leave_root, &result);
  pthread_join(thread, NULL);
  return result;
}

// A process is in the group and in the session of its parent, until it makes its own.
int sessions() {
  int pid = getpid(), parent = getppid(), group = syscall(__NR_getpgid, parent);
  int result = parent > 0 && parent != pid && group > 0 && group != pid && syscall(__NR_getpgid, 0) == group && syscall(__NR_getpgid, pid) == group
      && syscall(__NR_getsid, 0) == syscall(__NR_getsid, parent) && syscall(__NR_getsid, pid) == syscall(__NR_getsid, 0);
  result = result * 10 + (failed(syscall(__NR_getpgid, NOBODY), ESRCH) && failed(syscall(__NR_getsid, NOBODY), ESRCH) && failed(syscall(__NR_setpgid, NOBODY, 0), ESRCH));
  result = result * 10 + (syscall(__NR_setpgid, 0, 0) == 0 && syscall(__NR_getpgid, 0) == pid && failed(syscall(__NR_setsid), EPERM));
  result = result * 10 + (syscall(__NR_setpgid, pid, group) == 0 && syscall(__NR_getpgid, 0) == group && failed(syscall(__NR_setpgid, 0, NOBODY), EPERM) && failed(syscall(__NR_setpgid, 0, -1), EINVAL));
  result = result * 10 + (syscall(__NR_setsid) == pid && syscall(__NR_getsid, 0) == pid && syscall(__NR_getpgid, 0) == pid);
  // the leader of a session stays where it is
  return result * 10 + (failed(syscall(__NR_setsid), EPERM) && failed(syscall(__NR_setpgid, 0, group), EPERM));
}

struct limit64 { uint64_t current, maximum; };
#define LIMIT_CPU 0
#define LIMIT_STACK 3
#define LIMIT_NOFILE 7
#define LIMITS 16
#define UNLIMITED (~0ULL)

static int set_limit(int pid, int resource, uint64_t current, uint64_t maximum) {
  struct limit64 limit = {current, maximum};
  return syscall(__NR_prlimit64, pid, resource, &limit, NULL);
}

static int has_limit(int resource, uint64_t current, uint64_t maximum) {
  struct limit64 limit;
  long words[2];
#ifdef __arm__
  int result = syscall(__NR_ugetrlimit, resource, words);
#else
  int result = syscall(__NR_getrlimit, resource, words);
#endif
  return result == 0 && words[0] == (long) current && words[1] == (long) maximum
      && syscall(__NR_prlimit64, 0, resource, NULL, &limit) == 0 && limit.current == current && limit.maximum == maximum;
}

int limits() {
  struct limit64 files, stack, limit;
  int result = has_limit(LIMIT_CPU, UNLIMITED, UNLIMITED);
  result = result * 10 + (syscall(__NR_prlimit64, 0, LIMIT_STACK, NULL, &stack) == 0 && stack.current >= 0x100000 && stack.current <= stack.maximum);
  syscall(__NR_prlimit64, 0, LIMIT_NOFILE, NULL, &files);
  result = result * 10 + (files.current >= 1024 && set_limit(getpid(), LIMIT_NOFILE, 512, files.maximum) == 0 && has_limit(LIMIT_NOFILE, 512, files.maximum));
  long words[2] = {600, (long) files.maximum};
  result = result * 10 + (syscall(__NR_setrlimit, LIMIT_NOFILE, words) == 0 && has_limit(LIMIT_NOFILE, 600, files.maximum));
  // both at once: the former ones and the new ones
  result = result * 10 + (syscall(__NR_prlimit64, 0, LIMIT_NOFILE, &files, &limit) == 0 && limit.current == 600 && has_limit(LIMIT_NOFILE, files.current, files.maximum));
  result = result * 10 + (failed(set_limit(0, LIMIT_NOFILE, files.maximum + 1, files.maximum), EINVAL) && failed(set_limit(0, LIMITS, 1, 1), EINVAL));
  return result * 10 + (failed(set_limit(NOBODY, LIMIT_NOFILE, 1, 1), ESRCH));
}

struct usage { struct timeval user, system; long values[14]; };

static volatile unsigned int spun;

static int64_t micros(struct timeval time) {
  return time.tv_sec * 1000000LL + time.tv_usec;
}

int usage() {
  struct usage before, usage, thread, children;
  int result = syscall(__NR_getrusage, 0, &before) == 0 && syscall(__NR_getrusage, 1, &thread) == 0 && syscall(__NR_getrusage, -1, &children) == 0;
  long clocks[4], clocks2[4]; // of the user, the system and those of the children
  long ticks = syscall(__NR_times, clocks);
  for (int i = 0; i < 3000000; i++) spun += i;
  usleep(30000);
  long ticks2 = syscall(__NR_times, clocks2);
  syscall(__NR_getrusage, 0, &usage);
  result = result * 10 + (micros(usage.user) + micros(usage.system) > micros(before.user) + micros(before.system) && micros(usage.user) + micros(usage.system) < 100000000);
  result = result * 10 + (micros(children.user) == 0 && children.values[0] == 0 && usage.values[0] > 0); // ru_maxrss
  result = result * 10 + (ticks > 0 && ticks2 - ticks >= 3 && ticks2 - ticks < 1000 && clocks2[0] >= clocks[0] && clocks2[2] == 0 && clocks2[3] == 0);
  return result * 10 + (failed(syscall(__NR_getrusage, 5, &usage), EINVAL) && syscall(__NR_times, NULL) >= ticks2);
}

#define COARSE 6 // CLOCK_MONOTONIC_COARSE

int clocks() {
  struct timespec time = {5, 5};
  int result = syscall(__NR_clock_getres, CLOCK_MONOTONIC, &time) == 0 && time.tv_sec == 0 && time.tv_nsec == 1;
  result = result * 10 + (syscall(__NR_clock_getres, CLOCK_REALTIME, NULL) == 0 && syscall(__NR_clock_getres, CLOCK_PROCESS_CPUTIME_ID, &time) == 0 && time.tv_nsec == 1);
  result = result * 10 + (syscall(__NR_clock_getres, COARSE, &time) == 0 && time.tv_sec == 0 && time.tv_nsec >= 1000000 && time.tv_nsec <= 10000000);
  return result * 10 + failed(syscall(__NR_clock_getres, 100, &time), EINVAL);
}

int scheduling() {
  int parameter = 0;
  struct timespec time = {5, -5};
  // of SCHED_OTHER, SCHED_FIFO, SCHED_RR and SCHED_IDLE
  int result = syscall(__NR_sched_get_priority_max, 0) == 0 && syscall(__NR_sched_get_priority_max, 1) == 99 && syscall(__NR_sched_get_priority_max, 2) == 99 && syscall(__NR_sched_get_priority_max, 5) == 0;
  result = result * 10 + (syscall(__NR_sched_get_priority_min, 0) == 0 && syscall(__NR_sched_get_priority_min, 1) == 1 && syscall(__NR_sched_get_priority_min, 2) == 1 && syscall(__NR_sched_get_priority_min, 5) == 0);
  result = result * 10 + (failed(syscall(__NR_sched_get_priority_max, 20), EINVAL) && failed(syscall(__NR_sched_get_priority_min, -1), EINVAL));
  result = result * 10 + (syscall(__NR_sched_setparam, 0, &parameter) == 0 && syscall(__NR_sched_getparam, 0, &parameter) == 0 && parameter == 0 && syscall(__NR_sched_getscheduler, 0) == 0);
  parameter = 5;
  result = result * 10 + (failed(syscall(__NR_sched_setparam, 0, &parameter), EINVAL) && failed(syscall(__NR_sched_setparam, NOBODY, &parameter), ESRCH));
  return result * 10 + (syscall(__NR_sched_rr_get_interval, 0, &time) == 0 && time.tv_sec == 0 && time.tv_nsec >= 0 && time.tv_nsec < 1000000000 && failed(syscall(__NR_sched_rr_get_interval, NOBODY, &time), ESRCH));
}

static void *get_nice(void *arg) {
  *(int *) arg = syscall(__NR_getpriority, 0, 0) * 100 + syscall(__NR_setpriority, 0, 0, 100) * 10 + syscall(__NR_getpriority, 0, 0);
  return NULL;
}

// The kernel gives 20 less the nice value, for it not to be negative.
int nice_values() {
  int result = syscall(__NR_getpriority, 0, 0) == 20 && syscall(__NR_getpriority, 0, getpid()) == 20;
  result = result * 10 + (syscall(__NR_setpriority, 0, 0, 3) == 0 && syscall(__NR_getpriority, 0, 0) == 17 && syscall(__NR_getpriority, 0, syscall(__NR_gettid)) == 17);
  // a thread has the one of who made it, and one of its own from then on
  pthread_t thread;
  int value = 0;
  pthread_create(&thread, NULL, get_nice, &value);
  pthread_join(thread, NULL);
  result = result * 10 + (value == 1701 && syscall(__NR_getpriority, 0, 0) == 17);
  return result * 10 + (failed(syscall(__NR_getpriority, 0, NOBODY), ESRCH) && failed(syscall(__NR_setpriority, 0, NOBODY, 1), ESRCH) && failed(syscall(__NR_getpriority, 9, 0), EINVAL));
}

#define PAGES 3
#define UNMAPPED ((void *) 0x10) // an address that no process has

int resident_memory() {
  size_t page = getpagesize();
  char *memory = mmap(NULL, page * PAGES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  unsigned char pages[PAGES + 1] = {8, 8, 8, 8};
  memset(memory, 1, page * PAGES);
  int result = syscall(__NR_mincore, memory, page * PAGES - 1, pages) == 0 && (pages[0] & pages[1] & pages[2] & 1) == 1 && pages[3] == 8;
  result = result * 10 + (failed(syscall(__NR_mincore, memory + 1, page, pages), EINVAL));
  munmap(memory + page, page);
  result = result * 10 + (failed(syscall(__NR_mincore, memory, page * PAGES, pages), ENOMEM) && syscall(__NR_mincore, memory, page, pages) == 0);
  result = result * 10 + (syscall(__NR_mlock, memory, page) == 0 && syscall(__NR_munlock, memory, page) == 0);
  result = result * 10 + (failed(syscall(__NR_mlock, memory, page * 2), ENOMEM) && failed(syscall(__NR_munlock, memory + page, page), ENOMEM));
  return result * 10 + (failed(syscall(__NR_mlockall, 0), EINVAL) && syscall(__NR_munlockall) == 0);
}

int memory_advice() {
  size_t page = getpagesize();
  char *memory = mmap(NULL, page * PAGES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  memset(memory, 1, page * PAGES);
  // MADV_NORMAL to MADV_WILLNEED, MADV_DONTFORK, MADV_DOFORK, MADV_DONTDUMP and MADV_DODUMP
  int harmless[] = {0, 1, 2, 3, 10, 11, 16, 17}, result = 1;
  for (int i = 0; i < 8; i++) result &= syscall(__NR_madvise, memory, page * PAGES, harmless[i]) == 0;
  result = result * 10 + (memory[0] == 1 && syscall(__NR_madvise, memory, page, 4) == 0 && memory[0] == 0 && memory[page] == 1); // MADV_DONTNEED
  result = result * 10 + (failed(syscall(__NR_madvise, memory, page, 99), EINVAL) && failed(syscall(__NR_madvise, memory + 1, page, 0), EINVAL) && syscall(__NR_madvise, memory, 0, 0) == 0);
  munmap(memory + page, page);
  // what is mapped has it all the same
  return result * 10 + (failed(syscall(__NR_madvise, memory, page * PAGES, 4), ENOMEM) && memory[page * 2] == 0 && failed(syscall(__NR_madvise, NULL, page, 4), ENOMEM));
}

int process_memory() {
  size_t page = getpagesize();
  char *memory = mmap(NULL, page * PAGES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int pid = getpid();
  char first[4] = "", second[16] = "", text[] = "unidbg reads itself";
  struct iovec local[2] = {{first, 3}, {second, 10}}, remote[2] = {{text, 5}, {text + 7, 8}};
  int result = syscall(__NR_process_vm_readv, pid, local, 2UL, remote, 2UL, 0UL) == 13 && memcmp(first, "uni", 3) == 0 && memcmp(second, "dbreads it", 10) == 0;
  struct iovec all = {memory, 5}, from = {text, 5};
  result = result * 10 + (syscall(__NR_process_vm_writev, pid, &from, 1UL, &all, 1UL, 0UL) == 5 && memcmp(memory, "unidb", 5) == 0);
  // it reads as far as there is memory
  struct iovec bad[2] = {{text, 4}, {UNMAPPED, 4}};
  result = result * 10 + (syscall(__NR_process_vm_readv, pid, local, 2UL, bad, 2UL, 0UL) == 4 && failed(syscall(__NR_process_vm_readv, pid, local, 2UL, bad + 1, 1UL, 0UL), EFAULT));
  mprotect(memory, page, PROT_NONE);
  result = result * 10 + (failed(syscall(__NR_process_vm_readv, pid, local, 1UL, &all, 1UL, 0UL), EFAULT));
  mprotect(memory, page, PROT_READ);
  result = result * 10 + (syscall(__NR_process_vm_readv, pid, local, 1UL, &all, 1UL, 0UL) == 3 && failed(syscall(__NR_process_vm_writev, pid, &from, 1UL, &all, 1UL, 0UL), EFAULT));
  result = result * 10 + (syscall(__NR_process_vm_readv, pid, local, 0UL, remote, 2UL, 0UL) == 0 && failed(syscall(__NR_process_vm_readv, pid, local, 2UL, remote, 2UL, 1UL), EINVAL));
  return result * 10 + failed(syscall(__NR_process_vm_readv, NOBODY, local, 2UL, remote, 2UL, 0UL), ESRCH);
}

int kernel_names() {
  struct utsname names;
  char line[512] = "", start[100];
  int result = syscall(__NR_uname, &names) == 0 && strcmp(names.sysname, "Linux") == 0 && names.nodename[0] != 0 && names.domainname[0] != 0;
#ifdef __arm__
  result = result * 10 + (strcmp(names.machine, "armv7l") == 0 || strcmp(names.machine, "armv8l") == 0);
#else
  result = result * 10 + (strcmp(names.machine, "aarch64") == 0);
#endif
  // the same as in the file
  int fd = open("/proc/version", O_RDONLY);
  int size = read(fd, line, sizeof(line) - 1);
  snprintf(start, sizeof(start), "Linux version %s (", names.release);
  result = result * 10 + (size > 0 && line[size - 1] == '\n' && strncmp(line, start, strlen(start)) == 0);
  size_t length = strlen(names.version);
  return result * 10 + (names.version[0] == '#' && size > (int) length && strncmp(line + size - 1 - length, names.version, length) == 0);
}

int system_information() {
  struct sysinfo info;
  memset(&info, 0xff, sizeof(info));
  int result = syscall(__NR_sysinfo, &info) == 0 && info.uptime > 0 && info.procs > 0;
  uint64_t total = (uint64_t) info.totalram * info.mem_unit, free = (uint64_t) info.freeram * info.mem_unit;
  return result * 10 + (info.mem_unit > 0 && total > 0x10000000 && free > 0 && free < total);
}

// A pointer to nothing makes the call fail, by which programs also find out whether there is memory.
int process_options() {
  int value = -1;
  int result = prctl(PR_SET_PDEATHSIG, SIGTERM) == 0 && prctl(PR_GET_PDEATHSIG, &value) == 0 && value == SIGTERM && failed(prctl(PR_SET_PDEATHSIG, 100), EINVAL);
  result = result * 10 + (prctl(PR_SET_DUMPABLE, 1) == 0 && prctl(PR_GET_DUMPABLE) == 1 && prctl(PR_SET_DUMPABLE, 0) == 0 && prctl(PR_GET_DUMPABLE) == 0 && failed(prctl(PR_SET_DUMPABLE, 3), EINVAL));
  result = result * 10 + (prctl(PR_GET_KEEPCAPS) == 0 && prctl(PR_SET_KEEPCAPS, 1) == 0 && prctl(PR_GET_KEEPCAPS) == 1);
  result = result * 10 + (prctl(PR_GET_TIMERSLACK) == 50000 && prctl(PR_SET_TIMERSLACK, 1000) == 0 && prctl(PR_GET_TIMERSLACK) == 1000);
  result = result * 10 + (prctl(PR_CAPBSET_READ, 0) == 1 && prctl(PR_CAPBSET_DROP, 0) == 0 && prctl(PR_CAPBSET_READ, 0) == 0 && failed(prctl(PR_CAPBSET_READ, 63), EINVAL));
  result = result * 10 + (prctl(37 /* PR_GET_CHILD_SUBREAPER */, &value) == 0 && value == 0 && prctl(36, 1) == 0 && prctl(37, &value) == 0 && value == 1);
  result = result * 10 + (prctl(39 /* PR_GET_NO_NEW_PRIVS */, 0, 0, 0, 0) == 0 && failed(prctl(38, 0, 0, 0, 0), EINVAL) && prctl(38, 1, 0, 0, 0) == 0 && prctl(39, 0, 0, 0, 0) == 1);
  return result * 10 + failed(prctl(12345, 0, 0, 0, 0), EINVAL);
}

static int is_mapped(char *address) {
  unsigned char page;
  return mincore(address, 1, &page) == 0;
}

// What mremap does with a mapping that shrinks, grows where it is, or moves.
int moving_memory() {
  size_t size = sysconf(_SC_PAGESIZE);
  char *area = mmap(NULL, 16 * size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  munmap(area + 4 * size, 12 * size);
  area[0] = 1;
  area[size] = 2;
  int result = mremap(area, 4 * size, 2 * size, 0) == area && area[size] == 2 && is_mapped(area + size) && !is_mapped(area + 2 * size);
  result = result * 10 + (mremap(area, 2 * size, 3 * size, 0) == area && area[size] == 2 && area[2 * size] == 0 && is_mapped(area + 2 * size) && !is_mapped(area + 3 * size));
  mmap(area + 3 * size, size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  result = result * 10 + (mremap(area, 3 * size, 4 * size, 0) == MAP_FAILED && errno == ENOMEM && area[size] == 2);
  char *moved = mremap(area, 3 * size, 8 * size, MREMAP_MAYMOVE);
  result = result * 10 + (moved != MAP_FAILED && moved != area && moved[0] == 1 && moved[size] == 2 && moved[7 * size] == 0 && !is_mapped(area));
  // the function of older 32-bit libraries does not pass the last argument on
  char *place = mmap(NULL, 4 * size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  result = result * 10 + ((char *) syscall(__NR_mremap, moved, 2 * size, 2 * size, MREMAP_MAYMOVE | MREMAP_FIXED, place + size) == place + size && place[size] == 1 && place[2 * size] == 2 && !is_mapped(moved) && is_mapped(moved + 2 * size));
  return result * 10 + (mremap(place + 1, size, size, MREMAP_MAYMOVE) == MAP_FAILED && errno == EINVAL && mremap(place, size, 0, MREMAP_MAYMOVE) == MAP_FAILED && errno == EINVAL
      && mremap(place, size, size, 64) == MAP_FAILED && errno == EINVAL && mremap(place, size, size, MREMAP_FIXED, area) == MAP_FAILED && errno == EINVAL);
}

// What the C library knows of the thread that main runs on.
int main_thread() {
  pthread_attr_t attributes;
  void *stack;
  size_t size, guard;
  int state;
  clockid_t clock;
  struct timespec time;
  int result = pthread_getattr_np(pthread_self(), &attributes) == 0 && pthread_attr_getstack(&attributes, &stack, &size) == 0 &&
      (char *) &state > (char *) stack && (char *) &state < (char *) stack + size;
  result = result * 10 + (pthread_attr_getdetachstate(&attributes, &state) == 0 && state == PTHREAD_CREATE_JOINABLE);
  result = result * 10 + (pthread_attr_getguardsize(&attributes, &guard) == 0 && guard % sysconf(_SC_PAGESIZE) == 0);
  result = result * 10 + (pthread_kill(pthread_self(), 0) == 0);
  return result * 10 + (pthread_getcpuclockid(pthread_self(), &clock) == 0 && clock_gettime(clock, &time) == 0 && gettid() == getpid());
}

int bad_addresses() {
  int pipes[2];
  char byte = 'x';
  pipe(pipes);
  int result = failed(syscall(__NR_write, pipes[1], UNMAPPED, 1), EFAULT) && syscall(__NR_write, pipes[1], &byte, 1) == 1;
  result = result * 10 + failed(syscall(__NR_openat, AT_FDCWD, UNMAPPED, O_RDONLY), EFAULT);
  result = result * 10 + (failed(syscall(__NR_nanosleep, UNMAPPED, NULL), EFAULT) && failed(syscall(__NR_uname, UNMAPPED), EFAULT));
  result = result * 10 + (failed(syscall(__NR_rt_sigprocmask, SIG_BLOCK, UNMAPPED, NULL, 8), EFAULT) && failed(syscall(__NR_getrusage, 0, UNMAPPED), EFAULT));
  return result * 10 + (failed(syscall(__NR_getcwd, UNMAPPED, 100), EFAULT) && failed(syscall(1000), ENOSYS));
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (fork() == 0) { // the first process of a container is a leader already
    RUN(sessions);
    _exit(0);
  }
  wait(NULL);
  RUN(user_ids); RUN(group_ids); RUN(stop_being_root); RUN(limits); RUN(usage); RUN(clocks); RUN(scheduling); RUN(nice_values);
  RUN(resident_memory); RUN(memory_advice); RUN(process_memory); RUN(kernel_names); RUN(system_information); RUN(process_options); RUN(moving_memory); RUN(main_thread); RUN(bad_addresses);
  return 0;
}
#endif
