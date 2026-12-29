// What the files in /proc tell of the process and of its threads, compared with what the system calls tell. Every function
// gives a number whose digits tell what was right; ProcessFilesTest expects what Linux gives, for which this file is compiled
// with -DMAIN. The functions with app in their names are for an app.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifdef __arm__
#define CALL(name) __NR_##name##32
#else
#define CALL(name) __NR_##name
#endif

static int failed(long result, int expected) {
  return result == -1 && errno == expected;
}

// Reads a file as text, also for the test, and gives its size.
int read_text(const char *path, char *buffer, int size) {
  int fd = open(path, O_RDONLY), length = 0, count;
  while (fd != -1 && (count = read(fd, buffer + length, size - 1 - length)) > 0) {
    length += count;
  }
  buffer[length] = 0;
  close(fd);
  return length;
}

static char status[4096];

static void read_status(int tid) {
  char path[50];
  snprintf(path, sizeof(path), "/proc/self/task/%d/status", tid);
  read_text(tid == 0 ? "/proc/self/status" : path, status, sizeof(status));
}

// What follows the name and a tab, up to the end of the line.
static const char *get(const char *name) {
  static char value[300];
  char start[40];
  snprintf(start, sizeof(start), "\n%s:\t", name);
  const char *line = strstr(status, start);
  if (line == NULL) {
    return "";
  }
  line += strlen(start);
  snprintf(value, sizeof(value), "%.*s", (int) strcspn(line, "\n"), line);
  return value;
}

static int is(const char *name, const char *expected) {
  return strcmp(get(name), expected) == 0;
}

static int is_number(const char *name, long expected) {
  char text[30];
  snprintf(text, sizeof(text), "%ld", expected);
  return is(name, text);
}

static uint64_t mask(const char *name) {
  const char *text = get(name);
  return strlen(text) == 16 ? strtoull(text, NULL, 16) : -1;
}

static uint64_t bit(int signum) {
  return 1ULL << (signum - 1);
}

static int has_ids(const char *name, unsigned int id) {
  char text[60];
  snprintf(text, sizeof(text), "%u\t%u\t%u\t%u", id, id, id, id);
  return is(name, text);
}

static int has_groups() {
  gid_t groups[100];
  int count = getgroups(100, groups);
  char text[300] = "";
  for (int i = 0; i < count; i++) {
    sprintf(text + strlen(text), "%u ", groups[i]);
  }
  return is("Groups", text) || (count == 0 && is("Groups", " "));
}

int process_status() {
  prctl(PR_SET_NAME, "a\\b\nc");
  read_status(0);
  int result = strncmp(status, "Name:\ta\\\\b\\nc\n", 14) == 0 && is("State", "R (running)");
  result = result * 10 + (is_number("Tgid", getpid()) && is_number("Pid", getpid()) && is_number("PPid", getppid()) && is("TracerPid", "0"));
  result = result * 10 + (has_ids("Uid", getuid()) && has_ids("Gid", getgid()) && has_groups());
  int fd = open("/proc/self/status", O_RDONLY), high = fcntl(fd, F_DUPFD, 200);
  read_status(0);
  result = result * 10 + (is("FDSize", "256") && high >= 200);
  close(fd);
  close(high);
  unsigned long cpus = 0;
  syscall(__NR_sched_getaffinity, 0, sizeof(cpus), &cpus);
  result = result * 10 + (strtoul(get("Cpus_allowed"), NULL, 16) == cpus && strncmp(get("Cpus_allowed_list"), "0-", 2) == 0);
  return result * 10 + (atoi(get("Threads")) >= 1 && status[strlen(status) - 1] == '\n' && strstr(status, "\n\n") == NULL);
}

static void handle(int signum) {
}

int signal_status() {
  sigset_t blocked;
  uint64_t old = 0;
  sigemptyset(&blocked);
  sigaddset(&blocked, SIGUSR2);
  sigaddset(&blocked, SIGTERM);
  sigprocmask(SIG_BLOCK, &blocked, NULL);
  syscall(__NR_rt_sigprocmask, SIG_BLOCK, NULL, &old, 8);
  signal(SIGUSR2, handle);
  signal(SIGURG, SIG_IGN);
  read_status(0);
  int result = mask("SigBlk") == old && (old & bit(SIGUSR2)) != 0;
  result = result * 10 + ((mask("SigCgt") & bit(SIGUSR2)) != 0 && (mask("SigIgn") & bit(SIGURG)) != 0 && (mask("SigIgn") & bit(SIGUSR2)) == 0);
  result = result * 10 + (mask("SigPnd") == 0 && mask("ShdPnd") == 0 && strchr(get("SigQ"), '/') != NULL);
  int queued = atoi(get("SigQ")); // of all processes of the user
  syscall(__NR_tgkill, getpid(), gettid(), SIGUSR2);
  kill(getpid(), SIGTERM);
  read_status(0);
  result = result * 10 + (mask("SigPnd") == bit(SIGUSR2) && mask("ShdPnd") == bit(SIGTERM) && atoi(get("SigQ")) == queued + 2);
  signal(SIGTERM, SIG_IGN); // which drops it
  sigprocmask(SIG_UNBLOCK, &blocked, NULL);
  read_status(0);
  result = result * 10 + (mask("SigPnd") == 0 && mask("ShdPnd") == 0 && (mask("SigBlk") & bit(SIGUSR2)) == 0);
  signal(SIGUSR2, SIG_DFL);
  signal(SIGTERM, SIG_DFL);
  return result;
}

static long kilobytes(const char *name) {
  const char *value = get(name);
  size_t length = strlen(value);
  return length >= 11 && strcmp(value + length - 3, " kB") == 0 ? atol(value) : -1; // eight digits at least, with spaces in front
}

static long total_of_maps() {
  static char maps[200000];
  long total = 0;
  read_text("/proc/self/maps", maps, sizeof(maps));
  for (char *line = maps; line != NULL && *line != 0; line = strchr(line, '\n') + 1) {
    unsigned long begin, end;
    sscanf(line, "%lx-%lx", &begin, &end);
    if (strncmp(strchr(line, '\n') - 10, "[vsyscall]", 10) != 0) {
      total += (long) (end - begin);
    }
  }
  return total;
}

int memory_status() {
  char text[500];
  total_of_maps(); // for its own memory to be there
  long total = total_of_maps(), page = sysconf(_SC_PAGESIZE);
  read_status(0);
  int result = kilobytes("VmSize") * 1024 == total && kilobytes("VmPeak") * 1024 >= total;
  long resident = kilobytes("VmRSS");
  result = result * 10 + (resident > 0 && resident <= kilobytes("VmSize") && resident <= kilobytes("VmHWM"));
  result = result * 10 + (kilobytes("VmStk") > 0 && kilobytes("VmLib") > 0 && kilobytes("VmData") > 0 && kilobytes("VmPTE") > 0 && kilobytes("VmSwap") == 0);
  long size, now, shared, program, data;
  read_text("/proc/self/statm", text, sizeof(text));
  result = result * 10 + (sscanf(text, "%ld %ld %ld %ld 0 %ld 0\n", &size, &now, &shared, &program, &data) == 5 && size * page == total && shared <= now && data < size);
  read_text("/proc/self/stat", text, sizeof(text));
  char *field = strrchr(text, ')');
  for (int i = 2; i < 23; i++) {
    field = strchr(field + 1, ' ');
  }
  result = result * 10 + (atol(field) == total && atol(strchr(field + 1, ' ')) > 0);
  struct rusage usage;
  getrusage(RUSAGE_SELF, &usage);
  return result * 10 + (usage.ru_maxrss >= resident / 2); // the counts of Linux are not exact
}

static int pipes[2];

static void *look_at_main(void *arg) {
  sigset_t set;
  char text[500];
  long results = 0;
  sigemptyset(&set);
  sigaddset(&set, SIGALRM);
  pthread_sigmask(SIG_BLOCK, &set, NULL);
  prctl(PR_SET_NAME, "looks");
  usleep(20000); // for the main thread to wait
  read_status(gettid());
  results = strncmp(status, "Name:\tlooks\n", 12) == 0 && is("State", "R (running)") && is_number("Pid", gettid()) && is_number("Tgid", getpid());
  results = results * 10 + ((mask("SigBlk") & bit(SIGALRM)) != 0 && atoi(get("Threads")) >= 2);
  read_status(getpid());
  results = results * 10 + (is("State", "S (sleeping)") && is_number("Pid", getpid()) && (mask("SigBlk") & bit(SIGALRM)) == 0);
  read_status(0);
  results = results * 10 + (is("State", "S (sleeping)") && is_number("Pid", getpid()));
  snprintf(status, sizeof(status), "/proc/self/task/%d/stat", gettid());
  read_text(status, text, sizeof(text));
  snprintf(status, sizeof(status), "%d (looks) R %d ", gettid(), getppid());
  results = results * 10 + (strncmp(text, status, strlen(status)) == 0);
  snprintf(status, sizeof(status), "/proc/%d/task/%d/limits", getpid(), gettid());
  results = results * 10 + (read_text(status, text, sizeof(text)) > 100);
  write(pipes[1], "x", 1);
  return (void *) results;
}

int thread_status() {
  pthread_t thread;
  void *result;
  char byte;
  pipe(pipes);
  pthread_create(&thread, NULL, look_at_main, NULL);
  read(pipes[0], &byte, 1);
  pthread_join(thread, &result);
  int results = (int) (intptr_t) result * 10 + failed(open("/proc/self/task/999999/status", O_RDONLY), ENOENT);
  return results * 10 + failed(open("/proc/self/nothing", O_RDONLY), ENOENT);
}

static int count_files(const char *path, const char *names) {
  int count = 0;
  DIR *directory = opendir(path);
  for (struct dirent *entry; directory != NULL && (entry = readdir(directory)) != NULL;) {
    char name[80];
    snprintf(name, sizeof(name), " %.70s ", entry->d_name);
    count += strstr(names, name) != NULL;
  }
  if (directory != NULL) {
    closedir(directory);
  }
  return count;
}

// Each thread has a directory, also by the id of the process.
int thread_directory() {
  char path[80];
  struct stat status;
  sprintf(path, "/proc/self/task/%d", (int) syscall(__NR_gettid));
  int result = stat(path, &status) == 0 && S_ISDIR(status.st_mode) && access(path, F_OK) == 0;
  result = result * 10 + (count_files(path, " . .. comm maps stat statm status ") == 7);
  sprintf(path, "/proc/%d/task/%d", getpid(), (int) syscall(__NR_gettid));
  result = result * 10 + (count_files(path, " stat status ") == 2);
  return result * 10 + (stat("/proc/self/task/999999", &status) == -1 && errno == ENOENT);
}

int limits_and_variables() {
  static char text[100000];
  char line[200], name[1000];
  struct rlimit limit;
  int length = read_text("/proc/self/limits", text, sizeof(text)), lines = 0;
  for (char *c = text; *c != 0; c++) {
    lines += *c == '\n';
  }
  int result = lines == 17 && length > 0 && strncmp(text, "Limit                     Soft Limit           Hard Limit           Units     \n", 79) == 0;
  getrlimit(RLIMIT_NOFILE, &limit);
  snprintf(line, sizeof(line), "\n%-25s %-20lu %-20lu %-10s\n", "Max open files", (unsigned long) limit.rlim_cur, (unsigned long) limit.rlim_max, "files");
  result = result * 10 + (strstr(text, line) != NULL);
  getrlimit(RLIMIT_CPU, &limit);
  result = result * 10 + (limit.rlim_cur == RLIM_INFINITY && strstr(text, "\nMax cpu time              unlimited            unlimited            seconds   \n") != NULL);
  result = result * 10 + (strstr(text, "\nMax nice priority         ") != NULL && strstr(text, "\nMax realtime timeout      unlimited            unlimited            us        \n") != NULL);
  length = read_text("/proc/self/environ", text, sizeof(text));
  const char *path = getenv("PATH");
  snprintf(name, sizeof(name), "PATH=%s", path == NULL ? "" : path);
  return result * 10 + (length > 0 && text[length - 1] == 0 && memmem(text, length, name, strlen(name) + 1) != NULL);
}

static int capabilities() {
  uint32_t header[2] = {0x20080522, 0}, sets[6] = {1, 1, 1, 1, 1, 1};
  uint32_t *data = sets;
  return syscall(__NR_capget, header, data) == 0 && (sets[0] | sets[1] | sets[2] | sets[3] | sets[4] | sets[5]) == 0;
}

int app_identity() {
  gid_t groups[10];
  int count = getgroups(10, groups);
  int result = getuid() == 10100 && geteuid() == 10100 && getgid() == 10100;
  read_status(0);
  result = result * 10 + (count >= 2 && groups[0] == 3003 && groups[count - 1] == 50100 && has_groups() && has_ids("Uid", 10100) && has_ids("Gid", 10100));
  result = result * 10 + (capabilities() && mask("CapInh") == 0 && mask("CapPrm") == 0 && mask("CapEff") == 0 && prctl(PR_CAPBSET_READ, 0) == 0 && prctl(PR_CAPBSET_READ, 36) == 0);
  result = result * 10 + (failed(syscall(CALL(setuid), 0), EPERM) && failed(syscall(CALL(setresuid), -1, 0, -1), EPERM) && failed(syscall(CALL(setgroups), 0, NULL), EPERM));
  struct sched_param param = {1};
  result = result * 10 + (failed(sched_setscheduler(0, SCHED_FIFO, &param), EPERM) && failed(prctl(PR_CAPBSET_DROP, 0), EPERM));
  mode_t old = umask(0);
  umask(old);
  return result * 10 + (old == 077);
}

int app_signals() {
  uint64_t blocked = 0;
  syscall(__NR_rt_sigprocmask, SIG_BLOCK, NULL, &blocked, 8);
  read_status(0);
  int result = blocked == (bit(SIGQUIT) | bit(SIGUSR1) | bit(SIGPIPE)) && mask("SigBlk") == blocked;
  int ends[2];
  pipe(ends);
  close(ends[0]);
  result = result * 10 + failed(write(ends[1], "x", 1), EPIPE);
  read_status(0);
  result = result * 10 + (mask("SigPnd") == bit(SIGPIPE));
  close(ends[1]);
  return result;
}

static int has_owner(const struct stat *status, uid_t owner) {
  return status->st_uid == owner && status->st_gid == owner;
}

// Files that the app makes, those that the system made for it, and those of others.
int app_files() {
  struct stat file, directory, pipe_status, socket_status, self;
  const char *path = "/data/data/com.github.unidbg.noresources/files/made";
  int fd = open(path, O_CREAT | O_RDWR, 0666), ends[2];
  int result = fd != -1 && fstat(fd, &file) == 0 && has_owner(&file, 10100) && (file.st_mode & 0777) == 0600;
  result = result * 10 + (stat("/data/data/com.github.unidbg.noresources/files", &directory) == 0 && has_owner(&directory, 10100));
  result = result * 10 + (stat("/data/app/com.github.unidbg.noresources-1/base.apk", &directory) == 0 && has_owner(&directory, 1000));
  result = result * 10 + (stat("/system", &directory) == 0 && has_owner(&directory, 0) && stat("/proc/self/status", &self) == 0 && has_owner(&self, 10100));
  result = result * 10 + (failed(chown(path, 0, 0), EPERM) && failed(chown("/system", -1, 10100), EPERM) && failed(fchown(fd, -1, 12345), EPERM));
  result = result * 10 + (chown(path, 10100, 3003) == 0 && stat(path, &file) == 0 && file.st_uid == 10100 && file.st_gid == 3003);
  pipe(ends);
  int socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
  result = result * 10 + (fstat(ends[0], &pipe_status) == 0 && has_owner(&pipe_status, 10100) && fstat(socket_fd, &socket_status) == 0 && has_owner(&socket_status, 10100));
  close(ends[0]);
  close(ends[1]);
  close(socket_fd);
  close(fd);
  return result;
}

// Whether the process has a filter for its system calls, which its threads get too.
static void *look_at_filter(void *arg) {
  read_status(gettid());
  return (void *) (long) (prctl(PR_GET_SECCOMP) == 2 && is("Seccomp", "2") && is("Seccomp_filters", "1"));
}

int app_filter() {
  pthread_t thread;
  void *result;
  read_status(0);
  int mode = prctl(PR_GET_SECCOMP);
  if (mode == 0) {
    return is("Seccomp", "0") || is("Seccomp", "");
  }
  pthread_create(&thread, NULL, look_at_filter, NULL);
  pthread_join(thread, &result);
  return 10 * (mode == 2 && is("Seccomp", "2") && is("NoNewPrivs", "0")) + (int) (long) result;
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  RUN(process_status); RUN(signal_status); RUN(memory_status); RUN(thread_status); RUN(thread_directory); RUN(limits_and_variables);
  return 0;
}
#endif
