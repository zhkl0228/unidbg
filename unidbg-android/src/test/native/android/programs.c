// Children and the programs they start. Every function gives a number whose digits tell what happened; ProgramsTest expects
// what Linux gives, for which this file is compiled with -DMAIN and run.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifndef SH
#define SH "/system/bin/sh"
#endif

static int exited_with(int status, int code) {
  return WIFEXITED(status) && WEXITSTATUS(status) == code;
}

int read_program() {
  char line[64];
  FILE *p = popen("echo hello; exit 3", "r");
  int result = p != NULL && fgets(line, sizeof(line), p) != NULL && strcmp(line, "hello\n") == 0;
  result = result * 10 + (fgets(line, sizeof(line), p) == NULL && feof(p));
  return result * 10 + exited_with(pclose(p), 3);
}

int run_program() {
  return exited_with(system("exit 5"), 5) * 10 + exited_with(system("no_such_command 2> /dev/null"), 127);
}

// Two at a time, whose status is asked for in the other order.
int two_programs() {
  char line[64];
  FILE *p = popen("echo hello; exit 3", "r");
  FILE *q = popen("echo world; exit 4", "r");
  int result = fgets(line, sizeof(line), q) != NULL && strcmp(line, "world\n") == 0;
  result = result * 10 + exited_with(pclose(q), 4);
  result = result * 10 + (fgets(line, sizeof(line), p) != NULL && strcmp(line, "hello\n") == 0);
  return result * 10 + exited_with(pclose(p), 3);
}

// Arguments, environment, and an output and an error that go to pipes of the parent.
int start_program() {
  int out[2], err[2];
  pipe(out);
  pipe(err);
  pid_t pid = vfork();
  if (pid == 0) {
    char *argv[] = {"sh", "-c", "echo $NAME; echo wrong 1>&2; exit 6", NULL};
    char *envp[] = {"NAME=value", NULL};
    dup2(out[1], 1);
    dup2(err[1], 2);
    execve(SH, argv, envp);
    _exit(127);
  }
  close(out[1]);
  close(err[1]);
  char buffer[16];
  int result = read(out[0], buffer, sizeof(buffer)) == 6 && memcmp(buffer, "value\n", 6) == 0;
  result = result * 10 + (read(out[0], buffer, sizeof(buffer)) == 0);
  result = result * 10 + (read(err[0], buffer, sizeof(buffer)) == 6 && memcmp(buffer, "wrong\n", 6) == 0);
  int status;
  result = result * 10 + (waitpid(pid, &status, 0) == pid && exited_with(status, 6));
  close(out[0]);
  close(err[0]);
  return result;
}

// The child has the memory, but descriptors and signal handlers of its own.
int leave_child() {
  static volatile int shared;
  shared = 0;
  int fds[2];
  pipe(fds);
  signal(SIGUSR1, SIG_DFL);
  register int kept = fds[0] + 1000;
  pid_t pid = vfork();
  if (pid == 0) {
    shared = 1;
    close(fds[0]);
    write(fds[1], "x", 1);
    close(fds[1]);
    signal(SIGUSR1, SIG_IGN);
    _exit(7);
  }
  char c = 0;
  int result = pid > 0 && pid != getpid() && shared == 1 && kept == fds[0] + 1000;
  result = result * 10 + (read(fds[0], &c, 1) == 1 && c == 'x');
  result = result * 10 + (write(fds[1], "y", 1) == 1 && read(fds[0], &c, 1) == 1 && c == 'y');
  result = result * 10 + (signal(SIGUSR1, SIG_DFL) == SIG_DFL);
  int status;
  struct rusage usage;
  memset(&usage, 0xff, sizeof(usage));
  result = result * 10 + (wait4(pid, &status, 0, &usage) == pid && exited_with(status, 7) && usage.ru_utime.tv_sec == 0 && usage.ru_nivcsw >= 0);
  result = result * 10 + (waitpid(pid, &status, 0) == -1 && errno == ECHILD);
  close(fds[0]);
  close(fds[1]);
  return result;
}

static volatile pid_t child;
static volatile int child_status;

static void on_child(int sig, siginfo_t *info, void *context) {
  if (sig == SIGCHLD && info->si_code == CLD_EXITED) {
    child = info->si_pid;
    child_status = info->si_status;
  }
}

int signal_parent() {
  struct sigaction action, old;
  memset(&action, 0, sizeof(action));
  action.sa_sigaction = on_child;
  action.sa_flags = SA_SIGINFO;
  sigaction(SIGCHLD, &action, &old);
  child = 0;
  pid_t pid = vfork();
  if (pid == 0) {
    _exit(9);
  }
  int status;
  int result = wait(&status) == pid;
  result = result * 10 + exited_with(status, 9);
  result = result * 10 + (child == pid && child_status == 9);
  sigaction(SIGCHLD, &old, NULL);
  return result;
}

// Without such a program execve returns, in the child.
int no_program() {
  pid_t pid = vfork();
  if (pid == 0) {
    execl("/no/such/program", "program", NULL);
    _exit(errno == ENOENT ? 8 : 9);
  }
  int status;
  return (waitpid(pid, &status, 0) == pid) * 10 + exited_with(status, 8);
}

int fork_program() {
  int out[2];
  pipe(out);
  pid_t pid = fork();
  if (pid == 0) {
    close(out[0]);
    dup2(out[1], 1);
    close(out[1]);
    execl(SH, "sh", "-c", "echo hello; exit 3", NULL);
    _exit(127);
  }
  close(out[1]);
  FILE *in = fdopen(out[0], "r");
  char line[64];
  int result = fgets(line, sizeof(line), in) != NULL && strcmp(line, "hello\n") == 0;
  int status;
  result = result * 10 + (waitpid(pid, &status, 0) == pid && exited_with(status, 3));
  fclose(in);
  return result * 10 + (getpid() != pid);
}

static int is_info(siginfo_t *info, pid_t pid, int status) {
  return info->si_signo == SIGCHLD && info->si_errno == 0 && info->si_code == CLD_EXITED && info->si_pid == pid &&
         info->si_uid == getuid() && info->si_status == status;
}

static pid_t exit_with(int status) {
  pid_t pid = vfork();
  if (pid == 0) {
    _exit(status);
  }
  return pid;
}

int wait_info() {
  siginfo_t info;
  memset(&info, 0, sizeof(info));
  pid_t first = exit_with(7);
  int result = waitid(P_ALL, 0, &info, WEXITED | WNOWAIT) == 0 && is_info(&info, first, 7); // it can be waited for again
  pid_t second = exit_with(-1);
  result = result * 10 + (waitid(P_PID, second, &info, WEXITED) == 0 && is_info(&info, second, 255));
  result = result * 10 + (waitid(P_PID, second, &info, WEXITED) == -1 && errno == ECHILD);
  result = result * 10 + (waitid(P_PID, first, &info, WSTOPPED | WCONTINUED) == -1 && errno == ECHILD);
  struct rusage usage;
  memset(&usage, 0xff, sizeof(usage));
  result = result * 10 + (syscall(__NR_waitid, P_PID, first, NULL, WEXITED | WNOHANG, &usage) == 0 && usage.ru_utime.tv_sec == 0 && usage.ru_nivcsw >= 0);
  result = result * 10 + (waitid(P_ALL, 0, &info, WEXITED | WNOHANG) == -1 && errno == ECHILD);
  return result;
}

int wait_errors() {
  siginfo_t info;
  int result = waitid(P_ALL, 0, &info, 0) == -1 && errno == EINVAL;
  result = result * 10 + (waitid(P_ALL, 0, &info, WNOHANG | WNOWAIT) == -1 && errno == EINVAL);
  result = result * 10 + (waitid(P_ALL, 0, &info, WEXITED | 0x10) == -1 && errno == EINVAL);
  result = result * 10 + (waitid(P_PID, 0, &info, WEXITED) == -1 && errno == EINVAL);
  result = result * 10 + (waitid(P_PGID, -1, &info, WEXITED) == -1 && errno == EINVAL);
  return result * 10 + (waitid((idtype_t) 9, 1, &info, WEXITED) == -1 && errno == EINVAL);
}

// The end of a child, told by a file
int read_child() {
  sigset_t set, old;
  sigemptyset(&set);
  sigaddset(&set, SIGCHLD);
  sigprocmask(SIG_BLOCK, &set, &old);
  int fd = signalfd(-1, &set, SFD_NONBLOCK);
  pid_t pid = exit_with(-2);
  struct signalfd_siginfo info;
  int status;
  int result = waitpid(pid, &status, 0) == pid && exited_with(status, 254);
  result = result * 10 + (read(fd, &info, sizeof(info)) == sizeof(info) && info.ssi_signo == SIGCHLD);
  result = result * 10 + (info.ssi_code == CLD_EXITED && info.ssi_pid == pid && info.ssi_uid == getuid());
  result = result * 10 + (info.ssi_status == 254 && info.ssi_int == 0 && info.ssi_ptr == 0);
  result = result * 10 + (read(fd, &info, sizeof(info)) == -1 && errno == EAGAIN);
  close(fd);
  sigprocmask(SIG_SETMASK, &old, NULL);
  return result;
}

#ifdef MAIN
#define RUN(name) printf("%s %d\n", #name, name())

int main() {
  setbuf(stdout, NULL);
  RUN(read_program);
  RUN(run_program);
  RUN(two_programs);
  RUN(start_program);
  RUN(leave_child);
  RUN(signal_parent);
  RUN(no_program);
  RUN(fork_program);
  RUN(wait_info);
  RUN(wait_errors);
  RUN(read_child);
  return 0;
}
#endif
