// The memory of a file of memfd_create, which every mapping of it with MAP_SHARED has. Each function gives a number whose
// digits tell what was right; MemoryFileTest expects what Linux gives, for which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_memfd_create
#ifdef __arm__
#define __NR_memfd_create 385
#else
#define __NR_memfd_create 279
#endif
#endif
#define PAGE 0x1000L
#define ALL (PROT_READ | PROT_WRITE)

static int make(long pages) {
  int fd = syscall(__NR_memfd_create, "memory", 0U);
  ftruncate(fd, pages * PAGE);
  return fd;
}

static volatile char *map(void *address, long pages, int prot, int flags, int fd, long page) {
  return mmap(address, pages * PAGE, prot, flags, fd, page * PAGE);
}

static volatile char *share(int fd, long page, long pages) {
  return map(NULL, pages, ALL, MAP_SHARED, fd, page);
}

static int has(int fd, long offset, char expected) {
  char c = 0;
  return pread(fd, &c, 1, offset) == 1 && c == expected;
}

// What is stored to one mapping, or written to the file, the others have without a call
int one_memory() {
  int fd = make(4);
  volatile char *whole = share(fd, 0, 4), *part = share(fd, 1, 2), *own = map(NULL, 1, ALL, MAP_PRIVATE, fd, 1);
  whole[PAGE] = 'a';
  part[PAGE + 1] = 'b';
  int result = part[0] == 'a' && whole[2 * PAGE + 1] == 'b';
  result = result * 10 + (has(fd, PAGE, 'a') && has(fd, 2 * PAGE + 1, 'b'));
  pwrite(fd, "xy", 2, 2 * PAGE - 1); // over the border of two pages
  result = result * 10 + (whole[2 * PAGE - 1] == 'x' && part[PAGE - 1] == 'x' && whole[2 * PAGE] == 'y' && part[PAGE] == 'y');
  own[2] = 'c';
  result = result * 10 + (whole[PAGE + 2] == 0 && has(fd, PAGE + 2, 0));
  volatile char *reader = map(NULL, 1, PROT_READ, MAP_SHARED, fd, 2);
  part[PAGE] = 'z';
  result = result * 10 + (reader[0] == 'z' && reader[1] == 'b');
  close(fd); // the mappings go on
  whole[3 * PAGE] = 'd';
  munmap((void *) whole, 4 * PAGE);
  part[0] = 'e';
  return result * 10 + (part[1] == 0 && part[PAGE] == 'z' && munmap((void *) part, 2 * PAGE) == 0 && reader[0] == 'z' && munmap((void *) reader, PAGE) == 0);
}

static void return_value(volatile char *code, int value) {
#ifdef __arm__
  uint32_t instructions[] = {0xe3a00000 | value, 0xe12fff1e}; // mov r0, #value; bx lr
#else
  uint32_t instructions[] = {0x52800000 | value << 5, 0xd65f03c0}; // mov w0, #value; ret
#endif
  memcpy((void *) code, instructions, sizeof(instructions));
}

typedef int (*function)(void);

// As a JIT does that may not write to code: it has the memory twice
int code() {
  int fd = make(2);
  volatile char *data = share(fd, 0, 2), *code = map(NULL, 2, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
  int result = 0;
  for (int i = 0; i < 2; i++) {
    int right = 1;
    for (int value = 1; value < 5; value++) {
      long offset = i * PAGE + 0x40 * (value & 1);
      return_value(data + offset, value + i * 10);
      __builtin___clear_cache((char *) code + offset, (char *) code + offset + 8);
      right = right && ((function) (code + offset))() == value + i * 10;
    }
    result = result * 10 + right;
  }
  close(fd);
  munmap((void *) data, 2 * PAGE);
  result = result * 10 + (((function) code)() == 4 && ((function) (code + PAGE + 0x40))() == 13);
  return result * 10 + (munmap((void *) code, 2 * PAGE) == 0);
}

// Parts of a mapping, and what else is mapped in between
int parts() {
  int fd = make(5);
  volatile char *a = share(fd, 0, 5), *b = share(fd, 0, 5);
  for (int i = 0; i < 5; i++) {
    a[i * PAGE] = '0' + i;
  }
  munmap((void *) (a + PAGE), PAGE);
  volatile char *hole = map((void *) (a + PAGE), 1, ALL, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  int result = hole == a + PAGE && hole[0] == 0 && b[PAGE] == '1';
  hole[0] = 'h';
  a[2 * PAGE] = 'c';
  b[3 * PAGE] = 'd';
  result = result * 10 + (b[0] == '0' && b[PAGE] == '1' && b[2 * PAGE] == 'c' && a[3 * PAGE] == 'd');
  mprotect((void *) (a + 3 * PAGE), PAGE, PROT_READ);
  b[3 * PAGE] = 'e';
  a[4 * PAGE] = 'f';
  result = result * 10 + (a[3 * PAGE] == 'e' && b[4 * PAGE] == 'f');
  mprotect((void *) (a + 3 * PAGE), PAGE, ALL);
  a[3 * PAGE] = 'g';
  result = result * 10 + (b[3 * PAGE] == 'g');
  // another part of the file at the place of one
  volatile char *other = map((void *) (a + 2 * PAGE), 1, ALL, MAP_SHARED | MAP_FIXED, fd, 4);
  other[1] = 'i';
  result = result * 10 + (other == a + 2 * PAGE && other[0] == 'f' && a[4 * PAGE + 1] == 'i' && b[4 * PAGE + 1] == 'i' && b[2 * PAGE] == 'c');
  // the same part where it was before
  munmap((void *) (a + 3 * PAGE), PAGE);
  volatile char *back = map((void *) (a + 3 * PAGE), 1, ALL, MAP_SHARED | MAP_FIXED, fd, 3);
  result = result * 10 + (back == a + 3 * PAGE && back[0] == 'g' && a[4 * PAGE] == 'f');
  close(fd);
  munmap((void *) (a + 4 * PAGE), PAGE);
  munmap((void *) b, 5 * PAGE);
  result = result * 10 + (a[0] == '0' && hole[0] == 'h' && other[1] == 'i' && a[3 * PAGE] == 'g');
  return result * 10 + (munmap((void *) a, 5 * PAGE) == 0);
}

int moved() {
  int fd = make(3);
  volatile char *a = share(fd, 0, 2), *b = share(fd, 0, 3);
  a[0] = '0';
  b[2 * PAGE] = '2';
  a = mremap((void *) a, 2 * PAGE, 3 * PAGE, MREMAP_MAYMOVE);
  int result = a != MAP_FAILED && a[0] == '0' && a[2 * PAGE] == '2';
  a[1] = 'x';
  b[2 * PAGE + 1] = 'y';
  result = result * 10 + (b[1] == 'x' && a[2 * PAGE + 1] == 'y' && has(fd, 1, 'x'));
  close(fd);
  return result * 10 + (munmap((void *) a, 3 * PAGE) == 0 && munmap((void *) b, 3 * PAGE) == 0);
}

// What is behind the end is gone, and what comes back is zero
int length() {
  int fd = make(0);
  int result = write(fd, "0123456789", 10) == 10 && lseek(fd, 100, SEEK_SET) == 100 && write(fd, "x", 1) == 1 && has(fd, 50, 0) && has(fd, 100, 'x') && lseek(fd, 0, SEEK_END) == 101;
  ftruncate(fd, 2 * PAGE);
  volatile char *a = share(fd, 0, 2);
  a[PAGE] = 'a';
  ftruncate(fd, 5);
  ftruncate(fd, 2 * PAGE);
  result = result * 10 + (a[4] == '4' && a[5] == 0 && a[100] == 0 && a[PAGE] == 0 && has(fd, PAGE, 0));
  a[PAGE] = 'b';
  result = result * 10 + has(fd, PAGE, 'b');
  // a file with 64 MB of which hardly anything is used
  ftruncate(fd, 0x4000000);
  volatile char *end = share(fd, 0x3fff, 1), *b = share(fd, 0x3000, 0x1000);
  end[PAGE - 1] = 'e';
  result = result * 10 + (has(fd, 0x3ffffff, 'e') && b[0x1000 * PAGE - 1] == 'e' && has(fd, 0x2000000, 0) && a[PAGE] == 'b');
  char c;
  result = result * 10 + (pread(fd, &c, 1, 0x4000000) == 0 && lseek(fd, 0, SEEK_CUR) == 101);
  munmap((void *) a, 2 * PAGE);
  munmap((void *) b, 0x1000 * PAGE);
  munmap((void *) end, PAGE);
  close(fd);
  return result;
}

static int exited_with(pid_t pid, int value) {
  int status = 0;
  return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == value;
}

// The processes have the same memory, wherever each has mapped it
int processes() {
  int fd = make(3), go[2], done[2];
  volatile char *a = share(fd, 0, 1), *own = map(NULL, 1, ALL, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  a[0] = 'a';
  own[0] = 'o';
  pipe(go);
  pipe(done);
  char c = 0;
  pid_t pid = fork();
  if (pid == 0) {
    volatile char *b = map((void *) own, 1, ALL, MAP_SHARED | MAP_FIXED, fd, 1); // where the parent has other memory
    volatile char *again = share(fd, 0, 2);
    b[0] = 'b';
    a[1] = again[0];
    write(done[1], &c, 1);
    read(go[0], &c, 1);
    int seen = (a[0] == 'c') + (b[1] == 'd') * 10 + (again[PAGE + 1] == 'd') * 100;
    munmap((void *) a, PAGE);
    volatile char *other = map((void *) a, 1, ALL, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    other[0] = 'x';
    write(done[1], &c, 1);
    read(go[0], &c, 1);
    _exit(seen + (other[0] == 'x' && again[0] == 'e' && again[2] == 'f' ? 100 : 0)); // 211
  }
  read(done[0], &c, 1);
  int result = a[1] == 'a' && own[0] == 'o' && has(fd, PAGE, 'b');
  a[0] = 'c';
  pwrite(fd, "d", 1, PAGE + 1);
  write(go[1], &c, 1);
  read(done[0], &c, 1);
  result = result * 10 + (a[0] == 'c' && own[0] == 'o' && has(fd, 0, 'c'));
  own[0] = 'p';
  a[0] = 'e';
  pwrite(fd, "f", 1, 2);
  write(go[1], &c, 1);
  result = result * 10 + exited_with(pid, 211);
  result = result * 10 + (own[0] == 'p' && a[0] == 'e' && a[2] == 'f' && has(fd, PAGE, 'b'));
  // a file that only the child has open when it ends
  pid = fork();
  if (pid == 0) {
    int file = make(1);
    volatile char *memory = share(file, 0, 1);
    memory[0] = 'm';
    close(file);
    _exit(memory[0] == 'm' ? 5 : 0);
  }
  result = result * 10 + exited_with(pid, 5);
  munmap((void *) a, PAGE);
  munmap((void *) own, PAGE);
  close(fd);
  for (int i = 0; i < 2; i++) {
    close(go[i]);
    close(done[i]);
  }
  return result;
}

#define ASHMEM_SET_SIZE (0x40000000 | sizeof(size_t) << 16 | 0x7703)

// The device for this of older versions of Android, which a program of Linux does not have
int ashmem() {
  int fd = open("/dev/ashmem", O_RDWR);
  int result = ioctl(fd, ASHMEM_SET_SIZE, 2 * PAGE) == 0;
  volatile char *whole = share(fd, 0, 2), *part = share(fd, 1, 1);
  whole[PAGE] = 'a';
  part[1] = 'b';
  result = result * 10 + (part[0] == 'a' && whole[PAGE + 1] == 'b');
  munmap((void *) whole, 2 * PAGE);
  munmap((void *) part, PAGE);
  whole = share(fd, 0, 2); // it stays as long as the file is open
  close(fd);
  result = result * 10 + (whole[0] == 0 && whole[PAGE] == 'a' && whole[PAGE + 1] == 'b');
  if (fork() == 0) {
    whole[0] = 'c';
    _exit(0);
  }
  wait(NULL);
  result = result * 10 + (whole[0] == 'c');
  munmap((void *) whole, 2 * PAGE);
  return result;
}

#ifdef MAIN
#define SHOW(function) printf(#function " %d\n", function())
int main() {
  SHOW(one_memory);
  SHOW(code);
  SHOW(parts);
  SHOW(moved);
  SHOW(length);
  SHOW(processes);
  return 0;
}
#endif
