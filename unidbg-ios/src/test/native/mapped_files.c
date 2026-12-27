// Files in memory. Each function returns 0, or the line that does not have the value. On macOS those that main calls give 0 as well.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include "io_test.h"

#define PATH "/tmp/unidbg_mapped"
#define SIZE 0x4000
#define BOTH (PROT_READ | PROT_WRITE)
#define FAILS(expected, call) CHECK((errno = 0, (call) == -1 && errno == (expected)))

static int make(const char *text) {
  unlink(PATH);
  int fd = open(PATH, O_RDWR | O_CREAT, 0600);
  write(fd, text, strlen(text));
  return fd;
}

static int has(int fd, const char *text) {
  char data[100];
  return pread(fd, data, sizeof(data), 0) == (ssize_t) strlen(text) && memcmp(data, text, strlen(text)) == 0;
}

static int error_of_mapping(int protection, int flags, int fd, off_t offset) {
  errno = 0;
  void *memory = mmap(NULL, 10, protection, flags, fd, offset);
  return memory == MAP_FAILED ? errno : munmap(memory, 10);
}

// What is stored to the memory is in the file, and the other way round
API int shared_memory(void) {
  int fd = make("0123456789"), reader = open(PATH, O_RDONLY);
  char *memory = mmap(NULL, 100, BOTH, MAP_SHARED, fd, 0), *other = mmap(NULL, 100, PROT_READ, MAP_SHARED, reader, 0), *own = mmap(NULL, 100, BOTH, MAP_PRIVATE, fd, 0);
  CHECK(memory != MAP_FAILED && other != MAP_FAILED && own != MAP_FAILED);
  memory[0] = 'a';
  own[9] = 'p';
  CHECK(has(reader, "a123456789"));
  CHECK(memcmp(other, "a123456789", 10) == 0);
  CHECK(pwrite(fd, "bb", 2, 1) == 2 && memcmp(memory, "abb3456789", 10) == 0 && memcmp(other, "abb3456789", 10) == 0);
  lseek(fd, 3, SEEK_SET);
  struct iovec parts[2] = {{"c", 1}, {"d", 1}};
  CHECK(writev(fd, parts, 2) == 2 && memcmp(memory, "abbcd56789", 10) == 0);
  memory[50] = 'x'; // behind the end
  struct stat status;
  CHECK(fstat(fd, &status) == 0 && status.st_size == 10);
  CHECK(ftruncate(fd, 60) == 0 && memory[50] == 0 && memory[9] == '9');
  memory[7] = 'y';
  CHECK(ftruncate(fd, 5) == 0 && memory[7] == 0 && other[7] == 0 && has(reader, "abbcd"));
  CHECK(ftruncate(fd, 10) == 0 && memory[7] == 0 && memory[4] == 'd');
  memory[5] = 'e';
  char data[2];
  parts[0] = (struct iovec) {data, 1}, parts[1] = (struct iovec) {data + 1, 1};
  lseek(reader, 4, SEEK_SET);
  CHECK(readv(reader, parts, 2) == 2 && data[0] == 'd' && data[1] == 'e');
  CHECK(munmap(own, 100) == 0 && munmap(other, 100) == 0 && munmap(memory, 100) == 0);
  return close(fd) == 0 && close(reader) == 0 && unlink(PATH) == 0 ? 0 : __LINE__;
}

// The mapping goes on without the descriptor, and without the name of the file
API int without_descriptor(void) {
  int fd = make("0123456789");
  char *memory = mmap(NULL, SIZE, BOTH, MAP_SHARED, fd, 0);
  CHECK(close(fd) == 0);
  memory[2] = 'c';
  fd = open(PATH, O_RDONLY);
  CHECK(has(fd, "01c3456789"));
  memory[3] = 'd';
  CHECK(msync(memory, SIZE, MS_SYNC) == 0 && has(fd, "01cd456789"));
  memory[4] = 'e';
  CHECK(munmap(memory, SIZE) == 0 && has(fd, "01cde56789"));
  memory = mmap(NULL, SIZE, PROT_READ, MAP_SHARED, fd, 0);
  CHECK(unlink(PATH) == 0 && close(fd) == 0 && memcmp(memory, "01cde56789", 10) == 0);
  return munmap(memory, SIZE) == 0 ? 0 : __LINE__;
}

// Only part of it goes
API int part_of_mapping(void) {
  int fd = make("");
  CHECK(ftruncate(fd, 3 * SIZE) == 0);
  char *memory = mmap(NULL, 3 * SIZE, BOTH, MAP_SHARED, fd, 0), data[1];
  memory[0] = 'a', memory[SIZE] = 'b', memory[2 * SIZE] = 'c';
  CHECK(munmap(memory + SIZE, SIZE) == 0);
  CHECK(pread(fd, data, 1, SIZE) == 1 && data[0] == 'b');
  memory[1] = 'd', memory[2 * SIZE + 1] = 'e';
  CHECK(pread(fd, data, 1, 1) == 1 && data[0] == 'd' && pread(fd, data, 1, 2 * SIZE + 1) == 1 && data[0] == 'e');
  char *second = mmap(NULL, SIZE, BOTH, MAP_SHARED, fd, 2 * SIZE);
  CHECK(second[0] == 'c' && second[1] == 'e');
  second[2] = 'f';
  CHECK(pread(fd, data, 1, 2 * SIZE + 2) == 1 && data[0] == 'f' && memory[2 * SIZE + 2] == 'f');
  CHECK(munmap(second, SIZE) == 0 && munmap(memory, SIZE) == 0 && munmap(memory + 2 * SIZE, SIZE) == 0);
  return close(fd) == 0 && unlink(PATH) == 0 ? 0 : __LINE__;
}

API int mapping_errors(void) {
  int fd = make("0123456789"), reader = open(PATH, O_RDONLY), writer = open(PATH, O_WRONLY), directory = open("/tmp", O_RDONLY), queue = kqueue(), pipes[2], pair[2];
  CHECK(pipe(pipes) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  CHECK(error_of_mapping(BOTH, MAP_SHARED, reader, 0) == EACCES && error_of_mapping(BOTH, MAP_PRIVATE, reader, 0) == 0 && error_of_mapping(PROT_READ, MAP_SHARED, reader, 0) == 0);
  CHECK(error_of_mapping(BOTH, MAP_SHARED, writer, 0) == EACCES && error_of_mapping(PROT_READ, MAP_PRIVATE, writer, 0) == EACCES);
  CHECK(error_of_mapping(PROT_READ, 0, fd, 0) == EINVAL && error_of_mapping(PROT_READ, MAP_SHARED, fd, 100) == EINVAL);
  CHECK(error_of_mapping(PROT_READ, MAP_SHARED, 999, 0) == EBADF && error_of_mapping(PROT_READ, MAP_PRIVATE, -1, 0) == EBADF);
  CHECK(error_of_mapping(PROT_READ, MAP_PRIVATE, pipes[0], 0) == EINVAL && error_of_mapping(PROT_READ, MAP_PRIVATE, pair[0], 0) == EINVAL);
  CHECK(error_of_mapping(PROT_READ, MAP_PRIVATE, queue, 0) == EINVAL && error_of_mapping(PROT_READ, MAP_PRIVATE, directory, 0) == EINVAL);
  CHECK(error_of_mapping(BOTH, MAP_PRIVATE | MAP_ANON, fd, 0) == EINVAL && error_of_mapping(BOTH, MAP_PRIVATE | MAP_ANON, -1, 0) == 0);
  void *memory = mmap(NULL, SIZE, PROT_READ, MAP_SHARED, reader, 0);
  FAILS(EACCES, mprotect(memory, SIZE, BOTH));
  CHECK(mprotect(memory, SIZE, PROT_NONE) == 0 && mprotect(memory, SIZE, PROT_READ) == 0 && munmap(memory, SIZE) == 0);
  close(fd), close(reader), close(writer), close(directory), close(queue), close(pipes[0]), close(pipes[1]), close(pair[0]), close(pair[1]);
  return unlink(PATH) == 0 ? 0 : __LINE__;
}

// It is still there when the emulator is closed, MappedFilesTest looks at the file then
API int left_mapping(void) {
  int fd = make("0123456789");
  char *memory = mmap(NULL, SIZE, BOTH, MAP_SHARED, fd, 0);
  memcpy(memory + 2, "new", 3);
  return 0;
}

#ifdef MAIN
#define SHOW(function) printf("%s %d\n", #function, function())
int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  SHOW(shared_memory);
  SHOW(without_descriptor);
  SHOW(part_of_mapping);
  SHOW(mapping_errors);
  unlink(PATH);
}
#endif
