// A program that is linked statically, for AndroidAppTest: it has no linker, and does itself what that does for others.
// Each digit of a number tells whether something was right.
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

extern const char __ehdr_start[] __attribute__((visibility("hidden")));

static int initialized;
static int *volatile relocated = &initialized;
static __thread int variable = 5;
static __thread char zero[100];

__attribute__((constructor)) static void initialize() {
  initialized = 1;
}

static void *run(void *arg) {
  int *value = arg;
  *value = variable == 5 && zero[99] == 0;
  variable = 7;
  errno = EPERM;
  return &variable;
}

static int threads() {
  variable = 6;
  errno = 0;
  int result = 0;
  void *other;
  pthread_t thread;
  int error = pthread_create(&thread, NULL, run, &result);
  if (error || pthread_join(thread, &other)) return 0;
  return result == 1 && variable == 6 && other != &variable && errno == 0;
}

static int memory() {
  char *copy = malloc(100000);
  memset(copy, 'a', 100000);
  int result = copy[99999] == 'a' && strlen("text") == 4;
  free(copy);
  return result;
}

static int headers() {
  const ElfW(Ehdr) *header = (const ElfW(Ehdr) *) __ehdr_start;
  return getauxval(AT_PHDR) == (unsigned long) __ehdr_start + header->e_phoff && getauxval(AT_PHNUM) == header->e_phnum && getauxval(AT_BASE) == 0;
}

int main(int argc, char **argv) {
  if (argc != 3 || strcmp(argv[1], "first") || strcmp(argv[2], "second")) return 1;
  int result = initialized == 1 && *relocated == 1;
  result = result * 10 + threads();
  result = result * 10 + memory();
  result = result * 10 + headers();
  printf("%d\n", result);
  fflush(stdout);
  return result == 1111 ? 11 : 2;
}
