// A program without the linker and without a C library, for AndroidAppTest: it may be loaded anywhere, and would have to relocate
// itself, as nobody else does. It exits with 11 when all is right, and else with the number of what is not.
#include <elf.h>
#include <link.h>
#include <stdint.h>
#include <sys/syscall.h>

extern const char __ehdr_start[] __attribute__((visibility("hidden")));
extern const char _start[] __attribute__((visibility("hidden")));

static int number = 5;
static int *volatile pointer = &number;

#ifdef __aarch64__
__asm__(".globl _start\n_start:\n mov x0, sp\n bl run\n mov x8, #94\n svc #0\n"); // exit_group
#else
__asm__(".globl _start\n.type _start, %function\n_start:\n mov r0, sp\n bl run\n mov r7, #248\n svc #0\n");
#endif

static int equals(const char *a, const char *b) {
  while (*a && *a == *b) {
    a++;
    b++;
  }
  return *a == *b;
}

__attribute__((used, visibility("hidden"))) int run(uintptr_t *stack) {
  if ((uintptr_t) stack % 16) return 1;
  char **argv = (char **) (stack + 1);
  if (*stack != 3 || !equals(argv[1], "first") || !equals(argv[2], "second") || argv[3]) return 2;
  uintptr_t *aux = stack + 5;
  while (*aux++); // the environment
  uintptr_t values[AT_ENTRY + 1] = {0};
  for (; aux[0] != AT_NULL; aux += 2) {
    if (aux[0] <= AT_ENTRY) values[aux[0]] = aux[1];
  }
  const ElfW(Ehdr) *header = (const ElfW(Ehdr) *) __ehdr_start;
  if (values[AT_PHDR] != (uintptr_t) header + header->e_phoff || values[AT_PHNUM] != header->e_phnum) return 3;
  if (values[AT_ENTRY] != (uintptr_t) _start) return 4;
  if (values[AT_BASE]) return 5;
  // On 32-bit ARM it has the address in the file, else 0
  if ((uintptr_t) pointer >= (uintptr_t) header) return 6;
  return 11;
}
