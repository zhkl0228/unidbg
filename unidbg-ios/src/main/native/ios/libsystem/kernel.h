#ifndef KERNEL_H
#define KERNEL_H

#include <errno.h>
#include <stdint.h>

// System calls that iOS 7.1 does not have

#define FSGETPATH 427 // which it has, but no function for it
#define GETATTRLISTBULK 461
#define OPENAT 463
#define RENAMEAT 465
#define FACCESSAT 466
#define FCHMODAT 467
#define FCHOWNAT 468
#define FSTATAT64 470
#define LINKAT 471
#define UNLINKAT 472
#define READLINKAT 473
#define SYMLINKAT 474
#define MKDIRAT 475
#define GETATTRLISTAT 476
#define THREAD_SELFUSAGE 482
#define ULOCK_WAIT 515
#define ULOCK_WAKE 516
#define SETATTRLISTAT 524

/** Gives the negative error where a function returns -1. */
static inline int64_t call_kernel6(int number, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
  register uint64_t x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
  register uint64_t x16 __asm__("x16") = (uint64_t) number;
  uint64_t failed;
  __asm__ volatile ("svc #0x80\ncset %0, cs" : "=r"(failed), "+r"(x0), "+r"(x1) : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16) : "cc", "memory", "x17");
  return failed ? -(int64_t) x0 : (int64_t) x0;
}

static inline int64_t call_kernel(int number, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
  return call_kernel6(number, a, b, c, d, 0, 0);
}

static inline int64_t set_error(int64_t result) {
  if (result < 0) {
    errno = (int) -result;
    return -1;
  }
  return result;
}

// What a thread waits for with ULOCK_WAIT, and how many ULOCK_WAKE wakes

#define UL_COMPARE_AND_WAIT 1
#define UL_UNFAIR_LOCK 2
#define UL_COMPARE_AND_WAIT64 5
#define ULF_WAKE_ALL 0x100

uint64_t __thread_selfusage(void); // in the units of mach_absolute_time

#endif
