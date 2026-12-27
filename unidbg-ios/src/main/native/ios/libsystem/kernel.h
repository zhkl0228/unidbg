#ifndef KERNEL_H
#define KERNEL_H

#include <errno.h>
#include <stdint.h>

// System calls that iOS 7.1 does not have

#define ULOCK_WAIT 515
#define ULOCK_WAKE 516
#define THREAD_SELFUSAGE 482

/** Gives the negative error where a function returns -1. */
static inline int64_t call_kernel(int number, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
  register uint64_t x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x16 __asm__("x16") = (uint64_t) number;
  uint64_t failed;
  __asm__ volatile ("svc #0x80\ncset %0, cs" : "=r"(failed), "+r"(x0), "+r"(x1) : "r"(x2), "r"(x3), "r"(x16) : "cc", "memory", "x17");
  return failed ? -(int64_t) x0 : (int64_t) x0;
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
