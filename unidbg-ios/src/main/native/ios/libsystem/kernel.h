#ifndef KERNEL_H
#define KERNEL_H

#include <errno.h>
#include <stdint.h>

// A system call that iOS 7.1 does not have

static inline int64_t call_kernel(int number, uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
  register uint64_t x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x16 __asm__("x16") = (uint64_t) number;
  uint64_t failed;
  __asm__ volatile ("svc #0x80\ncset %0, cs" : "=r"(failed), "+r"(x0), "+r"(x1) : "r"(x2), "r"(x3), "r"(x16) : "cc", "memory", "x17");
  if (failed) {
    errno = (int) x0;
    return -1;
  }
  return (int64_t) x0;
}

uint64_t __thread_selfusage(void); // in the units of mach_absolute_time

#endif
