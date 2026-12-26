#include <errno.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <time.h>
#include "kernel.h"

// The clocks of iOS 10. The device never sleeps, so those that go on meanwhile are as those that do not

uint64_t mach_approximate_time(void) {
  return mach_absolute_time();
}

uint64_t mach_continuous_time(void) {
  return mach_absolute_time();
}

uint64_t mach_continuous_approximate_time(void) {
  return mach_absolute_time();
}

static uint64_t to_nanos(struct timeval time) {
  return (uint64_t) time.tv_sec * NSEC_PER_SEC + (uint64_t) time.tv_usec * NSEC_PER_USEC;
}

static uint64_t absolute_to_nanos(uint64_t time) {
  mach_timebase_info_data_t timebase;
  mach_timebase_info(&timebase);
  return (uint64_t) ((__uint128_t) time * timebase.numer / timebase.denom);
}

static uint64_t since_boot(void) {
  int name[] = {CTL_KERN, KERN_BOOTTIME};
  struct timeval boot, now;
  size_t size = sizeof(boot);
  sysctl(name, 2, &boot, &size, NULL, 0);
  gettimeofday(&now, NULL);
  return to_nanos(now) - to_nanos(boot);
}

uint64_t clock_gettime_nsec_np(clockid_t clock) {
  switch (clock) {
    case CLOCK_REALTIME: {
      struct timeval now;
      gettimeofday(&now, NULL);
      return to_nanos(now);
    }
    case CLOCK_MONOTONIC:
      return since_boot();
    case CLOCK_MONOTONIC_RAW:
    case CLOCK_MONOTONIC_RAW_APPROX:
    case CLOCK_UPTIME_RAW:
    case CLOCK_UPTIME_RAW_APPROX:
      return absolute_to_nanos(mach_absolute_time());
    case CLOCK_PROCESS_CPUTIME_ID: {
      struct rusage usage;
      getrusage(RUSAGE_SELF, &usage);
      return to_nanos(usage.ru_utime) + to_nanos(usage.ru_stime);
    }
    case CLOCK_THREAD_CPUTIME_ID:
      return absolute_to_nanos(__thread_selfusage());
    default:
      errno = EINVAL;
      return 0;
  }
}

int clock_getres(clockid_t clock, struct timespec *resolution) {
  long nanos;
  switch (clock) {
    case CLOCK_REALTIME:
    case CLOCK_MONOTONIC:
    case CLOCK_PROCESS_CPUTIME_ID:
      nanos = NSEC_PER_USEC;
      break;
    case CLOCK_MONOTONIC_RAW:
    case CLOCK_MONOTONIC_RAW_APPROX:
    case CLOCK_UPTIME_RAW:
    case CLOCK_UPTIME_RAW_APPROX:
    case CLOCK_THREAD_CPUTIME_ID: {
      mach_timebase_info_data_t timebase;
      mach_timebase_info(&timebase);
      nanos = (timebase.numer + timebase.denom - 1) / timebase.denom;
      break;
    }
    default:
      errno = EINVAL;
      return -1;
  }
  if (resolution) {
    resolution->tv_sec = 0;
    resolution->tv_nsec = nanos;
  }
  return 0;
}

int clock_gettime(clockid_t clock, struct timespec *time) {
  if (clock_getres(clock, NULL) == -1) { // there is no such clock
    return -1;
  }
  uint64_t nanos = clock_gettime_nsec_np(clock);
  time->tv_sec = (time_t) (nanos / NSEC_PER_SEC);
  time->tv_nsec = (long) (nanos % NSEC_PER_SEC);
  return 0;
}

int timespec_get(struct timespec *time, int base) {
  return base == TIME_UTC && clock_gettime(CLOCK_REALTIME, time) == 0 ? base : 0;
}
