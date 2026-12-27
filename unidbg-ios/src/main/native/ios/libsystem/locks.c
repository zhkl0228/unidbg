#include <errno.h>
#include <mach/mach_time.h>
#include <os/clock.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/param.h>
#include <time.h>
#include "kernel.h"

int __ulock_wait(uint32_t operation, void *address, uint64_t value, uint32_t micros) {
  return (int) set_error(call_kernel(ULOCK_WAIT, operation, (uint64_t) address, value, micros));
}

int __ulock_wake(uint32_t operation, void *address, uint64_t value) {
  return (int) set_error(call_kernel(ULOCK_WAKE, operation, (uint64_t) address, value, 0));
}

// The locks of iOS 10. The word of one is 0 while it is free, else the port of the thread that has it, whose lowest bit is cleared once
// another thread waits. A device ends a program that uses a lock wrongly; here that is a warning.

#define NOBODY_WAITS 1

typedef _Atomic(uint32_t) lock_word;

static uint32_t get_self(void) {
  return pthread_mach_thread_np(pthread_self()) | NOBODY_WAITS;
}

static bool is_owner(lock_word *lock) {
  return (atomic_load_explicit(lock, memory_order_relaxed) | NOBODY_WAITS) == get_self();
}

#define CALLER __builtin_return_address(0)

static void warn(const void *lock, const char *message, const void *caller) {
  fprintf(stderr, "os_unfair_lock %p %s: word=0x%x, thread=0x%x, LR=%p\n", lock, message, *(const uint32_t *) lock, get_self(), caller);
}

static bool try_lock(lock_word *lock) {
  uint32_t value = 0;
  return atomic_compare_exchange_strong_explicit(lock, &value, get_self(), memory_order_acquire, memory_order_relaxed);
}

static void wait_for_lock(lock_word *lock) {
  uint32_t value = atomic_load_explicit(lock, memory_order_relaxed), self = get_self();
  while (true) {
    if (value == 0) {
      if (atomic_compare_exchange_weak_explicit(lock, &value, self, memory_order_acquire, memory_order_relaxed)) {
        return;
      }
    } else if (value & NOBODY_WAITS) {
      atomic_compare_exchange_weak_explicit(lock, &value, value & ~NOBODY_WAITS, memory_order_relaxed, memory_order_relaxed);
      value = atomic_load_explicit(lock, memory_order_relaxed);
    } else {
      if (call_kernel(ULOCK_WAIT, UL_UNFAIR_LOCK, (uint64_t) lock, value, 0) == -EOWNERDEAD) { // the owner does not run until this thread ends
        atomic_store_explicit(lock, self, memory_order_relaxed);
        return;
      }
      self &= ~NOBODY_WAITS; // others may still wait
      value = atomic_load_explicit(lock, memory_order_relaxed);
    }
  }
}

static void take(lock_word *lock, const void *caller) {
  if (try_lock(lock)) {
    return;
  }
  if (is_owner(lock)) {
    warn(lock, "is locked again by the thread that has it", caller);
  } else {
    wait_for_lock(lock);
  }
}

static void give_away(lock_word *lock, const void *caller) {
  if (!is_owner(lock)) {
    warn(lock, "is unlocked by a thread that does not have it", caller);
  }
  uint32_t value = atomic_exchange_explicit(lock, 0, memory_order_release);
  if (value && !(value & NOBODY_WAITS)) {
    call_kernel(ULOCK_WAKE, UL_UNFAIR_LOCK, (uint64_t) lock, 0, 0);
  }
}

void os_unfair_lock_lock(os_unfair_lock_t lock) {
  take((lock_word *) lock, CALLER);
}

void os_unfair_lock_lock_with_options(os_unfair_lock_t lock, uint32_t options) {
  take((lock_word *) lock, CALLER);
}

void os_unfair_lock_lock_with_flags(os_unfair_lock_t lock, os_unfair_lock_flags_t flags) {
  take((lock_word *) lock, CALLER);
}

bool os_unfair_lock_trylock(os_unfair_lock_t lock) {
  return try_lock((lock_word *) lock);
}

void os_unfair_lock_unlock(os_unfair_lock_t lock) {
  give_away((lock_word *) lock, CALLER);
}

void os_unfair_lock_assert_owner(const os_unfair_lock *lock) {
  if (!is_owner((lock_word *) lock)) {
    warn(lock, "is not that of the thread, as os_unfair_lock_assert_owner expects", CALLER);
  }
}

void os_unfair_lock_assert_not_owner(const os_unfair_lock *lock) {
  if (is_owner((lock_word *) lock)) {
    warn(lock, "is that of the thread, which os_unfair_lock_assert_not_owner does not expect", CALLER);
  }
}

// The recursive one counts how many times more its thread has locked it

typedef struct {
  lock_word word;
  uint32_t count;
} *recursive_lock_t;

static bool try_lock_again(recursive_lock_t lock) {
  if (!is_owner(&lock->word)) {
    return false;
  }
  lock->count++;
  return true;
}

static void take_again(recursive_lock_t lock, const void *caller) {
  if (!try_lock_again(lock)) {
    take(&lock->word, caller);
  }
}

static void give_away_once(recursive_lock_t lock, const void *caller) {
  if (is_owner(&lock->word) && lock->count) {
    lock->count--;
  } else {
    give_away(&lock->word, caller);
  }
}

void os_unfair_recursive_lock_lock_with_options(recursive_lock_t lock, uint32_t options) {
  take_again(lock, CALLER);
}

void os_unfair_recursive_lock_lock_with_flags(recursive_lock_t lock, uint32_t flags) {
  take_again(lock, CALLER);
}

void os_unfair_recursive_lock_lock(recursive_lock_t lock) {
  take_again(lock, CALLER);
}

bool os_unfair_recursive_lock_trylock(recursive_lock_t lock) {
  return try_lock_again(lock) || try_lock(&lock->word);
}

void os_unfair_recursive_lock_unlock(recursive_lock_t lock) {
  give_away_once(lock, CALLER);
}

bool os_unfair_recursive_lock_tryunlock4objc(recursive_lock_t lock) {
  if (!is_owner(&lock->word)) {
    return false;
  }
  give_away_once(lock, CALLER);
  return true;
}

void os_unfair_recursive_lock_assert_owned_by_self(recursive_lock_t lock) {
  if (!is_owner(&lock->word)) {
    warn(lock, "is not that of the thread, as os_unfair_recursive_lock_assert_owned_by_self expects", CALLER);
  }
}

void os_unfair_recursive_lock_assert_not_owned_by_self(recursive_lock_t lock) {
  if (is_owner(&lock->word)) {
    warn(lock, "is that of the thread, which os_unfair_recursive_lock_assert_not_owned_by_self does not expect", CALLER);
  }
}

// The wait on an address of iOS 17.4. The flag that a word is shared with other processes makes no difference

#define SHARED 1

static int check(void *address, size_t size, uint32_t flags) {
  bool valid = address && (size == sizeof(uint32_t) || size == sizeof(uint64_t)) && (uintptr_t) address % size == 0 && !(flags & ~SHARED);
  return valid ? size == sizeof(uint32_t) ? UL_COMPARE_AND_WAIT : UL_COMPARE_AND_WAIT64 : -EINVAL;
}

static int wait_on_address(void *address, uint64_t value, size_t size, uint32_t flags, uint32_t micros) {
  int64_t operation = check(address, size, flags);
  if (operation == UL_COMPARE_AND_WAIT && value > UINT32_MAX) {
    return 0; // the word cannot have such a value
  }
  return (int) set_error(operation < 0 ? operation : call_kernel(ULOCK_WAIT, (uint64_t) operation, (uint64_t) address, value, micros));
}

int os_sync_wait_on_address(void *address, uint64_t value, size_t size, uint32_t flags) {
  return wait_on_address(address, value, size, flags, 0);
}

int os_sync_wait_on_address_with_timeout(void *address, uint64_t value, size_t size, uint32_t flags, os_clockid_t clock, uint64_t nanos) {
  if (clock != OS_CLOCK_MACH_ABSOLUTE_TIME || nanos == 0) {
    return (int) set_error(-EINVAL);
  }
  uint64_t micros = nanos / NSEC_PER_USEC + (nanos % NSEC_PER_USEC != 0);
  return wait_on_address(address, value, size, flags, (uint32_t) MIN(micros, UINT32_MAX));
}

int os_sync_wait_on_address_with_deadline(void *address, uint64_t value, size_t size, uint32_t flags, os_clockid_t clock, uint64_t deadline) {
  if (clock != OS_CLOCK_MACH_ABSOLUTE_TIME || deadline == 0) {
    return (int) set_error(-EINVAL);
  }
  uint64_t now = mach_absolute_time();
  if (deadline <= now) {
    return (int) set_error(check(address, size, flags) < 0 ? -EINVAL : -ETIMEDOUT);
  }
  mach_timebase_info_data_t timebase;
  mach_timebase_info(&timebase);
  __uint128_t nanos = (__uint128_t) (deadline - now) * timebase.numer / timebase.denom;
  return os_sync_wait_on_address_with_timeout(address, value, size, flags, clock, (uint64_t) MIN(nanos + 1, UINT64_MAX));
}

static int wake(void *address, size_t size, uint32_t flags, uint32_t how_many) {
  int64_t operation = check(address, size, flags);
  return (int) set_error(operation < 0 ? operation : call_kernel(ULOCK_WAKE, (uint64_t) operation | how_many, (uint64_t) address, 0, 0));
}

int os_sync_wake_by_address_any(void *address, size_t size, uint32_t flags) {
  return wake(address, size, flags, 0);
}

int os_sync_wake_by_address_all(void *address, size_t size, uint32_t flags) {
  return wake(address, size, flags, ULF_WAKE_ALL);
}
