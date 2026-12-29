// What is wrong in the arm64 code of libsystem_pthread.dylib of iOS 7.1.2, and right in newer systems.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

// Frida reads in the code of pthread_setname_np where the name of a thread is, from the instruction that newer systems have for the
// argument of strlcpy. Here x22 has the same address already.
.set name_offset, 0x78 // of pthread_t, which x23 is

.org 0x439c // in pthread_setname_np
  add x0, x23, #name_offset

.org 0x43b0
  add x0, x23, #name_offset

.org 0x43c0
  add x0, x23, #name_offset

// PTHREAD_MUTEX_POLICY_FIRSTFIT_NP is 3 since iOS 12. It was 2, which newer systems refuse, as a lock with it has not been reliable.
// With 3 the locks of the library take turns, as they do with PTHREAD_MUTEX_POLICY_FAIRSHARE_NP, which is 1.
.org 0x5cb8 // in pthread_mutexattr_setpolicy_np
  orr w9, w1, #2
  mov w8, #22 // EINVAL
  cmp w9, #3
  b.ne Llibrary + 0x5ce4
