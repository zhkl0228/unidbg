// What is wrong in the arm64 code of libsystem_pthread.dylib of iOS 7.1.2, and right in newer systems.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

// PTHREAD_MUTEX_POLICY_FIRSTFIT_NP is 3 since iOS 12. It was 2, which newer systems refuse, as a lock with it has not been reliable.
// With 3 the locks of the library take turns, as they do with PTHREAD_MUTEX_POLICY_FAIRSHARE_NP, which is 1.
.org 0x5cb8 // in pthread_mutexattr_setpolicy_np
  orr w9, w1, #2
  mov w8, #22 // EINVAL
  cmp w9, #3
  b.ne Llibrary + 0x5ce4
