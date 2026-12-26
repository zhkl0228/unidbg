// What the arm64 code of libdispatch.dylib of iOS 7.1.2 does not know yet, but newer systems and their programs do.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

.set root_queues, 0x1fb40 // of 0x80 bytes, for the priorities low, default, high and background, each one with overcommit behind it

.set DISPATCH_QUEUE_OVERCOMMIT, 2

.set dispatch_time, 0x4124
.set _dispatch_timeout, 0x42b4
.set dispatch_walltime, 0x5c64
.set dispatch_source_set_timer, 0x5cdc

// A synchronous block waits for those that are on the queue before it only if other threads can run them meanwhile, which
// LibDispatchPatcher tells: a program without the thread dispatcher would wait for good. So would one that waits for the main queue
// from another thread, since the main thread has no run loop while the host calls a function. The block runs at once then.
.set _dispatch_main_q, 0x1f4c0
.set dq_running, 0x34

.macro wait_or_go wait, go
  adr x8, Llibrary + _dispatch_main_q
  cmp x0, x8
  b.eq \go
  stp x0, x1, [sp, #-0x20]!
  stp x2, x30, [sp, #0x10]
  ldr x8, Lcan_wait
  blr x8
  mov x8, x0
  ldp x2, x30, [sp, #0x10]
  ldp x0, x1, [sp], #0x20
  cbnz w8, \wait
  b \go
.endm

.org 0x3000 // where nothing is, behind the header
Lcan_wait:
  .quad 0 // a function in Java
Lsync:
  wait_or_go Llibrary + 0x72f4, Llibrary + 0x72e8
Lbarrier_sync:
  wait_or_go Llibrary + 0x9944, Llibrary + 0x9910
Lbarrier_sync_running:
  wait_or_go Llibrary + 0x9944, 1f
1:
  mov w8, #1
  add x9, x0, #dq_running
2:
  ldaxr w10, [x9]
  stxr w10, w8, [x9]
  cbnz w10, 2b
  b Llibrary + 0x9934

.org dispatch_time
  b Ltime

.org _dispatch_timeout
  b Ltimeout

// A global queue is asked for by a class of the quality of service too, since iOS 8. The library has had no queue for these.
// dispatch_queue_t dispatch_get_global_queue(intptr_t priority, uintptr_t flags)
.org 0x5174
  tst x1, #~DISPATCH_QUEUE_OVERCOMMIT
  b.ne 2f
  adr x8, Lpriorities
  adr x9, Lpriorities_end
1:
  ldrsh x10, [x8], #2
  ldrh w11, [x8], #2
  cmp x10, x0
  b.eq 3f
  cmp x8, x9
  b.lo 1b
2:
  mov x0, #0
  ret
3:
  adr x8, Llibrary + root_queues
  add x0, x8, x11, lsl #7
  add x0, x0, x1, lsl #6
  ret

.macro priority value, queue
  .short \value, \queue
.endm

Lpriorities:
  priority 0x15, 2 // QOS_CLASS_DEFAULT
  priority 0, 2 // DISPATCH_QUEUE_PRIORITY_DEFAULT, QOS_CLASS_UNSPECIFIED
  priority 0x21, 4 // QOS_CLASS_USER_INTERACTIVE, which has a queue of its own in newer systems
  priority 0x19, 4 // QOS_CLASS_USER_INITIATED
  priority 2, 4 // DISPATCH_QUEUE_PRIORITY_HIGH
  priority 0x11, 0 // QOS_CLASS_UTILITY
  priority -2, 0 // DISPATCH_QUEUE_PRIORITY_LOW
  priority -0x80, 0 // DISPATCH_QUEUE_PRIORITY_NON_INTERACTIVE
  priority 9, 6 // QOS_CLASS_BACKGROUND
  priority 5, 6 // QOS_CLASS_MAINTENANCE
  priority -0x8000, 6 // DISPATCH_QUEUE_PRIORITY_BACKGROUND
Lpriorities_end:

// Since iOS 14 a time can be one of the clock that goes on while the device sleeps, which the two highest bits tell: 0b10. Here
// that clock is the same one as that of the uptime. The library has taken such a time for one of the wall clock, far in the future.
.macro known_time register, function
  tbz \register, #63, 1f
  tbnz \register, #62, 1f
  and \register, \register, #0x7fffffffffffffff // DISPATCH_MONOTONICTIME_NOW is DISPATCH_TIME_NOW then
1:
  stp x29, x30, [sp, #-0x10]! // which is what the branch has replaced
  b Llibrary + \function + 4
.endm

Ltime:
  cmn x0, #2 // DISPATCH_WALLTIME_NOW, since iOS 12
  b.ne 1f
  mov x0, #0
  b Llibrary + dispatch_walltime
1:
  known_time x0, dispatch_time
Ltimeout:
  known_time x0, _dispatch_timeout
Lset_timer:
  known_time x1, dispatch_source_set_timer

.org 0x523c // dispatch_async, which has to stay

.org dispatch_source_set_timer
  b Lset_timer

.org 0x72e4 // dispatch_sync_f, with the last block of the queue in x8
  cbnz x8, Lsync

.org 0x990c // dispatch_barrier_sync_f, the same
  cbnz x8, Lbarrier_sync

.org 0x9928 // and with how many blocks run in w10
  cbnz w10, Lbarrier_sync_running
