#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <xpc/xpc.h>

/*
 * The functions of GCDTest. The blocks run on the threads that the kernel makes for libdispatch.
 */

/* libxpc of iOS has it, but the SDK does not let anyone call it */
extern xpc_connection_t create_mach_service(const char *name, dispatch_queue_t queue, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");

static uint64_t now_ms(void) {
  mach_timebase_info_data_t info;
  mach_timebase_info(&info);
  return mach_absolute_time() * info.numer / info.denom / 1000000;
}

static dispatch_queue_t global_queue(void) {
  return dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
}

/* value * 2 + 1, + 1000 if the block ran on this very thread */
int async(int value) {
  __block int result = 0;
  pthread_t self = pthread_self();
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  dispatch_async(global_queue(), ^{
    result = value * 2 + 1 + (pthread_equal(self, pthread_self()) ? 1000 : 0);
    dispatch_semaphore_signal(done);
  });
  dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
  return result;
}

/* the sum of 1 to count */
int async_many(int count) {
  static atomic_int sum;
  atomic_store(&sum, 0);
  dispatch_group_t group = dispatch_group_create();
  for (int i = 1; i <= count; i++) {
    dispatch_group_async(group, global_queue(), ^{
      atomic_fetch_add(&sum, i);
    });
  }
  dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
  return atomic_load(&sum);
}

/* a block of a group that waits for the caller: 1 if it has run */
int group_waits(void) {
  static int result;
  result = 0;
  dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
  dispatch_group_t group = dispatch_group_create();
  dispatch_group_async(group, global_queue(), ^{
    dispatch_semaphore_wait(semaphore, DISPATCH_TIME_FOREVER);
    result = 1;
  });
  dispatch_semaphore_signal(semaphore);
  dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
  return result;
}

/* a block that waits for the one after it: 21 if both ran, in the order they can */
int async_wait_for_each_other(void) {
  static int order;
  order = 0;
  dispatch_semaphore_t second = dispatch_semaphore_create(0);
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  dispatch_async(global_queue(), ^{
    dispatch_semaphore_wait(second, DISPATCH_TIME_FOREVER);
    order = order * 10 + 1;
    dispatch_semaphore_signal(done);
  });
  dispatch_async(global_queue(), ^{
    order = order * 10 + 2;
    dispatch_semaphore_signal(second);
  });
  dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
  return order;
}

/* a serial queue keeps the order: 1234 */
int serial(void) {
  static int order;
  order = 0;
  dispatch_queue_t queue = dispatch_queue_create("com.github.unidbg.serial", DISPATCH_QUEUE_SERIAL);
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  for (int i = 1; i <= 4; i++) {
    dispatch_async(queue, ^{
      order = order * 10 + i;
    });
  }
  dispatch_async(queue, ^{
    dispatch_semaphore_signal(done);
  });
  dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
  return order;
}

/* how many milliseconds it took */
int after(int ms) {
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  uint64_t start = now_ms();
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, ms * (int64_t) NSEC_PER_MSEC), global_queue(), ^{
    dispatch_semaphore_signal(done);
  });
  dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
  return (int) (now_ms() - start);
}

/* two timers, the later one set first: 21 */
int after_order(int first, int second) {
  static int order;
  order = 0;
  dispatch_group_t group = dispatch_group_create();
  dispatch_queue_t queue = dispatch_queue_create("com.github.unidbg.after", DISPATCH_QUEUE_SERIAL);
  int delays[] = {first, second};
  for (int i = 0; i < 2; i++) {
    dispatch_group_enter(group);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delays[i] * (int64_t) NSEC_PER_MSEC), queue, ^{
      order = order * 10 + i + 1;
      dispatch_group_leave(group);
    });
  }
  dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
  return order;
}

/* 1 if the handler gets the error for a service that launchd does not know */
int connect_to_no_service(void) {
  __block int result = 0;
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  xpc_connection_t connection = create_mach_service("com.github.unidbg.none", NULL, 0);
  xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
    result = event == XPC_ERROR_CONNECTION_INVALID ? 1 : 2;
    dispatch_semaphore_signal(done);
  });
  xpc_connection_resume(connection);
  xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
  xpc_connection_send_message(connection, message);
  dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
  return result;
}
