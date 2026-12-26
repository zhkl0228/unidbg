#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>

#include "io_test.h"

// Run loops of CoreFoundation, which wait for messages to ports: those of timers, of the main queue and of other threads that
// wake them up, for RunLoopTest. A function returns 0, or the line of what was wrong. The values are those of macOS, where
// "clang -dynamiclib -framework CoreFoundation" builds this too.

static int run(double seconds, int once) {
  return CFRunLoopRunInMode(kCFRunLoopDefaultMode, seconds, once);
}

static int fired;

static void on_timer(CFRunLoopTimerRef timer, void *info) {
  if (++fired == (long) info) {
    CFRunLoopStop(CFRunLoopGetCurrent());
  }
}

static CFRunLoopTimerRef add_timer(double delay, double interval, long stop) {
  CFRunLoopTimerContext context = {.info = (void *) stop};
  CFRunLoopTimerRef timer = CFRunLoopTimerCreate(NULL, CFAbsoluteTimeGetCurrent() + delay, interval, 0, 0, on_timer, &context);
  CFRunLoopAddTimer(CFRunLoopGetCurrent(), timer, kCFRunLoopDefaultMode);
  return timer;
}

static void remove_timer(CFRunLoopTimerRef timer) {
  CFRunLoopTimerInvalidate(timer);
  CFRelease(timer);
}

API int loop_timers() {
  fired = 0;
  long before = millis(); // the first delay starts when the timer is made
  CFRunLoopTimerRef timer = add_timer(0.02, 0.02, 3);
  CHECK(run(5, false) == kCFRunLoopRunStopped && fired == 3);
  long elapsed = millis() - before;
  CHECK(elapsed >= 55 && elapsed < 4000);
  remove_timer(timer);
  return 0;
}

// The time of the loop itself, which another thread measures
API int loop_timeouts() {
  fired = 0;
  CFRunLoopTimerRef timer = add_timer(10, 0, 0);
  long before = millis();
  CHECK(run(0.05, false) == kCFRunLoopRunTimedOut && fired == 0 && millis() - before >= 45);
  CFRunLoopTimerSetNextFireDate(timer, CFAbsoluteTimeGetCurrent() + 0.01); // earlier than it was
  CHECK(run(0.1, false) != kCFRunLoopRunStopped && fired == 1);
  remove_timer(timer);
  return 0;
}

static CFRunLoopRef loop;
static int performed;

static void on_source(void *info) {
  performed++;
  CFRunLoopStop(CFRunLoopGetCurrent());
}

static void do_signal_source(struct action *action) {
  CFRunLoopSourceSignal((CFRunLoopSourceRef) action->result);
  CFRunLoopWakeUp(loop);
}

static void do_perform(struct action *action) {
  CFRunLoopPerformBlock(loop, kCFRunLoopDefaultMode, ^{
    performed += 10;
    CFRunLoopStop(CFRunLoopGetCurrent());
  });
  CFRunLoopWakeUp(loop);
}

API int loop_wake_ups() {
  struct action action;
  CFRunLoopSourceContext context = {.perform = on_source};
  CFRunLoopSourceRef source = CFRunLoopSourceCreate(NULL, 0, &context);
  loop = CFRunLoopGetCurrent();
  performed = 0;
  CFRunLoopAddSource(loop, source, kCFRunLoopDefaultMode);
  CHECK(run(0, false) == kCFRunLoopRunTimedOut && performed == 0);
  later(&action, do_signal_source, 0, 0);
  action.result = (long) source;
  CHECK(run(5, false) == kCFRunLoopRunStopped && performed == 1);
  finish(&action);
  later(&action, do_perform, 0, 0);
  CHECK(run(5, false) == kCFRunLoopRunStopped && performed == 11);
  finish(&action);
  CFRunLoopSourceSignal(source);
  CHECK(run(5, true) == kCFRunLoopRunHandledSource && performed == 12);
  CFRunLoopRemoveSource(loop, source, kCFRunLoopDefaultMode);
  CFRelease(source);
  return 0;
}

struct message {
  mach_msg_header_t header;
  int value;
};

static int message_sum;

static void on_message(CFMachPortRef port, void *message, CFIndex size, void *info) {
  message_sum += ((struct message *) message)->value;
  if (++performed == 3) {
    CFRunLoopStop(CFRunLoopGetCurrent());
  }
}

static void do_send_messages(struct action *action) {
  for (int i = 1; i <= 3; i++) {
    struct message message = {.header = {.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), .msgh_size = sizeof(message), .msgh_remote_port = action->fd, .msgh_id = i}, .value = i * 7};
    action->result |= mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    usleep(3000);
  }
}

API int loop_ports() {
  struct action action;
  CFMachPortContext context = {0};
  Boolean free_info = false;
  CFMachPortRef port = CFMachPortCreate(NULL, on_message, &context, &free_info); // with a send right
  CHECK(port != NULL && !free_info && MACH_PORT_VALID(CFMachPortGetPort(port)));
  CFRunLoopSourceRef source = CFMachPortCreateRunLoopSource(NULL, port, 0);
  CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopDefaultMode);
  performed = message_sum = 0;
  later(&action, do_send_messages, CFMachPortGetPort(port), 0);
  CHECK(run(5, false) == kCFRunLoopRunStopped && performed == 3 && message_sum == 42 && finish(&action) == 0);
  mach_port_t name = CFMachPortGetPort(port);
  CFMachPortInvalidate(port);
  CHECK(!CFMachPortIsValid(port));
  CFRelease(source);
  CFRelease(port);
  mach_port_type_t type;
  for (int i = 0; i < 1000 && mach_port_type(mach_task_self(), name, &type) == KERN_SUCCESS; i++) {
    usleep(1000);
  }
  CHECK(mach_port_type(mach_task_self(), name, &type) == KERN_INVALID_NAME); // another thread has given up both rights
  return 0;
}

API int loop_main_queue() {
  __block int blocks = 0;
  for (int i = 0; i < 20; i++) {
    dispatch_async(dispatch_get_main_queue(), ^{
      blocks++;
    });
  }
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
    blocks += 100;
    CFRunLoopStop(CFRunLoopGetCurrent());
  });
  CFRunLoopTimerRef timer = add_timer(10, 0, 0); // so that the loop has something to wait for
  CHECK(run(5, false) == kCFRunLoopRunStopped && blocks == 120);
  dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
    usleep(10000);
    dispatch_async(dispatch_get_main_queue(), ^{
      blocks++;
      CFRunLoopStop(CFRunLoopGetCurrent());
    });
  });
  CHECK(run(5, false) == kCFRunLoopRunStopped && blocks == 121);
  remove_timer(timer);
  return 0;
}
