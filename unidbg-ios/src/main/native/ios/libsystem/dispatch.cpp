#include <dispatch/dispatch.h>
#include <Block.h>
#include <objc/runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>

// The functions of libdispatch since iOS 8, made with those of iOS 7.1. A class of the quality of service changes nothing, and
// an assertion of the queue that runs does not check anything.

extern "C" {

void *_os_object_retain(void *object);
void _os_object_release(void *object);
dispatch_queue_t create_with_target(const char *label, dispatch_queue_attr_t attr, dispatch_queue_t target) __asm__("_dispatch_queue_create_with_target$V2");
void assert_queue(dispatch_queue_t queue) __asm__("_dispatch_assert_queue$V2");
void assert_queue_not(dispatch_queue_t queue) __asm__("_dispatch_assert_queue_not$V2");

// A job of the concurrency of Swift is an object whose class tells how it is run, as the classes of libdispatch do

struct job_class {
  void *objc_class[5]; // the first one is the kind of the metadata
  uintptr_t type;
  void (*invoke)(void *job, void *context, uint32_t flags);
};

static void run_job(void *job) {
  (*(const job_class **) job)->invoke(job, NULL, 0);
}

void dispatch_async_swift_job(dispatch_queue_t queue, void *job, dispatch_qos_class_t qos) {
  dispatch_async_f(queue, job, run_job);
}

void *os_retain(void *object) {
  return object ? _os_object_retain(object) : NULL;
}

void os_release(void *object) {
  if (object) {
    _os_object_release(object);
  }
}

// What block a dispatch_block_t of dispatch_block_create runs, and who waits for that. It is what the block has captured

static const unsigned long MAGIC = 0xD159B10C;

struct block_data {
  unsigned long magic = MAGIC;
  dispatch_block_t block;
  dispatch_group_t group = dispatch_group_create();
  mutable bool cancelled = false, performed = false;

  explicit block_data(dispatch_block_t block) : block(Block_copy(block)) {
    dispatch_group_enter(group);
  }

  block_data(const block_data &other) : block_data(other.block) {
  }

  ~block_data() {
    leave();
    dispatch_release(group);
    Block_release(block);
  }

  void leave() const {
    if (!__atomic_exchange_n(&performed, true, __ATOMIC_ACQ_REL)) {
      dispatch_group_leave(group);
    }
  }

  void perform() const {
    if (!cancelled) {
      block();
    }
    leave();
  }
};

struct block_layout {
  void *isa;
  int flags;
  int reserved;
  void (*invoke)(void *);
  void *descriptor;
  block_data data;
};

static const block_data &get_data(dispatch_block_t block) {
  const block_data &data = ((const block_layout *) block)->data;
  if (data.magic != MAGIC) {
    fprintf(stderr, "BUG IN CLIENT OF LIBDISPATCH: %p is no block of dispatch_block_create\n", (void *) block);
    abort();
  }
  return data;
}

dispatch_block_t dispatch_block_create(dispatch_block_flags_t flags, dispatch_block_t block) {
  if (flags & ~0x3fUL) {
    return NULL;
  }
  block_data data(block);
  return Block_copy(^{
    data.perform();
  });
}

dispatch_block_t dispatch_block_create_with_qos_class(dispatch_block_flags_t flags, dispatch_qos_class_t qos_class, int priority, dispatch_block_t block) {
  return dispatch_block_create(flags, block);
}

void dispatch_block_perform(dispatch_block_flags_t flags, DISPATCH_NOESCAPE dispatch_block_t block) {
  block();
}

intptr_t dispatch_block_wait(dispatch_block_t block, dispatch_time_t timeout) {
  return dispatch_group_wait(get_data(block).group, timeout);
}

void dispatch_block_notify(dispatch_block_t block, dispatch_queue_t queue, dispatch_block_t notification) {
  dispatch_group_notify(get_data(block).group, queue, notification);
}

void dispatch_block_cancel(dispatch_block_t block) {
  get_data(block).cancelled = true;
}

intptr_t dispatch_block_testcancel(dispatch_block_t block) {
  return get_data(block).cancelled;
}

// A queue is never inactive. A source is suspended when it is made, and installed when it has run after it was resumed

#define SUSPEND_COUNT(object) (*(volatile int *) ((char *) (object) + 0x30)) // of a dispatch_object_s
#define SUSPENDED 2
#define SOURCE_FLAGS(source) (*(volatile unsigned short *) ((char *) (source) + 0x7c)) // of a dispatch_source_s
#define IS_INSTALLED 4

extern struct objc_class source_class __asm__("_OBJC_CLASS_$_OS_dispatch_source");

void dispatch_activate(dispatch_object_t object) {
  if (*(void **) object == &source_class && SUSPEND_COUNT(object) >= SUSPENDED && !(SOURCE_FLAGS(object) & IS_INSTALLED)) {
    dispatch_resume(object);
  }
}

dispatch_queue_attr_t dispatch_queue_attr_make_initially_inactive(dispatch_queue_attr_t attr) {
  return attr;
}

dispatch_queue_attr_t dispatch_queue_attr_make_with_autorelease_frequency(dispatch_queue_attr_t attr, dispatch_autorelease_frequency_t frequency) {
  return attr;
}

dispatch_queue_attr_t dispatch_queue_attr_make_with_qos_class(dispatch_queue_attr_t attr, dispatch_qos_class_t qos_class, int priority) {
  return attr;
}

// The classes that newer systems have for each kind of queue. Swift goes by them: a serial queue can run an actor. Every queue stays an
// OS_dispatch_queue, since libdispatch only takes an object for its own when it has one of the classes of iOS 7.1, but it says that it
// is of the class for its kind.

#define QUEUE_CLASS(name) \
  void *name[5] __asm__("_OBJC_CLASS_$_OS_dispatch_" #name); \
  void *name##_metaclass[5] __asm__("_OBJC_METACLASS_$_OS_dispatch_" #name)

QUEUE_CLASS(queue_serial_executor);
QUEUE_CLASS(queue_serial);
QUEUE_CLASS(queue_concurrent);
QUEUE_CLASS(workloop);

Class objc_initializeClassPair(Class superclass, const char *name, Class cls, Class metaclass);

static Class make_class(Class superclass, const char *name, void *cls, void *metaclass) {
  Class made = objc_initializeClassPair(superclass, name, (Class) cls, (Class) metaclass);
  objc_registerClassPair(made);
  return made;
}

#define WIDTH(queue) (*(volatile int *) ((char *) (queue) + 0x50)) // of a dispatch_queue_s

static BOOL is_kind_of_class(id queue, SEL, Class wanted) {
  Class cls = object_getClass(queue);
  if (cls == objc_getClass("OS_dispatch_queue")) {
    cls = (Class) (WIDTH(queue) == 1 ? &queue_serial : &queue_concurrent);
  }
  while (cls && cls != wanted) {
    cls = class_getSuperclass(cls);
  }
  return cls != nil;
}

__attribute__((constructor))
static void make_queue_classes(void) {
  Class queue = objc_getClass("OS_dispatch_queue");
  Class executor = make_class(queue, "OS_dispatch_queue_serial_executor", queue_serial_executor, queue_serial_executor_metaclass);
  make_class(executor, "OS_dispatch_queue_serial", queue_serial, queue_serial_metaclass);
  make_class(executor, "OS_dispatch_workloop", workloop, workloop_metaclass);
  make_class(queue, "OS_dispatch_queue_concurrent", queue_concurrent, queue_concurrent_metaclass);
  class_addMethod(queue, sel_registerName("isKindOfClass:"), (IMP) is_kind_of_class, "B@:#");
}

dispatch_queue_t create_with_target(const char *label, dispatch_queue_attr_t attr, dispatch_queue_t target) {
  dispatch_queue_t queue = dispatch_queue_create(label, attr);
  if (target) {
    dispatch_set_target_queue(queue, target);
  }
  return queue;
}

dispatch_qos_class_t dispatch_queue_get_qos_class(dispatch_queue_t queue, int *priority) {
  if (priority) {
    *priority = 0;
  }
  return QOS_CLASS_UNSPECIFIED;
}

void dispatch_set_qos_class_floor(dispatch_object_t object, dispatch_qos_class_t qos_class, int priority) {
}

void assert_queue(dispatch_queue_t queue) {
}

void assert_queue_not(dispatch_queue_t queue) {
}

void dispatch_assert_queue_barrier(dispatch_queue_t queue) {
}

void dispatch_async_and_wait(dispatch_queue_t queue, DISPATCH_NOESCAPE dispatch_block_t block) {
  dispatch_sync(queue, block);
}

void dispatch_async_and_wait_f(dispatch_queue_t queue, void *context, dispatch_function_t work) {
  dispatch_sync_f(queue, context, work);
}

void dispatch_barrier_async_and_wait(dispatch_queue_t queue, DISPATCH_NOESCAPE dispatch_block_t block) {
  dispatch_barrier_sync(queue, block);
}

void dispatch_barrier_async_and_wait_f(dispatch_queue_t queue, void *context, dispatch_function_t work) {
  dispatch_barrier_sync_f(queue, context, work);
}

// A workload loop is a serial queue here

dispatch_workloop_t dispatch_workloop_create(const char *label) {
  return (dispatch_workloop_t) dispatch_queue_create(label, NULL);
}

dispatch_workloop_t dispatch_workloop_create_inactive(const char *label) {
  return dispatch_workloop_create(label);
}

void dispatch_workloop_set_autorelease_frequency(dispatch_workloop_t workloop, dispatch_autorelease_frequency_t frequency) {
}

struct dispatch_source_type_s { // of iOS 7.1
  struct kevent64_s event;
  unsigned long mask;
  void (*init)(void);
  void *unused;
};

static void no_init(void) {
}

static void unsupported(void) {
  fputs("DISPATCH_SOURCE_TYPE_DATA_REPLACE is not supported\n", stderr);
  abort();
}

extern const struct dispatch_source_type_s _dispatch_source_type_memorypressure = {
  .event = {.filter = -14, .flags = EV_DISPATCH}, // EVFILT_MEMORYSTATUS
  .mask = DISPATCH_MEMORYPRESSURE_NORMAL | DISPATCH_MEMORYPRESSURE_WARN | DISPATCH_MEMORYPRESSURE_CRITICAL,
  .init = no_init,
};

extern const struct dispatch_source_type_s _dispatch_source_type_data_replace = {
  .init = unsupported,
};

}
