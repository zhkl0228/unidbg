#include "messages.h"
#include <errno.h>
#include <limits.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

// The log of iOS 10 and the activities of iOS 8. There is no logd: a message goes to the standard error, as those of NSLog and syslog do
// here. It looks as "log stream --style compact" shows it

typedef struct {
  void *isa;
  int references;
  int external_references;
} os_object;

os_object *_os_object_alloc(void *cls, size_t size);

#define OBJECT_CLASS(name) \
  void *name##_class[5] __asm__("_OBJC_CLASS_$_OS_os_" #name); \
  void *name##_metaclass[5] __asm__("_OBJC_METACLASS_$_OS_os_" #name)

OBJECT_CLASS(log);
OBJECT_CLASS(activity);

#define GLOBAL(name) {name##_class, INT_MAX, INT_MAX} // with these counts it is never freed

Class objc_initializeClassPair(Class superclass, const char *name, Class cls, Class metaclass);

__attribute__((constructor))
static void make_classes(void) {
  Class object = objc_getClass("OS_object");
  objc_registerClassPair(objc_initializeClassPair(object, "OS_os_log", (Class) log_class, (Class) log_metaclass));
  objc_registerClassPair(objc_initializeClassPair(object, "OS_os_activity", (Class) activity_class, (Class) activity_metaclass));
}

typedef struct log {
  os_object object;
  struct log *next;
  char *subsystem;
  char *category;
} *os_log_t;

struct log _os_log_default = {.object = GLOBAL(log)}, _os_log_disabled = {.object = GLOBAL(log)};

/** There is one for each pair of names, which is never freed. */
os_log_t os_log_create(const char *subsystem, const char *category) {
  static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
  static os_log_t logs;
  pthread_mutex_lock(&mutex);
  os_log_t log = logs;
  while (log && (strcmp(log->subsystem, subsystem) != 0 || strcmp(log->category, category) != 0)) {
    log = log->next;
  }
  if (!log) {
    log = calloc(1, sizeof(*log));
    log->object = (os_object) GLOBAL(log);
    log->subsystem = strdup(subsystem);
    log->category = strdup(category);
    log->next = logs;
    logs = log;
  }
  pthread_mutex_unlock(&mutex);
  return log;
}

os_log_t _os_log_create(void *image, const char *subsystem, const char *category) {
  return os_log_create(subsystem, category);
}

enum {
  TYPE_INFO = 1,
  TYPE_DEBUG = 2,
  TYPE_ERROR = 16,
  TYPE_FAULT = 17
};

enum mode {
  UNKNOWN,
  NORMAL,
  DISABLED,
  WITH_DEBUG
};

/** What the variable OS_ACTIVITY_MODE of the environment says, which a scheme of Xcode can set as well. */
static enum mode get_mode(void) {
  static enum mode mode;
  if (mode == UNKNOWN) {
    const char *name = getenv("OS_ACTIVITY_MODE");
    mode = !name ? NORMAL : strcmp(name, "disable") == 0 ? DISABLED : strcmp(name, "debug") == 0 ? WITH_DEBUG : NORMAL;
  }
  return mode;
}

bool os_log_type_enabled(os_log_t log, uint8_t type) {
  return log != &_os_log_disabled && get_mode() != DISABLED && (type != TYPE_DEBUG || get_mode() == WITH_DEBUG);
}

bool os_log_is_enabled(os_log_t log) {
  return log != &_os_log_disabled;
}

bool os_log_is_debug_enabled(os_log_t log) {
  return os_log_type_enabled(log, TYPE_DEBUG);
}

bool os_log_shim_enabled(void *address) {
  return true;
}

static const char *get_type_name(uint8_t type) {
  switch (type) {
    case TYPE_INFO:
      return "I ";
    case TYPE_DEBUG:
      return "Db";
    case TYPE_ERROR:
      return "E ";
    case TYPE_FAULT:
      return "F ";
    default:
      return "Df";
  }
}

static void write_message(os_log_t log, uint8_t type, const char *format, struct arguments *arguments) {
  int error = errno;
  char *message = make_message(format, arguments);
  size_t length = strlen(message);
  while (length && message[length - 1] == '\n') {
    length--;
  }

  struct timeval now;
  struct tm time;
  char seconds[40];
  uint64_t thread;
  gettimeofday(&now, NULL);
  strftime(seconds, sizeof(seconds), "%Y-%m-%d %H:%M:%S", localtime_r(&now.tv_sec, &time));
  pthread_threadid_np(NULL, &thread);
  bool named = log->subsystem;
  char *line;
  int size = asprintf(&line, "%s.%03d %s %s[%d:%llx] %s%s%s%s%s%.*s\n", seconds, now.tv_usec / 1000, get_type_name(type), getprogname(), getpid(), thread,
                      named ? "[" : "", named ? log->subsystem : "", named ? ":" : "", named ? log->category : "", named ? "] " : "", (int) length, message);
  write(STDERR_FILENO, line, (size_t) size);
  free(line);
  free(message);
  errno = error;
}

void _os_log_impl(void *image, os_log_t log, uint8_t type, const char *format, uint8_t *arguments, uint32_t size) {
  if (os_log_type_enabled(log, type)) {
    write_message(log, type, format, &(struct arguments) {.encoded = arguments + 2, .count = arguments[1], .error = errno});
  }
}

void _os_log_debug_impl(void *image, os_log_t log, uint8_t type, const char *format, uint8_t *arguments, uint32_t size) {
  _os_log_impl(image, log, type, format, arguments, size);
}

void _os_log_error_impl(void *image, os_log_t log, uint8_t type, const char *format, uint8_t *arguments, uint32_t size) {
  _os_log_impl(image, log, type, format, arguments, size);
}

void _os_log_fault_impl(void *image, os_log_t log, uint8_t type, const char *format, uint8_t *arguments, uint32_t size) {
  _os_log_impl(image, log, type, format, arguments, size);
}

void _os_log_internal(void *image, os_log_t log, uint8_t type, const char *format, ...) {
  if (os_log_type_enabled(log, type)) {
    struct arguments arguments = {.error = errno};
    va_start(arguments.list, format);
    write_message(log, type, format, &arguments);
    va_end(arguments.list);
  }
}

// A message that the caller fills in and sends, as the functions of Swift do

struct pack {
  uint64_t continuous_time;
  struct timespec wall_time;
  const void *image;
  const void *address; // which the caller sets
  const char *format;
  int error;
  uint8_t arguments[];
};

size_t _os_log_pack_size(size_t size) {
  return sizeof(struct pack) + size;
}

/** Gives where the arguments go. */
uint8_t *_os_log_pack_fill(struct pack *pack, size_t size, int error, const void *image, const char *format) {
  *pack = (struct pack) {.image = image, .format = format, .error = error};
  return pack->arguments;
}

void os_log_pack_send(struct pack *pack, os_log_t log, uint8_t type) {
  if (os_log_type_enabled(log, type)) {
    write_message(log, type, pack->format, &(struct arguments) {.encoded = pack->arguments + 2, .count = pack->arguments[1], .error = pack->error});
  }
}

void _os_log_set_nscf_formatter(void *formatter) {
}

bool os_trace_info_enabled(void) {
  return true;
}

bool os_trace_debug_enabled(void) {
  return get_mode() == WITH_DEBUG;
}

/** A trace has other numbers for the types, see os/trace.h. */
static uint8_t get_log_type(uint8_t trace_type) {
  switch (trace_type) {
    case 0x2:
      return TYPE_DEBUG;
    case 0x4:
      return TYPE_INFO;
    case 0x41:
      return TYPE_ERROR;
    case 0xc1:
      return TYPE_FAULT;
    default:
      return 0;
  }
}

/** @param buffer the values, the size of each, and how many there are */
void _os_trace_with_buffer(void *image, const char *format, uint8_t type, const uint8_t *buffer, size_t size, void *payload) {
  uint8_t count = buffer[size - 1];
  const uint8_t *sizes = buffer + size - 1 - count;
  uint8_t encoded[size + 2 * count];
  uint8_t *next = encoded;
  for (int i = 0; i < count; i++) {
    *next++ = 0; // a scalar
    *next++ = sizes[i];
    memcpy(next, buffer, sizes[i]);
    next += sizes[i];
    buffer += sizes[i];
  }
  uint8_t log_type = get_log_type(type);
  if (os_log_type_enabled(&_os_log_default, log_type)) {
    write_message(&_os_log_default, log_type, format, &(struct arguments) {.encoded = encoded, .count = count, .error = errno});
  }
}

// The signposts of iOS 12. Nobody is told of them: only Instruments shows them on a device

bool os_signpost_enabled(os_log_t log) {
  const char *category = log->category;
  bool isDynamic = category && (strcmp(category, "DynamicTracing") == 0 || strcmp(category, "DynamicStackTracing") == 0);
  return os_log_type_enabled(log, 0) && !isDynamic;
}

uint64_t os_signpost_id_generate(os_log_t log) {
  static _Atomic(uint64_t) last;
  return log == &_os_log_disabled ? 0 : ++last;
}

uint64_t os_signpost_id_make_with_pointer(os_log_t log, const void *pointer) {
  return log == &_os_log_disabled ? 0 : (uintptr_t) pointer;
}

void _os_signpost_emit_with_name_impl(void *image, os_log_t log, uint8_t type, uint64_t id, const char *name, const char *format, uint8_t *arguments, uint32_t size) {
}

uint8_t *_os_signpost_pack_fill(struct pack *pack, size_t size, int error, const void *image, const char *format, const char *name, uint64_t id) {
  return _os_log_pack_fill(pack, size, error, image, format);
}

void _os_signpost_pack_send(struct pack *pack, os_log_t log, uint8_t type) {
}

int kdebug_signpost(uint32_t code, uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
  return 0;
}

int kdebug_signpost_start(uint32_t code, uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
  return 0;
}

int kdebug_signpost_end(uint32_t code, uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
  return 0;
}

// An activity is only the number that a program can ask for. Those of a device go with a block to the thread that runs it, those here do not

typedef struct activity {
  os_object object;
  uint64_t id;
  uint64_t parent;
} *os_activity_t;

typedef struct {
  os_activity_t previous;
  uint64_t unused;
} *os_activity_scope_state_t;

struct activity _os_activity_none = {.object = GLOBAL(activity)}, _os_activity_current = {.object = GLOBAL(activity)};

enum {
  DETACHED = 1,
  IF_NONE_PRESENT = 2
};

void *os_retain(void *object);
void os_release(void *object);

static pthread_key_t current_key;

static void make_current_key(void) {
  pthread_key_create(&current_key, NULL);
}

static os_activity_t get_current(void) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, make_current_key);
  os_activity_t current = pthread_getspecific(current_key);
  return current ? current : &_os_activity_none;
}

/** Gives the one before. */
static os_activity_t set_current(os_activity_t activity) {
  os_activity_t previous = get_current();
  pthread_setspecific(current_key, activity);
  return previous;
}

os_activity_t _os_activity_create(void *image, const char *description, os_activity_t parent, uint32_t flags) {
  static _Atomic(uint64_t) last;
  os_activity_t current = get_current();
  if (flags & IF_NONE_PRESENT && current->id) {
    return os_retain(current);
  }
  if (parent == &_os_activity_current) {
    parent = current;
  }
  os_activity_t activity = (os_activity_t) _os_object_alloc(activity_class, sizeof(*activity));
  activity->id = ++last;
  activity->parent = flags & DETACHED || !parent ? 0 : parent->id;
  return activity;
}

uint64_t os_activity_get_identifier(os_activity_t activity, uint64_t *parent) {
  if (activity == &_os_activity_current) {
    activity = get_current();
  }
  if (parent) {
    *parent = activity->parent;
  }
  return activity->id;
}

unsigned int os_activity_get_active(uint64_t *ids, unsigned int *count) {
  uint64_t active[] = {get_current()->id, get_current()->parent};
  unsigned int found = 0;
  while (found < 2 && found < *count && active[found]) {
    ids[found] = active[found];
    found++;
  }
  *count = found;
  return found;
}

void os_activity_scope_enter(os_activity_t activity, os_activity_scope_state_t state) {
  state->previous = set_current(os_retain(activity));
}

void os_activity_scope_leave(os_activity_scope_state_t state) {
  os_release(set_current(state->previous));
}

void os_activity_apply_f(os_activity_t activity, void *context, void (*function)(void *)) {
  __typeof__(*(os_activity_scope_state_t) 0) state;
  os_activity_scope_enter(activity, &state);
  function(context);
  os_activity_scope_leave(&state);
}

struct block {
  void *isa;
  int flags;
  int reserved;
  void (*invoke)(void *);
};

void os_activity_apply(os_activity_t activity, struct block *block) {
  os_activity_apply_f(activity, block, block->invoke);
}

void _os_activity_initiate_f(void *image, const char *description, uint32_t flags, void *context, void (*function)(void *)) {
  os_activity_t activity = _os_activity_create(image, description, &_os_activity_current, flags);
  os_activity_apply_f(activity, context, function);
  os_release(activity);
}

void _os_activity_initiate(void *image, const char *description, uint32_t flags, struct block *block) {
  _os_activity_initiate_f(image, description, flags, block, block->invoke);
}

// Those that were numbers themselves, up to iOS 9

uint64_t _os_activity_start(void *image, const char *description, uint32_t flags) {
  return 0;
}

void os_activity_end(uint64_t activity) {
}

void _os_activity_label_useraction(void *image, const char *name) {
}

void _os_activity_set_breadcrumb(void *image, const char *name) {
}
