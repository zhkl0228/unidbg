#include <errno.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <stdbool.h>
#include <stdlib.h>
#include "kernel.h"

uint64_t __thread_selfusage(void) {
  return (uint64_t) call_kernel(THREAD_SELFUSAGE, 0, 0, 0, 0);
}

// Called with the size of the frame in x9 or x10, and changes no register: a stack has all its pages here
__asm__ (".globl ___chkstk_darwin\n___chkstk_darwin:\nret");

// The class of a thread is only what it asked for itself: all of them have the same turns

static pthread_key_t qos_key;

static void make_qos_key(void) {
  pthread_key_create(&qos_key, NULL);
}

static pthread_key_t get_qos_key(void) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, make_qos_key);
  return qos_key;
}

qos_class_t qos_class_main(void) {
  return QOS_CLASS_USER_INTERACTIVE;
}

qos_class_t qos_class_self(void) {
  qos_class_t qos_class = (qos_class_t) (uintptr_t) pthread_getspecific(get_qos_key());
  return qos_class ? qos_class : pthread_main_np() ? qos_class_main() : QOS_CLASS_DEFAULT;
}

int pthread_set_qos_class_self_np(qos_class_t qos_class, int priority) {
  switch ((unsigned) qos_class) {
    case QOS_CLASS_USER_INTERACTIVE:
    case QOS_CLASS_USER_INITIATED:
    case QOS_CLASS_DEFAULT:
    case QOS_CLASS_UTILITY:
    case QOS_CLASS_BACKGROUND:
    case 0x05: // QOS_CLASS_MAINTENANCE
      return priority <= 0 && priority >= QOS_MIN_RELATIVE_PRIORITY ? pthread_setspecific(get_qos_key(), (void *) (uintptr_t) qos_class) : EINVAL;
    default:
      return EINVAL;
  }
}

int pthread_get_qos_class_np(pthread_t thread, qos_class_t *qos_class, int *priority) {
  if (qos_class) {
    *qos_class = thread == pthread_self() ? qos_class_self() : QOS_CLASS_DEFAULT;
  }
  if (priority) {
    *priority = 0;
  }
  return 0;
}

// The attributes of a thread have the class where iOS 7.1 uses nothing, with a mark as it does not clear that

#define QOS_MARK 0x514f5351U

struct attribute_qos {
  uint32_t mark;
  uint8_t qos_class;
  int8_t priority;
  uint16_t unused;
};

static struct attribute_qos *get_attribute_qos(const pthread_attr_t *attr) {
  return (struct attribute_qos *) ((const char *) (attr + 1) - sizeof(struct attribute_qos));
}

int pthread_attr_set_qos_class_np(pthread_attr_t *attr, qos_class_t qos_class, int priority) {
  *get_attribute_qos(attr) = (struct attribute_qos) {QOS_MARK, (uint8_t) qos_class, (int8_t) priority};
  return 0;
}

int pthread_attr_get_qos_class_np(pthread_attr_t *attr, qos_class_t *qos_class, int *priority) {
  struct attribute_qos qos = *get_attribute_qos(attr);
  bool known = qos.mark == QOS_MARK;
  if (qos_class) {
    *qos_class = known ? qos.qos_class : QOS_CLASS_UNSPECIFIED;
  }
  if (priority) {
    *priority = known ? qos.priority : 0;
  }
  return 0;
}

pthread_override_t pthread_override_qos_class_start_np(pthread_t thread, qos_class_t qos_class, int priority) {
  return malloc(1);
}

int pthread_override_qos_class_end_np(pthread_override_t override) {
  free(override);
  return 0;
}

int pthread_cpu_number_np(size_t *number) {
  *number = 0;
  return 0;
}

int pthread_jit_write_protect_supported_np(void) {
  return 0;
}

int pthread_create_from_mach_thread(pthread_t *thread, const pthread_attr_t *attr, void *(*start)(void *), void *argument) {
  return pthread_create(thread, attr, start, argument);
}

// iOS 7.1 keeps the policy in three bits

int pthread_mutexattr_getpolicy_np(const pthread_mutexattr_t *attr, int *policy) {
  if (attr->__sig != 0x4d545841) { // that of an attribute that is initialized
    return EINVAL;
  }
  *policy = *(const int *) (attr->__opaque + 4) >> 6 & 7;
  return 0;
}
