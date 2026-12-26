#include <errno.h>
#include <pthread.h>
#include <pthread/qos.h>
#include "kernel.h"

int __ulock_wait(uint32_t operation, void *address, uint64_t value, uint32_t micros) {
  return (int) call_kernel(515, operation, (uint64_t) address, value, micros);
}

int __ulock_wake(uint32_t operation, void *address, uint64_t value) {
  return (int) call_kernel(516, operation, (uint64_t) address, value, 0);
}

uint64_t __thread_selfusage(void) {
  return (uint64_t) call_kernel(482, 0, 0, 0, 0);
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

int pthread_attr_set_qos_class_np(pthread_attr_t *attr, qos_class_t qos_class, int priority) {
  return 0;
}
