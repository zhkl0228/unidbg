#include <asl.h>
#include <crt_externs.h>
#include <errno.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <notify.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <uuid/uuid.h>

// What the newer runtimes of Objective-C and Swift ask the system for, and others that are close to it

void os_system_version_get_current_version(uint32_t version[3]) {
  char text[32];
  size_t size = sizeof(text);
  sysctlbyname("kern.osproductversion", text, &size, NULL, 0);
  memset(version, 0, 3 * sizeof(*version));
  sscanf(text, "%u.%u.%u", &version[0], &version[1], &version[2]);
}

__attribute__((noreturn))
void abort_with_reason(uint32_t namespace, uint64_t code, const char *reason, uint64_t flags) {
  fprintf(stderr, "abort_with_reason namespace=%u, code=%llu, string=%s, flags=0x%llx\n", namespace, code, reason, flags);
  abort();
}

/** What a program for the SDK of the given version may rely on. The runtime then keeps to how older programs know it. */
bool dyld_program_sdk_at_least(uint64_t version) {
  return false;
}

uint32_t dyld_get_active_platform(void) {
  return 2; // PLATFORM_IOS
}

bool dyld_has_inserted_or_interposing_libraries(void) {
  return false;
}

bool _dyld_is_memory_immutable(const void *address, size_t size) {
  return false;
}

const struct mach_header *_dyld_get_prog_image_header(void) {
  return (const struct mach_header *) _NSGetMachExecuteHeader();
}

bool _dyld_get_image_uuid(const struct mach_header *header, uuid_t uuid) {
  const struct load_command *command = (const struct load_command *) ((const struct mach_header_64 *) header + 1);
  for (uint32_t i = 0; i < header->ncmds; i++) {
    if (command->cmd == LC_UUID) {
      memcpy(uuid, ((const struct uuid_command *) command)->uuid, sizeof(uuid_t));
      return true;
    }
    command = (const struct load_command *) ((const char *) command + command->cmdsize);
  }
  return false;
}

// There is no cache of all the libraries

const void *_dyld_get_shared_cache_range(size_t *size) {
  return NULL;
}

const char *_dyld_get_objc_selector(const char *name) {
  return NULL;
}

int _dyld_objc_class_count(void) {
  return 0;
}

void _dyld_for_each_objc_class(const char *name, void *block) {
}

void _dyld_for_each_objc_protocol(const char *name, void *block) {
}

bool _os_feature_enabled_simple_impl(const char *domain, const char *feature, bool fallback) {
  return false;
}

bool os_variant_allows_internal_security_policies(const char *subsystem) {
  return false;
}

bool os_lockdown_mode_enabled(void) {
  return false;
}

// There are no vouchers

void *voucher_copy(void) {
  return NULL;
}

void *voucher_adopt(void *voucher) {
  return NULL;
}

boolean_t voucher_mach_msg_set(mach_msg_header_t *message) {
  return false;
}

void voucher_mach_msg_clear(mach_msg_header_t *message) {
}

voucher_mach_msg_state_t voucher_mach_msg_adopt(mach_msg_header_t *message) {
  return NULL;
}

void voucher_mach_msg_revert(voucher_mach_msg_state_t state) {
}

kern_return_t mach_voucher_deallocate(mach_port_name_t voucher) {
  return KERN_SUCCESS;
}

boolean_t mach_task_is_self(task_name_t task) {
  return task == mach_task_self();
}

#define STATIC_KEYS 256 // those that pthread_key_create() does not give

int _pthread_setspecific_static(unsigned long key, void *value) {
  if (key >= STATIC_KEYS) {
    return EINVAL;
  }
  void **data;
  __asm__ ("mrs %0, TPIDRRO_EL0" : "=r"(data));
  data[key] = value;
  return 0;
}

bool notify_is_valid_token(int token) {
  uint64_t state;
  return token >= 0 && notify_get_state(token, &state) == NOTIFY_STATUS_OK;
}

int asl_log_message(int level, const char *format, ...) {
  va_list arguments;
  va_start(arguments, format);
  int result = asl_vlog(NULL, NULL, level, format, arguments);
  va_end(arguments);
  return result;
}
