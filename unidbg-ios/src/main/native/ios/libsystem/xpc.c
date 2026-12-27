#include <mach/mach.h>
#include <stdbool.h>
#include <unistd.h>
#include <xpc/xpc.h>

xpc_object_t xpc_copy_entitlement_for_token(const char *name, audit_token_t *token);

xpc_object_t xpc_copy_entitlement_for_self(const char *name) {
  audit_token_t token = {.val = {[5] = (unsigned int) getpid(), [7] = UINT32_MAX}}; // no version of the process: only its id counts
  return xpc_copy_entitlement_for_token(name, &token);
}

void xpc_connection_activate(xpc_connection_t connection) {
  xpc_connection_resume(connection); // each one is suspended at first
}

xpc_object_t xpc_dictionary_create_empty(void) {
  return xpc_dictionary_create(NULL, NULL, 0);
}

xpc_object_t xpc_array_create_empty(void) {
  return xpc_array_create(NULL, 0);
}

static xpc_object_t with_type(xpc_object_t value, xpc_type_t type) {
  return value && xpc_get_type(value) == type ? value : NULL;
}

xpc_object_t xpc_dictionary_get_dictionary(xpc_object_t dictionary, const char *key) {
  return with_type(xpc_dictionary_get_value(dictionary, key), XPC_TYPE_DICTIONARY);
}

xpc_object_t xpc_dictionary_get_array(xpc_object_t dictionary, const char *key) {
  return with_type(xpc_dictionary_get_value(dictionary, key), XPC_TYPE_ARRAY);
}

xpc_object_t xpc_array_get_dictionary(xpc_object_t array, size_t index) {
  return with_type(xpc_array_get_value(array, index), XPC_TYPE_DICTIONARY);
}

xpc_object_t xpc_array_get_array(xpc_object_t array, size_t index) {
  return with_type(xpc_array_get_value(array, index), XPC_TYPE_ARRAY);
}

const char *xpc_type_get_name(xpc_type_t type) {
  static const struct {
    xpc_type_t type;
    const char *name;
  } names[] = {
    {XPC_TYPE_CONNECTION, "connection"},
    {XPC_TYPE_ENDPOINT, "endpoint"},
    {XPC_TYPE_NULL, "null"},
    {XPC_TYPE_BOOL, "bool"},
    {XPC_TYPE_INT64, "int64"},
    {XPC_TYPE_UINT64, "uint64"},
    {XPC_TYPE_DOUBLE, "double"},
    {XPC_TYPE_DATE, "date"},
    {XPC_TYPE_DATA, "data"},
    {XPC_TYPE_STRING, "string"},
    {XPC_TYPE_UUID, "uuid"},
    {XPC_TYPE_FD, "fd"},
    {XPC_TYPE_SHMEM, "shmem"},
    {XPC_TYPE_ARRAY, "array"},
    {XPC_TYPE_DICTIONARY, "dictionary"},
    {XPC_TYPE_ERROR, "error"}
  };
  for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
    if (names[i].type == type) {
      return names[i].name;
    }
  }
  return NULL;
}
