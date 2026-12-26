#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdlib.h>
#include <unistd.h>

// Which programs may use the cellular network. There is none here, so nothing is forbidden, and that never changes.
// SystemConfiguration loads this library, and relies on getting a client.

typedef struct cellular_usage_policy_client {
  int unused;
} *cellular_usage_policy_client_t;

__attribute__((visibility("default"))) cellular_usage_policy_client_t cellular_usage_policy_create_client(void) {
  return calloc(1, sizeof(struct cellular_usage_policy_client));
}

__attribute__((visibility("default"))) void cellular_usage_policy_destroy_client(cellular_usage_policy_client_t client) {
  free(client);
}

__attribute__((visibility("default"))) bool cellular_usage_policy_is_data_allowed_for_pid(cellular_usage_policy_client_t client, pid_t pid) {
  return true;
}

__attribute__((visibility("default"))) int cellular_usage_policy_set_changed_handler(cellular_usage_policy_client_t client, dispatch_queue_t queue, dispatch_block_t handler) {
  dispatch_async(queue, handler); // it waits for what holds at first
  return 0;
}
