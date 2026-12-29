#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/notify.h>
#include <mach/semaphore.h>
#include <mach/task.h>
#include <mach/vm_map.h>
#include <sys/mman.h>

#include "event_test.h"

#pragma clang diagnostic ignored "-Wdeprecated-declarations" // mach_port_destroy

// The rights to ports, the messages that go through them, what tells of these, and memory, for MachPortTest. A function returns 0, or
// the line of what was wrong. The values are those of macOS, where the functions run too.

#define SEND MACH_PORT_RIGHT_SEND
#define RECEIVE MACH_PORT_RIGHT_RECEIVE
#define SEND_ONCE MACH_PORT_RIGHT_SEND_ONCE
#define PORT_SET MACH_PORT_RIGHT_PORT_SET
#define DEAD_NAME MACH_PORT_RIGHT_DEAD_NAME

#define SELF mach_task_self()
#define SIZE_OF(notification) (sizeof(notification) - sizeof(mach_msg_format_0_trailer_t)) // the structures have the trailer too
#define SUCCESS(call) CHECK((call) == KERN_SUCCESS)

// Which are not in the headers of the SDK
mach_port_t mach_reply_port(void);
mach_port_t mk_timer_create(void);
kern_return_t mk_timer_destroy(mach_port_t name);
kern_return_t mk_timer_arm(mach_port_t name, uint64_t expire_time);
kern_return_t mk_timer_cancel(mach_port_t name, uint64_t *result_time);

static mach_port_t new_right(mach_port_right_t right) {
  mach_port_t name = MACH_PORT_NULL;
  return mach_port_allocate(SELF, right, &name) == KERN_SUCCESS ? name : MACH_PORT_NULL;
}

static mach_port_t new_port() {
  return new_right(RECEIVE);
}

// A port with a send right
static mach_port_t new_send_port() {
  mach_port_t port = new_port();
  mach_port_insert_right(SELF, port, port, MACH_MSG_TYPE_MAKE_SEND);
  return port;
}

static void destroy_port(mach_port_t port) {
  mach_port_mod_refs(SELF, port, RECEIVE, -1);
}

// How many references there are to a right, or the negative error
static int refs_of(mach_port_t name, mach_port_right_t right) {
  mach_port_urefs_t refs = 0;
  kern_return_t result = mach_port_get_refs(SELF, name, right, &refs);
  return result == KERN_SUCCESS ? (int) refs : -result;
}

static int type_of(mach_port_t name) {
  mach_port_type_t type = 0;
  kern_return_t result = mach_port_type(SELF, name, &type);
  return result == KERN_SUCCESS ? (int) type : -result;
}

static mach_port_status_t status_of(mach_port_t port) {
  mach_port_status_t status;
  mach_msg_type_number_t count = MACH_PORT_RECEIVE_STATUS_COUNT;
  memset(&status, 0x55, sizeof(status));
  mach_port_get_attributes(SELF, port, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t) &status, &count);
  return status;
}

// How many send rights there are, those on their way in messages among them
static int rights_of(mach_port_t port) {
  mach_port_rights_t rights = 0;
  kern_return_t result = mach_port_get_srights(SELF, port, &rights);
  return result == KERN_SUCCESS ? (int) rights : -result;
}

struct message {
  mach_msg_header_t header;
  int value;
};

// The message that receive got
static struct {
  union {
    struct message message;
    mach_msg_header_t header;
    mach_dead_name_notification_t dead_name;
    mach_no_senders_notification_t no_senders;
    mach_port_deleted_notification_t deleted;
    mach_port_destroyed_notification_t destroyed;
    char bytes[1024];
  };
} received;

static void set_header(mach_msg_header_t *header, int size, mach_port_t port, int disposition, mach_port_t reply, int reply_disposition, int id) {
  memset(header, 0, size);
  header->msgh_bits = MACH_MSGH_BITS(disposition, reply_disposition);
  header->msgh_size = size;
  header->msgh_remote_port = port;
  header->msgh_local_port = reply;
  header->msgh_id = id;
}

static struct message sent; // the last one, which the kernel gives back when it cannot send it

static int send_with_reply(mach_port_t port, int disposition, mach_port_t reply, int reply_disposition, int id, int timeout) {
  set_header(&sent.header, sizeof(sent), port, disposition, reply, reply_disposition, id);
  sent.value = id * 2;
  return mach_msg(&sent.header, MACH_SEND_MSG | (timeout < 0 ? 0 : MACH_SEND_TIMEOUT), sizeof(sent), 0, MACH_PORT_NULL, timeout < 0 ? 0 : timeout, MACH_PORT_NULL);
}

static int send_to(mach_port_t port, int disposition, int id) {
  return send_with_reply(port, disposition, MACH_PORT_NULL, 0, id, 0);
}

static int receive_with(mach_port_t port, int options, int size, int timeout) {
  memset(&received, 0x55, sizeof(received));
  return mach_msg(&received.header, MACH_RCV_MSG | options | (timeout < 0 ? 0 : MACH_RCV_TIMEOUT), 0, size, port, timeout < 0 ? 0 : timeout, MACH_PORT_NULL);
}

static int receive(mach_port_t port) {
  return receive_with(port, 0, sizeof(received), 0);
}

static int no_message(mach_port_t port) {
  return receive(port) == MACH_RCV_TIMED_OUT;
}

// Whether the next message has this id, and what send_with_reply put into it
static int got(mach_port_t port, int id) {
  return receive(port) == MACH_MSG_SUCCESS && received.header.msgh_id == id && received.header.msgh_size == sizeof(struct message) && received.message.value == id * 2;
}

static void *get_thread_port(void *arg) {
  *(mach_port_t *) arg = mach_thread_self();
  return NULL;
}

API int port_names() {
  mach_port_t a = new_port(), b = new_port(), thread, set = new_right(PORT_SET), dead = new_right(DEAD_NAME);
  start();
  CHECK(MACH_PORT_VALID(a) && MACH_PORT_VALID(b) && a != b && a != SELF && b != SELF);
  CHECK(type_of(a) == MACH_PORT_TYPE_RECEIVE && type_of(set) == MACH_PORT_TYPE_PORT_SET && type_of(dead) == MACH_PORT_TYPE_DEAD_NAME);
  CHECK(refs_of(a, RECEIVE) == 1 && refs_of(a, SEND) == 0 && refs_of(set, PORT_SET) == 1 && refs_of(dead, DEAD_NAME) == 1);
  CHECK(type_of(SELF) == MACH_PORT_TYPE_SEND && refs_of(SELF, SEND) >= 1);

  mach_port_t reply = mach_reply_port();
  CHECK(reply != a && reply != b && (type_of(reply) & MACH_PORT_TYPE_RECEIVE) && reply != mach_reply_port());
  thread = mach_thread_self();
  CHECK(thread == mach_thread_self() && thread == pthread_mach_thread_np(pthread_self()) && (type_of(thread) & MACH_PORT_TYPE_SEND));
  int refs = refs_of(thread, SEND);
  SUCCESS(mach_port_deallocate(SELF, thread));
  CHECK(refs_of(thread, SEND) == refs - 1);
  mach_port_deallocate(SELF, thread);
  mach_port_t host = mach_host_self();
  CHECK(host != SELF && host != thread && host == mach_host_self());

  pthread_t other;
  mach_port_t other_port = MACH_PORT_NULL;
  pthread_create(&other, NULL, get_thread_port, &other_port);
  pthread_join(other, NULL);
  CHECK(MACH_PORT_VALID(other_port) && other_port != thread);
  for (int i = 0; i < 1000 && type_of(other_port) != MACH_PORT_TYPE_DEAD_NAME; i++) {
    usleep(1000);
  }
  CHECK(type_of(other_port) == MACH_PORT_TYPE_DEAD_NAME && refs_of(other_port, DEAD_NAME) == 1); // the thread has ended
  SUCCESS(mach_port_deallocate(SELF, other_port));

  mach_port_name_array_t names;
  mach_port_type_array_t types;
  mach_msg_type_number_t name_count, type_count;
  SUCCESS(mach_port_names(SELF, &names, &name_count, &types, &type_count));
  CHECK(name_count == type_count && name_count >= 6);
  int found = 0;
  for (int i = 0; i < name_count; i++) {
    found += names[i] == a && types[i] == MACH_PORT_TYPE_RECEIVE;
    found += names[i] == set && types[i] == MACH_PORT_TYPE_PORT_SET;
    found += names[i] == dead && types[i] == MACH_PORT_TYPE_DEAD_NAME;
    found += names[i] == SELF && types[i] == MACH_PORT_TYPE_SEND;
  }
  CHECK(found == 4);
  SUCCESS(vm_deallocate(SELF, (vm_address_t) names, name_count * sizeof(*names)));
  SUCCESS(vm_deallocate(SELF, (vm_address_t) types, type_count * sizeof(*types)));

  SUCCESS(mach_port_mod_refs(SELF, a, RECEIVE, -1));
  CHECK(type_of(a) == -KERN_INVALID_NAME && refs_of(a, RECEIVE) == -KERN_INVALID_NAME);
  mach_port_t next = new_port();
  CHECK(next != a); // the name is another one, although it may have the same index
  destroy_port(next);
  SUCCESS(mach_port_destroy(SELF, b));
  SUCCESS(mach_port_destroy(SELF, set));
  SUCCESS(mach_port_destroy(SELF, dead));
  CHECK(type_of(b) == -KERN_INVALID_NAME && type_of(set) == -KERN_INVALID_NAME && type_of(dead) == -KERN_INVALID_NAME);
  return 0;
}

API int port_rights() {
  mach_port_t port = new_port();
  SUCCESS(mach_port_insert_right(SELF, port, port, MACH_MSG_TYPE_MAKE_SEND));
  CHECK(type_of(port) == MACH_PORT_TYPE_SEND_RECEIVE && refs_of(port, SEND) == 1);
  SUCCESS(mach_port_insert_right(SELF, port, port, MACH_MSG_TYPE_MAKE_SEND));
  SUCCESS(mach_port_insert_right(SELF, port, port, MACH_MSG_TYPE_COPY_SEND));
  SUCCESS(mach_port_mod_refs(SELF, port, SEND, 2));
  CHECK(refs_of(port, SEND) == 5);
  mach_port_status_t status = status_of(port);
  CHECK(status.mps_srights == 1 && status.mps_mscount == 2 && status.mps_sorights == 0 && status.mps_qlimit == MACH_PORT_QLIMIT_DEFAULT);
  CHECK(status.mps_msgcount == 0 && status.mps_seqno == 0 && status.mps_pset == 0 && !status.mps_nsrequest && !status.mps_pdrequest);
  SUCCESS(mach_port_mod_refs(SELF, port, SEND, -4));
  CHECK(refs_of(port, SEND) == 1);

  mach_port_t once = MACH_PORT_NULL, once2 = MACH_PORT_NULL;
  mach_msg_type_name_t type = 0;
  SUCCESS(mach_port_extract_right(SELF, port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &type));
  CHECK(type == MACH_MSG_TYPE_PORT_SEND_ONCE && once != port);
  SUCCESS(mach_port_extract_right(SELF, port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once2, &type));
  CHECK(once2 != once && type_of(once) == MACH_PORT_TYPE_SEND_ONCE && refs_of(once, SEND_ONCE) == 1);
  CHECK(status_of(port).mps_sorights == 2);
  SUCCESS(mach_port_deallocate(SELF, once));
  CHECK(receive(port) == MACH_MSG_SUCCESS && received.header.msgh_id == MACH_NOTIFY_SEND_ONCE); // in place of the message that was to come
  CHECK(received.header.msgh_size == sizeof(mach_msg_header_t) && received.header.msgh_local_port == port && received.header.msgh_remote_port == MACH_PORT_NULL);
  CHECK(received.header.msgh_bits == MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND_ONCE));
  CHECK(status_of(port).mps_sorights == 1 && status_of(port).mps_seqno == 1);

  mach_port_t same = MACH_PORT_NULL;
  SUCCESS(mach_port_extract_right(SELF, port, MACH_MSG_TYPE_COPY_SEND, &same, &type));
  CHECK(same == port && type == MACH_MSG_TYPE_PORT_SEND && refs_of(port, SEND) == 2);
  SUCCESS(mach_port_deallocate(SELF, port));
  SUCCESS(mach_port_deallocate(SELF, port));
  CHECK(type_of(port) == MACH_PORT_TYPE_RECEIVE && status_of(port).mps_srights == 0);
  SUCCESS(mach_port_insert_right(SELF, port, port, MACH_MSG_TYPE_MAKE_SEND));

  SUCCESS(mach_port_mod_refs(SELF, port, RECEIVE, -1)); // the names of the other rights are dead then
  CHECK(type_of(port) == MACH_PORT_TYPE_DEAD_NAME && refs_of(port, DEAD_NAME) == 1);
  CHECK(type_of(once2) == MACH_PORT_TYPE_DEAD_NAME && refs_of(once2, DEAD_NAME) == 1);
  SUCCESS(mach_port_mod_refs(SELF, port, DEAD_NAME, 1));
  SUCCESS(mach_port_deallocate(SELF, port));
  SUCCESS(mach_port_deallocate(SELF, port));
  SUCCESS(mach_port_deallocate(SELF, once2));
  CHECK(type_of(port) == -KERN_INVALID_NAME && type_of(once2) == -KERN_INVALID_NAME);
  return 0;
}

API int port_sets() {
  mach_port_t a = new_send_port(), b = new_send_port(), set = new_right(PORT_SET), other = new_right(PORT_SET);
  SUCCESS(mach_port_insert_member(SELF, a, set));
  CHECK(mach_port_insert_member(SELF, a, set) == KERN_ALREADY_IN_SET);
  CHECK(mach_port_extract_member(SELF, b, set) == KERN_NOT_IN_SET);
  SUCCESS(mach_port_insert_member(SELF, a, other)); // it may be in more than one
  SUCCESS(mach_port_insert_member(SELF, b, set));
  CHECK(status_of(a).mps_pset >= 1);

  mach_port_name_array_t members;
  mach_msg_type_number_t count;
  SUCCESS(mach_port_get_set_status(SELF, set, &members, &count));
  CHECK(count == 2 && ((members[0] == a && members[1] == b) || (members[0] == b && members[1] == a)));
  SUCCESS(vm_deallocate(SELF, (vm_address_t) members, count * sizeof(*members)));

  CHECK(send_to(a, MACH_MSG_TYPE_COPY_SEND, 1) == 0 && send_to(a, MACH_MSG_TYPE_COPY_SEND, 2) == 0 && send_to(b, MACH_MSG_TYPE_COPY_SEND, 3) == 0);
  int order = 0;
  for (int i = 0; i < 3; i++) {
    CHECK(receive(set) == 0 && received.header.msgh_local_port == (received.header.msgh_id == 3 ? b : a));
    order = order * 10 + received.header.msgh_id;
  }
  CHECK(order == 132); // each port has its turn
  CHECK(no_message(set) && no_message(a) && no_message(other));

  send_to(a, MACH_MSG_TYPE_COPY_SEND, 4);
  CHECK(got(other, 4) && no_message(set));
  send_to(a, MACH_MSG_TYPE_COPY_SEND, 5);
  SUCCESS(mach_port_extract_member(SELF, a, set));
  CHECK(no_message(set) && got(other, 5));
  SUCCESS(mach_port_move_member(SELF, a, MACH_PORT_NULL)); // out of all of them
  send_to(a, MACH_MSG_TYPE_COPY_SEND, 6);
  CHECK(no_message(other));
  SUCCESS(mach_port_move_member(SELF, a, set)); // with the message
  CHECK(got(set, 6));

  send_to(a, MACH_MSG_TYPE_COPY_SEND, 7);
  SUCCESS(mach_port_mod_refs(SELF, set, PORT_SET, -1));
  CHECK(got(a, 7) && status_of(a).mps_pset == 0);
  mach_port_destroy(SELF, other);
  mach_port_destroy(SELF, a);
  mach_port_destroy(SELF, b);
  return 0;
}

API int port_attributes() {
  mach_port_t port = new_send_port();
  mach_port_limits_t limits = {.mpl_qlimit = 2};
  mach_msg_type_number_t count = MACH_PORT_LIMITS_INFO_COUNT;
  SUCCESS(mach_port_set_attributes(SELF, port, MACH_PORT_LIMITS_INFO, (mach_port_info_t) &limits, count));
  limits.mpl_qlimit = 0;
  SUCCESS(mach_port_get_attributes(SELF, port, MACH_PORT_LIMITS_INFO, (mach_port_info_t) &limits, &count));
  CHECK(limits.mpl_qlimit == 2 && count == MACH_PORT_LIMITS_INFO_COUNT);
  CHECK(send_to(port, MACH_MSG_TYPE_COPY_SEND, 1) == 0 && send_to(port, MACH_MSG_TYPE_COPY_SEND, 2) == 0);
  CHECK(send_to(port, MACH_MSG_TYPE_COPY_SEND, 3) == MACH_SEND_TIMED_OUT);
  mach_msg_destroy(&sent.header);
  CHECK(status_of(port).mps_msgcount == 2 && rights_of(port) == 3 && refs_of(port, SEND) == 1);
  CHECK(got(port, 1) && got(port, 2) && status_of(port).mps_seqno == 2 && rights_of(port) == 1);

  mach_port_context_t context = 1;
  SUCCESS(mach_port_get_context(SELF, port, &context));
  CHECK(context == 0);
  SUCCESS(mach_port_set_context(SELF, port, 0x123456789abcdefUL));
  SUCCESS(mach_port_get_context(SELF, port, &context));
  CHECK(context == 0x123456789abcdefUL);
  SUCCESS(mach_port_set_mscount(SELF, port, 7));
  SUCCESS(mach_port_set_seqno(SELF, port, 9));
  CHECK(status_of(port).mps_mscount == 7 && status_of(port).mps_seqno == 9);
  mach_port_destroy(SELF, port);

  mach_port_options_t options = {.flags = MPO_CONTEXT_AS_GUARD | MPO_QLIMIT | MPO_INSERT_SEND_RIGHT, .mpl = {.mpl_qlimit = 3}};
  SUCCESS(mach_port_construct(SELF, &options, 0x1234, &port));
  CHECK(type_of(port) == MACH_PORT_TYPE_SEND_RECEIVE);
  mach_port_status_t status = status_of(port);
  CHECK(status.mps_qlimit == 3 && status.mps_mscount == 1 && (status.mps_flags & (MACH_PORT_STATUS_FLAG_GUARDED | MACH_PORT_STATUS_FLAG_STRICT_GUARD)) == MACH_PORT_STATUS_FLAG_GUARDED);
  SUCCESS(mach_port_get_context(SELF, port, &context));
  CHECK(context == 0x1234);
  SUCCESS(mach_port_unguard(SELF, port, 0x1234));
  SUCCESS(mach_port_get_context(SELF, port, &context));
  CHECK(context == 0 && (status_of(port).mps_flags & MACH_PORT_STATUS_FLAG_GUARDED) == 0);
  SUCCESS(mach_port_guard(SELF, port, 0x5678, TRUE));
  CHECK(mach_port_guard(SELF, port, 0x5678, TRUE) == KERN_INVALID_ARGUMENT);
  SUCCESS(mach_port_get_context(SELF, port, &context));
  CHECK(context == 0 && (status_of(port).mps_flags & MACH_PORT_STATUS_FLAG_STRICT_GUARD));
  SUCCESS(mach_port_destruct(SELF, port, -1, 0x5678));
  CHECK(type_of(port) == -KERN_INVALID_NAME);
  return 0;
}

// The port that had the request before, or 1 for an error
static mach_port_t request(mach_port_t name, int id, int sync, mach_port_t notify) {
  mach_port_t previous = MACH_PORT_NULL;
  return mach_port_request_notification(SELF, name, id, sync, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &previous) == KERN_SUCCESS ? previous : 1;
}

API int port_notifications() {
  mach_port_t port = new_send_port(), notify = new_port();
  CHECK(request(port, MACH_NOTIFY_NO_SENDERS, 0, notify) == MACH_PORT_NULL && status_of(port).mps_nsrequest && no_message(notify));
  CHECK(status_of(notify).mps_sorights == 1);
  SUCCESS(mach_port_deallocate(SELF, port));
  CHECK(receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_NO_SENDERS && received.header.msgh_size == SIZE_OF(mach_no_senders_notification_t));
  CHECK(received.no_senders.not_count == 1 && received.header.msgh_bits == MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND_ONCE));
  CHECK(!status_of(port).mps_nsrequest && status_of(notify).mps_sorights == 0);
  mach_port_insert_right(SELF, port, port, MACH_MSG_TYPE_MAKE_SEND);

  CHECK(request(port, MACH_NOTIFY_PORT_DESTROYED, 0, notify) == MACH_PORT_NULL && status_of(port).mps_pdrequest);
  SUCCESS(mach_port_set_context(SELF, port, 77));
  destroy_port(port);
  CHECK(type_of(port) == MACH_PORT_TYPE_SEND); // the port lives on: the notification has the receive right
  CHECK(send_to(port, MACH_MSG_TYPE_COPY_SEND, 8) == 0);
  CHECK(receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_PORT_DESTROYED && received.header.msgh_size == SIZE_OF(mach_port_destroyed_notification_t));
  CHECK((received.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) && received.destroyed.not_body.msgh_descriptor_count == 1);
  CHECK(received.destroyed.not_port.name == port && received.destroyed.not_port.disposition == MACH_MSG_TYPE_PORT_RECEIVE && received.destroyed.not_port.type == MACH_MSG_PORT_DESCRIPTOR);
  CHECK(type_of(port) == MACH_PORT_TYPE_SEND_RECEIVE && got(port, 8) && status_of(port).mps_mscount == 0);

  CHECK(request(port, MACH_NOTIFY_DEAD_NAME, 0, notify) == MACH_PORT_NULL);
  CHECK(type_of(port) == (int) (MACH_PORT_TYPE_SEND_RECEIVE | MACH_PORT_TYPE_DNREQUEST));
  mach_port_t previous = request(port, MACH_NOTIFY_DEAD_NAME, 0, notify);
  CHECK(previous != 1 && type_of(previous) == MACH_PORT_TYPE_SEND_ONCE);
  mach_port_deallocate(SELF, previous);
  CHECK(receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_SEND_ONCE);
  destroy_port(port);
  CHECK(receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_DEAD_NAME && received.dead_name.not_port == port);
  CHECK(refs_of(port, DEAD_NAME) == 2); // one of them is that of the notification
  CHECK(request(port, MACH_NOTIFY_SEND_POSSIBLE, 0, notify) == MACH_PORT_NULL); // at once
  CHECK(receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_DEAD_NAME && refs_of(port, DEAD_NAME) == 3);
  SUCCESS(mach_port_destroy(SELF, port));

  port = new_send_port();
  request(port, MACH_NOTIFY_DEAD_NAME, 0, notify);
  mach_port_mod_refs(SELF, port, SEND, -1);
  CHECK(no_message(notify)); // it still has the receive right
  destroy_port(port);
  CHECK(receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_PORT_DELETED && received.deleted.not_port == port);
  destroy_port(notify);
  return 0;
}

API int message_headers() {
  mach_port_t port = new_send_port(), reply = new_port();
  CHECK(no_message(port) && receive_with(port, 0, sizeof(received), 10) == MACH_RCV_TIMED_OUT);
  CHECK(send_to(port, MACH_MSG_TYPE_COPY_SEND, 1) == 0 && got(port, 1));
  CHECK(received.header.msgh_bits == MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND) && received.header.msgh_local_port == port && received.header.msgh_remote_port == MACH_PORT_NULL);
  mach_msg_max_trailer_t *trailer = (mach_msg_max_trailer_t *) (&received.message + 1);
  CHECK(trailer->msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 && trailer->msgh_trailer_size == MACH_MSG_TRAILER_MINIMUM_SIZE);
  CHECK(send_to(port, MACH_MSG_TYPE_MAKE_SEND, 2) == 0 && got(port, 2) && received.header.msgh_bits == MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND));
  CHECK(refs_of(port, SEND) == 1 && rights_of(port) == 1 && status_of(port).mps_mscount == 2);
  CHECK(send_to(port, MACH_MSG_TYPE_MOVE_SEND, 3) == 0 && type_of(port) == MACH_PORT_TYPE_RECEIVE && got(port, 3) && rights_of(port) == 0);
  mach_port_insert_right(SELF, port, port, MACH_MSG_TYPE_MAKE_SEND);

  CHECK(send_with_reply(port, MACH_MSG_TYPE_COPY_SEND, reply, MACH_MSG_TYPE_MAKE_SEND_ONCE, 4, 0) == 0 && got(port, 4));
  mach_port_t once = received.header.msgh_remote_port;
  CHECK(received.header.msgh_bits == MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND_ONCE, MACH_MSG_TYPE_PORT_SEND) && type_of(once) == MACH_PORT_TYPE_SEND_ONCE);
  CHECK(send_to(once, MACH_MSG_TYPE_MOVE_SEND_ONCE, 5) == 0 && type_of(once) == -KERN_INVALID_NAME);
  CHECK(got(reply, 5) && received.header.msgh_bits == MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND_ONCE) && status_of(reply).mps_sorights == 0);
  CHECK(send_with_reply(port, MACH_MSG_TYPE_COPY_SEND, reply, MACH_MSG_TYPE_MAKE_SEND, 6, 0) == 0 && got(port, 6));
  CHECK(received.header.msgh_remote_port == reply && refs_of(reply, SEND) == 1); // the name that the receive right has
  CHECK(send_with_reply(port, MACH_MSG_TYPE_COPY_SEND, port, MACH_MSG_TYPE_COPY_SEND, 7, 0) == 0 && got(port, 7));
  CHECK(received.header.msgh_remote_port == port && refs_of(port, SEND) == 2);
  mach_msg_destroy(&received.header);
  CHECK(refs_of(port, SEND) == 1);

  // Sends and receives at once
  struct {
    struct message message;
    mach_msg_context_trailer_t trailer;
  } both;
  SUCCESS(mach_port_set_context(SELF, port, 0x1122334455667788UL));
  SUCCESS(mach_port_set_seqno(SELF, port, 3));
  set_header(&both.message.header, sizeof(both.message), port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, 8);
  SUCCESS(mach_msg(&both.message.header, MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_CTX), sizeof(both.message), sizeof(both), port, 0, MACH_PORT_NULL));
  CHECK(both.message.header.msgh_id == 8 && both.trailer.msgh_trailer_size == sizeof(both.trailer) && both.trailer.msgh_seqno == 3);
  CHECK(both.trailer.msgh_context == 0x1122334455667788UL && both.trailer.msgh_audit.val[5] == getpid() && both.trailer.msgh_audit.val[1] == geteuid());
  CHECK(both.trailer.msgh_sender.val[0] == geteuid() && both.trailer.msgh_sender.val[1] == getegid());

  mach_port_destroy(SELF, port);
  CHECK(send_to(port, MACH_MSG_TYPE_COPY_SEND, 9) == MACH_SEND_INVALID_DEST);
  CHECK(receive(port) == MACH_RCV_INVALID_NAME);
  mach_port_t dead = new_right(DEAD_NAME);
  CHECK(send_to(dead, MACH_MSG_TYPE_COPY_SEND, 9) == MACH_SEND_INVALID_DEST);
  mach_port_deallocate(SELF, dead);
  mach_port_destroy(SELF, reply);
  return 0;
}

struct rights_message {
  mach_msg_header_t header;
  mach_msg_body_t body;
  mach_msg_port_descriptor_t port;
  mach_msg_ool_descriptor_t memory;
  mach_msg_ool_ports_descriptor_t ports;
  int value;
};

API int message_contents() {
  mach_port_t port = new_send_port(), carried = new_port(), a = new_send_port(), b = new_send_port();
  mach_port_t array[] = {a, MACH_PORT_NULL, b};
  struct rights_message message;
  start();
  set_header(&message.header, sizeof(message), port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, 100);
  message.header.msgh_bits |= MACH_MSGH_BITS_COMPLEX;
  message.body.msgh_descriptor_count = 3;
  message.port = (mach_msg_port_descriptor_t) {.name = carried, .disposition = MACH_MSG_TYPE_MAKE_SEND, .type = MACH_MSG_PORT_DESCRIPTOR};
  message.memory = (mach_msg_ool_descriptor_t) {.address = data + 1, .size = 5000, .deallocate = FALSE, .copy = MACH_MSG_VIRTUAL_COPY, .type = MACH_MSG_OOL_DESCRIPTOR};
  message.ports = (mach_msg_ool_ports_descriptor_t) {.address = array, .count = 3, .deallocate = FALSE, .copy = MACH_MSG_VIRTUAL_COPY, .disposition = MACH_MSG_TYPE_COPY_SEND, .type = MACH_MSG_OOL_PORTS_DESCRIPTOR};
  message.value = 1234;
  SUCCESS(mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
  CHECK(rights_of(carried) == 1 && type_of(carried) == MACH_PORT_TYPE_RECEIVE && rights_of(a) == 2); // the message has them

  memset(&message, 0, sizeof(message));
  CHECK(receive(port) == 0);
  memcpy(&message, &received, sizeof(message));
  CHECK(message.header.msgh_size == sizeof(message) && message.header.msgh_bits == (MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)));
  CHECK(message.body.msgh_descriptor_count == 3 && message.value == 1234);
  CHECK(message.port.name == carried && message.port.disposition == MACH_MSG_TYPE_PORT_SEND && message.port.type == MACH_MSG_PORT_DESCRIPTOR);
  CHECK(type_of(carried) == MACH_PORT_TYPE_SEND_RECEIVE);
  CHECK(message.memory.size == 5000 && message.memory.address != data + 1 && memcmp(message.memory.address, data + 1, 5000) == 0);
  CHECK(message.memory.type == MACH_MSG_OOL_DESCRIPTOR && message.memory.deallocate);
  mach_port_t *names = message.ports.address;
  CHECK(message.ports.count == 3 && message.ports.type == MACH_MSG_OOL_PORTS_DESCRIPTOR && message.ports.disposition == MACH_MSG_TYPE_PORT_SEND);
  CHECK(names[0] == a && names[1] == MACH_PORT_NULL && names[2] == b && refs_of(a, SEND) == 2 && refs_of(b, SEND) == 2);
  mach_msg_destroy(&message.header); // frees all of it
  CHECK(type_of(carried) == MACH_PORT_TYPE_RECEIVE && refs_of(a, SEND) == 1 && refs_of(b, SEND) == 1);

  // Memory that goes with the message, and a receive right
  vm_address_t address = 0;
  SUCCESS(vm_allocate(SELF, &address, vm_page_size, VM_FLAGS_ANYWHERE));
  strcpy((char *) address, "moved");
  mach_port_insert_right(SELF, carried, carried, MACH_MSG_TYPE_MAKE_SEND);
  send_to(carried, MACH_MSG_TYPE_COPY_SEND, 55);
  set_header(&message.header, sizeof(message), port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, 101);
  message.header.msgh_bits |= MACH_MSGH_BITS_COMPLEX;
  message.body.msgh_descriptor_count = 3;
  message.port = (mach_msg_port_descriptor_t) {.name = carried, .disposition = MACH_MSG_TYPE_MOVE_RECEIVE, .type = MACH_MSG_PORT_DESCRIPTOR};
  message.memory = (mach_msg_ool_descriptor_t) {.address = (void *) address, .size = (mach_msg_size_t) vm_page_size, .deallocate = TRUE, .copy = MACH_MSG_VIRTUAL_COPY, .type = MACH_MSG_OOL_DESCRIPTOR};
  message.ports = (mach_msg_ool_ports_descriptor_t) {.address = NULL, .count = 0, .deallocate = FALSE, .copy = MACH_MSG_VIRTUAL_COPY, .disposition = MACH_MSG_TYPE_COPY_SEND, .type = MACH_MSG_OOL_PORTS_DESCRIPTOR};
  SUCCESS(mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
  CHECK(type_of(carried) == MACH_PORT_TYPE_SEND && send_to(carried, MACH_MSG_TYPE_COPY_SEND, 56) == 0); // it has messages on its way too
  CHECK(receive(carried) == MACH_RCV_INVALID_NAME);
  CHECK(receive(port) == 0);
  memcpy(&message, &received, sizeof(message));
  CHECK(message.port.name == carried && message.port.disposition == MACH_MSG_TYPE_PORT_RECEIVE && type_of(carried) == MACH_PORT_TYPE_SEND_RECEIVE);
  CHECK(got(carried, 55) && got(carried, 56) && strcmp(message.memory.address, "moved") == 0 && message.ports.count == 0);
  SUCCESS(vm_deallocate(SELF, (vm_address_t) message.memory.address, message.memory.size));

  // A message that is never received takes its rights along
  set_header(&message.header, sizeof(message), port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, 102);
  message.header.msgh_bits |= MACH_MSGH_BITS_COMPLEX;
  message.body.msgh_descriptor_count = 3;
  mach_port_t gone = new_port();
  request(a, MACH_NOTIFY_DEAD_NAME, 0, gone);
  message.port = (mach_msg_port_descriptor_t) {.name = carried, .disposition = MACH_MSG_TYPE_MAKE_SEND_ONCE, .type = MACH_MSG_PORT_DESCRIPTOR};
  message.memory = (mach_msg_ool_descriptor_t) {.address = data, .size = 10, .deallocate = FALSE, .copy = MACH_MSG_PHYSICAL_COPY, .type = MACH_MSG_OOL_DESCRIPTOR};
  message.ports = (mach_msg_ool_ports_descriptor_t) {.address = array, .count = 1, .deallocate = FALSE, .copy = MACH_MSG_VIRTUAL_COPY, .disposition = MACH_MSG_TYPE_MOVE_RECEIVE, .type = MACH_MSG_OOL_PORTS_DESCRIPTOR};
  SUCCESS(mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
  CHECK(no_message(gone) && no_message(carried));
  mach_port_destroy(SELF, port);
  CHECK(receive(gone) == 0 && received.header.msgh_id == MACH_NOTIFY_DEAD_NAME && received.dead_name.not_port == a);
  CHECK(receive(carried) == 0 && received.header.msgh_id == MACH_NOTIFY_SEND_ONCE);
  mach_port_destroy(SELF, a);
  mach_port_destroy(SELF, b);
  mach_port_destroy(SELF, carried);
  mach_port_destroy(SELF, gone);
  return 0;
}

API int message_sizes() {
  mach_port_t port = new_send_port();
  send_to(port, MACH_MSG_TYPE_COPY_SEND, 1);
  CHECK(receive_with(port, MACH_RCV_LARGE, sizeof(struct message), 0) == MACH_RCV_TOO_LARGE); // there is no room for the trailer
  CHECK(received.header.msgh_size == sizeof(struct message));
  CHECK(receive_with(port, MACH_RCV_LARGE | MACH_RCV_LARGE_IDENTITY, sizeof(struct message), 0) == MACH_RCV_TOO_LARGE);
  CHECK(received.header.msgh_size == sizeof(struct message) && received.header.msgh_local_port == port);
  CHECK(receive_with(port, MACH_RCV_LARGE, sizeof(struct message) + MACH_MSG_TRAILER_MINIMUM_SIZE, 0) == 0 && received.message.value == 2);
  mach_port_t reply = new_port();
  send_with_reply(port, MACH_MSG_TYPE_COPY_SEND, reply, MACH_MSG_TYPE_MAKE_SEND_ONCE, 2, 0);
  CHECK(receive_with(port, 0, sizeof(struct message), 0) == MACH_RCV_TOO_LARGE); // it is lost, with its rights
  CHECK(no_message(port) && receive(reply) == 0 && received.header.msgh_id == MACH_NOTIFY_SEND_ONCE);
  CHECK(rights_of(port) == 1);
  mach_port_destroy(SELF, reply);
  mach_port_destroy(SELF, port);
  return 0;
}

static mach_port_t action_port;

static void do_receive(struct action *action) {
  mach_msg_header_t *header = malloc(1024);
  action->result = mach_msg(header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, 1024, action_port, 1000, MACH_PORT_NULL);
  if (action->result == 0) {
    action->result = header->msgh_id;
  }
  free(header);
}

static void do_send(struct action *action) {
  struct message message;
  set_header(&message.header, sizeof(message), action_port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, 42);
  message.value = 84;
  action->result = mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
}

static void do_destroy(struct action *action) {
  destroy_port(action_port);
}

// Answers each message, as a server does, until there is one with the id 0
static void do_serve(struct action *action) {
  struct {
    struct message message;
    mach_msg_trailer_t trailer;
  } request;
  while (mach_msg(&request.message.header, MACH_RCV_MSG, 0, sizeof(request), action_port, 0, MACH_PORT_NULL) == 0 && request.message.header.msgh_id) {
    struct message reply;
    set_header(&reply.header, sizeof(reply), request.message.header.msgh_remote_port, MACH_MSGH_BITS_REMOTE(request.message.header.msgh_bits), MACH_PORT_NULL, 0, request.message.header.msgh_id + 100);
    reply.value = request.message.value + 1;
    mach_msg(&reply.header, MACH_SEND_MSG, sizeof(reply), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    action->result++;
  }
}

API int message_queue() {
  struct action action;
  mach_port_t port = action_port = new_send_port(), notify = new_port();
  for (int i = 1; i <= MACH_PORT_QLIMIT_DEFAULT; i++) {
    CHECK(send_to(port, MACH_MSG_TYPE_COPY_SEND, i) == 0);
  }
  CHECK(send_with_reply(port, MACH_MSG_TYPE_COPY_SEND, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, 6, 10) == MACH_SEND_TIMED_OUT);
  // What was to go comes back
  CHECK(sent.header.msgh_bits == MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND_ONCE) && sent.header.msgh_remote_port == port && sent.value == 12);
  CHECK(refs_of(port, SEND) == 2 && type_of(sent.header.msgh_local_port) == MACH_PORT_TYPE_SEND_ONCE);
  mach_msg_destroy(&sent.header); // frees all but the right to reply
  SUCCESS(mach_port_deallocate(SELF, sent.header.msgh_local_port));
  CHECK(refs_of(port, SEND) == 1 && receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_SEND_ONCE);

  mach_port_t once;
  mach_msg_type_name_t type;
  SUCCESS(mach_port_extract_right(SELF, port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &type));
  CHECK(send_to(once, MACH_MSG_TYPE_MOVE_SEND_ONCE, 7) == 0 && status_of(port).mps_msgcount == 6); // a send-once right never waits

  later(&action, do_receive, 0, 0);
  CHECK(send_with_reply(port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, 8, 100) == MACH_SEND_TIMED_OUT); // it is still as full as it may be
  mach_msg_destroy(&sent.header);
  CHECK(finish(&action) == 1 && status_of(port).mps_msgcount == 5);
  later(&action, do_receive, 0, 0);
  CHECK(send_with_reply(port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, 8, -1) == 0); // waits until there is room
  CHECK(finish(&action) == 2);

  CHECK(request(port, MACH_NOTIFY_SEND_POSSIBLE, 1, notify) == MACH_PORT_NULL && no_message(notify));
  CHECK(got(port, 3) && receive(notify) == 0 && received.header.msgh_id == MACH_NOTIFY_SEND_POSSIBLE && received.dead_name.not_port == port);
  CHECK(got(port, 4) && got(port, 5) && got(port, 7) && got(port, 8) && no_message(port) && no_message(notify));
  mach_port_destroy(SELF, port);
  mach_port_destroy(SELF, notify);
  return 0;
}

API int message_waits() {
  struct action action;
  mach_port_t port = action_port = new_send_port(), set = new_right(PORT_SET);
  start();
  later(&action, do_send, 0, 0);
  CHECK(receive_with(port, 0, sizeof(received), -1) == 0 && received.header.msgh_id == 42 && received.message.value == 84 && finish(&action) == 0);
  mach_port_insert_member(SELF, port, set);
  later(&action, do_send, 0, 0);
  CHECK(receive_with(set, 0, sizeof(received), 5000) == 0 && received.header.msgh_id == 42 && received.header.msgh_local_port == port);
  finish(&action);
  long before = millis();
  CHECK(receive_with(set, 0, sizeof(received), 50) == MACH_RCV_TIMED_OUT && millis() - before >= 49);
  later(&action, do_kill, 0, SIGUSR1);
  CHECK(receive_with(port, MACH_RCV_INTERRUPT, sizeof(received), 5000) == MACH_RCV_INTERRUPTED && take_handled() == SIGUSR1);
  finish(&action);
  later(&action, do_destroy, 0, 0);
  CHECK(receive_with(port, 0, sizeof(received), 5000) == MACH_RCV_PORT_CHANGED);
  finish(&action);
  mach_port_destroy(SELF, port);
  mach_port_destroy(SELF, set);

  port = action_port = new_send_port();
  mach_port_t reply = new_port();
  later(&action, do_serve, 0, 0);
  for (int i = 1; i < 20; i++) {
    struct {
      struct message message;
      mach_msg_trailer_t trailer;
    } call;
    set_header(&call.message.header, sizeof(call.message), port, MACH_MSG_TYPE_COPY_SEND, reply, MACH_MSG_TYPE_MAKE_SEND_ONCE, i);
    call.message.value = i * 3;
    SUCCESS(mach_msg(&call.message.header, MACH_SEND_MSG | MACH_RCV_MSG, sizeof(call.message), sizeof(call), reply, 0, MACH_PORT_NULL));
    CHECK(call.message.header.msgh_id == i + 100 && call.message.value == i * 3 + 1);
  }
  send_to(port, MACH_MSG_TYPE_COPY_SEND, 0);
  CHECK(finish(&action) == 19);
  mach_port_destroy(SELF, port);
  mach_port_destroy(SELF, reply);
  return 0;
}

API int message_events_of_sets() {
  mach_port_t a = new_send_port(), b = new_send_port(), set = new_right(PORT_SET);
  int kq = kqueue();
  start();
  mach_port_insert_member(SELF, a, set);
  mach_port_insert_member(SELF, b, set);
  EXPECT(-ENOENT, watch(kq, 0x7fffff03, EVFILT_MACHPORT, EV_ADD));
  EXPECT(0, watch(kq, set, EVFILT_MACHPORT, EV_ADD));
  CHECK(none(kq));
  send_to(b, MACH_MSG_TYPE_COPY_SEND, 1);
  CHECK(only(kq, set, EVFILT_MACHPORT, EV_ADD, 0, b)); // it has not been received
  CHECK(only(kq, set, EVFILT_MACHPORT, EV_ADD, 0, b) && got(b, 1) && none(kq));
  action_port = a;
  struct action action;
  later(&action, do_send, 0, 0);
  EXPECT(1, get_events(kq, &event, 1, 5000));
  CHECK(event.data == a && got(set, 42));
  finish(&action);
  EXPECT(0, watch(kq, set, EVFILT_MACHPORT, EV_DELETE));
  close(kq);

  // Receives with the event, as libdispatch does
  static char message[256];
  struct kevent64_s change, result;
  struct timespec now = {0};
  kq = kqueue();
  int options = MACH_RCV_MSG | MACH_RCV_LARGE | MACH_RCV_LARGE_IDENTITY | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_CTX);
  EV_SET64(&change, set, EVFILT_MACHPORT, EV_ADD | EV_ENABLE | EV_DISPATCH, options, 0, 99, (uint64_t) message, sizeof(message));
  EXPECT(0, kevent64(kq, &change, 1, NULL, 0, 0, NULL));
  EXPECT(0, kevent64(kq, NULL, 0, &result, 1, 0, &now));
  send_to(a, MACH_MSG_TYPE_COPY_SEND, 2);
  send_to(a, MACH_MSG_TYPE_COPY_SEND, 3);
  EXPECT(1, kevent64(kq, NULL, 0, &result, 1, 0, &now));
  CHECK(result.ident == set && result.filter == EVFILT_MACHPORT && result.udata == 99 && result.fflags == MACH_MSG_SUCCESS && result.data == 0);
  CHECK(result.ext[0] == (uint64_t) message && ((struct message *) message)->value == 4 && ((struct message *) message)->header.msgh_local_port == a);
  EXPECT(0, kevent64(kq, NULL, 0, &result, 1, 0, &now)); // it is disabled
  change.ext[1] = 30;
  EXPECT(0, kevent64(kq, &change, 1, NULL, 0, 0, NULL));
  EXPECT(1, kevent64(kq, NULL, 0, &result, 1, 0, &now));
  CHECK(result.fflags == MACH_RCV_TOO_LARGE && result.data == a && result.ext[1] == sizeof(struct message) && got(a, 3));
  close(kq);
  mach_port_destroy(SELF, set);
  mach_port_destroy(SELF, a);
  mach_port_destroy(SELF, b);
  return 0;
}

API int timer_ports() {
  mach_timebase_info_data_t base;
  mach_timebase_info(&base);
  uint64_t milli = 1000000ULL * base.denom / base.numer, before;
  mach_port_t timer = mk_timer_create(), port = new_port(), set = new_right(PORT_SET);
  CHECK(MACH_PORT_VALID(timer) && (type_of(timer) & MACH_PORT_TYPE_RECEIVE) && no_message(timer));
  mach_port_insert_member(SELF, timer, set);
  before = mach_absolute_time();
  SUCCESS(mk_timer_arm(timer, before + 30 * milli));
  CHECK(no_message(timer) && receive_with(set, 0, sizeof(received), -1) == 0 && mach_absolute_time() - before >= 30 * milli);
  CHECK(received.header.msgh_local_port == timer && received.header.msgh_id == 0 && received.header.msgh_size == 48 && received.header.msgh_remote_port == MACH_PORT_NULL);
  CHECK(receive_with(timer, 0, sizeof(received), 50) == MACH_RCV_TIMED_OUT); // only once

  uint64_t time = 1, deadline = mach_absolute_time() + 10000 * milli;
  SUCCESS(mk_timer_cancel(timer, &time));
  CHECK(time == 0);
  SUCCESS(mk_timer_arm(timer, deadline));
  SUCCESS(mk_timer_cancel(timer, &time));
  CHECK(time >= deadline && time - deadline < 100 * milli); // it may come a little later, together with others
  SUCCESS(mk_timer_arm(timer, mach_absolute_time() - milli)); // that time is past
  CHECK(receive_with(timer, 0, sizeof(received), 5000) == 0);
  for (int i = 0; i < 2; i++) {
    SUCCESS(mk_timer_arm(timer, mach_absolute_time() - milli));
    usleep(2000);
  }
  CHECK(receive(timer) == 0 && no_message(timer)); // it has only one message
  CHECK(mk_timer_arm(port, deadline) == KERN_INVALID_ARGUMENT);
  SUCCESS(mk_timer_destroy(timer));
  CHECK(type_of(timer) == -KERN_INVALID_NAME);
  mach_port_destroy(SELF, port);
  mach_port_destroy(SELF, set);
  return 0;
}

static semaphore_t waited;

static void do_destroy_semaphore(struct action *action) {
  action->result = semaphore_destroy(SELF, waited);
}

API int semaphore_ports() {
  semaphore_t a, b;
  struct action action;
  mach_timespec_t none = {0, 0}, second = {1, 0};
  SUCCESS(semaphore_create(SELF, &a, SYNC_POLICY_FIFO, 1));
  SUCCESS(semaphore_create(SELF, &b, SYNC_POLICY_FIFO, 0));
  CHECK(a != b && type_of(a) == MACH_PORT_TYPE_SEND);
  SUCCESS(semaphore_wait(a));
  CHECK(semaphore_timedwait(a, none) == KERN_OPERATION_TIMED_OUT && semaphore_timedwait(b, none) == KERN_OPERATION_TIMED_OUT);
  SUCCESS(semaphore_signal(b));
  CHECK(semaphore_timedwait(a, none) == KERN_OPERATION_TIMED_OUT);
  SUCCESS(semaphore_timedwait(b, none));
  mach_port_t port = new_send_port();
  CHECK(semaphore_signal(port) != KERN_SUCCESS && semaphore_signal(MACH_PORT_NULL) == KERN_INVALID_NAME);
  mach_port_destroy(SELF, port);
  SUCCESS(semaphore_destroy(SELF, a));
  CHECK(semaphore_signal(a) == KERN_INVALID_NAME);
  waited = b;
  later(&action, do_destroy_semaphore, 0, 0);
  CHECK(semaphore_timedwait(b, second) == KERN_TERMINATED && finish(&action) == 0);
  return 0;
}

API int message_sources() {
  mach_port_t port = new_send_port(), other = new_send_port();
  dispatch_queue_t queue = dispatch_queue_create("sources", NULL);
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  dispatch_time_t limit = dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC);
  __block int count = 0, sum = 0;
  dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, port, 0, queue);
  dispatch_source_set_event_handler(source, ^{
    if (receive(port) == 0) {
      sum += received.header.msgh_id;
      if (++count == 3) {
        dispatch_semaphore_signal(done);
      }
    }
  });
  dispatch_source_set_cancel_handler(source, ^{
    destroy_port(port);
    dispatch_semaphore_signal(done);
  });
  dispatch_resume(source);
  struct message message;
  for (int i = 1; i <= 3; i++) {
    set_header(&message.header, sizeof(message), port, MACH_MSG_TYPE_COPY_SEND, MACH_PORT_NULL, 0, i);
    SUCCESS(mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
    usleep(5000);
  }
  CHECK(dispatch_semaphore_wait(done, limit) == 0 && sum == 6);

  dispatch_source_t dead = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_SEND, port, DISPATCH_MACH_SEND_DEAD, queue);
  __block long reason = 0;
  dispatch_source_set_event_handler(dead, ^{
    reason = dispatch_source_get_data(dead);
    dispatch_semaphore_signal(done);
  });
  dispatch_resume(dead);
  usleep(20000);
  CHECK(reason == 0);
  dispatch_source_cancel(source); // which destroys the port
  CHECK(dispatch_semaphore_wait(done, limit) == 0 && dispatch_semaphore_wait(done, limit) == 0 && reason == DISPATCH_MACH_SEND_DEAD);
  dispatch_source_cancel(dead);
  dispatch_release(source);
  dispatch_release(dead);
  mach_port_deallocate(SELF, port);
  mach_port_destroy(SELF, other);
  return 0;
}

static bool is_filled(vm_address_t address, vm_size_t size, unsigned char value) {
  for (vm_size_t i = 0; i < size; i++) {
    if (((unsigned char *) address)[i] != value) {
      return false;
    }
  }
  return true;
}

// Memory at an address that is asked for: there must be nothing in any part of it
API int memory_at_addresses() {
  vm_size_t page = vm_page_size;
  vm_address_t base = 0, address;
  SUCCESS(vm_allocate(SELF, &base, 8 * page, VM_FLAGS_ANYWHERE));
  memset((void *) base, 0x55, 8 * page);
  SUCCESS(vm_deallocate(SELF, base + 2 * page, 4 * page));
  struct {
    int at, pages;
    kern_return_t result;
  } cases[] = {{0, 1, KERN_NO_SPACE}, {1, 2, KERN_NO_SPACE}, {5, 2, KERN_NO_SPACE}, {1, 6, KERN_NO_SPACE}, {2, 4, KERN_SUCCESS}, {3, 1, KERN_SUCCESS}};
  for (int i = 0; i < 6; i++) {
    address = base + cases[i].at * page;
    CHECK(vm_allocate(SELF, &address, cases[i].pages * page, VM_FLAGS_FIXED) == cases[i].result && address == base + cases[i].at * page);
    if (cases[i].result == KERN_SUCCESS) {
      CHECK(is_filled(address, cases[i].pages * page, 0));
      memset((void *) address, 0x66, cases[i].pages * page);
      SUCCESS(vm_deallocate(SELF, address, cases[i].pages * page));
    }
    CHECK(is_filled(base, 2 * page, 0x55) && is_filled(base + 6 * page, 2 * page, 0x55));
  }
  address = base + 3 * page + 5;
  SUCCESS(vm_allocate(SELF, &address, page, VM_FLAGS_FIXED)); // one page, although that ends before the range does
  CHECK(address == base + 3 * page && is_filled(address, page, 0));
  address += page;
  SUCCESS(vm_allocate(SELF, &address, page, VM_FLAGS_FIXED));
  address = base + page;
  SUCCESS(vm_allocate(SELF, &address, 3 * page, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE));
  CHECK(is_filled(base, page, 0x55) && is_filled(base + page, 4 * page, 0) && is_filled(base + 6 * page, 2 * page, 0x55));

  // mmap takes the place of all that is there, also of parts with other protections and of holes
  SUCCESS(vm_protect(SELF, base + 2 * page, page, FALSE, VM_PROT_READ));
  void *fixed = mmap((void *) (base + page), 6 * page, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0);
  CHECK(fixed == (void *) (base + page) && is_filled(base, page, 0x55) && is_filled(base + page, 6 * page, 0) && is_filled(base + 7 * page, page, 0x55));
  memset(fixed, 0x77, 6 * page);
  CHECK(mmap((void *) (base + 5), page, PROT_READ, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0) == MAP_FAILED && errno == EINVAL);
  CHECK(mmap(NULL, page, PROT_READ, MAP_PRIVATE, 999, 0) == MAP_FAILED && errno == EBADF);
  SUCCESS(vm_deallocate(SELF, base, 8 * page));
  return 0;
}

static int are_registered(mach_port_t first, mach_port_t second) {
  mach_port_array_t ports = NULL;
  mach_msg_type_number_t count = 0;
  SUCCESS(mach_ports_lookup(SELF, &ports, &count));
  CHECK(count == 3 && ports[0] == first && ports[1] == second && ports[2] == MACH_PORT_NULL);
  SUCCESS(vm_deallocate(SELF, (vm_address_t) ports, count * sizeof(*ports)));
  return 0;
}

// The ports that are left for a child, of which there is place for three
API int registered_ports() {
  mach_port_t a = new_send_port(), b = new_send_port(), ports[] = {a, b, MACH_PORT_NULL, a};
  SUCCESS(mach_ports_register(SELF, ports, 1));
  CHECK(refs_of(a, SEND) == 1 && are_registered(a, MACH_PORT_NULL) == 0 && refs_of(a, SEND) == 2);
  SUCCESS(mach_ports_register(SELF, ports, 3));
  CHECK(are_registered(a, b) == 0 && refs_of(a, SEND) == 3 && refs_of(b, SEND) == 2);
  CHECK(mach_ports_register(SELF, ports, 4) == KERN_INVALID_ARGUMENT);
  CHECK(are_registered(a, b) == 0 && refs_of(a, SEND) == 4);
  destroy_port(a);
  CHECK(are_registered(MACH_PORT_DEAD, b) == 0);
  SUCCESS(mach_ports_register(SELF, ports, 0));
  CHECK(are_registered(MACH_PORT_NULL, MACH_PORT_NULL) == 0);
  destroy_port(b);
  return 0;
}

// realloc asks for the memory behind a large block, and moves the block when it cannot have all of it
API int memory_of_large_blocks() {
  vm_size_t page = vm_page_size, size = 64 * page;
  unsigned char *block = malloc(size);
  vm_address_t behind = (vm_address_t) block + size + page;
  bool placed = vm_allocate(SELF, &behind, page, VM_FLAGS_FIXED) == KERN_SUCCESS; // or there is something already
  if (placed) {
    memset((void *) behind, 0x55, page);
  }
  for (int i = 0; i < 64; i++) {
    block[i * page] = (unsigned char) i;
  }
  for (int pages = 65; pages < 400; pages += pages / 8) {
    block = realloc(block, pages * page);
    for (int i = 0; i < 64; i++) {
      CHECK(block[i * page] == i);
    }
    memset(block + 64 * page, 0xaa, (pages - 64) * page);
  }
  if (placed) {
    CHECK(is_filled(behind, page, 0x55));
    SUCCESS(vm_deallocate(SELF, behind, page));
  }
  free(block);
  return 0;
}
