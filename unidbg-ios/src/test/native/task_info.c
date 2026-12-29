#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/processor_info.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/quota.h>
#include <sys/resource.h>
#include <sys/sysctl.h>

#include "event_test.h"

// What the kernel tells of the memory and the time that the process, its threads and the whole system take, for TaskInfoTest. A
// function returns 0, or the line of what was wrong. They return 0 on an iPhone with iOS 7.1.2 as well.

#define SELF mach_task_self()
#define SUCCESS(call) CHECK((call) == KERN_SUCCESS)
#define MB (1024 * 1024)

static long seconds_to_micros(time_value_t time) {
  return time.seconds * 1000000L + time.microseconds;
}

// Has the processor work for a while
static void work(int millis) {
  mach_timebase_info_data_t base;
  mach_timebase_info(&base);
  uint64_t end = mach_absolute_time() + millis * 1000000ULL * base.denom / base.numer;
  while (mach_absolute_time() < end) {
  }
}

static kern_return_t get_task(task_flavor_t flavor, void *info, mach_msg_type_number_t *count) {
  return task_info(SELF, flavor, (task_info_t) info, count);
}

static kern_return_t get_thread(thread_t thread, thread_flavor_t flavor, void *info, mach_msg_type_number_t *count) {
  return thread_info(thread, flavor, (thread_info_t) info, count);
}

// The pages of the system, which are as many as it has memory
API int info_of_system_memory() {
  uint64_t size = 0;
  size_t length = sizeof(size);
  CHECK(sysctlbyname("hw.memsize", &size, &length, NULL, 0) == 0);

  vm_statistics64_data_t large;
  memset(&large, 0x55, sizeof(large));
  mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
  SUCCESS(host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t) &large, &count));
  CHECK(count == 38);
  uint64_t pages = (uint64_t) large.free_count + large.active_count + large.inactive_count + large.wire_count;
#ifndef ON_DEVICE // which counts pages of 4 KB there, although it says that they have 16 KB
  vm_size_t page = 0;
  SUCCESS(host_page_size(mach_host_self(), &page));
  CHECK(page == vm_page_size);
  CHECK(pages * page > size / 10 * 9 && pages * page <= size);
#else
  CHECK(pages * 4096 > size / 10 * 9 && pages * 4096 <= size);
#endif
  CHECK(large.speculative_count <= large.free_count);
  CHECK(large.external_page_count + large.internal_page_count <= pages);
  CHECK(large.compressor_page_count == 0 && large.total_uncompressed_pages_in_compressor == 0);

  count = HOST_VM_INFO64_REV0_COUNT;
  memset(&large, 0x55, sizeof(large));
  SUCCESS(host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t) &large, &count));
  CHECK(count == HOST_VM_INFO64_REV0_COUNT && large.wire_count != 0x55555555 && large.external_page_count == 0x55555555);
  count = HOST_VM_INFO64_REV0_COUNT - 1;
  CHECK(host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t) &large, &count) == KERN_FAILURE);

  vm_statistics_data_t small;
  count = HOST_VM_INFO_COUNT;
  SUCCESS(host_statistics(mach_host_self(), HOST_VM_INFO, (host_info_t) &small, &count));
  CHECK(count == HOST_VM_INFO_COUNT);
  uint64_t same = (uint64_t) small.free_count + small.active_count + small.inactive_count + small.wire_count;
  CHECK(same > pages / 10 * 9 && same < pages / 10 * 11);
  return 0;
}

#define BASIC_INFO_FIRST_COUNT 5 // up to the subtype of the processor, which callers of old have place for

// What the system runs on
API int info_of_host() {
  mach_port_t host = mach_host_self();
  host_basic_info_data_t basic;
  mach_msg_type_number_t count = HOST_BASIC_INFO_COUNT;
  CHECK(host_info(host, HOST_BASIC_INFO, (host_info_t) &basic, &count) == KERN_SUCCESS && count == HOST_BASIC_INFO_COUNT);
  int64_t memory;
  size_t size = sizeof(memory);
  CHECK(sysctlbyname("hw.memsize", &memory, &size, NULL, 0) == 0 && basic.max_mem == memory && basic.memory_size == memory);
  CHECK(basic.max_cpus > 0 && basic.avail_cpus == basic.max_cpus && basic.logical_cpu == basic.max_cpus);
  CHECK(basic.cpu_type == CPU_TYPE_ARM64);
  count = HOST_BASIC_INFO_COUNT - 1;
  CHECK(host_info(host, HOST_BASIC_INFO, (host_info_t) &basic, &count) == KERN_SUCCESS && count == BASIC_INFO_FIRST_COUNT);
  count = BASIC_INFO_FIRST_COUNT - 1;
  CHECK(host_info(host, HOST_BASIC_INFO, (host_info_t) &basic, &count) == KERN_FAILURE);
  mach_port_t privileged = MACH_PORT_NULL;
  CHECK(host_get_host_priv_port(host, &privileged) == KERN_INVALID_ARGUMENT); // only for the superuser

  host_sched_info_data_t schedule;
  count = HOST_SCHED_INFO_COUNT;
  CHECK(host_info(host, HOST_SCHED_INFO, (host_info_t) &schedule, &count) == KERN_SUCCESS && count == HOST_SCHED_INFO_COUNT);
  CHECK(schedule.min_timeout == 10 && schedule.min_quantum == 10);
  host_priority_info_data_t priority;
  count = HOST_PRIORITY_INFO_COUNT;
  CHECK(host_info(host, HOST_PRIORITY_INFO, (host_info_t) &priority, &count) == KERN_SUCCESS && count == HOST_PRIORITY_INFO_COUNT);
  CHECK(priority.kernel_priority == 80 && priority.user_priority == 31 && priority.maximum_priority == 79);
  int numbers[HOST_INFO_MAX];
  count = HOST_INFO_MAX;
  CHECK(host_info(host, HOST_MACH_MSG_TRAP, numbers, &count) == KERN_SUCCESS && count == 0);
  count = HOST_INFO_MAX;
  CHECK(host_info(host, 99, numbers, &count) == KERN_INVALID_ARGUMENT);
  count = HOST_INFO_MAX;
  CHECK(host_statistics(host, 99, numbers, &count) == KERN_INVALID_ARGUMENT);
  return 0;
}

// The memory of the process, which grows with what it takes
API int info_of_memory() {
  mach_task_basic_info_data_t before, after;
  mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
  SUCCESS(get_task(MACH_TASK_BASIC_INFO, &before, &count));
  CHECK(count == MACH_TASK_BASIC_INFO_COUNT);
  CHECK(before.resident_size > 0 && before.resident_size <= before.resident_size_max && before.resident_size <= before.virtual_size);
  CHECK(before.policy == POLICY_TIMESHARE && before.suspend_count == 0);

  vm_address_t memory = 0;
  SUCCESS(vm_allocate(SELF, &memory, 8 * MB, VM_FLAGS_ANYWHERE));
  memset((void *) memory, 1, 8 * MB);
  count = MACH_TASK_BASIC_INFO_COUNT;
  SUCCESS(get_task(MACH_TASK_BASIC_INFO, &after, &count));
  CHECK(after.resident_size >= before.resident_size + 8 * MB && after.virtual_size >= before.virtual_size + 8 * MB);

  task_vm_info_data_t vm;
  memset(&vm, 0x55, sizeof(vm));
  count = TASK_VM_INFO_COUNT;
  SUCCESS(get_task(TASK_VM_INFO, &vm, &count));
  // iOS 7 and 8 end before the footprint, iOS 9 with it, and the later ones with the addresses
  CHECK(count == TASK_VM_INFO_REV0_COUNT || count == TASK_VM_INFO_REV1_COUNT || count == TASK_VM_INFO_REV2_COUNT);
  CHECK(vm.page_size == vm_page_size && vm.region_count > 0 && vm.region_count < 10000);
  CHECK(vm.resident_size >= 8 * MB && vm.resident_size <= vm.resident_size_peak && vm.internal >= 8 * MB);
  CHECK(vm.internal + vm.external == vm.resident_size);
  if (count == TASK_VM_INFO_REV0_COUNT) {
    CHECK(vm.phys_footprint == 0x5555555555555555);
  } else {
    CHECK(vm.phys_footprint >= vm.internal && vm.phys_footprint <= vm.resident_size);
  }
  if (count == TASK_VM_INFO_REV2_COUNT) {
    CHECK(vm.min_address <= memory && vm.max_address > (uint64_t) &vm);
  } else {
    CHECK(vm.min_address == 0x5555555555555555);
  }
  count = TASK_VM_INFO_REV0_COUNT - 1;
  CHECK(get_task(TASK_VM_INFO, &vm, &count) == KERN_INVALID_ARGUMENT);

  struct rusage usage;
  CHECK(getrusage(RUSAGE_SELF, &usage) == 0 && usage.ru_maxrss >= 8 * MB); // in bytes
  SUCCESS(vm_deallocate(SELF, memory, 8 * MB));
  count = MACH_TASK_BASIC_INFO_COUNT;
  SUCCESS(get_task(MACH_TASK_BASIC_INFO, &before, &count));
  CHECK(before.resident_size <= after.resident_size - 8 * MB && before.resident_size_max >= after.resident_size);

  task_basic_info_64_data_t large;
  task_basic_info_32_data_t small;
  count = TASK_BASIC_INFO_64_COUNT;
  SUCCESS(get_task(TASK_BASIC_INFO_64, &large, &count));
  CHECK(count == 10 && large.resident_size > 0 && large.resident_size <= before.resident_size_max && large.policy == POLICY_TIMESHARE);
  count = TASK_BASIC_INFO_32_COUNT;
  SUCCESS(get_task(TASK_BASIC_INFO_32, &small, &count));
  CHECK(count == 8 && small.resident_size > 0 && small.resident_size <= before.resident_size_max && small.policy == POLICY_TIMESHARE);
  return 0;
}

// Who the process is, and what no emulator has much to tell of
API int info_of_task() {
  audit_token_t token;
  security_token_t security;
  mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
  SUCCESS(get_task(TASK_AUDIT_TOKEN, &token, &count));
  CHECK(count == TASK_AUDIT_TOKEN_COUNT && token.val[1] == geteuid() && token.val[2] == getegid() && token.val[5] == getpid());
  count = TASK_SECURITY_TOKEN_COUNT;
  SUCCESS(get_task(TASK_SECURITY_TOKEN, &security, &count));
  CHECK(count == TASK_SECURITY_TOKEN_COUNT && security.val[0] == geteuid() && security.val[1] == getegid());

  task_dyld_info_data_t dyld;
  count = TASK_DYLD_INFO_COUNT;
  SUCCESS(get_task(TASK_DYLD_INFO, &dyld, &count));
  CHECK(count == TASK_DYLD_INFO_COUNT && dyld.all_image_info_format == TASK_DYLD_ALL_IMAGE_INFO_64);
  CHECK(*(uint32_t *) dyld.all_image_info_addr > 1 && *(uint32_t *) (dyld.all_image_info_addr + 4) > 1); // the version, and how many images
  dyld.all_image_info_format = 0x55;
  count = TASK_DYLD_INFO_COUNT - 1;
  SUCCESS(get_task(TASK_DYLD_INFO, &dyld, &count));
  CHECK(count == TASK_DYLD_INFO_COUNT - 1 && dyld.all_image_info_format == 0x55);

  task_events_info_data_t events;
  count = TASK_EVENTS_INFO_COUNT;
  SUCCESS(get_task(TASK_EVENTS_INFO, &events, &count));
  CHECK(count == TASK_EVENTS_INFO_COUNT && events.syscalls_unix > 0);
  int unknown[64];
  count = 64;
  CHECK(get_task(99, unknown, &count) == KERN_INVALID_ARGUMENT);

  int quotas = 0x55; // what Foundation asks for the attributes of a file system
  errno = 0;
  CHECK(quotactl("/private/var", QCMD(Q_QUOTASTAT, USRQUOTA), geteuid(), (caddr_t) &quotas) == -1 && errno == EOPNOTSUPP && quotas == 0x55);
  return 0;
}

// The time that the processors, the process and the thread have worked
API int info_of_times() {
  host_cpu_load_info_data_t load[2];
  thread_basic_info_data_t basic[2];
  task_thread_times_info_data_t times[2];
  task_absolutetime_info_data_t ticks[2];
  mach_port_t thread = mach_thread_self();
  for (int i = 0; i < 2; i++) {
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    SUCCESS(host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, (host_info_t) &load[i], &count));
    CHECK(count == HOST_CPU_LOAD_INFO_COUNT);
    count = THREAD_BASIC_INFO_COUNT;
    SUCCESS(get_thread(thread, THREAD_BASIC_INFO, &basic[i], &count));
    CHECK(count == THREAD_BASIC_INFO_COUNT && basic[i].policy == POLICY_TIMESHARE && basic[i].run_state == TH_STATE_RUNNING);
    CHECK(basic[i].cpu_usage >= 0 && basic[i].cpu_usage <= TH_USAGE_SCALE && basic[i].suspend_count == 0);
    count = TASK_THREAD_TIMES_INFO_COUNT;
    SUCCESS(get_task(TASK_THREAD_TIMES_INFO, &times[i], &count));
    CHECK(count == TASK_THREAD_TIMES_INFO_COUNT);
    count = TASK_ABSOLUTETIME_INFO_COUNT;
    SUCCESS(get_task(TASK_ABSOLUTETIME_INFO, &ticks[i], &count));
    CHECK(count == TASK_ABSOLUTETIME_INFO_COUNT && ticks[i].total_user >= ticks[i].threads_user);
    if (i == 0) {
      work(150);
    }
  }
  natural_t busy = load[1].cpu_ticks[CPU_STATE_USER] + load[1].cpu_ticks[CPU_STATE_SYSTEM] - load[0].cpu_ticks[CPU_STATE_USER] - load[0].cpu_ticks[CPU_STATE_SYSTEM];
  natural_t idle = load[1].cpu_ticks[CPU_STATE_IDLE] - load[0].cpu_ticks[CPU_STATE_IDLE];
  CHECK(busy >= 10 && busy < 1000 && idle < 1000); // each has 10 ms
  long run = seconds_to_micros(basic[1].user_time) + seconds_to_micros(basic[1].system_time) - seconds_to_micros(basic[0].user_time) - seconds_to_micros(basic[0].system_time);
  CHECK(run >= 100000 && run < 10000000);
  CHECK(basic[1].cpu_usage > 0);
  run = seconds_to_micros(times[1].user_time) + seconds_to_micros(times[1].system_time) - seconds_to_micros(times[0].user_time) - seconds_to_micros(times[0].system_time);
  CHECK(run >= 100000 && run < 10000000);
  mach_timebase_info_data_t base;
  mach_timebase_info(&base);
  CHECK((ticks[1].threads_user + ticks[1].threads_system - ticks[0].threads_user - ticks[0].threads_system) * base.numer / base.denom >= 100000000);

  natural_t processors = 0;
  processor_info_array_t info = NULL;
  mach_msg_type_number_t count = 0;
  SUCCESS(host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &processors, &info, &count));
  int ncpu = 0;
  size_t length = sizeof(ncpu);
  CHECK(sysctlbyname("hw.ncpu", &ncpu, &length, NULL, 0) == 0);
  CHECK(processors == ncpu && count == processors * PROCESSOR_CPU_LOAD_INFO_COUNT);
  natural_t all = 0;
  for (int i = 0; i < processors; i++) {
    all += ((processor_cpu_load_info_t) info)[i].cpu_ticks[CPU_STATE_USER];
  }
  CHECK(all >= load[1].cpu_ticks[CPU_STATE_USER] && all - load[1].cpu_ticks[CPU_STATE_USER] < 100);
  SUCCESS(vm_deallocate(SELF, (vm_address_t) info, count * sizeof(integer_t)));

  SUCCESS(host_processor_info(mach_host_self(), PROCESSOR_BASIC_INFO, &processors, &info, &count));
  CHECK(count == processors * PROCESSOR_BASIC_INFO_COUNT);
  processor_basic_info_t first = (processor_basic_info_t) info;
  CHECK(first->cpu_type == CPU_TYPE_ARM64 && first->running && first->is_master && first->slot_num == 0);
  SUCCESS(vm_deallocate(SELF, (vm_address_t) info, count * sizeof(integer_t)));

  host_load_info_data_t loads;
  count = HOST_LOAD_INFO_COUNT;
  SUCCESS(host_statistics(mach_host_self(), HOST_LOAD_INFO, (host_info_t) &loads, &count));
  CHECK(count == HOST_LOAD_INFO_COUNT && loads.avenrun[0] >= 0 && loads.avenrun[0] < 100 * LOAD_SCALE);
  mach_port_deallocate(SELF, thread);
  return 0;
}

static volatile int waiting;
static volatile int leave;
static volatile unsigned counter;

static void *wait_for_byte(void *arg) {
  pthread_setname_np(arg);
  waiting++;
  char byte;
  read(*(int *) (arg + 16), &byte, 1);
  return NULL;
}

static void *count_up(void *arg) {
  while (!leave) {
    counter++;
    usleep(1000);
  }
  return NULL;
}

static bool has_thread(thread_act_array_t threads, mach_msg_type_number_t count, thread_t thread) {
  for (int i = 0; i < count; i++) {
    if (threads[i] == thread) {
      return true;
    }
  }
  return false;
}

static void release_threads(thread_act_array_t threads, mach_msg_type_number_t count) {
  for (int i = 0; i < count; i++) {
    mach_port_deallocate(SELF, threads[i]);
  }
  vm_deallocate(SELF, (vm_address_t) threads, count * sizeof(thread_t));
}

// The threads of the process, and where one of them waits
API int info_of_threads() {
  int fds[2];
  CHECK(pipe(fds) == 0);
  struct {
    char name[16];
    int fd;
  } arguments[2] = {{"first", fds[0]}, {"second", fds[0]}};
  pthread_t waiters[2];
  thread_act_array_t threads = NULL;
  mach_msg_type_number_t before = 0, count = 0;
  SUCCESS(task_threads(SELF, &threads, &before));
  mach_port_t self = mach_thread_self();
  CHECK(before >= 1 && has_thread(threads, before, self));
  release_threads(threads, before);

  waiting = 0;
  for (int i = 0; i < 2; i++) {
    CHECK(pthread_create(&waiters[i], NULL, wait_for_byte, &arguments[i]) == 0);
  }
  while (waiting < 2) {
    usleep(1000);
  }
  usleep(10000);
  SUCCESS(task_threads(SELF, &threads, &count));
  CHECK(count == before + 2);
  uint64_t main_id = 0;
  pthread_threadid_np(NULL, &main_id);
  for (int i = 0; i < 2; i++) {
    thread_t thread = pthread_mach_thread_np(waiters[i]);
    CHECK(has_thread(threads, count, thread));
    thread_identifier_info_data_t identifier;
    mach_msg_type_number_t size = THREAD_IDENTIFIER_INFO_COUNT;
    SUCCESS(get_thread(thread, THREAD_IDENTIFIER_INFO, &identifier, &size));
    uint64_t id = 0;
    CHECK(pthread_threadid_np(waiters[i], &id) == 0 && identifier.thread_id == id && id != main_id);
    CHECK(*(pthread_t *) identifier.thread_handle == waiters[i]); // the first of its data is the thread itself

    thread_basic_info_data_t basic;
    size = THREAD_BASIC_INFO_COUNT;
    SUCCESS(get_thread(thread, THREAD_BASIC_INFO, &basic, &size));
    CHECK(basic.run_state == TH_STATE_WAITING && basic.suspend_count == 0);

    arm_thread_state64_t state;
    size = ARM_THREAD_STATE64_COUNT;
    SUCCESS(thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t) &state, &size));
    Dl_info where;
    CHECK(size == ARM_THREAD_STATE64_COUNT && dladdr((void *) state.__pc, &where) && strstr(where.dli_fname, "libsystem_kernel.dylib") != NULL);
    uint64_t top = (uint64_t) pthread_get_stackaddr_np(waiters[i]);
    CHECK(state.__sp < top && state.__sp > top - pthread_get_stacksize_np(waiters[i]) && state.__fp >= state.__sp && state.__fp < top);
    CHECK(state.__x[0] == fds[0]); // of read
#ifndef ON_DEVICE // iOS 7 has no names
    thread_extended_info_data_t extended;
    size = THREAD_EXTENDED_INFO_COUNT;
    kern_return_t result = get_thread(thread, THREAD_EXTENDED_INFO, &extended, &size);
    CHECK(result == KERN_INVALID_ARGUMENT || (strcmp(extended.pth_name, arguments[i].name) == 0 && extended.pth_run_state == TH_STATE_WAITING));
#endif
  }
  release_threads(threads, count);

  // The state of the one that asks is its own, wherever it was in between
  arm_thread_state64_t state;
  count = ARM_THREAD_STATE64_COUNT;
  SUCCESS(thread_get_state(self, ARM_THREAD_STATE64, (thread_state_t) &state, &count));
  CHECK(llabs((long long) (state.__sp - (uint64_t) &state)) < 0x10000);
  mach_port_deallocate(SELF, self);

  CHECK(write(fds[1], "ab", 2) == 2);
  for (int i = 0; i < 2; i++) {
    CHECK(pthread_join(waiters[i], NULL) == 0);
  }
  close(fds[0]);
  close(fds[1]);
  return 0;
}

// The queue whose block a thread runs, which a crash reporter names
API int info_of_queues() {
  dispatch_queue_t queue = dispatch_queue_create("unidbg.queue", NULL);
  __block int line = -1;
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  dispatch_async(queue, ^{
    mach_port_t thread = mach_thread_self();
    thread_identifier_info_data_t identifier;
    mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;
    if (get_thread(thread, THREAD_IDENTIFIER_INFO, &identifier, &count) != KERN_SUCCESS) {
      line = __LINE__;
    } else {
      dispatch_queue_t current = *(__unsafe_unretained dispatch_queue_t *) identifier.dispatch_qaddr;
      line = strcmp(dispatch_queue_get_label(current), "unidbg.queue") == 0 ? 0 : __LINE__;
    }
    mach_port_deallocate(SELF, thread);
    dispatch_semaphore_signal(done);
  });
  CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
  return line;
}

// A crash reporter stops the other threads while it looks at them
API int suspended_threads() {
  pthread_t thread;
  leave = 0;
  counter = 0;
  CHECK(pthread_create(&thread, NULL, count_up, NULL) == 0);
  while (counter < 3) {
    usleep(1000);
  }
  thread_t port = pthread_mach_thread_np(thread);
  CHECK(thread_resume(port) == KERN_FAILURE); // it runs
  SUCCESS(thread_suspend(port));
  SUCCESS(thread_suspend(port));
  usleep(5000);
  unsigned stopped = counter;
  usleep(50000);
  CHECK(counter == stopped);
  thread_basic_info_data_t basic;
  mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
  SUCCESS(get_thread(port, THREAD_BASIC_INFO, &basic, &count));
  CHECK(basic.suspend_count == 2);
  SUCCESS(thread_resume(port));
  usleep(50000);
  CHECK(counter == stopped);
  SUCCESS(thread_resume(port));
  usleep(50000);
  CHECK(counter > stopped);
  leave = 1;
  CHECK(pthread_join(thread, NULL) == 0);
  return 0;
}

// What dyld tells debuggers: the images, and a function that it calls with new ones
struct image_info {
  const void *header;
  const char *path;
  uintptr_t modified;
};

struct image_infos { // the first members of struct dyld_all_image_infos
  uint32_t version, count;
  const struct image_info *infos;
  void (*notification)(int mode, uint32_t count, const struct image_info *infos);
};

static void (*original)(int mode, uint32_t count, const struct image_info *infos);
static int new_images, found_library;

static void on_images(int mode, uint32_t count, const struct image_info *infos) {
  for (uint32_t i = 0; mode == 0 && i < count; i++) {
    new_images++;
    found_library |= strstr(infos[i].path, "libsqlite3") != NULL && *(uint32_t *) infos[i].header == 0xfeedfacf;
  }
  original(mode, count, infos);
}

API int info_of_images() {
  task_dyld_info_data_t info;
  mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
  SUCCESS(task_info(SELF, TASK_DYLD_INFO, (task_info_t) &info, &count));
  struct image_infos *all = (struct image_infos *) info.all_image_info_addr;
  uint32_t before = all->count;
  CHECK(all->version >= 14 && before > 0 && all->notification != NULL);
  original = all->notification;
  new_images = found_library = 0;
  all->notification = on_images;
  void *library = dlopen("/usr/lib/libsqlite3.dylib", RTLD_NOW);
  all->notification = original;
  CHECK(library != NULL && new_images > 0 && found_library && all->count == before + new_images);
  return 0;
}

// Turns round until somebody changes a register of it
struct spinner {
  volatile int started;
  uint64_t x20, low, high;
};

static void *spin(void *arg) {
  struct spinner *spinner = arg;
  uint64_t x20, low, high;
  __asm__ volatile("mov x19, #1\n"
      "mov x20, #2\n"
      "fmov d8, x20\n"
      "mov v8.d[1], x19\n"
      "str w19, [%[started]]\n"
      "1: cbnz x19, 1b\n"
      "mov %[x20], x20\n"
      "fmov %[low], d8\n"
      "mov %[high], v8.d[1]\n"
      : [x20] "=&r" (x20), [low] "=&r" (low), [high] "=&r" (high)
      : [started] "r" (&spinner->started)
      : "x19", "x20", "v8", "memory");
  spinner->x20 = x20;
  spinner->low = low;
  spinner->high = high;
  return NULL;
}

API int states_of_threads() {
  struct spinner spinner = {0};
  pthread_t thread;
  CHECK(pthread_create(&thread, NULL, spin, &spinner) == 0);
  while (!spinner.started) {
    usleep(1000);
  }
  thread_t port = pthread_mach_thread_np(thread);
  SUCCESS(thread_suspend(port));

  arm_unified_thread_state_t unified; // which has the kind of the state before it
  mach_msg_type_number_t count = ARM_UNIFIED_THREAD_STATE_COUNT;
  SUCCESS(thread_get_state(port, ARM_THREAD_STATE, (thread_state_t) &unified, &count));
  CHECK(count == ARM_UNIFIED_THREAD_STATE_COUNT && unified.ash.flavor == ARM_THREAD_STATE64 && unified.ash.count == ARM_THREAD_STATE64_COUNT);
  arm_thread_state64_t state;
  count = ARM_THREAD_STATE64_COUNT;
  SUCCESS(thread_get_state(port, ARM_THREAD_STATE64, (thread_state_t) &state, &count));
  CHECK(memcmp(&state, &unified.ts_64, sizeof(state)) == 0 && state.__x[19] == 1 && state.__x[20] == 2);
  arm_neon_state64_t neon;
  count = ARM_NEON_STATE64_COUNT;
  SUCCESS(thread_get_state(port, ARM_NEON_STATE64, (thread_state_t) &neon, &count));
  CHECK(count == ARM_NEON_STATE64_COUNT && neon.__v[8] == ((__uint128_t) 1 << 64 | 2));

  state.__x[20] = 77;
  SUCCESS(thread_set_state(port, ARM_THREAD_STATE64, (thread_state_t) &state, ARM_THREAD_STATE64_COUNT));
  neon.__v[8] = (__uint128_t) 99 << 64 | 88;
  SUCCESS(thread_set_state(port, ARM_NEON_STATE64, (thread_state_t) &neon, ARM_NEON_STATE64_COUNT));
  count = ARM_UNIFIED_THREAD_STATE_COUNT;
  SUCCESS(thread_get_state(port, ARM_THREAD_STATE, (thread_state_t) &unified, &count));
  CHECK(unified.ts_64.__x[20] == 77 && unified.ts_64.__pc == state.__pc);
  unified.ts_64.__x[19] = 0;
  SUCCESS(thread_set_state(port, ARM_THREAD_STATE, (thread_state_t) &unified, ARM_UNIFIED_THREAD_STATE_COUNT));
  SUCCESS(thread_resume(port));
  CHECK(pthread_join(thread, NULL) == 0);
  CHECK(spinner.x20 == 77 && spinner.low == 88 && spinner.high == 99);
  return 0;
}

// The hardware breakpoints and watchpoints. What these functions expect is what macOS 27 does, they have not run on an iPhone.

#define ENABLED 5 // for code that is not the kernel
#define LOADS 8
#define STORES 0x10

static struct {
  int hits, wrong;
  uint32_t syndrome;
  uint64_t address;
  uint64_t x0; // when it is an instruction that changes it
  volatile uint64_t *data; // that is not to change
} expected;

static int set_debug_state(const arm_debug_state64_t *state) {
  thread_t thread = mach_thread_self();
  int result = thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t) state, ARM_DEBUG_STATE64_COUNT);
  mach_port_deallocate(mach_task_self(), thread);
  return result;
}

// Clears them with the second hit.
static void on_trap(int number, siginfo_t *info, void *context) {
  mcontext_t registers = ((ucontext_t *) context)->uc_mcontext;
  if (number != SIGTRAP || info->si_code != 0 || (uint64_t) info->si_addr != registers->__ss.__pc) {
    expected.wrong |= 1;
  }
  if (registers->__es.__esr != expected.syndrome || registers->__es.__far != expected.address || registers->__es.__exception != 0) {
    expected.wrong |= 2;
  }
  if (expected.x0 != 0 && registers->__ss.__x[0] != expected.x0) {
    expected.wrong |= 4;
  }
  if (expected.data != NULL && *expected.data != 0x11) {
    expected.wrong |= 8;
  }
  if (++expected.hits == 2) {
    arm_debug_state64_t state = {0};
    if (set_debug_state(&state) != KERN_SUCCESS) {
      expected.wrong |= 16;
    }
  }
}

static void expect(uint32_t syndrome, uint64_t address, uint64_t x0, volatile uint64_t *data) {
  struct sigaction action = {0};
  action.sa_sigaction = on_trap;
  action.sa_flags = SA_SIGINFO;
  sigaction(SIGTRAP, &action, NULL);
  expected.hits = expected.wrong = 0;
  expected.syndrome = syndrome;
  expected.address = address;
  expected.x0 = x0;
  expected.data = data;
}

__attribute__((noinline)) static int next(int value) {
  __asm__ volatile("nop");
  return value + 1;
}

static void *call_next(void *arg) {
  return (void *) (long) next((int) (long) arg);
}

// It stops the thread before the instruction, as often as it is there, but no other thread.
API int hardware_breakpoint() {
  thread_t me = mach_thread_self();
  arm_debug_state64_t state, zero = {0};
  mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
  memset(&state, 0x88, sizeof(state));
  SUCCESS(thread_get_state(me, ARM_DEBUG_STATE64, (thread_state_t) &state, &count));
  CHECK(count == ARM_DEBUG_STATE64_COUNT && memcmp(&state, &zero, sizeof(state)) == 0);

  expect(0xc2000022, 0, 0, NULL);
  state.__bvr[0] = (uint64_t) next;
  state.__bcr[0] = 0xf << 5 | ENABLED;
  SUCCESS(set_debug_state(&state));
  SUCCESS(thread_get_state(me, ARM_DEBUG_STATE64, (thread_state_t) &state, &count));
  CHECK(state.__bvr[0] == (uint64_t) next && state.__bcr[0] == 0x1e5 && state.__bcr[1] == 4 && state.__wcr[15] == 4);
  pthread_t thread;
  void *value;
  CHECK(pthread_create(&thread, NULL, call_next, (void *) 5L) == 0 && pthread_join(thread, &value) == 0);
  CHECK((long) value == 6 && expected.hits == 0);
  CHECK(next(1) == 2 && expected.hits == 2 && expected.wrong == 0);
  CHECK(next(2) == 3 && expected.hits == 2);
  SUCCESS(thread_get_state(me, ARM_DEBUG_STATE64, (thread_state_t) &state, &count)); // as none is on
  CHECK(memcmp(&state, &zero, sizeof(state)) == 0);
  mach_port_deallocate(mach_task_self(), me);
  return 0;
}

// It stops the thread before the access, of which nothing is done yet.
API int watchpoint() {
  static volatile uint64_t data[8] __attribute__((aligned(64)));
  arm_debug_state64_t state = {0};
  data[1] = 0x11;
  expect(0xd2000062, (uint64_t) &data[1], (uint64_t) &data[1], &data[1]);
  state.__wvr[0] = (uint64_t) &data[1];
  state.__wcr[0] = 0xff << 5 | STORES | ENABLED;
  SUCCESS(set_debug_state(&state));
  register volatile uint64_t *x0 __asm__("x0") = &data[1];
  __asm__ volatile("str %1, [%0], #8" : "+r"(x0) : "r"(0x22L) : "memory");
  volatile uint64_t *end = x0;
  CHECK(end == &data[2] && data[1] == 0x22 && expected.hits == 2 && expected.wrong == 0);

  expect(0xd2000022, (uint64_t) &data[1], (uint64_t) &data[1], NULL); // as the handler would stop there again
  state.__wcr[0] = 0xff << 5 | LOADS | ENABLED;
  SUCCESS(set_debug_state(&state));
  x0 = &data[1];
  __asm__ volatile("str %1, [%0]\n\tldr %0, [%0]" : "+r"(x0) : "r"(0x33L) : "memory");
  uint64_t loaded = (uint64_t) x0;
  CHECK(loaded == 0x33 && expected.hits == 2 && expected.wrong == 0);
  return 0;
}
