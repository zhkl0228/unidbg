#include <Block.h>
#include <CommonCrypto/CommonCryptoError.h>
#include <CommonCrypto/CommonRandom.h>
#include <dirent.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach/clock.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <malloc/malloc.h>
#include <objc/message.h>
#include <pthread/qos.h>
#include <simd/simd.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "io_test.h"

// Functions that iOS 7.1 does not have, those of iOS 8 to 14. Each returns 0, or the line that does not have the value.

#define DIRECTORY "/tmp/newer_system"

int getentropy(void *buffer, size_t size);
int __ulock_wait(uint32_t operation, void *address, uint64_t value, uint32_t micros);
int __ulock_wake(uint32_t operation, void *address, uint64_t value);

static struct stat status;

static int open_directory(void) {
  unlink(DIRECTORY "/a");
  unlink(DIRECTORY "/b");
  unlink(DIRECTORY "/sub/c");
  rmdir(DIRECTORY "/sub");
  rmdir(DIRECTORY);
  return mkdir(DIRECTORY, 0777) == 0 ? open(DIRECTORY, O_RDONLY | O_DIRECTORY) : -1;
}

API int files_at(void) {
  int directory = open_directory();
  CHECK(directory != -1);
  int fd = openat(directory, "a", O_CREAT | O_EXCL | O_RDWR, 0640);
  CHECK(fd != -1);
  EXPECT(3, write(fd, "abc", 3));
  EXPECT(0, close(fd));
  EXPECT(-EEXIST, openat(directory, "a", O_CREAT | O_EXCL | O_RDWR, 0640));
  EXPECT(-ENOENT, openat(directory, "none", O_RDONLY));
  EXPECT(0, fstatat(directory, "a", &status, 0));
  CHECK(status.st_size == 3 && status.st_mode == (S_IFREG | 0640));
  EXPECT(0, stat(DIRECTORY "/a", &status));
  EXPECT(0, fstatat(-1, DIRECTORY "/a", &status, 0)); // the directory does not matter
  EXPECT(0, fstatat(AT_FDCWD, DIRECTORY "/a", &status, 0));
  EXPECT(-EBADF, fstatat(-1, "a", &status, 0));

  EXPECT(0, fchmodat(directory, "a", 0600, 0));
  EXPECT(0, fstatat(directory, "a", &status, 0));
  CHECK(status.st_mode == (S_IFREG | 0600));
  EXPECT(0, faccessat(directory, "a", R_OK, 0));
  EXPECT(-ENOENT, faccessat(directory, "none", F_OK, 0));
  EXPECT(0, fchownat(directory, "a", -1, -1, 0));
  EXPECT(-EINVAL, readlinkat(directory, "a", buffer, sizeof(buffer)));

  EXPECT(0, mkdirat(directory, "sub", 0755));
  EXPECT(0, fstatat(directory, "sub", &status, 0));
  CHECK(S_ISDIR(status.st_mode));
  int sub = openat(directory, "sub", O_RDONLY | O_DIRECTORY);
  CHECK(sub != -1);
  EXPECT(0, renameat(directory, "a", sub, "c"));
  EXPECT(-ENOENT, fstatat(directory, "a", &status, 0));
  EXPECT(0, fstatat(directory, "sub/c", &status, 0));
  EXPECT(-ENOTEMPTY, unlinkat(directory, "sub", AT_REMOVEDIR));
  EXPECT(0, unlinkat(sub, "c", 0));
  EXPECT(0, unlinkat(directory, "sub", AT_REMOVEDIR));
  EXPECT(-ENOENT, unlinkat(directory, "sub", AT_REMOVEDIR));
  EXPECT(0, close(sub));
  EXPECT(0, close(directory));
  return 0;
}

API int file_times(void) {
  int directory = open_directory();
  CHECK(directory != -1);
  int fd = openat(directory, "a", O_CREAT | O_RDWR, 0600);
  struct timespec times[2] = {{1000000000, 5000}, {1000000001, 123456789}};
  EXPECT(0, utimensat(directory, "a", times, 0));
  EXPECT(0, fstat(fd, &status));
  CHECK(status.st_atimespec.tv_sec == 1000000000 && status.st_mtimespec.tv_sec == 1000000001);
  CHECK(status.st_atimespec.tv_nsec == 5000 && status.st_mtimespec.tv_nsec == 123456789);
  times[0].tv_nsec = UTIME_OMIT;
  times[1].tv_sec++;
  EXPECT(0, futimens(fd, times));
  EXPECT(0, fstat(fd, &status));
  CHECK(status.st_atimespec.tv_sec == 1000000000 && status.st_mtimespec.tv_sec == 1000000002);
  times[1].tv_nsec = UTIME_NOW;
  EXPECT(0, futimens(fd, times));
  EXPECT(0, fstat(fd, &status));
  CHECK(status.st_atimespec.tv_sec == 1000000000 && labs(status.st_mtimespec.tv_sec - time(NULL)) <= 2);
  EXPECT(-ENOENT, utimensat(directory, "none", NULL, 0));
  EXPECT(0, close(fd));
  EXPECT(0, close(directory));
  return 0;
}

API int directories(void) {
  int directory = open_directory();
  CHECK(directory != -1);
  close(openat(directory, "a", O_CREAT | O_RDWR, 0600));
  close(openat(directory, "b", O_CREAT | O_RDWR, 0600));
  DIR *entries = fdopendir(directory);
  CHECK(entries && dirfd(entries) == directory);
  int count = 0, found = 0;
  for (struct dirent *entry; (entry = readdir(entries)); count++) {
    found += strcmp(entry->d_name, "a") == 0 ? 1 : strcmp(entry->d_name, "b") == 0 ? 10 : 0;
  }
  CHECK(count == 4 && found == 11);
  EXPECT(0, closedir(entries));
  EXPECT(-EBADF, fcntl(directory, F_GETFD));

  char name[] = "/tmp/newer_XXXXXX.txt";
  int fd = mkostemps(name, 4, O_CLOEXEC | O_APPEND);
  CHECK(fd != -1 && strcmp(name + strlen(name) - 4, ".txt") == 0 && !strstr(name, "XXXXXX"));
  CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC && fcntl(fd, F_GETFL) & O_APPEND);
  EXPECT(0, close(fd));
  EXPECT(0, unlink(name));
  return 0;
}

// MARK: Clocks

static uint64_t nanos_of(struct timespec time) {
  return (uint64_t) time.tv_sec * NSEC_PER_SEC + (uint64_t) time.tv_nsec;
}

static int is_near(uint64_t earlier, uint64_t later) {
  return later >= earlier && later - earlier < 5 * NSEC_PER_SEC;
}

API int clocks(void) {
  static const clockid_t ids[] = {CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_MONOTONIC_RAW_APPROX, CLOCK_UPTIME_RAW,
    CLOCK_UPTIME_RAW_APPROX, CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID};
  struct timespec time;
  for (int i = 0; i < 8; i++) {
    CHECK(clock_gettime(ids[i], &time) == 0);
    uint64_t before = nanos_of(time);
    CHECK(before > 0 && time.tv_nsec < NSEC_PER_SEC);
    uint64_t between = clock_gettime_nsec_np(ids[i]);
    CHECK(clock_gettime(ids[i], &time) == 0);
    CHECK(is_near(before, between) && is_near(between, nanos_of(time)));
    CHECK(clock_getres(ids[i], &time) == 0 && time.tv_sec == 0 && time.tv_nsec > 0 && time.tv_nsec <= 1000);
  }
  EXPECT(-EINVAL, clock_gettime(3, &time));
  EXPECT(-EINVAL, clock_getres(3, &time));

  struct timeval day;
  gettimeofday(&day, NULL);
  CHECK(is_near((uint64_t) day.tv_sec * NSEC_PER_SEC + (uint64_t) day.tv_usec * NSEC_PER_USEC, clock_gettime_nsec_np(CLOCK_REALTIME)));
  CHECK(timespec_get(&time, TIME_UTC) == TIME_UTC && labs(time.tv_sec - day.tv_sec) <= 5);

  mach_timebase_info_data_t timebase;
  mach_timebase_info(&timebase);
  CHECK(timebase.numer == 125 && timebase.denom == 3); // the 24 MHz of every device, which Swift takes for granted
  uint64_t uptime = mach_absolute_time() * timebase.numer / timebase.denom;
  CHECK(is_near(uptime, clock_gettime_nsec_np(CLOCK_UPTIME_RAW)));
  uint64_t continuous = mach_continuous_time() * timebase.numer / timebase.denom;
  CHECK(continuous >= uptime && is_near(continuous, clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)));

  int name[] = {CTL_KERN, KERN_BOOTTIME};
  struct timeval boot;
  size_t size = sizeof(boot);
  CHECK(sysctl(name, 2, &boot, &size, NULL, 0) == 0);
  CHECK(llabs((int64_t) (day.tv_sec - boot.tv_sec) - (int64_t) (clock_gettime_nsec_np(CLOCK_MONOTONIC) / NSEC_PER_SEC)) <= 5);
  return 0;
}

API int clocks_never_go_back(void) {
  struct timeval last = {0}, now;
  uint64_t last_uptime = 0;
  for (int i = 0; i < 20000; i++) {
    gettimeofday(&now, NULL);
    CHECK(now.tv_usec >= 0 && now.tv_usec < 1000000 && !timercmp(&now, &last, <));
    last = now;
    uint64_t uptime = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    CHECK(uptime >= last_uptime);
    last_uptime = uptime;
  }
  return 0;
}

API int clocks_of_running(void) {
  uint64_t process = clock_gettime_nsec_np(CLOCK_PROCESS_CPUTIME_ID), thread = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID);
  usleep(100000);
  CHECK(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - thread < 90 * NSEC_PER_MSEC); // it did not run meanwhile
  uint64_t start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  while (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start < 100 * NSEC_PER_MSEC) {
  }
  CHECK(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - thread > 20 * NSEC_PER_MSEC);
  CHECK(clock_gettime_nsec_np(CLOCK_PROCESS_CPUTIME_ID) - process > 20 * NSEC_PER_MSEC);
  struct rusage usage;
  EXPECT(0, getrusage(RUSAGE_SELF, &usage));
  CHECK(usage.ru_utime.tv_usec < 1000000 && usage.ru_stime.tv_usec < 1000000);
  return 0;
}

API int mach_clocks(void) {
  clock_serv_t calendar, uptime;
  mach_timespec_t time;
  CHECK(host_get_clock_service(mach_host_self(), CALENDAR_CLOCK, &calendar) == KERN_SUCCESS);
  CHECK(host_get_clock_service(mach_host_self(), SYSTEM_CLOCK, &uptime) == KERN_SUCCESS);
  CHECK(clock_get_time(calendar, &time) == KERN_SUCCESS);
  CHECK(labs((long) time.tv_sec - (long) clock_gettime_nsec_np(CLOCK_REALTIME) / (long) NSEC_PER_SEC) <= 5 && time.tv_nsec < NSEC_PER_SEC);
  CHECK(clock_get_time(uptime, &time) == KERN_SUCCESS);
  CHECK(is_near((uint64_t) time.tv_sec * NSEC_PER_SEC + (uint64_t) time.tv_nsec, clock_gettime_nsec_np(CLOCK_UPTIME_RAW)));
  mach_port_deallocate(mach_task_self(), calendar);
  mach_port_deallocate(mach_task_self(), uptime);
  return 0;
}

// MARK: Memory and threads

API int memory(void) {
  char random[256] = {0};
  EXPECT(0, getentropy(random, sizeof(random)));
  int zeros = 0;
  for (int i = 0; i < sizeof(random); i++) {
    zeros += random[i] == 0;
  }
  CHECK(zeros < 32);
  EXPECT(-EINVAL, getentropy(data, 257));
  void *block = aligned_alloc(4096, 8192);
  CHECK(block && ((uintptr_t) block & 4095) == 0);
  free(block);
  volatile size_t alignment = 3;
  CHECK(!aligned_alloc(alignment, 9) && errno == EINVAL);
  char *random_bytes = malloc(256);
  CHECK(CCRandomGenerateBytes(random_bytes, 256) == kCCSuccess && CCRandomGenerateBytes(NULL, 1) == kCCParamError);
  CHECK(timingsafe_bcmp(random_bytes, random, 256) != 0 && timingsafe_bcmp(random_bytes, random_bytes, 256) == 0);
  free(random_bytes);

  void *(*typed_malloc)(size_t, malloc_type_id_t) = dlsym(RTLD_DEFAULT, "malloc_type_malloc"); // which iOS 14 does not have
  void *(*typed_realloc)(void *, size_t, malloc_type_id_t) = dlsym(RTLD_DEFAULT, "malloc_type_realloc");
  void (*typed_free)(void *, malloc_type_id_t) = dlsym(RTLD_DEFAULT, "malloc_type_free");
  CHECK(typed_malloc && typed_realloc && typed_free);
  char *text = typed_malloc(4, 1);
  strcpy(text, "abc");
  text = typed_realloc(text, 5000, 1);
  CHECK(strcmp(text, "abc") == 0 && malloc_size(text) >= 5000);
  typed_free(text, 1);

  volatile char frame[5 * 4096]; // the compiler lets __chkstk_darwin look at its pages
  for (int i = 0; i < sizeof(frame); i += 512) {
    frame[i] = 1;
  }
  return frame[512] == 1 ? 0 : __LINE__;
}

static void *get_class(void *unused) {
  return (void *) (uintptr_t) (pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, -1) == 0 ? qos_class_self() : 0);
}

API int qos_classes(void) {
  pthread_t thread;
  void *result;
  CHECK(pthread_create(&thread, NULL, get_class, NULL) == 0 && pthread_join(thread, &result) == 0);
  CHECK(result == (void *) QOS_CLASS_UTILITY);
  CHECK(pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 1) == EINVAL);
  CHECK(pthread_set_qos_class_self_np(1, 0) == EINVAL);
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  CHECK(pthread_attr_set_qos_class_np(&attr, QOS_CLASS_BACKGROUND, 0) == 0);
  pthread_attr_destroy(&attr);
  return 0;
}

#define ULOCK_WAIT2 544 // since iOS 14, which takes nanoseconds

static _Atomic uint32_t word;
static atomic_int woken;

static void *wait_for_word(void *unused) {
  while (atomic_load(&word) == 1) {
    __ulock_wait(1, &word, 1, 0);
  }
  atomic_fetch_add(&woken, 1);
  return NULL;
}

API int ulocks(void) {
  atomic_store(&word, 2);
  CHECK(__ulock_wait(1, &word, 1, 0) >= 0); // has another value
  uint64_t start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  EXPECT(-ETIMEDOUT, __ulock_wait(1, &word, 2, 50000));
  CHECK(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start >= 49 * NSEC_PER_MSEC);
  start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  EXPECT(-ETIMEDOUT, syscall(ULOCK_WAIT2, 1, &word, 2ULL, 50 * NSEC_PER_MSEC, 0ULL));
  CHECK(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start >= 49 * NSEC_PER_MSEC);
  EXPECT(-ENOENT, __ulock_wake(1, &word, 0));

  atomic_store(&word, 1);
  pthread_t threads[4];
  for (int i = 0; i < 4; i++) {
    pthread_create(&threads[i], NULL, wait_for_word, NULL);
  }
  usleep(100000);
  CHECK(atomic_load(&woken) == 0);
  atomic_store(&word, 0);
  EXPECT(0, __ulock_wake(1, &word, 0));
  EXPECT(0, __ulock_wake(0x101, &word, 0)); // all
  for (int i = 0; i < 4; i++) {
    pthread_join(threads[i], NULL);
  }
  CHECK(atomic_exchange(&woken, 0) == 4);
  EXPECT(-ENOENT, __ulock_wake(0x101, &word, 0));
  return 0;
}

// MARK: Dispatch

API int dispatch_blocks(void) {
  dispatch_queue_t queue = dispatch_queue_create("blocks", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_UTILITY, 0));
  __block int runs = 0;
  dispatch_block_t block = dispatch_block_create(0, ^{
    runs++;
  });
  CHECK(dispatch_block_wait(block, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_MSEC)) != 0); // it has not run
  __block int notified = 0;
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  dispatch_block_notify(block, queue, ^{
    notified = runs * 10;
    dispatch_semaphore_signal(done);
  });
  dispatch_async(queue, block);
  dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
  CHECK(runs == 1 && notified == 10);
  CHECK(dispatch_block_wait(block, DISPATCH_TIME_FOREVER) == 0 && !dispatch_block_testcancel(block));
  Block_release(block);

  block = dispatch_block_create_with_qos_class(DISPATCH_BLOCK_ENFORCE_QOS_CLASS, QOS_CLASS_UTILITY, 0, ^{
    runs++;
  });
  dispatch_block_cancel(block);
  dispatch_async(queue, block);
  CHECK(dispatch_block_wait(block, DISPATCH_TIME_FOREVER) == 0 && dispatch_block_testcancel(block) && runs == 1);
  Block_release(block);

  dispatch_block_perform(0, ^{
    runs++;
  });
  CHECK(runs == 2);
  CHECK(!dispatch_block_create(0x1000, ^{
  }));
  dispatch_release(done);
  dispatch_release(queue);
  return 0;
}

API int dispatch_queues(void) {
  dispatch_queue_t target = dispatch_queue_create("target", NULL);
  dispatch_queue_t queue = dispatch_queue_create_with_target("queue", DISPATCH_QUEUE_CONCURRENT, target);
  __block int runs = 0;
  dispatch_async_and_wait(queue, ^{
    runs++;
  });
  dispatch_barrier_async_and_wait(queue, ^{
    runs++;
  });
  CHECK(runs == 2);
  dispatch_sync(target, ^{
    dispatch_assert_queue(target);
    dispatch_assert_queue_not(queue);
    runs++;
  });
  CHECK(runs == 3);
  dispatch_release(queue);
  dispatch_release(target);

  dispatch_queue_t workloop = dispatch_workloop_create("workloop");
  dispatch_async_and_wait(workloop, ^{
    runs++;
  });
  CHECK(runs == 4);
  dispatch_release(workloop);

  static atomic_int sum;
  atomic_store(&sum, 0);
  dispatch_apply(20, DISPATCH_APPLY_AUTO, ^(size_t i) {
    atomic_fetch_add(&sum, (int) i);
  });
  CHECK(sum == 190);
  return 0;
}

static bool is_kind_of(dispatch_queue_t queue, const char *name) {
  return ((bool (*)(dispatch_queue_t, SEL, Class)) objc_msgSend)(queue, sel_registerName("isKindOfClass:"), objc_getClass(name));
}

// The class of a queue tells what kind it is
API int dispatch_queue_classes(void) {
  dispatch_queue_t serial = dispatch_queue_create_with_target("serial", DISPATCH_QUEUE_SERIAL, NULL);
  dispatch_queue_t concurrent = dispatch_queue_create("concurrent", DISPATCH_QUEUE_CONCURRENT);
  CHECK(is_kind_of(serial, "OS_dispatch_queue_serial") && is_kind_of(serial, "OS_dispatch_queue_serial_executor") && is_kind_of(serial, "OS_dispatch_queue"));
  CHECK(!is_kind_of(serial, "OS_dispatch_queue_concurrent") && !is_kind_of(serial, "OS_dispatch_workloop") && !is_kind_of(serial, "OS_dispatch_source"));
  CHECK(is_kind_of(concurrent, "OS_dispatch_queue_concurrent") && is_kind_of(concurrent, "OS_dispatch_object"));
  CHECK(!is_kind_of(concurrent, "OS_dispatch_queue_serial") && !is_kind_of(concurrent, "OS_dispatch_queue_serial_executor"));
  dispatch_release(serial);
  dispatch_release(concurrent);
  return 0;
}

static dispatch_queue_t excluding;
static int inside, worst; // how many blocks are inside at once

static void enter(void) {
  int now = ++inside;
  usleep(1000);
  worst = now > worst ? now : worst;
  inside--;
}

static void *enter_often(void *unused) {
  for (int i = 0; i < 10; i++) {
    dispatch_sync(excluding, ^{
      enter();
    });
  }
  return NULL;
}

// dispatch_sync waits for what the queue has to do before
API int dispatch_waits(void) {
  static int step;
  static bool ordered;
  step = 0;
  excluding = dispatch_queue_create("excluding", DISPATCH_QUEUE_SERIAL);
  dispatch_async(excluding, ^{
    usleep(50000);
    step = 1;
  });
  dispatch_async(excluding, ^{
    usleep(10000);
    step++;
  });
  dispatch_sync(excluding, ^{
    ordered = step == 2;
  });
  CHECK(ordered);
  dispatch_async(excluding, ^{
    usleep(50000);
    step = 3;
  });
  usleep(10000); // it runs now, and nothing is behind it
  dispatch_barrier_sync(excluding, ^{
    ordered = step == 3;
  });
  CHECK(ordered);

  inside = worst = 0;
  pthread_t threads[4];
  for (int i = 0; i < 4; i++) {
    CHECK(pthread_create(&threads[i], NULL, enter_often, NULL) == 0);
  }
  for (int i = 0; i < 40; i++) {
    dispatch_async(excluding, ^{
      enter();
    });
  }
  for (int i = 0; i < 4; i++) {
    pthread_join(threads[i], NULL);
  }
  dispatch_sync(excluding, ^{
  });
  CHECK(worst == 1 && inside == 0);

  dispatch_suspend(excluding);
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC), dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
    step = 4;
    dispatch_resume(excluding);
  });
  dispatch_sync(excluding, ^{
    ordered = step == 4;
  });
  CHECK(ordered);
  dispatch_release(excluding);

  // A barrier waits for those that run, and those after it wait for the barrier
  dispatch_queue_t concurrent = dispatch_queue_create("concurrent", DISPATCH_QUEUE_CONCURRENT);
  static atomic_int readers;
  atomic_store(&readers, 0);
  for (int i = 0; i < 3; i++) {
    dispatch_async(concurrent, ^{
      usleep(30000);
      atomic_fetch_add(&readers, 1);
    });
  }
  dispatch_barrier_async(concurrent, ^{
    ordered = atomic_load(&readers) == 3;
    usleep(30000);
    step = 5;
  });
  dispatch_sync(concurrent, ^{
    ordered = ordered && step == 5;
  });
  CHECK(ordered);
  dispatch_async(concurrent, ^{
    usleep(30000);
    step = 6;
  });
  dispatch_barrier_sync(concurrent, ^{
    ordered = step == 6;
  });
  CHECK(ordered);
  dispatch_release(concurrent);
  return 0;
}

// The global queues by the quality of service, and times of the clock that goes on while the device sleeps
API int dispatch_global_queues(void) {
  static const qos_class_t classes[] = {QOS_CLASS_USER_INTERACTIVE, QOS_CLASS_USER_INITIATED, QOS_CLASS_DEFAULT, QOS_CLASS_UTILITY, QOS_CLASS_BACKGROUND, QOS_CLASS_UNSPECIFIED};
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  for (int i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
    dispatch_queue_t queue = dispatch_get_global_queue(classes[i], 0);
    CHECK(queue != NULL && dispatch_get_global_queue(classes[i], 2) != NULL && dispatch_get_global_queue(classes[i], 2) != queue); // overcommit
    dispatch_async(queue, ^{
      dispatch_semaphore_signal(done);
    });
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
  }
  CHECK(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0) == dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
  CHECK(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0) == dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0));
  CHECK(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0) == dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
  CHECK(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_BACKGROUND, 0) == dispatch_get_global_queue(QOS_CLASS_BACKGROUND, 0));
  CHECK(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 1) == NULL);

  dispatch_time_t nows[] = {DISPATCH_TIME_NOW, DISPATCH_WALLTIME_NOW, 1ull << 63}; // the last one is that of the private DISPATCH_MONOTONICTIME_NOW
  for (int i = 0; i < 3; i++) {
    uint64_t start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW), waited;
    CHECK(dispatch_semaphore_wait(done, dispatch_time(nows[i], 30 * NSEC_PER_MSEC)) != 0);
    waited = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start;
    CHECK(waited >= 29 * NSEC_PER_MSEC && waited < NSEC_PER_SEC);
    CHECK(dispatch_semaphore_wait(done, dispatch_time(nows[i], -30 * (int64_t) NSEC_PER_MSEC)) != 0); // is over
    start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    dispatch_after(dispatch_time(nows[i], 30 * NSEC_PER_MSEC), dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
      dispatch_semaphore_signal(done);
    });
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
    waited = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start;
    CHECK(waited >= 29 * NSEC_PER_MSEC && waited < NSEC_PER_SEC);
  }
  dispatch_release(done);
  return 0;
}

API int matrices(void) {
  simd_float2x2 f2 = {{{2, 1}, {-3, 4}}};
  simd_float3x3 f3 = {{{2, 1, 0}, {-3, 4, 5}, {1, -1, 7}}};
  simd_float4x4 f4 = {{{2, 1, 0, 3}, {-3, 4, 5, 1}, {1, -1, 7, 2}, {0, 6, -2, 1}}};
  simd_double2x2 d2 = {{{2, 1}, {-3, 4}}};
  simd_double3x3 d3 = {{{2, 1, 0}, {-3, 4, 5}, {1, -1, 7}}};
  simd_double4x4 d4 = {{{2, 1, 0, 3}, {-3, 4, 5, 1}, {1, -1, 7, 2}, {0, 6, -2, 1}}};
  CHECK(simd_almost_equal_elements(simd_mul(f2, simd_inverse(f2)), matrix_identity_float2x2, 1e-6f));
  CHECK(simd_almost_equal_elements(simd_mul(f3, simd_inverse(f3)), matrix_identity_float3x3, 1e-6f));
  CHECK(simd_almost_equal_elements(simd_mul(f4, simd_inverse(f4)), matrix_identity_float4x4, 1e-6f));
  CHECK(simd_almost_equal_elements(simd_mul(d2, simd_inverse(d2)), matrix_identity_double2x2, 1e-14));
  CHECK(simd_almost_equal_elements(simd_mul(d3, simd_inverse(d3)), matrix_identity_double3x3, 1e-14));
  CHECK(simd_almost_equal_elements(simd_mul(d4, simd_inverse(d4)), matrix_identity_double4x4, 1e-14));

  simd_float4 x = {0.25f, 0.5f, 1, 2}, sines, cosines;
  simd_double2 y = {0.25, 2}, sine, cosine;
  CHECK(simd_reduce_max(simd_abs(sin(x) - (simd_float4) {0.24740396f, 0.47942554f, 0.84147098f, 0.90929743f})) < 1e-6f);
  CHECK(simd_reduce_max(simd_abs(pow(y, simd_make_double2(2, 0.5)) - simd_make_double2(0.0625, 1.4142135623730951))) < 1e-15);
  CHECK(simd_reduce_max(simd_abs(exp10(x).zw - simd_make_float2(10, 100))) < 1e-4f && simd_reduce_max(simd_abs(sinpi(y) - simd_make_double2(0.70710678118654757, 0))) < 1e-15);
  sincos(x, &sines, &cosines);
  CHECK(simd_reduce_max(simd_abs(sines - sin(x))) < 1e-6f && simd_reduce_max(simd_abs(cosines - cos(x))) < 1e-6f);
  sincospi(y, &sine, &cosine);
  CHECK(simd_reduce_max(simd_abs(sine - sinpi(y))) < 1e-15 && simd_reduce_max(simd_abs(cosine - cospi(y))) < 1e-15 && simd_all(fma(y, y, y) == simd_make_double2(0.3125, 6)));
  return 0;
}

API int dispatch_activates(void) {
  dispatch_queue_t queue = dispatch_queue_create("sources", dispatch_queue_attr_make_with_autorelease_frequency(NULL, DISPATCH_AUTORELEASE_FREQUENCY_WORK_ITEM));
  dispatch_activate(queue); // is active
  dispatch_semaphore_t done = dispatch_semaphore_create(0);
  dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_ADD, 0, 0, queue);
  dispatch_source_set_event_handler(source, ^{
    dispatch_semaphore_signal(done);
  });
  dispatch_source_merge_data(source, 1);
  CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC)) != 0);
  dispatch_activate(source);
  CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
  dispatch_suspend(source);
  dispatch_activate(source); // only the first one does something
  dispatch_source_merge_data(source, 1);
  CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC)) != 0);
  dispatch_resume(source);
  CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
  dispatch_source_cancel(source);
  dispatch_release(source);

  source = dispatch_source_create(DISPATCH_SOURCE_TYPE_MEMORYPRESSURE, 0, DISPATCH_MEMORYPRESSURE_WARN, queue);
  CHECK(source != NULL);
  dispatch_source_set_event_handler(source, ^{
  });
  dispatch_activate(source);
  dispatch_source_cancel(source);
  dispatch_release(source);
  dispatch_sync(queue, ^{
  });
  dispatch_release(queue);
  dispatch_release(done);
  return 0;
}
