#include <CommonCrypto/CommonCrypto.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CFNetwork/CFNetwork.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <libgen.h>
#include <locale.h>
#include <mach-o/dyld.h>
#include <malloc/malloc.h>
#include <notify.h>
#include <objc/runtime.h>
#include <os/activity.h>
#include <os/clock.h>
#include <os/log.h>
#include <os/os_sync_wait_on_address.h>
#include <os/signpost.h>
#include <pthread/qos.h>
#include <removefile.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/stdio.h>
#include <sys/uio.h>
#include <sysdir.h>
#include <time.h>
#include <wchar.h>
#include <xpc/xpc.h>
#include <zlib.h>

#include "io_test.h"

// More functions that iOS 7.1 does not have, those of iOS 8 to 18. Each returns 0, or the line that does not have the value.
// macOS gives the same ones, but for what is marked.

#define DIRECTORY "/tmp/newer_functions"

static bool has_text(const char *name, const char *text) {
  char content[64] = "";
  int fd = open(name, O_RDONLY);
  ssize_t size = read(fd, content, sizeof(content) - 1);
  close(fd);
  return size == strlen(text) && !strcmp(content, text);
}

static void write_text(const char *name, const char *text) {
  int fd = open(name, O_CREAT | O_TRUNC | O_WRONLY, 0644);
  write(fd, text, strlen(text));
  close(fd);
}

static int open_directory() {
  removefile(DIRECTORY, NULL, REMOVEFILE_RECURSIVE);
  mkdir(DIRECTORY, 0755);
  return open(DIRECTORY, O_RDONLY | O_DIRECTORY);
}

API int file_offsets() {
  int directory = open_directory();
  write_text(DIRECTORY "/a", "0123456789");
  int fd = openat(directory, "a", O_RDWR);
  char first[5] = "", second[4] = "";
  struct iovec parts[] = {{first, 3}, {second, 2}};
  EXPECT(5, preadv(fd, parts, 2, 1));
  CHECK(!strcmp(first, "123") && !strcmp(second, "45"));
  EXPECT(3, preadv(fd, parts, 2, 7)); // the end of the file
  EXPECT(0, preadv(fd, parts, 2, 99));
  EXPECT(-EINVAL, preadv(fd, parts, 0, 0));
  EXPECT(5, pwritev(fd, (struct iovec[]) {{"ab", 2}, {"cde", 3}}, 2, 8));
  EXPECT(0, lseek(fd, 0, SEEK_CUR));
  CHECK(has_text(DIRECTORY "/a", "01234567abcde"));
  close(fd);

  fd = openat(directory, "a", O_RDWR | O_APPEND);
  EXPECT(2, pwrite(fd, "--", 2, 1)); // unlike on Linux
  EXPECT(1, write(fd, "+", 1));
  CHECK(has_text(DIRECTORY "/a", "0--34567abcde+"));
  close(fd);
  close(directory);
  return 0;
}

API int file_renames() {
  int directory = open_directory();
  write_text(DIRECTORY "/a", "A");
  write_text(DIRECTORY "/b", "B");
  EXPECT(-EEXIST, renamex_np(DIRECTORY "/a", DIRECTORY "/b", RENAME_EXCL));
  EXPECT(0, renamex_np(DIRECTORY "/a", DIRECTORY "/c", RENAME_EXCL));
  EXPECT(0, renameatx_np(directory, "c", directory, "b", RENAME_SWAP));
  CHECK(has_text(DIRECTORY "/b", "A") && has_text(DIRECTORY "/c", "B"));
  EXPECT(-ENOENT, renameatx_np(directory, "c", directory, "a", RENAME_SWAP));
  EXPECT(-ENOENT, renameatx_np(directory, "a", directory, "d", RENAME_EXCL));
  EXPECT(-EINVAL, renamex_np(DIRECTORY "/b", DIRECTORY "/c", RENAME_EXCL | RENAME_SWAP));
  EXPECT(0, renamex_np(DIRECTORY "/b", DIRECTORY "/c", 0));
  CHECK(has_text(DIRECTORY "/c", "A"));
  EXPECT(-ENOENT, access(DIRECTORY "/b", F_OK));
  close(directory);
  return 0;
}

API int file_names() {
  int directory = open_directory();
  struct stat status;
  char folder[] = "folderXXXXXX", file[] = "XXXXXX.txt", other[] = "XXXXXX";
  CHECK(mkdtempat_np(directory, folder) == folder && strcmp(folder, "folderXXXXXX"));
  EXPECT(0, fstatat(directory, folder, &status, 0));
  CHECK(status.st_mode == (S_IFDIR | 0700));
  int fd = mkstempsat_np(directory, file, 4);
  CHECK(fd != -1 && !strcmp(file + 6, ".txt") && strncmp(file, "XXXXXX", 6));
  EXPECT(0, fstatat(directory, file, &status, 0));
  CHECK(status.st_mode == (S_IFREG | 0600));
  close(fd);
  fd = mkostempsat_np(directory, other, 0, O_CLOEXEC | O_APPEND);
  CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC && (fcntl(fd, F_GETFL) & O_APPEND));
  close(fd);

  CHECK(mkpathat_np(directory, "p/q/r", 0700) == 0);
  EXPECT(0, fstatat(directory, "p/q", &status, 0));
  CHECK(status.st_mode == (S_IFDIR | 0755));
  EXPECT(0, fstatat(directory, "p/q/r", &status, 0));
  CHECK(status.st_mode == (S_IFDIR | 0700));
  CHECK(mkpathat_np(directory, "p/q/r", 0700) == EEXIST);
  EXPECT(-1 * ENOTEMPTY, unlinkat(directory, "p", AT_REMOVEDIR));
  EXPECT(0, removefileat(directory, "p", NULL, REMOVEFILE_RECURSIVE));
  EXPECT(-ENOENT, faccessat(directory, "p", F_OK, 0));

  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_MODTIME};
  struct __attribute__((packed, aligned(4))) {
    uint32_t size;
    struct timespec time;
  } values;
  struct timespec time = {1000000000, 0};
  EXPECT(0, setattrlistat(directory, file, &list, &time, sizeof(time), 0));
  EXPECT(0, getattrlistat(directory, file, &list, &values, sizeof(values), 0));
  CHECK(values.size == sizeof(values) && values.time.tv_sec == 1000000000);
  EXPECT(-ENOENT, getattrlistat(directory, "none", &list, &values, sizeof(values), 0));
  close(directory);

  char path[PATH_MAX];
  sysdir_search_path_enumeration_state state = sysdir_start_search_path_enumeration(SYSDIR_DIRECTORY_CACHES, SYSDIR_DOMAIN_MASK_USER);
  CHECK((state = sysdir_get_next_search_path_enumeration(state, path)) != 0 && !strcmp(path, "~/Library/Caches"));
  CHECK(sysdir_get_next_search_path_enumeration(state, path) == 0);
  return 0;
}

API int texts() {
  char text[PATH_MAX];
  const char *error;
  CHECK(!strcmp(strchrnul("abc", 'b'), "bc") && !*strchrnul("abc", 'x'));
  CHECK(strtonum("-12", -20, 20, &error) == -12 && !error);
  CHECK(strtonum("21", -20, 20, &error) == 0 && !strcmp(error, "too large") && errno == ERANGE);
  CHECK(strtonum("-21", -20, 20, &error) == 0 && !strcmp(error, "too small"));
  CHECK(strtonum("1x", -20, 20, &error) == 0 && !strcmp(error, "invalid") && errno == EINVAL);
  CHECK(strsignal_r(SIGHUP, text, sizeof(text)) == 0 && !strcmp(text, "Hangup: 1"));
  CHECK(strsignal_r(SIGHUP, text, 5) == ERANGE && !strcmp(text, "Hang"));
  CHECK(strsignal_r(99, text, sizeof(text)) == EINVAL && !strcmp(text, "Unknown signal: 99"));
  CHECK(rpmatch("yes") == 1 && rpmatch("No") == 0 && rpmatch("maybe") == -1);

  static const struct { const char *path, *directory, *name; } paths[] = {
    {"/usr/lib/", "/usr", "lib"}, {"file", ".", "file"}, {"", ".", "."}, {"/", "/", "/"}, {"a//b//", "a", "b"}
  };
  for (int i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
    CHECK(!strcmp(dirname_r(paths[i].path, text), paths[i].directory));
    CHECK(!strcmp(basename_r(paths[i].path, text), paths[i].name));
  }
  return 0;
}

API int memory_streams() {
  char content[20] = "one\ntwo\n", line[10];
  FILE *file = fmemopen(content, strlen(content), "r");
  CHECK(fgets(line, sizeof(line), file) && !strcmp(line, "one\n"));
  CHECK(ftell(file) == 4 && fseek(file, -2, SEEK_END) == 0 && fgetc(file) == 'o');
  CHECK(fgetc(file) == '\n' && fgetc(file) == EOF && feof(file));
  CHECK(fclose(file) == 0);
  file = fmemopen(content, sizeof(content), "a");
  CHECK(fprintf(file, "%s %d", "three", 3) == 7 && fclose(file) == 0);
  CHECK(!strcmp(content, "one\ntwo\nthree 3"));
  file = fmemopen(content, 4, "w");
  CHECK(fwrite("abcdef", 1, 6, file) == 4 && ferror(file));
  fclose(file);
  CHECK(!memcmp(content, "abcdtwo", 7));
  errno = 0;
  CHECK(!fmemopen(content, 0, "r") && errno == EINVAL);

  char *bytes;
  size_t size;
  file = open_memstream(&bytes, &size);
  for (int i = 0; i < 1000; i++) {
    fprintf(file, "%03d,", i);
  }
  CHECK(fflush(file) == 0 && size == 4000 && !bytes[size] && !strncmp(bytes, "000,001,", 8));
  CHECK(fseek(file, 4, SEEK_SET) == 0 && fputs("xyz", file) >= 0 && fclose(file) == 0);
  CHECK(size == 7 && !strncmp(bytes, "000,xyz,002", 11));
  free(bytes);

  wchar_t *characters;
  file = open_wmemstream(&characters, &size);
  CHECK(fputws(L"wide", file) >= 0 && fwprintf(file, L" %d", 42) == 3 && fclose(file) == 0);
  CHECK(size == 7 && !wcscmp(characters, L"wide 42"));
  free(characters);
  return 0;
}

API int thread_attributes() {
  pthread_attr_t attributes;
  qos_class_t qos_class;
  int priority;
  pthread_attr_init(&attributes);
  CHECK(pthread_attr_get_qos_class_np(&attributes, &qos_class, &priority) == 0 && qos_class == QOS_CLASS_UNSPECIFIED && priority == 0);
  CHECK(pthread_attr_set_qos_class_np(&attributes, QOS_CLASS_UTILITY, -3) == 0);
  CHECK(pthread_attr_get_qos_class_np(&attributes, &qos_class, &priority) == 0 && qos_class == QOS_CLASS_UTILITY && priority == -3);

  pthread_mutexattr_t mutex_attributes;
  int policy;
  pthread_mutexattr_init(&mutex_attributes);
  CHECK(pthread_mutexattr_setpolicy_np(&mutex_attributes, PTHREAD_MUTEX_POLICY_FIRSTFIT_NP) == 0);
  CHECK(pthread_mutexattr_getpolicy_np(&mutex_attributes, &policy) == 0 && policy == PTHREAD_MUTEX_POLICY_FIRSTFIT_NP);
  CHECK(pthread_mutexattr_setpolicy_np(&mutex_attributes, 2) == EINVAL && pthread_mutexattr_setpolicy_np(&mutex_attributes, PTHREAD_MUTEX_POLICY_FAIRSHARE_NP) == 0);
  CHECK(pthread_mutexattr_getpolicy_np(&mutex_attributes, &policy) == 0 && policy == PTHREAD_MUTEX_POLICY_FAIRSHARE_NP);
  pthread_mutexattr_destroy(&mutex_attributes);
  CHECK(pthread_mutexattr_getpolicy_np(&mutex_attributes, &policy) == EINVAL);

  size_t cpu = 1000;
  CHECK(pthread_cpu_number_np(&cpu) == 0 && cpu < 64);
  pthread_override_t override = pthread_override_qos_class_start_np(pthread_self(), QOS_CLASS_USER_INITIATED, 0);
  CHECK(override && pthread_override_qos_class_end_np(override) == 0);

  char *zeros = malloc_zone_malloc_with_options(NULL, 256, 512, MALLOC_ZONE_MALLOC_OPTION_CLEAR);
  CHECK((uintptr_t) zeros % 256 == 0 && !zeros[0] && !memcmp(zeros, zeros + 1, 511));
  free(zeros);
  return 0;
}

static pthread_mutex_t first_fit;
static int inside, together, count;

static void *count_up(void *unused) {
  for (int i = 0; i < 500; i++) {
    pthread_mutex_lock(&first_fit);
    together += inside++;
    if (i % 50 == 0) {
      usleep(100); // others run, and want the mutex
    }
    count++;
    inside--;
    pthread_mutex_unlock(&first_fit);
  }
  return NULL;
}

/** With this policy the mutex of iOS 7.1.2 can have a thread wait for good. */
API int mutex_first_fit() {
  pthread_mutexattr_t attributes;
  pthread_mutexattr_init(&attributes);
  pthread_mutexattr_setpolicy_np(&attributes, PTHREAD_MUTEX_POLICY_FIRSTFIT_NP);
  pthread_mutex_init(&first_fit, &attributes);
  inside = together = count = 0;
  pthread_t threads[8];
  for (int i = 0; i < 8; i++) {
    pthread_create(&threads[i], NULL, count_up, NULL);
  }
  for (int i = 0; i < 8; i++) {
    pthread_join(threads[i], NULL);
  }
  CHECK(together == 0 && count == 4000);
  return 0;
}

static uint32_t word;
static uint64_t wide_word;

static void *wait_for_word(void *wide) {
  return (void *) (wide ? CALL(os_sync_wait_on_address(&wide_word, 7, 8, 0)) : CALL(os_sync_wait_on_address(&word, 5, 4, 0)));
}

API int waits_on_address() {
  const os_clockid_t clock = OS_CLOCK_MACH_ABSOLUTE_TIME;
  word = 5;
  wide_word = 7;
  EXPECT(0, os_sync_wait_on_address(&word, 6, 4, 0));
  EXPECT(0, os_sync_wait_on_address(&word, 5 | 1ull << 40, 4, 0));
  EXPECT(-EINVAL, os_sync_wait_on_address(&word, 5, 2, 0));
  EXPECT(-EINVAL, os_sync_wait_on_address(NULL, 5, 4, 0));
  EXPECT(-EINVAL, os_sync_wait_on_address_with_timeout(&word, 5, 4, 0, clock, 0));
  EXPECT(-ETIMEDOUT, os_sync_wait_on_address_with_deadline(&word, 5, 4, 0, clock, 1));
  long before = millis();
  EXPECT(-ETIMEDOUT, os_sync_wait_on_address_with_timeout(&word, 5, 4, 0, clock, 30000000));
  CHECK(millis() - before >= 29);

  EXPECT(-ENOENT, os_sync_wake_by_address_any(&word, 4, 0));
  pthread_t threads[4];
  void *result;
  for (long i = 0; i < 4; i++) {
    pthread_create(&threads[i], NULL, wait_for_word, (void *) (i % 2));
    usleep(20000);
  }
  EXPECT(0, os_sync_wake_by_address_any(&word, 4, 0));
  EXPECT(-EDOM, os_sync_wake_by_address_any(&wide_word, 4, 0)); // the threads wait for all of its 8 bytes
  usleep(20000);
  EXPECT(0, os_sync_wake_by_address_all(&word, 4, 0));
  usleep(20000);
  EXPECT(-ENOENT, os_sync_wake_by_address_all(&word, 4, 0));
  EXPECT(0, os_sync_wake_by_address_all(&wide_word, 8, 0));
  for (int i = 0; i < 4; i++) {
    pthread_join(threads[i], &result);
    CHECK((long) result >= 0);
  }
  return 0;
}

static os_activity_id_t current_activity() {
  return os_activity_get_identifier(OS_ACTIVITY_CURRENT, NULL);
}

API int activities() {
  os_activity_id_t parent = 77, id;
  CHECK(current_activity() == 0);
  os_activity_t first = os_activity_create("first", OS_ACTIVITY_CURRENT, OS_ACTIVITY_FLAG_DEFAULT);
  os_activity_t second = os_activity_create("second", first, OS_ACTIVITY_FLAG_DEFAULT);
  id = os_activity_get_identifier(first, &parent);
  CHECK(id != 0 && parent == 0);
  CHECK(os_activity_get_identifier(second, &parent) != id && parent == id);

  __block int line = 0;
  os_activity_apply(second, ^{
    if (current_activity() != os_activity_get_identifier(second, NULL)) {
      line = __LINE__;
    }
    os_activity_apply(first, ^{
      if (current_activity() != id) {
        line = __LINE__;
      }
    });
    if (current_activity() != os_activity_get_identifier(second, NULL)) {
      line = __LINE__;
    }
  });
  CHECK(line == 0);
  CHECK(current_activity() == 0);
  struct os_activity_scope_state_s state;
  os_activity_scope_enter(first, &state);
  CHECK(current_activity() == id);
  os_activity_scope_leave(&state);
  CHECK(current_activity() == 0);

  os_log_t log = os_log_create("com.example", "one");
  CHECK(log == os_log_create("com.example", "one") && log != os_log_create("com.example", "two"));
  CHECK(!os_log_type_enabled(OS_LOG_DISABLED, OS_LOG_TYPE_FAULT));
  os_log_error(log, "%{public}s %d", "message", 1);
  os_signpost_id_t signpost = os_signpost_id_generate(log);
  CHECK(signpost != OS_SIGNPOST_ID_NULL && signpost != os_signpost_id_generate(log));
  os_signpost_interval_begin(log, signpost, "interval", "%d", 1);
  os_signpost_interval_end(log, signpost, "interval");
  return 0;
}

API int xpc_objects() {
  xpc_object_t dictionary = xpc_dictionary_create_empty(), array = xpc_array_create_empty();
  CHECK(xpc_dictionary_get_count(dictionary) == 0 && xpc_array_get_count(array) == 0);
  xpc_dictionary_set_value(dictionary, "array", array);
  xpc_dictionary_set_int64(dictionary, "number", 1);
  CHECK(xpc_dictionary_get_array(dictionary, "array") == array && !xpc_dictionary_get_dictionary(dictionary, "array"));
  CHECK(!xpc_dictionary_get_array(dictionary, "number") && !xpc_dictionary_get_array(dictionary, "none"));
  xpc_object_t other = xpc_dictionary_create_empty();
  xpc_array_append_value(array, other);
  CHECK(xpc_array_get_dictionary(array, 0) == other && !xpc_array_get_array(array, 0));
  CHECK(!strcmp(xpc_type_get_name(xpc_get_type(dictionary)), "dictionary") && !strcmp(xpc_type_get_name(XPC_TYPE_INT64), "int64"));
  xpc_release(other);
  xpc_release(array);
  xpc_release(dictionary);

  int token;
  CHECK(notify_register_check("com.example.unidbg", &token) == NOTIFY_STATUS_OK);
  CHECK(notify_is_valid_token(token) && !notify_is_valid_token(9999));
  notify_cancel(token);
  CHECK(!notify_is_valid_token(token));
  return 0;
}

// No header of the SDK has these

int CCCryptorGCMSetIV(CCCryptorRef cryptor, const void *iv, size_t iv_size);
int CCCryptorGCMEncrypt(CCCryptorRef cryptor, const void *input, size_t size, void *output);
int CCCryptorGCMDecrypt(CCCryptorRef cryptor, const void *input, size_t size, void *output);
int CCCryptorGCMFinal(CCCryptorRef cryptor, void *tag, size_t *tag_size);
int CCCryptorGCMFinalize(CCCryptorRef cryptor, void *tag, size_t tag_size);
int CCCryptorGCMOneshotEncrypt(CCAlgorithm algorithm, const void *key, size_t key_size, const void *iv, size_t iv_size, const void *aad, size_t aad_size,
                               const void *input, size_t size, void *output, void *tag, size_t tag_size);
int CCCryptorGCMOneshotDecrypt(CCAlgorithm algorithm, const void *key, size_t key_size, const void *iv, size_t iv_size, const void *aad, size_t aad_size,
                               const void *input, size_t size, void *output, const void *tag, size_t tag_size);
int CCCryptorChaCha20Poly1305OneshotEncrypt(const void *key, size_t key_size, const void *iv, size_t iv_size, const void *aad, size_t aad_size,
                                            const void *input, size_t size, void *output, void *tag, size_t tag_size);
int CCCryptorChaCha20Poly1305OneshotDecrypt(const void *key, size_t key_size, const void *iv, size_t iv_size, const void *aad, size_t aad_size,
                                            const void *input, size_t size, void *output, const void *tag, size_t tag_size);
int CCKDFParametersCreateHkdf(void **parameters, const void *salt, size_t salt_size, const void *info, size_t info_size);
void CCKDFParametersDestroy(void *parameters);
int CCHKDFExtract(void *parameters, uint32_t digest, const void *key, size_t key_size, void *output, size_t size);
int CCHKDFExpand(void *parameters, uint32_t digest, const void *key, size_t key_size, void *output, size_t size);
int CCDeriveKey(void *parameters, uint32_t digest, const void *key, size_t key_size, void *output, size_t size);
void CCHmacOneShot(uint32_t digest, const void *key, size_t key_size, const void *input, size_t size, void *output);
int CCRandomUniform(uint64_t bound, uint64_t *random);

#define MODE_GCM 11
#define DIGEST_SHA256 10
#define EQUALS(bytes, text) (!memcmp(bytes, text, sizeof(text) - 1))

static void fill_from(uint8_t *bytes, int size, int first) {
  for (int i = 0; i < size; i++) {
    bytes[i] = (uint8_t) (first + i);
  }
}

API int crypto_gcm() {
  static const char key[] = "0123456789abcdef", iv[] = "abcdefghijkl";
  uint8_t input[37], output[40], tag[16];
  fill_from(input, sizeof(input), 0);
  CCCryptorRef cryptor;
  // Without a call for additional data, which iOS 7.1.2 has answered with nothing at all, and no error
  CHECK(CCCryptorCreateWithMode(kCCEncrypt, MODE_GCM, kCCAlgorithmAES, ccNoPadding, NULL, key, 16, NULL, 0, 0, 0, &cryptor) == kCCSuccess);
  CHECK(CCCryptorGCMSetIV(cryptor, iv, 11) == kCCParamError && CCCryptorGCMSetIV(cryptor, iv, 12) == kCCSuccess);
  CHECK(CCCryptorGCMEncrypt(cryptor, input, sizeof(input), output) == kCCSuccess);
  CHECK(CCCryptorGCMFinalize(cryptor, tag, 7) == kCCParamError && CCCryptorGCMFinalize(cryptor, tag, 16) == kCCSuccess);
  CCCryptorRelease(cryptor);
  CHECK(EQUALS(output, "\xe5\xd3\x7e\xb6\x57\xa0\x5f\xa2\x51\x39\xbe\x31\xfa\x33\xd1\x06\x1a\x04\xfe\xf4\x2c\xee\x25\x45\x9c\xe5\xd7\x63\x4e\x4a\x56\xae\x3c\x3f\x7d\xb2\x1a"));
  CHECK(EQUALS(tag, "\xc3\xad\x28\x06\xce\x05\x21\x8d\x9e\x50\x15\x78\x1b\x09\x53\xa7"));
  for (int wrong = 0; wrong < 2; wrong++) {
    uint8_t back[40];
    CCCryptorCreateWithMode(kCCDecrypt, MODE_GCM, kCCAlgorithmAES, ccNoPadding, NULL, key, 16, NULL, 0, 0, 0, &cryptor);
    CCCryptorGCMSetIV(cryptor, iv, 12);
    CHECK(CCCryptorGCMDecrypt(cryptor, output, sizeof(input), back) == kCCSuccess && !memcmp(back, input, sizeof(input)));
    tag[3] ^= wrong;
    CHECK(CCCryptorGCMFinalize(cryptor, tag, 16) == (wrong ? kCCUnspecifiedError : kCCSuccess));
    CCCryptorRelease(cryptor);
  }
  // Only a tag
  size_t size = sizeof(tag);
  CCCryptorCreateWithMode(kCCEncrypt, MODE_GCM, kCCAlgorithmAES, ccNoPadding, NULL, key, 16, NULL, 0, 0, 0, &cryptor);
  CCCryptorGCMSetIV(cryptor, iv, 12);
  CHECK(CCCryptorGCMFinal(cryptor, tag, &size) == kCCSuccess);
  CCCryptorRelease(cryptor);
  CHECK(EQUALS(tag, "\xb6\xf0\x78\xf9\xd0\x60\xb5\xe8\x03\x2e\x46\x4b\xf9\x25\xd3\x95"));

  uint8_t back[40];
  CHECK(CCCryptorGCMOneshotEncrypt(kCCAlgorithmAES, key, 16, iv, 12, "header", 6, input, sizeof(input), output, tag, 16) == kCCSuccess);
  CHECK(CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, key, 16, iv, 12, "header", 6, output, sizeof(input), back, tag, 16) == kCCSuccess);
  CHECK(!memcmp(back, input, sizeof(input)));
  CHECK(CCCryptorGCMOneshotDecrypt(kCCAlgorithmAES, key, 16, iv, 12, "heaver", 6, output, sizeof(input), back, tag, 16) == kCCUnspecifiedError);
  CHECK(!back[0] && !memcmp(back, back + 1, sizeof(input) - 1));
  return 0;
}

/** The examples of RFC 8439 and RFC 5869. */
API int crypto_others() {
  static const char text[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
  static const uint8_t aad[] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
  static const uint8_t nonce[] = {7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
  enum { size = sizeof(text) - 1 };
  uint8_t key[32], output[size], back[size], tag[16];
  fill_from(key, sizeof(key), 0x80);
  CHECK(CCCryptorChaCha20Poly1305OneshotEncrypt(key, 32, nonce, 12, aad, 12, text, size, output, tag, 16) == kCCSuccess);
  CHECK(EQUALS(output, "\xd3\x1a\x8d\x34\x64\x8e\x60\xdb\x7b\x86\xaf\xbc\x53\xef\x7e\xc2"));
  CHECK(EQUALS(tag, "\x1a\xe1\x0b\x59\x4f\x09\xe2\x6a\x7e\x90\x2e\xcb\xd0\x60\x06\x91"));
  CHECK(CCCryptorChaCha20Poly1305OneshotDecrypt(key, 32, nonce, 12, aad, 12, output, size, back, tag, 16) == kCCSuccess && !memcmp(back, text, size));
  tag[0] ^= 1;
  CHECK(CCCryptorChaCha20Poly1305OneshotDecrypt(key, 32, nonce, 12, aad, 12, output, size, back, tag, 16) != kCCSuccess);
  CHECK(CCCryptorChaCha20Poly1305OneshotEncrypt(key, 31, nonce, 12, aad, 12, text, size, output, tag, 16) == kCCKeySizeError);

  static const char expected[] = "\x3c\xb2\x5f\x25\xfa\xac\xd5\x7a\x90\x43\x4f\x64\xd0\x36\x2f\x2a\x2d\x2d\x0a\x90\xcf\x1a\x5a\x4c\x5d\xb0\x2d\x56\xec\xc4\xc5\xbf\x34\x00\x72\x08\xd5\xb8\x87\x18\x58\x65";
  uint8_t secret[22], salt[13], info[10], pseudorandom[32], derived[42];
  void *parameters;
  memset(secret, 0x0b, sizeof(secret));
  fill_from(salt, sizeof(salt), 0);
  fill_from(info, sizeof(info), 0xf0);
  CHECK(CCKDFParametersCreateHkdf(&parameters, salt, sizeof(salt), info, sizeof(info)) == kCCSuccess);
  CHECK(CCHKDFExtract(parameters, DIGEST_SHA256, secret, sizeof(secret), pseudorandom, sizeof(pseudorandom)) == kCCSuccess);
  CHECK(EQUALS(pseudorandom, "\x07\x77\x09\x36\x2c\x2e\x32\xdf\x0d\xdc\x3f\x0d\xc4\x7b\xba\x63\x90\xb6\xc7\x3b\xb5\x0f\x9c\x31\x22\xec\x84\x4a\xd7\xc2\xb3\xe5"));
  CHECK(CCHKDFExpand(parameters, DIGEST_SHA256, pseudorandom, sizeof(pseudorandom), derived, sizeof(derived)) == kCCSuccess && EQUALS(derived, expected));
  memset(derived, 0, sizeof(derived));
  CHECK(CCDeriveKey(parameters, DIGEST_SHA256, secret, sizeof(secret), derived, sizeof(derived)) == kCCSuccess && EQUALS(derived, expected));
  CCKDFParametersDestroy(parameters);

  CCHmacOneShot(DIGEST_SHA256, NULL, 0, "a message", 9, pseudorandom);
  CHECK(EQUALS(pseudorandom, "\xfd\xd6\xc1\x29\xaf\xa9\x38\x48\x76\x8f\xe4\x7e\x62\x0d\x00\xeb\xb3\x44\x50\x9a\xba\x66\xf5\x85\x3c\xab\x74\x8b\x32\x51\x97\x3f"));

  uint64_t number = 99;
  int seen = 0;
  CHECK(CCRandomUniform(0, &number) != kCCSuccess && CCRandomUniform(1, &number) == kCCSuccess && number == 0);
  for (int i = 0; i < 500; i++) {
    CHECK(CCRandomUniform(5, &number) == kCCSuccess && number < 5);
    seen |= 1 << number;
  }
  CHECK(seen == 0x1f);
  return 0;
}

/** zlib 1.2.12 as newer systems have it, which knows more functions than 1.2.5 of iOS 7.1. */
API int zlib() {
  uLongf size = sizeof(buffer), back_size = sizeof(data);
  uLong read = 0;
  start();
  CHECK(!strcmp(zlibVersion(), "1.2.12"));
  for (int i = 0; i < 100000; i++) {
    data[i] = (char) (i * i / 977 % 61);
  }
  CHECK(compress2((Bytef *) buffer, &size, (Bytef *) data, 100000, 9) == Z_OK);
  CHECK(size == 31937 && crc32(0, (Bytef *) buffer, (uInt) size) == 0x5ae820f0);
  read = size + 5;
  CHECK(uncompress2((Bytef *) buffer + size + 10, &back_size, (Bytef *) buffer, &read) == Z_OK);
  CHECK(read == size && back_size == 100000 && !memcmp(buffer + size + 10, data, 100000));
  CHECK(crc32_z(0, (Bytef *) data, 100000) == crc32_combine(crc32(0, (Bytef *) data, 60000), crc32(0, (Bytef *) data + 60000, 40000), 40000));
  CHECK(adler32_z(1, (Bytef *) data, 100000) == adler32(1, (Bytef *) data, 100000));

  z_stream stream = {.next_in = (Bytef *) buffer, .avail_in = 100, .next_out = (Bytef *) buffer + size + 10, .avail_out = 100000};
  Bytef window[32768];
  uInt window_size = 0;
  CHECK(inflateInit(&stream) == Z_OK && inflateValidate(&stream, 0) == Z_OK && inflate(&stream, Z_SYNC_FLUSH) == Z_OK);
  CHECK(inflateGetDictionary(&stream, window, &window_size) == Z_OK && window_size == MIN(stream.total_out, 32768));
  CHECK(!memcmp(window, data + stream.total_out - window_size, window_size) && inflateCodesUsed(&stream) < 2000);
  CHECK(inflateEnd(&stream) == Z_OK);

  open_directory();
  gzFile file = gzopen(DIRECTORY "/a.gz", "wbT"); // without compression, which 1.2.5 does not know
  CHECK(gzfwrite("abcd", 2, 2, file) == 2 && gzclose_w(file) == Z_OK && has_text(DIRECTORY "/a.gz", "abcd"));
  file = gzopen(DIRECTORY "/a.gz", "w9");
  CHECK(gzwrite(file, data, 100000) == 100000 && gzclose(file) == Z_OK);
  file = gzopen(DIRECTORY "/a.gz", "r");
  for (int i = 0; i < 100000; i++) {
    CHECK(gzgetc(file) == data[i]); // which reads the state of the file by itself
  }
  CHECK(gzgetc(file) == -1 && gzeof(file) && gzclose(file) == Z_OK);
  return 0;
}

static bool is_text(CFTypeRef value, const char *text) {
  CFStringRef expected = CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
  bool equal = CFEqual(value, expected);
  CFRelease(expected);
  return equal;
}

API int core_foundation() {
  CHECK(is_text(kCFErrorLocalizedFailureKey, "NSLocalizedFailure"));
  CHECK(is_text(kCFIslamicUmmAlQuraCalendar, "islamic-umalqura"));
  CHECK(is_text(kCFURLCanonicalPathKey, "NSURLCanonicalPathKey"));
  CHECK(is_text(kCFStreamPropertyAllowExpensiveNetworkAccess, "kCFStreamPropertyAllowExpensiveNetworkAccess"));

  CFDateFormatterRef formatter = CFDateFormatterCreateISO8601Formatter(NULL, kCFISO8601DateFormatWithInternetDateTime | kCFISO8601DateFormatWithFractionalSeconds);
  CFTimeZoneRef zone = CFTimeZoneCreateWithTimeIntervalFromGMT(NULL, 5400), default_zone = CFDateFormatterCopyProperty(formatter, kCFDateFormatterTimeZone);
  CFTimeZoneRef system_zone = CFTimeZoneCopyDefault();
  CHECK(CFEqual(default_zone, system_zone));
  CFDateFormatterSetProperty(formatter, kCFDateFormatterTimeZone, zone);
  CFStringRef text = CFDateFormatterCreateStringWithAbsoluteTime(NULL, formatter, 0.5);
  CHECK(is_text(text, "2001-01-01T01:30:00.500+01:30"));
  CFAbsoluteTime time = 0;
  CHECK(CFDateFormatterGetAbsoluteTimeFromString(formatter, CFSTR("2001-01-02T00:00:00.250Z"), NULL, &time) && time == 86400.25);
  CFRelease(text);
  CFRelease(system_zone);
  CFRelease(default_zone);
  CFRelease(zone);
  CFRelease(formatter);

  void *memory = CFAllocatorAllocateTyped(NULL, 100, 1, 0);
  memory = CFAllocatorReallocateTyped(NULL, memory, 200, 1, 0);
  CHECK(memory);
  CFAllocatorDeallocate(NULL, memory);
  CFURLRef url = CFURLCreateWithFileSystemPath(NULL, CFSTR("/tmp"), kCFURLPOSIXPathStyle, true);
  CFURLStopAccessingSecurityScopedResource(url);
  CFRelease(url);
  return 0;
}

extern const struct mach_header *_NSGetMachExecuteHeader();

static const struct mach_header *first_image;
static int image_count, program_count, other_slides;

static void image_added(const struct mach_header *header, intptr_t slide) {
  if (image_count++ == 0) {
    first_image = header;
  }
  program_count += header->filetype == MH_EXECUTE;
  for (uint32_t i = 0; i < _dyld_image_count(); i++) {
    other_slides += _dyld_get_image_header(i) == header && _dyld_get_image_vmaddr_slide(i) != slide;
  }
}

API int images() {
  CHECK(_dyld_get_image_header(0) == _NSGetMachExecuteHeader() && _dyld_get_image_header(0)->filetype == MH_EXECUTE);
  CHECK(_dyld_get_image_header(1)->filetype == MH_DYLIB);
  Dl_info info;
  CHECK(dladdr(_dyld_get_image_header(0), &info) && info.dli_fbase == _dyld_get_image_header(0) && !strcmp(info.dli_fname, _dyld_get_image_name(0)));
  _dyld_register_func_for_add_image(image_added);
  CHECK(first_image == _dyld_get_image_header(0) && image_count == _dyld_image_count() && program_count == 1 && other_slides == 0);
  return 0;
}
