#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <os/log.h>
#include <os/signpost.h>
#include <os/trace.h>
#include <pthread.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <uuid/uuid.h>

// The log of iOS 10, whose messages go to the standard error. Each function returns 0, or the line of a message that is another one.
// macOS gives the same ones, except for what is marked, when the environment has OS_ACTIVITY_DT_MODE.

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define SAYS(expected, call) CHECK((call, was_logged(expected)))
#define LOGS(expected, ...) SAYS(expected, os_log(log, __VA_ARGS__))

#define MACOS (TARGET_OS_OSX && !TARGET_OS_SIMULATOR)

static int output, saved_error;
static char line[8192];

static os_log_t start(void) {
  setenv("TZ", "UTC", 1);
  tzset();
  output = open("/tmp/unidbg_logs", O_CREAT | O_TRUNC | O_RDWR, 0644);
  saved_error = dup(STDERR_FILENO);
  dup2(output, STDERR_FILENO);
  return os_log_create("com.example", "logs");
}

static int finish(void) {
  dup2(saved_error, STDERR_FILENO);
  close(saved_error);
  close(output);
  unlink("/tmp/unidbg_logs");
  return 0;
}

// What was written since the last call
static const char *next_line(void) {
  static off_t end;
  struct stat stat;
  fstat(output, &stat);
  if (stat.st_size < end) {
    end = 0; // that of the test before
  }
  ssize_t size = pread(output, line, sizeof(line) - 1, end);
  line[size] = 0;
  end += size;
  return line;
}

static bool was_logged(const char *expected) {
  const char *text = strstr(next_line(), "logs] ");
  size_t length = strlen(expected);
  bool equal = text && !strncmp(text + 6, expected, length) && !strcmp(text + 6 + length, "\n");
  if (!equal) {
    dprintf(saved_error, "expected \"%s\", but it is \"%s\"\n", expected, line);
  }
  return equal;
}

API int log_numbers(void) {
  os_log_t log = start();
  LOGS("plain", "plain");
  LOGS("1 -2 3 ff FF 10    42|42   |00042|+42| 42|0xff|010", "%d %i %u %x %X %o %5d|%-5d|%05d|%+d|% d|%#x|%#o", 1, -2, 3u, 255, 255, 8, 42, 42, 42, 42, 42, 255, 8);
  LOGS("-1 -2 -3 -4 5 6 7 8 123456789abc", "%hhd %hd %ld %lld %zu %td %jd %lu %llx", (signed char) -1, (short) -2, -3l, -4ll, (size_t) 5, (ptrdiff_t) 6, (intmax_t) 7, 8ul, 0x123456789abcull);
  LOGS("200 60000 4294967295 ff", "%hhu %hu %u %hhx", (unsigned char) 200, (unsigned short) 60000, UINT_MAX, (char) -1);
  LOGS("007|     007|     7|7     |0007", "%.3d|%8.3d|%*d|%-*d|%.*d", 7, 7, 6, 7, 6, 7, 4, 7);
  LOGS("1.500000 0.0001 1.234568e+04 0x1p+0 2.35    3.142|2.5     |1E+20 1.000000E-05", "%f %g %e %a %.2f %8.3f|%-8.1f|%G %E", 1.5, 0.0001, 12345.678, 1.0, 2.345, 3.14159, 2.5, 1e20, 1e-5);
  LOGS("1.250000 2.500000 003.14", "%f %Lf %06.2f", 1.25f, 2.5L, 3.14159);
  LOGS("ab percent % end     x|y  |", "%c%c percent %% end %5c|%-3c|", 'a', 'b', 'x', 'y');
  LOGS("0x1234 0x0                 0x10|", "%p %{public}p %20p|", (void *) 0x1234, (void *) NULL, (void *) 16);
#if !MACOS // which ends the message at such a character
  LOGS("\u00e9 \u4e2d \U0001F600", "%C %lc %C", (wchar_t) 0xe9, (wint_t) 0x4e2d, (wchar_t) 0x1f600);
#endif
  LOGS("[2: No such file or directory] true true YES", "%{errno}x %{bool}u %{bool}hhd %{private, BOOL}c", 2, 5u, (char) 1, 1);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat"
  SAYS("at the end", _os_log_internal(&__dso_handle, log, OS_LOG_TYPE_DEFAULT, "at the end%"));
#pragma clang diagnostic pop
  return finish();
}

API int log_texts(void) {
  os_log_t log = start();
  char text[] = "text", big[3001];
  LOGS("static text text      right|left      |tru|tw", "%s %{public}s %{private}s %10s|%-10s|%.3s|%.*s", "static", text, text, "right", "left", "truncate", 2, "two");
  LOGS("(null) (null) (null) (null)|              (null)|", "%s %{public}s %@ %{public}.*s|%{public}20@|", (char *) NULL, (char *) NULL, (id) nil, 3, (char *) NULL, (id) nil);
  LOGS("text shown", "%{private, mask.hash}s %{name=foo,public}s", text, "shown"); // as with a debugger, and other than in "log stream"
#if !MACOS // which does not know this one
  LOGS("wide \u4e2d wi", "%ls %.2ls", L"wide \u4e2d", L"wide");
#endif
  LOGS("W", "%S", L"W");
  LOGS("\u4e2d\u6587", "%{public}s", "\u4e2d\u6587");
  LOGS("ends", "ends\n\n");
  LOGS("two\nlines", "two\nlines");
  LOGS("", "%{public}s", "");
  memset(big, 'x', 3000);
  big[3000] = 0;
  LOGS(big, "%{public}s", big);
  errno = ENOENT;
  os_log(log, "%m");
#if !MACOS // which changes it
  CHECK(errno == ENOENT);
#endif
  CHECK(was_logged("No such file or directory"));
  errno = 0;
  LOGS("Undefined error: 0|", "%m|");
  return finish();
}

API int log_decoders(void) {
  os_log_t log = start();
  LOGS("[2: No such file or directory] [13: Permission denied] [0: Success] [999: Unknown error: 999]", "%{errno}d %{darwin.errno}d %{errno}d %{errno}d", 2, 13, 0, 999);
  LOGS("[sigsegv: Segmentation fault] [sigkill: Killed] [99: Unknown signal]", "%{darwin.signal}d %{darwin.signal}d %{darwin.signal}d", 11, 9, 99);
  LOGS("[0x5: (os/kern) failure] [0: (os/kern) successful]", "%{mach.errno}d %{mach.errno}d", 5, 0);
  LOGS("true false YES NO", "%{bool}d %{public, bool}d %{BOOL}d %{BOOL,public}d", 1, 0, 1, 0);
  LOGS("drwxr-xr-x lrwxrwxrwx -rwsr-xr-x ----------", "%{darwin.mode}d %{darwin.mode}d %{darwin.mode}d %{darwin.mode}d", 040755, 0120777, 0104755, 0);
  LOGS("0 B 999 B 1 kB 1.23 TB 1 KiB 1.18 MiB", "%{bytes}d %{bytes}d %{bytes}d %{bytes}lld %{iec-bytes}d %{iec-bytes}d", 0, 999, 1000, 1234567890123ll, 1024, 1234567);
  LOGS("1000 kB 999 kB 1000 MB 1 MiB 1000 kbps", "%{bytes}d %{bytes}d %{bytes}lld %{iec-bytes}d %{bitrate}d", 999999, 999499, 999999999ll, 1048576, 999999);
#if !MACOS // which takes them for positive ones, of 18.4 EB
  LOGS("-5 B -123 kB", "%{bytes}d %{bytes}lld", -5, -123456ll);
#endif
  LOGS("0 bps 123 kbps 12.3 Gbps 1 Kibps", "%{bitrate}d %{bitrate}d %{bitrate}lld %{iec-bitrate}d", 0, 123456, 12345678901ll, 1024);
  LOGS("1970-01-01 00:00:00+0000 2023-11-14 22:13:20+0000", "%{time_t}d %{time_t}ld", 0, 1700000000l);
  LOGS("2023-11-14 22:13:20.000005+0000 2023-11-14 22:13:20.123456789+0000", "%{public,timeval}.16P %{timespec}.*P", &(struct timeval) {1700000000, 5}, (int) sizeof(struct timespec), &(struct timespec) {1700000000, 123456789});
  uuid_t uuid;
  uuid_parse("12345678-9ABC-DEF0-1234-56789ABCDEF0", uuid);
  LOGS("12345678-9ABC-DEF0-1234-56789ABCDEF0 12345678-9ABC-DEF0-1234-56789ABCDEF0", "%{uuid_t}.16P %{public,uuid_t}.*P", uuid, 16, uuid);
  LOGS("'61 62 63 64' '78 79 7A' ''", "%.4P %{public}.*P %.5P", "abcd", 3, "xyz", (void *) NULL);

  struct sockaddr_in ipv4 = {.sin_len = sizeof(ipv4), .sin_family = AF_INET, .sin_port = htons(80)};
  struct sockaddr_in6 ipv6 = {.sin6_len = sizeof(ipv6), .sin6_family = AF_INET6, .sin6_port = htons(443)};
  struct sockaddr_un local = {.sun_len = sizeof(local), .sun_family = AF_UNIX, .sun_path = "/tmp/x"};
  inet_pton(AF_INET, "192.0.2.1", &ipv4.sin_addr);
  inet_pton(AF_INET6, "2001:db8::1", &ipv6.sin6_addr);
  LOGS("192.0.2.1 2001:db8::1", "%{network:in_addr}d %{network:in6_addr}.16P", ipv4.sin_addr.s_addr, &ipv6.sin6_addr);
  LOGS("192.0.2.1:80 2001:db8::1.443 AF_UNIX:\"/tmp/x\"", "%{network:sockaddr}.*P %{network:sockaddr}.*P %{network:sockaddr}.*P", ipv4.sin_len, &ipv4, ipv6.sin6_len, &ipv6, local.sun_len, &local);
  return finish();
}

@interface LoggedThing : NSObject
@end

@implementation LoggedThing

- (NSString *) description {
  return @"its description";
}

- (NSString *) debugDescription {
  return @"not this one";
}

@end

API int log_objects(void) {
  os_log_t log = start();
  LOGS("text \u4e2d 3 NSString its description <null>", "%@ %{public}@ %@ %@ %{private}@", @"text \u4e2d", @3, [NSString class], [LoggedThing new], [NSNull null]);
  LOGS("(\n    1,\n    a\n) {\n    k = 2;\n}", "%{public}@ %@", @[@1, @"a"], @{@"k": @2});
  LOGS("abcdef|ab      |", "%2@|%-8@|", @"abcdef", @"ab");
  SAYS("1 two 3.500000 four fi No such process", (errno = ESRCH, _os_log_internal(&__dso_handle, log, OS_LOG_TYPE_DEFAULT, "%d %{public}s %f %@ %.*s %m", 1, "two", 3.5, @"four", 2, "five")));
  SAYS("-1 ffffffff 200 5", _os_log_internal(&__dso_handle, log, OS_LOG_TYPE_DEFAULT, "%lld %x %hhu %*d", -1ll, -1, 200, 1, 5));
  return finish();
}

static bool begins(const char *format, ...) {
  char expected[200];
  va_list arguments;
  va_start(arguments, format);
  vsnprintf(expected, sizeof(expected), format, arguments);
  va_end(arguments);
  return !strcmp(line + strlen("2026-12-26 00:00:00.000 "), expected);
}

API int log_types(void) {
  os_log_t log = start();
  CHECK(os_log_type_enabled(log, OS_LOG_TYPE_DEFAULT) && os_log_type_enabled(log, OS_LOG_TYPE_INFO) && !os_log_type_enabled(log, OS_LOG_TYPE_DEBUG));
  CHECK(os_log_type_enabled(OS_LOG_DEFAULT, OS_LOG_TYPE_ERROR) && os_log_type_enabled(log, OS_LOG_TYPE_FAULT) && !os_log_type_enabled(OS_LOG_DISABLED, OS_LOG_TYPE_FAULT));
  CHECK(os_signpost_enabled(log) && os_signpost_enabled(OS_LOG_DEFAULT) && !os_signpost_enabled(OS_LOG_DISABLED));
  CHECK(os_signpost_enabled(os_log_create("com.example", OS_LOG_CATEGORY_POINTS_OF_INTEREST)) && !os_signpost_enabled(os_log_create("com.example", OS_LOG_CATEGORY_DYNAMIC_TRACING)));
  os_signpost_event_emit(log, 7, "event");
  os_log_debug(log, "debug");
  os_log(OS_LOG_DISABLED, "disabled");
  CHECK(!*next_line());
#if !MACOS // which shows neither the type nor the subsystem this way, but "log stream --style compact" does as here
  uint64_t thread;
  pthread_threadid_np(NULL, &thread);
  const char *name = getprogname();
  int pid = getpid();
  os_log(log, "default");
  CHECK(next_line() && begins("Df %s[%d:%llx] [com.example:logs] default\n", name, pid, thread));
  os_log_info(log, "info");
  CHECK(next_line() && begins("I  %s[%d:%llx] [com.example:logs] info\n", name, pid, thread));
  os_log_error(log, "error");
  CHECK(next_line() && begins("E  %s[%d:%llx] [com.example:logs] error\n", name, pid, thread));
  os_log_fault(log, "fault");
  CHECK(next_line() && begins("F  %s[%d:%llx] [com.example:logs] fault\n", name, pid, thread));
  os_log(OS_LOG_DEFAULT, "without a name");
  CHECK(next_line() && begins("Df %s[%d:%llx] without a name\n", name, pid, thread));

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat" // for "private"
  os_trace("trace %d %{private}d %lld %.*s %f", 1, 2, 3ll, 2, "text", 4.5); // of which macOS does not get further than the private one
#pragma clang diagnostic pop
  CHECK(next_line() && begins("Df %s[%d:%llx] trace 1 <decode: missing data> 3 <decode: missing data> 4.500000\n", name, pid, thread));
  errno = ENOENT;
  os_trace_error("trace %m");
  CHECK(next_line() && begins("E  %s[%d:%llx] trace No such file or directory\n", name, pid, thread));
#endif
  return finish();
}

// With OS_ACTIVITY_MODE=debug
API int log_debug(void) {
  os_log_t log = start();
  CHECK(os_log_type_enabled(log, OS_LOG_TYPE_DEBUG) && os_log_is_debug_enabled(log));
  SAYS("debug", os_log_debug(log, "debug"));
  return finish();
}

// With OS_ACTIVITY_MODE=disable
API int log_disabled(void) {
  os_log_t log = start();
  CHECK(!os_log_type_enabled(log, OS_LOG_TYPE_FAULT) && !os_signpost_enabled(log));
  os_log_fault(log, "fault");
  CHECK(!*next_line());
  return finish();
}

#ifdef MAIN
int main(int argc, char **argv) {
  static const struct {
    const char *name;
    int (*function)(void);
  } functions[] = {{"numbers", log_numbers}, {"texts", log_texts}, {"decoders", log_decoders}, {"objects", log_objects}, {"types", log_types}, {"debug", log_debug}, {"disabled", log_disabled}};
  for (int i = 0; i < 7; i++) {
    if (argc > 1 ? !strcmp(argv[1], functions[i].name) : i < 5) {
      printf("%s: %d\n", functions[i].name, functions[i].function());
    }
  }
}
#endif
