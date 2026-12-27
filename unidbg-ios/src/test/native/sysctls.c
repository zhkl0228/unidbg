#include <errno.h>
#include <mach/mach.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include "io_test.h"

// What the kernel says about itself and the machine: sysctl by name and by number, and host_info. All of it runs the same on an
// iPhone 5s with iOS 7.1.2, whose values these are.

static int64_t number_of(const char *name, size_t size) {
  int64_t value = 0;
  size_t got = size;
  return sysctlbyname(name, &value, &got, NULL, 0) || got != size ? INT64_MIN : size == 4 ? (int32_t) value : value;
}

static int is_text(const char *name, const char *text) {
  char value[256];
  size_t size = sizeof(value);
  return !sysctlbyname(name, value, &size, NULL, 0) && size == strlen(text) + 1 && !strcmp(value, text);
}

API int sysctl_numbers() {
  CHECK(number_of("hw.cputype", 4) == CPU_TYPE_ARM64 && number_of("hw.cpusubtype", 4) == CPU_SUBTYPE_ARM64_V8);
  CHECK(number_of("hw.cpufamily", 4) == 0x37a09642 && number_of("hw.cpu64bit_capable", 4) == 1);
  CHECK(number_of("hw.memsize", 8) == 1048203264 && number_of("hw.physmem", 4) == 1048203264);
  CHECK(number_of("hw.activecpu", 4) == 2 && number_of("hw.logicalcpu_max", 4) == 2 && number_of("hw.packages", 4) == 1);
  CHECK(number_of("hw.byteorder", 4) == 1234 && number_of("hw.tbfrequency", 8) == 24000000);
  CHECK(number_of("hw.cachelinesize", 8) == 64 && number_of("hw.l1icachesize", 8) == 65536);
  CHECK(number_of("hw.l1dcachesize", 8) == 65536 && number_of("hw.l2cachesize", 8) == 1048576);
  CHECK(number_of("hw.optional.neon", 4) == 1 && number_of("hw.optional.arm64", 4) != 0);
  CHECK(number_of("kern.argmax", 4) == 262144 && number_of("kern.maxfilesperproc", 4) == 10240 && number_of("kern.ngroups", 4) == 16);
  CHECK(number_of("kern.secure_kernel", 4) == 1 && number_of("kern.ipc.somaxconn", 4) == 128);
  return 0;
}

API int sysctl_texts() {
  CHECK(is_text("hw.machine", "iPhone6,2") && is_text("hw.model", "N53AP"));
  CHECK(is_text("kern.ostype", "Darwin") && is_text("kern.osrelease", "14.0.0") && is_text("kern.osversion", "11D257"));
  CHECK(is_text("kern.version", "Darwin Kernel Version 14.0.0: Thu May 15 23:17:54 PDT 2014; root:xnu-2423.10.71~1/RELEASE_ARM64_S5L8960X"));
  return 0;
}

// Some that a number of the headers asks for are not the same as those of the name
API int sysctl_by_number() {
  int name[] = {CTL_HW, HW_PAGESIZE}, value = 0;
  size_t size = sizeof(value);
  CHECK(!sysctl(name, 2, &value, &size, NULL, 0) && size == 4 && value == getpagesize());
  CHECK(number_of("hw.pagesize", 8) == getpagesize());
  name[1] = HW_L1DCACHESIZE;
  CHECK(!sysctl(name, 2, &value, &size, NULL, 0) && size == 4 && value == 65536);

  int mib[CTL_MAXNAME], neon = 0;
  size_t length = CTL_MAXNAME;
  CHECK(!sysctlnametomib("hw.optional.neon", mib, &length) && length == 3);
  size = sizeof(neon);
  CHECK(!sysctl(mib, 3, &neon, &size, NULL, 0) && size == 4 && neon == 1);
  return 0;
}

API int sysctl_errors() {
  int value, number[] = {CTL_HW, 9999};
  size_t size = sizeof(value);
  errno = 0;
  CHECK(sysctlbyname("hw.nothing", &value, &size, NULL, 0) == -1 && errno == ENOENT);
  errno = 0;
  CHECK(sysctl(number, 2, &value, &size, NULL, 0) == -1 && errno == ENOENT);
  errno = 0;
  CHECK(sysctlbyname("hw.ncpu", &value, NULL, NULL, 0) == -1 && errno == ENOMEM);
  value = 3;
  errno = 0;
  CHECK(sysctlbyname("hw.ncpu", NULL, NULL, &value, sizeof(value)) == -1 && errno == EPERM);
  CHECK(!sysctlbyname("hw.ncpu", NULL, NULL, NULL, 0));
  return 0;
}

// A buffer that is too small stays as it is
API int sysctl_sizes() {
  char text[16];
  size_t size = 0;
  CHECK(!sysctlbyname("hw.machine", NULL, &size, NULL, 0) && size == 10);
  memset(text, 'x', sizeof(text));
  size = 9;
  CHECK(!sysctlbyname("hw.machine", text, &size, NULL, 0) && size == 0 && text[0] == 'x');
  size = 10;
  CHECK(!sysctlbyname("hw.machine", text, &size, NULL, 0) && size == 10 && !text[9] && text[10] == 'x');

  uint32_t values[4] = {1, 1, 1, 1};
  size = 4;
  CHECK(!sysctlbyname("hw.memsize", values, &size, NULL, 0) && size == 4 && values[0] == 1048203264 && values[1] == 1);
  size = 4;
  CHECK(!sysctlbyname("hw.pagesize", values, &size, NULL, 0) && size == 4 && values[0] == getpagesize() && values[1] == 1);
  size = 4;
  CHECK(!sysctlbyname("hw.cachelinesize", values, &size, NULL, 0) && size == 0 && values[0] == getpagesize());
  size = 16;
  CHECK(!sysctlbyname("hw.ncpu", values, &size, NULL, 0) && size == 4 && values[0] == 2 && values[1] == 1);
  return 0;
}

API int sysctl_process() {
  struct kinfo_proc process;
  int number[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  size_t size = sizeof(process);
  CHECK(size == 648 && !sysctl(number, 4, &process, &size, NULL, 0) && size == sizeof(process));
  CHECK(process.kp_proc.p_pid == getpid() && process.kp_eproc.e_ppid == getppid() && process.kp_proc.p_stat == SRUN);
  CHECK((process.kp_proc.p_flag & (P_LP64 | P_TRACED)) == P_LP64 && process.kp_proc.p_comm[0]);
  number[3] = 99999;
  size = sizeof(process);
  CHECK(!sysctl(number, 4, &process, &size, NULL, 0) && size == 0);
  return 0;
}

// The page that the kernel shares with every process, by the instructions that the libraries of iOS 7 to 9 read it with. A backend
// that cannot map it for the guest does each of them itself. Since iOS 10 it is somewhere else.
#define COMM_PAGE 0xffffff80001fc000ULL
#define READ(instruction, address) ({ uint64_t value; \
    __asm__ volatile(instruction : "=r"(value) : "r"(address)); value; })

API int comm_page_reads() {
  char release[32];
  size_t size = sizeof(release);
  CHECK(!sysctlbyname("kern.osrelease", release, &size, NULL, 0));
  if (atoi(release) > 15) {
    return 0;
  }
  uint64_t cpus = 0; // active, physical and logical ones, and a byte behind them
  for (int i = 0; i < 4; i++) {
    cpus |= READ("ldrb %w0, [%1, #0x34]", COMM_PAGE + i) << i * 8;
  }
  CHECK((cpus & 0xff) >= 1 && (cpus >> 8 & 0xff) >= 1 && (cpus >> 16 & 0xff) >= 1);
  CHECK(READ("ldrh %w0, [%1, #0x34]", COMM_PAGE) == (cpus & 0xffff) && READ("ldr %w0, [%1, #0x34]", COMM_PAGE) == cpus);
  uint64_t value = READ("ldr %0, [%1, #0x30]", COMM_PAGE);
  CHECK(value >> 32 == cpus);
  CHECK(READ("ldur %0, [%1, #14]", COMM_PAGE + 0x22) == value && READ("ldur %0, [%1, #-16]", COMM_PAGE + 0x40) == value);
  CHECK((uint32_t) READ("ldur %0, [%1, #18]", COMM_PAGE + 0x22) == cpus);
  return 0;
}

API int host_basic() {
  struct host_basic_info info;
  mach_msg_type_number_t count = HOST_BASIC_INFO_COUNT;
  CHECK(host_info(mach_host_self(), HOST_BASIC_INFO, (host_info_t) &info, &count) == KERN_SUCCESS && count == HOST_BASIC_INFO_COUNT);
  CHECK(info.max_cpus == 2 && info.avail_cpus == 2 && info.memory_size == 1048203264 && info.max_mem == 1048203264);
  CHECK(info.cpu_type == CPU_TYPE_ARM64 && info.cpu_subtype == CPU_SUBTYPE_ARM64_V8 && info.cpu_threadtype == CPU_THREADTYPE_NONE);
  CHECK(info.physical_cpu == 2 && info.physical_cpu_max == 2 && info.logical_cpu == 2 && info.logical_cpu_max == 2);
  return 0;
}
