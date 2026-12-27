// What the kernel tells a program of the CPU, and the instructions that this promises. CpuFeaturesTest calls the functions:
// each gives 0, or the line that was wrong, as on Linux.
#include <asm/hwcap.h>
#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define HAS(type, feature) ((getauxval(type) & (feature)) != 0)

int hwcap() {
    return (int) getauxval(AT_HWCAP);
}

int hwcap2() {
    return (int) getauxval(AT_HWCAP2);
}

static int read_vector(const char *path, unsigned long (*vector)[2], size_t size) {
    int fd = open(path, O_RDONLY);
    int length = (int) read(fd, vector, size);
    close(fd);
    return length / (int) sizeof(*vector);
}

int proc_auxv() {
    unsigned long vector[64][2], other[64][2];
    char path[32];
    int count = read_vector("/proc/self/auxv", vector, sizeof(vector));
    CHECK(count > 4 && count < 64);
    CHECK(vector[count - 1][0] == AT_NULL && vector[count - 1][1] == 0);
    int seen = 0;
    for (int i = 0; i < count - 1; i++) {
        CHECK(vector[i][0] != AT_NULL && getauxval(vector[i][0]) == vector[i][1]);
        seen += vector[i][0] == AT_HWCAP || vector[i][0] == AT_HWCAP2 || vector[i][0] == AT_PAGESZ || vector[i][0] == AT_RANDOM;
    }
    CHECK(seen == 4);
    snprintf(path, sizeof(path), "/proc/%d/auxv", getpid());
    CHECK(read_vector(path, other, sizeof(other)) == count && memcmp(vector, other, count * sizeof(*vector)) == 0);
    return 0;
}

// What the kernel tells of the process: that of an app is a copy of one that root started
int process_auxv() {
  unsigned long vector[64][2];
  int count = read_vector("/proc/self/auxv", vector, sizeof(vector)), ids = 0, secure = -1;
  const char *platform = NULL, *program = NULL;
  for (int i = 0; i < count; i++) {
    unsigned long value = vector[i][1];
    switch (vector[i][0]) {
      case AT_UID:
        ids += value == getuid();
        break;
      case AT_EUID:
        ids += value == geteuid();
        break;
      case AT_GID:
        ids += value == getgid();
        break;
      case AT_EGID:
        ids += value == getegid();
        break;
      case AT_SECURE:
        secure = (int) value;
        break;
      case AT_PLATFORM:
        platform = (const char *) value;
        break;
      case AT_EXECFN:
        program = (const char *) value;
        break;
    }
  }
  CHECK(ids == 4 && secure == 0);
  CHECK(getauxval(AT_CLKTCK) == sysconf(_SC_CLK_TCK) && getauxval(AT_PAGESZ) == sysconf(_SC_PAGESIZE));
#ifdef __aarch64__
  CHECK(strcmp(platform, "aarch64") == 0);
#else
  CHECK(strcmp(platform, "v8l") == 0 || strcmp(platform, "v7l") == 0);
#endif
  char path[256] = {0};
  CHECK(readlink("/proc/self/exe", path, sizeof(path) - 1) > 0 && strcmp(path, program) == 0);
  CHECK(strncmp(program, "/system/bin/app_process", strlen("/system/bin/app_process")) == 0);
  return 0;
}

#ifdef __aarch64__

#define EXTENSIONS ".arch_extension aes\n.arch_extension sha2\n.arch_extension crc\n"

static int bytes_are(const uint8_t *bytes, uint8_t value) {
    for (int i = 0; i < 16; i++) {
        if (bytes[i] != value) {
            return 0;
        }
    }
    return 1;
}

int instructions() {
    uint8_t block[16];
    if (HAS(AT_HWCAP, HWCAP_AES)) {
        __asm__(EXTENSIONS "movi v0.16b, #0\nmovi v1.16b, #0\naese v0.16b, v1.16b\nstr q0, [%0]" : : "r"(block) : "v0", "v1", "memory");
        CHECK(bytes_are(block, 0x63));
        __asm__(EXTENSIONS "movi v0.16b, #0\nmovi v1.16b, #0\naesd v0.16b, v1.16b\nstr q0, [%0]" : : "r"(block) : "v0", "v1", "memory");
        CHECK(bytes_are(block, 0x52));
    }
    uint64_t value;
    if (HAS(AT_HWCAP, HWCAP_PMULL)) {
        __asm__(EXTENSIONS "fmov d0, %1\npmull v0.1q, v0.1d, v0.1d\nfmov %0, d0" : "=r"(value) : "r"(3L) : "v0");
        CHECK(value == 5);
    }
    if (HAS(AT_HWCAP, HWCAP_SHA1)) {
        __asm__(EXTENSIONS "fmov s0, %w1\nsha1h s0, s0\nfmov %w0, s0" : "=r"(value) : "r"(1) : "v0");
        CHECK((uint32_t) value == 0x40000000);
    }
    if (HAS(AT_HWCAP, HWCAP_SHA2)) {
        __asm__(EXTENSIONS "movi v1.16b, #0\nfmov d0, %1\nsha256su0 v0.4s, v1.4s\nfmov %0, d0" : "=r"(value) : "r"(1L << 32) : "v0", "v1");
        CHECK(value == 0x102004000);
    }
    if (HAS(AT_HWCAP, HWCAP_CRC32)) {
        __asm__(EXTENSIONS "crc32x %w0, %w1, xzr" : "=r"(value) : "r"(-1));
        CHECK((uint32_t) value == 0x9add2096);
    }
    return 0;
}

// The program may read the ID registers, which say the same as AT_HWCAP
int id_registers() {
    CHECK(HAS(AT_HWCAP, HWCAP_CPUID));
    uint64_t features, processor;
    __asm__("mrs %0, id_aa64isar0_el1" : "=r"(features));
    __asm__("mrs %0, id_aa64pfr0_el1" : "=r"(processor));
    CHECK(HAS(AT_HWCAP, HWCAP_AES) == ((features >> 4 & 0xf) >= 1));
    CHECK(HAS(AT_HWCAP, HWCAP_PMULL) == ((features >> 4 & 0xf) >= 2));
    CHECK(HAS(AT_HWCAP, HWCAP_SHA1) == ((features >> 8 & 0xf) >= 1));
    CHECK(HAS(AT_HWCAP, HWCAP_SHA2) == ((features >> 12 & 0xf) >= 1));
    CHECK(HAS(AT_HWCAP, HWCAP_CRC32) == ((features >> 16 & 0xf) >= 1));
    CHECK(HAS(AT_HWCAP, HWCAP_ATOMICS) == ((features >> 20 & 0xf) >= 2));
    CHECK(HAS(AT_HWCAP, HWCAP_FP) == ((processor >> 16 & 0xf) != 0xf));
    CHECK(HAS(AT_HWCAP, HWCAP_ASIMD) == ((processor >> 20 & 0xf) != 0xf));
    return 0;
}

#else

__attribute__((target("arm"))) static int divide_arm(int a, int b) {
    int quotient;
    __asm__(".arch_extension idiv\nsdiv %0, %1, %2" : "=r"(quotient) : "r"(a), "r"(b));
    return quotient;
}

__attribute__((target("thumb"))) static int divide_thumb(int a, int b) {
    int quotient;
    __asm__(".arch_extension idiv\nsdiv %0, %1, %2" : "=r"(quotient) : "r"(a), "r"(b));
    return quotient;
}

int instructions() {
    if (HAS(AT_HWCAP, HWCAP_IDIVA)) {
        CHECK(divide_arm(-7, 2) == -3);
    }
    if (HAS(AT_HWCAP, HWCAP_IDIVT)) {
        CHECK(divide_thumb(-7, 2) == -3);
    }
    int value;
    if (HAS(AT_HWCAP, HWCAP_EDSP)) {
        __asm__("smulbb %0, %1, %1" : "=r"(value) : "r"(0x1fffe));
        CHECK(value == 4);
    }
    if (HAS(AT_HWCAP, HWCAP_NEON) && HAS(AT_HWCAP, HWCAP_VFPD32)) {
        __asm__(".fpu neon\nvdup.32 d31, %1\nvadd.i32 d31, d31, d31\nvmov.32 %0, d31[1]" : "=r"(value) : "r"(21) : "d31");
        CHECK(value == 42);
    }
    if (HAS(AT_HWCAP, HWCAP_VFPv4)) {
        __asm__(".fpu neon-vfpv4\nvmov.f32 s0, #2.0\nvmov.f32 s1, #3.0\nvfma.f32 s0, s1, s1\nvcvt.s32.f32 s0, s0\nvmov %0, s0" : "=r"(value) : : "s0", "s1");
        CHECK(value == 11);
    }
    if (HAS(AT_HWCAP, HWCAP_TLS)) {
        __asm__("mrc p15, 0, %0, c13, c0, 3" : "=r"(value));
        CHECK(value != 0);
    }
    return 0;
}

#endif

// With HWCAP_EVTSTRM the kernel has a timer end the wait for an event
int wait_for_event() {
    CHECK(HAS(AT_HWCAP, HWCAP_EVTSTRM));
    for (int i = 0; i < 20; i++) {
        __asm__ volatile("sev\nwfe\nwfe" : : : "memory");
    }
#ifdef __aarch64__
    __asm__ volatile("sevl\nwfe" : : : "memory");
#endif
    __asm__ volatile("yield");
    return 0;
}
