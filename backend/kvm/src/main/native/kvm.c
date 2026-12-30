#include <assert.h>
#include <sys/mman.h>
#include <sys/errno.h>

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "kvm.h"
#include "optional.h"

typedef struct kvm_cpu {
  int fd;
  struct kvm_run *run;
  // The last exit was a KVM_EXIT_MMIO, which the next KVM_RUN completes: writing the register of a load and moving
  // past the access
  bool mmio_pending;
  // The thread of the run, for emu_interrupt to kick out of KVM_RUN while in_guest
  pthread_t thread;
  bool in_guest;
} *t_kvm_cpu;


typedef struct host_range {
  char *begin;
  char *end;
} *t_host_range;

typedef struct kvm {
  bool is64Bit;
  // By page number: the host memory of each page mapped, null when not
  size_t num_page_table_entries;
  void **page_table;
  // Which parts of page_table have had an entry, see next_page
  bool table_used[1UL << (PAGE_TABLE_ADDRESS_SPACE_BITS - PAGE_BITS - TABLE_PART_BITS)];
  uint64_t mapped_pages;
  // By page number: this xor the number of its physical page, which is 0 but for the few pages that set_physical_address was
  // called for
  uint32_t *page_aliases;
  // The memory in page_table that Java keeps, see end_of_owner
  t_host_range borrowed;
  size_t num_borrowed;
  t_kvm_cpu cpu;
  jobject callback;
  volatile bool stop_request;
  // Another thread asked the run to leave, by emu_interrupt, and to go on later
  bool interrupt_request;
  // Pages in the kernel's half of the addresses, see kernel_pages_read: where they begin, and their memory in Java
  uint64_t kernel_pages;
  uint64_t kernel_pages_size;
  const char *kernel_memory;
  // Java changed a page the TLB may hold, see invalidate_tlb
  bool tlb_stale;
  // Java changed a watchpoint, see set_watchpoint
  bool watchpoints_stale;
  // MDSCR_EL1 as the host has it: SS as set_stepping, MDE as set_watching last set it
  uint64_t mdscr;
  uint64_t sp;
  uint64_t cpacr;
  uint64_t tpidr;
  uint64_t tpidrro;

  ////
  int gKvmFd;
  int gRunSize;
  int gMaxSlots;
  bool gHasPmuV3;
  bool gHasPointerAuthentication;
  int hasMultiAddressSpace;
} *t_kvm;

static jmethodID handleException = NULL;
static jmethodID onSteps = NULL;
static jclass cKvmException = NULL;

static int check_one_reg(uint64_t reg, int ret) {
  if(ret == 0) {
    return 0;
  }
  switch(errno) {
    case ENOENT:
      fprintf(stderr, "no such register: reg=0x%llx\n", reg);
      break;
    case EINVAL:
      fprintf(stderr, "invalid register ID, or no such register: reg=0x%llx\n", reg);
      break;
    case EPERM:
      fprintf(stderr, "(arm64) register access not allowed before vcpu finalization: reg=0x%llx\n", reg);
      break;
    default:
      fprintf(stderr, "unknown error: reg=0x%llx, errno=%d\n", reg, errno);
      break;
  }
  return ret;
}

hv_return_t hv_vcpu_get_reg(hv_vcpu_t vcpu, hv_reg_t reg, uint64_t *value) {
    struct kvm_one_reg reg_req = {
        .id = reg,
        .addr = (uint64_t)value,
    };
    if (check_one_reg(reg, ioctl(vcpu->fd, KVM_GET_ONE_REG, &reg_req)) < 0) {
        return -1;
    }
    return HV_SUCCESS;
}

hv_return_t hv_vcpu_set_reg(hv_vcpu_t vcpu, hv_reg_t reg, uint64_t value) {
    struct kvm_one_reg reg_req = {
        .id = reg,
        .addr = (uint64_t)&value,
    };
    if (check_one_reg(reg, ioctl(vcpu->fd, KVM_SET_ONE_REG, &reg_req)) < 0) {
        return -1;
    }
    return HV_SUCCESS;
}

hv_return_t hv_vcpu_get_sys_reg(hv_vcpu_t vcpu, hv_sys_reg_t reg, uint64_t *value) {
    struct kvm_one_reg reg_req = {
        .id = reg,
        .addr = (uint64_t)value,
    };
    if (check_one_reg(reg, ioctl(vcpu->fd, KVM_GET_ONE_REG, &reg_req)) < 0) {
        return -1;
    }
    return HV_SUCCESS;
}

hv_return_t hv_vcpu_set_sys_reg(hv_vcpu_t vcpu, hv_sys_reg_t reg, uint64_t value) {
    struct kvm_one_reg reg_req = {
        .id = reg,
        .addr = (uint64_t)&value,
    };
    if (check_one_reg(reg, ioctl(vcpu->fd, KVM_SET_ONE_REG, &reg_req)) < 0) {
        return -1;
    }
    return HV_SUCCESS;
}

hv_return_t hv_vcpu_get_simd_fp_reg(hv_vcpu_t vcpu, hv_simd_fp_reg_t reg, hv_simd_fp_uchar16_t *value) {
    struct kvm_one_reg reg_req = {
        .id = reg,
        .addr = (uint64_t)value,
    };
    if (check_one_reg(reg, ioctl(vcpu->fd, KVM_GET_ONE_REG, &reg_req)) < 0) {
        return -1;
    }
    return HV_SUCCESS;
}

hv_return_t hv_vcpu_set_simd_fp_reg(hv_vcpu_t vcpu, hv_simd_fp_reg_t reg, hv_simd_fp_uchar16_t value) {
    struct kvm_one_reg reg_req = {
        .id = reg,
        .addr = (uint64_t)&value,
    };
    if (check_one_reg(reg, ioctl(vcpu->fd, KVM_SET_ONE_REG, &reg_req)) < 0) {
        return -1;
    }
    return HV_SUCCESS;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    getMaxSlots
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_getMaxSlots
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  return kvm->gMaxSlots;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    getPageSize
 * Signature: ()I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_getPageSize
  (JNIEnv *env, jclass clazz) {
  long sz = sysconf(_SC_PAGESIZE);
  return (jint) sz;
}

/*
 * The host memory of the page that holds the physical address, null when it is not mapped.
 */
static char *get_physical_page(t_kvm kvm, uint64_t address) {
  uint64_t idx = address >> PAGE_BITS;
  return idx < kvm->num_page_table_entries ? (char *)kvm->page_table[idx] : NULL;
}

/*
 * The host memory of the page holding the address, null when it is not mapped.
 */
static char *get_memory_page(t_kvm kvm, uint64_t vaddr) {
  uint64_t idx = vaddr >> PAGE_BITS;
  uint64_t alias = idx < kvm->num_page_table_entries ? kvm->page_aliases[idx] : 0;
  return get_physical_page(kvm, vaddr ^ (alias << PAGE_BITS));
}

/*
 * The control page while it holds the registers of EL0 the trap saved, NULL else: x0-x30 and sp_el0 from
 * CONTROL_SNAPSHOT on, the pc and pstate at CONTROL_ELR and CONTROL_SPSR, see vectors.S. They are read from there
 * instead of an ioctl each, and kept there as they are set; context_restore, which sets them otherwise, drops them.
 */
static uint64_t *snapshot(t_kvm kvm) {
  uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
  return control != NULL && control[CONTROL_SNAPSHOT_VALID] ? control : NULL;
}

static t_aes_boxes *aes_boxes(t_kvm kvm) {
  return (t_aes_boxes *) ((uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS) + CONTROL_AES_BOXES);
}

/*
 * Whether pages [first, first + count) are all mapped, or with mapped false none is.
 */
static bool pages_mapped(t_kvm kvm, uint64_t first, uint64_t count, bool mapped) {
  if(first + count > kvm->num_page_table_entries) {
    return false;
  }
  uint64_t idx;
  for(idx = first; idx < first + count; idx++) {
    if((kvm->page_table[idx] != NULL) != mapped) {
      return false;
    }
  }
  return true;
}

/*
 * Up to where the host memory from start on belongs to the same one: Java, if borrowed is set, or else this library.
 */
static char *end_of_owner(t_kvm kvm, char *start, bool *borrowed) {
  char *end = (char *) UINTPTR_MAX;
  char *borrowed_end = NULL; // Java may have given the same memory more than once
  size_t i;
  for(i = 0; i < kvm->num_borrowed; i++) {
    t_host_range memory = &kvm->borrowed[i];
    if(start >= memory->begin && start < memory->end) {
      borrowed_end = memory->end > borrowed_end ? memory->end : borrowed_end;
    } else if(memory->begin > start && memory->begin < end) {
      end = memory->begin;
    }
  }
  *borrowed = borrowed_end != NULL;
  return *borrowed ? borrowed_end : end;
}

/*
 * Java may free memory that the guest has no more, and this library get it then. Of what the guest had a part only, the
 * rest is still there.
 */
static void drop_borrowed(t_kvm kvm, char *begin, char *end) {
  size_t i;
  for(i = 0; i < kvm->num_borrowed; i++) {
    t_host_range memory = &kvm->borrowed[i];
    if(memory->begin == begin && memory->end == end) {
      *memory = kvm->borrowed[--kvm->num_borrowed];
      return;
    }
  }
}

/*
 * Takes mapped pages [first, first + count) out of the page table, and frees their host memory, but for that which Java
 * keeps: one munmap for each run of pages that are contiguous in the host too, which a host page larger than a guest page
 * needs.
 */
static void remove_pages(t_kvm kvm, uint64_t first, uint64_t count) {
  uint64_t idx = first;
  while(idx < first + count) {
    char *start = (char *) kvm->page_table[idx];
    bool borrowed;
    char *owner_end = end_of_owner(kvm, start, &borrowed);
    uint64_t run = 1;
    while(idx + run < first + count && kvm->page_table[idx + run] == start + run * KVM_PAGE_SIZE && start + run * KVM_PAGE_SIZE < owner_end) {
      run++;
    }
    if(borrowed) {
      drop_borrowed(kvm, start, start + run * KVM_PAGE_SIZE);
    } else if(munmap(start, run * KVM_PAGE_SIZE) != 0) {
      fprintf(stderr, "munmap failed[%s->%s:%d]: addr=%p, size=0x%llx, errno=%d\n", __FILE__, __func__, __LINE__, start, (unsigned long long) (run * KVM_PAGE_SIZE), errno);
    }
    memset(&kvm->page_table[idx], 0, run * sizeof(void *));
    idx += run;
  }
  kvm->mapped_pages -= count;
}

/*
 * The first page mapped from idx on, or num_page_table_entries. Skips the parts of the table that never had an entry: to
 * read them has the host map a page for each.
 */
static uint64_t next_page(t_kvm kvm, uint64_t idx) {
  while(idx < kvm->num_page_table_entries) {
    if(!kvm->table_used[idx >> TABLE_PART_BITS]) {
      idx = ((idx >> TABLE_PART_BITS) + 1) << TABLE_PART_BITS;
    } else if(kvm->page_table[idx] == NULL) {
      idx++;
    } else {
      break;
    }
  }
  return idx;
}

static t_kvm_cpu create_kvm_cpu(t_kvm kvm) {
  struct kvm_vcpu_init vcpu_init;
  if (ioctl(kvm->gKvmFd, KVM_ARM_PREFERRED_TARGET, &vcpu_init) == -1) {
    fprintf(stderr, "KVM_ARM_PREFERRED_TARGET failed.\n");
    abort();
    return NULL;
  }

  int fd = ioctl(kvm->gKvmFd, KVM_CREATE_VCPU, 0);
  if (fd == -1) {
    fprintf(stderr, "KVM_CREATE_VCPU failed.\n");
    abort();
    return NULL;
  }

  // ask for psci 0.2
  vcpu_init.features[0] |= 1UL << KVM_ARM_VCPU_PSCI_0_2;
  if(kvm->gHasPmuV3) {
    vcpu_init.features[0] |= 1UL << KVM_ARM_VCPU_PMU_V3;
  }
  // Without them PACGA is an undefined instruction. KVM takes both or none. The keys for addresses stay turned off in SCTLR_EL1
  if(kvm->gHasPointerAuthentication) {
    vcpu_init.features[0] |= 1UL << KVM_ARM_VCPU_PTRAUTH_ADDRESS | 1UL << KVM_ARM_VCPU_PTRAUTH_GENERIC;
  }
  if (ioctl(fd, KVM_ARM_VCPU_INIT, &vcpu_init) == -1) {
    fprintf(stderr, "KVM_ARM_VCPU_INIT failed.\n");
    abort();
    return NULL;
  }
  // Shared, as KVM reads what user space writes to it: a private copy would leave KVM the page as it was
  struct kvm_run *run = mmap(NULL, kvm->gRunSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (run == MAP_FAILED) {
    fprintf(stderr, "init kvm_run failed.\n");
    abort();
    return NULL;
  }
  t_kvm_cpu cpu = (t_kvm_cpu) calloc(1, sizeof(struct kvm_cpu));
  cpu->fd = fd;
  cpu->run = run;

  //ask for pmu,see https://github.com/OpenMPDK/SMDK/blob/1f9726b3c43b41885cbfd3955f5d9a7aa3a286cb/lib/linux-6.9-smdk/tools/testing/selftests/kvm/aarch64/vpmu_counter_access.c#L423
  if(kvm->gHasPmuV3) {
    struct kvm_device_attr init_attr = {
        .group = KVM_ARM_VCPU_PMU_V3_CTRL,
        .attr = KVM_ARM_VCPU_PMU_V3_INIT,
    };
    /* Initialize vPMU */
    if (ioctl(fd, KVM_SET_DEVICE_ATTR, &init_attr) == -1){
        fprintf(stderr, "KVM_SET_DEVICE_ATTR init_attr failed.\n");
    }
  }

  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_VBAR_EL1, REG_VBAR_EL1));
  // Stage 1 translates through the tables of Normal memory KvmBackend writes, see Stage1PageTables
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MAIR_EL1, 0xff)); // attribute 0: Normal, write-back, allocating
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TCR_EL1,
      (64 - PAGE_TABLE_ADDRESS_SPACE_BITS) // T0SZ: 36-bit addresses, the walk starting at level 1
      | 1ULL << 8 | 1ULL << 10 | 3ULL << 12 // table walks write-back and inner shareable, a 4 KB granule
      | 1ULL << 23                          // EPD1: no walks through TTBR1_EL1
      | 1ULL << 32                          // IPS: 36-bit output addresses
      | 1ULL << 37));                       // TBI0: EL0 has the top byte of an address ignored, as under Linux and iOS
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TTBR0_EL1, STAGE1_TABLE_ADDRESS));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SCTLR_EL1, 0x4c5d865)); // M on
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CNTV_CVAL_EL0, 0x0));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CNTV_CTL_EL0, 0x0));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CNTKCTL_EL1, 0x3)); // EL0 reads the counters, as Linux lets it
  // MIDR_EL1 stays the host's: KVM refuses another CPU's value unless the VM enables
  // KVM_CAP_ARM_WRITABLE_IMP_ID_REGS, so the Cortex-A72 value the hypervisor backend sets failed on
  // every host but a Cortex-A72 one, and nothing the guest runs reads it
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SP_EL1, CONTROL_ADDRESS));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MDSCR_EL1, 0));
  // KVM starts them with a pattern, and the other backends with 0. The libdispatch of iOS 18 takes the first as the number of the CPU
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TPIDR_EL0, 0));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TPIDRRO_EL0, 0));
  //HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ID_AA64MMFR0_EL1, 0x5));
  //HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ID_AA64MMFR2_EL1, 0x10000));

  return cpu;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    setKvmCallback
 * Signature: (JLcom/github/unidbg/arm/backend/kvm/KvmCallback;)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_setKvmCallback
  (JNIEnv *env, jclass clazz, jlong handle, jobject callback) {
  t_kvm kvm = (t_kvm) handle;
  if(kvm->callback) {
    (*env)->DeleteGlobalRef(env, kvm->callback);
  }
  kvm->callback = (*env)->NewGlobalRef(env, callback);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    nativeInitialize
 * Signature: (Z)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_nativeInitialize
  (JNIEnv *env, jclass clazz, jboolean is64Bit) {
  t_kvm kvm = (t_kvm) calloc(1, sizeof(struct kvm));
  if(kvm == NULL) {
    fprintf(stderr, "calloc kvm failed: size=%lu\n", sizeof(struct kvm));
    abort();
    return 0;
  }

  //kvm initialize
  int kvm_open = open("/dev/kvm", O_RDWR | O_CLOEXEC);
  if(kvm_open == -1) {
    fprintf(stderr, "open /dev/kvm failed.\n");
    abort();
    return 0;
  }

  int api_ver = ioctl(kvm_open, KVM_GET_API_VERSION, NULL);
  if(api_ver != KVM_API_VERSION) {
    fprintf(stderr, "Got KVM api version %d, expected %d\n", api_ver, KVM_API_VERSION);
    abort();
    return 0;
  }

  int ret = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_USER_MEMORY);
  if (!ret) {
    fprintf(stderr, "kvm user memory capability unavailable\n");
    abort();
    return 0;
  }

  ret = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PSCI_0_2);
  if (!ret) {
    fprintf(stderr, "KVM_CAP_ARM_PSCI_0_2 unavailable\n");
    abort();
    return 0;
  }

  kvm->gHasPmuV3 = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PMU_V3) > 0;
  kvm->gHasPointerAuthentication = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PTRAUTH_ADDRESS) > 0 && ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_ARM_PTRAUTH_GENERIC) > 0;
  kvm->gRunSize = ioctl(kvm_open, KVM_GET_VCPU_MMAP_SIZE, NULL);
  kvm->gMaxSlots = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_NR_MEMSLOTS);
  kvm->hasMultiAddressSpace = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_MULTI_ADDRESS_SPACE);

  int fd;
  do {
    fd = ioctl(kvm_open, KVM_CREATE_VM, KVM_VM_TYPE_ARM_IPA_SIZE(0));
  } while (fd == -1 && errno == EINTR); // a signal to this thread, which another part of the process may use
  if (fd == -1) {
    fprintf(stderr, "createVM failed\n");
    abort();
    return 0;
  }
  kvm->gKvmFd = fd;
  close(kvm_open);
  //  printf("initVM fd=%d, gRunSize=0x%x, gMaxSlots=0x%x, hasMultiAddressSpace=%d, has32Bit=%d, gHasPmuV3=%d\n", fd, gRunSize, gMaxSlots, hasMultiAddressSpace, has32Bit, gHasPmuV3);
  //  printf("initVM HV_REG_X0=0x%llx, HV_REG_X1=0x%llx, HV_REG_PC=0x%llx, gKvmFd=%d\n", HV_REG_X0, HV_REG_X1, HV_REG_PC, gKvmFd);
  //kvm initialize end//


  kvm->is64Bit = is64Bit == JNI_TRUE;
  kvm->num_page_table_entries = 1ULL << (PAGE_TABLE_ADDRESS_SPACE_BITS - PAGE_BITS);
  size_t size = kvm->num_page_table_entries * sizeof(void*);
  kvm->page_table = (void **)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if(kvm->page_table == MAP_FAILED) {
    fprintf(stderr, "createVM mmap failed[%s->%s:%d] size=0x%zx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, size, errno, strerror(errno));
    abort();
    return 0;
  }
  // The few entries used are far apart: each would take 2M of memory. Kernels may not know it.
  madvise(kvm->page_table, size, MADV_NOHUGEPAGE);
  size = kvm->num_page_table_entries * sizeof(uint32_t);
  kvm->page_aliases = (uint32_t *)mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if(kvm->page_aliases == MAP_FAILED) {
    fprintf(stderr, "createVM mmap failed[%s->%s:%d] size=0x%zx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, size, errno, strerror(errno));
    abort();
    return 0;
  }
  madvise(kvm->page_aliases, size, MADV_NOHUGEPAGE);
  kvm->cpu = create_kvm_cpu(kvm);
  if(!kvm->is64Bit) {
    // EL1 stays AArch64, so 32-bit code runs at EL0 only, which KVM_CAP_ARM_EL1_32BIT does not tell: the Cortex-A76
    // of a Raspberry Pi 5 runs it there, with no AArch32 EL1
    uint64_t pfr0 = 0;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(kvm->cpu, HV_SYS_REG_ID_AA64PFR0_EL1, &pfr0));
    if((pfr0 & 0xf) != 2) { // EL0: AArch64 and AArch32
      char msg[128];
      snprintf(msg, sizeof(msg), "KVM runs no 32-bit code on this host, whose EL0 is not AArch32: ID_AA64PFR0_EL1=0x%llx", pfr0);
      Java_com_github_unidbg_arm_backend_kvm_Kvm_nativeDestroy(env, clazz, (jlong) kvm);
      (*env)->ThrowNew(env, cKvmException, msg);
      return 0;
    }
  }
  return (jlong) kvm;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    nativeDestroy
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_nativeDestroy
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  munmap(kvm->cpu->run, kvm->gRunSize);
  close(kvm->cpu->fd);
  free(kvm->cpu);

  uint64_t idx;
  for(idx = next_page(kvm, 0); idx < kvm->num_page_table_entries; idx = next_page(kvm, idx)) {
    uint64_t run = 1;
    while(idx + run < kvm->num_page_table_entries && kvm->page_table[idx + run] != NULL) {
      run++;
    }
    remove_pages(kvm, idx, run);
    idx += run;
  }
  if(kvm->callback) {
    (*env)->DeleteGlobalRef(env, kvm->callback);
  }
  if(munmap(kvm->page_table, kvm->num_page_table_entries * sizeof(void*)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_table=%p, errno=%d\n", __FILE__, __func__, __LINE__, kvm->page_table, errno);
  }
  if(munmap(kvm->page_aliases, kvm->num_page_table_entries * sizeof(uint32_t)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_aliases=%p, errno=%d\n", __FILE__, __func__, __LINE__, kvm->page_aliases, errno);
  }
  int kvmFd = kvm->gKvmFd;
  free(kvm->borrowed);
  free(kvm);
  close(kvmFd);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    remove_user_memory_region
 * Signature: (JIJJJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_remove_1user_1memory_1region
  (JNIEnv *env, jclass clazz, jlong handle, jint slot, jlong guest_phys_addr, jlong memory_size, jlong userspace_addr, jlong vaddr_off) {

  t_kvm kvm = (t_kvm) handle;
  uint64_t first = (guest_phys_addr + vaddr_off) >> PAGE_BITS;
  uint64_t count = memory_size >> PAGE_BITS;
  if(!pages_mapped(kvm, first, count, true)) {
    fprintf(stderr, "mem_unmap failed[%s->%s:%d]: address=0x%llx, size=0x%llx, a page is not mapped\n", __FILE__, __func__, __LINE__, (unsigned long long) (guest_phys_addr + vaddr_off), (unsigned long long) memory_size);
    return 3;
  }

  struct kvm_userspace_memory_region region = {
    .slot = slot,
    .flags = 0,
    .guest_phys_addr = guest_phys_addr,
    .memory_size = 0,
    .userspace_addr = userspace_addr,
  };
  if (ioctl(kvm->gKvmFd, KVM_SET_USER_MEMORY_REGION, &region) == -1) {
    fprintf(stderr, "set_user_memory_region failed userspace_addr=0x%llx, guest_phys_addr=0x%lx\n", userspace_addr, guest_phys_addr);
    return 2;
  }

  remove_pages(kvm, first, count);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_user_memory_region
 * Signature: (JIJJJ)J
 *
 * userspace_addr is 0 for new memory, or where the host has it: a part of what a region had before, whose pages are in the
 * page table already, or memory that Java keeps.
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1user_1memory_1region
  (JNIEnv *env, jclass clazz, jlong handle, jint slot, jlong guest_phys_addr, jlong memory_size, jlong userspace_addr) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t first = guest_phys_addr >> PAGE_BITS;
  uint64_t count = memory_size >> PAGE_BITS;
  bool known = userspace_addr != 0 && get_physical_page(kvm, guest_phys_addr) == (char *) userspace_addr;
  if(!known && !pages_mapped(kvm, first, count, false)) {
    fprintf(stderr, "set_user_memory_region failed[%s->%s:%d]: guest_phys_addr=0x%llx, memory_size=0x%llx, a page is mapped or past the page table\n", __FILE__, __func__, __LINE__, (unsigned long long) guest_phys_addr, (unsigned long long) memory_size);
    return 0L;
  }

  char *start_addr = (char *) userspace_addr;
  if(start_addr == NULL) {
    start_addr = (char *) mmap(NULL, memory_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if(start_addr == MAP_FAILED) {
      char msg[256];
      snprintf(msg, sizeof(msg), "mmap failed[%s->%s:%d]: memory_size=0x%llx, errno=%d, msg=%s", __FILE__, __func__, __LINE__, (unsigned long long)memory_size, errno, strerror(errno));
      (*env)->ThrowNew(env, cKvmException, msg);
      return 0L;
    }
  }

//  printf("set_user_memory_region slot=%d, guest_phys_addr=0x%lx, memory_size=0x%lx, userspace_addr=0x%lx, addr=%p\n", slot, guest_phys_addr, memory_size, userspace_addr, start_addr);

  if(guest_phys_addr <= MMIO_TRAP_ADDRESS && guest_phys_addr + memory_size > MMIO_TRAP_ADDRESS) {
    char msg[256];
    snprintf(msg, sizeof(msg), "set_user_memory_region MMIO conflict: slot=%d, guest_phys_addr=0x%lx, memory_size=0x%lx", slot, (unsigned long)guest_phys_addr, (unsigned long)memory_size);
    if(userspace_addr == 0) {
      munmap(start_addr, memory_size);
    }
    (*env)->ThrowNew(env, cKvmException, msg);
    return 0L;
  }

  struct kvm_userspace_memory_region region = {
    .slot = slot,
    .flags = 0,
    .guest_phys_addr = guest_phys_addr,
    .memory_size = memory_size,
    .userspace_addr = (uint64_t)start_addr,
  };
  if (ioctl(kvm->gKvmFd, KVM_SET_USER_MEMORY_REGION, &region) == -1) {
    char msg[256];
    snprintf(msg, sizeof(msg), "set_user_memory_region ioctl failed: start_addr=%p, guest_phys_addr=0x%lx, errno=%d, msg=%s", start_addr, (unsigned long)guest_phys_addr, errno, strerror(errno));
    if(userspace_addr == 0) {
      munmap(start_addr, memory_size);
    }
    (*env)->ThrowNew(env, cKvmException, msg);
    return 0L;
  }
//  printf("set_user_memory_region slot=0x%x, guest_phys_addr=0x%llx, memory_size=0x%llx, userspace_addr=%p\n", slot, guest_phys_addr, memory_size, start_addr);

  if(known) {
    return userspace_addr;
  }
  if(userspace_addr != 0) {
    kvm->borrowed = (t_host_range) realloc(kvm->borrowed, (kvm->num_borrowed + 1) * sizeof(struct host_range));
    kvm->borrowed[kvm->num_borrowed++] = (struct host_range) {start_addr, start_addr + memory_size};
  }

  uint64_t i;
  for(i = 0; i < count; i++) {
    kvm->page_table[first + i] = &start_addr[i * KVM_PAGE_SIZE];
    kvm->table_used[(first + i) >> TABLE_PART_BITS] = true;
  }
  kvm->mapped_pages += count;

  return (jlong) start_addr;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_cpacr_el1
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1cpacr_1el1
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  uint64_t cpacr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_CPACR_EL1, &cpacr));
  return cpacr;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_cpacr_el1
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1cpacr_1el1
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CPACR_EL1, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_fpexc
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1fpexc
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_FPEXC32_EL2, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_sp64
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1sp64
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SP_EL0, value));
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    saved[CONTROL_SNAPSHOT_SP] = value;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_sp64
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1sp64
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    return saved[CONTROL_SNAPSHOT_SP];
  }
  uint64_t sp = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(kvm->cpu, HV_SYS_REG_SP_EL0, &sp));
  return sp;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_pc64
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1pc64
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    return saved[CONTROL_ELR];
  }
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(kvm->cpu, HV_SYS_REG_ELR_EL1, &pc));
  return pc;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_pc64
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1pc64
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  // In a trap the pc EL0 returns to, as reg_read_pc64 reads it
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ELR_EL1, value));
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    saved[CONTROL_ELR] = value;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_nzcv
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    return saved[CONTROL_SPSR];
  }
  uint64_t cpsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(kvm->cpu, HV_SYS_REG_SPSR_EL1, &cpsr));
  return cpsr;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_tpidr_el0
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1tpidr_1el0
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TPIDR_EL0, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_tpidr_el0
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1tpidr_1el0
  (JNIEnv *env, jclass clazz, jlong handle) {
  uint64_t value = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(((t_kvm) handle)->cpu, HV_SYS_REG_TPIDR_EL0, &value));
  return value;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_fp_status
 * Signature: (JZJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1fp_1status
  (JNIEnv *env, jclass clazz, jlong handle, jboolean control, jlong value) {
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(((t_kvm) handle)->cpu, control ? HV_REG_FPCR : HV_REG_FPSR, value));
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_fp_status
 * Signature: (JZ)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1fp_1status
  (JNIEnv *env, jclass clazz, jlong handle, jboolean control) {
  uint64_t value = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(((t_kvm) handle)->cpu, control ? HV_REG_FPCR : HV_REG_FPSR, &value));
  return value;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_nzcv
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, value));
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    saved[CONTROL_SPSR] = value;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    install_vectors
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_install_1vectors
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  size_t size = __stop_kvm_el1 - __start_kvm_el1;
  if(&kvm_vectors[0] != &__start_kvm_el1[0] || size > EL1_CODE_SIZE) {
    char msg[128];
    snprintf(msg, sizeof(msg), "The code of EL1 is not as it was linked: vectors at %td, size=0x%zx", kvm_vectors - __start_kvm_el1, size);
    (*env)->ThrowNew(env, cKvmException, msg);
    return;
  }
  memcpy(get_memory_page(kvm, REG_VBAR_EL1), __start_kvm_el1, size);
  optional_create_boxes(aes_boxes(kvm));
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    memory_buffer
 * Signature: (JJI)Ljava/nio/ByteBuffer;
 */
JNIEXPORT jobject JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_memory_1buffer
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  return (*env)->NewDirectByteBuffer(env, get_memory_page((t_kvm) handle, address), size);
}

static void set_spsr_ss(t_kvm kvm, bool on) {
  uint64_t *saved = snapshot(kvm);
  uint64_t spsr = 0;
  if(saved) {
    spsr = saved[CONTROL_SPSR];
  } else {
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(kvm->cpu, HV_SYS_REG_SPSR_EL1, &spsr));
  }
  spsr = on ? spsr | DBG_SPSR_SS : spsr & ~(uint64_t) DBG_SPSR_SS;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(kvm->cpu, HV_SYS_REG_SPSR_EL1, spsr));
  if(saved) {
    saved[CONTROL_SPSR] = spsr;
  }
}

/*
 * Sets the bits of kvm->mdscr and writes it to MDSCR_EL1 when it changed. While an instruction steps over the
 * watchpoints, with them off and the software step on, the step exception after it restores the value saved for it:
 * that is what changes then.
 */
static void set_mdscr(t_kvm kvm, uint64_t bits, bool on) {
  uint64_t mdscr = on ? kvm->mdscr | bits : kvm->mdscr & ~bits;
  if(mdscr == kvm->mdscr) {
    return;
  }
  kvm->mdscr = mdscr;
  uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
  control[CONTROL_MDSCR] = mdscr;
  if(control[CONTROL_STEP_OVER]) {
    control[CONTROL_STEP_OVER_MDSCR] = mdscr;
  } else {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(kvm->cpu, HV_SYS_REG_MDSCR_EL1, mdscr));
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_stepping
 * Signature: (JZ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1stepping
  (JNIEnv *env, jclass clazz, jlong handle, jboolean on) {
  set_mdscr((t_kvm) handle, DBG_MDSCR_SS, on);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_watching
 * Signature: (JZ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1watching
  (JNIEnv *env, jclass clazz, jlong handle, jboolean on) {
  set_mdscr((t_kvm) handle, DBG_MDSCR_MDE, on);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    getWRPs
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_getWRPs
  (JNIEnv *env, jclass clazz, jlong handle) {
  uint64_t dfr0 = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(((t_kvm) handle)->cpu, HV_SYS_REG_ID_AA64DFR0_EL1, &dfr0));
  return (jint) ((dfr0 >> 20) & 0xf) + 1;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_watchpoint
 * Signature: (JIJJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1watchpoint
  (JNIEnv *env, jclass clazz, jlong handle, jint n, jlong dbgwvr, jlong dbgwcr) {
  t_kvm kvm = (t_kvm) handle;
  // EL1 loads it, with those before it, see vectors.S
  uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
  control[CONTROL_WATCHPOINT + n * 2] = dbgwvr;
  control[CONTROL_WATCHPOINT + n * 2 + 1] = dbgwcr;
  if(control[CONTROL_WATCHPOINTS] < (uint64_t) n + 1) {
    control[CONTROL_WATCHPOINTS] = n + 1;
  }
  kvm->watchpoints_stale = true;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    step_over
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_step_1over
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
  control[CONTROL_STEP_OVER] = 2;
  control[CONTROL_STEP_OVER_MDSCR] = kvm->mdscr;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(kvm->cpu, HV_SYS_REG_MDSCR_EL1, (kvm->mdscr & ~(uint64_t) DBG_MDSCR_MDE) | DBG_MDSCR_SS));
  set_spsr_ss(kvm, true);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    getZeroBlockSize
 * Signature: ()I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_getZeroBlockSize
  (JNIEnv *env, jclass clazz) {
  uint64_t dczid;
  __asm__ volatile("mrs %0, dczid_el0" : "=r"(dczid));
  return 4 << (dczid & 0xf);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_spsr_ss
 * Signature: (JZ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1spsr_1ss
  (JNIEnv *env, jclass clazz, jlong handle, jboolean on) {
  set_spsr_ss((t_kvm) handle, on);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    invalidate_code
 * Signature: (JJI)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_invalidate_1code
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  t_kvm kvm = (t_kvm) handle;
  for(uint64_t vaddr = address; vaddr < (uint64_t) address + size;) {
    uint64_t end = (vaddr & ~KVM_PAGE_MASK) + KVM_PAGE_SIZE;
    if(end > (uint64_t) address + size) {
      end = address + size;
    }
    char *page = get_memory_page(kvm, vaddr);
    if(page != NULL) { // No code to drop in a page not mapped
      __builtin___clear_cache(page + (vaddr & KVM_PAGE_MASK), page + (vaddr & KVM_PAGE_MASK) + (end - vaddr));
    }
    vaddr = end;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_kernel_pages
 * Signature: (JJLjava/nio/ByteBuffer;)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1kernel_1pages
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jobject memory) {
  t_kvm kvm = (t_kvm) handle;
  kvm->kernel_pages = (uint64_t) address;
  kvm->kernel_pages_size = (uint64_t) (*env)->GetDirectBufferCapacity(env, memory);
  kvm->kernel_memory = (const char *) (*env)->GetDirectBufferAddress(env, memory);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    invalidate_tlb
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_invalidate_1tlb
  (JNIEnv *env, jclass clazz, jlong handle) {
  ((t_kvm) handle)->tlb_stale = true;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_set_tpidrro_el0
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1tpidrro_1el0
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TPIDRRO_EL0, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_tpidrro_el0
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1tpidrro_1el0
  (JNIEnv *env, jclass clazz, jlong handle) {
  uint64_t value = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(((t_kvm) handle)->cpu, HV_SYS_REG_TPIDRRO_EL0, &value));
  return value;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_physical_address
 * Signature: (JJJJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1physical_1address
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size, jlong physical_address) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t first = (uint64_t) address >> PAGE_BITS;
  uint64_t first_physical = (uint64_t) physical_address >> PAGE_BITS;
  uint64_t count = (uint64_t) size >> PAGE_BITS;
  uint64_t i;
  for(i = 0; i < count; i++) {
    kvm->page_aliases[first + i] = (first + i) ^ (first_physical + i);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    host_write
 * Signature: (JJ[B)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_host_1write
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jbyteArray bytes) {
  char *page = get_physical_page((t_kvm) handle, address);
  (*env)->GetByteArrayRegion(env, bytes, 0, (*env)->GetArrayLength(env, bytes), (jbyte *) &page[address & KVM_PAGE_MASK]);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    mem_write
 * Signature: (JJ[B)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_mem_1write
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jbyteArray bytes) {
  jsize size = (*env)->GetArrayLength(env, bytes);
  jbyte *data = (*env)->GetByteArrayElements(env, bytes, NULL);
  t_kvm kvm = (t_kvm) handle;
  char *src = (char *)data;
  uint64_t vaddr_end = address + size;
  uint64_t vaddr = address & ~KVM_PAGE_MASK;
  for(; vaddr < vaddr_end; vaddr += KVM_PAGE_SIZE) {
    uint64_t start = vaddr < address ? address - vaddr : 0;
    uint64_t end = vaddr + KVM_PAGE_SIZE <= vaddr_end ? KVM_PAGE_SIZE : (vaddr_end - vaddr);
    uint64_t len = end - start;
    char *addr = get_memory_page(kvm, vaddr);
    if(addr == NULL) {
      char msg[256];
      snprintf(msg, sizeof(msg), "mem_write failed[%s->%s:%d]: vaddr=%p, address=%p, size=%d", __FILE__, __func__, __LINE__, (void*)vaddr, (void*)address, size);
      (*env)->ReleaseByteArrayElements(env, bytes, data, JNI_ABORT);
      (*env)->ThrowNew(env, cKvmException, msg);
      return 1;
    }
    char *dest = &addr[start];
//    printf("mem_write address=%p, vaddr=%p, start=%ld, len=%ld, addr=%p, dest=%p\n", (void*)address, (void*)vaddr, start, len, addr, dest);
    memcpy(dest, src, len);
    src += len;
  }
  (*env)->ReleaseByteArrayElements(env, bytes, data, JNI_ABORT);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    mem_read
 * Signature: (JJI)[B
 */
JNIEXPORT jbyteArray JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_mem_1read
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  t_kvm kvm = (t_kvm) handle;
  jbyteArray bytes = (*env)->NewByteArray(env, size);
  uint64_t dest = 0;
  uint64_t vaddr_end = address + size;
  uint64_t vaddr = address & ~KVM_PAGE_MASK;
  for(; vaddr < vaddr_end; vaddr += KVM_PAGE_SIZE) {
    uint64_t start = vaddr < address ? address - vaddr : 0;
    uint64_t end = vaddr + KVM_PAGE_SIZE <= vaddr_end ? KVM_PAGE_SIZE : (vaddr_end - vaddr);
    uint64_t len = end - start;
    char *addr = get_memory_page(kvm, vaddr);
    if(addr == NULL) {
      char msg[256];
      snprintf(msg, sizeof(msg), "mem_read failed[%s->%s:%d]: vaddr=%p, address=%p, size=%d", __FILE__, __func__, __LINE__, (void*)vaddr, (void*)address, size);
      (*env)->DeleteLocalRef(env, bytes);
      (*env)->ThrowNew(env, cKvmException, msg);
      return NULL;
    }
    jbyte *src = (jbyte *)&addr[start];
    (*env)->SetByteArrayRegion(env, bytes, dest, len, src);
    dest += len;
  }
  return bytes;
}

static hv_reg_t gprs[] = {
  HV_REG_X0,
  HV_REG_X1,
  HV_REG_X2,
  HV_REG_X3,
  HV_REG_X4,
  HV_REG_X5,
  HV_REG_X6,
  HV_REG_X7,
  HV_REG_X8,
  HV_REG_X9,
  HV_REG_X10,
  HV_REG_X11,
  HV_REG_X12,
  HV_REG_X13,
  HV_REG_X14,
  HV_REG_X15,
  HV_REG_X16,
  HV_REG_X17,
  HV_REG_X18,
  HV_REG_X19,
  HV_REG_X20,
  HV_REG_X21,
  HV_REG_X22,
  HV_REG_X23,
  HV_REG_X24,
  HV_REG_X25,
  HV_REG_X26,
  HV_REG_X27,
  HV_REG_X28,
  HV_REG_X29,
  HV_REG_X30,
};
static hv_simd_fp_reg_t fgprs[] = {
  HV_SIMD_FP_REG_Q0,
  HV_SIMD_FP_REG_Q1,
  HV_SIMD_FP_REG_Q2,
  HV_SIMD_FP_REG_Q3,
  HV_SIMD_FP_REG_Q4,
  HV_SIMD_FP_REG_Q5,
  HV_SIMD_FP_REG_Q6,
  HV_SIMD_FP_REG_Q7,
  HV_SIMD_FP_REG_Q8,
  HV_SIMD_FP_REG_Q9,
  HV_SIMD_FP_REG_Q10,
  HV_SIMD_FP_REG_Q11,
  HV_SIMD_FP_REG_Q12,
  HV_SIMD_FP_REG_Q13,
  HV_SIMD_FP_REG_Q14,
  HV_SIMD_FP_REG_Q15,
  HV_SIMD_FP_REG_Q16,
  HV_SIMD_FP_REG_Q17,
  HV_SIMD_FP_REG_Q18,
  HV_SIMD_FP_REG_Q19,
  HV_SIMD_FP_REG_Q20,
  HV_SIMD_FP_REG_Q21,
  HV_SIMD_FP_REG_Q22,
  HV_SIMD_FP_REG_Q23,
  HV_SIMD_FP_REG_Q24,
  HV_SIMD_FP_REG_Q25,
  HV_SIMD_FP_REG_Q26,
  HV_SIMD_FP_REG_Q27,
  HV_SIMD_FP_REG_Q28,
  HV_SIMD_FP_REG_Q29,
  HV_SIMD_FP_REG_Q30,
  HV_SIMD_FP_REG_Q31
};

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_write
 * Signature: (JIJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1write
  (JNIEnv *env, jclass clazz, jlong handle, jint index, jlong value) {
  if(index < 0 || index > 30) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_write invalid index: %d", index);
    (*env)->ThrowNew(env, cKvmException, msg);
    return -1;
  }
  t_kvm kvm = (t_kvm) handle;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, gprs[index], value));
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    saved[CONTROL_SNAPSHOT + index] = value;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read
 * Signature: (JI)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read
  (JNIEnv *env, jclass clazz, jlong handle, jint index) {
  if(index < 0 || index > 30) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_read invalid index: %d", index);
    (*env)->ThrowNew(env, cKvmException, msg);
    return -1;
  }
  t_kvm kvm = (t_kvm) handle;
  uint64_t *saved = snapshot(kvm);
  if(saved) {
    return saved[CONTROL_SNAPSHOT + index];
  }
  uint64_t value = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, gprs[index], &value));
  return value;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_vector
 * Signature: (JI)[B
 */
JNIEXPORT jbyteArray JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1vector
  (JNIEnv *env, jclass clazz, jlong handle, jint index) {
  if(index < 0 || index > 31) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_read_vector invalid index: %d", index);
    (*env)->ThrowNew(env, cKvmException, msg);
    return NULL;
  }
  t_kvm kvm = (t_kvm) handle;
  hv_simd_fp_uchar16_t value = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_simd_fp_reg(kvm->cpu, fgprs[index], &value));
  jbyteArray bytes = (*env)->NewByteArray(env, sizeof(value));
  (*env)->SetByteArrayRegion(env, bytes, 0, sizeof(value), (const jbyte *) &value);
  return bytes;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_write_vector
 * Signature: (JI[B)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1write_1vector
  (JNIEnv *env, jclass clazz, jlong handle, jint index, jbyteArray vector) {
  hv_simd_fp_uchar16_t value = 0;
  if(index < 0 || index > 31 || (*env)->GetArrayLength(env, vector) != sizeof(value)) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_write_vector invalid index or size: index=%d, size=%d", index, (*env)->GetArrayLength(env, vector));
    (*env)->ThrowNew(env, cKvmException, msg);
    return;
  }
  t_kvm kvm = (t_kvm) handle;
  (*env)->GetByteArrayRegion(env, vector, 0, sizeof(value), (jbyte *) &value);
  HYP_ASSERT_SUCCESS(hv_vcpu_set_simd_fp_reg(kvm->cpu, fgprs[index], value));
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    run_vector
 * Signature: (JI)Z
 */
JNIEXPORT jboolean JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_run_1vector
  (JNIEnv *env, jclass clazz, jlong handle, jint insn) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  uint64_t *saved = snapshot(kvm); // of the trap of this instruction
  int rd = insn & 0x1f;
  t_optional_state state;
  uint32_t used = optional_vectors((uint32_t) insn);
  for(int i = 0; i < 32; i++) {
    if(used >> i & 1) {
      HYP_ASSERT_SUCCESS(hv_vcpu_get_simd_fp_reg(cpu, fgprs[i], (hv_simd_fp_uchar16_t *) &state.v[i]));
    }
  }
  t_vector vector = state.v[rd];
  if(!optional_crypto((uint32_t) insn, state.v, aes_boxes(kvm))) {
    uint64_t fpcr = 0;
    uint64_t fpsr = 0;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_FPCR, &fpcr));
    HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_FPSR, &fpsr));
    memcpy(state.x, saved + CONTROL_SNAPSHOT, 31 * sizeof(uint64_t));
    state.x[31] = 0;
    uint64_t pstate = saved[CONTROL_SPSR];
    state.nzcv = (uint32_t) pstate & 0xf0000000;
    state.fpcr = (uint32_t) fpcr;
    state.fpsr = (uint32_t) fpsr;
    if(!optional_float((uint32_t) insn, &state)) {
      return JNI_FALSE;
    }
    if(state.fpsr != fpsr) {
      HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_FPSR, state.fpsr));
    }
    if(state.nzcv != (pstate & 0xf0000000)) {
      saved[CONTROL_SPSR] = (pstate & ~0xf0000000ULL) | state.nzcv;
      HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, saved[CONTROL_SPSR]));
    }
    if(rd != 31 && state.x[rd] != saved[CONTROL_SNAPSHOT + rd]) {
      saved[CONTROL_SNAPSHOT + rd] = state.x[rd];
      HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, gprs[rd], state.x[rd]));
    }
  }
  if(memcmp(&vector, &state.v[rd], sizeof(vector))) {
    hv_simd_fp_uchar16_t value = 0;
    memcpy(&value, &state.v[rd], sizeof(value));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_simd_fp_reg(cpu, fgprs[rd], value));
  }
  return JNI_TRUE;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    run_load_store
 * Signature: (JIJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_run_1load_1store
  (JNIEnv *env, jclass clazz, jlong handle, jint insn, jlong address) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t *saved = snapshot(kvm); // of the trap of this instruction
  uint64_t x[31];
  memcpy(x, saved + CONTROL_SNAPSHOT, sizeof(x));
  optional_load_store((uint32_t) insn, x, get_memory_page(kvm, address) + (address & KVM_PAGE_MASK));
  for(int i = 0; i < 31; i++) {
    if(x[i] != saved[CONTROL_SNAPSHOT + i]) {
      HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, gprs[i], x[i]));
      saved[CONTROL_SNAPSHOT + i] = x[i];
    }
  }
}

/*
 * A load from the pages of set_kernel_pages, which the guest cannot map: they are in the TTBR1_EL1 half, which
 * TCR_EL1.EPD1 turns off, so it faults with a translation fault at level 0. A kernel that sets HCR_EL2.DC, as the one
 * patched for unidbg did, turns stage 1 off instead: the load faults with an address size fault at level 0, as the
 * address is wider than the IPA. Gives its register the value and goes on after it. False with an exception thrown for
 * an instruction not known yet.
 */
static bool kernel_pages_read(JNIEnv *env, t_kvm kvm, t_kvm_cpu cpu, uint64_t elr, uint64_t far) {
  uint32_t insn = *(uint32_t *) (get_memory_page(kvm, elr) + (elr & KVM_PAGE_MASK));
  uint64_t offset = far - kvm->kernel_pages;
  size_t size = 1ULL << (insn >> 30);
  // LDRB, LDRH or LDR of a general register, unsigned offset: size 111 0 01 01 imm12 Rn Rt
  // LDUR of 64 bits: 11 111 0 00 01 0 imm9 00 Rn Rt, which malloc of iOS 8 and 9 has
  bool known = (insn & 0x3fc00000) == 0x39400000 || (insn & 0xffe00c00) == 0xf8400000;
  if(!known || offset + size > kvm->kernel_pages_size) {
    char msg[192];
    snprintf(msg, sizeof(msg), "Read of a page of the kernel by an instruction not decoded yet: pc=0x%llx, address=0x%llx, insn=0x%08x", elr, far, insn);
    (*env)->ThrowNew(env, cKvmException, msg);
    return false;
  }
  int rt = (int) (insn & 0x1f);
  uint64_t *saved = snapshot(kvm);
  if(rt != 31) { // the zero register keeps nothing
    uint64_t value = 0;
    memcpy(&value, kvm->kernel_memory + offset, size);
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, gprs[rt], value));
    if(saved) {
      saved[CONTROL_SNAPSHOT + rt] = value;
    }
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ELR_EL1, elr + 4));
  if(saved) {
    saved[CONTROL_ELR] = elr + 4;
  }
  if(kvm->mdscr & DBG_MDSCR_SS) { // the step exception of the next instruction comes first
    set_spsr_ss(kvm, false);
  }
  return true;
}

/*
 * Completes the MMIO of the last exit, the trap's store, without running the guest, as immediate_exit lets: emu_start
 * then starts where it is told, with nothing left from the last run.
 */
static void complete_mmio(t_kvm_cpu cpu) {
  struct kvm_run *run = cpu->run;
  run->immediate_exit = 1;
  int ret = ioctl(cpu->fd, KVM_RUN, NULL);
  int code = errno;
  run->immediate_exit = 0;
  if(ret != -1 || code != EINTR) {
    fprintf(stderr, "KVM_RUN with immediate_exit did not return EINTR: ret=%d, err=%s(%d)\n", ret, strerror(code), code);
    abort();
  }
  cpu->mmio_pending = false;
}

/*
 * Has EL1 do what Java asked of it before EL0 goes on, as the control page says: invalidate the TLB, after Java unmapped
 * a page or changed its permissions, and load the watchpoints, see set_watchpoint. In a trap the code after the store
 * does it. Otherwise, from emu_start, EL1 runs the stub at SYNC_STUB_ADDRESS, whose ERET goes where ELR_EL1 and
 * SPSR_EL1 say: where it starts.
 */
static void sync_el1(t_kvm kvm, t_kvm_cpu cpu) {
  if(kvm->tlb_stale) {
    kvm->tlb_stale = false;
    ((uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS))[CONTROL_TLBI] = 1;
  }
  kvm->watchpoints_stale = false;
  if(cpu->mmio_pending) {
    return;
  }
  uint64_t pstate = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_CPSR, &pstate));
  if((pstate & PSR_MODE_MASK) != PSR_MODE_EL0t) { // in a trap that suspend_run has completed
    return;
  }
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ELR_EL1, pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, pstate));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_CPSR, PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT | PSR_MODE_EL1h));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_PC, SYNC_STUB_ADDRESS));
}

/*
 * The signal that has KVM_RUN return for emu_interrupt, which nothing else in the process handles.
 */
static int kick_signal = 0;

static void on_kick(int signal) {
}

static void install_kick() {
  int signal;
  for(signal = SIGRTMAX; signal >= SIGRTMIN; signal--) {
    struct sigaction action;
    if(sigaction(signal, NULL, &action) == 0 && !(action.sa_flags & SA_SIGINFO) && action.sa_handler == SIG_DFL) {
      memset(&action, 0, sizeof(action));
      action.sa_handler = on_kick;
      action.sa_flags = SA_RESTART; // for what the thread does when the signal comes late
      sigaction(signal, &action, NULL);
      kick_signal = signal;
      return;
    }
  }
  fprintf(stderr, "No real-time signal is left to interrupt KVM_RUN with.\n");
  abort();
}

/*
 * KVM_RUN, which emu_interrupt has return before the guest runs or while it does. False with errno set.
 */
static bool run_guest(t_kvm_cpu cpu) {
  __atomic_store_n(&cpu->in_guest, true, __ATOMIC_SEQ_CST);
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  int ret = ioctl(cpu->fd, KVM_RUN, NULL);
  int code = errno;
  __atomic_store_n(&cpu->in_guest, false, __ATOMIC_SEQ_CST);
  // This run completed what the last exit left
  cpu->mmio_pending = false;
  errno = code;
  return ret != -1;
}

static bool interrupt_requested(t_kvm kvm) {
  return __atomic_load_n(&kvm->interrupt_request, __ATOMIC_SEQ_CST);
}

static void clear_interrupt(t_kvm kvm) {
  __atomic_store_n(&kvm->interrupt_request, false, __ATOMIC_SEQ_CST);
  kvm->cpu->run->immediate_exit = 0;
  ((uint32_t *) get_memory_page(kvm, CONTROL_ADDRESS))[CONTROL_INTERRUPT] = 0;
}

/*
 * Whether the code can leave for an emu_interrupt before the instruction EL0 is to run next, with nothing of it done yet.
 * While it runs by steps the hooks of that instruction may have been called, and while it steps over the watchpoints they
 * have: the next step exception leaves then.
 */
static bool can_leave(t_kvm kvm) {
  uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
  if((kvm->mdscr & DBG_MDSCR_SS) || control[CONTROL_STEP_OVER]) {
    ((uint32_t *) control)[CONTROL_INTERRUPT] = 1;
    return false;
  }
  return true;
}

/*
 * As can_leave, where a signal took the vCPU out of the guest. EL1 has the registers of EL0 in part: it leaves by itself,
 * unless it was about to return to EL0 and has looked at CONTROL_INTERRUPT already. That is finished here. ELR_EL1 and SPSR_EL1
 * hold the pc and pstate of EL0 after, as they do in a trap.
 */
static bool can_leave_guest(t_kvm kvm, t_kvm_cpu cpu) {
  if(!can_leave(kvm)) {
    return false;
  }
  uint64_t pstate = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_CPSR, &pstate));
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc));
  if((pstate & PSR_MODE_MASK) != PSR_MODE_EL0t) {
    uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
    if(pc - (REG_VBAR_EL1 + (kvm_leaving - kvm_vectors)) >= (uint64_t) (kvm_left - kvm_leaving)) {
      ((uint32_t *) control)[CONTROL_INTERRUPT] = 1;
      return false;
    }
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &pc));
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, &pstate));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_X0, control[0]));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_X1, control[1]));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_PC, pc));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_CPSR, pstate));
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ELR_EL1, pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, pstate));
  ((uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS))[CONTROL_SNAPSHOT_VALID] = 0; // of the last trap
  return true;
}

/*
 * The steps recorded, which ran before the exception the guest left for: the hooks see them first. False when one threw.
 */
static bool drain_ring(JNIEnv *env, t_kvm kvm) {
  uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
  uint64_t cur = control[CONTROL_RING_CUR];
  if(cur > STEP_RING_ADDRESS) {
    control[CONTROL_RING_CUR] = STEP_RING_ADDRESS;
    (*env)->CallVoidMethod(env, kvm->callback, onSteps, (jint) ((cur - STEP_RING_ADDRESS) / STEP_RECORD_SIZE));
    return !(*env)->ExceptionCheck(env);
  }
  return true;
}

static int cpu_loop(JNIEnv *env, t_kvm kvm, t_kvm_cpu cpu) {
  kvm->stop_request = false;
  clear_interrupt(kvm); // one that came too late for the last run

  uint64_t pc = 0;
  uint64_t cpsr = 0;
  char msg[256];
  // The vector table's entry for the synchronous exceptions of EL0, the only ones it takes
  uint64_t synchronous = kvm->is64Bit ? 0x400 : 0x600;
  while(true) {
    if(kvm->tlb_stale || kvm->watchpoints_stale) {
      sync_el1(kvm, cpu);
    }
    if (!run_guest(cpu)) {
      int code = errno;
      if(code == EINTR) { // a signal, that of emu_interrupt or any other
        cpu->run->immediate_exit = 0;
        if(interrupt_requested(kvm) && can_leave_guest(kvm, cpu)) {
          clear_interrupt(kvm);
          return drain_ring(env, kvm) ? com_github_unidbg_arm_backend_kvm_Kvm_INTERRUPTED : -1;
        }
        continue;
      }
      HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc));
      HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_CPSR, &cpsr));
      snprintf(msg, sizeof(msg), "KVM_RUN failed: reason=%d, cpsr=0x%llx, pc=0x%llx, err=%s(%d)", cpu->run->exit_reason, (unsigned long long) cpsr, (unsigned long long) pc, strerror(code), code);
      (*env)->ThrowNew(env, cKvmException, msg);
      return -1;
    }

    switch(cpu->run->exit_reason) {
      case KVM_EXIT_MMIO: {
        // Only the trap's store, which the vector table makes below SP_EL1: stage 1 maps no other page without a region
        if(cpu->run->mmio.phys_addr != MMIO_TRAP_ADDRESS) {
          HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc));
          snprintf(msg, sizeof(msg), "MMIO outside the trap: address=0x%llx, len=%u, write=%d, pc=0x%llx", (unsigned long long) cpu->run->mmio.phys_addr, cpu->run->mmio.len, cpu->run->mmio.is_write, (unsigned long long) pc);
          (*env)->ThrowNew(env, cKvmException, msg);
          return -1;
        }
        cpu->mmio_pending = true;
        // What the vector table saved, which spares a KVM_GET_ONE_REG for each
        uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
        // The instruction a watchpoint stopped left the guest before the step exception after it, by an exception of
        // its own: the watchpoints back on, and the software step as the host has it
        control[CONTROL_STEPPED_OVER] = control[CONTROL_STEP_OVER];
        if(control[CONTROL_STEP_OVER]) {
          control[CONTROL_STEP_OVER] = 0;
          HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MDSCR_EL1, kvm->mdscr));
        }
        uint64_t esr = control[CONTROL_ESR];
        uint64_t far = control[CONTROL_FAR];
        if(!(far & (1ULL << 55))) { // the top byte, which TCR_EL1.TBI0 has ignored, is as the code gave it
          far &= (1ULL << 56) - 1;
        }
        uint64_t elr = control[CONTROL_ELR];
        cpsr = control[CONTROL_SPSR];
        if(control[CONTROL_VECTOR] != synchronous) {
          snprintf(msg, sizeof(msg), "Exception at vector 0x%llx: esr=0x%llx, far=0x%llx, elr=0x%llx, spsr=0x%llx", (unsigned long long) control[CONTROL_VECTOR], (unsigned long long) esr, (unsigned long long) far, (unsigned long long) elr, (unsigned long long) cpsr);
          (*env)->ThrowNew(env, cKvmException, msg);
          return -1;
        }
        if(!drain_ring(env, kvm)) {
          return -1;
        }
        // A software step, before the hooks of the instruction to run next are called, which KvmBackend does not wait for
        if(interrupt_requested(kvm) && (esr >> 26) == 0x32 && !((uint32_t *) control)[CONTROL_EVERY_STEP]) {
          clear_interrupt(kvm);
          return com_github_unidbg_arm_backend_kvm_Kvm_INTERRUPTED;
        }
        // A read from EL0 in the pages of the kernel: a translation fault at level 0, or an address size fault at level 0
        // with HCR_EL2.DC
        if((esr >> 26) == 0x24 && ((esr & 0x7f) == 0x04 || (esr & 0x7f) == 0x00) &&
           far - kvm->kernel_pages < kvm->kernel_pages_size) {
          if(!kernel_pages_read(env, kvm, cpu, elr, far)) {
            return -1;
          }
          break;
        }
        jboolean handled = (*env)->CallBooleanMethod(env, kvm->callback, handleException, esr, far, elr, cpsr);
        if ((*env)->ExceptionCheck(env)) {
          return -1;
        }
        if(handled != JNI_TRUE) {
          return 1;
        }
        break;
      }
      default: {
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc));
        uint64_t elr = 0;
        HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &elr));
        snprintf(msg, sizeof(msg), "Unexpected VM exit reason: %d, pc=0x%llx, elr=0x%llx", cpu->run->exit_reason, (unsigned long long) pc, (unsigned long long) elr);
        (*env)->ThrowNew(env, cKvmException, msg);
        return -1;
      }
    }

    if(kvm->stop_request) {
      break;
    }
    if(interrupt_requested(kvm) && can_leave(kvm)) {
      clear_interrupt(kvm);
      return com_github_unidbg_arm_backend_kvm_Kvm_INTERRUPTED;
    }
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    emu_start
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_emu_1start
  (JNIEnv *env, jclass clazz, jlong handle, jlong pc) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;

  // The flags come from SPSR_EL1, where reg_set_nzcv writes them and context_restore brings back the pstate of EL0
  uint64_t spsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, &spsr));
  if(kvm->is64Bit) {
    uint32_t cpsr = (uint32_t) (spsr & 0xf0000000) | PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT | PSR_MODE_EL0t;
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_CPSR, cpsr));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_PC, pc));
  } else {
    // The APSR: N, Z, C, V, Q and GE
    uint32_t cpsr = (uint32_t) (spsr & 0xf80f0000) | PSR_AA32_A_BIT | PSR_AA32_I_BIT | PSR_AA32_F_BIT | PSR_AA32_MODE_USR;
    if(pc & 1) {
      cpsr |= PSR_AA32_T_BIT;
      // Going on where the last run left, or where the one context_restore brings back did, in its IT block
      uint64_t elr = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &elr));
      if(elr == (pc & ~1)) {
        cpsr |= (uint32_t) spsr & PSR_AA32_IT_MASK;
      }
    }
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_CPSR, cpsr));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_PC, (uint32_t) (pc & ~1)));
  }
  cpu->thread = pthread_self();
  int ret = cpu_loop(env, kvm, cpu);
  if(cpu->mmio_pending) {
    complete_mmio(cpu);
  }
  return ret;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    emu_stop
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_emu_1stop
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  kvm->stop_request = true;
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    emu_interrupt
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_emu_1interrupt
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  __atomic_store_n(&kvm->interrupt_request, true, __ATOMIC_SEQ_CST);
  cpu->run->immediate_exit = 1; // for a KVM_RUN that is about to start
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if(__atomic_load_n(&cpu->in_guest, __ATOMIC_SEQ_CST)) {
    pthread_kill(cpu->thread, kick_signal);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    free
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_free(JNIEnv *env, jclass clazz, jlong context) {
  void *ctx = (void *) context;
  free(ctx);
 }

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    context_alloc
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_context_1alloc(JNIEnv *env, jclass clazz, jlong handle){
  return (jlong) calloc(1, sizeof(struct context));
}

/*
 * The general registers, the pc and the pstate of EL0 come from the last trap while it holds them, see snapshot.
 */
static void save_context(t_kvm kvm, t_context ctx) {
  t_kvm_cpu cpu = kvm->cpu;
  const uint64_t *saved = snapshot(kvm);
  if(saved) {
    memcpy(ctx->registers, saved + CONTROL_SNAPSHOT, sizeof(ctx->registers));
    ctx->sp = saved[CONTROL_SNAPSHOT_SP];
    ctx->elr_el1 = saved[CONTROL_ELR];
    ctx->spsr_el1 = saved[CONTROL_SPSR];
  } else {
    for(int i = 0; i < 31; i++) {
      HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, gprs[i], &ctx->registers[i]));
    }
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SP_EL0, &ctx->sp));
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &ctx->elr_el1));
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, &ctx->spsr_el1));
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_PC, &ctx->pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_CPSR, &ctx->cpsr));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_TPIDR_EL0, &ctx->tpidr_el0));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_TPIDRRO_EL0, &ctx->tpidrro_el0));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_CPACR_EL1, &ctx->cpacr_el1));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_FPCR, &ctx->fpcr));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_FPSR, &ctx->fpsr));
  for(int i = 0; i < 32; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_get_simd_fp_reg(cpu, fgprs[i], &ctx->fp_registers[i]));
  }
}

static void restore_context(t_kvm kvm, const struct context *ctx) {
  t_kvm_cpu cpu = kvm->cpu;
  uint64_t *saved = snapshot(kvm);
  if(saved) { // the registers read with an ioctl each again, up to the next trap
    saved[CONTROL_SNAPSHOT_VALID] = 0;
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SP_EL0, ctx->sp));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_PC, ctx->pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_CPSR, ctx->cpsr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ELR_EL1, ctx->elr_el1));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, ctx->spsr_el1));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TPIDR_EL0, ctx->tpidr_el0));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TPIDRRO_EL0, ctx->tpidrro_el0));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CPACR_EL1, ctx->cpacr_el1));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_FPCR, ctx->fpcr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_FPSR, ctx->fpsr));
  for(int i = 0; i < 31; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, gprs[i], ctx->registers[i]));
  }
  for(int i = 0; i < 32; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_simd_fp_reg(cpu, fgprs[i], ctx->fp_registers[i]));
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    context_save
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_context_1save(JNIEnv *env, jclass clazz, jlong handle, jlong context) {
  save_context((t_kvm) handle, (t_context) context);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    context_restore
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_context_1restore(JNIEnv *env, jclass clazz, jlong handle, jlong context) {
  restore_context((t_kvm) handle, (t_context) context);
}

/*
 * A run whose callback runs others, all of them on the one vCPU. Its trap is completed first, which leaves the vCPU at the
 * instruction of EL1 after the store: the context has that pc and pstate, and those of EL0 in ELR_EL1 and SPSR_EL1.
 */
typedef struct suspended_run {
  struct context context;
  bool stop_request;
  uint64_t stepped_over;
} *t_suspended_run;

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    suspend_run
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_suspend_1run
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  t_suspended_run run = (t_suspended_run) calloc(1, sizeof(struct suspended_run));
  if(kvm->cpu->mmio_pending) {
    complete_mmio(kvm->cpu);
  }
  save_context(kvm, &run->context);
  run->stop_request = kvm->stop_request;
  run->stepped_over = ((uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS))[CONTROL_STEPPED_OVER];
  return (jlong) run;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    resume_run
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_resume_1run
  (JNIEnv *env, jclass clazz, jlong handle, jlong suspended) {
  t_kvm kvm = (t_kvm) handle;
  t_suspended_run run = (t_suspended_run) suspended;
  uint64_t *control = (uint64_t *) get_memory_page(kvm, CONTROL_ADDRESS);
  if(control[CONTROL_STEP_OVER]) { // a hook stopped the last run at its access
    control[CONTROL_STEP_OVER] = 0;
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(kvm->cpu, HV_SYS_REG_MDSCR_EL1, kvm->mdscr));
  }
  control[CONTROL_STEPPED_OVER] = run->stepped_over;
  restore_context(kvm, &run->context);
  kvm->stop_request = run->stop_request;
  clear_interrupt(kvm); // one that came too late for the last run
  free(run);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    mem_allocated_size
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_mem_1allocated_1size
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  return (jlong)(kvm->mapped_pages * KVM_PAGE_SIZE);
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    mem_resident_size
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_mem_1resident_1size
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  long sys_page_size = sysconf(_SC_PAGESIZE);
  size_t pages_per_kvm = KVM_PAGE_SIZE / sys_page_size;
  if(pages_per_kvm == 0) pages_per_kvm = 1;
  uint64_t resident = 0;
  unsigned char vec[16];
  uint64_t idx;
  for(idx = next_page(kvm, 0); idx < kvm->num_page_table_entries; idx = next_page(kvm, idx + 1)) {
    if(mincore(kvm->page_table[idx], KVM_PAGE_SIZE, vec) == 0) {
      size_t i;
      for(i = 0; i < pages_per_kvm; i++) {
        if(vec[i] & 1) {
          resident += sys_page_size;
        }
      }
    }
  }
  return (jlong) resident;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
  JNIEnv *env;
  if (JNI_OK != (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6)) {
    return JNI_ERR;
  }
  jclass cKvmCallback = (*env)->FindClass(env, "com/github/unidbg/arm/backend/kvm/KvmCallback");
  if ((*env)->ExceptionCheck(env)) {
    return JNI_ERR;
  }
  handleException = (*env)->GetMethodID(env, cKvmCallback, "handleException", "(JJJJ)Z");
  onSteps = (*env)->GetMethodID(env, cKvmCallback, "onSteps", "(I)V");

  jclass localKvmException = (*env)->FindClass(env, "com/github/unidbg/arm/backend/kvm/KvmException");
  if ((*env)->ExceptionCheck(env)) {
    return JNI_ERR;
  }
  cKvmException = (jclass) (*env)->NewGlobalRef(env, localKvmException);
  (*env)->DeleteLocalRef(env, localKvmException);

  install_kick();

  return JNI_VERSION_1_6;
}
