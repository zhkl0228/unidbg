#include <assert.h>
#include <sys/mman.h>
#include <sys/errno.h>

#include <fcntl.h>
#include <sys/ioctl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "kvm.h"

typedef struct kvm_cpu {
  int fd;
  struct kvm_run *run;
  // 4 when the last exit was a KVM_EXIT_MMIO: the next KVM_RUN completes it and moves past the access, so
  // emu_start starts 4 bytes before the pc it is given
  uint32_t offset;
} *t_kvm_cpu;


typedef struct kvm {
  bool is64Bit;
  // By page number: the host memory of each page mapped, null when not
  size_t num_page_table_entries;
  void **page_table;
  uint64_t mapped_pages;
  t_kvm_cpu cpu;
  jobject callback;
  volatile bool stop_request;
  // iOS code reads the comm page, which the guest cannot map: answered by comm_page_read
  bool comm_page;
  uint64_t sp;
  uint64_t cpacr;
  uint64_t tpidr;
  uint64_t tpidrro;

  ////
  int gKvmFd;
  int gRunSize;
  int gMaxSlots;
  bool gHasPmuV3;
  int hasMultiAddressSpace;
} *t_kvm;

static jmethodID handleException = NULL;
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
 * The host memory of the page holding the address, null when it is not mapped.
 */
static char *get_memory_page(t_kvm kvm, uint64_t vaddr) {
  uint64_t idx = vaddr >> PAGE_BITS;
  return idx < kvm->num_page_table_entries ? (char *)kvm->page_table[idx] : NULL;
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
 * Takes mapped pages [first, first + count) out of the page table, and with unmap also frees their host memory: one
 * munmap for each run of pages that are contiguous in the host too, which a host page larger than a guest page needs.
 */
static void remove_pages(t_kvm kvm, uint64_t first, uint64_t count, bool unmap) {
  uint64_t idx = first;
  while(idx < first + count) {
    char *start = (char *) kvm->page_table[idx];
    uint64_t run = 1;
    while(idx + run < first + count && kvm->page_table[idx + run] == start + run * KVM_PAGE_SIZE) {
      run++;
    }
    if(unmap && munmap(start, run * KVM_PAGE_SIZE) != 0) {
      fprintf(stderr, "munmap failed[%s->%s:%d]: addr=%p, size=0x%llx, errno=%d\n", __FILE__, __func__, __LINE__, start, (unsigned long long) (run * KVM_PAGE_SIZE), errno);
    }
    memset(&kvm->page_table[idx], 0, run * sizeof(void *));
    idx += run;
  }
  kvm->mapped_pages -= count;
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
  if (ioctl(fd, KVM_ARM_VCPU_INIT, &vcpu_init) == -1) {
    fprintf(stderr, "KVM_ARM_VCPU_INIT failed.\n");
    abort();
    return NULL;
  }
  struct kvm_run *run = mmap(NULL, kvm->gRunSize, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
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
  // Stage 1 translates through the identity map of Normal memory KvmBackend writes, see Stage1Tables
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_MAIR_EL1, 0xff)); // attribute 0: Normal, write-back, allocating
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TCR_EL1,
      (64 - PAGE_TABLE_ADDRESS_SPACE_BITS) // T0SZ: 36-bit addresses, the walk starting at level 1
      | 1ULL << 8 | 1ULL << 10 | 3ULL << 12 // table walks write-back and inner shareable, a 4 KB granule
      | 1ULL << 23                          // EPD1: no walks through TTBR1_EL1
      | 1ULL << 32));                       // IPS: 36-bit output addresses
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_TTBR0_EL1, STAGE1_TABLE_ADDRESS));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SCTLR_EL1, 0x4c5d865)); // M on
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CNTV_CVAL_EL0, 0x0));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CNTV_CTL_EL0, 0x0));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_CNTKCTL_EL1, 0x0));
  // MIDR_EL1 stays the host's: KVM refuses another CPU's value unless the VM enables
  // KVM_CAP_ARM_WRITABLE_IMP_ID_REGS, so the Cortex-A72 value the hypervisor backend sets failed on
  // every host but a Cortex-A72 one, and nothing the guest runs reads it
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SP_EL1, MMIO_TRAP_ADDRESS));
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
  kvm->gRunSize = ioctl(kvm_open, KVM_GET_VCPU_MMAP_SIZE, NULL);
  kvm->gMaxSlots = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_NR_MEMSLOTS);
  kvm->hasMultiAddressSpace = ioctl(kvm_open, KVM_CHECK_EXTENSION, KVM_CAP_MULTI_ADDRESS_SPACE);

  int fd = ioctl(kvm_open, KVM_CREATE_VM, KVM_VM_TYPE_ARM_IPA_SIZE(0));
  if (fd == -1) {
    fprintf(stderr, "createVM failed\n");
    abort();
    return 0;
  }
  struct kvm_enable_cap cap;
  memset(&cap, 0, sizeof(struct kvm_enable_cap));
  cap.cap = KVM_CAP_ARM_NISV_TO_USER;
  ret = ioctl(fd, KVM_ENABLE_CAP, &cap);
  if (ret == -1) {
    fprintf(stderr, "KVM_CAP_ARM_NISV_TO_USER unavailable,errno = %d\n",errno);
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

  uint64_t idx = 0;
  while(kvm->mapped_pages > 0 && idx < kvm->num_page_table_entries) {
    uint64_t run = 0;
    while(idx + run < kvm->num_page_table_entries && kvm->page_table[idx + run] != NULL) {
      run++;
    }
    if(run > 0) {
      remove_pages(kvm, idx, run, true);
    }
    idx += run + 1;
  }
  if(kvm->callback) {
    (*env)->DeleteGlobalRef(env, kvm->callback);
  }
  if(munmap(kvm->page_table, kvm->num_page_table_entries * sizeof(void*)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_table=%p, errno=%d\n", __FILE__, __func__, __LINE__, kvm->page_table, errno);
  }
  int kvmFd = kvm->gKvmFd;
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

  if(memory_size > 0) {
    char *start_addr = (char *) (userspace_addr + vaddr_off);
    int ret = munmap(start_addr, memory_size);
    if(ret != 0) {
      fprintf(stderr, "munmap failed: userspace_addr=0x%llx, memory_size=0x%llx\n", userspace_addr, memory_size);
      return 1;
    }
  }

//  printf("remove_user_memory_region slot=%d, guest_phys_addr=0x%lx, memory_size=0x%lx, userspace_addr=0x%lx, vaddr_off=0x%lx, addr=%p\n", slot, guest_phys_addr, memory_size, userspace_addr, vaddr_off, start_addr);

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

  // The host memory went with the munmap above
  remove_pages(kvm, first, count, false);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    set_user_memory_region
 * Signature: (JIJJ)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_set_1user_1memory_1region
  (JNIEnv *env, jclass clazz, jlong handle, jint slot, jlong guest_phys_addr, jlong memory_size, jlong userspace_addr) {
  t_kvm kvm = (t_kvm) handle;
  uint64_t first = guest_phys_addr >> PAGE_BITS;
  uint64_t count = memory_size >> PAGE_BITS;
  // A region of host memory mapped before has its pages in the page table already
  if(userspace_addr == 0 && !pages_mapped(kvm, first, count, false)) {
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

  if(userspace_addr > 0) {
    return userspace_addr;
  }

  uint64_t i;
  for(i = 0; i < count; i++) {
    kvm->page_table[first + i] = &start_addr[i * KVM_PAGE_SIZE];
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
  t_kvm_cpu cpu = kvm->cpu;
  uint64_t sp = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SP_EL0, &sp));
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
  t_kvm_cpu cpu = kvm->cpu;
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &pc));
  return pc;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    reg_read_nzcv
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1read_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  uint64_t cpsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, &cpsr));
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
 * Method:    reg_set_nzcv
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_reg_1set_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_kvm kvm = (t_kvm) handle;
  t_kvm_cpu cpu = kvm->cpu;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    enable_comm_page
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_enable_1comm_1page
  (JNIEnv *env, jclass clazz, jlong handle) {
  ((t_kvm) handle)->comm_page = true;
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
  t_kvm_cpu cpu = kvm->cpu;
  hv_reg_t reg = gprs[index];
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, reg, value));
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
  t_kvm_cpu cpu = kvm->cpu;
  uint64_t value = 0;
  hv_reg_t reg = gprs[index];
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, reg, &value));
  return value;
}

/*
 * The comm page iOS code reads at _COMM_PAGE64_BASE_ADDRESS. The guest cannot map it: the address is in the TTBR1_EL1
 * half, which TCR_EL1.EPD1 turns off, so a load from it faults with a translation fault at level 0.
 */
#define DARWIN_COMM_PAGE64_BASE 0xffffff80001fc000ULL
#define DARWIN_COMM_PAGE64_SIZE 0x4000
// The fields read so far, by offset, and the value each load gets
static const struct {
  uint16_t offset;
  uint8_t value;
} kCommPageFields[] = {
    {0x22, 1}, // uint8_t number of configured CPUs
    {0x34, 1}, // uint8_t number of active CPUs (hw.activecpu)
    {0x35, 1}, // uint8_t number of physical CPUs (hw.physicalcpu_max)
    {0x36, 1}, // uint8_t number of logical CPUs (hw.logicalcpu_max)
    {0x38, 0}, // uint64_t max memory size
    {0x40, 0},
    {0x48, 0},
    {0x4c, 0},
    {0x50, 0},
    {0x58, 0},
    {0x60, 0},
    {0x64, 0},
    {0x90, 0},
};

/*
 * A load from the comm page: gives its register the field's value and goes on after it. False with an exception
 * thrown for an instruction or a field not known yet.
 */
static bool comm_page_read(JNIEnv *env, t_kvm kvm, t_kvm_cpu cpu, uint64_t elr, uint64_t far) {
  uint32_t insn = *(uint32_t *) (get_memory_page(kvm, elr) + (elr & KVM_PAGE_MASK));
  char msg[192];
  // LDRB, LDRH or LDR of a general register, unsigned offset: size 111 0 01 01 imm12 Rn Rt
  if((insn & 0x3fc00000) != 0x39400000) {
    snprintf(msg, sizeof(msg), "Comm page read by an instruction not decoded yet: pc=0x%llx, address=0x%llx, insn=0x%08x", elr, far, insn);
    (*env)->ThrowNew(env, cKvmException, msg);
    return false;
  }
  uint64_t offset = far - DARWIN_COMM_PAGE64_BASE;
  size_t i;
  for(i = 0; i < sizeof(kCommPageFields) / sizeof(kCommPageFields[0]); i++) {
    if(kCommPageFields[i].offset == offset) {
      int rt = (int) (insn & 0x1f);
      if(rt != 31) { // the zero register keeps nothing
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, gprs[rt], kCommPageFields[i].value));
      }
      HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_ELR_EL1, elr + 4));
      return true;
    }
  }
  snprintf(msg, sizeof(msg), "Comm page field not known yet: offset=0x%llx, pc=0x%llx, insn=0x%08x", offset, elr, insn);
  (*env)->ThrowNew(env, cKvmException, msg);
  return false;
}

static int cpu_loop(JNIEnv *env, t_kvm kvm, t_kvm_cpu cpu) {
  kvm->stop_request = false;

  uint64_t pc = 0;
  uint64_t lr = 0;
  uint64_t sp = 0;
  uint64_t cpsr = 0;
  while(true) {
    if (ioctl(cpu->fd, KVM_RUN, NULL) == -1) {
      hv_vcpu_get_reg(cpu, HV_REG_CPSR, &cpsr);
      hv_vcpu_get_reg(cpu, HV_REG_PC, &pc);
      int code = errno;
      fprintf(stderr, "KVM_RUN failed: reason=%d, cpsr=0x%llx, pc=0x%llx, err = %s(%d)\n", cpu->run->exit_reason, cpsr, pc, strerror(code), code);
      return -1;
    }
    cpu->offset = cpu->run->exit_reason == KVM_EXIT_MMIO ? 4 : 0;

    HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu, HV_REG_PC, &pc));
    switch(cpu->run->exit_reason) {
      case KVM_EXIT_ARM_NISV: {
          hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SP_EL0, &sp);
          fprintf(stderr, "KVM_RUN failed: KVM_EXIT_ARM_NISV error. esr_iss=%p, fault_ipa=%p, sp=%p\n",cpu->run->arm_nisv.esr_iss, cpu->run->arm_nisv.fault_ipa, sp);
          hv_vcpu_set_sys_reg(cpu, HV_SYS_REG_SP_EL0, 0x13000000L);
          return -3;
      }
      case KVM_EXIT_MMIO: {
        if(cpu->run->mmio.phys_addr == MMIO_TRAP_ADDRESS || cpu->run->mmio.is_write || cpu->run->mmio.len == 1) {
          uint64_t esr = 0;
          HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ESR_EL1, &esr));
          uint64_t far = 0;
          HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_FAR_EL1, &far));
          uint64_t elr = 0;
          HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &elr));
          // A data abort from EL0, a translation fault at level 0, in the comm page
          if(kvm->comm_page && (esr >> 26) == 0x24 && (esr & 0x3f) == 0x04 &&
             far >= DARWIN_COMM_PAGE64_BASE && far - DARWIN_COMM_PAGE64_BASE < DARWIN_COMM_PAGE64_SIZE) {
            if(!comm_page_read(env, kvm, cpu, elr, far)) {
              return -1;
            }
            break;
          }
          uint64_t cpsr = 0;
          HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_SPSR_EL1, &cpsr));
          jboolean handled = (*env)->CallBooleanMethod(env, kvm->callback, handleException, esr, far, elr, cpsr, pc);
          if ((*env)->ExceptionCheck(env)) {
            return -1;
          }
          if(handled != JNI_TRUE) {
            return 1;
          }
          break;
        }
      }
      default: {
        uint64_t elr = 0;
        HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_ELR_EL1, &elr));
        uint64_t far = 0;
        HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu, HV_SYS_REG_FAR_EL1, &far));
        fprintf(stderr, "Unexpected VM exit reason: %d, pc=0x%llx, elr=0x%llx, far=0x%llx\n", cpu->run->exit_reason, pc, elr, far);
        return 2;
      }
    }

    if(kvm->stop_request) {
      break;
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

  if(kvm->is64Bit) {
    uint32_t cpsr = PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT | PSR_MODE_EL0t;
//    printf("emu_start cpsr=0x%x, pc=0x%lx\n", cpsr, pc);
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_CPSR, cpsr));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_PC, pc - cpu->offset));
  } else {
    bool thumb = pc & 1;
    uint32_t cpsr = PSR_AA32_A_BIT | PSR_AA32_I_BIT | PSR_AA32_F_BIT | PSR_AA32_MODE_USR;
    if(thumb) {
      cpsr |= PSR_AA32_T_BIT;
    }
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_CPSR, cpsr));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu, HV_REG_PC, (uint32_t) (pc & ~1) - cpu->offset));
  }
  return cpu_loop(env, kvm, cpu);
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
  t_kvm kvm = (t_kvm) handle;
  if(kvm->is64Bit) {
    void *ctx = calloc(1, sizeof(struct context64));
    return (jlong) ctx;
  } else {
    (*env)->ThrowNew(env, cKvmException, "context_alloc: doesn't support 32 bit");
    return 0;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    context_save
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_context_1save(JNIEnv *env, jclass clazz, jlong handle, jlong context){
    t_kvm kvm = (t_kvm) handle;
    t_context64 ctx = (t_context64) context;
    if(kvm->is64Bit) {
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_SYS_REG_SP_EL0, &ctx->sp));
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_REG_PC, &ctx->pc));
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_SYS_REG_TPIDR_EL0, &ctx->tpidr_el0));
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_SYS_REG_TPIDRRO_EL0, &ctx->tpidrro_el0));
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_SYS_REG_CPACR_EL1, &ctx->cpacr_el1));
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_REG_FPCR, &ctx->fpcr));
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_REG_FPSR, &ctx->fpsr));
        HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, HV_REG_CPSR, &ctx->cpsr));
        for(int i = 0; i < 31; i++){
            HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(kvm->cpu, gprs[i], &ctx->registers[i]));
        }
        for(int i = 0; i < 32; i++){
            HYP_ASSERT_SUCCESS(hv_vcpu_get_simd_fp_reg(kvm->cpu, fgprs[i], &ctx->fp_registers[i]));
        }

    }else{
        (*env)->ThrowNew(env, cKvmException, "context_save: doesn't support 32 bit");
        return;
    }
}

/*
 * Class:     com_github_unidbg_arm_backend_kvm_Kvm
 * Method:    context_restore
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_kvm_Kvm_context_1restore(JNIEnv *env, jclass clazz, jlong handle, jlong context){
    t_kvm kvm = (t_kvm) handle;
    t_context64 ctx = (t_context64) context;
    if(kvm->is64Bit) {
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_SYS_REG_SP_EL0, ctx->sp));
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_REG_PC, ctx->pc));
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_SYS_REG_TPIDR_EL0, ctx->tpidr_el0));
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_SYS_REG_TPIDRRO_EL0, ctx->tpidrro_el0));
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_SYS_REG_CPACR_EL1, ctx->cpacr_el1));
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_REG_FPCR, ctx->fpcr));
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_REG_FPSR, ctx->fpsr));
        HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, HV_REG_CPSR, ctx->cpsr));
        for(int i = 0; i < 31; i++){
            HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(kvm->cpu, gprs[i], ctx->registers[i]));
        }
        for(int i = 0; i < 32; i++){
            HYP_ASSERT_SUCCESS(hv_vcpu_set_simd_fp_reg(kvm->cpu, fgprs[i], ctx->fp_registers[i]));
        }
    }else{
        (*env)->ThrowNew(env, cKvmException, "context_restore: doesn't support 32 bit");
        return;
    }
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
  uint64_t seen = 0;
  uint64_t idx;
  for(idx = 0; seen < kvm->mapped_pages && idx < kvm->num_page_table_entries; idx++) {
    void *page = kvm->page_table[idx];
    if(page == NULL) {
      continue;
    }
    seen++;
    if(mincore(page, KVM_PAGE_SIZE, vec) == 0) {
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
  handleException = (*env)->GetMethodID(env, cKvmCallback, "handleException", "(JJJJJ)Z");

  jclass localKvmException = (*env)->FindClass(env, "com/github/unidbg/arm/backend/kvm/KvmException");
  if ((*env)->ExceptionCheck(env)) {
    return JNI_ERR;
  }
  cKvmException = (jclass) (*env)->NewGlobalRef(env, localKvmException);
  (*env)->DeleteLocalRef(env, localKvmException);

  return JNI_VERSION_1_6;
}
