#include <unistd.h>
#include <cstring>
#include <cassert>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/errno.h>
#include <sys/sysctl.h>
#include <dlfcn.h>
#include <atomic>
#include <libkern/OSCacheControl.h>
#include <mach/mach_time.h>

#include "hypervisor.h"
#include "memaccess.h"
#include "com_github_unidbg_arm_backend_hypervisor_Hypervisor.h"
#include "com_github_unidbg_arm_backend_HypervisorFactory.h"

#define NO_VCPU UINT64_MAX

typedef struct host_range {
  char *begin;
  char *end;
} *t_host_range;

typedef struct hypervisor {
  bool is64Bit = false;
  // By the number of a page of the host: its memory, null when the guest has none there
  size_t num_page_table_entries = 0;
  void **page_table = nullptr;
  // By the number of a page of the host: the file whose content it waits for, 0 when it has its content. The guest has no
  // such page in stage 2
  uint32_t *page_files = nullptr;
  // Which parts of page_table have had an entry, see next_page
  bool table_used[1ULL << (PAGE_TABLE_ADDRESS_SPACE_BITS - PAGE_BITS - TABLE_PART_BITS)] = {};
  uint64_t mapped_pages = 0;
  // The memory in page_table that Java keeps, see end_of_owner
  t_host_range borrowed = nullptr;
  size_t num_borrowed = 0;
  // By the number of a page of the guest: PAGE_MAPPED and the permissions its stage 1 tables give EL0, 0 when it is not
  // mapped
  uint8_t *page_perms = nullptr;
  // By the number of a page of the guest: this xor the number of its physical page, which is 0 but for the few pages that
  // set_physical_address was called for
  uint32_t *page_aliases = nullptr;
  // The stage 1 tables changed an entry the TLB may hold, or one of another hypervisor that ran in this process before
  bool tlb_stale = false;
  pthread_key_t cpu_key = 0;
  jobject callback = nullptr;
  // Looked up on the callback's class rather than the interface, so a call needs no interface method table search
  jmethodID handleException = nullptr;
  jmethodID handleUnknownException = nullptr;
  jmethodID onCodeStep = nullptr;
  jmethodID onMemoryAccess = nullptr;
  jmethodID onUnknownAccess = nullptr;
  jmethodID onStepRing = nullptr;
  jmethodID onRingAccess = nullptr;
  jmethodID onFirstUse = nullptr;
  // The read / write hooks, by watchpoint slot: each takes the accesses that begin in [begin, end], like unicorn
  struct {
    bool used;
    bool write;
    uint64_t begin;
    uint64_t end;
    uint64_t dbgwcr;
  } watches[16] = {};
  // The step exceptions native code takes on its own for the code hook: pc in [step_begin, step_end), not
  // step_skip; set by the Java side through set_step_window, empty when it takes them all
  uint64_t step_begin = 0;
  uint64_t step_end = 0;
  uint64_t step_skip = 0;
  // The step ring's control block (see stepring.S), null until the first set_step_ring installs it; while on, the
  // guest records the code hook's steps in the window, which the Java side replays after each VM exit
  uint64_t *step_ring = nullptr;
  bool step_ring_on = false;
  // The guest takes the watchpoints, records the accesses and steps over them; set while every read / write hook is
  // replayable
  bool watch_ring_on = false;
  // Pages in the kernel's half of the addresses, see kernel_pages_read: where they begin, and their memory in Java
  uint64_t kernel_pages = 0;
  uint64_t kernel_pages_size = 0;
  const char *kernel_memory = nullptr;
  std::atomic<bool> stop_request{false};
  // Another thread asked the run to leave, by emu_interrupt, and to go on later; the vCPU that runs, NO_VCPU when none
  std::atomic<bool> interrupt_request{false};
  std::atomic<hv_vcpu_t> running_vcpu{NO_VCPU};
  uint64_t sp = 0ULL;
  uint64_t cpacr = 0ULL;
  uint64_t tpidr = 0ULL;
  uint64_t tpidrro = 0ULL;
} *t_hypervisor;

// The guest's handler of exceptions from EL0 while the step ring is installed, in stepring.S
extern "C" const uint32_t step_ring_handler[];
extern "C" const uint32_t step_ring_handler_end[];

// Where the handler goes in the vector page, past the vectors
#define STEP_RING_HANDLER_OFFSET 0x800
// What only EL1 reaches, see Hypervisor.java
#define VECTORS ((uint64_t) com_github_unidbg_arm_backend_hypervisor_Hypervisor_REG_VBAR_EL1)
#define TLB_INVALIDATION (VECTORS + com_github_unidbg_arm_backend_hypervisor_Hypervisor_TLB_INVALIDATION)
#define STEP_RING_CONTROL ((uint64_t) com_github_unidbg_arm_backend_hypervisor_Hypervisor_STEP_RING_CONTROL)
#define STEP_RING_CONTROL_SIZE ((uint64_t) com_github_unidbg_arm_backend_hypervisor_Hypervisor_STEP_RING_CONTROL_SIZE)
#define STEP_RING_BASE (STEP_RING_CONTROL + STEP_RING_CONTROL_SIZE)
#define STEP_RING_SIZE ((uint64_t) com_github_unidbg_arm_backend_hypervisor_Hypervisor_STEP_RING_SIZE)
#define STAGE1_TABLES ((uint64_t) com_github_unidbg_arm_backend_hypervisor_Hypervisor_STAGE1_TABLES)
#define STEP_RING_RECORD_WORDS 36
#define STEP_RING_RECORD_SIZE (STEP_RING_RECORD_WORDS * 8)
// Record words and kinds
#define STEP_RECORD_PC 32
#define STEP_RECORD_KIND 34
#define STEP_RECORD_STEP 0
#define STEP_RECORD_WATCH 1
#define STEP_RECORD_POST 2
// Control block words
#define STEP_RING_BEGIN 4
#define STEP_RING_END 5
#define STEP_RING_SKIP 6
#define STEP_RING_CUR 7
#define STEP_RING_LIMIT 8
#define STEP_RING_MAP_BASE 9
#define STEP_RING_MAP_ON 10
#define STEP_RING_WATCH_ON 11
#define STEP_RING_CODE_STEP 12
#define STEP_RING_IN_STEP_OVER 13
// The page map's byte offset in the control block
#define STEP_RING_MAP 0x100

static JavaVM *java_vm = nullptr;
static jclass cHypervisorException = nullptr;
static std::atomic<int> vcpu_count{0};

/*
 * Has Java fill the page of the host at the physical address, if it still waits for its content. False when there is no
 * such page, or with an exception thrown.
 */
static bool fill_page(t_hypervisor hypervisor, uint64_t address) {
  uint64_t idx = address >> PAGE_BITS;
  if(idx >= hypervisor->num_page_table_entries || hypervisor->page_files[idx] == 0) {
    return false;
  }
  JNIEnv *env;
  java_vm->GetEnv((void **)&env, JNI_VERSION_1_6);
  env->CallVoidMethod(hypervisor->callback, hypervisor->onFirstUse, (jint) hypervisor->page_files[idx], (jlong) address);
  return !env->ExceptionCheck();
}

/*
 * The memory at the physical address, whatever the pages of the guest, null when it has none there.
 */
static char *get_host_memory(t_hypervisor hypervisor, uint64_t address) {
  uint64_t idx = address >> PAGE_BITS;
  char *page = idx < hypervisor->num_page_table_entries ? (char *) hypervisor->page_table[idx] : nullptr;
  if(page && hypervisor->page_files[idx] && !fill_page(hypervisor, address)) {
    return nullptr;
  }
  return page ? &page[address & HVF_PAGE_MASK] : nullptr;
}

/*
 * The permissions of the guest's page holding the address, with PAGE_MAPPED, 0 when it is not mapped.
 */
static uint8_t get_page_perms(t_hypervisor hypervisor, uint64_t vaddr) {
  uint64_t idx = vaddr >> GUEST_PAGE_BITS;
  return idx < NUM_GUEST_PAGES ? hypervisor->page_perms[idx] : 0;
}

/*
 * The memory at the address, null when no page of the guest is mapped there.
 */
static inline void *get_memory(t_hypervisor hypervisor, uint64_t vaddr) {
  if(!get_page_perms(hypervisor, vaddr)) {
    return nullptr;
  }
  uint64_t alias = hypervisor->page_aliases[vaddr >> GUEST_PAGE_BITS];
  return get_host_memory(hypervisor, vaddr ^ (alias << GUEST_PAGE_BITS));
}

/*
 * Calls visit with the memory of [address, address + size), its offset and its length, by pages of the guest, up to one
 * that is not mapped: false, with *unmapped the address there.
 */
template <typename Visit>
static bool visit_memory(t_hypervisor hypervisor, uint64_t address, uint64_t size, uint64_t *unmapped, Visit visit) {
  for(uint64_t offset = 0; offset < size;) {
    uint64_t vaddr = address + offset;
    uint64_t left = GUEST_PAGE_SIZE - (vaddr & GUEST_PAGE_MASK);
    uint64_t length = left < size - offset ? left : size - offset;
    auto memory = (char *) get_memory(hypervisor, vaddr);
    if(memory == nullptr) {
      *unmapped = vaddr;
      return false;
    }
    visit(memory, offset, length);
    offset += length;
  }
  return true;
}

/*
 * Whether the guest has memory of the host's pages [first, first + count), all of them, or with mapped false none.
 */
static bool pages_mapped(t_hypervisor hypervisor, uint64_t first, uint64_t count, bool mapped) {
  if(first + count > hypervisor->num_page_table_entries) {
    return false;
  }
  for(uint64_t idx = first; idx < first + count; idx++) {
    if((hypervisor->page_table[idx] != nullptr) != mapped) {
      return false;
    }
  }
  return true;
}

/*
 * Takes the pages of the host [first, first + count) from the guest, of which those that wait for their content are not
 * there yet.
 */
static void unmap_guest_pages(t_hypervisor hypervisor, uint64_t first, uint64_t count) {
  uint64_t end = first + count;
  for(uint64_t idx = first; idx < end;) {
    uint64_t run = idx + 1;
    bool late = hypervisor->page_files[idx] != 0;
    while(run < end && (hypervisor->page_files[run] != 0) == late) {
      run++;
    }
    if(late) {
      memset(&hypervisor->page_files[idx], 0, (run - idx) * sizeof(uint32_t));
    } else {
      HYP_ASSERT_SUCCESS(hv_vm_unmap(idx << PAGE_BITS, (run - idx) << PAGE_BITS));
    }
    idx = run;
  }
}

/*
 * The first of the host's pages mapped from idx on, or num_page_table_entries. Skips the parts of the table that never
 * had an entry: to read them has the host map a page for each.
 */
static uint64_t next_page(t_hypervisor hypervisor, uint64_t idx) {
  while(idx < hypervisor->num_page_table_entries) {
    if(!hypervisor->table_used[idx >> TABLE_PART_BITS]) {
      idx = ((idx >> TABLE_PART_BITS) + 1) << TABLE_PART_BITS;
    } else if(hypervisor->page_table[idx] == nullptr) {
      idx++;
    } else {
      break;
    }
  }
  return idx;
}

/*
 * Up to where the host memory from start on belongs to the same one: Java, if borrowed is set, or else this library.
 */
static char *end_of_owner(t_hypervisor hypervisor, char *start, bool *borrowed) {
  char *end = (char *) UINTPTR_MAX;
  char *borrowed_end = nullptr; // Java may have given the same memory more than once
  for(size_t i = 0; i < hypervisor->num_borrowed; i++) {
    t_host_range memory = &hypervisor->borrowed[i];
    if(start >= memory->begin && start < memory->end) {
      borrowed_end = memory->end > borrowed_end ? memory->end : borrowed_end;
    } else if(memory->begin > start && memory->begin < end) {
      end = memory->begin;
    }
  }
  *borrowed = borrowed_end != nullptr;
  return *borrowed ? borrowed_end : end;
}

/*
 * Java may free memory that the guest has no more, and this library get it then. Of what the guest had a part only, the
 * rest is still there.
 */
static void drop_borrowed(t_hypervisor hypervisor, char *begin, char *end) {
  for(size_t i = 0; i < hypervisor->num_borrowed; i++) {
    t_host_range memory = &hypervisor->borrowed[i];
    if(memory->begin == begin && memory->end == end) {
      *memory = hypervisor->borrowed[--hypervisor->num_borrowed];
      return;
    }
  }
}

/*
 * Frees the host memory of mapped pages [first, first + count), but for that which Java keeps, and takes them out of the
 * page table: a munmap for each run of pages whose host memory is contiguous.
 */
static void unmap_host_pages(t_hypervisor hypervisor, uint64_t first, uint64_t count) {
  void **table = hypervisor->page_table;
  uint64_t end = first + count;
  for(uint64_t idx = first; idx < end;) {
    char *start = (char *) table[idx];
    bool borrowed;
    char *owner_end = end_of_owner(hypervisor, start, &borrowed);
    uint64_t run = idx + 1;
    while(run < end && table[run] == start + ((run - idx) << PAGE_BITS) && table[run] < owner_end) {
      run++;
    }
    if(borrowed) {
      drop_borrowed(hypervisor, start, start + ((run - idx) << PAGE_BITS));
    } else if(munmap(start, (run - idx) << PAGE_BITS) != 0) {
      fprintf(stderr, "munmap failed[%s->%s:%d]: addr=%p, size=0x%llx, errno=%d\n", __FILE__, __func__, __LINE__, start, (run - idx) << PAGE_BITS, errno);
    }
    memset(&table[idx], 0, (run - idx) * sizeof(void *));
    idx = run;
  }
  hypervisor->mapped_pages -= count;
}

static t_vcpu_context get_vcpu_context(t_hypervisor_cpu cpu) {
  // _hv_vcpu_get_context is exported on every release this dylib loads on; using it
  // keeps context_save/restore off the private _vcpus symbol and the Hv::Vcpu layout.
  return _hv_vcpu_get_context(cpu->vcpu);
}

static const hv_sys_reg_t kDbgWcrRegs[16] = {
  HV_SYS_REG_DBGWCR0_EL1,  HV_SYS_REG_DBGWCR1_EL1,  HV_SYS_REG_DBGWCR2_EL1,  HV_SYS_REG_DBGWCR3_EL1,
  HV_SYS_REG_DBGWCR4_EL1,  HV_SYS_REG_DBGWCR5_EL1,  HV_SYS_REG_DBGWCR6_EL1,  HV_SYS_REG_DBGWCR7_EL1,
  HV_SYS_REG_DBGWCR8_EL1,  HV_SYS_REG_DBGWCR9_EL1,  HV_SYS_REG_DBGWCR10_EL1, HV_SYS_REG_DBGWCR11_EL1,
  HV_SYS_REG_DBGWCR12_EL1, HV_SYS_REG_DBGWCR13_EL1, HV_SYS_REG_DBGWCR14_EL1, HV_SYS_REG_DBGWCR15_EL1,
};

static const hv_sys_reg_t kDbgWvrRegs[16] = {
  HV_SYS_REG_DBGWVR0_EL1,  HV_SYS_REG_DBGWVR1_EL1,  HV_SYS_REG_DBGWVR2_EL1,  HV_SYS_REG_DBGWVR3_EL1,
  HV_SYS_REG_DBGWVR4_EL1,  HV_SYS_REG_DBGWVR5_EL1,  HV_SYS_REG_DBGWVR6_EL1,  HV_SYS_REG_DBGWVR7_EL1,
  HV_SYS_REG_DBGWVR8_EL1,  HV_SYS_REG_DBGWVR9_EL1,  HV_SYS_REG_DBGWVR10_EL1, HV_SYS_REG_DBGWVR11_EL1,
  HV_SYS_REG_DBGWVR12_EL1, HV_SYS_REG_DBGWVR13_EL1, HV_SYS_REG_DBGWVR14_EL1, HV_SYS_REG_DBGWVR15_EL1,
};

static const hv_sys_reg_t kDbgBcrRegs[16] = {
  HV_SYS_REG_DBGBCR0_EL1,  HV_SYS_REG_DBGBCR1_EL1,  HV_SYS_REG_DBGBCR2_EL1,  HV_SYS_REG_DBGBCR3_EL1,
  HV_SYS_REG_DBGBCR4_EL1,  HV_SYS_REG_DBGBCR5_EL1,  HV_SYS_REG_DBGBCR6_EL1,  HV_SYS_REG_DBGBCR7_EL1,
  HV_SYS_REG_DBGBCR8_EL1,  HV_SYS_REG_DBGBCR9_EL1,  HV_SYS_REG_DBGBCR10_EL1, HV_SYS_REG_DBGBCR11_EL1,
  HV_SYS_REG_DBGBCR12_EL1, HV_SYS_REG_DBGBCR13_EL1, HV_SYS_REG_DBGBCR14_EL1, HV_SYS_REG_DBGBCR15_EL1,
};

static const hv_sys_reg_t kDbgBvrRegs[16] = {
  HV_SYS_REG_DBGBVR0_EL1,  HV_SYS_REG_DBGBVR1_EL1,  HV_SYS_REG_DBGBVR2_EL1,  HV_SYS_REG_DBGBVR3_EL1,
  HV_SYS_REG_DBGBVR4_EL1,  HV_SYS_REG_DBGBVR5_EL1,  HV_SYS_REG_DBGBVR6_EL1,  HV_SYS_REG_DBGBVR7_EL1,
  HV_SYS_REG_DBGBVR8_EL1,  HV_SYS_REG_DBGBVR9_EL1,  HV_SYS_REG_DBGBVR10_EL1, HV_SYS_REG_DBGBVR11_EL1,
  HV_SYS_REG_DBGBVR12_EL1, HV_SYS_REG_DBGBVR13_EL1, HV_SYS_REG_DBGBVR14_EL1, HV_SYS_REG_DBGBVR15_EL1,
};

/*
 * A step exception of the code hook in the step window: reports the instruction about to run and steps on,
 * without going through handleException, unless the hook wrote the pc, see onCodeStep. Returns false when it is not
 * one; handled is false when the hook threw.
 */
static bool step_on(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t elr);

static bool step_in_window(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t elr, bool *handled) {
  if(elr < hypervisor->step_begin || elr >= hypervisor->step_end || elr == hypervisor->step_skip) {
    return false;
  }
  uint64_t *control = hypervisor->step_ring;
  if(control && control[STEP_RING_MAP_ON] &&
     !((uint8_t *) control)[STEP_RING_MAP + (elr >> GUEST_PAGE_BITS) - control[STEP_RING_MAP_BASE]]) {
    return false; // a closed page, which the Java side opens
  }
  if(get_memory(hypervisor, elr) == nullptr) {
    return false;
  }
  if(hypervisor->interrupt_request) { // before the code hook of the instruction runs
    cpu->interrupted = true;
    *handled = true;
    return true;
  }
  if(env->CallBooleanMethod(hypervisor->callback, hypervisor->onCodeStep, (jlong) elr) == JNI_TRUE) {
    *handled = step_on(env, hypervisor, cpu, elr);
  } else { // the hook wrote the pc, or threw: a Java exception comes back as false, HotSpot's zeroed result
    *handled = !env->ExceptionCheck();
  }
  return true;
}

static uint64_t read_x(t_hypervisor_cpu cpu, int reg) {
  if(reg == 31) { // the zero register
    return 0;
  }
  uint64_t value = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, (hv_reg_t) (HV_REG_X0 + reg), &value));
  return value;
}

/*
 * The address an access goes to: TCR_EL1.TBI0 has the top byte ignored, where bit 55 selects TTBR0_EL1. The registers
 * and FAR_EL1 have it as the code gave it.
 */
static uint64_t untagged(uint64_t address) {
  return address & (1ULL << 55) ? address : address & ((1ULL << 56) - 1);
}

/*
 * SP_EL0 as cpu_loop read it after the run, or as a hook wrote it since.
 */
static uint64_t ldst_address(t_hypervisor hypervisor, t_hypervisor_cpu cpu, const t_ldst *ldst) {
  uint64_t address;
  if(ldst->rn == LDST_PC) {
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, &address));
  } else {
    address = ldst->rn == 31 ? hypervisor->sp : read_x(cpu, ldst->rn);
  }
  address += ldst->offset;
  if(ldst->rm >= 0) {
    uint64_t offset = read_x(cpu, ldst->rm);
    if(ldst->extend == EXTEND_UXTW) {
      offset = (uint32_t) offset;
    } else if(ldst->extend == EXTEND_SXTW) {
      offset = (uint64_t) (int64_t) (int32_t) offset;
    }
    address += offset << ldst->shift;
  }
  return untagged(address);
}

static void register_bytes(t_hypervisor_cpu cpu, const t_ldst *ldst, int reg, uint8_t bytes[16]) {
  if(ldst->simd) {
    hv_simd_fp_uchar16_t fp;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_simd_fp_reg(cpu->vcpu, (hv_simd_fp_reg_t) (HV_SIMD_FP_REG_Q0 + reg), &fp));
    memcpy(bytes, &fp, 16);
  } else {
    uint64_t value = read_x(cpu, reg);
    memcpy(bytes, &value, 8);
    memset(&bytes[8], 0, 8);
  }
}

/*
 * Calls the hooks whose range the access begins in. False when one threw.
 */
static bool report_access(JNIEnv *env, t_hypervisor hypervisor, bool write, uint64_t address, int size, uint64_t value) {
  for(int n = 0; n < 16; n++) {
    auto watch = &hypervisor->watches[n];
    if(watch->used && watch->write == write && address >= watch->begin && address <= watch->end) {
      // A Java exception comes back as false, HotSpot's zeroed result
      if(env->CallBooleanMethod(hypervisor->callback, hypervisor->onMemoryAccess, n, (jlong) address, size, (jlong) value) != JNI_TRUE) {
        return false;
      }
    }
  }
  return true;
}

/*
 * Whether EL0 faults reading, or writing, at the address: no page is mapped there, or its permissions do not allow it.
 */
static bool denies(t_hypervisor hypervisor, uint64_t address, bool write) {
  return (get_page_perms(hypervisor, address) & (write ? HV_MEMORY_WRITE : HV_MEMORY_READ)) == 0;
}

/*
 * Whether EL0 faults on the access: as unicorn tells, a byte of it is in a page EL0 may not read, or write, the first
 * or one it runs into.
 */
static bool faults_access(t_hypervisor hypervisor, uint64_t address, int size, bool write) {
  return denies(hypervisor, address, write) || denies(hypervisor, address + size - 1, write);
}

/*
 * Calls the hooks for size bytes at address, 8 at a time, with the values of a write, up to an access that faults,
 * see faults_access: it sets *faults, the instruction making no more. Like unicorn, a write is reported before it
 * faults, a read only when it can be done. False when a hook threw.
 */
static bool report_bytes(JNIEnv *env, t_hypervisor hypervisor, bool write, uint64_t address, const uint8_t *bytes, int size, bool *faults) {
  for(int off = 0; off < size; off += 8) {
    int chunk = size - off < 8 ? size - off : 8;
    *faults = faults_access(hypervisor, address + off, chunk, write);
    if(*faults && !write) {
      return true;
    }
    uint64_t value = 0;
    memcpy(&value, &bytes[off], chunk);
    if(!report_access(env, hypervisor, write, address + off, chunk, value)) {
      return false;
    }
    if(*faults) {
      return true;
    }
  }
  return true;
}

/*
 * Reports the accesses as unicorn does: each register on its own, 16 bytes as two 8-byte halves; an exclusive pair is
 * one access of both registers' bytes, 8 at a time: a w pair one of 8 bytes.
 */
static bool report_ldst(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, const t_ldst *ldst, uint64_t address) {
  uint8_t zero[16] = {};
  bool faults = false;
  if(ldst->kind == LDST_LOAD_EXCLUSIVE) {
    return report_bytes(env, hypervisor, false, address, zero, ldst->size * ldst->count, &faults);
  }
  uint8_t registers[4][16] = {};
  if(ldst->write) {
    for(int i = 0; i < ldst->count; i++) {
      register_bytes(cpu, ldst, ldst->regs[i], registers[i]);
    }
  }
  for(int element = ldst->lane; element < ldst->lane + ldst->elements && !faults; element++) {
    for(int i = 0; i < ldst->count && !faults; i++) {
      if(!report_bytes(env, hypervisor, ldst->write, address, &registers[i][element * ldst->size], ldst->size, &faults)) {
        return false;
      }
      address += ldst->size;
    }
  }
  return true;
}

/*
 * The bytes of the general registers of an exclusive or a compare and swap: of the first, and with a pair of the second
 * after them.
 */
static void general_bytes(t_hypervisor_cpu cpu, const t_ldst *ldst, int first, int second, uint8_t bytes[16]) {
  uint64_t value = read_x(cpu, first);
  memcpy(bytes, &value, ldst->size);
  if(ldst->count == 2) {
    value = read_x(cpu, second);
    memcpy(&bytes[ldst->size], &value, ldst->size);
  }
}

/*
 * An atomic memory operation or a compare and swap: a read, then a write of what it stores, which like unicorn is what
 * was there when the comparison fails.
 */
static bool report_atomic(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, const t_ldst *ldst) {
  uint64_t address = ldst_address(hypervisor, cpu, ldst);
  int size = ldst->size * ldst->count;
  uint8_t bytes[16] = {};
  bool faults = false;
  if(!report_bytes(env, hypervisor, false, address, bytes, size, &faults)) {
    return false;
  }
  if(faults) {
    return true;
  }
  memcpy(bytes, get_memory(hypervisor, address), size); // aligned, or in the 16 bytes a core may take it from
  if(ldst->kind == LDST_ATOMIC) {
    uint64_t value;
    memcpy(&value, bytes, sizeof(value));
    value = combine_atomic(ldst, value, read_x(cpu, ldst->rs));
    memcpy(bytes, &value, sizeof(value));
  } else {
    uint8_t compared[16];
    general_bytes(cpu, ldst, ldst->rs, ldst->rs + 1, compared);
    if(memcmp(bytes, compared, size) == 0) {
      general_bytes(cpu, ldst, ldst->regs[0], ldst->regs[1], bytes);
    }
  }
  return report_bytes(env, hypervisor, true, address, bytes, size, &faults);
}

/*
 * Like unicorn, a byte at a time: the block DCZID_EL0 gives, which the guest reads from the hardware too.
 */
static bool report_zero_block(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, const t_ldst *ldst) {
  uint64_t dczid;
  __asm__ volatile("mrs %0, dczid_el0" : "=r"(dczid));
  uint64_t block = 4ULL << (dczid & 0xf);
  uint64_t target = untagged(read_x(cpu, ldst->regs[0]));
  if(denies(hypervisor, target, true)) { // like unicorn, the store that faults is the one at the address given
    return report_access(env, hypervisor, true, target, 1, 0);
  }
  uint64_t address = target & ~(block - 1); // in the page of the address
  for(uint64_t i = 0; i < block; i++) {
    if(!report_access(env, hypervisor, true, address + i, 1, 0)) {
      return false;
    }
  }
  return true;
}

static bool report_unknown(JNIEnv *env, t_hypervisor hypervisor, uint64_t pc, uint32_t insn) {
  return env->CallBooleanMethod(hypervisor->callback, hypervisor->onUnknownAccess, (jlong) pc, (jint) insn) == JNI_TRUE;
}

static void set_mdscr_ss(t_hypervisor_cpu cpu, bool on) {
  uint64_t mdscr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, &mdscr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, on ? mdscr | 1 : mdscr & ~1ULL));
}

static void set_spsr_ss(t_hypervisor_cpu cpu, bool on) {
  uint64_t spsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, &spsr));
  uint64_t ss = com_github_unidbg_arm_backend_hypervisor_Hypervisor_PSTATE_00024SS;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, on ? spsr | ss : spsr & ~ss));
}

/*
 * The hooks of the accesses of the instruction at elr have been called: one that wrote the pc moves the code once the
 * instruction ran, see take_moved_pc.
 */
static void keep_moved_pc(t_hypervisor_cpu cpu, uint64_t elr) {
  if(cpu->pc_written) {
    cpu->pc_written = false;
    cpu->moved = true;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, &cpu->moved_pc));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, elr));
  }
}

/*
 * The step exception after that instruction: the code goes on at the pc written.
 */
static uint64_t take_moved_pc(t_hypervisor_cpu cpu) {
  cpu->moved = false;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, cpu->moved_pc));
  return cpu->moved_pc;
}

static void set_watchpoints(t_hypervisor hypervisor, t_hypervisor_cpu cpu, bool on) {
  for(int n = 0; n < 16; n++) {
    if(hypervisor->watches[n].used) {
      HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, kDbgWcrRegs[n], on ? hypervisor->watches[n].dbgwcr : 0));
    }
  }
  cpu->watch_off = !on;
}

/*
 * Runs the instruction a watchpoint stopped, which has been reported, with the watchpoints off; the step
 * exception after it turns them back on.
 */
static void step_over(t_hypervisor hypervisor, t_hypervisor_cpu cpu) {
  set_watchpoints(hypervisor, cpu, false);
  if(!cpu->java_step) {
    set_mdscr_ss(cpu, true);
  }
  set_spsr_ss(cpu, true);
}

/*
 * The watchpoints back on, and stepping as the Java side has it.
 */
static void end_step_over(t_hypervisor hypervisor, t_hypervisor_cpu cpu) {
  set_watchpoints(hypervisor, cpu, true);
  cpu->exclusive_stepping = false;
  cpu->moved = false;
  if(!cpu->java_step) {
    set_mdscr_ss(cpu, false);
  }
}

static void set_exclusive_monitor(t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t address, int size) {
  auto data = (uint8_t *) get_memory(hypervisor, address);
  if(data == nullptr) { // unmapped: the load-exclusive faults
    cpu->exclusive_address = UINT64_MAX;
    return;
  }
  cpu->exclusive_address = address;
  cpu->exclusive_size = size;
  memcpy(cpu->exclusive_value, data, size);
}

/*
 * Does a store-exclusive here, which never succeeds when it runs after an exception: it succeeds when it stores
 * what the monitor holds, the address and size of the last load-exclusive and the bytes still there; with
 * assume_monitor, the load-exclusive ran unwatched and set the monitor the exception cleared, with nothing else
 * running in between, unless the code left for an emu_interrupt: then it may fail, as after any exception. Like
 * unicorn, a success reports a read and then a write of all the bytes, 8 at a time.
 */
static bool store_exclusive(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, const t_ldst *ldst, uint64_t elr, bool assume_monitor) {
  uint64_t address = ldst_address(hypervisor, cpu, ldst);
  auto data = (uint8_t *) get_memory(hypervisor, address);
  if(data == nullptr) {
    char msg[256];
    snprintf(msg, sizeof(msg), "Store-exclusive to unmapped memory: pc=0x%llx, address=0x%llx", elr, address);
    env->ThrowNew(cHypervisorException, msg);
    return false;
  }
  int size = ldst->size * ldst->count;
  bool success = (assume_monitor && !cpu->exclusive_lost) || (address == cpu->exclusive_address && size == cpu->exclusive_size &&
                                    memcmp(data, cpu->exclusive_value, size) == 0);
  cpu->exclusive_address = UINT64_MAX;
  cpu->exclusive_lost = false;
  if(success) {
    uint8_t bytes[16];
    general_bytes(cpu, ldst, ldst->regs[0], ldst->regs[1], bytes);
    uint8_t zero[16] = {};
    bool faults = false; // the page is mapped, which an aligned access does not leave
    if(!report_bytes(env, hypervisor, false, address, zero, size, &faults) || !report_bytes(env, hypervisor, true, address, bytes, size, &faults)) {
      return false;
    }
    memcpy(data, bytes, size);
  }
  if(ldst->rs != 31) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, (hv_reg_t) (HV_REG_X0 + ldst->rs), success ? 0 : 1));
  }
  if(!cpu->pc_written) { // by a hook
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, elr + 4));
  }
  if(cpu->exclusive_stepping) {
    end_step_over(hypervisor, cpu);
  }
  // With the Java side stepping, SS clear takes the step exception before the next instruction runs, to report it
  set_spsr_ss(cpu, false);
  return true;
}

/*
 * Whether a read hook watches the address: a load-exclusive from it stops at the watchpoint, which sets the monitor.
 */
static bool read_watched(t_hypervisor hypervisor, uint64_t address) {
  for(int n = 0; n < 16; n++) {
    auto watch = &hypervisor->watches[n];
    if(watch->used && !watch->write && address >= watch->begin && address <= watch->end) {
      return true;
    }
  }
  return false;
}

/*
 * Whether any read or write hook is on.
 */
static bool watching(t_hypervisor hypervisor) {
  for(int n = 0; n < 16; n++) {
    if(hypervisor->watches[n].used) {
      return true;
    }
  }
  return false;
}

/*
 * A data abort of the instruction at elr before any watchpoint stopped it, as the hardware takes one for a write whose
 * first byte EL0 may not write: like unicorn, which calls the write hooks before it faults, reports its writes up to
 * the one that faults, and the read of an atomic memory operation from memory EL0 may read but not write. A
 * store-exclusive that faults reports nothing, as at a watchpoint, nor does an alignment fault, which comes before the
 * accesses. False with a Java exception.
 */
static bool report_aborted_write(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t esr, uint64_t elr) {
  if(!watching(hypervisor) || (esr & 0x3f) == 0x21) {
    return true;
  }
  uint32_t insn = *(uint32_t *) get_memory(hypervisor, elr);
  t_ldst ldst;
  decode_ldst(insn, &ldst);
  switch(ldst.kind) {
    case LDST_PLAIN:
      return !ldst.write || report_ldst(env, hypervisor, cpu, &ldst, ldst_address(hypervisor, cpu, &ldst));
    case LDST_ZERO_BLOCK:
      return report_zero_block(env, hypervisor, cpu, &ldst);
    case LDST_ATOMIC:
    case LDST_COMPARE_SWAP:
      return report_atomic(env, hypervisor, cpu, &ldst);
    case LDST_LOAD_EXCLUSIVE:
    case LDST_STORE_EXCLUSIVE:
      return true;
    default: // a write the decoder does not know, as at a watchpoint
      return (esr & (1 << 6)) == 0 || report_unknown(env, hypervisor, elr, insn);
  }
}

/*
 * A watchpoint stopped an instruction before its accesses: reports them to the hooks and steps over it.
 */
static bool on_watchpoint(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t elr) {
  uint32_t insn = *(uint32_t *) get_memory(hypervisor, elr);
  t_ldst ldst;
  decode_ldst(insn, &ldst);
  switch(ldst.kind) {
    case LDST_PLAIN:
      if(!report_ldst(env, hypervisor, cpu, &ldst, ldst_address(hypervisor, cpu, &ldst))) {
        return false;
      }
      break;
    case LDST_LOAD_EXCLUSIVE: {
      uint64_t address = ldst_address(hypervisor, cpu, &ldst);
      if(!report_ldst(env, hypervisor, cpu, &ldst, address)) {
        return false;
      }
      if(!cpu->java_step) { // Stepping, step_on set the monitor before it
        set_exclusive_monitor(hypervisor, cpu, address, ldst.size * ldst.count);
        cpu->exclusive_stepping = true;
        cpu->exclusive_steps = 0;
      }
      break;
    }
    case LDST_STORE_EXCLUSIVE: {
      // Where reads are watched too, a load-exclusive from the address stopped and set the monitor, which then holds
      // what the guest did; else one ran unwatched, as did any CLREX, and the monitor it set is assumed
      uint64_t address = ldst_address(hypervisor, cpu, &ldst);
      return store_exclusive(env, hypervisor, cpu, &ldst, elr, !read_watched(hypervisor, address));
    }
    case LDST_ZERO_BLOCK:
      if(!report_zero_block(env, hypervisor, cpu, &ldst)) {
        return false;
      }
      break;
    case LDST_ATOMIC:
    case LDST_COMPARE_SWAP:
      if(!report_atomic(env, hypervisor, cpu, &ldst)) {
        return false;
      }
      break;
    default:
      if(!report_unknown(env, hypervisor, elr, insn)) {
        return false;
      }
      break;
  }
  keep_moved_pc(cpu, elr);
  step_over(hypervisor, cpu);
  return true;
}

/*
 * Calls the hooks whose range a recorded access begins in, with the record whose registers they read. The value of
 * a read is known when the record of the registers after it is there. False when one threw.
 */
static bool report_ring_access(JNIEnv *env, t_hypervisor hypervisor, int record, bool write, uint64_t address, int size, uint64_t value, bool known) {
  for(int n = 0; n < 16; n++) {
    auto watch = &hypervisor->watches[n];
    if(watch->used && watch->write == write && address >= watch->begin && address <= watch->end) {
      // A Java exception comes back as false, HotSpot's zeroed result
      if(env->CallBooleanMethod(hypervisor->callback, hypervisor->onRingAccess, record, n, (jlong) address, size, (jlong) value, (jboolean) known) != JNI_TRUE) {
        return false;
      }
    }
  }
  return true;
}

/*
 * The accesses of the instruction a watch record holds the registers before, decoded like on_watchpoint does and
 * reported the same way: what a write stores from the registers before, what a load read from the ones after.
 */
static bool replay_watch(JNIEnv *env, t_hypervisor hypervisor, int record, const uint64_t *before, const uint64_t *after) {
  uint64_t pc = before[STEP_RECORD_PC];
  uint32_t insn = *(uint32_t *) get_memory(hypervisor, pc);
  t_ldst ldst;
  decode_ldst(insn, &ldst);
  if(ldst.kind != LDST_PLAIN) { // the guest leaves exclusive, atomic, SIMD and FP accesses and DC ZVA to on_watchpoint
    return report_unknown(env, hypervisor, pc, insn);
  }
  uint64_t address = before[ldst.rn] + ldst.offset; // a record has the sp at 31, and the pc at LDST_PC
  if(ldst.rm >= 0) {
    uint64_t offset = ldst.rm == 31 ? 0 : before[ldst.rm];
    if(ldst.extend == EXTEND_UXTW) {
      offset = (uint32_t) offset;
    } else if(ldst.extend == EXTEND_SXTW) {
      offset = (uint64_t) (int64_t) (int32_t) offset;
    }
    address += offset << ldst.shift;
  }
  address = untagged(address);
  const uint64_t *regs = ldst.write ? before : after;
  for(int i = 0; i < ldst.count; i++) {
    // As report_bytes: it faulted there, without the record after it
    bool faults = faults_access(hypervisor, address + i * ldst.size, ldst.size, ldst.write);
    if(faults && !ldst.write) {
      break;
    }
    int reg = ldst.regs[i];
    // A load into the zero register keeps nothing of what it read
    bool known = ldst.write || (after != nullptr && reg != 31);
    uint64_t value = !known || reg == 31 ? 0 : regs[reg];
    if(ldst.size < 8) {
      value &= (1ULL << (ldst.size * 8)) - 1;
    }
    if(!report_ring_access(env, hypervisor, record, ldst.write, address + i * ldst.size, ldst.size, value, known)) {
      return false;
    }
    if(faults) {
      break;
    }
  }
  return true;
}

/*
 * Hands the records to the Java side in order: each run of step records at once, the accesses of each watch record.
 * False when a hook threw.
 */
static bool drain_ring(JNIEnv *env, t_hypervisor hypervisor, uint64_t *control) {
  uint64_t end = control[STEP_RING_CUR];
  if(end == STEP_RING_BASE) {
    return true;
  }
  control[STEP_RING_CUR] = STEP_RING_BASE;
  auto records = (const uint64_t *) ((const uint8_t *) control + STEP_RING_CONTROL_SIZE);
  int count = (int) ((end - STEP_RING_BASE) / STEP_RING_RECORD_SIZE);
  for(int i = 0; i < count;) {
    const uint64_t *record = &records[(size_t) i * STEP_RING_RECORD_WORDS];
    uint64_t kind = record[STEP_RECORD_KIND];
    if(kind == STEP_RECORD_STEP) {
      int j = i + 1;
      while(j < count && records[(size_t) j * STEP_RING_RECORD_WORDS + STEP_RECORD_KIND] == STEP_RECORD_STEP) {
        j++;
      }
      // A Java exception comes back as false, HotSpot's zeroed result
      if(env->CallBooleanMethod(hypervisor->callback, hypervisor->onStepRing, i, j - i) != JNI_TRUE) {
        return false;
      }
      i = j;
    } else if(kind == STEP_RECORD_WATCH) {
      // The post record is missing when the instruction left the guest before its step exception
      const uint64_t *after = i + 1 < count && record[STEP_RING_RECORD_WORDS + STEP_RECORD_KIND] == STEP_RECORD_POST ? &record[STEP_RING_RECORD_WORDS] : nullptr;
      if(!replay_watch(env, hypervisor, i, record, after)) {
        return false;
      }
      i += after ? 2 : 1;
    } else {
      char msg[128];
      snprintf(msg, sizeof(msg), "Step ring record %d of %d has kind %llu: pc=0x%llx", i, count, kind, record[STEP_RECORD_PC]);
      env->ThrowNew(cHypervisorException, msg);
      return false;
    }
  }
  return true;
}

// A sequence that leaves without a store-exclusive steps this many instructions before the watchpoints come back: the
// 128 bytes the two may be apart for the architecture to have their loop end
#define EXCLUSIVE_MAX_STEPS 32

/*
 * A step through an exclusive sequence with the watchpoints off: reports the accesses of the instruction about to
 * run itself, and does the store-exclusive.
 */
static bool exclusive_step(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t elr) {
  auto code = (uint32_t *) get_memory(hypervisor, elr);
  if(code == nullptr) { // the fetch faults
    end_step_over(hypervisor, cpu);
    return true;
  }
  uint32_t insn = *code;
  t_ldst ldst;
  decode_ldst(insn, &ldst);
  if(ldst.kind == LDST_STORE_EXCLUSIVE) {
    return store_exclusive(env, hypervisor, cpu, &ldst, elr, false);
  }
  bool clrex = (insn & 0xfffff0ff) == 0xd503305f;
  if(clrex) {
    cpu->exclusive_address = UINT64_MAX;
  }
  if(clrex || ++cpu->exclusive_steps > EXCLUSIVE_MAX_STEPS) {
    end_step_over(hypervisor, cpu);
    return true;
  }
  switch(ldst.kind) {
    case LDST_PLAIN:
      if(!report_ldst(env, hypervisor, cpu, &ldst, ldst_address(hypervisor, cpu, &ldst))) {
        return false;
      }
      break;
    case LDST_LOAD_EXCLUSIVE: {
      uint64_t address = ldst_address(hypervisor, cpu, &ldst);
      if(!report_ldst(env, hypervisor, cpu, &ldst, address)) {
        return false;
      }
      set_exclusive_monitor(hypervisor, cpu, address, ldst.size * ldst.count);
      break;
    }
    case LDST_ZERO_BLOCK:
      if(!report_zero_block(env, hypervisor, cpu, &ldst)) {
        return false;
      }
      break;
    case LDST_ATOMIC:
    case LDST_COMPARE_SWAP:
      if(!report_atomic(env, hypervisor, cpu, &ldst)) {
        return false;
      }
      break;
    case LDST_UNKNOWN:
      if(!report_unknown(env, hypervisor, elr, insn)) {
        return false;
      }
      break;
    default:
      break;
  }
  keep_moved_pc(cpu, elr);
  set_spsr_ss(cpu, true);
  return true;
}

/*
 * Steps on from the instruction a step exception of the Java side's stepping stopped before, with the next step
 * exception after it. Every step exception clears the exclusive monitor, so a stepped store-exclusive would always
 * fail and an LDXR / STXR loop retry forever: like unicorn, the monitor is kept here instead. A load-exclusive runs
 * and sets it to its address, its size and the bytes there; CLREX runs and clears it; a store-exclusive is done
 * here and skipped. False when a hook threw.
 */
static bool step_on(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t elr) {
  auto code = (uint32_t *) get_memory(hypervisor, elr);
  if(code != nullptr) { // else the fetch faults
    t_ldst ldst;
    decode_ldst(*code, &ldst);
    if(ldst.kind == LDST_STORE_EXCLUSIVE) {
      return store_exclusive(env, hypervisor, cpu, &ldst, elr, false);
    }
    if(ldst.kind == LDST_LOAD_EXCLUSIVE) {
      set_exclusive_monitor(hypervisor, cpu, ldst_address(hypervisor, cpu, &ldst), ldst.size * ldst.count);
    } else if((*code & 0xfffff0ff) == 0xd503305f) { // CLREX
      cpu->exclusive_address = UINT64_MAX;
    }
  }
  set_spsr_ss(cpu, true);
  return true;
}

/*
 * A load from the pages of set_kernel_pages, which the guest cannot map: they are in the TTBR1_EL1 half, which
 * TCR_EL1.EPD1 turns off, so it faults with a translation fault at level 0. Gives its register the value and goes on
 * after it. False with an exception thrown for an instruction not known yet.
 */
static bool kernel_pages_read(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t elr, uint64_t far) {
  uint32_t insn = *(uint32_t *) get_memory(hypervisor, elr);
  uint64_t offset = far - hypervisor->kernel_pages;
  size_t size = 1ULL << (insn >> 30);
  // LDRB, LDRH or LDR of a general register, unsigned offset: size 111 0 01 01 imm12 Rn Rt
  // LDUR of 64 bits: 11 111 0 00 01 0 imm9 00 Rn Rt, which malloc of iOS 8 and 9 has
  bool known = (insn & 0x3fc00000) == 0x39400000 || (insn & 0xffe00c00) == 0xf8400000;
  if(!known || offset + size > hypervisor->kernel_pages_size) {
    char msg[192];
    snprintf(msg, sizeof(msg), "Read of a page of the kernel by an instruction not decoded yet: pc=0x%llx, address=0x%llx, insn=0x%08x", elr, far, insn);
    env->ThrowNew(cHypervisorException, msg);
    return false;
  }
  int rt = (int) (insn & 0x1f);
  if(rt != 31) { // the zero register keeps nothing
    uint64_t value = 0;
    memcpy(&value, hypervisor->kernel_memory + offset, size);
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, (hv_reg_t) (HV_REG_X0 + rt), value));
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, elr + 4));
  return true;
}

/*
 * An MRS or MSR that Hypervisor.framework traps to EL2. It traps the physical counter, which CNTKCTL_EL1 lets EL0 read:
 * CNTPCT_EL0 gets the count CNTVCT_EL0 shows, as on unicorn, where the two are equal. False with an exception thrown
 * for any other register.
 */
static bool system_register_trap(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu, uint64_t syndrome) {
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_PC, &pc));
  // ISS: Op0 [21:20], Op2 [19:17], Op1 [16:14], CRn [13:10], Rt [9:5], CRm [4:1], direction [0], 1 for MRS
  bool read = (syndrome & 1) != 0;
  uint32_t op0 = (syndrome >> 20) & 3;
  uint32_t op2 = (syndrome >> 17) & 7;
  uint32_t op1 = (syndrome >> 14) & 7;
  uint32_t crn = (syndrome >> 10) & 0xf;
  uint32_t rt = (syndrome >> 5) & 0x1f;
  uint32_t crm = (syndrome >> 1) & 0xf;
  if(!read || op0 != 3 || op1 != 3 || crn != 14 || crm != 0 || op2 != 1) { // not MRS Xt, CNTPCT_EL0
    auto insn = (uint32_t *) get_memory(hypervisor, pc);
    char msg[256];
    snprintf(msg, sizeof(msg), "System register access not emulated yet: pc=0x%llx, insn=0x%08x, %s op0=%u, op1=%u, CRn=%u, CRm=%u, op2=%u, Rt=%u, syndrome=0x%llx",
             pc, insn ? *insn : 0, read ? "MRS" : "MSR", op0, op1, crn, crm, op2, rt, syndrome);
    env->ThrowNew(cHypervisorException, msg);
    return false;
  }
  if(rt != 31) { // the zero register keeps nothing
    uint64_t offset = 0;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_vtimer_offset(cpu->vcpu, &offset));
    // The guest's virtual count is the host's mach_absolute_time less the vtimer offset
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, (hv_reg_t) (HV_REG_X0 + rt), mach_absolute_time() - offset));
  }
  // The instruction is done: the software step state machine moves on as if it ran, with PSTATE.SS cleared
  uint64_t cpsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_CPSR, &cpsr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_CPSR, cpsr & ~(1ULL << 21)));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_PC, pc + 4));
  return true;
}

static bool handle_exception(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu) {
  uint64_t syndrome = cpu->vcpu_exit->exception.syndrome;
  uint32_t ec = syn_get_ec(syndrome);
  cpu->pc_written = false;
  switch(ec) {
    case EC_AA64_HVC: { // Exception Class 0x16 is "HVC instruction execution in AArch64 state, when HVC is not disabled."
      uint64_t esr = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ESR_EL1, &esr));
      uint64_t elr;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, &elr));
      uint32_t guest_ec = (esr >> ARM_EL_EC_SHIFT) & 0x3f;
      bool step = guest_ec == EC_SOFTWARESTEP;
      uint64_t far = 0;
      if(step) {
        if(cpu->moved) {
          elr = take_moved_pc(cpu);
          if(hypervisor->stop_request) { // by the hook too
            return true;
          }
        }
        if(cpu->exclusive_stepping) {
          return exclusive_step(env, hypervisor, cpu, elr);
        }
        if(cpu->watch_off) { // after the instruction a watchpoint stopped
          end_step_over(hypervisor, cpu);
          if(!cpu->java_step) {
            return true;
          }
        }
        bool handled;
        if(step_in_window(env, hypervisor, cpu, elr, &handled)) {
          return handled;
        }
      } else if(guest_ec == EC_WATCHPOINT) {
        return on_watchpoint(env, hypervisor, cpu, elr);
      } else { // FAR is UNKNOWN after a software step
        // Before the hooks are called: the runs they start take exceptions of their own
        HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_FAR_EL1, &far));
        far = untagged(far);
        if(cpu->watch_off) {
          if(guest_ec != EC_INSNABORT) { // the instruction stepped over stopped with another exception: reported
            end_step_over(hypervisor, cpu);
          } // else it is still to run: a run that the hook started closed its page
        } else if(guest_ec == EC_DATAABORT && !cpu->ring_stepped_over && !report_aborted_write(env, hypervisor, cpu, esr, elr)) {
          return false;
        }
      }
      // A read with a translation fault at level 0 in the pages of the kernel
      if(guest_ec == EC_DATAABORT && (esr & 0x7f) == 0x04 && far - hypervisor->kernel_pages < hypervisor->kernel_pages_size) {
        return kernel_pages_read(env, hypervisor, cpu, elr, far);
      }
      uint64_t cpsr = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, &cpsr));
      // A Java exception comes back as false, HotSpot's zeroed result: the loop stops with it pending
      bool handled = env->CallBooleanMethod(hypervisor->callback, hypervisor->handleException, esr, far, elr, cpsr) == JNI_TRUE;
      if(guest_ec == EC_AA64_SVC && cpu->java_step) {
        set_spsr_ss(cpu, false); // the svc ran: a callback that set stepping going sees the instruction after it too
      }
      return handled;
    }
    case EC_SYSTEMREGISTERTRAP:
      return system_register_trap(env, hypervisor, cpu, syndrome);
    case EC_AA64_SVC:
    default: {
      uint64_t virtAddr = cpu->vcpu_exit->exception.virtual_address;

      uint64_t pc = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_PC, &pc));
      uint64_t elr = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, &elr));
      uint64_t cpsr = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, &cpsr));
      uint64_t sp = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SP_EL0, &sp));
      uint64_t esr = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ESR_EL1, &esr));
      uint64_t far = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_FAR_EL1, &far));
      env->CallVoidMethod(hypervisor->callback, hypervisor->handleUnknownException, ec, esr, far, virtAddr);
      fprintf(stderr, "Unexpected VM exception: 0x%llx, EC 0x%x, VirtAddr 0x%llx, IPA 0x%llx, PC 0x%llx, ELR_EL1 0x%llx, SPSR_EL1 0x%llx, SP_EL0 0x%llx, ESR_EL1 0x%llx, FAR_EL1 0x%llx\n",
                          syndrome,
                          ec,
                          virtAddr,
                          cpu->vcpu_exit->exception.physical_address,
                          pc,
                          elr,
                          cpsr,
                          sp,
                          esr,
                          far
                      );
      return false;
    }
  }
}

/*
 * Whether the guest left for memory that stage 2 does not have. An abort of its own stage 1 is one that its EL1 takes.
 */
static bool is_stage2_abort(t_hypervisor_cpu cpu) {
  uint32_t ec = syn_get_ec(cpu->vcpu_exit->exception.syndrome);
  return ec == EC_DATAABORT || ec == EC_INSNABORT;
}

static void sync_sys_reg(t_hypervisor_cpu cpu, hv_sys_reg_t reg, uint64_t value, uint64_t *held) {
  if(!cpu->sys_regs_known || *held != value) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, reg, value));
    *held = value;
  }
}

/*
 * Has EL1 invalidate the TLB on the way back to EL0: the code at TLB_INVALIDATION, which ends with an eret as the
 * vectors do behind the hvc the guest left with. Where EL0 itself left, or is to start, that eret goes there.
 */
static void invalidate_tlb(t_hypervisor hypervisor, t_hypervisor_cpu cpu) {
  hypervisor->tlb_stale = false;
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_PC, &pc));
  if(pc < VECTORS || pc >= VECTORS + HVF_PAGE_SIZE) {
    uint64_t cpsr = 0;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_CPSR, &cpsr));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, pc));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, cpsr));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_CPSR, PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT | PSR_MODE_EL1h));
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_PC, TLB_INVALIDATION));
}

/*
 * Whether the code can leave for an emu_interrupt where the vCPU stopped, and go on there later as if it had not: not
 * while the Java side steps, as the code hook of the instruction to run next has been called, see step_in_window, nor
 * with an instruction half done that a watchpoint stopped. A vCPU that hv_vcpus_exit stopped in EL1, on its way in or
 * out, has the registers of EL0 in part. ELR_EL1 and SPSR_EL1 hold the pc and pstate of EL0 after.
 */
static bool can_leave(t_hypervisor hypervisor, t_hypervisor_cpu cpu) {
  uint64_t *ring = hypervisor->step_ring;
  if(cpu->java_step || cpu->watch_off || cpu->moved || (ring && ring[STEP_RING_IN_STEP_OVER])) {
    return false;
  }
  uint64_t cpsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_CPSR, &cpsr));
  if((cpsr & PSR_MODE_MASK) != PSR_MODE_EL0t) {
    return cpu->vcpu_exit->reason != HV_EXIT_REASON_CANCELED;
  }
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_PC, &pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, cpsr));
  return true;
}

/*
 * Has the code leave for an emu_interrupt, with the exclusive monitor lost: the others that run may store there.
 */
static int leave_interrupted(t_hypervisor hypervisor, t_hypervisor_cpu cpu) {
  hypervisor->interrupt_request = false;
  cpu->interrupted = false;
  cpu->exclusive_address = UINT64_MAX;
  cpu->exclusive_lost = true;
  return com_github_unidbg_arm_backend_hypervisor_Hypervisor_INTERRUPTED;
}

static int cpu_loop(JNIEnv *env, t_hypervisor hypervisor, t_hypervisor_cpu cpu) {
  hypervisor->stop_request = false;
  hypervisor->interrupt_request = false;
  cpu->interrupted = false;
  while(true) {
    if(hypervisor->tlb_stale) {
      invalidate_tlb(hypervisor, cpu);
    }
    sync_sys_reg(cpu, HV_SYS_REG_CPACR_EL1, hypervisor->cpacr, &cpu->cpacr);
    sync_sys_reg(cpu, HV_SYS_REG_TPIDR_EL0, hypervisor->tpidr, &cpu->tpidr);
    sync_sys_reg(cpu, HV_SYS_REG_TPIDRRO_EL0, hypervisor->tpidrro, &cpu->tpidrro);
    sync_sys_reg(cpu, HV_REG_SP, hypervisor->sp, &cpu->sp);
    uint64_t *ring = hypervisor->step_ring;
    if(ring) {
      sync_sys_reg(cpu, HV_SYS_REG_SP_EL1, STEP_RING_CONTROL, &cpu->sp_el1);
      // An emu_interrupt waits for the next step exception to leave the guest
      bool take = hypervisor->step_ring_on && cpu->java_step && !cpu->watch_off && !cpu->exclusive_stepping && !hypervisor->interrupt_request;
      ring[STEP_RING_BEGIN] = take ? hypervisor->step_begin : 0;
      ring[STEP_RING_END] = take ? hypervisor->step_end : 0;
      ring[STEP_RING_SKIP] = hypervisor->step_skip;
      ring[STEP_RING_WATCH_ON] = hypervisor->watch_ring_on && !hypervisor->interrupt_request;
      ring[STEP_RING_CODE_STEP] = cpu->java_step;
    }
    cpu->sys_regs_known = true;
    HYP_ASSERT_SUCCESS(hv_vcpu_run(cpu->vcpu));
    if(cpu->vcpu_exit->reason == HV_EXIT_REASON_CANCELED && !(hypervisor->interrupt_request && can_leave(hypervisor, cpu))) {
      continue; // The next exit, or the next emu_interrupt, may find it where it can leave
    }
    if(cpu->vcpu_exit->reason == HV_EXIT_REASON_EXCEPTION && is_stage2_abort(cpu)) {
      if(fill_page(hypervisor, cpu->vcpu_exit->exception.physical_address)) {
        continue; // The instruction runs again, with the state that it had
      }
      if(env->ExceptionCheck()) {
        return 1;
      }
    }
    cpu->ring_stepped_over = ring && ring[STEP_RING_IN_STEP_OVER];
    if(cpu->ring_stepped_over) {
      // The instruction a watchpoint stopped left the guest before its step exception: the watchpoints back on and
      // stepping as the Java side has it
      ring[STEP_RING_IN_STEP_OVER] = 0;
      uint64_t mdscr = 0;
      HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, &mdscr));
      mdscr |= 1 << 15; // MDE
      mdscr = cpu->java_step ? mdscr | 1 : mdscr & ~1ULL;
      HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, mdscr));
    }
    // What the guest recorded comes before whatever stopped it
    if(ring && !drain_ring(env, hypervisor, ring)) {
      return 1;
    }
    // EL0 code moves SP_EL0 and may write TPIDR_EL0; it cannot write CPACR_EL1 or TPIDRRO_EL0, nor does the
    // exception vector
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_REG_SP, &cpu->sp));
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_TPIDR_EL0, &cpu->tpidr));
    hypervisor->sp = cpu->sp;
    hypervisor->tpidr = cpu->tpidr;

    switch(cpu->vcpu_exit->reason) {
      case HV_EXIT_REASON_EXCEPTION: {
        if(handle_exception(env, hypervisor, cpu)) {
          break;
        } else {
          return 1;
        }
      }
      case HV_EXIT_REASON_CANCELED:
        return leave_interrupted(hypervisor, cpu);
      default:
        fprintf(stderr, "Unexpected VM exit reason: %d\n", cpu->vcpu_exit->reason);
        abort();
        break;
    }

    if(hypervisor->stop_request && !cpu->moved) { // else once the instruction ended and the pc is the one written
      break;
    }
    if(cpu->interrupted || (hypervisor->interrupt_request && can_leave(hypervisor, cpu))) {
      return leave_interrupted(hypervisor, cpu);
    }
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_HypervisorFactory
 * Method:    testVcpu
 * Signature: ()V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_HypervisorFactory_testVcpu
  (JNIEnv *env, jclass clazz) {
  auto cpu = (t_hypervisor_cpu) calloc(1, sizeof(struct hypervisor_cpu));
  HYP_ASSERT_SUCCESS(hv_vcpu_create(&cpu->vcpu, &cpu->vcpu_exit, nullptr));
  vcpu_count.fetch_add(1);
  void *vcpu = lookupVcpu(cpu->vcpu);
  printf("do test cpu=%llu, vcpu=%p\n", cpu->vcpu, vcpu);
  HYP_ASSERT_SUCCESS(hv_vcpu_destroy(cpu->vcpu));
  vcpu_count.fetch_sub(1);
  free(cpu);
}

static const char* hv_return_string(hv_return_t ret) {
  switch (ret) {
    case HV_SUCCESS: return "HV_SUCCESS";
    case HV_ERROR: return "HV_ERROR(the operation was unsuccessful)";
    case HV_BUSY: return "HV_BUSY(the owning resource was busy)";
    case HV_BAD_ARGUMENT: return "HV_BAD_ARGUMENT(invalid argument)";
    case HV_NO_RESOURCES: return "HV_NO_RESOURCES(host had no resources available)";
    case HV_NO_DEVICE: return "HV_NO_DEVICE(no VM or vCPU was available)";
    case HV_UNSUPPORTED: return "HV_UNSUPPORTED(operation not supported by the hypervisor)";
    default: return "UNKNOWN";
  }
}

static t_hypervisor_cpu get_hypervisor_cpu(JNIEnv *env, t_hypervisor hypervisor) {
  auto cpu = (t_hypervisor_cpu) pthread_getspecific(hypervisor->cpu_key);
  if(cpu) {
    return cpu;
  } else {
    cpu = (t_hypervisor_cpu) calloc(1, sizeof(struct hypervisor_cpu));
    hv_return_t ret = hv_vcpu_create(&cpu->vcpu, &cpu->vcpu_exit, nullptr);
    if (ret != HV_SUCCESS) {
      uint32_t max_vcpu = 0;
      hv_vm_get_max_vcpu_count(&max_vcpu);
      char msg[256];
      snprintf(msg, sizeof(msg), "hv_vcpu_create failed: 0x%x(%s), vcpu_count=%d, max_vcpu=%u at %s:%d", ret, hv_return_string(ret), vcpu_count.load(), max_vcpu, __FILE__, __LINE__);
      free(cpu);
      env->ThrowNew(cHypervisorException, msg);
      return nullptr;
    }
    vcpu_count.fetch_add(1);
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_VBAR_EL1, VECTORS));
    // Stage 1 translates through the tables of Stage1PageTables
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_MAIR_EL1, 0xff)); // attribute 0: Normal, write-back, allocating
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_TCR_EL1,
        (64 - PAGE_TABLE_ADDRESS_SPACE_BITS) // T0SZ: 36-bit addresses, the walk starting at level 1
        | 1ULL << 8 | 1ULL << 10 | 3ULL << 12 // table walks write-back and inner shareable, a 4 KB granule
        | 1ULL << 23                          // EPD1: no walks through TTBR1_EL1
        | 1ULL << 32                          // IPS: 36-bit output addresses
        | 1ULL << 37));                       // TBI0: the top byte of an address is ignored, as Linux and iOS have it
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_TTBR0_EL1,
        STAGE1_TABLES));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SCTLR_EL1, 0x4c5d865)); // M on
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_CNTV_CVAL_EL0, 0x0));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_CNTV_CTL_EL0, 0x0));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_CNTKCTL_EL1, 0x303));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_MIDR_EL1, 0x410fd083));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ID_AA64MMFR0_EL1, 0x5));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ID_AA64MMFR2_EL1, 0x10000));

    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, 1 << 15)); // MDSCR_EL1.MDE
    uint64_t id_aa64dfr0 = 0;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ID_AA64DFR0_EL1, &id_aa64dfr0));
    uint8_t BRPs = (id_aa64dfr0 >> 12) & 0xf;
    uint8_t WRPs = (id_aa64dfr0 >> 20) & 0xf;
    cpu->BRPs = BRPs + 1;
    cpu->WRPs = WRPs + 1;

    // Trap debug access (BRK)
    HYP_ASSERT_SUCCESS(hv_vcpu_set_trap_debug_exceptions(cpu->vcpu, false));
    // The step ring handler turns the watchpoints off and on through MDSCR_EL1 itself
    HYP_ASSERT_SUCCESS(hv_vcpu_set_trap_debug_reg_accesses(cpu->vcpu, false));
    assert(pthread_setspecific(hypervisor->cpu_key, cpu) == 0);

    if(!hypervisor->is64Bit) {
      abort();
    }

    return cpu;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    getCpuContext
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_getCpuContext
        (JNIEnv *env, jclass clazz, jlong handle) {
    auto hypervisor = (t_hypervisor) handle;
    t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
    if (!cpu) return 0;
    return (jlong) _hv_vcpu_get_context(cpu->vcpu);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    lookupVcpu
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_lookupVcpu
    (JNIEnv *env, jclass clazz, jlong handle) {
    auto hypervisor = (t_hypervisor) handle;
    t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
    if (!cpu) return 0;
    // diagnostics only: resolved on demand, cpu->cpu is not populated on macOS 27+
    return (jlong) lookupVcpu(cpu->vcpu);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    getVCpus
 * Signature: ()J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_getVCpus
        (JNIEnv *env, jclass clazz) {
    return (jlong) find_vcpus();
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    getBRPs
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_getBRPs
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return 0;
  return cpu->BRPs;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    getWRPs
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_getWRPs
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return 0;
  return cpu->WRPs;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    enable_single_step
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_enable_1single_1step
  (JNIEnv *env, jclass clazz, jlong handle, jboolean status) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  cpu->java_step = status;
  if(!status && cpu->watch_off) { // the step over a watched instruction turns stepping off when done
    return;
  }
  uint64_t mdscr_el1 = 0;
  uint64_t cpsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, &mdscr_el1));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, &cpsr));

  if(status) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, mdscr_el1 | 0x1ULL)); // MDSCR_EL1.SS
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, cpsr | com_github_unidbg_arm_backend_hypervisor_Hypervisor_PSTATE_00024SS));
  } else {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_MDSCR_EL1, mdscr_el1 & ~0x1ULL)); // MDSCR_EL1.SS
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, cpsr & ~com_github_unidbg_arm_backend_hypervisor_Hypervisor_PSTATE_00024SS));
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    install_watchpoint
 * Signature: (JIJJJJZ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_install_1watchpoint
  (JNIEnv *env, jclass clazz, jlong handle, jint n, jlong dbgwcr, jlong dbgwvr, jlong begin, jlong end, jboolean write) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  if(n < 0 || n >= cpu->WRPs || n >= 16) {
    char msg[128];
    snprintf(msg, sizeof(msg), "install_watchpoint invalid n: %d, WRPs=%d", n, cpu->WRPs);
    env->ThrowNew(cHypervisorException, msg);
    return;
  }
  auto watch = &hypervisor->watches[n];
  watch->used = true;
  watch->write = write;
  watch->begin = begin;
  watch->end = end;
  watch->dbgwcr = dbgwcr;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, kDbgWcrRegs[n], cpu->watch_off ? 0 : dbgwcr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, kDbgWvrRegs[n], dbgwvr));
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    uninstall_watchpoint
 * Signature: (JI)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_uninstall_1watchpoint
  (JNIEnv *env, jclass clazz, jlong handle, jint n) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  if(n < 0 || n >= cpu->WRPs || n >= 16) {
    char msg[128];
    snprintf(msg, sizeof(msg), "uninstall_watchpoint invalid n: %d, WRPs=%d", n, cpu->WRPs);
    env->ThrowNew(cHypervisorException, msg);
    return;
  }
  hypervisor->watches[n].used = false;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, kDbgWcrRegs[n], 0));
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    install_hw_breakpoint
 * Signature: (JIJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_install_1hw_1breakpoint
  (JNIEnv *env, jclass clazz, jlong handle, jint n, jlong address) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  if(n < 0 || n >= cpu->BRPs || n >= 16) {
    char msg[128];
    snprintf(msg, sizeof(msg), "install_hw_breakpoint invalid n: %d, BRPs=%d", n, cpu->BRPs);
    env->ThrowNew(cHypervisorException, msg);
    return;
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, kDbgBcrRegs[n], 0x5));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, kDbgBvrRegs[n], address));
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    disable_hw_breakpoint
 * Signature: (JI)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_disable_1hw_1breakpoint
  (JNIEnv *env, jclass clazz, jlong handle, jint n) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  if(n < 0 || n >= cpu->BRPs || n >= 16) {
    char msg[128];
    snprintf(msg, sizeof(msg), "disable_hw_breakpoint invalid n: %d, BRPs=%d", n, cpu->BRPs);
    env->ThrowNew(cHypervisorException, msg);
    return;
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, kDbgBcrRegs[n], 0x0));
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    get_page_perms
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_get_1page_1perms
  (JNIEnv *env, jclass clazz, jlong handle, jlong address) {
  auto hypervisor = (t_hypervisor) handle;
  uint8_t perms = get_page_perms(hypervisor, address);
  return perms ? perms & ~PAGE_MAPPED : com_github_unidbg_arm_backend_hypervisor_Hypervisor_NOT_MAPPED;
}

/*
 * Class:     com_github_unidbg_arm_backend_HypervisorFactory
 * Method:    getPageSize
 * Signature: ()I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_HypervisorFactory_getPageSize
  (JNIEnv *env, jclass clazz) {
  long sz = sysconf(_SC_PAGESIZE);
  return (jint) sz;
}

/*
 * Class:     com_github_unidbg_arm_backend_HypervisorFactory
 * Method:    getMaxVcpuCount
 * Signature: ()I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_HypervisorFactory_getMaxVcpuCount
  (JNIEnv *env, jclass clazz) {
  uint32_t max_vcpu_count = 0;
  HYP_ASSERT_SUCCESS(hv_vm_get_max_vcpu_count(&max_vcpu_count));
  return (jint) max_vcpu_count;
}

/*
 * Class:     com_github_unidbg_arm_backend_HypervisorFactory
 * Method:    sysctlInt
 * Signature: (Ljava/lang/String;)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_HypervisorFactory_sysctlInt
  (JNIEnv *env, jclass clazz, jstring name) {
  const char *key = env->GetStringUTFChars(name, nullptr);
  int32_t val = 0;
  size_t len = sizeof(val);
  int ret = sysctlbyname(key, &val, &len, nullptr, 0);
  env->ReleaseStringUTFChars(name, key);
  return ret == 0 ? (jint) val : -1;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    emu_start
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_emu_1start
  (JNIEnv *env, jclass clazz, jlong handle, jlong pc) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return -1;
  if(cpu->watch_off) { // the last run stopped while stepping over a watched instruction
    end_step_over(hypervisor, cpu);
  }

  if(hypervisor->is64Bit) {
    // NZCV comes from SPSR_EL1, where reg_set_nzcv writes it and context_restore brings back the EL0 pstate
    // a thread was stopped with: a thread resumed after a blocking syscall keeps its flags, like in unicorn.
    uint64_t spsr = 0;
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, &spsr));
    uint32_t cpsr = (uint32_t) (spsr & 0xf0000000) | PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT | PSR_MODE_EL0t;
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_CPSR, cpsr));
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_PC, pc));
  } else {
    abort();
  }
  hv_vcpu_t suspended = hypervisor->running_vcpu.exchange(cpu->vcpu);
  int ret = cpu_loop(env, hypervisor, cpu);
  hypervisor->running_vcpu = suspended;
  return ret;
}

static void destroy_hypervisor_cpu(void *data) {
//  printf("destroy_hypervisor_cpu data=%p\n", data);
  auto cpu = (t_hypervisor_cpu) data;
  HYP_ASSERT_SUCCESS(hv_vcpu_destroy(cpu->vcpu));
  vcpu_count.fetch_sub(1);
  free(cpu);
}

__attribute__((constructor))
static void init() {
  uint32_t max_vcpu_count = 0;
  hv_vm_get_max_vcpu_count(&max_vcpu_count);
  hv_vm_config_t config = nullptr;
  if (@available(macOS 13.0.0, *)) {
    config = hv_vm_config_create();
  }
  typedef hv_return_t (*set_el2_fn_t)(hv_vm_config_t, bool);
  auto set_el2 = (set_el2_fn_t)dlsym(RTLD_DEFAULT, "hv_vm_config_set_el2_enabled");
  if (set_el2 && config) {
    HYP_ASSERT_SUCCESS(set_el2(config, false));
  }
  hv_return_t ret = hv_vm_create(config);
  if(config) {
      os_release(config);
  }
  if(HV_SUCCESS != ret) {
    fprintf(stderr, "Follow instructions: https://github.com/zhkl0228/unidbg/blob/master/backend/hypervisor/README.md\nNumber of vCPUs that the hypervisor supports: %u\n", max_vcpu_count);
  }
  HYP_ASSERT_SUCCESS(ret);
}

__attribute__((destructor))
static void destroy() {
  hv_vm_destroy();
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    setHypervisorCallback
 * Signature: (JLcom/github/unidbg/arm/backend/hypervisor/HypervisorCallback;)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_setHypervisorCallback
  (JNIEnv *env, jclass clazz, jlong handle, jobject callback) {
  auto hypervisor = (t_hypervisor) handle;
  if(hypervisor->callback) {
    env->DeleteGlobalRef(hypervisor->callback);
  }
  hypervisor->callback = env->NewGlobalRef(callback);
  jclass cls = env->GetObjectClass(callback);
  hypervisor->handleException = env->GetMethodID(cls, "handleException", "(JJJJ)Z");
  hypervisor->handleUnknownException = env->GetMethodID(cls, "handleUnknownException", "(IJJJ)V");
  hypervisor->onCodeStep = env->GetMethodID(cls, "onCodeStep", "(J)Z");
  hypervisor->onMemoryAccess = env->GetMethodID(cls, "onMemoryAccess", "(IJIJ)Z");
  hypervisor->onUnknownAccess = env->GetMethodID(cls, "onUnknownAccess", "(JI)Z");
  hypervisor->onStepRing = env->GetMethodID(cls, "onStepRing", "(II)Z");
  hypervisor->onRingAccess = env->GetMethodID(cls, "onRingAccess", "(IIJIJZ)Z");
  hypervisor->onFirstUse = env->GetMethodID(cls, "onFirstUse", "(IJ)V");
  env->DeleteLocalRef(cls);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    nativeInitialize
 * Signature: (Z)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_nativeInitialize
  (JNIEnv *env, jclass clazz, jboolean is64Bit) {
  auto hypervisor = (t_hypervisor) calloc(1, sizeof(struct hypervisor));
  if(hypervisor == nullptr) {
    fprintf(stderr, "calloc hypervisor failed: size=%lu\n", sizeof(struct hypervisor));
    abort();
    return 0;
  }
  hypervisor->is64Bit = is64Bit == JNI_TRUE;
  hypervisor->tlb_stale = true; // calloc runs no initializers
  hypervisor->num_page_table_entries = 1ULL << (PAGE_TABLE_ADDRESS_SPACE_BITS - PAGE_BITS);
  size_t size = hypervisor->num_page_table_entries * sizeof(void*);
  hypervisor->page_table = (void **)mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if(hypervisor->page_table == MAP_FAILED) {
    fprintf(stderr, "createVM mmap failed[%s->%s:%d] size=0x%zx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, size, errno, strerror(errno));
    abort();
    return 0;
  }
  hypervisor->page_files = (uint32_t *) mmap(nullptr, hypervisor->num_page_table_entries * sizeof(uint32_t), PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if(hypervisor->page_files == MAP_FAILED) {
    fprintf(stderr, "createVM mmap failed[%s->%s:%d] size=0x%zx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, hypervisor->num_page_table_entries * sizeof(uint32_t), errno, strerror(errno));
    abort();
    return 0;
  }
  hypervisor->page_perms = (uint8_t *) mmap(nullptr, NUM_GUEST_PAGES, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if(hypervisor->page_perms == MAP_FAILED) {
    fprintf(stderr, "createVM mmap failed[%s->%s:%d] size=0x%llx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, NUM_GUEST_PAGES, errno, strerror(errno));
    abort();
    return 0;
  }
  hypervisor->page_aliases = (uint32_t *) mmap(nullptr, NUM_GUEST_PAGES * sizeof(uint32_t), PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if(hypervisor->page_aliases == MAP_FAILED) {
    fprintf(stderr, "createVM mmap failed[%s->%s:%d] size=0x%llx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, NUM_GUEST_PAGES * sizeof(uint32_t), errno, strerror(errno));
    abort();
    return 0;
  }
  assert(pthread_key_create(&hypervisor->cpu_key, destroy_hypervisor_cpu) == 0);
  return (jlong) hypervisor;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    nativeDestroy
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_nativeDestroy
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  // Each run of mapped pages
  for(uint64_t idx = next_page(hypervisor, 0); idx < hypervisor->num_page_table_entries; idx = next_page(hypervisor, idx)) {
    uint64_t run = idx + 1;
    while(run < hypervisor->num_page_table_entries && hypervisor->page_table[run] != nullptr) {
      run++;
    }
    unmap_guest_pages(hypervisor, idx, run - idx);
    unmap_host_pages(hypervisor, idx, run - idx);
    idx = run;
  }
  if(hypervisor->callback) {
    env->DeleteGlobalRef(hypervisor->callback);
  }
  if(munmap(hypervisor->page_table, hypervisor->num_page_table_entries * sizeof(void*)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_table=%p, errno=%d\n", __FILE__, __func__, __LINE__, hypervisor->page_table, errno);
  }
  if(munmap(hypervisor->page_files, hypervisor->num_page_table_entries * sizeof(uint32_t)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_files=%p, errno=%d\n", __FILE__, __func__, __LINE__, hypervisor->page_files, errno);
  }
  if(munmap(hypervisor->page_perms, NUM_GUEST_PAGES) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_perms=%p, errno=%d\n", __FILE__, __func__, __LINE__, hypervisor->page_perms, errno);
  }
  if(munmap(hypervisor->page_aliases, NUM_GUEST_PAGES * sizeof(uint32_t)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_aliases=%p, errno=%d\n", __FILE__, __func__, __LINE__, hypervisor->page_aliases, errno);
  }
  auto cpu = (t_hypervisor_cpu) pthread_getspecific(hypervisor->cpu_key);
  if(cpu) {
    pthread_setspecific(hypervisor->cpu_key, nullptr);
    destroy_hypervisor_cpu(cpu);
  }
  pthread_key_delete(hypervisor->cpu_key);
  free(hypervisor->borrowed);
  free(hypervisor);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_unmap
 * Signature: (JJJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1unmap
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size) {
  if(address & HVF_PAGE_MASK) {
    return 1;
  }
  if(size == 0 || (size & HVF_PAGE_MASK)) {
    return 2;
  }
  auto hypervisor = (t_hypervisor) handle;
  uint64_t first = (uint64_t) address >> PAGE_BITS;
  uint64_t count = (uint64_t) size >> PAGE_BITS;
  if(!pages_mapped(hypervisor, first, count, true)) {
    fprintf(stderr, "mem_unmap failed[%s->%s:%d]: address=%p, size=0x%llx, a page is not mapped\n", __FILE__, __func__, __LINE__, (void*)address, (unsigned long long) size);
    return 3;
  }
  unmap_guest_pages(hypervisor, first, count);
  unmap_host_pages(hypervisor, first, count);
  return 0;
}

/*
 * 0 when these are whole pages of the host where the guest has no memory.
 */
static int check_new_pages(t_hypervisor hypervisor, uint64_t address, uint64_t size) {
  if(address & HVF_PAGE_MASK) {
    return 1;
  }
  if(size == 0 || (size & HVF_PAGE_MASK)) {
    return 2;
  }
  if(!pages_mapped(hypervisor, address >> PAGE_BITS, size >> PAGE_BITS, false)) {
    fprintf(stderr, "mem_map failed[%s->%s:%d]: address=%p, size=0x%llx, a page is mapped or past the IPA space\n", __FILE__, __func__, __LINE__, (void*)address, size);
    return 3;
  }
  return 0;
}

static char *allocate_host_pages(uint64_t size) {
  void *pages = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if(pages == MAP_FAILED) {
    fprintf(stderr, "mmap failed[%s->%s:%d]: size=0x%llx, errno=%d\n", __FILE__, __func__, __LINE__, size, errno);
    return nullptr;
  }
  return (char *) pages;
}

static void set_host_pages(t_hypervisor hypervisor, uint64_t address, uint64_t size, char *start_addr) {
  uint64_t first = address >> PAGE_BITS;
  uint64_t count = size >> PAGE_BITS;
  for(uint64_t i = 0; i < count; i++) {
    hypervisor->page_table[first + i] = &start_addr[i << PAGE_BITS];
    hypervisor->table_used[(first + i) >> TABLE_PART_BITS] = true;
  }
  hypervisor->mapped_pages += count;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_map
 * Signature: (JJJJ)I
 *
 * host_address is where Java has the memory, or 0 for new memory. EL0 has the permissions the stage 1 tables give it, and
 * EL1 runs the vectors: stage 2 allows everything.
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1map
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size, jlong host_address) {
  auto hypervisor = (t_hypervisor) handle;
  int ret = host_address & HVF_PAGE_MASK ? 1 : check_new_pages(hypervisor, address, size);
  if(ret != 0) {
    return ret;
  }

  char *start_addr = host_address == 0 ? allocate_host_pages(size) : (char *) host_address;
  if(start_addr == nullptr) {
    return 4;
  }
  if(hv_vm_map(start_addr, address, size, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
    fprintf(stderr, "hv_vm_map failed[%s->%s:%d]: start_addr=%p, ipa=0x%lx, size=0x%lx\n", __FILE__, __func__, __LINE__, start_addr, address, size);
    if(host_address == 0) {
      munmap(start_addr, size);
    }
    return 6;
  }
  if(host_address != 0) {
    hypervisor->borrowed = (t_host_range) realloc(hypervisor->borrowed, (hypervisor->num_borrowed + 1) * sizeof(struct host_range));
    hypervisor->borrowed[hypervisor->num_borrowed++] = {start_addr, start_addr + size};
  }
  set_host_pages(hypervisor, address, size, start_addr);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_map_late
 * Signature: (JJJI)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1map_1late
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size, jint file) {
  int ret = check_new_pages((t_hypervisor) handle, address, size);
  if(ret != 0) {
    return ret;
  }
  auto hypervisor = (t_hypervisor) handle;
  char *start_addr = allocate_host_pages(size);
  if(start_addr == nullptr) {
    return 4;
  }
  set_host_pages(hypervisor, address, size, start_addr);
  uint64_t first = (uint64_t) address >> PAGE_BITS;
  for(uint64_t i = 0; i < (uint64_t) size >> PAGE_BITS; i++) {
    hypervisor->page_files[first + i] = file;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_fill
 * Signature: (JJ[BI)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1fill
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jbyteArray bytes, jint file) {
  auto hypervisor = (t_hypervisor) handle;
  uint64_t first = (uint64_t) address >> PAGE_BITS;
  uint64_t end = first + (env->GetArrayLength(bytes) >> PAGE_BITS);
  for(uint64_t idx = first; idx < end;) {
    uint64_t run = idx;
    while(run < end && hypervisor->page_files[run] == (uint32_t) file) { // so of one memory, as each file is mapped once
      hypervisor->page_files[run++] = 0;
    }
    if(run == idx) {
      idx++;
      continue;
    }
    auto memory = (char *) hypervisor->page_table[idx];
    uint64_t size = (run - idx) << PAGE_BITS;
    env->GetByteArrayRegion(bytes, (jsize) ((idx - first) << PAGE_BITS), (jsize) size, (jbyte *) memory);
    sys_icache_invalidate(memory, size); // it may be code
    HYP_ASSERT_SUCCESS(hv_vm_map(memory, idx << PAGE_BITS, size, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC));
    idx = run;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    set_page_perms
 * Signature: (JJJI)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_set_1page_1perms
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size, jint perms) {
  auto hypervisor = (t_hypervisor) handle;
  int value = perms == com_github_unidbg_arm_backend_hypervisor_Hypervisor_NOT_MAPPED ? 0 : perms | PAGE_MAPPED;
  memset(&hypervisor->page_perms[(uint64_t) address >> GUEST_PAGE_BITS], value, (uint64_t) size >> GUEST_PAGE_BITS);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    set_physical_address
 * Signature: (JJJJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_set_1physical_1address
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size, jlong physical_address) {
  auto hypervisor = (t_hypervisor) handle;
  uint64_t first = (uint64_t) address >> GUEST_PAGE_BITS;
  uint64_t first_physical = (uint64_t) physical_address >> GUEST_PAGE_BITS;
  uint64_t count = (uint64_t) size >> GUEST_PAGE_BITS;
  for(uint64_t i = 0; i < count; i++) {
    hypervisor->page_aliases[first + i] = (first + i) ^ (first_physical + i);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    host_write
 * Signature: (JJ[B)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_host_1write
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jbyteArray bytes) {
  char *memory = get_host_memory((t_hypervisor) handle, address);
  env->GetByteArrayRegion(bytes, 0, env->GetArrayLength(bytes), (jbyte *) memory);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    invalidate_tlb
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_invalidate_1tlb
  (JNIEnv *env, jclass clazz, jlong handle) {
  ((t_hypervisor) handle)->tlb_stale = true;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_write
 * Signature: (JIJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1write
  (JNIEnv *env, jclass clazz, jlong handle, jint index, jlong value) {
  if(index < 0 || index > 30) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_write invalid index: %d", index);
    env->ThrowNew(cHypervisorException, msg);
    return -1;
  }
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return -1;
  auto reg = (hv_reg_t) (HV_REG_X0 + index);
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, reg, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_sp64
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1sp64
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->sp = value;
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_tpidr_el0
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1tpidr_1el0
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->tpidr = value;
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_tpidr_el0
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1tpidr_1el0
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  return (jlong) hypervisor->tpidr;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_fp_status
 * Signature: (JZJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1fp_1status
  (JNIEnv *env, jclass clazz, jlong handle, jboolean control, jlong value) {
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, (t_hypervisor) handle);
  if (!cpu) return -1;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, control ? HV_REG_FPCR : HV_REG_FPSR, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_fp_status
 * Signature: (JZ)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1fp_1status
  (JNIEnv *env, jclass clazz, jlong handle, jboolean control) {
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, (t_hypervisor) handle);
  if (!cpu) return 0;
  uint64_t value = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, control ? HV_REG_FPCR : HV_REG_FPSR, &value));
  return (jlong) value;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_cpacr_el1
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1cpacr_1el1
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->cpacr = value;
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_spsr_el1
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1spsr_1el1
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return -1;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_tpidrro_el0
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1tpidrro_1el0
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->tpidrro = value;
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_tpidrro_el0
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1tpidrro_1el0
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  return (jlong) hypervisor->tpidrro;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_nzcv
 * Signature: (JJ)I
 *
 * Despite the name "nzcv", this sets the full SPSR_EL1 (saved program status
 * register), matching Unicorn's UC_ARM64_REG_NZCV semantics which reads/writes
 * the entire CPSR/SPSR including NZCV, DAIF, mode, and other fields.
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return -1;
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, value));
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_vector
 * Signature: (JI)[B
 */
JNIEXPORT jbyteArray JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1vector
  (JNIEnv *env, jclass, jlong handle, jint index) {
  if(index < 0 || index > 31) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_read_vector invalid index: %d", index);
    env->ThrowNew(cHypervisorException, msg);
    return nullptr;
  }
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return nullptr;
  auto reg = (hv_simd_fp_reg_t) (HV_SIMD_FP_REG_Q0 + index);
  hv_simd_fp_uchar16_t fp;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_simd_fp_reg(cpu->vcpu, reg, &fp));
  jbyteArray bytes = env->NewByteArray(16);
  auto *src = (jbyte *)&fp;
  env->SetByteArrayRegion(bytes, 0, 16, src);
  return bytes;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_vector
 * Signature: (JI[B)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1vector
  (JNIEnv *env, jclass clazz, jlong handle, jint index, jbyteArray vector) {
  if(index < 0 || index > 31) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_set_vector invalid index: %d", index);
    env->ThrowNew(cHypervisorException, msg);
    return -1;
  }
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return -1;
  jbyte *bytes = env->GetByteArrayElements(vector, nullptr);
  hv_simd_fp_uchar16_t fp;
  memcpy(&fp, bytes, 16);
  auto reg = (hv_simd_fp_reg_t) (HV_SIMD_FP_REG_Q0 + index);
  HYP_ASSERT_SUCCESS(hv_vcpu_set_simd_fp_reg(cpu->vcpu, reg, fp));
  env->ReleaseByteArrayElements(vector, bytes, JNI_ABORT);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_write
 * Signature: (JJ[B)I
 *
 * The CPU fetches what is written, as unicorn runs it: the write goes through the data cache alone, and the
 * instruction cache may hold what was there before, where the CPU would run it. Every write is cleaned to where the
 * CPU fetches, which costs little here, not only those to executable pages: the code hooks take the execute
 * permission off the pages they close.
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1write
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jbyteArray bytes) {
  jsize size = env->GetArrayLength(bytes);
  jbyte *data = env->GetByteArrayElements(bytes, nullptr);
  uint64_t vaddr = 0;
  bool mapped = visit_memory((t_hypervisor) handle, address, size, &vaddr, [data](char *memory, uint64_t offset, uint64_t length) {
    memcpy(memory, &data[offset], length);
    sys_icache_invalidate(memory, length);
  });
  env->ReleaseByteArrayElements(bytes, data, JNI_ABORT);
  if(!mapped) {
    char msg[256];
    snprintf(msg, sizeof(msg), "mem_write failed[%s->%s:%d]: vaddr=%p, address=%p, size=%d", __FILE__, __func__, __LINE__, (void*)vaddr, (void*)address, size);
    env->ThrowNew(cHypervisorException, msg);
    return 1;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_read
 * Signature: (JJI)[B
 */
JNIEXPORT jbyteArray JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1read
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  jbyteArray bytes = env->NewByteArray(size);
  uint64_t vaddr = 0;
  if(!visit_memory((t_hypervisor) handle, address, size, &vaddr, [env, bytes](char *memory, uint64_t offset, uint64_t length) {
    env->SetByteArrayRegion(bytes, (jsize) offset, (jsize) length, (jbyte *) memory);
  })) {
    char msg[256];
    snprintf(msg, sizeof(msg), "mem_read failed[%s->%s:%d]: vaddr=%p, address=%p, size=%d", __FILE__, __func__, __LINE__, (void*)vaddr, (void*)address, size);
    env->DeleteLocalRef(bytes);
    env->ThrowNew(cHypervisorException, msg);
    return nullptr;
  }
  return bytes;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    invalidate_code
 * Signature: (JJI)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_invalidate_1code
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  auto hypervisor = (t_hypervisor) handle;
  uint64_t vaddr_end = address + size;
  for(uint64_t vaddr = address; vaddr < vaddr_end;) {
    uint64_t end = (vaddr & ~GUEST_PAGE_MASK) + GUEST_PAGE_SIZE;
    if(end > vaddr_end) {
      end = vaddr_end;
    }
    void *code = get_memory(hypervisor, vaddr);
    if(code != nullptr) { // No code to drop where the guest has no memory
      sys_icache_invalidate(code, end - vaddr);
    }
    vaddr = end;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_read_value
 * Signature: (JJI)J
 *
 * Reads size bytes (1, 2, 4 or 8, checked by the Java side) as a little-endian value without a Java array.
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1read_1value
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  uint64_t value = 0;
  uint64_t vaddr = 0;
  if(!visit_memory((t_hypervisor) handle, address, size, &vaddr, [&value](char *memory, uint64_t offset, uint64_t length) {
    memcpy((char *) &value + offset, memory, length);
  })) {
    char msg[256];
    snprintf(msg, sizeof(msg), "mem_read_value failed[%s->%s:%d]: vaddr=%p, address=%p, size=%d", __FILE__, __func__, __LINE__, (void*)vaddr, (void*)address, size);
    env->ThrowNew(cHypervisorException, msg);
    return 0;
  }
  return (jlong) value;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read
 * Signature: (JI)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read
  (JNIEnv *env, jclass clazz, jlong handle, jint index) {
  if(index < 0 || index > 30) {
    char msg[128];
    snprintf(msg, sizeof(msg), "reg_read invalid index: %d", index);
    env->ThrowNew(cHypervisorException, msg);
    return -1;
  }
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return -1;
  uint64_t value = 0;
  auto reg = (hv_reg_t) (HV_REG_X0 + index);
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, reg, &value));
  return (jlong) value;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    set_step_window
 * Signature: (JJJJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_set_1step_1ring
  (JNIEnv *env, jclass clazz, jlong handle, jboolean on) {
  auto hypervisor = (t_hypervisor) handle;
  if(!hypervisor->step_ring) {
    auto vectors = (uint8_t *) get_host_memory(hypervisor, VECTORS);
    auto control = (uint64_t *) get_host_memory(hypervisor, STEP_RING_CONTROL);
    size_t size = (const uint8_t *) step_ring_handler_end - (const uint8_t *) step_ring_handler;
    assert(STEP_RING_HANDLER_OFFSET + size <= HVF_PAGE_SIZE);
    memcpy(vectors + STEP_RING_HANDLER_OFFSET, step_ring_handler, size);
    // The lower EL synchronous slot branches to the handler
    *(uint32_t *) (vectors + 0x400) = 0x14000000 | ((STEP_RING_HANDLER_OFFSET - 0x400) >> 2);
    sys_icache_invalidate(vectors, STEP_RING_HANDLER_OFFSET + size);
    control[STEP_RING_CUR] = STEP_RING_BASE;
    control[STEP_RING_LIMIT] = STEP_RING_BASE + STEP_RING_SIZE - STEP_RING_RECORD_SIZE;
    hypervisor->step_ring = control;
  }
  hypervisor->step_ring_on = on;
}

JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_step_1on
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if(!cpu) return;
  uint64_t elr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, &elr));
  step_on(env, hypervisor, cpu, elr); // a hook that threw leaves its exception pending
}

JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_set_1kernel_1pages
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jobject memory) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->kernel_pages = (uint64_t) address;
  hypervisor->kernel_pages_size = (uint64_t) env->GetDirectBufferCapacity(memory);
  hypervisor->kernel_memory = (const char *) env->GetDirectBufferAddress(memory);
}

JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_set_1watch_1ring
  (JNIEnv *env, jclass clazz, jlong handle, jboolean on) {
  ((t_hypervisor) handle)->watch_ring_on = on;
}

JNIEXPORT jobject JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_step_1ring_1buffer
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  if(!hypervisor->step_ring) {
    env->ThrowNew(cHypervisorException, "The step ring is not installed");
    return nullptr;
  }
  return env->NewDirectByteBuffer(hypervisor->step_ring, (jlong) (STEP_RING_CONTROL_SIZE + STEP_RING_SIZE));
}

JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_set_1step_1window
  (JNIEnv *env, jclass clazz, jlong handle, jlong begin, jlong end, jlong skip) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->step_begin = begin;
  hypervisor->step_end = end;
  hypervisor->step_skip = skip;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_x
 * Signature: (J[J)V
 *
 * Reads X0 to X30 into values[0] to values[30].
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1x
  (JNIEnv *env, jclass clazz, jlong handle, jlongArray values) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  uint64_t x[31];
  for (int i = 0; i < 31; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, (hv_reg_t) (HV_REG_X0 + i), &x[i]));
  }
  env->SetLongArrayRegion(values, 0, 31, (jlong *) x);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_sp64
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1sp64
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  return (jlong) hypervisor->sp;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_pc64
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1pc64
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return 0;
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_PC, &pc));
  // Stopped in the exception vector page, the vectors or the step ring handler after them: the EL0 pc is in ELR_EL1
  if (pc >= VECTORS && pc < VECTORS + HVF_PAGE_SIZE) {
    HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, &pc));
  }
  return (jlong) pc;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_set_pc64
 * Signature: (JJ)I
 *
 * As reg_read_pc64 reads it: stopped in the exception vector page, the guest returns to ELR_EL1.
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1set_1pc64
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return -1;
  uint64_t pc = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_PC, &pc));
  cpu->pc_written = true;
  if (pc >= VECTORS && pc < VECTORS + HVF_PAGE_SIZE) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, value));
  } else {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_PC, value));
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_nzcv
 * Signature: (J)J
 *
 * See reg_set_nzcv: reads the full SPSR_EL1, not just NZCV bits.
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return 0;
  uint64_t cpsr = 0;
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, &cpsr));
  return (jlong) cpsr;
}

// macOS 27+: only per-thread state is switched. vCPU-wide state (HCR_EL2 and the other
// control fields, VBAR/SCTLR/MDSCR, hardware breakpoint/watchpoint registers, timers) stays
// untouched, unlike the raw context memcpy which rolled DBGB*/DBGW* back to the snapshot and
// silently dropped breakpoints installed after it was taken.
static void save_cpu_regs(t_hypervisor_cpu cpu, t_cpu_regs regs) {
  for (int i = 0; i < 31; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, (hv_reg_t) (HV_REG_X0 + i), &regs->x[i]));
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_PC, &regs->pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_CPSR, &regs->cpsr));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_FPCR, &regs->fpcr));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_reg(cpu->vcpu, HV_REG_FPSR, &regs->fpsr));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, &regs->elr_el1));
  HYP_ASSERT_SUCCESS(hv_vcpu_get_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, &regs->spsr_el1));
  for (int i = 0; i < 32; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_get_simd_fp_reg(cpu->vcpu, (hv_simd_fp_reg_t) (HV_SIMD_FP_REG_Q0 + i), &regs->q[i]));
  }
}

static void restore_cpu_regs(t_hypervisor_cpu cpu, t_cpu_regs regs) {
  for (int i = 0; i < 31; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, (hv_reg_t) (HV_REG_X0 + i), regs->x[i]));
  }
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_PC, regs->pc));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_CPSR, regs->cpsr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_FPCR, regs->fpcr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_reg(cpu->vcpu, HV_REG_FPSR, regs->fpsr));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_ELR_EL1, regs->elr_el1));
  HYP_ASSERT_SUCCESS(hv_vcpu_set_sys_reg(cpu->vcpu, HV_SYS_REG_SPSR_EL1, regs->spsr_el1));
  for (int i = 0; i < 32; i++) {
    HYP_ASSERT_SUCCESS(hv_vcpu_set_simd_fp_reg(cpu->vcpu, (hv_simd_fp_reg_t) (HV_SIMD_FP_REG_Q0 + i), regs->q[i]));
  }
}

static void save_context(t_hypervisor hypervisor, t_hypervisor_cpu cpu, t_cpu_context ctx) {
  if (@available(macOS 27.0.0, *)) {
    save_cpu_regs(cpu, &ctx->regs);
  } else {
    t_vcpu_context vcpu_context = get_vcpu_context(cpu);
    memcpy(ctx->ctx, vcpu_context, vcpu_context_size());
  }
  ctx->sp = hypervisor->sp;
  ctx->cpacr = hypervisor->cpacr;
  ctx->tpidr = hypervisor->tpidr;
  ctx->tpidrro = hypervisor->tpidrro;
  ctx->exclusive_lost = cpu->exclusive_lost;
}

static void restore_context(t_hypervisor hypervisor, t_hypervisor_cpu cpu, t_cpu_context ctx) {
  if (@available(macOS 27.0.0, *)) {
    restore_cpu_regs(cpu, &ctx->regs);
  } else {
    t_vcpu_context vcpu_context = get_vcpu_context(cpu);
    if (@available(macOS 15.0.0, *)) {
      // Carry the debug register block (DBGB*/DBGW*, context+0x478..+0x678) and the
      // dirty-flag qword (context+0x780) across the memcpy: hardware breakpoints and
      // watchpoints are emulator-global, so a restore must not roll back breakpoints
      // installed after the snapshot was taken (same bug fixed on macOS 27 via the
      // register API; without carrying the dirty bits the framework would not re-sync
      // the preserved values to the hardware). The memcpy is kept (measured 0.10us per
      // save+restore pair) instead of the register API (0.75us) used on macOS 27+.
      uint8_t debug_regs[0x200];
      memcpy(debug_regs, (const uint8_t *)vcpu_context + 0x478, sizeof(debug_regs));
      const uint64_t dirty = *(const uint64_t *)((const uint8_t *)vcpu_context + 0x780);
      memcpy(vcpu_context, ctx->ctx, vcpu_context_size());
      memcpy((uint8_t *)vcpu_context + 0x478, debug_regs, sizeof(debug_regs));
      *(uint64_t *)((uint8_t *)vcpu_context + 0x780) |= dirty;
    } else {
      memcpy(vcpu_context, ctx->ctx, vcpu_context_size());
    }
  }
  hypervisor->sp = ctx->sp;
  hypervisor->cpacr = ctx->cpacr;
  hypervisor->tpidr = ctx->tpidr;
  hypervisor->tpidrro = ctx->tpidrro;
  cpu->exclusive_lost = ctx->exclusive_lost;
  cpu->sys_regs_known = false; // before macOS 27 the context copy above overwrote them in the vCPU
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    context_restore
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_context_1restore
  (JNIEnv *env, jclass clazz, jlong handle, jlong context) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  restore_context(hypervisor, cpu, (t_cpu_context) context);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    context_save
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_context_1save
  (JNIEnv *env, jclass clazz, jlong handle, jlong context) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  save_context(hypervisor, cpu, (t_cpu_context) context);
}

/*
 * A run whose callback called Java, suspended for Java to start others on the same vCPU: its registers, what the callback
 * did before, and what a watchpoint had the run in the middle of, see hypervisor_cpu.
 */
typedef struct suspended_run {
  struct cpu_context context;
  bool stop_request;
  bool pc_written;
  bool watch_off;
  bool exclusive_stepping;
  int exclusive_steps;
  uint64_t exclusive_address;
  int exclusive_size;
  uint8_t exclusive_value[16];
} *t_suspended_run;

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    is_stepping
 * Signature: (J)Z
 */
JNIEXPORT jboolean JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_is_1stepping
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, (t_hypervisor) handle);
  return cpu && cpu->java_step;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    suspend_run
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_suspend_1run
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return 0;
  auto run = (t_suspended_run) calloc(1, sizeof(struct suspended_run));
  save_context(hypervisor, cpu, &run->context);
  run->stop_request = hypervisor->stop_request;
  run->pc_written = cpu->pc_written;
  run->watch_off = cpu->watch_off;
  run->exclusive_stepping = cpu->exclusive_stepping;
  run->exclusive_steps = cpu->exclusive_steps;
  run->exclusive_address = cpu->exclusive_address;
  run->exclusive_size = cpu->exclusive_size;
  memcpy(run->exclusive_value, cpu->exclusive_value, sizeof(run->exclusive_value));
  if(cpu->watch_off) {
    end_step_over(hypervisor, cpu);
  }
  cpu->exclusive_lost = false;
  return (jlong) run;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    resume_run
 * Signature: (JJZ)V
 *
 * The hooks may have changed since suspend_run: step is whether the Java side has the run step now.
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_resume_1run
  (JNIEnv *env, jclass clazz, jlong handle, jlong suspended, jboolean step) {
  auto hypervisor = (t_hypervisor) handle;
  auto run = (t_suspended_run) suspended;
  t_hypervisor_cpu cpu = get_hypervisor_cpu(env, hypervisor);
  if (!cpu) return;
  restore_context(hypervisor, cpu, &run->context);
  hypervisor->stop_request = run->stop_request;
  hypervisor->interrupt_request = false; // one that came too late for the run that has ended
  cpu->pc_written = run->pc_written;
  if(cpu->watch_off != run->watch_off) {
    set_watchpoints(hypervisor, cpu, !run->watch_off);
  }
  cpu->exclusive_stepping = run->exclusive_stepping;
  cpu->exclusive_steps = run->exclusive_steps;
  cpu->exclusive_address = run->exclusive_address;
  cpu->exclusive_size = run->exclusive_size;
  memcpy(cpu->exclusive_value, run->exclusive_value, sizeof(run->exclusive_value));
  cpu->java_step = step;
  set_mdscr_ss(cpu, step || run->watch_off);
  free(run);
}

/*
 * Class:     com_github_unidbg_arm_backend_HypervisorFactory
 * Method:    context_alloc
 * Signature: ()J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_HypervisorFactory_context_1alloc
  (JNIEnv *env, jclass clazz) {
  void *ctx = calloc(1, sizeof(struct cpu_context));
  return (jlong) ctx;
}

/*
 * Class:     com_github_unidbg_arm_backend_HypervisorFactory
 * Method:    free
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_HypervisorFactory_free
  (JNIEnv *env, jclass clazz, jlong context) {
  void *ctx = (void *) context;
  free(ctx);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    reg_read_cpacr_el1
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_reg_1read_1cpacr_1el1
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  return (jlong) hypervisor->cpacr;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    emu_stop
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_emu_1stop
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->stop_request = true;
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    emu_interrupt
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_emu_1interrupt
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  hypervisor->interrupt_request = true;
  hv_vcpu_t vcpu = hypervisor->running_vcpu;
  if(vcpu != NO_VCPU) { // else the run has yet to begin or has ended
    HYP_ASSERT_SUCCESS(hv_vcpus_exit(&vcpu, 1));
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_allocated_size
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1allocated_1size
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  return (jlong) (hypervisor->mapped_pages * HVF_PAGE_SIZE);
}

/*
 * Class:     com_github_unidbg_arm_backend_hypervisor_Hypervisor
 * Method:    mem_resident_size
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_hypervisor_Hypervisor_mem_1resident_1size
  (JNIEnv *env, jclass clazz, jlong handle) {
  auto hypervisor = (t_hypervisor) handle;
  long sys_page_size = sysconf(_SC_PAGESIZE);
  size_t pages_per_hvf = HVF_PAGE_SIZE / sys_page_size;
  if(pages_per_hvf == 0) pages_per_hvf = 1;
  uint64_t resident = 0;
  char vec[16];
  for(uint64_t idx = next_page(hypervisor, 0); idx < hypervisor->num_page_table_entries; idx = next_page(hypervisor, idx + 1)) {
    if(mincore((caddr_t) hypervisor->page_table[idx], HVF_PAGE_SIZE, vec) == 0) {
      for(size_t i = 0; i < pages_per_hvf; i++) {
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
  if (JNI_OK != vm->GetEnv((void **)&env, JNI_VERSION_1_6)) {
    return JNI_ERR;
  }
  jclass localHypervisorException = env->FindClass("com/github/unidbg/arm/backend/hypervisor/HypervisorException");
  if (env->ExceptionCheck()) {
    return JNI_ERR;
  }
  java_vm = vm;
  cHypervisorException = (jclass) env->NewGlobalRef(localHypervisorException);
  env->DeleteLocalRef(localHypervisorException);

  return JNI_VERSION_1_6;
}
