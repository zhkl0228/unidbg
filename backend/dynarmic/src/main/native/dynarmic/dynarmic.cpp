#include <array>
#include <atomic>
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
#include <iterator>
#include <map>
#include <string>
#include <type_traits>

#include <stdlib.h>
#include <unistd.h>

#if defined(_WIN32) || defined(_WIN64)
#include "mman.h"
#include <errno.h>
#else
#include <sys/mman.h>
#include <sys/errno.h>
#endif

#include <fmt/format.h>

#include "dynarmic.h"
#include "arm_dynarmic_cp15.h"

static thread_local jmp_buf t_jmp_buf;
static thread_local bool t_jmp_set = false;
static thread_local char t_jmp_msg[4096];

struct dynarmic;
static thread_local struct dynarmic *t_current_dynarmic = NULL;

static void append_guest_context(std::string &msg);

namespace mcl::detail {
[[noreturn]] void assert_terminate_impl(const char* expr_str, fmt::string_view msg, fmt::format_args args) {
    if (t_jmp_set) {
        std::string full_msg = fmt::format("assertion failed: {}\nMessage: ", expr_str);
        full_msg += fmt::vformat(msg, args);

        append_guest_context(full_msg);

        size_t len = full_msg.size();
        if (len >= sizeof(t_jmp_msg)) len = sizeof(t_jmp_msg) - 1;
        memcpy(t_jmp_msg, full_msg.c_str(), len);
        t_jmp_msg[len] = '\0';
        t_jmp_set = false;
        longjmp(t_jmp_buf, 1);
    }
    fmt::print(stderr, "assertion failed: {}\nMessage: ", expr_str);
    fmt::vprint(stderr, msg, args);
    std::fflush(stderr);
    std::terminate();
}
}

static JavaVM* cachedJVM = NULL;
static jmethodID callSVC = NULL;
static jmethodID handleExceptionRaised = NULL;
static jmethodID undefinedInstruction = NULL;
static jmethodID breakPointStepped = NULL;
static jmethodID liftSkippedBreakPoint = NULL;
static jmethodID onStep = NULL;
static jmethodID hookCode = NULL;
static jmethodID onSteps = NULL;
static jmethodID onMemoryAccess = NULL;
static jmethodID onMemoryFailed = NULL;
static jclass cDynarmicException = NULL;

/*
 * An entry of page_table, or of far_pages, is the host memory of a page with its permissions, UC_PROT_ bits, in the low
 * bits, which are 0 in the address; null when the page is not mapped.
 */
static void *page_entry(char *memory, int perms) {
    return memory + (perms & UC_PROT_ALL);
}

static char *entry_memory(void *entry) {
    return (char *)((uintptr_t) entry & ~(uintptr_t) UC_PROT_ALL);
}

static int entry_perms(void *entry) {
    return (int)((uintptr_t) entry & UC_PROT_ALL);
}

/*
 * The entry of the page holding the address, null when it is not mapped.
 */
static void *get_page_entry(u64 vaddr, size_t num_page_table_entries, void **page_table, far_page_map *far_pages) {
    u64 idx = vaddr >> DYN_PAGE_BITS;
    if(idx < num_page_table_entries) {
      return page_table[idx];
    }
    auto it = far_pages->find(idx);
    return it == far_pages->end() ? NULL : it->second;
}

/*
 * The host memory of the page holding the address, null when it is not mapped.
 */
static char *get_memory_page(u64 vaddr, size_t num_page_table_entries, void **page_table, far_page_map *far_pages) {
    return entry_memory(get_page_entry(vaddr, num_page_table_entries, page_table, far_pages));
}

static inline void *get_memory(u64 vaddr, size_t num_page_table_entries, void **page_table, far_page_map *far_pages) {
    char *page = get_memory_page(vaddr, num_page_table_entries, page_table, far_pages);
    return page ? &page[vaddr & DYN_PAGE_MASK] : NULL;
}

// The halt to step the instruction under a soft breakpoint, after its hit: see run_loop
static const Dynarmic::HaltReason STEP_OVER = Dynarmic::HaltReason::UserDefined2;
// The halt of emu_stop, and of a Java exception a callback threw
static const Dynarmic::HaltReason EMU_STOP = Dynarmic::HaltReason::UserDefined1;
// The halt at code a code hook covers, or for the single step of the debugger: run_loop then steps
static const Dynarmic::HaltReason STEP_CODE = Dynarmic::HaltReason::UserDefined3;
// The halt for a pc a read or write hook wrote: run_steps writes it after the instruction, see reg_write_pc
static const Dynarmic::HaltReason MEMORY_PC = Dynarmic::HaltReason::UserDefined4;
// The halt of emu_interrupt, which another thread asks for: run_steps leaves where the hooks of no instruction have run
static const Dynarmic::HaltReason INTERRUPT = Dynarmic::HaltReason::UserDefined5;

// What emu_start gives for a run that left for emu_interrupt, as Dynarmic.java has it
static const jint INTERRUPTED = 2;

// The words of what reg_read_batch64 reads: x0-x30, sp, pc and pstate
static const size_t REGISTER_WORDS = 34;
// The words of a record of the step ring: the registers, its kind with the size of the instruction or of the access in
// the bits above 8, and the address and the value of an access. On A32 r0-r14 are in the words of x0-x14, the pc and
// the cpsr in those of the pc and pstate
static const size_t RING_RECORD_WORDS = REGISTER_WORDS + 3;
// The kinds of the records: a step of code the code hooks cover, a read or a write the read or write hooks cover
static const u64 RECORD_STEP = 0;
static const u64 RECORD_READ = 1;
static const u64 RECORD_WRITE = 2;

// The accesses of onMemoryFailed, as Dynarmic.java has them
static const int ACCESS_READ = 0;
static const int ACCESS_WRITE = 1;
static const int ACCESS_FETCH = 2;

/*
 * Whether a range covers the address, as unicorn has them: end is inclusive, and begin > end covers every address.
 */
static bool covered(const std::vector<std::pair<u64, u64>> &ranges, u64 address) {
    for(const auto &range : ranges) {
        if(range.first > range.second || (address >= range.first && address <= range.second)) {
            return true;
        }
    }
    return false;
}

/*
 * What belongs to one run: a run that Java suspends for others keeps its own, see suspend_run.
 */
struct run_state {
    // A step runs: MemoryReadCode reads the code the hooks cover, which the step translates
    bool stepping = false;
    // A run, not a step, runs: a halt makes it stop for the steps
    bool running = false;
    // The run halted at code it could not translate, which the next step runs: see NoExecuteFault
    bool force_step = false;
    // The records of the step ring, which are the steps and the accesses run since Java last saw them
    u32 ring_count = 0;
    // The JNIEnv of the run, for the memory callbacks
    JNIEnv *env = NULL;
    // Java runs a read or write hook: a pc it writes takes effect after the instruction, see reg_write_pc
    bool in_memory_hook = false;
    bool memory_pc_written = false;
    u64 memory_pc = 0;
    // The step that runs has a record: see ExceptionRaised
    bool recording = false;
    // The next step runs without a record, with Java called before it: see ExceptionRaised
    bool redo = false;
    // Java wrote the pc: see take_pc_written
    bool pc_written = false;
    // Java lifted a soft breakpoint the run hit, whose instruction it steps: see run_steps
    bool step_over = false;
};

/*
 * The code the code hooks of Java cover, and the single step of the debugger: run_loop runs them by steps, an
 * instruction at a time, with Java called before each. The translated blocks end before the code the hooks cover, so
 * that a run reaching it halts: see MemoryReadCode.
 */
struct step_state : run_state {
    // As unicorn has them: end is inclusive, and begin > end covers every address
    std::vector<std::pair<u64, u64>> ranges;
    // The debugger single-steps: every instruction runs by a step
    bool single_step = false;
    // Java asked the run to stop, by emu_stop, which another thread may call: see run_loop for one in an IT block
    std::atomic<bool> stop{false};
    // Another thread asked the run to leave, by emu_interrupt, and to go on later
    std::atomic<bool> interrupt{false};
    // The step ring of set_step_ring. Its records, ring_count of them, have the registers as each instruction saw them
    u64 *ring = NULL;
    u32 ring_capacity = 0;
    // The steps of the code the hooks cover are recorded in the ring, with Java calling the hooks after: see
    // set_code_ranges
    bool record_steps = false;
    // The read and write hooks of Java, as unicorn has their ranges: the accesses they cover go by the callbacks, with
    // the page table of the JIT null at their pages
    std::vector<std::pair<u64, u64>> read_ranges;
    std::vector<std::pair<u64, u64>> write_ranges;
    // The accesses the hooks cover are recorded in the ring, with Java calling the hooks after: see set_memory_hooks
    bool record_memory = false;
    // Each register write before a memory access stays, for the read and write hooks to see the registers as the
    // instruction does: see set_memory_hooks
    bool keep_sets = false;
    // Each instruction that accesses memory ends its block, for a halt a read or write hook asks for to take effect
    // after it: see set_memory_hooks
    bool end_blocks = false;

    // Whether a step of code the hooks cover is recorded, for Java to call them after it: not while the debugger
    // single-steps
    bool records() const {
        return record_steps && !single_step && !redo;
    }

    /*
     * The next record of the ring, after Java called the hooks for the records when it is full: null when a hook
     * threw.
     */
    u64 *next_record(JNIEnv *env, jobject callback) {
        if(ring_count == ring_capacity && !flush(env, callback)) {
            return NULL;
        }
        return ring + (size_t) ring_count++ * RING_RECORD_WORDS;
    }

    /*
     * Has Java call the hooks for the steps recorded, which comes before any other call into Java that the run goes on
     * after. False when a hook threw.
     */
    bool flush(JNIEnv *env, jobject callback) {
        if(ring_count == 0) {
            return true;
        }
        jint count = (jint) ring_count;
        ring_count = 0;
        env->CallVoidMethod(callback, onSteps, count);
        return !env->ExceptionCheck();
    }

    /*
     * Leaves the run of before behind, which a Java exception or a failed assertion may have ended anywhere.
     */
    void begin_run() {
        static_cast<run_state &>(*this) = run_state();
        stop = false;
        interrupt = false;
    }

    bool covers(u64 pc) const {
        return covered(ranges, pc);
    }

    // Whether the code word at vaddr, as the translator reads it, has a byte the hooks cover
    bool covers_word(u64 vaddr) const {
        for(const auto &range : ranges) {
            if(range.first > range.second || (vaddr <= range.second && vaddr + 3 >= range.first)) {
                return true;
            }
        }
        return false;
    }
};

/*
 * The JITs. A JIT cannot run again while it runs: the first one runs what Java starts, and each next one what Java
 * starts in a callback of a run of the one before, see suspend_run. They share the callbacks, and with them the memory,
 * the hooks and the thread registers, and the translated code: what one of them does to it, it does for all.
 */
template <typename Jit, typename Context>
struct jit_levels {
    struct suspended_run {
        run_state run;
        bool stop;
        Context context;
    };

    std::vector<Jit *> jits;
    Dynarmic::ExclusiveMonitor monitor{1};
    // The runs suspended, of the first JITs
    std::vector<suspended_run> suspended;

    /*
     * Makes the first JIT.
     */
    template <typename Config>
    Jit *start(Config config) {
        config.global_monitor = &monitor;
        jits.push_back(new Jit(config));
        return jits[0];
    }

    void destroy() {
        for(Jit *jit : jits) {
            delete jit;
        }
    }

    /*
     * Drops the code translated from the range: a run suspended leaves it when it goes on.
     */
    void invalidate(u64 address, size_t size) {
        jits[0]->InvalidateCacheRange(address, size);
    }

    void clear_cache() {
        jits[0]->ClearCache();
    }
};

/*
 * The ITSTATE of the cpsr: IT[7:2] in CPSR[15:10], IT[1:0] in CPSR[26:25]. Its low 4 bits are not 0 in an IT block,
 * whose condition is its high 4.
 */
static u32 it_state(u32 cpsr) {
  return ((cpsr >> 8) & 0xfc) | ((cpsr >> 25) & 0x3);
}

/*
 * Whether the instruction at the pc is one of a Thumb IT block.
 */
static bool in_it_block(Dynarmic::A32::Jit *jit) {
  return (it_state(jit->Cpsr()) & 0xf) != 0;
}

/*
 * Whether the condition of the cpsr's flags holds: cond as the instructions encode it.
 */
static bool condition_passed(u32 cond, u32 cpsr) {
  bool n = (cpsr >> 31) & 1, z = (cpsr >> 30) & 1, c = (cpsr >> 29) & 1, v = (cpsr >> 28) & 1;
  bool result;
  switch(cond >> 1) {
    case 0: result = z; break; // EQ, NE
    case 1: result = c; break; // CS, CC
    case 2: result = n; break; // MI, PL
    case 3: result = v; break; // VS, VC
    case 4: result = c && !z; break; // HI, LS
    case 5: result = n == v; break; // GE, LT
    case 6: result = n == v && !z; break; // GT, LE
    default: return true; // AL: 0b1110 and 0b1111
  }
  return (cond & 1) ? !result : result;
}

/*
 * Whether the instruction at the pc is one of a Thumb IT block whose condition fails: unicorn skips it before its code
 * hooks, which then do not see it, where it calls them for any other instruction whose condition fails.
 */
static bool skipped_by_it(Dynarmic::A32::Jit *jit) {
  u32 cpsr = jit->Cpsr();
  u32 it = it_state(cpsr);
  if((it & 0xf) == 0) {
    return false;
  }
  return !condition_passed(it >> 4, cpsr);
}

// The ITSTATE bits of the cpsr: IT[1:0] in CPSR[26:25], IT[7:2] in CPSR[15:10]
static const u32 CPSR_IT_MASK = 0x0600fc00u;

/*
 * The cpsr with its ITSTATE advanced past the instruction, as ITAdvance() of the Arm ARM does.
 */
static u32 advance_it(u32 cpsr) {
  u32 it = it_state(cpsr);
  it = (it & 0x7) == 0 ? 0 : (it & 0xe0) | ((it << 1) & 0x1f);
  return (cpsr & ~CPSR_IT_MASK) | ((it & 0xfc) << 8) | ((it & 0x3) << 25);
}

// Where an access faults: at memory nothing maps, or when mapped at a page whose permissions do not allow it
struct access_fault {
    u64 address;
    bool mapped;
};

// The memory accesses of the callbacks: see their definitions
template <typename Callbacks> static char *page_of(Callbacks *cb, u64 vaddr);
template <typename T, typename Callbacks> static std::optional<T> read_code(Callbacks *cb, u64 vaddr);
template <typename Callbacks> static std::optional<access_fault> code_fault(Callbacks *cb, u64 pc);
template <typename Callbacks> static void fault_access(Callbacks *cb, int type, const access_fault &fault, int size, u64 value);
template <typename Callbacks> static bool hooked_read(Callbacks *cb, u64 vaddr, int size, u64 &value);
template <typename Callbacks> static bool hooked_write(Callbacks *cb, u64 vaddr, int size, u64 value);
template <typename Callbacks> static bool exclusive_write(Callbacks *cb, u64 vaddr, int size, const u64 *values);

class DynarmicCallbacks32 final : public Dynarmic::A32::UserCallbacks {
private:
    ~DynarmicCallbacks32() = default;

public:
    void destroy() {
        this->cp15 = nullptr;
        delete this;
    }

    DynarmicCallbacks32()
        : cp15(std::make_shared<DynarmicCP15>()) {}

    bool IsReadOnlyMemory(u32 vaddr) override {
//        u32 idx;
//        return mem_map && (idx = vaddr >> DYN_PAGE_BITS) < num_page_table_entries && mem_map[idx] & PAGE_EXISTS_BIT && (mem_map[idx] & UC_PROT_WRITE) == 0;
        return false;
    }

    std::optional<std::uint32_t> MemoryReadCode(u32 vaddr) override {
        if(!steps.stepping && steps.covers_word(vaddr)) {
            return std::nullopt; // Ends the block before code a hook covers: the run halts there, see NoExecuteFault
        }
        return read_code<u32>(this, vaddr); // None for memory not mapped or not executable: see NoExecuteFault
    }

#ifndef DYNARMIC_MASTER
    u16 MemoryReadThumbCode(u32 vaddr) override {
        u16 code = MemoryRead16(vaddr);
//        printf("MemoryReadThumbCode[%s->%s:%d]: vaddr=0x%x, code=0x%04x\n", __FILE__, __func__, __LINE__, vaddr, code);
        return code;
    }
#endif

    u8 MemoryRead8(u32 vaddr) override {
        return (u8) read(vaddr, 1);
    }
    u16 MemoryRead16(u32 vaddr) override {
        return (u16) read(vaddr, 2);
    }
    u32 MemoryRead32(u32 vaddr) override {
        return (u32) read(vaddr, 4);
    }
    // A doubleword of VLDR, VLDM, VLD1 or LDREXD, one access as in unicorn: an LDRD loads two words
    u64 MemoryRead64(u32 vaddr) override {
        return read(vaddr, 8);
    }

    void MemoryWrite8(u32 vaddr, u8 value) override {
        hooked_write(this, vaddr, 1, value);
    }
    void MemoryWrite16(u32 vaddr, u16 value) override {
        hooked_write(this, vaddr, 2, value);
    }
    void MemoryWrite32(u32 vaddr, u32 value) override {
        hooked_write(this, vaddr, 4, value);
    }
    void MemoryWrite64(u32 vaddr, u64 value) override {
        hooked_write(this, vaddr, 8, value);
    }

    bool MemoryWriteExclusive8(u32 vaddr, u8 value, u8 expected) override {
        u64 values[] = {value};
        return exclusive_write(this, vaddr, 1, values);
    }
    bool MemoryWriteExclusive16(u32 vaddr, u16 value, u16 expected) override {
        u64 values[] = {value};
        return exclusive_write(this, vaddr, 2, values);
    }
    bool MemoryWriteExclusive32(u32 vaddr, u32 value, u32 expected) override {
        u64 values[] = {value};
        return exclusive_write(this, vaddr, 4, values);
    }
    bool MemoryWriteExclusive64(u32 vaddr, u64 value, u64 expected) override {
        u64 values[] = {value};
        return exclusive_write(this, vaddr, 8, values);
    }

    // A read, 0 when it stopped the run: see hooked_read
    u64 read(u64 vaddr, int size) {
        u64 value;
        hooked_read(this, vaddr, size, value);
        return value;
    }

    /*
     * The code of the instruction at the pc: a Thumb one by halfwords, as they are in memory.
     */
    std::string instruction_at(u32 pc) {
        if(code_fault(this, pc)) {
            return "not executable";
        }
        if((cpu->Cpsr() & 0x20) == 0) {
            return fmt::format("{:08x}", *read_code<u32>(this, pc));
        }
        u16 first = *read_code<u16>(this, pc);
        if(first < 0xe800) {
            return fmt::format("{:04x}", first);
        }
        return fmt::format("{:04x} {:04x}", first, *read_code<u16>(this, pc + 2));
    }

    /*
     * Stops the run at the instruction at the pc with a DynarmicException that tells what is wrong with it, after the
     * hooks saw the steps recorded; not when a Java exception is pending already.
     */
    void fail_at(JNIEnv *env, u32 pc, const std::string &what) {
        cpu->Regs()[15] = pc;
        if(!env->ExceptionCheck() && steps.flush(env, callback)) {
            std::string msg = fmt::format("{} at pc=0x{:x} ({}): {}", what, pc, (cpu->Cpsr() & 0x20) ? "thumb" : "arm", instruction_at(pc));
            env->ThrowNew(cDynarmicException, msg.c_str());
        }
        cpu->HaltExecution(EMU_STOP);
    }

    void InterpreterFallback(u32 pc, std::size_t num_instructions) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        fail_at(env, pc, "Dynarmic cannot decode the instruction");
        cachedJVM->DetachCurrentThread();
    }

    static std::string exception_name(Dynarmic::A32::Exception exception) {
        switch(exception) {
            case Dynarmic::A32::Exception::UndefinedInstruction:
                return "UndefinedInstruction";
            case Dynarmic::A32::Exception::UnpredictableInstruction:
                return "UnpredictableInstruction";
            case Dynarmic::A32::Exception::DecodeError:
                return "DecodeError";
            default:
                return fmt::format("exception {}", static_cast<int>(exception));
        }
    }

    void ExceptionRaised(u32 pc, Dynarmic::A32::Exception exception) override {
        if(exception == Dynarmic::A32::Exception::NoExecuteFault) {
            cpu->Regs()[15] = pc;
            if(std::optional<access_fault> fault = code_fault(this, pc)) { // Not executable: the run stops, as in unicorn
                fault_access(this, ACCESS_FETCH, *fault, 4, 0);
                return;
            }
            steps.force_step = true; // Code a hook covers, which run_loop steps
            cpu->HaltExecution(STEP_CODE);
            return;
        }
        bool isBkpt = exception == Dynarmic::A32::Exception::Breakpoint;
        if(isBkpt && steps.recording) {
            // A bkpt, as a soft breakpoint is, in a recorded step: its record goes, and it runs again by a step
            // without one, as on A64. The ITSTATE is still the instruction's
            steps.ring_count--;
            steps.redo = true;
            cpu->Regs()[15] = pc;
            cpu->HaltExecution(STEP_CODE);
            return;
        }
        // The PC is after the instruction: the hooks see it at the instruction, as on A64. The ITSTATE is the
        // instruction's, which the translator leaves for an exception
        u32 next = cpu->Regs()[15];
        cpu->Regs()[15] = pc;
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        steps.pc_written = false; // see run_steps for the step over
        if(isBkpt && skipped_by_it(cpu)) {
            // A BKPT runs where its IT block skips it: under a soft breakpoint, an instruction unicorn calls no hook
            // for, which run_loop steps, as the step over does, and the step skips
            bool lifted = steps.flush(env, callback) &&
                          env->CallBooleanMethod(callback, liftSkippedBreakPoint, (jlong) pc) == JNI_TRUE;
            if(env->ExceptionCheck()) {
                cpu->HaltExecution();
                cachedJVM->DetachCurrentThread();
                return;
            }
            if(lifted) {
                steps.step_over = true;
                cpu->HaltExecution(STEP_OVER);
                cachedJVM->DetachCurrentThread();
                return;
            }
        }
        bool breakpoint = steps.flush(env, callback) &&
                          env->CallBooleanMethod(callback, handleExceptionRaised, pc, exception) == JNI_TRUE;
        if(!isBkpt) { // The debugger saw it: the run stops there
            fail_at(env, pc, "Dynarmic raised " + exception_name(exception) + " for the instruction");
            cachedJVM->DetachCurrentThread();
            return;
        }
        bool thrown = env->ExceptionCheck();
        if(thrown) {
            cpu->HaltExecution();
        }
        cachedJVM->DetachCurrentThread();
        if(breakpoint) { // The PC is at the instruction under the breakpoint, which run_loop steps
            steps.step_over = true;
            cpu->HaltExecution(STEP_OVER);
        } else if(!thrown && cpu->Regs()[15] == pc) { // A BKPT of the guest's own: on after it, unless the hooks moved the PC
            cpu->Regs()[15] = next;
            cpu->SetCpsr(advance_it(cpu->Cpsr()));
        }
    }

    void CallSVC(u32 swi) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        if(steps.flush(env, callback)) { // The hooks see the svc, recorded, before its callback
            env->CallVoidMethod(callback, callSVC, cpu->Regs()[15], swi);
        }
        if (env->ExceptionCheck()) {
            cpu->HaltExecution();
        }
        cachedJVM->DetachCurrentThread();
    }

    void AddTicks(u64 ticks) override {
    }

    u64 GetTicksRemaining() override {
        return 0x10000000000ULL;
    }

    size_t num_page_table_entries;
    void **page_table = NULL;
    far_page_map *far_pages = NULL;
    jobject callback = NULL;
    // The JIT of the run, or of the next one
    Dynarmic::A32::Jit *cpu;
    jit_levels<Dynarmic::A32::Jit, context32> levels;
    step_state steps;
    // The pages the JIT read code from, whose code written over goes from its cache, see read_code
    std::unordered_set<u64> code_pages;
    std::shared_ptr<DynarmicCP15> cp15;
};

class DynarmicCallbacks64 final : public Dynarmic::A64::UserCallbacks {
private:
    ~DynarmicCallbacks64() = default;

public:
    void destroy() {
        delete this;
    }

    DynarmicCallbacks64() {}

    bool IsReadOnlyMemory(u64 vaddr) override {
//        u64 idx;
//        return mem_map && (idx = vaddr >> DYN_PAGE_BITS) < num_page_table_entries && mem_map[idx] & PAGE_EXISTS_BIT && (mem_map[idx] & UC_PROT_WRITE) == 0;
        return false;
    }

    std::optional<std::uint32_t> MemoryReadCode(u64 vaddr) override {
        if(!steps.stepping && steps.covers_word(vaddr)) {
            return std::nullopt; // Ends the block before code a hook covers: the run halts there, see NoExecuteFault
        }
        return read_code<u32>(this, vaddr); // None for memory not mapped or not executable: see NoExecuteFault
    }

    // The accesses ignore the top byte of the address, as ignore_top_byte has the page tables do: Linux and iOS set
    // TCR_EL1.TBI0
    static u64 untagged(u64 vaddr) {
        return vaddr & (1ULL << 55) ? vaddr : vaddr & ((1ULL << 56) - 1);
    }

    u8 MemoryRead8(u64 vaddr) override {
        return (u8) read(vaddr, 1);
    }
    u16 MemoryRead16(u64 vaddr) override {
        return (u16) read(vaddr, 2);
    }
    u32 MemoryRead32(u64 vaddr) override {
        return (u32) read(vaddr, 4);
    }
    u64 MemoryRead64(u64 vaddr) override {
        return read(vaddr, 8);
    }
    // Two halves of 8 bytes, as unicorn reads 16
    Dynarmic::A64::Vector MemoryRead128(u64 vaddr) override {
        vaddr = untagged(vaddr);
        u64 low, high = 0;
        if(hooked_read(this, vaddr, 8, low)) {
            hooked_read(this, vaddr + 8, 8, high);
        }
        return {low, high};
    }

    void MemoryWrite8(u64 vaddr, u8 value) override {
        hooked_write(this, untagged(vaddr), 1, value);
    }
    void MemoryWrite16(u64 vaddr, u16 value) override {
        hooked_write(this, untagged(vaddr), 2, value);
    }
    void MemoryWrite32(u64 vaddr, u32 value) override {
        hooked_write(this, untagged(vaddr), 4, value);
    }
    void MemoryWrite64(u64 vaddr, u64 value) override {
        hooked_write(this, untagged(vaddr), 8, value);
    }
    // Two halves of 8 bytes, as unicorn writes 16; a DC ZVA, which writes its block 16 bytes at a time, a byte at a
    // time as unicorn zeroes it
    void MemoryWrite128(u64 vaddr, Dynarmic::A64::Vector value) override {
        vaddr = untagged(vaddr);
        std::optional<u32> insn = read_code<u32>(this, cpu->GetPC());
        if(insn && (*insn & 0xffffffe0) == 0xd50b7420) { // DC ZVA, Xt
            for(int i = 0; i < 16 && hooked_write(this, vaddr + i, 1, 0); i++) {
            }
        } else if(hooked_write(this, vaddr, 8, value[0])) {
            hooked_write(this, vaddr + 8, 8, value[1]);
        }
    }

    bool MemoryWriteExclusive8(u64 vaddr, std::uint8_t value, std::uint8_t expected) override {
        u64 values[] = {value};
        return exclusive_write(this, untagged(vaddr), 1, values);
    }
    bool MemoryWriteExclusive16(u64 vaddr, std::uint16_t value, std::uint16_t expected) override {
        u64 values[] = {value};
        return exclusive_write(this, untagged(vaddr), 2, values);
    }
    bool MemoryWriteExclusive32(u64 vaddr, std::uint32_t value, std::uint32_t expected) override {
        u64 values[] = {value};
        return exclusive_write(this, untagged(vaddr), 4, values);
    }
    bool MemoryWriteExclusive64(u64 vaddr, std::uint64_t value, std::uint64_t expected) override {
        u64 values[] = {value};
        return exclusive_write(this, untagged(vaddr), 8, values);
    }
    bool MemoryWriteExclusive128(u64 vaddr, Dynarmic::A64::Vector value, Dynarmic::A64::Vector expected) override {
        u64 values[] = {value[0], value[1]};
        return exclusive_write(this, untagged(vaddr), 16, values);
    }

    // A read, 0 when it stopped the run: see hooked_read
    u64 read(u64 vaddr, int size) {
        u64 value;
        hooked_read(this, untagged(vaddr), size, value);
        return value;
    }

    /*
     * Stops the run at the instruction at the pc with a DynarmicException that tells what is wrong with it, after the
     * hooks saw the steps recorded; not when a Java exception is pending already.
     */
    void fail_at(JNIEnv *env, u64 pc, const std::string &what) {
        cpu->SetPC(pc);
        if(!env->ExceptionCheck() && steps.flush(env, callback)) {
            std::optional<u32> insn = read_code<u32>(this, pc);
            std::string msg = fmt::format("{} at pc=0x{:x}: {}", what, pc, insn ? fmt::format("{:08x}", *insn) : "not executable");
            env->ThrowNew(cDynarmicException, msg.c_str());
        }
        cpu->HaltExecution(EMU_STOP);
    }

    /*
     * An MRS of S3_0_C0_Cm_op2, an ID register, is undefined at EL0, which the kernel may answer: Java gets it as such,
     * with the pc at the instruction, and the run goes on at the pc it leaves. Several in a row come as one, of which
     * this does the first.
     */
    void InterpreterFallback(u64 pc, std::size_t num_instructions) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        std::optional<u32> insn = read_code<u32>(this, pc);
        if(insn && (*insn & 0xfffff000) == 0xd5380000) {
            cpu->SetPC(pc);
            if(steps.flush(env, callback)) { // The hooks see the instruction, recorded, before its callback
                env->CallVoidMethod(callback, undefinedInstruction);
            }
            if(env->ExceptionCheck()) {
                cpu->HaltExecution();
            }
        } else {
            fail_at(env, pc, "Dynarmic cannot decode the instruction");
        }
        cachedJVM->DetachCurrentThread();
    }

    static std::string exception_name(Dynarmic::A64::Exception exception) {
        switch(exception) {
            case Dynarmic::A64::Exception::UnallocatedEncoding:
                return "UnallocatedEncoding";
            case Dynarmic::A64::Exception::ReservedValue:
                return "ReservedValue";
            case Dynarmic::A64::Exception::UnpredictableInstruction:
                return "UnpredictableInstruction";
            default:
                return fmt::format("exception {}", static_cast<int>(exception));
        }
    }

    void ExceptionRaised(u64 pc, Dynarmic::A64::Exception exception) override {
        if(exception == Dynarmic::A64::Exception::NoExecuteFault) {
            cpu->SetPC(pc);
            if(std::optional<access_fault> fault = code_fault(this, pc)) { // Not executable: the run stops, as in unicorn
                fault_access(this, ACCESS_FETCH, *fault, 4, 0);
                return;
            }
            steps.force_step = true; // Code a hook covers, which run_loop steps
            cpu->HaltExecution(STEP_CODE);
            return;
        }
        if(exception == Dynarmic::A64::Exception::Breakpoint && steps.recording) {
            // A brk, as a soft breakpoint is, in a recorded step: its record goes, and it runs again by a step without
            // one, before which Java lifts the breakpoint for the hooks to see the instruction under it, or reports the
            // brk of the guest after them
            steps.ring_count--;
            steps.redo = true;
            cpu->SetPC(pc);
            cpu->HaltExecution(STEP_CODE);
            return;
        }
        switch (exception) {
            case Dynarmic::A64::Exception::Yield:
            case Dynarmic::A64::Exception::WaitForInterrupt:
            case Dynarmic::A64::Exception::WaitForEvent:
            case Dynarmic::A64::Exception::SendEvent:
            case Dynarmic::A64::Exception::SendEventLocal:
                return; // A hint, which the A64 translator raises whatever hook_hint_instructions is: on after it, as on A32
            default:
                break;
        }
        bool isBrk = exception == Dynarmic::A64::Exception::Breakpoint;
        cpu->SetPC(pc);
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        steps.pc_written = false; // see run_steps for the step over
        bool breakpoint = steps.flush(env, callback) &&
                          env->CallBooleanMethod(callback, handleExceptionRaised, pc, exception) == JNI_TRUE;
        if(!isBrk) { // The debugger saw it: the run stops there
            fail_at(env, pc, "Dynarmic raised " + exception_name(exception) + " for the instruction");
            cachedJVM->DetachCurrentThread();
            return;
        }
        if (env->ExceptionCheck()) {
            cpu->HaltExecution();
        }
        cachedJVM->DetachCurrentThread();
        if(breakpoint) { // The PC is at the instruction under the breakpoint, which run_loop steps
            steps.step_over = true;
            cpu->HaltExecution(STEP_OVER);
        }
    }

    void CallSVC(u32 swi) override {
        JNIEnv *env;
        cachedJVM->AttachCurrentThread((void **)&env, NULL);
        if(steps.flush(env, callback)) { // The hooks see the svc, recorded, before its callback
            env->CallVoidMethod(callback, callSVC, cpu->GetPC(), swi);
        }
        if (env->ExceptionCheck()) {
            cpu->HaltExecution();
        }
        cachedJVM->DetachCurrentThread();
    }

    void AddTicks(u64 ticks) override {
    }

    u64 GetTicksRemaining() override {
        return 0x10000000000ULL;
    }

    u64 GetCNTPCT() override {
        return counter();
    }

    /*
     * The guest's own maintenance of the instruction cache, after it wrote code: what the JIT translated from there goes,
     * a line of the minimum size CTR_EL0 gives, 64 bytes, or all of it.
     */
    void InstructionCacheOperationRaised(Dynarmic::A64::InstructionCacheOperation op, u64 value) override {
        switch(op) {
          case Dynarmic::A64::InstructionCacheOperation::InvalidateByVAToPoU:
            levels.invalidate(untagged(value) & ~(u64) 63, 64);
            break;
          case Dynarmic::A64::InstructionCacheOperation::InvalidateAllToPoU:
          case Dynarmic::A64::InstructionCacheOperation::InvalidateAllToPoUInnerSharable:
            levels.clear_cache();
            break;
        }
    }

    u64 tpidrro_el0 = 0;
    u64 tpidr_el0 = 0;
    size_t num_page_table_entries;
    void **page_table = NULL;
    far_page_map *far_pages = NULL;
    jobject callback = NULL;
    // The JIT of the run, or of the next one
    Dynarmic::A64::Jit *cpu;
    jit_levels<Dynarmic::A64::Jit, context64> levels;
    step_state steps;
    // The pages the JIT read code from, whose code written over goes from its cache, see read_code
    std::unordered_set<u64> code_pages;
};

/*
 * The host memory of the pages of one mem_map, a single mapping: one for each page takes two system calls a page, and a
 * whole page of a host whose pages are of 16K. It is freed with the last of its pages that is mapped.
 */
struct host_region {
  u64 first; // the number of its first page
  u64 count;
  u64 mapped;
};
typedef std::map<char *, host_region> host_region_map;

/*
 * Pages next to each other whose host memory Java has, which can be that of other pages too.
 */
struct borrowed_pages {
  char *memory;
  u64 count;
};
typedef std::map<u64, borrowed_pages> borrowed_page_map;

typedef struct dynarmic {
  bool is64Bit;
  // By page number: the host memory and the permissions of each page mapped, null when not, see page_entry
  size_t num_page_table_entries;
  void **page_table;
  far_page_map *far_pages;
  // The page tables of the JIT, one for the reads and one after it for the writes: the host memory of the pages, but null
  // where the permissions do not allow the access or a hook covers it, for it to go by the callbacks, see sync_jit_page.
  // The JIT takes the callbacks for the far pages.
  void **jit_page_table;
  host_region_map *regions; // the host memory of the pages, by its address, but that of Java
  borrowed_page_map *borrowed; // by the number of the first page
  u64 mapped_pages;
  DynarmicCallbacks64 *cb64;
  Dynarmic::A64::Jit *jit64; // The cpu of cb64
  DynarmicCallbacks32 *cb32;
  Dynarmic::A32::Jit *jit32; // The cpu of cb32
} *t_dynarmic;

static void dump_block_instructions(std::string &msg, u64 pc,
                                    size_t num_page_table_entries, void **page_table, far_page_map *far_pages) {
    msg += fmt::format("\nGuest block PC: 0x{:x}", pc);
    for (int i = -10; i <= 20; i++) {
        u64 addr = pc + (u64)((int64_t)i * 4);
        void *p = get_memory(addr, num_page_table_entries, page_table, far_pages);
        if (!p) continue;
        u32 inst = *(u32 *)p;
        u32 top8 = (inst >> 24) & 0xFF;
        bool is_fp = (top8 & 0x5E) == 0x0E || (top8 & 0x5E) == 0x1E;
        const char *marker = (i == 0) ? " <-- PC" : (is_fp ? " <-- FP/SIMD" : "");
        msg += fmt::format("\n  0x{:x}: 0x{:08x}{}", addr, inst, marker);
        if (i > 0 && ((inst & 0xFC000000) == 0x14000000
                   || (inst & 0xFFFFFC1F) == 0xD65F0000
                   || (inst & 0xFF000010) == 0x54000000))
            break;
    }
}

static void append_guest_context(std::string &msg) {
    struct dynarmic *d = t_current_dynarmic;
    if (!d) return;

    if (d->is64Bit && d->jit64) {
        u64 pc = d->jit64->GetPC();
        dump_block_instructions(msg, pc, d->num_page_table_entries, d->page_table, d->far_pages);
    } else if (!d->is64Bit && d->jit32) {
        u32 pc = d->jit32->Regs()[15];
        dump_block_instructions(msg, (u64)pc, d->num_page_table_entries, d->page_table, d->far_pages);
    }
}

#ifdef __cplusplus
static u64 current_pc(Dynarmic::A64::Jit *jit) {
  return jit->GetPC();
}

static u64 current_pc(Dynarmic::A32::Jit *jit) {
  return jit->Regs()[15];
}

static int instruction_size(DynarmicCallbacks64 *, Dynarmic::A64::Jit *, u64) {
  return 4;
}

/*
 * The size of the instruction at the pc: a 32-bit Thumb one begins with a halfword of 0b11101, 0b11110 or 0b11111.
 */
static int instruction_size(DynarmicCallbacks32 *cb, Dynarmic::A32::Jit *jit, u64 pc) {
  if((jit->Cpsr() & 0x20) == 0) {
    return 4;
  }
  return *read_code<u16>(cb, pc) >= 0xe800 ? 4 : 2; // Executable: see code_fault
}

/*
 * Writes the pc as unicorn does: on A32 its bit 0 sets the T bit, and one that moves leaves any IT block. Java may put
 * the code in one after, by the cpsr.
 */
static void write_pc(Dynarmic::A64::Jit *jit, u64 value) {
  jit->SetPC(value);
}

static void write_pc(Dynarmic::A32::Jit *jit, u64 value) {
  if(value != (jit->Regs()[15] | ((jit->Cpsr() >> 5) & 1))) {
    jit->SetCpsr((jit->Cpsr() & ~(0x20u | CPSR_IT_MASK)) | (u32) ((value & 1) << 5));
    jit->Regs()[15] = (u32) (value & ~1ULL);
  }
}

/*
 * Whether Java wrote the pc in the callbacks since pc_written was cleared: as on unicorn, the instruction they were
 * for then does not run, and the run goes on at the pc written, with its hooks called again if it is that
 * instruction's.
 */
static bool take_pc_written(step_state &steps) {
  bool written = steps.pc_written;
  steps.pc_written = false;
  return written;
}

/*
 * Writes the pc a read or write hook wrote, after the instruction whose access it saw.
 */
template <typename Jit>
static void take_memory_pc(Jit *jit, step_state &steps) {
  if(!steps.memory_pc_written) {
    return;
  }
  steps.memory_pc_written = false;
  write_pc(jit, steps.memory_pc);
}

static bool in_it_block(Dynarmic::A64::Jit *) {
  return false;
}

static bool skipped_by_it(Dynarmic::A64::Jit *) {
  return false;
}

/*
 * As unicorn, which does not stop in an IT block, has an emu_stop there take effect after the block: the instruction
 * at the pc then runs, though the stop halted the step before it.
 */
template <typename Jit>
static void defer_stop_in_it_block(Jit *jit, step_state &steps) {
  if(steps.stop && in_it_block(jit)) {
    jit->ClearHalt(EMU_STOP);
  }
}

/*
 * Runs one instruction, whose code MemoryReadCode then reads even where a hook covers it. An interrupt that halts the
 * step before the instruction runs waits for it, as its hooks have run.
 */
template <typename Jit, typename Callbacks>
static Dynarmic::HaltReason step(Jit *jit, Callbacks *cb) {
  Dynarmic::HaltReason hr;
  cb->steps.stepping = true;
  do {
    hr = jit->Step();
  } while(hr == INTERRUPT);
  cb->steps.stepping = false;
  return hr;
}

/*
 * Reads x0-x30, sp, pc and pstate, laid out as a record of the step ring.
 */
static void read_registers(Dynarmic::A64::Jit *jit, u64 *out) {
  std::array<u64, 31> regs = jit->GetRegisters();
  memcpy(out, regs.data(), sizeof(regs));
  out[31] = jit->GetSP();
  out[32] = jit->GetPC();
  out[33] = jit->GetPstate();
}

/*
 * Reads r0-r14, the pc and the cpsr, laid out as a record of the step ring: see RING_RECORD_WORDS.
 */
static void read_registers(Dynarmic::A32::Jit *jit, u64 *out) {
  const std::array<u32, 16> &regs = jit->Regs();
  for(int i = 0; i < 15; i++) {
    out[i] = regs[i];
  }
  for(int i = 15; i < 32; i++) {
    out[i] = 0;
  }
  out[32] = regs[15];
  out[33] = jit->Cpsr();
}

/*
 * Records the step about to run, with the registers as the instruction at the pc sees them: false when a hook threw for
 * the records before.
 */
template <typename Jit, typename Callbacks>
static bool record_step(JNIEnv *env, Callbacks *cb, Jit *jit) {
  step_state &steps = cb->steps;
  u64 *record = steps.next_record(env, cb->callback);
  if(record == NULL) {
    return false;
  }
  read_registers(jit, record);
  record[REGISTER_WORDS] = RECORD_STEP | ((u64) instruction_size(cb, jit, current_pc(jit)) << 8);
  return true;
}

/*
 * The host memory of the page holding the address, by the page table of the callbacks, which has every page mapped:
 * null when it is not mapped.
 */
template <typename Callbacks>
static char *page_of(Callbacks *cb, u64 vaddr) {
  return get_memory_page(vaddr, cb->num_page_table_entries, cb->page_table, cb->far_pages);
}

/*
 * Where an access that needs the permission, a UC_PROT_ bit, faults, as unicorn finds it: at its address, or else at the
 * start of the next page, which it goes into. None when it does not.
 */
template <typename Callbacks>
static std::optional<access_fault> find_fault(Callbacks *cb, u64 vaddr, int size, int perm) {
  for(u64 offset = 0; offset < (u64) size; offset += DYN_PAGE_SIZE - ((vaddr + offset) & DYN_PAGE_MASK)) {
    u64 address = vaddr + offset;
    void *entry = get_page_entry(address, cb->num_page_table_entries, cb->page_table, cb->far_pages);
    if((entry_perms(entry) & perm) == 0) {
      return access_fault{address, entry != NULL};
    }
  }
  return std::nullopt;
}

/*
 * The bytes at vaddr, little-endian, whatever the permissions: false when a page is not mapped.
 */
template <typename Callbacks>
static bool read_bytes(Callbacks *cb, u64 vaddr, int size, u64 &value) {
  char *page = page_of(cb, vaddr);
  if(page == NULL) {
    return false;
  }
  u64 offset = vaddr & DYN_PAGE_MASK;
  u64 head = DYN_PAGE_SIZE - offset; // The bytes left in the page
  value = 0;
  if((u64) size <= head) {
    memcpy(&value, page + offset, size);
    return true;
  }
  char *next = page_of(cb, vaddr + head);
  if(next == NULL) {
    return false;
  }
  memcpy(&value, page + offset, head);
  memcpy((char *) &value + head, next, size - head);
  return true;
}

/*
 * Writes the bytes at vaddr, little-endian, in pages that are mapped: see find_fault.
 */
template <typename Callbacks>
static void write_bytes(Callbacks *cb, u64 vaddr, int size, u64 value) {
  u64 offset = vaddr & DYN_PAGE_MASK;
  u64 head = std::min<u64>(size, DYN_PAGE_SIZE - offset); // The bytes in the page
  memcpy(page_of(cb, vaddr) + offset, &value, head);
  if((u64) size > head) {
    memcpy(page_of(cb, vaddr + head), (char *) &value + head, size - head);
  }
}

/*
 * The code at vaddr, which no hook sees: none when it is not mapped or not executable.
 */
template <typename T, typename Callbacks>
static std::optional<T> read_code(Callbacks *cb, u64 vaddr) {
  u64 value;
  if(find_fault(cb, vaddr, sizeof(T), UC_PROT_EXEC) || !read_bytes(cb, vaddr, sizeof(T), value)) {
    return std::nullopt;
  }
  cb->code_pages.insert(vaddr >> DYN_PAGE_BITS);
  cb->code_pages.insert((vaddr + sizeof(T) - 1) >> DYN_PAGE_BITS);
  return (T) value;
}

/*
 * Where the instruction at the pc is not mapped or not executable, as unicorn fetches it: none when it can run. A 32-bit
 * Thumb one, which begins with a halfword of 0b11101, 0b11110 or 0b11111, has its second halfword fetched after the
 * first.
 */
template <typename Callbacks>
static std::optional<access_fault> code_fault(Callbacks *cb, u64 pc) {
  std::optional<access_fault> fault = find_fault(cb, pc, 1, UC_PROT_EXEC);
  if constexpr (std::is_same_v<Callbacks, DynarmicCallbacks32>) {
    if(!fault && (cb->cpu->Cpsr() & 0x20) != 0 && *read_code<u16>(cb, pc) >= 0xe800) {
      fault = find_fault(cb, pc + 2, 1, UC_PROT_EXEC);
    }
  }
  return fault;
}

/*
 * Has the EventMemHook of Java see an access to memory nothing maps, after the hooks saw the records before: not when
 * a Java exception is pending.
 */
template <typename Callbacks>
static void notify_unmapped(Callbacks *cb, int type, u64 address, int size, u64 value) {
  JNIEnv *env = cb->steps.env;
  if(!env->ExceptionCheck() && cb->steps.flush(env, cb->callback)) {
    env->CallVoidMethod(cb->callback, onMemoryFailed, (jint) type, (jlong) address, (jint) size, (jlong) value);
  }
}

/*
 * Stops the run at the instruction of an access that faults, as unicorn stops it, with a DynarmicException, after the
 * hooks saw the records before; with the Java exception pending, if any. The JIT stops the instruction at the access: see
 * precise_memory_callbacks.
 */
template <typename Callbacks>
static void abort_access(Callbacks *cb, int type, const access_fault &fault, int size) {
  JNIEnv *env = cb->steps.env;
  if(!env->ExceptionCheck() && cb->steps.flush(env, cb->callback)) {
    std::string what;
    if(fault.mapped) {
      what = type == ACCESS_READ ? "Read from non-readable memory" : type == ACCESS_WRITE ? "Write to write-protected memory" : "Fetch from non-executable memory";
    } else {
      what = type == ACCESS_READ ? "Invalid memory read" : type == ACCESS_WRITE ? "Invalid memory write" : "Invalid memory fetch";
    }
    std::string msg = fmt::format("{}: address=0x{:x}, size={}, pc=0x{:x}", what, fault.address, size, current_pc(cb->cpu));
    env->ThrowNew(cDynarmicException, msg.c_str());
  }
  cb->cpu->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
}

/*
 * An access that faults: the EventMemHook sees one to memory nothing maps, not one the permissions do not allow, which
 * unicorn reports to no hook of its types. Then the run stops there.
 */
template <typename Callbacks>
static void fault_access(Callbacks *cb, int type, const access_fault &fault, int size, u64 value) {
  if(!fault.mapped) {
    notify_unmapped(cb, type, fault.address, size, value);
  }
  abort_access(cb, type, fault, size);
}

/*
 * An access the read or write hooks of Java cover: with record in the ring, for Java to call them after, or reported to
 * Java now, after the records before. A Java exception, an emu_stop or a pc a hook writes halts the run after the
 * instruction, whose block ends there: see set_memory_hooks.
 */
template <typename Callbacks>
static void report_access(Callbacks *cb, bool record, bool write, u64 address, int size, u64 value) {
  step_state &steps = cb->steps;
  JNIEnv *env = steps.env;
  if(env->ExceptionCheck()) { // A hook threw for an access of the instruction before: the run stops after it
    return;
  }
  if(record) {
    u64 *words = steps.next_record(env, cb->callback);
    if(words == NULL) {
      cb->cpu->HaltExecution(EMU_STOP);
      return;
    }
    read_registers(cb->cpu, words);
    words[REGISTER_WORDS] = (write ? RECORD_WRITE : RECORD_READ) | ((u64) size << 8);
    words[REGISTER_WORDS + 1] = address;
    words[REGISTER_WORDS + 2] = value;
    return;
  }
  if(steps.flush(env, cb->callback)) {
    steps.in_memory_hook = true;
    env->CallVoidMethod(cb->callback, onMemoryAccess, (jboolean) write, (jlong) address, (jint) size, (jlong) value);
    steps.in_memory_hook = false;
  }
  if(env->ExceptionCheck()) {
    cb->cpu->HaltExecution(EMU_STOP);
  } else if(steps.memory_pc_written) {
    cb->cpu->HaltExecution(MEMORY_PC);
  }
}

/*
 * A read of the JIT, of 8 bytes at most. As in unicorn, the read hooks see it when the page of its address is mapped,
 * readable or not: before it reads, or after, with the value, when they are recorded, unless it goes into a page not
 * mapped and so has none. A read that faults stops the run there: false.
 */
template <typename Callbacks>
static bool hooked_read(Callbacks *cb, u64 vaddr, int size, u64 &value) {
  step_state &steps = cb->steps;
  bool hooked = covered(steps.read_ranges, vaddr) && page_of(cb, vaddr) != NULL;
  if(hooked && !steps.record_memory) {
    report_access(cb, false, false, vaddr, size, 0);
  }
  bool whole = read_bytes(cb, vaddr, size, value);
  if(hooked && steps.record_memory) {
    report_access(cb, whole, false, vaddr, size, value);
  }
  if(std::optional<access_fault> fault = find_fault(cb, vaddr, size, UC_PROT_READ)) {
    value = 0;
    fault_access(cb, ACCESS_READ, *fault, size, 0);
    return false;
  }
  return true;
}

/*
 * A write of the JIT, of 8 bytes at most. As in unicorn, the write hooks see it before it writes, even when it faults. A
 * write that faults stops the run there: false. Unicorn stores the bytes of one that goes into the next page one at a
 * time: when it faults there, those before go in, and each of those in a page not mapped is reported.
 */
template <typename Callbacks>
static bool hooked_write(Callbacks *cb, u64 vaddr, int size, u64 value) {
  if(covered(cb->steps.write_ranges, vaddr)) {
    report_access(cb, cb->steps.record_memory, true, vaddr, size, value);
  }
  std::optional<access_fault> fault = find_fault(cb, vaddr, size, UC_PROT_WRITE);
  if(!fault) {
    write_bytes(cb, vaddr, size, value);
    return true;
  }
  if(fault->address == vaddr) {
    fault_access(cb, ACCESS_WRITE, *fault, size, value);
    return false;
  }
  int head = (int) (fault->address - vaddr);
  write_bytes(cb, vaddr, head, value);
  for(int i = head; !fault->mapped && i < size; i++) {
    notify_unmapped(cb, ACCESS_WRITE, vaddr + i, 1, (value >> (i * 8)) & 0xff);
  }
  abort_access(cb, ACCESS_WRITE, *fault, 1);
  return false;
}

/*
 * A store exclusive the monitor lets through, of size bytes, values 8 of them each: as in unicorn, a read then a write
 * of its bytes, 8 at a time. Passes: an access that faults stops the run.
 */
template <typename Callbacks>
static bool exclusive_write(Callbacks *cb, u64 vaddr, int size, const u64 *values) {
  int chunk = size < 8 ? size : 8;
  for(int off = 0; off < size; off += chunk) {
    u64 value;
    if(!hooked_read(cb, vaddr + off, chunk, value)) {
      return true;
    }
  }
  for(int off = 0; off < size; off += chunk) {
    if(!hooked_write(cb, vaddr + off, chunk, values[off / 8])) {
      return true;
    }
  }
  return true;
}

/*
 * Has Java put back the soft breakpoint it lifted. Java code is not run with an exception pending: one pending is
 * thrown again after.
 */
static void breakpoint_stepped(JNIEnv *env, jobject callback) {
  jthrowable pending = env->ExceptionOccurred();
  env->ExceptionClear();
  env->CallVoidMethod(callback, breakPointStepped);
  if(pending) {
    env->Throw(pending);
  }
}

/*
 * Runs until a halt other than those the run goes on after: a cache invalidation, which Run has done by its return;
 * the step over a soft breakpoint; and the halt for steps.
 *
 * The step over a soft breakpoint runs the instruction under the breakpoint alone, by a step, then has Java put the
 * breakpoint back: when the run stops first, the breakpoint goes back before the instruction.
 *
 * Code a code hook covers, and every instruction while the debugger single-steps, runs by steps, with onStep called
 * before each: there Java runs the hooks and the debugger, and may lift a soft breakpoint for them to see the
 * instruction under it, which the step then runs, as in the step over. The run halts on reaching such code, as its
 * blocks end before it (see MemoryReadCode), or as the debugger asks for the single step (see set_single_step).
 *
 * An emu_stop in a Thumb IT block takes effect after the block, as in unicorn: the rest of it runs by steps, with the
 * hooks called, and the run stops before the instruction after it.
 *
 * With a step ring, the steps of the code the hooks cover are recorded instead, and Java calls the hooks for them a
 * ring at a time: when the ring is full, before any other call into Java that the run goes on after, and when the run
 * ends. See set_step_ring. A Thumb instruction its IT block skips runs without a record, as the hooks do not see it,
 * and a stop in an IT block goes on without the ring, as above.
 *
 * An emu_interrupt takes effect before an instruction whose hooks have not run, and after an IT block, as a stop does.
 * The run has lost the reservation of an exclusive load then, as after an exception: what runs before it goes on may
 * load the same address.
 *
 * Gives whether the run left for an emu_interrupt.
 */
template <typename Jit, typename Callbacks>
static bool run_steps(JNIEnv *env, Jit *jit, Callbacks *cb) {
  const Dynarmic::HaltReason resume = Dynarmic::HaltReason::CacheInvalidation | STEP_OVER | STEP_CODE | MEMORY_PC | INTERRUPT | Dynarmic::HaltReason::Step;
  step_state &steps = cb->steps;
  for(;;) {
    Dynarmic::HaltReason hr;
    if(steps.interrupt && !steps.stop && !in_it_block(jit)) {
      jit->ClearExclusiveState();
      return true;
    }
    u64 pc = current_pc(jit);
    // As in unicorn, code that cannot run faults before the hooks see it: the run reaches it and stops, see
    // NoExecuteFault
    bool hooked = (steps.single_step || steps.covers(pc)) && !code_fault(cb, pc);
    if(hooked && steps.records() && !(steps.stop && in_it_block(jit))) {
      steps.force_step = false;
      bool recorded = !skipped_by_it(jit);
      if(recorded && !record_step(env, cb, jit)) {
        return false;
      }
      steps.recording = recorded;
      hr = step(jit, cb);
      steps.recording = false;
      if(recorded && !Dynarmic::Has(hr, Dynarmic::HaltReason::Step)) { // A halt was pending: the step did not run
        steps.ring_count--;
      }
      if(steps.ring_count == steps.ring_capacity && !steps.flush(env, cb->callback)) {
        return false;
      }
    } else if(hooked || steps.force_step || steps.stop || steps.interrupt) { // The last two in an IT block, which runs by steps
      steps.force_step = false;
      steps.redo = false;
      bool lifted = false;
      bool moved = false;
      if(hooked && !skipped_by_it(jit)) {
        if(steps.flush(env, cb->callback)) { // The hooks see the steps recorded before this one
          steps.pc_written = false;
          lifted = env->CallBooleanMethod(cb->callback, onStep, (jlong) pc, (jint) instruction_size(cb, jit, pc)) == JNI_TRUE;
          moved = take_pc_written(steps);
        }
        if(env->ExceptionCheck()) {
          return false;
        }
      }
      if(moved) { // The instruction does not run: on at the pc written
        if(lifted) {
          breakpoint_stepped(env, cb->callback);
          if(env->ExceptionCheck()) {
            return false;
          }
        }
        if(steps.stop) { // No step took the halt of the stop, which takes effect there unless in an IT block
          jit->ClearHalt(EMU_STOP);
          if(!in_it_block(jit)) {
            return false;
          }
        }
        continue;
      }
      defer_stop_in_it_block(jit, steps);
      hr = step(jit, cb);
      if(lifted) {
        breakpoint_stepped(env, cb->callback);
      }
    } else {
      steps.running = true;
      hr = jit->Run();
      steps.running = false;
    }
    take_memory_pc(jit, steps);
    if(steps.step_over) { // A soft breakpoint the run or the step hit, which Java lifted
      steps.step_over = false;
      // The breakpoint's callback moved the pc, or the code hooks did: the instruction does not run, as for a step
      bool moved = take_pc_written(steps);
      if(!moved && !Dynarmic::Has(hr, ~resume)) {
        pc = current_pc(jit);
        if(steps.covers(pc) && !skipped_by_it(jit)) { // Hooked while stopped at the breakpoint: only the code hooks see it
          env->CallVoidMethod(cb->callback, hookCode, (jlong) pc, (jint) instruction_size(cb, jit, pc));
          moved = take_pc_written(steps);
        }
        if(!moved && !env->ExceptionCheck()) {
          defer_stop_in_it_block(jit, steps);
          hr = step(jit, cb);
          take_memory_pc(jit, steps);
        }
      }
      breakpoint_stepped(env, cb->callback);
      if(moved && steps.stop) { // No step took the halt of a stop the code hooks asked for
        jit->ClearHalt(EMU_STOP);
      }
    }
    if(env->ExceptionCheck() || Dynarmic::Has(hr, ~(resume | EMU_STOP))) {
      return false;
    }
    if(steps.stop) {
      if(!in_it_block(jit)) {
        return false;
      }
    } else if(!Dynarmic::Has(hr, resume) || Dynarmic::Has(hr, EMU_STOP)) {
      return false;
    }
  }
}

/*
 * Runs as run_steps, and has Java call the hooks for the steps recorded last before it goes on: when nothing threw, as
 * otherwise the ring is empty. Gives what emu_start does.
 */
template <typename Jit, typename Callbacks>
static jint run_loop(JNIEnv *env, Jit *jit, Callbacks *cb) {
  cb->steps.begin_run();
  jit->ClearHalt(INTERRUPT | EMU_STOP); // One that a code hook asked for as it threw, before the step that would have taken it
  cb->steps.env = env;
  bool interrupted = run_steps(env, jit, cb);
  if(!env->ExceptionCheck()) {
    cb->steps.flush(env, cb->callback);
  }
  return interrupted ? INTERRUPTED : 0;
}

/*
 * Drops the code translated from the ranges: blocks that run into code the hooks now cover, or that end before code
 * they no longer cover.
 */
template <typename Callbacks>
static void invalidate_ranges(Callbacks *cb, const std::vector<std::pair<u64, u64>> &ranges) {
  for(const auto &range : ranges) {
    size_t length = range.second - range.first + 1;
    if(range.first > range.second || length == 0) { // Every address, or all 2^64 of them
      cb->levels.clear_cache();
      return;
    }
    cb->levels.invalidate(range.first, length);
  }
}

template <typename Callbacks>
static void set_code_ranges(Callbacks *cb, std::vector<std::pair<u64, u64>> &ranges, bool record) {
  step_state &steps = cb->steps;
  invalidate_ranges(cb, steps.ranges);
  steps.ranges.swap(ranges);
  invalidate_ranges(cb, steps.ranges);
  steps.record_steps = record;
}

/*
 * Installs the step ring, a direct buffer of Java: see run_steps. Java installs it with the first hook that just looks,
 * for the steps of set_code_ranges and the accesses of set_memory_hooks to be recorded there, the hooks called a ring of
 * records at a time.
 */
static void set_step_ring(JNIEnv *env, step_state &steps, jobject ring) {
  steps.ring = (u64 *) env->GetDirectBufferAddress(ring);
  steps.ring_capacity = (u32) (env->GetDirectBufferCapacity(ring) / (RING_RECORD_WORDS * sizeof(u64)));
}

/*
 * The begin, end pairs of a long[] of Java.
 */
static std::vector<std::pair<u64, u64>> ranges_of(JNIEnv *env, jlongArray ranges) {
  std::vector<std::pair<u64, u64>> list;
  jsize length = env->GetArrayLength(ranges);
  jlong *elements = env->GetLongArrayElements(ranges, NULL);
  for(jsize i = 0; i < length; i += 2) {
    list.emplace_back((u64) elements[i], (u64) elements[i + 1]);
  }
  env->ReleaseLongArrayElements(ranges, elements, JNI_ABORT);
  return list;
}


/*
 * The registers of the threads, which the JITs share.
 */
static void load_thread_registers(DynarmicCallbacks64 *cb, const context64 *ctx) {
  cb->tpidr_el0 = ctx->tpidr_el0;
  cb->tpidrro_el0 = ctx->tpidrro_el0;
}

static void load_thread_registers(DynarmicCallbacks32 *cb, const context32 *ctx) {
  cb->cp15.get()->uro = ctx->uro;
}

static void load_context(DynarmicCallbacks64 *cb, const context64 *ctx) {
  Dynarmic::A64::Jit *jit = cb->cpu;
  jit->SetSP(ctx->sp);
  jit->SetPC(ctx->pc);
  jit->SetRegisters(ctx->registers);
  jit->SetVectors(ctx->vectors);
  jit->SetFpcr(ctx->fpcr);
  jit->SetFpsr(ctx->fpsr);
  jit->SetPstate(ctx->pstate);
  load_thread_registers(cb, ctx);
}

static void load_context(DynarmicCallbacks32 *cb, const context32 *ctx) {
  Dynarmic::A32::Jit *jit = cb->cpu;
  jit->Regs() = ctx->regs;
  jit->ExtRegs() = ctx->extRegs;
  jit->SetCpsr(ctx->cpsr);
  jit->SetFpscr(ctx->fpscr);
  load_thread_registers(cb, ctx);
}

static void save_context(DynarmicCallbacks64 *cb, context64 *ctx) {
  Dynarmic::A64::Jit *jit = cb->cpu;
  ctx->sp = jit->GetSP();
  ctx->pc = jit->GetPC();
  ctx->registers = jit->GetRegisters();
  ctx->vectors = jit->GetVectors();
  ctx->fpcr = jit->GetFpcr();
  ctx->fpsr = jit->GetFpsr();
  ctx->pstate = jit->GetPstate();
  ctx->tpidr_el0 = cb->tpidr_el0;
  ctx->tpidrro_el0 = cb->tpidrro_el0;
}

static void save_context(DynarmicCallbacks32 *cb, context32 *ctx) {
  Dynarmic::A32::Jit *jit = cb->cpu;
  ctx->regs = jit->Regs();
  ctx->extRegs = jit->ExtRegs();
  ctx->cpsr = jit->Cpsr();
  ctx->fpscr = jit->Fpscr();
  ctx->uro = cb->cp15.get()->uro;
}

// The JITs one dynarmic has at most, as many as the runs unicorn nests
static const size_t MAX_LEVELS = 64;

static void leave_it_block(Dynarmic::A64::Jit *) {
}

static void leave_it_block(Dynarmic::A32::Jit *jit) {
  jit->SetCpsr(jit->Cpsr() & ~CPSR_IT_MASK);
}

/*
 * Suspends the run whose callback called Java, for Java to start others until resume_run: the next JIT takes over, with
 * the registers as they are, out of any IT block, and nothing of the run but its hooks. The JIT suspended keeps its
 * registers. False when there are too many.
 */
template <typename Callbacks>
static bool suspend_run(Callbacks *cb) {
  auto &levels = cb->levels;
  if(levels.suspended.size() + 1 == MAX_LEVELS) {
    return false;
  }
  levels.suspended.push_back({cb->steps, cb->steps.stop, {}});
  auto &context = levels.suspended.back().context;
  save_context(cb, &context);
  cb->steps.begin_run();
  size_t level = levels.suspended.size();
  if(level == levels.jits.size()) {
    levels.jits.push_back(levels.jits[0]->MakeNested().release());
  }
  cb->cpu = levels.jits[level];
  load_context(cb, &context);
  leave_it_block(cb->cpu);
  return true;
}

/*
 * Has the run suspended last go on when its callback returns.
 */
template <typename Callbacks>
static void resume_run(Callbacks *cb) {
  auto &levels = cb->levels;
  auto &suspended = levels.suspended.back();
  static_cast<run_state &>(cb->steps) = suspended.run;
  cb->steps.stop = suspended.stop;
  cb->steps.interrupt = false; // One that came too late for the run that has ended
  load_thread_registers(cb, &suspended.context);
  levels.suspended.pop_back();
  cb->cpu = levels.jits[levels.suspended.size()];
  if(cb->steps.single_step && cb->steps.running) { // Asked meanwhile, see set_single_step
    cb->cpu->HaltExecution(STEP_CODE);
  }
}

template <typename Jit>
static void set_single_step(Jit *jit, step_state &steps, bool single_step) {
  steps.single_step = single_step;
  if(single_step && steps.running) { // Asked in a callback of the run, which then stops for the steps
    jit->HaltExecution(STEP_CODE);
  }
}

extern "C" {
#endif

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    setDynarmicCallback
 * Signature: (JLcom/github/unidbg/arm/backend/dynarmic/DynarmicCallback;)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_setDynarmicCallback
  (JNIEnv *env, jclass clazz, jlong handle, jobject callback) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    DynarmicCallbacks64 *cb = dynarmic->cb64;
    if(cb) {
      if(cb->callback) {
        env->DeleteGlobalRef(cb->callback);
      }
      cb->callback = env->NewGlobalRef(callback);
    } else {
      return 1;
    }
  } else {
    DynarmicCallbacks32 *cb = dynarmic->cb32;
    if(cb) {
      if(cb->callback) {
        env->DeleteGlobalRef(cb->callback);
      }
      cb->callback = env->NewGlobalRef(callback);
    } else {
      return 1;
    }
  }
  return 0;
}

/*
 * Has jit64 or jit32 be the JIT the callbacks have.
 */
static void sync_cpu(t_dynarmic dynarmic) {
  if(dynarmic->is64Bit) {
    dynarmic->jit64 = dynarmic->cb64->cpu;
  } else {
    dynarmic->jit32 = dynarmic->cb32->cpu;
  }
}

static void *page_at(t_dynarmic dynarmic, u64 idx) {
  return get_memory_page(idx << DYN_PAGE_BITS, dynarmic->num_page_table_entries, dynarmic->page_table, dynarmic->far_pages);
}

static step_state &steps_of(t_dynarmic dynarmic) {
  return dynarmic->is64Bit ? dynarmic->cb64->steps : dynarmic->cb32->steps;
}

/*
 * Whether a range of the read or of the write hooks covers an address of the page.
 */
static bool page_hooked(const std::vector<std::pair<u64, u64>> &ranges, u64 idx) {
  u64 begin = idx << DYN_PAGE_BITS;
  u64 end = begin | DYN_PAGE_MASK;
  for(const auto &range : ranges) {
    if(range.first > range.second || (range.first <= end && range.second >= begin)) {
      return true;
    }
  }
  return false;
}

/*
 * Has the page tables of the JIT follow page_table at a page of the table, for the reads and for the writes: null where
 * the permissions do not allow them or a hook covers them.
 */
static void sync_jit_page(t_dynarmic dynarmic, u64 idx) {
  void *entry = dynarmic->page_table[idx];
  int perms = entry_perms(entry);
  const step_state &steps = steps_of(dynarmic);
  void **reads = dynarmic->jit_page_table;
  void **writes = reads + dynarmic->num_page_table_entries;
  reads[idx] = (perms & UC_PROT_READ) && !page_hooked(steps.read_ranges, idx) ? entry_memory(entry) : NULL;
  writes[idx] = (perms & UC_PROT_WRITE) && !page_hooked(steps.write_ranges, idx) ? entry_memory(entry) : NULL;
}

/*
 * Puts the entry of a page, see page_entry, or with null takes the page out.
 */
static void set_page(t_dynarmic dynarmic, u64 idx, void *entry) {
  if(idx < dynarmic->num_page_table_entries) {
    dynarmic->page_table[idx] = entry;
    sync_jit_page(dynarmic, idx);
  } else if(entry) {
    (*dynarmic->far_pages)[idx] = entry;
  } else {
    dynarmic->far_pages->erase(idx);
  }
}

/*
 * Installs the ranges of the read and write hooks: their accesses go by the callbacks, the page tables of the JIT null
 * at their pages, and the hooks see the registers as the instruction does, which costs a store of each register written
 * before each memory access, of any page: without hooks, a fault shows the registers a block wrote before it and writes
 * again after as they were. With record, the accesses are recorded in the step ring, for Java to call the hooks after, which
 * only look; otherwise Java calls them at each access, and each instruction that accesses memory ends its block, for a
 * halt a hook asks for to take effect after it.
 */
static void set_memory_hooks(t_dynarmic dynarmic, std::vector<std::pair<u64, u64>> &reads, std::vector<std::pair<u64, u64>> &writes, bool record) {
  step_state &steps = steps_of(dynarmic);
  steps.read_ranges.swap(reads);
  steps.write_ranges.swap(writes);
  steps.record_memory = record;
  // The pages of the ranges before and after
  std::vector<std::pair<u64, u64>> changed;
  for(const auto *ranges : {&reads, &writes, &steps.read_ranges, &steps.write_ranges}) {
    changed.insert(changed.end(), ranges->begin(), ranges->end());
  }
  bool every = false;
  for(const auto &range : changed) {
    every |= range.first > range.second;
  }
  if(every) { // A range of every address: the pages mapped of the whole table
    auto sync = [dynarmic](u64 first, u64 count) {
      u64 end = std::min<u64>(first + count, dynarmic->num_page_table_entries);
      for(u64 idx = first; idx < end; idx++) {
        sync_jit_page(dynarmic, idx);
      }
    };
    for(const auto &region : *dynarmic->regions) {
      sync(region.second.first, region.second.count);
    }
    for(const auto &pages : *dynarmic->borrowed) {
      sync(pages.first, pages.second.count);
    }
  } else {
    for(const auto &range : changed) {
      u64 last = std::min<u64>(range.second >> DYN_PAGE_BITS, dynarmic->num_page_table_entries - 1);
      for(u64 idx = range.first >> DYN_PAGE_BITS; idx <= last; idx++) {
        sync_jit_page(dynarmic, idx);
      }
    }
  }
  bool hooked = !(steps.read_ranges.empty() && steps.write_ranges.empty());
  if(hooked != steps.keep_sets) {
    steps.keep_sets = hooked;
    if(dynarmic->is64Bit) {
      dynarmic->cb64->levels.jits[0]->SetKeepSetsBeforeMemoryAccess(hooked);
    } else {
      dynarmic->cb32->levels.jits[0]->SetKeepSetsBeforeMemoryAccess(hooked);
    }
  }
  bool end_blocks = hooked && !record;
  if(end_blocks != steps.end_blocks) {
    steps.end_blocks = end_blocks;
    if(dynarmic->is64Bit) {
      dynarmic->cb64->levels.jits[0]->SetEndBlockAfterMemoryAccess(end_blocks);
    } else {
      dynarmic->cb32->levels.jits[0]->SetEndBlockAfterMemoryAccess(end_blocks);
    }
  }
}

/*
 * Whether pages [first, first + count) are all mapped, or with mapped false none is.
 */
static bool pages_mapped(t_dynarmic dynarmic, u64 first, u64 count, bool mapped) {
  for(u64 idx = first; idx < first + count; idx++) {
    if((page_at(dynarmic, idx) != NULL) != mapped) {
      return false;
    }
  }
  return true;
}

static void free_region(char *memory, const host_region &region) {
  if(munmap(memory, region.count * DYN_PAGE_SIZE) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: memory=%p, errno=%d\n", __FILE__, __func__, __LINE__, memory, errno);
  }
}

/*
 * Gives the host back the memory of pages of a region that has others mapped still. Not with munmap: another mapping may
 * take their place before the region is freed. Only the host's pages that lie in [memory, memory + size) whole. Windows
 * cannot do it with a part of a mapping, there the memory stays until the region is freed.
 */
static void discard_memory(char *memory, u64 size) {
#if !defined(_WIN32) && !defined(_WIN64)
  uintptr_t mask = sysconf(_SC_PAGESIZE) - 1;
  uintptr_t begin = ((uintptr_t) memory + mask) & ~mask;
  uintptr_t end = ((uintptr_t) memory + size) & ~mask;
#ifdef __APPLE__
  int advice = MADV_FREE;
#else
  int advice = MADV_DONTNEED;
#endif
  if(begin < end && madvise((void *) begin, end - begin, advice) != 0) {
    fprintf(stderr, "madvise failed[%s->%s:%d]: memory=%p, size=0x%llx, errno=%d\n", __FILE__, __func__, __LINE__, (void *) begin, (unsigned long long) (end - begin), errno);
  }
#endif
}

/*
 * Takes pages from idx on whose memory Java has out of the page table, as many as are next to each other before the end.
 * Returns how many, 0 when the memory of the first is not Java's.
 */
static u64 unmap_borrowed(t_dynarmic dynarmic, u64 idx, u64 end) {
  auto found = dynarmic->borrowed->upper_bound(idx);
  if(found == dynarmic->borrowed->begin()) {
    return 0;
  }
  --found;
  u64 first = found->first;
  borrowed_pages pages = found->second;
  if(idx >= first + pages.count) {
    return 0;
  }
  u64 run = std::min(end, first + pages.count) - idx;
  for(u64 i = 0; i < run; i++) {
    set_page(dynarmic, idx + i, NULL);
  }
  dynarmic->borrowed->erase(found);
  u64 before = idx - first, behind = pages.count - before - run;
  if(before != 0) {
    (*dynarmic->borrowed)[first] = {pages.memory, before};
  }
  if(behind != 0) {
    (*dynarmic->borrowed)[idx + run] = {pages.memory + (before + run) * DYN_PAGE_SIZE, behind};
  }
  return run;
}

/*
 * Takes the mapped pages [first, first + count) out of the page table and frees their host memory, by runs of pages of
 * one region.
 */
static void unmap_pages(t_dynarmic dynarmic, u64 first, u64 count) {
  for(u64 idx = first; idx < first + count;) {
    u64 borrowed = unmap_borrowed(dynarmic, idx, first + count);
    if(borrowed != 0) {
      idx += borrowed;
      continue;
    }
    char *memory = (char *) page_at(dynarmic, idx);
    auto region = std::prev(dynarmic->regions->upper_bound(memory));
    u64 left = std::min(first + count - idx, region->second.count - ((memory - region->first) >> DYN_PAGE_BITS));
    u64 run = 0;
    while(run < left && page_at(dynarmic, idx + run) == memory + run * DYN_PAGE_SIZE) {
      set_page(dynarmic, idx + run, NULL);
      run++;
    }
    region->second.mapped -= run;
    if(region->second.mapped == 0) {
      free_region(region->first, region->second);
      dynarmic->regions->erase(region);
    } else {
      discard_memory(memory, run * DYN_PAGE_SIZE);
    }
    idx += run;
  }
  dynarmic->mapped_pages -= count;
}

static void **map_table(size_t size) {
  void *table = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
#ifdef MADV_NOHUGEPAGE
  if(table != MAP_FAILED) { // The few entries used are far apart: each would take 2M of memory. Kernels may not know it.
    madvise(table, size, MADV_NOHUGEPAGE);
  }
#endif
  return (void **) table;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    nativeInitialize
 * Signature: (Z)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_nativeInitialize
  (JNIEnv *env, jclass clazz, jboolean is64Bit) {
  t_dynarmic dynarmic = (t_dynarmic) calloc(1, sizeof(struct dynarmic));
  if(dynarmic == NULL) {
    fprintf(stderr, "calloc dynarmic failed: size=%lu\n", sizeof(struct dynarmic));
    abort();
    return 0;
  }
  dynarmic->is64Bit = is64Bit == JNI_TRUE;
  dynarmic->far_pages = new far_page_map();
  dynarmic->regions = new host_region_map();
  dynarmic->borrowed = new borrowed_page_map();
  if(dynarmic->is64Bit) {
    DynarmicCallbacks64 *callbacks = new DynarmicCallbacks64();

    Dynarmic::A64::UserConfig config;
    config.callbacks = callbacks;
    config.tpidrro_el0 = &callbacks->tpidrro_el0;
    config.tpidr_el0 = &callbacks->tpidr_el0;
    config.cntfrq_el0 = COUNTER_FREQUENCY;
    config.processor_id = 0;
    config.wall_clock_cntpct = true;
//    config.page_table_pointer_mask_bits = DYN_PAGE_BITS;

//    config.unsafe_optimizations = true;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_UnfuseFMA;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_ReducedErrorFP;

    dynarmic->num_page_table_entries = 1ULL << (PAGE_TABLE_ADDRESS_SPACE_BITS - DYN_PAGE_BITS);
    size_t size = dynarmic->num_page_table_entries * sizeof(void*);
    dynarmic->page_table = map_table(size);
    dynarmic->jit_page_table = map_table(2 * size);
    if(dynarmic->page_table == MAP_FAILED || dynarmic->jit_page_table == MAP_FAILED) {
      fprintf(stderr, "nativeInitialize mmap failed[%s->%s:%d] size=0x%zx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, size, errno, strerror(errno));
      abort();
      return 0;
    }
    callbacks->num_page_table_entries = dynarmic->num_page_table_entries;
    callbacks->page_table = dynarmic->page_table;
    callbacks->far_pages = dynarmic->far_pages;

    // Unpredictable instructions
    config.define_unpredictable_behaviour = true;

    // Memory
    config.page_table = dynarmic->jit_page_table;
    config.separate_page_table_for_writes = true;
    config.page_table_address_space_bits = PAGE_TABLE_ADDRESS_SPACE_BITS;
    config.silently_mirror_page_table = false;
    config.ignore_top_byte = true;
    config.absolute_offset_page_table = false;
    config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    config.only_detect_misalignment_via_page_table_on_page_boundary = true;
    // The callbacks see the pc of the instruction that accesses memory, and an access that faults stops it there: see
    // fault_access. The other registers as set_memory_hooks has them
    config.precise_memory_callbacks = true;
    // A LinkBlock checks for a halt only without cycle counting: see set_memory_hooks
    config.enable_cycle_counting = false;

    dynarmic->cb64 = callbacks;
    dynarmic->jit64 = callbacks->levels.start(config);
    callbacks->cpu = dynarmic->jit64;
  } else {
    DynarmicCallbacks32 *callbacks = new DynarmicCallbacks32();

    Dynarmic::A32::UserConfig config;
    config.callbacks = callbacks;
    config.coprocessors[15] = callbacks->cp15;
    config.processor_id = 0;
    config.always_little_endian = false;
    config.wall_clock_cntpct = true;
//    config.page_table_pointer_mask_bits = DYN_PAGE_BITS;

//    config.unsafe_optimizations = true;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_UnfuseFMA;
//    config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_ReducedErrorFP;

    dynarmic->num_page_table_entries = Dynarmic::A32::UserConfig::NUM_PAGE_TABLE_ENTRIES;
    size_t size = dynarmic->num_page_table_entries * sizeof(void*);
    dynarmic->page_table = map_table(size);
    dynarmic->jit_page_table = map_table(2 * size);
    if(dynarmic->page_table == MAP_FAILED || dynarmic->jit_page_table == MAP_FAILED) {
      fprintf(stderr, "nativeInitialize mmap failed[%s->%s:%d] size=0x%zx, errno=%d, msg=%s\n", __FILE__, __func__, __LINE__, size, errno, strerror(errno));
      abort();
      return 0;
    }
    callbacks->num_page_table_entries = dynarmic->num_page_table_entries;
    callbacks->page_table = dynarmic->page_table;
    callbacks->far_pages = dynarmic->far_pages;

    // Unpredictable instructions
    config.define_unpredictable_behaviour = true;

    // Memory
    config.page_table = reinterpret_cast<std::array<std::uint8_t*, Dynarmic::A32::UserConfig::NUM_PAGE_TABLE_ENTRIES>*>(dynarmic->jit_page_table);
    config.separate_page_table_for_writes = true;
    config.absolute_offset_page_table = false;
    config.detect_misaligned_access_via_page_table = 16 | 32 | 64 | 128;
    config.only_detect_misalignment_via_page_table_on_page_boundary = true;
    // The callbacks see the pc of the instruction that accesses memory, and an access that faults stops it there: see
    // fault_access. The other registers as set_memory_hooks has them
    config.precise_memory_callbacks = true;
    // A LinkBlock checks for a halt only without cycle counting: see set_memory_hooks
    config.enable_cycle_counting = false;

    dynarmic->cb32 = callbacks;
    dynarmic->jit32 = callbacks->levels.start(config);
    callbacks->cpu = dynarmic->jit32;
  }
  return (jlong) dynarmic;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    nativeDestroy
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_nativeDestroy
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  for(const auto &region : *dynarmic->regions) {
    free_region(region.first, region.second);
  }
  DynarmicCallbacks64 *cb64 = dynarmic->cb64;
  if(cb64) {
    cb64->levels.destroy();
    env->DeleteGlobalRef(cb64->callback);
    cb64->destroy();
  }
  DynarmicCallbacks32 *cb32 = dynarmic->cb32;
  if(cb32) {
    cb32->levels.destroy();
    env->DeleteGlobalRef(cb32->callback);
    cb32->destroy();
  }
  if(munmap(dynarmic->page_table, dynarmic->num_page_table_entries * sizeof(void*)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: page_table=%p, errno=%d\n", __FILE__, __func__, __LINE__, dynarmic->page_table, errno);
  }
  if(munmap(dynarmic->jit_page_table, 2 * dynarmic->num_page_table_entries * sizeof(void*)) != 0) {
    fprintf(stderr, "munmap failed[%s->%s:%d]: jit_page_table=%p, errno=%d\n", __FILE__, __func__, __LINE__, dynarmic->jit_page_table, errno);
  }
  delete dynarmic->regions;
  delete dynarmic->borrowed;
  delete dynarmic->far_pages;
  free(dynarmic);
}

/*
 * What the JIT translated from bytes of one page goes: they are written, for code written over code that ran to run as
 * written, or no longer executable, for it to fault. Only in the pages the JIT read code from, as an invalidation also
 * halts the run when a callback asks for it.
 */
static void invalidate_code(t_dynarmic dynarmic, u64 address, u64 size) {
  if(dynarmic->is64Bit) {
    if(dynarmic->cb64->code_pages.count(address >> DYN_PAGE_BITS)) {
      dynarmic->cb64->levels.invalidate(address, (size_t) size);
    }
  } else if(dynarmic->cb32->code_pages.count(address >> DYN_PAGE_BITS)) {
    dynarmic->cb32->levels.invalidate(address, (size_t) size);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_unmap
 * Signature: (JJJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1unmap
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size) {
  if(address & DYN_PAGE_MASK) {
    return 1;
  }
  if(size == 0 || (size & DYN_PAGE_MASK)) {
    return 2;
  }
  t_dynarmic dynarmic = (t_dynarmic) handle;
  u64 first = (u64) address >> DYN_PAGE_BITS;
  u64 count = (u64) size >> DYN_PAGE_BITS;
  if(!pages_mapped(dynarmic, first, count, true)) {
    fprintf(stderr, "mem_unmap failed[%s->%s:%d]: address=%p, size=0x%llx, a page is not mapped\n", __FILE__, __func__, __LINE__, (void*)address, (unsigned long long) size);
    return 3;
  }
  unmap_pages(dynarmic, first, count);
  for(u64 idx = first; idx < first + count; idx++) { // Code left there faults
    invalidate_code(dynarmic, idx << DYN_PAGE_BITS, DYN_PAGE_SIZE);
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_map
 * Signature: (JJJIJ)I
 *
 * host_address is where Java has the memory, or 0 for new memory.
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1map
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size, jint perms, jlong host_address) {
  if(address & DYN_PAGE_MASK) {
    return 1;
  }
  if(size == 0 || (size & DYN_PAGE_MASK)) {
    return 2;
  }
  t_dynarmic dynarmic = (t_dynarmic) handle;
  u64 first = (u64) address >> DYN_PAGE_BITS;
  u64 count = (u64) size >> DYN_PAGE_BITS;
  if(!pages_mapped(dynarmic, first, count, false)) {
    fprintf(stderr, "mem_map failed[%s->%s:%d]: address=%p, size=0x%llx, a page is mapped\n", __FILE__, __func__, __LINE__, (void*)address, (unsigned long long) size);
    return 3;
  }
  char *memory = (char *) host_address;
  if(memory != NULL) {
    (*dynarmic->borrowed)[first] = {memory, count};
  } else {
    memory = (char *) mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if(memory == MAP_FAILED) {
      fprintf(stderr, "mmap failed[%s->%s:%d]: size=0x%llx, errno=%d\n", __FILE__, __func__, __LINE__, (unsigned long long) size, errno);
      return 4;
    }
    (*dynarmic->regions)[memory] = {first, count, count};
  }
  for(u64 i = 0; i < count; i++) {
    set_page(dynarmic, first + i, page_entry(memory + i * DYN_PAGE_SIZE, perms));
  }
  dynarmic->mapped_pages += count;
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_protect
 * Signature: (JJJI)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1protect
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jlong size, jint perms) {
  if(address & DYN_PAGE_MASK) {
    return 1;
  }
  if(size == 0 || (size & DYN_PAGE_MASK)) {
    return 2;
  }
  t_dynarmic dynarmic = (t_dynarmic) handle;
  u64 first = (u64) address >> DYN_PAGE_BITS;
  u64 count = (u64) size >> DYN_PAGE_BITS;
  if(!pages_mapped(dynarmic, first, count, true)) {
    fprintf(stderr, "mem_protect failed[%s->%s:%d]: address=%p, size=0x%llx, a page is not mapped\n", __FILE__, __func__, __LINE__, (void*)address, (unsigned long long) size);
    return 3;
  }
  for(u64 idx = first; idx < first + count; idx++) {
    set_page(dynarmic, idx, page_entry((char *) page_at(dynarmic, idx), perms));
    if((perms & UC_PROT_EXEC) == 0) { // Code there faults
      invalidate_code(dynarmic, idx << DYN_PAGE_BITS, DYN_PAGE_SIZE);
    }
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_write
 * Signature: (JJ[B)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1write
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jbyteArray bytes) {
  jsize size = env->GetArrayLength(bytes);
  jbyte *data = env->GetByteArrayElements(bytes, NULL);
  t_dynarmic dynarmic = (t_dynarmic) handle;
  char *src = (char *)data;
  u64 vaddr_end = address + size;
  for(u64 vaddr = address & ~DYN_PAGE_MASK; vaddr < vaddr_end; vaddr += DYN_PAGE_SIZE) {
    u64 start = vaddr < address ? address - vaddr : 0;
    u64 end = vaddr + DYN_PAGE_SIZE <= vaddr_end ? DYN_PAGE_SIZE : (vaddr_end - vaddr);
    u64 len = end - start;
    char *addr = get_memory_page(vaddr, dynarmic->num_page_table_entries, dynarmic->page_table, dynarmic->far_pages);
    if(addr == NULL) {
      char msg[256];
      snprintf(msg, sizeof(msg), "mem_write failed[%s->%s:%d]: vaddr=%p, address=%p, size=%d", __FILE__, __func__, __LINE__, (void*)vaddr, (void*)address, size);
      env->ReleaseByteArrayElements(bytes, data, JNI_ABORT);
      env->ThrowNew(cDynarmicException, msg);
      return 1;
    }
    char *dest = &addr[start];
    memcpy(dest, src, len);
    invalidate_code(dynarmic, vaddr + start, len);
    src += len;
  }
  env->ReleaseByteArrayElements(bytes, data, JNI_ABORT);
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    set_code_ranges
 * Signature: (J[JZ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_set_1code_1ranges
  (JNIEnv *env, jclass clazz, jlong handle, jlongArray ranges, jboolean record) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(record && steps_of(dynarmic).ring == NULL) {
    env->ThrowNew(cDynarmicException, "set_code_ranges: no step ring to record the steps");
    return;
  }
  std::vector<std::pair<u64, u64>> list = ranges_of(env, ranges);
  if(dynarmic->is64Bit) {
    set_code_ranges(dynarmic->cb64, list, record == JNI_TRUE);
  } else {
    set_code_ranges(dynarmic->cb32, list, record == JNI_TRUE);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    set_memory_hooks
 * Signature: (J[J[JZ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_set_1memory_1hooks
  (JNIEnv *env, jclass clazz, jlong handle, jlongArray reads, jlongArray writes, jboolean record) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(record && steps_of(dynarmic).ring == NULL) {
    env->ThrowNew(cDynarmicException, "set_memory_hooks: no step ring to record the accesses");
    return;
  }
  std::vector<std::pair<u64, u64>> read_list = ranges_of(env, reads);
  std::vector<std::pair<u64, u64>> write_list = ranges_of(env, writes);
  set_memory_hooks(dynarmic, read_list, write_list, record == JNI_TRUE);
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    set_single_step
 * Signature: (JZ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_set_1single_1step
  (JNIEnv *env, jclass clazz, jlong handle, jboolean single_step) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    set_single_step(dynarmic->jit64, dynarmic->cb64->steps, single_step == JNI_TRUE);
  } else {
    set_single_step(dynarmic->jit32, dynarmic->cb32->steps, single_step == JNI_TRUE);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    set_step_ring
 * Signature: (JLjava/nio/ByteBuffer;)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_set_1step_1ring
  (JNIEnv *env, jclass clazz, jlong handle, jobject ring) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  set_step_ring(env, steps_of(dynarmic), ring);
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_batch64
 * Signature: (J[J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1batch64
  (JNIEnv *env, jclass clazz, jlong handle, jlongArray values) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(!dynarmic->is64Bit) {
    env->ThrowNew(cDynarmicException, "reg_read_batch64: not 64-bit mode");
    return;
  }
  u64 registers[REGISTER_WORDS];
  read_registers(dynarmic->jit64, registers);
  env->SetLongArrayRegion(values, 0, REGISTER_WORDS, (const jlong *) registers);
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    invalidate_cache_range
 * Signature: (JJI)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_invalidate_1cache_1range
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    dynarmic->cb64->levels.invalidate((u64) address, (size_t) size);
  } else {
    dynarmic->cb32->levels.invalidate((u32) address, (size_t) size);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_read
 * Signature: (JJI)[B
 */
JNIEXPORT jbyteArray JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1read
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  jbyteArray bytes = env->NewByteArray(size);
  u64 dest = 0;
  u64 vaddr_end = address + size;
  for(u64 vaddr = address & ~DYN_PAGE_MASK; vaddr < vaddr_end; vaddr += DYN_PAGE_SIZE) {
    u64 start = vaddr < address ? address - vaddr : 0;
    u64 end = vaddr + DYN_PAGE_SIZE <= vaddr_end ? DYN_PAGE_SIZE : (vaddr_end - vaddr);
    u64 len = end - start;
    char *addr = get_memory_page(vaddr, dynarmic->num_page_table_entries, dynarmic->page_table, dynarmic->far_pages);
    if(addr == NULL) {
      char msg[256];
      snprintf(msg, sizeof(msg), "mem_read failed[%s->%s:%d]: vaddr=%p, address=%p, size=%d", __FILE__, __func__, __LINE__, (void*)vaddr, (void*)address, size);
      env->DeleteLocalRef(bytes);
      env->ThrowNew(cDynarmicException, msg);
      return NULL;
    }
    jbyte *src = (jbyte *)&addr[start];
    env->SetByteArrayRegion(bytes, dest, len, src);
    dest += len;
  }
  return bytes;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_read_value
 * Signature: (JJI)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1read_1value
  (JNIEnv *env, jclass clazz, jlong handle, jlong address, jint size) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  u64 value = 0;
  for(jint i = 0; i < size; i++) { // A byte at a time, as the value may cross a page: little-endian
    u8 *byte = (u8 *) get_memory(address + i, dynarmic->num_page_table_entries, dynarmic->page_table, dynarmic->far_pages);
    if(byte == NULL) {
      char msg[256];
      snprintf(msg, sizeof(msg), "mem_read_value failed: address=%p, size=%d", (void*)address, size);
      env->ThrowNew(cDynarmicException, msg);
      return 0;
    }
    value |= (u64) *byte << (i * 8);
  }
  return (jlong) value;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_pc64
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1pc64
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      return jit->GetPC();
    } else {
      env->ThrowNew(cDynarmicException, "reg_read_pc64: jit64 is null");
      return 1;
    }
  } else {
    env->ThrowNew(cDynarmicException, "reg_read_pc64: not 64-bit mode");
    return -1;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_set_sp64
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1set_1sp64
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      jit->SetSP(value);
    } else {
      return 1;
    }
  } else {
    return -1;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_sp64
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1sp64
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      return jit->GetSP();
    } else {
      env->ThrowNew(cDynarmicException, "reg_read_sp64: jit64 is null");
      return 1;
    }
  } else {
    env->ThrowNew(cDynarmicException, "reg_read_sp64: not 64-bit mode");
    return -1;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_nzcv
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      return jit->GetPstate();
    } else {
      env->ThrowNew(cDynarmicException, "reg_read_nzcv: jit64 is null");
      return 1;
    }
  } else {
    env->ThrowNew(cDynarmicException, "reg_read_nzcv: not 64-bit mode");
    return -1;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_set_nzcv
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1set_1nzcv
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      jit->SetPstate(value);
    } else {
      return 1;
    }
  } else {
    return -1;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_set_tpidr_el0
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1set_1tpidr_1el0
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    DynarmicCallbacks64 *cb = dynarmic->cb64;
    if(cb) {
      cb->tpidr_el0 = value;
    } else {
      return 1;
    }
  } else {
    return -1;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_tpidr_el0
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1tpidr_1el0
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    return dynarmic->cb64->tpidr_el0;
  } else {
    env->ThrowNew(cDynarmicException, "reg_read_tpidr_el0: not 64-bit mode");
    return -1;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_tpidrro_el0
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1tpidrro_1el0
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    return dynarmic->cb64->tpidrro_el0;
  } else {
    env->ThrowNew(cDynarmicException, "reg_read_tpidrro_el0: not 64-bit mode");
    return -1;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_set_vector
 * Signature: (JI[B)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1set_1vector
  (JNIEnv *env, jclass clazz, jlong handle, jint index, jbyteArray vector) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      jbyte *bytes = env->GetByteArrayElements(vector, NULL);
      u64 array[2];
      memcpy(array, bytes, 16);
      jit->SetVector(index, {array[0], array[1]});
      env->ReleaseByteArrayElements(vector, bytes, JNI_ABORT);
    } else {
      return 1;
    }
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) { // The D register of the index, from the first 8 bytes, as unicorn writes it
      jbyte *bytes = env->GetByteArrayElements(vector, NULL);
      memcpy(&jit->ExtRegs()[index * 2], bytes, 8);
      env->ReleaseByteArrayElements(vector, bytes, JNI_ABORT);
    } else {
      return 1;
    }
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_vector
 * Signature: (JI)[B
 */
JNIEXPORT jbyteArray JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1vector
  (JNIEnv *env, jclass clazz, jlong handle, jint index) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      Dynarmic::Vector array = jit->GetVector(index);
      jbyteArray bytes = env->NewByteArray(16);
      jbyte *src = (jbyte *)&array;
      env->SetByteArrayRegion(bytes, 0, 16, src);
      return bytes;
    } else {
      return NULL;
    }
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) { // The D register of the index in the first 8 of 16 bytes, as unicorn reads it
      jbyteArray bytes = env->NewByteArray(16);
      env->SetByteArrayRegion(bytes, 0, 8, (jbyte *) &jit->ExtRegs()[index * 2]);
      return bytes;
    } else {
      return NULL;
    }
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_set_tpidrro_el0
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1set_1tpidrro_1el0
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    DynarmicCallbacks64 *cb = dynarmic->cb64;
    if(cb) {
      cb->tpidrro_el0 = value;
    } else {
      return 1;
    }
  } else {
    return -1;
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_write
 * Signature: (JIJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1write
  (JNIEnv *env, jclass clazz, jlong handle, jint index, jlong value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      jit->SetRegister(index, value);
    } else {
      return 1;
    }
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) {
      jit->Regs()[index] = (u32) value;
    } else {
      return 1;
    }
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read
 * Signature: (JI)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read
  (JNIEnv *env, jclass clazz, jlong handle, jint index) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      return jit->GetRegister(index);
    } else {
      env->ThrowNew(cDynarmicException, "reg_read: jit64 is null");
      return -1;
    }
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) {
      return jit->Regs()[index];
    } else {
      env->ThrowNew(cDynarmicException, "reg_read: jit32 is null");
      return -1;
    }
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_cpsr
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1cpsr
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    env->ThrowNew(cDynarmicException, "reg_read_cpsr: not 32-bit mode");
    return 1;
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) {
      return jit->Cpsr();
    } else {
      env->ThrowNew(cDynarmicException, "reg_read_cpsr: jit32 is null");
      return -1;
    }
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_write_pc
 * Signature: (JJ)V
 *
 * Writes the pc as unicorn does, its bit 0 the T bit on A32. Written in a callback of the run, the instruction the
 * callback was for does not run: see take_pc_written.
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1write_1pc
  (JNIEnv *env, jclass clazz, jlong handle, jlong value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  step_state &steps = dynarmic->is64Bit ? dynarmic->cb64->steps : dynarmic->cb32->steps;
  if(steps.in_memory_hook) { // The block runs on to the end of the instruction, then the pc goes: see take_memory_pc
    steps.memory_pc_written = true;
    steps.memory_pc = (u64) value;
    return;
  }
  if(dynarmic->is64Bit) {
    write_pc(dynarmic->jit64, (u64) value);
  } else {
    write_pc(dynarmic->jit32, (u64) value);
  }
  steps.pc_written = true;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_write_cpsr
 * Signature: (JI)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1write_1cpsr
  (JNIEnv *env, jclass clazz, jlong handle, jint value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    env->ThrowNew(cDynarmicException, "reg_write_cpsr: not 32-bit mode");
    return 1;
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) {
      jit->SetCpsr(value);
      return 0;
    } else {
      env->ThrowNew(cDynarmicException, "reg_write_cpsr: jit32 is null");
      return -1;
    }
  }
}

/*
 * The floating-point status and control: FPSR (0) and FPCR (1) on A64, FPSCR (0) on A32.
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1fp
  (JNIEnv *env, jclass clazz, jlong handle, jint reg) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit && reg == 0) {
    return dynarmic->jit64->GetFpsr();
  }
  if(dynarmic->is64Bit && reg == 1) {
    return dynarmic->jit64->GetFpcr();
  }
  if(!dynarmic->is64Bit && reg == 0) {
    return dynarmic->jit32->Fpscr();
  }
  env->ThrowNew(cDynarmicException, fmt::format("reg_read_fp: reg={} is64Bit={}", reg, dynarmic->is64Bit).c_str());
  return 0;
}

JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1write_1fp
  (JNIEnv *env, jclass clazz, jlong handle, jint reg, jlong value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit && reg == 0) {
    dynarmic->jit64->SetFpsr((u32) value);
  } else if(dynarmic->is64Bit && reg == 1) {
    dynarmic->jit64->SetFpcr((u32) value);
  } else if(!dynarmic->is64Bit && reg == 0) {
    dynarmic->jit32->SetFpscr((u32) value);
  } else {
    env->ThrowNew(cDynarmicException, fmt::format("reg_write_fp: reg={} is64Bit={}", reg, dynarmic->is64Bit).c_str());
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_write_c13_c0_3
 * Signature: (JI)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1write_1c13_1c0_13
  (JNIEnv *env, jclass clazz, jlong handle, jint value) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    env->ThrowNew(cDynarmicException, "reg_write_c13_c0_3: not 32-bit mode");
    return 1;
  } else {
    DynarmicCallbacks32 *cb32 = dynarmic->cb32;
    if(cb32) {
      cb32->cp15.get()->uro = value;
      return 0;
    } else {
      env->ThrowNew(cDynarmicException, "reg_write_c13_c0_3: cb32 is null");
      return -1;
    }
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    reg_read_c13_c0_3
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_reg_1read_1c13_1c0_13
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    env->ThrowNew(cDynarmicException, "reg_read_c13_c0_3: not 32-bit mode");
    return -1;
  } else {
    return dynarmic->cb32->cp15.get()->uro;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    suspend_run
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_suspend_1run
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  bool suspended = dynarmic->is64Bit ? suspend_run(dynarmic->cb64) : suspend_run(dynarmic->cb32);
  if(!suspended) {
    env->ThrowNew(cDynarmicException, fmt::format("Too many runs, each started in a callback of the one before: {}", MAX_LEVELS).c_str());
    return;
  }
  sync_cpu(dynarmic);
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    resume_run
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_resume_1run
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    resume_run(dynarmic->cb64);
  } else {
    resume_run(dynarmic->cb32);
  }
  sync_cpu(dynarmic);
}

static jint start_run(JNIEnv *env, t_dynarmic dynarmic, jlong pc) {
  if (setjmp(t_jmp_buf) != 0) {
    fprintf(stderr, "%s\n", t_jmp_msg);
    jobject cb = NULL;
    jlong guest_pc = 0;
    if (dynarmic->is64Bit && dynarmic->cb64) {
      cb = dynarmic->cb64->callback;
      if (dynarmic->jit64) guest_pc = (jlong)dynarmic->jit64->GetPC();
    } else if (!dynarmic->is64Bit && dynarmic->cb32) {
      cb = dynarmic->cb32->callback;
      if (dynarmic->jit32) guest_pc = (jlong)dynarmic->jit32->Regs()[15];
    }
    t_current_dynarmic = NULL;
    if (cb) {
      env->CallVoidMethod(cb, handleExceptionRaised, guest_pc, (jint)0);
    }
    env->ThrowNew(cDynarmicException, t_jmp_msg);
    return -1;
  }
  t_current_dynarmic = dynarmic;
  t_jmp_set = true;
  jint ret;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      jit->SetPC(pc);
      ret = run_loop(env, jit, dynarmic->cb64);
    } else {
      t_jmp_set = false;
      return 1;
    }
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) {
      // As unicorn writes the pc: its bit 0 sets the T bit, and the N Z C V Q, GE and IT bits stay, which a task resumed
      // after context_restore needs
      u32 kept = jit->Cpsr() & 0xfe0ffc00;
      if(pc & 1) {
        jit->SetCpsr(kept | 0x000001f0); // Thumb user mode, A I F masked as on unicorn
      } else {
        jit->SetCpsr(kept | 0x000001d0); // Arm user mode, A I F masked as on unicorn
      }
      jit->Regs()[15] = (u32) (pc & ~1);
      ret = run_loop(env, jit, dynarmic->cb32);
    } else {
      t_jmp_set = false;
      return 1;
    }
  }
  t_jmp_set = false;
  t_current_dynarmic = NULL;
  return ret;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    emu_start
 * Signature: (JJ)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_emu_1start
  (JNIEnv *env, jclass clazz, jlong handle, jlong pc) {
  // A failed assertion of the run suspended, if any, goes back to its own start_run
  jmp_buf suspended_buf;
  memcpy(&suspended_buf, &t_jmp_buf, sizeof(jmp_buf));
  bool suspended_set = t_jmp_set;
  t_dynarmic suspended = t_current_dynarmic;
  jint ret = start_run(env, (t_dynarmic) handle, pc);
  memcpy(&t_jmp_buf, &suspended_buf, sizeof(jmp_buf));
  t_jmp_set = suspended_set;
  t_current_dynarmic = suspended;
  return ret;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    emu_stop
 * Signature: (J)I
 */
JNIEXPORT jint JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_emu_1stop
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    Dynarmic::A64::Jit *jit = dynarmic->jit64;
    if(jit) {
      dynarmic->cb64->steps.stop = true;
      jit->HaltExecution(EMU_STOP);
    } else {
      return 1;
    }
  } else {
    Dynarmic::A32::Jit *jit = dynarmic->jit32;
    if(jit) {
      dynarmic->cb32->steps.stop = true;
      jit->HaltExecution(EMU_STOP);
    } else {
      return 1;
    }
  }
  return 0;
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    emu_interrupt
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_emu_1interrupt
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    dynarmic->cb64->steps.interrupt = true;
    dynarmic->jit64->HaltExecution(INTERRUPT);
  } else {
    dynarmic->cb32->steps.interrupt = true;
    dynarmic->jit32->HaltExecution(INTERRUPT);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    context_alloc
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_context_1alloc
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    void *ctx = calloc(1, sizeof(struct context64));
    return (jlong) ctx;
  } else {
    void *ctx = calloc(1, sizeof(struct context32));
    return (jlong) ctx;
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    context_restore
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_context_1restore
  (JNIEnv *env, jclass clazz, jlong handle, jlong context) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    load_context(dynarmic->cb64, (t_context64) context);
  } else {
    load_context(dynarmic->cb32, (t_context32) context);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    context_save
 * Signature: (JJ)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_context_1save
  (JNIEnv *env, jclass clazz, jlong handle, jlong context) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  if(dynarmic->is64Bit) {
    save_context(dynarmic->cb64, (t_context64) context);
  } else {
    save_context(dynarmic->cb32, (t_context32) context);
  }
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    free
 * Signature: (J)V
 */
JNIEXPORT void JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_free
  (JNIEnv *env, jclass clazz, jlong context) {
  void *ctx = (void *) context;
  free(ctx);
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_allocated_size
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1allocated_1size
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
  return (jlong) (dynarmic->mapped_pages * DYN_PAGE_SIZE);
}

/*
 * Class:     com_github_unidbg_arm_backend_dynarmic_Dynarmic
 * Method:    mem_resident_size
 * Signature: (J)J
 */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_dynarmic_Dynarmic_mem_1resident_1size
  (JNIEnv *env, jclass clazz, jlong handle) {
  t_dynarmic dynarmic = (t_dynarmic) handle;
#if defined(_WIN32) || defined(_WIN64)
  return (jlong) (dynarmic->mapped_pages * DYN_PAGE_SIZE);
#else
  u64 sys_page_size = sysconf(_SC_PAGESIZE);
  u64 resident = 0;
  auto add = [sys_page_size, &resident](char *memory, u64 count) {
    u64 size = count * DYN_PAGE_SIZE;
    std::vector<unsigned char> pages((size + sys_page_size - 1) / sys_page_size);
#ifdef __APPLE__
    if(mincore(memory, size, reinterpret_cast<char *>(pages.data())) == 0) {
#else
    if(mincore(memory, size, pages.data()) == 0) {
#endif
      for(unsigned char page : pages) {
        if(page & 1) {
          resident += sys_page_size;
        }
      }
    }
  };
  for(const auto &region : *dynarmic->regions) {
    add(region.first, region.second.count);
  }
  for(const auto &pages : *dynarmic->borrowed) {
    add(pages.second.memory, pages.second.count);
  }
  return (jlong) resident;
#endif
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
  JNIEnv *env;
  if (JNI_OK != vm->GetEnv((void **)&env, JNI_VERSION_1_6)) {
    return JNI_ERR;
  }
  jclass cDynarmicCallback = env->FindClass("com/github/unidbg/arm/backend/dynarmic/DynarmicCallback");
  if (env->ExceptionCheck()) {
    return JNI_ERR;
  }
  callSVC = env->GetMethodID(cDynarmicCallback, "callSVC", "(JI)V");
  handleExceptionRaised = env->GetMethodID(cDynarmicCallback, "handleExceptionRaised", "(JI)Z");
  undefinedInstruction = env->GetMethodID(cDynarmicCallback, "undefinedInstruction", "()V");
  breakPointStepped = env->GetMethodID(cDynarmicCallback, "breakPointStepped", "()V");
  liftSkippedBreakPoint = env->GetMethodID(cDynarmicCallback, "liftSkippedBreakPoint", "(J)Z");
  onStep = env->GetMethodID(cDynarmicCallback, "onStep", "(JI)Z");
  hookCode = env->GetMethodID(cDynarmicCallback, "hookCode", "(JI)V");
  onSteps = env->GetMethodID(cDynarmicCallback, "onSteps", "(I)V");
  onMemoryAccess = env->GetMethodID(cDynarmicCallback, "onMemoryAccess", "(ZJIJ)V");
  onMemoryFailed = env->GetMethodID(cDynarmicCallback, "onMemoryFailed", "(IJIJ)V");
  cachedJVM = vm;

  jclass localDynarmicException = env->FindClass("com/github/unidbg/arm/backend/dynarmic/DynarmicException");
  if (env->ExceptionCheck()) {
    return JNI_ERR;
  }
  cDynarmicException = (jclass) env->NewGlobalRef(localDynarmicException);
  env->DeleteLocalRef(localDynarmicException);

  return JNI_VERSION_1_6;
}

#ifdef __cplusplus
}
#endif
